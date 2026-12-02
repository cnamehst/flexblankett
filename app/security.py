"""Client address behind the proxies, login throttling per user name, audit log."""
import logging
import logging.handlers
import os
import queue
import select
import socket
import ssl
import sys
import threading
import time
from datetime import datetime, timezone

from flask import current_app, has_request_context, request
from flask_login import current_user
from limits import parse
from limits.strategies import MovingWindowRateLimiter

log = logging.getLogger(__name__)
audit_log = logging.getLogger('flexblankett.audit')

# The directory (IPA) locks an account for 10 minutes after 6 failed logins in
# a row with less than 60 s between them, and that lock applies to every
# service, not only this one. The login form must not be usable to lock
# somebody's account, so the number of attempts that reach the directory for
# one user name is kept below 6: 3 from the internet plus 2 from the LAN per
# 10 minutes. The two sides have separate budgets, so somebody on the internet
# who knows a user name can use up the internet side only.
LOGIN_ATTEMPTS = {
    'wan': parse('3 per 10 minutes'),
    'lan': parse('2 per 10 minutes'),
}


def client_ip():
    """Address of the browser, for rate limits and the audit log.

    request.remote_addr is the last hop in X-Forwarded-For (ProxyFix, set by
    Traefik). From the LAN that is the client. From the internet it is the
    public reverse proxy, the same for everybody; when that proxy is listed in
    TRUSTED_PROXIES the client is the right-most address in the header that is
    not a trusted proxy. Addresses further left are whatever the client sent
    and are never used.
    """
    trusted = current_app.config['TRUSTED_PROXIES']
    addr = request.remote_addr or ''
    if addr not in trusted:
        return addr
    hops = [h.strip() for h in request.headers.get('X-Forwarded-For', '').split(',')]
    for hop in reversed(hops):
        if hop and hop not in trusted:
            return hop
    return addr


# Checks of a local password (admin / service accounts) never reach the
# directory, so they have their own counter: enough for normal use, far too
# few to guess a password. Counted for successes too, nothing is given back.
# Per side, like the directory attempts, so the internet cannot use up the
# LAN's checks.
LOCAL_PASSWORD_CHECKS = parse('10 per 10 minutes')


def reserve_local_password_check(user_id):
    """Take one local password check for this account; False when none is
    left. Taken in one step before the password is compared.

    Counted on the account that was found, not on the text that was typed:
    the database matches names loosely (case, accents, trailing spaces), so
    many spellings find the same account and must share one counter.
    """
    key = ('flexblankett', 'local-password-check', _zone(), str(int(user_id)))
    try:
        return _attempts().hit(LOCAL_PASSWORD_CHECKS, *key)
    except Exception:
        log.exception('login attempt counter unavailable')
        return True


def _zone():
    """'wan' for requests that came through a trusted (public) proxy, else 'lan'."""
    return 'wan' if (request.remote_addr or '') in current_app.config['TRUSTED_PROXIES'] else 'lan'


def _attempt_key(zone, username):
    return ('flexblankett', 'login-attempt', zone, username.strip().lower()[:64])


def _attempts():
    from app import limiter
    return MovingWindowRateLimiter(limiter.storage)


def login_attempts_left(username):
    """False when this user name has no attempt left on this side. Does not
    take one."""
    zone = _zone()
    try:
        return _attempts().test(LOGIN_ATTEMPTS[zone], *_attempt_key(zone, username))
    except Exception:
        log.exception('login attempt counter unavailable')
        return True


def reserve_login_attempt(username):
    """Take one attempt for this user name; False when none is left.

    Taken before the password is checked, in one step in the counter store.
    Checking first and counting afterwards would let several requests at the
    same moment all pass the check.
    """
    zone = _zone()
    try:
        return _attempts().hit(LOGIN_ATTEMPTS[zone], *_attempt_key(zone, username))
    except Exception:
        # Counter store unreachable: let the login through, the limit per
        # address still applies.
        log.exception('login attempt counter unavailable')
        return True


def directory_login_succeeded(username):
    """A successful bind gives the attempts back, on both sides: the directory
    resets its own failure count at that moment too. Only for that case; a
    login that did not bind successfully must not reset anything."""
    try:
        for zone, limit in LOGIN_ATTEMPTS.items():
            _attempts().clear(limit, *_attempt_key(zone, username))
    except Exception:
        log.exception('login attempt counter unavailable')


def audit(event, **fields):
    """One line per security-relevant event, to the container log.

    Values are written with repr() so that text typed by a user cannot add
    lines or fields of its own. Never pass passwords or API keys.
    """
    actor = ip = '-'
    if has_request_context():
        ip = client_ip()
        if current_user and current_user.is_authenticated:
            actor = current_user.username
    details = ' '.join(f'{k}={v!r}' for k, v in fields.items())
    audit_log.info('%s actor=%r ip=%s %s', event, actor, ip, details)


MAX_SYSLOG_BYTES = 8000


class _Rfc5424(logging.Formatter):
    """Syslog message with its own time (UTC, with offset), host and program
    name, so the log server does not have to guess any of them. The message
    id is AUDIT for the audit log and the logger name for everything else."""

    def format(self, record):
        when = datetime.fromtimestamp(record.created, timezone.utc).isoformat(timespec='milliseconds')
        text = record.getMessage()
        if record.exc_info:
            text += '\n' + self.formatException(record.exc_info)
        msgid = 'AUDIT' if record.name == audit_log.name else record.name[:32]
        line = f'1 {when} flexblankett flexblankett {record.process} {msgid} - {text}'
        return line.encode()[:MAX_SYSLOG_BYTES].decode(errors='ignore')


_FACILITY = logging.handlers.SysLogHandler.LOG_AUTH
_SEVERITY = {logging.CRITICAL: 2, logging.ERROR: 3, logging.WARNING: 4, logging.INFO: 6, logging.DEBUG: 7}
DEFAULT_CA_FILE = '/etc/ssl/certs/ipa-ca.pem'


class TlsSyslogHandler(logging.Handler):
    """Syslog over TLS (TCP) to host:port, the server certificate verified
    against ca_file and the host name.

    A log call in a request must never wait for the network, so emit() only
    puts the finished line on a queue; one background thread owns the
    connection and sends. If the log server is down the thread keeps retrying
    and the queue fills; lines beyond QUEUE_SIZE are dropped (counted, and
    reported in the container log when the connection is back). The container
    log always has every line.

    inline=True is for gunicorn's main process, which forks the workers. A
    process that has a thread busy in the TLS library or a name lookup must
    not fork: the child inherits whatever lock that thread held and its own
    sender never gets it (seen: a worker that sent nothing and hung at exit).
    So the main process has no thread: it sends in the log call itself, with a
    short timeout, and after a failure skips sending for RETRY_MAX seconds. It
    logs little (start, worker problems) and serves no requests, so a short
    wait there delays nobody. Each forked worker gets an empty queue, its own
    connection and a thread.
    """
    QUEUE_SIZE = 2000
    TIMEOUT = 5              # seconds, connect and send
    INLINE_TIMEOUT = 2       # the same in gunicorn's main process
    RETRY_MAX = 60           # longest wait between connection attempts

    def __init__(self, host, port, ca_file, inline=False):
        super().__init__()
        self.host, self.port = host, port
        self.context = ssl.create_default_context(cafile=ca_file)     # verifies chain and host name
        self.inline = inline
        self.dropped = 0
        self.queue = None
        self._sock = None
        self._retry_at = 0.0
        self._stop = threading.Event()
        if inline:
            os.register_at_fork(after_in_child=self._after_fork)
        else:
            self._start()

    def _start(self):
        self.queue = queue.Queue(self.QUEUE_SIZE)
        threading.Thread(target=self._run, args=(self.queue,), name='syslog-tls', daemon=True).start()

    def _after_fork(self):
        # In a new worker. The connection belongs to the main process: forget
        # it without the TLS goodbye, which would end it for that process too.
        self._sock, self.dropped, self.inline = None, 0, False
        if not self._stop.is_set():
            self._start()

    def emit(self, record):
        try:
            pri = _FACILITY * 8 + _SEVERITY.get(record.levelno, 6)
            body = f'<{pri}>{self.format(record)}'.encode()
            # Octet counting (RFC 6587): the length first, so a line may contain newlines (tracebacks).
            frame = b'%d %s' % (len(body), body)
            if self.inline:
                self._send_inline(frame)
            else:
                self.queue.put_nowait(frame)
        except queue.Full:
            self.dropped += 1
        except Exception:
            self.handleError(record)

    def _connect(self, timeout):
        raw = socket.create_connection((self.host, self.port), timeout=timeout)
        try:
            return self.context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise

    @staticmethod
    def _closed_by_server(sock):
        """True if the server has ended the connection (idle for long, or
        restarted). The server never sends log data back, so anything readable
        is either TLS housekeeping (session tickets), which the read below
        consumes, or the end of the connection."""
        if not select.select([sock], [], [], 0)[0]:
            return False
        timeout = sock.gettimeout()
        sock.settimeout(0)
        try:
            return sock.recv(1024) == b''
        except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
            return False
        except OSError:
            return True
        finally:
            sock.settimeout(timeout)

    def _send(self, sock, frame, timeout):
        """Send one line, on sock or on a new connection. Returns the connection used."""
        if sock is not None and self._closed_by_server(sock):
            # A line written to it now would be lost without an error.
            sock.close()
            sock = None
        if sock is None:
            sock = self._connect(timeout)
            if self.dropped:
                lost, self.dropped = self.dropped, 0
                sys.stderr.write(f'WARNING syslog: log server was unreachable, {lost} log lines not forwarded\n')
        try:
            sock.sendall(frame)
        except BaseException:
            sock.close()
            raise
        return sock

    def _send_inline(self, frame):
        if time.monotonic() < self._retry_at:
            self.dropped += 1
            return
        try:
            sock, self._sock = self._sock, None
            self._sock = self._send(sock, frame, self.INLINE_TIMEOUT)
        except Exception as exc:
            self.dropped += 1
            self._retry_at = time.monotonic() + self.RETRY_MAX
            sys.stderr.write(f'WARNING syslog: cannot send to {self.host}:{self.port} ({type(exc).__name__}), '
                             f'next attempt in {self.RETRY_MAX} s\n')

    def _run(self, frames):
        wait, frame, sock = 1, None, None
        while not self._stop.is_set():
            if frame is None:
                try:
                    frame = frames.get(timeout=1)
                except queue.Empty:
                    continue
            try:
                held, sock = sock, None
                sock = self._send(held, frame, self.TIMEOUT)
                frame, wait = None, 1
            except Exception as exc:     # anything: this thread must not end, it is the only sender
                if wait == 1:
                    sys.stderr.write(f'WARNING syslog: cannot send to {self.host}:{self.port} '
                                     f'({type(exc).__name__}), retrying\n')
                self._stop.wait(wait)
                wait = min(wait * 2, self.RETRY_MAX)
        if sock is not None:
            sock.close()

    def flush(self, timeout=3.0):
        """Wait (briefly) until what is queued has been handed to the socket."""
        end = time.monotonic() + timeout
        while self.queue is not None and not self.queue.empty() and time.monotonic() < end:
            time.sleep(0.02)

    def close(self):
        self.flush()
        self._stop.set()
        if self._sock is not None:
            self._sock.close()
            self._sock = None
        super().close()


_handlers = {}      # one handler per target in a process tree, shared by gunicorn's loggers and the app's


def _syslog_handler(target, ca_file=None, inline=False):
    """Handler for SYSLOG_TARGET:
      tls://host:port   syslog over TLS, server verified against ca_file
      host:port         plain UDP syslog (not encrypted; for a server without a TLS input)
    Neither can hold up a request: UDP has nothing to wait for, TLS sends from its own thread.
    inline: see TlsSyslogHandler; only for gunicorn's main process."""
    ca_file = ca_file or os.environ.get('SYSLOG_CA_FILE', DEFAULT_CA_FILE)
    if (target, ca_file) in _handlers:
        return _handlers[target, ca_file]
    tls = target.startswith('tls://')
    host, _, port = target.removeprefix('tls://').rpartition(':')
    if not host:
        raise ValueError('no port')
    if tls:
        handler = TlsSyslogHandler(host, int(port), ca_file, inline=inline)
    else:
        handler = logging.handlers.SysLogHandler(address=(host, int(port)), facility=_FACILITY,
                                                 socktype=socket.SOCK_DGRAM)
        handler.append_nul = False
    handler.setFormatter(_Rfc5424())
    _handlers[target, ca_file] = handler
    return handler


def forward_gunicorn_logs(syslog_target):
    """Send gunicorn's own logs (start, worker problems, access log) to the
    log server too. Called from gunicorn.conf.py in the gunicorn main process,
    before the workers exist."""
    if not syslog_target:
        return
    try:
        handler = _syslog_handler(syslog_target, inline=True)
    except (OSError, ValueError):
        log.exception('SYSLOG_TARGET=%r not usable, logs go to the container log only', syslog_target)
        return
    for name in ('gunicorn.error', 'gunicorn.access'):      # these do not pass lines on to the root logger
        logger = logging.getLogger(name)
        if handler not in logger.handlers:
            logger.addHandler(handler)


def init_logging(syslog_target=''):
    """Where the app's log lines go.

    Always to the container log (lost when the pod is replaced). With
    SYSLOG_TARGET set, also to that syslog server, which keeps them: the
    audit log and everything the app itself logs (warnings and errors from
    libraries included). gunicorn's own logs are sent there from
    gunicorn.conf.py, see forward_gunicorn_logs.
    """
    if audit_log.handlers:
        return
    console = logging.StreamHandler()
    console.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(name)s: %(message)s'))
    audit_console = logging.StreamHandler()
    audit_console.setFormatter(logging.Formatter('%(asctime)s AUDIT %(message)s'))

    root = logging.getLogger()
    root.addHandler(console)
    root.setLevel(logging.WARNING)          # libraries: warnings and errors
    logging.getLogger('app').setLevel(logging.INFO)

    audit_log.addHandler(audit_console)
    audit_log.setLevel(logging.INFO)
    audit_log.propagate = False

    if syslog_target:
        try:
            syslog = _syslog_handler(syslog_target)
        except (OSError, ValueError):
            # Bad setting or the name does not resolve: say so and go on with
            # the container log only, rather than not starting.
            log.exception('SYSLOG_TARGET=%r not usable, logs go to the container log only',
                          syslog_target)
            return
        root.addHandler(syslog)
        audit_log.addHandler(syslog)
