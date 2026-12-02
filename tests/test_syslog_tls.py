"""Syslog over TLS: delivery to a verified server, refusal of an unverified one, never blocking."""
import logging
import logging.handlers
import shutil
import socket
import ssl
import subprocess
import threading
import time

import pytest

import os

from app import security

@pytest.fixture(scope="module")
def tls_files(tmp_path_factory):
    """A throwaway CA and a server certificate for "localhost", made with the openssl command."""
    if not shutil.which("openssl"):
        pytest.skip("openssl command not available")
    d = tmp_path_factory.mktemp("tls")
    run = lambda *a: subprocess.run(a, cwd=d, check=True, capture_output=True)   # noqa: E731
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.crt",
        "-subj", "/CN=test ca", "-days", "2", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign")
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-subj", "/CN=localhost")
    (d / "ext").write_text("subjectAltName=DNS:localhost\n")
    run("openssl", "x509", "-req", "-in", "srv.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
        "-out", "srv.crt", "-days", "2", "-extfile", "ext")
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "other.key", "-out", "other-ca.crt",
        "-subj", "/CN=another ca", "-days", "2")
    return d


class _TlsServer:
    """Accepts TLS connections on localhost and collects everything received."""
    def __init__(self, d):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(d / "srv.crt", d / "srv.key")
        self.ctx, self.data, self.handshakes, self.conns = ctx, b"", 0, []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                raw, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._receive, args=(raw,), daemon=True).start()

    def _receive(self, raw):
        try:
            conn = self.ctx.wrap_socket(raw, server_side=True)
            self.handshakes += 1
            self.conns.append(conn)
            while chunk := conn.recv(65536):
                self.data += chunk
        except (OSError, ssl.SSLError):
            pass

    def close_connections(self):
        for conn in self.conns:
            conn.shutdown(socket.SHUT_RDWR)
            conn.close()

    def wait_for(self, text: bytes, seconds=5.0):
        end = time.monotonic() + seconds
        while text not in self.data and time.monotonic() < end:
            time.sleep(0.02)
        return text in self.data


def _handler(target, ca, inline=False):
    security._handlers.clear()          # a fresh handler per test, not the shared one
    return security._syslog_handler(target, str(ca), inline=inline)


def _record(msg):
    return logging.LogRecord("main", logging.WARNING, __file__, 1, msg, None, None)


def test_tls_syslog_sends_framed_lines_to_a_verified_server(tls_files):
    server = _TlsServer(tls_files)
    h = _handler(f"tls://localhost:{server.port}", tls_files / "ca.crt")
    try:
        h.emit(_record("first line\nwith a second row"))
        h.emit(_record("second message"))
        assert server.wait_for(b"second message")
    finally:
        h.close()
    # octet counting: "<length> <pri>1 ..." and the length covers the whole message, newline included
    length, _, rest = server.data.partition(b" ")
    first = rest[:int(length)]
    assert first.startswith(b"<36>1 ") and first.endswith(b" - first line\nwith a second row")    # facility auth
    assert b" flexblankett flexblankett " in first


def test_tls_syslog_refuses_a_server_it_cannot_verify(tls_files):
    server = _TlsServer(tls_files)
    h = _handler(f"tls://localhost:{server.port}", tls_files / "other-ca.crt")   # wrong CA
    try:
        h.emit(_record("must not arrive"))
        time.sleep(1.0)
    finally:
        h.close()
    assert server.data == b"" and server.handshakes == 0


def test_tls_syslog_never_blocks_when_the_server_is_down(tls_files):
    dead = socket.socket()
    dead.bind(("127.0.0.1", 0))
    port = dead.getsockname()[1]
    dead.close()                                             # nothing listens here
    h = _handler(f"tls://localhost:{port}", tls_files / "ca.crt")
    h.QUEUE_SIZE = 5
    h.queue.maxsize = 5
    try:
        started = time.monotonic()
        for i in range(200):
            h.emit(_record(f"line {i}"))
        took = time.monotonic() - started
    finally:
        h._stop.set()
    assert took < 0.5, f"200 log calls took {took:.2f}s with the log server down"
    assert h.dropped >= 190


def test_plain_target_is_still_udp():
    h = _handler("127.0.0.1:514", "/nonexistent")
    assert isinstance(h, logging.handlers.SysLogHandler)
    h.close()


def test_gunicorn_main_process_sends_without_a_thread_and_each_worker_gets_its_own(tls_files):
    """gunicorn makes the handler in its main process and forks the workers."""
    server = _TlsServer(tls_files)
    h = _handler(f"tls://localhost:{server.port}", tls_files / "ca.crt", inline=True)
    try:
        h.emit(_record("from the main process"))
        assert b"from the main process" in server.data or server.wait_for(b"from the main process", 1)
        assert h.queue is None                             # no sender thread that a fork could catch half-way
        pid = os.fork()
        if pid == 0:
            try:
                h.emit(_record("from the worker"))
                h.flush()
                time.sleep(0.3)
            finally:
                os._exit(0)
        os.waitpid(pid, 0)
        assert server.wait_for(b"from the worker")
        h.emit(_record("main process again"))
        assert server.wait_for(b"main process again")
        assert server.handshakes == 2                      # one connection each, the first still usable
    finally:
        h.close()


def test_main_process_gives_up_quickly_when_the_server_is_down(tls_files, capsys):
    dead = socket.socket()
    dead.bind(("127.0.0.1", 0))
    port = dead.getsockname()[1]
    dead.close()                                             # nothing listens here
    h = _handler(f"tls://localhost:{port}", tls_files / "ca.crt", inline=True)
    started = time.monotonic()
    for i in range(50):
        h.emit(_record(f"line {i}"))
    assert time.monotonic() - started < 1
    assert h.dropped == 50
    assert capsys.readouterr().err.count("cannot send") == 1     # one attempt, then quiet for a minute
    h.close()


def test_a_connection_the_server_closed_is_replaced_before_sending(tls_files):
    server = _TlsServer(tls_files)
    h = _handler(f"tls://localhost:{server.port}", tls_files / "ca.crt", inline=True)
    try:
        h.emit(_record("first"))
        assert server.wait_for(b"first")
        server.close_connections()
        time.sleep(0.2)
        h.emit(_record("after the server closed"))
        assert server.wait_for(b"after the server closed")
        assert server.handshakes == 2
    finally:
        h.close()


def test_the_same_target_gives_the_same_handler(tls_files):
    h = _handler("127.0.0.1:514", "/nonexistent")
    assert security._syslog_handler("127.0.0.1:514", "/nonexistent") is h
    h.close()


def test_gunicorn_loggers_get_the_handler_once():
    security._handlers.clear()
    names = ("gunicorn.error", "gunicorn.access")
    before = {n: list(logging.getLogger(n).handlers) for n in names}
    try:
        security.forward_gunicorn_logs("")
        assert all(logging.getLogger(n).handlers == before[n] for n in names)
        security.forward_gunicorn_logs("127.0.0.1:514")
        security.forward_gunicorn_logs("127.0.0.1:514")
        for n in names:
            assert len(logging.getLogger(n).handlers) == len(before[n]) + 1
    finally:
        for n in names:
            logging.getLogger(n).handlers[:] = before[n]
        security._handlers.clear()
