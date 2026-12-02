"""gunicorn settings that need code. Read by gunicorn from the working directory.

gunicorn's own logs (start, worker problems, access log) go to the same log
server as the app's, see SYSLOG_TARGET. gunicorn's built-in syslog option
cannot do TLS, so the app's handler is put on gunicorn's loggers instead.
"""
import os


def on_starting(server):
    from app.security import forward_gunicorn_logs
    forward_gunicorn_logs(os.environ.get('SYSLOG_TARGET', ''))
