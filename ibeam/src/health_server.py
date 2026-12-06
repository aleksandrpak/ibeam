import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable

_LOGGER = logging.getLogger('ibeam.' + Path(__file__).stem)


class _LoopbackHealthServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def new_health_server(
    port: int,
    check_ready: Callable[[], bool],
    get_shutdown_status: Callable[[], bool],
    bind_host: str = '127.0.0.1',
):
    """Starts a read-only loopback health server serving `/livez` and `/readyz`."""

    class HealthzHandler(BaseHTTPRequestHandler):
        timeout = 5

        def setup(self):
            super().setup()
            self.connection.settimeout(self.timeout)

        def do_GET(self):
            if self.path == '/livez':
                if get_shutdown_status():
                    self._send(500, 'Internal Error')
                else:
                    self._send(200, 'OK')
                return

            if self.path == '/readyz':
                try:
                    ready = bool(check_ready())
                except Exception:
                    ready = False
                if ready:
                    self._send(200, 'OK')
                else:
                    self._send(503, 'Not Ready')
                return

            self.send_error(404, 'Not Found')

        def log_message(self, format, *args):
            _LOGGER.debug(f'health_server: {format % args}')

        def _send(self, code: int, body: str):
            payload = body.encode('utf-8')
            self.send_response(code)
            self.send_header('Content-Type', 'text/plain; charset=utf-8')
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = _LoopbackHealthServer((bind_host, port), HealthzHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _LOGGER.info(f'Health server listening read-only on {bind_host}:{port}')
    return server
