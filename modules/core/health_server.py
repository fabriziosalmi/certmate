"""The health report on a port of its own, apart from the request threads (#1463).

gunicorn runs the app on a fixed number of threads. When slow requests hold
all of them, `/health` on the request port waits like any other request, and a
healthcheck with a 10-second timeout counts the wait as a failure: measured on
2026-11-25, 8 overlapping cold listings of 2,000 certificates held the image's
8 threads for 45 s, and /health timed out. This server answers `GET /health`
only, on `HEALTH_PORT`, with the same report.

Its own clients must not be able to do the same to it. The first version read
one connection at a time with a timeout on each read, and four connections that
sent nothing, or one that sent a header a second, made a probe time out. So:

* each connection is read on a thread of its own, and there are at most
  `MAX_CONNECTIONS` of them;
* a connection has `REQUEST_TIMEOUT_SECONDS` in all to send its request,
  however it spends them;
* when every thread is taken, the oldest connection that has not finished its
  request is dropped for the new one. One whose request is complete is never
  dropped. If all of them are waiting for the report, which a disk that stopped
  answering can hold for good, the new one is refused at once.

The report is built without a request, so it is the anonymous one: reasons are
withheld as for any caller without credentials.
"""
import json
import logging
import socket
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

logger = logging.getLogger(__name__)

# Seconds a connection may take, in all, to send its request line and headers.
REQUEST_TIMEOUT_SECONDS = 3

# Connections read at once. A supervisor opens one at a time.
MAX_CONNECTIONS = 16

# How long a new connection waits for the thread of the one dropped for it. The
# dropped one is blocked in a read that has just been ended, so this is its way
# out of the handler and no more.
HANDOVER_SECONDS = 0.5


class _HealthHandler(BaseHTTPRequestHandler):
    timeout = REQUEST_TIMEOUT_SECONDS
    server_version = 'CertMate-health'
    sys_version = ''

    def do_GET(self):
        if not self.server.request_is_complete(self.connection):
            # Dropped in the middle of its headers, which then parse as a whole
            # request: there is nobody to answer.
            self.close_connection = True
            return
        if self.path.split('?', 1)[0] != '/health':
            self._send(404, {'error': 'Only /health is served on this port'})
            return
        body, status = self.server.report_for(self.connection)
        self._send(status, body)

    def _send(self, status, body):
        payload = json.dumps(body).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(payload)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format, *args):  # a probe every few seconds is not news
        pass


class _HealthServer(ThreadingHTTPServer):
    daemon_threads = True
    # A process that stops does not wait for a client that will not go away.
    block_on_close = False
    request_queue_size = 128

    def __init__(self, address, report):
        self.report = report
        self._threads_left = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._lock = threading.Lock()
        # Connections still sending their request, oldest first, and since when.
        self._reading: dict[socket.socket, float] = {}
        # Connections whose report is being built.
        self._reporting: set[socket.socket] = set()
        super().__init__(address, _HealthHandler)

    def server_bind(self):
        """As HTTPServer's, without the look-up of the host's own name, which
        waits for a name server an air-gapped host does not have."""
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = str(self.server_address[0]), self.server_address[1]

    def process_request(self, request, client_address):
        if not self._threads_left.acquire(blocking=False) and not (
                self._drop_the_oldest() and self._threads_left.acquire(timeout=HANDOVER_SECONDS)):
            # Every thread is waiting for the report: nothing to drop, and
            # nothing to wait for while others queue behind this one.
            self.shutdown_request(request)
            return
        with self._lock:
            self._reading[request] = time.monotonic()
        started = False
        try:
            super().process_request(request, client_address)
            started = True
        finally:
            if not started:  # no thread to give its place back
                self._threads_left.release()

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._threads_left.release()

    def shutdown_request(self, request):
        self.request_is_complete(request)
        with self._lock:
            self._reporting.discard(request)
        super().shutdown_request(request)

    def report_for(self, request):
        """The report, for *request*: still noted as being built if it raises."""
        with self._lock:
            self._reporting.add(request)
        try:
            answer = self.report()
        except TimeoutError as e:
            # The base handler takes one for a client that sent too slowly, and
            # drops it without a word.
            raise RuntimeError('The health report timed out') from e
        with self._lock:
            self._reporting.discard(request)
        return answer

    def request_is_complete(self, request):
        """*request* has been read, or is over: it is no longer one to drop.
        False when it was dropped before that."""
        with self._lock:
            return self._reading.pop(request, None) is not None

    def service_actions(self):
        """Called by serve_forever at least twice a second."""
        super().service_actions()
        limit = time.monotonic() - REQUEST_TIMEOUT_SECONDS
        with self._lock:
            late = [request for request, since in self._reading.items() if since < limit]
            for request in late:
                self._end(request)

    def _drop_the_oldest(self):
        """Whether there was one to drop."""
        with self._lock:
            oldest = next(iter(self._reading), None)
            if oldest is not None:
                self._end(oldest)
        return oldest is not None

    def _end(self, request):
        """End the read *request*'s thread is blocked in. Under the lock, which
        shutdown_request takes before it closes: the socket is still open."""
        del self._reading[request]
        try:
            request.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass  # the client went away first

    def handle_error(self, request, client_address):
        # The connection is dropped, which fails the probe. A client that went
        # away is not news, and one that does so on purpose must not fill the
        # log; a report that failed is, with its traceback, and what it raised
        # does not say which: a backend that refuses raises a ConnectionError too.
        with self._lock:
            still_reading, reporting = request in self._reading, request in self._reporting
        if not reporting and (still_reading or isinstance(sys.exc_info()[1], ConnectionError)):
            logger.debug("A client of the health port went away", exc_info=True)
        else:
            logger.warning("The health report failed", exc_info=True)


def start_health_server(report, host, port):
    """Serve ``report()`` (a ``(body, status)`` pair) at ``GET /health`` on
    *host*:*port* from daemon threads, and return the server; its
    ``server_address`` holds the port when *port* is 0."""
    server = _HealthServer((host, port), report)
    thread = threading.Thread(target=server.serve_forever, name='health-server', daemon=True)
    thread.start()
    return server
