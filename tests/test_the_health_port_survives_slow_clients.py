"""The health port answers a probe whatever its other clients do (#1558).

#1558 put `/health` on a port of its own so that slow requests could not hold
it, and served that port from one thread, one connection at a time, with a
3-second timeout on each read. Measured on 2026-12-01: four connections that
send nothing made a probe wait past the image's 10-second limit, and one client
that sends a header a second held the port for as long as it liked, since each
of its reads was in time. Whoever could reach the port could have the container
marked unhealthy, and in Kubernetes restarted.

A connection now has a deadline of its own however it spends it, each is read
on its own thread, and the threads are bounded: when they are all taken, the
oldest connection that has not finished its request is dropped for the new one.
"""
import http.client
import json
import socket
import struct
import threading
import time
import urllib.error
import urllib.request

import pytest

from modules.core import health_server
from modules.core.health_server import start_health_server

pytestmark = [pytest.mark.unit]

# What the image's HEALTHCHECK allows is 10 s; a probe is meant to be instant.
PROMPT = 2.0


def _healthy():
    return {'status': 'healthy'}, 200


@pytest.fixture
def serve():
    servers = []

    def start(report=_healthy):
        server = start_health_server(report, '127.0.0.1', 0)
        servers.append(server)
        return server.server_address[1]
    yield start
    for server in servers:
        threading.Thread(target=server.shutdown, daemon=True).start()


@pytest.fixture
def connect():
    opened = []

    def open_one(port, sent=b''):
        client = socket.create_connection(('127.0.0.1', port), timeout=5)
        if sent:
            client.sendall(sent)
        opened.append(client)
        return client
    yield open_one
    for client in opened:
        client.close()


def _probe(port, timeout=10):
    started = time.monotonic()
    try:
        with urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=timeout) as answer:
            return answer.status, time.monotonic() - started
    except (urllib.error.URLError, http.client.HTTPException, OSError) as e:
        return type(e).__name__, time.monotonic() - started


def _assert_prompt(port):
    status, took = _probe(port)
    assert status == 200 and took < PROMPT, (status, round(took, 2))


def _health_threads():
    return [t for t in threading.enumerate() if 'process_request_thread' in t.name]


@pytest.mark.parametrize('clients', [1, 4, health_server.MAX_CONNECTIONS
                                     if hasattr(health_server, 'MAX_CONNECTIONS') else 16, 120])
def test_connections_that_send_nothing_do_not_delay_a_probe(serve, connect, clients):
    port = serve()
    for _ in range(clients):
        connect(port)
    _assert_prompt(port)


def test_clients_that_drip_their_headers_do_not_delay_a_probe(serve, connect):
    port = serve()
    stop = threading.Event()

    def drip(client):
        while not stop.wait(0.3):
            try:
                client.sendall(b'X-Slow: 1\r\n')
            except OSError:
                return

    for _ in range(40):
        threading.Thread(target=drip, args=(connect(port, b'GET /health HTTP/1.1\r\n'),), daemon=True).start()
    try:
        for _ in range(4):
            _assert_prompt(port)
            time.sleep(0.5)
    finally:
        stop.set()


@pytest.mark.parametrize('piece', [b'X-Slow: 1\r\n', b'a'], ids=['headers', 'request line'])
def test_a_connection_is_dropped_at_its_deadline_however_it_spends_it(serve, connect, piece):
    port = serve()
    client = connect(port, b'GET /health HTTP/1.1\r\n' if b'\n' in piece else b'GET /')
    client.settimeout(0.2)
    started = time.monotonic()
    limit = health_server.REQUEST_TIMEOUT_SECONDS + 3
    closed = False
    while not closed and time.monotonic() - started < limit:
        try:
            client.sendall(piece)
            closed = client.recv(64) == b''
        except TimeoutError:
            continue
        except OSError:
            closed = True
    assert closed, f'still open after {limit} s'


def test_the_threads_that_read_connections_are_bounded(serve, connect):
    port = serve()
    before = len(_health_threads())
    for _ in range(200):
        connect(port)
    _assert_prompt(port)
    assert len(_health_threads()) - before <= health_server.MAX_CONNECTIONS


def test_reports_that_hang_do_not_pile_up_threads_or_stop_the_server(serve, connect):
    """A disk that stopped answering holds the report, and dropping the client
    does not free it. The port then refuses, at once, rather than collect one
    thread per probe; when the disk is back, it answers."""
    release = threading.Event()

    def report():
        release.wait(60)
        return _healthy()

    port = serve(report)
    before = len(_health_threads())
    for _ in range(health_server.MAX_CONNECTIONS + 20):
        connect(port, b'GET /health HTTP/1.0\r\n\r\n')
    time.sleep(1)
    assert len(_health_threads()) - before <= health_server.MAX_CONNECTIONS
    status, took = _probe(port, timeout=5)
    assert status != 200 and took < 4, (status, round(took, 2))
    release.set()
    time.sleep(1)
    _assert_prompt(port)


def test_a_probe_that_is_being_answered_is_never_the_one_dropped(serve, connect):
    """Its request is complete: it is only waiting for the report."""
    entered, release = threading.Event(), threading.Event()

    def report():
        entered.set()
        release.wait(30)
        return _healthy()

    port = serve(report)
    answers = []
    probe = threading.Thread(target=lambda: answers.append(_probe(port, timeout=20)[0]))
    probe.start()
    assert entered.wait(5)
    for _ in range(health_server.MAX_CONNECTIONS * 2):
        connect(port)
    release.set()
    probe.join(20)
    assert answers == [200]


@pytest.mark.parametrize('sent', [b'', b'GET /health HTTP/1.1\r\nX-Slow: 1\r\n', b'GET /hea'])
def test_a_dropped_connection_costs_neither_a_report_nor_a_log_record(serve, connect, caplog, sent):
    """Cut in the middle of its headers it parses as a request, and answering it
    built a report nobody reads and logged a traceback: 121 of them in 55
    seconds of 20 slow clients."""
    reports = []

    def report():
        reports.append(1)
        return _healthy()

    port = serve(report)
    with caplog.at_level('INFO'):
        for _ in range(health_server.MAX_CONNECTIONS * 4):
            connect(port, sent)
        time.sleep(health_server.REQUEST_TIMEOUT_SECONDS + 1.5)
    assert reports == []
    assert [r for r in caplog.records if r.name == health_server.__name__] == []
    _assert_prompt(port)


def test_a_client_that_leaves_before_its_answer_is_not_logged(serve, connect, caplog):
    entered, release = threading.Event(), threading.Event()

    def report():
        entered.set()
        release.wait(10)
        return {'status': 'x' * 2_000_000}, 200

    port = serve(report)
    with caplog.at_level('INFO'):
        client = connect(port, b'GET /health HTTP/1.0\r\n\r\n')
        assert entered.wait(5)
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
        client.close()
        release.set()
        time.sleep(1)
    assert [r for r in caplog.records if r.name == health_server.__name__] == []


@pytest.mark.parametrize('failure', [OSError, ConnectionRefusedError, ConnectionResetError, BrokenPipeError,
                                     TimeoutError, RuntimeError, KeyError])
def test_a_report_that_raises_is_logged_with_its_traceback(serve, caplog, failure):
    """Whatever it raises: a storage backend that refuses the connection raises
    what a client that went away does, and is not one."""
    def report():
        raise failure('the disk stopped answering')

    port = serve(report)
    with caplog.at_level('INFO'):
        assert _probe(port)[0] != 200
        time.sleep(0.2)
    logged = [r for r in caplog.records if r.name == health_server.__name__]
    assert len(logged) == 1 and logged[0].levelname == 'WARNING'
    assert 'the disk stopped answering' in logged[0].exc_text


def test_dropping_a_client_that_already_left_is_not_an_error():
    """Its socket is no longer connected, and ending it says so."""
    class Gone:
        def shutdown(self, how):
            raise OSError(57, 'Socket is not connected')

    server = start_health_server(_healthy, '127.0.0.1', 0)
    try:
        gone = Gone()
        with server._lock:
            server._reading[gone] = time.monotonic() - 60
        server.service_actions()
        assert gone not in server._reading
        _assert_prompt(server.server_address[1])
    finally:
        server.shutdown()


def test_a_thread_that_cannot_start_gives_its_place_back(serve, monkeypatch):
    port = serve()
    start = threading.Thread.start

    def refused(thread):
        if 'process_request_thread' in thread.name:
            raise RuntimeError("can't start new thread")
        start(thread)

    monkeypatch.setattr(threading.Thread, 'start', refused)
    for _ in range(health_server.MAX_CONNECTIONS + 4):
        assert _probe(port, timeout=5)[0] != 200
    monkeypatch.setattr(threading.Thread, 'start', start)
    _assert_prompt(port)


def test_the_connection_dropped_is_the_oldest_not_a_probe_that_just_arrived(serve, connect):
    port = serve()
    for _ in range(health_server.MAX_CONNECTIONS - 1):
        connect(port)
    probe = connect(port)
    time.sleep(0.2)
    for _ in range(health_server.MAX_CONNECTIONS // 2):
        connect(port)
    time.sleep(0.2)
    probe.sendall(b'GET /health HTTP/1.0\r\n\r\n')
    assert probe.recv(64).startswith(b'HTTP/1.0 200')


def test_a_report_that_raises_fails_the_probe_and_not_the_server(serve):
    """Failing closed: `curl -f` fails on a dropped connection."""
    outcomes = iter([RuntimeError('the report failed'), None])

    def report():
        failure = next(outcomes)
        if failure:
            raise failure
        return _healthy()

    port = serve(report)
    assert _probe(port)[0] != 200
    _assert_prompt(port)


def test_starting_the_server_asks_no_name_server(serve, monkeypatch):
    """HTTPServer looks its own name up when it binds, which waits for a name
    server that an air-gapped host does not have."""
    def looked_up(*args):
        raise AssertionError('the health server looked a name up to start')
    monkeypatch.setattr(socket, 'getfqdn', looked_up)
    _assert_prompt(serve())


@pytest.mark.parametrize('request_text', [b'POST /health HTTP/1.0\r\nContent-Length: 0\r\n\r\n',
                                          b'\x00\xff\r\n\r\n', b'GET /health HTTP/9.9\r\n\r\n',
                                          b'GET ' + b'/' * 70000 + b' HTTP/1.0\r\n\r\n'])
def test_a_malformed_request_costs_nothing_but_itself(serve, connect, request_text):
    port = serve()
    client = connect(port)
    try:
        client.sendall(request_text)
    except OSError:
        pass  # refused while it was still being sent
    _assert_prompt(port)


def test_what_it_answers_is_unchanged(serve):
    port = serve()
    with urllib.request.urlopen(f'http://127.0.0.1:{port}/health?x=1', timeout=5) as answer:
        assert json.loads(answer.read()) == {'status': 'healthy'}
        assert answer.headers['Cache-Control'] == 'no-store'
    with pytest.raises(urllib.error.HTTPError) as other:
        urllib.request.urlopen(f'http://127.0.0.1:{port}/api/certificates', timeout=5)
    assert other.value.code == 404
