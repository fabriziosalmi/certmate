"""A key CertMate cannot read is described as Unknown, and costs nothing else (#1625).

cryptography 50.0.2 cannot read an SLH-DSA key or an EC key on the SM2 curve:
`cert.public_key()` raises UnsupportedAlgorithm, which is not a ValueError, and the
callers of the probe's parser caught ValueError only. Measured on main 2968a35:

* one such cert.pem in the certificates directory ended the inventory's startup
  sync. With it second of 11 directories, 1 of the 10 valid certificates was
  recorded, and no log line said so;
* one such certificate anywhere in a served chain made POST /api/probe answer 500.

The startup sync now also records one directory at a time, so any certificate that
cannot be recorded costs that certificate alone.

The fixtures in tests/fixtures/unreadable_keys are fixed PEM certificates, valid
until 2126 and made with OpenSSL 4.1.1; their private keys were thrown away. They
are .txt, as the chains in tests/fixtures/chains are, because .gitignore keeps
every *.pem out of the repository.
slh-dsa-sha2-128s.txt is self-signed (`openssl req -x509 -newkey SLH-DSA-SHA2-128s`);
sm2.txt holds a key from `openssl genpkey -algorithm EC -pkeyopt
ec_paramgen_curve:SM2`, put by `openssl x509 -new -force_pubkey` in a certificate a
throwaway RSA CA signed.
"""
import datetime
import logging
import pathlib
import secrets
import socket
import sqlite3
import ssl
import threading
import time

import pytest
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from modules.core.cert_probe import STATUS_OK, chain_ca_entries, parse_certificate, probe_certificate

pytestmark = [pytest.mark.unit]

FIXTURES = pathlib.Path(__file__).parent / 'fixtures' / 'unreadable_keys'
# The name each fixture is issued for, and its file.
UNREADABLE = {
    'slh-dsa.example.test': 'slh-dsa-sha2-128s.txt',
    'sm2.example.test': 'sm2.txt',
}
UNKNOWN = {'type': 'Unknown', 'size': None, 'curve': None}


def _fixture(name):
    return (FIXTURES / UNREADABLE[name]).read_bytes()


def _certificate(name, key=None):
    """A valid self-signed certificate for *name*, and its key."""
    key = key or ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=60))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
            .sign(key, hashes.SHA256()))
    return cert, key


def _pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


# --------------------------------------------------------------------------- #
# The parser
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize('name', sorted(UNREADABLE))
def test_this_cryptography_cannot_read_the_fixture_keys(name):
    """CONTROL: the fixtures still exercise the path. When cryptography learns to
    read one of these keys, this fails: pick a key it still cannot read."""
    cert = x509.load_pem_x509_certificate(_fixture(name))
    with pytest.raises(UnsupportedAlgorithm):
        cert.public_key()


@pytest.mark.parametrize('name', sorted(UNREADABLE))
def test_a_certificate_with_such_a_key_is_described_with_key_unknown(name):
    pem = _fixture(name)
    described = parse_certificate(pem)['certificate']
    assert described['key'] == UNKNOWN
    assert described['subject_cn'] == name
    assert described['san_dns'] == [name]
    expected = x509.load_pem_x509_certificate(pem).fingerprint(hashes.SHA256()).hex()
    assert described['fingerprint_sha256'] == expected


def test_a_ca_certificate_with_such_a_key_is_a_chain_entry_with_key_unknown():
    ca, _ = _certificate('Readable CA', key=rsa.generate_private_key(public_exponent=65537, key_size=2048))
    bundle = _fixture('sm2.example.test') + _pem(ca) + _fixture('slh-dsa.example.test')
    entries = chain_ca_entries(bundle)
    assert [(e['subject_cn'], e['key']['type']) for e in entries] == [
        ('sm2.example.test', 'Unknown'), ('Readable CA', 'RSA'), ('slh-dsa.example.test', 'Unknown')]


# --------------------------------------------------------------------------- #
# The probe, against a server whose chain carries such a certificate
# --------------------------------------------------------------------------- #

class _TLSServer:
    """A TLS server on 127.0.0.1 serving *chain_pem* with *key*, until closed."""

    def __init__(self, tmp_path, chain_pem, key):
        (tmp_path / 'served.pem').write_bytes(chain_pem)
        (tmp_path / 'served.key').write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.load_cert_chain(str(tmp_path / 'served.pem'), str(tmp_path / 'served.key'))
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(('127.0.0.1', 0))
        self._sock.listen(5)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            try:
                with self._ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(16)
            except (OSError, ssl.SSLError):
                pass

    def close(self):
        self._sock.close()


@pytest.fixture
def server(tmp_path):
    """Serves an ordinary RSA leaf for localhost, then both fixtures as its chain.

    The probe does not verify the chain, so the handshake completes whatever
    the chain holds."""
    leaf, key = _certificate('localhost', key=rsa.generate_private_key(public_exponent=65537, key_size=2048))
    srv = _TLSServer(tmp_path, _pem(leaf) + _fixture('sm2.example.test') + _fixture('slh-dsa.example.test'), key)
    yield srv
    srv.close()


SERVED_KEYS = [('localhost', 'RSA'), ('sm2.example.test', 'Unknown'), ('slh-dsa.example.test', 'Unknown')]


def test_the_probe_describes_a_chain_holding_such_a_certificate(server):
    result = probe_certificate('127.0.0.1', port=server.port, allow_private=True,
                               server_name='localhost', timeout=10)
    assert result['status'] == STATUS_OK, result
    assert result['certificate']['key']['type'] == 'RSA'
    assert result['chain_available'] is True
    assert [(e['subject_cn'], e['key']['type']) for e in result['chain']] == SERVED_KEYS


@pytest.fixture
def instance(tmp_path, monkeypatch):
    """The real application, its certificates directory and its bearer token."""
    from modules.factory import create_app
    root = tmp_path / 'app' / 'modules' / 'core'
    root.mkdir(parents=True)
    (root / 'factory.py').write_text('# anchor\n')
    monkeypatch.setattr('modules.factory.__file__', str(root / 'factory.py'))
    token = secrets.token_urlsafe(32)
    cert_dir = tmp_path / 'certificates'
    for name, value in (('FLASK_ENV', 'testing'), ('TESTING', 'true'), ('API_BEARER_TOKEN', token),
                        ('CERTMATE_CERT_DIR', str(cert_dir)), ('CERTMATE_PROBE_ALLOW_PRIVATE', 'true')):
        monkeypatch.setenv(name, value)

    def start():
        application, container = create_app()
        container.inventory_held_sync.join(timeout=30)
        assert not container.inventory_held_sync.is_alive()
        client = application.test_client()
        client.environ_base['HTTP_AUTHORIZATION'] = f'Bearer {token}'
        return client, container
    start.cert_dir = cert_dir
    return start


def test_post_api_probe_answers_200_for_such_a_chain(instance, server):
    client, _ = instance()
    answer = client.post('/api/probe', json={'host': '127.0.0.1', 'port': server.port,
                                             'server_name': 'localhost', 'check_revocation': False})
    assert answer.status_code == 200, answer.get_data(as_text=True)[:500]
    body = answer.get_json()
    assert body['status'] == STATUS_OK
    assert [(e['subject_cn'], e['key']['type']) for e in body['chain']] == SERVED_KEYS


# --------------------------------------------------------------------------- #
# The inventory: at startup, and when a certificate is announced
# --------------------------------------------------------------------------- #

def _hold(cert_dir, name, pem):
    (cert_dir / name).mkdir(parents=True, exist_ok=True)
    (cert_dir / name / 'cert.pem').write_bytes(pem)


VALID = [f'valid{i}.example.test' for i in range(3)]


@pytest.fixture
def held_log():
    """What the held-certificates sync logs, at INFO and above."""
    records = []
    handler = logging.Handler(logging.INFO)
    handler.emit = records.append
    logger = logging.getLogger('modules.core.inventory_held')
    level = logger.level
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    yield records
    logger.removeHandler(handler)
    logger.setLevel(level)


def _managed(container):
    return {r['managed_domain']: r for r in container.managers['cert_inventory'].list_all()}


def test_startup_records_such_a_certificate_and_every_other(instance, held_log):
    for name in VALID:
        _hold(instance.cert_dir, name, _pem(_certificate(name)[0]))
    for name in UNREADABLE:
        _hold(instance.cert_dir, name, _fixture(name))

    _, container = instance()

    managed = _managed(container)
    assert sorted(managed) == sorted(VALID + list(UNREADABLE))
    assert {name: managed[name]['key'] for name in UNREADABLE} == dict.fromkeys(UNREADABLE, UNKNOWN)
    assert [r.getMessage() for r in held_log] == [
        'Inventory: 5 certificate(s) CertMate holds recorded.']


def test_such_a_certificate_announced_later_is_recorded(instance):
    _hold(instance.cert_dir, VALID[0], _pem(_certificate(VALID[0])[0]))
    _, container = instance()
    assert sorted(_managed(container)) == [VALID[0]]

    _hold(instance.cert_dir, 'sm2.example.test', _fixture('sm2.example.test'))
    container.managers['events'].publish('certificate_created', {'domain': 'sm2.example.test'})

    deadline = time.time() + 10
    while time.time() < deadline and len(_managed(container)) < 2:
        time.sleep(0.05)
    managed = _managed(container)
    assert sorted(managed) == sorted([VALID[0], 'sm2.example.test'])
    assert managed['sm2.example.test']['key'] == UNKNOWN


def test_a_certificate_that_cannot_be_recorded_costs_that_certificate_alone(instance, held_log, monkeypatch):
    """The first write fails, as a locked database would make it: the sync goes on."""
    from modules.core.cert_inventory import CertInventory
    real = CertInventory.record_certificate
    failed = []

    def first_write_fails(self, certificate, **kwargs):
        if not failed:
            failed.append(kwargs.get('managed_domain'))
            raise sqlite3.OperationalError('database is locked')
        return real(self, certificate, **kwargs)

    monkeypatch.setattr(CertInventory, 'record_certificate', first_write_fails)
    for name in VALID:
        _hold(instance.cert_dir, name, _pem(_certificate(name)[0]))

    _, container = instance()

    assert len(failed) == 1 and failed[0] in VALID
    assert sorted(_managed(container)) == sorted(set(VALID) - set(failed))
    assert [(r.levelname, r.getMessage()) for r in held_log] == [
        ('WARNING', f'Inventory: could not record the certificate of {failed[0]}: database is locked'),
        ('INFO', 'Inventory: 2 certificate(s) CertMate holds recorded.'),
    ]
