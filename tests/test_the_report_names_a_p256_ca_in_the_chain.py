"""The crypto report names a certificate whose chain has an ECDSA P-256 CA key.

Chrome's Root Program announced on 2026-12-03 that from 2027-03-15 00:00 UTC Chrome 164
and later block a TLS server certificate whose chain to a Chrome Root Store root has a
CA certificate with a P-256 key, whenever it was issued; the leaf's own key does not
count. Measured on 2026-12-06: Google Trust Services WE1 and WE2 and ZeroSSL ECC DV SSL
CA 2 are P-256, so a certificate from either CA with an ECDSA key is caught, and renewing
it from the same CA gives the same chain.

The report judged each certificate by its own key and signature only, and the probe in
the image (Python 3.12) never saw the chain a server sent, so nothing CertMate showed
could answer the question. These tests hold the three parts that now do: the chain the
probe reads on 3.12, the CA keys the inventory keeps for each certificate, and the report.
"""
import csv
import io
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from modules.core import cert_probe
from modules.core.cert_inventory import SCHEMA_VERSION, CertInventory
from modules.core.cert_probe import chain_ca_entries, parse_certificate, probe_certificate
from modules.core.crypto_report import CHROME_P256_CA_CUTOFF, build_crypto_report, report_to_csv
from modules.core.inventory_held import HeldCertificatesInInventory

pytestmark = [pytest.mark.unit]

# The roots these tests make stand for public ones, as GTS Root R4 or ISRG Root X2 would:
# the rule only reaches chains to a public root (a private CA is
# tests/test_a_private_ca_is_not_caught_by_the_p256_rule.py).
_PUBLIC_ROOTS = []


@pytest.fixture(autouse=True)
def _test_roots_are_public(monkeypatch):
    _PUBLIC_ROOTS.clear()

    def store():
        by_subject = {}
        for root in _PUBLIC_ROOTS:
            by_subject.setdefault(root.subject.public_bytes(), []).append(root)
        return {root.fingerprint(hashes.SHA256()) for root in _PUBLIC_ROOTS}, by_subject

    monkeypatch.setattr(cert_probe, '_public_roots', store)


def _cert(cn, key, issuer_cn=None, issuer_key=None, ca=False, san=None):
    now = datetime.now(UTC)
    builder = (x509.CertificateBuilder()
               .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
               .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn or cn)]))
               .public_key(key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(days=1))
               .not_valid_after(now + timedelta(days=90))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in san]),
                                        critical=False)
    return builder.sign(issuer_key or key, hashes.SHA256())


def _pem(*certs):
    return b''.join(c.public_bytes(serialization.Encoding.PEM) for c in certs)


def _chain(ca_curve, leaf_cn='example.com'):
    """root (P-384) -> intermediate (*ca_curve*) -> leaf (P-256). Returns (leaf, inter, root, leaf_key)."""
    root_key = ec.generate_private_key(ec.SECP384R1())
    inter_key = ec.generate_private_key(ca_curve)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    root = _cert('Test Root', root_key, ca=True)
    _PUBLIC_ROOTS.append(root)
    inter = _cert('Test Issuing CA', inter_key, 'Test Root', root_key, ca=True)
    leaf = _cert(leaf_cn, leaf_key, 'Test Issuing CA', inter_key, san=[leaf_cn])
    return leaf, inter, root, leaf_key


def _fp(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


# --------------------------------------------------------------------------- #
# The report
# --------------------------------------------------------------------------- #

def _record(leaf, cas):
    described = parse_certificate(leaf.public_bytes(serialization.Encoding.DER))['certificate']
    return {'fingerprint': described['fingerprint_sha256'], 'subject_cn': described['subject_cn'],
            'key': described['key'], 'signature_algorithm': described['signature_algorithm'],
            'chain_cas': cas}


def test_a_p256_intermediate_is_named_and_counted():
    leaf, inter, root, _ = _chain(ec.SECP256R1())
    report = build_crypto_report([_record(leaf, chain_ca_entries(_pem(inter, root)))])

    asset = report['assets'][0]
    assert asset['p256_ca_in_chain'] == ['Test Issuing CA']
    assert '2027-03-15' in asset['chrome_p256_ca_note']
    assert report['chrome_p256_ca'] == 1
    assert report['chrome_p256_ca_unknown'] == 0
    assert report['chrome_p256_ca_cutoff'] == CHROME_P256_CA_CUTOFF == '2027-03-15T00:00:00Z'


def test_a_p256_leaf_under_p384_cas_is_not_caught():
    """The rule is about CA keys: a P-256 leaf under P-384 CAs stays trusted."""
    leaf, inter, root, _ = _chain(ec.SECP384R1())
    report = build_crypto_report([_record(leaf, chain_ca_entries(_pem(inter, root)))])

    assert report['assets'][0]['key_curve'] == 'secp256r1'
    assert report['assets'][0]['p256_ca_in_chain'] == []
    assert report['assets'][0]['chrome_p256_ca_note'] is None
    assert report['chrome_p256_ca'] == 0


def test_a_p256_root_is_caught_too():
    root_key = ec.generate_private_key(ec.SECP256R1())
    root = _cert('P-256 Root', root_key, ca=True)
    _PUBLIC_ROOTS.append(root)
    leaf = _cert('example.com', ec.generate_private_key(ec.SECP384R1()), 'P-256 Root', root_key)
    report = build_crypto_report([_record(leaf, chain_ca_entries(_pem(root)))])

    assert report['assets'][0]['p256_ca_in_chain'] == ['P-256 Root']


def test_a_certificate_with_no_chain_seen_is_not_known_rather_than_fine():
    leaf, *_ = _chain(ec.SECP256R1())
    report = build_crypto_report([_record(leaf, None)])

    assert report['assets'][0]['p256_ca_in_chain'] is None
    assert report['chrome_p256_ca'] == 0
    assert report['chrome_p256_ca_unknown'] == 1


def test_the_csv_says_which_of_the_three_answers_it_is():
    caught, inter, root, _ = _chain(ec.SECP256R1(), 'caught.example')
    fine, inter384, root384, _ = _chain(ec.SECP384R1(), 'fine.example')
    unseen, *_ = _chain(ec.SECP256R1(), 'unseen.example')
    report = build_crypto_report([
        _record(caught, chain_ca_entries(_pem(inter, root))),
        _record(fine, chain_ca_entries(_pem(inter384, root384))),
        _record(unseen, None),
    ])
    rows = {r['subject_cn']: r['p256_ca_in_chain'] for r in csv.DictReader(io.StringIO(report_to_csv(report)))}

    assert rows == {'caught.example': 'Test Issuing CA', 'fine.example': 'none',
                    'unseen.example': 'no chain seen'}


# --------------------------------------------------------------------------- #
# The PEM bundle and the inventory
# --------------------------------------------------------------------------- #

def test_the_leaf_in_a_fullchain_is_not_counted_as_a_ca():
    leaf, inter, root, _ = _chain(ec.SECP256R1())
    entries = chain_ca_entries(_pem(leaf, inter, root), _fp(leaf))

    assert [e['subject_cn'] for e in entries] == ['Test Issuing CA', 'Test Root']
    assert entries[0]['key'] == {'type': 'ECDSA', 'size': 256, 'curve': 'secp256r1'}
    assert chain_ca_entries(b'not a pem') == []


def test_a_v5_inventory_gains_the_chain_columns(tmp_path):
    CertInventory(tmp_path)
    db = tmp_path / 'inventory' / 'inventory.db'
    with sqlite3.connect(db) as conn:
        conn.execute('ALTER TABLE certificates DROP COLUMN chain_cas')
        conn.execute('ALTER TABLE certificates DROP COLUMN chain_seen_at')
        conn.execute('PRAGMA user_version = 5')

    CertInventory(tmp_path)

    with sqlite3.connect(db) as conn:
        columns = {r[1] for r in conn.execute('PRAGMA table_info(certificates)')}
        assert conn.execute('PRAGMA user_version').fetchone()[0] == SCHEMA_VERSION == 6
    assert {'chain_cas', 'chain_seen_at'} <= columns


def test_a_leaf_alone_does_not_erase_the_chain_already_known(tmp_path):
    inventory = CertInventory(tmp_path)
    leaf, inter, root, _ = _chain(ec.SECP256R1())
    described = parse_certificate(leaf.public_bytes(serialization.Encoding.DER))['certificate']
    fingerprint = inventory.record_certificate(described, source='issued', managed=True)

    assert inventory.record_chain(fingerprint, chain_ca_entries(_pem(inter, root))) is True
    assert inventory.record_chain(fingerprint, []) is False

    [record] = inventory.list_all()
    assert [e['subject_cn'] for e in record['chain_cas']] == ['Test Issuing CA', 'Test Root']


@pytest.mark.parametrize('stored', ['{not json', '{"a": 1}', '[]'], ids=['unreadable', 'not-a-list', 'empty'])
def test_a_stored_chain_that_is_not_a_list_of_cas_reads_as_no_chain_seen(tmp_path, stored):
    """A row written by hand or cut short is a chain nobody saw: the report says it does
    not know, rather than failing or calling the certificate clean."""
    inventory = CertInventory(tmp_path)
    leaf, _, _, _ = _chain(ec.SECP256R1())
    described = parse_certificate(leaf.public_bytes(serialization.Encoding.DER))['certificate']
    fingerprint = inventory.record_certificate(described, source='issued', managed=True)
    with sqlite3.connect(tmp_path / 'inventory' / 'inventory.db') as conn:
        conn.execute('UPDATE certificates SET chain_cas = ? WHERE fingerprint = ?', (stored, fingerprint))

    [record] = inventory.list_all()
    assert record['chain_cas'] is None
    report = build_crypto_report([record])
    assert report['chrome_p256_ca'] == 0 and report['chrome_p256_ca_unknown'] == 1


def test_a_probe_result_keeps_the_cas_above_the_leaf_and_only_when_the_chain_was_read(tmp_path):
    inventory = CertInventory(tmp_path)
    leaf, inter, _root, _ = _chain(ec.SECP256R1())
    served = [cert_probe._chain_entry(c) for c in (leaf, inter)]
    described = parse_certificate(leaf.public_bytes(serialization.Encoding.DER))['certificate']
    result = {'status': 'ok', 'host': 'example.com', 'port': 443, 'certificate': described,
              'chain': served, 'chain_available': False}

    inventory.record_probe_result(result)
    assert inventory.list_all()[0]['chain_cas'] is None

    inventory.record_probe_result(dict(result, chain_available=True))
    assert [e['subject_cn'] for e in inventory.list_all()[0]['chain_cas']] == ['Test Issuing CA']


class _Certificates:
    def __init__(self, cert_dir):
        self.cert_dir = Path(cert_dir)

    def held_certificate_sources(self):
        return {}


@pytest.mark.parametrize('bundle', ['chain.pem', 'fullchain.pem'])
def test_a_held_certificate_records_the_cas_of_its_chain_file(tmp_path, bundle):
    leaf, inter, _root, _ = _chain(ec.SECP256R1())
    directory = tmp_path / 'certs' / 'example.com'
    directory.mkdir(parents=True)
    (directory / 'cert.pem').write_bytes(_pem(leaf))
    (directory / bundle).write_bytes(_pem(inter) if bundle == 'chain.pem' else _pem(leaf, inter))
    inventory = CertInventory(tmp_path / 'data')

    HeldCertificatesInInventory(inventory, _Certificates(tmp_path / 'certs')).record_all()

    [record] = inventory.list_all()
    assert record['managed'] is True
    assert build_crypto_report([record])['assets'][0]['p256_ca_in_chain'] == ['Test Issuing CA']


# --------------------------------------------------------------------------- #
# The probe reads the served chain on the image's interpreter
# --------------------------------------------------------------------------- #

def test_the_probe_reads_the_served_chain_and_its_ca_keys(tmp_path):
    """On every supported interpreter, the image's 3.12 included: 3.13 has the public
    getter, 3.10 to 3.12 the socket's private one. Before, 3.12 saw the leaf alone."""
    import socket
    import ssl
    import threading

    leaf, inter, _root, leaf_key = _chain(ec.SECP256R1(), 'localhost')
    (tmp_path / 'chain.pem').write_bytes(_pem(leaf, inter))
    (tmp_path / 'key.pem').write_bytes(leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(tmp_path / 'chain.pem'), str(tmp_path / 'key.pem'))
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)

    def serve():
        conn, _ = listener.accept()
        try:
            with context.wrap_socket(conn, server_side=True) as tls:
                tls.recv(16)
        except (OSError, ssl.SSLError):
            pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        result = probe_certificate('127.0.0.1', port=listener.getsockname()[1],
                                   allow_private=True, server_name='localhost')
    finally:
        listener.close()

    assert result['status'] == 'ok'
    assert result['chain_available'] is True
    assert [e['subject_cn'] for e in result['chain']] == ['localhost', 'Test Issuing CA']
    assert result['chain'][1]['key']['curve'] == 'secp256r1'


def test_an_rsa_ca_is_not_mistaken_for_p256():
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root = _cert('RSA Root', root_key, ca=True)
    leaf = _cert('example.com', ec.generate_private_key(ec.SECP256R1()), 'RSA Root', root_key)
    report = build_crypto_report([_record(leaf, chain_ca_entries(_pem(root)))])

    assert report['assets'][0]['p256_ca_in_chain'] == []
