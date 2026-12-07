"""A P-256 CA under a private root is not counted by Chrome's P-256 CA rule.

The rule reaches a chain to a root in the Chrome Root Store, and a private CA's root
is not there. The report counted every chain with a P-256 CA key: measured on
2026-12-07 on the e2e bench, whose step-ca root and intermediate are P-256, it counted
22 of 22 certificates as caught, all from that private CA, while its own note said a
private CA is not affected.

Each CA certificate in a chain now says whether it is a public root or is signed by
one, checked against Mozilla's root store (certifi), which holds nearly the same roots
as Chrome's. A chain with none of them leads to a private root: its P-256 CA is still
named, counted apart in chrome_p256_ca_private, and not in chrome_p256_ca.

The two chains in tests/fixtures/chains are real, taken on 2026-12-07 (CA certificates
only, no key; .txt because .gitignore keeps every *.pem out): Let's Encrypt
YE1 as issued to p256-test.certmate.org, and the chain certmate.org served (GTS WE1).
If certifi ever drops ISRG Root X2 or GTS Root R4, those two tests say so.
"""
import csv
import io
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from modules.core import cert_probe
from modules.core.cert_probe import chain_ca_entries, parse_certificate
from modules.core.crypto_report import (
    CHROME_P256_CA_NOTE,
    CHROME_P256_PRIVATE_NOTE,
    build_crypto_report,
    report_to_csv,
)

pytestmark = [pytest.mark.unit]

CHAINS = Path(__file__).parent / 'fixtures' / 'chains'


def _cert(subject, key, issuer=None, issuer_key=None, ca=True):
    now = datetime.now(UTC)
    return (x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer or subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=90))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .sign(issuer_key or key, hashes.SHA256()))


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _pem(*certs):
    return b''.join(c.public_bytes(serialization.Encoding.PEM) for c in certs)


def _private_chain():
    """A step-ca-like private CA: root and intermediate both P-256, leaf P-384."""
    root_key = ec.generate_private_key(ec.SECP256R1())
    inter_key = ec.generate_private_key(ec.SECP256R1())
    root = _cert(_name('E2E Root CA'), root_key)
    inter = _cert(_name('E2E Intermediate CA'), inter_key, _name('E2E Root CA'), root_key)
    leaf = _cert(_name('p256-video.internal'), ec.generate_private_key(ec.SECP384R1()),
                 _name('E2E Intermediate CA'), inter_key, ca=False)
    return leaf, inter, root


def _record(leaf, cas, **extra):
    described = parse_certificate(leaf.public_bytes(serialization.Encoding.DER))['certificate']
    return {'fingerprint': described['fingerprint_sha256'], 'subject_cn': described['subject_cn'],
            'key': described['key'], 'signature_algorithm': described['signature_algorithm'],
            'chain_cas': cas, **extra}


# --------------------------------------------------------------------------- #
# The chain entries, against the real root store
# --------------------------------------------------------------------------- #

def test_a_private_chain_has_no_ca_under_a_public_root():
    _leaf, inter, root = _private_chain()
    entries = chain_ca_entries(_pem(inter, root))

    assert [e['under_public_root'] for e in entries] == [False, False]


def test_the_lets_encrypt_chain_leads_to_a_public_root():
    entries = chain_ca_entries((CHAINS / 'letsencrypt-ye1-chain.txt').read_bytes())

    assert [e['subject_cn'] for e in entries] == ['YE1', 'Root YE', 'ISRG Root X2']
    assert [e['key']['curve'] for e in entries] == ['secp384r1'] * 3
    # Root YE is signed by ISRG Root X2, which is in the store.
    assert any(e['under_public_root'] for e in entries)


def test_the_chain_certmate_org_served_leads_to_a_public_root():
    entries = chain_ca_entries((CHAINS / 'gts-we1-served-chain.txt').read_bytes())

    assert entries[0]['subject_cn'] == 'WE1'
    assert entries[0]['key']['curve'] == 'secp256r1'
    # WE1 is signed by GTS Root R4, which is in the store.
    assert entries[0]['under_public_root'] is True


def test_a_private_root_named_like_a_public_one_is_not_taken_for_it():
    """The name alone is not enough: the signature is checked against the public root's key."""
    _fingerprints, by_subject = cert_probe._public_roots()
    real = next(iter(by_subject.values()))[0]
    fake_key = ec.generate_private_key(ec.SECP384R1())
    fake_root = _cert(real.subject, fake_key)
    inter = _cert(_name('Look-alike Issuing CA'), ec.generate_private_key(ec.SECP256R1()),
                  real.subject, fake_key)

    assert [e['under_public_root'] for e in chain_ca_entries(_pem(inter, fake_root))] == [False, False]
    assert chain_ca_entries(_pem(real))[0]['under_public_root'] is True


def test_every_root_of_the_bundle_is_loaded():
    import certifi
    bundle = Path(certifi.where()).read_bytes()
    fingerprints, _ = cert_probe._public_roots()

    assert len(fingerprints) == bundle.count(b'-----BEGIN CERTIFICATE-----')


# --------------------------------------------------------------------------- #
# The report
# --------------------------------------------------------------------------- #

def test_a_private_p256_chain_is_named_but_not_caught():
    leaf, inter, root = _private_chain()
    report = build_crypto_report([_record(leaf, chain_ca_entries(_pem(inter, root)))])
    asset = report['assets'][0]

    assert asset['p256_ca_in_chain'] == ['E2E Intermediate CA', 'E2E Root CA']
    assert asset['p256_ca_private'] is True
    assert asset['chrome_p256_ca_note'] == CHROME_P256_PRIVATE_NOTE
    assert report['chrome_p256_ca'] == 0
    assert report['chrome_p256_ca_private'] == 1
    assert report['chrome_p256_ca_unknown'] == 0


def test_a_public_p256_chain_is_still_caught():
    cas = chain_ca_entries((CHAINS / 'gts-we1-served-chain.txt').read_bytes())
    leaf, *_ = _private_chain()
    report = build_crypto_report([_record(leaf, cas)])

    assert report['assets'][0]['p256_ca_in_chain'] == ['WE1']
    assert report['assets'][0]['p256_ca_private'] is False
    assert report['assets'][0]['chrome_p256_ca_note'] == CHROME_P256_CA_NOTE
    assert report['chrome_p256_ca'] == 1
    assert report['chrome_p256_ca_private'] == 0


def test_a_chain_recorded_before_the_check_is_still_counted_as_caught():
    """No under_public_root: it is not called private until it is seen again."""
    leaf, inter, root = _private_chain()
    cas = chain_ca_entries(_pem(inter, root))
    for entry in cas:
        del entry['under_public_root']
    report = build_crypto_report([_record(leaf, cas)])

    assert report['chrome_p256_ca'] == 1
    assert report['chrome_p256_ca_private'] == 0


def test_with_no_root_store_a_p256_chain_is_counted_as_caught(monkeypatch):
    monkeypatch.setattr(cert_probe, '_public_roots', lambda: None)
    leaf, inter, root = _private_chain()
    cas = chain_ca_entries(_pem(inter, root))
    report = build_crypto_report([_record(leaf, cas)])

    assert [e['under_public_root'] for e in cas] == [None, None]
    assert report['chrome_p256_ca'] == 1
    assert report['chrome_p256_ca_private'] == 0


def test_the_csv_says_a_private_ca_is_not_affected():
    leaf, inter, root = _private_chain()
    report = build_crypto_report([_record(leaf, chain_ca_entries(_pem(inter, root)))])
    row = next(csv.DictReader(io.StringIO(report_to_csv(report))))

    assert row['p256_ca_in_chain'] == 'E2E Intermediate CA; E2E Root CA (private CA, not affected)'
