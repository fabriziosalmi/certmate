"""The certificate list and detail say each certificate's key as the crypto report reads it (#1578).

The key is read by the inventory's reader (cert_probe) and classed by the crypto
report's rule (crypto_report), not by a table of its own, so the list and the
report cannot disagree about a certificate. These tests record the same
certificates in the inventory and hold the two answers equal, then pin the
cases that have no certificate to read, on both paths that answer them.
"""
import base64
import datetime
import json

import pytest
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, rsa
from cryptography.x509.oid import NameOID

from tests.contract_support import build_app
from tests.tls_support import pem

pytestmark = [pytest.mark.unit]

KEY_FIELDS = ('key_algorithm', 'key_size', 'key_curve', 'key_classification', 'key_detail')
NO_KEY = dict.fromkeys(KEY_FIELDS)

# The two weak keys are fixed public keys, not generated ones: a certificate
# holds only the public half, so the suite never has to create a weak key.
RSA_1024_PUBLIC = b"""-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDSd/y6CGMLFgiPsgzkhFVVG3is
sZN11Wl+LhRC1oXnD9W3D95UZgiXw97RN1Vv2KDiUfRZnB+FQIKa0TJyGqP2Kjnc
hwjOHSUotpkmsAdLznRN8nuR6ObmFIOIp7qtcS7ciCHCC0gmFRKSsuJxGdPa75Je
ZZGA0n8MEv1C+zBIiwIDAQAB
-----END PUBLIC KEY-----
"""
P224_PUBLIC = b"""-----BEGIN PUBLIC KEY-----
ME4wEAYHKoZIzj0CAQYFK4EEACEDOgAEwAOIFZzNEc1jnf6CRBU8SdOM4BbQlunt
fTqU58f4d20e+hC20oISme1UA6cDuwqfZwK8kYaBe78=
-----END PUBLIC KEY-----
"""

# The public key of each leaf certificate and what the list must say about it.
CASES = {
    'rsa2048.example.com': (lambda: rsa.generate_private_key(65537, 2048).public_key(),
                            ('RSA', 2048, None, 'acceptable', 'RSA 2048-bit')),
    'rsa1024.example.com': (lambda: serialization.load_pem_public_key(RSA_1024_PUBLIC),
                            ('RSA', 1024, None, 'weak', 'RSA 1024-bit is below 2048-bit')),
    'p256.example.com': (lambda: ec.generate_private_key(ec.SECP256R1()).public_key(),
                         ('ECDSA', 256, 'secp256r1', 'acceptable', 'elliptic curve secp256r1')),
    'p224.example.com': (lambda: serialization.load_pem_public_key(P224_PUBLIC),
                         ('ECDSA', 224, 'secp224r1', 'weak', 'elliptic curve secp224r1 below P-256')),
    'ed25519.example.com': (lambda: ed25519.Ed25519PrivateKey.generate().public_key(),
                            ('Ed25519', 256, None, 'modern', 'Ed25519')),
    'mldsa65.example.com': (lambda: mldsa.MLDSA65PrivateKey.generate().public_key(),
                            ('ML-DSA-65', None, None, 'pqc', 'ML-DSA-65 (post-quantum)')),
}

# id-ecPublicKey (1.2.840.10045.2.1), and an arc beside it no algorithm has.
EC_PUBLIC_KEY_OID = bytes.fromhex('06072a8648ce3d0201')
UNASSIGNED_OID = bytes.fromhex('06072a8648ce3d0263')


def _leaf(domain, public_key, issuer_key):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Test Issuer')])
    now = datetime.datetime.now(datetime.UTC)
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
            .public_key(public_key).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .sign(issuer_key, hashes.SHA256()))


def _store(certs, domain, cert_pem, recorded_key_type):
    directory = certs / domain
    directory.mkdir()
    (directory / 'cert.pem').write_bytes(cert_pem)
    (directory / 'metadata.json').write_text(
        json.dumps({'key_type': recorded_key_type}), encoding='utf-8')


def _unloadable_key_pem(issuer_key):
    """A certificate that parses and whose key cryptography cannot load: an ECDSA
    leaf with its key algorithm OID moved to an unassigned arc. The signature is
    RSA, so the OID occurs once, in the SubjectPublicKeyInfo."""
    leaf = _leaf('unloadable.example.com', ec.generate_private_key(ec.SECP256R1()).public_key(), issuer_key)
    der = leaf.public_bytes(serialization.Encoding.DER)
    assert der.count(EC_PUBLIC_KEY_OID) == 1
    der = der.replace(EC_PUBLIC_KEY_OID, UNASSIGNED_OID)
    with pytest.raises(UnsupportedAlgorithm):
        x509.load_der_x509_certificate(der).public_key()
    body = base64.encodebytes(der).replace(b'\n', b'')
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return b'-----BEGIN CERTIFICATE-----\n' + b'\n'.join(lines) + b'\n-----END CERTIFICATE-----\n'


@pytest.fixture(scope='module')
def world():
    app, token = build_app()
    managers = app.extensions['certmate_container'].managers
    certs = managers['certificates'].cert_dir
    rsa_issuer = rsa.generate_private_key(65537, 2048)
    ec_issuer = ec.generate_private_key(ec.SECP384R1())
    for domain, (make_public_key, expected) in CASES.items():
        # The issuer's signature and the recorded key preference both disagree
        # with the leaf key: neither is what is reported. No private key is beside
        # any of them, which does not stop the key being read.
        rsa_leaf = expected[0] == 'RSA'
        leaf = _leaf(domain, make_public_key(), ec_issuer if rsa_leaf else rsa_issuer)
        _store(certs, domain, pem(leaf), 'ecdsa' if rsa_leaf else 'rsa')
    _store(certs, 'unloadable.example.com', _unloadable_key_pem(rsa_issuer), 'ecdsa')

    _store(certs, 'torn.example.com', b'not a certificate', 'rsa')
    (certs / 'empty.example.com').mkdir()
    settings = managers['settings']
    current = settings.load_settings()
    current['domains'] = [{'domain': 'pending.example.com'}]
    settings.save_settings(current)

    client = app.test_client()
    headers = {'Authorization': f'Bearer {token}'}
    listing = client.get('/api/certificates', headers=headers)
    assert listing.status_code == 200, listing.get_json()

    for domain in CASES:
        assert managers['inventory_held'].record(domain), domain
    report = client.get('/api/inventory/crypto-report', headers=headers)
    assert report.status_code == 200, report.get_json()

    def detail(domain):
        answer = client.get(f'/api/certificates/{domain}', headers=headers)
        assert answer.status_code == 200, answer.get_json()
        return answer.get_json()

    return {
        'rows': {row['domain']: row for row in listing.get_json()},
        'assets': {asset['name']: asset for asset in report.get_json()['assets']},
        'detail': detail,
    }


def _key(answer):
    missing = [field for field in KEY_FIELDS if field not in answer]
    assert not missing, f'the answer has no {missing}'
    return tuple(answer[field] for field in KEY_FIELDS)


@pytest.mark.parametrize('domain', list(CASES))
def test_the_list_and_the_detail_say_the_leaf_key_and_its_class(world, domain):
    expected = CASES[domain][1]
    assert _key(world['rows'][domain]) == expected
    assert _key(world['detail'](domain)) == expected


@pytest.mark.parametrize('domain', list(CASES))
def test_the_class_is_the_one_the_crypto_report_gives_the_same_certificate(world, domain):
    """The point of reading the key with the report's reader and rule: the list
    and the report say the same of one certificate."""
    row, asset = world['rows'][domain], world['assets'][domain]
    assert (row['key_algorithm'], row['key_size'], row['key_curve'], row['key_classification']) == (
        asset['key_algorithm'], asset['key_size'], asset['key_curve'], asset['key_classification'])


def test_a_key_that_cannot_be_loaded_is_unknown_and_the_certificate_is_still_read(world):
    """cryptography raises on a key algorithm it does not know. That is not a
    certificate that cannot be parsed: its expiry is still there."""
    for answer in (world['rows']['unloadable.example.com'], world['detail']('unloadable.example.com')):
        assert _key(answer) == ('Unknown', None, None, 'unknown', 'Unknown')
        assert answer['expires_at'] is not None and answer['expired'] is False


def test_with_no_certificate_to_read_every_key_field_is_null(world):
    """The list is marshalled, which writes null for a field the code leaves out,
    so the detail, which is not, is what pins each branch: a certificate that does
    not parse, and a directory with no certificate in it."""
    rows = world['rows']
    assert _key(rows['torn.example.com']) == tuple(NO_KEY.values())
    assert _key(rows['pending.example.com']) == tuple(NO_KEY.values())
    torn = world['detail']('torn.example.com')
    assert torn['exists'] is True and torn['expires_at'] is None
    assert _key(torn) == tuple(NO_KEY.values())
    empty = world['detail']('empty.example.com')
    assert empty['exists'] is False
    assert _key(empty) == tuple(NO_KEY.values())
