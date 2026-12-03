"""The certificate list and detail report the leaf's public key algorithm (#1578)."""
import datetime
import json

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from tests.contract_support import build_app
from tests.tls_support import pem

pytestmark = [pytest.mark.unit]


def _write_leaf(certs, domain, key, issuer_key, recorded_key_type):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Test Issuer')])
    now = datetime.datetime.now(datetime.UTC)
    leaf = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .sign(issuer_key, hashes.SHA256()))
    directory = certs / domain
    directory.mkdir()
    (directory / 'cert.pem').write_bytes(pem(leaf))
    (directory / 'metadata.json').write_text(
        json.dumps({'key_type': recorded_key_type}), encoding='utf-8')


def test_the_list_and_detail_report_the_current_leaf_key_algorithm():
    app, token = build_app()
    managers = app.extensions['certmate_container'].managers
    certs = managers['certificates'].cert_dir
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    # Both the issuer signature and the recorded key preference disagree with
    # the leaf key. This also covers a certificate without a local private key.
    _write_leaf(certs, 'rsa.example.com', rsa_key, ec_key, 'ecdsa')
    _write_leaf(certs, 'ec.example.com', ec_key, rsa_key, 'rsa')
    _write_leaf(certs, 'ed.example.com', ed25519.Ed25519PrivateKey.generate(), rsa_key, 'rsa')

    torn = certs / 'torn.example.com'
    torn.mkdir()
    (torn / 'cert.pem').write_bytes(b'not a certificate')
    settings = managers['settings']
    current = settings.load_settings()
    current['domains'] = [{'domain': 'pending.example.com'}]
    settings.save_settings(current)

    client = app.test_client()
    headers = {'Authorization': f'Bearer {token}'}
    listing = client.get('/api/certificates', headers=headers)
    assert listing.status_code == 200, listing.get_json()
    rows = {row['domain']: row for row in listing.get_json()}
    for domain, algorithm in {
        'rsa.example.com': 'RSA',
        'ec.example.com': 'ECDSA',
        'ed.example.com': 'Ed25519',
    }.items():
        assert rows[domain]['public_key_algorithm'] == algorithm
        detail = client.get(f'/api/certificates/{domain}', headers=headers)
        assert detail.status_code == 200, detail.get_json()
        assert detail.get_json()['public_key_algorithm'] == algorithm

    assert rows['torn.example.com']['public_key_algorithm'] is None
    assert rows['pending.example.com']['public_key_algorithm'] is None
