"""A client certificate can carry an ML-DSA key brought by a CSR, and its record names it (#1585).

The device makes the ML-DSA key and sends a CSR; CertMate never sees the private key. Measured
on main before this change: the CSR was already accepted and signed, by an ML-DSA and by an
RSA client CA, with digitalSignature only, but the record's key_type, key_size and
elliptic_curve were all null. Now key_type names the parameter set.

CertMate does not generate an ML-DSA key: PKCS#12 refuses one (cryptography 50.0.2 and 51.0.1),
and the .pfx download is how a generated key reaches most clients. So a create request that
asks CertMate for an ML-DSA key is still refused, and the .pfx download of a CSR-issued
certificate says why there is none instead of "not found".

The mTLS handshake with such a leaf is scripts/check_ml_dsa_client_ca.py, run in the image by
ci.yml and here by tests/test_the_client_ca_can_have_an_ml_dsa_root.py.
"""
from unittest.mock import MagicMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.x509.oid import NameOID
from flask import Flask
from flask_restx import Api, Namespace
from werkzeug.exceptions import BadRequest

from modules.api.client_certificates import (
    _client_cert_key_shape,
    create_client_certificate_resources,
)
from modules.core.client_certificates import ClientCertificateManager
from modules.core.private_ca import PrivateCAGenerator

pytestmark = [pytest.mark.unit]

ML_DSA = {
    'ml-dsa-44': (mldsa.MLDSA44PrivateKey, '2.16.840.1.101.3.4.3.17'),
    'ml-dsa-65': (mldsa.MLDSA65PrivateKey, '2.16.840.1.101.3.4.3.18'),
    'ml-dsa-87': (mldsa.MLDSA87PrivateKey, '2.16.840.1.101.3.4.3.19'),
}


def _manager(tmp_path, ca_algorithm):
    ca = PrivateCAGenerator(tmp_path / 'ca', key_algorithm=ca_algorithm)
    assert ca.initialize()
    return ClientCertificateManager(tmp_path / 'clients', ca)


def _csr(key, cn='pq-device'):
    return (x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .sign(key, None).public_bytes(serialization.Encoding.PEM))


def _issue(manager, key):
    ok, error, data = manager.create_client_certificate(
        common_name='pq-device', generate_key=False, csr_pem=_csr(key), days_valid=30)
    assert ok, error
    return data


def _certificate(manager, identifier):
    crt, = manager.client_certs_dir.glob(f'*/{identifier}/{identifier}.crt')
    return x509.load_pem_x509_certificate(crt.read_bytes())


@pytest.mark.parametrize('ca_algorithm', ['ml-dsa-65', 'rsa-4096', 'ecdsa-p384'])
@pytest.mark.parametrize('name', sorted(ML_DSA))
def test_the_record_names_the_ml_dsa_key_of_a_csr(tmp_path, name, ca_algorithm):
    manager = _manager(tmp_path, ca_algorithm)
    key = ML_DSA[name][0].generate()

    data = _issue(manager, key)
    metadata = manager.get_certificate_metadata(data['identifier'])
    leaf = _certificate(manager, data['identifier'])

    assert (metadata['key_type'], metadata['key_size'], metadata['elliptic_curve']) == (name, None, None)
    assert metadata['key_usage'] == ['digitalSignature']
    assert metadata['csr_required'] is True
    assert leaf.public_key() == key.public_key()
    leaf.verify_directly_issued_by(manager.private_ca.get_ca_certificate())


def test_under_an_ml_dsa_ca_both_signatures_are_ml_dsa(tmp_path):
    manager = _manager(tmp_path, 'ml-dsa-87')
    leaf = _certificate(manager, _issue(manager, mldsa.MLDSA65PrivateKey.generate())['identifier'])

    assert leaf.signature_algorithm_oid.dotted_string == ML_DSA['ml-dsa-87'][1]
    assert isinstance(leaf.public_key(), mldsa.MLDSA65PublicKey)


def test_the_listing_names_the_key_too(tmp_path):
    manager = _manager(tmp_path, 'ml-dsa-65')
    identifier = _issue(manager, mldsa.MLDSA44PrivateKey.generate())['identifier']

    listed, = [c for c in manager.list_client_certificates() if c['identifier'] == identifier]

    assert listed['key_type'] == 'ml-dsa-44'


def test_an_ml_dsa_csr_certificate_is_not_renewed_with_a_generated_key(tmp_path):
    """The #422 rule holds for it: the key is the device's, so a renewal is refused before
    any key is generated, and the ML-DSA name never reaches key generation."""
    manager = _manager(tmp_path, 'ml-dsa-65')
    identifier = _issue(manager, mldsa.MLDSA65PrivateKey.generate())['identifier']

    ok, error, _ = manager.renew_certificate(identifier)

    assert not ok
    assert 'issued from a client-supplied CSR' in error
    assert len(list(manager.client_certs_dir.glob('*/*/*.crt'))) == 1


@pytest.mark.parametrize('name', sorted(ML_DSA))
def test_certmate_is_not_asked_to_generate_an_ml_dsa_key(name):
    with pytest.raises(BadRequest):
        _client_cert_key_shape({'key_type': name}, {}, True)


def _download_app(tmp_path, manager):
    auth = MagicMock()
    auth.require_role = MagicMock(side_effect=lambda _role: (lambda fn: fn))
    settings = MagicMock()
    settings.load_settings.return_value = {'pfx_password': 'pfx-pw'}
    app = Flask(__name__)
    app.config['TESTING'] = True
    api = Api(app, prefix='/api')
    resources = create_client_certificate_resources(api, {
        'client_certificates': manager, 'auth': auth, 'settings': settings,
        'ocsp': MagicMock(), 'crl': MagicMock()})
    namespace = Namespace('client-certs', description='cc')
    api.add_namespace(namespace)
    namespace.add_resource(resources['ClientCertificateDownload'],
                           '/<string:identifier>/download/<string:file_type>')

    @app.before_request
    def _operator():
        from flask import request
        request.current_user = {'username': 'op', 'role': 'operator', 'allowed_domains': None}
    return app.test_client()


def test_the_pfx_of_a_csr_certificate_says_certmate_holds_no_key(tmp_path):
    manager = _manager(tmp_path, 'ml-dsa-65')
    identifier = _issue(manager, mldsa.MLDSA65PrivateKey.generate())['identifier']
    client = _download_app(tmp_path, manager)

    answer = client.get(f'/api/client-certs/{identifier}/download/pfx')

    assert answer.status_code == 404
    assert answer.get_json()['message'] == (
        f'{identifier} was issued from a CSR: CertMate does not hold its private key, '
        'so it cannot build a PKCS#12 for it')
    assert client.get(f'/api/client-certs/{identifier}/download/key').status_code == 404
    assert client.get(f'/api/client-certs/{identifier}/download/crt').status_code == 200


def test_an_unknown_certificate_is_still_not_found(tmp_path):
    client = _download_app(tmp_path, _manager(tmp_path, 'rsa-4096'))

    answer = client.get('/api/client-certs/nobody-00000000/download/pfx')

    assert answer.status_code == 404
    assert answer.get_json()['message'] == 'Client certificate not found: nobody-00000000'


def test_the_image_check_issues_an_ml_dsa_leaf_from_a_csr():
    from pathlib import Path
    script = (Path(__file__).resolve().parent.parent / 'scripts' / 'check_ml_dsa_client_ca.py').read_text()

    assert 'generate_key=False' in script
    assert "('ml-dsa-client', 'ML-DSA-65 client key from a CSR')" in script

