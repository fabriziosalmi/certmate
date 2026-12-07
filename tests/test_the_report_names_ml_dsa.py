"""The readiness report names ML-DSA, and says which part of a certificate is classical (#1587).

Before, the probe answered 'Unknown' for an ML-DSA key and the report had no rule for an
ML-DSA signature, so an ML-DSA certificate was counted as "not known" and the report could not
tell a fully post-quantum chain from a mixed one. A certificate is quantum-safe only if its key
and the signature on it both are:

- an ML-DSA key signed by an RSA or ECDSA CA is quantum-vulnerable through the signature;
- an RSA or ECDSA key signed by an ML-DSA CA (what the client CA of #1584 issues) is
  quantum-vulnerable through the key.

Every certificate here is real: built with cryptography, read by cert_probe.parse_certificate,
stored by CertInventory, and reported from the inventory's own records.
"""
import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
from cryptography.x509.oid import NameOID

from modules.core.cert_inventory import CertInventory
from modules.core.cert_probe import parse_certificate
from modules.core.crypto_report import CLASS_ACCEPTABLE, CLASS_PQC, build_crypto_report

pytestmark = [pytest.mark.unit]

ML_DSA = {
    'ML-DSA-44': mldsa.MLDSA44PrivateKey,
    'ML-DSA-65': mldsa.MLDSA65PrivateKey,
    'ML-DSA-87': mldsa.MLDSA87PrivateKey,
}
_ML_DSA_PRIVATE = tuple(ML_DSA.values())


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _certificate(subject_key, issuer_key, subject_cn, issuer_cn):
    now = datetime.datetime.now(datetime.UTC)
    builder = (x509.CertificateBuilder()
               .subject_name(_name(subject_cn)).issuer_name(_name(issuer_cn))
               .public_key(subject_key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - datetime.timedelta(minutes=1))
               .not_valid_after(now + datetime.timedelta(days=1)))
    # ML-DSA signs the message itself and refuses a hash.
    algorithm = None if isinstance(issuer_key, _ML_DSA_PRIVATE) else hashes.SHA256()
    return builder.sign(issuer_key, algorithm).public_bytes(serialization.Encoding.PEM)


def _leaf_under(leaf_key, ca_key):
    return _certificate(leaf_key, ca_key, 'leaf.example', 'Test CA')


def _report(tmp_path, *pems):
    """The report over the inventory's records, the way GET /api/inventory/crypto-report
    builds it: each certificate parsed by the probe and stored first."""
    inventory = CertInventory(tmp_path / 'inventory')
    for pem in pems:
        inventory.record_certificate(parse_certificate(pem)['certificate'], source='probed')
    return build_crypto_report(inventory.list_all())


@pytest.mark.parametrize('name', sorted(ML_DSA))
def test_the_probe_names_the_parameter_set_and_no_size(name):
    key = ML_DSA[name].generate()

    described = parse_certificate(_certificate(key, key, 'root', 'root'))['certificate']

    assert described['key'] == {'type': name, 'size': None, 'curve': None}
    assert described['signature_algorithm'] == name


@pytest.mark.parametrize('name', sorted(ML_DSA))
def test_an_ml_dsa_leaf_under_an_ml_dsa_root_is_post_quantum(tmp_path, name):
    report = _report(tmp_path, _leaf_under(ML_DSA[name].generate(), ML_DSA[name].generate()))
    asset, = report['assets']

    assert asset['key_classification'] == CLASS_PQC
    assert asset['signature_classification'] == CLASS_PQC
    assert asset['classification'] == CLASS_PQC
    assert asset['quantum_vulnerable'] is False
    assert report['quantum_vulnerable'] == 0
    assert report['quantum_vulnerability_unknown'] == 0
    assert report['by_classification'][CLASS_PQC] == 1
    assert report['by_key_algorithm'] == {name: 1}


def test_an_ml_dsa_leaf_under_an_rsa_root_is_vulnerable_through_its_signature(tmp_path):
    report = _report(tmp_path, _leaf_under(mldsa.MLDSA65PrivateKey.generate(),
                                           rsa.generate_private_key(65537, 2048)))
    asset, = report['assets']

    assert asset['key_classification'] == CLASS_PQC
    assert asset['signature_classification'] == CLASS_ACCEPTABLE
    assert asset['classification'] == CLASS_ACCEPTABLE
    assert asset['quantum_vulnerable'] is True
    assert report['quantum_vulnerable'] == 1
    assert asset['detail'] == ('ML-DSA-65 (post-quantum), but the signature '
                               '(sha256WithRSAEncryption) is classical and quantum-vulnerable')


def test_an_ecdsa_leaf_under_an_ml_dsa_root_is_vulnerable_through_its_key(tmp_path):
    """The certificate the client CA of #1584 issues: the report names both parts."""
    report = _report(tmp_path, _leaf_under(ec.generate_private_key(ec.SECP256R1()),
                                           mldsa.MLDSA65PrivateKey.generate()))
    asset, = report['assets']

    assert asset['signature_classification'] == CLASS_PQC
    assert asset['classification'] == CLASS_ACCEPTABLE
    assert asset['quantum_vulnerable'] is True
    assert asset['detail'] == ('elliptic curve secp256r1; the signature (ML-DSA-65) is '
                               'post-quantum, the key is classical')


@pytest.mark.parametrize('signature', [None, 'SLH-DSA-SHA2-128s'])
def test_an_ml_dsa_key_with_a_signature_the_report_cannot_judge_is_not_called_safe(tmp_path,
                                                                                   signature):
    report = build_crypto_report([{'fingerprint': 'f', 'key': {'type': 'ML-DSA-65'},
                                   'signature_algorithm': signature}])
    asset, = report['assets']

    assert asset['key_classification'] == CLASS_PQC
    assert asset['quantum_vulnerable'] is None
    assert report['quantum_vulnerability_unknown'] == 1


def test_a_classical_chain_reads_as_before(tmp_path):
    report = _report(tmp_path, _leaf_under(rsa.generate_private_key(65537, 2048),
                                           rsa.generate_private_key(65537, 2048)))
    asset, = report['assets']

    assert asset['quantum_vulnerable'] is True
    assert asset['classification'] == CLASS_ACCEPTABLE
    assert asset['detail'] == 'RSA 2048-bit'


def test_the_api_reports_an_ml_dsa_chain(tmp_path, monkeypatch):
    from pathlib import Path

    from modules.factory import create_app
    module_dir = tmp_path / 'certmate' / 'modules' / 'core'
    module_dir.mkdir(parents=True)
    (module_dir / 'factory.py').write_text('# anchor\n')
    monkeypatch.setattr('modules.factory.__file__', str(module_dir / 'factory.py'))
    monkeypatch.setenv('FLASK_ENV', 'testing')
    monkeypatch.setenv('TESTING', 'true')
    application, container = create_app()
    assert Path(container.cert_dir).resolve().is_relative_to(tmp_path)
    pem = _leaf_under(mldsa.MLDSA87PrivateKey.generate(), mldsa.MLDSA87PrivateKey.generate())
    container.managers['cert_inventory'].record_certificate(
        parse_certificate(pem)['certificate'], source='probed')

    body = application.test_client().get('/api/inventory/crypto-report').get_json()

    assert body['by_classification'][CLASS_PQC] == 1
    assert body['quantum_vulnerable'] == 0
    assert body['assets'][0]['key_algorithm'] == 'ML-DSA-87'
    assert body['assets'][0]['signature_algorithm'] == 'ML-DSA-87'
