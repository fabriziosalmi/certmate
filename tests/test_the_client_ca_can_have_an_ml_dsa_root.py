"""The client CA can be created with an ML-DSA root, and signs its leaves and its CRL with it (#1584).

ML-DSA (FIPS 204, RFC 9881) is chosen like the ECDSA keys of #1421: only when a CA is created,
from CERTMATE_CLIENT_CA_KEY_ALGORITHM or the reset's key_algorithm, never by default. Three
things differ from RSA and ECDSA, and each has a test here:

- ML-DSA signs the message itself: the signing call takes no hash, and refuses one.
- An ML-DSA private key has no traditional (PKCS#1-style) PEM form, so it is written as PKCS#8;
  RSA and EC keys keep the form they were always written in.
- An ML-DSA key has no size in bits, so the metadata's key_size is None and the parameter set
  is in key_algorithm.

Whether a TLS stack verifies the chain is measured too: here when the local OpenSSL knows
ML-DSA (3.5 or later), and always inside the built image (scripts/check_ml_dsa_client_ca.py,
run by ci.yml).
"""
import json
import shutil
import ssl
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import mldsa

from modules.core.csr_handler import CSRHandler
from modules.core.private_ca import PrivateCAGenerator, client_ca_key_algorithm_from_environment

pytestmark = [pytest.mark.unit]

REPO = Path(__file__).resolve().parent.parent

# KEY_ALGORITHMS name, public key class, signature OID (RFC 9881).
ML_DSA = [
    ('ml-dsa-44', mldsa.MLDSA44PublicKey, '2.16.840.1.101.3.4.3.17'),
    ('ml-dsa-65', mldsa.MLDSA65PublicKey, '2.16.840.1.101.3.4.3.18'),
    ('ml-dsa-87', mldsa.MLDSA87PublicKey, '2.16.840.1.101.3.4.3.19'),
]


def _ca(directory, **kw):
    ca = PrivateCAGenerator(directory, **kw)
    assert ca.initialize()
    return ca


def _leaf(ca, **csr_options):
    csr_pem, _, error = CSRHandler.create_csr('leaf.example', **csr_options)
    assert error is None
    leaf = ca.sign_certificate_request(x509.load_pem_x509_csr(csr_pem), days_valid=30)
    return leaf if isinstance(leaf, x509.Certificate) else x509.load_pem_x509_certificate(leaf)


@pytest.mark.parametrize('name,public_class,oid', ML_DSA)
def test_an_ml_dsa_ca_signs_its_root_its_leaves_and_its_crl(tmp_path, name, public_class, oid):
    ca = _ca(tmp_path / 'ca', key_algorithm=name)
    root = ca.get_ca_certificate()

    assert isinstance(root.public_key(), public_class)
    assert root.signature_algorithm_oid.dotted_string == oid
    assert root.signature_hash_algorithm is None
    root.verify_directly_issued_by(root)

    for options in ({}, {'key_type': 'ecdsa', 'elliptic_curve': 'secp384r1'}):
        leaf = _leaf(ca, **options)
        leaf.verify_directly_issued_by(root)
        assert leaf.signature_algorithm_oid.dotted_string == oid

    crl = x509.load_pem_x509_crl(ca.generate_crl([]))
    assert crl.is_signature_valid(root.public_key())
    assert crl.signature_algorithm_oid.dotted_string == oid


@pytest.mark.parametrize('name,public_class,oid', ML_DSA)
def test_the_metadata_names_the_parameter_set_and_no_key_size(tmp_path, name, public_class, oid):
    ca = _ca(tmp_path / 'ca', key_algorithm=name)
    metadata = json.loads(ca.ca_metadata_path.read_text())

    assert metadata['key_algorithm'] == name
    assert metadata['key_size'] is None


def test_the_key_is_written_as_pkcs8_at_0600_and_loads_again(tmp_path):
    ca = _ca(tmp_path / 'ca', key_algorithm='ml-dsa-65')
    pem = ca.ca_key_path.read_bytes()

    assert pem.startswith(b'-----BEGIN PRIVATE KEY-----')
    assert ca.ca_key_path.stat().st_mode & 0o777 == 0o600

    # A restart: a new generator over the same directory loads the CA from disk, whatever it
    # is configured with now, and signs with it.
    again = _ca(tmp_path / 'ca')
    assert isinstance(again.get_ca_certificate().public_key(), mldsa.MLDSA65PublicKey)
    _leaf(again).verify_directly_issued_by(ca.get_ca_certificate())


@pytest.mark.parametrize('algorithm,header', [
    ('rsa-4096', b'-----BEGIN RSA PRIVATE KEY-----'),
    ('ecdsa-p256', b'-----BEGIN EC PRIVATE KEY-----'),
])
def test_rsa_and_ec_keys_keep_the_form_they_were_written_in(tmp_path, algorithm, header):
    assert _ca(tmp_path / 'ca', key_algorithm=algorithm).ca_key_path.read_bytes().startswith(header)


def test_a_leaf_under_an_ml_dsa_root_gets_key_encipherment_only_for_an_rsa_key(tmp_path):
    ca = _ca(tmp_path / 'ca', key_algorithm='ml-dsa-44')

    def key_usage(leaf):
        return leaf.extensions.get_extension_for_class(x509.KeyUsage).value

    assert key_usage(_leaf(ca)).key_encipherment
    assert not key_usage(_leaf(ca, key_type='ecdsa', elliptic_curve='secp256r1')).key_encipherment


def test_a_pfx_of_a_leaf_carries_the_ml_dsa_ca_in_its_chain(tmp_path):
    """PKCS#12 refuses an ML-DSA private key (#1585), not an ML-DSA certificate: the leaf's
    key is RSA or ECDSA, and the CA in the chain is only a certificate."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.serialization import pkcs12

    from modules.core.storage_backends import _build_pfx
    ca = _ca(tmp_path / 'ca', key_algorithm='ml-dsa-65')
    csr_pem, key_pem, _ = CSRHandler.create_csr('device')
    leaf = ca.sign_certificate_request(x509.load_pem_x509_csr(csr_pem), days_valid=1)
    leaf_pem = leaf.public_bytes(serialization.Encoding.PEM) if isinstance(leaf, x509.Certificate) else leaf

    bundle = _build_pfx(leaf_pem, ca.ca_cert_path.read_bytes(), key_pem, b'password')

    _, _, chain = pkcs12.load_key_and_certificates(bundle, b'password')
    assert [c.signature_algorithm_oid.dotted_string for c in chain] == ['2.16.840.1.101.3.4.3.18']


def test_the_default_stays_rsa_4096():
    assert PrivateCAGenerator.DEFAULT_KEY_ALGORITHM == 'rsa-4096'


def test_the_variable_accepts_an_ml_dsa_name(monkeypatch):
    monkeypatch.setenv('CERTMATE_CLIENT_CA_KEY_ALGORITHM', 'ml-dsa-65')

    assert client_ca_key_algorithm_from_environment() == 'ml-dsa-65'


def test_a_reset_can_give_the_ca_an_ml_dsa_root(tmp_path):
    from modules.core.client_certificates import ClientCertificateManager
    manager = ClientCertificateManager(tmp_path / 'clients', _ca(tmp_path / 'ca'))

    ok, error, _ = manager.reset_certificate_authority(key_algorithm='ml-dsa-87')

    assert ok, error
    assert isinstance(manager.private_ca.get_ca_certificate().public_key(), mldsa.MLDSA87PublicKey)


@pytest.mark.skipif(ssl.OPENSSL_VERSION_INFO < (3, 5) or not shutil.which('openssl'),
                    reason='needs Python linked to OpenSSL 3.5 or later and an openssl binary; '
                           'the image check runs it in CI whatever the runner has')
def test_an_mtls_handshake_verifies_the_ml_dsa_chain_and_its_controls_refuse():
    import importlib.util
    spec = importlib.util.spec_from_file_location('check', REPO / 'scripts' / 'check_ml_dsa_client_ca.py')
    check = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check)

    assert check.main() == 0


def test_the_image_job_runs_the_check():
    ci = (REPO / '.github' / 'workflows' / 'ci.yml').read_text()

    assert 'docker cp scripts/check_ml_dsa_client_ca.py' in ci
    assert 'python /app/scripts/check_ml_dsa_client_ca.py' in ci
