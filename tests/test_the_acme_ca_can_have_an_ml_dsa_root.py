"""The ACME server's CA can have an ML-DSA root, and certifies ML-DSA keys (#1586).

The root's key is chosen like the client CA's (#1421, #1584): with
CERTMATE_ACME_CA_KEY_ALGORITHM, read only when the root is created, never by
default. Two things change, and each has a test here:

- A root of any key signs leaves with the hash it calls for, and an ML-DSA root
  with no hash at all: ML-DSA signs the message itself and refuses one.
- A CSR may carry an ML-DSA-44, 65 or 87 key, under any root. Under an RSA root
  the leaf's key is post-quantum and its signature classical.

The orders below go through the ACME protocol in process, as the other ACME
server tests do, and once through the real certbot command line with --csr.
lego 5.5.2 and acme.sh 3.1.5 are measured by tests/interop/run.sh, which ci.yml
runs a second time against an ML-DSA root.
"""
import json
import subprocess
import sys

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, rsa
from cryptography.x509.oid import NameOID, SignatureAlgorithmOID

from modules.core.acme_ca import AcmeCA, acme_ca_key_algorithm_from_environment, csr_key_refusal
from modules.core.private_ca import PrivateCAGenerator
from tests.acme_support import ChallengeServer, b64s, eab_for, problem, raw_jws, registered_client, served_app
from tests.test_the_acme_server_validates_orders import _order, _serve
from tests.test_the_eab_key_stays_out_of_certbots_log import _issue, acme_server_requiring_eab  # noqa: F401

pytestmark = [pytest.mark.unit]

VARIABLE = 'CERTMATE_ACME_CA_KEY_ALGORITHM'

# KEY_ALGORITHMS name, private key class, signature OID (RFC 9881).
ML_DSA = [
    ('ml-dsa-44', mldsa.MLDSA44PrivateKey, '2.16.840.1.101.3.4.3.17'),
    ('ml-dsa-65', mldsa.MLDSA65PrivateKey, '2.16.840.1.101.3.4.3.18'),
    ('ml-dsa-87', mldsa.MLDSA87PrivateKey, '2.16.840.1.101.3.4.3.19'),
]
ML_DSA_65_OID = '2.16.840.1.101.3.4.3.18'


def _csr(key, names=('leaf.lab.internal',)):
    signing_hash = None if isinstance(key, tuple(k for _, k, _ in ML_DSA)) else hashes.SHA256()
    return (x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
            .sign(key, signing_hash))


def _identifiers(*names):
    return [{'type': 'dns', 'value': n} for n in names]


def _keys():
    return {'rsa': rsa.generate_private_key(public_exponent=65537, key_size=2048),
            'ecdsa': ec.generate_private_key(ec.SECP256R1()),
            'ml-dsa-65': mldsa.MLDSA65PrivateKey.generate()}


def _spki(public_key):
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


# --- the variable ---------------------------------------------------------------

def test_unset_or_empty_is_the_rsa_root_of_before(monkeypatch):
    monkeypatch.delenv(VARIABLE, raising=False)
    assert acme_ca_key_algorithm_from_environment() is None
    monkeypatch.setenv(VARIABLE, '  ')
    assert acme_ca_key_algorithm_from_environment() is None


@pytest.mark.parametrize('value', PrivateCAGenerator.KEY_ALGORITHMS)
def test_every_key_of_the_client_ca_is_accepted(monkeypatch, value):
    monkeypatch.setenv(VARIABLE, value)
    assert acme_ca_key_algorithm_from_environment() == value


def test_anything_else_stops_the_instance_naming_the_variable(monkeypatch):
    from tests import contract_support
    monkeypatch.setenv(VARIABLE, 'ml-dsa-99')
    with pytest.raises(ValueError, match=VARIABLE):
        acme_ca_key_algorithm_from_environment()
    with pytest.raises(ValueError, match=VARIABLE):
        contract_support.build_app()


def test_the_application_hands_the_variable_to_the_acme_server(monkeypatch):
    from tests import contract_support
    monkeypatch.setenv(VARIABLE, 'ml-dsa-65')
    app, _token = contract_support.build_app()
    server = app.extensions['certmate_container'].managers['acme_server']
    assert isinstance(server.ca.root().public_key(), mldsa.MLDSA65PublicKey)


def test_without_the_variable_the_application_makes_an_rsa_4096_root(monkeypatch):
    """CONTROL: the default is what every ACME root was before."""
    from tests import contract_support
    monkeypatch.delenv(VARIABLE, raising=False)
    app, _token = contract_support.build_app()
    root = app.extensions['certmate_container'].managers['acme_server'].ca.root()
    assert isinstance(root.public_key(), rsa.RSAPublicKey) and root.public_key().key_size == 4096


# --- the CA ---------------------------------------------------------------------

@pytest.mark.parametrize('name,private_class,oid', ML_DSA)
def test_an_ml_dsa_root_signs_leaves_for_rsa_ecdsa_and_ml_dsa_keys(tmp_path, name, private_class, oid):
    ca = AcmeCA(tmp_path / 'ca', key_algorithm=name)
    root = ca.root()
    assert isinstance(root.public_key(), getattr(mldsa, private_class.__name__.replace('Private', 'Public')))
    assert root.signature_algorithm_oid.dotted_string == oid

    for kind, key in _keys().items():
        leaf = ca.issue(_csr(key), _identifiers('leaf.lab.internal'), days=7)
        leaf.verify_directly_issued_by(root)
        assert leaf.signature_algorithm_oid.dotted_string == oid, kind
        assert leaf.signature_hash_algorithm is None, kind
        assert _spki(leaf.public_key()) == _spki(key.public_key()), kind
        usage = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
        assert usage.digital_signature and usage.key_encipherment is (kind == 'rsa'), kind


@pytest.mark.parametrize('name,_private_class,oid', ML_DSA)
def test_an_ml_dsa_root_signs_its_crl(tmp_path, name, _private_class, oid):
    ca = AcmeCA(tmp_path / 'ca', key_algorithm=name)
    crl = x509.load_der_x509_crl(ca.crl_der([{'serial_number': 0x1586, 'revoked_at': None,
                                              'reason_revoked': 'superseded'}]))
    assert crl.signature_algorithm_oid.dotted_string == oid
    assert crl.is_signature_valid(ca.root().public_key())
    assert crl.get_revoked_certificate_by_serial_number(0x1586) is not None


def test_an_rsa_root_still_signs_with_sha256_and_certifies_an_ml_dsa_key(tmp_path):
    ca = AcmeCA(tmp_path / 'ca')
    root = ca.root()
    assert isinstance(root.public_key(), rsa.RSAPublicKey) and root.public_key().key_size == 4096
    for kind, key in _keys().items():
        leaf = ca.issue(_csr(key), _identifiers('leaf.lab.internal'), days=7)
        leaf.verify_directly_issued_by(root)
        assert leaf.signature_algorithm_oid == SignatureAlgorithmOID.RSA_WITH_SHA256, kind
    # The leaf of the last key: post-quantum key, classical signature.
    assert isinstance(leaf.public_key(), mldsa.MLDSA65PublicKey)
    assert not leaf.extensions.get_extension_for_class(x509.KeyUsage).value.key_encipherment


def test_a_p384_root_signs_its_leaves_with_sha384(tmp_path):
    ca = AcmeCA(tmp_path / 'ca', key_algorithm='ecdsa-p384')
    leaf = ca.issue(_csr(_keys()['ecdsa']), _identifiers('leaf.lab.internal'), days=7)
    leaf.verify_directly_issued_by(ca.root())
    assert leaf.signature_algorithm_oid == SignatureAlgorithmOID.ECDSA_WITH_SHA384


def test_a_root_that_exists_keeps_its_key(tmp_path):
    """The variable is read when the root is created, never again: every machine
    that trusts the root would otherwise stop trusting what it issues."""
    first = AcmeCA(tmp_path / 'ca').root()
    again = AcmeCA(tmp_path / 'ca', key_algorithm='ml-dsa-65').root()
    assert isinstance(again.public_key(), rsa.RSAPublicKey)
    assert again == first


@pytest.mark.parametrize('private_class', [k for _, k, _ in ML_DSA])
def test_every_ml_dsa_key_is_accepted_in_a_csr(private_class):
    assert csr_key_refusal(private_class.generate().public_key()) is None


def test_a_key_of_another_kind_is_still_refused():
    assert csr_key_refusal(ed25519.Ed25519PrivateKey.generate().public_key()) == 'The key must be RSA, EC or ML-DSA'
    assert 'RSA key must have' in csr_key_refusal(rsa.generate_private_key(65537, 1024).public_key())


# --- the protocol, in process ------------------------------------------------------

@pytest.fixture
def responder():
    server = ChallengeServer()
    yield server
    server.close()


@pytest.fixture
def ml_dsa_app(responder, monkeypatch):
    monkeypatch.setenv(VARIABLE, 'ml-dsa-65')
    return served_app(responder)


def _ready(client, responder, name):
    order = _order(client, name)
    for authz_url in order.get_json()['authorizations']:
        challenge = client.post(authz_url, None).get_json()['challenges'][0]
        _serve(client, responder, challenge)
        assert client.post(challenge['url'], {}).get_json()['status'] == 'valid'
    return order.headers['Location']


def _issued(client, responder, key, name):
    location = _ready(client, responder, name)
    finalized = client.post(location + '/finalize',
                            {'csr': b64s(_csr(key, (name,)).public_bytes(serialization.Encoding.DER))})
    assert finalized.status_code == 200, finalized.get_data(as_text=True)
    return x509.load_pem_x509_certificates(client.post(finalized.get_json()['certificate'], None).data)


def test_orders_with_rsa_ecdsa_and_ml_dsa_csrs_complete_under_an_ml_dsa_root(ml_dsa_app, responder):
    client = registered_client(ml_dsa_app, eab_for(ml_dsa_app))
    root = x509.load_pem_x509_certificate(client.http.get(client.url('root')).data)
    assert isinstance(root.public_key(), mldsa.MLDSA65PublicKey)

    for kind, key in _keys().items():
        chain = _issued(client, responder, key, f'{kind}.lab.internal')
        assert len(chain) == 2 and chain[1] == root, kind
        chain[0].verify_directly_issued_by(root)
        assert chain[0].signature_algorithm_oid.dotted_string == ML_DSA_65_OID, kind
        assert _spki(chain[0].public_key()) == _spki(key.public_key()), kind


def test_renewal_information_and_the_crl_work_under_an_ml_dsa_root(ml_dsa_app, responder):
    client = registered_client(ml_dsa_app, eab_for(ml_dsa_app))
    leaf, root = _issued(client, responder, mldsa.MLDSA65PrivateKey.generate(), 'pq.lab.internal')

    # ARI (RFC 9773): the identifier a client computes from the leaf names it here.
    aki = leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier
    serial = leaf.serial_number.to_bytes((leaf.serial_number.bit_length() + 8) // 8, 'big', signed=True)
    info = client.http.get(client.url(f'renewal-info/{b64s(aki)}.{b64s(serial)}'))
    assert info.status_code == 200, info.get_data(as_text=True)
    assert set(info.get_json()['suggestedWindow']) == {'start', 'end'}

    revoked = client.post('revoke-cert', {'certificate': b64s(leaf.public_bytes(serialization.Encoding.DER))})
    assert revoked.status_code == 200, revoked.get_data(as_text=True)
    crl = x509.load_der_x509_crl(client.http.get(client.url('crl')).data)
    assert crl.signature_algorithm_oid.dotted_string == ML_DSA_65_OID
    assert crl.is_signature_valid(root.public_key())
    assert crl.get_revoked_certificate_by_serial_number(leaf.serial_number) is not None


def test_an_ml_dsa_csr_completes_under_the_default_rsa_root(responder, monkeypatch):
    monkeypatch.delenv(VARIABLE, raising=False)
    app = served_app(responder)
    client = registered_client(app, eab_for(app))
    leaf, root = _issued(client, responder, mldsa.MLDSA65PrivateKey.generate(), 'pq.lab.internal')
    assert isinstance(root.public_key(), rsa.RSAPublicKey)
    leaf.verify_directly_issued_by(root)
    assert isinstance(leaf.public_key(), mldsa.MLDSA65PublicKey)
    assert leaf.signature_algorithm_oid == SignatureAlgorithmOID.RSA_WITH_SHA256


def test_a_request_signed_with_ml_dsa_is_refused_with_the_algorithms_accepted(ml_dsa_app):
    """No JOSE algorithm for ML-DSA is standard yet, so an ML-DSA certificate is revoked by the
    account that ordered it, not by its own key: the server answers badSignatureAlgorithm with
    the list it accepts (RFC 8555 section 6.2), before reading anything else."""
    client = registered_client(ml_dsa_app, eab_for(ml_dsa_app))
    url = client.url('revoke-cert')
    protected = {'alg': 'ML-DSA-65', 'nonce': client.nonce(), 'url': url,
                 'jwk': {'kty': 'AKP', 'alg': 'ML-DSA-65', 'pub': b64s(b'\0' * 1952)}}
    body = raw_jws(protected, json.dumps({'certificate': ''}).encode(), client.key)
    response = client.http.post(url, data=json.dumps(body), content_type='application/jose+json')
    assert problem(response, because="'ML-DSA-65' is not accepted") == 'badSignatureAlgorithm'
    assert response.get_json()['algorithms'] == ['ES256', 'ES384', 'ES512', 'RS256']


# --- the real certbot, with --csr ---------------------------------------------------

@pytest.fixture
def ml_dsa_variable(monkeypatch):
    monkeypatch.setenv(VARIABLE, 'ml-dsa-65')


def test_certbot_gets_an_ml_dsa_certificate_for_its_ml_dsa_csr(
        ml_dsa_variable, acme_server_requiring_eab, tmp_path):  # noqa: F811
    # The variable is set before the server's app is built (fixtures of one scope run in the
    # order they are named); the root asserted below is what shows it was.
    entry, directory, http01_port = acme_server_requiring_eab
    name = 'eab.lab.internal'
    csr_path = tmp_path / 'pq.csr'
    csr_path.write_bytes(_csr(mldsa.MLDSA65PrivateKey.generate(), (name,)).public_bytes(serialization.Encoding.PEM))
    out = tmp_path / 'out'
    out.mkdir()
    result = subprocess.run(
        [sys.executable, '-c', 'import sys; from certbot.main import main; sys.exit(main())',
         'certonly', '--non-interactive', '--agree-tos', '--email', 'ops@lab.internal', '--no-eff-email',
         '--server', directory, '--csr', str(csr_path), '--standalone',
         '--http-01-port', str(http01_port), '--http-01-address', '127.0.0.1',
         f'--eab-kid={entry["kid"]}', f'--eab-hmac-key={entry["hmac_key"]}',
         '--config-dir', str(tmp_path / 'c'), '--work-dir', str(tmp_path / 'w'), '--logs-dir', str(tmp_path / 'l'),
         '--cert-path', str(out / 'cert.pem'), '--chain-path', str(out / 'chain.pem'),
         '--fullchain-path', str(out / 'fullchain.pem')],
        cwd=tmp_path, capture_output=True, text=True, timeout=180)
    assert result.returncode == 0, result.stderr[-2000:]
    leaf = x509.load_pem_x509_certificate((out / 'cert.pem').read_bytes())
    root = x509.load_pem_x509_certificate((out / 'chain.pem').read_bytes())
    leaf.verify_directly_issued_by(root)
    assert isinstance(leaf.public_key(), mldsa.MLDSA65PublicKey)
    assert isinstance(root.public_key(), mldsa.MLDSA65PublicKey)
    assert leaf.signature_algorithm_oid.dotted_string == ML_DSA_65_OID


def test_certbot_with_its_own_key_gets_a_certificate_from_an_ml_dsa_root(
        ml_dsa_variable, acme_server_requiring_eab, tmp_path, monkeypatch):  # noqa: F811
    """The command CertMate builds for certbot, with certbot's default key (ECDSA P-256)."""
    entry, directory, http01_port = acme_server_requiring_eab
    result, lineage, _logs = _issue(tmp_path, monkeypatch, directory, http01_port,
                                    {'eab_kid': entry['kid'], 'eab_hmac': entry['hmac_key']})
    assert result.returncode == 0, result.stderr[-2000:]
    leaf = x509.load_pem_x509_certificate((lineage / 'cert.pem').read_bytes())
    root = x509.load_pem_x509_certificate((lineage / 'chain.pem').read_bytes())
    leaf.verify_directly_issued_by(root)
    assert isinstance(root.public_key(), mldsa.MLDSA65PublicKey)
    assert isinstance(leaf.public_key(), ec.EllipticCurvePublicKey)
    assert leaf.signature_algorithm_oid.dotted_string == ML_DSA_65_OID


# --- the interoperability run ------------------------------------------------------

def test_ci_runs_lego_acme_sh_and_certbot_against_an_ml_dsa_root():
    from pathlib import Path
    repo = Path(__file__).resolve().parent.parent
    steps = yaml.safe_load((repo / '.github' / 'workflows' / 'ci.yml').read_text(encoding='utf-8'))[
        'jobs']['acme-interop']['steps']
    step = next(s for s in steps if s.get('env', {}).get('ACME_CA_KEY_ALGORITHM'))
    assert step['env']['ACME_CA_KEY_ALGORITHM'] == 'ml-dsa-65'
    assert step['if'] == "steps.scope.outputs.acme == 'true'"
    assert step['run'].split() == ['tests/interop/run.sh', 'lego', 'acmesh', 'pq_csr']
    harness = (repo / 'tests' / 'interop' / 'run.sh').read_text(encoding='utf-8')
    assert 'CERTMATE_ACME_CA_KEY_ALGORITHM=' in harness and 'run_pq_csr()' in harness
