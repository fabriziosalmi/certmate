"""A finalize CSR may name its host in the Common Name alone.

RFC 8555 section 7.4 asks the CSR to name the order's identifiers, and the
ACME server reads them from the subjectAltName and from the Common Name
(acme_server._csr_for). A CSR with no subjectAltName at all was read through
an empty SubjectAlternativeName, which cryptography 51 refuses to build: the
finalize became a 500. A CSR whose subjectAltName names nothing, which RFC
5280 forbids, is a badCSR: cryptography 51 raises when its extensions are
first read, and that raise was a 500 too.
"""
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtensionOID, NameOID

from tests.acme_support import ChallengeServer, b64s, eab_for, problem, registered_client, served_app
from tests.test_the_acme_server_validates_orders import _order, _serve

pytestmark = [pytest.mark.unit]

NAME = 'cn.lab.internal'


@pytest.fixture
def responder():
    server = ChallengeServer()
    yield server
    server.close()


@pytest.fixture
def client(responder):
    app = served_app(responder)
    return registered_client(app, eab_for(app))


def _finalize_url(client, responder, name):
    order = _order(client, name)
    for authz_url in order.get_json()['authorizations']:
        challenge = client.post(authz_url, None).get_json()['challenges'][0]
        _serve(client, responder, challenge)
        assert client.post(challenge['url'], {}).get_json()['status'] == 'valid'
    return order.headers['Location'] + '/finalize'


def _csr(*extensions):
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, NAME)]))
    for extension in extensions:
        builder = builder.add_extension(extension, critical=False)
    csr = builder.sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
    return b64s(csr.public_bytes(serialization.Encoding.DER))


def test_a_csr_with_the_host_in_the_common_name_alone_is_finalized(client, responder):
    finalized = client.post(_finalize_url(client, responder, NAME), {'csr': _csr()})
    assert finalized.status_code == 200, finalized.get_data(as_text=True)
    leaf = x509.load_pem_x509_certificates(client.post(finalized.get_json()['certificate'], None).data)[0]
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == [NAME]


def test_a_csr_whose_subject_alt_name_names_nothing_is_a_bad_csr(client, responder):
    names_nothing = x509.UnrecognizedExtension(ExtensionOID.SUBJECT_ALTERNATIVE_NAME, b'\x30\x00')
    finalized = client.post(_finalize_url(client, responder, NAME), {'csr': _csr(names_nothing)})
    assert finalized.status_code == 400
    assert problem(finalized, 'names nothing') == 'badCSR'
