"""The served chain is read from what `get_unverified_chain()` returns, in either form.

Python 3.13 added `SSLSocket.get_unverified_chain()` and it returns the chain as
DER `bytes`. `_served_chain_der` read each entry as an object with
`public_bytes()`, which `bytes` does not have: every entry raised
`AttributeError`, was skipped, and the probe reported no served chain for every
server, silently, with `chain_available` false. The fake sockets here exercise the
reading on any interpreter.

3.10 to 3.12, the image's 3.12 among them, have the getter too, on the socket's
`_sslobj`, returning `_ssl.Certificate` objects whose `public_bytes()` takes the ssl
module's own `ENCODING_DER`. The probe did not look there, so in the image it never
saw a served chain; when it first did, it passed cryptography's `Encoding.DER`, which
those objects refuse. The last test holds both.
"""
import datetime
import ssl

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from modules.core import cert_probe

pytestmark = [pytest.mark.unit]


def _der(common_name):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


class _Socket:
    def __init__(self, chain):
        self._chain = chain

    def get_unverified_chain(self):
        return self._chain


class _ObjectEntry:
    """What an older interpreter's certificate object looked like: public_bytes(format)."""

    def __init__(self, der):
        self._der = der

    def public_bytes(self, encoding):
        return self._der


def test_der_bytes_as_python_3_13_returns_them_are_the_chain():
    leaf, root = _der('leaf'), _der('root')
    assert cert_probe._served_chain_der(_Socket([leaf, root])) == [leaf, root]


def test_a_bytearray_is_accepted_too():
    leaf = _der('leaf')
    assert cert_probe._served_chain_der(_Socket([bytearray(leaf)])) == [leaf]


def test_certificate_objects_are_still_read():
    leaf, root = _der('leaf'), _der('root')
    assert cert_probe._served_chain_der(
        _Socket([_ObjectEntry(leaf), _ObjectEntry(root)])) == [leaf, root]


def test_what_cannot_be_read_is_skipped_not_fatal():
    leaf = _der('leaf')
    assert cert_probe._served_chain_der(_Socket([object(), leaf])) == [leaf]


def test_no_getter_is_an_empty_chain():
    assert cert_probe._served_chain_der(object()) == []


def test_the_chain_the_probe_reports_comes_from_those_bytes():
    chain = cert_probe._served_chain(cert_probe._served_chain_der(_Socket([_der('leaf'), _der('root')])))
    assert [entry['subject_cn'] for entry in chain] == ['leaf', 'root']


class _StrictSSLCertificate:
    """As _ssl.Certificate on 3.12: public_bytes() takes only the ssl module's constant."""

    def __init__(self, der):
        self._der = der

    def public_bytes(self, encoding):
        if encoding != ssl._ssl.ENCODING_DER:
            raise TypeError("'Encoding' object cannot be interpreted as an integer")
        return self._der


class _Python312Socket:
    """No public getter; the private one on _sslobj, as on 3.10 to 3.12."""

    def __init__(self, chain):
        self._sslobj = _Socket(chain)


def test_the_private_getter_of_python_3_12_is_read_with_the_ssl_encoding():
    leaf, inter = _der('leaf'), _der('intermediate')
    socket_312 = _Python312Socket([_StrictSSLCertificate(leaf), _StrictSSLCertificate(inter)])
    assert cert_probe._served_chain_der(socket_312) == [leaf, inter]
