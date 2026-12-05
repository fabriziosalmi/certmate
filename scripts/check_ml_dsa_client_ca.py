#!/usr/bin/env python3
"""Does a client CA with an ML-DSA root work in an mTLS handshake, in this image?

The client CA can be created with an ML-DSA root (#1584). Its certificates are useful only
if a TLS stack verifies the ML-DSA signatures on them, and in the image that is OpenSSL 3.5
(the `openssl` binary and Python's `ssl`). A unit test cannot answer it on a machine whose
OpenSSL predates ML-DSA, so the answer is measured here, inside the built image.

CertMate's own code makes the CA (PrivateCAGenerator with key_algorithm='ml-dsa-65') and
signs the leaves (sign_certificate_request): a server certificate for localhost and an ECDSA
client certificate. An `openssl s_server` presents the first and requires a client
certificate; Python's default TLS client verifies the server against the ML-DSA root and
presents the client certificate.

A second client certificate has an ML-DSA-65 key of its own, brought by a CSR (#1585), and is
issued the way the API issues one, by ClientCertificateManager with generate_key false. With
it, both signatures the client side contributes are ML-DSA: the CA's on the certificate and
the client's on the handshake.

Two controls make each answer mean something. A client that trusts another CA must refuse the
server, or the client is not verifying the chain. A server that trusts another CA must refuse
the client, or the server is not verifying the client certificate.

Exit 0 when both handshakes succeed and every control refuses; 1 otherwise.
Run inside the built image by ci.yml's image job.
"""
import shutil
import socket
import ssl
import subprocess  # nosec B404: runs the openssl binary with fixed arguments
import sys
import tempfile
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from modules.core.client_certificates import ClientCertificateManager
from modules.core.csr_handler import CSRHandler
from modules.core.private_ca import PrivateCAGenerator

ALGORITHM = 'ml-dsa-65'


def _ca(directory: Path, key_algorithm: str):
    ca = PrivateCAGenerator(directory, key_algorithm=key_algorithm)
    if not ca.initialize():
        raise RuntimeError(f'the {key_algorithm} CA could not be created')
    return ca


def _leaf(ca, directory: Path, name: str, usage: str):
    csr_pem, key_pem, error = CSRHandler.create_csr(
        name, alternative_names=[name] if usage == 'serverAuth' else None,
        key_type='ecdsa', elliptic_curve='secp256r1')
    if error:
        raise RuntimeError(error)
    cert = ca.sign_certificate_request(x509.load_pem_x509_csr(csr_pem), days_valid=1,
                                       extended_key_usage=[usage])
    if cert is None:
        raise RuntimeError(f'the CA did not sign the {usage} certificate')
    cert = cert if isinstance(cert, x509.Certificate) else x509.load_pem_x509_certificate(cert)
    (directory / f'{usage}.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (directory / f'{usage}.key').write_bytes(key_pem)
    return cert


def _ml_dsa_leaf_from_csr(ca, directory: Path):
    """An ML-DSA-65 client certificate, its key made here as a device would make it and
    brought by a CSR, issued by ClientCertificateManager as POST /api/client-certs/create
    with generate_key false issues it. Written as ml-dsa-client.pem / .key."""
    key = mldsa.MLDSA65PrivateKey.generate()
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'pq-device')]))
           .sign(key, None))
    manager = ClientCertificateManager(directory / 'clients', ca)
    ok, error, _ = manager.create_client_certificate(
        common_name='pq-device', generate_key=False, days_valid=1,
        csr_pem=csr.public_bytes(serialization.Encoding.PEM))
    if not ok:
        raise RuntimeError(f'the CA did not issue the ML-DSA client certificate: {error}')
    issued, = (directory / 'clients').rglob('*.crt')
    cert = x509.load_pem_x509_certificate(issued.read_bytes())
    if not isinstance(cert.public_key(), mldsa.MLDSA65PublicKey):
        raise RuntimeError('the issued client certificate does not carry the ML-DSA key')
    (directory / 'ml-dsa-client.pem').write_bytes(issued.read_bytes())
    (directory / 'ml-dsa-client.key').write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    return cert


def _free_port():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


def _handshake(openssl, directory: Path, server_trusts: Path, client_trusts: Path,
               client='clientAuth'):
    """True if a verified mTLS handshake completes between an openssl s_server that requires
    a client certificate issued by *server_trusts* and Python's default client trusting
    *client_trusts* and presenting *client*.pem."""
    port = _free_port()
    server = subprocess.Popen(  # noqa: S603  # nosec B603: the openssl binary and fixed arguments, no shell
        [openssl, 's_server', '-accept', str(port), '-cert', str(directory / 'serverAuth.pem'),
         '-key', str(directory / 'serverAuth.key'), '-CAfile', str(server_trusts),
         '-Verify', '1', '-verify_return_error', '-tls1_3', '-www', '-quiet'],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        context = ssl.create_default_context(cafile=str(client_trusts))
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(str(directory / f'{client}.pem'), str(directory / f'{client}.key'))
        deadline = time.monotonic() + 10
        while True:
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=5) as raw:
                    with context.wrap_socket(raw, server_hostname='localhost') as tls:
                        # In TLS 1.3 the server judges the client certificate after the
                        # client's handshake returns; a request makes its verdict visible.
                        tls.sendall(b'GET / HTTP/1.0\r\n\r\n')
                        return tls.recv(16).startswith(b'HTTP/1.0 200')
            except ConnectionRefusedError:
                if time.monotonic() > deadline or server.poll() is not None:
                    raise RuntimeError('openssl s_server did not start') from None
                time.sleep(0.2)
            except (ssl.SSLError, ConnectionResetError, BrokenPipeError):
                return False
    finally:
        server.terminate()
        server.wait(timeout=10)


def main():
    openssl = shutil.which('openssl')
    if not openssl:
        print('no openssl binary on PATH: cannot run the check', file=sys.stderr)
        return 1
    print(f'{ssl.OPENSSL_VERSION}; server: {openssl}')
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        ca = _ca(directory / 'ca', ALGORITHM)
        other = _ca(directory / 'other', 'ecdsa-p256')
        root = ca.get_ca_certificate()
        print(f'root: {root.signature_algorithm_oid.dotted_string} ({ALGORITHM})')
        _leaf(ca, directory, 'localhost', 'serverAuth')
        _leaf(ca, directory, 'client', 'clientAuth')
        _ml_dsa_leaf_from_csr(ca, directory)
        ours, theirs = ca.ca_cert_path, other.ca_cert_path
        results = {}
        for client, label in (('clientAuth', 'ECDSA client key'),
                              ('ml-dsa-client', 'ML-DSA-65 client key from a CSR')):
            results[label] = (
                _handshake(openssl, directory, ours, ours, client),
                _handshake(openssl, directory, ours, theirs, client),
                _handshake(openssl, directory, theirs, ours, client))
    failed = False
    for label, (mtls, client_control, server_control) in results.items():
        print(f'mTLS with the {ALGORITHM} chain, {label}: {"OK" if mtls else "FAILED"}')
        print(f'  client trusting another CA (control): {"OK" if client_control else "refused"}')
        print(f'  server trusting another CA (control): {"OK" if server_control else "refused"}')
        if client_control or server_control:
            print(f'{label}: a control handshake succeeded: one side is not verifying the '
                  'chain, so this check proves nothing', file=sys.stderr)
            failed = True
        elif not mtls:
            print(f'{label}: an mTLS handshake with a {ALGORITHM} client CA failed in this '
                  'image (OpenSSL 3.5 or later is needed)', file=sys.stderr)
            failed = True
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
