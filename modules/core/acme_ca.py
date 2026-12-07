"""The CA behind CertMate's ACME server (#476).

A root of its own (decision D1), separate from the client certificate CA: a
relying party that trusts it for server TLS does not trust it for mTLS. It is
made by the same generator as that CA (G1: RSA 4096, ten years), in
data/acme/ca/, which backups carry and share-safe backups carry without its
key. It signs leaves directly (G2): an intermediate would protect a root key
kept elsewhere, and this one would sit on the same host.

Its key is RSA 4096 unless CERTMATE_ACME_CA_KEY_ALGORITHM names another of
PrivateCAGenerator.KEY_ALGORITHMS when the root is created (#1586): ECDSA P-256
or P-384, or the post-quantum ML-DSA-44, ML-DSA-65 or ML-DSA-87. Like the client
CA's, it is read only then: a root that exists keeps its key, because every
machine that trusts it would have to be given a new one. An ML-DSA root signs
the leaves and the CRL with ML-DSA itself, with no separate hash.

The leaf is built here, not copied from the CSR. The CSR proves the key and
names the identifiers (the server has checked both against the order); the
certificate carries the order's identifiers, DNS names as dNSName and
addresses as iPAddress (RFC 8738, #1338), a subject of the first DNS name,
and the key usage its key type calls for. An order of addresses alone has no
name for a subject: the subject is empty and the SAN extension critical, as
RFC 5280 section 4.2.1.6 requires then, and as Let's Encrypt issues them. The
root goes into trust stores from /acme/root, and a TLS server need not send it;
the download carries it after the leaf anyway (modules/web/acme_routes.py),
because certbot refuses a chain of one certificate (#1484, replacing G3).
"""
import ipaddress
import os
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .private_ca import (
    PrivateCAGenerator,
    _ml_dsa_name,
    _signature_hash,
    authority_key_identifier_for,
    checked_key_algorithm,
)

CLOCK_SKEW = timedelta(minutes=5)
# 45 days (decision D3 on #476): inside the 47 days public certificates are
# heading for, and a week or more left when each client renews. The server's
# renewal information suggests days 30 to 37.5. Measured with
# tests/interop/run.sh: lego 5.5.2 renews on day 30, a third of the lifetime
# left, by its own rule (with the window moved to open on day 22.5 it still
# said day 30), and acme.sh 3.1.5 at a random moment inside the window (day
# 35.5 in one run); before the server answered renewal information, acme.sh
# renewed 29 days after issuance, which is why 30 days was not the default.
# With tests/interop/cert-manager.sh:
# cert-manager v1.21.2, 15 days before expiry. certbot 5.8.0 follows the
# window, its ACME library in the test suite, and without one renews with a
# third left (certbot/_internal/renewal.py).
DEFAULT_VALIDITY_DAYS = 45
MIN_VALIDITY_DAYS = 1
MAX_VALIDITY_DAYS = 365
MIN_RSA_BITS = 2048
MAX_RSA_BITS = 8192
EC_CURVES = frozenset({'secp256r1', 'secp384r1'})


class AcmeCA:
    def __init__(self, ca_dir, key_algorithm=None):
        # Read when the root is created and never again (PrivateCAGenerator),
        # the key algorithm as well (#1586): None is RSA 4096.
        # The suffix tells two instances' roots apart in a trust store.
        subject = {'organization': 'CertMate', 'organizational_unit': 'ACME',
                   'common_name': f'CertMate ACME CA {os.urandom(3).hex()}'}
        self.generator = PrivateCAGenerator(Path(ca_dir), subject=subject, key_algorithm=key_algorithm)
        self._lock = threading.Lock()

    def ready(self):
        """Create the root on first use, or load it; False when it cannot be had."""
        with self._lock:
            if self.generator.is_ca_loaded():
                return True
            return self.generator.initialize()

    def root_pem(self):
        return self.generator.get_ca_cert_pem() if self.ready() else None

    def root(self):
        return self.generator.get_ca_certificate() if self.ready() else None

    def issue(self, csr, identifiers, days):
        """A server certificate for the order's *identifiers* on the CSR's key, valid *days*."""
        if not self.ready():
            raise RuntimeError('The ACME CA could not be created or loaded')
        ca_cert = self.generator.get_ca_certificate()
        ca_key = self.generator.get_ca_private_key()
        public_key = csr.public_key()
        now = datetime.now(UTC)
        names = [i['value'] for i in identifiers if i['type'] == 'dns']
        san = [x509.IPAddress(ipaddress.ip_address(i['value'])) if i['type'] == 'ip' else x509.DNSName(i['value'])
               for i in identifiers]
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])] if names else [])
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - CLOCK_SKEW)
            .not_valid_after(now + timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(_key_usage(public_key), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName(san), critical=not names)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
            # The root's own SKI, as its CRL carries it (#1562); ARI computes
            # its identifiers from the same value (acme_server._ca_key_identifier).
            .add_extension(authority_key_identifier_for(ca_cert), critical=False)
        )
        # SHA-256 for an RSA root, as always; ML-DSA signs the message itself (#1586).
        return builder.sign(ca_key, _signature_hash(ca_key))

    def crl_der(self, records):
        """The CRL of this CA over *records* (serial_number, revoked_at, reason_revoked), DER."""
        if not self.ready():
            return None
        pem = self.generator.generate_crl(records)
        return x509.load_pem_x509_crl(pem).public_bytes(serialization.Encoding.DER) if pem else None


def acme_ca_key_algorithm_from_environment():
    """CERTMATE_ACME_CA_KEY_ALGORITHM: the key a new ACME root is created with (#1586).

    The values of the client CA's variable; unset or empty is None (RSA 4096). Anything
    else raises, naming the variable, so the instance stops before a root is made.
    """
    return checked_key_algorithm('CERTMATE_ACME_CA_KEY_ALGORITHM', os.environ.get('CERTMATE_ACME_CA_KEY_ALGORITHM'))


def csr_key_refusal(public_key):
    """Why a CSR's key cannot be certified, or None.

    ML-DSA-44, 65 and 87 keys are certified under any root (#1586): a leaf under an
    RSA or ECDSA root then has a post-quantum key and a classical signature, which the
    readiness report says (crypto_report)."""
    if _ml_dsa_name(public_key):
        return None
    if isinstance(public_key, rsa.RSAPublicKey):
        if not MIN_RSA_BITS <= public_key.key_size <= MAX_RSA_BITS:
            return f'An RSA key must have {MIN_RSA_BITS} to {MAX_RSA_BITS} bits, not {public_key.key_size}'
        return None
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        if public_key.curve.name not in EC_CURVES:
            return f'An EC key must be on P-256 or P-384, not {public_key.curve.name}'
        return None
    return 'The key must be RSA, EC or ML-DSA'


def _key_usage(public_key):
    # keyEncipherment is for RSA key transport; an EC or ML-DSA key never does it.
    return x509.KeyUsage(
        digital_signature=True, content_commitment=False,
        key_encipherment=isinstance(public_key, rsa.RSAPublicKey), data_encipherment=False,
        key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False)
