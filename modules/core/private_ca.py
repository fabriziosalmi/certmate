"""
Private CA module for CertMate
Handles self-signed Certificate Authority generation and client certificate signing
"""

import logging
import os
import json
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any, cast

from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
from cryptography.hazmat.primitives.asymmetric.types import CertificateIssuerPublicKeyTypes
from cryptography.hazmat.backends import default_backend

logger = logging.getLogger(__name__)

# How far back notBefore is stamped. A certificate valid from exactly "now" is
# rejected as not-yet-valid by any relying party whose clock runs even a second
# fast, and client certificates are typically used the instant they are issued.
# Five minutes is what public CAs allow for the same reason.
CLOCK_SKEW = timedelta(minutes=5)


# Map persisted revocation-reason strings (see ClientCertificateManager
# metadata `reason_revoked`, which is free-form and may be camelCase from the
# API or snake_case) onto the x509 CRLReason flags. RFC 5280 says an
# "unspecified" reason SHOULD be omitted from the CRL entry, so it is
# deliberately absent here and treated as "no reason extension".
_REASON_TO_FLAG = {
    "keycompromise": x509.ReasonFlags.key_compromise,
    "cacompromise": x509.ReasonFlags.ca_compromise,
    "affiliationchanged": x509.ReasonFlags.affiliation_changed,
    "superseded": x509.ReasonFlags.superseded,
    "cessationofoperation": x509.ReasonFlags.cessation_of_operation,
    "certificatehold": x509.ReasonFlags.certificate_hold,
    "privilegewithdrawn": x509.ReasonFlags.privilege_withdrawn,
    "aacompromise": x509.ReasonFlags.aa_compromise,
    "removefromcrl": x509.ReasonFlags.remove_from_crl,
}


def _reason_to_flag(reason) -> Optional[x509.ReasonFlags]:
    """Resolve a persisted reason string to a CRLReason flag, or None when no
    meaningful reason applies (unknown / empty / 'unspecified')."""
    if not reason:
        return None
    key = str(reason).replace("_", "").replace("-", "").replace(" ", "").lower()
    return _REASON_TO_FLAG.get(key)


def _parse_revoked_at(revoked_at) -> datetime:
    """Parse a persisted revoked_at timestamp into an aware UTC datetime.

    Metadata stores revoked_at via utc_now().isoformat() (naive, no offset),
    but callers/tests may also pass a trailing-'Z' form. A naive value is
    interpreted as UTC. On any parse failure we fall back to now() so a
    malformed record still lands in the CRL rather than crashing the whole
    regeneration."""
    if isinstance(revoked_at, datetime):
        dt = revoked_at
    elif revoked_at:
        try:
            text = str(revoked_at).strip()
            if text.endswith("Z"):
                text = text[:-1] + "+00:00"
            dt = datetime.fromisoformat(text)
        except (ValueError, TypeError):
            logger.warning("Unparseable revoked_at %r; using now()", revoked_at)
            return datetime.now(timezone.utc)
    else:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


# The ML-DSA parameter sets a CA can be created with (FIPS 204, RFC 9881), by
# KEY_ALGORITHMS name (#1584).
_ML_DSA_KEYS: dict[str, type[mldsa.MLDSA44PrivateKey] | type[mldsa.MLDSA65PrivateKey]
                   | type[mldsa.MLDSA87PrivateKey]] = {
    'ml-dsa-44': mldsa.MLDSA44PrivateKey,
    'ml-dsa-65': mldsa.MLDSA65PrivateKey,
    'ml-dsa-87': mldsa.MLDSA87PrivateKey,
}


def _ml_dsa_name(key):
    """The KEY_ALGORITHMS name of an ML-DSA private or public key, None for any other key."""
    for name, private_class in _ML_DSA_KEYS.items():
        public_class = getattr(mldsa, private_class.__name__.replace('Private', 'Public'))
        if isinstance(key, (private_class, public_class)):
            return name
    return None


def _signature_hash(key):
    """The hash a CA key signs with: SHA-384 for a P-384 key, to match its strength
    (RFC 5480), SHA-256 for the other RSA and EC keys, which is what every CA here signed
    with before, and None for ML-DSA, which signs the message itself and refuses a hash."""
    if _ml_dsa_name(key):
        return None
    if isinstance(key, ec.EllipticCurvePrivateKey) and key.curve.name == 'secp384r1':
        return hashes.SHA384()
    return hashes.SHA256()


def _key_algorithm_of(key):
    """The KEY_ALGORITHMS name of a CA key, read off the key itself."""
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return {'secp256r1': 'ecdsa-p256', 'secp384r1': 'ecdsa-p384'}.get(key.curve.name, key.curve.name)
    if isinstance(key, rsa.RSAPrivateKey):
        return f'rsa-{key.key_size}'
    return _ml_dsa_name(key) or type(key).__name__


def authority_key_identifier_for(ca_cert: x509.Certificate) -> x509.AuthorityKeyIdentifier:
    """The Authority Key Identifier for anything *ca_cert* signs: leaves, CRLs,
    and the renewal identifiers that are computed from a leaf's AKI.

    Copied from the CA certificate's Subject Key Identifier when it has
    one: relying parties find the CA of a certificate or a CRL by matching
    this value against the SKI of the certificates they hold, and a CA made
    elsewhere (an imported intermediate) may have computed its SKI by another
    method than ours, so deriving it again from the key could name nothing
    they know. Only a CA certificate without an SKI gets one derived from its
    public key, the RFC 5280 4.2.1.2 method CertMate's own roots use, so for
    those nothing changes (#1554, #1562)."""
    try:
        ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    except x509.ExtensionNotFound:
        # A certificate's key may be of a type that cannot sign (X25519, say);
        # this one signs, so it is an issuer key.
        issuer_key = cast(CertificateIssuerPublicKeyTypes, ca_cert.public_key())
        return x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key)
    return x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski.value)


class PrivateCAGenerator:
    """
    Generates and manages a self-signed Certificate Authority for CertMate.
    Used for issuing client certificates.
    """

    # The subject the CA has always had. Kept exactly as it was so an install
    # that configures nothing sees no change: this CA signs client
    # certificates, and a different issuer name on a renewal would surprise
    # anything pinning it.
    DEFAULT_SUBJECT = {
        'country': 'CH',
        'state': 'Switzerland',
        'organization': 'CertMate',
        'organizational_unit': 'Certificate Authority',
        'common_name': 'CertMate CA',
    }

    # The keys a CA can be created with (#1421). RSA 4096 is what it always was, and stays
    # the default; ECDSA lets a whole client-certificate chain use one algorithm (an ECDSA
    # P-384 chain for WPA3-Enterprise 192-bit mode, for example). ML-DSA gives the CA a
    # post-quantum signature (#1584), only when chosen: a relying party verifies it only
    # with ML-DSA support (OpenSSL 3.5 or later). Read when the CA is created, like the
    # subject, and never again.
    DEFAULT_KEY_ALGORITHM = 'rsa-4096'
    KEY_ALGORITHMS = ('rsa-4096', 'ecdsa-p256', 'ecdsa-p384', *_ML_DSA_KEYS)

    _SUBJECT_OIDS = (
        ('country', NameOID.COUNTRY_NAME),
        ('state', NameOID.STATE_OR_PROVINCE_NAME),
        ('organization', NameOID.ORGANIZATION_NAME),
        ('organizational_unit', NameOID.ORGANIZATIONAL_UNIT_NAME),
        ('common_name', NameOID.COMMON_NAME),
    )

    def __init__(self, ca_dir: Path, subject: Optional[Dict[str, str]] = None,
                 key_algorithm: str | None = None):
        """
        Initialize Private CA Generator.

        Args:
            ca_dir: Directory to store CA private key and certificate
            key_algorithm: one of KEY_ALGORITHMS, for a CA created from here on; None is
                RSA 4096. Raises ValueError for anything else, before a key is written.
        """
        if key_algorithm is not None and key_algorithm not in self.KEY_ALGORITHMS:
            raise ValueError(f"key_algorithm must be one of {list(self.KEY_ALGORITHMS)}, "
                             f"got {key_algorithm!r}")
        self._key_algorithm = key_algorithm or self.DEFAULT_KEY_ALGORITHM
        self.ca_dir = Path(ca_dir)
        # Read when the CA is created and never again. initialize() returns
        # early when both files are present, so editing this later cannot
        # regenerate the CA and invalidate every certificate it has signed;
        # that is what the deliberate reset action is for (#578).
        self._subject = dict(subject) if subject else None
        self.ca_key_path = self.ca_dir / "ca.key"
        self.ca_cert_path = self.ca_dir / "ca.crt"
        self.ca_metadata_path = self.ca_dir / "ca_metadata.json"
        self.crl_path = self.ca_dir / "crl.pem"
        # The last CRL Number used, kept beside the CA so it outlives a restart.
        self.crl_number_path = self.ca_dir / "crl_number"

        self._ca_key = None
        self._ca_cert = None
        self._ca_loaded = False
        # One lock per ca_dir for the whole CRL read-modify-write. generate_crl
        # rebuilds crl.pem from the ENTIRE revoked set, and its callers
        # (ClientCertificateManager.revoke_certificate, CRLManager.update_crl)
        # each read that set and then regenerate. The per-identifier lock on a
        # revocation does NOT serialise this global rebuild: two revocations of
        # different certs take different identifier locks, so A can read the
        # revoked set before B commits and A's crl.pem write can land after B's,
        # dropping B's serial from the signed CRL even though both metadata files
        # say revoked and both calls returned success. Relying parties then
        # accept B's leaf until next_update. Hold this lock around
        # "list revoked -> generate_crl" in every caller so the rebuild is atomic.
        #
        # Keyed on the resolved ca_dir in a class-level registry, not stored per
        # instance: the factory makes one PrivateCAGenerator, but nothing stops a
        # second instance for the same ca_dir in the same process, and a per-
        # instance lock would let those two race the same crl.pem. Sharing by
        # path makes the guarantee actually process-wide for a given CA.
        #
        # Reentrant because generate_crl takes it as well (#1545): the CRL
        # Number is read, raised and stored there, and the ACME CA rebuilds its
        # CRL (after a revocation, and hourly) without going through the
        # callers above. Taking it inside generate_crl makes every rebuild of a
        # CA's CRL hand out its own number, whichever path reaches it.
        self._crl_lock = self._crl_lock_for(self.ca_dir)

    # ca_dir (resolved, as str) -> the shared CRL lock for that CA.
    _crl_locks: Dict[str, "threading.RLock"] = {}
    _crl_locks_mutex = threading.Lock()

    @classmethod
    def _crl_lock_for(cls, ca_dir: Path) -> "threading.RLock":
        key = str(Path(ca_dir).resolve())
        with cls._crl_locks_mutex:
            lock = cls._crl_locks.get(key)
            if lock is None:
                lock = threading.RLock()
                cls._crl_locks[key] = lock
            return lock

    @contextmanager
    def crl_lock(self):
        """Serialise the whole CRL read-modify-write (list revoked ->
        generate_crl -> write crl.pem). Callers hold it around BOTH the read of
        the revoked set and the generate_crl call, so a concurrent rebuild
        cannot interleave and drop a serial."""
        with self._crl_lock:
            yield

    @staticmethod
    def _atomic_write_bytes(path: Path, content: bytes, mode: int) -> None:
        """Write bytes atomically at the given mode: create a temp sibling
        (mkstemp creates it 0600, before any content is written), set the final
        mode, fsync, then rename over the destination.

        The previous open()-write-then-chmod pattern had two defects for the CA
        private key: a crash / SIGKILL / disk-full mid-write left a truncated,
        unrecoverable ca.key (corrupting the root of trust); and the file
        existed under the process umask (often 0644) for the window between
        create and chmod, briefly exposing the root CA private key to any local
        user. mkstemp is 0600 from the first byte and the rename is atomic, so a
        reader sees either the whole old file or the whole new one — never a
        partial write, and never a world-readable key. Mirrors
        LocalFileSystemBackend._atomic_write_bytes."""
        fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-", suffix=path.name)
        try:
            os.chmod(tmp_name, mode)
            with os.fdopen(fd, "wb") as f:
                f.write(content)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_name, path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def initialize(self, force: bool = False) -> bool:
        """
        Initialize CA if it doesn't exist.

        Args:
            force: Force regeneration even if CA exists

        Returns:
            True if CA was initialized/exists, False if error

        Raises:
            ValueError: the configured CA subject cannot produce a valid
                certificate. Deliberately not swallowed into a False return:
                the caller ignores that, so a mistyped country code would
                leave the instance with no CA at all and the confusing error
                would surface later, when someone tried to issue a client
                certificate.
        """
        # Before the try, and before anything touches the disk.
        self._build_subject()

        try:
            # Create CA directory if it doesn't exist
            self.ca_dir.mkdir(parents=True, exist_ok=True)

            cert_exists = self.ca_cert_path.exists()
            key_exists = self.ca_key_path.exists()

            # Check if CA already exists
            if cert_exists and key_exists and not force:
                logger.info("CA already exists, loading from disk")
                return self._load_ca()

            # Exactly one of the two present, and not a deliberate force: this is
            # a partial/damaged CA — a masked restore that brought back ca.crt
            # without ca.key (key material is excluded from share-safe backups),
            # a failed extraction, a file-level backup of one file, operator
            # error. Falling through to _generate_ca() would overwrite the
            # surviving half with a brand-new CA and NO backup (the backup is
            # gated on force below), silently destroying either the ca.crt every
            # deployed client already trusts, or the ONLY copy of the signing key
            # (after which no CRL can ever be signed for the old CA again — every
            # outstanding client cert becomes permanently unrevocable). Refuse,
            # and tell the operator to restore the missing half.
            if (cert_exists or key_exists) and not force:
                present = 'ca.crt' if cert_exists else 'ca.key'
                missing = 'ca.key' if cert_exists else 'ca.crt'
                logger.error(
                    "Partial CA on disk: %s is present but %s is missing. "
                    "Refusing to regenerate — that would destroy the surviving "
                    "%s with no backup. Restore %s from your backup and "
                    "restart. To deliberately discard this CA and generate a "
                    "new one, start once with force regeneration (which backs "
                    "up the existing files first).",
                    present, missing, present, missing)
                return False

            # Generate new CA (first run, or a forced regeneration).
            if force:
                logger.warning("Force regenerating CA - backing up existing CA")
                self._backup_existing_ca()

            logger.info("Generating new self-signed Certificate Authority")
            return self._generate_ca()

        except Exception as e:
            logger.error(f"Error initializing CA: {e}")
            return False

    def regenerate(self, subject: Optional[Dict[str, str]] = None,
                   key_algorithm: str | None = None) -> bool:
        """Back up the current CA and generate a new one.

        The only supported way to change the subject of a CA that already
        exists, because `initialize()` deliberately will not: re-reading the
        subject on every start would mean a settings edit silently replacing
        the CA, and every certificate it had signed would stop verifying.

        This does NOT remove the certificates the old CA signed. They become
        unverifiable the moment the key changes, so leaving them behind is not
        a kindness; ClientCertificateManager.reset_certificate_authority()
        does both halves together and is what callers should use.
        """
        if subject is not None:
            self._subject = dict(subject)
        if key_algorithm is not None:
            if key_algorithm not in self.KEY_ALGORITHMS:
                raise ValueError(f"key_algorithm must be one of {list(self.KEY_ALGORITHMS)}")
            self._key_algorithm = key_algorithm
        return self.initialize(force=True)

    def _build_subject(self) -> x509.Name:
        """The CA's subject, from configuration or from the default.

        A field left empty is omitted rather than written as an empty string:
        not every organisation has a state, and a subject carrying `ST=` with
        nothing after it is worse than one that does not mention it. The
        common name is the exception, because a CA with no CN is legal and
        unreadable in every certificate viewer, so it falls back.
        """
        configured = self._subject
        if configured is None:
            configured = self.DEFAULT_SUBJECT

        country = str(configured.get('country') or '').strip()
        if country and (len(country) != 2 or not country.isalpha()):
            # cryptography refuses this at signing time with a message about
            # attribute lengths, which is not something an operator can act
            # on. Refuse here, before anything is written, and say what the
            # value has to be: X.509 `C` is an ISO 3166-1 alpha-2 code.
            raise ValueError(
                f"CA subject country must be a two-letter ISO country code "
                f"(for example 'IT', 'CH', 'US'), got {country!r}"
            )

        attributes = []
        for field, oid in self._SUBJECT_OIDS:
            value = str(configured.get(field) or '').strip()
            if field == 'common_name' and not value:
                value = self.DEFAULT_SUBJECT['common_name']
            if field == 'country' and value:
                value = value.upper()
            if value:
                attributes.append(x509.NameAttribute(oid, value))
        return x509.Name(attributes)

    def _generate_ca(self) -> bool:
        """
        Generate a new self-signed CA certificate and private key.

        Returns:
            True if successful
        """
        try:
            logger.debug("Generating the CA's %s private key", self._key_algorithm)
            private_key: (rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey
                          | mldsa.MLDSA44PrivateKey | mldsa.MLDSA65PrivateKey
                          | mldsa.MLDSA87PrivateKey)
            if self._key_algorithm in _ML_DSA_KEYS:
                private_key = _ML_DSA_KEYS[self._key_algorithm].generate()
            elif self._key_algorithm == 'rsa-4096':
                private_key = rsa.generate_private_key(
                    public_exponent=65537,
                    key_size=4096,
                    backend=default_backend()
                )
            else:
                private_key = ec.generate_private_key(
                    ec.SECP384R1() if self._key_algorithm == 'ecdsa-p384' else ec.SECP256R1())

            # Create CA subject and issuer (same for self-signed)
            subject = issuer = self._build_subject()

            # Build CA certificate
            cert_builder = x509.CertificateBuilder()
            cert_builder = cert_builder.subject_name(subject)
            cert_builder = cert_builder.issuer_name(issuer)
            cert_builder = cert_builder.public_key(private_key.public_key())
            cert_builder = cert_builder.serial_number(x509.random_serial_number())

            # Validity: 10 years for CA. Backdated like the leaves it
            # signs — a CA that is not yet valid invalidates the whole chain,
            # so this is the one that matters most on a fresh install.
            not_valid_before = datetime.now(timezone.utc) - CLOCK_SKEW
            not_valid_after = (datetime.now(timezone.utc)
                               + timedelta(days=3650))
            cert_builder = cert_builder.not_valid_before(not_valid_before)
            cert_builder = cert_builder.not_valid_after(not_valid_after)

            # Add CA extensions
            cert_builder = cert_builder.add_extension(
                x509.BasicConstraints(ca=True, path_length=None),
                critical=True
            )
            cert_builder = cert_builder.add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True
            )
            cert_builder = cert_builder.add_extension(
                x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
                critical=False
            )

            # Self-sign the certificate
            ca_cert = cert_builder.sign(
                private_key,
                _signature_hash(private_key),
                backend=default_backend()
            )

            # Save private key (PEM format) atomically at 0600. The key is
            # 0600 from the first byte on disk (never world-readable under the
            # umask) and a crash mid-write cannot corrupt the root of trust.
            logger.debug(f"Saving CA private key to {self.ca_key_path}")
            self._atomic_write_bytes(
                self.ca_key_path,
                private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    # An ML-DSA key has no traditional (PKCS#1-style) form, only PKCS#8.
                    # RSA and EC keep the form they were always written in.
                    format=(serialization.PrivateFormat.PKCS8 if _ml_dsa_name(private_key)
                            else serialization.PrivateFormat.TraditionalOpenSSL),
                    encryption_algorithm=serialization.NoEncryption()
                ),
                0o600,
            )
            logger.debug("Wrote CA private key at 0600 (atomic)")

            # Save certificate (PEM format) atomically so a crash never leaves a
            # half-written CA cert. 0600: the CA cert is served over HTTP by
            # certmate, not read off disk by other local users, so there is no
            # reason to make the CA's own directory world-readable (defence in
            # depth; also unlike leaf certs which a co-located web server reads).
            logger.debug(f"Saving CA certificate to {self.ca_cert_path}")
            self._atomic_write_bytes(
                self.ca_cert_path,
                ca_cert.public_bytes(serialization.Encoding.PEM),
                0o600,
            )

            # Save metadata
            self._save_ca_metadata(ca_cert, private_key)

            # Load into memory
            self._ca_key = private_key
            self._ca_cert = ca_cert
            self._ca_loaded = True

            logger.info(f"Successfully generated CA (valid until {not_valid_after.isoformat()})")
            return True

        except Exception as e:
            logger.error(f"Error generating CA: {e}")
            return False

    def _load_ca(self) -> bool:
        """
        Load CA certificate and private key from disk.

        Returns:
            True if successful
        """
        try:
            if not self.ca_cert_path.exists() or not self.ca_key_path.exists():
                logger.warning("CA files not found")
                return False

            # Load private key
            with open(self.ca_key_path, 'rb') as f:
                self._ca_key = serialization.load_pem_private_key(
                    f.read(),
                    password=None,
                    backend=default_backend()
                )

            # Load certificate
            with open(self.ca_cert_path, 'rb') as f:
                cert_data = f.read()
                self._ca_cert = x509.load_pem_x509_certificate(
                    cert_data,
                    backend=default_backend()
                )

            # The key and the certificate are loaded from two separate files,
            # and nothing guarantees they are the same generation. A share-safe
            # backup carries ca.crt but not ca.key (key material is excluded),
            # so restoring one over a node whose ca.key was regenerated leaves
            # a matched-by-filename, mismatched-by-content pair. Loading it and
            # signing anyway is silent corruption: leaf certs then fail
            # `verify_directly_issued_by(published_ca_cert)`, and a CRL signed
            # with the wrong key is discarded as unauthentic — revocation fails
            # open. Refuse the pair unless the public keys actually match.
            cert_pub = self._ca_cert.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo)
            key_pub = self._ca_key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo)
            if cert_pub != key_pub:
                logger.error(
                    "CA private key does not match CA certificate — the pair is "
                    "from different generations (e.g. a share-safe backup "
                    "restored ca.crt without ca.key). Refusing to load: signing "
                    "with a mismatched key silently produces certificates and "
                    "CRLs that no relying party will accept.")
                self._ca_loaded = False
                self._ca_key = None
                self._ca_cert = None
                return False

            # Check CA certificate expiry
            if datetime.now(timezone.utc) > self._ca_cert.not_valid_after_utc:
                logger.error("CA certificate has expired — cannot sign new certificates")
                self._ca_loaded = False
                return False

            self._ca_loaded = True
            logger.info("CA loaded successfully")
            return True

        except Exception as e:
            logger.error(f"Error loading CA: {e}")
            return False

    def _save_ca_metadata(self, cert: x509.Certificate, key) -> bool:
        """
        Save CA metadata to JSON file.

        Args:
            cert: X.509 certificate
            key: Private key

        Returns:
            True if successful
        """
        try:
            # Extract certificate details
            cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            common_name = cn[0].value if cn else "CertMate CA"

            metadata = {
                "type": "ca",
                "common_name": common_name,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "expires_at": cert.not_valid_after_utc.isoformat(),
                "serial_number": str(cert.serial_number),
                # An ML-DSA key has no size in bits: its parameter set is in key_algorithm.
                "key_size": getattr(key, 'key_size', None),
                "key_algorithm": _key_algorithm_of(key),
                # Read off the certificate, not retyped. These were hardcoded
                # to CH / CertMate, which was true only while the subject was,
                # and would have started lying the moment it became
                # configurable (#578).
                "issuer": {
                    field: (
                        cert.subject.get_attributes_for_oid(oid)[0].value
                        if cert.subject.get_attributes_for_oid(oid) else None
                    )
                    for field, oid in self._SUBJECT_OIDS
                }
            }

            # Non-secret metadata, but the whole CA dir is certmate-internal
            # (certmate is the only on-disk reader; the CA cert is served over
            # HTTP, not read off disk by other users), so keep it 0600 like the
            # rest of the CA material. Written atomically so a crash never
            # leaves a truncated / unparseable JSON file behind.
            self._atomic_write_bytes(
                self.ca_metadata_path,
                json.dumps(metadata, indent=2).encode("utf-8"),
                0o600,
            )

            logger.debug(f"Saved CA metadata to {self.ca_metadata_path}")
            return True

        except Exception as e:
            logger.error(f"Error saving CA metadata: {e}")
            return False

    def _backup_existing_ca(self) -> bool:
        """
        Backup existing CA files before regeneration.

        Returns:
            True if successful
        """
        try:
            # Nothing to back up only when BOTH files are absent. Guarding on
            # ca.crt alone skipped the backup for a key-only partial CA, so a
            # force=True regeneration from that state would overwrite the only
            # copy of ca.key with no backup. The per-file copies below already
            # handle whichever files are present.
            if not self.ca_cert_path.exists() and not self.ca_key_path.exists():
                return True

            # Create backup directory
            backup_dir = self.ca_dir / "backups"
            backup_dir.mkdir(exist_ok=True)

            timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

            # Backup files
            import shutil
            if self.ca_key_path.exists():
                shutil.copy(self.ca_key_path, backup_dir / f"ca_{timestamp}.key")
            if self.ca_cert_path.exists():
                shutil.copy(self.ca_cert_path, backup_dir / f"ca_{timestamp}.crt")
            if self.ca_metadata_path.exists():
                shutil.copy(self.ca_metadata_path, backup_dir / f"ca_metadata_{timestamp}.json")

            logger.info(f"Backed up existing CA to {backup_dir}")
            return True

        except Exception as e:
            logger.error(f"Error backing up CA: {e}")
            return False

    def is_ca_loaded(self) -> bool:
        """Check if CA is loaded in memory and not expired."""
        if self._ca_loaded and self._ca_cert is not None:
            if datetime.now(timezone.utc) > self._ca_cert.not_valid_after_utc:
                logger.error("CA certificate has expired at runtime — marking as unloaded")
                self._ca_loaded = False
                return False
        return self._ca_loaded and self._ca_key is not None and self._ca_cert is not None

    def get_ca_certificate(self) -> Optional[x509.Certificate]:
        """Get loaded CA certificate."""
        if not self._ca_loaded:
            self._load_ca()
        return self._ca_cert

    def get_ca_private_key(self):
        """Get loaded CA private key."""
        if not self._ca_loaded:
            self._load_ca()
        return self._ca_key

    def get_ca_cert_pem(self) -> Optional[bytes]:
        """Get CA certificate as PEM bytes."""
        if not self.ca_cert_path.exists():
            return None
        return self.ca_cert_path.read_bytes()

    def get_ca_metadata(self) -> Optional[Dict[str, Any]]:
        """Get CA metadata from file."""
        if not self.ca_metadata_path.exists():
            return None
        try:
            with open(self.ca_metadata_path, 'r') as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"Error reading CA metadata: {e}")
            return None

    def export_ca_cert(self, output_path: Path) -> bool:
        """
        Export CA certificate to a file.

        Args:
            output_path: Where to save the certificate

        Returns:
            True if successful
        """
        try:
            if not self.ca_cert_path.exists():
                logger.error("CA certificate not found")
                return False

            import shutil
            shutil.copy(self.ca_cert_path, output_path)
            logger.info(f"Exported CA certificate to {output_path}")
            return True

        except Exception as e:
            logger.error(f"Error exporting CA certificate: {e}")
            return False

    def sign_certificate_request(
        self,
        csr: x509.CertificateSigningRequest,
        days_valid: int = 365,
        extended_key_usage: list = None
    ) -> Optional[x509.Certificate]:
        """
        Sign a Certificate Signing Request (CSR).

        Args:
            csr: X.509 CSR to sign
            days_valid: Days until certificate expires (default 365)
            extended_key_usage: List of extended key usage strings (e.g., ['clientAuth'])

        Returns:
            Signed X.509 certificate or None if error
        """
        try:
            if not self.is_ca_loaded():
                logger.error("CA not loaded")
                return None

            # Create certificate from CSR
            cert_builder = x509.CertificateBuilder()
            cert_builder = cert_builder.subject_name(csr.subject)
            # The issuer of the certificate is the CA that signs it: its
            # subject, as for the CRL below (#1537).
            cert_builder = cert_builder.issuer_name(self._ca_cert.subject)
            cert_builder = cert_builder.public_key(csr.public_key())
            cert_builder = cert_builder.serial_number(x509.random_serial_number())

            # Validity. Backdated by CLOCK_SKEW: a certificate stamped
            # notBefore=now is not yet valid to any relying party whose clock
            # is a second fast, and a client certificate is routinely used
            # the moment it is issued. Public CAs backdate for the same
            # reason. The window only widens, so nothing that accepted a
            # certificate before stops accepting one.
            not_valid_before = datetime.now(timezone.utc) - CLOCK_SKEW
            not_valid_after = (datetime.now(timezone.utc)
                               + timedelta(days=days_valid))
            cert_builder = cert_builder.not_valid_before(not_valid_before)
            cert_builder = cert_builder.not_valid_after(not_valid_after)

            # Do NOT copy BasicConstraints / KeyUsage verbatim from the CSR.
            # A CSR carrying BasicConstraints(ca=True) + KeyUsage(keyCertSign)
            # would otherwise mint a CA-capable certificate under CertMate's
            # root, letting the holder issue trusted certs for any name. Pin a
            # leaf profile instead: ca=False (critical) and a fixed leaf
            # KeyUsage. Only SubjectAlternativeName is carried over from the CSR.
            cert_builder = cert_builder.add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True,
            )
            cert_builder = cert_builder.add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    # An RSA operation only: an EC (or EdDSA, ML-DSA) leaf signs, and
                    # keyEncipherment on it is wrong under RFC 5480 (#1421, roadmap T2.2).
                    key_encipherment=isinstance(csr.public_key(), rsa.RSAPublicKey),
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            try:
                san = csr.extensions.get_extension_for_oid(
                    ExtensionOID.SUBJECT_ALTERNATIVE_NAME
                )
                cert_builder = cert_builder.add_extension(
                    san.value, critical=san.critical
                )
            except x509.ExtensionNotFound:
                pass

            # Add extended key usage if specified
            if extended_key_usage:
                try:
                    eku_list = []
                    for oid_string in extended_key_usage:
                        if oid_string == "clientAuth":
                            eku_list.append(x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH)
                        elif oid_string == "serverAuth":
                            eku_list.append(x509.oid.ExtendedKeyUsageOID.SERVER_AUTH)
                        elif oid_string == "codeSigning":
                            eku_list.append(x509.oid.ExtendedKeyUsageOID.CODE_SIGNING)
                        elif oid_string == "timeStamping":
                            eku_list.append(x509.oid.ExtendedKeyUsageOID.TIME_STAMPING)

                    if eku_list:
                        # Remove any existing EKU extension
                        try:
                            cert_builder._extensions = [
                                ext for ext in cert_builder._extensions
                                if ext.oid != x509.oid.ExtensionOID.EXTENDED_KEY_USAGE
                            ]
                        except (AttributeError, TypeError) as eku_error:
                            logger.debug(f"Could not remove existing EKU extension: {eku_error}")

                        cert_builder = cert_builder.add_extension(
                            x509.ExtendedKeyUsage(eku_list),
                            critical=True
                        )
                except Exception as e:
                    logger.warning(f"Error adding extended key usage: {e}")

            # Add subject key identifier
            cert_builder = cert_builder.add_extension(
                x509.SubjectKeyIdentifier.from_public_key(csr.public_key()),
                critical=False
            )

            # Add authority key identifier: the CA's own SKI, as the CRL carries
            # it, so a leaf from a CA made elsewhere names a CA one holds (#1562).
            cert_builder = cert_builder.add_extension(
                authority_key_identifier_for(self._ca_cert),
                critical=False
            )

            # Sign the certificate
            signed_cert = cert_builder.sign(
                self._ca_key,
                _signature_hash(self._ca_key),
                backend=default_backend()
            )

            logger.info(f"Successfully signed certificate (serial: {signed_cert.serial_number})")
            return signed_cert

        except Exception as e:
            logger.error(f"Error signing certificate: {e}")
            return None

    # RFC 5280 5.2.3: a CRL Number is at most 20 octets, and DER encodes the
    # integer signed, so the largest one that fits is 2**159 - 1.
    _MAX_CRL_NUMBER = 2 ** 159 - 1

    def _authority_key_identifier(self) -> x509.AuthorityKeyIdentifier:
        """The Authority Key Identifier of this CA: see authority_key_identifier_for."""
        ca_cert = self.get_ca_certificate()
        if ca_cert is None:
            raise ValueError("CA not loaded")
        return authority_key_identifier_for(ca_cert)

    def _read_crl_number_file(self) -> int:
        """The last CRL Number stored beside the CA, or 0 when none is readable."""
        try:
            value = int(self.crl_number_path.read_text(encoding="ascii").strip())
        except FileNotFoundError:
            return 0
        except (OSError, ValueError) as e:
            logger.warning("Ignoring unreadable CRL number file %s: %s", self.crl_number_path, e)
            return 0
        return value if 0 <= value <= self._MAX_CRL_NUMBER else 0

    def _read_published_crl_number(self) -> int:
        """The CRL Number of the crl.pem on disk, or 0 when it has none.

        Its signature is not checked: the number only keeps the next one from
        going backwards, and a CRL written by an older CertMate has none."""
        try:
            crl = x509.load_pem_x509_crl(self.crl_path.read_bytes())
            value = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
        except FileNotFoundError:
            return 0
        except (OSError, ValueError, x509.ExtensionNotFound):
            return 0
        return value if 0 <= value <= self._MAX_CRL_NUMBER else 0

    def _next_crl_number(self) -> int:
        """Allocate the number of the CRL about to be signed. Caller holds crl_lock.

        One more than the larger of the stored counter and the published CRL's
        number, so a lost or stale counter file (a restored backup, a CA
        directory made by hand) cannot hand out a number a relying party has
        already seen. Stored before the CRL is signed: a crash between the two
        leaves a gap, which RFC 5280 allows, never a number used twice."""
        number = max(self._read_crl_number_file(), self._read_published_crl_number()) + 1
        if number > self._MAX_CRL_NUMBER:
            raise ValueError("CRL Number would exceed the 20 octets RFC 5280 allows")
        self._atomic_write_bytes(self.crl_number_path, f"{number}\n".encode("ascii"), 0o600)
        return number

    def generate_crl(self, revoked_serials: list = None) -> Optional[bytes]:
        """
        Generate a Certificate Revocation List (CRL).

        Args:
            revoked_serials: List of revoked entries. Each entry may be either:
                * an int serial number (revocation_date defaults to now, no
                  reason) — the legacy shape, kept for backward compatibility;
                * a dict carrying the persisted revocation record, e.g.
                  ``{"serial_number": <int|str>, "revoked_at": <iso str>,
                  "reason_revoked": <str>}`` (the ``reason`` key is also
                  accepted). The entry's revocation_date is taken from
                  ``revoked_at`` and a CRLReason extension is added when a
                  meaningful reason is present. Threading the persisted date
                  through is what keeps a later regeneration from rewriting
                  every older entry's revocation_date to "now" (which breaks
                  date-sensitive validation).

        Returns:
            CRL as PEM bytes or None if error
        """
        # Held around the number's allocation and the write of crl.pem, so two
        # rebuilds of one CA cannot take the same number or publish out of order.
        with self._crl_lock:
            return self._generate_crl_locked(revoked_serials)

    def _generate_crl_locked(self, revoked_serials: list | None) -> bytes | None:
        try:
            if not self.is_ca_loaded():
                logger.error("CA not loaded")
                return None

            # Build CRL
            crl_builder = x509.CertificateRevocationListBuilder()
            # The CA that signs the CRL is its issuer (RFC 5280, 5.1.2.3): its
            # subject, which differs from its issuer once it is an intermediate.
            crl_builder = crl_builder.issuer_name(self._ca_cert.subject)
            crl_builder = crl_builder.last_update(datetime.now(timezone.utc))
            crl_builder = crl_builder.next_update(datetime.now(timezone.utc) + timedelta(days=7))
            # RFC 5280 5.2.1 and 5.2.3: a conforming CRL names the key that
            # signed it and carries a number that only grows, both non-critical.
            crl_builder = crl_builder.add_extension(self._authority_key_identifier(), critical=False)
            crl_builder = crl_builder.add_extension(
                x509.CRLNumber(self._next_crl_number()), critical=False)

            # Add revoked certificates, preserving each entry's persisted
            # revocation date and reason.
            count = 0
            if revoked_serials:
                for entry in revoked_serials:
                    if isinstance(entry, dict):
                        raw_serial = entry.get("serial_number", 0)
                        revoked_at = entry.get("revoked_at")
                        reason = entry.get("reason_revoked", entry.get("reason"))
                    else:
                        raw_serial = entry
                        revoked_at = None
                        reason = None

                    try:
                        serial = int(raw_serial)
                    except (ValueError, TypeError):
                        logger.warning("Skipping unparseable revoked serial %r", raw_serial)
                        continue
                    if serial <= 0:
                        continue

                    revoked_cert = x509.RevokedCertificateBuilder()
                    revoked_cert = revoked_cert.serial_number(serial)
                    revoked_cert = revoked_cert.revocation_date(_parse_revoked_at(revoked_at))
                    flag = _reason_to_flag(reason)
                    if flag is not None:
                        revoked_cert = revoked_cert.add_extension(
                            x509.CRLReason(flag), critical=False
                        )
                    crl_builder = crl_builder.add_revoked_certificate(revoked_cert.build())
                    count += 1

            # Sign CRL
            crl = crl_builder.sign(
                private_key=self._ca_key,
                algorithm=_signature_hash(self._ca_key),
                backend=default_backend()
            )

            # Save CRL atomically so a crash mid-write cannot leave relying
            # parties fetching a truncated CRL. 0600: certmate serves the CRL
            # over HTTP (get_crl_pem reads it as its own user), so the CA dir
            # stays fully non-world-readable.
            crl_pem = crl.public_bytes(serialization.Encoding.PEM)
            self._atomic_write_bytes(self.crl_path, crl_pem, 0o600)

            logger.info(f"Generated CRL with {count} revoked certificates")
            return crl_pem

        except Exception as e:
            logger.error(f"Error generating CRL: {e}")
            return None

    def get_crl_pem(self) -> Optional[bytes]:
        """Get CRL as PEM bytes."""
        if not self.crl_path.exists():
            return None
        return self.crl_path.read_bytes()


def client_ca_subject_from_environment() -> dict[str, str] | None:
    """The client CA's subject as the deployment declares it, or None.

    `client_ca_subject` in settings.json is read when the CA is created, which
    on a fresh install is the first start — before anyone could have POSTed it.
    So a container that wanted its own name on the CA had to boot once with
    `C=CH, O=CertMate`, then be reset through the API. These variables let the
    environment say it up front:

        CERTMATE_CLIENT_CA_COUNTRY              C   (ISO 3166-1 alpha-2)
        CERTMATE_CLIENT_CA_STATE                ST
        CERTMATE_CLIENT_CA_ORGANIZATION         O
        CERTMATE_CLIENT_CA_ORGANIZATIONAL_UNIT  OU
        CERTMATE_CLIENT_CA_COMMON_NAME          CN

    A variable that is not set keeps the default for its field, so setting
    only the organisation does not also strip the state.

    Empty counts as not set. The shipped compose files pass each variable as
    `VAR=${VAR:-}`, so every one of them reaches the container — empty when
    the operator said nothing. Reading empty as "leave the field out" would
    have turned an install that configures nothing into a CA named only
    `CN=CertMate CA`. To leave a field out deliberately, use
    `client_ca_subject` or the `subject` of the reset endpoint, where an
    empty value already means exactly that.

    Each name is written out rather than built in a loop, because
    tests/test_every_env_var_is_documented.py finds the variables by reading
    literal names at the call site.
    """
    declared = {
        'country': os.environ.get('CERTMATE_CLIENT_CA_COUNTRY'),
        'state': os.environ.get('CERTMATE_CLIENT_CA_STATE'),
        'organization': os.environ.get('CERTMATE_CLIENT_CA_ORGANIZATION'),
        'organizational_unit': os.environ.get('CERTMATE_CLIENT_CA_ORGANIZATIONAL_UNIT'),
        'common_name': os.environ.get('CERTMATE_CLIENT_CA_COMMON_NAME'),
    }
    present = {field: value.strip() for field, value in declared.items()
               if value and value.strip()}
    if not present:
        return None
    subject = dict(PrivateCAGenerator.DEFAULT_SUBJECT)
    subject.update(present)
    return subject


def client_ca_key_algorithm_from_environment() -> str | None:
    """CERTMATE_CLIENT_CA_KEY_ALGORITHM: the key a new client CA is created with (#1421).

    Read like the CERTMATE_CLIENT_CA_* subject variables: only when a CA is created, on
    first start or on a reset that names none, never to replace one that exists. Unset or
    empty is None (RSA 4096). Anything else outside PrivateCAGenerator.KEY_ALGORITHMS
    raises, naming the variable, so the instance stops before a key is written.
    """
    return checked_key_algorithm('CERTMATE_CLIENT_CA_KEY_ALGORITHM',
                                 os.environ.get('CERTMATE_CLIENT_CA_KEY_ALGORITHM'))


def checked_key_algorithm(variable: str, value: str | None) -> str | None:
    """*value*, read from the environment *variable*, as a CA key: one of
    PrivateCAGenerator.KEY_ALGORITHMS, None when unset or empty, and a ValueError naming
    the variable for anything else. For the client CA's variable and the ACME server's
    (CERTMATE_ACME_CA_KEY_ALGORITHM, #1586)."""
    value = (value or '').strip()
    if not value:
        return None
    if value not in PrivateCAGenerator.KEY_ALGORITHMS:
        raise ValueError(f"{variable} must be one of "
                         f"{list(PrivateCAGenerator.KEY_ALGORITHMS)}, got {value!r}")
    return value


def resolve_client_ca_subject(settings: dict[str, Any] | None) -> dict[str, str] | None:
    """The subject a new client CA is created with: settings, then environment.

    `client_ca_subject` in settings wins because it is the more deliberate act —
    someone sent it through the API or the settings file for this instance —
    while the environment is the bootstrap for an instance that has no settings
    yet. None means the built-in default.

    Like the setting, the result only matters when a CA is created: on first
    start, or on POST /api/client-certs/ca/reset without a `subject`. An
    existing CA is never replaced because either of them changed.
    """
    configured = (settings or {}).get('client_ca_subject')
    if isinstance(configured, dict) and configured:
        return configured
    return client_ca_subject_from_environment()
