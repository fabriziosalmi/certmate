"""
Client Certificate Manager for CertMate
Handles creation, management, renewal, and revocation of client certificates
"""

import logging
import json
import shutil
import threading
import os
import re
from pathlib import Path
from datetime import datetime, timedelta
from .utils import utc_now
from typing import Optional, List, Dict, Any, Tuple
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

from .private_ca import PrivateCAGenerator, _ml_dsa_name
from .csr_handler import CSRHandler
from .constants import MIN_CERTIFICATE_VALIDITY_DAYS, MAX_CERTIFICATE_VALIDITY_DAYS

logger = logging.getLogger(__name__)

# The subject's country and state when the caller names neither. These were
# hardcoded at the CSR call, so every client identity CertMate has ever issued
# says C=CH, ST=Switzerland regardless of who ran it. They are the defaults
# rather than "omit when unset" deliberately: changing the subject DN of newly
# issued certificates would stop the new cohort matching an mTLS allowlist or
# per-DN authorization rule that the old cohort matches.
DEFAULT_COUNTRY = "CH"
DEFAULT_STATE = "Switzerland"

# The organisation and unit a client certificate carries when the caller names
# neither. Literal defaults in the API, the CSV batch and the manager's
# signature until they were named here, for the same reason as the two above:
# kept as they were, so an instance that declares nothing issues exactly what
# it always issued.
DEFAULT_ORGANIZATION = "CertMate"
DEFAULT_ORGANIZATIONAL_UNIT = "Users"


# The same two defaults, as this deployment declares them. Read on every call
# rather than once at import, so the value in force is the one in the process
# environment now — which is also what lets a test set it. The constants above
# stay the answer when nothing is declared, for the allowlist reason given
# there: an instance that sets nothing issues exactly what it always issued.
#
# These apply to every certificate issued without an explicit country or
# state: the create endpoint when the request leaves them out, CSV batches,
# and renewals, which re-issue from metadata that does not record either.


def default_client_country() -> str:
    """CERTMATE_CLIENT_CERT_DEFAULT_COUNTRY, upper-cased, or DEFAULT_COUNTRY."""
    declared = (os.environ.get('CERTMATE_CLIENT_CERT_DEFAULT_COUNTRY') or '').strip()
    return declared.upper() if declared else DEFAULT_COUNTRY


def default_client_state() -> str:
    """CERTMATE_CLIENT_CERT_DEFAULT_STATE, or DEFAULT_STATE."""
    declared = (os.environ.get('CERTMATE_CLIENT_CERT_DEFAULT_STATE') or '').strip()
    return declared or DEFAULT_STATE


def default_client_organization() -> str:
    """CERTMATE_CLIENT_CERT_DEFAULT_ORGANIZATION, or DEFAULT_ORGANIZATION."""
    declared = (os.environ.get('CERTMATE_CLIENT_CERT_DEFAULT_ORGANIZATION') or '').strip()
    return declared or DEFAULT_ORGANIZATION


def default_client_organizational_unit() -> str:
    """CERTMATE_CLIENT_CERT_DEFAULT_ORGANIZATIONAL_UNIT, or DEFAULT_ORGANIZATIONAL_UNIT."""
    declared = (os.environ.get('CERTMATE_CLIENT_CERT_DEFAULT_ORGANIZATIONAL_UNIT') or '').strip()
    return declared or DEFAULT_ORGANIZATIONAL_UNIT


def check_client_certificate_defaults() -> None:
    """Refuse a declared default that no certificate could carry.

    Called once at startup. Left to the first issuance instead, a mistyped
    `CERTMATE_CLIENT_CERT_DEFAULT_COUNTRY=Spain` would surface as a 400 to
    whoever happened to create the next client certificate — or, for a
    renewal, as a scheduled job failing at night — with nothing pointing at
    the environment. X.509 `C` is an ISO 3166-1 alpha-2 code.
    """
    country = default_client_country()
    if len(country) != 2 or not country.isalpha():
        raise ValueError(
            f"CERTMATE_CLIENT_CERT_DEFAULT_COUNTRY must be a two-letter ISO "
            f"country code (for example 'ES', 'IT', 'US'), got {country!r}")
    if len(default_client_state()) > 128:
        raise ValueError(
            "CERTMATE_CLIENT_CERT_DEFAULT_STATE must be 128 characters or less")
    # 64 is what the create endpoint accepts for each, and the X.509 upper
    # bound for O and OU (RFC 5280, ub-organization-name / ub-organizational-unit-name).
    if len(default_client_organization()) > 64:
        raise ValueError(
            "CERTMATE_CLIENT_CERT_DEFAULT_ORGANIZATION must be 64 characters or less")
    if len(default_client_organizational_unit()) > 64:
        raise ValueError(
            "CERTMATE_CLIENT_CERT_DEFAULT_ORGANIZATIONAL_UNIT must be 64 characters or less")


# Characters allowed verbatim in the on-disk identifier slug. Anything else
# (path separators, NUL, unicode, ...) is collapsed to '-'; runs of '.' are
# then collapsed so a '..' traversal token can never survive. The allowed set
# mirrors _validate_identifier's _SAFE_IDENTIFIER_RE, so a benign CN such as
# 'svc.example.com' slugifies to itself — byte-for-byte the same identifier the
# old `.lower().replace(' ', '-')` produced — while '/', '\\' and '..' cannot.
_CN_SLUG_STRIP_RE = re.compile(r'[^a-z0-9._-]+')


def _slugify_common_name(common_name: str) -> str:
    """Reduce a certificate Common Name to a filesystem-safe slug.

    Lowercases, replaces every run of disallowed characters with a single '-',
    collapses any run of dots to one (killing the '..' traversal token), and
    strips leading separators so the result starts with an alphanumeric. The
    output therefore matches ``_SAFE_IDENTIFIER_RE`` (or falls back to 'client'
    when the CN slugifies to empty) and can never contain '/', '\\', '..' or
    NUL. The full Common Name is still preserved verbatim in the certificate
    subject and metadata — only the directory/file naming uses the slug.
    """
    slug = _CN_SLUG_STRIP_RE.sub('-', (common_name or '').strip().lower())
    slug = re.sub(r'\.{2,}', '.', slug)   # collapse '..'+ so no traversal token
    slug = slug.lstrip('.-_')             # _SAFE_IDENTIFIER_RE needs alnum first
    return slug or 'client'


def _key_shape(key_type, key_size, elliptic_curve):
    """The create_csr keyword arguments for a key shape; nothing chosen is RSA 2048."""
    if key_type is None and key_size is None and elliptic_curve is None:
        return {'key_type': 'rsa', 'key_size': 2048, 'elliptic_curve': None}
    if key_type == 'ecdsa':
        return {'key_type': 'ecdsa', 'key_size': None, 'elliptic_curve': elliptic_curve}
    return {'key_type': key_type, 'key_size': key_size, 'elliptic_curve': None}


def _key_options_of(certificate):
    """key_type/key_size/elliptic_curve of a certificate's key, None for another algorithm.

    An ML-DSA key, which only a CSR brings (#1585), is named by its parameter set
    (ml-dsa-44, ml-dsa-65, ml-dsa-87), with no size and no curve. CertMate never generates
    one, and a CSR-issued certificate is not renewed server-side (#422), so this name never
    reaches key generation.
    """
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    key = certificate.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return {'key_type': 'rsa', 'key_size': key.key_size, 'elliptic_curve': None}
    if isinstance(key, ec.EllipticCurvePublicKey):
        return {'key_type': 'ecdsa', 'key_size': None, 'elliptic_curve': key.curve.name}
    return {'key_type': _ml_dsa_name(key), 'key_size': None, 'elliptic_curve': None}


def _key_usage_names(certificate):
    """The key usage bits the certificate carries, by the names the record always used."""
    try:
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return []
    return [name for name, on in (('digitalSignature', usage.digital_signature),
                                  ('keyEncipherment', usage.key_encipherment)) if on]


class ClientCertificateManager:
    """
    Manages client certificates for mTLS, VPN, and user authentication.
    """

    def __init__(self, client_certs_dir: Path, private_ca: PrivateCAGenerator):
        """
        Initialize Client Certificate Manager.

        Args:
            client_certs_dir: Directory to store client certificates
            private_ca: PrivateCAGenerator instance for signing
        """
        self.client_certs_dir = Path(client_certs_dir)
        self.private_ca = private_ca

        # Per-identifier lock over metadata.json.
        #
        # Re-reading immediately before the write narrowed the renew/revoke
        # lost-update window from the length of a signature to a few
        # microseconds, but narrow is not closed: two unlocked
        # read-modify-writes can still interleave, and then either the
        # revocation or the supersede marker is the one that disappears
        # (Copilot, #603). Held only around the metadata sections — never
        # around the signing — so renewals do not serialise on each other.
        self._metadata_locks: dict[str, threading.Lock] = {}
        self._metadata_locks_mutex = threading.Lock()

        # Create subdirectories for different cert types
        self.vpn_certs_dir = self.client_certs_dir / "vpn"
        self.api_certs_dir = self.client_certs_dir / "api"
        self.other_certs_dir = self.client_certs_dir / "other"

        self._ensure_directories()

        # Optional audit logger (injected by the factory) so unattended client
        # certificate renewals are recorded with actor.kind='scheduler'.
        self._audit_logger = None
        self._renewal_job_id = 'client_certificate_renewal_check'

    def set_audit_logger(self, audit_logger):
        """Wire an AuditLogger so scheduled client-cert renewals are recorded."""
        self._audit_logger = audit_logger

    def _audit_scheduled_renew(self, identifier, status, error=None):
        """Emit an attributed audit record for an unattended client-cert
        renewal. No-op when no audit logger is wired; never raises."""
        if not self._audit_logger:
            return
        try:
            from .audit_context import audit_context_for_scheduler
            ctx = audit_context_for_scheduler(self._renewal_job_id)
            self._audit_logger.log_operation(
                operation='renew', resource_type='client_certificate',
                resource_id=str(identifier), status=status,
                error=(str(error)[:500] if error else None),
                user=ctx.get('user'), ip_address=ctx.get('ip'),
                actor=ctx.get('actor'), trigger=ctx.get('trigger'),
            )
        except Exception:  # pragma: no cover - defensive
            logger.debug("Failed to emit scheduled client-cert renew audit")

    def _audit_ca_reset(self, removed: int, actor: Optional[str]) -> None:
        """Record the reset. Same shape as _audit_scheduled_renew above.

        Guarded, and the guard is the point: the reset has already happened by
        the time this runs. Failing to record it is bad; letting the failure
        propagate would be worse, because the caller would see an error, retry,
        and regenerate the CA a second time.
        """
        if not self._audit_logger:
            return
        try:
            # The structured attribution every other record carries ({kind, label}), from the
            # request this runs in. `actor` here is a username, and passing it as the actor made
            # this the one audit record whose `actor` was a string (found by the route walk).
            from .audit_context import audit_context_from_request
            ctx = audit_context_from_request()
            self._audit_logger.log_operation(
                operation='ca_reset', resource_type='client_ca',
                resource_id='client-ca', status='success',
                error=None,
                details={'certificates_removed': removed},
                user=actor or ctx.get('user'), ip_address=ctx.get('ip'),
                actor=ctx.get('actor'), trigger=ctx.get('trigger'),
            )
        except Exception:  # pragma: no cover - defensive
            logger.error(
                'Client CA was reset and %d certificate(s) removed, but the '
                'audit record could not be written.', removed)

    def _ensure_directories(self):
        """Create all required directories."""
        for cert_dir in [self.vpn_certs_dir, self.api_certs_dir, self.other_certs_dir]:
            cert_dir.mkdir(parents=True, exist_ok=True)

    def _get_cert_subdir(self, cert_usage: str) -> Path:
        """Get subdirectory based on certificate usage."""
        cert_usage_lower = cert_usage.lower() if cert_usage else "other"

        if "vpn" in cert_usage_lower:
            return self.vpn_certs_dir
        elif "api" in cert_usage_lower or "mtls" in cert_usage_lower:
            return self.api_certs_dir
        else:
            return self.other_certs_dir

    def create_client_certificate(
        self,
        common_name: str,
        email: str = "",
        organization: str | None = None,
        organizational_unit: str | None = None,
        cert_usage: str = "api-mtls",
        days_valid: int = 365,
        generate_key: bool = True,
        csr_pem: Optional[bytes] = None,
        country: str = "",
        state: str = "",
        notes: str = "",
        key_type: str | None = None,
        key_size: int | None = None,
        elliptic_curve: str | None = None,
    ) -> Tuple[bool, Optional[str], Optional[Dict[str, Any]]]:
        """
        Create a new client certificate.

        key_type/key_size/elliptic_curve shape the key CertMate generates (#1421): the
        values server certificates take, RSA 2048/3072/4096 or ECDSA P-256/P-384. None
        for all three is RSA 2048, what every client certificate had before. Unused with
        a CSR: that key is the device's.

        Args:
            common_name: Common name for the certificate
            email: Email address
            organization: Organization name
            organizational_unit: Organizational unit
            cert_usage: Certificate usage type (vpn, api-mtls, user-auth, etc)
            days_valid: Days until expiration (default 365)
            generate_key: If True, CertMate generates private key; if False, use CSR
            csr_pem: PEM-encoded CSR (if generate_key=False)
            notes: Additional notes

        Returns:
            Tuple of (success, error_message, certificate_data)
        """
        # None is "the caller did not say", resolved to the deployment's
        # default now rather than in the signature, which is evaluated once at
        # import. An explicit value, empty included, is kept: a renewal passes
        # the one recorded at issuance, and must not swap it for today's default.
        if organization is None:
            organization = default_client_organization()
        if organizational_unit is None:
            organizational_unit = default_client_organizational_unit()

        try:
            # Validate common_name
            if not common_name or not common_name.strip():
                return False, "Common name is required", None
            if len(common_name) > 64:
                return False, "Common name must be 64 characters or less", None
            
            # Validate days_valid
            if not isinstance(days_valid, int) or days_valid < MIN_CERTIFICATE_VALIDITY_DAYS or days_valid > MAX_CERTIFICATE_VALIDITY_DAYS:
                return False, f"days_valid must be between {MIN_CERTIFICATE_VALIDITY_DAYS} and {MAX_CERTIFICATE_VALIDITY_DAYS}", None
            
            # Generate unique identifier. The Common Name is caller-controlled
            # (anyone with cert-issuance rights), so slugify it to a
            # filesystem-safe token before it ever touches a path — otherwise a
            # CN like '../../../tmp/evil' would make cert_subdir.mkdir() create,
            # and write a CA-signed key + cert into, a directory outside the tree.
            identifier = f"{_slugify_common_name(common_name)}-{uuid4().hex[:8]}"

            # Determine storage directory
            cert_dir = self._get_cert_subdir(cert_usage)
            cert_subdir = cert_dir / identifier
            # Defence in depth: refuse to create/write anything outside the
            # managed cert tree even if the slug logic above were ever weakened.
            cert_root = cert_dir.resolve()
            resolved_subdir = cert_subdir.resolve()
            if cert_root != resolved_subdir and cert_root not in resolved_subdir.parents:
                logger.error("Refusing to create client cert outside the cert tree: %r", identifier)
                return False, "Invalid certificate identifier", None
            cert_subdir.mkdir(parents=True, exist_ok=True)

            # Handle CSR or generate CSR + key
            if generate_key:
                # Generate CSR and private key
                # C and ST used to be the literals "CH" and "Switzerland",
                # with no way to change them: every client identity CertMate
                # issued, for every operator anywhere, claimed to be Swiss.
                # The defaults keep those values so no existing mTLS rule
                # that matches on the subject stops matching after an
                # upgrade — but they are now the caller's to set. Empty means
                # "the deployment's default", resolved here rather than in
                # the signature: a default argument is evaluated once, at
                # import, and would never see CERTMATE_CLIENT_CERT_DEFAULT_*.
                csr_pem, key_pem, error = CSRHandler.create_csr(
                    common_name=common_name,
                    organization=organization,
                    organizational_unit=organizational_unit,
                    email=email,
                    country=country or default_client_country(),
                    state=state or default_client_state(),
                    **_key_shape(key_type, key_size, elliptic_curve),
                )

                if error:
                    logger.error(f"Failed to create CSR: {error}")
                    return False, error, None

                # Save CSR and key
                csr_path = cert_subdir / f"{identifier}.csr"
                key_path = cert_subdir / f"{identifier}.key"

                with open(csr_path, 'wb') as f:
                    f.write(csr_pem)
                # 0600 from the first byte, and whole or absent: a key written
                # with open() and chmod-ed after existed under the umask first.
                PrivateCAGenerator._atomic_write_bytes(key_path, key_pem, 0o600)
                logger.debug(f"Generated and saved CSR/key for {identifier}")

            else:
                # Validate provided CSR
                if not csr_pem:
                    return False, "CSR required when generate_key=False", None

                is_valid, error, csr_obj = CSRHandler.validate_csr_pem(csr_pem)
                if not is_valid:
                    return False, f"Invalid CSR: {error}", None

                # Save provided CSR
                csr_path = cert_subdir / f"{identifier}.csr"
                with open(csr_path, 'wb') as f:
                    f.write(csr_pem)

            # Load CSR from saved file
            success, error, csr_obj = CSRHandler.load_csr_from_file(
                cert_subdir / f"{identifier}.csr"
            )

            if not success:
                logger.error(f"Failed to load CSR: {error}")
                return False, f"Failed to load CSR: {error}", None

            # Sign the certificate with CA
            signed_cert = self.private_ca.sign_certificate_request(
                csr=csr_obj,
                days_valid=days_valid,
                extended_key_usage=["clientAuth"]
            )

            if not signed_cert:
                logger.error("Failed to sign certificate")
                return False, "Failed to sign certificate with CA", None

            # Save signed certificate
            cert_path = cert_subdir / f"{identifier}.crt"
            with open(cert_path, 'wb') as f:
                f.write(signed_cert.public_bytes(serialization.Encoding.PEM))
            issued_country, issued_state = self._subject_country_and_state(signed_cert)
            if not generate_key:
                # The CA signs the CSR's subject, not the fields sent beside
                # it, so the record says what the certificate says: a CSR for
                # CN=admin sent with common_name "test-user" used to be listed,
                # and audited, as test-user.
                common_name, organization, organizational_unit, email = (
                    self._subject_identity(signed_cert, email))

            # Create metadata
            metadata = {
                "type": "client",
                "identifier": identifier,
                "common_name": common_name,
                "email": email,
                "organization": organization,
                "organizational_unit": organizational_unit,
                # The C and ST the certificate carries, read off it rather than
                # from the arguments, so a CSR's subject is recorded too. A
                # renewal re-issues from this metadata, and without these two
                # it took the default: an identity issued as C=IT, ST=Lazio
                # renewed as C=CH, ST=Switzerland, and an mTLS rule matching on
                # the subject stopped matching after a renewal nobody chose
                # (#1256).
                "country": issued_country,
                "state": issued_state,
                "cert_usage": cert_usage,
                # What the certificate carries, not a constant: keyEncipherment is
                # an RSA operation, and an ECDSA certificate does not have it.
                "key_usage": _key_usage_names(signed_cert),
                # The key's shape, so a renewal generates the same kind of key (#1421).
                **_key_options_of(signed_cert),
                "extended_key_usage": ["clientAuth"],
                "created_at": utc_now().isoformat(),
                "expires_at": (utc_now() + timedelta(days=days_valid)).isoformat(),
                # Persisted so a renewal can inherit the operator's chosen
                # validity instead of silently resetting it to the 365-day
                # default (#422). Certificates issued before this field
                # existed fall back to deriving it from created_at/expires_at.
                "days_valid": days_valid,
                "serial_number": str(signed_cert.serial_number),
                "subject_alt_names": self._subject_alt_names(signed_cert),
                "renewal_enabled": True,
                "renewal_threshold_days": 30,
                "csr_required": not generate_key,
                "ca_used": "internal",
                "revoked": False,
                "revoked_at": None,
                "reason_revoked": None,
                "crl_entry_serial": None,
                "notes": notes
            }

            # Save metadata
            metadata_path = cert_subdir / "metadata.json"
            self._write_metadata(metadata_path, metadata)

            logger.info(f"Successfully created client certificate: {identifier}")

            # Return certificate data
            cert_data = {
                "identifier": identifier,
                "paths": {
                    "certificate": str(cert_path),
                    "private_key": str(cert_subdir / f"{identifier}.key") if generate_key else None,
                    "csr": str(cert_subdir / f"{identifier}.csr"),
                    "metadata": str(metadata_path)
                },
                "metadata": metadata
            }

            return True, None, cert_data

        except Exception as e:
            logger.error(f"Error creating client certificate: {str(e)}")
            return False, "An internal error occurred while creating the certificate", None

    def list_client_certificates(
        self,
        cert_usage: Optional[str] = None,
        revoked: Optional[bool] = None,
        search_term: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        List client certificates with optional filtering.

        Args:
            cert_usage: Filter by usage type
            revoked: Filter by revocation status
            search_term: Search by common name or email

        Returns:
            List of certificate metadata dictionaries
        """
        try:
            certificates = []

            # Determine which directories to scan
            if cert_usage:
                dirs_to_scan = [self._get_cert_subdir(cert_usage)]
            else:
                dirs_to_scan = [self.vpn_certs_dir, self.api_certs_dir, self.other_certs_dir]

            # Scan directories
            for cert_dir in dirs_to_scan:
                if not cert_dir.exists():
                    continue

                for metadata_file in cert_dir.glob("*/metadata.json"):
                    try:
                        with open(metadata_file, 'r') as f:
                            metadata = json.load(f)

                        # Apply filters
                        if revoked is not None:
                            if metadata.get("revoked") != revoked:
                                continue

                        if search_term:
                            search_lower = search_term.lower()
                            cn = metadata.get("common_name", "").lower()
                            email = metadata.get("email", "").lower()
                            if search_lower not in cn and search_lower not in email:
                                continue

                        certificates.append(metadata)

                    except Exception as e:
                        logger.warning(f"Error reading metadata {metadata_file}: {e}")
                        continue

            # Sort by creation date (newest first)
            certificates.sort(
                key=lambda x: x.get("created_at", ""),
                reverse=True
            )

            return certificates

        except Exception as e:
            logger.error(f"Error listing client certificates: {str(e)}")
            return []

    @staticmethod
    def _write_metadata(path: Path, metadata: dict[str, Any]) -> None:
        """Replace a certificate's record whole or not at all.

        metadata.json is the only place a client certificate's identity, serial
        and revocation live. Opening it with 'w' truncated it before the first
        byte of the new record was written, so a write that stopped in between
        (a full disk, a killed process) left an empty or half-written file; the
        listing skips what it cannot parse, and the certificate vanished from
        the inventory while it stayed valid for the relying parties. The
        record holds a name and an email, so it is also 0600, as the key files
        beside it are.
        """
        PrivateCAGenerator._atomic_write_bytes(
            path, json.dumps(metadata, indent=2).encode('utf-8'), 0o600)

    def _metadata_lock(self, identifier: str) -> threading.Lock:
        """Return the per-identifier metadata lock, creating it on first use."""
        with self._metadata_locks_mutex:
            if identifier not in self._metadata_locks:
                self._metadata_locks[identifier] = threading.Lock()
            return self._metadata_locks[identifier]

    def get_certificate_metadata(self, identifier: str) -> Optional[Dict[str, Any]]:
        """
        Get metadata for a specific certificate.

        Args:
            identifier: Certificate identifier

        Returns:
            Metadata dictionary or None
        """
        try:
            # Search for metadata file
            for metadata_file in self.client_certs_dir.glob(f"*/{identifier}/metadata.json"):
                with open(metadata_file, 'r') as f:
                    return json.load(f)

            logger.warning(f"Certificate not found: {identifier}")
            return None

        except Exception as e:
            logger.error(f"Error getting certificate metadata: {str(e)}")
            return None

    def revoke_certificate(self, identifier: str, reason: str = "unspecified") -> Tuple[bool, Optional[str]]:
        """
        Revoke a client certificate.

        Args:
            identifier: Certificate identifier
            reason: Reason for revocation

        Returns:
            Tuple of (success, error_message)
        """
        try:
            # Read and write under the per-identifier lock: a renewal
            # finishing at the same moment does its own read-modify-write on
            # this file, and unlocked they interleave (Copilot, #603).
            with self._metadata_lock(identifier):
                metadata = self.get_certificate_metadata(identifier)
                if not metadata:
                    return False, f"Certificate not found: {identifier}"

                # Update metadata
                metadata["revoked"] = True
                metadata["revoked_at"] = utc_now().isoformat()
                metadata["reason_revoked"] = reason

                # Save updated metadata. Writing every match and then
                # regenerating the CRL once is deliberate: this used to sit
                # inside the loop and return from the first file, which was
                # the same thing only while the glob yielded exactly one.
                written = 0
                for metadata_file in self.client_certs_dir.glob(f"*/{identifier}/metadata.json"):
                    self._write_metadata(metadata_file, metadata)
                    written += 1
                if not written:
                    # get_certificate_metadata found it a moment ago with the
                    # same glob, so this means it vanished underneath us.
                    # Reporting success here would be a lie about a revocation.
                    return False, f"Metadata file not found for: {identifier}"

                logger.info(f"Revoked certificate: {identifier} (reason: {reason})")

                # Update CRL with ALL revoked certs (not just the current one).
                # Pass full records — serial + persisted revoked_at + reason —
                # not bare serials: otherwise generate_crl would stamp every
                # entry (including previously-revoked certs) with today's date,
                # rewriting older entries' revocation_date on each regeneration.
                #
                # Read the revoked set AND regenerate under the CA's global CRL
                # lock. The per-identifier lock above serialises this cert's
                # metadata, but the CRL is rebuilt from every revoked cert, so a
                # concurrent revocation of a DIFFERENT identifier (a different
                # per-identifier lock) could otherwise read the set and write
                # crl.pem in an order that drops this serial from the signed CRL.
                with self.private_ca.crl_lock():
                    all_revoked = self.list_client_certificates(revoked=True)
                    revoked_records = []
                    for cert in all_revoked:
                        try:
                            sn = int(cert.get('serial_number', 0))
                        except (ValueError, TypeError):
                            continue
                        if sn > 0:
                            revoked_records.append({
                                'serial_number': sn,
                                'revoked_at': cert.get('revoked_at'),
                                'reason_revoked': cert.get('reason_revoked'),
                            })
                    if revoked_records:
                        self.private_ca.generate_crl(revoked_records)

                return True, None

        except Exception as e:
            logger.error(f"Error revoking certificate: {str(e)}")
            return False, "An internal error occurred while revoking the certificate"

    @staticmethod
    def _effective_renewal_threshold(cert_metadata: Dict[str, Any]) -> Optional[int]:
        """Days-before-expiry at which this certificate is due, or None.

        `renewal_threshold_days` is written as 30 at creation and never
        reconsidered against the certificate's own validity. A certificate
        whose validity is at or below the threshold is therefore born inside
        its own renewal window — and so is its replacement, because
        `_inherited_days_valid` reuses the same validity. Measured before
        this: a 10-day client certificate renewed on EVERY sweep, seven runs
        producing seven renewals and eight CA-signed keys on disk, for ever.

        The threshold is clamped to a third of the validity, which leaves a
        replacement two thirds of its life before it is due again. The
        configured value still wins when it already leaves room, so a 365-day
        certificate keeps its 30 days unchanged.

        None means the validity is too short for a daily sweep to manage at
        all — under three days, a third rounds to zero and any threshold
        would make the replacement due the moment it exists. That is a
        configuration the scheduler cannot honour, and saying so is better
        than issuing a certificate a night.
        """
        configured = cert_metadata.get("renewal_threshold_days", 30)
        if isinstance(configured, bool):
            # bool is an int subclass, so `int(True)` is 1 — a threshold of
            # one day, silently, from a value that means nothing. The sibling
            # `_inherited_days_valid` guards the same way for the same
            # reason; this one did not until a test asked.
            configured = 30
        try:
            configured = int(configured)
        except (TypeError, ValueError):
            configured = 30
        days_valid = ClientCertificateManager._inherited_days_valid(cert_metadata)
        headroom = days_valid // 3
        if headroom < 1:
            return None
        return max(1, min(configured, headroom))

    @staticmethod
    def _subject_identity(cert, email=None):
        """CN, O, OU and email as the certificate's subject carries them.

        The email is the subject's emailAddress when it has one, else what the
        caller gave, which the subject cannot contradict.
        """
        def first(oid):
            found = cert.subject.get_attributes_for_oid(oid)
            return str(found[0].value) if found else None
        return (first(NameOID.COMMON_NAME), first(NameOID.ORGANIZATION_NAME),
                first(NameOID.ORGANIZATIONAL_UNIT_NAME), first(NameOID.EMAIL_ADDRESS) or email)

    @staticmethod
    def _subject_alt_names(cert) -> list[str]:
        """Every SAN the certificate carries, as text, so the record shows them."""
        try:
            names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        except x509.ExtensionNotFound:
            return []
        return [f'{type(name).__name__}:{name.value}' for name in names]

    @staticmethod
    def _subject_country_and_state(cert) -> tuple[str | None, str | None]:
        """The C and ST in a certificate's subject, each None when absent."""
        def first(oid):
            found = cert.subject.get_attributes_for_oid(oid)
            return str(found[0].value) if found else None
        return first(NameOID.COUNTRY_NAME), first(NameOID.STATE_OR_PROVINCE_NAME)

    def _issued_country_and_state(self, identifier: str,
                                  metadata: dict[str, Any]) -> tuple[str, str]:
        """The C and ST a renewal keeps, '' for a field the certificate never had.

        From the metadata when it records them; for a certificate issued before
        it did (#1256), from the certificate itself, which is the identity a
        relying party matches on. '' lets the issuance fall back to the
        deployment's default, which is only right when nothing says otherwise.
        """
        if 'country' in metadata or 'state' in metadata:
            return metadata.get('country') or '', metadata.get('state') or ''
        for cert_dir in self.client_certs_dir.glob(f"*/{identifier}"):
            crt_path = cert_dir / f"{identifier}.crt"
            try:
                cert = x509.load_pem_x509_certificate(crt_path.read_bytes())
            except (OSError, ValueError):
                continue
            country, state = self._subject_country_and_state(cert)
            return country or '', state or ''
        return '', ''

    @staticmethod
    def _inherited_days_valid(old_metadata: Dict[str, Any], default: int = 365) -> int:
        """The validity a renewal should reuse (#422).

        Prefers the persisted ``days_valid``; for certificates issued before
        that field existed, derives it from created_at/expires_at. Falls back
        to the default only when neither is usable, and never returns a
        non-positive value (which would produce an already-expired cert).
        """
        raw = old_metadata.get("days_valid")
        if isinstance(raw, bool):  # bool is an int subclass — not a duration
            raw = None
        if isinstance(raw, (int, float)) and raw > 0:
            return int(raw)
        try:
            created = datetime.fromisoformat(old_metadata["created_at"])
            expires = datetime.fromisoformat(old_metadata["expires_at"])
        except (KeyError, TypeError, ValueError):
            return default
        days = round((expires - created).total_seconds() / 86400)
        return days if days > 0 else default

    def _renewal_key_shape(self, identifier, metadata):
        """The key shape a renewal generates: the record's, or for a record written before
        it kept one, the shape of the certificate it renews, read from its file."""
        if metadata.get('key_type'):
            return {k: metadata.get(k) for k in ('key_type', 'key_size', 'elliptic_curve')}
        for cert_file in self.client_certs_dir.glob(f"*/{identifier}/{identifier}.crt"):
            try:
                return _key_options_of(x509.load_pem_x509_certificate(cert_file.read_bytes()))
            except (OSError, ValueError):
                break
        return {'key_type': None, 'key_size': None, 'elliptic_curve': None}

    def renew_certificate(self, identifier: str) -> Tuple[bool, Optional[str], Optional[Dict[str, Any]]]:
        """
        Renew a client certificate (create new one with same identity).

        Args:
            identifier: Certificate identifier

        Returns:
            Tuple of (success, error_message, new_cert_data)
        """
        try:
            # Get original metadata
            old_metadata = self.get_certificate_metadata(identifier)
            if not old_metadata:
                return False, f"Certificate not found: {identifier}", None

            # Prevent renewal if revoked
            if old_metadata.get("revoked"):
                return False, "Cannot renew a revoked certificate", None

            # A CSR-issued identity cannot be renewed server-side (#422).
            # The client holds the private key; CertMate never had it. Issuing
            # a new CertMate-generated keypair produces a certificate the
            # client cannot use, while stamping the original superseded and
            # renewal_enabled=False — so the working mTLS identity silently
            # expires with no further renewal. Refuse, and say what is needed.
            if old_metadata.get("csr_required"):
                return (
                    False,
                    "This certificate was issued from a client-supplied CSR, so "
                    "it cannot be renewed server-side: CertMate does not hold "
                    "the private key. Ask the holder for a fresh CSR and issue "
                    "a new certificate from it.",
                    None,
                )

            country, state = self._issued_country_and_state(identifier, old_metadata)

            # Create new certificate with same parameters, INCLUDING the
            # validity the operator chose (#422): renewal used to fall back to
            # the 365-day default, so a 730-day certificate quietly halved its
            # lifetime on every renewal.
            success, error, cert_data = self.create_client_certificate(
                # The same kind of key as the certificate it replaces (#1421): the
                # renewal used to give every one a new RSA 2048 key.
                **self._renewal_key_shape(identifier, old_metadata),
                common_name=old_metadata.get("common_name", ""),
                email=old_metadata.get("email", ""),
                organization=old_metadata.get("organization", "CertMate"),
                organizational_unit=old_metadata.get("organizational_unit", "Users"),
                cert_usage=old_metadata.get("cert_usage", "api-mtls"),
                days_valid=self._inherited_days_valid(old_metadata),
                generate_key=True,  # Always generate new key on renewal
                # The subject it was issued with, not the default (#1256).
                country=country,
                state=state,
                notes=f"Renewal of {identifier}"
            )

            if success:
                # Write back only the three fields this operation owns, onto
                # the metadata as it is NOW — not onto the snapshot read at the
                # top of this method.
                #
                # create_client_certificate above generates a key and signs a
                # certificate; that takes long enough for a revocation to land
                # in between. `old_metadata` was read before it and does not
                # carry `revoked`, so writing the whole dict back erased the
                # revocation — and OCSP decides on exactly that field
                # (ocsp_crl.py:49), so the responder went back to answering
                # "good" for a certificate the operator had just revoked. The
                # credible trigger is not an operator double-clicking (the UI
                # confirms before revoking) but the 03:00 renewal sweep
                # crossing a manual revoke.
                superseded = {
                    "superseded_by": cert_data["identifier"],
                    "superseded_at": utc_now().isoformat(),
                    # Belt-and-braces against runaway re-renewal:
                    # renewal_enabled gates check_renewals, so disabling it on
                    # the superseded cert guarantees the scheduled sweep can
                    # never re-pick this old cert even if the superseded_by
                    # guard were ever weakened.
                    "renewal_enabled": False,
                }
                revoked_meanwhile = False
                # Under the same per-identifier lock the revoke path takes:
                # the re-read below is only atomic with the write if nothing
                # else can slip between them (Copilot, #603). The lock covers
                # the metadata section only — never create_client_certificate
                # above — so two renewals of different certificates, and the
                # signing itself, stay concurrent.
                lock = self._metadata_lock(identifier)
                with lock:
                    for metadata_file in self.client_certs_dir.glob(f"*/{identifier}/metadata.json"):
                        try:
                            with open(metadata_file) as f:
                                current = json.load(f)
                            if not isinstance(current, dict):
                                current = dict(old_metadata)
                        except (OSError, ValueError):
                            # Unreadable now, readable at the top of the method:
                            # fall back to the snapshot rather than lose the
                            # supersede marker, and say so.
                            logger.warning(
                                "Could not re-read metadata for %s before marking "
                                "it superseded; writing from the pre-renewal copy",
                                identifier)
                            current = dict(old_metadata)
                        revoked_meanwhile = revoked_meanwhile or bool(current.get("revoked"))
                        current.update(superseded)
                        self._write_metadata(metadata_file, current)

                if revoked_meanwhile:
                    # The identity was revoked while this renewal was signing.
                    # The revocation stands — it is not erased — but a new
                    # certificate now exists for an identity the operator just
                    # withdrew, and nothing else would ever tell them.
                    logger.warning(
                        "Certificate %s was revoked while its renewal was in "
                        "flight. The revocation stands, but %s was issued for "
                        "the same identity and is NOT revoked; revoke it too "
                        "if that was not intended.",
                        identifier, cert_data["identifier"])

                logger.info(f"Renewed certificate: {identifier} -> {cert_data['identifier']}")
                return True, None, cert_data

            return False, error, None

        except Exception as e:
            logger.error(f"Error renewing certificate: {str(e)}")
            return False, "An internal error occurred while renewing the certificate", None

    def get_certificate_file(self, identifier: str, file_type: str = "crt") -> Optional[bytes]:
        """
        Get a certificate file (crt, key, or csr).

        Args:
            identifier: Certificate identifier
            file_type: Type of file (crt, key, csr)

        Returns:
            File contents or None
        """
        try:
            for cert_dir in self.client_certs_dir.glob(f"*/{identifier}"):
                file_path = cert_dir / f"{identifier}.{file_type}"
                if file_path.exists():
                    return file_path.read_bytes()

            logger.warning(f"File not found: {identifier}.{file_type}")
            return None

        except Exception as e:
            logger.error(f"Error getting certificate file: {str(e)}")
            return None

    def build_pfx(self, identifier: str, password: bytes) -> Optional[bytes]:
        """Build an encrypted PKCS#12 (.pfx) bundle for a client certificate.

        Bundles the leaf certificate + private key, plus the issuing CA cert as
        the chain, into a password-encrypted PFX — generated on demand from the
        on-disk PEMs (client certs, where a .pfx for import into Windows/mobile
        keystores is most useful, #465). Returns None if the cert or key is
        missing, or if *password* is empty (an unencrypted PFX carrying a
        private key is never produced — mirrors the server-side policy).
        """
        if not password:
            return None
        for cert_dir in self.client_certs_dir.glob(f"*/{identifier}"):
            crt_path = cert_dir / f"{identifier}.crt"
            key_path = cert_dir / f"{identifier}.key"
            if not (crt_path.exists() and key_path.exists()):
                # A partial / wrong-usage directory: keep looking for a complete
                # one rather than declaring the whole identifier unexportable.
                continue
            chain_pem = None
            try:
                ca_path = getattr(self.private_ca, 'ca_cert_path', None)
                if ca_path and Path(ca_path).exists():
                    chain_pem = Path(ca_path).read_bytes()
            except Exception:  # pragma: no cover - chain is best-effort
                chain_pem = None
            from .storage_backends import _build_pfx
            return _build_pfx(
                crt_path.read_bytes(), chain_pem, key_path.read_bytes(), password)
        return None

    def check_renewals(self) -> Tuple[int, int, List[str]]:
        """
        Check for certificates that need renewal.

        Returns:
            Tuple of (checked_count, renewed_count, renewed_identifiers)
        """
        try:
            checked_count = 0
            renewed_count = 0
            renewed_identifiers = []

            certificates = self.list_client_certificates(revoked=False)

            for cert_metadata in certificates:
                checked_count += 1

                # A superseded certificate has ALREADY been replaced by a newer
                # cert (renew_certificate set superseded_by on it and left its
                # expires_at untouched). Renewing it again would supersede the
                # replacement's ancestor once more every run, issuing a fresh
                # CA-signed key+cert per tick forever (runaway issuance, disk
                # fill). It is never a renewal candidate.
                if cert_metadata.get("superseded_by"):
                    continue

                # Check if renewal is enabled
                if not cert_metadata.get("renewal_enabled", False):
                    continue

                # Validate expires_at before parsing
                expires_at_str = cert_metadata.get("expires_at")
                if not expires_at_str:
                    logger.warning(f"Skipping certificate {cert_metadata.get('identifier')}: missing expires_at")
                    continue
                try:
                    expires_at = datetime.fromisoformat(expires_at_str)
                except (ValueError, TypeError):
                    logger.warning(f"Skipping certificate {cert_metadata.get('identifier')}: invalid expires_at format")
                    continue

                # An already-expired certificate is past the point of renewal:
                # anything relying on it is already broken, and auto-renewing it
                # would spawn a replacement whose ancestor stays expired, so the
                # sweep would re-pick it every run. Skip expired certs; only
                # within-threshold (not-yet-expired) certs are renewed below.
                if utc_now() >= expires_at:
                    continue

                # Check expiration date
                threshold_days = self._effective_renewal_threshold(cert_metadata)
                if threshold_days is None:
                    logger.warning(
                        "Client certificate %s has a %s-day validity, too "
                        "short for the nightly renewal sweep to manage: any "
                        "replacement would be due the moment it is issued. "
                        "Renew it out of band, or issue it with a longer "
                        "validity.",
                        cert_metadata.get("identifier"),
                        self._inherited_days_valid(cert_metadata))
                    continue
                renewal_date = expires_at - timedelta(days=threshold_days)

                if utc_now() >= renewal_date:
                    identifier = cert_metadata.get("identifier")

                    # CSR-issued identities cannot be renewed server-side
                    # (#422). Attempting it every tick would write an identical
                    # audit failure nightly and drown the trail; the operator
                    # needs a fresh CSR from the holder, and the certificate
                    # stays visible as expiring in the UI meanwhile.
                    if cert_metadata.get("csr_required"):
                        logger.warning(
                            "Client certificate %s expires on %s and was issued "
                            "from a client-supplied CSR: it cannot be auto-renewed. "
                            "Collect a fresh CSR from the holder and issue a new "
                            "certificate.", identifier, expires_at_str,
                        )
                        continue

                    success, error, _ = self.renew_certificate(identifier)

                    if success:
                        renewed_count += 1
                        renewed_identifiers.append(identifier)
                        logger.info(f"Auto-renewed certificate: {identifier}")
                        self._audit_scheduled_renew(identifier, 'success')
                    else:
                        logger.warning(f"Failed to auto-renew {identifier}: {error}")
                        self._audit_scheduled_renew(identifier, 'failure', error=error)

            logger.info(f"Certificate renewal check: {checked_count} checked, {renewed_count} renewed")
            return checked_count, renewed_count, renewed_identifiers

        except Exception as e:
            logger.error(f"Error checking renewals: {str(e)}")
            return 0, 0, []

    def reset_certificate_authority(
        self,
        subject: Optional[Dict[str, str]] = None,
        actor: Optional[str] = None,
        key_algorithm: str | None = None,
    ) -> Tuple[bool, Optional[str], Dict[str, Any]]:
        """Rebuild the client CA, and remove the certificates it signed (#578).

        `key_algorithm` (#1421), one of PrivateCAGenerator.KEY_ALGORITHMS, is the new CA's
        key; None keeps the one the instance was configured with (RSA 4096 unless
        CERTMATE_CLIENT_CA_KEY_ALGORITHM says otherwise). Validated with the subject, before
        anything is touched.

        Two things that have to happen together. Regenerating the CA alone
        would leave a directory of client certificates that nothing can verify
        any more, presented by a UI that still lists them as valid; removing
        the certificates alone would leave a CA nobody asked to keep.

        What it does NOT touch is the point of the name: server certificates,
        settings and DNS accounts belong to other parts of the product and are
        not this action's business.

        The old CA is backed up first. That backup is the only thing that can
        ever sign a CRL for the certificates it issued, so discarding it would
        make every one of them permanently unrevocable.

        `subject` is the reason most people will reach for this: the CA is
        created once, so the only way to change its subject afterwards is to
        make a new one. It is validated BEFORE anything is backed up, moved or
        deleted, because a reset that fails halfway is worse than one that
        refuses.

        Returns (ok, error, summary).
        """
        summary: Dict[str, Any] = {'certificates_removed': 0, 'backup': None}

        # Validate first. PrivateCAGenerator raises on a subject that cannot
        # produce a certificate; catching it here keeps the caller's contract
        # (ok, error, summary) rather than making every caller handle both.
        try:
            PrivateCAGenerator(self.private_ca.ca_dir, subject=subject,
                               key_algorithm=key_algorithm)._build_subject()
        except ValueError as error:
            return False, str(error), summary

        existing = self.list_client_certificates()

        if not self.private_ca.regenerate(subject=subject, key_algorithm=key_algorithm):
            return False, 'could not regenerate the certificate authority; see the log', summary
        summary['backup'] = str(self.private_ca.ca_dir)

        removed = 0
        for cert_dir in (self.vpn_certs_dir, self.api_certs_dir, self.other_certs_dir):
            if not cert_dir.exists():
                continue
            for entry in sorted(cert_dir.iterdir()):
                # Only directories holding a metadata.json, which is what
                # list_client_certificates() counts. A stray file in here is
                # not ours to delete.
                if entry.is_dir() and (entry / 'metadata.json').exists():
                    shutil.rmtree(entry, ignore_errors=True)
                    removed += 1
        summary['certificates_removed'] = removed
        summary['certificates_before'] = len(existing)

        self._ensure_directories()

        self._audit_ca_reset(removed, actor)

        logger.warning(
            'Client CA regenerated; %d client certificate(s) removed. Any CRL '
            'published for the previous CA can no longer be verified.', removed)
        return True, None, summary

    def get_statistics(self) -> Dict[str, Any]:
        """
        Get statistics about client certificates.

        Returns:
            Dictionary with statistics
        """
        try:
            all_certs = self.list_client_certificates()
            active_certs = self.list_client_certificates(revoked=False)
            revoked_certs = self.list_client_certificates(revoked=True)

            # Count by usage
            by_usage = {}
            for cert in active_certs:
                usage = cert.get("cert_usage", "other")
                by_usage[usage] = by_usage.get(usage, 0) + 1

            # Count by organization
            by_org = {}
            for cert in active_certs:
                org = cert.get("organization", "Unknown")
                by_org[org] = by_org.get(org, 0) + 1

            return {
                "total": len(all_certs),
                "active": len(active_certs),
                "revoked": len(revoked_certs),
                "by_usage": by_usage,
                "by_organization": by_org,
                "ca_status": "active" if self.private_ca.is_ca_loaded() else "not_loaded"
            }

        except Exception as e:
            logger.error(f"Error getting statistics: {str(e)}")
            return {}
