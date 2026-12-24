"""
Certificate operations module for CertMate
Handles certificate creation, renewal, and information retrieval
"""

import os
import copy
import hashlib
import json
import re
import subprocess
import tempfile
import time
import logging
import signal
import shutil
from contextlib import contextmanager, nullcontext
from datetime import datetime
from dataclasses import dataclass, field

try:  # POSIX only; the lock degrades to a no-op without it
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import ClassVar
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from .ca_manager import CAManager, resolve_ca_account
from .cert_labels import tags_from_metadata
from .cert_probe import _public_key_info
from .crypto_report import _classify_key
from .shell import ShellExecutor, redact_command
from .dns_strategies import (DNSStrategyFactory, HTTP01Strategy, PrevalidatedStrategy, acme_webroot_dir,
                             check_certbot_plugin_installed, clamp_propagation_seconds,
                             manual_hook_arguments, plugin_install_hint)
from .constants import (METADATA_SCHEMA_VERSION, CERTIFICATE_FILES,
                        DEFAULT_RENEWAL_THRESHOLD_DAYS, iter_cert_domain_dirs)
from .failure_hints import ca_failure, renewal_failure
from .inventory_sources import collect_domain_sources
from . import acme_profiles, renewal_policy
from .domain_entries import entry_auto_renew, entry_domain, entry_external
from .structured_logging import LogContext, new_correlation_id, scrub_log_value
from .csr_issuance import (
    CSR_OUTPUT_DIRNAME, CSR_OUTPUT_FILES, CSRError, certificate_carries_csr_key,
    csr_domains, csr_fingerprint, read_csr, to_csr_command,
)
from .challenge_locks import ChallengeLocks, ChallengeRecordBusy, challenge_record_names
from .domain_paths import (
    certificate_dir,
    lineage_archive_dir,
    lineage_live_dir,
    reject_unsafe_domain,
    renewal_conf,
    validate_domain_path,
)
from .utils import (
    DeploymentStatusCache, validate_domain, utc_now, utc_now_iso, validate_key_options,
    repair_certbot_lineage_symlinks,
    repair_certbot_renewal_paths,
    is_ip_identifier, validate_ip_identifier, cert_name_for_ip, ip_for_cert_name,
    certificate_host,
)

logger = logging.getLogger(__name__)

#: The key fields of a certificate answer (#1578), all null when there is no
#: certificate to read: none on disk, or one that does not parse.
_NO_KEY = dict.fromkeys(
    ('key_algorithm', 'key_size', 'key_curve', 'key_classification', 'key_detail'))


def _leaf_key(cert):
    """The leaf's public key, read and classified as the crypto report does (#1578).

    The reader is the inventory's (cert_probe) and the classifier the crypto
    report's, so a certificate reads the same in the list as in the report: its
    ``key_classification`` there is ``key_classification`` here. A key that
    cryptography cannot load is Unknown, like one it loads and cannot name. It
    does not make the certificate unreadable: its expiry is still read.
    """
    try:
        key = _public_key_info(cert)
    except (UnsupportedAlgorithm, ValueError):
        key = {'type': 'Unknown', 'size': None, 'curve': None}
    classification, _quantum_vulnerable, detail = _classify_key(
        key['type'], key['size'], key['curve'])
    return {
        'key_algorithm': key['type'],
        'key_size': key['size'],
        'key_curve': key['curve'],
        'key_classification': classification,
        'key_detail': detail,
    }


#: The prefixes a failed certbot run is raised with. The API strips the
#: creation one before adding its own (resources_lifecycle), so both sides
#: import it rather than agreeing by literal.
CREATION_FAILED = 'Certificate creation failed'
RENEWAL_FAILED = 'Renewal failed'

DNS_ALIAS_SUPPORTED_PROVIDERS = {
    'cloudflare',
    'route53',
    'azure',
    'google',
    'powerdns',
    'digitalocean',
    'linode',
    'edgedns',
    'gandi',
    'ovh',
    'namecheap',
    'arvancloud',
    'infomaniak',
    'acme-dns',
    'duckdns',
    'rfc2136',
}

DNS_ALIAS_REQUIRED_FIELDS = {
    'cloudflare': ('api_token',),
    'route53': ('access_key_id', 'secret_access_key'),
    'azure': ('subscription_id', 'resource_group', 'tenant_id', 'client_id', 'client_secret'),
    'google': ('project_id', 'service_account_key'),
    'powerdns': ('api_url', 'api_key'),
    'digitalocean': ('api_token',),
    'linode': ('api_key',),
    'edgedns': ('client_token', 'client_secret', 'access_token', 'host'),
    'gandi': ('api_token',),
    'ovh': ('endpoint', 'application_key', 'application_secret', 'consumer_key'),
    'namecheap': ('username', 'api_key'),
    'arvancloud': ('api_key',),
    'infomaniak': ('api_token',),
    'acme-dns': ('api_url', 'username', 'password', 'subdomain'),
    'duckdns': ('api_token',),
    'rfc2136': ('nameserver', 'tsig_key', 'tsig_secret'),
}


class DomainOperationInProgress(RuntimeError):
    """Raised when a create/renew can't acquire the per-domain lock within the
    timeout because another operation for the same domain is in progress."""
    def __init__(self, domain):
        self.domain = domain
        super().__init__(f"A certificate operation for {domain} is already in progress")


class ChallengeRecordInUse(DomainOperationInProgress):
    """Another certificate's certbot run is validating at the same DNS record
    (modules/core/challenge_locks.py). A DomainOperationInProgress, so every
    caller that turns that into a 409 or a retry does the same here."""
    def __init__(self, domain, record):
        self.record = record
        super().__init__(domain)
        # No promise of a retry: an API caller gets this as a 409 and nothing
        # retries for it. The nightly sweep tries again on its own next run.
        self.args = (f"Another certificate is validating at {record}; "
                     f"try {domain} again when it finishes",)


class ExternalCertificate(ValueError):
    """The certificate was imported as external: CertMate stores, deploys and
    watches it, and never issues, renews or reissues it, because no CA here can.

    A ValueError, so a caller with no mapping of its own still refuses it as a
    bad request rather than reporting a server failure. The API answers it with
    409 and the code below.
    """
    code = 'EXTERNAL_CERTIFICATE'

    def __init__(self, domain):
        self.domain = domain
        super().__init__(
            f"{domain} is an external certificate: CertMate stores and deploys it, "
            f"but does not issue, renew or reissue it")


class ReplacementRefused(ValueError):
    """A replacement by upload that is not made, with why as ``code``.

    Every message is fixed text and the domain: nothing from the upload or
    from an exception reaches it. The API answers it with 409.
    """
    NOT_EXTERNAL = 'CERTIFICATE_NOT_EXTERNAL'
    UNCHANGED = 'REPLACEMENT_UNCHANGED'
    EXPIRES_EARLIER = 'REPLACEMENT_EXPIRES_EARLIER'
    HAS_LINEAGE = 'CERTIFICATE_HAS_LINEAGE'

    _MESSAGES: ClassVar[dict] = {
        NOT_EXTERNAL: ('{domain} is renewed through a CA, so it is not replaced by upload. '
                       'Only an external certificate is.'),
        UNCHANGED: 'The uploaded certificate is the one {domain} already serves.',
        EXPIRES_EARLIER: ('The uploaded certificate expires before the one {domain} serves. '
                          'Send allow_earlier_expiry: true if that is intended.'),
        HAS_LINEAGE: ('{domain} has a certbot lineage, which would be copied back over an '
                      'uploaded certificate. It is not replaced.'),
    }

    def __init__(self, code, domain):
        self.code = code
        self.domain = domain
        super().__init__(self._MESSAGES[code].format(domain=domain))


class CertificateNamesUnknown(Exception):
    """A certificate exists for *domain* but the names it covers cannot be read:
    no certificate anywhere it is kept could be parsed, and no record lists them.
    A scope check that meets this refuses, rather than deciding on the one name
    it does know."""
    def __init__(self, domain):
        self.domain = domain
        super().__init__(f"The names covered by the certificate for {domain} could not be read")


class ReissueRequired(RuntimeError):
    """The certificate has no private key anywhere certbot can reach (#966).

    Not in the served privkey.pem, not in live/, not in archive/: what restoring
    a share-safe backup produces. certbot cannot renew such a lineage (it
    cannot even parse it), so a renewal attempt is pointless and its error is
    generic. The repair is a reissue, which issues a new key; the message says
    so. A RuntimeError so every caller that handles renewal failures still
    handles this one.
    """
    def __init__(self, domain):
        self.domain = domain
        super().__init__(
            f"{domain} has no private key anywhere it can be recovered from "
            f"(typically after restoring a share-safe backup, which carries no "
            f"keys). A renewal cannot repair that: reissue the certificate, "
            f"which issues a new key.")


# Metadata keys a reissue (create_certificate(replace=True)) is authoritative
# for: they are rebuilt from the issuance parameters on every reissue, and the
# alias pair must be *cleared* when the reissue drops the alias. Every other
# key on disk — the deployment probe config written by PATCH, deployment_status,
# renewed_at, and anything a future version adds — belongs to the certificate,
# not to this issuance, and survives (#421).
_REISSUE_OWNED_METADATA_KEYS = frozenset({
    'domain', 'san_domains', 'dns_provider', 'challenge_type', 'created_at',
    'email', 'staging', 'account_id', 'ca_provider', 'ca_account_id',
    'domain_alias', 'alias_dns_provider', 'storage_warning', 'imported_at',
    # The ACME profile (#395) is the issuance's: a reissue that clears it clears it, and what
    # the last issuance found about it (withdrawn by the CA) goes with it.
    'acme_profile', 'acme_profile_withdrawn_at',
})

# What a deferred edit stores in `pending_reissue`: the create_certificate
# arguments prepare_reissue resolved. An allowlist, so a metadata.json restored
# or edited by hand cannot pass anything else into the call.
PENDING_REISSUE_KEYS = (
    'email', 'dns_provider', 'account_id', 'ca_provider', 'ca_account_id',
    'domain_alias', 'alias_dns_provider', 'san_domains', 'challenge_type',
    'key_type', 'key_size', 'elliptic_curve', 'acme_profile',
)


def _pending_reissue_names(metadata):
    """The SANs an edit waiting for the next renewal will add.

    They count among the certificate's names before they are issued: a scoped
    key that could not ask for them cannot read, replace, discard or apply the
    edit, and an external certificate cannot take one in the meantime.
    """
    pending = metadata.get('pending_reissue') if isinstance(metadata, dict) else None
    sans = pending.get('san_domains') if isinstance(pending, dict) else None
    return [n for n in sans if isinstance(n, str)] if isinstance(sans, list) else []


def _pending_reissue_view(metadata):
    """The edit waiting for the next renewal as a client sees it, or None.

    Without the contact email: the certificate's answer has never carried it.
    """
    pending = metadata.get('pending_reissue')
    if not isinstance(pending, dict):
        return None
    return {k: pending.get(k) for k in PENDING_REISSUE_KEYS if k != 'email'}

# Every key CertMate itself writes into metadata.json. Used as an allowlist
# when a corrupt file is quarantined and the log names what it still carried:
# intersecting with this set means no identifier-shaped VALUE found in the
# debris ('{"ca_provider": "private_ca": ' matches "private_ca" as a key)
# can reach the log — by construction, not by luck.
_KNOWN_METADATA_KEYS = _REISSUE_OWNED_METADATA_KEYS | frozenset({
    'renewed_at', 'deployment_host', 'deployment_port', 'deployment_protocol',
    'deployment_status', 'key_type', 'key_size', 'elliptic_curve',
    # Operator-written labels (#1043); they survive a reissue like the probe keys.
    'notes', 'tags',
    # An edit saved for the next renewal (create_certificate drops it on a reissue).
    'pending_reissue',
})

# What the renewal sweep last heard from the CA's ARI endpoint about one
# certificate (#962), kept beside it. See `_record_renewal_info` for why it is
# not a metadata.json key. The fields are what the API returns; `cert_id` is
# kept on disk only, to tell a record about this certificate from one about
# the certificate it replaced.
RENEWAL_INFO_FILE = 'renewal-info.json'
RENEWAL_INFO_FIELDS = ('status', 'checked_at', 'window_start', 'window_end',
                       'renew_at', 'explanation_url')

# The last renewal that failed, kept beside the certificate until a renewal
# replaces it (UX perception audit, 2026-11-18, P37). A file of its own for
# the reason `_record_renewal_info` gives: its writers, the renewal service
# and the sweep, write it after the domain lock is released. The fields are
# what the API returns; `cert_sha256` is kept on disk only, to tell a failure
# of this certificate from one of the certificate it replaced.
LAST_RENEWAL_ATTEMPT_FILE = 'last-renewal-attempt.json'
LAST_RENEWAL_ATTEMPT_FIELDS = ('attempted_at', 'outcome', 'error', 'hint')
# certbot's output can run to pages; the panel shows its first line.
_RENEWAL_ERROR_KEPT = 2000


def _fsync_directory(directory: Path) -> None:
    """Persist a directory entry, so a rename into it survives a power loss.

    Syncing the file only persists its contents. The link between the name and
    those contents lives in the directory, and until the directory is synced a
    crash can replay as "the rename never happened" — or, worse on some
    filesystems, as the new name pointing at nothing.

    Never raises. Some filesystems refuse to open a directory for this
    (Windows, a few network mounts); the write has already succeeded and
    degrading to the old, weaker guarantee is better than failing an issuance
    over the sync of an entry.
    """
    try:
        fd = os.open(str(directory), os.O_RDONLY)
    except OSError as error:
        logger.debug("Cannot open %s to fsync it: %s", directory, error)
        return
    try:
        os.fsync(fd)
    except OSError as error:
        logger.debug("Cannot fsync %s: %s", directory, error)
    finally:
        os.close(fd)


def _remove_temp_files(artifacts):
    """Delete every temp file an issuance or renewal created.

    Never raises: a cleanup failure must not turn a successful issuance into a
    reported error, and must not mask the real exception on the failure path.
    """
    for path in artifacts.temp_paths():
        if not path:
            continue
        try:
            os.unlink(path)
        except (FileNotFoundError, OSError):
            pass


def _uses_alias_hook(challenge_type, alias_provider, alias):
    """Whether a challenge is answered through CertMate's DNS alias hook.

    Decided here once for create and renew (#666, S3). Renew used to decide
    on the stored alias alone, so an HTTP-01 certificate issued with an alias
    (create answers HTTP-01 through the webroot and stores the alias anyway)
    failed every renewal looking for a DNS account named "http-01".
    """
    return (challenge_type == 'dns-01' and bool(alias)
            and alias_provider in DNS_ALIAS_SUPPORTED_PROVIDERS)


def _propagation_seconds(settings, dns_provider, strategy):
    """How long to wait for a DNS-01 TXT record to propagate, in seconds.

    One formula with one home (#666). It existed twice — once in
    ``create_certificate`` for every provider, once in ``renew_certificate``
    narrowed to ``custom-script`` — with identical arithmetic and a comment on
    the second saying "Mirror the create path". Two copies that must agree, one
    of which announces that it is a copy, is the shape this issue is about.

    Falls back to the strategy default when the settings map has no entry, when
    the entry will not parse, or when settings cannot be read at all, and
    clamps to 1 second .. 1 hour so a typo cannot make an issuance hang or
    return before the record is visible.
    """
    try:
        propagation_map = (settings or {}).get('dns_propagation_seconds', {}) or {}
    except Exception as e:
        logger.debug("Failed to read dns_propagation_seconds: %s", e)
        propagation_map = {}

    default_seconds = strategy.default_propagation_seconds
    # The bound lives in dns_strategies now, because the account-level field
    # needs the same one and was exported unbounded.
    return clamp_propagation_seconds(
        propagation_map.get(dns_provider, default_seconds), default_seconds)


class _LazySettings:
    """Load settings at most once, and only if something asks.

    A fully-specified HTTP-01 request needs none of it and this is the issuance
    hot path, so the original code threaded ``if settings is None: settings =
    ...load_settings()`` through five branches of one 230-line method.
    Splitting that method into four would have meant threading it through four
    signatures instead; this keeps the property in one object.

    ``value`` is None when nothing ever asked, which is what
    ``_PreparedIssuance.settings`` carries downstream.
    """

    def __init__(self, loader):
        self._loader = loader
        self._value = None
        self._loaded = False

    def get(self):
        if not self._loaded:
            self._value = self._loader()
            self._loaded = True
        return self._value

    @property
    def value(self):
        """What was loaded, or None if it never was."""
        return self._value


def _resolve_all_domains(domain, san_domains, challenge_type):
    """The -d list: the primary domain plus its validated, de-duplicated SANs.

    Pure, and split out from the rest of preparation because it is the only
    part with no dependency on settings, the CA, or the filesystem — which is
    also what makes it worth testing exhaustively.
    """
    # Same reasoning as the other units in this file: the value ends up as a
    # certbot -d argument and in a log line, so this enforces its own
    # precondition rather than trusting whichever caller it acquires next.
    _reject_path_escaping_domain(domain)
    all_domains = [domain]
    if san_domains:
        # Filter and validate SAN domains. validate_domain returns the
        # normalised name (URL netloc extracted, lowercased) as its
        # second value; append THAT, not the raw entry, so a SAN never
        # reaches certbot's -d as a URL form or a case variant. De-dup
        # is against the normalised value and the already-normalised
        # primary, so "Example.com" as a SAN of "example.com" collapses
        # instead of producing a duplicate -d.
        for san in san_domains:
            san = san.strip()
            if not san:
                continue
            is_valid, san_normalized = validate_domain(san)
            if not is_valid:
                raise ValueError(
                    f"Invalid SAN domain '{san}': {san_normalized}")
            if san_normalized != domain and san_normalized not in all_domains:
                all_domains.append(san_normalized)
        logger.info(f"Creating SAN certificate with domains: {', '.join(all_domains)}")

    # HTTP-01 does not support wildcard domains
    if challenge_type == 'http-01':
        for d in all_domains:
            if d.startswith('*.'):
                raise ValueError("HTTP-01 challenge does not support wildcard domains. Use DNS-01 instead.")
    return all_domains


def ip_certificate_refusal(*, ca_provider, challenge_type, san_domains,
                           domain_alias, alias_dns_provider, acme_profile):
    """Why a request for an IP-address certificate cannot be issued, or None (#1130).

    Let's Encrypt issues for an IP only in its short-lived profile, only over
    HTTP-01, and not with SAN entries or a DNS alias. The caller forces the two
    it dictates (HTTP-01, 'shortlived') when this returns None; a request that
    explicitly asked for something else is refused rather than silently
    overridden. One rule for the two places that ask: the service, so an
    asynchronous create is refused before it answers 202, and issuance, which
    every path crosses.
    """
    if ca_provider not in ('letsencrypt', 'letsencrypt_staging'):
        return ("An IP-address certificate is issued by Let's Encrypt only, in "
                f"its 'shortlived' profile, not by {ca_provider!r}.")
    if challenge_type not in (None, 'http-01'):
        return ("An IP-address certificate is validated over HTTP-01 only, "
                f"not {challenge_type!r}.")
    if san_domains:
        return ("An IP-address certificate takes a single address; SAN "
                "entries are not supported yet (#854).")
    if domain_alias or alias_dns_provider:
        return ("An IP-address certificate uses HTTP-01, so a DNS alias "
                "does not apply.")
    if acme_profile not in (None, '', 'shortlived'):
        return ("An IP-address certificate is issued in the 'shortlived' "
                f"profile only, not {acme_profile!r}.")
    return None


# What the dashboard sends for a browser report's `method` and `source`:
# `browser-fallback`, `unavailable`, `browser`.
_REPORT_LABEL = re.compile(r'[a-z0-9][a-z0-9-]{0,31}\Z')


def _recognised_label(value, default):
    """*value* when it is a short lower-case label, *default* otherwise."""
    if isinstance(value, str) and _REPORT_LABEL.match(value):
        return value
    return default


def _recognised_instant(value):
    """*value* when it is an ISO 8601 date-time, None otherwise."""
    if not isinstance(value, str):
        return None
    try:
        datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        return None
    return value


def _parse_certificate(content):
    """An x509 certificate from PEM bytes or text, or None when it is not one.

    Its extensions are read here too. cryptography reads them when they are
    first asked for, and from 51 refuses what RFC 5280 forbids, such as a
    subjectAltName that names nothing: a certificate imported before 51 still
    loads, then raises when its names are asked for, and a scope check that
    meets that raise answers 500 where it would refuse. Read here, such a
    certificate is unreadable as a whole, as one that does not load.
    """
    if not content:
        return None
    if isinstance(content, str):
        content = content.encode()
    try:
        certificate = x509.load_pem_x509_certificate(content)
        _ = certificate.extensions
    except ValueError:
        return None
    return certificate


def _held_fingerprint(path):
    """The SHA-256 fingerprint of the certificate in *path*, as the inventory
    keys it, or None when the file cannot be read or is not a certificate."""
    try:
        certificate = _parse_certificate(path.read_bytes())
    except OSError:
        return None
    if certificate is None:
        return None
    return certificate.fingerprint(hashes.SHA256()).hex()


def _reject_path_escaping_domain(domain):
    """Refuse a domain that could escape ``cert_dir`` when used as a path.

    ``domain`` becomes a directory name under the certificate root, the certbot
    ``--config-dir``, and the key of the per-domain lock. A URL-form value whose
    netloc passed ``validate_domain`` but was kept raw ("https://x/../y") would
    escape ``cert_dir`` and drop the ACME account private key under the public
    ``/.well-known/acme-challenge`` webroot.

    Reject rather than normalise: normalisation is the source's job, and
    reaching this sink with path characters means something upstream failed, so
    the request must not proceed.

    Module-level and called from every entry point rather than written inline
    once (#666). While it lived at the top of ``create_certificate`` it
    protected the code below it by position; extracting that code into
    ``_prepare_issuance`` produced a unit that did not enforce its own
    precondition, which is exactly the shape CodeQL flags — and it was right.
    """
    reject_unsafe_domain(domain)


def _confined_import_path(path, directory):
    """Resolve symlinks before checking containment, and use that checked path."""
    resolved = os.path.realpath(path)
    if not resolved.startswith(os.path.realpath(directory) + os.sep):
        raise ValueError('Invalid imported certificate path')
    return Path(resolved)


@dataclass
class _IssuanceArtifacts:
    """Temp files an issuance creates, which its caller must remove.

    Mutable on purpose, and populated as each file appears rather than handed
    back at the end: the builder can raise after writing a credentials file,
    and a live cloud private key must not outlive the operation because the
    failure came one line too early.
    """
    ca_extra_env: dict = field(default_factory=dict)
    credentials_file: str | None = None
    extra_credential_files: list = field(default_factory=list)
    alias_hook_config: str | None = None
    # The certbot config file holding the CA account's EAB pair (#1461). Its
    # own list: the DNS step reassigns extra_credential_files after the
    # command is built, which dropped this file from the cleanup.
    eab_config_files: list = field(default_factory=list)
    # The same pair, masked in certbot's error text.
    eab_secrets: tuple = ()

    def temp_paths(self):
        """Every path whose file must be removed when the operation ends.

        One list with one owner. Create and renew each had their own deletion
        loop over their own set of locals, and the sets had already diverged:
        renew tracked the DNS-alias hook config separately while create folded
        it into ``credentials_file``, and only renew knew about the CA bundle
        as a path rather than as an environment value. A file that one path
        removes and the other forgets is a secret left on disk.
        """
        return [
            self.credentials_file,
            self.alias_hook_config,
            *self.extra_credential_files,
            *self.eab_config_files,
            self.ca_extra_env.get('REQUESTS_CA_BUNDLE'),
        ]


@dataclass(frozen=True)
class _PreparedIssuance:
    """Everything ``create_certificate`` resolves before it builds a command.

    A frozen record rather than fourteen locals threaded through a 517-line
    function: the point of splitting the phases is that what crosses between
    them is visible and cannot be reassigned halfway down.
    """
    settings: dict | None
    ca_provider: str
    staging: bool
    ca_account_config: dict | None
    used_ca_account_id: str | None
    challenge_type: str
    dns_provider: str | None
    dns_config: dict | None
    strategy: object
    all_domains: list
    cert_dir: Path
    cert_output_dir: Path
    key_type: str | None
    key_size: int | None
    elliptic_curve: str | None
    acme_profile: str | None = None
    # The raw IP-address identifier (#1130) when this is an IP certificate,
    # else None, kept for what only an address decides (the request shape).
    # `cert_output_dir` and --cert-name carry the name; `all_domains` starts
    # with what the CA is asked for: the address, or the host (#854).
    ip_identifier: str | None = None


def _private_key_present(key_state):
    """Was a private key found beside the certificate?

    Four states, three answers, so it is written out rather than derived from a
    comparison. `'unknown'` means nobody looked — the storage-backend listing
    path fetches the certificate without the key on purpose. `'external'` means
    we looked and there is none, deliberately: the appliance holds it (#599).
    """
    if key_state == 'unknown':
        return None
    return key_state not in ('missing', 'external')


def _usable(key_state):
    """Can this instance complete a TLS handshake with this certificate?

    `'external'` is None rather than False: the certificate IS usable, on the
    appliance that holds the key. Reporting False would put a CSR-only
    certificate in the same bucket as one whose key was lost, which is the
    distinction the state exists to draw.
    """
    if key_state in ('unknown', 'external'):
        return None
    return key_state == 'present'


class MetadataWriteRefused(RuntimeError):
    """The metadata write was refused by design, not by a failure.

    RuntimeError so the existing route arm keeps working unchanged; the API
    layer narrows it to 409, because a guard doing its job is not a server
    error and telling an operator "500" sends them looking for one.
    """


class MetadataWriteFailed(RuntimeError):
    """The metadata write was attempted and could not be completed."""


class CertificateManager:
    """Class to handle certificate operations"""

    # Moves on every write that clears the certificate-info cache (#1463). A
    # listing in progress is shared only with listings that see the same
    # number, so none is answered with what a write it began before has
    # changed. Kept on the class, not set in __init__, so every instance has
    # it however it was made; one process holds one manager, so one counter.
    _listing_generation = 0
    _listing_generation_lock = threading.Lock()

    def __init__(self, cert_dir, settings_manager, dns_manager, storage_manager=None, ca_manager=None, shell_executor=None):
        self.cert_dir = Path(cert_dir)
        self.settings_manager = settings_manager
        self.dns_manager = dns_manager
        self.storage_manager = storage_manager
        self.ca_manager = ca_manager
        self.shell_executor = shell_executor or ShellExecutor()
        self._certificate_info_cache = DeploymentStatusCache(default_ttl=self._certificate_info_cache_ttl())
        # Per-domain locks to prevent concurrent create/renew on the same domain
        self._domain_locks: dict[str, threading.Lock] = {}
        self._domain_locks_mutex = threading.Lock()
        # Per DNS challenge record, across certificates (challenge_locks.py).
        self._challenge_locks = ChallengeLocks()
        # domain -> (key digest, cert digest, answer) for private_key_state.
        # One entry per domain, like _domain_locks above and bounded the same
        # way: by how many certificates this instance manages. See
        # private_key_state for why the answer is worth remembering at all.
        self._key_state_cache: dict[str, tuple[bytes, bytes, str]] = {}
        self._key_state_mutex = threading.Lock()
        # Optional audit logger, injected by the factory so unattended renewals
        # produce an attributed (actor.kind='scheduler') audit record. None in
        # standalone/unit contexts, where emission is simply skipped.
        self._audit_logger = None
        self._renewal_job_id = 'certificate_renewal_check'
        # Optional event bus, injected by the factory. The manual/API renewal
        # path publishes 'certificate_renewed' via the IssuanceExecutor; the
        # scheduler calls renew_certificate() directly, so without this the
        # deploy hooks never fire after a background renewal (#329). None in
        # standalone/unit contexts, where publishing is simply skipped.
        self._event_bus = None

    def set_audit_logger(self, audit_logger):
        """Wire an AuditLogger so scheduled renewals are recorded. Optional."""
        self._audit_logger = audit_logger

    def set_event_bus(self, event_bus):
        """Wire an EventBus so scheduled renewals notify the deploy pipeline
        (#329). Optional — publishing is skipped when unset."""
        self._event_bus = event_bus

    def _publish_renewed_event(self, domain):
        """Publish the same 'certificate_renewed' event the manual/API path
        emits, so deploy hooks fire after an unattended renewal too (#329).

        No-op when no event bus is wired; never raises — a notification
        failure must not turn a successful renewal into a reported failure.
        The payload mirrors IssuanceExecutor's: {'domain': domain}."""
        if self._event_bus is None:
            return
        try:
            self._event_bus.publish('certificate_renewed', {'domain': domain})
        except Exception:  # pragma: no cover - defensive
            logger.exception(
                "Failed to publish certificate_renewed for %s", domain
            )

    def _publish_failed_event(self, domain, error):
        """Publish 'certificate_failed' for an unattended renewal failure (#417).

        The manual/API path (resources.py) and the async executor
        (cert_jobs.py) both emit this; the scheduler did not, so a nightly
        renewal that failed for 30 days straight produced audit records and
        log lines but never an email or a Slack message — the two channels
        the operator actually watches.

        Same contract as _publish_renewed_event: no-op without an event bus,
        never raises."""
        if self._event_bus is None:
            return
        try:
            self._event_bus.publish(
                'certificate_failed', {'domain': domain, 'error': str(error)}
            )
        except Exception:  # pragma: no cover - defensive
            logger.exception(
                "Failed to publish certificate_failed for %s", domain
            )

    def _audit_scheduled_renew(self, domain, status, error=None, details=None):
        """Emit an attributed audit record for an unattended renewal. No-op
        when no audit logger is wired; never raises."""
        if not self._audit_logger:
            return
        try:
            from .audit_context import audit_context_for_scheduler
            ctx = audit_context_for_scheduler(self._renewal_job_id)
            self._audit_logger.log_operation(
                operation='renew', resource_type='certificate',
                resource_id=domain, status=status,
                details=details if details is not None else {'force': False},
                error=(str(error)[:500] if error else None),
                user=ctx.get('user'), ip_address=ctx.get('ip'),
                actor=ctx.get('actor'), trigger=ctx.get('trigger'),
            )
        except Exception:  # pragma: no cover - defensive
            logger.debug("Failed to emit scheduled-renew audit for a domain")

    def _record_renewal_metrics(self, domain, cert_info, success, duration,
                                error=None):
        """Emit renewal outcome + duration to the Prometheus collector.

        The collector has always exposed certmate_certificate_renewals_total
        and the renewal duration histogram, but nothing incremented them, so
        every renewal series was permanently empty: a scheduler that had
        silently stopped renewing looked exactly like one that was working.
        Recording here — where check_renewals already knows the outcome —
        keeps it out of the issuance hot path and off its many return points.

        Never raises: telemetry must not be the reason a renewal run aborts.
        """
        try:
            from .metrics import metrics_collector
            provider = (cert_info or {}).get('dns_provider') or 'unknown'
            metrics_collector.record_certificate_renewal(
                domain, provider, success)
            metrics_collector.record_certificate_renewal_time(
                provider, duration)
            if not success:
                metrics_collector.record_acme_error(
                    type(error).__name__ if error else 'unknown',
                    domain, provider)
                self._record_rate_limit_hit(error, provider, 'renewal')
        except Exception:  # pragma: no cover - defensive
            logger.debug("Failed to record renewal metrics for a domain")

    def _record_creation_metrics(self, domain, dns_provider, success, duration,
                                 error=None):
        """Emit issuance outcome + duration to the Prometheus collector.

        The renewal path has recorded its outcome since #417; the creation path
        recorded nothing, so certmate_certificate_requests_total and the
        creation duration histogram were exported empty at every scrape while
        the renewal series next to them moved. An operator could not answer
        'how many certificates did we issue this week, and how many attempts
        failed' from /metrics at all, and a Let's Encrypt outage during a burst
        of new issuance registered as zero ACME errors — because the only
        record_acme_error call site was the renewal one.

        Never raises: telemetry must not be the reason an issuance that already
        obtained a certificate is reported as failed.
        """
        try:
            from .metrics import metrics_collector
            provider = dns_provider or 'unknown'
            metrics_collector.record_certificate_request(
                domain, provider, success)
            metrics_collector.record_certificate_creation_time(
                provider, duration)
            if not success:
                metrics_collector.record_acme_error(
                    type(error).__name__ if error else 'unknown',
                    domain, provider)
                self._record_rate_limit_hit(error, provider, 'issuance')
        except Exception:  # pragma: no cover - defensive
            logger.debug("Failed to record issuance metrics for a domain")

    @staticmethod
    def _record_rate_limit_hit(error, provider, limit_type):
        """Count a CA refusal that was a rate limit rather than a fault.

        certmate_acme_rate_limit_hits_total is the one series an operator of
        this software would alert on first, and it could never fire: the metric
        was declared and no code path incremented it — monitoring/prometheus-alerts.yml
        says so, and omits the alert for that reason. It is separated from the
        generic ACME error counter because the two mean opposite things about
        what to do next: an error is worth retrying, a rate limit is what
        retrying causes.
        """
        from .utils import is_acme_rate_limit
        if error is None or not is_acme_rate_limit(error):
            return
        from .metrics import metrics_collector
        metrics_collector.record_rate_limit_hit(limit_type, provider)

    @staticmethod
    def _certificate_info_cache_ttl() -> int:
        try:
            return max(0, min(3600, int(os.environ.get('CERTMATE_CERT_INFO_CACHE_TTL', '60'))))
        except (TypeError, ValueError):
            return 60

    @staticmethod
    def _domain_lock_timeout() -> float:
        """Seconds to wait for the per-domain lock before reporting the domain
        busy. Override via CERTMATE_DOMAIN_LOCK_TIMEOUT (clamped 0-60)."""
        try:
            return max(0.0, min(60.0, float(os.environ.get('CERTMATE_DOMAIN_LOCK_TIMEOUT', '5'))))
        except (TypeError, ValueError):
            return 5.0

    @staticmethod
    def _coerce_renewal_threshold_days(
            settings: dict | None,
            default: int = DEFAULT_RENEWAL_THRESHOLD_DAYS) -> int:
        """Return a usable renewal threshold in days from settings.

        A non-int, zero, or negative ``renewal_threshold_days`` (a typo via
        the API, a hand-edited settings.json, or a stringified JSON number)
        would otherwise make ``days_left <= threshold`` permanently False —
        silently disabling renewal — or raise TypeError in the renewal
        worker. Clamp to a sane [1, 365] window so the renewal decision is
        always well-defined; fall back to *default* on anything uncoercible.
        """
        raw = settings.get('renewal_threshold_days', default) if isinstance(settings, dict) else default
        try:
            return max(1, min(365, int(raw)))
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _certificate_info_cache_key(domain: str, settings: dict | None) -> str:
        threshold = CertificateManager._coerce_renewal_threshold_days(settings)
        return f"{domain}|renewal_threshold_days={threshold}|date={utc_now().date().isoformat()}"

    def _get_cached_certificate_info(self, domain: str, settings: dict | None = None):
        cached = self._certificate_info_cache.get(self._certificate_info_cache_key(domain, settings))
        return copy.deepcopy(cached) if cached is not None else None

    def _set_cached_certificate_info(self, domain: str, info: dict, settings: dict | None = None) -> None:
        ttl = self._certificate_info_cache_ttl()
        if ttl > 0:
            self._certificate_info_cache.set(
                self._certificate_info_cache_key(domain, settings),
                copy.deepcopy(info),
                ttl=ttl,
            )

    def _invalidate_certificate_info_cache(self, domain: str) -> None:
        # Cache keys are "{domain}|renewal_threshold_days=...|date=...", so a
        # single domain can have multiple active entries (different thresholds
        # / UTC dates). Clear only this domain's variants via the "{domain}|"
        # prefix — the literal pipe separator guarantees we never wipe an
        # unrelated domain that merely shares a string prefix (e.g.
        # "example.com" vs "example.com.evil"). A single-domain mutation must
        # not invalidate every other domain's cached info.
        self._certificate_info_cache.clear_prefix(f"{domain}|")
        with CertificateManager._listing_generation_lock:
            CertificateManager._listing_generation += 1

    @property
    def listing_generation(self) -> int:
        """How many certificate writes this process has seen: a listing that
        began at one value is stale for a caller who arrives at another."""
        return CertificateManager._listing_generation

    def _seed_acme_account(self, domain, cert_dir, ca_provider, ca_account_id):
        """Give a new domain the ACME account a sibling already registered.

        `--config-dir` is per domain (ca_manager.build_certbot_command), and
        certbot keeps its ACME account under the config dir. So every new
        domain registered a brand-new account with the CA: 50 domains through
        POST /api/web/certificates/batch — the size this product accepts in one
        request — is 50 registrations from one IP in one run, which no CA
        allows. It also leaves 50 account private keys on disk, each one a
        credential that every backup then carries.

        Copying the donor's `accounts/` tree in before certbot runs makes it
        find a registered account and skip registration. This cannot bind a
        certificate to the wrong account: certbot indexes accounts by the ACME
        directory URL, so a tree that does not match the `--server` in use is
        ignored and certbot registers exactly as it does today. The
        ca_account_id match is belt-and-braces on top of that, for two CA
        accounts (different EAB credentials) on the same server.

        Best-effort by design. Any failure leaves the directory untouched and
        the run proceeds unchanged — this is an optimisation on the issuance
        path, and the issuance path must not acquire a new way to fail.
        """
        # `domain` becomes a directory name three lines down. Its one caller
        # already screens it, but a unit that builds paths from a parameter
        # enforces its own precondition rather than relying on where it is
        # called from (#672).
        _reject_path_escaping_domain(domain)
        try:
            target = certificate_dir(cert_dir, domain) / 'accounts'
            if target.exists() and any(target.rglob('*.json')):
                return None                      # already has an account
            for candidate in sorted(Path(cert_dir).iterdir()):
                if not candidate.is_dir() or candidate.name == domain:
                    continue
                donor = candidate / 'accounts'
                if not donor.is_dir() or not any(donor.rglob('*.json')):
                    continue
                metadata = self._load_metadata(candidate.name)
                if metadata.get('ca_provider') != ca_provider:
                    continue
                if (metadata.get('ca_account_id') or None) != (ca_account_id or None):
                    continue
                # Stage, then promote. copytree failing halfway would
                # otherwise leave a partial accounts/ tree, and the
                # "already has an account" check above would read that
                # wreckage as a registered account and skip seeding for
                # good (Copilot, #604). Same shape as _publish_flat_files.
                staging = target.parent / '.accounts-seeding'
                shutil.rmtree(staging, ignore_errors=True)
                try:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copytree(donor, staging)
                    if target.exists():
                        shutil.copytree(staging, target, dirs_exist_ok=True)
                        shutil.rmtree(staging, ignore_errors=True)
                    else:
                        staging.rename(target)
                except Exception:
                    shutil.rmtree(staging, ignore_errors=True)
                    raise
                logger.info(
                    "Reusing the ACME account registered for %s instead of "
                    "registering a new one for %s", candidate.name, domain)
                return candidate.name
        except Exception as e:                   # noqa: BLE001 - best effort
            logger.debug("Could not seed an ACME account for %s: %s", domain, e)
        return None

    def _stale_flat_files(self, src_dir: Path, dest_dir: Path):
        """Which of CERTIFICATE_FILES differ between live/ and the flat copy.

        `live/<domain>/` is certbot's copy and the only ground truth. The flat
        files beside it are what /download serves, what deploy hooks ship and
        what the storage backends push, so any disagreement between the two is
        an operator-visible defect regardless of how it happened.

        Returns [] when the live directory is absent — an imported or
        externally-managed certificate has nothing to reconcile against, and
        must not be reported as stale.
        """
        if not src_dir.is_dir():
            return []
        stale = []
        for file_name in CERTIFICATE_FILES:
            src_file, dest_file = src_dir / file_name, dest_dir / file_name
            if not src_file.exists():
                continue
            try:
                if (not dest_file.exists()
                        or src_file.read_bytes() != dest_file.read_bytes()):
                    stale.append(file_name)
            except OSError:
                stale.append(file_name)
        return stale

    @staticmethod
    @contextmanager
    def _publish_lock(dest_dir: Path):
        """Serialise the stage-and-promote window across PROCESSES.

        The per-domain lock held by callers is a threading.Lock, so it orders
        threads inside one worker and nothing else. Promote is four independent
        renames and the staging files are named after their destination, so two
        processes publishing the same domain shared both the temporaries and
        the rename sequence. A cross-process race could therefore leave
        cert.pem from one issuance beside privkey.pem from another — a pair
        that cannot complete a handshake, served straight off disk by the
        download endpoint and pushed to every deploy hook.

        Reproduced before fixing: two processes publishing distinguishable
        generations produced a split bundle roughly one run in six.

        Keyed on the destination directory, so different domains never
        contend. Best-effort by design, matching the renewal lock: where flock
        is unavailable (some network filesystems) this yields rather than
        refusing to publish — no worse than the previous behaviour, and
        failing closed here would mean declining to install a certificate the
        CA has already issued.
        """
        lock_path = Path(dest_dir) / '.publish.lock'
        handle = None
        try:
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            handle = open(lock_path, 'w')
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        except (OSError, NameError, AttributeError) as exc:
            logger.debug("Publish lock unavailable for %s (%s); proceeding",
                         dest_dir, exc)
            if handle is not None:
                handle.close()
                handle = None
        try:
            yield
        finally:
            if handle is not None:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                finally:
                    handle.close()

    def _store_csr(self, domain, cert_output_dir, csr_pem, host=None):
        """Validate the CSR, refuse the cases that would silently mislead, and
        write it where renewal can find it again (#599).

        Returns ``(csr_path, all_domains)``. The domains come from the CSR, not
        from the request: a CSR is signed over its own subject and SANs, so the
        CA issues for those names whatever the caller asked for. Deriving them
        anywhere else would let the stored metadata disagree with the
        certificate on disk. The CSR must cover *host*, where the certificate
        is served (#854), which is *domain*, its name, unless said otherwise.
        """
        # Screened here, not trusted from the caller. `create_certificate`
        # already checks it, and that was true of every other unit that builds
        # a path from a domain until code moved (#672) — so this one screens
        # its own input too, and `_store_csr` builds three paths from it.
        #
        # `validate_domain_path` rather than the cheaper character check: it
        # resolves the path and confirms it is still under cert_dir, which is
        # what actually answers the question once symlinks are involved.
        # This comment used to add that it is "the form CodeQL recognises as a
        # sanitizer, so the finding is closed". It is not: CodeQL still reports
        # the path built from `domain_dir` below (alert 1432), because the
        # containment check tests the resolved path and the function returns
        # the unresolved one. The guard is real; the alert is a false positive,
        # and is dismissed as one rather than claimed closed.
        domain_dir, path_error = validate_domain_path(domain, self.cert_dir)
        if path_error:
            raise ValueError(path_error)

        try:
            csr = read_csr(csr_pem)
        except CSRError as e:
            raise RuntimeError(f'{CREATION_FAILED}: {e}')

        host = host or domain
        all_domains = csr_domains(csr)
        if host not in all_domains:
            # The directory is named for `domain`, and every later lookup —
            # renewal, the health check, deploy hooks — goes through that name,
            # and looks for the certificate at its host. A CSR for other names
            # would produce a certificate filed under a host it does not cover.
            raise RuntimeError(
                f'{CREATION_FAILED}: the CSR does not cover '
                f'{host}. It requests {", ".join(all_domains)}.')
        # Primary first, so metadata's san_domains means the same thing here as
        # everywhere else.
        all_domains = [host] + [d for d in all_domains if d != host]

        # Converting a key-managed certificate into a CSR-only one would leave
        # the old privkey.pem beside a certificate it cannot serve — the exact
        # unusable pair `_publish_flat_files` exists to prevent, and one that
        # would then be reported as 'mismatched' forever. Refuse instead.
        existing_key = domain_dir / 'privkey.pem'
        if existing_key.exists():
            raise RuntimeError(
                f'{CREATION_FAILED}: {domain} already has a private '
                f'key managed by CertMate. Delete the certificate first if you '
                f'want to move its key onto the device.')

        cert_output_dir.mkdir(parents=True, exist_ok=True)
        csr_path = cert_output_dir / 'csr.pem'
        csr_bytes = csr_pem.encode() if isinstance(csr_pem, str) else csr_pem
        csr_path.write_bytes(csr_bytes)
        logger.info(
            "Stored the submitted CSR for %d name(s); the private key stays "
            "on the requesting device", len(all_domains))
        return csr_path, all_domains

    @staticmethod
    def _refuse_a_certificate_for_another_key(csr_output_dir, csr_pem):
        """Stop a CSR certificate for a key other than the CSR's (#1682).

        Checked before the flat files are published, so the certificate the
        device can serve stays in place. certbot in CSR mode writes no key, so
        a mismatch here means the CA returned a certificate the device cannot
        use. An executor that produces no files has nothing to compare: the
        absence of cert.pem is judged later, by the missing-files check.
        """
        issued = csr_output_dir / 'cert.pem'
        if not issued.is_file():
            return
        if not certificate_carries_csr_key(issued.read_bytes(), csr_pem):
            raise RuntimeError(
                f'{CREATION_FAILED}: the certificate the CA returned does not '
                f'carry the public key of the CSR, so it was not published and '
                f'the certificate already served stays in place')

    def _publish_flat_files(self, src_dir: Path, dest_dir: Path) -> dict:
        """Copy live/ to the flat directory as one unit, not four.

        `_atomic_binary_copy` is atomic per file and there was no atomicity
        across the four, no rollback on the exception paths, and privkey.pem is
        LAST in CERTIFICATE_FILES. A failure on the fourth file therefore left
        a new cert.pem, chain.pem and fullchain.pem beside the PREVIOUS
        privkey.pem — a pair that cannot complete a handshake, served straight
        off local disk by /api/certificates/<domain>/download and pushed to
        every deploy hook.

        Worse than the window was the permanence: the next scheduled renewal
        fingerprints live/, finds it already fresh, concludes renewed=False and
        returns before this copy ever runs again, so nothing repaired it and
        check_renewals booked it as skipped_not_due — no failure, no alert.

        Staging every file first means a failure while staging leaves the
        flat copy exactly as it was: still the old certificate, still
        internally consistent, still serving. The promote loop is four renames
        within the same directory — not a transaction: a failure between the
        second and the third rename still leaves a mixed generation. What
        changed is that the window shrank from four full read+write copies to
        four metadata renames, and that the state is no longer permanent: the
        next renewal check compares the flat copy with live/ and republishes
        (see the not-yet-due branch of renew_certificate), where the old code
        returned before the copy loop and booked skipped_not_due forever.
        Promoting privkey.pem first would not help — new key beside old
        certificate is just as unusable.
        """
        # Leftovers from an attempt that died between staging and promote
        # (SIGKILL, OOM, container stopped) are cleaned by nobody else; the
        # caller holds the domain lock, so whatever is here is from a dead
        # attempt and not from a publish in flight. Four known names, no
        # wildcard: this is a delete, and the set of files it can ever touch
        # is spelled out here rather than matched.
        # Everything from the staging cleanup to the last rename happens under
        # a cross-process lock: the staging names are shared, and the promote
        # is four separate renames, so a second process could otherwise
        # interleave and leave a split bundle.
        with self._publish_lock(dest_dir):
            for file_name in CERTIFICATE_FILES:
                (dest_dir / f"{file_name}.staging").unlink(missing_ok=True)
            staged = []
            try:
                for file_name in CERTIFICATE_FILES:
                    src_file = src_dir / file_name
                    if not src_file.exists():
                        continue
                    staging = dest_dir / f"{file_name}.staging"
                    staging.write_bytes(src_file.read_bytes())
                    shutil.copymode(src_file, staging)
                    staged.append((staging, dest_dir / file_name))
            except Exception:
                for staging, _dest in staged:
                    staging.unlink(missing_ok=True)
                raise

            published = {}
            for staging, dest_file in staged:
                staging.replace(dest_file)
                published[dest_file.name] = dest_file.read_bytes()
            return published

    def reconcile_served_copies(self) -> dict:
        """Republish any domain whose served files disagree with certbot's.

        `_publish_flat_files` stages all four PEMs and then promotes them with
        four separate renames. That is not a transaction: a crash between the
        second and the third leaves the served directory holding a mixed
        generation — most damagingly a new `cert.pem` beside the previous
        `privkey.pem`, a pair that cannot complete a handshake and which is
        served straight off local disk by `/api/certificates/<domain>/download`
        and pushed to every deploy hook.

        Until now the only thing that healed that state was the renewal check,
        which reconciles in its not-yet-due branch. That closes the window, but
        only at the next sweep — up to a day later. A torn promote happens
        precisely when the process dies, and a process that dies is a process
        about to be restarted, so startup is the first moment the state can be
        noticed and the cheapest one at which to fix it.

        Never raises. A domain that cannot be repaired is logged at ERROR and
        the others are still attempted: refusing to start would turn a
        one-certificate problem into a total outage, and the instance is more
        useful serving the rest while an operator reads the log.
        """
        summary = {'checked': 0, 'republished': [], 'failed': {}}
        if not self.cert_dir.is_dir():
            return summary

        for domain_dir in sorted(self.cert_dir.iterdir()):
            if not domain_dir.is_dir():
                continue
            domain = domain_dir.name
            live_dir = lineage_live_dir(domain_dir, domain)
            if not live_dir.is_dir():
                # Imported or externally managed: nothing to reconcile against.
                continue
            summary['checked'] += 1
            try:
                stale = self._stale_flat_files(live_dir, domain_dir)
                if not stale:
                    continue
                logger.warning(
                    "Served copy for %s disagrees with certbot's on startup: "
                    "%s. Republishing — this is the state a promote "
                    "interrupted mid-way leaves behind, and where a new "
                    "certificate can sit beside the previous private key.",
                    domain, ", ".join(stale))
                self._publish_flat_files(live_dir, domain_dir)
                summary['republished'].append(domain)
            except Exception as error:
                summary['failed'][domain] = str(error)
                logger.error(
                    "Could not repair the served copy for %s on startup: %s. "
                    "This domain may be serving a certificate that does not "
                    "match its private key.", domain, error)

        if summary['republished']:
            logger.warning("Republished %d served copy(ies) on startup: %s",
                           len(summary['republished']),
                           ", ".join(summary['republished']))
        return summary

    @staticmethod
    def _atomic_json_write(path: Path, data: dict) -> None:
        """Write JSON atomically and durably: temp file, fsync, rename, fsync dir.

        The rename alone gives atomicity — a reader sees the old file or the
        new one, never a half-written one. It does not give crash safety,
        which is what this file needs: `metadata.json` records key custody
        (`private_key_state`, the CSR fingerprint, the CA the certificate came
        from), and a rename whose data has not reached the platter can be
        replayed by the filesystem as a rename onto an empty or truncated
        file. The docstring here used to claim crash safety while doing only
        the rename.

        Three syncs, each for a different loss:

        * `flush()` moves the bytes out of Python's buffer;
        * `os.fsync(file)` moves them out of the kernel's page cache, so the
          temp file's *contents* survive;
        * `os.fsync(directory)` persists the rename itself, so the *name*
          survives — without it the file can be durable under a name that is
          gone after a power loss.

        Same recipe `modules.core.file_operations` uses for settings.json.
        """
        import json
        tmp = path.with_suffix('.tmp')
        try:
            with open(tmp, 'w', encoding='utf-8') as handle:
                json.dump(data, handle, indent=2)
                handle.flush()
                os.fsync(handle.fileno())
            tmp.replace(path)
            _fsync_directory(path.parent)
        except Exception:
            tmp.unlink(missing_ok=True)
            raise

    def _get_domain_lock(self, domain: str) -> threading.Lock:
        """Return the per-domain lock, creating it on first use.

        **This lock is per-PROCESS.** Serialising issuance and renewal for a
        domain therefore depends on there being exactly one worker — a fact
        the image states in its CMD (`--workers 1`) and which nothing else in
        the code that relies on it mentioned.

        With two workers the lock is two locks. Two requests for the same
        domain would run certbot concurrently against the same
        `--config-dir`, and the four-file publish would interleave with itself
        — the torn generation `reconcile_served_copies` exists to repair,
        arrived at deliberately rather than by a crash.

        `_publish_lock` shows the shape a cross-process version would take: an
        `flock` on a file beside the certificate. It is not used here because
        the whole issuance path would have to hold it, including the certbot
        subprocess, and a stale lock file then blocks renewal for a domain
        until someone removes it. Under one worker that cost buys nothing.
        `warn_if_multiple_workers` in factory.py is what makes the constraint
        loud if it is ever violated.
        """
        with self._domain_locks_mutex:
            if domain not in self._domain_locks:
                self._domain_locks[domain] = threading.Lock()
            return self._domain_locks[domain]

    @contextmanager
    def _challenge_records_held(self, domain, domains, domain_alias, challenge_type):
        """Hold the challenge records this certbot run will write.

        Around the certbot run only: that is where the records are published
        and cleaned up, and two certificates whose records do not overlap keep
        running in parallel. A record another run holds is refused with
        ChallengeRecordInUse, a DomainOperationInProgress."""
        names = challenge_record_names(domains, domain_alias, challenge_type)
        try:
            with self._challenge_locks.hold(names, self._domain_lock_timeout()):
                yield
        except ChallengeRecordBusy as busy:
            raise ChallengeRecordInUse(domain, str(busy)) from None

    def is_external(self, domain, *, metadata=None, settings=None):
        """Whether *domain* was imported as an external certificate.

        Two records say so, the certificate's metadata and its settings entry,
        and either one is enough. One record would not do: a missing
        ``ca_provider`` already means "the default CA" on every issuing path, so
        losing the marker would not make the certificate unknown, it would make
        it a certificate CertMate reissues from its default CA. Metadata that
        fails to parse is quarantined and read back empty, and a settings entry
        can be lost to a restore or a hand edit; the two do not fail together.
        """
        if metadata is None:
            metadata = self._load_metadata(domain)
        if isinstance(metadata, dict) and metadata.get('external') is True:
            return True
        if settings is None:
            settings = self.settings_manager.load_settings()
        domains = settings.get('domains') if isinstance(settings, dict) else None
        return any(entry_domain(raw) == domain and entry_external(raw)
                   for raw in domains or [])

    def refuse_external(self, domain, **records):
        """Raise :class:`ExternalCertificate` when *domain* is external."""
        if self.is_external(domain, **records):
            raise ExternalCertificate(domain)

    def _refuse_external_issuance(self, domain):
        """`refuse_external` for `create_certificate`, which must not load
        settings for nothing: a fully specified HTTP-01 create needs none, and
        that is the issuance hot path (see `_LazySettings`).

        The metadata is read every time. The settings entry is read only when a
        certificate is on disk, because an external certificate always has its
        files: they are stored before it is registered. "On disk" is what
        `iter_cert_domain_dirs` lists, matched by name, so no path is built
        from the requested domain here.
        """
        metadata = self._load_metadata(domain)
        if isinstance(metadata, dict) and metadata.get('external') is True:
            raise ExternalCertificate(domain)
        if self._listed_certificate_dir(domain) is not None:
            self.refuse_external(domain, metadata=metadata)

    def _listed_certificate_dir(self, domain):
        """The directory of the certificate *domain*, as `iter_cert_domain_dirs`
        lists it, or None when there is no certificate by that name.

        Matched by name in the listing rather than built from it, so a path
        that reaches the filesystem never comes from a request.
        """
        return next((path for path in iter_cert_domain_dirs(self.cert_dir)
                     if path.name == domain), None)

    def has_certificate(self, domain):
        """Whether a certificate by the name *domain* is on disk."""
        return self._listed_certificate_dir(domain) is not None

    def served_certificate(self, domain):
        """The leaf certificate *domain* serves, or None when it cannot be parsed.

        Raises FileNotFoundError when there is no certificate by that name.
        """
        directory = self._listed_certificate_dir(domain)
        if directory is None:
            raise FileNotFoundError(f'No certificate found for domain: {domain}')
        try:
            return x509.load_pem_x509_certificate((directory / 'cert.pem').read_bytes())
        except (OSError, ValueError):
            return None

    def certificate_host(self, name):
        """Where the certificate named *name* is served (`utils.certificate_host`),
        with its metadata read. Metadata that cannot be read, or a name that
        cannot name a directory (`_metadata_path` refuses it), leaves the name,
        or an IP certificate's address."""
        try:
            metadata = self._load_metadata(name)
        except (OSError, ValueError):
            metadata = {}
        return certificate_host(name, metadata)

    def held_certificate_sources(self):
        """Every certificate CertMate holds, by SHA-256 fingerprint: 'issued' or 'imported'.

        What a discovery sweep needs to say where a served certificate came
        from (the inventory's ``source``): one CertMate obtained is 'issued',
        one it was given is 'imported', and one it does not hold is neither.
        Read from each certificate directory: the served copy, and every
        generation in certbot's lineage archive, which certbot obtained. The
        served copy is 'imported' while it is the upload: an external
        certificate (either record, as in `is_external`), or an import not
        renewed yet, whose metadata still carries ``imported_at``, which a
        renewal drops.

        A file that is not a readable certificate is left out, so what cannot
        be read is never called issued.
        """
        settings = self.settings_manager.load_settings()
        held = {}
        for directory in iter_cert_domain_dirs(self.cert_dir):
            name = directory.name
            archive = lineage_archive_dir(directory, name)
            for generation in sorted(archive.glob('cert*.pem')) if archive.is_dir() else []:
                fingerprint = _held_fingerprint(generation)
                if fingerprint:
                    held[fingerprint] = 'issued'
            fingerprint = _held_fingerprint(directory / 'cert.pem')
            if not fingerprint:
                continue
            try:
                metadata = self._load_metadata(name)
            except OSError:
                metadata = {}  # the settings entry can still say it is external
            uploaded = isinstance(metadata, dict) and bool(metadata.get('imported_at'))
            if uploaded or self.is_external(name, metadata=metadata, settings=settings):
                held[fingerprint] = 'imported'
            else:
                held[fingerprint] = 'issued'
        return held

    def replace_external_certificate(self, domain, cert_files, owned_metadata):
        """Publish an uploaded bundle in place of the external certificate
        *domain*; the caller holds the domain lock and has checked the bundle.

        The four files are staged beside the certificate and promoted by
        `_publish_flat_files`, the publish a renewal uses, so a reader sees the
        previous pair or the new one. The metadata keeps everything the upload
        does not own (deployment probe, notes, tags, when it was imported) and
        takes *owned_metadata* for the rest, which restores the external marker
        if the file had been lost. Then the commit every issuance makes: the
        backend copy, the metadata, the cache and the PFX.

        Refused when a certbot lineage is there: the startup reconcile would
        copy it back over the upload.
        """
        directory = self._listed_certificate_dir(domain)
        if directory is None:
            raise FileNotFoundError(f'No certificate found for domain: {domain}')
        if (directory / 'live').is_dir():
            raise ReplacementRefused(ReplacementRefused.HAS_LINEAGE, domain)
        with tempfile.TemporaryDirectory(prefix='.replace-', dir=self.cert_dir) as temp:
            staging = Path(temp)
            for name in CERTIFICATE_FILES:
                path = staging / name
                with open(path, 'xb') as handle:
                    os.chmod(path, 0o600)
                    handle.write(cert_files[name])
                    handle.flush()
                    os.fsync(handle.fileno())
            published = self._publish_flat_files(staging, directory)
        metadata = {**self._load_metadata(domain), **owned_metadata}
        return self._commit_certificate(domain, published, metadata)

    @contextmanager
    def domain_lock(self, domain: str):
        """Hold the per-domain lock for the duration of the block.

        The same lock create_certificate / renew_certificate take, so any
        caller that mutates a domain's on-disk state (metadata.json, the flat
        PEMs) serialises against an in-flight issuance instead of racing it —
        e.g. the PATCH config handler, whose metadata read-modify-write was
        otherwise clobbered by a renewal that carries a pre-renewal metadata
        snapshot across its whole certbot run. Raises DomainOperationInProgress
        if the lock cannot be taken within the configured timeout, which the
        API turns into a 409 exactly as create/renew do.
        """
        lock = self._get_domain_lock(domain)
        if not lock.acquire(timeout=self._domain_lock_timeout()):
            raise DomainOperationInProgress(domain)
        try:
            yield
        finally:
            lock.release()

    def _metadata_path(self, domain: str) -> Path:
        """Where a domain's metadata lives, screened here rather than upstream.

        This is the single place the metadata path is built — every read and
        every one of the seven `_save_metadata` call sites goes through it —
        and it used to build the path from `domain` unchecked, leaving the
        no-escape property distributed across those callers. The write at the
        end of that path is `open(tmp, 'w')`, so a domain carrying path
        characters would put attacker-influenced JSON at an arbitrary location.

        Every caller does screen today. That is the problem: the guarantee is
        only as good as the least careful of them, and this repository has
        already shipped the same shape once — `_reject_path_escaping_domain`
        exists because extracting code out of `create_certificate` produced a
        unit that no longer enforced its own precondition (#666). Enforcing it
        where the path is built makes the property local and keeps it that way.
        """
        _reject_path_escaping_domain(domain)
        return certificate_dir(self.cert_dir, domain) / 'metadata.json'

    def _store_in_backend(self, domain, cert_files, metadata):
        """Push the bundle to the configured storage backend.

        Returns a human-readable warning when the external copy did NOT land,
        None when it did (or when no backend is configured). Shared by the
        create and renew paths so they cannot drift again (#423): the create
        path recorded this warning in metadata while the renew path only
        logged it, so a Vault token expiring mid-life meant nightly renewals
        kept succeeding locally while the DR copy silently went stale, with
        nothing in the API or the UI to show it.

        The message deliberately carries no raw exception text — backend
        errors can embed credentials and URLs.
        """
        if not self.storage_manager:
            return None
        try:
            backend_name = self.storage_manager.get_backend_name()
        except Exception:
            # Only a label for the warning below. A backend that cannot say
            # its own name must not stop the store it is about to be asked
            # for, and 'external' is true of all of them.
            backend_name = 'external'
        # The external copy never carries a storage_warning: a copy that lands
        # is by definition not stale, and one that does not land receives
        # nothing. Handing over the record as loaded from disk made a renewal
        # after a failed store push "the external copy is stale" INTO the
        # external copy, where a cloud backend's get_certificate_info kept
        # reading it after the problem had gone (#423, from the other side).
        record = {k: v for k, v in metadata.items() if k != 'storage_warning'}
        try:
            stored = self.storage_manager.store_certificate(domain, cert_files, record)
        except Exception as e:
            # Class name only at ERROR: a backend exception can embed a token
            # or a signed URL, and application logs are readable by any admin
            # (and streamable over /api/web/logs/stream). The detail is
            # available to whoever explicitly turns on DEBUG.
            logger.error(
                "Error storing certificate in storage backend for %s: %s",
                domain, type(e).__name__,
            )
            logger.debug("Storage backend error detail for %s", domain, exc_info=True)
            return (
                f"Certificate issued but saving it to the {backend_name} storage backend "
                f"failed — the external copy is missing or stale. See server logs for details."
            )
        if stored:
            logger.info(f"Certificate stored in {backend_name} backend for {domain}")
            return None
        logger.warning(f"Failed to store certificate in {backend_name} backend for {domain}")
        return (
            f"Certificate issued but NOT saved to the {backend_name} storage "
            f"backend — the external copy is missing or stale. Check the backend "
            f"credentials and connectivity."
        )

    @staticmethod
    def _apply_storage_warning(metadata, storage_warning):
        """Set or CLEAR metadata['storage_warning'] (#423).

        Clearing matters as much as setting: one failed store used to leave the
        warning in metadata forever, so the dashboard kept warning long after
        the backend recovered — and an operator who learns to ignore a stale
        warning will ignore the real one.
        """
        if storage_warning:
            metadata['storage_warning'] = storage_warning
        else:
            metadata.pop('storage_warning', None)
        return metadata

    def _commit_certificate(self, domain, cert_files, metadata, *,
                            always_persist=True):
        """What every issuance owes once its files are published (#666).

        Store the external copy, record how that went, persist the metadata,
        drop the cached info and rebuild the PFX: one sequence, for create,
        reissue and renew. It existed twice, and the two copies had drifted
        into a defect: create stored BEFORE merging a reissue's metadata, so
        with the default local backend (which writes metadata.json into this
        same directory) the store overwrote the file and the merge read back
        its own issuance-only dict. Every Edit & Reissue lost the deployment
        probe config and renewed_at, and the backend copy never had them.

        ``metadata`` must be FINAL when it arrives here: a reissue merges
        before calling. ``always_persist=False`` is renew's rule, persist
        only when metadata.json exists or there is a warning to record; it is
        evaluated after the store, exactly as it was.

        Returns the storage warning, or None.
        """
        storage_warning = self._store_in_backend(domain, cert_files, metadata)
        self._apply_storage_warning(metadata, storage_warning)
        if (always_persist or storage_warning
                or self._metadata_path(domain).exists()):
            if self._save_metadata(domain, metadata):
                # CR/LF stripped rather than %r: CodeQL does not read repr as
                # a sanitizer for py/log-injection, and this is its recognised
                # form (same treatment as the routes).
                logger.info("Saved certificate metadata for %s",
                            str(domain).replace('\r', '').replace('\n', ''))
        self._invalidate_certificate_info_cache(domain)
        self._write_pfx(domain)
        return storage_warning

    def store_imported_certificate(self, domain, cert_files, metadata):
        """Publish a NEW validated bundle atomically; caller holds domain_lock."""
        _reject_path_escaping_domain(domain)
        destination = certificate_dir(self.cert_dir, domain)
        if destination.exists() or destination.is_symlink():
            raise FileExistsError(f'Certificate directory for {domain} already exists')
        if self.storage_manager and self.storage_manager.certificate_exists(domain):
            raise FileExistsError(f'Certificate for {domain} already exists in storage')
        # Stage outside inventory: readers must never see a cert without its key/config.
        with tempfile.TemporaryDirectory(prefix='.import-', dir=self.cert_dir) as temp:
            staging = certificate_dir(temp, domain)
            staging.mkdir(mode=0o700)
            for name in CERTIFICATE_FILES:
                path = staging / name
                with open(path, 'xb') as handle:
                    os.chmod(path, 0o600)
                    handle.write(cert_files[name])
                    handle.flush()
                    os.fsync(handle.fileno())
            self._atomic_json_write(staging / 'metadata.json', {
                **metadata, 'metadata_schema_version': METADATA_SCHEMA_VERSION})
            staging.rename(destination)
            _fsync_directory(self.cert_dir)
        return self._commit_certificate(domain, cert_files, metadata)

    def _merge_reissue_metadata(self, domain: str, issuance: dict, keep_pending: bool = False) -> dict:
        """Carry forward the metadata a reissue does not own (#421).

        `create_certificate` builds `issuance` from the issuance parameters
        and used to write metadata.json wholesale, so `replace=True` (Edit &
        Reissue) silently dropped every key the PATCH endpoint had stored
        there: deployment_protocol / deployment_port / deployment_host (which
        resources.py goes out of its way to preserve on a *partial* PATCH),
        plus deployment_status and renewed_at. Adding a SAN to a mail server's
        certificate therefore reverted its probe to https-tls:443, and the
        dashboard reported it "not deployed".

        Everything not in `_REISSUE_OWNED_METADATA_KEYS` is preserved,
        including keys a future version adds. The alias pair IS owned, so a
        reissue that drops the alias clears it rather than inheriting the old
        value from disk.

        The edit saved for the next renewal (`pending_reissue`) goes unless
        *keep_pending*: a reissue applies it or supersedes it, while a renewal
        that only re-runs issuance (a CSR, a first import) leaves it waiting.
        """
        preserved = {
            k: v for k, v in self._load_metadata(domain).items()
            if k not in _REISSUE_OWNED_METADATA_KEYS
            and (keep_pending or k != 'pending_reissue')
        }
        if not preserved:
            return issuance
        return {**preserved, **issuance}

    def _load_metadata(self, domain: str) -> dict:
        metadata_file = self._metadata_path(domain)
        if not metadata_file.exists():
            return {}
        try:
            with open(metadata_file, 'r', encoding='utf-8') as f:
                metadata = json.load(f)
            if isinstance(metadata, dict):
                version = metadata.get('metadata_schema_version')
                if isinstance(version, int) and version > METADATA_SCHEMA_VERSION:
                    # Reading a newer record destroys nothing, and the UI
                    # should still show the certificate — so this reads and
                    # warns rather than refusing. The refusal is on the write
                    # (see _save_metadata), which is where fields are lost.
                    logger.warning(
                        "Metadata for %s declares schema v%s and this build "
                        "understands v%s. Reading it, but this process will "
                        "refuse to write it back: it would drop the fields it "
                        "cannot read.", domain, version,
                        METADATA_SCHEMA_VERSION)
                return metadata
            # Valid JSON of the wrong shape (a list, a string) is as unusable
            # as a syntax error and was the one corruption that still came
            # back as {} without a quarantine — and so got overwritten by the
            # next save (review, #583). Same treatment.
            raise json.JSONDecodeError(
                f"metadata is a {type(metadata).__name__}, not an object", "", 0)
        except json.JSONDecodeError as e:
            # The on-disk metadata is unparseable. Quarantine it before
            # returning {} — otherwise the next _save_metadata would overwrite
            # the only copy with an empty dict and destroy whatever was in it.
            quarantine = metadata_file.with_suffix(
                f'.json.corrupt-{utc_now().strftime("%Y%m%dT%H%M%SZ")}'
            )
            # Name the keys the damaged file still visibly carries, so the
            # operator learns WHAT was lost (ca_provider, domain_alias,
            # san_domains, deployment_*) and not only that something was.
            # Names only, never values. With ca_provider gone, a private-CA
            # certificate renews without its trust bundle until the
            # .corrupt-* file is repaired — see _renewal_ca_bundle.
            try:
                raw = metadata_file.read_text(encoding='utf-8', errors='replace')
            except OSError:
                raw = ''
            lost_keys = sorted(
                set(re.findall(r'"([A-Za-z_][A-Za-z0-9_]*)"\s*:', raw)) & _KNOWN_METADATA_KEYS)
            try:
                metadata_file.rename(quarantine)
                logger.error(
                    f"Corrupt metadata for {domain}: {e}. "
                    f"Quarantined to {quarantine.name}; downstream callers "
                    f"will see an empty metadata dict until a fresh write. "
                    f"Keys still readable in the damaged file: "
                    f"{', '.join(lost_keys) if lost_keys else 'none'} — "
                    f"repair it from the .corrupt-* copy to recover them."
                )
            except OSError as rename_err:
                logger.error(
                    f"Corrupt metadata for {domain}: {e}. "
                    f"Could not quarantine ({rename_err}); leaving file in "
                    f"place to avoid clobbering on next save."
                )
            return {}
        except OSError as e:
            logger.warning(f"Failed to read metadata for {domain}: {e}")
            return {}

    def _save_metadata(self, domain: str, metadata: dict) -> bool:
        """Write a domain's metadata, stamping the schema it was written with.

        The stamp is applied HERE rather than by the seven callers, for the
        reason `save_settings` stamps `settings_schema_version` itself: a
        caller that assembles the dict without the field silently strips it,
        and #669 shipped exactly that defect once already.

        The check before the write is the point. `metadata.json` records key
        custody — `private_key_state`, the CSR fingerprint, the CA a private-CA
        certificate cannot renew without — and a downgrade reads a record
        written by a newer build, understands the fields it knows, and writes
        it back without the rest. Silently. That is the failure settings.json
        was versioned to prevent, on a file that had no version.

        Refusing at the WRITE rather than at startup is deliberate.
        settings.json is one file and refusing to start is proportionate.
        Metadata is one file per domain, and taking the whole instance down
        over one certificate would turn a data-loss risk into an outage.
        Reading stays allowed — reading destroys nothing, and the UI should
        still show the certificate — so what is refused is exactly the
        operation that loses fields.

        `CERTMATE_ALLOW_SCHEMA_DOWNGRADE=1` overrides it, the same variable
        and the same meaning as for settings.json: proceed, and accept that
        this process may drop fields it does not know about.
        """
        try:
            self.write_metadata(domain, metadata)
            return True
        except MetadataWriteRefused as e:
            # ERROR, not WARNING: this one is a data-custody decision, and it
            # was logged at ERROR before the reason became an exception. The
            # domain stays a log ARGUMENT rather than being interpolated, so a
            # handler can filter on it, and %r rather than %s so a newline in
            # a domain name cannot forge a second log line.
            logger.error("Refusing to write metadata for %r: %s", domain, e)
            return False
        except Exception as e:
            logger.warning("Failed to save metadata for %r: %s", domain, e)
            return False

    def write_metadata(self, domain: str, metadata: dict) -> None:
        """Write the metadata, or raise saying **why** it was not written.

        Same rules as `_save_metadata`, which is now the bool-returning
        wrapper around this. The split exists because the two kinds of caller
        want different things and one of them was being denied it:

        - six call sites write metadata as part of issuance or renewal and
          cannot act on a reason. They keep the boolean, and a failure there
          must not turn a cosmetic metadata problem into a failed issuance.
        - one call site — a config edit from the UI or API — reports the
          outcome to a person. It got the same bare ``False``, and produced
          "Failed to update metadata for domain: X" for causes as different
          as a read-only volume and a deliberate refusal to downgrade the
          schema. The reason existed; it was written to the log and thrown
          away before it could reach the person who had to act on it (#757).
        """
        metadata_file = self._metadata_path(domain)

        on_disk = self._metadata_schema_on_disk(metadata_file)
        if (on_disk is not None
                and on_disk > METADATA_SCHEMA_VERSION
                and os.getenv('CERTMATE_ALLOW_SCHEMA_DOWNGRADE') != '1'):
            raise MetadataWriteRefused(
                f"metadata.json for {domain} declares schema v{on_disk} and "
                f"this build understands v{METADATA_SCHEMA_VERSION}. It was "
                f"written by a newer version of CertMate; overwriting it here "
                f"would drop the fields this build cannot read, including the "
                f"record of which private key belongs to this certificate. "
                f"Run the newer version, or set "
                f"CERTMATE_ALLOW_SCHEMA_DOWNGRADE=1 to overwrite it anyway.")

        stamped = dict(metadata)
        stamped['metadata_schema_version'] = METADATA_SCHEMA_VERSION
        try:
            self._atomic_json_write(metadata_file, stamped)
        except OSError as e:
            # strerror, not the exception: str(OSError) repeats the path,
            # which the message already names.
            raise MetadataWriteFailed(
                f"could not write {metadata_file}: {e.strerror}. Check that "
                f"the certificates volume is mounted writable and owned by "
                f"the user CertMate runs as (uid 1000 in the image).") from e
        self._invalidate_certificate_info_cache(domain)

    @staticmethod
    def _metadata_schema_on_disk(metadata_file: Path):
        """The schema version the file currently declares, or None.

        Read from disk immediately before writing rather than carried from
        whatever `_load_metadata` returned: the caller may have assembled its
        dict minutes ago, across a certbot run, and the question being asked
        is about the bytes that are about to be replaced.

        A file that is absent, unreadable or not a JSON object answers None —
        "nothing here declares a schema". Those are handled by the write
        itself; this is not the place to decide about them.
        """
        try:
            with open(metadata_file, 'r', encoding='utf-8') as handle:
                on_disk = json.load(handle)
        except (OSError, ValueError):
            return None
        if not isinstance(on_disk, dict):
            return None
        version = on_disk.get('metadata_schema_version')
        return version if isinstance(version, int) else None

    def _write_pfx(self, domain: str) -> None:
        """(Re)generate <domain>/cert.pfx from the on-disk PEMs when a PFX
        export password is configured, else remove any stale bundle.

        Called after each successful issuance/renewal so the .pfx fingerprint
        tracks the live certificate — Windows automation can poll it to detect
        a fresh cert (issue #230). Best-effort: it never fails the surrounding
        certificate operation.
        """
        domain_dir = certificate_dir(self.cert_dir, domain)
        pfx_path = domain_dir / 'cert.pfx'
        try:
            settings = self.settings_manager.load_settings()
        except Exception as e:
            logger.debug("Failed to load settings for PFX generation: %s", e)
            settings = {}
        password = ''
        if isinstance(settings, dict):
            password = (settings.get('pfx_password') or '').strip()

        if not password:
            # Export disabled: don't leave a bundle encrypted with an old
            # password lying around.
            try:
                pfx_path.unlink()
            except FileNotFoundError:
                pass
            except Exception as e:
                logger.warning(f"Could not remove stale PFX for {domain}: {e}")
            return

        cert_file = domain_dir / 'cert.pem'
        key_file = domain_dir / 'privkey.pem'
        chain_file = domain_dir / 'chain.pem'
        if not cert_file.exists() or not key_file.exists():
            logger.warning(f"Cannot build PFX for {domain}: cert.pem/privkey.pem missing")
            return

        try:
            from .storage_backends import _build_pfx
            chain_bytes = chain_file.read_bytes() if chain_file.exists() else None
            pfx_bytes = _build_pfx(
                cert_file.read_bytes(), chain_bytes, key_file.read_bytes(),
                password=password.encode('utf-8'),
            )
            tmp = pfx_path.with_name('cert.pfx.tmp')
            with open(tmp, 'wb') as f:
                f.write(pfx_bytes)
            os.chmod(tmp, 0o600)
            os.replace(tmp, pfx_path)
            logger.info(f"Wrote encrypted PKCS#12 bundle for {domain}")
        except Exception as e:
            logger.warning(f"Failed to build PFX for {domain}: {e}")

    def get_deployment_status_record(self, domain: str) -> dict:
        metadata = self._load_metadata(domain)
        status = metadata.get('deployment_status')
        return status if isinstance(status, dict) else {}

    def record_backend_deployment_status(self, domain: str, backend_status: dict) -> dict:
        # Hold the per-domain lock around the read-modify-write so a concurrent
        # record_browser_deployment_status for the same domain cannot overwrite
        # the backend block we are about to persist (lost-write window).
        with self._get_domain_lock(domain):
            metadata = self._load_metadata(domain)
            deployment_status = metadata.get('deployment_status')
            if not isinstance(deployment_status, dict):
                deployment_status = {}

            deployment_status['backend'] = {
                'domain': backend_status.get('domain', domain),
                'deployed': bool(backend_status.get('deployed', False)),
                'reachable': bool(backend_status.get('reachable', False)),
                'certificate_match': backend_status.get('certificate_match'),
                'method': backend_status.get('method'),
                'timestamp': backend_status.get('timestamp') or utc_now_iso(),
                'error': backend_status.get('error'),
            }

            metadata['deployment_status'] = deployment_status
            self._save_metadata(domain, metadata)
            return deployment_status

    def record_browser_deployment_status(self, domain: str, browser_status: dict) -> dict:
        with self._get_domain_lock(domain):
            metadata = self._load_metadata(domain)
            deployment_status = metadata.get('deployment_status')
            if not isinstance(deployment_status, dict):
                deployment_status = {}

            # A report comes from the dashboard of whoever is signed in, the
            # read-only role included, and is kept in the certificate's
            # metadata and shown to everyone else. So what is kept is what is
            # recognised: a short label, an instant. Anything else is replaced
            # by the value the dashboard itself would have sent.
            deployment_status['browser'] = {
                'reachable': bool(browser_status.get('reachable', False)),
                'checked_at': _recognised_instant(browser_status.get('checked_at')) or utc_now_iso(),
                'method': _recognised_label(browser_status.get('method'), 'browser-fallback'),
                'source': _recognised_label(browser_status.get('source'), 'browser'),
            }

            metadata['deployment_status'] = deployment_status
            self._save_metadata(domain, metadata)
            return deployment_status

    @staticmethod
    def _dns_config_for_strategy(dns_provider, dns_config, domain, san_domains=None):
        """Return a strategy-ready copy of dns_config with provider-specific extras.

        Azure DNS is currently the only provider that cannot self-discover
        the hosted zone for an ACME challenge: its hook (``azure_dns_hook``)
        chooses among explicit zones. We hand it the list of hosted zones the
        account actually owns (looked up via
        :func:`modules.core.dns_zone_discovery.resolve_zones_for_domains`)
        so its longest-match selects the right zone per challenge. This is what unlocks nested-subdomain wildcards
        against a parent hosted zone — e.g. issuing
        ``*.example2.example.com`` when Azure only hosts ``example.com``.

        **RBAC escape hatch**: if ``dns_config`` carries an explicit
        ``zone_domains`` list (set by the operator on the account), we
        skip the live discovery call and use the supplied list directly.
        That keeps existing Azure service principals working when their
        scope only includes ``Microsoft.Network/dnsZones/TXT/write`` on
        specific zones and lacks ``dnsZones/read`` on the resource group
        — granting the broader read permission for auto-discovery would
        otherwise be a hard prerequisite for the v2.6.10 upgrade.

        For any provider without a discovery hook the legacy single-zone
        shape is preserved: the cert FQDN apex goes into ``_zone_domain``
        and the strategy uses it verbatim. Today that branch is unused
        because Azure is the only entry in the registry, but it keeps
        the contract stable for any future caller / test that still
        passes the legacy shape.
        """
        if dns_provider != 'azure':
            return dns_config

        from .dns_zone_discovery import (
            has_zone_discovery, resolve_zones_for_domains,
            resolve_zones_against_explicit_list,
        )

        if has_zone_discovery(dns_provider):
            fqdns = [domain]
            if san_domains:
                for san in san_domains:
                    if san and san not in fqdns:
                        fqdns.append(san)

            explicit_zones = dns_config.get('zone_domains') if isinstance(dns_config, dict) else None
            if explicit_zones:
                # Operator-supplied list — no Azure ARM call needed.
                # Same matching + fail-early semantics as the discovery
                # path; just skips the SDK round-trip.
                zone_domains, per_fqdn = resolve_zones_against_explicit_list(
                    dns_provider, explicit_zones, fqdns,
                )
                source = 'explicit zone_domains'
            else:
                zone_domains, per_fqdn = resolve_zones_for_domains(
                    dns_provider, dns_config, fqdns,
                )
                source = 'discovery'

            # One INFO per cert with the full FQDN -> zone map; avoids the
            # N-line spam a SAN cert with many entries used to produce.
            logger.info(
                "Resolved %s DNS zones (%s) for %d FQDN(s): %s",
                dns_provider, source, len(fqdns),
                ', '.join(f"{f}->{z}" for f, z in per_fqdn),
            )
            return {**dns_config, '_zone_domains': zone_domains}

        # Legacy single-zone fallback (no discovery registered).
        zone_domain = (domain or '').strip().removeprefix('*.')
        return {**dns_config, '_zone_domain': zone_domain}

    @staticmethod
    def _acme_dns_native_alias(dns_provider, dns_config):
        """Return the acme-dns subdomain to drive CertMate's native hook with.

        acme-dns has no usable certbot authenticator. The published
        ``certbot-acme-dns`` package registers fine but exposes only
        ``--acme-dns-server`` / ``--acme-dns-propagation-seconds`` /
        ``--acme-dns-is-trusted`` — it never implements a credentials-file
        option, so the ``--acme-dns-credentials`` CertMate used to pass was
        rejected by certbot's own argument parser and acme-dns issuance could
        never succeed (issue #466). That plugin also expects to register the
        account itself through interactive zope prompts, which is the opposite
        of CertMate's model (the account already exists in settings).

        Publishing an acme-dns TXT record is a single authenticated POST, which
        ``dns_alias_hook._acme_dns_change`` already performs. So every acme-dns
        issuance is routed through that hook instead of through certbot. The
        alias target is inherently the configured subdomain: acme-dns *is*
        CNAME-based delegation, so the user's CNAME already points the
        challenge name at that subdomain whether or not alias mode was asked
        for explicitly.

        Returns '' for every other provider, so callers can use it as a plain
        "should this take the native path?" switch.

        Raises ValueError when an acme-dns account has no subdomain. Returning
        '' there would silently drop the request back onto the plugin path,
        where AcmeDNSStrategy raises a "bug in the caller" RuntimeError — a
        misleading message for what is really a missing settings field.
        """
        if dns_provider != 'acme-dns':
            return ''
        subdomain = str((dns_config or {}).get('subdomain') or '').strip().rstrip('.')
        if not subdomain:
            raise ValueError(
                "The acme-dns account is missing its Subdomain. Set it to the "
                "subdomain acme-dns returned when the account was registered — "
                "the same value the _acme-challenge CNAME points at."
            )
        return subdomain

    @staticmethod
    def _create_dns_alias_hook_config(dns_provider, dns_config, domain_alias, propagation_seconds):
        """Write temporary config consumed by the DNS alias hook."""
        if dns_provider not in DNS_ALIAS_SUPPORTED_PROVIDERS:
            raise RuntimeError(f"DNS alias mode is not implemented for provider '{dns_provider}'")

        if dns_provider == 'route53':
            from .storage_backends import _aws_storage_auth
            _aws_storage_auth(dns_config, 'Route53 DNS')
            if dns_config.get('auth_mode') == 'iam_role':
                dns_config = {k: v for k, v in dns_config.items()
                              if k not in ('access_key_id', 'secret_access_key')}
        missing_fields = [
            field for field in DNS_ALIAS_REQUIRED_FIELDS[dns_provider]
            if not str(dns_config.get(field) or '').strip()
        ] if dns_provider != 'route53' else []
        if missing_fields:
            raise ValueError(
                f"{dns_provider} DNS alias mode requires: {', '.join(missing_fields)}"
            )

        if dns_provider == 'acme-dns':
            configured_alias = str(dns_config.get('subdomain') or '').strip().rstrip('.')
            requested_alias = domain_alias.strip().rstrip('.')
            if configured_alias != requested_alias:
                raise ValueError(
                    f"ACME-DNS domain_alias must match configured subdomain '{configured_alias}'"
                )

        # Note: for Azure and Route53 the DNS alias hook resolves the
        # (possibly sub-delegated) hosted zone at runtime via Lexicon's
        # resolve_zone_name (dnspython SOA lookup), unless a Route53 account
        # names its hosted_zone_id. We deliberately do NOT pre-resolve it
        # here: tldextract-style pre-resolution collapsed sub-delegated zones
        # to the registered domain and broke issuance (issues #243, #1681).

        fd, path = tempfile.mkstemp(prefix='certmate-dns-alias-', suffix='.json')
        config_path = Path(path)
        payload = {
            'provider': dns_provider,
            'domain_alias': domain_alias.strip().rstrip('.'),
            'propagation_seconds': int(propagation_seconds),
            'config': dns_config,
        }
        try:
            with os.fdopen(fd, 'w') as f:
                json.dump(payload, f)
            config_path.chmod(0o600)
            return config_path
        except Exception:
            config_path.unlink(missing_ok=True)
            raise

    @staticmethod
    def _configure_dns_alias_arguments(cmd, hook_config):
        """Configure certbot manual DNS hooks for DNS alias validation."""
        cmd.extend(manual_hook_arguments(
            Path(__file__).with_name('dns_alias_hook.py'), hook_config))

    @staticmethod
    def _normalize_dns_name(value):
        return (value or '').strip().lower().removeprefix('*.').rstrip('.')

    @classmethod
    def _dns01_challenge_name(cls, domain):
        normalized = cls._normalize_dns_name(domain)
        return f"_acme-challenge.{normalized}" if normalized else ''

    @classmethod
    def build_dns_alias_expectations(cls, domain, domain_alias,
                                     san_domains=None, alias_provider=None):
        """Build expected DNS-01 CNAME records for an alias-mode certificate.

        Two delegation shapes, and they want different records.

        The certbot-style alias documented in docs/dns-providers.md points
        ``_acme-challenge.<domain>`` at ``_acme-challenge.<alias>``: the
        challenge is published *under* the alias name.

        acme-dns does not work that way. ``dns_alias_hook._acme_dns_change``
        POSTs the TXT to the acme-dns ``subdomain`` itself and requires
        ``domain_alias == subdomain``, so the operator's CNAME points at the
        bare subdomain and acme-dns answers there. Prefixing it produced a
        `mismatch` verdict for a delegation that was exactly right — the
        record acme-dns itself tells you to publish.
        """
        alias = cls._normalize_dns_name(domain_alias).removeprefix('_acme-challenge.')
        if not domain or not alias:
            return []

        if (alias_provider or '').strip().lower() in ('acme-dns', 'acme_dns'):
            expected_target = alias
        else:
            expected_target = f"_acme-challenge.{alias}"
        challenge_names = []
        for candidate in [domain] + list(san_domains or []):
            challenge_name = cls._dns01_challenge_name(candidate)
            if challenge_name and challenge_name not in challenge_names:
                challenge_names.append(challenge_name)

        return [
            {
                'source': challenge_name,
                'expected_target': expected_target,
            }
            for challenge_name in challenge_names
        ]

    @staticmethod
    def _normalize_cname_target(value):
        return (value or '').strip().lower().rstrip('.')

    def _resolve_cname(self, source):
        """The CNAME at *source*, through whichever resolver is configured.

        `dns_resolver` exists so an instance can be told which resolver to
        trust — a split-horizon view, or a network where the public internet
        is not reachable at all. Every other lookup honours it: caa.check,
        domain_health, the inventory scan, and `CheckCAA` in the very same
        API module. This one went to Cloudflare's DoH endpoint regardless, so
        on a split-horizon instance a delegation that exists internally was
        reported `missing`, and on an air-gapped one the check could only
        ever fail.

        With no nameservers configured the DoH path below is unchanged, so
        an instance that configures nothing behaves exactly as before.
        """
        from .dns_resolver import configured_nameservers

        settings = (self.settings_manager.load_settings()
                    if self.settings_manager else {})
        nameservers = configured_nameservers(settings)
        if nameservers:
            return self._resolve_cname_via(source, nameservers)
        return self._resolve_cname_doh(source)

    @staticmethod
    def _resolve_cname_via(source, nameservers):
        """Ask the configured nameservers directly, as caa.check does."""
        import dns.exception
        import dns.resolver

        from .dns_resolver import build

        resolver = build(nameservers=nameservers)
        try:
            answer = resolver.resolve(source, 'CNAME')
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            return []
        except dns.exception.DNSException as e:
            raise RuntimeError(f'DNS query failed: {e}') from e
        return [str(rdata.target).strip() for rdata in answer]

    @classmethod
    def _resolve_cname_doh(cls, source):
        query = urllib.parse.urlencode({'name': source, 'type': 'CNAME'})
        # Hardcoded https URL (Cloudflare's DNS-over-HTTPS endpoint). Bandit
        # B310 fires defensively on urlopen, but the scheme + host are both
        # compile-time literals here, only the query string is variable.
        request = urllib.request.Request(
            f'https://cloudflare-dns.com/dns-query?{query}',
            headers={'accept': 'application/dns-json'},
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:  # nosec B310 - hardcoded https literal
                payload = json.loads(response.read().decode('utf-8'))
        except urllib.error.HTTPError as e:
            raise RuntimeError(f'DNS query failed with HTTP {e.code}') from e
        except urllib.error.URLError as e:
            raise RuntimeError(f'DNS query failed: {e.reason}') from e

        answers = payload.get('Answer') or []
        return [
            answer.get('data', '').strip()
            for answer in answers
            if answer.get('type') == 5 and answer.get('data')
        ]

    def check_dns_alias_records(self, domain, domain_alias, san_domains=None,
                                alias_provider=None):
        """Check that DNS-01 alias CNAMEs exist for a requested certificate."""
        checks = []
        for expectation in self.build_dns_alias_expectations(
                domain, domain_alias, san_domains, alias_provider=alias_provider):
            source = expectation['source']
            expected_target = self._normalize_cname_target(expectation['expected_target'])
            found_targets = []
            error = None

            try:
                found_targets = self._resolve_cname(source)
            except Exception as e:
                # Every resolver failure is the same answer here — the
                # expectation could not be checked — and it is reported, not
                # swallowed: `error` goes into the per-source result the
                # caller renders.
                error = str(e)

            normalized_found = [self._normalize_cname_target(target) for target in found_targets]
            status = 'ok' if expected_target in normalized_found else 'missing'
            if normalized_found and expected_target not in normalized_found:
                status = 'mismatch'
            if error:
                status = 'error'

            checks.append({
                'source': source,
                'expected_target': expectation['expected_target'],
                'found_targets': found_targets,
                'status': status,
                'ok': status == 'ok',
                'error': error,
            })

        return {
            'domain': domain,
            'domain_alias': domain_alias,
            'checks': checks,
            'ok': bool(checks) and all(check['ok'] for check in checks),
        }





    def get_certificate_info(self, domain, settings=None, use_cache=True):
        """Get certificate information for a domain.

        ``settings`` is an optional pre-loaded settings dict. Callers
        that already have settings in hand (notably check_renewals,
        which iterates 100s of domains in a background job) should
        pass it in to skip the per-domain load_settings call inside
        this method and _parse_certificate_info — outside a Flask
        request context the request-scoped cache does not apply, so
        without this parameter the renewal job hit disk once per
        domain for the same settings.json.

        ``use_cache`` controls the cross-request ``_certificate_info_cache``
        (storage-backend path only) independently of ``settings``. It is
        ON by default so listing endpoints keep the 60s cert-info cache
        even when they thread their already-loaded ``settings`` through.
        Bulk one-pass callers that visit each domain exactly once per run
        (e.g. check_renewals) should pass ``use_cache=False`` to skip the
        pointless deepcopy-on-set — they never get a read hit anyway.
        """
        if not domain:
            return None

        info = self._certificate_info_from_backend(
            domain, settings, use_cache) if self.storage_manager else None
        if info is not None:
            return info
        return self._certificate_info_from_disk(domain, settings)

    def names_covered(self, domain):
        """Every name the certificate stored as *domain* is valid for, its host first.

        The host is where it is served (`utils.certificate_host`): *domain*
        itself unless its metadata names another host (#854), or the address of
        an IP certificate. The name is not among the names: it identifies the
        certificate, and no request serves it. A scope check judges it apart
        (`every_name_matches`), and a name conflict never does.

        A certificate is one object however many names it carries: its key
        serves all of them, so a scope check on a certificate is a check on
        every one of its names. Creation checks every name it is asked for;
        this is the same set for a certificate that already exists.

        Read from both places a name can be recorded, because either can be
        absent: `san_domains` in the metadata (missing for an adopted or
        restored certificate, or one older than the field), and the DNS
        names of the certificate itself. The certificate is looked for where
        CertMate serves it, then in certbot's lineage (`live/`, then the
        newest generation in `archive/`), so a served copy that is missing
        or torn does not hide the names. The storage backend is asked only
        when there is no certificate on disk at all, which is the one case
        the backend can be the only record.

        Raises `CertificateNamesUnknown` when certificate material is there
        (a served PEM, or a lineage) but neither a certificate nor a record
        names what it covers: refusing is the only answer that does not
        guess. No material at all is just *domain*, which includes the empty
        directory of an issuance in flight: there is nothing to act on, and
        the operation itself answers that. A domain that cannot name a directory is just *domain*
        too, and the operation refuses that input as it always has.
        """
        names = [domain]
        if not isinstance(domain, str) or not domain:
            return names
        try:
            _reject_path_escaping_domain(domain)
        except ValueError:
            return names
        try:
            metadata = self._load_metadata(domain)
        except OSError:
            metadata = {}  # the certificate may still say; if not, unknown
        directory = certificate_dir(self.cert_dir, domain)
        certificate = self._first_readable_certificate(domain, directory)
        exists = self._holds_certificate_material(domain, directory)
        if certificate is None and self.storage_manager:
            # Not caught: a backend that cannot answer leaves the names
            # unknown, and the caller's request fails rather than being
            # checked against fewer names than the certificate has.
            stored = self._storage_retrieve(domain)
            if stored:
                cert_files, stored_metadata = stored
                exists = True
                certificate = _parse_certificate((cert_files or {}).get('cert.pem'))
                metadata = metadata or stored_metadata or {}
        names = [certificate_host(domain, metadata)]
        recorded = metadata.get('san_domains') if isinstance(metadata, dict) else None
        if certificate is None and not isinstance(recorded, list) and exists:
            raise CertificateNamesUnknown(domain)
        if isinstance(recorded, list):
            names.extend(n for n in recorded if isinstance(n, str))
        names.extend(_pending_reissue_names(metadata))
        if certificate is not None:
            names.extend(csr_domains(certificate))
            # Its addresses too: an external certificate may name its host by
            # address (#1538), and with its metadata lost the certificate is
            # the only record of them.
            try:
                names.extend(str(address) for address in certificate.extensions.get_extension_for_class(
                    x509.SubjectAlternativeName).value.get_values_for_type(x509.IPAddress))
            except x509.ExtensionNotFound:
                pass
        seen, ordered = set(), []
        for name in names:
            key = name.strip().lower()
            if key and key not in seen:
                seen.add(key)
                ordered.append(name.strip())
        return ordered

    def every_name_matches(self, domain, matches):
        """True when *matches* accepts every name the certificate covers, and
        the name it is filed under.

        False when one is refused, and False when the names cannot be read
        (`CertificateNamesUnknown`): a scope that cannot be confirmed is not
        granted. The one form every scope check uses, so they cannot differ
        on that case.

        The name is judged with the names it covers (#1149): every route
        addresses the certificate by it and judges it, and deploy hooks set for
        a domain answer to it, so a filter that read only the names covered
        would give a key a certificate named apart that its routes refuse. For
        a certificate served at its name, the name is its host.
        """
        try:
            names = self.names_covered(domain)
        except CertificateNamesUnknown:
            logger.warning("The names of the certificate for %s could not be read; "
                           "a scoped request for it is refused", scrub_log_value(domain))
            return False
        return matches(domain) and all(matches(name) for name in names)

    @staticmethod
    def _holds_certificate_material(domain, directory):
        """Is there anything of a certificate here: a served PEM, or a lineage?

        The directory alone is not that. It exists from the first moment of a
        first issuance, empty, and the caller creating that certificate reads
        its progress; and a directory left behind by a failed create holds
        nothing to protect.
        """
        if any((directory / name).exists() for name in CERTIFICATE_FILES):
            return True
        live = lineage_live_dir(directory, domain)
        archive = lineage_archive_dir(directory, domain)
        return any(d.is_dir() and any(d.iterdir()) for d in (live, archive))

    @staticmethod
    def _first_readable_certificate(domain, directory):
        """The certificate as served, else certbot's live copy, else its newest
        archived generation; None when none of them parses."""
        archive = lineage_archive_dir(directory, domain)
        generations = sorted(
            archive.glob('cert*.pem') if archive.is_dir() else [],
            key=lambda p: int(re.sub(r'\D', '', p.stem) or 0), reverse=True)
        for candidate in [directory / 'cert.pem',
                          lineage_live_dir(directory, domain) / 'cert.pem',
                          *generations]:
            try:
                certificate = _parse_certificate(candidate.read_bytes())
            except OSError:
                continue
            if certificate is not None:
                return certificate
        return None

    def private_key_state(self, domain, cert_content=None, metadata=None):
        """Is there a usable private key beside this certificate? (#608)

        Returns one of ``'present'``, ``'missing'``, ``'mismatched'`` or
        ``'external'``.

        ``'external'`` is a CSR-only certificate (#599): the appliance generated
        the key and cannot export it, so its absence here is the feature rather
        than the symptom. Distinguishing it matters because ``'missing'`` forces
        `needs_renewal`, and a CSR-only certificate reissued every renewal sweep
        would burn CA rate limit for a problem that does not exist.

        `get_certificate_info` decided a certificate existed by looking at
        cert.pem alone, so a directory holding a certificate and no key was
        reported healthy with `needs_renewal: false` — and the scheduler then
        left it alone until an expiry that does not matter, because the
        instance cannot serve TLS for that name at all.

        That state is not hypothetical: it is exactly what restoring a
        share-safe backup produces, since those deliberately carry no key
        material. An operator verifying a recovery the obvious way — the API
        lists my certificates with sane expiries — is told the node is fine.

        The mismatch case is checked too, and is the cheaper half of the same
        question: cert.pem from one issuance beside privkey.pem from another
        cannot complete a handshake either, and comparing public numbers
        catches it for RSA and EC alike without needing to know the key type.

        **The answer is remembered per (key bytes, certificate bytes).** This
        is called once per domain by every listing, by every Prometheus
        collection and by every renewal sweep, and the comparison is dominated
        by loading the private key, which OpenSSL validates as it parses.
        Measured on one machine: 51.6 ms for RSA-2048, 275 ms for RSA-4096,
        0.020 ms for EC P-256 — and CertMate's default key shape is RSA-2048,
        so on the common installation this single call was ~99% of the cost of
        reading a certificate's information. It is pure with respect to the two
        files' contents, so hashing both (tens of microseconds) and reusing the
        answer is exact rather than approximate: any change to either file —
        renewal, re-key, a restored backup, a torn publish — changes a digest
        and the comparison runs again. Time is not part of the key, because
        nothing about this answer expires.

        The warning below therefore fires once per distinct file pair rather
        than once per read, which is the same information at 1/N the volume.
        """
        key_file = certificate_dir(self.cert_dir, domain) / 'privkey.pem'
        if not key_file.exists():
            return self.key_state_for_bytes(domain, None, cert_content, metadata)

        try:
            key_bytes = key_file.read_bytes()
        except OSError as e:
            # Same answer as an unparseable key, and for the same reason: a key
            # this process cannot read is not one it can serve with.
            logger.warning(
                "Could not read the private key for %s: %s",
                str(domain).replace(chr(10), ' ').replace(chr(13), ' '), e)
            return 'mismatched'

        return self.key_state_for_bytes(domain, key_bytes, cert_content, metadata)

    def key_state_for_bytes(self, domain, key_bytes, cert_content, metadata=None):
        """The same question as `private_key_state`, asked about bytes.

        Split out because the key does not always come off this filesystem.
        `get_certificate_info` takes the storage-backend branch whenever a
        StorageManager exists, which on a default installation is always, and
        the bytes it holds there came from the backend. Before this existed
        that branch decided the key state from whether a dict had a key in it,
        which meant the default backend, whose answer already contained the
        key, reported 'unknown' for every certificate (#830).

        `key_bytes` of None means the backend looked and found nothing, not
        that it did not look. A caller that cannot tell must not call this.
        """
        if key_bytes is None:
            # A key that was never ours to hold is not a key we lost. Note the
            # order: a CSR-only certificate that somehow DOES have a key beside
            # it falls through to the comparison below rather than being
            # excused — that is an anomaly worth reporting, not hiding.
            if (metadata or {}).get('key_management') == 'external':
                return 'external'
            return 'missing'
        if cert_content is None:
            return 'present'

        key_digest = hashlib.sha256(key_bytes).digest()
        cert_digest = hashlib.sha256(cert_content).digest()
        with self._key_state_mutex:
            remembered = self._key_state_cache.get(domain)
        if remembered is not None and remembered[:2] == (key_digest, cert_digest):
            return remembered[2]

        state = self._compare_key_to_certificate(domain, key_bytes, cert_content)
        with self._key_state_mutex:
            self._key_state_cache[domain] = (key_digest, cert_digest, state)
        return state

    @staticmethod
    def _compare_key_to_certificate(domain, key_bytes, cert_content):
        """Does this private key belong to this certificate? The expensive half.

        Split out of `private_key_state` so the cheap decisions (no key file at
        all, no certificate to compare against) and the cache lookup stay
        readable above, and so a test can count how often the parsing actually
        happens.
        """
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography import x509

            private_key = serialization.load_pem_private_key(
                key_bytes, password=None)
            certificate = x509.load_pem_x509_certificate(cert_content)
        except Exception as e:
            # An unreadable or encrypted key is not a usable one. Say so
            # rather than reporting the certificate as fine.
            logger.warning(
                "Could not verify the private key for %s: %s",
                str(domain).replace(chr(10), ' ').replace(chr(13), ' '), e)
            return 'mismatched'

        # The SubjectPublicKeyInfo bytes, as cert_import does: every algorithm has them, and
        # they carry the algorithm too, so keys of two types never compare equal.
        # public_numbers() exists for RSA, EC and DSA only, so a matching Ed25519 or ML-DSA
        # pair was reported 'mismatched', which forces needs_renewal and reads as unusable.
        spki = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        try:
            matches = (private_key.public_key().public_bytes(*spki)
                       == certificate.public_key().public_bytes(*spki))
        except Exception:
            # A key whose public half cannot be encoded is not one this
            # certificate can be checked against: a mismatch.
            matches = False
        return 'present' if matches else 'mismatched'

    def _storage_retrieve(self, domain):
        """The backend's answer for *domain* as ``(cert_files, metadata)``, or None.

        A backend may offer a cheap info-only path; one that answers with
        something other than the pair this expects gets ignored and the full
        bundle is fetched instead, because a malformed shape here would
        otherwise be unpacked into two variables and fail somewhere less
        obvious.
        """
        retrieve_info = getattr(self.storage_manager, 'retrieve_certificate_info', None)
        storage_result = None
        if callable(retrieve_info):
            candidate = retrieve_info(domain)
            if candidate is None:
                storage_result = None
            elif isinstance(candidate, tuple) and len(candidate) == 2:
                storage_result = candidate
            else:
                logger.debug(
                    "Storage backend returned invalid certificate-info "
                    "shape for %s; falling back to full retrieve.",
                    domain,
                )
                storage_result = self.storage_manager.retrieve_certificate(domain)
        else:
            storage_result = self.storage_manager.retrieve_certificate(domain)
        return storage_result

    def _storage_key_state(self, domain, cert_files, metadata):
        """Which private-key state the backend's answer justifies.
"""
        # What the key state is, asked of the key rather than
        # of the shape of a dict.
        #
        # This branch used to decide from whether the answer
        # happened to contain privkey.pem: present meant
        # 'present', absent meant 'unknown'. On the default
        # installation the answer never contained a key, since
        # the base retrieve_certificate_info fetched the whole
        # bundle and then dropped everything but cert.pem. So
        # every certificate reported 'unknown', and a
        # certificate with no key at all was reported healthy,
        # which is the sentence #608 was closed for, on the
        # path #608's fix never ran (#830).
        #
        # A key that is here is here, and is compared rather
        # than believed: cert.pem from one issuance beside
        # privkey.pem from another cannot complete a handshake
        # and would otherwise pass as 'present'.
        #
        # A key that is NOT here is the ambiguous case, and the
        # backend has to say which kind of absence it is. One
        # that fetches everything and finds no key knows it is
        # gone; one with a cheap info-only path never looked,
        # and reading that as 'missing' would mark every
        # certificate as needing renewal.
        #
        # `is True`, not truthiness: a backend that does not
        # implement the question, and a test double that
        # answers every attribute with another double, both
        # fail that test and get 'unknown', which is the safe
        # side of being wrong.
        key_pem = cert_files.get('privkey.pem')
        if key_pem:
            storage_key_state = self.key_state_for_bytes(
                domain, key_pem, cert_files['cert.pem'], metadata)
        elif (metadata or {}).get('key_management') == 'external':
            # A CSR-only certificate has no key ANYWHERE, and
            # the metadata says so, so this can answer
            # 'external' rather than the honest-but-useless
            # 'unknown' (#599).
            storage_key_state = 'external'
        else:
            knows_about_keys = False
            asks = getattr(self.storage_manager,
                           'info_includes_private_key', None)
            if callable(asks):
                try:
                    knows_about_keys = asks() is True
                except Exception as e:
                    logger.debug(
                        "Storage backend could not say whether "
                        "it reports private keys for %s: %s",
                        domain, e)
                    knows_about_keys = False
            storage_key_state = 'missing' if knows_about_keys else 'unknown'
        return storage_key_state

    def _certificate_info_from_backend(self, domain, settings, use_cache):
        """What the storage backend says about *domain*, or None to look on disk.

        None for every way the backend declines to answer — no certificate, a
        bundle with no cert.pem, and a raised exception all land here — so the
        filesystem fallback is reached on exactly the conditions it was
        reached on before.

        Extracted from `get_certificate_info` (#666), which was 163 lines at
        complexity 28 and is the method every listing endpoint calls once per
        certificate. Two independent paths in one body is what let #830
        happen: the key-state rule was fixed on the disk path while this one
        kept deciding from the shape of a dict, so on a default installation
        every certificate reported `unknown` — and a certificate with no key
        at all reported healthy, which is the sentence #608 was closed for.
        """
        cache_enabled = use_cache
        cache_settings = settings
        if cache_settings is None:
            try:
                cache_settings = self.settings_manager.load_settings()
            except Exception as e:
                logger.debug("Failed to load settings in get_certificate_info: %s", e)
                cache_settings = {}
        if cache_enabled:
            cached = self._get_cached_certificate_info(domain, cache_settings)
            if cached is not None:
                return cached
        try:
            storage_result = self._storage_retrieve(domain)
            if storage_result:
                cert_files, metadata = storage_result
                # The local metadata.json, whole, when there is one (#1425). Issuance and
                # renewal write it and the backend's copy together, but an edit (a probe,
                # a note, the tags, auto-renew, the DNS provider) writes only the local one:
                # read from the backend, every edit was missing from the list until the
                # next renewal. Whole rather than merged over the backend's, so a field the
                # edit removed is not brought back from the stale copy. Renewal and the
                # deployment check already read the local copy.
                metadata = self._load_metadata(domain) or metadata
                if 'cert.pem' in cert_files:
                    storage_key_state = self._storage_key_state(
                        domain, cert_files, metadata)
                    info = self._parse_certificate_info(
                        domain, cert_files['cert.pem'], metadata,
                        settings=cache_settings,
                        key_state=storage_key_state)
                    if cache_enabled:
                        self._set_cached_certificate_info(domain, info, cache_settings)
                    return info
        except Exception as e:
            logger.warning(f"Failed to retrieve certificate from storage backend for {domain}: {e}")
        return None

    def _certificate_info_from_disk(self, domain, settings):
        """What the files under `cert_dir/<domain>` say about *domain*.

        The original path, and the one a default installation uses.
        """
        # Fall back to local filesystem for backward compatibility
        cert_dir = self.cert_dir
        cert_path = certificate_dir(cert_dir, domain)
        if not cert_path.exists():
            logger.info(f"Certificate directory does not exist for domain: {domain}")
            return self._create_empty_cert_info(domain)
        
        cert_file = cert_path / "cert.pem"
        if not cert_file.exists():
            logger.info(f"Certificate file does not exist for domain: {domain}")
            return self._create_empty_cert_info(domain)
        
        # Get DNS provider info from metadata file first, then fall back to
        # settings. Uses the centralised _load_metadata so a corrupt JSON file
        # gets quarantined consistently and we don't have two divergent
        # readers handling JSONDecodeError differently.
        metadata = self._load_metadata(domain)
        dns_provider = metadata.get('dns_provider') if metadata else None
        if dns_provider:
            logger.debug(f"Found DNS provider '{dns_provider}' in metadata for {domain}")
        
        if not dns_provider:
            # Fall back to current settings. Reuse the caller-supplied dict
            # when present (renewal job) to avoid reloading from disk.
            if settings is None:
                settings = self.settings_manager.load_settings()
            dns_provider = self.settings_manager.get_domain_dns_provider(domain, settings)
            logger.debug(f"Using DNS provider '{dns_provider}' from settings for {domain}")

        # Read certificate file and parse info
        try:
            with open(cert_file, 'rb') as f:
                cert_content = f.read()
            return self._parse_certificate_info(
                domain, cert_content, metadata, settings=settings,
                key_state=self.private_key_state(
                    domain, cert_content, metadata))
        except Exception as e:
            logger.error(f"Failed to read certificate file for {domain}: {e}")
            return self._create_empty_cert_info(domain)


    def _reissue_required(self, domain, key_state):
        """Would renewal answer REISSUE_REQUIRED for this certificate? (#966)

        The list reports it so the dashboard can offer "reissue all": it never
        read private_key_state, and a certificate restored from a share-safe
        backup looked healthy there until its first sweep failed. Only looked
        up when the served key is missing, which is the one state it can be.
        """
        if key_state != 'missing':
            return False
        return self._lineage_lost_its_key(certificate_dir(self.cert_dir, domain), domain)

    def _parse_certificate_info(self, domain, cert_content, metadata=None,
                                settings=None, key_state='present'):
        """Parse certificate information from certificate content.

        ``settings`` mirrors the get_certificate_info parameter: callers
        that pre-loaded settings (renewal job) pass it in to skip the
        per-domain reload from disk.
        """
        if metadata is None:
            metadata = {}

        dns_provider = metadata.get('dns_provider')
        domain_alias = metadata.get('domain_alias')
        alias_dns_provider = metadata.get('alias_dns_provider')
        san_domains = metadata.get('san_domains') or []
        # Issuance config surfaced for the Edit & Reissue prefill (#267):
        # without these the edit form would silently reset a non-default CA
        # or challenge type back to the global defaults.
        ca_provider = metadata.get('ca_provider')
        # From a staging directory, which browsers do not trust. Before 2.12.0
        # Let's Encrypt staging was ca_provider "letsencrypt" with this flag,
        # and such a lineage still renews from staging (UX audit P22: only a
        # production failure suggests testing with staging).
        staging = metadata.get('staging') is True or ca_provider == 'letsencrypt_staging'
        challenge_type = metadata.get('challenge_type')
        account_id = metadata.get('account_id')
        if settings is None:
            settings = self.settings_manager.load_settings()
        external = self.is_external(domain, metadata=metadata, settings=settings)
        if not dns_provider and not external:
            # Fall back to current settings. Not for an external certificate:
            # no DNS provider validates it, and borrowing the global one would
            # label it, and its metrics, with a provider it does not use.
            dns_provider = self.settings_manager.get_domain_dns_provider(domain, settings)

        # Get configurable renewal threshold (default 30 days for backward
        # compatibility). Coerced/clamped so a malformed persisted value
        # (0, negative, or a string) can never silently disable renewal or
        # raise TypeError in the comparison below.
        renewal_threshold_days = self._coerce_renewal_threshold_days(settings)

        try:
            # Parse the certificate in-process with `cryptography` (already a
            # dependency, used elsewhere in this codebase). The previous
            # implementation wrote each cert to a temp file and spawned an
            # `openssl x509 -enddate` subprocess; with many certificates that
            # meant one process spawn + one temp file per row on every table
            # load, which dominated listing latency on a CPU-throttled
            # container.
            cert = x509.load_pem_x509_certificate(cert_content)
            # not_valid_after_utc is timezone-aware UTC; drop the tzinfo so the
            # arithmetic matches utc_now(), which is naive UTC by design.
            expiry_date = cert.not_valid_after_utc.replace(tzinfo=None)
            now_utc = utc_now()
            remaining = expiry_date - now_utc
            # timedelta.days truncates toward minus infinity, so anything with
            # less than 24 hours left comes out as 0 and anything already
            # expired comes out negative. That is a fine answer to "how many
            # whole days", and clients read it, so it keeps its meaning. It is
            # the wrong answer to "has this expired", which is what the
            # dashboard was asking it (#829): a certificate with 23 hours of
            # life reported 0 and was rendered as Expired. step-ca issues
            # 24-hour certificates by default, so that was every certificate on
            # a default private CA.
            days_left = remaining.days
            seconds_left = int(remaining.total_seconds())
            # One rule decides when this renews, and the sweep acts on the same instant
            # (renewal_policy, #393): the threshold where it is meaningful for this lifetime,
            # the lifetime rule where it is not, the CA's recorded window within a floor.
            renewal_info = self._renewal_info_for(domain, cert, settings)
            not_before = cert.not_valid_before_utc.replace(tzinfo=None)
            renew_instant, _ = renewal_policy.renews_at(
                not_before, expiry_date, renewal_threshold_days, renewal_info)

            return {
                'domain': domain,
                'exists': True,
                'expiry_date': expiry_date.strftime('%Y-%m-%d %H:%M:%S'),
                # The same instant in the form every other date-time has (#1127); expiry_date
                # keeps its own form for the clients that parse it, deprecated.
                'expires_at': expiry_date.isoformat(),
                'days_left': days_left,
                'days_until_expiry': days_left,
                # The two questions days_left cannot answer at once: how much
                # life is left, and whether there is any. Both are derived from
                # the same instant, so they cannot disagree with each other.
                'seconds_left': seconds_left,
                'expired': seconds_left <= 0,
                # Due from the instant renewal_policy computes (inclusive: at
                # exactly that instant it renews). digest.py, metrics.py and
                # expiry_watch.py read `renews_at` rather than redoing the
                # arithmetic, so none of them can disagree with the sweep.
                # A certificate with no usable private key cannot serve TLS,
                # so it needs attention now rather than at its expiry — which
                # is what let a restored keyless certificate sit untouched
                # while reporting itself healthy (#608).
                # 'unknown' is not evidence of a problem: the storage-backed
                # listing path never fetches the key, so only a key we looked
                # for and did not find (or one that does not match) forces
                # attention here.
                # An external certificate has no renewal: nothing here renews
                # it, so it has no instant to report and is never due, though
                # a key that is gone or wrong still needs attention now.
                'needs_renewal': ((not external and now_utc >= renew_instant)
                                  or key_state in ('missing', 'mismatched')),
                # The instant the sweep renews it at, so a client is told when, not only whether.
                'renews_at': None if external else renewal_policy.stamp(renew_instant),
                # How urgent it looks, from the same rule (#1429): the dashboard, the bell and
                # the notifications read this rather than 30 and 7 days of their own, which made
                # every 160-hour certificate critical from the moment it was issued. Time only:
                # a key that is gone shows through `needs_renewal` and `private_key_state`.
                'expiry_status': renewal_policy.expiry_status(
                    not_before, expiry_date, renewal_threshold_days, now_utc,
                    None if external else renew_instant),
                'not_before': renewal_policy.stamp(not_before),
                **_leaf_key(cert),
                'private_key_present': _private_key_present(key_state),
                'private_key_state': key_state,
                'reissue_required': self._reissue_required(domain, key_state),
                'usable': _usable(key_state),
                'dns_provider': dns_provider,
                'domain_alias': domain_alias,
                'alias_dns_provider': alias_dns_provider,
                'san_domains': san_domains,
                'ca_provider': ca_provider,
                'staging': staging,
                'ca_account_id': metadata.get('ca_account_id'),
                'imported_at': metadata.get('imported_at'),
                'external': external,
                'replaced_at': metadata.get('replaced_at'),
                'challenge_type': challenge_type,
                'account_id': account_id,
                # Surfaced so a failed external-storage save (DR copy missing
                # or stale) is visible on GET, not just buried in the logs.
                # None when the last issuance stored cleanly.
                'storage_warning': metadata.get('storage_warning'),
                'deployment_host': metadata.get('deployment_host'),
                'notes': metadata.get('notes'),
                'tags': tags_from_metadata(metadata),
                'deployment_port': metadata.get('deployment_port'),
                'deployment_protocol': metadata.get('deployment_protocol'),
                # When the certificate was issued and last renewed (ISO text
                # from metadata), so /metrics can report real timestamps.
                'created_at': metadata.get('created_at'),
                'renewed_at': metadata.get('renewed_at'),
                # What the CA's ARI endpoint said at the last sweep (#962),
                # read from the record the sweep keeps — never fetched here.
                'renewal_info': renewal_info,
                # The last renewal of this certificate that failed, until a
                # renewal replaces it (P37).
                'last_renewal_attempt': self._last_renewal_attempt_for(domain, cert),
                # The ACME profile it was issued with (#395), and when a renewal found the
                # CA no longer offers it (the CA's default was issued instead).
                'acme_profile': metadata.get('acme_profile'),
                'acme_profile_withdrawn_at': metadata.get('acme_profile_withdrawn_at'),
                # An edit saved to be applied at the next renewal, or None.
                'pending_reissue': _pending_reissue_view(metadata),
                # The address an IP certificate is for (#1130), read off its
                # name; null for a domain certificate.
                'ip_address': ip_for_cert_name(domain),
                # Where it is served (#854): its address, the host its metadata
                # names, or its name.
                'host': certificate_host(domain, metadata),
            }
        except Exception as e:
            logger.error(f"Error parsing certificate for {domain}: {e}")

        # Certificate file exists but we couldn't parse the expiry — still mark exists=True
        return {
            'domain': domain,
            'exists': True,
            'expiry_date': None,
            'expires_at': None,
            'days_left': None,
            'days_until_expiry': None,
            # None, not False. This is the branch where the certificate could
            # not be parsed, so whether it has expired is unknown, and unknown
            # is not the same as fine. Answering False here is how the browser
            # came to render `null <= 0` as Expired in the first place.
            'seconds_left': None,
            'expired': None,
            'needs_renewal': True,
            **_NO_KEY,
            'private_key_present': _private_key_present(key_state),
            'private_key_state': key_state,
            'reissue_required': self._reissue_required(domain, key_state),
            'usable': False,
            'dns_provider': dns_provider,
            'domain_alias': domain_alias,
            'alias_dns_provider': alias_dns_provider,
            'san_domains': san_domains,
            'ca_provider': ca_provider,
            'staging': staging,
            'ca_account_id': metadata.get('ca_account_id'),
            'imported_at': metadata.get('imported_at'),
            'external': external,
            'replaced_at': metadata.get('replaced_at'),
            'challenge_type': challenge_type,
            'account_id': account_id,
            'storage_warning': metadata.get('storage_warning'),
            'deployment_host': metadata.get('deployment_host'),
            'notes': metadata.get('notes'),
            'tags': tags_from_metadata(metadata),
            'deployment_port': metadata.get('deployment_port'),
            'deployment_protocol': metadata.get('deployment_protocol'),
            # A certificate that cannot be parsed cannot be named in ARI, so
            # there is no record that could belong to it.
            'renewal_info': None,
            # Nor a fingerprint to tie a failed renewal to.
            'last_renewal_attempt': None,
            # Nor a lifetime to renew within: it is due now (needs_renewal above).
            'renews_at': None,
            'acme_profile': metadata.get('acme_profile'),
            'acme_profile_withdrawn_at': metadata.get('acme_profile_withdrawn_at'),
            'pending_reissue': _pending_reissue_view(metadata),
            'ip_address': ip_for_cert_name(domain),
            'host': certificate_host(domain, metadata),
        }

    def _create_empty_cert_info(self, domain):
        """Create empty certificate info structure"""
        settings = self.settings_manager.load_settings()
        dns_provider = self.settings_manager.get_domain_dns_provider(domain, settings)
        
        return {
            'domain': domain,
            'exists': False,
            'expiry_date': None,
            'expires_at': None,
            'days_left': None,
            'days_until_expiry': None,
            # Same shape as every other answer, so a client does not have to
            # know which branch produced it. There is no certificate here, so
            # there is nothing that has or has not expired.
            'seconds_left': None,
            'expired': None,
            'needs_renewal': False,
            **_NO_KEY,
            'dns_provider': dns_provider,
            # An IP certificate being issued is listed by its address too.
            'ip_address': ip_for_cert_name(domain),
            # Read off the name, like the rest of this branch, which touches
            # no file: there is no certificate, and so no metadata, yet.
            'host': certificate_host(domain),
        }

    def _quarantine_broken_lineage(self, cert_output_dir, domain):
        """Before a reissue, move aside a BROKEN certbot lineage so ``certonly``
        rebuilds a clean one instead of inheriting the breakage.

        A lineage is broken when ``renewal/<domain>.conf`` exists but
        ``live/<domain>/cert.pem`` is missing (its archive target is gone — e.g.
        the data dir moved from host to container) or is a plain file rather than
        a symlink (e.g. restored from a backup, which extracts flat files). In
        both cases certbot reports a ``parsefail`` and skips the lineage, so the
        "Use Edit & Reissue" remediation we surface to users would otherwise not
        actually repair it. We *move* (not delete) the lineage state into a
        ``.broken-lineage-*`` dir so it stays recoverable; the flat
        ``<domain>/*.pem`` we serve from is untouched.
        """
        conf = renewal_conf(cert_output_dir, domain)
        if not conf.exists():
            return
        live_cert = lineage_live_dir(cert_output_dir, domain) / 'cert.pem'
        broken = (not live_cert.exists()) or (not live_cert.is_symlink())
        if not broken:
            return
        quarantine = Path(tempfile.mkdtemp(prefix='.broken-lineage-', dir=str(cert_output_dir)))
        for rel in (renewal_conf(Path(), domain), lineage_live_dir(Path(), domain), lineage_archive_dir(Path(), domain)):
            src = cert_output_dir / rel
            if src.exists() or src.is_symlink():
                dst = quarantine / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                try:
                    src.rename(dst)
                except OSError as e:
                    logger.warning(f"Could not quarantine {src} during reissue of {domain}: {e}")
        logger.info(
            f"Quarantined broken certbot lineage for {domain} into "
            f"{quarantine.name}; reissue will rebuild it from scratch"
        )



    def _resolve_ca(self, settings, ca_provider, ca_account_id, staging):
        """Which CA, which account, and whether this is a staging request.

        Extracted from _prepare_issuance (#666). Returns
        ``(ca_provider, staging, ca_account_config, used_ca_account_id)``.
        """
        # Get CA provider configuration
        if not ca_provider:
            ca_provider = settings.get().get('default_ca', 'letsencrypt')

        # Back-compat (#279): the legacy per-cert staging boolean maps
        # onto the dedicated staging CA entry, and the boolean is derived
        # from the entry from here on. Keeping both views coherent means
        # the no-ca_manager fallback below (which only knows --staging)
        # and metadata stay correct whichever way the caller asked.
        if staging and ca_provider == 'letsencrypt':
            ca_provider = 'letsencrypt_staging'
        staging = staging or ca_provider == 'letsencrypt_staging'

        logger.info(f"Using CA provider: {ca_provider}")

        # Get CA account configuration if CA manager is available
        ca_account_config, used_ca_account_id = resolve_ca_account(self.ca_manager, ca_provider, ca_account_id)
        if used_ca_account_id is not None:
            logger.info("Using CA account: %s", scrub_log_value(used_ca_account_id))
        return ca_provider, staging, ca_account_config, used_ca_account_id

    def _resolve_challenge_and_dns(self, settings, domain, challenge_type,
                                   dns_provider, dns_config, account_id,
                                   domain_alias, alias_dns_provider, ca_provider=None):
        """Which challenge, which DNS provider and account, which strategy.

        Also creates the HTTP-01 webroot directory, which is part of why the
        caller is named "prepare" rather than "resolve". Returns
        ``(challenge_type, dns_provider, dns_config, strategy)``.
        """
        # Resolve challenge type from settings if not provided
        if not challenge_type:
            challenge_type = settings.get().get('challenge_type', 'dns-01')

        if challenge_type == 'prevalidated':
            if ca_provider != 'sectigo':
                raise ValueError('Prevalidated ACME is available only for Sectigo')
            if dns_provider or dns_config or account_id or domain_alias or alias_dns_provider:
                raise ValueError('Prevalidated ACME does not use DNS providers, accounts or aliases')
            strategy = PrevalidatedStrategy()
            dns_config = {}
            logger.info('Using prevalidated Sectigo ACME authorizations')
        # HTTP-01 path: skip DNS config entirely
        elif challenge_type == 'http-01':
            strategy = HTTP01Strategy()
            dns_config = dns_config or {}
            dns_provider = dns_provider or 'http-01'
            # Ensure webroot directory exists (same path the serving route
            # reads — see acme_webroot_dir).
            challenge_dir = acme_webroot_dir() / '.well-known' / 'acme-challenge'
            challenge_dir.mkdir(parents=True, exist_ok=True)
            logger.info("Using HTTP-01 challenge (webroot)")
        else:
            # DNS-01 path: get DNS configuration
            if not dns_config:
                if not dns_provider:
                    dns_provider = self.settings_manager.get_domain_dns_provider(domain, settings.get())

                if not dns_provider:
                    raise ValueError("No DNS provider configured. Go to Settings and select a DNS provider.")

                dns_config, used_account_id = self._get_dns_config(
                    dns_provider, account_id
                )

                if not dns_config:
                    raise ValueError(f"DNS provider '{dns_provider}' account '{account_id or 'default'}' not configured")

                logger.info(f"Using DNS provider: {dns_provider} with account: {used_account_id}")

            # Get Strategy
            strategy = DNSStrategyFactory.get_strategy(dns_provider)

            if domain_alias and (alias_dns_provider or dns_provider) not in DNS_ALIAS_SUPPORTED_PROVIDERS:
                raise RuntimeError(
                    "DNS alias mode does not support this DNS provider yet. "
                    "Use a supported account that controls the alias zone, "
                    "or omit domain_alias for the provider's normal DNS-01 flow."
                )

            # Alias mode uses CertMate's manual DNS hook instead of the
            # provider certbot authenticator, so the plugin is only needed
            # for the normal non-alias DNS-01 flow. 'manual' is a certbot
            # core feature (custom-script provider), never an installable
            # plugin — skip the preflight for it. acme-dns always takes the
            # native hook (see _acme_dns_native_alias) and has no certbot
            # plugin to check for either.
            if (not domain_alias and strategy.plugin_name != 'manual'
                    and dns_provider != 'acme-dns'):
                plugin = strategy.plugin_name
                if not check_certbot_plugin_installed(plugin):
                    pkg = f"certbot-{plugin}"
                    raise RuntimeError(
                        f"The certbot plugin '{plugin}' is not installed. "
                        f"{plugin_install_hint(pkg)}"
                    )
        return challenge_type, dns_provider, dns_config, strategy

    def _resolve_key_shape(self, settings, domain, replace, key_type, key_size,
                           elliptic_curve):
        """The key type/size/curve triple, defaulted and validated.

        Returns ``(key_type, key_size, elliptic_curve)``.
        """
        # Resolve key shape. If the caller did not pick anything we fall
        # back to the global default from settings — this lets legacy
        # callers (web routes, scripts, tests) get the configured
        # default for free without having to fetch it themselves. If
        # the caller did pick something, validate the triple here too
        # so the cert is never built with an inconsistent shape (the
        # API endpoint validates earlier, but renew_certificate also
        # routes through this method and can pass values from disk).
        # On reissue (#267) the defaults are deliberately NOT applied:
        # metadata does not record the lineage's key shape, so forwarding
        # settings defaults as explicit flags would silently re-key the
        # certificate. With no key flags certbot keeps the existing key
        # type; an explicit key option on reissue is an intentional re-key.
        if not replace and key_type is None and key_size is None and elliptic_curve is None:
            key_type = settings.get().get('default_key_type')
            if key_type == 'rsa':
                key_size = settings.get().get('default_key_size')
            elif key_type == 'ecdsa':
                elliptic_curve = settings.get().get('default_elliptic_curve')
        if key_type is not None:
            ok, err = validate_key_options(key_type, key_size, elliptic_curve)
            if not ok:
                raise ValueError(f"Invalid key options for {domain}: {err}")
        return key_type, key_size, elliptic_curve

    def _prepare_issuance(self, *, domain, email, dns_provider, dns_config,
                          account_id, staging, ca_provider, ca_account_id,
                          domain_alias, alias_dns_provider, san_domains,
                          challenge_type, key_type, key_size, elliptic_curve,
                          replace, acme_profile=None, ip_identifier=None, host=None):
        """Validate and resolve everything an issuance needs, before any
        command is built (#666).

        Extracted verbatim from the first third of ``create_certificate``'s
        517-line try block. It answers the questions the command builder then
        assumes are settled: which CA, which challenge, which DNS provider and
        account, which key shape, which domains, and whether this domain is
        already issued.

        Named "prepare" rather than "resolve" because it is not pure: it
        creates the per-domain output directory and, for HTTP-01, the webroot
        challenge directory. Both were side effects of this stretch of code
        before the extraction and stay where they were.

        Raises the same exceptions the inline code did — FileExistsError,
        ValueError, RuntimeError — so the caller's handlers are unchanged.
        """
        # create_certificate rejects these before taking the per-domain lock,
        # and this repeats it rather than trusting the caller: `domain` is used
        # here to build cert_dir paths, and a unit that assumes its caller
        # validated is only safe by position.
        _reject_path_escaping_domain(domain)
        settings = _LazySettings(self.settings_manager.load_settings)
        # Settings are loaded lazily and at most once: several branches
        # below need settings (CA default, challenge type, DNS provider,
        # key shape, propagation time) but a fully-specified HTTP-01 caller
        # needs none, so we keep the load conditional and reuse the result.

        # Return conflict if cert already exists (use renew to refresh it,
        # or replace=True to reissue with a changed domain set — #267).
        # This existence check runs *under* the per-domain lock acquired
        # above so two concurrent creates for the same domain can't both
        # pass the check and race to issue duplicate certificates.
        existing_cert = certificate_dir(self.cert_dir, domain) / 'cert.pem'
        if existing_cert.exists() and not replace:
            raise FileExistsError(f"Certificate for {domain} already exists. Use renew to refresh it.")

        logger.info(f"Starting certificate {'reissue' if replace else 'creation'} for domain: {domain}")
        
        # ... (Validation and CA setup remains the same until DNS config)
        
        # Validate inputs
        if not domain or not email:
            raise ValueError("Domain and email are required")

        ca_provider, staging, ca_account_config, used_ca_account_id = \
            self._resolve_ca(settings, ca_provider, ca_account_id, staging)

        if ip_identifier:
            # An IP identifier (#1130) dictates the shape of the request; see
            # ip_certificate_refusal. Asked once the CA is resolved, since only
            # Let's Encrypt issues for one.
            refusal = ip_certificate_refusal(
                ca_provider=ca_provider, challenge_type=challenge_type,
                san_domains=san_domains, domain_alias=domain_alias,
                alias_dns_provider=alias_dns_provider, acme_profile=acme_profile)
            if refusal:
                raise ValueError(refusal)
            challenge_type = 'http-01'
            acme_profile = 'shortlived'

        challenge_type, dns_provider, dns_config, strategy = \
            self._resolve_challenge_and_dns(
                settings, domain, challenge_type, dns_provider, dns_config,
                account_id, domain_alias, alias_dns_provider, ca_provider=ca_provider)

        # What the CA is asked for: the host, which is the name unless the
        # certificate is served elsewhere (#854). Paths keep the name.
        all_domains = _resolve_all_domains(host or domain, san_domains, challenge_type)

        # Create output directory
        cert_dir = self.cert_dir
        cert_output_dir = certificate_dir(cert_dir, domain)
        cert_output_dir.mkdir(parents=True, exist_ok=True)

        key_type, key_size, elliptic_curve = self._resolve_key_shape(
            settings, domain, replace, key_type, key_size, elliptic_curve)
        acme_profile = self._resolve_acme_profile(domain, replace, acme_profile, ca_account_config)

        return _PreparedIssuance(
            settings=settings.value,
            ca_provider=ca_provider,
            staging=staging,
            ca_account_config=ca_account_config,
            used_ca_account_id=used_ca_account_id,
            challenge_type=challenge_type,
            dns_provider=dns_provider,
            dns_config=dns_config,
            strategy=strategy,
            all_domains=all_domains,
            cert_dir=cert_dir,
            cert_output_dir=cert_output_dir,
            key_type=key_type,
            key_size=key_size,
            elliptic_curve=elliptic_curve,
            acme_profile=acme_profile,
            ip_identifier=ip_identifier,
        )

    def _resolve_acme_profile(self, domain, replace, requested, ca_account_config):
        """The ACME profile this issuance asks for, or None for the CA's default (#395).

        Said in the request: that ('' is "the CA's default"). Not said: for a reissue (and a CSR
        renewal, which is one) the profile the certificate was issued with, so editing a SAN
        does not quietly change its kind; for a new certificate the CA account's default.
        """
        if requested is None:
            if replace:
                requested = self._load_metadata(domain).get('acme_profile')
            else:
                requested = (ca_account_config or {}).get('acme_profile')
        ok, profile = acme_profiles.validate_profile(requested)
        if not ok:
            raise ValueError(profile)
        return profile

    def _write_dns_credentials(self, strategy, artifacts, dns_provider,
                               dns_config, domain, san_domains):
        """Write the provider's credentials file and record what it created.

        Three lines, written twice (#666): once in the create path and once in
        renew. The second of the three is the one that matters — a provider may
        write SIDE files the ini only references, and Google's is the
        service-account JSON, a live cloud private key. Reading them off the
        strategy and putting them on the record is what makes the caller's
        cleanup able to remove them.

        Both copies also passed the SAN list, for the same reason and from
        different sources: the discovery path (Azure today) resolves every cert
        FQDN against the account's hosted zones in one pass, so a wildcard SAN
        under a parent zone is invisible without it. Create takes the SANs from
        the request, renew from metadata; that difference stays at the call
        sites, where it is a fact about the caller rather than about writing a
        credentials file.

        Returns the credentials path, which is None for providers that
        authenticate through environment variables (route53 and friends).
        """
        strategy_config = self._dns_config_for_strategy(
            dns_provider, dns_config, domain, san_domains=san_domains,
        )
        artifacts.credentials_file = strategy.create_config_file(strategy_config)
        artifacts.extra_credential_files = list(
            getattr(strategy, 'extra_credential_files', []) or [])
        return artifacts.credentials_file

    def _answer_through_plugin(self, cmd, process_env, artifacts, *, strategy,
                               provider, dns_config, domain, san_domains,
                               settings, challenge_type, domain_alias=None):
        """Point certbot at the provider's own plugin (or webroot, or manual
        hook), with today's credentials and today's wait.

        One unit for create and renew (#666, S3). Renew used to pass the
        authenticator and credentials only when a credentials file existed,
        and never the wait: certbot replays the options of the run that
        issued the certificate unless the command line overrides them, so the
        propagation seconds, the HTTP-01 webroot and the manual hooks of issue
        day applied to every renewal after it (D6). Raising a provider's wait
        in Settings fixed new certificates and none of the existing ones.
        """
        strategy.prepare_environment(process_env, dns_config)
        self._write_dns_credentials(
            strategy, artifacts, provider, dns_config, domain,
            san_domains=san_domains,
        )
        strategy.configure_certbot_arguments(
            cmd, artifacts.credentials_file, domain_alias=domain_alias)
        if challenge_type != 'dns-01':
            return
        propagation = _propagation_seconds(settings or {}, provider, strategy)
        # Some plugins (e.g. certbot-dns-route53 >= 1.22) do not accept a
        # --{plugin}-propagation-seconds flag and handle propagation internally.
        if strategy.supports_propagation_seconds_flag:
            cmd.extend([f'--{strategy.plugin_name}-propagation-seconds',
                        str(propagation)])
        if strategy.propagation_via_environment:
            # --manual has no propagation flag: surface the configured
            # per-provider value to the hooks (Custom Script, Azure) via env
            # instead. An account-level propagation_seconds (exported by
            # prepare_environment above) wins over the global setting.
            process_env.setdefault('CERTMATE_DNS_PROPAGATION_SECONDS',
                                   str(propagation))

    def _answer_through_alias_hook(self, cmd, process_env, artifacts, *,
                                   provider, dns_config, alias, settings):
        """Answer through CertMate's own DNS hook, on the alias zone.

        The TXT record lands on the zone *provider* controls, so that
        provider decides the environment and the wait. Create used the
        primary provider's until #977 (D5); renew always used the alias
        provider's. One unit now, so the two cannot disagree again.
        """
        strategy = DNSStrategyFactory.get_strategy(provider)
        strategy.prepare_environment(process_env, dns_config)
        artifacts.alias_hook_config = self._create_dns_alias_hook_config(
            provider, dns_config, alias,
            _propagation_seconds(settings or {}, provider, strategy),
        )
        self._configure_dns_alias_arguments(cmd, artifacts.alias_hook_config)

    def _build_issuance_command(self, prepared, artifacts, *, domain, email,
                                account_id, domain_alias, alias_dns_provider,
                                replace):
        """Turn a prepared request into the certbot argv and its environment.

        Extracted from create_certificate (#666): the CA/EAB flags, the reissue
        flags, the DNS credentials file, and the DNS-alias manual hook.

        *artifacts* is not a return value — it IS where the temp-file paths
        live, written the moment each file is created. The caller's ``finally``
        removes whatever it holds, and this method can raise between writing a
        credentials file and finishing the command (a plugin config that fails
        validation, an alias zone the provider does not support). Handing the
        paths back only on success would leave a live cloud private key on disk
        for exactly those failures. Before this the guarantee existed, but as
        three locals assigned partway down a 590-line function; now it is a
        record with one owner.

        Returns ``(certbot_cmd, process_env)``.
        """
        # Same reasoning as _prepare_issuance: this builds --cert-name and log
        # lines from `domain`, so it enforces its own precondition rather than
        # trusting the one caller that happens to have checked already.
        _reject_path_escaping_domain(domain)
        all_domains = prepared.all_domains
        ca_account_config = prepared.ca_account_config
        ca_provider = prepared.ca_provider
        cert_dir = prepared.cert_dir
        cert_output_dir = prepared.cert_output_dir
        challenge_type = prepared.challenge_type
        dns_config = prepared.dns_config
        dns_provider = prepared.dns_provider
        elliptic_curve = prepared.elliptic_curve
        key_size = prepared.key_size
        key_type = prepared.key_type
        # Carried, not reloaded: _prepare_issuance already resolved it
        # lazily. Without it the propagation lookup below raises
        # NameError, which its `except Exception` swallows into the
        # strategy default — a wrong value with no error (#671).
        settings = prepared.settings
        staging = prepared.staging
        strategy = prepared.strategy

        # Build certbot command (artifacts.ca_extra_env was hoisted above the try
        # so the finally block can clean up safely on early failure)
        san_list = all_domains[1:] if len(all_domains) > 1 else None
        # One builder (#666). There used to be three: this call, a TypeError
        # fallback "for an older build_certbot_command" (both live in this
        # repository, so its only reachable effect was to retry past a real
        # TypeError), and a hand-built argv for Let's Encrypt with no saved CA
        # config. The hand-built one was equivalent for LE (--staging vs the
        # staging --server URL) but was a second copy every new flag had to
        # reach, and the command-contract test pinned only that copy, not the
        # one production runs. With no saved config the builder gets an empty
        # account: for LE that is the pinned directory; every other CA was
        # already refused in _resolve_ca.
        builder = self.ca_manager or CAManager(self.settings_manager)
        certbot_cmd, artifacts.ca_extra_env = builder.build_certbot_command(
            domain, email, ca_provider, dns_provider, dns_config,
            ca_account_config or {}, staging, cert_dir, san_domains=san_list,
            key_type=key_type, key_size=key_size, elliptic_curve=elliptic_curve,
            acme_profile=prepared.acme_profile,
            identifier=all_domains[0],
            temp_files=artifacts.eab_config_files,
        )
        # Masked in certbot's error text should it ever echo them (#666 S6).
        # Read from the account, not from argv: the pair is no longer on it (#1461).
        artifacts.eab_secrets = tuple(
            value for value in builder.get_eab_credentials(ca_provider, ca_account_config or {})
            if value)

        if replace:
            # If the existing lineage is broken (stale paths / non-symlink
            # live cert after a data-dir move or backup restore), move it
            # aside first so certbot rebuilds a clean lineage rather than
            # parsefailing on the broken conf — this is what makes "Edit &
            # Reissue" a reliable repair for the RENEWAL_CONFIG_BROKEN case.
            self._quarantine_broken_lineage(cert_output_dir, domain)
            # Reissue over the existing lineage: a different -d set with
            # the same --cert-name replaces the lineage's domains (expand
            # and shrink). --renew-with-new-domains makes that
            # confirmation deterministic. --force-renewal is load-bearing
            # for the UNCHANGED-set case (config-only edits: CA switch,
            # provider change, alias clear, same-type re-key): without it
            # certbot hits _handle_identical_cert_request outside the
            # renewal window, takes the keep-existing default, and exits 0
            # WITHOUT issuing — and CertMate would then rewrite metadata
            # with configuration that was never applied. A reissue must
            # always issue.
            certbot_cmd.extend(['--renew-with-new-domains', '--force-renewal'])

        # Build per-request environment (avoid race conditions with os.environ)
        process_env = os.environ.copy()
        process_env.update(artifacts.ca_extra_env)

        if challenge_type == 'dns-01' and settings is None:
            try:
                settings = self.settings_manager.load_settings()
            except Exception as e:
                logger.debug("Failed to load settings for propagation time: %s", e)
                settings = {}

        alias_hook_provider = alias_dns_provider or dns_provider
        # acme-dns is always driven by the native hook, with the configured
        # subdomain standing in as the alias target when the caller did not
        # ask for alias mode explicitly (issue #466).
        effective_domain_alias = domain_alias or self._acme_dns_native_alias(
            dns_provider, dns_config
        )
        if _uses_alias_hook(challenge_type, alias_hook_provider,
                            effective_domain_alias):
            # The TXT records land on the ALIAS zone, so the hook must run
            # with the account that controls that zone — which renewals
            # already honour via metadata alias_dns_provider (issue #129).
            alias_hook_config = dns_config
            if alias_hook_provider != dns_provider:
                alias_hook_config, _ = self._get_dns_config(alias_hook_provider, account_id)
                if not alias_hook_config:
                    raise ValueError(
                        f"Alias DNS provider '{alias_hook_provider}' is not configured"
                    )
            logger.info(
                f"DNS alias '{effective_domain_alias}' requested for {domain}; "
                f"using {alias_hook_provider} manual hook to create TXT records on the alias zone."
            )
            self._answer_through_alias_hook(
                certbot_cmd, process_env, artifacts,
                provider=alias_hook_provider, dns_config=alias_hook_config,
                alias=effective_domain_alias, settings=settings)
        else:
            # Pass the SAN list so the discovery path (Azure today) can
            # resolve every cert FQDN against the account's hosted zones in
            # one pass.
            self._answer_through_plugin(
                certbot_cmd, process_env, artifacts, strategy=strategy,
                provider=dns_provider, dns_config=dns_config, domain=domain,
                san_domains=all_domains[1:] if len(all_domains) > 1 else None,
                settings=settings, challenge_type=challenge_type,
                domain_alias=domain_alias)
        return certbot_cmd, process_env

    def _caa_explanation(self, ca_provider, domains, challenge_type):
        """What the CAA records say about a failed issuance, as a suffix.

        Returns ``"\n\n" + a sentence`` when a CAA record refuses this CA,
        otherwise ``""``, so the caller can append it unconditionally. Only
        asked after certbot has already failed, so a working issuance never
        pays for the DNS lookups; and never raises, because an error while
        explaining an error must not replace the error being explained.
        """
        try:
            from . import caa
            if not ca_provider:
                # Metadata written before ca_provider was recorded: the
                # certificate came from whatever the default CA was.
                ca_provider = (self.settings_manager.load_settings() or {}).get(
                    'default_ca', 'letsencrypt')
            ca_name = None
            if self.ca_manager is not None:
                ca_name = (getattr(self.ca_manager, 'ca_providers', {})
                           .get(ca_provider) or {}).get('name')
            from .dns_resolver import configured_nameservers
            sentence = caa.explain_failure(
                ca_provider, domains,
                challenge_type=None if challenge_type == 'prevalidated' else challenge_type,
                ca_name=ca_name,
                nameservers=configured_nameservers(
                    self.settings_manager.load_settings() or {}))
        except Exception as e:
            logger.warning("Could not check CAA after a failed issuance: %s", e)
            return ''
        return f"\n\n{sentence}" if sentence else ''

    def create_certificate(self, domain, email, dns_provider=None, dns_config=None, account_id=None, staging=False, ca_provider=None, ca_account_id=None, domain_alias=None, alias_dns_provider=None, san_domains=None, challenge_type=None, key_type=None, key_size=None, elliptic_curve=None, replace=False, csr_pem=None, *, renewal=False, acme_profile=None, imported_renewal_force=None, host=None, pending_reissue=None):
        """Create SSL certificate using configurable CA with DNS challenge

        Args:
            domain: Primary domain name for certificate
            email: Contact email for certificate authority
            dns_provider: DNS provider name (e.g., 'cloudflare')
            dns_config: Explicit DNS configuration (overrides account lookup)
            account_id: Specific account ID to use for the DNS provider
            staging: Use staging environment for testing
            ca_provider: Certificate Authority provider (letsencrypt, digicert, private_ca)
            ca_account_id: Specific CA account ID to use
            domain_alias: Optional domain alias for DNS validation — the
                delegation TARGET, without the challenge label
                (e.g. 'validation.example.org'). CertMate adds the
                `_acme-challenge.` prefix itself; passing it here is
                rejected by validate_domain, which has no underscore in its
                label pattern.
            alias_dns_provider: Provider managing the ALIAS zone when it
                differs from dns_provider (set via PATCH, issue #129, and
                honoured by renewals). The alias challenge hook runs with
                this provider's account; metadata records it so future
                renewals keep using it.
            san_domains: Optional list of additional domains for Subject Alternative Names (SAN)
            key_type: Optional 'rsa' or 'ecdsa'. If all three key kwargs are
                None the global ``default_key_*`` from settings are applied,
                so callers (legacy web routes, scripts) get the configured
                default for free. Pass an explicit value here to override
                per-domain.
            key_size: RSA key size in bits (only valid with key_type='rsa').
            elliptic_curve: ECDSA curve (only valid with key_type='ecdsa').
            csr_pem: A PEM certificate signing request generated elsewhere
                (#599). When given, CertMate never sees or stores a private
                key: certbot runs in ``--csr`` mode, the domains come from the
                CSR rather than from ``domain``/``san_domains``, and the key
                stays on the appliance that made it. These certificates have no
                certbot lineage, so ``certbot renew`` will not touch them —
                renewal re-runs this command with the stored CSR.
            acme_profile: The ACME profile to ask the CA for (#395), keyword-only.
                None means "not said": the CA account's default for a new
                certificate, the recorded profile for a reissue or a CSR
                renewal. '' means the CA's own default, explicitly.
            renewal: Keyword-only; CSR and first-import renewals re-run
                issuance. The certificate is not new, so its
                `created_at` is kept, `renewed_at` is stamped, and the run is
                not counted as a creation; the caller counts the renewal
                (#666, D4).
            imported_renewal_force: Explicit first-import renewal entry point.
                None keeps ordinary issuance behavior, including renewal=True.
                False resolves import metadata under the lock and checks the due date;
                True does the same but bypasses the due-date gate.
            pending_reissue: Keyword-only; the edit saved for the next renewal
                that this renewal applies. Checked against the metadata under
                the issuance lock, and dropped by the write that records the
                new certificate.
            host: Keyword-only; for a new certificate named apart from its
                domain (#1149), the domain it is for: the CA is asked for it,
                ``domain`` is the name, and the metadata records it as
                ``host``. A reissue or renewal reads it from the metadata.
            replace: Reissue over the existing certbot lineage (#267). The
                same ``--cert-name`` with a different ``-d`` set makes
                certbot replace the lineage's domain set (expand AND
                shrink); ``--renew-with-new-domains`` is added so the
                domain-change confirmation never depends on prompt
                defaults. The old certificate keeps being served until
                certbot succeeds. With ``replace`` the global key-shape
                defaults are NOT applied when no key option is passed:
                emitting them would silently re-key the lineage, while
                omitting the flags makes certbot keep the existing key
                type.
        """
        # An IP-address identifier (#1130) is not a domain and cannot be the
        # certificate's name on disk, so translate it once here, before the
        # per-domain lock and everything built from `domain`. The lineage name
        # becomes the derived `ip-<dashed>` segment (utils.cert_name_for_ip) and
        # keys the lock, the directory, --cert-name and the metadata like any
        # other name; the address itself is carried separately to the command
        # builder as the certbot --ip-address identifier. A reissue, and the
        # sweep's reissue from metadata, arrive with the derived name instead,
        # which stands for the same address (utils.ip_for_cert_name): without
        # that, a reissue asked the CA for `-d ip-<dashed>`, a DNS name that
        # does not exist.
        ip_identifier = None
        address = domain if is_ip_identifier(domain) else ip_for_cert_name(domain)
        if address:
            ok, result = validate_ip_identifier(address)
            if not ok:
                raise ValueError(result)
            ip_identifier = result
            domain = cert_name_for_ip(result)

        # Path-safety gate at the sink. `domain` becomes cert_dir/<domain>/…,
        # the certbot --config-dir/--cert-name, and the target of
        # _seed_acme_account — and it keys the per-domain lock just below. Every
        # caller is supposed to hand a bare hostname; a URL-form value whose
        # netloc passed validate_domain but was kept raw ("https://x/../y")
        # would escape cert_dir here and drop the ACME account private key under
        # the public /.well-known/acme-challenge webroot. The create sources
        # normalise to the bare hostname now, but this is the last line that
        # every path — including the batch route, which does not go through
        # prepare_create — must cross, so a future caller cannot reintroduce the
        # escape. Reject rather than normalise: normalisation is the source's
        # job; reaching the sink with path characters means something upstream
        # failed and the request must not proceed.
        _reject_path_escaping_domain(domain)

        # Acquire per-domain lock to prevent concurrent create/renew operations
        domain_lock = self._get_domain_lock(domain)
        if not domain_lock.acquire(timeout=self._domain_lock_timeout()):
            raise DomainOperationInProgress(domain)
        # Every certbot certonly runs through here: create, reissue, a CSR or
        # first-import renewal, and the sweep's auto-reissue. Asked under the
        # lock an import holds while it stores, and before the try below, so a
        # refusal is not counted as a failed creation. The first-import renewal
        # asks inside its branch instead, once its paths are confined: nothing
        # there may read the metadata before they are.
        if imported_renewal_force is None:
            try:
                self._refuse_external_issuance(domain)
            except ExternalCertificate:
                domain_lock.release()
                raise

        # Track timing for metrics
        start_time = time.time()
        # Created before the try so the finally can always clean up, whatever
        # failed. The builder writes into this record as each temp file
        # appears: the DNS credentials file, the side files a provider writes
        # next to it (Google's service-account JSON — a live cloud private key
        # that must not outlive the operation), and the CA bundle the CA
        # manager materialises for REQUESTS_CA_BUNDLE. Previously three
        # separately hoisted locals, one of which existed only so an early
        # failure would not surface as UnboundLocalError and mask its cause.
        artifacts = _IssuanceArtifacts()

        try:
            self._refuse_changed_pending_reissue(domain, pending_reissue)
            if imported_renewal_force is not None:
                # First import renewal: resolve under the issuance lock so a concurrent
                # config edit is honored and two renewals cannot buy two certificates.
                output, path_error = validate_domain_path(domain, self.cert_dir)
                if path_error:
                    raise ValueError('Invalid imported certificate domain')
                cert_path = _confined_import_path(output / 'cert.pem', output)
                lineage_path = _confined_import_path(renewal_conf(output, domain), output)
                if not cert_path.exists():
                    raise FileNotFoundError(f'No imported certificate found for domain: {domain}')
                if lineage_path.exists():
                    return {'success': True, 'renewed': False, 'domain': domain,
                            'message': 'Imported certificate already has a renewal lineage'}
                metadata = self._load_metadata(domain)
                self.refuse_external(domain, metadata=metadata)
                if not metadata.get('imported_at'):
                    raise FileNotFoundError(f'No imported certificate found for domain: {domain}')
                if not imported_renewal_force and not self.get_certificate_info(domain, use_cache=False)['needs_renewal']:
                    return {'success': True, 'renewed': False, 'domain': domain,
                            'message': 'Imported certificate is not yet due for renewal'}
                (email, dns_provider, account_id, ca_provider, ca_account_id,
                 domain_alias, alias_dns_provider, san_domains, challenge_type,
                 key_type, key_size, elliptic_curve, acme_profile) = (
                    metadata.get(k) for k in ('email', 'dns_provider', 'account_id',
                    'ca_provider', 'ca_account_id', 'domain_alias', 'alias_dns_provider',
                    'san_domains', 'challenge_type', 'key_type', 'key_size',
                    'elliptic_curve', 'acme_profile'))
            # A reissue or a renewal asks the CA for where the certificate is
            # served (#854): its address, or the host its metadata names. A new
            # certificate has no metadata yet, and is asked for as requested.
            host = ip_identifier or (self.certificate_host(domain) if replace else (host or domain))
            prepared = self._prepare_issuance(
                domain=domain, email=email, dns_provider=dns_provider,
                dns_config=dns_config, account_id=account_id, staging=staging,
                ca_provider=ca_provider, ca_account_id=ca_account_id,
                domain_alias=domain_alias,
                alias_dns_provider=alias_dns_provider,
                san_domains=san_domains, challenge_type=challenge_type,
                key_type=key_type, key_size=key_size,
                elliptic_curve=elliptic_curve, replace=replace,
                acme_profile=acme_profile, ip_identifier=ip_identifier, host=host,
            )
            email = (prepared.ca_account_config or {}).get('email') or email
            ca_provider = prepared.ca_provider
            staging = prepared.staging
            used_ca_account_id = prepared.used_ca_account_id
            challenge_type = prepared.challenge_type
            dns_provider = prepared.dns_provider
            dns_config = prepared.dns_config
            all_domains = prepared.all_domains
            cert_dir = prepared.cert_dir
            cert_output_dir = prepared.cert_output_dir
            key_type = prepared.key_type
            key_size = prepared.key_size
            elliptic_curve = prepared.elliptic_curve

            certbot_cmd, process_env = self._build_issuance_command(
                prepared, artifacts, domain=domain, email=email,
                account_id=account_id, domain_alias=domain_alias,
                alias_dns_provider=alias_dns_provider, replace=replace,
            )
            if renewal and prepared.acme_profile:
                # A CSR certificate renews by re-running issuance; a renewal asks for its
                # profile as preferred, like every other renewal (#395).
                certbot_cmd = ['--preferred-profile' if arg == '--required-profile' else arg
                               for arg in certbot_cmd]
                profile_withdrawn = self._profile_still_offered(
                    domain, prepared.ca_provider, prepared.used_ca_account_id,
                    prepared.acme_profile) is False
            else:
                profile_withdrawn = False

            # CSR mode (#599). The command above is reused wholesale — the CA,
            # the EAB credentials, the DNS plugin and its credentials file are
            # identical in both modes — and only the parts that describe a key
            # or a lineage are rewritten. See modules/core/csr_issuance.
            csr_output_dir = None
            if csr_pem is not None:
                csr_path, all_domains = self._store_csr(
                    domain, cert_output_dir, csr_pem, host=host)
                csr_output_dir = cert_output_dir / CSR_OUTPUT_DIRNAME
                csr_output_dir.mkdir(parents=True, exist_ok=True)
                # certbot REFUSES to overwrite the files it is told to write in
                # --csr mode: a second run dies with
                # `FileExistsError: ... csr-out/cert.pem` before it contacts the
                # CA. Every renewal is a second run, so without this the first
                # renewal of every CSR certificate fails — measured against a
                # real container, not reasoned about.
                #
                # Clearing before rather than after: this is a staging
                # directory, and the SERVED copies are the flat ones beside it,
                # promoted by _publish_flat_files. Emptying it costs nothing if
                # certbot then fails — the certificate on disk is untouched and
                # still being served.
                for stale in CSR_OUTPUT_FILES:
                    (csr_output_dir / stale).unlink(missing_ok=True)
                certbot_cmd = to_csr_command(
                    certbot_cmd, csr_path, csr_output_dir)


            logger.info(f"Running certbot command for {domain} with {dns_provider}")
            # Redact sensitive arguments before logging
            safe_cmd = redact_command(certbot_cmd)
            logger.debug(f"Certbot command: {' '.join(safe_cmd)}")

            # build_certbot_command created the per-domain config dir; hand
            # this domain the account a sibling already registered, so a batch
            # of new domains does not become a batch of new ACME accounts.
            # used_ca_account_id, not the request parameter: metadata persists
            # the RESOLVED account (line ~1708), so comparing against the
            # caller's `ca_account_id` — None whenever they did not name one —
            # never matched a donor and the reuse silently never happened
            # (Copilot, #604).
            self._seed_acme_account(domain, cert_dir, ca_provider, used_ca_account_id)

            # Run certbot with isolated environment, holding the challenge
            # records it will write (another certificate may share them).
            with self._challenge_records_held(domain, all_domains, domain_alias, challenge_type):
                result = self.shell_executor.run(
                    certbot_cmd,
                    capture_output=True,
                    text=True,
                    timeout=1800,  # 30 minute timeout
                    env=process_env
                )

            if result.returncode != 0:
                # One builder for create and renew (#666 S6): what is logged
                # and what is raised are the same redacted text.
                raise RuntimeError(
                    self._certbot_failure(CREATION_FAILED, domain,
                                          result, secrets=artifacts.eab_secrets)
                    + self._caa_explanation(ca_provider, all_domains, challenge_type))
            
            # Move certificates to standard location. Publish live/ to the flat
            # directory through the SAME staged-promote helper the renew path
            # uses: stage all four to <name>.staging, then promote by rename.
            # A failure while STAGING rolls the staged set back, so the served
            # copy is left exactly as it was. (The promote loop is four renames
            # and is not itself transactional — a crash between renames leaves a
            # mixed generation — but the next renewal check reconciles that,
            # which the old in-place loop's state was permanent past.) The
            # previous loop wrote each served file directly, privkey.pem last,
            # with no staging at all, so a failure on the fourth write left a new
            # cert.pem beside the old privkey.pem — a pair that cannot handshake,
            # served straight off disk. This is the create AND the replace=True
            # reissue path. _publish_flat_files returns {filename: bytes}, the
            # same shape the rest of this method expects from cert_files.
            # In CSR mode certbot writes no lineage at all — no `live/`, no
            # `renewal/`; certbot says so on success. Verified against Let's
            # Encrypt staging, not read from the documentation. So the publish
            # source is the directory it was told to write to. The staged
            # promote is the same one either way, and it skips files that do
            # not exist, which is what leaves privkey.pem alone.
            live_dir = (csr_output_dir if csr_output_dir is not None
                        else lineage_live_dir(cert_output_dir, domain))
            if csr_output_dir is not None:
                self._refuse_a_certificate_for_another_key(csr_output_dir, csr_pem)
            cert_files = {}

            if live_dir.exists():
                cert_files = self._publish_flat_files(live_dir, cert_output_dir)
                # No domain in the message: the surrounding logs already carry
                # it, and interpolating a user-influenced value tripped CodeQL's
                # log-injection rule for no added signal here.
                logger.info(
                    "Published %d flat certificate files", len(cert_files))
            
            # certbot exited 0 — but verify a certificate actually materialised
            # before reporting success. A missing or empty live dir (a suffixed
            # lineage like <domain>-0001, a cert-name/path mismatch, or a
            # partially-failed broken-lineage quarantine) would otherwise return
            # success=True, audit "created", satisfy monitoring, AND push an
            # empty file set to the external DR backend — all while no usable
            # certificate exists on disk. Fail loudly instead.
            # A CSR-only certificate has no private key on this node, by
            # design. Demanding one here would fail every such issuance after
            # it had already succeeded at the CA — burning rate limit for a
            # file that must not exist.
            required_files = (('cert.pem',) if csr_pem is not None
                              else ('cert.pem', 'privkey.pem'))
            missing_files = [f for f in required_files if not cert_files.get(f)]
            if missing_files and getattr(self.shell_executor, 'produces_artifacts', True):
                raise RuntimeError(
                    "certbot reported success but expected certificate files "
                    f"are missing for {domain}: {', '.join(missing_files)}"
                )

            # Save metadata. 'staging' is kept alongside the new
            # 'ca_provider' key for backward compatibility: external storage
            # backends (Azure KV tags) and pre-#279 readers still understand
            # it, and it is now always derivable from the provider.
            metadata = {
                'domain': domain,
                'san_domains': all_domains[1:] if len(all_domains) > 1 else [],
                'dns_provider': dns_provider,
                'challenge_type': challenge_type,
                'created_at': utc_now_iso(),
                'email': email,
                'staging': staging,
                'account_id': account_id,
                'ca_provider': ca_provider,
                'ca_account_id': used_ca_account_id
            }
            if prepared.acme_profile:
                metadata['acme_profile'] = prepared.acme_profile
                if profile_withdrawn:
                    metadata['acme_profile_withdrawn_at'] = utc_now_iso()
                if csr_pem is None:
                    # Required at issuance, preferred at renewal (#395): a profile the CA
                    # withdraws must not turn every later renewal into a failure.
                    acme_profiles.soften_renewal_conf(
                        renewal_conf(cert_output_dir, domain))
            if csr_pem is not None:
                # `key_management` is what stops the health check from reading
                # the absent key as a lost one (#608 forces needs_renewal on
                # 'missing'), and what tells the renewal path to re-run the CSR
                # command instead of `certbot renew`, which will never touch a
                # certificate issued this way.
                metadata['key_management'] = 'external'
                metadata['csr_fingerprint'] = csr_fingerprint(csr_pem)
                metadata['san_domains'] = all_domains[1:]
            if domain_alias:
                metadata['domain_alias'] = domain_alias
                metadata['alias_dns_provider'] = alias_dns_provider or dns_provider
            if host != certificate_host(domain):
                # Named apart from its domain (#1149): where it is served, which
                # every later reader asks of its metadata.
                metadata['host'] = host
            
            # External storage is the disaster-recovery copy: if the local
            # cert_dir is on ephemeral storage and is lost, the cert is only
            # recoverable from the configured backend. A failed store used to
            # be a log line only — the API still returned success=True, so the
            # operator had no signal their backup never landed. Capture a
            # generic warning (no raw exception text — it can carry backend
            # credentials/URLs) and surface it on the result and in metadata.
            #
            # A reissue merges FIRST: the merge reads what is on disk, and the
            # store below rewrites it (see _commit_certificate).
            if replace:
                metadata = self._merge_reissue_metadata(
                    domain, metadata, keep_pending=renewal and pending_reissue is None)
            if renewal:
                # A renewal, not a new certificate: it keeps the day it was
                # created and says when it was renewed. Every CSR renewal used
                # to reset created_at and never set renewed_at (#666, D4).
                previous = self._load_metadata(domain).get('created_at')
                if previous:
                    metadata['created_at'] = previous
                metadata['renewed_at'] = utc_now_iso()
            storage_warning = self._commit_certificate(domain, cert_files, metadata)

            duration = time.time() - start_time
            logger.info(f"Certificate created successfully for {domain} in {duration:.2f} seconds")
            if not renewal:
                self._record_creation_metrics(domain, dns_provider, True, duration)

            result = {
                'success': True,
                'domain': domain,
                'dns_provider': dns_provider,
                'duration': duration,
                'staging': staging,
                'ca_provider': ca_provider,
                'ip_address': ip_identifier,
                'host': host,
            }
            if storage_warning:
                result['storage_warning'] = storage_warning
            return result
            
        except subprocess.TimeoutExpired as e:
            logger.error(f"Certificate creation timeout for {domain}")
            if not renewal:
                self._record_creation_metrics(
                    domain, dns_provider, False, time.time() - start_time, error=e)
            raise RuntimeError("Certificate creation timed out")

        except Exception as e:
            duration = time.time() - start_time
            logger.error("Certificate creation failed for %s: %s (duration: %.2fs)",
                         scrub_log_value(domain), scrub_log_value(e), duration)
            if not renewal:
                self._record_creation_metrics(
                    domain, dns_provider, False, duration, error=e)
            raise
        finally:
            domain_lock.release()
            # Always clean up credential files (even on failure), including any
            # side files a provider writes alongside the main one — the sweep in
            # create_google_config only mops up crashed runs, not live ones.
            # (Google needs no side file since #385: its credentials file IS the
            # service-account JSON, so it is unlinked as the main one.)
            _remove_temp_files(artifacts)

    @staticmethod
    def _cert_fingerprint(cert_path):
        """SHA256 of the certificate file bytes, or None when unreadable.
        Used to detect whether a certbot run actually replaced the live
        certificate — the artifact is the only renewal signal certbot
        cannot suppress (its "not yet due" text vanishes under --quiet)."""
        try:
            return hashlib.sha256(Path(cert_path).read_bytes()).hexdigest()
        except OSError:
            return None


    def _renewal_happened(self, result, fingerprint_check, live_cert_file,
                          pre_renew_fingerprint):
        """Did that certbot run actually renew anything? (#666)

        ``certbot renew`` exits 0 both when it renews and when nothing is due,
        so the exit code cannot answer this. Getting it wrong stamps
        ``renewed_at`` and reports a renewal that did not happen — false
        telemetry that masks a genuinely stuck renewal, which is worse than
        reporting nothing.

        The signal that cannot lie is the artifact: fingerprint the live
        certificate before and after. The output sentinel is the FALLBACK,
        for executors that stage no real files, and must never be primary —
        certbot suppresses those messages under ``--quiet``.

        Extracted so this decision can be tested directly instead of only
        through a renewal that has to be staged end to end.
        """
        if fingerprint_check:
            post_renew_fingerprint = self._cert_fingerprint(live_cert_file)
            return (post_renew_fingerprint is not None
                    and post_renew_fingerprint != pre_renew_fingerprint)

        output = f"{result.stdout or ''}\n{result.stderr or ''}".lower()
        sentinel_no_op = ('not yet due for renewal' in output
                          or 'no renewals were attempted' in output)
        return not sentinel_no_op

    def _csr_renewal_request(self, domain):
        """The stored CSR for a CSR-only certificate, or None (#599).

        None means "renew this the ordinary way". Both halves have to hold —
        the metadata marker AND the file — because a CSR-only certificate whose
        csr.pem went missing cannot be renewed at all, and falling through to
        `certbot renew` would report a clean no-op every night while the
        certificate marched to expiry. Better to raise where an operator can
        see it.
        """
        metadata = self._load_metadata(domain) or {}
        if metadata.get('key_management') != 'external':
            return None
        csr_path = certificate_dir(self.cert_dir, domain) / 'csr.pem'
        if not csr_path.exists():
            raise RuntimeError(
                f"Cannot renew {domain}: it was issued from a CSR this "
                f"instance no longer has ({csr_path}). Submit the CSR again "
                f"from the device that holds the private key."
            )
        return {'metadata': metadata, 'csr_pem': csr_path.read_bytes()}

    def _renew_from_stored_csr(self, domain, request):
        """Re-run issuance with the stored CSR, and report it as a renewal.

        Everything the ordinary renewal re-derives from metadata — the CA, the
        DNS provider and account, the alias — is passed straight through, so a
        CSR renewal reaches the CA the same way its issuance did.

        `replace=True` is passed for one reason: create_certificate refuses a
        domain that already has a certificate, and a renewal by definition
        does. It does NOT mean there is a lineage to replace — there is not —
        so the two flags it adds to the command (`--renew-with-new-domains`,
        `--force-renewal`) are dropped again in `to_csr_command`. What it does
        buy is the reissue metadata semantics, which are the right ones here.
        """
        metadata = request['metadata']
        before = self._cert_fingerprint(certificate_dir(self.cert_dir, domain) / 'cert.pem')

        result = self.create_certificate(
            domain=domain,
            email=metadata.get('email'),
            dns_provider=metadata.get('dns_provider'),
            account_id=metadata.get('account_id'),
            ca_provider=metadata.get('ca_provider'),
            ca_account_id=metadata.get('ca_account_id'),
            domain_alias=metadata.get('domain_alias'),
            alias_dns_provider=metadata.get('alias_dns_provider'),
            challenge_type=metadata.get('challenge_type'),
            csr_pem=request['csr_pem'],
            replace=True,
            renewal=True,
        )

        # The SAME dict shape the ordinary renewal returns. The route reads
        # `.get('renewed')` off it, so a tuple here — which is what this
        # returned when the shape was invented rather than copied — is a 500
        # with "'tuple' object has no attribute 'get'". `create_certificate`
        # raises on failure, so reaching this line means it succeeded.
        #
        # Same question the ordinary path asks, answered the same way: the
        # artifact, not the exit code. A CA that returns the SAME certificate
        # for an unchanged CSR — which is exactly what a repeat request inside
        # the CA's own reuse window produces — must not be reported as a
        # renewal, or `renewed_at` would advance while the expiry did not.
        after = self._cert_fingerprint(certificate_dir(self.cert_dir, domain) / 'cert.pem')
        renewed = after is None or after != before
        return {
            'success': True,
            'renewed': renewed,
            'domain': domain,
            'message': ('Certificate renewed from the stored CSR'
                        if renewed
                        else 'Reissued from the stored CSR, but the CA returned '
                             'the same certificate'),
            'dns_provider': (result or {}).get('dns_provider')
            if isinstance(result, dict) else None,
        }

    @staticmethod
    def _lineage_lost_its_key(domain_dir, domain):
        """Is this a certbot lineage stripped of every private key? (#966)

        Positive evidence, not absence: archive/ holds certificate generations
        but no privkey generation, and neither the served copy nor live/ has a
        key. That is exactly what restoring a share-safe backup leaves, as
        measured on LE staging. A key that is still anywhere is left to the
        ordinary path, which republishes the served files from live/ (the
        missing- or mismatched-served-key cases heal that way); a directory
        with no lineage at all is not this case either.
        """
        if (domain_dir / 'privkey.pem').exists():
            return False
        if (lineage_live_dir(domain_dir, domain) / 'privkey.pem').exists():
            return False
        archive = lineage_archive_dir(domain_dir, domain)
        if not archive.is_dir():
            return False
        has_certs = any(archive.glob('cert*.pem'))
        has_keys = any(archive.glob('privkey*.pem'))
        return has_certs and not has_keys

    def _refuse_changed_pending_reissue(self, domain, expected):
        """Under the issuance lock: the edit being applied is still the one saved.

        It was read before the lock was taken. One replaced or discarded since
        must not be ordered, nor its replacement dropped with it: the renewal
        stops as a busy domain does, and the next one reads the edit again.
        ``{}`` expects none, for the sweep's reissue from metadata, which would
        drop one saved in between; None asks nothing.
        """
        if expected is not None and (self._load_metadata(domain).get('pending_reissue') or {}) != expected:
            raise DomainOperationInProgress(domain)

    def _renew_with_pending_reissue(self, domain, pending):
        """Renew by reissuing with the edit saved for this renewal.

        One order instead of a renewal and a reissue, which is the point of
        deferring with a CA that charges for each. create_certificate checks
        under its lock that the edit is still the one read here, and drops it
        with the write that records the new certificate; a failure leaves it
        for the next attempt, and the old certificate keeps being served.
        Returns the renewal's shape.
        """
        try:
            result = self.create_certificate(
                domain=domain, replace=True, renewal=True, pending_reissue=pending,
                **{key: pending.get(key) for key in PENDING_REISSUE_KEYS})
        except ValueError as e:
            # A configuration that stopped being usable since it was saved (a
            # DNS account removed). Said as a renewal that failed, with what to
            # do, where a ValueError reads as a fault in CertMate.
            raise RuntimeError(
                f'The changes waiting for this renewal cannot be applied: {e}. '
                f'Save them again or discard them.') from e
        logger.info("Renewed %s with the changes that were waiting for this renewal",
                    scrub_log_value(domain))
        return {
            'success': True,
            'renewed': True,
            'domain': domain,
            'message': 'Certificate renewed with its pending changes',
            'dns_provider': result.get('dns_provider'),
            # None when it stored cleanly, as on the certificate's own answer.
            'storage_warning': result.get('storage_warning'),
        }

    def _renew_without_lineage(self, domain, force):
        """What needs issuance, not `certbot renew`: an edit saved for this
        renewal, CSR certificates and new imports. None for the ordinary path."""
        # An edit saved for the next renewal rides on this one. Only a renewal
        # that is certain to reach the CA: an unforced one may be a no-op, and
        # applying the edit there would be the order the operator deferred.
        # Not for a certificate with no key left: whether the sweep may reissue
        # that one is the operator's switch (auto_reissue_keyless), and the
        # ordinary path asks it; _reissue_from_metadata then takes the edit.
        pending = self._load_metadata(domain).get('pending_reissue')
        if (force and isinstance(pending, dict)
                and not self._lineage_lost_its_key(certificate_dir(self.cert_dir, domain), domain)):
            return self._renew_with_pending_reissue(domain, pending)
        # A CSR-only certificate has no certbot lineage, so `certbot renew`
        # will never touch it — certbot says so on issuance: "Certificates
        # created using --csr will not be renewed automatically by Certbot. You
        # will need to renew the certificate before it expires, by running the
        # same Certbot command again." So that is what this does (#599).
        #
        # Before the lock, deliberately: the per-domain lock is a plain Lock,
        # not an RLock, and create_certificate takes it too. Acquiring here and
        # delegating there would deadlock every CSR renewal — silently, since
        # the acquire has a timeout and would surface as
        # DomainOperationInProgress against no other operation.
        csr_renewal = self._csr_renewal_request(domain)
        if csr_renewal is not None:
            return self._renew_from_stored_csr(domain, csr_renewal)

        metadata = self._load_metadata(domain)
        if metadata.get('imported_at') and not renewal_conf(certificate_dir(self.cert_dir, domain), domain).exists():
            result = self.create_certificate(
                domain=domain, email=metadata.get('email'),
                replace=True, renewal=True, imported_renewal_force=force)
            result.setdefault('renewed', True)
            result.setdefault('message', 'Imported certificate renewed successfully')
            return result
        return None

    def renew_certificate(self, domain, force=False):
        """Renew a certificate."""
        # The lineage branch below runs `certbot renew` without passing
        # through create_certificate, so it is refused here as well.
        self.refuse_external(domain)
        result = self._renew_without_lineage(domain, force)
        if result is not None:
            return result

        domain_lock = self._get_domain_lock(domain)
        if not domain_lock.acquire(timeout=self._domain_lock_timeout()):
            raise DomainOperationInProgress(domain)
        # The same record create_certificate uses (#666). Renewal kept its own
        # four locals and its own deletion loop, and the two sets had already
        # diverged — a file one path removes and the other forgets is a secret
        # left on disk.
        artifacts = _IssuanceArtifacts()
        try:
            # Use the same config/work/log directories as during creation
            cert_dir = self.cert_dir
            domain_dir = certificate_dir(cert_dir, domain)
            if not domain_dir.exists() or not (domain_dir / 'cert.pem').exists():
                raise FileNotFoundError(f"No certificate found for domain: {domain}")

            # Self-heal a lineage flattened by a backup restore (#410) before
            # certbot sees it. Without this, `certbot renew` parsefails and
            # skips the lineage, so every scheduled renewal reports
            # "renewed: False" forever while the certificate marches to
            # expiry. Repairing here (not only on the reissue path) is what
            # makes an unattended instance recover on its own.
            # And a conf still naming another install's directory (a backup
            # restored elsewhere, a data dir moved by hand) would have certbot
            # judge and renew THAT lineage (#966). Before the symlinks, because
            # the conf decides which lineage they belong to.
            try:
                if repair_certbot_renewal_paths(domain_dir, domain):
                    logger.warning(
                        "Pointed the certbot renewal config for %s at this "
                        "install; it named another directory", domain)
            except OSError as e:
                logger.warning(f"Could not rewrite renewal config paths for {domain}: {e}")
            try:
                if repair_certbot_lineage_symlinks(domain_dir, domain):
                    logger.warning(
                        f"Rebuilt broken certbot lineage symlinks for {domain} "
                        "(flattened by a backup restore) before renewal"
                    )
            except OSError as e:
                logger.warning(f"Could not rebuild lineage symlinks for {domain}: {e}")

            # After the repairs, before certbot: a key that is nowhere cannot
            # be renewed, only reissued (#966, scenario B, measured on LE
            # staging). A key certbot can still reach in live/ or archive/ is
            # left to the ordinary path, which republishes it.
            if self._lineage_lost_its_key(domain_dir, domain):
                raise ReissueRequired(domain)

            work_dir = domain_dir / 'work'
            logs_dir = domain_dir / 'logs'

            # The one metadata reader that quarantines a corrupt file instead
            # of returning {} over it. The inline json.load this replaces did
            # the latter — and the renewal then wrote renewed_at into that
            # {} and saved it, destroying dns_provider, san_domains,
            # ca_provider, domain_alias and every deployment_* key in one
            # pass, without a .corrupt-* copy and with success reported.
            metadata = self._load_metadata(domain)

            cmd = [
                'certbot', 'renew',
                '--cert-name', domain,
                # No --quiet: under --quiet certbot routes its "not yet due
                # for renewal" notification to /dev/null, so a no-op renew
                # exits 0 with EMPTY output and becomes indistinguishable
                # from a real renewal by output alone. Output is captured
                # programmatically (never emailed), so verbosity costs
                # nothing; the no-op sentinel below needs it as a secondary
                # signal next to the primary cert-fingerprint comparison.
                # certbot's default `renew` injects a random sleep of up
                # to ~8 minutes before contacting the ACME server, to
                # avoid stampeding Let's Encrypt when run from a flock
                # of crontabs. We're always invoked interactively from
                # the API/UI, so the sleep just makes the POST time out
                # in the browser — and the random delay is reported as
                # a NETWORK_ERROR to the user even though certbot
                # eventually completes the renewal in the background.
                # See issue #171.
                '--no-random-sleep-on-renew',
                '--config-dir', str(domain_dir),
                '--work-dir', str(work_dir),
                '--logs-dir', str(logs_dir)
            ]
            if force:
                cmd.append('--force-renewal')
            self._renew_with_profile(domain, domain_dir, metadata, cmd)

            # Build per-request environment with DNS provider credentials
            # (fix #112: env vars like AWS_ACCESS_KEY_ID were missing during
            # renewal, causing Route53 and other env-var-based providers to
            # fail with "Unable to locate credentials").
            process_env = os.environ.copy()
            # A private ACME CA whose endpoint presents a certificate from its
            # own root: creation passed the trust bundle through
            # REQUESTS_CA_BUNDLE (ca_manager.build_certbot_command); renewal
            # built its own environment and never read ca_provider, so every
            # renewal against such a CA failed TLS verification — silently,
            # until the certificate expired. Same bundle, same variable, same
            # cleanup in the finally below.
            ca_bundle_path = self._renewal_ca_bundle(metadata)
            if ca_bundle_path:
                process_env['REQUESTS_CA_BUNDLE'] = ca_bundle_path
                artifacts.ca_extra_env['REQUESTS_CA_BUNDLE'] = ca_bundle_path

            challenge_type = self._prepare_renewal_dns(
                domain, metadata, cmd, process_env, artifacts)
            # certbot `renew` exits 0 BOTH when it renews and when nothing is
            # due, and its "not yet due" messages are display-channel output
            # certbot may suppress (it does under --quiet). The only signal
            # that cannot lie is the artifact itself: fingerprint the live
            # cert before the run and compare after. Skipped for
            # non-artifact-producing doubles (MockShellExecutor), which stage
            # no real files — those fall back to the output sentinel below.
            live_cert_file = lineage_live_dir(domain_dir, domain) / 'cert.pem'
            fingerprint_check = getattr(self.shell_executor, 'produces_artifacts', True)
            pre_renew_fingerprint = None
            if fingerprint_check:
                pre_renew_fingerprint = self._cert_fingerprint(live_cert_file)

            # 30-minute cap, mirroring the create path (see the timeout on the
            # create certbot call). Without it a wedged certbot — an
            # unresponsive ACME server, or a manual-auth / DNS-alias hook that
            # never returns — blocks this thread forever. Because check_renewals
            # renews serially under APScheduler max_instances=1, one hung renew
            # would silently stop EVERY future automatic renewal until the
            # process is restarted; a synchronous API/web renew would also pin
            # its gunicorn worker. Fail fast instead.
            renewal_domains = [domain, *(metadata.get('san_domains') or [])]
            with self._challenge_records_held(domain, renewal_domains,
                                              metadata.get('domain_alias'), challenge_type):
                result = self.shell_executor.run(cmd, capture_output=True, text=True,
                                                 timeout=1800, env=process_env)

            if result.returncode == 0:
                # If CertMate's renewal_threshold_days is wider than certbot's
                # own ~30-day window, check_renewals calls this daily, certbot
                # no-ops, and stamping renewed_at + reporting a renewal would
                # be false telemetry that masks a genuinely stuck renewal.
                # Primary no-op detection: the live cert bytes are unchanged
                # (or still absent) after an exit-0 run. The output sentinel
                # is the fallback for non-artifact-producing executors and a
                # belt-and-braces cross-check; it MUST NOT be the primary
                # signal because certbot suppresses it under --quiet.
                renewed = self._renewal_happened(
                    result, fingerprint_check, live_cert_file,
                    pre_renew_fingerprint)

                if not renewed:
                    logger.info(f"Certificate for {domain} is not yet due for renewal; no action taken")
                    return self._reconcile_without_renewal(
                        domain, domain_dir, metadata)
                return self._publish_renewed_certificate(
                    domain, domain_dir, metadata)
            else:
                self._renewal_failed(domain, result, metadata,
                                     challenge_type)
        except subprocess.TimeoutExpired:
            # Explicit, clean message before the generic handler below wraps
            # what is not already a RuntimeError. The finally block still runs,
            # releasing the domain lock and cleaning up credential files.
            logger.error(f"Certificate renewal timed out for {domain}")
            raise RuntimeError("Certificate renewal timed out")
        except (FileNotFoundError, DomainOperationInProgress, ReissueRequired,
                RuntimeError):
            # These already say what they mean, and the routes map them to
            # 404 and 409. Re-wrapping them as RuntimeError turned both into
            # a 422 "renewal failed" — so the `except FileNotFoundError` arm
            # in resources_lifecycle.py was dead code, and an operator asking
            # to renew a certificate that is not there was told the CA had
            # refused. Measured on a real manager: RuntimeError("Exception:
            # No certificate found for domain: ...").
            #
            # A RuntimeError is already a renewal failure with its own message
            # ("Certificate renewal failed: ...", "Cannot renew ..."). Wrapping
            # it again prefixed every webhook, notification and audit record
            # with "Exception: " (#666, D8).
            raise
        except Exception as e:
            error_msg = str(e)
            logger.error(f"Exception during certificate renewal for {domain}: {error_msg}")
            raise RuntimeError(error_msg) from e
        finally:
            _remove_temp_files(artifacts)
            domain_lock.release()

    def _prepare_renewal_dns(self, domain, metadata, cmd, process_env, artifacts):
        """Give certbot what it needs to answer this certificate's challenge.

        Mutates *cmd*, *process_env* and *artifacts* in place and returns the
        challenge type, which the failure path needs for its CAA explanation.

        Extracted from `renew_certificate` (#666), where it was 110 lines in
        the middle of a 390-line method — so every one of the five branches
        below had to be read with the lock held, the artifacts half-built and
        the certbot command half-assembled. The create path was decomposed
        this way first (`_resolve_challenge_and_dns`, `_prepare_issuance`),
        and the two drifting apart is what that issue is about: the
        private-CA trust bundle, the native acme-dns hook and the explicit
        credentials path each reached one path months before the other.

        What certbot is told comes from two units create uses too,
        `_answer_through_plugin` and `_answer_through_alias_hook`, and which
        one applies is decided by the same `_uses_alias_hook` (#666, S3).
        What stays here is where the inputs come from: metadata and today's
        settings, where create has the request. In order:

        1. HTTP-01 — today's webroot;
        2. a stored alias the hook implements — CertMate's own hook, with
           the alias provider's account;
        3. the account is gone from settings — fail fast and say so, as the
           create path already does;
        4. acme-dns, recognised from the provider rather than from metadata,
           so certificates issued before #466 stay renewable without a
           migration;
        5. everything else — the provider's plugin with today's
           credentials, authenticator and wait.
        """
        dns_provider = metadata.get('dns_provider')
        challenge_type = metadata.get('challenge_type', 'dns-01')

        if challenge_type == 'prevalidated':
            if metadata.get('ca_provider') != 'sectigo':
                raise RuntimeError('Prevalidated ACME renewal is available only for Sectigo')
            return challenge_type

        domain_alias = metadata.get('domain_alias')
        san_domains = metadata.get('san_domains') or None
        if challenge_type == 'http-01':
            # The webroot of today, not the one baked into renewal/<domain>.conf
            # at issue time (#666, D6).
            self._answer_through_plugin(
                cmd, process_env, artifacts, strategy=HTTP01Strategy(),
                provider=dns_provider or 'http-01', dns_config={},
                domain=domain, san_domains=san_domains, settings=None,
                challenge_type=challenge_type)
            return challenge_type

        alias_provider = metadata.get('alias_dns_provider') or dns_provider
        if domain_alias and not alias_provider:
            raise RuntimeError(f"Cannot renew {domain}: metadata is missing alias DNS provider")
        if not dns_provider and not domain_alias:
            # Nothing recorded to prepare from: certbot replays its own
            # renewal configuration, as it always has for these.
            return challenge_type

        settings = self.settings_manager.load_settings()
        if _uses_alias_hook(challenge_type, alias_provider, domain_alias):
            dns_config, _ = self.dns_manager.get_dns_provider_account_config(
                alias_provider, metadata.get('account_id'), settings)
            if not dns_config:
                raise RuntimeError(
                    f"Cannot renew {domain}: DNS alias provider account for {alias_provider} is not configured"
                )
            self._answer_through_alias_hook(
                cmd, process_env, artifacts, provider=alias_provider,
                dns_config=dns_config, alias=domain_alias, settings=settings)
            logger.info(
                f"Renewing {domain} with DNS alias '{domain_alias}' "
                f"using {alias_provider} manual hook."
            )
            return challenge_type

        dns_config, _ = self.dns_manager.get_dns_provider_account_config(
            dns_provider, metadata.get('account_id'), settings)
        if not dns_config:
            # The DNS account this cert was issued with is gone from
            # settings. create_certificate raises on this same condition,
            # so renewal fails fast with a clear message instead of
            # letting certbot fail opaquely (which surfaced as a 500 with
            # no hint about the missing account).
            raise RuntimeError(
                f"Cannot renew {domain}: DNS provider '{dns_provider}' "
                f"account '{metadata.get('account_id') or 'default'}' is not configured"
            )
        acme_dns_alias = self._acme_dns_native_alias(dns_provider, dns_config)
        if acme_dns_alias:
            # Mirror the create path: acme-dns renews through CertMate's
            # native hook, never through a certbot plugin (issue #466).
            # Certs issued before this fix carry no domain_alias in
            # metadata, so routing on the provider keeps them renewable
            # without a metadata migration.
            self._answer_through_alias_hook(
                cmd, process_env, artifacts, provider=dns_provider,
                dns_config=dns_config, alias=acme_dns_alias, settings=settings)
            # Strip CR/LF so a crafted domain cannot forge log entries
            # (CodeQL py/log-injection), matching modules/web/cert_routes.py.
            safe_domain = str(domain).replace('\r', ' ').replace('\n', ' ')
            logger.info(f"Renewing {safe_domain} with the native acme-dns hook.")
            return challenge_type

        # The same authenticator, credentials and wait create passes, from
        # today's settings. Pull SANs from metadata so the discovery hook
        # sees the same FQDN set the cert was originally issued with;
        # otherwise a wildcard SAN under a parent zone would be invisible at
        # renew time. Passing them explicitly also means renewal does not
        # depend on the credentials path certbot baked into
        # renewal/<domain>.conf at issue time, which is written relative to
        # the issuing CWD and goes stale after a data-dir/CWD move.
        self._answer_through_plugin(
            cmd, process_env, artifacts,
            strategy=DNSStrategyFactory.get_strategy(dns_provider),
            provider=dns_provider, dns_config=dns_config, domain=domain,
            san_domains=san_domains, settings=settings,
            challenge_type=challenge_type, domain_alias=domain_alias)
        logger.info(f"Prepared DNS environment for renewal of {domain} with {dns_provider}")
        return challenge_type

    def _reconcile_without_renewal(self, domain, domain_dir, metadata):
        """certbot said "not yet due". Make sure what we serve still agrees.

        This is the branch that made a half-finished publish permanent: it
        returns before the copy the renewed path makes, so nothing retried it
        and every nightly run booked the domain as `skipped_not_due` while
        the served files disagreed with certbot's.

        Returns the result dict `renew_certificate` returns unchanged.
        """
        live_dir = lineage_live_dir(domain_dir, domain)
        # A first-import issuance may have finished before its publication or metadata save failed.
        if metadata.get('imported_at') and all((live_dir / name).is_file() for name in CERTIFICATE_FILES):
            return self._publish_renewed_certificate(domain, domain_dir, metadata)
        # Before returning: does the flat copy still agree with
        # live/? This branch is where a half-finished publish
        # became permanent — it returns before the copy below, so
        # nothing ever retried it and the daily run kept booking
        # the domain as skipped_not_due. Reconciling here is what
        # heals an instance that is already in that state; the
        # staged publish above is what stops it happening again.
        stale = self._stale_flat_files(lineage_live_dir(domain_dir, domain), domain_dir)
        if stale:
            logger.warning(
                "Certificate for %s did not need renewing, but its "
                "served copy disagreed with certbot's: %s. "
                "Republishing — this is the state where a new "
                "certificate can sit beside the previous private "
                "key.", domain, ", ".join(stale))
            try:
                self._publish_flat_files(lineage_live_dir(domain_dir, domain), domain_dir)
            except Exception as republish_error:
                logger.error(
                    "Could not republish the served copy for %s: %s",
                    domain, republish_error)
                raise RuntimeError(
                    f"{domain} is serving files that do not match "
                    f"its certificate and they could not be "
                    f"repaired: {republish_error}") from republish_error
        # Reconcile the external copy too. _store_in_backend is
        # otherwise reached only from create and the renewed=True
        # branch, so a store that failed once (an expired Vault
        # token, a transient 5xx) was never retried: the local cert
        # was fresh but the backend stayed on the OLD generation, and
        # because get_certificate_info reads the backend copy when a
        # storage backend is configured, needs_renewal stayed True
        # forever, every run landed here, and the store was never
        # tried again. And when the reconcile above republished
        # the flat PEMs, the new generation reached /download and the
        # deploy hooks but not the backend or the PFX. Push here
        # when the external copy is behind — a prior store failed
        # (storage_warning persisted) or we just republished — so
        # downstream is not stranded on the old certificate.
        reconcile_warning = None
        if self.storage_manager and (stale or metadata.get('storage_warning')):
            cert_files = {
                name: (domain_dir / name).read_bytes()
                for name in CERTIFICATE_FILES
                if (domain_dir / name).exists()
            }
            reconcile_warning = self._store_in_backend(
                domain, cert_files, metadata)
            try:
                self._apply_storage_warning(metadata, reconcile_warning)
                self._save_metadata(domain, metadata)
            except Exception as e:
                logger.warning(
                    "Failed to persist storage state for %s: %s",
                    domain, e)
            if stale:
                # The served pair rotated a generation; rebuild the
                # PFX so Windows automation polling cert.pfx sees it.
                self._write_pfx(domain)
        self._invalidate_certificate_info_cache(domain)
        result = {
            'success': True,
            'renewed': False,
            'domain': domain,
            'dns_provider': metadata.get('dns_provider'),
            'repaired': stale or None,
            'message': 'Certificate not yet due for renewal',
        }
        if reconcile_warning:
            result['storage_warning'] = reconcile_warning
        return result


    _LINEAGE_SERVER = re.compile(r'^[ \t]*server[ \t]*=[ \t]*(\S+)[ \t]*$', re.M)

    def _record_ca_from_lineage(self, domain, domain_dir, metadata):
        """Fill ``ca_provider`` on a renewed certificate that never had one (#1383).

        A certificate issued before the field existed renews through
        ``certbot renew``, which does not pass through create_certificate, so
        nothing ever wrote it. The CA that just renewed it is the server in
        its own renewal configuration; it is recorded only when that server is
        a directory the registry pins. Never the default CA: a certificate may
        have come from another one, and a wrong CA saved is worse than none.
        """
        if metadata.get('ca_provider'):
            return
        try:
            text = renewal_conf(domain_dir, domain).read_text(encoding='utf-8')
        except OSError:
            return
        match = self._LINEAGE_SERVER.search(text)
        builder = self.ca_manager or CAManager(self.settings_manager)
        provider = builder.provider_for_directory(match.group(1)) if match else None
        if provider:
            metadata['ca_provider'] = provider
            # A staging directory with no provider of its own (Google's) is
            # recorded as the flag it has always been kept as, so a reissue
            # does not take the lineage for production.
            if builder.directory_is_staging(provider, match.group(1)):
                metadata.setdefault('staging', True)

    def _publish_renewed_certificate(self, domain, domain_dir, metadata):
        """A renewal happened: publish it, stamp it, store it, report it.

        Returns the result dict `renew_certificate` returns unchanged.
        """
        # Copy renewed certificates from the correct live directory
        src_dir = lineage_live_dir(domain_dir, domain)
        dest_dir = domain_dir

        cert_files = self._publish_flat_files(src_dir, dest_dir)

        # Stamp the renewal BEFORE storing, so the external copy
        # carries the same renewed_at as the local one; then persist
        # metadata once, with the resulting storage state (#423).
        metadata.pop('imported_at', None)
        metadata['renewed_at'] = utc_now_iso()
        self._record_ca_from_lineage(domain, domain_dir, metadata)
        # Persist when there is metadata to update OR a warning to record: a
        # domain with no metadata.json would otherwise lose the only signal
        # that its external copy is stale.
        storage_warning = self._commit_certificate(
            domain, cert_files, metadata, always_persist=False)

        logger.info(f"Certificate renewed successfully for {domain}")
        renew_result = {
            'success': True,
            'renewed': True,
            'domain': domain,
            'dns_provider': metadata.get('dns_provider'),
            'message': "Certificate renewed successfully"
        }
        if storage_warning:
            renew_result['storage_warning'] = storage_warning
        return renew_result

    # How much of stdout to keep when it is the only account of a failure: the
    # last lines are where certbot says what went wrong, the rest is progress.
    CERTBOT_STDOUT_TAIL_LINES = 20
    CERTBOT_DEBUG_LOG_BANNER = 'Saving debug log to '
    # What certbot prints, on stdout, before the CA's reason for each failed
    # identifier (certbot/_internal/auth_handler.py, _report_failed_authzrs).
    CERTBOT_CA_PROBLEMS_MARKER = 'The Certificate Authority reported these problems'
    # "Identifier:" since certbot 2.x; "Domain:" in the releases before it.
    _CA_PROBLEM_NAME = re.compile(r'^\s*(?:Identifier|Domain):\s*(\S.*?)\s*$')
    _CA_PROBLEM_DETAIL = re.compile(r'^\s*Detail:\s*(\S.*?)\s*$')

    @staticmethod
    def _certbot_silence(returncode):
        """What to say when certbot exited non-zero without saying why."""
        if isinstance(returncode, int) and returncode < 0:
            try:
                name = signal.Signals(-returncode).name
            except ValueError:
                name = f'signal {-returncode}'
            return f'certbot was killed by {name} before it reported an error'
        return f'certbot exited with code {returncode} without reporting an error'

    @classmethod
    def _ca_problems(cls, stdout):
        """The CA's reason for each identifier it refused, as "name: detail" lines.

        On a failed authorization certbot writes "Some challenges have failed."
        to stderr and the reason itself to stdout, through display_util.notify,
        which a non-interactive certbot sends to sys.stdout (certbot 5.8.0,
        main.py). The message was built from stderr alone, so it said "Some
        challenges have failed" and dropped "DNS problem: NXDOMAIN looking up TXT
        for _acme-challenge..." (#1427). Read only after certbot's own marker, so
        other stdout narration is never taken for a CA's answer.
        """
        from .utils import sanitize_certbot_stderr
        text = str(stdout or '')
        if cls.CERTBOT_CA_PROBLEMS_MARKER not in text:
            return ''
        problems, name = [], None
        for line in text.split(cls.CERTBOT_CA_PROBLEMS_MARKER, 1)[1].splitlines():
            found = cls._CA_PROBLEM_NAME.match(line)
            if found:
                name = found.group(1)
                continue
            found = cls._CA_PROBLEM_DETAIL.match(line)
            if found and name:
                # Redacted on its own, before the name goes in front of it: the
                # sanitiser's credential pattern is anchored at the start of a
                # line, and "name: dns_..._token = x" no longer starts with it.
                problem = f'{name}: {sanitize_certbot_stderr(found.group(1)).strip()}'
                if problem not in problems:
                    problems.append(problem)
                name = None
        return '\n'.join(problems)

    def _certbot_failure(self, prefix, domain, result, *, secrets=()):
        """The message for a certbot run that exited non-zero, logged and returned.

        One builder for create and renew (#666 S6), which had drifted apart: a
        certbot killed before writing anything (exit -9, empty stderr) read
        "Certificate creation failed: " on one and "Renewal failed: Certificate
        not found" on the other, and stdout was dropped on both.

        certbot-dns-azure and a few other plugins echo the offending
        credentials .ini line on parse failure, so everything certbot printed
        goes through sanitize_certbot_stderr, and *secrets* (the EAB pair on
        create) are masked, BEFORE the text is logged: the log outlives the
        request, gets shipped and ends up in support bundles (audit H3). The
        stderr wins when it says anything besides the debug-log banner;
        otherwise the exit code (or the signal that killed certbot), and the
        tail of stdout, which is where certbot narrates how far it got.
        """
        from .utils import sanitize_certbot_stderr
        # certbot writes a "Saving debug log to ..." banner to stderr before it
        # does anything. It is not an error: a certbot killed mid-run (the OOM
        # killer, exit -9) leaves only that, and that was the whole message.
        stderr = '\n'.join(
            line for line in str(result.stderr or '').splitlines()
            if not line.startswith(self.CERTBOT_DEBUG_LOG_BANNER))
        detail = sanitize_certbot_stderr(stderr).strip()
        if not detail:
            detail = self._certbot_silence(result.returncode)
            # The tail is cut BEFORE redaction, and by whole lines only: a cut
            # inside a line could leave "en = <secret>" where the redaction
            # pattern needs "_token = ". The sanitiser caps the length itself.
            tail = '\n'.join(str(result.stdout or '').splitlines()[-self.CERTBOT_STDOUT_TAIL_LINES:])
            tail = sanitize_certbot_stderr(tail).strip()
            if tail:
                detail += '. The last it printed:\n' + tail
        # The CA's own reason first, so the first line of the message (and the
        # list row, which shows 140 characters of it) says what went wrong.
        problems = self._ca_problems(result.stdout)
        if problems:
            detail = problems + '\n' + detail
        for secret in secrets:
            if secret:
                detail = detail.replace(secret, '***')
        # CR/LF removed from both values before they reach the log, so neither
        # the domain nor certbot's output can forge a second log line; the
        # line breaks of certbot's output become " | ". (repr alone did the
        # same, but CodeQL does not recognise it as a sanitiser.)
        logger.error("%s for %s: %s", prefix,
                     str(domain).replace('\r', '').replace('\n', ''),
                     detail.replace('\r', '').replace('\n', ' | '))
        return f'{prefix}: {detail}'

    def _renewal_failed(self, domain, result, metadata, challenge_type):
        """certbot exited non-zero. Raise what the operator needs to read.

        Always raises. It returns nothing, so a caller that forgets to let it
        propagate gets None rather than a plausible-looking result dict.
        """
        caa_domains = [domain] + list(metadata.get('san_domains') or [])
        raise RuntimeError(
            self._certbot_failure(RENEWAL_FAILED, domain, result)
            + self._caa_explanation(metadata.get('ca_provider'), caa_domains,
                                    challenge_type))


    def _renewal_ca_bundle(self, metadata):
        """Return the trust-bundle path certbot needs to talk to this
        certificate's CA at renewal, or None.

        Mirrors what ``build_certbot_command`` does at issuance for
        ``private_ca``: resolve the CA account the certificate was issued
        under and write its ``ca_cert`` to a temp file.

        A quarantined metadata.json (see _load_metadata) no longer carries
        ca_provider, so until the operator repairs it from the .corrupt-*
        copy the certificate renews without a bundle — the quarantine log
        line names the lost keys for exactly that reason.

        When the account is gone or has no bundle the attempt still goes
        ahead without one — honestly: against an endpoint whose
        certificate chains to the private root it will fail TLS
        verification, which is the pre-fix behaviour and what the error
        line says; against an endpoint with a publicly trusted
        certificate (a private ACME CA behind a public-cert front) it
        succeeds, which is why refusing here would be wrong.
        """
        if metadata.get('ca_provider') != 'private_ca' or self.ca_manager is None:
            return None
        account_id = metadata.get('ca_account_id')
        try:
            account_config, _ = self.ca_manager.get_ca_config('private_ca', account_id)
            bundle = self.ca_manager.create_ca_trust_bundle('private_ca', account_config)
        except Exception as e:
            logger.error(f"Renewal will run without the private CA trust bundle "
                         f"(private_ca/{account_id or 'default'}: {e}); it fails TLS "
                         f"verification unless the ACME endpoint presents a publicly "
                         f"trusted certificate")
            return None
        if not bundle:
            logger.error(f"Renewal will run without the private CA trust bundle: account "
                         f"private_ca/{account_id or 'default'} has no ca_cert; it fails TLS "
                         f"verification unless the ACME endpoint presents a publicly "
                         f"trusted certificate")
        return bundle

    def check_renewals(self):
        """Check and renew certificates that are about to expire.

        Returns a summary dict (checked / renewed / failed / skipped_disabled
        / skipped_invalid) so the outcome is observable rather than silent.
        A malformed domain entry used to be skipped with no signal (or only a
        debug-level one), so a typo in settings.json could quietly exclude a
        domain from renewal forever; every skip and failure is now counted
        and logged.

        The sweep runs under one correlation id, which every line it produces
        carries — including the deploy hooks it triggers, because the event
        bus hands the id across the thread boundary. Scheduled work had no
        identifier at all, so a renewal and its deploy were two unrelated sets
        of log lines and the only way to associate them was the clock, on a
        run where dozens of certificates renew inside the same minute.

        A wrapper rather than a `with` around the body: the body is long and
        already deeply nested, and `with` guarantees the release on every exit
        path — a leaked context would tag every later job on this scheduler
        thread with a stale sweep id, which is worse than no id at all.
        """
        with LogContext(request_id=new_correlation_id(),
                        operation='renewal_sweep'):
            return self._check_renewals()

    def _check_renewals(self):
        settings = self.settings_manager.load_settings()

        if not settings.get('auto_renew', True):
            logger.info("Automatic renewal is globally disabled; skipping renewal check")
            # `unmanaged` present but zero: the key is part of the summary
            # shape, and a caller that reads it must not have to know which
            # early return produced the dict. Nothing is reported here because
            # renewal was switched off deliberately — naming certificates the
            # sweep "did not consider" when it considered none would be noise.
            return {'checked': 0, 'renewed': 0, 'failed': 0,
                    'skipped_disabled': 0, 'skipped_invalid': 0,
                    'not_due': 0, 'skipped_not_due': 0, 'skipped_busy': 0,
                    'unmanaged': 0, 'reregistered': 0, 'ari_advanced': 0,
                    'ari_postponed': 0, 'early_forced': 0, 'early_deferred': 0,
                    'reissue_required': 0, 'auto_reissued': 0,
                    'auto_renew_disabled': True}

        # Migrate settings format if needed
        settings = self.settings_manager.migrate_domains_format(settings)

        domains = settings.get('domains', [])
        logger.info("Checking %d certificate(s) for renewal", len(domains))

        summary = {'checked': 0, 'renewed': 0, 'failed': 0,
                   'skipped_disabled': 0, 'skipped_invalid': 0,
                   # Left alone because CertMate's own rule says they are
                   # not due yet: on most nights, most certificates (#1459).
                   # `skipped_not_due` is narrower: a renewal CertMate asked
                   # for that certbot declined.
                   'not_due': 0, 'skipped_not_due': 0, 'skipped_busy': 0,
                   'unmanaged': 0, 'reregistered': 0,
                   # Renewals the CA's window brought forward, which the
                   # configured threshold would not have started tonight; and
                   # certificates the threshold would have renewed tonight that
                   # the window postpones (#393).
                   'ari_advanced': 0, 'ari_postponed': 0,
                   # Certificates with no key anywhere: only a reissue repairs
                   # them, so they are counted apart from failures (#966).
                   'reissue_required': 0,
                   # Renewals the operator's threshold brought ahead of the
                   # lifetime rule (#966, part 2, #393); and those held for the
                   # next sweep by the cap or because the certificate is younger
                   # than a week or a third of its lifetime.
                   'early_forced': 0, 'early_deferred': 0,
                   # Reissued by the sweep itself, opt-in (#966, step 4).
                   'auto_reissued': 0,
                   # Imported as external: no CA here can renew them, so they
                   # are counted apart from the certificates switched off.
                   'external': 0}
        # Every domain this sweep took a decision about, so the reconciliation
        # below can name the certificates it never reached. Collected rather
        # than re-derived from `domains`, because a malformed entry is skipped
        # here and must not read as "seen".
        considered = set()
        started = time.time()
        self._report_unfinished_sweep()
        self._mark_sweep_started(len(domains))

        for domain_entry in domains:
            # Reset per iteration: the outer except reads `domain` to publish
            # certificate_failed, and a leftover value from the previous entry
            # would attribute the failure to the wrong certificate.
            domain = None
            try:
                domain = entry_domain(domain_entry)
                if not domain:
                    logger.warning(f"Skipping domain entry that names no domain: {domain_entry!r}")
                    summary['skipped_invalid'] += 1
                    continue
                try:
                    _reject_path_escaping_domain(domain)
                except ValueError:
                    # The settings are validated when they are saved, but the sweep reads
                    # them and builds paths from the names, so it asks for itself.
                    logger.warning("Skipping a domain entry whose name is not a usable certificate name")
                    summary['skipped_invalid'] += 1
                    continue
                per_cert_auto_renew = entry_auto_renew(domain_entry)

                considered.add(domain)

                # External certificates are skipped before the opt-out: their
                # auto_renew is off as well, and counting them as switched off
                # would read as a choice someone could reverse.
                if entry_external(domain_entry) or self.is_external(domain, settings=settings):
                    summary['external'] += 1
                    continue

                # Per-certificate opt-out: skip when auto_renew is explicitly
                # disabled on this domain entry. The global auto_renew flag is
                # checked above; this is the per-cert override (issue #111).
                if not per_cert_auto_renew:
                    logger.info(f"Skipping renewal for {domain}: auto_renew disabled for this certificate")
                    summary['skipped_disabled'] += 1
                    continue

                # Pass the once-loaded settings into get_certificate_info so
                # the per-domain disk reload (which the request-scoped cache
                # cannot help with — this is a background job, no flask.g)
                # is avoided. For a 1000-domain renewal job that's 1000
                # redundant settings.json reads collapsed to one.
                # use_cache=False: this loop visits each domain exactly once
                # per run, so populating _certificate_info_cache would only
                # add a deepcopy-on-set with no possible read hit.
                summary['checked'] += 1
                if summary['checked'] % self.SWEEP_PROGRESS_EVERY == 0:
                    # Roughly where the sweep is, so a process that dies here
                    # leaves a record of how far it got. Every tenth, not
                    # every one: the marker must not cost the same order as
                    # the work it describes.
                    self._mark_sweep_progress(
                        summary['checked'], len(domains), started)
                self._renew_if_due(domain, settings, summary)

            except Exception as e:
                summary['failed'] += 1
                logger.error(f"Error checking renewal for domain entry {domain_entry}: {e}")
                # A failure while *checking* (unreadable metadata, bad entry)
                # is just as invisible to the operator as a failed renewal.
                if domain:
                    self._publish_failed_event(domain, e)

        if summary['skipped_invalid']:
            logger.warning(
                "Renewal check skipped %d malformed domain entr%s — fix "
                "settings.json so these domains are not silently excluded "
                "from renewal",
                summary['skipped_invalid'],
                'y' if summary['skipped_invalid'] == 1 else 'ies',
            )
        # A certificate in CertMate's own store that no settings entry names
        # was invisible to the loop above, which iterates settings and nothing
        # else. It was never invisible to the rest of the application: the
        # listing, discovery and the digest all take the union of settings and
        # the certificate directories, so the dashboard showed it, the digest
        # reported it expiring, and the sweep that is supposed to renew it
        # never mentioned it. That disagreement is what made #759 read as a
        # threshold bug — the log had no line for the domain at all.
        #
        # #789 made the sweep report them. #792 decided what to do with them,
        # and the answer is here: renew the ones that can say how they were
        # issued, report the rest.
        #
        # The union comes from collect_domain_sources, the one implementation
        # of "which certificates exist" (#670), so the sweep now answers that
        # question the same way the other three components do. The loop above
        # still walks settings directly, deliberately: it is what counts a
        # malformed entry as skipped_invalid, and the union silently drops
        # those — a typo must not become an absence.
        for domain in self._unregistered_on_disk(settings, considered):
            self._sweep_unregistered(domain, settings, summary)

        duration = time.time() - started
        summary['duration_seconds'] = round(duration, 2)
        summary['examined'] = (
            summary['checked'] + summary['skipped_disabled']
            + summary['skipped_invalid'] + summary['external'])
        self._mark_sweep_finished(summary, duration)
        logger.info(
            "Renewal check complete in %.1fs: %d checked, %d renewed, "
            "%d failed, %d disabled, %d external, %d invalid, %d not due yet, "
            "%d declined by certbot, %d busy, %d unmanaged, %d re-registered, %d need reissue, "
            "%d auto-reissued, %d early (forced), %d early deferred, "
            "%d brought forward by the CA, %d postponed by the CA",
            duration,
            summary['checked'], summary['renewed'], summary['failed'],
            summary['skipped_disabled'], summary['external'],
            summary['skipped_invalid'], summary['not_due'],
            summary['skipped_not_due'], summary['skipped_busy'],
            summary['unmanaged'], summary['reregistered'],
            summary['reissue_required'], summary['auto_reissued'],
            summary['early_forced'], summary['early_deferred'],
            summary['ari_advanced'], summary['ari_postponed'],
        )
        return summary

    #: Default for `early_renewals_per_sweep` (#966, part 2).
    EARLY_RENEWAL_DEFAULT_PER_SWEEP = 10

    def _served_validity(self, domain):
        """(notBefore, notAfter) of the served certificate as naive UTC, or None."""
        cert_dir = getattr(self, 'cert_dir', None)
        if cert_dir is None:
            return None
        try:
            with open(certificate_dir(cert_dir, domain) / 'cert.pem', 'rb') as f:
                cert = x509.load_pem_x509_certificate(f.read())
        except (OSError, ValueError):
            return None
        return (cert.not_valid_before_utc.replace(tzinfo=None),
                cert.not_valid_after_utc.replace(tzinfo=None))

    def _renewal_timing(self, domain, cert_info, settings, now=None):
        """Why the certificate is or is not due, for the sweep to act on and count (#393).

        The decision itself is `cert_info['needs_renewal']`, computed by renewal_policy in
        `get_certificate_info`; this says which rule made it, so the sweep can force a renewal
        that was decided by time, guard one the operator's threshold brought ahead of the
        lifetime rule (#966), and attribute one the CA's window moved. None when the served
        certificate cannot be read: nothing is forced then.
        """
        validity = self._served_validity(domain)
        if validity is None:
            return None
        not_before, not_after = validity
        now = now or utc_now()
        threshold = self._coerce_renewal_threshold_days(settings)
        instant, reason = renewal_policy.renews_at(
            not_before, not_after, threshold, cert_info.get('renewal_info'))
        planned, planned_reason = renewal_policy.renews_at(not_before, not_after, threshold)
        due = now >= instant
        advanced = due and reason == renewal_policy.REASON_ARI and now < planned
        return {
            'due': due,
            'advanced': advanced,
            'postponed': not due and now >= planned,
            'early': due and not advanced and renewal_policy.is_early(
                not_before, not_after, threshold, now),
            'planned_reason': planned_reason,
            'lifetime': renewal_policy.lifetime_seconds(not_before, not_after),
        }

    @classmethod
    def _early_renewal_cap(cls, settings):
        """How many early renewals one sweep may force, clamped to [1, 50]."""
        raw = (settings or {}).get('early_renewals_per_sweep',
                                   cls.EARLY_RENEWAL_DEFAULT_PER_SWEEP)
        try:
            return max(1, min(50, int(raw)))
        except (TypeError, ValueError):
            return cls.EARLY_RENEWAL_DEFAULT_PER_SWEEP

    def _may_force_early(self, domain, settings, summary, lifetime, now=None):
        """The two guards on a forced early renewal (#966, part 2).

        The cap counts attempts, not successes: it limits orders sent to the
        CA, and a refused order still counts against its limits. The age guard
        bounds the damage of a threshold at or above the certificate's
        lifetime, or of a miscomputed expiry: one renewal a week, not one a
        night against Let's Encrypt's five duplicate certificates a week. An
        unreadable age does not block a renewal that is due. The age is a week
        or a third of the lifetime, whichever is less (#393): a fixed week would
        never let a 160-hour certificate through.

        The age is measured at `now`, the instant the sweep decided on. Measured
        on the wall clock instead, it disagreed with the decision whenever the
        two differ, which is exactly what tests/test_ari_staging_e2e.py does to
        reach a CA's window: with 64-day certificates the threshold is ahead of
        the lifetime rule, the renewal is early, and a certificate due at the
        sweep's instant was measured as just issued and deferred.
        """
        if summary.get('early_forced', 0) >= self._early_renewal_cap(settings):
            logger.info("%s is due by the threshold, but this sweep already "
                        "forced its %d early renewals; it waits for the next.",
                        domain, self._early_renewal_cap(settings))
            return False
        age = self._certificate_age_seconds(domain, now)
        min_age = renewal_policy.early_min_age_seconds(lifetime)
        if age is not None and age < min_age:
            logger.info("%s is due by the threshold but was issued less than "
                        "%.1f days ago; not forcing a renewal.", domain, min_age / 86400)
            return False
        return True

    def _certificate_age_seconds(self, domain, now=None):
        """Seconds from the served certificate's notBefore to `now`, or None."""
        try:
            with open(certificate_dir(self.cert_dir, domain) / 'cert.pem', 'rb') as f:
                cert = x509.load_pem_x509_certificate(f.read())
        except (OSError, ValueError):
            return None
        now = now or utc_now()
        return int((now - cert.not_valid_before_utc.replace(tzinfo=None)).total_seconds())

    #: Default for `auto_reissue_keyless_per_sweep` (#966, step 4).
    AUTO_REISSUE_DEFAULT_PER_SWEEP = 5

    @classmethod
    def _auto_reissue_cap(cls, settings):
        """How many keyless certificates one sweep may reissue, clamped.

        [1, 50]: a typo must mean neither "reissue everything tonight" nor
        "never", and an unparseable value falls back to the default.
        """
        raw = (settings or {}).get('auto_reissue_keyless_per_sweep',
                                   cls.AUTO_REISSUE_DEFAULT_PER_SWEEP)
        try:
            return max(1, min(50, int(raw)))
        except (TypeError, ValueError):
            return cls.AUTO_REISSUE_DEFAULT_PER_SWEEP

    def _auto_reissue(self, domain, settings, summary):
        """Reissue a certificate that lost its key, when the operator opted in.

        Off by default (#966): a reissue changes the key, and after a
        share-safe restore of N certificates a silent reissue is N orders in
        one night. With `auto_reissue_keyless: true` the sweep does it itself,
        at most `_auto_reissue_cap` per sweep; the rest keep their
        reissue_required state until the next one. A success leaves a
        renewal's traces: the audit record and `certificate_renewed`, so
        deploy hooks ship the new key and certificate.

        Returns True when the certificate was reissued.
        """
        if not (settings or {}).get('auto_reissue_keyless', False):
            return False
        if summary.get('auto_reissued', 0) >= self._auto_reissue_cap(settings):
            return False
        try:
            self._reissue_from_metadata(domain)
        except (RuntimeError, ValueError, OSError) as e:
            # What a reissue raises when it does not happen: certbot's refusal
            # and a busy domain (RuntimeError and its subclasses), a
            # configuration it cannot use (ValueError), a file it cannot write
            # (OSError). Anything else is a defect and surfaces through the
            # sweep's own handler instead of reading as "reissue failed".
            logger.warning("Automatic reissue of %s failed: %s", domain, e)
            return False
        summary['auto_reissued'] = summary.get('auto_reissued', 0) + 1
        logger.info("Reissued %s, which had no private key left "
                    "(auto_reissue_keyless)", domain)
        self._audit_scheduled_renew(domain, 'success',
                                    details={'auto_reissue_keyless': True})
        self._publish_renewed_event(domain)
        return True

    def _reissue_from_metadata(self, domain):
        """Reissue *domain* with the configuration its metadata records.

        The same inputs Edit & Reissue would send unchanged: CA, DNS provider
        and account, alias, SANs, challenge. A share-safe backup keeps
        metadata.json (it is not key material), so this is available right
        after the restore that made it necessary.
        """
        metadata = self._load_metadata(domain)
        pending = metadata.get('pending_reissue')
        if isinstance(pending, dict):
            # This reissue reaches the CA: the edit waiting for one goes with it.
            return self._renew_with_pending_reissue(domain, pending)
        email = metadata.get('email') or self.settings_manager.load_settings().get('email')
        return self.create_certificate(
            domain=domain,
            email=email,
            dns_provider=metadata.get('dns_provider'),
            account_id=metadata.get('account_id'),
            ca_provider=metadata.get('ca_provider'),
            ca_account_id=metadata.get('ca_account_id'),
            domain_alias=metadata.get('domain_alias'),
            alias_dns_provider=metadata.get('alias_dns_provider'),
            challenge_type=metadata.get('challenge_type'),
            san_domains=metadata.get('san_domains') or None,
            replace=True,
            pending_reissue={},
        )

    def _renew_if_due(self, domain, settings, summary):
        """Renew one certificate if it is due, and account for the outcome.

        Extracted so the registered path and the disk-only path cannot drift:
        they are the same work, and this codebase's own history is a list of
        two copies of one operation growing apart (create/renew, #423, #666).
        Everything a renewal owes the operator happens here — the counters, the
        duration metric, the attributed audit record, and the events that reach
        their notification channels — so a caller cannot get half of it.

        Returns True when a certificate was actually renewed, which is the
        signal the disk-only path needs before it writes anything back to
        settings. `skipped_not_due` is not that: certbot said no.
        """
        cert_info = self.get_certificate_info(domain, settings=settings, use_cache=False)
        if not cert_info:
            return False
        # Ask the CA first, for every certificate (#393): its window may bring a renewal
        # forward or postpone it, and the decision below reads the record this writes. A CA
        # that does not answer leaves no window, and the threshold or lifetime rule decides.
        self._refresh_renewal_info(domain, cert_info, settings)
        cert_info = self.get_certificate_info(domain, settings=settings, use_cache=False)
        if not cert_info:
            return False
        # One clock for the decision: the ARI client's, which is the wall clock in production and
        # the one place a test can move time (tests/test_ari_staging_e2e.py moves it to the
        # instant staging's window names, and the renewal that follows is real).
        now = self._renewal_info_client().now()
        timing = self._renewal_timing(domain, cert_info, settings, now=now)
        if timing is None:
            # The served certificate cannot be read: the answer's own verdict (an unparseable
            # certificate is due), attempted unforced, as before.
            due = bool(cert_info.get('needs_renewal'))
        else:
            due = timing['due'] or cert_info.get('private_key_state') in ('missing', 'mismatched')
        if not due:
            summary['not_due'] += 1
            if timing and timing['postponed']:
                summary['ari_postponed'] += 1
                logger.info("%s would be due by %s, but its CA's renewal window says later; "
                            "renewing at %s.", domain, timing['planned_reason'],
                            cert_info.get('renews_at'))
            return False

        # CertMate decided, so certbot is told to renew: its own gate (2/3 of the lifetime in
        # 5.8, 30 days in 2.10, its own ARI reading) no longer takes part. A certificate due
        # only for a key problem is not: it repairs from the lineage unforced, and forcing
        # would ship a new key for nothing.
        force = bool(timing and timing['due'])
        ari_advanced = bool(timing and timing['advanced'])
        if ari_advanced:
            logger.info("%s is not due by the configured threshold, but its CA "
                        "says its renewal window has opened; renewing now.", domain)
        elif timing and timing['early']:
            if not self._may_force_early(domain, settings, summary, timing['lifetime'], now):
                summary['early_deferred'] += 1
                return False
            summary['early_forced'] += 1

        logger.info(f"Renewing certificate for {domain}")
        renew_started = time.time()
        try:
            # Forced whenever the decision was about time (#393); see above.
            res = self.renew_certificate(domain, force=force)
            # certbot can still report "not yet due" (renewed=False) on an
            # unforced run: a certificate due for a key problem rather than the
            # threshold, which the reconcile step repairs from the lineage.
            # That is NOT a renewal — don't count it, audit it, or fire deploy
            # hooks; it retries next run.
            if isinstance(res, dict) and res.get('renewed') is False:
                summary['skipped_not_due'] += 1
                logger.info(f"{domain} not yet due for renewal per certbot; will retry next run")
                return False
            summary['renewed'] += 1
            self.forget_renewal_failure(domain)
            if ari_advanced:
                # Counted after the renewal, not before the attempt: the
                # counter exists to attribute a renewal, so it must not report
                # one that failed or never happened.
                summary['ari_advanced'] += 1
            logger.info(f"Successfully renewed certificate for {domain}")
            self._record_renewal_metrics(
                domain, cert_info, True, time.time() - renew_started)
            self._audit_scheduled_renew(domain, 'success')
            # Fire deploy hooks for background renewals too (#329): the manual
            # path publishes this via the executor, the scheduler must publish
            # it itself.
            self._publish_renewed_event(domain)
            return True
        except ReissueRequired as e:
            if self._auto_reissue(domain, settings, summary):
                return True
            # A known state with a known remedy, not a failure of this sweep:
            # counted apart, and the notification says what to do. Audited as
            # a failure, because the renewal did not happen.
            summary['reissue_required'] += 1
            logger.warning("%s", e)
            self.record_renewal_failure(domain, e)
            self._audit_scheduled_renew(domain, 'failure', error=e)
            self._publish_failed_event(domain, e)
            return False
        except DomainOperationInProgress:
            # Not a failure — "try again in a minute". The lock is held by a
            # manual renewal, a reissue or the previous sweep still running,
            # and the next sweep will pick the domain up. Counting it as
            # failed drove a failure metric, an audit failure entry and a
            # certificate_failed notification, so an operator got paged for
            # a queue. Every request-facing caller already distinguishes it:
            # they answer 409.
            summary['skipped_busy'] += 1
            logger.info(
                "Skipping %s this sweep: an operation is already in "
                "progress. The next sweep will retry.", domain)
            return False
        except Exception as e:
            summary['failed'] += 1
            logger.error(f"Failed to renew certificate for {domain}: {e}")
            # Kept on the certificate (P37): nobody watched this one fail.
            self.record_renewal_failure(domain, e)
            self._record_renewal_metrics(
                domain, cert_info, False, time.time() - renew_started, error=e)
            self._audit_scheduled_renew(domain, 'failure', error=e)
            # Notify (#417): without this the operator's configured email/Slack
            # channels stay silent while the cert marches to expiry.
            self._publish_failed_event(domain, e)
            return False

    def _renewal_info_client(self):
        """The ARI client, built once and kept for its directory cache.

        One HTTP GET per CA per hour rather than one per certificate per
        sweep: a fifty-domain estate on one CA asks for the directory once.
        """
        client = getattr(self, '_ari_client', None)
        if client is None:
            from .ari import RenewalInfoClient
            client = RenewalInfoClient()
            self._ari_client = client
        return client

    def _acme_directory_url(self, cert_info):
        """The ACME directory this certificate was issued from, or None.

        Asked of `ca_manager` rather than mapped here, so a provider whose
        directory is regional or account-specific (DigiCert's mPKI, a private
        CA) resolves the same way it does at issuance.
        """
        if self.ca_manager is None:
            return None
        ca_provider = cert_info.get('ca_provider') or 'letsencrypt'
        account_config = None
        try:
            account_config, _ = self.ca_manager.get_ca_config(
                ca_provider, cert_info.get('account_id'))
        except ValueError:
            # Let's Encrypt needs no saved configuration — certbot's defaults
            # are the configuration — so an absent account is not an error
            # here any more than it is at issuance.
            account_config = None
        try:
            return self.ca_manager.get_acme_server_url(
                ca_provider,
                staging=ca_provider.endswith('_staging'),
                account_config=account_config)
        except ValueError:
            # The reason is deliberately not logged. `account_config` carries
            # the account's credentials — EAB keys among them — and it is an
            # argument to the call that raised, so anything derived from that
            # exception is one refactor away from being derived from them.
            # Today's messages name the provider and nothing else, which
            # CodeQL cannot see and which the next edit could change.
            #
            # Nothing is lost: an operator learns which CA has no usable
            # directory here, and *why* where they configure it — the
            # settings validation and issuance both report the full refusal.
            # Nor the provider name, and for a second reason: CodeQL's
            # clear-text-logging rule is field-insensitive on a dict, so
            # anything read out of `cert_info` is treated as the secrets that
            # dict also holds. `cert_service.py` met the same rule and took
            # the same way out. The certificate this line is about is named
            # by the sweep's own per-domain lines, which share this line's
            # correlation id — and a CA with no usable directory is a
            # configuration fact, identical for every certificate it issued,
            # that the settings page reports once instead of nightly.
            logger.info("Skipping ARI for this certificate: its CA has no "
                        "usable ACME directory")
            return None

    def _renew_with_profile(self, domain, domain_dir, metadata, cmd):
        """Ask for the profile the certificate was issued with, as preferred (#395).

        On the command line too, so a renewal configuration restored from an older backup, or
        written before the profile was softened, still follows the metadata. What the CA's
        directory says about the profile is recorded in `metadata`, which the renewal saves.
        """
        ok, profile = acme_profiles.validate_profile(metadata.get('acme_profile'))
        if not ok or not profile:
            return
        cmd.extend(['--preferred-profile', profile])
        acme_profiles.soften_renewal_conf(renewal_conf(domain_dir, domain))
        offered = self._profile_still_offered(domain, metadata.get('ca_provider'),
                                              metadata.get('ca_account_id'), profile)
        if offered is False:
            metadata['acme_profile_withdrawn_at'] = utc_now_iso()
        elif offered:
            metadata.pop('acme_profile_withdrawn_at', None)

    def _profile_still_offered(self, domain, ca_provider, ca_account_id, profile):
        """Warn when the CA no longer offers the profile a certificate was issued with (#395).

        The renewal asks for it as preferred, so the CA issues its default instead and the
        renewal succeeds: the certificate does not expire for want of a profile. That is a
        different kind of certificate (a 90-day one where a 45-day one was), so it is said here,
        and the caller records it in the metadata the renewal saves (`acme_profile_withdrawn_at`).
        Returns True (offered), False (withdrawn: warned), or None when the directory cannot be
        read, which is not evidence either way.
        """
        # Neither raises: _acme_directory_url answers None for a CA it cannot place, and the ARI
        # client answers None for a directory it could not fetch or parse (cached per CA).
        url = self._acme_directory_url({'ca_provider': ca_provider, 'account_id': ca_account_id})
        directory = self._renewal_info_client().directory(url) if url else None
        offered = acme_profiles.profile_offered(directory, profile)
        if offered is not False:
            return offered
        # Both pass the name check before they get here (no CR/LF); scrubbed anyway, because the
        # profile arrives from a request and the plain log formatter writes it as it is.
        logger.warning("%s was issued with the ACME profile %s, which its CA no longer offers; "
                       "the renewal asks for it as preferred and the CA will issue its default "
                       "profile instead.", scrub_log_value(domain), scrub_log_value(profile))
        return False

    def _refresh_renewal_info(self, domain, cert_info, settings, now=None):
        """Ask the CA for this certificate's renewal window and record the answer (#962, #393).

        Every absence is recorded as itself — ARI switched off (nothing recorded, and the record
        is not shown), no identifier, a CA that does not publish `renewalInfo`, a request that
        failed — and none of them is a window, so the threshold or lifetime rule decides. A CA
        that is down or wrong cannot push a certificate towards expiry: a window can postpone a
        renewal only down to the floor in renewal_policy, never past the window's end.

        `ari_enabled: false` in settings.json turns it off. It is on by default; it costs one
        unauthenticated GET per certificate per sweep. Returns the status recorded, or None.
        """
        if not settings.get('ari_enabled', True) or getattr(self, 'cert_dir', None) is None:
            return None
        from . import ari

        client = self._renewal_info_client()
        now = now or client.now()
        if cert_info.get('external'):
            # No CA here renews it, so there is no CA to ask about it.
            self._record_renewal_info(domain, ari.observation(None, ari.STATUS_EXTERNAL, None, now))
            return ari.STATUS_EXTERNAL
        try:
            raw = (certificate_dir(self.cert_dir, domain) / 'cert.pem').read_bytes()
            cert_id = ari.certificate_id(x509.load_pem_x509_certificate(raw))
        except (OSError, ValueError) as e:
            # A self-signed certificate with no Authority Key Identifier
            # cannot be named in ARI at all; so can an unreadable file.
            logger.info("Cannot build an ARI identifier for %s: %s", domain, e)
            status = ari.STATUS_IMPORTED if cert_info.get('imported_at') else ari.STATUS_NO_IDENTIFIER
            self._record_renewal_info(domain, ari.observation(None, status, None, now))
            return status
        if cert_info.get('imported_at'):
            self._record_renewal_info(domain, ari.observation(cert_id, ari.STATUS_IMPORTED, None, now))
            return ari.STATUS_IMPORTED
        directory_url = self._acme_directory_url(cert_info)
        if not directory_url:
            # No usable ACME directory is, from here, a CA that publishes no
            # window — which is what the operator is told, not "unavailable",
            # because no sweep will ever get a different answer.
            self._record_renewal_info(domain, ari.observation(
                cert_id, ari.STATUS_UNSUPPORTED, None, now))
            return ari.STATUS_UNSUPPORTED
        status, payload = client.lookup(directory_url, cert_id)
        self._record_renewal_info(domain, ari.observation(cert_id, status, payload, now))
        return status

    def _record_renewal_info(self, domain, record):
        """Keep what the CA said about this certificate, beside it (#962).

        A file of its own, not a key in metadata.json: the sweep reaches here
        without the domain lock, and metadata.json records key custody — a
        write that raced a reissue could put back the record the reissue had
        just replaced. This file has one writer, the sweep, and nothing reads
        it to make a decision; it only answers "what did the CA say".

        A failed write is logged and swallowed. It is an observation, and
        failing to keep it must not become a failed renewal check.
        """
        try:
            self._atomic_json_write(
                certificate_dir(self.cert_dir, domain) / RENEWAL_INFO_FILE, record)
        except OSError as e:
            # The class name only: an OSError's text repeats the path, and
            # nothing here is worth a traceback in a nightly log.
            logger.info("Could not record the ARI answer for %s: %s",
                        domain, e.__class__.__name__)
            return
        self._invalidate_certificate_info_cache(domain)

    def record_renewal_failure(self, domain, error):
        """Keep the renewal that just failed beside the certificate (P37).

        With the hint the renewal job gives for the same error
        (`failure_hints.renewal_failure`), so the dashboard says after a
        reload, and for the sweep's failures, what the job's toast said.
        Tied to the certificate it was about by its fingerprint.

        Never raises: the renewal's own error is what the caller is owed, and
        losing this record only loses the marker. The sweep calls this from
        the arm that counts, audits and notifies a failure; a defect in what
        is only a display record must not end the sweep for every certificate
        after this one (the reasoning of `_renewal_info_for`), hence the
        AttributeError and TypeError beside the I/O errors.
        """
        try:
            directory = certificate_dir(self.cert_dir, domain)
            message = str(error)
            record = {
                'attempted_at': renewal_policy.stamp(utc_now()),
                'outcome': 'failed',
                'error': message[:_RENEWAL_ERROR_KEPT],
                'hint': renewal_failure(message, self._renewal_challenge_type(domain))['hint'],
                'ca_failure': ca_failure(message),
                'cert_sha256': _held_fingerprint(directory / 'cert.pem'),
            }
            self._atomic_json_write(directory / LAST_RENEWAL_ATTEMPT_FILE, record)
            self._invalidate_certificate_info_cache(domain)
        except (OSError, ValueError, TypeError, AttributeError) as e:
            logger.warning("Could not record the failed renewal of %s: %s",
                           domain, e.__class__.__name__)

    def _renewal_challenge_type(self, domain):
        """The challenge the certificate was issued with, else the instance
        default: what the hint falls back on when certbot's message names
        none (the same rule the API's renewal job uses)."""
        challenge = (self._load_metadata(domain) or {}).get('challenge_type')
        if isinstance(challenge, str) and challenge:
            return challenge
        return (self.settings_manager.load_settings() or {}).get('challenge_type', 'dns-01')

    def forget_renewal_failure(self, domain):
        """A renewal happened: the failure before it is no longer the news.
        Never raises, for the reason `record_renewal_failure` gives. With no
        record there is nothing to forget, and the cached answer stands."""
        try:
            (certificate_dir(self.cert_dir, domain) / LAST_RENEWAL_ATTEMPT_FILE).unlink()
            self._invalidate_certificate_info_cache(domain)
        except FileNotFoundError:
            return
        except (OSError, ValueError, TypeError, AttributeError) as e:
            logger.warning("Could not clear the failed renewal of %s: %s",
                           domain, e.__class__.__name__)

    def _last_renewal_attempt_for(self, domain, cert):
        """The failed renewal kept for *cert*, or None.

        None when the record is about another certificate: a reissue or an
        upload replaced the one that failed to renew. Never raises, for the
        reason `_renewal_info_for` gives: this runs inside
        `_parse_certificate_info`'s try.
        """
        cert_dir = getattr(self, 'cert_dir', None)
        if cert_dir is None:
            return None
        # Only a file inside cert_dir: the name comes from the certificate
        # listing, but this read must not trust that (CodeQL py/path-injection).
        path = os.path.realpath(certificate_dir(cert_dir, domain) / LAST_RENEWAL_ATTEMPT_FILE)
        if not path.startswith(os.path.realpath(cert_dir) + os.sep):
            return None
        try:
            with open(path, encoding='utf-8') as handle:
                record = json.load(handle)
        except (OSError, ValueError):
            return None
        if not isinstance(record, dict):
            return None
        if record.get('cert_sha256') != cert.fingerprint(hashes.SHA256()).hex():
            return None
        attempt = {key: record.get(key) for key in LAST_RENEWAL_ATTEMPT_FIELDS}
        # Classified from the whole error when it was recorded (the record keeps
        # only its first 2000 characters); a record from before the field is
        # classified from what it kept.
        attempt['ca_failure'] = (record['ca_failure'] if 'ca_failure' in record
                                 else ca_failure(attempt.get('error')))
        return attempt

    def _renewal_info_for(self, domain, cert, settings):
        """The recorded ARI answer for *cert*, or None — never fetched here.

        Read from the file the sweep keeps and nothing else: this runs for
        every row of every listing, and asking the CA from here would turn
        each dashboard load into one request per certificate.

        None when the record belongs to another certificate. A renewal
        changes the serial, so the window on file is the predecessor's until
        the next sweep asks again — and a window shown against the wrong
        certificate is worse than no window.

        Never raises, and not only by care in the body: this runs inside
        `_parse_certificate_info`'s try, whose except branch reports the
        certificate as unparseable with `needs_renewal: True`. A defect in
        what is only a display field must not become a renewal.
        """
        try:
            return self._read_renewal_info(domain, cert, settings)
        except Exception as e:  # noqa: BLE001 — see the docstring
            logger.warning("Could not read the recorded ARI answer for %s: %s",
                           domain, e.__class__.__name__)
            return None

    def _read_renewal_info(self, domain, cert, settings):
        if not settings.get('ari_enabled', True):
            # The same shape as every other answer, so a client does not have
            # to know which branch produced it.
            return {**dict.fromkeys(RENEWAL_INFO_FIELDS), 'status': 'disabled'}
        cert_dir = getattr(self, 'cert_dir', None)
        if cert_dir is None:
            return None
        try:
            with open(certificate_dir(cert_dir, domain) / RENEWAL_INFO_FILE,
                      encoding='utf-8') as handle:
                record = json.load(handle)
        except (OSError, ValueError):
            return None
        if not isinstance(record, dict):
            return None
        from .ari import certificate_id, explanation_url

        try:
            current = certificate_id(cert)
        except ValueError:
            current = None
        if record.get('cert_id') != current:
            return None
        shown = {key: record.get(key) for key in RENEWAL_INFO_FIELDS}
        # Filtered again on the way out, not only when the sweep wrote it: the
        # file can also arrive from a restored backup, and every API client —
        # not only the dashboard, which checks too — may render it as a link.
        shown['explanation_url'] = explanation_url(
            {'explanationURL': shown['explanation_url']})
        return shown

    def _sweep_unregistered(self, domain, settings, summary):
        """A certificate on disk that no settings entry names (#792).

        Renewed when it can say how it was issued and that answer still holds;
        reported otherwise. The guard is not a second copy of the renewal
        path's requirements — it asks the same resolver the renewal will ask,
        so the two cannot disagree about what "renewable" means.

        On success the domain is written back to settings. Without that the
        warning below returns every night for the life of the certificate, and
        a warning that repeats forever is one an operator learns to scroll
        past — which is how #759 stayed invisible long enough to be reported
        as something else. After this, the warning only ever names
        certificates the sweep genuinely could not take on.
        """
        metadata = self._load_metadata(domain)
        if self.is_external(domain, metadata=metadata, settings=settings):
            # No CA here can renew it, so it is neither renewed nor reported
            # as unmanaged. It is not written back to settings either: the
            # re-registration below writes auto_renew on.
            summary['external'] += 1
            return
        if metadata.get('imported_at') and metadata.get('auto_renew') is False:
            summary['skipped_disabled'] += 1
            return
        renewable, reason = self._unregistered_is_renewable(domain, settings)
        if not renewable:
            summary['unmanaged'] += 1
            logger.warning(
                "Certificate %r exists on disk but no settings entry names it, "
                "and it cannot be renewed on its own: %s. Re-register it with "
                "the 'Add Domain' flow or POST /api/settings.", domain, reason)
            return

        logger.info(
            "Certificate %r exists on disk with no settings entry; its "
            "metadata names how it was issued, so this sweep takes it on.",
            domain)
        summary['checked'] += 1
        if self._renew_if_due(domain, settings, summary):
            self._reregister_domain(domain, summary)

    def _unregistered_is_renewable(self, domain, settings):
        """Can a disk-only certificate be renewed from what it carries?

        Returns ``(True, None)`` or ``(False, reason)`` — the reason goes in
        front of an operator, so it names the missing thing rather than saying
        no.
        """
        metadata = self._load_metadata(domain)
        if not metadata:
            return False, 'it has no readable metadata.json'

        challenge_type = metadata.get('challenge_type', 'dns-01')
        if challenge_type == 'prevalidated':
            if metadata.get('ca_provider') != 'sectigo':
                return False, 'prevalidated ACME renewal is available only for Sectigo'
            return True, None
        if challenge_type == 'http-01':
            # No per-domain credential to check: the webroot is instance-level
            # and the renewal needs nothing this instance does not already have.
            return True, None

        dns_provider = metadata.get('dns_provider')
        if not dns_provider:
            return False, 'its metadata.json does not name a DNS provider'

        # The same call renew_certificate makes. Asking it here means the
        # guard cannot drift from the requirement it is guarding.
        try:
            dns_config, _ = self.dns_manager.get_dns_provider_account_config(
                dns_provider, metadata.get('account_id'), settings)
        except Exception as e:                       # pragma: no cover - defensive
            return False, f'its DNS provider {dns_provider!r} could not be resolved ({e})'
        if not dns_config:
            account = metadata.get('account_id') or 'default'
            return False, (f'its DNS provider {dns_provider!r} (account '
                           f'{account!r}) is not configured on this instance')
        return True, None

    def _reregister_domain(self, domain, summary):
        """Put a renewed disk-only certificate back in settings.

        Through the mutator form, on the fresh on-disk list, so a registration
        or deletion that landed while the sweep was running is not lost — the
        lesson `set_auto_renew` records. Never raises: the certificate has
        already been renewed, and losing the bookkeeping again is a smaller
        failure than reporting a successful renewal as a failed one.
        """
        def _add(stored):
            self.settings_manager.migrate_domains_format(stored)
            entries = stored.get('domains', [])
            for entry in entries:
                if isinstance(entry, dict) and entry.get('domain') == domain:
                    return
            metadata = self._load_metadata(domain) or {}
            entry = {'domain': domain, 'auto_renew': True}
            for key in ('dns_provider', 'account_id', 'ca_provider'):
                if metadata.get(key):
                    entry[key] = metadata[key]
            stored['domains'] = entries + [entry]

        try:
            if not self.settings_manager.update(_add, reason='sweep_reregistered'):
                raise RuntimeError('Renewal registration was not saved')
            # A save can succeed and still not keep the entry: the save drops
            # one whose name it does not accept, and answers True. Counting
            # that as re-registered is a false success, repeated after every
            # renewal; so the entry is looked for where it was written.
            stored = self.settings_manager.load_settings().get('domains') or []
            if not any(entry_domain(entry) == domain for entry in stored):
                raise RuntimeError('The saved settings do not keep the entry')
        except Exception as e:
            logger.error(
                "Renewed %r but could not re-register it in settings (%s); it "
                "will be taken on again next sweep", domain, e)
            return
        summary['reregistered'] = summary.get('reregistered', 0) + 1
        self._audit_scheduled_renew(domain, 'success')
        logger.warning(
            "Certificate %r was renewed and re-registered in settings: it was "
            "on disk with no entry naming it, and its metadata said how it had "
            "been issued.", domain)

    def _unregistered_on_disk(self, settings, considered):
        """Certificates on disk that no settings entry names, sorted.

        The union comes from `collect_domain_sources`, the one implementation
        of "which certificates exist" (#670) — the same answer the listing, the
        digest and discovery use, which is the point of #792.

        Read-only and failure-tolerant: an unreadable certificate directory
        must not turn a completed renewal sweep into a failed one. Losing this
        reconciliation is bad; losing the sweep that renewed everything else,
        after it has already done the work, is worse.
        """
        try:
            sources = collect_domain_sources(settings, self.cert_dir)
        except OSError as e:
            logger.warning(
                "Could not enumerate certificate directories to check for "
                "unmanaged certificates: %s", e)
            return []
        return [source.domain for source in sources.values()
                if source.only_on_disk and source.domain not in considered]

    # ------------------------------------------------------------------
    # Renewal sweep progress
    # ------------------------------------------------------------------
    #
    # The sweep counted what it did and logged the counts, and that was the
    # whole of its self-knowledge: no duration, nothing exported, and no way to
    # tell "finished, with nothing due" from "died half way through". An
    # instance whose sweep is taking longer every night — and will eventually
    # stop finishing between runs — looked exactly like one that was fine,
    # right up until certificates stopped renewing.
    #
    # Two artefacts fix that, and neither needs a capacity number to be chosen
    # in advance. A small marker file records that a sweep is in progress and
    # how far it has got, so the NEXT sweep can say the previous one did not
    # finish and where it stopped. Four gauges make the same thing a graph.
    #
    # What this deliberately does not do is resume from where the last one
    # stopped. Renewal is idempotent and ordered by settings.json, so a rerun
    # from the start re-examines cheap not-due entries rather than losing work;
    # reordering the sweep to resume would be a behaviour change for a problem
    # nobody has reported yet. Recording the stopping point is what makes that
    # decision possible later, with evidence.

    SWEEP_PROGRESS_EVERY = 10

    def _sweep_marker_path(self) -> Path:
        return self.cert_dir.parent / 'data' / 'renewal_sweep.json'

    def _report_unfinished_sweep(self) -> None:
        """Say so if the previous sweep never reached the end.

        Called at the start of a sweep, because that is the first moment
        anyone is in a position to notice: the process that failed to finish
        is by definition not around to report it.
        """
        marker = self._sweep_marker_path()
        try:
            if not marker.exists():
                return
            previous = json.loads(marker.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            return
        if not isinstance(previous, dict) or previous.get('finished'):
            return

        started_at = previous.get('started_at')
        ago = ('%.0f minutes' % ((time.time() - started_at) / 60)
               if isinstance(started_at, (int, float)) else 'an unknown time')
        logger.warning(
            "The previous renewal sweep did not finish. It started %s ago and "
            "had examined %s of %s certificate(s). Either the process was "
            "stopped mid-sweep, or the sweep is taking longer than the "
            "interval between runs — which ends with certificates not being "
            "renewed. certmate_renewal_sweep_duration_seconds is the number "
            "to watch.",
            ago, previous.get('examined', '?'), previous.get('total', '?'))
        self._safe_metric(lambda c: c.record_renewal_sweep_unfinished())

    def _mark_sweep_started(self, total: int) -> None:
        self._write_sweep_marker(
            {'started_at': time.time(), 'total': total, 'examined': 0,
             'finished': False})

    def _mark_sweep_progress(self, examined: int, total: int,
                             started_at: float) -> None:
        """Update the marker every SWEEP_PROGRESS_EVERY certificates.

        Not on every one: the point is to know roughly where a stopped sweep
        got to, and a write per certificate would put the marker's cost in the
        same order as the work it is describing.
        """
        self._write_sweep_marker(
            {'started_at': started_at, 'total': total, 'examined': examined,
             'finished': False})

    def _mark_sweep_finished(self, summary: dict, duration: float) -> None:
        completed_at = time.time()
        self._write_sweep_marker({
            'started_at': completed_at - duration,
            'completed_at': completed_at,
            'total': summary.get('examined', 0),
            'examined': summary.get('examined', 0),
            'duration_seconds': round(duration, 2),
            'finished': True,
        })
        self._safe_metric(lambda c: c.record_renewal_sweep(
            summary.get('examined', 0), duration, completed_at))

    def _write_sweep_marker(self, record: dict) -> None:
        """Never raises. A telemetry file that cannot be written must not stop
        certificates from renewing — which is the one thing this is for."""
        marker = self._sweep_marker_path()
        try:
            marker.parent.mkdir(parents=True, exist_ok=True)
            self._atomic_json_write(marker, record)
        except Exception as e:
            logger.debug("Could not write the renewal sweep marker: %s", e)

    @staticmethod
    def _safe_metric(emit) -> None:
        try:
            from .metrics import metrics_collector
            emit(metrics_collector)
        except Exception:  # pragma: no cover - defensive
            logger.debug("Could not record a renewal sweep metric")



    def _get_dns_config(self, dns_provider, account_id):
        """Get DNS provider account config"""
        return self.dns_manager.get_dns_provider_account_config(dns_provider, account_id)

    def create_missing_metadata(self):
        """Create metadata files for existing certificates that don't have them"""
        cert_dir = self.cert_dir
        settings = self.settings_manager.load_settings()
        
        created_count = 0
        
        for domain_dir in cert_dir.iterdir():
            if not domain_dir.is_dir():
                continue
                
            domain = domain_dir.name
            metadata_file = domain_dir / 'metadata.json'
            
            if metadata_file.exists():
                continue  # Skip if metadata already exists
                
            cert_file = domain_dir / 'cert.pem'
            if not cert_file.exists():
                continue  # Skip if no certificate exists
            
            # Infer DNS provider based on domain patterns and current settings
            dns_provider = self._infer_dns_provider(domain, settings)

            # The issuer CN is inspectable on disk, so staging does not have
            # to be assumed: Let's Encrypt staging issuers carry "(STAGING)"
            # (current) or "Fake LE" (historical) markers.
            staging = False
            try:
                from cryptography import x509
                cert = x509.load_pem_x509_certificate(cert_file.read_bytes())
                issuer = cert.issuer.rfc4514_string().lower()
                staging = 'staging' in issuer or 'fake le' in issuer
            except Exception as e:
                logger.debug(f"Could not inspect issuer for {domain}, assuming production: {e}")

            metadata = {
                'domain': domain,
                'dns_provider': dns_provider,
                'created_at': 'unknown',  # We don't know the exact creation time
                'email': settings.get('email', 'unknown'),
                'staging': staging,
                'ca_provider': 'letsencrypt_staging' if staging else None,
                'account_id': None,
                'inferred': True  # Mark as inferred for debugging
            }
            
            if self._save_metadata(domain, metadata):
                logger.info(f"Created metadata for {domain} with inferred DNS provider: {dns_provider}")
                created_count += 1
            else:
                logger.error(f"Failed to create metadata for {domain}")
        
        logger.info(f"Created metadata files for {created_count} certificates")
        return created_count
    
    def set_auto_renew(self, domain: str, enabled: bool) -> bool:
        """Enable or disable automatic renewal for a single domain (issue #111).

        Returns True if the domain was found in settings and updated, False
        when absent. Save failures raise. Legacy string-form entries are upgraded
        to dict form so the flag can be persisted.
        """
        # Flip the flag as a read-modify-write on the FRESH on-disk list, under
        # the lock. The previous shape — load_settings() (a request-cache hit)
        # then atomic_update({'domains': whole_list}) — replaced 'domains'
        # wholesale from a possibly-stale snapshot: any concurrent registration
        # or deletion that landed after the cache was primed was silently
        # dropped. atomic_update guards the WRITE but not the staleness of the
        # list it is handed. The mutator sees the current list and touches only
        # this domain's entry, and raises _DomainNotInSettings when the domain
        # is absent so nothing is persisted (preserving the old "return False,
        # no write" behaviour rather than saving the migration for a no-op).
        class _DomainNotInSettings(Exception):
            pass

        # Turning it on for an external certificate would promise a renewal no
        # CA here can make. Turning it off is what it already is.
        if enabled:
            self.refuse_external(domain)

        def _flip(s):
            self.settings_manager.migrate_domains_format(s)
            new_domains = []
            found = False
            for entry in s.get('domains', []):
                if isinstance(entry, dict) and entry.get('domain') == domain:
                    entry = {**entry, 'auto_renew': bool(enabled)}
                    found = True
                new_domains.append(entry)
            if not found:
                raise _DomainNotInSettings
            s['domains'] = new_domains

        metadata = self._load_metadata(domain)
        # Only imports have a recovery copy protected by the issuance lock.
        lock = self.domain_lock(domain) if metadata.get('imported_at') else nullcontext()
        try:
            with lock:
                if not self.settings_manager.update(_flip, reason='set_auto_renew'):
                    raise RuntimeError('Failed to save auto-renew setting')
                metadata = self._load_metadata(domain)
                if metadata.get('imported_at') and 'auto_renew' in metadata:
                    metadata['auto_renew'] = bool(enabled)
                    self.write_metadata(domain, metadata)
        except _DomainNotInSettings:
            return False
        logger.info(f"auto_renew set to {bool(enabled)} for {domain}")
        return True

    def delete_certificate(self, domain: str) -> bool:
        """Delete a certificate directory, blocking if a create/renew is in progress.

        Also deletes the copy held by the configured storage backend (#419).
        Without that, `DELETE /api/certificates/<domain>` returned 200 and the
        UI showed the certificate gone while the full PEM bundle — private key
        included — stayed in Vault / AWS / Azure Key Vault / Infisical
        indefinitely, and a later storage migration or restore resurrected it.
        An explicit user-initiated deletion must destroy the key material
        everywhere CertMate put it.
        """
        _reject_path_escaping_domain(domain)
        domain_lock = self._get_domain_lock(domain)
        # Acquire lock to ensure no create/renew is in progress (non-blocking)
        if not domain_lock.acquire(blocking=False):
            raise RuntimeError(f"Cannot delete certificate for {domain}: an operation is currently in progress")
        try:
            import shutil
            domain_dir = certificate_dir(self.cert_dir, domain)
            local_deleted = False
            if domain_dir.exists():
                shutil.rmtree(domain_dir)
                logger.info(f"Certificate deleted for {domain}")
                self._invalidate_certificate_info_cache(domain)
                local_deleted = True

            remote_deleted = self._delete_from_storage_backend(domain)
            # A certificate that exists ONLY in the remote backend (local dir
            # already gone, e.g. after a partial restore) still counts as
            # deleted — reporting 404 there would leave the key unreachable
            # AND undeletable through the API.
            return local_deleted or remote_deleted
        finally:
            domain_lock.release()

    def _delete_from_storage_backend(self, domain: str) -> bool:
        """Remove the domain's bundle from the external storage backend.

        Returns True only when the backend confirms a deletion. Never raises:
        a backend outage must not turn a successful local deletion into a 500,
        but it MUST be loud — an operator who believes a key was destroyed and
        finds it in Vault later has been misled by us.
        """
        if not self.storage_manager:
            return False
        try:
            # The local filesystem backend points at the same directory the
            # rmtree above already removed; calling it again is a no-op that
            # only muddies the log.
            backend_name = self.storage_manager.get_backend_name()
            if backend_name in ('local_filesystem', 'local'):
                return False
        except Exception:  # pragma: no cover - defensive
            backend_name = 'unknown'
        try:
            deleted = self.storage_manager.delete_certificate(domain)
            if deleted:
                logger.info(
                    "Certificate for %s deleted from storage backend %s",
                    domain, backend_name,
                )
            else:
                logger.warning(
                    "Storage backend %s reported no certificate to delete for "
                    "%s — verify by hand that no private key remains there",
                    backend_name, domain,
                )
            return bool(deleted)
        except Exception as e:
            # Class name only — see _store_in_backend: backend errors can carry
            # credentials, and this line lands in the admin-readable log.
            logger.error(
                "Certificate for %s was deleted locally but the storage "
                "backend %s could not delete its copy (%s) — the private key "
                "may still be stored there; remove it manually",
                domain, backend_name, type(e).__name__,
            )
            logger.debug("Storage backend delete error for %s", domain, exc_info=True)
            return False

    def _infer_dns_provider(self, domain, settings):
        """Infer the DNS provider for a domain, preferring its explicit
        per-domain setting over the global default."""
        provider = self.settings_manager.get_domain_dns_provider(domain, settings)
        return provider or settings.get('dns_provider') or 'cloudflare'
