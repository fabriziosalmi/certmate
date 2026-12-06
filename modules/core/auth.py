"""
Authentication module for CertMate
Handles authentication decorators and security functions
Supports both API token and local username/password authentication
"""

import logging
import os
import re
import secrets
import hashlib
import hmac
import threading
import uuid
import time
from functools import wraps
from flask import jsonify, request
from datetime import datetime, timezone
from .structured_logging import scrub_log_value
from .utils import is_ip_identifier, utc_now

try:
    import bcrypt
    BCRYPT_AVAILABLE = True
except ImportError:
    BCRYPT_AVAILABLE = False

logger = logging.getLogger(__name__)

# The refusal of an address another user holds (#1466); the routes answer 409.
EMAIL_TAKEN = 'Email address already in use by another user'

ROLE_HIERARCHY = {'viewer': 0, 'operator': 1, 'admin': 2}

# Whether the `last_used_at` write has already complained this process.
_LAST_USED_WRITE_WARNED = False


def _warn_once_about_last_used(error):
    """One WARNING per process for a failed `last_used_at` write, then DEBUG.

    The handler that calls this said "never silent either — this swallow
    already hid one defect" and logged at DEBUG. `CERTMATE_LOG_LEVEL` defaults
    to INFO, so on a default install that line does not exist: the defect it
    remembers (a `json.dump` refusing a datetime, leaving the column empty for
    every key, forever) would hide in exactly the same place a second time.

    It cannot simply be raised to WARNING either. This runs once per API-key
    request, so a settings file that stays unwritable would fill the log at
    request rate — which is its own way of hiding something. Once per process
    is what makes it visible without making it noise.
    """
    global _LAST_USED_WRITE_WARNED
    if _LAST_USED_WRITE_WARNED:
        logger.debug("Could not persist last_used_at for an API key: %s", error)
        return
    _LAST_USED_WRITE_WARNED = True
    logger.warning(
        "Could not persist last_used_at for an API key: %s. The key still "
        "authenticates; only its last-used column is affected. Further "
        "occurrences are logged at DEBUG.", error)

# Who a request is while the instance is in setup mode: anyone who can reach
# it, served as admin. Anything created under this name was created by whoever
# was there during the setup window, which is why it is recorded and reviewed.
SETUP_USERNAME = 'setup_user'

# What setup mode lets its anonymous admin do. Setup mode exists so a fresh
# instance can be bootstrapped, and it serves every caller as admin until a
# credential exists. The first caller can always take the instance by creating
# the first admin, and the operator finds out, because setup is then over. The
# danger is what does not end setup: a change that stays behind, unseen, once
# the operator has made the first admin. A list of refused writes (#999 follow-
# up) kept missing some: restoring an archive planted deploy hooks and an admin
# API key that outlived setup; a storage migration copied every private key to
# a directory or a backend the caller chose; OIDC and DNS settings could name a
# file or a variable for a secret, to be sent to a server the caller chose.
#
# So every write is refused except the two the first-run screen makes
# (templates/setup.html): creating the first admin, and enabling local sign-in.
# Restoring onto a new instance is done after that, signed in (docs/backup.md).
# Reads stay open, except those that carry key material. (method, path pattern)
_SETUP_WRITES_ALLOWED = tuple((method, re.compile(pattern)) for method, pattern in (
    ('POST', r'^/api/(web/settings/)?users$'),
    ('POST', r'^/api/auth/config$'),
))
_SETUP_READS_REFUSED = tuple(re.compile(pattern) for pattern in (
    r'^/api/certificates/[^/]+/download(/[^/]+)?$',
    r'^/api/client-certs/[^/]+/download/(key|pfx)$',
    r'^/api/backups/download/',
))
_READ_METHODS = frozenset({'GET', 'HEAD', 'OPTIONS'})


def _refused_in_setup(method, path):
    """Is this request one setup mode refuses even to its anonymous admin?"""
    if method in _READ_METHODS:
        return any(pattern.match(path) for pattern in _SETUP_READS_REFUSED)
    return not any(method == m and pattern.match(path) for m, pattern in _SETUP_WRITES_ALLOWED)

# Distinct from None/False so the operator-bearer-token detection can be
# memoised (env/file are fixed for the process lifetime) without a False
# result being mistaken for "not computed yet".
_UNSET = object()


# bcrypt has always ignored everything past the 72nd byte of a password. Until
# 4.x it truncated silently; 5.0.0 raises ValueError instead.
#
# That change is a lockout, not a crash, and it is invisible: `_verify_password`
# catches ValueError and returns False, so every operator whose password is
# longer than 72 bytes would simply be told their password is wrong, for ever,
# with nothing in the logs to say why. Their stored hash was derived from the
# truncated form, so it is still perfectly valid — only the call to check it
# would fail.
#
# So the truncation is now explicit and applied on both sides, which keeps
# behaviour identical to bcrypt 4.x rather than changing it during an upgrade.
# It does mean two passwords sharing their first 72 bytes are equivalent, as
# they always have been under bcrypt; that is a property of the algorithm, not
# something introduced here.
_BCRYPT_MAX_BYTES = 72


def _bcrypt_input(password):
    """The bytes bcrypt will actually consider, whatever the caller passed."""
    return password.encode()[:_BCRYPT_MAX_BYTES]


# A username is a key in settings['users']; it is also rendered in the UI, put
# in audit records, and interpolated into log messages. Nothing constrained it,
# and the OIDC path takes it from an IdP claim rather than from an operator.
USERNAME_MAX_LENGTH = 256


def validate_username(username):
    """Normalise and check a username. Returns ``(clean, error)``.

    Deliberately narrow. It rejects control characters and nothing else about
    the character set: an IdP legitimately issues addresses, dots, apostrophes
    and non-ASCII names as ``preferred_username``, and an allowlist would lock
    real people out of a working SSO deployment to prevent a problem they do
    not cause. No name a person chooses contains a control character.

    Surrounding whitespace is stripped rather than refused. Nobody intends a
    trailing space as part of their identity, and normalising means " alice "
    now collides with an existing "alice" instead of creating a second,
    visually identical account.
    """
    if not isinstance(username, str):
        return None, 'Username is required'
    clean = username.strip()
    if not clean:
        return None, 'Username is required'
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in clean):
        return None, 'Username cannot contain control characters'
    if len(clean) > USERNAME_MAX_LENGTH:
        return None, f'Username cannot exceed {USERNAME_MAX_LENGTH} characters'
    return clean, None

def active_admin_count(users):
    """How many enabled admins the instance has.

    The lockout guard, in one place. `update_user` applied it to disable,
    delete and demote; the OIDC role sync wrote a role straight into the user
    table without it, so an IdP group edit could demote the last admin — and
    an SSO-provisioned row has an empty password_hash, so there was no local
    login left to recover with.
    """
    return sum(1 for u in (users or {}).values()
               if u.get('role') == 'admin' and u.get('enabled', True))


class BearerTokenFileUnreadable(Exception):
    """API_BEARER_TOKEN_FILE is set and cannot be read.

    Exists so that "the operator configured no bearer token" and "the operator
    configured one in a file we cannot read right now" stop being the same
    value. They lead to opposite decisions: the first is a fresh install that
    must stay open so it can be bootstrapped, the second is a configured
    instance that must stay closed.
    """

    def __init__(self, path, cause):
        self.path = path
        self.cause = cause
        super().__init__(f"{path}: {cause}")


def domain_restricted_refusal(audit_logger, resource_type, what):
    """Why the current request is refused on a route that is not about a domain, or None.

    `allowed_domains` restricts an API key to domains. Some things belong to
    the instance and are filed under no domain: client certificates, backups.
    Nothing in them can be matched against that restriction, so a restricted
    key has no claim on them and is refused, rather than treated as
    unrestricted. Sessions and keys without `allowed_domains` get None.

    One home for the rule, its log line and its audit entry; each API group
    answers in its own envelope with the sentence returned. Reads
    `request.current_user`, so it runs after the role check that sets it.
    """
    user = getattr(request, 'current_user', None)
    if not isinstance(user, dict) or user.get('allowed_domains') is None:
        return None
    # The route is in the audit entry below; the log line carries the caller.
    logger.warning(
        "Scope denial: user=%s is restricted to domains; %s refused",
        scrub_log_value(user.get('username')), scrub_log_value(what))
    if audit_logger:
        audit_logger.log_authz_denied(
            operation=request.method.lower(),
            resource_type=resource_type,
            resource_id=request.path,
            reason=f'key restricted to domains has no access to {what}',
            user=user.get('username'),
            ip_address=request.remote_addr,
        )
    return f'This API key is restricted to domains and cannot be used for {what}'


def not_for_domain_restricted_keys(audit_logger, resource_type, what):
    """A decorator for a dashboard route about something the instance owns.

    `domain_restricted_refusal` in the dashboard's envelope. Placed under
    `require_role`, which sets the caller.
    """
    def decorator(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            refusal = domain_restricted_refusal(audit_logger, resource_type, what)
            if refusal:
                return jsonify({'error': refusal, 'code': 'DOMAIN_OUT_OF_SCOPE'}), 403
            return fn(*args, **kwargs)
        return wrapped
    return decorator


# What a name is made of: labels, and a leading "*." for a wildcard. Wider than
# validate_domain on purpose (underscores, one label), since it only has to keep
# out what is not a name at all: a URL, a path, a list, white space inside.
_BARE_NAME_RE = re.compile(r'(?:\*\.)?[a-z0-9_.-]+')


def _is_bare_name(name):
    """Whether *name* (lower case, stripped) is a name and nothing around it."""
    return _BARE_NAME_RE.fullmatch(name) is not None


class _UsersUnchanged(Exception):
    """Raised inside a users update to refuse it: the write is not made, and
    *message* is the caller's answer."""

    def __init__(self, message):
        super().__init__(message)
        self.message = message


class AuthManager:
    """Class to handle authentication and authorization"""
    
    def __init__(self, settings_manager):
        self.settings_manager = settings_manager
        self._sessions = {}  # In-memory session store: {session_id: {user, expires, created}}
        self._session_lock = threading.Lock()  # Thread-safe session access
        self._hmac_key = None  # Set by set_hmac_key() after app init
        self._audit_logger = None  # Set by set_audit_logger() after AuditLogger constructed
        # Debounce API-key last_used_at persistence. Rewriting the whole
        # settings.json under the global lock on EVERY authenticated API
        # request was a hot-path write amplifier; track the last persist time
        # per key and skip the write within the configured interval.
        self._last_used_persist_ts = {}
        self._last_used_lock = threading.Lock()
        import os
        from .constants import DEFAULT_SESSION_TIMEOUT_HOURS
        try:
            _timeout_hours = int(os.getenv(
                'SESSION_TIMEOUT_HOURS', str(DEFAULT_SESSION_TIMEOUT_HOURS)))
        except ValueError:
            logger.warning(
                "SESSION_TIMEOUT_HOURS is not an integer; using the default "
                "of %d hours", DEFAULT_SESSION_TIMEOUT_HOURS)
            _timeout_hours = DEFAULT_SESSION_TIMEOUT_HOURS
        # max(1, ...) so a zero or negative value cannot expire every session
        # at the moment it is created and lock everyone out.
        self._session_timeout = max(1, _timeout_hours) * 60 * 60
        if not BCRYPT_AVAILABLE:
            logger.warning("bcrypt not available; using the scrypt KDF fallback. "
                           "Install bcrypt for the preferred password hashing.")

    @property
    def session_timeout_seconds(self) -> int:
        """How long a session lives, in seconds.

        Public because the cookie has to agree with it (#590): both mint sites
        set ``max_age`` from this rather than repeating a literal, so an
        operator who changes SESSION_TIMEOUT_HOURS gets a browser cookie that
        expires with the server-side record instead of eight hours later.
        """
        return self._session_timeout

    def set_audit_logger(self, audit_logger):
        """Inject the AuditLogger so authorization denials emit a real audit
        entry instead of a stderr-only warning. Optional — when unset, the
        decorator falls back to logger.warning so role/scope denials are at
        least surfaced in the application log."""
        self._audit_logger = audit_logger

    def set_hmac_key(self, key):
        """Set the server-side secret used for HMAC-based API token hashing.

        Must be called after the Flask app's secret_key is available.
        New tokens will be hashed with HMAC; verification falls back to
        plain SHA-256 for tokens created before this change.
        """
        self._hmac_key = key.encode() if isinstance(key, str) else key

    @staticmethod
    def _normalize_role(role):
        """Normalize legacy role names to the current 3-tier model."""
        if role == 'user':
            return 'operator'  # backward compat: 'user' → 'operator'
        return role if role in ROLE_HIERARCHY else 'viewer'

    def _hash_password(self, password, salt=None):
        """Hash a password with bcrypt (preferred) or scrypt (fallback).

        bcrypt is the industry standard — slow and GPU/ASIC-resistant. If bcrypt
        cannot be imported, fall back to scrypt (a slow, memory-hard KDF from the
        stdlib) rather than a fast hash: a bare SHA-256 of salt+password would be
        trivially GPU-crackable for low-entropy passwords.
        """
        if BCRYPT_AVAILABLE:
            # bcrypt handles salt internally, rounds=12 provides good security
            return bcrypt.hashpw(_bcrypt_input(password),
                                 bcrypt.gensalt(rounds=12)).decode()
        # bcrypt import failed — scrypt KDF fallback (NOT a fast hash).
        # Format: "scrypt:<n>:<r>:<p>:<salt_hex>:<hash_hex>".
        if salt is None:
            salt = secrets.token_hex(16)
        n, r, p = 2 ** 14, 8, 1  # ~16 MiB work factor, under scrypt's default maxmem
        dk = hashlib.scrypt(password.encode(), salt=salt.encode(),
                            n=n, r=r, p=p, dklen=32)
        return f"scrypt:{n}:{r}:{p}:{salt}:{dk.hex()}"

    def _verify_password(self, password, stored_hash):
        """Verify a password against a stored hash.

        Supports bcrypt, the scrypt fallback, and the pre-existing legacy
        SHA-256 formats ("sha256:salt:hash" and bare "salt:hash") so operators
        hashed under the old fallback can still log in after upgrade.
        """
        try:
            # bcrypt hash (starts with $2b$ / $2a$)
            if stored_hash.startswith('$2'):
                if BCRYPT_AVAILABLE:
                    return bcrypt.checkpw(_bcrypt_input(password),
                                          stored_hash.encode())
                logger.error("bcrypt hash found but bcrypt not available")
                return False

            # scrypt fallback: "scrypt:<n>:<r>:<p>:<salt>:<hash>"
            if stored_hash.startswith('scrypt:'):
                _, n_s, r_s, p_s, salt, expected_hash = stored_hash.split(':', 5)
                n, r, p = int(n_s), int(r_s), int(p_s)
                # Bounds-check the stored KDF params BEFORE the (costly) work so a
                # corrupted settings.json can't turn each login into an expensive
                # scrypt run. These bracket what _hash_password writes
                # (n=2**14, r=8, p=1); scrypt's own maxmem is the hard backstop.
                if not (2 ** 12 <= n <= 2 ** 17 and (n & (n - 1)) == 0
                        and 1 <= r <= 16 and 1 <= p <= 8
                        and 0 < len(expected_hash) <= 256
                        and all(c in '0123456789abcdefABCDEF' for c in expected_hash)):
                    return False
                dk = hashlib.scrypt(password.encode(), salt=salt.encode(),
                                    n=n, r=r, p=p, dklen=len(expected_hash) // 2)
                return secrets.compare_digest(dk.hex(), expected_hash)

            # Legacy SHA-256 formats (verify-only, for pre-upgrade hashes):
            # "sha256:salt:hash" or the older bare "salt:hash".
            if stored_hash.startswith('sha256:'):
                parts = stored_hash.split(':', 2)
                if len(parts) == 3:
                    _, salt, expected_hash = parts
                else:
                    return False
            else:
                salt, expected_hash = stored_hash.split(':', 1)

            actual_hash = hashlib.sha256((salt + password).encode()).hexdigest()
            return secrets.compare_digest(actual_hash, expected_hash)
        except (ValueError, AttributeError) as e:
            logger.debug(f"Password verification error: {e}")
            return False
    
    def _get_users(self):
        """Get all users from settings"""
        settings = self.settings_manager.load_settings()
        return settings.get('users', {})
    
    def _change_users(self, change):
        """Read, check and write the users in one locked settings update (#1544).

        *change* receives the users as they are on disk, under the settings
        lock, and either changes them in place and returns None, or returns
        the reason it refuses, in which case nothing is written. Reading
        outside the lock and writing the whole map back inside it, as
        _save_users did, let two requests that read before either wrote each
        write their own snapshot: two creates both answered success and one
        user was gone, and the checks done before the write (a name taken, an
        address in use, the last admin) saw a state that was no longer true.

        Returns ``(saved, refusal)``.
        """
        def _mutate(settings):
            users = settings.get('users') or {}
            refusal = change(users)
            if refusal:
                raise _UsersUnchanged(refusal)
            settings['users'] = users
        try:
            return self.settings_manager.update(_mutate, "user_management"), None
        except _UsersUnchanged as refused:
            return False, refused.message

    # --- Scoped API Key management ---

    # Domain pattern used by allowed_domains validation. Mirrors DOMAIN_RE in
    # modules/api/path_validation.py but also accepts the bare wildcard form
    # "*.example.com" (no leading label before the asterisk).
    #
    # `\Z`, not `$`: in Python `$` also matches before a trailing newline, so
    # the previous expression treated "example.com\n" as a valid pattern. That
    # was inert here because the caller strips each entry before matching — but
    # it is inert by accident, and the next caller need not strip.
    _ALLOWED_DOMAIN_RE = __import__('re').compile(
        r'^(\*\.)?([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\Z'
    )

    @classmethod
    def _normalize_allowed_domains(cls, allowed_domains):
        """Normalize / validate an allowed_domains value before storage.

        Returns (normalized_list_or_None, error_or_None).

        - None / missing  → returns (None, None)  (unrestricted; back-compat)
        - empty list      → returns ([], None)    (locked-out key — valid use)
        - list of strings → each entry validated against _ALLOWED_DOMAIN_RE;
                            stripped + lowercased; duplicates collapsed.
        - any other type  → error
        """
        if allowed_domains is None:
            return None, None
        if not isinstance(allowed_domains, list):
            return None, "allowed_domains must be a list of domain patterns or null"
        normalized = []
        seen = set()
        for entry in allowed_domains:
            if not isinstance(entry, str):
                return None, "allowed_domains entries must be strings"
            cleaned = entry.strip().lower()
            if not cleaned:
                continue
            if not cls._ALLOWED_DOMAIN_RE.match(cleaned):
                return None, f"Invalid domain pattern: {entry!r}"
            if cleaned not in seen:
                seen.add(cleaned)
                normalized.append(cleaned)
        return normalized, None

    @staticmethod
    def domain_matches_scope(domain, allowed_domains):
        """Return True if *domain* is reachable by a caller scoped to
        *allowed_domains*.

        - allowed_domains is None → unrestricted (every domain matches).
        - allowed_domains is []   → locked out (no domain matches).
        - allowed_domains is a list of patterns where each pattern is either
          an exact domain ("example.com") matched case-insensitively, or a
          wildcard "*.example.com" that matches any single-level subdomain
          ("foo.example.com" ✓, "a.b.example.com" ✓, "example.com" ✗).
        - A wildcard *request* ("*.example.com") is authorized only by an
          identical wildcard scope entry; an apex scope ("example.com") does
          NOT cover it, because the wildcard cert is strictly broader (valid
          for every subdomain).
        """
        if allowed_domains is None:
            return True
        if not allowed_domains:
            return False
        if not isinstance(domain, str) or not domain:
            return False
        d = domain.strip().lower()
        # A wildcard REQUEST ("*.example.com") is a distinct, broader resource
        # than the apex: the issued cert is valid for every subdomain. It must
        # therefore be authorized only by an identical wildcard scope entry —
        # an apex scope of "example.com" does NOT imply it. (The previous
        # `lstrip('*.')` stripped a character SET, collapsing "*.example.com"
        # to "example.com", so an apex-scoped key could mint the wildcard
        # cert — a scope-boundary privilege escalation.)
        # An address is no subdomain of anything: "*.0.0.5" must not take
        # 10.0.0.5 for one. A stored pattern is a DNS name with a letter TLD,
        # so none matches an address today; this keeps that true for a
        # settings file edited by hand, now that an external certificate
        # can carry addresses as names (#1538).
        if d.startswith('*.') or is_ip_identifier(d):
            return any(pattern.strip().lower() == d for pattern in allowed_domains)
        # Only a bare name is compared by its ending. Anything else is not the
        # name a certificate is issued for: validate_domain takes a URL and
        # keeps its host, so "https://other.example/x.example.com" ends like a
        # name in scope and is issued as other.example.
        if not _is_bare_name(d):
            return False
        for pattern in allowed_domains:
            p = pattern.strip().lower()
            if p.startswith('*.'):
                suffix = p[1:]  # ".example.com"
                # Wildcard must match a strict subdomain — "example.com" by
                # itself does NOT match "*.example.com".
                if d.endswith(suffix) and len(d) > len(suffix):
                    return True
            else:
                if d == p:
                    return True
        return False

    @classmethod
    def effective_key_role(cls, role, allowed_domains):
        """The role an API key acts with, given what is stored for it.

        An admin key restricted to domains is a contradiction: admin reaches
        what belongs to the instance (settings, users, keys, storage, backups),
        and none of that can be matched against a domain. Such a key can no
        longer be created, but one created before that rule is still on disk.
        It acts as an operator, with its `allowed_domains`: the restriction its
        owner asked for is the part that is kept, and it holds everywhere,
        including on routes written after this.

        Decided here, where the caller's identity is built, so that no route
        has to remember it.
        """
        role = cls._normalize_role(role)
        if role == 'admin' and allowed_domains is not None:
            return 'operator'
        return role

    def restricted_admin_keys(self):
        """Names of live keys stored as admin with `allowed_domains`, which
        therefore act as operator (`effective_key_role`). For the startup log."""
        now = utc_now()
        return sorted(
            str(data.get('name') or key_id)
            for key_id, data in self._get_api_keys().items()
            if not data.get('revoked')
            and not self._api_key_expired(data, now, key_id=key_id)
            and self._normalize_role(data.get('role', 'viewer')) == 'admin'
            and data.get('allowed_domains') is not None)

    def user_can_access_domain(self, user, domain):
        """Return True if the request's current_user is allowed to operate on
        *domain* according to its scoped key's allowed_domains.

        Users without allowed_domains (legacy keys, session-authenticated
        local users, the legacy bearer token) keep full access (the audit's
        "no multi-tenancy by design" baseline).
        """
        if not user:
            return False
        scope = user.get('allowed_domains')
        return self.domain_matches_scope(domain, scope)

    def _get_api_keys(self):
        """Get all API keys from settings."""
        settings = self.settings_manager.load_settings()
        return settings.get('api_keys', {})

    def _save_api_keys(self, api_keys):
        """Save API keys to settings (atomic under the settings lock)."""
        def _mutate(settings):
            settings['api_keys'] = api_keys
        return self.settings_manager.update(_mutate, "api_key_management")

    def hash_api_token(self, token):
        """Hash an API token using HMAC-SHA256 (with server secret) or plain
        SHA-256 as fallback. Public so SettingsManager can migrate the legacy
        api_bearer_token without depending on a private symbol."""
        if self._hmac_key:
            digest = hmac.new(self._hmac_key, token.encode(), hashlib.sha256).hexdigest()
            return f"hmac-sha256:{digest}"
        digest = hashlib.sha256(token.encode()).hexdigest()
        return f"sha256:{digest}"

    # Backwards-compat alias for callers that imported the private name.
    _hash_api_token = hash_api_token

    def _verify_api_token(self, token, stored_hash):
        """Verify an API token against a stored hash.

        Supports both HMAC-SHA256 (preferred) and legacy plain SHA-256.
        """
        if not stored_hash:
            return False
        if stored_hash.startswith('hmac-sha256:') and self._hmac_key:
            expected = stored_hash.split(':', 1)[1]
            actual = hmac.new(self._hmac_key, token.encode(), hashlib.sha256).hexdigest()
            return secrets.compare_digest(actual, expected)
        if stored_hash.startswith('sha256:'):
            expected = stored_hash.split(':', 1)[1]
            actual = hashlib.sha256(token.encode()).hexdigest()
            return secrets.compare_digest(actual, expected)
        return False

    @staticmethod
    def _normalize_expires_at(expires_at):
        """Validate an API-key expiry on write (#432).

        The value used to be stored verbatim and compared as a STRING, so
        "31/12/2026" sorted after every ISO timestamp and never expired, while
        a JSON *number* raised an uncaught TypeError inside
        authenticate_api_token — which 401s every bearer token on the instance.

        Returns (normalised_iso_or_None, error_message_or_None).
        """
        if expires_at in (None, ''):
            return None, None
        if not isinstance(expires_at, str):
            return None, "expires_at must be an ISO-8601 timestamp string"
        try:
            parsed = datetime.fromisoformat(expires_at.replace('Z', '+00:00'))
        except ValueError:
            return None, ("expires_at must be an ISO-8601 timestamp "
                          "(e.g. 2027-01-31T23:59:59)")
        # Store naive UTC, matching utc_now() and every other timestamp on disk.
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
        return parsed.isoformat(), None

    @staticmethod
    def _api_key_expired(key_data, now=None, key_id=None):
        """Has this key expired? Compared as a datetime, never as a string.

        Fails CLOSED: a value that cannot be parsed is treated as expired.
        A key whose expiry we cannot understand is a key we cannot vouch for,
        and the alternative — the previous behaviour — was that a malformed
        expiry meant *never expires*.

        ``key_id`` is only for the log line. It is passed in rather than read
        from ``key_data`` on purpose: that dict also holds the token hash and
        prefix, and logging anything read out of it is how credential material
        ends up in an application log.
        """
        raw = key_data.get('expires_at')
        if raw in (None, ''):
            return False
        label = key_id or '<unknown>'
        if not isinstance(raw, str):
            logger.warning(
                "API key %s has a non-string expires_at (%s); treating it as "
                "expired", label, type(raw).__name__,
            )
            return True
        try:
            expires = datetime.fromisoformat(raw.replace('Z', '+00:00'))
        except ValueError:
            logger.warning(
                "API key %s has an unparseable expires_at; treating it as "
                "expired", label,
            )
            return True
        if expires.tzinfo is not None:
            expires = expires.astimezone(timezone.utc).replace(tzinfo=None)
        return expires <= (now or utc_now())

    def create_api_key(self, name, role='viewer', expires_at=None, created_by=None,
                       allowed_domains=None, is_agent=False):
        """Create a new scoped API key.

        Args:
            name: human-readable label, 1-64 chars, unique among active keys
            role: viewer | operator | admin
            expires_at: optional ISO-8601 expiry
            created_by: username of the admin creating the key
            allowed_domains: optional list of domain patterns scoping the
                key to specific certificates. None = unrestricted (legacy
                behavior). Empty list = locked-out key (creatable for
                staging). See AuthManager.domain_matches_scope() for the
                matching semantics.
            is_agent: mark this key as belonging to an AI/MCP agent. Actions
                authenticated with the key are then attributed in the audit
                trail with ``actor.kind='agent'`` (vs ``api_token``). Point the
                MCP server at a dedicated agent-flagged key so the audit trail
                can distinguish an agent from a human operator.

        Returns:
            tuple: (success, result_dict_or_error_string)
        """
        try:
            if not name or len(name) > 64:
                return False, "Key name must be 1-64 characters"

            if role not in ROLE_HIERARCHY:
                return False, f"Invalid role: {role}. Must be viewer, operator, or admin"
            normalized_role = self._normalize_role(role)

            scoped_domains, scope_err = self._normalize_allowed_domains(allowed_domains)
            if scope_err:
                return False, scope_err
            if normalized_role == 'admin' and scoped_domains is not None:
                # Refused where the key is written, not only by the route that
                # asks for it: see `effective_key_role` for why the two cannot
                # go together.
                return False, ('Admin keys cannot be domain-scoped; use the '
                               'operator role for scoped access')

            normalized_expiry, expiry_err = self._normalize_expires_at(expires_at)
            if expiry_err:
                return False, expiry_err

            api_keys = self._get_api_keys()

            # Check name uniqueness among active keys
            for existing in api_keys.values():
                if existing.get('name') == name and not existing.get('revoked'):
                    return False, "An active key with that name already exists"

            key_id = str(uuid.uuid4())
            plaintext = 'cm_' + secrets.token_hex(20)

            api_keys[key_id] = {
                'name': name,
                'role': normalized_role,
                'token_hash': self._hash_api_token(plaintext),
                'token_prefix': plaintext[:7],
                'created_at': utc_now().isoformat(),
                'created_by': created_by,
                'expires_at': normalized_expiry,
                'last_used_at': None,
                'revoked': False,
                'allowed_domains': scoped_domains,
                'is_agent': bool(is_agent),
            }

            if self._save_api_keys(api_keys):
                logger.info(
                    f"API key '{name}' (role={normalized_role}, "
                    f"allowed_domains={scoped_domains}) created by {created_by}"
                )
                return True, {
                    'id': key_id,
                    'name': name,
                    'role': normalized_role,
                    'token': plaintext,
                    'token_prefix': plaintext[:7],
                    'created_at': api_keys[key_id]['created_at'],
                    'expires_at': expires_at,
                    'allowed_domains': scoped_domains,
                    'is_agent': bool(is_agent),
                }
            return False, "Failed to save API key"
        except (OSError, ValueError, KeyError) as e:
            logger.error(f"Error creating API key: {e}")
            return False, "An internal error occurred"

    def list_api_keys(self):
        """List all API keys without token hashes."""
        api_keys = self._get_api_keys()
        now = utc_now()
        result = {}
        for key_id, data in api_keys.items():
            # Same datetime comparison the auth path uses (#432): the string
            # compare here made the UI's "expired" badge disagree with whether
            # the key actually still worked.
            is_expired = self._api_key_expired(data, now, key_id=key_id)
            result[key_id] = {
                'name': data.get('name'),
                # The role it acts with, which is what a reader of this list
                # needs: an admin key restricted to domains acts as operator.
                'role': self.effective_key_role(
                    data.get('role', 'viewer'), data.get('allowed_domains')),
                'token_prefix': data.get('token_prefix'),
                'created_at': data.get('created_at'),
                'created_by': data.get('created_by'),
                'expires_at': data.get('expires_at'),
                'last_used_at': data.get('last_used_at'),
                'revoked': data.get('revoked', False),
                'is_expired': is_expired,
                'allowed_domains': data.get('allowed_domains'),
                'is_agent': bool(data.get('is_agent')),
                **self._setup_origin_view(data),
            }
        return result

    # --- keys created during the setup window ------------------------------ #

    @staticmethod
    def _created_during_setup(data):
        return (data or {}).get('created_by') == SETUP_USERNAME

    def _setup_origin_view(self, data):
        """The review state of a key created while the instance was in setup
        mode, for the key listing.

        While in setup mode every request is served as admin, so a key minted
        then was minted by whoever could reach the instance, and nobody can
        vouch for it. Such keys are no longer mintable (the route refuses in
        setup mode); the ones that already exist stay valid, are flagged, and
        wait for an operator to confirm or revoke them.
        """
        during_setup = self._created_during_setup(data)
        confirmed_at = data.get('setup_origin_confirmed_at') if during_setup else None
        return {
            'created_during_setup': during_setup,
            'setup_origin_confirmed_at': confirmed_at,
            'setup_origin_confirmed_by': data.get('setup_origin_confirmed_by') if during_setup else None,
            'needs_review': bool(during_setup and not confirmed_at and not data.get('revoked')),
        }

    def unreviewed_setup_keys(self):
        """IDs of live keys created during setup that no operator has confirmed."""
        return sorted(
            key_id for key_id, data in self._get_api_keys().items()
            if self._setup_origin_view(data)['needs_review']
        )

    def confirm_setup_key(self, key_id, confirmed_by):
        """Record that an operator vouches for a key created during setup.

        Returns ``(ok, message)``. Refused for a key that was not created during
        setup (there is nothing to confirm), for a revoked key, and for one
        already confirmed.
        """
        try:
            api_keys = self._get_api_keys()
            data = api_keys.get(key_id)
            if data is None:
                return False, "API key not found"
            if not self._created_during_setup(data):
                return False, "This key was not created during setup; there is nothing to confirm"
            if data.get('revoked'):
                return False, "API key is revoked"
            if data.get('setup_origin_confirmed_at'):
                return False, "API key is already confirmed"
            data['setup_origin_confirmed_at'] = utc_now().isoformat()
            data['setup_origin_confirmed_by'] = confirmed_by
            if self._save_api_keys(api_keys):
                # The key id, not its name: the name is text whoever created
                # the key chose, and it is read out of the api_keys record,
                # which also holds the token hash. Nothing derived from that
                # record needs to reach a log line.
                logger.info("API key %s, created during setup, was confirmed by %s",
                            key_id, scrub_log_value(confirmed_by))
                return True, "API key confirmed"
            return False, "Failed to save changes"
        except (OSError, ValueError, KeyError) as e:
            logger.error(f"Error confirming API key: {e}")
            return False, "An internal error occurred"

    def revoke_api_key(self, key_id):
        """Revoke an API key by ID (soft-delete)."""
        try:
            api_keys = self._get_api_keys()
            if key_id not in api_keys:
                return False, "API key not found"
            if api_keys[key_id].get('revoked'):
                return False, "API key is already revoked"

            api_keys[key_id]['revoked'] = True
            api_keys[key_id]['revoked_at'] = utc_now().isoformat()

            if self._save_api_keys(api_keys):
                logger.info(f"API key '{api_keys[key_id].get('name')}' revoked")
                return True, "API key revoked successfully"
            return False, "Failed to save changes"
        except (OSError, ValueError, KeyError) as e:
            logger.error(f"Error revoking API key: {e}")
            return False, "An internal error occurred"

    @staticmethod
    def _last_used_persist_interval() -> float:
        """Minimum seconds between persisting an API key's last_used_at.
        0 persists on every request (the original behaviour). Default 60."""
        import os
        try:
            return max(0.0, float(os.environ.get('CERTMATE_LAST_USED_PERSIST_SECONDS', '60')))
        except (TypeError, ValueError):
            return 60.0

    def _should_persist_last_used(self, key_id: str) -> bool:
        """True at most once per interval per key (debounce). Records the
        persist time when it returns True."""
        interval = self._last_used_persist_interval()
        if interval <= 0:
            return True
        mono = time.monotonic()
        with self._last_used_lock:
            if mono - self._last_used_persist_ts.get(key_id, 0.0) >= interval:
                self._last_used_persist_ts[key_id] = mono
                return True
        return False

    def authenticate_api_token(self, token):
        """Authenticate a bearer token against legacy token and scoped keys.

        Returns user info dict or None.
        """
        try:
            settings = self.settings_manager.load_settings()

            # 1. Check legacy api_bearer_token (backward compat).
            # Prefer the hashed form (api_bearer_token_hash); fall back to
            # plaintext compare for installs that have not yet been migrated.
            legacy_hash = settings.get('api_bearer_token_hash')
            if legacy_hash and self._verify_api_token(token, legacy_hash):
                return {'username': 'api_user', 'role': 'admin'}
            legacy_token = settings.get('api_bearer_token')
            if legacy_token and secrets.compare_digest(token, legacy_token):
                return {'username': 'api_user', 'role': 'admin'}

            # 2. Check scoped API keys
            now = utc_now()
            api_keys = settings.get('api_keys', {})
            for key_id, key_data in api_keys.items():
                if key_data.get('revoked'):
                    continue
                if self._api_key_expired(key_data, now, key_id=key_id):
                    continue
                if self._verify_api_token(token, key_data.get('token_hash', '')):
                    # Update last_used_at via settings_manager.update so a
                    # concurrent admin creating a new API key on a parallel
                    # request can't be silently overwritten by our stale
                    # in-memory api_keys snapshot. Best-effort: failure
                    # must NOT block authentication.
                    matched_id = key_id
                    # Debounce: persist last_used_at at most once per
                    # CERTMATE_LAST_USED_PERSIST_SECONDS per key instead of on
                    # every authenticated request (each write rewrote the whole
                    # settings.json under the global lock).
                    if self._should_persist_last_used(matched_id):
                        def _touch(s):
                            keys = s.get('api_keys') or {}
                            target = keys.get(matched_id)
                            if target is not None:
                                # ISO text, not the datetime object: json.dump
                                # refused the object, the swallowed error kept
                                # the column empty for every key, forever.
                                target['last_used_at'] = now.isoformat()
                                s['api_keys'] = keys
                        try:
                            self.settings_manager.update(_touch, None)
                        except Exception as e:
                            # Non-critical: never fail auth over a last_used
                            # write. But never silent either — this swallow
                            # already hid one defect (see the comment above:
                            # json.dump refused a datetime and the column
                            # stayed empty for every key, forever). DEBUG was
                            # not enough to keep that promise on a default
                            # install; see _warn_once_about_last_used.
                            _warn_once_about_last_used(e)
                    return {
                        'username': 'api_key:' + key_data.get('name', key_id),
                        'role': self.effective_key_role(
                            key_data.get('role', 'viewer'), key_data.get('allowed_domains')),
                        'allowed_domains': key_data.get('allowed_domains'),
                        'api_key_id': key_id,
                        # Stable, non-secret identifiers for audit attribution.
                        'token_prefix': key_data.get('token_prefix'),
                        'is_agent': bool(key_data.get('is_agent')),
                    }

            return None
        except (OSError, ValueError, KeyError) as e:
            logger.error(f"Error authenticating API token: {e}")
            return None

    @staticmethod
    def _same_email(a, b):
        """Whether two addresses are one, compared as SSO compares them."""
        def norm(value):
            return value.strip().lower() if isinstance(value, str) else ''
        return norm(a) == norm(b)

    @staticmethod
    def _email_taken(users, email, username):
        """True when another user than *username* holds *email*, compared the
        way SSO links by email (OIDCManager._find_by_email): without case and
        surrounding spaces (#1466)."""
        target = (email or '').strip().lower() if isinstance(email, str) else ''
        return bool(target) and any(
            name != username and (data.get('email') or '').strip().lower() == target
            for name, data in users.items())

    def create_user(self, username, password, role='operator', email=None):
        """Create a new user"""
        try:
            username, err = validate_username(username)
            if err:
                return False, err

            # Hashed before the lock: it is slow on purpose and does not
            # depend on the users, so no other write waits for it.
            record = {
                'password_hash': self._hash_password(password),
                'role': self._normalize_role(role),
                'email': email,
                'created_at': utc_now().isoformat(),
                'last_login': None,
                'enabled': True
            }

            def change(users):
                if username in users:
                    return "User already exists"
                if self._email_taken(users, email, username):
                    return EMAIL_TAKEN
                users[username] = record
                return None

            saved, refusal = self._change_users(change)
            if refusal:
                return False, refusal
            if saved:
                logger.info(f"User '{username}' created successfully")
                return True, "User created successfully"
            return False, "Failed to save user"
        except (OSError, ValueError, KeyError) as e:
            logger.error(f"Error creating user: {e}")
            return False, "An internal error occurred"

    def update_user(self, username, password=None, role=None, email=None, enabled=None,
                    keep_session=None):
        """Update an existing user"""
        try:
            # Hashed before the lock, as in create_user.
            password_hash = self._hash_password(password) if password else None
            before = {}

            def change(users):
                if username not in users:
                    return "User not found"

                user = users[username]
                before['role'] = self._normalize_role(user.get('role', 'operator'))
                # Only a change of address is checked: a user re-saving the one it
                # has, re-cased or not, keeps it even if another user shares it.
                if (email is not None and not self._same_email(email, user.get('email'))
                        and self._email_taken(users, email, username)):
                    return EMAIL_TAKEN

                # SSO-managed accounts authenticate against the IdP and carry an
                # empty password_hash on purpose. Refuse to set a local password so
                # the row can never silently fall back to password login.
                if password and user.get('oidc_subject'):
                    return "Cannot set a password for an SSO-managed user"

                # Never let the last *active* admin be disabled — that would lock
                # everyone out of admin-gated endpoints. delete_user carries the
                # parallel guard for removal.
                if enabled is False and user.get('role') == 'admin':
                    if active_admin_count(users) <= 1:
                        return "Cannot disable the last active admin user"

                # Demoting the last active admin out of the admin role is the same
                # lockout in a different shape, so it carries the same guard as the
                # disable/delete paths above.
                if role is not None and user.get('role') == 'admin' and self._normalize_role(role) != 'admin':
                    if active_admin_count(users) <= 1:
                        return "Cannot change the role of the last active admin user"

                if password_hash:
                    user['password_hash'] = password_hash
                if role is not None:
                    user['role'] = self._normalize_role(role)
                if email is not None:
                    user['email'] = email
                if enabled is not None:
                    user['enabled'] = enabled
                return None

            saved, refusal = self._change_users(change)
            if refusal:
                return False, refusal
            if saved:
                logger.info(f"User '{username}' updated successfully")
                # A privilege change must not be outlived by a live session:
                # disabling the account or changing its role revokes any
                # in-memory sessions so the change takes effect immediately —
                # the user re-authenticates under the new role, or is blocked.
                # A new password ends them too: it is what an admin sets when
                # an account may be compromised, and a session opened with the
                # old one would otherwise last its full lifetime. The session
                # the change was made from, if it is the user's own, stays.
                role_changed = role is not None and self._normalize_role(role) != before['role']
                if enabled is False or role_changed:
                    self._invalidate_sessions_for_user(username)
                elif password:
                    self._invalidate_sessions_for_user(username, keep=keep_session)
                return True, "User updated successfully"
            return False, "Failed to save user"
        except (OSError, ValueError, KeyError) as e:
            logger.error(f"Error updating user: {e}")
            return False, "An internal error occurred"
    
    def delete_user(self, username):
        """Delete a user"""
        try:
            def change(users):
                if username not in users:
                    return "User not found"

                # Prevent deleting the last admin
                # Count ALL admins (enabled or not) to prevent locking out by disabling the last one
                admin_count = sum(1 for u in users.values() if u.get('role') == 'admin')
                if users[username].get('role') == 'admin' and admin_count <= 1:
                    return "Cannot delete the last admin user"

                del users[username]
                return None

            saved, refusal = self._change_users(change)
            if refusal:
                return False, refusal
            if saved:
                logger.info(f"User '{username}' deleted successfully")
                # Kill any live sessions so a deleted account can't keep acting.
                self._invalidate_sessions_for_user(username)
                return True, "User deleted successfully"
            return False, "Failed to delete user"
        except (OSError, ValueError, KeyError) as e:
            logger.error(f"Error deleting user: {e}")
            return False, "An internal error occurred"
    
    def list_users(self):
        """List all users (without password hashes).

        ``sso`` flags rows linked to an external IdP (presence of an
        ``oidc_subject``); the UI uses it to badge the account and hide the
        local-password reset action. ``oidc_issuer`` is surfaced for display
        only — never the subject claim.
        """
        users = self._get_users()
        return {
            username: {
                'role': self._normalize_role(data.get('role', 'operator')),
                'email': data.get('email'),
                'created_at': data.get('created_at'),
                'last_login': data.get('last_login'),
                'enabled': data.get('enabled', True),
                'sso': bool(data.get('oidc_subject')),
                'oidc_issuer': data.get('oidc_issuer'),
            }
            for username, data in users.items()
        }
    
    # A bcrypt hash of a value nobody knows, built once per process and used
    # only to spend time. Its cost factor comes from _hash_password, so the
    # two paths stay in step if that is ever tuned.
    _decoy_hash = None

    def _pay_the_password_cost(self, password):
        """Spend what a real verification spends, and discard the answer.

        Both early returns above used to answer in microseconds while a real
        username paid for bcrypt. Measured on this project's own test bench:
        180 ms against 0.29 ms — a ratio of about 600, with no overlap
        between the distributions. One request was enough to learn whether a
        username exists, and a second to learn whether it is disabled. The
        rate limiter bounds how fast that can be asked, not whether the
        answer is there.

        This does not make the paths identical — nothing short of a constant
        deadline would — but it removes the difference that could be read
        off a single request, which is the one that mattered.
        """
        if AuthManager._decoy_hash is None:
            AuthManager._decoy_hash = self._hash_password(secrets.token_urlsafe(32))
        self._verify_password(password, AuthManager._decoy_hash)

    def authenticate_user(self, username, password):
        """Authenticate user with username and password"""
        try:
            users = self._get_users()
            
            if username not in users:
                logger.warning(f"Login attempt for non-existent user: {username}")
                self._pay_the_password_cost(password)
                return None

            user = users[username]

            if not user.get('enabled', True):
                logger.warning(f"Login attempt for disabled user: {username}")
                self._pay_the_password_cost(password)
                return None
            
            stored_hash = user.get('password_hash', '')
            if self._verify_password(password, stored_hash):
                # Upgrade a legacy hash now that we hold the plaintext.
                #
                # _verify_password still accepts the pre-bcrypt formats
                # ("sha256:<salt>:<hex>" and the bare "<salt>:<hex>") so an
                # operator who installed before those were replaced can still
                # log in. But nothing ever rewrote them, so those accounts kept
                # a salted SHA-256 for ever, however often they signed in — a
                # fast hash, brute-forceable at GPU speed from a leaked
                # settings.json, where bcrypt and scrypt are deliberately slow.
                # The only escape was changing the password by hand, and
                # nothing told anyone to. (CodeQL py/weak-sensitive-data-hashing
                # has pointed at this since 2026-05-17.)
                #
                # A successful login is the one moment the plaintext is in
                # hand, so it is the only place this can happen without asking
                # the operator to do anything.
                upgraded = None
                if not stored_hash.startswith(('$2', 'scrypt:')):
                    try:
                        upgraded = self._hash_password(password)
                    except Exception as exc:
                        # Never turn a correct password into a failed login over
                        # a hashing problem. Worst case the account keeps the
                        # old hash and the next login tries again.
                        logger.warning(
                            "Could not upgrade the stored password hash for "
                            f"'{username}': {exc}")

                now = utc_now().isoformat()

                # A targeted mutation, not a rewrite of the whole users map.
                # `_save_users(users)` wrote back the snapshot this request had
                # read, so a login racing an admin's edit clobbered it — and a
                # login racing a user deletion put the deleted user back.
                # Re-reading the record under the settings lock makes the
                # delete win, which is the correct outcome.
                def _touch(settings):
                    stored_users = settings.get('users') or {}
                    record = stored_users.get(username)
                    if record is None:
                        return
                    record['last_login'] = now
                    # Compare-and-set, not a blind write. If an admin reset
                    # this password between the check above and this locked
                    # update, `upgraded` is derived from the OLD plaintext —
                    # storing it would silently revert their reset and make the
                    # old password work again. Only replace the hash we
                    # actually verified.
                    if upgraded and record.get('password_hash') == stored_hash:
                        record['password_hash'] = upgraded
                    settings['users'] = stored_users

                try:
                    # No backup for a plain login. save_settings writes a full
                    # unified ZIP of settings + certificates for every reason
                    # that is not None and then prunes to MAX_BACKUPS_PER_TYPE
                    # (50), so recording last_login evicted a real restore
                    # point every time somebody signed in. A hash upgrade IS
                    # worth a restore point; a timestamp is not. The
                    # backup_reason=None idiom already exists for exactly this
                    # (api_keys last_used_at).
                    self.settings_manager.update(
                        _touch, "password_hash_upgraded" if upgraded else None)
                    if upgraded:
                        logger.info(
                            f"Upgraded the stored password hash for '{username}'"
                            " from a legacy format on successful login")
                except Exception as exc:
                    # Same reasoning: the credential was correct. Recording when
                    # it was used is not worth refusing entry over — and the old
                    # code did exactly that, turning a full disk into a failed
                    # login.
                    logger.warning(
                        f"Could not persist login metadata for '{username}': {exc}")

                logger.info(f"User '{username}' authenticated successfully")
                return {
                    'username': username,
                    'role': self._normalize_role(user.get('role', 'operator')),
                    'email': user.get('email')
                }
            
            logger.warning(f"Failed login attempt for user: {username}")
            return None
        except (OSError, ValueError, KeyError) as e:
            logger.error(f"Error authenticating user: {e}")
            return None
    
    def create_session(self, username, source='local'):
        """Create a new session for authenticated user.

        ``source`` tags the identity origin (``'local'`` for the username/
        password form, ``'oidc'`` when the session was minted by the OIDC
        callback). Role checks are unchanged — this is metadata only —
        but `api_logout` consults it to decide whether to surface an IdP
        end-session URL.
        """
        session_id = secrets.token_urlsafe(32)
        users = self._get_users()
        user = users.get(username, {})

        with self._session_lock:
            self._sessions[session_id] = {
                'user': username,
                'role': self._normalize_role(user.get('role', 'operator')),
                'source': source,
                'created': time.time(),
                'expires': time.time() + self._session_timeout
            }
            # Cleanup expired sessions occasionally
            self._cleanup_sessions()

        return session_id

    def validate_session(self, session_id):
        """Validate a session and return user info if valid"""
        with self._session_lock:
            if not session_id or session_id not in self._sessions:
                return None

            session_data = self._sessions[session_id]

            if time.time() > session_data['expires']:
                del self._sessions[session_id]
                return None

            return {
                'username': session_data['user'],
                'role': self._normalize_role(session_data['role']),
                'source': session_data.get('source', 'local'),
            }

    def invalidate_session(self, session_id):
        """Invalidate/logout a session"""
        with self._session_lock:
            if session_id in self._sessions:
                del self._sessions[session_id]
                return True
            return False

    def invalidate_sessions_for_user(self, username):
        """Public name for the same thing.

        `update_user` and `delete_user` have called the private one since
        they were written. The OIDC role sync needs it too — a demotion that
        leaves the demoted session usable is not a demotion — and reaching
        across modules for a leading underscore is how a private method
        becomes an interface without anyone deciding that it is one.
        """
        return self._invalidate_sessions_for_user(username)

    def _invalidate_sessions_for_user(self, username, keep=None):
        """Drop every in-memory session belonging to ``username``.

        Called when a user is disabled, demoted, or deleted so a live session
        cannot outlive the privilege change. The role is otherwise snapshotted
        into the session at login (see ``create_session``) and stays valid
        until ``SESSION_TIMEOUT_HOURS``, which would leave a just-disabled /
        just-demoted / deleted account fully privileged for up to the session
        lifetime. Returns the number of sessions dropped.
        """
        with self._session_lock:
            stale = [sid for sid, data in self._sessions.items()
                     if data.get('user') == username and sid != keep]
            for sid in stale:
                del self._sessions[sid]
        if stale:
            logger.info(f"Invalidated {len(stale)} active session(s) for user '{username}'")
        return len(stale)

    def _cleanup_sessions(self):
        """Remove expired sessions (caller must hold _session_lock)"""
        current_time = time.time()
        expired = [sid for sid, data in self._sessions.items() if current_time > data['expires']]
        for sid in expired:
            del self._sessions[sid]
    
    def is_local_auth_enabled(self):
        """Check if local authentication is enabled"""
        settings = self.settings_manager.load_settings()
        return settings.get('local_auth_enabled', False)
    
    def enable_local_auth(self, enable=True):
        """Enable or disable local authentication (atomic)."""
        def _mutate(settings):
            settings['local_auth_enabled'] = enable
        return self.settings_manager.update(_mutate, "auth_config")
    
    def has_any_users(self):
        """Check if any users exist"""
        return len(self._get_users()) > 0

    @staticmethod
    def _detect_operator_bearer_token():
        """Return True iff the operator explicitly provided a *valid* API
        bearer token via API_BEARER_TOKEN_FILE or API_BEARER_TOKEN.

        settings.json ALWAYS carries an api_bearer_token (an auto-generated
        random one when the operator supplied none — see
        _bearer_token_from_env_or_generate), so the mere presence of a stored
        token is NOT a usable signal: enforcing the auto-generated one would
        lock a fresh install out (the operator never sees it). The env/file the
        operator set is the signal that they configured auth and know the
        token."""
        from .utils import validate_api_token
        token_file = os.getenv('API_BEARER_TOKEN_FILE')
        if token_file:
            try:
                from pathlib import Path
                token = Path(token_file).read_text().strip()
            except Exception as e:
                # NOT "no token was configured". The operator named this file
                # as the source of the credential, so failing to read it is a
                # configuration error, and the two answers must not collapse
                # into the same False — see BearerTokenFileUnreadable.
                raise BearerTokenFileUnreadable(token_file, e)
            return bool(token) and validate_api_token(token)[0]
        env_token = os.getenv('API_BEARER_TOKEN')
        if env_token:
            return validate_api_token(env_token)[0]
        return False

    def has_operator_bearer_token(self):
        """Memoised wrapper over _detect_operator_bearer_token.

        Two things this deliberately does NOT do.

        It does not treat an unreadable API_BEARER_TOKEN_FILE as "no operator
        token". That answer feeds setup_mode_for, and on a deployment whose
        only credential is that file it would open the instance: setup mode
        makes _authenticate_request return an admin identity for a caller with
        no credential at all. A read failure therefore keeps the instance
        LOCKED — the operator configured a credential, we simply cannot read
        it this instant — and is logged at ERROR rather than swallowed.

        And it does not memoise that failure. The docstring here used to say
        env and file are fixed for the process lifetime; the variable is, the
        file it names is not. A Kubernetes secret mounted a moment after the
        container starts, a remount with different ownership, an SELinux
        relabel — each produces one unreadable read followed by readable ones,
        and caching the first would fix the wrong answer in place until the
        next restart. Only a determination that actually read the file (or
        found no file configured) is cached.
        """
        cached = getattr(self, '_operator_bearer_token', _UNSET)
        if cached is not _UNSET:
            return cached
        try:
            cached = self._detect_operator_bearer_token()
        except BearerTokenFileUnreadable as e:
            logger.error(
                "API_BEARER_TOKEN_FILE is set but could not be read (%s). "
                "Treating this instance as CONFIGURED so it stays locked; it "
                "will not accept the bearer token until the file is readable. "
                "This is deliberately not cached — the next check retries.", e)
            return True
        self._operator_bearer_token = cached
        return cached

    def _operator_supplied_token(self):
        """The token from API_BEARER_TOKEN(_FILE), or '' if none was given."""
        token_file = os.getenv('API_BEARER_TOKEN_FILE')
        if token_file:
            try:
                from pathlib import Path
                return Path(token_file).read_text().strip()
            except Exception as e:
                # Returning '' is right — this function answers "what did the
                # operator supply", and an unreadable file supplied nothing, so
                # reconcile_bearer_token_from_env declines rather than writing
                # a token it did not read. Doing it in silence is not: the
                # operator who rotated the token in that file then gets 401 on
                # every request with no line anywhere saying why, which is
                # exactly the symptom #401 exists to have fixed.
                #
                # settings.py reads the same file and REFUSES TO SERVE when it
                # cannot (see _bearer_token_from_env_or_generate). It only does
                # so while creating settings.json, so on an existing install
                # this reader is the only one that looks, and it must at least
                # say what it found.
                logger.warning(
                    "API_BEARER_TOKEN_FILE is set to %r and could not be read "
                    "(%s), so the token stored in settings.json was left as it "
                    "is. If you rotated the token in that file, the new value "
                    "does not authenticate yet. Fix the path or permissions "
                    "and restart.", token_file, e)
                return ''
        return (os.getenv('API_BEARER_TOKEN') or '').strip()

    def reconcile_bearer_token_from_env(self):
        """Make the env/file bearer token authoritative at startup (#401).

        Two different pieces of code decided two different things about the
        same token. `is_setup_mode()` asked whether the OPERATOR supplied one
        via API_BEARER_TOKEN(_FILE); `authenticate_api_token()` checked the
        presented token against the STORED hash. On a fresh install those agree,
        because the stored value is seeded from the env one.

        They diverge for an operator who ran once without a token — a value was
        generated and stored — and then added or rotated API_BEARER_TOKEN and
        restarted. The essential-keys merge never overwrites a token that is
        already there, so enforcement saw the new token while authentication
        still checked the old one: the first-run screen asked the operator to
        paste the token they had just configured, and answered 401. The
        documented way out was a reset script.

        This closes it by making the supplied token authoritative, which is how
        `has_operator_bearer_token()` already treats it for enforcement.

        Deliberately narrow. It acts only when a token was supplied, that token
        is well-formed, and it does NOT already authenticate — so an instance
        where the two agree is never rewritten, and a malformed token is left to
        the fail-closed bearer path rather than being stored.

        It cannot open an instance: the token still has to be presented. What it
        changes is WHICH token opens it, and that is the operator's own.
        """
        try:
            env_token = self._operator_supplied_token()
            if not env_token:
                return False

            from .utils import validate_api_token
            is_valid, cleaned = validate_api_token(env_token)
            if not is_valid:
                # Not ours to store. The bearer path already fails closed on a
                # malformed token, and writing one here would turn a
                # configuration mistake into a persisted one.
                return False

            settings = self.settings_manager.load_settings()
            stored_hash = settings.get('api_bearer_token_hash')
            stored_plain = settings.get('api_bearer_token')

            if stored_hash and self._verify_api_token(cleaned, stored_hash):
                return False   # already the same token
            if not stored_hash and stored_plain == cleaned:
                return False   # legacy plaintext, already the same

            if not stored_hash and not stored_plain:
                return False   # nothing stored yet; the normal seeding covers it

            source = ('API_BEARER_TOKEN_FILE'
                      if os.getenv('API_BEARER_TOKEN_FILE')
                      else 'API_BEARER_TOKEN')
            saved = self.settings_manager.atomic_update({'api_bearer_token': cleaned})
            if saved is False:
                # save_settings refuses rather than raises (an invalid value
                # elsewhere in settings.json, a write failure): the stored
                # token is unchanged and still the one that authenticates.
                logger.error(
                    "Could not store the API Bearer Token supplied in %s, because "
                    "the settings save was refused (the settings error above says "
                    "why). The previously stored token still authenticates and "
                    "the supplied one does not, until settings.json can be "
                    "saved and CertMate is restarted.", source)
                return False
            logger.warning(
                "Reconciled the stored API Bearer Token from %s. The value "
                "supplied there did not match what was stored, so enforcement "
                "and authentication disagreed and every request with the "
                "supplied token answered 401. The supplied token is now the "
                "one that authenticates; any previously stored token no longer "
                "does. If you did not expect this, the usual causes are a "
                "token added or rotated after first run, or a settings backup "
                "restored onto a host with a different SECRET_KEY — in that "
                "second case other SECRET_KEY-bound values may also need "
                "attention.", source)
            return True
        except Exception as e:
            logger.debug(f"Bearer token reconciliation skipped: {e}")
            return False

    def warn_if_bearer_token_hash_is_stale(self):
        """At startup, diagnose the one failure that otherwise looks like a
        wrong token: an api_bearer_token_hash that no longer matches SECRET_KEY.

        The stored hash is HMAC-SHA256 keyed on SECRET_KEY. Restoring a backup
        onto a host with a different SECRET_KEY leaves the hash unverifiable,
        and so does a rotated token. Before #401 the operator's own token then
        401'd on every request with nothing saying why; now
        reconcile_bearer_token_from_env, which startup runs right after this,
        stores the supplied token and logs whether it could. If the operator
        supplied a token via API_BEARER_TOKEN(_FILE) and it does not verify
        against the stored HMAC hash, log the likely cause. Best-effort and read-only: it
        never changes the stored hash (a wrong token must not overwrite it) and
        never raises into startup.
        """
        try:
            # Asked of the canonical reader rather than read again here. This
            # used to open API_BEARER_TOKEN_FILE itself and `return` in
            # silence when it could not — a second spelling of "what did the
            # operator supply", which #843 had already fixed in
            # `_operator_supplied_token` (it warns, and says what a failure
            # means for authentication). Two readers of one file is how the
            # two answers start to differ; this one now inherits that warning
            # instead of swallowing the same failure a second time.
            env_token = self._operator_supplied_token()
            if not env_token:
                return  # operator supplied no token — nothing to diagnose

            # A malformed token is not a SECRET_KEY problem — it is the token,
            # and the bearer fail-closed path (#610) already handles that. Only
            # a well-formed token that does not verify points at a stale hash,
            # so validate first to avoid a misleading SECRET_KEY diagnostic.
            from .utils import validate_api_token
            if not validate_api_token(env_token)[0]:
                return

            stored = self.settings_manager.load_settings().get(
                'api_bearer_token_hash')
            if not stored or not stored.startswith('hmac-sha256:'):
                return  # no HMAC hash to compare against (fresh or legacy)
            if self._verify_api_token(env_token, stored):
                return  # the token matches the hash — nothing wrong

            source = ('API_BEARER_TOKEN_FILE'
                      if os.getenv('API_BEARER_TOKEN_FILE')
                      else 'API_BEARER_TOKEN')
            # Startup reconciles right after this (factory: reconcile_bearer_
            # token_from_env), which stores the supplied token unless the save
            # is refused, and says which. So this names the cause and points
            # there: no "requests will 401", no API Keys page (this token
            # cannot be changed there). No "name: value" in the text: the log
            # redaction would hide the word after the colon.
            logger.warning(
                "The %s supplied does not match the stored "
                "api_bearer_token_hash. Either the API Bearer Token was "
                "rotated, or SECRET_KEY changed since it was hashed (for "
                "example a backup restored onto a new host; the hash is "
                "HMAC-SHA256 bound to SECRET_KEY). Startup now stores the "
                "supplied token in its place; a later message says whether "
                "it could. If SECRET_KEY changed, other values bound to it "
                "may need attention too.",
                source)
        except Exception as e:
            logger.debug(f"bearer-token staleness check skipped: {e}")

    def _is_oidc_configured(self):
        """True iff the operator fully configured OIDC (enabled + issuer_url +
        client_id). That is an operator-controlled credential exactly like
        API_BEARER_TOKEN or local-auth-plus-a-user, so it must turn setup mode
        OFF. Otherwise an SSO-only deployment (no bearer token, local auth left
        disabled) stays in setup mode forever and serves every gated endpoint
        to anonymous callers as admin — local_auth_enabled defaults False and
        OIDC JIT provisioning never flips it, so the local-auth branch below
        can never become True on such a box. Mirrors OIDCManager.is_enabled()
        without importing it (settings is the single source of truth)."""
        try:
            cfg = self.settings_manager.load_settings().get('oidc', {}) or {}
        except (OSError, ValueError, KeyError, AttributeError):
            return False
        return bool(cfg.get('enabled') and cfg.get('issuer_url') and cfg.get('client_id'))

    def is_setup_mode(self):
        """True on a genuinely unconfigured instance, where unauthenticated
        access is allowed so the operator can bootstrap (reach the UI, create
        the first admin, enable local auth).

        Becomes False as soon as ANY credential the operator controls exists:
          * local auth is enabled AND at least one user exists, OR
          * the operator provided an API bearer token (API_BEARER_TOKEN[_FILE]), OR
          * OIDC is fully configured (enabled + issuer_url + client_id).

        Once False, every gated surface requires a real credential. This closes
        the gap where an operator configured auth — API_BEARER_TOKEN, or an
        OIDC/SSO-only deployment — but the instance stayed world-open because
        local auth was never enabled. A fresh install with no operator-provided
        credential is unchanged: it stays in setup mode so onboarding works."""
        return self.setup_mode_for(self.settings_manager.load_settings())

    def setup_mode_for(self, settings):
        """``is_setup_mode()`` evaluated against an arbitrary settings dict.

        One definition, two callers: the live predicate above, and
        ``would_open_setup_mode`` below, which asks the same question about a
        change that has not been written yet. Keeping them as one function is
        the point — a guard that re-implements the predicate it defends drifts
        away from it, and the drift is invisible until the day it matters.
        """
        if self.has_operator_bearer_token():
            return False
        oidc = settings.get('oidc') or {}
        if oidc.get('enabled') and oidc.get('issuer_url') and oidc.get('client_id'):
            return False
        users = settings.get('users') or {}
        return not (settings.get('local_auth_enabled', False) and len(users) > 0)

    def would_open_setup_mode(self, candidate_settings):
        """True iff applying *candidate_settings* would leave this instance
        serving every gated endpoint to anonymous callers as admin.

        Setup mode is not a mild state. ``_authenticate_request`` returns
        ``{'username': 'setup_user', 'role': 'admin'}`` for a caller with no
        credential at all, which is enough to read /api/settings, mint API
        keys, create admin users and download private keys.

        It exists so a fresh install can be bootstrapped, and it closes as soon
        as the operator configures ANY credential. The hole this guards is the
        way back: an SSO-only deployment (no API_BEARER_TOKEN, local auth never
        enabled because OIDC JIT provisioning does not flip it) is held closed
        by the OIDC branch alone, so unchecking "Enable OIDC/SSO" reopened the
        whole instance. That branch was added in v2.21.4 to CLOSE the
        world-open hole on SSO-only boxes; it also made closure depend on a
        checkbox, and nothing checked the transition.

        Returns False when the instance is already in setup mode: a fresh
        install must still be configurable, and this guard is about not
        REGRESSING out of a secured state.
        """
        if self.is_setup_mode():
            return False
        return self.setup_mode_for(candidate_settings)

    def needs_credentialed_bootstrap(self):
        """RESTRICTED (never world-open) bootstrap signal for the web UI only.

        True iff the operator configured an API bearer token but local auth is
        not yet provisioned — local auth is disabled, or no admin user exists
        yet (the predicate returns False only once BOTH hold). In this state
        ``is_setup_mode()`` is ALREADY False, so ``_authenticate_request()``
        still demands the bearer token on every gated surface — this predicate
        does NOT grant access and is deliberately kept out of the auth gate. It
        only tells the UI to render the create-admin form instead of a
        dead-end login page (local auth is off, so ``/api/auth/login`` 403s).
        The form authenticates its two bootstrap POSTs with the operator's
        bearer token, so creating the first admin requires proof-of-possession
        of the token the operator configured — nothing is granted for free.

        Returns False on a fresh no-token install (``has_operator_bearer_token``
        is False there), keeping it disjoint from genuine setup mode and from
        OIDC-only deployments. See issue #397."""
        if self.is_local_auth_enabled() and self.has_any_users():
            return False
        # OIDC-capable boxes bootstrap their first user through SSO (JIT
        # provisioning), not this local-admin form. Mirror is_setup_mode()'s
        # OIDC branch so the SSO login page stays reachable instead of being
        # hidden behind the create-admin form on an OIDC+bearer deployment.
        if self._is_oidc_configured():
            return False
        return self.has_operator_bearer_token()
    
    def _authenticate_request(self):
        """Resolve the caller's identity for the current Flask request.

        Single source of truth for authentication. Both ``require_auth`` and
        ``require_role`` delegate here instead of chaining decorators or
        relying on cross-decorator side effects on ``request.current_user``
        (the previous implementation called ``self.require_auth(lambda:
        None)()`` to populate the request, then read the side-effect — an
        architecture flagged as fragile by the 2026-05-12 API auth audit
        finding F-1).

        Returns:
            (user_dict, None)            on success
            (None, (error_dict, status)) on failure

        Side effects: none. The caller is responsible for assigning
        ``request.current_user`` once it knows the request is allowed to
        proceed. That keeps the side effect localized to the decorator that
        owns it, instead of leaking across two helpers.
        """
        try:
            # Allow unauthenticated access ONLY during genuine initial setup.
            # is_setup_mode() is False as soon as the operator configures a
            # credential (local auth + a user, OR an API bearer token), so a
            # configured bearer token is always enforced here.
            if self.is_setup_mode():
                if _refused_in_setup(request.method, request.path):
                    # Audited: an attempt to change a fresh instance, or to
                    # pull key material from it, before it has an owner is
                    # worth a record. One entry per refusal, naming the route.
                    if self._audit_logger:
                        # Ungated like the sibling refusal in settings_routes
                        # (_refuse_during_setup): the audit logger is built not
                        # to raise, and keeping no broad handler here holds the
                        # exception budget (#671).
                        self._audit_logger.log_authz_denied(
                            operation='setup_write_refused',
                            resource_type='setup', resource_id=request.path[:128],
                            reason='setup mode accepts only the first-admin bootstrap',
                            user=SETUP_USERNAME, ip_address=request.remote_addr)
                    return None, ({
                        'error': ('Setup is not complete: every request is still '
                                  'served as admin to anyone who can reach this '
                                  'instance, so until it is, the only change it '
                                  'accepts is the first admin, and private keys '
                                  'and backups are not served. Create the first '
                                  'admin (or set API_BEARER_TOKEN), sign in, then '
                                  'retry.'),
                        'code': 'SETUP_BOOTSTRAP_ONLY'}, 409)
                return {'username': SETUP_USERNAME, 'role': 'admin'}, None

            # Check for session-based auth first (for web UI)
            session_id = request.cookies.get('certmate_session')
            if session_id:
                user_info = self.validate_session(session_id)
                if user_info:
                    return user_info, None

            # Fall back to bearer token auth (for API)
            auth_header = request.headers.get('Authorization')
            if not auth_header:
                return None, ({'error': 'Authorization header required',
                               'code': 'AUTH_HEADER_MISSING'}, 401)

            try:
                scheme, token = auth_header.split(' ', 1)
                if scheme.lower() != 'bearer':
                    return None, ({'error': 'Invalid authorization scheme. Use Bearer token',
                                   'code': 'INVALID_AUTH_SCHEME'}, 401)
                if not token.strip():
                    return None, ({'error': 'Invalid authorization header format. Use: Bearer <token>',
                                   'code': 'INVALID_AUTH_FORMAT'}, 401)
            except ValueError:
                return None, ({'error': 'Invalid authorization header format. Use: Bearer <token>',
                               'code': 'INVALID_AUTH_FORMAT'}, 401)

            # Authenticate against legacy token and scoped API keys
            user_info = self.authenticate_api_token(token)
            if not user_info:
                logger.warning(f"Invalid API token attempt from {request.remote_addr}")
                return None, ({'error': 'Invalid or expired token',
                               'code': 'INVALID_TOKEN'}, 401)

            return user_info, None
        except Exception as e:
            logger.error(f"Authentication error: {e}")
            return None, ({'error': 'Authentication failed',
                           'code': 'AUTH_ERROR'}, 401)

    def optional_identity(self):
        """The caller's identity when the request carries valid credentials,
        otherwise None. Never refuses: for routes that are public but say
        more to a caller who has signed in (the health endpoints).

        Setup mode is no identity here. Every request is served as admin
        then, which identifies nobody, so it must not unlock what an
        anonymous caller is not shown.
        """
        if self.is_setup_mode():
            return None
        user, error = self._authenticate_request()
        return user if error is None else None

    def _is_browser_html_request(self):
        """True when the current request looks like a browser asking for HTML.

        Used by the auth decorators to decide between a 302 to /login
        (browser, friendly) and the API-style JSON 401 (curl, fetch).
        Two conditions both have to hold so a browser POST to /api/...
        isn't redirected away from its JSON error path:

          - request.path does NOT live under /api/  -- our API surface
            lives under /api/ and always wants JSON responses
          - request.accept_mimetypes prefers text/html over JSON --
            browsers send `Accept: text/html,application/xhtml+xml,...`,
            fetch() and curl typically send `Accept: */*` or JSON
        """
        try:
            if request.path.startswith('/api/'):
                return False
            accept = request.accept_mimetypes
            # best_match returns text/html when the browser-style Accept
            # ranks it above application/json; for `Accept: */*` from
            # curl, html wins by alphabetical tiebreak, which is fine —
            # curl users typically hit /api/ paths anyway.
            best = accept.best_match(['text/html', 'application/json'])
            return best == 'text/html'
        except Exception:
            # Content negotiation on a header the client controls. Any header
            # werkzeug cannot parse means we answer JSON, which is the safe
            # default for an API: a browser shown JSON is a cosmetic problem,
            # a script handed HTML is a broken integration.
            return False

    def require_auth(self, f):
        """Decorator: require authentication (API token or session)."""
        @wraps(f)
        def decorated_function(*args, **kwargs):
            user, err = self._authenticate_request()
            if err is not None:
                # Same browser-vs-API split as require_role — keep the
                # two decorators behaviourally consistent so a route
                # author doesn't have to remember which one redirects.
                if self._is_browser_html_request():
                    from flask import redirect, url_for
                    return redirect(url_for('login_page', next=request.path))
                return err
            request.current_user = user
            return f(*args, **kwargs)
        # Make the protection inspectable from outside the call. Route
        # protection is expressed three ways in this codebase — this
        # decorator, `require_role`, and `require_web_auth` in the web
        # blueprint — and nothing could enumerate which routes carried one,
        # so a route added without a check was indistinguishable from the
        # ones that are public on purpose. See
        # tests/test_every_route_is_protected_or_listed.py.
        decorated_function._certmate_protection = 'require_auth'
        return decorated_function

    def require_session_role(self, min_role):
        """Like :meth:`require_role`, but the cookie session is the only
        accepted credential.

        For surfaces a browser reaches that cannot carry an Authorization
        header — Server-Sent Events is the whole set today. `EventSource`
        offers no way to add one, so a bearer token cannot reach these routes
        no matter how the caller is configured.

        That was already the behaviour, written inline in the route as
        `if not auth_manager.is_setup_mode(): ...check the cookie...`. Three
        things were wrong with expressing it there and not here. The route was
        invisible to any scan of what is protected, so it sat in the public
        allowlist with "checked inline" as its reason. The check drifted from
        the decorators' — it never consulted a role, so a `viewer`-only session
        and an `admin` one were the same to it. And a second such surface would
        have copied it.

        Setup mode is honoured exactly as the other decorators honour it: with
        no operator credential configured at all, every caller is admin, and
        the live stream is no different from the dashboard it feeds.
        """
        def decorator(f):
            @wraps(f)
            def decorated_function(*args, **kwargs):
                if self.is_setup_mode():
                    request.current_user = {'username': SETUP_USERNAME,
                                            'role': 'admin'}
                    return f(*args, **kwargs)

                session_id = request.cookies.get('certmate_session')
                user = (self.validate_session(session_id)
                        if session_id else None)
                if not user:
                    # No redirect, even for a browser: an EventSource cannot
                    # follow one usefully, and a 302 to the login page would
                    # arrive as an opaque stream error. 401 lets the client
                    # decide to reconnect after logging in.
                    return {'error': 'Unauthenticated',
                            'code': 'SESSION_REQUIRED'}, 401

                if (ROLE_HIERARCHY.get(user.get('role'), -1)
                        < ROLE_HIERARCHY.get(min_role, 999)):
                    self._log_rbac_denial(user=user, required_role=min_role,
                                          endpoint=request.path)
                    return {'error': f'{min_role} privileges required',
                            'code': 'INSUFFICIENT_ROLE'}, 403

                request.current_user = user
                return f(*args, **kwargs)

            decorated_function._certmate_protection = (
                f'require_session_role:{min_role}')
            return decorated_function

        decorator._certmate_protection = f'require_session_role:{min_role}'
        return decorator

    def require_role(self, min_role):
        """Decorator factory requiring a minimum role level.

        Usage::

            @auth_manager.require_role('operator')
            def create_cert(): ...
        """
        def decorator(f):
            @wraps(f)
            def decorated_function(*args, **kwargs):
                denial = self.authorize(min_role)
                if denial is not None:
                    return denial
                return f(*args, **kwargs)
            decorated_function._certmate_protection = f'require_role:{min_role}'
            return decorated_function
        # flask-restx resources declare protection as
        # `method_decorators = [auth.require_role('viewer')]`, which stores
        # this factory's product — the decorator itself, never applied here.
        # Marking it too lets the route enumeration read protection off a
        # Resource class without instantiating or calling anything.
        decorator._certmate_protection = f'require_role:{min_role}'
        return decorator

    def authorize(self, min_role):
        """Authenticate the request and check it has *min_role*.

        Returns None when it does, having set `request.current_user`, or the
        response that refuses it. What `require_role` does, as a call: the
        decorator uses it, and so does the check that runs before a request's
        body is validated (`authorize_before_validation` in the factory), so
        the two cannot answer differently.
        """
        user, err = self._authenticate_request()
        if err is not None:
            # When a browser hits an HTML page route without a
            # session, return a 302 to /login?next=<path> instead
            # of the API-style 401 JSON. Without this the user
            # sees a bare {"code":"AUTH_HEADER_MISSING",…} body
            # in the browser tab — disorienting because the
            # adjacent dashboard route (`/`) already redirects
            # cleanly via its hand-rolled flow. /api/ paths and
            # non-HTML clients keep getting the JSON response.
            if self._is_browser_html_request():
                from flask import redirect, url_for
                return redirect(url_for('login_page', next=request.path))
            return err

        # current_user is set here only after auth is known to
        # have succeeded; downstream code that reads it can trust
        # the value is fresh from this request, not a leftover.
        request.current_user = user

        user_level = ROLE_HIERARCHY.get(user.get('role'), -1)
        required_level = ROLE_HIERARCHY.get(min_role, 999)
        if user_level < required_level:
            # Audit + log every role denial so privilege-enumeration
            # attempts surface in the audit trail instead of vanishing
            # behind a silent 403 (2026-05-12 API auth audit, F-2).
            self._log_rbac_denial(
                user=user,
                required_role=min_role,
                endpoint=request.path,
            )
            # A browser navigating to a role-gated HTML page (e.g. an
            # operator opening /settings) should land on a styled page
            # inside the app chrome — with the nav still present so they
            # can move to a tab they can use — instead of a bare JSON
            # body they can only escape with the back button (#256).
            # /api/ paths and non-HTML clients keep the machine-readable
            # 403 so programmatic callers are unaffected.
            if self._is_browser_html_request():
                from flask import render_template
                return render_template(
                    '403.html',
                    required_role=min_role,
                    current_role=user.get('role'),
                ), 403
            return {'error': f'{min_role} privileges required',
                    'code': 'INSUFFICIENT_ROLE'}, 403
        return None

    def _log_rbac_denial(self, user, required_role, endpoint):
        """Record an RBAC role-level denial.

        Always emits a structured warning on the application logger so the
        signal is present even when no AuditLogger is wired. When one IS
        wired (the production path), also writes a structured audit
        entry via log_authz_denied so the denial sits in the same log
        admins already scan.
        """
        username = (user or {}).get('username')
        actual_role = (user or {}).get('role')
        try:
            from flask import request as _request
            ip = _request.remote_addr
        except Exception:
            # Outside a request context — a scheduled job, a CLI call — there
            # is no address to record. The warning below still goes out with
            # everything else it knows.
            ip = None

        # The endpoint is the request's own path and the user's name and role come
        # from a record an administrator can edit: every value is scrubbed, as
        # in the scope denial above, so none of them can end the line.
        logger.warning(
            "RBAC denial: user=%s role=%s required=%s endpoint=%s ip=%s",
            scrub_log_value(username), scrub_log_value(actual_role), scrub_log_value(required_role),
            scrub_log_value(endpoint), scrub_log_value(ip),
        )

        if self._audit_logger is not None:
            try:
                self._audit_logger.log_authz_denied(
                    operation='access',
                    resource_type='endpoint',
                    resource_id=endpoint,
                    reason=f'role={actual_role} below required {required_role}',
                    user=username,
                    ip_address=ip,
                )
            except Exception as e:
                logger.debug(f"Failed to write RBAC denial audit entry: {e}")

    def validate_api_token(self, token):
        """Validate API token against legacy token and scoped keys."""
        return self.authenticate_api_token(token) is not None
