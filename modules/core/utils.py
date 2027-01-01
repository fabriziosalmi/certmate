"""
This module contains self-contained utility functions for the CertMate application.

These functions handle tasks like data validation, security token generation,
and the creation of configuration files for certbot DNS plugins. They do not
depend on the Flask application context or global configuration variables.
"""
import dataclasses
import ipaddress
import json
import logging
import os
import re
import secrets
import string
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.parse import urlparse

# stdlib only, like every other import in this file: the module deliberately
# has no intra-package imports, which is what lets everything else import it
# without thinking about order.
logger = logging.getLogger(__name__)


def utc_now() -> datetime:
    """Drop-in replacement for the deprecated datetime.utcnow(): a UTC-now
    timestamp returned as a *naive* datetime, preserving on-disk format
    compatibility with timestamps written by older versions of CertMate."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def utc_now_iso() -> str:
    """ISO-8601 string of the current UTC time, naive shape (no offset)."""
    return utc_now().isoformat()

# =============================================
# MODULE-LEVEL CONSTANTS
# =============================================

# Constants for API token validation
_MIN_TOKEN_LENGTH = 32  # Increased minimum for better security
_MAX_TOKEN_LENGTH = 512
# Distinct characters, a floor and not a measure of strength. It used to be 12,
# which a RANDOM token over a 16-symbol alphabet fails by chance: 1.70% of the
# 32-character hex tokens `openssl rand -hex 16` makes have fewer than 12 (exact:
# 1.7e-2), and a token refused here is refused at startup, so the service does not
# come up. At 8 the same figure is 3.6e-8, and what the floor is for, a token built
# from a handful of symbols, is still refused (and by the repetition check below).
_MIN_UNIQUE_CHARS = 8
# Share of a token's 3-character windows that must differ from each other. A token
# made of a short unit repeated has few distinct windows (`abc` x21: 5%, a phrase
# said twice: 53%); a random one has nearly all of them different (never under
# 82.6% in 200,000 samples of each generator the documentation names, mostly
# above 90%). 0.7 sits between the two with room on both sides.
_MIN_TRIGRAM_VARIETY = 0.7
# Placeholder and classic-weak values, matched as substrings anywhere in the
# token. Deliberately NOT generic nouns: 'api', 'key', 'token', 'secret',
# 'admin', 'test', 'demo', 'default' and 'example' used to be in this set, and
# any of them appearing ANYWHERE rejected the token — so
# `certmate-api-token-<32 random chars>` was refused while being perfectly
# strong. That refusal was not a warning the operator could act on: the token
# was dropped, a random one generated in its place, and the instance came up
# with no operator credential at all (see _bearer_token_from_env_or_generate).
# What actually protects against a guessable token is the length floor and the
# character-variety floor below. This set exists only to catch a value copied
# out of the documentation without editing it; note that the value we ship in
# .env.example ('your_secure_api_token_here') is 26 characters and is already
# refused by _MIN_TOKEN_LENGTH, so it does not depend on this list.
_WEAK_TOKEN_PATTERNS = {
    'password', '12345', 'qwerty', 'letmein', 'change-this', 'change_this',
    'changeme', 'your_token_here', 'your_secure_api_token_here',
    'your_super_secure_api_token_here_change_this',
}

# A mapping of DNS providers to their required credential fields for validation.
_DNS_PROVIDER_CREDENTIALS = {
    'cloudflare': ['api_token'],
    'route53': ['access_key_id', 'secret_access_key'],
    'azure': ['subscription_id', 'resource_group', 'tenant_id', 'client_id', 'client_secret'],
    'google': ['project_id', 'service_account_key'],
    'powerdns': ['api_url', 'api_key'],
    'digitalocean': ['api_token'],
    'linode': ['api_key'],
    'gandi': ['api_token'],
    'ovh': ['endpoint', 'application_key', 'application_secret', 'consumer_key'],
    'namecheap': ['username', 'api_key'],
    'arvancloud': ['api_key'],
    'infomaniak': ['api_token'],
    'acme-dns': ['api_url', 'username', 'password', 'subdomain'],
    'duckdns': ['api_token'],
    'vultr': ['api_key'],
    'dnsmadeeasy': ['api_key', 'secret_key'],
    'nsone': ['api_key'],
    'rfc2136': ['nameserver', 'tsig_key', 'tsig_secret'],
    'hetzner': ['api_token'],
    'hetzner-cloud': ['api_token'],
    'porkbun': ['api_key', 'secret_key'],
    'godaddy': ['api_key', 'secret'],
    'he-ddns': ['username', 'password'],
    'dynudns': ['token'],
    'edgedns': ['client_token', 'client_secret', 'access_token', 'host'],
    'desec': ['api_token'],
    'scaleway': ['application_token'],
    'solidserver': ['host', 'username', 'password', 'dns_name'],
    # Admin-supplied hook scripts (#286): the auth hook is the only hard
    # requirement; the cleanup hook is optional.
    'custom-script': ['auth_hook']
}

# A mapping of multi-provider names to their certbot plugin .ini filename.
_MULTI_PROVIDER_PLUGIN_FILES = {
    'vultr': 'vultr.ini', 'dnsmadeeasy': 'dnsmadeeasy.ini', 'nsone': 'nsone.ini',
    'rfc2136': 'rfc2136.ini', 'hetzner': 'hetzner.ini', 'hetzner-cloud': 'hetzner-cloud.ini',
    'porkbun': 'porkbun.ini', 'godaddy': 'godaddy.ini', 'he-ddns': 'he-ddns.ini',
    'dynudns': 'dynudns.ini', 'desec': 'desec.ini', 'scaleway': 'scaleway.ini'
}

# A data-driven template for building multi-provider config files.
# Maps the final .ini key to the key from the input config_data dictionary.
# A tuple value indicates an optional key: (input_key, default_value)
# The ini key MUST be <entry_point_name with '-'->'_'>_<credential var> as
# derived by certbot's dns_common (see Authenticator.dest); each mapping is
# pinned against the plugin source by
# tests/test_provider_credential_key_contract.py.
_MULTI_PROVIDER_TEMPLATE_MAP = {
    'vultr': {'dns_vultr_key': 'api_key'},
    'dnsmadeeasy': {'dns_dnsmadeeasy_api_key': 'api_key', 'dns_dnsmadeeasy_secret_key': 'secret_key'},
    'nsone': {'dns_nsone_api_key': 'api_key'},
    'rfc2136': {
        'dns_rfc2136_server': 'nameserver',
        'dns_rfc2136_name': 'tsig_key',
        'dns_rfc2136_secret': 'tsig_secret',
        'dns_rfc2136_algorithm': ('tsig_algorithm', 'HMAC-SHA512')
    },
    'hetzner': {'dns_hetzner_api_token': 'api_token'},
    'hetzner-cloud': {'dns_hetzner_cloud_api_token': 'api_token'},
    'porkbun': {'dns_porkbun_key': 'api_key', 'dns_porkbun_secret': 'secret_key'},
    'godaddy': {'dns_godaddy_key': 'api_key', 'dns_godaddy_secret': 'secret'},
    'he-ddns': {'dns_he_ddns_username': 'username', 'dns_he_ddns_password': 'password'},
    # certbot-dns-dynudns registers its entry point as 'dns-dynu' with the
    # credential var 'auth-token', so the ini key prefix is dns_dynu_, not
    # dns_dynudns_ (see the plugin-name override in GenericMultiProviderStrategy).
    'dynudns': {'dns_dynu_auth_token': 'token'},
    'desec': {'dns_desec_token': 'api_token'},
    'scaleway': {'dns_scaleway_application_token': 'application_token'},
}


# =============================================
# VALIDATION FUNCTIONS
# =============================================

def validate_email(email: str) -> Tuple[bool, str]:
    """
    Validate email address format with enhanced structural and domain checks.
    """
    if not email or not isinstance(email, str):
        return False, "Email address is required and must be a string."

    email = email.strip()
    if len(email) > 254:
        return False, "Email address is too long (maximum 254 characters)."
    if email.count('@') != 1:
        return False, "Invalid email format (must contain exactly one '@' symbol)."

    local_part, domain_part = email.split('@', 1)

    if not local_part or len(local_part) > 64:
        return False, "Invalid email format (local part is missing or too long)."
    if not re.fullmatch(r"^[a-zA-Z0-9_!#$%&'*+/=?`{|}~^.-]+$", local_part):
         return False, "Invalid characters in the local part of the email."

    if not domain_part:
        return False, "Invalid email format (domain part is missing)."
    domain_pattern = re.compile(
        r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+'
        r'[a-zA-Z]{2,}$'
    )
    if not domain_pattern.fullmatch(domain_part):
        return False, "Invalid domain name format in email address."
        
    return True, email.lower()


def validate_domain(domain: str) -> Tuple[bool, str]:
    """
    Validate a domain name with enhanced structural checks for RFC compliance.
    """
    if not domain or not isinstance(domain, str):
        return False, "Domain is required and must be a string."
    
    domain = domain.strip().lower()
    
    if domain.startswith(('http://', 'https://')):
        try:
            url = urlparse(domain)
            domain = url.netloc.removesuffix(f':{url.port}')
            if not domain:
                return False, "Could not extract a valid domain from the provided URL."
        except ValueError:
            # urlparse raises ValueError on a malformed IPv6 literal or a
            # non-numeric port, and nothing else.
            return False, "Invalid URL format provided."
            
    # A single trailing dot is the root-anchored FQDN form: what `dig +short`
    # prints, and what this project's own CNAME examples are written with
    # (docs/dns-providers.md). Everything downstream already strips it —
    # certificates.py and dns_alias_hook.py both rstrip('.') — and only this
    # function refused it, so an operator pasting a record straight out of a
    # zone file got "Domain labels cannot be empty". Exactly one dot: a name
    # ending in '..' stays malformed and is caught below.
    if domain.endswith('.') and not domain.endswith('..'):
        domain = domain[:-1]

    domain_to_validate = domain[2:] if domain.startswith('*.') else domain

    if len(domain_to_validate) > 253 or '..' in domain_to_validate:
        return False, "Domain is too long or contains consecutive dots."

    labels = domain_to_validate.split('.')
    if len(labels) < 2:
        return False, "Invalid domain format (e.g., must be like 'example.com')."
    
    label_pattern = re.compile(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$')
    
    for i, label in enumerate(labels):
        if not label:
            return False, "Domain labels cannot be empty."
        if len(label) > 63:
            return False, f"Domain label '{label}' is too long (maximum 63 characters)."
        
        is_last_label = (i == len(labels) - 1)
        # isascii() as well as isalpha(): isalpha() is true for any Unicode
        # letter, so 'example.c\u03bfm' (a Greek omicron) and 'example.\u00e7om'
        # passed here while DOMAIN_RE, which every other route uses, refuses
        # them. Create then made the directory, certbot refused the name, and
        # the directory stayed: absent from the list and refused by DELETE,
        # since the route that deletes it validates with DOMAIN_RE. An
        # internationalised name is written in Punycode, which is ASCII.
        if is_last_label and (not (label.isascii() and label.isalpha()) or len(label) < 2):
            return False, f"Invalid Top-Level Domain (TLD): '{label}'."
        if not is_last_label and not label_pattern.fullmatch(label):
             return False, f"Invalid format for domain label: '{label}'."

    return True, domain


def is_ip_identifier(value: str) -> bool:
    """True when *value* is an IP-address literal rather than a domain name.

    A certificate identifier is a domain name everywhere today. Let's Encrypt
    also issues for an IP address, but only in the short-lived profile and only
    over HTTP-01 (#1130). This is the one place that classifies which kind a
    request carries, so the issuance path can branch on it without re-parsing.
    Accepts IPv6 too (so the issuance path can recognise and then refuse it with
    a reason); validate_ip_identifier is what decides issuability.
    """
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def validate_ip_identifier(value: str) -> tuple[bool, str]:
    """Validate an IP-address certificate identifier (#1130).

    Returns ``(True, canonical)`` for a globally-routable IPv4 literal, else
    ``(False, reason)``.

    IPv6 is refused for now: an IPv6 literal's colons cannot be one path
    segment, and the certificate-name-separate-from-the-domain split that would
    fix that is #854, so IPv6 IP certificates wait on it.

    Only globally-routable addresses are accepted. Let's Encrypt validates an IP
    over HTTP-01 by connecting to it, so a private, loopback, link-local, CGNAT,
    multicast, unspecified or otherwise reserved address (the RFC 5737
    documentation ranges included) could never be validated; refusing it here
    names the reason instead of failing deep in issuance.
    """
    if not value or not isinstance(value, str):
        return False, "IP address is required and must be a string."
    text = value.strip()
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False, f"Not a valid IP address: {text!r}."
    if ip.version == 6:
        return False, (
            "IPv6 certificate identifiers are not supported yet: an IPv6 "
            "literal cannot be a certificate name on disk, which waits on #854.")
    # is_global already excludes private, loopback, link-local, CGNAT,
    # unspecified and the reserved/documentation ranges, but it is True for
    # multicast (224.0.0.0/4), which is not a host that could answer HTTP-01.
    if ip.is_multicast or not ip.is_global:
        return False, (
            f"{ip} is not a globally-routable unicast address, so Let's Encrypt "
            "could not validate it over HTTP-01.")
    return True, str(ip)


def cert_name_for_ip(value: str) -> str:
    """The on-disk lineage name for an IP identifier: ``192.0.2.1`` -> ``ip-192-0-2-1``.

    A certificate is keyed on its name, which for a DNS certificate is the
    domain. An IP has no domain, so it gets a derived name that is a single safe
    path segment (``domain_paths.is_path_safe_segment``): the dots become dashes
    so the whole address reads as one segment. IPv4 only, as validate_ip_identifier
    accepts only IPv4 for now.
    """
    return "ip-" + str(value).strip().replace(".", "-")


_IP_CERT_NAME_RE = re.compile(r'^ip-(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})\Z')


def ip_for_cert_name(name: str) -> str | None:
    """The address an IP certificate's name stands for: ``ip-192-0-2-1`` -> ``192.0.2.1``.

    The inverse of cert_name_for_ip, and the one test of whether a certificate
    name is an IP certificate's. None for anything else. A DNS name can never
    match, since a domain has a dot and this name has none; and only the
    canonical spelling does, since IPv4Address refuses a leading zero
    (``ip-010-0-0-1``), so no second name can stand for the same address.

    It answers what the name is, not whether the address could be issued for
    today: that is validate_ip_identifier's question, asked at issuance.
    """
    if not isinstance(name, str):
        return None
    match = _IP_CERT_NAME_RE.match(name)
    if not match:
        return None
    try:
        return str(ipaddress.IPv4Address('.'.join(match.groups())))
    except ValueError:
        return None


def certificate_host(name: str, metadata: Any = None) -> str:
    """Where the certificate named *name* is served: what to connect to, probe
    or look up for it.

    A certificate's name identifies it (its directory, its settings entry, the
    routes about it) and is its host unless something says otherwise (#854).
    Two things do: its *metadata* (``metadata.json``) carrying ``host``, for a
    certificate named apart from its domain, and the name of an IP
    certificate, ``ip-<dashed>``, which is served at the address. Every place
    that goes looking for a certificate asks this rather than using the name
    as a host, which found a host called ``ip-203-0-113-5``.

    A ``host`` that is not a host name is not used, and the name stands, as it
    would with no metadata.
    """
    host = metadata.get('host') if isinstance(metadata, dict) else None
    if isinstance(host, str):
        # Imported here, not at the top: this module has no intra-package
        # imports at module level (see the note under its imports).
        from .domain_paths import DOMAIN_RE
        if DOMAIN_RE.match(host):
            return host
    return ip_for_cert_name(name) or name


def validate_certificate_name(name: str) -> tuple[bool, str]:
    """Validate the name of a certificate that exists, or is registered.

    A certificate is named for its domain, or for its address when it is an IP
    certificate (#1130), whose name is the derived ``ip-<dashed>``. Returns
    ``(True, name)`` with the domain normalised as validate_domain does, else
    ``(False, reason)``. For the checks that ask about a name CertMate gave a
    certificate: a settings entry, a lineage to repair, a reissue. A new
    certificate's name is still a domain or an address, never this form.
    """
    if ip_for_cert_name(name):
        return True, name
    return validate_domain(name)


def find_covering_zone(fqdn: str, zones: List[str]) -> Optional[str]:
    """Return the longest zone in *zones* that covers *fqdn*, or None.

    Used by providers that need an explicit DNS-zone identity at cert
    issuance time (Azure DNS is the only one today; the certbot plugins
    for Cloudflare, Route53, Google etc. walk parent labels themselves
    so CertMate does not pre-resolve a zone for them).

    Semantics:

    * Leading ``*.`` is stripped from the FQDN — the ACME TXT challenge
      for a wildcard lives under the bare apex, not the wildcard form.
    * Comparison is case-insensitive and tolerant of trailing dots.
    * Longest-match wins. For ``api.staging.example.com`` with zones
      ``staging.example.com`` and ``example.com`` both present, the
      result is ``staging.example.com`` — the operator's intent is the
      most specific zone the IdP actually hosts.
    * **TLD guard**: candidate zones with fewer than two labels (e.g.
      ``com``, ``tv``) are silently skipped. Discovery layers never
      surface a bare TLD because providers don't host the root, but the
      guard is defence-in-depth so a misconfigured zone list cannot
      lead CertMate to attempt a TLD-wide match. Multi-label public
      suffixes (``co.uk``, ``com.br``) are NOT special-cased — they
      pass the gate and are matched structurally like any other
      ≥2-label zone. An operator who legitimately runs a hosted zone
      at that level still gets the correct longest match.
    """
    if not fqdn or not zones:
        return None
    name = fqdn.strip().lower().rstrip('.')
    if name.startswith('*.'):
        name = name[2:]
    if not name:
        return None

    best: Optional[str] = None
    best_len = -1
    for raw in zones:
        if not raw or not isinstance(raw, str):
            continue
        zone = raw.strip().lower().rstrip('.')
        if not zone or zone.count('.') < 1:
            # <2 labels — TLD guard
            continue
        if name == zone or name.endswith('.' + zone):
            if len(zone) > best_len:
                best = zone
                best_len = len(zone)
    return best


def validate_api_token(token: str) -> Tuple[bool, str]:
    """
    Validate an API token for strength, format, and complexity.
    Enhanced security validation with cryptographic strength checks.
    """
    if not token or not isinstance(token, str):
        return False, "API token is required and must be a string."
    
    token = token.strip()
    
    # Check minimum and maximum length
    if not (_MIN_TOKEN_LENGTH <= len(token) <= _MAX_TOKEN_LENGTH):
        return False, f"API token length must be between {_MIN_TOKEN_LENGTH} and {_MAX_TOKEN_LENGTH} characters."
    
    # Check for weak patterns (case insensitive)
    token_lower = token.lower()
    for pattern in _WEAK_TOKEN_PATTERNS:
        if pattern in token_lower:
            return False, f"API token must not contain weak patterns like '{pattern}'."
    
    # Check character variety for entropy
    unique_chars = len(set(token))
    if unique_chars < _MIN_UNIQUE_CHARS:
        return False, f"API token lacks character variety (must have at least {_MIN_UNIQUE_CHARS} unique characters)."
    
    # Additional security checks
    # Check for repetition. This counted how many times any one 3-character window
    # occurs and refused the token at a third occurrence, which is not a property of
    # a weak token: in 64 hex characters (62 windows over 4096 possible ones) some
    # window turns up three times by chance in about 1 token in 580, and the token
    # `openssl rand -hex 32` makes was refused at startup. What distinguishes a
    # repetitive token is how FEW of its windows are different, so that is measured.
    windows = len(token) - 2
    distinct = len({token[i:i + 3] for i in range(windows)})
    if distinct < windows * _MIN_TRIGRAM_VARIETY:
        return False, "API token contains too many repeating patterns."
    
    # Check character type distribution for better entropy
    has_upper = any(c.isupper() for c in token)
    has_lower = any(c.islower() for c in token)
    has_digit = any(c.isdigit() for c in token)
    
    char_types = sum([has_upper, has_lower, has_digit])
    if char_types < 2:
        return False, "API token must contain at least 2 character types (uppercase, lowercase, digits)."
    
    return True, token


# =============================================
# CERTIFICATE KEY OPTIONS
# =============================================

# RSA key sizes accepted by certbot's --rsa-key-size; matches LE/ZeroSSL
# guidance and the upstream cryptography defaults. 1024 is excluded
# (insecure) and 8192 is excluded (no real-world need, slow handshakes).
KEY_TYPE_RSA = 'rsa'
KEY_TYPE_ECDSA = 'ecdsa'
VALID_KEY_TYPES = frozenset({KEY_TYPE_RSA, KEY_TYPE_ECDSA})
VALID_RSA_KEY_SIZES = frozenset({2048, 3072, 4096})
# secp521r1 is intentionally excluded: certbot accepts it but Let's Encrypt
# rejects it as of 2026, and most consumers (browsers, load balancers) only
# implement secp256r1/secp384r1.
VALID_ELLIPTIC_CURVES = frozenset({'secp256r1', 'secp384r1'})


def validate_key_options(
    key_type: Optional[str],
    key_size: Optional[int],
    elliptic_curve: Optional[str],
) -> Tuple[bool, str]:
    """Validate the cert key-shape inputs that flow from API/UI to certbot.

    Returns ``(True, '')`` on success and ``(False, message)`` on failure.

    All three inputs may be ``None`` to mean "use the default" — this function
    treats ``None`` for ``key_type`` as a request to skip validation entirely
    so callers can hand it untouched API payloads. When ``key_type`` is set,
    ``key_size`` and ``elliptic_curve`` are mutually exclusive (one applies to
    RSA, the other to ECDSA).
    """
    if key_type is None:
        # Caller hasn't picked a type; size/curve must also be absent or we
        # have an inconsistent shape (e.g. {'key_size': 4096} with no type).
        if key_size is not None or elliptic_curve is not None:
            return False, "key_size/elliptic_curve require key_type to be set"
        return True, ''

    if key_type not in VALID_KEY_TYPES:
        return False, f"key_type must be one of {sorted(VALID_KEY_TYPES)}, got {key_type!r}"

    if key_type == KEY_TYPE_RSA:
        if elliptic_curve is not None:
            return False, "elliptic_curve is not valid for key_type='rsa'"
        if key_size is None:
            return False, "key_size is required when key_type='rsa'"
        if key_size not in VALID_RSA_KEY_SIZES:
            return False, f"key_size must be one of {sorted(VALID_RSA_KEY_SIZES)}, got {key_size!r}"
        return True, ''

    # key_type == 'ecdsa'
    if key_size is not None:
        return False, "key_size is not valid for key_type='ecdsa'"
    if elliptic_curve is None:
        return False, "elliptic_curve is required when key_type='ecdsa'"
    if elliptic_curve not in VALID_ELLIPTIC_CURVES:
        return False, f"elliptic_curve must be one of {sorted(VALID_ELLIPTIC_CURVES)}, got {elliptic_curve!r}"
    return True, ''


# =============================================
# CERTBOT STDERR SANITIZER
# =============================================

# Matches a single line of the form `key = value` where `key` carries a
# credential-bearing name fragment. certbot-dns-azure and a few other
# plugins echo the credentials file line-by-line on parse error, so the
# offending value would otherwise round-trip into a 422 JSON response.
# Anchored on word-start so substrings like "monkeysecret" don't fire
# but `dns_azure_sp_client_secret = ...` does.
_CERTBOT_STDERR_CREDENTIAL_LINE_RE = re.compile(
    # NB: digits in the character class — provider names like
    # ``route53`` carry digits, and stripping them from the alphabet
    # would skip ``dns_route53_access_key_id`` entirely.
    r'(?im)^\s*([A-Za-z0-9_]*(?:secret|token|password|key|credential|hmac|api_bearer)[A-Za-z0-9_]*)\s*=\s*.+$'
)

# Matches absolute paths to per-provider credential .ini files
# (letsencrypt/config/<provider>.ini and friends). The path itself is
# not a credential, but operator-side troubleshooting hints already
# point operators at the path via the log, and stripping it from the
# client-facing error message is consistent with the general policy of
# not echoing internal paths.
_CERTBOT_CONFIG_PATH_RE = re.compile(
    r'(?i)(?:[\w\-./]+/)?letsencrypt/config/[A-Za-z0-9_\-.]+\.(?:ini|json)'
)

# Hard cap on the sanitized stderr we surface to API clients. Certbot's
# verbose mode can emit several KB; the client doesn't need the full
# trace (which is in the application log), and a huge payload is its
# own DoS shape.
_CERTBOT_STDERR_MAX_BYTES = 4096


# What a CA says when it refuses because a limit was reached, rather than
# because anything about the request was wrong. Kept as data, and in one place,
# because two callers ask the same question for different purposes: the API
# turns it into a message and a code, and the metrics layer turns it into
# certmate_acme_rate_limit_hits_total. A second copy of these markers would
# drift, and the failure mode of the drift is silent — an alert that never
# fires while the operator is being rate limited.
#
# The strings are Boulder's (Let's Encrypt) and the wording other ACME CAs
# copied from it. Matched case-insensitively against certbot's stderr.
# Deliberately NOT a bare 'rate limit': a DNS provider's API says that too, and
# counting a Cloudflare throttle as an ACME rate limit would put the wrong
# number in front of the operator at the worst moment. The ACME error type is
# in certbot's output for every one of these, so the first marker is the
# reliable one and the rest are the human-readable text people search for.
_ACME_RATE_LIMIT_MARKERS = (
    'ratelimited',                    # urn:ietf:params:acme:error:rateLimited
    'too many certificates',
    'too many failed authorizations',
    'too many currently pending authorizations',
    'too many new orders',
    'too many registrations',
    # Let's Encrypt's registrations limit: "too many new registrations (10)
    # from this IP address" (UX audit P22, review). Its rate-limit answers
    # also point at its rate-limits page.
    'too many new registrations',
    'letsencrypt.org/docs/rate-limits',
)


def is_acme_rate_limit(reason) -> bool:
    """Did the CA refuse this because a rate limit was reached?

    Worth distinguishing from every other issuance failure because it is the
    one an operator cannot fix by retrying — retrying is what causes it — and
    because the remedy (wait, or use a different account) is unlike any other.
    """
    return any(marker in str(reason or '').lower()
               for marker in _ACME_RATE_LIMIT_MARKERS)


def classify_renewal_error(reason: str) -> tuple:
    """Map a renewal failure reason to a (user_message, code) pair.

    The renew endpoints used to return an opaque ``"Certificate renewal failed"``
    with HTTP 500, hiding diagnosable conditions. The most common one is a
    *broken renewal configuration*: certbot's ``renewal/<domain>.conf`` bakes
    absolute paths and expects the ``live/`` cert to be a symlink, so after the
    data directory moves (e.g. a cert created on the host then mounted into the
    container, or a relocated volume) certbot reports a ``parsefail`` and skips
    the lineage. That is not a server fault — it is actionable: reissue.

    Returns the clean broken-config message (no host paths leaked) with code
    ``RENEWAL_CONFIG_BROKEN`` for that case, else a generic pair the caller can
    pad with the sanitized reason.
    """
    low = (reason or '').lower()
    if 'no private key anywhere' in low:
        # ReissueRequired (#966): checked first, because a lineage with no
        # key would otherwise read as the broken-config case below.
        return (
            "This certificate has no private key left to renew with (typically "
            "after restoring a share-safe backup). Reissue it: that issues a "
            "new key.",
            'REISSUE_REQUIRED',
        )
    broken_markers = ('parsefail', 'renewal configuration', 'is broken', 'to be a symlink')
    if any(marker in low for marker in broken_markers):
        return (
            "This certificate's renewal configuration is broken: its certbot "
            "config references paths that no longer exist. Use Edit & Reissue "
            "to regenerate the certificate.",
            'RENEWAL_CONFIG_BROKEN',
        )
    if 'not configured' in low and ('account' in low or 'dns provider' in low):
        return (
            "The DNS provider account this certificate uses is no longer "
            "configured. Re-add it in Settings → DNS, then retry the renewal.",
            'DNS_ACCOUNT_NOT_CONFIGURED',
        )
    if is_acme_rate_limit(low):
        return (
            "The certificate authority refused this because a rate limit was "
            "reached, not because anything is wrong with the request. Retrying "
            "makes it worse: wait for the window to pass, or issue from a "
            "different ACME account. The server log carries the CA's own text, "
            "which names the limit and when it resets.",
            'ACME_RATE_LIMITED',
        )
    return ('Certificate renewal failed', 'RENEWAL_FAILED')


CERTBOT_OUTPUT_TRUNCATED = (
    "\n[…truncated; certbot's full log is logs/letsencrypt.log in the "
    "certificate's directory]")


def sanitize_certbot_stderr(stderr_text: str) -> str:
    """Strip credential material from a certbot stderr blob before it
    is sent to an API client.

    What gets stripped:

    * Lines of the form ``<name>_secret = ...``, ``<name>_token = ...``,
      ``<name>_password = ...``, ``<name>_key = ...``, ``<name>_credential = ...``,
      ``<name>_hmac = ...`` and ``api_bearer = ...``. Some certbot plugins
      (notably ``certbot-dns-azure``) echo the offending config line
      verbatim when they fail to parse, which round-tripped the secret
      value into the API response.
    * Credential file paths (``letsencrypt/config/<provider>.ini``) are
      replaced with ``<credential file>``. Not secret per se but
      consistent with not echoing internal paths to API consumers.

    What is preserved:

    * ACME server errors, plugin error narration, DNS verification
      failures, hint URLs, exit codes — everything an operator needs
      to figure out why a renewal failed.

    Both call sites, create and renew, log this sanitised copy too: the
    unredacted stderr is written nowhere. (This docstring used to say the
    opposite, which is the sentence someone reads before "restoring" the raw
    log line.)
    """
    if not stderr_text:
        return ''
    text = str(stderr_text)
    text = _CERTBOT_STDERR_CREDENTIAL_LINE_RE.sub(lambda m: f'{m.group(1)} = [REDACTED]', text)
    text = _CERTBOT_CONFIG_PATH_RE.sub('<credential file>', text)
    if len(text) > _CERTBOT_STDERR_MAX_BYTES:
        # Not "see the application log": that gets this same truncated copy.
        # certbot's own debug log (--logs-dir) has the whole run.
        text = text[:_CERTBOT_STDERR_MAX_BYTES] + CERTBOT_OUTPUT_TRUNCATED
    return text


# =============================================
# SECURITY & TOKEN FUNCTIONS
# =============================================

def generate_secure_token(length: int = 40) -> str:
    """
    Generate a cryptographically secure, random string for API authentication.
    Enhanced to ensure compliance with stronger validation requirements.
    """
    if not isinstance(length, int) or length < _MIN_TOKEN_LENGTH:
        raise ValueError(f"Token length must be an integer of at least {_MIN_TOKEN_LENGTH} characters for security.")
    
    # Ensure we have a good mix of character types for better entropy
    alphabet_upper = string.ascii_uppercase
    alphabet_lower = string.ascii_lowercase
    alphabet_digits = string.digits
    alphabet_all = alphabet_upper + alphabet_lower + alphabet_digits
    
    # Generate tokens until we get one that passes validation
    max_attempts = 100  # Prevent infinite loops
    for attempt in range(max_attempts):
        # Generate token with guaranteed character type diversity
        token_parts = []
        
        # Ensure at least one character from each type
        token_parts.append(secrets.choice(alphabet_upper))
        token_parts.append(secrets.choice(alphabet_lower))
        token_parts.append(secrets.choice(alphabet_digits))
        
        # Fill the rest with random characters
        for _ in range(length - 3):
            token_parts.append(secrets.choice(alphabet_all))
        
        # Shuffle to avoid predictable patterns
        secrets.SystemRandom().shuffle(token_parts)
        
        token = ''.join(token_parts)
        
        # Check if the generated token passes validation
        is_valid, _ = validate_api_token(token)
        if is_valid:
            return token
    
    # Fallback: if we can't generate a valid token after max_attempts,
    # raise an exception rather than return an invalid token
    raise RuntimeError(f"Failed to generate a valid token after {max_attempts} attempts")


# =============================================
# CERTBOT CONFIGURATION FILE CREATORS
# =============================================

def _create_config_file(plugin_name: str, content: str, suffix: str = ".ini") -> Path:
    """Generic helper to create a per-operation credentials file.

    The filename carries a random suffix so two concurrent operations on the
    SAME provider (e.g. renewing a.com and b.com, both Cloudflare) no longer
    write — and then delete in their ``finally`` — the same shared
    ``<plugin>.ini``, which raced one certbot run's credentials out from under
    another. Each caller deletes its own unique file. The directory is
    unchanged so the certbot-stderr path sanitizer still redacts these paths.
    """
    config_dir = Path("letsencrypt/config")
    config_dir.mkdir(parents=True, exist_ok=True)

    config_file = config_dir / f"{plugin_name}-{secrets.token_hex(8)}{suffix}"
    # Create the file 0600 ATOMICALLY: O_EXCL never follows a pre-planted
    # symlink at this (world-writable-dir) path, and the mode is set at open()
    # so the DNS-provider secret is never briefly world-readable under the
    # process umask (the old open()+chmod left a 0644 window).
    fd = os.open(str(config_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(content)
    return config_file

def create_eab_config(eab_kid: str, eab_hmac_key: str) -> Path:
    """A certbot config file (``-c``) holding a CA account's EAB pair (#1461).

    certbot logs its command line to its own log on every run; the contents of
    a config file it is given are not logged.
    """
    for value in (eab_kid, eab_hmac_key):
        if '\n' in value or '\r' in value:
            raise ValueError("An EAB credential cannot contain a line break")
    return _create_config_file(
        "certbot-eab", f"eab-kid = {eab_kid}\neab-hmac-key = {eab_hmac_key}\n")


def create_cloudflare_config(token: str) -> Path:
    """Create Cloudflare credentials file."""
    return _create_config_file("cloudflare", f"dns_cloudflare_api_token = {token}\n")

def create_azure_config(subscription_id: str, resource_group: str, tenant_id: str, client_id: str, client_secret: str, zone_domain: Union[str, List[str]]) -> Path:
    """Write the config ``azure_dns_hook`` reads, and return its path.

    Azure DNS-01 is answered by CertMate's own manual hook (``azure_dns_hook``),
    not by ``certbot-dns-azure``, which has no release for certbot 4 or later
    (#103). The file is JSON, 0600, one per operation, and removed by the caller
    when the operation ends, like every other credentials file here.

    * the service principal: ``tenant_id``, ``client_id``, ``client_secret``;
    * ``subscription_id`` and ``resource_group`` of the hosted zones;
    * ``zones``: the hosted zones to choose from. The hook takes the longest one a
      challenge name falls under, which is what lets a wildcard under a parent
      hosted zone (``*.example2.example.com`` under ``example.com``) land in the
      parent.

    ``zone_domain`` is a single zone (``str``, the legacy shape kept for callers
    that predate discovery) or a list of zones as
    ``resolve_zones_for_domains`` returns them.
    """
    if isinstance(zone_domain, str):
        zone_list = [zone_domain]
    else:
        zone_list = [z for z in (zone_domain or []) if z]
    if not zone_list:
        raise ValueError(
            "create_azure_config requires at least one zone (received empty list)"
        )
    content = json.dumps({
        'tenant_id': tenant_id,
        'client_id': client_id,
        'client_secret': client_secret,
        'subscription_id': subscription_id,
        'resource_group': resource_group,
        'zones': zone_list,
    })
    return _create_config_file("azure", content, suffix=".json")

def create_google_config(project_id: str, service_account_key: str) -> Path:
    """Write the Google Cloud DNS service-account JSON and return its path.

    ``certbot-dns-google`` takes the service-account JSON **itself** as
    ``--dns-google-credentials``: it calls
    ``google.auth.load_credentials_from_file`` on whatever path it is given.
    CertMate used to write an ini here (``dns_google_project_id`` /
    ``dns_google_service_account_key``) and hand certbot that ini, a format the
    plugin has never supported — every Google DNS-01 issuance failed with
    ``File ... is not a valid json file``. The project id is not part of any
    file either; it is its own CLI flag, ``--dns-google-project``. See #385.

    The service-account JSON is a live GCP private key. It previously landed at
    a FIXED path (``google-service-account.json``), written 0644-then-chmod, and
    was NEVER deleted — so a full cloud credential sat on disk indefinitely at a
    predictable location, and two concurrent Google issuances clobbered each
    other's key. Now: a per-operation random name, created 0600 atomically
    (O_EXCL), plus a best-effort sweep of orphaned key files from crashed or
    older runs (anything older than the certbot timeout is dead).

    ``project_id`` is accepted and ignored here so callers keep one obvious
    call shape; GoogleStrategy passes it to certbot as a flag."""
    config_dir = Path("letsencrypt/config")
    config_dir.mkdir(parents=True, exist_ok=True)
    # 1800s is not arbitrary: it is the certbot subprocess timeout used on both
    # the create and renew paths (certificates.py), so a key older than that
    # belongs to a run that is already dead and cannot be swept out from under
    # a live issuance. Left at the 3600 default this window was twice as long
    # as the rationale above claims, leaving a live GCP private key on disk for
    # an extra half hour after a crash.
    _sweep_orphaned_files(config_dir, "google-sa-*.json", max_age_seconds=1800)

    sa_file = config_dir / f"google-sa-{secrets.token_hex(8)}.json"
    fd = os.open(str(sa_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        f.write(service_account_key)

    return sa_file


def _sweep_orphaned_files(directory: Path, pattern: str, max_age_seconds: int = 3600) -> None:
    """Best-effort deletion of files matching *pattern* older than
    *max_age_seconds*. A live issuance cannot outlast the 1800s certbot timeout,
    so anything older is an orphan (crashed run, killed worker). Never raises."""
    try:
        cutoff = time.time() - max_age_seconds
        for p in directory.glob(pattern):
            try:
                if p.stat().st_mtime < cutoff:
                    p.unlink()
            except OSError:
                pass
    except OSError:
        pass

def create_powerdns_config(api_url: str, api_key: str, server_id: str = '') -> Path:
    """Write the config ``powerdns_dns_hook`` reads, and return its path.

    PowerDNS DNS-01 is answered by CertMate's own manual hook, not by
    ``certbot-dns-powerdns``, which no environment holding CertMate's pins can
    install. JSON, 0600, one per operation, removed by the caller when the
    operation ends. ``server_id`` is written only when set; the hook uses
    ``localhost`` otherwise, as PowerDNS does.
    """
    config = {'api_url': api_url, 'api_key': api_key}
    if str(server_id or '').strip():
        config['server_id'] = str(server_id).strip()
    return _create_config_file("powerdns", json.dumps(config), suffix=".json")

def create_digitalocean_config(api_token: str) -> Path:
    """Create DigitalOcean DNS credentials file."""
    return _create_config_file("digitalocean", f"dns_digitalocean_token = {api_token}\n")

def create_linode_config(api_key: str) -> Path:
    """Create Linode DNS credentials file."""
    content = f"dns_linode_key = {api_key}\ndns_linode_version = 4\n"
    return _create_config_file("linode", content)

def create_edgedns_config(client_token: str, client_secret: str, access_token: str, host: str) -> Path:
    """Create Akamai Edge DNS credentials file for certbot-plugin-edgedns.

    The plugin (akamai/certbot-plugin-edgedns v0.1.x) uses certbot's standard
    ``dns_common.CredentialsConfiguration``: a flat INI with no section header
    and keys prefixed by the plugin namespace (``edgedns_``). It does NOT
    consume a raw Akamai ``.edgerc`` file at this path — that path is reserved
    for the optional ``edgedns_edgerc_path`` indirection.

    Source: certbot_plugin_edgedns/edgedns.py:_validate_credentials reads
    self.credentials.conf('client_token') etc., which dns_common translates to
    the ``edgedns_<key>`` lookup against the INI.
    """
    content = (
        f"edgedns_client_token = {client_token}\n"
        f"edgedns_client_secret = {client_secret}\n"
        f"edgedns_access_token = {access_token}\n"
        f"edgedns_host = {host}\n"
    )
    return _create_config_file("edgedns", content)

def create_gandi_config(api_token: str) -> Path:
    """Create Gandi DNS credentials file."""
    return _create_config_file("gandi", f"dns_gandi_token = {api_token}\n")

def create_ovh_config(endpoint: str, application_key: str, application_secret: str, consumer_key: str) -> Path:
    """Create OVH DNS credentials file."""
    content = (
        f"dns_ovh_endpoint = {endpoint}\n"
        f"dns_ovh_application_key = {application_key}\n"
        f"dns_ovh_application_secret = {application_secret}\n"
        f"dns_ovh_consumer_key = {consumer_key}\n"
    )
    return _create_config_file("ovh", content)

def create_namecheap_config(username: str, api_key: str) -> Path:
    """Create Namecheap DNS credentials file."""
    content = f"dns_namecheap_username = {username}\ndns_namecheap_api_key = {api_key}\n"
    return _create_config_file("namecheap", content)

def create_arvancloud_config(api_key: str) -> Path:
    """Create ArvanCloud DNS credentials file.

    certbot-dns-arvancloud (0.1.0) requires the ``dns_arvancloud_api_token``
    property (certbot_dns_arvancloud/dns_arvancloud.py, _configure_credentials
    var ``api_token``); the previously written ``dns_arvancloud_api_key`` key
    made every ArvanCloud issuance fail with "Property not found".
    """
    content = f"dns_arvancloud_api_token = {api_key}\n"
    return _create_config_file("arvancloud", content)

def create_infomaniak_config(api_token: str) -> Path:
    """Create Infomaniak DNS credentials file."""
    return _create_config_file("infomaniak", f"dns_infomaniak_token = {api_token}\n")

def create_duckdns_config(api_token: str) -> Path:
    """Create DuckDNS credentials file.

    DuckDNS uses a single per-account token that grants write access to every
    subdomain owned by the account. The token is passed to certbot via the
    ``dns_duckdns_token`` INI key.
    """
    return _create_config_file("duckdns", f"dns_duckdns_token = {api_token}\n")


def create_acme_dns_config(api_url: str, username: str, password: str, subdomain: str) -> Path:
    """Create ACME-DNS credentials file."""
    config = {
        subdomain: {
            "username": username,
            "password": password,
            "fulldomain": subdomain,
            "subdomain": subdomain,
            "allowfrom": []
        }
    }
    content = json.dumps(config, indent=4)
    return _create_config_file("acme-dns", content)

def create_multi_provider_config(provider: str, config_data: Dict[str, Any]) -> Optional[Path]:
    """Write the certbot plugin credentials file for a multi-provider plugin.

    Returns the path, or None when this provider does not use one of these
    files or its account is not configured. **None never means "the file could
    not be written"**, and that distinction is the whole point of the narrow
    catch below.

    Previously the body ended with `except (KeyError, Exception): return None`
    and no log line at all. `_create_config_file` opens the file with O_EXCL and
    can raise OSError — a read-only config directory, a full disk — and for the
    twelve providers that come through here that OSError was swallowed and
    turned into the same None that means "route53 authenticates through the
    environment". The caller then built a certbot command with
    `--authenticator dns-hetzner` and no `--dns-hetzner-credentials`, certbot
    failed complaining about missing plugin credentials, and the real error
    existed nowhere. cloudflare and route53 never had the problem: their
    builders let the OSError propagate, which is what this now does.

    The `(KeyError, Exception)` tuple showed the intent — catch the template
    lookup — so that is what is caught.
    """
    if provider not in _MULTI_PROVIDER_PLUGIN_FILES:
        return None

    is_valid, _ = validate_dns_provider_account(provider, '', config_data)
    if not is_valid:
        return None

    try:
        template = _MULTI_PROVIDER_TEMPLATE_MAP[provider]
        config_lines = []
        for ini_key, source in template.items():
            value = config_data.get(*source) if isinstance(source, tuple) else config_data[source]
            config_lines.append(f"{ini_key} = {value}")
    except KeyError as e:
        # A provider in _MULTI_PROVIDER_PLUGIN_FILES with no entry in the
        # template map, or a template naming a credential field the validator
        # above did not require. Both are bugs in this file rather than in the
        # operator's configuration, so they are logged as such and the caller
        # gets the same None it always did.
        logger.error(
            "No credentials template entry for DNS provider %r (%s); the "
            "issuance will fail with certbot complaining about missing plugin "
            "credentials", provider, e)
        return None

    return _create_config_file(provider, "\n".join(config_lines) + "\n")


# =============================================
# DNS PROVIDER HELPERS
# =============================================

def validate_dns_provider_account(provider: str, account_id: str, account_config: Dict[str, Any]) -> Tuple[bool, str]:
    """
    Validates a DNS provider's account configuration dictionary.
    """
    try:
        if provider not in _DNS_PROVIDER_CREDENTIALS:
            return False, f"Unsupported DNS provider: '{provider}'."

        if not isinstance(account_config, dict):
            return False, f"Account configuration must be a dictionary, but got {type(account_config).__name__}."
        
        # A field is satisfied by a value OR by a reference to one
        # (`api_token_file`, `api_token_env` — see modules/core/secret_refs).
        # Without this, an account that keeps its token in a Docker secret
        # could not be SAVED: the save path rejected it as missing the very
        # field it supplies, and the feature would exist only for configs
        # edited into settings.json by hand.
        #
        # Imported here rather than at module scope: utils.py has no
        # intra-package imports at all, which is what lets every other module
        # import it without thinking about order. One local import is cheaper
        # than making it a node in that graph.
        from .secret_refs import has_value

        if provider == 'route53' and account_config.get('auth_mode') == 'iam_role':
            from .storage_backends import _aws_storage_auth
            try:
                _aws_storage_auth(account_config, 'Route53 DNS')
            except ValueError as exc:
                return False, str(exc)
            return True, 'Valid configuration.'
        if provider == 'route53' and account_config.get('auth_mode') not in (None, '', 'access_keys'):
            return False, 'Route53 DNS auth_mode must be access_keys or iam_role'
        if provider == 'route53' and account_config.get('assume_role_arn'):
            from .storage_backends import _valid_aws_role_arn
            if not _valid_aws_role_arn(str(account_config['assume_role_arn']).strip()):
                return False, 'assume_role_arn must be an IAM role ARN'

        required_fields = _DNS_PROVIDER_CREDENTIALS[provider]
        missing_fields = [f for f in required_fields
                          if not has_value(account_config, f)]

        if missing_fields:
            return False, f"Missing or empty required fields: {', '.join(sorted(missing_fields))}."
        
        return True, "Valid configuration."
    except Exception as e:
        # A validator must answer rather than raise: its callers are request
        # handlers that turn (False, reason) into a 400. The exception is the
        # reason, so nothing is lost.
        return False, f"An unexpected error occurred during validation: {e}"


# =============================================
# CACHE SYSTEM CLASS
# =============================================

def _record_cache_outcome(hit: bool) -> None:
    """Tell the metrics collector about one cache lookup. Never raises.

    Imported here rather than at module scope on purpose: utils.py has no
    intra-package imports at all, which is what lets every other module import
    it without thinking about order — and modules.core.metrics imports from
    modules.core.constants, so a top-level import here would put this file into
    a graph it deliberately stays out of. One local import is cheaper than
    making it a node in that graph (the same trade `validate_dns_provider_account`
    makes for secret_refs).
    """
    try:
        from .metrics import metrics_collector
        if hit:
            metrics_collector.record_cache_hit()
        else:
            metrics_collector.record_cache_miss()
    except Exception as e:  # pragma: no cover - telemetry is never the failure
        # DEBUG, and said rather than swallowed: this runs on every lookup, so
        # a louder level would drown the log the moment it started failing —
        # but a broad catch whose body is `pass` is the shape that turns a real
        # failure into a wrong value with nothing attached (#671).
        logger.debug("Failed to record a cache %s: %s",
                     'hit' if hit else 'miss', e)


@dataclasses.dataclass
class _CacheEntry:
    """Internal dataclass to represent a single, structured cache entry."""
    result: Any
    expires_at: float
    timestamp: float
    ttl: int


class DeploymentStatusCache:
    """
    A simple, thread-safe, in-memory, time-based cache with max size limit.
    """
    MAX_ENTRIES = 10000  # Prevent unbounded memory growth

    def __init__(self, default_ttl: int = 300):
        self._cache: Dict[str, _CacheEntry] = {}
        self._default_ttl: int = default_ttl
        self._lock = threading.Lock()

    def get(self, domain: str) -> Optional[Any]:
        """Get a cached result for a domain, returning None if expired or not found.

        The hit and the miss are counted here because here is where they
        happen. certmate_cache_hits_total and certmate_cache_misses_total were
        declared and exported from the first release and nothing ever
        incremented either, so the hit rate an operator would use to decide
        whether the cache TTL is doing anything was permanently 0/0.

        Counting outside the lock: the counter is the collector's own concern
        and must not extend the window during which nothing else can read the
        cache. `_record_cache_outcome` never raises.
        """
        with self._lock:
            entry = self._cache.get(domain)
            hit = bool(entry and time.time() <= entry.expires_at)
            result = entry.result if hit else None
        _record_cache_outcome(hit)
        return result

    def set(self, domain: str, result: Any, ttl: Optional[int] = None) -> None:
        """Cache a result for a domain with a specific or default TTL."""
        effective_ttl = ttl if ttl is not None else self._default_ttl
        entry = _CacheEntry(
            result=result,
            timestamp=time.time(),
            expires_at=time.time() + effective_ttl,
            ttl=effective_ttl
        )
        with self._lock:
            # Evict expired entries if approaching size limit
            if len(self._cache) >= self.MAX_ENTRIES:
                self._clean_expired()
            # If still at limit after cleanup, evict oldest entry
            if len(self._cache) >= self.MAX_ENTRIES:
                oldest_key = min(self._cache, key=lambda k: self._cache[k].timestamp)
                del self._cache[oldest_key]
            self._cache[domain] = entry
        
    def clear(self) -> int:
        """Clear all entries from the cache, returning the number of cleared items."""
        with self._lock:
            cleared_count = len(self._cache)
            self._cache.clear()
        return cleared_count

    def clear_prefix(self, prefix: str) -> int:
        """Remove every entry whose key starts with ``prefix``, returning the count removed."""
        with self._lock:
            matching_keys = [k for k in self._cache if k.startswith(prefix)]
            for key in matching_keys:
                del self._cache[key]
        return len(matching_keys)

    def _clean_expired(self) -> None:
        """Internal method to remove all expired entries. Assumes lock is already held."""
        current_time = time.time()
        expired_keys = [k for k, v in self._cache.items() if current_time > v.expires_at]
        for key in expired_keys:
            del self._cache[key]
        
    def get_stats(self) -> Dict[str, Any]:
        """Get statistics about the cache's current state, cleaning expired entries first."""
        with self._lock:
            self._clean_expired()
            entries = []
            current_time = time.time()
            for domain, entry in self._cache.items():
                deployed = False
                if isinstance(entry.result, dict):
                    deployed = bool(entry.result.get('deployed', False))
                entries.append({
                    'domain': domain,
                    'age': int(current_time - entry.timestamp),
                    'remaining': int(entry.expires_at - current_time),
                    'status': 'deployed' if deployed else 'not-deployed'
                })
            
            return {
                'total_entries': len(self._cache),
                'current_ttl': self._default_ttl,
                'entries': sorted(entries, key=lambda x: x['domain'])
            }
        
    def remove(self, domain: str) -> None:
        """Remove a specific domain from the cache."""
        with self._lock:
            self._cache.pop(domain, None)

    def set_ttl(self, ttl: int) -> bool:
        """Set the default TTL for new cache entries."""
        if isinstance(ttl, (int, float)) and 30 <= ttl <= 3600:
            with self._lock:
                self._default_ttl = int(ttl)
            return True
        return False

# certbot lays out each lineage as live/<domain>/<name>.pem -> a relative
# symlink into archive/<domain>/<name><N>.pem. A ZIP archive cannot preserve
# that: zipfile.write() dereferences symlinks, so a backup restore writes
# plain files into live/. certbot then reports a parsefail and SKIPS the
# lineage, which is why, after a restore, every scheduled renewal used to
# fail (or exit 0 reporting "renewed: False") forever — silently, until the
# certificates expired (#410).
_CERTBOT_LINEAGE_FILES = ('cert.pem', 'chain.pem', 'fullchain.pem', 'privkey.pem')
_ARCHIVE_VERSION_RE = re.compile(r'^(?P<stem>cert|chain|fullchain|privkey)(?P<n>\d+)\.pem$')


def repair_certbot_renewal_paths(domain_dir: Union[str, Path], domain: str) -> bool:
    """Point renewal/<domain>.conf at THIS lineage, not the one it came from.

    certbot writes absolute paths into the conf: ``archive_dir``, the four
    ``live/`` files, and ``config_dir`` / ``work_dir`` / ``logs_dir``. A backup
    restored into another directory (``CERTMATE_CERT_DIR`` changed, bare metal
    moved into the container, a second install on the same host) keeps the
    original install's paths, and certbot follows them: measured in #966, it
    evaluated the OTHER install's lineage and would have renewed those files.
    Where the old path is gone, it is a parse failure every night instead.

    The old domain directory is read off ``archive_dir``, and only when it has
    the exact shape certbot gives it under CertMate, ``<dir>/<domain>/archive/
    <domain>``. Anything else is left alone: certbot's own error is better
    than a guessed repair. Only lines whose value starts with that old
    directory are rewritten; the rest of the file is kept byte for byte.

    Returns True when the conf was rewritten. Same untrusted-``domain``
    precautions as :func:`repair_certbot_lineage_symlinks`, which runs next to
    it on both the restore path and the renewal path.
    """
    # Imported here, not at the top: this module has no intra-package imports
    # at module level (see the note under its imports), and domain_paths is
    # the one home of the certificate layout (#1146).
    from .domain_paths import renewal_conf
    shape_ok, _ = validate_certificate_name(domain)
    if not shape_ok:
        return False
    domain_dir = Path(domain_dir)
    try:
        base = domain_dir.resolve()
        conf = renewal_conf(base, domain).resolve()
        conf.relative_to(base)
    except (OSError, ValueError):
        return False
    if not conf.is_file():
        return False

    text = conf.read_text(encoding='utf-8')
    match = re.search(r'^archive_dir\s*=\s*(.+?)\s*$', text, re.MULTILINE)
    if not match:
        return False
    suffix = f'/archive/{domain}'
    archive_value = match.group(1)
    if not archive_value.endswith(suffix):
        return False
    old_dir = archive_value[:-len(suffix)]
    if Path(old_dir).name != domain or old_dir == str(base) or old_dir == str(domain_dir):
        return False

    new_dir = str(domain_dir)
    changed = False
    out = []
    for line in text.splitlines(keepends=True):
        key, sep, value = line.partition('=')
        stripped = value.strip()
        if sep and (stripped == old_dir or stripped.startswith(old_dir + '/')):
            ending = '\n' if line.endswith('\n') else ''
            line = f"{key}{sep} {new_dir}{stripped[len(old_dir):]}{ending}"
            changed = True
        out.append(line)
    if not changed:
        return False

    tmp = conf.with_name(f'.{conf.name}.repath')
    tmp.write_text(''.join(out), encoding='utf-8')
    os.replace(tmp, conf)
    return True


def repair_certbot_lineage_symlinks(domain_dir: Union[str, Path], domain: str) -> bool:
    """Rebuild live/<domain>/*.pem as symlinks into archive/<domain>/.

    Returns True when a repair was performed. A no-op (and False) when the
    lineage is absent, already healthy, or when archive/ holds nothing to
    point at — the caller then still has the flat PEMs CertMate serves from,
    which are untouched either way.

    Only the *newest* archive generation is linked, which is what certbot's
    own ``live`` symlinks mean.
    """
    # Imported here, not at the top: this module has no intra-package imports
    # at module level (see the note under its imports), and domain_paths is
    # the one home of the certificate layout (#1146).
    from .domain_paths import lineage_archive_dir, lineage_live_dir, renewal_conf
    # `domain` reaches the restore caller from ZIP entry names, so treat it as
    # untrusted here rather than relying on the caller: validate its shape,
    # then confirm every path we touch resolves inside domain_dir. The
    # ZIP-slip guard in the restore path is the first line of defence; this is
    # the second, and it makes the helper safe for any future caller.
    # Unpacked. `validate_domain` returns (ok, normalized_or_reason), and a
    # two-element tuple is always truthy, so `if not validate_domain(domain)`
    # could not fire for any input — the shape check described above has
    # never run. The containment check below (`_inside`) is the one that has
    # been doing the work; this restores the first of the two. An IP
    # certificate's lineage is named ip-<dashed> (#1130) and is repaired too.
    shape_ok, _ = validate_certificate_name(domain)
    if not shape_ok:
        return False

    domain_dir = Path(domain_dir)
    try:
        base = domain_dir.resolve()
    except OSError:
        return False

    def _inside(path: Path) -> Optional[Path]:
        try:
            resolved = (base / path).resolve()
            resolved.relative_to(base)
        except (OSError, ValueError):
            return None
        return base / path

    live_dir = _inside(lineage_live_dir(Path(), domain))
    archive_dir = _inside(lineage_archive_dir(Path(), domain))
    conf = _inside(renewal_conf(Path(), domain))
    if live_dir is None or archive_dir is None or conf is None:
        return False

    if not conf.exists() or not archive_dir.is_dir():
        return False

    live_cert = live_dir / 'cert.pem'
    # Healthy lineage: live/cert.pem is a symlink that resolves.
    if live_cert.is_symlink() and live_cert.exists():
        return False
    # Nothing restored into live/ at all is a different failure mode
    # (handled by _quarantine_broken_lineage on the reissue path).
    if not live_cert.exists():
        return False

    # Highest generation present for every one of the four members.
    generations = {}
    for entry in archive_dir.iterdir():
        m = _ARCHIVE_VERSION_RE.match(entry.name)
        if m:
            generations.setdefault(m.group('stem'), set()).add(int(m.group('n')))
    if len(generations) != len(_CERTBOT_LINEAGE_FILES):
        return False

    # The newest generation present for EVERY member, not min(max(...)): a
    # lineage where privkey jumps 2 -> 4 while cert runs 1..3 has a max-of-
    # maxes intersection that is empty at 3, and linking per-member would
    # leave a half-relinked live/ (cert as a symlink, privkey still a flat
    # file) — a state certbot handles no better than the one we started in.
    common = set.intersection(*generations.values())
    if not common:
        return False
    version = max(common)

    # All four targets must exist before we touch live/, so the repair is
    # all-or-nothing.
    targets = {name: archive_dir / f"{name[:-len('.pem')]}{version}.pem"
               for name in _CERTBOT_LINEAGE_FILES}
    if not all(t.exists() for t in targets.values()):
        return False

    repaired = False
    for name in _CERTBOT_LINEAGE_FILES:
        target = targets[name]
        link = live_dir / name
        # Build the symlink under a temp name and rename it into place, so a
        # filesystem that refuses symlinks (or a permission error) leaves the
        # restored flat PEM intact instead of deleting it first and failing.
        tmp_link = live_dir / f'.{name}.relink'
        try:
            if tmp_link.is_symlink() or tmp_link.exists():
                tmp_link.unlink()
            # Relative, exactly as certbot writes it, so the lineage keeps
            # working if the data dir is moved again.
            tmp_link.symlink_to(os.path.relpath(target, live_dir))
            os.replace(tmp_link, link)
            repaired = True
        except OSError:
            try:
                if tmp_link.is_symlink() or tmp_link.exists():
                    tmp_link.unlink()
            except OSError:
                pass
            return repaired
    return repaired


# --------------------------------------------------------------------------- #
# Sweeps that must not overlap
# --------------------------------------------------------------------------- #

#: The `reason` a sweep gives for declining because one is already running.
#: Beside `disabled` and `no_endpoints` in the vocabulary those summaries
#: already use, so a caller that reads `reason` needs no new field.
ALREADY_RUNNING = 'already_running'


def exclusive_run(lock, work, *, label, extra=None):
    """Run *work* under *lock*, or decline rather than overlap.

    The four inventory sweeps — endpoint discovery, the CT poll, the
    registration check and the name-level checks — are each safe to run and
    each unsafe to run *twice at once*: they probe the same hosts, write the
    same inventory rows, and pace themselves against shared rate-limited
    services (crt.sh, the registries, the blocklists) with an interval that
    assumes one caller.

    The scheduler already kept them apart across processes, with one flock per
    job. ``POST /api/inventory/scan`` did not go through any of that, so a
    second click — or a click landing on top of a scheduled run — started a
    second sweep in the same worker.

    This is the in-process half of that guard, and it lives with the sweep
    rather than with the endpoint because the endpoint is not the only caller.
    It does not replace the file lock: a deployment that raises the worker
    count past the shipped one still needs it for the scheduler's own jobs.

    Returns what *work* returned, or ``{'skipped': True, 'reason':
    'already_running'}`` merged with *extra* (pass ``{'results': []}`` where
    the summary's readers expect that key to exist).
    """
    if not lock.acquire(blocking=False):
        logger.info("%s already running; declining to start a second one.", label)
        return dict({'skipped': True, 'reason': ALREADY_RUNNING}, **(extra or {}))
    try:
        return work()
    finally:
        lock.release()
