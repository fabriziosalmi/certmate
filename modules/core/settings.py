"""
Settings management module for CertMate
Handles loading/saving settings, migrations, and configuration management
"""

import contextlib
import copy
import hashlib
import os
import re
import secrets
import threading
import logging
from collections import deque
from pathlib import Path

from modules import __version__ as _CERTMATE_VERSION
from .constants import SETTINGS_SCHEMA_VERSION, iter_cert_domain_dirs
from . import managed_configuration
from .domain_entries import normalize_domains, normalize_entry
from .file_operations import FileOperations, _backup_passphrase
from .utils import (
    generate_secure_token, validate_email, validate_api_token, validate_certificate_name,
    validate_key_options,
)

logger = logging.getLogger(__name__)

# (settings file, backups offered) pairs already reported as "no users" in
# this process. The check runs inside load_settings, i.e. at every read of the
# file, and a report per read is not a report: five CRITICAL lines at every
# first boot, and one per load for ever on an instance run only through an API
# token. Once per situation keeps the one line that is news.
_NO_USERS_REPORTED = set()


# --- POST /api/settings input validation -----------------------------------
# Strict whitelist enforced by validate_settings_post() below. Two callsites
# share this: the Flask-RESTX Settings resource (external API) and the web
# blueprint's api_settings handler (UI). Both go through the same gate so
# the rules can't drift.
#
# Adding a key here authorizes a generic admin POST to mutate it. For
# anything with side-effects (shell exec, auth/token rotation, RBAC), prefer
# a dedicated endpoint and keep the key in SETTINGS_REJECT_KEYS.

PUBLIC_SETTINGS_WRITABLE_KEYS = frozenset({
    'email',
    'dns_provider',
    'dns_providers',
    'domains',
    'auto_renew',
    'renewal_threshold_days',
    'challenge_type',
    'certificate_storage',
    'backup_storage',          # off-site backup target (S3-compatible)
    'notifications',
    'rate_limits',             # configurable API rate limits (#319); no side-effects
    # Endpoints the operator wants watched for certificate discovery (#469).
    # Pure config (host[:port] list + toggles); the sweep runs as a scheduled
    # job, so writing this has no immediate side effects.
    'monitored_endpoints',
    # Domains to watch in Certificate Transparency logs (#470). Pure config;
    # the crt.sh poll runs as a scheduled job.
    'ct_monitoring',
    # SIEM audit sink (#474): collector host/port/format for streaming audit
    # events. No secrets; the sink reads it live.
    'audit_sink',
    'setup_completed',
    # Per-install "stop nagging me with the first-run wizard" flag. Distinct
    # from setup_completed, which must stay truthful for recovery/downgrade
    # detection: a user can dismiss the wizard without having completed setup
    # through it. Boolean, no side effects.
    'wizard_dismissed',
    'cloudflare_token',         # legacy single-provider token
    'ca_providers',             # CA provider configuration
    'default_ca',               # selected CA provider
    'default_ca_accounts',      # per-CA default accounts
    'default_accounts',         # per-DNS-provider default accounts
    'dns_propagation_seconds',
    'cache_ttl',
    # Configurable certificate key type/size globals.
    # These are not secrets — they only carry values like 'rsa', '2048',
    # 'secp256r1'.  The settings UI POSTs them to general settings.
    'default_key_type',
    'default_key_size',
    'default_elliptic_curve',
    # The same three for the keys CertMate generates for client certificates (#1421).
    'client_cert_key_type',
    'client_cert_key_size',
    'client_cert_elliptic_curve',
    # Password used to encrypt the on-disk Windows .pfx export (issue #230).
    # Empty/unset disables the export. Masked on GET and preserved on POST by
    # the generic secret machinery (name matches the secret regex).
    'pfx_password',
    # Subject of the private CA that signs client certificates. docs/api.md
    # has said since contract 2.3 that it "comes from client_ca_subject in
    # settings", and the key was not on this list — so the documented POST
    # answered 400 "Unknown fields in payload" and the only way to set it was
    # to hand-edit settings.json. Pure config: factory.py reads it when the
    # CA is generated, which is also why writing it later has no effect until
    # POST /api/client-certs/ca/reset.
    'client_ca_subject',
})

# Keys whose mutation via the bulk settings endpoint would create a privilege
# escalation, RCE injection, or token-rotation risk. Each has (or should have)
# a dedicated endpoint with its own auth and audit:
#   - api_bearer_token / _hash : future /api/auth/bearer/rotate
#   - deploy_hooks             : /api/deploy/config
#   - users                    : /api/users
#   - api_keys                 : /api/keys
#   - local_auth_enabled       : /api/auth/config
SETTINGS_REJECT_KEYS = frozenset({
    'api_bearer_token',
    'api_bearer_token_hash',
    'deploy_hooks',
    'users',
    'api_keys',
    'local_auth_enabled',
    # OIDC config contains client_secret + identity-source rules. Mutated
    # via the dedicated /api/auth/oidc/settings endpoint with its own
    # validation + audit. Bulk POST would skip both.
    'oidc',
    # The ACME server (#476): its EAB keys are the right to enrol, so they
    # are granted through the ACME admin endpoint, with its audit, and never
    # as a side effect of saving the settings page.
    'acme_server',
})


SECRET_MASK_SENTINEL = '********'


class SettingsUnreadableError(RuntimeError):
    """settings.json is present but unusable, and no backup can replace it.

    Raised instead of silently recreating the file. app.py wraps create_app in
    try/except and exits 1, so the operator gets one clear line and a container
    that stops, rather than an instance that came up with every credential set
    to the mask sentinel.
    """

# Field-name pattern identifying secret-like keys. Must stay in sync with
# the masking regex in modules/web/settings_routes.py so a value masked on
# GET is also recognised on POST. An empty string in one of these fields
# means "keep the existing on-disk value" — same semantics as the sentinel.
# This is what protects storage-backend credentials when the user saves
# settings without re-entering a secret the UI deliberately does not
# repopulate (see loadStorageBackendSettings in static/js/settings.js).
_SECRET_KEY_RE = re.compile(
    r'(token|secret|password|key|credential|hmac|authorization)',
    re.IGNORECASE,
)
# Keys whose name matches the secret regex but whose value is NOT a secret:
# they carry the global default key-options ('rsa', 2048, 'secp256r1'), not
# credentials, so an empty value must NOT be treated as "preserve".
#
# This used to be mirrored by a _NON_SECRET_KEYS list in
# modules/web/settings_routes.py, and the two could disagree — a value masked
# on GET but unrecognised on POST is written back as the mask, destroying the
# secret. The routes now call this module rather than keeping a second copy,
# so there is one definition; the comment that still pointed at the old one
# outlived it.
_NON_SECRET_KEY_NAMES = frozenset({
    'default_key_type',
    'default_key_size',
    'default_elliptic_curve',
    # "key" in the name, and still not a secret: 'rsa', 2048, 'secp384r1' (#1421).
    'client_cert_key_type',
    'client_cert_key_size',
    'client_cert_elliptic_curve',
})


class SettingsSchemaTooNewError(SettingsUnreadableError):
    """settings.json declares a schema this build does not understand (#669).

    Subclasses SettingsUnreadableError so app.py stops the process rather than
    starting an instance that will write a shape it cannot read back. The
    alternative — logging and continuing — is what the product-version check
    did, and it leaves an older process free to overwrite fields it does not
    know about.

    Escapable on purpose: ``CERTMATE_ALLOW_SCHEMA_DOWNGRADE=1`` proceeds
    anyway, for an operator who has read the release notes and accepts the
    consequence. Safe by default, deliberate to override.
    """


class BearerTokenUnusableError(SettingsUnreadableError):
    """The operator configured an API bearer token that cannot be used.

    Subclasses SettingsUnreadableError on purpose: load_settings re-raises that
    type instead of falling through to "return the defaults in-memory", and the
    auth layer turns it into a 401 on every request. Both are what we want here.
    Ignoring an operator-supplied token and generating a random one in its place
    is the one outcome that must never happen — see the raise sites below.
    """



def _is_secret_account_field(provider: str, name: str) -> bool:
    """Whether the settings API masks ``name`` in an account of ``provider``: the generic words, and the provider's own."""
    return _is_secret_key(name) or name in _PROVIDER_SPECIFIC_SECRET_FIELDS.get(provider, frozenset())


def _managed_known_providers() -> dict:
    """The provider names a configuration file may declare: the ones CertMate can issue with."""
    from .ca_manager import CAManager
    from .dns_providers import DNSManager
    return {'dns_providers': set(DNSManager.SUPPORTED_PROVIDERS),
            'ca_providers': set(CAManager(None).ca_providers)}


class ManagedConfigurationUnusable(SettingsUnreadableError):
    """CERTMATE_CONFIG_FILE names a file that cannot be used (#1317).

    Subclasses SettingsUnreadableError so the process stops with one line
    instead of starting with a part of the configuration the operator declared.
    """


def _is_secret_key(name: str) -> bool:
    if name in _NON_SECRET_KEY_NAMES:
        return False
    return bool(_SECRET_KEY_RE.search(name))


# Provider-specific secret fields whose names do NOT match the generic
# regex but ARE credential material in their nesting context. Keyed by
# the immediate parent key — masking is applied only when walking into
# that parent, so a generic ``username`` (e.g. SMTP login email) is
# NOT inadvertently masked.
#
# Audit M2: ``acme-dns`` provider stores its shared secret as a pair
# of ``username`` (UUID) + ``subdomain`` (corresponding ACME-DNS
# delegation host). Together they authorise TXT record updates on
# behalf of the user's domain. Both must be masked.
_PROVIDER_SPECIFIC_SECRET_FIELDS = {
    'acme-dns': frozenset({'username', 'subdomain'}),
    # A webhook's `url` is not a "url" in the harmless sense: for Slack,
    # Discord, ntfy and Gotify the incoming-webhook URL embeds the bearer
    # secret in its path, so anyone who reads it can post to the channel. The
    # name 'url' matches no secret pattern, so without this it was returned in
    # cleartext to the viewer role by GET /api/web/settings and written into the
    # share-safe backup ZIP. Masked like any other secret; restored on a save.
    'webhooks': frozenset({'url'}),
}
# Every credential field of every DNS provider must be covered by the regex
# above or declared here. tests/test_what_counts_as_a_secret_is_declared.py
# walks _DNS_PROVIDER_CREDENTIALS and fails on one that is neither, so a new
# provider whose credential happens to be named something the seven words miss
# cannot be added without someone deciding which it is.

# List keys whose items carry secrets keyed by the LIST name rather than the
# container's provider context. webhooks[*] is the case: its items live under
# notifications.channels.webhooks, so the ordinary list-context propagation
# would hand them parent_key='channels'; we want 'webhooks' so the entry above
# applies. (acme-dns.accounts[*] deliberately keeps the provider context and is
# NOT listed here.)
_LIST_NAME_CONTEXTS = frozenset({'webhooks'})

# Secret-bearing fields on a webhook list item whose names do not match the
# generic secret regex — currently just `url` (the incoming-webhook URL is the
# credential). Used by _restore_masked_list_secrets so a masked url survives a
# round-trip save the same way auth_token does.
_WEBHOOK_LIST_SECRET_FIELDS = _PROVIDER_SPECIFIC_SECRET_FIELDS['webhooks']

# Parents under which EVERY string value is a credential, whatever the
# operator named the key. A webhook's custom ``headers`` map is the case:
# ``X-Auth``, ``X-Hub-Signature``, ``PRIVATE-TOKEN`` are all how someone
# authenticates to a receiver, and a name heuristic cannot keep up with the
# names people use (#580 review). The price is that a harmless header such as
# ``X-Tenant`` is masked on read too; its value survives a round-trip save
# like any other masked secret.
_ALL_VALUES_SECRET_PARENTS = frozenset({'headers'})


def mask_secrets_in_settings(settings_dict):
    """Return a deep-copied settings dict with every credential-bearing
    value replaced by ``SECRET_MASK_SENTINEL``.

    Two passes coexist in the same walk:

    1. Generic regex: any field whose name matches the project's
       secret-name pattern (``token|secret|password|key|credential|hmac``)
       — excluding the documented non-secret allowlist
       (``default_key_type`` etc.) — gets masked.
    2. Provider-specific: when the immediate parent key is one of the
       providers in ``_PROVIDER_SPECIFIC_SECRET_FIELDS``, any listed
       field name on that level gets masked even if the regex would
       not match it. Today this covers ``acme-dns`` ``username`` +
       ``subdomain``; future providers with similarly named shared-
       secret fields can extend the registry without re-touching the
       walker.

    Used by:

    - ``modules/web/settings_routes.py::api_settings_get`` — masked
      response for ``/api/web/settings`` GET.
    - ``modules/web/misc_routes.py::api_notifications_config`` —
      masked response for the notifications subtree (audit H5).
    - ``modules/core/file_operations.py::create_unified_backup`` —
      share-safe default for backup ZIPs (audit C1).
    """
    def _walk(node, parent_key=None):
        if isinstance(node, dict):
            provider_extras = _PROVIDER_SPECIFIC_SECRET_FIELDS.get(parent_key, frozenset())
            all_secret = parent_key in _ALL_VALUES_SECRET_PARENTS
            out = {}
            for key, value in node.items():
                if isinstance(value, str) and value and (
                    all_secret or _is_secret_key(key) or key in provider_extras
                ):
                    out[key] = SECRET_MASK_SENTINEL
                else:
                    # For list values, propagate the CURRENT dict's
                    # parent_key down so list items inherit the
                    # provider context (e.g. ``acme-dns.accounts[*]``
                    # is still acme-dns-context) — unless the list key
                    # opts into its own name as the context
                    # (``webhooks[*]`` masks by 'webhooks', not the
                    # 'channels' container). For dict values, the new
                    # parent is the key we are descending into.
                    if isinstance(value, list):
                        next_parent = (key if key in _LIST_NAME_CONTEXTS
                                       else parent_key)
                    else:
                        next_parent = key
                    out[key] = _walk(value, parent_key=next_parent)
            return out
        if isinstance(node, list):
            return [_walk(item, parent_key=parent_key) for item in node]
        return node
    return _walk(settings_dict)


def _strip_masked_values(payload):
    """Recursively strip keys whose value equals the masking sentinel — or,
    for secret-named fields, whose value is an empty string.

    GET /api/web/settings masks secret-named fields with '********' so the
    UI can render the form without leaking the real values. A round-trip
    POST that echoes the GET response back (which is what the web UI and
    integration tests do) would otherwise overwrite the real on-disk
    secret with the literal string '********'. Stripping these placeholders
    pre-validation makes the round-trip a no-op for the masked fields
    while leaving every other key untouched.

    Empty strings get the same treatment for secret-named keys: the storage
    UI deliberately does not repopulate fields like ``client_secret`` /
    ``vault_token`` / ``secret_access_key`` when loading settings, so a
    submit that didn't re-type them arrives with ``''``. Treating that as
    "preserve existing" is the only interpretation that doesn't silently
    drop credentials on every settings save.

    Operates on dicts of arbitrary depth. Lists and non-dict values are
    returned unchanged. A key whose value is a dict that was originally
    non-empty but became empty after stripping is dropped from the result
    — its content was entirely masked, so the only safe interpretation is
    "preserve existing on-disk value". An originally-empty dict ({}) is
    kept as {}: it carries the caller's actual intent (e.g. clear
    users/api_keys, which the reject list will then catch).
    """
    if not isinstance(payload, dict):
        return payload
    out = {}
    for key, value in payload.items():
        if value == SECRET_MASK_SENTINEL:
            continue
        if value == '' and _is_secret_key(key):
            # Blank-on-save for a secret field => preserve existing.
            continue
        if isinstance(value, dict):
            original_size = len(value)
            cleaned = _strip_masked_values(value)
            if not cleaned and original_size > 0:
                # Every nested entry was masked — drop the outer key so
                # the on-disk value is preserved by the merge layer.
                continue
            out[key] = cleaned
        else:
            out[key] = value
    return out


def _restore_masked_list_secrets(old_list, new_list):
    """Restore masked secrets inside a list-of-dicts replaced wholesale on save.

    ``_strip_masked_values`` + ``_deep_merge_dict`` preserve masked secrets only
    inside *dict* subtrees; a list (e.g. ``notifications.channels.webhooks``) is
    replaced as a unit, so a secret-named field the UI rendered as
    ``SECRET_MASK_SENTINEL`` and the user left untouched would be written back as
    the literal sentinel — clobbering the real token/secret on disk.

    For every dict in ``new_list``, any secret-named field still equal to the
    sentinel is restored from the matching dict in ``old_list`` — matched by
    identity ``(type, name)`` only. Each prior dict is consumed at most once, so
    two entries sharing an identity keep their own distinct secrets (the Nth new
    maps to the Nth prior). With no identity match the masked field is dropped
    (the operator must re-enter it) — there is NO position fallback: matching by
    list position copied a DIFFERENT entry's credential into the survivor when a
    save both shifted positions and changed an identity field (e.g. deleting one
    webhook and fixing another's URL), and then transmitted it to the wrong
    endpoint. A blank secret is left as-is, so a deliberately cleared field stays
    cleared. Mutates and returns ``new_list``.

    ``url`` counts as a secret field here (via _WEBHOOK_LIST_SECRET_FIELDS): a
    Slack/Discord/Gotify incoming-webhook URL is the bearer credential, so it is
    masked on read and must survive the round-trip too — and, being masked, it
    can no longer be part of the identity, which is why the identity is
    (type, name).
    """
    if not isinstance(new_list, list):
        return new_list
    old_list = old_list if isinstance(old_list, list) else []

    def _identity(d):
        return (d.get('type'), d.get('name'))

    def _stable_id(d):
        value = d.get('id')
        return value.strip() if isinstance(value, str) and value.strip() else None

    def _field_is_secret(key):
        return _is_secret_key(key) or key in _WEBHOOK_LIST_SECRET_FIELDS

    priors = [old for old in old_list if isinstance(old, dict)]
    spent = [False] * len(priors)
    # Two indexes over the same entries. `id` is the one an operator cannot
    # edit; (type, name) is the fallback for entries written before ids
    # existed, and for a client that sends back a shape it did not receive.
    by_id, by_name = {}, {}
    for position, old in enumerate(priors):
        stable = _stable_id(old)
        if stable is not None:
            by_id.setdefault(stable, deque()).append(position)
        by_name.setdefault(_identity(old), deque()).append(position)
    # An identity shared by more than one prior entry is AMBIGUOUS: list order
    # is the only thing left to match on, and a reorder or a deletion would then
    # restore the wrong entry's secret — the cross-endpoint credential leak
    # (type,name) was itself chosen to avoid. So a masked secret whose identity
    # is ambiguous is dropped (the operator re-enters it), never guessed by
    # position. Duplicate ids should not occur, and are treated the same way.
    ambiguous_ids = {key for key, q in by_id.items() if len(q) > 1}
    ambiguous_names = {key for key, q in by_name.items() if len(q) > 1}

    def _claim(index, key):
        """The first prior under `key` that no other entry has taken."""
        queue = index.get(key)
        while queue:
            position = queue.popleft()
            if not spent[position]:
                spent[position] = True
                return priors[position]
        return {}

    def _prior_for(item):
        """An `id` is a positive claim about WHICH entry this is.

        When the submission carries one, it is matched on that alone: an id
        naming no stored entry means the entry is new or was deleted, and
        falling back to the name would then hand it whatever secret happens to
        share that name. Without an id we are in the pre-migration world and
        (type, name) is all there is.
        """
        stable = _stable_id(item)
        if stable is not None:
            return {} if stable in ambiguous_ids else _claim(by_id, stable)
        name = _identity(item)
        return {} if name in ambiguous_names else _claim(by_name, name)

    for item in new_list:
        if not isinstance(item, dict):
            continue
        prior = _prior_for(item)
        for key in list(item.keys()):
            if _field_is_secret(key) and item.get(key) == SECRET_MASK_SENTINEL:
                if key in prior:
                    item[key] = prior[key]
                else:
                    item.pop(key, None)
            elif isinstance(item.get(key), dict):
                # One level of nesting: a generic webhook's custom ``headers``
                # map, whose Authorization / X-API-Key values are masked on
                # GET like any other credential (#218) and must survive the
                # round-trip the same way.
                prior_nested = prior.get(key) if isinstance(prior.get(key), dict) else {}
                nested = item[key]
                all_secret = key in _ALL_VALUES_SECRET_PARENTS
                for sub in list(nested.keys()):
                    if (all_secret or _is_secret_key(sub)) and nested.get(sub) == SECRET_MASK_SENTINEL:
                        if sub in prior_nested:
                            nested[sub] = prior_nested[sub]
                        else:
                            nested.pop(sub, None)
    return new_list


#: Where a list entry's identity is editable AND its secrets are masked on the
#: way out, so the save has to find the entry again to put them back.
#:
#: Only webhooks qualify today. `deploy_hooks.targets` has the same shape — a
#: list of dicts keyed by (type, name), holding ssh_key and api_token inside
#: `config` — and the same hazard when `_restore_masked_list_secrets` is handed
#: one, which is easy to demonstrate by calling the function directly. It is
#: nevertheless NOT listed here, because neither route that writes targets can
#: reach that path: `/api/deploy/config` returns them unmasked and saves what it
#: is given, and the generic settings POST refuses `deploy_hooks` outright —
#: it is in SETTINGS_REJECT_KEYS, with tests naming it
#: (tests/test_sprint1_security.py). Adding ids there would be a field written
#: against a hazard a tested gate already prevents. If that gate ever opens,
#: this tuple is where targets belong.
_STABLE_ID_LISTS = (
    ('notifications', 'channels', 'webhooks'),
)


def assign_stable_entry_ids(settings):
    """Give every entry in _STABLE_ID_LISTS an `id` it keeps for life.

    `_restore_masked_list_secrets` matched a submission to its stored entry by
    `(type, name)` — the two fields the operator edits. Renaming a webhook, or
    changing its type, therefore meant the save could not find the entry the
    masked secrets belonged to, so it dropped them: the webhook stayed
    `enabled`, lost its URL and every custom header, the save answered 200, and
    nothing on screen said so, because the URL is never displayed (#950).

    The id is random rather than derived: anything derived from a field is a
    field, and a field can be edited. It is assigned here, at load, rather than
    at save, so the entries already on disk have ids BEFORE anyone can rename
    one — assigning at save would leave exactly one unprotected save, the first
    after upgrading, and that is the save an operator makes to fix a name.

    Returns True when it changed something, so the caller writes it back.
    """
    changed = False
    for path in _STABLE_ID_LISTS:
        node = settings
        for key in path:
            node = node.get(key) if isinstance(node, dict) else None
            if node is None:
                break
        if not isinstance(node, list):
            continue
        for entry in node:
            if not isinstance(entry, dict):
                continue
            existing = entry.get('id')
            if isinstance(existing, str) and existing.strip():
                continue
            entry['id'] = secrets.token_hex(8)
            changed = True
    return changed


def _restore_masked_list_secrets_deep(old_subtree, new_subtree):
    """Recursively apply ``_restore_masked_list_secrets`` across a merged
    settings subtree.

    ``_deep_merge_dict`` replaces lists wholesale, so a secret the UI masked
    inside a list-of-dicts (e.g. ``notifications.channels.webhooks``) survives
    the merge only as the sentinel. Walking the merged subtree in lockstep with
    the on-disk one and restoring every list lets the *generic* settings POST
    path preserve list-nested secrets exactly like the dedicated notifications
    route already does. Mutates and returns ``new_subtree``.
    """
    if not isinstance(new_subtree, dict) or not isinstance(old_subtree, dict):
        return new_subtree
    for key, value in new_subtree.items():
        old_value = old_subtree.get(key)
        if isinstance(value, list):
            _restore_masked_list_secrets(old_value, value)
        elif isinstance(value, dict):
            _restore_masked_list_secrets_deep(old_value, value)
    return new_subtree


# Top-level settings keys whose value is a nested dict that should be
# deep-merged rather than wholesale-replaced on save. Each of these stores
# multiple secret-bearing subtrees (per-backend storage credentials, per-CA
# EAB credentials, per-channel notification credentials), so the user
# editing one field in the UI must not blow away the others or the
# previously-saved secret for the same field.
#
# Audit finding M3 (May 2026): `notifications` was originally absent
# from this list. The dedicated notifications POST route in
# `modules/web/misc_routes.py` wholesale-replaced the subtree, so the
# masked-sentinel + sibling-preservation logic that PR #215 added for
# `certificate_storage` / `ca_providers` did not protect SMTP and
# webhook credentials. Including `notifications` here AND routing the
# misc_routes POST through `_strip_masked_values` + `_deep_merge_dict`
# (the same shape as the settings POST path) closes the gap.
_DEEP_MERGE_SETTINGS_KEYS = frozenset({
    'certificate_storage',
    'backup_storage',
    'ca_providers',
    'notifications',
    'rate_limits',
    # Without this a settings POST carrying one provider REPLACED the whole
    # dns_providers subtree, so configuring a second provider silently deleted
    # the first — the certificate could still be requested against it and the
    # issuance then failed for missing credentials (#641).
    #
    # Safe to merge because removal has its own path: the UI deletes an account
    # with DELETE /api/dns/<provider>/accounts/<id>, never by posting a
    # settings payload that omits it.
    'dns_providers',
})


def _invalid_key_defaults(settings, prefix):
    """The error for a `<prefix>key_type/key_size/elliptic_curve` triple that does not
    validate, or '' when it does or is absent.

    Save-time validation only checks the active branch (RSA: key_size; ECDSA:
    elliptic_curve). The unused field on the inactive branch may keep its default, so
    toggling RSA and ECDSA in the UI does not require wiping both on every switch.
    """
    key_type = settings.get(f'{prefix}key_type')
    key_size = settings.get(f'{prefix}key_size')
    elliptic_curve = settings.get(f'{prefix}elliptic_curve')
    if key_type is None and key_size is None and elliptic_curve is None:
        return ''
    if key_type == 'rsa':
        elliptic_curve = None
    elif key_type == 'ecdsa':
        key_size = None
    is_valid, err = validate_key_options(key_type, key_size, elliptic_curve)
    return '' if is_valid else err


def _deep_merge_dict(base, overlay):
    """Return a copy of ``base`` with ``overlay`` merged on top, recursing
    into nested dicts. Lists and scalars in ``overlay`` replace those in
    ``base``. Used for the storage/ca_providers subtrees where a partial
    POST (e.g. masked secrets stripped out) must preserve the on-disk
    values for sibling and child keys."""
    if not isinstance(base, dict):
        return overlay
    if not isinstance(overlay, dict):
        return overlay
    merged = dict(base)
    for k, v in overlay.items():
        if isinstance(v, dict) and isinstance(merged.get(k), dict):
            merged[k] = _deep_merge_dict(merged[k], v)
        else:
            merged[k] = v
    return merged


# A CA provider entry has two shapes: the legacy flat one ({email, eab_kid,
# eab_hmac, ...}) and the multi-account one ({accounts: {id: {...}}}). Once
# `accounts` exists, get_ca_config reads ONLY the accounts, so any flat key
# left beside it is a credential copy nothing reads and nothing updates:
# rotating the EAB secret in the account leaves the old one on disk for good,
# and deleting the account leaves its secret behind. These two helpers keep
# `accounts` the single home of an account's data.
def _default_ca_account_id(accounts, default_ca_accounts, provider):
    """The account get_ca_config uses when no account is named."""
    chosen = (default_ca_accounts or {}).get(provider, 'default')
    if chosen in accounts:
        return chosen
    return next(iter(accounts), 'default')


def _drop_shadowed_ca_credentials(ca_providers):
    """Remove the flat keys sitting beside `accounts`; return the providers
    that had any. Behaviour-preserving: get_ca_config never reads them."""
    cleaned = []
    if not isinstance(ca_providers, dict):
        return cleaned
    for provider, config in ca_providers.items():
        if isinstance(config, dict) and isinstance(config.get('accounts'), dict):
            shadowed = [key for key in config if key != 'accounts']
            for key in shadowed:
                del config[key]
            if shadowed:
                cleaned.append(provider)
    return cleaned


def _fold_legacy_ca_write(existing_ca, incoming_ca, default_ca_accounts):
    """Move flat keys of a settings write into the account they address.

    A client that still writes the flat shape (an API script, a pre-accounts
    settings tab) onto a provider that has accounts means "the account used
    by default", which is what get_ca_config would pick. Merged beside
    `accounts` instead, the write would be accepted and then never read.
    """
    if not isinstance(incoming_ca, dict):
        return
    for provider, config in incoming_ca.items():
        if not isinstance(config, dict):
            continue
        legacy = {key: value for key, value in config.items() if key != 'accounts'}
        current = (existing_ca or {}).get(provider)
        known = current.get('accounts') if isinstance(current, dict) else None
        if not legacy or not (isinstance(known, dict) or isinstance(config.get('accounts'), dict)):
            continue
        accounts = {**(known or {}), **(config.get('accounts') or {})}
        target = _default_ca_account_id(accounts, default_ca_accounts, provider)
        logger.info("Settings write for CA provider %s used the flat shape; "
                    "applying it to account %s", provider, target)
        folded = config.setdefault('accounts', {}).setdefault(target, {})
        for key, value in legacy.items():
            folded[key] = value
            del config[key]


# The keys a DNS provider kept at its top level before it had `accounts`.
_DNS_FLAT_CREDENTIAL_KEYS = {
    'cloudflare': ['api_token'],
    'route53': ['access_key_id', 'secret_access_key', 'region',
                'auth_mode', 'assume_role_arn', 'hosted_zone_id'],
    'azure': ['subscription_id', 'resource_group', 'tenant_id', 'client_id', 'client_secret'],
    'google': ['project_id', 'service_account_key'],
    'powerdns': ['api_url', 'api_key'],
    'digitalocean': ['api_token'],
    'linode': ['api_key'],
    'gandi': ['api_token'],
    'ovh': ['endpoint', 'application_key', 'application_secret', 'consumer_key'],
    'namecheap': ['username', 'api_key'],
    'rfc2136': ['nameserver', 'tsig_key', 'tsig_secret', 'api_key'],
    'vultr': ['api_key'],
    'hetzner': ['api_token'],
    'hetzner-cloud': ['api_token'],
    'porkbun': ['api_key', 'secret_key'],
    'godaddy': ['api_key', 'secret'],
    'he-ddns': ['username', 'password'],
    'arvancloud': ['api_key'],
    'infomaniak': ['api_token'],
    'acme-dns': ['api_url', 'username', 'password', 'subdomain'],
    'duckdns': ['api_token'],
    'edgedns': ['client_token', 'client_secret', 'access_token', 'host'],
    'custom-script': ['auth_hook', 'cleanup_hook']
}
_DNS_FLAT_FALLBACK_KEYS = ['api_token', 'api_key', 'username']

# What the migration wrote into the "default" account it made, and the
# values a form fills in by itself for Route53 (the first-run region, the
# settings page's mode select): on their own they are not a credential.
_DNS_PLACEHOLDER_DESCRIPTION = 'Migrated from single-account configuration'
_DNS_LABELS = frozenset({'name', 'description'})
_DNS_SCAFFOLD_VALUES = {'region': 'us-east-1', 'auth_mode': 'access_keys'}
_STALE_FLAT_DNS_WARNED: set[str] = set()


def _holds_nothing(config):
    """True when *config* has no value of its own: labels, empty strings and
    the first-run settings' Route53 region do not count."""
    return not any(
        value for key, value in config.items()
        if key not in _DNS_LABELS and _DNS_SCAFFOLD_VALUES.get(key) != value)


def _default_dns_account_name(provider):
    return f'Default {provider.title()} Account'


def _fold_flat_dns_credentials(provider, config):
    """Move credentials left beside `accounts` into the "default" account.

    The settings page wrote its single token field flat beside `accounts`,
    and the lookup issuance uses reads `accounts` only, so the token was
    saved and never used. Moved once: the keys leave the top level. An
    account "default" that has a value of its own is never overwritten; the
    flat keys then stay where they are, unread, and are logged once.
    """
    keys = _DNS_FLAT_CREDENTIAL_KEYS.get(provider, _DNS_FLAT_FALLBACK_KEYS)
    flat = {key: config[key] for key in keys if key in config}
    if _holds_nothing(flat):
        return False
    accounts = config['accounts']
    default = accounts.get('default')
    if isinstance(default, dict) and not _holds_nothing(default):
        if provider not in _STALE_FLAT_DNS_WARNED:
            _STALE_FLAT_DNS_WARNED.add(provider)
            logger.warning(
                "DNS provider %r has credentials beside its accounts that nothing "
                "reads; its account 'default' has its own and is left as it is",
                provider)
        return False
    folded = dict(default) if isinstance(default, dict) else {}
    folded.setdefault('name', _default_dns_account_name(provider))
    folded.update(flat)
    accounts['default'] = folded
    for key in flat:
        del config[key]
    logger.info("DNS provider %r: moved the credentials saved beside its accounts "
                "into its account 'default', which issuance reads", provider)
    return True


def _drop_dns_placeholder(provider, config, default_accounts):
    """Remove the empty "default" account an earlier migration made."""
    default = config['accounts'].get('default')
    if not (isinstance(default, dict) and _holds_nothing(default)
            and default.get('description') == _DNS_PLACEHOLDER_DESCRIPTION):
        return False
    del config['accounts']['default']
    if default_accounts.get(provider) == 'default':
        del default_accounts[provider]
    return True


def _name_the_default_dns_account(provider, config, default_accounts):
    """An account "default" written with its credentials only (the setup
    wizard, the settings page) gets the name and the default slot the
    placeholder used to give it."""
    default = config['accounts'].get('default')
    if not isinstance(default, dict) or _holds_nothing(default):
        return
    if 'name' in default and provider in default_accounts:
        return
    default.setdefault('name', _default_dns_account_name(provider))
    default_accounts.setdefault(provider, 'default')
    logger.info("DNS provider %r: its account 'default' had no name or the provider "
                "no default account; named it %r, default account %r",
                provider, default['name'], default_accounts[provider])


def _fold_legacy_dns_write(existing_dns, incoming_dns, default_accounts):
    """Move flat credentials of a settings write into the account they address.

    The DNS twin of _fold_legacy_ca_write. A client that writes the flat
    shape (an API script, a settings page loaded before this change) onto a
    provider that has accounts means the account issuance uses by default.
    Merged beside `accounts`, the write was answered "saved" and never read.
    Unlike the fold at load, this one overwrites: the write is what the
    caller asks for now.
    """
    if not isinstance(incoming_dns, dict):
        return
    for provider, config in incoming_dns.items():
        if not isinstance(config, dict):
            continue
        keys = _DNS_FLAT_CREDENTIAL_KEYS.get(provider, _DNS_FLAT_FALLBACK_KEYS)
        flat = [key for key in keys if key in config]
        current = (existing_dns or {}).get(provider)
        known = current.get('accounts') if isinstance(current, dict) else None
        if not flat or not (isinstance(known, dict) or isinstance(config.get('accounts'), dict)):
            continue
        if _holds_nothing({key: config[key] for key in flat}):
            # Route53's form defaults with no key typed: nothing to apply, and
            # folded in they would make an account with no credential.
            for key in flat:
                del config[key]
            continue
        accounts = {**(known or {}), **(config.get('accounts') or {})}
        target = (default_accounts or {}).get(provider)
        if target not in accounts:
            target = 'default'
        logger.info("Settings write for DNS provider %r used the flat shape; "
                    "applying it to account %r", provider, target)
        folded = config.setdefault('accounts', {}).setdefault(target, {})
        for key in flat:
            folded[key] = config.pop(key)


def _tidy_dns_accounts(settings):
    """Bring every provider with `accounts` to the shape issuance reads.

    Runs at every load and changes something only once: each step removes
    the condition that triggers it.
    """
    dns_providers = settings.get('dns_providers')
    if not isinstance(dns_providers, dict):
        return
    default_accounts = settings.get('default_accounts')
    if not isinstance(default_accounts, dict):
        default_accounts = {}
    dropped = []
    for provider, config in list(dns_providers.items()):
        if isinstance(config, dict) and isinstance(config.get('accounts'), dict):
            _fold_flat_dns_credentials(provider, config)
            if _drop_dns_placeholder(provider, config, default_accounts):
                dropped.append(provider)
            _name_the_default_dns_account(provider, config, default_accounts)
            if config == {'accounts': {}}:
                config.clear()
        if config == {}:
            del dns_providers[provider]
    if dropped:
        logger.info("Removed the empty DNS account 'default' an earlier version made "
                    "for %d provider(s): %r", len(dropped), sorted(dropped))
    if default_accounts or 'default_accounts' in settings:
        settings['default_accounts'] = default_accounts


def validate_settings_post(payload, current=None):
    """Filter a POST /api/settings payload against the writable whitelist.

    Args:
        payload: dict received from the client.
        current: optional dict of the on-disk settings *before* this POST.
            When provided, any incoming top-level field whose value already
            equals the current value is silently dropped as a no-op
            round-trip echo. This is what makes the GET-then-POST-back
            pattern (used by the web UI and integration test fixtures)
            interoperate with the strict whitelist without false positives.

    Returns:
        tuple (filtered, rejected, unknown):
          filtered: payload restricted to PUBLIC_SETTINGS_WRITABLE_KEYS,
                    with masked sentinels stripped and no-op echoes removed
          rejected: keys in SETTINGS_REJECT_KEYS that the caller tried to
                    mutate with a value different from current (each one is
                    a security event — log & audit)
          unknown:  keys neither allowed nor explicitly blocked (treat as
                    400; likely a typo or a field that needs to be added
                    to the whitelist intentionally)
    """
    if not isinstance(payload, dict):
        raise ValueError("Settings payload must be an object")

    cleaned_payload = _strip_masked_values(payload)

    filtered = {}
    rejected = []
    unknown = []
    for key, value in cleaned_payload.items():
        # No-op echo: incoming value matches the on-disk value. Silently
        # drop — applies uniformly to writable, reject-listed, and
        # unknown keys so the same payload that came out of GET goes
        # straight back in without surfacing spurious 400s.
        if current is not None and key in current and value == current.get(key):
            continue
        if key in SETTINGS_REJECT_KEYS:
            rejected.append(key)
        elif key in PUBLIC_SETTINGS_WRITABLE_KEYS:
            filtered[key] = value
        else:
            unknown.append(key)

    # Reject a malformed renewal threshold at the door rather than letting
    # it persist and silently break renewal. A 0/negative/non-numeric value
    # would make `days_left <= threshold` permanently False (no cert ever
    # renews) — the worst possible failure for a cert manager. Only a
    # genuinely changed value reaches here (no-op echoes were dropped above).
    if 'renewal_threshold_days' in filtered:
        # A boolean is an int to Python: `true` was saved as a threshold of one day (#1577).
        if isinstance(filtered['renewal_threshold_days'], bool):
            raise ValueError("renewal_threshold_days must be an integer between 1 and 365")
        try:
            coerced = int(filtered['renewal_threshold_days'])
        except (TypeError, ValueError):
            raise ValueError("renewal_threshold_days must be an integer between 1 and 365")
        if not 1 <= coerced <= 365:
            raise ValueError("renewal_threshold_days must be between 1 and 365")
        filtered['renewal_threshold_days'] = coerced

    return filtered, rejected, unknown


def diff_settings_keys(before, after):
    """Compute the set of top-level keys whose value differs between two
    settings dicts. Used by audit logging to record what changed without
    serializing secret values.

    Returns:
        list of changed top-level key names (sorted)
    """
    if not isinstance(before, dict) or not isinstance(after, dict):
        return []
    changed = set()
    for key in set(before.keys()) | set(after.keys()):
        if before.get(key) != after.get(key):
            changed.add(key)
    return sorted(changed)


def _bearer_token_from_env_or_generate():
    """Return a valid api_bearer_token for the default settings template.

    Resolution order (mutually exclusive):
    1. API_BEARER_TOKEN_FILE — if set, read the token from that file. A read
       error, or a token that fails validation, raises
       BearerTokenUnusableError; API_BEARER_TOKEN is never consulted as a
       fallback (to avoid encouraging both vars, and because falling back
       would defeat the point of the refusal).
    2. API_BEARER_TOKEN — only checked when API_BEARER_TOKEN_FILE is absent,
       and stripped first, so an empty or whitespace-only value reads as "not
       configured" and falls through to (3). That is issue #108's case:
       docker-compose passing an unexpanded ${API_BEARER_TOKEN}. A non-empty
       value that fails validation raises BearerTokenUnusableError.
    3. generate_secure_token() — when neither variable is set.

    Raises:
        BearerTokenUnusableError: the operator supplied a token that cannot be
            used. Substituting a generated one would leave the instance with
            no operator credential at all, which is the failure this refusal
            exists to prevent; #108's requirement (an unusable value must
            never reach settings.json) is met by refusing rather than by
            silently replacing.
    """
    # An operator who sets API_BEARER_TOKEN or API_BEARER_TOKEN_FILE has said
    # "this instance is authenticated". If the value turns out unusable we must
    # NOT quietly substitute a random token: _detect_operator_bearer_token()
    # then sees no operator credential, is_setup_mode() stays true, and every
    # gated endpoint answers an anonymous caller as admin. The operator did the
    # right thing, the log said a fresh token had been generated, and the
    # instance was open to the network. Fail closed instead.
    token_file = os.getenv('API_BEARER_TOKEN_FILE')
    if token_file:
        try:
            file_token = Path(token_file).read_text().strip()
        except Exception as e:
            raise BearerTokenUnusableError(
                f"API_BEARER_TOKEN_FILE is set to {token_file!r} but could not "
                f"be read ({e}). Refusing to serve: ignoring it would leave this "
                f"instance with NO AUTHENTICATION, answering every endpoint to "
                f"anonymous callers as admin. Fix the path/permissions, or unset "
                f"API_BEARER_TOKEN_FILE."
            ) from e
        is_valid, reason = validate_api_token(file_token)
        if is_valid:
            return file_token
        raise BearerTokenUnusableError(
            f"The token in API_BEARER_TOKEN_FILE ({token_file}) is not usable: "
            f"{reason} Refusing to serve: ignoring it would leave this instance "
            f"with NO AUTHENTICATION, answering every endpoint to anonymous "
            f"callers as admin. Replace it with a token that satisfies the "
            f"requirement above, or unset API_BEARER_TOKEN_FILE."
        )

    # Stripped, so that API_BEARER_TOKEN= (the unexpanded default in
    # docker-compose.yml, issue #108) and a value that is only whitespace both
    # read as "not configured" and generate a token, exactly as before. Only a
    # non-empty value the operator actually meant reaches the refusal below.
    env_token = (os.getenv('API_BEARER_TOKEN') or '').strip()
    if env_token:
        is_valid, reason = validate_api_token(env_token)
        if is_valid:
            return env_token
        raise BearerTokenUnusableError(
            f"API_BEARER_TOKEN is set but not usable: {reason} Refusing to "
            f"serve: ignoring it would leave this instance with NO "
            f"AUTHENTICATION, answering every endpoint to anonymous callers as "
            f"admin. Set a token that satisfies the requirement above, or "
            f"unset API_BEARER_TOKEN to let CertMate generate one."
        )
    return generate_secure_token()


def backup_can_restore(zf, names, settings):
    """True iff this backup's secrets are real and not the mask sentinel.

    Module-level rather than a method so the backup LISTING can apply the
    identical predicate the restore path applies. A listing that presents an
    archive as a restore point while the restore path refuses it is the
    specific failure this must make impossible (#655).

    Every AUTOMATIC backup is masked: `save_settings` calls
    `create_unified_backup(settings, reason)` and `include_secrets`
    defaults to False, which writes SECRET_MASK_SENTINEL in place of every
    credential. That default is right — a leaked backup must not also be a
    credential dump — but it means the newest backup on disk is almost
    always one that CANNOT restore this instance.

    The manifest has said so since unified backups existed
    (`secrets_masked` in backup_metadata.json). Nothing read it. Older or
    hand-made archives may not carry the field, so a missing flag falls
    back to looking for the sentinel in the settings themselves rather
    than assuming the archive is usable.
    """
    import json
    if "backup_metadata.json" in names:
        try:
            metadata = json.loads(zf.read("backup_metadata.json").decode("utf-8"))
            if isinstance(metadata, dict) and "secrets_masked" in metadata:
                return not metadata["secrets_masked"]
        except (ValueError, KeyError, UnicodeDecodeError):
            pass                       # fall through to the content check
    return SECRET_MASK_SENTINEL not in json.dumps(settings)


#: Akamai Edge DNS: the certbot plugin's own default is 180 and its docs
#: suggest 240. CertMate passed 90 until #974, and a reporter on Akamai saw
#: nearly every order fail before the record reached all of Edge DNS's
#: authoritative nameservers.
DEFAULT_EDGEDNS_PROPAGATION_SECONDS = 180

#: Cloudflare: the certbot plugin's own default is 10. CertMate waited 60,
#: which was 60% of the time to a first certificate on a fresh install.
#: Measured on Let's Encrypt staging from a fresh instance, 33 issuances on
#: new names: 13 of 13 at 10 seconds, 10 of 10 at 20 and at 30. 20 is twice
#: the shortest wait that never failed.
DEFAULT_CLOUDFLARE_PROPAGATION_SECONDS = 20

#: Propagation defaults CertMate used to write, per provider: (retired value,
#: current value, last version that wrote the retired one). Every install that
#: ever saved its settings has the default of its day stored in settings.json,
#: so the retired value in a file LAST WRITTEN by such a version is read as
#: "the operator never chose" and moved. The version gate makes it run once:
#: after the first save by a newer version, a 90 is the operator's choice and
#: stays. The settings schema is not bumped for this, because that would
#: refuse a rollback over a default.
RETIRED_PROPAGATION_DEFAULTS = {
    'edgedns': (90, DEFAULT_EDGEDNS_PROPAGATION_SECONDS, (2, 40, 0)),
    'cloudflare': (60, DEFAULT_CLOUDFLARE_PROPAGATION_SECONDS, (2, 50, 2)),
}


def _written_by(settings):
    """The version that last wrote *settings*, as a tuple; (0,) when unknown."""
    raw = str(settings.get('certmate_version') or '')
    try:
        return tuple(int(part) for part in raw.split('.')[:3])
    except ValueError:
        return (0,)


def _move_retired_propagation_defaults(settings):
    """Replace stored retired propagation defaults; True when one was moved."""
    stored = settings.get('dns_propagation_seconds')
    if not isinstance(stored, dict):
        return False
    moved = False
    written_by = _written_by(settings)
    for provider, (retired, current, last) in RETIRED_PROPAGATION_DEFAULTS.items():
        if written_by <= last and stored.get(provider) == retired:
            stored[provider] = current
            logger.info("dns_propagation_seconds[%s]: %s was the old default, "
                        "now %s (#974)", provider, retired, current)
            moved = True
    return moved


# Settings that load_settings() takes from the environment instead of the file
# (variable name, path in the settings document). The overlay exists in memory
# only: save_settings() puts back what the file held (#1397), so a value an
# operator delivers through the environment or a Kubernetes Secret never lands
# in settings.json, and unsetting the variable returns the saved value.
# The third item is the form a value takes once save_settings() has validated
# it (the address is stripped and lower-cased), so a value that came from the
# environment is still recognised after that.
_ENV_OVERLAYS = (
    ('LETSENCRYPT_EMAIL', ('email',), lambda value: value.strip().lower()),
    ('CLOUDFLARE_TOKEN', ('dns_providers', 'cloudflare', 'accounts', 'default', 'api_token'),
     lambda value: value),
)

_ABSENT = object()


def _value_at(document, path):
    for key in path:
        if not isinstance(document, dict) or key not in document:
            return _ABSENT
        document = document[key]
    return document


def _restore_saved(result, path, on_disk):
    """Make ``result`` at ``path`` what ``on_disk`` holds there.

    If the file holds nothing there, the key goes, with the dicts left empty.
    """
    saved = _value_at(on_disk, path)
    parents = [result]
    for key in path[:-1]:
        child = parents[-1].get(key) if isinstance(parents[-1], dict) else None
        if not isinstance(child, dict):
            if saved is _ABSENT:
                return
            child = parents[-1][key] = {}
        parents.append(child)
    if saved is _ABSENT:
        parents[-1].pop(path[-1], None)
        for depth in range(len(path) - 1, 0, -1):
            if parents[depth]:
                break
            del parents[depth - 1][path[depth - 1]]
    else:
        parents[-1][path[-1]] = copy.deepcopy(saved)


def _put_back_environment_overlay(settings, on_disk, managed_paths=()):
    """A copy of ``settings`` in which nothing that came from outside the file is what gets written.

    Two things are applied when the settings are read and must not be saved:

    * a value from the environment, put back only while it is still the
      environment's (one an operator changed to something else is theirs and
      is kept);
    * an account the configuration file declares (#1317), always, because the
      file is its only source.

    Each is put back to what the file held there, or removed again, with the
    empty dicts it created, if the file never had it.
    """
    result = copy.deepcopy(settings)
    for variable, path, normalised in _ENV_OVERLAYS:
        wanted = os.getenv(variable)
        if not wanted or _value_at(result, path) not in (wanted, normalised(wanted)):
            continue
        _restore_saved(result, path, on_disk)
    for path in managed_paths:
        _restore_saved(result, path, on_disk)
    return result


class SettingsManager:
    """Class to handle settings management and migrations"""

    def __init__(self, file_ops: FileOperations, settings_file: Path):
        self.file_ops = file_ops
        self.settings_file = settings_file
        # RLock so internal calls (atomic_update -> load -> save, or
        # load -> save during migration) do not deadlock on the same thread.
        self._lock = threading.RLock()
        # Work a holder of `_lock` hands to `_after_unlock`, kept per thread
        # and run when that thread's outermost hold ends. See `_locked`.
        self._hold = threading.local()
        # The backups of saves no longer queue on `_lock`, so they queue on this:
        # two built at once would each hold a copy of the audit chain in
        # memory and race on retention.
        self._backup_lock = threading.Lock()
        # Optional callable that hashes a legacy api_bearer_token at save time.
        # Wired by the factory after AuthManager is constructed.
        self._token_hasher = None
        # Accounts declared in CERTMATE_CONFIG_FILE (#1317), or None. Read once:
        # a file that cannot be used stops the process here, before any setting
        # is served.
        self._managed = self._read_managed_configuration()

    @contextlib.contextmanager
    def _locked(self):
        """Hold the settings lock; when this thread's outermost hold ends, run what was deferred.

        `_lock` is re-entrant and `update`/`atomic_update` hold it around
        `save_settings`, so `save_settings` cannot release it itself: the
        work it wants done unlocked is handed to `_after_unlock` and runs
        here, after the release, before the outermost caller returns.
        """
        outermost = not getattr(self._hold, 'depth', 0)
        deferred = []
        try:
            with self._lock:
                if outermost:
                    self._hold.deferred = deferred
                self._hold.depth = getattr(self._hold, 'depth', 0) + 1
                try:
                    yield
                finally:
                    self._hold.depth -= 1
        finally:
            if outermost:
                self._hold.deferred = None
                for job in deferred:
                    job()

    def _after_unlock(self, job):
        """Run *job* once this thread no longer holds the settings lock. Call it inside `_locked`."""
        self._hold.deferred.append(job)

    @staticmethod
    def _read_managed_configuration():
        path = managed_configuration.configured_path()
        if not path:
            return None
        try:
            managed = managed_configuration.load(path, is_secret_field=_is_secret_account_field,
                                                 known_providers=_managed_known_providers())
        except managed_configuration.ManagedConfigurationError as error:
            raise ManagedConfigurationUnusable(str(error)) from error
        logger.info("Configuration file %s declares %d account(s); they are applied on every read and never saved.",
                    path, len(managed.account_paths))
        return managed

    def _managed_paths(self):
        return self._managed.restore_paths if self._managed else ()

    def _apply_managed(self, settings):
        if self._managed:
            self._managed.apply(settings)
        return settings

    # ------------------------------------------------------------------
    # Request-scoped settings cache
    # ------------------------------------------------------------------
    # load_settings() is called 15+ times per typical /api/certificates
    # request (once at the top, then again from get_certificate_info and
    # _parse_certificate_info for every domain). Each call hit the disk,
    # parsed JSON, ran the migration/default-fill logic, and acquired the
    # write lock. With 50 certs the same request fired ~100 redundant
    # full settings loads.
    #
    # We cache the parsed result on `flask.g` for the duration of one HTTP
    # request. Outside a request context (scheduler, deploy worker, tests)
    # the cache no-ops and behaviour is identical to before.
    #
    # save_settings/atomic_update clear the cache after a successful write
    # so a route that loads → mutates via settings_manager → reads again
    # sees the new values.
    _CACHE_ATTR = '_certmate_settings_cache'

    @classmethod
    def _request_cache_get(cls):
        try:
            from flask import g, has_request_context
            if has_request_context():
                return getattr(g, cls._CACHE_ATTR, None)
        except (ImportError, RuntimeError):
            return None
        return None

    @classmethod
    def _request_cache_set(cls, value):
        try:
            from flask import g, has_request_context
            if has_request_context():
                setattr(g, cls._CACHE_ATTR, value)
        except (ImportError, RuntimeError):
            pass

    @classmethod
    def _request_cache_clear(cls):
        try:
            from flask import g, has_request_context
            if has_request_context() and hasattr(g, cls._CACHE_ATTR):
                delattr(g, cls._CACHE_ATTR)
        except (ImportError, RuntimeError):
            pass

    def set_token_hasher(self, hasher):
        """Inject the hasher used to migrate legacy api_bearer_token to its
        hashed form on the next save. None disables migration."""
        self._token_hasher = hasher

    def update(self, mutator, reason="auto_save"):
        """Atomic read-modify-write under the settings lock.

        Use this when atomic_update's shallow merge isn't enough — e.g. a
        deeply-nested mutation to dns_providers, or a write to a protected
        key (users, api_keys) that atomic_update would silently strip.

        ``mutator`` receives the current settings dict and is expected to
        mutate it in place. The merged result is then validated and
        persisted atomically. Returns the bool from save_settings so
        callers can react to validation failures.
        """
        with self._locked():
            # From disk, never from the request cache — see load_settings.
            settings = self.load_settings(use_cache=False)
            mutator(settings)
            return self.save_settings(settings, reason)

    @property
    def managed_account_paths(self) -> tuple:
        """The accounts CERTMATE_CONFIG_FILE declares, as paths in the settings (#1317)."""
        return self._managed.account_paths if self._managed else ()

    def atomic_update(self, incoming: dict, protected_keys=('users', 'api_keys', 'local_auth_enabled')) -> bool:
        """Thread-safe read-merge-write for settings.

        Loads the current on-disk settings, merges *incoming* on top, restores
        any *protected_keys* from the on-disk copy, then saves — all under a
        re-entrant lock so concurrent requests cannot race.

        Keys listed in ``_DEEP_MERGE_SETTINGS_KEYS`` (currently
        ``certificate_storage`` and ``ca_providers``) are merged recursively
        with the on-disk value instead of being replaced wholesale. That
        keeps a partial UI submit — e.g. one where masked/empty secret
        fields have been stripped — from clobbering the previously-saved
        credential for the same backend or CA provider.
        """
        with self._locked():
            # From disk, never from the request cache — see load_settings.
            # `protected_keys` below restores users/api_keys from `existing`,
            # so a cached `existing` made the protection restore a stale copy:
            # it protected the snapshot, not the file.
            existing = self.load_settings(use_cache=False)
            if isinstance(incoming.get('ca_providers'), dict):
                incoming = {**incoming, 'ca_providers': copy.deepcopy(incoming['ca_providers'])}
                _fold_legacy_ca_write(
                    existing.get('ca_providers'), incoming['ca_providers'],
                    incoming.get('default_ca_accounts', existing.get('default_ca_accounts')))
            if isinstance(incoming.get('dns_providers'), dict):
                incoming = {**incoming, 'dns_providers': copy.deepcopy(incoming['dns_providers'])}
                _fold_legacy_dns_write(
                    existing.get('dns_providers'), incoming['dns_providers'],
                    incoming.get('default_accounts', existing.get('default_accounts')))
            merged = {**existing, **incoming}
            for key, value in incoming.items():
                if (key in _DEEP_MERGE_SETTINGS_KEYS
                        and isinstance(existing.get(key), dict)
                        and isinstance(value, dict)):
                    merged_subtree = _deep_merge_dict(existing[key], value)
                    # _deep_merge_dict replaces lists wholesale, so a secret the
                    # UI masked inside a list-of-dicts (e.g.
                    # notifications.channels.webhooks) would otherwise be written
                    # back as the sentinel. Restore those from the on-disk
                    # subtree so the generic settings POST path preserves them
                    # like the dedicated notifications route does.
                    _restore_masked_list_secrets_deep(existing[key], merged_subtree)
                    merged[key] = merged_subtree
            for key in protected_keys:
                if key in existing:
                    merged[key] = existing[key]
                elif key in merged:
                    del merged[key]
            return self.save_settings(merged)

    def _warn_no_restore_point_once(self):
        """Say once, per process, that automatic backups cannot restore.

        Rate-limited deliberately. `save_settings` runs on nearly every write,
        and a warning repeated on every write is one an operator learns to
        scroll past — which is how the condition it describes goes unnoticed
        for months. Once is a notice; every time is noise.
        """
        if getattr(self, '_warned_no_restore_point', False):
            return
        self._warned_no_restore_point = True
        logger.warning(
            "CERTMATE_BACKUP_PASSPHRASE is not set, so automatic backups are "
            "taken with secrets masked and CANNOT restore this instance. They "
            "remain useful as configuration snapshots. Set a passphrase to get "
            "automatic backups that are complete and encrypted at rest, and "
            "keep a copy off this node."
        )

    def _try_restore_from_backup(self):
        """Restore settings from the most recent backup that can actually restore.

        Returns None when every candidate is masked. The caller must not treat
        that as "no backup found and I may recreate the file": installing a
        masked archive writes the mask sentinel as every password hash, bearer
        token, API key hash, OIDC client secret and DNS credential. No local
        login works, no token works, SSO is broken, every renewal fails at the
        provider — and `setup_completed` is still True, so the wizard does not
        reopen. The log line said "Settings restored successfully from backup".
        """
        masked_only = []
        try:
            import io, zipfile, json
            from .file_operations import (
                _BACKUP_ENC_SUFFIX, _backup_passphrase, _decrypt_backup_payload,
            )
            backup_dir = self.file_ops.backup_dir / "unified"
            if not backup_dir.exists():
                return None
            backups = sorted(backup_dir.glob("backup_*.zip*"), key=lambda p: p.stat().st_mtime, reverse=True)
            for backup_path in backups[:5]:  # try the 5 most recent
                try:
                    if backup_path.name.endswith(_BACKUP_ENC_SUFFIX):
                        passphrase = _backup_passphrase()
                        if not passphrase:
                            logger.debug(f"Skipping encrypted backup {backup_path.name}: no passphrase set")
                            continue
                        zip_source = io.BytesIO(_decrypt_backup_payload(backup_path.read_bytes(), passphrase))
                    else:
                        zip_source = backup_path
                    with zipfile.ZipFile(zip_source, 'r') as zf:
                        if "settings.json" not in zf.namelist():
                            continue
                        names = zf.namelist()
                        raw = json.loads(zf.read("settings.json").decode('utf-8'))
                        settings = raw.get('settings') if isinstance(raw, dict) and 'settings' in raw else raw
                        if isinstance(settings, dict) and settings:
                            if not backup_can_restore(zf, names, settings):
                                masked_only.append(backup_path.name)
                                continue
                            logger.info(f"Restored settings from backup: {backup_path.name}")
                            return settings
                except Exception as e:
                    logger.debug(f"Could not read backup {backup_path.name}: {e}")
        except Exception as e:
            logger.error(f"Backup restore failed: {e}")
        if masked_only:
            logger.error(
                "Found %d recent backup(s) but every one of them has its "
                "secrets masked, so restoring it would install the mask "
                "sentinel as every credential and lock this instance out: %s. "
                "A backup that can restore is made with include_secrets=true "
                "(POST /api/backups/create).",
                len(masked_only), ", ".join(masked_only))
        return None

    def _report_missing_users(self):
        """Say, once per situation, that settings.json has no users.

        Defensive logging for a settings file whose users vanished: a
        destructive downgrade or partial corruption. It gives the operator a
        concrete next step before the wizard overwrites state. Extracted from
        load_settings, which runs it at every read of the file; the
        `_NO_USERS_REPORTED` guard is what stops that being a report per read.
        """
        backups = []
        try:
            unified = self.file_ops.backup_dir / 'unified'
            if unified.exists():
                backups = sorted(
                    [b.name for b in unified.iterdir() if b.suffix == '.zip'],
                    reverse=True
                )[:3]
                # Exclude migration-created backups: they were
                # produced seconds ago by this boot and don't help
                # the operator recover from pre-existing data loss.
                backups = [b for b in backups if '_migration' not in b]
        except OSError as e:
            # A failure here makes the message say "no backups
            # found", which is what an operator reads as "there is
            # nothing to restore from".
            logger.warning("Could not list unified backups: %s", e)
        situation = (str(self.settings_file), tuple(backups))
        if situation not in _NO_USERS_REPORTED:
            _NO_USERS_REPORTED.add(situation)
            if backups:
                logger.error(
                    "CRITICAL: settings.json has no users. If this is "
                    "unexpected, restore a backup before using the UI: %s",
                    backups
                )
            else:
                logger.error(
                    "CRITICAL: settings.json has no users and no backups "
                    "were found. If this is unexpected, check that the "
                    "data volume is mounted correctly."
                )

    def load_settings(self, use_cache=True):
        """Load settings from file with improved error handling.

        Acquires the re-entrant lock so concurrent saves cannot observe a
        half-written file or race with the migration write below.

        Within a Flask request, the first call hits disk; subsequent calls
        return a deepcopy of the cached parsed dict. The cache is cleared
        on any successful save (atomic_update / save_settings) and lives
        only for the current request. See `_request_cache_*` above.

        ``use_cache=False`` forces a disk read. Every read-modify-write MUST
        pass it, because the cache is scoped to the request and not to the
        lock: `update`/`atomic_update` hold `self._lock` for the whole
        read-modify-write, which stops two writes interleaving, but a cached
        base makes the "read" a snapshot taken when the request STARTED. On
        the synchronous issuance path that snapshot is minutes old —
        cert_service.py loads settings, runs certbot, then writes — so every
        concurrent write (a user created, a domain registered, a credential
        saved) was silently rolled back by whichever request finished last.
        A domain rolled out of `settings['domains']` is never visited by
        check_renewals again and its certificate expires in silence.
        """
        cached = self._request_cache_get() if use_cache else None
        if cached is not None:
            # Deepcopy so callers that mutate the returned dict (load →
            # mutate in place → save) don't pollute the request-scoped
            # cache for the next reader within the same request.
            import copy as _copy
            return _copy.deepcopy(cached)

        with self._locked():
            default_settings = {
                # The shape a fresh install writes (#669). Present here as well
                # as in the stamping below because a fresh install never
                # reaches that path — it has no file to migrate.
                'settings_schema_version': SETTINGS_SCHEMA_VERSION,
                'cloudflare_token': '',
                'domains': [],
                'email': '',
                'auto_renew': True,
                'renewal_threshold_days': 30,  # Configurable certificate expiry threshold (days)
                'api_bearer_token': _bearer_token_from_env_or_generate(),
                'setup_completed': False,  # Track if initial setup is done
                'wizard_dismissed': False,  # First-run wizard dismissed by the user (durable across browsers)
                'dns_provider': 'cloudflare',
                'challenge_type': 'dns-01',  # 'dns-01' or 'http-01'
                # Default certificate key shape applied to any cert that does
                # not carry a per-domain override. 'rsa'/2048 mirrors the
                # implicit certbot default that CertMate emitted before this
                # setting existed, so upgraded installs see no change.
                'default_key_type': 'rsa',
                'default_key_size': 2048,
                'default_elliptic_curve': 'secp256r1',
                # Client certificates' keys (#1421): RSA 2048, what every one had before.
                'client_cert_key_type': 'rsa',
                'client_cert_key_size': 2048,
                'client_cert_elliptic_curve': 'secp256r1',
                'pfx_password': '',  # Encrypts the on-disk .pfx export; empty = disabled (#230)
                'dns_providers': {},  # Start with empty DNS providers - only add what's actually configured
                'certificate_storage': {  # New storage backend configuration
                    'backend': 'local_filesystem',  # Default to local filesystem for backward compatibility
                    'cert_dir': 'certificates',
                    'azure_keyvault': {
                        'vault_url': '',
                        'client_id': '',
                        'client_secret': '',
                        'tenant_id': '',
                        'storage_mode': 'secrets'
                    },
                    'aws_secrets_manager': {
                        'region': 'us-east-1',
                        'access_key_id': '',
                        'secret_access_key': ''
                    },
                    'hashicorp_vault': {
                        'vault_url': '',
                        'vault_token': '',
                        'mount_point': 'secret',
                        'engine_version': 'v2'
                    },
                    'infisical': {
                        'site_url': 'https://app.infisical.com',
                        'client_id': '',
                        'client_secret': '',
                        'project_id': '',
                        'environment': 'prod'
                    },
                    's3_compatible': {
                        'endpoint_url': '',
                        'bucket': '',
                        'access_key_id': '',
                        'secret_access_key': '',
                        'region': 'us-east-1',
                        'prefix': 'certmate/certificates'
                    }
                },
                'backup_storage': {  # Optional off-site copy of unified backups (best-effort)
                    'backend': 'none',
                    's3_compatible': {
                        'endpoint_url': '',
                        'bucket': '',
                        'access_key_id': '',
                        'secret_access_key': '',
                        'region': 'us-east-1',
                        'prefix': 'certmate/backups'
                    }
                },
                # OIDC/SSO identity source. Disabled by default; opt-in via
                # the Settings → SSO tab. Coexists with local auth and API
                # keys — never replaces them. See modules/core/oidc.py for
                # the consumer.
                'oidc': {
                    'enabled': False,
                    'provider_name': 'SSO',
                    'issuer_url': '',
                    'client_id': '',
                    'client_secret': '',
                    'scopes': ['openid', 'email', 'profile', 'groups'],
                    'redirect_uri_override': '',
                    'username_claim': 'preferred_username',
                    'email_claim': 'email',
                    'role_claim': 'groups',
                    'role_mappings': [],
                    'default_role': 'viewer',
                    'auto_create_users': True,
                    'link_by_email': True,
                    'post_logout_redirect_uri': '',
                }
            }

            # Only create full template for first-time setup
            first_time_template = {
                # Same reason as default_settings: a first boot writes
                # this dict and never reaches the stamping path (#669).
                'settings_schema_version': SETTINGS_SCHEMA_VERSION,
                'cloudflare_token': '',
                'domains': [],
                'email': '',
                'auto_renew': True,
                'renewal_threshold_days': 30,  # Configurable certificate expiry threshold (days)
                'api_bearer_token': _bearer_token_from_env_or_generate(),
                'setup_completed': False,
                'dns_provider': 'cloudflare',
                'challenge_type': 'dns-01',
                'default_key_type': 'rsa',
                'default_key_size': 2048,
                'default_elliptic_curve': 'secp256r1',
                'client_cert_key_type': 'rsa',
                'client_cert_key_size': 2048,
                'client_cert_elliptic_curve': 'secp256r1',
                'pfx_password': '',  # Encrypts the on-disk .pfx export; empty = disabled (#230)
                # No provider until one is configured. Sixteen empty ones used
                # to be listed here, and the migration made each an account
                # with no credentials (audit P05).
                'dns_providers': {},
                'certificate_storage': default_settings['certificate_storage'],
                'oidc': default_settings['oidc'],
            }

            if not self.settings_file.exists():
                # First time setup - create with full template for web UI
                logger.info("Creating initial settings file for first-time setup")
                self.save_settings(first_time_template)
                return self._apply_managed(copy.deepcopy(first_time_template))

            try:
                settings = self.file_ops.safe_file_read(self.settings_file, is_json=True)
                if not isinstance(settings, dict):
                    logger.warning("Settings file exists but is empty or corrupted, attempting backup restore")
                    # Empty and unreadable are different cases. The refusal
                    # below exists to protect CONTENT a text editor could
                    # repair; a zero-byte file has nothing to lose, so for it
                    # the first-time template is still the right answer.
                    # Unreadable (permissions) counts as "has content": we
                    # cannot tell, and that is precisely where overwriting
                    # destroys something good.
                    try:
                        has_content = bool(self.settings_file.read_text(
                            encoding='utf-8', errors='replace').strip())
                    except OSError:
                        has_content = True
                    settings = self._try_restore_from_backup()
                    if settings is None and not has_content:
                        logger.warning("Settings file is empty and no usable backup exists; "
                                       "recreating it with the first-time template")
                        self.save_settings(first_time_template)
                        return self._apply_managed(copy.deepcopy(first_time_template))
                    if settings is None:
                        # Do NOT recreate the file. safe_file_read returns the
                        # default for a JSON typo, a PermissionError and an
                        # empty read alike, and settings.json is written
                        # atomically (mkstemp + fsync + rename), so the
                        # application never produces this state itself —
                        # something outside it did. Overwriting with the
                        # first-time template destroys the operator's only
                        # copy of a file a text editor could have repaired,
                        # and leaves the instance in setup mode, which is
                        # world-open on the network.
                        raise SettingsUnreadableError(
                            f"{self.settings_file} exists but could not be "
                            f"read as JSON, and no backup on disk can restore "
                            f"it (see the log above). Refusing to overwrite "
                            f"it. Fix the file, or restore a backup made with "
                            f"include_secrets=true, then restart."
                        )
                    logger.info("Settings restored successfully from backup")

                # Downgrade detection: warn loudly if settings.json was saved
                # by a newer version than the one currently running.
                disk_version = settings.get('certmate_version')
                if disk_version and disk_version != _CERTMATE_VERSION:
                    try:
                        disk_parts = [int(p) for p in str(disk_version).split('.')[:2]]
                        curr_parts = [int(p) for p in str(_CERTMATE_VERSION).split('.')[:2]]
                        if tuple(disk_parts) > tuple(curr_parts):
                            # Not "restore the latest backup": an automatic
                            # backup taken without a passphrase cannot restore,
                            # and on an instance that never had one the latest
                            # archive is one of those.
                            logger.error(
                                "DOWNGRADE DETECTED: settings.json was written by "
                                "CertMate %s but this process is %s. The on-disk "
                                "format may be incompatible. If authentication or "
                                "certificates are missing, run %s again, or restore "
                                "a backup from %s that can restore: GET /api/backups "
                                "reports can_restore for each, and one taken without "
                                "CERTMATE_BACKUP_PASSPHRASE cannot.",
                                disk_version, _CERTMATE_VERSION, disk_version,
                                self.file_ops.backup_dir / 'unified'
                            )
                        else:
                            logger.info(
                                "settings.json version %s vs running %s — "
                                "continuing normally.",
                                disk_version, _CERTMATE_VERSION
                            )
                    except Exception:
                        logger.warning(
                            "settings.json has unexpected certmate_version %s "
                            "(running %s).",
                            disk_version, _CERTMATE_VERSION
                        )

                # Schema gate (#669). `certmate_version` above is the PRODUCT
                # version: it moves on every release, so it cannot say whether
                # the shape changed. This one moves only when it does.
                #
                # A file from the future is refused rather than read. The
                # shape-sniffing migrations below still run at every version —
                # they are not only migrations, they are also the defence
                # against a stale settings tab POSTing an old payload shape and
                # reintroducing a retired field.
                disk_schema = settings.get('settings_schema_version')
                if isinstance(disk_schema, int) and disk_schema > SETTINGS_SCHEMA_VERSION:
                    if os.getenv('CERTMATE_ALLOW_SCHEMA_DOWNGRADE') == '1':
                        logger.error(
                            "settings.json declares schema v%s and this build "
                            "understands v%s. Continuing because "
                            "CERTMATE_ALLOW_SCHEMA_DOWNGRADE=1 — this process "
                            "may overwrite fields it does not know about.",
                            disk_schema, SETTINGS_SCHEMA_VERSION)
                    else:
                        raise SettingsSchemaTooNewError(
                            f"settings.json declares schema v{disk_schema} but "
                            f"this build understands v{SETTINGS_SCHEMA_VERSION}. "
                            f"Refusing to start: an older process writing this "
                            f"file can drop fields it cannot read. Run the "
                            f"newer version, restore a matching backup from "
                            f"{self.file_ops.backup_dir / 'unified'}, or set "
                            f"CERTMATE_ALLOW_SCHEMA_DOWNGRADE=1 to proceed "
                            f"anyway."
                        )

                # Apply migrations for backward compatibility
                settings, was_migrated = self._migrate_settings_format(settings)

                # Only merge essential missing keys, NOT the full dns_providers template.
                # ``default_key_*`` are listed here so an upgraded install picks up
                # rsa/2048 (matching the implicit certbot default that CertMate
                # used before the setting existed) without requiring manual edit.
                essential_keys = [
                    'cloudflare_token', 'domains', 'email', 'auto_renew',
                    'renewal_threshold_days', 'api_bearer_token', 'setup_completed',
                    'dns_provider', 'challenge_type',
                    'default_key_type', 'default_key_size', 'default_elliptic_curve',
                    'client_cert_key_type', 'client_cert_key_size', 'client_cert_elliptic_curve',
                    'oidc',
                ]
                for key in essential_keys:
                    if key not in settings:
                        # Don't regenerate api_bearer_token if its hash is already
                        # stored — that means we already migrated to the hashed
                        # form and stripping the plaintext is intentional.
                        if key == 'api_bearer_token' and settings.get('api_bearer_token_hash'):
                            continue
                        settings[key] = default_settings[key]

                # Ensure dns_providers exists but don't overwrite with empty template
                if 'dns_providers' not in settings:
                    settings['dns_providers'] = {}
                    was_migrated = True

                # Deep: the migration also changes accounts inside a provider,
                # and the default account of each.
                dns_before = copy.deepcopy(
                    (settings.get('dns_providers', {}), settings.get('default_accounts')))
                settings = self.migrate_dns_providers_to_multi_account(settings)
                if (settings.get('dns_providers', {}), settings.get('default_accounts')) != dns_before:
                    was_migrated = True

                # Before anyone can rename a webhook or a deploy target, give
                # every one of them an id it keeps for life (#950). Written
                # without a branch of its own: load_settings sits at a
                # complexity ceiling that only comes down.
                was_migrated = assign_stable_entry_ids(settings) or was_migrated

                # Ensure certificate_storage exists with default configuration
                if 'certificate_storage' not in settings:
                    settings['certificate_storage'] = default_settings['certificate_storage']
                    was_migrated = True
                else:
                    # Merge missing storage backend configuration keys
                    for key, value in default_settings['certificate_storage'].items():
                        if key not in settings['certificate_storage']:
                            settings['certificate_storage'][key] = value
                            was_migrated = True

                    # Backfill nested defaults inside per-backend dicts (e.g.
                    # azure_keyvault.storage_mode introduced after the initial
                    # storage backend feature). Without this, instances upgraded
                    # from older versions would keep the per-backend dict but
                    # miss the new nested keys, and the backend would default
                    # silently — making the new feature invisible from the UI.
                    azure_kv_defaults = default_settings['certificate_storage'].get('azure_keyvault', {})
                    azure_kv_settings = settings['certificate_storage'].get('azure_keyvault')
                    if isinstance(azure_kv_settings, dict):
                        for nested_key, nested_value in azure_kv_defaults.items():
                            if nested_key not in azure_kv_settings:
                                azure_kv_settings[nested_key] = nested_value
                                was_migrated = True

                # Validate critical settings — only regenerate if no hash is
                # already stored (otherwise we've intentionally stripped the
                # plaintext and authentication uses api_bearer_token_hash).
                if (settings.get('api_bearer_token') in ['change-this-token', 'certmate-api-token-12345', '']
                        and not settings.get('api_bearer_token_hash')):
                    logger.warning("Using default API token - please change for security")
                    settings['api_bearer_token'] = generate_secure_token()
                    was_migrated = True

                # Save migrated settings if any changes were made.
                # Stamp the current version so downgrade detection can fire
                # on the next boot if the operator rolls back, but only trigger
                # a write when the version actually changed.
                if settings.get('certmate_version') != _CERTMATE_VERSION:
                    settings['certmate_version'] = _CERTMATE_VERSION
                    was_migrated = True
                # Stamp the schema too. A file that predates versioning has
                # just been through the shape migrations above, so it is now v1
                # whatever it was before.
                if settings.get('settings_schema_version') != SETTINGS_SCHEMA_VERSION:
                    settings['settings_schema_version'] = SETTINGS_SCHEMA_VERSION
                    was_migrated = True

                # If the save fails (disk full, permission denied, validation
                # rejection of a field migrated up from an older format),
                # the in-memory copy diverges from disk: callers receive the
                # migrated dict but the next process to load_settings will
                # re-run migration. Log at ERROR so the operator notices —
                # the previous behavior swallowed save_settings's bool and
                # the next save attempt would silently fail too.
                if was_migrated:
                    logger.info("Settings migrated, saving updated format")
                    if not self.save_settings(settings, backup_reason="migration"):
                        logger.error(
                            "Migration save failed — in-memory settings are "
                            "now ahead of settings.json on disk. The next "
                            "save will retry; check earlier log lines for "
                            "the validation or I/O error that blocked it."
                        )

                # Defensive logging when critical fields are unexpectedly
                # missing from an existing settings file. This happens after
                # a destructive downgrade or partial corruption and gives
                # operators a concrete next step before the wizard overwrites
                # state.
                if not settings.get('users'):
                    self._report_missing_users()

                if not settings.get('domains'):
                    cert_dir = getattr(self.file_ops, 'cert_dir', None)
                    cert_domains = []
                    if cert_dir and cert_dir.exists():
                        try:
                            cert_domains = [d.name for d in iter_cert_domain_dirs(cert_dir)]
                        except OSError as e:
                            # Same shape: silence here turns "I could not look"
                            # into "there is nothing there".
                            logger.warning(
                                "Could not enumerate certificate directories: %s", e)
                    if cert_domains:
                        logger.warning(
                            "settings.json has no domains but certificates exist "
                            "on disk: %s. Use the API or the 'Add Domain' UI flow "
                            "to re-register them.",
                            cert_domains
                        )

                # Override settings with environment variables.
                # LETSENCRYPT_EMAIL takes precedence over the value saved via the UI.
                # Set it in docker-compose.yml or as -e LETSENCRYPT_EMAIL=... to pin the email.
                letsencrypt_email = os.getenv('LETSENCRYPT_EMAIL')
                if letsencrypt_email:
                    if settings.get('email') and settings['email'] != letsencrypt_email:
                        logger.warning(
                            "LETSENCRYPT_EMAIL env var (%s) overrides the email saved in settings (%s). "
                            "Unset LETSENCRYPT_EMAIL to use the UI-configured value.",
                            letsencrypt_email, settings['email']
                        )
                    settings['email'] = letsencrypt_email

                if os.getenv('CLOUDFLARE_TOKEN'):
                    dns_providers = settings.setdefault('dns_providers', {})
                    cloudflare_config = dns_providers.get('cloudflare')
                    if not isinstance(cloudflare_config, dict):
                        cloudflare_config = {}
                        dns_providers['cloudflare'] = cloudflare_config
                    accounts = cloudflare_config.get('accounts')
                    if not isinstance(accounts, dict):
                        accounts = {}
                        cloudflare_config['accounts'] = accounts
                    default_account = accounts.get('default')
                    if not isinstance(default_account, dict):
                        default_account = {}
                        accounts['default'] = default_account
                    default_account['api_token'] = os.getenv('CLOUDFLARE_TOKEN')

                # Accounts the configuration file declares win over any saved
                # account with the same id, and are not saved (#1317).
                self._apply_managed(settings)

                # Cache the canonical version. Return a deepcopy so the
                # caller's in-place mutations cannot pollute the cache for
                # subsequent readers in the same request. (See the cache-hit
                # branch at the top of this method for the symmetric copy.)
                self._request_cache_set(settings)
                if self._request_cache_get() is not None:
                    import copy as _copy
                    return _copy.deepcopy(settings)
                return settings

            except SettingsUnreadableError:
                # Must not be swallowed by the handler below. Returning the
                # defaults in-memory leaves setup_completed False, which makes
                # is_setup_mode() true and serves every gated endpoint to
                # anonymous callers as admin — an instance that cannot read
                # its own credentials must not come up world-open instead.
                # Nothing catches this above: it reaches the auth layer,
                # which logs the reason and answers 401. The container keeps
                # running and serves nothing, which is the safe end of the
                # trade — verified in a container, not assumed.
                raise
            except Exception as e:
                logger.error(f"Error loading settings: {e}")
                logger.warning("Returning default settings in-memory (existing file preserved on disk)")
                # Don't cache the fallback default — if the next reader is
                # called after the underlying file becomes readable, we want
                # them to hit disk again rather than serve defaults all
                # request long.
                return default_settings

    def _back_up_the_save(self, settings, backup_reason):
        """The backup of what `save_settings` wrote, built outside the settings lock. Never raises."""
        try:
            with self._backup_lock:
                # An automatic backup is complete — and therefore able
                # to restore this instance — only when a passphrase is
                # configured to encrypt it (#655).
                #
                # `include_secrets` and encryption are independent in
                # create_unified_backup: complete WITHOUT a passphrase
                # writes a plaintext credential dump to disk on every
                # settings save. Masked WITH one is merely a wasted
                # opportunity. So the two are tied together here, and
                # this path never produces the dangerous combination.
                # A manual backup can still opt into plaintext; that is
                # a deliberate, audit-logged operator choice.
                can_encrypt = bool(_backup_passphrase())
                result = self.file_ops.create_unified_backup(
                    settings, backup_reason, include_secrets=can_encrypt)
            if not result:
                logger.warning("The backup of a settings save failed (disk full or permission error?). "
                               "The save went ahead, but no restore point was created.")
            elif not can_encrypt:
                self._warn_no_restore_point_once()
        except Exception as backup_err:
            logger.warning("The backup of a settings save raised an exception: %s. "
                           "The save went ahead.", backup_err)

    def save_settings(self, settings, backup_reason="auto_save"):
        """Save settings to file with validation and automatic backup.

        Acquires the re-entrant lock to serialize writes. Reads-then-writes
        from a single caller must use atomic_update() to be race-free across
        threads — wrapping save_settings alone is not enough.
        """
        with self._locked():
            try:
                # What the environment supplies at load is not saved, and not
                # backed up either (#1397): the document the file holds is read
                # first, so both the backup and the write put it back.
                on_disk = {}
                if self.settings_file.exists() and (
                        self._managed or any(os.getenv(variable) for variable, _, _ in _ENV_OVERLAYS)):
                    try:
                        read = self.file_ops.safe_file_read(self.settings_file, is_json=True)
                        size = self.settings_file.stat().st_size
                    except (OSError, ValueError):
                        read, size = None, 1
                    if isinstance(read, dict):
                        on_disk = read
                    elif size > 0:
                        # Content that cannot be read cannot be told from the
                        # overlay: refuse, and leave the file as it is.
                        logger.error("Not saving settings: %s exists but could not be read, so what the "
                                     "environment or the configuration file supplies cannot be "
                                     "told apart from the saved values.",
                                     self.settings_file)
                        return False

                if self._managed:
                    on_disk = self._managed.normalise_baseline(on_disk)

                # Validate settings structure
                if not isinstance(settings, dict):
                    logger.error("Settings must be a dictionary")
                    return False

                # Every write declares the schema it wrote (#669).
                #
                # Stamping only on load is not enough: a caller that hands over
                # a payload without the key — which POST /api/settings does,
                # and which any future route may do — drops it from the file,
                # and a file with no declared schema is one an older build
                # reads happily. The gate in load_settings can only refuse what
                # is written down, so it is written here, where every write
                # passes.
                settings['settings_schema_version'] = SETTINGS_SCHEMA_VERSION

                # Validate critical settings before saving
                if 'email' in settings and settings['email']:
                    is_valid, email_or_error = validate_email(settings['email'])
                    if not is_valid:
                        logger.error(f"Invalid email in settings: {email_or_error}")
                        return False
                    settings['email'] = email_or_error

                if 'api_bearer_token' in settings:
                    token = settings['api_bearer_token']
                    # Skip validation for masked/placeholder tokens — the real
                    # token is preserved in the file; callers should strip these
                    # before calling save_settings, but this is a safety net.
                    if not token or token == '********':
                        settings.pop('api_bearer_token')
                        logger.info("Stripped masked/empty api_bearer_token from settings before save")
                    else:
                        is_valid, token_or_error = validate_api_token(token)
                        if not is_valid:
                            logger.error(
                                "Invalid api_bearer_token (the application's "
                                "internal API authentication token, distinct "
                                "from any DNS provider credential): %s",
                                token_or_error,
                            )
                            return False
                        # Hash the legacy token and drop the plaintext from disk.
                        # Auth still accepts the original token because authenticate_api_token
                        # checks api_bearer_token_hash first; admins keep the plaintext they
                        # already configured in their clients (we never had a way to recover it).
                        # Always re-hash on save so a rotation overwrites the previous hash.
                        if self._token_hasher:
                            settings['api_bearer_token_hash'] = self._token_hasher(token_or_error)
                            settings.pop('api_bearer_token')
                            logger.warning(
                                "Hashed api_bearer_token and removed plaintext from settings.json. "
                                "The token still authenticates via its hash; to rotate it, set API_BEARER_TOKEN "
                                "(or API_BEARER_TOKEN_FILE) and restart."
                            )

                # Validate dns_provider against supported set.
                # IMPORTANT: when adding a provider, also update tests/test_provider_wiring_consistency.py
                # which extracts this literal via inspect.getsource.
                supported_providers = {'cloudflare','route53','azure','google','powerdns','digitalocean','linode','edgedns','gandi','ovh','namecheap','vultr','dnsmadeeasy','nsone','rfc2136','hetzner','hetzner-cloud','porkbun','godaddy','he-ddns','dynudns','arvancloud','infomaniak','acme-dns','duckdns','desec','scaleway','solidserver','custom-script'}
                if 'dns_provider' in settings and settings['dns_provider'] not in supported_providers:
                    logger.error(f"Invalid dns_provider: {settings['dns_provider']}")
                    return False

                # Validate the global certificate-key defaults if any of them
                # are present. The shape is enforced as a triple so a payload
                # that would silently disagree (e.g. key_type=rsa with an
                # elliptic_curve set) is rejected before it can poison cert
                # creation. The migration path above guarantees all three keys
                # exist for upgraded installs, so the only callers that hit
                # this branch with a partial set are POSTs from the UI/API.
                # The server certificates' triple and the client certificates' (#1421).
                for prefix in ('default_', 'client_cert_'):
                    err = _invalid_key_defaults(settings, prefix)
                    if err:
                        logger.error(f"Invalid certificate key defaults ({prefix}*): {err}")
                        return False

                # Validate domains
                # Emit the same shape load_settings returns, so normalising
                # is a fixed point. This used to write a validated string
                # entry straight back as a string, which meant the migration
                # above could be undone by the very next save and the mixed
                # list could never be retired.
                if 'domains' in settings:
                    validated_domains = []
                    for domain_entry in settings['domains']:
                        entry = normalize_entry(domain_entry)
                        if entry is None:
                            logger.warning(
                                "Skipped a domain entry that named no domain")
                            continue
                        is_valid, domain_or_error = validate_certificate_name(entry['domain'])
                        if not is_valid:
                            logger.warning(f"Invalid domain skipped: {domain_or_error}")
                            continue
                        entry['domain'] = domain_or_error
                        validated_domains.append(entry)
                    settings['domains'] = validated_domains

                # Ensure required fields exist (but don't fail on missing fields, just warn).
                # api_bearer_token is satisfied by either the plaintext field or its hashed form.
                required_fields = ['email', 'domains', 'auto_renew', 'api_bearer_token', 'dns_provider']
                for field in required_fields:
                    if field not in settings:
                        if field == 'api_bearer_token' and settings.get('api_bearer_token_hash'):
                            continue
                        logger.warning(f"Missing required field '{field}' in settings")

                # Allow DNS propagation seconds override per provider
                defaults = {
                    'cloudflare': DEFAULT_CLOUDFLARE_PROPAGATION_SECONDS,
                    'route53': 60,
                    'digitalocean': 120,
                    'linode': 120,
                    'azure': 180,
                    'google': 120,
                    'powerdns': 60,
                    'gandi': 180,
                    'ovh': 180,
                    'namecheap': 300,
                    'arvancloud': 120,
                    'infomaniak': 300,
                    'acme-dns': 30,
                    'duckdns': 60,
                    'edgedns': DEFAULT_EDGEDNS_PROPAGATION_SECONDS,
                    'hetzner-cloud': 120,
                    'desec': 80,
                    'scaleway': 60,
                    'custom-script': 120
                }
                if 'dns_propagation_seconds' not in settings or not isinstance(settings['dns_propagation_seconds'], dict):
                    settings['dns_propagation_seconds'] = defaults
                else:
                    # Merge with defaults for missing providers
                    for k, v in defaults.items():
                        settings['dns_propagation_seconds'].setdefault(k, v)

                to_write = _put_back_environment_overlay(settings, on_disk, self._managed_paths())
                # The first write, which creates the file, takes no backup;
                # backup_reason=None takes none either (high-frequency writes
                # like an API key's last_used_at).
                back_up = backup_reason is not None and self.settings_file.exists()

                # Save settings
                if self.file_ops.safe_file_write(self.settings_file, to_write, is_json=True):
                    logger.info("Settings saved successfully")
                    # A backup of what was just written: the archive holds the
                    # state this save left, so the archive before the newest is
                    # the state before it, and its certificates agree with its
                    # settings (a certificate is written before the save that
                    # registers it). A refused save writes no archive. Both
                    # used to differ: the settings were copied before they were
                    # validated, so a refused save left an archive of settings
                    # that never existed, and the code called it a pre-save
                    # backup (#1577). The archive is built once the lock is
                    # released, before the outermost caller returns: it carries
                    # the audit chain, which on a busy instance took a minute,
                    # and every read and write of the settings waited for it.
                    # A failed backup is a warning; the save stands.
                    if back_up:
                        self._after_unlock(lambda: self._back_up_the_save(to_write, backup_reason))
                    # Invalidate the request-scoped cache: a caller in the
                    # same request that loads again must see the new values
                    # rather than the pre-write copy stashed on flask.g.
                    self._request_cache_clear()
                    return True
                else:
                    logger.error("Failed to save settings")
                    return False

            except Exception as e:
                logger.error(f"Error saving settings: {e}")
                return False

    def migrate_domains_format(self, settings):
        """Normalise ``settings['domains']`` in place and return *settings*.

        Kept as a method because four call sites and a good deal of the test
        suite reach for it by name, but it is now exactly the boundary
        normalisation: string entries become objects and nothing else changes.

        It used to fill in ``dns_provider`` and ``account_id`` from the global
        defaults. Two of its callers invoke it INSIDE a settings mutator, so
        those injected values were persisted — and an entry that named no
        provider had meant "follow the global setting", while one that names a
        provider is pinned to it. The observable consequence was that after any
        such operation, changing the global DNS provider stopped taking effect
        for every existing domain: they all went on resolving to whatever had
        been frozen in. Nothing ever read the injected fields.
        """
        if not isinstance(settings, dict) or 'domains' not in settings:
            return settings
        entries, dropped = normalize_domains(settings['domains'])
        if dropped:
            logger.warning(
                "Ignored %d domain entr%s that named no domain",
                dropped, 'y' if dropped == 1 else 'ies')
        settings['domains'] = entries
        return settings
    def migrate_dns_providers_to_multi_account(self, settings):
        """Migrate old single-account DNS provider configurations to multi-account format"""
        try:
            dns_providers = settings.get('dns_providers', {})

            old_config_keys = _DNS_FLAT_CREDENTIAL_KEYS

            # Check if migration is needed
            needs_migration = False
            for provider_name, provider_config in dns_providers.items():
                if provider_config and isinstance(provider_config, dict):
                    # If it doesn't have 'accounts' key but has credential keys, it needs migration
                    if 'accounts' not in provider_config:
                        provider_keys = old_config_keys.get(provider_name, ['api_token', 'api_key', 'username'])
                        if any(key in provider_config for key in provider_keys):
                            needs_migration = True
                            break

            if not needs_migration:
                _tidy_dns_accounts(settings)
                return settings

            logger.info("Migrating DNS providers to multi-account format")

            # Migrate each provider
            for provider_name, provider_config in dns_providers.items():
                if not provider_config or not isinstance(provider_config, dict):
                    continue

                # Skip if already in multi-account format
                if 'accounts' in provider_config:
                    continue

                provider_keys = old_config_keys.get(provider_name, ['api_token', 'api_key', 'username'])

                # Check if this provider has old-style configuration
                has_old_config = any(key in provider_config for key in provider_keys)

                # Check if it already has account-like objects
                has_account_objects = any(
                    isinstance(v, dict) and ('name' in v or any(k in v for k in provider_keys))
                    for k, v in provider_config.items()
                    if k not in provider_keys
                )

                if not has_old_config or has_account_objects:
                    continue

                # Extract old configuration keys
                old_config = {}
                remaining_config = {}

                for key, value in provider_config.items():
                    if key in provider_keys:
                        old_config[key] = value
                    else:
                        remaining_config[key] = value

                # Create new multi-account structure
                new_config = {
                    'accounts': {
                        'default': {
                            'name': f'Default {provider_name.title()} Account',
                            'description': 'Migrated from single-account configuration',
                            **old_config
                        }
                    },
                    **remaining_config
                }

                dns_providers[provider_name] = new_config

            # Update default accounts if not set
            if 'default_accounts' not in settings:
                settings['default_accounts'] = {}

            # Set default account for each configured provider
            for provider_name, provider_config in dns_providers.items():
                if provider_config and isinstance(provider_config, dict) and 'accounts' in provider_config:
                    if provider_name not in settings['default_accounts']:
                        # Use 'default' as the default account ID
                        settings['default_accounts'][provider_name] = 'default'

            _tidy_dns_accounts(settings)
            logger.info("DNS provider migration completed successfully")
            return settings

        except Exception as e:
            logger.error(f"Error during DNS provider migration: {e}")
            return settings

    def get_domain_dns_provider(self, domain, settings=None):
        """Get the DNS provider for a specific domain with backward compatibility

        Args:
            domain: The domain name to check
            settings: Current settings dict (optional, loads current if not provided)

        Returns:
            str or None: DNS provider name (e.g., 'cloudflare', 'route53'),
                         or None if no provider is configured.
        """
        try:
            if settings is None:
                settings = self.load_settings()

            default_provider = settings.get('dns_provider')

            # Check if domain has specific provider in new object format
            for domain_config in settings.get('domains', []):
                if isinstance(domain_config, dict) and domain_config.get('domain') == domain:
                    return domain_config.get('dns_provider', default_provider)
                elif isinstance(domain_config, str) and domain_config == domain:
                    # Legacy string format - use default provider
                    return default_provider

            # Domain not found in settings, use default provider
            return default_provider

        except Exception as e:
            logger.error(f"Error getting DNS provider for domain {domain}: {e}")
            return None

    def _migrate_settings_format(self, settings):
        """Migrate settings to handle format changes and ensure backward compatibility"""
        migrated = False

        # Migration 0: a propagation default this project retired (#974).
        migrated = _move_retired_propagation_defaults(settings) or migrated

        # Migration 1: Handle backup format wrapping
        if 'settings' in settings and 'metadata' in settings:
            logger.info("Migrating settings from backup format")
            settings = settings['settings']
            migrated = True

        # Migration 2: every domain entry is an object.
        #
        # This used to convert only when EVERY entry was a string, so a list
        # that held both spellings — which is what any instance that added a
        # domain after the object format arrived actually has — was left mixed
        # forever, and seven modules were each written to cope with that.
        # It now normalises per entry, so the union ends at this boundary.
        #
        # It also used to fill in dns_provider and account_id from the global
        # defaults, which is not a shape change but a MEANING change: a string
        # entry follows the global provider, and an entry naming a provider is
        # pinned to it. See modules/core/domain_entries.py. Nothing reads
        # either field off the entry — the provider is resolved by
        # get_domain_dns_provider and the account comes from the certificate's
        # metadata — so the injection is dropped rather than preserved.
        if 'domains' in settings:
            entries, dropped = normalize_domains(settings['domains'])
            if entries != settings['domains']:
                logger.info(
                    "Normalising %d domain entr%s to the object format",
                    len(entries), 'y' if len(entries) == 1 else 'ies')
                settings['domains'] = entries
                migrated = True
            if dropped:
                logger.warning(
                    "Dropped %d settings domain entr%s that named no domain",
                    dropped, 'y' if dropped == 1 else 'ies')
                migrated = True

        # Migration 4 (#279): the letsencrypt 'environment' field is retired —
        # staging is now the letsencrypt_staging CA entry. The field never
        # affected issuance (certificates were always production), so it is
        # dropped without flipping default_ca; users who want staging select
        # the new entry explicitly. This must stay idempotent and permanent:
        # a stale settings tab POSTing the old payload shape or a pre-#279
        # backup restore can reintroduce the field at any time.
        ca_providers = settings.get('ca_providers')
        if isinstance(ca_providers, dict):
            le_config = ca_providers.get('letsencrypt')
            if isinstance(le_config, dict):
                if le_config.pop('environment', None) is not None:
                    logger.info("Migrating settings: dropping retired letsencrypt 'environment' field (#279)")
                    migrated = True
                accounts = le_config.get('accounts')
                if isinstance(accounts, dict):
                    for account in accounts.values():
                        if isinstance(account, dict) and account.pop('environment', None) is not None:
                            migrated = True

        # Migration 5: a CA provider with `accounts` keeps its data only there.
        # Flat credential keys beside it are copies get_ca_config never reads
        # (see _drop_shadowed_ca_credentials); left in place, a rotated or
        # deleted secret survives on disk.
        cleaned = _drop_shadowed_ca_credentials(settings.get('ca_providers'))
        if cleaned:
            logger.info("Migrating settings: dropping credential copies shadowed by "
                        "accounts for CA provider(s) %s", ', '.join(sorted(cleaned)))
            migrated = True

        # Migration 3: Ensure metadata exists for existing certificates
        if migrated:
            # Pass the in-memory dict: the migrated settings are not on disk
            # yet (load_settings saves them after this returns), so a nested
            # load_settings() here would re-read the dirty file, re-fire the
            # migration and recurse without bound — a RecursionError storm
            # with hundreds of redundant saves whose '_migration' backups
            # evict every pre-upgrade restore point from retention.
            self._ensure_certificate_metadata(settings)

        return settings, migrated

    def _ensure_certificate_metadata(self, settings=None):
        """Ensure all existing certificates have metadata.json files.

        ``settings`` lets migration-time callers supply the in-memory dict;
        calling load_settings() from inside the migration path re-enters the
        still-unmigrated file and recurses (see _migrate_settings_format).
        """
        try:
            cert_dir = self.file_ops.cert_dir
            if settings is None:
                settings = self.load_settings()

            # iter_cert_domain_dirs already requires a cert.pem, so we never
            # try to write metadata into lost+found or other non-cert dirs.
            for cert_path in iter_cert_domain_dirs(cert_dir):
                metadata_file = cert_path / "metadata.json"
                if metadata_file.exists():
                    continue
                domain = cert_path.name
                dns_provider = self._get_domain_provider_from_settings(domain, settings)

                metadata = {
                    "domain": domain,
                    "dns_provider": dns_provider,
                    "created_at": "unknown",
                    "version": "2.2.0",
                    "migrated": True
                }

                try:
                    with open(metadata_file, 'w') as f:
                        import json
                        json.dump(metadata, f, indent=2)
                    logger.info(f"Created metadata for certificate: {domain}")
                except Exception as e:
                    logger.warning(f"Failed to create metadata for {domain}: {e}")

        except Exception as e:
            logger.error(f"Error ensuring certificate metadata: {e}")

    def _get_domain_provider_from_settings(self, domain, settings):
        """Get DNS provider for a domain from settings"""
        # Check if domain has specific provider in new format
        for domain_config in settings.get('domains', []):
            if isinstance(domain_config, dict) and domain_config.get('domain') == domain:
                return domain_config.get('dns_provider', settings.get('dns_provider', 'cloudflare'))

        # Fall back to default provider
        return settings.get('dns_provider', 'cloudflare')


def _digest(value) -> bytes:
    """A digest to compare a written value with the one in effect, in memory only."""
    return hashlib.sha256(str(value).encode('utf-8')).digest()


_IAM_UNUSED_KEYS = frozenset({'access_key_id', 'secret_access_key'})


def _broken_reference(raw_account, field):
    """The reference of *raw_account* that does not resolve, preferring *field*'s own.

    ``(reference key, problem, the field it belongs to)`` or None. The
    account is unusable for issuance if any of its references fails
    (`secret_refs.resolve`), so another field's is reported too, as that
    field's: it is not where *field* is read from.
    """
    from .secret_refs import SecretReferenceError, resolve_field
    bases = [field, *sorted({key[:-len(suffix)] for key in raw_account
                             for suffix in ('_file', '_env') if key.endswith(suffix)} - {field})]
    for base in bases:
        try:
            resolve_field(raw_account, base)
        except SecretReferenceError as error:
            reference = next(base + suffix for suffix in ('_file', '_env')
                             if isinstance(raw_account.get(base + suffix), str)
                             and raw_account[base + suffix].strip())
            return reference, error.problem, base
    return None


def _what_decides(settings_manager, raw_account, provider, used, field, effective):
    """By what, by name, a DNS account field is not the value written: ``{'by', ...}``."""
    if ('dns_providers', provider, 'accounts', used) in settings_manager.managed_account_paths:
        return {'by': managed_configuration.CONFIG_FILE_ENV}
    if effective is None:
        broken = _broken_reference(raw_account, field)
        if broken:
            reference, problem, owner = broken
            entry = {'by': reference, 'problem': problem}
            if owner != field:
                entry['reference_of'] = owner
            return entry
    for variable, path, normalised in _ENV_OVERLAYS:
        wanted = os.getenv(variable)
        if (wanted and path == ('dns_providers', provider, 'accounts', used, field)
                and effective is not None and _digest(normalised(wanted)) == _digest(effective)):
            return {'by': variable}
    for suffix in ('_file', '_env'):
        if raw_account.get(field + suffix):
            return {'by': field + suffix}
    if provider == 'route53' and field in _IAM_UNUSED_KEYS and raw_account.get('auth_mode') == 'iam_role':
        return {'by': 'auth_mode'}
    return {'by': 'another setting'}


def _raw_account(loaded, provider, account_id, used):
    """The account as saved (references unresolved): the one used, else the one written to."""
    provider_config = (loaded.get('dns_providers') or {}).get(provider) or {}
    if not isinstance(provider_config, dict):
        return {}
    accounts = provider_config.get('accounts')
    if not isinstance(accounts, dict):
        return provider_config
    wanted = used or account_id or (loaded.get('default_accounts') or {}).get(provider) or 'default'
    account = accounts.get(wanted)
    return account if isinstance(account, dict) else {}


def _written_fields(fields):
    """The fields of a written account that carry a value to compare."""
    return {field: value for field, value in fields.items()
            if isinstance(value, str) and value.strip() and not field.endswith(('_env', '_file'))}


def _setting_of(prefix, field):
    return prefix if prefix == 'cloudflare_token' else f'{prefix}.{field}'


def _dns_fields_not_in_effect(settings_manager, dns_manager, loaded, provider, account_id, prefix, fields):
    """The fields of one written DNS account whose value in effect is another.

    In effect is what issuance reads: `get_dns_provider_account_config`, with
    references resolved and the environment and the configuration file
    applied. Compared by digest; no value is returned or logged.
    """
    config, used = dns_manager.get_dns_provider_account_config(provider, account_id=account_id)
    raw_account = _raw_account(loaded, provider, account_id, used)
    found = []
    for field, value in _written_fields(fields).items():
        effective = (config or {}).get(field)
        if effective is not None and _digest(value) == _digest(effective):
            continue
        found.append({'setting': _setting_of(prefix, field),
                      **_what_decides(settings_manager, raw_account, provider, used, field, effective)})
    return found


# What the read-back may meet and survive. The save has been written by the
# time it runs: a failure here must not turn into an answer that says it was
# not (review of UX audit P19: a reference that was not UTF-8 made a written
# save answer 500). Each value it could not check says so instead.
_READ_BACK_ERRORS = (OSError, ValueError, TypeError, KeyError, AttributeError, LookupError)


def _unchecked(prefix, fields):
    return [{'setting': _setting_of(prefix, field), 'by': 'unchecked'} for field in _written_fields(fields)]


def _email_not_in_effect(settings_manager, ca_manager, loaded, email):
    """The contact email, read back the way issuance picks it, or None when it is in effect.

    Issuance (`CertificateService.resolve_ca_email`) takes the email of the
    default CA's account when it has one, the contact email otherwise.
    """
    from .ca_manager import CAManager, resolve_ca_account
    default_ca = loaded.get('default_ca') or 'letsencrypt'
    try:
        account, used = resolve_ca_account(ca_manager or CAManager(settings_manager), default_ca,
                                           settings=loaded)
    except ValueError:
        # Issuance refuses a request that takes this default CA.
        return {'setting': 'email', 'by': 'default_ca', 'ca': default_ca}
    own = str((account or {}).get('email') or '').strip().lower()
    effective = own or str(loaded.get('email') or '').strip().lower()
    if _digest(email.strip().lower()) == _digest(effective):
        return None
    if own:
        return {'setting': 'email', 'by': f'ca_providers.{default_ca}.accounts.{used or "default"}.email'}
    pinned = os.getenv('LETSENCRYPT_EMAIL')
    if pinned and _digest(pinned.strip().lower()) == _digest(effective):
        return {'setting': 'email', 'by': 'LETSENCRYPT_EMAIL'}
    return {'setting': 'email', 'by': 'another setting'}


def settings_not_in_effect(settings_manager, dns_manager, written: dict, ca_manager=None) -> list:
    """What a settings write set that CertMate does not use, after the write.

    For the contact email and for every field written into a DNS provider's
    account (and the legacy `cloudflare_token`), the value in effect is
    read back the way issuance reads it and compared with the value written:
    the email through the default CA's account (`resolve_ca_account`, as
    `CertificateService.resolve_ca_email` does), the DNS fields through
    `DNSManager.get_dns_provider_account_config`. Each that differs is
    ``{'setting': <dotted path>, 'by': <what decides>}``: LETSENCRYPT_EMAIL,
    CLOUDFLARE_TOKEN, CERTMATE_CONFIG_FILE, the default CA account's email
    path, ``default_ca`` (with ``ca``), a reference field, ``auth_mode``, or
    "another setting" when it cannot be named. A reference that does not
    resolve adds ``problem`` (secret_refs.PROBLEMS), and ``reference_of`` when
    it is another field's, which makes the account unusable without being
    where the written field is read from. ``by`` is ``unchecked`` for a value
    the read-back could not check: it never fails the save it follows. No
    credential value is returned or logged (UX perception audit, 2026-11-18,
    P19). Other settings are not checked.
    """
    loaded = settings_manager.load_settings() or {}
    found = []
    if _written_email(written):
        try:
            entry = _email_not_in_effect(settings_manager, ca_manager, loaded, written['email'])
        except _READ_BACK_ERRORS as error:
            logger.warning("Could not check the contact email written: %s", error.__class__.__name__)
            entry = {'setting': 'email', 'by': 'unchecked'}
        if entry:
            found.append(entry)
    if dns_manager is None:
        return found
    for provider, account_id, prefix, fields in _dns_targets(written):
        try:
            found.extend(_dns_fields_not_in_effect(
                settings_manager, dns_manager, loaded, provider, account_id, prefix, fields))
        except _READ_BACK_ERRORS as error:
            logger.warning("Could not check the %s account written to %s: %s",
                           provider, prefix, error.__class__.__name__)
            found.extend(_unchecked(prefix, fields))
    return found


def _written_email(written):
    email = written.get('email')
    return isinstance(email, str) and bool(email.strip())


def _dns_targets(written):
    """Each DNS account a write sets: ``(provider, account_id or None, prefix, fields)``."""
    targets = []
    providers = written.get('dns_providers')
    for provider, entry in (providers.items() if isinstance(providers, dict) else ()):
        if not isinstance(entry, dict):
            continue
        accounts = entry.get('accounts')
        for account_id, fields in (accounts.items() if isinstance(accounts, dict) else ()):
            if isinstance(fields, dict):
                targets.append((provider, account_id, f'dns_providers.{provider}.accounts.{account_id}', fields))
        flat = {key: value for key, value in entry.items() if key != 'accounts'}
        if flat:
            # A flat write lands in the account issuance takes by default.
            targets.append((provider, None, f'dns_providers.{provider}', flat))
    legacy = written.get('cloudflare_token')
    if isinstance(legacy, str) and legacy.strip():
        # Nothing reads this key: the token used is the default account's.
        targets.append(('cloudflare', None, 'cloudflare_token', {'api_token': legacy}))
    return targets


def not_in_effect_after_write(settings_manager, dns_manager, written: dict, ca_manager=None) -> list:
    """`settings_not_in_effect`, for a save that has been written: never raises.

    The settings routes answer with this after the write succeeded. An error
    of any kind here would turn that answer into a 500 that says the save
    failed (review of UX audit P19, measured with a reference that was not
    UTF-8). So whatever it meets is logged by class, and every value written
    is listed as unchecked: what the answer then says is true.
    """
    try:
        return settings_not_in_effect(settings_manager, dns_manager, written, ca_manager=ca_manager)
    except Exception as error:  # see the docstring; counted in check_exception_budget
        logger.warning("Could not check the settings written: %s", error.__class__.__name__)
        unchecked = [{'setting': 'email', 'by': 'unchecked'}] if _written_email(written) else []
        for _, _, prefix, fields in _dns_targets(written):
            unchecked.extend(_unchecked(prefix, fields))
        return unchecked
