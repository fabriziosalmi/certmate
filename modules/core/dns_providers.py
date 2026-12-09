"""
DNS providers management module for CertMate
Handles DNS provider configuration, account management, and provider-specific operations
"""

import logging
from functools import wraps
from pathlib import Path

from .constants import iter_cert_domain_dirs
from .domain_entries import entry_domain
from .request_fields import NOT_A_JSON_OBJECT
from .secret_refs import SecretReferenceError, has_value, resolve
from .structured_logging import scrub_log_value
from .utils import _DNS_PROVIDER_CREDENTIALS

logger = logging.getLogger(__name__)


class DNSAccountTaken(Exception):
    """A create named an account that already has its provider's credentials."""


def taken_account_message(provider, account_id):
    return (f"A {provider} account named '{account_id}' already exists. "
            f"Edit it, or give the new account another name.")


# What a POST that creates a DNS account reads, on each of its paths. Any other key is refused
# with a 400 that names it (request_fields.json_body_keys): `credentials` for `config` answered 200
# and saved the account without them (#1577).
ACCOUNT_CREATE_KEYS = ('name', 'account_id', 'provider', 'config', 'set_as_default')


def nested_fields(data, within=None):
    """The fields of *data* that hold a JSON object or a list, sorted: its own keys, or those of
    its *within* key (a create's ``config``), named ``config.<key>``."""
    fields = data.get(within) if within else data
    if not isinstance(fields, dict):
        return []
    prefix = f'{within}.' if within else ''
    return sorted(prefix + key for key, value in fields.items() if isinstance(value, (dict, list)))


def nested_fields_answer(nested):
    """The 400 body for *nested* fields: each named, in the message and in ``fields``."""
    error = f"No field of a DNS account holds an object or a list, and these do: {', '.join(nested)}."
    if 'config' in nested:
        error += (' An update sends the fields at the top level of its body, as'
                  ' {"api_token": "..."}, not inside "config".')
    return {'error': error, 'code': 'INVALID_REQUEST', 'fields': nested}


def refuses_a_nested_field(within=None):
    """Decorator: a DNS account write whose fields hold an object or a list answers 400.

    No field of a DNS account holds one: the credentials of every provider, the
    name and the description are values of their own. An update merged its body
    into the account key by key, and a create stored its ``config`` as given, so
    a field sent as an object or a list was saved where nothing reads it, with a
    200. The documentation showed an update inside ``{"config": {...}}``: the token
    it carried was saved under ``config`` and issuance kept the old one (#1645).

    The refusal names every such field, and for ``config`` says where the fields
    go; a body that is not a JSON object sent as application/json is the
    ``NOT_A_JSON_OBJECT`` 400 (it was a 500 on the update). Nothing is saved and
    nothing is checked. *within* names the key that holds the fields, as on a
    create; without it they are the body's own keys, as on an update. Returned
    rather than raised, like refuses_a_taken_account, and it looks at POST and
    PUT only, so the GET and DELETE these views also answer pass through.
    """
    def decorator(view):
        @wraps(view)
        def guarded(*args, **kwargs):
            from flask import jsonify, make_response, request
            if request.method not in ('POST', 'PUT'):
                return view(*args, **kwargs)
            data = request.get_json(silent=True)
            if not isinstance(data, dict):
                return make_response(jsonify({'error': NOT_A_JSON_OBJECT, 'code': 'INVALID_REQUEST'}), 400)
            nested = nested_fields(data, within)
            if nested:
                return make_response(jsonify(nested_fields_answer(nested)), 400)
            return view(*args, **kwargs)
        return guarded
    return decorator


def refuses_a_taken_account(dns_manager_of):
    """Decorator: a POST that creates an account under a name in use answers 409.

    Creating an account under a name in use replaced that account's credentials
    and said "created" (UX audit, 2026-11-17): the id is the name, lowercased,
    and the create path assigned over whatever was there. Editing has its own
    route. An account without credentials, such as the empty "default" a fresh
    instance carries, can still be filled in by a create.

    A decorator that returns the refusal, so it reads the same under Flask and
    flask-restx (an abort raised inside the routes' try blocks was answered
    500), and the routes' budgeted complexity does not grow. *dns_manager_of*
    is a callable returning the DNSManager, read when the request comes.
    """
    def decorator(view):
        @wraps(view)
        def guarded(*args, **kwargs):
            from flask import jsonify, make_response, request
            if request.method == 'POST':
                data = request.get_json(silent=True) or {}
                account_id = data.get('name') or data.get('account_id')
                provider = kwargs.get('provider') or data.get('provider')
                if account_id and provider and dns_manager_of().account_with_credentials(provider, account_id):
                    return make_response(jsonify({'error': taken_account_message(provider, account_id),
                                                  'code': 'DNS_ACCOUNT_EXISTS'}), 409)
            return view(*args, **kwargs)
        return guarded
    return decorator


def certificates_using_dns_account(managers, provider, account_id):
    """The domains whose certificates renew through *provider*'s account *account_id*.

    What issuance records: ``dns_provider`` (or ``alias_dns_provider``) and
    ``account_id``, which is empty when the provider's default was used, so a
    certificate with no account recorded uses whichever account is the default.
    """
    service = managers.get('cert_service')
    settings_manager = managers.get('settings')
    if service is None or settings_manager is None:
        return []
    settings = settings_manager.load_settings()
    default = (settings.get('default_accounts') or {}).get(provider) or 'default'
    domains = {entry_domain(entry) for entry in settings.get('domains') or []}
    cert_dir = getattr(managers.get('certificates'), 'cert_dir', None)
    if cert_dir and Path(cert_dir).is_dir():
        domains.update(path.name for path in iter_cert_domain_dirs(Path(cert_dir)))
    using = []
    for domain in sorted(d for d in domains if d):
        metadata = service.read_metadata(domain) or {}
        if provider not in (metadata.get('dns_provider'), metadata.get('alias_dns_provider')):
            continue
        if (metadata.get('account_id') or default) == account_id:
            using.append(domain)
    return using


def _sole_owner(dns_manager, account_id):
    owners = {a.get('provider') for a in dns_manager.list_accounts() if a.get('account_id') == account_id}
    return owners.pop() if len(owners) == 1 else None


def refuses_to_delete_an_account_in_use(managers_of):
    """Decorator: deleting a DNS account that certificates renew through answers 409.

    The account went with 200 and no warning, and the next renewal of those
    certificates failed (UX audit, 2026-11-17). CA accounts already had this
    guard. The refusal names the certificates, so the operator knows what to
    move first. Returned rather than raised, for the same reasons as
    refuses_a_taken_account. *managers_of* returns the managers dict.
    """
    def decorator(view):
        @wraps(view)
        def guarded(*args, **kwargs):
            from flask import jsonify, make_response, request
            if request.method == 'DELETE':
                managers = managers_of()
                account_id = kwargs.get('account_id')
                provider = kwargs.get('provider') or _sole_owner(managers['dns'], account_id)
                using = (certificates_using_dns_account(managers, provider, account_id)
                         if provider and account_id else [])
                if using:
                    named = ', '.join(using[:5]) + (f' and {len(using) - 5} more' if len(using) > 5 else '')
                    return make_response(jsonify({
                        'error': (f"The {provider} account '{account_id}' is used by {len(using)} "
                                  f"certificate(s): {named}. Move them to another account, or "
                                  f"delete them, before deleting the account."),
                        'code': 'DNS_ACCOUNT_IN_USE',
                        'certificates': using,
                    }), 409)
            return view(*args, **kwargs)
        return guarded
    return decorator


class DNSManager:
    """Class to handle DNS provider management"""

    def __init__(self, settings_manager):
        self.settings_manager = settings_manager

    # Canonical list of supported DNS providers. Must stay in sync with
    # DNSStrategyFactory (dns_strategies.py), _DNS_PROVIDER_CREDENTIALS
    # (utils.py) and the supported_providers set in settings.save_settings —
    # pinned by tests/test_provider_wiring_consistency.py. Listing a provider
    # here that has no strategy/validation wiring advertises a provider the
    # rest of the stack rejects (this is how the phantom 'desec' entry broke).
    SUPPORTED_PROVIDERS = [
        'cloudflare', 'route53', 'azure', 'google', 'digitalocean',
        'namecheap', 'godaddy', 'linode', 'ovh', 'hetzner',
        'hetzner-cloud', 'rfc2136', 'powerdns', 'edgedns', 'gandi',
        'arvancloud', 'infomaniak', 'acme-dns', 'duckdns', 'vultr',
        'dnsmadeeasy', 'nsone', 'porkbun', 'he-ddns', 'dynudns',
        'desec', 'scaleway', 'solidserver',
        'custom-script',
    ]

    def get_available_providers(self):
        """List available DNS providers and their configuration status.

        Returns a list of dicts with provider name, label, and whether
        at least one account with credentials is configured.
        """
        settings = self.settings_manager.load_settings()
        settings = self.settings_manager.migrate_dns_providers_to_multi_account(settings)

        result = []
        for provider in self.SUPPORTED_PROVIDERS:
            accounts = self.list_dns_provider_accounts(provider, settings=settings)
            configured = any(a.get('configured') for a in accounts)
            result.append({
                'name': provider,
                'label': provider.replace('_', ' ').title(),
                'configured': configured,
                'accounts': len(accounts),
            })
        return result

    @staticmethod
    def _account_has_credentials(provider, acc_config):
        """True when *acc_config* looks like a configured account for *provider*.

        Replaces a hardcoded 6-key allowlist (api_token / access_key_id /
        api_key / api_url / username / token) that did not cover the real
        credential fields of rfc2136 (nameserver/tsig_key/tsig_secret),
        scaleway (application_token), azure, google, ovh, edgedns and more — so
        a fully configured account for one of those resolved to (None, None) and
        issuance died with "account not configured" naming credentials that were
        already there. Now checks the provider's OWN required fields
        (_DNS_PROVIDER_CREDENTIALS); for a provider not in that registry, any
        non-empty value counts, so an unknown provider is not silently rejected.

        A field counts as present when it holds a value OR names one — see
        secret_refs: `api_token_file` and `api_token_env` configure an account
        just as `api_token` does. The reference is NOT followed here. This
        question is asked to render a settings page, and reading every secret
        off disk to decide whether to draw a green tick would both put
        credentials in memory for a page view and make the page fail on a host
        where the secret simply is not mounted.
        """
        if not isinstance(acc_config, dict):
            return False
        if provider == 'route53':
            if acc_config.get('auth_mode') == 'iam_role':
                from .storage_backends import _aws_storage_auth
                try:
                    _aws_storage_auth(acc_config, 'Route53 DNS')
                    return True
                except ValueError:
                    return False
            if acc_config.get('auth_mode') not in (None, '', 'access_keys'):
                return False
            if acc_config.get('assume_role_arn'):
                from .storage_backends import _valid_aws_role_arn
                if not _valid_aws_role_arn(str(acc_config['assume_role_arn']).strip()):
                    return False
        required = _DNS_PROVIDER_CREDENTIALS.get(provider)
        if required:
            # ALL required fields must be present — the same rule test_provider()
            # enforces (it reports each missing field). A partial account that
            # passed here would resolve, then fail at certbot with a less
            # specific error; consistency keeps "configured" meaning one thing.
            return all(has_value(acc_config, field) for field in required)
        # Unknown provider: treat any non-empty value as "configured" rather
        # than rejecting it (the old allowlist would have).
        return any(v for v in acc_config.values())

    def get_dns_provider_account_config(self, provider, account_id=None,
                                        settings=None):
        """The account's configuration, with any referenced secret resolved.

        Thin wrapper over the lookup below, so that resolution happens once for
        every caller instead of at each of the seven call sites. Everything
        that issues a certificate arrives here; everything that only lists
        accounts does not, which is what keeps a resolved secret out of the
        API responses and out of anything that writes settings back.
        """
        config, used_account_id = self._locate_account_config(
            provider, account_id=account_id, settings=settings)
        if config is None:
            return None, None
        try:
            return self.resolve_account_config(provider, config), used_account_id
        except SecretReferenceError as exc:
            # Named precisely, because the alternative is an issuance failure
            # at the DNS provider that blames the credential rather than the
            # mount. Never the value: this line goes to the log.
            #
            # %r on every interpolated value, not %s. The provider name comes
            # from the request and the account id and path come from
            # settings.json, so a newline in any of them would forge a log
            # line; repr escapes it. It also makes an account id with a space
            # in it readable, which %s did not.
            logger.error(
                'DNS provider %r account %r: field %r names %r, which %s',
                provider, used_account_id, exc.field, exc.reference,
                exc.reason)
            return None, None

    @staticmethod
    def resolve_account_config(provider, config):
        """*config* as issuance uses it: every referenced secret read.

        The one resolver for a DNS account: issuance reaches it through the
        wrapper above, and the credential check (account_checks) calls it on
        the account it checks, saved or about to be. Raises
        SecretReferenceError for a reference that yields nothing.
        """
        if provider == 'route53' and config.get('auth_mode') == 'iam_role':
            # Old access keys/references can remain after switching to IAM.
            # They are unused; resolving a removed secret would block the
            # AWS credential chain before certbot ever runs.
            unused = {'access_key_id', 'secret_access_key',
                      'access_key_id_file', 'secret_access_key_file',
                      'access_key_id_env', 'secret_access_key_env'}
            config = {key: value for key, value in config.items() if key not in unused}
        return resolve(config)

    def stored_account(self, provider, account_id):
        """The account *account_id* of *provider* as it is saved, references
        unresolved, or None when there is no such account."""
        settings = self.settings_manager.migrate_dns_providers_to_multi_account(
            self.settings_manager.load_settings())
        accounts = (settings.get('dns_providers', {}).get(provider) or {}).get('accounts') or {}
        account = accounts.get(account_id)
        return account if isinstance(account, dict) else None

    def _locate_account_config(self, provider, account_id=None, settings=None):
        """Find the stored account configuration, exactly as written.

        Returns what is in settings, references unresolved — see the wrapper.

        Args:
            provider: DNS provider name (e.g., 'cloudflare')
            account_id: Specific account ID (optional, uses default if not provided)
            settings: Settings dict (optional, loads current if not provided)

        Returns:
            tuple: (account_config_dict, used_account_id)
        """
        try:
            if not settings:
                settings = self.settings_manager.load_settings()
                
            # Ensure migration is applied
            settings = self.settings_manager.migrate_dns_providers_to_multi_account(settings)
            
            dns_providers = settings.get('dns_providers', {})
            provider_config = dns_providers.get(provider, {})
            
            if not isinstance(provider_config, dict) or not provider_config:
                return None, None
            
            # Check if this is multi-account format (has 'accounts' key)
            if 'accounts' in provider_config:
                accounts = provider_config['accounts']
                if not isinstance(accounts, dict):
                    return None, None
                
                # Only an account with its provider's credentials is handed
                # out (#1469). A fresh instance's migrated settings hold an
                # empty "default" account per provider, set as the default;
                # resolved, its blank token went into certbot's credentials
                # file and the failure came from the DNS provider.
                # If account_id is specified, look for it directly
                if account_id:
                    if account_id in accounts:
                        account_config = accounts[account_id]
                        if self._account_has_credentials(provider, account_config):
                            return account_config, account_id
                        # Both come from the request: CR/LF stripped so they
                        # cannot forge a log record (CodeQL py/log-injection).
                        logger.warning("Account %s of provider %s has no credentials",
                                       scrub_log_value(account_id), scrub_log_value(provider))
                        return None, None
                    else:
                        logger.warning(f"Account '{account_id}' not found for provider '{provider}'")
                        return None, None

                # If no account_id specified, try to use default account; a
                # default with no credentials gives way to one that has them.
                default_accounts = settings.get('default_accounts', {})
                default_account_id = default_accounts.get(provider)

                if default_account_id and default_account_id in accounts:
                    account_config = accounts[default_account_id]
                    if self._account_has_credentials(provider, account_config):
                        return account_config, default_account_id
                
                # If we get here and no account_id was specified, try to use the first available account
                for acc_id, acc_config in accounts.items():
                    if self._account_has_credentials(provider, acc_config):
                        return acc_config, acc_id
                
                return None, None
            else:
                # Check if this is old single-account format (has direct config keys)
                if self._account_has_credentials(provider, provider_config):
                    # This is old single-account format
                    return provider_config, 'default'
                
                # If we get here, it's multi-account format but structured differently
                # Try to find account configs directly under provider
                if account_id:
                    # Look for specific account
                    if account_id in provider_config:
                        account_config = provider_config[account_id]
                        if isinstance(account_config, dict):
                            return account_config, account_id
                    # Specific account requested but not found
                    return None, None
                else:
                    # No specific account requested - try default or first available
                    default_accounts = settings.get('default_accounts', {})
                    default_account_id = default_accounts.get(provider)
                    
                    # Try default account first
                    if default_account_id and default_account_id in provider_config:
                        account_config = provider_config[default_account_id]
                        if isinstance(account_config, dict):
                            return account_config, default_account_id
                    
                    # Fall back to first available account
                    for acc_id, acc_config in provider_config.items():
                        if self._account_has_credentials(provider, acc_config):
                            return acc_config, acc_id
                
                return None, None
                    
        except Exception as e:
            logger.error(f"Error getting DNS provider account config for {provider}: {e}")
            return None, None

    def list_dns_provider_accounts(self, provider, settings=None):
        """List all accounts for a DNS provider
        
        Args:
            provider: DNS provider name
            settings: Settings dict (optional, loads current if not provided)
            
        Returns:
            list: List of account configurations with metadata
        """
        try:
            if not settings:
                settings = self.settings_manager.load_settings()
                
            # Ensure migration is applied
            settings = self.settings_manager.migrate_dns_providers_to_multi_account(settings)
            
            dns_providers = settings.get('dns_providers', {})
            provider_config = dns_providers.get(provider, {})
            
            accounts = []
            
            if 'accounts' in provider_config:
                # Multi-account format
                for account_id, account_config in provider_config['accounts'].items():
                    accounts.append({
                        'account_id': account_id,
                        'name': account_config.get('name', account_id.title()),
                        'description': account_config.get('description', ''),
                        'configured': self._account_has_credentials(
                            provider, account_config)
                    })
            elif provider_config:
                # Legacy single-account format
                accounts.append({
                    'account_id': 'default',
                    'name': f'Default {provider.title()} Account',
                    'description': 'Legacy single-account configuration',
                    'configured': self._account_has_credentials(
                        provider, provider_config)
                })
                
            return accounts
            
        except Exception as e:
            logger.error(f"Error listing DNS provider accounts for {provider}: {e}")
            return []

    def list_accounts(self, settings=None):
        """List all accounts for all providers"""
        try:
            if not settings:
                settings = self.settings_manager.load_settings()
            settings = self.settings_manager.migrate_dns_providers_to_multi_account(settings)
            dns_providers = settings.get('dns_providers', {})
            all_accounts = []
            for provider in dns_providers:
                accounts = self.list_dns_provider_accounts(provider, settings=settings)
                for acc in accounts:
                    acc['provider'] = provider
                all_accounts.extend(accounts)
            return all_accounts
        except Exception as e:
            logger.error(f"Error listing all DNS accounts: {e}")
            return []

    def suggest_dns_provider_for_domain(self, domain, settings=None):
        """Suggest DNS provider based on domain patterns and existing configuration
        
        Args:
            domain: Domain name to analyze
            settings: Current settings (optional)
            
        Returns:
            tuple: (suggested_provider, confidence_level)
        """
        if not domain:
            return None, 0
        
        # Load settings if not provided
        if settings is None:
            settings = self.settings_manager.load_settings()
        
        # Check if domain already exists in settings
        existing_domains = settings.get('domains', [])
        for domain_config in existing_domains:
            if isinstance(domain_config, dict):
                if domain_config.get('domain') == domain:
                    return domain_config.get('dns_provider', 'cloudflare'), 90  # High confidence
            elif domain_config == domain:
                # Old format, use global provider
                return settings.get('dns_provider', 'cloudflare'), 80
        
        # Pattern-based suggestions
        domain_lower = domain.lower()
        
        # AWS/Route53 patterns
        if any(pattern in domain_lower for pattern in ['aws', 'amazon', 'route53', 'test.certmate.org']):
            return 'route53', 70
        
        # Cloudflare patterns
        if any(pattern in domain_lower for pattern in ['cf-', 'cloudflare', 'audiolibri.org']):
            return 'cloudflare', 70
        
        # DigitalOcean patterns
        if any(pattern in domain_lower for pattern in ['do-', 'digitalocean']):
            return 'digitalocean', 70
        
        # Default to global setting
        return settings.get('dns_provider', 'cloudflare'), 30

    def create_dns_account(self, provider, account_id, account_config, settings=None,
                           refuse_taken=False):
        """Create or update a DNS provider account.

        The ``settings`` parameter is accepted for backward compatibility
        but ignored — the read/modify/write happens under the settings
        manager's lock so two concurrent admins editing different
        accounts can no longer race and lose each other's changes.

        ``refuse_taken``: a create, not an update. An account of that name
        that already has credentials is left as it is, and DNSAccountTaken is
        raised. Checked under the lock, so two creates of one name at once
        cannot both write.
        """
        taken = {'yes': False}
        try:
            def _mutate(settings):
                # Migration mutates the settings dict in place.
                self.settings_manager.migrate_dns_providers_to_multi_account(settings)

                if 'dns_providers' not in settings:
                    settings['dns_providers'] = {}
                if provider not in settings['dns_providers']:
                    settings['dns_providers'][provider] = {}

                provider_config = settings['dns_providers'][provider]
                if 'accounts' not in provider_config:
                    provider_config['accounts'] = {}
                existing = provider_config['accounts'].get(account_id)
                if refuse_taken and existing is not None and self._account_has_credentials(provider, existing):
                    taken['yes'] = True
                    return
                provider_config['accounts'][account_id] = account_config

                # Claim the default slot for the first REAL account. The
                # first-run migration pre-seeds default_accounts[provider] =
                # 'default' pointing at the empty scaffolded placeholder, so
                # `provider not in default_accounts` was never true after that
                # and a real account added later never became the default —
                # issuance then resolved the empty placeholder and handed certbot
                # a blank credential. Promote the new account when there is
                # no default, or the current default points at an account that
                # is not actually configured, provided the new one is.
                if 'default_accounts' not in settings:
                    settings['default_accounts'] = {}
                accounts = provider_config['accounts']
                current_default = settings['default_accounts'].get(provider)
                current_cfg = (accounts.get(current_default)
                               if current_default else None)
                if not current_default or (
                        not self._account_has_credentials(provider, current_cfg)
                        and self._account_has_credentials(
                            provider, account_config)):
                    settings['default_accounts'][provider] = account_id

            success = self.settings_manager.update(
                _mutate, f"dns_account_create_{provider}_{account_id}"
            )
            if success and not taken['yes']:
                logger.info(f"Created/updated DNS account '{account_id}' for provider '{provider}'")
        except Exception as e:
            logger.error(f"Error creating DNS account for {provider}: {e}")
            return False
        if taken['yes']:
            raise DNSAccountTaken(taken_account_message(provider, account_id))
        return success

    def add_account(self, account_id, provider, account_config, settings=None,
                    refuse_taken=False):
        """Alias for create_dns_account with consistent naming"""
        return self.create_dns_account(provider, account_id, account_config, settings,
                                       refuse_taken=refuse_taken)

    def account_with_credentials(self, provider, account_id, settings=None):
        """Does *provider* hold an account named *account_id* that has its credentials?"""
        settings = self.settings_manager.migrate_dns_providers_to_multi_account(
            settings or self.settings_manager.load_settings())
        account = (settings.get('dns_providers', {}).get(provider, {})
                   .get('accounts', {}).get(account_id))
        return account is not None and self._account_has_credentials(provider, account)

    def delete_dns_account(self, provider, account_id, settings=None):
        """Delete a DNS provider account.

        The ``settings`` parameter is accepted for backward compatibility
        but ignored — read/modify/write happens under the settings lock.
        """
        try:
            outcome = {'ok': False}

            def _mutate(settings):
                dns_providers = settings.get('dns_providers', {})
                provider_config = dns_providers.get(provider, {})
                if 'accounts' not in provider_config:
                    logger.warning(f"No accounts found for provider '{provider}'")
                    return
                if account_id not in provider_config['accounts']:
                    logger.warning(f"Account '{account_id}' not found for provider '{provider}'")
                    return

                del provider_config['accounts'][account_id]

                default_accounts = settings.get('default_accounts', {})
                if default_accounts.get(provider) == account_id:
                    remaining = list(provider_config['accounts'].keys())
                    if remaining:
                        default_accounts[provider] = remaining[0]
                    else:
                        del default_accounts[provider]
                outcome['ok'] = True

            saved = self.settings_manager.update(
                _mutate, f"dns_account_delete_{provider}_{account_id}"
            )
            if not outcome['ok']:
                return False
            if saved:
                logger.info(f"Deleted DNS account '{account_id}' for provider '{provider}'")
                from .account_checks import forget_account
                forget_account(self.settings_manager, 'dns', provider, account_id)
            return saved

        except Exception as e:
            logger.error(f"Error deleting DNS account for {provider}: {e}")
            return False

    def delete_account(self, provider, account_id, settings=None):
        """Alias for delete_dns_account with consistent naming"""
        return self.delete_dns_account(provider, account_id, settings)

    def has_account(self, provider, account_id):
        """Does *provider* have an account called *account_id*?

        `delete_dns_account` answers False both when there is no such account and when the
        settings could not be written, so a caller that must tell "not found" (a 404) from
        "could not save" (a 500) asks this first (#1106).
        """
        settings = self.settings_manager.migrate_dns_providers_to_multi_account(
            self.settings_manager.load_settings())
        accounts = (settings.get('dns_providers', {}).get(provider) or {}).get('accounts') or {}
        return account_id in accounts

    def test_provider(self, provider, config):
        """Validate a DNS provider configuration payload.

        Performs an offline credential-shape check against the provider's
        required fields (no live DNS API call). This is the method behind
        POST /api/web/certificates/test-provider, which previously raised
        AttributeError (HTTP 500) because it was never implemented.

        Returns:
            tuple: (success: bool, message: str)
        """
        try:
            if provider not in self.SUPPORTED_PROVIDERS:
                return False, f"Unsupported DNS provider: {provider}"

            required = _DNS_PROVIDER_CREDENTIALS.get(provider, [])
            config = config if isinstance(config, dict) else {}
            if provider == 'route53' and config.get('auth_mode') == 'iam_role':
                from .storage_backends import _aws_storage_auth
                try:
                    _aws_storage_auth(config, 'Route53 DNS')
                except ValueError as exc:
                    return False, str(exc)
                return True, 'Route53 will use the AWS credential chain (offline validation only)'
            if provider == 'route53' and config.get('auth_mode') not in (None, '', 'access_keys'):
                return False, 'Route53 DNS auth_mode must be access_keys or iam_role'
            if provider == 'route53' and config.get('assume_role_arn'):
                from .storage_backends import _valid_aws_role_arn
                if not _valid_aws_role_arn(str(config['assume_role_arn']).strip()):
                    return False, 'assume_role_arn must be an IAM role ARN'
            # has_value, so a field supplied as `<field>_file` / `<field>_env`
            # passes. The reference is not followed: this is a shape check, and
            # it is reached from a button in the UI.
            missing = [field for field in required
                       if not has_value(config, field)]
            if missing:
                return False, (
                    f"Missing required credential field(s) for {provider}: "
                    f"{', '.join(missing)}"
                )

            if provider == 'custom-script':
                # The hook scripts live on this host, so the test can do a
                # real filesystem validation instead of a shape-only check
                # (same rules the issuance path enforces).
                from .dns_strategies import CustomScriptStrategy
                try:
                    auth = CustomScriptStrategy._validated_hook_path(
                        config.get('auth_hook'), 'auth hook')
                    if not auth:
                        # Blank/whitespace-only path: mirror issuance, which
                        # rejects it in create_config_file.
                        return False, (
                            "custom-script DNS provider requires an "
                            "'auth_hook' script path"
                        )
                    if config.get('cleanup_hook'):
                        CustomScriptStrategy._validated_hook_path(
                            config.get('cleanup_hook'), 'cleanup hook')
                except ValueError as e:
                    return False, str(e)
                return True, (
                    "Hook scripts exist and are executable "
                    "(scripts were not run; no live DNS change performed)"
                )

            return True, (
                f"Configuration for {provider} has all required fields "
                f"(offline validation only; no live DNS API call performed)"
            )
        except Exception as e:
            logger.error(f"Error testing DNS provider {provider}: {e}")
            return False, "Provider test failed"

    def set_default_account(self, provider, account_id, settings=None):
        """Set the default account for a DNS provider (atomic).

        The ``settings`` parameter is accepted for backward compatibility
        but ignored — read/modify/write happens under the settings lock.
        """
        try:
            outcome = {'ok': False}

            def _mutate(settings):
                # The lookup, not the resolving wrapper: this only needs to
                # know the account exists. Choosing a default should not read a
                # secret off disk, and must not fail because the secret is
                # mounted somewhere this process cannot see it.
                _, existing_account_id = self._locate_account_config(
                    provider, account_id, settings
                )
                if not existing_account_id:
                    logger.warning(f"Account '{account_id}' not found for provider '{provider}'")
                    return
                if 'default_accounts' not in settings:
                    settings['default_accounts'] = {}
                settings['default_accounts'][provider] = account_id
                outcome['ok'] = True

            saved = self.settings_manager.update(
                _mutate, f"dns_default_account_{provider}_{account_id}"
            )
            if not outcome['ok']:
                return False
            if saved:
                logger.info(f"Set default DNS account '{account_id}' for provider '{provider}'")
            return saved

        except Exception as e:
            logger.error(f"Error setting default DNS account for {provider}: {e}")
            return False
