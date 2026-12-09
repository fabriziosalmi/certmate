"""
Certificate Authority (CA) Manager for CertMate
Handles different CA providers including Let's Encrypt, DigiCert, and Private CAs
"""

import logging
import os
import tempfile
from typing import Dict, Any, Optional, Tuple
from pathlib import Path
from .domain_paths import certificate_dir
from .secret_refs import SecretReferenceError, has_value, resolve_field
from .utils import create_eab_config, is_ip_identifier

logger = logging.getLogger(__name__)


def resolve_ca_account(ca_manager, ca_provider, ca_account_id=None, *, settings=None):
    """Resolve issuance's account, preserving Let's Encrypt's certbot-default fallback."""
    if ca_manager is None:
        return None, None
    try:
        config, used_account = ca_manager.get_ca_config(ca_provider, ca_account_id, settings=settings)
        return config, used_account
    except Exception as e:
        if ca_provider in ('letsencrypt', 'letsencrypt_staging'):
            # The one CA that needs no saved configuration: certbot's
            # defaults are the configuration. With none on disk the
            # plain-certbot branch handles it (staging via --staging).
            # Do NOT reset the provider here — that would silently flip
            # a staging request to production issuance.
            logger.info(f"No saved CA config for {ca_provider}; using certbot defaults: {e}")
            return None, None
        # Everything else fails closed. This used to fall back to
        # Let's Encrypt and answer 201, so a request for DigiCert,
        # ZeroSSL, Google, SSL.com, Actalis or a PRIVATE CA came
        # back as a certificate from a different authority, with a
        # log warning as the only signal. Measured, six providers
        # did it; only Sectigo refused, because it was added after
        # the fallback and carved itself out (#884).
        #
        # The private-CA case is the one that settles it. An
        # operator asking their internal CA for an internal name
        # and receiving a publicly-trusted certificate has had
        # that name published, and no log line undoes it.
        #
        # There is no safe substitute for the CA that was asked
        # for, so there is nothing to substitute.
        raise ValueError(
            f"CA provider '{ca_provider}' is not configured on this "
            f"instance, and issuing from a different CA is not a "
            f"substitute for the one you asked for. Configure it in "
            f"Settings, or request a CA that is configured. ({e})"
        ) from e


def acme_directory_refusal(url, what='ACME Directory URL'):
    """Why *url* is not usable as an ACME directory, or None if it is.

    One rule, one spelling. There were three, and they disagreed:

    * `validate_ca_configuration`'s private-CA branch compared the scheme
      case-insensitively and said "must use https" (#885);
    * its branch for every other `requires_acme_url` provider used
      `startswith('https://')`, which **refuses `HTTPS://`** — a valid URL,
      since RFC 3986 makes the scheme case-insensitive — while telling the
      operator they need HTTPS, which they have;
    * `get_acme_server_url` carried a third copy of the same `startswith`.

    The divergence appeared when #885 improved one branch and left the others
    where they were, so it is not a defect in the provider that arrived after.
    Measured before this:

        private_ca  HTTPS://acme.example.com/directory -> accepted
        sectigo     HTTPS://acme.example.com/directory -> refused

    `http` gets its own message rather than falling into "invalid format",
    because an operator told their URL is malformed goes looking for a typo.
    """
    text = str(url or '')
    scheme = text.split('://', 1)[0].lower() if '://' in text else ''
    if scheme == 'https':
        return None
    if scheme == 'http':
        return (f"{what} must use https. A directory fetched over plain HTTP "
                f"cannot be trusted to be the one you meant.")
    return f"Invalid {what} format"


class CAManager:
    """Manages different Certificate Authority providers"""
    
    def __init__(self, settings_manager):
        self.settings_manager = settings_manager
        
        # Supported CA providers
        self.ca_providers = {
            'letsencrypt': {
                'name': 'Let\'s Encrypt',
                'production_url': 'https://acme-v02.api.letsencrypt.org/directory',
                'staging_url': 'https://acme-staging-v02.api.letsencrypt.org/directory',
                'requires_eab': False,
                'supports_wildcard': True,
                'certificate_types': ['DV'],
                'description': 'Free, automated SSL certificates'
            },
            # Staging modelled as its own CA entry (#279) instead of a
            # per-certificate boolean: it behaves like a different authority
            # in every way that matters (directory, trust, rate limits).
            'letsencrypt_staging': {
                'name': 'Let\'s Encrypt (Staging)',
                'production_url': 'https://acme-staging-v02.api.letsencrypt.org/directory',
                'staging_url': 'https://acme-staging-v02.api.letsencrypt.org/directory',
                'requires_eab': False,
                'supports_wildcard': True,
                'certificate_types': ['DV'],
                'description': 'Let\'s Encrypt staging environment - untrusted test certificates with generous rate limits'
            },
            'digicert': {
                'name': 'DigiCert',
                # `acme.digicert.com` no longer exists — NXDOMAIN, verified
                # against Cloudflare's resolver while every other digicert.com
                # host answers. It was CertCentral's legacy ACME service, which
                # DigiCert stopped supporting on 24 February 2026; this entry
                # kept pointing at it for months afterwards while the README
                # advertised DigiCert ACME as a supported CA.
                #
                # The replacement is the DigiCert ONE mPKI endpoint, which
                # returns a real directory (newAccount / newNonce / newOrder /
                # renewalInfo) and sets externalAccountRequired: true, matching
                # requires_eab below. It is REGIONAL: an account outside the
                # default region has its own directory URL, shown in
                # CertCentral. Operators override it per certificate via
                # `acme_url`; this is the default, not the only value.
                # Declared, not implied: `get_acme_server_url` reads this to
                # decide whether an account's own directory wins over the
                # pinned one. Without it the comment above promised an
                # override the code did not perform.
                'accepts_account_directory': True,
                'production_url': 'https://one.digicert.com/mpki/api/v1/acme/v2/directory',
                # DigiCert publishes no public ACME staging directory. Pointing
                # this at an invented `/staging` path is what produced the dead
                # URL above, so it names the same endpoint rather than a guess.
                'staging_url': 'https://one.digicert.com/mpki/api/v1/acme/v2/directory',
                'requires_eab': True,
                'supports_wildcard': True,
                'certificate_types': ['DV', 'OV', 'EV'],
                'description': 'Enterprise-grade SSL certificates from DigiCert'
            },
            'private_ca': {
                'name': 'Private CA',
                'production_url': 'custom',  # User-defined
                'staging_url': 'custom',     # User-defined
                'requires_eab': False,       # Configurable
                'supports_wildcard': True,
                'certificate_types': ['Private'],
                'description': 'Internal Certificate Authority for private networks'
            },
            'zerossl': {
                'name': 'ZeroSSL',
                'production_url': 'https://acme.zerossl.com/v2/DV90',
                'staging_url': 'https://acme.zerossl.com/v2/DV90',
                'requires_eab': True,
                'supports_wildcard': True,
                'certificate_types': ['DV'],
                'description': 'Free SSL certificates with 90-day validity from ZeroSSL'
            },
            'google': {
                'name': 'Google Trust Services',
                'production_url': 'https://dv.acme-v02.api.pki.goog/directory',
                # dv.acme-staging.api.pki.goog serves a certificate for a
                # different name, so the TLS handshake fails hostname
                # verification and no ACME client will talk to it. Google's
                # staging directory is dv.acme-v02.test-api.pki.goog, which
                # answers correctly and advertises externalAccountRequired.
                'staging_url': 'https://dv.acme-v02.test-api.pki.goog/directory',
                'requires_eab': True,
                'supports_wildcard': True,
                'certificate_types': ['DV'],
                'description': 'Free SSL certificates from Google Trust Services'
            },
            'sslcom': {
                'name': 'SSL.com',
                'production_url': 'https://acme.ssl.com/sslcom-dv-rsa',
                'staging_url': 'https://acme.ssl.com/sslcom-dv-rsa',
                'requires_eab': True,
                'supports_wildcard': True,
                'certificate_types': ['DV', 'OV', 'EV'],
                'description': 'Enterprise SSL certificates from SSL.com'
            },
            'actalis': {
                'name': 'Actalis',
                'production_url': 'https://acme-api.actalis.com/acme/directory',
                # Actalis does not publish a staging/test ACME endpoint.
                'staging_url': 'https://acme-api.actalis.com/acme/directory',
                'requires_eab': True,
                # ACME plans are DV only; wildcard is explicitly not
                # offered via ACME (guide.actalis.com FAQ). The free plan
                # is limited to single-domain 90-day certificates.
                'supports_wildcard': False,
                'certificate_types': ['DV'],
                'description': 'European CA (Italy) with free 90-day DV certificates via ACME'
            },
            'sectigo': {
                'name': 'Sectigo',
                'production_url': 'custom',
                'staging_url': 'custom',
                'requires_acme_url': True,
                'requires_eab': True,
                'supports_wildcard': True,
                'certificate_types': ['DV', 'OV'],
                'description': 'Sectigo Certificate Manager ACME certificates (account-specific directory)'
            }
        }
    
    def get_supported_cas(self) -> Dict[str, Any]:
        """Get list of supported Certificate Authorities"""
        return self.ca_providers
    
    def get_ca_config(self, ca_provider: str, account_id: str = None, *, settings=None) -> Tuple[Dict[str, Any], str]:
        """Get CA configuration for the specified provider and account"""
        if settings is None:
            settings = self.settings_manager.load_settings()
        
        # Get CA provider configuration
        ca_providers = settings.get('ca_providers', {})
        if ca_provider == 'letsencrypt_staging' and 'letsencrypt' in ca_providers:
            # Staging shares the Let's Encrypt account shape (just an email,
            # no credentials) — inherit it so selecting the staging CA works
            # without re-entering settings. A populated letsencrypt_staging
            # entry takes precedence, but the settings UI materializes the
            # entry as {email: ''} on every save, so an EMPTY entry must
            # alias too or the inheritance is dead for UI-managed installs.
            staging_config = ca_providers.get('letsencrypt_staging')
            if not staging_config or not (
                    staging_config.get('email') or staging_config.get('accounts')):
                ca_provider = 'letsencrypt'
        if ca_provider not in ca_providers:
            raise ValueError(f"CA provider '{ca_provider}' not configured")

        provider_config = ca_providers[ca_provider]
        
        # Handle multi-account support
        if 'accounts' in provider_config:
            accounts = provider_config['accounts']
            
            if account_id:
                if account_id not in accounts:
                    raise ValueError(f"Account '{account_id}' not found for CA provider '{ca_provider}'")
                account_config = accounts[account_id]
                used_account_id = account_id
            else:
                # Use default account
                default_accounts = settings.get('default_ca_accounts', {})
                default_account_id = default_accounts.get(ca_provider, 'default')
                
                if default_account_id in accounts:
                    account_config = accounts[default_account_id]
                    used_account_id = default_account_id
                else:
                    # Use first available account
                    if accounts:
                        used_account_id = list(accounts.keys())[0]
                        account_config = accounts[used_account_id]
                    else:
                        raise ValueError(f"No accounts configured for CA provider '{ca_provider}'")
        else:
            # Legacy single account configuration
            account_config = provider_config
            used_account_id = 'default'
        
        return account_config, used_account_id
    
    def get_acme_server_url(self, ca_provider: str, staging: bool = False, account_config: Dict[str, Any] = None) -> str:
        """Get ACME server URL for the specified CA provider"""
        if ca_provider not in self.ca_providers:
            raise ValueError(f"Unsupported CA provider: {ca_provider}")
        
        ca_info = self.ca_providers[ca_provider]
        
        account = account_config or {}
        # Three kinds of provider, and the difference is declared in the
        # registry rather than inferred here:
        #
        #   requires  - the directory only exists in the account (private_ca,
        #               and anything with requires_acme_url). No pinned URL to
        #               fall back to, so a missing one is an error.
        #   accepts   - a pinned default the account may override. DigiCert's
        #               mPKI directory is REGIONAL: an account outside the
        #               default region has its own URL, shown in CertCentral.
        #   pinned    - a single public directory (ZeroSSL, Google, SSL.com,
        #               Actalis). Their settings forms do not collect a URL.
        #
        # The middle kind is what was missing. The registry entry for DigiCert
        # said "Operators override it per certificate via `acme_url`; this is
        # the default, not the only value", the settings form collected the
        # field and the connection test required it — and this function
        # returned the pinned URL anyway, so a customer outside the default
        # region was silently sent to the wrong endpoint. Two comments in one
        # file, disagreeing, with the code implementing the other one.
        requires = ca_provider == 'private_ca' or ca_info.get('requires_acme_url')
        may_override = requires or ca_info.get('accepts_account_directory')

        url = None
        if may_override:
            url = (account.get('staging_url') if staging and account.get('staging_url')
                   else account.get('acme_url'))
        if url:
            refusal = acme_directory_refusal(
                url, f"{ca_info['name']} ACME Directory URL")
            if refusal:
                raise ValueError(refusal)
            return url
        if requires:
            raise ValueError(f"{ca_info['name']} ACME URL not configured")
        return ca_info['staging_url' if staging else 'production_url']
    
    def provider_for_directory(self, url: str) -> str | None:
        """The CA provider whose pinned directory is ``url``, or None.

        Only a directory the registry fixes names its CA with certainty: one
        an account supplies (``private_ca``, ``requires_acme_url``) or may
        override (DigiCert's regional directory) says nothing about which
        provider an old certificate came from, so those are not matched.

        Every production directory is checked before any staging one, so the
        dedicated ``letsencrypt_staging`` entry keeps its own directory, and a
        provider whose staging directory has no entry of its own (Google's)
        is still named by it.
        """
        wanted = (url or '').strip().rstrip('/')
        if not wanted:
            return None
        pinned = [(key, info) for key, info in self.ca_providers.items()
                  if key != 'private_ca' and not info.get('requires_acme_url')
                  and not info.get('accepts_account_directory')]
        for field in ('production_url', 'staging_url'):
            for key, info in pinned:
                if (info.get(field) or '').rstrip('/') == wanted:
                    return key
        return None

    def directory_is_staging(self, ca_provider: str, url: str) -> bool:
        """Whether ``url`` is the staging directory of ``ca_provider`` and not its production one."""
        info = self.ca_providers.get(ca_provider) or {}
        wanted = (url or '').strip().rstrip('/')
        return ((info.get('staging_url') or '').rstrip('/') == wanted
                and (info.get('production_url') or '').rstrip('/') != wanted)

    def requires_eab(self, ca_provider: str) -> bool:
        """Check if CA provider requires External Account Binding"""
        if ca_provider not in self.ca_providers:
            return False
        return self.ca_providers[ca_provider]['requires_eab']
    
    def get_eab_credentials(self, ca_provider: str, account_config: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
        """Get External Account Binding credentials for CA provider.

        Accepts both field spellings: ``eab_key_id``/``eab_hmac_key``
        (canonical, manual settings.json) and ``eab_kid``/``eab_hmac``
        (what the settings UI saves via collectCAProviderSettings).

        The UI spelling wins when both pairs are present: the settings
        form is the only surface that rotates credentials, while the
        canonical pair can only come from a past hand-edit the UI never
        displays — preferring it would make a UI rotation a silent
        no-op. An empty UI value falls back to the canonical one.

        For ``private_ca`` EAB is optional: the generic Private CA entry
        can point at any ACME directory — including public CAs that
        enforce account binding (e.g. Actalis used without its dedicated
        entry) — so credentials are returned when present and (None,
        None) when absent. Public CAs with ``requires_eab: False`` never
        emit EAB even if stray fields exist in the saved config, since
        an unexpected externalAccountBinding can fail registration.
        """
        if not self.requires_eab(ca_provider) and ca_provider != 'private_ca':
            return None, None

        account_config = account_config or {}
        # A field may name where its value lives (`eab_hmac_env`, `eab_hmac_file`), as DNS
        # accounts do; it is read here, on a copy of nothing, and never put back in settings.
        def field(*names):
            for name in names:
                try:
                    value = resolve_field(account_config, name)
                except SecretReferenceError as error:
                    raise ValueError(f"EAB credential not usable for CA provider '{ca_provider}': {error}") from error
                if value:
                    return value
            return ''

        eab_key_id = field('eab_kid', 'eab_key_id')
        eab_hmac_key = field('eab_hmac', 'eab_hmac_key')

        if not eab_key_id or not eab_hmac_key:
            if self.requires_eab(ca_provider):
                raise ValueError(f"EAB credentials not configured for CA provider '{ca_provider}'")
            if eab_key_id or eab_hmac_key:
                # Exactly one half of the pair — proceeding without EAB is
                # the only option, but silently dropping a half-configured
                # binding makes the eventual registration failure baffling.
                logger.warning(
                    f"Incomplete EAB credentials for CA provider '{ca_provider}' "
                    f"(only {'Key ID' if eab_key_id else 'HMAC key'} is set); "
                    f"proceeding without EAB"
                )
            return None, None

        return eab_key_id, eab_hmac_key
    
    @staticmethod
    def _trust_bundle_dir() -> Path:
        """A confined directory for the trust bundle, under the certificate
        tree rather than the shared /tmp. Falls back to the system temp only
        when the cert tree cannot be written."""
        base = Path(os.getenv('CERTMATE_CERT_DIR', 'certificates')) / '.ca-bundles'
        try:
            base.mkdir(parents=True, exist_ok=True)
            return base
        except OSError:
            return Path(tempfile.gettempdir())

    def create_ca_trust_bundle(self, ca_provider: str, account_config: Dict[str, Any] = None) -> Optional[str]:
        """Materialise a private CA's trust bundle as a file for REQUESTS_CA_BUNDLE.

        The content is validated as PEM certificates before it is written, so a
        value that is not a certificate (a stray config fragment, a key) fails
        here with a clear message instead of making certbot reject the bundle
        later. The file is written 0600 inside the certificate tree, not the
        world-shared /tmp."""
        if ca_provider != 'private_ca' or not account_config:
            return None

        ca_cert_content = account_config.get('ca_cert', '')
        if not ca_cert_content:
            logger.warning("No CA certificate provided for private CA")
            return None

        from cryptography import x509
        try:
            certs = x509.load_pem_x509_certificates(ca_cert_content.encode()
                                                    if isinstance(ca_cert_content, str) else ca_cert_content)
            if not certs:
                raise ValueError('no certificate found')
        except (ValueError, TypeError) as e:
            logger.error(f"ca_cert is not a PEM certificate bundle, refusing to write it: {e}")
            return None

        try:
            fd, name = tempfile.mkstemp(suffix='.pem', dir=str(self._trust_bundle_dir()))
            with os.fdopen(fd, 'w') as f:
                f.write(ca_cert_content if isinstance(ca_cert_content, str)
                        else ca_cert_content.decode())
            return name
        except Exception as e:
            logger.error(f"Failed to create CA trust bundle: {e}")
            return None
    
    def build_certbot_command(self, domain: str, email: str, ca_provider: str,
                            dns_provider: str, dns_config: Dict[str, Any],
                            account_config: Dict[str, Any], staging: bool = False,
                            cert_dir: Path = None, san_domains: list = None,
                            key_type: Optional[str] = None,
                            key_size: Optional[int] = None,
                            elliptic_curve: Optional[str] = None,
                            acme_profile: str | None = None,
                            identifier: str | None = None,
                            temp_files: list | None = None) -> tuple:
        """Build certbot command with CA-specific parameters.

        Args:
            identifier: What the certificate is for, when it is not ``domain``
                (#854): the host a certificate named apart from its domain is
                served at, or the address of an IP certificate (#1130). An
                address goes in ``--ip-address`` (``-d`` is for DNS names), a
                host in ``-d``. ``domain`` is the certificate's name either
                way, and stays ``--cert-name`` and the per-domain config dir.
                For an address the caller forces the short-lived profile
                (passed as ``acme_profile``) and HTTP-01, the only ones Let's
                Encrypt issues an IP certificate with.
            key_type: Optional 'rsa' or 'ecdsa'. When omitted, no
                ``--key-type`` flag is emitted and certbot picks its own
                default: ECDSA on secp256r1 (P-256) in certbot 5.8.0. For a
                new certificate, CertificateManager fills in the
                ``default_key_type`` setting first; a reissue (``replace``)
                passes none.
            key_size: RSA key size in bits (2048/3072/4096). Required when
                ``key_type='rsa'`` and ignored otherwise.
            elliptic_curve: ECDSA curve name (secp256r1/secp384r1).
                Required when ``key_type='ecdsa'`` and ignored otherwise.
            acme_profile: Optional ACME profile (#395), sent as
                ``--required-profile``: at issuance the order fails rather than
                come back as another kind of certificate. The renewal
                configuration is softened to preferred afterwards
                (modules/core/acme_profiles.py).
            temp_files: The list the caller removes when certbot is done. A
                CA account with EAB needs one: the pair goes to certbot in a
                0600 config file (``-c``), never on the command line, because
                certbot writes its whole command line to its own log at the
                start of every run (#1461). The file is appended here as soon
                as it exists.

        Returns:
            Tuple of (certbot_cmd list, extra_env dict) — extra_env contains
            environment variables to pass to the subprocess (e.g. REQUESTS_CA_BUNDLE).
        """
        extra_env = {}

        # Get ACME server URL
        acme_url = self.get_acme_server_url(ca_provider, staging, account_config)

        # Basic certbot command
        certbot_cmd = [
            'certbot', 'certonly',
            '--non-interactive',
            '--agree-tos',
            '--email', email,
            '--cert-name', domain,
            '--server', acme_url,
        ]

        # The identifier: an IP goes in --ip-address (#1130), a DNS name in -d.
        # `domain` is always the lineage name, so --cert-name above is correct
        # for both; only what the CA is asked for differs from it.
        identifier = identifier or domain
        if is_ip_identifier(identifier):
            certbot_cmd.extend(['--ip-address', identifier])
        else:
            certbot_cmd.extend(['-d', identifier])

        # Add SAN domains
        if san_domains:
            for san in san_domains:
                certbot_cmd.extend(['-d', san])

        # Key type / size flags. Only emitted when the caller explicitly
        # picked one — leaving them off keeps the previous certbot default.
        if key_type == 'rsa' and key_size:
            certbot_cmd.extend(['--key-type', 'rsa', '--rsa-key-size', str(key_size)])
        elif key_type == 'ecdsa' and elliptic_curve:
            certbot_cmd.extend(['--key-type', 'ecdsa', '--elliptic-curve', elliptic_curve])

        if acme_profile:
            certbot_cmd.extend(['--required-profile', acme_profile])

        # Add directory configuration if provided
        if cert_dir:
            cert_output_dir = certificate_dir(cert_dir, domain)
            cert_output_dir.mkdir(parents=True, exist_ok=True)

            certbot_cmd.extend([
                '--config-dir', str(cert_output_dir),
                '--work-dir', str(cert_output_dir / 'work'),
                '--logs-dir', str(cert_output_dir / 'logs')
            ])

        # Add EAB credentials if required — or optionally configured for
        # a private CA whose ACME server enforces account binding. In a config
        # file, not on argv: certbot logs its argv ("Arguments: [...]") to
        # <cert>/logs/letsencrypt.log on every run, failed ones included, and
        # the key piled up there and in every rotated copy (#1461). The file's
        # contents are never logged; certbot reads both values from it.
        eab_key_id, eab_hmac_key = self.get_eab_credentials(ca_provider, account_config)
        if eab_key_id and eab_hmac_key:
            if temp_files is None:
                raise ValueError(
                    "build_certbot_command needs temp_files for a CA account with EAB: "
                    "the credentials file it writes must have an owner that removes it")
            eab_config = create_eab_config(eab_key_id, eab_hmac_key)
            temp_files.append(str(eab_config))
            certbot_cmd.extend(['-c', str(eab_config)])

        # Add CA bundle for private CAs (pass via extra_env, not os.environ)
        if ca_provider == 'private_ca':
            ca_bundle_path = self.create_ca_trust_bundle(ca_provider, account_config)
            if ca_bundle_path:
                extra_env['REQUESTS_CA_BUNDLE'] = ca_bundle_path

        return certbot_cmd, extra_env
    
    def validate_ca_configuration(self, ca_provider: str, config: Dict[str, Any]) -> Tuple[bool, str]:
        """Validate CA provider configuration"""
        if ca_provider not in self.ca_providers:
            return False, f"Unsupported CA provider: {ca_provider}"
        
        ca_info = self.ca_providers[ca_provider]

        if ca_provider == 'private_ca' or ca_info.get('requires_acme_url'):
            if not config.get('acme_url'):
                if ca_provider == 'private_ca':
                    return False, "Private CA requires ACME server URL"
                return False, f"{ca_info['name']} requires an ACME Directory URL"
            # The same HTTPS rule for every directory an account configures,
            # private CA or public (#885). The wording keeps naming the
            # provider so an operator with several configured knows which
            # form refused them.
            what = ('ACME server URL' if ca_provider == 'private_ca'
                    else f"{ca_info['name']} ACME Directory URL")
            refusal = acme_directory_refusal(config['acme_url'], what)
            if refusal:
                return False, refusal
        
        # Check required fields based on CA provider
        if ca_info['requires_eab']:
            # has_value, so an EAB given by reference (`eab_hmac_file`,
            # `eab_hmac_env`) counts as get_eab_credentials reads it. The
            # literal-only test refused an account issuance could use.
            has_kid = has_value(config, 'eab_key_id') or has_value(config, 'eab_kid')
            has_hmac = has_value(config, 'eab_hmac_key') or has_value(config, 'eab_hmac')
            if not has_kid or not has_hmac:
                return False, f"{ca_info['name']} requires EAB Key ID and HMAC Key"

        return True, "Configuration is valid"
    
