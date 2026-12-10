"""
DNS Provider Strategy Module
Implements the Strategy Pattern for DNS provider configuration and management.
"""

import logging
import os
import re
import sys
import shlex
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Dict, Any, Optional

from .shell import ShellExecutor
from .utils import (
    create_cloudflare_config, create_azure_config, create_google_config,
    create_powerdns_config, create_digitalocean_config, create_linode_config,
    create_gandi_config, create_ovh_config, create_namecheap_config,
    create_arvancloud_config, create_infomaniak_config, create_acme_dns_config,
    create_duckdns_config, create_edgedns_config, create_multi_provider_config
)

logger = logging.getLogger(__name__)

# A DNS-01 propagation wait, bounded. One second is the shortest wait that
# means anything; one hour is longer than any real zone takes, and an
# issuance holds the domain lock for the whole of it.
MIN_PROPAGATION_SECONDS = 1
MAX_PROPAGATION_SECONDS = 3600


def clamp_propagation_seconds(value, default):
    """Bound *value* to the propagation range, falling back to *default*.

    The global setting has been clamped since #666 "so a typo cannot make an
    issuance hang". The account-level field — the one this project's own
    custom-script example reads as `${CERTMATE_DNS_PROPAGATION_SECONDS:-60}`
    — was exported with `str(propagation)` and no bound at all, and it is
    never validated on save either. A typo'd `99999` therefore slept for 27
    hours holding the domain lock, a negative value made `sleep -5` fail the
    hook under `set -eu`, and a non-numeric value reached the shell verbatim.
    """
    try:
        seconds = int(value)
    except (ValueError, TypeError):
        logger.debug("propagation_seconds %r is not a number; using %s",
                     value, default)
        return default
    return max(MIN_PROPAGATION_SECONDS, min(MAX_PROPAGATION_SECONDS, seconds))


def check_certbot_plugin_installed(plugin_name: str) -> bool:
    """Check if a certbot plugin is installed and registered.

    List plugins without preparing them: --prepare initializes every plugin,
    so an unrelated provider's missing credentials can hide this one.

    Through ShellExecutor, as every certbot call: certbot then gets the
    environment the others get. Run directly, under cryptography 51 and an
    operator's PYTHONWARNINGS=error, certbot failed on the DSA deprecation
    before listing anything, and an installed plugin read as missing.
    """
    try:
        result = ShellExecutor().run(['certbot', 'plugins'], timeout=30)
        return result.returncode == 0 and any(
            line.strip() == f'* {plugin_name}' for line in result.stdout.splitlines())
    except Exception:
        # If we can't check, assume it's available and let certbot fail
        # with its own error message.
        return True


_REQUIREMENTS_DIR = Path(__file__).resolve().parents[2]


def _pins(filename: str) -> set:
    """The lowercase package names a requirements file pins; empty if it is not there."""
    try:
        lines = (_REQUIREMENTS_DIR / filename).read_text(encoding='utf-8').splitlines()
    except OSError:
        return set()
    return {re.split(r'[=<>!~\[;\s]', line.strip(), maxsplit=1)[0].lower()
            for line in lines if line.strip() and not line.lstrip().startswith(('#', '-'))}


def plugin_install_hint(package: str) -> str:
    """What to do about a certbot DNS plugin that is not installed.

    The README sorts plugins into three tiers, and each has its own remedy. The
    message used to name one of them for every plugin: "rebuild with
    REQUIREMENTS_FILE=requirements.txt", which is the default and only helps an
    image built from requirements-minimal.txt. The image ships the requirements
    files (see the Dockerfile) so this can read which tier the plugin is in.
    """
    package = package.lower()
    if package in _pins('requirements.txt'):
        docker = ('the default image includes it, so this image was built '
                  'from a smaller requirements file: rebuild it with the '
                  'default REQUIREMENTS_FILE=requirements.txt')
    elif package in _pins('requirements-extended.txt'):
        docker = ('rebuild the image with --build-arg '
                  'EXTRA_REQUIREMENTS=requirements-extended.txt')
    else:
        docker = ('no image includes it: build a derived image that installs '
                  'it (README, Supported DNS Providers)')
    return f"From source: pip install {package}. In Docker, {docker}."


def manual_hook_arguments(script: Path, config_path: Path) -> list:
    """The certbot arguments that answer a DNS-01 challenge with one of CertMate's own hooks.

    *script* is run with the interpreter CertMate itself runs under (so it sees the
    same installed packages) and takes ``--config <file> --action auth|cleanup``.
    Every part is quoted: certbot executes the hook through a shell.
    """
    def command(action):
        return (f"{shlex.quote(sys.executable)} {shlex.quote(str(script))} "
                f"--config {shlex.quote(str(config_path))} --action {action}")
    return [
        '--manual',
        '--preferred-challenges', 'dns',
        '--manual-auth-hook', command('auth'),
        '--manual-cleanup-hook', command('cleanup'),
    ]


class DNSProviderStrategy(ABC):
    """Abstract base class for DNS provider strategies"""
    
    @abstractmethod
    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        """Create the configuration file for the provider"""
    
    @property
    @abstractmethod
    def plugin_name(self) -> str:
        """Return the Certbot plugin name"""
    
    @property
    def default_propagation_seconds(self) -> int:
        """Return default propagation time in seconds"""
        return 120

    @property
    def propagation_via_environment(self) -> bool:
        """Whether the wait is handed to a hook in ``CERTMATE_DNS_PROPAGATION_SECONDS``.

        True for the providers answered by a manual hook (Custom Script, Azure):
        ``--manual`` has no propagation flag, so the hook does the waiting.
        """
        return False

    @property
    def supports_propagation_seconds_flag(self) -> bool:
        """Whether this provider's certbot plugin accepts a --{plugin}-propagation-seconds flag.

        Most plugins support this flag, but some (e.g. certbot-dns-route53 ≥ 1.22)
        removed it because propagation is handled internally.  Override and return
        ``False`` in subclasses where the flag is not accepted.
        """
        return True

    def configure_certbot_arguments(self, cmd: list, credentials_file: Optional[Path], domain_alias: Optional[str] = None) -> None:
        """Add provider-specific arguments to the certbot command

        Args:
            cmd: Certbot command list to append arguments to
            credentials_file: Path to credentials file
            domain_alias: Optional domain alias for DNS validation.
                Certbot does not have a native ``--domain-alias`` flag.
                DNS alias validation works via CNAME delegation:
                create a CNAME from ``_acme-challenge.<domain>`` pointing to
                ``_acme-challenge.<alias-domain>`` in your DNS zone, and certbot
                will follow the CNAME transparently.
        """
        # Select the plugin via ``--authenticator <name>`` rather than the
        # shorthand ``--<name>``. The shorthand only works when argparse can
        # uniquely match its prefix; plugins that expose several
        # ``--<name>-…`` options (Azure: -credentials, -config,
        # -propagation-seconds; DuckDNS: -credentials, -token, -token-env,
        # -propagation-seconds, -no-txt-restore; …) make the prefix
        # ambiguous and certbot aborts with::
        #
        #   certbot: error: ambiguous option: --dns-azure could match
        #   --dns-azure-propagation-seconds, --dns-azure-config,
        #   --dns-azure-credentials
        #
        # ``--authenticator`` is the canonical, documented selector and is
        # immune to that prefix collision, so it works for every plugin
        # uniformly. See issue #113 (Azure) and the prior duckdns fix
        # (commit 4ea7269) for the same class of bug.
        cmd.extend(['--authenticator', self.plugin_name])
        if credentials_file:
            cmd.extend([f'--{self.plugin_name}-credentials', str(credentials_file)])

        self._note_domain_alias(domain_alias)

    @staticmethod
    def _note_domain_alias(domain_alias: Optional[str]) -> None:
        if domain_alias:
            logger.info(
                f"DNS alias '{domain_alias}' requested — ensure a CNAME "
                f"from _acme-challenge.<domain> to _acme-challenge.{domain_alias} "
                f"exists in your DNS zone. Certbot follows CNAMEs automatically."
            )

    def prepare_environment(self, env: Dict[str, str], config_data: Dict[str, Any]) -> None:
        """Set up environment variables if needed"""

    def cleanup_environment(self, env: Dict[str, str]) -> None:
        """Clean up environment variables"""

class CloudflareStrategy(DNSProviderStrategy):
    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        token = config_data.get('api_token') or config_data.get('token', '')
        return create_cloudflare_config(token)
    
    @property
    def plugin_name(self) -> str:
        return 'dns-cloudflare'
    
    @property
    def default_propagation_seconds(self) -> int:
        # The settings default, DEFAULT_CLOUDFLARE_PROPAGATION_SECONDS, which says why.
        return 20

class Route53Strategy(DNSProviderStrategy):
    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        return None  # Route53 uses the AWS SDK credential chain / subprocess environment.
    
    @property
    def plugin_name(self) -> str:
        return 'dns-route53'

    @property
    def supports_propagation_seconds_flag(self) -> bool:
        # certbot-dns-route53 ≥ 1.22 removed --dns-route53-propagation-seconds.
        # The plugin polls Route53 internally until the record propagates.
        return False

    @property
    def default_propagation_seconds(self) -> int:
        return 60

    def prepare_environment(self, env: Dict[str, str], config_data: Dict[str, Any]) -> None:
        from .storage_backends import _aws_storage_auth, _aws_storage_client

        mode, key, secret, role_arn = _aws_storage_auth(config_data, 'Route53 DNS')
        region = (config_data.get('region') or env.get('AWS_REGION') or
                  env.get('AWS_DEFAULT_REGION') or 'us-east-1')
        if mode == 'access_keys':
            env.update(AWS_ACCESS_KEY_ID=key, AWS_SECRET_ACCESS_KEY=secret)
            env.pop('AWS_SESSION_TOKEN', None)  # Never mix explicit keys with an inherited session token.
        if role_arn:
            sts = _aws_storage_client('sts', region, mode, key, secret)
            credentials = sts.assume_role(RoleArn=role_arn, RoleSessionName='certmate-route53-dns')['Credentials']
            env.update(AWS_ACCESS_KEY_ID=credentials['AccessKeyId'],
                       AWS_SECRET_ACCESS_KEY=credentials['SecretAccessKey'],
                       AWS_SESSION_TOKEN=credentials['SessionToken'])
        env['AWS_DEFAULT_REGION'] = region

    def cleanup_environment(self, env: Dict[str, str]) -> None:
        for key in ['AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN', 'AWS_DEFAULT_REGION']:
            if key in env:
                del env[key]

class AzureStrategy(DNSProviderStrategy):
    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        # The caller (CertificateManager.create_certificate /
        # renew_certificate via _dns_config_for_strategy) injects either:
        #   * ``_zone_domains`` — list of zones resolved by the per-provider
        #     discovery hook (the path that unlocks wildcard issuance
        #     against a parent hosted zone, e.g. ``*.example2.example.com``
        #     under Azure-hosted ``example.com``); written as multiple
        #     ``dns_azure_zoneN`` lines so the plugin's longest-match
        #     selects the right zone per challenge, OR
        #   * ``_zone_domain`` — single-zone string (legacy shape, kept so
        #     pre-discovery callers and existing tests keep working).
        # certbot-dns-azure 2.x aborts with "At least one zone mapping
        # needs to be provided" if neither is present.
        zone_domains = config_data.get('_zone_domains')
        if zone_domains:
            zones = [str(z).strip() for z in zone_domains if str(z).strip()]
            if not zones:
                raise ValueError(
                    "Azure DNS config received an empty '_zone_domains' "
                    "list. The discovery hook must return at least one "
                    "hosted zone covering the cert FQDN(s)."
                )
            zone_arg: Any = zones
        else:
            single = str(config_data.get('_zone_domain') or '').strip()
            if not single:
                raise ValueError(
                    "Azure DNS config requires a zone domain. The caller "
                    "must inject '_zone_domains' (list) or '_zone_domain' "
                    "(str) into dns_config before calling "
                    "AzureStrategy.create_config_file()."
                )
            zone_arg = single
        return create_azure_config(
            config_data.get('subscription_id', ''),
            config_data.get('resource_group', ''),
            config_data.get('tenant_id', ''),
            config_data.get('client_id', ''),
            config_data.get('client_secret', ''),
            zone_arg,
        )

    @property
    def plugin_name(self) -> str:
        # 'manual': Azure DNS-01 is answered by CertMate's own hook, not by a
        # certbot plugin (certbot-dns-azure has no release for certbot 4+, #103).
        # Like the Custom Script provider, there is nothing for the
        # plugin-installed preflight to look for.
        return 'manual'

    @property
    def supports_propagation_seconds_flag(self) -> bool:
        # --manual has no propagation flag; the hook does the waiting.
        return False

    @property
    def propagation_via_environment(self) -> bool:
        return True

    def prepare_environment(self, env: Dict[str, str], config_data: Dict[str, Any]) -> None:
        # An account-level wait wins over the global one, which
        # CertificateManager sets with setdefault.
        propagation = config_data.get('propagation_seconds')
        if propagation:
            env['CERTMATE_DNS_PROPAGATION_SECONDS'] = str(
                clamp_propagation_seconds(propagation, self.default_propagation_seconds))

    def configure_certbot_arguments(self, cmd: list, credentials_file: Optional[Path], domain_alias: Optional[str] = None) -> None:
        if not credentials_file:
            raise ValueError("Azure DNS needs the hook config create_config_file writes")
        cmd.extend(manual_hook_arguments(
            Path(__file__).with_name('azure_dns_hook.py'), credentials_file))
        self._note_domain_alias(domain_alias)

    @property
    def default_propagation_seconds(self) -> int:
        return 180


class GoogleStrategy(DNSProviderStrategy):
    """Google Cloud DNS.

    The credentials file IS the service-account JSON — see create_google_config
    and issue #385. Nothing else is written, so there are no extra secret files
    to clean up: the single returned path is the SA key, and the caller's
    ``finally`` already deletes the credentials file.
    """

    def __init__(self):
        self.extra_credential_files: list = []
        self._project_id: str = ''

    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        # Stashed for configure_certbot_arguments: the project is a certbot
        # flag, not a field in any file.
        self._project_id = str(config_data.get('project_id') or '').strip()
        return create_google_config(
            self._project_id,
            config_data.get('service_account_key', ''),
        )

    def configure_certbot_arguments(self, cmd: list, credentials_file: Optional[Path],
                                    domain_alias: Optional[str] = None) -> None:
        super().configure_certbot_arguments(cmd, credentials_file, domain_alias=domain_alias)
        # Optional for the plugin, which otherwise reads project_id out of the
        # SA JSON. Passed when configured so an operator whose key belongs to a
        # different project than the zone still resolves the right one.
        if self._project_id:
            cmd.extend([f'--{self.plugin_name}-project', self._project_id])

    @property
    def plugin_name(self) -> str:
        return 'dns-google'

class PowerDNSStrategy(DNSProviderStrategy):
    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        return create_powerdns_config(
            config_data.get('api_url', ''),
            config_data.get('api_key', ''),
            config_data.get('server_id', ''),
        )

    @property
    def plugin_name(self) -> str:
        # 'manual': PowerDNS DNS-01 is answered by CertMate's own hook, not by
        # certbot-dns-powerdns, whose last release needs dns-lexicon<=3.5.6 and
        # cannot be installed alongside CertMate's pins.
        return 'manual'

    @property
    def supports_propagation_seconds_flag(self) -> bool:
        # --manual has no propagation flag; the hook does the waiting.
        return False

    @property
    def propagation_via_environment(self) -> bool:
        return True

    def prepare_environment(self, env: dict[str, str], config_data: dict[str, Any]) -> None:
        # An account-level wait wins over the global one, which
        # CertificateManager sets with setdefault.
        propagation = config_data.get('propagation_seconds')
        if propagation:
            env['CERTMATE_DNS_PROPAGATION_SECONDS'] = str(
                clamp_propagation_seconds(propagation, self.default_propagation_seconds))

    @property
    def default_propagation_seconds(self) -> int:
        return 60

    def configure_certbot_arguments(self, cmd: list, credentials_file: Optional[Path], domain_alias: Optional[str] = None) -> None:
        if not credentials_file:
            raise ValueError("PowerDNS needs the hook config create_config_file writes")
        cmd.extend(manual_hook_arguments(
            Path(__file__).with_name('powerdns_dns_hook.py'), credentials_file))
        self._note_domain_alias(domain_alias)

class DigitalOceanStrategy(DNSProviderStrategy):
    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        return create_digitalocean_config(config_data.get('api_token', ''))

    @property
    def plugin_name(self) -> str:
        return 'dns-digitalocean'

class LinodeStrategy(DNSProviderStrategy):
    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        return create_linode_config(config_data.get('api_key', ''))

    @property
    def plugin_name(self) -> str:
        return 'dns-linode'

class EdgeDNSStrategy(DNSProviderStrategy):
    """Akamai Edge DNS strategy.

    Uses the certbot-plugin-edgedns package (akamai/certbot-plugin-edgedns),
    which registers itself with certbot under the plugin name ``edgedns`` and
    expects a standard Akamai EdgeGrid ``.edgerc`` credentials file with a
    ``[default]`` section.
    """

    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        return create_edgedns_config(
            config_data.get('client_token', ''),
            config_data.get('client_secret', ''),
            config_data.get('access_token', ''),
            config_data.get('host', ''),
        )

    @property
    def plugin_name(self) -> str:
        return 'edgedns'

    @property
    def default_propagation_seconds(self) -> int:
        # The plugin's own default, and half of what its docs suggest (240).
        # 90 was not enough for Edge DNS to reach all of its authoritative
        # nameservers before the CA looked (#974).
        return 180

    def configure_certbot_arguments(self, cmd: list, credentials_file: Optional[Path], domain_alias: Optional[str] = None) -> None:
        cmd.extend(['--authenticator', self.plugin_name])
        if credentials_file:
            cmd.extend([f'--{self.plugin_name}-credentials', str(credentials_file)])

        if domain_alias:
            logger.info(
                f"DNS alias '{domain_alias}' requested for Akamai Edge DNS — ensure a CNAME "
                f"from _acme-challenge.<domain> to _acme-challenge.{domain_alias} exists."
            )

class GandiStrategy(DNSProviderStrategy):
    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        return create_gandi_config(config_data.get('api_token', ''))

    @property
    def plugin_name(self) -> str:
        return 'dns-gandi'
    
    @property
    def default_propagation_seconds(self) -> int:
        return 180

class OVHStrategy(DNSProviderStrategy):
    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        return create_ovh_config(
            config_data.get('endpoint', ''),
            config_data.get('application_key', ''),
            config_data.get('application_secret', ''),
            config_data.get('consumer_key', ''),
        )

    @property
    def plugin_name(self) -> str:
        return 'dns-ovh'
    
    @property
    def default_propagation_seconds(self) -> int:
        return 180

class NamecheapStrategy(DNSProviderStrategy):
    """Namecheap DNS strategy.

    WARNING: The ``certbot-dns-namecheap`` PyPI package (v1.0.0, alpha) only
    supports Python 2.7-3.8 and is incompatible with certbot 2.x / Python 3.12.
    Users should prefer acme-dns or manual DNS challenge for Namecheap domains.
    """

    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        return create_namecheap_config(
            config_data.get('username', ''),
            config_data.get('api_key', ''),
        )

    @property
    def plugin_name(self) -> str:
        return 'dns-namecheap'
    
    @property
    def default_propagation_seconds(self) -> int:
        return 300

    def configure_certbot_arguments(self, cmd: list, credentials_file: Optional[Path], domain_alias: Optional[str] = None) -> None:
        cmd.extend(['--authenticator', self.plugin_name])
        if credentials_file:
            cmd.extend([f'--{self.plugin_name}-credentials', str(credentials_file)])

        if domain_alias:
            logger.info(
                f"DNS alias '{domain_alias}' requested for Namecheap — ensure a CNAME "
                f"from _acme-challenge.<domain> to _acme-challenge.{domain_alias} exists."
            )

class ArvanCloudStrategy(DNSProviderStrategy):
    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        return create_arvancloud_config(config_data.get('api_key', ''))

    @property
    def plugin_name(self) -> str:
        return 'dns-arvancloud'

class InfomaniakStrategy(DNSProviderStrategy):
    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        return create_infomaniak_config(config_data.get('api_token', ''))

    @property
    def plugin_name(self) -> str:
        return 'dns-infomaniak'
    
    @property
    def default_propagation_seconds(self) -> int:
        return 300

    def configure_certbot_arguments(self, cmd: list, credentials_file: Optional[Path], domain_alias: Optional[str] = None) -> None:
        cmd.extend(['--authenticator', self.plugin_name])
        if credentials_file:
            cmd.extend([f'--{self.plugin_name}-credentials', str(credentials_file)])

        if domain_alias:
            logger.info(
                f"DNS alias '{domain_alias}' requested for Infomaniak — ensure a CNAME "
                f"from _acme-challenge.<domain> to _acme-challenge.{domain_alias} exists."
            )

class AcmeDNSStrategy(DNSProviderStrategy):
    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        return create_acme_dns_config(
            config_data.get('api_url', ''),
            config_data.get('username', ''),
            config_data.get('password', ''),
            config_data.get('subdomain', ''),
        )

    @property
    def plugin_name(self) -> str:
        # Note: ACME-DNS is a unique snowflake that doesn't follow dns- prefix convention in certmate args logic
        # But for strategy, we return the base name
        return 'acme-dns'
    
    @property
    def default_propagation_seconds(self) -> int:
        return 30

    def configure_certbot_arguments(self, cmd: list, credentials_file: Optional[Path], domain_alias: Optional[str] = None) -> None:
        # Unreachable by design. There is no working certbot authenticator for
        # acme-dns: the published ``certbot-acme-dns`` package exposes only
        # --acme-dns-server / --acme-dns-propagation-seconds / --acme-dns-is-trusted
        # and never implements a credentials-file option, so the
        # ``--acme-dns-credentials`` this method used to emit was rejected by
        # certbot's argument parser and acme-dns issuance always failed
        # (issue #466). CertificateManager routes acme-dns through the native
        # hook instead — see CertificateManager._acme_dns_native_alias. Failing
        # loudly here keeps a future refactor from silently restoring the
        # broken flags.
        raise RuntimeError(
            "acme-dns does not use a certbot authenticator; it is driven by "
            "CertMate's native DNS hook. This is a bug in the caller: issuance "
            "and renewal must route through _acme_dns_native_alias."
        )

class DuckDNSStrategy(DNSProviderStrategy):
    """DuckDNS free DDNS provider via certbot-dns-duckdns plugin.

    DuckDNS gives anyone a free ``<name>.duckdns.org`` subdomain, which is
    the canonical "I don't own a domain" path to a publicly-trusted cert.
    Only the apex account token is required; the same token can issue
    certificates for any subdomain the account owns, including wildcards.
    """

    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        return create_duckdns_config(config_data.get('api_token', ''))

    @property
    def plugin_name(self) -> str:
        return 'dns-duckdns'

    @property
    def default_propagation_seconds(self) -> int:
        # Plugin default is 30s but DuckDNS propagation occasionally exceeds
        # that under load; 60s gives a safer margin without being disruptive.
        return 60

    def configure_certbot_arguments(self, cmd: list, credentials_file: Optional[Path], domain_alias: Optional[str] = None) -> None:
        # certbot-dns-duckdns exposes multiple --dns-duckdns-* options
        # (credentials, token, token-env, propagation-seconds, no-txt-restore),
        # which makes the bare --dns-duckdns selector flag ambiguous to
        # certbot's argparse. Select the plugin via --authenticator instead.
        cmd.extend(['--authenticator', 'dns-duckdns'])
        if credentials_file:
            cmd.extend(['--dns-duckdns-credentials', str(credentials_file)])

        if domain_alias:
            logger.info(
                f"DNS alias '{domain_alias}' requested for DuckDNS — ensure a CNAME "
                f"from _acme-challenge.<domain> to _acme-challenge.{domain_alias} exists."
            )


class GenericMultiProviderStrategy(DNSProviderStrategy):
    # CertMate provider name -> certbot entry-point name, where the plugin
    # does not follow the dns-<provider> convention. Everything keyed on the
    # plugin name (--authenticator, --<name>-credentials,
    # --<name>-propagation-seconds, the installed-plugin check, and the
    # dns_<name>_* ini key prefix in _MULTI_PROVIDER_TEMPLATE_MAP) must use
    # the entry-point name: certbot-dns-dynudns registers 'dns-dynu'
    # (setup.py entry_points), so 'dns-dynudns' selects nothing.
    _PLUGIN_NAME_OVERRIDES = {'dynudns': 'dns-dynu'}

    def __init__(self, provider_name: str):
        self.provider_name = provider_name

    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        return create_multi_provider_config(self.provider_name, config_data)

    @property
    def plugin_name(self) -> str:
        return self._PLUGIN_NAME_OVERRIDES.get(
            self.provider_name, f'dns-{self.provider_name}')


class CustomScriptStrategy(DNSProviderStrategy):
    """Admin-supplied DNS hook scripts via certbot --manual (#286).

    Covers any DNS provider without a certbot plugin (OCI, in-house DNS,
    appliance APIs, ...): the admin points CertMate at an auth script and
    an optional cleanup script, and certbot invokes them with
    CERTBOT_DOMAIN / CERTBOT_VALIDATION in the environment exactly as
    documented for --manual-auth-hook. The auth script is responsible for
    creating the _acme-challenge TXT record AND waiting until it has
    propagated — certbot does not sleep between hook and validation.

    Trust model: same as deploy hooks — the script paths are configured by
    an authenticated admin and execute with CertMate's privileges. The
    paths are validated at issuance time (absolute, existing, executable,
    not world-writable) so a typo or a tampered-permissions file fails
    loudly instead of producing a baffling certbot error. certbot executes
    manual hooks THROUGH THE SHELL (subprocess shell=True) and validates
    them by splitting on whitespace, so paths containing whitespace or any
    shell metacharacter are rejected outright — they cannot work even
    quoted, and rejecting them here beats certbot's cryptic
    HookCommandNotFound on a truncated token.

    Renewals pass the hooks configured today, as create does (#666, D6),
    rather than relying on certbot replaying the paths it persisted in the
    per-domain renewal conf at issue time: a script moved after issuance
    only needs its new path in Settings.
    """

    def __init__(self):
        self._auth_hook: Optional[str] = None
        self._cleanup_hook: Optional[str] = None

    @staticmethod
    def _validated_hook_path(path_value: Optional[str], label: str) -> Optional[str]:
        if not path_value or not str(path_value).strip():
            return None
        path = Path(str(path_value).strip())
        if not path.is_absolute():
            raise ValueError(f"custom-script {label} must be an absolute path: {path}")
        if not path.is_file():
            raise ValueError(f"custom-script {label} does not exist: {path}")
        if not os.access(path, os.X_OK):
            raise ValueError(f"custom-script {label} is not executable: {path}")
        if shlex.quote(str(path)) != str(path):
            # certbot executes manual hooks through the shell AND its hook
            # validation splits the command on whitespace, so a path with
            # spaces or shell metacharacters cannot work even when quoted.
            # Failing here gives a clear message instead of certbot's
            # HookCommandNotFound on a truncated token.
            raise ValueError(
                f"custom-script {label} path contains whitespace or shell "
                f"metacharacters, which certbot's shell-based hook execution "
                f"cannot handle: {path}. Use a path containing only letters, "
                f"digits, '/', '.', '_' and '-'."
            )
        mode = path.stat().st_mode
        if mode & 0o002:
            raise ValueError(
                f"custom-script {label} is world-writable ({oct(mode & 0o777)}): {path}. "
                f"Refusing to execute a script anyone on the host can modify."
            )
        if mode & 0o020:
            # Same trust boundary as the world-writable branch above: the
            # script runs with CertMate's privileges, and any group member
            # who can rewrite it gets those privileges. A warning here was
            # advice nobody reads at issuance time; refuse instead.
            raise ValueError(
                f"custom-script {label} is group-writable ({oct(mode & 0o777)}): {path}. "
                f"Refusing to execute a script other group members can modify; "
                f"chmod 755 or stricter."
            )
        return str(path)

    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        # The "credentials" are the hook paths themselves; validate them and
        # keep them on the instance for configure_certbot_arguments. No temp
        # credentials file is needed.
        self._auth_hook = self._validated_hook_path(config_data.get('auth_hook'), 'auth hook')
        if not self._auth_hook:
            raise ValueError(
                "custom-script DNS provider requires an 'auth_hook' script path"
            )
        self._cleanup_hook = self._validated_hook_path(config_data.get('cleanup_hook'), 'cleanup hook')
        return None

    @property
    def plugin_name(self) -> str:
        # 'manual' is a certbot core feature, not an installable plugin —
        # the plugin-installed preflight skips it (see certificates.py).
        return 'manual'

    @property
    def supports_propagation_seconds_flag(self) -> bool:
        # --manual has no propagation flag; waiting is the auth hook's job.
        return False

    @property
    def propagation_via_environment(self) -> bool:
        return True

    def configure_certbot_arguments(self, cmd: list, credentials_file: Optional[Path], domain_alias: Optional[str] = None) -> None:
        if not self._auth_hook:
            raise ValueError(
                "CustomScriptStrategy.configure_certbot_arguments called "
                "before create_config_file validated the hook paths"
            )
        # The validated paths are shell-safe by construction (validation
        # rejects anything shlex.quote would alter), so raw emission is
        # safe for certbot's shell-based hook execution AND survives its
        # whitespace-splitting hook validation, which a quoted spaced path
        # would not.
        cmd.extend([
            '--manual',
            '--preferred-challenges', 'dns',
            '--manual-auth-hook', self._auth_hook,
        ])
        if self._cleanup_hook:
            cmd.extend(['--manual-cleanup-hook', self._cleanup_hook])

    def prepare_environment(self, env: Dict[str, str], config_data: Dict[str, Any]) -> None:
        # Optional hint for scripts that prefer a configurable sleep over
        # polling their DNS API: surfaces the account-level setting.
        propagation = config_data.get('propagation_seconds')
        if propagation:
            env['CERTMATE_DNS_PROPAGATION_SECONDS'] = str(
                clamp_propagation_seconds(propagation,
                                          self.default_propagation_seconds))

def acme_webroot_dir() -> Path:
    """Absolute filesystem root for HTTP-01 webroot challenges.

    Single source of truth for the three call sites that must agree or
    issuance silently fails: the certbot ``--webroot`` argument (where certbot
    writes the token), the challenge-directory pre-creation in
    ``CertificateManager``, and the Flask route that serves
    ``/.well-known/acme-challenge/<token>`` (see ``modules/web/routes.py`` and
    ``modules/factory.py``). Override the location with the
    ``ACME_CHALLENGES_DIR`` environment variable; the default keeps the
    historical ``<cwd>/data/acme-challenges`` path.
    """
    return Path(os.environ.get('ACME_CHALLENGES_DIR', 'data/acme-challenges')).resolve()


class HTTP01Strategy(DNSProviderStrategy):
    """HTTP-01 challenge using certbot --webroot plugin.

    No DNS credentials needed. CertMate serves challenge files
    via /.well-known/acme-challenge/<token> and certbot writes
    them to the webroot directory (see ``acme_webroot_dir``).
    """

    @property
    def plugin_name(self) -> str:
        return 'webroot'

    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        return None  # No credentials needed

    def configure_certbot_arguments(self, cmd: list, credentials_file: Optional[Path], domain_alias: Optional[str] = None) -> None:
        cmd.extend(['--webroot', '-w', str(acme_webroot_dir())])

    def prepare_environment(self, env: Dict[str, str], config_data: Dict[str, Any]) -> None:
        pass  # No env vars needed

    @property
    def default_propagation_seconds(self) -> int:
        return 0  # No propagation needed for HTTP-01


class PrevalidatedStrategy(DNSProviderStrategy):
    """Certbot manual mode for an ACME order already authorized by the CA.

    Manual needs a hook in non-interactive mode even when every authorization
    is valid. Certbot never invokes it for valid authorizations; if an order
    contains a pending one, /usr/bin/false cannot publish a DNS challenge.
    """

    @property
    def plugin_name(self) -> str:
        return 'manual'

    @property
    def supports_propagation_seconds_flag(self) -> bool:
        return False

    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        return None

    def configure_certbot_arguments(self, cmd: list, credentials_file: Optional[Path],
                                    domain_alias: Optional[str] = None) -> None:
        cmd.extend(['--manual', '--preferred-challenges', 'dns',
                    '--manual-auth-hook', '/usr/bin/false'])


class SolidServerStrategy(DNSProviderStrategy):
    """EfficientIP SOLIDserver DNS strategy using custom hook script."""

    def create_config_file(self, config_data: Dict[str, Any]) -> Optional[Path]:
        return None

    @property
    def plugin_name(self) -> str:
        return 'manual'

    @property
    def supports_propagation_seconds_flag(self) -> bool:
        return False

    def configure_certbot_arguments(self, cmd: list, credentials_file: Optional[Path], domain_alias: Optional[str] = None) -> None:
        script_path = str(Path('scripts/solidserver_hook.py').resolve())
        cmd.extend([
            '--manual',
            '--preferred-challenges', 'dns',
            '--manual-auth-hook', f'{sys.executable} {script_path} auth',
            '--manual-cleanup-hook', f'{sys.executable} {script_path} cleanup'
        ])

    def prepare_environment(self, env: Dict[str, str], config_data: Dict[str, Any]) -> None:
        env['SOLIDSERVER_HOST'] = config_data.get('host', '')
        env['SOLIDSERVER_USERNAME'] = config_data.get('username', '')
        env['SOLIDSERVER_PASSWORD'] = config_data.get('password', '')
        env['SOLIDSERVER_DNS_NAME'] = config_data.get('dns_name', '')
        env['SOLIDSERVER_DNSVIEW_NAME'] = config_data.get('dnsview_name', '')
        if config_data.get('propagation_seconds'):
            env['CERTMATE_DNS_PROPAGATION_SECONDS'] = str(
                clamp_propagation_seconds(config_data['propagation_seconds'],
                                          self.default_propagation_seconds))


class DNSStrategyFactory:
    """Factory to get the correct strategy for a provider"""

    _strategies = {
        'cloudflare': CloudflareStrategy,
        'route53': Route53Strategy,
        'azure': AzureStrategy,
        'google': GoogleStrategy,
        'powerdns': PowerDNSStrategy,
        'digitalocean': DigitalOceanStrategy,
        'linode': LinodeStrategy,
        'edgedns': EdgeDNSStrategy,
        'gandi': GandiStrategy,
        'ovh': OVHStrategy,
        'namecheap': NamecheapStrategy,
        'arvancloud': ArvanCloudStrategy,
        'infomaniak': InfomaniakStrategy,
        'acme-dns': AcmeDNSStrategy,
        'duckdns': DuckDNSStrategy,
        'solidserver': SolidServerStrategy,
        'custom-script': CustomScriptStrategy,
        'http-01': HTTP01Strategy,
    }
    
    @classmethod
    def get_strategy(cls, provider_name: str) -> DNSProviderStrategy:
        strategy_class = cls._strategies.get(provider_name)
        if strategy_class:
            return strategy_class()
        return GenericMultiProviderStrategy(provider_name)
