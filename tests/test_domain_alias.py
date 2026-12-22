import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from modules.core.certificates import CertificateManager
from modules.core import dns_alias_hook
from modules.core.shell import MockShellExecutor


pytestmark = [pytest.mark.unit]


CORE_ALIAS_PROVIDERS = [
    'cloudflare', 'route53', 'azure', 'google', 'powerdns', 'digitalocean',
    'linode', 'edgedns', 'gandi', 'ovh', 'namecheap', 'arvancloud',
    'infomaniak', 'acme-dns', 'duckdns', 'rfc2136',
]


def _provider_config(provider):
    if provider == 'cloudflare':
        return {'api_token': 'cf-token'}
    if provider == 'route53':
        return {'access_key_id': 'aws-key', 'secret_access_key': 'aws-secret'}
    if provider == 'azure':
        return {
            'subscription_id': 'sub',
            'resource_group': 'rg',
            'tenant_id': 'tenant',
            'client_id': 'client',
            'client_secret': 'secret',
        }
    if provider == 'google':
        return {
            'project_id': 'project',
            'service_account_key': '{"client_email":"svc@example.com","private_key":"key"}',
        }
    if provider == 'powerdns':
        return {'api_url': 'https://powerdns.example.com:8081', 'api_key': 'pdns-key'}
    if provider == 'digitalocean':
        return {'api_token': 'do-token'}
    if provider == 'linode':
        return {'api_key': 'linode-key'}
    if provider == 'edgedns':
        return {
            'client_token': 'client-token',
            'client_secret': 'client-secret',
            'access_token': 'access-token',
            'host': 'akab-host',
        }
    if provider == 'gandi':
        return {'api_token': 'gandi-token'}
    if provider == 'ovh':
        return {
            'endpoint': 'ovh-eu',
            'application_key': 'app-key',
            'application_secret': 'app-secret',
            'consumer_key': 'consumer-key',
        }
    if provider == 'namecheap':
        return {'username': 'namecheap-user', 'api_key': 'namecheap-key', 'client_ip': '127.0.0.1'}
    if provider == 'arvancloud':
        return {'api_key': 'arvan-key'}
    if provider == 'infomaniak':
        return {'api_token': 'infomaniak-token'}
    if provider == 'acme-dns':
        return {
            'api_url': 'https://auth.acme-dns.io',
            'username': 'acme-user',
            'password': 'acme-password',
            'subdomain': 'certmate-validation.example.net',
        }
    if provider == 'duckdns':
        return {'api_token': 'duck-token'}
    return {'nameserver': '127.0.0.1', 'tsig_key': 'key', 'tsig_secret': 'secret'}


def _manager(tmp_path, provider='cloudflare'):
    settings_mgr = MagicMock()
    settings_mgr.load_settings.return_value = {
        'default_ca': 'letsencrypt',
        'challenge_type': 'dns-01',
        'dns_propagation_seconds': {provider: 1},
    }
    settings_mgr.get_domain_dns_provider.return_value = provider

    dns_mgr = MagicMock()
    dns_mgr.get_dns_provider_account_config.return_value = (
        _provider_config(provider),
        'production',
    )

    shell = MockShellExecutor()
    shell.set_next_result(returncode=0)

    return CertificateManager(
        cert_dir=tmp_path,
        settings_manager=settings_mgr,
        dns_manager=dns_mgr,
        storage_manager=None,
        ca_manager=None,
        shell_executor=shell,
    ), shell


def _d_flags(cmd):
    return [cmd[i + 1] for i in range(len(cmd)) if cmd[i] == '-d']


@pytest.mark.parametrize(
    ('provider', 'plugin_flag', 'credentials_flag'),
    [
        ('cloudflare', '--dns-cloudflare', '--dns-cloudflare-credentials'),
        ('route53', '--dns-route53', '--dns-route53-credentials'),
    ],
)
def test_domain_alias_uses_manual_hook_not_provider_plugin(tmp_path, provider, plugin_flag, credentials_flag):
    mgr, shell = _manager(tmp_path, provider=provider)

    with patch('modules.core.certificates.check_certbot_plugin_installed', return_value=True):
        result = mgr.create_certificate(
            domain='app.certmate.example',
            email='test@example.com',
            dns_provider=provider,
            staging=True,
            domain_alias='certmate-validation.example.net',
        )

    assert result['success'] is True
    cmd = shell.commands_executed[0].split()
    assert _d_flags(cmd) == ['app.certmate.example']
    assert '--manual' in cmd
    assert '--manual-auth-hook' in cmd
    assert '--manual-cleanup-hook' in cmd
    assert plugin_flag not in cmd
    assert credentials_flag not in cmd
    assert f'{plugin_flag}-propagation-seconds' not in cmd


@pytest.mark.parametrize('provider', CORE_ALIAS_PROVIDERS)
def test_domain_alias_all_core_providers_use_manual_hook(tmp_path, provider):
    mgr, shell = _manager(tmp_path, provider=provider)

    with patch('modules.core.certificates.check_certbot_plugin_installed', return_value=True):
        result = mgr.create_certificate(
            domain='app.certmate.example',
            email='test@example.com',
            dns_provider=provider,
            staging=True,
            domain_alias='certmate-validation.example.net',
        )

    assert result['success'] is True
    cmd = shell.commands_executed[0].split()
    assert '--manual' in cmd
    assert '--manual-auth-hook' in cmd
    assert result['domain'] == 'app.certmate.example'


def test_domain_alias_does_not_require_provider_certbot_plugin(tmp_path):
    mgr, shell = _manager(tmp_path, provider='powerdns')

    with patch('modules.core.certificates.check_certbot_plugin_installed') as plugin_check:
        result = mgr.create_certificate(
            domain='app.certmate.example',
            email='test@example.com',
            dns_provider='powerdns',
            staging=True,
            domain_alias='certmate-validation.example.net',
        )

    assert result['success'] is True
    plugin_check.assert_not_called()
    assert '--manual' in shell.commands_executed[0].split()


@pytest.mark.parametrize(
    ('provider', 'expected_secret'),
    [
        ('cloudflare', '"api_token": "cf-token"'),
        ('powerdns', '"api_key": "pdns-key"'),
        ('route53', '"access_key_id": "aws-key"'),
    ],
)
def test_domain_alias_hook_config_contains_provider_alias_and_is_cleaned_up(tmp_path, provider, expected_secret):
    mgr, shell = _manager(tmp_path, provider=provider)
    captured = {}
    original = CertificateManager._configure_dns_alias_arguments

    def capture_config(cmd, hook_config):
        captured['path'] = Path(hook_config)
        captured['content'] = captured['path'].read_text()
        original(cmd, hook_config)

    with patch('modules.core.certificates.check_certbot_plugin_installed', return_value=True), \
         patch.object(CertificateManager, '_configure_dns_alias_arguments', side_effect=capture_config):
        mgr.create_certificate(
            domain='app.certmate.example',
            email='test@example.com',
            dns_provider=provider,
            staging=True,
            domain_alias='certmate-validation.example.net',
        )

    assert f'"provider": "{provider}"' in captured['content']
    assert '"domain_alias": "certmate-validation.example.net"' in captured['content']
    assert expected_secret in captured['content']
    assert '"config":' in captured['content']
    assert not captured['path'].exists()


@pytest.mark.parametrize('auth_mode', ['access_keys', 'iam_role'])
def test_route53_hosted_zone_id_reaches_the_alias_hook(tmp_path, auth_mode):
    """The account's hosted_zone_id is in the configuration the hook reads,
    in both modes (iam_role strips the key fields, and only them)."""
    mgr, _ = _manager(tmp_path, provider='route53')
    mgr.dns_manager.get_dns_provider_account_config.return_value = (
        {**_provider_config('route53'), 'auth_mode': auth_mode,
         'hosted_zone_id': 'ZDELEGATED'}, 'production')
    captured = {}

    def capture_config(cmd, hook_config):
        captured['config'] = json.loads(Path(hook_config).read_text())['config']

    with patch('modules.core.certificates.check_certbot_plugin_installed', return_value=True), \
         patch.object(CertificateManager, '_configure_dns_alias_arguments', side_effect=capture_config):
        mgr.create_certificate(domain='app.certmate.example', email='test@example.com',
                               dns_provider='route53', staging=True,
                               domain_alias='test.example.net.acme-val.example.com')

    assert captured['config']['hosted_zone_id'] == 'ZDELEGATED'


def test_the_account_api_stores_and_clears_the_route53_hosted_zone_id():
    """Through the real application: the create stores the field, the lookup
    issuance uses returns it, and an update that sends it empty clears it."""
    from tests import contract_support
    app, token = contract_support.build_app()
    client = app.test_client()
    client.environ_base['HTTP_AUTHORIZATION'] = f'Bearer {token}'
    dns = app.extensions['certmate_container'].managers['dns']

    created = client.post('/api/dns/route53/accounts', json={'account_id': 'aliases', 'config': {
        'name': 'Aliases', 'access_key_id': 'AKIAEXAMPLE', 'secret_access_key': 'x' * 40,
        'hosted_zone_id': 'ZDELEGATED'}})
    assert created.status_code == 200, created.get_json()
    config, account_id = dns.get_dns_provider_account_config('route53', 'aliases')
    assert (account_id, config['hosted_zone_id']) == ('aliases', 'ZDELEGATED')

    updated = client.put('/api/dns/route53/accounts/aliases', json={'hosted_zone_id': ''})
    assert updated.status_code == 200, updated.get_json()
    config, _ = dns.get_dns_provider_account_config('route53', 'aliases')
    assert not config.get('hosted_zone_id')
    assert config['access_key_id'] == 'AKIAEXAMPLE'


def test_a_flat_route53_hosted_zone_id_moves_into_the_default_account():
    """Written flat beside `accounts`, as the settings API's Route53Config
    shape allows, it would be saved where issuance never reads it."""
    from modules.core.settings import SettingsManager
    stored = {'dns_providers': {'route53': {
        'access_key_id': 'aws-key', 'secret_access_key': 'aws-secret',
        'hosted_zone_id': 'ZDELEGATED'}}}
    migrated = SettingsManager.__new__(SettingsManager).migrate_dns_providers_to_multi_account(stored)
    route53 = migrated['dns_providers']['route53']
    assert route53['accounts']['default']['hosted_zone_id'] == 'ZDELEGATED'
    assert 'hosted_zone_id' not in route53


def test_domain_alias_metadata_is_saved_for_ui_and_renewal_audit(tmp_path):
    mgr, _ = _manager(tmp_path, provider='cloudflare')

    with patch('modules.core.certificates.check_certbot_plugin_installed', return_value=True):
        result = mgr.create_certificate(
            domain='app.certmate.example',
            email='test@example.com',
            dns_provider='cloudflare',
            staging=True,
            domain_alias='certmate-validation.example.net',
        )

    metadata = json.loads((tmp_path / 'app.certmate.example' / 'metadata.json').read_text())
    assert result['success'] is True
    assert metadata['domain_alias'] == 'certmate-validation.example.net'
    assert metadata['alias_dns_provider'] == 'cloudflare'


def test_certificate_info_includes_alias_metadata(tmp_path):
    mgr, shell = _manager(tmp_path, provider='cloudflare')
    shell.set_next_result(returncode=0, stdout='notAfter=Aug  6 00:00:00 2026 GMT\n')

    info = mgr._parse_certificate_info(
        'app.certmate.example',
        b'fake certificate content',
        {
            'dns_provider': 'cloudflare',
            'domain_alias': 'certmate-validation.example.net',
            'alias_dns_provider': 'cloudflare',
        },
    )

    assert info['exists'] is True
    assert info['dns_provider'] == 'cloudflare'
    assert info['domain_alias'] == 'certmate-validation.example.net'
    assert info['alias_dns_provider'] == 'cloudflare'


def test_domain_alias_renewal_rebuilds_manual_hook_from_metadata(tmp_path):
    mgr, shell = _manager(tmp_path, provider='cloudflare')
    domain_dir = tmp_path / 'app.certmate.example'
    domain_dir.mkdir()
    (domain_dir / 'cert.pem').write_text('fake certificate content')
    (domain_dir / 'metadata.json').write_text(json.dumps({
        'domain': 'app.certmate.example',
        'dns_provider': 'cloudflare',
        'domain_alias': 'certmate-validation.example.net',
        'alias_dns_provider': 'cloudflare',
        'account_id': 'production',
    }))

    captured = {}
    original = CertificateManager._configure_dns_alias_arguments

    def capture_config(cmd, hook_config):
        captured['path'] = Path(hook_config)
        captured['content'] = captured['path'].read_text()
        original(cmd, hook_config)

    with patch.object(CertificateManager, '_configure_dns_alias_arguments', side_effect=capture_config):
        result = mgr.renew_certificate('app.certmate.example')

    cmd = shell.commands_executed[0].split()
    assert result['success'] is True
    assert '--manual' in cmd
    assert '--manual-auth-hook' in cmd
    assert '"domain_alias": "certmate-validation.example.net"' in captured['content']
    assert '"provider": "cloudflare"' in captured['content']
    assert mgr.dns_manager.get_dns_provider_account_config.call_args.args[:2] == ('cloudflare', 'production')
    assert not captured['path'].exists()


def test_dns_alias_expectations_include_sans_and_dedupe_wildcard():
    expectations = CertificateManager.build_dns_alias_expectations(
        'app.certmate.example',
        'certmate-test-validation.example.net',
        san_domains=['*.app.certmate.example', 'api.certmate.example'],
    )

    assert expectations == [
        {
            'source': '_acme-challenge.app.certmate.example',
            'expected_target': '_acme-challenge.certmate-test-validation.example.net',
        },
        {
            'source': '_acme-challenge.api.certmate.example',
            'expected_target': '_acme-challenge.certmate-test-validation.example.net',
        },
    ]


def test_dns_alias_check_reports_missing_and_ok_records(tmp_path):
    mgr, _ = _manager(tmp_path, provider='cloudflare')
    answers = {
        '_acme-challenge.app.certmate.example': [
            '_acme-challenge.certmate-test-validation.example.net.'
        ],
        '_acme-challenge.api.certmate.example': [],
    }

    with patch.object(CertificateManager, '_resolve_cname', side_effect=lambda source: answers[source]):
        result = mgr.check_dns_alias_records(
            'app.certmate.example',
            'certmate-test-validation.example.net',
            san_domains=['api.certmate.example'],
        )

    assert result['ok'] is False
    assert result['checks'][0]['ok'] is True
    assert result['checks'][1]['status'] == 'missing'
    assert result['checks'][1]['source'] == '_acme-challenge.api.certmate.example'


def test_domain_alias_rejects_unsupported_provider(tmp_path):
    # hetzner is a real DNS provider but has no alias-zone writer.
    mgr, _ = _manager(tmp_path, provider='hetzner')

    with patch('modules.core.certificates.check_certbot_plugin_installed', return_value=True):
        with pytest.raises(RuntimeError) as exc_info:
            mgr.create_certificate(
                domain='example.com',
                email='test@example.com',
                dns_provider='hetzner',
                staging=True,
                domain_alias='validation.example.org',
            )

    assert 'does not support this DNS provider yet' in str(exc_info.value)


def test_domain_alias_missing_provider_credentials_fails_before_certbot(tmp_path):
    mgr, shell = _manager(tmp_path, provider='digitalocean')
    mgr.dns_manager.get_dns_provider_account_config.return_value = ({'api_token': ''}, 'production')

    with patch('modules.core.certificates.check_certbot_plugin_installed', return_value=True):
        with pytest.raises(ValueError) as exc_info:
            mgr.create_certificate(
                domain='example.com',
                email='test@example.com',
                dns_provider='digitalocean',
                staging=True,
                domain_alias='validation.example.org',
            )

    assert 'digitalocean DNS alias mode requires: api_token' in str(exc_info.value)
    assert shell.commands_executed == []


def test_acme_dns_alias_mismatch_fails_before_certbot(tmp_path):
    mgr, shell = _manager(tmp_path, provider='acme-dns')

    with patch('modules.core.certificates.check_certbot_plugin_installed', return_value=True):
        with pytest.raises(ValueError) as exc_info:
            mgr.create_certificate(
                domain='example.com',
                email='test@example.com',
                dns_provider='acme-dns',
                staging=True,
                domain_alias='other.example.org',
            )

    assert "ACME-DNS domain_alias must match configured subdomain" in str(exc_info.value)
    assert shell.commands_executed == []


@pytest.mark.parametrize(
    ('provider', 'expected_lexicon_provider', 'expected_key', 'expected_value'),
    [
        ('cloudflare', 'cloudflare', 'auth_token', 'cf-token'),
        ('route53', 'route53', 'auth_access_key', 'aws-key'),
        ('azure', 'azure', 'auth_subscription_id', 'sub'),
        ('google', 'googleclouddns', 'project_id', 'project'),
        ('powerdns', 'powerdns', 'pdns_server', 'https://powerdns.example.com:8081'),
        ('digitalocean', 'digitalocean', 'auth_token', 'do-token'),
        ('linode', 'linode', 'auth_token', 'linode-key'),
        ('gandi', 'gandi', 'api_protocol', 'rest'),
        ('ovh', 'ovh', 'auth_entrypoint', 'ovh-eu'),
        ('namecheap', 'namecheap', 'auth_client_ip', '127.0.0.1'),
        ('arvancloud', 'arvancloud', 'auth_token', 'arvan-key'),
        ('infomaniak', 'infomaniak', 'auth_token', 'infomaniak-token'),
        ('duckdns', 'duckdns', 'auth_token', 'duck-token'),
    ],
)
def test_lexicon_alias_config_mapping(provider, expected_lexicon_provider, expected_key, expected_value):
    config = dns_alias_hook._lexicon_config(
        provider,
        'certmate-validation.example.net',
        _provider_config(provider),
    )

    assert config['provider_name'] == expected_lexicon_provider
    assert config['domain'] == 'certmate-validation.example.net'
    assert config[expected_key] == expected_value


def test_google_alias_config_encodes_service_account():
    config = dns_alias_hook._lexicon_config(
        'google',
        'certmate-validation.example.net',
        _provider_config('google'),
    )

    assert config['auth_service_account_info'].startswith('base64::')


def test_lexicon_alias_create_and_delete_use_target_record(monkeypatch):
    calls = []

    class FakeOperations:
        def create_record(self, rtype, name, content):
            calls.append(('create', rtype, name, content))

        def delete_record(self, identifier=None, rtype=None, name=None, content=None):
            calls.append(('delete', rtype, name, content))

    class FakeClient:
        def __init__(self, config):
            # config is a Lexicon ConfigResolver; resolve through it so the
            # test exercises the same key namespaces Lexicon itself reads.
            calls.append((
                'config',
                config.resolve('lexicon:provider_name'),
                config.resolve('lexicon:domain'),
                config.resolve('lexicon:cloudflare:auth_token'),
            ))

        def __enter__(self):
            return FakeOperations()

        def __exit__(self, exc_type, exc, tb):
            return False

    monkeypatch.setitem(__import__('sys').modules, 'lexicon.client', MagicMock(Client=FakeClient))
    hook_config = {
        'provider': 'cloudflare',
        'domain_alias': 'certmate-validation.example.net',
        'config': _provider_config('cloudflare'),
    }

    dns_alias_hook._lexicon_change(hook_config, 'validation-token', 'create')
    dns_alias_hook._lexicon_change(hook_config, 'validation-token', 'delete')

    # Provider credentials must resolve under the provider namespace, not be
    # lost — proves the nested ConfigResolver wiring is correct.
    assert ('config', 'cloudflare', 'certmate-validation.example.net',
            _provider_config('cloudflare')['api_token']) in calls
    assert ('create', 'TXT', '_acme-challenge.certmate-validation.example.net', 'validation-token') in calls
    assert ('delete', 'TXT', '_acme-challenge.certmate-validation.example.net', 'validation-token') in calls


def test_acme_dns_alias_requires_matching_subdomain(monkeypatch):
    calls = []
    monkeypatch.setattr(dns_alias_hook, '_json_request', lambda *args: calls.append(args) or {})

    dns_alias_hook._acme_dns_change(
        {
            'provider': 'acme-dns',
            'domain_alias': 'certmate-validation.example.net',
            'config': _provider_config('acme-dns'),
        },
        'validation-token',
        'create',
    )

    assert calls[0][0] == 'POST'
    assert calls[0][1] == 'https://auth.acme-dns.io/update'
    assert calls[0][3]['txt'] == 'validation-token'


def test_acme_dns_alias_rejects_non_matching_subdomain():
    with pytest.raises(dns_alias_hook.DNSAliasError):
        dns_alias_hook._acme_dns_change(
            {
                'provider': 'acme-dns',
                'domain_alias': 'other.example.org',
                'config': _provider_config('acme-dns'),
            },
            'validation-token',
            'create',
        )


def test_lexicon_alias_azure_passes_full_fqdn_for_dnspython_zone_resolution(monkeypatch):
    """Regression for #243: Azure alias mode must hand Lexicon the full alias
    FQDN together with resolve_zone_name, so Lexicon resolves the real
    (possibly sub-delegated) hosted zone via dnspython. The previous approach
    pre-resolved/guessed a zone and passed that instead, which Lexicon's
    tldextract then collapsed back to the registered domain — breaking
    issuance against a delegated validation zone."""
    calls = []

    class FakeOperations:
        def create_record(self, rtype, name, content):
            calls.append(('create', rtype, name, content))

        def delete_record(self, identifier=None, rtype=None, name=None, content=None):
            calls.append(('delete', rtype, name, content))

    class FakeClient:
        def __init__(self, config):
            # config is a Lexicon ConfigResolver. Resolve resolve_zone_name via
            # the exact key Lexicon's Client reads (lexicon:resolve_zone_name).
            # The previous flat-dict approach left this key in the provider
            # namespace, where Lexicon never looked, so it resolved to None and
            # the dnspython zone lookup never ran. See issue #243.
            calls.append((
                'config',
                config.resolve('lexicon:provider_name'),
                config.resolve('lexicon:domain'),
                config.resolve('lexicon:resolve_zone_name'),
                config.resolve('lexicon:azure:auth_subscription_id'),
            ))

        def __enter__(self):
            return FakeOperations()

        def __exit__(self, exc_type, exc, tb):
            return False

    monkeypatch.setitem(__import__('sys').modules, 'lexicon.client', MagicMock(Client=FakeClient))

    alias = 'domain.com.acme-validation.validationdomain.com'
    hook_config = {
        'provider': 'azure',
        'domain_alias': alias,
        'config': _provider_config('azure'),
    }

    dns_alias_hook._lexicon_change(hook_config, 'val-token', 'create')

    # Full FQDN handed to Lexicon, with dnspython zone resolution enabled at
    # the top-level lexicon: namespace, and credentials nested under azure:.
    assert ('config', 'azure', alias, True,
            _provider_config('azure')['subscription_id']) in calls
    assert ('create', 'TXT', f'_acme-challenge.{alias}', 'val-token') in calls


def test_azure_alias_lexicon_config_uses_dnspython_zone_resolution():
    """Regression for #243: Azure DNS-01 alias mode against a sub-delegated
    validation zone (e.g. acme-validation.example.net delegated under
    example.net) must resolve the real hosted zone via dnspython, not
    Lexicon's default tldextract — which collapses to the registered domain
    (example.net) that does not exist in the resource group."""
    cfg = dns_alias_hook._lexicon_config(
        'azure',
        'domain.com.acme-validation.example.net',
        {
            'subscription_id': 'sub', 'resource_group': 'rg', 'tenant_id': 't',
            'client_id': 'c', 'client_secret': 'secret',
        },
    )
    # dnspython SOA lookup instead of tldextract guess.
    assert cfg['resolve_zone_name'] is True
    # The full alias FQDN is passed; Lexicon resolves the owning zone from it.
    assert cfg['domain'] == 'domain.com.acme-validation.example.net'
    assert cfg['provider_name'] == 'azure'
    assert cfg['auth_subscription_id'] == 'sub'


def test_route53_alias_lexicon_config_uses_dnspython_zone_resolution():
    """#1681, the Route53 twin of the Azure test above: with no hosted zone ID
    the alias zone comes from a live SOA lookup, not from tldextract, which
    collapsed test.example.net.acme-val.example.com to example.com."""
    cfg = dns_alias_hook._lexicon_config(
        'route53', 'test.example.net.acme-val.example.com', _provider_config('route53'))
    assert cfg['resolve_zone_name'] is True
    assert 'zone_id' not in cfg
    assert cfg['domain'] == 'test.example.net.acme-val.example.com'
    assert cfg['provider_name'] == 'route53'


@pytest.mark.parametrize('hosted_zone_id', [
    'Z0123456789ABCDEFGHIJ', '/hostedzone/Z0123456789ABCDEFGHIJ', '  Z0123456789ABCDEFGHIJ  '])
def test_route53_alias_hosted_zone_id_names_the_zone_and_skips_the_lookup(hosted_zone_id):
    cfg = dns_alias_hook._lexicon_config(
        'route53', 'test.example.net.acme-val.example.com',
        {**_provider_config('route53'), 'hosted_zone_id': hosted_zone_id})
    assert cfg['zone_id'] == 'Z0123456789ABCDEFGHIJ'
    # No SOA lookup either: the operator named the zone.
    assert 'resolve_zone_name' not in cfg


@pytest.mark.parametrize('hosted_zone_id', [
    'acme-val.example.com', 'Z0123 456', 'hostedzone/Z0123', 'Z' * 33])
def test_route53_alias_hosted_zone_id_refuses_what_is_not_an_id(hosted_zone_id):
    with pytest.raises(dns_alias_hook.DNSAliasError, match='hosted_zone_id'):
        dns_alias_hook._lexicon_config(
            'route53', 'acme-val.example.com',
            {**_provider_config('route53'), 'hosted_zone_id': hosted_zone_id})


class _FakeRoute53:
    """The four Route53 calls Lexicon's route53 provider makes, recorded.
    The account holds the registered domain and, below it, the delegated
    validation zone of #1681."""

    ZONES = (('example.com', 'ZPARENT'), ('acme-val.example.com', 'ZDELEGATED'))

    def __init__(self, searchable=True):
        self.searchable = searchable
        self.calls = []

    def list_hosted_zones_by_name(self, **kwargs):
        self.calls.append(('list_hosted_zones_by_name',))
        assert self.searchable, 'a zone search ran although the hosted zone ID was given'
        return {'IsTruncated': False, 'HostedZones': [
            {'Id': f'/hostedzone/{zone_id}', 'Name': f'{name}.', 'Config': {'PrivateZone': False}}
            for name, zone_id in sorted(self.ZONES)]}

    def get_hosted_zone(self, Id):
        self.calls.append(('get_hosted_zone', Id))
        return {'HostedZone': {'Id': f'/hostedzone/{Id}'}}

    def list_resource_record_sets(self, **kwargs):
        self.calls.append(('list_resource_record_sets', kwargs['HostedZoneId']))
        return {'IsTruncated': False, 'ResourceRecordSets': []}

    def change_resource_record_sets(self, HostedZoneId, ChangeBatch):
        change = ChangeBatch['Changes'][0]
        self.calls.append(('change_resource_record_sets', HostedZoneId, change['Action'],
                           change['ResourceRecordSet']['Name']))
        return {}


@pytest.fixture
def real_lexicon_route53(monkeypatch):
    """Lexicon's own Client and route53 provider, with the AWS client, the
    resolver and the Public Suffix List kept off the network."""
    import dns.name
    import dns.resolver
    import tldextract
    from lexicon._private.providers import route53 as lexicon_route53

    fake = _FakeRoute53()
    monkeypatch.setattr(lexicon_route53, 'boto3',
                        MagicMock(client=lambda *args, **kwargs: fake), raising=False)
    offline = tldextract.TLDExtract
    monkeypatch.setattr(tldextract, 'TLDExtract', lambda *args, **kwargs: offline(
        cache_dir=None, suffix_list_urls=(), include_psl_private_domains=True))
    soa_lookups = []

    def zone_for_name(name, *args, **kwargs):
        # What a resolver that follows the delegation answers.
        soa_lookups.append(str(name))
        return dns.name.from_text('acme-val.example.com.')

    monkeypatch.setattr(dns.resolver, 'zone_for_name', zone_for_name)
    return fake, soa_lookups


def _route53_alias_create(account):
    dns_alias_hook._lexicon_change(
        {'provider': 'route53', 'domain_alias': 'test.example.net.acme-val.example.com',
         'config': account},
        'validation-token', 'create')


def test_route53_alias_writes_to_the_delegated_zone_not_its_parent(real_lexicon_route53):
    """#1681 through Lexicon itself: the TXT record of an alias under a
    delegated zone goes to that zone. Before the fix Lexicon guessed
    example.com and wrote to ZPARENT."""
    fake, soa_lookups = real_lexicon_route53
    _route53_alias_create(_provider_config('route53'))

    assert soa_lookups == ['test.example.net.acme-val.example.com']
    assert ('list_resource_record_sets', '/hostedzone/ZDELEGATED') in fake.calls
    assert fake.calls[-1] == (
        'change_resource_record_sets', '/hostedzone/ZDELEGATED', 'CREATE',
        '_acme-challenge.test.example.net.acme-val.example.com.')
    assert not any('ZPARENT' in str(call) for call in fake.calls)


def test_route53_alias_hosted_zone_id_runs_no_zone_lookup(real_lexicon_route53):
    """With a hosted zone ID Lexicon neither asks DNS for the SOA nor
    searches the account's zones: it checks that zone and writes to it."""
    fake, soa_lookups = real_lexicon_route53
    fake.searchable = False
    _route53_alias_create({**_provider_config('route53'), 'hosted_zone_id': 'ZDELEGATED'})

    assert soa_lookups == []
    assert ('list_hosted_zones_by_name',) not in fake.calls
    assert fake.calls[0] == ('get_hosted_zone', 'ZDELEGATED')
    assert fake.calls[-1] == (
        'change_resource_record_sets', 'ZDELEGATED', 'CREATE',
        '_acme-challenge.test.example.net.acme-val.example.com.')


class TestEdgeDNSEgressTimeout:
    """The EdgeDNS alias branch talks to Akamai from inside the certbot auth
    hook, on a gunicorn worker thread. `requests` has no default timeout, so a
    call without one holds that thread until the peer gives up — which, for a
    dropped connection, is never. All four calls here shipped without one.
    """

    def _session(self):
        from modules.core.dns_alias_hook import _edgegrid_auth
        pytest.importorskip("akamai.edgegrid")
        session, base_url = _edgegrid_auth({
            'config': {
                'client_token': 'ct', 'client_secret': 'cs',
                'access_token': 'at', 'host': 'https://example.akamaiapis.net',
            },
        })
        return session, base_url

    def test_session_applies_a_default_timeout(self):
        """Every verb must carry a timeout without the call site asking."""
        from modules.core.dns_alias_hook import EDGEDNS_TIMEOUT

        session, base_url = self._session()
        seen = {}

        def fake_send(request, **kwargs):
            seen.update(kwargs)
            raise RuntimeError("stop here — we only care about the kwargs")

        session.send = fake_send
        for verb in ('get', 'post', 'put', 'delete'):
            seen.clear()
            with pytest.raises(RuntimeError):
                getattr(session, verb)(f'{base_url}/config-dns/v2/zones/x')
            assert seen.get('timeout') == EDGEDNS_TIMEOUT, (
                f"session.{verb}() went out with timeout={seen.get('timeout')!r}"
            )

    def test_explicit_timeout_still_wins(self):
        """The default must be a default, not an override."""
        session, base_url = self._session()
        seen = {}

        def fake_send(request, **kwargs):
            seen.update(kwargs)
            raise RuntimeError("stop")

        session.send = fake_send
        with pytest.raises(RuntimeError):
            session.get(f'{base_url}/x', timeout=1)
        assert seen.get('timeout') == 1

    def test_error_message_does_not_carry_an_unbounded_body(self, monkeypatch):
        """The failure message is logged, and log sanitisation walks the whole
        string — so an unbounded remote body becomes our CPU cost.

        Drives the real ``_edgedns_change``. An earlier version of this test
        rebuilt the truncation inline and asserted against its own copy, so
        going back to interpolating ``response.text`` directly would have left
        it green — a test that cannot fail for the regression it names.
        """
        from modules.core import dns_alias_hook as hook

        class _Response:
            def __init__(self, status_code, text=""):
                self.status_code = status_code
                self.text = text

        class _FakeSession:
            def get(self, url, **kwargs):
                # The zone exists (first guess wins); the record set does not
                # yet, so the hook goes on to create it.
                return _Response(404 if '/names/' in url else 200)

            def post(self, url, **kwargs):
                return _Response(500, "A" * 100_000)

        monkeypatch.setattr(hook, '_edgegrid_auth',
                            lambda config: (_FakeSession(), 'https://example.test'))

        with pytest.raises(hook.DNSAliasError) as excinfo:
            hook._edgedns_change(
                {'domain_alias': 'alias.example.com'}, 'validation-token', 'create')

        message = str(excinfo.value)
        assert message.startswith('EdgeDNS API request failed: 500')
        assert len(message) < 1000, f"error message is {len(message)} chars"
        assert "A" * 600 not in message, "the remote body was not truncated"
