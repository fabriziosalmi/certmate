"""docs/post-quantum.md names the key a new certificate gets when no key type is chosen (#1589).

The page said certbot's default applied, ECDSA P-256. It does not: before it calls certbot,
CertificateManager fills in the default_key_type setting, and a fresh instance's is RSA 2048.
These pin the page to what the code asks certbot for, so a change of the default (decision 1
of #1589) has to change the page with it.
"""
import pathlib
import re
from unittest.mock import MagicMock

import pytest

from modules.core.certificates import CertificateManager
from modules.core.file_operations import FileOperations
from modules.core.settings import SettingsManager
from modules.core.shell import MockShellExecutor

pytestmark = [pytest.mark.unit]

PAGE = pathlib.Path(__file__).resolve().parent.parent / 'docs' / 'post-quantum.md'
CURVES = {'secp256r1': 'P-256', 'secp384r1': 'P-384'}


def _fresh_settings(tmp_path):
    """What a fresh instance loads: no settings.json yet."""
    dirs = {name: tmp_path / name for name in ('certificates', 'data', 'backups', 'logs')}
    for directory in dirs.values():
        directory.mkdir()
    file_ops = FileOperations(cert_dir=dirs['certificates'], data_dir=dirs['data'],
                              backup_dir=dirs['backups'], logs_dir=dirs['logs'])
    return SettingsManager(file_ops=file_ops, settings_file=dirs['data'] / 'settings.json').load_settings()


def _key_flags_for_a_new_certificate(settings, tmp_path):
    """The key options of the certbot command for a new certificate that names no key type."""
    shell = MockShellExecutor()
    shell.set_next_result(returncode=0)
    settings = dict(settings, dns_propagation_seconds={'cloudflare': 30})
    settings_manager = MagicMock()
    settings_manager.load_settings.return_value = settings
    settings_manager.get_domain_dns_provider.return_value = 'cloudflare'
    dns_manager = MagicMock()
    dns_manager.get_dns_provider_account_config.return_value = ({'api_token': 'cf-token'}, 'default')
    certs = tmp_path / 'issued'
    certs.mkdir()
    manager = CertificateManager(cert_dir=certs, settings_manager=settings_manager, dns_manager=dns_manager,
                                 storage_manager=None, ca_manager=None, shell_executor=shell)

    manager.create_certificate(domain='example.com', email='a@b.com', dns_provider='cloudflare')

    assert shell.commands_executed, 'no certbot command was built'
    argv = shell.commands_executed[0]
    argv = argv.split() if isinstance(argv, str) else list(argv)
    return {flag: argv[i + 1] for i, flag in enumerate(argv)
            if flag in ('--key-type', '--rsa-key-size', '--elliptic-curve')}


def _the_pages_statement():
    """The page's sentence on a new certificate for which no key type is chosen."""
    text = ' '.join(PAGE.read_text(encoding='utf-8').split())
    match = re.search(r'A new certificate for which no key type is chosen [^.]*\.', text)
    assert match, 'docs/post-quantum.md no longer says which key a new certificate gets'
    return match.group(0)


def test_a_new_certificate_on_a_fresh_instance_is_asked_for_with_rsa_2048(tmp_path):
    flags = _key_flags_for_a_new_certificate(_fresh_settings(tmp_path), tmp_path)

    assert flags == {'--key-type': 'rsa', '--rsa-key-size': '2048'}, (
        f"a new certificate on a fresh instance no longer asks certbot for RSA 2048: {flags}")


def test_the_page_names_the_key_the_code_asks_for(tmp_path):
    flags = _key_flags_for_a_new_certificate(_fresh_settings(tmp_path), tmp_path)
    assert '--key-type' in flags, (
        "a new certificate names no key type, so certbot's own default applies: say so on the page")

    if flags['--key-type'] == 'rsa':
        named = f"RSA {flags['--rsa-key-size']}"
    else:
        named = f"ECDSA {CURVES[flags['--elliptic-curve']]}"
    statement = _the_pages_statement()

    assert named in statement, (
        f"the code asks certbot for {named}, and docs/post-quantum.md says: {statement}")
