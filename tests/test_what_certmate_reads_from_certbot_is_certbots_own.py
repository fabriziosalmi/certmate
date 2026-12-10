"""What CertMate reads from certbot is what certbot said.

certbot and acme import cryptography's DSA classes, and cryptography 51
deprecated DSA: every certbot run printed that deprecation on stderr before
anything certbot itself had to say. CertMate reads that stderr as certbot's
answer: the failure an operator sees, whose first line the certificate list
shows, and the version /health reports. Measured on the image with
cryptography 51.0.1 before the filter: /health reported the version followed
by four lines of warning with the venv's paths, and a certbot killed by
SIGKILL was reported as the warning instead of as killed.

ShellExecutor gives every certbot child PYTHONWARNINGS with that one warning
ignored, after the operator's own filters. The tests that run the real
certbot need it on PATH, as test_the_certbot_cli_actually_runs does, and only
ask for its version. The others run a stand-in named certbot that starts as
certbot does, importing acme, where the warning comes from; the suite refuses
any other real certbot, so no test can reach a CA.
"""
import os
import re
import shutil
import sys
from unittest.mock import MagicMock

import pytest

from modules.core.certificates import CertificateManager
from modules.core.dns_strategies import check_certbot_plugin_installed
from modules.core.shell import CERTBOT_WARNING_FILTERS, ShellExecutor, certbot_environment

pytestmark = [pytest.mark.unit]

CERTBOT = shutil.which('certbot')
needs_certbot = pytest.mark.skipif(CERTBOT is None, reason='certbot is not on PATH in this environment')


@needs_certbot
def test_the_version_certbot_reports_is_its_line_and_nothing_else():
    result = ShellExecutor().run([CERTBOT, '--version'], timeout=60)
    assert result.returncode == 0, result.stderr
    assert re.fullmatch(r'certbot \d+\.\d+\.\d+', (result.stdout + result.stderr).strip()), result.stderr


@needs_certbot
def test_an_operators_error_filter_does_not_crash_certbot():
    """The last filter that matches wins: ours comes after the operator's."""
    env = {**os.environ, 'PYTHONWARNINGS': 'error'}
    result = ShellExecutor().run([CERTBOT, '--version'], timeout=60, env=env)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().startswith('certbot ')


def _fake_certbot(tmp_path, body):
    """A `certbot` that starts as the real one does, importing acme, then runs *body*."""
    fake = tmp_path / 'certbot'
    fake.write_text(f'#!{sys.executable}\nimport os, signal, sys\n'
                    '# What certbot imports first: under cryptography 51 it warns that DSA is deprecated.\n'
                    'import acme.crypto_util\n' + body)
    fake.chmod(0o755)
    return fake


@pytest.mark.parametrize('body, first_line', [
    ("sys.stderr.write('An unexpected error occurred:\\nConnectionError: refused\\n'); sys.exit(1)\n",
     'Certificate creation failed: An unexpected error occurred:'),
    # The out-of-memory killer: certbot dies before it can say anything.
    ('os.kill(os.getpid(), signal.SIGKILL)\n',
     'Certificate creation failed: certbot was killed by SIGKILL before it reported an error'),
], ids=['an-error', 'killed'])
def test_a_failed_run_is_reported_in_certbots_own_words(tmp_path, body, first_line):
    fake = _fake_certbot(tmp_path, body)
    # As issuance runs it: with an environment of its own (the DNS credentials).
    result = ShellExecutor().run([str(fake)], capture_output=True, text=True, timeout=60,
                                 env=os.environ.copy())
    manager = CertificateManager(tmp_path / 'certificates', MagicMock(), MagicMock())
    message = manager._certbot_failure('Certificate creation failed', 'probe.example.test', result)
    assert message.splitlines()[0] == first_line, message
    assert 'Warning' not in message, message


@pytest.mark.parametrize('environment', ['inherited', 'given'])
def test_every_certbot_child_is_given_the_filter(tmp_path, monkeypatch, environment):
    """Issuance and renewal pass env= (their DNS credentials); /health and the plugin list do not."""
    fake = _fake_certbot(
        tmp_path, 'print(os.environ.get("PYTHONWARNINGS"), os.environ.get("CERTMATE_MARK"), sep="|")\n')
    monkeypatch.delenv('PYTHONWARNINGS', raising=False)
    monkeypatch.setenv('CERTMATE_MARK', 'inherited')
    env = {**os.environ, 'CERTMATE_MARK': 'given'} if environment == 'given' else None
    result = ShellExecutor().run([str(fake)], env=env)
    assert result.stdout.strip().split('|') == [','.join(CERTBOT_WARNING_FILTERS), environment]


def test_the_issuance_preflight_reads_certbots_plugin_list_under_an_operators_error_filter(
        tmp_path, monkeypatch):
    """The preflight asks `certbot plugins`, from PATH, whether the provider's plugin is there.

    Run outside ShellExecutor, certbot failed on the deprecation before listing anything, and
    an issuance through an installed plugin was refused as "plugin not installed".
    """
    _fake_certbot(tmp_path, 'print("* dns-cloudflare")\n')
    monkeypatch.setenv('PATH', f'{tmp_path}{os.pathsep}{os.environ["PATH"]}')
    monkeypatch.setenv('PYTHONWARNINGS', 'error')
    assert check_certbot_plugin_installed('dns-cloudflare')
    assert not check_certbot_plugin_installed('dns-route53')


def test_a_child_that_is_not_certbot_gets_the_environment_it_was_given():
    env = {**os.environ, 'PYTHONWARNINGS': 'default'}
    result = ShellExecutor().run(
        [sys.executable, '-c', 'import os; print(os.environ.get("PYTHONWARNINGS"))'], env=env)
    assert result.stdout.strip() == 'default'


def test_the_operators_own_filters_are_kept_and_ours_comes_last_once():
    env = certbot_environment({'PYTHONWARNINGS': 'error::ResourceWarning'})
    assert env['PYTHONWARNINGS'] == 'error::ResourceWarning,ignore:DSA is deprecated'
    assert certbot_environment(env)['PYTHONWARNINGS'] == env['PYTHONWARNINGS']
    # Already there, but before an `error`: moved last, or the `error` would win.
    moved = certbot_environment({'PYTHONWARNINGS': 'ignore:DSA is deprecated,error'})
    assert moved['PYTHONWARNINGS'] == 'error,ignore:DSA is deprecated'


def test_the_callers_environment_is_left_as_it_was():
    given = {'PYTHONWARNINGS': 'default', 'PATH': '/bin'}
    certbot_environment(given)
    assert given == {'PYTHONWARNINGS': 'default', 'PATH': '/bin'}
