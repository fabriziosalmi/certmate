"""The automatic backup of a settings save holds what the save wrote, and a refused save takes none (#1577).

The code and its log called it a pre-save backup. It held the settings being
saved: after saves of renewal_threshold_days 20, 25 and 30 the three archives
held 20, 25 and 30. That is the right content for an archive that is restored
whole. It carries the certificates as well, and a certificate is written before
the save that registers it, so an archive of the settings before that save would
hold the certificate without its domain. So the archive stays a picture of the
state the save left, and is named for that: the archive before the newest is the
state before the last save.

Two things were wrong with what it held. Measured on f06315e:

- the settings were copied before they were validated, so a save that was
  refused (an unknown dns_provider) answered False, left the file as it was,
  and still wrote an archive holding the refused value;
- the copy was taken before the save normalised the settings, so the archive
  held a domain as it was given ("WWW.Example.com") and no
  settings_schema_version, where the file held {"domain": "www.example.com"}
  and the version.

The archive is now built from the document the save wrote, once it is written.
"""
import json
import os
import secrets
import zipfile
from pathlib import Path

import pytest

from modules.core.file_operations import FileOperations
from modules.core.settings import SettingsManager
from tests import contract_world as world

pytestmark = [pytest.mark.unit]


@pytest.fixture
def manager(tmp_path, monkeypatch):
    for variable in ('LETSENCRYPT_EMAIL', 'CLOUDFLARE_TOKEN', 'CERTMATE_BACKUP_PASSPHRASE'):
        monkeypatch.delenv(variable, raising=False)
    for name in ('certificates', 'data', 'backups', 'logs'):
        (tmp_path / name).mkdir()
    files = FileOperations(cert_dir=tmp_path / 'certificates', data_dir=tmp_path / 'data',
                           backup_dir=tmp_path / 'backups', logs_dir=tmp_path / 'logs')
    manager = SettingsManager(files, tmp_path / 'data' / 'settings.json')
    assert manager.save_settings(manager.load_settings(use_cache=False), backup_reason=None)
    # The first read of a fresh file migrates it once, with a backup of its
    # own. Let that happen here so the archives the tests count are theirs.
    manager.load_settings(use_cache=False)
    return manager


def _archives(root):
    return sorted(Path(root).rglob('*.zip'))


def _held(archive):
    """The settings an archive holds (no passphrase: a zip, secrets masked)."""
    with zipfile.ZipFile(archive) as opened:
        return json.loads(opened.read('settings.json'))['settings']


def _saved(manager):
    return json.loads(manager.settings_file.read_text())


def _save(manager, **values):
    settings = manager.load_settings(use_cache=False)
    settings.update(values)
    return manager.save_settings(settings, backup_reason='auto_save')


def test_each_archive_holds_what_its_save_wrote(manager, tmp_path):
    before = set(_archives(tmp_path / 'backups'))
    for days in (20, 25, 30):
        assert _save(manager, renewal_threshold_days=days)

    made = [archive for archive in _archives(tmp_path / 'backups') if archive not in before]
    assert [_held(archive)['renewal_threshold_days'] for archive in made] == [20, 25, 30]
    # The newest is the state now; the one before it, the state before the last save.
    assert _saved(manager)['renewal_threshold_days'] == 30


def test_a_refused_save_writes_no_archive(manager, tmp_path):
    before = set(_archives(tmp_path / 'backups'))

    assert manager.save_settings(dict(manager.load_settings(use_cache=False), dns_provider='nope'),
                                 backup_reason='auto_save') is False

    assert set(_archives(tmp_path / 'backups')) == before
    assert _saved(manager).get('dns_provider') != 'nope'


def test_a_save_that_is_kept_writes_one_archive(manager, tmp_path):
    """CONTROL: the refusal test is not passing because no save writes an archive."""
    before = set(_archives(tmp_path / 'backups'))

    assert _save(manager, renewal_threshold_days=21)

    made = [archive for archive in _archives(tmp_path / 'backups') if archive not in before]
    assert len(made) == 1
    assert _held(made[0])['renewal_threshold_days'] == 21


def test_the_archive_holds_the_settings_as_the_save_normalised_them(manager, tmp_path):
    before = set(_archives(tmp_path / 'backups'))
    settings = manager.load_settings(use_cache=False)
    settings.pop('settings_schema_version', None)       # POST /api/settings sends none
    settings['domains'] = ['WWW.Example.com']

    assert manager.save_settings(settings, backup_reason='auto_save')

    [made] = [archive for archive in _archives(tmp_path / 'backups') if archive not in before]
    held, saved = _held(made), _saved(manager)
    assert saved['domains'] == [{'domain': 'www.example.com'}]
    assert held['domains'] == saved['domains']
    assert held['settings_schema_version'] == saved['settings_schema_version']


def test_the_first_write_and_a_write_without_a_reason_take_no_archive(tmp_path, monkeypatch):
    for variable in ('LETSENCRYPT_EMAIL', 'CLOUDFLARE_TOKEN', 'CERTMATE_BACKUP_PASSPHRASE'):
        monkeypatch.delenv(variable, raising=False)
    for name in ('certificates', 'data', 'backups', 'logs'):
        (tmp_path / name).mkdir()
    files = FileOperations(cert_dir=tmp_path / 'certificates', data_dir=tmp_path / 'data',
                           backup_dir=tmp_path / 'backups', logs_dir=tmp_path / 'logs')
    manager = SettingsManager(files, tmp_path / 'data' / 'settings.json')
    settings = {'email': 'ops@example.com', 'domains': [], 'auto_renew': True}

    assert manager.save_settings(settings, backup_reason='auto_save')     # creates the file
    assert manager.save_settings(dict(settings, auto_renew=False), backup_reason=None)

    assert manager.settings_file.exists()
    assert _archives(tmp_path / 'backups') == []


# --- the archive a certificate's registration takes, through the application -----------

@pytest.fixture
def application(tmp_path, monkeypatch):
    token = secrets.token_urlsafe(32)
    for variable in ('LETSENCRYPT_EMAIL', 'CLOUDFLARE_TOKEN', 'CERTMATE_BACKUP_PASSPHRASE'):
        monkeypatch.delenv(variable, raising=False)
    for var, sub in (('CERTMATE_CERT_DIR', 'certs'), ('CERTMATE_DATA_DIR', 'data'),
                     ('CERTMATE_BACKUP_DIR', 'backups'), ('CERTMATE_LOGS_DIR', 'logs'),
                     ('ACME_CHALLENGES_DIR', 'challenges')):
        (tmp_path / sub).mkdir()
        monkeypatch.setenv(var, str(tmp_path / sub))
    monkeypatch.setenv('FLASK_ENV', 'testing')
    monkeypatch.setenv('TESTING', 'true')
    monkeypatch.setenv('API_BEARER_TOKEN', token)
    os.environ['API_BEARER_TOKEN'] = token
    from modules.factory import create_app
    app, container = create_app()
    with world.certbot_standing_in(world.Certbot()):
        settings = container.managers['settings']
        current = settings.load_settings()
        current['email'] = world.EMAIL
        settings.save_settings(current)
        client = app.test_client()
        client.environ_base['HTTP_AUTHORIZATION'] = f'Bearer {token}'
        yield client, container, tmp_path / 'backups'


def test_the_archive_of_a_certificate_s_registration_holds_its_domain_and_its_files(application):
    """Why the archive holds what the save wrote: the certificate is on disk before the
    save that registers it, and the archive carries both."""
    client, container, backups = application

    response = client.post('/api/certificates/create', json={
        'domain': 'registered.example.com', 'challenge_type': 'http-01', 'ca_provider': 'letsencrypt'})
    assert response.status_code == 201, response.get_json()
    world.readers_done(container)

    [archive] = [a for a in _archives(backups) if a.name.endswith('_certificate_created.zip')]
    domains = [entry['domain'] for entry in _held(archive)['domains']]
    assert domains == ['registered.example.com']
    with zipfile.ZipFile(archive) as opened:
        assert opened.namelist().count('certificates/registered.example.com/cert.pem') == 1
