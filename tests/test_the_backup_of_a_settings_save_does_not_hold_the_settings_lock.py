"""The automatic backup a settings save takes is built after the settings lock is released.

Every save with a reason (an API key created or revoked, a certificate issued,
a setting changed) writes a unified backup of the data directory. That backup
was built inside save_settings, under the settings lock, and the zip is
assembled in memory from certificates/ and data/{certs,audit,inventory,acme},
then optionally uploaded off-site. The audit chain grows with every download,
so on an instance that companions or scripts download from, the chain reached
hundreds of megabytes and the backup took a minute. For that minute every
other reader and writer of the settings waited, including the debounced
`last_used_at` write a download makes, so downloads stalled and timed out.

The save still takes its backup before it returns, but the zip is built once
this thread's outermost hold on the lock ends.
"""
import json
import threading

import pytest

from modules.core.file_operations import FileOperations
from modules.core.settings import SettingsManager

pytestmark = [pytest.mark.unit]

# Long enough that a working build never trips it, short enough that the old
# behaviour fails the test instead of hanging the suite.
WAIT = 5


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
    # own. Let that happen here so the backups the tests count are theirs.
    manager.load_settings(use_cache=False)
    return manager


class _SlowBackup:
    """Stands in for create_unified_backup and does not return until released."""

    def __init__(self, manager):
        self.started = threading.Event()
        self.release = threading.Event()
        self.calls = []
        self._real = manager.file_ops.create_unified_backup
        manager.file_ops.create_unified_backup = self

    def __call__(self, settings_data, backup_reason, include_secrets=False):
        self.calls.append((settings_data, backup_reason))
        self.started.set()
        self.release.wait(WAIT * 2)
        return self._real(settings_data, backup_reason, include_secrets=include_secrets)


def _in_thread(target):
    outcome = {}

    def run():
        try:
            outcome['value'] = target()
        except Exception as error:  # surfaced by the assertions below
            outcome['error'] = error

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, outcome


def _mark(settings):
    settings['marker'] = 'written'


_WRITES = {
    'update': lambda manager: manager.update(_mark, 'api_key_management'),
    'atomic_update': lambda manager: manager.atomic_update({'marker': 'written'}),
    'save_settings': lambda manager: manager.save_settings(
        {**manager.load_settings(use_cache=False), 'marker': 'written'}, 'manual_change'),
}


@pytest.mark.parametrize('write', sorted(_WRITES))
def test_a_read_is_not_held_up_by_a_backup_being_built(manager, write):
    backup = _SlowBackup(manager)
    writer, written = _in_thread(lambda: _WRITES[write](manager))
    try:
        assert backup.started.wait(WAIT), "the save never started its backup"

        reader, read = _in_thread(lambda: manager.load_settings(use_cache=False))
        reader.join(WAIT)
        assert not reader.is_alive(), "a read waited for the backup to be built"
        # The write landed before the backup started, so the read sees it.
        assert read['value']['marker'] == 'written'
        # ...and the save has not returned yet: it still takes its backup first.
        assert writer.is_alive()
    finally:
        backup.release.set()
        writer.join(WAIT)

    assert written.get('value') is True
    assert len(backup.calls) == 1


def test_another_write_is_not_held_up_by_a_backup_being_built(manager):
    backup = _SlowBackup(manager)
    first, _ = _in_thread(lambda: manager.update(_mark, 'api_key_management'))
    try:
        assert backup.started.wait(WAIT)

        def touch(settings):
            settings['last_touch'] = 'second'

        # What a download's last_used_at write does: no backup reason.
        second, outcome = _in_thread(lambda: manager.update(touch, None))
        second.join(WAIT)
        assert not second.is_alive(), "a write waited for another save's backup"
        assert outcome.get('value') is True
    finally:
        backup.release.set()
        first.join(WAIT)

    on_disk = json.loads(manager.settings_file.read_text())
    assert on_disk['marker'] == 'written'
    assert on_disk['last_touch'] == 'second'


def test_the_backup_exists_when_the_save_returns(manager):
    assert manager.update(_mark, 'api_key_management') is True

    backups = list((manager.file_ops.backup_dir / 'unified').glob('backup_*api_key_management.zip'))
    assert len(backups) == 1


def test_the_backup_holds_what_the_save_wrote_not_what_a_later_write_made(manager):
    """The settings are copied for the backup inside the lock; only the zip is built outside it."""
    backup = _SlowBackup(manager)
    first, _ = _in_thread(lambda: manager.update(_mark, 'api_key_management'))
    try:
        assert backup.started.wait(WAIT)
        assert manager.update(lambda s: s.update(marker='overwritten'), None) is True
    finally:
        backup.release.set()
        first.join(WAIT)

    backed_up, _ = backup.calls[0]
    assert backed_up['marker'] == 'written'


def test_the_backups_of_saves_are_built_one_at_a_time(manager):
    """Two saves no longer queue on the settings lock, so the backups queue on their own.

    Building two of them at once would hold two copies of the audit chain in
    memory and race on retention.
    """
    active = []
    peak = []
    gate = threading.Lock()
    release = threading.Event()
    real = manager.file_ops.create_unified_backup

    def counting(settings_data, backup_reason, include_secrets=False):
        with gate:
            active.append(1)
            peak.append(len(active))
        release.wait(0.5)
        try:
            return real(settings_data, backup_reason, include_secrets=include_secrets)
        finally:
            with gate:
                active.pop()

    manager.file_ops.create_unified_backup = counting
    threads = [_in_thread(lambda: manager.update(_mark, 'api_key_management'))[0] for _ in range(3)]
    for thread in threads:
        thread.join(WAIT * 2)

    assert len(peak) == 3
    assert max(peak) == 1


def test_a_failed_backup_still_does_not_block_the_save(manager):
    def broken(*_args, **_kwargs):
        raise OSError("disk full")

    manager.file_ops.create_unified_backup = broken

    assert manager.update(_mark, 'api_key_management') is True
    assert json.loads(manager.settings_file.read_text())['marker'] == 'written'


def test_a_save_without_a_reason_takes_no_backup(manager):
    backup = _SlowBackup(manager)
    backup.release.set()

    assert manager.update(_mark, None) is True
    assert backup.calls == []
