"""The weekly digest counts the certificates created and renewed from the rows the audit writes (#1628).

It counted the operations `certificate_create(d)` and `certificate_renew(ed)`, which nothing
writes: a creation is audited as `create` and a renewal as `renew`, by the API
(cert_service._audit_emit) and by the renewal sweep (CertificateManager._audit_scheduled_renew).
Measured on 383913d through the application: after two creations and two renewals, one through
the API and one by the sweep, the activity was {'created': 0, 'renewed': 0, 'failed': 1}, and
every digest said 0 created and 0 renewed.

These tests write the rows through the paths that write them in production, with certbot stood
in for, so a renamed operation fails them. Each builds its own instance, so the counts are its own.
"""
import datetime
import secrets
import subprocess
from pathlib import Path
from unittest import mock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from tests import contract_world as world
from tests.tls_support import key_pem, pem

pytestmark = [pytest.mark.unit]


class _Certbot(world.Certbot):
    """The stand-in, which can be told that the next renewal is not due."""

    def __init__(self):
        super().__init__()
        self._not_due = 0

    def not_due_next(self):
        with self._lock:
            self._not_due += 1

    def run(self, cmd, **kwargs):
        if 'renew' in cmd:
            with self._lock:
                not_due, self._not_due = self._not_due > 0, max(self._not_due - 1, 0)
                if not_due:
                    self.commands.append(list(cmd))
            if not_due:
                return subprocess.CompletedProcess(cmd, 0, 'Certificate not yet due for renewal\n', '')
        return super().run(cmd, **kwargs)


@pytest.fixture
def instance(tmp_path, monkeypatch):
    for var, sub in (('CERTMATE_CERT_DIR', 'certs'), ('CERTMATE_DATA_DIR', 'data'),
                     ('CERTMATE_BACKUP_DIR', 'backups'), ('CERTMATE_LOGS_DIR', 'logs'),
                     ('ACME_CHALLENGES_DIR', 'challenges')):
        (tmp_path / sub).mkdir()
        monkeypatch.setenv(var, str(tmp_path / sub))
    token = secrets.token_urlsafe(32)
    monkeypatch.setenv('FLASK_ENV', 'testing')
    monkeypatch.setenv('TESTING', 'true')
    monkeypatch.setenv('API_BEARER_TOKEN', token)
    from modules.factory import create_app
    app, container = create_app()
    certbot = _Certbot()
    with world.certbot_standing_in(certbot):
        settings = container.managers['settings']
        current = settings.load_settings()
        current['email'] = world.EMAIL
        settings.save_settings(current)
        client = app.test_client()
        client.environ_base['HTTP_AUTHORIZATION'] = f'Bearer {token}'
        yield client, container, certbot, tmp_path / 'certs'


def _created(instance, domain):
    client, container, _certbot, _certs = instance
    response = client.post('/api/certificates/create', json={
        'domain': domain, 'challenge_type': 'http-01', 'ca_provider': 'letsencrypt'})
    world.readers_done(container)
    return response


def _activity(instance):
    _client, container, _certbot, _certs = instance
    world.readers_done(container)
    return container.managers['digest']._get_weekly_activity()


def _rows(instance, operation):
    """(resource_type, status) of every audit row of *operation*: what the digest reads."""
    _client, container, _certbot, _certs = instance
    world.readers_done(container)
    entries = container.managers['audit'].get_recent_entries(limit=500)
    return sorted((e.get('resource_type'), e.get('status')) for e in entries
                  if e.get('operation') == operation)


def test_a_certificate_created_through_the_api_is_counted(instance):
    assert _created(instance, 'made.example.com').status_code == 201
    assert _activity(instance) == {'created': 1, 'renewed': 0, 'failed': 0}
    # And the digest says so.
    _client, container, _certbot, _certs = instance
    digest = container.managers['digest']
    assert 'Created: 1  Renewed: 0  Failed: 0' in digest._format_text(digest.build_digest())


def test_a_renewal_through_the_api_is_counted(instance):
    client, _container, _certbot, _certs = instance
    assert _created(instance, 'renewed.example.com').status_code == 201
    response = client.post('/api/certificates/renewed.example.com/renew', json={'force': True})
    assert response.status_code == 200, response.get_json()
    assert response.get_json().get('renewed', True) is True
    assert _activity(instance) == {'created': 1, 'renewed': 1, 'failed': 0}


def _due(certs, domain, certbot):
    """Serve a certificate for *domain* that any rule calls due: 160 hours long, 10 left."""
    ca_cert, ca_key = certbot._ca
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.UTC)
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)]))
            .issuer_name(ca_cert.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(hours=150))
            .not_valid_after(now + datetime.timedelta(hours=10))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), False)
            .sign(ca_key, hashes.SHA256()))
    (certs / domain / 'cert.pem').write_bytes(pem(leaf))
    (certs / domain / 'privkey.pem').write_bytes(key_pem(key))


def test_a_renewal_by_the_sweep_is_counted(instance):
    _client, container, certbot, certs = instance
    assert _created(instance, 'swept.example.com').status_code == 201
    _due(Path(certs), 'swept.example.com', certbot)
    manager = container.managers['certificates']
    manager._invalidate_certificate_info_cache('swept.example.com')
    # The CA's window is not asked: nothing here may leave the process.
    with mock.patch.object(manager, '_refresh_renewal_info', lambda *a, **k: None):
        summary = manager.check_renewals()
    assert summary['renewed'] == 1
    assert _activity(instance) == {'created': 1, 'renewed': 1, 'failed': 0}


def test_a_renewal_that_replaced_nothing_is_not_counted(instance):
    client, _container, certbot, _certs = instance
    assert _created(instance, 'quiet.example.com').status_code == 201
    certbot.not_due_next()
    response = client.post('/api/certificates/quiet.example.com/renew', json={})
    assert response.status_code == 200, response.get_json()
    assert response.get_json()['renewed'] is False
    # The row is there, as `skipped` (#1632); it is not a renewal.
    assert _rows(instance, 'renew') == [('certificate', 'skipped')]
    assert _activity(instance) == {'created': 1, 'renewed': 0, 'failed': 0}


def test_a_failed_creation_is_counted_as_failed_only(instance):
    _client, _container, certbot, _certs = instance
    certbot.fail_with()
    assert _created(instance, 'refused.example.com').status_code == 422
    assert _rows(instance, 'create') == [('certificate', 'failure')]
    assert _activity(instance) == {'created': 0, 'renewed': 0, 'failed': 1}


def test_a_client_certificate_is_not_counted_as_a_certificate_created(instance):
    """The activity counts server certificates; the digest gives client certificates their own
    totals. A client certificate's creation is a `create` row too, of another resource type."""
    client, _container, _certbot, _certs = instance
    response = client.post('/api/client-certs/create', json={
        'common_name': 'alice@example.test', 'email': 'alice@example.test', 'cert_usage': 'api-mtls'})
    assert response.status_code == 201, response.get_json()
    assert _rows(instance, 'create') == [('client_certificate', 'success')]
    assert _activity(instance) == {'created': 0, 'renewed': 0, 'failed': 0}
