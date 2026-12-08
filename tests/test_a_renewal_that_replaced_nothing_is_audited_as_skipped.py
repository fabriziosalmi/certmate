"""A renewal that replaced nothing is audited as `skipped`, not as a renewal (#1577).

A manual renewal of a certificate certbot finds not yet due answers 200 with
`renewed: false`, fires no deploy hook and records no renewal metric. Its audit
row said otherwise. Measured on 351f88c, through the application: the row was
`operation: renew, status: success, details: {"force": false}`, the row a
renewal writes, so the Activity page listed it as "Renewed" and a SIEM saw a
renewal.

The row is now `status: skipped`, with `details.renewed: false` and the
manager's reason in `details.reason`; a renewal that did replace the
certificate is `success` with `details.renewed: true`. These tests drive the
application with certbot stood in for: told the certificate is not due, it
writes nothing, and the unchanged certificate is what tells CertMate nothing
was renewed, as with the real program.
"""
import os
import secrets
import subprocess
import time
from pathlib import Path

import pytest

from modules.core import audit_sink
from tests import contract_world as world

pytestmark = [pytest.mark.unit]

NOT_DUE = 'Certificate not yet due for renewal'


class _Certbot(world.Certbot):
    """The stand-in, which can be told that the next renewal is not due: it then
    exits 0, says so, and leaves the lineage as it was."""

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
                with self._lock:
                    self.commands.append(list(cmd))
                return subprocess.CompletedProcess(
                    cmd, 0, f'{NOT_DUE}\nNo renewals were attempted.\n', '')
        return super().run(cmd, **kwargs)

    def renewals(self, domain):
        return [cmd for cmd in self.commands
                if 'renew' in cmd and domain in cmd]


@pytest.fixture(scope='module')
def instance(tmp_path_factory):
    tmp = tmp_path_factory.mktemp('renew-skipped')
    token = secrets.token_urlsafe(32)
    with pytest.MonkeyPatch.context() as patch:
        for var, sub in (('CERTMATE_CERT_DIR', 'certs'), ('CERTMATE_DATA_DIR', 'data'),
                         ('CERTMATE_BACKUP_DIR', 'backups'), ('CERTMATE_LOGS_DIR', 'logs'),
                         ('ACME_CHALLENGES_DIR', 'challenges')):
            (tmp / sub).mkdir()
            patch.setenv(var, str(tmp / sub))
        patch.setenv('FLASK_ENV', 'testing')
        patch.setenv('TESTING', 'true')
        patch.setenv('API_BEARER_TOKEN', token)
        os.environ['API_BEARER_TOKEN'] = token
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
            yield client, container, certbot, Path(tmp / 'certs')


def _issued(instance, domain):
    """The certificate, created here: every test makes its own, since xdist runs the
    tests of one module on different workers."""
    client, container, _certbot, certs = instance
    response = client.post('/api/certificates/create', json={
        'domain': domain, 'challenge_type': 'http-01', 'ca_provider': 'letsencrypt'})
    assert response.status_code == 201, response.get_json()
    assert (certs / domain / 'cert.pem').exists()
    world.readers_done(container)
    return domain


def _renew_rows(client, domain):
    response = client.get(f'/api/activity?operation=renew&resource_id={domain}&limit=50')
    assert response.status_code == 200, response.get_json()
    return response.get_json()['entries']


def _wait_job(client, job_id, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        body = client.get(f'/api/certificates/jobs/{job_id}').get_json(silent=True) or {}
        if body.get('status') in ('succeeded', 'failed'):
            return body
        time.sleep(0.02)
    raise AssertionError(f'job {job_id} did not finish in {seconds}s')


# --- the row a renewal that replaced nothing writes -------------------------------

def test_a_renewal_that_was_not_due_is_audited_as_skipped(instance):
    client, _container, certbot, certs = instance
    domain = _issued(instance, 'not-due.example.com')
    before = (certs / domain / 'cert.pem').read_bytes()
    certbot.not_due_next()

    response = client.post(f'/api/certificates/{domain}/renew', json={})

    assert response.status_code == 200, response.get_json()
    assert response.get_json()['renewed'] is False
    assert len(certbot.renewals(domain)) == 1, 'certbot was asked, and said not due'
    assert (certs / domain / 'cert.pem').read_bytes() == before
    rows = _renew_rows(client, domain)
    assert len(rows) == 1, rows
    row = rows[0]
    assert row['status'] == 'skipped', row
    assert row['details'] == {'force': False, 'renewed': False, 'reason': NOT_DUE}
    assert row['error'] is None


def test_a_skipped_renewal_is_found_by_its_status(instance):
    client, _container, certbot, _certs = instance
    domain = _issued(instance, 'not-due-filtered.example.com')
    certbot.not_due_next()
    assert client.post(f'/api/certificates/{domain}/renew', json={}).status_code == 200

    skipped = client.get(f'/api/activity?status=skipped&resource_id={domain}').get_json()
    succeeded = client.get(f'/api/activity?status=success&operation=renew&resource_id={domain}').get_json()

    assert [row['operation'] for row in skipped['entries']] == ['renew']
    assert succeeded['entries'] == []


def test_the_dashboard_asynchronous_renewal_writes_the_same_row(instance):
    # The dashboard sends async: true and follows the job.
    client, _container, certbot, _certs = instance
    domain = _issued(instance, 'not-due-async.example.com')
    certbot.not_due_next()

    response = client.post(f'/api/certificates/{domain}/renew', json={'async': True})

    assert response.status_code == 202, response.get_json()
    job = _wait_job(client, response.get_json()['job_id'])
    assert job['status'] == 'succeeded', job
    rows = _renew_rows(client, domain)
    assert [(row['status'], row['details']) for row in rows] == [
        ('skipped', {'force': False, 'renewed': False, 'reason': NOT_DUE})]


def test_the_web_route_writes_the_same_row(instance):
    client, _container, certbot, _certs = instance
    domain = _issued(instance, 'not-due-web.example.com')
    certbot.not_due_next()

    response = client.post(f'/api/web/certificates/{domain}/renew', json={})

    assert response.status_code == 200, response.get_json()
    assert response.get_json()['renewed'] is False
    rows = _renew_rows(client, domain)
    assert [(row['status'], row['details']) for row in rows] == [
        ('skipped', {'force': False, 'renewed': False, 'reason': NOT_DUE})]


# --- controls: a renewal, a forced renewal and a failure keep their rows ------------

@pytest.mark.parametrize('force', [False, True])
def test_a_renewal_that_replaced_the_certificate_is_a_success(instance, force):
    client, _container, certbot, certs = instance
    domain = _issued(instance, f'renewed-{str(force).lower()}.example.com')
    before = (certs / domain / 'cert.pem').read_bytes()

    response = client.post(f'/api/certificates/{domain}/renew', json={'force': force})

    assert response.status_code == 200, response.get_json()
    assert response.get_json()['renewed'] is True
    assert len(certbot.renewals(domain)) == 1
    assert (certs / domain / 'cert.pem').read_bytes() != before
    rows = _renew_rows(client, domain)
    assert [(row['status'], row['details']) for row in rows] == [
        ('success', {'force': force, 'renewed': True})]


def test_a_renewal_certbot_refused_is_still_a_failure(instance):
    client, _container, certbot, _certs = instance
    domain = _issued(instance, 'refused.example.com')
    certbot.fail_with('An unexpected error occurred: the CA said no')

    response = client.post(f'/api/certificates/{domain}/renew', json={})

    assert response.status_code == 422, response.get_json()
    rows = _renew_rows(client, domain)
    assert [row['status'] for row in rows] == ['failure'], rows
    assert rows[0]['error']


# --- what the SIEM sink sends ---------------------------------------------------------

def _entry(status):
    return {'timestamp': '2026-12-08T18:00:00+00:00', 'operation': 'renew',
            'resource_type': 'certificate', 'resource_id': 'example.com',
            'status': status, 'user': 'admin', 'ip_address': '127.0.0.1',
            'details': {}, 'error': None}


@pytest.mark.parametrize('status, pri, cef', [
    ('skipped', 134, 3),     # local0 informational, as a success
    ('success', 134, 3),
    ('denied', 132, 6),
    ('failure', 131, 8),
])
def test_the_sink_sends_a_skipped_row_at_a_success_severity(status, pri, cef):
    config = {'facility': 16, 'app_name': 'certmate'}

    syslog_line = audit_sink.format_syslog(_entry(status), config)
    cef_line = audit_sink.format_cef(_entry(status), config)

    assert syslog_line.startswith(f'<{pri}>1 '), syslog_line
    assert cef_line.startswith(f'<{pri}>1 '), cef_line
    assert f'|renew|renew|{cef}|' in cef_line, cef_line
    assert f'outcome={status}' in cef_line
