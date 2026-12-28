"""A wildcard asked of a CA whose catalogue says it issues none is refused
before anything is sent to the CA (Actalis: supports_wildcard False).

Certbot is stood in for and the network is sealed: nothing leaves the machine.
"""
import secrets

import pytest

from tests import contract_world as world

pytestmark = [pytest.mark.unit]

REFUSAL = 'Selected CA does not support wildcard certificates'


@pytest.fixture(scope='module')
def instance(tmp_path_factory):
    tmp = tmp_path_factory.mktemp('wildcard-ca')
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
        from modules.factory import create_app
        app, container = create_app()
        certbot = world.Certbot()
        with world.certbot_standing_in(certbot), world.working_directory():
            settings = container.managers['settings']
            current = settings.load_settings()
            current['email'] = world.EMAIL
            current['challenge_type'] = 'dns-01'
            current['dns_provider'] = 'cloudflare'
            current.setdefault('ca_providers', {})['actalis'] = {
                'email': world.EMAIL, 'eab_kid': 'kid', 'eab_hmac': 'aG1hYy1rZXktZm9yLXRlc3Q'}
            settings.save_settings(current)
            assert container.managers['dns'].add_account('default', 'cloudflare', {'api_token': 'w' * 24})
            client = app.test_client()
            client.environ_base['HTTP_AUTHORIZATION'] = f'Bearer {token}'
            with world.sealed():
                yield client, certbot


def _issuances(certbot):
    return [c for c in certbot.commands if 'certonly' in map(str, c)]


@pytest.mark.parametrize('body', [
    {'domain': '*.a.example.test'},
    {'domain': 'b.example.test', 'san_domains': ['*.b.example.test']},
    {'domain': '*.c.example.test', 'async': True},
], ids=['wildcard-primary', 'apex-plus-wildcard-san', 'async'])
def test_create_refuses_a_wildcard_actalis_does_not_issue(instance, body):
    client, certbot = instance
    before = len(_issuances(certbot))
    response = client.post('/api/certificates/create', json={**body, 'ca_provider': 'actalis'})
    assert response.status_code == 400, response.get_json()
    assert response.get_json()['error'] == REFUSAL
    assert len(_issuances(certbot)) == before, 'certbot was asked for a wildcard Actalis does not issue'


def test_a_reissue_that_adds_a_wildcard_is_refused(instance):
    client, certbot = instance
    assert client.post('/api/certificates/create', json={
        'domain': 'd.example.test', 'ca_provider': 'actalis'}).status_code == 201
    before = len(_issuances(certbot))
    response = client.post('/api/certificates/d.example.test/reissue',
                           json={'san_domains': ['*.d.example.test']})
    assert response.status_code == 400, response.get_json()
    assert response.get_json()['error'] == REFUSAL
    assert len(_issuances(certbot)) == before


def test_a_batch_entry_with_a_wildcard_is_not_issued(instance):
    client, certbot = instance
    before = len(_issuances(certbot))
    response = client.post('/api/web/certificates/batch', json={
        'domains': ['*.e.example.test'], 'ca_provider': 'actalis'})
    assert [r['success'] for r in response.get_json()] == [False]
    assert len(_issuances(certbot)) == before


def test_control_a_ca_that_issues_wildcards_still_gets_one(instance):
    client, certbot = instance
    response = client.post('/api/certificates/create', json={
        'domain': '*.f.example.test', 'ca_provider': 'letsencrypt'})
    assert response.status_code == 201, response.get_json()
    assert '*.f.example.test' in _issuances(certbot)[-1]
