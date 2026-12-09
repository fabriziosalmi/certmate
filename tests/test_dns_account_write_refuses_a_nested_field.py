"""A DNS account write refuses a field that holds an object or a list, where it saved it unread (#1645).

No field of a DNS account holds an object or a list. An update merged its body
into the account key by key, and a create stored its `config` as given, so such
a field was saved where nothing reads it, with a 200. docs/dns-providers.md
showed an update as `{"config": {"name": ..., "api_token": ...}}`: measured on
main 92562bf, on the three paths of the update (flask-restx for /api/dns/...,
Flask for the dashboard's /api/web/settings/accounts/<id> and the deprecated
/api/dns-providers/accounts/<id>), the answer was 200 "Account updated", the
new token was stored under `config` and issuance kept the old one. A body that
was not a JSON object answered 500 on all three.

Now such a field is a 400 INVALID_REQUEST that names it in `fields`, and for
`config` the message says the fields go at the top level of the body; a body
that is not a JSON object sent as application/json is a 400; nothing is saved,
and `?check=1` calls no provider for a refused body. The create refuses such a
field inside its `config` on each of its four paths.
"""
import json
import secrets

import pytest

pytestmark = [pytest.mark.unit]

OLD, NEW = 'O' * 40, 'N' * 40
NOT_A_JSON_OBJECT = {'error': 'Request body must be a JSON object sent as application/json',
                     'code': 'INVALID_REQUEST'}

UPDATE_PATHS = {
    'restx': '/api/dns/cloudflare/accounts/{}',
    'flask, the dashboard': '/api/web/settings/accounts/{}',
    'flask, deprecated': '/api/dns-providers/accounts/{}',
}

# (path, the keys the path needs beyond the account itself)
CREATE_PATHS = {
    'restx, provider in the path': ('/api/dns/cloudflare/accounts', {}),
    'restx, provider in the body': ('/api/dns/accounts', {'provider': 'cloudflare'}),
    'flask, deprecated': ('/api/dns-providers/accounts', {'provider': 'cloudflare'}),
    'flask, the dashboard': ('/api/web/settings/accounts', {'provider': 'cloudflare'}),
}


@pytest.fixture
def instance(tmp_path, monkeypatch):
    """The real application, with a cloudflare account `staging` holding the token OLD."""
    from modules.factory import create_app
    root = tmp_path / 'certmate' / 'modules' / 'core'
    root.mkdir(parents=True)
    (root / 'factory.py').write_text('# anchor\n')
    monkeypatch.setattr('modules.factory.__file__', str(root / 'factory.py'))
    monkeypatch.setenv('FLASK_ENV', 'testing')
    monkeypatch.setenv('TESTING', 'true')
    token = secrets.token_urlsafe(32)
    monkeypatch.setenv('API_BEARER_TOKEN', token)
    application, container = create_app()
    client = application.test_client()
    client.environ_base['HTTP_AUTHORIZATION'] = f'Bearer {token}'
    created = client.post('/api/dns/cloudflare/accounts', json={'account_id': 'staging', 'config': {'api_token': OLD}})
    assert created.status_code == 200, created.get_json()
    return client, container.managers


def _account(managers, name='staging'):
    current = managers['settings'].load_settings()
    return (((current.get('dns_providers') or {}).get('cloudflare') or {}).get('accounts') or {}).get(name)


def _issuance_token(managers, name='staging'):
    """The token a DNS challenge for the account would use."""
    return managers['dns'].get_dns_provider_account_config('cloudflare', name)[0].get('api_token')


def _record_checks(monkeypatch):
    """The provider call `?check=1` makes, recorded instead of made."""
    from modules.core import account_checks
    calls = []

    def run_check(managers, kind, provider, config):
        calls.append((kind, provider))
        return account_checks._result(account_checks.NOT_CHECKABLE, 'recorded by the test')
    monkeypatch.setattr(account_checks, 'run_check', run_check)
    return calls


@pytest.mark.parametrize('where', list(UPDATE_PATHS))
def test_the_update_the_documentation_showed_is_a_400_that_says_where_the_fields_go(instance, where):
    client, managers = instance
    before = _account(managers)
    answer = client.put(UPDATE_PATHS[where].format('staging'),
                        json={'config': {'name': 'Staging & Testing', 'api_token': NEW}})
    assert answer.status_code == 400, answer.get_data(as_text=True)[:300]
    body = answer.get_json()
    assert body['code'] == 'INVALID_REQUEST'
    assert body['fields'] == ['config']
    assert 'top level of its body' in body['error']
    assert _account(managers) == before
    assert _issuance_token(managers) == OLD


@pytest.mark.parametrize('value', [{'value': NEW}, [NEW]], ids=['object', 'list'])
@pytest.mark.parametrize('where', list(UPDATE_PATHS))
def test_a_field_holding_an_object_or_a_list_is_a_400_that_names_it(instance, where, value):
    client, managers = instance
    before = _account(managers)
    answer = client.put(UPDATE_PATHS[where].format('staging'),
                        json={'api_token': value, 'description': 'not saved either'})
    assert answer.status_code == 400, answer.get_data(as_text=True)[:300]
    body = answer.get_json()
    assert body['fields'] == ['api_token']
    assert 'api_token' in body['error']
    assert 'top level' not in body['error']
    assert _account(managers) == before


@pytest.mark.parametrize('where', list(UPDATE_PATHS))
def test_every_nested_field_is_named(instance, where):
    client, managers = instance
    answer = client.put(UPDATE_PATHS[where].format('staging'),
                        json={'config': {'api_token': NEW}, 'api_token': [NEW], 'name': 'Staging'})
    assert answer.status_code == 400
    assert answer.get_json()['fields'] == ['api_token', 'config']
    assert _account(managers) == {'api_token': OLD}


def test_a_listed_account_sent_back_whole_is_refused_for_its_last_check(instance):
    """GET /api/dns/<provider>/accounts lists each account with `last_check`, an object: it was saved into the
    account, with the entry's other keys; now it is named."""
    client, managers = instance
    entry = next(a for a in client.get('/api/dns/cloudflare/accounts').get_json() if a['account_id'] == 'staging')
    assert isinstance(entry['last_check'], dict)
    answer = client.put(UPDATE_PATHS['restx'].format('staging'), json=entry)
    assert answer.status_code == 400
    assert answer.get_json()['fields'] == ['last_check']
    assert _account(managers) == {'api_token': OLD}


@pytest.mark.parametrize('body', [
    {'json': [{'api_token': NEW}]},
    {'data': json.dumps({'api_token': NEW}), 'content_type': 'text/plain'},
], ids=['a JSON array', 'JSON sent as text/plain'])
@pytest.mark.parametrize('where', list(UPDATE_PATHS))
def test_a_body_that_is_not_a_json_object_is_a_400(instance, where, body):
    """It was a 500 on each of the three paths."""
    client, managers = instance
    answer = client.put(UPDATE_PATHS[where].format('staging'), **body)
    assert answer.status_code == 400, answer.get_data(as_text=True)[:300]
    assert answer.get_json() == NOT_A_JSON_OBJECT
    assert _account(managers) == {'api_token': OLD}


def test_the_check_is_not_run_for_a_refused_update(instance, monkeypatch):
    """`?check=1` calls the provider, on the path that takes it: a body refused anyway sends nothing out."""
    calls = _record_checks(monkeypatch)
    client, managers = instance
    answer = client.put(UPDATE_PATHS['restx'].format('staging') + '?check=1', json={'config': {'api_token': NEW}})
    assert answer.status_code == 400
    assert calls == []
    assert _account(managers) == {'api_token': OLD}


def test_the_check_runs_for_a_flat_update(instance, monkeypatch):
    """CONTROL for the test above."""
    calls = _record_checks(monkeypatch)
    client, managers = instance
    answer = client.put(UPDATE_PATHS['restx'].format('staging') + '?check=1', json={'api_token': NEW})
    assert answer.status_code == 200, answer.get_json()
    assert calls == [('dns', 'cloudflare')]
    assert _issuance_token(managers) == NEW


@pytest.mark.parametrize('where', list(UPDATE_PATHS))
def test_a_flat_update_rotates_the_token(instance, where):
    """CONTROL: the fields at the top level of the body, as the documentation now shows."""
    client, managers = instance
    answer = client.put(UPDATE_PATHS[where].format('staging'), json={'name': 'Staging & Testing', 'api_token': NEW})
    assert answer.status_code == 200, answer.get_json()
    assert _account(managers) == {'api_token': NEW, 'name': 'Staging & Testing'}
    assert _issuance_token(managers) == NEW


def test_the_settings_page_update_is_saved(instance):
    """CONTROL: what static/js/settings.js sends, the masked token included, which keeps the stored one."""
    client, managers = instance
    answer = client.put(UPDATE_PATHS['restx'].format('staging'), json={
        'name': 'Staging', 'description': 'tests', 'set_as_default': False, 'api_token': '********'})
    assert answer.status_code == 200, answer.get_json()
    assert _account(managers) == {'api_token': OLD, 'name': 'Staging', 'description': 'tests'}


def test_the_dashboard_route_still_deletes(instance):
    """CONTROL: the Flask route answers DELETE too, and a DELETE has no body to refuse."""
    client, managers = instance
    answer = client.delete(UPDATE_PATHS['flask, the dashboard'].format('staging'))
    assert answer.status_code == 200, answer.get_json()
    assert _account(managers) is None


@pytest.mark.parametrize('where', list(CREATE_PATHS))
def test_the_check_is_not_run_for_a_refused_create(instance, monkeypatch, where):
    """`?check=1` calls the provider: a create refused anyway sends nothing out, on each of its paths."""
    calls = _record_checks(monkeypatch)
    client, managers = instance
    path, extra = CREATE_PATHS[where]
    answer = client.post(f'{path}?check=1', json={'name': 'production', 'config': {'api_token': {'value': NEW}}, **extra})
    assert answer.status_code == 400, answer.get_data(as_text=True)[:300]
    assert calls == []
    assert _account(managers, 'production') is None


@pytest.mark.parametrize('config, named', [
    ({'api_token': {'value': NEW}}, 'config.api_token'),
    ({'config': {'api_token': NEW}}, 'config.config'),
], ids=['an object for the token', 'config inside config'])
@pytest.mark.parametrize('where', list(CREATE_PATHS))
def test_a_create_whose_config_holds_an_object_is_a_400_that_names_it(instance, where, config, named):
    client, managers = instance
    path, extra = CREATE_PATHS[where]
    answer = client.post(path, json={'name': 'production', 'config': config, **extra})
    assert answer.status_code == 400, answer.get_data(as_text=True)[:300]
    body = answer.get_json()
    assert body['code'] == 'INVALID_REQUEST'
    assert body['fields'] == [named]
    assert named in body['error']
    assert _account(managers, 'production') is None
