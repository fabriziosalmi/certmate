"""A DNS account create refuses a key it does not read, and a body it cannot read (#1577).

The create read `name` (or `account_id`), `provider`, `config` and
`set_as_default`, and ignored the rest. `{"account_id": "production",
"credentials": {...}}` answered 200 and saved an account with no credentials.
Measured on main 90fb4fb, on each of the four paths of the create, served by two
implementations (flask-restx for /api/dns/..., Flask for the deprecated
/api/dns-providers/accounts and the dashboard's /api/web/settings/accounts):
200 and an empty account; the documented body sent without a JSON content type
answered 500.

Now a key outside the five is a 400 INVALID_REQUEST that names it in `unknown`,
a body that is not a JSON object sent as application/json is a 400, and nothing
is saved. Both are refused before `?check=1` calls the provider.
"""
import json
import secrets

import pytest

pytestmark = [pytest.mark.unit]

TOKEN = 'T' * 40

# (path, the keys the path needs beyond the account itself)
PATHS = {
    'restx, provider in the path': ('/api/dns/cloudflare/accounts', {}),
    'restx, provider in the body': ('/api/dns/accounts', {'provider': 'cloudflare'}),
    'flask, deprecated': ('/api/dns-providers/accounts', {'provider': 'cloudflare'}),
    'flask, the dashboard': ('/api/web/settings/accounts', {'provider': 'cloudflare'}),
}


@pytest.fixture
def instance(tmp_path, monkeypatch):
    """The real application."""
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
    return client, container.managers['settings']


def _accounts(settings):
    current = settings.load_settings()
    return ((current.get('dns_providers') or {}).get('cloudflare') or {}).get('accounts') or {}


def _defaults(settings):
    return settings.load_settings().get('default_accounts') or {}


@pytest.mark.parametrize('where', list(PATHS))
def test_a_key_it_does_not_read_is_a_400_that_names_it(instance, where):
    client, settings = instance
    path, extra = PATHS[where]
    defaults = _defaults(settings)
    answer = client.post(path, json={'account_id': 'production', 'name': 'production',
                                     'credentials': {'api_token': TOKEN}, **extra})
    assert answer.status_code == 400, answer.get_data(as_text=True)[:300]
    body = answer.get_json()
    assert body['code'] == 'INVALID_REQUEST'
    assert body['unknown'] == ['credentials']
    assert 'credentials' in body['error']
    assert 'production' not in _accounts(settings)
    assert _defaults(settings) == defaults


@pytest.mark.parametrize('where', list(PATHS))
def test_every_unknown_key_is_named(instance, where):
    client, settings = instance
    path, extra = PATHS[where]
    answer = client.post(path, json={'name': 'production', 'config': {'api_token': TOKEN},
                                     'region': 'eu', 'default': True, **extra})
    assert answer.status_code == 400
    assert answer.get_json()['unknown'] == ['default', 'region']
    assert 'production' not in _accounts(settings)


@pytest.mark.parametrize('where', list(PATHS))
def test_a_body_without_a_json_content_type_is_a_400(instance, where):
    client, settings = instance
    path, extra = PATHS[where]
    answer = client.post(path, data=json.dumps({'name': 'production', 'config': {'api_token': TOKEN}, **extra}))
    assert answer.status_code == 400, answer.get_data(as_text=True)[:300]
    assert answer.get_json() == {'error': 'Request body must be a JSON object sent as application/json',
                                 'code': 'INVALID_REQUEST'}
    assert 'production' not in _accounts(settings)


def _record_checks(monkeypatch):
    """The provider call `?check=1` makes, recorded instead of made."""
    from modules.core import account_checks
    calls = []

    def run_check(managers, kind, provider, config):
        calls.append((kind, provider))
        return account_checks._result(account_checks.NOT_CHECKABLE, 'recorded by the test')
    monkeypatch.setattr(account_checks, 'run_check', run_check)
    return calls


@pytest.mark.parametrize('where', list(PATHS))
def test_the_check_is_not_run_for_a_refused_body(instance, monkeypatch, where):
    """`?check=1` calls the provider: a body refused anyway sends nothing out."""
    calls = _record_checks(monkeypatch)
    client, settings = instance
    path, extra = PATHS[where]
    answer = client.post(f'{path}?check=1', json={'name': 'production', 'config': {'api_token': TOKEN},
                                                  'credentials': {'api_token': TOKEN}, **extra})
    assert answer.status_code == 400
    assert calls == []
    assert 'production' not in _accounts(settings)


@pytest.mark.parametrize('where', list(PATHS))
def test_the_check_runs_for_the_documented_body(instance, monkeypatch, where):
    """CONTROL for the test above: the same request without the unknown key is checked once."""
    calls = _record_checks(monkeypatch)
    client, settings = instance
    path, extra = PATHS[where]
    answer = client.post(f'{path}?check=1', json={'name': 'production', 'config': {'api_token': TOKEN}, **extra})
    assert answer.status_code == 200, answer.get_json()
    assert calls == [('dns', 'cloudflare')]
    assert _accounts(settings)['production'].get('api_token') == TOKEN


@pytest.mark.parametrize('where', list(PATHS))
def test_the_documented_body_is_saved(instance, where):
    """CONTROL: the five keys, sent as JSON."""
    client, settings = instance
    path, extra = PATHS[where]
    answer = client.post(path, json={'name': 'production', 'config': {'api_token': TOKEN},
                                     'set_as_default': True, **extra})
    assert answer.status_code == 200, answer.get_json()
    assert _accounts(settings)['production'].get('api_token') == TOKEN
    assert _defaults(settings).get('cloudflare') == 'production'


def test_the_settings_page_body_is_saved(instance):
    """CONTROL: what static/js/settings.js sends."""
    client, settings = instance
    answer = client.post('/api/dns/cloudflare/accounts',
                         json={'account_id': 'staging', 'config': {'api_token': TOKEN}, 'set_as_default': False})
    assert answer.status_code == 200, answer.get_json()
    assert _accounts(settings)['staging'].get('api_token') == TOKEN


def test_the_dashboard_route_still_lists(instance):
    """CONTROL: the Flask route answers GET too, and a GET has no body to refuse."""
    client, _ = instance
    answer = client.get('/api/web/settings/accounts')
    assert answer.status_code == 200
    assert isinstance(answer.get_json(), list)
