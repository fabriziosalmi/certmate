"""A DNS account write reads `set_as_default` as a JSON boolean, where "false" made the account the default (#1647).

The create and the update read the flag with `data.get('set_as_default', False)`
and tested its truth, so the string "false", like any non-empty string, was
true. Measured on main 92562bf: `{"set_as_default": "false"}` on the update of
/api/dns/cloudflare/accounts/<id> and of the dashboard's
/api/web/settings/accounts/<id>, and on the create, answered 200 and made the
account the provider's default. Every new certificate that names no account
then renews through it.

Now anything but a JSON boolean is a 400 INVALID_REQUEST that says so
(request_fields.json_booleans, the rule of every other boolean the API reads),
nothing is saved, and `?check=1` calls no provider for it. An absent flag is
false, as before.
"""
import secrets

import pytest

pytestmark = [pytest.mark.unit]

TOKEN = 'T' * 40
NOT_BOOLEANS = ['false', 'true', 1, None]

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
    """The real application, with cloudflare accounts `production` (the default) and `staging`."""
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
    for name, default in (('production', True), ('staging', False)):
        created = client.post('/api/dns/cloudflare/accounts', json={
            'account_id': name, 'config': {'api_token': TOKEN}, 'set_as_default': default})
        assert created.status_code == 200, created.get_json()
    settings = container.managers['settings']
    assert _default(settings) == 'production'
    return client, settings


def _default(settings):
    return (settings.load_settings().get('default_accounts') or {}).get('cloudflare')


def _account(settings, name):
    current = settings.load_settings()
    return (((current.get('dns_providers') or {}).get('cloudflare') or {}).get('accounts') or {}).get(name)


def _record_checks(monkeypatch):
    """The provider call `?check=1` makes, recorded instead of made."""
    from modules.core import account_checks
    calls = []

    def run_check(managers, kind, provider, config):
        calls.append((kind, provider))
        return account_checks._result(account_checks.NOT_CHECKABLE, 'recorded by the test')
    monkeypatch.setattr(account_checks, 'run_check', run_check)
    return calls


@pytest.mark.parametrize('flag', NOT_BOOLEANS, ids=repr)
@pytest.mark.parametrize('where', list(UPDATE_PATHS))
def test_an_update_whose_flag_is_not_a_boolean_is_a_400(instance, where, flag):
    client, settings = instance
    before = _account(settings, 'staging')
    answer = client.put(UPDATE_PATHS[where].format('staging'), json={'set_as_default': flag, 'name': 'Staging'})
    assert answer.status_code == 400, answer.get_data(as_text=True)[:300]
    body = answer.get_json()
    assert body['code'] == 'INVALID_REQUEST'
    assert body['error'].startswith('set_as_default must be a JSON boolean (true or false), not ')
    assert _default(settings) == 'production'
    assert _account(settings, 'staging') == before


@pytest.mark.parametrize('flag', NOT_BOOLEANS, ids=repr)
@pytest.mark.parametrize('where', list(CREATE_PATHS))
def test_a_create_whose_flag_is_not_a_boolean_is_a_400(instance, where, flag):
    client, settings = instance
    path, extra = CREATE_PATHS[where]
    answer = client.post(path, json={'name': 'testing', 'config': {'api_token': TOKEN},
                                     'set_as_default': flag, **extra})
    assert answer.status_code == 400, answer.get_data(as_text=True)[:300]
    assert answer.get_json()['error'].startswith('set_as_default must be a JSON boolean')
    assert _default(settings) == 'production'
    assert _account(settings, 'testing') is None


def test_the_check_is_not_run_for_a_refused_flag(instance, monkeypatch):
    """`?check=1` calls the provider: a body refused anyway sends nothing out, on the update and on the create."""
    calls = _record_checks(monkeypatch)
    client, settings = instance
    update = client.put(UPDATE_PATHS['restx'].format('staging') + '?check=1',
                        json={'api_token': TOKEN, 'set_as_default': 'false'})
    create = client.post('/api/dns/cloudflare/accounts?check=1',
                         json={'name': 'testing', 'config': {'api_token': TOKEN}, 'set_as_default': 'false'})
    assert (update.status_code, create.status_code) == (400, 400)
    assert calls == []
    assert _default(settings) == 'production'


@pytest.mark.parametrize('where', list(UPDATE_PATHS))
def test_true_still_makes_the_account_the_default(instance, where):
    """CONTROL."""
    client, settings = instance
    answer = client.put(UPDATE_PATHS[where].format('staging'), json={'set_as_default': True})
    assert answer.status_code == 200, answer.get_json()
    assert _default(settings) == 'staging'


@pytest.mark.parametrize('body', [{'set_as_default': False}, {}], ids=['false', 'absent'])
@pytest.mark.parametrize('where', list(UPDATE_PATHS))
def test_false_or_no_flag_leaves_the_default_where_it_was(instance, where, body):
    """CONTROL."""
    client, settings = instance
    answer = client.put(UPDATE_PATHS[where].format('staging'), json={'name': 'Staging', **body})
    assert answer.status_code == 200, answer.get_json()
    assert _default(settings) == 'production'
    assert _account(settings, 'staging')['name'] == 'Staging'


@pytest.mark.parametrize('flag, default', [(True, 'testing'), (False, 'production')], ids=['true', 'false'])
@pytest.mark.parametrize('where', list(CREATE_PATHS))
def test_a_create_with_a_boolean_flag_is_saved(instance, where, flag, default):
    """CONTROL: what the settings page sends."""
    client, settings = instance
    path, extra = CREATE_PATHS[where]
    answer = client.post(path, json={'name': 'testing', 'config': {'api_token': TOKEN},
                                     'set_as_default': flag, **extra})
    assert answer.status_code == 200, answer.get_json()
    assert _account(settings, 'testing')['api_token'] == TOKEN
    assert _default(settings) == default


def test_the_dashboard_routes_still_list_and_delete(instance):
    """CONTROL: the Flask routes answer GET and DELETE too, which carry no flag."""
    client, settings = instance
    listed = client.get('/api/web/settings/accounts')
    assert listed.status_code == 200
    assert {a['account_id'] for a in listed.get_json() if a.get('provider') == 'cloudflare'} >= {'production', 'staging'}
    deleted = client.delete(UPDATE_PATHS['flask, the dashboard'].format('staging'))
    assert deleted.status_code == 200, deleted.get_json()
    assert _account(settings, 'staging') is None
