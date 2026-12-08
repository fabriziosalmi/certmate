"""POST /api/deploy/config refuses a key it does not read, and a body it cannot read (#1577).

The route merged whatever top-level keys it was sent into the deploy_hooks
block, which is read for four: enabled, global_hooks, domain_hooks and targets.
Measured on main 2425634: a body wrapped in {"deploy_hooks": {...}} answered
200 "Deploy configuration saved" and was stored one level too deep, where
nothing reads it, a command with ';' in it included, which the guard refuses at
the top level; {"enabled": true, "colour": "red"} stored `colour`; the
documented body sent without a JSON content type answered 500.

Now a key outside the four is a 400 INVALID_REQUEST that names it in `unknown`,
a body that is not a JSON object sent as application/json is a 400, and nothing
is saved. One exception, chosen so that no instance is left stuck: a key outside
the four that holds what the block already holds under that name is the echo of
a GET, and is left out of the save rather than refused. Without it an instance
that stored such a key before could no longer read its configuration, edit it
and send it back (what docs/deploy-hooks.md tells an API client to do), and no
save can remove the key.
"""
import secrets

import pytest

pytestmark = [pytest.mark.unit]

URL = '/api/deploy/config'
HOOK = {'id': 'h1', 'name': 'reload', 'command': '/usr/bin/true', 'enabled': True, 'timeout': 30}
# What a client sent wrapped, as an older version stored it: nothing reads it.
STRAY = {'enabled': True, 'global_hooks': [dict(HOOK, id='h9', name='wrapped')]}


@pytest.fixture
def instance(tmp_path, monkeypatch):
    """The real application, with deploy hooks off and one global hook."""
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
    answer = client.post(URL, json={'enabled': False, 'global_hooks': [HOOK], 'domain_hooks': {}})
    assert answer.status_code == 200, answer.get_json()
    return client, container.managers['settings']


def _block(settings):
    return settings.load_settings().get('deploy_hooks')


def _with_stray_key(settings):
    """Store a top-level key nothing reads, as a save before this change did."""
    current = settings.load_settings()
    current['deploy_hooks'] = dict(current['deploy_hooks'], deploy_hooks=STRAY)
    assert settings.save_settings(current, backup_reason=None)
    assert _block(settings)['deploy_hooks'] == STRAY


def test_a_key_it_does_not_read_is_a_400_that_names_it(instance):
    client, settings = instance
    before = _block(settings)
    answer = client.post(URL, json={'enabled': True, 'colour': 'red'})
    assert answer.status_code == 400, answer.get_json()
    body = answer.get_json()
    assert body['code'] == 'INVALID_REQUEST'
    assert body['unknown'] == ['colour']
    assert 'colour' in body['error']
    assert _block(settings) == before


def test_a_wrapped_body_is_refused_and_its_command_is_not_stored(instance):
    client, settings = instance
    before = _block(settings)
    wrapped = {'deploy_hooks': {'enabled': True,
                                'global_hooks': [dict(HOOK, id='h2', command='/usr/bin/true; touch /tmp/x')]}}
    answer = client.post(URL, json=wrapped)
    assert answer.status_code == 400, answer.get_json()
    assert answer.get_json()['unknown'] == ['deploy_hooks']
    assert _block(settings) == before
    assert 'touch /tmp/x' not in str(settings.load_settings())


UNREADABLE = {
    'json text, no content type': {'data': '{"enabled": true}'},
    'json text as text/plain': {'data': '{"enabled": true}', 'content_type': 'text/plain'},
    'a form': {'data': {'enabled': 'true'}},
    'malformed json': {'data': '{"enabled": tr', 'content_type': 'application/json'},
    'a json array': {'json': [{'enabled': True}]},
}


@pytest.mark.parametrize('name', list(UNREADABLE))
def test_a_body_it_cannot_read_is_a_400_and_changes_nothing(instance, name):
    client, settings = instance
    before = _block(settings)
    answer = client.post(URL, **UNREADABLE[name])
    assert answer.status_code == 400, answer.get_data(as_text=True)[:300]
    assert answer.get_json() == {'error': 'Request body must be a JSON object sent as application/json',
                                 'code': 'INVALID_REQUEST'}
    assert _block(settings) == before


def test_a_stored_stray_key_sent_back_unchanged_is_not_refused(instance):
    """The echo: GET, then POST what it returned. The stray key stays as it was."""
    client, settings = instance
    _with_stray_key(settings)
    read = client.get(URL).get_json()
    assert read['deploy_hooks'] == STRAY
    answer = client.post(URL, json=read)
    assert answer.status_code == 200, answer.get_json()
    assert _block(settings)['deploy_hooks'] == STRAY


def test_a_read_edit_send_back_applies_the_edit(instance):
    """What docs/deploy-hooks.md tells an API client to do, on an instance with a stray key."""
    client, settings = instance
    _with_stray_key(settings)
    read = client.get(URL).get_json()
    read['enabled'] = True
    read['global_hooks'].append(dict(HOOK, id='h3', name='second'))
    answer = client.post(URL, json=read)
    assert answer.status_code == 200, answer.get_json()
    block = _block(settings)
    assert block['enabled'] is True
    assert [hook['id'] for hook in block['global_hooks']] == ['h1', 'h3']
    assert block['deploy_hooks'] == STRAY


def test_a_stored_stray_key_sent_with_another_value_is_refused(instance):
    """Only the echo is let through: a changed value is a new request, and is refused."""
    client, settings = instance
    _with_stray_key(settings)
    before = _block(settings)
    answer = client.post(URL, json={'deploy_hooks': {'enabled': False}})
    assert answer.status_code == 400, answer.get_json()
    assert answer.get_json()['unknown'] == ['deploy_hooks']
    assert _block(settings) == before


CONTROLS = {
    'enabled alone': {'enabled': True},
    'targets alone': {'targets': []},
    "the Deploy page's body": {'enabled': True, 'global_hooks': [HOOK, dict(HOOK, id='h4', name='other')],
                               'domain_hooks': {}},
}


@pytest.mark.parametrize('name', list(CONTROLS))
def test_the_four_keys_are_saved(instance, name):
    """CONTROL: what the settings pages and an API client send."""
    client, settings = instance
    answer = client.post(URL, json=CONTROLS[name])
    assert answer.status_code == 200, answer.get_json()
    block = _block(settings)
    for key, value in CONTROLS[name].items():
        if key == 'global_hooks':
            # A save fills in each hook's defaults (on_events): compare what was sent.
            assert [(h['id'], h['command']) for h in block[key]] == [(h['id'], h['command']) for h in value]
        else:
            assert block[key] == value


def test_the_route_still_reads(instance):
    """CONTROL: the route answers GET too, and a GET has no body to refuse."""
    client, _ = instance
    answer = client.get(URL)
    assert answer.status_code == 200
    assert answer.get_json()['global_hooks'][0]['id'] == 'h1'
