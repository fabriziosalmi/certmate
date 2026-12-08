"""PUT /api/certificates/<domain>/auto-renew answers 400 for a body it cannot read (#1577).

The route read `api.payload` inside its error handler. flask-restx raises for a
body sent without a JSON content type, and for malformed JSON, so the same
`{"enabled": false}` that works as application/json answered
500 AUTO_RENEW_UPDATE_FAILED when curl sent it with `-d` and no header, and the
log called it a failed settings update. Measured on main 90fb4fb: 500, and 404
for the same body sent as JSON to a domain not in settings.

The body must be a JSON object sent as application/json, as for the hook test
route (#1583): anything else is a 400, and nothing is changed.
"""
import secrets

import pytest

pytestmark = [pytest.mark.unit]

DOMAIN = 'auto.example.test'


@pytest.fixture
def instance(tmp_path, monkeypatch):
    """The real application, with DOMAIN tracked in settings and auto-renew on."""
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
    settings = container.managers['settings']
    current = settings.load_settings()
    current['domains'] = [{'domain': DOMAIN, 'auto_renew': True}]
    assert settings.save_settings(current, backup_reason=None)
    client = application.test_client()
    client.environ_base['HTTP_AUTHORIZATION'] = f'Bearer {token}'
    return client, settings


def _auto_renew(settings):
    entries = [e for e in settings.load_settings()['domains'] if isinstance(e, dict) and e.get('domain') == DOMAIN]
    assert len(entries) == 1, entries
    return entries[0].get('auto_renew')


UNREADABLE = {
    # what curl -d sends with no -H: the body the documentation shows, no content type
    'json text, no content type': {'data': '{"enabled": false}'},
    'json text as text/plain': {'data': '{"enabled": false}', 'content_type': 'text/plain'},
    'a form': {'data': {'enabled': 'false'}},
    'malformed json': {'data': '{"enabled": fal', 'content_type': 'application/json'},
    'a json array': {'json': [{'enabled': False}]},
    'no body at all': {},
}


@pytest.mark.parametrize('name', list(UNREADABLE))
def test_a_body_it_cannot_read_is_a_400_and_changes_nothing(instance, name):
    client, settings = instance
    answer = client.put(f'/api/certificates/{DOMAIN}/auto-renew', **UNREADABLE[name])
    assert answer.status_code == 400, answer.get_data(as_text=True)[:300]
    assert answer.get_json() == {'error': 'Request body must be a JSON object sent as application/json',
                                 'code': 'INVALID_REQUEST'}
    assert _auto_renew(settings) is True


def test_a_json_object_still_turns_it_off(instance):
    """CONTROL: the documented call."""
    client, settings = instance
    answer = client.put(f'/api/certificates/{DOMAIN}/auto-renew', json={'enabled': False})
    assert answer.status_code == 200, answer.get_json()
    assert answer.get_json()['auto_renew'] is False
    assert _auto_renew(settings) is False


def test_an_object_without_enabled_keeps_its_own_answer(instance):
    """CONTROL: a readable body that lacks the flag is still AUTO_RENEW_FLAG_REQUIRED."""
    client, settings = instance
    answer = client.put(f'/api/certificates/{DOMAIN}/auto-renew', json={})
    assert answer.status_code == 400
    assert answer.get_json()['code'] == 'AUTO_RENEW_FLAG_REQUIRED'
    assert _auto_renew(settings) is True
