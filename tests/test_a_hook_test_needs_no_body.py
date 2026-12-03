"""A hook test needs no request body (#1582).

`POST /api/deploy/test/<hook_id>` has everything it needs in the path: the hook
id is there and `domain` has a default. docs/deploy-hooks.md shows the call
without a body, and that call answered 500 "Failed to test deploy hook": the
route read `request.json`, which raises for a request with no JSON content
type, and the route's `except` made a server error of it. The same call with
`{}` ran the hook.

A body that is JSON but not an object (a list, a string, a number) was a 500
for the same reason one step later, at `data.get`. It is the caller's mistake,
so it is a 400, and the hook does not run.

The real application, through the real routes.
"""
import secrets
from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit]

CHECKOUT = Path(__file__).resolve().parent.parent


@pytest.fixture
def client(tmp_path, monkeypatch):
    from modules.factory import create_app
    root = tmp_path / 'certmate' / 'modules' / 'core'
    root.mkdir(parents=True)
    (root / 'factory.py').write_text('# anchor\n')
    for name in ('templates', 'static'):
        (root.parent / name).symlink_to(CHECKOUT / name, target_is_directory=True)
    monkeypatch.setattr('modules.factory.__file__', str(root / 'factory.py'))
    token = secrets.token_urlsafe(32)
    monkeypatch.setenv('FLASK_ENV', 'testing')
    monkeypatch.setenv('TESTING', 'true')
    monkeypatch.setenv('API_BEARER_TOKEN', token)
    app, _container = create_app()
    client = app.test_client()
    client.environ_base['HTTP_AUTHORIZATION'] = f'Bearer {token}'
    return client


@pytest.fixture
def hook(client):
    """One saved hook that prints the domain it was run for."""
    answer = client.post('/api/deploy/config', json={
        'enabled': True, 'domain_hooks': {},
        'global_hooks': [{'id': 'hook-0', 'name': 'hook 0', 'command': 'echo "$CERTMATE_DOMAIN"',
                          'enabled': True, 'timeout': 10, 'on_events': ['renewed']}]})
    assert answer.status_code == 200, answer.get_json()
    return 'hook-0'


def _tests_recorded(client):
    answer = client.get('/api/activity', query_string={'operation': 'test', 'limit': 50})
    assert answer.status_code == 200
    return answer.get_json()['entries']


def test_a_hook_test_with_no_body_runs_the_hook(client, hook):
    """The call docs/deploy-hooks.md shows: no body and no content type."""
    ran = client.post(f'/api/deploy/test/{hook}')
    assert ran.status_code == 200, ran.get_json()
    body = ran.get_json()
    assert body['success'] is True and body['dry_run'] is True and body['hook_id'] == hook
    assert body['domain'] == 'test.example.com'


def test_no_body_and_an_empty_object_are_the_same_call(client, hook):
    without = client.post(f'/api/deploy/test/{hook}')
    with_empty = client.post(f'/api/deploy/test/{hook}', json={})
    assert without.status_code == with_empty.status_code == 200
    volatile = {'run_id', 'timestamp', 'duration_ms'}
    assert ({k: v for k, v in without.get_json().items() if k not in volatile}
            == {k: v for k, v in with_empty.get_json().items() if k not in volatile})


def test_a_body_that_is_not_json_is_no_body(client, hook):
    """`curl -d` sends a form content type unless told otherwise."""
    ran = client.post(f'/api/deploy/test/{hook}', data='domain=www.example.com',
                      content_type='application/x-www-form-urlencoded')
    assert ran.status_code == 200, ran.get_json()
    assert ran.get_json()['domain'] == 'test.example.com'


def test_the_domain_in_the_body_is_still_the_domain_the_hook_runs_for(client, hook):
    ran = client.post(f'/api/deploy/test/{hook}', json={'domain': 'www.example.com'})
    assert ran.status_code == 200, ran.get_json()
    assert ran.get_json()['domain'] == 'www.example.com'
    assert 'www.example.com' in ran.get_json()['stdout']


def test_a_hook_test_with_no_body_is_recorded_like_any_other(client, hook):
    assert client.post(f'/api/deploy/test/{hook}').status_code == 200
    tests = _tests_recorded(client)
    assert len(tests) == 1, tests
    assert tests[0]['status'] == 'success', tests[0]


def test_a_hook_that_is_not_in_settings_is_a_404_without_a_body_too(client):
    answer = client.post('/api/deploy/test/never-saved')
    assert answer.status_code == 404
    assert answer.get_json()['reason'] == 'hook_missing_from_config'


@pytest.mark.parametrize('body', [['www.example.com'], 'www.example.com', 7],
                         ids=['list', 'string', 'number'])
def test_a_json_body_that_is_not_an_object_is_a_400_and_runs_nothing(client, hook, body):
    answer = client.post(f'/api/deploy/test/{hook}', json=body)
    assert answer.status_code == 400, answer.get_json()
    assert 'JSON object' in answer.get_json()['error']
    assert _tests_recorded(client) == [], 'the hook ran for a body the route refused'
