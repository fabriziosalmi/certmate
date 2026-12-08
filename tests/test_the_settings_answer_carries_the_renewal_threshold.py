"""`GET /api/settings` carries `renewal_threshold_days`, and a boolean is not a threshold (#1577).

The Settings model shapes the answer of `GET /api/settings` and left the threshold out, so the
API could set it and never read it back; `GET /api/web/settings` returned it. Measured on
5aa3042, through the application: the threshold saved as 45, the API's answer without it, the
web answer 45.

The same model validates `POST /api/settings`, so the field in it also refuses what is not a
whole number. Measured on 5aa3042: "45" and 45.5 were saved as 45, and `true` as a threshold of
one day, on both routes (Python's int(True) is 1). The API now answers 400 for those, and both
routes refuse a boolean.
"""
import secrets

import pytest

from modules.core.settings import validate_settings_post

pytestmark = [pytest.mark.unit]

MUST_BE_AN_INTEGER = 'renewal_threshold_days must be an integer between 1 and 365'
OUT_OF_RANGE = 'renewal_threshold_days must be between 1 and 365'
BEFORE = 33


@pytest.fixture(scope='module')
def instance(tmp_path_factory):
    tmp = tmp_path_factory.mktemp('settings-threshold')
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
        client = app.test_client()
        client.environ_base['HTTP_AUTHORIZATION'] = f'Bearer {token}'
        yield client, container.managers['settings']


def _saved(settings, days):
    current = settings.load_settings(use_cache=False)
    current['renewal_threshold_days'] = days
    assert settings.save_settings(current, backup_reason=None)


def _stored(settings):
    return settings.load_settings(use_cache=False)['renewal_threshold_days']


# --- the answer -------------------------------------------------------------------------

def test_the_api_answer_carries_the_threshold_saved(instance):
    client, settings = instance
    _saved(settings, 45)
    response = client.get('/api/settings')
    assert response.status_code == 200, response.get_json()
    assert response.get_json()['renewal_threshold_days'] == 45
    # The value the web answer has always carried.
    assert client.get('/api/web/settings').get_json()['renewal_threshold_days'] == 45


def test_a_threshold_set_through_the_api_is_read_back_through_it(instance):
    client, settings = instance
    _saved(settings, BEFORE)
    response = client.post('/api/settings', json={'renewal_threshold_days': 20})
    assert response.status_code == 200, response.get_json()
    assert client.get('/api/settings').get_json()['renewal_threshold_days'] == 20


def test_the_threshold_read_goes_back_unchanged(instance):
    """CONTROL: the value the answer holds is one the model takes back. (The whole answer
    does not go back: it carries null for every string setting left unset, which the model
    refuses, on 5aa3042 as now.)"""
    client, settings = instance
    _saved(settings, 45)
    read = client.get('/api/settings').get_json()['renewal_threshold_days']
    response = client.post('/api/settings', json={'renewal_threshold_days': read})
    assert response.status_code == 200, response.get_json()
    assert _stored(settings) == 45


# --- what POST /api/settings takes ------------------------------------------------------

@pytest.mark.parametrize('value', ['45', 45.5, True, False, None, 'abc'])
def test_the_api_refuses_what_is_not_a_whole_number(instance, value):
    client, settings = instance
    _saved(settings, BEFORE)
    response = client.post('/api/settings', json={'renewal_threshold_days': value})
    assert response.status_code == 400, response.get_json()
    body = response.get_json()
    assert body['message'] == 'Input payload validation failed'
    assert 'renewal_threshold_days' in body['errors']
    assert _stored(settings) == BEFORE


@pytest.mark.parametrize('value', [45, 45.0])
def test_the_api_takes_a_whole_number(instance, value):
    """CONTROL: a number that is whole is saved, as before."""
    client, settings = instance
    _saved(settings, BEFORE)
    response = client.post('/api/settings', json={'renewal_threshold_days': value})
    assert response.status_code == 200, response.get_json()
    assert _stored(settings) == 45


@pytest.mark.parametrize('value', [0, 366])
def test_the_api_still_refuses_a_threshold_out_of_range(instance, value):
    """CONTROL: the range is the validator's, with its message, as before."""
    client, settings = instance
    _saved(settings, BEFORE)
    response = client.post('/api/settings', json={'renewal_threshold_days': value})
    assert response.status_code == 400, response.get_json()
    assert response.get_json()['error'] == OUT_OF_RANGE
    assert _stored(settings) == BEFORE


# --- a boolean, on both routes ----------------------------------------------------------

@pytest.mark.parametrize('value', [True, False])
def test_the_web_route_refuses_a_boolean(instance, value):
    client, settings = instance
    _saved(settings, BEFORE)
    response = client.post('/api/web/settings', json={'renewal_threshold_days': value})
    assert response.status_code == 400, response.get_json()
    # Refused as not a number, not as out of range (false is 0 to Python).
    assert response.get_json()['error'] == MUST_BE_AN_INTEGER
    assert _stored(settings) == BEFORE


def test_the_web_route_still_takes_a_number_in_a_string(instance):
    """CONTROL: the boolean refusal is about booleans; the web route reads "45" as it did."""
    client, settings = instance
    _saved(settings, BEFORE)
    response = client.post('/api/web/settings', json={'renewal_threshold_days': '45'})
    assert response.status_code == 200, response.get_json()
    assert _stored(settings) == 45


@pytest.mark.parametrize('value', [True, False])
def test_the_validator_refuses_a_boolean(value):
    with pytest.raises(ValueError, match='must be an integer between 1 and 365'):
        validate_settings_post({'renewal_threshold_days': value}, current={'renewal_threshold_days': 30})
