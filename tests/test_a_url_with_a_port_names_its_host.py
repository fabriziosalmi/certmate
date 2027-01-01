"""A name written as a URL is issued for its host, whatever port the URL carries."""
import pytest

from tests.test_a_name_is_judged_as_the_name_that_is_issued import _body, instance  # noqa: F401

pytestmark = [pytest.mark.unit]


@pytest.mark.parametrize('url', ['https://shop.example.com/', 'https://shop.example.com:8443/'])
def test_the_domain(instance, url):  # noqa: F811
    client, _, admin, certbot, _ = instance
    answer = client.post('/api/certificates/create', json=_body(url, []), headers=admin)
    assert answer.status_code in (200, 201, 202), answer.get_data(as_text=True)
    assert certbot.names == {'shop.example.com'}


@pytest.mark.parametrize('url', ['https://www.example.com/', 'https://www.example.com:8443/'])
def test_a_san(instance, url):  # noqa: F811
    client, _, admin, certbot, _ = instance
    answer = client.post('/api/certificates/create', json=_body('shop.example.com', [url]), headers=admin)
    assert answer.status_code in (200, 201, 202), answer.get_data(as_text=True)
    assert certbot.names == {'shop.example.com', 'www.example.com'}


@pytest.mark.parametrize('url', [
    'https://shop.example.com:99999/',
    'https://shop.example.com:port/',
    'https://user@shop.example.com:8443/',
])
def test_an_invalid_port_or_a_user_is_still_refused(instance, url):  # noqa: F811
    client, _, admin, certbot, _ = instance
    answer = client.post('/api/certificates/create', json=_body(url, []), headers=admin)
    assert answer.status_code == 400, answer.get_data(as_text=True)
    assert certbot.names == set()


def test_a_port_does_not_widen_a_key(instance):  # noqa: F811
    client, team, _, certbot, _ = instance
    answer = client.post('/api/certificates/create', headers=team,
                         json=_body('https://other.example:443/x.team.example', []))
    assert answer.status_code == 403, answer.get_data(as_text=True)
    assert certbot.names == set()
