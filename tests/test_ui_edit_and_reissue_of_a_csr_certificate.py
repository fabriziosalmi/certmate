"""Edit & Reissue of a certificate issued from a CSR, in the browser (#1682).

What only a browser shows: what the edit form sends. It used to drop a CSR
pasted into it (the `csrPem && !editingDomain` checks), so the server never saw
it. Without a new CSR it must not send a key shape for a CSR certificate: the
server re-submits the stored CSR and refuses one. The certificate list and the
reissue are answered by the test, so no CA is involved.
"""
import json
import os

import pytest

from tests.conftest import _REQUIRE_BROWSER, TEST_EMAIL
from tests.conftest import BASE_URL as _API_URL

if _REQUIRE_BROWSER:
    import importlib.util
    if importlib.util.find_spec("playwright") is None:
        raise RuntimeError("playwright is not installed but CERTMATE_UI_REQUIRE_BROWSER=1")
else:
    pytest.importorskip("playwright")

pytestmark = [pytest.mark.e2e, pytest.mark.ui]

BASE_URL = f"http://localhost:{os.environ.get('CERTMATE_TEST_PORT', '18888')}"

DOMAIN = 'device.example.com'
CSR = (
    "-----BEGIN CERTIFICATE REQUEST-----\n"
    "MIHxMIGYAgEAMBkxFzAVBgNVBAMMDmFwaS5leGFtcGxlLmNvbTBZMBMGByqGSM49\n"
    "-----END CERTIFICATE REQUEST-----"
)


def _certificate(key_state):
    return {
        'domain': DOMAIN, 'exists': True, 'days_left': 30, 'days_until_expiry': 30,
        'seconds_left': 30 * 86400, 'expired': False, 'needs_renewal': False, 'usable': True,
        'private_key_present': key_state == 'present', 'private_key_state': key_state,
        'reissue_required': False, 'expiry_date': '2027-01-23 03:00:00',
        'dns_provider': 'cloudflare', 'ca_provider': 'letsencrypt', 'challenge_type': 'dns-01',
        'san_domains': ['alt.example.com'], 'auto_renew': True, 'tags': [], 'notes': None,
        'renewal_info': None, 'renews_at': '2027-01-13T21:00:00Z',
    }


@pytest.fixture(scope="module", autouse=True)
def _a_usable_ca(docker_container, ui_session_cookie):
    """The form refuses to submit while no CA is usable (#1045)."""
    import requests
    session = requests.Session()
    session.cookies.set("certmate_session", ui_session_cookie)
    session.headers["Origin"] = _API_URL
    url = f"{_API_URL}/api/web/settings"
    before = session.get(url).json().get("email") or ""
    assert session.post(url, json={"email": TEST_EMAIL}).ok
    yield
    assert session.post(url, json={"email": before}).ok


def _edit(page, key_state):
    """Open Edit & Reissue on a certificate the test serves, and catch the reissue."""
    page.route('**/api/certificates', lambda route: route.fulfill(
        status=200, content_type='application/json', body=json.dumps([_certificate(key_state)]))
        if route.request.method == 'GET' else route.continue_())
    seen = []
    fragment = f'/api/certificates/{DOMAIN}/reissue'
    page.on('request', lambda r: seen.append(json.loads(r.post_data or '{}'))
            if r.method == 'POST' and fragment in r.url else None)
    page.route(f'**{fragment}**', lambda route: route.fulfill(
        status=200, content_type='application/json',
        body=json.dumps({'success': True, 'domain': DOMAIN, 'message': 'ok'})))
    page.goto(BASE_URL, wait_until="networkidle")
    page.evaluate(f"startEditReissue('{DOMAIN}')")
    page.wait_for_selector('#createCertFormContainer', state='visible')
    return seen


def _pick_rsa(page):
    page.click('#advancedOptionsToggle')
    page.wait_for_selector('#cert_key_type', state='visible')
    page.select_option('#cert_key_type', 'rsa')


def _reissue(page):
    page.click('#createCertForm button[type="submit"]')
    page.wait_for_timeout(800)


def test_a_csr_pasted_into_the_edit_form_reaches_the_server(browser_page):
    posts = _edit(browser_page, 'external')
    browser_page.click('#csr_toggle')
    browser_page.fill('#cert_csr', CSR)
    browser_page.wait_for_timeout(200)
    _reissue(browser_page)
    assert posts, 'the reissue request was never sent'
    body = posts[-1]
    assert body.get('csr', '').startswith('-----BEGIN CERTIFICATE REQUEST'), body
    assert 'san_domains' not in body, body
    for key in ('key_type', 'key_size', 'elliptic_curve'):
        assert key not in body, f'{key} was sent alongside the CSR'


def test_a_csr_certificate_is_reissued_without_a_key_shape(browser_page):
    """No new CSR: the server re-submits the stored one, so a key shape would be refused."""
    posts = _edit(browser_page, 'external')
    _pick_rsa(browser_page)
    _reissue(browser_page)
    assert posts, 'the reissue request was never sent'
    for key in ('key_type', 'key_size', 'elliptic_curve'):
        assert key not in posts[-1], f'{key} was sent for a CSR certificate: {posts[-1]}'


def test_a_certificate_whose_key_is_held_here_still_sends_its_key_shape(browser_page):
    """The control: without it, the test above would pass on a form that never sends one."""
    posts = _edit(browser_page, 'present')
    _pick_rsa(browser_page)
    _reissue(browser_page)
    assert posts, 'the reissue request was never sent'
    assert posts[-1].get('key_type') == 'rsa', posts[-1]
