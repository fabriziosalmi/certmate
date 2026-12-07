"""The dashboard shows each certificate's key, and marks only a weak one (#1578).

The list shows the key under the certificate's name and the detail panel in a
Public key row, as the crypto report classifies it (key_classification): RSA
2048, ECDSA P-256 or ML-DSA-65 in the neutral colour the report gives an
acceptable key, a weak key in amber with the report's reason on hover. What only
a browser shows: that the badge is in the row and the panel, in which colour,
and that it stays on screen at 360 px. The list is answered in the browser
(page.route), as in tests/test_ui_a_failed_letsencrypt_certificate_suggests_staging.py;
the badge's label, colour and escaping are measured in node by
tests/test_the_key_badge_warns_only_on_a_weak_key.py.
"""
import importlib.util
import json
import re
from datetime import UTC, datetime, timedelta

import pytest

from tests.conftest import _REQUIRE_BROWSER, BASE_URL

if _REQUIRE_BROWSER and importlib.util.find_spec('playwright') is None:
    raise RuntimeError('playwright is not installed but CERTMATE_UI_REQUIRE_BROWSER=1')
expect = pytest.importorskip('playwright.sync_api').expect

pytestmark = [pytest.mark.e2e, pytest.mark.ui]

WARNING = re.compile(r'\btext-warning-fg\b')
NEUTRAL = re.compile(r'\btext-muted\b')
WEAK_REASON = 'RSA 1024-bit is below 2048-bit'


def _key(algorithm, size, curve, classification, detail):
    return {'key_algorithm': algorithm, 'key_size': size, 'key_curve': curve,
            'key_classification': classification, 'key_detail': detail}


def _cert(domain, **fields):
    expires = datetime.now(UTC) + timedelta(days=60)
    return {
        'domain': domain, 'exists': True, 'expired': False, 'expiry_status': 'ok',
        'days_until_expiry': 60, 'seconds_left': 60 * 86400,
        'expiry_date': expires.strftime('%Y-%m-%d %H:%M:%S'),
        'usable': True, 'private_key_state': 'present', 'reissue_required': False, **fields,
    }


CERTIFICATES = [
    _cert('rsa2048.example.test', **_key('RSA', 2048, None, 'acceptable', 'RSA 2048-bit')),
    _cert('rsa1024.example.test', **_key('RSA', 1024, None, 'weak', WEAK_REASON)),
    _cert('p256.example.test', **_key('ECDSA', 256, 'secp256r1', 'acceptable', 'elliptic curve secp256r1')),
    _cert('mldsa.example.test', **_key('ML-DSA-65', None, None, 'pqc', 'ML-DSA-65 (post-quantum)')),
    # A certificate that could not be parsed, and one from a server older than the fields.
    _cert('unknown.example.test', expiry_date=None, expired=None,
          **_key(None, None, None, None, None)),
    _cert('older.example.test'),
    {'domain': 'missing.example.test', 'exists': False, **_key(None, None, None, None, None)},
]

# What each row's badge and its Public key row say, and in which colour.
SHOWN = {
    'rsa2048.example.test': ('RSA 2048', NEUTRAL),
    'rsa1024.example.test': ('RSA 1024', WARNING),
    'p256.example.test': ('ECDSA P-256', NEUTRAL),
    'mldsa.example.test': ('ML-DSA-65', NEUTRAL),
    'unknown.example.test': ('Unknown', NEUTRAL),
    'older.example.test': ('Unknown', NEUTRAL),
}


@pytest.fixture
def page(browser_page, ui_session_cookie):
    context = browser_page.context.browser.new_context(viewport={'width': 1440, 'height': 900})
    context.add_cookies([{'name': 'certmate_session', 'value': ui_session_cookie, 'url': BASE_URL}])
    page = context.new_page()
    page.route('**/api/certificates', lambda route: route.fulfill(
        status=200, content_type='application/json', body=json.dumps(CERTIFICATES))
        if route.request.method == 'GET' else route.continue_())
    page.goto(BASE_URL, wait_until='networkidle')
    page.wait_for_selector('tr[data-row-domain="rsa2048.example.test"]', state='visible')
    yield page
    if not page.is_closed():
        page.unroute_all(behavior='ignoreErrors')
    context.close()


def _row_badge(page, domain):
    return page.locator(f'tr[data-row-domain="{domain}"] [data-key-badge] > span')


def test_each_row_shows_its_key_and_only_the_weak_one_is_a_warning(page):
    expect(page.locator('#certificatesList tr[data-row-domain]')).to_have_count(len(CERTIFICATES))
    for domain, (label, tone) in SHOWN.items():
        badge = _row_badge(page, domain)
        expect(badge).to_have_text(label)
        expect(badge).to_have_class(tone)
    expect(page.locator('#certificatesList [data-key-badge] > span.text-warning-fg')).to_have_count(1)
    expect(_row_badge(page, 'rsa1024.example.test')).to_have_attribute('title', WEAK_REASON)
    expect(_row_badge(page, 'rsa2048.example.test')).not_to_have_class(WARNING)
    # The key is not the certificate's state: RSA 2048 is still Valid.
    expect(page.locator('tr[data-row-domain="rsa2048.example.test"]').get_by_text('Valid', exact=True)).to_be_visible()
    # A certificate that is not there has no key to show.
    missing = page.locator('tr[data-row-domain="missing.example.test"]')
    expect(missing).to_contain_text('Not Found')
    expect(missing.locator('[data-key-badge]')).to_have_count(0)


def test_the_detail_panel_shows_the_same_badge(page):
    panel = page.locator('#certDetailPanel')
    key_row = panel.locator('dt', has_text='Public key').locator('xpath=following-sibling::dd')
    for domain, (label, tone) in SHOWN.items():
        page.get_by_role('button', name=f'View details for {domain}').click()
        expect(key_row).to_have_text(label)
        expect(key_row.locator('span').first).to_have_class(tone)
        panel.get_by_role('button', name='Close certificate details').click()
        expect(panel).not_to_be_visible()


def test_the_warning_stays_on_screen_on_a_phone(page):
    page.set_viewport_size({'width': 360, 'height': 800})
    warning = _row_badge(page, 'rsa1024.example.test')
    expect(warning).to_be_visible()
    bounds = warning.bounding_box()
    assert 0 <= bounds['x'] and bounds['x'] + bounds['width'] <= 360, bounds
