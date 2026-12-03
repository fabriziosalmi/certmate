"""The dashboard shows active certificate key types and highlights RSA (#1578)."""
import importlib.util
import re
from datetime import UTC, datetime, timedelta

import pytest

from tests.conftest import BASE_URL, _REQUIRE_BROWSER

if _REQUIRE_BROWSER and importlib.util.find_spec('playwright') is None:
    raise RuntimeError('playwright is not installed but CERTMATE_UI_REQUIRE_BROWSER=1')
expect = pytest.importorskip('playwright.sync_api').expect

pytestmark = [pytest.mark.e2e, pytest.mark.ui]


def _cert(domain, **fields):
    expires = datetime.now(UTC) + timedelta(days=60)
    return {
        'domain': domain, 'exists': True, 'expired': False, 'expiry_status': 'ok',
        'days_until_expiry': 60, 'seconds_left': 60 * 86400,
        'expiry_date': expires.strftime('%Y-%m-%d %H:%M:%S'),
        'usable': True, 'private_key_state': 'present', **fields,
    }


def test_certificate_key_types_are_shown_in_the_list_and_details(browser_page):
    page = browser_page
    certificates = [
        _cert('rsa.example.test', public_key_algorithm='RSA'),
        _cert('ec.example.test', public_key_algorithm='ECDSA'),
        _cert('unknown.example.test', public_key_algorithm=None, expiry_date=None, expired=None),
        _cert('older.example.test'),
        {'domain': 'missing.example.test', 'exists': False, 'public_key_algorithm': None},
    ]
    page.route('**/api/certificates', lambda route: route.fulfill(json=certificates))
    page.goto(BASE_URL)

    rows = page.locator('#certificatesList [data-row-domain]')
    expect(rows).to_have_count(len(certificates))
    warning = rows.get_by_text('RSA', exact=True)
    expect(warning).to_be_visible()
    expect(warning).to_have_class(re.compile(r'\btext-warning-fg\b'))
    expect(rows.filter(has_text='rsa.example.test').get_by_text('Valid', exact=True)).to_be_visible()
    expect(rows.get_by_text('ECDSA', exact=True)).to_have_class(re.compile(r'\btext-muted\b'))
    expect(rows.get_by_text('Unknown', exact=True)).to_have_count(2)
    expect(rows.filter(has_text='missing.example.test')).to_contain_text('Not Found')

    panel = page.locator('#certDetailPanel')
    key_type = panel.locator('dt', has_text='Key type').locator('xpath=following-sibling::dd')
    for domain, algorithm in [('rsa.example.test', 'RSA'), ('ec.example.test', 'ECDSA'),
                              ('unknown.example.test', 'Unknown')]:
        page.get_by_role('button', name=f'View details for {domain}').click()
        expect(key_type).to_have_text(algorithm)
        panel.get_by_role('button', name='Close certificate details').click()
        expect(panel).not_to_be_visible()

    page.set_viewport_size({'width': 360, 'height': 800})
    expect(warning).to_be_visible()
    bounds = warning.bounding_box()
    assert 0 <= bounds['x'] and bounds['x'] + bounds['width'] <= 360
