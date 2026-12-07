"""The crypto report page shows Chrome's P-256 CA rule (2027-03-15).

The API names, per certificate, the CA certificates with a P-256 key above it
(tests/test_the_report_names_a_p256_ca_in_the_chain.py). The page has to say it
too: a card counting the certificates caught, coloured only when it is not zero,
a column naming the CA, "not seen" where no chain was seen, and one line with the
rule and the count it cannot judge. The report is answered in the browser from
the real build_crypto_report, as in test_ui_crypto_report_says_what_it_covers.
"""
import json
import os

import pytest

from modules.core.crypto_report import CHROME_P256_CA_NOTE, build_crypto_report
from tests.conftest import _REQUIRE_BROWSER

if _REQUIRE_BROWSER:
    import importlib.util
    if importlib.util.find_spec("playwright") is None:
        raise RuntimeError("playwright is not installed but CERTMATE_UI_REQUIRE_BROWSER=1")
else:
    pytest.importorskip("playwright")

pytestmark = [pytest.mark.e2e, pytest.mark.ui]

BASE_URL = f"http://localhost:{os.environ.get('CERTMATE_TEST_PORT', '18888')}"
P256 = {'type': 'ECDSA', 'size': 256, 'curve': 'secp256r1'}
P384 = {'type': 'ECDSA', 'size': 384, 'curve': 'secp384r1'}


def _ca(cn, key):
    return {'subject_cn': cn, 'issuer_cn': 'Root', 'fingerprint_sha256': cn.encode().hex(), 'key': key}


def _record(n, cas):
    return {'fingerprint': f'{n:064x}', 'subject_cn': f'site{n}.example.test', 'key': P256,
            'signature_algorithm': 'ecdsa-with-SHA256', 'managed': True, 'source': 'issued',
            'not_after': '2027-02-01T00:00:00Z', 'chain_cas': cas}


CAUGHT = _record(1, [_ca('WE1', P256), _ca('GTS Root R4', P384)])
FINE = _record(2, [_ca('YE2', P384)])
UNSEEN = _record(3, None)


def _open(page, records):
    report = build_crypto_report(records, generated_at='2026-12-06T20:00:00Z')
    page.route('**/api/inventory/crypto-report**', lambda route: route.fulfill(
        status=200, content_type='application/json', body=json.dumps(report))
        if route.request.method == 'GET' else route.continue_())
    page.goto(f'{BASE_URL}/inventory/crypto-report', wait_until='networkidle')
    page.wait_for_selector('#reportBody:not(.invisible)')


def _card(page):
    return page.locator('#reportSummary > div:has(> div:text-is("P-256 CA in chain")) > div:nth-child(2)')


def _cell(page, cn):
    return page.locator('#reportAssets tr', has_text=cn).locator('td').nth(4)


def test_a_caught_certificate_is_counted_named_and_explained(browser_page):
    page = browser_page
    _open(page, [CAUGHT, FINE, UNSEEN])
    foreground = page.eval_on_selector('#reportRoot h1', 'el => getComputedStyle(el).color')

    card = _card(page)
    assert card.inner_text().strip() == '1'
    assert card.evaluate('el => getComputedStyle(el).color') != foreground

    assert _cell(page, 'site1.example.test').inner_text().strip() == 'WE1'
    assert _cell(page, 'site2.example.test').inner_text().strip() == 'No'
    assert _cell(page, 'site3.example.test').inner_text().strip() == 'not seen'

    line = page.inner_text('#reportChrome')
    assert CHROME_P256_CA_NOTE in line
    assert '1 certificate has no CA certificate seen above it' in line


def test_no_caught_certificate_leaves_the_card_neutral_and_says_no_rule(browser_page):
    page = browser_page
    _open(page, [FINE])
    foreground = page.eval_on_selector('#reportRoot h1', 'el => getComputedStyle(el).color')

    card = _card(page)
    assert card.inner_text().strip() == '0'
    assert card.evaluate('el => getComputedStyle(el).color') == foreground
    assert page.inner_text('#reportChrome').strip() == ''


def _private_ca(cn):
    return {**_ca(cn, P256), 'under_public_root': False}


def test_a_private_ca_is_named_in_grey_and_not_counted(browser_page):
    """Measured on the e2e bench, 2026-12-07: a step-ca chain (P-256) was counted as caught."""
    page = browser_page
    private = _record(4, [_private_ca('E2E Intermediate CA'), _private_ca('E2E Root CA')])
    _open(page, [CAUGHT, private])

    assert _card(page).inner_text().strip() == '1'
    cell = _cell(page, 'site4.example.test')
    assert cell.inner_text().strip() == 'E2E Intermediate CA, E2E Root CA (private CA, not affected)'
    assert cell.locator('span').evaluate('el => getComputedStyle(el).color') != \
        _cell(page, 'site1.example.test').locator('span').evaluate('el => getComputedStyle(el).color')
    assert '1 certificate has a P-256 CA key in a chain to a private root' in page.inner_text('#reportChrome')


def test_the_page_leaves_superseded_certificates_out_unless_asked(browser_page):
    """Measured on the e2e bench, 2026-12-07: the page counted 334 certificates, 312 of them superseded."""
    page = browser_page
    _open(page, [CAUGHT])
    asked = page.evaluate("performance.getEntriesByType('resource').map(e => e.name)"
                          ".filter(n => n.includes('/api/inventory/crypto-report'))")

    assert asked and all('include_superseded=false' in url for url in asked)
    assert 'include_superseded=false' in page.get_attribute('#reportCsv', 'href')
    assert 'include_superseded=false' in page.get_attribute('#reportJson', 'href')
    assert 'superseded ones left out' in page.inner_text('#reportMeta')


def test_a_certificate_with_no_cn_is_named_by_its_first_dns_name(browser_page):
    page = browser_page
    nameless = {**_record(5, [_ca('YE1', P384)]), 'subject_cn': None,
                'san_dns': ['p256-test.certmate.org']}
    _open(page, [nameless])

    first_cell = page.locator('#reportAssets tr', has_text='p256-test.certmate.org').locator('td').nth(0)
    assert first_cell.inner_text().strip() == 'p256-test.certmate.org'
    assert '(no CN)' not in page.inner_text('#reportAssets')
