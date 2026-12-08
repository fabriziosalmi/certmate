"""Activity says when a renewal replaced nothing, and why (#1577).

A manual renewal of a certificate that was not due was audited as a renewal,
and Activity listed it as "Renewed" with the renewal icon. It is audited as
`skipped` now, with `details.renewed: false` and the reason in
`details.reason`, and the page has to say it: "Not renewed", the reason on the
row, no failure styling, and the renewal icon in neutral colours.

/api/activity is answered in the browser (page.route) with entries of the shape
the server writes (tests/test_a_renewal_that_replaced_nothing_is_audited_as_skipped.py
holds the server to it).
"""
import json
import os
from datetime import UTC, datetime

import pytest

from tests.conftest import _REQUIRE_BROWSER

if _REQUIRE_BROWSER:
    import importlib.util
    if importlib.util.find_spec("playwright") is None:
        raise RuntimeError(
            "playwright is not installed but CERTMATE_UI_REQUIRE_BROWSER=1"
        )
else:
    pytest.importorskip("playwright")

from playwright.sync_api import expect

pytestmark = [pytest.mark.e2e, pytest.mark.ui]

BASE_URL = f"http://localhost:{os.environ.get('CERTMATE_TEST_PORT', '18888')}"
NOW = datetime.now(UTC).isoformat()
NOT_DUE = 'Certificate not yet due for renewal'


def _entry(**fields):
    entry = {'timestamp': NOW, 'operation': 'renew', 'resource_type': 'certificate',
             'status': 'success', 'user': 'ops', 'ip_address': '127.0.0.1', 'details': {},
             'error': None, 'actor': {'kind': 'user', 'label': 'ops'},
             'trigger': {'cause': 'manual'}}
    entry.update(fields)
    return entry


ENTRIES = [
    _entry(resource_id='quiet.example.com', status='skipped',
           details={'force': False, 'renewed': False, 'reason': NOT_DUE}),
    _entry(resource_id='renewed.example.com', details={'force': False, 'renewed': True}),
    _entry(resource_id='broken.example.com', status='failure',
           error='Renewal failed: the CA said no', details={'force': False}),
]


@pytest.fixture
def activity(browser_page, ui_session_cookie):
    context = browser_page.context.browser.new_context(viewport={'width': 1280, 'height': 900})
    context.add_cookies([{'name': 'certmate_session', 'value': ui_session_cookie, 'url': BASE_URL}])
    page = context.new_page()
    page.emulate_media(reduced_motion='reduce')

    def answer(route):
        return route.fulfill(status=200, content_type='application/json',
                             body=json.dumps({'entries': ENTRIES, 'limit': 100, 'complete': True}))

    page.route('**/api/activity?*', answer)
    page.goto(f'{BASE_URL}/activity', wait_until='networkidle')
    page.wait_for_selector('#activityList [data-entry-index]')
    yield page
    if not page.is_closed():
        page.unroute_all(behavior='ignoreErrors')
    context.close()


def _row(page, text):
    return page.locator('#activityList [data-entry-index]', has_text=text)


def _label(row):
    return row.locator('span.font-medium').first.inner_text()


def test_a_renewal_that_replaced_nothing_reads_as_not_renewed_and_says_why(activity):
    row = _row(activity, 'quiet.example.com')
    assert row.count() == 1
    assert _label(row) == 'Not renewed'
    text = row.inner_text()
    assert f'Reason: {NOT_DUE}' in text, text
    assert 'FAILED' not in text, text
    assert row.locator('.bg-danger-surface').count() == 0, 'a renewal that was not due wears red'
    # The renewal icon, in neutral colours.
    icon = row.locator('i.fa-arrows-rotate')
    assert icon.count() == 1
    assert 'text-gray-400' in icon.get_attribute('class')
    assert 'not renewed' in row.get_attribute('aria-label').lower()


def test_a_renewal_still_reads_as_renewed(activity):
    """CONTROL: the skipped styling must not reach a renewal."""
    row = _row(activity, 'renewed.example.com')
    assert _label(row) == 'Renewed'
    icon = row.locator('i.fa-arrows-rotate')
    assert icon.count() == 1
    assert 'text-cyan-500' in icon.get_attribute('class')


def test_a_failed_renewal_still_reads_as_failed(activity):
    """CONTROL: a failure keeps its badge and its icon."""
    row = _row(activity, 'broken.example.com')
    text = row.inner_text()
    assert 'FAILED' in text, text
    assert row.locator('.fa-exclamation-circle').count() == 1


def test_the_renewed_filter_lists_every_attempt_and_each_says_what_happened(activity):
    # A failed renewal is listed there too: the filter is the operation, and the row
    # says how it ended.
    activity.select_option('#filterOp', 'renew')
    expect(activity.locator('#activityList [data-entry-index]')).to_have_count(3)
    assert _label(_row(activity, 'quiet.example.com')) == 'Not renewed'
    assert _label(_row(activity, 'renewed.example.com')) == 'Renewed'


def test_the_detail_of_a_skipped_renewal_says_not_renewed_and_its_status(activity):
    _row(activity, 'quiet.example.com').click()
    title = activity.locator('#activityDetailTitle')
    expect(title).to_have_text('Not renewed')
    body = activity.locator('#activityDetailBody').inner_text()
    assert 'skipped' in body, body
    activity.keyboard.press('Escape')


def test_searching_for_not_renewed_finds_the_skipped_renewal(activity):
    activity.fill('#filterSearch', 'not renewed')
    rows = activity.locator('#activityList [data-entry-index]')
    expect(rows).to_have_count(1)
    expect(_row(activity, 'quiet.example.com')).to_have_count(1)
