"""A certificate with no private key is never counted or shown as Valid (#966).

The dashboard decided "Valid" from the expiry alone, so a certificate restored
from a share-safe backup, with no key anywhere, read "Valid" with a green
padlock: the one state that cannot serve TLS looked like the healthy one. The
list reports `reissue_required` since contract 2.28; the status counts, the
Valid filter, the row and the detail panel now read it.

These run the shipped `updateStats` in node against a minimal DOM, so they
measure the numbers the browser shows rather than the source text.
"""
import json
import pathlib
import re
import shutil
import subprocess

import pytest

pytestmark = [pytest.mark.unit]

REPO = pathlib.Path(__file__).resolve().parent.parent
DASHBOARD = (REPO / 'static' / 'js' / 'dashboard.js').read_text(encoding='utf-8')


def _function(name):
    match = re.search(r'\n    function ' + name + r'\(.*?\n    \}\n', DASHBOARD, re.S)
    assert match, f'{name} not found in dashboard.js'
    return match.group(0)


def _stats(certificates):
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not available')
    script = (
        "var chips = {};\n"
        "var document = {querySelector: function (sel) { var k = sel.match(/\"(\\w+)\"/)[1];\n"
        "    return chips[k] = chips[k] || {textContent: ''}; }};\n"
        + _function('lifeKnown') + _function('hasExpired') + _function('isExpiring') + _function('lostItsKey')
        + _function('isValid') + _function('isOverdue') + _function('isDue')
        + _function('updateStats')
        + "updateStats(" + json.dumps(certificates) + ");\n"
        "var out = {}; Object.keys(chips).forEach(function (k) { out[k] = Number(chips[k].textContent); });\n"
        "console.log(JSON.stringify(out));"
    )
    result = subprocess.run([node, '-e', script], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def _cert(domain, *, keyless=False, days=79):
    return {'domain': domain, 'exists': True, 'expired': False,
            'days_until_expiry': days, 'reissue_required': keyless}


def test_a_keyless_certificate_is_not_counted_as_valid():
    out = _stats([_cert('ok.example.com'), _cert('lost.example.com', keyless=True)])
    assert out == {'all': 2, 'valid': 1, 'overdue': 0, 'due': 0, 'expired': 0}, out


def test_an_expired_certificate_is_counted_even_if_another_is_keyless():
    expired = dict(_cert('old.example.com'), expired=True, days_until_expiry=-2)
    out = _stats([expired, _cert('lost.example.com', keyless=True)])
    assert out == {'all': 2, 'valid': 0, 'overdue': 0, 'due': 0, 'expired': 1}, out


def test_certificates_with_keys_still_count_as_valid_or_due():
    out = _stats([_cert('a.example.com'), _cert('b.example.com', days=10)])
    # Ten days left with no expiry_status (an older server): a renewal that is
    # due, named "Due" since the expiry vocabulary was made one (#1511, P25).
    assert out == {'all': 2, 'valid': 1, 'overdue': 0, 'due': 1, 'expired': 0}, out


def test_the_row_and_the_detail_panel_read_the_same_field():
    """The two renderers that used to say Valid read `lostItsKey` too, and
    the valid filter excludes it. Read from the source because both build DOM
    for a live page; the numbers above are measured in node."""
    assert DASHBOARD.count('lostItsKey(cert)') >= 4
    assert "var keylessRow = lostItsKey(cert);" in DASHBOARD
    assert "var keylessDetail = lostItsKey(cert);" in DASHBOARD


# The status filters count All, Valid, Overdue, Due and Expired, so with a
# keyless certificate they no longer add up to All. What says why is the banner
# above the list, which renderKeylessBanner draws: the dashboard's only place
# for the "No key" count since the header tiles went (#1580).
CERTMATE_JS = (REPO / 'static' / 'js' / 'certmate.js').read_text(encoding='utf-8')


def _banner(certificates, role='operator'):
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not available')
    escape = re.search(r'CM\.escapeHtml = (function\(str\) \{.*?\n    \});\n', CERTMATE_JS, re.S)
    assert escape, 'CertMate.escapeHtml not found in certmate.js'
    script = (
        "var banner = {innerHTML: 'stale', classes: {hidden: true},\n"
        "    replaceChildren: function () { banner.innerHTML = ''; },\n"
        "    classList: {add: function (c) { banner.classes[c] = true; },\n"
        "                remove: function (c) { delete banner.classes[c]; }}};\n"
        "var document = {getElementById: function (id) { return id === 'keylessBanner' ? banner : null; }};\n"
        "var escapeHtml = " + escape.group(1) + ";\n"
        "var ROLE_LEVELS = { viewer: 0, operator: 1, admin: 2 };\n"
        "var currentRole = " + json.dumps(role) + ";\n"
        + _function('roleAtLeast') + _function('renderKeylessBanner')
        + "renderKeylessBanner(" + json.dumps(certificates) + ");\n"
        "console.log(JSON.stringify({hidden: !!banner.classes.hidden, html: banner.innerHTML}));"
    )
    result = subprocess.run([node, '-e', script], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def _named(html):
    """The names the banner lists, in order, without its "and N more" tail."""
    listed = re.search(r'</strong> \((.*?)\), as a share-safe', html)
    assert listed, html
    return re.sub(r' and \d+ more$', '', listed.group(1)).split(', ')


def test_the_banner_names_the_keyless_certificate():
    out = _banner([_cert('ok.example.com'), _cert('lost.example.com', keyless=True)])
    assert out['hidden'] is False
    assert '1 certificate has no private key' in out['html']
    assert _named(out['html']) == ['lost.example.com']
    assert 'reissueKeylessBtn' in out['html']


def test_the_banner_counts_more_than_five_and_names_five():
    lost = [_cert(f'lost{i}.example.com', keyless=True) for i in range(7)]
    out = _banner(lost)
    assert '7 certificates have no private key' in out['html']
    assert _named(out['html']) == [f'lost{i}.example.com' for i in range(5)]
    assert 'and 2 more' in out['html']


def test_without_keyless_certificates_the_banner_is_hidden_and_empty():
    out = _banner([_cert('ok.example.com')])
    assert out == {'hidden': True, 'html': ''}, out


def test_the_banner_escapes_the_name_and_offers_a_viewer_no_button():
    out = _banner([_cert('<b>x</b>.example.com', keyless=True)], role='viewer')
    assert _named(out['html']) == ['&lt;b&gt;x&lt;/b&gt;.example.com'] and '<b>x</b>' not in out['html']
    assert 'reissueKeylessBtn' not in out['html'] and 'An operator can reissue them.' in out['html']
