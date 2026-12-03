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
