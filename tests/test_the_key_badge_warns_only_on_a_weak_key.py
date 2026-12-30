"""The dashboard marks a certificate's key only when the crypto report calls it weak (#1578).

The list and the detail panel show every certificate's key. Painting every RSA
key amber would make an ordinary estate a list of warnings next to a crypto
report that calls the same keys Acceptable, in a neutral colour. The class comes
from the API (key_classification, the report's own), and the badge reads it.

These run the shipped `certificateKeyBadge` from static/js/dashboard.js in node
with the real `statusBadge` and `escapeHtml` from static/js/certmate.js, so what
is asserted is the badge the browser draws.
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
CERTMATE = (REPO / 'static' / 'js' / 'certmate.js').read_text(encoding='utf-8')

WARNING = 'text-warning-fg'
NEUTRAL = 'text-muted'


def _slice(source, pattern, what):
    match = re.search(pattern, source, re.S)
    assert match, f'{what} not found'
    return match.group(0) + '\n'


def _badge_block():
    """The badge function and the two tables above it, lifted out verbatim."""
    start = DASHBOARD.index('    var KEY_CURVE_NAMES = {')
    end = DASHBOARD.index('\n    }\n', DASHBOARD.index('    function certificateKeyBadge(')) + len('\n    }\n')
    return DASHBOARD[start:end]


def _badges(certificates):
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not available')
    script = (
        'var CM = {};\n'
        + _slice(CERTMATE, r'CM\.escapeHtml = function\(str\) \{.*?\n    \};', 'CM.escapeHtml')
        + _slice(CERTMATE, r'var STATUS_TONES = \{.*?\n    \};', 'STATUS_TONES')
        + _slice(CERTMATE, r"var STATUS_SHAPE = '[^']*'(?: \+\s*'[^']*')*;", 'STATUS_SHAPE')
        + _slice(CERTMATE, r'CM\.statusBadge = function\(.*?\n    \};', 'CM.statusBadge')
        + 'var CertMate = CM;\n'
        + _badge_block()
        + 'console.log(JSON.stringify(' + json.dumps(certificates) + '.map(certificateKeyBadge)));\n'
    )
    result = subprocess.run([node, '-e', script], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def _read(html):
    title = re.search(r' title="([^"]*)"', html)
    return {
        'label': re.sub(r'<[^>]+>', '', html),
        'tone': WARNING if WARNING in html else NEUTRAL if NEUTRAL in html else html,
        'title': title.group(1) if title else None,
    }


def _badge(**cert):
    return _read(_badges([cert])[0])


def _key(algorithm, size, curve, classification, detail):
    return {'key_algorithm': algorithm, 'key_size': size, 'key_curve': curve,
            'key_classification': classification, 'key_detail': detail}


def test_the_extracted_block_is_the_real_one():
    """Guard the guard: a slice that lost the function would test nothing."""
    block = _badge_block()
    assert 'function certificateKeyBadge(cert)' in block
    assert "key_classification === 'weak'" in block


@pytest.mark.parametrize('key, label', [
    (_key('RSA', 2048, None, 'acceptable', 'RSA 2048-bit'), 'RSA 2048'),
    (_key('RSA', 4096, None, 'acceptable', 'RSA 4096-bit'), 'RSA 4096'),
    (_key('ECDSA', 256, 'secp256r1', 'acceptable', 'elliptic curve secp256r1'), 'ECDSA P-256'),
    (_key('ECDSA', 384, 'secp384r1', 'acceptable', 'elliptic curve secp384r1'), 'ECDSA P-384'),
    (_key('Ed25519', 256, None, 'modern', 'Ed25519'), 'Ed25519'),
    (_key('Ed448', 448, None, 'modern', 'Ed448'), 'Ed448'),
    (_key('ML-DSA-65', None, None, 'pqc', 'ML-DSA-65 (post-quantum)'), 'ML-DSA-65'),
    (_key('Unknown', None, None, 'unknown', 'Unknown'), 'Unknown'),
])
def test_a_key_that_is_not_weak_is_neutral(key, label):
    """RSA included: RSA 2048 is what the report calls acceptable."""
    assert _badge(**key) == {'label': label, 'tone': NEUTRAL, 'title': 'Public key'}


@pytest.mark.parametrize('key, label', [
    (_key('RSA', 1024, None, 'weak', 'RSA 1024-bit is below 2048-bit'), 'RSA 1024'),
    (_key('ECDSA', 224, 'secp224r1', 'weak', 'elliptic curve secp224r1 below P-256'), 'ECDSA secp224r1'),
    (_key('DSA', 2048, None, 'weak', 'DSA is deprecated'), 'DSA 2048'),
])
def test_a_weak_key_is_a_warning_that_says_why(key, label):
    assert _badge(**key) == {'label': label, 'tone': WARNING, 'title': key['key_detail']}


@pytest.mark.parametrize('cert', [
    _key(None, None, None, None, None),   # no certificate to read
    {},                                   # a server older than the fields
])
def test_with_no_key_to_read_it_says_unknown(cert):
    assert _badge(**cert) == {'label': 'Unknown', 'tone': NEUTRAL, 'title': 'Public key'}


def test_what_the_api_sends_is_escaped():
    html = _badges([_key('ECDSA', 1, '<b>x</b>', 'weak', '"><img src=x onerror=alert(1)>')])[0]
    assert '<b>' not in html and '<img' not in html
    assert '&lt;b&gt;x&lt;/b&gt;' in html and '&quot;&gt;&lt;img' in html


def test_the_row_and_the_detail_panel_draw_the_same_badge():
    """The row builds its badge as a node and the detail panel as markup, both
    from certificateKeyBadgeParts: read from the source here, and the two
    drawings compared in node below."""
    assert ("dom('div', {class: 'mt-1', 'data-key-badge': true}, "
            "CertMate.statusBadgeNode.apply(CertMate, certificateKeyBadgeParts(cert)))") in DASHBOARD
    assert 'return CertMate.statusBadge.apply(CertMate, certificateKeyBadgeParts(cert));' in DASHBOARD
    assert "detailRow('Public key', certificateKeyBadge(cert))" in DASHBOARD


def test_the_badge_as_a_node_is_the_badge_as_markup():
    """CertMate.statusBadgeNode, serialized, is CertMate.statusBadge: the row and
    the detail panel cannot drift apart. Run with the real helpers of
    static/js/certmate.js on the small DOM of tests/fake_dom.js."""
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not available')
    certificates = [
        _key('RSA', 2048, None, 'acceptable', 'RSA 2048-bit'),
        _key('ECDSA', 256, 'secp256r1', 'acceptable', 'elliptic curve secp256r1'),
        _key('RSA', 1024, None, 'weak', 'RSA 1024-bit is below 2048-bit'),
        # Markup in the label and a quote in the title stay text. (A browser
        # leaves < and > in an attribute unescaped, as fake_dom does: not
        # compared here.)
        _key('ECDSA', 1, '<b>x</b>', 'weak', 'below P-256 & "deprecated"'),
        {},
    ]
    script = (
        'var fakeDom = require(' + json.dumps(str(REPO / 'tests' / 'fake_dom.js')) + ');\n'
        'var CM = fakeDom.builders(fakeDom.createDocument());\n'
        'var CertMate = CM;\n'
        + _badge_block()
        + 'console.log(JSON.stringify(' + json.dumps(certificates) + '.map(function (cert) {\n'
        '  return [certificateKeyBadge(cert),\n'
        '          CertMate.statusBadgeNode.apply(CertMate, certificateKeyBadgeParts(cert)).outerHTML];\n'
        '})));\n'
    )
    result = subprocess.run([node, '-e', script], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    pairs = json.loads(result.stdout)
    assert len(pairs) == len(certificates)
    for markup, built in pairs:
        assert built == markup
