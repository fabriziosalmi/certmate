"""The Route53 account forms carry the optional hosted zone ID of DNS alias
mode (#1681), and clearing it clears it in the account."""

import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

SETTINGS_JS = Path(__file__).resolve().parent.parent / 'static/js/settings.js'


def _run(node, script):
    result = subprocess.run([node, '-e', script, str(SETTINGS_JS)],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr


def test_the_route53_account_modal_asks_for_the_hosted_zone_id(node):
    _run(node, r"""
const fs = require('fs');
global.window = global;
// The fields are built as DOM nodes (CertMate.el): they go into an element.
const fakeDom = require(require('path').join(process.argv[1], '..', '..', '..', 'tests', 'fake_dom.js'));
const fakeDocument = fakeDom.createDocument();
global.CertMate = Object.assign({globalActions() {}, actions() {}, escapeHtml: s => String(s),
    formatTime: () => '12:00', lockScroll() {}, unlockScroll() {}}, fakeDom.builders(fakeDocument));
global.setTimeout = () => 0;
const fields = Object.assign(fakeDocument.createElement('div'), {querySelector() { return null; }});
const modal = {dataset: {}, classList: {add() {}, remove() {}, contains() { return true; }},
    querySelector() { return null; }};
const elements = {addAccountModal: modal, 'addAccountModal-title': {textContent: ''},
    'modal-provider-fields': fields, 'account-name': {value: ''},
    'account-description': {value: ''}, 'set-as-default': {checked: false},
    settingsDebugOutput: {appendChild() {}, scrollHeight: 0}};
global.document = {activeElement: null, body: {style: {}}, addEventListener() {},
    getElementById(id) { return elements[id] || null; }, createElement() { return {}; }};
eval(fs.readFileSync(process.argv[1], 'utf8'));
window.showAddAccountModal('route53');
if (!fields.innerHTML.includes('name="hosted_zone_id"'))
    throw Error('The Route53 account form has no hosted_zone_id field');
""")


def test_clearing_the_hosted_zone_id_is_sent_to_the_account_api(node):
    _run(node, r"""
const fs = require('fs');
global.window = global;
global.CertMate = {globalActions() {}, actions() {}, escapeHtml: s => String(s), formatTime: () => '12:00'};
global.FormData = class {get(key) { return {
    'edit-provider-name': 'route53', 'edit-account-id': 'prod',
    name: 'prod', description: '', set_as_default: ''}[key]; }};
const elements = {editAccountForm: {}, 'edit-modal-provider-fields': {
    querySelectorAll() { return [{name: 'hosted_zone_id', value: ''}]; }},
    settingsDebugOutput: {appendChild() {}, scrollHeight: 0}};
global.document = {addEventListener() {}, createElement() { return {}; },
    getElementById(id) { return elements[id] || null; }};
let sent;
global.fetch = (url, options) => {
    sent = {url, body: JSON.parse(options.body)};
    return new Promise(() => {});
};
eval(fs.readFileSync(process.argv[1], 'utf8'));
window.saveEditAccount();
if (sent.url !== '/api/dns/route53/accounts/prod?check=1' || sent.body.hosted_zone_id !== '')
    throw Error('A cleared hosted zone ID was not submitted');
""")


def test_the_legacy_route53_form_round_trips_the_hosted_zone_id(node):
    _run(node, r"""
const fs = require('fs');
global.window = global;
global.CertMate = {globalActions() {}, actions() {}, escapeHtml: s => String(s), formatTime: () => '12:00'};
const values = {default_ca: 'letsencrypt', dns_provider: 'route53',
    challenge_type: 'dns-01', route53_auth_mode: 'iam_role',
    route53_region: 'eu-west-3', route53_hosted_zone_id: ''};
global.FormData = class {get(key) { return values[key] || ''; }};
const elements = {
    'route53-legacy-config': {style: {display: 'block'}},
    route53_auth_mode: {value: 'iam_role'},
    route53_hosted_zone_id: {value: 'ZOLD'},
    'storage-backend': {value: 'local_filesystem'},
    'storage-cert-dir': {value: 'certificates'},
    pfx_password: {value: ''},
    settingsDebugOutput: {appendChild() {}, scrollHeight: 0}
};
global.document = {getElementById(id) { return elements[id] || null; },
    querySelectorAll() { return []; }, addEventListener() {}, createElement() { return {}; }};
const code = fs.readFileSync(process.argv[1], 'utf8').replace(/\}\)\(\);\s*$/,
    'window.__test = (settings) => { isLoading = false; currentSettings = settings; form = {}; }; ' +
    'window.__save = saveSettings; window.__populateLegacy = populateLegacyProviderFields; })();');
eval(code);
window.__populateLegacy('route53', {auth_mode: 'iam_role', hosted_zone_id: 'ZDELEGATED'});
if (elements.route53_hosted_zone_id.value !== 'ZDELEGATED') throw Error('The saved zone ID was not shown');
window.__populateLegacy('route53', {auth_mode: 'iam_role', hosted_zone_id: ''});
if (elements.route53_hosted_zone_id.value !== '') throw Error('Reload restored a stale zone ID');
const settings = {setup_completed: true, api_bearer_token_hash: 'stored',
    email: 'ops@example.com', ca_providers: {letsencrypt: {email: 'ops@example.com'}},
    dns_providers: {route53: {accounts: {default: {auth_mode: 'iam_role', hosted_zone_id: 'ZOLD'}}}}};
let sent;
global.fetch = (url, options) => {sent = JSON.parse(options.body); return new Promise(() => {});};
window.__test(settings);
window.__save();
if (sent.dns_providers.route53.accounts.default.hosted_zone_id !== '')
    throw Error('Clearing the zone ID in the form did not clear it in the account');
// A zone ID alone is not a credential: with access-key mode and no keys,
// the form writes no account.
values.route53_auth_mode = 'access_keys'; values.route53_hosted_zone_id = 'ZDELEGATED';
sent = null; window.__test(settings); window.__save();
if (sent.dns_providers) throw Error('A zone ID alone made an account with no credential');
""")
