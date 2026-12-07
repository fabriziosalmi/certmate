"""Every check on a requested name judges the name that will be issued.

`validate_domain` takes a name written as a URL and keeps its host, so a SAN of
`https://other.example/x.team.example` is issued as `other.example`. The scope
of an API key and the guard on external certificates read the same entry as it
was sent, and a key restricted to `*.team.example` saw a string that ends in
`.team.example`. It was given a certificate for a name outside its scope, a
wildcard included, on every route that takes SANs; and a name an external
certificate holds was issued again to any caller.

Two layers, each tested without the other. The names are normalised where a
create and a reissue begin, so every later check and the issuance read one
name. And the scope matcher matches bare names only: whatever reaches it in
another form is out of scope.

certbot is a stand-in and the network is sealed: what is asserted is the `-d`
list certbot would have been given.
"""
import json
import secrets
from unittest import mock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from modules.core.auth import AuthManager
from tests.contract_world import Certbot, certbot_standing_in, sealed, warm_up
from tests.test_certificate_import import make_bundle

pytestmark = [pytest.mark.unit]

SCOPE = ['*.team.example']
OUTSIDE = 'other.example'
HELD = 'held.example'
# One entry per way a URL can end in the scope's suffix while its host is not in it.
FORMS = {
    'path': 'https://other.example/x.team.example',
    'http': 'http://other.example/x.team.example',
    'upper-case scheme': 'HTTPS://other.example/x.team.example',
    'query': 'https://other.example?x.team.example',
    'fragment': 'https://other.example#x.team.example',
    'spaces around': '  https://other.example/x.team.example  ',
    'trailing dot on the host': 'https://other.example./x.team.example',
}
WILDCARD = 'https://*.other.example/x.team.example'


class _Recording(Certbot):
    """The stand-in, keeping the command lines that issue."""

    def __init__(self):
        super().__init__()
        self.issued = []

    def run(self, cmd, **kwargs):
        if 'certonly' in cmd:
            self.issued.append([cmd[i + 1] for i, arg in enumerate(cmd) if arg == '-d'])
        return super().run(cmd, **kwargs)

    @property
    def names(self):
        return {name for names in self.issued for name in names}


@pytest.fixture
def instance(tmp_path, monkeypatch):
    for var, sub in (('CERTMATE_CERT_DIR', 'certs'), ('CERTMATE_DATA_DIR', 'data'),
                     ('CERTMATE_BACKUP_DIR', 'backups'), ('CERTMATE_LOGS_DIR', 'logs')):
        (tmp_path / sub).mkdir()
        monkeypatch.setenv(var, str(tmp_path / sub))
    monkeypatch.setenv('TESTING', 'true')
    legacy = secrets.token_urlsafe(32)
    monkeypatch.setenv('API_BEARER_TOKEN', legacy)
    from modules.factory import create_app, stop_background_work
    app, container = create_app()

    def seed(settings):
        settings.update(email='ops@team.example', dns_provider='cloudflare', setup_completed=True,
                        default_ca='letsencrypt_staging', default_accounts={'cloudflare': 'default'})
        settings['dns_providers'] = {'cloudflare': {'accounts': {
            'default': {'name': 'Default', 'api_token': 'x' * 40}}}}

    container.managers['settings'].update(seed, 'test')
    warm_up()
    ok, key = container.managers['auth'].create_api_key('team', role='operator', allowed_domains=SCOPE)
    assert ok, key
    with certbot_standing_in(_Recording()) as certbot, sealed():
        yield (app.test_client(), {'Authorization': f"Bearer {key['token']}"},
               {'Authorization': f'Bearer {legacy}'}, certbot, container)
    stop_background_work(container)


def _body(domain, sans, challenge='http-01', **more):
    body = dict(domain=domain, san_domains=list(sans), ca_provider='letsencrypt_staging',
                challenge_type=challenge, **more)
    if challenge == 'dns-01':
        body['dns_provider'] = 'cloudflare'
    return body


def _out_of_scope(response):
    assert response.status_code == 403, (response.status_code, response.get_data(as_text=True))
    assert response.get_json()['code'] == 'DOMAIN_OUT_OF_SCOPE'


# --- each route that takes SANs -------------------------------------------

@pytest.mark.parametrize('form', FORMS.values(), ids=FORMS)
def test_create_refuses_a_san_whose_host_is_out_of_scope(instance, form):
    client, team, _legacy, certbot, _container = instance
    _out_of_scope(client.post('/api/certificates/create', json=_body('a.team.example', [form]), headers=team))
    assert certbot.issued == []


def test_an_asynchronous_create_refuses_it_before_it_answers_202(instance):
    client, team, _legacy, certbot, _container = instance
    body = _body('a.team.example', [FORMS['path']])
    _out_of_scope(client.post('/api/certificates/create', json={**body, 'async': True}, headers=team))
    assert certbot.issued == []


def test_the_web_create_refuses_it(instance):
    client, team, _legacy, certbot, _container = instance
    response = client.post('/api/web/certificates/create', headers=team,
                           json=_body('a.team.example', [FORMS['path']]))
    assert response.status_code == 403, response.get_data(as_text=True)
    assert OUTSIDE not in certbot.names


def test_create_refuses_a_wildcard_whose_domain_is_out_of_scope(instance):
    client, team, _legacy, certbot, _container = instance
    _out_of_scope(client.post('/api/certificates/create', headers=team,
                              json=_body('a.team.example', [WILDCARD], 'dns-01')))
    assert certbot.issued == []


@pytest.mark.parametrize('form', FORMS.values(), ids=FORMS)
def test_reissue_refuses_it_and_leaves_the_certificate_readable(instance, form):
    client, team, _legacy, certbot, _container = instance
    assert client.post('/api/certificates/create', headers=team,
                       json=_body('b.team.example', [])).status_code == 201
    certbot.issued.clear()
    _out_of_scope(client.post('/api/certificates/b.team.example/reissue', headers=team,
                              json={'san_domains': [form]}))
    assert certbot.issued == []
    assert client.get('/api/certificates/b.team.example', headers=team).status_code == 200


def test_a_csr_that_names_one_never_reaches_certbot(instance):
    client, team, _legacy, certbot, _container = instance
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'c.team.example')]))
           .add_extension(x509.SubjectAlternativeName(
               [x509.DNSName('c.team.example'), x509.DNSName(FORMS['path'])]), critical=False)
           .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode())
    body = _body('c.team.example', [], csr=csr)
    _out_of_scope(client.post('/api/certificates/create', json=body, headers=team))
    assert certbot.issued == []


def test_the_refusal_is_audited_with_the_name_that_would_have_been_issued(instance):
    client, team, _legacy, _certbot, container = instance
    with mock.patch.object(container.managers['auth'], 'user_can_access_domain',
                           wraps=container.managers['auth'].user_can_access_domain) as judged:
        _out_of_scope(client.post('/api/certificates/create', headers=team,
                                  json=_body('a.team.example', [FORMS['path']])))
    names = [call.args[1] for call in judged.call_args_list]
    assert OUTSIDE in names and FORMS['path'] not in names, names


@pytest.mark.parametrize(('entry', 'kept'), [
    ('https://other.example/x.team.example', 'other.example'), ('http://Other.Example', 'other.example'),
    ('https://*.other.example/x', '*.other.example'),
    ('WWW.Team.Example', 'WWW.Team.Example'), (' www.team.example ', ' www.team.example '),
    ('www.team.example.', 'www.team.example.'), ('not a name', 'not a name'), ('', ''), (None, None), (7, 7)])
def test_only_an_entry_issued_as_another_name_is_rewritten(entry, kept):
    from modules.core.cert_service import _as_issued
    assert _as_issued([entry]) == [kept]


# --- what must keep working -----------------------------------------------

@pytest.mark.parametrize('san', ['www.team.example', 'WWW.Team.Example', 'https://www.team.example/any/path'])
def test_a_san_in_scope_is_issued_however_it_is_written(instance, san):
    client, team, _legacy, certbot, _container = instance
    response = client.post('/api/certificates/create', json=_body('d.team.example', [san]), headers=team)
    assert response.status_code == 201, response.get_data(as_text=True)
    assert certbot.issued == [['d.team.example', 'www.team.example']]


def test_an_unrestricted_caller_may_still_write_a_san_as_a_url(instance):
    client, _team, legacy, certbot, _container = instance
    response = client.post('/api/certificates/create', headers=legacy,
                           json=_body('e.example', ['https://www.e.example/path']))
    assert response.status_code == 201, response.get_data(as_text=True)
    assert certbot.issued == [['e.example', 'www.e.example']]


def test_a_san_that_is_no_name_is_still_the_issuance_s_to_refuse(instance):
    """Not normalised away and not a new answer: 400 to who may ask for it."""
    client, _team, legacy, certbot, _container = instance
    response = client.post('/api/certificates/create', headers=legacy, json=_body('e.example', ['not a name']))
    assert response.status_code == 400, response.get_data(as_text=True)
    assert certbot.issued == []


# --- the guard on external certificates reads the same list ---------------

@pytest.mark.parametrize('san', [HELD, f'https://{HELD}/x', f'HTTPS://{HELD}?x', f'{HELD}.'])
def test_a_name_an_external_certificate_holds_is_refused_however_it_is_written(instance, san):
    client, _team, legacy, certbot, _container = instance
    imported = client.post('/api/certificates/import', headers=legacy,
                           json=dict(make_bundle(names=(HELD,)), external=True))
    assert imported.status_code == 201, imported.get_data(as_text=True)
    response = client.post('/api/certificates/create', json=_body('f.example', [san]), headers=legacy)
    assert response.status_code == 409, response.get_data(as_text=True)
    assert response.get_json()['code'] == 'NAMES_ALREADY_MANAGED'
    assert certbot.issued == []


@pytest.mark.parametrize('san', [f'https://{HELD}/x', f'HTTPS://{HELD}?x'])
def test_a_reissue_cannot_take_a_name_an_external_certificate_holds_either(instance, san):
    client, _team, legacy, certbot, _container = instance
    assert client.post('/api/certificates/create', headers=legacy, json=_body('h.example', [])).status_code == 201
    assert client.post('/api/certificates/import', headers=legacy,
                       json=dict(make_bundle(names=(HELD,)), external=True)).status_code == 201
    certbot.issued.clear()
    response = client.post('/api/certificates/h.example/reissue', headers=legacy, json={'san_domains': [san]})
    assert response.status_code == 409, response.get_data(as_text=True)
    assert certbot.issued == []


@pytest.mark.parametrize('san', ['https://www.team.example/any/path', 'WWW.team.example'])
def test_a_reissue_takes_a_san_in_scope_however_it_is_written(instance, san):
    client, team, _legacy, certbot, _container = instance
    assert client.post('/api/certificates/create', headers=team,
                       json=_body('i.team.example', [])).status_code == 201
    certbot.issued.clear()
    response = client.post('/api/certificates/i.team.example/reissue', headers=team, json={'san_domains': [san]})
    assert response.status_code == 200, response.get_data(as_text=True)
    assert certbot.issued == [['i.team.example', 'www.team.example']]


# --- the ACME server's own names ------------------------------------------

def test_an_acme_order_takes_no_name_with_a_line_break_in_it():
    """Its label rule ended in `$`, which matches before a final line break, so
    "other.example\\n.lab.internal" was a name under *.lab.internal."""
    from modules.core.acme_server import _LABEL_RE
    assert _LABEL_RE.match('web') and not _LABEL_RE.match('web\n')
    from tests.acme_support import ChallengeServer, eab_for, registered_client, served_app
    responder = ChallengeServer()
    try:
        app = served_app(responder)
        client = registered_client(app, eab_for(app, ['*.lab.internal']))

        def order(value):
            return client.post('new-order', {'identifiers': [{'type': 'dns', 'value': value}]})
        assert order('web.lab.internal').status_code == 201
        for value in ('other.example\n.lab.internal', 'web.lab\n.internal', *FORMS.values()):
            refused = order(value)
            assert refused.status_code == 400, (value, refused.status_code)
            assert refused.get_json()['type'].endswith(':rejectedIdentifier')
    finally:
        responder.close()


# --- the second layer, by itself ------------------------------------------

@pytest.mark.parametrize('name', [*FORMS.values(), WILDCARD, 'other.example/x.team.example',
                                  'other.example\\x.team.example', 'other.example\n.team.example',
                                  'other.example x.team.example', 'other.example,x.team.example',
                                  'other.example\x00.team.example', 'u@x.team.example', '[::1].team.example'])
def test_the_matcher_matches_bare_names_only(name):
    assert AuthManager.domain_matches_scope(name, SCOPE) is False
    assert AuthManager.domain_matches_scope(name, None) is True


@pytest.mark.parametrize(('name', 'scope', 'matches'), [
    ('a.team.example', SCOPE, True), ('A.Team.Example', SCOPE, True), (' a.team.example ', SCOPE, True),
    ('a.b.team.example', SCOPE, True), ('_acme.team.example', SCOPE, True), ('team.example', SCOPE, False),
    ('*.team.example', SCOPE, True), ('*.team.example', ['team.example'], False),
    ('other.example', SCOPE, False), ('ip-10-0-0-5', ['ip-10-0-0-5'], True), ('a.team.example', [], False)])
def test_the_matcher_answers_bare_names_as_before(name, scope, matches):
    assert AuthManager.domain_matches_scope(name, scope) is matches


def test_the_matcher_alone_refuses_a_create_that_was_not_normalised(instance):
    """With the first layer taken out, the second still refuses."""
    client, team, _legacy, certbot, _container = instance
    with mock.patch('modules.core.cert_service._as_issued', lambda sans: sans):
        _out_of_scope(client.post('/api/certificates/create', headers=team,
                                  json=_body('a.team.example', [FORMS['path']])))
    assert certbot.issued == []


def test_normalising_alone_refuses_a_create_the_matcher_would_take(instance):
    """With the second layer taken out, the first still refuses."""
    client, team, _legacy, certbot, _container = instance
    with mock.patch('modules.core.auth._is_bare_name', lambda name: True):
        assert AuthManager.domain_matches_scope(FORMS['path'], SCOPE) is True
        _out_of_scope(client.post('/api/certificates/create', headers=team,
                                  json=_body('a.team.example', [FORMS['path']])))
    assert certbot.issued == []


def test_a_san_recorded_as_a_url_does_not_come_back_by_inheritance(instance, tmp_path):
    """Issuance records names, but a record can be restored or edited by hand: a
    reissue that inherits the list is judged on the name, not on the entry.

    The edit is made the way a restore makes it, after the create's listeners
    have run and with one rename. `Path.write_text` truncates and then writes:
    a listener that read the record in between found it empty and quarantined
    it, the edit went into the quarantined file, and the reissue inherited
    nothing and was rightly allowed (#1606)."""
    client, team, _legacy, certbot, container = instance
    assert client.post('/api/certificates/create', headers=team,
                       json=_body('g.team.example', [])).status_code == 201
    container.managers['events']._work.join()
    record = tmp_path / 'certs' / 'g.team.example' / 'metadata.json'
    metadata = json.loads(record.read_text())
    metadata['san_domains'] = [FORMS['path']]
    type(container.managers['certificates'])._atomic_json_write(record, metadata)
    certbot.issued.clear()
    _out_of_scope(client.post('/api/certificates/g.team.example/reissue', headers=team, json={}))
    assert certbot.issued == []
    # The refusal was for the edited record, not for one the test lost.
    assert json.loads(record.read_text())['san_domains'] == [FORMS['path']]
    assert not list(record.parent.glob('metadata.json.corrupt-*'))
