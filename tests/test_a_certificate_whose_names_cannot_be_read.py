"""A scoped key is refused a certificate whose names cannot be read.

The scope rule needs the names a certificate covers. They come from the
certificate and from the `san_domains` CertMate records. When the copy it
serves is missing or torn, certbot's lineage still has the certificate:
`live/<name>/cert.pem`, then the newest generation in `archive/<name>/`. When
neither a certificate nor a record names anything, the scope cannot be
confirmed, and a scoped key is refused rather than checked against the one
name the request carries.
"""
import datetime
import json
import os
import secrets

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtensionOID, NameOID

from tests.contract_world import write_certificate

pytestmark = [pytest.mark.unit]

SCOPE = ['*.team.example']
OTHER = 'other.example'
LIVE = 'live.team.example'          # served copy torn, live/ names the other tenant
ARCHIVED = 'archived.team.example'  # only archive/, newest generation names the other tenant
BLANK = 'blank.team.example'        # nothing readable, no record
RECORDED = 'recorded.team.example'  # nothing readable, a record that lists no other name
FINE = 'fine.team.example'          # served copy torn, live/ names only the scope
NAMELESS = 'nameless.team.example'  # its subjectAltName names nothing, no record
NAMED = 'named.team.example'        # its subjectAltName names nothing, a record names it


def _torn(directory):
    (directory / 'cert.pem').write_bytes(b'-----BEGIN CERTIFICATE-----\ntorn')


def _names_nothing(directory, name):
    """A served copy whose subjectAltName names nothing, as RFC 5280 forbids.

    cryptography 50 read it as naming nothing; 51 loads it and raises when its
    extensions are first read. CertMate imported such a certificate before 51.
    """
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
                   .add_extension(x509.UnrecognizedExtension(ExtensionOID.SUBJECT_ALTERNATIVE_NAME, b'\x30\x00'),
                                  critical=False)
                   .sign(key, hashes.SHA256()))
    (directory / 'cert.pem').write_bytes(certificate.public_bytes(Encoding.PEM))


@pytest.fixture(scope='module')
def instance(tmp_path_factory):
    tmp = tmp_path_factory.mktemp('unknown-names')
    token = secrets.token_urlsafe(32)
    with pytest.MonkeyPatch.context() as patch:
        for var, sub in (('CERTMATE_CERT_DIR', 'certs'), ('CERTMATE_DATA_DIR', 'data'),
                         ('CERTMATE_BACKUP_DIR', 'backups'), ('CERTMATE_LOGS_DIR', 'logs')):
            (tmp / sub).mkdir(exist_ok=True)
            patch.setenv(var, str(tmp / sub))
        patch.setenv('FLASK_ENV', 'testing')
        patch.setenv('TESTING', 'true')
        patch.setenv('API_BEARER_TOKEN', token)
        os.environ['API_BEARER_TOKEN'] = token
        from modules.factory import create_app
        app, container = create_app()
        certs = tmp / 'certs'

        write_certificate(certs / LIVE, LIVE)
        write_certificate(certs / LIVE / 'live' / LIVE, LIVE, [f'live.{OTHER}'])
        _torn(certs / LIVE)

        write_certificate(certs / FINE, FINE)
        write_certificate(certs / FINE / 'live' / FINE, FINE, ['www.fine.team.example'])
        _torn(certs / FINE)

        # Generations 2 and 10: read as text, "cert2" sorts after "cert10" and
        # the older, in-scope generation would be taken for the newest.
        write_certificate(certs / ARCHIVED, ARCHIVED)
        (certs / ARCHIVED / 'cert.pem').unlink()
        archive = certs / ARCHIVED / 'archive' / ARCHIVED
        write_certificate(archive / 'g2', ARCHIVED)
        write_certificate(archive / 'g10', ARCHIVED, [f'archived.{OTHER}'])
        (archive / 'cert2.pem').write_bytes((archive / 'g2' / 'cert.pem').read_bytes())
        (archive / 'cert10.pem').write_bytes((archive / 'g10' / 'cert.pem').read_bytes())

        write_certificate(certs / BLANK, BLANK)
        _torn(certs / BLANK)

        write_certificate(certs / RECORDED, RECORDED)
        _torn(certs / RECORDED)
        (certs / RECORDED / 'metadata.json').write_text(
            json.dumps({'domain': RECORDED, 'san_domains': []}), encoding='utf-8')

        write_certificate(certs / NAMELESS, NAMELESS)
        _names_nothing(certs / NAMELESS, NAMELESS)

        write_certificate(certs / NAMED, NAMED)
        _names_nothing(certs / NAMED, NAMED)
        (certs / NAMED / 'metadata.json').write_text(
            json.dumps({'domain': NAMED, 'san_domains': []}), encoding='utf-8')

        ok, key = container.managers['auth'].create_api_key(
            'tenant', role='operator', allowed_domains=SCOPE)
        assert ok, key
        yield (app.test_client(), {'Authorization': f"Bearer {key['token']}"},
               {'Authorization': f'Bearer {token}'}, container)


def _status(instance, domain, headers=None):
    client, tenant, _admin, _container = instance
    return client.get(f'/api/certificates/{domain}/download/fullchain',
                      headers=headers or tenant).status_code


@pytest.mark.parametrize('domain', [LIVE, ARCHIVED, BLANK])
def test_the_scoped_key_is_refused(instance, domain):
    assert _status(instance, domain) == 403


@pytest.mark.parametrize('domain', [FINE, RECORDED])
def test_names_that_can_be_read_and_are_in_scope_are_allowed(instance, domain):
    """CONTROL: the lineage and the record are read, not just refused."""
    assert _status(instance, domain) != 403


def test_an_unrestricted_caller_is_not_affected(instance):
    _client, _tenant, admin, _container = instance
    assert _status(instance, BLANK, headers=admin) != 403


def test_none_of_them_is_listed_for_the_scoped_key(instance):
    client, tenant, _admin, _container = instance
    listed = {c['domain'] for c in client.get('/api/certificates', headers=tenant).get_json()}
    assert not listed & {LIVE, ARCHIVED, BLANK}
    assert {FINE, RECORDED} <= listed


def test_the_names_come_from_where_they_survive(instance):
    from modules.core.certificates import CertificateNamesUnknown
    certificates = instance[3].managers['certificates']
    assert certificates.names_covered(LIVE) == [LIVE, f'live.{OTHER}']
    assert certificates.names_covered(ARCHIVED) == [ARCHIVED, f'archived.{OTHER}']
    assert certificates.names_covered(RECORDED) == [RECORDED]
    assert certificates.names_covered('absent.team.example') == ['absent.team.example']
    with pytest.raises(CertificateNamesUnknown):
        certificates.names_covered(BLANK)


def test_a_certificate_cryptography_cannot_read_is_refused_and_does_not_break_the_list(instance):
    """cryptography 51 raises on a subjectAltName that names nothing when the
    extensions are first read. Measured on the image before CertMate read
    them with the certificate: the scoped key's whole list and its request
    for that certificate were 500s. Read with it, such a certificate is
    unreadable as a whole: refused without a record, the record's names with one."""
    client, tenant, _admin, container = instance
    from modules.core.certificates import CertificateNamesUnknown
    certificates = container.managers['certificates']
    with pytest.raises(CertificateNamesUnknown):
        certificates.names_covered(NAMELESS)
    assert certificates.names_covered(NAMED) == [NAMED]

    listing = client.get('/api/certificates', headers=tenant)
    assert listing.status_code == 200, listing.get_data(as_text=True)
    listed = {c['domain'] for c in listing.get_json()}
    assert NAMELESS not in listed and NAMED in listed
    assert _status(instance, NAMELESS) == 403
    assert _status(instance, NAMED) not in (403, 500)


def test_an_empty_directory_is_not_a_certificate(instance):
    """What a first issuance has before certbot answers, and what a failed
    create can leave: nothing to protect, so just the name."""
    container = instance[3]
    certificates = container.managers['certificates']
    (certificates.cert_dir / 'empty.team.example').mkdir()
    assert certificates.names_covered('empty.team.example') == ['empty.team.example']
    assert _status(instance, 'empty.team.example') != 403


def test_the_key_that_is_creating_a_certificate_can_follow_it(tmp_path):
    """While certbot runs, the directory exists and holds no certificate yet.
    The scoped key that asked for it reads its progress; it is not refused as
    a certificate whose names cannot be read. (The list shows it once it is
    issued, as it does for any caller.)"""
    import threading
    import time

    from tests.contract_world import Certbot, certbot_standing_in, sealed, warm_up

    token = secrets.token_urlsafe(32)
    with pytest.MonkeyPatch.context() as patch:
        for var, sub in (('CERTMATE_CERT_DIR', 'certs'), ('CERTMATE_DATA_DIR', 'data'),
                         ('CERTMATE_BACKUP_DIR', 'backups'), ('CERTMATE_LOGS_DIR', 'logs')):
            (tmp_path / sub).mkdir()
            patch.setenv(var, str(tmp_path / sub))
        patch.setenv('FLASK_ENV', 'testing')
        patch.setenv('TESTING', 'true')
        patch.setenv('API_BEARER_TOKEN', token)
        os.environ['API_BEARER_TOKEN'] = token
        from modules.factory import create_app
        app, container = create_app()
        settings = container.managers['settings']
        current = settings.load_settings()
        current['email'] = 'ops@team.example'
        settings.save_settings(current)
        assert container.managers['dns'].add_account('default', 'cloudflare', {'api_token': 'w' * 24})
        ok, key = container.managers['auth'].create_api_key(
            'tenant', role='operator', allowed_domains=SCOPE)
        assert ok, key
        headers = {'Authorization': f"Bearer {key['token']}"}
        name = 'new.team.example'
        certbot = Certbot()
        # Sealed: after the issuance the application asks the CA for a renewal
        # window, and this test is not about a CA answering.
        warm_up()
        with certbot_standing_in(certbot), sealed():
            gate = certbot.hold_next()
            created = {}
            issuing = threading.Thread(target=lambda: created.update(response=app.test_client().post(
                '/api/certificates/create', headers=headers,
                json={'domain': name, 'dns_provider': 'cloudflare'})))
            issuing.start()
            try:
                deadline = time.monotonic() + 20
                while not certbot.commands:
                    assert time.monotonic() < deadline, 'the issuance never reached certbot'
                    time.sleep(0.02)
                client = app.test_client()
                assert (tmp_path / 'certs' / name).is_dir(), 'the premise: the directory is there'
                detail = client.get(f'/api/certificates/{name}', headers=headers)
                status = client.get(f'/api/certificates/{name}/deployment-status', headers=headers)
            finally:
                gate.set()
                issuing.join(30)
        assert detail.status_code == 200, detail.get_json()
        assert status.status_code != 403
        assert created['response'].status_code == 201, created['response'].get_json()


def _bare_manager(tmp_path):
    """A manager with no storage backend, so only the directory can answer."""
    from unittest import mock

    from modules.core.certificates import CertificateManager
    return CertificateManager(tmp_path, mock.MagicMock(), mock.MagicMock())


def test_a_torn_served_copy_alone_is_material_with_unknown_names(tmp_path):
    from modules.core.certificates import CertificateNamesUnknown
    (tmp_path / BLANK).mkdir()
    _torn(tmp_path / BLANK)
    with pytest.raises(CertificateNamesUnknown):
        _bare_manager(tmp_path).names_covered(BLANK)


@pytest.mark.parametrize('part', ['live', 'archive'])
def test_a_lineage_with_no_readable_certificate_is_material_too(tmp_path, part):
    from modules.core.certificates import CertificateNamesUnknown
    lineage = tmp_path / BLANK / part / BLANK
    lineage.mkdir(parents=True)
    (lineage / 'privkey1.pem').write_bytes(b'not a certificate')
    with pytest.raises(CertificateNamesUnknown):
        _bare_manager(tmp_path).names_covered(BLANK)


def test_without_a_backend_an_empty_directory_is_still_just_the_name(tmp_path):
    (tmp_path / BLANK).mkdir()
    (tmp_path / BLANK / 'live').mkdir()
    assert _bare_manager(tmp_path).names_covered(BLANK) == [BLANK]


def test_a_torn_certificate_only_the_backend_holds_is_unknown_too(tmp_path):
    from unittest import mock

    from modules.core.certificates import CertificateManager, CertificateNamesUnknown

    class Backend:
        def retrieve_certificate(self, domain):
            return {'cert.pem': b'-----BEGIN CERTIFICATE-----\ntorn'}, {}

    manager = CertificateManager(tmp_path, mock.MagicMock(), mock.MagicMock(),
                                 storage_manager=Backend())
    with pytest.raises(CertificateNamesUnknown):
        manager.names_covered(BLANK)
