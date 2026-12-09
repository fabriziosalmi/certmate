"""The renew answer says why nothing was replaced, where it said "not yet due" for every reason (#1643).

POST /api/certificates/<domain>/renew answered `Certificate not yet due for renewal: <domain>`
whenever the manager returned `renewed: false`. Two of the four results that say so are not
"not yet due": a CSR certificate the CA sent back unchanged, and an imported certificate another
renewal had already given a lineage. Measured on 383913d through the application: both answered
"not yet due", while the audit row said the manager's reason in `details.reason` and the
dashboard's route (POST /api/web/certificates/<domain>/renew) answered it.

The answer is now the manager's message followed by the domain, so a certificate certbot finds
not yet due reads as before. These tests reach each result through the routes that answer it,
with certbot stood in for. Each builds its own instance.
"""
import contextlib
import datetime
import pathlib
import secrets
import subprocess
from unittest import mock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from tests import contract_world as world

pytestmark = [pytest.mark.unit]

_CA_KEY = ec.generate_private_key(ec.SECP256R1())
_CA_NAME = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Renew Answer Test CA')])
_NOW = datetime.datetime.now(datetime.UTC)
_CA = (x509.CertificateBuilder().subject_name(_CA_NAME).issuer_name(_CA_NAME)
       .public_key(_CA_KEY.public_key()).serial_number(x509.random_serial_number())
       .not_valid_before(_NOW - datetime.timedelta(days=1))
       .not_valid_after(_NOW + datetime.timedelta(days=3650))
       .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
       .sign(_CA_KEY, hashes.SHA256()))

NOT_DUE = 'Certificate not yet due for renewal'
IMPORTED_NOT_DUE = 'Imported certificate is not yet due for renewal'
LINEAGE = 'Imported certificate already has a renewal lineage'
SAME_CERTIFICATE = 'Reissued from the stored CSR, but the CA returned the same certificate'


def _pem(certificate):
    return certificate.public_bytes(serialization.Encoding.PEM)


def _leaf(name, public_key):
    """A 90-day certificate from the test CA: not due at a threshold of 30 days."""
    return (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(_CA_NAME).public_key(public_key).serial_number(x509.random_serial_number())
            .not_valid_before(_NOW - datetime.timedelta(days=1))
            .not_valid_after(_NOW + datetime.timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
            .sign(_CA_KEY, hashes.SHA256()))


def _option(cmd, name):
    return cmd[cmd.index(name) + 1]


class _Certbot(world.Certbot):
    """The stand-in, which can be told the next renewal is not due, and which answers a CSR
    with the same certificate every time, as a CA does inside its reuse window."""

    def __init__(self):
        super().__init__()
        self._not_due = 0
        self._for_csr = {}

    def not_due_next(self):
        with self._lock:
            self._not_due += 1

    def run(self, cmd, **kwargs):
        if 'renew' in cmd:
            with self._lock:
                not_due, self._not_due = self._not_due > 0, max(self._not_due - 1, 0)
            if not_due:
                return subprocess.CompletedProcess(cmd, 0, 'Certificate not yet due for renewal\n', '')
        if '--csr' in cmd:
            csr = x509.load_pem_x509_csr(pathlib.Path(_option(cmd, '--csr')).read_bytes())
            name = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
            with self._lock:
                certificate = self._for_csr.setdefault(name, _leaf(name, csr.public_key()))
            for option, body in (('--cert-path', _pem(certificate)), ('--chain-path', _pem(_CA)),
                                 ('--fullchain-path', _pem(certificate) + _pem(_CA))):
                path = pathlib.Path(_option(cmd, option))
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(body)
            return subprocess.CompletedProcess(cmd, 0, 'Successfully received certificate.\n', '')
        return super().run(cmd, **kwargs)


@pytest.fixture
def instance(tmp_path, monkeypatch):
    for var, sub in (('CERTMATE_CERT_DIR', 'certs'), ('CERTMATE_DATA_DIR', 'data'),
                     ('CERTMATE_BACKUP_DIR', 'backups'), ('CERTMATE_LOGS_DIR', 'logs'),
                     ('ACME_CHALLENGES_DIR', 'challenges')):
        (tmp_path / sub).mkdir()
        monkeypatch.setenv(var, str(tmp_path / sub))
    token = secrets.token_urlsafe(32)
    monkeypatch.setenv('FLASK_ENV', 'testing')
    monkeypatch.setenv('TESTING', 'true')
    monkeypatch.setenv('API_BEARER_TOKEN', token)
    from modules.factory import create_app
    app, container = create_app()
    certbot = _Certbot()
    with world.certbot_standing_in(certbot):
        settings = container.managers['settings']
        current = settings.load_settings()
        current['email'] = world.EMAIL
        settings.save_settings(current)
        client = app.test_client()
        client.environ_base['HTTP_AUTHORIZATION'] = f'Bearer {token}'
        yield client, container, certbot


def _created(instance, domain, **extra):
    client = instance[0]
    response = client.post('/api/certificates/create', json={
        'domain': domain, 'challenge_type': 'http-01', 'ca_provider': 'letsencrypt', **extra})
    assert response.status_code in (200, 201), response.get_json()


def _imported(instance, domain):
    key = ec.generate_private_key(ec.SECP256R1())
    response = instance[0].post('/api/certificates/import', json={
        'certificate': _pem(_leaf(domain, key.public_key())).decode(), 'chain': _pem(_CA).decode(),
        'private_key': key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()).decode(),
        'challenge_type': 'http-01', 'ca_provider': 'letsencrypt'})
    assert response.status_code == 201, response.get_json()


def _renewed(instance, domain, route='/api/certificates/{}/renew'):
    response = instance[0].post(route.format(domain), json={})
    assert response.status_code == 200, response.get_json()
    return response.get_json()


def _audit_reason(instance, domain):
    """The reason on the domain's latest `renew` row, which must be a `skipped` one."""
    for entry in instance[1].managers['audit'].get_recent_entries(limit=50):
        if entry.get('operation') == 'renew' and entry.get('resource_id') == domain:
            assert entry.get('status') == 'skipped', entry
            return (entry.get('details') or {}).get('reason')
    raise AssertionError(f'no renew row for {domain}')


def _not_due_by_certbot(instance, domain):
    _created(instance, domain)
    instance[2].not_due_next()


def _imported_not_due(instance, domain):
    _imported(instance, domain)


def _imported_lineage_raced_in(instance, domain):
    """An imported certificate's first renewal, when another renewal gave it a lineage after this
    one chose the import path and before it took the domain's lock: the race, stood in for by
    writing the lineage's renewal file at the moment the first one completes."""
    _imported(instance, domain)
    from modules.core.certificates import certificate_dir, renewal_conf
    manager = instance[1].managers['certificates']
    real = manager.create_certificate

    def after_another_renewal(*args, **kwargs):
        if kwargs.get('imported_renewal_force') is not None:
            conf = renewal_conf(certificate_dir(manager.cert_dir, kwargs['domain']), kwargs['domain'])
            conf.parent.mkdir(parents=True, exist_ok=True)
            conf.write_text('# written by the renewal that got there first\n')
        return real(*args, **kwargs)

    return mock.patch.object(manager, 'create_certificate', after_another_renewal)


def _csr_same_certificate(instance, domain):
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)]))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), critical=False)
           .sign(key, hashes.SHA256()))
    _created(instance, domain, csr=csr.public_bytes(serialization.Encoding.PEM).decode())


_PATHS = [
    pytest.param(_not_due_by_certbot, NOT_DUE, id='certbot finds it not yet due'),
    pytest.param(_imported_not_due, IMPORTED_NOT_DUE, id='an imported certificate not yet due'),
    pytest.param(_imported_lineage_raced_in, LINEAGE, id='an imported certificate another renewal reached first'),
    pytest.param(_csr_same_certificate, SAME_CERTIFICATE, id='a CSR certificate the CA sent back unchanged'),
]


@pytest.mark.parametrize('arrange, reason', _PATHS)
def test_the_answer_says_why_nothing_was_replaced(instance, arrange, reason):
    domain = 'renew-answer.example.com'
    patch = arrange(instance, domain)
    with patch or contextlib.nullcontext():
        body = _renewed(instance, domain)
    assert body['renewed'] is False
    assert body['message'] == f'{reason}: {domain}'
    # The answer and the audit row give the same reason.
    assert _audit_reason(instance, domain) == reason


@pytest.mark.parametrize('arrange, reason', _PATHS)
def test_the_dashboard_route_said_it_already_and_still_does(instance, arrange, reason):
    """The control: the dashboard's route answered the manager's message before this change."""
    domain = 'renew-answer-web.example.com'
    patch = arrange(instance, domain)
    with patch or contextlib.nullcontext():
        body = _renewed(instance, domain, route='/api/web/certificates/{}/renew')
    assert body['renewed'] is False
    assert body['message'] == reason


def test_a_renewal_still_says_it_renewed(instance):
    domain = 'renew-answer-renewed.example.com'
    _created(instance, domain)
    body = _renewed(instance, domain)
    assert body['renewed'] is True
    assert body['message'] == f'Certificate renewed successfully for {domain}'


def test_a_result_without_a_message_still_reads_not_yet_due(instance):
    """A manager result that says `renewed: false` and nothing else, as older ones did."""
    domain = 'renew-answer-bare.example.com'
    _created(instance, domain)
    service = instance[1].managers['certificates']
    with mock.patch.object(service, 'renew_certificate', return_value={'success': True, 'renewed': False}):
        body = _renewed(instance, domain)
    assert body['renewed'] is False
    assert body['message'] == f'{NOT_DUE}: {domain}'
