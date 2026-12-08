"""A certificate's lifetime counts its last second, as RFC 5280 does (#1577).

The validity period runs from `notBefore` through `notAfter`, both included
(RFC 5280, 4.1.2.5). Let's Encrypt writes its 90-day certificates that way:
`notAfter` is `notBefore` plus 7775999 seconds (measured 2026-12-08 on the
certificates of letsencrypt.org, issuer YE1, and community.letsencrypt.org,
issuer YR2). renewal_policy counted `notAfter - notBefore`, 7775999 seconds,
so 45 days was more than half the lifetime and a threshold of 45, the one #966
made work for a 90-day certificate, fell to the lifetime rule.

Measured on main 3c82e6d, through the application, for such a certificate with
44 days left: with `renewal_threshold_days` 45 the answer was
`needs_renewal: false` and `renews_at` 2591999 seconds before expiry (30 days
less one second); with 30, 2592000 seconds. The lifetime is counted with its
last second now, and a threshold of 45 renews it 45 days before expiry.
"""
import datetime
import secrets
from pathlib import Path
from unittest import mock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from modules.core import renewal_policy as policy
from tests import contract_world as world
from tests.tls_support import key_pem, pem

pytestmark = [pytest.mark.unit]

DAY = datetime.timedelta(days=1)
SECOND = datetime.timedelta(seconds=1)
# notAfter - notBefore of a Let's Encrypt 90-day certificate, as measured.
LETS_ENCRYPT_SPAN = datetime.timedelta(seconds=7775999)
MIDNIGHT = datetime.datetime(2026, 12, 8, 0, 0, 0)


# --- the rule ---------------------------------------------------------------------------

@pytest.mark.parametrize('not_after, seconds', [
    (MIDNIGHT + LETS_ENCRYPT_SPAN, 90 * 86400),     # Let's Encrypt: 90 days
    (MIDNIGHT + DAY - SECOND, 86400),               # 00:00:00 through 23:59:59: one day
    (MIDNIGHT + 90 * DAY, 90 * 86400 + 1),          # through the first second of day 91
    (MIDNIGHT, 1),                                   # one second, the one it starts in
    (MIDNIGHT - SECOND, 0),                          # ends before it starts: none
])
def test_the_lifetime_is_counted_through_its_last_second(not_after, seconds):
    assert policy.lifetime_seconds(MIDNIGHT, not_after) == seconds


@pytest.mark.parametrize('threshold, left, reason', [
    (45, 45 * DAY, policy.REASON_THRESHOLD),    # was the lifetime rule: 30 days less one second
    (30, 30 * DAY, policy.REASON_THRESHOLD),    # as always
    (44, 44 * DAY, policy.REASON_THRESHOLD),
    (46, 30 * DAY, policy.REASON_LIFETIME),     # over half: a third, 30 days (was one second less)
])
def test_a_lets_encrypt_certificate_renews_where_a_90_day_one_does(threshold, left, reason):
    not_after = MIDNIGHT + LETS_ENCRYPT_SPAN
    instant, why = policy.renews_at(MIDNIGHT, not_after, threshold)
    assert why == reason
    assert not_after - instant == left


@pytest.mark.parametrize('days', [6, 45, 47, 90, 180])
@pytest.mark.parametrize('threshold', [1, 3, 15, 22, 23, 30, 45, 46, 90])
@pytest.mark.parametrize('last', ['the second after', 'the last second'])
def test_a_certificate_of_whole_days_renews_by_the_whole_day_rule(days, threshold, last):
    """A certificate of *days* days renews T days before expiry when T is at most half of
    them, otherwise a third of them, or half under 10 days, to the second, whether its
    `notAfter` is the second after its last day or the last second of it.

    'the second after' is how the tests here have always written a certificate, and is
    the CONTROL: it renewed there before the last second was counted, and still does.
    'the last second' is how Let's Encrypt writes one: it renewed a second late under the
    lifetime rule, and at a threshold of exactly half by the lifetime rule instead."""
    not_after = MIDNIGHT + days * DAY - (SECOND if last == 'the last second' else datetime.timedelta(0))
    if 2 * threshold <= days:
        expected = (threshold * DAY, policy.REASON_THRESHOLD)
    else:
        expected = (days * DAY / (2 if days < 10 else 3), policy.REASON_LIFETIME)
    instant, why = policy.renews_at(MIDNIGHT, not_after, threshold)
    assert (not_after - instant, why) == expected


# --- through the application ------------------------------------------------------------

@pytest.fixture(scope='module')
def instance(tmp_path_factory):
    tmp = tmp_path_factory.mktemp('lifetime-last-second')
    token = secrets.token_urlsafe(32)
    with pytest.MonkeyPatch.context() as patch:
        for var, sub in (('CERTMATE_CERT_DIR', 'certs'), ('CERTMATE_DATA_DIR', 'data'),
                         ('CERTMATE_BACKUP_DIR', 'backups'), ('CERTMATE_LOGS_DIR', 'logs'),
                         ('ACME_CHALLENGES_DIR', 'challenges')):
            (tmp / sub).mkdir()
            patch.setenv(var, str(tmp / sub))
        patch.setenv('FLASK_ENV', 'testing')
        patch.setenv('TESTING', 'true')
        patch.setenv('API_BEARER_TOKEN', token)
        from modules.factory import create_app
        app, container = create_app()
        certbot = world.Certbot()
        with world.certbot_standing_in(certbot):
            settings = container.managers['settings']
            current = settings.load_settings()
            current['email'] = world.EMAIL
            settings.save_settings(current)
            client = app.test_client()
            client.environ_base['HTTP_AUTHORIZATION'] = f'Bearer {token}'
            yield client, container, certbot, Path(tmp / 'certs')


def _threshold(container, days):
    settings = container.managers['settings']
    current = settings.load_settings()
    current['renewal_threshold_days'] = days
    assert settings.save_settings(current, backup_reason=None)


def _lets_encrypt_shaped(instance, domain, left):
    """Create *domain* through the API, then serve in its place what Let's Encrypt issues:
    a certificate whose `notAfter` is `notBefore` plus 7775999 seconds, *left* from now,
    signed by the stand-in's CA, with its key. Returns (notBefore, notAfter), naive UTC."""
    client, container, certbot, certs = instance
    response = client.post('/api/certificates/create', json={
        'domain': domain, 'challenge_type': 'http-01', 'ca_provider': 'letsencrypt'})
    assert response.status_code == 201, response.get_json()
    world.readers_done(container)

    now = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
    not_after = now + left
    not_before = not_after - LETS_ENCRYPT_SPAN
    ca_cert, ca_key = certbot._ca
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)]))
            .issuer_name(ca_cert.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before).not_valid_after(not_after)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), False)
            .sign(ca_key, hashes.SHA256()))
    served = certs / domain
    for filename, content in {'cert.pem': pem(leaf), 'chain.pem': pem(ca_cert),
                              'fullchain.pem': pem(leaf) + pem(ca_cert),
                              'privkey.pem': key_pem(key)}.items():
        (served / filename).write_bytes(content)
    container.managers['certificates']._invalidate_certificate_info_cache(domain)
    return not_before.replace(tzinfo=None), not_after.replace(tzinfo=None)


@pytest.mark.parametrize('threshold, due, margin', [
    (45, True, 45 * DAY),     # was false, 30 days less one second
    (30, False, 30 * DAY),    # CONTROL: as always
    (46, False, 30 * DAY),    # over half: the lifetime rule, a third (was one second less)
])
def test_the_answer_for_a_lets_encrypt_certificate(instance, threshold, due, margin):
    client, container, _certbot, _certs = instance
    domain = f'answer-{threshold}.example.com'
    not_before, not_after = _lets_encrypt_shaped(instance, domain, 44 * DAY)
    _threshold(container, threshold)

    response = client.get(f'/api/certificates/{domain}')
    assert response.status_code == 200, response.get_json()
    body = response.get_json()
    # The answer is about the certificate written here.
    assert policy.parse_instant(body['not_before']) == not_before
    assert body['needs_renewal'] is due
    assert policy.parse_instant(body['renews_at']) == not_after - margin


def _sweep(instance, domain):
    """The renewal runs the sweep started for *domain*. The CA's window is not asked:
    nothing here may leave the process."""
    _client, container, certbot, _certs = instance
    manager = container.managers['certificates']
    ran = len(certbot.commands)
    with mock.patch.object(manager, '_refresh_renewal_info', lambda *a, **k: None):
        manager.check_renewals()
    return [list(map(str, cmd)) for cmd in certbot.commands[ran:]
            if 'renew' in map(str, cmd) and domain in map(str, cmd)]


def test_the_sweep_renews_a_lets_encrypt_certificate_at_45_days(instance):
    _client, container, _certbot, certs = instance
    domain = 'sweep-45.example.com'
    _lets_encrypt_shaped(instance, domain, 44 * DAY)
    served = (certs / domain / 'cert.pem').read_bytes()
    _threshold(container, 45)

    renewals = _sweep(instance, domain)

    assert len(renewals) == 1, renewals
    # Decided by CertMate, so certbot is told to renew.
    assert '--force-renewal' in renewals[0]
    # And the certificate served is the new one.
    assert (certs / domain / 'cert.pem').read_bytes() != served


def test_the_sweep_leaves_it_at_44_days_with_the_default_threshold(instance):
    """CONTROL: with 30 days, 44 left is not due, as always."""
    _client, container, _certbot, certs = instance
    domain = 'sweep-30.example.com'
    _lets_encrypt_shaped(instance, domain, 44 * DAY)
    served = (certs / domain / 'cert.pem').read_bytes()
    _threshold(container, 30)

    assert _sweep(instance, domain) == []
    assert (certs / domain / 'cert.pem').read_bytes() == served
