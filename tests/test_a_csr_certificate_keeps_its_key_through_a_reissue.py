"""A certificate issued from a CSR keeps its key on the device through a reissue (#1682).

Reported with fingerprints: Edit & Reissue of a CSR-only certificate, changing
only the CA account, came back with a certificate for a key CertMate had just
generated, and the certificate stopped being CSR-only. `prepare_reissue`
inherited the CA, DNS and alias settings from the metadata but not the stored
CSR, and never read `key_management`, so certbot ran in its ordinary mode and
generated a key. Renewal was right all along: it re-submits `csr.pem`.

What is pinned here:

* a reissue without a new CSR re-submits the stored one, whatever else the
  edit changes, and it reaches certbot;
* the names and the key shape stay the CSR's: the SAN set the edit form sends
  back (today's) is accepted, any other set and any key option are refused;
* a CSR certificate whose `csr.pem` is gone is refused, not issued with a key
  of CertMate's;
* a certificate CertMate holds the key of is not touched by any of this;
* the certificate the CA returns is published only if it carries the CSR's
  public key.
"""
import datetime
import pathlib

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

pytestmark = [pytest.mark.unit]

DOMAIN = 'device.example.com'
SAN = 'alt.example.com'


def _key():
    return ec.generate_private_key(ec.SECP256R1())


def _csr(key, *names):
    return (x509.CertificateSigningRequestBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]),
                           critical=False)
            .sign(key, hashes.SHA256())
            .public_bytes(serialization.Encoding.PEM))


def _certificate_for(public_key, name=DOMAIN):
    """A self-signed certificate over *public_key*: what matters is the key it carries."""
    issuer_key = _key()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.UTC)
    return (x509.CertificateBuilder()
            .subject_name(subject).issuer_name(subject)
            .public_key(public_key).serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(issuer_key, hashes.SHA256())
            .public_bytes(serialization.Encoding.PEM))


DEVICE_KEY = _key()
STORED_CSR = _csr(DEVICE_KEY, DOMAIN, SAN)


def _service(tmp_path, monkeypatch, metadata, csr=STORED_CSR):
    from modules.core.cert_service import CertificateService

    cert_dir = tmp_path / 'certs'
    (cert_dir / DOMAIN).mkdir(parents=True)
    (cert_dir / DOMAIN / 'cert.pem').write_text('existing certificate')
    if csr is not None:
        (cert_dir / DOMAIN / 'csr.pem').write_bytes(csr)

    class _Certs:
        ca_manager = None

        def __init__(self):
            self.cert_dir = cert_dir
            self.calls = []

        def _load_metadata(self, domain):
            return dict(metadata)

        def refuse_external(self, domain, **records):
            pass

        def create_certificate(self, **kwargs):
            self.calls.append(kwargs)
            return {'success': True}

    class _Settings:
        def load_settings(self):
            return {'email': 'ops@example.com', 'dns_provider': 'cloudflare',
                    'default_ca': 'letsencrypt'}

        def update(self, *a, **k):
            return True

    instance = CertificateService.__new__(CertificateService)
    instance._certs = _Certs()
    instance._settings = _Settings()
    instance._events = None
    monkeypatch.setattr(instance, '_enforce_scope', lambda *a, **k: None, raising=False)
    monkeypatch.setattr(instance, '_audit_emit', lambda *a, **k: None, raising=False)
    return instance


CSR_CERTIFICATE = {
    'dns_provider': 'cloudflare', 'challenge_type': 'dns-01', 'ca_provider': 'letsencrypt',
    'san_domains': [SAN], 'key_management': 'external', 'csr_fingerprint': 'f',
}
KEY_HELD_HERE = {
    'dns_provider': 'cloudflare', 'challenge_type': 'dns-01', 'ca_provider': 'letsencrypt',
    'san_domains': [SAN],
}


@pytest.fixture
def csr_service(tmp_path, monkeypatch):
    return _service(tmp_path, monkeypatch, CSR_CERTIFICATE)


def test_a_reissue_without_a_csr_re_submits_the_stored_one(csr_service):
    prepared = csr_service.prepare_reissue(domain=DOMAIN)
    assert prepared['csr_pem'] == STORED_CSR
    assert prepared['san_domains'] == []


def test_the_stored_csr_reaches_certbot(csr_service):
    """Prepared and then dropped would pass the test above and still generate a key."""
    csr_service.issue_reissue(csr_service.prepare_reissue(domain=DOMAIN))
    call = csr_service._certs.calls[0]
    assert call['csr_pem'] == STORED_CSR
    assert call['replace'] is True
    assert (call['key_type'], call['key_size'], call['elliptic_curve']) == (None, None, None)


def test_changing_the_ca_keeps_the_device_key(csr_service):
    """The reported case: step 4 changed only the CA."""
    prepared = csr_service.prepare_reissue(domain=DOMAIN, ca_provider='letsencrypt',
                                           ca_account_id='')
    assert prepared['csr_pem'] == STORED_CSR


def test_the_san_set_the_form_sends_back_is_accepted(csr_service):
    """The edit form sends the current names; for a CSR certificate those are the CSR's."""
    prepared = csr_service.prepare_reissue(domain=DOMAIN, san_domains=[SAN.upper()])
    assert prepared['csr_pem'] == STORED_CSR


def test_another_san_set_is_refused(csr_service):
    with pytest.raises(ValueError, match='names in its CSR'):
        csr_service.prepare_reissue(domain=DOMAIN, san_domains=[SAN, 'new.example.com'])
    with pytest.raises(ValueError, match='names in its CSR'):
        csr_service.prepare_reissue(domain=DOMAIN, san_domains=[])


def test_a_key_option_is_refused(csr_service):
    with pytest.raises(ValueError, match='key options cannot be combined with a CSR'):
        csr_service.prepare_reissue(domain=DOMAIN, key_type='rsa', key_size=2048)


def test_a_missing_stored_csr_is_refused(tmp_path, monkeypatch):
    service = _service(tmp_path, monkeypatch, CSR_CERTIFICATE, csr=None)
    with pytest.raises(ValueError, match='no longer has'):
        service.prepare_reissue(domain=DOMAIN)
    assert service._certs.calls == []


def test_a_new_csr_still_wins_over_the_stored_one(csr_service):
    rotated = _csr(_key(), DOMAIN, SAN)
    prepared = csr_service.prepare_reissue(domain=DOMAIN, csr_pem=rotated.decode())
    assert prepared['csr_pem'] == rotated.decode()


def test_a_certificate_whose_key_is_held_here_is_untouched(tmp_path, monkeypatch):
    """No key_management marker: a csr.pem lying in the directory is not a reason to use it."""
    service = _service(tmp_path, monkeypatch, KEY_HELD_HERE)
    prepared = service.prepare_reissue(domain=DOMAIN)
    assert prepared['csr_pem'] is None
    assert prepared['san_domains'] == [SAN]


def test_the_csr_key_check_tells_the_device_key_from_another():
    from modules.core.csr_issuance import certificate_carries_csr_key
    assert certificate_carries_csr_key(_certificate_for(DEVICE_KEY.public_key()), STORED_CSR)
    assert not certificate_carries_csr_key(_certificate_for(_key().public_key()), STORED_CSR)
    assert not certificate_carries_csr_key(b'not a certificate', STORED_CSR)


def test_a_certificate_for_another_key_is_not_published(tmp_path):
    from modules.core.certificates import CertificateManager
    out = tmp_path / 'csr-out'
    out.mkdir()
    (out / 'cert.pem').write_bytes(_certificate_for(_key().public_key()))
    with pytest.raises(RuntimeError, match='does not carry the public key of the CSR'):
        CertificateManager._refuse_a_certificate_for_another_key(out, STORED_CSR)


def test_a_certificate_for_the_device_key_is_published(tmp_path):
    from modules.core.certificates import CertificateManager
    out = tmp_path / 'csr-out'
    out.mkdir()
    (out / 'cert.pem').write_bytes(_certificate_for(DEVICE_KEY.public_key()))
    CertificateManager._refuse_a_certificate_for_another_key(out, STORED_CSR)


def test_the_check_runs_before_the_flat_files_are_published():
    """Placement is the point: after publishing, the device's working certificate is gone."""
    source = (pathlib.Path(__file__).resolve().parent.parent
              / 'modules' / 'core' / 'certificates.py').read_text()
    check = source.index('self._refuse_a_certificate_for_another_key(csr_output_dir, csr_pem)')
    publish = source.index('cert_files = self._publish_flat_files(live_dir, cert_output_dir)')
    assert check < publish
