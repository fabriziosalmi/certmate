"""An edit can be saved now and applied by the next renewal.

A CA that charges for each order makes Edit & Reissue cost a certificate every
time a SAN is added. With ``defer`` the edit is validated and kept in the
certificate's metadata (``pending_reissue``), nothing is asked of the CA, and
the next renewal that is certain to reach it, the sweep's or a forced one,
reissues with the edit: one order instead of two.

What makes it safe:

* deferring runs no command and leaves the served certificate alone;
* only a forced renewal applies it: an unforced one may be a no-op, and
  applying the edit there would be the order the operator deferred;
* a failed attempt keeps both the old certificate and the edit;
* a reissue (the deferred one, or Edit & Reissue run meanwhile) drops the edit
  with the write that records the new certificate, while a renewal that only
  re-runs issuance (a CSR) leaves it waiting.
"""
import json
from unittest.mock import MagicMock, patch

import pytest
from flask import Flask
from flask_restx import Api

from modules.api.models import create_api_models
from modules.api.resources import create_api_resources
from modules.core.cert_service import DomainOutOfScope
from modules.core.certificates import CertificateManager, DomainOperationInProgress
from modules.core.shell import MockShellExecutor
from tests.test_reissue_san_edit import DOMAIN, _create, _fake_issuance, _manager, _seed_existing_cert, _service

pytestmark = [pytest.mark.unit]

NEW_SANS = ['api.example.duckdns.org', 'new.example.duckdns.org']


def _metadata(tmp_path):
    return json.loads((tmp_path / DOMAIN / 'metadata.json').read_text())


def _deferred(tmp_path, shell=None):
    """A certificate with an edit waiting, and the manager that holds it."""
    _seed_existing_cert(tmp_path)
    shell = shell or _fake_issuance(MockShellExecutor(), tmp_path, DOMAIN)
    service, mgr = _service(tmp_path, _manager(tmp_path, shell))
    service.defer_reissue(domain=DOMAIN, san_domains=NEW_SANS)
    return service, mgr, shell


def _renew(mgr, force):
    with patch('modules.core.certificates.check_certbot_plugin_installed', return_value=True), \
         patch.object(CertificateManager, '_write_pfx', return_value=None):
        return mgr.renew_certificate(DOMAIN, force=force)


def test_deferring_orders_nothing_and_keeps_the_certificate(tmp_path):
    _, _, shell = _deferred(tmp_path)

    assert shell.commands_executed == []
    assert (tmp_path / DOMAIN / 'cert.pem').read_bytes() == b'old-pem-bytes\n'
    metadata = _metadata(tmp_path)
    assert metadata['san_domains'] == ['api.example.duckdns.org']
    assert metadata['pending_reissue']['san_domains'] == NEW_SANS
    assert metadata['pending_reissue']['dns_provider'] == 'duckdns'


def test_the_certificate_says_what_is_waiting_without_the_email(tmp_path):
    from modules.core.certificates import _pending_reissue_view

    _deferred(tmp_path)
    metadata = _metadata(tmp_path)
    assert metadata['pending_reissue']['email'] == 'a@b.it'

    view = _pending_reissue_view(metadata)
    assert view['san_domains'] == NEW_SANS
    assert 'email' not in view
    assert _pending_reissue_view({}) is None


def test_a_forced_renewal_reissues_with_the_edit(tmp_path):
    _, mgr, shell = _deferred(tmp_path)
    shell.set_next_result(returncode=0)

    result = _renew(mgr, force=True)

    assert result['renewed'] is True
    cmd = shell.commands_executed[0].split()
    assert [cmd[i + 1] for i, part in enumerate(cmd) if part == '-d'] == [DOMAIN, *NEW_SANS]
    assert (tmp_path / DOMAIN / 'cert.pem').read_bytes() == b'new-pem-bytes\n'
    metadata = _metadata(tmp_path)
    assert metadata['san_domains'] == NEW_SANS
    assert 'pending_reissue' not in metadata
    # A renewal, not a new certificate.
    assert metadata['renewed_at']


def test_an_edit_replaced_while_the_renewal_waited_is_neither_ordered_nor_lost(tmp_path):
    """The renewal reads the edit before it takes the lock. Another saved in
    between must not be dropped with the one that was read."""
    service, mgr, shell = _deferred(tmp_path)
    read_before_the_lock = _metadata(tmp_path)['pending_reissue']
    service.defer_reissue(domain=DOMAIN, san_domains=['other.example.duckdns.org'])

    with pytest.raises(DomainOperationInProgress):
        mgr._renew_with_pending_reissue(DOMAIN, read_before_the_lock)

    assert shell.commands_executed == []
    assert _metadata(tmp_path)['pending_reissue']['san_domains'] == ['other.example.duckdns.org']


def test_an_edit_saved_while_the_sweep_reissue_waited_is_not_dropped(tmp_path):
    """_reissue_from_metadata read no edit; one saved before it took the lock
    would go with the reissue's metadata write."""
    _seed_existing_cert(tmp_path)
    shell = MockShellExecutor()
    service, mgr = _service(tmp_path, _manager(tmp_path, shell))
    service.defer_reissue(domain=DOMAIN, san_domains=NEW_SANS)

    with pytest.raises(DomainOperationInProgress):
        _create(mgr, replace=True, pending_reissue={})

    assert shell.commands_executed == []
    assert _metadata(tmp_path)['pending_reissue']['san_domains'] == NEW_SANS


def test_an_edit_that_stopped_being_usable_fails_the_renewal_and_says_so(tmp_path):
    _, mgr, _ = _deferred(tmp_path)

    with patch.object(mgr, 'create_certificate', side_effect=ValueError('DNS account gone')), \
         pytest.raises(RuntimeError, match='cannot be applied: DNS account gone'):
        mgr.renew_certificate(DOMAIN, force=True)
    assert _metadata(tmp_path)['pending_reissue']['san_domains'] == NEW_SANS


def test_a_certificate_with_no_key_left_is_not_reissued_for_its_edit(tmp_path):
    """Whether the sweep reissues that one is auto_reissue_keyless's to say."""
    _, mgr, shell = _deferred(tmp_path)
    archive = tmp_path / DOMAIN / 'archive' / DOMAIN
    archive.mkdir(parents=True)
    (archive / 'cert1.pem').write_bytes(b'pem')

    assert mgr._renew_without_lineage(DOMAIN, True) is None
    assert shell.commands_executed == []


def test_the_names_that_wait_count_among_the_certificates_names(tmp_path):
    """So a key restricted to the names it has today cannot read, replace,
    discard or apply an edit that adds one outside its scope."""
    service, mgr, _ = _deferred(tmp_path)

    assert 'new.example.duckdns.org' in mgr.names_covered(DOMAIN)

    service._auth.user_can_access_domain.side_effect = (
        lambda user, name: name != 'new.example.duckdns.org')
    with pytest.raises(DomainOutOfScope):
        service.cancel_deferred_reissue(domain=DOMAIN, user={'allowed_domains': ['*.duckdns.org']})
    assert 'pending_reissue' in _metadata(tmp_path)


def test_an_edit_that_could_not_be_issued_is_refused_when_it_is_saved(tmp_path):
    _seed_existing_cert(tmp_path)
    service, _ = _service(tmp_path)

    with pytest.raises(ValueError, match='wildcard'):
        service.defer_reissue(domain=DOMAIN, challenge_type='http-01',
                              san_domains=['*.example.duckdns.org'])
    assert 'pending_reissue' not in _metadata(tmp_path)


def test_an_alias_through_a_provider_that_cannot_do_it_is_refused_when_it_is_saved(tmp_path):
    _seed_existing_cert(tmp_path)
    service, _ = _service(tmp_path)

    with pytest.raises(ValueError, match='does not support'):
        service.defer_reissue(domain=DOMAIN, domain_alias='alias.example.net',
                              alias_dns_provider='no-such-provider')
    assert 'pending_reissue' not in _metadata(tmp_path)
    # HTTP-01 does not use the alias: one left on the certificate refuses nothing.
    service.defer_reissue(domain=DOMAIN, domain_alias='alias.example.net',
                          alias_dns_provider='no-such-provider', challenge_type='http-01')
    assert _metadata(tmp_path)['pending_reissue']['challenge_type'] == 'http-01'


def test_the_ca_account_an_edit_waits_for_is_in_use(tmp_path):
    """Deleting it would fail every renewal until someone looked."""
    from modules.web.settings_routes import _ca_account_in_use

    service = MagicMock()
    service.read_metadata.return_value = {
        'ca_provider': 'letsencrypt', 'ca_account_id': None,
        'pending_reissue': {'ca_provider': 'private_ca', 'ca_account_id': 'b'}}
    settings = {'domains': [DOMAIN]}

    def in_use(provider, account):
        return _ca_account_in_use({'cert_service': service}, MagicMock(), settings, provider, account)

    assert in_use('private_ca', 'b')
    assert in_use('letsencrypt', 'default')
    assert not in_use('private_ca', 'a')


def test_an_unforced_renewal_leaves_the_edit_waiting(tmp_path):
    _, mgr, shell = _deferred(tmp_path)

    # None is "renew the ordinary way": `certbot renew`, which may be a no-op.
    assert mgr._renew_without_lineage(DOMAIN, False) is None

    assert shell.commands_executed == []
    assert _metadata(tmp_path)['pending_reissue']['san_domains'] == NEW_SANS


def test_a_failed_attempt_keeps_the_certificate_and_the_edit(tmp_path):
    shell = MockShellExecutor()
    _, mgr, _ = _deferred(tmp_path, shell)
    shell.set_next_result(returncode=1, stderr='boom')

    with pytest.raises(RuntimeError):
        _renew(mgr, force=True)

    assert (tmp_path / DOMAIN / 'cert.pem').read_bytes() == b'old-pem-bytes\n'
    assert _metadata(tmp_path)['pending_reissue']['san_domains'] == NEW_SANS


def test_a_reissue_run_meanwhile_supersedes_the_edit(tmp_path):
    _, mgr, shell = _deferred(tmp_path)
    shell.set_next_result(returncode=0)

    _create(mgr, replace=True, san_domains=['other.example.duckdns.org'])

    metadata = _metadata(tmp_path)
    assert metadata['san_domains'] == ['other.example.duckdns.org']
    assert 'pending_reissue' not in metadata


def test_a_renewal_that_re_runs_issuance_is_not_an_edit(tmp_path):
    """A CSR renewal goes through create_certificate too, with renewal=True."""
    _, mgr, shell = _deferred(tmp_path)
    shell.set_next_result(returncode=0)

    _create(mgr, replace=True, renewal=True, san_domains=['api.example.duckdns.org'])

    assert _metadata(tmp_path)['pending_reissue']['san_domains'] == NEW_SANS


def test_the_sweep_reissue_of_a_keyless_certificate_takes_the_edit_with_it(tmp_path):
    _, mgr, _ = _deferred(tmp_path)

    with patch.object(mgr, '_renew_with_pending_reissue', return_value={'renewed': True}) as reissue:
        mgr._reissue_from_metadata(DOMAIN)

    assert reissue.call_args.args[1]['san_domains'] == NEW_SANS


def test_a_csr_reissue_cannot_be_deferred(tmp_path):
    _seed_existing_cert(tmp_path)
    service, _ = _service(tmp_path)

    with pytest.raises(ValueError, match='CSR'):
        service.defer_reissue(domain=DOMAIN, csr_pem='pem')
    assert 'pending_reissue' not in _metadata(tmp_path)


def test_a_csr_only_certificate_takes_no_deferred_edit(tmp_path):
    """Its renewal re-submits the stored CSR; a reissue without one would not."""
    _seed_existing_cert(tmp_path, metadata={
        'domain': DOMAIN, 'san_domains': [], 'dns_provider': 'duckdns',
        'email': 'a@b.it', 'key_management': 'external'})
    service, _ = _service(tmp_path)

    with pytest.raises(ValueError, match='CSR'):
        service.defer_reissue(domain=DOMAIN)
    assert 'pending_reissue' not in _metadata(tmp_path)


def test_the_edit_can_be_discarded_once(tmp_path):
    service, _, _ = _deferred(tmp_path)

    forget = patch.object(service._certs, 'forget_renewal_failure').start()
    assert service.cancel_deferred_reissue(domain=DOMAIN) is True
    patch.stopall()
    assert 'pending_reissue' not in _metadata(tmp_path)
    # The failure of a renewal that tried the edit may name what it added.
    forget.assert_called_once_with(DOMAIN)
    assert service.cancel_deferred_reissue(domain=DOMAIN) is False


def test_the_edit_is_discarded_under_the_name_it_was_saved_under(tmp_path):
    service, _, _ = _deferred(tmp_path)

    assert service.cancel_deferred_reissue(domain=DOMAIN.upper()) is True
    assert 'pending_reissue' not in _metadata(tmp_path)


# --- the route -----------------------------------------------------------

class _Managers(dict):
    def __missing__(self, key):
        self[key] = MagicMock()
        return self[key]


@pytest.fixture
def route():
    app = Flask(__name__)
    api = Api(app, prefix='/api')
    managers = _Managers()
    managers['auth'].require_role = lambda role: (lambda fn: fn)
    service = managers['cert_service']
    resources = create_api_resources(api, create_api_models(api), managers)
    api.add_resource(resources['PendingReissue'], '/certificates/<string:domain>/pending-reissue')
    return app.test_client(), service


URL = '/api/certificates/example.com/pending-reissue'


def test_put_saves_the_edit_and_does_not_issue(route):
    client, service = route

    answer = client.put(URL, json={'san_domains': ['www.example.com'], 'async': True})

    assert answer.status_code == 200
    assert service.defer_reissue.call_args.kwargs['san_domains'] == ['www.example.com']
    service.issue_reissue.assert_not_called()


@pytest.mark.parametrize('raised, status, code', [
    (FileNotFoundError('No certificate found'), 404, 'CERTIFICATE_NOT_FOUND'),
    (ValueError('Invalid san_domains format'), 400, 'CERTIFICATE_REISSUE_REJECTED'),
    (DomainOutOfScope('example.com'), 403, 'DOMAIN_OUT_OF_SCOPE'),
    (DomainOperationInProgress('example.com'), 409, 'DOMAIN_OPERATION_IN_PROGRESS'),
])
def test_put_refuses_what_a_reissue_refuses(route, raised, status, code):
    client, service = route
    service.defer_reissue.side_effect = raised

    answer = client.put(URL, json={})

    assert (answer.status_code, answer.get_json()['code']) == (status, code)


def test_put_needs_a_json_object(route):
    client, service = route

    assert client.put(URL, json=['www.example.com']).status_code == 400
    service.defer_reissue.assert_not_called()


def test_delete_discards_the_edit_or_says_there_is_none(route):
    client, service = route

    service.cancel_deferred_reissue.return_value = True
    assert client.delete(URL).status_code == 200

    service.cancel_deferred_reissue.return_value = False
    answer = client.delete(URL)
    assert answer.status_code == 404
    assert answer.get_json()['code'] == 'NO_PENDING_REISSUE'
