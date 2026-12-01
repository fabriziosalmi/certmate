"""A CA refusal is a skip; a CertMate defect is a failure. Never the reverse.

The e2e suite treats a failed issuance as a failure of CertMate. Sometimes it
is not: Let's Encrypt staging answers "Service busy; retry later" and the job
fails for reasons entirely outside the code. Twice in one evening that turned a
green change red, and the reliable human response to a test that fails for
reasons unrelated to the change is to re-run it until it passes — which is
exactly how a genuine regression gets waved through.

So CA-side refusals became skips. That is only safe if the classification is
narrow: a filter that swallowed real defects would be far worse than the
flakiness it replaced, because it would convert failures into silence (#664).

These tests pin both directions.
"""
import pytest

from tests import e2e_support
from tests.e2e_support import issue_or_skip, skip_if_the_ca_was_unavailable

pytestmark = [pytest.mark.unit]


def _failed(error):
    return {'status': 'failed', 'error': error}


@pytest.mark.parametrize('error', [
    'An unexpected error occurred: Service busy; retry later.',
    'Error creating new order :: too many requests',
    'urn:ietf:params:acme:error:rateLimited: rate limit exceeded',
    'Timeout during connect (likely firewall problem)',
    'The server experienced an internal error',
    'Error finalizing order :: authorizations for these identifiers not found: wait-e2e-7ae9ba65.certmate.org',
])
def test_a_refusal_by_the_certificate_authority_is_a_skip(error):
    with pytest.raises(pytest.skip.Exception):
        skip_if_the_ca_was_unavailable(_failed(error))


@pytest.mark.parametrize('error', [
    'Certificate creation failed: expected certificate files are missing',
    "DNS provider 'cloudflare' is not configured",
    'certbot: error: unrecognized arguments: --dns-nope',
    'Failed to store certificate in backend: permission denied',
    'expected certificate files are missing after a successful certbot run',
    # Caught in review: a bare 'internal error' phrase in the matcher would
    # have skipped these, converting a CertMate regression into silence — the
    # exact failure mode the narrow classification exists to prevent.
    'An internal error occurred while writing metadata',
    'Internal error: the storage backend returned no bundle',
    # The finalize-authz transient must not swallow a challenge that genuinely
    # failed to validate: a wrong or missing TXT record is CertMate's (or its
    # DNS provider's) problem and stays a failure, even though it too is an
    # authorization error.
    'urn:ietf:params:acme:error:unauthorized :: Incorrect TXT record found for _acme-challenge.example.com',
    '',
    None,
])
def test_a_certmate_defect_still_fails(error):
    """The direction that matters more.

    If this ever starts skipping, the suite has stopped reporting the defects
    it exists to catch — silence instead of a red build.
    """
    skip_if_the_ca_was_unavailable(_failed(error))  # must not raise


def test_a_succeeded_job_is_never_skipped():
    skip_if_the_ca_was_unavailable({'status': 'succeeded', 'error': None})


def test_a_malformed_result_is_not_treated_as_a_ca_refusal():
    """CONTROL: only an explicit CA phrase may excuse a failure."""
    for value in (None, 'failed', 42, {'status': 'failed'}):
        skip_if_the_ca_was_unavailable(value)  # must not raise


# ── a busy CA is asked again ─────────────────────────────────────────

BUSY = 'Certificate creation failed: An unexpected error occurred:\nService busy; retry later.'


class Order:
    """An issuance that gives these answers in turn, an exception is raised."""
    def __init__(self, *answers):
        self.answers, self.calls = list(answers), 0

    def __call__(self):
        self.calls += 1
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer


@pytest.fixture
def waits(monkeypatch):
    slept = []
    monkeypatch.setattr(e2e_support.time, 'sleep', slept.append)
    return slept


def test_a_busy_ca_is_asked_again_and_then_issues(waits):
    order = Order(RuntimeError(BUSY), RuntimeError(BUSY), 'issued')
    assert issue_or_skip(order) == 'issued'
    assert order.calls == 3 and waits == list(e2e_support.BUSY_WAITS[:2])


def test_a_ca_that_stays_busy_is_a_skip_after_every_wait(waits):
    order = Order(*[RuntimeError(BUSY)] * 10)
    with pytest.raises(pytest.skip.Exception):
        issue_or_skip(order)
    assert waits == list(e2e_support.BUSY_WAITS) and order.calls == len(waits) + 1


@pytest.mark.parametrize('error', [
    "No TXT record found at _acme-challenge.example.com",
    'Certificate creation failed: expected certificate files are missing',
])
def test_a_defect_is_not_asked_again(waits, error):
    order = Order(RuntimeError(error), 'issued')
    with pytest.raises(RuntimeError):
        issue_or_skip(order)
    assert order.calls == 1 and waits == []


def test_another_refusal_by_the_ca_is_still_a_skip_at_once(waits):
    order = Order(RuntimeError('urn:ietf:params:acme:error:rateLimited: too many'), 'issued')
    with pytest.raises(pytest.skip.Exception):
        issue_or_skip(order)
    assert order.calls == 1 and waits == []


def test_a_success_is_returned_as_it_is(waits):
    assert issue_or_skip(Order('issued')) == 'issued' and waits == []
