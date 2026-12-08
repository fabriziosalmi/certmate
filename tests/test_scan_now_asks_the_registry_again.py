"""Scan now asks the registry again, so a renewed or transferred domain shows
its new date on the next scan (#1599).

The scan ran the registration check with the schedule's rule: an answer far
from expiry was asked again weekly, so a domain transferred to a new registrar,
with its renewal date extended, kept the old date through every Scan now for up
to a week. Measured on main 6b450aa with the first test below: a scan 1 hour,
1 day and 6 days after the first asked the registry nothing and kept the old
date; only at 7 days did it take the new one.

A scan someone asked for now asks again anything checked more than an hour
ago. The hour, and the 6 hours a failed lookup still waits, are what keep a
run of clicks from reaching the registries as a burst; the daily check keeps
its own rule.
"""
from datetime import UTC, datetime, timedelta

import pytest

from modules.core.domain_registration import (
    ON_DEMAND_RECHECK_AFTER,
    STATUS_OK,
    STATUS_UNAVAILABLE,
    is_due,
)
from tests.conftest import operator_bearer_token, with_operator_token

pytestmark = [pytest.mark.unit]

T0 = datetime(2026, 11, 29, 10, 0, tzinfo=UTC)
OLD, NEW = '2027-03-01T00:00:00Z', '2028-03-01T00:00:00Z'


@pytest.fixture
def real_app(tmp_path, monkeypatch):
    from modules.factory import create_app
    root = tmp_path / 'certmate' / 'modules' / 'core'
    root.mkdir(parents=True)
    (root / 'factory.py').write_text('# anchor\n')
    monkeypatch.setattr('modules.factory.__file__', str(root / 'factory.py'))
    monkeypatch.setenv('FLASK_ENV', 'testing')
    monkeypatch.setenv('TESTING', 'true')
    token = operator_bearer_token(monkeypatch)
    application, container = create_app()
    with_operator_token(application, token)
    return application, container


class _Registry:
    """A registry whose answer the test changes, and which counts the asks."""

    def __init__(self, clock):
        self.expires, self.status, self.asked, self.clock = OLD, STATUS_OK, 0, clock

    def lookup(self, domain):
        self.asked += 1
        return {'domain': domain, 'status': self.status,
                'expires_at': self.expires if self.status == STATUS_OK else None,
                'registrar': 'Reg', 'registry_status': ['ok'], 'source': 'rdap',
                'error': None if self.status == STATUS_OK else 'HTTP 429',
                'checked_at': self.clock[0].isoformat()}


@pytest.fixture
def scanned(real_app):
    """One domain tracked and scanned once at T0, the registry answering OLD."""
    application, container = real_app
    client = application.test_client()
    saved = client.post('/api/inventory/config', json={'domain_registration': {
        'enabled': True, 'extra_domains': ['example.com']}})
    assert saved.status_code == 200, saved.get_json()
    manager = container.managers['domain_registration']
    clock = [T0]
    registry = _Registry(clock)
    manager.client, manager._now, manager._sleep = registry, (lambda: clock[0]), (lambda s: None)
    assert client.post('/api/inventory/scan').status_code == 200
    assert registry.asked == 1
    inventory = container.managers['cert_inventory']

    def stored():
        return inventory.get_registration('example.com')

    assert stored()['expires_at'] == OLD
    return client, manager, registry, clock, stored


@pytest.mark.parametrize('later', [timedelta(hours=1), timedelta(days=1), timedelta(days=6)])
def test_scan_now_shows_a_transfer_the_registry_already_answers(scanned, later):
    client, _, registry, clock, stored = scanned
    registry.expires = NEW                  # the transfer extended the registration
    clock[0] = T0 + later
    assert client.post('/api/inventory/scan').status_code == 200
    assert registry.asked == 2
    assert stored()['expires_at'] == NEW


def test_scan_now_within_the_hour_does_not_ask_again(scanned):
    """CONTROL: the hour is what stands between a run of clicks and the
    registry."""
    client, _, registry, clock, stored = scanned
    registry.expires = NEW
    clock[0] = T0 + ON_DEMAND_RECHECK_AFTER - timedelta(minutes=1)
    client.post('/api/inventory/scan')
    assert registry.asked == 1
    assert stored()['expires_at'] == OLD


def test_scan_now_still_waits_six_hours_after_a_failed_lookup(scanned):
    """The usual failure is a rate limit; asking again sooner prolongs it."""
    client, _, registry, clock, stored = scanned
    registry.status = STATUS_UNAVAILABLE
    clock[0] = T0 + timedelta(hours=2)
    client.post('/api/inventory/scan')
    assert (registry.asked, stored()['status']) == (2, STATUS_UNAVAILABLE)
    assert stored()['expires_at'] == OLD    # a known date survives the failure
    registry.status, registry.expires = STATUS_OK, NEW
    clock[0] = T0 + timedelta(hours=7)      # 5 hours after the failure
    client.post('/api/inventory/scan')
    assert registry.asked == 2
    clock[0] = T0 + timedelta(hours=8)      # 6 hours after it
    client.post('/api/inventory/scan')
    assert (registry.asked, stored()['expires_at']) == (3, NEW)


def test_the_daily_check_keeps_its_weekly_rule(scanned):
    """Only a scan someone asked for asks sooner: the 06:00 job still asks a
    far-off registration weekly."""
    _, manager, registry, clock, stored = scanned
    registry.expires = NEW
    clock[0] = T0 + timedelta(days=1)
    manager.run_check()
    assert registry.asked == 1
    clock[0] = T0 + timedelta(days=7)
    manager.run_check()
    assert (registry.asked, stored()['expires_at']) == (2, NEW)


def test_the_on_demand_rule():
    def stored(hours_ago, status=STATUS_OK):
        return {'status': status, 'checked_at': (T0 - timedelta(hours=hours_ago)).isoformat(),
                'expires_at': (T0 + timedelta(days=365)).isoformat()}

    assert is_due(None, T0, on_demand=True)
    assert not is_due(stored(0.9), T0, on_demand=True)
    assert is_due(stored(1), T0, on_demand=True)
    assert not is_due(stored(1), T0)                         # the schedule: weekly
    assert not is_due(stored(5, STATUS_UNAVAILABLE), T0, on_demand=True)
    assert is_due(stored(6, STATUS_UNAVAILABLE), T0, on_demand=True)
