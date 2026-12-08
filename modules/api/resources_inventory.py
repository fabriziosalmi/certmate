"""Certificate discovery and inventory: listing, scanning, adoption.

Extracted from the `create_api_resources` closure (#667). The classes are
unchanged; what used to be captured from the enclosing scope now arrives as an
explicit `ApiContext`, which is what makes them importable — and therefore
testable — without constructing the whole manager graph.

This is the first group whose classes use the scope helpers. Those are already
module-level functions taking a context, but they take it as their first
argument, so the thin wrappers the closure prologue defines are reproduced here
rather than rewriting every call site — the call sites move verbatim, which is
the property that makes an extraction reviewable.
"""
from flask import Response, request
from flask_restx import Resource

import logging

from ..core.audit_context import audit_context_from_request
from ..core.cert_service import CertificateNamesTaken, DomainOutOfScope
from ..core.certificates import DomainOperationInProgress, ExternalCertificate
from ..core.inventory_view import build_inventory_view, build_registrations_view, superseded_fingerprints
from ..core.utils import ALREADY_RUNNING, utc_now_iso
from .resource_context import (
    ApiContext,
    check_domain_scope,
    instance_wide,
    is_record_in_scope,
    scope_filter_records,
)

logger = logging.getLogger(__name__)


def _config_view(discovery, ct_monitor, registration, health=None, settings=None):
    """The discovery configuration as GET and POST both answer it."""
    from ..core.dns_resolver import configured_nameservers

    view = {
        'discovery': discovery.get_config(),
        'ct_monitoring': ct_monitor.get_config(),
        # Not a discovery setting as such — it governs every lookup CertMate
        # makes for itself, CAA included — but this is the page an operator is
        # on when a refused blocklist tells them to change it.
        'dns_resolver': {'nameservers': configured_nameservers(settings or {})},
    }
    if registration is not None:
        view['domain_registration'] = registration.get_config()
    if health is not None:
        view['domain_health'] = health.get_config()
    return view


def _check_config_payload(payload, discovery, ct_monitor, registration, health):
    """Validate every section of a config POST before any of them is written.

    Each section is saved through its own manager, which validates what it is given, so a body with
    a good `ct_monitoring` and a bad `domain_registration` saved the first and answered 400 for
    the second: a 400 that had changed the configuration (#1109). Every section is checked here
    first, with the same code that will save it, so a request is applied entirely or not at all.
    Raises ValueError.
    """
    from ..core.dns_resolver import parse_nameservers

    for section, manager in (('discovery', discovery), ('ct_monitoring', ct_monitor),
                             ('domain_registration', registration), ('domain_health', health)):
        if manager is not None and isinstance(payload.get(section), dict):
            manager.clean_config(payload[section])
    if isinstance(payload.get('dns_resolver'), dict):
        parse_nameservers(payload['dns_resolver'].get('nameservers'))


def _save_registration_config(registration, payload):
    """Persist the ``domain_registration`` section of a config POST, if any.
    Raises ValueError for a name no registry holds, like the other sections."""
    section = payload.get('domain_registration')
    if registration is not None and isinstance(section, dict):
        registration.save_config(section)


def _save_resolver_config(settings_manager, payload):
    """Persist the ``dns_resolver`` section of a config POST, if any.
    Raises ValueError for anything that is not an IP address."""
    from ..core.dns_resolver import parse_nameservers

    section = payload.get('dns_resolver')
    if settings_manager is None or not isinstance(section, dict):
        return
    nameservers = parse_nameservers(section.get('nameservers'))
    settings_manager.update(
        lambda s: s.__setitem__('dns_resolver', {'nameservers': nameservers}),
        'dns_resolver_save',
    )


def _save_health_config(health, payload):
    """Persist the ``domain_health`` section of a config POST, if any.
    Raises ValueError for an extra name that is not a domain."""
    section = payload.get('domain_health')
    if health is not None and isinstance(section, dict):
        health.save_config(section)


def _scan_registrations(registration, result):
    """Run the registration check as the last step of a scan, isolated like
    the discovery and CT steps: its failure is reported, not propagated.

    Someone asked for this scan, so it asks again any answer older than an
    hour rather than waiting for the schedule's week (#1599)."""
    if registration is None:
        return
    try:
        result['domain_registration'] = registration.run_check(on_demand=True)
    except Exception as e:
        logger.error(f"Domain registration check failed: {e}")
        result['domain_registration'] = {'error': 'domain registration check failed'}


def _already_running(result):
    """The scan legs that declined because one was already in flight.

    Read off the same `reason` the sweeps already use for `disabled` and
    `no_endpoints`, so this endpoint learns nothing new about them: a sweep
    that grows a fifth leg is covered by having said `already_running`.
    """
    return sorted(name for name, leg in result.items()
                  if isinstance(leg, dict) and leg.get('reason') == ALREADY_RUNNING)


def _scan_answer(result):
    """The scan's answer: the summaries, or 409 when a leg was already busy.

    Out here rather than in the route because `create_inventory_resources` has
    a complexity ceiling that only ever comes down, and a branch inside the
    closure spends from it.
    """
    busy = _already_running(result)
    if not busy:
        return result
    result['error'] = ('A scan is already running (' + ', '.join(busy) +
                       '); retry once it completes')
    result['code'] = 'SCAN_IN_PROGRESS'
    return result, 409


def _scan_domain_health(health, result):
    """Run the name-level checks as part of a scan, isolated the same way."""
    if health is None:
        return
    try:
        result['domain_health'] = health.run_check()
    except Exception as e:
        logger.error(f"Domain health check failed: {e}")
        result['domain_health'] = {'error': 'domain health check failed'}


def _name_in_scope(ctx, name):
    return is_record_in_scope(ctx, {'subject_cn': name, 'san_dns': []})


def _tracked_in_scope(ctx, names):
    """How many of *names*, the ones the next scan checks, the caller's scope covers.

    With no row to show, this is what tells "not checked yet" (a scan will)
    from "nothing to check" (no certificate and no extra domain names one).
    """
    return sum(1 for name in names if _name_in_scope(ctx, name))


def _registrations_response(ctx):
    """GET /api/inventory/domains: registrations the caller's scope covers."""
    inventory = ctx.managers.get('cert_inventory')
    if inventory is None:
        return {'error': 'Certificate inventory not available',
                'code': 'INVENTORY_UNAVAILABLE'}, 503
    records = [r for r in inventory.list_registrations() if _name_in_scope(ctx, r['domain'])]
    view = build_registrations_view(records)
    registration = ctx.managers.get('domain_registration')
    view['summary']['tracked'] = _tracked_in_scope(
        ctx, registration.tracked_domains() if registration is not None else [])
    return view


def _health_response(ctx):
    """GET /api/inventory/health: name-level checks the caller's scope covers."""
    inventory = ctx.managers.get('cert_inventory')
    if inventory is None:
        return {'error': 'Certificate inventory not available',
                'code': 'INVENTORY_UNAVAILABLE'}, 503
    records = [r for r in inventory.list_domain_health() if _name_in_scope(ctx, r['name'])]
    health = ctx.managers.get('domain_health')
    summary = {'total': len(records),
               'by_status': {'failing': 0, 'warning': 0, 'unknown': 0, 'ok': 0},
               'tracked': _tracked_in_scope(ctx, health.tracked_names() if health is not None else {})}
    for record in records:
        status = record.get('status') or 'unknown'
        summary['by_status'][status] = summary['by_status'].get(status, 0) + 1
    return {'names': records, 'summary': summary}


_FALSY = ('0', 'false', 'no', 'off')


def _include_superseded(args):
    """`?include_superseded`: every certificate unless it is explicitly false (#1044)."""
    return args.get('include_superseded', '').strip().lower() not in _FALSY


def _visible(records, everything, include_superseded):
    """*records* without the certificates the WHOLE inventory *everything* shows to be superseded,
    unless they are wanted. Worked out from everything and not from *records*: a newer certificate
    that a filter or a scope hides still replaced the old one."""
    if include_superseded:
        return records
    gone = superseded_fingerprints(everything)
    return [record for record in records if record.get('fingerprint') not in gone]


def _inventory_health_resource(api, ctx):
    """Build the GET /api/inventory/health resource.

    Outside create_inventory_resources for the same reason as the domains
    resource: the closure's complexity ceiling only ever comes down.
    """
    class InventoryHealth(Resource):
        @api.doc(security='Bearer')
        @ctx.auth.require_role('viewer')
        def get(self):
            """What the name-level checks last found for each tracked name.

            SPF, DMARC and MX, the blocklists, the HSTS and protective headers
            the host serves, what its response discloses, and — when it is
            switched on — whether it still accepts TLS 1.0 or 1.1. A check
            that could not be completed reports ``unknown``, which is not a
            pass: a blocklist that refused the query has said nothing about
            the address. A scoped key sees only its own names.
            """
            return _health_response(ctx)

    return InventoryHealth


def _inventory_domains_resource(api, ctx):
    """Build the GET /api/inventory/domains resource.

    Outside create_inventory_resources so the closure's complexity budget —
    a ceiling that only comes down — pays nothing for it.
    """
    class InventoryDomains(Resource):
        @api.doc(security='Bearer')
        @ctx.auth.require_role('viewer')
        def get(self):
            """When each tracked domain's registration expires.

            One row per registrable domain, from RDAP, or WHOIS where the TLD
            has no RDAP. A scoped key sees only the domains its scope covers.
            """
            return _registrations_response(ctx)

    return InventoryDomains


def _adoption_plan(record, dns_mgr, ctx):
    """The adoption plan, unavailable for a certificate CertMate must not
    issue: one whose names an external certificate holds (#1159). The plan is
    what the dashboard offers Adopt from, so it says why before the click.
    """
    from ..core.cert_adopt import build_adoption_plan
    plan = build_adoption_plan(record, dns_mgr, ctx.managers.get('ca'))
    svc = ctx.managers.get('cert_service')
    conflict = svc.external_conflict(plan.get('domain'), plan.get('san_domains') or []) if svc else None
    if conflict:
        plan = {**plan, 'available': False, 'reason': conflict}
    return plan


def _adoption_conflict(error):
    """409 for an adoption that collides with something: an operation already
    running for the domain, or names an external certificate covers (#1159)."""
    if isinstance(error, DomainOperationInProgress):
        return {'error': 'An operation is already in progress for this domain'}, 409
    return {'error': str(error), 'code': error.code}, 409


def create_inventory_resources(api, models, ctx: ApiContext) -> dict:
    """Build the inventory resources against *ctx*."""

    # What the instance is set to watch (endpoints, CT-log domains, extra
    # names) is its own configuration, not a record about one domain.
    not_for_restricted_keys = instance_wide(ctx, 'inventory_config', 'the inventory configuration')

    def _check_domain_scope(domain, operation):
        return check_domain_scope(ctx, domain, operation)

    def _record_in_scope(record):
        return is_record_in_scope(ctx, record)

    def _scope_filter_records(records):
        return scope_filter_records(ctx, records)

    class InventoryList(Resource):
        @api.doc(security='Bearer', params={
            'managed': {'in': 'query', 'type': 'boolean',
                        'description': 'Only issued (true) or only discovered (false) certificates'},
            'source': {'in': 'query', 'type': 'string',
                       'description': 'Only certificates found by this source'},
            'include_superseded': {
                'in': 'query', 'type': 'boolean', 'default': True,
                'description': 'false leaves out certificates replaced everywhere they were seen; every '
                               'certificate carries a `superseded` flag either way'},
        })
        @ctx.auth.require_role('viewer')
        def get(self):
            """List the certificate inventory (issued + discovered) with an
            expiry forecast. Optional filters: ?managed=true/false, ?source=,
            ?include_superseded=false (leaves out certificates that every
            endpoint has since stopped serving; they are marked either way)."""
            inventory = ctx.managers.get('cert_inventory')
            if inventory is None:
                return {'error': 'Certificate inventory not available'}, 503
            try:
                managed = request.args.get('managed')
                managed_filter = None
                if managed is not None and managed != '':
                    managed_filter = managed.strip().lower() in ('1', 'true', 'yes', 'on')
                source = request.args.get('source') or None
                records = inventory.list_all(managed=managed_filter, source=source)
                # Worked out from the WHOLE inventory: a newer certificate that a source or scope
                # filter hides still replaced the old one.
                superseded = superseded_fingerprints(inventory.list_all())
                return build_inventory_view(_scope_filter_records(records),
                                            include_superseded=_include_superseded(request.args),
                                            superseded=superseded)
            except Exception as e:
                logger.error(f"Error listing inventory: {e}")
                return {'error': 'Failed to list inventory'}, 500

    class InventoryRecord(Resource):
        @api.doc(security='Bearer')
        @ctx.auth.require_role('operator')
        def delete(self, fingerprint):
            """Forget a discovered certificate (#634).

            The inventory was append-only: taking a domain out of the discovery
            configuration stopped future scans from finding it, but every row
            already recorded stayed, with no way to remove it.

            This forgets an observation rather than suppressing one. A
            certificate whose domain is still configured for discovery will be
            recorded again on the next scan, so the response says so instead of
            leaving the operator to discover it by repeating the deletion.
            """
            inventory = ctx.managers.get('cert_inventory')
            if inventory is None:
                return {'error': 'Certificate inventory not available'}, 503

            record = inventory.get(fingerprint)
            # Scope first: an out-of-scope record must be indistinguishable
            # from one that does not exist, exactly as the read paths treat it.
            if record is None or not _record_in_scope(record):
                return {'error': 'Certificate not found in inventory'}, 404

            if not inventory.delete(fingerprint):
                return {'error': 'Certificate not found in inventory'}, 404

            return {
                'status': 'deleted',
                'fingerprint': fingerprint,
                'note': ('Removed from the inventory. It will be recorded '
                         'again on the next scan if its domain is still in '
                         'the discovery configuration.'),
            }, 200

    class InventoryConfig(Resource):
        @api.doc(security='Bearer')
        @ctx.auth.require_role('viewer')
        @not_for_restricted_keys
        def get(self):
            """Return discovery + CT-log monitoring configuration."""
            discovery = ctx.managers.get('cert_discovery')
            ct_monitor = ctx.managers.get('ct_monitor')
            if discovery is None or ct_monitor is None:
                return {'error': 'Certificate discovery not available'}, 503
            return _config_view(discovery, ct_monitor,
                                ctx.managers.get('domain_registration'),
                                ctx.managers.get('domain_health'),
                                ctx.managers['settings'].load_settings() or {})

        @api.doc(security='Bearer')
        @ctx.auth.require_role('admin')
        @not_for_restricted_keys
        def post(self):
            """Update the discovery configuration.

            Body may carry a ``discovery``, ``ct_monitoring``,
            ``domain_registration`` and/or ``domain_health`` object; each is
            validated by its own manager, every section before any is
            persisted, and anything refused — a bad endpoint spec, a name no
            registry holds, an extra name that is not a domain — is a 400 that
            has changed nothing. Returns the effective configuration after
            the update.
            """
            discovery = ctx.managers.get('cert_discovery')
            ct_monitor = ctx.managers.get('ct_monitor')
            if discovery is None or ct_monitor is None:
                return {'error': 'Certificate discovery not available'}, 503
            payload = request.get_json(silent=True) or {}
            registration = ctx.managers.get('domain_registration')
            health = ctx.managers.get('domain_health')
            try:
                _check_config_payload(payload, discovery, ct_monitor, registration, health)
                if isinstance(payload.get('discovery'), dict):
                    discovery.save_config(payload['discovery'])
                if isinstance(payload.get('ct_monitoring'), dict):
                    ct_monitor.save_config(payload['ct_monitoring'])
                _save_registration_config(registration, payload)
                _save_health_config(health, payload)
                _save_resolver_config(ctx.managers.get('settings'), payload)
            except ValueError as e:
                return {'error': str(e)}, 400
            return _config_view(discovery, ct_monitor, registration, health,
                                ctx.managers['settings'].load_settings() or {})

    class InventoryScan(Resource):
        @api.doc(security='Bearer')
        @ctx.auth.require_role('admin')
        def post(self):
            """Run a discovery sweep and a CT-log poll now, returning their
            summaries. Both are failure-isolated and no-ops when disabled.

            Answers 409 when any leg declined because one was already
            running — the summaries are still returned, so the caller can see
            which parts did run and which have to be asked for again.
            """
            discovery = ctx.managers.get('cert_discovery')
            ct_monitor = ctx.managers.get('ct_monitor')
            if discovery is None or ct_monitor is None:
                return {'error': 'Certificate discovery not available'}, 503
            result = {}
            try:
                result['discovery'] = discovery.run_discovery()
            except Exception as e:
                logger.error(f"Discovery scan failed: {e}")
                result['discovery'] = {'error': 'discovery failed'}
            try:
                result['ct_monitoring'] = ct_monitor.run_poll()
            except Exception as e:
                logger.error(f"CT-log poll failed: {e}")
                result['ct_monitoring'] = {'error': 'ct poll failed'}
            # Last, so it sees what discovery and the CT poll just added.
            _scan_registrations(ctx.managers.get('domain_registration'), result)
            _scan_domain_health(ctx.managers.get('domain_health'), result)
            return _scan_answer(result)

    InventoryDomains = _inventory_domains_resource(api, ctx)
    InventoryHealth = _inventory_health_resource(api, ctx)

    class InventoryCryptoReport(Resource):
        @api.doc(security='Bearer', params={
            'format': {'in': 'query', 'type': 'string', 'enum': ['csv'],
                       'description': 'csv downloads a CSV; otherwise JSON is returned'},
            'include_superseded': {
                'in': 'query', 'type': 'boolean', 'default': True,
                'description': 'false leaves out certificates replaced everywhere they were seen'},
        })
        @ctx.auth.require_role('viewer')
        def get(self):
            """Cryptographic algorithm inventory & readiness report over every
            managed + discovered certificate. ``?format=csv`` downloads a CSV;
            otherwise JSON is returned. ``?include_superseded=false`` leaves out
            the certificates every endpoint has since stopped serving."""
            from ..core.crypto_report import build_crypto_report, report_to_csv
            inventory = ctx.managers.get('cert_inventory')
            if inventory is None:
                return {'error': 'Certificate inventory not available'}, 503
            try:
                everything = inventory.list_all()
                records = _visible(_scope_filter_records(everything), everything,
                                   _include_superseded(request.args))
                report = build_crypto_report(records, generated_at=utc_now_iso())
            except Exception as e:
                logger.error(f"Error building crypto report: {e}")
                return {'error': 'Failed to build crypto report'}, 500

            if request.args.get('format', '').strip().lower() == 'csv':
                return Response(
                    report_to_csv(report),
                    mimetype='text/csv',
                    headers={'Content-Disposition':
                             'attachment; filename=crypto-readiness-report.csv'},
                )
            return report

    class InventoryAdopt(Resource):
        @api.doc(security='Bearer')
        @ctx.auth.require_role('viewer')
        def get(self, fingerprint):
            """Return the adoption plan for a discovered certificate: the
            pre-filled create parameters and whether adoption is possible."""
            inventory = ctx.managers.get('cert_inventory')
            dns_mgr = ctx.managers.get('dns')
            if inventory is None or dns_mgr is None:
                return {'error': 'Certificate inventory not available'}, 503
            record = inventory.get(fingerprint)
            if record is None or not _record_in_scope(record):
                return {'error': 'Certificate not found in inventory'}, 404
            return _adoption_plan(record, dns_mgr, ctx)

        @api.doc(security='Bearer')
        @ctx.auth.require_role('operator')
        def post(self, fingerprint):
            """Adopt a discovered certificate: issue/manage it from the observed
            metadata, then flag the inventory record managed. Refuses (400) when
            the domain cannot be validated (no DNS credentials / no email)."""
            inventory = ctx.managers.get('cert_inventory')
            dns_mgr = ctx.managers.get('dns')
            svc = ctx.managers.get('cert_service')
            if inventory is None or dns_mgr is None or svc is None:
                return {'error': 'Certificate adoption not available'}, 503

            record = inventory.get(fingerprint)
            if record is None or not _record_in_scope(record):
                return {'error': 'Certificate not found in inventory'}, 404

            plan = _adoption_plan(record, dns_mgr, ctx)
            if not plan['available']:
                return {'error': plan['reason'], 'code': 'ADOPTION_UNAVAILABLE'}, 400

            # Scope check: the caller's API key must cover the adopted domain.
            denied = _check_domain_scope(plan['domain'], 'adopt')
            if denied is not None:
                return denied

            # Adoption is a real issuance, so it has to announce itself like
            # every other one (#640). Three subscribers hang off the event —
            # the notifier bridge, the deploy hooks, and the deployment-status
            # cache — and without it an adopted certificate ran no hook and
            # left the dashboard reporting a stale "deployed & matching"
            # verdict while the load balancer still served the OLD certificate.
            #
            # The service's create already publishes 'certificate_created',
            # the name all three subscribers filter on, so the marker rides on
            # that announcement. This handler used to publish it again
            # afterwards, and every adoption ran the deploy hooks twice. The
            # 'adopted' marker keeps the alert truthful — see
            # factory.build_notification_message.
            try:
                svc.create(
                    domain=plan['domain'],
                    san_domains=plan['san_domains'],
                    dns_provider=plan['dns_provider'],
                    key_type=plan['key_type'],
                    key_size=plan['key_size'],
                    elliptic_curve=plan['elliptic_curve'],
                    user=getattr(request, 'current_user', None),
                    ip_address=request.remote_addr,
                    audit_ctx=audit_context_from_request(),
                    event_details={'adopted': True, 'fingerprint': fingerprint},
                )
            except DomainOutOfScope as e:
                return {'error': str(e), 'code': 'DOMAIN_OUT_OF_SCOPE'}, 403
            except (DomainOperationInProgress, CertificateNamesTaken, ExternalCertificate) as e:
                return _adoption_conflict(e)
            except ValueError as e:
                return {'error': str(e)}, 400
            except Exception as e:
                logger.error(f"Adoption issuance failed for {plan['domain']}: {e}")
                return {'error': 'Adoption failed during issuance'}, 500

            inventory.mark_managed(fingerprint, plan['domain'])

            return {'status': 'adopted', 'domain': plan['domain'],
                    'managed': True}, 201

    return {
        'InventoryList': InventoryList,
        'InventoryRecord': InventoryRecord,
        'InventoryConfig': InventoryConfig,
        'InventoryScan': InventoryScan,
        'InventoryDomains': InventoryDomains,
        'InventoryHealth': InventoryHealth,
        'InventoryCryptoReport': InventoryCryptoReport,
        'InventoryAdopt': InventoryAdopt,
    }
