"""An edit saved now and applied by the next renewal.

Edit & Reissue asks the CA for a certificate at once. With a CA that charges
for each order, adding a SAN three weeks before the renewal buys two
certificates where one would do. PUT here takes the same body as the reissue,
validates it the same way (``prepare_reissue``), and saves it on the
certificate instead of running it: the next renewal that is certain to reach
the CA, the sweep's or a forced one, reissues with it. DELETE discards it.

A module of its own because `create_lifecycle_resources` carries a complexity
budget that only comes down.
"""
from flask import request
from flask_restx import Resource

from ..core.audit_context import audit_context_from_request
from ..core.cert_service import CertificateNamesTaken, DomainOutOfScope
from ..core.certificates import DomainOperationInProgress, ExternalCertificate
from ..core.request_fields import json_object_body
from .path_validation import validate_domain_path
from .resource_context import ApiContext
from .resources_lifecycle import _refusal, reissue_request


def _answer(domain, cert_dir, act):
    """Run *act* for a certificate and map what it raises, as the reissue does."""
    _, err = validate_domain_path(domain, cert_dir)
    if err:
        return {'error': err, 'code': 'INVALID_REQUEST'}, 400
    try:
        return act()
    except FileNotFoundError as e:
        return {'error': str(e), 'code': 'CERTIFICATE_NOT_FOUND'}, 404
    except (DomainOutOfScope, ExternalCertificate, CertificateNamesTaken) as e:
        return _refusal(e)
    except ValueError as e:
        return {'error': str(e), 'code': 'CERTIFICATE_REISSUE_REJECTED'}, 400
    except DomainOperationInProgress as e:
        return {'error': str(e), 'code': 'DOMAIN_OPERATION_IN_PROGRESS'}, 409


def create_pending_reissue_resources(api, models, ctx: ApiContext) -> dict:
    """Build the pending-reissue resource against *ctx*."""

    class PendingReissue(Resource):
        @api.doc(security='Bearer')
        @api.expect(models['reissue_cert_model'])
        @ctx.auth.require_role('operator')
        @json_object_body
        def put(self, domain):
            """Save an edit for the next renewal to apply, without reissuing now"""
            def save():
                user = getattr(request, 'current_user', None) or {}
                ctx.cert_service.defer_reissue(
                    **reissue_request(domain, request.get_json(silent=True), user))
                return {'message': f'Changes saved for {domain}: the next renewal applies them',
                        'domain': domain}, 200
            return _answer(domain, ctx.file_ops.cert_dir, save)

        @api.doc(security='Bearer')
        @ctx.auth.require_role('operator')
        def delete(self, domain):
            """Discard the edit saved for the next renewal"""
            def discard():
                if not ctx.cert_service.cancel_deferred_reissue(
                        domain=domain, user=getattr(request, 'current_user', None) or {},
                        ip_address=request.remote_addr, audit_ctx=audit_context_from_request()):
                    return {'error': f'No changes are waiting for the next renewal of {domain}',
                            'code': 'NO_PENDING_REISSUE'}, 404
                return {'message': f'Pending changes discarded for {domain}', 'domain': domain}, 200
            return _answer(domain, ctx.file_ops.cert_dir, discard)

    return {'PendingReissue': PendingReissue}
