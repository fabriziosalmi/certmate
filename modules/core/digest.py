"""
Weekly digest for CertMate.
Collects certificate stats and recent activity, then sends a summary
email via the existing Notifier SMTP channel.
"""

import logging
from .domain_entries import entry_domain
import smtplib
from datetime import timedelta
from .utils import utc_now
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Dict, Any, List

from . import renewal_policy
from .constants import iter_cert_domain_dirs

logger = logging.getLogger(__name__)


class WeeklyDigest:
    """Builds and sends a weekly summary email."""

    def __init__(self, certificate_manager, client_cert_manager,
                 audit_logger, notifier, settings_manager):
        self.certificate_manager = certificate_manager
        self.client_cert_manager = client_cert_manager
        self.audit_logger = audit_logger
        self.notifier = notifier
        self.settings_manager = settings_manager

    def _get_server_cert_stats(self) -> Dict[str, Any]:
        """Gather stats for server certificates."""
        settings = self.settings_manager.load_settings()
        settings = self.settings_manager.migrate_domains_format(settings)
        domains_from_settings = settings.get('domains', [])

        cert_dir = self.certificate_manager.cert_dir
        all_domains = set()

        for entry in domains_from_settings:
            name = entry_domain(entry)
            if name:
                all_domains.add(name)

        for p in iter_cert_domain_dirs(cert_dir):
            all_domains.add(p.name)

        total = 0
        valid = 0
        expiring_soon = 0
        expired = 0
        expiring_domains: List[str] = []

        for domain in sorted(all_domains):
            info = self.certificate_manager.get_certificate_info(domain)
            if not info or not info.get('exists'):
                continue
            total += 1
            days = info.get('days_left')
            if days is None:
                continue
            if days <= 0:
                expired += 1
            # Due by the instant the sweep renews at (renewal_policy, #393), not by a copy of
            # the threshold arithmetic: for anything but a 90-day certificate the two differ.
            elif renewal_policy.due(info):
                expiring_soon += 1
                expiring_domains.append(f"{domain} ({days}d)")
            else:
                valid += 1

        return {
            'total': total,
            'valid': valid,
            'expiring_soon': expiring_soon,
            'expired': expired,
            'expiring_domains': expiring_domains,
        }

    def _get_client_cert_stats(self) -> Dict[str, int]:
        """Gather stats for client certificates."""
        try:
            all_certs = self.client_cert_manager.list_client_certificates()
            active = [c for c in all_certs if not c.get('revoked')]
            revoked = [c for c in all_certs if c.get('revoked')]
            return {'total': len(all_certs), 'active': len(active), 'revoked': len(revoked)}
        except Exception as e:
            logger.debug(f"Failed to get client cert stats: {e}")
            return {'total': 0, 'active': 0, 'revoked': 0}

    def _get_weekly_activity(self) -> Dict[str, int]:
        """Count operations in the last 7 days from the audit log."""
        cutoff = utc_now() - timedelta(days=7)
        cutoff_str = cutoff.isoformat()

        entries = self.audit_logger.get_recent_entries(limit=500)
        created = 0
        renewed = 0
        failed = 0

        for entry in entries:
            ts = entry.get('timestamp', '')
            if ts < cutoff_str:
                continue
            op = entry.get('operation', '')
            status = entry.get('status', '')
            if status == 'failure':
                failed += 1
            # The rows the API and the renewal sweep write (cert_service._audit_emit,
            # CertificateManager._audit_scheduled_renew). It counted `certificate_create(d)` and
            # `certificate_renew(ed)`, which nothing writes, so every digest said 0 and 0 (#1628).
            # A renewal that replaced nothing is `skipped`, and is not one.
            elif entry.get('resource_type') == 'certificate' and status == 'success':
                if op == 'create':
                    created += 1
                elif op == 'renew':
                    renewed += 1

        return {'created': created, 'renewed': renewed, 'failed': failed}

    def build_digest(self) -> Dict[str, Any]:
        """Build the digest payload (useful for testing without sending)."""
        server = self._get_server_cert_stats()
        client = self._get_client_cert_stats()
        activity = self._get_weekly_activity()

        return {
            'server_certs': server,
            'client_certs': client,
            'activity': activity,
            'generated_at': utc_now().isoformat() + 'Z',
        }

    def _format_text(self, digest: Dict[str, Any]) -> str:
        """Format digest as plain text."""
        s = digest['server_certs']
        c = digest['client_certs']
        a = digest['activity']

        lines = [
            'Weekly Certificate Digest',
            '=' * 40,
            '',
            'Server Certificates',
            f'  Total: {s["total"]}',
            f'  Valid: {s["valid"]}',
            f'  Expiring soon: {s["expiring_soon"]}',
            f'  Expired: {s["expired"]}',
        ]
        if s['expiring_domains']:
            lines.append('')
            lines.append('  Expiring:')
            for d in s['expiring_domains']:
                lines.append(f'    - {d}')

        lines += [
            '',
            'Client Certificates',
            f'  Total: {c["total"]}  Active: {c["active"]}  Revoked: {c["revoked"]}',
            '',
            'Activity (last 7 days)',
            f'  Created: {a["created"]}  Renewed: {a["renewed"]}  Failed: {a["failed"]}',
        ]
        return '\n'.join(lines)

    def _format_html(self, digest: Dict[str, Any]) -> str:
        """Format digest as HTML email body."""
        s = digest['server_certs']
        c = digest['client_certs']
        a = digest['activity']

        expiring_rows = ''
        if s['expiring_domains']:
            items = ''.join(f'<li style="color:#d97706">{d}</li>' for d in s['expiring_domains'])
            expiring_rows = f'<ul style="margin:8px 0;padding-left:20px">{items}</ul>'

        return f'''<div style="font-family:sans-serif;max-width:600px;margin:0 auto">
<h2 style="color:#2563eb">CertMate — Weekly Digest</h2>

<h3 style="margin-top:20px">Server Certificates</h3>
<table style="border-collapse:collapse;width:100%">
<tr><td style="padding:4px 12px 4px 0;color:#6b7280">Total</td><td>{s["total"]}</td></tr>
<tr><td style="padding:4px 12px 4px 0;color:#22c55e">Valid</td><td>{s["valid"]}</td></tr>
<tr><td style="padding:4px 12px 4px 0;color:#f59e0b">Expiring soon</td><td>{s["expiring_soon"]}</td></tr>
<tr><td style="padding:4px 12px 4px 0;color:#ef4444">Expired</td><td>{s["expired"]}</td></tr>
</table>
{expiring_rows}

<h3 style="margin-top:20px">Client Certificates</h3>
<table style="border-collapse:collapse;width:100%">
<tr><td style="padding:4px 12px 4px 0;color:#6b7280">Total</td><td>{c["total"]}</td></tr>
<tr><td style="padding:4px 12px 4px 0;color:#22c55e">Active</td><td>{c["active"]}</td></tr>
<tr><td style="padding:4px 12px 4px 0;color:#6b7280">Revoked</td><td>{c["revoked"]}</td></tr>
</table>

<h3 style="margin-top:20px">Activity (last 7 days)</h3>
<table style="border-collapse:collapse;width:100%">
<tr><td style="padding:4px 12px 4px 0;color:#6b7280">Created</td><td>{a["created"]}</td></tr>
<tr><td style="padding:4px 12px 4px 0;color:#6b7280">Renewed</td><td>{a["renewed"]}</td></tr>
<tr><td style="padding:4px 12px 4px 0;color:#ef4444">Failed</td><td>{a["failed"]}</td></tr>
</table>

<p style="margin-top:24px;color:#9ca3af;font-size:12px">
Generated {digest['generated_at']} by CertMate
</p>
</div>'''

    def _record(self, status, digest, recipients, error=None):
        """Put the send in the audit chain — and therefore in the SIEM.

        The digest READ the audit log and never wrote to it, so "was the
        weekly report produced and sent" had no answer in the record. The
        SIEM sink streams each audit entry (#474), so one absence caused
        both: fixing the entry fixes the stream.

        What it records is deliberately narrow. **Not the recipients.** They
        are personal data, and this chain is append-only and tamper-evident
        by construction — there is no supported way to take them back out.
        The count answers "did it go to the people it should" well enough to
        notice a list that emptied itself.

        No try/except around the call, deliberately. `log_operation` catches
        everything itself and logs — audit writes are best-effort by design and
        never block the operation they describe — so wrapping it again would
        add a broad handler that cannot fire, and a budget entry defending
        against nothing.
        """
        if self.audit_logger is None:
            return
        self.audit_logger.log_operation(
            operation='send', resource_type='digest', resource_id='weekly',
            status=status,
            details={'recipients': recipients,
                     # The keys `build_digest` actually returns. This read
                     # `certificates`, which it has never returned — the
                     # server figures are under `server_certs` — so every
                     # entry recorded null, in a chain that cannot be
                     # rewritten. The test did not catch it because its fake
                     # build_digest returned the shape the code expected
                     # rather than the shape the real one produces.
                     'server_certs': (digest or {}).get('server_certs'),
                     'client_certs': (digest or {}).get('client_certs'),
                     'activity': (digest or {}).get('activity')},
            user='system', ip_address='local',
            error=error,
            actor={'kind': 'system', 'label': 'scheduler'},
            trigger={'cause': 'schedule'},
        )

    def send(self) -> Dict[str, Any]:
        """Build and send the weekly digest email.

        Returns:
            Dict with send result or skip reason.
        """
        config = self.notifier._get_config()

        # Digest requires notifications enabled + SMTP configured
        if not config.get('enabled', False):
            return {'skipped': 'notifications disabled'}

        smtp_cfg = config.get('channels', {}).get('smtp', {})
        if not smtp_cfg.get('enabled', False):
            return {'skipped': 'SMTP not enabled'}

        # Check digest_enabled flag (default True when SMTP is configured)
        if not config.get('digest_enabled', True):
            return {'skipped': 'digest disabled'}

        digest = self.build_digest()
        text_body = self._format_text(digest)
        html_body = self._format_html(digest)

        # Send via SMTP directly with custom HTML formatting
        try:
            host = smtp_cfg.get('host', '')
            port = smtp_cfg.get('port', 587)
            username = smtp_cfg.get('username', '')
            password = smtp_cfg.get('password', '')
            from_addr = smtp_cfg.get('from_address', username)
            to_addrs = smtp_cfg.get('to_addresses', [])

            if not host or not to_addrs:
                return {'error': 'SMTP not fully configured'}

            msg = MIMEMultipart('alternative')
            msg['Subject'] = '[CertMate] Weekly Certificate Digest'
            msg['From'] = from_addr
            msg['To'] = ', '.join(to_addrs)
            msg.attach(MIMEText(text_body, 'plain'))
            msg.attach(MIMEText(html_body, 'html'))

            use_tls = smtp_cfg.get('use_tls', True)
            server = smtplib.SMTP(host, port, timeout=10)
            try:
                if use_tls:
                    server.starttls()
                if username and password:
                    server.login(username, password)
                server.sendmail(from_addr, to_addrs, msg.as_string())
                logger.info("Weekly digest email sent successfully")
                self._record('success', digest, len(to_addrs))
                return {'success': True}
            finally:
                try:
                    server.quit()
                except (smtplib.SMTPException, OSError) as e:
                    # The mail is already sent; a failure closing the session
                    # changes nothing for the caller. Narrow, and logged, so
                    # it is not indistinguishable from a send that failed.
                    logger.debug("SMTP quit failed after sending digest: %s", e)

        except Exception as e:
            logger.error(f"Weekly digest email failed: {e}")
            # A digest that did not go out is the case an auditor cares about
            # most, so the failure is recorded as deliberately as the success.
            self._record('failed', digest, len(smtp_cfg.get('to_addresses') or []),
                         error=str(e))
            return {'error': str(e)}
