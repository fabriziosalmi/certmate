#!/usr/bin/env python3
"""Certbot manual DNS hook for DNS alias validation.

The hook writes the DNS-01 TXT value to ``_acme-challenge.<domain_alias>``.
CertMate keeps using the requested certificate domain for the ACME order; the
user-owned CNAME from the real challenge name to this alias target is still
required.
"""

import argparse
import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


class DNSAliasError(RuntimeError):
    pass


LEXICON_PROVIDER_MAP = {
    'cloudflare': 'cloudflare',
    'route53': 'route53',
    'azure': 'azure',
    'google': 'googleclouddns',
    'powerdns': 'powerdns',
    'digitalocean': 'digitalocean',
    'linode': 'linode',
    'gandi': 'gandi',
    'ovh': 'ovh',
    'namecheap': 'namecheap',
    'arvancloud': 'arvancloud',
    'infomaniak': 'infomaniak',
    'duckdns': 'duckdns',
}


# Keys that Lexicon treats as top-level (``lexicon:<key>``) rather than
# provider-scoped (``lexicon:<provider>:<key>``). This mirrors the generic
# parameter list inside Lexicon's LegacyDictConfigSource, plus
# ``resolve_zone_name`` — a lexicon-level switch that the legacy flat-dict
# path silently misfiles under the provider namespace, defeating the Azure
# sub-delegated zone fix. See issue #243.
LEXICON_TOP_LEVEL_KEYS = frozenset({
    'domain',
    'action',
    'provider_name',
    'delegated',
    'identifier',
    'type',
    'name',
    'content',
    'ttl',
    'priority',
    'log_level',
    'output',
    'resolve_zone_name',
})


def _provider_config(config):
    return config.get('config') or config


def _require(config, *keys):
    missing = [key for key in keys if not str(config.get(key) or '').strip()]
    if missing:
        raise DNSAliasError(f"Missing DNS alias credential fields: {', '.join(missing)}")


class _RefuseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(newurl).netloc or 'another location'
        raise DNSAliasError(
            f'DNS provider API answered with a redirect ({code}) to {target[:64]}; '
            'CertMate does not follow it, so the credentials stay with the configured URL'
        )


def _json_request(method, url, headers, data=None):
    body = None
    if data is not None:
        body = json.dumps(data).encode('utf-8')
        headers = {**headers, 'Content-Type': 'application/json'}

    # Bandit B310: urllib.urlopen accepts file:// and custom schemes by
    # default. Mitigated by validating the scheme before the call — `url`
    # flows in from DNS-provider config assembled by the Lexicon adapters
    # in this module, which only emit http(s) endpoints. Failing closed
    # here keeps that contract explicit instead of relying on caller
    # discipline alone.
    if not url.startswith(('https://', 'http://')):
        raise DNSAliasError(f'DNS provider API URL must use http or https: {url[:64]}')
    # The api_url is admin-set, but never a cloud-metadata or link-local
    # address: refuse those so a mistyped or hostile provider URL cannot turn
    # this request into a pull from the instance's metadata service.
    # Certbot runs this file as a script, where it has no parent package and
    # a relative import fails (#1534); pinned_https imports only the standard
    # library, so it also loads from this file's own directory.
    try:
        from .pinned_https import UnsafeDestination, refuse_metadata_endpoint
    except ImportError:
        from pinned_https import UnsafeDestination, refuse_metadata_endpoint  # type: ignore[import-not-found,no-redef]  # script mode, see above
    try:
        refuse_metadata_endpoint(url)
    except UnsafeDestination as exc:
        raise DNSAliasError(str(exc)) from exc
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    # A redirect is not followed: urllib would send the same credential
    # headers to the new host, which the check above never saw.
    opener = urllib.request.build_opener(_RefuseRedirect)
    try:
        with opener.open(req, timeout=30) as response:  # nosec B310 - scheme validated above
            raw = response.read().decode('utf-8')
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode('utf-8', errors='replace')
        raise DNSAliasError(f'DNS provider API request failed: {exc.code} {detail}') from exc
    except urllib.error.URLError as exc:
        raise DNSAliasError(f'DNS provider API request failed: {exc.reason}') from exc


def _zone_guesses(domain):
    labels = domain.strip('.').split('.')
    for index in range(len(labels) - 1):
        yield '.'.join(labels[index:])


def _record_name(alias_domain):
    return f"_acme-challenge.{alias_domain.strip('.')}"


def _public_ip():
    try:
        # Hardcoded https URL (api.ipify.org) — Namecheap requires injecting
        # the client's public IP into API calls. Bandit B310 flagged it on
        # the assumption urllib could be tricked into file:// here, but the
        # URL is a static literal.
        with urllib.request.urlopen('https://api.ipify.org', timeout=10) as response:  # nosec B310 - hardcoded https literal
            return response.read().decode('utf-8').strip()
    except Exception as exc:
        raise DNSAliasError(
            "Namecheap alias mode requires client_ip/auth_client_ip, and CertMate "
            "could not auto-detect the public IP for the API request."
        ) from exc


def _google_service_account_value(provider_config):
    service_account = provider_config.get('service_account_key')
    _require({'service_account_key': service_account}, 'service_account_key')
    encoded = base64.b64encode(service_account.encode('utf-8')).decode('ascii')
    return f'base64::{encoded}'


# A Route53 hosted zone ID as the console shows it (Z0123456789ABCDEFGHIJ) or
# as the API returns it (/hostedzone/Z0123456789ABCDEFGHIJ). AWS caps the ID at
# 32 characters. The check is there to catch a zone NAME typed into the field,
# which AWS would only refuse at issuance, after the order was placed.
_ROUTE53_ZONE_ID = re.compile(r'(?:/hostedzone/)?([A-Za-z0-9]{1,32})')


def _route53_hosted_zone_id(provider_config):
    """The account's optional `hosted_zone_id`, without the /hostedzone/
    prefix, or None when it is not set."""
    value = str(provider_config.get('hosted_zone_id') or '').strip()
    if not value:
        return None
    match = _ROUTE53_ZONE_ID.fullmatch(value)
    if not match:
        raise DNSAliasError(
            'Route53 hosted_zone_id must be a hosted zone ID such as '
            'Z0123456789ABCDEFGHIJ, not a zone name'
        )
    return match.group(1)


def _lexicon_config(provider, alias_domain, provider_config):
    base = {
        'provider_name': LEXICON_PROVIDER_MAP[provider],
        'domain': alias_domain,
    }

    if provider == 'cloudflare':
        token = provider_config.get('api_token') or provider_config.get('token')
        _require({'api_token': token}, 'api_token')
        base['auth_token'] = token
    elif provider == 'route53':
        mode = provider_config.get('auth_mode') or 'access_keys'
        if mode not in ('access_keys', 'iam_role'):
            raise DNSAliasError('Route53 auth_mode must be access_keys or iam_role')
        if mode == 'access_keys' and not provider_config.get('assume_role_arn'):
            _require(provider_config, 'access_key_id', 'secret_access_key')
            base['auth_access_key'] = provider_config['access_key_id']
            base['auth_access_secret'] = provider_config['secret_access_key']
        # For IAM / STS, Lexicon's boto3 client reads the full credentials,
        # including the session token, from the hook subprocess environment.
        zone_id = _route53_hosted_zone_id(provider_config)
        if zone_id:
            # The operator named the hosted zone: Lexicon writes to it and
            # runs no zone lookup, neither the SOA lookup nor the
            # ListHostedZonesByName search. That covers a host whose resolver
            # does not see the public zone (split-horizon DNS) and an account
            # holding a private zone of the same name, which the name search
            # can pick instead of the public one.
            base['zone_id'] = zone_id
        else:
            # The zone comes from a live SOA lookup of the alias, as for
            # Azure below (#243). Without it Lexicon guesses the zone with
            # tldextract, which always collapses to the registered domain:
            # test.example.net.acme-val.example.com went to the hosted zone
            # example.com, not to the delegated acme-val.example.com (#1681).
            base['resolve_zone_name'] = True
    elif provider == 'azure':
        _require(provider_config, 'subscription_id', 'resource_group', 'tenant_id', 'client_id', 'client_secret')
        base.update({
            'auth_subscription_id': provider_config['subscription_id'],
            'resource_group': provider_config['resource_group'],
            'auth_tenant_id': provider_config['tenant_id'],
            'auth_client_id': provider_config['client_id'],
            'auth_client_secret': provider_config['client_secret'],
            # Resolve the actual hosted zone with dnspython (a live SOA lookup)
            # instead of Lexicon's default tldextract guess. tldextract always
            # collapses to the registered domain, so a sub-delegated validation
            # zone (e.g. acme-validation.example.com) is never matched and
            # certbot fails with "does not contain the DNS zone". See issue #243.
            'resolve_zone_name': True,
        })
    elif provider == 'google':
        _require(provider_config, 'project_id', 'service_account_key')
        base['project_id'] = provider_config['project_id']
        base['auth_service_account_info'] = _google_service_account_value(provider_config)
    elif provider == 'powerdns':
        _require(provider_config, 'api_url', 'api_key')
        base['pdns_server'] = provider_config['api_url']
        base['auth_token'] = provider_config['api_key']
        if provider_config.get('server_id'):
            base['pdns_server_id'] = provider_config['server_id']
    elif provider in {'digitalocean', 'arvancloud', 'infomaniak', 'duckdns'}:
        token = provider_config.get('api_token') or provider_config.get('api_key') or provider_config.get('token')
        _require({'api_token': token}, 'api_token')
        base['auth_token'] = token
    elif provider == 'linode':
        token = provider_config.get('api_key') or provider_config.get('api_token')
        _require({'api_key': token}, 'api_key')
        base['auth_token'] = token
    elif provider == 'gandi':
        _require(provider_config, 'api_token')
        base['auth_token'] = provider_config['api_token']
        base['api_protocol'] = 'rest'
    elif provider == 'ovh':
        _require(provider_config, 'endpoint', 'application_key', 'application_secret', 'consumer_key')
        base.update({
            'auth_entrypoint': provider_config['endpoint'],
            'auth_application_key': provider_config['application_key'],
            'auth_application_secret': provider_config['application_secret'],
            'auth_consumer_key': provider_config['consumer_key'],
        })
    elif provider == 'namecheap':
        _require(provider_config, 'username', 'api_key')
        base['auth_username'] = provider_config['username']
        base['auth_token'] = provider_config['api_key']
        base['auth_client_ip'] = (
            provider_config.get('client_ip')
            or provider_config.get('auth_client_ip')
            or _public_ip()
        )
        if provider_config.get('sandbox') is not None:
            base['auth_sandbox'] = bool(provider_config.get('sandbox'))
    else:
        raise DNSAliasError(f"Unsupported Lexicon alias provider: {provider}")

    return base


def _lexicon_change(config, validation, action):
    provider = config['provider']
    provider_config = _provider_config(config)
    alias_domain = config['domain_alias']
    record = _record_name(alias_domain)

    try:
        from lexicon.client import Client
        from lexicon.config import ConfigResolver
    except Exception as exc:
        raise DNSAliasError("dns-lexicon is required for this DNS alias provider") from exc

    # The full alias FQDN is handed to Lexicon as the domain; Lexicon resolves
    # the owning zone (via tldextract by default, or dnspython when
    # resolve_zone_name is set, see the azure and route53 branches of
    # _lexicon_config) and writes the TXT record relative to it. A Route53
    # account with a hosted_zone_id skips the zone search: Lexicon reads it as
    # route53:zone_id, a provider option.
    #
    # A ConfigResolver with explicitly nested dicts is required rather than a
    # flat dict handed to Client(): the legacy flat-dict path drops
    # resolve_zone_name into the provider namespace, where Lexicon never reads
    # it, so the dnspython zone lookup never runs and Azure sub-delegated zones
    # still fall back to tldextract. See issue #243.
    lexicon_config = _lexicon_config(provider, alias_domain, provider_config)
    top_level = {k: v for k, v in lexicon_config.items() if k in LEXICON_TOP_LEVEL_KEYS}
    provider_options = {k: v for k, v in lexicon_config.items() if k not in LEXICON_TOP_LEVEL_KEYS}
    resolver = ConfigResolver()
    resolver.with_dict(top_level)
    resolver.with_dict({lexicon_config['provider_name']: provider_options})
    with Client(resolver) as operations:
        if action == 'create':
            operations.create_record('TXT', record, validation)
        else:
            operations.delete_record(rtype='TXT', name=record, content=validation)


# Akamai's API is called from inside the certbot auth hook, which runs
# in-process on a gunicorn worker thread (1 worker / 8 threads, and SSE already
# holds one per open browser tab). `requests` has NO default timeout, so a hung
# connection holds its thread forever — enough of them and the UI is gone.
# Every other egress path in this module already sets one explicitly
# (urlopen timeout=30, ipify timeout=10, dns.query timeout=30); EdgeDNS was the
# only one that did not.
EDGEDNS_TIMEOUT = 30

# The largest slice of an Akamai error body we are willing to put in an
# exception message. That message is logged, and log sanitisation walks the
# whole string, so an unbounded remote body becomes our CPU problem.
_EDGEDNS_ERROR_SNIPPET = 500


def _edgegrid_auth(config):
    provider_config = _provider_config(config)
    _require(provider_config, 'client_token', 'client_secret', 'access_token', 'host')
    try:
        import requests
        from akamai.edgegrid import EdgeGridAuth
    except Exception as exc:
        raise DNSAliasError("edgegrid-python and requests are required for EdgeDNS alias mode") from exc

    class _TimeoutSession(requests.Session):
        """A Session that applies EDGEDNS_TIMEOUT unless a call overrides it.

        Set on the session rather than on each call on purpose: `requests` has
        no session-level timeout, so a per-call `timeout=` argument is a thing
        every future call site has to remember, and the four that existed here
        all forgot. This way forgetting is not possible.
        """

        def request(self, *args, **kwargs):
            kwargs.setdefault('timeout', EDGEDNS_TIMEOUT)
            return super().request(*args, **kwargs)

    session = _TimeoutSession()
    session.auth = EdgeGridAuth(
        client_token=provider_config['client_token'],
        client_secret=provider_config['client_secret'],
        access_token=provider_config['access_token'],
    )
    host = provider_config['host'].removeprefix('https://').rstrip('/')
    return session, f'https://{host}'


def _edgedns_zone(alias_domain, session, base_url):
    for zone_name in _zone_guesses(alias_domain):
        response = session.get(f'{base_url}/config-dns/v2/zones/{zone_name}')
        if response.status_code == 200:
            return zone_name
    guesses = list(_zone_guesses(alias_domain))
    raise DNSAliasError(f"Unable to determine EdgeDNS zone for alias '{alias_domain}' using zone names: {guesses}")


def _edgedns_fail(response):
    body = (response.text or '')[:_EDGEDNS_ERROR_SNIPPET]
    raise DNSAliasError(f'EdgeDNS API request failed: {response.status_code} {body}')


def _edgedns_change(config, validation, action):
    """Add or remove one validation value in the alias's TXT record set.

    One record set per name and type, at /zones/{zone}/names/{name}/types/TXT:
    the only path the Edge DNS API has for a single record set, and the one
    certbot-plugin-edgedns uses. This hook used to POST a bare record set to
    /zones/{zone}/recordsets (which takes {"recordsets": [...]}) and send PUT
    and DELETE to /zones/{zone}/recordsets/{name}/TXT, which does not exist.

    It adds and removes its own value rather than writing the set: a wildcard
    with its apex puts two values under one name, and certbot runs the auth
    hook for both before validating either. Writing the set kept only the
    second value, and cleanup deleted the other order's value with its own.
    """
    alias_domain = config['domain_alias']
    session, base_url = _edgegrid_auth(config)
    zone = _edgedns_zone(alias_domain, session, base_url)
    name = _record_name(alias_domain)
    url = f'{base_url}/config-dns/v2/zones/{zone}/names/{name}/types/TXT'

    current = session.get(url)
    if current.status_code == 404:
        exists, rdata = False, []
    elif current.status_code == 200:
        exists, rdata = True, list((current.json() or {}).get('rdata') or [])
    else:
        _edgedns_fail(current)

    # Edge DNS returns TXT data quoted ('"value"'); compare without the quotes.
    def held(value):
        return any(item.strip('"') == value for item in rdata)

    if action == 'create':
        if held(validation):
            return
        recordset = {'name': name, 'type': 'TXT', 'ttl': 60, 'rdata': [*rdata, validation]}
        response = session.put(url, json=recordset) if exists else session.post(url, json=recordset)
    else:
        if not held(validation):
            return
        remaining = [item for item in rdata if item.strip('"') != validation]
        if remaining:
            response = session.put(url, json={'name': name, 'type': 'TXT', 'ttl': 60, 'rdata': remaining})
        else:
            response = session.delete(url)
            if response.status_code == 404:
                return

    if response.status_code >= 400:
        _edgedns_fail(response)


def _acme_dns_change(config, validation, action):
    if action == 'delete':
        return
    provider_config = _provider_config(config)
    _require(provider_config, 'api_url', 'username', 'password', 'subdomain')
    alias_domain = config['domain_alias'].rstrip('.')
    subdomain = provider_config['subdomain'].rstrip('.')
    if alias_domain != subdomain:
        raise DNSAliasError(
            f"ACME-DNS alias domain must match configured subdomain '{subdomain}'"
        )
    _json_request(
        'POST',
        f"{provider_config['api_url'].rstrip('/')}/update",
        {
            'X-Api-User': provider_config['username'],
            'X-Api-Key': provider_config['password'],
        },
        {
            'subdomain': subdomain,
            'txt': validation,
        },
    )


def _rfc2136_keyalgorithm(algorithm):
    """Map a CertMate TSIG algorithm string (e.g. 'HMAC-SHA512') to the
    dnspython algorithm name. Defaults to HMAC-SHA512 to match the normal
    rfc2136 issuance path."""
    import dns.tsig
    name = (algorithm or 'HMAC-SHA512').strip().upper().replace('-', '_')
    algo = getattr(dns.tsig, name, None)
    if algo is None:
        raise DNSAliasError(
            f"Unsupported rfc2136 TSIG algorithm: {algorithm!r}. Use one of "
            "HMAC-MD5, HMAC-SHA1, HMAC-SHA224, HMAC-SHA256, HMAC-SHA384, HMAC-SHA512."
        )
    return algo


def _rfc2136_server(nameserver):
    """Split a 'host' or 'host:port' nameserver into (host, port). IPv6 in
    brackets ('[::1]:5353') is honoured; default port is 53."""
    import dns.name  # noqa: F401  (ensures dnspython present for clear errors)
    server = (nameserver or '').strip()
    if server.startswith('[') and ']' in server:  # [ipv6](:port)?
        host, _, rest = server[1:].partition(']')
        port = rest.lstrip(':')
        return host, int(port) if port.isdigit() else 53
    # Only treat a single trailing ':NNN' as a port, never an IPv6 address.
    if server.count(':') == 1:
        host, _, port = server.partition(':')
        if port.isdigit():
            return host, int(port)
    return server, 53


def _rfc2136_find_zone(record_fqdn, host, port, timeout):
    """Find the zone apex hosting *record_fqdn* by walking parent labels and
    asking the authoritative server for the SOA. dnspython's dynamic UPDATE is
    addressed to the zone, not the record FQDN."""
    import dns.exception
    import dns.name
    import dns.message
    import dns.query
    import dns.rdatatype
    import dns.flags

    candidate = dns.name.from_text(record_fqdn)
    while True:
        query = dns.message.make_query(candidate, dns.rdatatype.SOA)
        try:
            resp = dns.query.udp(query, host, port=port, timeout=timeout)
            if resp.flags & dns.flags.TC:
                resp = dns.query.tcp(query, host, port=port, timeout=timeout)
        except (dns.exception.DNSException, OSError):
            # Retry over TCP, which is what a resolver does when UDP is
            # blocked, truncated or unanswered. dnspython raises DNSException
            # for a protocol fault and OSError (socket.timeout among them) for
            # a transport one; anything else is a programming error here and
            # must not be turned into a second query.
            resp = dns.query.tcp(query, host, port=port, timeout=timeout)
        for section in (resp.answer, resp.authority):
            for rrset in section:
                if rrset.rdtype == dns.rdatatype.SOA:
                    return rrset.name  # zone apex
        # Stop once we reach a TLD-level name (labels = ['tld', '']).
        if len(candidate.labels) <= 2:
            break
        candidate = candidate.parent()
    raise DNSAliasError(
        f"Could not determine the rfc2136 zone for '{record_fqdn}'. Verify the "
        "nameserver is authoritative for the alias zone."
    )


def _rfc2136_change(config, validation, action):
    provider_config = _provider_config(config)
    _require(provider_config, 'nameserver', 'tsig_key', 'tsig_secret')
    try:
        import dns.name
        import dns.query
        import dns.rcode
        import dns.tsigkeyring
        import dns.update
    except Exception as exc:
        raise DNSAliasError("dnspython is required for rfc2136 alias mode") from exc

    record = _record_name(config['domain_alias'])
    host, port = _rfc2136_server(provider_config['nameserver'])
    keyalgorithm = _rfc2136_keyalgorithm(provider_config.get('tsig_algorithm'))
    try:
        keyring = dns.tsigkeyring.from_text(
            {provider_config['tsig_key']: provider_config['tsig_secret']}
        )
    except Exception as exc:
        raise DNSAliasError(f"Invalid rfc2136 TSIG key/secret: {exc}") from exc

    timeout = 30
    zone = _rfc2136_find_zone(record, host, port, timeout)
    rel_name = dns.name.from_text(record).relativize(zone)

    update = dns.update.Update(zone, keyring=keyring, keyalgorithm=keyalgorithm)
    if action == 'create':
        update.add(rel_name, 60, 'TXT', validation)
    else:
        update.delete(rel_name, 'TXT', validation)

    try:
        response = dns.query.tcp(update, host, port=port, timeout=timeout)
    except Exception as exc:
        raise DNSAliasError(f"rfc2136 TSIG update to {host}:{port} failed: {exc}") from exc

    rcode = response.rcode()
    if rcode != dns.rcode.NOERROR:
        # NXRRSET on a delete just means the record was already gone — benign.
        if action == 'delete' and rcode == dns.rcode.NXRRSET:
            return
        raise DNSAliasError(
            f"rfc2136 TSIG update rejected by {host}:{port}: "
            f"{dns.rcode.to_text(rcode)}"
        )


def _change_txt(config, action):
    validation = os.environ.get('CERTBOT_VALIDATION')
    if not validation:
        if action == 'delete':
            return
        raise DNSAliasError('CERTBOT_VALIDATION is not set')

    provider = config['provider']
    if provider in LEXICON_PROVIDER_MAP:
        _lexicon_change(config, validation, action)
    elif provider == 'edgedns':
        _edgedns_change(config, validation, action)
    elif provider == 'acme-dns':
        _acme_dns_change(config, validation, action)
    elif provider == 'rfc2136':
        _rfc2136_change(config, validation, action)
    else:
        raise DNSAliasError(f"Unsupported DNS alias provider: {provider}")

    if action == 'create':
        propagation_seconds = int(config.get('propagation_seconds') or 0)
        if propagation_seconds > 0:
            time.sleep(propagation_seconds)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', required=True)
    parser.add_argument('--action', choices=['auth', 'cleanup'], required=True)
    args = parser.parse_args()

    with open(args.config, encoding='utf-8') as f:
        config = json.load(f)

    try:
        if args.action == 'auth':
            _change_txt(config, 'create')
        else:
            try:
                _change_txt(config, 'delete')
            except Exception as exc:
                print(f'DNS alias cleanup failed: {exc}', file=sys.stderr)
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
