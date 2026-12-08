"""Deep TLS certificate probe — inspect the certificate served at host:port.

CertMate's existing deployment-status probe (``modules/api/resources.py``)
opens ``host:443`` and compares only a fingerprint. To build a certificate
inventory we need the *full* served certificate as structured data: subject,
SAN list, serial, SHA-256 fingerprint, validity window, issuer DN, public-key
algorithm/size, signature algorithm, and the served chain where the peer sends
one.

This module provides two independently useful pieces:

* :func:`parse_certificate` — pure, offline parsing of a DER/PEM certificate
  into the structured metadata dict (no network, fully unit-testable).
* :func:`probe_certificate` — connect to ``host:port``, read the served
  certificate with ``getpeercert(binary_form=True)``, and return the parsed
  metadata plus a classified status. It never validates PKI trust (so it can
  still describe an expired or self-signed cert), but it *derives* a clean
  validation summary (expired / not-yet-valid / self-signed / hostname match)
  from the parsed certificate instead of surfacing a bare "error".

Safety:

* An **SSRF guard** resolves the target first and refuses private, loopback,
  link-local, reserved, multicast and unspecified addresses unless the caller
  explicitly opts in (``allow_private=True`` or
  ``CERTMATE_PROBE_ALLOW_PRIVATE``). The validated IP is then pinned for the
  connection with SNI = the original hostname, so a DNS rebind between the
  guard check and the handshake cannot redirect the probe to an internal host.

  The pinning is the one part an outbound proxy takes away: through a CONNECT
  tunnel the proxy resolves the name itself and there is no address to pin.
  The guard still runs and still refuses — it decides whether the connection
  is attempted at all — and a target that resolves to a non-global address is
  never tunnelled, so the case the pinning protects stays on the direct path.
  See :func:`open_probe_transport`.
* The probe is **failure-isolated**: every connection/parse error is caught and
  reported as a status, never raised, so an inventory sweep over many hosts can
  never be stalled or aborted by one bad target.

No new dependencies: only the standard library plus ``cryptography`` (already a
CertMate dependency) and ``certifi``'s root bundle, which ``requests`` brings.
"""

import base64
import functools
import ipaddress
import logging
import os
import socket
import ssl
import urllib.parse
import urllib.request
import warnings

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import (
    dsa, ec, ed448, ed25519, mldsa, rsa,
)
from cryptography.x509.oid import ExtensionOID, NameOID

from . import revocation as revocation_mod
from .utils import utc_now_iso

logger = logging.getLogger(__name__)

# Default connect/handshake timeout. Kept short: a probe blocks one worker for
# up to this long on an unreachable host, and an inventory sweep multiplies it.
DEFAULT_PROBE_TIMEOUT_SECONDS = 5.0
_TIMEOUT_MIN = 1.0
_TIMEOUT_MAX = 30.0

# Status values returned in the ``status`` field.
STATUS_OK = 'ok'
STATUS_BLOCKED = 'blocked'          # SSRF guard refused the target
STATUS_UNREACHABLE = 'unreachable'  # DNS / connect / handshake failure

# error_class values for STATUS_UNREACHABLE (a stable, machine-readable reason).
ERR_DNS = 'dns_error'
ERR_CONNECTION = 'connection_error'
ERR_TIMEOUT = 'timeout'
ERR_TLS = 'tls_error'
ERR_NO_CERTIFICATE = 'no_certificate'
ERR_PARSE = 'parse_error'


def _probe_timeout_seconds(timeout=None):
    """Resolve the probe timeout, clamped to [1, 30] seconds.

    An explicit *timeout* wins; otherwise ``CERTMATE_PROBE_TIMEOUT_SECONDS`` is
    read, falling back to :data:`DEFAULT_PROBE_TIMEOUT_SECONDS`.
    """
    if timeout is None:
        raw = os.getenv('CERTMATE_PROBE_TIMEOUT_SECONDS', '').strip()
        if not raw:
            timeout = DEFAULT_PROBE_TIMEOUT_SECONDS
        else:
            try:
                timeout = float(raw)
            except ValueError:
                timeout = DEFAULT_PROBE_TIMEOUT_SECONDS
    try:
        timeout = float(timeout)
    except (TypeError, ValueError):
        timeout = DEFAULT_PROBE_TIMEOUT_SECONDS
    return max(_TIMEOUT_MIN, min(timeout, _TIMEOUT_MAX))


def _env_allow_private():
    """True when ``CERTMATE_PROBE_ALLOW_PRIVATE`` opts into private targets."""
    return os.getenv('CERTMATE_PROBE_ALLOW_PRIVATE', '').strip().lower() in (
        '1', 'true', 'yes', 'on',
    )


def ip_is_blocked(ip_str):
    """Return a reason string if *ip_str* is an SSRF-sensitive address, else None.

    Rejects loopback, private (RFC 1918 / ULA), link-local, reserved,
    multicast, and the unspecified address, in both IPv4 and IPv6 — including
    an IPv4-mapped IPv6 address (``::ffff:10.0.0.1``) whose embedded v4 address
    is itself sensitive.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        # Not parseable as an IP → treat as blocked; the caller only ever feeds
        # this addresses resolved from getaddrinfo, so this is defensive.
        return f'unparseable address {ip_str!r}'

    # Unwrap IPv4-mapped IPv6 so an embedded private v4 address is caught.
    mapped = getattr(ip, 'ipv4_mapped', None)
    if mapped is not None:
        ip = mapped

    checks = (
        ('loopback', ip.is_loopback),
        ('private', ip.is_private),
        ('link-local', ip.is_link_local),
        ('reserved', ip.is_reserved),
        ('multicast', ip.is_multicast),
        ('unspecified', ip.is_unspecified),
    )
    for label, hit in checks:
        if hit:
            return f'{label} address {ip}'
    # Catch-all: refuse anything not globally routable. The category checks
    # above give precise labels, but they miss ranges like RFC 6598 shared /
    # CGNAT space (100.64.0.0/10, used by carriers and Tailscale) and various
    # special-purpose blocks. A probe is meant for public endpoints; anything
    # non-global is an SSRF risk unless the operator explicitly opts in.
    if not ip.is_global:
        return f'non-global address {ip}'
    return None


def deployment_target_refusal(ip_str):
    """A reason *ip_str* is not a deployment target, or None.

    A narrower policy than :func:`ip_is_blocked`, and deliberately so. That
    one answers "is this a safe PUBLIC endpoint to probe", which is right for
    discovery and wrong here: the deployment-status probe exists to check the
    operator's OWN servers, and those are routinely `10.0.0.5`, an internal
    IIS, or loopback behind a reverse proxy. Refusing private addresses would
    not harden that feature, it would delete it.

    What is refused is what is never a server an operator deploys a
    certificate to:

    * **link-local** (169.254.0.0/16, fe80::/10) — the cloud metadata
      endpoints live here, and nothing serves TLS on them;
    * **multicast** — not an endpoint;
    * **unspecified** (0.0.0.0, ::) — means "any", not a host.

    Loopback and private addresses are allowed, because they are the point.
    The value of applying this at all is as much in the *resolution*: the
    caller connects to the address that was checked, so a name cannot resolve
    to one thing here and another at connect time.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return f'unparseable address {ip_str!r}'

    mapped = getattr(ip, 'ipv4_mapped', None)
    if mapped is not None:
        ip = mapped

    for label, hit in (('link-local', ip.is_link_local),
                       ('multicast', ip.is_multicast),
                       ('unspecified', ip.is_unspecified)):
        if hit:
            return f'{label} address {ip} is not a deployment target'
    return None


def _resolve_and_guard(host, port, allow_private):
    """Resolve *host* and enforce the SSRF guard.

    Returns ``(family, connect_ip, None)`` for the first allowed address, or
    ``(None, None, reason)`` when resolution fails or any resolved address is
    blocked (and *allow_private* is False). Blocking is conservative: if *any*
    resolved address is sensitive we refuse the whole host, so a name that
    resolves to both a public and an internal address cannot be used to reach
    the internal one.
    """
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        return None, None, f'DNS resolution failed: {e}'
    except (UnicodeError, ValueError) as e:
        return None, None, f'invalid host: {e}'

    if not infos:
        return None, None, 'no addresses resolved'

    first_allowed = None
    for family, _type, _proto, _canon, sockaddr in infos:
        ip_str = sockaddr[0]
        if not allow_private:
            reason = ip_is_blocked(ip_str)
            if reason is not None:
                return None, None, f'target refused by SSRF guard: {reason}'
        if first_allowed is None:
            first_allowed = (family, ip_str)

    family, connect_ip = first_allowed
    return family, connect_ip, None


def proxy_for(host, scheme='https'):
    """Return ``(proxy_host, proxy_port, headers)`` for reaching *host* over
    *scheme*, or None when no proxy applies.

    Honours the standard ``HTTPS_PROXY`` / ``HTTP_PROXY`` environment
    variables and the ``NO_PROXY`` bypass list, through urllib, so CertMate
    reads the same configuration as every other tool on the host.

    A raw socket ignores those variables entirely. That is why an instance
    behind an outbound proxy could not probe anything: the deployment-status
    probe was taught to tunnel (#326) but the *inventory* probe, the weak-TLS
    check and the header check each opened their own socket and could only
    ever report `unreachable`.
    """
    proxy = urllib.request.getproxies().get(scheme)
    if not proxy or urllib.request.proxy_bypass(host):
        return None
    parts = urllib.parse.urlsplit(proxy if '://' in proxy else 'http://' + proxy)
    if not parts.hostname:
        return None
    headers = {}
    if parts.username:
        raw = (f'{urllib.parse.unquote(parts.username)}:'
               f"{urllib.parse.unquote(parts.password or '')}")
        token = base64.b64encode(raw.encode()).decode()
        headers['Proxy-Authorization'] = f'Basic {token}'
    return parts.hostname, parts.port or 8080, headers


# The most a proxy's answer to CONNECT may be before it is not an answer. The
# standard library's own limit for one header line, times a generous few.
_MAX_CONNECT_ANSWER = 64 * 1024


def open_connect_tunnel(proxy_host, proxy_port, headers, host, port, timeout):
    """A socket tunnelled through an HTTP proxy to *host*:*port*, by CONNECT.

    Written out instead of ``http.client.HTTPConnection.set_tunnel`` because that
    reads the proxy's answer through a buffered reader and then hands back the
    BARE socket: whatever the far end sent in the same read as the answer is in a
    buffer nobody can reach. A client that speaks first never notices, which is
    the TLS legs. A server that speaks first does: a mail server sends its banner
    the moment it is connected, a proxy can deliver it in the same read as its
    own ``200``, and the probe then waited out its read timeout for a banner it
    had already been sent (measured on 3.12, 3.13 and 3.14).

    The answer is read one byte at a time, up to the blank line that ends it, so
    that nothing past it is consumed. A proxy's answer is a status line and a few
    headers; the cost is not measurable.

    Raises ``OSError`` for anything but a ``200`` (the stdlib's own wording,
    "Tunnel connection failed: 407 ...", so what an operator reads has not
    changed) and ``ConnectionError`` for a proxy that closes or babbles before
    answering. A timeout is raised as itself: the callers classify it apart.
    """
    target_host = host.encode('idna').decode('ascii')
    target = f'[{target_host}]:{port}' if ':' in target_host else f'{target_host}:{port}'
    request = [f'CONNECT {target} HTTP/1.1', f'Host: {target}']
    request.extend(f'{name}: {value}' for name, value in (headers or {}).items()
                   if name.lower() != 'host')
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    tunnelled = False
    try:
        sock.sendall(('\r\n'.join(request) + '\r\n\r\n').encode('latin-1'))
        answer = b''
        while not answer.endswith(b'\r\n\r\n'):
            byte = sock.recv(1)
            if not byte:
                raise ConnectionError('the proxy closed the connection before answering CONNECT')
            answer += byte
            if len(answer) > _MAX_CONNECT_ANSWER:
                raise ConnectionError('the proxy answered CONNECT with more than '
                                      f'{_MAX_CONNECT_ANSWER} bytes of headers')
        status = answer.split(b'\r\n', 1)[0].decode('latin-1').split(None, 2)
        if len(status) < 2 or not status[0].startswith('HTTP/') or not status[1].isdigit():
            raise ConnectionError(f'the proxy answered CONNECT with {answer[:80]!r}')
        if status[1] != '200':
            raise OSError(f'Tunnel connection failed: {status[1]} '
                          f'{status[2].strip() if len(status) > 2 else ""}'.rstrip())
        tunnelled = True
    finally:
        # Closed on every way out but success, not left to the collector. A
        # `finally` and a flag rather than a broad `except ... raise`: the point is
        # the close, and a handler that catches everything to re-raise it is one
        # more on the budget `tests/test_exception_budget_is_tight.py` pins.
        if not tunnelled:
            sock.close()
    return sock


def open_probe_transport(host, port, family, connect_ip, timeout):
    """Open the TCP leg to *host*:*port*. Returns ``(sock, closer, via)``.

    The caller has already resolved *host* and run it past the SSRF guard;
    this decides only *how* to reach it. The order matters:

    1. **A non-global address is dialled directly**, whatever the environment
       says. An operator who monitors ``10.0.0.5`` with ``allow_private`` has
       a target no outbound proxy can reach, and routing it through one would
       break a probe that works today. :func:`ip_is_blocked` is asked, rather
       than a second spelling of "is this public", so the two answers cannot
       drift apart.
    2. **Otherwise a proxy, if one applies**, via HTTP CONNECT: the TLS
       handshake then runs over the tunnel, so the peer certificate read at
       the other end is still the real one.
    3. **Otherwise the pinned address**, as before.

    Through a tunnel there is no address to pin — the proxy does its own
    resolution — so the rebind defence of connecting to the validated IP is
    unavailable there. The guard itself still ran, and still refused: what the
    caller resolved is what decided whether this connection happens at all.

    *via* names the proxy (``host:port``) when one was used, else None, so a
    failure can say where it was dialled from.
    """
    if ip_is_blocked(connect_ip) is None:
        proxy = proxy_for(host, 'https')
    else:
        proxy = None

    if proxy is None:
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            sock.connect((connect_ip, port))
        except (OSError, ValueError):
            # Closed here, not left to the garbage collector: a sweep over
            # many unreachable hosts would otherwise hold one descriptor per
            # failure for as long as the cycle detector takes to notice.
            sock.close()
            raise
        return sock, sock.close, None

    proxy_host, proxy_port, proxy_headers = proxy
    try:
        sock = open_connect_tunnel(proxy_host, proxy_port, proxy_headers,
                                   host, port, timeout)
    except socket.timeout:
        # Re-raised as itself: the callers classify a timeout apart from a
        # refusal, and wrapping it would relabel a slow proxy as a broken one.
        raise
    except (OSError, UnicodeError) as e:
        # The proxy is named because "connection refused" on its own sends an
        # operator looking at the wrong host.
        raise ConnectionError(f'via proxy {proxy_host}:{proxy_port}: {e}') from e
    sock.settimeout(timeout)
    return sock, sock.close, f'{proxy_host}:{proxy_port}'


def _detail(message, via):
    """A failure message that says whether it went through a proxy."""
    return f'{message} (via proxy {via})' if via else message


# ML-DSA public key classes and the names the crypto report classifies (#1587). The names are
# the ones cryptography gives the signature OIDs (RFC 9881), so a key and a signature read alike.
_ML_DSA_PUBLIC_KEYS = (
    (mldsa.MLDSA44PublicKey, 'ML-DSA-44'),
    (mldsa.MLDSA65PublicKey, 'ML-DSA-65'),
    (mldsa.MLDSA87PublicKey, 'ML-DSA-87'),
)


def _public_key_info(cert):
    """Describe the certificate's public key: {type, size, curve}.

    A key cryptography cannot read (SLH-DSA, an EC key on a curve it does not know
    such as SM2) is ``Unknown``, as a key it reads but does not name already is.
    Reading one raised UnsupportedAlgorithm, which is not a ValueError and which no
    caller caught: one such certificate in the certificates directory ended the
    inventory's startup sync, and one in a served chain made POST /api/probe
    answer 500 (#1625)."""
    try:
        pub = cert.public_key()
    except UnsupportedAlgorithm:
        return {'type': 'Unknown', 'size': None, 'curve': None}
    if isinstance(pub, rsa.RSAPublicKey):
        return {'type': 'RSA', 'size': pub.key_size, 'curve': None}
    if isinstance(pub, ec.EllipticCurvePublicKey):
        curve = pub.curve
        return {'type': 'ECDSA', 'size': curve.key_size, 'curve': curve.name}
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return {'type': 'Ed25519', 'size': 256, 'curve': None}
    if isinstance(pub, ed448.Ed448PublicKey):
        return {'type': 'Ed448', 'size': 448, 'curve': None}
    if isinstance(pub, dsa.DSAPublicKey):
        return {'type': 'DSA', 'size': pub.key_size, 'curve': None}
    for ml_dsa_class, name in _ML_DSA_PUBLIC_KEYS:
        if isinstance(pub, ml_dsa_class):
            # The parameter set is the name; an ML-DSA key has no size in bits (FIPS 204).
            return {'type': name, 'size': None, 'curve': None}
    return {'type': 'Unknown', 'size': None, 'curve': None}


def _first_cn(name):
    """Return the first Common Name value of an x509 Name, or None."""
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(attrs[0].value) if attrs else None


def _san_values(cert):
    """Return ({dns_names}, {ip_addresses}) from the SAN extension."""
    dns_names, ip_names = [], []
    try:
        ext = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        )
    except x509.ExtensionNotFound:
        return dns_names, ip_names
    dns_names = list(ext.value.get_values_for_type(x509.DNSName))
    ip_names = [str(ip) for ip in ext.value.get_values_for_type(x509.IPAddress)]
    return dns_names, ip_names


def _load_certificate(cert_bytes):
    """Load a certificate from DER or PEM bytes."""
    try:
        return x509.load_der_x509_certificate(cert_bytes)
    except ValueError:
        return x509.load_pem_x509_certificate(cert_bytes)


def _naive_utc(dt):
    """Return *dt* as a naive UTC datetime, accepting aware or naive input.

    ``cryptography`` exposes ``not_valid_before_utc`` (aware) on modern
    releases and the deprecated naive ``not_valid_before`` on older ones; this
    normalises either to a comparable naive-UTC value.
    """
    if dt.tzinfo is not None:
        return dt.astimezone(_UTC).replace(tzinfo=None)
    return dt


try:  # datetime.UTC is 3.11+; fall back for older interpreters.
    from datetime import UTC as _UTC
except ImportError:  # pragma: no cover
    from datetime import timezone as _tz
    _UTC = _tz.utc


def _cert_datetimes(cert):
    """Return (not_before, not_after) as naive-UTC datetimes."""
    before = getattr(cert, 'not_valid_before_utc', None)
    after = getattr(cert, 'not_valid_after_utc', None)
    if before is None:
        before = cert.not_valid_before
    if after is None:
        after = cert.not_valid_after
    return _naive_utc(before), _naive_utc(after)


def parse_certificate(cert_bytes, server_name=None):
    """Parse a DER/PEM certificate into structured inventory metadata.

    Pure and offline — no network. Returns a dict with two keys:

    * ``certificate``: subject/issuer (CN + full RFC 4514 DN), serial (decimal
      and hex), SHA-256 fingerprint, validity window + days-until-expiry, SAN
      DNS names and IPs, public-key ``{type, size, curve}``, and the signature
      algorithm.
    * ``validation``: ``is_expired``, ``not_yet_valid``, ``is_self_signed``,
      and ``hostname_match`` (None when *server_name* is not supplied).

    Raises ``ValueError`` if the bytes are not a parseable certificate; callers
    that probe untrusted hosts should catch it (``probe_certificate`` does).
    """
    from datetime import datetime

    cert = _load_certificate(cert_bytes)

    not_before, not_after = _cert_datetimes(cert)
    now = datetime.utcnow()
    days_until_expiry = (not_after - now).days

    dns_names, ip_names = _san_values(cert)
    fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    serial = cert.serial_number

    subject_cn = _first_cn(cert.subject)
    is_self_signed = cert.subject == cert.issuer

    certificate = {
        'subject_cn': subject_cn,
        'subject': cert.subject.rfc4514_string(),
        'issuer_cn': _first_cn(cert.issuer),
        'issuer': cert.issuer.rfc4514_string(),
        'serial_number': str(serial),
        'serial_hex': format(serial, 'x'),
        'fingerprint_sha256': fingerprint,
        'not_before': not_before.replace(microsecond=0).isoformat() + 'Z',
        'not_after': not_after.replace(microsecond=0).isoformat() + 'Z',
        'days_until_expiry': days_until_expiry,
        'san_dns': dns_names,
        'san_ip': ip_names,
        'key': _public_key_info(cert),
        'signature_algorithm': getattr(
            cert.signature_algorithm_oid, '_name', None
        ) or cert.signature_algorithm_oid.dotted_string,
    }

    validation = {
        'is_expired': now > not_after,
        'not_yet_valid': now < not_before,
        'is_self_signed': is_self_signed,
        'hostname_match': (
            _hostname_matches(server_name, subject_cn, dns_names, ip_names)
            if server_name else None
        ),
    }

    return {'certificate': certificate, 'validation': validation}


def _hostname_matches(server_name, subject_cn, dns_names, ip_names):
    """Best-effort RFC 6125 hostname check against SAN (falling back to CN).

    Supports a single leading ``*`` wildcard label. IP targets match the SAN IP
    list. Purely descriptive — it never gates the probe, only reports whether
    the served certificate names the host we asked for.
    """
    name = (server_name or '').strip().rstrip('.').lower()
    if not name:
        return None

    # Literal IP target: only a SAN IPAddress entry counts. Compare parsed
    # addresses so an expanded target matches a compressed SAN (and vice versa),
    # e.g. 2001:db8:0:0:0:0:0:1 == 2001:db8::1.
    try:
        target_ip = ipaddress.ip_address(name)
    except ValueError:
        target_ip = None
    if target_ip is not None:
        san_ips = set()
        for ip in ip_names:
            try:
                san_ips.add(ipaddress.ip_address(ip))
            except ValueError:
                continue
        return target_ip in san_ips

    candidates = list(dns_names)
    # CN is only consulted when the certificate carries no dNSName SANs, which
    # matches how modern clients treat legacy CN-only certificates.
    if not dns_names and subject_cn:
        candidates = [subject_cn]

    for candidate in candidates:
        if _match_dns_name(candidate.lower().rstrip('.'), name):
            return True
    return False


def _match_dns_name(pattern, host):
    """Match *host* against a certificate DNS *pattern* (one leftmost wildcard)."""
    if pattern == host:
        return True
    if pattern.startswith('*.'):
        suffix = pattern[1:]  # keep the leading dot: '*.a.com' -> '.a.com'
        host_first_dot = host.find('.')
        if host_first_dot < 1:
            return False
        # A wildcard covers exactly one label: the remainder must equal suffix
        # and the wildcarded label must not itself contain a dot.
        return host[host_first_dot:] == suffix
    return False


@functools.lru_cache(maxsize=1)
def _public_roots():
    """The public roots CertMate can check a chain against, or None when it has none.

    Chrome's P-256 CA rule only reaches chains to a root in the Chrome Root Store.
    CertMate holds no copy of that store; it holds Mozilla's, through certifi, which
    requests already brings. The two hold nearly the same roots, not exactly the
    same ones. Returns (fingerprints, roots by DER-encoded subject)."""
    try:
        import certifi
        with open(certifi.where(), 'rb') as bundle:
            pem = bundle.read()
    except (ImportError, OSError) as error:
        logger.warning("No public root store to check chains against: %s", error)
        return None
    # One by one, so a root this cryptography refuses (the bundle holds one with a
    # negative serial number, which it only warns about today) costs that root alone.
    roots = []
    marker = b'-----END CERTIFICATE-----'
    for block in pem.split(marker)[:-1]:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', CryptographyDeprecationWarning)
                roots.append(x509.load_pem_x509_certificate(block + marker))
        except ValueError:
            continue
    if not roots:
        logger.warning("No public root store to check chains against: certifi's bundle is empty")
        return None
    by_subject = {}
    for root in roots:
        by_subject.setdefault(root.subject.public_bytes(), []).append(root)
    return {root.fingerprint(hashes.SHA256()) for root in roots}, by_subject


def _under_public_root(cert):
    """Whether *cert* is a public root or is signed by one; None when there is no store.

    A signature is checked, not only a name, so a private CA named like a public
    root is not taken for one."""
    store = _public_roots()
    if store is None:
        return None
    fingerprints, by_subject = store
    if cert.fingerprint(hashes.SHA256()) in fingerprints:
        return True
    for root in by_subject.get(cert.issuer.public_bytes(), ()):
        try:
            cert.verify_directly_issued_by(root)
        except (ValueError, TypeError, InvalidSignature):
            continue
        return True
    return False


def _chain_entry(cert):
    """One chain element's summary: subject CN, issuer CN, SHA-256 fingerprint and key.

    The key is there for the CA certificates: Chrome blocks a chain whose CA
    certificates include an ECDSA P-256 key from 2027-03-15 (crypto_report), and
    that is a fact about the chain, not about the leaf. ``under_public_root`` says
    whether the certificate is a public root or is signed by one (None: no root
    store to check against); a chain with none of them leads to a private CA,
    which the rule does not reach."""
    return {
        'subject_cn': _first_cn(cert.subject),
        'issuer_cn': _first_cn(cert.issuer),
        'fingerprint_sha256': cert.fingerprint(hashes.SHA256()).hex(),
        'key': _public_key_info(cert),
        'under_public_root': _under_public_root(cert),
    }


def chain_ca_entries(pem_bytes, leaf_fingerprint=None):
    """The CA certificates of a PEM bundle (chain.pem or fullchain.pem), as chain entries.

    The leaf, when *leaf_fingerprint* names it, is left out; so is anything that
    does not parse. An empty list means the bundle held no CA certificate."""
    try:
        certs = x509.load_pem_x509_certificates(pem_bytes)
    except ValueError:
        return []
    entries = [_chain_entry(cert) for cert in certs]
    return [entry for entry in entries if entry['fingerprint_sha256'] != leaf_fingerprint]


def _served_chain_der(tls_sock):
    """Return the served (unverified) chain as a list of DER bytes.

    Python 3.13 made ``get_unverified_chain()`` public on the socket. 3.10 to 3.12,
    the image's 3.12 among them, have it on the socket's ``_sslobj``, returning
    certificate objects with ``public_bytes()``; that one is read when the public
    one is missing. ``[]`` when neither exists or the peer sends none.
    Best-effort, never raises.
    """
    getter = getattr(tls_sock, 'get_unverified_chain', None)
    if getter is None:
        getter = getattr(getattr(tls_sock, '_sslobj', None), 'get_unverified_chain', None)
    if getter is None or _DER_ENCODING is None:
        return []
    try:
        chain = getter() or []
    except (ssl.SSLError, OSError, ValueError):
        return []
    out = []
    for entry in chain:
        # Python 3.13+ returns DER bytes already. This read the entries as objects
        # with public_bytes(), raised AttributeError on every bytes entry, skipped
        # it, and so returned [] for every server: the served chain never showed on
        # 3.13+ and nothing said so. The private getter of 3.10 to 3.12 returns the
        # objects, which the branch below exports.
        if isinstance(entry, (bytes, bytearray)):
            out.append(bytes(entry))
            continue
        try:
            out.append(entry.public_bytes(_DER_ENCODING))
        except (ValueError, TypeError, AttributeError):
            continue
    return out


def _served_chain(chain_der):
    """Return the served (unverified) chain as a list of metadata dicts.

    *chain_der* comes from :func:`_served_chain_der`; an empty list means the
    interpreter or peer did not provide one, in which case the caller falls
    back to the leaf certificate alone. Unparseable entries are skipped.
    """
    out = []
    for der in chain_der:
        try:
            out.append(_chain_entry(x509.load_der_x509_certificate(der)))
        except (ValueError, TypeError):
            continue
    return out


# DER export of the certificate objects the private getter of 3.10 to 3.12 returns:
# their public_bytes() takes the ssl module's own encoding constant. It took
# cryptography's Encoding.DER here, which those objects refuse with a TypeError, so
# every entry was skipped and the chain read as not available.
_DER_ENCODING = getattr(getattr(ssl, '_ssl', None), 'ENCODING_DER', None)


def _blocked_result(host, port, reason):
    return {
        'host': host,
        'port': port,
        'status': STATUS_BLOCKED,
        'error': reason,
        'error_class': None,
        'connect_ip': None,
        'certificate': None,
        'validation': None,
        'chain': [],
        'chain_available': False,
        'revocation': None,
    }


def _unreachable_result(host, port, connect_ip, error_class, error):
    return {
        'host': host,
        'port': port,
        'status': STATUS_UNREACHABLE,
        'error': error,
        'error_class': error_class,
        'connect_ip': connect_ip,
        'certificate': None,
        'validation': None,
        'chain': [],
        'chain_available': False,
        'revocation': None,
    }


def probe_certificate(host, port=443, timeout=None, allow_private=None,
                      server_name=None, check_revocation=False):
    """Inspect the TLS certificate served at *host*:*port*.

    Returns a dict describing the served certificate and never raises:

    * ``status`` is one of ``ok`` / ``blocked`` / ``unreachable``.
    * On ``ok``: ``certificate`` and ``validation`` carry the parsed metadata
      (see :func:`parse_certificate`) and ``chain`` the served intermediates.
    * On ``blocked``: the SSRF guard refused the target (``error`` says why).
    * On ``unreachable``: ``error_class`` is a stable reason
      (``dns_error`` / ``connection_error`` / ``timeout`` / ``tls_error`` /
      ``no_certificate`` / ``parse_error``) and ``error`` the detail.

    PKI trust is intentionally NOT validated, so an expired or self-signed cert
    is still fully described; the ``validation`` block reports those conditions.
    *server_name* overrides the SNI / hostname-match target (defaults to *host*).

    IPv6 and any port are supported. Set *allow_private* True (or the
    ``CERTMATE_PROBE_ALLOW_PRIVATE`` env var) to probe private/loopback targets.

    With *check_revocation* the result also carries ``revocation`` — the
    verified OCSP/CRL answer from :func:`revocation.check_revocation`, fetched
    through the same SSRF guard. Without it, ``revocation`` is None: not
    checked, which is different from checked and good.
    """
    if allow_private is None:
        allow_private = _env_allow_private()
    timeout = _probe_timeout_seconds(timeout)
    sni = (server_name or host)

    family, connect_ip, reason = _resolve_and_guard(host, port, allow_private)
    if reason is not None:
        # A DNS failure is unreachable; an SSRF refusal is a distinct status.
        if reason.startswith('target refused'):
            return _blocked_result(host, port, reason)
        return _unreachable_result(host, port, None, ERR_DNS, reason)

    context = ssl.create_default_context()
    # Read the served certificate regardless of trust: the whole point is to
    # inventory whatever a host presents, including expired/self-signed certs.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    via = None
    try:
        # Connect to the validated IP with SNI = the requested name, defeating
        # a DNS rebind between the guard check and the handshake — or, where
        # an outbound proxy applies, tunnel through it and run the same
        # handshake over the tunnel.
        raw, closer, via = open_probe_transport(host, port, family, connect_ip, timeout)
        try:
            with context.wrap_socket(raw, server_hostname=sni) as tls_sock:
                cert_bytes = tls_sock.getpeercert(binary_form=True)
                chain_der = _served_chain_der(tls_sock)
        finally:
            closer()
    except socket.timeout as e:
        return _unreachable_result(host, port, connect_ip, ERR_TIMEOUT,
                                   _detail(str(e) or 'timed out', via))
    except ssl.SSLError as e:
        return _unreachable_result(host, port, connect_ip, ERR_TLS, _detail(str(e), via))
    except (ConnectionError, OSError) as e:
        return _unreachable_result(host, port, connect_ip, ERR_CONNECTION,
                                   _detail(str(e), via))
    except (ValueError, TypeError) as e:
        # An invalid SNI / server_name (empty or over-long label, embedded NUL)
        # makes wrap_socket raise ValueError/UnicodeError/TypeError — none are
        # OSError, so without this a single malformed target would escape the
        # "never raises" contract and abort a whole inventory sweep.
        return _unreachable_result(host, port, connect_ip, ERR_TLS, str(e))

    if not cert_bytes:
        return _unreachable_result(
            host, port, connect_ip, ERR_NO_CERTIFICATE, 'peer sent no certificate'
        )

    try:
        parsed = parse_certificate(cert_bytes, server_name=sni)
    except ValueError as e:
        return _unreachable_result(host, port, connect_ip, ERR_PARSE, str(e))

    # Where the interpreter has no chain getter at all (or the peer sends no
    # chain) fall back to the leaf certificate alone: the chain always names at
    # least the served cert.
    #
    # That fallback is reported, not just applied. Until the private getter of
    # 3.10 to 3.12 was read, the image (3.12) took this path on every host, and a
    # one-entry chain is exactly what a server that omits its intermediate looks
    # like. `chain_available` says which of the two it is.
    chain = _served_chain(chain_der)
    chain_available = bool(chain)
    if not chain:
        try:
            chain = [_chain_entry(_load_certificate(cert_bytes))]
        except ValueError:
            chain = []

    revocation = None
    if check_revocation:
        revocation = revocation_mod.check_revocation(
            cert_bytes, chain_der, timeout=timeout, allow_private=allow_private,
        )

    return {
        'host': host,
        'port': port,
        'status': STATUS_OK,
        'error': None,
        'error_class': None,
        'connect_ip': connect_ip,
        'certificate': parsed['certificate'],
        'validation': parsed['validation'],
        'chain': chain,
        'chain_available': chain_available,
        'revocation': revocation,
        'probed_at': utc_now_iso(),
    }
