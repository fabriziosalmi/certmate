#!/usr/bin/env bash
# ACME interoperability run for CertMate's ACME server (#476).
#
# Builds CertMate from this checkout, puts nginx in front of it with a
# throwaway TLS certificate (RFC 8555 section 6.1 wants HTTPS; BEHIND_PROXY
# keeps the scheme), turns ACME on and issues an EAB key through the admin
# API, as an operator would. Then each client, in a container of its own on
# the same Docker network under its own name, registers with the EAB key,
# answers http-01 with its standalone server and gets a certificate. What
# docs/acme-server.md says of each client is checked here, and any check
# failing fails the run:
#
# - the leaf chains to /acme/root;
# - asked to renew at once, the client waits: lego until a third of the
#   lifetime is left, its own rule; acme.sh for a moment inside the renewal
#   window the server gave it, which is two thirds to five sixths of the
#   lifetime;
# - once CertMate's admin revokes the certificate, the client's next run
#   replaces it, and the CRL lists the revoked one;
# - the client revokes the new one itself, and the CRL lists it.
#
# And each client orders a certificate for its own IPv4 address (RFC 8738,
# #1338), from a container at a fixed address on the network: the leaf names
# that address as an iPAddress and nothing else, has an empty subject and a
# critical SAN, chains to /acme/root, and the client revokes it into the CRL.
#
# And each client proves a name, and its own address, with tls-alpn-01 (RFC
# 8737, #1339): lego with --tls, acme.sh with --alpn, each listening on port 443
# alone, so http-01 could not have passed; the server's own record must show
# tls-alpn-01 as the challenge that validated the identifier, and the leaf must
# name the identifier alone.
#
# With ACME_CA_KEY_ALGORITHM set (ml-dsa-65, say), the server is started with
# CERTMATE_ACME_CA_KEY_ALGORITHM, so its root is made with that key (#1586), and
# the root must have it. The pq_csr step then sends CSRs of its own, each from a
# client container under its own name, answering http-01 itself:
#
# - lego with an RSA key, and with an ECDSA key, gets its certificate, which
#   OpenSSL verifies against the root;
# - certbot (the one in CertMate's image) with an ML-DSA-65 key gets one with
#   that key, which OpenSSL verifies against the root;
# - lego with an ML-DSA-65 key: the server issues, and lego 5.5.2 cannot read
#   what it gets ("unsupported key type") and saves nothing. This check fails
#   the day a lego release reads it, which is when docs/acme-server.md has to
#   say so;
# - acme.sh with an ML-DSA-65 key refuses the CSR itself ("Cannot read key
#   length from CSR"), before it asks the server for anything; the same rule
#   applies to it.
#
# The clients are pinned by digest, so a run measures this server against
# the same lego and acme.sh each time: moving a digest is how a new client
# release is measured. Each step also reports how many /acme/ requests it
# made, read from the front's access log: what the rate limit on /acme/ has
# to leave room for.
#
# Needs Docker, the images pinned below, and nothing on the host but bash.
# Usage: [ACME_CA_KEY_ALGORITHM=ml-dsa-65] tests/interop/run.sh \
#            [lego|acmesh|lego_ip|acmesh_ip|lego_tls|lego_tls_ip|acmesh_tls|acmesh_tls_ip|pq_csr ...]
#        (default: all of them but pq_csr)
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
WORK=${INTEROP_WORK:-$(mktemp -d "${TMPDIR:-/tmp}/certmate-interop.XXXXXX")}
NET=certmate-interop
# A fixed subnet, so a client can order a certificate for an address it is known to have.
SUBNET=10.213.81.0/24
LEGO_IP=10.213.81.20
ACMESH_IP=10.213.81.21
LEGO_TLS_IP=10.213.81.22
ACMESH_TLS_IP=10.213.81.23
DIRECTORY=https://acme.lab.internal/acme/directory
CLIENTS=${*:-lego acmesh lego_ip acmesh_ip lego_tls lego_tls_ip acmesh_tls acmesh_tls_ip}

# Pinned by digest: lego 5.5.2 and acme.sh 3.1.5, the releases this was measured with.
LEGO_IMAGE=goacme/lego@sha256:1944e8c36055beec47c7de6f15202b41128be75eea0ffa257f0c14d93c5155fd
ACMESH_IMAGE=neilpang/acme.sh@sha256:05a6a9e0276e148b3671c9f599bab098559a2d2a09e5811d44db9fe1da87d416
NGINX_IMAGE=nginx@sha256:892bb2152464f0c5d8972593a5f5afaf8054552580b699d95f8ff4af08c2d33d

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }
result() { printf 'RESULT %s\n' "$*" | tee -a "$WORK/results.txt"; }

stop() {
    docker rm -f certmate-interop acme-front >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
}
trap stop EXIT
stop
mkdir -p "$WORK/certs" "$WORK/lego" "$WORK/acmesh" "$WORK/lego-ip" "$WORK/acmesh-ip" \
    "$WORK/lego-tls" "$WORK/lego-tls-ip" "$WORK/acmesh-tls" "$WORK/acmesh-tls-ip" \
    "$WORK/pq" "$WORK/pq/lego-rsa" "$WORK/pq/lego-ecdsa" "$WORK/pq/lego-mldsa" "$WORK/pq/certbot-mldsa" "$WORK/pq/acmesh-mldsa"
: > "$WORK/results.txt"
docker network create --subnet "$SUBNET" "$NET" >/dev/null

log "building CertMate from $REPO"
docker build -q -t certmate:interop "$REPO" >/dev/null

# As root: on Linux the image's own user cannot write $WORK, which belongs to
# whoever runs this, and lego and acme.sh write their files as root, in
# directories the host user may not read. Every file the containers wrote is
# found and read through this, not by the host shell.
py() { docker run --rm -i --user 0:0 -v "$WORK:/w" --entrypoint /opt/venv/bin/python certmate:interop - "$@"; }

found() {  # $1 directory inside $WORK, $2 file name: its path inside $WORK
    py "$1" "$2" <<'PY'
import pathlib, sys
matches = sorted(pathlib.Path('/w', sys.argv[1]).rglob(sys.argv[2]))
assert matches, f'no {sys.argv[2]} under {sys.argv[1]}'
print(matches[0].relative_to('/w'))
PY
}

log "a throwaway TLS certificate for the front"
py <<'PY'
import datetime
import os
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
key = ec.generate_private_key(ec.SECP256R1())
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'acme.lab.internal')])
now = datetime.datetime.now(datetime.UTC)
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName('acme.lab.internal')]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256()))
open('/w/certs/front.pem', 'wb').write(cert.public_bytes(serialization.Encoding.PEM))
open('/w/certs/front.key', 'wb').write(key.private_bytes(serialization.Encoding.PEM,
                                                         serialization.PrivateFormat.PKCS8,
                                                         serialization.NoEncryption()))
os.chmod('/w/certs/front.key', 0o644)
PY

TOKEN=$(py <<'PY'
import secrets
print(secrets.token_urlsafe(32))
PY
)
docker run -d --name certmate-interop --network "$NET" \
    -e API_BEARER_TOKEN="$TOKEN" -e BEHIND_PROXY=true \
    -e CERTMATE_ACME_CA_KEY_ALGORITHM="${ACME_CA_KEY_ALGORITHM:-}" certmate:interop >/dev/null
docker run -d --name acme-front --network "$NET" --network-alias acme.lab.internal \
    -v "$HERE/front.conf:/etc/nginx/nginx.conf:ro" -v "$WORK/certs:/certs:ro" "$NGINX_IMAGE" >/dev/null

for _ in $(seq 1 90); do
    docker exec certmate-interop curl -sf http://localhost:8000/health >/dev/null 2>&1 && break
    sleep 2
done
docker exec certmate-interop curl -sf http://localhost:8000/health >/dev/null

api() {
    local args=(-sf -X "$1" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json')
    [ -n "${3:-}" ] && args+=(--data "$3")
    docker exec certmate-interop curl "${args[@]}" "http://localhost:8000$2"
}
public() {  # an /acme/ resource as the front would hand it over: https, by name
    docker exec certmate-interop curl -sf -H 'X-Forwarded-Proto: https' \
        -H 'X-Forwarded-Host: acme.lab.internal' "http://localhost:8000$1"
}

log "turning ACME on and issuing an EAB key through the admin API"
# ACME_VALIDITY_DAYS: the certificates' validity, to measure the clients' renewal against another one.
api PATCH /api/acme/server "{\"enabled\": true${ACME_VALIDITY_DAYS:+, \"validity_days\": $ACME_VALIDITY_DAYS}}" >/dev/null
api POST /api/acme/eab-keys "{\"kid\": \"interop\", \"allowed_identifiers\": [\"*.lab.internal\", \"$SUBNET\"], \"note\": \"interop run\"}" \
    > "$WORK/eab.json"
KID=$(py <<'PY'
import json
print(json.load(open('/w/eab.json'))['kid'])
PY
)
HMAC=$(py <<'PY'
import json
print(json.load(open('/w/eab.json'))['hmac_key'])
PY
)
public /acme/root > "$WORK/root.pem"

# Every check goes through this. A check written as `result "$(check ...)"`
# could not fail the run: bash ignores the status of a command substitution
# inside another command's arguments, so a leaf that did not chain to the root
# or a revocation missing from the CRL printed an empty line and the run went
# on. The assignment is what carries the failure.
check() {  # the command prints one line for the results; its failure stops the run
    local line
    line=$("$@")
    result "$line"
}

tolerated() {  # a step whose own exit status says nothing; the checks after it do
    "$@" || true
}

check_leaf() {  # $1 client, $2 leaf inside $WORK
    py "$1" "$2" <<'PY'
import sys
from cryptography import x509
client, leaf_path = sys.argv[1], sys.argv[2].lstrip('/')
root = x509.load_pem_x509_certificate(open('/w/root.pem', 'rb').read())
leaf = x509.load_pem_x509_certificates(open('/w/' + leaf_path, 'rb').read())[0]
leaf.verify_directly_issued_by(root)
days = (leaf.not_valid_after_utc - leaf.not_valid_before_utc).total_seconds() / 86400
names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
print(f'{client} issued: chains to the ACME root, names={names}, lifetime={days:.3f} days, serial={leaf.serial_number:x}')
PY
}

check_ip_leaf() {  # $1 client, $2 leaf inside $WORK, $3 the address it was ordered for
    py "$1" "$2" "$3" <<'PY'
import ipaddress, sys
from cryptography import x509
client, leaf_path, address = sys.argv[1], sys.argv[2].lstrip('/'), sys.argv[3]
root = x509.load_pem_x509_certificate(open('/w/root.pem', 'rb').read())
leaf = x509.load_pem_x509_certificates(open('/w/' + leaf_path, 'rb').read())[0]
leaf.verify_directly_issued_by(root)
san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
addresses = san.value.get_values_for_type(x509.IPAddress)
assert addresses == [ipaddress.ip_address(address)], f'{client}: the leaf names {addresses}, not {address}'
assert san.value.get_values_for_type(x509.DNSName) == [], f'{client}: the leaf names DNS names too'
assert list(leaf.subject) == [] and san.critical, f'{client}: subject {leaf.subject}, SAN critical={san.critical}'
print(f'{client} issued for {address}: chains to the ACME root, iPAddress only, empty subject, '
      f'critical SAN, serial={leaf.serial_number:x}')
PY
}

check_name_leaf() {  # $1 client, $2 leaf inside $WORK, $3 the name it was ordered for
    py "$1" "$2" "$3" <<'PY'
import sys
from cryptography import x509
client, leaf_path, name = sys.argv[1], sys.argv[2].lstrip('/'), sys.argv[3]
root = x509.load_pem_x509_certificate(open('/w/root.pem', 'rb').read())
leaf = x509.load_pem_x509_certificates(open('/w/' + leaf_path, 'rb').read())[0]
leaf.verify_directly_issued_by(root)
names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
assert names == [name], f'{client}: the leaf names {names}, not {name}'
print(f'{client} issued for {name}: chains to the ACME root, serial={leaf.serial_number:x}')
PY
}

validated_by() {  # $1 client, $2 identifier, $3 challenge type: the one CertMate's ACME store shows valid for it
    docker exec -i certmate-interop /opt/venv/bin/python - "$@" <<'PY'
import json, sqlite3, sys
client, identifier, expected = sys.argv[1:]
con = sqlite3.connect('/app/data/acme/acme.db')
rows = con.execute('SELECT a.identifier, c.type FROM challenges c JOIN authorizations a ON c.authz_id = a.id '
                   "WHERE c.status = 'valid'").fetchall()
kinds = sorted({kind for ident, kind in rows if json.loads(ident)['value'] == identifier})
assert kinds == [expected], f'{client}: {identifier} was validated by {kinds}, not {expected}'
print(f'{client}: {identifier} validated by {expected}, by the ACME store')
PY
}

in_crl() {  # $1 client, $2 leaf inside $WORK
    public /acme/crl > "$WORK/crl.der"
    py "$1" "$2" <<'PY'
import sys
from cryptography import x509
client, leaf_path = sys.argv[1], sys.argv[2].lstrip('/')
root = x509.load_pem_x509_certificate(open('/w/root.pem', 'rb').read())
crl = x509.load_der_x509_crl(open('/w/crl.der', 'rb').read())
leaf = x509.load_pem_x509_certificates(open('/w/' + leaf_path, 'rb').read())[0]
assert crl.is_signature_valid(root.public_key()), 'the CRL is not signed by the ACME root'
entry = crl.get_revoked_certificate_by_serial_number(leaf.serial_number)
assert entry is not None, f'{client}: {leaf.serial_number:x} is revoked and not in the signed CRL'
print(f'{client} revoked: {leaf.serial_number:x} in the signed CRL')
PY
}

keep() {  # $1 a file inside $WORK, $2 a name to keep a copy under: the clients overwrite or move theirs
    py "$1" "$2" <<'PY'
import shutil, sys
shutil.copy('/w/' + sys.argv[1].lstrip('/'), '/w/' + sys.argv[2])
PY
}

admin_revokes() {  # $1 a leaf inside $WORK: revoked through CertMate's API, as from the ACME view
    api GET /api/acme/certificates > "$WORK/certificates.json"
    local id
    id=$(py "$1" <<'PY'
import json, sys
from cryptography import x509
serial = format(x509.load_pem_x509_certificates(open('/w/' + sys.argv[1].lstrip('/'), 'rb').read())[0].serial_number, 'x')
print(next(c['id'] for c in json.load(open('/w/certificates.json'))['certificates'] if c['serial'] == serial))
PY
)
    api POST "/api/acme/certificates/$id/revoke" '{"reason": 4}' >/dev/null
}

renewal() {  # $1 client, $2 renewed|kept, $3 the leaf it had, $4 the leaf it has now
    py "$@" <<'PY'
import sys
from cryptography import x509
client, expected, before, after = sys.argv[1:]
load = lambda p: x509.load_pem_x509_certificates(open('/w/' + p.lstrip('/'), 'rb').read())[0].serial_number
old, new = load(before), load(after)
if expected == 'renewed':
    assert new != old, f'{client} kept {old:x}, which it was expected to replace'
    print(f'{client} replaced it: {old:x} -> {new:x}')
else:
    assert new == old, f'{client} replaced {old:x} with {new:x}, where it was expected to wait'
    print(f'{client} kept it: {old:x}')
PY
}

when_check() {  # $1 client, $2 the moment it chose (RFC 3339), $3 its leaf, [$4 the window it was given]
    # Without a window: the client's own rule, a third of the lifetime left.
    # With one: that window is the one documented (two thirds to five sixths
    # of the lifetime), and the moment is inside it.
    py "$@" <<'PY'
import sys
from datetime import datetime, timedelta
from cryptography import x509
client, chosen, leaf_path = sys.argv[1:4]
parse = lambda s: datetime.fromisoformat(s.replace('Z', '+00:00'))
leaf = x509.load_pem_x509_certificates(open('/w/' + leaf_path.lstrip('/'), 'rb').read())[0]
born = leaf.not_valid_before_utc
life = leaf.not_valid_after_utc - born
day = lambda moment: (moment - born).total_seconds() / 86400
at = parse(chosen)
if len(sys.argv) == 4:
    rule = born + life * 2 / 3
    assert abs(at - rule) < timedelta(minutes=2), f'{client} renews on day {day(at):.2f}, not with a third of the lifetime left'
    print(f'{client} renews on day {day(at):.1f} of {day(leaf.not_valid_after_utc):.1f}: a third of the lifetime left')
else:
    start, end = (parse(s) for s in sys.argv[4].split())
    for got, share in ((start, 2 / 3), (end, 5 / 6)):
        assert abs(got - (born + life * share)) < timedelta(minutes=1), f'the window given to {client} is days {day(start):.2f} to {day(end):.2f}'
    assert start <= at <= end, f'{client} renews on day {day(at):.2f}, outside the window it was given'
    print(f'{client} renews on day {day(at):.1f} of {day(leaf.not_valid_after_utc):.1f}, '
          f'inside the window it was given, days {day(start):.1f} to {day(end):.1f}')
PY
}

acmesh_window() {  # acme.sh's own log: the window the server gave it, "<start> <end>"
    py "$1" <<'PY'
import re, sys
m = re.search(r'ARI suggestedWindow: (\S+) to (\S+)', open('/w/' + sys.argv[1]).read())
assert m, 'acme.sh did not read a renewal window'
print(m.group(1), m.group(2))
PY
}

lego_chose() {  # lego's own log: the moment its skip message says it will renew
    py "$1" <<'PY'
import re, sys
from datetime import datetime, timedelta
log = open('/w/' + sys.argv[1]).read()
m = re.search(r'time=(\S+) .*Skip renewal: .*can be performed in ([0-9a-zµ.]+?)\.', log)
assert m, 'lego did not say it skipped the renewal: ' + log[-300:]
units = {'d': 86400, 'h': 3600, 'm': 60, 's': 1, 'ms': 1e-3, 'µs': 1e-6, 'us': 1e-6, 'ns': 1e-9}
wait = sum(float(n) * units[u] for n, u in re.findall(r'([0-9.]+)(ms|µs|us|ns|d|h|m|s)', m.group(2)))
at = datetime.fromisoformat(m.group(1).replace('Z', '+00:00')) + timedelta(seconds=wait)
print(at.strftime('%Y-%m-%dT%H:%M:%SZ'))
PY
}

acmesh_chose() {  # acme.sh --info: the renewal time it scheduled
    py "$1" <<'PY'
import re, sys
m = re.search(r'Le_NextRenewTimeStr=(\S+)', open('/w/' + sys.argv[1]).read())
assert m, 'acme.sh --info shows no Le_NextRenewTimeStr'
print(m.group(1))
PY
}

acme_requests() {  # /acme/ requests the front has served so far; the public helper goes around it
    docker logs acme-front 2>/dev/null | grep -c '"[A-Z]* /acme/' || true
}

counted() {  # $1 label, $2 log file, then the command; reports the /acme/ requests it made
    local label=$1 output=$2 before after
    shift 2
    before=$(acme_requests)
    "$@" > "$output" 2>&1
    after=$(acme_requests)
    result "$label: $((after - before)) ACME requests"
}

run_lego() {
    lego() {
        docker run --rm --network "$NET" --network-alias lego.lab.internal \
            -e LEGO_CA_CERTIFICATES=/certs/front.pem -v "$WORK/certs:/certs:ro" -v "$WORK/lego:/data" \
            "$LEGO_IMAGE" "$@"
    }
    local common=(--server "$DIRECTORY" --path /data --log.format text)
    local order=(--eab --eab.kid "$KID" --eab.hmac "$HMAC" --email ops@lab.internal --accept-tos
                 --domains lego.lab.internal --http --no-random-sleep)
    log "lego: register with EAB and issue for lego.lab.internal over http-01"
    counted "lego register and issue" "$WORK/lego-issue.log" lego run "${common[@]}" "${order[@]}"
    local leaf at
    leaf=$(found lego lego.lab.internal.crt)
    check check_leaf lego "$leaf"
    keep "$leaf" lego-first.pem
    log "lego: asked to renew at once"
    counted "lego renewal check" "$WORK/lego-renew.log" lego run "${common[@]}" "${order[@]}"
    check renewal lego kept lego-first.pem "$leaf"
    at=$(lego_chose lego-renew.log)
    check when_check lego "$at" lego-first.pem
    log "lego: CertMate's admin revokes it, then lego's next run"
    admin_revokes lego-first.pem
    counted "lego run after an admin revoked it" "$WORK/lego-after-revocation.log" \
        lego run "${common[@]}" "${order[@]}"
    check renewal lego renewed lego-first.pem "$leaf"
    check check_leaf lego "$leaf"
    check in_crl lego lego-first.pem
    log "lego: revoke"
    counted "lego revoke" "$WORK/lego-revoke.log" \
        lego certificates revoke "${common[@]}" --email ops@lab.internal --cert.name lego.lab.internal --keep
    check in_crl lego "$leaf"
}

run_acmesh() {
    acmesh() {
        docker run --rm --network "$NET" --network-alias acmesh.lab.internal \
            -v "$WORK/certs:/certs:ro" -v "$WORK/acmesh:/acme.sh" "$ACMESH_IMAGE" "$@"
    }
    log "acme.sh: register with EAB"
    counted "acme.sh register" "$WORK/acmesh-register.log" \
        acmesh --register-account --server "$DIRECTORY" --ca-bundle /certs/front.pem \
        --eab-kid "$KID" --eab-hmac-key "$HMAC" -m ops@lab.internal
    log "acme.sh: issue for acmesh.lab.internal over http-01, standalone"
    # ACMESH_DAYS: acme.sh's --days, to measure a rule other than the server's window. It
    # replaces the window, so the run stops after reporting the schedule it gives.
    counted "acme.sh issue" "$WORK/acmesh-issue.log" \
        acmesh --issue --standalone -d acmesh.lab.internal --server "$DIRECTORY" \
        --ca-bundle /certs/front.pem ${ACMESH_DAYS:+--days "$ACMESH_DAYS"}
    local leaf at window
    leaf=$(found acmesh acmesh.lab.internal.cer)
    check check_leaf acmesh "$leaf"
    # acme.sh moves a revoked certificate's files aside: keep each leaf to look it up later.
    keep "$leaf" acmesh-first.pem
    acmesh --info -d acmesh.lab.internal > "$WORK/acmesh-info.log" 2>&1 || true
    at=$(acmesh_chose acmesh-info.log)
    if [ -n "${ACMESH_DAYS:-}" ]; then
        result "acme.sh, given --days $ACMESH_DAYS, renews at $at"
        return
    fi
    window=$(acmesh_window acmesh-issue.log)
    check when_check acme.sh "$at" acmesh-first.pem "$window"
    log "acme.sh: the cron run, at once"
    counted "acme.sh cron, at once" "$WORK/acmesh-cron.log" tolerated acmesh --cron
    check renewal acme.sh kept acmesh-first.pem "$leaf"
    log "acme.sh: CertMate's admin revokes it, then acme.sh's next cron run"
    admin_revokes acmesh-first.pem
    counted "acme.sh cron after an admin revoked it" "$WORK/acmesh-cron-after-revocation.log" \
        tolerated acmesh --cron
    check renewal acme.sh renewed acmesh-first.pem "$leaf"
    check check_leaf acmesh "$leaf"
    check in_crl acmesh acmesh-first.pem
    keep "$leaf" acmesh-renewed.pem
    log "acme.sh: revoke"
    counted "acme.sh revoke" "$WORK/acmesh-revoke.log" \
        acmesh --revoke -d acmesh.lab.internal --server "$DIRECTORY" --ca-bundle /certs/front.pem
    check in_crl acmesh acmesh-renewed.pem
}

run_lego_ip() {
    lego_ip() {
        docker run --rm --network "$NET" --ip "$LEGO_IP" \
            -e LEGO_CA_CERTIFICATES=/certs/front.pem -v "$WORK/certs:/certs:ro" -v "$WORK/lego-ip:/data" \
            "$LEGO_IMAGE" "$@"
    }
    local common=(--server "$DIRECTORY" --path /data --log.format text)
    log "lego: register with EAB and issue for its address $LEGO_IP over http-01"
    counted "lego register and issue for an address" "$WORK/lego-ip-issue.log" lego_ip run "${common[@]}" \
        --eab --eab.kid "$KID" --eab.hmac "$HMAC" --email ops@lab.internal --accept-tos \
        --domains "$LEGO_IP" --http --no-random-sleep
    local leaf
    leaf=$(found lego-ip "$LEGO_IP.crt")
    check check_ip_leaf lego "$leaf" "$LEGO_IP"
    keep "$leaf" lego-ip.pem
    log "lego: revoke the address's certificate"
    counted "lego revoke an address's certificate" "$WORK/lego-ip-revoke.log" \
        lego_ip certificates revoke "${common[@]}" --email ops@lab.internal --cert.name "$LEGO_IP" --keep
    check in_crl lego lego-ip.pem
}

run_acmesh_ip() {
    acmesh_ip() {
        docker run --rm --network "$NET" --ip "$ACMESH_IP" \
            -v "$WORK/certs:/certs:ro" -v "$WORK/acmesh-ip:/acme.sh" "$ACMESH_IMAGE" "$@"
    }
    log "acme.sh: register with EAB"
    counted "acme.sh register (address)" "$WORK/acmesh-ip-register.log" \
        acmesh_ip --register-account --server "$DIRECTORY" --ca-bundle /certs/front.pem \
        --eab-kid "$KID" --eab-hmac-key "$HMAC" -m ops@lab.internal
    log "acme.sh: issue for its address $ACMESH_IP over http-01, standalone"
    counted "acme.sh issue for an address" "$WORK/acmesh-ip-issue.log" \
        acmesh_ip --issue --standalone -d "$ACMESH_IP" --server "$DIRECTORY" --ca-bundle /certs/front.pem
    local leaf
    leaf=$(found acmesh-ip "$ACMESH_IP.cer")
    check check_ip_leaf acme.sh "$leaf" "$ACMESH_IP"
    keep "$leaf" acmesh-ip.pem
    log "acme.sh: revoke the address's certificate"
    counted "acme.sh revoke an address's certificate" "$WORK/acmesh-ip-revoke.log" \
        acmesh_ip --revoke -d "$ACMESH_IP" --server "$DIRECTORY" --ca-bundle /certs/front.pem
    check in_crl acme.sh acmesh-ip.pem
}

lego_tls_leg() {  # $1 identifier, $2 its directory under $WORK, $3 label; then docker run options
    local identifier=$1 dir=$2 label=$3
    shift 3
    log "lego: register with EAB and prove $identifier with tls-alpn-01 only (--tls, port 443)"
    counted "lego tls-alpn-01 for $label" "$WORK/$dir.log" \
        docker run --rm --network "$NET" "$@" \
            -e LEGO_CA_CERTIFICATES=/certs/front.pem -v "$WORK/certs:/certs:ro" -v "$WORK/$dir:/data" \
            "$LEGO_IMAGE" run --server "$DIRECTORY" --path /data --log.format text \
            --eab --eab.kid "$KID" --eab.hmac "$HMAC" --email ops@lab.internal --accept-tos \
            --domains "$identifier" --tls
    check validated_by lego "$identifier" tls-alpn-01
}

run_lego_tls() {
    lego_tls_leg lego-tls.lab.internal lego-tls "a name" --network-alias lego-tls.lab.internal
    check check_name_leaf lego "$(found lego-tls lego-tls.lab.internal.crt)" lego-tls.lab.internal
}

run_lego_tls_ip() {
    lego_tls_leg "$LEGO_TLS_IP" lego-tls-ip "an address" --ip "$LEGO_TLS_IP"
    check check_ip_leaf lego "$(found lego-tls-ip "$LEGO_TLS_IP.crt")" "$LEGO_TLS_IP"
}

acmesh_tls_leg() {  # $1 identifier, $2 its directory under $WORK, $3 label; then docker run options
    local identifier=$1 dir=$2 label=$3
    shift 3
    log "acme.sh: register with EAB and prove $identifier with tls-alpn-01 only (--alpn, port 443)"
    docker run --rm --network "$NET" "$@" -v "$WORK/certs:/certs:ro" -v "$WORK/$dir:/acme.sh" "$ACMESH_IMAGE" \
        --register-account --server "$DIRECTORY" --ca-bundle /certs/front.pem \
        --eab-kid "$KID" --eab-hmac-key "$HMAC" -m ops@lab.internal > "$WORK/$dir-register.log" 2>&1
    counted "acme.sh tls-alpn-01 for $label" "$WORK/$dir.log" \
        docker run --rm --network "$NET" "$@" -v "$WORK/certs:/certs:ro" -v "$WORK/$dir:/acme.sh" "$ACMESH_IMAGE" \
            --issue --alpn -d "$identifier" --server "$DIRECTORY" --ca-bundle /certs/front.pem
    check validated_by acme.sh "$identifier" tls-alpn-01
}

run_acmesh_tls() {
    acmesh_tls_leg acmesh-tls.lab.internal acmesh-tls "a name" --network-alias acmesh-tls.lab.internal
    check check_name_leaf acme.sh "$(found acmesh-tls acmesh-tls.lab.internal.cer)" acmesh-tls.lab.internal
}

run_acmesh_tls_ip() {
    acmesh_tls_leg "$ACMESH_TLS_IP" acmesh-tls-ip "an address" --ip "$ACMESH_TLS_IP"
    check check_ip_leaf acme.sh "$(found acmesh-tls-ip "$ACMESH_TLS_IP.cer")" "$ACMESH_TLS_IP"
}

root_key() {  # the ACME root's key: the one ACME_CA_KEY_ALGORITHM asked for, or RSA 4096
    py "${ACME_CA_KEY_ALGORITHM:-rsa-4096}" <<'PY'
import sys
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
root = x509.load_pem_x509_certificate(open('/w/root.pem', 'rb').read())
key = root.public_key()
if isinstance(key, rsa.RSAPublicKey):
    name = f'rsa-{key.key_size}'
elif isinstance(key, ec.EllipticCurvePublicKey):
    name = {'secp256r1': 'ecdsa-p256', 'secp384r1': 'ecdsa-p384'}.get(key.curve.name, key.curve.name)
else:
    name = next((n for n, c in (('ml-dsa-44', mldsa.MLDSA44PublicKey), ('ml-dsa-65', mldsa.MLDSA65PublicKey),
                                 ('ml-dsa-87', mldsa.MLDSA87PublicKey)) if isinstance(key, c)), type(key).__name__)
assert name == sys.argv[1], f'the ACME root has a {name} key, not {sys.argv[1]}'
print(f'ACME root: {name}, signature {root.signature_algorithm_oid.dotted_string}')
PY
}

pq_csrs() {  # one CSR per pq_csr leg, in $WORK/pq, each for its client's own name
    py <<'PY'
import os
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
from cryptography.x509.oid import NameOID
for leg, key in (('lego-rsa', rsa.generate_private_key(public_exponent=65537, key_size=2048)),
                 ('lego-ecdsa', ec.generate_private_key(ec.SECP256R1())),
                 ('lego-mldsa', mldsa.MLDSA65PrivateKey.generate()),
                 ('certbot-mldsa', mldsa.MLDSA65PrivateKey.generate()),
                 ('acmesh-mldsa', mldsa.MLDSA65PrivateKey.generate())):
    name = f'pq-{leg}.lab.internal'
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
           .sign(key, None if isinstance(key, mldsa.MLDSA65PrivateKey) else hashes.SHA256()))
    path = f'/w/pq/{leg}.csr'
    open(path, 'wb').write(csr.public_bytes(serialization.Encoding.PEM))
    os.chmod(path, 0o644)
PY
}

check_pq_leaf() {  # $1 client, $2 leaf inside $WORK, $3 the key class it must have
    py "$@" <<'PY'
import subprocess, sys
from cryptography import x509
client, leaf_path, key_class = sys.argv[1], sys.argv[2].lstrip('/'), sys.argv[3]
root = x509.load_pem_x509_certificate(open('/w/root.pem', 'rb').read())
leaf = x509.load_pem_x509_certificates(open('/w/' + leaf_path, 'rb').read())[0]
leaf.verify_directly_issued_by(root)
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
expected = {'RSAPublicKey': rsa.RSAPublicKey, 'EllipticCurvePublicKey': ec.EllipticCurvePublicKey,
            'MLDSA65PublicKey': mldsa.MLDSA65PublicKey}[key_class]
assert isinstance(leaf.public_key(), expected), f'{client}: a {type(leaf.public_key()).__name__} key'
# OpenSSL too (3.5 or later knows ML-DSA): what a TLS stack will check.
verified = subprocess.run(['openssl', 'verify', '-CAfile', '/w/root.pem', '/w/' + leaf_path],
                          capture_output=True, text=True)
assert verified.returncode == 0, f'{client}: openssl verify: {verified.stdout}{verified.stderr}'
print(f'{client} issued: {key_class} key, signature {leaf.signature_algorithm_oid.dotted_string}, '
      f'chains to the ACME root (cryptography and openssl verify), serial={leaf.serial_number:x}')
PY
}

issued_but_unread() {  # $1 the name, $2 lego's log: the server issued it, and lego 5.5.2 could not read it
    api GET /api/acme/certificates > "$WORK/certificates.json"
    py "$1" "$2" <<'PY'
import json, sys
name, log_path = sys.argv[1], sys.argv[2]
issued = [c for c in json.load(open('/w/certificates.json'))['certificates'] if c['names'] == [name]]
assert len(issued) == 1, f'the ACME server issued {len(issued)} certificates for {name}'
log = open('/w/' + log_path).read()
assert 'unsupported key type' in log, 'lego no longer says "unsupported key type": ' + log[-400:]
print(f'lego: the server issued {name} ({issued[0]["serial"]}), and lego could not read it: unsupported key type')
PY
}

refused_by_acmesh() {  # $1 the name, $2 acme.sh's log: it refused the CSR, and the server issued nothing for it
    api GET /api/acme/certificates > "$WORK/certificates.json"
    py "$1" "$2" <<'PY'
import json, sys
name, log_path = sys.argv[1], sys.argv[2]
issued = [c for c in json.load(open('/w/certificates.json'))['certificates'] if name in c['names']]
assert not issued, f'the ACME server issued {name}: acme.sh sent the CSR after all'
log = open('/w/' + log_path).read()
assert 'Cannot read key length from CSR' in log, 'acme.sh no longer refuses the CSR this way: ' + log[-400:]
print(f'acme.sh refused the ML-DSA-65 CSR for {name} itself: Cannot read key length from CSR')
PY
}

run_pq_csr() {
    pq_csrs
    lego_csr() {  # $1 leg: lego run with that leg's CSR, under that leg's name
        docker run --rm --network "$NET" --network-alias "pq-$1.lab.internal" \
            -e LEGO_CA_CERTIFICATES=/certs/front.pem -v "$WORK/certs:/certs:ro" -v "$WORK/pq:/pq:ro" \
            -v "$WORK/pq/$1:/data" "$LEGO_IMAGE" run --server "$DIRECTORY" --path /data --log.format text \
            --eab --eab.kid "$KID" --eab.hmac "$HMAC" --email ops@lab.internal --accept-tos \
            --csr "/pq/$1.csr" --http --no-random-sleep
    }
    log "lego: an RSA CSR"
    counted "lego with an RSA CSR" "$WORK/pq-lego-rsa.log" lego_csr lego-rsa
    check check_pq_leaf "lego, RSA CSR," "$(found pq/lego-rsa pq-lego-rsa.lab.internal.crt)" RSAPublicKey
    log "lego: an ECDSA CSR"
    counted "lego with an ECDSA CSR" "$WORK/pq-lego-ecdsa.log" lego_csr lego-ecdsa
    check check_pq_leaf "lego, ECDSA CSR," "$(found pq/lego-ecdsa pq-lego-ecdsa.lab.internal.crt)" EllipticCurvePublicKey
    log "certbot: an ML-DSA-65 CSR"
    # The image's own certbot, the one CertMate runs. --eab-hmac-key=: a key may begin with '-'.
    counted "certbot with an ML-DSA-65 CSR" "$WORK/pq-certbot-mldsa.log" \
        docker run --rm --user 0:0 --network "$NET" --network-alias pq-certbot-mldsa.lab.internal \
            -e REQUESTS_CA_BUNDLE=/certs/front.pem -v "$WORK/certs:/certs:ro" -v "$WORK/pq:/pq" \
            --entrypoint certbot certmate:interop certonly --non-interactive --agree-tos \
            -m ops@lab.internal --no-eff-email --server "$DIRECTORY" --csr /pq/certbot-mldsa.csr --standalone \
            --eab-kid="$KID" --eab-hmac-key="$HMAC" --config-dir /pq/certbot-mldsa/config \
            --work-dir /pq/certbot-mldsa/work --logs-dir /pq/certbot-mldsa/logs \
            --cert-path /pq/certbot-mldsa/cert.pem --chain-path /pq/certbot-mldsa/chain.pem \
            --fullchain-path /pq/certbot-mldsa/fullchain.pem
    check check_pq_leaf "certbot, ML-DSA-65 CSR," pq/certbot-mldsa/cert.pem MLDSA65PublicKey
    log "lego: an ML-DSA-65 CSR"
    counted "lego with an ML-DSA-65 CSR" "$WORK/pq-lego-mldsa.log" tolerated lego_csr lego-mldsa
    check issued_but_unread pq-lego-mldsa.lab.internal pq-lego-mldsa.log
    log "acme.sh: an ML-DSA-65 CSR"
    acmesh_csr() {
        docker run --rm --network "$NET" --network-alias pq-acmesh-mldsa.lab.internal \
            -v "$WORK/certs:/certs:ro" -v "$WORK/pq:/pq:ro" -v "$WORK/pq/acmesh-mldsa:/acme.sh" "$ACMESH_IMAGE" "$@"
    }
    acmesh_csr --register-account --server "$DIRECTORY" --ca-bundle /certs/front.pem \
        --eab-kid "$KID" --eab-hmac-key "$HMAC" -m ops@lab.internal > "$WORK/pq-acmesh-register.log" 2>&1
    counted "acme.sh with an ML-DSA-65 CSR" "$WORK/pq-acmesh-mldsa.log" tolerated \
        acmesh_csr --signcsr --csr /pq/acmesh-mldsa.csr --standalone --server "$DIRECTORY" --ca-bundle /certs/front.pem
    check refused_by_acmesh pq-acmesh-mldsa.lab.internal pq-acmesh-mldsa.log
}

check root_key

for client in $CLIENTS; do
    "run_$client"
done
log "results in $WORK/results.txt, logs beside them"
