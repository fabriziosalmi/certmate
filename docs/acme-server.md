# ACME server

CertMate can be the ACME certificate authority for your internal names and IPv4
addresses. certbot, lego, acme.sh and cert-manager get certificates from it the
way they get them from Let's Encrypt, signed by a root of CertMate's own that
you install in the trust stores of the machines that connect to those names.
Each client is enrolled with an External Account Binding (EAB) key, and the key
says which names and addresses it may order.

It is off by default. It is not a public CA: nothing outside your trust stores
trusts its root.

This is a different root from the one that signs [client certificates](guide.md).
A machine that trusts one for server TLS does not trust the other for mTLS.

The API that administers it is in the [API reference](api.md#acme-server).

## When it fits

It fits when the internal names belong next to the public certificates CertMate
keeps: the same administrators and roles, the same single sign-on, the same
audit log for what an admin changes, and the same backups. What it issued is
listed in the dashboard's **ACME** view. Each client keeps its own certificate
and key, and renews and installs them itself, so deploy hooks do not apply to
them.

A CA of its own, run apart from CertMate, fits better when you need:

- **More than one instance.** CertMate runs as a single instance.
- **IPv6 addresses.** They are not supported.
- **A root kept off the host.** The root signs leaves directly, with no
  intermediate, and its key is a file in `data/acme/ca/` on CertMate's host.
- **OCSP.** The certificates carry neither an OCSP address nor a CRL
  distribution point. A relying party that checks revocation fetches
  `/acme/crl` itself (see [Revocation](#revocation)).

## Turning it on

1. **Serve CertMate over HTTPS.** ACME requires it (RFC 8555, section 6.1), so
   `/acme/` refuses plain HTTP. The clients must trust the certificate of the
   address they reach. That is the certificate of CertMate's own front, not the
   ACME root. Behind a proxy that ends TLS, set `BEHIND_PROXY=true`, so a
   request keeps the scheme the client used (see
   [behind a reverse proxy](installation.md#behind-a-reverse-proxy)). For a
   lab, **Also over plain HTTP** turns the refusal off.
2. **Settings → ACME → Serve ACME.** While it is off, every `/acme/` address
   answers 404.
3. **Install the root.** Download it from the link next to the directory URL,
   or from `/acme/root`, and add it to the trust stores of the machines that
   will connect to the certificates' names. It is made the first time it is
   needed: RSA 4096, valid ten years, named `CertMate ACME CA` and six hex
   digits, so two instances' roots are told apart in a trust store. For
   another key, set `CERTMATE_ACME_CA_KEY_ALGORITHM` before that first
   issuance (see [Post-quantum certificates](#post-quantum-certificates)).
4. **Create an EAB key** under **New EAB key**, with the names it may order.
   Its HMAC key is shown once, with the commands for certbot, lego, acme.sh and
   cert-manager filled in. Copy it, then press **I have copied it**.
5. **Give the client the directory URL**, `https://<host>/acme/directory`. The
   settings page shows it as built from the address you reached CertMate at.
   Give clients the one they will reach.

## The names each client may order

An EAB key carries the patterns its accounts' orders are held to:

| Pattern | Allows |
| --- | --- |
| `nas.lab.internal` | that name only |
| `*.lab.internal` | every name below `lab.internal`, at any depth, and not `lab.internal` itself |
| `192.168.1.20` | that IPv4 address only |
| `10.20.0.0/16` | every IPv4 address in that network |

Every name and address of an order must match a pattern of the key that
enrolled the account, or the order is refused with `rejectedIdentifier` before
anything is fetched. A name pattern never allows an address, and an address
pattern never allows a name. A network is written by its first address
(`10.20.0.0/16`, not `10.20.0.1/16`), and no pattern may allow every address. A wildcard certificate name `*.B` is allowed by a `*.` pattern at or
above `B`: `*.lab.internal` allows `*.team.lab.internal` and `*.lab.internal`
itself. An exact name never allows a wildcard.

Disabling an EAB key stops it enrolling new accounts. The accounts it enrolled
keep ordering within its names. To stop one account, deactivate it under
**Accounts**.

**Require an EAB key** is on by default. Turned off, anyone who reaches
`/acme/` can create an account, and such an account may order the names under
**Names an account without an EAB key may order**. That list is empty by
default, so those accounts order nothing.

## Proving control of a name

Each order proves each of its names again. An authorization is not reused from
an earlier order.

**http-01.** The client serves a token at
`http://<name>/.well-known/acme-challenge/<token>`, and CertMate fetches it. So
CertMate must reach the name on port 80. The fetch is the one place where the
server reaches into the network on a client's behalf, so it is guarded:

- Private networks are allowed, since internal names live there. Loopback,
  link-local, unspecified and multicast addresses, and the cloud metadata
  addresses, are refused, for the name and for every redirect. The connection
  goes to the address that was checked.
- It follows up to 5 redirects, to http or https on ports 80 or 443 only. An
  https hop is not verified, because the certificate it presents may be the
  one being replaced.
- It takes at most 10 seconds and reads at most 8 KiB. The check runs inside
  the client's request to the challenge, which answers with the result.

**dns-01.** The client publishes a TXT record at `_acme-challenge.<name>`.
CertMate asks the resolver it is configured with, with no cache, and follows
CNAMEs. That is how a [DNS alias](dns-providers.md) delegates the record to a
zone the client can write. The resolver is the one under **DNS resolvers** in
the inventory configuration (`dns_resolver.nameservers`, or
`CERTMATE_DNS_RESOLVERS`; see [discovery and inventory](discovery-inventory.md)).
With none set, it is the system's.

**tls-alpn-01** (RFC 8737), for a client that can answer only on port 443.
The client serves, on port 443 and for the ALPN protocol `acme-tls/1`, a
self-signed certificate whose only subject alternative name is the name, and
which carries a critical `acmeIdentifier` extension holding the SHA-256 digest
of the challenge's key authorization. CertMate connects to the address it
checked, under the same guards and time limit as http-01, offers `acme-tls/1`
alone with the name as SNI, requires TLS 1.2 or later, and reads the
certificate it is shown. It sends nothing after the handshake, and does not
check the certificate's own signature, which proves nothing here (RFC 8737,
section 4).

**Wildcards** are proved with dns-01 only, on the base name.

**Addresses** (RFC 8738). An order may name an IPv4 address, as
`{"type": "ip", "value": "10.20.0.5"}`, in its plain dotted form. It is proved
with http-01 or tls-alpn-01, never dns-01 (RFC 8738, section 7), at the address
itself, with no DNS lookup: http-01 with the address as the Host header, and
tls-alpn-01 with the address's reverse name (`5.0.20.10.in-addr.arpa`) as SNI
and the address as the certificate's only IP address, under the guards above. An address the fetch could
never reach (loopback, link-local, unspecified, multicast, reserved, or a
metadata address) is refused with `rejectedIdentifier` when the order is made.
A `dns` identifier whose last label is all digits is not a DNS name, so it is
refused too: an address is ordered as an `ip` identifier.

Not supported: IPv6 addresses.

## The certificates

- **Signed by the root directly.** The chain a client downloads is the leaf,
  then the root. The root is in the trust stores, and a TLS server need not send
  it; it is in the download because certbot refuses a chain of one certificate
  (#1484). A server that serves the whole file sends it too, which is redundant
  and allowed.
- **Built from the order, not copied from the CSR.** They carry the order's
  names as DNS names and its addresses as IP addresses, a subject of the first
  name, server authentication as their only extended key usage, and the key
  usage the key type calls for. A certificate for addresses alone has an empty
  subject and a critical subject alternative name extension, as RFC 5280
  requires then, and as Let's Encrypt issues them. The CSR's key
  must be RSA of 2048 to 8192 bits, EC on P-256 or P-384, or ML-DSA-44,
  ML-DSA-65 or ML-DSA-87.
- **Valid 45 days by default**, from 1 to 365 under **Certificate validity**.
  A change applies to the certificates issued from then on.

### Why 45 days

It is inside the 47 days public certificates are heading for, and every client
measured renews with a week or more left. The server's
[renewal information](#renewal-information) suggests days 30 to 37.5:

| Client | Renews | At 45 days | Found with |
| --- | --- | --- | --- |
| certbot 5.10.0 | inside the server's window; without one, with a third of the lifetime left | 7.5 to 15 days left | its ACME library in the test suite; the fallback read in its code |
| lego 5.5.2 | with a third of the lifetime left, its own rule whatever window the server suggests; at once when the window has passed, as after a revocation | 15 days left | `tests/interop/run.sh`, which checks it on every run |
| acme.sh 3.1.5 | at a random moment inside the server's window | 9.5 days left in one run | `tests/interop/run.sh`, which checks it on every run |
| cert-manager v1.21.2 | with a third of the duration left | 15 days left | `tests/interop/cert-manager.sh` |

Give acme.sh no `--days`. With it, acme.sh takes its renewal time from that
number and not from the server's window: at 20 days of validity and
`--days -6`, it scheduled the renewal 6 days before expiry and ignored the
window it was given. The command the settings page shows carries none.

## Renewal information

The server answers ACME Renewal Information (RFC 9773). For each certificate it
suggests renewing between two thirds and five sixths of its lifetime (days 30
to 37.5 at the default 45). A client picks a moment inside that window, as
certbot's ACME library and acme.sh do.

For a revoked certificate the window closed when it was revoked, so a client
that reads it renews on its next run, with nobody touching it. Measured: after
an admin revoked their certificates from CertMate, lego's next run and
acme.sh's next cron run each got a new one.

A new order may name the certificate it `replaces`. It must be one the
account was issued, and not replaced already by another order that has not
failed.

## Revocation

A certificate is revoked by the account that ordered it, or with the
certificate's own key, through the client, as lego and acme.sh did in the
interoperability runs. An admin revokes it from the dashboard's **ACME** view.
The reasons accepted are the RFC 5280 codes 0 (unspecified), 1
(keyCompromise), 3 (affiliationChanged), 4 (superseded) and 5
(cessationOfOperation). A certificate with an ML-DSA key is revoked by its
account only: a request signed with the certificate's own key would need a JWS
algorithm for ML-DSA, and the server accepts ES256, ES384, ES512 and RS256.

The certificates carry no CRL distribution point and no OCSP address. A relying
party that must check revocation fetches `/acme/crl` itself: DER, signed by the
root, made again after each revocation and at least hourly, with a next update
seven days on. As RFC 5280 section 5.2 asks, it carries the Authority Key
Identifier of the root (its Subject Key Identifier) and a CRL Number that grows
with every rebuild. The last number is kept in `data/acme/ca/crl_number`, and a
rebuild never goes below the number of the CRL already in `data/acme/ca/crl.pem`.
The certificates it issues carry the same Authority Key Identifier, and the
renewal information (ARI) identifiers a client computes from it find them, also
for a root whose Subject Key Identifier was made elsewhere.

## Post-quantum certificates

Two choices, made apart:

- **The root's key.** `CERTMATE_ACME_CA_KEY_ALGORITHM` makes the root with
  ML-DSA-44, ML-DSA-65 or ML-DSA-87 (FIPS 204), or with ECDSA P-256 or P-384,
  instead of RSA 4096. It is read only when the root is made, on the first
  issuance. A root that exists keeps its key, and there is no way to replace
  it today: an instance that has issued from an RSA root keeps that root. A new
  root is a new trust anchor, to install on every machine that connects to the
  certificates' names. An ML-DSA root signs the certificates and the CRL with
  ML-DSA, so a TLS client or relying party accepts them only with ML-DSA
  support (OpenSSL 3.5 or later, for example).
- **The certificate's key.** A CSR may carry an ML-DSA-44, ML-DSA-65 or
  ML-DSA-87 key, under any root. Under an RSA or ECDSA root the certificate's
  key is post-quantum and the signature on it is not: the
  [readiness report](post-quantum.md#inventory) counts it as quantum-vulnerable
  and says the signature is the classical part.

Measured on 5 December 2026 against an ML-DSA-65 root, by
`tests/interop/run.sh` (run in CI with `ACME_CA_KEY_ALGORITHM=ml-dsa-65`) and,
for certbot, by the test suite as well:

| Client | With its own key | With an ML-DSA-65 key in a CSR |
| --- | --- | --- |
| certbot 5.10.0 | gets the certificate | gets the certificate (`--csr`) |
| lego 5.5.2 | gets, renews and revokes the certificate; with an RSA or ECDSA key in a CSR too | the server issues the certificate, and lego cannot read it ("unsupported key type") and saves nothing |
| acme.sh 3.1.5 | gets, renews and revokes the certificate | refuses the CSR itself ("Cannot read key length from CSR") and sends nothing |

cert-manager was not measured against an ML-DSA root.

## What it issued, and to whom

The dashboard's **ACME** view, next to Server and Client, lists every
certificate the server issued, newest first: its names, status (valid, expired
or revoked), the account that ordered it and the EAB key that enrolled that
account. A viewer may read it; only an admin revokes.

**Settings → ACME** lists the EAB keys with how many accounts each enrolled,
and the accounts with how many orders and certificates each has. Deactivating
an account stops it for good. The certificates it already has stay valid;
revoke them one by one if they must not.

What an admin changes (options, keys, revocations, deactivations) is in the
[audit log](compliance.md). What the clients do is in the ACME server's own
database, which those lists read.

## Rate limit

Each client address may make 300 requests a minute to `/acme/`. lego
registered and got a certificate in 8 requests and acme.sh in 11, so that is
some 27 certificates a minute from one address. Over it, the client gets the
ACME problem `rateLimited` with `429` and `Retry-After: 60`. A fleet behind
one address that starts all at once, cert-manager in a cluster for instance,
can raise it under **Settings → API Keys → API Rate Limits** (`acme`), where
the switch that turns the API's rate limits off turns this one off too.

## Client commands

The settings page fills these in when it creates a key. With placeholders:

```bash
certbot certonly --standalone \
  --server https://<host>/acme/directory \
  --eab-kid <kid> --eab-hmac-key <hmac> \
  --email <YOUR-EMAIL> --agree-tos \
  -d host.lab.internal
```

```bash
lego run --server https://<host>/acme/directory \
  --eab --eab.kid <kid> --eab.hmac <hmac> \
  --email <YOUR-EMAIL> --accept-tos \
  --domains host.lab.internal --http
```

```bash
acme.sh --register-account --server https://<host>/acme/directory \
  --eab-kid <kid> --eab-hmac-key <hmac> -m <YOUR-EMAIL>
acme.sh --issue --standalone --server https://<host>/acme/directory -d host.lab.internal
```

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: certmate-eab
  namespace: cert-manager
stringData:
  secret: <hmac>
---
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: certmate
spec:
  acme:
    server: https://<host>/acme/directory
    email: <YOUR-EMAIL>
    privateKeySecretRef:
      name: certmate-acme-account
    externalAccountBinding:
      keyID: <kid>
      keySecretRef:
        name: certmate-eab
        key: secret
    solvers:
      - http01:
          ingress:
            ingressClassName: nginx
```

The lego, acme.sh and cert-manager forms are the ones the interoperability
runs used against this server, cert-manager there as an Issuer, which takes the
same spec. certbot's command line runs end to end in the test suite
(`tests/test_certbot_gets_a_certificate_from_the_acme_server.py`): certbot 5.10.0
registers with EAB, answers http-01 with `--standalone` and writes the
certificate, against this server over plain HTTP on loopback. The interoperability
runs have not been repeated since the root was added to the download (#1484).

For an address, lego and acme.sh take it where they take a name, and order it
as an `ip` identifier: `--domains 10.20.0.5` and `-d 10.20.0.5`. The
interoperability run orders one this way with each, lego 5.5.2 and acme.sh
3.1.5, from the address the client listens on, and revokes it.

For tls-alpn-01, lego takes `--tls` in place of `--http`, and acme.sh `--alpn`
in place of `--standalone`; each then listens on port 443 alone. The
interoperability run proves a name and an address this way with each, and
checks in the server's own record that tls-alpn-01 is the challenge that
validated them.

When CertMate's own certificate is not one the client trusts already, give the
client the certificate of CertMate's front: `LEGO_CA_CERTIFICATES` for lego,
`--ca-bundle` for acme.sh, and `caBundle` under `spec.acme` for cert-manager.
These are the ones the runs used.

## Backups

The ACME server's options and EAB keys are in the settings, and its database
(accounts, orders, certificates) and its CA in `data/acme/`.
[Backups](backup.md) carry all of them.

A share-safe backup carries the root without its key, and masks each EAB key's
HMAC key:

- **Restored onto the same instance**, the HMAC keys on disk are kept.
- **Restored onto another instance**, the EAB keys come back without them and
  enrol no one: create new keys and give them to the clients. The accounts
  already enrolled keep working, since an account needs its key only to
  enrol. When a client tries one of those keys, the log names it.
- **Without `ca.key`**, the server issues nothing and serves no root until it
  is put back from a full backup, with no restart needed. It never makes a new
  root over the one the clients trust.
