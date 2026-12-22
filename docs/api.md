# CertMate Client Certificates - API Reference

## Overview

The CertMate Client Certificates API provides REST endpoints for complete certificate management with authentication, rate limiting, and audit logging.

**Base URL**: `http://localhost:8000`

> Every path below is absolute and starts with `/api`. It used to be a
> mix: thirteen paths written relative to a base ending in `/api`, and
> eight written with the prefix — so against the stated base one set
> resolved to `/api/api/...`. The four translations had lost the base-URL
> line entirely, which left their relative paths with nothing to resolve
> against at all.
**Authentication**: Bearer token, except on the endpoints listed under
[Authentication](#authentication)
**Content-Type**: `application/json`

---

## Booleans are booleans

A field documented as a boolean is read as written: `true` or `false`, without
quotes. A string, a number or `null` is refused with `400 INVALID_REQUEST` and
a message naming the field, rather than interpreted.

That refusal replaces a silent misreading. Python's `bool("false")` is `True`,
so a client that sent a boolean as a string — easy from a shell, an Ansible or
Terraform template, or an agent filling a tool schema — used to get the
opposite of what it asked for, with a 200. For `include_secrets` on a backup,
the opposite was a plaintext dump of every private key instead of the masked
archive that was requested.

An absent field still falls back to its documented default; only a value that
is present and not a boolean is an error.

## Date-times

Every date-time in an answer is ISO 8601 in UTC with a `Z`:
`2026-10-02T22:26:14.669591Z`, or without the fraction when it has none. Since API
contract **2.42** ([#1127](https://github.com/fabriziosalmi/certmate/issues/1127)).
Before it, most had no offset at all (`2026-10-02T22:26:14.669591`, which both
`datetime.fromisoformat()` and `new Date()` read as local time) and a few had
`+00:00`, sometimes in the same answer. The instants did not change, only how
they are written; a client that appended a `Z` itself must stop doing so.

One field keeps its own form: a certificate's `expiry_date`,
`2026-11-30 09:17:11` (UTC). It is **deprecated**, removed in 3.0
([#1114](https://github.com/fabriziosalmi/certmate/issues/1114)); `expires_at` is the
same instant in the form above.

## API contract version

Two versions appear in answers, and they answer different questions:

| | What it is | When it moves |
| --- | --- | --- |
| `version` (in `/health`, and in the Swagger document) | the release | every release |
| `api_contract_version` (in `/health`), `X-CertMate-API-Version` (on every response) | the interface | only when this surface changes |

A client deciding whether it still works reads the second one.

- A **minor** bump means the surface grew in a way a client can ignore: a
  new endpoint, a new field in an answer, a new optional request field.
- A **major** bump means something a client may depend on went away or
  changed meaning: an endpoint removed, a field removed or retyped, a request
  field that became required, a status code that changed for an existing
  condition.

Deprecating something bumps neither; that is the point of deprecating rather
than removing.

## Deprecation

An endpoint on its way out answers as before and says so in its headers, so
a client can warn instead of failing:

<!-- illustration: the three headers a deprecated endpoint adds to its answer -->
```
Deprecation: @1789689600
Sunset: Thu, 18 Mar 2027 00:00:00 GMT
Link: <https://github.com/fabriziosalmi/certmate/blob/main/docs/api.md#dns-provider-accounts>; rel="deprecation"
```

`Deprecation` (RFC 9745) is when it became deprecated; `Sunset` (RFC 8594)
is the earliest date it may stop answering, not the date it will.

Deprecated today, since 2026-09-18 with sunset 2027-03-18:
`/api/dns-providers/accounts` and `/api/dns-providers/accounts/<account_id>`.
See [DNS provider accounts](#dns-provider-accounts) for what replaces them.

## Request validation

Twelve endpoints declare their request body as a model in
`/api/swagger.json`, and their bodies are validated against it: a missing
required field or a wrong type is refused with `400`, naming the field,
before the request reaches the application. The other endpoints check their
bodies in their own code.

**Send a field or leave it out; do not send `null`.** Leaving out an optional
field means "use the default". An explicit `null` is a type error
(`None is not of type 'integer'`), because `null` is not an integer.

A value outside a documented enum is refused by the application rather than
by the schema, with a message naming the accepted values, for example
`key_size must be one of [2048, 3072, 4096], got 1024`.

## Authentication

Every endpoint needs a Bearer token except these, which answer without a
credential: the health checks (`/health`, `/health/ready`,
`GET /api/health`), `POST /api/auth/login` and `POST /api/auth/logout`, the
SSO flow (`/api/auth/oidc/config`, `/login` and `/callback`), and the client
certificate authority's public material (its CA certificate, the CRL and
OCSP). Each of them says so in its entry.

### Header Format

<!-- illustration: the header every authenticated request carries -->
```
Authorization: Bearer YOUR_TOKEN
```

The token is either an API key, created in **Settings → API Keys** or with
`POST /api/keys`, with its own role, expiry and domain scope, or the
**API Bearer Token**, the one token set by `API_BEARER_TOKEN` (or
`API_BEARER_TOKEN_FILE`, which takes precedence). The API Bearer Token has full
admin access and cannot be changed from the web interface: its settings save
refuses `api_bearer_token`. To rotate it, set the variable to a new random
token of at least 32 characters and restart: at startup
the new token replaces the stored one, and the old one stops working. Give
scripts and agents a scoped API key instead.

### Example Request

```bash
curl -X GET http://localhost:8000/api/client-certs \
 -H "Authorization: Bearer YOUR_TOKEN" \
 -H "Content-Type: application/json"
```

### The role is checked before the body

A request with no credentials is answered `401`, and one below the route's role
`403 INSUFFICIENT_ROLE`, before its body is validated. Since API contract
**2.43**; before it, seven routes that validate their body answered such a
request `400` about the body.

### Keys restricted to domains

An API key can carry `allowed_domains`, a list of exact names and
`*.example.com` patterns. What such a key is answered, since API contract
**2.43**:

- **A certificate** is the key's when its scope covers its name and every name
  the certificate covers: its host, the `san_domains` recorded with it, and the
  DNS names in the certificate. The host is the certificate's name unless its
  metadata names another (#854), and the address of an IP certificate, which no
  scope can list. Otherwise every certificate route answers
  `403 DOMAIN_OUT_OF_SCOPE` and the list leaves it out. The same when the names
  cannot be read. Reissue answers `403` for a name outside the scope whether or
  not a certificate exists for it.
- **What belongs to the instance** is refused with the same `403`: the
  client-certificate routes (the CA certificate, the CRL and OCSP stay public),
  the backup routes, the inventory configuration. Since **2.44** also the
  settings (`GET /api/settings`), the DNS provider accounts
  (`GET /api/settings/dns-providers`) and the storage configuration
  (`GET /api/storage/info`). What the key may know about its own domains it
  reads from the certificate routes.
- **The inventory** gives the key a certificate when its scope covers every
  name of it, the rule of the certificate routes, since **2.44**; before, one
  name in scope was enough. Registrations and name health are given for the
  names the scope covers.
- **The cache statistics** list the entries for certificates the scope covers,
  and `total_entries` counts those, since **2.44**.
- **`/metrics`** answers with the series about the key's own domains and none of
  the instance's totals.
- **An admin key cannot be restricted.** Creating one is refused. One stored by
  an earlier release acts as an operator within its domains, and
  `GET /api/keys` reports that role.

---

## Rate Limiting

API endpoints have rate limits to prevent abuse:

| Endpoint           | Limit | Per    |
| ------------------ | ----- | ------ |
| General            | 100   | minute |
| Create Certificate | 30    | minute |
| Batch Operations   | 10    | minute |
| OCSP Status        | 200   | minute |
| CRL Download       | 60    | minute |
| Per-IP ceiling     | 600   | minute |
| ACME server (`/acme/`) | 300 | minute |

The working bucket is per API key (requests authenticated with the same bearer key share one limit) and per IP for session/anonymous requests, so several clients behind one NAT or proxy do not share — and abuse — a single bucket.

The [ACME server](acme-server.md) has a bucket of its own, `acme`, per client
address, for every request under `/acme/`, since API contract **2.55**. A client over it gets the ACME
problem `rateLimited` with `429` and `Retry-After: 60`, and no new nonce.

Every `/api/` request is **also** counted against a coarse per-IP ceiling, checked first. It sits far above the working limits, so a normal client never meets it; it exists because a bucket keyed only on the caller-supplied bearer token can be reset at will by changing the token, which previously made the per-key limits — and the protection on the unauthenticated OCSP and CRL endpoints — bypassable.

### Configuring rate limits

The limits are configurable per instance (admin only), so a trusted automation fleet behind a single address can raise them instead of tripping the default. Settings → API Keys → **API Rate Limits** exposes a value-per-endpoint form and an on/off toggle; changes apply immediately, with no restart.

The same configuration is available over the API:

<!-- illustration: a sketch of the two rate-limit calls, with elisions; the fields are listed below it -->
```
GET /api/settings/rate-limits
  -> { "enabled": true,
       "limits": { "default": 100, "certificate_create": 30, ... },
       "defaults": { ... } }

PUT /api/settings/rate-limits
  { "enabled": true, "limits": { "certificate_create": 500 } }
```

Each limit is requests per minute (1–100000). Only the endpoint keys returned by `GET` are accepted; omitted keys keep their default. Setting `"enabled": false` turns API rate limiting off entirely (the login endpoint keeps its own separate limiter regardless).

### Rate Limit Response

When rate limited, you'll receive `429 Too Many Requests` with:

<!-- response: GET /api/health 429 -->
```json
{
 "error": "Rate limit exceeded",
 "message": "Too many requests. Please try again later.",
 "retry_after": 60
}
```

---

## Endpoints

### Managed certificates

The certificates CertMate issues and renews for your domains. (The section
below this one covers *client* certificates, which are a different feature.)

Every field named here is generated from `modules/api/models.py` into
`/api/swagger.json`, and `tests/test_the_swagger_contract_describes_the_real_response.py`
fails if the code returns a field the contract does not declare.

#### List certificates

**Endpoint**: `GET /api/certificates`

Returns an array of the objects described below, one per managed domain.

#### Get one certificate

**Endpoint**: `GET /api/certificates/<domain>`

**Response** (200 OK). This example is the real shape, taken from the code
rather than written by hand:

<!-- response: GET /api/certificates/<domain> 200 -->
```json
{
  "domain": "app.example.com",
  "exists": true,
  "expiry_date": "2026-11-30 09:17:11",
  "expires_at": "2026-11-30T09:17:11Z",
  "days_left": 74,
  "days_until_expiry": 74,
  "seconds_left": 6479999,
  "expired": false,
  "needs_renewal": false,
  "renews_at": "2026-11-03T08:41:10Z",
  "expiry_status": "ok",
  "not_before": "2026-09-01T09:17:12Z",
  "key_algorithm": "ECDSA",
  "key_size": 256,
  "key_curve": "secp256r1",
  "key_classification": "acceptable",
  "key_detail": "elliptic curve secp256r1",
  "private_key_present": true,
  "private_key_state": "present",
  "reissue_required": false,
  "usable": true,
  "dns_provider": "cloudflare",
  "domain_alias": null,
  "alias_dns_provider": null,
  "san_domains": ["www.example.com"],
  "ca_provider": "letsencrypt",
  "staging": false,
  "ca_account_id": "default",
  "imported_at": null,
  "external": false,
  "replaced_at": null,
  "challenge_type": "dns-01",
  "account_id": "default",
  "storage_warning": null,
  "deployment_host": null,
  "notes": null,
  "tags": ["production"],
  "deployment_port": null,
  "deployment_protocol": null,
  "created_at": "2026-09-01T10:14:02.118402Z",
  "renewed_at": "2026-09-14T02:31:55.902114Z",
  "renewal_info": {
    "status": "window",
    "checked_at": "2026-09-27T02:00:04Z",
    "window_start": "2026-11-02T17:18:36Z",
    "window_end": "2026-11-04T12:29:25Z",
    "renew_at": "2026-11-03T08:41:10Z",
    "explanation_url": null
  },
  "last_renewal_attempt": null,
  "acme_profile": null,
  "acme_profile_withdrawn_at": null,
  "pending_reissue": null,
  "ip_address": null,
  "host": "app.example.com",
  "auto_renew": true
}
```

Every date-time here is UTC with a `Z` ([Date-times](#date-times)). `expiry_date` keeps
its own form and is deprecated: `expires_at` is the same instant.

##### Is it still valid?

Read `expired`. Do not compute it from a day count.

`days_left` and `days_until_expiry` are a whole number of days and round down,
so a certificate with 23 hours of life left reports `0`. `days_until_expiry <= 0`
therefore calls a perfectly valid certificate expired, and CertMate's own
dashboard did exactly that until 2.32.2. It is not a corner case: step-ca
issues 24-hour certificates by default, so on a private CA it was every
certificate from the moment it was issued.

| field | meaning |
| :--- | :--- |
| `expired` | Whether it has expired. `null` when the certificate could not be parsed, which is neither expired nor fine. |
| `seconds_left` | Remaining life in seconds, negative once expired. Use it for ordering: `days_left` cannot separate a certificate with hours left from one that lapsed hours ago. |
| `days_left`, `days_until_expiry` | Whole days remaining, rounded down. The same number under two names, kept for compatibility. |

`expired` and `seconds_left` arrived in API contract **2.2**; read the
`X-CertMate-API-Version` response header if you need to support older servers.

##### Can it actually serve TLS?

A certificate with no private key beside it cannot complete a handshake, and
`exists: true` does not tell you whether it has one.

| field | meaning |
| :--- | :--- |
| `private_key_state` | `present`, `missing`, `mismatched`, `unknown`, or `external`. |
| `private_key_present` | Whether a key was found. `null` when it was not looked for. |
| `usable` | `exists` AND a matching key. `null` when the storage backend does not fetch key material on this path and says so, which today means Azure Key Vault. |
| `reissue_required` | No private key anywhere: not served, not in `live/`, not in any archived generation. This is what restoring a share-safe backup leaves. Renewal refuses it with `REISSUE_REQUIRED`, and [`POST /api/certificates/reissue-keyless`](#reissue-every-certificate-that-lost-its-key) repairs it. A key missing only from the served copy is `false`, because renewal republishes it from the lineage. Since API contract **2.28**. |

`mismatched` is a certificate from one issuance sitting beside a key from
another: the two are compared, not assumed to match. `external` is a CSR-only
certificate, where the key was generated on the device that will serve it and
was never sent here, so its absence is the design rather than a fault, and it
does not force renewal.

`missing` and `mismatched` force `needs_renewal`, because a certificate that
cannot serve TLS has nothing to wait for. Restoring a share-safe backup
produces certificates with no key, which is the case this exists for.

##### What key does it have?

The certificate's public key, read and classified the way the
[cryptographic readiness report](#cryptographic-readiness-report) reads it, so a
certificate reads the same in both. Since API contract **2.85**.

| field | meaning |
| :--- | :--- |
| `key_algorithm` | `RSA`, `ECDSA`, `Ed25519`, `Ed448`, `DSA`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, or `Unknown` for a key that cannot be read or named. |
| `key_size` | Bits: the modulus for RSA and DSA, the curve size for ECDSA, `256` for Ed25519, `448` for Ed448. `null` for ML-DSA, whose parameter set is its name, and for `Unknown`. |
| `key_curve` | The curve of an ECDSA key, named as the `cryptography` library names it (`secp256r1`, `secp384r1`, `secp521r1`, or another curve the key is on). `null` for every other algorithm. |
| `key_classification` | `weak`, `acceptable`, `modern`, `pqc` or `unknown`, the table below. The same value as the report's `key_classification` for the same certificate. |
| `key_detail` | Why the key has its class, in the report's words: the table below, where `<bits>` is `key_size` and `<curve>` is `key_curve`. |

All five are `null` when there is no certificate to read: none on disk, or one
that does not parse. A certificate whose key cannot be loaded is still read: its
key is `Unknown` and its expiry is there.

| `key_classification` | the key | `key_detail` |
| :--- | :--- | :--- |
| `weak` | RSA under 2048 bits, ECDSA on a curve other than P-256, P-384 and P-521, or DSA | `RSA <bits>-bit is below 2048-bit`, `elliptic curve <curve> below P-256`, `DSA is deprecated` |
| `acceptable` | RSA from 2048 bits, or ECDSA on P-256, P-384 or P-521 | `RSA <bits>-bit`, `elliptic curve <curve>` |
| `modern` | Ed25519 or Ed448 | `Ed25519`, `Ed448` |
| `pqc` | ML-DSA-44, ML-DSA-65 or ML-DSA-87 | `ML-DSA-44 (post-quantum)`, `ML-DSA-65 (post-quantum)`, `ML-DSA-87 (post-quantum)` |
| `unknown` | `key_algorithm` is `Unknown` | `Unknown` |

The class is the key's alone. The report's `classification` is the worse of the
key and the signature, so a certificate signed with SHA-1 is `weak` there and
can be `acceptable` here. The dashboard shows the key under each certificate's
name and in its details, as `RSA 2048`, `ECDSA P-256`, `Ed25519`, `ML-DSA-65` or
`Unknown`, and marks only a `weak` one, with `key_detail` on hover.

##### When will it renew?

`renews_at` is the instant the renewal sweep renews the certificate at, and
`needs_renewal` is true from that instant on (or now, for a key problem). One
rule decides, the same the sweep acts on: the threshold
(`renewal_threshold_days`) when it is at most half the lifetime; otherwise a
third of the lifetime, or half for a certificate that lives under 10 days; or
the CA's window below, earlier or later, but never with less than a sixth of
the lifetime left and never past the window's end. For a 90-day certificate
with the default 30 days that is 30 days before expiry, as always. `renews_at`
is UTC with a `Z`, `null` when the certificate could not be parsed. Since API
contract **2.40**; before it, `needs_renewal` was `days_left <= threshold`, which
could say "due" a night, or for a 45-day certificate two weeks, before the
sweep renewed.

The lifetime is `notBefore` through `notAfter`, both included, as RFC 5280
counts it. A Let's Encrypt 90-day certificate, whose `notAfter` is one second
short of 90 days after its `notBefore`, lives 90 days, so a threshold of 45
renews it 45 days before expiry. Since API contract **2.93**; before it the last
second was not counted: for such a certificate 45 days was more than half the
lifetime, a threshold of 45 fell to the lifetime rule, 30 days less one second
before expiry, and every renewal by the lifetime rule came a second late
(#1577).

`expiry_status` says how urgent the certificate is, by the same rule: `warning`
from `renews_at` on (for an external certificate, from the margin the rule
would give it), `critical` once the renewal is overdue (a sixth of the lifetime
left, and never earlier than 7 days before expiry), `expired` after it expires,
and `ok` before all of that. For a 90-day certificate and the default threshold
that is 30 and 7 days; for a 47-day one about 15.7 and 7 days; for a 160-hour
one 80 and 26 hours. The dashboard, the notification bell and the inventory use
it. It is about time only: a key that is missing shows in `needs_renewal` and
`private_key_state`. `not_before` is the start of the validity period, UTC with
a `Z`. Both since API contract **2.62**; before it every short-lived certificate
was "critical" from the moment it was issued (#1429).

`renewal_info` is what the CA said, per certificate, through ACME Renewal
Information ([RFC 9773](https://www.rfc-editor.org/rfc/rfc9773.html)) at the
last renewal sweep. It is read from a record the sweep keeps beside the
certificate, never fetched from the CA when you call this endpoint. It is
`null` until a sweep has asked, and again right after a renewal until the next
sweep asks about the new certificate.

| `status` | meaning |
| :--- | :--- |
| `window` | The CA suggested a window. `renew_at` is the instant inside it at which the sweep renews this certificate, within the floor above; `renews_at` is that instant once the floor is applied. |
| `unsupported` | The CA publishes no `renewalInfo`. That does not change from one sweep to the next. |
| `unavailable` | The CA publishes it, and the last sweep got no usable answer. If this lasts, look at the CA. |
| `no_identifier` | The certificate has no Authority Key Identifier, so ARI cannot name it. Common on hand-made private-CA certificates. |
| `imported` | No CA was contacted: the configured CA is for future renewal, not the imported certificate's issuer. |
| `external` | No CA was contacted: the certificate was imported as external, and CertMate never renews it. Since API contract **2.46**. |
| `disabled` | `ari_enabled` is `false` in settings. Nothing is asked. |

The timestamps are RFC 3339 UTC with a `Z`. `explanation_url` is the page the
CA attached to the window, when it gave one; only `https` URLs are kept. Since
API contract **2.40** the window postpones a renewal as well as bringing one
forward, within the floor above. Available since API contract **2.23**.

##### Did the last renewal fail?

`last_renewal_attempt` is the last renewal of this certificate that failed,
whoever asked for it: a `POST /api/certificates/{domain}/renew`, its background
job, or the renewal sweep. It is kept beside the certificate, so it is there
after a reload and for a failure nobody watched.

<!-- illustration: one field of a certificate's answer, with an elided error -->
```json
"last_renewal_attempt": {
  "attempted_at": "2026-11-18T09:12:40Z",
  "outcome": "failed",
  "error": "Certificate renewal failed: ... DNS problem: NXDOMAIN looking up TXT for _acme-challenge.app.example.com",
  "hint": "The CA could not verify the DNS TXT record: check that it was created in the name's zone and has had time to propagate. The previous certificate is still in place.",
  "ca_failure": "validation"
}
```

`outcome` is `failed`, the only outcome kept. `error` is what the renewal raised,
certbot's output included, up to 2000 characters. `hint` is the one the renewal
job gives for the same error (`GET /api/certificates/jobs/<job_id>`), and always ends with
"The previous certificate is still in place.": a failed renewal leaves the served
certificate as it was. The field is `null` when no renewal has failed, after a
renewal that happened, and once a reissue or an upload has replaced the
certificate it was about. A domain busy with another operation is not a failed
renewal and leaves nothing. Since API contract **2.70**.

`ca_failure` says what the CA's answer, in the whole error (not only the 2000
characters kept), shows went wrong. The first that matches, in this order:

| `ca_failure` | When the error says |
| --- | --- |
| `null` | The CA's directory could not be reached (urllib3's own words), or nothing shows the CA answered: a renewal with no certbot lineage, a certificate that already exists, a DNS provider refusing CertMate's credentials. |
| `rate_limit` | A rate limit: `rateLimited`, Let's Encrypt's "too many certificates", "too many failed authorizations", "too many new orders", "too many new registrations", or its rate-limits page. |
| `other` | The CA's own fault, not a refusal, checked next: `serverInternal`, `badNonce`, "service is down for maintenance", "had an internal error", also inside "Error creating new order :: ...". |
| `account` | The account or its registration was refused: "unable to register an account", `invalidContact`, `unsupportedContact`, `invalidEmail`, "invalid email address", `accountDoesNotExist`, `externalAccountRequired`. |
| `order` | The order was refused at new-order or at finalize: "Error creating new order", "Error finalizing order", "forbidden by policy", `rejectedIdentifier`, `caa` or a CAA record, `badCSR`. |
| `validation` | A challenge failed at the CA: "Some challenges have failed", "DNS problem", "Invalid response from", the `unauthorized`, `connection`, `dns` and `incorrectResponse` problem types. |
| `other` | Last: any other ACME problem document (`urn:ietf:params:acme:error:`). |

A record kept before the field is classified from the error it kept. Since
API contract **2.74**.

##### Is it a staging certificate?

`staging` is `true` when what CertMate records for the certificate is a staging
CA, whose certificates browsers do not trust: `ca_provider` is
`letsencrypt_staging`, or the certificate was recorded with the staging flag.
Before 2.12.0 a Let's Encrypt staging certificate was recorded as `ca_provider`
`letsencrypt` with that flag, and it still renews from staging, so `ca_provider`
alone does not tell it from production. For an imported certificate
`ca_provider` is the CA it renews from and nothing records who issued it, so an
imported staging certificate set to renew from production answers `false`.
Since API contract **2.74**.

##### Deprecated fields

Six fields of a certificate have always been `null`: `total_issued`, `total_active`,
`total_expired`, `total_revoked`, `latest_issuance` and `oldest_active_issuance`.
They were declared when the models were rewritten for 2.2 and nothing has ever
filled them: CertMate keeps no ledger of issuances for them to summarise, it does not
revoke public certificates (so `total_revoked` is not something it can know), and the
date of the latest issuance is `renewed_at`, or `created_at` for a certificate that has
not been renewed.

They are **deprecated**, and **removed by the next major of the API contract (3.0)**,
which is tracked in [#1114](https://github.com/fabriziosalmi/certmate/issues/1114). Until then they are
still sent, as `null`, so nothing that reads them breaks; stop reading them. Deprecating
does not move the contract version; the removal does.

#### Import an existing server certificate

`POST /api/certificates/import` — requires **operator**. Stores a valid certificate
without contacting the CA or issuing a replacement. This is useful when issuance
is paid, for example with Sectigo. The dashboard offers **Import an existing
certificate** in the Server certificate creation form.

Selecting or dropping the leaf certificate shows a CN/SAN identity preview before
import, sending only that public certificate while the selection is incomplete.
Selected files are yellow. Once all three files are selected, the dashboard sends
the certificate, chain and private key to check their signatures, dates and key
match without saving or issuing anything. A valid bundle turns all three tiles
green; replacing a file clears that verdict and checks again. Import still repeats
validation and checks the renewal configuration before saving.

Available since API contract **2.45**. Certificate reads also expose
`ca_account_id` and `imported_at`; the latter is null once the imported certificate
is replaced by issuance. Until then, the dashboard labels the configured CA as
**Renewal**, rather than claiming it issued the uploaded certificate.

Send a JSON object with:

| Field | Purpose |
| --- | --- |
| `domain` | Optional primary identity, one of the certificate's DNS names. Defaults to its first DNS name. For an external certificate, see below. |
| `auto_renew` | Optional JSON boolean, default `true`. Saved with the domain registration. `false` prevents automatic renewal from the first sweep. |
| `certificate` | Exactly one leaf certificate, in PEM format. |
| `chain` | PEM CA certificates in issuer order (intermediate first). The root is optional. |
| `private_key` | Matching, unencrypted RSA or ECDSA private key in PEM format. |
| `ca_provider`, `ca_account_id` | Configured CA and account for the **next renewal**, not necessarily the current issuer. |
| `challenge_type` | `dns-01`, `http-01`, or Sectigo `prevalidated`. Defaults to settings. |
| `dns_provider`, `account_id` | Configured DNS provider/account for DNS-01 renewal. |
| `domain_alias`, `alias_dns_provider` | Optional DNS-01 alias configuration. |
| `acme_profile` | Optional ACME profile for renewal. Omitted: inherit the selected CA account's default at import. Empty string: use the CA's own default. |

Each PEM is limited to **64 KiB**. CertMate checks validity dates of the leaf and
supplied chain, key correspondence, TLS server key usage, chain signatures and
CA constraints. SANs and key shape are derived from the certificate; every DNS name must be in the
caller's scope. Supported keys are RSA 2048/3072/4096 and ECDSA P-256/P-384.
Issuer authentication purposes and DNS name constraints are enforced throughout
the supplied chain. Non-DNS name constraints and wildcard certificates with name
constraints are explicitly rejected because those combinations are not supported.
Unsupported critical extensions are also rejected, including certificate-policy
constraints. An explicit extended key usage must include TLS server authentication,
including on CA certificates; `anyExtendedKeyUsage` alone is not sufficient.
HTTP-01 cannot renew a wildcard. Public trust and OCSP/CRL revocation are **not**
checked; private CAs and chains without a root are allowed. Configure providers
before importing; checking configuration does not test live CA authorization or
DNS credentials.

For an alias hosted by a different DNS provider, omitting `account_id` lets each provider
use its own default account; the alias provider must support CertMate's DNS hook.

Returns **201** with `domain`, `san_domains`, and an optional `storage_warning`.
Malformed/invalid bundles or renewal configuration return **400**. An existing
local certificate directory or certificate in the configured backend returns
**409**: imports never overwrite it. Unauthenticated/insufficiently privileged
callers receive **401/403**.

If renewal registration cannot be saved, the response is **500**, not **201**,
and any published certificate files are preserved. Restore settings persistence;
the automatic renewal sweep can renew and re-register the disk-only certificate
when due. Re-importing it returns **409** and never overwrites it.

The imported bundle is available for downloads and uses the configured storage
backend. No Certbot lineage is fabricated on import. The first renewal obtains
a certificate through the selected CA/challenge and creates a normal lineage;
the imported certificate keeps serving if issuance fails. Later renewals use
that lineage normally. Automatic renewal follows the usual renewal policy, so
a certificate already inside its renewal window may renew at the next sweep;
set `auto_renew: false` at import (or disable the dashboard switch) if that is not wanted.
An opted-out import remains opted out even if settings registration fails.
A non-forced manual renewal
outside the window does not issue a replacement.

Use HTTPS for imports: the upload contains the private key. It is stored with
restricted filesystem permissions, never returned by the import response or
written to the import audit record.

##### External certificates: no CA

Some certificates come from a CA CertMate cannot reach: a vendor portal, an
internal CA without ACME, a certificate bought elsewhere. Send `"external": true`
to import one that CertMate stores, lists, downloads, deploys and watches for
expiry, and **never** issues, renews or reissues. Available since API contract
**2.46**. In the dashboard, it is **Import an existing certificate** with
**Renewal** set to **Not by CertMate**; the form then asks nothing about a CA.

<!-- request: POST /api/certificates/import -->
```json
{
  "certificate": "-----BEGIN CERTIFICATE-----\n...",
  "chain": "-----BEGIN CERTIFICATE-----\n...",
  "private_key": "-----BEGIN PRIVATE KEY-----\n...",
  "external": true
}
```

The request carries no renewal configuration. Sending any of `ca_provider`,
`ca_account_id`, `challenge_type`, `dns_provider`, `account_id`, `domain_alias`,
`alias_dns_provider` or `acme_profile` with `external` is **400**, and so is
`auto_renew: true`; omitted, `auto_renew` is `false`. The bundle is validated as
for any import, and the certificate must name nothing but DNS names and IP
addresses (no e-mail addresses or URIs), with an RSA key of at least 2048 bits
or an ECDSA key on P-256, P-384 or P-521.

Since API contract **2.78**, a certificate from a private CA may name its host
by a single label (`my-host-name`) and by its IPv4 or IPv6 address beside its
domain. Each name must be well formed: a domain, one LDH label (not one that
reads as an address, such as `167772165`), or an address, which is stored in
canonical text (`2001:db8::1`). The certificate is filed under one name, its
primary: a DNS name with a domain, or an IPv4 address, filed as `ip-a-b-c-d`
as for an IP certificate. `domain` picks it, as a name or an address; omitted,
it is the certificate's first DNS name with a domain, and its first IPv4
address only when it has no such name. Single labels and IPv6 addresses
are additional names only, so a certificate with nothing else is **400**: "An
external certificate needs one name CertMate can file it under: a DNS name
with a domain, or an IPv4 address". Every name must be in the caller's scope,
and a scope entry is a DNS name, so a key restricted to domains cannot import a
certificate that carries a single label or an address. The preview with
`external: true` and the replacement below check the same way. A certificate
renewed through a CA still takes DNS names with a domain only.

A name may belong to one certificate only. If any name of the import is
already covered by a certificate CertMate manages, as its domain or as a SAN
(an address as the address an IP certificate is served at, too),
including a domain registered with no certificate yet, the import is
**409** `NAMES_ALREADY_MANAGED`. Names are compared exactly, without case: a
wildcard conflicts with the same wildcard, not with the names it matches. The
message lists only names of the import, never the other certificate. When
CertMate cannot read the names of a certificate it manages, the import is
refused the same way rather than risk a duplicate.

Returns **201** with `domain`, `san_domains`, `external: true` and an optional
`storage_warning`. The certificate reads with `external: true`, `auto_renew:
false`, and `null` CA and DNS fields; its `renewal_info` status is `external`.
Since API contract **2.47** its `renews_at` is `null`, since nothing renews it,
and `needs_renewal` is `true` only when its private key is missing or does not
match.
`certificate_created` is published with `imported: true` and `external: true`.

Afterwards, every path that would ask a CA for it answers **409**
`EXTERNAL_CERTIFICATE`: renew (forced or not, sync or async), reissue, create
for the same domain, and turning automatic renewal on.

Its names stay its own. Since API contract **2.48**, a create (sync, async,
from a CSR, or in a batch), a reissue or an import through a CA that names any
DNS name an external certificate covers, as its domain or a SAN, answers
**409** `NAMES_ALREADY_MANAGED`, listing only the names of the request. Names
compare as for the import, so a wildcard conflicts only with the same
wildcard. An adoption is refused by its plan, which reads `available: false`
with the reason, so adopting it is **400** `ADOPTION_UNAVAILABLE`; it is the
409 when the collision appears between the plan and the issuance. Two
certificates CertMate issues may still share a name. An external certificate
whose names cannot be read keeps its own domain, and does not stop other
issuance. Turning it off still
answers **200**. The renewal sweep counts it under `external` and leaves it
alone, with or without its settings entry. Expiry warnings say that nothing
renews it. Its owner puts the next certificate in its place by uploading it, below.

##### Replace an external certificate

`POST /api/certificates/<domain>/replace` requires **operator**. It puts an
uploaded certificate, chain and key in place of an external certificate: what a
renewal is for a certificate a CA renews, done by its owner. Available since API
contract **2.47**. In the dashboard, an external certificate is marked
**External**, and its row and detail panel offer **Replace certificate** where
another certificate has renew and reissue.

<!-- request: POST /api/certificates/<domain>/replace -->
```json
{
  "certificate": "-----BEGIN CERTIFICATE-----\n...",
  "chain": "-----BEGIN CERTIFICATE-----\n...",
  "private_key": "-----BEGIN PRIVATE KEY-----\n...",
  "allow_earlier_expiry": false
}
```

The bundle is checked as for an external import, and the certificate must name
`<domain>`: that name is the certificate's identity, so a new primary name means
deleting it and importing again. Its other names may change. A name it adds that
another managed certificate already covers is **409** `NAMES_ALREADY_MANAGED`,
and a name it drops is free afterwards. Every name must be in the caller's scope.

Refused with **409**, and nothing changes:

| `code` | When |
| --- | --- |
| `CERTIFICATE_NOT_EXTERNAL` | The certificate is renewed through a CA. Only an external certificate is replaced by upload. |
| `REPLACEMENT_UNCHANGED` | The upload is the certificate already in place. |
| `REPLACEMENT_EXPIRES_EARLIER` | The upload expires before the certificate in place. Send `"allow_earlier_expiry": true` if that is meant; the check is there against uploading an old file by mistake. |
| `CERTIFICATE_HAS_LINEAGE` | The certificate's directory holds a certbot lineage, which the startup reconcile would copy back over the upload. |

An unknown domain is **404** `CERTIFICATE_NOT_FOUND`, whatever the upload
names. A served certificate that cannot be read is not compared and is
replaced: the upload is how it gets repaired.

Returns **200** with `domain`, `san_domains`, `replaced_at` and an optional
`storage_warning`. The four files are published together, as a renewal
publishes them; the storage backend copy and the PFX follow, and the metadata
keeps the deployment probe, notes, tags and `imported_at`. If either record of
the external marker had been lost, the replacement writes it back.
`certificate_renewed` is published with `replaced: true` and `external: true`,
so deploy hooks run with `CERTMATE_EVENT=renewed`. The certificate then reads
with the new expiry and `replaced_at`.

#### Reissue every certificate that lost its key

**Endpoint**: `POST /api/certificates/reissue-keyless` — operator

Restoring a share-safe backup leaves certificates with **no private key
anywhere** (a renewal of one answers `REISSUE_REQUIRED`). This queues a reissue
for each of them, with the configuration its metadata records, at a pace: at
most `limit` per call (default 10, at most 50) on the async executor, which
runs two at a time. Call it again for the rest once the queued jobs finish.

<!-- request: POST /api/certificates/reissue-keyless -->
```json
{ "limit": 10 }
```

Answers `202` when something was queued, `200` when there was nothing to do:

<!-- response: POST /api/certificates/reissue-keyless 202 -->
```json
{
  "queued": [{"domain": "a.example.com", "job_id": "…", "status_url": "/api/certificates/jobs/…"}],
  "remaining": ["k.example.com"],
  "refused": [{"domain": "x.example.com", "reason": "out of scope"}],
  "next_step": "1 more certificate(s) need a reissue. Call this again once the queued jobs finish."
}
```

A scoped API key only sees and reissues its own domains. A full queue stops
the loop, and what was not queued is in `remaining`. With async issuance off
the answer is `503 ASYNC_ISSUANCE_DISABLED`. Since API contract **2.27**.

For an unattended instance, `"auto_reissue_keyless": true` in `settings.json`
lets the nightly renewal sweep do this itself, at most
`auto_reissue_keyless_per_sweep` per sweep (default 5, clamped 1-50). It is
off by default, because a reissue changes the key and deploy hooks ship it.

#### Turn automatic renewal on or off

**Endpoint**: `PUT /api/certificates/<domain>/auto-renew` — operator

<!-- request: PUT /api/certificates/<domain>/auto-renew -->
```json
{ "enabled": false }
```

`enabled` is a JSON boolean. Answers `{"message", "domain", "auto_renew"}`.
The body must be a JSON object sent as `application/json`: anything else, a
body sent without that content type included, is `400 INVALID_REQUEST`, since
API contract **2.89**; before, such a body answered
`500 AUTO_RENEW_UPDATE_FAILED`.
A missing `enabled` is `400 AUTO_RENEW_FLAG_REQUIRED`; a domain that is not
tracked in settings is `404 DOMAIN_NOT_IN_SETTINGS`, because only those have a
renewal flag to toggle. Turning it on for an external certificate is
`409 EXTERNAL_CERTIFICATE`. The change is audited and published on the event
stream as `certificate_auto_renew_changed`.
An imported certificate whose domain is busy answers `409 DOMAIN_OPERATION_IN_PROGRESS`;
ordinary certificates can still be toggled during issuance. A failed settings save
answers `500 AUTO_RENEW_UPDATE_FAILED`. If settings were saved but the import's
recovery metadata could not be updated, the same code explicitly reports that partial
success; retry the toggle to synchronize the recovery copy.

#### Change a certificate's probe, notes or tags

**Endpoint**: `PATCH /api/certificates/<domain>` — operator

<!-- request: PATCH /api/certificates/<domain> -->
```json
{
  "notes": "Order 4711, installed by hand on lb-2",
  "tags": ["production", "customer-x", "loadbalancer"]
}
```

Send only what should change. A key that is absent is left alone; `null` removes
it. The same request also carries the DNS provider fields
(`dns_provider`, `account_id`, `alias_dns_provider`) and the deployment probe
(`deployment_host`, `deployment_port`, `deployment_protocol`), and at least one
of them is required.

`notes` and `tags` record what CertMate cannot know on its own: where a
certificate was installed by hand, which ticket it was issued for, who owns it.
They are returned by `GET /api/certificates` and `GET /api/certificates/<domain>`
(`notes` is `null` and `tags` is `[]` when there is nothing), shown in the
dashboard, and searched by the ⌘K palette. They stay with the certificate
through renewal, Edit & Reissue and backup restore, and every change is written
to the audit log.

- `notes` is free text of up to 2,000 characters, with no control characters
  other than a line break or a tab. An empty note removes it. The audit log
  records that a note was set and how long it is, not what it says.
- `tags` is a list of at most 20 tags. A tag is 1-32 characters from letters,
  digits and `. _ - : /`, starting with a letter or a digit, and is stored in
  lower case, so `Prod` and `prod` are one tag. The audit log records the tags
  before and after. An empty list removes them.

A value that does not fit is `400` with the reason, and nothing is changed,
including the other keys in the same request. Answers
`{"message", "domain", "dns_provider", "alias_dns_provider", "account_id"}` plus
the probe fields or `notes` and `tags` when the request named them. Since API
contract **2.33**; `deployment_host` is returned by the certificate reads from the
same version, where it had been accepted here and never shown.

Tags reach [deploy hooks](deploy-hooks.md#environment-variables-passed-to-your-command)
as `CERTMATE_TAGS`.

#### Check DNS-01 alias records

**Endpoints**:
`POST /api/certificates/check-dns-alias` — viewer, before a certificate exists;
`GET /api/certificates/<domain>/dns-alias-check` — viewer, for one that does.

With DNS alias mode the `_acme-challenge` record of each name is a CNAME into a
zone CertMate can write. These check that every CNAME is in place, before the
order rather than after the CA fails to find the TXT record.

<!-- request: POST /api/certificates/check-dns-alias -->
```json
{
  "domain": "example.com",
  "domain_alias": "validation.example.org",
  "san_domains": ["www.example.com"],
  "wildcard": false
}
```

`domain` and `domain_alias` are required for the `POST`; `wildcard: true` adds
`*.<domain>` to the names. The `GET` reads both from the certificate and answers
`400` when it does not use alias mode. Every name is checked against the
caller's scope.

<!-- response: POST /api/certificates/check-dns-alias 200 -->
```json
{
  "domain": "example.com",
  "domain_alias": "validation.example.org",
  "ok": false,
  "checks": [
    {
      "source": "_acme-challenge.example.com",
      "expected_target": "_acme-challenge.validation.example.org",
      "found_targets": [],
      "status": "missing",
      "ok": false,
      "error": null
    }
  ]
}
```

`status` per check is `ok`, `missing` (no CNAME), `mismatch` (a CNAME to
somewhere else) or `error` (the lookup failed, with `error` saying why). The
top-level `ok` is true only when there is at least one check and every one is
`ok`.

#### Check CAA before issuing

**Endpoint**: `POST /api/certificates/check-caa` — viewer, since API contract **2.5**

What the CAA records (RFC 8659) say about issuing a set of names from a given
CA. A CAA record names the CAs allowed to issue for a domain, and a CA must
refuse when it is not named — so a record that names a different CA turns
into a failed order, or a failed renewal weeks later.

<!-- request: POST /api/certificates/check-caa -->
```json
{
  "domain": "example.com",
  "san_domains": ["www.example.com"],
  "ca_provider": "letsencrypt",
  "challenge_type": "dns-01"
}
```

`ca_provider` and `challenge_type` default to the ones in settings. At most
100 names per request. A scoped key gets `403 DOMAIN_OUT_OF_SCOPE` for any name
outside its scope, as the DNS-alias check does.

**Response** (200 OK):

<!-- response: POST /api/certificates/check-caa 200 -->
```json
{
  "status": "forbidden",
  "ca_provider": "letsencrypt",
  "identifiers": ["letsencrypt.org"],
  "domains": [
    {
      "domain": "example.com",
      "status": "forbidden",
      "relevant_name": "example.com",
      "records": ["0 issue \"pki.goog\""],
      "reason": "example.com issue allows only pki.goog"
    }
  ],
  "message": "CAA: example.com issue allows only pki.goog, so Let's Encrypt (letsencrypt.org) will refuse example.com. Add a record such as example.com. CAA 0 issue \"letsencrypt.org\" or choose a CA the record names.",
  "suggested_record": "example.com. CAA 0 issue \"letsencrypt.org\""
}
```

| `status` | meaning |
| :--- | :--- |
| `allowed` | a record names this CA, or the records restrict nothing relevant |
| `no_policy` | no CAA records anywhere up the tree: any CA may issue |
| `forbidden` | records exist and none authorises this CA (for this challenge type, when `validationmethods` is set) |
| `unknown` | the lookup failed; a CA that gets the same answer refuses too |
| `not_applicable` | a private CA: whether it checks CAA is its operator's choice |

The top-level `status` is the most severe across all names. Wildcard names are
judged by `issuewild` when the record set has any. The lookup climbs from each
name towards the TLD and uses the first name that has records, as a CA does.

**This advises, it never gates.** CertMate's resolver is not the CA's —
split-horizon DNS, a record changed a minute ago — and the create endpoint does
not consult it. When an issuance or a renewal does fail and a CAA record
refuses the CA, the same sentence as `message` is appended to the error.

### Client certificates

#### Rebuild the client certificate authority

**Endpoint**: `POST /api/client-certs/ca/reset` (admin), since API contract **2.3**

The private CA that signs client certificates is generated once, on first
start, and its subject comes from `client_ca_subject` in settings:

<!-- illustration: the client_ca_subject object of the settings file -->
```json
{
  "client_ca_subject": {
    "country": "IT",
    "state": "Liguria",
    "organization": "Acme SpA",
    "organizational_unit": "IT Security",
    "common_name": "Acme Client CA"
  }
}
```

Send it with `POST /api/settings` like any other settings key.

On a fresh install the CA exists before anything could have been sent, so the
same five fields can also come from the environment:
`CERTMATE_CLIENT_CA_COUNTRY`, `CERTMATE_CLIENT_CA_STATE`,
`CERTMATE_CLIENT_CA_ORGANIZATION`, `CERTMATE_CLIENT_CA_ORGANIZATIONAL_UNIT` and
`CERTMATE_CLIENT_CA_COMMON_NAME`. A variable left unset or empty keeps the
default for its field, and `client_ca_subject`, when present, takes precedence.
[Configuration](./configuration.md#client-certificates) has the details.

`country` is an ISO 3166-1 alpha-2 code and anything else is refused before a
key is written. A field left empty is omitted from the subject rather than
written as an empty attribute; `common_name` falls back to `CertMate CA`. An
instance that configures nothing keeps the subject it has always had.

That setting is read **when the CA is created and never again**, and so are
the variables, because re-reading them would mean an edit in Settings or a
redeploy silently replacing the CA, after which every client certificate ever
issued would stop verifying. Changing the subject afterwards is this endpoint.

**Request**:

<!-- request: POST /api/client-certs/ca/reset -->
```json
{
  "confirm": "reset-client-ca",
  "subject": { "country": "IT", "organization": "Acme SpA", "common_name": "Acme Client CA" }
}
```

`confirm` is a typed phrase rather than a boolean, because `{"confirm": true}`
is what a mis-sent form or a retried request produces and neither means
"discard every certificate we have issued". `subject` is optional; omit it to
rebuild with the subject resolved at start — `client_ca_subject`, else the
`CERTMATE_CLIENT_CA_*` variables, else the default. So after changing the
variables, a restart and a reset without `subject` applies them.

`key_algorithm` is optional too, since API contract **2.65**: `rsa-4096`, `ecdsa-p256` or
`ecdsa-p384`, the new CA's key, and since **2.80** `ml-dsa-44`, `ml-dsa-65` or `ml-dsa-87`
for a post-quantum root (see [post-quantum](./post-quantum.md)). Omit it to rebuild with the key the instance was started
with, `CERTMATE_CLIENT_CA_KEY_ALGORITHM` or else `rsa-4096`. A P-384 CA signs with SHA-384, an ML-DSA CA with ML-DSA itself (no separate hash),
every other with SHA-256. Anything else is refused with 400 before the CA is touched.

**What it does.** Backs up the existing CA, generates a new one, and removes
every client certificate the old CA signed, because nothing can verify them
any more. It republishes the CRL, which was signed by the old key and is
therefore unverifiable the moment that key changes. It writes an audit record.

**What it does not touch.** Server certificates, settings and DNS accounts.

**Afterwards**, distribute the new CA certificate to everything that trusted
the old one, and reissue the client certificates you still need. Any CRL or
OCSP response published for the previous CA can no longer be verified.


#### 1. Create Certificate

**Endpoint**: `POST /api/client-certs/create`

Create a new client certificate.

**Request**:
<!-- request: POST /api/client-certs/create -->
```json
{
 "common_name": "user@example.com",
 "email": "user@example.com",
 "organization": "ACME Corp",
 "organizational_unit": "Engineering",
 "cert_usage": "api-mtls",
 "days_valid": 365,
 "generate_key": true,
 "notes": "Production certificate"
}
```

**Parameters**:
- `common_name` (required) - Certificate subject
- `email` (optional) - Email address
- `organization` (optional) - Organization name (default:
  `CERTMATE_CLIENT_CERT_DEFAULT_ORGANIZATION`, or `CertMate`)
- `organizational_unit` (optional) - Department name (default:
  `CERTMATE_CLIENT_CERT_DEFAULT_ORGANIZATIONAL_UNIT`, or `Users`)
- `cert_usage` (optional) - Usage type: `api-mtls`, `vpn`, or custom
- `days_valid` (optional) - Validity in days (default: 365)
- `generate_key` (optional) - Generate private key (default: true)
- `country` (optional) - Subject country, a two-letter code (default:
  `CERTMATE_CLIENT_CERT_DEFAULT_COUNTRY`, or `CH`)
- `state` (optional) - Subject state or province (default:
  `CERTMATE_CLIENT_CERT_DEFAULT_STATE`, or `Switzerland`)
- `notes` (optional) - Additional notes
- `key_type` (optional, since **2.64**) - `rsa` or `ecdsa`: the key CertMate
  generates. With `key_size` (`2048`, `3072`, `4096`) for RSA or
  `elliptic_curve` (`secp256r1`, `secp384r1`) for ECDSA. Left out, the
  `client_cert_key_type` setting applies, RSA 2048 by default. Refused with 400
  beside a `csr`. A renewal keeps the kind of key
  ([Configuration](./configuration.md#the-key-of-a-client-certificate)). CertMate does not
  generate an ML-DSA key; a `csr` may carry one. Since API contract **2.82**, the record of
  a certificate whose key is ML-DSA has `key_type` `ml-dsa-44`, `ml-dsa-65` or `ml-dsa-87`,
  with `key_size` and `elliptic_curve` null; before, all three were null.

Left out or left blank, each of these four takes its default, and so does a
CSV batch row that leaves its column out or empty. A renewal does not: it
re-issues with the subject the certificate was issued with, so a default
changed since then does not reach it.

**Response** (201 Created):
<!-- response: POST /api/client-certs/create 201 -->
```json
{
  "identifier": "user-example.com-3f9c2a71",
  "paths": {
    "certificate": "/app/data/certs/client/api/user-example.com-3f9c2a71/user-example.com-3f9c2a71.crt",
    "private_key": "/app/data/certs/client/api/user-example.com-3f9c2a71/user-example.com-3f9c2a71.key",
    "csr": "/app/data/certs/client/api/user-example.com-3f9c2a71/user-example.com-3f9c2a71.csr",
    "metadata": "/app/data/certs/client/api/user-example.com-3f9c2a71/metadata.json"
  },
  "metadata": {
    "type": "client",
    "identifier": "user-example.com-3f9c2a71",
    "common_name": "user@example.com",
    "email": "user@example.com",
    "organization": "ACME Corp",
    "organizational_unit": "Engineering",
    "country": "CH",
    "state": "Switzerland",
    "cert_usage": "api-mtls",
    "key_type": "rsa",
    "key_size": 2048,
    "elliptic_curve": null,
    "key_usage": [
      "digitalSignature",
      "keyEncipherment"
    ],
    "extended_key_usage": [
      "clientAuth"
    ],
    "created_at": "2026-10-03T09:14:02.481217Z",
    "expires_at": "2027-10-03T09:14:02.481222Z",
    "days_valid": 365,
    "serial_number": "106344602611902843865865504921679461731856720169",
    "subject_alt_names": [],
    "renewal_enabled": true,
    "renewal_threshold_days": 30,
    "csr_required": false,
    "ca_used": "internal",
    "revoked": false,
    "revoked_at": null,
    "reason_revoked": null,
    "crl_entry_serial": null,
    "notes": "Production certificate"
  }
}
```

`metadata` is the certificate's record, the same object `GET /api/client-certs/<identifier>`
answers with. Since API contract **2.49** it carries `country` and `state`, the C and ST
of the certificate's subject. Since **2.56** it carries `subject_alt_names`, each SAN of the
certificate as `Type:value`, and a certificate issued from a CSR (`generate_key` false)
records the CSR's subject as `common_name`, `email`, `organization` and
`organizational_unit`, since that is what the CA signs, not the fields sent beside it. The `identifier` is the common name made safe for a path, and eight hex
characters. Its dates (`created_at`, `expires_at`, and later `revoked_at` and
`superseded_at`) are UTC with a `Z`, like every date-time ([Date-times](#date-times)).

`paths` is **deprecated**, and **removed by the next major of the API contract (3.0)**
([#1114](https://github.com/fabriziosalmi/certmate/issues/1114)). The four entries are where the files
sit on the server's disk, which a client cannot open; the files themselves come from
`GET /api/client-certs/<identifier>/download/<type>`. Until then it is still sent; stop
reading it. `private_key` is `null` when the request set `generate_key` to false.

**Example**:
```bash
curl -X POST http://localhost:8000/api/client-certs/create \
 -H "Authorization: Bearer TOKEN" \
 -H "Content-Type: application/json" \
 -d '{
 "common_name": "user@example.com",
 "email": "user@example.com",
 "organization": "ACME Corp",
 "cert_usage": "api-mtls",
 "days_valid": 365
 }'
```

---

#### 2. List Certificates

**Endpoint**: `GET /api/client-certs`

List all client certificates with optional filtering.

**Query Parameters**:
- `usage` (optional) - Filter by usage type (e.g., `api-mtls`)
- `revoked` (optional) - Filter by status (`true` or `false`)
- `search` (optional) - Search in common name

**Response** (200 OK):
<!-- response: GET /api/client-certs 200 -->
```json
{
  "certificates": [
    {
      "type": "client",
      "identifier": "user-example.com-8d41e0b6",
      "common_name": "user@example.com",
      "email": "user@example.com",
      "organization": "ACME Corp",
      "organizational_unit": "Engineering",
      "country": "CH",
      "state": "Switzerland",
      "cert_usage": "api-mtls",
      "key_type": "rsa",
      "key_size": 2048,
      "elliptic_curve": null,
      "key_usage": [
        "digitalSignature",
        "keyEncipherment"
      ],
      "extended_key_usage": [
        "clientAuth"
      ],
      "created_at": "2027-09-04T02:00:11.904130Z",
      "expires_at": "2028-09-03T02:00:11.904134Z",
      "days_valid": 365,
      "serial_number": "38880296300846741349714468885652733141547560996",
      "subject_alt_names": [],
      "renewal_enabled": true,
      "renewal_threshold_days": 30,
      "csr_required": false,
      "ca_used": "internal",
      "revoked": false,
      "revoked_at": null,
      "reason_revoked": null,
      "crl_entry_serial": null,
      "notes": "Renewal of user-example.com-3f9c2a71"
    },
    {
      "type": "client",
      "identifier": "user-example.com-3f9c2a71",
      "common_name": "user@example.com",
      "email": "user@example.com",
      "organization": "ACME Corp",
      "organizational_unit": "Engineering",
      "country": "CH",
      "state": "Switzerland",
      "cert_usage": "api-mtls",
      "key_type": "rsa",
      "key_size": 2048,
      "elliptic_curve": null,
      "key_usage": [
        "digitalSignature",
        "keyEncipherment"
      ],
      "extended_key_usage": [
        "clientAuth"
      ],
      "created_at": "2026-10-03T09:14:02.481217Z",
      "expires_at": "2027-10-03T09:14:02.481222Z",
      "days_valid": 365,
      "serial_number": "106344602611902843865865504921679461731856720169",
      "subject_alt_names": [],
      "renewal_enabled": false,
      "renewal_threshold_days": 30,
      "csr_required": false,
      "ca_used": "internal",
      "revoked": false,
      "revoked_at": null,
      "reason_revoked": null,
      "crl_entry_serial": null,
      "notes": "Production certificate",
      "superseded_by": "user-example.com-8d41e0b6",
      "superseded_at": "2027-09-04T02:00:11.912558Z"
    },
    {
      "type": "client",
      "identifier": "laptop-17-c02e94d5",
      "common_name": "laptop-17",
      "email": "",
      "organization": "ACME Corp",
      "organizational_unit": "IT",
      "cert_usage": "vpn",
      "key_type": "rsa",
      "key_size": 2048,
      "elliptic_curve": null,
      "key_usage": [
        "digitalSignature",
        "keyEncipherment"
      ],
      "extended_key_usage": [
        "clientAuth"
      ],
      "created_at": "2026-08-12T15:41:27.118346Z",
      "expires_at": "2027-08-12T15:41:27.118350Z",
      "days_valid": 365,
      "serial_number": "571206345791062948120556172980012647738192614",
      "subject_alt_names": [],
      "renewal_enabled": true,
      "renewal_threshold_days": 30,
      "csr_required": false,
      "ca_used": "internal",
      "revoked": true,
      "revoked_at": "2026-09-30T08:02:51.733905Z",
      "reason_revoked": "key_compromise",
      "crl_entry_serial": null,
      "notes": ""
    }
  ],
  "total": 3
}
```

**Examples**:
```bash
# List all certificates
curl http://localhost:8000/api/client-certs \
 -H "Authorization: Bearer TOKEN"

# Filter by usage type
curl "http://localhost:8000/api/client-certs?usage=api-mtls" \
 -H "Authorization: Bearer TOKEN"

# List only revoked
curl "http://localhost:8000/api/client-certs?revoked=true" \
 -H "Authorization: Bearer TOKEN"

# Search by common name
curl "http://localhost:8000/api/client-certs?search=user1" \
 -H "Authorization: Bearer TOKEN"
```

---

#### 3. Get Certificate Details

**Endpoint**: `GET /api/client-certs/<identifier>`

Get complete metadata for a certificate. This one was renewed: a certificate a renewal
replaced carries `superseded_by` (the identifier of its successor) and `superseded_at`,
and its `renewal_enabled` is `false`, so the renewal sweep never picks it again. A
certificate that was never replaced has neither field.

`crl_entry_serial` is **deprecated**, and **removed by the next major of the API contract
(3.0)** ([#1114](https://github.com/fabriziosalmi/certmate/issues/1114)). It is written as `null`
when the certificate is created and nothing has ever set it, revocation included; the CRL
lists a revoked certificate by its `serial_number`. Until then it is still sent, as `null`;
stop reading it.

**Response** (200 OK):
<!-- response: GET /api/client-certs/<identifier> 200 -->
```json
{
  "type": "client",
  "identifier": "user-example.com-3f9c2a71",
  "common_name": "user@example.com",
  "email": "user@example.com",
  "organization": "ACME Corp",
  "organizational_unit": "Engineering",
  "country": "CH",
  "state": "Switzerland",
  "cert_usage": "api-mtls",
  "key_type": "rsa",
  "key_size": 2048,
  "elliptic_curve": null,
  "key_usage": [
    "digitalSignature",
    "keyEncipherment"
  ],
  "extended_key_usage": [
    "clientAuth"
  ],
  "created_at": "2026-10-03T09:14:02.481217Z",
  "expires_at": "2027-10-03T09:14:02.481222Z",
  "days_valid": 365,
  "serial_number": "106344602611902843865865504921679461731856720169",
  "subject_alt_names": [],
  "renewal_enabled": false,
  "renewal_threshold_days": 30,
  "csr_required": false,
  "ca_used": "internal",
  "revoked": false,
  "revoked_at": null,
  "reason_revoked": null,
  "crl_entry_serial": null,
  "notes": "Production certificate",
  "superseded_by": "user-example.com-8d41e0b6",
  "superseded_at": "2027-09-04T02:00:11.912558Z"
}
```

**Example**:
```bash
curl http://localhost:8000/api/client-certs/user-example.com-3f9c2a71 \
 -H "Authorization: Bearer TOKEN"
```

---

#### 4. Download Certificate Files

**Endpoint**: `GET /api/client-certs/<identifier>/download/<type>`

Download certificate, private key, or CSR file.

**Parameters**:
- `identifier` - Certificate ID
- `type` - File type: `crt`, `key`, `csr`, or `pfx` (encrypted PKCS#12; requires a PFX password set in Settings, operator role)

A certificate issued from a CSR has no private key in CertMate, so its `key` and `pfx`
answer 404. For `pfx` the message says so, where it said "Client certificate not found".

**Response** (200 OK):
- Content-Type: `application/octet-stream`
- File attachment with proper naming

**Examples**:
```bash
# Download certificate
curl http://localhost:8000/api/client-certs/user-example.com-3f9c2a71/download/crt \
 -H "Authorization: Bearer TOKEN" \
 -o certificate.crt

# Download private key
curl http://localhost:8000/api/client-certs/user-example.com-3f9c2a71/download/key \
 -H "Authorization: Bearer TOKEN" \
 -o private.key

# Download CSR
curl http://localhost:8000/api/client-certs/user-example.com-3f9c2a71/download/csr \
 -H "Authorization: Bearer TOKEN" \
 -o request.csr
```

---

#### 5. Revoke Certificate

**Endpoint**: `POST /api/client-certs/<identifier>/revoke`

Revoke a certificate with optional reason (free text; `unspecified` when none is given).
Since API contract **2.72** the reason is held to one line of printable text of at most
200 characters, because it is kept in the certificate's record and in the audit hash
chain: a longer one, one with a line break or one that is not text is a `400`, and
nothing is revoked.
The answer is a message; the revocation is in the certificate's record (`revoked`,
`revoked_at`, `reason_revoked` in `GET /api/client-certs/<identifier>`), in the CRL, which
is regenerated, and in what the OCSP responder answers. A certificate that does not
exist is a `404` (a `400` before API contract **2.37**).

**Request** (optional):
<!-- request: POST /api/client-certs/<identifier>/revoke -->
```json
{
 "reason": "compromised"
}
```

**Response** (200 OK):
<!-- response: POST /api/client-certs/<identifier>/revoke 200 -->
```json
{
  "message": "Certificate revoked: user-example.com-3f9c2a71"
}
```

**Example**:
```bash
curl -X POST http://localhost:8000/api/client-certs/user-example.com-3f9c2a71/revoke \
 -H "Authorization: Bearer TOKEN" \
 -H "Content-Type: application/json" \
 -d '{
 "reason": "compromised"
 }'
```

---

#### 6. Renew Certificate

**Endpoint**: `POST /api/client-certs/<identifier>/renew`

Renew a certificate: a new certificate, with a new identifier and serial and the same
subject, usage and validity. The subject includes the country and state: before API
contract **2.49** a renewal replaced them with the default (#1256). The answer has the shape of the create answer, and the old
certificate is marked as replaced (`superseded_by`, `superseded_at`, `renewal_enabled`
false; see above). It is not revoked: it stays valid until it expires or is revoked. A
certificate that does not exist is a `404` (a `400` before API contract **2.37**).

**Response** (201 Created):
<!-- response: POST /api/client-certs/<identifier>/renew 201 -->
```json
{
  "identifier": "user-example.com-8d41e0b6",
  "paths": {
    "certificate": "/app/data/certs/client/api/user-example.com-8d41e0b6/user-example.com-8d41e0b6.crt",
    "private_key": "/app/data/certs/client/api/user-example.com-8d41e0b6/user-example.com-8d41e0b6.key",
    "csr": "/app/data/certs/client/api/user-example.com-8d41e0b6/user-example.com-8d41e0b6.csr",
    "metadata": "/app/data/certs/client/api/user-example.com-8d41e0b6/metadata.json"
  },
  "metadata": {
    "type": "client",
    "identifier": "user-example.com-8d41e0b6",
    "common_name": "user@example.com",
    "email": "user@example.com",
    "organization": "ACME Corp",
    "organizational_unit": "Engineering",
    "country": "CH",
    "state": "Switzerland",
    "cert_usage": "api-mtls",
    "key_type": "rsa",
    "key_size": 2048,
    "elliptic_curve": null,
    "key_usage": [
      "digitalSignature",
      "keyEncipherment"
    ],
    "extended_key_usage": [
      "clientAuth"
    ],
    "created_at": "2027-09-04T02:00:11.904130Z",
    "expires_at": "2028-09-03T02:00:11.904134Z",
    "days_valid": 365,
    "serial_number": "38880296300846741349714468885652733141547560996",
    "subject_alt_names": [],
    "renewal_enabled": true,
    "renewal_threshold_days": 30,
    "csr_required": false,
    "ca_used": "internal",
    "revoked": false,
    "revoked_at": null,
    "reason_revoked": null,
    "crl_entry_serial": null,
    "notes": "Renewal of user-example.com-3f9c2a71"
  }
}
```

**Example**:
```bash
curl -X POST http://localhost:8000/api/client-certs/user-example.com-3f9c2a71/renew \
 -H "Authorization: Bearer TOKEN"
```

---

#### 7. Get Statistics

**Endpoint**: `GET /api/client-certs/stats`

Get certificate usage statistics.

**Response** (200 OK):
<!-- response: GET /api/client-certs/stats 200 -->
```json
{
  "total": 100,
  "active": 85,
  "revoked": 15,
  "by_usage": {
    "api-mtls": 60,
    "vpn": 35,
    "custom-application": 5
  },
  "by_organization": {
    "ACME Corp": 92,
    "ACME Labs": 8
  },
  "ca_status": "active"
}
```

**Example**:
```bash
curl http://localhost:8000/api/client-certs/stats \
 -H "Authorization: Bearer TOKEN"
```

---

#### 8. Batch Import Certificates

**Endpoint**: `POST /api/client-certs/batch`

Create multiple certificates from CSV data in single request. `headers` is a list of
column names and `rows` a list of rows, each a list of cells; since API contract
**2.72** anything else is a `400` and nothing is created (a string for `rows` used
to make one certificate per character).

**Request**:
<!-- request: POST /api/client-certs/batch -->
```json
{
  "headers": [
    "common_name",
    "email",
    "organization",
    "cert_usage",
    "days_valid"
  ],
  "rows": [
    [
      "user1@example.com",
      "user1@example.com",
      "ACME Corp",
      "api-mtls",
      "365"
    ],
    [
      "user2@example.com",
      "user2@example.com",
      "ACME Corp",
      "vpn",
      "365"
    ],
    [
      "",
      "nobody@example.com",
      "ACME Corp",
      "api-mtls",
      "365"
    ]
  ]
}
```

**Response** (201 Created):
<!-- response: POST /api/client-certs/batch 201 -->
```json
{
  "total": 3,
  "successful": 2,
  "failed": 1,
  "errors": [
    {
      "row": 4,
      "error": "Common name is required"
    }
  ],
  "certificates": [
    {
      "identifier": "user1-example.com-0b7d13e9",
      "common_name": "user1@example.com"
    },
    {
      "identifier": "user2-example.com-e5a28f40",
      "common_name": "user2@example.com"
    }
  ]
}
```

**Example**:
```bash
curl -X POST http://localhost:8000/api/client-certs/batch \
 -H "Authorization: Bearer TOKEN" \
 -H "Content-Type: application/json" \
 -d '{
 "headers": ["common_name", "email", "organization"],
 "rows": [["user1@example.com", "user1@example.com", "ACME Corp"],
 ["user2@example.com", "user2@example.com", "ACME Corp"]
 ]
 }'
```

---

### OCSP & CRL

#### 9. OCSP Status Query

**Endpoint**: `GET /api/ocsp/status/<serial_number>`

Query certificate status via OCSP.

**Response** (200 OK):
<!-- response: GET /api/ocsp/status/<serial_number> 200 -->
```json
{
 "response_status": "successful",
 "certificate_status": "good|revoked|unknown",
 "certificate_serial": 12345678,
 "this_update": "2024-10-30T18:00:00Z",
 "next_update": null,
 "responder_name": "CertMate OCSP Responder"
}
```

**Example**:
```bash
curl http://localhost:8000/api/ocsp/status/12345678 \
 -H "Authorization: Bearer TOKEN"
```

---

#### 10. CA Certificate

**Endpoint**: `GET /api/client-certs/ca`, since API contract **2.16**

Download the CA certificate that signs this instance's client certificates —
the one a relying party has to trust in order to verify them.

Public, like the CRL below: the servers that need it have no account here,
and it is a public certificate. The CA's private key is served by nothing.

Before 2.16 there was no way to fetch it. `POST /api/client-certs/ca/reset`
was the only `/ca` route, and the only copy of the CA an operator could
obtain came inside the PKCS#12 bundle — which needs operator rights, a
configured `pfx_password`, and ships a private key alongside it.

**Response**: `ca.crt` as a PEM attachment, or `404` when no CA has been
generated yet.

**Example**:
```bash
curl http://localhost:8000/api/client-certs/ca -o ca.crt

# and, on the server that verifies the client certificates:
#   ssl_client_certificate /etc/nginx/ca.crt;   # nginx
#   SSLCACertificateFile   /etc/apache2/ca.crt; # apache
```

---

#### 11. CRL Distribution

**Endpoint**: `GET /api/crl/download/<format_type>`

Download Certificate Revocation List.

**Parameters**:
- `format_type` - `pem`, `der`, or `info`

**Response**:
- For `pem` and `der`: File attachment
- For `info`: JSON with CRL metadata

**Examples**:
```bash
# Download CRL in PEM format
curl http://localhost:8000/api/crl/download/pem \
 -H "Authorization: Bearer TOKEN" \
 -o ca.crl

# Download CRL in DER format
curl http://localhost:8000/api/crl/download/der \
 -H "Authorization: Bearer TOKEN" \
 -o ca.crl

# Get CRL info
curl http://localhost:8000/api/crl/download/info \
 -H "Authorization: Bearer TOKEN"
```

**CRL Info Response**:
<!-- response: GET /api/crl/download/info 200 -->
```json
{
 "status": "available",
 "issuer": "CN=CertMate CA,OU=Certificate Authority,O=CertMate,ST=Switzerland,C=CH",
 "last_update": "2024-10-30T18:00:00Z",
 "next_update": "2024-10-31T18:00:00Z",
 "revoked_count": 5,
 "revoked_serials": [12345678,
 87654321
 ]
}
```

`issuer` is the name of the CA that signed the list, in the form RFC 4514 gives (the one
`openssl` and the inventory's `issuer` also use). Before API contract **2.39** it was the
Python representation of the name, `<Name(CN=CertMate CA,...)>`.

The list itself carries the two extensions RFC 5280 section 5.2 requires, both
non-critical: the Authority Key Identifier, copied from the CA certificate's Subject Key
Identifier (or derived from its key when the certificate has none), and a CRL Number that
grows with every rebuild. The last number is kept beside the CA, in `crl_number`, and a
rebuild never goes below the number of the `crl.pem` already published. The client
certificates the CA signs carry the same Authority Key Identifier, so a relying party
finds their CA as it finds the list's.

---

#### 12. Download Domain Certificate Files

**Endpoint**: `GET /api/certificates/<domain>/download`

Download certificate files for a specific domain. By default, this endpoint returns a ZIP archive containing all certificate components. A specific file can be requested using the `file` query parameter. JSON mode is also available for automation that wants all PEMs in one response.

**Endpoint**: `GET /api/certificates/<domain>/download/<file>`, where `<file>` is
`cert`, `chain`, `fullchain`, `privkey` or `combined`: the same file as
`?file=<file>.pem`, in a URL a script can build without a query string.

**Roles**: a viewer can download the public files (`cert.pem`, `chain.pem`,
`fullchain.pem`). Anything that holds the private key needs operator:
`privkey.pem`, `combined.pem`, `cert.pfx`, `format=json`, and the default ZIP.
A viewer gets a ZIP of the public files with `?include_private=0`. A viewer
asking for key material is answered `403` and the refusal is audited.

**Parameters**:
- `domain` (Path) - The domain name associated with the certificate.
- `file` (Query, Optional) - Specify a single file to download.
  - Supported values: `cert.pem`, `chain.pem`, `fullchain.pem`, `privkey.pem`,
    `combined.pem` (the full chain followed by the key), `cert.pfx` (only when a
    PFX password is set in settings)
- `include_private` (Query, Optional) - `0` for a ZIP of the public files only.
- `format` (Query, Optional) - Set to `json` to return all certificate files in a JSON object.
- `key_format` (Query, Optional) - `pkcs1` or `pkcs8`. Certbot writes PKCS#8 (`BEGIN PRIVATE KEY`); some older stacks require the legacy traditional form. Valid with `file=privkey.pem` (serves the converted key) or with `format=json` (adds a converted copy to the response).

**Response** (200 OK):
- **Default**: `application/zip` with `cert.pem`, `chain.pem`, `fullchain.pem`,
  `privkey.pem`, and `cert.pfx` when one exists
- **With `file` param**: `application/x-pem-file` (The raw content of the requested file)
- **With `format=json`**: `application/json` with `domain`, `cert_pem`, `chain_pem`, `fullchain_pem`, and `private_key_pem`
- **With `format=json&key_format=pkcs1`**: the above plus `private_key_pkcs1_pem`

The JSON form is the preferred automation shape for Ansible, Salt, or any other client that wants to write PEM files directly.

`key_format=pkcs1` on the JSON form **adds** `private_key_pkcs1_pem` and leaves `private_key_pem` untouched, so an existing consumer is unaffected and a client needing the legacy key no longer has to make a second call and stage it through a file. The field is named for the encoding rather than for RSA: the traditional form of an ECDSA key is SEC1 (`BEGIN EC PRIVATE KEY`), and CertMate issues ECDSA by default. Key types with no traditional encoding (Ed25519) return **422**.

**Examples**:

```bash
# Download all files as a ZIP archive
curl http://localhost:8000/api/certificates/example.com/download \
 -H "Authorization: Bearer TOKEN" \
 -o example_com_bundle.zip

# Download only the fullchain.pem file
curl "http://localhost:8000/api/certificates/example.com/download?file=fullchain.pem" \
 -H "Authorization: Bearer TOKEN" \
 -o fullchain.pem

# Download only the private key
curl "http://localhost:8000/api/certificates/example.com/download?file=privkey.pem" \
 -H "Authorization: Bearer TOKEN" \
 -o privkey.pem

# Download the full certificate bundle as JSON
curl "http://localhost:8000/api/certificates/example.com/download?format=json" \
 -H "Authorization: Bearer TOKEN" \
 -o example_com_bundle.json

```

**Installing a certificate from a script.** The path form is the simplest URL
to build in a shell. This script installs a certificate and its key and
reloads nginx only when the certificate changed, so it can run from cron:

```bash
#!/bin/sh
# Install a certificate and its key from CertMate, and reload nginx only when
# the certificate changed. The key is private, so this needs an operator key.
set -eu
: "${CERTMATE_URL:?}" "${CERTMATE_TOKEN:?}"
DOMAIN=${DOMAIN:-app.example.com}
DIR=${DIR:-/etc/ssl/certmate/$DOMAIN}
umask 077
mkdir -p "$DIR"
for file in fullchain privkey; do
  curl -fsS -H "Authorization: Bearer $CERTMATE_TOKEN" \
    -o "$DIR/$file.pem.new" "$CERTMATE_URL/api/certificates/$DOMAIN/download/$file"
done
if cmp -s "$DIR/fullchain.pem.new" "$DIR/fullchain.pem"; then
  rm -f "$DIR/fullchain.pem.new" "$DIR/privkey.pem.new"
else
  mv "$DIR/privkey.pem.new" "$DIR/privkey.pem"
  mv "$DIR/fullchain.pem.new" "$DIR/fullchain.pem"
  nginx -s reload
fi
```

From Python, [certmate-sdk](../clients/certmate-sdk/README.md) wraps the same
API. There is no Terraform provider for CertMate; from Terraform or Ansible,
call these endpoints over HTTP.

---

#### Create a certificate

**Endpoint**: `POST /api/certificates/create` (operator)

Issues a certificate for a domain CertMate does not manage yet. Only `domain` is
required; the rest falls back to the settings (default DNS provider and
account, default CA, default key type). Every field is in the
`CreateCertificate` model in `/api/swagger.json`:

- `domain`, and `san_domains` for more names (`["*.example.com"]`). Since
  **2.57** `domain` can be an IPv4 address (see
  [IP-address certificates](#ip-address-certificates));
- `name`, since **2.61**, to name the certificate apart from its domain: a
  second certificate for `example.com`, from another CA, named
  `internal.example.com`. The certificate is for `domain`, which every answer
  gives as its `host`, and every later request takes the name. A name has the
  shape of a DNS name, is not a wildcard, is not given to an IP-address
  certificate, and is refused with `409` when a certificate already has it.
  Left out, or equal to `domain`, the certificate is named by its domain. A
  key restricted to domains must have the name in its scope as well as
  `domain` and `san_domains`, since every later request on the certificate is
  judged on its name too. In the dashboard: **Name** in the create form's
  advanced options;
- `dns_provider` and `account_id`; `domain_alias` and `alias_dns_provider` for
  DNS-01 through an alias zone;
- `ca_provider` and `ca_account_id`; `challenge_type` (`dns-01`, `http-01` or
  `prevalidated`); `acme_profile` (see [ACME profiles](#acme-profiles));
- `key_type` (`rsa` or `ecdsa`) with `key_size` or `elliptic_curve`;
- `csr`, to issue from a CSR whose private key never reaches CertMate (see
  [CSR-only certificates](./csr-only-certificates.md)); `san_domains` and the
  key fields must then be left out;
- `async`, or `?async=1`, to queue the issuance as a job.

<!-- request: POST /api/certificates/create -->
```json
{
  "domain": "app.example.com",
  "san_domains": ["www.app.example.com"],
  "dns_provider": "cloudflare",
  "account_id": "production"
}
```

**Response** (201 Created), once the certificate is issued:

<!-- response: POST /api/certificates/create 201 -->
```json
{
  "message": "Certificate created successfully for app.example.com",
  "domain": "app.example.com",
  "ip_address": null,
  "host": "app.example.com",
  "dns_provider": "cloudflare",
  "ca_provider": "letsencrypt",
  "duration": 41.2
}
```

`domain` is the certificate's name, which every later request takes: the domain
as CertMate normalised it, or `ip-<address with dashes>` for an IP address,
with the address in `ip_address` (`null` for a domain). Since **2.57**. `host`
is where the certificate is served, in this answer and in every certificate
answer and a create job's result: its address for an IP certificate, the host
its metadata names for a certificate named apart from its domain (#854), and
its domain otherwise. Always present, since **2.59**.

With `async`, **202 Accepted** at once, and the job to poll with
`GET /api/certificates/jobs/<job_id>`:

<!-- response: POST /api/certificates/create 202 -->
```json
{
  "job_id": "0f9c2d4e8b1a4c6f9e2d7b3a5c8e1f40",
  "status": "queued",
  "operation": "create",
  "domain": "app.example.com",
  "status_url": "/api/certificates/jobs/0f9c2d4e8b1a4c6f9e2d7b3a5c8e1f40"
}
```

The answer is not the certificate record; read it with
`GET /api/certificates/<domain>`.

A job that failed carries `error`, certbot's message, and since API contract
**2.67** the `error_code` and `hint` the synchronous request would have answered
with: `CERTIFICATE_CREATION_FAILED` (or `CERTIFICATE_REISSUE_FAILED` for a
reissue) and what to check, for the challenge it was about. A CA directory
that cannot be reached at all is named, with its URL. Since **2.69** a renewal
job that failed carries them too: the `error_code` of the synchronous renew
(`RENEWAL_FAILED`, `REISSUE_REQUIRED`, `DNS_ACCOUNT_NOT_CONFIGURED`, ...) and a
`hint`. When the code names the cause, the hint is the synchronous renew's
message; otherwise it is certbot's hint, when one applies. Either way it ends
"The previous certificate is still in place.", and that sentence is the whole
hint when no rule knows the error. A reissue job's hint ends the same way. A
CA that refused to register the ACME account (`invalidContact`,
`unsupportedContact`) is pointed at the contact email under Settings > CA.
On a create job, an error no rule knows has a `null` hint, as a renew job's
already could, instead of a generic DNS or port-80 guess: read `error`. The
synchronous 422 `CERTIFICATE_CREATION_FAILED` is unchanged and keeps that
generic hint, a string. `hint` is also `null` while the job runs and after it
succeeds.

A create or reissue job, a keyless reissue's included, carries `ca_provider`,
the CA its request went to: the one it named; when it named none, for a create
the instance's default CA, for a reissue the CA the certificate records, or the
default when it records none. A renewal job carries `null`; the CA a renewal
goes to is the certificate's `ca_provider`, which is `null` when none was
recorded. A job that failed carries `ca_failure`, classified from its whole
error as a certificate's `last_renewal_attempt` is; `null` while it runs, after
it succeeds, and for a domain busy with another operation. Since API contract
**2.74**.

**Errors**: 400 validation or configuration (the body names the problem),
403 scope, 409 `CERTIFICATE_ALREADY_EXISTS` when the domain already has a
certificate (renew it, or reissue it to change its configuration) or an
operation already running on it, 422 when certbot failed, 429
`ISSUANCE_QUEUE_FULL` with `async` when too many jobs are queued.

**Example**:
```bash
curl -X POST http://localhost:8000/api/certificates/create \
 -H "Authorization: Bearer TOKEN" \
 -H "Content-Type: application/json" \
 -d '{"domain": "app.example.com", "dns_provider": "cloudflare"}'
```

---

#### 13. Reissue Domain Certificate (edit configuration)

**Endpoint**: `POST /api/certificates/<domain>/reissue`

Edit a certificate's configuration and reissue it in place — extend or drop
SAN entries without delete + recreate. Omitted fields keep the values the
certificate was issued with (read from its metadata), so DNS/alias/CA
configuration never needs re-entering. The current certificate keeps being
served until the reissue succeeds. The key shape is preserved unless
explicitly changed (no key flags are sent and certbot keeps the lineage key).

**Request Body** (all fields optional):
<!-- request: POST /api/certificates/<domain>/reissue -->
```json
{
  "san_domains": ["www.example.com", "api.example.com"],
  "domain_alias": "",
  "async": true
}
```

- `san_domains`: replacement SAN set — omit to keep, `[]` to drop every SAN
- `domain_alias`: omit to keep, `""` to clear
- `dns_provider`, `account_id`, `ca_provider`, `challenge_type`: omit to keep
- `challenge_type`: `dns-01`, `http-01`, or `prevalidated` (Sectigo only: the
  SCM account must already authorize every name, and no DNS provider, account
  or alias may be given; see [CA providers](ca-providers.md)). Since API
  contract **2.29**.
- `ca_account_id`: the CA account to reissue under. Omit it to keep the account
  the certificate was issued under while `ca_provider` does not change (another
  CA starts from its default account; before 2.29 a reissue always used the
  CA's default account). `""` is the CA's default account, and an id is that
  account; an account the CA does not have is refused with 400. certbot writes
  the account's directory into `renewal/<domain>.conf`, so later renewals use
  it too. Since API contract **2.76**; before, the field was ignored.
- `key_type`/`key_size`/`elliptic_curve`: omit to keep the existing key shape
- `csr`: a new CSR, for a device that rotated its key; `san_domains` and the key
  options must then be omitted. Without it, a certificate issued from a CSR is
  reissued from its stored CSR, so its key stays on the device: `san_domains`
  other than the CSR's names, key options, or a stored CSR that is gone are
  refused with 400, and a certificate the CA returns for another key is not
  published (422). Since API contract **2.99**; before, such a reissue
  generated a key. See [CSR-only certificates](./csr-only-certificates.md).
- `acme_profile`: omit to keep the profile the certificate was issued with, `""`
  for the CA's default, or a profile name; see [ACME profiles](#acme-profiles).
  Since API contract **2.41**.
- `async`: defer issuance to a background job (202 + job id, poll `GET /api/certificates/jobs/<job_id>`)

**Response** (200 OK, or 202 Accepted with `async`): message, domain, dns_provider, ca_provider, duration.

**Errors**: 404 when no certificate exists for the domain (use create), 403 scope, 400 validation, 409 operation in progress, `EXTERNAL_CERTIFICATE` or `NAMES_ALREADY_MANAGED`, 422 certbot failure (the previous certificate is still in place).

**Example**:
```bash
curl -X POST http://localhost:8000/api/certificates/example.com/reissue \
 -H "Authorization: Bearer TOKEN" \
 -H "Content-Type: application/json" \
 -d '{"san_domains": ["www.example.com", "api.example.com"]}'
```

#### Save an edit for the next renewal

**Endpoint**: `PUT /api/certificates/<domain>/pending-reissue` — operator

A reissue orders a certificate at once. With a CA that charges for each order,
adding a SAN three weeks before the renewal buys two certificates where one
would do. This takes the body of the reissue above, checks it the same way,
and saves it on the certificate instead of running it: nothing is asked of the
CA, and the certificate that is served does not change. The next renewal that
is certain to reach the CA reissues with the edit: the scheduled one when the
certificate is due, or a renew with `"force": true`. An unforced renew leaves
it waiting, because it may turn out to be a no-op.

<!-- request: PUT /api/certificates/<domain>/pending-reissue -->
```json
{
  "san_domains": ["www.example.com", "api.example.com"]
}
```

<!-- response: PUT /api/certificates/<domain>/pending-reissue 200 -->
```json
{
  "message": "Changes saved for example.com: the next renewal applies them",
  "domain": "example.com"
}
```

The fields are those of the reissue, with the same meaning for an omitted one;
`csr` is refused (a CSR is a key rotation, to run now), as is any edit of a
certificate issued from a CSR, and `async` is ignored.
The certificate's answer lists what is waiting as `pending_reissue`: the
configuration it will be reissued with, `null` when nothing waits.

<!-- illustration: one field of a certificate's answer -->
```json
"pending_reissue": {
  "dns_provider": "cloudflare",
  "account_id": "default",
  "ca_provider": "letsencrypt",
  "ca_account_id": null,
  "domain_alias": null,
  "alias_dns_provider": null,
  "san_domains": ["www.example.com", "api.example.com"],
  "challenge_type": "dns-01",
  "key_type": null,
  "key_size": null,
  "elliptic_curve": null,
  "acme_profile": null
}
```

- Saving again replaces the edit. It is checked when it is saved, not again
  when it is applied: an edit whose DNS account has been removed since fails
  the renewal like any other cause, the certificate keeps being served, and
  the edit stays for the next attempt.
- A reissue run meanwhile (`POST .../reissue`, or the dashboard's Edit &
  Reissue) supersedes it.
- With automatic renewal switched off for the certificate, only a forced renew
  applies it.
- The names that wait count among the certificate's names: a key restricted
  to domains needs every one of them in its scope to read, replace, discard or
  apply the edit, and an external certificate cannot be imported for one.
- A certificate with no private key left is not reissued for its edit: whether
  the sweep reissues it stays `auto_reissue_keyless`'s to say, and that reissue
  then takes the edit with it.
- `DELETE /api/certificates/<domain>/pending-reissue` discards it, and answers
  404 `NO_PENDING_REISSUE` when nothing waits.

**Errors**: those of the reissue before issuance: 404 `CERTIFICATE_NOT_FOUND`,
403 scope, 400 `CERTIFICATE_REISSUE_REJECTED`, 409 operation in progress,
`EXTERNAL_CERTIFICATE` or `NAMES_ALREADY_MANAGED`. Since API contract **2.98**.

#### ACME profiles

A CA can issue more than one kind of certificate, and lists them in its ACME
directory (`meta.profiles`). Let's Encrypt offers three, in production and on
staging:

| profile | lifetime | notes |
| :--- | :--- | :--- |
| `classic` | 90 days | the default |
| `tlsserver` | 45 days | no Common Name |
| `shortlived` | 160 hours | the only one that can name IP addresses (see [IP-address certificates](#ip-address-certificates)) |

`POST /api/certificates/create` and `POST /api/certificates/<domain>/reissue`
take `acme_profile`. Omitted, a new certificate uses the default its CA account
names (`acme_profile` on the account), and a reissue keeps the profile the
certificate was issued with; `""` asks for the CA's own default. A name that is
not a profile name is a `400` before anything runs.

The profile is **required at issuance**: a CA that does not offer it refuses the
order, and the certificate is not issued as something else. It is **preferred at
renewal**: a CA can withdraw a profile (Let's Encrypt retired `tlsclient` in July
2026), and a renewal that failed on it would leave the certificate to expire. So
the renewal asks for the profile, and when the CA no longer lists it the CA
issues its default; the renewal logs a warning and records
`acme_profile_withdrawn_at` on the certificate, and the next renewal that finds
the profile offered again clears it.

The certificate's answer carries `acme_profile` and `acme_profile_withdrawn_at`.
How long before expiry a 45-day or a 160-hour certificate renews is the rule in
[When will it renew?](#when-will-it-renew): with the default threshold, 15 days
and about 3 days. Since API contract **2.41**.

#### IP-address certificates

Since API contract **2.57**, `domain` in `POST /api/certificates/create` can be
a globally routable IPv4 address ([#1130](https://github.com/fabriziosalmi/certmate/issues/1130)).
Let's Encrypt issues a certificate for an address only in its `shortlived`
profile and only over HTTP-01, so that is how CertMate asks for one:

- the CA is Let's Encrypt (`letsencrypt` or `letsencrypt_staging`);
- the challenge is HTTP-01: port 80 of that address must reach CertMate's
  `/.well-known/acme-challenge/`;
- the profile is `shortlived` (160 hours).

`ca_provider`, `challenge_type` and `acme_profile` can be left out. A request
that names another CA, challenge or profile, or adds `san_domains` or a
`domain_alias`, is refused with `400` before anything is issued, with `async`
too. So is an address Let's Encrypt cannot reach (private, loopback,
link-local, CGNAT, multicast, documentation or reserved), and an IPv6 address
for now ([#854](https://github.com/fabriziosalmi/certmate/issues/854)).

An address is not a name a directory or a certbot lineage can take, so the
certificate is named `ip-` followed by the address with its dots as dashes:
`a.b.c.d` becomes `ip-a-b-c-d`. That is the `domain` the create answer and an
asynchronous job carry, and the name every route about the certificate takes:
`GET /api/certificates/ip-a-b-c-d`, `.../download`, `.../renew`,
`.../reissue`, `DELETE`. No domain can have that name, since a domain has a
dot. Every certificate answer carries `ip_address`: the address for an IP
certificate, `null` for a domain; and `host`, which for an IP certificate is
the address too (since **2.59**).

The certificate is registered like any other, and the renewal sweep renews it
like any other: with the default threshold, about 3 days before it expires
([When will it renew?](#when-will-it-renew)). A reissue keeps the address,
HTTP-01 and `shortlived`, and refuses `san_domains`.

It is looked for at its address, never at its name: the deployment check
(`GET /api/certificates/ip-a-b-c-d/deployment-status`, whose `probe_host` is
`a.b.c.d` unless a `deployment_host` is set), the dashboard's browser check
and discovery connect to `a.b.c.d`. CT-log monitoring and the domain health
checks leave it out: crt.sh answers a query for an address with certificates
for every name that contains its digits, and those checks are about names.

An API key restricted with `allowed_domains` cannot create or act on an IP
certificate: its scope lists domains, and an address is not one. The batch
endpoint takes domains only.

#### Renew a certificate

**Endpoint**: `POST /api/certificates/<domain>/renew` — operator

Renews through certbot, which renews only what is due unless `force` is true.

**Response** (200 OK, or 202 Accepted with `async`): `message`, `domain`, `renewed`
(`false` when nothing was replaced), `dns_provider`
(the provider recorded for the certificate) and `duration` (seconds). The last two were
always `null` before API contract **2.37**.

When nothing was replaced, `message` says why, followed by the domain:

| `message` before the domain | When |
|---|---|
| `Certificate not yet due for renewal` | certbot found the certificate not yet due |
| `Imported certificate is not yet due for renewal` | an imported certificate, before its first renewal |
| `Imported certificate already has a renewal lineage` | another renewal of the imported certificate got there first |
| `Reissued from the stored CSR, but the CA returned the same certificate` | a [CSR certificate](csr-only-certificates.md) the CA sent back unchanged |

Before API contract **2.95** it was `Certificate not yet due for renewal: <domain>`
for each of them (#1643); the dashboard and the audit row already gave the reason.

A renewal that replaced nothing is written to the audit log with `status: skipped`,
`details.renewed: false` and the reason in `details.reason` (see
[Entry shape](#entry-shape)). Before API contract **2.92** it was written as `success`,
like a renewal.

**Errors**: 404 when no certificate exists for the domain, 403 scope, 409 operation in
progress or `EXTERNAL_CERTIFICATE`, 422 renewal failed (`RENEWAL_FAILED`, or `REISSUE_REQUIRED` when no private key is left).

---

### ACME server

CertMate can answer ACME (RFC 8555) itself, in front of a CA of its own. The
protocol is served under `/acme/`, outside this API: an ACME client is given
the directory URL, `https://<host>/acme/directory`, and signs every request
with its account key. The endpoints below are CertMate's administration of
it, admin only, since API contract **2.51**. A key restricted with
`allowed_domains` is refused.

It is being built in steps (#476). Today it answers the directory, nonces,
accounts, orders for names and IPv4 addresses with their http-01, dns-01 and
tls-alpn-01 challenges (a wildcard with dns-01 alone, an address without
dns-01), finalize, certificates, revocation and renewal information
(RFC 9773: renew between two thirds and five sixths of the lifetime, at once
after a revocation; a new order may name the certificate it `replaces`),
from a root of its own: `/acme/root` serves it to install in trust stores,
and `/acme/crl` its revocation list. It is off by default.

#### Options

**Endpoint**: `GET /api/acme/server` — admin
**Endpoint**: `PATCH /api/acme/server` — admin

<!-- response: GET /api/acme/server 200 -->
```json
{
  "enabled": true,
  "allow_http": false,
  "eab_required": true,
  "allowed_identifiers": ["*.guest.lab.internal"],
  "validity_days": 45,
  "directory_url": "https://certmate.example.com/acme/directory",
  "eab_keys": [
    {
      "kid": "team-a",
      "allowed_identifiers": ["*.lab.internal"],
      "note": "lab cluster",
      "created_at": "2026-10-18T09:03:16Z",
      "disabled": false,
      "accounts": 2
    }
  ]
}
```

`PATCH` takes any of `enabled`, `allow_http` and `eab_required`, each `true` or
`false`, `allowed_identifiers` and `validity_days`, and answers with the same
shape. Another field, or a value of the wrong type, is a `400` that changes
nothing.

- `enabled`: while `false`, every `/acme/` route answers `404`.
- `allow_http`: RFC 8555 requires HTTPS, so the ACME routes refuse plain HTTP
  unless this is `true`, which is meant for a lab. When TLS ends at a proxy in
  front of CertMate, set `BEHIND_PROXY` instead: the request then keeps the
  scheme the client used.
- `eab_required`: an ACME account needs an External Account Binding, an HMAC
  made with one of the keys below. `false` lets anyone who reaches `/acme/`
  create an account.
- `allowed_identifiers`, since API contract **2.52**: the names an account
  created without an EAB key may order, in the form the EAB keys use. Empty,
  the default, such an account orders nothing.
- `validity_days`, since API contract **2.53**: how long a certificate from
  the ACME CA is valid, 1 to 365, 45 by default. It applies to certificates
  issued from then on. certbot and acme.sh renew at the moment the server's
  renewal information suggests, between two thirds and five sixths of the
  lifetime; lego with a third of it left, its own rule, and at once when that
  window has passed, as after a revocation; cert-manager with a third of it
  left. Give acme.sh no `--days`: it then renews by that number and not by
  the server's window.
  See [the ACME server's page](acme-server.md#why-45-days).

`directory_url` is built from the address this request reached; give clients
the one they will reach.

#### EAB keys

**Endpoint**: `GET /api/acme/eab-keys` — admin
**Endpoint**: `POST /api/acme/eab-keys` — admin
**Endpoint**: `DELETE /api/acme/eab-keys/<kid>` — admin

An EAB key is the right to create ACME accounts. Each carries the names its
accounts may order certificates for: a DNS name (`nas.lab.internal`: that
name only), or `*.` and a DNS name (`*.lab.internal`: every name below it, at
any depth, and not the name itself). Every name of an order must match one
of the patterns of the key that enrolled the account, or the order is
refused with `rejectedIdentifier` before anything is fetched. A disabled
key's accounts keep ordering within its names. A wildcard `*.B` is allowed by
a `*.` pattern at or above `B` (`*.lab.internal` allows `*.team.lab.internal`
and `*.lab.internal` itself), never by an exact name, and is proved with
dns-01, which the server checks through the resolver CertMate is configured
with (`dns_resolver` in settings, else the system's).

<!-- request: POST /api/acme/eab-keys -->
```json
{"kid": "team-a", "allowed_identifiers": ["*.lab.internal"], "note": "lab cluster"}
```

`kid` is optional and generated when left out: 1 to 64 letters, digits, `-`
or `_`. `allowed_identifiers` is required. A `kid` that exists, disabled or
not, is a `409`: keys are never reused, so the accounts each one enrolled stay
attributable to it.

Since API contract **2.58**, an allowed identifier can be an IPv4 address
(`192.168.1.20`) or an IPv4 network in CIDR form written by its first address
(`10.20.0.0/16`), for the IP-address orders the ACME server takes (RFC 8738).
An address pattern allows addresses only, and a name pattern names only. A
network with host bits set, one that allows every address, an IPv6 address,
and a name whose last label is all digits are a `400`. See
[ACME server](acme-server.md#the-names-each-client-may-order).

<!-- response: POST /api/acme/eab-keys 201 -->
```json
{
  "kid": "team-a",
  "hmac_key": "3fJm0oPq2v8xK1r9WbY5sQ7uTzN4aLcE6dHgVkXiR0M",
  "allowed_identifiers": ["*.lab.internal"],
  "note": "lab cluster",
  "created_at": "2026-10-18T09:03:16Z",
  "disabled": false,
  "accounts": 0
}
```

The `hmac_key` is in this answer and nowhere else: CertMate keeps it to check
bindings and never returns it again. The client needs both values; certbot
takes them as `--eab-kid` and `--eab-hmac-key`.

`GET` lists the keys, each with `accounts`, how many ACME accounts it
enrolled, and never with its `hmac_key`. `DELETE` disables a key: it enrols no
one again, and the accounts it enrolled keep working. It answers with the key
as `GET` lists it; an unknown `kid` is a `404`.

Since API contract **2.73**, a refusal of `POST /api/acme/eab-keys` or
`PATCH /api/acme/server` names the request field it is about in `field`:
`kid` (also for the `409` of a `kid` that exists), `allowed_identifiers`
(also when the list is empty or one of its patterns is refused) or `note` for
a key; `validity_days` or `allowed_identifiers` for the options. An unknown
option has no `field`, and neither has a key left without
`allowed_identifiers` or a value of the wrong JSON type: the request
validation refuses those first, with its own `errors` object.

#### What it issued, and to whom

**Endpoint**: `GET /api/acme/certificates` — viewer
**Endpoint**: `POST /api/acme/certificates/<certificate_id>/revoke` — admin
**Endpoint**: `GET /api/acme/accounts` — admin
**Endpoint**: `POST /api/acme/accounts/<account_id>/deactivate` — admin

Since API contract **2.54**. Every certificate the ACME server issued, newest
first, with the account that ordered it and the EAB key that enrolled that
account. `status` is `valid`, `expired` or `revoked`.

<!-- response: GET /api/acme/certificates 200 -->
```json
{
  "certificates": [
    {
      "id": "Xq3lP0b2Tz8WmKc1",
      "names": ["web.lab.internal"],
      "serial": "5dee5dbd570cfc6fb589f5d70c4902f53715c074",
      "status": "valid",
      "not_after": "2026-12-02T10:59:10Z",
      "created_at": "2026-10-18T10:59:10Z",
      "revoked_at": null,
      "revocation_reason": null,
      "account_id": "3gfmoctqWBAjd9X_",
      "eab_kid": "team-a"
    }
  ]
}
```

An admin revokes one with an optional `reason`, an RFC 5280 code: 0
(unspecified, the default), 1 (keyCompromise), 3 (affiliationChanged), 4
(superseded) or 5 (cessationOfOperation). The answer is the certificate as
listed, now `revoked`, and `/acme/crl` lists it from then on. A certificate
revoked already is a `409`, an unknown id a `404`, another reason a `400`.

<!-- request: POST /api/acme/certificates/<certificate_id>/revoke -->
```json
{"reason": 1}
```

The accounts, each with its EAB key and how many orders and certificates it
has:

<!-- response: GET /api/acme/accounts 200 -->
```json
{
  "accounts": [
    {
      "id": "3gfmoctqWBAjd9X_",
      "status": "valid",
      "contact": ["mailto:ops@lab.internal"],
      "eab_kid": "team-a",
      "created_at": "2026-10-18T10:55:03Z",
      "orders": 2,
      "certificates": 2
    }
  ]
}
```

Deactivating an account stops it for good: it orders nothing again, and a
client using it is refused. That is what disabling its EAB key does not do,
since the accounts a key enrolled keep working. The certificates it already
has stay valid; revoke them one by one if they must not. The answer is the
account as listed, now `deactivated`; an account deactivated already is a
`409`, an unknown id a `404`.

---

### Log stream (admin, debugging)

<!-- illustration: the request line; the answer is a server-sent event stream, not JSON -->
```
GET /api/web/logs/stream
```

Server-Sent Events tail of the application log file, for watching an issuance
or a deployment live from a terminal.

**Requires file logging to be on.** By default CertMate logs to stdout only —
what `docker logs` and every log shipper expect — so this endpoint reports
"Log file not found" until you set `CERTMATE_LOG_FILE`
(e.g. `CERTMATE_LOG_FILE=/app/logs/certmate.log`). The file is rotated
automatically; see the environment table in the README.

```bash
curl -N -H "Authorization: Bearer TOKEN" \
 https://certmate.example.com/api/web/logs/stream
```

Admin-only, because application logs can contain credentials. Only lines
written *after* the connection opens are sent — this is a tail, not a history
download. The stream emits a `: keepalive` comment while idle and closes after
30 idle minutes; an `EventSource` client reconnects on its own, a `curl`
session has to be restarted.

---

### Health

#### Health check

**Endpoint**: `GET /api/health`

**No credential required**, deliberately: this is what a load balancer or an
orchestrator polls, and a probe that needs a secret is a probe that stops
working during the incident it exists to report.

It answers `200` when the instance is healthy or degraded, and `500` when it is
unhealthy, so a liveness check can read the status line alone. The body names
each subsystem:

<!-- response: GET /api/health 200 -->
```json
{
 "status": "degraded",
 "checks": {
   "settings": "ok",
   "scheduler": "not_running",
   "storage": "fallback_to_local (configured backend: azure_keyvault)"
 }
}
```

`checks` carries only subsystems that have something to report. An instance
with no remote storage backend has no `storage` key at all, rather than a green
tick for a subsystem it does not have. The `storage` check is worth watching
even when everything else is green: it is how you learn that the configured
cloud backend failed to initialise and certificates are on local disk. It reads
`unknown` when the backend could not be read at all, which is not the same as
`ok`.

`status` is `healthy`, `degraded` or `unhealthy`, and the worst of the checks
wins. A stopped scheduler is `degraded`, not `unhealthy`: renewals have stopped
firing, which monitoring must see, but the instance still serves and failing
liveness on it would take a working install out of rotation.

Every response carries `X-CertMate-API-Version`. `/health` also reports
it as `api_contract_version`; this endpoint does not.

#### Diagnostic snapshot

**Endpoint**: `GET /api/diagnostics/snapshot` (admin)

The operational state a bug report needs, collected in one call. The in-app
**Report this issue** button calls it, and it is what to attach to an issue
instead of `settings.json`, which holds credentials.

```bash
curl -sS -H "Authorization: Bearer TOKEN" \
 https://certmate.example.com/api/diagnostics/snapshot
```

<!-- response: GET /api/diagnostics/snapshot 200 -->
```json
{
 "certmate_version": "2.50.1",
 "python_version": "3.12.15",
 "os_platform": "Linux-6.8.0-aarch64-with-glibc2.41",
 "container": true,
 "cryptography_version": "50.0.2",
 "openssl_version": "OpenSSL 3.5.7 9 Jun 2026",
 "certbot_version": "certbot 5.8.0",
 "storage_permissions": {
   "cert_dir_readable": true,
   "cert_dir_writable": true,
   "data_dir_readable": true,
   "data_dir_writable": true
 },
 "scheduler_running": true,
 "certificate_count": 12,
 "dns_provider": "cloudflare",
 "default_ca": null,
 "challenge_type": "dns-01",
 "storage_backend": "local_filesystem",
 "configured_domains_count": 12,
 "active_dns_providers": {
   "cloudflare": [
     {"id": "default", "name": "Default Account", "description": "Legacy single-account config"}
   ]
 },
 "sso_oidc_enabled": false,
 "disk_free_bytes": 41237659648,
 "disk_total_bytes": 62671097856,
 "backup_count": 3,
 "backup_total_size": 48213,
 "sanitized_logs": [],
 "recent_audit": [
   {"timestamp": "2026-10-17T08:12:44Z", "operation": "renew", "resource_type": "certificate", "status": "success"}
 ]
}
```

What it leaves out, and what it does not:

- `recent_audit` is the last five audit entries with only `timestamp`,
  `operation`, `resource_type` and `status`: no domain, user, IP address or
  details.
- `active_dns_providers` names each configured DNS account (its id, name and
  description) without its credentials.
- `sanitized_logs` is the last 50 lines of `certmate.log` in the logs
  directory, passed through the log sanitizer, which removes credentials but
  not domain names. It is an empty list when there is no such file, which is
  the default: CertMate logs to stdout.
- `default_ca` is `null` when no CA was chosen in settings; issuance then uses
  Let's Encrypt.

Each section is collected on its own. One that fails is reported under an
`errors` object, keyed by section, and the rest of the snapshot still comes
back; `errors` is absent when every section succeeded.

### Authentication and session

These are the endpoints the login flow uses. They are listed because they are
part of the public surface, not because an API client normally needs them: a
machine client authenticates with a bearer token on every request (see
[Authentication](#authentication)) and needs none of this.

#### Log in

**Endpoint**: `POST /api/auth/login` — no credential required, by necessity.

Exchanges a username and password for a session cookie. Rate-limited on two
buckets: per IP and per username.

#### Log out

**Endpoint**: `POST /api/auth/logout` — no credential required.

Invalidates the session server-side, not only the cookie.

#### Who am I

**Endpoint**: `GET /api/auth/me`

Returns the caller's username and role, which is how the dashboard decides
which controls to render. This endpoint has its own answer shape and does not
use the error envelope: it replies `{"user": null}` with `401` when there is no
session, because a UI deciding whether to draw a login form wants that as data
rather than as an error. During first-run setup, before any credential exists,
it answers `200` with `{"auth_mode": "bypass"}`.

#### SSO descriptor

**Endpoint**: `GET /api/auth/oidc/config` — no credential required.

Tells the login page whether to render an SSO button. It returns affordances
only; no client secret and no issuer internals.

#### Start the SSO flow

**Endpoint**: `GET /api/auth/oidc/login` — no credential required,
rate-limited.

Begins the Authorization Code + PKCE flow. The next-URL is validated to be a
path on this site, so it cannot be used as an open redirect.

#### SSO callback

**Endpoint**: `GET /api/auth/oidc/callback` (no credential required)

Where the identity provider sends the browser back after sign-in, and the URL
to register at the provider as the redirect URI. It is not rate-limited
itself: a failed callback counts against the login limit of the caller's IP,
so the next `GET /api/auth/oidc/login` from that IP backs off. Setting up a
provider is in [sso.md](./sso.md).

#### The renewal threshold in the settings

Since API contract **2.94** `GET /api/settings` carries
`renewal_threshold_days`, the threshold of
[When will it renew?](#when-will-it-renew); before, only the settings page
could read it back (#1577). Other keys `POST /api/settings` writes are not in
its answer yet.

Since the same version `POST /api/settings` takes `renewal_threshold_days` only
as a whole number from 1 to 365. A string such as `"45"` was saved as 45, and a
number such as 45.5 as 45; both are now a 400 `Input payload validation
failed`, with the field named in `errors`, as for the other typed fields of the
settings. A boolean is refused there and in a save from the settings page:
`true` was saved as a threshold of one day.

#### What a settings save does not decide

Since API contract **2.74** the answer to `POST /api/settings` carries
`not_in_effect`. For the contact `email` and for every field written into a
DNS provider's account (in the `accounts` shape or the flat one, and the
legacy `cloudflare_token`), the save reads the value in effect back the way
issuance reads it and compares it with the value written: the email the way
issuance picks it (the default CA's account email first, then the contact
email, the environment applied), the DNS fields with references resolved and
the environment and the configuration file applied. Each that differs is an
entry `{"setting", "by"}`: `setting` is the dotted path written, `by` what
decides the value in use. No credential value is returned or logged.

| `by` | What happens to the value written |
| --- | --- |
| `LETSENCRYPT_EMAIL`, `CLOUDFLARE_TOKEN` | Kept in the file, and replaced by the environment variable whenever the settings are read. |
| `ca_providers.<ca>.accounts.<id>.email` | Kept, but the default CA's account has an email of its own, which issuance uses. |
| `default_ca` | Kept, but the default CA, named in `ca`, is not configured, so requests that take the default CA are refused until it is. A request that names another CA is not affected. |
| `CERTMATE_CONFIG_FILE` | Not saved: the configuration file declares that account, and the account as it declares it is what issuance uses. |
| `<field>_env`, `<field>_file` | Kept, but the account takes the field from that reference, which comes first. With `problem`, the reference does not resolve and issuance with that account fails until it does: `missing`, `not_a_file`, `too_large` (over 64 KiB), `not_text` (not UTF-8), `empty`, `unreadable`, or `unset` (the variable is not set, or is empty). With `reference_of` as well, the reference belongs to that other field: the account cannot be used, and the field written is not read from it. |
| `auth_mode` | A Route 53 account in IAM role mode does not use access keys. |
| `another setting` | The value in use is another, and what decides it cannot be named. |
| `unchecked` | The read-back could not check the value. After a save that was written, any error in the read-back is logged by its class and lists every value written as `unchecked`; the answer is still 200. |

A value written into an account other than the provider's default is in effect
for the certificates that name that account, and is not listed. The list is
empty when every email and DNS account value written is the one in effect;
other settings are not checked.

#### SSO settings

**Endpoint**: `GET /api/auth/oidc/settings`, `POST /api/auth/oidc/settings`
(admin)

Reads and writes the `oidc` settings block. `GET` returns `client_secret`
masked as `********`. `POST` merges what it receives onto the stored block,
and a `********` value keeps the stored secret, so what `GET` returned can be
posted back unchanged. Every write is audited. This is the only way to change
the block: the bulk settings endpoint refuses the `oidc` key. The keys are
listed in [sso.md](./sso.md#role-mapping-example).

Since API contract **2.73**, a refused `POST` names the key it is about in
`field`: `issuer_url`, `client_id`, `default_role`, `scopes` or
`role_mappings` for a `400`, and `enabled` for the `409` that refuses to turn
off the only credential. A JSON body that is a list, a string or a number is
a `400` with no `field` (it answered `500`, or an empty list was read as `{}`
and answered `200`, before 2.73); `null` is still read as `{}`. A settings
write that failed has no `field` either.

### Probing a host

#### Read the certificate a host is serving

**Endpoint**: `POST /api/probe` — viewer, since API contract **2.8**

<!-- request: POST /api/probe -->
```json
{ "host": "shop.example.com", "port": 443, "server_name": "shop.example.com", "check_revocation": true }
```

Only `host` is required. `port` defaults to 443, `server_name` to `host`, and
`check_revocation` to `true`.

The answer is the deep probe's own shape — `status`, `certificate`,
`validation`, `chain`, `revocation`, `connect_ip`, `probed_at` — the same one
the inventory stores, described in
[the discovery guide](discovery-inventory.md#the-deep-tls-probe). In short:

- `status` is `ok`, `blocked` (the SSRF guard refused the target) or
  `unreachable` (`error_class` says which way);
- PKI trust is deliberately **not** validated, so an expired, self-signed or
  mismatched certificate is still described, with `validation` reporting the
  condition;
- `revocation` is the verified OCSP/CRL answer, or `null` when
  `check_revocation` is false. It is never `good` unless a signed, current
  answer said so — see [Revocation](discovery-inventory.md#revocation);
- since API contract **2.83**, each `chain` entry carries its `key`
  (`type`, `size`, `curve`), and the image reads the served chain, where it
  answered the leaf alone with `chain_available: false`;
- since API contract **2.88**, a key CertMate cannot read, such as SLH-DSA or
  an EC key on the SM2 curve, is described as `type` `Unknown`, with `size` and
  `curve` `null`, in `certificate` and in `chain`. Before, one such certificate,
  the served one or any other in the served chain, made the call answer **500**.

This is how another tool asks CertMate what is being served rather than
implementing TLS again. It is rate-limited as its own category, because each
call opens a TLS connection to a third party and may fetch that CA's OCSP or
CRL.

**Boundaries.** A scoped key may only probe hosts its `allowed_domains` cover,
and `server_name` is checked too, because that is the name the probe asks the
host for. Private, loopback and other non-global addresses are refused by the
probe's SSRF guard, which answers `blocked` instead of raising.

### Inventory and discovery

The inventory is every certificate CertMate knows about: the ones it manages
and the ones it has found on your hosts or in the Certificate Transparency
logs. Discovery is what fills the second half.

#### List the inventory

**Endpoint**: `GET /api/inventory` — viewer

Returns managed and discovered certificates with an expiry forecast. Filters:
`?managed=true|false`, `?source=`, `?include_superseded=false`, and the usual paging.

Since API contract **2.68** the certificates CertMate holds are in it whether or not
discovery has probed them: each one is read from disk at startup and after every
issuance and renewal, and recorded as managed, with source `issued` (or `imported`
for an upload not renewed yet), its `managed_domain`, and no endpoint. Before 2.68
they appeared only once a discovery sweep had probed their host.

Since API contract **2.83** every certificate carries `chain_cas`: the CA
certificates last seen above it, each with its subject, issuer, fingerprint and
`key`, from the `chain.pem` CertMate holds or from the chain a server sent; `null`
when none was seen. A server that sends its leaf alone does not erase it.

Since API contract **2.36** every certificate carries `superseded`, and the summary
carries a `superseded` count. A certificate is superseded when **every endpoint it
was seen on has since been seen serving a different certificate**: the old
certificate of a host that now serves its renewal. One still served on any endpoint
is never superseded, and neither is one with no endpoint found in a Certificate
Transparency log. A certificate CertMate holds and has renewed is superseded by its
successor (since **2.68**). Nothing is deleted: the inventory
stays a history, which is how a renewal that was never deployed is caught. By default
the answer still lists every certificate, with the flag; `?include_superseded=false`
leaves the superseded ones out of the list **and** of the summary, so the counts
describe what the list shows, and `summary.superseded` says how many were left out.
`GET /api/inventory/crypto-report` takes the same `?include_superseded=false`, and
the dashboard sends it to both, so its readiness cards agree with its list.

Since API contract **2.4** every record carries `revocation`: the last verified
OCSP/CRL answer for that certificate, as `{status, method, reason, revoked_at,
error, checked_at}`, or `null` when it was never checked. `status` is one of
`good`, `revoked`, `unknown`, `unavailable` or `not_applicable`, and only a
signed, current answer from the issuer is ever `good` or `revoked`. The
summary adds a `revocation` count per status (plus `unchecked`). What each
status means and how the answer is verified:
[Revocation](discovery-inventory.md#revocation).

#### Forget a discovered certificate

**Endpoint**: `DELETE /api/inventory/<fingerprint>` — operator

Removes an inventory record and the endpoints observed for it. The certificate
itself is not touched. A discovery sweep or CT-log poll that finds it again
records it again. The UI offers this for discovered records, and for a managed
record only once CertMate no longer holds a certificate for its domain: the
certificates CertMate holds are recorded at startup and on each issuance or
renewal, and by a scan only where discovery finds one served, so a managed
record removed while its certificate is held could leave the Managed count short
until then.

#### Adoption plan

**Endpoint**: `GET /api/inventory/<fingerprint>/adopt` — viewer

Returns what adopting that certificate would do: the create parameters
pre-filled from what was observed on the wire, and whether CertMate believes it
can take it over. Read-only, so it is safe to call before deciding.

#### Adopt it

**Endpoint**: `POST /api/inventory/<fingerprint>/adopt` — operator

Issues and manages the certificate from the observed metadata, then marks the
inventory record as adopted.

#### Discovery configuration

**Endpoint**: `GET /api/inventory/config` — viewer
**Endpoint**: `POST /api/inventory/config` — admin

Reads and updates discovery and CT-log monitoring settings.

The body may carry any of `discovery`, `ct_monitoring`, `domain_registration`,
`domain_health` and `dns_resolver`; the ones it leaves out are left alone. **A request
is applied entirely or not at all**: every section is validated before any is
saved, and a `400` names the field and has changed nothing. Before API contract
**2.38** the sections ahead of the one that was refused had already been saved. A
field of the wrong type (`null` where a number goes, a number or a string where a list
goes) is a `400` too; it was a `500`.

#### Run discovery now

**Endpoint**: `POST /api/inventory/scan` — admin

Runs a discovery sweep and a CT-log poll immediately and returns both
summaries. The two are failure-isolated: one failing does not stop the other,
and the summary says which.

Since API contract **2.17**, a scan that arrives while one is already running
is declined rather than started beside it: each leg answers
`{"skipped": true, "reason": "already_running"}` and the response is **409**
with `code: SCAN_IN_PROGRESS`, naming the legs that were busy. The body still
carries every leg's summary, so a caller can see which parts did run. Legs
that were not busy do run — a poll declined because discovery is mid-sweep
does not stop the registration check.

Since API contract **2.87**, the registration check a scan runs asks again any
registration last checked more than an hour ago (a failed lookup still after 6
hours), where it followed the schedule's rule and kept a renewed or transferred
domain's old date for up to a week (#1599). It still makes at most 100 lookups,
one second apart, so each domain asked adds about a second to the answer.

#### Cryptographic readiness report

**Endpoint**: `GET /api/inventory/crypto-report` — viewer

Classifies the key and signature algorithms across every managed and
discovered certificate against published deprecation timelines. It is an
inventory, not a recommendation engine: it counts what is deployed and says
what is behind. Add `?format=csv` for the per-asset table.

`quantum_vulnerable` counts the certificates whose key algorithm is quantum-vulnerable
(RSA, ECDSA, EdDSA, DSA). Since API contract **2.81**, ML-DSA keys and signatures are
classified `pqc`, and a certificate with an ML-DSA key is quantum-vulnerable when a classical
algorithm signed it (its `detail` names the classical part), not known when its signature is
missing or not recognised, and safe only when the signature is ML-DSA too; before, an
ML-DSA certificate was counted in `quantum_vulnerability_unknown`. Since API contract **2.63**, a certificate whose key algorithm
the report does not recognise is counted in `quantum_vulnerability_unknown` instead, and
its asset's `quantum_vulnerable` is `null` ("not known"), where it was `false`; the CSV
says `unknown`. The deprecation notes cite NIST IR 8547 (Final, October 2026): RSA,
ECDSA and EdDSA deprecated after 2030, disallowed after 2035.

Since API contract **2.83**, the report also applies Chrome's P-256 CA rule: from
`chrome_p256_ca_cutoff` (`2027-03-15T00:00:00Z`), Chrome 164 and later block a
certificate whose chain to a Chrome Root Store root has a CA certificate with an
ECDSA P-256 key. Each asset's `p256_ca_in_chain` lists the CA certificates with a
P-256 key among those last seen above it (`[]` when none is P-256, `null` when no
CA certificate was seen), with the rule in `chrome_p256_ca_note` when the list is
not empty. `chrome_p256_ca` counts the certificates caught and
`chrome_p256_ca_unknown` those with no chain seen. The CSV column
`p256_ca_in_chain` says the names, `none` or `no chain seen`. The chain comes from
the `chain.pem` (or `fullchain.pem`) CertMate holds for a certificate it manages,
and from the chain a server sent for a probed one; a root the server does not send
is not read. See [post-quantum](./post-quantum.md#chromes-p-256-ca-rule).

Since API contract **2.84**, a private CA is left out, as the rule leaves it out.
Each chain entry carries `under_public_root`: `true` when the CA certificate is a
root of Mozilla's root store (certifi, close to the Chrome Root Store but not the
same) or is signed by one, `false` when not, `null` when CertMate has no store to
check against. A P-256 CA in a chain whose entries are all `false` is counted in
`chrome_p256_ca_private`, not in `chrome_p256_ca`; its asset has `p256_ca_private:
true` and a note saying the rule does not reach it, and the CSV adds
`(private CA, not affected)`. A chain recorded before 2.84 has no
`under_public_root` and is counted as caught until it is seen again (at startup
for the certificates CertMate holds, on the next discovery sweep for probed ones). Each asset
also carries `name`: the subject CN, else the first DNS name, else the domain
CertMate manages it under (certbot's certificates often have no CN); the CSV has
it as its last column.

#### Domain registrations

**Endpoint**: `GET /api/inventory/domains` — viewer, since API contract **2.6**

When each tracked domain's *registration* expires, from RDAP, or WHOIS where
the TLD has no RDAP. One row per registrable domain, soonest expiry first; a
scoped key sees only the domains its scope covers.

<!-- response: GET /api/inventory/domains 200 -->
```json
{
  "domains": [
    {
      "domain": "example.com",
      "status": "ok",
      "expires_at": "2026-10-29T15:57:39Z",
      "days_until_expiry": 37,
      "expiry_status": "ok",
      "registrar": "Example Registrar Inc.",
      "registry_status": ["client transfer prohibited"],
      "source": "rdap",
      "error": null,
      "checked_at": "2026-09-22T06:00:04Z",
      "first_seen": "2026-09-01T06:00:02Z"
    }
  ],
  "summary": {
    "total": 1,
    "by_status": {"ok": 1, "not_published": 0, "not_registered": 0, "unavailable": 0},
    "expiry": {"expired": 0, "30": 0, "60": 1, "90": 1},
    "tracked": 1
  }
}
```

`summary.tracked` (since **2.71**) is how many registrable domains are
tracked, within the caller's scope: those of the certificates CertMate holds,
of the inventory when `include_inventory` is on (the default), and the
`extra_domains`. They are looked up only when registration checks are
enabled (off by default), and then only the ones due, at most 100 per run.
The daily check asks a domain never asked, a failed lookup after 6 hours, a
domain expiring within 60 days daily, and the rest weekly; `POST
/api/inventory/scan` (since **2.87**) asks again anything checked more than an
hour ago, a failed lookup still after 6 hours. With no row, `tracked` above 0 means none has
been looked up yet, and 0 means there is nothing to check.

`status` is `ok`, `not_published` (the registry does not publish an expiry —
`.de`, `.eu`), `not_registered` or `unavailable`; only `ok` carries a date and a
day count. The check is configured under `domain_registration` in
`/api/inventory/config` and also runs on `POST /api/inventory/scan`, whose
answer gains a `domain_registration` summary. What each status means, and why
some TLDs are answered over WHOIS:
[Domain registration expiry](discovery-inventory.md#domain-registration-expiry).

#### Domain health

**Endpoint**: `GET /api/inventory/health` — viewer, since API contract **2.9**

The checks that are about the *name* rather than the certificate: SPF, DMARC
and MX, the DNS blocklists, the HSTS and protective headers the host serves,
what its response discloses about the software behind it, and — when it is
switched on — whether it still accepts TLS 1.0 or 1.1. Worst first, so the
answer opens on what is wrong; a scoped key sees only its own names.

<!-- response: GET /api/inventory/health 200 -->
```json
{
  "names": [
    {
      "name": "example.com",
      "status": "failing",
      "checks": {
        "spf": {"status": "ok", "detail": "published",
                "record": "v=spf1 include:_spf.example.net -all"},
        "dmarc": {"status": "failing",
                  "detail": "no DMARC record, so a receiver has no instruction for mail that fails authentication"},
        "mx": {"status": "ok", "detail": "2 mail exchangers",
               "hosts": ["mx1.example.net", "mx2.example.net"]},
        "blocklists": {"status": "unknown",
                       "detail": "no blocklist answered usefully — the resolver CertMate uses is almost always the reason, because the large lists refuse public resolvers. Name one of your own under dns_resolver in the discovery configuration, or in CERTMATE_DNS_RESOLVERS",
                       "unanswered": ["zen.spamhaus.org (192.0.2.13): refused this resolver"],
                       "not_covered": []},
        "hsts": {"status": "ok", "detail": "max-age 31536000s",
                 "max_age": 31536000, "includes_subdomains": true, "preload": false},
        "security_headers": {"status": "warning",
                             "detail": "no X-Content-Type-Options: nosniff",
                             "broken": [], "missing": ["no X-Content-Type-Options: nosniff"],
                             "checked_host": "www.example.com"},
        "weak_tls": {"status": "failing",
                     "detail": "the host still accepts TLS 1.0, deprecated by RFC 8996 since 2021",
                     "accepted": ["TLS 1.0"], "refused": ["TLS 1.1"], "unasked": []},
        "disclosure": {"status": "warning",
                       "detail": "the response names the software running it: Server: nginx/1.24.0",
                       "disclosed": ["Server: nginx/1.24.0"],
                       "checked_host": "www.example.com"}
      },
      "checked_at": "2026-09-22T06:30:11Z",
      "first_seen": "2026-09-01T06:30:09Z"
    }
  ],
  "summary": {"total": 1, "by_status": {"failing": 1, "warning": 0, "unknown": 0, "ok": 0},
              "tracked": 1}
}
```

`summary.tracked` (since **2.71**) is how many names domain health tracks,
within the caller's scope: the names of the certificates CertMate manages, in
its settings or on disk (a managed certificate for an IP address is left out),
the inventory's names when `domain_health.include_inventory` is on (the
default), and `domain_health.extra_domains`, each with the registrable domain
behind it; a wildcard counts as the name under it (`*.sub.example.org` as
`sub.example.org`). These are the domain health settings, not the
registration ones. A scan checks them only when `domain_health.enabled` is on
(off by default), and then only the names not checked in the last 20 hours,
at most 200 per run. 0 with no row means there is nothing to check.

Every check reports one of four statuses, and `unknown` is the one to read
carefully: it means the check could not be completed, and it is **not** a pass.
A blocklist that refuses the query — which is what every public resolver gets
from Spamhaus — has said nothing about the address, and reporting that as "not
listed" is the mistake this endpoint exists not to make. Because that refusal
can arrive as a plain NXDOMAIN, indistinguishable from "not listed", each list
is first asked about its own always-listed test point; one that cannot answer
that is not asked about your domains at all, and is named in `unanswered`.
Point CertMate at a resolver of your own — `dns_resolver.nameservers` in
`/api/inventory/config`, or `CERTMATE_DNS_RESOLVERS` in the environment — and
the answers become real.

`weak_tls` is present only when `check_weak_tls` is on: it is the one check
that opens connections a host did not invite. Its `unknown` never means the
host refused the old version — it means the host was not asked, for one of
three reasons: this CertMate build could not offer that version, the host
could not be reached, or the SSRF guard declined the target. `unasked` says
which.

Mail checks and blocklists run against the *registrable* domain, because DMARC
falls back to the organisational domain; the three header checks run against
each host, because that is what serves the site, and they share one `HEAD`
request. `checked_host` says which name answered it — a redirect from the apex
to `www` within the same registrable domain is followed, so the headers
described are the page's and not the redirect's. The checks are configured under `domain_health`
in `/api/inventory/config` and also run on `POST /api/inventory/scan`, whose
answer gains a `domain_health` summary. What each check means:
[Domain health](discovery-inventory.md#domain-health).

#### Is a newer CertMate out

**Endpoint**: `GET /api/web/update-check` — viewer (API token or dashboard session)

<!-- response: GET /api/web/update-check 200 -->
```json
{ "status": "outdated", "running": "2.34.0", "latest": "v2.35.0", "enabled": true }
```

**Off by default, and it stays off until an operator turns it on.**
`docs/ca-providers.md` offers the private CA for air-gapped systems, and an
instance nobody asked to reach the internet must not reach it — so with
`update_check.enabled` unset this answers `disabled` and no request is made.
`disabled` and `unknown` are separate answers on purpose: the first means you
did not ask, the second means CertMate asked GitHub and could not find out,
which is a reason to look at egress rules rather than at CertMate.

`unknown` is never rendered as `current`. An air-gapped instance told daily
that it is up to date, while running a release with a known defect, is worse
served than one told nothing.

The answer is cached for a day, so the footer polling it on every page load
does not make an instance into a source of traffic.

### Deployment

#### Deploy-hook configuration

**Endpoint**: `GET /api/deploy/config`, `POST /api/deploy/config` (admin)

Reads and writes the `deploy_hooks` block: the hooks that run after an
issuance or a renewal, and the targets they deliver to. This is the only way
to change that block; the bulk settings endpoint refuses `deploy_hooks`. A
rejected configuration is answered `400` with the reason. Since API contract
**2.72** a command refused by the guard names what it found (`';'`, `'&&'`,
`'$('`, `a line break`...; a control character inside it is written as an
escape, such as `\n`), and when the refusal is a hook's the answer also
carries that hook's `hook_id` and the `field` at fault (`hook`, `name`,
`command`, `timeout` or `window`), so a client can point at the field. A
refusal of something else, such as `enabled`, carries neither. Every save is audited, without the hook commands themselves. What the block holds and how
hooks run: [deploy-hooks.md](./deploy-hooks.md).

The `POST` body is a JSON object sent as `application/json`, with any of the
four keys of the block: `enabled`, `global_hooks`, `domain_hooks` and `targets`.
Since API contract **2.91** any other key is a `400` with `code: INVALID_REQUEST`
that names it in `unknown`, and nothing is saved; so is a body sent without that
content type. A key outside the four that holds what the block already holds
under that name, as `GET` returned it, is neither refused nor saved again, so
reading the configuration and sending it back works on an instance that stored
such a key before. Before 2.91 any key was stored: a body wrapped in
`{"deploy_hooks": {...}}` answered `200` and was kept where nothing reads it, so
its hooks never ran, and a body without the content type answered `500`.

#### Deploy-hook history

**Endpoint**: `GET /api/deploy/history` — admin

What ran, when, and whether it succeeded.

#### Preview a webhook deploy target

**Endpoint**: `POST /api/deploy/targets/preview` — admin, since API contract **2.34**

Send a target of type `webhook` (the body you would put in `deploy_hooks.targets`)
and get back what it would send: the method, the destination host and path, the
header names (credentials masked), the body rendered against an **example**
certificate and key (`body`), the destination (`host`, `port`, `path`), the files a
delivery would read (`files_needed`), how the server is verified, and whether the
private key is part of it (`sends_private_key`, `key_variables`). It sends nothing and reads no file, so it
is safe to call before confirming a destination. The target is validated first,
and a refusal is a `400` with the reason. See
[Webhook target](deploy-hooks.md#webhook-target-deliver-the-certificate-and-optionally-the-key).

#### Deploys waiting for a window

**Endpoint**: `GET /api/deploy/pending` — admin

Certificates that were renewed but whose deploy hook is being held until the
configured maintenance window opens.

#### Dry-run a deploy hook

**Endpoint**: `POST /api/deploy/test/<hook_id>` — admin

Runs the hook without a real certificate change, so a broken hook is found
before a renewal depends on it.

The body is optional. `{"domain": "www.example.com"}` sets the domain the hook is
run for; with no body, or a body without `domain`, it is `test.example.com`. A
body, when there is one, must be a JSON object sent as `application/json`.
Anything else is a **400**, and the hook does not run: a form body, malformed JSON,
a JSON object sent with another content type, or a JSON value that is not an
object, `[]`, `""`, `0`, `false` and `null` included. Both since API contract
**2.86**: before it, a request with no body answered **500**; `[]`, `""`, `0`,
`false` and `null` answered **200** and ran the hook for `test.example.com`; and
the other bodies answered **500**.

Answers **200** for a hook that ran, whether it passed or not: the body is the run
record, with `success`, `exit_code`, `stdout`, `stderr` and `error` (null on a pass).
A hook that is not in the configuration is a **404**, with `reason:
"hook_missing_from_config"`. Before API contract **2.37** every answer was a 404, the
run record included.

Each test writes a `test` entry on `deploy_hook` to the audit log, and since API
contract **2.72** its `status` is the outcome: `failure`, with the error, for a run
that did not pass and for a hook that is not in the configuration. Before, every
test read `success`. A hook that ran also has its run's own `deploy_hook` entry,
with `details.dry_run: true`.

#### Run a certificate's deploy hooks now

**Endpoint**: `POST /api/certificates/<domain>/deploy` — admin

Runs every enabled hook and deploy target that applies to the domain, with
`CERTMATE_EVENT=manual`. The `on_events` filter and maintenance windows are
ignored: pressing the button is the decision to deploy now.

<!-- response: POST /api/certificates/<domain>/deploy 200 excerpt -->
```json
{
  "ok": true,
  "total": 1,
  "succeeded": 1,
  "failed": 0,
  "results": [
    {
      "run_id": "5b0e6c1a2f7d4c399a610d4c2b7e9f13",
      "timestamp": "2026-10-03T09:12:44Z",
      "domain": "shop.example.com",
      "event": "manual",
      "hook_id": "reload-nginx",
      "hook_name": "Reload nginx",
      "command": "systemctl reload nginx",
      "status": "success",
      "success": true,
      "exit_code": 0,
      "stdout": "",
      "stderr": "",
      "duration_ms": 184,
      "dry_run": false,
      "error": null
    }
  ]
}
```

It answers **200 even when `ok` is false**, so the summary can be read: deploy
hooks disabled, or nothing configured for this domain, come back as `ok: false`
and `total: 0` with an `error` that says which. A run with `total: 0` ran
nothing and writes no `deploy` entry to the audit log; a run that ran something
writes one, `success` or `failure`. Non-2xx is reserved for a bad domain path
(`400`), a certificate that does not exist (`404 CERTIFICATE_NOT_FOUND`), a
deploy manager that is not running (`503`) and an unexpected failure (`500`).
Each `results[]` entry is one hook or target run. A shell hook's entry carries
`hook_name`, `exit_code`, `success`, `stdout`, `stderr`, `error`, ..., the same
record `GET /api/deploy/history` keeps. A typed target's entry carries `target`,
`type`, `success`, `status_code` and `message`, which holds the reason a failed
target gives. A certificate issued from a CSR has no key for a target that
publishes one: its entry has `target` and `type` set to `null` and a `message`
that says so.

#### Check what a domain is actually serving

**Endpoint**: `GET /api/certificates/<domain>/deployment-status` — viewer

Opens a TLS connection to the domain and compares the fingerprint of the
certificate it serves against the one CertMate holds for it. This answers
"did the new certificate reach the service", which issuance and renewal
cannot: a certificate can renew perfectly and still not be the one a load
balancer is presenting.

The verdict is cached. Add `?refresh=1` to discard the cached answer and look
again — the cache is also dropped automatically whenever the domain's
certificate changes, so a renewal does not leave a stale badge behind.

`404 CERTIFICATE_NOT_FOUND` when CertMate holds no certificate for the domain,
`400` for a domain the path rejects. A scoped key sees only its own domains.

Only what CertMate's own process can reach is reported here; a service that is
reachable from a browser but not from the container answers as unreachable,
which is what the endpoint below is for.

#### Record browser-side reachability

**Endpoint**: `POST /api/certificates/deployment-status/browser` — viewer

The dashboard reports what it could reach from the visitor's network and posts
it here. This exists because the server and the browser can see different
things: a certificate that is fine from inside the network and unreachable
from outside it is a deployment problem the server alone cannot detect.

A report is kept with the certificate and shown to every user, and the
read-only role can send one, so its fields are kept only in the form the
dashboard sends them: `method` and `source` a lower-case label of at most 32
characters (letters, digits, hyphens), `checked_at` an ISO 8601 date-time.
A value in another form is replaced by the default (`browser-fallback`,
`browser`, the server's own time); one that is not text is a `400`.

### DNS provider accounts

#### List and add accounts

**Endpoint**: `GET /api/dns/accounts` — admin
**Endpoint**: `POST /api/dns/accounts` — admin

The multi-account surface: several credentials per provider, each with its own
`account_id`, selected per certificate.

The `POST` body: `name` (or `account_id`), the account's identifier;
`provider`, left out on `/api/dns/<provider>/accounts`; `config`, the
provider's credentials under the same keys the settings page uses (see
[DNS providers](dns-providers.md)); and `set_as_default` (optional).

Since API contract **2.97** `set_as_default` must be a JSON boolean, on the create
and on the update below: a string, a number or `null` is a `400` with
`code: INVALID_REQUEST` that says so, and nothing is saved. Before 2.97 any
non-empty string was true, so `"set_as_default": "false"` made the account the
provider's default (#1647). Left out, it is `false`.

Since API contract **2.90** the body must be a JSON object sent as
`application/json`, with no key outside those five. A key it does not read is a
`400` with `code: INVALID_REQUEST` that names it in `unknown`, and nothing is
saved; so is a body sent without that content type. Both are refused before
`?check=1` (below) calls the provider. Before 2.90 a key it did not read was
ignored: `credentials` in place of `config` answered `200` and saved the account
without them, and a body without the content type answered `500`. This holds on
every path of the create, the deprecated one and the dashboard's
`/api/web/settings/accounts` included.

Since API contract **2.96** no value inside `config` may be a JSON object or a
list, since no field of a DNS account holds one. Such a value is a `400` with
`code: INVALID_REQUEST` that names it in `fields`, as `config.api_token`, and
nothing is saved. Before 2.96 it was saved where nothing reads it (#1645).

<!-- request: POST /api/dns/accounts -->
```json
{
  "name": "production",
  "provider": "cloudflare",
  "config": {"api_token": "your_cloudflare_token"},
  "set_as_default": true
}
```

`GET /api/dns-providers/accounts` and `POST /api/dns-providers/accounts` do the
same thing, at the same role, through a different implementation, and are
**deprecated since 2026-09-18**. They answer with `Deprecation`, `Sunset` and a
`Link` header pointing here, and the sunset date is **2027-03-18**: that is the
earliest they may stop answering, not the date they will.

Use `/api/dns/accounts`, or `/api/dns/<provider>/accounts`. That is the pair
flask-restx generates into `/api/swagger.json`, so it is what a generated
client speaks.

Deprecating does not move the contract version, which is the point of
deprecating rather than removing; the removal is what would bump the major.

A name that is already an account of that provider with credentials is a `409`
with `code: DNS_ACCOUNT_EXISTS`, since API contract **2.66**, and the account keeps
its credentials; change them with `PUT` below. Before 2.66 the create replaced
them and answered `200`. An account without credentials, such as the empty
`default` a new instance carries, can still be filled in by a create.

A **Route53** account takes two optional fields, since API contract **2.35**:
`auth_mode` (`access_keys`, the default, or `iam_role`) and `assume_role_arn`. In
`iam_role` mode CertMate uses the AWS credential chain of the host and the two
access-key fields are not needed; `assume_role_arn` makes it assume that role
first. Accounts that set neither behave as before. See
[DNS providers](dns-providers.md#aws-route53).

Since API contract **2.100** a Route53 account also takes `hosted_zone_id`
(optional), the ID of the hosted zone that holds a DNS alias, such as
`Z0123456789ABCDEFGHIJ` or `/hostedzone/Z0123456789ABCDEFGHIJ`. It is read in DNS
alias mode only: CertMate writes the alias TXT record to that zone and runs no
zone lookup, and an issuance whose value is not a hosted zone ID (a zone name,
say) fails before Lexicon is called. Without it the alias zone comes from a live
SOA lookup of the alias name; before 2.100 Lexicon guessed it from the registered
domain, so an alias under a delegated zone was written to the parent zone
(#1681). See
[DNS providers](dns-providers.md#multi-master-dns--domain-alias-cname-delegation).

#### Update or remove an account

**Endpoint**: `PUT /api/dns/<provider>/accounts/<account_id>` — admin
**Endpoint**: `DELETE /api/dns/<provider>/accounts/<account_id>` — admin

The `/api/dns-providers/accounts/<account_id>` forms of these are deprecated on
the same terms as the listing above. They carry no provider, so CertMate finds it:
the account id has to belong to exactly one provider. An id no provider has is a
`404`. An id several providers have is a `409` that lists them and names the path
that is not ambiguous, `/api/dns/<provider>/accounts/<account_id>`; every provider
has an account called `default`, so that one always needs the long form. Neither
refusal writes anything.

The `PUT` body holds the fields to change at its top level, under the keys the
create takes inside `config`. A field left out keeps its value, and so does one
sent as `********`, the mask the settings page shows; `set_as_default`
(optional, a JSON boolean, see the create above) makes the account the
provider's default.

<!-- request: PUT /api/dns/cloudflare/accounts/staging -->
```json
{
  "name": "Staging & Testing",
  "api_token": "new_staging_token"
}
```

Since API contract **2.96** a field that holds a JSON object or a list is a `400`
with `code: INVALID_REQUEST` that names it in `fields`, and nothing is saved; when
the field is `config`, the message says the fields go at the top level. A body
that is not a JSON object sent as `application/json` is a `400` too. Both are
refused before `?check=1` calls the provider. Before 2.96 such a field was saved
where nothing reads it, with a `200`: `{"config": {"api_token": ...}}`, the body
[DNS providers](dns-providers.md) showed, left the old token in use (#1645). A
body that was not a JSON object answered `500`. This holds on the deprecated path
and on the dashboard's `/api/web/settings/accounts/<account_id>` too.

`DELETE /api/dns/<provider>/accounts/<account_id>` is a `404` when that provider has
no account with that id, and a `500` only when the settings could not be written.
Before API contract **2.37** both were a `500`.

An account that certificates renew through is not deleted: the answer is a `409`
with `code: DNS_ACCOUNT_IN_USE` and `certificates`, the domains that use it, since
API contract **2.66**. A certificate uses the account its metadata names, as its
DNS or alias provider; one that names none uses the provider's default. Move
those certificates to another account, or delete them, first.

#### Check an account's credentials

**Endpoint**: `POST /api/dns/<provider>/accounts/<account_id>/check` (admin, since API contract **2.75**)

Makes one read-only call to the provider with the account's saved credentials
and keeps the result. A credential given by reference (`api_token_file`,
`api_token_env`) is read as issuance reads it. Two providers are checked:

- **Cloudflare**: `GET https://api.cloudflare.com/client/v4/zones?per_page=1`,
  which user and account-owned tokens can both call. It passes when the token
  reads at least one zone; a token that reaches no zone fails.
- **Route53**: `ListHostedZones` with `MaxItems` 1, with the account's keys or,
  in `iam_role` mode, the host's AWS credential chain and `assume_role_arn`.

A pass proves that the credentials can read zones, and says so in its
`reason`: permission to change DNS records is tested when a certificate is
requested, since checking it would take a write. Any other provider answers
`not_checkable`: no call is made and nothing passes. The call waits 5 seconds
for a connection and 10 seconds for the answer, and the reason names the one
that ran out. A check that cannot run (no answer, a refused connection, a
reference that cannot be read, a referenced file that is not text) is a
`failed` check, with that as its reason.
The reason is the provider's own error on one line, at most 200 characters,
with no credential in it. A reason is never the message of an exception
CertMate caught: settings refused before any call (a Cloudflare account
without its token, Route53 settings, a CA or ACME directory URL CertMate
refuses) give a fixed sentence, the Route53 and CA refusals are written to the
server log as warnings, an AWS error that is not an answer from AWS is named
by its class, and an answer from AWS gives the code and message of that
answer. An account that does not exist is a `404` with
`code: DNS_ACCOUNT_NOT_FOUND`.

<!-- response: POST /api/dns/<provider>/accounts/<account_id>/check 200 -->
```json
{
  "provider": "cloudflare",
  "account_id": "production",
  "last_check": {
    "outcome": "failed",
    "at": "2026-11-19T01:12:00Z",
    "reason": "Cloudflare answered HTTP 403: Invalid access token (code 9109)"
  }
}
```

`GET /api/dns/accounts` gives each account its `last_check`: `outcome` is
`passed`, `failed`, `not_checkable` or `never`, with `at` and `reason` null when
the account was never checked. Only a check the server ran records a result,
and it is kept apart from the settings, so no settings save can write one, and
deleting the account deletes it. A result belongs to the credentials it
checked, as issuance would read them now: it is kept under an HMAC, made with
the instance secret, of the account's fields (all but `name` and
`description`) with every referenced file and variable read. When any of them
changes the account reads `never` again (`not_checkable` for a provider with no
check). A check that failed because a reference could not be read (a missing
file, an unset variable, a file that is not text) is kept under the account's
fields and what failed: it reads back while the reference fails the same way,
and `never` once it resolves or fails another way. The instance secret is
`SECRET_KEY_FILE`, `SECRET_KEY` or the generated `.secret_key` in the data
directory: changing it makes every account read `never` until it is checked
again. A Route53 account in
`iam_role` mode uses the host's AWS identity, which is not part of that key: its
pass says that a change to that identity is not seen until the next check.

A create or an update can check first: `POST /api/dns/accounts`,
`POST /api/dns/<provider>/accounts` and
`PUT /api/dns/<provider>/accounts/<account_id>` take `?check=1`, and so do the
deprecated `POST /api/dns-providers/accounts` and the dashboard's own create
route. The check runs on the account as it would be
saved. When it fails the answer is a `422` with `code: ACCOUNT_CHECK_FAILED`
and the result in `last_check`, and nothing is saved;
`?check=1&save_anyway=1` saves the account anyway and keeps the failed result.
A provider with no check saves and keeps `not_checkable`. The answer of a save
made with `check` carries `last_check`. Without `check` a save is what it was
before 2.75.

The dashboard's CA accounts have their own routes:
`POST /api/web/settings/ca-providers/<provider>/accounts/<account_id>/check`
checks a saved CA account, `GET /api/web/settings/ca-account-checks` lists
every CA account's `last_check`, and the account save route takes `check` and
`save_anyway` as above, after every refusal of its own. A CA check makes the
checks issuance makes on the account (an email, its own or the instance's;
EAB; the directory URL; the trust bundle) and fetches the ACME directory,
following up to 5 redirects, each over https. Its best outcome is `reachable`,
never `passed`: the CA checks the account and its EAB key only when it
registers, and the reason says so.

#### Provider configuration

**Endpoint**: `GET /api/settings/dns-providers` — viewer

Not the same as the two above: this returns which providers are configured and
how, not the list of accounts. Credential values are masked.

#### Providers this instance can issue with

**Endpoint**: `GET /api/dns/providers` — viewer

Since API contract **2.50**. Whether each supported provider can issue on this
instance. A provider whose certbot plugin is not installed is refused at
issuance, after its credentials have been saved, and the published image does
not carry every plugin (see [DNS providers](dns-providers.md#availability)).
The setup wizard reads this to mark the providers it cannot use.

<!-- response: GET /api/dns/providers 200 -->
```json
{
  "certbot_answered": true,
  "checked_at": "2026-10-18T09:12:04Z",
  "providers": [
    {"provider": "cloudflare", "plugin": "dns-cloudflare", "available": true},
    {"provider": "azure", "plugin": null, "available": true},
    {"provider": "namecheap", "plugin": "dns-namecheap", "available": false}
  ]
}
```

`providers` has every provider `dns_provider` accepts. `plugin` is the certbot
plugin it needs, `null` for the ones CertMate drives with its own hook (Azure,
EfficientIP SOLIDserver, a custom script, ACME-DNS). `available` is what the
issuance preflight decides: `true` when the plugin is installed or none is
needed. It is about the provider's normal DNS-01 flow: a certificate issued
through a DNS alias uses CertMate's own hook and needs no plugin.

When certbot could not be run, `certbot_answered` is `false` and `available` is
`null` for every provider that needs a plugin: unknown, not missing. The answer
is kept for five minutes and `checked_at` says when certbot was asked; a plugin
only arrives with a new image, which is a restart.

### Notifications and events

#### Notification configuration

**Endpoint**: `GET /api/notifications/config` — admin
**Endpoint**: `POST /api/notifications/config` — admin

Reads and writes the notifications block. POST **deep-merges** against what is
stored, so a body carrying only `{"enabled": false}` turns notifications off and
leaves the channels alone — measured: three configured webhooks and the SMTP
block survive it. The `channels.webhooks` **list** is the exception: a body that
carries one is replaced by it wholesale, because a list has no key to merge on.

Credentials are masked as `********` on read and restored from disk on write
when the sentinel comes back unchanged, so the form can be saved without
re-typing them. Since API contract **2.20** each webhook also carries
`url_hint`: the **origin** of its saved URL — `https://hooks.slack.com/…`,
`https://gotify.example.com:8443/…?…` — with no path or query content and any
userinfo dropped, so an operator can tell which receiver a webhook points at
without being handed the credential. It is derived on read and ignored on write;
sending it back changes nothing. `GET /api/settings`, which the viewer role may
read, carries no `url_hint` and masks the URL whole.

Each webhook carries an `id`, assigned by CertMate and returned on every read.
Since API contract **2.21** it is what a masked secret is matched back to on
save, so renaming a webhook or changing its type keeps its URL, its token and
its custom headers. Echo it back unchanged; a submission carrying an `id` that
names no stored webhook is treated as a new one and inherits nothing. A webhook
sent without an `id` still matches on `(type, name)`, which is what
configurations written before 2.21 have, and what they had before.

Existing configurations are given ids the first time CertMate loads them, so
there is nothing to do on upgrade.

#### Send a test message

**Endpoint**: `POST /api/notifications/test` — admin

Sends through one channel without persisting anything, so a channel can be
proved before it is saved.

#### Preview a webhook payload

**Endpoint**: `POST /api/notifications/webhook/preview` — admin

Renders what a generic webhook would send for a sample event: method, URL and
header *names*. Credential values are never echoed back.

#### Webhook delivery log

**Endpoint**: `GET /api/webhooks/deliveries` — admin

Recent deliveries, newest first, so a webhook that is failing silently is
visible.

`url` is the **origin** only — `https://hooks.slack.com`, not the full
endpoint. An incoming-webhook URL carries its bearer secret in the path, so the
path, query and any `user:password@` are not kept. Entries written before this
are reduced on read as well, so the endpoint never serves one in full.

#### Send the weekly digest now

**Endpoint**: `POST /api/digest/send` — admin

Triggers the digest immediately and returns the send result, rather than
waiting for the schedule.

#### Live event stream

**Endpoint**: `GET /api/events/stream` — viewer, **session only**

Server-Sent Events for certificate lifecycle events. This is the one endpoint
on this page that a bearer token does **not** open: it requires a session
cookie, because it is built for a browser tab. A machine client should poll the
certificate endpoints or use a webhook. Since **2.60** every event about a server
certificate carries `host` beside `domain`, as the
[webhooks](webhooks.md#events) do.

### Cache

#### Cache statistics

**Endpoint**: `GET /api/cache/stats` — viewer

The deployment checks the instance has cached, one entry per domain. A key
restricted with `allowed_domains` gets the entries for certificates its scope
covers, under the rule of the certificate list, and `total_entries` counts
those.

#### Clear the deployment cache

**Endpoint**: `POST /api/cache/clear` — admin

Audited, like any other administrative action.

### Users and API keys

#### Edit or remove a user

**Endpoint**: `PUT /api/users/<username>` — admin
**Endpoint**: `DELETE /api/users/<username>` — admin

An email address belongs to one user. `POST /api/users` answers `409` "Email
address already in use by another user" when another user holds the address,
compared without case and surrounding spaces, the way SSO links by email. `PUT
/api/users/<username>` answers the same `409` when the address changes to one
another user holds. Re-saving the user's current address, re-cased or not, is
not a change, even where an install from before this rule has two users on one
address, and neither is clearing it with `""`. SSO does not link by email when
more than one user holds the address: the sign-in is refused with
`oidc_email_ambiguous`. It does not create a user for an address another user
holds either: the sign-in is refused with `oidc_email_taken`. Both name the
users in the log and the audit log. Since API contract **2.77**.

#### Create an API key

**Endpoint**: `POST /api/keys` — admin

Refused with `409 SETUP_BOOTSTRAP_ONLY` while the instance is still in setup
mode. In that state every request is served as admin to anyone who can reach
the instance, so a key minted then would be minted by whoever was there, and
it would stay valid once setup is complete. Enable local authentication (or set
`API_BEARER_TOKEN`), sign in, then create keys. `POST /api/users` answers the
same `409` for any user after the first one while setup is incomplete: the
first admin is the bootstrap.

The first admin closes setup: creating it while the instance is in setup mode
also enables local authentication, and the response says so with
`"local_auth_enabled": true`. A separate `POST /api/auth/config` is no longer
needed (on an instance already closed it answers `401`).

Until setup is complete, the anonymous admin is also refused, with the same
`409 SETUP_BOOTSTRAP_ONLY`, every write except the two the first-run screen
makes (creating the first admin, and `POST /api/auth/config`), and the reads
that carry private keys away: certificate downloads, client certificate key and
PFX downloads, and backup downloads. Restoring and uploading a backup are
refused too: a restore in that window planted a deploy hook and an admin API
key that outlived setup. To recover onto a fresh host, create the first admin
and sign in first, or start the instance with `API_BEARER_TOKEN` set
([backup](./backup.md)).

#### Revoke an API key

**Endpoint**: `DELETE /api/keys/<key_id>` — admin

Revocation takes effect immediately; the key stops authenticating on the next
request.

#### Confirm a key created during setup

**Endpoint**: `PATCH /api/keys/<key_id>` — admin, since API contract **2.7**

<!-- request: PATCH /api/keys/<key_id> -->
```json
{ "confirmed": true }
```

Keys that earlier versions let be created while the instance was in setup mode
(`created_by: "setup_user"`) stay valid, but `GET /api/keys` lists them with
`created_during_setup: true` and `needs_review: true`, and the startup log says
how many there are. Confirming records who vouched for the key and when
(`setup_origin_confirmed_by`, `setup_origin_confirmed_at`) and clears
`needs_review`; revoking removes it. Confirming is refused in setup mode, for a
key that was not created during setup (`400 API_KEY_NOT_CONFIRMABLE`), and for
an unknown key (`404 API_KEY_NOT_FOUND`).

### Backups and storage

#### Delete a backup

**Endpoint**: `DELETE /api/backups/delete/<backup_type>/<filename>` — admin

#### Test a CA provider

**Endpoint**: `POST /api/settings/test-ca-provider` — admin (operator before API contract 2.31)

Checks that the configured ACME directory answers, before an issuance depends
on it.

#### Backfill Azure Key Vault certificate objects

**Endpoint**: `POST /api/storage/azure-keyvault/backfill-certificates` — admin

For an instance that stored certificates as Key Vault *secrets* and later
enabled the native *certificate* surface: this creates the certificate objects
for domains that already exist as secrets. It does not re-issue anything.

---

### Storage backends

Where certificates live. The default is the local filesystem; the remote
backends are Azure Key Vault, AWS Secrets Manager, HashiCorp Vault, Infisical
and any S3-compatible object store.

#### Read the current backend

**Endpoint**: `GET /api/storage/info` — viewer

Reports which backend is configured and, if a remote one failed to initialise,
that CertMate fell back to local disk. `/api/health` carries the same fact as a
`storage` check, which is the one to watch: an instance that believes it is
writing to Azure and is writing to an ephemeral container filesystem looks
perfectly healthy from everywhere else.

#### Change the backend

**Endpoint**: `POST /api/storage/config` — admin

#### Test a backend before committing to it

**Endpoint**: `POST /api/storage/test` — admin (operator before API contract 2.31)

Opens a connection with the credentials given and reports whether they work,
without storing them. Worth doing before `POST /api/storage/config`: a backend
that cannot authenticate is a backend that silently falls back.

#### Migrate between backends

**Endpoint**: `POST /api/storage/migrate` — admin

Copies certificates from the current backend to another. Read
[Migrating between backends](storage.md#migrating-between-backends) before running it.

#### Backfill Azure Key Vault certificate objects

**Endpoint**: `POST /api/storage/azure-keyvault/backfill-certificates` — admin

For an instance that stored certificates as Key Vault *secrets* and later
enabled the native *certificate* surface: creates the certificate objects for
domains that already exist as secrets. It does not re-issue anything.

### Backups

#### List backups

**Endpoint**: `GET /api/backups` — viewer

Newest first, since API contract **2.66**. Each entry has `filename`, `size` (bytes) and `created`, and the
archive's own `metadata`. `size` and `created` were declared on the entry and always `null` before
API contract **2.37**; they were only inside `metadata`.

#### Create one

**Endpoint**: `POST /api/backups/create` — admin

`include_secrets` decides whether the archive can restore this instance. The
default is a share-safe archive: private keys, the ACME account key and the
private CA key are left out, so it is a configuration snapshot rather than a
restorable backup. Set `CERTMATE_BACKUP_PASSPHRASE` and ask for secrets to get
one that can actually restore, encrypted at rest.

#### Download, restore, delete

**Endpoint**: `GET /api/backups/download/<backup_type>/<filename>` — admin
**Endpoint**: `POST /api/backups/restore/<backup_type>` — admin
**Endpoint**: `DELETE /api/backups/delete/<backup_type>/<filename>` — admin

Only unified backups can be restored.

A successful restore answers with `reissue_required`: the certificates that came
back **without a private key**, which is every certificate in a share-safe
archive, and never a CSR-only one, whose key was never here. The list is empty
after a full restore. When it is not, `next_step` says what to do: re-enter
the DNS provider credentials (a share-safe archive masks them), then reissue
each listed certificate. Until then they cannot serve TLS. These fields are
there since API contract **2.25**; since **2.26** a renewal of such a
certificate answers `REISSUE_REQUIRED` rather than trying.

#### Upload one taken elsewhere

**Endpoint**: `POST /api/backups/upload` — admin

For moving an instance to a new host: upload the archive here, then restore it.

### Monitoring

#### Metrics summary

**Endpoint**: `GET /api/metrics` — viewer

A JSON summary of what the Prometheus exporter exposes. It answers `503` when
the Prometheus client library is not installed.

The scrape target itself is the separate `/metrics` route, and it is **not**
public: it carries the same viewer requirement, because its series enumerate
every managed domain. A key restricted with `allowed_domains` gets the series
about its own domains only: those with a `domain` label its scope covers
(every name of the certificate, as on the certificate routes), and none of the
instance's totals.

#### Scan for zombie domains

**Endpoint**: `POST /api/certificates/zombies/scan` — admin

Looks for managed domains whose DNS no longer resolves to anything you control.
A certificate for a name you have let go is a certificate that will keep being
renewed and can no longer be validated, and the renewal failures are the first
anyone usually hears of it.

Each certificate comes back `alive`, `suspect`, `zombie` or — since API
contract **2.19** — `unverifiable`, with a matching count in the summary.

`unverifiable` means **nothing was asked**, which is not the same as nothing
being there. It is the answer for a **wildcard with no probe host**: a
wildcard does not cover its own apex (RFC 6125), so `*.example.com` cannot be
checked by contacting `example.com` — that is the one name the certificate is
guaranteed not to cover, and it is frequently a name that resolves to nothing
while every host the certificate protects is up. Set `deployment_host` to a
name the wildcard covers (`PATCH /api/certificates/<domain>`, or Settings →
Probe in the UI) and the check runs there instead. The response carries a
`reason` saying exactly that. A scan that crashed is `unverifiable` too, for
the same reason: the scanner's own failure is not a finding about the estate.

The concrete SANs of a wildcard certificate are still probed as themselves, so
one live SAN makes the certificate `alive` whether or not a probe host is set.

---

## Error Handling

### Error Response Format

Every failure carries a human-readable `error` and a machine-readable `code`:

<!-- illustration: the error envelope every route uses -->
```json
{
 "error": "Certificate not found for domain: example.com",
 "code": "CERTIFICATE_NOT_FOUND"
}
```

`code` is **always a string**. Failures raised by the HTTP layer rather than by
the application — an unmatched path, a wrong method, a body over the size limit
— carry two more fields, `message` (the framework's description) and `status`
(the numeric status, which is also the status line):

<!-- illustration: the error envelope of a URL no route serves -->
```json
{
 "error": "Not Found",
 "message": "The requested URL was not found on the server.",
 "code": "NOT_FOUND",
 "status": 404
}
```

Until the contract version moved to **2.0**, `code` on that second shape was
the status *integer* while every application error used a string, so a client
could not branch on the field without checking its type first. It is one type
now, and the number a caller may have been reading is in `status` on those same
responses. The version is on every response as `X-CertMate-API-Version`. It became
**2.1** when the async issuance endpoints gained `ISSUANCE_QUEUE_FULL`, and
**2.2** when every certificate-info response gained `expired` and
`seconds_left`, and **2.3** when `POST /api/client-certs/ca/reset` was added.

### Codes

Branch on these rather than on the message text, which is written for people
and may be reworded.

| Code | Typical status | Means |
| --- | --- | --- |
| `CERTIFICATE_NOT_FOUND` | 404 | No certificate for that domain on this instance |
| `CERT_FILE_NOT_FOUND` | 404 | The certificate exists but the requested file does not |
| `JOB_NOT_FOUND` | 404 | Unknown async issuance job id |
| `DOMAIN_REQUIRED` | 400 | The request named no domain |
| `INVALID_REQUEST` / `INVALID_FORMAT` | 400 | The body failed validation |
| `INVALID_FILE` / `INVALID_FILE_TYPE` / `INVALID_PATH` | 400 | Bad file argument |
| `INVALID_KEY_FORMAT` / `KEY_FORMAT_NOT_APPLICABLE` / `KEY_CONVERSION_FAILED` | 400/422 | Key export could not be produced in the requested form |
| `AUTO_RENEW_FLAG_REQUIRED` | 400 | `enabled` missing from an auto-renew update |
| `INCOMPATIBLE_PARAMETERS` | 400 | Two request fields contradict each other |
| `AUTH_HEADER_MISSING` / `INVALID_AUTH_FORMAT` / `INVALID_AUTH_SCHEME` / `INVALID_TOKEN` / `AUTH_ERROR` | 401 | Authentication failed, and which part |
| `SESSION_REQUIRED` | 401 | The endpoint needs a browser session, not a bearer token |
| `INSUFFICIENT_ROLE` | 403 | Authenticated, but the role is too low |
| `DOMAIN_OUT_OF_SCOPE` | 403 | The API key is scoped to other domains, or the certificate also covers a name outside the key's scope, or the route is for client certificates, backups or the inventory configuration, which a key restricted to domains cannot use |
| `PRIVKEY_REQUIRES_OPERATOR` | 403 | Private-key download needs operator or above |
| `CERTIFICATE_ALREADY_EXISTS` | 409 | A certificate for that domain is already managed |
| `DOMAIN_OPERATION_IN_PROGRESS` | 409 | Another create/renew holds this domain's lock |
| `METADATA_SCHEMA_DOWNGRADE` | 409 | `metadata.json` was written by a newer build; the write was refused |
| `DOMAIN_NOT_IN_SETTINGS` | 409 | The certificate exists on disk but no settings entry names it |
| `EXTERNAL_CERTIFICATE` | 409 | The certificate was imported as external: CertMate does not issue, renew or reissue it |
| `NAMES_ALREADY_MANAGED` | 409 | An external import or replacement names a DNS name or an address another managed certificate already covers, or a create, reissue or import through a CA names one an external certificate covers |
| `CERTIFICATE_NOT_EXTERNAL` | 409 | A replacement by upload for a certificate CertMate renews through a CA |
| `REPLACEMENT_UNCHANGED` / `REPLACEMENT_EXPIRES_EARLIER` | 409 | A replacement uploads the certificate in place, or one that expires earlier without `allow_earlier_expiry` |
| `CERTIFICATE_HAS_LINEAGE` | 409 | A replacement for a certificate whose directory holds a certbot lineage |
| `ACME_RATE_LIMITED` | 422 | The CA refused because a rate limit was reached — waiting is the fix, retrying is the cause |
| `CERTIFICATE_CREATION_FAILED` / `CERTIFICATE_REISSUE_FAILED` / `CERTIFICATE_REISSUE_REJECTED` | 422 | Issuance was attempted and refused |
| `RENEWAL_CONFIG_BROKEN` | 422 | certbot's renewal config for this lineage no longer resolves; reissue |
| `REISSUE_REQUIRED` | 422 | The certificate has no private key left anywhere to renew with (typically after restoring a share-safe backup); only a reissue repairs it |
| `DNS_ACCOUNT_NOT_CONFIGURED` | 422 | The DNS account this certificate uses is gone from settings |
| `ISSUANCE_QUEUE_FULL` | 429 | Too much async issuance is already queued or running; the body carries the depth and the limit |
| `ADOPTION_UNAVAILABLE` | 503 | Discovery/adoption is not available on this build |
| `ASYNC_ISSUANCE_DISABLED` | 503 | Async issuance is switched off |
| `CERTIFICATE_CREATION_ERROR` / `CERTIFICATE_RENEWAL_ERROR` / `CERTIFICATE_REISSUE_ERROR` / `CERTIFICATE_DOWNLOAD_ERROR` / `AUTO_RENEW_UPDATE_FAILED` / `CERTIFICATE_REPLACE_FAILED` | 500 | The operation failed unexpectedly; the server log has the cause |
| `INTERNAL_SERVER_ERROR` | 500 | An exception escaped a handler |
| `NOT_FOUND`, `METHOD_NOT_ALLOWED`, `REQUEST_ENTITY_TOO_LARGE`, … | 4xx | Refused by the HTTP layer; the symbol is the status name |

### Common HTTP Status Codes

| Code | Meaning             | Example                   |
| ---- | ------------------- | ------------------------- |
| 200  | Success             | Certificate listed        |
| 201  | Created             | Certificate created       |
| 400  | Bad Request         | Missing required field    |
| 401  | Unauthorized        | Invalid/missing token     |
| 403  | Forbidden           | Role or domain scope      |
| 404  | Not Found           | Certificate doesn't exist |
| 409  | Conflict            | Operation already running |
| 422  | Unprocessable       | Issuance refused by the CA |
| 429  | Too Many Requests   | Rate limit exceeded       |
| 500  | Server Error        | Internal error            |
| 503  | Service Unavailable | OCSP/CRL not available    |

### Example Error

```bash
curl http://localhost:8000/api/client-certs/invalid-id \
 -H "Authorization: Bearer TOKEN"

# Response
{
 "error": "Certificate not found: invalid-id",
 "message": "Certificate not found: invalid-id",
 "code": "NOT_FOUND",
 "status": 404
}
```

---

## Audit Logging

Certificate-lifecycle operations and configuration/access-control changes are
recorded to an audit log. This includes the security-relevant lifecycle paths —
successful and failed create, renew, reissue, deploy, and auto-renew toggles,
plus **unattended (scheduler-driven) renewals** — each attributed to the actor
that performed it and the trigger that caused it.

Since API contract **2.72** it also records:

- **Client certificates created, renewed and revoked** (`resource_type:
  client_certificate`, `details.common_name`), including an attempt the
  certificate manager refuses (`status: failure`, with its reason). A renewal
  names the certificate it issued (`details.new_identifier`). A batch writes
  one `create` per row; a row with no common name, or one that cannot be
  read, is named by its row (`batch row 3`). A refused create names what the
  request sent as one printable line of at most 200 characters, a control
  character written as its escape and a longer name cut with a marker
  (`... [cut, 20000 characters]`), so a refusal cannot grow the chain without
  bound. A request refused before it reaches a certificate (an
  invalid identifier or reason, a certificate that does not exist) writes
  nothing.
- **Every server or client certificate download from the API and the
  dashboard** that is handed over, server (`certificate`) or client
  (`client_certificate`, with `details.common_name`): one `download` entry per
  request, so a ZIP of four files is one entry, with `details.file_type` and
  `details.key_included` saying whether what was handed over carried the
  private key. A batch download from the dashboard is one `batch_download`
  entry naming the certificates in it (`details.domains`, and how many in
  `details.count`); it never carries a key. A server-certificate download
  refused for the caller's role or scope is a `denied` entry, as before; a
  request answered with an error writes no `download` entry. The ACME
  server's certificate URL, which an ACME client reads once its order is
  issued, writes none.

Downloads add to the log's size: an automation that pulls a certificate on a
schedule writes an entry on every pull, about 105,000 a year at one every 5
minutes. The `.log` file rotates (10 MB × 5 by default,
`CERTMATE_AUDIT_LOG_MAX_BYTES` and `CERTMATE_AUDIT_LOG_BACKUP_COUNT`); the
hash chain below grows until part of it is archived (see
[Retention](./compliance.md#retention-archiving-part-of-the-chain)).

### Log format

The audit log is written to `logs/audit/certificate_audit.log`. Each line is a
standard Python log line whose message is the JSON audit entry:

<!-- illustration: a line of the audit log file -->
```
2026-06-15 18:00:00 - certmate.audit - INFO - {"timestamp": "...", ...}
```

To recover the JSON, split each line on the literal ` - INFO - ` and parse the
remainder. Note two time bases: the line prefix timestamp is **local** server
time, while the JSON `timestamp` field is **UTC** (ISO-8601). Read it live with:

```bash
tail -f logs/audit/certificate_audit.log
```

### Entry shape

<!-- illustration: an entry of the audit log file -->
```json
{
  "timestamp": "2026-06-15T18:00:00.000000+00:00",
  "operation": "renew",
  "resource_type": "certificate",
  "resource_id": "api.example.com",
  "status": "success",
  "user": "api_key:renew-bot",
  "ip_address": "10.0.0.9",
  "details": {"force": false, "renewed": true},
  "error": null,
  "actor": {
    "kind": "agent",
    "id": "9f2c…",
    "label": "api_key:renew-bot",
    "token_prefix": "cm_1a2b",
    "agent_session": "sess-9f2"
  },
  "trigger": {"cause": "agent"}
}
```

- **`status`**: `success`; `failure`, with the reason in `error`; `denied`, when
  a role or a key's scope refused the request; or `skipped`, since API contract
  **2.92**: the operation had nothing to do. A manual renewal that replaced
  nothing is `skipped`, with `details.renewed: false` and the reason in
  `details.reason`, such as `Certificate not yet due for renewal`, or `Reissued
  from the stored CSR, but the CA returned the same certificate` for a CSR-only
  certificate. One that did renew has `details.renewed: true`. Before 2.92 both
  were `success`, and `details` held only `force`. The scheduled renewal writes
  no entry for a certificate certbot finds not yet due, as before. The SIEM sink
  sends `skipped` at a success's severity: syslog 6 (informational), CEF 3.
- **`actor.kind`** — `user` (a human session / OIDC login), `api_token` (an API
  key or the API Bearer Token), `agent` (an API key explicitly flagged
  as an AI/MCP agent — see below), `scheduler` (an unattended renewal job), or
  `system`. It is derived **only from the authenticated identity**.
- **`actor.id` / `token_prefix`** — the stable API key id and token prefix behind
  the action (absent for the API Bearer Token, which cannot be told
  apart per-caller — prefer scoped keys).
- **`actor.agent_session` / `agent_id`** — the values of the client-supplied
  `X-CertMate-Agent-Session` / `X-CertMate-Agent-Id` headers (the MCP server
  sends them). These are an **informational claim only**: they are recorded for
  correlation but never change `actor.kind`, so a non-agent caller cannot forge
  an `agent` attribution.
- **`trigger.cause`** — `manual`, `api`, `agent`, `scheduled_renewal`, or
  `event`; for scheduled renewals `trigger.job_id` names the job.

To have an agent's actions recorded as `actor.kind="agent"`, create a scoped API
key with `is_agent: true` (a checkbox on Settings → API Keys, or `is_agent` in
`POST /api/keys`) and point the MCP server at it. See the [MCP guide](./mcp.md).

### Reading the audit log over the API

`GET /api/activity?limit=N` returns the most recent entries (admin/viewer,
bounded to 500), **newest first**. Since API contract **2.22** that ordering is
stated rather than merely observed: the code always documented it and did the
opposite, so the page opened on the oldest entry in the log. `limit` selects
the window — the most recent N — and the direction within it is newest to
oldest. `GET /api/web/audit-logs` answers the same way.

It can also be **narrowed**, by any of `operation`, `resource_type`,
`resource_id`, `user` and `status`:

```bash
# Which users were created while the instance was still in setup mode?
curl -H "Authorization: Bearer $TOKEN" \
  "https://certmate.local/api/activity?operation=create&resource_type=user&user=setup_user"
```

A filter is **not** applied to the tail an unfiltered call would return. The
search walks backwards until it has `limit` matches or reaches the start of the
log, because "matches among the last hundred" would answer "there are none" for
anything older.

The response carries `complete` for exactly that reason:

| `complete` | entries | means |
|---|---|---|
| `true` | empty | there are none — safe to act on |
| `true` | some | all of them, and there are no more |
| `false` | some | it stopped at `limit`; there may be older matches |
| `false` | empty | it could not read the log — **not** "there are none" |

An unfiltered call always reports `complete: true`: the last `limit` entries
*are* the whole answer to "what happened recently".

### Tamper-evidence (hash chain)

Alongside the human-readable log, every entry is appended to a tamper-evident
SHA-256 **hash chain** at `data/audit/certificate_audit.chain.jsonl`. Each record
is `{seq, entry, prev_hash, hash}` where `hash` commits to the entry and the
previous record's hash, and `seq` is a gap-free counter — so any modification,
deletion, or reorder by anyone who cannot recompute the whole chain is
detectable and localizable. It is on by default; disable with
`CERTMATE_AUDIT_CHAIN=0`.

**Verify from the API:** `GET /api/audit/verify` (admin) returns the verifier
result and HTTP `200` when intact or `409` when broken:

<!-- response: GET /api/audit/verify 200 -->
```json
{
  "ok": true,
  "count": 128,
  "first_seq": 0,
  "last_seq": 127,
  "head_hash": "5ee1c0d9a8f46b02e7c3d51f9a20b8e4c6f7d3a1b9e05c28d4f6a7b3e1c9d02f",
  "error_seq": null,
  "reason": "intact",
  "checkpoint_verified": true,
  "checkpoint_seq": 99,
  "checkpoint_reason": "consistent with signed checkpoint at seq 99"
}
```

`checkpoint_*` is the cross-check against the newest signed checkpoint: one is written
every 100 entries and on every clean stop, so a new instance answers
`checkpoint_verified: false`, no `checkpoint_seq`, and a `checkpoint_reason` that says
why (`no checkpoints written yet`). A broken chain has `ok: false`, the offending
`error_seq`, and a `409`. After a prune the chain starts from a signed anchor that
attests the entries removed, and the answer also carries `anchored` and `anchor_seq`,
with `anchor_signature_ok: true` when the anchor's signature verifies (when it does not,
`ok` is false and `reason` says so).

**Verify off-box:** the standalone verifier depends only on the Python standard
library, so an auditor can run it without installing or trusting CertMate:

```bash
python -m modules.core.audit_verify data/audit/certificate_audit.chain.jsonl
# OK: audit chain intact (128 entries, seq 0..127)
# or: FAIL: audit chain broken at seq 42: hash mismatch at seq 42: entry was modified
```

Exit code `0` intact, `1` broken (with the offending `seq` and reason), `2`
missing/unreadable.

### Signed export bundle (third-party verifiable)

The instance holds an Ed25519 signing key, persisted at `data/.audit_signing_key`
(generated on first run, `0600`; override with `AUDIT_SIGNING_KEY_FILE` to hold
it off-box). Its public identity is exposed at `GET /api/audit/public-key`
(admin): `{algorithm, public_key_pem, fingerprint}`. The chain head is signed
into periodic checkpoints (`certificate_audit.checkpoints.jsonl`).

`GET /api/audit/export` (admin, optional `?from_seq`/`?to_seq`) returns a signed,
self-verifying bundle — `{manifest, entries, bundle_signature}`. The manifest
pins the instance fingerprint, public key, seq range and `head_hash`; the
signature is over the canonical manifest, which (via `head_hash`) transitively
commits to every entry. An auditor verifies it **off the box** without running
or trusting CertMate, optionally pinning the key out of band:

```bash
python -m modules.core.audit_verify --bundle bundle.json --pubkey instance.pem
# OK: audit bundle intact and signed (128 entries, seq 0..127; signed by 0m2V5lDmnkPWOUHX)
```

The verifier checks the chain structure, that the manifest matches the entries,
the Ed25519 signature, and that the fingerprint matches the (optionally pinned)
public key.

**Partial slices.** A full export starts at the genesis and is
`format_version: 1`. A slice that starts mid-chain (`?from_seq=N` past the first
entry) is `format_version: 2` and additionally carries `anchor_prev_hash` /
`anchor_seq` in the manifest — the predecessor hash its first entry continues
from — so the fragment can be verified even though it has no genesis. The anchor
is inside the signed manifest, so the signature attests it. The verifier reports
such a bundle as a **partial slice** and names the anchor seq: it proves the
entries from the anchor forward are authentic and ordered, and proves nothing
about what came before. Verifiers older than v2.23.0 report `unsupported bundle
format_version 2` for an anchored slice; full exports remain byte-compatible
with them.

> **Threat-model honesty.** The chain + signature detect any interior
> modification, deletion, or reorder, and tie an export to this instance's
> public key — for anyone who does not hold the signing key. They do **not**
> bind the operator, who holds the key and could re-sign a rewritten chain, and
> tail truncation is only caught by comparing exports over time (a later export
> with fewer entries) or against an externally held checkpoint. Fully
> constraining the operator requires shipping the signed checkpoints to an
> external append-only sink — opt-in external anchoring, a planned follow-up not
> yet shipped. See [compliance.md](./compliance.md).

---

## Certificate Types

### API mTLS

For API client authentication via mutual TLS.

<!-- illustration: a value of cert_usage -->
```
cert_usage: "api-mtls"
```

### VPN

For VPN client authentication.

<!-- illustration: a value of cert_usage -->
```
cert_usage: "vpn"
```

### Custom Usage Types

You can use any custom usage type string:

<!-- illustration: a value of cert_usage -->
```
cert_usage: "custom-application"
```

---

## Best Practices

### Security

1. **Protect Your Token**
 - Keep tokens secret
 - Rotate tokens regularly
 - Use HTTPS in production

2. **Certificate Management**
 - Enable auto-renewal
 - Monitor expiration dates
 - Review audit logs regularly
 - Revoke compromised certs immediately

3. **Rate Limiting**
 - Respect rate limits
 - Implement exponential backoff
 - Batch operations when possible

### Performance

1. **Use Batch Operations**
 - Import multiple certs at once
 - Reduces API calls
 - Better error reporting

2. **Filter Results**
 - Use query parameters
 - Filter by usage or status
 - Reduces data transfer

3. **Cache When Appropriate**
 - Cache certificate metadata
 - Refresh periodically
 - Check expiration locally

---


---

<div align="center">

[← Back to Documentation](./README.md) • [Quick Start →](./guide.md) • [Architecture →](./architecture.md)

</div>
