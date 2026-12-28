# Security Policy

CertMate handles TLS private keys, ACME account credentials, and DNS-provider
API tokens. We take security reports seriously and treat them as the highest
priority class of issue in this project.

## Supported versions

Only the latest minor release line receives security fixes. Operators running
older lines should upgrade to the latest patch on `2.64.x` before reporting —
fixes for retired lines are out of scope.

| Version   | Supported           |
| --------- | ------------------- |
| `2.64.x`  | Yes                 |
| `< 2.64`  | No (please upgrade) |

The supported line moves forward with each `2.x.0` release; everything below
it is retired at that moment. This file is updated by the release tooling, so
the line above is always the one currently receiving fixes.

## Reporting a vulnerability

**Do not open a public GitHub issue or pull request for security reports.**
Public disclosure before a fix is available puts every operator running
CertMate at risk.

### Preferred channel — GitHub Private Vulnerability Reporting

Open a private security advisory:
<https://github.com/fabriziosalmi/certmate/security/advisories/new>

This is the recommended path. It keeps the report private, gives both sides a
durable record, lets the maintainer coordinate a fix in a private fork, and
the published advisory becomes the CVE record once a fix ships.

### Fallback channel — email

If you cannot use GitHub advisories (no GitHub account, the form is
unavailable, the bug is in the advisory flow itself), email
**fabrizio.salmi@gmail.com** with:

- A descriptive subject prefixed with `[certmate-security]`
- The CertMate version you tested against (output of `docker image inspect`
  or the running container's `/health` endpoint includes the version)
- Reproduction steps or a proof-of-concept
- The impact you observed and the impact you expect

Encrypted email is welcome but not required.

## What to expect

| Stage | Target |
| ----- | ------ |
| Acknowledgement of the report | within 72 hours |
| Triage decision (accept / decline / need more info) | within 7 days |
| Fix landed on `main` (for accepted reports) | within 30 days for high/critical severity |
| Public advisory + release | coordinated with the reporter |

If a report sits in `accept` state for longer than the target above, send a
gentle nudge to the same channel.

## Scope

In scope:

- The CertMate application code in this repository (Python backend, JS
  dashboard, Flask routes, certbot integration, storage backends, deploy
  hooks).
- The Docker image published from this repository.
- The default configuration shipped in the repository.

Out of scope:

- Third-party dependencies whose vulnerabilities should be reported upstream
  (certbot, acme.sh, the Azure / AWS / GCP SDKs, etc.). We will of course
  pull in the fixed version once it lands upstream.
- Operator misconfiguration (running CertMate as root, exposing the
  dashboard on a public interface without auth, granting overly broad DNS
  API tokens, etc.). The documentation calls these out; if you find a
  scenario where the default configuration is unsafe, that *is* in scope.
- Issues that require physical access or local root on the host running
  CertMate.

## Security model notes

### Deploy hooks are an admin-controlled execution surface

Deploy hooks run operator-configured shell commands on the CertMate host after a
successful issuance or renewal (to reload nginx/HAProxy, copy the certificate
into place, run custom scripts). This is **intentional**: a user with the
**admin** role can configure commands that CertMate then executes, so admin
access is equivalent to shell access on the host.

Hook commands are validated to reject shell metacharacters and references to
CertMate's own infrastructure secrets (`settings.json`, `api_bearer_token`,
`client_secret`, `vault_token`, `.env`). That validation is defence-in-depth
against accidental footguns — it is **not** a sandbox and is not intended to
contain a malicious admin. The issued certificate's own private key
(`privkey.pem`) is deliberately **not** blocked, because installing it is the
normal job of a deploy hook.

Treat the admin role as highly privileged: grant it only to trusted operators,
and prefer scoped, non-admin API keys for automation that only needs to create
or download certificates.

### Keeping credentials out of `settings.json`

DNS provider API tokens and the OIDC client secret are stored in
`settings.json` as cleartext JSON, in a file written `0600`. The permission is
correct and is not the interesting part: that file is what gets backed up,
copied between hosts, mounted into a container and attached to a bug report.

Any of those fields can instead **name** where its value lives, the way
`API_BEARER_TOKEN_FILE` already does for the bearer token. Beside a field, write
`<field>_file` with a path or `<field>_env` with a variable name:

```json
{
  "dns_providers": {
    "cloudflare": {
      "accounts": {
        "prod": { "api_token_file": "/run/secrets/cloudflare_api_token" }
      }
    }
  },
  "oidc": { "client_secret_env": "CERTMATE_OIDC_CLIENT_SECRET" }
}
```

The value is read at the moment it is used — to run certbot, or to build the
OIDC client — and is never written back, so a settings save does not turn a
reference into a stored secret. Listing accounts and rendering the settings page
do not read it at all: an account counts as configured because the reference is
present, not because the secret could be read.

Details worth knowing before relying on it:

- A reference **wins over** a value in the same field. Adding `api_token_file`
  next to an existing `api_token` switches over immediately; the stale literal
  is ignored rather than silently preferred.
- `_file` wins over `_env` if both are present.
- Trailing whitespace is stripped, because `docker secret` and
  `kubectl create secret --from-file` both produce files ending in a newline.
- A reference that resolves to nothing is **refused**, not treated as empty. A
  missing mount fails issuance with a log line naming the field and the path,
  rather than sending a blank token to the DNS provider.
- A `_file` reference is read only from a regular file of at most 64 KiB that
  holds UTF-8 text. A missing file, a directory, a FIFO or a device, a larger
  file, a file that is not text and an empty one are each refused with that
  reason, the same way; a FIFO or a device is refused without being read. A
  file over 64 KiB, which was read before this limit, is now refused.

This does not encrypt anything and is not a substitute for protecting the data
volume. What it does is let the highest-value secrets live wherever the
deployment already keeps secrets, instead of in the file that travels.

### Settings that have their own endpoint

`POST /api/settings` accepts the documented configuration keys only. These
cannot be written through it, because each is a privilege or an execution
surface, and each has an endpoint of its own with its own validation and audit:

| Key | Where it is changed |
| --- | --- |
| `users` | `POST /api/users` |
| `api_keys` | `POST /api/keys` |
| `deploy_hooks` | `POST /api/deploy/config` |
| `local_auth_enabled` | `POST /api/auth/config` (admin) |
| `oidc` | `POST /api/auth/oidc/settings` (admin) |
| `api_bearer_token`, `api_bearer_token_hash` | `API_BEARER_TOKEN` or `API_BEARER_TOKEN_FILE`, read at startup |

A refused key is answered `400`, with a `hint` naming the endpoint.

### API tokens are stored as HMAC digests

The bearer token and API keys are stored as HMAC-SHA256 digests keyed by
`SECRET_KEY`, so `settings.json` on its own does not give them away. When
`SECRET_KEY` is not set, CertMate generates the key into `data/.secret_key`,
beside `settings.json`, and a copy of the whole `data/` directory then holds
both. Set `SECRET_KEY` (or `SECRET_KEY_FILE`) outside the data volume to keep
them apart.

### The audit log

Every change to settings, users, API keys, deploy hooks and the local-auth
switch is recorded with the operator and the source IP, and so are
authorization denials. The readable log is `logs/audit/certificate_audit.log`,
one entry per line: a timestamp, the logger and the level, then the entry as a
JSON object. The tamper-evident record is the hash chain under `data/audit/`;
see [Compliance](docs/compliance.md) and
[Audit Logging](docs/api.md#audit-logging) in the API reference.

### The setup window

Until the first operator credential exists (a local admin with local auth
enabled, `API_BEARER_TOKEN`, or OIDC), every request is served as admin to
anyone who can reach the instance. So during setup CertMate only
**bootstraps**: it creates the first admin and turns login on. API keys and
further users are refused with `409 SETUP_BOOTSTRAP_ONLY` until setup is
complete, because anything created in that window would be created by whoever
was there and would outlive it. API keys that an older version let be created
during setup stay valid, but are flagged in Settings > API Keys and in the
startup log until an operator confirms or revokes each one.

## Known dependency constraint

**Status: resolved by the certbot 5.8 stack (#103).** CertMate now pins
`certbot==5.10.0`, `acme==5.10.0`, `josepy==2.4.0`, `cryptography==51.0.1` and
`pyopenssl==26.5.1`. certbot and acme 5.10.0 require `cryptography>=47`, and
pyOpenSSL 26.5.1 requires `>=49,<52`, so pip refuses a pin outside that window.
None of the four advisories below applies to `cryptography` 51.0.1: measured
with `pip-audit` against the installed set, `46.0.7` carried four advisories
and `50.0.2` none, and for `51.0.1` OSV, GitHub's advisory database and the
advisories pyca/cryptography publishes in its repository list none. The text
below stays as the record of why the pins were held for as long as they were,
and as the assessment of what was reachable in the meantime; an advisory
against `cryptography` that is not listed here has not been assessed, and
should be treated as new.

Until that migration, CertMate pinned `cryptography==46.0.7` and
`pyopenssl==26.0.0`. Every version that would clear the advisories below
needed a pyOpenSSL that broke the then-pinned ACME stack, so the pins were held
deliberately: the alerts were open by choice, not by oversight. One reason
blocked all of them, and one fix cleared all of them (issue #103); both are
described once, after the advisories.

**Four advisories were held by that constraint.** The first is a flaw in the
OpenSSL statically linked into the `cryptography` wheel; the other three,
published 2026-08-03, are in `cryptography`'s own code and are reached only
through specific APIs. That difference is what makes the reachability argument
below hold for the three, and it is why they are analysed separately rather
than folded into the first.

### GHSA-537c-gmf6-5ccf — vulnerable OpenSSL statically linked in `cryptography` wheels

CertMate currently pins `cryptography==46.0.7`, which is flagged HIGH by
GHSA-537c-gmf6-5ccf: wheels of `cryptography` prior to `48.0.1` statically
link an OpenSSL vulnerable to CVE-2026-45447 (heap use-after-free in
`PKCS7_verify()`, OpenSSL security advisory of 2026-06-09). The fixed
versions are `48.0.1` and later; there is no backported fix on the `46.x`
or `47.x` lines (`46.0.7` is the final `46.x` release).

**Why the bump was blocked (on the 2.10.0 stack).** The constraint chain,
verified against PyPI metadata and a clean-room install on 2026-07-07:

- `acme==3.3.0` requires `pyOpenSSL>=25.0.0`; `josepy==1.13.0` also depends
  on pyOpenSSL. These pins, together with `certbot==2.10.0`, are
  deliberately held (see issue #103).
- The first pyOpenSSL release whose metadata admits cryptography `48.x` is
  `26.2.0` (`cryptography>=46.0.0,<49`). The pinned `pyopenssl==26.0.0`
  caps at `<47`, and `26.1.0` caps at `<48`.
- pyOpenSSL `26.2.0` (2026-05-04) removed the long-deprecated
  `OpenSSL.crypto.X509Extension`.
- `acme==3.3.0` references `crypto.X509Extension` in the signature of
  `acme.crypto_util.gen_ss_cert()` without `from __future__ import
  annotations`, so the name is evaluated at import time. With
  `pyopenssl>=26.2.0`, `import acme.crypto_util` — and therefore every
  `certbot` invocation — fails with `AttributeError: module 'OpenSSL.crypto'
  has no attribute 'X509Extension'` (reproduced with
  `cryptography==48.0.1` + `pyopenssl==26.2.0`: `certbot --version`
  crashes).
- The same applies to `cryptography` `49.x`, which needs `pyopenssl>=26.3.0`.

In short: every cryptography version that fixes the GHSA requires a
pyOpenSSL that breaks the pinned ACME stack at import.

**Re-verified 2026-08-08 against `cryptography==50.0.0` (Dependabot #516), and
the situation has become more dangerous, not less.**

- **pip now accepts the combination.** `pip install certbot==2.10.0
  josepy==1.13.0 cryptography==50.0.0` resolves and installs cleanly, pulling
  `pyopenssl==26.4.0`. The dependency metadata no longer refuses it, so the
  guard rail that used to stop this bump at resolution time is gone. The
  failure has moved from install time to run time: an image builds green and
  then dies the first time it tries to issue a certificate.
- **The failure is now `X509Req`, not `X509Extension`.** pyOpenSSL 26.4.0 has
  dropped both (`hasattr(OpenSSL.crypto, 'X509Req') == False`), and `X509Req`
  is the one that breaks first.
- **`certbot` itself no longer starts.** Not merely `acme.crypto_util`:
  `certbot --version` raises `AttributeError: module 'OpenSSL.crypto' has no
  attribute 'X509Req'` from `certbot/_internal/main.py:21`. CertMate drives
  certbot as a CLI subprocess, so this is the entire issuance path, not a
  library nicety.

So the pin was doing more work than it had, not less: nothing upstream
enforced it any more. The real fix was the certbot 5.x stack migration (#103),
which is what removed the hazard rather than guarding it: acme 5.8.0 does not
reference the removed pyOpenSSL API, and certbot/acme/pyOpenSSL now state the
window they work in.

**Mitigation / actual exposure.** The vulnerable code path is
`PKCS7_verify()` (PKCS#7 / S/MIME signature verification):

- No CertMate code path reaches it. Nothing in `modules/` or `app.py`, nor
  in the pinned `certbot` / `acme` / `josepy` stack, performs PKCS#7 or
  S/MIME verification, and pyca/cryptography's Python API does not expose
  PKCS#7 signature verification at all (it can only create and serialize
  PKCS#7 structures). The vulnerable function is present in the statically
  linked library but unreachable from CertMate.
- The operations that do run inside the statically linked OpenSSL —
  X.509 parsing and issuance, CSR handling, the private CA, client
  certificates, OCSP/CRL checks, and audit-log signing — do not touch the
  PKCS#7 routines.
- CertMate's TLS network I/O (gunicorn/Flask, `requests` to ACME and DNS
  provider APIs) uses Python's `ssl` module, which links the interpreter's
  own OpenSSL, not the copy inside the cryptography wheel.

### The 2026-08-03 advisories in `cryptography`'s own code

Three further advisories against `cryptography <= 46.0.7` were published on
2026-08-03. They are a different shape from the one above: the defect is in
`cryptography`'s own Rust and Python code, not in the linked OpenSSL, so each
is reached through one named API and through nothing else.

| Advisory | Severity | Defect | Reached through | First fixed in |
| --- | --- | --- | --- | --- |
| GHSA-g6cj-pr64-35w5 | HIGH | duplicate self-signed intermediates cause exponential X.509 path building | `cryptography.x509.verification` | 49.0.0 |
| GHSA-jwv3-5hgf-82ww | HIGH | PKCS#7 `EnvelopedData` decryption exposes a Bleichenbacher oracle | the PKCS#7 decryption API | 50.0.0 |
| GHSA-m2h6-j472-rp4c | MEDIUM | the verifier accepts wildcard DNS names, allowing escape from `permittedSubtrees` name constraints | `cryptography.x509.verification` | 49.0.0 |

**Actual exposure: none of the three is reachable.** Two need the X.509
verifier (`PolicyBuilder` / `ClientVerifier` / `ServerVerifier`), one needs
PKCS#7 `EnvelopedData` **decryption**. None of those is called anywhere in the
shipped stack — verified across `modules/`, `app.py` and the pinned
`certbot==2.10.0` / `acme==3.3.0` / `josepy==1.13.0`, none of which references
`x509.verification`, `PolicyBuilder`, `ClientVerifier`, `ServerVerifier`,
`pkcs7_decrypt_der`, `pkcs7_decrypt_pem`, `pkcs7_decrypt_smime`,
`PKCS7EnvelopeBuilder` or `EnvelopedData`.

This paragraph used to say that nothing referenced `pkcs7` at all, and as of
v2.34.0 that is no longer true: `modules/core/revocation.py` calls
`pkcs7.load_der_pkcs7_certificates` and `pkcs7.load_pem_pkcs7_certificates` to
read an AIA `caIssuers` payload, which CAs publish as a certificates-only
PKCS#7 bundle (`.p7c`). Those two loaders parse a bag of certificates; the
advisory is about decrypting `EnvelopedData`, which is a different structure,
a different API and a different code path. The conclusion is unchanged, but
the reason had to be stated precisely rather than as "the module is untouched"
— a blanket claim that a later change can quietly falsify, as this one did.

What CertMate does use from `cryptography` is X.509 parsing and building,
OCSP request/response handling and CRL parsing (`modules/core/revocation.py`),
`Fernet`, hashes, key serialization, RSA and Ed25519 key generation, and
PBKDF2. The `.pfx` export
(`modules/core/storage_backends.py:175`) calls `serialization.pkcs12`, which
is PKCS#12 — a different structure and a different code path again. CertMate
never decrypts PKCS#7; it reads certificate bundles from it and writes
PKCS#12.

**The constraint had tightened, not loosened.** Clearing all three needed
`cryptography>=50.0.0`, and 50.0.0 was the exact version the re-verification
above proved fatal on the old stack: it installed cleanly and then
`certbot --version` died on `X509Req`. The version that would close these
alerts was the version that broke issuance.

**Resolution.** The certbot 5.x migration (issue #103) moved `acme` to a release
that drops the removed pyOpenSSL API, with `josepy>=2` and a newer certbot line,
and `pyopenssl>=26.2.0` and `cryptography>=48.0.1` unblocked together. Measured
on the stack that ships: the real-certificate end-to-end suite passes against
Let's Encrypt staging, a certificate issued by certbot 2.10.0 renews under 5.8.0
and the reverse, and `pip-audit` reports no advisory against `cryptography`.
Dependabot no longer holds `cryptography` or `pyopenssl`: a bump is tested (the
image build runs `certbot --version`) instead of held. The reachability
arguments above are kept because they were the assessment while the alerts were
open; they are not what protects the image now.

### Advisories open in the image, and why they are not reached

The image installs a version that each of these advisories names, and does not
yet install one that fixes it: for `anyio` and `APScheduler` no release does,
and for `Authlib`, `soupsieve`, `parsedatetime`, `jsonpickle` and
`python-dotenv` the fixed release is younger than Dependabot's seven-day
cooldown. `scripts/check_resolved_advisories.py`
lists them on every build and passes only because they are named here. Each one
is reached through a specific call or file; the paragraphs below say which, why
CertMate does not reach it, and what removes it. The `anyio` and `APScheduler` rows were measured
on 2026-12-11 inside the image built from these locks; the `Authlib`,
`soupsieve` and `parsedatetime` rows on 2026-12-22 and 2026-12-23, in a Python
3.12 environment installed from `requirements-build.lock` and `requirements.lock`
the way the image's builder installs them, 126 packages; the `jsonpickle` and
`python-dotenv` rows on 2026-12-28 the same way, 127 packages.

| Advisory | Severity | Package | Affected | Defect | Fixed in |
| --- | --- | --- | --- | --- | --- |
| GHSA-g36m-r6gw-cj73 | HIGH | `anyio` | >= 4.5.0, <= 4.16.0 | `run_process()` and `open_process()` run a single path-like command through the shell | no release (4.16.0 is the newest) |
| GHSA-2r6w-vc63-g3hx | HIGH | `apscheduler` | >= 3.0.0, <= 3.11.x | every persistent job store unpickles the stored job state, with no signature | no 3.x release (3.11.4 is the newest) |
| GHSA-2mw8-rwrm-44hv | MEDIUM | `authlib` | < 1.9.12 | the OAuth 1 server and resource protectors accept a captured signed request replayed with its nonce encoded again, or with a `realm` or a repeated form value changed | 1.9.12 |
| GHSA-7wgf-r6fq-5h3c | MEDIUM | `authlib` | < 1.10.0 | `authlib.jose` imports an RSA JWK that has `d` and no CRT members by trying to factor `n`, up to 500 attempts that a crafted key makes fail | 1.10.0 |
| GHSA-5c98-gc4v-vm2w | MEDIUM | `soupsieve` | >= 1.9.5, <= 4.1.5 | `:placeholder-shown` takes time quadratic in the number of nested `textarea` elements | 4.1.6 |
| GHSA-rqcv-5q3h-rchq | HIGH | `parsedatetime` | <= 2.6 | `Calendar.parse()` and `parseDT()` take time exponential in the number of modifier words in text that is not a date | 2.6.1 |
| GHSA-hcfq-rmj8-5w74 | HIGH | `parsedatetime` | <= 2.6 | `Calendar.parse()`, `parseDT()` and `nlp()` take time quadratic in the length of the input | 2.6.1 |
| GHSA-vf7w-wq6w-898c | MEDIUM | `jsonpickle` | >= 0.9.4, <= 4.1.4 | with the numpy handlers registered, `jsonpickle.decode()` of crafted JSON reads memory outside the array buffer | 5.0.0 |
| GHSA-3f4c-pq79-c39p | HIGH | `python-dotenv` | >= 0.21.0, <= 1.2.4 | `dotenv list --format=shell` (and `export`) writes variable names unquoted, so evaluating its output runs a crafted name | 1.2.5 |

**`anyio`, GHSA-g36m-r6gw-cj73.** The shell runs only when
`anyio.run_process()` or `anyio.open_process()` receives a single path-like
command, and the injection needs part of that path to come from untrusted
input. CertMate's own code does not import `anyio`. In the image four packages
do (`authlib`, `cloudflare`, `dnspython`, `httpcore`), and no installed file
outside `anyio` names `run_process` or `open_process`. It goes when a fixed
`anyio` reaches the image.

**`APScheduler`, GHSA-2r6w-vc63-g3hx.** Whoever can write a job into a
persistent job store runs code in every process that reads it. CertMate's only
job store is `SQLAlchemyJobStore` over `scheduler_jobs.sqlite` in the data
directory, and the jobs in it are the nine that `modules/factory.py` adds at
startup, with fixed ids and no arguments. No request writes that file. A backup
restore writes into the data directory only under `certs/`, `audit/`,
`inventory/` and `acme/` (`_BACKUP_DATA_SUBTREES` in
`modules/core/file_operations.py`): an archive that carries
`data/scheduler_jobs.sqlite` is skipped with "Skipping non-allowlisted data
entry", and the file keeps its bytes. Writing the file directly takes write
access to the data directory, which holds the private CA's signing key, the
audit signing key, every client certificate's private key and `settings.json`;
an account with that access has those already. It goes when APScheduler
publishes a fix, or when CertMate stops persisting its jobs through pickle.

**`Authlib`, GHSA-2mw8-rwrm-44hv.** The defect is on the provider side of
OAuth 1: the signature base string that an OAuth 1 server or resource protector
rebuilds to check a signature a client made. The advisory states that OAuth 2 is
not affected. CertMate is an OAuth 2 and OpenID Connect client: its one import of
Authlib is `authlib.integrations.flask_client` in `modules/core/oidc.py`, and the
client it registers names a discovery document and no `request_token_url`, which
is what would make an Authlib client OAuth 1. No installed file outside `authlib`
imports `authlib` at all. It goes when 1.9.12, published on 2026-12-16, is past
the cooldown on 2026-12-23, and the floor in `requirements.txt` moves to it.

**`Authlib`, GHSA-7wgf-r6fq-5h3c.** The defect is in `authlib.jose`, which
recovers the primes of an RSA JWK that carries `d` but not `p`, `q`, `dp`, `dq`
and `qi`; a crafted key makes every attempt fail. CertMate does not load
`authlib.jose`: importing `modules/core/oidc.py` and Authlib's Flask client
leaves no `authlib.jose` module in `sys.modules`, because Authlib's OpenID
Connect client checks the id_token with joserfc. joserfc 1.7.7, which the image
installs, has the same recovery, and the advisory says it was reported
separately; no joserfc release changes it yet (1.8.0 is the newest). Measured on
2026-12-23, joserfc's `KeySet.import_key_set()` takes 16.34 s of CPU on such a
key against 0.08 s on a valid one, and then refuses it. CertMate passes it only
the JWKS that the configured identity provider publishes at the `jwks_uri` of
its discovery document. Whoever controls that document can already publish a
key of their own and sign an id_token that CertMate accepts, and only an account
with the `admin` role can set the issuer (`/api/auth/oidc/settings`; the bulk
settings save refuses the `oidc` key). The `authlib.jose` part goes when 1.10.0,
published on 2026-12-21, is past the cooldown on 2026-12-28 and the floor in
`requirements.txt` moves to it; the joserfc part goes when joserfc publishes a
fix.

**`soupsieve`, GHSA-5c98-gc4v-vm2w.** The cost is paid only when a selector
that contains `:placeholder-shown` runs over untrusted markup. soupsieve is
BeautifulSoup's CSS selector engine, and BeautifulSoup reaches it only through
`select()`, `select_one()` and `.css`. CertMate's own code imports neither
package. In the image three files import BeautifulSoup, the `easyname`,
`gratisdns` and `henet` providers of `dns-lexicon`, and none of them calls
`select()`, `select_one()` or `.css`; no installed file outside `soupsieve`
names `:placeholder-shown`. It goes when 4.1.6, published on 2026-12-19, is past
the cooldown on 2026-12-26.

**`parsedatetime`, GHSA-rqcv-5q3h-rchq and GHSA-hcfq-rmj8-5w74.** The cost is
paid only when text an attacker chooses reaches `Calendar.parse()`, `parseDT()`
or `nlp()`. CertMate's own code does not import `parsedatetime`. In the image
one file does, certbot's `storage.py`, for `add_time_interval()`, which certbot
calls only from `should_autorenew()` in `renewal.py`, on the
`renew_before_expiry` value of the lineage's `renewal/<domain>.conf`. That key
is not a command-line option, and no code outside `tests/` names it. CertMate
writes a renewal conf in two places, and neither adds a key:
`soften_renewal_conf()` rewrites the profile line, and
`repair_certbot_renewal_paths()` rewrites the paths after a restore and keeps the
rest byte for byte. A conf that sets the key can therefore arrive only in a
backup archive, and a restore takes the `admin` role, which can already replace
every certificate and private key. A renewal slowed down this way stops at the
30-minute cap on `certbot renew` in `renew_certificate`. Both go when 2.6.1,
published on 2026-12-22, is past the cooldown on 2026-12-29.

**`jsonpickle`, GHSA-vf7w-wq6w-898c.** The read happens only after
`jsonpickle.ext.numpy.register_handlers()` and only on JSON an attacker
writes. numpy is not installed, so the numpy handlers cannot be registered, and
no installed file outside `jsonpickle` names `jsonpickle.ext.numpy`. CertMate's
own code does not import `jsonpickle`. In the image one file does,
`digitalocean/Firewall.py` (from `python-digitalocean`, which
`certbot-dns-digitalocean` requires), and it decodes only the JSON it has just
encoded from its own firewall rule objects; no installed file outside
`digitalocean` uses its `Firewall`. It goes when 5.0.0, published on
2026-12-27, is past the cooldown on 2027-01-03; it is a major release, so the
upgrade is checked on its own.

**`python-dotenv`, GHSA-3f4c-pq79-c39p.** The defect is in the `dotenv list`
command of the `dotenv` CLI, and it runs commands only when a shell evaluates
that output for a `.env` file an attacker wrote. CertMate's own code does not
import `dotenv`, and nothing in the image runs the `dotenv` CLI: no installed
file outside `dotenv` names `dotenv.cli`, and neither the Dockerfile nor a
script calls it. The three installed files that import `dotenv` (`flask/cli.py`,
`msal/__main__.py`, `pydantic/v1/env_settings.py`) only load a `.env` file,
which the advisory does not concern. It goes when 1.2.5, published on
2026-12-26, is past the cooldown on 2027-01-02, and the pin in
`requirements.txt` and `requirements-minimal.txt` moves to it.

`filelock` 4.4.2, which fixes GHSA-wr33-425q-xc9r and GHSA-57mj-2m8m-5rrq, has
been past the cooldown since 2026-12-17 and is in the locks.

### How this list is kept complete

Two checks reconcile this section with reality, because a list that claims to
be complete and is not is worse than no list.

- **`scripts/check_advisories.py`** (scheduled) asks GitHub which Dependabot
  alerts the repository is carrying — open, or dismissed as `tolerable_risk` —
  and fails when one of them is not named above. It was written after this
  section documented one advisory while three more, published against the same
  pin, sat open and unmentioned through a release.
- **`scripts/check_resolved_advisories.py`** (on every pull request, inside
  `security-scan`) asks OSV about the packages that are **actually installed in
  the image**, read from inside it, and fails the same way. It also reads the
  advisories of the GitHub repository each of those packages names
  (`scripts/repository_advisories.py`): a project can publish an advisory there
  that never reaches OSV or GitHub's advisory database. v2.64.1 shipped with
  15 of them open, each published before the release (#1668).

The second exists because the first cannot see what ships. Dependabot reads the
manifests, and so does any scanner pointed at the repository; both then resolve
each transitive constraint to the **lowest version it admits**, which is not
what `pip install` produces. Measured against v2.29.0 on 2026-09-08:

| package | manifest scan reports | actually in the image |
|---|---|---|
| `pyjwt` | 2.9.0 — 7 advisories | **2.13.0 — none** |
| `requests` | 2.9.2 — 5 | **2.34.2 — none** |
| `pygments` | 2.9.0 — 2 | **not installed** |
| `idna` | 3.9.0 — 1 | **3.19 — none** |
| `filelock` | 3.9.1 — 2 | **3.32.5 — none** |
| `protobuf` | 4.25.9 — 1 | **7.36.1 — none** |

All eighteen were false positives. `pyjwt` is the one worth naming: it arrives
transitively through `msal` (Azure DNS), the floor `msal` declares is 2.9.0,
and an audit reported those seven advisories as shipping in the default image.
They do not — so no reachability argument is needed for them, and none is
recorded here. **If you are looking at a manifest-level alert against a package
that is not in the table above, check the version in the image before assessing
it.**

Scanning the resolved set gives the answer this section can actually stand
behind: four advisories, all `cryptography==46.0.7`, all documented above.

## Supply-chain posture for Python dependencies

This section records what the dependency pinning does and does not guarantee
(issue #686). It began as the record of why the locks carried no hashes; they
carry them now, and the reasons that changed are kept below. What CertMate
does and does not claim about the packages in its images:

**What is guaranteed.** `requirements.lock` and `requirements-minimal.lock`
hold the **fully resolved** install set for the two main variants — every
transitive package at an exact version — and the image installs from them. That
part is no longer build-day luck: `requirements.txt` pins 42 packages and
resolves to 118, so 76 of the packages in a published image used to be whatever
the index served that day, with no record in the repository of which. The locks
are resolved by uv for the two published architectures
(`scripts/regenerate_lockfiles.sh`), never by hand, and the image installs them with
pip. A regeneration starts from the pins already in the file, so it moves what the
change under review needs moved and nothing else.

Every direct dependency in `requirements.txt` and
`requirements-minimal.txt` is pinned to an exact version, and CI fails if a
package is pinned to two different versions across files, if a certbot plugin
is pinned above the certbot pin, or if any advertised
`EXTRA_REQUIREMENTS` combination stops resolving. The base image is pinned by
digest. Published images carry an SPDX SBOM and SLSA provenance, so what
shipped is auditable after the fact. Extras layers install under
`-c requirements.constraints` (the lock's pins), so an optional backend cannot
move a pin the base layer holds, transitive ones included.

**Hashes, and where they stop.** `requirements.lock`, `requirements-minimal.lock`
and `requirements-build.lock` (the builder's own pip, setuptools, wheel and
packaging) carry the sha256 of every file the index publishes for each pinned
version, and the image installs them with `--require-hashes`. A file that is
not one of those is refused and the build stops: a re-published or substituted
wheel at a pinned version, from a compromised index or maintainer account, does
not reach the image. That covers every Python package in the published image,
which is built from `requirements.lock` with no extras: its 126 packages are
the lock's 123 plus pip, wheel and packaging from the build lock. Before this,
pip was pinned but setuptools, wheel and packaging were whatever the index
served on build day.

Where it stops: an image built with `EXTRA_REQUIREMENTS` installs the extras on
top, constrained by `requirements.constraints` (or
`requirements-minimal.constraints`): the lock's pins, without the hashes. The
extras cannot move a pin the lock holds, but the packages they add are pinned
only as far as their own file pins them and are not hash-verified. The optional
variants that have no lock (the DNS and storage sets used as
`REQUIREMENTS_FILE`) still resolve at build time.

**Why the split.** pip's hash checking is all-or-nothing per install, and a
hash in a constraints file switches it on too. Constraining the extras with the
hashed lock was measured to fail: `-c requirements.lock -r
requirements-infisical-storage.txt` ends in "Hashes are required" for the
package the lock does not have. This section used to give that as the reason to
have no hashes at all, because the alternatives were a lock per extras
combination or a half-hashed install whose errors name the wrong cause and get
routed around. The `.constraints` file avoids both: each pip invocation in the
build is either fully hashed (the build tools, the lock) or not hashed at all
(the extras), never mixed. CI installs the test requirements from a lock of their own,
`requirements-test.lock`, resolved under `requirements.constraints` and installed with the main
lock in one hashed pip command; the storage-live job uses `requirements-storage-live.lock` (the
test set and the Vault and Infisical backends, x86_64 only), and the PyPI publish job builds and
uploads the clients with `requirements-publish.lock`, building without isolation so the backend
is hashed too. The two clients have no file to hash and are installed after the lock with
`--no-deps`. The one CI install that floats on purpose is the `test` job in `ci.yml`, which
installs `requirements.txt` as `docs/installation.md` documents it, so a release upstream that
breaks that path is noticed.

**Two reasons once given here, measured and withdrawn.** "Two architectures
resolving different binary wheels": for `requirements.txt` and
`requirements-minimal.txt` the resolution is byte-identical on `linux/amd64` and
`linux/arm64`, which is why one lockfile per variant is enough. "A hash is per
wheel, so identical versions can still need different hashes": `uv pip compile
--generate-hashes` lists the hashes of every file of the version, so the hashed
lock is also identical for both architectures. `scripts/regenerate_lockfiles.sh`
resolves both and refuses to write if the versions or the hashes ever differ,
so both stay measurements rather than memories.

**Keeping the locks honest.** Installing from a lock means a bump to
`requirements.txt` has no effect until the lock is regenerated: a security patch
could merge, go green, and never reach the image.
`tests/test_the_transitive_set_is_written_down.py` fails when a direct pin and
its lock disagree, so that is a red check rather than a silent non-delivery.
The opposite risk — a transitive frozen at a version that later turns out to be
vulnerable — is covered by `scripts/check_resolved_advisories.py`, which asks
OSV and the packages' own GitHub repositories about the set actually installed
in the built image on every build. Refresh
the locks with `scripts/regenerate_lockfiles.sh` whenever a pin moves, and
whenever that advisory scan reports something the direct pins do not explain.

**A rebuild is not expected to be bit-identical.** The runtime stage installs
three OS packages (`bash`, `curl`, `tini`) with an unpinned `apt-get install`,
so two builds of the same commit, days apart, can carry different versions of
them. That is deliberate: pinning the three would break the build on every
base-image bump, and a genuinely reproducible OS layer needs a snapshot mirror,
which is a project rather than a line. The consequence is recorded here so
nobody reads a digest mismatch between two builds of one commit as evidence of
tampering — it is the expected outcome. What the image actually contains is
answerable from the SBOM that ships with it.

**What the image contains is an allowlist, not a denylist.** The runtime stage
names what it copies — `app.py`, `modules/`, `templates/`, `static/`,
`scripts/` and the requirements files — rather than copying the tree and
subtracting. Until v2.29.0 it did the latter, and the published image carried
the Helm chart, the client SDK sources, the MCP server, the monitoring assets,
a demo directory and a licensing PDF. None of it was reachable by the process,
but a denylist ships whatever nobody remembered to add to it.
`tests/test_image_ships_only_what_it_runs.py` checks the built image, not the
Dockerfile.

**If you are threat-modelling against this**, the honest summary is:
integrity for the Python packages of the published image (each file verified
against the hash the lock recorded when it was reviewed), auditability for the
rest. The OS packages and the packages an extras build adds are what the SBOM
lets you inspect after the fact, not what the build verifies.

## Coordinated disclosure

We coordinate disclosure with the reporter. For high or critical severity:

- A fix lands on a private branch.
- A release is prepared and the security advisory is drafted in parallel.
- The release tag, the advisory publication, and (where appropriate) the
  CVE request all go out together.
- The advisory credits the reporter unless they request anonymity.

Thank you for taking the time to make CertMate safer for the operators who
depend on it.
