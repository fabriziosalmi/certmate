"""
Constants module for CertMate
Centralized location for shared constants across the application
"""
from pathlib import Path
from typing import Iterator

# Standard certificate files produced by Certbot
CERTIFICATE_FILES = ('cert.pem', 'chain.pem', 'fullchain.pem', 'privkey.pem')

# Directory names that may legitimately appear under the cert storage root
# (because it's often a volume mount point) but are NEVER a CertMate cert
# directory. Listed here so enumeration paths can filter them out without
# bespoke checks in each call site.
_FILESYSTEM_ARTIFACT_DIR_NAMES = frozenset({'lost+found'})


def iter_cert_domain_dirs(cert_dir: Path) -> Iterator[Path]:
    """Yield subdirectories of ``cert_dir`` that are real CertMate cert stores.

    A cert directory is identified by the presence of ``cert.pem`` — the
    canonical marker for an issued certificate. This filter excludes:

    * filesystem artifacts like ``lost+found`` (ext-family roots)
    * hidden directories (``.cache``, ``.git``, ...)
    * other subdirectories that happen to share the cert root (mount points
      often collect unrelated folders such as ``certs``, ``config``, ``tmp``)

    Callers that want the raw directory list (e.g. backup) should iterate
    directly with their own policy.

    Reported on issue #99 by @SpeeDFireCZE: running CertMate against a cert
    root that is also a mount point caused orphan directories to appear as
    "Not Found" certificates in the dashboard.
    """
    if not cert_dir.exists():
        return
    for path in cert_dir.iterdir():
        if not path.is_dir():
            continue
        name = path.name
        if not name or name.startswith('.'):
            continue
        if name in _FILESYSTEM_ARTIFACT_DIR_NAMES:
            continue
        if not (path / 'cert.pem').exists():
            continue
        yield path

# Maximum validity period for client certificates (in days)
MAX_CERTIFICATE_VALIDITY_DAYS = 3650  # ~10 years

# Minimum validity period for certificates
MIN_CERTIFICATE_VALIDITY_DAYS = 1

# Default renewal threshold (days before expiry to trigger renewal).
# Read by certificates.py, digest.py and metrics.py as the fallback when
# settings.json carries no renewal_threshold_days.
DEFAULT_RENEWAL_THRESHOLD_DAYS = 30

# Default session lifetime, in hours. Overridden by SESSION_TIMEOUT_HOURS.
# Read by AuthManager, which is also what both cookie mint sites ask for their
# max_age — so the server record and the browser cookie cannot drift apart.
#
# This said 24 while the code used 8 and nothing read the file (#590). The
# value here is now the one shipped installs have always run.
DEFAULT_SESSION_TIMEOUT_HOURS = 8

# Shape of settings.json, bumped ONLY when that shape changes — unlike
# `certmate_version`, which is the product version and moves on every release
# (#669). A file whose schema is NEWER than this is refused rather than read:
# an older process writing to a shape it does not understand is the failure
# rollback actually produces, and it is silent.
SETTINGS_SCHEMA_VERSION = 1

# Shape of each certificate's metadata.json, on the same terms as
# SETTINGS_SCHEMA_VERSION above: bumped only when the shape changes, never with
# the product version. The file records key custody — private_key_state, the
# CSR fingerprint, the CA a private-CA certificate cannot renew without — so a
# downgrade that reads it, understands the fields it knows and writes back the
# rest as absent is a silent data loss on exactly the record that says which
# private key belongs to which certificate.
#
# Enforced at the WRITE, not at startup: there is one of these files per
# domain, and refusing to start over one certificate would turn a data-loss
# risk into an outage. Reading a newer file stays allowed. See
# CertificateManager._save_metadata.
METADATA_SCHEMA_VERSION = 1

# Shape of the HTTP interface, on the same terms as the two schema versions
# above: bumped only when the surface changes, never with the product version.
#
# `certmate_version` and the Swagger document's `version` are both the RELEASE
# number, which moves on every patch whether or not anything a caller depends
# on moved with it — so neither can answer "will my client still work". A
# client that pinned the release number would refuse a patch that changed
# nothing; one that ignored it had nothing else to read.
#
# What each version was is below; the rule for choosing the next one is
# last, immediately above the constant, because that is where the person
# changing the surface is looking. It used to sit above the history, and
# every version added pushed it further from the line it governs until
# tests/test_the_contract_says_when_it_changes.py stopped finding it.
#
# 2.0 because `code` was retyped: on failures raised by the HTTP layer it was
# the status INTEGER while every application error used a string symbol, so one
# API answered in two types under one field name and a client had to check the
# type before it could branch. It is a string everywhere now, and the number a
# caller may have been reading is in `status` on those same responses — a
# one-line migration, and the version is how they learn to make it. By the rule
# below this is a retype, and a retype is a MAJOR; picking the comfortable
# number instead would make the rule decorative.
#
# 2.1 for the bounded issuance queue: the async create/renew/reissue endpoints
# can now answer 429 with code ISSUANCE_QUEUE_FULL when too much issuance is
# already outstanding, where they used to accept it. MINOR rather than MAJOR
# because it is a new code on a status those endpoints could already return —
# every /api/ path goes through the rate limiter, which answers 429 — so a
# client that handles 429 at all needs no change, and one that does not was
# already exposed. What is new is a condition, not a type or a shape.
#
# 2.2 for `expired` and `seconds_left` on every certificate-info response.
# MINOR because nothing changed type or disappeared: `days_left` and
# `days_until_expiry` keep their meaning, whole days, truncated. What is new
# is that a client no longer has to derive validity from them, which it could
# not do correctly: under 24 hours truncates to 0, so `days_until_expiry <= 0`
# called a valid certificate expired, and CertMate's own dashboard did exactly
# that in six places (#829). Both new fields are None on the branch where the
# certificate could not be parsed, because unknown is not the same as fine.
#
# 2.3 for POST /api/client-certs/ca/reset: the client-certificate CA can be
# rebuilt with a subject the operator chooses, and that is a new endpoint. By
# the rule below a new endpoint is a MINOR, and this one arrived without moving
# the number at all: the surface grew and a client polling this version had no
# way to learn it. Nothing compared the route table with the version, which is
# why tests/test_the_contract_moves_with_the_surface.py now does.
#
# 2.4 for `revocation` on every GET /api/inventory record (and a `revocation`
# count in its summary): the last verified OCSP/CRL answer for the certificate,
# or None when it was never checked. None is not "good" — nothing was asked.
# A new response field is a MINOR by the rule below. The route-table snapshot
# in tests/test_the_contract_moves_with_the_surface.py cannot see a new field,
# so this one moved by reading the rule, not because a test demanded it.
#
# 2.5 for POST /api/certificates/check-caa: what the CAA records say about
# issuing a set of names from a given CA, so the create form can warn before
# the order instead of after the CA refuses it. A new endpoint is a MINOR. It
# advises and never gates — the create endpoint does not consult it.
#
# 2.6 for GET /api/inventory/domains: when each tracked domain's registration
# expires, from RDAP or WHOIS, and a `domain_registration` section in the
# inventory config and scan responses. A new endpoint and new response fields,
# so a MINOR. `not_published` is a status, not a missing field: some
# registries (.de, .eu) do not publish expiry, and that is the answer.
#
# 2.7 for PATCH /api/keys/<key_id>: an operator confirms an API key that was
# created while the instance was in setup mode. New endpoint, so a MINOR.
# The same change refuses POST /api/keys, and any user after the first, with
# 409 SETUP_BOOTSTRAP_ONLY while in setup mode. That is a new answer to an
# existing request, which the rule below would call MAJOR. It is a security
# fix instead: a key minted in setup mode was minted by whoever could reach
# the instance, and it outlived setup, so no client could rely on it safely.
#
# 2.8 for POST /api/probe: read the certificate a host is serving right now,
# with the verified revocation answer. The inventory could only probe what its
# configuration named, and deployment-status only a managed domain, so a tool
# that wanted CertMate to answer "what is being served at this host" had no way
# to ask and reimplemented the probe — badly, in at least one case, with a
# revocation status that was assumed rather than checked. A new endpoint is a
# MINOR. A scoped key probes only what its scope covers.
#
# 2.9 for GET /api/inventory/health: what the name-level checks last found —
# SPF, DMARC, MX, the blocklists and the HSTS header — plus a `domain_health`
# section in the inventory config and scan responses. A new endpoint and new
# response fields, so a MINOR. `unknown` is a status a caller must not read as
# a pass: a blocklist that refused the query (every public resolver gets that
# from Spamhaus) has said nothing about the address, and the tool these checks
# came from reported exactly that case as "not listed".
#
# 2.10 for `security_headers` and `disclosure` on GET /api/inventory/health,
# and `check_headers` in place of `check_hsts` in the `domain_health` config.
# New response fields are a MINOR. The config key is read both ways on the way
# in, so an instance configured before this does not silently start making a
# request it had turned off; `check_hsts` is no longer written back, because
# the switch now covers three checks over one request and a name that says
# only one of them would be a lie about what turning it off stops.
#
# 2.11 for `weak_tls` on GET /api/inventory/health, and `check_weak_tls` in the
# `domain_health` config. A new response field is a MINOR. It is the only check
# that opens connections a host did not invite — two handshakes per name,
# offering TLS 1.0 and 1.1 — so it is off by default and the field is absent
# until an operator turns it on. `unknown` there means this build could not
# make the offer, which is not the same as the host refusing it.
#
# 2.12 for `dns_resolver` in the inventory configuration: which nameservers
# this instance asks for its own lookups, used by the name-level checks and by
# CAA. A new field on GET and POST /api/inventory/config, so a MINOR. It
# exists because the blocklist check told operators to "point CertMate at a
# resolver of your own" and there was no way to (#881) — advice for something
# the product did not let you do.
#
# 2.13 for `csr` on POST /api/certificates/<domain>/reissue: a new OPTIONAL
# request field, so a MINOR. It exists because the documented way to rotate a
# CSR-only certificate's key — submit the new CSR the same way, same domain —
# did not work: create answers 409 for a domain that already has one and
# points at reissue, and reissue took no CSR. The only path was delete then
# create, with no certificate in between, on the feature people choose
# precisely because they keep the private key elsewhere (#876 item 6).
#
# 2.14 for filters on GET /api/activity — `operation`, `resource_type`,
# `resource_id`, `user`, `status` — and the `complete` field on its response.
# Optional query parameters and a new response field, so a MINOR.
#
# `complete` is the part worth reading twice. The search walks back until it
# has `limit` MATCHES rather than filtering a tail, because "matches among the
# last hundred" would answer "there are none" for anything older — including
# the bootstrap entries docs/compliance.md sends operators to look for. False
# means it stopped early or could not read the log; only `complete: true` with
# an empty result means there are none.
#
# 2.15 for POST /api/web/update-check and `enabled` on its GET response. A new
# endpoint and a new response field, so a MINOR.
#
# It exists because 2.13's update check shipped with no way to turn it on:
# `UpdateCheck.save_config` was there, nothing called it, and the only route
# was the GET the footer asks. Off by default is the contract; no way to opt in
# is not an opt-in. Both verbs take a bearer token like their neighbour
# /api/web/settings — an instance provisioned over the API could otherwise
# write every other setting and not this one.
#
# 2.16 for the additions in the peer-review sweep. All MINOR — a caller that
# ignores every one of them is unaffected:
#
#   GET /api/client-certs/ca              the CA certificate a relying party
#                                         has to trust. Two comments in
#                                         private_ca.py justified the 0600
#                                         file mode by saying it "is served
#                                         over HTTP by certmate", and nothing
#                                         served it: the only /ca route was
#                                         POST /ca/reset.
#   csr, country, state                   new optional fields on
#                                         POST /api/client-certs/create.
#                                         `generate_key: false` needed a CSR
#                                         and had nowhere to put one, so it
#                                         could only ever 400; C and ST were
#                                         the literals "CH"/"Switzerland" for
#                                         every operator. Both default to what
#                                         was issued before.
#   alias_dns_provider                    new optional field on
#                                         POST /api/certificates/create. PATCH
#                                         and reissue have always read it;
#                                         create accepted it in the body and
#                                         dropped it.
#   client_ca_subject                     now accepted by POST /api/settings,
#                                         which docs/api.md has told operators
#                                         to use since contract 2.3.
#   chain_available                       new field on the probe/discovery
#                                         response: false when the runtime
#                                         cannot read the served chain, so a
#                                         leaf-only result is not read as "no
#                                         intermediate served".
#   POST /api/certificates/zombies/scan
#                                   a fourth status, `unverifiable`, and an
#                                   `unverifiable` count in the summary
#                                   (#924). A wildcard with no probe host
#                                   used to be reported `zombie` — the
#                                   scanner's word for "delete this" — after
#                                   probing the one name a wildcard is
#                                   guaranteed not to cover. MINOR: a new
#                                   value of an existing field and a new
#                                   count. A caller that treats an unknown
#                                   status as "not a finding" is right; one
#                                   that treated `zombie` as authoritative
#                                   was being told something false.
#
#   {{cert}} / {{fullchain}}        two new webhook payload-template
#                                   placeholders, carrying the leaf
#                                   certificate and the chain (#218). They
#                                   also appear in the `variables` list the
#                                   webhook Preview endpoint returns, which
#                                   is where the interface builds its chips
#                                   from. A caller that does not use them
#                                   renders exactly what it rendered before.
#
#   POST /api/inventory/scan 409    a scan that arrives while one is already
#                                   running is declined instead of started
#                                   beside it. Counted as a MINOR because the
#                                   endpoint did not previously recognise that
#                                   condition at all — it ran a second sweep
#                                   and answered 200 for it. A caller that
#                                   does not fire overlapping scans sees no
#                                   change; one that does now gets told, and
#                                   the body still carries every leg's
#                                   summary. Recorded here because the rule
#                                   below can also be read as "a status code
#                                   changed", and a reader should be able to
#                                   disagree having seen the reasoning.
#
#   GET /api/notifications/config   a `url_hint` field on each webhook: the
#                                   ORIGIN of its saved URL, which the response
#                                   otherwise masks whole (#944). The settings
#                                   page showed a name and `********`, so an
#                                   operator could not tell which receiver a
#                                   webhook pointed at. MINOR: a new field on a
#                                   response, which a caller can ignore. Derived
#                                   on read and stripped on save, so it is not
#                                   a new request field. Recorded here because
#                                   it shipped in 2.19 without moving the
#                                   number — see the note under the rule.
#
#   GET /api/notifications/config   an `id` on each webhook, and the same field
#                                   accepted on POST (#950). It is what a
#                                   masked secret is matched back to on save,
#                                   so renaming a webhook no longer drops its
#                                   URL, token and headers. MINOR: a new field
#                                   on a response and a new optional request
#                                   field. A caller that ignores it keeps the
#                                   old `(type, name)` matching, unchanged.
#
#   GET /api/activity               states its ordering for the first time:
#                                   newest first (#941). The code's own
#                                   docstrings always claimed it and the code
#                                   did the opposite, so /activity opened on
#                                   the oldest entry in the log. Counted MINOR
#                                   rather than MAJOR because nothing
#                                   published promised the other direction —
#                                   docs/api.md described the WINDOW ("the
#                                   most recent entries") and never the
#                                   direction within it. A caller that relied
#                                   on ascending was relying on behaviour that
#                                   contradicted the documentation it came
#                                   with, and a reader should be able to
#                                   disagree having seen the reasoning. Same
#                                   for GET /api/web/audit-logs.
#
#   GET /api/certificates[/<domain>]
#                                   a `renewal_info` object: what the CA's ARI
#                                   endpoint said at the last renewal sweep —
#                                   the window, the instant inside it the
#                                   sweep renews at, and which kind of absence
#                                   when there is none (#962). MINOR: a new
#                                   field on a response. Read from a record
#                                   the sweep keeps, so it costs no request to
#                                   the CA.
#
#   POST /api/storage/config        `auth_mode` ('access_keys' | 'iam_role')
#   POST /api/storage/test          and `assume_role_arn` on the S3-compatible
#                                   and AWS Secrets Manager backends (#971,
#                                   contributed by QuentinBtd): the AWS
#                                   credential chain and STS AssumeRole instead
#                                   of static keys. MINOR: new optional request
#                                   fields. An absent `auth_mode` keeps its old
#                                   meaning, access keys required, so a caller
#                                   that ignores it is unaffected. Same change:
#                                   POST /api/storage/migrate now fails when an
#                                   S3 or Secrets Manager source cannot be
#                                   listed, where it used to report an empty
#                                   migration as success. Counted as the bug
#                                   fix it is, not a changed contract: nothing
#                                   promised that a source nobody could read
#                                   holds no certificates.
#
#   POST /api/backups/restore/<type>
#                                   `reissue_required` (always present) and
#                                   `next_step` (only when the list is not
#                                   empty) on a successful restore (#966): the
#                                   certificates that came back without a
#                                   private key, said at restore time instead
#                                   of discovered at the next sweep. MINOR: new
#                                   fields on a response.
#
#   POST /api/certificates/<domain>/renew
#                                   a new `code` value, REISSUE_REQUIRED (422),
#                                   for a certificate with no private key
#                                   anywhere (#966): what restoring a
#                                   share-safe backup leaves. It used to come
#                                   back as RENEWAL_CONFIG_BROKEN via certbot's
#                                   parse failure, which names the symptom; the
#                                   new code names the remedy. 2.26, MINOR: a
#                                   new value of an existing field, the same rule
#                                   as `unverifiable` above. The HTTP status is
#                                   unchanged.
#
#   POST /api/certificates/reissue-keyless
#                                   new endpoint (#966, step 3): queues a
#                                   reissue for every certificate whose
#                                   lineage lost its private key, at most
#                                   `limit` per call (default 10, max 50) on
#                                   the async executor, and answers `queued`,
#                                   `remaining`, `refused`. MINOR: a new
#                                   endpoint.
#
#   GET /api/certificates (and every certificate record)
#                                   `reissue_required` (#966, step 3 from the
#                                   UI): true when the certificate has no
#                                   private key anywhere, the same test renewal
#                                   answers REISSUE_REQUIRED with. The dashboard
#                                   never read private_key_state, so such a
#                                   certificate looked healthy there. 2.28,
#                                   MINOR: a new field on a response.
#
#   POST /api/certificates/create, POST /api/certificates/<domain>/reissue
#                                   `challenge_type` accepts a new value,
#                                   `prevalidated` (#983): a Sectigo SCM
#                                   account whose names are already authorized
#                                   issues without a DNS or HTTP challenge. A
#                                   reissue now also keeps the CA account the
#                                   certificate was issued under when the CA
#                                   does not change; it used the CA's default
#                                   account. 2.29, MINOR: a new value of an
#                                   existing request field.
#
#   GET /api/settings               `dns_propagation_seconds`: the per-provider
#                                   wait between publishing a DNS-01 record and
#                                   the CA checking it (#974). It was accepted
#                                   on POST and never returned, so a caller
#                                   could set it and not read it. 2.30, MINOR:
#                                   a new field on a response.
#
#   POST /api/storage/test, POST /api/settings/test-ca-provider
#                                   require admin, where they required
#                                   operator. Each takes a whole configuration
#                                   in the request and makes the server connect
#                                   with it, and saving that configuration was
#                                   already admin-only. 2.31. A new answer (403)
#                                   to an existing request, which the rule below
#                                   calls MAJOR; counted as the security fix it
#                                   is, the precedent being 2.7.
#
#   Setup mode (no credential configured yet)
#                                   refuses its anonymous admin, with 409
#                                   SETUP_BOOTSTRAP_ONLY, deploy-hook changes,
#                                   tests and runs, certificate and key
#                                   downloads, and backup creation and
#                                   download; restore and upload stay allowed.
#                                   And POST /api/users (first admin, in setup
#                                   mode) now also enables local auth, saying
#                                   so with `local_auth_enabled: true`. 2.32.
#                                   New answers to existing requests, counted
#                                   as the security fix they are (2.7, 2.31).
#
#   GET /api/certificates, GET /api/certificates/<domain>
#                                   `deployment_host`: the name the deployment
#                                   probe connects to, which the PATCH has
#                                   accepted and stored since #381 but the
#                                   answer never returned. Settings -> Probe
#                                   therefore opened its edit form with an
#                                   empty host and saved `null`, deleting it.
#                                   Also `notes` (free text) and `tags` (a list)
#                                   on a server certificate: read on the same
#                                   routes, written by PATCH /api/certificates/
#                                   <domain> (#1043), which previously accepted
#                                   the DNS and probe fields only. 2.33, MINOR:
#                                   new fields on a response and two new
#                                   optional request fields.
#
#   POST /api/deploy/targets/preview, POST /api/deploy/config
#                                   a new typed deploy target, `webhook` (#218):
#                                   it delivers the certificate, and when the
#                                   template names `privkey_pkcs8` or
#                                   `privkey_traditional` the private key, to an
#                                   HTTPS endpoint. The preview renders the
#                                   request without sending it or reading a file.
#                                   The config answer gains `delivery_consent`
#                                   on such a target (server-written: who
#                                   confirmed which host, and when), and a save
#                                   that sends the key must carry
#                                   `config.acknowledge_key_delivery_to` with
#                                   that host. 2.34, MINOR: a new endpoint, a
#                                   new value of an existing request field, and
#                                   a new field on a response.
#
#   Route53 DNS accounts            two optional fields on the account (#1071):
#                                   `auth_mode` (`access_keys`, the default, or
#                                   `iam_role`, which uses the AWS credential
#                                   chain of the host and needs no stored keys)
#                                   and `assume_role_arn`. They are read and
#                                   written wherever a Route53 account is, so
#                                   the two access-key fields are no longer
#                                   needed for an account in `iam_role` mode.
#                                   2.35, MINOR: two new optional request
#                                   fields and the matching fields on a
#                                   response. Merged without the number moving,
#                                   because nothing compared a model with it;
#                                   tests/test_the_contract_moves_with_the_
#                                   models.py does now.
#
#   Inventory: list and crypto    `superseded` on every certificate of
#   report (#1044)                  GET /api/inventory and in its summary, and
#                                   an optional `include_superseded` query
#                                   parameter on it and on
#                                   GET /api/inventory/crypto-report. A
#                                   certificate is superseded when every
#                                   endpoint it was seen on has since been
#                                   seen serving a different one. The default
#                                   answer is unchanged (everything, now with
#                                   the flag); `include_superseded=false`
#                                   leaves them out of the list, the summary
#                                   and the report. 2.36, MINOR: a new response
#                                   field and a new optional parameter. Neither
#                                   operation has a response schema in the
#                                   OpenAPI document, so no gate sees the
#                                   field: this entry and the number are by hand.
#
#   Answers that were wrong        seven answers now say what they mean (#1105:
#                                   found by calling every route). DELETE
#                                   /api/dns/<provider>/accounts/<id> answers
#                                   404, not 500, for an account that does not
#                                   exist (#1106). POST
#                                   /api/deploy/test/<hook_id> answers 200 for a
#                                   hook that ran, pass or fail, where it
#                                   answered 404 for every hook that existed,
#                                   with `success: true` in the body (#1107); a
#                                   hook that does not exist stays a 404. POST
#                                   /api/client-certs/<id>/renew and /revoke
#                                   answer 404, not 400, for a certificate that
#                                   does not exist (#1111). GET /api/backups
#                                   sends `size` and `created` on each entry,
#                                   declared by the model and always null; POST
#                                   /api/certificates/<domain>/renew sends
#                                   `duration` and `dns_provider`, also always
#                                   null; the model declares `certificate_match`
#                                   as the boolean it is sent as (#1108). 2.37,
#                                   MINOR, by decision: three status codes change
#                                   for an existing condition, which the rule
#                                   below calls MAJOR. The answers they replace
#                                   were a 500, a 404 on a success and a 400 for
#                                   a missing resource, none of them one a caller
#                                   can have been asked to depend on, so the
#                                   number moves by a MINOR and this line is for
#                                   whoever did branch on them. (#1089, the same
#                                   kind of change, moved nothing.)
#
#
#   Inventory configuration        POST /api/inventory/config is applied
#                                   entirely or not at all: every section
#                                   (discovery, ct_monitoring,
#                                   domain_registration, domain_health,
#                                   dns_resolver) is validated before any is
#                                   saved, where a refused section answered 400
#                                   after the sections ahead of it had been saved
#                                   (#1109). A field of the wrong type (null
#                                   where a number goes, a number or a string
#                                   where a list goes) is a 400 that names the
#                                   field, where it was a 500. 2.38, MINOR, on
#                                   the same terms as 2.37: the status code of an
#                                   existing condition changes (a 500 for a body
#                                   the caller got wrong), and the answers it
#                                   replaces were not ones a caller can have
#                                   depended on.
#
#
#   CRL information                GET /api/crl/download/info sends `issuer` as
#                                   the name in the form RFC 4514 gives
#                                   (`CN=CertMate CA,O=CertMate,C=CH`), where it
#                                   sent the Python representation of the name
#                                   object (`<Name(CN=CertMate
#                                   CA,O=CertMate,C=CH)>`: a library's debug
#                                   text) (#1111). The content is the same,
#                                   without the wrapper, and it is the form
#                                   docs/api.md already showed and the
#                                   inventory's `issuer` already uses. 2.39,
#                                   MINOR, on the terms of 2.37: a value changes
#                                   for an existing field, and nothing in the
#                                   repository (dashboard, clients, tests) read
#                                   it.
#
#   When a certificate renews      GET /api/certificates and
#                                   /api/certificates/<domain> carry `renews_at`,
#                                   the instant the renewal sweep renews the
#                                   certificate at (#393), and `needs_renewal` is
#                                   true from that instant, decided by one rule
#                                   (modules/core/renewal_policy.py): the
#                                   threshold where it is at most half the
#                                   lifetime, the lifetime rule where it is not,
#                                   the CA's recorded ARI window within a floor.
#                                   It used to be `days_left <= threshold`, which
#                                   said "due" up to a night before anything
#                                   happened for a 90-day certificate and up to
#                                   two weeks before for a 45-day one, while
#                                   certbot's own gate decided. 2.40, MINOR: a
#                                   new field, and `needs_renewal` keeps its
#                                   documented meaning (whether the certificate
#                                   needs renewing) and now matches what the
#                                   sweep does; for a 90-day certificate the
#                                   renewal happens when it did.
#
#   ACME profiles                  POST /api/certificates/create and
#                                   /api/certificates/<domain>/reissue accept
#                                   `acme_profile` (#395), the profile to ask
#                                   the CA for ('tlsserver', 'shortlived' on
#                                   Let's Encrypt), required at issuance and
#                                   preferred at renewal; the certificate's
#                                   answer carries `acme_profile` and
#                                   `acme_profile_withdrawn_at` (a renewal found
#                                   the CA no longer offers it). A CA account
#                                   can name a default (`acme_profile`, through
#                                   the dashboard's account route). 2.41, MINOR:
#                                   an optional request field and two response
#                                   fields.
#
#   One form for date-times        Every date-time in an answer is ISO 8601 UTC
#                                   with a `Z` (#1127): 39 fields had no offset
#                                   (UTC, written naive so the files on disk keep
#                                   their form, which a caller read as local
#                                   time) and 5 had `+00:00`; the answers are
#                                   rewritten on the way out
#                                   (modules/api/timestamps.py), the files are
#                                   not. A certificate's `expires_at` is new;
#                                   `expiry_date` keeps its own form and is
#                                   deprecated (#1114). A backup listed without
#                                   metadata had its `created` in the host's
#                                   local time; it is UTC. 2.42, MINOR, declared
#                                   with the maintainer: the instants do not
#                                   change, only how they are written, and the
#                                   release notes say so for a client that
#                                   compares the strings.
#
#   A key restricted with `allowed_domains`, and a request without the role
#                                   A key that carries `allowed_domains` is
#                                   answered 403 DOMAIN_OUT_OF_SCOPE on a
#                                   certificate that covers a name outside its
#                                   scope, or whose names cannot be read, and
#                                   the list leaves that certificate out
#                                   (#1158, shipped in v2.48.2 with this number
#                                   unmoved; #1163). The client-certificate
#                                   routes, the backup routes and the inventory
#                                   configuration answer it 403 (#1166, #1167).
#                                   POST /api/certificates/<domain>/reissue
#                                   answers it 403, not 404, for a name outside
#                                   its scope that has no certificate (#1167).
#                                   /metrics answers it with the series about
#                                   its own domains (#1171). A key stored with
#                                   the admin role and `allowed_domains` acts
#                                   as operator, and GET /api/keys reports that
#                                   role (#1168). A request with no credentials
#                                   or below the role is answered 401 or 403
#                                   before its body is validated, where seven
#                                   routes answered 400 about the body (#1172).
#                                   POST /api/certificates/deployment-status/
#                                   browser keeps `method`, `source` and
#                                   `checked_at` only in the form the dashboard
#                                   sends them (#1173). 2.43. New answers to
#                                   existing requests, which the rule below
#                                   calls MAJOR; counted as the security fixes
#                                   they are (2.7, 2.31, 2.32).
#                                   A key that carries `allowed_domains` is
#                                   answered 403 DOMAIN_OUT_OF_SCOPE by GET
#                                   /api/settings, GET /api/settings/
#                                   dns-providers and GET /api/storage/info,
#                                   which are the instance's, and the inventory
#                                   gives it a certificate only when its scope
#                                   covers every name of it, where one name was
#                                   enough (#1184). The cache statistics give
#                                   it the entries its scope covers (#1181).
#                                   2.44. Counted as 2.43 was.
#                                   2.45, MINOR: import existing server certificates
#                                   without issuance; certificate reads expose
#                                   imported_at, renewal_info.status = imported,
#                                   and the selected ca_account_id.
#                                   2.46, MINOR: import an external certificate
#                                   (external: true), one no CA here renews.
#                                   Certificate reads gain external,
#                                   renewal_info.status gains external, and renew,
#                                   reissue, create over one, and turning its
#                                   auto-renew on answer 409 EXTERNAL_CERTIFICATE.
#                                   Import answers 409 NAMES_ALREADY_MANAGED
#                                   when a name is already covered.
#                                   2.47, MINOR: POST /api/certificates/<domain>/
#                                   replace puts an uploaded bundle in place of
#                                   an external certificate and announces it as
#                                   certificate_renewed (replaced: true).
#                                   Certificate reads gain replaced_at. An
#                                   external certificate reads with renews_at
#                                   null and needs_renewal only for its key.
#                                   2.48, MINOR: create, reissue, batch and an
#                                   import through a CA answer 409
#                                   NAMES_ALREADY_MANAGED for a name an
#                                   external certificate covers, and the
#                                   adoption plan is unavailable. MINOR because
#                                   external certificates are new in 2.46: no
#                                   released contract answered this condition.
#                                   2.49, MINOR: a client certificate's record
#                                   (create, renew, list, get) gains country and
#                                   state, the C and ST of its subject, and a
#                                   renewal keeps them instead of taking the
#                                   default (#1256).
#                                   2.50, MINOR: GET /api/dns/providers answers
#                                   which DNS providers this instance can issue
#                                   with: their certbot plugin is installed, or
#                                   they need none.
#                                   2.51, MINOR: /api/acme/server and
#                                   /api/acme/eab-keys administer the ACME
#                                   server (#476): turn it on, issue and disable
#                                   External Account Binding keys.
#                                   2.52, MINOR: /api/acme/server takes and
#                                   shows allowed_identifiers, the names an
#                                   account enrolled without an EAB key may
#                                   order (#476).
#                                   2.53, MINOR: /api/acme/server takes and
#                                   shows validity_days, how long a certificate
#                                   from the ACME CA is valid (#476).
#                                   2.54, MINOR: /api/acme/certificates lists
#                                   what the ACME server issued and revokes it;
#                                   /api/acme/accounts lists the accounts and
#                                   deactivates them (#476).
#                                   2.55, MINOR: /api/settings/rate-limits has
#                                   an `acme` limit, the requests a minute one
#                                   address may make to the ACME server (#476).
#                                   2.56, MINOR: a client certificate's record
#                                   carries subject_alt_names; one issued from
#                                   a CSR records the subject it was issued
#                                   with, not the request's fields.
#                                   2.57, MINOR: POST /api/certificates/create
#                                   takes a globally routable IPv4 address in
#                                   `domain` (#1130); the certificate is named
#                                   ip-<dashed>, every per-certificate route
#                                   takes that name, and every certificate
#                                   answer, the create answer and a create
#                                   job's result carry ip_address.
#                                   2.58, MINOR: an ACME EAB key's and the ACME
#                                   server's allowed_identifiers take an IPv4
#                                   address or network, for the ip identifiers
#                                   the ACME server now certifies (#1338).
#                                   2.59, MINOR: every certificate answer, the
#                                   create answer and a create job's result
#                                   carry host, where the certificate is
#                                   served: its address, the host its metadata
#                                   names, or its domain (#854).
#                                   2.60, MINOR: every event about a server
#                                   certificate (the event stream, the
#                                   notifications) carries host; deploy hooks
#                                   get CERTMATE_HOST and webhook targets
#                                   {{host}} (#854).
#                                   2.61, MINOR: POST /api/certificates/create
#                                   takes an optional `name`, for a certificate
#                                   named apart from its domain, which is then
#                                   its host (#1149).
#                                   2.62, MINOR: a certificate's answer carries
#                                   `expiry_status` (ok, warning, critical,
#                                   expired, by the renewal rule) and
#                                   `not_before` (#1429).
#                                   2.63, MINOR: the crypto report counts the
#                                   certificates whose key algorithm it does not
#                                   recognise in quantum_vulnerability_unknown, and
#                                   each such asset's quantum_vulnerable is null
#                                   ("not known") where it was false. MINOR, as
#                                   2.47's null renews_at was: a new case of an
#                                   existing field, which read as "safe" for an
#                                   algorithm nobody had classified.
#                                   2.64, MINOR: a client certificate can be
#                                   created with key_type, key_size and
#                                   elliptic_curve, and settings carry the
#                                   default for them, client_cert_key_type,
#                                   client_cert_key_size and
#                                   client_cert_elliptic_curve (#1421).
#                                   2.65, MINOR: POST /api/client-certs/ca/reset
#                                   takes an optional key_algorithm (rsa-4096,
#                                   ecdsa-p256, ecdsa-p384) for the new client
#                                   CA (#1421).
#                                   2.66: POST /api/dns/<provider>/accounts (and
#                                   /api/dns/accounts) answers 409
#                                   DNS_ACCOUNT_EXISTS for a name that is an
#                                   account with credentials, where it replaced
#                                   them and answered 200 (#1486). DELETE
#                                   /api/dns/<provider>/accounts/<id> answers 409
#                                   DNS_ACCOUNT_IN_USE, with `certificates`, for
#                                   an account certificates renew through, where
#                                   it deleted it and answered 200 (#1487).
#                                   GET /api/backups lists newest first (#1488).
#                                   New answers to existing requests, which the
#                                   rule below calls MAJOR; counted as the
#                                   data-loss fixes they are (a credential
#                                   overwritten in silence, renewals broken by a
#                                   delete), the precedent being 2.7 and 2.31.
#                                   2.67, MINOR: a create or reissue job that
#                                   failed carries the error_code and the new
#                                   `hint` its synchronous request answers with
#                                   (CERTIFICATE_CREATION_FAILED,
#                                   CERTIFICATE_REISSUE_FAILED); every job
#                                   record has `hint`, null until then. A new
#                                   field, and a new case of an existing one
#                                   (error_code was null for these), as 2.63.
#                                   2.68, MINOR: GET /api/inventory lists the
#                                   certificates CertMate holds, read from disk,
#                                   as managed with source `issued` (or
#                                   `imported`) and their managed_domain; they
#                                   were there only when discovery had probed
#                                   them. summary.by_source counts the two
#                                   sources; a certificate renewed here is
#                                   superseded by its successor.
#                                   2.69, MINOR: a renew job that failed carries
#                                   error_code and hint; both were null. The
#                                   code is the synchronous renew's
#                                   (classify_renewal_error) and the hint ends
#                                   "The previous certificate is still in
#                                   place.". A create job's hint can be null
#                                   for an error no rule knows (it was a
#                                   generic DNS or port-80 guess), as a renew
#                                   job's already could: GET jobs/<id> `hint`
#                                   was nullable before. The synchronous 422
#                                   CERTIFICATE_CREATION_FAILED keeps a string
#                                   hint, so no response field is retyped. A
#                                   new case of existing fields, as 2.67.
#                                   2.70, MINOR: a certificate's answer carries
#                                   last_renewal_attempt (attempted_at, outcome
#                                   'failed', error, hint): the last renewal of
#                                   that certificate that failed, by request,
#                                   job or sweep, until a renewal happens or
#                                   the certificate is replaced. Null
#                                   otherwise. A new field.
#                                   2.71, MINOR: GET /api/inventory/domains and
#                                   GET /api/inventory/health carry
#                                   summary.tracked, how many names are
#                                   tracked (registrable domains for the
#                                   first, every name for the second), within
#                                   the caller's scope; a scan checks them only
#                                   when those checks are enabled. With no row
#                                   it tells "not checked yet" from "nothing
#                                   to check". A new field.
#                                   2.72, MINOR: the audit log (GET
#                                   /api/activity) records client certificates
#                                   created, renewed and revoked, and every
#                                   server or client certificate download from
#                                   the API and the dashboard, one entry per
#                                   request with details.key_included. A hook
#                                   test's `test` entry has the outcome as its
#                                   status. A refused POST /api/deploy/config
#                                   names the blocked sequence and, when the
#                                   refusal is a hook's, carries its hook_id
#                                   and field. A client-certificate revoke
#                                   reason over 200 characters, with a line
#                                   break, or not text is a 400 (a new code for
#                                   a new condition), and so is a client-cert
#                                   batch whose headers or rows are not a list
#                                   of names and a list of lists of cells.
#                                   New entries, new fields.
#                                   2.73, MINOR: a refusal of POST
#                                   /api/acme/eab-keys, PATCH /api/acme/server
#                                   and POST /api/auth/oidc/settings carries
#                                   `field`, the request field it is about,
#                                   when it is about one, so the settings page
#                                   marks that field and does not guess it
#                                   from the message. A new field. The route
#                                   walk runs with an API token, so it cannot
#                                   reach the SSO 409 (field `enabled`);
#                                   tests/test_a_refusal_names_the_field_it_is_about.py
#                                   holds it. POST /api/auth/oidc/settings
#                                   with a JSON list, string or number is a
#                                   400 with no field: it answered 500 (a
#                                   server error) or, for an empty list, 200
#                                   having saved nothing. The rule below calls
#                                   a changed status MAJOR; counted MINOR as
#                                   2.66 counted its fixes, since neither old
#                                   answer did what the request asked.
#                                   2.74, MINOR: a create or reissue job
#                                   (GET jobs/<id>, GET jobs) carries
#                                   ca_provider, the CA its request resolved
#                                   to (named; else for a create the default,
#                                   for a reissue the recorded CA or the
#                                   default); null for a renewal. A failed job
#                                   and last_renewal_attempt carry ca_failure
#                                   (validation, rate_limit, account, order,
#                                   other, or null).
#                                   A certificate's answer carries staging,
#                                   true when its recorded CA is a staging one
#                                   (also a pre-2.12.0 letsencrypt record with
#                                   the staging flag). POST /api/settings
#                                   answers not_in_effect. New fields.
#                                   2.75, MINOR: POST /api/dns/<provider>/
#                                   accounts/<account_id>/check checks a DNS
#                                   account's credentials with one read-only
#                                   call to its provider (Cloudflare, Route53;
#                                   any other answers not_checkable) and keeps
#                                   the result (P39). Every entry of GET
#                                   /api/dns/accounts carries last_check
#                                   (outcome passed, failed, not_checkable or
#                                   never; at; reason). POST /api/dns/accounts,
#                                   /api/dns/<provider>/accounts and PUT
#                                   /api/dns/<provider>/accounts/<account_id>
#                                   take the optional query parameters check
#                                   and save_anyway: with check, a failed check
#                                   answers 422 ACCOUNT_CHECK_FAILED and saves
#                                   nothing unless save_anyway is given, and a
#                                   save answers with last_check. Without check
#                                   a save is unchanged. A new endpoint, a new
#                                   field, new optional parameters.
#                                   2.76, MINOR: POST /api/certificates/
#                                   <domain>/reissue takes ca_account_id
#                                   (#1465): an id is that CA account, '' the
#                                   CA's default account, and omitted keeps the
#                                   recorded account while the CA is unchanged.
#                                   An account the CA does not have answers
#                                   400. Before, the field was ignored. A new
#                                   optional request field.
#                                   2.77, MINOR: an email address belongs to one
#                                   user (#1466). POST /api/users answers 409
#                                   "Email address already in use by another user"
#                                   when another user holds the address, and PUT
#                                   /api/users/<username> when the address changes
#                                   to one another user holds, compared without
#                                   case and surrounding spaces (the
#                                   /api/web/settings/users twins too). Re-saving
#                                   one's current address or clearing it is
#                                   unchanged. SSO refuses to link by email when
#                                   more than one user holds the address (login
#                                   error oidc_email_ambiguous) and to create a
#                                   user for an address another user holds
#                                   (oidc_email_taken). A write that was accepted
#                                   (201 or 200) is now refused with 409. Counted
#                                   MINOR: a second user on one address was the
#                                   bug, and no field or status changes for a
#                                   request that was valid.
#                                   2.78, MINOR: POST /api/certificates/import
#                                   with external true, its preview and POST
#                                   /api/certificates/<domain>/replace accept a
#                                   certificate whose additional names are
#                                   single-label DNS names and IPv4 or IPv6
#                                   addresses (#1538), refused with 400 before;
#                                   its san_domains then carry them, an address
#                                   in canonical text. The primary is a DNS name
#                                   with a domain or an IPv4 address, filed as
#                                   ip-a-b-c-d; a certificate with neither is
#                                   400. A request accepted that was refused,
#                                   and values a caller can ignore.
#                                   2.79, MINOR: GET /health carries
#                                   checks.requests ("progressing" or "stalled")
#                                   and checks.requests_in_flight (#1463), and
#                                   answers 503 with status "unhealthy" when
#                                   every request thread has been busy and none
#                                   has finished for
#                                   CERTMATE_HEALTH_STALL_SECONDS. Counted MINOR
#                                   by decision, as 2.37: the 503 is for a
#                                   condition no answer existed for (a stuck
#                                   server did not answer at all), and every
#                                   condition that answered 200 still does. The
#                                   same report is served on HEALTH_PORT.
#                                   2.80, MINOR: POST /api/client-certs/ca/reset
#                                   takes ml-dsa-44, ml-dsa-65 and ml-dsa-87 as
#                                   key_algorithm, for a post-quantum client CA
#                                   (#1584). A new accepted value of an optional
#                                   request field; every value accepted before
#                                   means what it meant.
#                                   2.81, MINOR: the crypto report classifies
#                                   ML-DSA keys and signatures as pqc (#1587). A
#                                   certificate with an ML-DSA key is
#                                   quantum_vulnerable true when a classical
#                                   algorithm signed it, null when its signature
#                                   is missing or not recognised, false only when
#                                   the signature is ML-DSA too; detail names the
#                                   classical part. MINOR, as 2.63: such a
#                                   certificate was counted as not known, and
#                                   every certificate of another algorithm reads
#                                   as before.
#                                   2.82, MINOR: a client certificate whose key is
#                                   ML-DSA, which only a CSR brings, has key_type
#                                   ml-dsa-44, ml-dsa-65 or ml-dsa-87 in its
#                                   record, where it was null (#1585); and the
#                                   pfx download of a CSR-issued certificate says
#                                   CertMate holds no private key for it, where it
#                                   said "not found", still 404. MINOR, as 2.63: a
#                                   new value where null stood, and no status
#                                   changes.
#                                   2.83, MINOR: Chrome's P-256 CA rule
#                                   (2027-03-15). POST /api/probe chain entries
#                                   carry their key; GET /api/inventory records
#                                   carry chain_cas, the CA certificates last seen
#                                   above them (null when none were); the crypto
#                                   report carries chrome_p256_ca,
#                                   chrome_p256_ca_unknown, chrome_p256_ca_cutoff
#                                   and, per asset, p256_ca_in_chain (null: no
#                                   chain seen; []: no P-256 CA) and
#                                   chrome_p256_ca_note. The image's probe (Python
#                                   3.12) now reads the served chain, so its
#                                   chain lists the intermediates and
#                                   chain_available is true where it was false:
#                                   the field means what it always meant.
#                                   2.84, MINOR: Chrome's P-256 CA rule leaves a
#                                   private CA out, as it always said. Chain
#                                   entries (POST /api/probe, chain_cas) carry
#                                   under_public_root (a public root or signed
#                                   by one, against Mozilla's root store; null
#                                   when CertMate has no store); a P-256 CA in
#                                   a chain with none is counted in the crypto
#                                   report's new chrome_p256_ca_private, not in
#                                   chrome_p256_ca, and its asset has
#                                   p256_ca_private true. Each asset carries
#                                   name (subject CN, else first DNS name, else
#                                   managed domain); the CSV gains a last
#                                   column, name.
#                                   2.85, MINOR: a certificate (GET
#                                   /api/certificates and its detail) carries
#                                   its public key as the crypto report reads
#                                   it: key_algorithm, key_size, key_curve,
#                                   key_classification (the report's
#                                   key_classification) and key_detail, all
#                                   null when there is no certificate to read
#                                   (#1578). New fields; nothing else changes.
#                                   2.86, MINOR: POST /api/deploy/test/<hook_id>
#                                   takes no body (#1582): no body runs the hook
#                                   for test.example.com, as {} does, where it
#                                   answered 500. A body, when there is one,
#                                   must be a JSON object sent as
#                                   application/json; anything else is a 400 and
#                                   the hook does not run. A body of [], "", 0,
#                                   false or null answered 200 and ran the hook
#                                   for test.example.com; a form or malformed
#                                   body, a JSON object sent as another type,
#                                   and any other JSON value answered 500. The
#                                   rule below calls a changed status MAJOR;
#                                   counted MINOR as 2.38 and 2.73 counted
#                                   theirs: the dashboard always sends an
#                                   object, and none of those bodies is a way to
#                                   ask for the default domain.
#                                   2.87, MINOR: the registration check POST
#                                   /api/inventory/scan runs asks again any
#                                   registration last checked more than an
#                                   hour ago, a failed lookup still after 6
#                                   hours (#1599). It followed the daily
#                                   check's rule (weekly, daily within 60 days
#                                   of expiry), so a renewed or transferred
#                                   domain kept its old date through every
#                                   scan for up to a week. Same fields and
#                                   statuses; the answer can take longer, about
#                                   a second per domain asked, at most 100.
#
#   PUT, DELETE /api/certificates/<domain>/pending-reissue
#                                   new endpoint: PUT takes the reissue body
#                                   (no `csr`, no `async`), validates it and
#                                   saves it, and the next renewal that
#                                   reaches the CA reissues with it, so a CA
#                                   that charges for each order is asked once.
#                                   The certificate's answer carries
#                                   `pending_reissue`; DELETE discards the edit
#                                   (404 NO_PENDING_REISSUE when there is
#                                   none). 2.98, MINOR: a new endpoint and a
#                                   response field.
#
#   POST /api/certificates/<domain>/reissue
#                                   of a certificate issued from a CSR, without
#                                   `csr`, re-submits the stored CSR, where it
#                                   issued for a key CertMate generated and
#                                   stopped being CSR-only (#1682). A SAN set
#                                   other than the CSR's, a key option, or a
#                                   stored CSR that is gone is a 400
#                                   CERTIFICATE_REISSUE_REJECTED. A certificate
#                                   the CA returns for another key fails the
#                                   issuance (422) and is not published. 2.99.
#                                   New answers to an existing request, which
#                                   the rule below calls MAJOR; counted as the
#                                   fix it is, the precedent being 2.31.
#
#   DNS accounts (route53)          take `hosted_zone_id`, optional, read in
#                                   DNS alias mode only: the alias TXT record
#                                   goes to that hosted zone and no zone lookup
#                                   runs. Without it the alias zone comes from
#                                   a live SOA lookup, where Lexicon guessed it
#                                   from the registered domain and wrote an
#                                   alias under a delegated zone to the parent
#                                   (#1681). 2.100, MINOR: a new optional
#                                   request field.
#
# Bump the MINOR when the surface grows in a way a caller can ignore: a new
# endpoint, a new field on a response, a new optional request field. Bump the
# MAJOR when something a caller may depend on goes away or changes meaning: an
# endpoint removed, a response field removed or retyped, a request field that
# becomes required, a status code that changes for an existing condition.
#
# Deprecating something does NOT bump either — that is the point of deprecating
# rather than removing. It is announced with the Deprecation and Sunset headers
# (see modules/api/deprecation.py) and the removal is what bumps the major.
#
# WHAT CHECKS THIS, AND WHAT DOES NOT. Three snapshots, each recorded at the
# version it names. tests/test_the_contract_moves_with_the_surface.py compares the
# ROUTES; tests/test_the_contract_moves_with_the_models.py the STRUCTURE of the
# OpenAPI document (models, enums, parameters, status codes);
# tests/test_the_contract_moves_with_the_routes.py CALLS 108 of the 111 routes on
# the real app, sealed from the network, and compares the fields, types and status
# codes of the ANSWER, which is the only thing that sees the 62 operations the
# document declares without a schema (#1105) and the 42 it does not describe. It
# refuses a server error and an answer whose status and body disagree. Each
# difference is printed with the way the version has to move. Nothing sees the
# REQUEST side (handlers and docs/api.md), a list that is empty in the plan (the
# snapshot lists these), a route with no 2xx answer (listed with its reason), the
# dashboard's /api/web/ calls, or a change of MEANING with the structure
# unchanged: for those, read the rule and move the number yourself.
API_CONTRACT_VERSION = '2.100'

# Protocols the deployment probe can speak. A domain fact, not an API one: the
# service validates against it and modules/api/tls_probe drives it (#672 — it
# lived in the API layer, which core could not reach without importing api and
# deepening #668).
PROBE_PROTOCOLS = ('https-tls', 'tls', 'smtp-starttls')

# Default deployment-status cache TTL, in seconds. Read by CacheManager as the
# fallback when settings.json carries no cache_ttl.
DEFAULT_CACHE_TTL = 300

# Login rate-limiting defaults deliberately do NOT live here. There is no
# single pair any more: routes.py runs two buckets with four values (5 attempts
# / 60s per IP, 10 / 300s per username), and a lone DEFAULT_LOGIN_RATE_LIMIT
# could only misdescribe them. They stay next to the algorithm that reads
# them.
