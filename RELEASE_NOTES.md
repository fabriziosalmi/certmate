# Release notes

One file per release, in [docs/releases/](docs/releases/). This page is
generated from them by `scripts/build_release_index.py`; edit the release file,
not this list.

## v2.64.3 (the ACME server reads every client key as a public key only, and the image installs josepy 2.4.0, urllib3 2.8.1 and filelock 4.4.2)

[Read the notes](docs/releases/v2.64.3.md)

## v2.64.2 (the image installs certbot 5.10.0, pydantic 2.14.4, soupsieve 4.1.4 and filelock 4.3.3, past eleven advisories published only in their projects' own repositories, and its security scan now reads those repositories)

[Read the notes](docs/releases/v2.64.2.md)

## v2.64.1 (the image installs SQLAlchemy 2.1.10, Authlib 1.9.11 and cryptography 51.0.1 with OpenSSL 4.1.1, and the pages run Alpine 3.17.6, for the security fixes in each)

[Read the notes](docs/releases/v2.64.1.md)

## v2.64.0 (the API answers 400 for a body it cannot read or a key it does not read, where it answered 500 or saved it unread, and a settings save no longer holds every request while its backup is built)

[Read the notes](docs/releases/v2.64.0.md)

## v2.63.0 (the crypto report leaves private CAs and superseded certificates out of Chrome's P-256 CA count)

[Read the notes](docs/releases/v2.63.0.md)

## v2.62.0 (the crypto report names each certificate whose chain has a P-256 CA key, which Chrome blocks from 2027-03-15)

[Read the notes](docs/releases/v2.62.0.md)

## v2.61.1 (the image ships filelock 4.3.2, which fixes the 30 advisories published against 4.2.4)

[Read the notes](docs/releases/v2.61.1.md)

## v2.61.0 (CertMate's own CAs can sign with ML-DSA, and the readiness report calls a certificate quantum-safe only when its key and its signature both are)

[Read the notes](docs/releases/v2.61.0.md)

## v2.60.1 (an API key restricted to domains is judged on the name that is issued, and the health port answers whatever its other clients do)

[Read the notes](docs/releases/v2.60.1.md)

## v2.60.0 (overlapping listings no longer take the server down, and /health answers on a port no request can take)

[Read the notes](docs/releases/v2.60.0.md)

## v2.59.0 (acme-dns issues and renews again, and the interface says what each control does and what it found)

[Read the notes](docs/releases/v2.59.0.md)

## v2.58.0 (certbot gets certificates from CertMate's ACME server, the inventory counts the certificates CertMate manages, and a failed issuance says what to check)

[Read the notes](docs/releases/v2.58.0.md)

## v2.57.0 (a CA account's EAB key stays out of certbot's log, DNS accounts are no longer overwritten or deleted from under their certificates, and the dashboard says when it could not load)

[Read the notes](docs/releases/v2.57.0.md)

## v2.56.1 (nothing moves while a page loads, every text readable in both themes, and a DNS account without credentials is never used to issue)

[Read the notes](docs/releases/v2.56.1.md)

## v2.56.0 (ECDSA client certificates and CA, and what CertMate does with post-quantum cryptography)

[Read the notes](docs/releases/v2.56.0.md)

## v2.55.2 (four fixes to what CertMate writes: its logs, a restore, a certificate's record and the audit chain)

[Read the notes](docs/releases/v2.55.2.md)

## v2.55.1 (security updates for the image, and two fixes)

[Read the notes](docs/releases/v2.55.1.md)

## v2.55.0 (the renewal checks survive the clocks going back, and two certificates for one domain)

[Read the notes](docs/releases/v2.55.0.md)

## v2.54.0 (tls-alpn-01 in the ACME server)

[Read the notes](docs/releases/v2.54.0.md)

## v2.53.0 (certificates for IP addresses)

[Read the notes](docs/releases/v2.53.0.md)

## v2.52.1 (the ACME server, announced, and a round of dependency updates)

[Read the notes](docs/releases/v2.52.1.md)

## v2.52.0 (the trust store fix, and credentials that stay out of settings.json)

[Read the notes](docs/releases/v2.52.0.md)

## v2.51.2 (a pass over the web interface)

[Read the notes](docs/releases/v2.51.2.md)

## v2.51.1 (a security release: an unconfigured instance, and a read-only key, are held to what they should see)

[Read the notes](docs/releases/v2.51.1.md)

## v2.51.0 (a setup wizard that says what credential to create and which DNS providers this instance can use, and a Cloudflare wait of 20 seconds instead of 60)

[Read the notes](docs/releases/v2.51.0.md)

## v2.50.2 (an image without pip, a plain log that redacts, and documentation rewritten from the code)

[Read the notes](docs/releases/v2.50.2.md)

## v2.50.1 (a client certificate renews with the country and state it was issued with)

[Read the notes](docs/releases/v2.50.1.md)

## v2.50.0 (paginated certificate lists, a palette that finds any name a certificate covers, a client CA named by its deployment, and translations that match their English)

[Read the notes](docs/releases/v2.50.0.md)

## v2.49.0 (certificates CertMate did not issue: imported with a CA for their next renewal, or external and replaced by their owner)

[Read the notes](docs/releases/v2.49.0.md)

## v2.48.6 (the renewal sweep asks about a name itself, and two of its recovery paths say what happened)

[Read the notes](docs/releases/v2.48.6.md)

## v2.48.5 (a second SMTP recipient can be typed, and the places that take a name ask about it)

[Read the notes](docs/releases/v2.48.5.md)

## v2.48.4 (scripts run only with the page's nonce, and three more places a key restricted to domains is held to them)

[Read the notes](docs/releases/v2.48.4.md)

## v2.48.3 (what a key restricted to domains can reach, and pip 26.2.1)

[Read the notes](docs/releases/v2.48.3.md)

## v2.48.2 (scoped keys and every name of a certificate, one DNS-01 validation per record, and hashed dependencies)

[Read the notes](docs/releases/v2.48.2.md)

## v2.48.1 (DNS aliases on Akamai Edge DNS, one log record per line, and health checks that keep their reasons)

[Read the notes](docs/releases/v2.48.1.md)

## v2.48.0 (when a certificate renews, which kind it is, and one form for every date)

[Read the notes](docs/releases/v2.48.0.md)

## v2.47.1 (a base image a month newer, and a release that will not ship an old one)

[Read the notes](docs/releases/v2.47.1.md)

## v2.47.0 (Route 53 with an IAM role, a quieter inventory, and the API's answers under test)

[Read the notes](docs/releases/v2.47.0.md)

## v2.46.0 (certbot 5.8, and Azure DNS without a plugin)

[Read the notes](docs/releases/v2.46.0.md)

## v2.45.2 (Azure DNS issues and renews again)

[Read the notes](docs/releases/v2.45.2.md)

## v2.45.1 (random tokens are no longer refused for repeating by chance)

[Read the notes](docs/releases/v2.45.1.md)

## v2.45.0 (webhook deploy targets, tags and notes on certificates, and an Infisical backend that runs)

[Read the notes](docs/releases/v2.45.0.md)

## v2.44.0 (CA accounts you can manage, and the email the CA is told)

[Read the notes](docs/releases/v2.44.0.md)

## v2.43.0 (install it where you already are)

[Read the notes](docs/releases/v2.43.0.md)

## v2.42.0 (a renewal that uses today's settings)

[Read the notes](docs/releases/v2.42.0.md)

## v2.41.0 (setup that closes, tests that need the right role)

[Read the notes](docs/releases/v2.41.0.md)

## v2.40.0 (what the settings say, and the certificate that lost its key)

[Read the notes](docs/releases/v2.40.0.md)

## v2.39.0 (the renewal the CA asked for)

[Read the notes](docs/releases/v2.39.0.md)

## v2.38.0 (things that were true somewhere else)

[Read the notes](docs/releases/v2.38.0.md)

## v2.37.0 (what a walk through it turned up)

[Read the notes](docs/releases/v2.37.0.md)

## v2.36.0 (the reasons, checked)

[Read the notes](docs/releases/v2.36.0.md)

## v2.35.0 (what it said, and what it did)

[Read the notes](docs/releases/v2.35.0.md)

## v2.34.0 (CertMate watches the name, not only the certificate)

[Read the notes](docs/releases/v2.34.0.md)

## v2.33.0 (The client CA is yours, and four answers stop being reassuring)

[Read the notes](docs/releases/v2.33.0.md)

## v2.32.2 (What CertMate says about a certificate's key, and about whether it has expired)

[Read the notes](docs/releases/v2.32.2.md)

## v2.32.1 (Changing the global DNS provider takes effect again)

[Read the notes](docs/releases/v2.32.1.md)

## v2.32.0 (Stop handles nobody called, a lock that excluded nobody, and a queue with no bottom)

[Read the notes](docs/releases/v2.32.0.md)

## v2.31.0 (One error shape, five metrics nobody was writing, and a key that was parsed on every read)

[Read the notes](docs/releases/v2.31.0.md)

## v2.30.0 (Three reported bugs, credentials that can live elsewhere, and a build that is the same twice)

[Read the notes](docs/releases/v2.30.0.md)

## v2.29.0 (Two things you asked for, and five defects the tests all agreed were fine)

[Read the notes](docs/releases/v2.29.0.md)

## v2.28.0 (Two silent failures, and two things you can now do without curl)

[Read the notes](docs/releases/v2.28.0.md)

## v2.27.1 (Six fixes, four of them things that were quietly wrong)

[Read the notes](docs/releases/v2.27.1.md)

## v2.27.0 (Backups you can actually restore from)

[Read the notes](docs/releases/v2.27.0.md)

## v2.26.4 (The API layer becomes something you can test a piece of)

[Read the notes](docs/releases/v2.26.4.md)

## v2.26.3 (Renewals stop arriving at the certificate authority all at once)

[Read the notes](docs/releases/v2.26.3.md)

## v2.26.2 (A security-hardening patch: seventeen fixes)

[Read the notes](docs/releases/v2.26.2.md)

## v2.26.1 (Five fixes, and a security record that had stopped being one)

[Read the notes](docs/releases/v2.26.1.md)

## v2.26.0 (The renewal path held to the standard of the issuance path, and two features)

[Read the notes](docs/releases/v2.26.0.md)

## v2.25.4 (Two certificate authorities that could not issue, and the checks that could not see it)

[Read the notes](docs/releases/v2.25.4.md)

## v2.25.3 (Old password hashes stop being old)

[Read the notes](docs/releases/v2.25.3.md)

## v2.25.2 (Things that were never tested, and therefore never worked)

[Read the notes](docs/releases/v2.25.2.md)

## v2.25.1 (A Helm chart, and a security policy that tells the truth)

[Read the notes](docs/releases/v2.25.1.md)

## v2.25.0 (Pulling certificates, instead of pushing them)

[Read the notes](docs/releases/v2.25.0.md)

## v2.24.2 (Google Cloud DNS, and three things the interface got wrong)

[Read the notes](docs/releases/v2.24.2.md)

## v2.24.1 (ACME-DNS, which had never worked)

[Read the notes](docs/releases/v2.24.1.md)

## v2.24.0 (Discovery and inventory: from what you issued to what is actually served)

[Read the notes](docs/releases/v2.24.0.md)

## v2.23.0 (Audit retention: deleting history, on the record)

[Read the notes](docs/releases/v2.23.0.md)

## v2.22.1 (Audit chain: a false tamper verdict, an unrotated file, a verifier that read everything)

[Read the notes](docs/releases/v2.22.1.md)

## v2.22.0 (Audit release — silent failures, gates that did not gate)

[Read the notes](docs/releases/v2.22.0.md)

## v2.21.4 (Security and onboarding fixes)

[Read the notes](docs/releases/v2.21.4.md)

## v2.21.3 (Bugfix — wildcard deployment status, rootless-podman / arbitrary-UID support)

[Read the notes](docs/releases/v2.21.3.md)

## v2.21.2 (Hardening — client-certificate lifecycle, private CA and CRL correctness)

[Read the notes](docs/releases/v2.21.2.md)

## v2.21.1 (Hardening — truth in reporting, across server, clients and CI)

[Read the notes](docs/releases/v2.21.1.md)

## v2.21.0 (Feature — terminal SDK + CLI, and an audit-verify semantics fix)

[Read the notes](docs/releases/v2.21.0.md)

## v2.20.0 (Security and reliability hardening — audit sweep across renewal, keys, storage, auth, and the audit trail)

[Read the notes](docs/releases/v2.20.0.md)

## v2.19.5 (Patch — create-certificate form presents as a centered modal on desktop)

[Read the notes](docs/releases/v2.19.5.md)

## v2.19.4 (Patch — unified certificate-creation flow, MCP lifecycle tools, dashboard and topbar refinements)

[Read the notes](docs/releases/v2.19.4.md)

## v2.19.2 (Patch — heavy-use UI/UX, renewal robustness, security hardening, adoption fixes)

[Read the notes](docs/releases/v2.19.2.md)

## v2.19.1 (Patch — UI defect sweep, accessibility, design-token consistency)

[Read the notes](docs/releases/v2.19.1.md)

## v2.19.0 (Feature — configurable rate limits + rfc2136 CNAME delegation)

[Read the notes](docs/releases/v2.19.0.md)

## v2.18.1 (Patch — dashboard polish + documentation translations)

[Read the notes](docs/releases/v2.18.1.md)

## v2.18.0 (Feature — multi-protocol deployment probes + deploy-hook reliability)

[Read the notes](docs/releases/v2.18.0.md)

## v2.17.1 (Patch — security hardening)

[Read the notes](docs/releases/v2.17.1.md)

## v2.17.0 (Feature — third-party-verifiable audit trail)

[Read the notes](docs/releases/v2.17.0.md)

## v2.16.1 (Patch — remove the discontinued BuyPass CA)

[Read the notes](docs/releases/v2.16.1.md)

## v2.16.0 (Feature — agentic cert-lifecycle audit trail)

[Read the notes](docs/releases/v2.16.0.md)

## v2.15.0 (Feature — notification channels, Grafana monitoring, MCP agent tooling)

[Read the notes](docs/releases/v2.15.0.md)

## v2.13.0 (Feature — edit & reissue certificates)

[Read the notes](docs/releases/v2.13.0.md)

## v2.12.1 (Feature — custom-script DNS provider)

[Read the notes](docs/releases/v2.12.1.md)

## v2.12.0 (Feature — staging as a Certificate Authority)

[Read the notes](docs/releases/v2.12.0.md)

## v2.11.4 (Feature — Actalis CA provider)

[Read the notes](docs/releases/v2.11.4.md)

## v2.11.3 (Patch — reliability audit fixes)

[Read the notes](docs/releases/v2.11.3.md)

## v2.8.4 (Patch — Azure DNS sub-delegated alias zones, follow-up)

[Read the notes](docs/releases/v2.8.4.md)

## v2.8.3 (Patch — Azure DNS sub-delegated alias zones)

[Read the notes](docs/releases/v2.8.3.md)

## v2.8.2 (Security + UX hardening)

[Read the notes](docs/releases/v2.8.2.md)

## v2.8.1 (Features + integrations)

[Read the notes](docs/releases/v2.8.1.md)

## v2.8.0 (Features + performance + fixes)

[Read the notes](docs/releases/v2.8.0.md)

## v2.6.11 (Feature — close #207 enhancement 1: drill-down modal on Recent Executions)

[Read the notes](docs/releases/v2.6.11.md)

## v2.6.10 (Patch — close #207 bug: install bash in the image so `#!/bin/bash` deploy hooks resolve)

[Read the notes](docs/releases/v2.6.10.md)

## v2.6.9 (Patch — close #204: Azure DNS sp_* keys + zoneN mapping)

[Read the notes](docs/releases/v2.6.9.md)

## v2.6.8 (Patch — coverage push on security-critical modules: dns_providers + auth + notifier)

[Read the notes](docs/releases/v2.6.8.md)

## v2.6.7 (Patch — close #194: Azure Key Vault both-mode robustness + delete contract)

[Read the notes](docs/releases/v2.6.7.md)

## v2.6.6 (Patch — close #193: 4 cleanup points from the v2.5.5 key-options review)

[Read the notes](docs/releases/v2.6.6.md)

## v2.6.5 (Patch — UI polish: top-nav icon centering + cert-detail serial wrap)

[Read the notes](docs/releases/v2.6.5.md)

## v2.6.4 (Patch — hotfix: docker-multiplatform security-scan job permissions)

[Read the notes](docs/releases/v2.6.4.md)

## v2.6.3 (Patch — pin all CI dependencies by SHA + base image digest)

[Read the notes](docs/releases/v2.6.3.md)

## v2.6.2 (Patch — Scorecard quick wins: SECURITY.md + workflow read-all)

[Read the notes](docs/releases/v2.6.2.md)

## v2.6.1 (Patch — trust-signal upgrade: Scorecard, CodeQL, Codecov)

[Read the notes](docs/releases/v2.6.1.md)

## v2.6.0 (Minor — Azure Key Vault native Certificate-object storage mode)

[Read the notes](docs/releases/v2.6.0.md)

## v2.5.5 (Minor — configurable cert key type/size, RSA + ECDSA)

[Read the notes](docs/releases/v2.5.5.md)

## v2.5.4 (Patch — 2 community-reported bug fixes)

[Read the notes](docs/releases/v2.5.4.md)

## v2.5.3 (Patch — multi-pass audit response + draconian test coverage push)

[Read the notes](docs/releases/v2.5.3.md)

## v2.5.2 (Patch — issue triage: 2 community bugs + 1 inconsistent web-auth response)

[Read the notes](docs/releases/v2.5.2.md)

## v2.5.1 (Patch — v2.5.0 follow-up: 9 fixes from manual browser testing)

[Read the notes](docs/releases/v2.5.1.md)

## v2.5.0 (Minor — v3 UI massive pass: 51 fixes across all templates)

[Read the notes](docs/releases/v2.5.0.md)

## v2.4.17 (Patch — two community fixes from @rocogamer)

[Read the notes](docs/releases/v2.4.17.md)

## v2.4.16 (Patch — Sprint 1.7: in-app diagnostic snapshot + one-click bug report)

[Read the notes](docs/releases/v2.4.16.md)

## v2.4.15 (Patch — Sprint 1.6 audit polish)

[Read the notes](docs/releases/v2.4.15.md)

## v2.4.14 (Patch — Sprint 1.5 API auth audit follow-up)

[Read the notes](docs/releases/v2.4.14.md)

## v2.4.13 (Patch — audit log performance + slow-request watchdog)

[Read the notes](docs/releases/v2.4.13.md)

## v2.4.12 (Patch — Sprint 1 security hardening + two open bug fixes + repo hygiene)

[Read the notes](docs/releases/v2.4.12.md)

## v2.4.8 (Patch — community PR merge + JSON download + lint fixes)

[Read the notes](docs/releases/v2.4.8.md)

## v2.4.7 (Patch — base image bump bookworm → trixie)

[Read the notes](docs/releases/v2.4.7.md)

## v2.4.6 (Patch — domain alias mode + CI workflow fix)

[Read the notes](docs/releases/v2.4.6.md)

## v2.4.5 (Patch — community PR roundup)

[Read the notes](docs/releases/v2.4.5.md)

## v2.4.4 (Patch — wire up missing notification routes)

[Read the notes](docs/releases/v2.4.4.md)

## v2.4.3 (Patch — issue triage)

[Read the notes](docs/releases/v2.4.3.md)

## v2.4.2 (Patch — UI debt repayment)

[Read the notes](docs/releases/v2.4.2.md)

## v2.4.1 (Patch — client-cert UI fixes)

[Read the notes](docs/releases/v2.4.1.md)

## v2.4.0 (Minor — issue triage + audit hardening)

[Read the notes](docs/releases/v2.4.0.md)

## v2.3.9 (Patch — v2.3.8 follow-up)

[Read the notes](docs/releases/v2.3.9.md)

## v2.3.8 (Patch — security & robustness)

[Read the notes](docs/releases/v2.3.8.md)

## v2.3.7 (Patch)

[Read the notes](docs/releases/v2.3.7.md)

## v2.3.6 (Patch)

[Read the notes](docs/releases/v2.3.6.md)

## v2.3.5 (Patch — security)

[Read the notes](docs/releases/v2.3.5.md)

## v2.3.4 (Patch)

[Read the notes](docs/releases/v2.3.4.md)

## v2.3.3 (Patch)

[Read the notes](docs/releases/v2.3.3.md)

## v2.3.2 (Patch)

[Read the notes](docs/releases/v2.3.2.md)
