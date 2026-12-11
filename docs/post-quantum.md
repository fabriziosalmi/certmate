# Post-quantum cryptography

What CertMate does with post-quantum cryptography today, and what it does not. Each
statement below names the test or the measurement it rests on.

There are three separate questions. Their answers differ:

| | Today |
| --- | --- |
| [Key exchange](#key-exchange) on CertMate's own TLS connections | Hybrid post-quantum, in the Docker image |
| [Certificates and signatures](#certificates-and-signatures) | Classical (RSA, ECDSA, Ed25519); CertMate's own CAs, the ACME server and the client certificate CA, can have an ML-DSA root |
| [Inventory](#inventory) of what you have deployed | Classifies classical algorithms as quantum-vulnerable, and ML-DSA as post-quantum |
| [Chrome's P-256 CA rule](#chromes-p-256-ca-rule), 15 March 2027 | The readiness report names each certificate with an ECDSA P-256 CA key in its chain |

## Key exchange

Key exchange protects what is sent over a TLS connection against an attacker who records
it now and decrypts it later with a quantum computer.

- **CertMate's outbound connections, in the Docker image.** The image's OpenSSL 3.5 offers
  the hybrid group `X25519MLKEM768` (RFC 10024) by default, so a connection made through
  Python's `ssl` module with a default context offers it, as certbot's requests to the CA's
  ACME directory do. The probe that checks whether an endpoint still accepts TLS 1.0 or 1.1
  does not, by design: those versions have no such group. For each pull request and each
  push to `main`, CI builds the image from `requirements.txt` and from
  `requirements-minimal.txt` and checks the default inside each
  (`scripts/check_hybrid_key_exchange.py`, in the `test` job of `.github/workflows/ci.yml`).
  The published images are built from the same commit and Dockerfile by
  `.github/workflows/docker-multiplatform.yml`, which does not run the check.
- **Whether it is used depends on the server.** The hybrid group is offered, and the server
  picks. Measured from the 2.60.1 image on 7 November 2026 and again on 4 December 2026:
  `api.cloudflare.com` negotiated `X25519MLKEM768`; `acme-v02.api.letsencrypt.org` did not
  offer it and negotiated `X25519`.
- **Installed from source** (pip, systemd), CertMate uses the host's OpenSSL, and offers the
  hybrid group only with OpenSSL 3.5 or later. `GET /api/diagnostics/snapshot` (admin)
  reports the version in `openssl_version`.
- **The web interface and the API** are plain HTTP behind your reverse proxy. Post-quantum
  key exchange there is the proxy's to offer: with OpenSSL, that means OpenSSL 3.5 or later.

## Certificates and signatures

A certificate's signature proves who the server is. It does not protect recorded traffic,
so it is less urgent than key exchange, and it is not yet possible on the public web.

- **Publicly trusted certificates.** CertMate issues these with certbot, which offers RSA
  and ECDSA keys (`--key-type {rsa,ecdsa}` in certbot 5.10.0). A new certificate for which no
  key type is chosen gets the Default Certificate Key in Settings (`default_key_type`), RSA
  2048 unless it was changed. CertMate passes it to certbot, so certbot's own default, ECDSA
  on `secp256r1` (P-256), does not apply
  (`tests/test_the_post_quantum_page_names_the_default_key.py`). A post-quantum signature is
  not available for these certificates today:
  - The CA/Browser Forum Baseline Requirements (version 2.3.2, effective 3 December 2026)
    permit only RSA and ECDSA keys in publicly trusted TLS certificates (sections 6.1.5 and
    7.1.3).
  - Chrome has no immediate plan to add post-quantum X.509 certificates to the Chrome Root
    Store (27 February 2026). Its draft quantum-resistant root program (v0.4.0, 28 October
    2026) admits Merkle Tree Certificates only, and supports ML-DSA X.509 certificates for
    private PKIs.
  - Let's Encrypt aims to make Merkle Tree Certificates generally available in early February
    2027, without a committed timeline (3 December 2026). It recommends that ACME clients
    support Merkle Tree Certificates, ACME profiles and ML-DSA, and default to ECDSA P-384
    and RSA 3072 keys. Whether CertMate's default key follows is an open decision, and
    CertMate will offer Merkle Tree Certificates when certbot supports them (#1589).
- **CertMate's own CAs**: the ACME server's root and the client certificate CA's are
  RSA 4096 by default. The ACME server's root can be ECDSA P-256 or P-384, or ML-DSA-44,
  ML-DSA-65 or ML-DSA-87, chosen with `CERTMATE_ACME_CA_KEY_ALGORITHM` when the root is
  created, and its CSRs may carry an ML-DSA key under any root; which ACME clients get such
  a certificate is measured in [the ACME server's page](./acme-server.md#post-quantum-certificates).
  The client certificate CA has an RSA 4096 root by default, or an ECDSA P-256 or P-384 one, or an
  ML-DSA-44, ML-DSA-65 or ML-DSA-87 one, chosen with `CERTMATE_CLIENT_CA_KEY_ALGORITHM` or
  the reset's `key_algorithm` when the CA is created ([configuration](./configuration.md)).
  An ML-DSA CA signs the client certificates and the CRL with ML-DSA, so a relying party
  verifies them only with ML-DSA support (OpenSSL 3.5 or later).
- **Client certificates with an ML-DSA key**: a device that makes its own ML-DSA-44, 65 or 87
  key and sends a CSR gets a client certificate for it, from any client CA, with the
  `digitalSignature` key usage alone; its record names the key (`key_type` `ml-dsa-65`, for
  example). Under an ML-DSA CA, both signatures the client side contributes are ML-DSA: the
  CA's on the certificate and the device's in the handshake. CertMate does not generate an
  ML-DSA key itself: PKCS#12, the format of the `.pfx` download, refuses one in the
  cryptography version CertMate pins, and a canary test fails the day it accepts one
  (`tests/test_the_pinned_cryptography_speaks_ml_dsa.py`). CI runs, in each image it builds,
  two mTLS handshakes against an ML-DSA CA, one with an ECDSA client key and one with an
  ML-DSA client key brought by a CSR, CertMate's own code issuing every certificate, each
  with two controls that must refuse (`scripts/check_ml_dsa_client_ca.py`).
- **The audit trail** is signed with Ed25519, a classical algorithm.

## Inventory

The [cryptographic readiness report](./discovery-inventory.md#cryptographic-readiness-report)
classifies every managed and discovered certificate:

- RSA, ECDSA and EdDSA keys are flagged as quantum-vulnerable. NIST IR 8547 (Final, October
  2026) deprecates them after 2030 and disallows them after 2035.
- A key algorithm the report does not recognise is counted apart, as not known
  (`quantum_vulnerability_unknown`), and never as quantum-safe.
- ML-DSA-44, ML-DSA-65 and ML-DSA-87 keys and signatures are classified as post-quantum
  (`pqc`). A certificate counts as quantum-safe only when its key and the signature on it are
  both ML-DSA. An ML-DSA key signed by an RSA or ECDSA CA, or an RSA or ECDSA key signed by an
  ML-DSA CA, is quantum-vulnerable, and the asset's `detail` says which part is classical.
- Whether a stored private key belongs to its certificate is checked by comparing the public
  keys' bytes, which works for every algorithm, ML-DSA included.

## Chrome's P-256 CA rule

The Chrome Root Program announced on 3 December 2026 that from **15 March 2027, 00:00 UTC**,
Chrome 164 and later block a TLS server certificate whose chain to a root in the Chrome Root
Store has a CA certificate (root, intermediate or cross-certificate) with an ECDSA P-256
(`secp256r1`) key. It applies to every such certificate, whenever it was issued. The
certificate's own key does not count: a P-256 leaf under P-384 or RSA CAs stays trusted. A
private CA, whose root is not in the Chrome Root Store, is not affected; that includes
CertMate's own CAs.

What CertMate shows, since API contract 2.83:

- The [readiness report](./api.md#cryptographic-readiness-report) names, for each
  certificate, the CA certificates with a P-256 key among those last seen above it
  (`p256_ca_in_chain`), counts the certificates caught (`chrome_p256_ca`), and counts apart
  those with no chain seen (`chrome_p256_ca_unknown`), which it cannot judge. The page and
  the CSV show the same.
- For a certificate CertMate manages, the chain is the `chain.pem` it holds (or
  `fullchain.pem` without the leaf). For a probed one, it is the chain the server sent; the
  image's probe reads it since 2.83. A root the server does not send is not read, so a P-256
  root that only the browser adds is not seen.
- One certificate served under different chains keeps the last one seen.
- Since 2.84, a private CA is left out, as the rule leaves it out. Each CA certificate in a
  chain is checked against Mozilla's root store (certifi), which holds nearly the same roots
  as the Chrome Root Store, not exactly the same ones: whether it is one of those roots or is
  signed by one, by its signature, not by its name. A chain with none of them leads to a
  private root: its P-256 CA certificates are still named, with "private CA, not affected",
  and counted apart (`chrome_p256_ca_private`). Measured on 7 December 2026 on CertMate's
  end-to-end bench, whose step-ca root and intermediate are P-256: 2.83 counted 22 of 22
  certificates as caught, all from that private CA. A chain recorded before 2.84 is counted as
  caught until it is seen again: CertMate records the certificates it holds at startup and on
  every issuance or renewal, and probed ones on every discovery sweep.
- The report page and its CSV and JSON leave out superseded certificates, as Inventory does by
  default; `?include_superseded=true` on the page keeps them. Before 2.84 the page counted them:
  on the same bench, 334 certificates, 312 of them superseded.

Measured on 6 December 2026 by reading the chains servers sent, with OpenSSL 3 and the
`cryptography` package:

| Issuing CA | Its key | Above it | Caught |
| --- | --- | --- | --- |
| Google Trust Services WE1 (used by Cloudflare Universal SSL) | P-256 | GTS Root R4, P-384 | Yes |
| Google Trust Services WE2 | P-256 | GTS Root R4, P-384 | Yes |
| ZeroSSL ECC DV SSL CA 2 | P-256 | Sectigo Public Server Authentication Root E46, P-384 | Yes |
| Let's Encrypt YE2 | P-384 | Root YE and ISRG Root X2, P-384 | No |
| Amazon RSA 2048 M04 | RSA 2048 | Amazon Root CA 1, RSA 2048 | No |

A certificate from a CA in the first three rows is caught, and renewing it gets the same
chain. What to change is which chain issues it: a CA whose CA certificates have no P-256
key. The other CAs CertMate supports were not measured; the report reads the chain each
certificate actually has, not this table.

## Sources

- RFC 10024, hybrid key agreement for TLS 1.3 (`X25519MLKEM768`).
- RFC 9881, ML-DSA in X.509 certificates.
- CA/Browser Forum, TLS Baseline Requirements, version 2.3.2, effective 3 December 2026,
  sections 6.1.5 and 7.1.3.
- Chrome, "Cultivating a robust and efficient quantum-safe HTTPS", 27 February 2026.
- Chrome Security Team, "Keeping HTTPS connections safe in Chrome", 3 December 2026
  (https://blog.google/security/keeping-https-connections-safe-in-chrome/).
- Chrome Root Program, "Chrome will soon block certificate chains that include P-256 CA
  keys", announcement to the CCADB Public list: the 00:00:00 UTC cutoff, Chrome 164, roots,
  subordinate CAs and cross-certificates, subscriber keys not affected.
- Chrome Quantum-resistant Root Program policy, draft v0.4.0, 28 October 2026.
- Let's Encrypt, "Cryptographic Algorithm Plans and Recommendations", 3 December 2026. It
  replaces the plan of "A Post-Quantum Future for Let's Encrypt", 3 June 2026 (staging late
  2026, production 2027).
- NIST IR 8547, "Transition to Post-Quantum Cryptography Standards", Final, October 2026,
  Table 2.
