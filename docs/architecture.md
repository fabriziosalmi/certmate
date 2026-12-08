# CertMate Architecture

This document covers the complete CertMate architecture — both the main server certificate system and the client certificate subsystem.

---

## Table of Contents

- [Main System Architecture](#main-system-architecture)
- [High-Level Diagram](#high-level-diagram)
- [Manager Classes](#manager-classes)
- [Certificate Creation Flow](#certificate-creation-flow)
- [Storage Architecture](#storage-architecture)
- [Configuration Structure](#configuration-structure)
- [API Endpoints](#api-endpoints)
- [Technology Stack](#technology-stack)
- [Client Certificates Architecture](#client-certificates-architecture)

---

## Main System Architecture

CertMate is a modular, pluggable SSL/TLS certificate management system built with Python/Flask. It supports multiple CA providers, the DNS providers listed in [DNS Providers](./dns-providers.md), and pluggable storage backends.

**Key Facts:**
- **Language**: Python 3.12 (Flask, Flask-RESTX)
- **Storage**: Local filesystem default + 5 remote backends (Azure Key Vault, AWS Secrets Manager, HashiCorp Vault, Infisical, S3-compatible)
- **CA Providers**: Let's Encrypt, ZeroSSL, Google Trust Services, DigiCert ACME, SSL.com, Actalis, Sectigo, and any other ACME CA through the Private CA entry; see [CA Providers](./ca-providers.md)
- **DNS Providers**: Cloudflare, AWS Route53, Azure, Google and more — see [DNS Providers](./dns-providers.md) for the full list
- **API**: REST with Swagger/OpenAPI via Flask-RESTX
- **Current Certificate Types**: Server-side TLS (DV, OV, EV)

---

## High-Level Diagram

```
┌─────────────────────────────────────────────────────┐
│                 CertMate Application                │
│                                                     │
│  ┌───────────────────────────────────────────────┐  │
│  │             Web Layer (Flask)                 │  │
│  │  Dashboard   Settings   Help   Client Certs   │  │
│  └─────────────────────┬─────────────────────────┘  │
│                        ↓                            │
│  ┌───────────────────┐  ┌────────────────────────┐  │
│  │  REST API         │  │  Web Routes            │  │
│  │  /api/certificates│  │  /api/web/certificates │  │
│  │  /api/client-certs│  │  /client-certificates  │  │
│  └─────────┬─────────┘  └───────────┬────────────┘  │
│            └───────────┬────────────┘               │
│                        ↓                            │
│  ┌───────────────────────────────────────────────┐  │
│  │          Manager Layer (Business Logic)       │  │
│  │                                               │  │
│  │  CertificateManager    CAManager              │  │
│  │  DNSManager            StorageManager         │  │
│  │  AuthManager           SettingsManager        │  │
│  │  CacheManager          FileOperations         │  │
│  │  ClientCertManager     OCSPResponder          │  │
│  │  CRLManager            AuditLogger            │  │
│  └─────────────────────┬─────────────────────────┘  │
│                        ↓                            │
│  ┌───────────────────────────────────────────────┐  │
│  │          Execution Layer                      │  │
│  │  Certbot (server certs over ACME)             │  │
│  │  PrivateCA (client certs via direct signing)  │  │
│  └─────────────────────┬─────────────────────────┘  │
│                        ↓                            │
│  ┌───────────────────────────────────────────────┐  │
│  │          Storage Layer (Pluggable Backends)   │  │
│  │  Local FS │ Azure KV │ AWS SM │ Vault         │  │
│  │  Infisical │ S3-compatible                    │  │
│  └───────────────────────────────────────────────┘  │
│                                                     │
└─────────────────────────────────────────────────────┘

        ┌─────────────────────────────────────────┐
        │  Composition root — modules/factory.py  │
        │                                         │
        │  create_app() constructs every          │
        │  manager and REGISTERS the API and      │
        │  web layers onto the Flask app.         │
        └───┬──────────────┬──────────────┬───────┘
            │ constructs   │ registers    │ registers
            ▼              ▼              ▼
      Manager Layer   REST API      Web Routes
        (core/)        (api/)         (web/)
```

Every arrow points down. The composition root sits **above** the three layers
it composes, in `modules/factory.py`, so `modules/core/` imports neither
`modules/api/` nor `modules/web/`.

It did not always. Until #668 the root lived in `modules/core/factory.py` and
imported the two layers above it — the one upward edge in the system, drawn
in this diagram and argued for as a deliberate exception. The argument was
sound as far as it went: a composition root has to know what it composes, and
the alternatives are a layer that constructs its own dependencies or a
registry that hides the same edge behind indirection.

What the argument missed is that the third option is the cheap one. A
composition root does not have to live *inside* one of the layers it
composes. Moving the file one directory up removes the exception rather than
documenting it, and the cycle that made it look unavoidable turned out to be
one function wide: `api/client_certificates.py` imported
`error_code_for_status` back from the root, and deriving `NOT_FOUND` from 404
never belonged there. It is `modules/core/http_errors.py` now.

A single documented exception is a design; it is still worth checking whether
it has to be one. `tests/test_the_layers_point_one_way.py` is what keeps this
paragraph true.

---

## Manager Classes

```
CertMateApp (main application)
  ├── FileOperations          # File I/O, backups
  ├── SettingsManager         # Load/save settings.json
  ├── AuthManager             # Token validation
  ├── CertificateManager      # Create/renew/info (server certs)
  ├── CAManager               # CA provider config, Certbot building
  ├── DNSManager              # DNS provider accounts
  ├── CacheManager            # Deployment cache
  ├── StorageManager          # Backend abstraction
  ├── ClientCertificateManager # Client cert lifecycle
  ├── PrivateCAGenerator      # Self-signed CA management
  ├── OCSPResponder           # Certificate status queries
  ├── CRLManager              # Revocation list generation
  └── AuditLogger             # Operation tracking
```

---

## Certificate Creation Flow

### Server Certificates (via Certbot + ACME)

```
1. User submits: domain, email, DNS provider, CA provider
2. Validate inputs (domain format, email, provider existence)
3. Get CA config (ACME URL, EAB credentials if the CA requires them)
4. Get DNS config (account credentials from settings)
5. Create directory: certificates/{domain}/
6. Build certbot command:
   certbot certonly --non-interactive --agree-tos
     --server {acme_url}
     --email {email}
     --{dns_plugin} --{dns_plugin}-credentials {cred_file}
     --{dns_plugin}-propagation-seconds {timeout}
     -c {eab_config_file} (if EAB is required: a 0600 file, never on the command line)
     -d {domain}
7. Create temporary DNS credentials file (600 permissions)
8. Execute certbot (30-minute timeout)
9. Resolve symlinks, copy cert files to domain root
10. Store via configured backend + create metadata.json
11. Clean up credentials file
```

### Client Certificates (via Private CA)

```
1. User submits: common_name, email, organization, cert_usage
2. Initialize or load existing CA (4096-bit RSA)
3. Generate CSR (or accept provided CSR)
4. Sign CSR with private CA
5. Store cert/key/csr files + metadata.json
6. Log in audit trail
```

---

## Storage Architecture

### Server Certificates

```
certificates/
  example.com/
    cert.pem          # Server certificate
    chain.pem         # Intermediate CA chain
    fullchain.pem     # cert + chain
    privkey.pem       # Private key (600 permissions)
    metadata.json     # Certificate metadata
```

### Client Certificates

```
data/certs/
  ca/
    ca.crt            # CA certificate
    ca.key            # CA private key (600 permissions)
    ca_metadata.json  # CA metadata
    crl.pem           # Certificate Revocation List
  client/
    api-mtls/         # Certificates by usage type
      cert-001/
        cert.crt
        cert.key
        cert.csr
        metadata.json
    vpn/
      cert-002/
        ...
```

### Storage Backends

All backends implement `CertificateStorageBackend`:

| Backend | Storage Location |
|---------|-----------------|
| **Local Filesystem** | `certificates/{domain}/` (default) |
| **Azure Key Vault** | Secrets, native Certificate objects, or both — see below |
| **AWS Secrets Manager** | AWS Secrets Manager |
| **HashiCorp Vault** | Vault KV v1/v2 |
| **Infisical** | Infisical secrets |
| **S3-compatible** | Any S3 API: MinIO/Ceph self-hosted, or Hetzner, Contabo, OVHcloud, Scaleway, Exoscale, Wasabi |

#### HashiCorp Vault — redirects

The request to Vault carries the private key and the Vault token. CertMate
follows a redirect only within the address it was configured with (same scheme,
host and port) and **refuses** one to another host, or from https to http,
before anything is sent there. It says so in the error, naming the host.

A standby node that is not forwarding requests answers with exactly such a
redirect to the active node. With request forwarding on (the default) that never
happens. If your Vault runs without it, set `vault_url` to the active node, or to
a load balancer that routes to it.

#### Azure Key Vault — storage modes

The Azure Key Vault backend can persist certificates as Secrets (the
default), as native Certificate objects, or both, controlled by
`certificate_storage.azure_keyvault.storage_mode` in `settings.json`.

| Mode | Writes Secrets | Writes Certificate object | When to use |
|---|---|---|---|
| `secrets` (default) | yes | no | Backwards-compatible behaviour. Each `cert.pem` / `chain.pem` / `fullchain.pem` / `privkey.pem` and the metadata are stored as separate Key Vault Secrets. |
| `certificate` | no | yes | Bind directly from App Service, Application Gateway, Front Door, API Management, AKS Ingress, etc. The cert + chain + private key are imported as a single PKCS12 `Certificate` object with `issuer_name="Unknown"` so Key Vault does not try to renew it. |
| `both` | yes | yes | Transitional or mixed-consumer setups. Reads still prefer the Secrets path (cheaper). |

A manual **Backfill Certificate objects** action in the Storage settings
panel (`POST /api/storage/azure-keyvault/backfill-certificates`) imports a
Certificate object for every domain that already lives in the vault as
Secrets but does not yet have one. Existing Certificate objects are
skipped. The endpoint accepts an optional `?limit=N` query parameter to
cap how many domains it processes per call; large vaults can paginate by
calling repeatedly until the response reports `0` remaining.

##### Security note — Certificate objects expose the private key via the Secrets API

When Key Vault imports a PKCS12 Certificate object, it also creates a
companion **Secret** with the same name whose value is the full PFX
(including the private key). This is by-design in Azure: it is the
documented way for VM extensions and App Service to consume the cert,
and any principal granted `Secrets/Get` on the vault can therefore
download the private key — *the Certificates `Get` permission alone is
not sufficient to extract the private key, but `Secrets/Get` is*.
Operators running CertMate in `certificate` or `both` mode should scope
`Secrets/Get` carefully and prefer Azure RBAC over vault access policies
for finer-grained control. See
[Microsoft Learn — Certificates in Key Vault](https://learn.microsoft.com/azure/key-vault/certificates/about-certificates)
for the full model.

##### Service Principal permissions

| Mode | Required permissions on the vault |
|---|---|
| `secrets` | Secrets `Get/Set/List/Delete` |
| `certificate` / `both` | Adds Certificates `Get/List/Import/Delete` and keeps Secrets `Get/List` (Key Vault exposes the imported PFX, including the private key, only via the Secret with the same name as the Certificate object). |

---

## Configuration Structure

All settings are stored in `data/settings.json`:

```json
{
  "email": "admin@example.com",
  "domains": ["example.com", "*.example.com"],
  "auto_renew": true,
  "renewal_threshold_days": 30,
  "api_bearer_token": "secure-token",
  "dns_provider": "cloudflare",
  "dns_providers": {
    "cloudflare": {
      "accounts": {
        "production": {"api_token": "token-prod"},
        "staging": {"api_token": "token-staging"}
      }
    }
  },
  "default_accounts": {
    "cloudflare": "production"
  },
  "ca_providers": {
    "letsencrypt": {
      "accounts": {
        "default": {"email": "admin@example.com"}
      }
    }
  },
  "certificate_storage": {
    "backend": "local_filesystem",
    "cert_dir": "certificates"
  },
  "default_key_type": "rsa",
  "default_key_size": 2048,
  "default_elliptic_curve": "secp256r1"
}
```

### Certificate key type/size

Three top-level keys control the public-key shape of newly issued certificates:

| Key | Values | Applies when |
|---|---|---|
| `default_key_type` | `rsa` (default) / `ecdsa` | always |
| `default_key_size` | `2048` (default) / `3072` / `4096` | `default_key_type == "rsa"` |
| `default_elliptic_curve` | `secp256r1` (default) / `secp384r1` | `default_key_type == "ecdsa"` |

A per-certificate override is supported: each entry in `domains` may carry an optional `key_type` plus either `key_size` (RSA) or `elliptic_curve` (ECDSA). When the override is present it wins; otherwise the global default applies. The defaults `rsa`/`2048` mirror the implicit certbot default that CertMate emitted before this setting existed, so upgraded installs see no change unless the operator picks something else.

Renewals always preserve the shape that was in effect at creation time: certbot persists `--key-type`, `--rsa-key-size` and `--elliptic-curve` into its own `renewal/<domain>.conf` during the first issuance, and `certbot renew --cert-name <domain>` reuses those values automatically.

---

## API Endpoints

### Server Certificates

| Method | Endpoint | Purpose |
|--------|----------|---------|
| GET | `/api/health` | Health check |
| GET | `/api/certificates` | List all certificates |
| POST | `/api/certificates/create` | Create new certificate |
| GET | `/api/certificates/{domain}` | Get certificate info |
| POST | `/api/certificates/{domain}/renew` | Renew certificate |
| GET | `/api/certificates/{domain}/download` | Download: ZIP by default; `?file=<cert.pem\|chain.pem\|fullchain.pem\|privkey.pem\|combined.pem\|cert.pfx>` for one file; `?format=json` for every PEM inline |

### Client Certificates

| Method | Endpoint | Purpose |
|--------|----------|---------|
| POST | `/api/client-certs/create` | Create certificate |
| GET | `/api/client-certs` | List with filters |
| GET | `/api/client-certs/{id}` | Get metadata |
| GET | `/api/client-certs/{id}/download/{type}` | Download cert/key/csr |
| POST | `/api/client-certs/{id}/revoke` | Revoke certificate |
| POST | `/api/client-certs/{id}/renew` | Renew certificate |
| GET | `/api/client-certs/stats` | Statistics |
| POST | `/api/client-certs/batch` | Batch CSV import |
| GET | `/api/ocsp/status/{serial}` | OCSP status |
| GET | `/api/crl/download/{format}` | Download CRL |

---

## Technology Stack

| Layer | Technologies |
|-------|-------------|
| **Backend** | Python 3.12, Flask, Flask-RESTX, APScheduler, Certbot |
| **Frontend** | HTML5, Tailwind CSS, Vanilla JavaScript, Font Awesome |
| **Cloud SDKs** | Azure SDK, boto3, hvac, infisical-python |
| **Crypto** | cryptography (OpenSSL), certbot plugins |
| **Deployment** | Docker, Docker Compose, Gunicorn, systemd |

---

## Key Limitations

1. **Certbot-only for server certs**: issued over ACME and validated by DNS-01, by HTTP-01 (no wildcards), or by a Sectigo SCM account that already authorizes the names
2. **Domain-centric server storage**: One cert per domain directory
3. **No DB**: Single JSON file for configuration
4. **Server cert key usage**: No control over keyUsage/extendedKeyUsage extensions

---

# Client Certificates Architecture

## System Overview

```

 Web UI Layer 
 (/client-certificates web dashboard) 

 

 API Layer 
 (/api/client-certs, /api/ocsp, /api/crl) 
 (REST endpoints with Flask-RESTX) 

 

 Managers Layer 
 
 ClientCertificateManager (lifecycle + metadata) 
 OCSPResponder (certificate status queries) 
 CRLManager (revocation list generation) 
 AuditLogger (operation tracking) 
 SimpleRateLimiter (request throttling) 
 

 

 Core Modules Layer 
 
 PrivateCAGenerator (CA management) 
 CSRHandler (CSR validation & creation) 
 ClientCertificateManager (cert operations) 
 OCSPResponder (status responses) 
 CRLManager (revocation lists) 
 AuditLogger (logging) 
 RateLimitConfig/SimpleRateLimiter (limiting) 
 

 

 Cryptography & Storage Layer 
 
 Cryptography Library (OpenSSL) 
 File System Storage (data/certs/) 
 Storage Backends (Azure, AWS, Vault, etc) 
 

```

---

## Core Components

### 1. PrivateCAGenerator (`modules/core/private_ca.py`)

**Purpose**: Generate and manage the self-signed Certificate Authority

**Key Features**:
- Generates 4096-bit RSA keys for CA
- 10-year validity period
- Self-signed certificates with proper extensions
- CA backup and restore functionality
- CRL signing capability

**Files Created**:
- `data/certs/ca/ca.crt` - CA certificate (PEM)
- `data/certs/ca/ca.key` - CA private key (PEM, 0600 permissions)
- `data/certs/ca/ca_metadata.json` - CA metadata
- `data/certs/ca/crl.pem` - Certificate Revocation List

**Key Methods**:
```python
initialize() # Initialize or load existing CA
sign_certificate_request() # Sign a CSR
generate_crl() # Generate CRL from revoked serials
get_crl_pem() # Get CRL in PEM format
```

---

### 2. CSRHandler (`modules/core/csr_handler.py`)

**Purpose**: Validate, parse, and create Certificate Signing Requests

**Key Features**:
- Create new CSRs with private keys (2048 or 4096-bit)
- Validate PEM-encoded CSRs
- Extract CSR information (CN, Org, Email, SAN, etc.)
- Support for Subject Alternative Names (SANs)
- Save CSR and key pairs to disk

**Key Methods**:
```python
create_csr() # Create new CSR with private key
validate_csr_pem() # Validate and load CSR from PEM
get_csr_info() # Extract information from CSR
save_csr_and_key() # Save CSR and key to files
```

---

### 3. ClientCertificateManager (`modules/core/client_certificates.py`)

**Purpose**: Complete lifecycle management of client certificates

**Key Features**:
- Create certificates (with CA-signed or CSR)
- List/filter certificates (by usage, status, search)
- Revoke certificates with audit trail
- Renew certificates (same CN, new serial)
- Auto-renewal scheduling
- Metadata storage (JSON per certificate)
- Support for 30k+ concurrent certificates

**Storage Structure**:
```
data/certs/client/
 api-mtls/ # Certificates for API mTLS
 cert-001/
 cert.crt
 cert.key
 cert.csr
 metadata.json
 vpn/ # Certificates for VPN
 cert-002/
 ...
 other/ # Other usage types
 ...
```

**Metadata Structure** (JSON):
```json
{
 "type": "client_certificate",
 "identifier": "cert-001",
 "common_name": "user@example.com",
 "email": "user@example.com",
 "organization": "ACME Corp",
 "organizational_unit": "Engineering",
 "country": "US",
 "state": "California",
 "locality": "San Francisco",
 "serial_number": "12345678901234567890",
 "key_usage": ["digitalSignature", "keyEncipherment"],
 "extended_key_usage": ["clientAuth"],
 "created_at": "2024-10-30T18:00:00Z",
 "expires_at": "2025-10-30T18:00:00Z",
 "cert_usage": "api-mtls",
 "notes": "Production certificate",
 "revocation": {
 "revoked": false,
 "revoked_at": null,
 "reason_revoked": null
 },
 "renewal": {
 "renewal_enabled": true,
 "renewal_threshold_days": 30,
 "last_renewed_at": null
 }
}
```

**Key Methods**:
```python
create_client_certificate() # Create new certificate
list_client_certificates() # List with optional filters
get_certificate_metadata() # Get cert metadata
get_certificate_file() # Get cert/key/csr file
revoke_certificate() # Revoke with reason
renew_certificate() # Renew certificate
check_renewals() # Auto-renewal check
get_statistics() # Get usage statistics
```

---

### 4. OCSPResponder (`modules/core/ocsp_crl.py`)

**Purpose**: Provide Online Certificate Status Protocol (OCSP) responses

**Key Features**:
- Query certificate status (good/revoked/unknown)
- Generate OCSP responses
- Real-time status lookups
- Support for multiple status types

**Statuses**:
- `good` - Certificate is valid
- `revoked` - Certificate has been revoked
- `unknown` - Certificate not found

**Key Methods**:
```python
get_cert_status() # Get certificate status
generate_ocsp_response() # Generate OCSP response
```

**Response Format**:
```json
{
 "response_status": "successful",
 "certificate_status": "good|revoked|unknown",
 "certificate_serial": 12345678,
 "this_update": "2024-10-30T18:00:00Z",
 "next_update": null,
 "responder_name": "CertMate OCSP Responder",
 "revocation_time": null,
 "revocation_reason": null
}
```

---

### 5. CRLManager (`modules/core/ocsp_crl.py`)

**Purpose**: Generate and distribute Certificate Revocation Lists

**Key Features**:
- Generate CRL with all revoked certificates
- Distribute in PEM and DER formats
- Store CRL metadata and info
- Automatic CRL updates

**Key Methods**:
```python
get_revoked_serials() # Get revoked certificate serials
update_crl() # Generate/update CRL
get_crl_pem() # Get CRL in PEM format
get_crl_der() # Get CRL in DER format
get_crl_info() # Get CRL metadata
```

---

### 6. AuditLogger (`modules/core/audit.py`)

**Purpose**: Track all certificate operations for compliance and debugging

**Key Features**:
- JSON format logging
- Persistent audit file
- Track operations, users, IP addresses
- Query entries by resource or time

**Log Format**:
```json
{
 "timestamp": "2024-10-30T18:00:00Z",
 "operation": "create|revoke|renew|download|batch_import",
 "resource_type": "certificate|endpoint",
 "resource_id": "cert-001",
 "status": "success|skipped|failure|denied",
 "user": "admin@example.com",
 "ip_address": "192.168.1.1",
 "details": {},
 "error": null
}
```

**Log File**: `logs/audit/certificate_audit.log`

**Key Methods**:
```python
log_certificate_created() # Log cert creation
log_certificate_revoked() # Log revocation
log_certificate_renewed() # Log renewal
log_certificate_downloaded() # Log downloads
log_batch_operation() # Log batch operations
log_api_request() # Log API requests
get_recent_entries() # Get latest audit entries
```

---

### 7. Rate Limiting (`modules/core/rate_limit.py`)

**Purpose**: Protect API from abuse with request rate limiting

**Configuration**:
- Default: 100 req/min
- Certificate creation: 30 req/min (expensive)
- Batch operations: 10 req/min (very expensive)
- OCSP status: 200 req/min (cheap)
- CRL download: 60 req/min

**Key Classes**:
```python
RateLimitConfig # Configuration holder
SimpleRateLimiter # In-memory limiter
rate_limit_decorator # Flask endpoint decorator
```

**Response on Rate Limit**:
```json
{
 "error": "Rate limit exceeded",
 "message": "Too many requests. Please try again later.",
 "retry_after": 60
}
```

HTTP Status: `429 Too Many Requests`

---

## Data Flow

### Certificate Creation Flow

```
User/API Request
 ↓
ClientCertificateManager.create_client_certificate()
 Generate CSR (or accept provided CSR)
 Sign CSR with private CA
 Create metadata.json
 Store cert/key/csr files
 Log in audit trail
 Return cert data
 ↓
Response to User
```

### Certificate Revocation Flow

```
User/API Request (revoke endpoint)
 ↓
ClientCertificateManager.revoke_certificate()
 Load certificate metadata
 Update revocation status
 Save updated metadata
 Log in audit trail
 Trigger CRL update
 Return success
 ↓
Response to User
```

### OCSP Query Flow

```
Client OCSP Request (serial number)
 ↓
OCSPResponder.get_cert_status()
 Search certificate by serial
 Check revocation status
 Return status (good/revoked/unknown)
 ↓
OCSPResponder.generate_ocsp_response()
 Format OCSP response
 Add timestamps
 Return response
 ↓
Response to Client
```

---

## Storage Architecture

### Directory Structure

```
data/certs/
 ca/ # Certificate Authority
 ca.crt # CA certificate (public)
 ca.key # CA private key (0600)
 ca_metadata.json # CA metadata
 crl.pem # Certificate Revocation List

 client/ # Client certificates
 api-mtls/ # API mTLS certificates
 cert-001/
 cert.crt
 cert.key
 cert.csr
 metadata.json
 ...
 vpn/ # VPN certificates
 ...
 other/ # Other usage types
 ...

 crl/ # CRL storage
 (generated CRLs)
```

### Metadata Files

Each certificate has a `metadata.json` file containing:
- Certificate identification (CN, serial, fingerprint)
- Subject information (Org, email, location)
- Validity dates
- Revocation status and history
- Renewal configuration
- Custom notes

---

## Security Model

### Key Protection

- **File Permissions**: 0600 (read/write for owner only)
- **Key Format**: PEM with OpenSSL Traditional format
- **No Key Encryption**: private keys are written unencrypted, protected by the file permissions above; a remote storage backend holds its copy under whatever encryption at rest that service applies

### Certificate Signing

- **Signature Algorithm**: SHA256withRSA
- **Key Size**: 4096-bit RSA for CA, 2048/4096-bit for clients
- **Validity**: Configurable (default 1 year for client certs)

### Access Control

- **Authentication**: Bearer token on all API endpoints
- **Authorization**: Token-based (can be extended with roles)
- **Rate Limiting**: Per-endpoint protection

### Audit Trail

- All operations logged with timestamp
- User and IP address tracking
- Immutable audit log file
- Query-able for compliance

---

## Scalability

### Certificate Storage

- **Linear Scalability**: Directory-based storage
- **Capacity**: Tested with 30k+ certificates
- **Performance**: Efficient O(n) directory scans

### API Performance

- **Rate Limiting**: Prevents resource exhaustion
- **Single instance**: one gunicorn worker runs the API and the renewal scheduler; see [Availability and failover](#availability-and-failover)
- **Batch Operations**: up to 100 rows per request (the API rejects more with a 400)

### Auto-Renewal

- **Scheduled**: Daily, in UTC: server certificates between 02:00 and 03:00 (02:00 with up to an hour of random delay), client certificates between 03:00 and 04:00
- **When**: 30 days before expiry by default (`renewal_threshold_days`), with a third of its lifetime left for a certificate that lives under 60 days (half under 10 days), or where the CA's renewal window (ARI) puts it; see [the guide](./guide.md#when-a-certificate-renews)
- **Graceful**: Continues on errors, logs for review

---

## Deployment Considerations

### Minimum Requirements

- Python 3.12
- 100MB disk space for CA and initial certificates
- 50MB for audit logs per 1M operations
- Low memory footprint

### Production Recommendations

- Use a storage backend (Azure, AWS, Vault, Infisical, S3-compatible) so certificate material survives the node
- Enable audit logging for compliance
- Configure rate limiting based on load
- Regular CRL updates (daily or on revocation)
- Back up CA keys and metadata with a disaster-recovery archive (`include_secrets=true` + `CERTMATE_BACKUP_PASSPHRASE`); the default share-safe backup deliberately leaves the CA key out
- Monitor audit logs for suspicious activity

### Availability and failover

**CertMate does not run multiple instances.** The renewal scheduler
(APScheduler) runs inside the web process and gunicorn runs a single worker on
purpose, so a second replica is a second scheduler issuing and renewing against
the same certificate store: duplicate ACME orders, and the CA's
duplicate-certificate rate limit. The Helm chart fails at template time if
`replicaCount` is anything but `1`.


What availability looks like instead — **active/standby**:

1. Put `DATA_DIR` on storage that can be reattached (a network volume, or a
   replicated filesystem). This is the state that matters: settings, the audit
   chain, the private CA, and the certificates themselves.
2. Configure a [storage backend](#storage-backends) (Azure Key Vault, AWS
   Secrets Manager, Vault, Infisical, S3-compatible) so certificate material also lives
   somewhere independent of the node.
3. Run **one** instance. On failure, start a replacement against the same data
   and point the ingress at it. A missed renewal window is not urgent for a
   90-day certificate — renewal begins 30 days before expiry, so a failover has
   weeks of slack. It is for short-lived ones: a 160-hour certificate renews
   with about 80 hours left, so a failover has days, not weeks.
4. Keep [disaster-recovery backups](./guide.md) with
   `CERTMATE_BACKUP_PASSPHRASE` set, so a rebuild from scratch is possible when
   the volume itself is lost.

The consumers of certificates are what should be highly available. CertMate
issues and distributes; it is not in the request path of the services it issues
for, and it being down for an hour does not take anything else down with it.

---

## Integration Points

### With CertMate Main System

- Uses existing CertMate storage backends
- Integrated in app.py managers
- Part of Flask-RESTX API structure
- Scheduled with APScheduler

### External Systems

- Can export certificates via API
- Can query status via OCSP
- Can retrieve CRL for validation
- Sends [webhook notifications](./webhooks.md) on certificate events and runs [deploy hooks](./deploy-hooks.md)

---

## Future Extensibility

### Planned Enhancements

1. **CA Password Protection** - Encrypt CA keys with password
2. **Hardware Tokens** - PKCS#11 support for HSMs

### Extension Points

1. **Storage Backends** - Already supports multiple backends
2. **Audit Sinks** - Can send audit logs to external systems
3. **API Middleware** - Add custom authentication/authorization
4. **Notification System** - Integrate with alerting systems

---

## Monitoring & Observability

### Key Metrics

- Certificate counts (total, active, revoked, expiring soon)
- API endpoint performance
- Rate limit violations
- Audit log volume
- Auto-renewal success/failure rate

### Health Checks

- CA availability
- Audit logger functionality
- Rate limiter responsiveness
- CRL generation status

---

<div align="center">

[← Back to Documentation](./README.md) • [Quick Start →](./guide.md) • [API Reference →](./api.md)

</div>
