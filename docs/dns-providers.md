# DNS Providers

CertMate supports a wide range of DNS providers for Let's Encrypt DNS-01 challenges through individual certbot plugins. The full list is in the table below.

---

## Supported Providers

| Provider | Plugin | Credentials Required | Category | Availability |
|----------|--------|---------------------|----------|---|
| **Cloudflare** | `certbot-dns-cloudflare` | API Token | Major Cloud | **Stable** |
| **AWS Route53** | `certbot-dns-route53` | Access keys or AWS credential chain / IAM role | Major Cloud | **Stable** |
| **Azure DNS** | CertMate's own hook (`azure-mgmt-dns`) | Service Principal | Major Cloud | **Stable** |
| **Google Cloud DNS** | `certbot-dns-google` | Service Account JSON | Major Cloud | **Stable** |
| **PowerDNS** | CertMate's own hook (PowerDNS API) | API URL, API Key | Enterprise | **Stable** |
| **EfficientIP SOLIDserver** | custom REST API script | Host, API Credentials | Enterprise | **Stable** |
| **DNS Made Easy** | `certbot-dns-dnsmadeeasy` | API Key, Secret Key | Enterprise | **Stable** |
| **NS1** | `certbot-dns-nsone` | API Key | Enterprise | **Stable** |
| **DigitalOcean** | `certbot-dns-digitalocean` | API Token | Cloud | **Stable** |
| **Linode** (Akamai Connected Cloud) | `certbot-dns-linode` | API Key | Cloud | **Stable** |
| **Akamai Edge DNS** | `certbot-plugin-edgedns` | EdgeGrid `.edgerc` (client_token, client_secret, access_token, host) | Enterprise | **Stable** |
| **Vultr** | `certbot-dns-vultr` | API Key | Cloud | **Stable** |
| **Hetzner (legacy DNS)** | `certbot-dns-hetzner` | API Token | Cloud | **Stable** |
| **Hetzner Cloud** | `certbot-dns-hetzner-cloud` | API Token | Cloud | **Stable** |
| **Gandi** | `certbot-dns-gandi` | API Token | Registrar | **Stable** |
| **Namecheap** | `certbot-dns-namecheap` | Username, API Key | Registrar | **Unavailable** |
| **Porkbun** | `certbot-dns-porkbun` | API Key, Secret Key | Registrar | **Stable** |
| **GoDaddy** | `certbot-dns-godaddy` | API Key, Secret | Registrar | **Stable** |
| **OVH** | `certbot-dns-ovh` | API Credentials | Regional | **Stable** |
| **Infomaniak** | `certbot-dns-infomaniak` | API Token | Regional | **Stable** |
| **ArvanCloud** | `certbot-dns-arvancloud` | API Key | Regional | **Stable** |
| **RFC2136** | `certbot-dns-rfc2136` | Nameserver, TSIG Key | Standard Protocol | **Stable** |
| **ACME-DNS** | _built-in_ (no plugin) | API URL, Username, Password, Subdomain | Specialized | **Stable** |
| **Hurricane Electric** | `certbot-dns-he-ddns` | Username, Password | Free DNS | **Extended image** |
| **Dynu** | `certbot-dns-dynudns` | API Token | Dynamic DNS | **Extended image** |
| **DuckDNS** | `certbot-dns-duckdns` | Account Token | Free DDNS (no domain required) | **Stable** |
| **deSEC** | `certbot-dns-desec` | API Token | Free, EU (DE), DNSSEC — delegate NS to `ns1.desec.io` / `ns2.desec.org` | **Stable** |
| **Scaleway** | `certbot-dns-scaleway` | API Secret Key | EU (FR) sovereign cloud — community plugin (alpha), in no image: see [Availability](#availability) | **Separate install** |
| **Custom Script** | none (certbot core `--manual`) | Auth hook script path (+ optional cleanup hook) | Bring your own | **Stable** |

### Availability

The last column says whether the Docker image can use the provider as it is:

| Value | Meaning |
| --- | --- |
| **Stable** | The plugin is pinned in `requirements.txt`, so it is in the default image. |
| **Extended image** | Pinned in `requirements-extended.txt`. Build with `--build-arg EXTRA_REQUIREMENTS=requirements-extended.txt`. |
| **Separate install** | In no image. Build a derived image that installs it (below). |
| **Unavailable** | No usable plugin exists for the supported stack. CertMate can be configured for it, but issuance fails. |

`Namecheap` is the unavailable one: the only release of `certbot-dns-namecheap` on PyPI is 1.0.0, an alpha for Python 2.7-3.8 that does not work with certbot 2 on Python 3.12. Use ACME-DNS or the custom script for Namecheap domains.

`Scaleway` is an alpha (0.0.7, which declares Python 2.7 support).

The image has no pip, so a plugin installed separately goes into a derived image, which puts pip back for its own build only:

```dockerfile
FROM fabriziosalmi/certmate:latest
USER root
RUN /opt/venv/bin/python -m ensurepip && \
    /opt/venv/bin/python -m pip install --no-cache-dir certbot-dns-scaleway==0.0.7 && \
    /opt/venv/bin/python -m pip uninstall -y pip
USER certmate
```

`certbot plugins` inside that image then lists `dns-scaleway`.

Every provider can hold several accounts, selected per certificate; see [Multi-Account Support](#multi-account-support).

---

## Configuration

### Via Web Interface

1. Navigate to **Settings**
2. Select your DNS provider from the dropdown
3. Fill in the required credentials
4. Save settings

### Via API

```bash
curl -X POST http://localhost:8000/api/settings \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "dns_provider": "cloudflare",
    "dns_providers": {
      "cloudflare": {
        "api_token": "your_cloudflare_token"
      }
    }
  }'
```

---

## Provider Setup Examples

### Cloudflare

```json
{
  "dns_provider": "cloudflare",
  "dns_providers": {
    "cloudflare": {
      "api_token": "your_cloudflare_api_token"
    }
  }
}
```

### AWS Route53

Existing accounts continue to use access keys by default. To use the AWS
credential chain (an EC2/ECS task role, EKS Pod Identity or IRSA), select
**AWS credentials / IAM role (no keys)** in Settings → DNS Providers, or set
`auth_mode` to `iam_role` on the Route53 DNS account:

```json
{"dns_providers": {"route53": {"accounts": {"default": {
  "auth_mode": "iam_role", "region": "eu-west-3"
}}}}}
```

Optionally set `assume_role_arn` to assume another role with Route53 DNS
permissions. This works with either the AWS credential chain or stored access
keys as the source identity; that identity needs `sts:AssumeRole`, and the
destination role must trust it. CertMate passes temporary STS credentials to
Certbot for each issuance or renewal. DNS alias mode uses the same identity.
In IAM mode, anyone allowed to edit DNS settings can make CertMate use the host's
AWS identity and its Route53 permissions.
No `auth_mode` means the existing access-key behavior remains in effect.

```json
{
  "dns_provider": "route53",
  "dns_providers": {
    "route53": {
      "access_key_id": "AKIAIOSFODNN7EXAMPLE",
      "secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      "region": "us-east-1"
    }
  }
}
```

### Azure DNS

```json
{
  "dns_provider": "azure",
  "dns_providers": {
    "azure": {
      "subscription_id": "your_subscription_id",
      "resource_group": "your_resource_group",
      "tenant_id": "your_tenant_id",
      "client_id": "your_client_id",
      "client_secret": "your_client_secret"
    }
  }
}
```

Azure DNS is not answered by a certbot plugin: CertMate writes the challenge record itself with the Azure SDK, using the same service principal. The principal needs permission to read and write TXT records in the zone (the `DNS Zone Contributor` role on the resource group covers it). Certificates issued earlier through `certbot-dns-azure` move to this at their next renewal, and there is nothing to change. The wait before validation is the provider's propagation setting (180 seconds by default).

### Google Cloud DNS

```json
{
  "dns_provider": "google",
  "dns_providers": {
    "google": {
      "project_id": "your_project_id",
      "service_account_key": "{ ... service account JSON ... }"
    }
  }
}
```

### PowerDNS

```json
{
  "dns_provider": "powerdns",
  "dns_providers": {
    "powerdns": {
      "api_url": "https://your-powerdns-server:8081",
      "api_key": "your_powerdns_api_key"
    }
  }
}
```

### EfficientIP SOLIDserver

```json
{
  "dns_provider": "solidserver",
  "dns_providers": {
    "solidserver": {
      "host": "your-solidserver.example.com",
      "username": "user",
      "password": "password",
      "dns_name": "dns_name",
      "dnsview_name": "optional",
      "propagation_seconds": 120
    }
  }
}
```

### Vultr

```json
{
  "dns_provider": "vultr",
  "dns_providers": {
    "vultr": {
      "api_key": "your_vultr_api_key"
    }
  }
}
```

### DNS Made Easy

```json
{
  "dns_provider": "dnsmadeeasy",
  "dns_providers": {
    "dnsmadeeasy": {
      "api_key": "your_api_key",
      "secret_key": "your_secret_key"
    }
  }
}
```

### NS1

```json
{
  "dns_provider": "nsone",
  "dns_providers": {
    "nsone": {
      "api_key": "your_nsone_api_key"
    }
  }
}
```

### RFC2136

For BIND or other RFC2136-compatible DNS servers (including **Technitium DNS Server**):

```json
{
  "dns_provider": "rfc2136",
  "dns_providers": {
    "rfc2136": {
      "nameserver": "ns.example.com",
      "tsig_key": "mykey",
      "tsig_secret": "base64-encoded-secret",
      "tsig_algorithm": "HMAC-SHA512"
    }
  }
}
```

> **Technitium DNS**: Enable Dynamic Updates in Zone Options, create a TSIG Key (e.g., `certmate-key` with HMAC-SHA512), then use the generated secret in the configuration above.

### Hetzner (legacy DNS API)

> **Deprecation notice:** Hetzner announced the shutdown of its DNS console API for May 2025. New users should use the **Hetzner Cloud** provider below, and existing `hetzner` configurations should migrate to `hetzner-cloud`. See [Hetzner status page](https://status.hetzner.com/incident/c2146c42-6dd2-4454-916a-19f07e0e5a44) for details.

```json
{
  "dns_provider": "hetzner",
  "dns_providers": {
    "hetzner": {
      "api_token": "your_hetzner_dns_api_token"
    }
  }
}
```

### Hetzner Cloud

Uses the new [Hetzner Cloud API](https://docs.hetzner.cloud/reference/cloud) which replaces the deprecated Hetzner DNS console. This is the recommended provider for all Hetzner users.

```json
{
  "dns_provider": "hetzner-cloud",
  "dns_providers": {
    "hetzner-cloud": {
      "api_token": "your_hetzner_cloud_api_token"
    }
  }
}
```

> Generate a Hetzner Cloud API token from the [Hetzner Cloud Console](https://console.hetzner.cloud/) under your project's API tokens section. The token needs DNS read/write permissions.

### Infomaniak

```json
{
  "dns_provider": "infomaniak",
  "dns_providers": {
    "infomaniak": {
      "api_token": "your_infomaniak_api_token"
    }
  }
}
```

> Get the API token from Infomaniak Manager (API section with "Domain" scope).

### Porkbun

```json
{
  "dns_provider": "porkbun",
  "dns_providers": {
    "porkbun": {
      "api_key": "your_porkbun_api_key",
      "secret_key": "your_porkbun_secret_key"
    }
  }
}
```

### GoDaddy

```json
{
  "dns_provider": "godaddy",
  "dns_providers": {
    "godaddy": {
      "api_key": "your_godaddy_api_key",
      "secret": "your_godaddy_secret"
    }
  }
}
```

### OVH

```json
{
  "dns_provider": "ovh",
  "dns_providers": {
    "ovh": {
      "endpoint": "ovh-eu",
      "application_key": "your_app_key",
      "application_secret": "your_app_secret",
      "consumer_key": "your_consumer_key"
    }
  }
}
```

### Hurricane Electric

```json
{
  "dns_provider": "he-ddns",
  "dns_providers": {
    "he-ddns": {
      "username": "your_he_username",
      "password": "your_he_password"
    }
  }
}
```

### Dynu

```json
{
  "dns_provider": "dynudns",
  "dns_providers": {
    "dynudns": {
      "token": "your_dynu_api_token"
    }
  }
}
```

### ArvanCloud

```json
{
  "dns_provider": "arvancloud",
  "dns_providers": {
    "arvancloud": {
      "api_key": "your_arvancloud_api_key"
    }
  }
}
```

### ACME-DNS

```json
{
  "dns_provider": "acme-dns",
  "dns_providers": {
    "acme-dns": {
      "api_url": "https://auth.acme-dns.io",
      "username": "your_acme_username",
      "password": "your_acme_password",
      "subdomain": "your_subdomain"
    }
  }
}
```

### DuckDNS (no domain required)

DuckDNS hands out free `<name>.duckdns.org` subdomains — the simplest way
to obtain a publicly-trusted certificate when you don't own a domain.
Typical use cases: homelabs, self-hosted services, IoT devices, internal
dashboards previously stuck on self-signed certs.

1. Sign in at <https://www.duckdns.org/> (Google / GitHub / Twitter / Reddit SSO).
2. Pick a subdomain (e.g. `mybox` → `mybox.duckdns.org`).
3. Copy the account token displayed at the top of the page.

```json
{
  "dns_provider": "duckdns",
  "domains": ["mybox.duckdns.org"],
  "dns_providers": {
    "duckdns": {
      "api_token": "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
    }
  }
}
```

Wildcards such as `*.mybox.duckdns.org` are supported via the same token.
Because DuckDNS only stores one TXT record per domain at a time, a single
certbot run per DuckDNS subdomain is required — SAN certificates that span
multiple DuckDNS subdomains are not supported.

### Custom Script (bring your own provider)

For DNS providers without a certbot plugin — Oracle Cloud (OCI), Total Uptime,
Netriplex, in-house DNS, appliance APIs — point CertMate at your own scripts
and it drives them through certbot's core `--manual` mode. No plugin
installation required.

**[Custom DNS Script](custom-dns-script.md)** is the full guide: the path rules
and why they are strict, the exact environment your script is called with, the
wildcard-plus-apex case, what renewal uses, and a worked example.

```json
{
  "dns_provider": "custom-script",
  "dns_providers": {
    "custom-script": {
      "auth_hook": "/usr/local/bin/certmate-dns-auth.sh",
      "cleanup_hook": "/usr/local/bin/certmate-dns-cleanup.sh"
    }
  }
}
```

certbot invokes the auth hook once per validation challenge with the standard
[manual-hook environment](https://eff-certbot.readthedocs.io/en/stable/using.html#hooks):
`CERTBOT_DOMAIN` (the domain being validated) and `CERTBOT_VALIDATION`
(the TXT value). The script must create the
`_acme-challenge.$CERTBOT_DOMAIN` TXT record **and wait until it has
propagated** — certbot validates immediately after the hook returns.
The optional cleanup hook runs after validation to remove the record.

Worked example for OCI DNS (covers [#285](https://github.com/fabriziosalmi/certmate/issues/285)). Note that a certificate covering both `example.com` and `*.example.com` produces TWO validation challenges on the same `_acme-challenge.example.com` name, and certbot runs all auth hooks before validating — so the hook must APPEND to the TXT rrset, never replace it (a plain `rrset update` would wipe the first token with the second):

This example calls the `oci` CLI, which the stock CertMate image does **not**
ship — the runtime stage installs `bash`, `curl` and `tini` and nothing else.
Provide it yourself: add a layer on top of the image, or bind-mount the
binary and its config into the container. The hook runs inside CertMate, so
the CLI has to be on CertMate's PATH, not on the host's.

```bash
#!/bin/sh
# /usr/local/bin/certmate-dns-auth.sh
set -eu
ZONE="example.com"
NAME="_acme-challenge.${CERTBOT_DOMAIN}"
# Merge the new validation token with any records already on the name
# (apex + wildcard certs place two TXT values on the same name).
EXISTING=$(oci dns record rrset get --zone-name-or-id "$ZONE" \
  --domain "$NAME" --rtype TXT \
  --query 'data.items[].rdata' --raw-output 2>/dev/null || echo '[]')
ITEMS=$(printf '%s' "$EXISTING" | python3 -c "
import json, os, sys
name = os.environ['NAME']
rdata = [r.strip('\"') for r in json.load(sys.stdin)]
rdata.append(os.environ['CERTBOT_VALIDATION'])
print(json.dumps([
    {'domain': name, 'rdata': v, 'rtype': 'TXT', 'ttl': 60} for v in rdata
]))
")
NAME="$NAME" oci dns record rrset update --force \
  --zone-name-or-id "$ZONE" \
  --domain "$NAME" \
  --rtype TXT \
  --items "$ITEMS"
sleep "${CERTMATE_DNS_PROPAGATION_SECONDS:-60}"
```

Requirements and trust model:

- Paths must be **absolute**, the files must exist, be **executable**,
  must not be world- **or group-** writable (`chmod 755` or stricter), and
  must not contain whitespace or shell metacharacters (certbot executes
  hooks through the shell). A `chmod 775` hook — an ordinary mode for a
  script owned by a deploy group — is refused: anyone in that group could
  rewrite what CertMate is about to execute. Validated at issuance and by
  the test-provider API endpoint
  (`POST /api/web/certificates/test-provider`)
- Scripts run with CertMate's privileges — same trust model as deploy
  hooks: only admins can configure them, treat them as part of your
  deployment
- The per-provider `dns_propagation_seconds` setting is exported to the
  scripts as `CERTMATE_DNS_PROPAGATION_SECONDS` (an account-level
  `propagation_seconds` field overrides it)
- Renewals use the hook paths configured now, as issuance does: move a
  script, update its path in Settings, and the next renewal uses it
- Wildcard certificates work (the hook receives each validation record)

---

## Creating Certificates

### Using Default Provider

```bash
curl -X POST http://localhost:8000/api/certificates/create \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com"}'
```

### Using a Specific Provider

```bash
curl -X POST http://localhost:8000/api/certificates/create \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "domain": "example.com",
    "dns_provider": "vultr"
  }'
```

### Using a Specific Account

```bash
curl -X POST http://localhost:8000/api/certificates/create \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "domain": "example.com",
    "dns_provider": "cloudflare",
    "account_id": "production"
  }'
```

---

## Multi-Account Support

CertMate supports multiple accounts per DNS provider for enterprise environments.

### Use Cases

- **Environment separation**: Production, staging, and DR accounts
- **Multi-region**: Different accounts for US, EU, APAC domains
- **Permission isolation**: Admin vs. limited vs. CI/CD accounts

### Adding Multiple Accounts

```bash
# Add production account
curl -X POST http://localhost:8000/api/dns/cloudflare/accounts \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "account_id": "production",
    "config": {
      "name": "Production Environment",
      "description": "Main production Cloudflare account",
      "api_token": "cloudflare_production_token"
    }
  }'

# Add staging account
curl -X POST http://localhost:8000/api/dns/cloudflare/accounts \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "account_id": "staging",
    "config": {
      "name": "Staging Environment",
      "description": "Development and testing account",
      "api_token": "cloudflare_staging_token"
    }
  }'

# Set production as default (there is no separate endpoint:
# "set_as_default" travels with the account payload)
curl -X PUT http://localhost:8000/api/dns/cloudflare/accounts/production \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"set_as_default": true}'
```

### Managing Accounts

```bash
# List all accounts for a provider
curl -X GET http://localhost:8000/api/dns/cloudflare/accounts \
  -H "Authorization: Bearer YOUR_API_TOKEN"

# Update an account: the fields go at the top level of the body, not inside
# "config" as on a create. A field left out keeps its value.
curl -X PUT http://localhost:8000/api/dns/cloudflare/accounts/staging \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Staging & Testing",
    "api_token": "new_staging_token"
  }'

# Delete an account
curl -X DELETE http://localhost:8000/api/dns/cloudflare/accounts/old-account \
  -H "Authorization: Bearer YOUR_API_TOKEN"
```

### Multi-Account Configuration Structure

```json
{
  "dns_provider": "cloudflare",
  "default_accounts": {
    "cloudflare": "production",
    "route53": "main-aws"
  },
  "dns_providers": {
    "cloudflare": {
      "production": {
        "name": "Production Environment",
        "api_token": "***masked***"
      },
      "staging": {
        "name": "Staging Environment",
        "api_token": "***masked***"
      }
    },
    "route53": {
      "main-aws": {
        "name": "Main AWS Account",
        "access_key_id": "***masked***",
        "secret_access_key": "***masked***",
        "region": "us-east-1"
      }
    }
  }
}
```

### Backward Compatibility

Existing single-account configurations are automatically migrated to multi-account format on first use. No downtime or manual migration required.

The same load also does three things once, each logged:

- An empty account `default` that an earlier version made for a provider with no credentials ("Migrated from single-account configuration") is removed.
- A credential saved beside a provider's `accounts` (the Settings page's single token field used to put it there) is moved into the account `default`, which is where issuance reads it. An account `default` that already has a credential of its own is never overwritten: the flat credential is then left where it is and a warning names the provider.
- An account `default` written with its credentials only (the setup wizard does this) gets the name `Default <Provider> Account` and becomes the provider's default when it has none.

The DNS providers stay in Settings > DNS when HTTP-01 is the default challenge: a certificate can choose DNS-01 whatever the default, and a wildcard has to.

---

## Multi-Master DNS & Domain Alias (CNAME Delegation)

When your domain is managed by multiple DNS providers simultaneously (multi-master setup), use standard **CNAME delegation** to centralize ACME DNS validation on a single provider.

### The Problem

With multi-master DNS (e.g., deSEC + gcore), you can only configure one DNS provider per certificate request, but ACME validation requires creating `_acme-challenge` TXT records.

### The Solution

DNS alias validation works via CNAME delegation. Let's Encrypt follows CNAME chains during DNS-01 validation; CertMate writes the required TXT record on the delegated validation name.

1. **Create a validation domain** on a supported first-class provider (e.g., `validation.example.org` on Cloudflare, PowerDNS, Route53, or ACME-DNS)
2. **Add CNAME records** in all your DNS providers pointing to the validation domain:
   ```dns
   _acme-challenge.example.com. 300 IN CNAME _acme-challenge.validation.example.org.
   ```
3. **Request the certificate**, specifying the provider that manages the validation domain:
   ```bash
   curl -X POST http://localhost:8000/api/certificates/create \
     -H "Authorization: Bearer YOUR_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{
       "domain": "example.com",
       "dns_provider": "cloudflare",
       "domain_alias": "validation.example.org"
     }'
   ```

   When `domain_alias` is set with a supported provider, CertMate uses a certbot manual DNS hook to create the TXT record at `_acme-challenge.validation.example.org`. The CNAME ensures Let's Encrypt finds that TXT value when querying `_acme-challenge.example.com`.

### Benefits

- Works regardless of which DNS provider serves the query
- No synchronization needed between providers
- Works with providers not natively supported by CertMate (deSEC, gcore)
- DNS API credentials are limited to the validation domain only
- Implemented for CertMate's first-class DNS providers; generic fallback providers are rejected until dedicated alias adapters exist

### Provider Examples

Cloudflare, PowerDNS, and Route53 all use the same request shape:

```json
{
  "domain": "example.com",
  "dns_provider": "route53",
  "domain_alias": "validation.example.org"
}
```

For **Route53**, CertMate finds the hosted zone of the alias with a live SOA lookup, so a validation zone delegated below a registered domain, such as `acme-val.example.com` next to `example.com` in the same AWS account, is the zone that receives the TXT record. Where the CertMate host does not see that zone in DNS (split-horizon DNS), or the account also holds a private hosted zone of the same name, set `hosted_zone_id` on the Route53 DNS account to the ID of the hosted zone that holds the alias, for example `Z0123456789ABCDEFGHIJ`. CertMate then writes to that zone and runs no zone lookup; the account needs `route53:GetHostedZone` on it. The field is read in DNS alias mode only: normal issuance with `certbot-dns-route53` picks the most specific public hosted zone by itself.

For ACME-DNS, `domain_alias` must exactly match the configured ACME-DNS `subdomain`/fulldomain. CertMate updates that ACME-DNS record directly and does not attempt cleanup because ACME-DNS stores the latest validation value.

For **RFC2136** (BIND, Technitium, and other dynamic-update servers), `domain_alias` writes the `_acme-challenge.<alias>` TXT into the alias zone with a TSIG-signed dynamic update, using the same `nameserver` / `tsig_key` / `tsig_secret` (and optional `tsig_algorithm`, default HMAC-SHA512) as normal issuance. CertMate discovers the owning zone from the server's SOA, so one TSIG key can serve several zones — including externally-managed domains whose owners only added the delegating CNAME:

```json
{
  "domain": "external.example.com",
  "dns_provider": "rfc2136",
  "domain_alias": "internal.example.net"
}
```

### Wildcard Certificates with Domain Alias

```bash
curl -X POST http://localhost:8000/api/certificates/create \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "domain": "*.example.com",
    "dns_provider": "cloudflare",
    "domain_alias": "validation.example.org"
  }'
```

Ensure the CNAME is in place before requesting the certificate:

```dns
_acme-challenge.example.com. 300 IN CNAME _acme-challenge.validation.example.org.
```

### Troubleshooting Domain Alias

```bash
# Verify CNAME propagation
dig @8.8.8.8 _acme-challenge.example.com CNAME +short
# Expected: _acme-challenge.validation.example.org.

# After requesting a certificate, verify the TXT record on the validation domain
dig _acme-challenge.validation.example.org TXT +short
# Expected: a base64-encoded ACME challenge token
```

---

## Environment Variables

Set DNS provider credentials via environment variables for CI/CD workflows:

```bash
# Cloudflare
CLOUDFLARE_API_TOKEN=your_token

# AWS Route53
AWS_ACCESS_KEY_ID=your_access_key
AWS_SECRET_ACCESS_KEY=your_secret_key
AWS_DEFAULT_REGION=us-east-1

# Azure
AZURE_SUBSCRIPTION_ID=your_subscription_id
AZURE_RESOURCE_GROUP=your_resource_group
AZURE_TENANT_ID=your_tenant_id
AZURE_CLIENT_ID=your_client_id
AZURE_CLIENT_SECRET=your_client_secret

# Google Cloud
GOOGLE_PROJECT_ID=your_project_id
GOOGLE_APPLICATION_CREDENTIALS=/path/to/service-account.json

# PowerDNS
POWERDNS_API_URL=https://your-powerdns-server:8081
POWERDNS_API_KEY=your_api_key
```

### Configuration Priority (highest to lowest)

1. Environment variables
2. Domain-specific settings
3. Default account settings
4. Global provider setting
5. System default (Cloudflare)

---

## DNS Propagation Times

| Speed | Providers | Seconds |
|-------|-----------|---------|
| Very Fast | ACME-DNS | 30 |
| Fast | Cloudflare, Route53, PowerDNS, DuckDNS | 60 |
| Medium | DigitalOcean, Linode, Google, ArvanCloud | 120 |
| Slow | Azure, Gandi, OVH | 180 |
| Very Slow | Namecheap | 300 |

---

## Security Features

- **Credential masking** in web interface and API responses
- **Secure file permissions** (600) for all credential files
- **API token validation** before certificate creation
- **Environment variable support** for CI/CD workflows
- **Audit logging** for all DNS provider operations
- **Account isolation** — each account's credentials stored separately

---

## Architecture & Developer Guide

### Key Classes

| Class | File | Purpose |
|-------|------|---------|
| `DNSManager` | `modules/core/dns_providers.py` | Multi-account config management |
| `CertificateManager` | `modules/core/certificates.py` | Certificate creation with DNS providers |
| `SettingsManager` | `modules/core/settings.py` | Settings persistence and migration |
| `Utils` | `modules/core/utils.py` | Credential file generation and validation |

### Credential Storage Methods

1. **Settings file** (`data/settings.json`) — most common
2. **Environment variables** — for CI/CD
3. **Temporary config files** (`letsencrypt/config/[provider].ini`) — created during cert requests, deleted after

### Adding a New DNS Provider

1. Add plugin to `requirements.txt`: `certbot-dns-newprovider`
2. Create config function in `modules/core/utils.py`
3. Add credentials definition in `utils.py`
4. Import and handle in `modules/core/certificates.py`
5. Add to supported providers list in `modules/core/settings.py`
6. Update documentation

See the [Architecture Guide](./architecture.md) for full implementation details.

---

## Troubleshooting

### Common Issues

| Error | Solution |
|-------|----------|
| `DNS provider '<provider>' account '<id>' not configured` | The account the certificate names has no credentials saved. Add them under Settings, or pick an account that exists |
| "Certificate creation failed" | Check DNS permissions and domain ownership |
| `The certbot plugin '<plugin>' is not installed` | Run `pip install certbot-<plugin>`, or rebuild the Docker image with `REQUIREMENTS_FILE=requirements.txt` |
| "Provider detection failing" | Check `dns_provider` field in domain settings |

### Debug Mode

```bash
# Running app.py directly: use the flag. --log-level defaults to INFO
# and overrides CERTMATE_LOG_LEVEL.
python app.py --log-level DEBUG

# Docker / gunicorn: set the environment variable, e.g. in .env
CERTMATE_LOG_LEVEL=DEBUG
```

### Testing Provider Configuration

```bash
curl -X GET http://localhost:8000/api/settings/dns-providers \
  -H "Authorization: Bearer YOUR_API_TOKEN"
```

---

## Migration Guide

### From Single Provider to Multi-Provider

Existing configurations remain unchanged. Simply add new providers:

```json
{
  "dns_providers": {
    "cloudflare": {
      "api_token": "existing_token"
    },
    "vultr": {
      "api_key": "new_vultr_api_key"
    }
  }
}
```

### Using Different Providers per Certificate

```bash
# Cloudflare for one domain
curl -X POST http://localhost:8000/api/certificates/create \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com", "dns_provider": "cloudflare"}'

# Route53 for another
curl -X POST http://localhost:8000/api/certificates/create \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domain": "test.org", "dns_provider": "route53"}'
```

---

<div align="center">

[← Back to Documentation](./README.md) • [Installation →](./installation.md) • [CA Providers →](./ca-providers.md)

</div>
