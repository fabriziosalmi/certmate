# DNS-Anbieter

<!-- CERTMATE-TRANSLATED-FROM 15bb95f7f583b4bb -->

CertMate unterstützt eine breite Palette von DNS-Anbietern für Let's Encrypt DNS-01-Challenges über individuelle certbot-Plugins. Die vollständige Liste befindet sich in der nachstehenden Tabelle.

---

## Unterstützte Anbieter

| Anbieter | Plugin | Erforderliche Zugangsdaten | Kategorie | Verfügbarkeit |
|---|---|---|---|---|
| **Cloudflare** | `certbot-dns-cloudflare` | API-Token | Großer Cloud-Anbieter | **Stabil** |
| **AWS Route53** | `certbot-dns-route53` | Access Keys oder AWS-Anmeldekette / IAM-Rolle | Großer Cloud-Anbieter | **Stabil** |
| **Azure DNS** | Eigener CertMate-Hook (`azure-mgmt-dns`) | Service Principal | Großer Cloud-Anbieter | **Stabil** |
| **Google Cloud DNS** | `certbot-dns-google` | Service Account JSON | Großer Cloud-Anbieter | **Stabil** |
| **PowerDNS** | Eigener CertMate-Hook (PowerDNS-API) | API-URL, API-Schlüssel | Enterprise | **Stabil** |
| **EfficientIP SOLIDserver** | eigenes REST-API-Skript | Host, API-Zugangsdaten | Enterprise | **Stabil** |
| **DNS Made Easy** | `certbot-dns-dnsmadeeasy` | API-Schlüssel, Secret Key | Enterprise | **Stabil** |
| **NS1** | `certbot-dns-nsone` | API-Schlüssel | Enterprise | **Stabil** |
| **DigitalOcean** | `certbot-dns-digitalocean` | API-Token | Cloud | **Stabil** |
| **Linode** (Akamai Connected Cloud) | `certbot-dns-linode` | API-Schlüssel | Cloud | **Stabil** |
| **Akamai Edge DNS** | `certbot-plugin-edgedns` | EdgeGrid `.edgerc` (client_token, client_secret, access_token, host) | Enterprise | **Stabil** |
| **Vultr** | `certbot-dns-vultr` | API-Schlüssel | Cloud | **Stabil** |
| **Hetzner (Legacy-DNS)** | `certbot-dns-hetzner` | API-Token | Cloud | **Stabil** |
| **Hetzner Cloud** | `certbot-dns-hetzner-cloud` | API-Token | Cloud | **Stabil** |
| **Gandi** | `certbot-dns-gandi` | API-Token | Registrar | **Stabil** |
| **Namecheap** | `certbot-dns-namecheap` | Benutzername, API-Schlüssel | Registrar | **Nicht verfügbar** |
| **Porkbun** | `certbot-dns-porkbun` | API-Schlüssel, Secret Key | Registrar | **Stabil** |
| **GoDaddy** | `certbot-dns-godaddy` | API-Schlüssel, Secret | Registrar | **Stabil** |
| **OVH** | `certbot-dns-ovh` | API-Zugangsdaten | Regional | **Stabil** |
| **Infomaniak** | `certbot-dns-infomaniak` | API-Token | Regional | **Stabil** |
| **ArvanCloud** | `certbot-dns-arvancloud` | API-Schlüssel | Regional | **Stabil** |
| **RFC2136** | `certbot-dns-rfc2136` | Nameserver, TSIG-Schlüssel | Standardprotokoll | **Stabil** |
| **ACME-DNS** | _integriert_ (kein Plugin) | API-URL, Benutzername, Passwort, Subdomain | Spezialisiert | **Stabil** |
| **Hurricane Electric** | `certbot-dns-he-ddns` | Benutzername, Passwort | Kostenloses DNS | **Erweitertes Image** |
| **Dynu** | `certbot-dns-dynudns` | API-Token | Dynamisches DNS | **Erweitertes Image** |
| **DuckDNS** | `certbot-dns-duckdns` | Konto-Token | Kostenloses DDNS (ohne eigene Domain) | **Stabil** |
| **deSEC** | `certbot-dns-desec` | API-Token | Kostenlos, EU (DE), DNSSEC — NS an `ns1.desec.io` / `ns2.desec.org` delegieren | **Stabil** |
| **Scaleway** | `certbot-dns-scaleway` | Geheimer API-Schlüssel | Souveräne EU-Cloud (FR) — Community-Plugin (Alpha), in keinem Image: siehe [Verfügbarkeit](#verfügbarkeit) | **Separate Installation** |
| **Custom Script** | keines (certbot-Core `--manual`) | Pfad zum Auth-Hook-Skript (+ optionaler Cleanup-Hook) | Eigene Lösung | **Stabil** |

### Verfügbarkeit

Die letzte Spalte sagt, ob das Docker-Image den Anbieter so nutzen kann, wie es ist:

| Wert | Bedeutung |
| --- | --- |
| **Stabil** | Das Plugin ist in `requirements.txt` fixiert und damit im Standard-Image. |
| **Erweitertes Image** | Fixiert in `requirements-extended.txt`. Mit `--build-arg EXTRA_REQUIREMENTS=requirements-extended.txt` bauen. |
| **Separate Installation** | In keinem Image. Ein abgeleitetes Image bauen, das es installiert (unten). |
| **Nicht verfügbar** | Für den unterstützten Stack gibt es kein nutzbares Plugin. CertMate lässt sich dafür konfigurieren, aber die Ausstellung schlägt fehl. |

`Namecheap` ist der nicht verfügbare: Die einzige Version von `certbot-dns-namecheap` auf PyPI ist 1.0.0, eine Alpha für Python 2.7-3.8, die mit certbot 2 auf Python 3.12 nicht funktioniert. Für Namecheap-Domains ACME-DNS oder das eigene Skript verwenden.

`Scaleway` ist eine Alpha (0.0.7, die Python 2.7 als unterstützt angibt).

Das Image hat kein pip. Ein separat installiertes Plugin kommt daher in ein abgeleitetes Image, das pip nur für seinen eigenen Build zurückholt:

```dockerfile
FROM fabriziosalmi/certmate:latest
USER root
RUN /opt/venv/bin/python -m ensurepip && \
    /opt/venv/bin/python -m pip install --no-cache-dir certbot-dns-scaleway==0.0.7 && \
    /opt/venv/bin/python -m pip uninstall -y pip
USER certmate
```

In diesem Image listet `certbot plugins` dann `dns-scaleway`.

Jeder Anbieter kann mehrere Konten haben, pro Zertifikat ausgewählt; siehe [Multi-Konto-Unterstützung](#multi-konto-unterstützung).

---

## Konfiguration

### Über die Weboberfläche

1. Navigieren Sie zu **Einstellungen**
2. Wählen Sie Ihren DNS-Anbieter aus dem Dropdown-Menü
3. Tragen Sie die erforderlichen Zugangsdaten ein
4. Einstellungen speichern

### Über die API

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

## Konfigurationsbeispiele je Anbieter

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

Bestehende Konten verwenden standardmäßig weiterhin Zugriffsschlüssel. Um die AWS-Anmeldekette zu nutzen (eine EC2-/ECS-Task-Rolle, EKS Pod Identity oder IRSA), wählen Sie unter Einstellungen → DNS-Provider **AWS credentials / IAM role (no keys)** oder setzen Sie `auth_mode` im Route53-DNS-Konto auf `iam_role`:

```json
{"dns_providers": {"route53": {"accounts": {"default": {
  "auth_mode": "iam_role", "region": "eu-west-3"
}}}}}
```

Optional können Sie `assume_role_arn` setzen, um eine andere Rolle mit Route53-DNS-Berechtigungen anzunehmen. Das funktioniert sowohl mit der AWS-Anmeldekette als auch mit gespeicherten Zugriffsschlüsseln als Quellidentität; diese Identität benötigt `sts:AssumeRole`, und die Zielrolle muss ihr vertrauen. CertMate übergibt bei jeder Ausstellung oder Erneuerung temporäre STS-Zugangsdaten an Certbot. Der DNS-Alias-Modus verwendet dieselbe Identität. Im IAM-Modus kann jede Person mit Schreibzugriff auf die DNS-Einstellungen CertMate dazu bringen, die AWS-Identität des Hosts und deren Route53-Berechtigungen zu nutzen. Ohne `auth_mode` bleibt das bisherige Verhalten mit Zugriffsschlüsseln bestehen.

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

Azure DNS wird nicht über ein certbot-Plugin beantwortet: CertMate schreibt den Challenge-Eintrag selbst mit dem Azure SDK, mit demselben Service Principal. Der Principal braucht Lese- und Schreibrechte für TXT-Einträge in der Zone (die Rolle `DNS Zone Contributor` auf der Ressourcengruppe genügt). Zertifikate, die zuvor über `certbot-dns-azure` ausgestellt wurden, wechseln bei der nächsten Erneuerung zu diesem Verfahren; es ist nichts zu ändern. Die Wartezeit vor der Validierung ist die Propagierungs-Einstellung des Anbieters (standardmäßig 180 Sekunden).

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

Für BIND oder andere RFC2136-kompatible DNS-Server (einschließlich **Technitium DNS Server**):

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

> **Technitium DNS**: Aktivieren Sie Dynamic Updates in den Zone-Optionen, legen Sie einen TSIG-Schlüssel an (z. B. `certmate-key` mit HMAC-SHA512) und verwenden Sie das generierte Secret in der obigen Konfiguration.

### Hetzner (Legacy-DNS-API)

> **Abkündigungshinweis:** Hetzner hat die Abschaltung seiner DNS-Konsolen-API für Mai 2025 angekündigt. Neue Nutzer sollten den **Hetzner Cloud**-Anbieter weiter unten verwenden, und bestehende `hetzner`-Konfigurationen sollten zu `hetzner-cloud` migrieren. Einzelheiten finden Sie auf der [Hetzner-Statusseite](https://status.hetzner.com/incident/c2146c42-6dd2-4454-916a-19f07e0e5a44).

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

Verwendet die neue [Hetzner Cloud API](https://docs.hetzner.cloud/reference/cloud), die die veraltete Hetzner-DNS-Konsole ersetzt. Dies ist der empfohlene Anbieter für alle Hetzner-Nutzer.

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

> Erzeugen Sie einen Hetzner Cloud API-Token in der [Hetzner Cloud Console](https://console.hetzner.cloud/) im Bereich API-Token Ihres Projekts. Der Token benötigt Lese- und Schreibrechte für DNS.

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

> Den API-Token erhalten Sie im Infomaniak Manager (Bereich API mit dem Scope „Domain").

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

### DuckDNS (ohne eigene Domain)

DuckDNS stellt kostenlose `<name>.duckdns.org`-Subdomains bereit — der einfachste Weg, ein öffentlich vertrauenswürdiges Zertifikat zu erhalten, wenn Sie keine eigene Domain besitzen. Typische Anwendungsfälle: Homelabs, selbst gehostete Dienste, IoT-Geräte, interne Dashboards, die bisher auf selbstsignierten Zertifikaten feststeckten.

1. Melden Sie sich auf <https://www.duckdns.org/> an (Google / GitHub / Twitter / Reddit SSO).
2. Wählen Sie eine Subdomain (z. B. `mybox` → `mybox.duckdns.org`).
3. Kopieren Sie den Konto-Token, der oben auf der Seite angezeigt wird.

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

Wildcards wie `*.mybox.duckdns.org` werden mit demselben Token unterstützt. Da DuckDNS pro Domain jeweils nur einen TXT-Eintrag speichert, ist pro DuckDNS-Subdomain genau ein certbot-Lauf erforderlich — SAN-Zertifikate, die mehrere DuckDNS-Subdomains umfassen, werden nicht unterstützt.

### Custom Script (eigenen Anbieter anbinden)

Für DNS-Anbieter ohne certbot-Plugin — Oracle Cloud (OCI), Total Uptime, Netriplex, unternehmensinternes DNS, Appliance-APIs — verweisen Sie CertMate auf Ihre eigenen Skripte; CertMate steuert diese dann über den Core-Modus `--manual` von certbot. Eine Plugin-Installation ist nicht erforderlich.

**[Eigenes DNS-Skript](../custom-dns-script.md)** ist die vollständige Anleitung: die Pfadregeln und warum sie streng sind, die genaue Umgebung, mit der Ihr Skript aufgerufen wird, der Fall Wildcard plus Apex, was die Erneuerung verwendet, und ein durchgearbeitetes Beispiel.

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

certbot ruft den Auth-Hook einmal pro Validierungs-Challenge mit der standardmäßigen [manual-hook-Umgebung](https://eff-certbot.readthedocs.io/en/stable/using.html#hooks) auf: `CERTBOT_DOMAIN` (die zu validierende Domain) und `CERTBOT_VALIDATION` (der TXT-Wert). Das Skript muss den TXT-Eintrag `_acme-challenge.$CERTBOT_DOMAIN` anlegen **und warten, bis dieser propagiert ist** — certbot validiert unmittelbar nach Rückkehr des Hooks. Der optionale Cleanup-Hook wird nach der Validierung ausgeführt, um den Eintrag zu entfernen.

Praxisbeispiel für OCI DNS (behandelt [#285](https://github.com/fabriziosalmi/certmate/issues/285)). Beachten Sie: Ein Zertifikat, das sowohl `example.com` als auch `*.example.com` abdeckt, erzeugt ZWEI Validierungs-Challenges auf demselben Namen `_acme-challenge.example.com`; certbot führt alle Auth-Hooks aus, bevor es validiert — der Hook muss daher zum TXT-Rrset HINZUFÜGEN und es niemals ersetzen (ein einfaches `rrset update` würde den ersten Token mit dem zweiten überschreiben):

Dieses Beispiel ruft die `oci`-CLI auf, die das Standard-Image von CertMate
**nicht** mitbringt — die Runtime-Stufe installiert `bash`, `curl` und `tini`
und sonst nichts. Stellen Sie sie selbst bereit: ein Layer über dem Image,
oder die Binärdatei samt Konfiguration in den Container gemountet. Der Hook
läuft innerhalb von CertMate, die CLI muss also in CertMates PATH liegen,
nicht im PATH des Hosts.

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

Voraussetzungen und Vertrauensmodell:

- Pfade müssen **absolut** sein, die Dateien müssen vorhanden und **ausführbar** sein, dürfen weder world- **noch gruppenschreibbar** sein (`chmod 755` oder strenger) und dürfen keine Leerzeichen oder Shell-Metazeichen enthalten (certbot führt Hooks über die Shell aus). Ein Hook mit `chmod 775` — ein üblicher Modus für ein Skript, das einer Deploy-Gruppe gehört — wird abgelehnt: jedes Mitglied dieser Gruppe könnte umschreiben, was CertMate gleich ausführt. Die Prüfung erfolgt bei der Ausstellung und über den Test-Provider-API-Endpoint (`POST /api/web/certificates/test-provider`)
- Skripte laufen mit den Berechtigungen von CertMate — dasselbe Vertrauensmodell wie bei deploy hooks: nur Administratoren können sie konfigurieren; behandeln Sie sie als Teil Ihres Deployments
- Die anbieterspezifische Einstellung `dns_propagation_seconds` wird den Skripten als `CERTMATE_DNS_PROPAGATION_SECONDS` exportiert (ein `propagation_seconds`-Feld auf Kontoebene überschreibt diesen Wert)
- Erneuerungen verwenden die aktuell konfigurierten Hook-Pfade, genau wie die Ausstellung: Verschieben Sie ein Skript, aktualisieren Sie den Pfad in den Einstellungen, und die nächste Erneuerung verwendet ihn
- Wildcard-Zertifikate funktionieren (der Hook erhält jeden Validierungseintrag)

---

## Zertifikate erstellen

### Mit dem Standard-Anbieter

```bash
curl -X POST http://localhost:8000/api/certificates/create \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com"}'
```

### Mit einem bestimmten Anbieter

```bash
curl -X POST http://localhost:8000/api/certificates/create \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "domain": "example.com",
    "dns_provider": "vultr"
  }'
```

### Mit einem bestimmten Konto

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

## Multi-Konto-Unterstützung

CertMate unterstützt mehrere Konten pro DNS-Anbieter für Enterprise-Umgebungen.

### Anwendungsfälle

- **Umgebungstrennung**: Produktions-, Staging- und DR-Konten
- **Multi-Region**: Unterschiedliche Konten für US-, EU- und APAC-Domains
- **Berechtigungsisolierung**: Admin-, eingeschränkte und CI/CD-Konten

### Mehrere Konten hinzufügen

```bash
# Produktionskonto hinzufügen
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

# Staging-Konto hinzufügen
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

# Produktion als Standardkonto festlegen (kein eigener Endpunkt:
# "set_as_default" wird mit den Kontodaten gesendet)
curl -X PUT http://localhost:8000/api/dns/cloudflare/accounts/production \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"set_as_default": true}'
```

### Konten verwalten

```bash
# Alle Konten eines Anbieters auflisten
curl -X GET http://localhost:8000/api/dns/cloudflare/accounts \
  -H "Authorization: Bearer YOUR_API_TOKEN"

# Ein Konto aktualisieren: die Felder stehen auf der obersten Ebene des Bodys,
# nicht in "config" wie beim Anlegen. Ein nicht gesendetes Feld behält seinen Wert.
curl -X PUT http://localhost:8000/api/dns/cloudflare/accounts/staging \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Staging & Testing",
    "api_token": "new_staging_token"
  }'

# Ein Konto löschen
curl -X DELETE http://localhost:8000/api/dns/cloudflare/accounts/old-account \
  -H "Authorization: Bearer YOUR_API_TOKEN"
```

### Struktur der Multi-Konto-Konfiguration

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

### Abwärtskompatibilität

Bestehende Einzelkonto-Konfigurationen werden bei der ersten Verwendung automatisch in das Multi-Konto-Format migriert. Kein Ausfall und keine manuelle Migration erforderlich.

Dasselbe Laden erledigt außerdem drei Dinge einmalig, jeweils mit Protokolleintrag:

- Ein leeres Konto `default`, das eine frühere Version für einen Anbieter ohne Zugangsdaten angelegt hat ("Migrated from single-account configuration"), wird entfernt.
- Zugangsdaten, die neben den `accounts` eines Anbieters gespeichert sind (das einzelne Token-Feld der Einstellungsseite hat sie früher dort abgelegt), werden in das Konto `default` verschoben, wo die Ausstellung sie liest. Ein Konto `default`, das bereits eigene Zugangsdaten hat, wird nie überschrieben: die flachen Zugangsdaten bleiben dann, wo sie sind, und eine Warnung nennt den Anbieter.
- Ein Konto `default`, das nur mit seinen Zugangsdaten geschrieben wurde (so macht es der Einrichtungsassistent), erhält den Namen `Default <Provider> Account` und wird zum Standardkonto des Anbieters, wenn dieser keines hat.

Die DNS-Anbieter bleiben unter Einstellungen > DNS sichtbar, wenn HTTP-01 die Standard-Challenge ist: ein Zertifikat kann unabhängig vom Standard DNS-01 wählen, und ein Wildcard-Zertifikat muss es.

---

## Multi-Master-DNS und Domain-Alias (CNAME-Delegation)

Wenn Ihre Domain gleichzeitig von mehreren DNS-Anbietern verwaltet wird (Multi-Master-Setup), verwenden Sie die standardmäßige **CNAME-Delegation**, um die ACME-DNS-Validierung bei einem einzigen Anbieter zu zentralisieren.

### Das Problem

Bei Multi-Master-DNS (z. B. deSEC + gcore) kann pro Zertifikatsanfrage nur ein DNS-Anbieter konfiguriert werden, die ACME-Validierung erfordert jedoch das Anlegen von `_acme-challenge`-TXT-Einträgen.

### Die Lösung

Die DNS-Alias-Validierung funktioniert über CNAME-Delegation. Let's Encrypt folgt CNAME-Ketten während der DNS-01-Validierung; CertMate schreibt den erforderlichen TXT-Eintrag auf den delegierten Validierungsnamen.

1. **Erstellen Sie eine Validierungsdomain** bei einem unterstützten erstklassigen Anbieter (z. B. `validation.example.org` bei Cloudflare, PowerDNS, Route53 oder ACME-DNS)
2. **Fügen Sie CNAME-Einträge** in allen Ihren DNS-Anbietern hinzu, die auf die Validierungsdomain zeigen:
   ```dns
   _acme-challenge.example.com. 300 IN CNAME _acme-challenge.validation.example.org.
   ```
3. **Fordern Sie das Zertifikat an** und geben Sie dabei den Anbieter an, der die Validierungsdomain verwaltet:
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

   Wenn `domain_alias` mit einem unterstützten Anbieter gesetzt ist, verwendet CertMate einen manuellen certbot-DNS-Hook, um den TXT-Eintrag unter `_acme-challenge.validation.example.org` zu erstellen. Der CNAME stellt sicher, dass Let's Encrypt diesen TXT-Wert findet, wenn es `_acme-challenge.example.com` abfragt.

### Vorteile

- Funktioniert unabhängig davon, welcher DNS-Anbieter die Abfrage bedient
- Keine Synchronisation zwischen Anbietern erforderlich
- Funktioniert mit Anbietern, die von CertMate nicht nativ unterstützt werden (deSEC, gcore)
- DNS-API-Zugangsdaten sind auf die Validierungsdomain beschränkt
- Implementiert für die erstklassigen DNS-Anbieter von CertMate; generische Fallback-Anbieter werden abgelehnt, bis dedizierte Alias-Adapter vorhanden sind

### Anbieterbeispiele

Cloudflare, PowerDNS und Route53 verwenden alle dieselbe Anfragestruktur:

```json
{
  "domain": "example.com",
  "dns_provider": "route53",
  "domain_alias": "validation.example.org"
}
```

Bei **Route53** ermittelt CertMate die gehostete Zone des Alias mit einer Live-SOA-Abfrage. So erhält eine unterhalb einer registrierten Domain delegierte Validierungszone, etwa `acme-val.example.com` neben `example.com` im selben AWS-Konto, den TXT-Eintrag. Sieht der CertMate-Host diese Zone im DNS nicht (Split-Horizon-DNS) oder enthält das Konto zusätzlich eine private gehostete Zone gleichen Namens, setzen Sie `hosted_zone_id` im Route53-DNS-Konto auf die ID der gehosteten Zone, die den Alias enthält, zum Beispiel `Z0123456789ABCDEFGHIJ`. CertMate schreibt dann in diese Zone und führt keine Zonenabfrage aus; das Konto benötigt dafür `route53:GetHostedZone`. Das Feld wird nur im DNS-Alias-Modus gelesen: Die normale Ausstellung mit `certbot-dns-route53` wählt die spezifischste öffentliche gehostete Zone selbst.

Bei ACME-DNS muss `domain_alias` exakt mit der konfigurierten ACME-DNS-`subdomain`/Fulldomain übereinstimmen. CertMate aktualisiert diesen ACME-DNS-Eintrag direkt und versucht keine Bereinigung, da ACME-DNS den letzten Validierungswert speichert.

Für **RFC2136** (BIND, Technitium und andere Server mit dynamischen Updates) schreibt `domain_alias` den TXT-Eintrag `_acme-challenge.<alias>` per TSIG-signiertem dynamischem Update in die Alias-Zone und verwendet dabei dieselben Werte `nameserver` / `tsig_key` / `tsig_secret` (und optional `tsig_algorithm`, standardmäßig HMAC-SHA512) wie die normale Ausstellung. CertMate ermittelt die zuständige Zone aus dem SOA des Servers, sodass ein TSIG-Schlüssel mehrere Zonen bedienen kann — einschließlich extern verwalteter Domains, deren Inhaber nur den delegierenden CNAME hinzugefügt haben:

```json
{
  "domain": "external.example.com",
  "dns_provider": "rfc2136",
  "domain_alias": "internal.example.net"
}
```

### Wildcard-Zertifikate mit Domain-Alias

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

Stellen Sie sicher, dass der CNAME vorhanden ist, bevor Sie das Zertifikat anfordern:

```dns
_acme-challenge.example.com. 300 IN CNAME _acme-challenge.validation.example.org.
```

### Fehlerbehebung beim Domain-Alias

```bash
# CNAME-Propagation prüfen
dig @8.8.8.8 _acme-challenge.example.com CNAME +short
# Erwartet: _acme-challenge.validation.example.org.

# Nach der Zertifikatsanfrage den TXT-Eintrag auf der Validierungsdomain prüfen
dig _acme-challenge.validation.example.org TXT +short
# Erwartet: ein base64-kodierter ACME-Challenge-Token
```

---

## Umgebungsvariablen

Setzen Sie DNS-Anbieter-Zugangsdaten über Umgebungsvariablen für CI/CD-Workflows:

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

### Konfigurationspriorität (höchste bis niedrigste)

1. Umgebungsvariablen
2. Domainspezifische Einstellungen
3. Standard-Konto-Einstellungen
4. Globale Anbietereinstellung
5. Systemstandard (Cloudflare)

---

## DNS-Propagationszeiten

| Geschwindigkeit | Anbieter | Sekunden |
|----------------|----------|----------|
| Sehr schnell | ACME-DNS | 30 |
| Schnell | Cloudflare, Route53, PowerDNS, DuckDNS | 60 |
| Mittel | DigitalOcean, Linode, Google, ArvanCloud | 120 |
| Langsam | Azure, Gandi, OVH | 180 |
| Sehr langsam | Namecheap | 300 |

---

## Sicherheitsfunktionen

- **Maskierung von Zugangsdaten** in der Weboberfläche und in API-Antworten
- **Sichere Dateiberechtigungen** (600) für alle Zugangsdaten-Dateien
- **API-Token-Validierung** vor der Zertifikatserstellung
- **Unterstützung von Umgebungsvariablen** für CI/CD-Workflows
- **Audit-Logging** für alle DNS-Anbieter-Operationen
- **Kontoisolierung** — die Zugangsdaten jedes Kontos werden separat gespeichert

---

## Architektur und Entwicklerhandbuch

### Wichtige Klassen

| Klasse | Datei | Zweck |
|--------|-------|-------|
| `DNSManager` | `modules/core/dns_providers.py` | Verwaltung der Multi-Konto-Konfiguration |
| `CertificateManager` | `modules/core/certificates.py` | Zertifikatserstellung mit DNS-Anbietern |
| `SettingsManager` | `modules/core/settings.py` | Persistenz und Migration von Einstellungen |
| `Utils` | `modules/core/utils.py` | Generierung und Validierung von Zugangsdaten-Dateien |

### Methoden zur Speicherung von Zugangsdaten

1. **Einstellungsdatei** (`data/settings.json`) — am häufigsten verwendet
2. **Umgebungsvariablen** — für CI/CD
3. **Temporäre Konfigurationsdateien** (`letsencrypt/config/[provider].ini`) — werden während Zertifikatsanfragen erstellt und danach gelöscht

### Einen neuen DNS-Anbieter hinzufügen

1. Plugin zu `requirements.txt` hinzufügen: `certbot-dns-newprovider`
2. Konfigurationsfunktion in `modules/core/utils.py` erstellen
3. Zugangsdaten-Definition in `utils.py` hinzufügen
4. Importieren und verarbeiten in `modules/core/certificates.py`
5. Zur Liste der unterstützten Anbieter in `modules/core/settings.py` hinzufügen
6. Dokumentation aktualisieren

Vollständige Implementierungsdetails finden Sie im [Architekturhandbuch](./architecture.md).

---

## Fehlerbehebung

### Häufige Probleme

| Fehler | Lösung |
|--------|--------|
| `DNS provider '<provider>' account '<id>' not configured` | Für das Konto, das das Zertifikat nennt, sind keine Zugangsdaten gespeichert. Hinterlegen Sie sie unter Einstellungen oder wählen Sie ein vorhandenes Konto |
| "Certificate creation failed" | DNS-Berechtigungen und Domain-Inhaberschaft prüfen |
| `The certbot plugin '<plugin>' is not installed` | `pip install certbot-<plugin>` ausführen oder das Docker-Image mit `REQUIREMENTS_FILE=requirements.txt` neu bauen |
| "Provider detection failing" | Das Feld `dns_provider` in den Domain-Einstellungen prüfen |

### Debug-Modus

```bash
# app.py direkt starten: das Flag verwenden. --log-level ist standardmäßig
# INFO und überschreibt CERTMATE_LOG_LEVEL.
python app.py --log-level DEBUG

# Docker / gunicorn: die Umgebungsvariable setzen, z. B. in .env
CERTMATE_LOG_LEVEL=DEBUG
```

### Anbieterkonfiguration testen

```bash
curl -X GET http://localhost:8000/api/settings/dns-providers \
  -H "Authorization: Bearer YOUR_API_TOKEN"
```

---

## Migrationshandbuch

### Von einem einzelnen Anbieter zu mehreren Anbietern

Bestehende Konfigurationen bleiben unverändert. Fügen Sie einfach neue Anbieter hinzu:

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

### Verschiedene Anbieter je Zertifikat verwenden

```bash
# Cloudflare für eine Domain
curl -X POST http://localhost:8000/api/certificates/create \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com", "dns_provider": "cloudflare"}'

# Route53 für eine andere
curl -X POST http://localhost:8000/api/certificates/create \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domain": "test.org", "dns_provider": "route53"}'
```

---

<div align="center">

[← Zurück zur Dokumentation](./README.md) • [Installation →](./installation.md) • [CA-Anbieter →](./ca-providers.md)

</div>
