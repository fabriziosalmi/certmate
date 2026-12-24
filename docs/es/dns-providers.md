# Proveedores DNS

<!-- CERTMATE-TRANSLATED-FROM 15bb95f7f583b4bb -->

CertMate soporta una amplia gama de proveedores DNS para los desafíos Let's Encrypt DNS-01 mediante plugins de certbot individuales. La lista completa se encuentra en la tabla a continuación.

---

## Proveedores soportados

| Proveedor | Plugin | Credenciales requeridas | Categoría | Disponibilidad |
|----------|--------|---------------------|----------|---|
| **Cloudflare** | `certbot-dns-cloudflare` | Token API | Cloud principal | **Estable** |
| **AWS Route53** | `certbot-dns-route53` | Claves de acceso o cadena de credenciales AWS / rol IAM | Cloud principal | **Estable** |
| **Azure DNS** | Hook propio de CertMate (`azure-mgmt-dns`) | Service Principal | Cloud principal | **Estable** |
| **Google Cloud DNS** | `certbot-dns-google` | Service Account JSON | Cloud principal | **Estable** |
| **PowerDNS** | Hook propio de CertMate (API de PowerDNS) | URL API, Clave API | Empresa | **Estable** |
| **EfficientIP SOLIDserver** | script personalizado de API REST | Host, Credenciales API | Empresa | **Estable** |
| **DNS Made Easy** | `certbot-dns-dnsmadeeasy` | Clave API, Secret Key | Empresa | **Estable** |
| **NS1** | `certbot-dns-nsone` | Clave API | Empresa | **Estable** |
| **DigitalOcean** | `certbot-dns-digitalocean` | Token API | Cloud | **Estable** |
| **Linode** (Akamai Connected Cloud) | `certbot-dns-linode` | Clave API | Cloud | **Estable** |
| **Akamai Edge DNS** | `certbot-plugin-edgedns` | EdgeGrid `.edgerc` (client_token, client_secret, access_token, host) | Empresa | **Estable** |
| **Vultr** | `certbot-dns-vultr` | Clave API | Cloud | **Estable** |
| **Hetzner (DNS legacy)** | `certbot-dns-hetzner` | Token API | Cloud | **Estable** |
| **Hetzner Cloud** | `certbot-dns-hetzner-cloud` | Token API | Cloud | **Estable** |
| **Gandi** | `certbot-dns-gandi` | Token API | Registrar | **Estable** |
| **Namecheap** | `certbot-dns-namecheap` | Nombre de usuario, Clave API | Registrar | **No disponible** |
| **Porkbun** | `certbot-dns-porkbun` | Clave API, Secret Key | Registrar | **Estable** |
| **GoDaddy** | `certbot-dns-godaddy` | Clave API, Secret | Registrar | **Estable** |
| **OVH** | `certbot-dns-ovh` | Credenciales API | Regional | **Estable** |
| **Infomaniak** | `certbot-dns-infomaniak` | Token API | Regional | **Estable** |
| **ArvanCloud** | `certbot-dns-arvancloud` | Clave API | Regional | **Estable** |
| **RFC2136** | `certbot-dns-rfc2136` | Servidor DNS, Clave TSIG | Protocolo estándar | **Estable** |
| **ACME-DNS** | _integrado_ (sin plugin) | URL API, Nombre de usuario, Contraseña, Subdominio | Especializado | **Estable** |
| **Hurricane Electric** | `certbot-dns-he-ddns` | Nombre de usuario, Contraseña | DNS gratuito | **Imagen extendida** |
| **Dynu** | `certbot-dns-dynudns` | Token API | DNS dinámico | **Imagen extendida** |
| **DuckDNS** | `certbot-dns-duckdns` | Token de cuenta | DDNS gratuito (sin necesidad de dominio propio) | **Estable** |
| **deSEC** | `certbot-dns-desec` | Token API | Gratuito, UE (DE), DNSSEC — delegar NS a `ns1.desec.io` / `ns2.desec.org` | **Estable** |
| **Scaleway** | `certbot-dns-scaleway` | Clave secreta API | Cloud soberano UE (FR) — plugin comunitario (alpha), en ninguna imagen: consulta [Disponibilidad](#disponibilidad) | **Instalación aparte** |
| **Script personalizado** | ninguno (`--manual` del núcleo de certbot) | Ruta del script de auth hook (+ cleanup hook opcional) | Trae el tuyo propio | **Estable** |

### Disponibilidad

La última columna dice si la imagen de Docker puede usar el proveedor tal como es:

| Valor | Significado |
| --- | --- |
| **Estable** | El plugin está fijado en `requirements.txt`, así que está en la imagen predeterminada. |
| **Imagen extendida** | Fijado en `requirements-extended.txt`. Construye con `--build-arg EXTRA_REQUIREMENTS=requirements-extended.txt`. |
| **Instalación aparte** | En ninguna imagen. Construye una imagen derivada que lo instale (abajo). |
| **No disponible** | No existe un plugin utilizable para la pila soportada. CertMate se puede configurar para él, pero la emisión falla. |

`Namecheap` es el no disponible: la única versión de `certbot-dns-namecheap` en PyPI es la 1.0.0, una alfa para Python 2.7-3.8 que no funciona con certbot 2 en Python 3.12. Para los dominios de Namecheap usa ACME-DNS o el script personalizado.

`Scaleway` es una alfa (0.0.7, que declara soporte para Python 2.7).

La imagen no tiene pip, así que un plugin instalado aparte va en una imagen derivada, que vuelve a poner pip solo para su propia construcción:

```dockerfile
FROM fabriziosalmi/certmate:latest
USER root
RUN /opt/venv/bin/python -m ensurepip && \
    /opt/venv/bin/python -m pip install --no-cache-dir certbot-dns-scaleway==0.0.7 && \
    /opt/venv/bin/python -m pip uninstall -y pip
USER certmate
```

Dentro de esa imagen, `certbot plugins` lista entonces `dns-scaleway`.

Cada proveedor puede tener varias cuentas, elegidas por certificado; consulta [Soporte multi-cuenta](#soporte-multi-cuenta).

---

## Configuración

### Mediante la interfaz web

1. Ve a **Ajustes**
2. Selecciona tu proveedor DNS en el menú desplegable
3. Rellena las credenciales requeridas
4. Guarda los ajustes

### Mediante la API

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

## Ejemplos de configuración por proveedor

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

Las cuentas existentes siguen usando claves de acceso por defecto. Para usar la
cadena de credenciales de AWS (un rol de tarea EC2/ECS, EKS Pod Identity o IRSA),
selecciona **AWS credentials / IAM role (no keys)** en Ajustes → Proveedores DNS,
o establece `auth_mode` en `iam_role` en la cuenta DNS de Route53:

```json
{"dns_providers": {"route53": {"accounts": {"default": {
  "auth_mode": "iam_role", "region": "eu-west-3"
}}}}}
```

Opcionalmente, establece `assume_role_arn` para asumir otro rol con permisos DNS
de Route53. Funciona tanto con la cadena de credenciales de AWS como con claves
de acceso almacenadas como identidad de origen; esa identidad necesita
`sts:AssumeRole`, y el rol de destino debe confiar en ella. CertMate entrega
credenciales temporales de STS a Certbot en cada emisión o renovación. El modo
de alias DNS usa la misma identidad.
En modo IAM, cualquier persona autorizada a editar los ajustes DNS puede hacer
que CertMate utilice la identidad AWS del host y sus permisos de Route53.
Sin `auth_mode`, se mantiene el comportamiento actual con claves de acceso.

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

Azure DNS no se resuelve con un plugin de certbot: CertMate escribe el registro del desafío por sí mismo con el SDK de Azure, usando el mismo service principal. El principal necesita permiso para leer y escribir registros TXT en la zona (el rol `DNS Zone Contributor` sobre el grupo de recursos lo cubre). Los certificados emitidos antes mediante `certbot-dns-azure` pasan a este método en su próxima renovación, y no hay nada que cambiar. La espera antes de la validación es el ajuste de propagación del proveedor (180 segundos por defecto).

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

Para BIND u otros servidores DNS compatibles con RFC2136 (incluido **Technitium DNS Server**):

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

> **Technitium DNS**: Activa Dynamic Updates en Zone Options, crea una clave TSIG (p. ej. `certmate-key` con HMAC-SHA512) y utiliza el secreto generado en la configuración anterior.

### Hetzner (API DNS legacy)

> **Aviso de obsolescencia:** Hetzner anunció la retirada de la API de su consola DNS para mayo de 2025. Los nuevos usuarios deben utilizar el proveedor **Hetzner Cloud** que aparece más abajo, y las configuraciones `hetzner` existentes deben migrar a `hetzner-cloud`. Consulta la [página de estado de Hetzner](https://status.hetzner.com/incident/c2146c42-6dd2-4454-916a-19f07e0e5a44) para más detalles.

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

Utiliza la nueva [API Hetzner Cloud](https://docs.hetzner.cloud/reference/cloud), que reemplaza la consola DNS de Hetzner obsoleta. Este es el proveedor recomendado para todos los usuarios de Hetzner.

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

> Genera un token API de Hetzner Cloud desde la [Consola Hetzner Cloud](https://console.hetzner.cloud/) en la sección de tokens API de tu proyecto. El token necesita permisos de lectura/escritura sobre DNS.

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

> Obtén el token API desde Infomaniak Manager (sección API con scope "Domain").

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

### DuckDNS (sin dominio propio)

DuckDNS proporciona subdominios gratuitos `<name>.duckdns.org` — la forma más
sencilla de obtener un certificado de confianza pública cuando no se posee un
dominio propio. Casos de uso típicos: homelabs, servicios auto-alojados,
dispositivos IoT, paneles internos que hasta ahora dependían de certificados autofirmados.

1. Inicia sesión en <https://www.duckdns.org/> (SSO de Google / GitHub / Twitter / Reddit).
2. Elige un subdominio (p. ej. `mybox` → `mybox.duckdns.org`).
3. Copia el token de cuenta que aparece en la parte superior de la página.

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

Los wildcards como `*.mybox.duckdns.org` están soportados con el mismo token.
Dado que DuckDNS solo almacena un registro TXT por dominio a la vez, se requiere
una única ejecución de certbot por subdominio DuckDNS — no se soportan
certificados SAN que abarquen varios subdominios DuckDNS.

### Script personalizado (trae tu propio proveedor)

Para proveedores DNS sin plugin de certbot — Oracle Cloud (OCI), Total Uptime,
Netriplex, DNS interno, APIs de appliance — apunta CertMate a tus propios scripts
y los ejecutará a través del modo `--manual` del núcleo de certbot. No se requiere
instalar ningún plugin.

**[Script DNS personalizado](../custom-dns-script.md)** es la guía completa: las reglas
sobre las rutas y por qué son estrictas, el entorno exacto con el que se invoca tu
script, el caso de wildcard más ápice, qué usa la renovación y un ejemplo resuelto.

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

certbot invoca el auth hook una vez por cada desafío de validación con el
[entorno estándar de manual-hook](https://eff-certbot.readthedocs.io/en/stable/using.html#hooks):
`CERTBOT_DOMAIN` (el dominio que se valida) y `CERTBOT_VALIDATION`
(el valor TXT). El script debe crear el registro TXT
`_acme-challenge.$CERTBOT_DOMAIN` **y esperar a que se haya
propagado** — certbot valida inmediatamente después de que el hook retorna.
El cleanup hook opcional se ejecuta después de la validación para eliminar el registro.

Ejemplo resuelto para OCI DNS (cubre [#285](https://github.com/fabriziosalmi/certmate/issues/285)). Ten en cuenta que un certificado que cubra tanto `example.com` como `*.example.com` produce DOS desafíos de validación sobre el mismo nombre `_acme-challenge.example.com`, y certbot ejecuta todos los auth hooks antes de validar — por tanto, el hook debe AÑADIR al rrset TXT, nunca reemplazarlo (un simple `rrset update` borraría el primer token con el segundo):

Este ejemplo llama a la CLI `oci`, que la imagen estándar de CertMate **no**
incluye: la etapa de runtime instala `bash`, `curl` y `tini` y nada más.
Proporciónala tú: añade una capa sobre la imagen, o monta con bind mount el
binario y su configuración en el contenedor. El hook se ejecuta dentro de
CertMate, así que la CLI debe estar en el PATH de CertMate, no en el del host.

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

Requisitos y modelo de confianza:

- Las rutas deben ser **absolutas**, los archivos deben existir, ser **ejecutables**,
  no tener permisos de escritura para todos los usuarios **ni para el grupo** (`chmod 755`
  o más estricto), y no contener espacios ni metacaracteres de shell (certbot ejecuta
  los hooks a través del shell). Un hook con `chmod 775` — un modo corriente para un
  script propiedad de un grupo de despliegue — se rechaza: cualquier miembro de ese
  grupo podría reescribir lo que CertMate está a punto de ejecutar. Se validan en el
  momento de la emisión y mediante el endpoint API de prueba del proveedor
  (`POST /api/web/certificates/test-provider`)
- Los scripts se ejecutan con los privilegios de CertMate — el mismo modelo de confianza
  que los deploy hooks: solo los administradores pueden configurarlos; trátalos como
  parte de tu despliegue
- El ajuste `dns_propagation_seconds` por proveedor se exporta a los scripts como
  `CERTMATE_DNS_PROPAGATION_SECONDS` (un campo `propagation_seconds` a nivel de
  cuenta tiene prioridad sobre él)
- Las renovaciones usan las rutas de los hooks configuradas ahora, igual que la emisión:
  si mueves un script y actualizas su ruta en Ajustes, la siguiente renovación la usa
- Los certificados wildcard funcionan (el hook recibe cada registro de validación)

---

## Crear certificados

### Usando el proveedor por defecto

```bash
curl -X POST http://localhost:8000/api/certificates/create \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com"}'
```

### Usando un proveedor específico

```bash
curl -X POST http://localhost:8000/api/certificates/create \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "domain": "example.com",
    "dns_provider": "vultr"
  }'
```

### Usando una cuenta específica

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

## Soporte multi-cuenta

CertMate soporta varias cuentas por proveedor DNS para entornos de empresa.

### Casos de uso

- **Separación de entornos**: Cuentas de producción, staging y DR
- **Multi-región**: Distintas cuentas para dominios US, UE, APAC
- **Aislamiento de permisos**: Cuentas de administrador, limitadas y de CI/CD

### Añadir varias cuentas

```bash
# Añadir cuenta de producción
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

# Añadir cuenta de staging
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

# Establecer producción por defecto (no hay un endpoint dedicado:
# "set_as_default" viaja con los datos de la cuenta)
curl -X PUT http://localhost:8000/api/dns/cloudflare/accounts/production \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"set_as_default": true}'
```

### Gestionar cuentas

```bash
# Listar todas las cuentas de un proveedor
curl -X GET http://localhost:8000/api/dns/cloudflare/accounts \
  -H "Authorization: Bearer YOUR_API_TOKEN"

# Actualizar una cuenta: los campos van en el primer nivel del cuerpo, no dentro
# de "config" como al crearla. Un campo que no se envía conserva su valor.
curl -X PUT http://localhost:8000/api/dns/cloudflare/accounts/staging \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Staging & Testing",
    "api_token": "new_staging_token"
  }'

# Eliminar una cuenta
curl -X DELETE http://localhost:8000/api/dns/cloudflare/accounts/old-account \
  -H "Authorization: Bearer YOUR_API_TOKEN"
```

### Estructura de configuración multi-cuenta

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

### Compatibilidad con versiones anteriores

Las configuraciones mono-cuenta existentes se migran automáticamente al formato multi-cuenta en el primer uso. No se requiere tiempo de inactividad ni migración manual.

La misma carga hace además tres cosas una sola vez, cada una registrada en el log:

- Se elimina una cuenta `default` vacía que una versión anterior creó para un proveedor sin credenciales ("Migrated from single-account configuration").
- Una credencial guardada junto a las `accounts` de un proveedor (el campo de token único de la página de ajustes la ponía ahí) se mueve a la cuenta `default`, que es donde la lee la emisión. Una cuenta `default` que ya tiene credenciales propias nunca se sobrescribe: la credencial plana se queda donde está y un aviso nombra al proveedor.
- Una cuenta `default` escrita solo con sus credenciales (así lo hace el asistente de configuración) recibe el nombre `Default <Provider> Account` y pasa a ser la cuenta predeterminada del proveedor si este no tiene ninguna.

Los proveedores DNS siguen en Ajustes > DNS cuando HTTP-01 es el desafío predeterminado: un certificado puede elegir DNS-01 sea cual sea el predeterminado, y un wildcard tiene que hacerlo.

---

## DNS multi-master y alias de dominio (delegación CNAME)

Cuando tu dominio está gestionado por varios proveedores DNS simultáneamente (configuración multi-master), utiliza la **delegación CNAME** estándar para centralizar la validación ACME DNS en un único proveedor.

### El problema

Con DNS multi-master (p. ej. deSEC + gcore), solo se puede configurar un proveedor DNS por solicitud de certificado, pero la validación ACME requiere crear registros TXT `_acme-challenge`.

### La solución

La validación por alias DNS funciona mediante delegación CNAME. Let's Encrypt sigue las cadenas CNAME durante la validación DNS-01; CertMate escribe el registro TXT requerido en el nombre de validación delegado.

1. **Crea un dominio de validación** en un proveedor soportado de primera clase (p. ej. `validation.example.org` en Cloudflare, PowerDNS, Route53 o ACME-DNS)
2. **Añade registros CNAME** en todos tus proveedores DNS apuntando al dominio de validación:
   ```dns
   _acme-challenge.example.com. 300 IN CNAME _acme-challenge.validation.example.org.
   ```
3. **Solicita el certificado** especificando el proveedor que gestiona el dominio de validación:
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

   Cuando `domain_alias` está definido con un proveedor soportado, CertMate utiliza un hook DNS manual de certbot para crear el registro TXT en `_acme-challenge.validation.example.org`. El CNAME garantiza que Let's Encrypt encuentre ese valor TXT al consultar `_acme-challenge.example.com`.

### Ventajas

- Funciona independientemente del proveedor DNS que sirva la consulta
- No se necesita sincronización entre proveedores
- Funciona con proveedores no soportados nativamente por CertMate (deSEC, gcore)
- Las credenciales de la API DNS se limitan exclusivamente al dominio de validación
- Implementado para los proveedores DNS de primera clase de CertMate; los proveedores genéricos de respaldo se rechazan hasta que existan adaptadores de alias dedicados

### Ejemplos por proveedor

Cloudflare, PowerDNS y Route53 utilizan todos la misma forma de solicitud:

```json
{
  "domain": "example.com",
  "dns_provider": "route53",
  "domain_alias": "validation.example.org"
}
```

Para **Route53**, CertMate encuentra la zona alojada del alias con una consulta SOA en vivo, de modo que una zona de validación delegada bajo un dominio registrado, como `acme-val.example.com` junto a `example.com` en la misma cuenta de AWS, es la que recibe el registro TXT. Si el host de CertMate no ve esa zona en DNS (DNS de horizonte dividido), o la cuenta también contiene una zona alojada privada con el mismo nombre, establece `hosted_zone_id` en la cuenta DNS de Route53 con el ID de la zona alojada que contiene el alias, por ejemplo `Z0123456789ABCDEFGHIJ`. CertMate escribe entonces en esa zona y no realiza ninguna búsqueda de zona; la cuenta necesita `route53:GetHostedZone` sobre ella. El campo solo se lee en el modo alias DNS: la emisión normal con `certbot-dns-route53` elige por sí misma la zona alojada pública más específica.

Para ACME-DNS, `domain_alias` debe coincidir exactamente con el `subdomain`/fulldomain de ACME-DNS configurado. CertMate actualiza ese registro ACME-DNS directamente y no intenta limpiarlo porque ACME-DNS almacena el último valor de validación.

Para **RFC2136** (BIND, Technitium y otros servidores con actualización dinámica), `domain_alias` escribe el TXT `_acme-challenge.<alias>` en la zona del alias mediante una actualización dinámica firmada con TSIG, usando los mismos `nameserver` / `tsig_key` / `tsig_secret` (y el `tsig_algorithm` opcional, HMAC-SHA512 por defecto) que la emisión normal. CertMate determina la zona a la que pertenece el nombre a partir del SOA del servidor, de modo que una sola clave TSIG puede servir a varias zonas, incluidos dominios gestionados externamente cuyos propietarios solo añadieron el CNAME de delegación:

```json
{
  "domain": "external.example.com",
  "dns_provider": "rfc2136",
  "domain_alias": "internal.example.net"
}
```

### Certificados wildcard con alias de dominio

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

Asegúrate de que el CNAME esté en su lugar antes de solicitar el certificado:

```dns
_acme-challenge.example.com. 300 IN CNAME _acme-challenge.validation.example.org.
```

### Resolución de problemas con alias de dominio

```bash
# Verificar la propagación del CNAME
dig @8.8.8.8 _acme-challenge.example.com CNAME +short
# Esperado: _acme-challenge.validation.example.org.

# Tras solicitar un certificado, verificar el registro TXT en el dominio de validación
dig _acme-challenge.validation.example.org TXT +short
# Esperado: un token de desafío ACME codificado en base64
```

---

## Variables de entorno

Define las credenciales del proveedor DNS mediante variables de entorno para los flujos de trabajo CI/CD:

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

### Prioridad de configuración (de mayor a menor)

1. Variables de entorno
2. Ajustes específicos del dominio
3. Ajustes de la cuenta por defecto
4. Ajuste global del proveedor
5. Valor por defecto del sistema (Cloudflare)

---

## Tiempos de propagación DNS

| Velocidad | Proveedores | Segundos |
|-----------|-------------|----------|
| Muy rápido | ACME-DNS | 30 |
| Rápido | Cloudflare, Route53, PowerDNS, DuckDNS | 60 |
| Medio | DigitalOcean, Linode, Google, ArvanCloud | 120 |
| Lento | Azure, Gandi, OVH | 180 |
| Muy lento | Namecheap | 300 |

---

## Características de seguridad

- **Enmascaramiento de credenciales** en la interfaz web y en las respuestas de la API
- **Permisos de archivo seguros** (600) para todos los archivos de credenciales
- **Validación del token API** antes de la creación del certificado
- **Soporte de variables de entorno** para flujos de trabajo CI/CD
- **Registro de auditoría** para todas las operaciones sobre proveedores DNS
- **Aislamiento de cuentas** — las credenciales de cada cuenta se almacenan por separado

---

## Arquitectura y guía para desarrolladores

### Clases principales

| Clase | Archivo | Propósito |
|-------|---------|-----------|
| `DNSManager` | `modules/core/dns_providers.py` | Gestión de configuración multi-cuenta |
| `CertificateManager` | `modules/core/certificates.py` | Creación de certificados con proveedores DNS |
| `SettingsManager` | `modules/core/settings.py` | Persistencia y migración de ajustes |
| `Utils` | `modules/core/utils.py` | Generación y validación de archivos de credenciales |

### Métodos de almacenamiento de credenciales

1. **Archivo de ajustes** (`data/settings.json`) — el más habitual
2. **Variables de entorno** — para CI/CD
3. **Archivos de configuración temporales** (`letsencrypt/config/[provider].ini`) — creados durante las solicitudes de certificado, eliminados después

### Añadir un nuevo proveedor DNS

1. Añade el plugin a `requirements.txt`: `certbot-dns-newprovider`
2. Crea una función de configuración en `modules/core/utils.py`
3. Añade la definición de credenciales en `utils.py`
4. Impórtalo y gestiónalo en `modules/core/certificates.py`
5. Añádelo a la lista de proveedores soportados en `modules/core/settings.py`
6. Actualiza la documentación

Consulta la [Guía de arquitectura](./architecture.md) para los detalles completos de implementación.

---

## Resolución de problemas

### Problemas frecuentes

| Error | Solución |
|-------|----------|
| `DNS provider '<provider>' account '<id>' not configured` | La cuenta que indica el certificado no tiene credenciales guardadas. Añádelas en Ajustes o elige una cuenta existente |
| "Certificate creation failed" | Comprueba los permisos DNS y la propiedad del dominio |
| `The certbot plugin '<plugin>' is not installed` | Ejecuta `pip install certbot-<plugin>` o reconstruye la imagen Docker con `REQUIREMENTS_FILE=requirements.txt` |
| "Provider detection failing" | Comprueba el campo `dns_provider` en los ajustes del dominio |

### Modo de depuración

```bash
# Ejecutando app.py directamente: usa el flag. --log-level vale INFO
# por defecto y prevalece sobre CERTMATE_LOG_LEVEL.
python app.py --log-level DEBUG

# Docker / gunicorn: define la variable de entorno, por ejemplo en .env
CERTMATE_LOG_LEVEL=DEBUG
```

### Probar la configuración del proveedor

```bash
curl -X GET http://localhost:8000/api/settings/dns-providers \
  -H "Authorization: Bearer YOUR_API_TOKEN"
```

---

## Guía de migración

### De un proveedor único a múltiples proveedores

Las configuraciones existentes permanecen sin cambios. Simplemente añade nuevos proveedores:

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

### Usar distintos proveedores por certificado

```bash
# Cloudflare para un dominio
curl -X POST http://localhost:8000/api/certificates/create \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com", "dns_provider": "cloudflare"}'

# Route53 para otro
curl -X POST http://localhost:8000/api/certificates/create \
  -H "Authorization: Bearer YOUR_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"domain": "test.org", "dns_provider": "route53"}'
```

---

<div align="center">

[← Volver a la documentación](./README.md) • [Instalación →](./installation.md) • [Proveedores CA →](./ca-providers.md)

</div>
