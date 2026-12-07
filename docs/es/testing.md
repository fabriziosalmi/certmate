# Guía de pruebas

<!-- CERTMATE-TRANSLATED-FROM 6822b0927081549f -->

Esta guía cubre el framework de pruebas de CertMate, incluyendo pruebas unitarias, pruebas de integración y validación de endpoints API.

---

## Inicio rápido

```bash
# Activar el entorno virtual
source .venv/bin/activate

# Instalar las dependencias de prueba
pip install -r requirements-test.txt

# Ejecutar todas las pruebas. La expresión de marcadores no es opcional:
# un `pytest` a secas ejecuta también la suite Playwright `ui` en este
# proceso y las pruebas `network` contra CA reales. CONTRIBUTING.md explica por qué.
pytest -m "not ui and not network"

# Ejecutar las pruebas con cobertura
pytest --cov=modules --cov-report=html
```

---

## Estructura de las pruebas

```
Root directory:
  conftest.py                              # Dirige la recolección a tests/
  pytest.ini                               # Configuración y marcadores de prueba
  tests/
    conftest.py                            # Fixtures compartidas
    test_*.py                              # Un archivo por comportamiento, con su nombre
```

---

## Ejecución de las pruebas

### Comandos comunes

```bash
# Ejecutar todas las pruebas. La expresión de marcadores no es opcional:
# un `pytest` a secas ejecuta también la suite Playwright `ui` en este
# proceso y las pruebas `network` contra CA reales. CONTRIBUTING.md explica por qué.
pytest -m "not ui and not network"

# Ejecutar con salida detallada
pytest -v

# Ejecutar un archivo de prueba específico
pytest tests/test_domain_alias.py

# Ejecutar una función de prueba específica
pytest tests/test_domain_alias.py::test_domain_alias_all_core_providers_use_manual_hook -v -s

# Ejecutar pruebas que coincidan con un patrón
pytest -k "dns_provider"

# Ejecutar con informe de cobertura
pytest --cov=modules --cov-report=html
open htmlcov/index.html
```

### Con Make

```bash
make test              # Todo excepto las suites ui y e2e
make test-unit         # Solo pruebas unitarias
make test-integration  # Solo pruebas de integración
make test-coverage     # Pruebas con cobertura
make check             # Todas las verificaciones de calidad
```

---

## Categorías de pruebas

Las pruebas están organizadas con marcadores de pytest:

```bash
# Pruebas unitarias (rápidas, sin servicios externos)
pytest -m "not integration and not slow"

# Pruebas de integración
pytest -m integration

# Pruebas de API
pytest -m api

# Pruebas de proveedores DNS
pytest -m dns

# Pruebas de extremo a extremo (requieren servidor en ejecución)
pytest -m e2e
```

### E2E sin Docker

Por defecto, las fixtures e2e construyen la imagen Docker y gestionan un contenedor
para toda la sesión. Cuando Docker no está disponible (sandbox de CI,
redes restringidas), apunte la suite a una instancia ya en ejecución:

```bash
# Terminal 1: ejecute CertMate como prefiera
gunicorn --bind 127.0.0.1:18888 --workers 1 --threads 8 --timeout 300 app:app

# Terminal 2: apunte a esa instancia (omite toda la gestión del ciclo de vida Docker)
CERTMATE_E2E_BASE_URL=http://localhost:18888 pytest -m "e2e and not ui"
```

Las pruebas de emisión real necesitan además `CLOUDFLARE_API_TOKEN` y un
`CERTMATE_TEST_DOMAIN` que usted controle, y consumen certificados reales de
Let's Encrypt — se omiten automáticamente cuando el token no está presente. La
instancia destino debe arrancar desde un directorio de datos limpio: las pruebas
e2e asumen un estado de primer arranque, por lo que reutilizarla entre ejecuciones
provoca fallos relacionados con la autenticación.

---

## Pruebas de endpoints API

### Ejecutar la suite de pruebas

La suite es pytest, dividida por marcadores (véase `pytest.ini`): `unit`, `integration`, `api`, `dns`, `e2e` (requiere un servidor en ejecución), `ui` (Playwright, requiere un navegador y un contenedor).

```bash
make test                # todo excepto las suites ui y e2e
make test-unit
make test-coverage       # --cov=modules, informes HTML y XML

# O directamente, p. ej. todo lo que no necesita navegador:
pytest -m "not ui"
pytest -m "not ui and not e2e" -q
```

La CI ejecuta `pytest -m "not ui and not network"` con un mínimo de cobertura; la suite de UI se ejecuta en su propio workflow, las comprobaciones de que las CA son alcanzables se ejecutan con una programación semanal (como comprobación obligatoria pondrían en rojo cada PR por la caída del servicio de otro), y la puerta de extremo a extremo con certificados reales se ejecuta contra Let's Encrypt staging antes de una release.

### Endpoints probados

| Categoría | Endpoints |
|-----------|-----------|
| **Salud** | `GET /api/health`, `GET /health` |
| **Ajustes** | `GET /api/settings`, `GET /api/settings/dns-providers`, `POST /api/settings` |
| **Certificados** | `GET /api/certificates`, `POST /api/certificates/create`, download, renew |
| **Cache** | `GET /api/cache/stats`, `POST /api/cache/clear` |
| **Copia de seguridad** | `GET /api/backups`, `POST /api/backups/create` |
| **Interfaz web** | `/`, `/settings`, `/help`, `/docs/`, `/api/swagger.json` |

### Códigos de estado esperados

- **200/201**: Éxito
- **400/422**: Errores de validación esperados (normales para payloads de prueba)
- **404**: Esperado para recursos inexistentes
- **401**: Token API inválido o ausente
- **500**: Error de la aplicación (investigar)

---

## Escritura de pruebas

### Estructura de prueba

```python
import pytest
from unittest.mock import patch, MagicMock

def test_function_name(client, sample_settings):
    """Test description."""
    # Arrange
    setup_data = {...}

    # Act
    response = client.get('/api/endpoint')

    # Assert
    assert response.status_code == 200
    assert 'expected_key' in response.json()
```

### Uso de fixtures

```python
def test_with_app_context(app):
    """Test that requires app context."""
    with app.app_context():
        pass

def test_api_endpoint(client):
    """Test API endpoint."""
    response = client.get('/api/test')
    assert response.status_code == 200

def test_with_mock_data(mock_certificate_data):
    """Test with mock data."""
    assert mock_certificate_data['domain'] == 'test.example.com'
```

### Simulación de servicios externos

```python
@patch('app.requests.get')
def test_external_api(mock_get, client):
    """Test external API call."""
    mock_get.return_value.json.return_value = {'status': 'success'}
    response = client.post('/api/certificate/request')
    assert response.status_code == 200
```

---

## Integración continua

### GitHub Actions

El pipeline de CI se ejecuta en cada push y pull request:

1. **Múltiples versiones de Python**: Pruebas en Python 3.12 y 3.14
2. **Calidad de código**: Linting con flake8
3. **Seguridad**: Escaneo con bandit
4. **Pruebas**: Suite completa con cobertura
5. **Docker**: Prueba del build de Docker
6. **Cobertura**: Envío a Codecov

### Antes de hacer push

Este repositorio no tiene configuración de pre-commit; ejecute las mismas puertas que la CI:

```bash
make lint      # flake8 (el conjunto con el que falla la CI) y los presupuestos de complejidad y de excepciones
make security  # bandit, severidad media y superior
make check     # lint + security + pruebas (la selección de la puerta de release)
make ci        # el job de pruebas de la CI: requiere Docker y Node
```

Una release ejecuta bastante más: véase `scripts/release.sh`, que exige flake8, bandit, las suites unitaria y de integración, la suite de UI con Playwright, un certificado real emitido contra Let's Encrypt staging y una build de Docker.

---

## Requisitos de cobertura

- CI impone un mínimo del **75%** sobre `modules/` (`--cov-fail-under`, un
  trinquete: súbalo, nunca lo baje para que pase una build). El número actual
  está cómodamente por encima.
- Todas las funcionalidades nuevas deben incluir pruebas.

---

## Buenas prácticas

### Hacer

- Escribir pruebas para todas las nuevas funcionalidades
- Usar nombres de prueba descriptivos
- Probar tanto los casos de éxito como los de fallo
- Simular las dependencias externas
- Usar los marcadores de prueba adecuados
- Mantener las pruebas aisladas e independientes

### No hacer

- Probar detalles de implementación
- Usar claves API reales en las pruebas
- Hacer que las pruebas dependan unas de otras
- Ignorar los fallos de prueba
- Dejar de escribir pruebas para código "simple"

---

## Depuración de pruebas

```bash
# Detallado con sentencias print
pytest -v -s

# Depurar una prueba específica
pytest test_api.py::test_specific -v -s

# Usar pdb
def test_debug_example():
    import pdb; pdb.set_trace()
    # Código de prueba aquí
```

---

## Pruebas de rendimiento

```python
import pytest
import concurrent.futures

@pytest.mark.slow
def test_api_load(client):
    """Test API under load."""
    def make_request():
        return client.get('/api/certificates')

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        futures = [executor.submit(make_request) for _ in range(100)]
        responses = [f.result() for f in futures]

    assert all(r.status_code == 200 for r in responses)
```

---

## Fuzzing

`fuzz/name_scope.py` es un harness de [Atheris](https://github.com/google/atheris) para la regla
detrás de GHSA-rgmr-28xv-x42h: un nombre que el ámbito de una clave API acepta se emite como un nombre de ese
ámbito. Para cada entrada ejecuta lo que una creación hace con un nombre solicitado, consulta la comprobación de ámbito real
y juzga el nombre que se emitiría con un oráculo escrito en el harness.

- `fuzz/corpus/name_scope/` contiene las semillas: las formas de nombre que acepta `validate_domain`
  (nombre simple, comodín, URL con una ruta, un puerto o una query, `user@`, un punto final).
- `fuzz/regressions/name_scope/` contiene entradas que rompían v2.60.0, la versión anterior a la corrección.
- `tests/test_the_name_scope_fuzz_property.py` ejecuta la misma comprobación sobre ambos directorios en
  la suite ordinaria, sin Atheris, y muestra que falla en cada entrada de regresión
  cuando se quitan las dos capas de la corrección.

Atheris publica wheels solo para Linux x86_64. En un Mac, ejecútelo en Docker:

```bash
docker run --rm --platform linux/amd64 -v "$PWD:/src:ro" -w /src python:3.12-slim sh -c '
  python -m pip install -q --require-hashes -r requirements-build.lock &&
  pip install -q --require-hashes -r requirements.lock -r requirements-fuzz.lock &&
  mkdir -p /tmp/corpus && cp fuzz/corpus/name_scope/* /tmp/corpus/ &&
  python fuzz/name_scope.py /tmp/corpus fuzz/regressions/name_scope \
    -dict=fuzz/name_scope.dict -max_len=256 -len_control=0 -use_value_profile=1 \
    -max_total_time=120 -artifact_prefix=/tmp/'
```

Un fallo imprime la entrada y `AssertionError: '<input>' passes the scope check for
[...] and is issued as '<name>'`. Trátelo como una posible vulnerabilidad: infórmelo como
indica SECURITY.md, no en un issue público.

El workflow `Fuzz` (`.github/workflows/fuzz.yml`) ejecuta el harness cada noche durante 15
minutos, y durante 2 minutos en una pull request que toca `fuzz/`, `auth.py`,
`cert_service.py` o `utils.py`. Los logs y artefactos del repositorio son públicos, así que se ejecuta
a través de `fuzz/run_silently.sh`: lo que imprime el fuzzer va a un log temporal, y un
hallazgo hace fallar el job con una frase que no nombra ninguna entrada. El log y la entrada se
cifran con [age](https://age-encryption.org) para la clave del mantenedor en
`fuzz/crash-recipient.txt` y se suben como el artefacto `fuzz-finding`. El mantenedor
lo lee con:

```bash
age -d -i ~/.config/certmate-fuzz.key fuzz-finding.age | tar -xzf -
```

---

## Códigos de salida

- **0**: Todas las pruebas superadas
- **1**: Algunas pruebas han fallado

---

<div align="center">

[← Volver a la documentación](./README.md) • [Arquitectura →](./architecture.md) • [Referencia de API →](./api.md)

</div>
