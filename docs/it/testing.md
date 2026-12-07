# Guida ai test

<!-- CERTMATE-TRANSLATED-FROM 6822b0927081549f -->

Questa guida descrive il framework di test di CertMate, inclusi unit test, test di integrazione e la validazione degli endpoint API.

---

## Avvio rapido

```bash
# Attivare l'ambiente virtuale
source .venv/bin/activate

# Installare le dipendenze di test
pip install -r requirements-test.txt

# Eseguire tutti i test. L'espressione dei marcatori non è facoltativa:
# un `pytest` nudo esegue anche la suite Playwright `ui` in questo processo
# e i test `network` contro CA reali. CONTRIBUTING.md spiega perché.
pytest -m "not ui and not network"

# Eseguire i test con la copertura
pytest --cov=modules --cov-report=html
```

---

## Struttura dei test

```
Root directory:
  conftest.py                              # Indirizza la raccolta su tests/
  pytest.ini                               # Configurazione e marcatori di test
  tests/
    conftest.py                            # Fixture condivise
    test_*.py                              # Un file per comportamento, che ne porta il nome
```

---

## Esecuzione dei test

### Comandi comuni

```bash
# Eseguire tutti i test. L'espressione dei marcatori non è facoltativa:
# un `pytest` nudo esegue anche la suite Playwright `ui` in questo processo
# e i test `network` contro CA reali. CONTRIBUTING.md spiega perché.
pytest -m "not ui and not network"

# Eseguire con output dettagliato
pytest -v

# Eseguire un file di test specifico
pytest tests/test_domain_alias.py

# Eseguire una funzione di test specifica
pytest tests/test_domain_alias.py::test_domain_alias_all_core_providers_use_manual_hook -v -s

# Eseguire i test corrispondenti a un pattern
pytest -k "dns_provider"

# Eseguire con rapporto di copertura
pytest --cov=modules --cov-report=html
open htmlcov/index.html
```

### Con Make

```bash
make test              # Tutto tranne le suite ui ed e2e
make test-unit         # Solo unit test
make test-integration  # Solo test di integrazione
make test-coverage     # Test con copertura
make check             # Tutte le verifiche qualità
```

---

## Categorie di test

I test sono organizzati con i marcatori pytest:

```bash
# Unit test (veloci, senza servizi esterni)
pytest -m "not integration and not slow"

# Test di integrazione
pytest -m integration

# Test API
pytest -m api

# Test dei provider DNS
pytest -m dns

# Test end-to-end (richiedono un server in esecuzione)
pytest -m e2e
```

### E2E senza Docker

Per impostazione predefinita, le fixture e2e costruiscono l'immagine Docker e gestiscono un container
per tutta la sessione. Quando Docker non è disponibile (sandbox CI,
reti con restrizioni), puntare la suite su un'istanza già in esecuzione:

```bash
# Terminale 1: avviare CertMate come si preferisce
gunicorn --bind 127.0.0.1:18888 --workers 1 --threads 8 --timeout 300 app:app

# Terminale 2: puntare all'istanza (salta tutta la gestione del ciclo di vita Docker)
CERTMATE_E2E_BASE_URL=http://localhost:18888 pytest -m "e2e and not ui"
```

I test di emissione reale richiedono inoltre `CLOUDFLARE_API_TOKEN` e un
`CERTMATE_TEST_DOMAIN` sotto il proprio controllo, e consumano certificati
Let's Encrypt reali; vengono saltati automaticamente quando il token è assente.
L'istanza di destinazione deve avviarsi da una directory dati pulita: i test e2e
presuppongono uno stato di primo avvio, quindi il riutilizzo tra esecuzioni provoca
errori legati all'autenticazione.

---

## Test degli endpoint API

### Eseguire la suite di test

La suite è pytest, suddivisa per marcatore (vedi `pytest.ini`): `unit`, `integration`, `api`, `dns`, `e2e` (richiede un server in esecuzione), `ui` (Playwright, richiede un browser e un container).

```bash
make test                # tutto tranne le suite ui ed e2e
make test-unit
make test-coverage       # --cov=modules, report HTML + XML

# Oppure direttamente, ad esempio tutto ciò che non richiede un browser:
pytest -m "not ui"
pytest -m "not ui and not e2e" -q
```

La CI esegue `pytest -m "not ui and not network"` con una soglia minima di copertura; la suite UI gira in un workflow a parte, i controlli di raggiungibilità delle CA girano ogni settimana (come controllo obbligatorio renderebbero rossa ogni PR per il guasto di qualcun altro), e il gate end-to-end con certificati reali gira contro Let's Encrypt staging prima di una release.

### Endpoint testati

| Categoria | Endpoint |
|-----------|----------|
| **Salute** | `GET /api/health`, `GET /health` |
| **Impostazioni** | `GET /api/settings`, `GET /api/settings/dns-providers`, `POST /api/settings` |
| **Certificati** | `GET /api/certificates`, `POST /api/certificates/create`, download, renew |
| **Cache** | `GET /api/cache/stats`, `POST /api/cache/clear` |
| **Backup** | `GET /api/backups`, `POST /api/backups/create` |
| **Interfaccia Web** | `/`, `/settings`, `/help`, `/docs/`, `/api/swagger.json` |

### Codici di stato attesi

- **200/201**: Successo
- **400/422**: Errori di validazione attesi (normali per i payload di test)
- **404**: Atteso per risorse inesistenti
- **401**: Token API non valido o assente
- **500**: Bug dell'applicazione (da investigare)

---

## Scrittura dei test

### Struttura di un test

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

### Utilizzo delle fixture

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

### Simulazione di servizi esterni

```python
@patch('app.requests.get')
def test_external_api(mock_get, client):
    """Test external API call."""
    mock_get.return_value.json.return_value = {'status': 'success'}
    response = client.post('/api/certificate/request')
    assert response.status_code == 200
```

---

## Integrazione continua

### GitHub Actions

La pipeline CI viene eseguita ad ogni push e pull request:

1. **Versioni Python multiple**: Test su Python 3.12 e 3.14
2. **Qualità del codice**: Linting con flake8
3. **Sicurezza**: Scansione con bandit
4. **Test**: Suite completa con copertura
5. **Docker**: Test della build Docker
6. **Copertura**: Caricamento su Codecov

### Prima di fare push

Questo repository non ha una configurazione pre-commit; eseguire gli stessi gate che esegue la CI:

```bash
make lint      # flake8 (l'insieme su cui la CI fallisce) e i budget di complessità ed eccezioni
make security  # bandit, severità media e superiore
make check     # lint + security + test (la selezione del gate di release)
make ci        # il job di test della CI: richiede Docker e Node
```

Una release esegue molto di più: vedi `scripts/release.sh`, che fa da gate su flake8, bandit, le suite unit e di integrazione, la suite UI Playwright, un certificato reale emesso contro Let's Encrypt staging e una build Docker.

---

## Requisiti di copertura

- La CI impone un minimo del **75%** su `modules/` (`--cov-fail-under`, un
  cricchetto: alzarlo, mai abbassarlo per far passare una build). Il numero
  attuale è comodamente sopra.
- Tutte le nuove funzionalità devono includere test.

---

## Buone pratiche

### Da fare

- Scrivere test per tutte le nuove funzionalità
- Usare nomi di test descrittivi
- Testare sia i casi di successo che quelli di fallimento
- Simulare le dipendenze esterne
- Usare i marcatori di test appropriati
- Mantenere i test isolati e indipendenti

### Da non fare

- Non testare i dettagli di implementazione
- Non usare chiavi API reali nei test
- Non rendere i test dipendenti gli uni dagli altri
- Non ignorare i fallimenti dei test
- Non saltare la scrittura di test per il codice "semplice"

---

## Debug dei test

```bash
# Output dettagliato con istruzioni print
pytest -v -s

# Debug di un test specifico
pytest test_api.py::test_specific -v -s

# Utilizzo di pdb
def test_debug_example():
    import pdb; pdb.set_trace()
    # Test code here
```

---

## Test di prestazioni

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

`fuzz/name_scope.py` è un harness [Atheris](https://github.com/google/atheris) per la regola
dietro GHSA-rgmr-28xv-x42h: un nome che lo scope di una chiave API accetta viene emesso come un nome in quello
scope. Per ogni input esegue ciò che una create fa a un nome richiesto, interroga il vero controllo di scope
e giudica il nome che verrebbe emesso con un oracolo scritto nell'harness.

- `fuzz/corpus/name_scope/` contiene i semi: le forme di nome che `validate_domain` accetta
  (nome semplice, wildcard, URL con un percorso, una porta o una query, `user@`, un punto finale).
- `fuzz/regressions/name_scope/` contiene input che rompevano v2.60.0, la release prima della correzione.
- `tests/test_the_name_scope_fuzz_property.py` esegue lo stesso controllo su entrambe le directory nella
  suite ordinaria, senza Atheris, e mostra che fallisce su ogni input di regressione
  quando entrambi i livelli della correzione vengono tolti.

Atheris pubblica wheel solo per Linux x86_64. Su un Mac, eseguilo in Docker:

```bash
docker run --rm --platform linux/amd64 -v "$PWD:/src:ro" -w /src python:3.12-slim sh -c '
  python -m pip install -q --require-hashes -r requirements-build.lock &&
  pip install -q --require-hashes -r requirements.lock -r requirements-fuzz.lock &&
  mkdir -p /tmp/corpus && cp fuzz/corpus/name_scope/* /tmp/corpus/ &&
  python fuzz/name_scope.py /tmp/corpus fuzz/regressions/name_scope \
    -dict=fuzz/name_scope.dict -max_len=256 -len_control=0 -use_value_profile=1 \
    -max_total_time=120 -artifact_prefix=/tmp/'
```

Un fallimento stampa l'input e `AssertionError: '<input>' passes the scope check for
[...] and is issued as '<name>'`. Trattalo come una possibile vulnerabilità: segnalalo come
indica SECURITY.md, non in una issue pubblica.

Il workflow `Fuzz` (`.github/workflows/fuzz.yml`) esegue l'harness ogni notte per 15
minuti, e per 2 minuti su una pull request che tocca `fuzz/`, `auth.py`,
`cert_service.py` o `utils.py`. I log e gli artifact del repository sono pubblici, quindi passa
per `fuzz/run_silently.sh`: ciò che il fuzzer stampa va in un log temporaneo, e una
scoperta fa fallire il job con una frase che non nomina alcun input. Il log e l'input sono
cifrati con [age](https://age-encryption.org) verso la chiave del maintainer in
`fuzz/crash-recipient.txt` e caricati come artifact `fuzz-finding`. Il maintainer
lo legge con:

```bash
age -d -i ~/.config/certmate-fuzz.key fuzz-finding.age | tar -xzf -
```

---

## Codici di uscita

- **0**: Tutti i test superati
- **1**: Alcuni test falliti

---

<div align="center">

[← Torna alla documentazione](./README.md) • [Architettura →](./architecture.md) • [Riferimento API →](./api.md)

</div>
