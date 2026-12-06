# Testing Guide

This guide covers CertMate's testing framework, including unit tests, integration tests, and API endpoint validation.

---

## Quick Start

```bash
# Activate virtual environment
source .venv/bin/activate

# Install test dependencies
pip install -r requirements-test.txt

# Run all tests. The marker expression is not optional: a bare `pytest`
# also runs the Playwright `ui` suite in this process and the `network`
# tests against live CAs. CONTRIBUTING.md explains why.
pytest -m "not ui and not network"

# Run tests with coverage
pytest --cov=modules --cov-report=html
```

---

## Test Structure

```
Root directory:
  conftest.py                              # Points collection at tests/
  pytest.ini                               # Test configuration and markers
  tests/
    conftest.py                            # Shared fixtures
    test_*.py                              # One file per behaviour, named for it
```

---

## Running Tests

### Common Commands

```bash
# Run all tests. The marker expression is not optional: a bare `pytest`
# also runs the Playwright `ui` suite in this process and the `network`
# tests against live CAs. CONTRIBUTING.md explains why.
pytest -m "not ui and not network"

# Run with verbose output
pytest -v

# Run a specific test file
pytest tests/test_domain_alias.py

# Run a specific test function
pytest tests/test_domain_alias.py::test_domain_alias_all_core_providers_use_manual_hook -v -s

# Run tests matching a pattern
pytest -k "dns_provider"

# Run with coverage report
pytest --cov=modules --cov-report=html
open htmlcov/index.html
```

### Using Make

```bash
make test              # Everything except the ui and e2e suites
make test-unit         # Unit tests only
make test-integration  # Integration tests only
make test-coverage     # Tests with coverage
make check             # All quality checks
```

---

## Test Categories

Tests are organized with pytest markers:

```bash
# Unit tests (fast, no external services)
pytest -m "not integration and not slow"

# Integration tests
pytest -m integration

# API tests
pytest -m api

# DNS provider tests
pytest -m dns

# End-to-end tests (require running server)
pytest -m e2e
```

### E2E without Docker

By default the e2e fixtures build the Docker image and manage a container
for the whole session. When Docker isn't available (CI sandboxes,
restricted networks), point the suite at an already-running instance:

```bash
# Terminal 1: run CertMate however you like
gunicorn --bind 127.0.0.1:18888 --workers 1 --threads 8 --timeout 300 app:app

# Terminal 2: target it (skips all Docker lifecycle management)
CERTMATE_E2E_BASE_URL=http://localhost:18888 pytest -m "e2e and not ui"
```

The real-issuance tests additionally need `CLOUDFLARE_API_TOKEN` and a
`CERTMATE_TEST_DOMAIN` you control, and burn real Let's Encrypt
certificates — they skip automatically when the token is absent. The
target instance must start from a clean data directory: e2e tests assume
first-boot state, so reuse across runs causes auth-dependent failures.

---

## API Endpoint Testing

### Running the test suite

The suite is pytest, split by marker (see `pytest.ini`): `unit`,
`integration`, `api`, `dns`, `e2e` (needs a running server), `ui`
(Playwright, needs a browser and a container).

```bash
make test                # everything except the ui and e2e suites
make test-unit
make test-coverage       # --cov=modules, HTML + XML reports

# Or directly, e.g. everything that does not need a browser:
pytest -m "not ui"
pytest -m "not ui and not e2e" -q
```

CI runs `pytest -m "not ui and not network"` with a coverage floor; the UI
suite runs in its own workflow, the CA-reachability checks run on a weekly
schedule (as a required check they would turn every PR red on someone else's
outage), and the real-certificate end-to-end gate runs against Let's Encrypt
staging before a release.

### Tested Endpoints

| Category | Endpoints |
|----------|-----------|
| **Health** | `GET /api/health`, `GET /health` |
| **Settings** | `GET /api/settings`, `GET /api/settings/dns-providers`, `POST /api/settings` |
| **Certificates** | `GET /api/certificates`, `POST /api/certificates/create`, download, renew |
| **Cache** | `GET /api/cache/stats`, `POST /api/cache/clear` |
| **Backup** | `GET /api/backups`, `POST /api/backups/create` |
| **Web Interface** | `/`, `/settings`, `/help`, `/docs/`, `/api/swagger.json` |

### Expected Status Codes

- **200/201**: Success
- **400/422**: Expected validation errors (normal for test payloads)
- **404**: Expected for non-existent resources
- **401**: Invalid/missing API token
- **500**: Application bug (investigate)

---

## Writing Tests

### Test Structure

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

### Using Fixtures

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

### Mocking External Services

```python
@patch('app.requests.get')
def test_external_api(mock_get, client):
    """Test external API call."""
    mock_get.return_value.json.return_value = {'status': 'success'}
    response = client.post('/api/certificate/request')
    assert response.status_code == 200
```

---

## Continuous Integration

### GitHub Actions

The CI pipeline runs on every push and pull request:

1. **Multiple Python Versions**: Tests on Python 3.12 and 3.14
2. **Code Quality**: Linting with flake8
3. **Security**: Scanning with bandit
4. **Tests**: Full test suite with coverage
5. **Docker**: Test Docker build
6. **Coverage**: Upload to Codecov

### Before pushing

There is no pre-commit configuration in this repository; run the same gates CI
runs:

```bash
make lint      # flake8 (the set CI fails on) and the complexity and exception budgets
make security  # bandit, medium severity and above
make check     # lint + security + tests (the selection the release gate runs)
make ci        # the CI test job: needs Docker and Node
```

A release runs considerably more — see `scripts/release.sh`, which gates on
flake8, bandit, the unit and integration suites, the Playwright UI suite, a
real certificate issued against Let's Encrypt staging, and a Docker build.

---

## Coverage Requirements

- CI enforces a floor of **75%** over `modules/` (`--cov-fail-under`, a ratchet
  — raise it, never lower it to make a build pass). The number today is
  comfortably above it.
- All new features must include tests.

---

## Best Practices

### Do

- Write tests for all new features
- Use descriptive test names
- Test both success and failure cases
- Mock external dependencies
- Use appropriate test markers
- Keep tests isolated and independent

### Don't

- Test implementation details
- Use real API keys in tests
- Make tests dependent on each other
- Ignore test failures
- Skip writing tests for "simple" code

---

## Debugging Tests

```bash
# Verbose with print statements
pytest -v -s

# Debug specific test
pytest test_api.py::test_specific -v -s

# Using pdb
def test_debug_example():
    import pdb; pdb.set_trace()
    # Test code here
```

---

## Performance Testing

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

`fuzz/name_scope.py` is an [Atheris](https://github.com/google/atheris) harness for the rule
behind GHSA-rgmr-28xv-x42h: a name an API key's scope accepts is issued as a name in that
scope. For each input it runs what a create does to a requested name, asks the real scope
check, and judges the name that would be issued with an oracle written in the harness.

- `fuzz/corpus/name_scope/` holds the seeds: the shapes of name `validate_domain` accepts
  (bare, wildcard, URL with a path, a port or a query, `user@`, a final dot).
- `fuzz/regressions/name_scope/` holds inputs that broke v2.60.0, the release before the fix.
- `tests/test_the_name_scope_fuzz_property.py` runs the same check on both directories in
  the ordinary suite, without Atheris, and shows that it fails on every regression input
  once both layers of the fix are taken out.

Atheris publishes wheels for Linux x86_64 only. On a Mac, run it in Docker:

```bash
docker run --rm --platform linux/amd64 -v "$PWD:/src:ro" -w /src python:3.12-slim sh -c '
  python -m pip install -q --require-hashes -r requirements-build.lock &&
  pip install -q --require-hashes -r requirements.lock -r requirements-fuzz.lock &&
  mkdir -p /tmp/corpus && cp fuzz/corpus/name_scope/* /tmp/corpus/ &&
  python fuzz/name_scope.py /tmp/corpus fuzz/regressions/name_scope \
    -dict=fuzz/name_scope.dict -max_len=256 -len_control=0 -use_value_profile=1 \
    -max_total_time=120 -artifact_prefix=/tmp/'
```

A failure prints the input and `AssertionError: '<input>' passes the scope check for
[...] and is issued as '<name>'`. Treat it as a possible vulnerability: report it as
SECURITY.md says, not in a public issue.

The `Fuzz` workflow (`.github/workflows/fuzz.yml`) runs the harness every night for 15
minutes, and for 2 minutes on a pull request that touches `fuzz/`, `auth.py`,
`cert_service.py` or `utils.py`. The repository's logs and artifacts are public, so it runs
through `fuzz/run_silently.sh`: what the fuzzer prints goes to a temporary log, and a
finding fails the job with a sentence that names no input. The log and the input are
encrypted with [age](https://age-encryption.org) to the maintainer's key in
`fuzz/crash-recipient.txt` and uploaded as the artifact `fuzz-finding`. The maintainer
reads it with:

```bash
age -d -i ~/.config/certmate-fuzz.key fuzz-finding.age | tar -xzf -
```

---

## Exit Codes

- **0**: All tests passed
- **1**: Some tests failed

---

<div align="center">

[← Back to Documentation](./README.md) • [Architecture →](./architecture.md) • [API Reference →](./api.md)

</div>
