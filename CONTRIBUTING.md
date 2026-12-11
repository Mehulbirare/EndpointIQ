# Contributing to EndpointIQ

Thank you for your interest in contributing to **EndpointIQ**!

## Development Setup

1. Clone the repository and create a Python 3.10+ virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .\.venv\Scripts\Activate.ps1
```

2. Install EndpointIQ in editable mode with development dependencies:

```bash
pip install -e ".[dev]"
```

3. Run linting, formatting checks, and tests before submitting a pull request:

```bash
ruff check endpointiq tests
ruff format --check endpointiq tests
pytest --cov=endpointiq --cov-report=term-missing
```

## Coding Standards

- Add type hints across all public and internal modules (`Python 3.10+`).
- Write concise docstrings for modules, classes, and public methods.
- Follow PEP 8 and keep formatting consistent with `ruff`.
- Keep synchronous and asynchronous I/O paths cleanly separated (`SyncHttpClient` vs `AsyncHttpClient`, `check_all` vs `acheck_all`, `monitor` vs `amonitor`).
- Never log, persist, or expose credentials, API keys, or sensitive response bodies.
- Write focused Pytest tests using `httpx.MockTransport`, mocked SMTP/webhooks, or ephemeral local HTTP servers (`127.0.0.1` with `allow_private_networks=True`). Do not depend on live external APIs in tests.

## Pull Request Process

1. Create a feature branch from `main`.
2. Add or update unit/integration tests covering your changes.
3. Update `README.md` or `docs/` if public APIs or CLI flags change.
4. Ensure `ruff check` and `pytest` pass with all assertions green.
