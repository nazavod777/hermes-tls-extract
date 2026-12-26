# Contributing

Thanks for contributing to `hermes-tls-extract`. For security vulnerabilities, please follow [`SECURITY.md`](SECURITY.md) instead of opening a public issue.

## Development Setup

Requirements: **Python 3.11+** (tested on 3.11, 3.12, and 3.13).

```bash
git clone https://github.com/nazavod777/hermes-tls-extract.git
cd hermes-tls-extract
pip install -e ".[dev]"
pip install -e ".[fast-pdf]"   # optional: PyMuPDF acceleration for PDF tests
```

## Verification Gate

Run the offline lint and test suite before opening a pull request (no network access required):

```bash
ruff check __init__.py tls_extract tests
pytest
```

The live fingerprint suite is opt-in and runs only when explicitly requested:

```bash
pytest -m live tests/live
```

## Single Sources of Truth

Keep changes anchored to the canonical modules rather than duplicating definitions:

- Config fields and defaults: [`tls_extract/models.py`](tls_extract/models.py)
- Env vars and precedence: [`tls_extract/config.py`](tls_extract/config.py)
- Hermes plugin manifest and schema: [`plugin.yaml`](plugin.yaml)
- CLI commands and atomic config writer: [`tls_extract/cli.py`](tls_extract/cli.py)

## Guardrails & Repository Rules

- **No CAPTCHA bypass:** Never add logic that solves, clicks through, or bypasses interactive CAPTCHAs, Turnstile, DataDome, PerimeterX, or AWS WAF challenges.
- **Keep security defaults intact:** Never weaken SSRF validation, DNS pinning, secret redaction, or default `verify_tls: true`.
- **No secrets or local paths:** Never commit proxy credentials, API tokens, private keys, or hardcoded developer machine paths.
- **File size & line endings:** Keep every file in the repository `< 1 MiB`, LF-only line endings (`.gitattributes` enforces `eol=lf`), with a single trailing newline. Do not append new tests to `tests/test_pipeline.py`; place new tests in a dedicated or smaller test module.
- **Docs synchronization:** Keep [`README.md`](README.md), [`README.ru.md`](README.ru.md), [`README.zh.md`](README.zh.md), and [`docs/configuration.md`](docs/configuration.md) synchronized (same 26 SVG assets, heading structure, YAML snippets, and key-defaults tables across READMEs, plus 1:1 full config/env tables in `docs/configuration.md`).

For agent-oriented setup playbooks and concise contributor rules, see [`AGENTS.md`](AGENTS.md). For release history, see [`CHANGELOG.md`](CHANGELOG.md).
