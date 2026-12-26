# AGENTS.md — hermes-tls-extract

Communicate with the user in their language; keep commands, YAML keys, env vars, and code edits canonical.

`hermes tls-extract` (Hermes subcommand) and `hermes-tls-extract` (standalone console script) share the same CLI in [`tls_extract/cli.py`](tls_extract/cli.py).

## Which job are you doing?

- **Branch A: user setup / Hermes integration / troubleshooting** (install plugin, configure profiles/proxies, debug blocks, run `doctor`/`fetch`/`bench`).
  Use the playbooks below plus [`docs/configuration.md`](docs/configuration.md) and [`docs/architecture.md`](docs/architecture.md). Do not edit repo files.
- **Branch B: modifying this repository** (`__init__.py`, `plugin.yaml`, `tls_extract/`, `tests/`, `docs/`, `assets/`, `README*.md`).
  Follow [Branch B: contributor rules](#branch-b-contributor-rules).

## Hard guardrails

- NEVER attempt to solve, click through, or bypass interactive CAPTCHAs, Turnstile, DataDome, or PerimeterX challenges. When `web_extract` returns `HTTP <code> from origin: ... — use browser tool`, switch to the browser tool instead of retrying in loops.
- NEVER weaken SSRF protection (`allow_private_urls: true` is forbidden for untrusted URLs and forced `false` inside `TlsExtractProvider`; CLI `fetch` and `bench` load other YAML/env settings but ignore config/env `allow_private_urls`, defaulting to `false` and requiring explicit `--allow-private`; `doctor --live` calls `load_config()`; and the Python API defaults to `ExtractConfig()` without loading YAML or `HERMES_TLS_EXTRACT_*` automatically, though default `proxy_mode="auto"` still reads sanitized ambient proxy env vars), disable `verify_tls`, or commit proxy credentials, tokens, or private keys to this repository.
- NEVER run `setup --write-hermes` or `setup --write-standalone` without first previewing with `--dry-run`, unless the user explicitly requested writing config files.
- NEVER put proxy credentials in `~/.hermes/config.yaml` or `plugins.entries.hermes-tls-extract.settings`. `proxy` and `fallback_proxy` are secret-typed keys configured via `HERMES_TLS_EXTRACT_PROXY` / `HERMES_TLS_EXTRACT_FALLBACK_PROXY` or `hermes plugins config hermes-tls-extract`.
- NEVER commit or push changes unless the user explicitly asked.

## Quick playbook 1: install as Hermes plugin

```bash
hermes plugins install https://github.com/nazavod777/hermes-tls-extract
hermes tls-extract setup --dry-run
hermes tls-extract setup --write-hermes     # only after preview / user approval
hermes tls-extract doctor --live --json     # opt-in live fingerprint probe
```

`setup --write-hermes` sets `web.extract_backend: tls-extract` (leaving `web.search_backend` intact) and writes non-secret overrides under `plugins.entries.hermes-tls-extract.settings` atomically.

## Quick playbook 2: `domain_rules` and direct-first + `fallback_proxy`

Edit `~/.config/hermes-tls-extract/config.yaml` (or pass `--config <path>` / set `HERMES_TLS_EXTRACT_CONFIG`):

```yaml
profile: chrome
escalation_profiles:
  - firefox
  - safari
  - chrome136
proxy_mode: auto
fallback_proxy: socks5h://proxy.example:1080
domain_rules:
  - pattern: "*.docs.example"
    extract_mode: full
    bypass_proxy: true
  - pattern: "news.example"
    profile: firefox
    timeout_s: 20
```

Leave `proxy` unset (with `proxy_mode: auto`, `bypass_proxy: false`, and no ambient `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` env proxy matching the host) so requests run **direct-first** and fall back to `fallback_proxy` on the final retry attempt (`attempt == max_retries`, requiring `max_retries >= 1`) after retryable soft blocks, rate limits, `502`/`503`/`504` responses, or transient transport errors. Preview merged overrides with `hermes tls-extract setup --write-standalone --dry-run --config ~/.config/hermes-tls-extract/config.yaml` (`setup --dry-run` alone renders only CLI flags without loading an existing file), and verify the loaded config with `hermes tls-extract doctor --config ~/.config/hermes-tls-extract/config.yaml --json`. Keep file permissions restricted (`0600`) whenever a standalone config contains a proxy URL or sensitive header.

## Quick playbook 3: standalone CLI verification

```bash
hermes-tls-extract doctor --json
hermes-tls-extract profiles --family chrome --json
hermes-tls-extract fetch https://example.com --mode auto --json
hermes-tls-extract setup --dry-run
hermes-tls-extract bench https://example.com --runs 3 --json
```

All 5 subcommands work via `hermes-tls-extract <cmd>` / `python -m tls_extract <cmd>`, and via `hermes tls-extract <cmd>` when Hermes loads CLI hooks in-process (under `plugins.isolation: host`, Hermes skips `register_cli_command`; use `hermes-tls-extract` or `python -m tls_extract` instead).

## Goal → documentation

| User asks to… | Read |
|---|---|
| Tune any of the 31 `ExtractConfig` fields, 8 `DomainRule` fields, or env vars | [`docs/configuration.md`](docs/configuration.md) |
| Configure Hermes `web.extract_backend`, `proxy_mode`, or `direct-first + fallback_proxy` | [`docs/configuration.md`](docs/configuration.md) |
| Understand plugin contract, `to_hermes_dict()`, escalation, SSRF, DNS pinning, or pipeline stages | [`docs/architecture.md`](docs/architecture.md) |
| Diagnose `HTTP <code> from origin: ... — use browser tool`, `curl_cffi`, or profile aliases | [`docs/architecture.md`](docs/architecture.md) |

## Branch B: contributor rules

- NEVER append to `tests/test_pipeline.py` (958 KiB, near the 1 MiB Hermes plugin file limit). Add new tests in a dedicated or smaller test module.
- Keep every file in the repository `< 1 MiB`, LF-only line endings, with a single trailing newline.
- Single sources of truth:
  - Fields and defaults: [`tls_extract/models.py`](tls_extract/models.py)
  - Env vars and precedence: [`tls_extract/config.py`](tls_extract/config.py)
  - Hermes manifest & schema: [`plugin.yaml`](plugin.yaml)
  - CLI commands & config writer: [`tls_extract/cli.py`](tls_extract/cli.py)
- Keep `README.md`, `README.ru.md`, `README.zh.md`, and [`docs/configuration.md`](docs/configuration.md) synchronized (same 26 SVG assets, section structure, and synchronized key-defaults tables across READMEs, plus 1:1 full config/env tables in `docs/configuration.md`).
- Gate before finishing (offline, no network):

```bash
ruff check __init__.py tls_extract tests
pytest
```

- Run live tests only when explicitly requested (`pytest -m live tests/live`).
