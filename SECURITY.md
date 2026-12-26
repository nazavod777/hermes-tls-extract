# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |
| `< 0.1.0` | No |

## Reporting a Vulnerability

Please report security vulnerabilities privately via [GitHub Security Advisories](https://github.com/nazavod777/hermes-tls-extract/security/advisories/new).

- **Do not** open a public GitHub issue for security reports.
- **Do not** include real proxy credentials, API keys, session cookies, or tokens in a report.
- Include the affected version, execution mode (Hermes plugin, standalone CLI, or Python API), a minimal reproduction using placeholder hosts/URLs, and expected vs. actual behavior.

## Threat Model

`hermes-tls-extract` is a local, single-user Hermes Agent plugin, standalone CLI, and Python library. It does not operate a hosted service or send URLs to third-party cloud extraction APIs.

### What this project protects

- **Per-hop SSRF validation & direct-mode DNS pinning:** Both transports disable automatic redirects (`allow_redirects=False`) and validate the initial URL and every `Location` hop against disallowed schemes, embedded userinfo, loopback, RFC 1918/ULA, CGNAT (`100.64.0.0/10`), link-local/cloud metadata, unspecified, multicast, reserved ranges, and local suffixes (`.local`, `.internal`, `.lan`, `.home.arpa`, `.localdomain`). Non-standard POSIX `inet_aton` IPv4 forms are normalized before checks; IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible (`::/96`), and well-known NAT64 (`64:ff9b::/96`) IPv6 addresses are checked by their embedded IPv4 address, while local-use NAT64 (`64:ff9b:1::/48`) is blocked unconditionally. In direct (non-proxied) mode, resolved A/AAAA addresses are checked and pinned via libcurl `RESOLVE` to mitigate DNS rebinding while keeping SNI and TLS verification intact.
- **Private URLs blocked by default:** `TlsExtractProvider` forces `allow_private_urls=False` unconditionally inside Hermes `web_extract`. CLI `fetch` and `bench` load other YAML/env settings via `load_config()` but ignore config/env `allow_private_urls`, defaulting to `false` unless `--allow-private` is passed explicitly. `doctor --live` calls `load_config()` (default `false`, honoring YAML and `HERMES_TLS_EXTRACT_ALLOW_PRIVATE_URLS`). The Python API defaults to `ExtractConfig(allow_private_urls=False)`.
- **Secret handling & redaction:** Proxy credentials and sensitive headers (`Authorization`, `Cookie`, API keys, bearer tokens) are redacted across logs, errors, `safe_config_summary()`, and CLI/`doctor` summaries (with an additional `agent.redact:redact_sensitive_text` pass when running inside Hermes). `proxy` and `fallback_proxy` are secret-typed keys that `setup --write-hermes` never adds to `~/.hermes/config.yaml` or `plugins.entries.hermes-tls-extract.settings`; pre-existing entries in those files are preserved rather than deleted, so any manually added proxy keys should be removed separately and configured via `HERMES_TLS_EXTRACT_PROXY` / `HERMES_TLS_EXTRACT_FALLBACK_PROXY` or `hermes plugins config hermes-tls-extract`. Atomic standalone YAML writes apply `0600` POSIX permissions when secrets are present.
- **TLS verification default:** `verify_tls` defaults to `true`.
- **Cross-origin & cookie isolation:** Sensitive headers are stripped on cross-origin redirects, and cookies live in a fresh `_ScopedCookieJar` per attempt (never persisted across retries or unrelated URLs).
- **Host isolation & minimal imports:** Compatible with `plugins.isolation: host`, using zero private Hermes imports and only optional public Hermes APIs with zero network calls during import or `is_available()`.
- **Bounded response handling:** Enforces HTML/text (`5 MiB` / `5242880` bytes) and PDF (`15 MiB` / `15728640` bytes) body size limits and streaming binary magic sniffing on non-error (`status < 400`) responses.
- **Honest fail-fast on bot challenges:** Interactive CAPTCHAs and anti-bot challenges fail immediately as `HTTP <code> from origin: ... — use browser tool`, with zero CAPTCHA-bypass logic.

### Out of scope & operator responsibility

- Enabling `--allow-private` or `allow_private_urls=True` on untrusted URLs.
- Disabling `verify_tls`.
- Trustworthiness and security of user-configured proxies (`proxy`, `fallback_proxy`, or ambient proxy environment variables). When routing through a proxy, local SSRF DNS pinning is skipped; prefer `socks5h://` over `socks5://` so hostnames resolve on the proxy side.
- Authenticated, login-gated, or paywalled sites.
- Hermes Agent's shared `web.keyless_rescue` / `web.keyless_fallback` fallback triggered on provider exceptions or non-origin errors unless disabled under `web:` in `~/.hermes/config.yaml` (either setting disables one-shot keyless rescue for both `web_extract` and `web_search`).

For architecture and configuration details, see [`docs/architecture.md`](docs/architecture.md) and [`docs/configuration.md`](docs/configuration.md).
