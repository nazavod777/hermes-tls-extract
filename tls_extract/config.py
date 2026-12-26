"""Configuration loading, precedence resolution, domain matching, and proxy helpers."""

from __future__ import annotations

import math
import os
import stat
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Any

import yaml

from tls_extract.models import (
    DomainRule,
    ExtractConfig,
    redact_proxy_url,
    validate_proxy_url,
)
from tls_extract.policy import (
    SENSITIVE_HEADER_NAMES,
    normalize_host,
    redact_text_secrets,
    sanitize_env_for_external,
)

DEFAULT_CONFIG_PATH = Path("~/.config/hermes-tls-extract/config.yaml")

_EMPTY_SKIP_SETTINGS_KEYS: frozenset[str] = frozenset({"proxy", "fallback_proxy", "curl_impersonate_bin"})

_ENV_KEY_MAP: dict[str, str] = {
    "HERMES_TLS_EXTRACT_PROFILE": "profile",
    "HERMES_TLS_EXTRACT_ESCALATION_PROFILES": "escalation_profiles",
    "HERMES_TLS_EXTRACT_TRANSPORT": "transport",
    "HERMES_TLS_EXTRACT_CURL_BIN": "curl_impersonate_bin",
    "HERMES_TLS_EXTRACT_HTTP3": "http3",
    "HERMES_TLS_EXTRACT_MAX_CONCURRENCY": "max_concurrency",
    "HERMES_TLS_EXTRACT_MAX_PER_HOST": "max_per_host",
    "HERMES_TLS_EXTRACT_CONNECT_TIMEOUT_S": "connect_timeout_s",
    "HERMES_TLS_EXTRACT_READ_TIMEOUT_S": "read_timeout_s",
    "HERMES_TLS_EXTRACT_TOTAL_TIMEOUT_S": "total_timeout_s",
    "HERMES_TLS_EXTRACT_MAX_REDIRECTS": "max_redirects",
    "HERMES_TLS_EXTRACT_MAX_RETRIES": "max_retries",
    "HERMES_TLS_EXTRACT_MAX_HTML_BYTES": "max_html_bytes",
    "HERMES_TLS_EXTRACT_MAX_PDF_BYTES": "max_pdf_bytes",
    "HERMES_TLS_EXTRACT_PROXY": "proxy",
    "HERMES_TLS_EXTRACT_FALLBACK_PROXY": "fallback_proxy",
    "HERMES_TLS_EXTRACT_PROXY_MODE": "proxy_mode",
    "HERMES_TLS_EXTRACT_VERIFY_TLS": "verify_tls",
    "HERMES_TLS_EXTRACT_EXTRACT_MODE": "extract_mode",
    "HERMES_TLS_EXTRACT_ACCEPT_LANGUAGE": "accept_language",
    "HERMES_TLS_EXTRACT_ENABLE_SPA_RESCUE": "enable_spa_rescue",
    "HERMES_TLS_EXTRACT_ENABLE_PDF": "enable_pdf",
    "HERMES_TLS_EXTRACT_ENABLE_SITE_FAST_PATHS": "enable_site_fast_paths",
    "HERMES_TLS_EXTRACT_ALLOW_PRIVATE_URLS": "allow_private_urls",
    "HERMES_TLS_EXTRACT_JITTER_MIN_S": "jitter_min_s",
    "HERMES_TLS_EXTRACT_JITTER_MAX_S": "jitter_max_s",
    "HERMES_TLS_EXTRACT_RETRY_BACKOFF_BASE_S": "retry_backoff_base_s",
    "HERMES_TLS_EXTRACT_MAX_RETRY_AFTER_S": "max_retry_after_s",
    "HERMES_TLS_EXTRACT_CACHE_TTL_S": "cache_ttl_s",
    "HERMES_TLS_EXTRACT_CACHE_MAX_ENTRIES": "cache_max_entries",
}

_BOOL_FIELDS: frozenset[str] = frozenset(
    {
        "http3",
        "verify_tls",
        "enable_spa_rescue",
        "enable_pdf",
        "enable_site_fast_paths",
        "allow_private_urls",
    }
)
_INT_FIELDS: frozenset[str] = frozenset(
    {
        "max_concurrency",
        "max_per_host",
        "max_redirects",
        "max_retries",
        "max_html_bytes",
        "max_pdf_bytes",
        "cache_max_entries",
    }
)
_FLOAT_FIELDS: frozenset[str] = frozenset(
    {
        "connect_timeout_s",
        "read_timeout_s",
        "total_timeout_s",
        "jitter_min_s",
        "jitter_max_s",
        "retry_backoff_base_s",
        "max_retry_after_s",
        "cache_ttl_s",
    }
)
_STR_FIELDS: frozenset[str] = frozenset(
    {
        "profile",
        "transport",
        "curl_impersonate_bin",
        "proxy_mode",
        "extract_mode",
        "accept_language",
    }
)
_OPT_PROXY_FIELDS: frozenset[str] = frozenset({"proxy", "fallback_proxy"})
_KNOWN_FIELDS: frozenset[str] = (
    _BOOL_FIELDS
    | _INT_FIELDS
    | _FLOAT_FIELDS
    | _STR_FIELDS
    | _OPT_PROXY_FIELDS
    | {"escalation_profiles", "domain_rules"}
)

_TRUTHY: frozenset[str] = frozenset({"1", "true", "yes", "on"})
_FALSY: frozenset[str] = frozenset({"0", "false", "no", "off"})


def _coerce_bool(key: str, value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        norm = value.strip().lower()
        if norm in _TRUTHY:
            return True
        if norm in _FALSY:
            return False
    raise ValueError(f"config field {key!r} must be a boolean")


def _coerce_int(key: str, value: Any) -> int:
    if isinstance(value, bool):
        raise ValueError(f"config field {key!r} must be an integer, not bool")  # noqa: TRY004
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        try:
            return int(stripped)
        except ValueError as exc:
            raise ValueError(f"config field {key!r} must be an integer") from exc
    raise ValueError(f"config field {key!r} must be an integer")


def _coerce_float(key: str, value: Any) -> float:
    if isinstance(value, bool):
        raise ValueError(f"config field {key!r} must be a number, not bool")  # noqa: TRY004
    if isinstance(value, (int, float)):
        try:
            result = float(value)
        except OverflowError as exc:
            raise ValueError(f"config field {key!r} must be a finite number") from exc
    elif isinstance(value, str):
        try:
            result = float(value.strip())
        except (ValueError, OverflowError) as exc:
            raise ValueError(f"config field {key!r} must be a finite number") from exc
    else:
        raise ValueError(f"config field {key!r} must be a number")  # noqa: TRY004
    if not math.isfinite(result):
        raise ValueError(f"config field {key!r} must be finite")
    return result


def _coerce_str_list(key: str, value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        items = [part.strip() for part in value.split(",") if part.strip()]
        return tuple(items)
    if isinstance(value, (list, tuple)):
        items = []
        for entry in value:
            if not isinstance(entry, str) or not entry.strip():
                raise ValueError(f"config field {key!r} entries must be non-empty strings")
            items.append(entry.strip())
        return tuple(items)
    raise ValueError(f"config field {key!r} must be a list of strings")


def _coerce_opt_proxy(key: str, value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"config field {key!r} must be a proxy URL string or None")  # noqa: TRY004
    cleaned = value.strip()
    if not cleaned:
        return None
    try:
        return validate_proxy_url(cleaned)
    except ValueError as exc:
        raise ValueError(f"invalid {key}: {exc}") from exc


def _coerce_domain_rule(item: Any, index: int) -> DomainRule:
    if isinstance(item, DomainRule):
        return item
    if not isinstance(item, Mapping):
        raise ValueError(f"domain_rules[{index}] must be a mapping")  # noqa: TRY004
    if "pattern" not in item:
        raise ValueError(f"domain_rules[{index}] is missing required 'pattern'")

    raw_proxy = item.get("proxy")
    proxy = _coerce_opt_proxy(f"domain_rules[{index}].proxy", raw_proxy)

    raw_profile = item.get("profile")
    profile: str | None = None
    if raw_profile is not None:
        if not isinstance(raw_profile, str):
            raise ValueError(f"domain_rules[{index}].profile must be a string or None")
        profile = raw_profile.strip() or None

    raw_extract_mode = item.get("extract_mode")
    extract_mode: str | None = None
    if raw_extract_mode is not None:
        if not isinstance(raw_extract_mode, str):
            raise ValueError(f"domain_rules[{index}].extract_mode must be a string or None")
        extract_mode = raw_extract_mode.strip() or None

    raw_timeout = item.get("timeout_s")
    timeout_s = _coerce_float(f"domain_rules[{index}].timeout_s", raw_timeout) if raw_timeout is not None else None

    raw_headers = item.get("headers")
    headers: Any = () if raw_headers is None else raw_headers

    impersonate = (
        _coerce_bool(f"domain_rules[{index}].impersonate", item["impersonate"])
        if "impersonate" in item and item["impersonate"] is not None
        else True
    )
    bypass_proxy = (
        _coerce_bool(f"domain_rules[{index}].bypass_proxy", item["bypass_proxy"])
        if "bypass_proxy" in item and item["bypass_proxy"] is not None
        else False
    )

    return DomainRule(
        pattern=item["pattern"],
        profile=profile,
        proxy=proxy,
        extract_mode=extract_mode,  # type: ignore[arg-type]
        headers=headers,
        timeout_s=timeout_s,
        impersonate=impersonate,
        bypass_proxy=bypass_proxy,
    )


def _coerce_domain_rules(value: Any) -> tuple[DomainRule, ...]:
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)):
        raise ValueError("config field 'domain_rules' must be a list")  # noqa: TRY004
    return tuple(_coerce_domain_rule(entry, idx) for idx, entry in enumerate(value))


def _coerce_field(key: str, value: Any) -> Any:
    if key in _BOOL_FIELDS:
        return _coerce_bool(key, value)
    if key in _INT_FIELDS:
        return _coerce_int(key, value)
    if key in _FLOAT_FIELDS:
        return _coerce_float(key, value)
    if key in _OPT_PROXY_FIELDS:
        return _coerce_opt_proxy(key, value)
    if key in _STR_FIELDS:
        if not isinstance(value, str):
            raise ValueError(f"config field {key!r} must be a string")
        return value.strip()
    if key == "escalation_profiles":
        return _coerce_str_list(key, value)
    if key == "domain_rules":
        return _coerce_domain_rules(value)
    return value


def _load_yaml_file(path: Path, *, required: bool = False) -> dict[str, Any]:
    try:
        expanded = path.expanduser()
        try:
            st = expanded.stat()
        except FileNotFoundError:
            if required:
                raise ValueError(f"config file not found: {path}") from None
            return {}
        if not stat.S_ISREG(st.st_mode):
            if required:
                raise ValueError(f"config path is not a regular file: {path}")
            return {}
        try:
            raw_text = expanded.read_text(encoding="utf-8")
        except FileNotFoundError:
            if required:
                raise ValueError(f"config file not found: {path}") from None
            return {}
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"failed to read config file {path}: {exc}") from exc

    try:
        parsed = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        if mark is not None:
            raise ValueError(
                f"invalid YAML in config file {path} at line {mark.line + 1}, column {mark.column + 1}"
            ) from None
        raise ValueError(f"invalid YAML in config file {path}") from None

    if parsed is None:
        return {}
    if not isinstance(parsed, Mapping):
        raise ValueError(f"YAML config root in {path} must be a mapping")  # noqa: TRY004
    return dict(parsed)


def _apply_raw_layer(
    target: dict[str, Any],
    source: Mapping[str, Any],
    *,
    skip_none: bool = False,
    skip_empty_defaults: bool = False,
) -> None:
    for key, value in source.items():
        if key not in _KNOWN_FIELDS:
            continue
        if skip_none and value is None:
            continue
        if skip_empty_defaults and key in _EMPTY_SKIP_SETTINGS_KEYS and isinstance(value, str) and not value.strip():
            continue
        target[key] = value


def _extract_raw_env_layer(env: Mapping[str, str]) -> dict[str, Any]:
    layer: dict[str, Any] = {}
    for env_key, field_name in _ENV_KEY_MAP.items():
        raw = env.get(env_key)
        if raw is None or not raw.strip():
            continue
        layer[field_name] = raw
    return layer


def load_config(
    *,
    plugin_settings: Mapping[str, Any] | None = None,
    config_path: Path | None = None,
    env: Mapping[str, str] | None = None,
    overrides: Mapping[str, Any] | None = None,
    force_disable_private: bool = False,
    require_config_file: bool = False,
) -> ExtractConfig:
    """Load and validate ExtractConfig with explicit layer precedence.

    Precedence (highest wins):
        overrides > env (HERMES_TLS_EXTRACT_*) > plugin_settings > YAML file > defaults

    Raw layers are merged before coercion and validation so a valid higher
    layer cleanly overrides an invalid lower layer. When
    ``force_disable_private=True``, ``allow_private_urls`` is unconditionally
    forced to ``False`` regardless of any configuration layer.
    """
    active_env: Mapping[str, str] = os.environ if env is None else env

    resolved_path: Path
    if config_path is not None:
        resolved_path = Path(config_path)
    elif env_cfg := active_env.get("HERMES_TLS_EXTRACT_CONFIG", "").strip():
        resolved_path = Path(env_cfg)
    else:
        resolved_path = DEFAULT_CONFIG_PATH

    raw_merged: dict[str, Any] = {}

    yaml_layer = _load_yaml_file(resolved_path, required=require_config_file)
    if yaml_layer:
        _apply_raw_layer(raw_merged, yaml_layer)

    if plugin_settings:
        _apply_raw_layer(raw_merged, plugin_settings, skip_none=True, skip_empty_defaults=True)

    env_layer = _extract_raw_env_layer(active_env)
    if env_layer:
        raw_merged.update(env_layer)

    if overrides:
        _apply_raw_layer(raw_merged, overrides)

    if force_disable_private:
        raw_merged["allow_private_urls"] = False

    coerced = {key: _coerce_field(key, value) for key, value in raw_merged.items()}
    return ExtractConfig(**coerced)


def match_domain_rule(host: str, config: ExtractConfig) -> DomainRule | None:
    """Return the first DomainRule matching host, or None."""
    for rule in config.domain_rules:
        if rule.matches(host):
            return rule
    return None


def _host_matches_no_proxy(host: str, no_proxy_raw: str) -> bool:
    norm_host = normalize_host(host)
    if not norm_host:
        return False
    for entry in no_proxy_raw.split(","):
        token = entry.strip().lower()
        if not token:
            continue
        if token == "*":
            return True
        # Strip optional trailing port from host:port or [ipv6]:port NO_PROXY entries.
        if token.startswith("[") and "]" in token:
            token = token[1 : token.index("]")]
        elif token.count(":") == 1:
            token = token.rsplit(":", 1)[0]
        is_dot_prefix = token.startswith(".")
        norm_token = normalize_host(token[1:] if is_dot_prefix else token)
        if norm_token and (norm_host == norm_token or norm_host.endswith("." + norm_token)):
            return True
    return False


def _read_env_proxy(host: str, env: Mapping[str, str]) -> str | None:
    no_proxy = env.get("NO_PROXY") or env.get("no_proxy") or ""
    if no_proxy and _host_matches_no_proxy(host, no_proxy):
        return None
    for var in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        raw = env.get(var)
        if raw and raw.strip():
            try:
                return validate_proxy_url(raw)
            except ValueError as exc:
                raise ValueError(f"invalid proxy in {var}: {exc}") from exc
    return None


def resolve_effective_proxy(
    host: str,
    config: ExtractConfig,
    rule: DomainRule | None = None,
    *,
    use_fallback: bool = False,
    env: Mapping[str, str] | None = None,
) -> str | None:
    """Resolve and validate the effective proxy URL for a target host."""
    if rule is not None and rule.bypass_proxy:
        return None
    if config.proxy_mode == "direct":
        return None

    if use_fallback:
        if config.fallback_proxy:
            return validate_proxy_url(config.fallback_proxy)
        return None

    if rule is not None and rule.proxy:
        return validate_proxy_url(rule.proxy)

    active_env: Mapping[str, str] = os.environ if env is None else env

    if config.proxy_mode == "env":
        return _read_env_proxy(host, sanitize_env_for_external(active_env, host))

    if config.proxy:
        return validate_proxy_url(config.proxy)

    if config.proxy_mode == "auto":
        return _read_env_proxy(host, sanitize_env_for_external(active_env, host))

    return None


def _redact_headers(
    headers: tuple[tuple[str, str], ...],
    *,
    sensitive_values: frozenset[str] = frozenset(),
    sensitive_proxies: frozenset[str] = frozenset(),
) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for name, value in headers:
        is_sensitive = name.lower() in SENSITIVE_HEADER_NAMES or matches_sensitive_header_value(
            value, sensitive_values
        )
        if is_sensitive:
            redacted: str = "***"
        elif value in sensitive_proxies or value.strip() in sensitive_proxies:
            redacted = redact_proxy_url(value) or "<redacted>"
        else:
            redacted = redact_text_secrets(value)
        out.append({"name": name, "value": redacted})
    return out


def _redact_summary_value(
    value: Any,
    *,
    sensitive_values: frozenset[str],
    sensitive_proxies: frozenset[str],
    redacted_proxies: frozenset[str],
) -> Any:
    if isinstance(value, str):
        if matches_sensitive_header_value(value, sensitive_values):
            return "***"
        if value in redacted_proxies:
            return value
        if value in sensitive_proxies or value.strip() in sensitive_proxies:
            return redact_proxy_url(value) or "<redacted>"
        if ":" in value:
            name, _sep, rest = value.partition(":")
            if name.strip().lower() in SENSITIVE_HEADER_NAMES or matches_sensitive_header_value(
                rest, sensitive_values
            ):
                return f"{name.strip()}: ***"
        return redact_text_secrets(value)
    if isinstance(value, list):
        return [
            _redact_summary_value(
                item,
                sensitive_values=sensitive_values,
                sensitive_proxies=sensitive_proxies,
                redacted_proxies=redacted_proxies,
            )
            for item in value
        ]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        is_header_dict = (
            "name" in value
            and "value" in value
            and isinstance(value["name"], str)
            and value["name"].strip().lower() in SENSITIVE_HEADER_NAMES
        )
        for key, item in value.items():
            if is_header_dict and key == "value":
                out[key] = "***"
            elif key in ("proxy", "fallback_proxy") and isinstance(item, str) and item.strip():
                out[key] = redact_proxy_url(item) or "<redacted>"
            else:
                out[key] = _redact_summary_value(
                    item,
                    sensitive_values=sensitive_values,
                    sensitive_proxies=sensitive_proxies,
                    redacted_proxies=redacted_proxies,
                )
        return out
    return value


_AUTH_SCHEMES: tuple[str, ...] = ("bearer ", "basic ", "token ")


def expand_sensitive_header_tokens(value: str) -> tuple[str, ...]:
    """Return deduplicated raw, stripped, and auth-scheme-stripped token variants."""
    if not isinstance(value, str):
        return ()
    stripped = value.strip()
    if not stripped:
        return ()
    variants: list[str] = [value]
    if stripped != value:
        variants.append(stripped)
    lower = stripped.lower()
    for scheme in _AUTH_SCHEMES:
        if lower.startswith(scheme):
            remainder = stripped[len(scheme) :].strip()
            if remainder and remainder not in variants:
                variants.append(remainder)
            break
    return tuple(variants)


def matches_sensitive_header_value(value: str, sensitive_values: Collection[str]) -> bool:
    """Return True if any expanded token variant of ``value`` matches ``sensitive_values``."""
    return any(variant in sensitive_values for variant in expand_sensitive_header_tokens(value))


def _collect_config_sensitive_values(config: ExtractConfig) -> tuple[frozenset[str], frozenset[str]]:
    sensitive_values: set[str] = set()
    sensitive_proxies: set[str] = set()
    for raw_proxy in (config.proxy, config.fallback_proxy):
        if isinstance(raw_proxy, str) and raw_proxy.strip():
            sensitive_proxies.add(raw_proxy)
            sensitive_proxies.add(raw_proxy.strip())
    for rule in config.domain_rules:
        if isinstance(rule.proxy, str) and rule.proxy.strip():
            sensitive_proxies.add(rule.proxy)
            sensitive_proxies.add(rule.proxy.strip())
        for name, value in rule.headers:
            if name.lower() in SENSITIVE_HEADER_NAMES:
                sensitive_values.update(expand_sensitive_header_tokens(value))
    return frozenset(sensitive_values), frozenset(sensitive_proxies)


def redact_config_text(config: ExtractConfig, text: str) -> str:
    """Redact sensitive header values and proxy URLs from ``config`` out of ``text``."""
    if not isinstance(text, str) or not text:
        return "" if not isinstance(text, str) else text
    sensitive_values, sensitive_proxies = _collect_config_sensitive_values(config)
    redacted = text
    for raw_proxy in sorted(sensitive_proxies, key=len, reverse=True):
        if raw_proxy in redacted:
            redacted = redacted.replace(raw_proxy, redact_proxy_url(raw_proxy) or "<redacted>")
    for raw_val in sorted(sensitive_values, key=len, reverse=True):
        if redacted.strip() == raw_val:
            return "***"
        for quoted in (f"'{raw_val}'", f'"{raw_val}"', repr(raw_val)):
            if quoted in redacted:
                quote_char = quoted[0]
                redacted = redacted.replace(quoted, f"{quote_char}***{quote_char}")
        if len(raw_val) >= 4 and raw_val in redacted:
            redacted = redacted.replace(raw_val, "***")
    return redact_text_secrets(redacted)


def safe_config_summary(config: ExtractConfig) -> dict[str, Any]:
    """Return a credential-redacted config snapshot safe for logs and diagnostics."""
    frozen_sensitive, frozen_proxies = _collect_config_sensitive_values(config)
    frozen_redacted_proxies = frozenset(
        redacted for raw in frozen_proxies if (redacted := redact_proxy_url(raw))
    )

    summary = {
        "profile": config.profile,
        "escalation_profiles": list(config.escalation_profiles),
        "transport": config.transport,
        "curl_impersonate_bin": config.curl_impersonate_bin,
        "http3": config.http3,
        "max_concurrency": config.max_concurrency,
        "max_per_host": config.max_per_host,
        "connect_timeout_s": config.connect_timeout_s,
        "read_timeout_s": config.read_timeout_s,
        "total_timeout_s": config.total_timeout_s,
        "max_redirects": config.max_redirects,
        "max_retries": config.max_retries,
        "max_html_bytes": config.max_html_bytes,
        "max_pdf_bytes": config.max_pdf_bytes,
        "proxy": redact_proxy_url(config.proxy),
        "fallback_proxy": redact_proxy_url(config.fallback_proxy),
        "proxy_mode": config.proxy_mode,
        "verify_tls": config.verify_tls,
        "extract_mode": config.extract_mode,
        "accept_language": config.accept_language,
        "enable_spa_rescue": config.enable_spa_rescue,
        "enable_pdf": config.enable_pdf,
        "enable_site_fast_paths": config.enable_site_fast_paths,
        "allow_private_urls": config.allow_private_urls,
        "jitter_min_s": config.jitter_min_s,
        "jitter_max_s": config.jitter_max_s,
        "retry_backoff_base_s": config.retry_backoff_base_s,
        "max_retry_after_s": config.max_retry_after_s,
        "cache_ttl_s": config.cache_ttl_s,
        "cache_max_entries": config.cache_max_entries,
        "domain_rules": [
            {
                "pattern": rule.pattern,
                "profile": rule.profile,
                "proxy": redact_proxy_url(rule.proxy),
                "extract_mode": rule.extract_mode,
                "headers": _redact_headers(
                    rule.headers,
                    sensitive_values=frozen_sensitive,
                    sensitive_proxies=frozen_proxies,
                ),
                "timeout_s": rule.timeout_s,
                "impersonate": rule.impersonate,
                "bypass_proxy": rule.bypass_proxy,
            }
            for rule in config.domain_rules
        ],
    }
    return _redact_summary_value(
        summary,
        sensitive_values=frozen_sensitive,
        sensitive_proxies=frozen_proxies,
        redacted_proxies=frozen_redacted_proxies,
    )


__all__ = [
    "DEFAULT_CONFIG_PATH",
    "expand_sensitive_header_tokens",
    "load_config",
    "match_domain_rule",
    "matches_sensitive_header_value",
    "redact_config_text",
    "redact_proxy_url",
    "resolve_effective_proxy",
    "safe_config_summary",
    "validate_proxy_url",
]
