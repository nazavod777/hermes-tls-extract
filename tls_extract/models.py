"""Core data models and configuration types for hermes-tls-extract."""

from __future__ import annotations

import fnmatch
import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlsplit

from tls_extract.policy import normalize_host

TransportKind = Literal["auto", "curl_cffi", "curl_impersonate"]
ExtractMode = Literal["auto", "article", "full", "raw"]
ProxyMode = Literal["auto", "direct", "env"]
BlockKind = Literal["none", "soft_block", "hard_challenge", "auth_wall", "rate_limit", "origin_error"]

VALID_TRANSPORTS: frozenset[str] = frozenset({"auto", "curl_cffi", "curl_impersonate"})
VALID_EXTRACT_MODES: frozenset[str] = frozenset({"auto", "article", "full", "raw"})
VALID_PROXY_MODES: frozenset[str] = frozenset({"auto", "direct", "env"})
VALID_BLOCK_KINDS: frozenset[str] = frozenset(
    {"none", "soft_block", "hard_challenge", "auth_wall", "rate_limit", "origin_error"}
)
ALLOWED_PROXY_SCHEMES: frozenset[str] = frozenset({"http", "https", "socks5", "socks5h"})

_WILDCARD_CHARS = frozenset("*?[")
_IDN_DOT_TRANS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})


def _normalize_pattern_str(pattern: str) -> str:
    cleaned = pattern.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    cleaned = cleaned.translate(_IDN_DOT_TRANS).rstrip(".").lower()
    if not cleaned:
        return ""
    if not any(ch in _WILDCARD_CHARS for ch in cleaned):
        return normalize_host(cleaned)
    normalized_labels: list[str] = []
    for label in cleaned.split("."):
        if label and not any(ch in _WILDCARD_CHARS for ch in label) and not label.isascii():
            normalized_labels.append(normalize_host(label))
        else:
            normalized_labels.append(label)
    return ".".join(normalized_labels)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _require_positive_finite(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a positive number")  # noqa: TRY004
    try:
        result = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} must be a finite number > 0") from exc
    if not math.isfinite(result) or result <= 0:
        raise ValueError(f"{name} must be a finite number > 0")
    return result


def _require_non_negative_finite(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a non-negative number")  # noqa: TRY004
    try:
        result = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} must be a finite number >= 0") from exc
    if not math.isfinite(result) or result < 0:
        raise ValueError(f"{name} must be a finite number >= 0")
    return result


def _require_int_min(name: str, value: int, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer >= {minimum}")  # noqa: TRY004
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    return value


def validate_proxy_url(proxy: str) -> str:
    """Validate proxy URL syntax without ever echoing credentials in errors."""
    if not isinstance(proxy, str):
        raise ValueError("proxy URL must be a string")  # noqa: TRY004
    cleaned = proxy.strip()
    if not cleaned:
        raise ValueError("proxy URL must not be empty")
    if _has_control_chars(cleaned) or any(ch.isspace() for ch in cleaned):
        raise ValueError("proxy URL must not contain whitespace or control characters")

    try:
        parsed = urlsplit(cleaned)
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("proxy URL is malformed") from exc

    if scheme not in ALLOWED_PROXY_SCHEMES:
        allowed = ", ".join(sorted(ALLOWED_PROXY_SCHEMES))
        raise ValueError(f"unsupported proxy scheme; expected one of: {allowed}")
    if not host:
        raise ValueError("proxy URL must include an explicit host")
    if port is None or not (1 <= port <= 65535):
        raise ValueError("proxy URL must include an explicit port between 1 and 65535")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("proxy URL must not include a path, query, or fragment")
    return cleaned


def redact_proxy_url(proxy: str | None) -> str | None:
    """Return a credential-redacted proxy URL safe for logging and diagnostics."""
    if proxy is None:
        return None
    cleaned = proxy.strip()
    if not cleaned:
        return None
    try:
        parsed = urlsplit(cleaned)
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return "<redacted-invalid-proxy>"

    if not scheme or not host:
        return "<redacted-invalid-proxy>"
    host_display = f"[{host}]" if ":" in host else host
    port_display = f":{port}" if port is not None else ""
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        userinfo = "***:***" if parsed.password is not None else "***"
        return f"{scheme}://{userinfo}@{host_display}{port_display}"
    return f"{scheme}://{host_display}{port_display}"


@dataclass(frozen=True)
class DomainRule:
    """Per-domain extraction and transport override rule."""

    pattern: str
    profile: str | None = None
    proxy: str | None = None
    extract_mode: ExtractMode | None = None
    headers: tuple[tuple[str, str], ...] = ()
    timeout_s: float | None = None
    impersonate: bool = True
    bypass_proxy: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.pattern, str):
            raise ValueError("DomainRule.pattern must be a string")  # noqa: TRY004
        normalized_pattern = _normalize_pattern_str(self.pattern)
        if not normalized_pattern:
            raise ValueError("DomainRule.pattern must not be empty")
        if _has_control_chars(normalized_pattern) or any(ch.isspace() for ch in normalized_pattern):
            raise ValueError("DomainRule.pattern must not contain whitespace or control characters")
        object.__setattr__(self, "pattern", normalized_pattern)

        if self.profile is not None:
            if not isinstance(self.profile, str) or not self.profile.strip():
                raise ValueError("DomainRule.profile must be a non-empty string or None")
            object.__setattr__(self, "profile", self.profile.strip())

        if self.proxy is not None:
            object.__setattr__(self, "proxy", validate_proxy_url(self.proxy))

        if self.extract_mode is not None and self.extract_mode not in VALID_EXTRACT_MODES:
            allowed = ", ".join(sorted(VALID_EXTRACT_MODES))
            raise ValueError(f"DomainRule.extract_mode must be one of: {allowed}")

        raw_headers: Any = self.headers
        header_items: list[tuple[str, str]] = []
        if isinstance(raw_headers, Mapping):
            pairs: Iterable[Any] = raw_headers.items()
        elif isinstance(raw_headers, (list, tuple)):
            pairs = raw_headers
        else:
            raise ValueError("DomainRule.headers must be a mapping or sequence of (name, value) pairs")  # noqa: TRY004
        for pair in pairs:
            if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                raise ValueError("Each entry in DomainRule.headers must be a (name, value) pair")
            name, value = pair
            if not isinstance(name, str) or not isinstance(value, str):
                raise ValueError("DomainRule.headers keys and values must be strings")  # noqa: TRY004
            if not name.strip() or _has_control_chars(name) or _has_control_chars(value):
                raise ValueError("DomainRule.headers contains invalid header name or control characters")
            header_items.append((name.strip(), value))
        object.__setattr__(self, "headers", tuple(header_items))

        if self.timeout_s is not None:
            object.__setattr__(self, "timeout_s", _require_positive_finite("DomainRule.timeout_s", self.timeout_s))

        if not isinstance(self.impersonate, bool):
            raise ValueError("DomainRule.impersonate must be a bool")  # noqa: TRY004
        if not isinstance(self.bypass_proxy, bool):
            raise ValueError("DomainRule.bypass_proxy must be a bool")  # noqa: TRY004

    def matches(self, host: str) -> bool:
        """Return True if normalized host matches this rule's pattern."""
        if not isinstance(host, str):
            return False
        norm_host = normalize_host(host)
        if not norm_host or norm_host.startswith("."):
            return False
        pat = self.pattern
        if pat == norm_host:
            return True
        if pat.startswith("*."):
            suffix = pat[2:]
            if not suffix:
                return False
            if not any(ch in _WILDCARD_CHARS for ch in suffix):
                return norm_host.endswith("." + suffix) and len(norm_host) > len(suffix) + 1
            return fnmatch.fnmatchcase(norm_host, pat)
        if any(ch in _WILDCARD_CHARS for ch in pat):
            return fnmatch.fnmatchcase(norm_host, pat)
        return False


@dataclass(frozen=True)
class ExtractConfig:
    """Validated runtime configuration for hermes-tls-extract."""

    profile: str = "chrome"
    escalation_profiles: tuple[str, ...] = ("firefox", "safari", "chrome136")
    transport: TransportKind = "auto"
    curl_impersonate_bin: str = ""
    http3: bool = False
    max_concurrency: int = 8
    max_per_host: int = 2
    connect_timeout_s: float = 10.0
    read_timeout_s: float = 20.0
    total_timeout_s: float = 30.0
    max_redirects: int = 10
    max_retries: int = 2
    max_html_bytes: int = 5 * 1024 * 1024
    max_pdf_bytes: int = 15 * 1024 * 1024
    proxy: str | None = None
    fallback_proxy: str | None = None
    proxy_mode: ProxyMode = "auto"
    verify_tls: bool = True
    extract_mode: ExtractMode = "auto"
    accept_language: str = "en-US,en;q=0.9"
    enable_spa_rescue: bool = True
    enable_pdf: bool = True
    enable_site_fast_paths: bool = True
    domain_rules: tuple[DomainRule, ...] = ()
    allow_private_urls: bool = False
    jitter_min_s: float = 0.05
    jitter_max_s: float = 0.25
    retry_backoff_base_s: float = 0.4
    max_retry_after_s: float = 15.0
    cache_ttl_s: float = 60.0
    cache_max_entries: int = 128

    def __post_init__(self) -> None:
        if not isinstance(self.profile, str) or not self.profile.strip():
            raise ValueError("profile must be a non-empty string")
        object.__setattr__(self, "profile", self.profile.strip())

        if isinstance(self.escalation_profiles, (list, tuple)):
            esc: list[str] = []
            for item in self.escalation_profiles:
                if not isinstance(item, str) or not item.strip():
                    raise ValueError("escalation_profiles entries must be non-empty strings")
                esc.append(item.strip())
            object.__setattr__(self, "escalation_profiles", tuple(esc))
        else:
            raise ValueError("escalation_profiles must be a sequence of strings")  # noqa: TRY004

        if self.transport not in VALID_TRANSPORTS:
            allowed = ", ".join(sorted(VALID_TRANSPORTS))
            raise ValueError(f"transport must be one of: {allowed}")
        if self.proxy_mode not in VALID_PROXY_MODES:
            allowed = ", ".join(sorted(VALID_PROXY_MODES))
            raise ValueError(f"proxy_mode must be one of: {allowed}")
        if self.extract_mode not in VALID_EXTRACT_MODES:
            allowed = ", ".join(sorted(VALID_EXTRACT_MODES))
            raise ValueError(f"extract_mode must be one of: {allowed}")

        if not isinstance(self.curl_impersonate_bin, str):
            raise ValueError("curl_impersonate_bin must be a string")  # noqa: TRY004
        if _has_control_chars(self.curl_impersonate_bin):
            raise ValueError("curl_impersonate_bin must not contain control characters")
        object.__setattr__(self, "curl_impersonate_bin", self.curl_impersonate_bin.strip())

        for bool_field in (
            "http3",
            "verify_tls",
            "enable_spa_rescue",
            "enable_pdf",
            "enable_site_fast_paths",
            "allow_private_urls",
        ):
            if not isinstance(getattr(self, bool_field), bool):
                raise ValueError(f"{bool_field} must be a bool")  # noqa: TRY004

        object.__setattr__(self, "max_concurrency", _require_int_min("max_concurrency", self.max_concurrency, 1))
        object.__setattr__(self, "max_per_host", _require_int_min("max_per_host", self.max_per_host, 1))
        object.__setattr__(self, "max_redirects", _require_int_min("max_redirects", self.max_redirects, 0))
        object.__setattr__(self, "max_retries", _require_int_min("max_retries", self.max_retries, 0))
        object.__setattr__(self, "max_html_bytes", _require_int_min("max_html_bytes", self.max_html_bytes, 1024))
        object.__setattr__(self, "max_pdf_bytes", _require_int_min("max_pdf_bytes", self.max_pdf_bytes, 1024))
        object.__setattr__(
            self, "cache_max_entries", _require_int_min("cache_max_entries", self.cache_max_entries, 0)
        )

        object.__setattr__(
            self, "connect_timeout_s", _require_positive_finite("connect_timeout_s", self.connect_timeout_s)
        )
        object.__setattr__(
            self, "read_timeout_s", _require_positive_finite("read_timeout_s", self.read_timeout_s)
        )
        object.__setattr__(
            self, "total_timeout_s", _require_positive_finite("total_timeout_s", self.total_timeout_s)
        )

        jmin = _require_non_negative_finite("jitter_min_s", self.jitter_min_s)
        jmax = _require_non_negative_finite("jitter_max_s", self.jitter_max_s)
        if jmin > jmax:
            raise ValueError("jitter_min_s must be <= jitter_max_s")
        object.__setattr__(self, "jitter_min_s", jmin)
        object.__setattr__(self, "jitter_max_s", jmax)

        object.__setattr__(
            self,
            "retry_backoff_base_s",
            _require_non_negative_finite("retry_backoff_base_s", self.retry_backoff_base_s),
        )
        object.__setattr__(
            self,
            "max_retry_after_s",
            _require_non_negative_finite("max_retry_after_s", self.max_retry_after_s),
        )
        object.__setattr__(self, "cache_ttl_s", _require_non_negative_finite("cache_ttl_s", self.cache_ttl_s))

        if self.proxy is not None:
            object.__setattr__(self, "proxy", validate_proxy_url(self.proxy))
        if self.fallback_proxy is not None:
            object.__setattr__(self, "fallback_proxy", validate_proxy_url(self.fallback_proxy))

        if not isinstance(self.accept_language, str) or _has_control_chars(self.accept_language):
            raise ValueError("accept_language must be a string without control characters")

        if isinstance(self.domain_rules, (list, tuple)):
            rules: list[DomainRule] = []
            for item in self.domain_rules:
                if not isinstance(item, DomainRule):
                    raise ValueError("domain_rules entries must be DomainRule instances")  # noqa: TRY004
                rules.append(item)
            object.__setattr__(self, "domain_rules", tuple(rules))
        else:
            raise ValueError("domain_rules must be a sequence of DomainRule instances")  # noqa: TRY004


@dataclass
class FetchResponse:
    """Normalized HTTP response returned by a transport implementation."""

    requested_url: str
    final_url: str
    status_code: int
    reason: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    raw_headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    content_type: str = ""
    http_version: str = ""
    profile: str = ""
    transport: str = ""
    elapsed_ms: float = 0.0
    retry_count: int = 0
    redirect_chain: list[str] = field(default_factory=list)
    proxy_used: bool = False
    from_cache: bool = False
    not_modified: bool = False
    etag: str | None = None
    last_modified: str | None = None


@dataclass
class ExtractMetadata:
    """Structured metadata attached to an extracted document."""

    source_url: str
    final_url: str
    status_code: int | None = None
    content_type: str = ""
    title: str = ""
    author: str = ""
    published_date: str = ""
    site_name: str = ""
    language: str = ""
    profile: str = ""
    transport: str = ""
    http_version: str = ""
    elapsed_ms: float = 0.0
    extraction_method: str = ""
    retry_count: int = 0
    proxy_used: bool = False
    from_cache: bool = False
    block_kind: BlockKind = "none"
    block_vendor: str = ""
    page_count: int | None = None
    warning: str = ""

    def to_hermes_dict(self) -> dict[str, Any]:
        """Serialize metadata into the Hermes web_extract contract."""
        data: dict[str, Any] = {
            "sourceURL": self.source_url,
            "finalURL": self.final_url,
            "title": self.title,
            "statusCode": self.status_code,
        }
        optional_strings = (
            ("contentType", self.content_type),
            ("author", self.author),
            ("publishedDate", self.published_date),
            ("siteName", self.site_name),
            ("language", self.language),
            ("profile", self.profile),
            ("transport", self.transport),
            ("httpVersion", self.http_version),
            ("extractionMethod", self.extraction_method),
            ("blockVendor", self.block_vendor),
            ("warning", self.warning),
        )
        for key, value in optional_strings:
            if value:
                data[key] = value
        if self.elapsed_ms > 0:
            data["elapsedMs"] = round(self.elapsed_ms, 2)
        if self.retry_count > 0:
            data["retryCount"] = self.retry_count
        if self.proxy_used:
            data["proxyUsed"] = True
        if self.from_cache:
            data["fromCache"] = True
        if self.block_kind != "none":
            data["blockKind"] = self.block_kind
        if self.page_count is not None:
            data["pageCount"] = self.page_count
        return data


@dataclass
class ExtractResult:
    """Extraction output matching Hermes Agent's web_extract result contract.

    Contract invariants:
    - ``url`` is the final post-redirect URL.
    - ``metadata.sourceURL`` is the originally requested URL.
    - ``raw_content`` is the full clean extracted text (never raw HTML);
      defaults to mirroring ``content`` when not explicitly provided.
    - ``raw_html`` is retained for local inspection only and is never emitted
      by ``to_hermes_dict()``.
    - ``error`` is omitted from ``to_hermes_dict()`` when ``None``.
    """

    url: str
    title: str = ""
    content: str = ""
    raw_content: str = ""
    error: str | None = None
    metadata: ExtractMetadata | None = None
    raw_html: str | None = None

    def __post_init__(self) -> None:
        if not self.raw_content and self.content:
            self.raw_content = self.content

    def to_hermes_dict(self) -> dict[str, Any]:
        """Serialize into the exact Hermes result dict (omitting error when None)."""
        meta = (
            self.metadata.to_hermes_dict()
            if self.metadata is not None
            else {
                "sourceURL": self.url,
                "finalURL": self.url,
                "title": self.title,
                "statusCode": None,
            }
        )
        clean_raw_content = self.raw_content if self.raw_content else self.content
        payload: dict[str, Any] = {
            "url": self.url,
            "title": self.title,
            "content": self.content,
            "raw_content": clean_raw_content,
            "metadata": meta,
        }
        if self.error is not None:
            payload["error"] = self.error
        return payload
