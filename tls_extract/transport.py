"""Pooled TLS-impersonating transport, SSRF-pinned redirects, and adaptive retries."""

from __future__ import annotations

import asyncio
import contextvars
import email.utils
import http.cookies
import inspect
import os
import re
import tempfile
import threading
import time
import weakref
from collections import OrderedDict
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Mapping, Sequence
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, NoReturn
from urllib.parse import unquote, urlsplit, urlunsplit

try:
    from curl_cffi import CurlECode, CurlHttpVersion, CurlOpt
    from curl_cffi.requests import AsyncSession
    from curl_cffi.requests import exceptions as curl_exceptions

    _HAS_CURL_CFFI = True
except (ImportError, OSError):
    CurlECode = None  # type: ignore[assignment,misc]
    CurlHttpVersion = None  # type: ignore[assignment,misc]
    CurlOpt = None  # type: ignore[assignment,misc]
    AsyncSession = None  # type: ignore[assignment,misc]
    curl_exceptions = None  # type: ignore[assignment]
    _HAS_CURL_CFFI = False

try:
    from curl_cffi.curl import CURLINFO_HEADER_IN as _CURLINFO_HEADER_IN
except (ImportError, OSError, AttributeError):
    _CURLINFO_HEADER_IN = 1

try:
    from curl_cffi.curl import CURLINFO_HEADER_OUT as _CURLINFO_HEADER_OUT
except (ImportError, OSError, AttributeError):
    _CURLINFO_HEADER_OUT = 2

from tls_extract.config import match_domain_rule, resolve_effective_proxy
from tls_extract.models import ExtractConfig, FetchResponse, redact_proxy_url
from tls_extract.policy import (
    PDF_MAGIC_PREFIX,
    PDF_MAGIC_SCAN_LIMIT,
    BlockClassification,
    ResolverFn,
    SSRFBlockedError,
    cannot_be_pdf_magic_prefix,
    classify_response_block,
    has_explicit_challenge_headers,
    is_abortable_binary_content_type,
    is_pdf_magic_prefix,
    is_same_origin,
    normalize_content_type_values,
    normalize_host,
    normalize_url_path_dot_segments,
    redact_text_secrets,
    redact_url_credentials,
    resolve_and_validate_target,
    resolve_redirect_url,
    sanitize_env_for_external,
    strip_cross_origin_headers,
    validate_url,
)
from tls_extract.profiles import (
    BrowserProfileSpec,
    build_escalation_chain,
    build_navigation_headers,
    map_profile_to_curl_impersonate_target,
    resolve_curl_impersonate_bin,
    resolve_profile,
)
from tls_extract.scheduler import _has_pending_cancel, _WeakLoopMap

try:
    import certifi as _certifi
except ImportError:  # pragma: no cover - certifi is a curl-cffi dependency
    _certifi = None

_REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_NO_BODY_STATUSES: frozenset[int] = frozenset({204, 304})
_CA_ENV_KEYS: tuple[str, ...] = ("CURL_CA_BUNDLE", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE")
_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    }
)
_HTTP_VERSION_MAP: dict[int, str] = (
    {
        int(CurlHttpVersion.V1_0): "HTTP/1.0",
        int(CurlHttpVersion.V1_1): "HTTP/1.1",
        int(CurlHttpVersion.V2_0): "HTTP/2",
        int(CurlHttpVersion.V2TLS): "HTTP/2",
        int(CurlHttpVersion.V2_PRIOR_KNOWLEDGE): "HTTP/2",
        int(CurlHttpVersion.V3): "HTTP/3",
        int(CurlHttpVersion.V3ONLY): "HTTP/3",
    }
    if CurlHttpVersion is not None
    else {}
)
_STATUS_LINE_RE = re.compile(r"^HTTP/(?P<ver>\d+(?:\.\d+)?)\s+(?P<code>\d{3})(?:\s+(?P<reason>.*))?$")
_MAX_COOKIES_PER_JAR = 64
_CURL_READ_CHUNK_BYTES = 16384
_MAX_STDERR_BYTES = 65536
_SUBPROCESS_PROXY_ENV_KEYS: frozenset[str] = frozenset(
    {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}
)
_MIN_TIMEOUT_S = 0.001
_BINARY_MAGIC_DECIDE_BYTES = 16
_PDF_PREFIX_SCAN_LIMIT = PDF_MAGIC_SCAN_LIMIT
_AMBIGUOUS_BINARY_MIMES: frozenset[str] = frozenset({"application/octet-stream"})
_PDF_MAGIC_PREFIX = PDF_MAGIC_PREFIX

PoolKey = tuple[str | None, str | None, bool | str, bool, str]
SleepFn = Callable[[float], Awaitable[None]]
_PoolCloseChainEntry = tuple[
    weakref.ReferenceType["SessionPool"],
    weakref.ReferenceType[asyncio.Future[Any]],
]
_ACTIVE_POOL_CLOSE_CHAIN: contextvars.ContextVar[tuple[_PoolCloseChainEntry, ...]] = (
    contextvars.ContextVar(
        "tls_extract_active_pool_close_chain",
        default=(),
    )
)
_POOL_ACLOSE_START_GATE: contextvars.ContextVar[asyncio.Future[None] | None] = (
    contextvars.ContextVar(
        "tls_extract_pool_aclose_start_gate",
        default=None,
    )
)


def _prune_pool_close_chain() -> tuple[_PoolCloseChainEntry, ...]:
    out: list[_PoolCloseChainEntry] = []
    for p_ref, f_ref in _ACTIVE_POOL_CLOSE_CHAIN.get():
        fut = f_ref()
        if p_ref() is not None and fut is not None and not fut.done():
            out.append((p_ref, f_ref))
    return tuple(out)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _format_safe_error(error: BaseException | str, *, proxy_url: str | None = None) -> str:
    """Redact embedded URLs and proxy credentials from exception messages."""
    text = redact_text_secrets(str(error))
    if proxy_url:
        redacted_proxy = redact_proxy_url(proxy_url) or "<redacted-proxy>"
        text = text.replace(proxy_url, redacted_proxy)
        try:
            parsed = urlsplit(proxy_url)
        except ValueError:
            parsed = None
        if parsed is not None:
            if parsed.netloc and "@" in parsed.netloc:
                _, _, hostport = parsed.netloc.rpartition("@")
                text = text.replace(parsed.netloc, f"***@{hostport}")
            for raw_secret in (parsed.password, unquote(parsed.password or "")):
                if not raw_secret:
                    continue
                if len(raw_secret) >= 3:
                    text = text.replace(raw_secret, "***")
                else:
                    text = re.sub(
                        rf"(?<![A-Za-z0-9]){re.escape(raw_secret)}(?![A-Za-z0-9])",
                        "***",
                        text,
                    )
    return text


def _sanitize_error_message(message: str) -> str:
    return redact_text_secrets(str(message))


class TransportError(RuntimeError):
    """Base transport error with automatic credential redaction."""

    def __init__(self, message: str = "") -> None:
        super().__init__(_sanitize_error_message(message))


class TransportTimeoutError(TransportError):
    """Raised when a connect, read, DNS, or total fetch timeout expires."""


class ResponseTooLargeError(TransportError):
    """Raised when a response body exceeds the configured byte limit."""

    def __init__(self, limit_bytes: int, received_bytes: int, message: str | None = None) -> None:
        self.limit_bytes = limit_bytes
        self.received_bytes = received_bytes
        detail = message or f"Response body exceeds limit ({received_bytes} > {limit_bytes} bytes)"
        super().__init__(detail)


class BinaryContentAbortedError(TransportError):
    """Raised when an abortable binary MIME type or magic signature is detected."""

    def __init__(self, content_type: str, label: str, message: str | None = None) -> None:
        self.content_type = content_type
        self.label = label
        detail = message or f"Aborted binary response: {label}"
        super().__init__(detail)


class TooManyRedirectsError(TransportError):
    """Raised when redirects exceed ``max_redirects``."""

    def __init__(
        self,
        max_redirects: int,
        redirect_chain: Sequence[str] = (),
        message: str | None = None,
    ) -> None:
        self.max_redirects = max_redirects
        self.redirect_chain = tuple(redact_url_credentials(item) for item in redirect_chain)
        detail = message or f"Exceeded maximum redirects ({max_redirects})"
        super().__init__(detail)


class ExtractionCancelledError(TransportError):
    """Raised when cooperative cancellation is signaled."""


def _is_pdf_magic(chunk: bytes) -> bool:
    return is_pdf_magic_prefix(chunk)


def _cannot_be_pdf_prefix(chunk: bytes) -> bool:
    return cannot_be_pdf_magic_prefix(chunk)


@dataclass
class _ResponseHeaderPolicy:
    limit_bytes: int
    content_length: int | None
    content_type: str
    defer_binary_mime: str | None = None
    defer_oversize: bool = False
    explicit_challenge: bool = False


_HTTP_OWS = " \t\r\n"


def _evaluate_response_headers(
    status_code: int,
    headers_dict: Mapping[str, str],
    config: ExtractConfig,
    raw_headers: Sequence[tuple[str, str]] = (),
) -> _ResponseHeaderPolicy:
    content_type = normalize_content_type_values([headers_dict.get("content-type", "")])
    mime = content_type.split(";", 1)[0].strip(_HTTP_OWS).lower()
    is_pdf_ct = mime == "application/pdf"
    limit_bytes = config.max_pdf_bytes if (is_pdf_ct and config.enable_pdf) else config.max_html_bytes
    content_length = _parse_content_length(headers_dict)
    if has_explicit_challenge_headers(status_code, headers_dict, raw_headers=raw_headers):
        return _ResponseHeaderPolicy(
            limit_bytes=0,
            content_length=content_length,
            content_type=content_type,
            explicit_challenge=True,
        )
    defer_binary_mime: str | None = None
    defer_oversize = False

    if status_code < 400:
        should_abort, label = is_abortable_binary_content_type(content_type)
        if should_abort:
            if config.enable_pdf and mime in _AMBIGUOUS_BINARY_MIMES:
                defer_binary_mime = label
            else:
                raise BinaryContentAbortedError(content_type, label)

    if content_length is not None:
        if config.enable_pdf and not is_pdf_ct and status_code < 400:
            header_hard_limit = max(config.max_html_bytes, config.max_pdf_bytes)
            if content_length > header_hard_limit:
                raise ResponseTooLargeError(limit_bytes, content_length)
            if content_length > limit_bytes:
                defer_oversize = True
        elif content_length > limit_bytes:
            raise ResponseTooLargeError(limit_bytes, content_length)

    return _ResponseHeaderPolicy(
        limit_bytes=limit_bytes,
        content_length=content_length,
        content_type=content_type,
        defer_binary_mime=defer_binary_mime,
        defer_oversize=defer_oversize,
    )


def _max_prefix_buffer_bytes(*, status_code: int, config: ExtractConfig) -> int:
    if config.enable_pdf and status_code < 400:
        return _PDF_PREFIX_SCAN_LIMIT
    return _BINARY_MAGIC_DECIDE_BYTES


def _effective_stream_limit(
    *,
    limit_bytes: int,
    magic_checked: bool,
    status_code: int,
    config: ExtractConfig,
) -> int:
    if not magic_checked and config.enable_pdf and status_code < 400:
        scan_ceiling = min(_PDF_PREFIX_SCAN_LIMIT, config.max_pdf_bytes)
        return min(
            max(limit_bytes, scan_ceiling),
            max(config.max_html_bytes, config.max_pdf_bytes),
        )
    return limit_bytes


def _check_prefix_magic(
    prefix_bytes: bytes,
    *,
    finalized: bool,
    status_code: int,
    config: ExtractConfig,
    policy: _ResponseHeaderPolicy,
) -> tuple[bool, int]:
    if policy.explicit_challenge:
        return True, policy.limit_bytes
    if status_code >= 400:
        return True, policy.limit_bytes

    if _is_pdf_magic(prefix_bytes):
        if config.enable_pdf:
            new_limit = config.max_pdf_bytes
            if policy.content_length is not None and policy.content_length > new_limit:
                raise ResponseTooLargeError(new_limit, policy.content_length)
            return True, new_limit
        return True, policy.limit_bytes

    can_still_be_pdf = (
        config.enable_pdf
        and status_code < 400
        and not _cannot_be_pdf_prefix(prefix_bytes)
    )
    if can_still_be_pdf:
        decided_not_pdf = finalized or len(prefix_bytes) >= _PDF_PREFIX_SCAN_LIMIT
    else:
        decided_not_pdf = (
            finalized
            or len(prefix_bytes) >= _BINARY_MAGIC_DECIDE_BYTES
            or _cannot_be_pdf_prefix(prefix_bytes)
        )

    if policy.defer_binary_mime is not None and decided_not_pdf:
        magic = sniff_binary_magic(prefix_bytes) if status_code < 400 else None
        if magic is not None:
            raise BinaryContentAbortedError(policy.content_type, f"binary magic ({magic})")
        raise BinaryContentAbortedError(policy.content_type, policy.defer_binary_mime)

    if policy.defer_oversize and decided_not_pdf:
        raise ResponseTooLargeError(policy.limit_bytes, policy.content_length or 0)

    if status_code < 400:
        magic = sniff_binary_magic(prefix_bytes)
        if magic is not None:
            raise BinaryContentAbortedError(policy.content_type, f"binary magic ({magic})")
        if (
            finalized
            or (can_still_be_pdf and len(prefix_bytes) >= _PDF_PREFIX_SCAN_LIMIT)
            or (not can_still_be_pdf and len(prefix_bytes) >= _BINARY_MAGIC_DECIDE_BYTES)
        ):
            return True, policy.limit_bytes
    elif finalized or len(prefix_bytes) >= _BINARY_MAGIC_DECIDE_BYTES:
        return True, policy.limit_bytes

    return False, policy.limit_bytes


def sniff_binary_magic(chunk: bytes) -> str | None:
    """Detect common binary file signatures; never flags PDFs or text formats."""
    if not chunk:
        return None
    if _is_pdf_magic(chunk):
        return None
    if chunk.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if chunk.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if chunk.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if len(chunk) >= 12 and chunk[:4] == b"RIFF" and chunk[8:12] == b"WEBP":
        return "webp"
    if chunk.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if chunk.startswith(b"\x1f\x8b\x08"):
        return "gzip"
    if chunk.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if chunk.startswith((b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")):
        return "rar"
    if chunk.startswith(b"\x7fELF"):
        return "elf"
    if chunk.startswith(b"\x00asm"):
        return "wasm"
    if chunk.startswith(
        (
            b"\xfe\xed\xfa\xce",
            b"\xfe\xed\xfa\xcf",
            b"\xce\xfa\xed\xfe",
            b"\xcf\xfa\xed\xfe",
            b"\xca\xfe\xba\xbe",
        )
    ):
        return "mach-o"
    if len(chunk) >= 12 and chunk[4:8] == b"ftyp":
        return "mp4"
    if chunk.startswith(b"\x1a\x45\xdf\xa3"):
        return "webm"
    if chunk.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if chunk.startswith(b"OggS"):
        return "ogg"
    if chunk.startswith(b"fLaC"):
        return "flac"
    return None


@dataclass
class _StoredCookie:
    name: str
    value: str
    domain: str
    host_only: bool
    path: str
    secure: bool
    expires_at: float | None


def _default_cookie_path(request_path: str) -> str:
    if not request_path or not request_path.startswith("/"):
        return "/"
    if request_path == "/":
        return "/"
    slash_idx = request_path.rfind("/")
    if slash_idx <= 0:
        return "/"
    return request_path[:slash_idx]


def _cookie_path_matches(request_path: str, cookie_path: str) -> bool:
    if not request_path:
        request_path = "/"
    if request_path == cookie_path:
        return True
    if request_path.startswith(cookie_path):
        if cookie_path.endswith("/"):
            return True
        if len(request_path) > len(cookie_path) and request_path[len(cookie_path)] == "/":
            return True
    return False


def _is_ip_host(host: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _cookie_request_path(path: str) -> str:
    return normalize_url_path_dot_segments(_percent_encode_wire_part(path))


class _ScopedCookieJar:
    """In-memory cookie jar strictly scoped to one fetch and its redirects."""

    def __init__(self, *, max_cookies: int = _MAX_COOKIES_PER_JAR) -> None:
        self._cookies: dict[tuple[str, str, str], _StoredCookie] = {}
        self._max_cookies = max_cookies

    def _evict_expired(self, now: float) -> None:
        expired_keys = [
            key for key, cookie in self._cookies.items() if cookie.expires_at is not None and cookie.expires_at <= now
        ]
        for key in expired_keys:
            del self._cookies[key]

    def update_from_headers(self, url: str, raw_headers: Sequence[tuple[str, str]]) -> None:
        """Parse and store matching ``Set-Cookie`` headers for ``url``."""
        parsed = urlsplit(url)
        req_host = normalize_host(parsed.hostname or "")
        if not req_host:
            return
        req_path = _cookie_request_path(parsed.path)
        now_wall = time.time()
        now_dt = datetime.now(UTC)

        for name, value in raw_headers:
            if name.strip(_HTTP_OWS).lower() != "set-cookie":
                continue
            self._store_header(req_host, req_path, value, now_wall, now_dt)

    def _store_header(
        self,
        req_host: str,
        req_path: str,
        header_value: str,
        now_wall: float,
        now_dt: datetime,
    ) -> None:
        if not header_value or _has_control_chars(header_value):
            return
        cookie = http.cookies.SimpleCookie()
        try:
            cookie.load(header_value)
        except http.cookies.CookieError:
            return
        if not cookie:
            return

        for cookie_name, morsel in cookie.items():
            if not cookie_name:
                continue
            raw_domain = (morsel["domain"] or "").strip().lstrip(".").rstrip(".")
            if raw_domain:
                domain = normalize_host(raw_domain)
                if not domain:
                    continue
                # Reject IP-host Domain mismatch, single-label non-matching domains, and cookie tossing.
                if _is_ip_host(req_host):
                    if domain != req_host:
                        continue
                elif (
                    ("." not in domain and domain != req_host)
                    or not (req_host == domain or req_host.endswith("." + domain))
                ):
                    continue
                host_only = False
            else:
                domain = req_host
                host_only = True

            raw_path = (morsel["path"] or "").strip()
            path = raw_path if raw_path.startswith("/") else _default_cookie_path(req_path)
            secure = bool(morsel["secure"])

            expires_at: float | None = None
            raw_max_age = (morsel["max-age"] or "").strip()
            if raw_max_age:
                try:
                    max_age = int(raw_max_age)
                except ValueError:
                    max_age = None
                if max_age is not None:
                    expires_at = now_wall + max_age
            if expires_at is None:
                raw_expires = (morsel["expires"] or "").strip()
                if raw_expires:
                    try:
                        exp_dt = email.utils.parsedate_to_datetime(raw_expires)
                    except (TypeError, ValueError, IndexError, OverflowError):
                        exp_dt = None
                    if exp_dt is not None:
                        if exp_dt.tzinfo is None:
                            exp_dt = exp_dt.replace(tzinfo=UTC)
                        expires_at = now_wall + (exp_dt - now_dt).total_seconds()

            key = (cookie_name, domain, path)
            if expires_at is not None and expires_at <= now_wall:
                self._cookies.pop(key, None)
                continue

            if key not in self._cookies and len(self._cookies) >= self._max_cookies:
                self._evict_expired(now_wall)
                if len(self._cookies) >= self._max_cookies:
                    oldest_key = next(iter(self._cookies))
                    del self._cookies[oldest_key]

            self._cookies[key] = _StoredCookie(
                name=cookie_name,
                value=morsel.value,
                domain=domain,
                host_only=host_only,
                path=path,
                secure=secure,
                expires_at=expires_at,
            )

    def build_cookie_header(self, url: str) -> str:
        """Return a formatted ``Cookie`` header for cookies matching ``url``."""
        now_wall = time.time()
        self._evict_expired(now_wall)
        if not self._cookies:
            return ""
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        req_host = normalize_host(parsed.hostname or "")
        req_path = _cookie_request_path(parsed.path)
        if not req_host:
            return ""

        matches: list[_StoredCookie] = []
        for cookie in self._cookies.values():
            if cookie.secure and scheme != "https":
                continue
            if cookie.host_only:
                if req_host != cookie.domain:
                    continue
            elif not (req_host == cookie.domain or req_host.endswith("." + cookie.domain)):
                continue
            if not _cookie_path_matches(req_path, cookie.path):
                continue
            matches.append(cookie)

        if not matches:
            return ""
        matches.sort(key=lambda item: len(item.path), reverse=True)
        return "; ".join(f"{item.name}={item.value}" for item in matches)


def _merge_cookie_headers(existing_cookie: str | None, jar_cookie: str) -> str:
    if not existing_cookie:
        return jar_cookie
    if not jar_cookie:
        return existing_cookie
    merged: OrderedDict[str, str] = OrderedDict()
    for source in (existing_cookie, jar_cookie):
        for part in source.split(";"):
            item = part.strip()
            if not item:
                continue
            if "=" in item:
                k, v = item.split("=", 1)
                merged[k.strip()] = v.strip()
            else:
                merged[item] = ""
    return "; ".join(f"{k}={v}" if v != "" else k for k, v in merged.items())


def _first_non_empty_header(
    raw_headers: Sequence[tuple[str, str]],
    name_lower: str,
) -> str | None:
    for name, value in raw_headers:
        if name.strip(_HTTP_OWS).lower() == name_lower:
            cleaned = value.strip(_HTTP_OWS)
            if cleaned:
                return cleaned
    return None


def _headers_list_to_dict(raw_headers: Sequence[tuple[str, str]]) -> dict[str, str]:
    headers: dict[str, str] = {}
    content_type_values: list[str] = []
    for name, value in raw_headers:
        key = name.strip(_HTTP_OWS).lower()
        if not key:
            continue
        if key == "content-type":
            content_type_values.append(value)
            continue
        if key in headers:
            sep = "\n" if key == "set-cookie" else ", "
            headers[key] = f"{headers[key]}{sep}{value}"
        else:
            headers[key] = value
    if content_type_values:
        headers["content-type"] = normalize_content_type_values(content_type_values)
    return headers


def _parse_content_length(headers: Mapping[str, str]) -> int | None:
    raw = headers.get("content-length")
    if raw is None:
        return None
    first = raw.split(",", 1)[0].strip(_HTTP_OWS)
    if not first or not first.isdigit():
        return None
    try:
        value = int(first)
    except ValueError:
        return None
    return value if value >= 0 else None


def _resolve_verify_arg(config: ExtractConfig, active_env: Mapping[str, str], host: str) -> bool | str:
    if not config.verify_tls:
        return False
    sanitized = sanitize_env_for_external(active_env, host)
    for key in _CA_ENV_KEYS:
        candidate = sanitized.get(key, "").strip()
        if candidate and os.path.isfile(candidate):
            return candidate
    # Always pin certifi when available so live os.environ mutations cannot skew key vs session
    # verify arguments or let curl_cffi silently inherit a dirty process-wide CA bundle.
    if _certifi is not None:
        certifi_path = _certifi.where()
        if certifi_path and os.path.isfile(certifi_path):
            return certifi_path
    return True


def _build_plain_headers(
    *,
    accept_language: str,
    extra_headers: Mapping[str, str] | Sequence[tuple[str, str]] = (),
    referer: str | None = None,
) -> dict[str, str]:
    items = extra_headers.items() if isinstance(extra_headers, Mapping) else extra_headers
    out: dict[str, str] = {}
    lower_keys: dict[str, str] = {}
    for raw_name, raw_value in items:
        if not isinstance(raw_name, str) or not isinstance(raw_value, str):
            continue
        if _has_control_chars(raw_name) or _has_control_chars(raw_value):
            raise ValueError("Header names and values must not contain control characters")
        name = raw_name.strip()
        if not name:
            continue
        name_l = name.lower()
        if name_l in _HOP_BY_HOP_HEADERS:
            continue
        if name_l in lower_keys:
            del out[lower_keys[name_l]]
        out[name] = raw_value
        lower_keys[name_l] = name
    if accept_language and not _has_control_chars(accept_language) and "accept-language" not in lower_keys:
        out["Accept-Language"] = accept_language
    if referer:
        if _has_control_chars(referer):
            raise ValueError("Referer header must not contain control characters")
        if "referer" not in lower_keys:
            out["Referer"] = referer
    return out


def _apply_cookie_header(headers: dict[str, str], jar_cookie: str) -> dict[str, str]:
    if not jar_cookie:
        return headers
    cookie_key = next((k for k in headers if k.lower() == "cookie"), None)
    if cookie_key is None:
        headers["Cookie"] = jar_cookie
    else:
        headers[cookie_key] = _merge_cookie_headers(headers[cookie_key], jar_cookie)
    return headers


def _check_cancelled(is_cancelled: Callable[[], bool] | None) -> None:
    if is_cancelled is not None and is_cancelled():
        raise ExtractionCancelledError("Extraction cancelled")


def _strip_conditional_headers(
    headers: Sequence[tuple[str, str]],
) -> list[tuple[str, str]]:
    drop = frozenset({"if-none-match", "if-modified-since"})
    return [(k, v) for k, v in headers if k.strip().lower() not in drop]


def _normalize_header_pairs(
    headers: Mapping[str, str] | Sequence[tuple[str, str]],
) -> list[tuple[str, str]]:
    items = headers.items() if isinstance(headers, Mapping) else headers
    return [(str(k), str(v)) for k, v in items]


def _extract_effective_referer(
    headers: Sequence[tuple[str, str]],
    referer: str | None,
) -> tuple[list[tuple[str, str]], str | None]:
    """Extract any Referer from headers (last wins, overrides referer arg)."""
    filtered: list[tuple[str, str]] = []
    effective = referer
    for name, value in headers:
        if name.strip().lower() == "referer":
            if _has_control_chars(name) or _has_control_chars(value):
                raise ValueError("Referer header must not contain control characters")
            effective = value.strip() or None
        else:
            filtered.append((name, value))
    return filtered, effective


def _is_https_downgrade(prev_url: str, next_url: str) -> bool:
    return (
        urlsplit(prev_url).scheme.lower() == "https"
        and urlsplit(next_url).scheme.lower() == "http"
    )


def _root_referer(url: str) -> str | None:
    try:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        port = parsed.port
    except ValueError:
        return None
    if scheme not in ("http", "https") or not host:
        return None
    default_port = 443 if scheme == "https" else 80
    host_display = f"[{host}]" if ":" in host else host
    port_part = f":{port}" if (port is not None and port != default_port) else ""
    return f"{scheme}://{host_display}{port_part}/"


def _update_referer_for_cross_origin(
    active_referer: str | None,
    current_url: str,
    next_url: str,
) -> str | None:
    if not active_referer:
        return None
    if _is_https_downgrade(current_url, next_url) or _is_https_downgrade(active_referer, next_url):
        return None
    return _root_referer(active_referer)


def _raise_blocked_url(url: str, reason: str) -> NoReturn:
    if reason == "userinfo-not-allowed" or (isinstance(url, str) and "@" in url):
        raise SSRFBlockedError(f"Blocked URL ({reason})")
    raise SSRFBlockedError(f"Blocked URL ({reason}): {redact_url_credentials(url)}")


_MAX_OBSERVED_HEADER_BYTES = 262144
_REAL_ASYNC_SESSION = AsyncSession
_REQUEST_CURL_OPTIONS: contextvars.ContextVar[dict[Any, Any] | None] = contextvars.ContextVar(
    "tls_extract_request_curl_options",
    default=None,
)


_OUTGOING_REQ_LINE_RE = re.compile(rb"^(?P<method>[A-Z]+)\s+\S+\s+HTTP/")


def _expects_http_proxy_connect(url: str, proxy_url: str | None) -> bool:
    return (
        proxy_url is not None
        and urlsplit(url).scheme.lower() == "https"
        and urlsplit(proxy_url).scheme.lower() in ("http", "https")
    )


async def _cleanup_curl_request_and_challenge(
    challenge_task: asyncio.Task[Any],
    req_task: asyncio.Task[Any],
) -> None:
    try:
        try:
            await _cancel_and_await_task(challenge_task)
        finally:
            await _cleanup_curl_req_task(req_task)
    finally:
        challenge_task = None  # type: ignore[assignment]
        req_task = None  # type: ignore[assignment]


async def _cancel_and_await_task(task: asyncio.Task[Any]) -> None:
    pending_cancel: asyncio.CancelledError | None = None
    current: asyncio.Task[Any] | None = None
    try:
        if not task.done():
            task.cancel()
        current = asyncio.current_task()
        had_pending_cancel = _has_pending_cancel(current)
        while not task.done():
            try:
                await _wait_done_neutral(task)
            except asyncio.CancelledError as exc:
                if pending_cancel is None:
                    pending_cancel = exc
        if not task.cancelled():
            task.exception()
        if pending_cancel is not None:
            raise pending_cancel
        if had_pending_cancel:
            await asyncio.sleep(0)
    finally:
        task = None  # type: ignore[assignment]
        current = None
        pending_cancel = None


class _CurlHeaderObserver:
    """Per-hop libcurl DEBUGFUNCTION observer for complete HTTP header blocks."""

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop
        self._loop_tid = threading.get_ident()
        self._current_block = bytearray()
        self._block_overflow = False
        self._in_connect_phase = False
        self.saw_complete_headers = False
        self.ever_overflowed = False
        self.last_raw_headers: list[tuple[str, str]] | None = None
        self.detected_challenge: tuple[int, str, str, list[tuple[str, str]], dict[str, str]] | None = None
        self.challenge_ready = asyncio.Event()

    def __call__(self, info_type: int, data: bytes) -> None:
        try:
            if not data:
                return
            if info_type == _CURLINFO_HEADER_OUT:
                first_line = data.lstrip().split(b"\n", 1)[0]
                match = _OUTGOING_REQ_LINE_RE.match(first_line)
                if match is not None:
                    self._in_connect_phase = match.group("method") == b"CONNECT"
                return
            if info_type != _CURLINFO_HEADER_IN:
                return
            if len(self._current_block) + len(data) <= _MAX_OBSERVED_HEADER_BYTES:
                self._current_block.extend(data)
            else:
                self._block_overflow = True
                self.ever_overflowed = True
            is_block_end = data in (b"\r\n", b"\n") or self._current_block.endswith(
                (b"\r\n\r\n", b"\n\n")
            )
            if not is_block_end:
                return
            raw_block = bytes(self._current_block)
            self._current_block.clear()
            was_overflow = self._block_overflow
            self._block_overflow = False
            if was_overflow:
                self.last_raw_headers = None
                return
            if self.detected_challenge is not None:
                return
            parsed = _parse_curl_header_dump(raw_block)
            if parsed is None:
                return
            p_status, p_reason, p_ver, p_raw_hdrs = parsed
            if p_ver == "HTTP/2.0":
                p_ver = "HTTP/2"
            if self._in_connect_phase or p_status < 200:
                return
            self.saw_complete_headers = True
            self.last_raw_headers = p_raw_hdrs
            p_hdrs_dict = _headers_list_to_dict(p_raw_hdrs)
            if (
                p_status not in _REDIRECT_STATUSES
                and p_status not in _NO_BODY_STATUSES
                and has_explicit_challenge_headers(p_status, p_hdrs_dict, raw_headers=p_raw_hdrs)
            ):
                self.detected_challenge = (
                    p_status,
                    p_reason,
                    p_ver,
                    p_raw_hdrs,
                    p_hdrs_dict,
                )
                if threading.get_ident() == self._loop_tid:
                    self.challenge_ready.set()
                else:
                    self._loop.call_soon_threadsafe(self.challenge_ready.set)
        except Exception:  # noqa: BLE001 - never raise into libcurl C callback
            return


async def _cleanup_curl_req_task(task: asyncio.Task[Any]) -> None:
    if not task.done():
        task.cancel()
    try:
        raced_rsp = await task
    except (asyncio.CancelledError, Exception):  # noqa: BLE001 - swallow raced request errors during teardown
        return
    raced_aclose = getattr(raced_rsp, "aclose", None)
    if callable(raced_aclose):
        with suppress(Exception):
            await raced_aclose()


def _build_observed_challenge_response(
    *,
    requested_url: str,
    final_url: str,
    found: tuple[int, str, str, list[tuple[str, str]], dict[str, str]],
    profile_label: str,
    start_perf: float,
    redirect_chain: list[str],
    proxy_used: bool,
) -> FetchResponse:
    c_status, c_reason, c_ver, c_raw_hdrs, c_hdrs_dict = found
    return FetchResponse(
        requested_url=requested_url,
        final_url=final_url,
        status_code=c_status,
        reason=c_reason,
        headers=c_hdrs_dict,
        raw_headers=c_raw_hdrs,
        body=b"",
        content_type=c_hdrs_dict.get("content-type", ""),
        http_version=c_ver,
        profile=profile_label,
        transport="curl_cffi",
        elapsed_ms=max(0.0, (time.perf_counter() - start_perf) * 1000.0),
        redirect_chain=redirect_chain,
        proxy_used=proxy_used,
        etag=_first_non_empty_header(c_raw_hdrs, "etag"),
        last_modified=_first_non_empty_header(c_raw_hdrs, "last-modified"),
    )


if _REAL_ASYNC_SESSION is not None:

    class _HeaderObservingAsyncSession(_REAL_ASYNC_SESSION):  # type: ignore[misc,valid-type]
        @property
        def curl_options(self) -> dict[Any, Any]:
            base = self.__dict__.get("_base_curl_options") or {}
            extra = _REQUEST_CURL_OPTIONS.get()
            if not extra:
                return base
            return {**base, **extra}

        @curl_options.setter
        def curl_options(self, value: dict[Any, Any] | None) -> None:
            self.__dict__["_base_curl_options"] = dict(value) if value else {}

else:
    _HeaderObservingAsyncSession = None  # type: ignore[assignment,misc]


def _create_async_session(key: PoolKey) -> Any:
    if AsyncSession is None:
        raise TransportError(
            "curl_cffi is not installed; install curl-cffi or configure transport='curl_impersonate'"
        )
    impersonate_target, proxy_url, verify_arg, http3, resolve_entry = key
    kwargs: dict[str, Any] = {
        "trust_env": False,
        "discard_cookies": True,
        "proxy": proxy_url,
        "verify": verify_arg,
        "max_clients": 16,
    }
    if impersonate_target is not None:
        kwargs["impersonate"] = impersonate_target
    if http3 and CurlHttpVersion is not None:
        kwargs["http_version"] = CurlHttpVersion.V3
    if resolve_entry and CurlOpt is not None:
        kwargs["curl_options"] = {CurlOpt.RESOLVE: [resolve_entry]}
    if (
        _HeaderObservingAsyncSession is not None
        and _REAL_ASYNC_SESSION is not None
        and AsyncSession is _REAL_ASYNC_SESSION
    ):
        return _HeaderObservingAsyncSession(**kwargs)
    return AsyncSession(**kwargs)


@dataclass
class _PooledSession:
    key: PoolKey
    session: Any
    last_used: float
    active_borrows: int = 0
    retired: bool = False
    closing_future: asyncio.Future[None] | None = None
    closed: bool = False


class _LoopPoolState:
    def __init__(self) -> None:
        self.sessions: OrderedDict[PoolKey, _PooledSession] = OrderedDict()


_enter_task = getattr(asyncio.tasks, "_enter_task", None)
_leave_task = getattr(asyncio.tasks, "_leave_task", None)


class _CleanupTask(asyncio.Future[Any]):
    """Minimal task-context coroutine runner using only Future/call_soon (no create_task/Task)."""

    def __init__(
        self,
        loop: asyncio.AbstractEventLoop,
        coro: Coroutine[Any, Any, Any],
    ) -> None:
        super().__init__(loop=loop)
        self._coro: Coroutine[Any, Any, Any] | None = coro
        self._context = contextvars.copy_context()
        self._fut_waiter: asyncio.Future[Any] | None = None
        self._must_cancel = False
        self._cancel_message: Any = None
        self._num_cancels_requested = 0
        try:
            loop.call_soon(self._step, context=self._context)
        except RuntimeError:
            coro.close()
            self._coro = None
            super().cancel()

    def cancelling(self) -> int:
        return self._num_cancels_requested

    def uncancel(self) -> int:
        if self._num_cancels_requested > 0:
            self._num_cancels_requested -= 1
        return self._num_cancels_requested

    def cancel(self, msg: Any = None) -> bool:
        if self.done():
            return False
        self._num_cancels_requested += 1
        if self._fut_waiter is not None and self._fut_waiter.cancel(msg):
            return True
        self._must_cancel = True
        self._cancel_message = msg
        return True

    def _wakeup(self, future: asyncio.Future[Any]) -> None:
        try:
            future.result()
        except BaseException as exc:  # noqa: BLE001 — forward awaited failure into coroutine
            self._step(exc)
        else:
            self._step()

    def _schedule_step(self, exc: BaseException | None = None) -> None:
        try:
            if exc is None:
                self._loop.call_soon(self._step, context=self._context)
            else:
                self._loop.call_soon(self._step, exc, context=self._context)
        except RuntimeError:
            if self._coro is not None:
                self._coro.close()
                self._coro = None
            if not self.done():
                super().cancel()

    def _step(self, exc: BaseException | None = None) -> None:
        if self.done() or self._coro is None:
            return
        coro = self._coro
        self._fut_waiter = None
        if self._must_cancel:
            if not isinstance(exc, asyncio.CancelledError):
                exc = (
                    asyncio.CancelledError(self._cancel_message)
                    if self._cancel_message is not None
                    else asyncio.CancelledError()
                )
            self._must_cancel = False
            self._cancel_message = None

        entered = False
        if (
            _enter_task is not None
            and _leave_task is not None
            and asyncio.current_task(self._loop) is None
        ):
            _enter_task(self._loop, self)
            entered = True
        try:
            result = coro.send(None) if exc is None else coro.throw(exc)
        except StopIteration as stop:
            self._coro = None
            if self._must_cancel:
                msg = self._cancel_message
                self._must_cancel = False
                self._cancel_message = None
                super().cancel(msg)
            else:
                super().set_result(stop.value)
            return
        except asyncio.CancelledError as cexc:
            self._coro = None
            super().cancel(cexc.args[0] if cexc.args else None)
            return
        except (KeyboardInterrupt, SystemExit) as kexc:
            self._coro = None
            super().set_exception(kexc)
            raise
        except BaseException as bexc:  # noqa: BLE001 — relay coroutine exception onto Future
            self._coro = None
            super().set_exception(bexc)
            return
        finally:
            if entered and _leave_task is not None:
                _leave_task(self._loop, self)

        blocking = getattr(result, "_asyncio_future_blocking", None)
        if blocking is not None:
            if getattr(result, "_loop", None) is not self._loop:
                self._schedule_step(
                    RuntimeError("Cleanup task awaited Future attached to a different loop")
                )
            elif not blocking:
                self._schedule_step(
                    RuntimeError("yield was used instead of yield from in cleanup task")
                )
            elif result is self:
                self._schedule_step(RuntimeError("Cleanup task cannot await itself"))
            else:
                result._asyncio_future_blocking = False
                result.add_done_callback(self._wakeup, context=self._context)
                self._fut_waiter = result
                if self._must_cancel and self._fut_waiter.cancel(self._cancel_message):
                    self._must_cancel = False
                    self._cancel_message = None
        elif result is None:
            self._schedule_step()
        else:
            self._schedule_step(
                RuntimeError(f"Unsupported yield from cleanup coroutine: {type(result).__name__}")
            )


def _create_cleanup_future(
    loop: asyncio.AbstractEventLoop,
    coro_factory: Callable[[], Coroutine[Any, Any, Any]],
) -> asyncio.Future[Any]:
    coro = coro_factory()
    try:
        return loop.create_task(coro)
    except Exception:  # noqa: BLE001 — retry with raw asyncio.Task bypassing rejecting factory
        coro.close()
    except BaseException:
        coro.close()
        raise

    fallback_coro = coro_factory()
    try:
        return asyncio.Task(fallback_coro, loop=loop)
    except Exception:  # noqa: BLE001 — final task-context Future runner never drops cleanup
        fallback_coro.close()
    except BaseException:
        fallback_coro.close()
        raise

    return _CleanupTask(loop, coro_factory())


async def _wait_done_neutral(target: asyncio.Future[Any]) -> None:
    """Wait until ``target`` finishes without attaching this frame to ``target``'s exception traceback."""
    if target.done():
        return
    loop = asyncio.get_running_loop()
    done_fut: asyncio.Future[None] = loop.create_future()

    def _on_done(_finished: asyncio.Future[Any]) -> None:
        if not done_fut.done():
            done_fut.set_result(None)

    target.add_done_callback(_on_done)
    try:
        if not target.done():
            await done_fut
    finally:
        if not target.done():
            target.remove_done_callback(_on_done)
        target = None  # type: ignore[assignment]


async def _await_task_with_timeout(
    fut: asyncio.Future[Any],
    timeout_s: float,
) -> bool:
    if fut.done():
        return True
    loop = asyncio.get_running_loop()
    waiter: asyncio.Future[bool] = loop.create_future()

    def _on_fut_done(_done: asyncio.Future[Any]) -> None:
        if not waiter.done():
            waiter.set_result(True)

    def _on_timeout() -> None:
        if not waiter.done():
            waiter.set_result(False)

    fut.add_done_callback(_on_fut_done)
    handle = loop.call_later(max(_MIN_TIMEOUT_S, timeout_s), _on_timeout)
    try:
        return await waiter
    finally:
        handle.cancel()
        fut.remove_done_callback(_on_fut_done)
        fut = None  # type: ignore[assignment]


def _dispose_closed_loop_tasks(value: Any) -> None:
    """Silence destroy warnings and close unawaited coroutines on closed-loop tasks."""
    if isinstance(value, asyncio.Task):
        with suppress(Exception):
            value._log_destroy_pending = False
        if not value.done():
            coro = value.get_coro()
            if (
                inspect.iscoroutine(coro)
                and getattr(coro, "cr_frame", None) is not None
                and not getattr(coro, "cr_running", False)
            ):
                get_ctx = getattr(value, "get_context", None)
                task_ctx = get_ctx() if callable(get_ctx) else getattr(value, "_context", None)
                if task_ctx is not None:
                    with suppress(Exception):
                        task_ctx.run(coro.close)
                else:
                    with suppress(Exception):
                        coro.close()
        return
    if isinstance(value, (set, list, tuple)):
        for item in list(value):
            _dispose_closed_loop_tasks(item)


def _is_loop_closed(loop: Any) -> bool:
    """Return True if a loop (or wrapped selector loop) is closed.

    curl_cffi._asyncio_selector.AddThreadSelectorEventLoop proxies is_closed()
    to _real_loop via __getattribute__; checking _real_loop first also guards
    custom wrappers that do not proxy is_closed().
    """
    real_loop = getattr(loop, "_real_loop", None)
    if real_loop is not None and callable(getattr(real_loop, "is_closed", None)):
        return bool(real_loop.is_closed())
    is_closed = getattr(loop, "is_closed", None)
    if callable(is_closed):
        return bool(is_closed())
    return False


def _cleanup_closed_loop_session(session: Any) -> None:
    """Dispose curl_cffi's closed-loop AsyncCurl task and native curlm handle without triggering lazy properties."""
    if session is None or not hasattr(session, "__dict__"):
        return
    acurl = session.__dict__.get("_acurl")
    if acurl is None:
        return
    checker = getattr(acurl, "_timeout_checker", None)
    if isinstance(checker, asyncio.Task):
        checker_closed = False
        with suppress(Exception):
            checker_closed = _is_loop_closed(checker.get_loop())
        if checker_closed:
            _dispose_closed_loop_tasks(checker)
    acurl_loop = getattr(acurl, "loop", None)
    if acurl_loop is not None and not _is_loop_closed(acurl_loop):
        return
    timer = getattr(acurl, "_timer", None)
    if timer is not None:
        with suppress(Exception):
            timer.cancel()
    if session.__dict__.get("_owns_acurl", True):
        curlm = getattr(acurl, "_curlm", None)
        if curlm is not None:
            with suppress(Exception):
                from curl_cffi.aio import ffi as _curl_ffi
                from curl_cffi.aio import lib as _curl_lib
                from curl_cffi.const import CurlMOpt as _CurlMOpt

                setopt = getattr(_curl_lib, "_curl_multi_setopt", None)
                use_lib_setopt = callable(setopt)
                if not use_lib_setopt:
                    setopt = getattr(acurl, "setopt", None)
                if callable(setopt):
                    for opt in (
                        _CurlMOpt.TIMERFUNCTION,
                        _CurlMOpt.SOCKETFUNCTION,
                        _CurlMOpt.TIMERDATA,
                        _CurlMOpt.SOCKETDATA,
                    ):
                        with suppress(Exception):
                            if use_lib_setopt:
                                setopt(curlm, opt, _curl_ffi.NULL)
                            else:
                                setopt(opt, _curl_ffi.NULL)

                curl2future = getattr(acurl, "_curl2future", None)
                if isinstance(curl2future, dict):
                    for curl, fut in list(curl2future.items()):
                        if getattr(curl, "_curl", None) is not None:
                            with suppress(Exception):
                                _curl_lib.curl_multi_remove_handle(curlm, curl._curl)
                        if fut is not None and not fut.done() and not fut.cancelled():
                            with suppress(Exception):
                                fut.set_result(None)
                    curl2future.clear()
                _curl_lib.curl_multi_cleanup(curlm)
            curl2curl = getattr(acurl, "_curl2curl", None)
            if isinstance(curl2curl, dict):
                curl2curl.clear()
            sockfds = getattr(acurl, "_sockfds", None)
            if isinstance(sockfds, set):
                sockfds.clear()
            with suppress(Exception):
                acurl._self_handle = None
            with suppress(Exception):
                acurl._curlm = None
    if acurl_loop is not None:
        # Release orphaned SelectorThread / waker sockets if _real_loop.close()
        # ran directly without wrapped.close(). On Windows, using
        # SelectorEventLoop avoids CurlCffiWarning and wrapper creation; on
        # ProactorEventLoop, shutdown_asyncgens() helps shut down SelectorThread
        # cleanly without preventing CurlCffiWarning emitted when curl_cffi
        # wraps the loop.
        selector = getattr(acurl_loop, "_selector", None)
        if selector is not None and not getattr(selector, "_closed", True):
            close_selector = getattr(selector, "close", None)
            if callable(close_selector):
                with suppress(Exception):
                    close_selector()
    handle_pool = session.__dict__.get("pool")
    if handle_pool is not None and hasattr(handle_pool, "get_nowait"):
        while True:
            try:
                curl = handle_pool.get_nowait()
            except Exception:  # noqa: BLE001 — queue empty or closed-loop pool edge case
                break
            if curl is not None:
                with suppress(Exception):
                    curl.close()
    with suppress(Exception):
        session._closed = True


class SessionPool:
    """Event-loop-safe, ref-counted pool of ``curl_cffi.requests.AsyncSession`` objects."""

    def __init__(
        self,
        *,
        max_sessions: int = 64,
        idle_ttl_s: float = 120.0,
        session_factory: Callable[[PoolKey], Any] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._max_sessions = max(1, max_sessions)
        self._idle_ttl_s = max(0.0, idle_ttl_s)
        self._session_factory = session_factory or _create_async_session
        self._clock = clock or time.monotonic
        self._registry_lock = threading.RLock()
        self._loops: _WeakLoopMap[_LoopPoolState] = _WeakLoopMap(self._registry_lock)
        self._closing_tasks: _WeakLoopMap[set[asyncio.Future[None]]] = _WeakLoopMap(
            self._registry_lock
        )
        self._pending_close_entries: _WeakLoopMap[list[_PooledSession]] = _WeakLoopMap(
            self._registry_lock
        )
        self._aclose_tasks: _WeakLoopMap[asyncio.Future[None]] = _WeakLoopMap(self._registry_lock)

    def _prune_closed_loops(self, current_loop: asyncio.AbstractEventLoop) -> None:
        disposed_tasks: list[Any] = []
        closed_sessions: list[Any] = []
        with self._registry_lock:
            for stored_loop, state in self._loops.items():
                if stored_loop is not current_loop and stored_loop.is_closed():
                    self._loops.pop(stored_loop, None)
                    for entry in state.sessions.values():
                        if entry.closing_future is not None:
                            disposed_tasks.append(entry.closing_future)
                            entry.closing_future = None
                        if entry.session is not None:
                            closed_sessions.append(entry.session)
            for stored_loop, entries in self._pending_close_entries.items():
                if stored_loop is not current_loop and stored_loop.is_closed():
                    self._pending_close_entries.pop(stored_loop, None)
                    for entry in entries:
                        if entry.closing_future is not None:
                            disposed_tasks.append(entry.closing_future)
                            entry.closing_future = None
                        if entry.session is not None:
                            closed_sessions.append(entry.session)
            for mapping in (self._closing_tasks, self._aclose_tasks):
                for stored_loop, val in mapping.items():
                    if stored_loop is not current_loop and stored_loop.is_closed():
                        mapping.pop(stored_loop, None)
                        disposed_tasks.append(val)
        for val in disposed_tasks:
            _dispose_closed_loop_tasks(val)
        for sess in closed_sessions:
            _cleanup_closed_loop_session(sess)

    def active_loops(self) -> list[asyncio.AbstractEventLoop]:
        """Return all non-closed event loops holding pooled sessions or active close tasks."""
        disposed_tasks: list[Any] = []
        closed_sessions: list[Any] = []
        with self._registry_lock:
            loops: set[asyncio.AbstractEventLoop] = set()
            for stored_loop, state in self._loops.items():
                if stored_loop.is_closed():
                    self._loops.pop(stored_loop, None)
                    for entry in state.sessions.values():
                        if entry.closing_future is not None:
                            disposed_tasks.append(entry.closing_future)
                            entry.closing_future = None
                        if entry.session is not None:
                            closed_sessions.append(entry.session)
                elif state.sessions:
                    loops.add(stored_loop)
            for mapping in (self._closing_tasks, self._pending_close_entries):
                for stored_loop, items in mapping.items():
                    if stored_loop.is_closed():
                        mapping.pop(stored_loop, None)
                        if mapping is self._closing_tasks:
                            disposed_tasks.append(items)
                        else:
                            for entry in items:
                                if entry.closing_future is not None:
                                    disposed_tasks.append(entry.closing_future)
                                    entry.closing_future = None
                                if entry.session is not None:
                                    closed_sessions.append(entry.session)
                    elif items:
                        loops.add(stored_loop)
            for stored_loop, aclose_fut in self._aclose_tasks.items():
                if stored_loop.is_closed():
                    self._aclose_tasks.pop(stored_loop, None)
                    disposed_tasks.append(aclose_fut)
                elif not aclose_fut.done():
                    loops.add(stored_loop)
        for val in disposed_tasks:
            _dispose_closed_loop_tasks(val)
        for sess in closed_sessions:
            _cleanup_closed_loop_session(sess)
        return list(loops)

    def _register_pending_close_entries(
        self,
        loop: asyncio.AbstractEventLoop,
        entries: Sequence[_PooledSession],
    ) -> None:
        if not entries:
            return
        with self._registry_lock:
            pending = self._pending_close_entries.get(loop)
            if pending is None:
                pending = []
                self._pending_close_entries[loop] = pending
            existing_ids = {id(item) for item in pending}
            for entry in entries:
                if id(entry) not in existing_ids:
                    pending.append(entry)
                    existing_ids.add(id(entry))

    def _remove_pending_close_entry(
        self,
        loop: asyncio.AbstractEventLoop | None,
        entry: _PooledSession,
    ) -> None:
        if loop is None:
            return
        with self._registry_lock:
            pending = self._pending_close_entries.get(loop)
            if not pending:
                return
            for idx, item in enumerate(pending):
                if item is entry:
                    pending.pop(idx)
                    break
            if not pending and self._pending_close_entries.get(loop) is pending:
                self._pending_close_entries.pop(loop, None)

    def _get_state(self) -> tuple[asyncio.AbstractEventLoop, _LoopPoolState]:
        loop = asyncio.get_running_loop()
        self._prune_closed_loops(loop)
        with self._registry_lock:
            state = self._loops.get(loop)
            if state is None:
                state = _LoopPoolState()
                self._loops[loop] = state
            return loop, state

    def _pop_evictable(self, state: _LoopPoolState, now: float) -> list[_PooledSession]:
        to_close: list[_PooledSession] = []
        for key, entry in list(state.sessions.items()):
            if entry.active_borrows == 0 and (now - entry.last_used) >= self._idle_ttl_s:
                del state.sessions[key]
                entry.retired = True
                to_close.append(entry)
        if len(state.sessions) > self._max_sessions:
            for key, entry in list(state.sessions.items()):
                if len(state.sessions) <= self._max_sessions:
                    break
                if entry.active_borrows == 0:
                    del state.sessions[key]
                    entry.retired = True
                    to_close.append(entry)
        return to_close

    async def _close_entry_once(
        self,
        loop: asyncio.AbstractEventLoop,
        entry: _PooledSession,
    ) -> None:
        if entry.closed:
            self._remove_pending_close_entry(loop, entry)
            return
        pending_cancel: asyncio.CancelledError | None = None
        existing_fut = entry.closing_future
        close_fut: asyncio.Future[Any] | None = None
        if existing_fut is not None:
            try:
                while not existing_fut.done():
                    try:
                        await _wait_done_neutral(existing_fut)
                    except asyncio.CancelledError as exc:
                        if pending_cancel is None:
                            pending_cancel = exc
                if pending_cancel is not None:
                    if existing_fut.done() and not existing_fut.cancelled():
                        existing_fut.exception()
                    raise pending_cancel
                if existing_fut.cancelled():
                    raise asyncio.CancelledError()
                if not existing_fut.cancelled():
                    existing_fut.exception()
                return
            finally:
                existing_fut = None
                pending_cancel = None

        pool_ref: weakref.ReferenceType[SessionPool] | None = weakref.ref(self)
        start_gate: asyncio.Future[None] | None = loop.create_future()
        close_fut_box: list[weakref.ReferenceType[asyncio.Future[Any]] | None] = [None]
        close_started: list[bool] = [False]

        async def _invoke_close(
            session: Any = entry.session,
            _pool_ref: weakref.ReferenceType[SessionPool] | None = pool_ref,
            _start_gate: asyncio.Future[None] | None = start_gate,
            _fut_box: list[weakref.ReferenceType[asyncio.Future[Any]] | None] = close_fut_box,
            _started: list[bool] = close_started,
        ) -> None:
            token: contextvars.Token[tuple[_PoolCloseChainEntry, ...]] | None = None
            prev_chain: tuple[_PoolCloseChainEntry, ...] = ()
            fut_ref: weakref.ReferenceType[asyncio.Future[Any]] | None = None
            try:
                if _start_gate is not None:
                    await _start_gate
                    _start_gate = None
                fut_ref = _fut_box[0]
                _fut_box[0] = None
                if _pool_ref is not None and fut_ref is not None:
                    prev_chain = _prune_pool_close_chain()
                    token = _ACTIVE_POOL_CLOSE_CHAIN.set(((_pool_ref, fut_ref), *prev_chain))
                    prev_chain = ()
                _started[0] = True
                await session.close()
            finally:
                if token is not None:
                    with suppress(ValueError):
                        _ACTIVE_POOL_CLOSE_CHAIN.reset(token)
                    token = None
                prev_chain = ()
                fut_ref = None
                _fut_box[0] = None
                _start_gate = None
                session = None
                _pool_ref = None

        try:
            close_fut = _create_cleanup_future(loop, _invoke_close)
        except BaseException:
            if not start_gate.done():
                start_gate.cancel()
            close_fut_box[0] = None
            pool_ref = None
            start_gate = None
            raise
        pool_ref = None
        close_fut_box[0] = weakref.ref(close_fut)
        entry.closing_future = close_fut

        def _on_close_done(
            done_fut: asyncio.Future[Any],
            *,
            _entry: _PooledSession = entry,
            _loop: asyncio.AbstractEventLoop = loop,
            _started: list[bool] = close_started,
        ) -> None:
            if _entry.closing_future is done_fut:
                _entry.closing_future = None
            if _started[0] or not done_fut.cancelled():
                _entry.closed = True
                self._remove_pending_close_entry(_loop, _entry)
            if not done_fut.cancelled():
                done_fut.exception()

        close_fut.add_done_callback(_on_close_done)
        if not start_gate.done() and not loop.is_closed():
            with suppress(RuntimeError):
                start_gate.set_result(None)
        start_gate = None
        try:
            while not close_fut.done():
                try:
                    await _wait_done_neutral(close_fut)
                except asyncio.CancelledError as exc:
                    if pending_cancel is None:
                        pending_cancel = exc
            if entry.closing_future is close_fut:
                entry.closing_future = None
            if close_started[0] or not close_fut.cancelled():
                entry.closed = True
                self._remove_pending_close_entry(loop, entry)
            if pending_cancel is not None:
                if close_fut.done() and not close_fut.cancelled():
                    close_fut.exception()
                raise pending_cancel
            if close_fut.cancelled():
                raise asyncio.CancelledError()
            if not close_fut.cancelled():
                close_fut.exception()
        finally:
            if close_fut is not None and not close_fut.done() and loop.is_closed():
                if entry.closing_future is close_fut:
                    entry.closing_future = None
                _dispose_closed_loop_tasks(close_fut)
                _cleanup_closed_loop_session(entry.session)
            close_fut_box[0] = None
            close_fut = None
            pending_cancel = None

    async def _close_entries(
        self,
        entries: Sequence[_PooledSession],
        *,
        loop: asyncio.AbstractEventLoop | None = None,
    ) -> None:
        active_loop = loop if loop is not None else asyncio.get_running_loop()
        pending_cancel: asyncio.CancelledError | None = None
        entry: _PooledSession | None = None
        try:
            for entry in entries:
                with suppress(Exception):
                    try:
                        await self._close_entry_once(active_loop, entry)
                    except asyncio.CancelledError as exc:
                        if pending_cancel is None:
                            pending_cancel = exc
            if pending_cancel is not None:
                raise pending_cancel
        finally:
            pending_cancel = None
            entry = None
            entries = ()

    def _start_tracked_close(
        self,
        loop: asyncio.AbstractEventLoop,
        entries: Sequence[_PooledSession],
    ) -> asyncio.Future[None]:
        start_gate: asyncio.Future[None] = loop.create_future()

        async def _run_tracked(
            _entries: Sequence[_PooledSession] = entries,
            _loop: asyncio.AbstractEventLoop = loop,
            _gate: asyncio.Future[None] | None = start_gate,
        ) -> None:
            try:
                if _gate is not None:
                    await _gate
                    _gate = None
                await self._close_entries(_entries, loop=_loop)
            finally:
                _gate = None
                _entries = ()

        try:
            fut = _create_cleanup_future(loop, _run_tracked)
        except BaseException:
            if not start_gate.done():
                start_gate.cancel()
            raise
        with self._registry_lock:
            tasks = self._closing_tasks.get(loop)
            if tasks is None:
                tasks = set()
                self._closing_tasks[loop] = tasks
            tasks.add(fut)

        def _on_done(done_fut: asyncio.Future[None]) -> None:
            with self._registry_lock:
                tasks.discard(done_fut)
                if not tasks and self._closing_tasks.get(loop) is tasks:
                    self._closing_tasks.pop(loop, None)
            if not done_fut.cancelled():
                done_fut.exception()

        fut.add_done_callback(_on_done)
        if not start_gate.done():
            start_gate.set_result(None)
        return fut

    @asynccontextmanager
    async def borrow(self, key: PoolKey, *, timeout_s: float | None = None) -> AsyncIterator[Any]:
        """Borrow a pooled session for ``key``, never closing it while borrowed."""
        loop, state = self._get_state()
        now = self._clock()
        evicted: list[_PooledSession] = []
        with self._registry_lock:
            entry = state.sessions.get(key)
            if entry is not None and not entry.retired:
                if entry.active_borrows == 0 and (now - entry.last_used) >= self._idle_ttl_s:
                    del state.sessions[key]
                    entry.retired = True
                    evicted.append(entry)
                    entry = None
                else:
                    state.sessions.move_to_end(key)
        if entry is None or entry.retired:
            try:
                session = self._session_factory(key)
            except BaseException:
                with self._registry_lock:
                    if not state.sessions and self._loops.get(loop) is state:
                        self._loops.pop(loop, None)
                if evicted:
                    self._register_pending_close_entries(loop, evicted)
                    if timeout_s is not None:
                        self._start_tracked_close(loop, evicted)
                    else:
                        await self._close_entries(evicted, loop=loop)
                raise
            entry = _PooledSession(key=key, session=session, last_used=now)
            with self._registry_lock:
                state.sessions[key] = entry
        with self._registry_lock:
            entry.active_borrows += 1
            entry.last_used = now
            evicted.extend(self._pop_evictable(state, now))
        timed_out = False
        try:
            if evicted:
                self._register_pending_close_entries(loop, evicted)
                if timeout_s is not None:
                    close_fut = self._start_tracked_close(loop, evicted)
                    settled = await _await_task_with_timeout(close_fut, timeout_s)
                    if not settled:
                        timed_out = True
                        raise TransportTimeoutError(
                            "Total timeout expired while acquiring pooled session"
                        )
                else:
                    await self._close_entries(evicted, loop=loop)
            yield entry.session
        finally:
            finish_now = self._clock()
            with self._registry_lock:
                entry.active_borrows = max(0, entry.active_borrows - 1)
                entry.last_used = finish_now
                close_retired = entry.retired and entry.active_borrows == 0
                idle_evicted = [] if close_retired else self._pop_evictable(state, finish_now)
            if close_retired:
                self._register_pending_close_entries(loop, (entry,))
                if timed_out:
                    self._start_tracked_close(loop, (entry,))
                else:
                    await self._close_entries((entry,), loop=loop)
            elif idle_evicted:
                self._register_pending_close_entries(loop, idle_evicted)
                if timeout_s is not None:
                    self._start_tracked_close(loop, idle_evicted)
                else:
                    await self._close_entries(idle_evicted, loop=loop)
            with self._registry_lock:
                if not state.sessions and self._loops.get(loop) is state:
                    self._loops.pop(loop, None)

    async def _run_aclose(self, loop: asyncio.AbstractEventLoop) -> None:
        start_gate = _POOL_ACLOSE_START_GATE.get()
        if start_gate is not None:
            _POOL_ACLOSE_START_GATE.set(None)
            await start_gate
            start_gate = None
        self._prune_closed_loops(loop)
        pending_cancel: asyncio.CancelledError | None = None
        closed_entry_ids: set[int] = set()
        to_close: list[_PooledSession] = []
        with self._registry_lock:
            state = self._loops.pop(loop, None)
            if state is not None:
                for entry in list(state.sessions.values()):
                    entry.retired = True
                    if entry.active_borrows == 0:
                        to_close.append(entry)
                state.sessions.clear()
        if to_close:
            self._register_pending_close_entries(loop, to_close)
            try:
                await self._close_entries(to_close, loop=loop)
            except asyncio.CancelledError as exc:
                pending_cancel = exc
            else:
                closed_entry_ids.update(id(e) for e in to_close)
        pending_tasks: set[asyncio.Future[Any]] | None = None
        cur_tasks: set[asyncio.Future[Any]] | None = None
        tasks: list[asyncio.Future[Any]] | None = None
        task: asyncio.Future[Any] | None = None
        pending_entries: set[_PooledSession] | None = None
        entries_snapshot: list[_PooledSession] | None = None
        leftover: list[_PooledSession] | None = None
        e: _PooledSession | None = None
        state: _LoopPoolState | None = None
        try:
            while True:
                with self._registry_lock:
                    pending_tasks = self._closing_tasks.get(loop)
                    tasks = list(pending_tasks) if pending_tasks else []
                    if not pending_tasks:
                        self._closing_tasks.pop(loop, None)
                if tasks:
                    for task in tasks:
                        while not task.done():
                            try:
                                await _wait_done_neutral(task)
                            except asyncio.CancelledError as exc:
                                if pending_cancel is None:
                                    pending_cancel = exc
                        with self._registry_lock:
                            cur_tasks = self._closing_tasks.get(loop)
                            if cur_tasks is not None:
                                cur_tasks.discard(task)
                                if not cur_tasks:
                                    self._closing_tasks.pop(loop, None)
                        if task.done() and not task.cancelled():
                            task.exception()
                    continue
                with self._registry_lock:
                    pending_entries = self._pending_close_entries.get(loop)
                    entries_snapshot = list(pending_entries) if pending_entries else []
                if entries_snapshot:
                    leftover = [e for e in entries_snapshot if id(e) not in closed_entry_ids]
                    for e in entries_snapshot:
                        if id(e) in closed_entry_ids or e.closed:
                            self._remove_pending_close_entry(loop, e)
                    if leftover:
                        try:
                            await self._close_entries(leftover, loop=loop)
                        except asyncio.CancelledError as exc:
                            if pending_cancel is None:
                                pending_cancel = exc
                            break
                        else:
                            closed_entry_ids.update(id(e) for e in leftover)
                        continue
                break
            if pending_cancel is not None:
                raise pending_cancel
        finally:
            task = None
            tasks = None
            pending_tasks = None
            cur_tasks = None
            to_close = None  # type: ignore[assignment]
            pending_entries = None
            entries_snapshot = None
            leftover = None
            e = None
            state = None
            pending_cancel = None

    def is_in_active_close_context(self) -> bool:
        """Return True if executing inside an active session.close() owned by this pool."""
        for p_ref, f_ref in _ACTIVE_POOL_CLOSE_CHAIN.get():
            fut = f_ref()
            try:
                if p_ref() is self and fut is not None and not fut.done():
                    return True
            finally:
                fut = None
        return False

    async def aclose(self) -> None:
        """Close all sessions belonging to the current running event loop, coalescing concurrent closes."""
        loop = asyncio.get_running_loop()
        self._prune_closed_loops(loop)
        current = asyncio.current_task()
        had_pending_cancel = _has_pending_cancel(current)
        in_self_close = self.is_in_active_close_context()
        try:
            while True:
                aclose_task: asyncio.Future[None] | None
                to_close: list[_PooledSession] | None = None
                other_idle: list[_PooledSession] | None = None
                is_reentrant_close = False
                nothing_to_close = False
                cur_state: _LoopPoolState | None = None
                with self._registry_lock:
                    aclose_task = self._aclose_tasks.get(loop)
                    if in_self_close or (current is not None and current is aclose_task):
                        is_reentrant_close = True
                        if aclose_task is None:
                            to_close = []
                            cur_state = self._loops.pop(loop, None)
                            if cur_state is not None:
                                for entry in list(cur_state.sessions.values()):
                                    entry.retired = True
                                    if entry.active_borrows == 0:
                                        to_close.append(entry)
                                cur_state.sessions.clear()
                                cur_state = None
                            seen_ids = {id(item) for item in to_close}
                            other_idle = list(to_close)
                            pending_entries = self._pending_close_entries.get(loop)
                            if pending_entries:
                                for item in pending_entries:
                                    if (
                                        id(item) not in seen_ids
                                        and not item.closed
                                        and item.closing_future is None
                                    ):
                                        other_idle.append(item)
                                        seen_ids.add(id(item))
                    elif aclose_task is None:
                        cur_state = self._loops.get(loop)
                        if cur_state is not None and not cur_state.sessions:
                            self._loops.pop(loop, None)
                            cur_state = None
                        if (
                            cur_state is None
                            and not self._closing_tasks.get(loop)
                            and not self._pending_close_entries.get(loop)
                        ):
                            nothing_to_close = True
                if is_reentrant_close:
                    if to_close:
                        self._register_pending_close_entries(loop, to_close)
                    if other_idle:
                        self._start_tracked_close(loop, other_idle)
                    to_close = None
                    other_idle = None
                    aclose_task = None
                    if had_pending_cancel:
                        await asyncio.sleep(0)
                    return
                if nothing_to_close:
                    if had_pending_cancel:
                        await asyncio.sleep(0)
                    return
                if aclose_task is None:
                    aclose_start_gate: asyncio.Future[None] | None = loop.create_future()
                    gate_token = _POOL_ACLOSE_START_GATE.set(aclose_start_gate)
                    try:
                        aclose_task = _create_cleanup_future(loop, lambda: self._run_aclose(loop))
                    except BaseException:
                        if not aclose_start_gate.done():
                            aclose_start_gate.cancel()
                        aclose_start_gate = None
                        raise
                    finally:
                        with suppress(ValueError):
                            _POOL_ACLOSE_START_GATE.reset(gate_token)
                    if not aclose_task.done():
                        with self._registry_lock:
                            self._aclose_tasks[loop] = aclose_task

                        def _on_aclose_done(
                            finished: asyncio.Future[None],
                            *,
                            _loop: asyncio.AbstractEventLoop = loop,
                        ) -> None:
                            with self._registry_lock:
                                if self._aclose_tasks.get(_loop) is finished:
                                    self._aclose_tasks.pop(_loop, None)
                            if not finished.cancelled():
                                finished.exception()

                        aclose_task.add_done_callback(_on_aclose_done)
                    if not aclose_start_gate.done() and not loop.is_closed():
                        with suppress(RuntimeError):
                            aclose_start_gate.set_result(None)
                    aclose_start_gate = None
                pending_cancel: asyncio.CancelledError | None = None
                try:
                    while not aclose_task.done():
                        try:
                            await _wait_done_neutral(aclose_task)
                        except asyncio.CancelledError as exc:
                            if pending_cancel is None:
                                pending_cancel = exc
                    if pending_cancel is not None:
                        if aclose_task.done() and not aclose_task.cancelled():
                            aclose_task.exception()
                        raise pending_cancel
                    if had_pending_cancel:
                        if aclose_task.done() and not aclose_task.cancelled():
                            aclose_task.exception()
                        await asyncio.sleep(0)
                    if aclose_task.cancelled():
                        raise asyncio.CancelledError()
                    aclose_task.result()
                finally:
                    if aclose_task is not None:
                        if aclose_task.done():
                            with self._registry_lock:
                                if self._aclose_tasks.get(loop) is aclose_task:
                                    self._aclose_tasks.pop(loop, None)
                        elif loop.is_closed():
                            with self._registry_lock:
                                if self._aclose_tasks.get(loop) is aclose_task:
                                    self._aclose_tasks.pop(loop, None)
                            _dispose_closed_loop_tasks(aclose_task)
                    aclose_task = None
                    pending_cancel = None
                with self._registry_lock:
                    cur_state = self._loops.get(loop)
                    if cur_state is not None and not cur_state.sessions:
                        self._loops.pop(loop, None)
                        cur_state = None
                    if (
                        cur_state is None
                        and not self._closing_tasks.get(loop)
                        and not self._pending_close_entries.get(loop)
                    ):
                        if had_pending_cancel:
                            await asyncio.sleep(0)
                        return
        finally:
            current = None


async def _await_cleanup_uninterrupted(close_fn: Callable[[], Awaitable[Any]]) -> None:
    """Invoke and finish async cleanup even if cancellation arrives mid-cleanup."""
    async def _run() -> None:
        with suppress(Exception):
            await close_fn()

    task: asyncio.Future[None] | None = _create_cleanup_future(asyncio.get_running_loop(), _run)
    pending_cancel: asyncio.CancelledError | None = None
    current = asyncio.current_task()
    had_pending_cancel = _has_pending_cancel(current)
    try:
        while not task.done():
            try:
                await _wait_done_neutral(task)
            except asyncio.CancelledError as exc:
                if pending_cancel is None:
                    pending_cancel = exc
        if pending_cancel is not None:
            if task.done() and not task.cancelled():
                task.exception()
            raise pending_cancel
        if task.cancelled():
            raise asyncio.CancelledError()
        if task.done():
            task.exception()
        if had_pending_cancel:
            await asyncio.sleep(0)
    finally:
        task = None
        current = None
        pending_cancel = None


def _is_curl_timeout(exc: BaseException) -> bool:
    timeout_types = tuple(
        cls
        for cls in (
            getattr(curl_exceptions, "Timeout", None) if curl_exceptions is not None else None,
            getattr(curl_exceptions, "ConnectTimeout", None) if curl_exceptions is not None else None,
            getattr(curl_exceptions, "ReadTimeout", None) if curl_exceptions is not None else None,
            TimeoutError,
        )
        if cls is not None
    )
    if isinstance(exc, timeout_types):
        return True
    if CurlECode is None:
        return False
    code = getattr(exc, "code", None)
    return code == int(CurlECode.OPERATION_TIMEDOUT)


class CurlCffiTransport:
    """Pooled ``curl_cffi`` transport with manual SSRF-pinned redirects and streaming guards."""

    def __init__(self, *, pool: SessionPool | None = None) -> None:
        self._pool = pool if pool is not None else SessionPool()

    @property
    def pool(self) -> SessionPool:
        return self._pool

    def active_loops(self) -> list[asyncio.AbstractEventLoop]:
        return self._pool.active_loops()

    async def aclose(self) -> None:
        await self._pool.aclose()

    async def fetch(
        self,
        url: str,
        *,
        config: ExtractConfig,
        profile: BrowserProfileSpec | None = None,
        proxy_url: str | None = None,
        impersonate: bool = True,
        extra_headers: Mapping[str, str] | Sequence[tuple[str, str]] = (),
        conditional_headers: Mapping[str, str] | Sequence[tuple[str, str]] = (),
        referer: str | None = None,
        timeout_s: float | None = None,
        resolver: ResolverFn | None = None,
        is_cancelled: Callable[[], bool] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> FetchResponse:
        active_env: Mapping[str, str] = os.environ if env is None else env
        effective_timeout_s = timeout_s if timeout_s is not None else config.total_timeout_s
        start_mono = time.monotonic()
        start_perf = time.perf_counter()
        deadline = start_mono + effective_timeout_s
        jar = _ScopedCookieJar()
        current_url = url
        redirect_chain: list[str] = []
        persistent_headers, active_referer = _extract_effective_referer(
            _normalize_header_pairs(extra_headers), referer
        )
        hop0_conditional = _normalize_header_pairs(conditional_headers)

        impersonate_target = profile.target if (impersonate and profile is not None) else None
        profile_label = profile.target if (impersonate and profile is not None) else ""
        use_http3 = bool(
            config.http3
            and proxy_url is None
            and impersonate_target is not None
            and (profile is None or profile.supports_http3)
        )

        for hop in range(config.max_redirects + 1):
            _check_cancelled(is_cancelled)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TransportTimeoutError(
                    f"Total timeout ({effective_timeout_s:.2f}s) expired before hop {hop}"
                )

            if proxy_url is None:
                target = await resolve_and_validate_target(
                    current_url,
                    allow_private=config.allow_private_urls,
                    dns_timeout_s=min(config.connect_timeout_s, remaining),
                    resolver=resolver,
                )
                resolve_entry = target.resolve_entry
                current_host = target.host
                validated = validate_url(current_url, allow_private=config.allow_private_urls)
                if validated.ok:
                    current_url = validated.normalized_url
            else:
                validated = validate_url(current_url, allow_private=config.allow_private_urls)
                if not validated.ok:
                    _raise_blocked_url(current_url, validated.reason)
                current_url = validated.normalized_url
                resolve_entry = ""
                current_host = validated.host

            _check_cancelled(is_cancelled)
            remaining = deadline - time.monotonic()
            if remaining < _MIN_TIMEOUT_S:
                raise TransportTimeoutError(
                    f"Total timeout ({effective_timeout_s:.2f}s) expired for {current_host}"
                )

            hop_extra = persistent_headers + (hop0_conditional if hop == 0 else [])
            if impersonate and profile is not None:
                request_headers = build_navigation_headers(
                    profile,
                    accept_language=config.accept_language,
                    extra_headers=hop_extra,
                    referer=active_referer,
                )
            else:
                request_headers = _build_plain_headers(
                    accept_language=config.accept_language,
                    extra_headers=hop_extra,
                    referer=active_referer,
                )
            jar_cookie = jar.build_cookie_header(current_url)
            request_headers = _apply_cookie_header(request_headers, jar_cookie)

            verify_arg = _resolve_verify_arg(config, active_env, current_host)
            pool_key: PoolKey = (impersonate_target, proxy_url, verify_arg, use_http3, resolve_entry)

            async with self._pool.borrow(pool_key, timeout_s=remaining) as session:
                _check_cancelled(is_cancelled)
                remaining = deadline - time.monotonic()
                if remaining < _MIN_TIMEOUT_S:
                    raise TransportTimeoutError(
                        f"Total timeout ({effective_timeout_s:.2f}s) expired before request for {current_host}"
                    )
                connect_t = max(_MIN_TIMEOUT_S, min(config.connect_timeout_s, remaining))
                read_t = max(_MIN_TIMEOUT_S, min(config.read_timeout_s, remaining))
                req_timeout = (connect_t, read_t)

                observing_headers = bool(
                    CurlOpt is not None
                    and _HeaderObservingAsyncSession is not None
                    and isinstance(session, _HeaderObservingAsyncSession)
                )
                rsp: Any = None

                wire_url = _encode_url_for_wire(current_url)
                req_kwargs: dict[str, Any] = {}
                if _REAL_ASYNC_SESSION is not None and isinstance(session, _REAL_ASYNC_SESSION):
                    req_kwargs["quote"] = False

                if observing_headers:
                    observer = _CurlHeaderObserver(asyncio.get_running_loop())
                    empty_query_target = _build_empty_query_request_target(wire_url, proxy_url)
                    req_curl_opts: dict[Any, Any] = {
                        CurlOpt.VERBOSE: 1,
                        CurlOpt.DEBUGFUNCTION: observer,
                    }
                    if empty_query_target is not None and hasattr(CurlOpt, "REQUEST_TARGET"):
                        req_curl_opts[CurlOpt.REQUEST_TARGET] = empty_query_target
                    req_coro = session.request(
                        "GET",
                        wire_url,
                        headers=request_headers,
                        timeout=req_timeout,
                        allow_redirects=False,
                        verify=None,
                        default_headers=(impersonate_target is not None),
                        discard_cookies=True,
                        stream=True,
                        **req_kwargs,
                    )
                    tok = _REQUEST_CURL_OPTIONS.set(req_curl_opts)
                    try:
                        req_task = asyncio.create_task(req_coro)
                    except BaseException:
                        req_coro.close()
                        raise
                    finally:
                        _REQUEST_CURL_OPTIONS.reset(tok)

                    challenge_wait_coro = observer.challenge_ready.wait()
                    try:
                        challenge_task = asyncio.create_task(challenge_wait_coro)
                    except BaseException:
                        challenge_wait_coro.close()
                        await _await_cleanup_uninterrupted(lambda _t=req_task: _cleanup_curl_req_task(_t))
                        raise

                    try:
                        done, _ = await asyncio.wait(
                            {req_task, challenge_task},
                            timeout=remaining,
                            return_when=asyncio.FIRST_COMPLETED,
                        )
                        await _cancel_and_await_task(challenge_task)
                    except BaseException:
                        await _await_cleanup_uninterrupted(
                            lambda _ct=challenge_task, _rt=req_task: _cleanup_curl_request_and_challenge(
                                _ct, _rt
                            )
                        )
                        raise

                    if observer.detected_challenge is not None and (
                        not req_task.done()
                        or req_task.cancelled()
                        or req_task.exception() is not None
                    ):
                        await _await_cleanup_uninterrupted(lambda _t=req_task: _cleanup_curl_req_task(_t))
                        return _build_observed_challenge_response(
                            requested_url=url,
                            final_url=current_url,
                            found=observer.detected_challenge,
                            profile_label=profile_label,
                            start_perf=start_perf,
                            redirect_chain=redirect_chain,
                            proxy_used=proxy_url is not None,
                        )

                    if not done:
                        await _await_cleanup_uninterrupted(lambda _t=req_task: _cleanup_curl_req_task(_t))
                        if observer.detected_challenge is not None:
                            return _build_observed_challenge_response(
                                requested_url=url,
                                final_url=current_url,
                                found=observer.detected_challenge,
                                profile_label=profile_label,
                                start_perf=start_perf,
                                redirect_chain=redirect_chain,
                                proxy_used=proxy_url is not None,
                            )
                        raise TransportTimeoutError(
                            f"Request timed out: Total timeout ({effective_timeout_s:.2f}s) expired for {current_host}"
                        )

                    if req_task.done():
                        if req_task.cancelled():
                            if observer.detected_challenge is not None:
                                return _build_observed_challenge_response(
                                    requested_url=url,
                                    final_url=current_url,
                                    found=observer.detected_challenge,
                                    profile_label=profile_label,
                                    start_perf=start_perf,
                                    redirect_chain=redirect_chain,
                                    proxy_used=proxy_url is not None,
                                )
                            raise TransportError("Transport request was cancelled")
                        exc = req_task.exception()
                        if exc is None:
                            rsp = req_task.result()
                        else:
                            if isinstance(exc, ExtractionCancelledError):
                                raise exc
                            if observer.detected_challenge is not None:
                                return _build_observed_challenge_response(
                                    requested_url=url,
                                    final_url=current_url,
                                    found=observer.detected_challenge,
                                    profile_label=profile_label,
                                    start_perf=start_perf,
                                    redirect_chain=redirect_chain,
                                    proxy_used=proxy_url is not None,
                                )
                            if observer.saw_complete_headers or observer.ever_overflowed:
                                err_rsp = getattr(exc, "response", None)
                                if err_rsp is not None:
                                    err_status = 0
                                    err_raw_headers: list[tuple[str, str]] = []
                                    err_headers_dict: dict[str, str] = {}
                                    try:
                                        err_status = int(getattr(err_rsp, "status_code", 0) or 0)
                                        err_raw_headers = (
                                            list(observer.last_raw_headers)
                                            if (
                                                observer.last_raw_headers is not None
                                                and not observer.ever_overflowed
                                            )
                                            else _extract_curl_cffi_raw_headers(err_rsp)
                                        )
                                        err_headers_dict = _headers_list_to_dict(err_raw_headers)
                                    except Exception:  # noqa: BLE001 - fall through to normal error wrapping
                                        err_status = 0
                                    if err_status and has_explicit_challenge_headers(
                                        err_status,
                                        err_headers_dict,
                                        raw_headers=err_raw_headers,
                                    ):
                                        rsp_aclose = getattr(err_rsp, "aclose", None)
                                        if callable(rsp_aclose):
                                            await _await_cleanup_uninterrupted(rsp_aclose)
                                        err_reason = str(getattr(err_rsp, "reason", "") or "")
                                        try:
                                            err_http_ver_code = int(
                                                getattr(err_rsp, "http_version", 0) or 0
                                            )
                                        except (TypeError, ValueError):
                                            err_http_ver_code = 0
                                        return FetchResponse(
                                            requested_url=url,
                                            final_url=current_url,
                                            status_code=err_status,
                                            reason=err_reason,
                                            headers=err_headers_dict,
                                            raw_headers=err_raw_headers,
                                            body=b"",
                                            content_type=err_headers_dict.get("content-type", ""),
                                            http_version=_HTTP_VERSION_MAP.get(err_http_ver_code, ""),
                                            profile=profile_label,
                                            transport="curl_cffi",
                                            elapsed_ms=max(
                                                0.0, (time.perf_counter() - start_perf) * 1000.0
                                            ),
                                            redirect_chain=redirect_chain,
                                            proxy_used=proxy_url is not None,
                                            etag=_first_non_empty_header(err_raw_headers, "etag"),
                                            last_modified=_first_non_empty_header(
                                                err_raw_headers, "last-modified"
                                            ),
                                        )
                            safe_msg = _format_safe_error(exc, proxy_url=proxy_url)
                            if _is_curl_timeout(exc):
                                raise TransportTimeoutError(f"Request timed out: {safe_msg}") from None
                            raise TransportError(f"Transport request failed: {safe_msg}") from None
                    else:
                        await _await_cleanup_uninterrupted(lambda _t=req_task: _cleanup_curl_req_task(_t))
                        if observer.detected_challenge is not None:
                            return _build_observed_challenge_response(
                                requested_url=url,
                                final_url=current_url,
                                found=observer.detected_challenge,
                                profile_label=profile_label,
                                start_perf=start_perf,
                                redirect_chain=redirect_chain,
                                proxy_used=proxy_url is not None,
                            )
                        raise TransportTimeoutError(
                            f"Request timed out: Total timeout ({effective_timeout_s:.2f}s) expired for {current_host}"
                        )
                else:
                    try:
                        rsp = await asyncio.wait_for(
                            session.request(
                                "GET",
                                wire_url,
                                headers=request_headers,
                                timeout=req_timeout,
                                allow_redirects=False,
                                verify=None,
                                default_headers=(impersonate_target is not None),
                                discard_cookies=True,
                                stream=True,
                                **req_kwargs,
                            ),
                            timeout=remaining,
                        )
                    except ExtractionCancelledError:
                        raise
                    except Exception as exc:  # noqa: BLE001 - wrap and redact any curl_cffi/session error
                        err_rsp = getattr(exc, "response", None)
                        if err_rsp is not None:
                            err_status = 0
                            err_raw_headers = []
                            err_headers_dict = {}
                            try:
                                err_status = int(getattr(err_rsp, "status_code", 0) or 0)
                                err_raw_headers = _extract_curl_cffi_raw_headers(err_rsp)
                                err_headers_dict = _headers_list_to_dict(err_raw_headers)
                            except Exception:  # noqa: BLE001 - fall through to normal error wrapping
                                err_status = 0
                            if err_status and has_explicit_challenge_headers(
                                err_status,
                                err_headers_dict,
                                raw_headers=err_raw_headers,
                            ):
                                rsp_aclose = getattr(err_rsp, "aclose", None)
                                if callable(rsp_aclose):
                                    await _await_cleanup_uninterrupted(rsp_aclose)
                                err_reason = str(getattr(err_rsp, "reason", "") or "")
                                try:
                                    err_http_ver_code = int(getattr(err_rsp, "http_version", 0) or 0)
                                except (TypeError, ValueError):
                                    err_http_ver_code = 0
                                return FetchResponse(
                                    requested_url=url,
                                    final_url=current_url,
                                    status_code=err_status,
                                    reason=err_reason,
                                    headers=err_headers_dict,
                                    raw_headers=err_raw_headers,
                                    body=b"",
                                    content_type=err_headers_dict.get("content-type", ""),
                                    http_version=_HTTP_VERSION_MAP.get(err_http_ver_code, ""),
                                    profile=profile_label,
                                    transport="curl_cffi",
                                    elapsed_ms=max(0.0, (time.perf_counter() - start_perf) * 1000.0),
                                    redirect_chain=redirect_chain,
                                    proxy_used=proxy_url is not None,
                                    etag=_first_non_empty_header(err_raw_headers, "etag"),
                                    last_modified=_first_non_empty_header(
                                        err_raw_headers, "last-modified"
                                    ),
                                )
                        safe_msg = _format_safe_error(exc, proxy_url=proxy_url)
                        if _is_curl_timeout(exc):
                            raise TransportTimeoutError(f"Request timed out: {safe_msg}") from None
                        raise TransportError(f"Transport request failed: {safe_msg}") from None

                try:
                    if observing_headers and not observer.saw_complete_headers and not observer.ever_overflowed:
                        raise TransportError(f"Incomplete HTTP headers received from {current_host}")
                    status_code = int(rsp.status_code)
                    reason = str(getattr(rsp, "reason", "") or "")
                    if (
                        observing_headers
                        and observer.last_raw_headers is not None
                        and not observer.ever_overflowed
                    ):
                        raw_headers = list(observer.last_raw_headers)
                        headers_from_latin1_wire = True
                    else:
                        raw_headers, headers_from_latin1_wire = (
                            _extract_curl_cffi_raw_headers_with_origin(rsp)
                        )
                    headers_dict = _headers_list_to_dict(raw_headers)
                    http_ver = _HTTP_VERSION_MAP.get(int(getattr(rsp, "http_version", 0) or 0), "")
                    jar.update_from_headers(current_url, raw_headers)
                    if deadline - time.monotonic() <= 0 and not has_explicit_challenge_headers(
                        status_code,
                        headers_dict,
                        raw_headers=raw_headers,
                    ):
                        raise TransportTimeoutError(
                            f"Total timeout ({effective_timeout_s:.2f}s) expired for {current_host}"
                        )

                    if status_code in _REDIRECT_STATUSES:
                        location = headers_dict.get("location", "")
                        if location:
                            if hop >= config.max_redirects:
                                raise TooManyRedirectsError(config.max_redirects, redirect_chain)
                            next_url = resolve_redirect_url(
                                current_url,
                                _decode_location_header(
                                    location,
                                    from_latin1_wire=headers_from_latin1_wire,
                                ),
                            )
                            persistent_headers = _strip_conditional_headers(persistent_headers)
                            if not is_same_origin(current_url, next_url):
                                persistent_headers = strip_cross_origin_headers(persistent_headers)
                                active_referer = _update_referer_for_cross_origin(
                                    active_referer, current_url, next_url
                                )
                            redirect_chain.append(next_url)
                            current_url = next_url
                            continue

                    content_type = headers_dict.get("content-type", "")
                    if status_code == 304:
                        if deadline - time.monotonic() <= 0:
                            raise TransportTimeoutError(
                                f"Total timeout ({effective_timeout_s:.2f}s) expired for {current_host}"
                            )
                        return FetchResponse(
                            requested_url=url,
                            final_url=current_url,
                            status_code=304,
                            reason=reason,
                            headers=headers_dict,
                            raw_headers=raw_headers,
                            body=b"",
                            content_type=content_type,
                            http_version=http_ver,
                            profile=profile_label,
                            transport="curl_cffi",
                            elapsed_ms=max(0.0, (time.perf_counter() - start_perf) * 1000.0),
                            redirect_chain=redirect_chain,
                            proxy_used=proxy_url is not None,
                            not_modified=True,
                            etag=_first_non_empty_header(raw_headers, "etag"),
                            last_modified=_first_non_empty_header(raw_headers, "last-modified"),
                        )

                    body = b""
                    explicit_challenge = False
                    if status_code not in _NO_BODY_STATUSES:
                        header_policy = _evaluate_response_headers(
                            status_code,
                            headers_dict,
                            config,
                            raw_headers=raw_headers,
                        )
                        explicit_challenge = header_policy.explicit_challenge
                        if not explicit_challenge:
                            body = await self._read_stream_bounded(
                                rsp,
                                config=config,
                                status_code=status_code,
                                header_policy=header_policy,
                                deadline=deadline,
                                proxy_url=proxy_url,
                                is_cancelled=is_cancelled,
                            )
                    if deadline - time.monotonic() <= 0 and not explicit_challenge:
                        raise TransportTimeoutError(
                            f"Total timeout ({effective_timeout_s:.2f}s) expired for {current_host}"
                        )

                    return FetchResponse(
                        requested_url=url,
                        final_url=current_url,
                        status_code=status_code,
                        reason=reason,
                        headers=headers_dict,
                        raw_headers=raw_headers,
                        body=body,
                        content_type=content_type,
                        http_version=http_ver,
                        profile=profile_label,
                        transport="curl_cffi",
                        elapsed_ms=max(0.0, (time.perf_counter() - start_perf) * 1000.0),
                        redirect_chain=redirect_chain,
                        proxy_used=proxy_url is not None,
                        etag=_first_non_empty_header(raw_headers, "etag"),
                        last_modified=_first_non_empty_header(raw_headers, "last-modified"),
                    )
                finally:
                    rsp_aclose = getattr(rsp, "aclose", None)
                    if callable(rsp_aclose):
                        await _await_cleanup_uninterrupted(rsp_aclose)

        raise TooManyRedirectsError(config.max_redirects, redirect_chain)

    async def _read_stream_bounded(
        self,
        rsp: Any,
        *,
        config: ExtractConfig,
        status_code: int,
        header_policy: _ResponseHeaderPolicy,
        deadline: float,
        proxy_url: str | None,
        is_cancelled: Callable[[], bool] | None,
    ) -> bytes:
        chunks: list[bytes] = []
        total_bytes = 0
        limit_bytes = header_policy.limit_bytes
        prefix_buf = bytearray()
        magic_checked = False
        aiter = rsp.aiter_content().__aiter__()
        try:
            while True:
                _check_cancelled(is_cancelled)
                remaining = deadline - time.monotonic()
                if remaining < _MIN_TIMEOUT_S:
                    raise TransportTimeoutError("Total timeout expired while reading response body")
                chunk_timeout = max(_MIN_TIMEOUT_S, min(config.read_timeout_s, remaining))
                try:
                    chunk = await asyncio.wait_for(aiter.__anext__(), timeout=chunk_timeout)
                except StopAsyncIteration:
                    break
                except (ExtractionCancelledError, ResponseTooLargeError, BinaryContentAbortedError):
                    raise
                except Exception as exc:  # noqa: BLE001 - wrap and redact any curl_cffi/session error
                    safe_msg = _format_safe_error(exc, proxy_url=proxy_url)
                    if _is_curl_timeout(exc):
                        raise TransportTimeoutError(f"Body read timed out: {safe_msg}") from None
                    raise TransportError(f"Body read failed: {safe_msg}") from None

                if not chunk:
                    continue
                if not magic_checked:
                    max_prefix = _max_prefix_buffer_bytes(status_code=status_code, config=config)
                    needed = max_prefix - len(prefix_buf)
                    if needed > 0:
                        prefix_buf.extend(chunk[:needed])
                    magic_checked, limit_bytes = _check_prefix_magic(
                        bytes(prefix_buf),
                        finalized=False,
                        status_code=status_code,
                        config=config,
                        policy=header_policy,
                    )

                effective_limit = _effective_stream_limit(
                    limit_bytes=limit_bytes,
                    magic_checked=magic_checked,
                    status_code=status_code,
                    config=config,
                )
                total_bytes += len(chunk)
                if total_bytes > effective_limit:
                    raise ResponseTooLargeError(effective_limit, total_bytes)
                chunks.append(chunk)
        finally:
            aiter_aclose = getattr(aiter, "aclose", None)
            if callable(aiter_aclose):
                await _await_cleanup_uninterrupted(aiter_aclose)

        if not magic_checked:
            _, limit_bytes = _check_prefix_magic(
                bytes(prefix_buf),
                finalized=True,
                status_code=status_code,
                config=config,
                policy=header_policy,
            )
            if total_bytes > limit_bytes:
                raise ResponseTooLargeError(limit_bytes, total_bytes)
        return b"".join(chunks)


def _curl_cfg_quote(value: str) -> str:
    if _has_control_chars(value):
        raise ValueError("curl config value must not contain control characters")
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _write_private_file(path: str, content: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    owns_fd = True
    try:
        handle = os.fdopen(fd, "w", encoding="utf-8")
        owns_fd = False
        with handle:
            handle.write(content)
    except Exception:
        if owns_fd:
            with suppress(OSError):
                os.close(fd)
        raise
    if os.name != "nt":
        with suppress(OSError):
            os.chmod(path, 0o600)


def _parse_single_header_block(block: str) -> tuple[int, str, str, list[tuple[str, str]]] | None:
    lines = block.split("\n")
    match = _STATUS_LINE_RE.match(lines[0].strip(_HTTP_OWS))
    if not match:
        return None
    ver = match.group("ver")
    http_version = f"HTTP/{ver}"
    status_code = int(match.group("code"))
    reason = (match.group("reason") or "").strip(_HTTP_OWS)
    raw_headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line or ":" not in line:
            continue
        name, value = line.split(":", 1)
        raw_headers.append((name.strip(_HTTP_OWS), value.strip(_HTTP_OWS)))
    return status_code, reason, http_version, raw_headers


_HEADER_NAME_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_WIRE_SAFE_ASCII = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@/?%[]|"
)


def _is_valid_trailer_block(block: str) -> bool:
    lines = [line for line in block.split("\n") if line]
    if not lines:
        return False
    if _STATUS_LINE_RE.match(lines[0].strip(_HTTP_OWS)):
        return False
    for line in lines:
        if ":" not in line:
            return False
        name, _ = line.split(":", 1)
        if not name or _HEADER_NAME_TOKEN_RE.fullmatch(name) is None:
            return False
    return True


def _parse_header_dump_blocks(
    data: bytes,
    *,
    expects_proxy_connect: bool = False,
) -> tuple[tuple[int, str, str, list[tuple[str, str]]], bool] | None:
    if not data:
        return None
    text = data.decode("latin-1", errors="replace")
    normalized = text.replace("\r\n", "\n")
    parts = normalized.split("\n\n")
    segments: list[tuple[str, bool]] = [
        (seg, idx < len(parts) - 1)
        for idx, seg in enumerate(parts)
        if seg.strip(_HTTP_OWS)
    ]
    if not segments:
        return None
    parsed_blocks: list[tuple[tuple[int, str, str, list[tuple[str, str]]], bool]] = []
    saw_trailer = False
    for seg, terminated in segments:
        if saw_trailer:
            return None
        parsed_block = _parse_single_header_block(seg)
        if parsed_block is not None:
            parsed_blocks.append((parsed_block, terminated))
            continue
        non_1xx = [item for item in parsed_blocks if item[0][0] >= 200]
        has_completed_final = (
            len(non_1xx) >= 2 and 200 <= non_1xx[0][0][0] < 300 and non_1xx[-1][1]
            if expects_proxy_connect
            else len(non_1xx) >= 1 and non_1xx[-1][1]
        )
        if has_completed_final and _is_valid_trailer_block(seg):
            saw_trailer = True
            continue
        return None
    non_1xx = [item for item in parsed_blocks if item[0][0] >= 200]
    if expects_proxy_connect:
        if len(non_1xx) >= 2 and 200 <= non_1xx[0][0][0] < 300:
            return non_1xx[-1]
        return None
    if not non_1xx:
        return None
    return non_1xx[-1]


def _parse_curl_header_dump(raw: bytes) -> tuple[int, str, str, list[tuple[str, str]]] | None:
    res = _parse_header_dump_blocks(raw, expects_proxy_connect=False)
    return res[0] if res is not None else None


_normalize_wire_path_dot_segments = normalize_url_path_dot_segments


def _build_empty_query_request_target(wire_url: str, proxy_url: str | None) -> str | None:
    """Build an explicit HTTP request-target preserving empty trailing ``?`` with dot-segment normalization."""
    parsed_wire = urlsplit(wire_url)
    if parsed_wire.query or not wire_url.split("#", 1)[0].endswith("?"):
        return None
    norm_path = _normalize_wire_path_dot_segments(parsed_wire.path)
    if (
        proxy_url is not None
        and parsed_wire.scheme.lower() == "http"
        and urlsplit(proxy_url).scheme.lower() in ("http", "https")
    ):
        return f"{parsed_wire.scheme.lower()}://{parsed_wire.netloc}{norm_path}?"
    return f"{norm_path}?"


def _percent_encode_wire_part(value: str) -> str:
    if all(ch in _WIRE_SAFE_ASCII for ch in value):
        return value
    return "".join(
        ch if ch in _WIRE_SAFE_ASCII else "".join(f"%{b:02X}" for b in ch.encode("utf-8"))
        for ch in value
    )


def _encode_url_for_wire(url: str) -> str:
    parsed = urlsplit(url)
    encoded_path = _percent_encode_wire_part(parsed.path)
    encoded_query = _percent_encode_wire_part(parsed.query)
    if encoded_path == parsed.path and encoded_query == parsed.query:
        return url
    base_no_frag = url.split("#", 1)[0]
    rebuilt = urlunsplit(
        (parsed.scheme, parsed.netloc, encoded_path, encoded_query, parsed.fragment)
    )
    if not parsed.query and base_no_frag.endswith("?"):
        if parsed.fragment:
            head, frag = rebuilt.split("#", 1)
            return f"{head}?#{frag}"
        return f"{rebuilt}?"
    return rebuilt


def _decode_location_header(location: str, *, from_latin1_wire: bool = True) -> str:
    """Decode raw Latin-1 wire ``Location`` bytes as UTF-8 when valid, leaving non-UTF-8/Unicode intact."""
    if not from_latin1_wire or not location or location.isascii():
        return location
    try:
        raw_bytes = location.encode("latin-1")
    except UnicodeEncodeError:
        return location
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return location


def _extract_curl_cffi_raw_headers_with_origin(rsp: Any) -> tuple[list[tuple[str, str]], bool]:
    headers = getattr(rsp, "headers", None)
    if headers is None:
        return [], False
    raw = getattr(headers, "raw", None)
    if raw:
        extracted: list[tuple[str, str]] = []
        saw_bytes = False
        for item in raw:
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                continue
            k, v = item
            if isinstance(k, (bytes, bytearray)) or isinstance(v, (bytes, bytearray)):
                saw_bytes = True
            k_s = k.decode("latin-1") if isinstance(k, (bytes, bytearray)) else str(k)
            v_s = (
                ""
                if v is None
                else (v.decode("latin-1") if isinstance(v, (bytes, bytearray)) else str(v))
            )
            extracted.append((k_s, v_s))
        if extracted:
            return extracted, saw_bytes
    multi_items = getattr(headers, "multi_items", None)
    if callable(multi_items):
        return [(str(k), "" if v is None else str(v)) for k, v in multi_items()], False
    items = getattr(headers, "items", None)
    if callable(items):
        return [(str(k), "" if v is None else str(v)) for k, v in items()], False
    return [], False


def _extract_curl_cffi_raw_headers(rsp: Any) -> list[tuple[str, str]]:
    return _extract_curl_cffi_raw_headers_with_origin(rsp)[0]


def _read_header_dump_with_completeness(
    headers_path: str,
    *,
    expects_proxy_connect: bool = False,
) -> tuple[tuple[int, str, str, list[tuple[str, str]]], bool] | None:
    try:
        with open(headers_path, "rb") as handle:
            data = handle.read()
    except OSError:
        return None
    return _parse_header_dump_blocks(data, expects_proxy_connect=expects_proxy_connect)


def _read_complete_explicit_challenge_headers(
    headers_path: str,
    config: ExtractConfig,
    *,
    expects_proxy_connect: bool = False,
) -> tuple[tuple[int, str, str, list[tuple[str, str]]], _ResponseHeaderPolicy] | None:
    res = _read_header_dump_with_completeness(
        headers_path,
        expects_proxy_connect=expects_proxy_connect,
    )
    if res is None:
        return None
    parsed, complete = res
    if not complete:
        return None
    status_code, _, _, raw_hdrs = parsed
    if status_code in _REDIRECT_STATUSES or status_code in _NO_BODY_STATUSES:
        return None
    hdrs_dict = _headers_list_to_dict(raw_hdrs)
    if not has_explicit_challenge_headers(status_code, hdrs_dict, raw_headers=raw_hdrs):
        return None
    return parsed, _evaluate_response_headers(status_code, hdrs_dict, config, raw_headers=raw_hdrs)


def _read_final_header_block(headers_path: str) -> tuple[int, str, str, list[tuple[str, str]]] | None:
    try:
        with open(headers_path, "rb") as handle:
            data = handle.read()
    except OSError:
        return None
    return _parse_curl_header_dump(data)


async def _terminate_process(
    proc: asyncio.subprocess.Process,
    *,
    drain_timeout_s: float = 1.0,
    wait_timeout_s: float = 2.0,
) -> None:
    drain_tasks: list[asyncio.Task[bytes]] = []
    pending_cancel: asyncio.CancelledError | None = None
    transport: Any = None
    pipe: Any = None
    task: asyncio.Task[bytes] | None = None
    transport_closed = False
    try:
        if proc.returncode is None:
            with suppress(ProcessLookupError, OSError):
                proc.kill()
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                drain_coro = _drain_stream_bounded(stream, max_bytes=0)
                try:
                    drain_tasks.append(asyncio.create_task(drain_coro))
                except Exception:  # noqa: BLE001 — close coroutine and continue closing pipes/process
                    drain_coro.close()
        try:
            if drain_tasks:
                with suppress(TimeoutError, Exception):
                    async with asyncio.timeout(max(_MIN_TIMEOUT_S, drain_timeout_s)):
                        await asyncio.gather(*drain_tasks, return_exceptions=True)
        except asyncio.CancelledError as exc:
            pending_cancel = exc
        finally:
            for task in drain_tasks:
                try:
                    await _cancel_and_await_task(task)
                except asyncio.CancelledError as exc:
                    if pending_cancel is None:
                        pending_cancel = exc
            task = None
        transport = getattr(proc, "_transport", None)
        if transport is not None:
            for fd in (1, 2):
                pipe = None
                with suppress(Exception):
                    pipe = transport.get_pipe_transport(fd)
                if pipe is not None:
                    with suppress(Exception):
                        pipe.close()
            pipe = None
        if proc.returncode is None:
            with suppress(TimeoutError, ProcessLookupError, OSError, Exception):
                async with asyncio.timeout(max(_MIN_TIMEOUT_S, wait_timeout_s)):
                    await proc.wait()
        if transport is not None:
            transport_closed = True
            with suppress(Exception):
                transport.close()
        if pending_cancel is not None:
            raise pending_cancel
    finally:
        if transport is not None and not transport_closed:
            with suppress(Exception):
                transport.close()
        drain_tasks.clear()
        pipe = None
        task = None
        transport = None
        pending_cancel = None
        proc = None  # type: ignore[assignment]


async def _drain_stream_bounded(stream: asyncio.StreamReader, *, max_bytes: int = _MAX_STDERR_BYTES) -> bytes:
    collected = bytearray()
    while True:
        chunk = await stream.read(_CURL_READ_CHUNK_BYTES)
        if not chunk:
            break
        remaining = max_bytes - len(collected)
        if remaining > 0:
            collected.extend(chunk[:remaining])
    return bytes(collected)


class CurlImpersonateTransport:
    """Optional argv-only ``curl-impersonate`` subprocess transport adapter."""

    def __init__(self, *, binary_path: str | None = None) -> None:
        self._binary_path = binary_path

    async def aclose(self) -> None:
        return None

    async def fetch(
        self,
        url: str,
        *,
        config: ExtractConfig,
        profile: BrowserProfileSpec | None = None,
        proxy_url: str | None = None,
        impersonate: bool = True,
        extra_headers: Mapping[str, str] | Sequence[tuple[str, str]] = (),
        conditional_headers: Mapping[str, str] | Sequence[tuple[str, str]] = (),
        referer: str | None = None,
        timeout_s: float | None = None,
        resolver: ResolverFn | None = None,
        is_cancelled: Callable[[], bool] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> FetchResponse:
        active_env: Mapping[str, str] = os.environ if env is None else env
        binary = self._binary_path or resolve_curl_impersonate_bin(
            config.curl_impersonate_bin, env=active_env
        )
        if not binary:
            raise TransportError("curl-impersonate binary is not configured or not executable")

        effective_timeout_s = timeout_s if timeout_s is not None else config.total_timeout_s
        start_mono = time.monotonic()
        start_perf = time.perf_counter()
        deadline = start_mono + effective_timeout_s
        jar = _ScopedCookieJar()
        current_url = url
        redirect_chain: list[str] = []
        persistent_headers, active_referer = _extract_effective_referer(
            _normalize_header_pairs(extra_headers), referer
        )
        hop0_conditional = _normalize_header_pairs(conditional_headers)

        impersonate_target = (
            map_profile_to_curl_impersonate_target(profile) if (impersonate and profile is not None) else None
        )
        use_http3 = bool(
            config.http3
            and proxy_url is None
            and impersonate_target is not None
            and (profile is None or profile.supports_http3)
        )

        for hop in range(config.max_redirects + 1):
            _check_cancelled(is_cancelled)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TransportTimeoutError(
                    f"Total timeout ({effective_timeout_s:.2f}s) expired before hop {hop}"
                )

            if proxy_url is None:
                target = await resolve_and_validate_target(
                    current_url,
                    allow_private=config.allow_private_urls,
                    dns_timeout_s=min(config.connect_timeout_s, remaining),
                    resolver=resolver,
                )
                resolve_entry = target.resolve_entry
                current_host = target.host
                validated = validate_url(current_url, allow_private=config.allow_private_urls)
                if validated.ok:
                    current_url = validated.normalized_url
            else:
                validated = validate_url(current_url, allow_private=config.allow_private_urls)
                if not validated.ok:
                    _raise_blocked_url(current_url, validated.reason)
                current_url = validated.normalized_url
                resolve_entry = ""
                current_host = validated.host

            _check_cancelled(is_cancelled)
            remaining = deadline - time.monotonic()
            if remaining < _MIN_TIMEOUT_S:
                raise TransportTimeoutError(
                    f"Total timeout ({effective_timeout_s:.2f}s) expired for {current_host}"
                )

            hop_extra = persistent_headers + (hop0_conditional if hop == 0 else [])
            if impersonate and profile is not None:
                request_headers = build_navigation_headers(
                    profile,
                    accept_language=config.accept_language,
                    extra_headers=hop_extra,
                    referer=active_referer,
                )
            else:
                request_headers = _build_plain_headers(
                    accept_language=config.accept_language,
                    extra_headers=hop_extra,
                    referer=active_referer,
                )
            request_headers = _apply_cookie_header(request_headers, jar.build_cookie_header(current_url))
            verify_arg = _resolve_verify_arg(config, active_env, current_host)
            child_env = {
                key: val
                for key, val in sanitize_env_for_external(active_env, current_host).items()
                if key.lower() not in _SUBPROCESS_PROXY_ENV_KEYS
            }
            connect_t = max(_MIN_TIMEOUT_S, min(config.connect_timeout_s, remaining))

            with tempfile.TemporaryDirectory(prefix="hermes-tls-") as tmpdir:
                cfg_path = os.path.join(tmpdir, "curl.cfg")
                headers_path = os.path.join(tmpdir, "headers.txt")
                cfg_lines: list[str] = []
                if proxy_url is not None:
                    cfg_lines.append(f"proxy = {_curl_cfg_quote(proxy_url)}")
                for hdr_name, hdr_value in request_headers.items():
                    cfg_lines.append(f"header = {_curl_cfg_quote(f'{hdr_name}: {hdr_value}')}")
                _write_private_file(cfg_path, "\n".join(cfg_lines) + ("\n" if cfg_lines else ""))

                argv: list[str] = [
                    binary,
                    "-q",
                    "--silent",
                    "--show-error",
                    "--globoff",
                    "--no-buffer",
                    "--compressed",
                    "--connect-timeout",
                    f"{connect_t:.3f}",
                    "--max-time",
                    f"{remaining:.3f}",
                    "--dump-header",
                    headers_path,
                    "--config",
                    cfg_path,
                ]
                if impersonate_target is not None:
                    argv.extend(["--impersonate", impersonate_target])
                if use_http3:
                    argv.append("--http3")
                argv.extend(["--noproxy", "" if proxy_url is not None else "*"])
                if resolve_entry:
                    argv.extend(["--resolve", resolve_entry])
                if verify_arg is False:
                    argv.append("--insecure")
                elif isinstance(verify_arg, str):
                    argv.extend(["--cacert", verify_arg])
                wire_url = _encode_url_for_wire(current_url)
                empty_query_target = _build_empty_query_request_target(wire_url, proxy_url)
                if empty_query_target is not None:
                    argv.extend(["--request-target", empty_query_target])
                argv.extend(["--", wire_url])

                proc = await asyncio.create_subprocess_exec(
                    *argv,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env=child_env,
                )
                try:
                    expects_proxy_connect = _expects_http_proxy_connect(current_url, proxy_url)
                    status_code, reason, http_ver, raw_headers, body = await self._read_subprocess_hop(
                        proc,
                        headers_path=headers_path,
                        config=config,
                        deadline=deadline,
                        proxy_url=proxy_url,
                        is_cancelled=is_cancelled,
                        expects_proxy_connect=expects_proxy_connect,
                    )
                except BaseException:
                    await _terminate_process(proc)
                    raise

            headers_dict = _headers_list_to_dict(raw_headers)
            jar.update_from_headers(current_url, raw_headers)

            if status_code in _REDIRECT_STATUSES:
                location = headers_dict.get("location", "")
                if location:
                    if hop >= config.max_redirects:
                        raise TooManyRedirectsError(config.max_redirects, redirect_chain)
                    next_url = resolve_redirect_url(
                        current_url,
                        _decode_location_header(location, from_latin1_wire=True),
                    )
                    persistent_headers = _strip_conditional_headers(persistent_headers)
                    if not is_same_origin(current_url, next_url):
                        persistent_headers = strip_cross_origin_headers(persistent_headers)
                        active_referer = _update_referer_for_cross_origin(
                            active_referer, current_url, next_url
                        )
                    redirect_chain.append(next_url)
                    current_url = next_url
                    continue

            content_type = headers_dict.get("content-type", "")
            if status_code == 304:
                return FetchResponse(
                    requested_url=url,
                    final_url=current_url,
                    status_code=304,
                    reason=reason,
                    headers=headers_dict,
                    raw_headers=raw_headers,
                    body=b"",
                    content_type=content_type,
                    http_version=http_ver,
                    profile=impersonate_target or "",
                    transport="curl_impersonate",
                    elapsed_ms=max(0.0, (time.perf_counter() - start_perf) * 1000.0),
                    redirect_chain=redirect_chain,
                    proxy_used=proxy_url is not None,
                    not_modified=True,
                    etag=_first_non_empty_header(raw_headers, "etag"),
                    last_modified=_first_non_empty_header(raw_headers, "last-modified"),
                )

            return FetchResponse(
                requested_url=url,
                final_url=current_url,
                status_code=status_code,
                reason=reason,
                headers=headers_dict,
                raw_headers=raw_headers,
                body=body,
                content_type=content_type,
                http_version=http_ver,
                profile=impersonate_target or "",
                transport="curl_impersonate",
                elapsed_ms=max(0.0, (time.perf_counter() - start_perf) * 1000.0),
                redirect_chain=redirect_chain,
                proxy_used=proxy_url is not None,
                etag=_first_non_empty_header(raw_headers, "etag"),
                last_modified=_first_non_empty_header(raw_headers, "last-modified"),
            )

        raise TooManyRedirectsError(config.max_redirects, redirect_chain)

    async def _read_subprocess_hop(
        self,
        proc: asyncio.subprocess.Process,
        *,
        headers_path: str,
        config: ExtractConfig,
        deadline: float,
        proxy_url: str | None,
        is_cancelled: Callable[[], bool] | None,
        expects_proxy_connect: bool = False,
    ) -> tuple[int, str, str, list[tuple[str, str]], bytes]:
        assert proc.stdout is not None
        assert proc.stderr is not None

        chunks: list[bytes] = []
        total_bytes = 0
        prefix_buf = bytearray()
        magic_checked = False
        parsed_headers: tuple[int, str, str, list[tuple[str, str]]] | None = None
        headers_complete = False
        header_policy: _ResponseHeaderPolicy | None = None
        limit_bytes = config.max_html_bytes
        status_code = 0
        stopped_for_explicit_challenge = False
        timed_out_after_challenge = False

        def _validate_headers_if_ready(*, refresh_if_incomplete: bool = False) -> bool:
            nonlocal parsed_headers, headers_complete, header_policy, limit_bytes, status_code
            if parsed_headers is not None and (headers_complete or not refresh_if_incomplete):
                return True
            res = _read_header_dump_with_completeness(
                headers_path,
                expects_proxy_connect=expects_proxy_connect,
            )
            if res is None:
                return parsed_headers is not None
            parsed, complete = res
            if parsed_headers is not None and not complete:
                return True
            parsed_headers = parsed
            headers_complete = complete
            status_code, _, _, raw_hdrs = parsed
            hdrs_dict = _headers_list_to_dict(raw_hdrs)
            if status_code not in _REDIRECT_STATUSES and status_code not in _NO_BODY_STATUSES:
                header_policy = _evaluate_response_headers(
                    status_code,
                    hdrs_dict,
                    config,
                    raw_headers=raw_hdrs,
                )
                limit_bytes = header_policy.limit_bytes
            return True

        stderr_coro = _drain_stream_bounded(proc.stderr)
        try:
            stderr_task = asyncio.create_task(stderr_coro)
        except BaseException:
            stderr_coro.close()
            raise
        try:
            while True:
                _check_cancelled(is_cancelled)
                if parsed_headers is None:
                    explicit = _read_complete_explicit_challenge_headers(
                        headers_path, config, expects_proxy_connect=expects_proxy_connect
                    )
                    if explicit is not None:
                        parsed_headers, header_policy = explicit
                        headers_complete = True
                        status_code = parsed_headers[0]
                        limit_bytes = header_policy.limit_bytes
                        stopped_for_explicit_challenge = True
                        with suppress(ProcessLookupError, OSError):
                            proc.kill()
                        break
                remaining = deadline - time.monotonic()
                if remaining < _MIN_TIMEOUT_S:
                    raise TransportTimeoutError("curl-impersonate request timed out")
                chunk_timeout = max(_MIN_TIMEOUT_S, min(config.read_timeout_s, remaining))
                if parsed_headers is None:
                    read_deadline = time.monotonic() + chunk_timeout
                    read_coro = proc.stdout.read(_CURL_READ_CHUNK_BYTES)
                    try:
                        read_task = asyncio.create_task(read_coro)
                    except BaseException:
                        read_coro.close()
                        raise
                    try:
                        while True:
                            _check_cancelled(is_cancelled)
                            explicit = _read_complete_explicit_challenge_headers(
                        headers_path, config, expects_proxy_connect=expects_proxy_connect
                    )
                            if explicit is not None:
                                parsed_headers, header_policy = explicit
                                headers_complete = True
                                status_code = parsed_headers[0]
                                limit_bytes = header_policy.limit_bytes
                                stopped_for_explicit_challenge = True
                                with suppress(ProcessLookupError, OSError):
                                    proc.kill()
                                break
                            slice_remaining = read_deadline - time.monotonic()
                            if slice_remaining <= 0:
                                raise TransportTimeoutError("curl-impersonate body read timed out")
                            done, _ = await asyncio.wait({read_task}, timeout=min(0.05, slice_remaining))
                            if done:
                                chunk = read_task.result()
                                break
                    finally:
                        await _cancel_and_await_task(read_task)
                    if stopped_for_explicit_challenge:
                        break
                else:
                    try:
                        chunk = await asyncio.wait_for(
                            proc.stdout.read(_CURL_READ_CHUNK_BYTES),
                            timeout=chunk_timeout,
                        )
                    except TimeoutError:
                        raise TransportTimeoutError("curl-impersonate body read timed out") from None

                if not chunk:
                    break

                headers_ready = _validate_headers_if_ready()
                if headers_ready and status_code in _REDIRECT_STATUSES:
                    continue
                if headers_ready and status_code in _NO_BODY_STATUSES:
                    continue
                if (
                    headers_ready
                    and headers_complete
                    and header_policy is not None
                    and header_policy.explicit_challenge
                ):
                    stopped_for_explicit_challenge = True
                    with suppress(ProcessLookupError, OSError):
                        proc.kill()
                    break

                if not magic_checked:
                    max_prefix = _max_prefix_buffer_bytes(status_code=status_code, config=config)
                    needed = max_prefix - len(prefix_buf)
                    if needed > 0:
                        prefix_buf.extend(chunk[:needed])
                    if headers_ready and header_policy is not None:
                        magic_checked, limit_bytes = _check_prefix_magic(
                            bytes(prefix_buf),
                            finalized=False,
                            status_code=status_code,
                            config=config,
                            policy=header_policy,
                        )

                effective_limit = _effective_stream_limit(
                    limit_bytes=limit_bytes,
                    magic_checked=magic_checked,
                    status_code=status_code,
                    config=config,
                )
                total_bytes += len(chunk)
                if total_bytes > effective_limit:
                    raise ResponseTooLargeError(effective_limit, total_bytes)
                chunks.append(chunk)

            _validate_headers_if_ready(refresh_if_incomplete=True)
            is_complete_explicit_challenge = (
                headers_complete
                and header_policy is not None
                and header_policy.explicit_challenge
            )
            stderr_raw = b""
            returncode = proc.returncode if proc.returncode is not None else -9
            if not stopped_for_explicit_challenge:
                stderr_timeout = max(_MIN_TIMEOUT_S, min(1.0, deadline - time.monotonic()))
                try:
                    stderr_raw = await asyncio.wait_for(asyncio.shield(stderr_task), timeout=stderr_timeout)
                except TimeoutError:
                    if is_complete_explicit_challenge:
                        timed_out_after_challenge = True
                    else:
                        raise TransportTimeoutError("curl-impersonate stderr drain timed out") from None
                if not timed_out_after_challenge:
                    wait_timeout = max(_MIN_TIMEOUT_S, min(1.0, deadline - time.monotonic()))
                    try:
                        returncode = await asyncio.wait_for(proc.wait(), timeout=wait_timeout)
                    except TimeoutError:
                        if is_complete_explicit_challenge:
                            timed_out_after_challenge = True
                        else:
                            raise TransportTimeoutError("curl-impersonate process wait timed out") from None
        finally:
            await _cancel_and_await_task(stderr_task)
        if stopped_for_explicit_challenge or (is_complete_explicit_challenge and timed_out_after_challenge):
            await _await_cleanup_uninterrupted(
                lambda: _terminate_process(proc, drain_timeout_s=0.5, wait_timeout_s=1.0)
            )
            stderr_raw = b""
            returncode = proc.returncode if proc.returncode is not None else -9
        if returncode != 0 and not is_complete_explicit_challenge:
            err_text = _format_safe_error(stderr_raw.decode("utf-8", errors="replace").strip(), proxy_url=proxy_url)
            if returncode == 28:
                raise TransportTimeoutError(f"curl-impersonate timed out: {err_text}")
            raise TransportError(f"curl-impersonate exited with code {returncode}: {err_text}")

        if parsed_headers is None or not headers_complete:
            err_text = _format_safe_error(stderr_raw.decode("utf-8", errors="replace").strip(), proxy_url=proxy_url)
            raise TransportError(f"curl-impersonate produced invalid HTTP headers: {err_text}")

        status_code, reason, http_ver, raw_headers = parsed_headers
        if status_code in _REDIRECT_STATUSES or status_code in _NO_BODY_STATUSES:
            return status_code, reason, http_ver, raw_headers, b""
        if is_complete_explicit_challenge:
            return status_code, reason, http_ver, raw_headers, b""
        if not magic_checked and header_policy is not None:
            _, limit_bytes = _check_prefix_magic(
                bytes(prefix_buf),
                finalized=True,
                status_code=status_code,
                config=config,
                policy=header_policy,
            )
            if total_bytes > limit_bytes:
                raise ResponseTooLargeError(limit_bytes, total_bytes)
        return status_code, reason, http_ver, raw_headers, b"".join(chunks)


def _merge_extra_headers(
    rule_headers: Sequence[tuple[str, str]],
    caller_headers: Mapping[str, str] | Sequence[tuple[str, str]],
) -> list[tuple[str, str]]:
    caller_pairs = _normalize_header_pairs(caller_headers)
    caller_names = {k.strip().lower() for k, _ in caller_pairs}
    merged = [(k, v) for k, v in rule_headers if k.strip().lower() not in caller_names]
    merged.extend(caller_pairs)
    return merged


def _compute_retry_delay(
    config: ExtractConfig,
    attempt: int,
    block: BlockClassification | None,
) -> float:
    if block is not None and block.retry_after_s is not None:
        return min(max(0.0, block.retry_after_s), config.max_retry_after_s)
    return config.retry_backoff_base_s * (2**attempt)


def resolve_effective_transport(
    config: ExtractConfig,
    env: Mapping[str, str] | None = None,
) -> tuple[str, str]:
    """Return ``(effective_transport, effective_curl_bin)`` for *config* and *env*."""
    active_env: Mapping[str, str] = os.environ if env is None else env
    if config.transport == "curl_impersonate":
        resolved = resolve_curl_impersonate_bin(config.curl_impersonate_bin, env=active_env)
        return ("curl_impersonate", resolved or config.curl_impersonate_bin or "")
    if config.transport == "auto" and not _HAS_CURL_CFFI:
        resolved = resolve_curl_impersonate_bin(config.curl_impersonate_bin, env=active_env)
        if resolved is not None:
            return ("curl_impersonate", resolved)
    return ("curl_cffi", "")


class AdaptiveTlsTransport:
    """Orchestrates profile escalation, retry backoff, and direct-first fallback proxy."""

    def __init__(
        self,
        *,
        curl_transport: CurlCffiTransport | None = None,
        curl_impersonate_transport: CurlImpersonateTransport | None = None,
        sleep_fn: SleepFn | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._has_custom_curl = curl_transport is not None
        self._curl = curl_transport if curl_transport is not None else CurlCffiTransport()
        self._curl_impersonate = curl_impersonate_transport
        self._sleep_fn: SleepFn = sleep_fn if sleep_fn is not None else asyncio.sleep
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic

    def _get_transport(
        self,
        config: ExtractConfig,
        active_env: Mapping[str, str] | None = None,
    ) -> CurlCffiTransport | CurlImpersonateTransport:
        if config.transport == "curl_impersonate":
            if self._curl_impersonate is None:
                self._curl_impersonate = CurlImpersonateTransport()
            return self._curl_impersonate
        if not self._has_custom_curl:
            effective_transport, _ = resolve_effective_transport(config, active_env)
            if effective_transport == "curl_impersonate":
                if self._curl_impersonate is None:
                    self._curl_impersonate = CurlImpersonateTransport()
                return self._curl_impersonate
        return self._curl

    def active_loops(self) -> list[asyncio.AbstractEventLoop]:
        return self._curl.active_loops()

    def is_in_active_close_context(self) -> bool:
        return self._curl.pool.is_in_active_close_context()

    async def aclose(self) -> None:
        await self._curl.aclose()
        if self._curl_impersonate is not None:
            await self._curl_impersonate.aclose()

    async def fetch(
        self,
        url: str,
        *,
        config: ExtractConfig,
        extra_headers: Mapping[str, str] | Sequence[tuple[str, str]] = (),
        conditional_headers: Mapping[str, str] | Sequence[tuple[str, str]] = (),
        resolver: ResolverFn | None = None,
        is_cancelled: Callable[[], bool] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> FetchResponse:
        _check_cancelled(is_cancelled)
        validated = validate_url(url, allow_private=config.allow_private_urls)
        if not validated.ok:
            _raise_blocked_url(url, validated.reason)

        active_env: Mapping[str, str] = os.environ if env is None else env
        host = validated.host
        rule = match_domain_rule(host, config)
        primary_proxy = resolve_effective_proxy(host, config, rule, use_fallback=False, env=active_env)
        can_fallback = (
            primary_proxy is None
            and config.fallback_proxy is not None
            and config.proxy_mode != "direct"
            and not (rule is not None and rule.bypass_proxy)
        )
        fallback_proxy = (
            resolve_effective_proxy(host, config, rule, use_fallback=True, env=active_env)
            if can_fallback
            else None
        )

        merged_extra = _merge_extra_headers(rule.headers if rule is not None else (), extra_headers)
        effective_timeout_s = (
            rule.timeout_s if (rule is not None and rule.timeout_s is not None) else config.total_timeout_s
        )
        impersonate = True if rule is None else rule.impersonate
        primary_profile = rule.profile if (rule is not None and rule.profile) else config.profile

        if impersonate:
            chain = build_escalation_chain(primary_profile, config.escalation_profiles, host=host)
        else:
            chain = (resolve_profile(primary_profile, host=host),)

        transport = self._get_transport(config, active_env)
        max_attempts = 1 + config.max_retries
        retry_referer: str | None = None
        deadline = self._clock() + effective_timeout_s
        last_resp: FetchResponse | None = None

        for attempt in range(max_attempts):
            _check_cancelled(is_cancelled)
            remaining = deadline - self._clock()
            if remaining <= 0:
                if last_resp is not None:
                    return last_resp
                raise TransportTimeoutError(f"Total timeout ({effective_timeout_s:.2f}s) expired")

            profile = chain[min(attempt, len(chain) - 1)]
            use_fallback_proxy = (
                attempt == max_attempts - 1
                and attempt > 0
                and fallback_proxy is not None
            )
            attempt_proxy = fallback_proxy if use_fallback_proxy else primary_proxy

            try:
                resp = await transport.fetch(
                    validated.normalized_url,
                    config=config,
                    profile=profile if impersonate else None,
                    proxy_url=attempt_proxy,
                    impersonate=impersonate,
                    extra_headers=merged_extra,
                    conditional_headers=conditional_headers,
                    referer=retry_referer,
                    timeout_s=remaining,
                    resolver=resolver,
                    is_cancelled=is_cancelled,
                    env=active_env,
                )
            except (
                SSRFBlockedError,
                BinaryContentAbortedError,
                ResponseTooLargeError,
                TooManyRedirectsError,
                ExtractionCancelledError,
            ):
                raise
            except (TransportTimeoutError, TransportError):
                if attempt + 1 >= max_attempts:
                    raise
                delay = _compute_retry_delay(config, attempt, None)
                remaining = deadline - self._clock()
                if remaining < _MIN_TIMEOUT_S or delay >= remaining:
                    raise TransportTimeoutError(
                        f"Total timeout ({effective_timeout_s:.2f}s) expired before retry"
                    ) from None
                if delay > 0:
                    _check_cancelled(is_cancelled)
                    await self._sleep_fn(delay)
                    _check_cancelled(is_cancelled)
                continue

            resp.retry_count = attempt
            last_resp = resp
            if resp.not_modified or resp.status_code < 400 or attempt + 1 >= max_attempts:
                return resp

            block = classify_response_block(
                resp.status_code,
                resp.headers,
                resp.body,
                content_type=resp.content_type,
                url=resp.final_url or resp.requested_url,
                raw_headers=resp.raw_headers,
            )
            if block.kind in ("none", "hard_challenge", "auth_wall") or not block.retryable:
                return resp

            if block.kind == "soft_block" and retry_referer is None:
                retry_referer = _root_referer(resp.final_url)

            delay = _compute_retry_delay(config, attempt, block)
            remaining = deadline - self._clock()
            if remaining < _MIN_TIMEOUT_S or delay >= remaining:
                return resp
            if delay > 0:
                _check_cancelled(is_cancelled)
                await self._sleep_fn(delay)
                _check_cancelled(is_cancelled)

        raise TransportError("Adaptive transport exhausted attempts unexpectedly")  # pragma: no cover


__all__ = [
    "AdaptiveTlsTransport",
    "BinaryContentAbortedError",
    "CurlCffiTransport",
    "CurlImpersonateTransport",
    "ExtractionCancelledError",
    "ResponseTooLargeError",
    "SessionPool",
    "TooManyRedirectsError",
    "TransportError",
    "TransportTimeoutError",
    "resolve_effective_transport",
    "sniff_binary_magic",
]
