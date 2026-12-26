"""Hermes Agent WebSearchProvider adapter for hermes-tls-extract.

Uses only public Hermes plugin APIs (all optional via ``try/except ImportError``):
- ``agent.web_search_provider`` (``WebSearchProvider``, ``get_provider_env``)
- ``agent.secret_scope`` (``UnscopedSecretError``, ``current_secret_scope``, ``is_multiplex_active``)
- ``agent.estop:check_paused``
- ``agent.redact:redact_sensitive_text``
- ``hermes_cli.config`` (``get_env_value``)
- ``tools.url_safety:is_safe_url``
"""

from __future__ import annotations

import abc
import asyncio
import atexit
import contextvars
import importlib.machinery
import importlib.util
import inspect
import logging
import os
import re
import sys
import threading
import time
import weakref
from collections.abc import Callable, Collection, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import urlsplit

from tls_extract.config import load_config, redact_config_text
from tls_extract.models import ExtractConfig, ExtractMode
from tls_extract.policy import redact_text_secrets, redact_url_credentials
from tls_extract.profiles import (
    build_escalation_chain,
    resolve_curl_impersonate_bin,
    resolve_profile,
)

logger = logging.getLogger(__name__)

_PROVIDER_NAME = "tls-extract"
_DISPLAY_NAME = "TLS Extract"
_DOCS_URL = "https://github.com/nazavod777/hermes-tls-extract#configuration--tweaks"
_MAX_ACLOSE_PASSES = 16
_CROSS_LOOP_WAIT_TIMEOUT_S = 5.0
_CROSS_LOOP_POLL_SLICE_S = 0.05
_STOPPED_LOOP_GRACE_S = 0.05
_URL_SAFETY_CHECK_TIMEOUT_S = 5.0
_URL_SAFETY_POLL_SLICE_S = 0.05
_URL_SAFETY_MAX_INFLIGHT = 8
_URL_SAFETY_MAX_WAITERS = 64
_NO_RESULT_ERROR = "Extract backend returned no result for this URL"
_PRIVATE_URL_ERROR = "Blocked: URL targets a private or internal network address"
_INVALID_ITEM_ERROR = (
    "Invalid URL item at index {}: expected a URL string or an object with a string 'url' or 'href' field"
)
_CONTROL_TRANS = {code: None for code in (*range(32), 127)}

_SCHEMA_KEYS: tuple[str, ...] = (
    "profile",
    "escalation_profiles",
    "transport",
    "curl_impersonate_bin",
    "http3",
    "max_concurrency",
    "max_per_host",
    "connect_timeout_s",
    "read_timeout_s",
    "total_timeout_s",
    "max_redirects",
    "max_retries",
    "max_html_bytes",
    "max_pdf_bytes",
    "proxy",
    "fallback_proxy",
    "proxy_mode",
    "verify_tls",
    "extract_mode",
    "accept_language",
    "enable_spa_rescue",
    "enable_pdf",
    "enable_site_fast_paths",
    "domain_rules",
)

_EMPTY_SKIP_KEYS: frozenset[str] = frozenset({"proxy", "fallback_proxy", "curl_impersonate_bin"})

_HERMES_ENV_KEYS: tuple[str, ...] = (
    "HERMES_TLS_EXTRACT_PROFILE",
    "HERMES_TLS_EXTRACT_ESCALATION_PROFILES",
    "HERMES_TLS_EXTRACT_TRANSPORT",
    "HERMES_TLS_EXTRACT_CURL_BIN",
    "HERMES_TLS_EXTRACT_HTTP3",
    "HERMES_TLS_EXTRACT_MAX_CONCURRENCY",
    "HERMES_TLS_EXTRACT_MAX_PER_HOST",
    "HERMES_TLS_EXTRACT_CONNECT_TIMEOUT_S",
    "HERMES_TLS_EXTRACT_READ_TIMEOUT_S",
    "HERMES_TLS_EXTRACT_TOTAL_TIMEOUT_S",
    "HERMES_TLS_EXTRACT_MAX_REDIRECTS",
    "HERMES_TLS_EXTRACT_MAX_RETRIES",
    "HERMES_TLS_EXTRACT_MAX_HTML_BYTES",
    "HERMES_TLS_EXTRACT_MAX_PDF_BYTES",
    "HERMES_TLS_EXTRACT_PROXY",
    "HERMES_TLS_EXTRACT_FALLBACK_PROXY",
    "HERMES_TLS_EXTRACT_PROXY_MODE",
    "HERMES_TLS_EXTRACT_VERIFY_TLS",
    "HERMES_TLS_EXTRACT_EXTRACT_MODE",
    "HERMES_TLS_EXTRACT_ACCEPT_LANGUAGE",
    "HERMES_TLS_EXTRACT_ENABLE_SPA_RESCUE",
    "HERMES_TLS_EXTRACT_ENABLE_PDF",
    "HERMES_TLS_EXTRACT_ENABLE_SITE_FAST_PATHS",
    "HERMES_TLS_EXTRACT_ALLOW_PRIVATE_URLS",
    "HERMES_TLS_EXTRACT_JITTER_MIN_S",
    "HERMES_TLS_EXTRACT_JITTER_MAX_S",
    "HERMES_TLS_EXTRACT_RETRY_BACKOFF_BASE_S",
    "HERMES_TLS_EXTRACT_MAX_RETRY_AFTER_S",
    "HERMES_TLS_EXTRACT_CACHE_TTL_S",
    "HERMES_TLS_EXTRACT_CACHE_MAX_ENTRIES",
    "HERMES_TLS_EXTRACT_CONFIG",
    "AGENT_HTTP_IMPERSONATE_BIN",
)

_REQUIRED_DEPENDENCY_MODULES: tuple[str, ...] = (
    "trafilatura",
    "lxml",
    "markdownify",
    "bs4",
    "pypdf",
    "charset_normalizer",
    "yaml",
    "markupever",
    "ada_url",
)

_ENV_FINGERPRINT_KEYS: tuple[str, ...] = (
    "AGENT_HTTP_IMPERSONATE_BIN",
    "HERMES_TLS_EXTRACT_CURL_BIN",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    "PATH",
    "HOME",
    "USERPROFILE",
)

_FORMAT_TO_MODE: dict[str, ExtractMode] = {
    "raw": "raw",
    "full": "full",
    "article": "article",
    "auto": "auto",
}

try:
    from agent.web_search_provider import WebSearchProvider as _BaseWebSearchProvider
except ImportError:

    class _BaseWebSearchProvider(abc.ABC):  # type: ignore[no-redef]
        """Standalone fallback matching Hermes Agent's WebSearchProvider contract."""

        @property
        @abc.abstractmethod
        def name(self) -> str:
            """Stable short provider identifier."""

        @property
        def display_name(self) -> str:
            return self.name

        @abc.abstractmethod
        def is_available(self) -> bool:
            """Cheap, no-network availability check."""

        def supports_search(self) -> bool:
            return True

        def is_keyless_available(self) -> bool:
            return False

        def supports_extract(self) -> bool:
            return False

        def get_setup_schema(self) -> dict[str, Any]:
            return {"name": self.display_name, "badge": "", "tag": "", "env_vars": []}

        def search(self, query: str, limit: int = 5) -> dict[str, Any]:
            raise NotImplementedError(f"{self.name} does not support search (override supports_search)")

        def extract(self, urls: list[str], **kwargs: Any) -> Any:
            raise NotImplementedError(f"{self.name} does not support extract (override supports_extract)")


def _has_required_dependencies() -> bool:
    for mod_name in _REQUIRED_DEPENDENCY_MODULES:
        if mod_name in sys.modules:
            if sys.modules[mod_name] is None:
                return False
            continue
        try:
            if importlib.util.find_spec(mod_name) is None:
                return False
        except (ImportError, ValueError):
            return False
    return True


def _has_curl_cffi() -> bool:
    if "tls_extract.transport" in sys.modules:
        transport_mod = sys.modules["tls_extract.transport"]
        return transport_mod is not None and bool(getattr(transport_mod, "_HAS_CURL_CFFI", False))
    if "curl_cffi" in sys.modules:
        curl_mod = sys.modules["curl_cffi"]
        if curl_mod is None:
            return False
        if not all(hasattr(curl_mod, attr) for attr in ("CurlECode", "CurlHttpVersion", "CurlOpt")):
            return False
        if "curl_cffi.requests" in sys.modules:
            req_mod = sys.modules["curl_cffi.requests"]
            if req_mod is None or not hasattr(req_mod, "AsyncSession"):
                return False
        return True
    try:
        curl_spec = importlib.util.find_spec("curl_cffi")
        if curl_spec is None:
            return False
        search_locs = getattr(curl_spec, "submodule_search_locations", None)
        if not search_locs:
            return False
        return importlib.machinery.PathFinder.find_spec("requests", list(search_locs)) is not None
    except (ImportError, ValueError):
        return False


def _extract_item_url(value: Any) -> str | None:
    if isinstance(value, dict):
        value = value.get("url") or value.get("href")
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned or None


def _safe_display_url(url: str) -> str:
    if not isinstance(url, str):
        return ""
    cleaned = url.translate(_CONTROL_TRANS)
    if "@" in cleaned:
        if "://" not in cleaned:
            return "<redacted-url>"
        redacted = redact_url_credentials(cleaned).translate(_CONTROL_TRANS)
        try:
            parsed = urlsplit(redacted)
        except ValueError:
            return "<redacted-url>"
        if parsed.username is not None or parsed.password is not None:
            return "<redacted-url>"
        if "@" in parsed.netloc and not parsed.netloc.startswith("***@"):
            return "<redacted-url>"
        return redacted
    return redact_url_credentials(cleaned).translate(_CONTROL_TRANS)


_LOG_SECRET_RE = re.compile(
    r"(?i)(bearer\s+)[^\s,;\"']+|((?:token|password|passwd|secret|api[_-]?key)\s*[:=]\s*)[^\s,;\"']+"
)


def _format_redacted_exc(exc: BaseException) -> str:
    msg = _scrub_error(str(exc)).translate(_CONTROL_TRANS)
    msg = _LOG_SECRET_RE.sub(lambda m: f"{m.group(1) or m.group(2)}***", msg)
    return f"{type(exc).__name__}: {msg}" if msg else type(exc).__name__


def _scrub_error(text: str) -> str:
    cleaned = redact_text_secrets(text)
    try:
        from agent.redact import redact_sensitive_text
    except ImportError:
        return cleaned
    try:
        return str(redact_sensitive_text(cleaned, force=True, redact_url_credentials=True))
    except TypeError:
        try:
            return str(redact_sensitive_text(cleaned))
        except Exception as exc:  # noqa: BLE001 — optional Hermes redactor must never break error return
            logger.debug("agent.redact.redact_sensitive_text failed: %s", type(exc).__name__)
            return cleaned
    except Exception as exc:  # noqa: BLE001 — optional Hermes redactor must never break error return
        logger.debug("agent.redact.redact_sensitive_text failed: %s", type(exc).__name__)
        return cleaned


def _error_dict(
    url: str,
    error: str,
    *,
    source_url: str | None = None,
    title: str = "",
    status_code: int | None = None,
) -> dict[str, Any]:
    safe_final = _safe_display_url(url)
    safe_source = _safe_display_url(source_url) if source_url is not None else safe_final
    return {
        "url": safe_final,
        "title": title,
        "content": "",
        "raw_content": "",
        "metadata": {
            "sourceURL": safe_source,
            "finalURL": safe_final,
            "title": title,
            "statusCode": status_code,
        },
        "error": _scrub_error(error),
    }


def _map_format_to_mode(raw_format: Any) -> ExtractMode | None:
    if not isinstance(raw_format, str):
        return None
    return _FORMAT_TO_MODE.get(raw_format.strip().lower())


def _compute_env_key(env: Mapping[str, str]) -> tuple[tuple[str, str], ...]:
    return tuple((key, env[key]) for key in _ENV_FINGERPRINT_KEYS if key in env)


def _load_unscoped_secret_error() -> type[BaseException] | None:
    try:
        from agent.secret_scope import UnscopedSecretError
    except ImportError:
        return None
    return UnscopedSecretError


def _is_unscoped_secret_error(exc: BaseException) -> bool:
    unscoped_cls = _load_unscoped_secret_error()
    return unscoped_cls is not None and isinstance(exc, unscoped_cls)


def _secret_scope_state() -> tuple[bool, bool]:
    try:
        from agent.secret_scope import current_secret_scope, is_multiplex_active
    except ImportError:
        return False, False
    except Exception as exc:  # noqa: BLE001 — match upstream get_provider_env scope probe
        logger.debug("agent.secret_scope probe failed: %s", type(exc).__name__)
        return False, False
    try:
        return current_secret_scope() is not None, bool(is_multiplex_active())
    except Exception as exc:  # noqa: BLE001 — match upstream get_provider_env scope probe
        logger.debug("agent.secret_scope state lookup failed: %s", type(exc).__name__)
        return False, False


def _read_hermes_env_overlay(base_env: Mapping[str, str]) -> dict[str, str]:
    merged = dict(base_env)
    # Remove all plugin env keys first so a scoped miss/error never falls back to launch os.environ.
    for env_key in _HERMES_ENV_KEYS:
        merged.pop(env_key, None)

    get_provider_env: Callable[[str], Any] | None = None
    if base_env is os.environ:
        try:
            from agent.web_search_provider import get_provider_env as _get_provider_env

            get_provider_env = _get_provider_env
        except ImportError:
            get_provider_env = None

    if get_provider_env is not None:
        for env_key in _HERMES_ENV_KEYS:
            value = get_provider_env(env_key)
            if isinstance(value, str) and value.strip():
                merged[env_key] = value.strip()
        return merged

    unscoped_cls = _load_unscoped_secret_error()
    get_env_value: Callable[[str], Any] | None = None
    try:
        from hermes_cli.config import get_env_value as _get_env_value

        get_env_value = _get_env_value
    except ImportError:
        get_env_value = None

    for env_key in _HERMES_ENV_KEYS:
        val: Any = None
        if get_env_value is not None:
            try:
                val = get_env_value(env_key)
            except Exception as exc:
                if unscoped_cls is not None and isinstance(exc, unscoped_cls):
                    raise
                logger.debug("Skipping Hermes env lookup for %s: %s", env_key, type(exc).__name__)
                val = None
        scope_bound, multiplex_active = _secret_scope_state()
        if val is None and multiplex_active and not scope_bound and unscoped_cls is not None:
            raise unscoped_cls(
                env_key,
                f"get_provider_env({env_key!r}) called with no active profile scope",
            )
        if val is None and not scope_bound:
            val = base_env.get(env_key, "")
        if isinstance(val, str) and val.strip():
            merged[env_key] = val.strip()
    return merged


def _read_plugin_settings(ctx: Any) -> dict[str, Any]:
    if ctx is None:
        return {}
    settings: dict[str, Any] = {}
    raw_plugin_config = getattr(ctx, "plugin_config", None)
    if isinstance(raw_plugin_config, Mapping) and raw_plugin_config:
        settings.update(raw_plugin_config)

    get_config = getattr(ctx, "get_config", None)
    if callable(get_config):
        for key in _SCHEMA_KEYS:
            existing = settings.get(key)
            if key in settings and existing is not None and not (
                key in _EMPTY_SKIP_KEYS and isinstance(existing, str) and not existing.strip()
            ):
                continue
            try:
                value = get_config(key, None)
            except Exception as exc:  # noqa: BLE001 — unreadable plugin config must not crash probe
                logger.debug("Skipping plugin config lookup for %s: %s", key, type(exc).__name__)
                continue
            if value is not None:
                settings[key] = value
    return settings


def _is_hermes_paused() -> bool:
    try:
        from agent.estop import check_paused
    except ImportError:
        return False
    try:
        return bool(check_paused(_PROVIDER_NAME, logger))
    except Exception as exc:  # noqa: BLE001 — optional estop probe falls back safely to unpaused
        logger.debug("agent.estop.check_paused failed: %s", type(exc).__name__)
        return False


def _import_hermes_is_safe_url() -> Callable[[str], Any] | None:
    try:
        from tools.url_safety import is_safe_url
    except ImportError:
        return None
    return is_safe_url


def _silence_future_exception(fut: asyncio.Future[Any]) -> None:
    if not fut.cancelled():
        fut.exception()


class _UrlSafetyGate:
    """Lock-protected bounded concurrency gate waking waiters via weak loop/future refs."""

    def __init__(self, max_inflight: int, *, max_waiters: int = _URL_SAFETY_MAX_WAITERS) -> None:
        self._max_inflight = max(1, max_inflight)
        self._max_waiters = max(0, max_waiters)
        self._lock = threading.Lock()
        self._inflight = 0
        self._waiters: list[
            tuple[
                weakref.ReferenceType[asyncio.AbstractEventLoop],
                weakref.ReferenceType[asyncio.Future[None]],
            ]
        ] = []

    def _on_waiter_dead(self, _ref: Any) -> None:
        if self._lock.acquire(blocking=False):
            try:
                self._prune_waiters_locked()
            finally:
                self._lock.release()

    def _prune_waiters_locked(self) -> None:
        if not self._waiters:
            return
        live: list[
            tuple[
                weakref.ReferenceType[asyncio.AbstractEventLoop],
                weakref.ReferenceType[asyncio.Future[None]],
            ]
        ] = []
        for loop_ref, fut_ref in self._waiters:
            w_loop = loop_ref()
            w_fut = fut_ref()
            if w_loop is None or w_fut is None or w_loop.is_closed() or w_fut.done() or w_fut.cancelled():
                continue
            live.append((loop_ref, fut_ref))
        self._waiters = live

    def register_waiter(
        self,
        loop: asyncio.AbstractEventLoop,
        fut: asyncio.Future[None],
    ) -> str:
        """Return ``'acquired'``, ``'queued'``, or ``'full'`` without retaining closed loops."""
        with self._lock:
            self._prune_waiters_locked()
            if self._inflight < self._max_inflight:
                self._inflight += 1
                return "acquired"
            if len(self._waiters) >= self._max_waiters:
                return "full"
            self._waiters.append(
                (weakref.ref(loop, self._on_waiter_dead), weakref.ref(fut, self._on_waiter_dead))
            )
            return "queued"

    def remove_waiter(
        self,
        loop: asyncio.AbstractEventLoop,
        fut: asyncio.Future[None],
    ) -> None:
        del loop
        with self._lock:
            self._prune_waiters_locked()
            if self._waiters:
                self._waiters = [w for w in self._waiters if w[1]() is not fut]

    def release(self) -> None:
        live_waiters: list[tuple[asyncio.AbstractEventLoop, asyncio.Future[None]]] = []
        with self._lock:
            self._inflight = max(0, self._inflight - 1)
            self._prune_waiters_locked()
            for loop_ref, fut_ref in self._waiters:
                w_loop = loop_ref()
                w_fut = fut_ref()
                if w_loop is not None and w_fut is not None and not w_loop.is_closed() and not w_fut.done():
                    live_waiters.append((w_loop, w_fut))
            self._waiters.clear()
        try:
            running_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None
        for w_loop, w_fut in live_waiters:
            if w_loop is running_loop:
                with suppress(RuntimeError):
                    _resolve_future(w_fut)
            elif not w_loop.is_closed():
                with suppress(RuntimeError):
                    w_loop.call_soon_threadsafe(
                        _resolve_future,
                        w_fut,
                        context=contextvars.Context(),
                    )


_URL_SAFETY_GATE = _UrlSafetyGate(_URL_SAFETY_MAX_INFLIGHT)


def _deliver_url_safety_result(
    fut: asyncio.Future[bool],
    ok: bool,
    err: BaseException | None,
) -> None:
    if fut.done() or fut.cancelled():
        return
    if err is not None:
        fut.set_exception(err)
    else:
        fut.set_result(ok)


async def _check_hermes_url_safety(
    url: str,
    *,
    is_cancelled: Callable[[], bool] | None = None,
    timeout_s: float | None = None,
) -> bool | str | None:
    is_safe_url = _import_hermes_is_safe_url()
    if is_safe_url is None:
        return None
    if is_cancelled is not None and is_cancelled():
        return "cancelled"

    effective_timeout_s = _URL_SAFETY_CHECK_TIMEOUT_S if timeout_s is None else timeout_s
    loop = asyncio.get_running_loop()
    deadline = time.monotonic() + max(0.0, effective_timeout_s)
    gate = _URL_SAFETY_GATE

    # Acquire a bounded concurrency slot without touching the loop's default executor.
    while True:
        if is_cancelled is not None and is_cancelled():
            return "cancelled"
        slot_fut: asyncio.Future[None] = loop.create_future()
        reg_status = gate.register_waiter(loop, slot_fut)
        if reg_status == "acquired":
            break
        if reg_status == "full":
            logger.warning("tools.url_safety waiter queue full for %s", _safe_display_url(url))
            return False
        remaining_s = deadline - time.monotonic()
        if remaining_s <= 0:
            gate.remove_waiter(loop, slot_fut)
            logger.warning("Timed out waiting for tools.url_safety slot for %s", _safe_display_url(url))
            return False
        try:
            await _wait_for_future_or_delay(
                loop,
                slot_fut,
                min(_URL_SAFETY_POLL_SLICE_S, remaining_s),
            )
        finally:
            gate.remove_waiter(loop, slot_fut)

    started = False
    try:
        if is_cancelled is not None and is_cancelled():
            return "cancelled"

        result_fut: asyncio.Future[bool] = loop.create_future()

        def _worker() -> None:
            ok = False
            err: BaseException | None = None
            try:
                ok = bool(is_safe_url(url))
            except BaseException as exc:  # noqa: BLE001 — deliver outcome/error to waiter safely
                err = exc
            finally:
                gate.release()
                if not loop.is_closed():
                    with suppress(RuntimeError):
                        loop.call_soon_threadsafe(
                            _deliver_url_safety_result,
                            result_fut,
                            ok,
                            err,
                            context=contextvars.Context(),
                        )

        thread = threading.Thread(
            target=_worker,
            name="tls-extract-url-safety",
            daemon=True,
        )
        try:
            thread.start()
            started = True
        except Exception as exc:  # noqa: BLE001 — fail closed without logging raw tracebacks
            logger.warning(
                "Failed to start tools.url_safety check thread for %s: %s",
                _safe_display_url(url),
                _format_redacted_exc(exc),
            )
            return False
    finally:
        if not started:
            gate.release()

    try:
        while True:
            if is_cancelled is not None and is_cancelled():
                result_fut.cancel()
                result_fut.add_done_callback(_silence_future_exception)
                return "cancelled"
            if result_fut.done():
                try:
                    return bool(result_fut.result())
                except Exception as exc:  # noqa: BLE001 — fail closed and redact third-party exception
                    logger.warning(
                        "tools.url_safety.is_safe_url failed for %s: %s",
                        _safe_display_url(url),
                        _format_redacted_exc(exc),
                    )
                    return False
            remaining_s = deadline - time.monotonic()
            if remaining_s <= 0:
                result_fut.cancel()
                result_fut.add_done_callback(_silence_future_exception)
                logger.warning("tools.url_safety.is_safe_url timed out for %s", _safe_display_url(url))
                return False
            await _wait_for_future_or_delay(
                loop,
                result_fut,
                min(_URL_SAFETY_POLL_SLICE_S, remaining_s),
            )
    except BaseException:
        result_fut.cancel()
        result_fut.add_done_callback(_silence_future_exception)
        raise


async def _safe_aclose(extractor: Any) -> bool:
    try:
        aclose = getattr(extractor, "aclose", None)
        if callable(aclose):
            result = aclose()
            if inspect.isawaitable(result):
                await result
            return True
        close = getattr(extractor, "close", None)
        if callable(close):
            close()
        return True
    except Exception as exc:  # noqa: BLE001 — best-effort cleanup with redacted log
        logger.debug("Failed to close tls-extract extractor: %s", _format_redacted_exc(exc))
        return False


def _has_pending_extractor_cleanup(extractor: Any) -> bool:
    checker = getattr(extractor, "has_pending_cleanup", None)
    if not callable(checker):
        return False
    try:
        return bool(checker())
    except Exception as exc:  # noqa: BLE001 — fail safe with redacted log
        logger.debug("Failed to inspect pending extractor cleanup: %s", _format_redacted_exc(exc))
        return True


_WATCHER_DELAY_S = 60.0
_PENDING_FOREIGN_CLEANUP_LOCK = threading.RLock()
_PENDING_FOREIGN_CLEANUP: dict[int, Any] = {}
_LOOP_WATCHDOGS: dict[int, weakref.ReferenceType[_LoopWatchdog]] = {}
_PENDING_FOREIGN_WATCHERS: dict[int, dict[int, weakref.ReferenceType[_LoopWatchdog]]] = {}


class _LoopWatchdog:
    """Single per-loop weak watchdog for unfinished close tasks and pinned extractors."""

    __slots__ = ("__weakref__", "_armed", "_loop_id", "_loop_ref", "_pinned_ext_ids", "_tasks")

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop_ref: weakref.ReferenceType[asyncio.AbstractEventLoop] = weakref.ref(loop)
        self._loop_id = id(loop)
        self._tasks: dict[asyncio.Task[Any], _PendingClose | None] = {}
        self._pinned_ext_ids: set[int] = set()
        self._armed = False

    def discard_task(self, task: asyncio.Task[Any]) -> None:
        with _PENDING_FOREIGN_CLEANUP_LOCK:
            self._tasks.pop(task, None)

    def discard_ext(self, ext_id: int) -> None:
        with _PENDING_FOREIGN_CLEANUP_LOCK:
            self._pinned_ext_ids.discard(ext_id)

    def __call__(self) -> None:
        lp = self._loop_ref()
        if lp is None or lp.is_closed():
            with _PENDING_FOREIGN_CLEANUP_LOCK:
                cur_ref = _LOOP_WATCHDOGS.get(self._loop_id)
                if cur_ref is not None and (cur_ref() is None or cur_ref() is self):
                    _LOOP_WATCHDOGS.pop(self._loop_id, None)
                self._tasks.clear()
                self._pinned_ext_ids.clear()
                self._armed = False
            return
        with _PENDING_FOREIGN_CLEANUP_LOCK:
            self._tasks = {t: p for t, p in self._tasks.items() if not t.done()}
            self._pinned_ext_ids = {
                eid for eid in self._pinned_ext_ids if eid in _PENDING_FOREIGN_CLEANUP
            }
            if not self._tasks and not self._pinned_ext_ids:
                cur_ref = _LOOP_WATCHDOGS.get(self._loop_id)
                if cur_ref is not None and (cur_ref() is None or cur_ref() is self):
                    _LOOP_WATCHDOGS.pop(self._loop_id, None)
                self._armed = False
                return
        with suppress(RuntimeError):
            lp.call_later(_WATCHER_DELAY_S, self, context=contextvars.Context())

    def __del__(self) -> None:
        with _PENDING_FOREIGN_CLEANUP_LOCK:
            cur_ref = _LOOP_WATCHDOGS.get(self._loop_id)
            if cur_ref is not None and (cur_ref() is None or cur_ref() is self):
                _LOOP_WATCHDOGS.pop(self._loop_id, None)
            task_entries = list(self._tasks.items())
            ext_ids = list(self._pinned_ext_ids)
            self._tasks.clear()
            self._pinned_ext_ids.clear()
            self._armed = False
        lp = self._loop_ref()
        if lp is not None and lp.is_closed():
            for task, pending in task_entries:
                if pending is not None:
                    _dispose_closed_loop_pending(pending, fallback_task=task)
                elif not task.done():
                    _dispose_closed_loop_task(task)
            for ext_id in ext_ids:
                with suppress(Exception):
                    _prune_pinned_extractor(ext_id)


def _on_loop_watchdog_dead(loop_id: int, ref: weakref.ReferenceType[_LoopWatchdog]) -> None:
    if _PENDING_FOREIGN_CLEANUP_LOCK.acquire(blocking=False):
        try:
            if _LOOP_WATCHDOGS.get(loop_id) is ref:
                _LOOP_WATCHDOGS.pop(loop_id, None)
        finally:
            _PENDING_FOREIGN_CLEANUP_LOCK.release()


def _register_loop_watchdog(
    loop: asyncio.AbstractEventLoop,
    *,
    task: asyncio.Task[Any] | None = None,
    pending: _PendingClose | None = None,
    ext_id: int | None = None,
) -> weakref.ReferenceType[_LoopWatchdog] | None:
    if loop.is_closed():
        return None
    loop_id = id(loop)
    needs_arm = False
    with _PENDING_FOREIGN_CLEANUP_LOCK:
        dead_lids = [k for k, r in _LOOP_WATCHDOGS.items() if r() is None]
        for k in dead_lids:
            _LOOP_WATCHDOGS.pop(k, None)
        existing_ref = _LOOP_WATCHDOGS.get(loop_id)
        existing = existing_ref() if existing_ref is not None else None
        if existing is not None and existing._loop_ref() is loop and existing._armed:
            if task is not None and not task.done():
                existing._tasks[task] = pending
            if ext_id is not None:
                existing._pinned_ext_ids.add(ext_id)
            return existing_ref
        watcher = _LoopWatchdog(loop)
        if task is not None and not task.done():
            watcher._tasks[task] = pending
        if ext_id is not None:
            watcher._pinned_ext_ids.add(ext_id)
        if not watcher._tasks and not watcher._pinned_ext_ids:
            return None
        watcher._armed = True
        watcher_ref = weakref.ref(
            watcher,
            lambda ref, _lid=loop_id: _on_loop_watchdog_dead(_lid, ref),
        )
        _LOOP_WATCHDOGS[loop_id] = watcher_ref
        needs_arm = True

    if needs_arm:
        try:
            running_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None
        armed = False
        try:
            if loop is running_loop:
                loop.call_later(_WATCHER_DELAY_S, watcher, context=contextvars.Context())
            else:
                loop.call_soon_threadsafe(watcher, context=contextvars.Context())
            armed = True
        except RuntimeError:
            with _PENDING_FOREIGN_CLEANUP_LOCK:
                watcher._armed = False
                watcher._tasks.clear()
                watcher._pinned_ext_ids.clear()
                cur_ref = _LOOP_WATCHDOGS.get(loop_id)
                if cur_ref is not None and (cur_ref() is None or cur_ref() is watcher):
                    _LOOP_WATCHDOGS.pop(loop_id, None)
            return None
        finally:
            if not armed:
                with _PENDING_FOREIGN_CLEANUP_LOCK:
                    watcher._armed = False
            del watcher
    return watcher_ref


def _unpin_foreign_cleanup(ext_id: int) -> None:
    with _PENDING_FOREIGN_CLEANUP_LOCK:
        _PENDING_FOREIGN_CLEANUP.pop(ext_id, None)
        watcher_map = _PENDING_FOREIGN_WATCHERS.pop(ext_id, None)
    if watcher_map:
        for ref in watcher_map.values():
            watcher = ref()
            if watcher is not None:
                watcher.discard_ext(ext_id)


def _prune_pinned_extractor(ext_id: int) -> None:
    with _PENDING_FOREIGN_CLEANUP_LOCK:
        ext = _PENDING_FOREIGN_CLEANUP.get(ext_id)
    if ext is not None and not _has_pending_extractor_cleanup(ext):
        _unpin_foreign_cleanup(ext_id)


def _attach_pinned_loop_watchers(ext: Any, ext_id: int) -> None:
    loops_fn = getattr(ext, "active_cleanup_loops", None)
    if not callable(loops_fn):
        return
    try:
        loops = list(loops_fn())
    except Exception as exc:  # noqa: BLE001 — avoid leaking raw third-party traceback
        logger.debug("Failed to list active cleanup loops: %s", _format_redacted_exc(exc))
        return
    if not loops:
        return

    for lp in loops:
        if lp.is_closed():
            continue
        with _PENDING_FOREIGN_CLEANUP_LOCK:
            if ext_id not in _PENDING_FOREIGN_CLEANUP:
                return
        w_ref = _register_loop_watchdog(lp, ext_id=ext_id)
        if w_ref is None:
            continue
        lp_id = id(lp)
        with _PENDING_FOREIGN_CLEANUP_LOCK:
            if ext_id not in _PENDING_FOREIGN_CLEANUP:
                w = w_ref()
                if w is not None:
                    w._pinned_ext_ids.discard(ext_id)
                return
            watcher_map = _PENDING_FOREIGN_WATCHERS.get(ext_id)
            if watcher_map is not None:
                dead_keys = [k for k, r in watcher_map.items() if r() is None]
                for k in dead_keys:
                    watcher_map.pop(k, None)
            else:
                watcher_map = {}
                _PENDING_FOREIGN_WATCHERS[ext_id] = watcher_map
            watcher_map[lp_id] = w_ref


def _prune_global_pending_foreign_cleanup() -> None:
    with _PENDING_FOREIGN_CLEANUP_LOCK:
        if not _PENDING_FOREIGN_CLEANUP:
            return
        candidates = list(_PENDING_FOREIGN_CLEANUP.items())
    settled_ids = [ext_id for ext_id, ext in candidates if not _has_pending_extractor_cleanup(ext)]
    for ext_id in settled_ids:
        _unpin_foreign_cleanup(ext_id)


def _register_detached_cleanup_listener(ext: Any, ext_id: int) -> None:
    add_listener = getattr(ext, "add_cleanup_listener", None)
    if not callable(add_listener):
        return
    target_id = ext_id

    def _on_detached_settled() -> None:
        _unpin_foreign_cleanup(target_id)

    try:
        add_listener(("hermes_provider_foreign_detached", ext_id), _on_detached_settled)
    except Exception as exc:  # noqa: BLE001 — keep global pin even if listener registration fails
        logger.debug("Failed to register detached cleanup listener: %s", type(exc).__name__)


def _pin_detached_extractor(
    ext: Any,
    *,
    exclude_loop: asyncio.AbstractEventLoop | None = None,
) -> None:
    ext_id = id(ext)
    scheduler = getattr(ext, "schedule_deferred_foreign_close", None)
    if callable(scheduler):
        try:
            has_pending = bool(scheduler(exclude_loop=exclude_loop))
        except Exception as exc:  # noqa: BLE001 — fail safe without logging raw traceback
            logger.debug("Failed to schedule detached foreign close: %s", _format_redacted_exc(exc))
            has_pending = True
    else:
        has_pending = _has_pending_extractor_cleanup(ext)
    if has_pending:
        with _PENDING_FOREIGN_CLEANUP_LOCK:
            _PENDING_FOREIGN_CLEANUP[ext_id] = ext
        _register_detached_cleanup_listener(ext, ext_id)
        _attach_pinned_loop_watchers(ext, ext_id)
        if not _has_pending_extractor_cleanup(ext):
            _unpin_foreign_cleanup(ext_id)
    else:
        _unpin_foreign_cleanup(ext_id)


def _pop_next_unstarted_detached(pending: _PendingClose) -> tuple[int, Any] | None:
    with _PENDING_FOREIGN_CLEANUP_LOCK:
        if pending.abandoned or not pending.unstarted:
            return None
        ext_id = next(iter(pending.unstarted))
        ext = pending.unstarted.pop(ext_id)
        pending.in_progress = (ext_id, ext)
        return ext_id, ext


async def _close_one_extractor_with_ref(
    provider_ref: weakref.ReferenceType[TlsExtractProvider],
    pending: _PendingClose,
    ext_id: int,
    ext: Any,
) -> None:
    ok = await _safe_aclose(ext)
    pending_foreign = ok and _has_pending_extractor_cleanup(ext)
    provider = provider_ref()
    if provider is not None:
        if pending_foreign:
            ok = False
        provider._record_close_outcome(pending, ext_id, ext, ok)
        if pending_foreign:
            with provider._lock:
                provider._foreign_cleanup_ids.add(ext_id)
            with _PENDING_FOREIGN_CLEANUP_LOCK:
                _PENDING_FOREIGN_CLEANUP[ext_id] = ext
            provider._register_foreign_cleanup_listener(ext, ext_id)
            _attach_pinned_loop_watchers(ext, ext_id)
            if not _has_pending_extractor_cleanup(ext):
                _unpin_foreign_cleanup(ext_id)
        elif ok:
            with provider._lock:
                provider._foreign_cleanup_ids.discard(ext_id)
            _unpin_foreign_cleanup(ext_id)
        return
    with _PENDING_FOREIGN_CLEANUP_LOCK:
        if pending.in_progress is not None and pending.in_progress[0] == ext_id:
            pending.in_progress = None
        if not ok or pending_foreign:
            pending.failed[ext_id] = ext
            pending.failed_ids.add(ext_id)
    if pending_foreign:
        with _PENDING_FOREIGN_CLEANUP_LOCK:
            _PENDING_FOREIGN_CLEANUP[ext_id] = ext
        _register_detached_cleanup_listener(ext, ext_id)
        _attach_pinned_loop_watchers(ext, ext_id)
        if not _has_pending_extractor_cleanup(ext):
            _unpin_foreign_cleanup(ext_id)
    elif ok:
        _unpin_foreign_cleanup(ext_id)


def _finalize_detached_pending(pending: _PendingClose) -> None:
    with _PENDING_FOREIGN_CLEANUP_LOCK:
        to_pin: list[Any] = list(pending.unstarted.values())
        pending.unstarted.clear()
        if pending.in_progress is not None:
            to_pin.append(pending.in_progress[1])
            pending.in_progress = None
        if pending.failed:
            to_pin.extend(pending.failed.values())
            pending.failed.clear()
        pending.done_event.set()
        pending.task = None
        waiters = list(pending.cross_loop_waiters)
        pending.cross_loop_waiters.clear()
    for ext in to_pin:
        _pin_detached_extractor(ext, exclude_loop=pending.loop)
    _prune_global_pending_foreign_cleanup()

    try:
        running_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
    except RuntimeError:
        running_loop = None

    fut = pending.done_future
    owner_loop = pending.loop
    if fut is not None:
        if owner_loop is None or owner_loop is running_loop:
            with suppress(RuntimeError):
                _resolve_future(fut)
        elif not owner_loop.is_closed():
            with suppress(RuntimeError):
                owner_loop.call_soon_threadsafe(
                    _resolve_future,
                    fut,
                    context=contextvars.Context(),
                )

    for w_loop, w_fut in waiters:
        if w_loop is running_loop:
            with suppress(RuntimeError):
                _resolve_future(w_fut)
        elif not w_loop.is_closed():
            with suppress(RuntimeError):
                w_loop.call_soon_threadsafe(
                    _resolve_future,
                    w_fut,
                    context=contextvars.Context(),
                )


atexit.register(_prune_global_pending_foreign_cleanup)


def _resolve_future(fut: asyncio.Future[None]) -> None:
    if not fut.done() and not fut.cancelled():
        fut.set_result(None)


async def _wait_for_future_or_delay(
    loop: asyncio.AbstractEventLoop,
    fut: asyncio.Future[None],
    delay_s: float,
) -> None:
    """Wait until *fut* resolves or *delay_s* elapses using only loop callbacks (zero threads)."""
    if fut.done() or delay_s <= 0:
        return
    waiter = loop.create_future()

    def _on_fut_done(_f: asyncio.Future[Any]) -> None:
        if not waiter.done():
            waiter.set_result(None)

    def _on_timeout() -> None:
        if not waiter.done():
            waiter.set_result(None)

    fut.add_done_callback(_on_fut_done)
    timer = loop.call_later(delay_s, _on_timeout, context=contextvars.Context())
    try:
        await waiter
    finally:
        timer.cancel()
        fut.remove_done_callback(_on_fut_done)


def _dispose_closed_loop_task(task: asyncio.Task[Any]) -> None:
    with suppress(Exception):
        task._log_destroy_pending = False
    if not task.done():
        coro = task.get_coro()
        if (
            inspect.iscoroutine(coro)
            and getattr(coro, "cr_frame", None) is not None
            and not getattr(coro, "cr_running", False)
        ):
            get_ctx = getattr(task, "get_context", None)
            task_ctx = get_ctx() if callable(get_ctx) else getattr(task, "_context", None)
            if task_ctx is not None:
                with suppress(Exception):
                    task_ctx.run(coro.close)
            else:
                with suppress(Exception):
                    coro.close()


class _AbandonedTaskCleaner:
    """Cancel an abandoned task if its owner loop resumes; dispose cleanly if closed first."""

    __slots__ = ("loop", "ran", "task")

    def __init__(self, loop: asyncio.AbstractEventLoop, task: asyncio.Task[Any]) -> None:
        self.loop: asyncio.AbstractEventLoop | None = loop
        self.task: asyncio.Task[Any] | None = task
        self.ran = False

    def __call__(self) -> None:
        self.ran = True
        task = self.task
        self.task = None
        self.loop = None
        if task is not None and not task.done():
            task.cancel()

    def __del__(self) -> None:
        if (
            not self.ran
            and self.task is not None
            and self.loop is not None
            and not self.task.done()
            and self.loop.is_closed()
        ):
            _dispose_closed_loop_task(self.task)


def _schedule_abandoned_task_cleanup(
    owner_loop: asyncio.AbstractEventLoop,
    task: asyncio.Task[Any],
) -> None:
    with suppress(Exception):
        task._log_destroy_pending = False
    if owner_loop.is_closed():
        _dispose_closed_loop_task(task)
        return
    try:
        owner_loop.call_soon_threadsafe(
            _AbandonedTaskCleaner(owner_loop, task),
            context=contextvars.Context(),
        )
    except RuntimeError:
        _dispose_closed_loop_task(task)


@dataclass(eq=False)
class _PendingClose:
    """Tracked close operation with identity-keyed ownership across loops and cancellations."""

    loop: asyncio.AbstractEventLoop | None
    done_future: asyncio.Future[None] | None
    unstarted: dict[int, Any] = field(default_factory=dict)
    in_progress: tuple[int, Any] | None = None
    failed: dict[int, Any] = field(default_factory=dict)
    failed_ids: set[int] = field(default_factory=set)
    abandoned: bool = False
    disposing: bool = False
    task_created: bool = False
    cross_loop_waiters: list[tuple[asyncio.AbstractEventLoop, asyncio.Future[None]]] = field(
        default_factory=list
    )
    done_event: threading.Event = field(default_factory=threading.Event)
    task: asyncio.Task[None] | None = None
    owner_lock: threading.Lock | None = None
    provider_ref: weakref.ReferenceType[TlsExtractProvider] | None = None


def _dispose_closed_loop_pending(
    pending: _PendingClose,
    fallback_task: asyncio.Task[Any] | None = None,
) -> bool:
    """Exclusively claim and dispose a closed-loop ``_PendingClose`` across all paths."""
    lock = pending.owner_lock if pending.owner_lock is not None else _PENDING_FOREIGN_CLEANUP_LOCK
    with lock:
        if pending.done_event.is_set() or pending.disposing:
            return False
        pending.disposing = True
        pending.abandoned = True
        task = pending.task if pending.task is not None else fallback_task
        pending.task = None
    try:
        if task is not None and not task.done():
            _dispose_closed_loop_task(task)
    finally:
        provider = pending.provider_ref() if pending.provider_ref is not None else None
        if provider is not None:
            provider._requeue_pending(pending, include_in_progress=True, mark_abandoned=True)
            provider._finish_pending_close(pending)
        else:
            _finalize_detached_pending(pending)
    return True


@dataclass(eq=False)
class _ExtractorSlot:
    """Refcounted holder so config/env swaps wait for in-flight extracts before closing."""

    extractor: Any
    config: ExtractConfig
    env_key: tuple[tuple[str, str], ...] = ()
    active_uses: int = 0
    retired: bool = False
    closed: bool = False


def _factory_accepts_env(factory: Callable[..., Any]) -> bool:
    try:
        sig = inspect.signature(factory)
    except (TypeError, ValueError):
        return False
    for name, param in sig.parameters.items():
        if param.kind is inspect.Parameter.VAR_KEYWORD:
            return True
        if name == "env" and param.kind is not inspect.Parameter.POSITIONAL_ONLY:
            return True
    return False


class TlsExtractProvider(_BaseWebSearchProvider):
    """Hermes ``web_extract`` provider backed by ``TlsExtractor``."""

    def __init__(
        self,
        ctx: Any = None,
        *,
        config: ExtractConfig | None = None,
        extractor_factory: Callable[[ExtractConfig], Any] | None = None,
    ) -> None:
        self._ctx = ctx
        self._explicit_config = config
        self._extractor_factory = extractor_factory
        self._lock = threading.Lock()
        self._slot: _ExtractorSlot | None = None
        self._retired_slots: set[_ExtractorSlot] = set()
        self._deferred_close_extractors: list[Any] = []
        self._foreign_cleanup_ids: set[int] = set()
        self._pending_closes: set[_PendingClose] = set()

    @property
    def name(self) -> str:
        return _PROVIDER_NAME

    @property
    def display_name(self) -> str:
        return _DISPLAY_NAME

    def supports_search(self) -> bool:
        return False

    def supports_extract(self) -> bool:
        return True

    def is_keyless_available(self) -> bool:
        return False

    def search(self, query: str, limit: int = 5) -> dict[str, Any]:
        raise NotImplementedError("tls-extract does not support search")

    def get_setup_schema(self) -> dict[str, Any]:
        return {
            "name": self.display_name,
            "badge": "local · zero API keys",
            "tag": (
                "Local TLS/H2/H3 browser-impersonating web_extract backend with "
                "parallel async extraction, SPA rescue, and PDF support."
            ),
            "env_vars": [
                {
                    "key": "HERMES_TLS_EXTRACT_PROFILE",
                    "prompt": "Browser TLS profile (optional, default: chrome)",
                    "url": _DOCS_URL,
                    "optional": True,
                },
                {
                    "key": "HERMES_TLS_EXTRACT_FALLBACK_PROXY",
                    "prompt": "Fallback proxy URL used on soft blocks (optional, e.g. socks5h://host:port)",
                    "url": _DOCS_URL,
                    "optional": True,
                },
            ],
        }

    def _resolve_config_and_env(self) -> tuple[ExtractConfig, dict[str, str]]:
        merged_env = _read_hermes_env_overlay(os.environ)
        if self._explicit_config is not None:
            cfg = (
                replace(self._explicit_config, allow_private_urls=False)
                if self._explicit_config.allow_private_urls
                else self._explicit_config
            )
            return cfg, merged_env
        settings = _read_plugin_settings(self._ctx)
        cfg = load_config(plugin_settings=settings, env=merged_env, force_disable_private=True)
        return cfg, merged_env

    def resolve_config(self) -> ExtractConfig:
        """Resolve and validate ``ExtractConfig`` with private URLs unconditionally disabled."""
        cfg, _ = self._resolve_config_and_env()
        return cfg

    def is_available(self) -> bool:
        """Cheap, no-network check for configured transport and profile readiness; never raises."""
        try:
            if not _has_required_dependencies():
                return False
            cfg, merged_env = self._resolve_config_and_env()
            resolve_profile(cfg.profile, allow_curl_cffi_import=False)
            build_escalation_chain(cfg.profile, cfg.escalation_profiles, allow_curl_cffi_import=False)
            if cfg.transport == "curl_cffi":
                return _has_curl_cffi()
            has_curl_bin = resolve_curl_impersonate_bin(cfg.curl_impersonate_bin, env=merged_env) is not None
            if cfg.transport == "curl_impersonate":
                return has_curl_bin
            return _has_curl_cffi() or has_curl_bin
        except Exception as exc:  # noqa: BLE001 — Hermes contract: is_available() must never raise
            logger.debug("tls-extract is_available() failed: %s", type(exc).__name__)
            return False

    def _build_extractor(self, config: ExtractConfig, env: Mapping[str, str]) -> Any:
        if self._extractor_factory is not None:
            if _factory_accepts_env(self._extractor_factory):
                return self._extractor_factory(config, env=env)
            return self._extractor_factory(config)
        from tls_extract.pipeline import TlsExtractor

        return TlsExtractor(config=config, env=env)

    def _create_pending_close_locked(
        self,
        loop: asyncio.AbstractEventLoop | None,
        extractors: list[Any],
    ) -> _PendingClose:
        pending = _PendingClose(
            loop=loop,
            done_future=loop.create_future() if loop is not None else None,
            unstarted={id(ext): ext for ext in extractors},
            owner_lock=self._lock,
            provider_ref=weakref.ref(self),
        )
        self._pending_closes.add(pending)
        return pending

    def _checkout_slot_sync(
        self,
        config: ExtractConfig,
        env_key: tuple[tuple[str, str], ...],
        merged_env: Mapping[str, str],
        *,
        loop: asyncio.AbstractEventLoop,
    ) -> tuple[_ExtractorSlot, _PendingClose | None]:
        retired_pending: _PendingClose | None = None
        with self._lock:
            current = self._slot
            if (
                current is not None
                and not current.retired
                and not current.closed
                and current.config == config
                and current.env_key == env_key
            ):
                current.active_uses += 1
                return current, None
            new_extractor = self._build_extractor(config, merged_env)
            new_slot = _ExtractorSlot(
                extractor=new_extractor,
                config=config,
                env_key=env_key,
                active_uses=1,
            )
            self._slot = new_slot
            if current is not None:
                current.retired = True
                if current.active_uses == 0 and not current.closed:
                    current.closed = True
                    retired_pending = self._create_pending_close_locked(loop, [current.extractor])
                elif not current.closed:
                    self._retired_slots.add(current)
        return new_slot, retired_pending

    def _append_deferred_locked(self, items: Collection[Any]) -> None:
        if not items:
            return
        existing_ids = {id(ext) for ext in self._deferred_close_extractors}
        for ext in items:
            ext_id = id(ext)
            if ext_id not in existing_ids:
                self._deferred_close_extractors.append(ext)
                existing_ids.add(ext_id)

    def _requeue_pending_locked(
        self,
        pending: _PendingClose,
        *,
        include_in_progress: bool = True,
        mark_abandoned: bool = False,
    ) -> list[Any]:
        to_add: list[Any] = list(pending.unstarted.values())
        pending.unstarted.clear()
        if include_in_progress and pending.in_progress is not None:
            to_add.append(pending.in_progress[1])
            pending.in_progress = None
        if pending.failed:
            to_add.extend(pending.failed.values())
            pending.failed.clear()
        self._append_deferred_locked(to_add)
        if mark_abandoned:
            pending.abandoned = True
        return to_add

    def _pin_unfinished_extractors(
        self,
        extractors: Sequence[Any],
        *,
        exclude_loop: asyncio.AbstractEventLoop | None = None,
    ) -> None:
        for ext in extractors:
            ext_id = id(ext)
            scheduler = getattr(ext, "schedule_deferred_foreign_close", None)
            if callable(scheduler):
                try:
                    has_pending = bool(scheduler(exclude_loop=exclude_loop))
                except Exception as exc:  # noqa: BLE001 — fail safe without logging raw traceback
                    logger.debug(
                        "Failed to schedule deferred foreign close: %s",
                        _format_redacted_exc(exc),
                    )
                    has_pending = True
            else:
                has_pending = _has_pending_extractor_cleanup(ext)
            if has_pending:
                with _PENDING_FOREIGN_CLEANUP_LOCK:
                    _PENDING_FOREIGN_CLEANUP[ext_id] = ext
                self._register_foreign_cleanup_listener(ext, ext_id)
                _attach_pinned_loop_watchers(ext, ext_id)
                if not _has_pending_extractor_cleanup(ext):
                    _unpin_foreign_cleanup(ext_id)
            else:
                _unpin_foreign_cleanup(ext_id)

    def _requeue_pending(
        self,
        pending: _PendingClose,
        *,
        include_in_progress: bool = True,
        mark_abandoned: bool = False,
    ) -> None:
        with self._lock:
            requeued = self._requeue_pending_locked(
                pending,
                include_in_progress=include_in_progress,
                mark_abandoned=mark_abandoned,
            )
            to_pin = [ext for ext in requeued if id(ext) not in self._foreign_cleanup_ids]
        if to_pin:
            self._pin_unfinished_extractors(to_pin, exclude_loop=pending.loop)

    def _pop_next_unstarted(self, pending: _PendingClose) -> tuple[int, Any] | None:
        with self._lock:
            if pending.abandoned or not pending.unstarted:
                return None
            ext_id = next(iter(pending.unstarted))
            ext = pending.unstarted.pop(ext_id)
            pending.in_progress = (ext_id, ext)
            return ext_id, ext

    def _record_close_outcome(
        self,
        pending: _PendingClose,
        ext_id: int,
        ext: Any,
        ok: bool,
    ) -> None:
        with self._lock:
            if pending.in_progress is not None and pending.in_progress[0] == ext_id:
                pending.in_progress = None
            if not ok:
                pending.failed[ext_id] = ext
                pending.failed_ids.add(ext_id)

    def _finish_pending_close(self, pending: _PendingClose) -> None:
        with self._lock:
            pending.done_event.set()
            self._pending_closes.discard(pending)
            pending.task = None
            waiters = list(pending.cross_loop_waiters)
            pending.cross_loop_waiters.clear()
        try:
            running_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None

        fut = pending.done_future
        owner_loop = pending.loop
        if fut is not None:
            if owner_loop is None or owner_loop is running_loop:
                with suppress(RuntimeError):
                    _resolve_future(fut)
            elif not owner_loop.is_closed():
                with suppress(RuntimeError):
                    owner_loop.call_soon_threadsafe(
                        _resolve_future,
                        fut,
                        context=contextvars.Context(),
                    )

        for w_loop, w_fut in waiters:
            if w_loop is running_loop:
                with suppress(RuntimeError):
                    _resolve_future(w_fut)
            elif not w_loop.is_closed():
                with suppress(RuntimeError):
                    w_loop.call_soon_threadsafe(
                        _resolve_future,
                        w_fut,
                        context=contextvars.Context(),
                    )

    def _register_foreign_cleanup_listener(self, ext: Any, ext_id: int) -> None:
        add_listener = getattr(ext, "add_cleanup_listener", None)
        if not callable(add_listener):
            return
        provider_ref = weakref.ref(self)
        target_id = ext_id

        def _on_settled() -> None:
            _unpin_foreign_cleanup(target_id)
            provider = provider_ref()
            if provider is None:
                return
            with provider._lock:
                if target_id not in provider._foreign_cleanup_ids:
                    return
                removed_from_deferred = False
                if provider._deferred_close_extractors:
                    kept = [e for e in provider._deferred_close_extractors if id(e) != target_id]
                    removed_from_deferred = len(kept) != len(provider._deferred_close_extractors)
                    provider._deferred_close_extractors = kept
                in_pending = any(
                    target_id in p.unstarted
                    or target_id in p.failed
                    or (p.in_progress is not None and p.in_progress[0] == target_id)
                    for p in provider._pending_closes
                )
                if removed_from_deferred or not in_pending:
                    provider._foreign_cleanup_ids.discard(target_id)

        try:
            add_listener(("hermes_provider_foreign", id(self), ext_id), _on_settled)
        except Exception as exc:  # noqa: BLE001 — keep deferred ownership even if listener fails
            logger.debug("Failed to register extractor cleanup listener: %s", type(exc).__name__)

    def _prune_settled_foreign_extractors(self) -> None:
        with self._lock:
            if not self._foreign_cleanup_ids or not self._deferred_close_extractors:
                candidates: list[tuple[int, Any]] = []
            else:
                candidates = [
                    (id(ext), ext)
                    for ext in self._deferred_close_extractors
                    if id(ext) in self._foreign_cleanup_ids
                ]
        if candidates:
            settled_ids = {ext_id for ext_id, ext in candidates if not _has_pending_extractor_cleanup(ext)}
            if settled_ids:
                for ext_id in settled_ids:
                    _unpin_foreign_cleanup(ext_id)
                with self._lock:
                    if self._deferred_close_extractors:
                        self._deferred_close_extractors = [
                            ext for ext in self._deferred_close_extractors if id(ext) not in settled_ids
                        ]
                    self._foreign_cleanup_ids.difference_update(settled_ids)
        _prune_global_pending_foreign_cleanup()

    async def _close_one_extractor(self, pending: _PendingClose, ext_id: int, ext: Any) -> None:
        ok = await _safe_aclose(ext)
        pending_foreign = ok and _has_pending_extractor_cleanup(ext)
        if pending_foreign:
            ok = False
        self._record_close_outcome(pending, ext_id, ext, ok)
        if pending_foreign:
            with self._lock:
                self._foreign_cleanup_ids.add(ext_id)
            with _PENDING_FOREIGN_CLEANUP_LOCK:
                _PENDING_FOREIGN_CLEANUP[ext_id] = ext
            self._register_foreign_cleanup_listener(ext, ext_id)
            _attach_pinned_loop_watchers(ext, ext_id)
            if not _has_pending_extractor_cleanup(ext):
                _unpin_foreign_cleanup(ext_id)
        elif ok:
            with self._lock:
                self._foreign_cleanup_ids.discard(ext_id)
            _unpin_foreign_cleanup(ext_id)

    def _launch_close_task(
        self,
        pending: _PendingClose,
        *,
        finalize_on_error: bool = True,
    ) -> None:
        """Start a tracked close task on ``pending.loop`` (called outside ``self._lock``)."""
        loop = pending.loop
        assert loop is not None
        provider_ref = weakref.ref(self)

        async def _runner() -> None:
            try:
                while True:
                    provider = provider_ref()
                    if provider is not None:
                        item = provider._pop_next_unstarted(pending)
                    else:
                        item = _pop_next_unstarted_detached(pending)
                    if item is None:
                        provider = None
                        break
                    ext_id, ext = item
                    provider = None
                    await _close_one_extractor_with_ref(provider_ref, pending, ext_id, ext)
            finally:
                provider = provider_ref()
                if provider is not None:
                    try:
                        provider._requeue_pending(pending, include_in_progress=True)
                        provider._prune_settled_foreign_extractors()
                    finally:
                        provider._finish_pending_close(pending)
                        provider = None
                else:
                    _finalize_detached_pending(pending)

        coro = _runner()
        try:
            task = loop.create_task(coro, name="tls-extract-close")
        except BaseException:
            coro.close()
            if finalize_on_error:
                self._requeue_pending(pending, include_in_progress=True, mark_abandoned=True)
                self._finish_pending_close(pending)
            raise

        pending.task_created = True
        watchdog_ref: weakref.ReferenceType[_LoopWatchdog] | None = None
        try:
            with self._lock:
                if not pending.done_event.is_set() and not pending.abandoned:
                    pending.task = task
            if not task.done():
                watchdog_ref = _register_loop_watchdog(loop, task=task, pending=pending)

            def _on_done(done_task: asyncio.Task[None]) -> None:
                if watchdog_ref is not None:
                    w = watchdog_ref()
                    if w is not None:
                        w.discard_task(done_task)
                provider = provider_ref()
                if provider is not None:
                    provider._requeue_pending(pending, include_in_progress=True)
                    provider._finish_pending_close(pending)
                else:
                    _finalize_detached_pending(pending)
                if not done_task.cancelled():
                    done_task.exception()

            task.add_done_callback(_on_done)
        except BaseException:
            with suppress(Exception):
                task.cancel()
            with suppress(Exception):
                task._log_destroy_pending = False
            has_in_progress = False
            with self._lock:
                requeued = self._requeue_pending_locked(
                    pending,
                    include_in_progress=False,
                    mark_abandoned=True,
                )
                to_pin = [ext for ext in requeued if id(ext) not in self._foreign_cleanup_ids]
                has_in_progress = pending.in_progress is not None
            if to_pin:
                self._pin_unfinished_extractors(to_pin, exclude_loop=loop)
            if not has_in_progress:
                if watchdog_ref is not None:
                    w = watchdog_ref()
                    if w is not None:
                        w.discard_task(task)
                self._finish_pending_close(pending)
                _schedule_abandoned_task_cleanup(loop, task)
            raise

    async def _run_or_launch_close(
        self,
        pending: _PendingClose,
        current_loop: asyncio.AbstractEventLoop,
    ) -> None:
        """Launch a tracked close task, falling back to direct await on task-creation Exception."""
        try:
            self._launch_close_task(pending, finalize_on_error=False)
        except Exception as exc:  # noqa: BLE001 — fall back only when create_task failed pre-start
            if pending.task_created:
                logger.debug(
                    "Close task started before setup error (%s); waiting for it to settle",
                    type(exc).__name__,
                )
                if not pending.done_event.is_set():
                    await self._await_pending_close(pending, current_loop)
                return
            logger.debug(
                "Falling back to direct async close after task creation error: %s",
                type(exc).__name__,
            )
            try:
                while (item := self._pop_next_unstarted(pending)) is not None:
                    ext_id, ext = item
                    await self._close_one_extractor(pending, ext_id, ext)
            finally:
                try:
                    self._requeue_pending(pending, include_in_progress=True)
                    self._prune_settled_foreign_extractors()
                finally:
                    self._finish_pending_close(pending)
            return
        except BaseException:
            if not pending.task_created:
                self._requeue_pending(pending, include_in_progress=True, mark_abandoned=True)
                self._finish_pending_close(pending)
            raise
        await self._await_pending_close(pending, current_loop)

    async def _await_pending_close(
        self,
        pending: _PendingClose,
        current_loop: asyncio.AbstractEventLoop,
    ) -> None:
        if pending.done_event.is_set():
            return
        if pending.loop is current_loop and pending.done_future is not None:
            if not pending.done_future.done():
                await asyncio.shield(pending.done_future)
            return

        waiter_fut = current_loop.create_future()
        with self._lock:
            if pending.done_event.is_set():
                return
            pending.cross_loop_waiters.append((current_loop, waiter_fut))

        deadline = time.monotonic() + _CROSS_LOOP_WAIT_TIMEOUT_S
        stopped_since: float | None = None
        try:
            while not pending.done_event.is_set():
                owner_loop = pending.loop
                if owner_loop is not None and owner_loop.is_closed():
                    if _dispose_closed_loop_pending(pending) or pending.done_event.is_set():
                        return
                    remaining_s = deadline - time.monotonic()
                    if remaining_s <= 0:
                        logger.debug(
                            "Timed out waiting for closed-loop disposal after %.1fs",
                            _CROSS_LOOP_WAIT_TIMEOUT_S,
                        )
                        return
                    await _wait_for_future_or_delay(
                        current_loop,
                        waiter_fut,
                        min(_CROSS_LOOP_POLL_SLICE_S, remaining_s),
                    )
                    continue

                if owner_loop is not None and not owner_loop.is_running():
                    abandon_now = False
                    task_to_cancel: asyncio.Task[Any] | None = None
                    to_pin: list[Any] = []
                    with self._lock:
                        if pending.done_event.is_set():
                            return
                        requeued_here: list[Any] = []
                        if pending.unstarted:
                            requeued_here.extend(pending.unstarted.values())
                            self._append_deferred_locked(list(pending.unstarted.values()))
                            pending.unstarted.clear()
                        if pending.in_progress is None:
                            pending.abandoned = True
                            if pending.failed:
                                requeued_here.extend(pending.failed.values())
                                self._append_deferred_locked(list(pending.failed.values()))
                                pending.failed.clear()
                            task_to_cancel = pending.task
                            abandon_now = True
                        to_pin = [ext for ext in requeued_here if id(ext) not in self._foreign_cleanup_ids]
                    if to_pin:
                        self._pin_unfinished_extractors(to_pin, exclude_loop=owner_loop)
                    if abandon_now:
                        self._finish_pending_close(pending)
                        if task_to_cancel is not None:
                            _schedule_abandoned_task_cleanup(owner_loop, task_to_cancel)
                        return

                    if stopped_since is None:
                        stopped_since = time.monotonic()
                    rem_grace = _STOPPED_LOOP_GRACE_S - (time.monotonic() - stopped_since)
                    if rem_grace <= 0:
                        return
                    await _wait_for_future_or_delay(
                        current_loop,
                        waiter_fut,
                        min(_CROSS_LOOP_POLL_SLICE_S, rem_grace, max(0.0, deadline - time.monotonic())),
                    )
                    continue

                stopped_since = None
                remaining_s = deadline - time.monotonic()
                if remaining_s <= 0:
                    logger.debug(
                        "Timed out waiting for cross-loop close after %.1fs",
                        _CROSS_LOOP_WAIT_TIMEOUT_S,
                    )
                    return
                await _wait_for_future_or_delay(
                    current_loop,
                    waiter_fut,
                    min(_CROSS_LOOP_POLL_SLICE_S, remaining_s),
                )
        finally:
            with self._lock:
                if pending.cross_loop_waiters:
                    pending.cross_loop_waiters = [
                        w for w in pending.cross_loop_waiters if w[1] is not waiter_fut
                    ]

    async def _release_extractor(self, slot: _ExtractorSlot) -> None:
        pending_close: _PendingClose | None = None
        current_loop = asyncio.get_running_loop()
        with self._lock:
            slot.active_uses = max(0, slot.active_uses - 1)
            if slot.retired and slot.active_uses == 0 and not slot.closed:
                slot.closed = True
                self._retired_slots.discard(slot)
                pending_close = self._create_pending_close_locked(current_loop, [slot.extractor])
        if pending_close is not None:
            await self._run_or_launch_close(pending_close, current_loop)

    def _drain_unclosed_extractors_locked(
        self,
        *,
        exclude_ids: Collection[int] = (),
    ) -> list[Any]:
        slots: list[_ExtractorSlot] = []
        if self._slot is not None:
            slots.append(self._slot)
            self._slot = None
        if self._retired_slots:
            slots.extend(self._retired_slots)
            self._retired_slots.clear()
        extractors: list[Any] = []
        seen_ids: set[int] = set()
        if self._deferred_close_extractors:
            kept: list[Any] = []
            for ext in self._deferred_close_extractors:
                ext_id = id(ext)
                if ext_id in exclude_ids:
                    kept.append(ext)
                elif ext_id not in seen_ids:
                    extractors.append(ext)
                    seen_ids.add(ext_id)
            self._deferred_close_extractors = kept
        for slot in slots:
            slot.retired = True
            if not slot.closed:
                ext_id = id(slot.extractor)
                if ext_id in exclude_ids:
                    self._append_deferred_locked([slot.extractor])
                    slot.closed = True
                else:
                    slot.closed = True
                    if ext_id not in seen_ids:
                        extractors.append(slot.extractor)
                        seen_ids.add(ext_id)
        return extractors

    async def aclose(self) -> None:
        """Close managed extractors and wait for all pending/re-queued closes (idempotent)."""
        self._prune_settled_foreign_extractors()
        current_loop = asyncio.get_running_loop()
        failed_in_this_call: set[int] = set()
        waited_pending: set[_PendingClose] = set()

        for _ in range(_MAX_ACLOSE_PASSES):
            new_pending: _PendingClose | None = None
            with self._lock:
                extractors = self._drain_unclosed_extractors_locked(exclude_ids=failed_in_this_call)
                if extractors:
                    new_pending = self._create_pending_close_locked(current_loop, extractors)
                pending_to_wait = [p for p in self._pending_closes if p not in waited_pending]

            if not extractors and not pending_to_wait:
                return

            if new_pending is not None:
                await self._run_or_launch_close(new_pending, current_loop)
                failed_in_this_call.update(new_pending.failed_ids)
                waited_pending.add(new_pending)

            for pending in pending_to_wait:
                if pending is new_pending:
                    continue
                await self._await_pending_close(pending, current_loop)
                failed_in_this_call.update(pending.failed_ids)
                waited_pending.add(pending)

        logger.debug("aclose() stopped after %d passes with remaining pending state", _MAX_ACLOSE_PASSES)

    def close(self) -> None:
        """Close managed extractors synchronously (or schedule a tracked close on a running loop)."""
        self._prune_settled_foreign_extractors()
        running_loop: asyncio.AbstractEventLoop | None
        try:
            running_loop = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None

        if running_loop is None:
            with self._lock:
                extractors = self._drain_unclosed_extractors_locked()
                self._append_deferred_locked(extractors)
                if not self._deferred_close_extractors and not self._pending_closes:
                    return
            coro = self.aclose()
            try:
                asyncio.run(coro)
            except BaseException as exc:
                coro.close()
                logger.debug("Deferred sync close after asyncio.run error: %s", type(exc).__name__)
                if not isinstance(exc, Exception):
                    raise
            return

        # Reclaim permanently closed or stopped-and-unstarted foreign-loop pendings before draining.
        skipped_pending_ids: set[int] = set()
        while True:
            abandoned_task: asyncio.Task[Any] | None = None
            target_pending: _PendingClose | None = None
            target_owner_loop: asyncio.AbstractEventLoop | None = None
            reclaim_closed = False
            to_pin: list[Any] = []
            with self._lock:
                for p in list(self._pending_closes):
                    owner_loop = p.loop
                    if (
                        owner_loop is None
                        or p.disposing
                        or p.done_event.is_set()
                        or id(p) in skipped_pending_ids
                    ):
                        continue
                    if owner_loop.is_closed():
                        target_pending = p
                        target_owner_loop = owner_loop
                        reclaim_closed = True
                        break
                    if (
                        owner_loop is not running_loop
                        and not owner_loop.is_running()
                        and p.in_progress is None
                    ):
                        p.abandoned = True
                        requeued = self._requeue_pending_locked(
                            p,
                            include_in_progress=False,
                            mark_abandoned=True,
                        )
                        to_pin = [ext for ext in requeued if id(ext) not in self._foreign_cleanup_ids]
                        abandoned_task = p.task
                        target_pending = p
                        target_owner_loop = owner_loop
                        break
            if target_pending is None:
                break
            if reclaim_closed:
                if not _dispose_closed_loop_pending(target_pending):
                    skipped_pending_ids.add(id(target_pending))
                continue
            else:
                if to_pin:
                    self._pin_unfinished_extractors(to_pin, exclude_loop=target_owner_loop)
                self._finish_pending_close(target_pending)
                if abandoned_task is not None and target_owner_loop is not None:
                    _schedule_abandoned_task_cleanup(target_owner_loop, abandoned_task)

        with self._lock:
            extractors = self._drain_unclosed_extractors_locked()
            if not extractors:
                return
            to_pin = [ext for ext in extractors if id(ext) not in self._foreign_cleanup_ids]
            pending = self._create_pending_close_locked(running_loop, extractors)

        if to_pin:
            self._pin_unfinished_extractors(to_pin, exclude_loop=running_loop)

        try:
            self._launch_close_task(pending, finalize_on_error=True)
        except Exception as exc:  # noqa: BLE001 — retain extractors so a later aclose()/close() cleans them
            logger.debug(
                "Deferred close after task creation error: %s",
                type(exc).__name__,
            )

    def __del__(self) -> None:
        with suppress(Exception):
            for pending in list(getattr(self, "_pending_closes", ())):
                loop = pending.loop
                if loop is not None and loop.is_closed():
                    _dispose_closed_loop_pending(pending)

    async def extract(self, urls: list[Any], **kwargs: Any) -> list[dict[str, Any]]:
        """Extract content from ``urls`` into Hermes ``web_extract`` result dicts."""
        self._prune_settled_foreign_extractors()
        if not urls:
            return []

        raw_cancel = kwargs.get("is_cancelled")
        cancel_cb = raw_cancel if callable(raw_cancel) else None

        def _external_cancelled() -> bool:
            if cancel_cb is None:
                return False
            try:
                return bool(cancel_cb())
            except Exception as exc:  # noqa: BLE001 — isolate broken caller cancellation predicate
                logger.debug("is_cancelled callback failed: %s", type(exc).__name__)
                return False

        def _is_cancelled() -> bool:
            return _external_cancelled() or _is_hermes_paused()

        fixed: dict[int, dict[str, Any]] = {}
        valid_urls: list[str] = []
        valid_positions: list[int] = []
        for idx, item in enumerate(urls):
            normalized = _extract_item_url(item)
            if normalized is None:
                fixed[idx] = _error_dict("", _INVALID_ITEM_ERROR.format(idx))
                continue
            valid_urls.append(normalized)
            valid_positions.append(idx)

        if not valid_urls:
            return [fixed[i] for i in range(len(urls))]

        if _external_cancelled():
            for pos, req_url in zip(valid_positions, valid_urls, strict=True):
                fixed[pos] = _error_dict(req_url, "Extraction cancelled")
            return [fixed[i] for i in range(len(urls))]

        if _is_hermes_paused():
            for pos, req_url in zip(valid_positions, valid_urls, strict=True):
                fixed[pos] = _error_dict(req_url, "Extraction paused")
            return [fixed[i] for i in range(len(urls))]

        try:
            config, merged_env = self._resolve_config_and_env()
        except ValueError as exc:
            err_text = _scrub_error(str(exc))
            for pos, req_url in zip(valid_positions, valid_urls, strict=True):
                fixed[pos] = _error_dict(req_url, err_text)
            return [fixed[i] for i in range(len(urls))]

        def _scrub_cfg_error(text: str) -> str:
            return _scrub_error(redact_config_text(config, text))

        def _scrub_cfg_value(value: Any) -> Any:
            if isinstance(value, str):
                return _scrub_cfg_error(value)
            if isinstance(value, dict):
                return {k: _scrub_cfg_value(v) for k, v in value.items()}
            if isinstance(value, list):
                return [_scrub_cfg_value(v) for v in value]
            return value

        mode = _map_format_to_mode(kwargs.get("format"))
        env_key = _compute_env_key(merged_env)
        current_loop = asyncio.get_running_loop()
        try:
            slot, retired_pending = self._checkout_slot_sync(config, env_key, merged_env, loop=current_loop)
        except Exception as exc:
            if _is_unscoped_secret_error(exc):
                raise
            err_text = _scrub_cfg_error(str(exc) or type(exc).__name__)
            for pos, req_url in zip(valid_positions, valid_urls, strict=True):
                fixed[pos] = _error_dict(req_url, err_text)
            return [fixed[i] for i in range(len(urls))]

        try:
            if retired_pending is not None:
                await self._run_or_launch_close(retired_pending, current_loop)
            results = await slot.extractor.extract_many(valid_urls, mode=mode, is_cancelled=_is_cancelled)
        except Exception as exc:
            if _is_unscoped_secret_error(exc):
                raise
            if _external_cancelled():
                err_text = "Extraction cancelled"
            elif _is_hermes_paused():
                err_text = "Extraction paused"
            elif isinstance(exc, RuntimeError) and "closed" in str(exc).lower():
                err_text = "Extraction cancelled"
            else:
                err_text = _scrub_cfg_error(str(exc) or type(exc).__name__)
            for pos, req_url in zip(valid_positions, valid_urls, strict=True):
                fixed[pos] = _error_dict(req_url, err_text)
            return [fixed[i] for i in range(len(urls))]
        finally:
            await self._release_extractor(slot)

        for idx, (pos, req_url) in enumerate(zip(valid_positions, valid_urls, strict=True)):
            if idx >= len(results):
                fixed[pos] = _error_dict(req_url, _NO_RESULT_ERROR)
                continue

            item_result = results[idx]
            payload = item_result.to_hermes_dict()
            err = payload.get("error")
            if err is not None:
                err_str = str(err)
                if err_str == "Extraction cancelled" and not _external_cancelled() and _is_hermes_paused():
                    err_str = "Extraction paused"
                payload["error"] = _scrub_cfg_error(err_str)
                if isinstance(payload.get("metadata"), dict):
                    payload["metadata"] = _scrub_cfg_value(payload["metadata"])
                fixed[pos] = payload
                continue

            meta = payload.get("metadata")
            source_url = (
                str(meta.get("sourceURL"))
                if isinstance(meta, dict) and meta.get("sourceURL")
                else req_url
            )
            status_code = meta.get("statusCode") if isinstance(meta, dict) else None
            final_url = str(payload.get("url") or req_url)

            if _import_hermes_is_safe_url() is not None:
                if _external_cancelled() or _is_hermes_paused():
                    err_text = "Extraction cancelled" if _external_cancelled() else "Extraction paused"
                    fixed[pos] = _error_dict(
                        final_url,
                        err_text,
                        source_url=source_url,
                        title=str(payload.get("title") or ""),
                        status_code=status_code,
                    )
                    continue

                safe_check = await _check_hermes_url_safety(final_url, is_cancelled=_is_cancelled)
                if safe_check == "cancelled" or _is_cancelled():
                    err_text = "Extraction cancelled" if _external_cancelled() else "Extraction paused"
                    fixed[pos] = _error_dict(
                        final_url,
                        err_text,
                        source_url=source_url,
                        title=str(payload.get("title") or ""),
                        status_code=status_code,
                    )
                    continue
                if safe_check is False:
                    fixed[pos] = _error_dict(
                        final_url,
                        _PRIVATE_URL_ERROR,
                        source_url=source_url,
                        title=str(payload.get("title") or ""),
                        status_code=status_code,
                    )
                    continue

            fixed[pos] = payload

        return [fixed[i] for i in range(len(urls))]


__all__ = ["TlsExtractProvider"]
