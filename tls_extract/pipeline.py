"""Async and sync extraction pipeline for hermes-tls-extract."""

from __future__ import annotations

import asyncio
import contextvars
import hashlib
import inspect
import json
import os
import threading
import time
import weakref
from collections import deque
from collections.abc import Callable, Hashable, Mapping, Sequence
from concurrent.futures import Future as ConcurrentFuture
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from dataclasses import dataclass, field, replace
from types import TracebackType
from typing import Any, Self
from urllib.parse import urlsplit

from tls_extract.config import match_domain_rule, resolve_effective_proxy
from tls_extract.extractors import ExtractedDocument
from tls_extract.extractors.charset import decode_bytes
from tls_extract.extractors.html import extract_html
from tls_extract.extractors.pdf import extract_pdf, is_pdf_response
from tls_extract.extractors.structured import (
    detect_structured_kind,
    extract_structured,
    rewrite_fast_path_url,
)
from tls_extract.models import (
    DomainRule,
    ExtractConfig,
    ExtractMetadata,
    ExtractMode,
    ExtractResult,
    FetchResponse,
)
from tls_extract.policy import (
    SENSITIVE_HEADER_NAMES,
    BlockKind,
    ResolverFn,
    classify_response_block,
    format_origin_http_error,
    redact_text_secrets,
    redact_url_credentials,
    resolve_effective_content_type,
    validate_url,
)
from tls_extract.scheduler import (
    _ACTIVE_OWNER_CHAIN,
    _MAX_TRANSITION_YIELDS,
    ConditionalCache,
    FetchScheduler,
    SchedulerCancelledError,
    _await_task_settled,
    _create_tracked_task,
    _has_pending_cancel,
    _is_task_cancelling,
    _materialize_live_tasks,
    _run_isolated_on_untracked_task,
    _task_cancelling_count,
    _wait_done_neutral,
    _WeakLoopMap,
    resolve_active_cancel_check,
    resolve_active_owner_task,
    resolve_active_owner_tasks,
    resolve_direct_owner_refs,
    resolve_direct_owner_task,
)
from tls_extract.transport import (
    AdaptiveTlsTransport,
    ExtractionCancelledError,
    _create_cleanup_future,
    _resolve_verify_arg,
    resolve_effective_transport,
)

_CANCELLED_ERROR = "Extraction cancelled"
_CONTROL_TRANS = {code: None for code in (*range(32), 127)}


@dataclass(frozen=True)
class _ParsedResponse:
    doc: ExtractedDocument
    raw_html: str | None = None
    error: str | None = None
    block_kind: BlockKind = "none"
    block_vendor: str = ""


@dataclass(frozen=True)
class _RequestContext:
    host: str
    rule: DomainRule | None
    effective_mode: ExtractMode
    effective_profile: str
    had_sensitive_headers: bool
    dedup_key: str


def _is_cancelled(callback: Callable[[], bool] | None) -> bool:
    return bool(callback is not None and callback())


def _strip_control_chars(value: str) -> str:
    return value.translate(_CONTROL_TRANS)


def _normalize_header_pairs(
    headers: Mapping[str, str] | Sequence[tuple[str, str]],
) -> list[tuple[str, str]]:
    items = headers.items() if isinstance(headers, Mapping) else headers
    return [(str(k), str(v)) for k, v in items]


def _merge_headers(
    rule_headers: Sequence[tuple[str, str]],
    caller_headers: Sequence[tuple[str, str]],
) -> list[tuple[str, str]]:
    caller_names = {k.strip().lower() for k, _ in caller_headers}
    merged = [(k, v) for k, v in rule_headers if k.strip().lower() not in caller_names]
    merged.extend(caller_headers)
    return merged


def _safe_display_url(url: str, *, reason: str = "") -> str:
    """Return a URL string guaranteed not to expose userinfo credentials."""
    if not isinstance(url, str):
        return "<invalid-url>"
    cleaned = _strip_control_chars(url)
    if reason == "userinfo-not-allowed" or "@" in cleaned:
        if "://" not in cleaned:
            return "<redacted-url>"
        redacted = _strip_control_chars(redact_url_credentials(cleaned))
        try:
            parsed = urlsplit(redacted)
        except ValueError:
            return "<redacted-url>"
        if parsed.username is not None or parsed.password is not None:
            return "<redacted-url>"
        if "@" in parsed.netloc and not parsed.netloc.startswith("***@"):
            return "<redacted-url>"
        return redacted
    return _strip_control_chars(redact_url_credentials(cleaned))


def _cancelled_result(safe_url: str, *, source_url: str | None = None, elapsed_ms: float = 0.0) -> ExtractResult:
    src = source_url if source_url is not None else safe_url
    return ExtractResult(
        url=safe_url,
        error=_CANCELLED_ERROR,
        metadata=ExtractMetadata(
            source_url=src,
            final_url=safe_url,
            elapsed_ms=elapsed_ms,
        ),
    )


def _error_result(
    *,
    source_url: str,
    final_url: str,
    error: str,
    elapsed_ms: float = 0.0,
    resp: FetchResponse | None = None,
) -> ExtractResult:
    safe_error = redact_text_secrets(error)
    if resp is None:
        meta = ExtractMetadata(
            source_url=source_url,
            final_url=final_url,
            elapsed_ms=elapsed_ms,
        )
    else:
        meta = ExtractMetadata(
            source_url=source_url,
            final_url=final_url,
            status_code=resp.status_code,
            content_type=resolve_effective_content_type(
                resp.headers,
                resp.raw_headers,
                content_type=resp.content_type,
            ),
            profile=resp.profile,
            transport=resp.transport,
            http_version=resp.http_version,
            elapsed_ms=elapsed_ms,
            retry_count=resp.retry_count,
            proxy_used=resp.proxy_used,
            from_cache=resp.from_cache,
        )
    return ExtractResult(url=final_url, error=safe_error, metadata=meta)


def _hash_payload(payload: Any) -> str:
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _build_request_context(
    fetch_url: str,
    host: str,
    config: ExtractConfig,
    *,
    mode_override: ExtractMode | None,
    caller_headers: Sequence[tuple[str, str]],
    active_env: Mapping[str, str],
) -> _RequestContext:
    rule = match_domain_rule(host, config)
    rule_headers = rule.headers if rule is not None else ()
    effective_mode: ExtractMode = (
        mode_override
        if mode_override is not None
        else (rule.extract_mode if (rule is not None and rule.extract_mode is not None) else config.extract_mode)
    )
    effective_profile = rule.profile if (rule is not None and rule.profile) else config.profile

    had_sensitive = any(
        name.strip().lower() in SENSITIVE_HEADER_NAMES for name, _ in (*rule_headers, *caller_headers)
    )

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
    proxy_sig = _hash_payload(
        [
            primary_proxy or "",
            fallback_proxy or "",
            config.proxy_mode,
            bool(rule.bypass_proxy) if rule is not None else False,
        ]
    )

    merged_headers = _merge_headers(rule_headers, caller_headers)
    grouped_headers: dict[str, list[str]] = {}
    for name, value in merged_headers:
        lower = name.strip().lower()
        if lower not in SENSITIVE_HEADER_NAMES:
            grouped_headers.setdefault(lower, []).append(value)
    non_sensitive_headers = sorted(grouped_headers.items())
    effective_timeout_s = (
        rule.timeout_s if (rule is not None and rule.timeout_s is not None) else config.total_timeout_s
    )
    effective_verify = _resolve_verify_arg(config, active_env, host)
    effective_transport, effective_curl_bin = resolve_effective_transport(config, active_env)
    vary_sig = _hash_payload(
        {
            "impersonate": bool(rule.impersonate) if rule is not None else True,
            "accept_language": config.accept_language,
            "headers": non_sensitive_headers,
            "verify_tls": config.verify_tls,
            "verify_arg": effective_verify,
            "http3": config.http3,
            "transport": effective_transport,
            "curl_impersonate_bin": effective_curl_bin,
            "escalation_profiles": list(config.escalation_profiles),
            "max_html_bytes": config.max_html_bytes,
            "max_pdf_bytes": config.max_pdf_bytes,
            "enable_pdf": config.enable_pdf,
            "max_redirects": config.max_redirects,
            "allow_private_urls": config.allow_private_urls,
            "total_timeout_s": effective_timeout_s,
            "connect_timeout_s": config.connect_timeout_s,
            "read_timeout_s": config.read_timeout_s,
            "max_retries": config.max_retries,
            "retry_backoff_base_s": config.retry_backoff_base_s,
            "max_retry_after_s": config.max_retry_after_s,
        }
    )

    dedup_key = ConditionalCache.make_key(
        fetch_url,
        profile=effective_profile,
        proxy_key=proxy_sig,
        vary_key=vary_sig,
    )
    return _RequestContext(
        host=host,
        rule=rule,
        effective_mode=effective_mode,
        effective_profile=effective_profile,
        had_sensitive_headers=had_sensitive,
        dedup_key=dedup_key,
    )


def _parse_response_sync(
    resp: FetchResponse,
    effective_mode: ExtractMode,
    config: ExtractConfig,
) -> _ParsedResponse:
    """CPU-bound response decoding and extraction executed inside ThreadPoolExecutor."""
    effective_ct = resolve_effective_content_type(
        resp.headers,
        resp.raw_headers,
        content_type=resp.content_type,
    )
    block = classify_response_block(
        resp.status_code,
        resp.headers,
        resp.body,
        content_type=effective_ct,
        url=resp.final_url or resp.requested_url,
        raw_headers=resp.raw_headers,
    )
    if block.kind == "hard_challenge":
        detail = f"{block.reason} — {block.hint}" if block.hint else block.reason
        error = redact_text_secrets(format_origin_http_error(resp.status_code, detail))
        return _ParsedResponse(
            doc=ExtractedDocument(),
            error=error,
            block_kind=block.kind,
            block_vendor=block.vendor,
        )

    if is_pdf_response(effective_ct, resp.body):
        if not config.enable_pdf:
            return _ParsedResponse(doc=ExtractedDocument(), error="PDF extraction is disabled in config")
        if len(resp.body) > config.max_pdf_bytes:
            return _ParsedResponse(
                doc=ExtractedDocument(),
                error=f"Response body exceeds limit ({len(resp.body)} > {config.max_pdf_bytes} bytes)",
            )
        doc = extract_pdf(resp.body, url=resp.final_url)
        if not doc.content and doc.warning:
            return _ParsedResponse(doc=doc, error=doc.warning)
        return _ParsedResponse(doc=doc)

    kind = detect_structured_kind(effective_ct, resp.body, resp.final_url)
    if kind != "none":
        text, _encoding = decode_bytes(
            resp.body,
            content_type=effective_ct,
            is_html=False,
            is_xml=(kind in ("xml", "feed")),
        )
        doc = extract_structured(
            text,
            kind=kind,
            url=resp.final_url,
            content_type=effective_ct,
        )
        if not doc.content and doc.warning:
            return _ParsedResponse(doc=doc, error=doc.warning)
        return _ParsedResponse(doc=doc)

    html_text, _encoding = decode_bytes(resp.body, content_type=effective_ct, is_html=True)
    if effective_mode == "raw":
        doc = replace(
            extract_html(
                html_text,
                url=resp.final_url,
                mode="full",
                enable_spa_rescue=config.enable_spa_rescue,
            ),
            extraction_method="raw",
        )
    else:
        doc = extract_html(
            html_text,
            url=resp.final_url,
            mode=effective_mode,
            enable_spa_rescue=config.enable_spa_rescue,
        )
    return _ParsedResponse(doc=doc, raw_html=html_text)


@dataclass(frozen=True)
class _ParseOutcome:
    parsed: _ParsedResponse | None = None
    error: str | None = None
    cancelled: bool = False
    resubmit: bool = False
    lease_handed_back: bool = False


@dataclass(frozen=True)
class _ResponseMeta:
    status_code: int
    content_type: str
    profile: str
    transport: str
    http_version: str
    retry_count: int
    proxy_used: bool
    from_cache: bool


@dataclass
class _ActiveFetch:
    task: asyncio.Task[FetchResponse] | None
    cancelling: bool = False


@dataclass
class _ParseSubmission:
    payload: FetchResponse | None
    cancel_event: threading.Event = field(default_factory=threading.Event)
    gate: threading.Event = field(default_factory=threading.Event)
    committed: bool = False


def _run_parse_response_sync(
    submission: _ParseSubmission,
    effective_mode: ExtractMode,
    config: ExtractConfig,
) -> _ParseOutcome:
    """Block until submit commits/aborts, guard cancellation, and return a tagged outcome."""
    # Two-phase submit gate ensures a live worker thread can never parse a rejected submission.
    submission.gate.wait()
    resp = submission.payload
    submission.payload = None
    if not submission.committed or submission.cancel_event.is_set() or resp is None:
        return _ParseOutcome(cancelled=True)
    try:
        return _ParseOutcome(parsed=_parse_response_sync(resp, effective_mode, config))
    except (ExtractionCancelledError, SchedulerCancelledError, asyncio.CancelledError):
        return _ParseOutcome(cancelled=True)
    except Exception as exc:  # noqa: BLE001 — avoid exception/traceback cycles across thread boundary
        # Return only str(exc) so no traceback/frame/response cycle crosses the future boundary.
        return _ParseOutcome(error=str(exc))


def _meta_error_result(
    *,
    source_url: str,
    final_url: str,
    error: str,
    elapsed_ms: float,
    meta: _ResponseMeta,
) -> ExtractResult:
    return ExtractResult(
        url=final_url,
        error=redact_text_secrets(error),
        metadata=ExtractMetadata(
            source_url=source_url,
            final_url=final_url,
            status_code=meta.status_code,
            content_type=meta.content_type,
            profile=meta.profile,
            transport=meta.transport,
            http_version=meta.http_version,
            elapsed_ms=elapsed_ms,
            retry_count=meta.retry_count,
            proxy_used=meta.proxy_used,
            from_cache=meta.from_cache,
        ),
    )


class _ParseWaiter:
    __slots__ = ("__weakref__", "fut", "loop", "notified")

    def __init__(self, loop: asyncio.AbstractEventLoop, fut: asyncio.Future[bool]) -> None:
        self.loop = loop
        self.fut = fut
        self.notified = False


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
    if isinstance(value, dict):
        for key in list(value):
            _dispose_closed_loop_tasks(key)
        return
    if isinstance(value, (set, list, tuple)):
        for item in list(value):
            _dispose_closed_loop_tasks(item)


class TlsExtractor:
    """End-to-end extraction pipeline combining scheduler, transport, and parsers."""

    def __init__(
        self,
        config: ExtractConfig | None = None,
        *,
        transport: AdaptiveTlsTransport | None = None,
        scheduler: FetchScheduler | None = None,
        max_parse_workers: int = 4,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.config = config if config is not None else ExtractConfig()
        self._owns_transport = transport is None
        self.transport = transport if transport is not None else AdaptiveTlsTransport()
        self._owns_scheduler = scheduler is None
        self.scheduler = scheduler if scheduler is not None else FetchScheduler(self.config)
        self._max_parse_workers = max(1, max_parse_workers)
        self._max_admitted = max(1, self.config.max_concurrency)
        self._executor_lock = threading.RLock()
        self._admission_sems: _WeakLoopMap[asyncio.Semaphore] = _WeakLoopMap(self._executor_lock)
        self._holding_admission: _WeakLoopMap[weakref.WeakKeyDictionary[asyncio.Task[Any], int]] = (
            _WeakLoopMap(self._executor_lock)
        )
        self._waiting_admission: _WeakLoopMap[weakref.WeakSet[asyncio.Task[Any]]] = (
            _WeakLoopMap(self._executor_lock)
        )
        self._active_fetches: _WeakLoopMap[dict[asyncio.Task[FetchResponse], _ActiveFetch]] = _WeakLoopMap(
            self._executor_lock
        )
        self._owned_transport_tasks: _WeakLoopMap[set[asyncio.Task[FetchResponse]]] = _WeakLoopMap(
            self._executor_lock
        )
        self._close_tasks: _WeakLoopMap[asyncio.Task[None]] = _WeakLoopMap(self._executor_lock)
        self._other_loop_close_tasks: _WeakLoopMap[set[asyncio.Future[Any]]] = _WeakLoopMap(
            self._executor_lock
        )
        self._deferred_close_queued: _WeakLoopMap[bool] = _WeakLoopMap(self._executor_lock)
        self._cancel_fetches_queued: _WeakLoopMap[bool] = _WeakLoopMap(self._executor_lock)
        self._parse_waiters: deque[_ParseWaiter] = deque()
        self._active_parse_workers = 0
        self._active_shutdown_workers = 0
        self._executor_shutting_down = False
        self._executor_shutdown_waiters: list[tuple[asyncio.AbstractEventLoop, asyncio.Future[None]]] = []
        self._env: dict[str, str] | None = dict(env) if env is not None else None
        self._executor: ThreadPoolExecutor | None = None
        self._retired_executors: list[ThreadPoolExecutor] = []
        self._cleanup_listeners: dict[Hashable, Callable[[], None]] = {}
        self._closed = False

    def add_cleanup_listener(self, key: Hashable, callback: Callable[[], None]) -> None:
        """Register a keyed callback fired once no non-closed loop still has pending cleanup."""
        with self._executor_lock:
            self._cleanup_listeners[key] = callback

    def _notify_cleanup_listeners(self) -> None:
        with self._executor_lock:
            if not self._cleanup_listeners:
                return
            callbacks = list(self._cleanup_listeners.values())
            self._cleanup_listeners.clear()
        for callback in callbacks:
            with suppress(Exception):
                callback()

    def has_pending_cleanup(self) -> bool:
        """Return True iff any non-closed loop still has pooled resources or pending cleanup work."""
        if self._owns_transport:
            active_loops_fn = getattr(self.transport, "active_loops", None)
            if callable(active_loops_fn):
                for _ in range(8):
                    loops = list(active_loops_fn())
                    if not loops:
                        break
                    if any(not lp.is_closed() for lp in loops):
                        return True
                else:
                    return True
        if self._owns_scheduler:
            for _ in range(8):
                loops = list(self.scheduler.active_loops())
                if not loops:
                    break
                if any(not lp.is_closed() for lp in loops):
                    return True
            else:
                return True
        for _ in range(8):
            self._prune_closed_loops(self._active_fetches)
            self._prune_closed_loops(self._owned_transport_tasks)
            self._prune_closed_loops(self._close_tasks)
            self._prune_closed_loops(self._other_loop_close_tasks)
            with self._executor_lock:
                has_live = False
                has_newly_closed = False
                for mapping, check_done in (
                    (self._active_fetches, False),
                    (self._owned_transport_tasks, False),
                    (self._other_loop_close_tasks, True),
                ):
                    for lp, items in mapping.items():
                        if not items:
                            continue
                        if check_done and not any(not t.done() for t in items):
                            continue
                        if lp.is_closed():
                            has_newly_closed = True
                        else:
                            has_live = True
                            break
                    if has_live:
                        break
                if not has_live:
                    for lp, task in self._close_tasks.items():
                        if task is None or task.done():
                            continue
                        if lp.is_closed():
                            has_newly_closed = True
                        else:
                            has_live = True
                            break
            if has_live:
                return True
            if not has_newly_closed:
                return False
        return True

    def active_cleanup_loops(self) -> list[asyncio.AbstractEventLoop]:
        """Return deduplicated non-closed loops holding pooled resources or pending cleanup tasks."""
        loops: list[asyncio.AbstractEventLoop] = []
        seen: set[int] = set()

        def _add(cand: asyncio.AbstractEventLoop) -> None:
            if cand.is_closed():
                return
            ident = id(cand)
            if ident not in seen:
                seen.add(ident)
                loops.append(cand)

        if self._owns_transport:
            active_loops_fn = getattr(self.transport, "active_loops", None)
            if callable(active_loops_fn):
                for cand in active_loops_fn():
                    _add(cand)
        if self._owns_scheduler:
            sched_active_loops_fn = getattr(self.scheduler, "active_loops", None)
            if callable(sched_active_loops_fn):
                for cand in sched_active_loops_fn():
                    _add(cand)
        with self._executor_lock:
            for mapping in (self._active_fetches, self._owned_transport_tasks):
                for lp, items in mapping.items():
                    if items:
                        _add(lp)
            for lp, items in self._other_loop_close_tasks.items():
                if items and any(not t.done() for t in items):
                    _add(lp)
            for lp, task in self._close_tasks.items():
                if task is not None and not task.done():
                    _add(lp)
        return loops

    def _queue_deferred_close(
        self,
        other_loop: asyncio.AbstractEventLoop,
        *,
        via_call_soon: bool = False,
    ) -> bool:
        if other_loop.is_closed():
            return False
        with self._executor_lock:
            self._deferred_close_queued.prune()
            if self._deferred_close_queued.get(other_loop):
                return False
            self._deferred_close_queued[other_loop] = True
        ext_ref = weakref.ref(self)
        loop_ref = weakref.ref(other_loop)
        try:
            if via_call_soon:
                other_loop.call_soon(
                    TlsExtractor._schedule_close,
                    ext_ref,
                    loop_ref,
                    None,
                    context=contextvars.Context(),
                )
            else:
                other_loop.call_soon_threadsafe(
                    TlsExtractor._schedule_close,
                    ext_ref,
                    loop_ref,
                    None,
                    context=contextvars.Context(),
                )
        except RuntimeError:
            with self._executor_lock:
                self._deferred_close_queued.pop(other_loop, None)
            return False
        return True

    def schedule_deferred_foreign_close(
        self,
        *,
        exclude_loop: asyncio.AbstractEventLoop | None = None,
    ) -> bool:
        """Mark closed and queue weakref-only ``_schedule_close`` on non-excluded live loops."""
        with self._executor_lock:
            self._closed = True
        self._cancel_parse_waiters_all_loops()

        candidate_loops: list[asyncio.AbstractEventLoop] = []
        seen_loops: set[int] = set()

        def _add_candidate(cand: asyncio.AbstractEventLoop) -> None:
            ident = id(cand)
            if ident not in seen_loops:
                seen_loops.add(ident)
                candidate_loops.append(cand)

        if self._owns_transport:
            active_loops_fn = getattr(self.transport, "active_loops", None)
            if callable(active_loops_fn):
                for cand in active_loops_fn():
                    _add_candidate(cand)
        with self._executor_lock:
            for stored_loop, fetches in self._active_fetches.items():
                if fetches:
                    _add_candidate(stored_loop)
            for stored_loop, owned in self._owned_transport_tasks.items():
                if owned:
                    _add_candidate(stored_loop)
        if self._owns_scheduler:
            for cand in self.scheduler.active_loops():
                _add_candidate(cand)

        for other_loop in candidate_loops:
            if other_loop is exclude_loop or other_loop.is_closed():
                continue
            self._queue_deferred_close(other_loop)
        return self.has_pending_cleanup()

    def _prune_closed_loops(self, mapping: _WeakLoopMap[Any]) -> None:
        disposed: list[Any] = []
        with self._executor_lock:
            for stored_loop, val in mapping.items():
                if stored_loop.is_closed():
                    mapping.pop(stored_loop, None)
                    disposed.append(val)
        for val in disposed:
            _dispose_closed_loop_tasks(val)

    def _get_admission_sem(self) -> asyncio.Semaphore:
        loop = asyncio.get_running_loop()
        with self._executor_lock:
            self._admission_sems.prune()
            sem = self._admission_sems.get(loop)
            if sem is None:
                sem = asyncio.Semaphore(self._max_admitted)
                self._admission_sems[loop] = sem
            return sem

    def _get_active_fetches_locked(
        self,
        loop: asyncio.AbstractEventLoop,
    ) -> dict[asyncio.Task[FetchResponse], _ActiveFetch]:
        fetches = self._active_fetches.get(loop)
        if fetches is None:
            fetches = {}
            self._active_fetches[loop] = fetches
        return fetches

    def _cleanup_closed_loop_state_locked(self, loop: asyncio.AbstractEventLoop) -> None:
        fetches = self._active_fetches.get(loop)
        if fetches is not None:
            for t, act in list(fetches.items()):
                if t.done():
                    act.task = None
                    fetches.pop(t, None)
            if not fetches:
                self._active_fetches.pop(loop, None)
        owned = self._owned_transport_tasks.get(loop)
        if owned is not None:
            for t in list(owned):
                if t.done():
                    owned.discard(t)
            if not owned:
                self._owned_transport_tasks.pop(loop, None)
        holders = self._holding_admission.get(loop)
        waiters = self._waiting_admission.get(loop)
        has_live_holders = bool(
            holders and any(c > 0 and not t.done() for t, c in list(holders.items()))
        )
        has_live_waiters = bool(waiters and any(not t.done() for t in list(waiters)))
        if (
            not self._active_fetches.get(loop)
            and not self._owned_transport_tasks.get(loop)
            and not has_live_holders
            and not has_live_waiters
        ):
            self._holding_admission.pop(loop, None)
            self._waiting_admission.pop(loop, None)
            self._admission_sems.pop(loop, None)

    def _track_owned_transport_task_locked(
        self,
        loop: asyncio.AbstractEventLoop,
        shared_task: asyncio.Task[FetchResponse],
    ) -> None:
        if shared_task.done():
            return
        owned = self._owned_transport_tasks.get(loop)
        if owned is None:
            owned = set()
            self._owned_transport_tasks[loop] = owned
        owned.add(shared_task)

        def _discard(
            finished: asyncio.Task[FetchResponse],
            *,
            _loop: asyncio.AbstractEventLoop = loop,
            _owned: set[asyncio.Task[FetchResponse]] = owned,
        ) -> None:
            with self._executor_lock:
                _owned.discard(finished)
                if not _owned and self._owned_transport_tasks.get(_loop) is _owned:
                    self._owned_transport_tasks.pop(_loop, None)
                if self._closed:
                    self._cleanup_closed_loop_state_locked(_loop)
            if not finished.cancelled():
                finished.exception()

        shared_task.add_done_callback(_discard)

    @staticmethod
    def _wake_parse_waiter(
        ext_ref: weakref.ReferenceType[TlsExtractor],
        waiter_ref: weakref.ReferenceType[_ParseWaiter],
    ) -> None:
        ext: TlsExtractor | None = None
        waiter: _ParseWaiter | None = None
        try:
            ext = ext_ref()
            waiter = waiter_ref()
            if ext is None:
                return
            with ext._executor_lock:
                if waiter is None:
                    if not ext._closed and ext._active_parse_workers < ext._max_parse_workers:
                        ext._notify_parse_waiters_locked()
                    return
                waiter.notified = False
                if waiter.fut.done():
                    if not ext._closed and ext._active_parse_workers < ext._max_parse_workers:
                        ext._notify_parse_waiters_locked()
                    return
                if ext._closed:
                    with suppress(ValueError):
                        ext._parse_waiters.remove(waiter)
                    waiter.fut.set_result(False)
                    return
                if ext._active_parse_workers < ext._max_parse_workers:
                    with suppress(ValueError):
                        ext._parse_waiters.remove(waiter)
                    waiter.fut.set_result(True)
        finally:
            ext = None
            waiter = None

    @staticmethod
    def _deny_parse_waiter(fut_ref: weakref.ReferenceType[asyncio.Future[bool]]) -> None:
        fut = fut_ref()
        try:
            if fut is not None and not fut.done():
                fut.set_result(False)
        finally:
            fut = None

    def _notify_parse_waiters_locked(self) -> None:
        if self._parse_waiters:
            self._parse_waiters = deque(
                w for w in self._parse_waiters if not w.loop.is_closed() and not w.fut.done()
            )
        if (
            self._closed
            or self._active_parse_workers >= self._max_parse_workers
            or not self._parse_waiters
        ):
            return
        available = self._max_parse_workers - self._active_parse_workers
        per_loop_counts: dict[int, int] = {}
        ext_ref = weakref.ref(self)
        for waiter in list(self._parse_waiters):
            ident = id(waiter.loop)
            count = per_loop_counts.get(ident, 0)
            if count >= available:
                continue
            per_loop_counts[ident] = count + 1
            if waiter.notified:
                continue
            waiter.notified = True
            try:
                waiter.loop.call_soon_threadsafe(
                    TlsExtractor._wake_parse_waiter,
                    ext_ref,
                    weakref.ref(waiter),
                    context=contextvars.Context(),
                )
            except RuntimeError:
                waiter.notified = False

    def _release_parse_slot(self) -> None:
        """Free one worker slot and trigger claim-on-resume wakeups across live loops."""
        with self._executor_lock:
            self._active_parse_workers = max(0, self._active_parse_workers - 1)
            self._notify_parse_waiters_locked()

    def _cancel_parse_waiters_all_loops(self) -> None:
        with self._executor_lock:
            waiters = list(self._parse_waiters)
            self._parse_waiters.clear()
        for waiter in waiters:
            waiter.notified = False
            if waiter.loop.is_closed():
                continue
            with suppress(RuntimeError):
                waiter.loop.call_soon_threadsafe(
                    TlsExtractor._deny_parse_waiter,
                    weakref.ref(waiter.fut),
                    context=contextvars.Context(),
                )

    async def _acquire_parse_slot(self, loop: asyncio.AbstractEventLoop) -> bool:
        """Acquire a cross-loop parse worker slot on resume; returns False if closed."""
        while True:
            with self._executor_lock:
                # Prune closed-loop and done waiters eagerly so closed loops are never retained.
                if self._parse_waiters:
                    self._parse_waiters = deque(
                        w for w in self._parse_waiters if not w.loop.is_closed() and not w.fut.done()
                    )
                if self._closed:
                    return False
                if self._active_parse_workers < self._max_parse_workers:
                    self._active_parse_workers += 1
                    return True
                slot_fut: asyncio.Future[bool] = loop.create_future()
                waiter = _ParseWaiter(loop, slot_fut)
                self._parse_waiters.append(waiter)

            try:
                keep_trying = await slot_fut
            except asyncio.CancelledError:
                with self._executor_lock:
                    with suppress(ValueError):
                        self._parse_waiters.remove(waiter)
                    if not self._closed and self._active_parse_workers < self._max_parse_workers:
                        self._notify_parse_waiters_locked()
                raise
            finally:
                with self._executor_lock, suppress(ValueError):
                    self._parse_waiters.remove(waiter)
            if not keep_trying:
                return False

    def _get_executor(self) -> ThreadPoolExecutor:
        with self._executor_lock:
            if self._closed:
                raise RuntimeError("TlsExtractor is closed")
            if self._executor is None:
                self._executor = ThreadPoolExecutor(
                    max_workers=self._max_parse_workers,
                    thread_name_prefix="tls-extract-parse",
                )
            return self._executor

    async def _wait_owned_transport_tasks(self, *, or_as_blocking: bool = False) -> None:
        """Await shared tasks running this extractor's transport without cancelling them."""
        loop = asyncio.get_running_loop()
        current = asyncio.current_task()
        self_task_refs: list[weakref.ReferenceType[asyncio.Task[Any]]] | None = (
            resolve_direct_owner_refs()
        )
        self_tasks: set[asyncio.Task[Any]] | None = None
        blocked: set[asyncio.Task[Any]] | None = None
        had_pending_cancel = _has_pending_cancel(current)
        pending_cancel: asyncio.CancelledError | None = None
        owned: set[asyncio.Task[FetchResponse]] | None = None
        cur_owned: set[asyncio.Task[FetchResponse]] | None = None
        rem_owned: set[asyncio.Task[FetchResponse]] | None = None
        tasks: list[asyncio.Task[FetchResponse]] | None = None
        task: asyncio.Task[FetchResponse] | None = None
        transition_yields = 0
        try:
            while True:
                self_tasks = _materialize_live_tasks(self_task_refs)
                blocked = self.scheduler.blocked_tasks_on_loop(
                    loop,
                    self_tasks,
                    include_semaphores=True,
                    or_as_blocking=or_as_blocking,
                )
                with self._executor_lock:
                    owned = self._owned_transport_tasks.get(loop)
                    if not owned:
                        self._owned_transport_tasks.pop(loop, None)
                        self_tasks = None
                        blocked = None
                        break
                    tasks = [t for t in list(owned) if t not in blocked]
                    if not tasks:
                        self_tasks = None
                        blocked = None
                        break
                if transition_yields < _MAX_TRANSITION_YIELDS and self.scheduler.has_transitioning_ancestor_on_loop(
                    loop,
                    self_tasks,
                    blocked=blocked,
                    candidate_tasks=tasks,
                    or_as_blocking=or_as_blocking,
                ):
                    transition_yields += 1
                    self_tasks = None
                    blocked = None
                    tasks = None
                    try:
                        await asyncio.sleep(0)
                    except asyncio.CancelledError as exc:
                        if pending_cancel is None:
                            pending_cancel = exc
                    continue
                self_tasks = None
                blocked = None
                for task in tasks:
                    self_tasks = _materialize_live_tasks(self_task_refs)
                    is_blocked = task in self.scheduler.blocked_tasks_on_loop(
                        loop,
                        self_tasks,
                        include_semaphores=True,
                        or_as_blocking=or_as_blocking,
                    )
                    self_tasks = None
                    if is_blocked:
                        continue
                    while not task.done():
                        self_tasks = _materialize_live_tasks(self_task_refs)
                        is_blocked = task in self.scheduler.blocked_tasks_on_loop(
                            loop,
                            self_tasks,
                            include_semaphores=True,
                            or_as_blocking=or_as_blocking,
                        )
                        self_tasks = None
                        if is_blocked:
                            break
                        try:
                            await self.scheduler.await_task_or_blocked(
                                loop,
                                task,
                                self_task_refs,
                                include_semaphores=True,
                                or_as_blocking=or_as_blocking,
                            )
                        except asyncio.CancelledError as exc:
                            if pending_cancel is None:
                                pending_cancel = exc
                    if task.done():
                        if not task.cancelled():
                            task.exception()
                        with self._executor_lock:
                            cur_owned = self._owned_transport_tasks.get(loop)
                            if cur_owned is not None:
                                cur_owned.discard(task)
                                if not cur_owned:
                                    self._owned_transport_tasks.pop(loop, None)
                self_tasks = _materialize_live_tasks(self_task_refs)
                blocked = self.scheduler.blocked_tasks_on_loop(
                    loop,
                    self_tasks,
                    include_semaphores=True,
                    or_as_blocking=or_as_blocking,
                )
                self_tasks = None
                with self._executor_lock:
                    rem_owned = self._owned_transport_tasks.get(loop)
                    if not rem_owned or not (rem_owned - blocked):
                        blocked = None
                        break
                blocked = None
            if pending_cancel is not None:
                raise pending_cancel
            if had_pending_cancel:
                await asyncio.sleep(0)
        finally:
            task = None
            tasks = None
            owned = None
            cur_owned = None
            rem_owned = None
            blocked = None
            self_tasks = None
            self_task_refs = None
            current = None
            pending_cancel = None

    async def _wait_active_fetches(self, *, cancel: bool = False) -> None:
        """Await full settlement of all active HTTP fetches (including bypass_cache/sensitive) on this loop."""
        loop = asyncio.get_running_loop()
        current = asyncio.current_task()
        self_task_refs: list[weakref.ReferenceType[asyncio.Task[Any]]] | None = (
            resolve_direct_owner_refs()
        )
        self_tasks: set[asyncio.Task[Any]] | None = None
        blocked: set[asyncio.Task[Any]] | None = None
        had_pending_cancel = _has_pending_cancel(current)
        pending_cancel: asyncio.CancelledError | None = None
        fetches: dict[asyncio.Task[FetchResponse], _ActiveFetch] | None = None
        cur_fetches: dict[asyncio.Task[FetchResponse], _ActiveFetch] | None = None
        rem_fetches: dict[asyncio.Task[FetchResponse], _ActiveFetch] | None = None
        items: list[tuple[asyncio.Task[FetchResponse], _ActiveFetch]] | None = None
        task: asyncio.Task[FetchResponse] | None = None
        active: _ActiveFetch | None = None
        transition_yields = 0
        try:
            while True:
                self_tasks = _materialize_live_tasks(self_task_refs)
                blocked = self.scheduler.blocked_tasks_on_loop(
                    loop,
                    self_tasks,
                    include_semaphores=not cancel,
                    or_as_blocking=cancel,
                )
                with self._executor_lock:
                    fetches = self._active_fetches.get(loop)
                    if not fetches:
                        self._active_fetches.pop(loop, None)
                        self_tasks = None
                        blocked = None
                        break
                    items = [
                        (task, active)
                        for task, active in list(fetches.items())
                        if task not in blocked
                    ]
                    if not items:
                        self_tasks = None
                        blocked = None
                        break
                if transition_yields < _MAX_TRANSITION_YIELDS and self.scheduler.has_transitioning_ancestor_on_loop(
                    loop,
                    self_tasks,
                    blocked=blocked,
                    candidate_tasks=[t for t, _ in items],
                    or_as_blocking=cancel,
                ):
                    transition_yields += 1
                    self_tasks = None
                    blocked = None
                    items = None
                    try:
                        await asyncio.sleep(0)
                    except asyncio.CancelledError as exc:
                        if pending_cancel is None:
                            pending_cancel = exc
                    continue
                self_tasks = None
                blocked = None
                if cancel:
                    with self._executor_lock:
                        for task, active in items:
                            # Never re-cancel a fetch task that is already unwinding its cleanup finally blocks.
                            if not task.done() and not active.cancelling:
                                active.cancelling = True
                                if not _is_task_cancelling(task):
                                    task.cancel()
                for task, active in items:
                    self_tasks = _materialize_live_tasks(self_task_refs)
                    is_blocked = task in self.scheduler.blocked_tasks_on_loop(
                        loop,
                        self_tasks,
                        include_semaphores=True,
                        ignore_pending_cancel_sem_waits=cancel,
                        or_as_blocking=cancel,
                    )
                    self_tasks = None
                    if is_blocked:
                        continue
                    while not task.done():
                        self_tasks = _materialize_live_tasks(self_task_refs)
                        is_blocked = task in self.scheduler.blocked_tasks_on_loop(
                            loop,
                            self_tasks,
                            include_semaphores=True,
                            ignore_pending_cancel_sem_waits=cancel,
                            or_as_blocking=cancel,
                        )
                        self_tasks = None
                        if is_blocked:
                            break
                        try:
                            await self.scheduler.await_task_or_blocked(
                                loop,
                                task,
                                self_task_refs,
                                include_semaphores=True,
                                ignore_pending_cancel_sem_waits=cancel,
                                or_as_blocking=cancel,
                            )
                        except asyncio.CancelledError as exc:
                            if pending_cancel is None:
                                pending_cancel = exc
                    if task.done():
                        if not task.cancelled():
                            task.exception()
                        active.task = None
                        with self._executor_lock:
                            cur_fetches = self._active_fetches.get(loop)
                            if cur_fetches is not None:
                                cur_fetches.pop(task, None)
                                if not cur_fetches:
                                    self._active_fetches.pop(loop, None)
                self_tasks = _materialize_live_tasks(self_task_refs)
                blocked = self.scheduler.blocked_tasks_on_loop(
                    loop,
                    self_tasks,
                    include_semaphores=True,
                    ignore_pending_cancel_sem_waits=cancel,
                    or_as_blocking=cancel,
                )
                self_tasks = None
                with self._executor_lock:
                    rem_fetches = self._active_fetches.get(loop)
                    if not rem_fetches or not any(t not in blocked for t in rem_fetches):
                        blocked = None
                        break
                blocked = None
            if pending_cancel is not None:
                raise pending_cancel
            if had_pending_cancel:
                await asyncio.sleep(0)
        finally:
            task = None
            active = None
            items = None
            fetches = None
            cur_fetches = None
            rem_fetches = None
            blocked = None
            self_tasks = None
            self_task_refs = None
            current = None
            pending_cancel = None

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    @staticmethod
    def _cancel_active_fetches_cb(
        ext_ref: weakref.ReferenceType[TlsExtractor],
        loop_ref: weakref.ReferenceType[asyncio.AbstractEventLoop],
    ) -> None:
        ext: TlsExtractor | None = None
        stored_loop: asyncio.AbstractEventLoop | None = None
        fetches: dict[asyncio.Task[FetchResponse], _ActiveFetch] | None = None
        items: list[tuple[asyncio.Task[FetchResponse], _ActiveFetch]] | None = None
        task: asyncio.Task[FetchResponse] | None = None
        active: _ActiveFetch | None = None
        try:
            ext = ext_ref()
            stored_loop = loop_ref()
            if ext is None or stored_loop is None or stored_loop.is_closed():
                return
            with ext._executor_lock:
                ext._cancel_fetches_queued.pop(stored_loop, None)
                fetches = ext._active_fetches.get(stored_loop)
                if not fetches:
                    return
                items = list(fetches.items())
                for task, active in items:
                    if not task.done() and not active.cancelling:
                        active.cancelling = True
                        if not _is_task_cancelling(task):
                            task.cancel()
        finally:
            task = None
            active = None
            items = None
            fetches = None
            stored_loop = None
            ext = None

    def _cancel_active_fetches_other_loops(self, *, exclude_loop: asyncio.AbstractEventLoop) -> None:
        target_loops: list[asyncio.AbstractEventLoop] = []
        with self._executor_lock:
            self._cancel_fetches_queued.prune()
            for stored_loop, fetches in self._active_fetches.items():
                if (
                    stored_loop is not exclude_loop
                    and not stored_loop.is_closed()
                    and fetches
                    and not self._cancel_fetches_queued.get(stored_loop)
                ):
                    self._cancel_fetches_queued[stored_loop] = True
                    target_loops.append(stored_loop)
        ext_ref = weakref.ref(self)
        for stored_loop in target_loops:
            try:
                stored_loop.call_soon_threadsafe(
                    TlsExtractor._cancel_active_fetches_cb,
                    ext_ref,
                    weakref.ref(stored_loop),
                    context=contextvars.Context(),
                )
            except RuntimeError:
                with self._executor_lock:
                    self._cancel_fetches_queued.pop(stored_loop, None)

    async def _maybe_close_loop_transport_if_closed(
        self,
        loop: asyncio.AbstractEventLoop,
        *,
        exclude_task: asyncio.Task[Any] | None = None,
    ) -> None:
        with self._executor_lock:
            if not self._closed or not self._owns_transport:
                return
            if any(not t.done() and t is not exclude_task for t in self._active_fetches.get(loop, ())):
                return
            if any(not t.done() and t is not exclude_task for t in self._owned_transport_tasks.get(loop, ())):
                return
        if self._owns_scheduler and self.scheduler.has_active_on_loop(loop):
            return
        await self.transport.aclose()

    @staticmethod
    def _shutdown_executor_worker(
        self_ref: weakref.ReferenceType[TlsExtractor],
        executors: Sequence[ThreadPoolExecutor],
    ) -> None:
        try:
            for executor in executors:
                with suppress(Exception):
                    executor.shutdown(wait=True, cancel_futures=True)
        finally:
            waiters: list[tuple[asyncio.AbstractEventLoop, asyncio.Future[None]]] = []
            owner = self_ref()
            if owner is not None:
                with owner._executor_lock:
                    owner._active_shutdown_workers = max(0, owner._active_shutdown_workers - 1)
                    if owner._active_shutdown_workers == 0:
                        owner._executor_shutting_down = False
                        waiters = list(owner._executor_shutdown_waiters)
                        owner._executor_shutdown_waiters.clear()
                del owner
            del self_ref
            for wloop, wfut in waiters:
                if wloop.is_closed():
                    continue

                def _done_on_loop(_fut: asyncio.Future[None] = wfut) -> None:
                    if not _fut.done():
                        _fut.set_result(None)

                with suppress(RuntimeError):
                    wloop.call_soon_threadsafe(_done_on_loop, context=contextvars.Context())

    async def _aclose_other_loop_transport(
        self,
        *,
        start_gate: asyncio.Future[None] | None = None,
    ) -> None:
        current: asyncio.Task[Any] | None = None
        owner_token: contextvars.Token[tuple[weakref.ReferenceType[asyncio.Task[Any]], ...]] | None = None
        prev_chain: tuple[weakref.ReferenceType[asyncio.Task[Any]], ...] = ()
        try:
            if start_gate is not None:
                await start_gate
                start_gate = None
            current = asyncio.current_task()
            if current is not None and not current.done():
                prev_chain = tuple(
                    ref
                    for ref in _ACTIVE_OWNER_CHAIN.get()
                    if (t := ref()) is not None and not t.done()
                )
                t = None
                owner_token = _ACTIVE_OWNER_CHAIN.set((weakref.ref(current), *prev_chain))
                prev_chain = ()
            try:
                await self._wait_active_fetches(cancel=True)
            finally:
                try:
                    if self._owns_scheduler:
                        await self.scheduler.wait_active(cancel=True)
                finally:
                    await self._wait_owned_transport_tasks(or_as_blocking=True)
                    if self._owns_transport:
                        await self.transport.aclose()
        finally:
            if owner_token is not None:
                _ACTIVE_OWNER_CHAIN.reset(owner_token)
                owner_token = None
            prev_chain = ()
            current = None
            start_gate = None

    @staticmethod
    def _schedule_close(
        ext_ref: weakref.ReferenceType[TlsExtractor] | None,
        loop_ref: weakref.ReferenceType[asyncio.AbstractEventLoop] | None,
        cfut_box: list[ConcurrentFuture[None] | None] | None,
    ) -> None:
        ext: TlsExtractor | None = None
        other_loop: asyncio.AbstractEventLoop | None = None
        cfut: ConcurrentFuture[None] | None = None
        active_loops_fn: Any = None
        coro: Any = None
        task: asyncio.Task[None] | None = None
        try:
            if cfut_box is not None:
                cfut = cfut_box[0]
                cfut_box[0] = None
            ext = ext_ref() if ext_ref is not None else None
            other_loop = loop_ref() if loop_ref is not None else None
            if ext is None or other_loop is None or other_loop.is_closed():
                if cfut is not None and not cfut.done():
                    cfut.set_result(None)
                return
            if cfut_box is None:
                with ext._executor_lock:
                    ext._deferred_close_queued.pop(other_loop, None)
            if not other_loop.is_running() or getattr(other_loop, "_stopping", False):
                # Never cancel cfut: resolve normally so stopping other_loop cannot raise a
                # false CancelledError in aclose(), and re-queue weakrefs so a restart cleans up.
                if cfut is not None and not cfut.done():
                    cfut.set_result(None)
                ext._queue_deferred_close(other_loop, via_call_soon=True)
                return
            with ext._executor_lock:
                if not ext._closed:
                    if cfut is not None and not cfut.done():
                        cfut.set_result(None)
                    return
                if cfut is None:
                    existing_close = ext._other_loop_close_tasks.get(other_loop)
                    if existing_close and any(not t.done() for t in existing_close):
                        return
                has_tracked_work = (
                    bool(ext._active_fetches.get(other_loop))
                    or bool(ext._owned_transport_tasks.get(other_loop))
                )
            active_loops_fn = (
                getattr(ext.transport, "active_loops", None) if ext._owns_transport else None
            )
            has_loop_work = (
                has_tracked_work
                or (ext._owns_scheduler and ext.scheduler.has_active_on_loop(other_loop))
                or (callable(active_loops_fn) and other_loop in active_loops_fn())
            )
            if not has_loop_work:
                if not ext.has_pending_cleanup():
                    ext._notify_cleanup_listeners()
                if cfut is not None and not cfut.done():
                    cfut.set_result(None)
                return
            start_gate: asyncio.Future[None] | None = other_loop.create_future()
            if cfut is not None:
                # Create the coroutine only when other_loop executes this callback,
                # and close it explicitly if create_task() fails.
                coro = ext._aclose_other_loop_transport(start_gate=start_gate)
                try:
                    task = other_loop.create_task(coro)
                except BaseException:
                    if not start_gate.done():
                        start_gate.cancel()
                    coro.close()
                    coro = None
                    start_gate = None
                    raise
            else:
                # Deferred cleanup on a restarted loop bypasses rejecting task factories.
                try:
                    task = _create_cleanup_future(
                        other_loop,
                        lambda _g=start_gate: ext._aclose_other_loop_transport(start_gate=_g),
                    )  # type: ignore[assignment]
                except BaseException:
                    if not start_gate.done():
                        start_gate.cancel()
                    start_gate = None
                    raise

            if task is not None and not task.done():
                with ext._executor_lock:
                    other_tasks = ext._other_loop_close_tasks.get(other_loop)
                    if other_tasks is None:
                        other_tasks = set()
                        ext._other_loop_close_tasks[other_loop] = other_tasks
                    other_tasks.add(task)
                other_tasks = None

            def _relay_done(
                finished: asyncio.Future[Any],
                _fut: ConcurrentFuture[None] | None = cfut,
                _lp_ref: weakref.ReferenceType[asyncio.AbstractEventLoop] | None = loop_ref,
                _ext_ref: weakref.ReferenceType[TlsExtractor] | None = ext_ref,
            ) -> None:
                lp: asyncio.AbstractEventLoop | None = None
                _ext: TlsExtractor | None = None
                _tasks: set[asyncio.Future[Any]] | None = None
                try:
                    _ext = _ext_ref() if _ext_ref is not None else None
                    lp = _lp_ref() if _lp_ref is not None else None
                    if _ext is not None and lp is not None:
                        with _ext._executor_lock:
                            _tasks = _ext._other_loop_close_tasks.get(lp)
                            if _tasks is not None:
                                _tasks.discard(finished)
                                if not _tasks or lp.is_closed():
                                    _ext._other_loop_close_tasks.pop(lp, None)
                    if _fut is None or _fut.done():
                        if not finished.cancelled():
                            exc = finished.exception()
                            if exc is not None and lp is not None and not lp.is_closed():
                                lp.call_exception_handler(
                                    {
                                        "message": "Deferred cross-loop TlsExtractor cleanup failed",
                                        "exception": exc,
                                    }
                                )
                        return
                    if finished.cancelled():
                        _fut.set_result(None)
                    else:
                        exc = finished.exception()
                        if exc is not None:
                            _fut.set_exception(exc)
                        else:
                            _fut.set_result(None)
                finally:
                    if _ext is not None and not _ext.has_pending_cleanup():
                        _ext._notify_cleanup_listeners()
                    _tasks = None
                    _ext = None
                    lp = None
                    _fut = None
                    _lp_ref = None
                    _ext_ref = None

            task.add_done_callback(_relay_done)  # type: ignore[union-attr]
            if not start_gate.done():
                start_gate.set_result(None)
            start_gate = None
        except BaseException as exc:  # noqa: BLE001 — never leave cfut unresolved or leak on restart
            if cfut is not None and not cfut.done():
                cfut.set_exception(exc)
            elif other_loop is not None and not other_loop.is_closed():
                other_loop.call_exception_handler(
                    {
                        "message": "Deferred cross-loop TlsExtractor cleanup failed",
                        "exception": exc,
                    }
                )
        finally:
            ext = None
            other_loop = None
            cfut = None
            coro = None
            task = None
            active_loops_fn = None
            ext_ref = None
            loop_ref = None
            cfut_box = None

    async def _run_aclose(self) -> None:
        loop = asyncio.get_running_loop()
        current: asyncio.Task[Any] | None = asyncio.current_task()
        owner_token: contextvars.Token[tuple[weakref.ReferenceType[asyncio.Task[Any]], ...]] | None = None
        prev_chain: tuple[weakref.ReferenceType[asyncio.Task[Any]], ...] = ()
        if current is not None and not current.done():
            prev_chain = tuple(
                ref
                for ref in _ACTIVE_OWNER_CHAIN.get()
                if (t := ref()) is not None and not t.done()
            )
            t = None
            owner_token = _ACTIVE_OWNER_CHAIN.set((weakref.ref(current), *prev_chain))
            prev_chain = ()
        other_loop_close_error: BaseException | None = None
        active_loops_fn: Any = None
        candidate_loops: list[asyncio.AbstractEventLoop] | None = None
        other_loop: asyncio.AbstractEventLoop | None = None
        cfut: ConcurrentFuture[None] | None = None
        cfut_box: list[ConcurrentFuture[None] | None] | None = None
        wrapped: asyncio.Future[None] | None = None
        cfut_exc: BaseException | None = None
        ext_ref: weakref.ReferenceType[TlsExtractor] | None = None
        loop_ref: weakref.ReferenceType[asyncio.AbstractEventLoop] | None = None
        _wrapped_ref: weakref.ReferenceType[asyncio.Future[None]] | None = None
        _loop_ref: weakref.ReferenceType[asyncio.AbstractEventLoop] | None = None
        _wake_done: Any = None
        wait_fut: asyncio.Future[None] | None = None
        primary_executor: ThreadPoolExecutor | None = None
        executors_to_shutdown: list[ThreadPoolExecutor] | None = None
        retired_batch: list[ThreadPoolExecutor] | None = None
        try:
            try:
                try:
                    self._cancel_parse_waiters_all_loops()
                    if self._owns_scheduler:
                        self.scheduler.cache.close()
                    self._cancel_active_fetches_other_loops(exclude_loop=loop)
                    if self._owns_scheduler:
                        self.scheduler.cancel_active_other_loops(exclude_loop=loop)
                    try:
                        await self._wait_active_fetches(cancel=True)
                    finally:
                        try:
                            if self._owns_scheduler:
                                await self.scheduler.wait_active(cancel=True)
                        finally:
                            # External-scheduler shared tasks running our transport must finish before close.
                            await self._wait_owned_transport_tasks(or_as_blocking=True)
                finally:
                    try:
                        if self._owns_transport:
                            await self.transport.aclose()
                    finally:
                        # Also drain active fetches/tasks (and owned pooled sessions) on any other running loops.
                        active_loops_fn = (
                            getattr(self.transport, "active_loops", None)
                            if self._owns_transport
                            else None
                        )
                        candidate_loops = []
                        seen_loops: set[int] = set()

                        def _add_candidate(cand: asyncio.AbstractEventLoop) -> None:
                            ident = id(cand)
                            if ident not in seen_loops:
                                seen_loops.add(ident)
                                candidate_loops.append(cand)  # type: ignore[union-attr]

                        if callable(active_loops_fn):
                            for cand in active_loops_fn():
                                _add_candidate(cand)
                        with self._executor_lock:
                            for cand, fetches in list(self._active_fetches.items()):
                                if fetches:
                                    _add_candidate(cand)
                            for cand, owned in list(self._owned_transport_tasks.items()):
                                if owned:
                                    _add_candidate(cand)
                        if self._owns_scheduler:
                            for cand in self.scheduler.active_loops():
                                _add_candidate(cand)
                        for other_loop in candidate_loops:
                            if other_loop is loop or other_loop.is_closed():
                                continue
                            ext_ref = weakref.ref(self)
                            loop_ref = weakref.ref(other_loop)
                            if not other_loop.is_running():
                                self._queue_deferred_close(other_loop)
                                ext_ref = None
                                loop_ref = None
                                continue
                            cfut = ConcurrentFuture()
                            cfut_box = [cfut]
                            try:
                                try:
                                    other_loop.call_soon_threadsafe(
                                        TlsExtractor._schedule_close,
                                        ext_ref,
                                        loop_ref,
                                        cfut_box,
                                        context=contextvars.Context(),
                                    )
                                except RuntimeError:
                                    continue
                                wrapped = loop.create_future()
                                _wrapped_ref = weakref.ref(wrapped)
                                _loop_ref = weakref.ref(loop)

                                def _wake_done(
                                    _finished: ConcurrentFuture[None],
                                    _df_ref: weakref.ReferenceType[asyncio.Future[None]] = _wrapped_ref,
                                    _lp_ref: weakref.ReferenceType[asyncio.AbstractEventLoop] = _loop_ref,
                                ) -> None:
                                    lp = _lp_ref()
                                    if lp is None or lp.is_closed():
                                        lp = None
                                        return

                                    def _resolve(_ref: weakref.ReferenceType[asyncio.Future[None]] = _df_ref) -> None:
                                        df = _ref()
                                        if df is not None and not df.done():
                                            df.set_result(None)
                                        df = None

                                    with suppress(RuntimeError):
                                        lp.call_soon_threadsafe(
                                            _resolve,
                                            context=contextvars.Context(),
                                        )
                                    lp = None

                                cfut.add_done_callback(_wake_done)
                                while not cfut.done():
                                    if other_loop.is_closed() or not other_loop.is_running():
                                        if not cfut.done():
                                            cfut.set_result(None)
                                        break
                                    try:
                                        async with asyncio.timeout(0.02):
                                            await _wait_done_neutral(wrapped)
                                    except TimeoutError:
                                        continue
                                if cfut.done() and not cfut.cancelled():
                                    cfut_exc = cfut.exception()
                                    if cfut_exc is not None and other_loop_close_error is None:
                                        other_loop_close_error = cfut_exc
                            finally:
                                if cfut_box is not None and (cfut is None or cfut.done()):
                                    cfut_box[0] = None
                                cfut_box = None
                                cfut_exc = None
                                wrapped = None
                                cfut = None
                                ext_ref = None
                                loop_ref = None
                                _wrapped_ref = None
                                _loop_ref = None
                                _wake_done = None
            finally:
                try:
                    self._cancel_parse_waiters_all_loops()
                    with self._executor_lock:
                        # Preserve still-live skipped fetches/owned tasks so subsequent aclose() drains them.
                        self._cleanup_closed_loop_state_locked(loop)
                    self._prune_closed_loops(self._active_fetches)
                    self._prune_closed_loops(self._owned_transport_tasks)
                    self._prune_closed_loops(self._admission_sems)
                    self._prune_closed_loops(self._holding_admission)
                    self._prune_closed_loops(self._waiting_admission)
                    self._prune_closed_loops(self._other_loop_close_tasks)
                    # Decouple shutdown(wait=True) into a dedicated thread so cancelling one waiter never
                    # aborts shutdown or wakes other loops before the blocked parse worker exits.
                    wait_fut = None
                    primary_executor = None
                    executors_to_shutdown = []
                    retired_batch = []
                    with self._executor_lock:
                        if self._executor is not None:
                            primary_executor = self._executor
                            self._executor = None
                            executors_to_shutdown.append(primary_executor)
                        if self._retired_executors:
                            retired_batch = list(self._retired_executors)
                            self._retired_executors.clear()
                            executors_to_shutdown.extend(retired_batch)
                        if executors_to_shutdown:
                            self._active_shutdown_workers += 1
                            self._executor_shutting_down = True
                            wait_fut = loop.create_future()
                            self._executor_shutdown_waiters.append((loop, wait_fut))
                        elif self._active_shutdown_workers > 0:
                            wait_fut = loop.create_future()
                            self._executor_shutdown_waiters.append((loop, wait_fut))
                    if executors_to_shutdown:
                        try:
                            threading.Thread(
                                target=TlsExtractor._shutdown_executor_worker,
                                args=(weakref.ref(self), tuple(executors_to_shutdown)),
                                daemon=True,
                                name="tls-extract-shutdown",
                            ).start()
                        except BaseException as exc:
                            with self._executor_lock:
                                if primary_executor is not None and self._executor is None:
                                    self._executor = primary_executor
                                if retired_batch:
                                    self._retired_executors[:0] = retired_batch
                                self._active_shutdown_workers = max(0, self._active_shutdown_workers - 1)
                                self._executor_shutting_down = self._active_shutdown_workers > 0
                                if self._active_shutdown_workers == 0:
                                    waiters = list(self._executor_shutdown_waiters)
                                    self._executor_shutdown_waiters.clear()
                                else:
                                    waiters = []
                                    if wait_fut is not None:
                                        with suppress(ValueError):
                                            self._executor_shutdown_waiters.remove((loop, wait_fut))
                            for wloop, wfut in waiters:
                                if wloop.is_closed() or wfut is wait_fut:
                                    continue

                                def _fail_on_loop(
                                    _fut: asyncio.Future[None] = wfut,
                                    _exc: BaseException = exc,
                                ) -> None:
                                    if not _fut.done():
                                        _fut.set_exception(_exc)

                                with suppress(RuntimeError):
                                    wloop.call_soon_threadsafe(
                                        _fail_on_loop,
                                        context=contextvars.Context(),
                                    )
                            raise
                    if wait_fut is not None:
                        try:
                            await wait_fut
                        except asyncio.CancelledError:
                            with self._executor_lock, suppress(ValueError):
                                self._executor_shutdown_waiters.remove((loop, wait_fut))
                            raise
                finally:
                    if self._owns_scheduler:
                        self.scheduler.cache.close()
            if other_loop_close_error is not None:
                raise other_loop_close_error
        finally:
            if owner_token is not None:
                _ACTIVE_OWNER_CHAIN.reset(owner_token)
                owner_token = None
            prev_chain = ()
            current = None
            other_loop_close_error = None
            cfut_exc = None
            wrapped = None
            cfut = None
            cfut_box = None
            ext_ref = None
            loop_ref = None
            _wrapped_ref = None
            _loop_ref = None
            _wake_done = None
            other_loop = None
            candidate_loops = None
            active_loops_fn = None
            wait_fut = None
            primary_executor = None
            executors_to_shutdown = None
            retired_batch = None

    def _is_reentrant_close_caller(
        self,
        loop: asyncio.AbstractEventLoop,
        close_task: asyncio.Task[None] | None,
        caller_tasks: set[asyncio.Task[Any]],
    ) -> bool:
        if close_task is not None and close_task in caller_tasks:
            return True
        with self._executor_lock:
            other_close = self._other_loop_close_tasks.get(loop)
            if other_close and any(t in other_close for t in caller_tasks):
                return True
            active_fetches = self._active_fetches.get(loop)
            if active_fetches and any(t in active_fetches for t in caller_tasks):
                return True
            owned_tasks = self._owned_transport_tasks.get(loop)
            if owned_tasks and any(t in owned_tasks for t in caller_tasks):
                return True
        if self._owns_transport:
            fn = getattr(self.transport, "is_in_active_close_context", None)
            if callable(fn) and fn():
                return True
        return self._owns_scheduler and self.scheduler.has_active_tasks_on_loop(loop, caller_tasks)

    async def aclose(self) -> None:
        """Close owned resources, drain active fetches/parsers, and coalesce concurrent closes."""
        loop = asyncio.get_running_loop()
        current = asyncio.current_task()
        had_pending_cancel = _has_pending_cancel(current)
        first_error: BaseException | None = None
        err_to_raise: BaseException | None = None
        close_task: asyncio.Task[None] | None = None
        close_coro: Any = None
        close_start_gate: asyncio.Future[None] | None = None
        caller_tasks: set[asyncio.Task[Any]] | None = None
        other_close_tasks: set[asyncio.Future[Any]] | None = None
        self_tasks: set[asyncio.Task[Any]] | None = None
        blocked: set[asyncio.Task[Any]] | None = None
        rem_candidates: set[asyncio.Task[Any]] | None = None
        pending_cancel: asyncio.CancelledError | None = None
        transition_yields = 0
        owner_token: contextvars.Token[tuple[weakref.ReferenceType[asyncio.Task[Any]], ...]] | None = None
        try:
            while True:
                caller_tasks = resolve_active_owner_tasks()
                self._prune_closed_loops(self._close_tasks)
                self._prune_closed_loops(self._other_loop_close_tasks)
                with self._executor_lock:
                    self._closed = True
                    close_task = self._close_tasks.get(loop)
                    other_close_tasks = self._other_loop_close_tasks.get(loop)
                    has_other_close = bool(
                        other_close_tasks and any(not t.done() for t in other_close_tasks)
                    )
                other_close_tasks = None
                if (close_task is not None or has_other_close) and self._is_reentrant_close_caller(
                    loop,
                    close_task,
                    caller_tasks,
                ):
                    caller_tasks = None
                    close_task = None
                    if had_pending_cancel:
                        await asyncio.sleep(0)
                    if first_error is not None:
                        err_to_raise = first_error
                        first_error = None
                        raise err_to_raise
                    return
                caller_tasks = None
                close_coro = None
                close_start_gate = None
                if close_task is None:
                    close_start_gate = loop.create_future()

                    async def _gated_run_aclose(
                        _gate: asyncio.Future[None] | None = close_start_gate,
                    ) -> None:
                        try:
                            if _gate is not None:
                                await _gate
                                _gate = None
                            await self._run_aclose()
                        finally:
                            _gate = None

                    close_coro = _gated_run_aclose()
                    try:
                        if current is not None and not current.done():
                            prev_chain = tuple(
                                ref
                                for ref in _ACTIVE_OWNER_CHAIN.get()
                                if (t := ref()) is not None and not t.done()
                            )
                            t = None
                            owner_token = _ACTIVE_OWNER_CHAIN.set(
                                (weakref.ref(current), *prev_chain)
                            )
                            prev_chain = ()
                        close_task = asyncio.create_task(close_coro)
                    except BaseException:
                        if not close_start_gate.done():
                            close_start_gate.cancel()
                        close_start_gate = None
                        close_coro.close()
                        close_coro = None
                        raise
                    finally:
                        if owner_token is not None:
                            _ACTIVE_OWNER_CHAIN.reset(owner_token)
                            owner_token = None
                    close_coro = None
                    if not close_task.done():
                        with self._executor_lock:
                            self._close_tasks[loop] = close_task

                        def _on_close_done(
                            finished: asyncio.Task[None],
                            *,
                            _loop: asyncio.AbstractEventLoop = loop,
                        ) -> None:
                            with self._executor_lock:
                                if self._close_tasks.get(_loop) is finished:
                                    self._close_tasks.pop(_loop, None)
                            if not finished.cancelled():
                                finished.exception()

                        close_task.add_done_callback(_on_close_done)
                raw_base_cancelling = current.cancelling() if current is not None else 0
                pending_cancel = None
                async with self.scheduler.direct_wait_edge(loop, close_task):
                    if close_start_gate is not None and not close_start_gate.done():
                        close_start_gate.set_result(None)
                    close_start_gate = None
                    while not close_task.done():
                        try:
                            await _wait_done_neutral(close_task)
                        except asyncio.CancelledError as exc:
                            if current is not None and current.cancelling() > raw_base_cancelling:
                                raise
                            if pending_cancel is None:
                                pending_cancel = exc
                if pending_cancel is not None:
                    if close_task.done() and not close_task.cancelled():
                        close_task.exception()
                    raise pending_cancel
                if had_pending_cancel:
                    if close_task.done() and not close_task.cancelled():
                        close_task.exception()
                    await asyncio.sleep(0)
                    close_task.result()
                    break
                try:
                    close_task.result()
                except BaseException as exc:  # noqa: BLE001 — preserve first close error while draining skipped fetches
                    if first_error is None:
                        first_error = exc
                if close_task.done():
                    with self._executor_lock:
                        if self._close_tasks.get(loop) is close_task:
                            self._close_tasks.pop(loop, None)
                close_task = None
                while True:
                    self_tasks = _materialize_live_tasks(resolve_direct_owner_refs())
                    blocked = self.scheduler.blocked_tasks_on_loop(
                        loop,
                        self_tasks,
                        include_semaphores=True,
                        or_as_blocking=True,
                    )
                    with self._executor_lock:
                        rem_fetches = [
                            t
                            for t in self._active_fetches.get(loop, ())
                            if not t.done() and t not in blocked
                        ]
                        rem_owned = [
                            t
                            for t in self._owned_transport_tasks.get(loop, ())
                            if not t.done() and t not in blocked
                        ]
                        has_rem_fetches = bool(rem_fetches)
                        has_rem_owned = bool(rem_owned)
                        rem_candidates = set(rem_fetches) | set(rem_owned)
                        rem_fetches = None
                        rem_owned = None
                    has_rem_sched = (
                        self._owns_scheduler
                        and self.scheduler.has_unblocked_active_on_loop(
                            loop,
                            self_tasks,
                            include_semaphores=True,
                            or_as_blocking=True,
                        )
                    )
                    if not (has_rem_fetches or has_rem_owned or has_rem_sched):
                        self_tasks = None
                        blocked = None
                        rem_candidates = None
                        if first_error is not None:
                            err_to_raise = first_error
                            first_error = None
                            raise err_to_raise
                        return
                    if transition_yields < _MAX_TRANSITION_YIELDS and self.scheduler.has_transitioning_ancestor_on_loop(
                        loop,
                        self_tasks,
                        blocked=blocked,
                        candidate_tasks=None if has_rem_sched else rem_candidates,
                        or_as_blocking=True,
                    ):
                        transition_yields += 1
                        self_tasks = None
                        blocked = None
                        rem_candidates = None
                        await asyncio.sleep(0)
                        continue
                    self_tasks = None
                    blocked = None
                    rem_candidates = None
                    break
        finally:
            if close_start_gate is not None and not close_start_gate.done() and not loop.is_closed():
                with suppress(RuntimeError):
                    close_start_gate.set_result(None)
            close_start_gate = None
            if close_task is not None:
                if close_task.done():
                    with self._executor_lock:
                        if self._close_tasks.get(loop) is close_task:
                            self._close_tasks.pop(loop, None)
                elif loop.is_closed():
                    with self._executor_lock:
                        if self._close_tasks.get(loop) is close_task:
                            self._close_tasks.pop(loop, None)
                    _dispose_closed_loop_tasks(close_task)
            first_error = None
            err_to_raise = None
            rem_candidates = None
            self_tasks = None
            blocked = None
            other_close_tasks = None
            caller_tasks = None
            close_coro = None
            close_task = None
            current = None
            pending_cancel = None

    async def _fetch_scheduled(
        self,
        fetch_url: str,
        ctx: _RequestContext,
        *,
        caller_headers: Sequence[tuple[str, str]],
        bypass_cache: bool,
        is_cancelled: Callable[[], bool] | None,
        resolver: ResolverFn | None,
        active_env: Mapping[str, str],
        caller_task_ref: weakref.ReferenceType[asyncio.Task[Any]] | None = None,
        track_unverified: bool = False,
        on_cache_version: Callable[[int | None, bool], None] | None = None,
    ) -> FetchResponse:
        with self._executor_lock:
            if self._closed:
                raise RuntimeError("TlsExtractor is closed")
        loop = asyncio.get_running_loop()

        def _on_shared_task(shared_task: asyncio.Task[FetchResponse]) -> None:
            self._prune_closed_loops(self._owned_transport_tasks)
            with self._executor_lock:
                if self._closed:
                    raise RuntimeError("TlsExtractor is closed")
                self._track_owned_transport_task_locked(loop, shared_task)

        fallback_cancel: Callable[[], bool] | None = (
            is_cancelled if (bypass_cache or ctx.had_sensitive_headers) else None
        )

        async def _fetcher(conditional_headers: dict[str, str]) -> FetchResponse:
            owner_task = resolve_active_owner_task()
            response: FetchResponse | None = None
            active_cancel: Callable[[], bool] | None = None
            _transport_is_cancelled: Any = None

            def _is_fetch_task_cancelled() -> bool:
                cur: asyncio.Task[Any] | None = asyncio.current_task()
                ct: asyncio.Task[Any] | None = (
                    caller_task_ref() if caller_task_ref is not None else None
                )
                try:
                    return (
                        cur is not None and cur is not ct and _is_task_cancelling(cur)
                    ) or (
                        owner_task is not None
                        and owner_task is not ct
                        and _is_task_cancelling(owner_task)
                    )
                finally:
                    cur = None
                    ct = None

            try:
                with self._executor_lock:
                    if self._closed:
                        owned = self._owned_transport_tasks.get(loop)
                        if (
                            bypass_cache
                            or ctx.had_sensitive_headers
                            or self._owns_scheduler
                            or owned is None
                            or owner_task not in owned
                        ):
                            raise RuntimeError("TlsExtractor is closed")
                if _has_pending_cancel(asyncio.current_task()) or _has_pending_cancel(owner_task):
                    await asyncio.sleep(0)
                active_cancel = resolve_active_cancel_check(fallback_cancel)
                if _is_cancelled(active_cancel):
                    raise ExtractionCancelledError("Extraction cancelled")
                if _has_pending_cancel(asyncio.current_task()) or _has_pending_cancel(owner_task):
                    await asyncio.sleep(0)

                def _transport_is_cancelled() -> bool:
                    if _is_fetch_task_cancelled():
                        return True
                    if active_cancel is not None and bool(active_cancel()):
                        return True
                    return _is_fetch_task_cancelled()

                try:
                    response = await self.transport.fetch(
                        fetch_url,
                        config=self.config,
                        extra_headers=caller_headers,
                        conditional_headers=conditional_headers,
                        resolver=resolver,
                        is_cancelled=_transport_is_cancelled,
                        env=active_env,
                    )
                except Exception:
                    if _is_fetch_task_cancelled():
                        raise ExtractionCancelledError("Extraction cancelled") from None
                    raise
                if _is_fetch_task_cancelled():
                    raise ExtractionCancelledError("Extraction cancelled")
                return response
            finally:
                try:
                    if self._closed and self._owns_transport:
                        await self._maybe_close_loop_transport_if_closed(
                            loop,
                            exclude_task=owner_task,
                        )
                finally:
                    response = None
                    active_cancel = None
                    _transport_is_cancelled = None
                    owner_task = None

        async def _run_fetch() -> FetchResponse:
            nonlocal on_cache_version
            cb = on_cache_version
            on_cache_version = None
            try:
                with self._executor_lock:
                    if self._closed:
                        raise RuntimeError("TlsExtractor is closed")
                return await self.scheduler.schedule(
                    fetch_url,
                    _fetcher,
                    host=ctx.host,
                    dedup_key=ctx.dedup_key,
                    bypass_cache=bypass_cache,
                    had_sensitive_headers=ctx.had_sensitive_headers,
                    is_cancelled=is_cancelled,
                    on_shared_task=_on_shared_task,
                    track_unverified=track_unverified,
                    on_cache_version=cb,
                )
            finally:
                cb = None

        if not bypass_cache and not ctx.had_sensitive_headers and self._owns_scheduler:
            return await _run_fetch()

        fetch_start_gate: asyncio.Future[None] = loop.create_future()
        task_holder: list[asyncio.Task[FetchResponse] | None] = [None]

        async def _guarded_run_fetch() -> FetchResponse:
            if task_holder[0] is not None and _is_task_cancelling(task_holder[0]):
                raise asyncio.CancelledError()
            return await _run_fetch()

        async def _gated_fetch() -> FetchResponse:
            try:
                await fetch_start_gate
                return await _run_isolated_on_untracked_task(task_holder[0], _guarded_run_fetch())
            finally:
                task_holder[0] = None

        fetch_coro: Any = _gated_fetch()
        owner_token: contextvars.Token[tuple[weakref.ReferenceType[asyncio.Task[Any]], ...]] | None = None
        caller_cur: asyncio.Task[Any] | None = asyncio.current_task()
        try:
            if caller_cur is not None and not caller_cur.done():
                prev_chain = tuple(
                    ref
                    for ref in _ACTIVE_OWNER_CHAIN.get()
                    if (t := ref()) is not None and not t.done()
                )
                t = None
                owner_token = _ACTIVE_OWNER_CHAIN.set((weakref.ref(caller_cur), *prev_chain))
                prev_chain = ()
            fetch_task: asyncio.Task[FetchResponse] | None = _create_tracked_task(loop, fetch_coro)
        except BaseException:
            fetch_coro.close()
            fetch_coro = None
            raise
        finally:
            if owner_token is not None:
                _ACTIVE_OWNER_CHAIN.reset(owner_token)
                owner_token = None
            caller_cur = None
        task_holder[0] = fetch_task
        active = _ActiveFetch(task=fetch_task)
        closed_before_register = False
        self._prune_closed_loops(self._active_fetches)
        with self._executor_lock:
            if self._closed:
                closed_before_register = True
                if not fetch_task.done() and not active.cancelling:
                    active.cancelling = True
                    if not _is_task_cancelling(fetch_task):
                        fetch_task.cancel()
            elif not fetch_task.done():
                fetches = self._get_active_fetches_locked(loop)
                fetches[fetch_task] = active

                def _on_fetch_done(
                    finished: asyncio.Task[FetchResponse],
                    *,
                    _loop: asyncio.AbstractEventLoop = loop,
                    _active: _ActiveFetch = active,
                    _fetches: dict[asyncio.Task[FetchResponse], _ActiveFetch] = fetches,
                ) -> None:
                    with self._executor_lock:
                        _fetches.pop(finished, None)
                        if not _fetches and self._active_fetches.get(_loop) is _fetches:
                            self._active_fetches.pop(_loop, None)
                        if self._closed:
                            self._cleanup_closed_loop_state_locked(_loop)
                    _active.task = None
                    if not finished.cancelled():
                        finished.exception()

                fetch_task.add_done_callback(_on_fetch_done)
        if closed_before_register:
            if not fetch_start_gate.done():
                fetch_start_gate.cancel()
            await _await_task_settled(fetch_task)
            task_holder[0] = None
            active.task = None
            fetch_coro = None
            fetch_task = None
            raise RuntimeError("TlsExtractor is closed")
        if not fetch_start_gate.done():
            fetch_start_gate.set_result(None)
        async with self.scheduler.direct_wait_edge(loop, fetch_task):
            try:
                return await asyncio.shield(fetch_task)
            except asyncio.CancelledError:
                with self._executor_lock:
                    if not fetch_task.done() and not active.cancelling:
                        active.cancelling = True
                        if not _is_task_cancelling(fetch_task):
                            fetch_task.cancel()
                await _await_task_settled(fetch_task)
                raise
            finally:
                # Break task -> exception -> traceback -> frame -> task cycle without cyclic GC.
                on_cache_version = None
                task_holder[0] = None
                active.task = None
                fetch_coro = None
                fetch_task = None

    async def extract_one(
        self,
        url: str,
        *,
        mode: ExtractMode | None = None,
        extra_headers: Mapping[str, str] | Sequence[tuple[str, str]] = (),
        bypass_cache: bool = False,
        is_cancelled: Callable[[], bool] | None = None,
        resolver: ResolverFn | None = None,
    ) -> ExtractResult:
        """Validate, fetch, classify, and extract a single URL without raising expected errors."""
        if self._closed:
            raise RuntimeError("TlsExtractor is closed")
        caller_task = asyncio.current_task()
        caller_task_ref: weakref.ReferenceType[asyncio.Task[Any]] | None = (
            weakref.ref(caller_task) if caller_task is not None else None
        )
        if _has_pending_cancel(caller_task):
            await asyncio.sleep(0)
        caller_base_cancelling = _task_cancelling_count(caller_task)
        caller_task = None
        user_is_cancelled = is_cancelled

        def _is_caller_cancelled() -> bool:
            if caller_task_ref is None:
                return False
            ct = caller_task_ref()
            try:
                return ct is None or (
                    ct.done()
                    or _has_pending_cancel(ct)
                    or _task_cancelling_count(ct) > caller_base_cancelling
                )
            finally:
                ct = None

        def _effective_is_cancelled() -> bool:
            if _is_caller_cancelled():
                return True
            if user_is_cancelled is not None and bool(user_is_cancelled()):
                return True
            return _is_caller_cancelled()

        is_cancelled = _effective_is_cancelled
        start_mono = time.monotonic()
        if _is_cancelled(is_cancelled):
            return _cancelled_result(_safe_display_url(url))

        validated = validate_url(url, allow_private=self.config.allow_private_urls)
        if not validated.ok:
            safe_url = _safe_display_url(url, reason=validated.reason)
            if validated.reason == "userinfo-not-allowed" or (isinstance(url, str) and "@" in url):
                error = f"Blocked URL ({validated.reason})"
            else:
                error = f"Blocked URL ({validated.reason}): {safe_url}"
            return ExtractResult(
                url=safe_url,
                error=error,
                metadata=ExtractMetadata(source_url=safe_url, final_url=safe_url),
            )

        raw_source = url.strip()
        source_url = _safe_display_url(raw_source)
        fetch_url = validated.normalized_url
        # Snapshot env once per request so mid-wait mutations cannot skew key vs transport verify/proxy.
        active_env: Mapping[str, str] = dict(os.environ if self._env is None else self._env)
        caller_headers = _normalize_header_pairs(extra_headers)

        try:
            ctx = _build_request_context(
                fetch_url,
                validated.host,
                self.config,
                mode_override=mode,
                caller_headers=caller_headers,
                active_env=active_env,
            )
        except Exception as exc:  # noqa: BLE001 — isolate per-item failure from batch siblings
            if _is_cancelled(is_cancelled):
                return _cancelled_result(
                    fetch_url,
                    source_url=source_url,
                    elapsed_ms=(time.monotonic() - start_mono) * 1000.0,
                )
            return _error_result(
                source_url=source_url,
                final_url=fetch_url,
                error=str(exc),
                elapsed_ms=(time.monotonic() - start_mono) * 1000.0,
            )

        loop = asyncio.get_running_loop()
        sem = self._get_admission_sem()
        owner_task_ref: weakref.ReferenceType[asyncio.Task[Any]] | None = None
        cur_owner: asyncio.Task[Any] | None = resolve_direct_owner_task()
        if cur_owner is not None:
            owner_task_ref = weakref.ref(cur_owner)
        with self._executor_lock:
            holders = self._holding_admission.get(loop)
            if holders is None:
                holders = weakref.WeakKeyDictionary()
                self._holding_admission[loop] = holders
            waiters = self._waiting_admission.get(loop)
            if waiters is None:
                waiters = weakref.WeakSet()
                self._waiting_admission[loop] = waiters
        sem_id = self.scheduler.register_loop_semaphore(loop, self._max_admitted, holders, waiters)
        if sem.locked():
            if cur_owner is not None:
                with self._executor_lock:
                    waiters.add(cur_owner)
                self.scheduler.notify_reentrant_waiters(loop)
            acquired = False
            try:
                await self.scheduler.acquire_sem_guarded(
                    loop,
                    sem,
                    hypothetical_sem=("extra", sem_id),
                    error_message="Reentrant concurrency limit deadlock",
                )
                acquired = True
            except RuntimeError:
                return _error_result(
                    source_url=source_url,
                    final_url=fetch_url,
                    error="Reentrant concurrency limit deadlock",
                    elapsed_ms=(time.monotonic() - start_mono) * 1000.0,
                )
            finally:
                if owner_task_ref is not None:
                    wt = owner_task_ref()
                    if wt is not None:
                        with self._executor_lock:
                            waiters.discard(wt)
                    wt = None
                waiters = None
                if not acquired:
                    holders = None
                    cur_owner = None
                    owner_task_ref = None
        else:
            await sem.acquire()
        permit_held = True
        holder_task_ref: weakref.ReferenceType[asyncio.Task[Any]] | None = owner_task_ref
        if cur_owner is not None:
            with self._executor_lock:
                holders[cur_owner] = holders.get(cur_owner, 0) + 1
        holders = None
        waiters = None
        cur_owner = None
        owner_task_ref = None
        slot_held = False
        submitted = False
        resp: FetchResponse | None = None
        fast_resp: FetchResponse | None = None
        pending_resp: FetchResponse | None = None
        submission: _ParseSubmission | None = None
        active_cache_key: str | None = None
        active_cache_version: int | None = None
        active_cache_leased = False
        fast_cache_key: str | None = None
        fast_lease_box: list[tuple[int | None, bool]] = [(None, False)]
        primary_lease_box: list[tuple[int | None, bool]] = [(None, False)]

        def _detach_permit_owner() -> None:
            nonlocal holder_task_ref
            if holder_task_ref is not None:
                ht = holder_task_ref()
                holder_task_ref = None
                if ht is not None:
                    with self._executor_lock:
                        holders = self._holding_admission.get(loop)
                        if holders is not None and ht in holders:
                            next_count = holders[ht] - 1
                            if next_count <= 0:
                                holders.pop(ht, None)
                            else:
                                holders[ht] = next_count
                        holders = None
                        if self._closed:
                            self._cleanup_closed_loop_state_locked(loop)
                    ht = None

        def _release_permit() -> None:
            nonlocal permit_held
            if permit_held:
                permit_held = False
                _detach_permit_owner()
                sem.release()

        try:
            if self._closed:
                raise RuntimeError("TlsExtractor is closed")
            if _is_cancelled(is_cancelled):
                return _cancelled_result(
                    fetch_url,
                    source_url=source_url,
                    elapsed_ms=(time.monotonic() - start_mono) * 1000.0,
                )

            can_try_fast_path = (
                self.config.enable_site_fast_paths
                and ctx.effective_mode != "raw"
                and not ctx.had_sensitive_headers
                and (ctx.rule is None or (not ctx.rule.headers and ctx.rule.proxy is None))
            )
            if can_try_fast_path:
                fast_url = rewrite_fast_path_url(raw_source, enabled=True)
                if fast_url is not None:
                    fast_validated = validate_url(fast_url, allow_private=self.config.allow_private_urls)
                    if fast_validated.ok:
                        try:
                            fast_ctx = _build_request_context(
                                fast_validated.normalized_url,
                                fast_validated.host,
                                self.config,
                                mode_override=ctx.effective_mode,
                                caller_headers=caller_headers,
                                active_env=active_env,
                            )
                            fast_cache_key = (
                                fast_ctx.dedup_key
                                if not bypass_cache and not fast_ctx.had_sensitive_headers
                                else None
                            )
                            fast_resp = await self._fetch_scheduled(
                                fast_validated.normalized_url,
                                fast_ctx,
                                caller_headers=caller_headers,
                                bypass_cache=bypass_cache,
                                is_cancelled=is_cancelled,
                                resolver=resolver,
                                active_env=active_env,
                                caller_task_ref=caller_task_ref,
                                track_unverified=(
                                    not bypass_cache and not fast_ctx.had_sensitive_headers
                                ),
                                on_cache_version=lambda ver, leased, _b=fast_lease_box: _b.__setitem__(
                                    0,
                                    (ver, leased),
                                ),
                            )
                            fast_ver, fast_leased = fast_lease_box[0]
                            fast_lease_box[0] = (None, False)
                            if fast_resp.status_code == 200:
                                resp = fast_resp
                                if fast_cache_key is not None:
                                    active_cache_key = fast_cache_key
                                    active_cache_version = fast_ver
                                    active_cache_leased = fast_leased
                            elif fast_leased and fast_ver is not None and fast_cache_key is not None:
                                self.scheduler.cache.release_unverified_consumer(
                                    fast_cache_key,
                                    expected_version=fast_ver,
                                )
                            fast_resp = None
                        except (ExtractionCancelledError, SchedulerCancelledError):
                            return _cancelled_result(
                                fetch_url,
                                source_url=source_url,
                                elapsed_ms=(time.monotonic() - start_mono) * 1000.0,
                            )
                        except Exception:  # noqa: BLE001 — fall back from any fast-path failure
                            resp = None
                        if _is_cancelled(is_cancelled):
                            return _cancelled_result(
                                _safe_display_url(resp.final_url or fetch_url) if resp is not None else fetch_url,
                                source_url=source_url,
                                elapsed_ms=(time.monotonic() - start_mono) * 1000.0,
                            )

            if resp is None:
                try:
                    resp = await self._fetch_scheduled(
                        fetch_url,
                        ctx,
                        caller_headers=caller_headers,
                        bypass_cache=bypass_cache,
                        is_cancelled=is_cancelled,
                        resolver=resolver,
                        active_env=active_env,
                        caller_task_ref=caller_task_ref,
                        track_unverified=(not bypass_cache and not ctx.had_sensitive_headers),
                        on_cache_version=lambda ver, leased, _b=primary_lease_box: _b.__setitem__(
                            0,
                            (ver, leased),
                        ),
                    )
                    primary_ver, primary_leased = primary_lease_box[0]
                    primary_lease_box[0] = (None, False)
                    if not bypass_cache and not ctx.had_sensitive_headers:
                        active_cache_key = ctx.dedup_key
                        active_cache_version = primary_ver
                        active_cache_leased = primary_leased
                except (ExtractionCancelledError, SchedulerCancelledError):
                    return _cancelled_result(
                        fetch_url,
                        source_url=source_url,
                        elapsed_ms=(time.monotonic() - start_mono) * 1000.0,
                    )
                except Exception as exc:  # noqa: BLE001 — isolate per-item fetch failure from batch siblings
                    if _is_cancelled(is_cancelled):
                        return _cancelled_result(
                            fetch_url,
                            source_url=source_url,
                            elapsed_ms=(time.monotonic() - start_mono) * 1000.0,
                        )
                    return _error_result(
                        source_url=source_url,
                        final_url=fetch_url,
                        error=str(exc),
                        elapsed_ms=(time.monotonic() - start_mono) * 1000.0,
                    )

            safe_final_url = _safe_display_url(resp.final_url or fetch_url)
            elapsed_ms = (time.monotonic() - start_mono) * 1000.0

            if _is_cancelled(is_cancelled):
                return _cancelled_result(
                    safe_final_url,
                    source_url=source_url,
                    elapsed_ms=elapsed_ms,
                )

            effective_ct = resolve_effective_content_type(
                resp.headers,
                resp.raw_headers,
                content_type=resp.content_type,
            )

            if resp.status_code >= 400:
                block = classify_response_block(
                    resp.status_code,
                    resp.headers,
                    resp.body,
                    content_type=effective_ct,
                    url=resp.final_url or fetch_url,
                    raw_headers=resp.raw_headers,
                )
                detail = f"{block.reason} — {block.hint}" if block.hint else block.reason
                error = redact_text_secrets(format_origin_http_error(resp.status_code, detail))
                return ExtractResult(
                    url=safe_final_url,
                    error=error,
                    metadata=ExtractMetadata(
                        source_url=source_url,
                        final_url=safe_final_url,
                        status_code=resp.status_code,
                        content_type=effective_ct,
                        profile=resp.profile,
                        transport=resp.transport,
                        http_version=resp.http_version,
                        elapsed_ms=elapsed_ms,
                        retry_count=resp.retry_count,
                        proxy_used=resp.proxy_used,
                        from_cache=resp.from_cache,
                        block_kind=block.kind,
                        block_vendor=block.vendor,
                    ),
                )

            if resp.status_code == 304:
                error = format_origin_http_error(304, "Not Modified without cached body")
                return ExtractResult(
                    url=safe_final_url,
                    error=error,
                    metadata=ExtractMetadata(
                        source_url=source_url,
                        final_url=safe_final_url,
                        status_code=304,
                        content_type=effective_ct,
                        profile=resp.profile,
                        transport=resp.transport,
                        http_version=resp.http_version,
                        elapsed_ms=elapsed_ms,
                        retry_count=resp.retry_count,
                        proxy_used=resp.proxy_used,
                        from_cache=resp.from_cache,
                        block_kind="none",
                        block_vendor="",
                    ),
                )

            if _is_cancelled(is_cancelled):
                return _cancelled_result(
                    safe_final_url,
                    source_url=source_url,
                    elapsed_ms=(time.monotonic() - start_mono) * 1000.0,
                )
            if self._closed:
                raise RuntimeError("TlsExtractor is closed")

            resp_meta = _ResponseMeta(
                status_code=resp.status_code,
                content_type=effective_ct,
                profile=resp.profile,
                transport=resp.transport,
                http_version=resp.http_version,
                retry_count=resp.retry_count,
                proxy_used=resp.proxy_used,
                from_cache=resp.from_cache,
            )
            loop = asyncio.get_running_loop()
            pending_resp = resp
            # Drop extract_one's strong ref before worker execution so no response lingers on frame.
            resp = None
            outcome: _ParseOutcome | None = None
            max_resubmits = 2
            for resubmit_attempt in range(max_resubmits + 1):
                got_slot = await self._acquire_parse_slot(loop)
                if not got_slot:
                    pending_resp = None
                    return _cancelled_result(
                        safe_final_url,
                        source_url=source_url,
                        elapsed_ms=(time.monotonic() - start_mono) * 1000.0,
                    )
                slot_held = True
                if self._closed:
                    raise RuntimeError("TlsExtractor is closed")
                # Run user is_cancelled() natively inside extract_one's Task (preserves current_task/ContextVar).
                try:
                    if _is_cancelled(is_cancelled):
                        pending_resp = None
                        return _cancelled_result(
                            safe_final_url,
                            source_url=source_url,
                            elapsed_ms=(time.monotonic() - start_mono) * 1000.0,
                        )
                except Exception as exc:  # noqa: BLE001 — isolate callback failure without stalling queue
                    pending_resp = None
                    return _meta_error_result(
                        source_url=source_url,
                        final_url=safe_final_url,
                        error=str(exc),
                        elapsed_ms=(time.monotonic() - start_mono) * 1000.0,
                        meta=resp_meta,
                    )

                executor = self._get_executor()
                submission = _ParseSubmission(payload=pending_resp)
                pending_resp = None
                parse_fut: asyncio.Future[_ParseOutcome] = loop.create_future()
                try:
                    conc_future = executor.submit(
                        _run_parse_response_sync,
                        submission,
                        ctx.effective_mode,
                        self.config,
                    )
                except BaseException as exc:
                    submission.committed = False
                    submission.cancel_event.set()
                    submission.payload = None
                    # Always open the gate so any live worker that dequeued this item exits immediately.
                    submission.gate.set()
                    # Atomically transfer executor to _retired_executors so aclose() never misses it.
                    with self._executor_lock:
                        if self._executor is executor:
                            self._executor = None
                            self._retired_executors.append(executor)
                    # Physically drain _work_queue immediately so failed items never linger or execute later.
                    with suppress(Exception):
                        executor.shutdown(wait=False, cancel_futures=True)
                    with self._executor_lock:
                        self._retired_executors = [
                            ex
                            for ex in self._retired_executors
                            if not getattr(ex, "_shutdown", False)
                            or any(t.is_alive() for t in getattr(ex, "_threads", ()))
                        ]
                    if isinstance(exc, Exception):
                        return _meta_error_result(
                            source_url=source_url,
                            final_url=safe_final_url,
                            error=str(exc),
                            elapsed_ms=(time.monotonic() - start_mono) * 1000.0,
                            meta=resp_meta,
                        )
                    raise
                else:
                    submission.committed = True
                    submission.gate.set()
                submitted = True
                slot_held = False
                submitted_cache_leased = active_cache_leased
                active_cache_leased = False

                def _on_conc_done(
                    done_fut: ConcurrentFuture[_ParseOutcome],
                    *,
                    _loop: asyncio.AbstractEventLoop = loop,
                    _parse_fut: asyncio.Future[_ParseOutcome] = parse_fut,
                    _release: Callable[[], None] = _release_permit,
                    _submission: _ParseSubmission = submission,
                    _cache_key: str | None = active_cache_key,
                    _cache_ver: int | None = active_cache_version,
                    _cache_leased: bool = submitted_cache_leased,
                ) -> None:
                    # Release worker slot directly from worker thread so other loops wake even if _loop closed.
                    self._release_parse_slot()
                    if done_fut.cancelled():
                        if (
                            not _submission.cancel_event.is_set()
                            and _submission.payload is not None
                            and not self._closed
                        ):
                            done_outcome = _ParseOutcome(resubmit=True)
                        else:
                            done_outcome = _ParseOutcome(cancelled=True)
                    else:
                        try:
                            done_outcome = done_fut.result()
                        except asyncio.CancelledError:
                            done_outcome = _ParseOutcome(cancelled=True)
                        except BaseException as exc:  # noqa: BLE001 — resolve parse_fut and release permit
                            done_outcome = _ParseOutcome(error=str(exc))

                    handoff_lease = False
                    if _cache_key is not None and _cache_ver is not None:
                        if done_outcome.parsed is not None:
                            if done_outcome.parsed.block_kind == "hard_challenge":
                                self.scheduler.cache.delete(
                                    _cache_key,
                                    expected_version=_cache_ver,
                                    mark_uncacheable=True,
                                )
                            else:
                                self.scheduler.cache.mark_verified(
                                    _cache_key,
                                    expected_version=_cache_ver,
                                )
                        elif _cache_leased:
                            if done_outcome.cancelled or (
                                not done_outcome.resubmit and _submission.cancel_event.is_set()
                            ):
                                self.scheduler.cache.release_unverified_consumer(
                                    _cache_key,
                                    expected_version=_cache_ver,
                                )
                            else:
                                handoff_lease = True
                                done_outcome = replace(done_outcome, lease_handed_back=True)

                    def _finish_on_loop() -> None:
                        delivered = False
                        if not _parse_fut.done():
                            _parse_fut.set_result(done_outcome)
                            delivered = True
                        if not (done_outcome.resubmit and delivered):
                            if (
                                handoff_lease
                                and not delivered
                                and _cache_key is not None
                                and _cache_ver is not None
                            ):
                                self.scheduler.cache.release_unverified_consumer(
                                    _cache_key,
                                    expected_version=_cache_ver,
                                )
                            _release()

                    scheduled_finish = False
                    if not _loop.is_closed():
                        with suppress(RuntimeError):
                            _loop.call_soon_threadsafe(
                                _finish_on_loop,
                                context=contextvars.Context(),
                            )
                            scheduled_finish = True
                    if (
                        not scheduled_finish
                        and handoff_lease
                        and _cache_key is not None
                        and _cache_ver is not None
                    ):
                        self.scheduler.cache.release_unverified_consumer(
                            _cache_key,
                            expected_version=_cache_ver,
                        )

                conc_future.add_done_callback(_on_conc_done)
                try:
                    outcome = await parse_fut
                except asyncio.CancelledError:
                    submission.cancel_event.set()
                    submission.payload = None
                    if parse_fut.done() and not parse_fut.cancelled():
                        delivered_outcome = parse_fut.result()
                        if delivered_outcome.resubmit:
                            submitted = False
                        if delivered_outcome.lease_handed_back:
                            active_cache_leased = True
                    raise
                if outcome.lease_handed_back:
                    active_cache_leased = True
                if outcome.resubmit:
                    # Admission permit remains held across resubmit; reset submitted so finally releases on exit.
                    submitted = False
                    recovered = submission.payload
                    submission.payload = None
                    submission = None
                    if resubmit_attempt < max_resubmits and not self._closed and recovered is not None:
                        pending_resp = recovered
                        recovered = None
                        continue
                    recovered = None
                    return _cancelled_result(
                        safe_final_url,
                        source_url=source_url,
                        elapsed_ms=(time.monotonic() - start_mono) * 1000.0,
                    )
                submission = None
                break

            assert outcome is not None
            if outcome.cancelled or _is_cancelled(is_cancelled):
                return _cancelled_result(
                    safe_final_url,
                    source_url=source_url,
                    elapsed_ms=(time.monotonic() - start_mono) * 1000.0,
                )
            if outcome.error is not None or outcome.parsed is None:
                if (
                    active_cache_leased
                    and active_cache_key is not None
                    and active_cache_version is not None
                ):
                    active_cache_leased = False
                    self.scheduler.cache.release_unverified_consumer(
                        active_cache_key,
                        expected_version=active_cache_version,
                        evict_if_unreferenced=False,
                    )
                return _meta_error_result(
                    source_url=source_url,
                    final_url=safe_final_url,
                    error=outcome.error or "Parser returned no result",
                    elapsed_ms=(time.monotonic() - start_mono) * 1000.0,
                    meta=resp_meta,
                )

            parsed = outcome.parsed
            doc = parsed.doc
            total_elapsed_ms = (time.monotonic() - start_mono) * 1000.0
            return ExtractResult(
                url=safe_final_url,
                title=doc.title,
                content=doc.content,
                raw_content=doc.content,
                error=parsed.error,
                metadata=ExtractMetadata(
                    source_url=source_url,
                    final_url=safe_final_url,
                    status_code=resp_meta.status_code,
                    content_type=resp_meta.content_type,
                    title=doc.title,
                    author=doc.author,
                    published_date=doc.published_date,
                    site_name=doc.site_name,
                    language=doc.language,
                    profile=resp_meta.profile,
                    transport=resp_meta.transport,
                    http_version=resp_meta.http_version,
                    elapsed_ms=total_elapsed_ms,
                    extraction_method=doc.extraction_method,
                    retry_count=resp_meta.retry_count,
                    proxy_used=resp_meta.proxy_used,
                    from_cache=resp_meta.from_cache,
                    block_kind=parsed.block_kind,
                    block_vendor=parsed.block_vendor,
                    page_count=doc.page_count,
                    warning=doc.warning,
                ),
                raw_html=parsed.raw_html,
            )
        finally:
            fast_resp = None
            resp = None
            pending_resp = None
            if submission is not None and not submitted:
                submission.committed = False
                submission.cancel_event.set()
                submission.payload = None
                submission.gate.set()
            submission = None
            if slot_held:
                slot_held = False
                self._release_parse_slot()
            if fast_lease_box[0][1] and fast_lease_box[0][0] is not None and fast_cache_key is not None:
                fv = fast_lease_box[0][0]
                fast_lease_box[0] = (None, False)
                self.scheduler.cache.release_unverified_consumer(
                    fast_cache_key,
                    expected_version=fv,
                )
            if primary_lease_box[0][1] and primary_lease_box[0][0] is not None:
                pv = primary_lease_box[0][0]
                primary_lease_box[0] = (None, False)
                self.scheduler.cache.release_unverified_consumer(
                    ctx.dedup_key,
                    expected_version=pv,
                )
            if active_cache_leased and active_cache_key is not None and active_cache_version is not None:
                active_cache_leased = False
                self.scheduler.cache.release_unverified_consumer(
                    active_cache_key,
                    expected_version=active_cache_version,
                )
            if not submitted:
                _release_permit()
            else:
                _detach_permit_owner()
            if self._closed:
                await self._maybe_close_loop_transport_if_closed(asyncio.get_running_loop())

    async def extract_many(
        self,
        urls: Sequence[str],
        *,
        mode: ExtractMode | None = None,
        extra_headers: Mapping[str, str] | Sequence[tuple[str, str]] = (),
        bypass_cache: bool = False,
        is_cancelled: Callable[[], bool] | None = None,
        resolver: ResolverFn | None = None,
    ) -> list[ExtractResult]:
        """Extract multiple URLs concurrently while preserving exact input order."""
        if self._closed:
            raise RuntimeError("TlsExtractor is closed")
        if not urls:
            return []
        batch_task = asyncio.current_task()
        raw_results: list[ExtractResult | BaseException] | None = None
        item: ExtractResult | BaseException | None = None
        try:
            if _has_pending_cancel(batch_task):
                await asyncio.sleep(0)
            batch_base_cancelling = _task_cancelling_count(batch_task)

            def _is_batch_cancelled() -> bool:
                return batch_task is not None and (
                    batch_task.done()
                    or _has_pending_cancel(batch_task)
                    or _task_cancelling_count(batch_task) > batch_base_cancelling
                )

            def _item_cancelled() -> bool:
                if _is_batch_cancelled():
                    return True
                if is_cancelled is not None and bool(is_cancelled()):
                    return True
                return _is_batch_cancelled()

            async def _worker(target_url: str) -> ExtractResult:
                return await self.extract_one(
                    target_url,
                    mode=mode,
                    extra_headers=extra_headers,
                    bypass_cache=bypass_cache,
                    is_cancelled=_item_cancelled,
                    resolver=resolver,
                )

            raw_results = await self.scheduler.run_batch(
                urls,
                _worker,
                return_exceptions=True,
                is_cancelled=is_cancelled,
            )
            results: list[ExtractResult] = []
            for idx, item in enumerate(raw_results):
                if isinstance(item, ExtractResult):
                    results.append(item)
                elif isinstance(item, (SchedulerCancelledError, ExtractionCancelledError)):
                    results.append(_cancelled_result(_safe_display_url(urls[idx])))
                elif isinstance(item, Exception):
                    safe_url = _safe_display_url(urls[idx])
                    results.append(_error_result(source_url=safe_url, final_url=safe_url, error=str(item)))
                else:
                    raise item
            return results
        finally:
            batch_task = None
            raw_results = None
            item = None


async def extract_urls_async(
    urls: Sequence[str],
    *,
    config: ExtractConfig | None = None,
    mode: ExtractMode | None = None,
    is_cancelled: Callable[[], bool] | None = None,
) -> list[ExtractResult]:
    """Convenience async helper extracting a batch of URLs with a managed TlsExtractor."""
    if not urls:
        return []
    async with TlsExtractor(config=config) as extractor:
        return await extractor.extract_many(urls, mode=mode, is_cancelled=is_cancelled)


async def extract_url_async(
    url: str,
    *,
    config: ExtractConfig | None = None,
    mode: ExtractMode | None = None,
    is_cancelled: Callable[[], bool] | None = None,
) -> ExtractResult:
    """Convenience async helper extracting a single URL with a managed TlsExtractor."""
    async with TlsExtractor(config=config) as extractor:
        return await extractor.extract_one(url, mode=mode, is_cancelled=is_cancelled)


def extract_urls(
    urls: Sequence[str],
    *,
    config: ExtractConfig | None = None,
    mode: ExtractMode | None = None,
) -> list[ExtractResult]:
    """Synchronous wrapper around ``extract_urls_async`` for non-async callers."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        pass
    else:
        raise RuntimeError(
            "extract_urls() cannot be called inside a running event loop; "
            "await extract_urls_async() instead"
        )
    return asyncio.run(extract_urls_async(urls, config=config, mode=mode))


def extract_url(
    url: str,
    *,
    config: ExtractConfig | None = None,
    mode: ExtractMode | None = None,
) -> ExtractResult:
    """Synchronous wrapper around ``extract_url_async`` for non-async callers."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        pass
    else:
        raise RuntimeError(
            "extract_url() cannot be called inside a running event loop; "
            "await extract_url_async() instead"
        )
    return asyncio.run(extract_url_async(url, config=config, mode=mode))


__all__ = [
    "TlsExtractor",
    "extract_url",
    "extract_url_async",
    "extract_urls",
    "extract_urls_async",
]
