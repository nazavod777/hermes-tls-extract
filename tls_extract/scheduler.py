"""Concurrency scheduler, ref-counted single-flight deduplication, and conditional cache."""

from __future__ import annotations

import asyncio
import contextvars
import functools
import hashlib
import inspect
import json
import random
import sys
import threading
import time
import types
import weakref
from collections import OrderedDict, deque
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Iterable, Mapping, Sequence
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field, replace
from typing import Any, Generic, TypeVar
from urllib.parse import urlsplit, urlunsplit

from tls_extract.models import ExtractConfig, FetchResponse
from tls_extract.policy import has_explicit_challenge_headers, normalize_host

T = TypeVar("T")
R = TypeVar("R")
V = TypeVar("V")

_MISSING = object()
# Cap the deadlock-monitor backoff at 100 ms: this cuts polling frequency ~10x under
# large waiter bursts while leaving ~150 ms of headroom for dependency-graph scanning
# and event-loop jitter within a 250 ms end-to-end deadlock detection budget.
_DEADLOCK_MONITOR_MIN_DELAY_S: float = 0.01
_DEADLOCK_MONITOR_MAX_DELAY_S: float = 0.10


class _WeakLoopMap(Generic[V]):
    """Thread-safe weak map keyed by ``asyncio.AbstractEventLoop`` without GC-finalizer races."""

    def __init__(self, lock: threading.RLock | None = None) -> None:
        self._lock = lock if lock is not None else threading.RLock()
        self._entries: dict[int, tuple[weakref.ref[asyncio.AbstractEventLoop], V]] = {}

    def __setitem__(self, loop: asyncio.AbstractEventLoop, value: V) -> None:
        with self._lock:
            self._entries[id(loop)] = (weakref.ref(loop), value)

    def __getitem__(self, loop: asyncio.AbstractEventLoop) -> V:
        value = self.get(loop, _MISSING)
        if value is _MISSING:
            raise KeyError(loop)
        return value  # type: ignore[return-value]

    def __contains__(self, loop: object) -> bool:
        if not isinstance(loop, asyncio.AbstractEventLoop):
            return False
        return self.get(loop, _MISSING) is not _MISSING

    def __len__(self) -> int:
        with self._lock:
            for ident, (ref, _) in list(self._entries.items()):
                if ref() is None:
                    self._entries.pop(ident, None)
            return len(self._entries)

    def __iter__(self) -> Any:
        return iter(self.keys())

    def get(self, loop: asyncio.AbstractEventLoop, default: Any = None) -> Any:
        with self._lock:
            ident = id(loop)
            pair = self._entries.get(ident)
            if pair is None:
                return default
            ref, value = pair
            alive = ref()
            if alive is None:
                self._entries.pop(ident, None)
                return default
            if alive is not loop:
                return default
            return value

    def pop(self, loop: asyncio.AbstractEventLoop, default: Any = None) -> Any:
        with self._lock:
            ident = id(loop)
            pair = self._entries.get(ident)
            if pair is None:
                return default
            ref, value = pair
            alive = ref()
            if alive is None:
                self._entries.pop(ident, None)
                return default
            if alive is not loop:
                return default
            self._entries.pop(ident, None)
            return value

    def items(self) -> list[tuple[asyncio.AbstractEventLoop, V]]:
        with self._lock:
            out: list[tuple[asyncio.AbstractEventLoop, V]] = []
            for ident, (ref, value) in list(self._entries.items()):
                alive = ref()
                if alive is None:
                    self._entries.pop(ident, None)
                else:
                    out.append((alive, value))
            return out

    def keys(self) -> list[asyncio.AbstractEventLoop]:
        return [loop for loop, _ in self.items()]

    def values(self) -> list[V]:
        return [value for _, value in self.items()]

    def prune(self, *, exclude: asyncio.AbstractEventLoop | None = None) -> None:
        with self._lock:
            for ident, (ref, _) in list(self._entries.items()):
                alive = ref()
                if alive is None or (alive is not exclude and alive.is_closed()):
                    self._entries.pop(ident, None)

_DEFAULT_PORTS = {"http": 80, "https": 443}
_MAX_SEEN_HOSTS = 2048
_UNSET_CANCEL_CHECK = object()
_ACTIVE_CANCEL_CHECK: contextvars.ContextVar[object] = contextvars.ContextVar(
    "tls_extract_active_cancel_check",
    default=_UNSET_CANCEL_CHECK,
)


def resolve_active_cancel_check(
    fallback: Callable[[], bool] | None = None,
) -> Callable[[], bool] | None:
    """Return the scheduler-scoped cancel predicate for the active fetch, or ``fallback``."""
    current = _ACTIVE_CANCEL_CHECK.get()
    if current is _UNSET_CANCEL_CHECK:
        return fallback
    return current  # type: ignore[return-value]


class SchedulerCancelledError(RuntimeError):
    """Raised when cooperative cancellation stops a scheduled fetch or batch item."""


@dataclass
class CacheEntry:
    """Cached HTTP response entry with expiration and conditional validator metadata."""

    key: str
    url: str
    response: FetchResponse
    stored_at: float
    expires_at: float
    etag: str | None = None
    last_modified: str | None = None
    _version: int = 0
    _verified: bool = False
    _unverified_consumers: int = 0


_TASK_TYPE = asyncio.Task
_FUTURE_TYPE = asyncio.Future
_TASK_GROUP_TYPE = getattr(asyncio, "TaskGroup", None)
_TIMEOUT_TYPE = getattr(asyncio, "Timeout", None)
_ACTIVE_OWNER_CHAIN: contextvars.ContextVar[
    tuple[weakref.ReferenceType[asyncio.Task[Any]], ...]
] = contextvars.ContextVar(
    "tls_extract_active_owner_chain",
    default=(),
)
_DIRECT_OWNER_MAP: weakref.WeakKeyDictionary[
    asyncio.Task[Any],
    weakref.ReferenceType[asyncio.Task[Any]],
] = weakref.WeakKeyDictionary()


def resolve_direct_owner_refs() -> list[weakref.ReferenceType[asyncio.Task[Any]]]:
    """Return weakrefs to the current task and any direct isolation-wrapper ancestors."""
    out: list[weakref.ReferenceType[asyncio.Task[Any]]] = []
    seen: set[int] = set()
    cur: asyncio.Task[Any] | None = asyncio.current_task()
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if not cur.done():
            out.append(weakref.ref(cur))
        parent_ref = _DIRECT_OWNER_MAP.get(cur)
        cur = parent_ref() if parent_ref is not None else None
    return out


def resolve_direct_owner_task() -> asyncio.Task[Any] | None:
    """Return the outermost live, non-done direct owner task in ``_DIRECT_OWNER_MAP``."""
    cur: asyncio.Task[Any] | None = asyncio.current_task()
    if cur is None:
        return None
    outer: asyncio.Task[Any] | None = None if cur.done() else cur
    seen: set[int] = {id(cur)}
    while True:
        parent_ref = _DIRECT_OWNER_MAP.get(cur)
        parent = parent_ref() if parent_ref is not None else None
        if parent is None or id(parent) in seen:
            return outer
        seen.add(id(parent))
        if not parent.done():
            outer = parent
        cur = parent


def resolve_active_owner_task() -> asyncio.Task[Any] | None:
    """Return the newest live logical owner task when executing inside an isolated helper task."""
    for ref in _ACTIVE_OWNER_CHAIN.get():
        owner = ref()
        if owner is not None:
            return owner
    return asyncio.current_task()


def resolve_active_owner_tasks() -> set[asyncio.Task[Any]]:
    """Return the current task plus all live, non-done logical owner tasks in the isolation chain."""
    out: set[asyncio.Task[Any]] = set()
    cur = asyncio.current_task()
    if cur is not None and not cur.done():
        out.add(cur)
    for ref in _ACTIVE_OWNER_CHAIN.get():
        owner = ref()
        if owner is not None and not owner.done():
            out.add(owner)
    return out


def resolve_active_owner_refs() -> list[weakref.ReferenceType[asyncio.Task[Any]]]:
    """Return deduplicated weakrefs to live, non-done logical owner tasks in the isolation chain."""
    out: list[weakref.ReferenceType[asyncio.Task[Any]]] = []
    seen: set[int] = set()
    cur = asyncio.current_task()
    if cur is not None and not cur.done():
        seen.add(id(cur))
        out.append(weakref.ref(cur))
    for ref in _ACTIVE_OWNER_CHAIN.get():
        owner = ref()
        if owner is not None and not owner.done() and id(owner) not in seen:
            seen.add(id(owner))
            out.append(ref)
    return out


def _materialize_live_tasks(
    refs: Iterable[weakref.ReferenceType[asyncio.Task[Any]]],
) -> set[asyncio.Task[Any]]:
    out: set[asyncio.Task[Any]] = set()
    for ref in refs:
        task = ref()
        if task is not None and not task.done():
            out.add(task)
    return out


def _is_internal_cancel_frame(frame: Any) -> bool:
    if frame is None:
        return False
    name = frame.f_code.co_name
    if name not in ("_on_task_done", "_on_timeout"):
        return False
    owner = frame.f_locals.get("self")
    if _TASK_GROUP_TYPE is not None and name == "_on_task_done" and isinstance(owner, _TASK_GROUP_TYPE):
        return True
    return bool(_TIMEOUT_TYPE is not None and name == "_on_timeout" and isinstance(owner, _TIMEOUT_TYPE))


def _is_internal_uncancel_frame(frame: Any) -> bool:
    if frame is None:
        return False
    name = frame.f_code.co_name
    if name != "__aexit__":
        return False
    owner = frame.f_locals.get("self")
    if _TASK_GROUP_TYPE is not None and isinstance(owner, _TASK_GROUP_TYPE):
        return True
    return bool(_TIMEOUT_TYPE is not None and isinstance(owner, _TIMEOUT_TYPE))


class _TrackedTask(asyncio.Task[Any]):
    """Task subclass separating external cancellations from TaskGroup and Timeout internals."""

    def __init__(
        self,
        coro: Coroutine[Any, Any, Any],
        *,
        loop: asyncio.AbstractEventLoop | None = None,
        name: str | None = None,
        context: contextvars.Context | None = None,
    ) -> None:
        self._external_cancels = 0
        super().__init__(coro, loop=loop, name=name, context=context)

    def cancel(self, msg: Any = None) -> bool:
        res = super().cancel(msg)
        if res:
            try:
                caller = sys._getframe(1)
            except ValueError:
                caller = None
            if not _is_internal_cancel_frame(caller):
                self._external_cancels += 1
        return res

    def uncancel(self) -> int:
        res = super().uncancel()
        try:
            caller = sys._getframe(1)
        except ValueError:
            caller = None
        if not _is_internal_uncancel_frame(caller) and self._external_cancels > 0:
            self._external_cancels -= 1
        self._external_cancels = min(self._external_cancels, res)
        return res


def _create_tracked_task(
    loop: asyncio.AbstractEventLoop,
    coro: Coroutine[Any, Any, Any],
) -> asyncio.Task[Any]:
    if loop.get_task_factory() is None:
        return _TrackedTask(coro, loop=loop)
    return loop.create_task(coro)


def _has_pending_cancel(task: Any) -> bool:
    if task is None:
        return False
    if getattr(task, "_must_cancel", False):
        return True
    waiter = getattr(task, "_fut_waiter", None)
    return waiter is not None and bool(waiter.cancelled())


def _task_cancelling_count(task: Any) -> int:
    if task is None:
        return 0
    if isinstance(task, _TrackedTask):
        return task._external_cancels
    cancelling_fn = getattr(task, "cancelling", None)
    return int(cancelling_fn()) if callable(cancelling_fn) else 0


def _is_task_cancelling(task: Any) -> bool:
    if task is None:
        return False
    if isinstance(task, _TrackedTask):
        return task._external_cancels > 0
    return _has_pending_cancel(task) or _task_cancelling_count(task) > 0


async def _run_isolated_on_untracked_task(
    owner_task: Any,
    coro: Coroutine[Any, Any, R],
    *,
    on_inner_task: Callable[[asyncio.Task[Any] | None], None] | None = None,
) -> R:
    """Isolate ``coro`` on a ``_TrackedTask`` when running under an untracked task factory."""
    if (
        owner_task is None
        or isinstance(owner_task, _TrackedTask)
        or not callable(getattr(owner_task, "cancelling", None))
    ):
        if owner_task is not None:
            prev_chain = tuple(ref for ref in _ACTIVE_OWNER_CHAIN.get() if ref() is not None)
            fast_token: contextvars.Token[tuple[weakref.ReferenceType[asyncio.Task[Any]], ...]] | None = (
                _ACTIVE_OWNER_CHAIN.set((weakref.ref(owner_task), *prev_chain))
            )
            owner_task = None
            try:
                return await coro
            finally:
                if fast_token is not None:
                    _ACTIVE_OWNER_CHAIN.reset(fast_token)
                    fast_token = None
                prev_chain = ()
                coro = None  # type: ignore[assignment]
        owner_task = None
        return await coro
    if _is_task_cancelling(owner_task):
        coro.close()
        coro = None  # type: ignore[assignment]
        owner_task = None
        raise asyncio.CancelledError()
    loop = asyncio.get_running_loop()
    owner_ref: weakref.ReferenceType[asyncio.Task[Any]] | None = weakref.ref(owner_task)
    prev_chain = tuple(ref for ref in _ACTIVE_OWNER_CHAIN.get() if ref() is not None)
    token: contextvars.Token[tuple[weakref.ReferenceType[asyncio.Task[Any]], ...]] | None = (
        _ACTIVE_OWNER_CHAIN.set((owner_ref, *prev_chain))
    )
    try:
        inner: asyncio.Task[R] | None = _TrackedTask(coro, loop=loop)
    finally:
        if token is not None:
            _ACTIVE_OWNER_CHAIN.reset(token)
            token = None
        prev_chain = ()
        coro = None  # type: ignore[assignment]
        owner_task = None
    assert inner is not None
    if owner_ref is not None:
        _DIRECT_OWNER_MAP[inner] = owner_ref
        owner_ref = None
    inner_exc: BaseException | None = None
    try:
        if on_inner_task is not None:
            on_inner_task(inner)
        return await asyncio.shield(inner)
    except asyncio.CancelledError:
        if not inner.done() and not _is_task_cancelling(inner):
            inner.cancel()
        await _await_task_settled(inner)
        if inner.done() and not inner.cancelled():
            inner_exc = inner.exception()
            if inner_exc is not None:
                raise inner_exc
        raise
    finally:
        _DIRECT_OWNER_MAP.pop(inner, None)
        if on_inner_task is not None:
            on_inner_task(None)
        owner_ref = None
        inner = None
        inner_exc = None
        on_inner_task = None


@dataclass
class _InflightEntry:
    key: str
    task: asyncio.Task[FetchResponse] | None = None
    inner_task: asyncio.Task[Any] | None = None
    waiters: int = 0
    cancel_checks: dict[object, tuple[contextvars.Context | None, Callable[[], bool] | None]] = field(
        default_factory=dict
    )
    waiter_errors: dict[object, BaseException] = field(default_factory=dict)
    cancelling: bool = False
    on_cancel: Callable[[], None] | None = None
    cache_version: int | None = None
    track_unverified: bool = False
    owns_flight_lease: bool = False

    def is_task_cancelling(self) -> bool:
        return (self.task is not None and _is_task_cancelling(self.task)) or (
            self.inner_task is not None and _is_task_cancelling(self.inner_task)
        )

    def _check_waiter_cancelled(
        self,
        token: object,
        ctx: contextvars.Context | None,
        check: Callable[[], bool] | None,
    ) -> bool:
        if token in self.waiter_errors:
            return True
        if check is None:
            return False
        try:
            return bool(ctx.run(check)) if ctx is not None else bool(check())
        except (Exception, asyncio.CancelledError) as exc:  # noqa: BLE001 — isolate predicate error to owning waiter
            self.waiter_errors[token] = exc
            return True

    def all_waiters_cancelled(self, *, short_circuit: bool = False) -> bool:
        if self.cancelling:
            return True
        if self.is_task_cancelling():
            self.cancelling = True
            on_cancel = self.on_cancel
            if on_cancel is not None:
                self.on_cancel = None
                on_cancel()
            return True
        if not self.cancel_checks:
            return False
        all_gone = True
        # Evaluate every waiter on poll checks so one broken predicate never crashes healthy siblings.
        if short_circuit:
            try:
                for tok, (ctx, check) in self.cancel_checks.items():
                    if not self._check_waiter_cancelled(tok, ctx, check):
                        all_gone = False
                        break
            except RuntimeError:
                all_gone = True
                for tok, (ctx, check) in list(self.cancel_checks.items()):
                    if not self._check_waiter_cancelled(tok, ctx, check):
                        all_gone = False
                        break
        else:
            for tok, (ctx, check) in list(self.cancel_checks.items()):
                if not self._check_waiter_cancelled(tok, ctx, check):
                    all_gone = False
        if not all_gone:
            if self.is_task_cancelling():
                self.cancelling = True
                on_cancel = self.on_cancel
                if on_cancel is not None:
                    self.on_cancel = None
                    on_cancel()
                return True
            return False
        self.cancelling = True
        on_cancel = self.on_cancel
        if on_cancel is not None:
            self.on_cancel = None
            on_cancel()
        return True


@dataclass
class _HostSemaphoreEntry:
    semaphore: asyncio.Semaphore
    active: int = 0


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


async def _await_task_settled(task: asyncio.Task[Any]) -> None:
    """Wait until ``task`` finishes, shielding cleanup from nested cancellation."""
    try:
        while not task.done():
            try:
                await _wait_done_neutral(task)
            except asyncio.CancelledError:
                continue
        if task.done() and not task.cancelled():
            task.exception()
    finally:
        task = None  # type: ignore[assignment]


def _notify_reentrant_waiters(state: _LoopState) -> None:
    if not state.reentrant_waiters:
        return
    waiters = state.reentrant_waiters
    state.reentrant_waiters = []
    for waiter in waiters:
        if not waiter.done():
            waiter.set_result(None)


def _add_waiting_edge(
    state: _LoopState,
    waiter_refs: Iterable[weakref.ReferenceType[asyncio.Task[Any]]],
    target: asyncio.Task[Any],
    *,
    edge_map: weakref.WeakKeyDictionary[
        asyncio.Task[Any],
        weakref.WeakKeyDictionary[asyncio.Task[Any], int],
    ]
    | None = None,
    cleanups: weakref.WeakKeyDictionary[
        asyncio.Task[Any],
        Callable[[asyncio.Future[Any]], None],
    ]
    | None = None,
) -> bool:
    if target.done():
        return False
    target_map = state.waiting_active if edge_map is None else edge_map
    cleanup_map = state.waiting_active_cleanups if cleanups is None else cleanups
    added = False
    state_ref: weakref.ReferenceType[_LoopState] | None = None
    is_direct = edge_map is not None
    for ref in waiter_refs:
        waiter = ref()
        if waiter is None or waiter is target or waiter.done():
            continue
        targets = target_map.get(waiter)
        if targets is None:
            targets = weakref.WeakKeyDictionary()
            target_map[waiter] = targets
            if state_ref is None:
                state_ref = weakref.ref(state)

            def _on_waiter_done(
                done_waiter: asyncio.Future[Any],
                _state_ref: weakref.ReferenceType[_LoopState] = state_ref,
                _is_direct: bool = is_direct,
            ) -> None:
                st = _state_ref()
                if st is not None:
                    em = st.direct_waiting if _is_direct else st.waiting_active
                    cm = st.direct_waiting_cleanups if _is_direct else st.waiting_active_cleanups
                    old_targets = em.pop(done_waiter, None)  # type: ignore[arg-type]
                    cm.pop(done_waiter, None)  # type: ignore[arg-type]
                    if _is_direct and old_targets:
                        for tgt in list(old_targets):
                            rev_w = st.direct_waiting_rev.get(tgt)
                            if rev_w is not None:
                                rev_w.pop(done_waiter, None)  # type: ignore[arg-type]
                                if not rev_w:
                                    st.direct_waiting_rev.pop(tgt, None)

            waiter.add_done_callback(_on_waiter_done)
            cleanup_map[waiter] = _on_waiter_done
        prev = targets.get(target, 0)
        targets[target] = prev + 1
        if is_direct:
            rev_waiters = state.direct_waiting_rev.get(target)
            if rev_waiters is None:
                rev_waiters = weakref.WeakKeyDictionary()
                state.direct_waiting_rev[target] = rev_waiters
            rev_waiters[waiter] = rev_waiters.get(waiter, 0) + 1
        if prev == 0:
            added = True
    return added


def _remove_waiting_edge(
    state: _LoopState,
    waiter_refs: Iterable[weakref.ReferenceType[asyncio.Task[Any]]],
    target: asyncio.Task[Any],
    *,
    edge_map: weakref.WeakKeyDictionary[
        asyncio.Task[Any],
        weakref.WeakKeyDictionary[asyncio.Task[Any], int],
    ]
    | None = None,
    cleanups: weakref.WeakKeyDictionary[
        asyncio.Task[Any],
        Callable[[asyncio.Future[Any]], None],
    ]
    | None = None,
) -> None:
    target_map = state.waiting_active if edge_map is None else edge_map
    cleanup_map = state.waiting_active_cleanups if cleanups is None else cleanups
    is_direct = edge_map is not None
    for ref in waiter_refs:
        waiter = ref()
        if waiter is None or waiter is target:
            continue
        if is_direct:
            rev_waiters = state.direct_waiting_rev.get(target)
            if rev_waiters is not None and waiter in rev_waiters:
                nxt_rev = rev_waiters[waiter] - 1
                if nxt_rev <= 0:
                    rev_waiters.pop(waiter, None)
                    if not rev_waiters:
                        state.direct_waiting_rev.pop(target, None)
                else:
                    rev_waiters[waiter] = nxt_rev
        targets = target_map.get(waiter)
        if targets is not None and target in targets:
            next_count = targets[target] - 1
            if next_count <= 0:
                targets.pop(target, None)
                if not targets:
                    target_map.pop(waiter, None)
                    cb = cleanup_map.pop(waiter, None)
                    if cb is not None:
                        waiter.remove_done_callback(cb)
            else:
                targets[target] = next_count


def _get_freevar(fn: types.FunctionType, name: str) -> Any:
    closure = fn.__closure__
    freevars = fn.__code__.co_freevars
    if closure and name in freevars:
        try:
            return closure[freevars.index(name)].cell_contents
        except ValueError:
            return None
    return None


def _reaches_any_task_via_callbacks(
    seeds: Iterable[asyncio.Task[Any]],
    target_pred: Callable[[asyncio.Task[Any]], bool],
    *,
    direct_waiting_rev: Mapping[Any, Any] | None = None,
    include_wait_active: bool = False,
    ignore_timed_waits: bool = False,
) -> bool:
    """Return True if any task matching ``target_pred`` is reachable forward from ``seeds``."""
    q: deque[asyncio.Future[Any]] | None = None
    seen: set[int] | None = None
    cur_fut: asyncio.Future[Any] | None = None
    cb_entry: Any = None
    cb: Any = None
    self_obj: Any = None
    outer_fut: asyncio.Future[Any] | None = None
    and_futs: list[asyncio.Future[Any]] | None = None
    or_entries: list[tuple[asyncio.Future[Any], int, int]] | None = None
    or_fut: asyncio.Future[Any] | None = None
    seen_as_completed: set[int] | None = None
    rev_map: Any = None
    waiter_u: asyncio.Task[Any] | None = None
    owner_ref: weakref.ReferenceType[asyncio.Task[Any]] | None = None
    owner_t: asyncio.Task[Any] | None = None
    try:
        seed_list = [s for s in seeds if not s.done()]
        if not seed_list:
            return False
        q = deque(seed_list)
        seen = {id(s) for s in seed_list}
        seen_as_completed = set()
        while q:
            cur_fut = q.popleft()
            if isinstance(cur_fut, _TASK_TYPE):
                if direct_waiting_rev is not None:
                    rev_map = direct_waiting_rev.get(cur_fut)
                    if rev_map:
                        for waiter_u in list(rev_map):
                            if not waiter_u.done():
                                if target_pred(waiter_u):
                                    return True
                                if id(waiter_u) not in seen:
                                    seen.add(id(waiter_u))
                                    q.append(waiter_u)
                        waiter_u = None
                    rev_map = None
                owner_ref = _DIRECT_OWNER_MAP.get(cur_fut)
                if owner_ref is not None:
                    owner_t = owner_ref()
                    owner_ref = None
                    if owner_t is not None and not owner_t.done():
                        if target_pred(owner_t):
                            return True
                        if id(owner_t) not in seen:
                            seen.add(id(owner_t))
                            q.append(owner_t)
                    owner_t = None
            for cb_entry in getattr(cur_fut, "_callbacks", None) or ():
                cb = cb_entry[0] if isinstance(cb_entry, tuple) else cb_entry
                self_obj = getattr(cb, "__self__", None)
                if (
                    isinstance(self_obj, _TASK_TYPE)
                    and not self_obj.done()
                    and getattr(self_obj, "_fut_waiter", None) is cur_fut
                ):
                    if target_pred(self_obj):
                        return True
                    if id(self_obj) not in seen:
                        seen.add(id(self_obj))
                        q.append(self_obj)
                self_obj = None
            cb = None
            cb_entry = None
            and_futs, or_entries = _iter_future_edges(
                cur_fut,
                include_wait_active=include_wait_active,
                ignore_timed_waits=ignore_timed_waits,
                inspect_combinators=False,
                gather_cache=None,
                seen_as_completed=seen_as_completed,
                as_completed_refs=None,
            )
            for outer_fut in and_futs:
                if not outer_fut.done() and id(outer_fut) not in seen:
                    seen.add(id(outer_fut))
                    q.append(outer_fut)
            outer_fut = None
            for or_fut, _, _ in or_entries:
                if not or_fut.done() and id(or_fut) not in seen:
                    seen.add(id(or_fut))
                    q.append(or_fut)
            or_fut = None
            and_futs = None
            or_entries = None
        return False
    finally:
        seen_as_completed = None
        or_entries = None
        and_futs = None
        or_fut = None
        owner_t = None
        owner_ref = None
        waiter_u = None
        rev_map = None
        outer_fut = None
        self_obj = None
        cb = None
        cb_entry = None
        cur_fut = None
        seen = None
        q = None


def _reaches_via_direct_waiting(
    start: asyncio.Task[Any],
    targets: set[asyncio.Task[Any]],
    direct_waiting: Mapping[Any, Any],
) -> bool:
    if start in targets:
        return True
    seen: set[asyncio.Task[Any]] = {start}
    q: deque[asyncio.Task[Any]] = deque([start])
    while q:
        cur = q.popleft()
        nxt_map = direct_waiting.get(cur)
        if not nxt_map:
            continue
        for nxt in list(nxt_map):
            if nxt.done():
                continue
            if nxt in targets:
                return True
            if nxt not in seen:
                seen.add(nxt)
                q.append(nxt)
    return False


def _collect_active_timeouts_for_task(
    loop: asyncio.AbstractEventLoop,
    task: asyncio.Task[Any],
) -> list[Any]:
    out: list[Any] = []
    if _TIMEOUT_TYPE is None or task.done():
        return out
    cb: Any = None
    self_obj: Any = None
    try:
        scheduled = getattr(loop, "_scheduled", None)
        if not scheduled:
            return out
        for h in scheduled:
            if getattr(h, "_cancelled", False):
                continue
            cb = getattr(h, "_callback", None)
            if isinstance(cb, types.MethodType) and cb.__name__ == "_on_timeout":
                self_obj = cb.__self__
                if (
                    isinstance(self_obj, _TIMEOUT_TYPE)
                    and getattr(self_obj, "_task", None) is task
                ):
                    out.append(self_obj)
                self_obj = None
            cb = None
        return out
    finally:
        self_obj = None
        cb = None


def _collect_active_inner_timeout_tasks(
    loop: asyncio.AbstractEventLoop,
    state: _LoopState | None,
) -> set[asyncio.Task[Any]]:
    out: set[asyncio.Task[Any]] = set()
    if _TIMEOUT_TYPE is None:
        return out
    cb: Any = None
    self_obj: Any = None
    tk: Any = None
    outers: Any = None
    try:
        for container_name in ("_scheduled", "_ready"):
            container = getattr(loop, container_name, None)
            if not container:
                continue
            for h in list(container):
                if getattr(h, "_cancelled", False):
                    continue
                cb = getattr(h, "_callback", None)
                if isinstance(cb, types.MethodType) and cb.__name__ == "_on_timeout":
                    self_obj = cb.__self__
                    if isinstance(self_obj, _TIMEOUT_TYPE):
                        tk = getattr(self_obj, "_task", None)
                        if isinstance(tk, _TASK_TYPE) and not tk.done():
                            outers = state.outer_timeouts.get(tk) if state is not None else None
                            if outers is None or self_obj not in outers:
                                out.add(tk)
                            outers = None
                        tk = None
                    self_obj = None
                cb = None
        return out
    finally:
        outers = None
        tk = None
        self_obj = None
        cb = None


def _iter_future_edges(
    fut: asyncio.Future[Any],
    *,
    include_wait_active: bool,
    ignore_timed_waits: bool = False,
    inspect_combinators: bool = True,
    gather_cache: dict[int, tuple[asyncio.Future[Any], int, bool] | None] | None = None,
    seen_as_completed: set[int] | None = None,
    as_completed_refs: list[tuple[Any, Any]] | None = None,
) -> tuple[list[asyncio.Future[Any]], list[tuple[asyncio.Future[Any], int, int]]]:
    and_futs: list[asyncio.Future[Any]] = []
    or_entries: list[tuple[asyncio.Future[Any], int, int]] = []
    for cb_entry in getattr(fut, "_callbacks", None) or ():
        cb = cb_entry[0] if isinstance(cb_entry, tuple) else cb_entry
        if isinstance(cb, functools.partial):
            func = cb.func
            fmod = getattr(func, "__module__", None)
            fqname = getattr(func, "__qualname__", None)
            if fmod == "asyncio.tasks" and fqname == "_release_waiter":
                if ignore_timed_waits and not (
                    isinstance(fut, _TASK_TYPE) and _is_task_cancelling(fut)
                ):
                    continue
                args = cb.args
                if (
                    isinstance(args, tuple)
                    and len(args) >= 1
                    and isinstance(args[0], _FUTURE_TYPE)
                ):
                    and_futs.append(args[0])
            elif fmod == "asyncio.futures" and fqname in ("_call_set_state", "_set_state"):
                args = cb.args
                if (
                    isinstance(args, tuple)
                    and len(args) >= 1
                    and isinstance(args[0], _FUTURE_TYPE)
                ):
                    and_futs.append(args[0])
        elif isinstance(cb, types.FunctionType):
            cmod = cb.__module__
            cqname = cb.__qualname__
            if cmod == "asyncio.tasks" and cqname == "shield.<locals>._inner_done_callback":
                val = _get_freevar(cb, "outer")
                if isinstance(val, _FUTURE_TYPE):
                    and_futs.append(val)
            elif cmod == "asyncio.tasks" and cqname == "gather.<locals>._done_callback":
                if not inspect_combinators or not ignore_timed_waits:
                    outer = _get_freevar(cb, "outer")
                    if isinstance(outer, _FUTURE_TYPE) and not outer.done():
                        and_futs.append(outer)
                    continue
                if gather_cache is not None:
                    cb_id = id(cb)
                    if cb_id in gather_cache:
                        g_info = gather_cache[cb_id]
                    else:
                        g_info = _inspect_gather_callback(cb)
                        gather_cache[cb_id] = g_info
                else:
                    g_info = _inspect_gather_callback(cb)
                if g_info is not None:
                    outer, pending_children, has_pending_exception = g_info
                    if has_pending_exception:
                        continue
                    if pending_children > 1:
                        or_entries.append((outer, pending_children, 1))
                    else:
                        and_futs.append(outer)
                    continue
                outer = _get_freevar(cb, "outer")
                if isinstance(outer, _FUTURE_TYPE) and not outer.done():
                    and_futs.append(outer)
            elif cmod == "asyncio.tasks" and cqname == "_wait.<locals>._on_completion":
                timeout_handle = _get_freevar(cb, "timeout_handle")
                if (
                    ignore_timed_waits
                    and timeout_handle is not None
                    and not timeout_handle.cancelled()
                ):
                    continue
                waiter = _get_freevar(cb, "waiter")
                if isinstance(waiter, _FUTURE_TYPE) and not waiter.done():
                    return_when = _get_freevar(cb, "return_when")
                    if return_when in (asyncio.FIRST_COMPLETED, asyncio.FIRST_EXCEPTION):
                        counter = _get_freevar(cb, "counter")
                        if isinstance(counter, int) and counter > 0:
                            or_entries.append((waiter, counter, 1))
                    else:
                        and_futs.append(waiter)
            elif cmod == "asyncio.tasks" and cqname == "as_completed.<locals>._on_completion":
                timeout_handle = _get_freevar(cb, "timeout_handle")
                if (
                    ignore_timed_waits
                    and timeout_handle is not None
                    and not timeout_handle.cancelled()
                ):
                    continue
                done_q = _get_freevar(cb, "done")
                if inspect_combinators:
                    if as_completed_refs is not None:
                        as_completed_refs.append((done_q, _get_freevar(cb, "todo")))
                elif isinstance(done_q, asyncio.Queue):
                    qid = id(done_q)
                    if seen_as_completed is None or qid not in seen_as_completed:
                        if seen_as_completed is not None:
                            seen_as_completed.add(qid)
                        for g in getattr(done_q, "_getters", None) or ():
                            if isinstance(g, _FUTURE_TYPE) and not g.done():
                                or_entries.append((g, 1, 1))
            elif cmod == __name__ and (
                cqname == "_wait_done_neutral.<locals>._on_done"
                or (
                    include_wait_active
                    and cqname == "_wait_done_or_reentrant_notify.<locals>._on_done"
                )
            ):
                val = _get_freevar(cb, "done_fut")
                if isinstance(val, _FUTURE_TYPE):
                    and_futs.append(val)
        elif isinstance(cb, types.MethodType):
            self_obj = cb.__self__
            if (
                _TASK_GROUP_TYPE is not None
                and isinstance(self_obj, _TASK_GROUP_TYPE)
                and cb.__name__ == "_on_task_done"
            ):
                on_completed_fut = getattr(self_obj, "_on_completed_fut", None)
                if isinstance(on_completed_fut, _FUTURE_TYPE) and not on_completed_fut.done():
                    and_futs.append(on_completed_fut)
            else:
                self_cls = type(self_obj)
                if (
                    self_cls.__module__ == "asyncio.tasks"
                    and self_cls.__qualname__ == "_AsCompletedIterator"
                    and cb.__name__ in ("_handle_completion", "_on_completion")
                ):
                    timeout_handle = getattr(self_obj, "_timeout_handle", None)
                    if (
                        ignore_timed_waits
                        and timeout_handle is not None
                        and not timeout_handle.cancelled()
                    ):
                        continue
                    done_q = getattr(self_obj, "_done", None)
                    if inspect_combinators:
                        if as_completed_refs is not None:
                            as_completed_refs.append((done_q, getattr(self_obj, "_todo", None)))
                    elif isinstance(done_q, asyncio.Queue):
                        qid = id(done_q)
                        if seen_as_completed is None or qid not in seen_as_completed:
                            if seen_as_completed is not None:
                                seen_as_completed.add(qid)
                            for g in getattr(done_q, "_getters", None) or ():
                                if isinstance(g, _FUTURE_TYPE) and not g.done():
                                    or_entries.append((g, 1, 1))
    return and_futs, or_entries


_OrWaitPool = tuple[tuple[asyncio.Future[Any], ...], tuple[tuple[asyncio.Future[Any], int], ...]]


def _inspect_gather_callback(
    cb: Any,
) -> tuple[asyncio.Future[Any], int, bool] | None:
    if not (
        isinstance(cb, types.FunctionType)
        and cb.__module__ == "asyncio.tasks"
        and cb.__qualname__ == "gather.<locals>._done_callback"
    ):
        return None
    outer = _get_freevar(cb, "outer")
    if not isinstance(outer, _FUTURE_TYPE) or outer.done():
        return None
    if bool(_get_freevar(cb, "return_exceptions")):
        return None
    children = _get_freevar(cb, "children")
    pending_children = 0
    has_pending_exception = False
    if isinstance(children, (list, tuple)):
        seen_c: set[int] = set()
        for c in children:
            cid = id(c)
            if cid in seen_c:
                continue
            seen_c.add(cid)
            if isinstance(c, _FUTURE_TYPE):
                if c.done():
                    if c.cancelled() or c.exception() is not None:
                        has_pending_exception = True
                else:
                    pending_children += 1
    else:
        nfuts = _get_freevar(cb, "nfuts")
        nfinished = _get_freevar(cb, "nfinished")
        if isinstance(nfuts, int) and isinstance(nfinished, int):
            pending_children = max(0, nfuts - nfinished)
    return (outer, pending_children, has_pending_exception)


_MAX_TRANSITION_YIELDS = 16


def _extract_unstarted_as_completed_queue(task: asyncio.Task[Any]) -> asyncio.Queue[Any] | None:
    """Return the Queue owned by an unstarted ``as_completed`` ``_wait_for_one`` task, if any."""
    coro: Any = None
    frame: Any = None
    code: Any = None
    self_obj: Any = None
    done_q: Any = None
    try:
        if task.done() or getattr(task, "_fut_waiter", None) is not None:
            return None
        coro = task.get_coro()
        if (
            not isinstance(coro, types.CoroutineType)
            or inspect.getcoroutinestate(coro) != inspect.CORO_CREATED
        ):
            return None
        frame = getattr(coro, "cr_frame", None)
        code = getattr(coro, "cr_code", None)
        if frame is None or code is None:
            return None
        qname = getattr(code, "co_qualname", None)
        if qname == "as_completed.<locals>._wait_for_one":
            if frame.f_globals.get("__name__") != "asyncio.tasks":
                return None
            done_q = frame.f_locals.get("done")
        elif qname == "_AsCompletedIterator._wait_for_one":
            self_obj = frame.f_locals.get("self")
            self_cls = type(self_obj)
            if (
                self_cls.__module__ != "asyncio.tasks"
                or self_cls.__qualname__ != "_AsCompletedIterator"
            ):
                return None
            done_q = getattr(self_obj, "_done", None)
        else:
            return None
        return done_q if isinstance(done_q, asyncio.Queue) else None
    finally:
        done_q = None
        self_obj = None
        code = None
        frame = None
        coro = None


def _any_task_transitioning(
    loop: asyncio.AbstractEventLoop,
    tasks: Sequence[asyncio.Task[Any]],
    *,
    self_ids: set[int],
    or_as_blocking: bool = False,
) -> bool:
    """Return True if any task in ``tasks`` or its wait-subtree is runnable, waking, or cancelling."""
    and_edges: list[tuple[asyncio.Future[Any], asyncio.Future[Any]]] | None = None
    or_pools: list[_OrWaitPool] | None = None
    fwd: dict[int, list[asyncio.Future[Any]]] | None = None
    consumer_pools: dict[int, list[int]] | None = None
    visited_pools: set[int] | None = None
    watched_ids: set[int] | None = None
    q: deque[asyncio.Future[Any]] | None = None
    ready: Any = None
    scheduled: Any = None
    pending_handles: list[Any] | None = None
    ready_futs: list[asyncio.Future[Any]] | None = None
    ready_q: deque[asyncio.Future[Any]] | None = None
    seen_ready: set[int] | None = None
    seen_ac: set[int] | None = None
    and_futs: list[asyncio.Future[Any]] | None = None
    or_entries: list[tuple[asyncio.Future[Any], int, int]] | None = None
    node: asyncio.Future[Any] | None = None
    cur_r: asyncio.Future[Any] | None = None
    fw: Any = None
    h: Any = None
    cb: Any = None
    h_args: Any = None
    outer: Any = None
    waiter: Any = None
    done_q: Any = None
    tk: Any = None
    self_obj: Any = None
    self_cls: Any = None
    fin: Any = None
    w: Any = None
    oc: Any = None
    cb_entry: Any = None
    live_seeds: list[asyncio.Task[Any]] | None = None
    try:
        live_seeds = [t for t in tasks if not t.done() and id(t) not in self_ids]
        if not live_seeds:
            return False
        for t in live_seeds:
            fw = getattr(t, "_fut_waiter", None)
            if (
                fw is None
                or (isinstance(fw, _FUTURE_TYPE) and fw.done())
                or _has_pending_cancel(t)
            ):
                return True
        fw = None
        and_edges, or_pools = _collect_runtime_wait_graph(
            loop,
            include_wait_active=True,
            ignore_timed_waits=False,
            or_as_blocking=or_as_blocking,
        )
        fwd = {}
        for u, v in and_edges:
            if id(u) in self_ids or id(v) in self_ids:
                continue
            lst = fwd.get(id(u))
            if lst is None:
                lst = []
                fwd[id(u)] = lst
            lst.append(v)
        and_edges = None
        consumer_pools = {}
        for pid, (_members, consumers) in enumerate(or_pools):
            for g, _thr in consumers:
                gid = id(g)
                if gid in self_ids:
                    continue
                plst = consumer_pools.get(gid)
                if plst is None:
                    plst = []
                    consumer_pools[gid] = plst
                plst.append(pid)
        watched_ids = {id(t) for t in live_seeds}
        q = deque(live_seeds)
        live_seeds = []
        visited_pools = set()
        while q:
            node = q.popleft()
            nid = id(node)
            if nid in self_ids:
                continue
            if node.done():
                return True
            if isinstance(node, _TASK_TYPE):
                fw = getattr(node, "_fut_waiter", None)
                if (
                    fw is None
                    or (isinstance(fw, _FUTURE_TYPE) and fw.done())
                    or _has_pending_cancel(node)
                ):
                    return True
                if isinstance(fw, _FUTURE_TYPE):
                    fw_id = id(fw)
                    if fw_id not in self_ids and fw_id not in watched_ids:
                        watched_ids.add(fw_id)
                        q.append(fw)
                fw = None
            for nxt in fwd.get(nid, ()):
                nxt_id = id(nxt)
                if nxt_id not in self_ids and nxt_id not in watched_ids:
                    watched_ids.add(nxt_id)
                    q.append(nxt)
            for pid in consumer_pools.get(nid, ()):
                if pid in visited_pools:
                    continue
                visited_pools.add(pid)
                for m in or_pools[pid][0]:
                    mid = id(m)
                    if mid not in self_ids and mid not in watched_ids:
                        watched_ids.add(mid)
                        q.append(m)
        node = None
        fwd = None
        consumer_pools = None
        visited_pools = None
        or_pools = None
        q = None
        ready = getattr(loop, "_ready", None)
        scheduled = getattr(loop, "_scheduled", None)
        pending_handles = []
        if ready:
            pending_handles.extend(ready)
        if scheduled:
            first_when = getattr(scheduled[0], "_when", None)
            if isinstance(first_when, (int, float)):
                now = loop.time()
                if first_when <= now:
                    for h in list(scheduled):
                        hw = getattr(h, "_when", None)
                        if isinstance(hw, (int, float)) and hw <= now:
                            pending_handles.append(h)
                    h = None
        if not pending_handles or not watched_ids:
            return False
        ready_futs = []
        for h in pending_handles:
            if h.cancelled():
                continue
            h_args = getattr(h, "_args", ())
            if (
                isinstance(h_args, tuple)
                and h_args
                and isinstance(h_args[0], _FUTURE_TYPE)
            ):
                ready_futs.append(h_args[0])
            cb = getattr(h, "_callback", None)
            while isinstance(cb, functools.partial):
                if (
                    isinstance(cb.args, tuple)
                    and cb.args
                    and isinstance(cb.args[0], _FUTURE_TYPE)
                ):
                    ready_futs.append(cb.args[0])
                cb = cb.func
            if isinstance(cb, types.FunctionType):
                if cb.__module__ == "asyncio.tasks":
                    cqname = cb.__qualname__
                    if cqname in (
                        "gather.<locals>._done_callback",
                        "shield.<locals>._inner_done_callback",
                    ):
                        outer = _get_freevar(cb, "outer")
                        if isinstance(outer, _FUTURE_TYPE):
                            ready_futs.append(outer)
                        outer = None
                    elif cqname == "_wait.<locals>._on_completion":
                        waiter = _get_freevar(cb, "waiter")
                        if isinstance(waiter, _FUTURE_TYPE):
                            ready_futs.append(waiter)
                        waiter = None
                    elif cqname in (
                        "as_completed.<locals>._on_completion",
                        "as_completed.<locals>._on_timeout",
                    ):
                        done_q = _get_freevar(cb, "done")
                        if isinstance(done_q, asyncio.Queue):
                            for w in getattr(done_q, "_getters", None) or ():
                                if isinstance(w, _FUTURE_TYPE) and not w.done():
                                    ready_futs.append(w)
                            w = None
                        done_q = None
            elif cb is not None:
                self_obj = getattr(cb, "__self__", None)
                if self_obj is not None:
                    cb_name = getattr(cb, "__name__", None)
                    if isinstance(self_obj, _FUTURE_TYPE):
                        if (
                            cb_name
                            in (
                                "_step",
                                "_wakeup",
                                "task_wakeup",
                                "set_result",
                                "set_exception",
                                "cancel",
                            )
                            or type(cb).__name__ == "TaskStepMethWrapper"
                        ):
                            ready_futs.append(self_obj)
                    elif (isinstance(self_obj, asyncio.Event) and cb_name == "set") or (
                        isinstance(
                            self_obj,
                            (asyncio.Lock, asyncio.Semaphore, asyncio.Condition),
                        )
                        and cb_name in ("release", "notify", "notify_all")
                    ):
                        for w in getattr(self_obj, "_waiters", None) or ():
                            if isinstance(w, _FUTURE_TYPE) and not w.done():
                                ready_futs.append(w)
                        w = None
                    elif isinstance(self_obj, asyncio.Queue):
                        if cb_name == "put_nowait":
                            for w in getattr(self_obj, "_getters", None) or ():
                                if isinstance(w, _FUTURE_TYPE) and not w.done():
                                    ready_futs.append(w)
                            w = None
                        elif cb_name == "shutdown":
                            for w in getattr(self_obj, "_getters", None) or ():
                                if isinstance(w, _FUTURE_TYPE) and not w.done():
                                    ready_futs.append(w)
                            for w in getattr(self_obj, "_putters", None) or ():
                                if isinstance(w, _FUTURE_TYPE) and not w.done():
                                    ready_futs.append(w)
                            fin = getattr(self_obj, "_finished", None)
                            if isinstance(fin, asyncio.Event):
                                for w in getattr(fin, "_waiters", None) or ():
                                    if isinstance(w, _FUTURE_TYPE) and not w.done():
                                        ready_futs.append(w)
                            w = None
                            fin = None
                        elif cb_name == "get_nowait":
                            for w in getattr(self_obj, "_putters", None) or ():
                                if isinstance(w, _FUTURE_TYPE) and not w.done():
                                    ready_futs.append(w)
                            w = None
                        elif cb_name == "task_done":
                            fin = getattr(self_obj, "_finished", None)
                            if isinstance(fin, asyncio.Event):
                                for w in getattr(fin, "_waiters", None) or ():
                                    if isinstance(w, _FUTURE_TYPE) and not w.done():
                                        ready_futs.append(w)
                                w = None
                            fin = None
                    elif (
                        _TIMEOUT_TYPE is not None
                        and isinstance(self_obj, _TIMEOUT_TYPE)
                        and cb_name == "_on_timeout"
                    ):
                        tk = getattr(self_obj, "_task", None)
                        if isinstance(tk, _FUTURE_TYPE) and not tk.done():
                            ready_futs.append(tk)
                        tk = None
                    elif (
                        _TASK_GROUP_TYPE is not None
                        and isinstance(self_obj, _TASK_GROUP_TYPE)
                        and cb_name == "_on_task_done"
                    ):
                        oc = getattr(self_obj, "_on_completed_fut", None)
                        if isinstance(oc, _FUTURE_TYPE):
                            ready_futs.append(oc)
                        oc = None
                    else:
                        self_cls = type(self_obj)
                        if (
                            self_cls.__module__ == "asyncio.tasks"
                            and self_cls.__qualname__ == "_AsCompletedIterator"
                            and cb_name
                            in (
                                "_handle_completion",
                                "_on_completion",
                                "_handle_timeout",
                                "_on_timeout",
                            )
                        ):
                            done_q = getattr(self_obj, "_done", None)
                            if isinstance(done_q, asyncio.Queue):
                                for w in getattr(done_q, "_getters", None) or ():
                                    if isinstance(w, _FUTURE_TYPE) and not w.done():
                                        ready_futs.append(w)
                                w = None
                            done_q = None
                        self_cls = None
                    self_obj = None
            cb = None
            h_args = None
        h = None
        pending_handles = None
        scheduled = None
        ready = None
        if not ready_futs:
            return False
        ready_q = deque()
        seen_ready = set()
        seen_ac = set()
        for rf in ready_futs:
            rf_id = id(rf)
            if rf_id in self_ids:
                continue
            if rf_id in watched_ids:
                return True
            if rf_id not in seen_ready:
                seen_ready.add(rf_id)
                ready_q.append(rf)
        ready_futs = None
        while ready_q:
            cur_r = ready_q.popleft()
            for cb_entry in getattr(cur_r, "_callbacks", None) or ():
                cb = cb_entry[0] if isinstance(cb_entry, tuple) else cb_entry
                self_obj = getattr(cb, "__self__", None)
                if (
                    isinstance(self_obj, _TASK_TYPE)
                    and not self_obj.done()
                    and getattr(self_obj, "_fut_waiter", None) is cur_r
                ):
                    sid = id(self_obj)
                    if sid not in self_ids:
                        if sid in watched_ids:
                            return True
                        if sid not in seen_ready:
                            seen_ready.add(sid)
                            ready_q.append(self_obj)
                self_obj = None
            cb = None
            cb_entry = None
            and_futs, or_entries = _iter_future_edges(
                cur_r,
                include_wait_active=True,
                ignore_timed_waits=False,
                inspect_combinators=False,
                gather_cache=None,
                seen_as_completed=seen_ac,
                as_completed_refs=None,
            )
            for outer in and_futs:
                oid = id(outer)
                if oid not in self_ids:
                    if oid in watched_ids:
                        return True
                    if not outer.done() and oid not in seen_ready:
                        seen_ready.add(oid)
                        ready_q.append(outer)
            outer = None
            for outer, _, _ in or_entries:
                oid = id(outer)
                if oid not in self_ids:
                    if oid in watched_ids:
                        return True
                    if not outer.done() and oid not in seen_ready:
                        seen_ready.add(oid)
                        ready_q.append(outer)
            outer = None
            and_futs = None
            or_entries = None
        return False
    finally:
        live_seeds = None
        cb_entry = None
        oc = None
        tk = None
        w = None
        fin = None
        self_cls = None
        self_obj = None
        done_q = None
        waiter = None
        outer = None
        h_args = None
        cb = None
        h = None
        fw = None
        cur_r = None
        node = None
        or_entries = None
        and_futs = None
        seen_ac = None
        seen_ready = None
        ready_q = None
        ready_futs = None
        pending_handles = None
        scheduled = None
        ready = None
        q = None
        watched_ids = None
        visited_pools = None
        consumer_pools = None
        fwd = None
        or_pools = None
        and_edges = None


def _collect_runtime_wait_graph(
    loop: asyncio.AbstractEventLoop,
    *,
    include_wait_active: bool = True,
    ignore_timed_waits: bool = False,
    or_as_blocking: bool = False,
) -> tuple[list[tuple[asyncio.Future[Any], asyncio.Future[Any]]], list[_OrWaitPool]]:
    """Return Future-node DAG AND-edges and deduplicated threshold OR-pools via allowlisted combinators."""
    all_live: list[asyncio.Task[Any]] | None = None
    and_edges: list[tuple[asyncio.Future[Any], asyncio.Future[Any]]] | None = None
    or_nodes: (
        dict[int, tuple[asyncio.Future[Any], int, int, dict[int, asyncio.Future[Any]]]] | None
    ) = None
    as_completed_pools: (
        dict[
            int,
            tuple[int, tuple[tuple[asyncio.Future[Any], int], ...], dict[int, asyncio.Future[Any]]]
            | None,
        ]
        | None
    ) = None
    or_pools: list[_OrWaitPool] | None = None
    fq: deque[asyncio.Future[Any]] | None = None
    seen_futs: set[int] | None = None
    gather_cache: dict[int, tuple[asyncio.Future[Any], int, bool] | None] | None = None
    as_completed_refs: list[tuple[Any, Any]] | None = None
    unstarted_ac_consumers: dict[int, list[asyncio.Task[Any]]] | None = None
    ac_q: asyncio.Queue[Any] | None = None
    and_futs: list[asyncio.Future[Any]] | None = None
    or_entries: list[tuple[asyncio.Future[Any], int, int]] | None = None
    t: asyncio.Task[Any] | None = None
    cur_fut: asyncio.Future[Any] | None = None
    outer_fut: asyncio.Future[Any] | None = None
    or_fut: asyncio.Future[Any] | None = None
    seen_children: dict[int, asyncio.Future[Any]] | None = None
    raw_consumers: tuple[tuple[asyncio.Future[Any], int], ...] | None = None
    pool_rec: (
        tuple[int, tuple[tuple[asyncio.Future[Any], int], ...], dict[int, asyncio.Future[Any]]]
        | None
    ) = None
    getters: list[asyncio.Future[Any]] | None = None
    unstarted: Sequence[asyncio.Task[Any]] | None = None
    done_q: Any = None
    todo: Any = None
    fw: Any = None
    try:
        all_live = [task for task in asyncio.all_tasks(loop) if not task.done()]
        if not all_live:
            return [], []
        and_edges = []
        unstarted_ac_consumers = {}
        fq = deque(all_live)
        seen_futs = {id(t) for t in all_live}
        for t in all_live:
            fw = getattr(t, "_fut_waiter", None)
            if isinstance(fw, _FUTURE_TYPE) and not fw.done():
                and_edges.append((t, fw))
            elif fw is None:
                ac_q = _extract_unstarted_as_completed_queue(t)
                if ac_q is not None:
                    u_list = unstarted_ac_consumers.get(id(ac_q))
                    if u_list is None:
                        u_list = []
                        unstarted_ac_consumers[id(ac_q)] = u_list
                    u_list.append(t)
                    ac_q = None
        fw = None
        or_nodes = {}
        as_completed_pools = {}
        gather_cache = {}
        while fq:
            cur_fut = fq.popleft()
            as_completed_refs = []
            and_futs, or_entries = _iter_future_edges(
                cur_fut,
                include_wait_active=include_wait_active,
                ignore_timed_waits=ignore_timed_waits,
                inspect_combinators=True,
                gather_cache=gather_cache,
                seen_as_completed=None,
                as_completed_refs=as_completed_refs,
            )
            for outer_fut in and_futs:
                if outer_fut is cur_fut:
                    continue
                and_edges.append((outer_fut, cur_fut))
                if not outer_fut.done() and id(outer_fut) not in seen_futs:
                    seen_futs.add(id(outer_fut))
                    fq.append(outer_fut)
            outer_fut = None
            for or_fut, exp_cnt, thr in or_entries:
                if or_fut.done() or or_fut is cur_fut:
                    continue
                oid = id(or_fut)
                rec = or_nodes.get(oid)
                if rec is None:
                    or_nodes[oid] = (or_fut, exp_cnt, thr, {id(cur_fut): cur_fut})
                else:
                    rec[3][id(cur_fut)] = cur_fut
                if oid not in seen_futs:
                    seen_futs.add(oid)
                    fq.append(or_fut)
            or_fut = None
            for done_q, todo in as_completed_refs:
                if not isinstance(done_q, asyncio.Queue):
                    continue
                qid = id(done_q)
                if qid not in as_completed_pools:
                    if not isinstance(todo, (set, frozenset, list, tuple)):
                        as_completed_pools[qid] = None
                        continue
                    getters = [
                        g
                        for g in (getattr(done_q, "_getters", None) or ())
                        if isinstance(g, _FUTURE_TYPE) and not g.done()
                    ]
                    unstarted = unstarted_ac_consumers.get(qid, ())
                    if not getters and not unstarted:
                        as_completed_pools[qid] = None
                        continue
                    done_in_todo = 0
                    live_in_todo = 0
                    for f in todo:
                        if isinstance(f, _FUTURE_TYPE):
                            if f.done():
                                done_in_todo += 1
                            else:
                                live_in_todo += 1
                    if live_in_todo <= 0:
                        as_completed_pools[qid] = None
                        continue
                    if or_as_blocking:
                        raw_consumers = tuple((c, -1) for c in (*getters, *unstarted))
                    else:
                        n_getters = len(getters)
                        unclaimed_q = done_q.qsize() if not getters else 0
                        cons_tmp: list[tuple[asyncio.Future[Any], int]] = []
                        for idx, g in enumerate(getters, start=1):
                            eff_thr = idx - done_in_todo
                            if eff_thr > 0:
                                cons_tmp.append((g, eff_thr))
                        for u_idx, ut in enumerate(unstarted, start=1):
                            eff_thr = (n_getters + u_idx) - done_in_todo - unclaimed_q
                            if eff_thr > 0:
                                cons_tmp.append((ut, eff_thr))
                        raw_consumers = tuple(cons_tmp)
                        if not raw_consumers:
                            as_completed_pools[qid] = None
                            continue
                    pool_rec = (live_in_todo, raw_consumers, {id(cur_fut): cur_fut})
                    as_completed_pools[qid] = pool_rec
                    for c, _ in raw_consumers:
                        if c is not cur_fut and not c.done() and id(c) not in seen_futs:
                            seen_futs.add(id(c))
                            fq.append(c)
                    unstarted = None
                    getters = None
                    raw_consumers = None
                    pool_rec = None
                else:
                    pool_rec = as_completed_pools[qid]
                    if pool_rec is not None:
                        pool_rec[2][id(cur_fut)] = cur_fut
                    pool_rec = None
            done_q = None
            todo = None
            as_completed_refs = None
            and_futs = None
            or_entries = None
        or_pools = []
        for or_fut, expected_count, threshold, seen_children in or_nodes.values():
            if or_fut.done() or not seen_children:
                continue
            members = tuple(c for c in seen_children.values() if not c.done())
            if not members:
                continue
            if or_as_blocking:
                or_pools.append((members, ((or_fut, len(members)),)))
            else:
                ext_count = max(0, expected_count - len(seen_children))
                rem_threshold = threshold - ext_count
                if rem_threshold > 0:
                    or_pools.append((members, ((or_fut, rem_threshold),)))
        for pool_rec in as_completed_pools.values():
            if pool_rec is None:
                continue
            live_in_todo, raw_consumers, seen_children = pool_rec
            if not seen_children:
                continue
            members = tuple(c for c in seen_children.values() if not c.done())
            if not members:
                continue
            if or_as_blocking:
                k = len(members)
                consumers = tuple((g, k) for g, _ in raw_consumers if not g.done())
            else:
                ext_count = max(0, live_in_todo - len(seen_children))
                consumers = tuple(
                    (g, thr - ext_count)
                    for g, thr in raw_consumers
                    if not g.done() and thr - ext_count > 0
                )
            if consumers:
                or_pools.append((members, consumers))
        pool_rec = None
        or_fut = None
        seen_children = None
        return list(and_edges), list(or_pools)
    finally:
        fw = None
        todo = None
        done_q = None
        unstarted = None
        getters = None
        pool_rec = None
        raw_consumers = None
        seen_children = None
        or_fut = None
        outer_fut = None
        cur_fut = None
        t = None
        or_entries = None
        and_futs = None
        ac_q = None
        unstarted_ac_consumers = None
        as_completed_refs = None
        gather_cache = None
        seen_futs = None
        fq = None
        or_pools = None
        as_completed_pools = None
        or_nodes = None
        and_edges = None
        all_live = None


async def _wait_done_or_reentrant_notify(
    target: asyncio.Future[Any],
    state: _LoopState,
) -> None:
    """Wait until ``target`` completes or a semaphore waiter registers on ``state``."""
    if target.done():
        return
    loop = asyncio.get_running_loop()
    done_fut: asyncio.Future[None] = loop.create_future()

    def _on_done(_finished: asyncio.Future[Any]) -> None:
        if not done_fut.done():
            done_fut.set_result(None)

    target.add_done_callback(_on_done)
    state.reentrant_waiters.append(done_fut)
    try:
        if not target.done():
            await done_fut
    finally:
        if not target.done():
            target.remove_done_callback(_on_done)
        with suppress(ValueError):
            state.reentrant_waiters.remove(done_fut)
        target = None  # type: ignore[assignment]


class _GuardedWaiter:
    __slots__ = (
        "cur_task_ref",
        "deadlock_box",
        "entry_ref",
        "hypothetical_sem",
        "kind",
        "or_as_blocking",
        "owner_refs",
        "shielded_ref",
        "target_ref",
    )

    def __init__(
        self,
        kind: str,
        cur_task_ref: weakref.ReferenceType[asyncio.Task[Any]] | None,
        owner_refs: tuple[weakref.ReferenceType[asyncio.Task[Any]], ...],
        *,
        target_ref: weakref.ReferenceType[asyncio.Task[Any]] | None = None,
        shielded_ref: weakref.ReferenceType[asyncio.Future[Any]] | None = None,
        entry_ref: weakref.ReferenceType[_InflightEntry] | None = None,
        hypothetical_sem: tuple[Any, ...] | None = None,
        or_as_blocking: bool = False,
    ) -> None:
        self.kind = kind
        self.cur_task_ref = cur_task_ref
        self.owner_refs = owner_refs
        self.target_ref = target_ref
        self.shielded_ref = shielded_ref
        self.entry_ref = entry_ref
        self.hypothetical_sem = hypothetical_sem
        self.or_as_blocking = or_as_blocking
        self.deadlock_box: list[bool] = [False]


class _LoopState:
    __slots__ = (
        "__weakref__",
        "active_tasks",
        "cancel_other_loop_queued",
        "cancelling_tasks",
        "deadlock_monitor_delay_s",
        "deadlock_monitor_handle",
        "direct_waiting",
        "direct_waiting_cleanups",
        "direct_waiting_rev",
        "global_sem",
        "guarded_waiters",
        "holding_global",
        "holding_host",
        "holding_host_by_host",
        "host_sems",
        "inflight",
        "outer_timeouts",
        "reentrant_waiters",
        "shared_tasks",
        "waiting_active",
        "waiting_active_cleanups",
        "waiting_global",
        "waiting_host",
    )

    def __init__(self, max_concurrency: int) -> None:
        self.global_sem = asyncio.Semaphore(max_concurrency)
        self.host_sems: dict[str, _HostSemaphoreEntry] = {}
        self.inflight: dict[str, _InflightEntry] = {}
        self.shared_tasks: set[asyncio.Task[FetchResponse]] = set()
        self.cancelling_tasks: set[asyncio.Task[FetchResponse]] = set()
        self.cancel_other_loop_queued: bool = False
        self.active_tasks: int = 0
        self.deadlock_monitor_handle: asyncio.TimerHandle | None = None
        self.deadlock_monitor_delay_s: float = _DEADLOCK_MONITOR_MIN_DELAY_S
        self.guarded_waiters: dict[int, _GuardedWaiter] = {}
        self.outer_timeouts: weakref.WeakKeyDictionary[
            asyncio.Task[Any],
            weakref.WeakSet[Any],
        ] = weakref.WeakKeyDictionary()
        self.direct_waiting_rev: weakref.WeakKeyDictionary[
            asyncio.Task[Any],
            weakref.WeakKeyDictionary[asyncio.Task[Any], int],
        ] = weakref.WeakKeyDictionary()
        self.holding_host: weakref.WeakKeyDictionary[asyncio.Task[Any], dict[str, int]] = (
            weakref.WeakKeyDictionary()
        )
        self.holding_host_by_host: dict[
            str,
            weakref.WeakKeyDictionary[asyncio.Task[Any], int],
        ] = {}
        self.holding_global: weakref.WeakKeyDictionary[asyncio.Task[Any], int] = (
            weakref.WeakKeyDictionary()
        )
        self.waiting_host: weakref.WeakKeyDictionary[asyncio.Task[Any], str] = (
            weakref.WeakKeyDictionary()
        )
        self.waiting_global: weakref.WeakSet[asyncio.Task[Any]] = weakref.WeakSet()
        self.waiting_active: weakref.WeakKeyDictionary[
            asyncio.Task[Any],
            weakref.WeakKeyDictionary[asyncio.Task[Any], int],
        ] = weakref.WeakKeyDictionary()
        self.waiting_active_cleanups: weakref.WeakKeyDictionary[
            asyncio.Task[Any],
            Callable[[asyncio.Future[Any]], None],
        ] = weakref.WeakKeyDictionary()
        self.direct_waiting: weakref.WeakKeyDictionary[
            asyncio.Task[Any],
            weakref.WeakKeyDictionary[asyncio.Task[Any], int],
        ] = weakref.WeakKeyDictionary()
        self.direct_waiting_cleanups: weakref.WeakKeyDictionary[
            asyncio.Task[Any],
            Callable[[asyncio.Future[Any]], None],
        ] = weakref.WeakKeyDictionary()
        self.reentrant_waiters: list[asyncio.Future[None]] = []


def _clone_response(response: FetchResponse, **overrides: Any) -> FetchResponse:
    """Return an isolated copy of ``FetchResponse`` with copied mutable containers."""
    return replace(
        response,
        headers=dict(response.headers),
        raw_headers=list(response.raw_headers),
        redirect_chain=list(response.redirect_chain),
        **overrides,
    )


_HTTP_OWS = " \t\r\n"


def _iter_header_values(
    headers: Mapping[str, str],
    raw_headers: Sequence[tuple[str, str]],
    name_lower: str,
) -> list[str]:
    values: list[str] = []
    for key, value in raw_headers:
        if key.strip(_HTTP_OWS).lower() == name_lower:
            values.append(value)
    if values:
        stripped_values = [v.strip(_HTTP_OWS) for v in values]
        known = set(stripped_values)
        known.add(", ".join(stripped_values))
        known.add(",".join(stripped_values))
        known.add("\n".join(stripped_values))
        raw_tokens = (
            [tok.strip(_HTTP_OWS) for raw_val in stripped_values for tok in _split_cache_control(raw_val)]
            if name_lower == "cache-control"
            else []
        )
        # Also include headers mapping values if genuinely distinct from raw_headers (e.g. direct mutation).
        for key, value in headers.items():
            if key.strip(_HTTP_OWS).lower() == name_lower:
                cleaned = value.strip(_HTTP_OWS)
                if cleaned not in known:
                    tokens = (
                        [tok.strip(_HTTP_OWS) for tok in _split_cache_control(cleaned)]
                        if name_lower == "cache-control"
                        else []
                    )
                    if not (tokens and tokens == raw_tokens):
                        values.append(value)
        return values
    for key, value in headers.items():
        if key.strip(_HTTP_OWS).lower() == name_lower:
            values.append(value)
    return values


def _is_sendable_validator(value: str) -> bool:
    """Return True only when ``value`` is non-empty printable ASCII with non-comma/OWS content."""
    return (
        bool(value)
        and all(0x20 <= ord(ch) <= 0x7E for ch in value)
        and any(ch not in ", \t\r\n" for ch in value)
    )


def _extract_validator(
    explicit: str | None,
    response: FetchResponse,
    header_name_lower: str,
) -> str | None:
    raw_values = [
        v for k, v in response.raw_headers if k.strip(_HTTP_OWS).lower() == header_name_lower
    ]
    if isinstance(explicit, str):
        cleaned_explicit = explicit.strip(_HTTP_OWS)
        if _is_sendable_validator(cleaned_explicit):
            if not raw_values:
                return cleaned_explicit
            stripped_raw = [v.strip(_HTTP_OWS) for v in raw_values]
            raw_known = set(stripped_raw)
            raw_known.add(", ".join(raw_values).strip(_HTTP_OWS))
            raw_known.add(", ".join(stripped_raw).strip(_HTTP_OWS))
            raw_known.add(",".join(stripped_raw).strip(_HTTP_OWS))
            raw_known.add("\n".join(stripped_raw).strip(_HTTP_OWS))
            if cleaned_explicit not in raw_known:
                return cleaned_explicit
    values = _iter_header_values(response.headers, response.raw_headers, header_name_lower)
    for value in values:
        cleaned = value.strip(_HTTP_OWS)
        if _is_sendable_validator(cleaned):
            return cleaned
    return None


def _split_cache_control(header_value: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_quotes = False
    escaped = False
    for ch in header_value:
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\" and in_quotes:
            buf.append(ch)
            escaped = True
        elif ch == '"':
            in_quotes = not in_quotes
            buf.append(ch)
        elif ch == "," and not in_quotes:
            token = "".join(buf).strip(_HTTP_OWS)
            if token:
                parts.append(token)
            buf.clear()
        else:
            buf.append(ch)
    tail = "".join(buf).strip(_HTTP_OWS)
    if tail:
        parts.append(tail)
    return parts


def _parse_cache_control(
    headers: Mapping[str, str],
    raw_headers: Sequence[tuple[str, str]] = (),
) -> tuple[set[str], int | None]:
    """Parse Cache-Control header(s) into lowercase directive names and effective max-age."""
    directives: set[str] = set()
    max_age: int | None = None

    for raw_value in _iter_header_values(headers, raw_headers, "cache-control"):
        for token in _split_cache_control(raw_value):
            name, sep, value = token.partition("=")
            directive = name.strip(_HTTP_OWS).lower()
            if not directive:
                continue
            directives.add(directive)
            if directive == "max-age" and sep:
                cleaned = value.strip(_HTTP_OWS)
                if len(cleaned) >= 2 and cleaned[0] == '"' and cleaned[-1] == '"':
                    cleaned = cleaned[1:-1].strip(_HTTP_OWS)
                parsed_age = _parse_delta_seconds(cleaned)
                if parsed_age is not None:
                    max_age = parsed_age if max_age is None else min(max_age, parsed_age)

    return directives, max_age


def _parse_delta_seconds(value: str) -> int | None:
    if not value:
        return None
    if value.startswith("-"):
        if len(value) > 1 and value[1:].isascii() and value[1:].isdigit():
            return 0
        return None
    if value.isascii() and value.isdigit():
        return int(value)
    return None


def _replace_header_values(
    headers: dict[str, str],
    raw_headers: list[tuple[str, str]],
    canonical_name: str,
    new_values: Sequence[str],
) -> None:
    target = canonical_name.lower()
    matched_key = next((k for k in headers if k.strip(_HTTP_OWS).lower() == target), canonical_name)
    for key in [k for k in headers if k.strip(_HTTP_OWS).lower() == target]:
        del headers[key]
    headers[matched_key] = ", ".join(new_values)

    raw_matched_name = next(
        (key for key, _ in raw_headers if key.strip(_HTTP_OWS).lower() == target),
        canonical_name,
    )
    raw_headers[:] = [
        (key, value) for key, value in raw_headers if key.strip(_HTTP_OWS).lower() != target
    ]
    for value in new_values:
        raw_headers.append((raw_matched_name, value))


def _normalize_cache_url(url: str) -> str:
    cleaned = url.strip()
    if not cleaned:
        return ""
    try:
        parsed = urlsplit(cleaned)
        scheme = parsed.scheme.lower()
        raw_host = parsed.hostname or ""
        port = parsed.port
    except ValueError:
        return cleaned

    if scheme not in _DEFAULT_PORTS or not raw_host:
        return cleaned

    norm_host = normalize_host(raw_host)
    if not norm_host:
        return cleaned
    host_display = f"[{norm_host}]" if ":" in norm_host else norm_host
    if port is None or port == _DEFAULT_PORTS[scheme]:
        netloc = host_display
    else:
        netloc = f"{host_display}:{port}"
    path = parsed.path or "/"
    normalized = urlunsplit((scheme, netloc, path, parsed.query, ""))
    if not parsed.query and cleaned.split("#", 1)[0].endswith("?"):
        normalized += "?"
    return normalized


def _is_redirected_response(response: FetchResponse) -> bool:
    """Return True if ``response`` followed a redirect and validators belong to ``final_url``."""
    if response.redirect_chain:
        return True
    if response.requested_url and response.final_url:
        return _normalize_cache_url(response.final_url) != _normalize_cache_url(response.requested_url)
    return False


def _extract_host(url: str, host: str | None) -> str:
    if host is not None and host.strip():
        return normalize_host(host)
    try:
        parsed_host = urlsplit(url).hostname or ""
    except ValueError:
        return ""
    return normalize_host(parsed_host)


def _is_cancelled(callback: Callable[[], bool] | None) -> bool:
    return bool(callback is not None and callback())


def _raise_if_cancelled(callback: Callable[[], bool] | None, message: str = "Fetch cancelled") -> None:
    if _is_cancelled(callback):
        raise SchedulerCancelledError(message)


async def _check_cancelled_async(
    callback: Callable[[], bool] | None,
    message: str = "Fetch cancelled",
) -> None:
    if _has_pending_cancel(asyncio.current_task()):
        await asyncio.sleep(0)
    _raise_if_cancelled(callback, message)
    if _has_pending_cancel(asyncio.current_task()):
        await asyncio.sleep(0)


def _make_waiter_cancel_check(
    waiter_task: asyncio.Task[Any] | None,
    waiter_base_cancelling: int,
    is_cancelled: Callable[[], bool] | None,
) -> Callable[[], bool]:
    """Build a cycle-free cancel predicate checking both waiter task state and ``is_cancelled``."""
    waiter_ref = weakref.ref(waiter_task) if waiter_task is not None else None

    def _waiter_cancelled() -> bool:
        if waiter_ref is not None:
            wt = waiter_ref()
            try:
                if (
                    wt is None
                    or wt.done()
                    or _has_pending_cancel(wt)
                    or _task_cancelling_count(wt) > waiter_base_cancelling
                ):
                    return True
            finally:
                # Break waiter_err -> traceback -> _waiter_cancelled -> wt -> Task._exception cycles.
                wt = None
        cancelled = _is_cancelled(is_cancelled)
        if waiter_ref is not None:
            wt = waiter_ref()
            try:
                if (
                    wt is None
                    or wt.done()
                    or _has_pending_cancel(wt)
                    or _task_cancelling_count(wt) > waiter_base_cancelling
                ):
                    return True
            finally:
                wt = None
        return cancelled

    return _waiter_cancelled


class ConditionalCache:
    """In-memory LRU cache supporting Cache-Control and ETag/Last-Modified revalidation."""

    def __init__(
        self,
        *,
        ttl_s: float = 60.0,
        max_entries: int = 128,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.ttl_s = ttl_s
        self.max_entries = max_entries
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self._lock = threading.RLock()
        self._entries: OrderedDict[str, CacheEntry] = OrderedDict()
        self._min_valid_versions: OrderedDict[str, int] = OrderedDict()
        self._evicted_version_watermark: int = 0
        self._closed = False
        self._next_version = 0

    def _record_min_valid_locked(self, key: str, version: int) -> None:
        if self.max_entries <= 0:
            return
        limit = max(self.max_entries, 64)
        self._min_valid_versions[key] = max(self._min_valid_versions.get(key, 0), version)
        self._min_valid_versions.move_to_end(key)
        while len(self._min_valid_versions) > limit:
            _, evicted_ver = self._min_valid_versions.popitem(last=False)
            self._evicted_version_watermark = max(self._evicted_version_watermark, evicted_ver)

    @staticmethod
    def make_key(
        url: str,
        *,
        profile: str = "",
        proxy_key: str = "",
        vary_key: str = "",
    ) -> str:
        """Compute a SHA-256 hex cache key over normalized request components."""
        payload = json.dumps(
            [
                _normalize_cache_url(url),
                profile.strip().lower(),
                proxy_key.strip(),
                vary_key.strip(),
            ],
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    @staticmethod
    def build_conditional_headers(entry: CacheEntry) -> dict[str, str]:
        """Build ``If-None-Match`` / ``If-Modified-Since`` headers for a stale cache entry."""
        if _is_redirected_response(entry.response):
            return {}
        headers: dict[str, str] = {}
        if entry.etag:
            cleaned_etag = entry.etag.strip(_HTTP_OWS)
            if _is_sendable_validator(cleaned_etag):
                headers["If-None-Match"] = cleaned_etag
        if entry.last_modified:
            cleaned_lm = entry.last_modified.strip(_HTTP_OWS)
            if _is_sendable_validator(cleaned_lm):
                headers["If-Modified-Since"] = cleaned_lm
        return headers

    def get_fresh(self, key: str, *, acquire_unverified: bool = False) -> CacheEntry | None:
        """Return a cloned fresh cache entry (touching LRU), or ``None`` if missing or stale."""
        # Sample clock outside the lock so a slow/paused custom clock cannot deadlock close().
        now = self._clock()
        with self._lock:
            if self._closed:
                return None
            entry = self._entries.get(key)
            if entry is None:
                return None
            if now < entry.expires_at:
                self._entries.move_to_end(key)
                if acquire_unverified and not entry._verified:
                    entry._unverified_consumers += 1
                return CacheEntry(
                    key=entry.key,
                    url=entry.url,
                    response=_clone_response(entry.response, from_cache=True),
                    stored_at=entry.stored_at,
                    expires_at=entry.expires_at,
                    etag=entry.etag,
                    last_modified=entry.last_modified,
                    _version=entry._version,
                    _verified=entry._verified,
                )
            return None

    def get_revalidator(self, key: str) -> CacheEntry | None:
        """Return a stale entry only when it has a validator; drop validator-less stale entries."""
        now = self._clock()
        with self._lock:
            if self._closed:
                return None
            entry = self._entries.get(key)
            if entry is None:
                return None
            if now < entry.expires_at:
                return None
            if _is_redirected_response(entry.response):
                self._entries.pop(key, None)
                return None
            if entry.etag or entry.last_modified:
                self._entries.move_to_end(key)
                return CacheEntry(
                    key=entry.key,
                    url=entry.url,
                    response=_clone_response(entry.response),
                    stored_at=entry.stored_at,
                    expires_at=entry.expires_at,
                    etag=entry.etag,
                    last_modified=entry.last_modified,
                    _version=entry._version,
                    _verified=entry._verified,
                )
            self._entries.pop(key, None)
            return None

    def should_cache(
        self,
        response: FetchResponse,
        *,
        had_sensitive_request_headers: bool = False,
    ) -> bool:
        """Return True if ``response`` may be stored according to cache policy and headers."""
        with self._lock:
            if self._closed or self.max_entries <= 0 or self.ttl_s <= 0:
                return False
            if had_sensitive_request_headers:
                return False
            if response.status_code != 200:
                return False
            if has_explicit_challenge_headers(
                response.status_code,
                response.headers,
                raw_headers=response.raw_headers,
            ):
                return False

            directives, max_age = _parse_cache_control(response.headers, response.raw_headers)
            if "no-store" in directives or "private" in directives:
                return False

            if _is_redirected_response(response):
                has_validator = False
            else:
                etag = _extract_validator(response.etag, response, "etag")
                last_modified = _extract_validator(response.last_modified, response, "last-modified")
                has_validator = bool(etag or last_modified)

            if "no-cache" in directives or max_age == 0:
                return has_validator
            return True

    def _put_with_version(
        self,
        key: str,
        response: FetchResponse,
        *,
        had_sensitive_request_headers: bool = False,
        expected_version: int | None = None,
        initial_unverified_consumers: int = 0,
    ) -> int | None:
        now = self._clock()
        with self._lock:
            if self._closed or not self.should_cache(
                response,
                had_sensitive_request_headers=had_sensitive_request_headers,
            ):
                return None
            if expected_version is not None:
                existing = self._entries.get(key)
                if existing is not None and existing._version != expected_version:
                    return None
                if existing is None and (
                    self._min_valid_versions.get(key, 0) > expected_version
                    or self._evicted_version_watermark > expected_version
                ):
                    return None

            directives, max_age = _parse_cache_control(response.headers, response.raw_headers)
            if "no-cache" in directives:
                effective_ttl = 0.0
            elif max_age is not None:
                effective_ttl = min(float(self.ttl_s), float(max_age))
            else:
                effective_ttl = float(self.ttl_s)

            if _is_redirected_response(response):
                etag: str | None = None
                last_modified: str | None = None
            else:
                etag = _extract_validator(response.etag, response, "etag")
                last_modified = _extract_validator(response.last_modified, response, "last-modified")
            stored_response = _clone_response(
                response,
                from_cache=False,
                not_modified=False,
                etag=etag,
                last_modified=last_modified,
            )
            self._next_version += 1
            stored_version = self._next_version
            self._record_min_valid_locked(key, stored_version)
            entry = CacheEntry(
                key=key,
                url=stored_response.final_url or stored_response.requested_url,
                response=stored_response,
                stored_at=now,
                expires_at=now + effective_ttl,
                etag=etag,
                last_modified=last_modified,
                _version=stored_version,
                _verified=False,
                _unverified_consumers=max(0, initial_unverified_consumers),
            )
            self._entries[key] = entry
            self._entries.move_to_end(key)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)
            return stored_version

    def put(
        self,
        key: str,
        response: FetchResponse,
        *,
        had_sensitive_request_headers: bool = False,
        expected_version: int | None = None,
    ) -> bool:
        """Store an isolated copy of ``response`` if cacheable, enforcing LRU eviction."""
        return (
            self._put_with_version(
                key,
                response,
                had_sensitive_request_headers=had_sensitive_request_headers,
                expected_version=expected_version,
            )
            is not None
        )

    def _merge_not_modified(
        self,
        source: CacheEntry,
        not_modified_response: FetchResponse,
    ) -> tuple[FetchResponse, str | None, str | None, bool, float]:
        merged_response = _clone_response(source.response)
        cc_304 = _iter_header_values(
            not_modified_response.headers,
            not_modified_response.raw_headers,
            "cache-control",
        )
        if cc_304:
            _replace_header_values(
                merged_response.headers,
                merged_response.raw_headers,
                "Cache-Control",
                cc_304,
            )

        new_etag = _extract_validator(not_modified_response.etag, not_modified_response, "etag")
        new_last_modified = _extract_validator(
            not_modified_response.last_modified,
            not_modified_response,
            "last-modified",
        )
        etag = source.etag
        last_modified = source.last_modified
        if new_etag is not None:
            etag = new_etag
            merged_response.etag = new_etag
            _replace_header_values(merged_response.headers, merged_response.raw_headers, "ETag", [new_etag])
        if new_last_modified is not None:
            last_modified = new_last_modified
            merged_response.last_modified = new_last_modified
            _replace_header_values(
                merged_response.headers,
                merged_response.raw_headers,
                "Last-Modified",
                [new_last_modified],
            )

        directives, max_age = _parse_cache_control(merged_response.headers, merged_response.raw_headers)
        forbidden = "no-store" in directives or "private" in directives
        if "no-cache" in directives:
            effective_ttl = 0.0
        elif max_age is not None:
            effective_ttl = min(max(0.0, float(self.ttl_s)), float(max_age))
        else:
            effective_ttl = max(0.0, float(self.ttl_s))
        return merged_response, etag, last_modified, forbidden, effective_ttl

    def reconstruct_not_modified(
        self,
        entry: CacheEntry,
        not_modified_response: FetchResponse,
    ) -> FetchResponse:
        """Reconstruct a ``200`` response from ``entry`` merged with a ``304`` without mutating cache."""
        merged_response, _, _, _, _ = self._merge_not_modified(entry, not_modified_response)
        return _clone_response(
            merged_response,
            from_cache=True,
            not_modified=True,
            elapsed_ms=not_modified_response.elapsed_ms,
        )

    def _refresh_not_modified_with_version(
        self,
        key: str,
        not_modified_response: FetchResponse,
        *,
        fallback_entry: CacheEntry | None = None,
        expected_version: int | None = None,
        acquire_unverified: bool = False,
    ) -> tuple[FetchResponse | None, int | None, bool]:
        if expected_version is None and fallback_entry is not None and fallback_entry._version > 0:
            expected_version = fallback_entry._version
        now = self._clock()
        with self._lock:
            if self._closed:
                self._entries.pop(key, None)
                return None, None, False
            if _is_redirected_response(not_modified_response):
                existing = self._entries.get(key)
                if expected_version is not None:
                    if existing is not None and existing._version != expected_version:
                        return None, None, False
                    if existing is None and (
                        self._min_valid_versions.get(key, 0) > expected_version
                        or self._evicted_version_watermark > expected_version
                    ):
                        return None, None, False
                self._entries.pop(key, None)
                self._next_version += 1
                self._record_min_valid_locked(key, self._next_version)
                return None, None, False

            existing = self._entries.get(key)
            if (
                existing is None
                and expected_version is not None
                and (
                    self._min_valid_versions.get(key, 0) > expected_version
                    or self._evicted_version_watermark > expected_version
                )
            ):
                # A newer write/delete/clear superseded this key (or evicted its marker); never resurrect.
                if fallback_entry is not None:
                    merged_fb, _, _, forbidden_fb, _ = self._merge_not_modified(
                        fallback_entry,
                        not_modified_response,
                    )
                    if not forbidden_fb:
                        return (
                            _clone_response(
                                merged_fb,
                                from_cache=True,
                                not_modified=True,
                                elapsed_ms=not_modified_response.elapsed_ms,
                            ),
                            None,
                            False,
                        )
                return None, None, False
            if (
                expected_version is not None
                and existing is not None
                and existing._version != expected_version
            ):
                # Never merge stale 304 headers onto a newer cached entry; preserve matching body + ETag.
                if now < existing.expires_at:
                    self._entries.move_to_end(key)
                    leased = bool(acquire_unverified and not existing._verified)
                    if leased:
                        existing._unverified_consumers += 1
                    return (
                        _clone_response(
                            existing.response,
                            from_cache=True,
                            not_modified=False,
                            elapsed_ms=not_modified_response.elapsed_ms,
                        ),
                        existing._version,
                        leased,
                    )
                if fallback_entry is not None:
                    merged_fb, _, _, forbidden_fb, _ = self._merge_not_modified(
                        fallback_entry,
                        not_modified_response,
                    )
                    if not forbidden_fb:
                        return (
                            _clone_response(
                                merged_fb,
                                from_cache=True,
                                not_modified=True,
                                elapsed_ms=not_modified_response.elapsed_ms,
                            ),
                            None,
                            False,
                        )
                return None, None, False

            source = existing if existing is not None else fallback_entry
            if source is None:
                return None, None, False

            merged_response, etag, last_modified, forbidden, effective_ttl = self._merge_not_modified(
                source,
                not_modified_response,
            )
            if forbidden:
                self._entries.pop(key, None)
                self._next_version += 1
                self._record_min_valid_locked(key, self._next_version)
                return None, None, False

            stored_version: int | None = None
            leased = False
            if existing is not None:
                existing.response = merged_response
                existing.etag = etag
                existing.last_modified = last_modified
                existing.stored_at = now
                existing.expires_at = now + effective_ttl
                self._next_version += 1
                existing._version = self._next_version
                stored_version = existing._version
                # Reset per-version refcount on version bump so V1 consumers cannot pin V2.
                leased = bool(acquire_unverified and not existing._verified)
                existing._unverified_consumers = 1 if leased else 0
                self._record_min_valid_locked(key, stored_version)
                self._entries.move_to_end(key)
            elif self.max_entries > 0 and self.ttl_s > 0:
                self._next_version += 1
                stored_version = self._next_version
                self._record_min_valid_locked(key, stored_version)
                leased = bool(acquire_unverified and not source._verified)
                recreated = CacheEntry(
                    key=key,
                    url=merged_response.final_url or merged_response.requested_url,
                    response=merged_response,
                    stored_at=now,
                    expires_at=now + effective_ttl,
                    etag=etag,
                    last_modified=last_modified,
                    _version=stored_version,
                    _verified=source._verified,
                    _unverified_consumers=1 if leased else 0,
                )
                self._entries[key] = recreated
                self._entries.move_to_end(key)
                while len(self._entries) > self.max_entries:
                    self._entries.popitem(last=False)

            return (
                _clone_response(
                    merged_response,
                    from_cache=True,
                    not_modified=True,
                    elapsed_ms=not_modified_response.elapsed_ms,
                ),
                stored_version,
                leased,
            )

    def refresh_not_modified(
        self,
        key: str,
        not_modified_response: FetchResponse,
        *,
        fallback_entry: CacheEntry | None = None,
        expected_version: int | None = None,
    ) -> FetchResponse | None:
        """Refresh a cached entry from a ``304 Not Modified`` response (merging headers)."""
        return self._refresh_not_modified_with_version(
            key,
            not_modified_response,
            fallback_entry=fallback_entry,
            expected_version=expected_version,
        )[0]

    def delete(
        self,
        key: str,
        *,
        expected_version: int | None = None,
        mark_uncacheable: bool = False,
    ) -> None:
        """Remove a cached entry if version matches, optionally recording an uncacheable tombstone."""
        with self._lock:
            if self._closed:
                self._entries.clear()
                self._min_valid_versions.clear()
                return
            existing = self._entries.get(key)
            if expected_version is not None:
                if existing is not None and existing._version != expected_version:
                    return
                if existing is None and (
                    self._min_valid_versions.get(key, 0) > expected_version
                    or self._evicted_version_watermark > expected_version
                ):
                    return
            removed = self._entries.pop(key, None)
            if removed is not None or mark_uncacheable:
                self._next_version += 1
                self._record_min_valid_locked(key, self._next_version)

    def mark_verified(self, key: str, *, expected_version: int) -> None:
        """Mark a live cached entry at ``expected_version`` as parser-verified."""
        with self._lock:
            existing = self._entries.get(key)
            if existing is not None and existing._version == expected_version:
                existing._verified = True
                existing._unverified_consumers = 0

    def acquire_unverified_consumer(self, key: str, *, expected_version: int) -> bool:
        """Acquire a consumer lease on an unverified cached entry at ``expected_version``."""
        with self._lock:
            if self._closed:
                return False
            existing = self._entries.get(key)
            if existing is not None and existing._version == expected_version and not existing._verified:
                existing._unverified_consumers += 1
                return True
            return False

    def release_unverified_consumer(
        self,
        key: str,
        *,
        expected_version: int,
        evict_if_unreferenced: bool = True,
    ) -> None:
        """Release one consumer lease and optionally evict if ``expected_version`` is unverified with zero leases."""
        with self._lock:
            if self._closed:
                self._entries.clear()
                self._min_valid_versions.clear()
                return
            existing = self._entries.get(key)
            if existing is None or existing._version != expected_version:
                return
            if existing._unverified_consumers > 0:
                existing._unverified_consumers -= 1
            if (
                evict_if_unreferenced
                and not existing._verified
                and existing._unverified_consumers <= 0
            ):
                self._entries.pop(key, None)
                self._next_version += 1
                self._record_min_valid_locked(key, self._next_version)

    def delete_if_unverified(self, key: str, *, expected_version: int) -> None:
        """Evict ``key`` only if it is still live at ``expected_version`` and unverified."""
        with self._lock:
            if self._closed:
                self._entries.clear()
                self._min_valid_versions.clear()
                return
            existing = self._entries.get(key)
            if existing is None or existing._version != expected_version or existing._verified:
                return
            self._entries.pop(key, None)
            self._next_version += 1
            self._record_min_valid_locked(key, self._next_version)

    def clear(self) -> None:
        """Remove all cached entries."""
        with self._lock:
            self._next_version += 1
            self._evicted_version_watermark = max(
                self._evicted_version_watermark,
                self._next_version,
            )
            self._entries.clear()
            self._min_valid_versions.clear()

    def close(self) -> None:
        """Clear all cached entries and permanently disable future reads or writes."""
        with self._lock:
            self._closed = True
            self._next_version += 1
            self._evicted_version_watermark = max(
                self._evicted_version_watermark,
                self._next_version,
            )
            self._entries.clear()
            self._min_valid_versions.clear()

    def snapshot_version(self, key: str) -> int:
        """Return the live entry version for ``key`` or the current monotonic cache version."""
        with self._lock:
            existing = self._entries.get(key)
            if existing is not None:
                return existing._version
            return self._next_version

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


class FetchScheduler:
    """Loop-aware concurrency limiter, single-flight deduplicator, and conditional cache coordinator."""

    def __init__(
        self,
        config: ExtractConfig,
        *,
        cache: ConditionalCache | None = None,
        rng: random.Random | None = None,
        clock: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], Awaitable[None]] | None = None,
    ) -> None:
        self.config = config
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self.cache = (
            cache
            if cache is not None
            else ConditionalCache(
                ttl_s=config.cache_ttl_s,
                max_entries=config.cache_max_entries,
                clock=self._clock,
            )
        )
        self._rng = rng if rng is not None else random.Random()
        self._sleep_fn: Callable[[float], Awaitable[None]] = (
            sleep_fn if sleep_fn is not None else asyncio.sleep
        )
        self._state_lock = threading.RLock()
        self._loop_states: _WeakLoopMap[_LoopState] = _WeakLoopMap(self._state_lock)
        self._extra_semaphores: _WeakLoopMap[
            dict[int, tuple[int, weakref.ReferenceType[Any], weakref.ReferenceType[Any]]]
        ] = _WeakLoopMap(self._state_lock)
        self._seen_hosts: OrderedDict[str, None] = OrderedDict()

    def _get_loop_state(self) -> _LoopState:
        loop = asyncio.get_running_loop()
        with self._state_lock:
            self._loop_states.prune()
            state = self._loop_states.get(loop)
            if state is None:
                state = _LoopState(self.config.max_concurrency)
                self._loop_states[loop] = state
            return state

    def _release_loop_state(self, loop: asyncio.AbstractEventLoop, state: _LoopState) -> None:
        with self._state_lock:
            state.active_tasks -= 1
            if (
                state.active_tasks == 0
                and not state.inflight
                and not state.shared_tasks
                and not state.cancelling_tasks
                and not state.host_sems
                and not state.guarded_waiters
                and self._loop_states.get(loop) is state
            ):
                if state.deadlock_monitor_handle is not None:
                    state.deadlock_monitor_handle.cancel()
                    state.deadlock_monitor_handle = None
                self._loop_states.pop(loop, None)

    def _register_guarded_waiter_locked(
        self,
        loop: asyncio.AbstractEventLoop,
        state: _LoopState,
        gw: _GuardedWaiter,
    ) -> None:
        state.guarded_waiters[id(gw)] = gw
        self._ensure_deadlock_monitor_locked(loop, state)

    def _unregister_guarded_waiter_locked(
        self,
        state: _LoopState,
        gw: _GuardedWaiter,
    ) -> None:
        state.guarded_waiters.pop(id(gw), None)
        if not state.guarded_waiters:
            state.deadlock_monitor_delay_s = _DEADLOCK_MONITOR_MIN_DELAY_S
            if state.deadlock_monitor_handle is not None:
                state.deadlock_monitor_handle.cancel()
                state.deadlock_monitor_handle = None

    def _ensure_deadlock_monitor_locked(
        self,
        loop: asyncio.AbstractEventLoop,
        state: _LoopState,
    ) -> None:
        if state.deadlock_monitor_handle is not None or loop.is_closed() or not state.guarded_waiters:
            return
        state.deadlock_monitor_handle = loop.call_later(
            state.deadlock_monitor_delay_s,
            FetchScheduler._deadlock_monitor_tick,
            weakref.ref(self),
            weakref.ref(loop),
            weakref.ref(state),
            context=contextvars.Context(),
        )

    @staticmethod
    def _break_cycle_victim_locked(
        state: _LoopState,
        cycle_nodes: set[asyncio.Task[Any]],
        *,
        tier1_only: bool = False,
    ) -> bool:
        gws: list[_GuardedWaiter] | None = None
        tier1: list[_GuardedWaiter] | None = None
        tier2: list[_GuardedWaiter] | None = None
        tier3: list[_GuardedWaiter] | None = None
        gw: _GuardedWaiter | None = None
        entry_obj: _InflightEntry | None = None
        live_owners: set[asyncio.Task[Any]] | None = None
        ct: asyncio.Task[Any] | None = None
        tk: asyncio.Task[Any] | None = None
        sh: asyncio.Future[Any] | None = None
        waiter_fut: Any = None
        try:
            if not cycle_nodes or not state.guarded_waiters:
                return False
            gws = list(state.guarded_waiters.values())
            tier1 = []
            tier2 = []
            tier3 = []
            for gw in gws:
                if gw.kind not in ("sem", "join"):
                    continue
                live_owners = _materialize_live_tasks(gw.owner_refs)
                if not any(o in cycle_nodes for o in live_owners):
                    live_owners = None
                    continue
                live_owners = None
                if gw.kind == "join":
                    entry_obj = gw.entry_ref() if gw.entry_ref is not None else None
                    if entry_obj is not None and entry_obj.waiters > 1:
                        tier1.append(gw)
                    elif not tier1_only:
                        tier3.append(gw)
                    entry_obj = None
                elif not tier1_only:
                    tier2.append(gw)
            candidates = tier1 if tier1_only else (*tier1, *tier2, *tier3)
            for gw in candidates:
                if gw.kind == "sem":
                    ct = gw.cur_task_ref() if gw.cur_task_ref is not None else None
                    if ct is not None and not ct.done():
                        waiter_fut = getattr(ct, "_fut_waiter", None)
                        if (
                            isinstance(waiter_fut, _FUTURE_TYPE)
                            and not waiter_fut.done()
                            and waiter_fut.cancel()
                        ):
                            gw.deadlock_box[0] = True
                            return True
                    waiter_fut = None
                    ct = None
                else:
                    tk = gw.target_ref() if gw.target_ref is not None else None
                    sh = gw.shielded_ref() if gw.shielded_ref is not None else None
                    if (
                        tk is not None
                        and not tk.done()
                        and sh is not None
                        and not sh.done()
                        and sh.cancel()
                    ):
                        gw.deadlock_box[0] = True
                        return True
                    tk = None
                    sh = None
            return False
        finally:
            waiter_fut = None
            sh = None
            tk = None
            ct = None
            live_owners = None
            entry_obj = None
            gw = None
            if tier3 is not None:
                tier3.clear()
            if tier2 is not None:
                tier2.clear()
            if tier1 is not None:
                tier1.clear()
            tier3 = None
            tier2 = None
            tier1 = None
            gws = None

    @staticmethod
    def _deadlock_monitor_tick(
        sched_ref: weakref.ReferenceType[FetchScheduler],
        loop_ref: weakref.ReferenceType[asyncio.AbstractEventLoop],
        state_ref: weakref.ReferenceType[_LoopState],
    ) -> None:
        sched: FetchScheduler | None = None
        loop: asyncio.AbstractEventLoop | None = None
        state: _LoopState | None = None
        gws: list[_GuardedWaiter] | None = None
        gw: _GuardedWaiter | None = None
        unfinishable: set[asyncio.Task[Any]] | None = None
        wa_unfinishable: set[asyncio.Task[Any]] | None = None
        wa_unfinishable_or: set[asyncio.Task[Any]] | None = None
        wa_set: set[asyncio.Task[Any]] | None = None
        live_owners: set[asyncio.Task[Any]] | None = None
        tk: asyncio.Task[Any] | None = None
        try:
            sched = sched_ref()
            loop = loop_ref()
            state = state_ref()
            if sched is None or loop is None or state is None or loop.is_closed():
                if state is not None:
                    state.deadlock_monitor_handle = None
                return
            with sched._state_lock:
                state.deadlock_monitor_handle = None
                scan_t0 = time.monotonic()
                acted = False
                for gid, cand in list(state.guarded_waiters.items()):
                    ct_c = cand.cur_task_ref() if cand.cur_task_ref is not None else None
                    dead = ct_c is None or ct_c.done()
                    ct_c = None
                    if not dead and cand.kind == "join":
                        tk_c = cand.target_ref() if cand.target_ref is not None else None
                        sh_c = cand.shielded_ref() if cand.shielded_ref is not None else None
                        dead = tk_c is None or tk_c.done() or sh_c is None or sh_c.done()
                        tk_c = None
                        sh_c = None
                    if not dead and cand.kind == "wait_active":
                        tk_c = cand.target_ref() if cand.target_ref is not None else None
                        dead = tk_c is None or tk_c.done()
                        tk_c = None
                    if dead:
                        state.guarded_waiters.pop(gid, None)
                if not state.guarded_waiters:
                    state.deadlock_monitor_delay_s = _DEADLOCK_MONITOR_MIN_DELAY_S
                    return
                gws = list(state.guarded_waiters.values())
                has_hard = any(w.kind in ("sem", "join") for w in gws)
                has_wa_normal = any(
                    w.kind == "wait_active" and not w.or_as_blocking for w in gws
                )
                has_wa_or = any(w.kind == "wait_active" and w.or_as_blocking for w in gws)
                if has_hard:
                    unfinishable = sched._find_unfinishable_locked(
                        loop,
                        state,
                        blocked_seeds=frozenset(),
                        include_semaphores=True,
                        include_waiting_active=False,
                        ignore_timed_waits=True,
                        cycle_only=True,
                    )
                    if unfinishable and sched._break_cycle_victim_locked(
                        state, unfinishable, tier1_only=False
                    ):
                        acted = True
                if has_wa_normal:
                    wa_unfinishable = sched._find_unfinishable_locked(
                        loop,
                        state,
                        blocked_seeds=frozenset(),
                        include_semaphores=True,
                        include_waiting_active=True,
                        ignore_timed_waits=False,
                        or_as_blocking=False,
                    )
                if has_wa_or:
                    wa_unfinishable_or = sched._find_unfinishable_locked(
                        loop,
                        state,
                        blocked_seeds=frozenset(),
                        include_semaphores=True,
                        include_waiting_active=True,
                        ignore_timed_waits=False,
                        or_as_blocking=True,
                    )
                if wa_unfinishable or wa_unfinishable_or:
                    should_notify = False
                    for gw in gws:
                        if gw.kind != "wait_active":
                            continue
                        wa_set = wa_unfinishable_or if gw.or_as_blocking else wa_unfinishable
                        if not wa_set:
                            wa_set = None
                            continue
                        tk = gw.target_ref() if gw.target_ref is not None else None
                        if tk is not None and tk in wa_set:
                            should_notify = True
                            tk = None
                            wa_set = None
                            break
                        tk = None
                        live_owners = _materialize_live_tasks(gw.owner_refs)
                        if any(o in wa_set for o in live_owners):
                            should_notify = True
                            live_owners = None
                            wa_set = None
                            break
                        live_owners = None
                        wa_set = None
                    gw = None
                    if should_notify:
                        _notify_reentrant_waiters(state)
                        acted = True
                if acted:
                    state.deadlock_monitor_delay_s = _DEADLOCK_MONITOR_MIN_DELAY_S
                else:
                    scan_dt = max(0.0, time.monotonic() - scan_t0)
                    state.deadlock_monitor_delay_s = min(
                        _DEADLOCK_MONITOR_MAX_DELAY_S,
                        max(
                            _DEADLOCK_MONITOR_MIN_DELAY_S,
                            state.deadlock_monitor_delay_s * 2.0,
                            scan_dt * 4.0,
                        ),
                    )
                if state.guarded_waiters and not loop.is_closed():
                    sched._ensure_deadlock_monitor_locked(loop, state)
        finally:
            if sched is not None and state is not None and loop is not None and not loop.is_closed():
                with sched._state_lock:
                    if state.guarded_waiters:
                        sched._ensure_deadlock_monitor_locked(loop, state)
            tk = None
            live_owners = None
            wa_set = None
            wa_unfinishable_or = None
            wa_unfinishable = None
            unfinishable = None
            gw = None
            gws = None
            state = None
            loop = None
            sched = None

    def has_active_on_loop(self, loop: asyncio.AbstractEventLoop) -> bool:
        """Return True if any non-done shared or cancelling task remains on ``loop``."""
        with self._state_lock:
            state = self._loop_states.get(loop)
            if state is None:
                return False
            return any(not t.done() for t in state.shared_tasks) or any(
                not t.done() for t in state.cancelling_tasks
            )

    def has_active_tasks_on_loop(
        self,
        loop: asyncio.AbstractEventLoop,
        tasks: Iterable[asyncio.Task[Any]],
    ) -> bool:
        """Return True if any task in ``tasks`` is tracked as active or cancelling on ``loop``."""
        with self._state_lock:
            state = self._loop_states.get(loop)
            if state is None:
                return False
            return any(t in state.shared_tasks or t in state.cancelling_tasks for t in tasks)

    def register_loop_semaphore(
        self,
        loop: asyncio.AbstractEventLoop,
        capacity: int,
        holders: weakref.WeakKeyDictionary[asyncio.Task[Any], int],
        waiters: weakref.WeakSet[asyncio.Task[Any]],
    ) -> int:
        """Register an external loop-scoped semaphore using weakrefs for exact deadlock detection."""
        sem_id = id(holders)
        with self._state_lock:
            self._extra_semaphores.prune()
            reg = self._extra_semaphores.get(loop)
            if reg is None:
                reg = {}
                self._extra_semaphores[loop] = reg
            for existing_id, (_, h_ref, w_ref) in list(reg.items()):
                if h_ref() is None or w_ref() is None:
                    reg.pop(existing_id, None)
            reg[sem_id] = (capacity, weakref.ref(holders), weakref.ref(waiters))
        return sem_id

    def _distinct_live_ancestor_refs_locked(
        self,
        state: _LoopState | None,
        self_tasks: set[asyncio.Task[Any]],
    ) -> list[weakref.ReferenceType[asyncio.Task[Any]]]:
        out: list[weakref.ReferenceType[asyncio.Task[Any]]] = []
        seen: set[int] = set()
        direct_waiting = state.direct_waiting if state is not None else None
        anc: asyncio.Task[Any] | None = None
        try:
            for ref in _ACTIVE_OWNER_CHAIN.get():
                anc = ref()
                if anc is None or anc.done() or id(anc) in seen or anc in self_tasks:
                    anc = None
                    continue
                if (
                    direct_waiting is not None
                    and self_tasks
                    and _reaches_via_direct_waiting(anc, self_tasks, direct_waiting)
                ):
                    anc = None
                    continue
                seen.add(id(anc))
                out.append(ref)
                anc = None
            return out
        finally:
            anc = None
            direct_waiting = None

    def _distinct_live_ancestor_refs(
        self,
        loop: asyncio.AbstractEventLoop,
    ) -> list[weakref.ReferenceType[asyncio.Task[Any]]]:
        self_tasks: set[asyncio.Task[Any]] | None = None
        try:
            self_tasks = _materialize_live_tasks(resolve_direct_owner_refs())
            with self._state_lock:
                state = self._loop_states.get(loop)
                return self._distinct_live_ancestor_refs_locked(state, self_tasks)
        finally:
            self_tasks = None

    def has_live_active_ancestor(self, loop: asyncio.AbstractEventLoop | None = None) -> bool:
        """Return True if any distinct non-direct-waiting live ancestor sits in ``_ACTIVE_OWNER_CHAIN``."""
        if loop is None:
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                return False
        return bool(self._distinct_live_ancestor_refs(loop))

    def _has_transitioning_ancestor_locked(
        self,
        loop: asyncio.AbstractEventLoop,
        state: _LoopState | None,
        self_tasks: set[asyncio.Task[Any]],
        *,
        blocked: set[asyncio.Task[Any]] | None = None,
        candidate_tasks: Iterable[asyncio.Task[Any]] | None = None,
        or_as_blocking: bool = False,
    ) -> bool:
        live_ancestors: list[asyncio.Task[Any]] | None = None
        expanded: list[asyncio.Task[Any]] | None = None
        expanded_ids: set[int] | None = None
        anc_set: set[asyncio.Task[Any]] | None = None
        unblocked: list[asyncio.Task[Any]] | None = None
        cand_set: set[asyncio.Task[Any]] | frozenset[asyncio.Task[Any]] | None = None
        t: asyncio.Task[Any] | None = None
        inner_t: asyncio.Task[Any] | None = None
        o_ref: weakref.ReferenceType[asyncio.Task[Any]] | None = None
        try:
            live_ancestors = [
                t
                for ref in _ACTIVE_OWNER_CHAIN.get()
                if (t := ref()) is not None and not t.done() and t not in self_tasks
            ]
            t = None
            if not live_ancestors:
                return False
            anc_set = set(live_ancestors)
            expanded = list(live_ancestors)
            expanded_ids = {id(x) for x in expanded}
            for inner_t, o_ref in list(_DIRECT_OWNER_MAP.items()):
                if (
                    not inner_t.done()
                    and inner_t.get_loop() is loop
                    and inner_t not in self_tasks
                    and id(inner_t) not in expanded_ids
                    and o_ref() in anc_set
                ):
                    expanded_ids.add(id(inner_t))
                    expanded.append(inner_t)
            inner_t = None
            o_ref = None
            unblocked = [x for x in expanded if blocked is None or x not in blocked]
            if not unblocked:
                return False
            relevant = False
            if candidate_tasks is not None:
                cand_set = (
                    candidate_tasks
                    if isinstance(candidate_tasks, (set, frozenset))
                    else set(candidate_tasks)
                )
                relevant = any(x in cand_set for x in unblocked)
            if not relevant and state is not None:
                relevant = self._has_reentrant_blocker_locked(
                    loop,
                    state,
                    set(unblocked),
                    or_as_blocking=or_as_blocking,
                )
            if not relevant:
                return False
            return _any_task_transitioning(
                loop,
                unblocked,
                self_ids={id(task) for task in self_tasks},
                or_as_blocking=or_as_blocking,
            )
        finally:
            o_ref = None
            inner_t = None
            t = None
            cand_set = None
            unblocked = None
            anc_set = None
            expanded_ids = None
            expanded = None
            live_ancestors = None

    def has_transitioning_ancestor_on_loop(
        self,
        loop: asyncio.AbstractEventLoop,
        self_tasks: set[asyncio.Task[Any]],
        *,
        blocked: set[asyncio.Task[Any]] | None = None,
        candidate_tasks: Iterable[asyncio.Task[Any]] | None = None,
        or_as_blocking: bool = False,
    ) -> bool:
        """Return True if a relevant unblocked ancestor task is transitioning through the loop."""
        if not _ACTIVE_OWNER_CHAIN.get():
            return False
        with self._state_lock:
            state = self._loop_states.get(loop)
            return self._has_transitioning_ancestor_locked(
                loop,
                state,
                self_tasks,
                blocked=blocked,
                candidate_tasks=candidate_tasks,
                or_as_blocking=or_as_blocking,
            )

    def has_unblocked_active_on_loop(
        self,
        loop: asyncio.AbstractEventLoop,
        self_tasks: set[asyncio.Task[Any]],
        *,
        include_semaphores: bool = True,
        or_as_blocking: bool = False,
    ) -> bool:
        """Return True if any non-done shared or cancelling task on ``loop`` is unblocked."""
        with self._state_lock:
            state = self._loop_states.get(loop)
            if state is None:
                return False
            active_all = state.shared_tasks | state.cancelling_tasks
            if not any(not t.done() for t in active_all):
                return False
            blocked = self._find_unfinishable_locked(
                loop,
                state,
                blocked_seeds=self_tasks,
                include_semaphores=include_semaphores,
                include_waiting_active=True,
                or_as_blocking=or_as_blocking,
            )
            return any(not t.done() and t not in blocked for t in active_all)

    async def acquire_sem_guarded(
        self,
        loop: asyncio.AbstractEventLoop,
        sem: asyncio.Semaphore,
        *,
        hypothetical_sem: tuple[Any, ...],
        error_message: str,
    ) -> None:
        """Acquire ``sem``, rejecting immediate or late-forming deadlocks without losing FIFO."""
        if not sem.locked():
            await sem.acquire()
            return
        cur_task: asyncio.Task[Any] | None = asyncio.current_task(loop)
        owner_refs: tuple[weakref.ReferenceType[asyncio.Task[Any]], ...] | None = tuple(
            resolve_direct_owner_refs()
        )
        live_owners: set[asyncio.Task[Any]] | None = _materialize_live_tasks(owner_refs)
        deadlocked = False
        cycle_nodes: set[asyncio.Task[Any]] | None = None
        if live_owners:
            with self._state_lock:
                state_check = self._loop_states.get(loop)
                cycle_nodes = self._find_unfinishable_locked(
                    loop,
                    state_check,
                    include_semaphores=True,
                    include_waiting_active=False,
                    ignore_timed_waits=True,
                    cycle_only=True,
                    hypothetical_waiters=live_owners,
                    hypothetical_sem=hypothetical_sem,
                )
                if any(t in cycle_nodes for t in live_owners):
                    broke_shared = state_check is not None and self._break_cycle_victim_locked(
                        state_check,
                        cycle_nodes,
                        tier1_only=True,
                    )
                    deadlocked = not broke_shared
                state_check = None
        cycle_nodes = None
        live_owners = None
        if deadlocked:
            owner_refs = None
            cur_task = None
            raise RuntimeError(error_message)
        if cur_task is None:
            owner_refs = None
            await sem.acquire()
            return
        base_cancelling = _task_cancelling_count(cur_task)
        state: _LoopState | None = self._get_loop_state()
        gw: _GuardedWaiter | None = _GuardedWaiter(
            "sem",
            weakref.ref(cur_task),
            owner_refs,
            hypothetical_sem=hypothetical_sem,
        )
        with self._state_lock:
            state.active_tasks += 1
            self._register_guarded_waiter_locked(loop, state, gw)
        try:
            await sem.acquire()
        except asyncio.CancelledError:
            if (
                gw.deadlock_box[0]
                and not _has_pending_cancel(cur_task)
                and _task_cancelling_count(cur_task) <= base_cancelling
            ):
                raise RuntimeError(error_message) from None
            raise
        finally:
            if state is not None and gw is not None:
                with self._state_lock:
                    self._unregister_guarded_waiter_locked(state, gw)
                self._release_loop_state(loop, state)
            gw = None
            state = None
            owner_refs = None
            cur_task = None

    def notify_reentrant_waiters(self, loop: asyncio.AbstractEventLoop) -> None:
        """Wake any ``wait_active`` / ``await_task_or_blocked`` waiters parked on ``loop``."""
        with self._state_lock:
            state = self._loop_states.get(loop)
            if state is not None:
                _notify_reentrant_waiters(state)

    def _has_extra_sem_hold_locked(
        self,
        loop: asyncio.AbstractEventLoop,
        tasks: Iterable[asyncio.Task[Any]],
    ) -> bool:
        self._extra_semaphores.prune()
        reg = self._extra_semaphores.get(loop)
        if not reg:
            return False
        for sem_id, (_, h_ref, w_ref) in list(reg.items()):
            h_obj = h_ref()
            w_obj = w_ref()
            if h_obj is None or w_obj is None:
                reg.pop(sem_id, None)
                continue
            if any(h_obj.get(t, 0) > 0 for t in tasks):
                return True
        if not reg:
            self._extra_semaphores.pop(loop, None)
        return False

    def _has_reentrant_blocker_locked(
        self,
        loop: asyncio.AbstractEventLoop,
        state: _LoopState,
        self_tasks: set[asyncio.Task[Any]],
        *,
        or_as_blocking: bool = False,
    ) -> bool:
        node_by_id: dict[int, asyncio.Future[Any]] | None = None
        upstream: set[int] | None = None
        upstream_tasks: list[asyncio.Task[Any]] | None = None
        rev: dict[int, list[int]] | None = None
        q: deque[int] | None = None
        pool_free: list[int] | None = None
        pool_consumers: list[list[tuple[int, int]]] | None = None
        pool_hi: list[int] | None = None
        member_pools: dict[int, list[int]] | None = None
        imm_blocked: list[int] | None = None
        and_edges: list[tuple[asyncio.Future[Any], asyncio.Future[Any]]] | None = None
        or_pools: list[_OrWaitPool] | None = None
        try:
            node_by_id = {}
            upstream = set()
            for t in self_tasks:
                if not t.done():
                    tid = id(t)
                    node_by_id[tid] = t
                    upstream.add(tid)
            if not upstream:
                return False
            rev = {}
            for edge_map in (state.direct_waiting, state.waiting_active):
                for u, targets in list(edge_map.items()):
                    if u.done():
                        continue
                    uid = id(u)
                    node_by_id[uid] = u
                    for v in list(targets):
                        if v.done():
                            continue
                        vid = id(v)
                        node_by_id[vid] = v
                        lst = rev.get(vid)
                        if lst is None:
                            lst = []
                            rev[vid] = lst
                        lst.append(uid)
            and_edges, or_pools = _collect_runtime_wait_graph(
                loop,
                or_as_blocking=or_as_blocking,
            )
            for u, v in and_edges:
                uid = id(u)
                vid = id(v)
                node_by_id[uid] = u
                node_by_id[vid] = v
                lst = rev.get(vid)
                if lst is None:
                    lst = []
                    rev[vid] = lst
                lst.append(uid)
            and_edges = None
            pool_free = []
            pool_consumers = []
            pool_hi = []
            member_pools = {}
            imm_blocked = []
            for members, consumers in or_pools:
                mids: list[int] = []
                for v in members:
                    vid = id(v)
                    node_by_id[vid] = v
                    mids.append(vid)
                p_cons: list[tuple[int, int]] = []
                for g, rem_threshold in consumers:
                    uid = id(g)
                    node_by_id[uid] = g
                    if uid in upstream:
                        continue
                    if len(mids) < rem_threshold:
                        imm_blocked.append(uid)
                    else:
                        p_cons.append((rem_threshold, uid))
                if not p_cons:
                    continue
                p_cons.sort(key=lambda item: item[0])
                pid = len(pool_free)
                pool_free.append(len(mids))
                pool_consumers.append(p_cons)
                pool_hi.append(len(p_cons) - 1)
                for vid in mids:
                    mp = member_pools.get(vid)
                    if mp is None:
                        mp = []
                        member_pools[vid] = mp
                    mp.append(pid)
            or_pools = None
            q = deque(upstream)
            for uid in imm_blocked:
                if uid not in upstream:
                    upstream.add(uid)
                    q.append(uid)
            imm_blocked = None
            while q:
                cur_id = q.popleft()
                for uid in rev.get(cur_id, ()):
                    if uid not in upstream:
                        upstream.add(uid)
                        q.append(uid)
                for pid in member_pools.pop(cur_id, ()):
                    rem_free = pool_free[pid] - 1
                    pool_free[pid] = rem_free
                    p_cons_cur = pool_consumers[pid]
                    hi = pool_hi[pid]
                    while hi >= 0 and rem_free < p_cons_cur[hi][0]:
                        uid = p_cons_cur[hi][1]
                        hi -= 1
                        if uid not in upstream:
                            upstream.add(uid)
                            q.append(uid)
                    pool_hi[pid] = hi
            member_pools = None
            pool_hi = None
            pool_consumers = None
            pool_free = None
            active_all = state.shared_tasks | state.cancelling_tasks
            upstream_tasks = [
                obj
                for nid in upstream
                if isinstance((obj := node_by_id.get(nid)), _TASK_TYPE)
            ]
            return (
                any(
                    t in active_all
                    or bool(state.holding_host.get(t))
                    or state.holding_global.get(t, 0) > 0
                    for t in upstream_tasks
                )
                or self._has_extra_sem_hold_locked(loop, upstream_tasks)
            )
        finally:
            upstream_tasks = None
            imm_blocked = None
            member_pools = None
            pool_hi = None
            pool_consumers = None
            pool_free = None
            or_pools = None
            and_edges = None
            upstream = None
            node_by_id = None
            rev = None
            q = None

    def _find_unfinishable_locked(
        self,
        loop: asyncio.AbstractEventLoop,
        state: _LoopState | None,
        *,
        blocked_seeds: frozenset[asyncio.Task[Any]] | set[asyncio.Task[Any]] = frozenset(),
        include_semaphores: bool = True,
        include_waiting_active: bool = True,
        ignore_pending_cancel_sem_waits: bool = False,
        ignore_timed_waits: bool = False,
        or_as_blocking: bool = False,
        cycle_only: bool = False,
        hypothetical_waiters: Iterable[asyncio.Task[Any]] = (),
        hypothetical_target: asyncio.Task[Any] | None = None,
        hypothetical_sem: tuple[Any, ...] | None = None,
    ) -> set[asyncio.Task[Any]]:
        waiters_set: set[asyncio.Task[Any]] | None = None
        live_extras: list[tuple[int, int, Any, Any]] | None = None
        node_by_id: dict[int, asyncio.Future[Any]] | None = None
        blocked_ids: set[int] | None = None
        cap: dict[tuple[Any, ...], int] | None = None
        used: dict[tuple[Any, ...], int] | None = None
        held_by: dict[int, dict[tuple[Any, ...], int]] | None = None
        waits_sems: dict[int, set[tuple[Any, ...]]] | None = None
        waits_tasks: dict[int, set[int]] | None = None
        active_hosts: set[str] | None = None
        all_node_ids: set[int] | None = None
        avail: dict[tuple[Any, ...], int] | None = None
        task_dependents: dict[int, list[int]] | None = None
        task_dependents_all: dict[int, list[int]] | None = None
        sem_waiters: dict[tuple[Any, ...], list[int]] | None = None
        sem_waiters_all: dict[tuple[Any, ...], list[int]] | None = None
        task_rem: dict[int, int] | None = None
        sem_rem: dict[int, int] | None = None
        or_rem: dict[int, int] | None = None
        pool_done_count: list[int] | None = None
        pool_cursor: list[int] | None = None
        pool_consumers: list[list[tuple[int, int]]] | None = None
        pool_members: list[list[int]] | None = None
        task_or_pools: dict[int, list[int]] | None = None
        task_or_pools_all: dict[int, list[int]] | None = None
        pool_visited: set[int] | None = None
        inner_timeout_ids: set[int] | None = None
        wf_adj: dict[Any, list[Any]] | None = None
        res_holders_unf: dict[tuple[Any, ...], list[int]] | None = None
        indices: dict[Any, int] | None = None
        lowlink: dict[Any, int] | None = None
        on_stack: set[Any] | None = None
        tarjan_stack: list[Any] | None = None
        call_stack: list[tuple[Any, int]] | None = None
        scc: list[Any] | None = None
        or_pools: list[_OrWaitPool] | None = None
        and_edges: list[tuple[asyncio.Future[Any], asyncio.Future[Any]]] | None = None
        ready: deque[int] | None = None
        finished: set[int] | None = None
        unfinishable: set[int] | None = None
        dep: set[int] | None = None
        q: deque[int] | None = None
        out: set[asyncio.Task[Any]] | None = None
        try:
            self._extra_semaphores.prune()
            reg = self._extra_semaphores.get(loop)
            live_extras = []
            if reg is not None:
                for sem_id, (sem_cap, h_ref, w_ref) in list(reg.items()):
                    h_obj = h_ref()
                    w_obj = w_ref()
                    if h_obj is None or w_obj is None:
                        reg.pop(sem_id, None)
                        continue
                    live_extras.append((sem_id, sem_cap, h_obj, w_obj))
                if not reg:
                    self._extra_semaphores.pop(loop, None)

            waiters_set = {t for t in hypothetical_waiters if not t.done()}

            def _has_any_wait(
                task: asyncio.Task[Any],
                ignore_sem: tuple[Any, ...] | None = None,
            ) -> bool:
                if state is not None:
                    if ignore_sem != ("global",) and task in state.waiting_global:
                        return True
                    w_host = state.waiting_host.get(task)
                    if w_host is not None and ignore_sem != ("host", w_host):
                        return True
                    d_targets = state.direct_waiting.get(task)
                    if d_targets and any(not v.done() for v in list(d_targets)):
                        return True
                fw = getattr(task, "_fut_waiter", None)
                if (
                    fw is not None
                    and not fw.done()
                    and (isinstance(fw, _TASK_TYPE) or hasattr(fw, "_children"))
                ):
                    return True
                assert live_extras is not None
                return any(
                    ignore_sem != ("extra", sem_id) and task in w_obj
                    for sem_id, _, _, w_obj in live_extras
                )

            direct_waiting_rev = state.direct_waiting_rev if state is not None else None

            def _expand_sem_waiters(initial: set[asyncio.Task[Any]]) -> set[asyncio.Task[Any]]:
                seeds_fp = set(initial)
                if state is not None or live_extras:
                    sq: deque[asyncio.Task[Any]] = deque(seeds_fp)
                    while sq:
                        st_t = sq.popleft()
                        if state is not None:
                            if state.holding_global.get(st_t, 0) > 0:
                                for wt in list(state.waiting_global):
                                    if not wt.done() and wt not in seeds_fp:
                                        seeds_fp.add(wt)
                                        sq.append(wt)
                            held_h = state.holding_host.get(st_t)
                            if held_h:
                                for wt, wh in list(state.waiting_host.items()):
                                    if wh in held_h and not wt.done() and wt not in seeds_fp:
                                        seeds_fp.add(wt)
                                        sq.append(wt)
                        for _, _, h_obj, w_obj in live_extras:
                            if h_obj.get(st_t, 0) > 0:
                                for wt in list(w_obj):
                                    if not wt.done() and wt not in seeds_fp:
                                        seeds_fp.add(wt)
                                        sq.append(wt)
                return seeds_fp

            # O(1) exact fast path for single-semaphore admission checks.
            if (
                not blocked_seeds
                and hypothetical_target is None
                and hypothetical_sem is not None
                and not include_waiting_active
            ):
                if not waiters_set:
                    return set()
                if not any(_has_any_wait(t, ignore_sem=hypothetical_sem) for t in waiters_set):
                    cap_s: int | None = None
                    holders_map: Any = None
                    kind = hypothetical_sem[0]
                    if kind == "global":
                        cap_s = self.config.max_concurrency
                        holders_map = state.holding_global if state is not None else None
                    elif kind == "host":
                        cap_s = self.config.max_per_host
                        holders_map = (
                            state.holding_host_by_host.get(hypothetical_sem[1])
                            if state is not None
                            else None
                        )
                    elif kind == "extra":
                        target_id = hypothetical_sem[1]
                        for sem_id, sem_cap, h_obj, _ in live_extras:
                            if sem_id == target_id:
                                cap_s = sem_cap
                                holders_map = h_obj
                                break
                        if cap_s is None:
                            return set()
                    if cap_s is not None:
                        used_s = 0
                        free_holders: set[asyncio.Task[Any]] | None = set()
                        if holders_map:
                            for h, cnt in list(holders_map.items()):
                                if cnt <= 0 or h.done():
                                    continue
                                used_s += cnt
                                if h not in waiters_set and not _has_any_wait(h):
                                    free_holders.add(h)
                        if used_s < cap_s:
                            free_holders = None
                            return set()
                        if free_holders:
                            seeds_fp = _expand_sem_waiters(waiters_set)
                            reachable = bool(seeds_fp & free_holders) or (
                                _reaches_any_task_via_callbacks(
                                    seeds_fp,
                                    free_holders.__contains__,
                                    direct_waiting_rev=direct_waiting_rev,
                                    include_wait_active=False,
                                    ignore_timed_waits=ignore_timed_waits,
                                )
                            )
                            seeds_fp.clear()
                            free_holders = None
                            if not reachable:
                                return set()
                        else:
                            free_holders = None

            # O(1) exact fast path for coalescing onto an existing task (hypothetical_target).
            if (
                not blocked_seeds
                and hypothetical_target is not None
                and hypothetical_sem is None
                and not include_waiting_active
            ):
                if not waiters_set or hypothetical_target.done():
                    return set()
                if hypothetical_target not in waiters_set and not any(
                    _has_any_wait(t) for t in waiters_set
                ):
                    def _is_join_stop(u: asyncio.Task[Any]) -> bool:
                        if u is hypothetical_target:
                            return True
                        if state is not None and (
                            u in state.shared_tasks
                            or u in state.cancelling_tasks
                            or state.holding_global.get(u, 0) > 0
                            or bool(state.holding_host.get(u))
                        ):
                            return True
                        assert live_extras is not None
                        return any(h_obj.get(u, 0) > 0 for _, _, h_obj, _ in live_extras)

                    seeds_j = _expand_sem_waiters(waiters_set)
                    seed_hit = any(_is_join_stop(s) for s in seeds_j if s not in waiters_set)
                    if not seed_hit and not _reaches_any_task_via_callbacks(
                        seeds_j,
                        _is_join_stop,
                        direct_waiting_rev=direct_waiting_rev,
                        include_wait_active=False,
                        ignore_timed_waits=ignore_timed_waits,
                    ):
                        if not _has_any_wait(hypothetical_target):
                            seeds_j.clear()
                            return set()
                        if state is not None:
                            t_wait_g = hypothetical_target in state.waiting_global
                            t_wait_h = state.waiting_host.get(hypothetical_target)
                            if (t_wait_g ^ (t_wait_h is not None)) and not _has_any_wait(
                                hypothetical_target,
                                ignore_sem=("global",) if t_wait_g else ("host", t_wait_h),
                            ):
                                cap_t = (
                                    self.config.max_concurrency
                                    if t_wait_g
                                    else self.config.max_per_host
                                )
                                h_map_t: Any = (
                                    state.holding_global
                                    if t_wait_g
                                    else state.holding_host_by_host.get(t_wait_h)  # type: ignore[arg-type]
                                )
                                used_t = 0
                                free_t: set[asyncio.Task[Any]] = set()
                                if h_map_t:
                                    for h, cnt in list(h_map_t.items()):
                                        if cnt <= 0 or h.done():
                                            continue
                                        used_t += cnt
                                        if (
                                            h is not hypothetical_target
                                            and h not in waiters_set
                                            and h not in seeds_j
                                            and not _has_any_wait(h)
                                        ):
                                            free_t.add(h)
                                if used_t < cap_t or free_t:
                                    seeds_j.clear()
                                    return set()
                    seeds_j.clear()

            cap = {}
            used = {}
            held_by = {}
            waits_sems = {}
            waits_tasks = {}
            node_by_id = {}
            all_node_ids = set()
            blocked_ids = set()

            def _reg_node(obj: asyncio.Future[Any]) -> int:
                assert node_by_id is not None and all_node_ids is not None
                nid = id(obj)
                node_by_id[nid] = obj
                all_node_ids.add(nid)
                return nid

            for bt in blocked_seeds:
                bid = _reg_node(bt)
                blocked_ids.add(bid)
            for wt in waiters_set:
                _reg_node(wt)
            if hypothetical_target is not None and not hypothetical_target.done():
                _reg_node(hypothetical_target)

            def _add_hold(task: asyncio.Task[Any], res: tuple[Any, ...], count: int) -> None:
                if count <= 0 or task.done():
                    return
                assert held_by is not None and used is not None
                tid = _reg_node(task)
                res_map = held_by.get(tid)
                if res_map is None:
                    res_map = {}
                    held_by[tid] = res_map
                res_map[res] = res_map.get(res, 0) + count
                used[res] = used.get(res, 0) + count

            def _add_sem_wait(task: asyncio.Task[Any], res: tuple[Any, ...]) -> None:
                if task.done():
                    return
                if ignore_pending_cancel_sem_waits and _has_pending_cancel(task):
                    return
                assert waits_sems is not None
                tid = _reg_node(task)
                sem_set = waits_sems.get(tid)
                if sem_set is None:
                    sem_set = set()
                    waits_sems[tid] = sem_set
                sem_set.add(res)

            def _add_task_wait(u: asyncio.Future[Any], v: asyncio.Future[Any]) -> None:
                if u.done() or v.done():
                    return
                assert waits_tasks is not None
                uid = _reg_node(u)
                vid = _reg_node(v)
                t_set = waits_tasks.get(uid)
                if t_set is None:
                    t_set = set()
                    waits_tasks[uid] = t_set
                t_set.add(vid)

            if state is not None:
                if include_semaphores:
                    global_active = bool(state.waiting_global) or hypothetical_sem == ("global",)
                    if global_active:
                        g_res = ("global",)
                        cap[g_res] = self.config.max_concurrency
                        for t, cnt in list(state.holding_global.items()):
                            _add_hold(t, g_res, cnt)
                        for t in list(state.waiting_global):
                            _add_sem_wait(t, g_res)
                    active_hosts = set()
                    for t, host in list(state.waiting_host.items()):
                        if not t.done() and not (
                            ignore_pending_cancel_sem_waits and _has_pending_cancel(t)
                        ):
                            active_hosts.add(host)
                            _add_sem_wait(t, ("host", host))
                    if hypothetical_sem is not None and hypothetical_sem[0] == "host":
                        active_hosts.add(hypothetical_sem[1])
                    for host in active_hosts:
                        h_res = ("host", host)
                        cap[h_res] = self.config.max_per_host
                        h_holders = state.holding_host_by_host.get(host)
                        if h_holders:
                            for t, cnt in list(h_holders.items()):
                                _add_hold(t, h_res, cnt)
                for u, targets in list(state.direct_waiting.items()):
                    if u.done():
                        continue
                    for v in list(targets):
                        _add_task_wait(u, v)
                if include_waiting_active:
                    for u, targets in list(state.waiting_active.items()):
                        if u.done():
                            continue
                        for v in list(targets):
                            _add_task_wait(u, v)

            inner_timeout_ids = (
                {id(t) for t in _collect_active_inner_timeout_tasks(loop, state)}
                if ignore_timed_waits
                else set()
            )
            and_edges, or_pools = _collect_runtime_wait_graph(
                loop,
                include_wait_active=include_waiting_active,
                ignore_timed_waits=ignore_timed_waits,
                or_as_blocking=or_as_blocking,
            )
            for u, v in and_edges:
                if inner_timeout_ids and id(u) in inner_timeout_ids:
                    continue
                _add_task_wait(u, v)
            and_edges = None
            for inner_t, o_ref in list(_DIRECT_OWNER_MAP.items()):
                if inner_t.done() or inner_t.get_loop() is not loop:
                    continue
                owner_t = o_ref()
                if owner_t is not None and not owner_t.done():
                    _add_task_wait(owner_t, inner_t)
                owner_t = None

            if include_semaphores:
                for sem_id, sem_cap, h_obj, w_obj in live_extras:
                    e_res = ("extra", sem_id)
                    has_w = any(not t.done() for t in list(w_obj))
                    if not has_w and hypothetical_sem != e_res:
                        continue
                    cap[e_res] = sem_cap
                    for t, cnt in list(h_obj.items()):
                        _add_hold(t, e_res, cnt)
                    for t in list(w_obj):
                        _add_sem_wait(t, e_res)

            if hypothetical_sem is not None and hypothetical_sem not in cap:
                if hypothetical_sem[0] == "global":
                    cap[hypothetical_sem] = self.config.max_concurrency
                elif hypothetical_sem[0] == "host":
                    cap[hypothetical_sem] = self.config.max_per_host
            for t in waiters_set:
                if hypothetical_target is not None and not hypothetical_target.done():
                    _add_task_wait(t, hypothetical_target)
                if hypothetical_sem is not None and include_semaphores:
                    _add_sem_wait(t, hypothetical_sem)

            avail = {
                res: max(0, res_cap - used.get(res, 0))
                for res, res_cap in cap.items()
            }
            task_dependents = {}
            task_dependents_all = {}
            sem_waiters = {}
            sem_waiters_all = {}
            task_rem = {}
            sem_rem = {}
            or_rem = {}
            pool_done_count = []
            pool_cursor = []
            pool_consumers = []
            pool_members = []
            task_or_pools = {}
            task_or_pools_all = {}
            for members, consumers in or_pools:
                live_mids = [_reg_node(v) for v in members if not v.done()]
                if not live_mids:
                    continue
                already_done = len(members) - len(live_mids)
                pool_cons: list[tuple[int, int]] = []
                for g, thr in consumers:
                    if g.done():
                        continue
                    if inner_timeout_ids and id(g) in inner_timeout_ids:
                        continue
                    eff_threshold = thr - already_done
                    if eff_threshold <= 0:
                        continue
                    uid = _reg_node(g)
                    pool_cons.append((eff_threshold, uid))
                if not pool_cons:
                    continue
                pool_cons.sort(key=lambda item: item[0])
                pid = len(pool_done_count)
                pool_done_count.append(0)
                pool_cursor.append(0)
                pool_consumers.append(pool_cons)
                pool_members.append(live_mids)
                for _eff, uid in pool_cons:
                    or_rem[uid] = or_rem.get(uid, 0) + 1
                for vid in live_mids:
                    p_list = task_or_pools.get(vid)
                    if p_list is None:
                        p_list = []
                        task_or_pools[vid] = p_list
                    p_list.append(pid)
                    pa_list = task_or_pools_all.get(vid)
                    if pa_list is None:
                        pa_list = []
                        task_or_pools_all[vid] = pa_list
                    pa_list.append(pid)
            or_pools = None
            inner_timeout_ids = None
            for nid in all_node_ids:
                t_deps = waits_tasks.get(nid)
                if t_deps:
                    task_rem[nid] = len(t_deps)
                    for vid in t_deps:
                        dep_list = task_dependents.get(vid)
                        if dep_list is None:
                            dep_list = []
                            task_dependents[vid] = dep_list
                        dep_list.append(nid)
                        all_dep = task_dependents_all.get(vid)
                        if all_dep is None:
                            all_dep = []
                            task_dependents_all[vid] = all_dep
                        all_dep.append(nid)
                else:
                    task_rem[nid] = 0
                s_deps = waits_sems.get(nid)
                if s_deps:
                    s_cnt = 0
                    for r in s_deps:
                        all_sw = sem_waiters_all.get(r)
                        if all_sw is None:
                            all_sw = []
                            sem_waiters_all[r] = all_sw
                        all_sw.append(nid)
                        if avail.get(r, 0) < 1:
                            s_cnt += 1
                            w_list = sem_waiters.get(r)
                            if w_list is None:
                                w_list = []
                                sem_waiters[r] = w_list
                            w_list.append(nid)
                    sem_rem[nid] = s_cnt
                else:
                    sem_rem[nid] = 0

            ready = deque(
                nid
                for nid in all_node_ids
                if nid not in blocked_ids
                and task_rem[nid] == 0
                and sem_rem[nid] == 0
                and or_rem.get(nid, 0) == 0
            )
            finished = set()
            while ready:
                nid = ready.popleft()
                if nid in finished:
                    continue
                finished.add(nid)
                for uid in task_dependents.pop(nid, ()):
                    if uid in finished or uid in blocked_ids:
                        continue
                    task_rem[uid] -= 1
                    if task_rem[uid] == 0 and sem_rem[uid] == 0 and or_rem.get(uid, 0) == 0:
                        ready.append(uid)
                for pid in task_or_pools.pop(nid, ()):
                    done_c = pool_done_count[pid] + 1
                    pool_done_count[pid] = done_c
                    p_cons_cur = pool_consumers[pid]
                    cur = pool_cursor[pid]
                    n_cons = len(p_cons_cur)
                    while cur < n_cons and p_cons_cur[cur][0] <= done_c:
                        uid = p_cons_cur[cur][1]
                        cur += 1
                        if uid not in finished and uid not in blocked_ids:
                            or_rem[uid] -= 1
                            if (
                                task_rem[uid] == 0
                                and sem_rem[uid] == 0
                                and or_rem[uid] == 0
                            ):
                                ready.append(uid)
                    pool_cursor[pid] = cur
                t_holds = held_by.get(nid)
                if t_holds:
                    for r, cnt in t_holds.items():
                        prev = avail[r]
                        nxt = prev + cnt
                        avail[r] = nxt
                        if prev == 0 and nxt > 0:
                            for wid in sem_waiters.pop(r, ()):
                                if wid in finished or wid in blocked_ids:
                                    continue
                                sem_rem[wid] -= 1
                                if (
                                    task_rem[wid] == 0
                                    and sem_rem[wid] == 0
                                    and or_rem.get(wid, 0) == 0
                                ):
                                    ready.append(wid)

            unfinishable = all_node_ids - finished
            if blocked_ids:
                dep = set(blocked_ids)
                pool_visited = set()
                q = deque(bid for bid in blocked_ids if not node_by_id[bid].done())
                while q:
                    nid = q.popleft()
                    for uid in task_dependents_all.get(nid, ()):
                        if uid in unfinishable and uid not in dep:
                            dep.add(uid)
                            q.append(uid)
                    for pid in task_or_pools_all.get(nid, ()):
                        if pid in pool_visited:
                            continue
                        pool_visited.add(pid)
                        for _eff, uid in pool_consumers[pid][pool_cursor[pid]:]:
                            if uid in unfinishable and uid not in dep:
                                dep.add(uid)
                                q.append(uid)
                    t_holds = held_by.get(nid)
                    if t_holds:
                        for r in t_holds:
                            if avail.get(r, 0) < 1:
                                for wid in sem_waiters_all.get(r, ()):
                                    if wid in unfinishable and wid not in dep:
                                        dep.add(wid)
                                        q.append(wid)
                out = {
                    obj
                    for nid in dep
                    if isinstance((obj := node_by_id.get(nid)), _TASK_TYPE)
                }
            elif cycle_only and unfinishable:
                wf_adj = {}
                res_holders_unf = {}
                for h_id in unfinishable:
                    t_holds = held_by.get(h_id)
                    if not t_holds:
                        continue
                    for r, cnt in t_holds.items():
                        if cnt > 0 and avail.get(r, 0) < 1:
                            hlist = res_holders_unf.get(r)
                            if hlist is None:
                                hlist = []
                                res_holders_unf[r] = hlist
                            hlist.append(h_id)
                for r, hlist in res_holders_unf.items():
                    wf_adj[r] = hlist
                for uid in unfinishable:
                    u_edges: list[Any] = []
                    for vid in waits_tasks.get(uid, ()):
                        if vid in unfinishable:
                            u_edges.append(vid)
                    for r in waits_sems.get(uid, ()):
                        if avail.get(r, 0) < 1 and r in res_holders_unf:
                            u_edges.append(r)
                    if u_edges:
                        wf_adj[uid] = u_edges
                for pid, p_cons_cur in enumerate(pool_consumers):
                    unsat = [
                        g_uid
                        for _eff, g_uid in p_cons_cur[pool_cursor[pid]:]
                        if g_uid in unfinishable
                    ]
                    if not unsat:
                        continue
                    unf_members = [vid for vid in pool_members[pid] if vid in unfinishable]
                    if not unf_members:
                        continue
                    p_node = ("or_pool", pid)
                    for g_uid in unsat:
                        u_edges = wf_adj.get(g_uid)
                        if u_edges is None:
                            u_edges = []
                            wf_adj[g_uid] = u_edges
                        u_edges.append(p_node)
                    wf_adj[p_node] = unf_members
                index_counter = 0
                indices = {}
                lowlink = {}
                on_stack = set()
                tarjan_stack = []
                call_stack = []
                out = set()
                for root in list(wf_adj):
                    if root in indices:
                        continue
                    indices[root] = lowlink[root] = index_counter
                    index_counter += 1
                    tarjan_stack.append(root)
                    on_stack.add(root)
                    call_stack.append((root, 0))
                    while call_stack:
                        v_node, edge_idx = call_stack[-1]
                        nbrs = wf_adj.get(v_node, ())
                        if edge_idx < len(nbrs):
                            call_stack[-1] = (v_node, edge_idx + 1)
                            w_node = nbrs[edge_idx]
                            if w_node not in indices:
                                indices[w_node] = lowlink[w_node] = index_counter
                                index_counter += 1
                                tarjan_stack.append(w_node)
                                on_stack.add(w_node)
                                call_stack.append((w_node, 0))
                            elif w_node in on_stack and indices[w_node] < lowlink[v_node]:
                                lowlink[v_node] = indices[w_node]
                        else:
                            call_stack.pop()
                            if call_stack:
                                parent_n = call_stack[-1][0]
                                lowlink[parent_n] = min(lowlink[parent_n], lowlink[v_node])
                            if lowlink[v_node] == indices[v_node]:
                                scc = []
                                while True:
                                    w_node = tarjan_stack.pop()
                                    on_stack.remove(w_node)
                                    scc.append(w_node)
                                    if w_node == v_node:
                                        break
                                if len(scc) >= 2:
                                    for node in scc:
                                        if isinstance(node, int):
                                            obj = node_by_id.get(node)
                                            if isinstance(obj, _TASK_TYPE):
                                                out.add(obj)
                                elif isinstance(v_node, int) and v_node in wf_adj.get(v_node, ()):
                                    obj = node_by_id.get(v_node)
                                    if isinstance(obj, _TASK_TYPE):
                                        out.add(obj)
                                scc = None
            else:
                out = {
                    obj
                    for nid in unfinishable
                    if isinstance((obj := node_by_id.get(nid)), _TASK_TYPE)
                }
            return out
        finally:
            scc = None
            call_stack = None
            tarjan_stack = None
            on_stack = None
            lowlink = None
            indices = None
            res_holders_unf = None
            wf_adj = None
            inner_timeout_ids = None
            pool_visited = None
            pool_members = None
            pool_consumers = None
            pool_cursor = None
            pool_done_count = None
            waiters_set = None
            live_extras = None
            cap = None
            used = None
            held_by = None
            waits_sems = None
            waits_tasks = None
            active_hosts = None
            all_node_ids = None
            blocked_ids = None
            node_by_id = None
            avail = None
            task_dependents = None
            task_dependents_all = None
            sem_waiters = None
            sem_waiters_all = None
            task_rem = None
            sem_rem = None
            or_rem = None
            task_or_pools = None
            task_or_pools_all = None
            or_pools = None
            and_edges = None
            ready = None
            finished = None
            unfinishable = None
            dep = None
            q = None
            out = None

    def would_deadlock(
        self,
        loop: asyncio.AbstractEventLoop,
        waiter_tasks: Iterable[asyncio.Task[Any]],
        *,
        hypothetical_target: asyncio.Task[Any] | None = None,
        hypothetical_sem: tuple[Any, ...] | None = None,
    ) -> bool:
        """Return True iff adding the hypothetical wait causes an unresolvable RAG deadlock."""
        live_waiters: list[asyncio.Task[Any]] | None = None
        try:
            live_waiters = [t for t in waiter_tasks if not t.done()]
            if not live_waiters:
                return False
            with self._state_lock:
                state = self._loop_states.get(loop)
                unfinishable = self._find_unfinishable_locked(
                    loop,
                    state,
                    include_semaphores=True,
                    include_waiting_active=False,
                    ignore_timed_waits=True,
                    cycle_only=True,
                    hypothetical_waiters=live_waiters,
                    hypothetical_target=hypothetical_target,
                    hypothetical_sem=hypothetical_sem,
                )
                return any(t in unfinishable for t in live_waiters)
        finally:
            live_waiters = None

    def blocked_tasks_on_loop(
        self,
        loop: asyncio.AbstractEventLoop,
        self_tasks: set[asyncio.Task[Any]],
        *,
        include_semaphores: bool = False,
        ignore_pending_cancel_sem_waits: bool = False,
        or_as_blocking: bool = False,
    ) -> set[asyncio.Task[Any]]:
        """Return ``self_tasks`` plus tasks transitively blocked on them in ``loop``."""
        with self._state_lock:
            state = self._loop_states.get(loop)
            if state is None:
                return set(self_tasks)
            return self._find_unfinishable_locked(
                loop,
                state,
                blocked_seeds=self_tasks,
                include_semaphores=include_semaphores,
                include_waiting_active=True,
                ignore_pending_cancel_sem_waits=ignore_pending_cancel_sem_waits,
                or_as_blocking=or_as_blocking,
            )

    def direct_blocked_tasks_on_loop(
        self,
        loop: asyncio.AbstractEventLoop,
        self_tasks: set[asyncio.Task[Any]],
        *,
        include_semaphores: bool = False,
    ) -> set[asyncio.Task[Any]]:
        """Return ``self_tasks`` plus tasks directly awaiting them (excluding fire-and-forget siblings)."""
        with self._state_lock:
            state = self._loop_states.get(loop)
            if state is None:
                return set(self_tasks)
            return self._find_unfinishable_locked(
                loop,
                state,
                blocked_seeds=self_tasks,
                include_semaphores=include_semaphores,
                include_waiting_active=False,
            )

    @asynccontextmanager
    async def direct_wait_edge(
        self,
        loop: asyncio.AbstractEventLoop,
        target: asyncio.Task[Any],
    ) -> AsyncIterator[None]:
        """Register direct await edges from current isolation-chain owners to ``target``."""
        state = self._get_loop_state()
        with self._state_lock:
            state.active_tasks += 1
        waiter_refs: list[weakref.ReferenceType[asyncio.Task[Any]]] | None = (
            resolve_direct_owner_refs()
        )
        registered = False
        try:
            if waiter_refs and not target.done():
                if _add_waiting_edge(
                    state,
                    waiter_refs,
                    target,
                    edge_map=state.direct_waiting,
                    cleanups=state.direct_waiting_cleanups,
                ):
                    _notify_reentrant_waiters(state)
                registered = True
            yield
        finally:
            if registered and waiter_refs is not None:
                _remove_waiting_edge(
                    state,
                    waiter_refs,
                    target,
                    edge_map=state.direct_waiting,
                    cleanups=state.direct_waiting_cleanups,
                )
            waiter_refs = None
            self._release_loop_state(loop, state)

    async def await_task_or_blocked(
        self,
        loop: asyncio.AbstractEventLoop,
        task: asyncio.Task[Any],
        self_task_refs: Sequence[weakref.ReferenceType[asyncio.Task[Any]]],
        *,
        include_semaphores: bool,
        ignore_pending_cancel_sem_waits: bool = False,
        or_as_blocking: bool = False,
    ) -> None:
        """Await ``task`` until it finishes or becomes transitively blocked on ``self_task_refs``."""
        state: _LoopState | None = None
        live_self: set[asyncio.Task[Any]] | None = None
        eager_pending = False
        registered_wait_edge = False
        try:
            with self._state_lock:
                state = self._loop_states.get(loop)
                if state is not None:
                    live_self = _materialize_live_tasks(self_task_refs)
                    is_active_reentrant = self._has_reentrant_blocker_locked(
                        loop,
                        state,
                        live_self,
                        or_as_blocking=or_as_blocking,
                    )
                    if not is_active_reentrant:
                        eager_pending = self._has_transitioning_ancestor_locked(
                            loop,
                            state,
                            live_self,
                            blocked=None,
                            candidate_tasks=None,
                            or_as_blocking=or_as_blocking,
                        )
                    if task.done() or task in self._find_unfinishable_locked(
                        loop,
                        state,
                        blocked_seeds=live_self,
                        include_semaphores=include_semaphores,
                        include_waiting_active=True,
                        ignore_pending_cancel_sem_waits=ignore_pending_cancel_sem_waits,
                        or_as_blocking=or_as_blocking,
                    ):
                        return
                else:
                    is_active_reentrant = False
            live_self = None
            if state is not None:
                if is_active_reentrant:
                    should_notify = _add_waiting_edge(state, self_task_refs, task)
                    registered_wait_edge = True
                    if should_notify:
                        _notify_reentrant_waiters(state)
                elif eager_pending:
                    loop.call_soon(
                        _notify_reentrant_waiters,
                        state,
                        context=contextvars.Context(),
                    )
                cur_wa = asyncio.current_task(loop)
                gw_wa: _GuardedWaiter | None = _GuardedWaiter(
                    "wait_active",
                    weakref.ref(cur_wa) if cur_wa is not None else None,
                    tuple(self_task_refs),
                    target_ref=weakref.ref(task),
                    or_as_blocking=or_as_blocking,
                )
                cur_wa = None
                with self._state_lock:
                    state.active_tasks += 1
                    self._register_guarded_waiter_locked(loop, state, gw_wa)
                try:
                    while not task.done():
                        with self._state_lock:
                            live_self = _materialize_live_tasks(self_task_refs)
                            is_blocked = task in self._find_unfinishable_locked(
                                loop,
                                state,
                                blocked_seeds=live_self,
                                include_semaphores=include_semaphores,
                                include_waiting_active=True,
                                ignore_pending_cancel_sem_waits=ignore_pending_cancel_sem_waits,
                                or_as_blocking=or_as_blocking,
                            )
                            live_self = None
                        if is_blocked:
                            break
                        await _wait_done_or_reentrant_notify(task, state)
                finally:
                    with self._state_lock:
                        self._unregister_guarded_waiter_locked(state, gw_wa)
                    self._release_loop_state(loop, state)
                    gw_wa = None
            else:
                await _wait_done_neutral(task)
        finally:
            if registered_wait_edge and state is not None and task is not None:
                _remove_waiting_edge(state, self_task_refs, task)
            live_self = None
            state = None
            task = None  # type: ignore[assignment]

    def active_loops(self) -> list[asyncio.AbstractEventLoop]:
        """Return live non-closed loops that currently have any non-done shared or cancelling task."""
        with self._state_lock:
            loops: list[asyncio.AbstractEventLoop] = []
            for stored_loop, state in self._loop_states.items():
                if stored_loop.is_closed():
                    self._loop_states.pop(stored_loop, None)
                    continue
                if any(not t.done() for t in state.shared_tasks) or any(
                    not t.done() for t in state.cancelling_tasks
                ):
                    loops.append(stored_loop)
            return loops

    def _cancel_task_once(self, state: _LoopState, task: asyncio.Task[Any]) -> None:
        with self._state_lock:
            if task.done() or task in state.cancelling_tasks:
                return
            state.cancelling_tasks.add(task)
            should_cancel = not _is_task_cancelling(task)
        if should_cancel:
            task.cancel()

    @staticmethod
    def _evict_cancelling_inflight(state: _LoopState) -> None:
        for inf_key, inf in list(state.inflight.items()):
            if inf.task in state.cancelling_tasks or (
                inf.task is not None and (inf.task.done() or inf.is_task_cancelling())
            ):
                inf.cancelling = True
                state.inflight.pop(inf_key, None)

    @staticmethod
    def _cancel_other_loop_cb(
        sched_ref: weakref.ReferenceType[FetchScheduler],
        loop_ref: weakref.ReferenceType[asyncio.AbstractEventLoop],
    ) -> None:
        sched: FetchScheduler | None = None
        stored_loop: asyncio.AbstractEventLoop | None = None
        state: _LoopState | None = None
        candidates: list[asyncio.Task[FetchResponse]] | None = None
        task: asyncio.Task[FetchResponse] | None = None
        try:
            sched = sched_ref()
            stored_loop = loop_ref()
            if sched is None or stored_loop is None or stored_loop.is_closed():
                return
            with sched._state_lock:
                state = sched._loop_states.get(stored_loop)
                if state is None:
                    return
                state.cancel_other_loop_queued = False
                candidates = list(state.shared_tasks)
            for task in candidates:
                sched._cancel_task_once(state, task)
            with sched._state_lock:
                sched._evict_cancelling_inflight(state)
        finally:
            task = None
            candidates = None
            state = None
            stored_loop = None
            sched = None

    def cancel_active_other_loops(self, *, exclude_loop: asyncio.AbstractEventLoop) -> None:
        """Schedule non-duplicate cancellation of active shared tasks on other live event loops."""
        target_loops: list[asyncio.AbstractEventLoop] = []
        with self._state_lock:
            for stored_loop, state in self._loop_states.items():
                if (
                    stored_loop is not exclude_loop
                    and not stored_loop.is_closed()
                    and state.shared_tasks
                    and not state.cancel_other_loop_queued
                ):
                    state.cancel_other_loop_queued = True
                    target_loops.append(stored_loop)
        sched_ref = weakref.ref(self)
        for stored_loop in target_loops:
            try:
                stored_loop.call_soon_threadsafe(
                    FetchScheduler._cancel_other_loop_cb,
                    sched_ref,
                    weakref.ref(stored_loop),
                    context=contextvars.Context(),
                )
            except RuntimeError:
                with self._state_lock:
                    state = self._loop_states.get(stored_loop)
                    if state is not None:
                        state.cancel_other_loop_queued = False

    async def wait_active(self, *, cancel: bool = False) -> None:
        """Await completion of all running or cancelling shared tasks on the current loop."""
        loop = asyncio.get_running_loop()
        current = asyncio.current_task()
        self_task_refs: list[weakref.ReferenceType[asyncio.Task[Any]]] | None = (
            resolve_direct_owner_refs()
        )
        self_tasks: set[asyncio.Task[Any]] | None = None
        had_pending_cancel = _has_pending_cancel(current)
        pending_cancel: asyncio.CancelledError | None = None
        state: _LoopState | None = None
        active_all: set[asyncio.Task[FetchResponse]] | None = None
        blocked: set[asyncio.Task[Any]] | None = None
        rem_blocked: set[asyncio.Task[Any]] | None = None
        tasks: list[asyncio.Task[FetchResponse]] | None = None
        task: asyncio.Task[FetchResponse] | None = None
        transition_yields = 0
        try:
            while True:
                eager_pending = False
                need_transition_yield = False
                with self._state_lock:
                    state = self._loop_states.get(loop)
                    if state is None or (not state.shared_tasks and not state.cancelling_tasks):
                        break
                    self_tasks = _materialize_live_tasks(self_task_refs)
                    active_all = state.shared_tasks | state.cancelling_tasks
                    is_active_reentrant = self._has_reentrant_blocker_locked(
                        loop,
                        state,
                        self_tasks,
                        or_as_blocking=cancel,
                    )
                    blocked = self._find_unfinishable_locked(
                        loop,
                        state,
                        blocked_seeds=self_tasks,
                        include_semaphores=not cancel,
                        include_waiting_active=True,
                        or_as_blocking=cancel,
                    )
                    tasks = [t for t in active_all if t not in blocked]
                    if not tasks:
                        self_tasks = None
                        active_all = None
                        blocked = None
                        break
                    if (
                        transition_yields < _MAX_TRANSITION_YIELDS
                        and self._has_transitioning_ancestor_locked(
                            loop,
                            state,
                            self_tasks,
                            blocked=blocked,
                            candidate_tasks=tasks,
                            or_as_blocking=cancel,
                        )
                    ):
                        need_transition_yield = True
                        self_tasks = None
                        active_all = None
                        blocked = None
                        tasks = None
                    else:
                        if self._has_transitioning_ancestor_locked(
                            loop,
                            state,
                            self_tasks,
                            blocked=blocked,
                            candidate_tasks=tasks,
                            or_as_blocking=cancel,
                        ):
                            eager_pending = True
                        self_tasks = None
                        active_all = None
                        blocked = None
                if need_transition_yield:
                    transition_yields += 1
                    try:
                        await asyncio.sleep(0)
                    except asyncio.CancelledError as exc:
                        if pending_cancel is None:
                            pending_cancel = exc
                    continue
                if cancel:
                    for task in tasks:
                        # Never re-cancel a task that is already unwinding its cleanup finally blocks.
                        self._cancel_task_once(state, task)
                    with self._state_lock:
                        self._evict_cancelling_inflight(state)
                for task in tasks:
                    with self._state_lock:
                        self_tasks = _materialize_live_tasks(self_task_refs)
                        is_blocked = task in self._find_unfinishable_locked(
                            loop,
                            state,
                            blocked_seeds=self_tasks,
                            include_semaphores=True,
                            include_waiting_active=True,
                            ignore_pending_cancel_sem_waits=cancel,
                            or_as_blocking=cancel,
                        )
                        self_tasks = None
                    if not task.done() and not is_blocked:
                        registered_wait_edge = False
                        gw_wa: _GuardedWaiter | None = _GuardedWaiter(
                            "wait_active",
                            weakref.ref(current) if current is not None else None,
                            tuple(self_task_refs),
                            target_ref=weakref.ref(task),
                            or_as_blocking=cancel,
                        )
                        with self._state_lock:
                            state.active_tasks += 1
                            self._register_guarded_waiter_locked(loop, state, gw_wa)
                        try:
                            if is_active_reentrant:
                                should_notify = _add_waiting_edge(state, self_task_refs, task)
                                registered_wait_edge = True
                                if should_notify:
                                    _notify_reentrant_waiters(state)
                            elif eager_pending:
                                eager_pending = False
                                loop.call_soon(
                                    _notify_reentrant_waiters,
                                    state,
                                    context=contextvars.Context(),
                                )
                            while not task.done():
                                with self._state_lock:
                                    self_tasks = _materialize_live_tasks(self_task_refs)
                                    is_blocked = task in self._find_unfinishable_locked(
                                        loop,
                                        state,
                                        blocked_seeds=self_tasks,
                                        include_semaphores=True,
                                        include_waiting_active=True,
                                        ignore_pending_cancel_sem_waits=cancel,
                                        or_as_blocking=cancel,
                                    )
                                    self_tasks = None
                                if is_blocked:
                                    break
                                try:
                                    await _wait_done_or_reentrant_notify(task, state)
                                except asyncio.CancelledError as exc:
                                    if pending_cancel is None:
                                        pending_cancel = exc
                        finally:
                            with self._state_lock:
                                self._unregister_guarded_waiter_locked(state, gw_wa)
                            self._release_loop_state(loop, state)
                            gw_wa = None
                            if registered_wait_edge:
                                _remove_waiting_edge(state, self_task_refs, task)
                    if task.done():
                        if not task.cancelled():
                            task.exception()
                        with self._state_lock:
                            state.shared_tasks.discard(task)
                            state.cancelling_tasks.discard(task)
                if cancel:
                    break
                with self._state_lock:
                    self_tasks = _materialize_live_tasks(self_task_refs)
                    rem_blocked = self._find_unfinishable_locked(
                        loop,
                        state,
                        blocked_seeds=self_tasks,
                        include_semaphores=True,
                        include_waiting_active=True,
                        or_as_blocking=cancel,
                    )
                    self_tasks = None
                    if not ((state.shared_tasks | state.cancelling_tasks) - rem_blocked):
                        break
                    rem_blocked = None
            if pending_cancel is not None:
                raise pending_cancel
            if had_pending_cancel:
                await asyncio.sleep(0)
        finally:
            task = None
            tasks = None
            active_all = None
            blocked = None
            rem_blocked = None
            state = None
            self_tasks = None
            self_task_refs = None
            current = None
            pending_cancel = None

    @asynccontextmanager
    async def _acquire_host_slot(self, state: _LoopState, host: str) -> AsyncIterator[None]:
        loop = asyncio.get_running_loop()
        entry = state.host_sems.get(host)
        if entry is None:
            entry = _HostSemaphoreEntry(semaphore=asyncio.Semaphore(self.config.max_per_host))
            state.host_sems[host] = entry
        entry.active += 1
        owner = resolve_direct_owner_task()
        acquired = False
        try:
            if owner is not None and entry.semaphore.locked():
                state.waiting_host[owner] = host
                _notify_reentrant_waiters(state)
            try:
                await self.acquire_sem_guarded(
                    loop,
                    entry.semaphore,
                    hypothetical_sem=("host", host),
                    error_message=f"Reentrant per-host concurrency limit deadlock for {host}",
                )
                acquired = True
            finally:
                if owner is not None and state.waiting_host.get(owner) == host:
                    del state.waiting_host[owner]
            if owner is not None:
                if (
                    owner not in state.shared_tasks
                    and not state.holding_host.get(owner)
                    and state.holding_global.get(owner, 0) == 0
                ):
                    active_tos = _collect_active_timeouts_for_task(loop, owner)
                    if active_tos:
                        state.outer_timeouts[owner] = weakref.WeakSet(active_tos)
                    active_tos = None
                host_counts = state.holding_host.get(owner)
                if host_counts is None:
                    host_counts = {}
                    state.holding_host[owner] = host_counts
                next_cnt = host_counts.get(host, 0) + 1
                host_counts[host] = next_cnt
                by_host = state.holding_host_by_host.get(host)
                if by_host is None:
                    by_host = weakref.WeakKeyDictionary()
                    state.holding_host_by_host[host] = by_host
                by_host[owner] = next_cnt
            yield
        finally:
            if acquired:
                if owner is not None:
                    host_counts = state.holding_host.get(owner)
                    if host_counts is not None:
                        next_count = host_counts.get(host, 0) - 1
                        if next_count <= 0:
                            host_counts.pop(host, None)
                            if not host_counts:
                                state.holding_host.pop(owner, None)
                            by_host = state.holding_host_by_host.get(host)
                            if by_host is not None:
                                by_host.pop(owner, None)
                                if not by_host:
                                    state.holding_host_by_host.pop(host, None)
                        else:
                            host_counts[host] = next_count
                            by_host = state.holding_host_by_host.get(host)
                            if by_host is not None:
                                by_host[owner] = next_count
                    if (
                        not state.holding_host.get(owner)
                        and state.holding_global.get(owner, 0) == 0
                    ):
                        state.outer_timeouts.pop(owner, None)
                entry.semaphore.release()
            entry.active -= 1
            if entry.active == 0 and state.host_sems.get(host) is entry:
                del state.host_sems[host]
            owner = None

    @asynccontextmanager
    async def _acquire_global_slot(self, state: _LoopState) -> AsyncIterator[None]:
        loop = asyncio.get_running_loop()
        owner = resolve_direct_owner_task()
        acquired = False
        try:
            if owner is not None and state.global_sem.locked():
                state.waiting_global.add(owner)
                _notify_reentrant_waiters(state)
            try:
                await self.acquire_sem_guarded(
                    loop,
                    state.global_sem,
                    hypothetical_sem=("global",),
                    error_message="Reentrant concurrency limit deadlock",
                )
                acquired = True
            finally:
                if owner is not None:
                    state.waiting_global.discard(owner)
            if owner is not None:
                if (
                    owner not in state.shared_tasks
                    and not state.holding_host.get(owner)
                    and state.holding_global.get(owner, 0) == 0
                ):
                    active_tos = _collect_active_timeouts_for_task(loop, owner)
                    if active_tos:
                        state.outer_timeouts[owner] = weakref.WeakSet(active_tos)
                    active_tos = None
                state.holding_global[owner] = state.holding_global.get(owner, 0) + 1
            yield
        finally:
            if acquired:
                if owner is not None:
                    next_count = state.holding_global.get(owner, 0) - 1
                    if next_count <= 0:
                        state.holding_global.pop(owner, None)
                    else:
                        state.holding_global[owner] = next_count
                    if (
                        not state.holding_host.get(owner)
                        and state.holding_global.get(owner, 0) == 0
                    ):
                        state.outer_timeouts.pop(owner, None)
                state.global_sem.release()
            owner = None

    async def _apply_jitter(
        self,
        host: str,
        *,
        is_cancelled: Callable[[], bool] | None,
    ) -> None:
        with self._state_lock:
            if host not in self._seen_hosts:
                self._seen_hosts[host] = None
                self._seen_hosts.move_to_end(host)
                while len(self._seen_hosts) > _MAX_SEEN_HOSTS:
                    self._seen_hosts.popitem(last=False)
                return
            self._seen_hosts.move_to_end(host)
            if self.config.jitter_max_s <= 0:
                return
            delay = self._rng.uniform(self.config.jitter_min_s, self.config.jitter_max_s)
        if delay <= 0:
            return
        await _check_cancelled_async(is_cancelled)
        await self._sleep_fn(delay)
        await _check_cancelled_async(is_cancelled)

    def _release_flight_lease_if_orphaned(self, entry: _InflightEntry, key: str) -> None:
        if entry.waiters == 0 and entry.owns_flight_lease and entry.cache_version is not None:
            ver = entry.cache_version
            entry.owns_flight_lease = False
            self.cache.release_unverified_consumer(key, expected_version=ver)

    async def _execute_fetch(
        self,
        *,
        state: _LoopState,
        key: str,
        norm_host: str,
        fetcher: Callable[[dict[str, str]], Awaitable[FetchResponse]],
        bypass_cache: bool,
        had_sensitive_headers: bool,
        is_cancelled: Callable[[], bool] | None,
        should_track_unverified: Callable[[], bool] | None = None,
        on_cache_version: Callable[[int | None, bool], None] | None = None,
    ) -> FetchResponse:
        try:
            await _check_cancelled_async(is_cancelled)
            # Acquire per-host slot and sleep jitter before global semaphore so jitter never stalls other hosts.
            async with self._acquire_host_slot(state, norm_host):
                await _check_cancelled_async(is_cancelled)
                await self._apply_jitter(norm_host, is_cancelled=is_cancelled)
                await _check_cancelled_async(is_cancelled)
                async with self._acquire_global_slot(state):
                    await _check_cancelled_async(is_cancelled)

                    revalidator: CacheEntry | None = None
                    expected_version: int | None = None
                    conditional_headers: dict[str, str] = {}
                    if not bypass_cache and not had_sensitive_headers:
                        revalidator = self.cache.get_revalidator(key)
                        if revalidator is not None:
                            expected_version = revalidator._version
                            conditional_headers = self.cache.build_conditional_headers(revalidator)
                        else:
                            expected_version = self.cache.snapshot_version(key)

                    await _check_cancelled_async(is_cancelled)
                    direct_owner = resolve_direct_owner_task()
                    owner_token: (
                        contextvars.Token[tuple[weakref.ReferenceType[asyncio.Task[Any]], ...]] | None
                    ) = None
                    if direct_owner is not None and not direct_owner.done():
                        cur_chain = _ACTIVE_OWNER_CHAIN.get()
                        if not cur_chain or cur_chain[0]() is not direct_owner:
                            prev_chain = tuple(
                                ref for ref in cur_chain if (t := ref()) is not None and not t.done()
                            )
                            t = None
                            owner_token = _ACTIVE_OWNER_CHAIN.set(
                                (weakref.ref(direct_owner), *prev_chain)
                            )
                            prev_chain = ()
                    direct_owner = None
                    cancel_token = _ACTIVE_CANCEL_CHECK.set(is_cancelled)
                    try:
                        response = await fetcher(conditional_headers)
                    finally:
                        _ACTIVE_CANCEL_CHECK.reset(cancel_token)
                        if owner_token is not None:
                            _ACTIVE_OWNER_CHAIN.reset(owner_token)
                            owner_token = None
                    await _check_cancelled_async(is_cancelled)

                    if response.status_code == 304 and revalidator is not None:
                        if _is_redirected_response(response):
                            self.cache.delete(
                                key,
                                expected_version=revalidator._version,
                                mark_uncacheable=True,
                            )
                            if on_cache_version is not None:
                                on_cache_version(None, False)
                            return _clone_response(response)
                        want_lease = (
                            bool(should_track_unverified())
                            if should_track_unverified is not None
                            else False
                        )
                        refreshed, refreshed_ver, refreshed_leased = (
                            self.cache._refresh_not_modified_with_version(
                                key,
                                response,
                                fallback_entry=revalidator,
                                expected_version=revalidator._version,
                                acquire_unverified=want_lease,
                            )
                        )
                        if on_cache_version is not None:
                            on_cache_version(refreshed_ver, refreshed_leased)
                        if refreshed is not None:
                            return refreshed
                        return self.cache.reconstruct_not_modified(revalidator, response)

                    if not bypass_cache and not had_sensitive_headers:
                        if self.cache.should_cache(response, had_sensitive_request_headers=False):
                            want_lease = (
                                bool(should_track_unverified())
                                if should_track_unverified is not None
                                else False
                            )
                            stored_ver = self.cache._put_with_version(
                                key,
                                response,
                                had_sensitive_request_headers=False,
                                expected_version=expected_version,
                                initial_unverified_consumers=1 if want_lease else 0,
                            )
                            if on_cache_version is not None:
                                on_cache_version(stored_ver, bool(want_lease and stored_ver is not None))
                        else:
                            self.cache.delete(
                                key,
                                expected_version=expected_version,
                                mark_uncacheable=True,
                            )
                            if on_cache_version is not None:
                                on_cache_version(None, False)
                    elif on_cache_version is not None:
                        on_cache_version(None, False)

                    return _clone_response(response)
        finally:
            should_track_unverified = None
            on_cache_version = None

    async def schedule(
        self,
        url: str,
        fetcher: Callable[[dict[str, str]], Awaitable[FetchResponse]],
        *,
        host: str | None = None,
        dedup_key: str | None = None,
        bypass_cache: bool = False,
        had_sensitive_headers: bool = False,
        is_cancelled: Callable[[], bool] | None = None,
        on_shared_task: Callable[[asyncio.Task[FetchResponse]], None] | None = None,
        track_unverified: bool = False,
        on_cache_version: Callable[[int | None, bool], None] | None = None,
    ) -> FetchResponse:
        """Schedule a fetch with caching, single-flight coalescing, rate limits, and jitter."""
        if track_unverified and on_cache_version is None:
            raise ValueError("track_unverified=True requires on_cache_version")
        await _check_cancelled_async(is_cancelled)

        key = dedup_key if dedup_key is not None else ConditionalCache.make_key(url)
        norm_host = _extract_host(url, host)

        if bypass_cache or had_sensitive_headers:
            if on_cache_version is not None:
                on_cache_version(None, False)
            loop = asyncio.get_running_loop()
            state = self._get_loop_state()
            with self._state_lock:
                state.active_tasks += 1
            try:
                return await self._execute_fetch(
                    state=state,
                    key=key,
                    norm_host=norm_host,
                    fetcher=fetcher,
                    bypass_cache=bypass_cache,
                    had_sensitive_headers=had_sensitive_headers,
                    is_cancelled=is_cancelled,
                )
            finally:
                on_cache_version = None
                self._release_loop_state(loop, state)

        fresh = self.cache.get_fresh(key, acquire_unverified=track_unverified)
        if fresh is not None:
            if on_cache_version is not None:
                leased = bool(track_unverified and not fresh._verified)
                try:
                    on_cache_version(fresh._version, leased)
                except BaseException:
                    if leased:
                        self.cache.release_unverified_consumer(
                            key,
                            expected_version=fresh._version,
                            evict_if_unreferenced=False,
                        )
                    raise
                on_cache_version = None
            return fresh.response

        waiter_task = asyncio.current_task()
        waiter_base_cancelling = _task_cancelling_count(waiter_task)
        waiter_check: Callable[[], bool] | None = _make_waiter_cancel_check(
            waiter_task,
            waiter_base_cancelling,
            is_cancelled,
        )
        waiter_task = None

        loop = asyncio.get_running_loop()
        state = self._get_loop_state()
        with self._state_lock:
            state.active_tasks += 1
        token = object()
        entry: _InflightEntry | None = None
        task: asyncio.Task[FetchResponse] | None = None
        shared_coro: Coroutine[Any, Any, FetchResponse] | None = None
        start_gate: asyncio.Future[None] | None = None
        waiter_owner_refs: list[weakref.ReferenceType[asyncio.Task[Any]]] | None = None
        direct_owner_refs: list[weakref.ReferenceType[asyncio.Task[Any]]] | None = None
        result: FetchResponse | None = None
        waiter_err: BaseException | None = None
        try:
            entry = state.inflight.get(key)
            with self._state_lock:
                in_cancelling = (
                    entry is not None
                    and entry.task is not None
                    and entry.task in state.cancelling_tasks
                )
            if (
                entry is None
                or entry.task is None
                or entry.task.done()
                or entry.cancelling
                or in_cancelling
                or entry.is_task_cancelling()
                or entry.all_waiters_cancelled(short_circuit=True)
            ):
                if entry is not None:
                    entry.cancelling = True
                    entry.on_cancel = None
                    if (
                        entry.task is not None
                        and not entry.task.done()
                        and entry.is_task_cancelling()
                    ):
                        with self._state_lock:
                            state.cancelling_tasks.add(entry.task)
                    if state.inflight.get(key) is entry:
                        del state.inflight[key]
                waiter_ctx = contextvars.copy_context() if is_cancelled is not None else None
                entry = _InflightEntry(
                    key=key,
                    waiters=1,
                    cancel_checks={token: (waiter_ctx, waiter_check)},
                    track_unverified=track_unverified,
                )

                def _evict_on_cancel(_entry: _InflightEntry = entry) -> None:
                    if state.inflight.get(key) is _entry:
                        del state.inflight[key]

                entry.on_cancel = _evict_on_cancel
                state.inflight[key] = entry
                with self._state_lock:
                    state.active_tasks += 1
                task_ref_released = False

                def _release_task_ref() -> None:
                    nonlocal task_ref_released
                    if not task_ref_released:
                        task_ref_released = True
                        self._release_loop_state(loop, state)

                start_gate: asyncio.Future[None] = loop.create_future()

                async def _run_shared(
                    shared: _InflightEntry,
                    _start_gate: asyncio.Future[None] = start_gate,
                ) -> FetchResponse:
                    def _set_inner(
                        t: asyncio.Task[Any] | None,
                        _shared: _InflightEntry = shared,
                    ) -> None:
                        _shared.inner_task = t

                    def _record_flight_lease(
                        ver: int | None,
                        leased: bool,
                        _shared: _InflightEntry = shared,
                    ) -> None:
                        _shared.cache_version = ver
                        _shared.owns_flight_lease = leased

                    try:
                        await _start_gate
                        return await _run_isolated_on_untracked_task(
                            shared.task,
                            self._execute_fetch(
                                state=state,
                                key=key,
                                norm_host=norm_host,
                                fetcher=fetcher,
                                bypass_cache=False,
                                had_sensitive_headers=False,
                                is_cancelled=shared.all_waiters_cancelled,
                                should_track_unverified=lambda _e=shared: _e.track_unverified,
                                on_cache_version=_record_flight_lease,
                            ),
                            on_inner_task=_set_inner,
                        )
                    finally:
                        if state.inflight.get(key) is shared:
                            del state.inflight[key]
                        shared.on_cancel = None
                        shared.inner_task = None
                        shared.task = None
                        shared.cancel_checks.clear()
                        self._release_flight_lease_if_orphaned(shared, key)
                        _release_task_ref()

                shared_coro = _run_shared(entry)
                try:
                    task = _create_tracked_task(loop, shared_coro)
                except BaseException:
                    shared_coro.close()
                    if state.inflight.get(key) is entry:
                        del state.inflight[key]
                    entry.on_cancel = None
                    entry.inner_task = None
                    entry.task = None
                    entry.cancel_checks.clear()
                    _release_task_ref()
                    raise
                entry.task = task

                def _on_done(
                    finished: asyncio.Task[FetchResponse],
                    *,
                    _entry: _InflightEntry = entry,
                    _release: Callable[[], None] = _release_task_ref,
                ) -> None:
                    with self._state_lock:
                        state.shared_tasks.discard(finished)
                        state.cancelling_tasks.discard(finished)
                    if state.inflight.get(key) is _entry:
                        del state.inflight[key]
                    _entry.on_cancel = None
                    _entry.inner_task = None
                    _entry.task = None
                    _entry.cancel_checks.clear()
                    if not finished.cancelled():
                        # Consume any exception so cancelled-out shared tasks do not emit warnings.
                        finished.exception()
                    self._release_flight_lease_if_orphaned(_entry, key)
                    _release()

                if not task.done():
                    with self._state_lock:
                        state.shared_tasks.add(task)
                task.add_done_callback(_on_done)
                if on_shared_task is not None and not task.done():
                    try:
                        on_shared_task(task)
                    except BaseException:
                        entry.waiters -= 1
                        entry.cancel_checks.pop(token, None)
                        entry.waiter_errors.pop(token, None)
                        entry.cancelling = True
                        entry.on_cancel = None
                        if state.inflight.get(key) is entry:
                            del state.inflight[key]
                        self._cancel_task_once(state, task)
                        if not start_gate.done():
                            start_gate.cancel()
                        await _await_task_settled(task)
                        self._release_flight_lease_if_orphaned(entry, key)
                        with self._state_lock:
                            state.shared_tasks.discard(task)
                            state.cancelling_tasks.discard(task)
                        _release_task_ref()
                        task = None  # type: ignore[assignment]
                        raise
            else:
                direct_owner_refs = resolve_direct_owner_refs()
                live_owners: set[asyncio.Task[Any]] | None = _materialize_live_tasks(
                    direct_owner_refs
                )
                deadlocked = (
                    entry.task is not None
                    and not entry.task.done()
                    and self.would_deadlock(
                        loop,
                        live_owners,
                        hypothetical_target=entry.task,
                    )
                )
                live_owners = None
                if deadlocked:
                    direct_owner_refs = None
                    raise RuntimeError(f"Reentrant fetch cycle detected for {url}")
                waiter_owner_refs = None
                waiter_ctx = contextvars.copy_context() if is_cancelled is not None else None
                entry.waiters += 1
                if track_unverified:
                    entry.track_unverified = True
                entry.cancel_checks[token] = (waiter_ctx, waiter_check)

            task = entry.task
            assert task is not None
            if start_gate is not None:
                direct_owner_refs = resolve_direct_owner_refs()
            registered_wait_edge = False
            registered_direct_edge = False
            try:
                if direct_owner_refs and not task.done():
                    if _add_waiting_edge(
                        state,
                        direct_owner_refs,
                        task,
                        edge_map=state.direct_waiting,
                        cleanups=state.direct_waiting_cleanups,
                    ):
                        _notify_reentrant_waiters(state)
                    registered_direct_edge = True
                if start_gate is not None and not start_gate.done():
                    start_gate.set_result(None)
                start_gate = None
                try:
                    if not task.done():
                        shielded: asyncio.Future[FetchResponse] | None = asyncio.shield(task)
                        cur_join_task: asyncio.Task[Any] | None = asyncio.current_task(loop)
                        join_base_cancelling = _task_cancelling_count(cur_join_task)
                        join_owner_refs: tuple[weakref.ReferenceType[asyncio.Task[Any]], ...] | None = (
                            tuple(resolve_direct_owner_refs())
                        )
                        gw_join: _GuardedWaiter | None = _GuardedWaiter(
                            "join",
                            weakref.ref(cur_join_task) if cur_join_task is not None else None,
                            join_owner_refs,
                            target_ref=weakref.ref(task),
                            shielded_ref=weakref.ref(shielded),
                            entry_ref=weakref.ref(entry),
                        )
                        with self._state_lock:
                            self._register_guarded_waiter_locked(loop, state, gw_join)
                        try:
                            result = await shielded
                        except asyncio.CancelledError:
                            if (
                                gw_join.deadlock_box[0]
                                and not _has_pending_cancel(cur_join_task)
                                and _task_cancelling_count(cur_join_task) <= join_base_cancelling
                            ):
                                if task.done():
                                    result = task.result()
                                else:
                                    raise RuntimeError(
                                        f"Reentrant fetch cycle detected for {url}"
                                    ) from None
                            else:
                                raise
                        finally:
                            with self._state_lock:
                                self._unregister_guarded_waiter_locked(state, gw_join)
                            gw_join = None
                            shielded = None
                            cur_join_task = None
                            join_owner_refs = None
                    else:
                        result = await asyncio.shield(task)
                except asyncio.CancelledError:
                    entry.waiters -= 1
                    entry.cancel_checks.pop(token, None)
                    entry.waiter_errors.pop(token, None)
                    if entry.waiters == 0:
                        entry.cancelling = True
                        entry.on_cancel = None
                        if state.inflight.get(key) is entry:
                            del state.inflight[key]
                        self._cancel_task_once(state, task)
                        await _await_task_settled(task)
                        self._release_flight_lease_if_orphaned(entry, key)
                    raise
                except BaseException as exc:
                    entry.waiters -= 1
                    entry.cancel_checks.pop(token, None)
                    waiter_err = entry.waiter_errors.pop(token, None)
                    if entry.waiters == 0:
                        entry.cancelling = True
                        entry.on_cancel = None
                        if state.inflight.get(key) is entry:
                            del state.inflight[key]
                        if not task.done():
                            self._cancel_task_once(state, task)
                            await _await_task_settled(task)
                        self._release_flight_lease_if_orphaned(entry, key)
                    if waiter_err is not None:
                        raise waiter_err from None
                    if isinstance(exc, Exception):
                        await _check_cancelled_async(is_cancelled)
                    raise
                else:
                    try:
                        entry.cancel_checks.pop(token, None)
                        waiter_err = entry.waiter_errors.pop(token, None)
                        if waiter_err is not None:
                            raise waiter_err
                        await _check_cancelled_async(is_cancelled)
                        cloned = _clone_response(result)
                        acquired_consumer = False
                        if track_unverified and entry.cache_version is not None:
                            acquired_consumer = self.cache.acquire_unverified_consumer(
                                key,
                                expected_version=entry.cache_version,
                            )
                        if on_cache_version is not None:
                            try:
                                on_cache_version(entry.cache_version, acquired_consumer)
                            except BaseException:
                                if acquired_consumer and entry.cache_version is not None:
                                    self.cache.release_unverified_consumer(
                                        key,
                                        expected_version=entry.cache_version,
                                        evict_if_unreferenced=False,
                                    )
                                raise
                        return cloned
                    finally:
                        entry.waiters -= 1
                        if entry.waiters == 0:
                            entry.on_cancel = None
                            if state.inflight.get(key) is entry:
                                del state.inflight[key]
                            self._release_flight_lease_if_orphaned(entry, key)
            finally:
                if registered_wait_edge and waiter_owner_refs is not None and task is not None:
                    _remove_waiting_edge(state, waiter_owner_refs, task)
                if registered_direct_edge and direct_owner_refs is not None and task is not None:
                    _remove_waiting_edge(
                        state,
                        direct_owner_refs,
                        task,
                        edge_map=state.direct_waiting,
                        cleanups=state.direct_waiting_cleanups,
                    )
                # Break task/waiter_err/result/entry -> traceback -> schedule frame cycles without cyclic GC.
                if start_gate is not None and not start_gate.done():
                    start_gate.cancel()
                start_gate = None
                waiter_owner_refs = None
                direct_owner_refs = None
                waiter_check = None
                waiter_err = None
                result = None
                entry = None
                shared_coro = None
                task = None
                on_cache_version = None
        finally:
            self._release_loop_state(loop, state)

    async def run_batch(
        self,
        items: Sequence[T],
        worker: Callable[[T], Awaitable[R]],
        *,
        return_exceptions: bool = True,
        is_cancelled: Callable[[], bool] | None = None,
    ) -> list[R | BaseException]:
        """Run ``worker`` concurrently across ``items`` bounded by ``max_concurrency`` in input order."""
        if not items:
            return []
        batch_task = asyncio.current_task()
        if _has_pending_cancel(batch_task):
            await asyncio.sleep(0)

        results: list[R | BaseException] = [None] * len(items)  # type: ignore[list-item]
        next_idx = 0
        loop = asyncio.get_running_loop()
        state = self._get_loop_state()
        with self._state_lock:
            state.active_tasks += 1
        batch_owner_refs: list[weakref.ReferenceType[asyncio.Task[Any]]] | None = (
            resolve_direct_owner_refs()
        )
        tracked_workers: list[asyncio.Task[None]] = []
        done_fut: asyncio.Future[None] = loop.create_future()
        done_fut.add_done_callback(lambda fut: fut.exception() if not fut.cancelled() else None)
        remaining = [0]
        cancelled_workers: set[asyncio.Task[None]] = set()
        batch_base_cancelling = _task_cancelling_count(batch_task)
        batch_stopped = False
        first_error: BaseException | None = None

        def _batch_cancelled_externally() -> bool:
            return batch_task is not None and (
                batch_task.done()
                or _has_pending_cancel(batch_task)
                or _task_cancelling_count(batch_task) > batch_base_cancelling
            )

        def _batch_aborted() -> bool:
            return batch_stopped or done_fut.done() or _batch_cancelled_externally()

        async def _batch_worker_loop(worker_task: Any) -> None:
            nonlocal next_idx, batch_stopped, first_error
            current_exec_task = asyncio.current_task()
            cancel_exc: BaseException | None = None
            err: BaseException | None = None

            def _worker_cancelled() -> bool:
                return (
                    worker_task is not None
                    and worker_task is not batch_task
                    and _is_task_cancelling(worker_task)
                ) or (
                    current_exec_task is not None
                    and current_exec_task is not batch_task
                    and _is_task_cancelling(current_exec_task)
                )

            try:
                while next_idx < len(items):
                    if _batch_aborted() or _worker_cancelled():
                        batch_stopped = True
                        cancel_exc = asyncio.CancelledError()
                        if first_error is None:
                            first_error = cancel_exc
                        raise cancel_exc
                    idx = next_idx
                    next_idx += 1
                    try:
                        cancelled = _is_cancelled(is_cancelled)
                    except BaseException as exc:
                        batch_stopped = True
                        if first_error is None:
                            first_error = exc
                        raise
                    if _has_pending_cancel(current_exec_task) or _has_pending_cancel(worker_task):
                        batch_stopped = True
                        try:
                            await asyncio.sleep(0)
                        except asyncio.CancelledError as exc:
                            if first_error is None:
                                first_error = exc
                            raise
                    if _batch_aborted() or _worker_cancelled():
                        batch_stopped = True
                        cancel_exc = asyncio.CancelledError()
                        if first_error is None:
                            first_error = cancel_exc
                        raise cancel_exc
                    if cancelled:
                        err = SchedulerCancelledError("Batch execution cancelled")
                        if not return_exceptions:
                            batch_stopped = True
                            if first_error is None:
                                first_error = err
                            raise err
                        results[idx] = err
                        continue
                    try:
                        results[idx] = await worker(items[idx])
                    except asyncio.CancelledError as exc:
                        batch_stopped = True
                        if first_error is None:
                            first_error = exc
                        raise
                    except BaseException as exc:
                        if not return_exceptions:
                            batch_stopped = True
                            if first_error is None:
                                first_error = exc
                            raise
                        results[idx] = exc
                    if _worker_cancelled():
                        batch_stopped = True
                        if _has_pending_cancel(current_exec_task) or _has_pending_cancel(worker_task):
                            try:
                                await asyncio.sleep(0)
                            except asyncio.CancelledError as exc:
                                if first_error is None:
                                    first_error = exc
                                raise
                        cancel_exc = asyncio.CancelledError()
                        if first_error is None:
                            first_error = cancel_exc
                        raise cancel_exc
            finally:
                worker_task = None
                current_exec_task = None
                cancel_exc = None
                err = None

        async def _batch_worker(w_gate: asyncio.Future[None] | None = None) -> None:
            if w_gate is not None:
                await w_gate
                w_gate = None
            worker_task: asyncio.Task[Any] | None = asyncio.current_task()
            owner: asyncio.Task[Any] | None = worker_task if worker_task is not batch_task else None
            try:
                await _run_isolated_on_untracked_task(owner, _batch_worker_loop(worker_task))
            finally:
                worker_task = None
                owner = None

        def _on_worker_done(
            finished: asyncio.Task[None],
            *,
            _state: _LoopState = state,
            _owner_refs: list[weakref.ReferenceType[asyncio.Task[Any]]] | None = batch_owner_refs,
        ) -> None:
            if _owner_refs is not None:
                _remove_waiting_edge(
                    _state,
                    _owner_refs,
                    finished,
                    edge_map=_state.direct_waiting,
                    cleanups=_state.direct_waiting_cleanups,
                )
            remaining[0] -= 1
            fut = done_fut
            if finished.cancelled():
                if fut is not None and not fut.done():
                    fut.cancel()
            else:
                exc = finished.exception()
                if exc is not None and fut is not None and not fut.done():
                    fut.set_exception(exc)
            if remaining[0] == 0 and fut is not None and not fut.done():
                fut.set_result(None)

        worker_count = min(len(items), self.config.max_concurrency)
        workers: list[asyncio.Task[None]] = []
        worker_task: asyncio.Task[None] | None = None
        worker_coro: Coroutine[Any, Any, None] | None = None
        w_gate: asyncio.Future[None] | None = None
        spawned: asyncio.Task[None] | None = None
        err_to_raise: BaseException | None = None
        out: list[R | BaseException] = []
        try:
            for _ in range(worker_count):
                if _batch_cancelled_externally():
                    raise asyncio.CancelledError()
                if batch_stopped or done_fut.done():
                    break
                w_gate = loop.create_future()
                worker_coro = _batch_worker(w_gate)
                try:
                    worker_task = _create_tracked_task(loop, worker_coro)
                except BaseException:
                    if not w_gate.done():
                        w_gate.cancel()
                    w_gate = None
                    worker_coro.close()
                    worker_coro = None
                    raise
                worker_coro = None
                workers.append(worker_task)
                remaining[0] += 1
                if batch_owner_refs and not worker_task.done():
                    if _add_waiting_edge(
                        state,
                        batch_owner_refs,
                        worker_task,
                        edge_map=state.direct_waiting,
                        cleanups=state.direct_waiting_cleanups,
                    ):
                        _notify_reentrant_waiters(state)
                    tracked_workers.append(worker_task)
                worker_task.add_done_callback(_on_worker_done)
                if not w_gate.done():
                    w_gate.set_result(None)
                w_gate = None
                worker_task = None
            if first_error is not None:
                err_to_raise = first_error
                first_error = None
                raise err_to_raise
            if remaining[0] > 0:
                await done_fut
            elif done_fut.done():
                if done_fut.cancelled():
                    raise asyncio.CancelledError()
                done_fut.result()
            out = list(results)
        except BaseException:
            batch_stopped = True
            for spawned in workers:
                if not spawned.done() and spawned not in cancelled_workers:
                    cancelled_workers.add(spawned)
                    if not _is_task_cancelling(spawned):
                        spawned.cancel()
            for spawned in workers:
                await _await_task_settled(spawned)
            first_error = None
            raise
        finally:
            if w_gate is not None and not w_gate.done():
                w_gate.cancel()
            w_gate = None
            if batch_owner_refs is not None:
                for spawned in tracked_workers:
                    _remove_waiting_edge(
                        state,
                        batch_owner_refs,
                        spawned,
                        edge_map=state.direct_waiting,
                        cleanups=state.direct_waiting_cleanups,
                    )
            tracked_workers.clear()
            batch_owner_refs = None
            results.clear()
            first_error = None
            err_to_raise = None
            workers.clear()
            cancelled_workers.clear()
            spawned = None
            worker_task = None
            worker_coro = None
            batch_task = None
            done_fut = None  # type: ignore[assignment]
            worker = None  # type: ignore[assignment]
            items = ()
            self._release_loop_state(loop, state)

        return out


__all__ = [
    "CacheEntry",
    "ConditionalCache",
    "FetchScheduler",
    "SchedulerCancelledError",
    "resolve_active_cancel_check",
]
