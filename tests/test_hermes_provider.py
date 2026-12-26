"""Offline tests for tls_extract.hermes_provider, root __init__, and lazy imports."""

from __future__ import annotations

import asyncio
import importlib.util
import os
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest

import tls_extract
from tls_extract.hermes_provider import TlsExtractProvider
from tls_extract.models import ExtractConfig, ExtractMetadata, ExtractResult


@pytest.fixture(autouse=True)
def _isolate_provider_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Keep tests isolated from ambient HERMES_TLS_EXTRACT_* and AGENT_HTTP_IMPERSONATE_BIN env vars."""
    for key in list(os.environ):
        if key.startswith("HERMES_TLS_EXTRACT_") or key == "AGENT_HTTP_IMPERSONATE_BIN":
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("HERMES_TLS_EXTRACT_CONFIG", str(tmp_path / "no-tls-extract-config.yaml"))


class _FakeCtx:
    def __init__(
        self,
        *,
        plugin_config: dict[str, Any] | None = None,
        config_map: dict[str, Any] | None = None,
        get_config_raises: bool = False,
        cli_returns_none: bool = False,
        has_cli: bool = True,
        has_on_unload: bool = True,
    ) -> None:
        if plugin_config is not None:
            self.plugin_config = plugin_config
        self._config_map = dict(config_map or {})
        self._get_config_raises = get_config_raises
        self._cli_returns_none = cli_returns_none
        self.providers: list[Any] = []
        self.unload_callbacks: list[Any] = []
        self.cli_commands: list[tuple[Any, ...]] = []
        if not has_cli:
            self.register_cli_command = None  # type: ignore[assignment]
        if not has_on_unload:
            self.on_unload = None  # type: ignore[assignment]

    def get_config(self, key: str, default: Any = None) -> Any:
        if self._get_config_raises:
            raise RuntimeError("config unavailable")
        return self._config_map.get(key, default)

    def register_web_search_provider(self, provider: Any) -> str:
        self.providers.append(provider)
        return "provider-handle"

    def on_unload(self, callback: Any) -> str:
        self.unload_callbacks.append(callback)
        return "unload-handle"

    def register_cli_command(
        self,
        name: str,
        help: str,
        setup_fn: Any,
        handler_fn: Any = None,
        description: str = "",
    ) -> str | None:
        self.cli_commands.append((name, help, setup_fn, handler_fn, description))
        if self._cli_returns_none:
            return None
        return "cli-handle"


class _FakeExtractor:
    def __init__(
        self,
        config: ExtractConfig,
        handler: Any | None = None,
    ) -> None:
        self.config = config
        self._handler = handler
        self.calls: list[tuple[list[str], Any, Any]] = []
        self.closed = False
        self.close_count = 0

    async def extract_many(
        self,
        urls: list[str],
        *,
        mode: Any = None,
        is_cancelled: Any = None,
    ) -> list[ExtractResult]:
        self.calls.append((list(urls), mode, is_cancelled))
        if self._handler is not None:
            return await self._handler(self, urls, mode, is_cancelled)
        out: list[ExtractResult] = []
        for url in urls:
            if is_cancelled is not None and is_cancelled():
                out.append(
                    ExtractResult(
                        url=url,
                        error="Extraction cancelled",
                        metadata=ExtractMetadata(source_url=url, final_url=url),
                    )
                )
            else:
                out.append(
                    ExtractResult(
                        url=url,
                        title="Example Title",
                        content="Extracted markdown",
                        metadata=ExtractMetadata(
                            source_url=url,
                            final_url=url,
                            title="Example Title",
                            status_code=200,
                        ),
                    )
                )
        return out

    async def aclose(self) -> None:
        self.closed = True
        self.close_count += 1


def _install_fake_module(
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    attrs: dict[str, Any],
) -> types.ModuleType:
    mod = types.ModuleType(name)
    for k, v in attrs.items():
        setattr(mod, k, v)
    monkeypatch.setitem(sys.modules, name, mod)
    return mod


def _block_optional_hermes_modules(monkeypatch: pytest.MonkeyPatch) -> None:
    for mod_name in (
        "agent.estop",
        "agent.redact",
        "agent.secret_scope",
        "agent.web_search_provider",
        "hermes_cli.config",
        "tools.url_safety",
    ):
        monkeypatch.setitem(sys.modules, mod_name, None)


_REAL_NEW_EVENT_LOOP = asyncio.new_event_loop


def _new_curl_event_loop() -> asyncio.AbstractEventLoop:
    """Create a curl_cffi-compatible event loop without Windows ProactorEventLoop leaks.

    On Windows, upstream curl_cffi emits CurlCffiWarning (a RuntimeWarning
    subclass) when wrapping ProactorEventLoop and attaches a Tornado
    SelectorThread whose call_soon(create_task(thread_manager_anext())) leaks
    pending-task/coroutine warnings on synchronous loop.close() before
    SessionPool cleanup runs unless callers use SelectorEventLoop or run
    shutdown_asyncgens().
    """
    if sys.platform == "win32":
        return asyncio.SelectorEventLoop()
    return _REAL_NEW_EVENT_LOOP()


def test_provider_identity_and_setup_schema() -> None:
    provider = TlsExtractProvider()
    assert provider.name == "tls-extract"
    assert provider.display_name == "TLS Extract"
    assert provider.supports_search() is False
    assert provider.supports_extract() is True
    assert provider.is_keyless_available() is False
    with pytest.raises(NotImplementedError, match="does not support search"):
        provider.search("hermes", limit=3)

    schema = provider.get_setup_schema()
    assert schema == {
        "name": "TLS Extract",
        "badge": "local · zero API keys",
        "tag": (
            "Local TLS/H2/H3 browser-impersonating web_extract backend with "
            "parallel async extraction, SPA rescue, and PDF support."
        ),
        "env_vars": [
            {
                "key": "HERMES_TLS_EXTRACT_PROFILE",
                "prompt": "Browser TLS profile (optional, default: chrome)",
                "url": "https://github.com/nazavod777/hermes-tls-extract#configuration--tweaks",
                "optional": True,
            },
            {
                "key": "HERMES_TLS_EXTRACT_FALLBACK_PROXY",
                "prompt": "Fallback proxy URL used on soft blocks (optional, e.g. socks5h://host:port)",
                "url": "https://github.com/nazavod777/hermes-tls-extract#configuration--tweaks",
                "optional": True,
            },
        ],
    }


def test_subclasses_hermes_web_search_provider_when_available(repo_root: Path) -> None:
    code = r"""
import abc, sys, types

class FakeWebSearchProvider(abc.ABC):
    @property
    @abc.abstractmethod
    def name(self) -> str: ...

    @abc.abstractmethod
    def is_available(self) -> bool: ...

mod = types.ModuleType("agent.web_search_provider")
mod.WebSearchProvider = FakeWebSearchProvider
sys.modules["agent.web_search_provider"] = mod

from tls_extract.hermes_provider import TlsExtractProvider
assert issubclass(TlsExtractProvider, FakeWebSearchProvider)
assert isinstance(TlsExtractProvider(), FakeWebSearchProvider)
print("SUBCLASS_OK")
"""
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "SUBCLASS_OK"


def test_is_available_transport_modes_and_no_eager_curl_import(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _block_optional_hermes_modules(monkeypatch)
    monkeypatch.delitem(sys.modules, "tls_extract.transport", raising=False)
    monkeypatch.delitem(sys.modules, "curl_cffi", raising=False)
    monkeypatch.delitem(sys.modules, "curl_cffi.requests", raising=False)
    fake_pkg = tmp_path / "curl_cffi"
    fake_req = fake_pkg / "requests"
    fake_req.mkdir(parents=True)
    (fake_req / "__init__.py").write_text("", encoding="utf-8")
    fake_spec = types.SimpleNamespace(submodule_search_locations=[str(fake_pkg)])
    real_find_spec = importlib.util.find_spec
    monkeypatch.setattr(
        importlib.util,
        "find_spec",
        lambda name, *args, **kwargs: fake_spec if name == "curl_cffi" else real_find_spec(name, *args, **kwargs),
    )

    monkeypatch.setattr(
        "tls_extract.hermes_provider.resolve_curl_impersonate_bin",
        lambda configured="", *, env=None: None,
    )
    assert TlsExtractProvider(config=ExtractConfig(transport="auto")).is_available() is True
    assert TlsExtractProvider(config=ExtractConfig(transport="curl_cffi")).is_available() is True
    assert TlsExtractProvider(config=ExtractConfig(transport="curl_impersonate")).is_available() is False

    # Missing curl_cffi (including ModuleNotFoundError via None in sys.modules)
    monkeypatch.setitem(sys.modules, "curl_cffi", None)
    monkeypatch.setattr(
        importlib.util,
        "find_spec",
        lambda name, *args, **kwargs: (
            (_ for _ in ()).throw(ModuleNotFoundError("halted"))
            if name == "curl_cffi"
            else real_find_spec(name, *args, **kwargs)
        ),
    )
    assert TlsExtractProvider(config=ExtractConfig(transport="auto")).is_available() is False
    assert TlsExtractProvider(config=ExtractConfig(transport="curl_cffi")).is_available() is False

    # Only curl-impersonate binary available
    monkeypatch.setattr(
        "tls_extract.hermes_provider.resolve_curl_impersonate_bin",
        lambda configured="", *, env=None: "/usr/local/bin/curl-impersonate",
    )
    assert TlsExtractProvider(config=ExtractConfig(transport="auto")).is_available() is True
    assert TlsExtractProvider(config=ExtractConfig(transport="curl_cffi")).is_available() is False
    assert TlsExtractProvider(config=ExtractConfig(transport="curl_impersonate")).is_available() is True

    # Invalid config never raises in is_available()
    bad_ctx = _FakeCtx(plugin_config={"transport": "nonexistent_transport"})
    assert TlsExtractProvider(bad_ctx).is_available() is False


def test_config_resolution_precedence_and_force_disable_private(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_optional_hermes_modules(monkeypatch)
    monkeypatch.delenv("HERMES_TLS_EXTRACT_PROFILE", raising=False)
    monkeypatch.delenv("HERMES_TLS_EXTRACT_PROXY", raising=False)
    monkeypatch.delenv("HERMES_TLS_EXTRACT_ALLOW_PRIVATE_URLS", raising=False)

    # ctx=None works
    assert TlsExtractProvider(None).resolve_config().allow_private_urls is False

    # Explicit config forces allow_private_urls=False
    explicit = ExtractConfig(profile="safari", allow_private_urls=True)
    assert TlsExtractProvider(config=explicit).resolve_config().allow_private_urls is False
    assert TlsExtractProvider(config=explicit).resolve_config().profile == "safari"

    # plugin_config wins over get_config, while get_config fills missing/empty keys
    ctx = _FakeCtx(
        plugin_config={"profile": "firefox", "proxy": "", "allow_private_urls": True},
        config_map={
            "profile": "safari",
            "proxy": "http://127.0.0.1:8080",
            "max_retries": 4,
        },
    )
    cfg = TlsExtractProvider(ctx).resolve_config()
    assert cfg.profile == "firefox"
    assert cfg.proxy == "http://127.0.0.1:8080"
    assert cfg.max_retries == 4
    assert cfg.allow_private_urls is False

    # get_config exceptions never crash config resolution
    err_ctx = _FakeCtx(plugin_config={}, get_config_raises=True)
    assert TlsExtractProvider(err_ctx).resolve_config().profile == "chrome"

    # hermes_cli.config.get_env_value overlays os.environ and plugin_config, still cannot enable private URLs
    monkeypatch.setenv("HERMES_TLS_EXTRACT_PROFILE", "edge")
    monkeypatch.setenv("HERMES_TLS_EXTRACT_ALLOW_PRIVATE_URLS", "true")
    env_values = {
        "HERMES_TLS_EXTRACT_PROFILE": "chrome136",
        "HERMES_TLS_EXTRACT_ALLOW_PRIVATE_URLS": "1",
    }

    def fake_get_env(key: str) -> str | None:
        if key == "HERMES_TLS_EXTRACT_CURL_BIN":
            raise RuntimeError("missing secret scope")
        return env_values.get(key)

    _install_fake_module(monkeypatch, "hermes_cli.config", {"get_env_value": fake_get_env})
    cfg2 = TlsExtractProvider(ctx).resolve_config()
    assert cfg2.profile == "chrome136"
    assert cfg2.allow_private_urls is False


async def test_extract_contract_order_dicts_invalid_and_kwargs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_optional_hermes_modules(monkeypatch)
    created: list[_FakeExtractor] = []

    async def handler(
        ext: _FakeExtractor,
        urls: list[str],
        mode: Any,
        is_cancelled: Any,
    ) -> list[ExtractResult]:
        out: list[ExtractResult] = []
        for idx, url in enumerate(urls):
            if idx == 0:
                out.append(
                    ExtractResult(
                        url="https://example.com/final",
                        title="OK Page",
                        content="Hello **world**",
                        metadata=ExtractMetadata(
                            source_url=url,
                            final_url="https://example.com/final",
                            title="OK Page",
                            status_code=200,
                        ),
                    )
                )
            elif idx == 1:
                out.append(
                    ExtractResult(
                        url=url,
                        error="HTTP 403 from origin: Cloudflare interactive challenge — use browser tool",
                        metadata=ExtractMetadata(
                            source_url=url,
                            final_url=url,
                            status_code=403,
                        ),
                    )
                )
            else:
                out.append(
                    ExtractResult(
                        url=url,
                        error="HTTP 404 from origin: Not Found",
                        metadata=ExtractMetadata(
                            source_url=url,
                            final_url=url,
                            status_code=404,
                        ),
                    )
                )
        return out

    def factory(cfg: ExtractConfig) -> _FakeExtractor:
        ext = _FakeExtractor(cfg, handler=handler)
        created.append(ext)
        return ext

    provider = TlsExtractProvider(config=ExtractConfig(extract_mode="auto"), extractor_factory=factory)

    assert await provider.extract([]) == []

    results = await provider.extract(
        [
            "https://example.com/start",
            {"url": "https://blocked.example/page"},
            12345,
            {"href": "https://missing.example/404"},
            {"url": "   "},
        ],
        format="article",
        include_raw=True,
        max_chars=500,
        unknown_future_flag="ignored",
    )

    assert len(results) == 5
    # Success omits error, preserves sourceURL and final URL
    assert "error" not in results[0]
    assert results[0]["url"] == "https://example.com/final"
    assert results[0]["title"] == "OK Page"
    assert results[0]["content"] == "Hello **world**"
    assert results[0]["raw_content"] == "Hello **world**"
    assert results[0]["metadata"]["sourceURL"] == "https://example.com/start"
    assert results[0]["metadata"]["finalURL"] == "https://example.com/final"
    assert results[0]["metadata"]["statusCode"] == 200

    # Origin HTTP errors preserved cleanly
    assert results[1]["error"] == "HTTP 403 from origin: Cloudflare interactive challenge — use browser tool"
    assert results[2]["url"] == ""
    assert "Invalid URL item at index 2" in results[2]["error"]
    assert results[3]["error"] == "HTTP 404 from origin: Not Found"
    assert results[4]["url"] == ""
    assert "Invalid URL item at index 4" in results[4]["error"]

    # Format mapping passed through
    assert created[0].calls[0][1] == "article"
    for fmt, expected_mode in (
        ("raw", "raw"),
        ("full", "full"),
        ("auto", "auto"),
        ("markdown", None),
        ("html", None),
        (None, None),
    ):
        await provider.extract(["https://example.com/start"], format=fmt)
        assert created[0].calls[-1][1] == expected_mode

    await provider.aclose()


async def test_extract_all_invalid_and_short_backend_result(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_optional_hermes_modules(monkeypatch)
    factory_called = False

    async def short_handler(
        ext: _FakeExtractor,
        urls: list[str],
        mode: Any,
        is_cancelled: Any,
    ) -> list[ExtractResult]:
        return [
            ExtractResult(
                url=urls[0],
                title="Only First",
                content="body",
                metadata=ExtractMetadata(source_url=urls[0], final_url=urls[0], status_code=200),
            )
        ]

    def factory(cfg: ExtractConfig) -> _FakeExtractor:
        nonlocal factory_called
        factory_called = True
        return _FakeExtractor(cfg, handler=short_handler)

    provider = TlsExtractProvider(config=ExtractConfig(), extractor_factory=factory)
    only_bad = await provider.extract([None, {}])
    assert factory_called is False
    assert len(only_bad) == 2
    assert all("Invalid URL item" in item["error"] for item in only_bad)

    partial = await provider.extract(["https://a.example", "https://b.example"])
    assert factory_called is True
    assert "error" not in partial[0]
    assert partial[1]["url"] == "https://b.example"
    assert partial[1]["error"] == "Extract backend returned no result for this URL"
    await provider.aclose()


async def test_pause_and_cancellation_preflight_and_mid_batch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_optional_hermes_modules(monkeypatch)
    seen_estop_args: list[tuple[str, Any]] = []
    paused = True

    def check_paused(name: str, log: Any) -> bool:
        seen_estop_args.append((name, log))
        return paused

    _install_fake_module(monkeypatch, "agent.estop", {"check_paused": check_paused})

    created: list[_FakeExtractor] = []

    async def mid_batch_handler(
        ext: _FakeExtractor,
        urls: list[str],
        mode: Any,
        is_cancelled: Any,
    ) -> list[ExtractResult]:
        nonlocal paused
        out: list[ExtractResult] = []
        for idx, url in enumerate(urls):
            if idx == 1:
                paused = True
            if is_cancelled is not None and is_cancelled():
                out.append(
                    ExtractResult(
                        url=url,
                        error="Extraction cancelled",
                        metadata=ExtractMetadata(source_url=url, final_url=url),
                    )
                )
            else:
                out.append(
                    ExtractResult(
                        url=url,
                        title="OK",
                        content="text",
                        metadata=ExtractMetadata(source_url=url, final_url=url, status_code=200),
                    )
                )
        return out

    def factory(cfg: ExtractConfig) -> _FakeExtractor:
        ext = _FakeExtractor(cfg, handler=mid_batch_handler)
        created.append(ext)
        return ext

    provider = TlsExtractProvider(config=ExtractConfig(), extractor_factory=factory)

    # Pre-flight paused via estop
    preflight = await provider.extract(["https://user:pass@a.example/x", 42])
    assert created == []
    assert preflight[0]["error"] == "Extraction paused"
    assert "pass" not in preflight[0]["url"]
    assert "pass" not in preflight[0]["metadata"]["sourceURL"]
    assert "Invalid URL item at index 1" in preflight[1]["error"]
    assert seen_estop_args and seen_estop_args[0][0] == "tls-extract"

    # Pre-flight cancelled via is_cancelled kwarg
    paused = False
    cancelled_out = await provider.extract(["https://a.example"], is_cancelled=lambda: True)
    assert created == []
    assert cancelled_out[0]["error"] == "Extraction cancelled"

    # Mid-batch pause via estop
    mid = await provider.extract(["https://first.example", "https://second.example"])
    assert len(created) == 1
    assert "error" not in mid[0]
    assert mid[1]["error"] == "Extraction paused"
    await provider.aclose()


async def test_url_safety_defense_in_depth(monkeypatch: pytest.MonkeyPatch) -> None:
    _block_optional_hermes_modules(monkeypatch)
    safety_state = {"mode": "block_private"}

    def is_safe_url(url: str) -> bool:
        if safety_state["mode"] == "raise":
            raise RuntimeError("safety check boom")
        return "127.0.0.1" not in url

    _install_fake_module(monkeypatch, "tools.url_safety", {"is_safe_url": is_safe_url})

    async def redirect_handler(
        ext: _FakeExtractor,
        urls: list[str],
        mode: Any,
        is_cancelled: Any,
    ) -> list[ExtractResult]:
        return [
            ExtractResult(
                url="http://127.0.0.1/admin",
                title="Secret",
                content="sensitive",
                metadata=ExtractMetadata(
                    source_url=urls[0],
                    final_url="http://127.0.0.1/admin",
                    title="Secret",
                    status_code=200,
                ),
            )
        ]

    provider = TlsExtractProvider(
        config=ExtractConfig(),
        extractor_factory=lambda cfg: _FakeExtractor(cfg, handler=redirect_handler),
    )
    blocked = await provider.extract(["https://public.example/redirect"])
    assert blocked[0]["error"] == "Blocked: URL targets a private or internal network address"
    assert blocked[0]["content"] == ""
    assert blocked[0]["raw_content"] == ""
    assert blocked[0]["metadata"]["sourceURL"] == "https://public.example/redirect"
    assert blocked[0]["metadata"]["finalURL"] == "http://127.0.0.1/admin"
    assert blocked[0]["metadata"]["statusCode"] == 200

    # Raising safety helper fails closed
    safety_state["mode"] = "raise"
    fail_closed = await provider.extract(["https://public.example/ok"])
    assert fail_closed[0]["error"] == "Blocked: URL targets a private or internal network address"
    await provider.aclose()


async def test_secret_redaction_in_config_errors_and_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_optional_hermes_modules(monkeypatch)
    _install_fake_module(
        monkeypatch,
        "agent.redact",
        {"redact_sensitive_text": lambda text: text.replace("sk-secret-token", "[REDACTED]")},
    )

    bad_ctx = _FakeCtx(plugin_config={"proxy": "ftp://alice:hunter2@proxy.example:21"})
    provider = TlsExtractProvider(bad_ctx)
    cfg_err = await provider.extract(["https://example.com"])
    assert "error" in cfg_err[0]
    assert "alice" not in cfg_err[0]["error"]
    assert "hunter2" not in cfg_err[0]["error"]

    async def leak_handler(
        ext: _FakeExtractor,
        urls: list[str],
        mode: Any,
        is_cancelled: Any,
    ) -> list[ExtractResult]:
        return [
            ExtractResult(
                url=urls[0],
                error="proxy failed http://bob:supersecret@proxy.example:8080 key=sk-secret-token",
                metadata=ExtractMetadata(source_url=urls[0], final_url=urls[0]),
            )
        ]

    provider2 = TlsExtractProvider(
        config=ExtractConfig(),
        extractor_factory=lambda cfg: _FakeExtractor(cfg, handler=leak_handler),
    )
    out = await provider2.extract(["https://example.com"])
    assert "bob" not in out[0]["error"]
    assert "supersecret" not in out[0]["error"]
    assert "sk-secret-token" not in out[0]["error"]
    assert "[REDACTED]" in out[0]["error"]
    await provider2.aclose()


async def test_extractor_reuse_swap_aclose_and_close(monkeypatch: pytest.MonkeyPatch) -> None:
    _block_optional_hermes_modules(monkeypatch)
    created: list[_FakeExtractor] = []

    def factory(cfg: ExtractConfig) -> _FakeExtractor:
        ext = _FakeExtractor(cfg)
        created.append(ext)
        return ext

    ctx = _FakeCtx(plugin_config={"profile": "chrome"})
    provider = TlsExtractProvider(ctx, extractor_factory=factory)

    await provider.extract(["https://a.example"])
    await provider.extract(["https://b.example"])
    assert len(created) == 1
    assert created[0].closed is False

    # Config change swaps extractor and awaits old.aclose()
    ctx.plugin_config["profile"] = "firefox"
    await provider.extract(["https://c.example"])
    assert len(created) == 2
    assert created[0].closed is True
    assert created[0].close_count == 1
    assert created[1].closed is False

    # Sync close() inside a running event loop schedules close cleanly
    provider.close()
    await asyncio.sleep(0)
    assert created[1].closed is True
    assert created[1].close_count == 1

    # Idempotent aclose() / close()
    await provider.aclose()
    provider.close()
    assert created[1].close_count == 1


def test_sync_close_without_running_loop(monkeypatch: pytest.MonkeyPatch) -> None:
    _block_optional_hermes_modules(monkeypatch)
    created: list[_FakeExtractor] = []

    def factory(cfg: ExtractConfig) -> _FakeExtractor:
        ext = _FakeExtractor(cfg)
        created.append(ext)
        return ext

    provider = TlsExtractProvider(config=ExtractConfig(), extractor_factory=factory)
    asyncio.run(provider.extract(["https://a.example"]))
    assert len(created) == 1
    assert created[0].closed is False

    provider.close()
    assert created[0].closed is True
    assert created[0].close_count == 1


async def test_concurrent_config_swap_waits_for_inflight_extract_before_closing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_optional_hermes_modules(monkeypatch)
    created: list[_FakeExtractor] = []
    first_started = asyncio.Event()
    release_first = asyncio.Event()

    async def slow_handler(
        ext: _FakeExtractor,
        urls: list[str],
        mode: Any,
        is_cancelled: Any,
    ) -> list[ExtractResult]:
        if ext.config.profile == "chrome":
            first_started.set()
            await asyncio.wait_for(release_first.wait(), timeout=5.0)
            assert ext.closed is False
        return [
            ExtractResult(
                url=url,
                title=ext.config.profile,
                content="ok",
                metadata=ExtractMetadata(source_url=url, final_url=url, status_code=200),
            )
            for url in urls
        ]

    def factory(cfg: ExtractConfig) -> _FakeExtractor:
        ext = _FakeExtractor(cfg, handler=slow_handler)
        created.append(ext)
        return ext

    ctx = _FakeCtx(plugin_config={"profile": "chrome"})
    provider = TlsExtractProvider(ctx, extractor_factory=factory)

    inflight = asyncio.create_task(provider.extract(["https://slow.example"]))
    await asyncio.wait_for(first_started.wait(), timeout=5.0)

    # Swap config while the first call is still executing on created[0].
    ctx.plugin_config["profile"] = "firefox"
    second_result = await provider.extract(["https://fast.example"])
    assert len(created) == 2
    assert second_result[0]["title"] == "firefox"
    assert created[0].closed is False
    assert created[1].closed is False

    # Completing the in-flight call retires and closes created[0].
    release_first.set()
    first_result = await inflight
    assert first_result[0]["title"] == "chrome"
    assert "error" not in first_result[0]
    assert created[0].closed is True
    assert created[0].close_count == 1
    assert created[1].closed is False

    await provider.aclose()
    assert created[1].closed is True


async def test_aclose_awaits_pending_task_from_sync_close(monkeypatch: pytest.MonkeyPatch) -> None:
    _block_optional_hermes_modules(monkeypatch)
    close_started = asyncio.Event()
    allow_close_finish = asyncio.Event()
    created: list[_FakeExtractor] = []

    class _SlowCloseExtractor(_FakeExtractor):
        async def aclose(self) -> None:
            close_started.set()
            await asyncio.wait_for(allow_close_finish.wait(), timeout=5.0)
            self.closed = True
            self.close_count += 1

    def factory(cfg: ExtractConfig) -> _SlowCloseExtractor:
        ext = _SlowCloseExtractor(cfg)
        created.append(ext)
        return ext

    provider = TlsExtractProvider(config=ExtractConfig(), extractor_factory=factory)
    await provider.extract(["https://a.example"])
    assert len(created) == 1

    provider.close()
    await asyncio.wait_for(close_started.wait(), timeout=5.0)
    assert created[0].closed is False

    aclose_task = asyncio.create_task(provider.aclose())
    await asyncio.sleep(0)
    assert aclose_task.done() is False

    allow_close_finish.set()
    await aclose_task
    assert created[0].closed is True
    assert created[0].close_count == 1


async def test_extract_resilience_on_backend_exceptions_and_cancel_propagation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_optional_hermes_modules(monkeypatch)
    _install_fake_module(
        monkeypatch,
        "agent.redact",
        {"redact_sensitive_text": lambda text: text.replace("sk-leak", "[REDACTED]")},
    )

    state = {"mode": "closed"}

    async def failing_handler(
        ext: _FakeExtractor,
        urls: list[str],
        mode: Any,
        is_cancelled: Any,
    ) -> list[ExtractResult]:
        if state["mode"] == "closed":
            raise RuntimeError("TlsExtractor is closed")
        if state["mode"] == "secret":
            raise RuntimeError("boom http://alice:pw@proxy.example:8080 sk-leak")
        raise asyncio.CancelledError

    provider = TlsExtractProvider(
        config=ExtractConfig(),
        extractor_factory=lambda cfg: _FakeExtractor(cfg, handler=failing_handler),
    )

    closed_res = await provider.extract(["https://a.example", 99])
    assert closed_res[0]["error"] == "Extraction cancelled"
    assert "Invalid URL item at index 1" in closed_res[1]["error"]

    state["mode"] = "secret"
    secret_res = await provider.extract(["https://a.example", "https://b.example"])
    for entry in secret_res:
        assert "alice" not in entry["error"]
        assert "pw@" not in entry["error"]
        assert "sk-leak" not in entry["error"]
        assert "[REDACTED]" in entry["error"]

    state["mode"] = "cancel"
    with pytest.raises(asyncio.CancelledError):
        await provider.extract(["https://a.example"])

    await provider.aclose()


async def test_profile_secret_scope_isolation(monkeypatch: pytest.MonkeyPatch) -> None:
    _block_optional_hermes_modules(monkeypatch)

    class FakeUnscopedSecretError(RuntimeError):
        def __init__(self, key: str, message: str = "") -> None:
            super().__init__(message or f"Unscoped secret: {key}")
            self.key = key

    scope_state = {"bound": True, "multiplex": True, "raise_in_get": False}
    monkeypatch.setenv("HERMES_TLS_EXTRACT_PROFILE", "safari")
    monkeypatch.setenv("HERMES_TLS_EXTRACT_PROXY", "http://127.0.0.1:9999")

    _install_fake_module(
        monkeypatch,
        "agent.secret_scope",
        {
            "UnscopedSecretError": FakeUnscopedSecretError,
            "current_secret_scope": lambda: object() if scope_state["bound"] else None,
            "is_multiplex_active": lambda: scope_state["multiplex"],
        },
    )

    def fake_get_env(key: str) -> str | None:
        if scope_state["raise_in_get"] and key == "HERMES_TLS_EXTRACT_PROXY":
            raise FakeUnscopedSecretError(key, "no profile scope")
        return None

    _install_fake_module(monkeypatch, "hermes_cli.config", {"get_env_value": fake_get_env})

    provider = TlsExtractProvider(_FakeCtx())

    # Bound scope missing keys must NOT leak launch os.environ values.
    scoped_cfg = provider.resolve_config()
    assert scoped_cfg.profile == "chrome"
    assert scoped_cfg.proxy is None

    # Multiplex active with no bound scope raises UnscopedSecretError; is_available() returns False.
    scope_state["bound"] = False
    assert provider.is_available() is False
    with pytest.raises(FakeUnscopedSecretError):
        provider.resolve_config()
    with pytest.raises(FakeUnscopedSecretError):
        await provider.extract(["https://example.com"])

    # Direct UnscopedSecretError from get_env_value propagates cleanly from resolve_config/extract.
    scope_state["bound"] = True
    scope_state["raise_in_get"] = True
    assert provider.is_available() is False
    with pytest.raises(FakeUnscopedSecretError):
        provider.resolve_config()
    with pytest.raises(FakeUnscopedSecretError):
        await provider.extract(["https://example.com"])


async def test_cancel_during_retired_close_await_tracks_pending_and_releases_slot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_optional_hermes_modules(monkeypatch)
    chrome_close_started = asyncio.Event()
    allow_chrome_close = asyncio.Event()
    created: list[_FakeExtractor] = []

    class _GatedCloseExtractor(_FakeExtractor):
        async def aclose(self) -> None:
            if self.config.profile == "chrome":
                chrome_close_started.set()
                await asyncio.wait_for(allow_chrome_close.wait(), timeout=5.0)
            self.closed = True
            self.close_count += 1

    def factory(cfg: ExtractConfig) -> _GatedCloseExtractor:
        ext = _GatedCloseExtractor(cfg)
        created.append(ext)
        return ext

    ctx = _FakeCtx(plugin_config={"profile": "chrome"})
    provider = TlsExtractProvider(ctx, extractor_factory=factory)

    # 1. Warm up chrome (active_uses returns to 0).
    await provider.extract(["https://chrome.example"])
    assert len(created) == 1

    # 2. Swap chrome -> firefox; task_ff pauses while awaiting chrome.aclose().
    ctx.plugin_config["profile"] = "firefox"
    task_ff = asyncio.create_task(provider.extract(["https://ff.example"]))
    await asyncio.wait_for(chrome_close_started.wait(), timeout=5.0)
    assert len(created) == 2
    ff_slot = provider._slot
    assert ff_slot is not None and ff_slot.config.profile == "firefox"
    assert ff_slot.active_uses == 1

    # 3. Swap firefox -> safari while task_ff still holds firefox_slot.
    ctx.plugin_config["profile"] = "safari"
    task_sf = asyncio.create_task(provider.extract(["https://sf.example"]))
    safari_res = await task_sf
    assert "error" not in safari_res[0]
    assert len(created) == 3
    assert ff_slot.retired is True
    assert ff_slot.active_uses == 1
    assert created[0].closed is False
    assert created[1].closed is False

    # 4. Cancel task_ff during chrome's retired-close await.
    task_ff.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task_ff

    assert ff_slot.active_uses == 0
    assert created[1].closed is True
    assert created[0].closed is False
    assert len(provider._pending_closes) == 1

    # 5. Unblock chrome and await aclose(); all 3 extractors end cleanly closed.
    allow_chrome_close.set()
    await provider.aclose()
    assert len(provider._pending_closes) == 0
    assert [ext.closed for ext in created] == [True, True, True]
    assert [ext.close_count for ext in created] == [1, 1, 1]


async def test_concurrent_aclose_calls_all_wait_for_completion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_optional_hermes_modules(monkeypatch)
    close_started = asyncio.Event()
    allow_close = asyncio.Event()
    created: list[_FakeExtractor] = []

    class _SlowCloseExtractor(_FakeExtractor):
        async def aclose(self) -> None:
            close_started.set()
            await asyncio.wait_for(allow_close.wait(), timeout=5.0)
            self.closed = True
            self.close_count += 1

    def factory(cfg: ExtractConfig) -> _SlowCloseExtractor:
        ext = _SlowCloseExtractor(cfg)
        created.append(ext)
        return ext

    provider = TlsExtractProvider(config=ExtractConfig(), extractor_factory=factory)
    await provider.extract(["https://a.example"])

    t1 = asyncio.create_task(provider.aclose())
    await asyncio.wait_for(close_started.wait(), timeout=5.0)
    t2 = asyncio.create_task(provider.aclose())
    await asyncio.sleep(0)
    assert t1.done() is False
    assert t2.done() is False

    allow_close.set()
    await asyncio.gather(t1, t2)
    assert created[0].closed is True
    assert created[0].close_count == 1


async def test_env_overlay_parity_and_rotation_for_impersonate_bin(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _block_optional_hermes_modules(monkeypatch)
    monkeypatch.delenv("AGENT_HTTP_IMPERSONATE_BIN", raising=False)
    monkeypatch.delenv("HERMES_TLS_EXTRACT_CURL_BIN", raising=False)
    monkeypatch.setattr(
        importlib.util,
        "find_spec",
        lambda name: None if name == "curl_cffi" else object(),
    )

    bin1 = tmp_path / "curl-impersonate-1"
    bin2 = tmp_path / "curl-impersonate-2"
    for path in (bin1, bin2):
        path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        path.chmod(0o755)

    active = {"bin": str(bin1)}
    _install_fake_module(
        monkeypatch,
        "hermes_cli.config",
        {"get_env_value": lambda key: active["bin"] if key == "AGENT_HTTP_IMPERSONATE_BIN" else None},
    )

    seen: list[tuple[_FakeExtractor, dict[str, str]]] = []

    def factory(cfg: ExtractConfig, *, env: Any = None) -> _FakeExtractor:
        ext = _FakeExtractor(cfg)
        seen.append((ext, dict(env or {})))
        return ext

    provider = TlsExtractProvider(
        config=ExtractConfig(transport="curl_impersonate"),
        extractor_factory=factory,
    )
    assert provider.is_available() is True

    await provider.extract(["https://one.example"])
    assert len(seen) == 1
    assert seen[0][1]["AGENT_HTTP_IMPERSONATE_BIN"] == str(bin1)

    # Same env reuses the extractor.
    await provider.extract(["https://two.example"])
    assert len(seen) == 1

    # Changing AGENT_HTTP_IMPERSONATE_BIN rotates the extractor and closes the old one.
    active["bin"] = str(bin2)
    await provider.extract(["https://three.example"])
    assert len(seen) == 2
    assert seen[0][0].closed is True
    assert seen[1][1]["AGENT_HTTP_IMPERSONATE_BIN"] == str(bin2)
    await provider.aclose()
    assert seen[1][0].closed is True

    # Default TlsExtractor path (no custom factory) also receives merged_env.
    default_provider = TlsExtractProvider(config=ExtractConfig(transport="curl_impersonate"))
    slot, _ = default_provider._checkout_slot_sync(
        ExtractConfig(transport="curl_impersonate"),
        (("AGENT_HTTP_IMPERSONATE_BIN", str(bin2)),),
        {"AGENT_HTTP_IMPERSONATE_BIN": str(bin2)},
        loop=asyncio.get_running_loop(),
    )
    try:
        assert slot.extractor._env["AGENT_HTTP_IMPERSONATE_BIN"] == str(bin2)
    finally:
        await default_provider._release_extractor(slot)
        await default_provider.aclose()


def test_transport_works_without_curl_cffi_when_curl_impersonate_present(
    repo_root: Path,
    tmp_path: Path,
) -> None:
    fake_bin = tmp_path / "curl-impersonate"
    fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_bin.chmod(0o755)

    code = r"""
import sys
from importlib.abc import MetaPathFinder

class BlockCurlCffi(MetaPathFinder):
    def find_spec(self, fullname, path, target=None):
        if fullname == "curl_cffi" or fullname.startswith("curl_cffi."):
            raise ModuleNotFoundError("curl_cffi blocked for test")
        return None

sys.meta_path.insert(0, BlockCurlCffi())

fake_bin = sys.argv[1]
from tls_extract.hermes_provider import TlsExtractProvider
from tls_extract.models import ExtractConfig
from tls_extract.pipeline import TlsExtractor
from tls_extract.transport import CurlImpersonateTransport, _HAS_CURL_CFFI

assert _HAS_CURL_CFFI is False

cfg_cffi = ExtractConfig(transport="curl_cffi", curl_impersonate_bin=fake_bin)
cfg_auto = ExtractConfig(transport="auto", curl_impersonate_bin=fake_bin)
cfg_bin = ExtractConfig(transport="curl_impersonate", curl_impersonate_bin=fake_bin)

assert TlsExtractProvider(config=cfg_cffi).is_available() is False
assert TlsExtractProvider(config=cfg_auto).is_available() is True
assert TlsExtractProvider(config=cfg_bin).is_available() is True

ext_auto = TlsExtractor(config=cfg_auto)
assert isinstance(ext_auto.transport._get_transport(cfg_auto, {}), CurlImpersonateTransport)
ext_bin = TlsExtractor(config=cfg_bin)
assert isinstance(ext_bin.transport._get_transport(cfg_bin, {}), CurlImpersonateTransport)
assert "curl_cffi" not in sys.modules
print("NO_CURL_CFFI_OK")
"""
    proc = subprocess.run(
        [sys.executable, "-c", code, str(fake_bin)],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "NO_CURL_CFFI_OK"


def test_auto_cache_key_tracks_effective_transport_and_curl_bin(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import tls_extract.pipeline as pipeline_mod
    import tls_extract.transport as transport_mod

    bin1 = tmp_path / "curl-imp-1"
    bin2 = tmp_path / "curl-imp-2"
    for path in (bin1, bin2):
        path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        path.chmod(0o755)

    monkeypatch.setattr(transport_mod, "_HAS_CURL_CFFI", False)
    cfg1 = ExtractConfig(transport="auto", curl_impersonate_bin=str(bin1))
    cfg2 = ExtractConfig(transport="auto", curl_impersonate_bin=str(bin2))
    ctx1 = pipeline_mod._build_request_context(
        "https://example.com/",
        "example.com",
        cfg1,
        mode_override=None,
        caller_headers=(),
        active_env={},
    )
    ctx2 = pipeline_mod._build_request_context(
        "https://example.com/",
        "example.com",
        cfg2,
        mode_override=None,
        caller_headers=(),
        active_env={},
    )
    assert ctx1.dedup_key != ctx2.dedup_key

    monkeypatch.setattr(transport_mod, "_HAS_CURL_CFFI", True)
    ctx_cffi = pipeline_mod._build_request_context(
        "https://example.com/",
        "example.com",
        cfg1,
        mode_override=None,
        caller_headers=(),
        active_env={},
    )
    assert ctx_cffi.dedup_key != ctx1.dedup_key


def test_is_available_respects_loaded_transport_curl_cffi_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_optional_hermes_modules(monkeypatch)
    import tls_extract.transport as transport_mod

    monkeypatch.setattr(transport_mod, "_HAS_CURL_CFFI", False)
    monkeypatch.setattr(
        "tls_extract.hermes_provider.resolve_curl_impersonate_bin",
        lambda configured="", *, env=None: None,
    )
    assert TlsExtractProvider(config=ExtractConfig(transport="auto")).is_available() is False
    assert TlsExtractProvider(config=ExtractConfig(transport="curl_cffi")).is_available() is False


def test_is_available_rejects_unknown_profile_without_importing_curl_cffi(
    repo_root: Path,
    tmp_path: Path,
) -> None:
    fake_bin = tmp_path / "curl-impersonate"
    fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_bin.chmod(0o755)

    code = r"""
import sys
from tls_extract.hermes_provider import TlsExtractProvider
from tls_extract.models import ExtractConfig

fake_bin = sys.argv[1]
assert TlsExtractProvider(
    config=ExtractConfig(profile="does-not-exist", transport="auto", curl_impersonate_bin=fake_bin)
).is_available() is False
assert TlsExtractProvider(
    config=ExtractConfig(
        profile="chrome",
        escalation_profiles=("does-not-exist",),
        transport="auto",
        curl_impersonate_bin=fake_bin,
    )
).is_available() is False
assert "curl_cffi" not in sys.modules
print("PROFILE_LAZY_OK")
"""
    proc = subprocess.run(
        [sys.executable, "-c", code, str(fake_bin)],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "PROFILE_LAZY_OK"


async def test_sync_close_requeues_extractor_when_create_task_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_optional_hermes_modules(monkeypatch)
    created: list[_FakeExtractor] = []

    def factory(cfg: ExtractConfig) -> _FakeExtractor:
        ext = _FakeExtractor(cfg)
        created.append(ext)
        return ext

    provider = TlsExtractProvider(config=ExtractConfig(), extractor_factory=factory)
    await provider.extract(["https://a.example"])
    assert len(created) == 1

    loop = asyncio.get_running_loop()
    real_create_task = loop.create_task

    def rejecting_create_task(coro: Any, *args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("task factory rejected")

    monkeypatch.setattr(loop, "create_task", rejecting_create_task)
    provider.close()
    assert created[0].closed is False
    assert len(provider._deferred_close_extractors) == 1

    monkeypatch.setattr(loop, "create_task", real_create_task)
    await provider.aclose()
    assert created[0].closed is True
    assert created[0].close_count == 1
    assert len(provider._deferred_close_extractors) == 0


async def test_home_env_change_rotates_extractor(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _block_optional_hermes_modules(monkeypatch)
    home1 = tmp_path / "home1"
    home2 = tmp_path / "home2"
    home1.mkdir()
    home2.mkdir()

    seen: list[tuple[_FakeExtractor, str]] = []

    def factory(cfg: ExtractConfig, *, env: Any = None) -> _FakeExtractor:
        ext = _FakeExtractor(cfg)
        seen.append((ext, str((env or {}).get("HOME", ""))))
        return ext

    provider = TlsExtractProvider(config=ExtractConfig(), extractor_factory=factory)

    monkeypatch.setenv("HOME", str(home1))
    await provider.extract(["https://one.example"])
    assert len(seen) == 1
    assert seen[0][1] == str(home1)

    monkeypatch.setenv("HOME", str(home2))
    await provider.extract(["https://two.example"])
    assert len(seen) == 2
    assert seen[0][0].closed is True
    assert seen[1][1] == str(home2)

    await provider.aclose()
    assert seen[1][0].closed is True


def test_is_available_checks_required_deps_lazily_and_ignores_optional_fitz(
    repo_root: Path,
) -> None:
    code_missing_pypdf = r"""
import sys
from importlib.abc import MetaPathFinder

class BlockPypdf(MetaPathFinder):
    def find_spec(self, fullname, path, target=None):
        if fullname == "pypdf" or fullname.startswith("pypdf."):
            return None
        return None

sys.meta_path.insert(0, BlockPypdf())
sys.modules["pypdf"] = None

from tls_extract.hermes_provider import TlsExtractProvider
assert TlsExtractProvider().is_available() is False
assert "trafilatura" not in sys.modules
assert "curl_cffi" not in sys.modules
print("PYPDF_MISSING_OK")
"""
    proc1 = subprocess.run(
        [sys.executable, "-c", code_missing_pypdf],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc1.returncode == 0, proc1.stderr
    assert proc1.stdout.strip() == "PYPDF_MISSING_OK"

    code_missing_fitz = r"""
import sys
sys.modules["fitz"] = None
sys.modules["pymupdf"] = None

from tls_extract.hermes_provider import TlsExtractProvider
assert TlsExtractProvider().is_available() is True
assert "trafilatura" not in sys.modules
assert "curl_cffi" not in sys.modules
print("FITZ_OPTIONAL_OK")
"""
    proc2 = subprocess.run(
        [sys.executable, "-c", code_missing_fitz],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc2.returncode == 0, proc2.stderr
    assert proc2.stdout.strip() == "FITZ_OPTIONAL_OK"


@pytest.mark.parametrize("exc_cls", [RuntimeError, OSError])
def test_sync_close_without_loop_requeues_and_closes_coro_on_error(
    monkeypatch: pytest.MonkeyPatch,
    recwarn: pytest.WarningsRecorder,
    exc_cls: type[Exception],
) -> None:
    _block_optional_hermes_modules(monkeypatch)
    created: list[_FakeExtractor] = []

    def factory(cfg: ExtractConfig) -> _FakeExtractor:
        ext = _FakeExtractor(cfg)
        created.append(ext)
        return ext

    provider = TlsExtractProvider(config=ExtractConfig(), extractor_factory=factory)
    asyncio.run(provider.extract(["https://a.example"]))
    assert len(created) == 1

    real_new_event_loop = asyncio.events.new_event_loop
    monkeypatch.setattr(
        asyncio.events,
        "new_event_loop",
        lambda: (_ for _ in ()).throw(exc_cls("cannot create loop")),
    )
    provider.close()
    assert created[0].closed is False
    assert len(provider._deferred_close_extractors) == 1
    assert not any(issubclass(w.category, RuntimeWarning) for w in recwarn)

    monkeypatch.setattr(asyncio.events, "new_event_loop", real_new_event_loop)
    asyncio.run(provider.aclose())
    assert created[0].closed is True
    assert created[0].close_count == 1
    assert len(provider._deferred_close_extractors) == 0


def test_cancelled_close_task_requeues_unfinished_extractors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_optional_hermes_modules(monkeypatch)
    created: list[_FakeExtractor] = []

    class _MidFlightCancelExtractor(_FakeExtractor):
        def __init__(self, config: ExtractConfig) -> None:
            super().__init__(config)
            self.started = asyncio.Event()
            self.gate = asyncio.Event()

        async def aclose(self) -> None:
            self.started.set()
            await self.gate.wait()
            self.closed = True
            self.close_count += 1

    def factory(cfg: ExtractConfig) -> _MidFlightCancelExtractor:
        ext = _MidFlightCancelExtractor(cfg)
        created.append(ext)
        return ext

    # Case 1: close() right before asyncio.run() shuts down cancels task mid-flight.
    provider = TlsExtractProvider(config=ExtractConfig(), extractor_factory=factory)

    async def _run_and_cancel_mid_flight() -> None:
        await provider.extract(["https://a.example"])
        provider.close()
        await asyncio.wait_for(created[0].started.wait(), timeout=5.0)

    asyncio.run(_run_and_cancel_mid_flight())
    assert created[0].closed is False
    assert len(provider._deferred_close_extractors) == 1

    # Complete close on a fresh loop.
    created[0].gate.set()
    asyncio.run(provider.aclose())
    assert created[0].closed is True
    assert created[0].close_count == 1
    assert len(provider._deferred_close_extractors) == 0

    # Case 2: close task cancelled before its first step.
    provider2 = TlsExtractProvider(
        config=ExtractConfig(),
        extractor_factory=lambda cfg: (_FakeExtractor(cfg)),
    )

    async def _run_pre_start_cancel() -> _FakeExtractor:
        await provider2.extract(["https://b.example"])
        slot = provider2._slot
        assert slot is not None
        ext = slot.extractor
        provider2.close()
        pending = next(iter(provider2._pending_closes))
        assert pending.task is not None
        pending.task.cancel()
        await asyncio.sleep(0)
        return ext

    ext2 = asyncio.run(_run_pre_start_cancel())
    assert ext2.closed is False
    assert len(provider2._deferred_close_extractors) == 1

    asyncio.run(provider2.aclose())
    assert ext2.closed is True
    assert ext2.close_count == 1
    assert len(provider2._deferred_close_extractors) == 0


async def test_aclose_drains_requeued_extractor_when_awaited_close_task_cancelled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_optional_hermes_modules(monkeypatch)

    # Case 1: mid-flight cancel while aclose() is concurrently waiting.
    started = asyncio.Event()
    gate = asyncio.Event()
    attempts = {"count": 0}
    created1: list[_FakeExtractor] = []

    class _CancelOnceExtractor(_FakeExtractor):
        async def aclose(self) -> None:
            attempts["count"] += 1
            if attempts["count"] == 1:
                started.set()
                await asyncio.wait_for(gate.wait(), timeout=5.0)
            self.closed = True
            self.close_count += 1

    def factory1(cfg: ExtractConfig) -> _CancelOnceExtractor:
        ext = _CancelOnceExtractor(cfg)
        created1.append(ext)
        return ext

    provider1 = TlsExtractProvider(config=ExtractConfig(), extractor_factory=factory1)
    await provider1.extract(["https://mid.example"])
    provider1.close()
    await asyncio.wait_for(started.wait(), timeout=5.0)
    pending1 = next(iter(provider1._pending_closes))
    assert pending1.task is not None

    aclose_waiter1 = asyncio.create_task(provider1.aclose())
    await asyncio.sleep(0)
    pending1.task.cancel()
    await asyncio.wait_for(aclose_waiter1, timeout=5.0)
    assert created1[0].closed is True
    assert created1[0].close_count == 1
    assert len(provider1._deferred_close_extractors) == 0

    # Case 2: pre-start cancel while aclose() is concurrently waiting.
    created2: list[_FakeExtractor] = []

    def factory2(cfg: ExtractConfig) -> _FakeExtractor:
        ext = _FakeExtractor(cfg)
        created2.append(ext)
        return ext

    provider2 = TlsExtractProvider(config=ExtractConfig(), extractor_factory=factory2)
    await provider2.extract(["https://pre.example"])
    provider2.close()
    pending2 = next(iter(provider2._pending_closes))
    assert pending2.task is not None
    aclose_waiter2 = asyncio.create_task(provider2.aclose())
    pending2.task.cancel()
    await asyncio.wait_for(aclose_waiter2, timeout=5.0)
    assert created2[0].closed is True
    assert created2[0].close_count == 1
    assert len(provider2._deferred_close_extractors) == 0


async def test_real_tls_extractor_failed_aclose_is_requeued_and_retried(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_optional_hermes_modules(monkeypatch)
    from tls_extract.pipeline import TlsExtractor

    class _CountingTransport:
        def __init__(self) -> None:
            self.cleanup_calls = 0

        def active_loops(self) -> list[Any]:
            return []

        def is_in_active_close_context(self) -> bool:
            return False

        async def aclose(self) -> None:
            self.cleanup_calls += 1

    fake_transport = _CountingTransport()
    real_extractor = TlsExtractor(config=ExtractConfig())
    real_extractor.transport = fake_transport  # type: ignore[assignment]

    provider = TlsExtractProvider(
        config=ExtractConfig(),
        extractor_factory=lambda cfg: real_extractor,
    )
    loop = asyncio.get_running_loop()
    slot, _ = provider._checkout_slot_sync(
        ExtractConfig(),
        (),
        {},
        loop=loop,
    )
    await provider._release_extractor(slot)

    real_create_task = loop.create_task

    def rejecting_create_task(coro: Any, *args: Any, **kwargs: Any) -> Any:
        coro.close()
        raise RuntimeError("task factory rejected")

    monkeypatch.setattr(loop, "create_task", rejecting_create_task)
    try:
        # Must terminate cleanly without infinite loop and retain the unclosed TlsExtractor.
        await provider.aclose()
    finally:
        monkeypatch.setattr(loop, "create_task", real_create_task)

    assert fake_transport.cleanup_calls == 0
    assert real_extractor in provider._deferred_close_extractors

    # Restoring create_task allows the next aclose() to actually drain and close it.
    await asyncio.wait_for(provider.aclose(), timeout=5.0)
    assert fake_transport.cleanup_calls == 1
    assert len(provider._deferred_close_extractors) == 0


def test_cross_loop_aclose_with_stopped_and_closed_owner_loop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import gc
    import warnings

    _block_optional_hermes_modules(monkeypatch)

    # Case 1a: Loop A stops BEFORE running the scheduled close task; Loop B closes once,
    # and resuming Loop A does NOT double-close.
    calls1 = {"count": 0}

    class _CountingExt1:
        async def aclose(self) -> None:
            calls1["count"] += 1

    ext1 = _CountingExt1()
    provider1 = TlsExtractProvider(config=ExtractConfig(), extractor_factory=lambda cfg: ext1)
    loop_a1 = asyncio.new_event_loop()
    try:
        slot1, _ = provider1._checkout_slot_sync(ExtractConfig(), (), {}, loop=loop_a1)
        loop_a1.run_until_complete(provider1._release_extractor(slot1))

        loop_a1.call_soon(provider1.close)
        loop_a1.call_soon(loop_a1.stop)
        loop_a1.run_forever()
        assert len(provider1._pending_closes) == 1
        pending1 = next(iter(provider1._pending_closes))
        assert pending1.task is not None and not pending1.task.done()
        assert calls1["count"] == 0

        loop_b1 = asyncio.new_event_loop()
        try:
            loop_b1.run_until_complete(asyncio.wait_for(provider1.aclose(), timeout=1.0))
        finally:
            loop_b1.close()
        assert calls1["count"] == 1

        # Resuming Loop A lets the cancelled task drain cleanly without double-closing.
        loop_a1.run_until_complete(asyncio.sleep(0))
        assert calls1["count"] == 1
    finally:
        loop_a1.close()

    # Case 1b: stopped -> Loop B aclose() -> loop_a.close() WITHOUT resuming Loop A -> zero RuntimeWarnings.
    calls1b = {"count": 0}

    class _CountingExt1b:
        async def aclose(self) -> None:
            calls1b["count"] += 1

    ext1b = _CountingExt1b()
    provider1b = TlsExtractProvider(config=ExtractConfig(), extractor_factory=lambda cfg: ext1b)
    with warnings.catch_warnings(record=True) as caught1b:
        warnings.simplefilter("always")
        loop_a1b = asyncio.new_event_loop()
        slot1b, _ = provider1b._checkout_slot_sync(ExtractConfig(), (), {}, loop=loop_a1b)
        loop_a1b.run_until_complete(provider1b._release_extractor(slot1b))
        loop_a1b.call_soon(provider1b.close)
        loop_a1b.call_soon(loop_a1b.stop)
        loop_a1b.run_forever()
        assert len(provider1b._pending_closes) == 1
        pending1b = next(iter(provider1b._pending_closes))
        assert pending1b.task is not None and not pending1b.task.done()
        assert calls1b["count"] == 0

        loop_b1b = asyncio.new_event_loop()
        try:
            loop_b1b.run_until_complete(asyncio.wait_for(provider1b.aclose(), timeout=1.0))
        finally:
            loop_b1b.close()
        assert calls1b["count"] == 1
        loop_a1b.close()
        del pending1b, loop_a1b
        gc.collect()
    assert not [w for w in caught1b if issubclass(w.category, RuntimeWarning)]

    # Case 2: Loop A starts aclose() (paused mid-flight) then stops; Loop B returns promptly
    # without double-closing; resuming Loop A finishes the close cleanly once.
    calls2 = {"count": 0}
    started2 = asyncio.Event()
    gate2 = asyncio.Event()

    class _PausedExt2:
        async def aclose(self) -> None:
            started2.set()
            await gate2.wait()
            calls2["count"] += 1

    ext2 = _PausedExt2()
    provider2 = TlsExtractProvider(config=ExtractConfig(), extractor_factory=lambda cfg: ext2)
    loop_a2 = asyncio.new_event_loop()
    try:
        slot2, _ = provider2._checkout_slot_sync(ExtractConfig(), (), {}, loop=loop_a2)
        loop_a2.run_until_complete(provider2._release_extractor(slot2))

        async def _start_and_pause() -> None:
            provider2.close()
            await asyncio.wait_for(started2.wait(), timeout=1.0)

        loop_a2.run_until_complete(_start_and_pause())

        loop_b2 = asyncio.new_event_loop()
        try:
            loop_b2.run_until_complete(asyncio.wait_for(provider2.aclose(), timeout=1.0))
        finally:
            loop_b2.close()
        assert calls2["count"] == 0

        async def _resume_and_finish() -> None:
            gate2.set()
            await asyncio.wait_for(provider2.aclose(), timeout=1.0)

        loop_a2.run_until_complete(_resume_and_finish())
        assert calls2["count"] == 1
    finally:
        loop_a2.close()

    # Case 3: Loop A is closed before running the scheduled close task; Loop B reclaims and closes once
    # with zero RuntimeWarnings.
    calls3 = {"count": 0}

    class _CountingExt3:
        async def aclose(self) -> None:
            calls3["count"] += 1

    ext3 = _CountingExt3()
    provider3 = TlsExtractProvider(config=ExtractConfig(), extractor_factory=lambda cfg: ext3)
    with warnings.catch_warnings(record=True) as caught3:
        warnings.simplefilter("always")
        loop_a3 = asyncio.new_event_loop()
        slot3, _ = provider3._checkout_slot_sync(ExtractConfig(), (), {}, loop=loop_a3)
        loop_a3.run_until_complete(provider3._release_extractor(slot3))
        loop_a3.call_soon(provider3.close)
        loop_a3.call_soon(loop_a3.stop)
        loop_a3.run_forever()
        assert len(provider3._pending_closes) == 1
        pending3 = next(iter(provider3._pending_closes))
        assert pending3.task is not None and not pending3.task.done()
        assert calls3["count"] == 0
        loop_a3.close()

        loop_b3 = asyncio.new_event_loop()
        try:
            loop_b3.run_until_complete(asyncio.wait_for(provider3.aclose(), timeout=1.0))
        finally:
            loop_b3.close()
        assert calls3["count"] == 1
        del pending3, loop_a3
        gc.collect()
    assert not [w for w in caught3 if issubclass(w.category, RuntimeWarning)]


def test_cross_loop_aclose_does_not_block_on_saturated_executor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import concurrent.futures
    import threading
    import time

    _block_optional_hermes_modules(monkeypatch)
    started = asyncio.Event()
    gate = asyncio.Event()
    close_calls = {"count": 0}

    class _PausedExt:
        async def aclose(self) -> None:
            started.set()
            await gate.wait()
            close_calls["count"] += 1

    ext = _PausedExt()
    provider = TlsExtractProvider(config=ExtractConfig(), extractor_factory=lambda cfg: ext)
    loop_a = asyncio.new_event_loop()
    loop_b = asyncio.new_event_loop()
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=2)
    release_workers = threading.Event()
    worker_ready = threading.Barrier(3)
    try:
        slot, _ = provider._checkout_slot_sync(ExtractConfig(), (), {}, loop=loop_a)
        loop_a.run_until_complete(provider._release_extractor(slot))

        async def _start_and_pause() -> None:
            provider.close()
            await asyncio.wait_for(started.wait(), timeout=1.0)

        loop_a.run_until_complete(_start_and_pause())

        def _block_worker() -> None:
            worker_ready.wait(timeout=2.0)
            release_workers.wait(timeout=5.0)

        loop_b.set_default_executor(pool)
        futs = [pool.submit(_block_worker), pool.submit(_block_worker)]
        worker_ready.wait(timeout=2.0)

        t0 = time.monotonic()
        loop_b.run_until_complete(asyncio.wait_for(provider.aclose(), timeout=1.0))
        elapsed = time.monotonic() - t0
        assert elapsed < 0.3
        assert close_calls["count"] == 0

        release_workers.set()
        for fut in futs:
            fut.result(timeout=2.0)

        async def _finish() -> None:
            gate.set()
            await asyncio.wait_for(provider.aclose(), timeout=1.0)

        loop_a.run_until_complete(_finish())
        assert close_calls["count"] == 1
    finally:
        release_workers.set()
        pool.shutdown(wait=True)
        loop_b.close()
        loop_a.close()


@pytest.mark.parametrize("callback_exc", [RuntimeError("cb boom"), asyncio.CancelledError()])
async def test_eager_task_add_done_callback_failure_prevents_double_close(
    monkeypatch: pytest.MonkeyPatch,
    callback_exc: BaseException,
) -> None:
    _block_optional_hermes_modules(monkeypatch)
    events: list[str] = []
    started = asyncio.Event()
    gate = asyncio.Event()
    unwind_gate = asyncio.Event()
    closed = {"flag": False}

    class _SuspendingExt:
        async def aclose(self) -> None:
            events.append("start")
            if len(events) == 1:
                started.set()
                try:
                    await gate.wait()
                except asyncio.CancelledError:
                    await unwind_gate.wait()
                    events.append("unwind")
                    raise
                return
            events.append("finish")
            closed["flag"] = True

    class _FailCbTask(asyncio.tasks._PyTask):
        def __init__(self, coro: Any, *, loop: asyncio.AbstractEventLoop, **kwargs: Any) -> None:
            self._should_fail_cb = True
            super().__init__(coro, loop=loop, **kwargs)

        def add_done_callback(self, fn: Any, *, context: Any = None) -> None:
            if self._should_fail_cb:
                self._should_fail_cb = False
                raise callback_exc
            super().add_done_callback(fn, context=context)

    ext = _SuspendingExt()
    provider = TlsExtractProvider(config=ExtractConfig(), extractor_factory=lambda cfg: ext)
    loop = asyncio.get_running_loop()
    slot, _ = provider._checkout_slot_sync(ExtractConfig(), (), {}, loop=loop)
    await provider._release_extractor(slot)

    orig_factory = loop.get_task_factory()
    failed_once = {"flag": False}

    def eager_fail_factory(target_loop: asyncio.AbstractEventLoop, coro: Any, **kwargs: Any) -> Any:
        if not failed_once["flag"] and getattr(coro, "__qualname__", "").endswith(
            "_launch_close_task.<locals>._runner"
        ):
            failed_once["flag"] = True
            task = _FailCbTask(coro, loop=target_loop, **kwargs)
            # Pop the auto-scheduled initial step so stepping eagerly does not double-step.
            target_loop._ready.pop()  # type: ignore[attr-defined]
            prev = asyncio.tasks._current_tasks.get(target_loop)
            if prev is not None:
                asyncio.tasks._leave_task(target_loop, prev)
            try:
                task._Task__step()  # type: ignore[attr-defined]
            finally:
                if prev is not None:
                    asyncio.tasks._enter_task(target_loop, prev)
            return task
        return asyncio.Task(coro, loop=target_loop, **kwargs)

    loop.set_task_factory(eager_fail_factory)
    try:
        first_aclose = asyncio.create_task(provider.aclose())
        await asyncio.wait_for(started.wait(), timeout=1.0)
        await asyncio.sleep(0)
        if isinstance(callback_exc, asyncio.CancelledError):
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(first_aclose, timeout=1.0)
            second_aclose = asyncio.create_task(provider.aclose())
            await asyncio.sleep(0)
            assert events == ["start"]
            assert not second_aclose.done()
            unwind_gate.set()
            await asyncio.wait_for(second_aclose, timeout=1.0)
        else:
            assert events == ["start"]
            assert not first_aclose.done()
            unwind_gate.set()
            await asyncio.wait_for(first_aclose, timeout=1.0)
    finally:
        unwind_gate.set()
        gate.set()
        loop.set_task_factory(orig_factory)

    assert closed["flag"] is True
    assert events == ["start", "unwind", "start", "finish"]


def test_closed_loop_disposal_preserves_exclusive_ownership(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import threading

    import tls_extract.hermes_provider as hp

    _block_optional_hermes_modules(monkeypatch)
    events: list[str] = []
    started = asyncio.Event()
    never_set = asyncio.Event()
    unwind_started = threading.Event()
    unwind_gate = threading.Event()
    second_waiting = threading.Event()
    first_call = {"flag": True}

    real_wait = hp._wait_for_future_or_delay

    async def tracked_wait(
        loop: asyncio.AbstractEventLoop,
        fut: asyncio.Future[None],
        delay_s: float,
    ) -> None:
        second_waiting.set()
        await real_wait(loop, fut, delay_s)

    monkeypatch.setattr(hp, "_wait_for_future_or_delay", tracked_wait)
    # Bypass eager loop-close disposal so t1 and t2 race on _await_pending_close's disposing guard.
    monkeypatch.setattr(hp._LoopWatchdog, "__del__", lambda self: None)

    class _SlowUnwindExt:
        async def aclose(self) -> None:
            if first_call["flag"]:
                first_call["flag"] = False
                events.append("start")
                started.set()
                try:
                    await never_set.wait()
                finally:
                    events.append("unwind_started")
                    unwind_started.set()
                    unwind_gate.wait(timeout=2.0)
                    events.append("unwind_finished")
                return
            events.append("retry")

    ext = _SlowUnwindExt()
    provider = TlsExtractProvider(config=ExtractConfig(), extractor_factory=lambda cfg: ext)
    loop_a = asyncio.new_event_loop()
    slot, _ = provider._checkout_slot_sync(ExtractConfig(), (), {}, loop=loop_a)
    loop_a.run_until_complete(provider._release_extractor(slot))

    async def _start_and_suspend() -> None:
        provider.close()
        await asyncio.wait_for(started.wait(), timeout=1.0)

    loop_a.run_until_complete(_start_and_suspend())
    loop_a.close()

    def _run_aclose() -> None:
        loop = asyncio.new_event_loop()
        try:
            loop.run_until_complete(asyncio.wait_for(provider.aclose(), timeout=3.0))
        finally:
            loop.close()

    t1 = threading.Thread(target=_run_aclose)
    t2 = threading.Thread(target=_run_aclose)
    try:
        t1.start()
        assert unwind_started.wait(timeout=2.0)
        t2.start()
        assert second_waiting.wait(timeout=2.0)
        assert events == ["start", "unwind_started"]
        unwind_gate.set()
        t1.join(timeout=3.0)
        t2.join(timeout=3.0)
        assert not t1.is_alive()
        assert not t2.is_alive()
    finally:
        unwind_gate.set()
        t1.join(timeout=2.0)
        t2.join(timeout=2.0)

    assert events == ["start", "unwind_started", "unwind_finished", "retry"]


def test_sync_close_recovers_closed_owner_loop_pending_closes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import gc
    import warnings

    _block_optional_hermes_modules(monkeypatch)

    # Case 1: sync close() with NO running loop after Loop A closed before stepping.
    calls1 = {"count": 0}

    class _CountingExt1:
        async def aclose(self) -> None:
            calls1["count"] += 1

    provider1 = TlsExtractProvider(config=ExtractConfig(), extractor_factory=lambda cfg: _CountingExt1())
    with warnings.catch_warnings(record=True) as caught1:
        warnings.simplefilter("always")
        loop_a1 = asyncio.new_event_loop()
        slot1, _ = provider1._checkout_slot_sync(ExtractConfig(), (), {}, loop=loop_a1)
        loop_a1.run_until_complete(provider1._release_extractor(slot1))
        loop_a1.call_soon(provider1.close)
        loop_a1.call_soon(loop_a1.stop)
        loop_a1.run_forever()
        loop_a1.close()
        del loop_a1
        provider1.close()
        gc.collect()

    assert calls1["count"] == 1
    assert len(provider1._pending_closes) == 0
    assert len(provider1._deferred_close_extractors) == 0
    assert not [w for w in caught1 if issubclass(w.category, RuntimeWarning)]

    # Case 2: sync close() on a running Loop B after Loop A closed before stepping.
    calls2 = {"count": 0}

    class _CountingExt2:
        async def aclose(self) -> None:
            calls2["count"] += 1

    provider2 = TlsExtractProvider(config=ExtractConfig(), extractor_factory=lambda cfg: _CountingExt2())
    with warnings.catch_warnings(record=True) as caught2:
        warnings.simplefilter("always")
        loop_a2 = asyncio.new_event_loop()
        slot2, _ = provider2._checkout_slot_sync(ExtractConfig(), (), {}, loop=loop_a2)
        loop_a2.run_until_complete(provider2._release_extractor(slot2))
        loop_a2.call_soon(provider2.close)
        loop_a2.call_soon(loop_a2.stop)
        loop_a2.run_forever()
        loop_a2.close()
        del loop_a2

        loop_b2 = asyncio.new_event_loop()
        try:

            async def _close_on_loop_b() -> None:
                provider2.close()
                await asyncio.sleep(0)

            loop_b2.run_until_complete(asyncio.wait_for(_close_on_loop_b(), timeout=1.0))
        finally:
            loop_b2.close()
        gc.collect()

    assert calls2["count"] == 1
    assert len(provider2._pending_closes) == 0
    assert len(provider2._deferred_close_extractors) == 0
    assert not [w for w in caught2 if issubclass(w.category, RuntimeWarning)]


def test_url_safety_saturated_executor_cancel_and_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import concurrent.futures
    import threading
    import time

    import tls_extract.hermes_provider as hp

    _block_optional_hermes_modules(monkeypatch)

    # Case 1: saturated executor + is_cancelled flipping True before safety check.
    safety_calls = {"count": 0}
    cancel_state = {"flag": False}

    def counting_is_safe_url(url: str) -> bool:
        safety_calls["count"] += 1
        return True

    _install_fake_module(monkeypatch, "tools.url_safety", {"is_safe_url": counting_is_safe_url})

    async def flip_cancel_handler(
        ext: _FakeExtractor,
        urls: list[str],
        mode: Any,
        is_cancelled: Any,
    ) -> list[ExtractResult]:
        cancel_state["flag"] = True
        return [
            ExtractResult(
                url=url,
                title="Should Not Leak",
                content="unchecked",
                metadata=ExtractMetadata(source_url=url, final_url=url, status_code=200),
            )
            for url in urls
        ]

    provider1 = TlsExtractProvider(
        config=ExtractConfig(),
        extractor_factory=lambda cfg: _FakeExtractor(cfg, handler=flip_cancel_handler),
    )
    loop1 = asyncio.new_event_loop()
    pool1 = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    release1 = threading.Event()
    ready1 = threading.Barrier(2)
    try:
        loop1.set_default_executor(pool1)
        bfut1 = pool1.submit(lambda: (ready1.wait(timeout=2.0), release1.wait(timeout=5.0)))
        ready1.wait(timeout=2.0)
        t0 = time.monotonic()
        res1 = loop1.run_until_complete(
            provider1.extract(["https://example.com"], is_cancelled=lambda: cancel_state["flag"])
        )
        elapsed1 = time.monotonic() - t0
        assert elapsed1 < 0.3
        assert safety_calls["count"] == 0
        assert res1[0]["error"] == "Extraction cancelled"
        assert res1[0]["content"] == ""
        release1.set()
        bfut1.result(timeout=2.0)
        loop1.run_until_complete(provider1.aclose())
    finally:
        release1.set()
        pool1.shutdown(wait=True)
        loop1.close()

    # Case 2: hung is_safe_url times out and fails closed with _PRIVATE_URL_ERROR.
    monkeypatch.setattr(hp, "_URL_SAFETY_CHECK_TIMEOUT_S", 0.08)
    release_hung = threading.Event()

    def hung_is_safe_url(url: str) -> bool:
        release_hung.wait(timeout=5.0)
        return True

    _install_fake_module(monkeypatch, "tools.url_safety", {"is_safe_url": hung_is_safe_url})
    provider2 = TlsExtractProvider(
        config=ExtractConfig(),
        extractor_factory=lambda cfg: _FakeExtractor(cfg),
    )
    loop2 = asyncio.new_event_loop()
    pool2 = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:
        loop2.set_default_executor(pool2)
        t0 = time.monotonic()
        res2 = loop2.run_until_complete(provider2.extract(["https://example.com"]))
        elapsed2 = time.monotonic() - t0
        assert elapsed2 < 0.4
        assert res2[0]["error"] == "Blocked: URL targets a private or internal network address"
        assert res2[0]["content"] == ""
        assert res2[0]["raw_content"] == ""
        loop2.run_until_complete(provider2.aclose())
    finally:
        release_hung.set()
        pool2.shutdown(wait=True)
        loop2.close()


def test_url_safety_isolated_from_default_executor_and_submission_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import concurrent.futures
    import threading
    import time

    import tls_extract.hermes_provider as hp

    _block_optional_hermes_modules(monkeypatch)

    # 1. Outer asyncio.run() exits promptly even while is_safe_url stays blocked.
    unblock = threading.Event()
    monkeypatch.setattr(hp, "_URL_SAFETY_CHECK_TIMEOUT_S", 0.08)
    monkeypatch.setattr(hp, "_URL_SAFETY_GATE", hp._UrlSafetyGate(2))
    _install_fake_module(
        monkeypatch,
        "tools.url_safety",
        {"is_safe_url": lambda url: (unblock.wait(timeout=5.0), True)[1]},
    )
    provider1 = TlsExtractProvider(
        config=ExtractConfig(),
        extractor_factory=lambda cfg: _FakeExtractor(cfg),
    )
    try:
        t0 = time.monotonic()
        res1 = asyncio.run(provider1.extract(["https://example.org"]))
        elapsed1 = time.monotonic() - t0
        assert elapsed1 < 0.4
        assert res1[0]["error"] == "Blocked: URL targets a private or internal network address"
        assert res1[0]["content"] == ""
    finally:
        unblock.set()
        provider1.close()

    # 2a. Shut-down default executor does not break extract() / is_safe_url.
    monkeypatch.setattr(hp, "_URL_SAFETY_CHECK_TIMEOUT_S", 1.0)
    monkeypatch.setattr(hp, "_URL_SAFETY_GATE", hp._UrlSafetyGate(2))
    _install_fake_module(monkeypatch, "tools.url_safety", {"is_safe_url": lambda url: True})
    provider2 = TlsExtractProvider(
        config=ExtractConfig(),
        extractor_factory=lambda cfg: _FakeExtractor(cfg),
    )
    loop2 = asyncio.new_event_loop()
    pool2 = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    pool2.shutdown(wait=True)
    try:
        loop2.set_default_executor(pool2)
        res2 = loop2.run_until_complete(provider2.extract(["https://example.org"]))
        assert "error" not in res2[0]
        loop2.run_until_complete(provider2.aclose())
    finally:
        loop2.close()

    # 2b. Thread.start() failure fails closed per URL without crashing batch.
    def fail_start(self: threading.Thread) -> None:
        raise RuntimeError("thread limit")

    monkeypatch.setattr(threading.Thread, "start", fail_start)
    provider3 = TlsExtractProvider(
        config=ExtractConfig(),
        extractor_factory=lambda cfg: _FakeExtractor(cfg),
    )
    res3 = asyncio.run(provider3.extract(["https://a.example", "https://b.example"]))
    assert len(res3) == 2
    for entry in res3:
        assert entry["error"] == "Blocked: URL targets a private or internal network address"
        assert entry["content"] == ""
    provider3.close()


def test_url_safety_gate_saturation_honors_cancellation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import threading
    import time

    import tls_extract.hermes_provider as hp

    _block_optional_hermes_modules(monkeypatch)
    gate = hp._UrlSafetyGate(1)
    monkeypatch.setattr(hp, "_URL_SAFETY_GATE", gate)
    monkeypatch.setattr(hp, "_URL_SAFETY_CHECK_TIMEOUT_S", 2.0)

    first_started = threading.Event()
    release_first = threading.Event()
    calls = {"count": 0}
    cancel_second = {"flag": False}

    def gated_is_safe_url(url: str) -> bool:
        calls["count"] += 1
        if "first" in url:
            first_started.set()
            release_first.wait(timeout=5.0)
        return True

    _install_fake_module(monkeypatch, "tools.url_safety", {"is_safe_url": gated_is_safe_url})

    async def _run() -> None:
        provider = TlsExtractProvider(
            config=ExtractConfig(),
            extractor_factory=lambda cfg: _FakeExtractor(cfg),
        )
        t_first = asyncio.create_task(provider.extract(["https://first.example"]))
        try:
            await asyncio.sleep(0)
            assert await asyncio.to_thread(first_started.wait, 1.0)
            t0 = time.monotonic()
            t_second = asyncio.create_task(
                provider.extract(["https://second.example"], is_cancelled=lambda: cancel_second["flag"])
            )
            await asyncio.sleep(0.02)
            cancel_second["flag"] = True
            res_second = await asyncio.wait_for(t_second, timeout=0.3)
            assert time.monotonic() - t0 < 0.3
            assert calls["count"] == 1
            assert res_second[0]["error"] == "Extraction cancelled"
            release_first.set()
            await asyncio.wait_for(t_first, timeout=1.0)
        finally:
            release_first.set()
            await provider.aclose()

    asyncio.run(_run())


@pytest.mark.parametrize("steps", [0, 1, 2, 3, 5, 7])
@pytest.mark.parametrize("second_close_mode", ["no_loop", "loop_b"])
def test_real_tls_extractor_closed_loop_mid_close_no_warnings(
    monkeypatch: pytest.MonkeyPatch,
    steps: int,
    second_close_mode: str,
) -> None:
    import gc
    import warnings

    _block_optional_hermes_modules(monkeypatch)
    loop_errors: list[dict[str, Any]] = []
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        provider = TlsExtractProvider(config=ExtractConfig())
        loop_a = asyncio.new_event_loop()
        loop_a.set_exception_handler(lambda lp, ctx: loop_errors.append(ctx))
        loop_a.run_until_complete(provider.extract(["not-a-url"]))
        loop_a.call_soon(provider.close)

        def _tick(lp: asyncio.AbstractEventLoop, remaining: int) -> None:
            if remaining <= 0:
                lp.stop()
                return
            lp.call_soon(_tick, lp, remaining - 1)

        loop_a.call_soon(_tick, loop_a, steps)
        loop_a.run_forever()
        loop_a.close()
        del loop_a

        if second_close_mode == "no_loop":
            provider.close()
        else:
            loop_b = asyncio.new_event_loop()
            try:
                loop_b.run_until_complete(asyncio.wait_for(provider.aclose(), timeout=2.0))
            finally:
                loop_b.close()
            del loop_b

        assert len(provider._pending_closes) == 0
        assert len(provider._deferred_close_extractors) == 0
        del provider
        gc.collect()

    assert not [w for w in caught if issubclass(w.category, RuntimeWarning)]
    assert loop_errors == []


@pytest.mark.parametrize("steps", [0, 1, 2, 3, 4, 5, 6, 7])
@pytest.mark.parametrize("second_close_mode", ["no_loop", "loop_b"])
@pytest.mark.parametrize("pool_mode", ["real_borrow", "fake_session"])
def test_real_tls_extractor_populated_pool_closed_loop_mid_close_no_warnings(
    monkeypatch: pytest.MonkeyPatch,
    steps: int,
    second_close_mode: str,
    pool_mode: str,
) -> None:
    import gc
    import warnings

    from tls_extract.pipeline import TlsExtractor
    from tls_extract.transport import AdaptiveTlsTransport, CurlCffiTransport, SessionPool

    _block_optional_hermes_modules(monkeypatch)
    all_loop_errors: list[dict[str, Any]] = []
    unraisables: list[Any] = []
    monkeypatch.setattr(sys, "unraisablehook", lambda u: unraisables.append(u))
    real_new_event_loop = _new_curl_event_loop

    def _tracked_new_event_loop() -> asyncio.AbstractEventLoop:
        lp = real_new_event_loop()
        lp.set_exception_handler(lambda _lp, ctx: all_loop_errors.append(ctx))
        return lp

    monkeypatch.setattr(asyncio, "new_event_loop", _tracked_new_event_loop)
    monkeypatch.setattr(asyncio.events, "new_event_loop", _tracked_new_event_loop)

    class _FakeSession:
        async def close(self) -> None:
            await asyncio.sleep(0)

    def _make_extractor(cfg: ExtractConfig, *, env: Any = None) -> TlsExtractor:
        if pool_mode == "fake_session":
            pool = SessionPool(session_factory=lambda key: _FakeSession())
            transport = AdaptiveTlsTransport(curl_transport=CurlCffiTransport(pool=pool))
            ext = TlsExtractor(config=cfg, env=env)
            ext.transport = transport
            return ext
        return TlsExtractor(config=cfg, env=env)

    borrowed_session: Any = None
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        provider = TlsExtractProvider(config=ExtractConfig(), extractor_factory=_make_extractor)
        loop_a = asyncio.new_event_loop()

        async def _populate_pool(prov: TlsExtractProvider, lp: asyncio.AbstractEventLoop) -> Any:
            slot, _ = prov._checkout_slot_sync(ExtractConfig(), (), {}, loop=lp)
            try:
                pool = slot.extractor.transport._curl.pool
                key = ("chrome136", None, True, False, "")
                async with pool.borrow(key) as sess:
                    return sess
            finally:
                await prov._release_extractor(slot)

        borrowed_session = loop_a.run_until_complete(_populate_pool(provider, loop_a))
        loop_a.call_soon(provider.close)

        def _tick(lp: asyncio.AbstractEventLoop, remaining: int) -> None:
            if remaining <= 0:
                lp.stop()
                return
            lp.call_soon(_tick, lp, remaining - 1)

        loop_a.call_soon(_tick, loop_a, steps)
        loop_a.run_forever()
        loop_a.close()
        del loop_a

        if second_close_mode == "no_loop":
            provider.close()
        else:
            loop_b = asyncio.new_event_loop()
            try:
                loop_b.run_until_complete(asyncio.wait_for(provider.aclose(), timeout=2.0))
            finally:
                loop_b.close()
            del loop_b

        assert len(provider._pending_closes) == 0
        assert len(provider._deferred_close_extractors) == 0
        if pool_mode == "real_borrow":
            acurl = borrowed_session.__dict__.get("_acurl")
            assert acurl is None or getattr(acurl, "_curlm", None) is None
        del borrowed_session, provider
        gc.collect()

    assert not [w for w in caught if issubclass(w.category, RuntimeWarning)]
    assert all_loop_errors == []
    assert unraisables == []


def test_session_pool_active_loops_without_running_loop_does_not_init_acurl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import gc
    import warnings

    import tls_extract.transport as transport_mod
    from tls_extract.transport import SessionPool

    _block_optional_hermes_modules(monkeypatch)
    loop_errors: list[dict[str, Any]] = []
    unraisables: list[Any] = []
    cleanup_calls: list[Any] = []
    real_cleanup = transport_mod._cleanup_closed_loop_session

    def _spy_cleanup(sess: Any) -> None:
        cleanup_calls.append(sess)
        real_cleanup(sess)

    monkeypatch.setattr(transport_mod, "_cleanup_closed_loop_session", _spy_cleanup)
    monkeypatch.setattr(sys, "unraisablehook", lambda u: unraisables.append(u))

    pool = SessionPool()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        loop_a = asyncio.new_event_loop()
        loop_a.set_exception_handler(lambda _lp, ctx: loop_errors.append(ctx))

        async def _borrow(p: SessionPool) -> Any:
            async with p.borrow(("chrome136", None, True, False, "")) as sess:
                return sess

        session = loop_a.run_until_complete(_borrow(pool))
        assert session.__dict__.get("_acurl") is None
        loop_a.close()

        # Keep loop_a strongly referenced until after active_loops() so _WeakLoopMap hits the closed branch.
        assert pool.active_loops() == []
        assert cleanup_calls == [session]
        assert session.__dict__.get("_acurl") is None
        del loop_a, session, pool
        gc.collect()

    assert not [w for w in caught if issubclass(w.category, RuntimeWarning)]
    assert loop_errors == []
    assert unraisables == []


def test_cleanup_closed_loop_session_unsets_callbacks_without_cffi_stderr(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import gc
    import warnings

    import curl_cffi.aio as curl_aio
    from curl_cffi import Curl, CurlOpt
    from curl_cffi.const import CurlMOpt

    from tls_extract.transport import SessionPool

    _block_optional_hermes_modules(monkeypatch)
    unraisables: list[Any] = []
    monkeypatch.setattr(sys, "unraisablehook", lambda u: unraisables.append(u))

    real_lib = curl_aio.lib
    call_log: list[tuple[str, Any, Any]] = []

    class _LibProxy:
        def __getattr__(self, name: str) -> Any:
            attr = getattr(real_lib, name)
            if name == "_curl_multi_setopt":
                def _wrapped_setopt(curlm: Any, opt: Any, val: Any) -> Any:
                    call_log.append(("setopt", opt, val))
                    return attr(curlm, opt, val)
                return _wrapped_setopt
            if name == "curl_multi_remove_handle":
                def _wrapped_remove(*args: Any, **kwargs: Any) -> Any:
                    call_log.append(("remove", None, None))
                    return attr(*args, **kwargs)
                return _wrapped_remove
            if name == "curl_multi_cleanup":
                def _wrapped_cleanup(*args: Any, **kwargs: Any) -> Any:
                    call_log.append(("cleanup", None, None))
                    return attr(*args, **kwargs)
                return _wrapped_cleanup
            return attr

    monkeypatch.setattr(curl_aio, "lib", _LibProxy())
    monkeypatch.setattr(curl_aio.AsyncCurl, "socket_action", lambda self, sockfd, ev_bitmask: 0)

    pool = SessionPool()
    curl = Curl()
    curl.setopt(CurlOpt.URL, b"https://example.invalid/")
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        loop_a = _new_curl_event_loop()

        async def _attach_handle(p: SessionPool, c: Any) -> tuple[Any, Any]:
            async with p.borrow(("chrome136", None, True, False, "")) as sess:
                acurl_obj = sess.acurl
                acurl_obj.add_handle(c)
                return sess, acurl_obj

        session, acurl = loop_a.run_until_complete(_attach_handle(pool, curl))
        loop_a.close()

        assert pool.active_loops() == []
        assert acurl._curlm is None
        assert acurl._curl2future == {}
        assert acurl._curl2curl == {}
        assert acurl._sockfds == set()

        expected_opts = {
            CurlMOpt.TIMERFUNCTION,
            CurlMOpt.SOCKETFUNCTION,
            CurlMOpt.TIMERDATA,
            CurlMOpt.SOCKETDATA,
        }
        unset_indices = [
            idx
            for idx, (kind, opt, val) in enumerate(call_log)
            if kind == "setopt" and opt in expected_opts and val == curl_aio.ffi.NULL
        ]
        unset_opts = {call_log[idx][1] for idx in unset_indices}
        assert unset_opts == expected_opts
        first_remove_or_cleanup = next(
            idx for idx, (kind, _opt, _val) in enumerate(call_log) if kind in ("remove", "cleanup")
        )
        assert max(unset_indices) < first_remove_or_cleanup

        curl.close()
        del session, acurl, loop_a, pool, curl
        gc.collect()

    captured = capsys.readouterr()
    assert "Exception ignored from cffi callback" not in captured.err
    assert "Event loop is closed" not in captured.err
    assert unraisables == []
    assert not [w for w in caught if issubclass(w.category, RuntimeWarning)]


def test_session_pool_borrow_prune_does_not_hold_registry_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import threading

    import tls_extract.transport as transport_mod
    from tls_extract.transport import SessionPool

    _block_optional_hermes_modules(monkeypatch)
    cleanup_entered = threading.Event()
    release_cleanup = threading.Event()
    real_cleanup = transport_mod._cleanup_closed_loop_session

    def _paused_cleanup(sess: Any) -> None:
        cleanup_entered.set()
        release_cleanup.wait(timeout=5.0)
        real_cleanup(sess)

    monkeypatch.setattr(transport_mod, "_cleanup_closed_loop_session", _paused_cleanup)

    class _FakeSess:
        async def close(self) -> None:
            return None

    pool = SessionPool(session_factory=lambda key: _FakeSess())
    loop_a = asyncio.new_event_loop()

    async def _borrow_once(p: SessionPool) -> None:
        async with p.borrow(("chrome136", None, True, False, "")):
            pass

    loop_a.run_until_complete(_borrow_once(pool))
    loop_a.close()

    t1_err: list[BaseException] = []
    t2_done = threading.Event()
    t2_result: list[list[Any]] = []

    def _thread1() -> None:
        loop_b = asyncio.new_event_loop()
        try:
            loop_b.run_until_complete(_borrow_once(pool))
            loop_b.run_until_complete(pool.aclose())
        except BaseException as exc:  # noqa: BLE001 — capture thread failure for assertion
            t1_err.append(exc)
        finally:
            loop_b.close()

    def _thread2() -> None:
        t2_result.append(pool.active_loops())
        t2_done.set()

    t1 = threading.Thread(target=_thread1)
    t2 = threading.Thread(target=_thread2)
    try:
        t1.start()
        assert cleanup_entered.wait(timeout=2.0)
        t2.start()
        # Thread 2 must complete active_loops() while Thread 1 is paused inside cleanup.
        assert t2_done.wait(timeout=1.0)
        assert t2_result == [[]]
    finally:
        release_cleanup.set()
        t1.join(timeout=2.0)
        t2.join(timeout=2.0)
        del loop_a

    assert not t1.is_alive()
    assert not t2.is_alive()
    assert t1_err == []


def test_prune_closed_loops_single_pass_no_mid_prune_drop_race(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import gc
    import warnings

    from tls_extract.pipeline import TlsExtractor
    from tls_extract.transport import SessionPool

    _block_optional_hermes_modules(monkeypatch)
    unraisables: list[Any] = []
    monkeypatch.setattr(sys, "unraisablehook", lambda u: unraisables.append(u))

    # 1. SessionPool._prune_closed_loops() with a real AsyncCurl closed after items() starts.
    pool = SessionPool()
    with warnings.catch_warnings(record=True) as caught_pool:
        warnings.simplefilter("always")
        loop_a = _new_curl_event_loop()
        loop_b = _new_curl_event_loop()

        async def _init_acurl(p: SessionPool) -> Any:
            async with p.borrow(("chrome136", None, True, False, "")) as sess:
                _ = sess.acurl
                return sess

        session = loop_a.run_until_complete(_init_acurl(pool))
        acurl = session.__dict__["_acurl"]
        assert acurl._curlm is not None

        orig_items = pool._loops.items
        closed_mid_pass = {"done": False}

        def _items_closing_loop_after_snapshot(
            _lp: asyncio.AbstractEventLoop = loop_a,
        ) -> list[tuple[Any, Any]]:
            result = orig_items()
            if not closed_mid_pass["done"]:
                closed_mid_pass["done"] = True
                # Close loop_a AFTER _loops.items() snapshots it (simulating concurrent close).
                _lp.close()
                return []
            return result

        monkeypatch.setattr(pool._loops, "items", _items_closing_loop_after_snapshot)
        pool._prune_closed_loops(loop_b)
        # With the trailing prune() removed, loop_a must still be tracked (not silently dropped).
        monkeypatch.setattr(pool._loops, "items", orig_items)
        assert acurl._curlm is not None
        assert pool.active_loops() == []
        assert acurl._curlm is None
        loop_b.close()
        del session, acurl, loop_a, loop_b, pool
        gc.collect()

    assert not [w for w in caught_pool if issubclass(w.category, RuntimeWarning)]
    assert unraisables == []

    # 2. TlsExtractor._prune_closed_loops() does not silently drop a concurrently closed task.
    ext = TlsExtractor(config=ExtractConfig())
    with warnings.catch_warnings(record=True) as caught_ext:
        warnings.simplefilter("always")
        loop_x = asyncio.new_event_loop()

        async def _never() -> None:
            await asyncio.sleep(60)

        loop_x.call_soon(lambda: None)
        task = loop_x.create_task(_never())
        ext._close_tasks[loop_x] = task

        orig_ext_items = ext._close_tasks.items
        ext_closed_mid = {"done": False}

        def _ext_items_closing_after(
            _lp: asyncio.AbstractEventLoop = loop_x,
        ) -> list[tuple[Any, Any]]:
            result = orig_ext_items()
            if not ext_closed_mid["done"]:
                ext_closed_mid["done"] = True
                _lp.close()
                return []
            return result

        monkeypatch.setattr(ext._close_tasks, "items", _ext_items_closing_after)
        ext._prune_closed_loops(ext._close_tasks)
        monkeypatch.setattr(ext._close_tasks, "items", orig_ext_items)
        assert ext._close_tasks.get(loop_x) is task
        ext._prune_closed_loops(ext._close_tasks)
        assert ext._close_tasks.get(loop_x) is None
        del task, loop_x, ext
        gc.collect()

    assert not [w for w in caught_ext if issubclass(w.category, RuntimeWarning)]
    assert unraisables == []


@pytest.mark.parametrize("case", ["resume", "close_then_retry"])
def test_stopped_foreign_loop_retains_real_extractor_until_settled(
    monkeypatch: pytest.MonkeyPatch,
    case: str,
) -> None:
    import gc
    import warnings

    import curl_cffi.aio as curl_aio

    _block_optional_hermes_modules(monkeypatch)
    all_loop_errors: list[dict[str, Any]] = []
    unraisables: list[Any] = []
    cleanup_calls = {"count": 0}
    monkeypatch.setattr(sys, "unraisablehook", lambda u: unraisables.append(u))

    real_new_event_loop = _new_curl_event_loop

    def _tracked_new_event_loop() -> asyncio.AbstractEventLoop:
        lp = real_new_event_loop()
        lp.set_exception_handler(lambda _lp, ctx: all_loop_errors.append(ctx))
        return lp

    monkeypatch.setattr(asyncio, "new_event_loop", _tracked_new_event_loop)
    monkeypatch.setattr(asyncio.events, "new_event_loop", _tracked_new_event_loop)

    real_lib = curl_aio.lib

    class _CountingLibProxy:
        def __getattr__(self, name: str) -> Any:
            attr = getattr(real_lib, name)
            if name == "curl_multi_cleanup":
                def _wrapped_cleanup(*args: Any, **kwargs: Any) -> Any:
                    cleanup_calls["count"] += 1
                    return attr(*args, **kwargs)
                return _wrapped_cleanup
            return attr

    monkeypatch.setattr(curl_aio, "lib", _CountingLibProxy())

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        provider = TlsExtractProvider(config=ExtractConfig())
        loop_a = asyncio.new_event_loop()

        async def _borrow_real_session(prov: TlsExtractProvider, lp: asyncio.AbstractEventLoop) -> None:
            slot, _ = prov._checkout_slot_sync(ExtractConfig(), (), {}, loop=lp)
            try:
                async with slot.extractor.transport._curl.pool.borrow(
                    ("chrome136", None, True, False, "")
                ) as sess:
                    _ = sess.acurl
            finally:
                await prov._release_extractor(slot)

        loop_a.run_until_complete(_borrow_real_session(provider, loop_a))
        # Loop A is now stopped (NOT closed).
        provider.close()
        assert len(provider._deferred_close_extractors) == 1
        gc.collect()
        assert len(provider._deferred_close_extractors) == 1

        if case == "resume":
            loop_a.run_until_complete(asyncio.sleep(0.05))
            assert cleanup_calls["count"] == 1
            assert len(provider._pending_closes) == 0
            assert len(provider._deferred_close_extractors) == 0
            loop_a.close()
        else:
            loop_a.close()
            provider.close()
            assert cleanup_calls["count"] == 1
            assert len(provider._pending_closes) == 0
            assert len(provider._deferred_close_extractors) == 0

        del loop_a, provider
        gc.collect()

    assert all_loop_errors == []
    assert unraisables == []
    assert not [w for w in caught if issubclass(w.category, RuntimeWarning)]


def test_has_pending_cleanup_retries_when_loop_closes_mid_snapshot(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import gc
    import warnings

    import curl_cffi.aio as curl_aio

    import tls_extract.hermes_provider as hp

    _block_optional_hermes_modules(monkeypatch)
    unraisables: list[Any] = []
    cleanup_calls = {"count": 0}
    fired = {"done": False}
    monkeypatch.setattr(sys, "unraisablehook", lambda u: unraisables.append(u))

    real_lib = curl_aio.lib

    class _CountingLibProxy:
        def __getattr__(self, name: str) -> Any:
            attr = getattr(real_lib, name)
            if name == "curl_multi_cleanup":
                def _wrapped_cleanup(*args: Any, **kwargs: Any) -> Any:
                    cleanup_calls["count"] += 1
                    return attr(*args, **kwargs)
                return _wrapped_cleanup
            return attr

    monkeypatch.setattr(curl_aio, "lib", _CountingLibProxy())
    monkeypatch.setattr(curl_aio.AsyncCurl, "socket_action", lambda self, sockfd, ev_bitmask: 0)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        provider = TlsExtractProvider(config=ExtractConfig())
        loop_a = _new_curl_event_loop()

        async def _borrow_real_session(prov: TlsExtractProvider, lp: asyncio.AbstractEventLoop) -> tuple[Any, Any]:
            slot, _ = prov._checkout_slot_sync(ExtractConfig(), (), {}, loop=lp)
            try:
                async with slot.extractor.transport._curl.pool.borrow(
                    ("chrome136", None, True, False, "")
                ) as sess:
                    acurl_obj = sess.acurl
                    return slot.extractor, acurl_obj
            finally:
                await prov._release_extractor(slot)

        ext, acurl = loop_a.run_until_complete(_borrow_real_session(provider, loop_a))
        orig_active_loops = ext.transport.active_loops

        def _wrapped_active_loops(
            _lp: asyncio.AbstractEventLoop = loop_a,
            _orig: Any = orig_active_loops,
        ) -> list[Any]:
            loops = _orig()
            if (
                not fired["done"]
                and loops
                and sys._getframe(1).f_code.co_name == "has_pending_cleanup"
            ):
                fired["done"] = True
                _lp.close()
            return loops

        monkeypatch.setattr(ext.transport, "active_loops", _wrapped_active_loops)
        provider.close()
        monkeypatch.setattr(ext.transport, "active_loops", orig_active_loops)

        assert fired["done"] is True
        assert cleanup_calls["count"] == 1
        assert acurl._curlm is None
        assert len(provider._deferred_close_extractors) == 0
        assert len(hp._PENDING_FOREIGN_CLEANUP) == 0
        del _wrapped_active_loops, orig_active_loops, ext, acurl, loop_a, provider
        gc.collect()

    assert unraisables == []
    assert not [w for w in caught if issubclass(w.category, RuntimeWarning)]


@pytest.mark.parametrize("case", ["resume", "close_then_retry"])
def test_plugin_unload_retains_real_extractor_until_foreign_loop_settles(
    repo_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    case: str,
) -> None:
    import gc
    import warnings
    import weakref

    import curl_cffi.aio as curl_aio

    import tls_extract.hermes_provider as hp

    _block_optional_hermes_modules(monkeypatch)
    all_loop_errors: list[dict[str, Any]] = []
    unraisables: list[Any] = []
    cleanup_calls = {"count": 0}
    monkeypatch.setattr(sys, "unraisablehook", lambda u: unraisables.append(u))

    real_new_event_loop = _new_curl_event_loop

    def _tracked_new_event_loop() -> asyncio.AbstractEventLoop:
        lp = real_new_event_loop()
        lp.set_exception_handler(lambda _lp, ctx: all_loop_errors.append(ctx))
        return lp

    monkeypatch.setattr(asyncio, "new_event_loop", _tracked_new_event_loop)
    monkeypatch.setattr(asyncio.events, "new_event_loop", _tracked_new_event_loop)

    real_lib = curl_aio.lib

    class _CountingLibProxy:
        def __getattr__(self, name: str) -> Any:
            attr = getattr(real_lib, name)
            if name == "curl_multi_cleanup":
                def _wrapped_cleanup(*args: Any, **kwargs: Any) -> Any:
                    cleanup_calls["count"] += 1
                    return attr(*args, **kwargs)
                return _wrapped_cleanup
            return attr

    monkeypatch.setattr(curl_aio, "lib", _CountingLibProxy())
    monkeypatch.setattr(curl_aio.AsyncCurl, "socket_action", lambda self, sockfd, ev_bitmask: 0)

    init_path = repo_root / "__init__.py"
    spec = importlib.util.spec_from_file_location(
        "hermes_unload_probe_plugin",
        str(init_path),
        submodule_search_locations=[str(repo_root)],
    )
    assert spec is not None and spec.loader is not None
    plugin_mod = importlib.util.module_from_spec(spec)
    plugin_mod.__path__ = [str(repo_root)]
    monkeypatch.setitem(sys.modules, spec.name, plugin_mod)
    spec.loader.exec_module(plugin_mod)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        ctx = _FakeCtx()
        plugin_mod.register(ctx)
        provider = ctx.providers[0]
        on_unload = ctx.unload_callbacks[0]
        provider_ref = weakref.ref(provider)
        loop_a = asyncio.new_event_loop()

        async def _borrow_real_session(
            prov: TlsExtractProvider,
            lp: asyncio.AbstractEventLoop,
        ) -> weakref.ReferenceType[Any]:
            slot, _ = prov._checkout_slot_sync(ExtractConfig(), (), {}, loop=lp)
            ref = weakref.ref(slot.extractor)
            try:
                async with slot.extractor.transport._curl.pool.borrow(
                    ("chrome136", None, True, False, "")
                ) as sess:
                    _ = sess.acurl
            finally:
                await prov._release_extractor(slot)
            return ref

        ext_ref = loop_a.run_until_complete(_borrow_real_session(provider, loop_a))
        on_unload()
        del ctx, provider, on_unload
        gc.collect()

        assert provider_ref() is None
        assert ext_ref() is not None
        assert len(hp._PENDING_FOREIGN_CLEANUP) == 1

        if case == "resume":
            loop_a.run_until_complete(asyncio.sleep(0.05))
            gc.collect()
            assert cleanup_calls["count"] == 1
            assert len(hp._PENDING_FOREIGN_CLEANUP) == 0
            assert ext_ref() is None
            loop_a.close()
        else:
            loop_a.close()
            hp._prune_global_pending_foreign_cleanup()
            gc.collect()
            assert cleanup_calls["count"] == 1
            assert len(hp._PENDING_FOREIGN_CLEANUP) == 0
            assert ext_ref() is None

        del loop_a
        gc.collect()

    assert all_loop_errors == []
    assert unraisables == []
    assert not [w for w in caught if issubclass(w.category, RuntimeWarning)]


@pytest.mark.parametrize("factory_kind", ["default", "eager"])
@pytest.mark.parametrize("case", ["resume", "close_then_prune"])
def test_plugin_unload_at_end_of_asyncio_run_retains_real_extractor(
    repo_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    factory_kind: str,
    case: str,
) -> None:
    import gc
    import warnings
    import weakref

    import curl_cffi.aio as curl_aio

    import tls_extract.hermes_provider as hp

    _block_optional_hermes_modules(monkeypatch)
    all_loop_errors: list[dict[str, Any]] = []
    unraisables: list[Any] = []
    cleanup_calls = {"count": 0}
    monkeypatch.setattr(sys, "unraisablehook", lambda u: unraisables.append(u))

    real_new_event_loop = _new_curl_event_loop

    def _tracked_new_event_loop() -> asyncio.AbstractEventLoop:
        lp = real_new_event_loop()
        lp.set_exception_handler(lambda _lp, ctx: all_loop_errors.append(ctx))
        return lp

    monkeypatch.setattr(asyncio, "new_event_loop", _tracked_new_event_loop)
    monkeypatch.setattr(asyncio.events, "new_event_loop", _tracked_new_event_loop)

    real_lib = curl_aio.lib

    class _CountingLibProxy:
        def __getattr__(self, name: str) -> Any:
            attr = getattr(real_lib, name)
            if name == "curl_multi_cleanup":
                def _wrapped_cleanup(*args: Any, **kwargs: Any) -> Any:
                    cleanup_calls["count"] += 1
                    return attr(*args, **kwargs)
                return _wrapped_cleanup
            return attr

    monkeypatch.setattr(curl_aio, "lib", _CountingLibProxy())
    monkeypatch.setattr(curl_aio.AsyncCurl, "socket_action", lambda self, sockfd, ev_bitmask: 0)

    init_path = repo_root / "__init__.py"
    spec = importlib.util.spec_from_file_location(
        "hermes_unload_asyncio_run_probe_plugin",
        str(init_path),
        submodule_search_locations=[str(repo_root)],
    )
    assert spec is not None and spec.loader is not None
    plugin_mod = importlib.util.module_from_spec(spec)
    plugin_mod.__path__ = [str(repo_root)]
    monkeypatch.setitem(sys.modules, spec.name, plugin_mod)
    spec.loader.exec_module(plugin_mod)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        ctx = _FakeCtx()
        plugin_mod.register(ctx)
        provider = ctx.providers[0]
        on_unload = ctx.unload_callbacks[0]
        provider_ref = weakref.ref(provider)
        loop_a = asyncio.new_event_loop()

        async def _borrow_real_session(
            prov: TlsExtractProvider,
            lp: asyncio.AbstractEventLoop,
        ) -> tuple[weakref.ReferenceType[Any], weakref.ReferenceType[Any]]:
            slot, _ = prov._checkout_slot_sync(ExtractConfig(), (), {}, loop=lp)
            e_ref = weakref.ref(slot.extractor)
            try:
                async with slot.extractor.transport._curl.pool.borrow(
                    ("chrome136", None, True, False, "")
                ) as sess:
                    a_ref = weakref.ref(sess.acurl)
            finally:
                await prov._release_extractor(slot)
            return e_ref, a_ref

        ext_ref, acurl_ref = loop_a.run_until_complete(_borrow_real_session(provider, loop_a))

        async def _unload_inside_asyncio_run(cb: Any) -> None:
            running = asyncio.get_running_loop()
            if factory_kind == "eager":
                def _eager_factory(target_loop: Any, coro: Any, **kwargs: Any) -> asyncio.Task[Any]:
                    if getattr(coro, "__qualname__", "").endswith(
                        "_launch_close_task.<locals>._runner"
                    ):
                        task = asyncio.tasks._PyTask(coro, loop=target_loop, **kwargs)
                        target_loop._ready.pop()  # type: ignore[attr-defined]
                        prev = asyncio.tasks._current_tasks.get(target_loop)
                        if prev is not None:
                            asyncio.tasks._leave_task(target_loop, prev)
                        try:
                            task._Task__step()  # type: ignore[attr-defined]
                        finally:
                            if prev is not None:
                                asyncio.tasks._enter_task(target_loop, prev)
                        return task
                    return asyncio.Task(coro, loop=target_loop, **kwargs)

                running.set_task_factory(_eager_factory)
            cb()

        try:
            with asyncio.Runner(loop_factory=_tracked_new_event_loop) as runner:
                runner.run(_unload_inside_asyncio_run(on_unload))
            del ctx, provider, on_unload
            gc.collect()

            assert provider_ref() is None
            assert len(hp._PENDING_FOREIGN_CLEANUP) == 1
            assert ext_ref() is not None

            if case == "resume":
                loop_a.run_until_complete(asyncio.sleep(0.05))
                gc.collect()
                assert cleanup_calls["count"] == 1
                acurl_obj = acurl_ref()
                assert acurl_obj is None or acurl_obj._curlm is None
                del acurl_obj
                assert len(hp._PENDING_FOREIGN_CLEANUP) == 0
                assert ext_ref() is None
                loop_a.close()
            else:
                loop_a.close()
                hp._prune_global_pending_foreign_cleanup()
                gc.collect()
                assert cleanup_calls["count"] == 1
                acurl_obj = acurl_ref()
                assert acurl_obj is None or acurl_obj._curlm is None
                del acurl_obj
                assert len(hp._PENDING_FOREIGN_CLEANUP) == 0
                assert ext_ref() is None
        finally:
            if not loop_a.is_closed():
                loop_a.close()
            hp._prune_global_pending_foreign_cleanup()

        del loop_a
        gc.collect()

    assert all_loop_errors == []
    assert unraisables == []
    assert not [w for w in caught if issubclass(w.category, RuntimeWarning)]


@pytest.mark.parametrize("stop_ticks", [0, 1, 2])
@pytest.mark.parametrize("owner_action", ["resume", "close_then_prune"])
@pytest.mark.parametrize("drop_order", ["close_before_del", "del_before_close"])
def test_plugin_unload_manual_loop_close_without_retry(
    repo_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    stop_ticks: int,
    owner_action: str,
    drop_order: str,
) -> None:
    import gc
    import warnings
    import weakref

    import curl_cffi.aio as curl_aio

    import tls_extract.hermes_provider as hp

    _block_optional_hermes_modules(monkeypatch)
    all_loop_errors: list[dict[str, Any]] = []
    unraisables: list[Any] = []
    cleanup_calls = {"count": 0}
    monkeypatch.setattr(sys, "unraisablehook", lambda u: unraisables.append(u))

    real_new_event_loop = _new_curl_event_loop

    def _tracked_new_event_loop() -> asyncio.AbstractEventLoop:
        lp = real_new_event_loop()
        lp.set_exception_handler(lambda _lp, ctx: all_loop_errors.append(ctx))
        return lp

    monkeypatch.setattr(asyncio, "new_event_loop", _tracked_new_event_loop)
    monkeypatch.setattr(asyncio.events, "new_event_loop", _tracked_new_event_loop)

    real_lib = curl_aio.lib

    class _CountingLibProxy:
        def __getattr__(self, name: str) -> Any:
            attr = getattr(real_lib, name)
            if name == "curl_multi_cleanup":
                def _wrapped_cleanup(*args: Any, **kwargs: Any) -> Any:
                    cleanup_calls["count"] += 1
                    return attr(*args, **kwargs)
                return _wrapped_cleanup
            return attr

    monkeypatch.setattr(curl_aio, "lib", _CountingLibProxy())
    monkeypatch.setattr(curl_aio.AsyncCurl, "socket_action", lambda self, sockfd, ev_bitmask: 0)

    init_path = repo_root / "__init__.py"
    spec = importlib.util.spec_from_file_location(
        "hermes_manual_close_probe_plugin",
        str(init_path),
        submodule_search_locations=[str(repo_root)],
    )
    assert spec is not None and spec.loader is not None
    plugin_mod = importlib.util.module_from_spec(spec)
    plugin_mod.__path__ = [str(repo_root)]
    monkeypatch.setitem(sys.modules, spec.name, plugin_mod)
    spec.loader.exec_module(plugin_mod)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        ctx = _FakeCtx()
        plugin_mod.register(ctx)
        provider = ctx.providers[0]
        on_unload = ctx.unload_callbacks[0]
        provider_ref = weakref.ref(provider)
        loop_a = asyncio.new_event_loop()
        loop_b = asyncio.new_event_loop()

        async def _borrow_real_session(
            prov: TlsExtractProvider,
            lp: asyncio.AbstractEventLoop,
        ) -> tuple[weakref.ReferenceType[Any], weakref.ReferenceType[Any]]:
            slot, _ = prov._checkout_slot_sync(ExtractConfig(), (), {}, loop=lp)
            e_ref = weakref.ref(slot.extractor)
            try:
                async with slot.extractor.transport._curl.pool.borrow(
                    ("chrome136", None, True, False, "")
                ) as sess:
                    a_ref = weakref.ref(sess.acurl)
            finally:
                await prov._release_extractor(slot)
            return e_ref, a_ref

        ext_ref, acurl_ref = loop_a.run_until_complete(_borrow_real_session(provider, loop_a))

        async def _call_unload(cb: Any, ticks: int) -> None:
            cb()
            for _ in range(ticks):
                await asyncio.sleep(0)

        try:
            loop_b.run_until_complete(_call_unload(on_unload, stop_ticks))
            if drop_order == "close_before_del":
                loop_b.close()
                del loop_b, ctx, provider, on_unload
                gc.collect()
            else:
                del ctx, provider, on_unload
                gc.collect()
                assert provider_ref() is None
                loop_b.close()
                del loop_b
                gc.collect()

            assert provider_ref() is None
            assert len(hp._PENDING_FOREIGN_CLEANUP) == 1
            assert ext_ref() is not None

            if owner_action == "resume":
                loop_a.run_until_complete(asyncio.sleep(0.05))
                gc.collect()
                assert cleanup_calls["count"] == 1
                acurl_obj = acurl_ref()
                assert acurl_obj is None or acurl_obj._curlm is None
                del acurl_obj
                assert len(hp._PENDING_FOREIGN_CLEANUP) == 0
                assert ext_ref() is None
                loop_a.close()
            else:
                loop_a.close()
                hp._prune_global_pending_foreign_cleanup()
                gc.collect()
                assert cleanup_calls["count"] == 1
                acurl_obj = acurl_ref()
                assert acurl_obj is None or acurl_obj._curlm is None
                del acurl_obj
                assert len(hp._PENDING_FOREIGN_CLEANUP) == 0
                assert ext_ref() is None
        finally:
            if not loop_a.is_closed():
                loop_a.close()
            hp._prune_global_pending_foreign_cleanup()

        del loop_a
        gc.collect()

    captured = capsys.readouterr()
    assert "Task was destroyed but it is pending!" not in captured.err
    assert "was never awaited" not in captured.err
    assert all_loop_errors == []
    assert unraisables == []
    assert not [w for w in caught if issubclass(w.category, RuntimeWarning)]


def test_plugin_unload_same_loop_at_end_of_asyncio_run_releases_without_retry(
    repo_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import gc
    import warnings
    import weakref

    import curl_cffi.aio as curl_aio

    import tls_extract.hermes_provider as hp

    _block_optional_hermes_modules(monkeypatch)
    all_loop_errors: list[dict[str, Any]] = []
    unraisables: list[Any] = []
    cleanup_calls = {"count": 0}
    monkeypatch.setattr(sys, "unraisablehook", lambda u: unraisables.append(u))

    real_new_event_loop = _new_curl_event_loop

    def _tracked_new_event_loop() -> asyncio.AbstractEventLoop:
        lp = real_new_event_loop()
        lp.set_exception_handler(lambda _lp, ctx: all_loop_errors.append(ctx))
        return lp

    monkeypatch.setattr(asyncio, "new_event_loop", _tracked_new_event_loop)
    monkeypatch.setattr(asyncio.events, "new_event_loop", _tracked_new_event_loop)

    real_lib = curl_aio.lib

    class _CountingLibProxy:
        def __getattr__(self, name: str) -> Any:
            attr = getattr(real_lib, name)
            if name == "curl_multi_cleanup":
                def _wrapped_cleanup(*args: Any, **kwargs: Any) -> Any:
                    cleanup_calls["count"] += 1
                    return attr(*args, **kwargs)
                return _wrapped_cleanup
            return attr

    monkeypatch.setattr(curl_aio, "lib", _CountingLibProxy())
    monkeypatch.setattr(curl_aio.AsyncCurl, "socket_action", lambda self, sockfd, ev_bitmask: 0)

    init_path = repo_root / "__init__.py"
    spec = importlib.util.spec_from_file_location(
        "hermes_same_loop_run_probe_plugin",
        str(init_path),
        submodule_search_locations=[str(repo_root)],
    )
    assert spec is not None and spec.loader is not None
    plugin_mod = importlib.util.module_from_spec(spec)
    plugin_mod.__path__ = [str(repo_root)]
    monkeypatch.setitem(sys.modules, spec.name, plugin_mod)
    spec.loader.exec_module(plugin_mod)

    refs: dict[str, weakref.ReferenceType[Any]] = {}

    async def _main() -> None:
        ctx = _FakeCtx()
        plugin_mod.register(ctx)
        provider = ctx.providers[0]
        on_unload = ctx.unload_callbacks[0]
        refs["provider"] = weakref.ref(provider)
        lp = asyncio.get_running_loop()
        slot, _ = provider._checkout_slot_sync(ExtractConfig(), (), {}, loop=lp)
        refs["ext"] = weakref.ref(slot.extractor)
        try:
            async with slot.extractor.transport._curl.pool.borrow(
                ("chrome136", None, True, False, "")
            ) as sess:
                refs["acurl"] = weakref.ref(sess.acurl)
        finally:
            await provider._release_extractor(slot)
        on_unload()
        del ctx, provider, on_unload

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with asyncio.Runner(loop_factory=_tracked_new_event_loop) as runner:
            runner.run(_main())
        gc.collect()

    captured = capsys.readouterr()
    assert refs["provider"]() is None
    assert refs["ext"]() is None
    acurl_obj = refs["acurl"]()
    assert acurl_obj is None or acurl_obj._curlm is None
    del acurl_obj
    assert cleanup_calls["count"] == 1
    assert len(hp._PENDING_FOREIGN_CLEANUP) == 0
    assert "Task was destroyed but it is pending!" not in captured.err
    assert "was never awaited" not in captured.err
    assert all_loop_errors == []
    assert unraisables == []
    assert not [w for w in caught if issubclass(w.category, RuntimeWarning)]


def test_close_watchdogs_do_not_retain_caller_contextvars_or_accumulate_timers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import contextvars
    import gc
    import warnings
    import weakref

    import curl_cffi.aio as curl_aio

    import tls_extract.hermes_provider as hp

    _block_optional_hermes_modules(monkeypatch)
    monkeypatch.setattr(curl_aio.AsyncCurl, "socket_action", lambda self, sockfd, ev_bitmask: 0)
    marker_var: contextvars.ContextVar[Any] = contextvars.ContextVar("marker_var", default=None)

    class _Marker:
        pass

    marker_refs: list[weakref.ReferenceType[_Marker]] = []

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        loop = _new_curl_event_loop()

        async def _run_fake_swaps() -> None:
            cur_loop = asyncio.get_running_loop()
            provider = TlsExtractProvider(
                config=ExtractConfig(profile="chrome136"),
                extractor_factory=lambda cfg: _FakeExtractor(cfg),
            )
            for idx in range(55):
                marker = _Marker()
                marker_refs.append(weakref.ref(marker))
                token = marker_var.set(marker)
                try:
                    slot, _ = provider._checkout_slot_sync(
                        ExtractConfig(profile=f"chrome136-{idx}"),
                        (),
                        {},
                        loop=cur_loop,
                    )
                    await provider._release_extractor(slot)
                    provider.close()
                    await asyncio.sleep(0)
                finally:
                    marker_var.reset(token)
                    del marker
            await provider.aclose()
            del provider

        async def _run_real_swap() -> None:
            cur_loop = asyncio.get_running_loop()
            provider = TlsExtractProvider(config=ExtractConfig())
            marker = _Marker()
            marker_refs.append(weakref.ref(marker))
            token = marker_var.set(marker)
            try:
                slot, _ = provider._checkout_slot_sync(ExtractConfig(), (), {}, loop=cur_loop)
                try:
                    async with slot.extractor.transport._curl.pool.borrow(
                        ("chrome136", None, True, False, "")
                    ) as sess:
                        _ = sess.acurl
                finally:
                    await provider._release_extractor(slot)
                provider.close()
                await asyncio.sleep(0)
            finally:
                marker_var.reset(token)
                del marker
            await provider.aclose()
            del provider

        loop.run_until_complete(_run_fake_swaps())
        loop.run_until_complete(_run_real_swap())
        gc.collect()

        retained = [r for r in marker_refs if r() is not None]
        assert len(retained) == 0
        assert len(loop._scheduled) <= 1  # type: ignore[attr-defined]

        loop.close()
        assert len(loop._scheduled) == 0  # type: ignore[attr-defined]
        del loop
        gc.collect()

    assert len(hp._PENDING_FOREIGN_CLEANUP) == 0
    assert len(hp._PENDING_FOREIGN_WATCHERS) == 0
    assert len(hp._LOOP_WATCHDOGS) == 0
    assert not [w for w in caught if issubclass(w.category, RuntimeWarning)]


def test_watchdog_finalizer_preserves_exclusive_closed_loop_disposal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import gc
    import threading

    import tls_extract.hermes_provider as hp

    _block_optional_hermes_modules(monkeypatch)
    events: list[str] = []
    started = asyncio.Event()
    never_set = asyncio.Event()
    unwind_started = threading.Event()
    unwind_gate = threading.Event()
    second_waiting = threading.Event()
    first_call = {"flag": True}

    real_wait = hp._wait_for_future_or_delay

    async def tracked_wait(
        loop: asyncio.AbstractEventLoop,
        fut: asyncio.Future[None],
        delay_s: float,
    ) -> None:
        second_waiting.set()
        await real_wait(loop, fut, delay_s)

    monkeypatch.setattr(hp, "_wait_for_future_or_delay", tracked_wait)

    class _SlowUnwindExt:
        async def aclose(self) -> None:
            if first_call["flag"]:
                first_call["flag"] = False
                events.append("start")
                started.set()
                try:
                    await never_set.wait()
                finally:
                    events.append("unwind_started")
                    unwind_started.set()
                    unwind_gate.wait(timeout=2.0)
                    events.append("unwind_finished")
                return
            events.append("retry")

    ext = _SlowUnwindExt()
    provider = TlsExtractProvider(config=ExtractConfig(), extractor_factory=lambda cfg: ext)
    loop_a = asyncio.new_event_loop()
    slot, _ = provider._checkout_slot_sync(ExtractConfig(), (), {}, loop=loop_a)
    loop_a.run_until_complete(provider._release_extractor(slot))

    async def _start_and_suspend() -> None:
        provider.close()
        await asyncio.wait_for(started.wait(), timeout=1.0)

    loop_a.run_until_complete(_start_and_suspend())

    def _close_loop_a(_lp: asyncio.AbstractEventLoop = loop_a) -> None:
        # Triggers the REAL _LoopWatchdog.__del__() without monkeypatching it.
        _lp.close()

    def _run_aclose() -> None:
        loop = asyncio.new_event_loop()
        try:
            loop.run_until_complete(asyncio.wait_for(provider.aclose(), timeout=3.0))
        finally:
            loop.close()

    t_close = threading.Thread(target=_close_loop_a)
    t_aclose = threading.Thread(target=_run_aclose)
    try:
        t_close.start()
        assert unwind_started.wait(timeout=2.0)
        t_aclose.start()
        assert second_waiting.wait(timeout=2.0)
        assert events == ["start", "unwind_started"]
        unwind_gate.set()
        t_close.join(timeout=3.0)
        t_aclose.join(timeout=3.0)
        assert not t_close.is_alive()
        assert not t_aclose.is_alive()
    finally:
        unwind_gate.set()
        t_close.join(timeout=2.0)
        t_aclose.join(timeout=2.0)
        del loop_a
        gc.collect()

    assert events == ["start", "unwind_started", "unwind_finished", "retry"]
    assert len(hp._PENDING_FOREIGN_CLEANUP) == 0
    assert len(hp._PENDING_FOREIGN_WATCHERS) == 0
    assert len(hp._LOOP_WATCHDOGS) == 0


def test_url_safety_exception_warning_redacts_secrets(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import logging

    import tls_extract.hermes_provider as hp

    _block_optional_hermes_modules(monkeypatch)
    url_secret = "super-url-pass-999"
    bearer_secret = "tok-bearer-xyz-888"

    def boom(_url: str) -> bool:
        raise RuntimeError(
            f"lookup failed via https://alice:{url_secret}@proxy.internal/path "
            f"Authorization: Bearer {bearer_secret}"
        )

    _install_fake_module(monkeypatch, "tools.url_safety", {"is_safe_url": boom})

    with caplog.at_level(logging.WARNING, logger="tls_extract.hermes_provider"):
        res = asyncio.run(
            hp._check_hermes_url_safety(f"https://bob:{url_secret}@example.com/page")
        )

    assert res is False
    assert "RuntimeError" in caplog.text
    assert url_secret not in caplog.text
    assert bearer_secret not in caplog.text
    assert "alice:" not in caplog.text
    assert "bob:" not in caplog.text


@pytest.mark.parametrize("scenario", ["single_no_loop", "ten_consecutive_no_loop", "from_loop_b"])
def test_deferred_schedule_close_coalesces_per_extractor_loop(
    monkeypatch: pytest.MonkeyPatch,
    scenario: str,
) -> None:
    import gc
    import warnings

    import curl_cffi.aio as curl_aio

    import tls_extract.hermes_provider as hp
    from tls_extract.pipeline import TlsExtractor

    _block_optional_hermes_modules(monkeypatch)
    unraisables: list[Any] = []
    loop_errors: list[dict[str, Any]] = []
    cleanup_calls = {"count": 0}
    queued_callbacks = {"count": 0}
    aclose_task_runs = {"count": 0}
    monkeypatch.setattr(sys, "unraisablehook", lambda u: unraisables.append(u))

    real_lib = curl_aio.lib

    class _CountingLibProxy:
        def __getattr__(self, name: str) -> Any:
            attr = getattr(real_lib, name)
            if name == "curl_multi_cleanup":
                def _wrapped_cleanup(*args: Any, **kwargs: Any) -> Any:
                    cleanup_calls["count"] += 1
                    return attr(*args, **kwargs)
                return _wrapped_cleanup
            return attr

    monkeypatch.setattr(curl_aio, "lib", _CountingLibProxy())
    monkeypatch.setattr(curl_aio.AsyncCurl, "socket_action", lambda self, sockfd, ev_bitmask: 0)

    real_aclose_other = TlsExtractor._aclose_other_loop_transport

    async def _counted_aclose_other(self: TlsExtractor, **kwargs: Any) -> None:
        aclose_task_runs["count"] += 1
        await real_aclose_other(self, **kwargs)

    monkeypatch.setattr(TlsExtractor, "_aclose_other_loop_transport", _counted_aclose_other)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        provider = TlsExtractProvider(config=ExtractConfig())
        loop_a = _new_curl_event_loop()
        loop_a.set_exception_handler(lambda _lp, ctx: loop_errors.append(ctx))

        orig_call_soon_threadsafe = loop_a.call_soon_threadsafe

        def _counted_call_soon_threadsafe(
            cb: Any,
            *args: Any,
            _orig: Any = orig_call_soon_threadsafe,
            **kwargs: Any,
        ) -> Any:
            if cb is TlsExtractor._schedule_close:
                queued_callbacks["count"] += 1
            return _orig(cb, *args, **kwargs)

        monkeypatch.setattr(loop_a, "call_soon_threadsafe", _counted_call_soon_threadsafe)

        async def _borrow_real(prov: TlsExtractProvider, lp: asyncio.AbstractEventLoop) -> Any:
            slot, _ = prov._checkout_slot_sync(ExtractConfig(), (), {}, loop=lp)
            try:
                async with slot.extractor.transport._curl.pool.borrow(
                    ("chrome136", None, True, False, "")
                ) as sess:
                    _ = sess.acurl
                return slot.extractor
            finally:
                await prov._release_extractor(slot)

        ext = loop_a.run_until_complete(_borrow_real(provider, loop_a))

        if scenario == "single_no_loop":
            provider.close()
        elif scenario == "ten_consecutive_no_loop":
            for _ in range(10):
                provider.close()
        else:
            loop_b = _new_curl_event_loop()
            loop_b.set_exception_handler(lambda _lp, ctx: loop_errors.append(ctx))

            async def _close_from_loop_b(prov: TlsExtractProvider) -> None:
                prov.close()
                await asyncio.sleep(0)

            loop_b.run_until_complete(_close_from_loop_b(provider))
            loop_b.close()
            del loop_b

        assert queued_callbacks["count"] == 1
        loop_a.run_until_complete(asyncio.sleep(0.05))
        assert aclose_task_runs["count"] == 1
        assert cleanup_calls["count"] == 1
        assert ext.has_pending_cleanup() is False
        assert len(hp._PENDING_FOREIGN_CLEANUP) == 0
        assert len(hp._PENDING_FOREIGN_WATCHERS) == 0

        monkeypatch.setattr(loop_a, "call_soon_threadsafe", orig_call_soon_threadsafe)
        loop_a.close()
        del _counted_call_soon_threadsafe, orig_call_soon_threadsafe, ext, loop_a, provider
        gc.collect()

    assert len(hp._PENDING_FOREIGN_CLEANUP) == 0
    assert len(hp._PENDING_FOREIGN_WATCHERS) == 0
    assert len(hp._LOOP_WATCHDOGS) == 0
    assert loop_errors == []
    assert unraisables == []
    assert not [w for w in caught if issubclass(w.category, RuntimeWarning)]


@pytest.mark.parametrize(
    "header_val",
    ["Bearer SYNTHETIC_R21_MARK", "SYNTHETIC_R21_MARK"],
)
def test_extract_redacts_reused_sensitive_config_values_in_errors(
    monkeypatch: pytest.MonkeyPatch,
    header_val: str,
) -> None:
    import json

    from tls_extract.models import DomainRule

    _block_optional_hermes_modules(monkeypatch)
    cfg = ExtractConfig(
        domain_rules=(
            DomainRule(
                pattern="example.org",
                profile=header_val,
                headers={"Authorization": header_val},
            ),
        ),
    )
    provider = TlsExtractProvider(config=cfg)
    try:
        results = asyncio.run(provider.extract(["https://example.org/doc"]))
    finally:
        provider.close()

    assert len(results) == 1
    assert results[0].get("error")
    dumped = json.dumps(results)
    assert "SYNTHETIC_R21_MARK" not in dumped


@pytest.mark.parametrize("bypass_cache", [False, True])
@pytest.mark.parametrize("close_count", [1, 10, 50])
def test_repeated_close_coalesces_cancel_callbacks_on_stopped_loop(
    monkeypatch: pytest.MonkeyPatch,
    bypass_cache: bool,
    close_count: int,
) -> None:
    import gc
    import warnings

    import tls_extract.hermes_provider as hp
    from tls_extract.pipeline import TlsExtractor
    from tls_extract.scheduler import FetchScheduler

    _block_optional_hermes_modules(monkeypatch)
    unraisables: list[Any] = []
    loop_errors: list[dict[str, Any]] = []
    monkeypatch.setattr(sys, "unraisablehook", lambda u: unraisables.append(u))

    queued_sched_close = {"count": 0}
    queued_cancel_sched = {"count": 0}
    queued_cancel_fetches = {"count": 0}
    fetch_started = asyncio.Event()
    never_set = asyncio.Event()

    async def _hanging_fetch(self: Any, url: str, **kwargs: Any) -> Any:
        fetch_started.set()
        await never_set.wait()
        raise AssertionError("unreachable")

    cfg = ExtractConfig()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        provider = TlsExtractProvider(config=cfg)
        loop_a = asyncio.new_event_loop()
        loop_a.set_exception_handler(lambda _lp, ctx: loop_errors.append(ctx))

        orig_call_soon_threadsafe = loop_a.call_soon_threadsafe

        def _counted_call_soon_threadsafe(
            cb: Any,
            *args: Any,
            _orig: Any = orig_call_soon_threadsafe,
            **kwargs: Any,
        ) -> Any:
            if cb is TlsExtractor._schedule_close:
                queued_sched_close["count"] += 1
            elif cb is FetchScheduler._cancel_other_loop_cb:
                queued_cancel_sched["count"] += 1
            elif cb is TlsExtractor._cancel_active_fetches_cb:
                queued_cancel_fetches["count"] += 1
            return _orig(cb, *args, **kwargs)

        monkeypatch.setattr(loop_a, "call_soon_threadsafe", _counted_call_soon_threadsafe)

        async def _start_inflight(
            prov: TlsExtractProvider,
            lp: asyncio.AbstractEventLoop,
        ) -> tuple[Any, asyncio.Task[Any]]:
            slot, _ = prov._checkout_slot_sync(cfg, (), {}, loop=lp)
            monkeypatch.setattr(slot.extractor.transport, "fetch", _hanging_fetch.__get__(slot.extractor.transport))
            task = lp.create_task(
                slot.extractor.extract_many(
                    ["https://example.org/slow"],
                    bypass_cache=bypass_cache,
                )
            )
            await asyncio.wait_for(fetch_started.wait(), timeout=2.0)
            return slot, task

        slot, inflight_task = loop_a.run_until_complete(_start_inflight(provider, loop_a))
        ext = slot.extractor

        # Loop A is now stopped with an active request in flight; call close() N times from loop_b.
        loop_b = asyncio.new_event_loop()
        loop_b.set_exception_handler(lambda _lp, ctx: loop_errors.append(ctx))

        async def _close_many(prov: TlsExtractProvider) -> None:
            for _ in range(close_count):
                prov.close()
                await asyncio.sleep(0)

        loop_b.run_until_complete(_close_many(provider))
        loop_b.close()
        del loop_b

        assert queued_sched_close["count"] == 1
        assert queued_cancel_sched["count"] <= 1
        assert queued_cancel_fetches["count"] <= 1
        if bypass_cache:
            assert queued_cancel_fetches["count"] == 1
        else:
            assert queued_cancel_sched["count"] == 1

        async def _drain_loop_a(t: asyncio.Task[Any]) -> None:
            await asyncio.sleep(0.05)
            await asyncio.gather(t, return_exceptions=True)

        loop_a.run_until_complete(_drain_loop_a(inflight_task))
        # Release the test's own slot checkout so provider drops all refs cleanly.
        loop_a.run_until_complete(provider._release_extractor(slot))
        assert ext.has_pending_cleanup() is False

        monkeypatch.setattr(loop_a, "call_soon_threadsafe", orig_call_soon_threadsafe)
        loop_a.close()
        del _counted_call_soon_threadsafe, orig_call_soon_threadsafe, slot, inflight_task, ext, loop_a, provider
        gc.collect()

    assert len(hp._PENDING_FOREIGN_CLEANUP) == 0
    assert len(hp._PENDING_FOREIGN_WATCHERS) == 0
    assert len(hp._LOOP_WATCHDOGS) == 0
    assert loop_errors == []
    assert unraisables == []
    assert not [w for w in caught if issubclass(w.category, RuntimeWarning)]


def test_url_safety_gate_does_not_retain_closed_loops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import gc
    import threading
    import weakref

    import tls_extract.hermes_provider as hp

    _block_optional_hermes_modules(monkeypatch)
    gate = hp._UrlSafetyGate(max_inflight=1, max_waiters=8)
    monkeypatch.setattr(hp, "_URL_SAFETY_GATE", gate)
    monkeypatch.setattr(hp, "_URL_SAFETY_CHECK_TIMEOUT_S", 5.0)

    first_started = threading.Event()
    release_first = threading.Event()

    def blocking_is_safe_url(url: str) -> bool:
        first_started.set()
        release_first.wait(timeout=5.0)
        return True

    _install_fake_module(monkeypatch, "tools.url_safety", {"is_safe_url": blocking_is_safe_url})

    loop_holder = asyncio.new_event_loop()
    holder_task = loop_holder.create_task(hp._check_hermes_url_safety("https://first.example"))
    loop_holder.call_soon(lambda: None)
    loop_refs: list[weakref.ReferenceType[asyncio.AbstractEventLoop]] = []

    def _run_holder() -> None:
        loop_holder.run_until_complete(holder_task)

    holder_thread = threading.Thread(target=_run_holder, daemon=True)
    try:
        holder_thread.start()
        assert first_started.wait(timeout=2.0)

        for idx in range(4):
            w_loop = asyncio.new_event_loop()
            loop_refs.append(weakref.ref(w_loop))
            w_fut: asyncio.Future[None] = w_loop.create_future()
            assert gate.register_waiter(w_loop, w_fut) == "queued", idx
            w_loop.close()
            del w_fut, w_loop

        gc.collect()
        assert all(ref() is None for ref in loop_refs)
        assert len(gate._waiters) == 0
        assert gate._inflight == 1
    finally:
        release_first.set()
        holder_thread.join(timeout=2.0)
        loop_holder.close()


def test_url_safety_gate_overflow_fails_closed_immediately(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import threading
    import time

    import tls_extract.hermes_provider as hp

    _block_optional_hermes_modules(monkeypatch)
    gate = hp._UrlSafetyGate(max_inflight=1, max_waiters=1)
    monkeypatch.setattr(hp, "_URL_SAFETY_GATE", gate)
    monkeypatch.setattr(hp, "_URL_SAFETY_CHECK_TIMEOUT_S", 5.0)

    first_started = threading.Event()
    release_first = threading.Event()

    def blocking_is_safe_url(url: str) -> bool:
        if "first" in url:
            first_started.set()
            release_first.wait(timeout=5.0)
        return True

    _install_fake_module(monkeypatch, "tools.url_safety", {"is_safe_url": blocking_is_safe_url})

    async def _run() -> None:
        provider = TlsExtractProvider(
            config=ExtractConfig(),
            extractor_factory=lambda cfg: _FakeExtractor(cfg),
        )
        t_first = asyncio.create_task(provider.extract(["https://first.example"]))
        t_second: asyncio.Task[list[dict[str, Any]]] | None = None
        try:
            await asyncio.sleep(0)
            assert await asyncio.to_thread(first_started.wait, 1.0)
            t_second = asyncio.create_task(provider.extract(["https://second.example"]))
            await asyncio.sleep(0.02)

            t0 = time.monotonic()
            res_third = await provider.extract(["https://third.example"])
            elapsed = time.monotonic() - t0
            assert elapsed < 0.3
            assert res_third[0]["error"] == "Blocked: URL targets a private or internal network address"
            assert res_third[0]["content"] == ""

            release_first.set()
            res_first = await asyncio.wait_for(t_first, timeout=1.0)
            res_second = await asyncio.wait_for(t_second, timeout=1.0)
            assert "error" not in res_first[0]
            assert "error" not in res_second[0]
        finally:
            release_first.set()
            if t_second is not None and not t_second.done():
                t_second.cancel()
            await provider.aclose()

    asyncio.run(_run())


def test_non_eager_add_done_callback_failure_cleans_up_without_warnings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import gc
    import warnings

    _block_optional_hermes_modules(monkeypatch)
    calls = {"count": 0}

    class _CountingExt:
        async def aclose(self) -> None:
            calls["count"] += 1

    class _FailCbTask(asyncio.tasks._PyTask):
        def __init__(self, coro: Any, *, loop: asyncio.AbstractEventLoop, **kwargs: Any) -> None:
            self._should_fail_cb = True
            super().__init__(coro, loop=loop, **kwargs)

        def add_done_callback(self, fn: Any, *, context: Any = None) -> None:
            if self._should_fail_cb:
                self._should_fail_cb = False
                raise RuntimeError("cb failed pre-start")
            super().add_done_callback(fn, context=context)

    ext = _CountingExt()
    provider = TlsExtractProvider(config=ExtractConfig(), extractor_factory=lambda cfg: ext)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        loop_a = asyncio.new_event_loop()
        slot, _ = provider._checkout_slot_sync(ExtractConfig(), (), {}, loop=loop_a)
        loop_a.run_until_complete(provider._release_extractor(slot))

        def fail_factory(target_loop: asyncio.AbstractEventLoop, coro: Any, **kwargs: Any) -> Any:
            if getattr(coro, "__qualname__", "").endswith("_launch_close_task.<locals>._runner"):
                return _FailCbTask(coro, loop=target_loop, **kwargs)
            return asyncio.Task(coro, loop=target_loop, **kwargs)

        loop_a.set_task_factory(fail_factory)
        loop_a.call_soon(provider.close)
        loop_a.call_soon(loop_a.stop)
        loop_a.run_forever()
        loop_a.close()
        del loop_a
        gc.collect()

    assert not [w for w in caught if issubclass(w.category, RuntimeWarning)]
    assert calls["count"] == 0

    loop_b = asyncio.new_event_loop()
    try:
        loop_b.run_until_complete(asyncio.wait_for(provider.aclose(), timeout=1.0))
    finally:
        loop_b.close()
    assert calls["count"] == 1


async def test_cancelled_error_from_task_factory_propagates_and_retains_extractor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_optional_hermes_modules(monkeypatch)
    calls = {"count": 0}

    class _CountingExt:
        async def aclose(self) -> None:
            calls["count"] += 1

    ext = _CountingExt()
    provider = TlsExtractProvider(config=ExtractConfig(), extractor_factory=lambda cfg: ext)
    loop = asyncio.get_running_loop()

    def cancel_factory(target_loop: asyncio.AbstractEventLoop, coro: Any, **kwargs: Any) -> Any:
        coro.close()
        raise asyncio.CancelledError

    # 1. await provider.aclose()
    slot1, _ = provider._checkout_slot_sync(ExtractConfig(), (), {}, loop=loop)
    await provider._release_extractor(slot1)
    orig_factory = loop.get_task_factory()
    loop.set_task_factory(cancel_factory)
    try:
        with pytest.raises(asyncio.CancelledError):
            await provider.aclose()
    finally:
        loop.set_task_factory(orig_factory)
    assert len(provider._pending_closes) == 0
    assert ext in provider._deferred_close_extractors
    assert calls["count"] == 0

    await asyncio.wait_for(provider.aclose(), timeout=1.0)
    assert calls["count"] == 1
    assert len(provider._deferred_close_extractors) == 0

    # 2. sync provider.close() on running loop
    calls["count"] = 0
    ext2 = _CountingExt()
    provider2 = TlsExtractProvider(config=ExtractConfig(), extractor_factory=lambda cfg: ext2)
    slot2, _ = provider2._checkout_slot_sync(ExtractConfig(), (), {}, loop=loop)
    await provider2._release_extractor(slot2)
    loop.set_task_factory(cancel_factory)
    try:
        with pytest.raises(asyncio.CancelledError):
            provider2.close()
    finally:
        loop.set_task_factory(orig_factory)
    assert len(provider2._pending_closes) == 0
    assert ext2 in provider2._deferred_close_extractors
    assert calls["count"] == 0

    await asyncio.wait_for(provider2.aclose(), timeout=1.0)
    assert calls["count"] == 1
    assert len(provider2._deferred_close_extractors) == 0


async def test_equal_dataclass_extractors_tracked_by_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_optional_hermes_modules(monkeypatch)
    from dataclasses import dataclass

    @dataclass
    class _EqExtractor:
        tag: str

        def __post_init__(self) -> None:
            self.calls = 0
            self.closed = False
            self.fail_once = False

        async def aclose(self) -> None:
            self.calls += 1
            if self.fail_once:
                self.fail_once = False
                raise RuntimeError("transient close error")
            self.closed = True

    ext1 = _EqExtractor("same")
    ext2 = _EqExtractor("same")
    ext1.fail_once = True
    assert ext1 == ext2
    assert ext1 is not ext2

    provider = TlsExtractProvider(config=ExtractConfig())
    provider._deferred_close_extractors.extend([ext1, ext2])

    await asyncio.wait_for(provider.aclose(), timeout=1.0)
    assert ext2.closed is True
    assert ext2.calls == 1
    assert ext1.closed is False
    assert ext1.calls == 1
    assert provider._deferred_close_extractors == [ext1]
    assert provider._deferred_close_extractors[0] is ext1

    await asyncio.wait_for(provider.aclose(), timeout=1.0)
    assert ext1.closed is True
    assert ext1.calls == 2
    assert ext2.calls == 1
    assert len(provider._deferred_close_extractors) == 0


def test_root_register_and_host_isolation(repo_root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _block_optional_hermes_modules(monkeypatch)
    init_path = repo_root / "__init__.py"
    spec = importlib.util.spec_from_file_location(
        "hermes_validate_probe_plugin",
        str(init_path),
        submodule_search_locations=[str(repo_root)],
    )
    assert spec is not None and spec.loader is not None
    plugin_mod = importlib.util.module_from_spec(spec)
    plugin_mod.__path__ = [str(repo_root)]
    monkeypatch.setitem(sys.modules, spec.name, plugin_mod)
    spec.loader.exec_module(plugin_mod)

    ctx = _FakeCtx()
    plugin_mod.register(ctx)
    assert len(ctx.providers) == 1
    assert ctx.providers[0].name == "tls-extract"
    assert len(ctx.unload_callbacks) == 1
    assert len(ctx.cli_commands) == 1
    assert ctx.cli_commands[0][0] == "tls-extract"

    # Lazy CLI wrappers defer importing tls_extract.cli until called
    called: list[tuple[str, Any]] = []
    _install_fake_module(
        monkeypatch,
        "tls_extract.cli",
        {
            "setup_hermes_cli_subparser": lambda p: called.append(("setup", p)),
            "handle_hermes_cli_command": lambda a: called.append(("handle", a)) or 0,
        },
    )
    setup_fn, handler_fn = ctx.cli_commands[0][2], ctx.cli_commands[0][3]
    setup_fn("subparser-obj")
    assert handler_fn("args-obj") == 0
    assert called == [("setup", "subparser-obj"), ("handle", "args-obj")]

    # Graceful under plugins.isolation: host (register_cli_command absent or returns None, no on_unload)
    ctx_none_cli = _FakeCtx(cli_returns_none=True)
    plugin_mod.register(ctx_none_cli)
    assert len(ctx_none_cli.providers) == 1

    ctx_no_cli_no_unload = _FakeCtx(has_cli=False, has_on_unload=False)
    plugin_mod.register(ctx_no_cli_no_unload)
    assert len(ctx_no_cli_no_unload.providers) == 1


def test_lazy_imports_and_python_dash_p_probe_in_fresh_process(repo_root: Path) -> None:
    # 1. import tls_extract must NOT eagerly import curl_cffi
    proc1 = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, tls_extract; "
                "assert 'curl_cffi' not in sys.modules, 'curl_cffi imported eagerly'; "
                "assert 'TlsExtractProvider' in tls_extract.__all__; "
                "assert 'AdaptiveTlsTransport' in tls_extract.__all__; "
                "print('LAZY_OK')"
            ),
        ],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc1.returncode == 0, proc1.stderr
    assert proc1.stdout.strip() == "LAZY_OK"

    # 2. Root __init__.py loaded under python -P (no plugin_dir on sys.path)
    probe_code = r"""
import importlib.util, sys
plugin_dir = sys.argv[1]
spec = importlib.util.spec_from_file_location(
    "hermes_validate_probe_plugin",
    plugin_dir + "/__init__.py",
    submodule_search_locations=[plugin_dir],
)
mod = importlib.util.module_from_spec(spec)
mod.__path__ = [plugin_dir]
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)

class Ctx:
    plugin_config = {}
    def __init__(self):
        self.providers = []
        self.unloads = []
        self.cmds = []
    def register_web_search_provider(self, p):
        self.providers.append(p.name)
    def on_unload(self, cb):
        self.unloads.append(cb)
    def register_cli_command(self, name, help, setup_fn, handler_fn=None):
        self.cmds.append(name)

ctx = Ctx()
mod.register(ctx)
assert ctx.providers == ["tls-extract"], ctx.providers
assert len(ctx.unloads) == 1
assert ctx.cmds == ["tls-extract"], ctx.cmds
for forbidden in ("curl_cffi", "trafilatura", "pypdf", "tls_extract.pipeline", "tls_extract.cli"):
    assert forbidden not in sys.modules, f"{forbidden} imported during register()"
print("PROBE_OK")
"""
    proc2 = subprocess.run(
        [sys.executable, "-P", "-c", probe_code, str(repo_root)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc2.returncode == 0, proc2.stderr
    assert proc2.stdout.strip() == "PROBE_OK"


def test_cleanup_closed_loop_session_handles_wrapped_selector_loop() -> None:
    """Exercise synthetic/defensive wrapper edge cases beyond real AddThreadSelectorEventLoop."""
    import gc
    import warnings

    from tls_extract.transport import _cleanup_closed_loop_session

    class _FakeSelector:
        def __init__(self, *, closed: bool = False, fail_close: bool = False) -> None:
            self._closed = closed
            self._fail_close = fail_close
            self.close_calls = 0

        def close(self) -> None:
            self.close_calls += 1
            if self._fail_close:
                raise OSError("selector already torn down")
            self._closed = True

    class _FakeTimer:
        def __init__(self) -> None:
            self.cancelled = False

        def cancel(self) -> None:
            self.cancelled = True

    class _WrappedLoop:
        def __init__(
            self,
            *,
            wrapper_closed: bool,
            real_closed: bool,
            selector: _FakeSelector,
        ) -> None:
            self._wrapper_closed = wrapper_closed
            self._real_loop = types.SimpleNamespace(is_closed=lambda: real_closed)
            self._selector = selector

        def is_closed(self) -> bool:
            return self._wrapper_closed

    class _FakeSession:
        def __init__(self, acurl: Any) -> None:
            self._acurl = acurl
            self._owns_acurl = True
            self._closed = False

    def _make_closed_task() -> tuple[asyncio.Task[None], asyncio.AbstractEventLoop]:
        lp = _REAL_NEW_EVENT_LOOP()

        async def _pending() -> None:
            await asyncio.sleep(60)

        task = lp.create_task(_pending())
        lp.close()
        return task, lp

    # Case 1: _real_loop is closed while wrapper reports open; unclosed selector is closed once
    # and closed-loop _timeout_checker task is disposed without warnings.
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        checker, checker_loop = _make_closed_task()
        sel1 = _FakeSelector(closed=False)
        timer1 = _FakeTimer()
        wrapped1 = _WrappedLoop(wrapper_closed=False, real_closed=True, selector=sel1)
        wrapped1._real_loop = checker_loop
        sess1 = _FakeSession(
            types.SimpleNamespace(
                loop=wrapped1,
                _timeout_checker=checker,
                _timer=timer1,
                _curlm=None,
            )
        )
        _cleanup_closed_loop_session(sess1)
        assert sel1.close_calls == 1
        assert sel1._closed is True
        assert timer1.cancelled is True
        assert sess1._closed is True
        assert checker._log_destroy_pending is False
        del checker, checker_loop, sess1, wrapped1
        gc.collect()
    assert not [w for w in caught if issubclass(w.category, RuntimeWarning)]

    # Case 2: selector already marked closed -> close() is skipped.
    sel2 = _FakeSelector(closed=True)
    timer2 = _FakeTimer()
    sess2 = _FakeSession(
        types.SimpleNamespace(
            loop=_WrappedLoop(wrapper_closed=True, real_closed=True, selector=sel2),
            _timer=timer2,
            _curlm=None,
        )
    )
    _cleanup_closed_loop_session(sess2)
    assert sel2.close_calls == 0
    assert timer2.cancelled is True
    assert sess2._closed is True

    # Case 3: _real_loop still open (even if wrapper reports closed or open) -> cleanup skipped.
    for wrapper_closed in (False, True):
        sel3 = _FakeSelector(closed=False)
        timer3 = _FakeTimer()
        sess3 = _FakeSession(
            types.SimpleNamespace(
                loop=_WrappedLoop(
                    wrapper_closed=wrapper_closed,
                    real_closed=False,
                    selector=sel3,
                ),
                _timer=timer3,
                _curlm=None,
            )
        )
        _cleanup_closed_loop_session(sess3)
        assert sel3.close_calls == 0
        assert timer3.cancelled is False
        assert sess3._closed is False

    # Case 4: selector.close() raising is suppressed cleanly.
    sel4 = _FakeSelector(closed=False, fail_close=True)
    sess4 = _FakeSession(
        types.SimpleNamespace(
            loop=_WrappedLoop(wrapper_closed=False, real_closed=True, selector=sel4),
            _timer=None,
            _curlm=None,
        )
    )
    _cleanup_closed_loop_session(sess4)
    assert sel4.close_calls == 1
    assert sess4._closed is True


def test_cleanup_closed_loop_session_with_real_add_thread_selector_event_loop() -> None:
    """Verify _cleanup_closed_loop_session against curl_cffi's real AddThreadSelectorEventLoop."""
    import gc
    import warnings

    from curl_cffi._asyncio_selector import AddThreadSelectorEventLoop

    from tls_extract.transport import _cleanup_closed_loop_session, _is_loop_closed

    class _FakeSession:
        def __init__(self, acurl: Any) -> None:
            self._acurl = acurl
            self._owns_acurl = True
            self._closed = False

    async def _noop() -> None:
        await asyncio.sleep(0)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")

        # 1. Open real wrapper -> cleanup skipped; running one tick starts SelectorThread.
        lp = _new_curl_event_loop()
        wrapped = AddThreadSelectorEventLoop(lp)
        try:
            sess = _FakeSession(
                types.SimpleNamespace(loop=wrapped, _timer=None, _curlm=None)
            )
            assert wrapped.is_closed() is False
            assert _is_loop_closed(wrapped) is False
            _cleanup_closed_loop_session(sess)
            assert sess._closed is False
            assert wrapped._selector._closed is False

            lp.run_until_complete(_noop())
            assert wrapped._selector._thread is not None
            assert wrapped._selector._thread.is_alive()

            # 2. Direct lp.close() leaves orphaned real SelectorThread until cleanup runs.
            lp.close()
            assert wrapped.is_closed() is True
            assert _is_loop_closed(wrapped) is True
            assert wrapped._selector._closed is False

            _cleanup_closed_loop_session(sess)
            assert wrapped._selector._closed is True
            assert not wrapped._selector._thread.is_alive()
            assert sess._closed is True
        finally:
            if not wrapped._selector._closed:
                wrapped._selector.close()
            if not lp.is_closed():
                lp.close()
            del sess, wrapped, lp

        # 3. Normal shutdown_asyncgens() + wrapped.close() marks selector closed before cleanup.
        lp2 = _new_curl_event_loop()
        wrapped2 = AddThreadSelectorEventLoop(lp2)
        try:
            sess2 = _FakeSession(
                types.SimpleNamespace(loop=wrapped2, _timer=None, _curlm=None)
            )
            lp2.run_until_complete(_noop())
            lp2.run_until_complete(lp2.shutdown_asyncgens())
            wrapped2.close()
            assert wrapped2._selector._closed is True
            assert _is_loop_closed(wrapped2) is True
            _cleanup_closed_loop_session(sess2)
            assert sess2._closed is True
        finally:
            if not wrapped2._selector._closed:
                wrapped2._selector.close()
            if not lp2.is_closed():
                lp2.close()
            del sess2, wrapped2, lp2

        gc.collect()

    assert not [
        w for w in caught if issubclass(w.category, (RuntimeWarning, ResourceWarning))
    ]


def test_tls_extract_all_exports_preserved() -> None:
    expected = {
        "AdaptiveTlsTransport",
        "BinaryContentAbortedError",
        "CurlCffiTransport",
        "CurlImpersonateTransport",
        "ExtractionCancelledError",
        "ResponseTooLargeError",
        "SessionPool",
        "TlsExtractProvider",
        "TooManyRedirectsError",
        "TransportError",
        "TransportTimeoutError",
        "sniff_binary_magic",
    }
    assert expected.issubset(set(tls_extract.__all__))
    assert tls_extract.TlsExtractProvider is TlsExtractProvider
