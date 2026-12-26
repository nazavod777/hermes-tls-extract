"""Offline unit and loopback integration tests for tls_extract.transport."""

from __future__ import annotations

import asyncio
import os
import socket
import stat
import sys
import threading
import time
import warnings
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from tls_extract.models import DomainRule, ExtractConfig, FetchResponse
from tls_extract.policy import SSRFBlockedError
from tls_extract.profiles import resolve_profile
from tls_extract.transport import (
    AdaptiveTlsTransport,
    BinaryContentAbortedError,
    CurlCffiTransport,
    CurlImpersonateTransport,
    ExtractionCancelledError,
    ResponseTooLargeError,
    SessionPool,
    TooManyRedirectsError,
    TransportError,
    TransportTimeoutError,
    _ScopedCookieJar,
    _terminate_process,
    sniff_binary_magic,
)


class _LocalTestServer:
    def __init__(self, handler_fn: Callable[[BaseHTTPRequestHandler], None]) -> None:
        self._handler_fn = handler_fn

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                handler_fn(self)

            def log_message(self, format: str, *args: Any) -> None:
                return

        class _TestHTTPServer(ThreadingHTTPServer):
            request_queue_size = 128
            daemon_threads = True

        self.server = _TestHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self.server.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=lambda: self.server.serve_forever(poll_interval=0.05),
            daemon=True,
        )

    def start(self) -> _LocalTestServer:
        self._thread.start()
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=2.0)


def _send_bytes(
    handler: BaseHTTPRequestHandler,
    status: int,
    body: bytes,
    headers: list[tuple[str, str]] | None = None,
) -> None:
    handler.send_response(status)
    for k, v in headers or []:
        handler.send_header(k, v)
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Connection", "close")
    handler.end_headers()
    if body:
        handler.wfile.write(body)
        handler.wfile.flush()


def _make_config(**overrides: Any) -> ExtractConfig:
    defaults: dict[str, Any] = {
        "allow_private_urls": True,
        "proxy_mode": "direct",
        "connect_timeout_s": 5.0,
        "read_timeout_s": 5.0,
        "total_timeout_s": 10.0,
        "retry_backoff_base_s": 0.0,
        "jitter_min_s": 0.0,
        "jitter_max_s": 0.0,
    }
    defaults.update(overrides)
    return ExtractConfig(**defaults)


@pytest.fixture
def make_server():
    servers: list[_LocalTestServer] = []

    def _factory(handler_fn: Callable[[BaseHTTPRequestHandler], None]) -> _LocalTestServer:
        srv = _LocalTestServer(handler_fn).start()
        servers.append(srv)
        return srv

    try:
        yield _factory
    finally:
        for srv in servers:
            srv.stop()


def test_sniff_binary_magic_detects_binary_and_skips_pdf_and_text() -> None:
    assert sniff_binary_magic(b"\x89PNG\r\n\x1a\nrest") == "png"
    assert sniff_binary_magic(b"\xff\xd8\xff\xe0rest") == "jpeg"
    assert sniff_binary_magic(b"GIF89a...") == "gif"
    assert sniff_binary_magic(b"RIFF\x00\x00\x00\x00WEBP") == "webp"
    assert sniff_binary_magic(b"PK\x03\x04...") == "zip"
    assert sniff_binary_magic(b"\x1f\x8b\x08\x00...") == "gzip"
    assert sniff_binary_magic(b"7z\xbc\xaf\x27\x1c...") == "7z"
    assert sniff_binary_magic(b"Rar!\x1a\x07\x01\x00") == "rar"
    assert sniff_binary_magic(b"\x7fELF\x02\x01") == "elf"
    assert sniff_binary_magic(b"\x00asm\x01\x00\x00\x00") == "wasm"
    assert sniff_binary_magic(b"\xcf\xfa\xed\xfe...") == "mach-o"
    assert sniff_binary_magic(b"\x00\x00\x00\x18ftypisom") == "mp4"
    assert sniff_binary_magic(b"\x1a\x45\xdf\xa3...") == "webm"
    assert sniff_binary_magic(b"SQLite format 3\x00...") == "sqlite"
    assert sniff_binary_magic(b"OggS\x00\x02") == "ogg"
    assert sniff_binary_magic(b"fLaC\x00\x00") == "flac"

    assert sniff_binary_magic(b"%PDF-1.7\n1 0 obj") is None
    assert sniff_binary_magic(b"\xef\xbb\xbf%PDF-1.4\n") is None
    assert sniff_binary_magic(b"<!doctype html><html><body>hi</body></html>") is None
    assert sniff_binary_magic(b'{"hello": "world"}') is None
    assert sniff_binary_magic(b"<?xml version='1.0'?><root/>") is None


def test_scoped_cookie_jar_domain_path_secure_and_deletion() -> None:
    jar = _ScopedCookieJar()
    jar.update_from_headers(
        "https://app.example.com/dir/page",
        [
            ("Set-Cookie", "hostonly=1; Path=/dir"),
            ("Set-Cookie", "shared=2; Domain=.example.com; Path=/"),
            ("Set-Cookie", "sec=3; Path=/; Secure"),
            ("Set-Cookie", "tossed=bad; Domain=other.com; Path=/"),
            ("Set-Cookie", "tld=bad; Domain=com; Path=/"),
            ("Set-Cookie", "ephem=gone; Path=/; Max-Age=60"),
        ],
    )
    assert jar.build_cookie_header("https://app.example.com/dir/sub") == "hostonly=1; shared=2; sec=3; ephem=gone"
    assert jar.build_cookie_header("https://app.example.com/other") == "shared=2; sec=3; ephem=gone"
    assert jar.build_cookie_header("https://sub.example.com/dir/sub") == "shared=2"
    assert jar.build_cookie_header("http://app.example.com/dir/sub") == "hostonly=1; shared=2; ephem=gone"
    assert jar.build_cookie_header("https://other.com/") == ""

    jar.update_from_headers(
        "http://127.0.0.1/path",
        [
            ("Set-Cookie", "ip_ok=1; Domain=127.0.0.1; Path=/"),
            ("Set-Cookie", "ip_bad=2; Domain=127.0.0.2; Path=/"),
        ],
    )
    assert jar.build_cookie_header("http://127.0.0.1/path") == "ip_ok=1"

    jar.update_from_headers(
        "https://app.example.com/dir/page",
        [("Set-Cookie", "ephem=dead; Path=/; Max-Age=0")],
    )
    assert "ephem=" not in jar.build_cookie_header("https://app.example.com/")

    jar.update_from_headers(
        "https://app.example.com/",
        [("Set-Cookie", "shared=old; Domain=example.com; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT")],
    )
    assert "shared=" not in jar.build_cookie_header("https://app.example.com/")


async def test_basic_get_and_metadata(make_server) -> None:
    def handler(req: BaseHTTPRequestHandler) -> None:
        _send_bytes(
            req,
            200,
            b"<html><title>ok</title>hello</html>",
            [("Content-Type", "text/html; charset=utf-8"), ("ETag", '"v1"')],
        )

    srv = make_server(handler)
    transport = CurlCffiTransport()
    try:
        profile = resolve_profile("chrome")
        resp = await transport.fetch(f"{srv.base_url}/hello", config=_make_config(), profile=profile)
    finally:
        await transport.aclose()

    assert resp.status_code == 200
    assert resp.final_url == f"{srv.base_url}/hello"
    assert resp.requested_url == f"{srv.base_url}/hello"
    assert resp.body == b"<html><title>ok</title>hello</html>"
    assert resp.content_type == "text/html; charset=utf-8"
    assert resp.headers["etag"] == '"v1"'
    assert resp.etag == '"v1"'
    assert resp.elapsed_ms > 0
    assert resp.profile == profile.target
    assert resp.transport == "curl_cffi"
    assert resp.http_version.startswith("HTTP/")
    assert resp.redirect_chain == []


async def test_fetch_elapsed_ms_uses_high_resolution_perf_counter(make_server, monkeypatch) -> None:
    from tls_extract import transport as transport_mod

    real_monotonic = time.monotonic
    frozen_monotonic = real_monotonic() + 1e6

    class _FrozenMonotonicTime:
        def __getattr__(self, name: str) -> Any:
            return getattr(time, name)

        @staticmethod
        def monotonic() -> float:
            return frozen_monotonic

    def handler(req: BaseHTTPRequestHandler) -> None:
        _send_bytes(req, 200, b"<html>ok</html>", [("Content-Type", "text/html")])

    srv = make_server(handler)
    monkeypatch.setattr(transport_mod, "time", _FrozenMonotonicTime())
    assert time.monotonic is real_monotonic
    assert time.monotonic() != frozen_monotonic
    assert transport_mod.time.monotonic() == frozen_monotonic
    transport = CurlCffiTransport()
    try:
        resp = await transport.fetch(
            f"{srv.base_url}/fast",
            config=_make_config(),
            profile=resolve_profile("chrome"),
        )
    finally:
        await transport.aclose()

    assert resp.status_code == 200
    assert resp.elapsed_ms > 0


async def test_multi_hop_redirects_and_too_many_redirects(make_server) -> None:
    def handler(req: BaseHTTPRequestHandler) -> None:
        if req.path == "/r1":
            _send_bytes(req, 301, b"", [("Location", "/r2")])
        elif req.path == "/r2":
            _send_bytes(req, 302, b"", [("Location", "/r3")])
        elif req.path == "/r3":
            _send_bytes(req, 307, b"", [("Location", "/final")])
        elif req.path == "/final":
            _send_bytes(req, 200, b"arrived", [("Content-Type", "text/plain")])
        elif req.path == "/loop":
            _send_bytes(req, 302, b"", [("Location", "/loop")])
        else:
            _send_bytes(req, 404, b"not found")

    srv = make_server(handler)
    transport = CurlCffiTransport()
    try:
        resp = await transport.fetch(f"{srv.base_url}/r1", config=_make_config(max_redirects=5))
        assert resp.status_code == 200
        assert resp.body == b"arrived"
        assert resp.final_url == f"{srv.base_url}/final"
        assert resp.redirect_chain == [
            f"{srv.base_url}/r2",
            f"{srv.base_url}/r3",
            f"{srv.base_url}/final",
        ]

        with pytest.raises(TooManyRedirectsError) as exc_info:
            await transport.fetch(f"{srv.base_url}/loop", config=_make_config(max_redirects=2))
        assert exc_info.value.max_redirects == 2
        assert len(exc_info.value.redirect_chain) == 2
    finally:
        await transport.aclose()


async def test_per_hop_ssrf_block_on_redirect_and_dns_rebind(make_server) -> None:
    private_target_hit = False

    def private_handler(req: BaseHTTPRequestHandler) -> None:
        nonlocal private_target_hit
        private_target_hit = True
        _send_bytes(req, 200, b"secret-internal")

    private_srv = make_server(private_handler)

    def hop1_handler(req: BaseHTTPRequestHandler) -> None:
        _send_bytes(req, 302, b"", [("Location", f"http://rebind.example:{private_srv.port}/secret")])

    hop1_srv = make_server(hop1_handler)

    async def fake_resolver(host: str, port: int) -> list[tuple[Any, ...]]:
        if host == "public.example":
            # Public IP is never contacted because we intercept session.request below.
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
        if host == "rebind.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
        raise OSError(f"unexpected host {host}")

    class _FakeHeaders:
        def __init__(self, items: list[tuple[str, str]]) -> None:
            self._items = items

        def multi_items(self) -> list[tuple[str, str]]:
            return list(self._items)

    class _FakeResp:
        def __init__(self, status: int, headers: list[tuple[str, str]]) -> None:
            self.status_code = status
            self.reason = "Found"
            self.headers = _FakeHeaders(headers)
            self.http_version = 2

        async def aiter_content(self):
            if False:
                yield b""

        async def aclose(self) -> None:
            return None

    class _FakeSession:
        def __init__(self) -> None:
            self.calls: list[str] = []

        async def request(self, method: str, url: str, **kwargs: Any) -> _FakeResp:
            self.calls.append(url)
            return _FakeResp(302, [("Location", f"http://rebind.example:{private_srv.port}/secret")])

        async def close(self) -> None:
            return None

    fake_session = _FakeSession()
    pool = SessionPool(session_factory=lambda key: fake_session)
    transport = CurlCffiTransport(pool=pool)
    try:
        with pytest.raises(SSRFBlockedError, match="127\\.0\\.0\\.1"):
            await transport.fetch(
                f"http://public.example:{hop1_srv.port}/start",
                config=_make_config(allow_private_urls=False),
                resolver=fake_resolver,
            )
    finally:
        await transport.aclose()

    assert fake_session.calls == [f"http://public.example:{hop1_srv.port}/start"]
    assert not private_target_hit


async def test_cross_origin_redirect_strips_sensitive_headers(make_server) -> None:
    captured_target_headers: dict[str, str] = {}

    def target_handler(req: BaseHTTPRequestHandler) -> None:
        nonlocal captured_target_headers
        captured_target_headers = {k.lower(): v for k, v in req.headers.items()}
        _send_bytes(req, 200, b"done", [("Content-Type", "text/plain")])

    target_srv = make_server(target_handler)

    def start_handler(req: BaseHTTPRequestHandler) -> None:
        _send_bytes(req, 302, b"", [("Location", f"{target_srv.base_url}/land")])

    start_srv = make_server(start_handler)
    transport = CurlCffiTransport()
    try:
        resp = await transport.fetch(
            f"{start_srv.base_url}/go",
            config=_make_config(),
            extra_headers={
                "Authorization": "Bearer top-secret",
                "Cookie": "sid=abc123",
                "X-Api-Key": "key-xyz",
                "X-Custom-Safe": "keep-me",
            },
            conditional_headers={"If-None-Match": '"etag-hop0"'},
        )
    finally:
        await transport.aclose()

    assert resp.status_code == 200
    assert "authorization" not in captured_target_headers
    assert "cookie" not in captured_target_headers
    assert "x-api-key" not in captured_target_headers
    assert "if-none-match" not in captured_target_headers
    assert captured_target_headers.get("x-custom-safe") == "keep-me"


async def test_concurrent_cookie_isolation_across_shared_pool(make_server) -> None:
    gate = threading.Event()

    def handler(req: BaseHTTPRequestHandler) -> None:
        if req.path == "/set-a":
            _send_bytes(
                req,
                302,
                b"",
                [
                    ("Set-Cookie", "session=secretA; Path=/"),
                    ("Location", "/echo?who=a"),
                ],
            )
            return
        if req.path == "/echo?who=a":
            # Signal request B to run after A has received Set-Cookie and redirected.
            cookie_val = req.headers.get("Cookie", "")
            gate.set()
            _send_bytes(req, 200, cookie_val.encode("utf-8"), [("Content-Type", "text/plain")])
            return
        if req.path == "/echo?who=b":
            gate.wait(timeout=2.0)
            cookie_val = req.headers.get("Cookie", "")
            _send_bytes(req, 200, cookie_val.encode("utf-8"), [("Content-Type", "text/plain")])
            return
        if req.path == "/echo?who=c":
            cookie_val = req.headers.get("Cookie", "")
            _send_bytes(req, 200, cookie_val.encode("utf-8"), [("Content-Type", "text/plain")])
            return
        _send_bytes(req, 404, b"missing")

    srv = make_server(handler)
    transport = CurlCffiTransport()
    cfg = _make_config()
    profile = resolve_profile("chrome")
    try:
        resp_a, resp_b = await asyncio.gather(
            transport.fetch(f"{srv.base_url}/set-a", config=cfg, profile=profile),
            transport.fetch(f"{srv.base_url}/echo?who=b", config=cfg, profile=profile),
        )
        resp_c = await transport.fetch(f"{srv.base_url}/echo?who=c", config=cfg, profile=profile)
    finally:
        await transport.aclose()

    assert "session=secretA" in resp_a.body.decode("utf-8")
    assert "secretA" not in resp_b.body.decode("utf-8")
    assert "secretA" not in resp_c.body.decode("utf-8")


async def test_early_binary_abort_content_type_magic_and_pdf_allowed(make_server) -> None:
    bytes_sent = 0
    chunk = b"X" * 65536

    def handler(req: BaseHTTPRequestHandler) -> None:
        nonlocal bytes_sent
        if req.path == "/video":
            req.send_response(200)
            req.send_header("Content-Type", "video/mp4")
            req.send_header("Content-Length", str(len(chunk) * 200))
            req.send_header("Connection", "close")
            req.end_headers()
            try:
                for _ in range(200):
                    req.wfile.write(chunk)
                    req.wfile.flush()
                    bytes_sent += len(chunk)
            except OSError:
                return
            return
        if req.path == "/png-as-text":
            _send_bytes(req, 200, b"\x89PNG\r\n\x1a\n" + b"\x00" * 1024, [("Content-Type", "text/plain")])
            return
        if req.path == "/pdf":
            _send_bytes(req, 200, b"%PDF-1.7\n" + b"a" * 2048, [("Content-Type", "application/pdf")])
            return
        _send_bytes(req, 404, b"missing")

    srv = make_server(handler)
    transport = CurlCffiTransport()
    try:
        with pytest.raises(BinaryContentAbortedError) as vid_exc:
            await transport.fetch(f"{srv.base_url}/video", config=_make_config())
        assert "video/mp4" in vid_exc.value.content_type
        assert bytes_sent < len(chunk) * 100

        with pytest.raises(BinaryContentAbortedError) as png_exc:
            await transport.fetch(f"{srv.base_url}/png-as-text", config=_make_config())
        assert "png" in png_exc.value.label

        pdf_resp = await transport.fetch(
            f"{srv.base_url}/pdf",
            config=_make_config(max_html_bytes=1024, max_pdf_bytes=8192, enable_pdf=True),
        )
        assert pdf_resp.status_code == 200
        assert pdf_resp.body.startswith(b"%PDF-1.7")
    finally:
        await transport.aclose()


async def test_oversized_body_abort_content_length_and_chunked(make_server) -> None:
    def handler(req: BaseHTTPRequestHandler) -> None:
        if req.path == "/cl-big":
            req.send_response(200)
            req.send_header("Content-Type", "text/html")
            req.send_header("Content-Length", "100000")
            req.send_header("Connection", "close")
            req.end_headers()
            try:
                req.wfile.write(b"a" * 100000)
            except OSError:
                return
            return
        if req.path == "/chunked-big":
            req.send_response(200)
            req.send_header("Content-Type", "text/html")
            req.send_header("Transfer-Encoding", "chunked")
            req.send_header("Connection", "close")
            req.end_headers()
            piece = b"b" * 1024
            try:
                for _ in range(20):
                    req.wfile.write(f"{len(piece):x}\r\n".encode("ascii") + piece + b"\r\n")
                    req.wfile.flush()
                req.wfile.write(b"0\r\n\r\n")
            except OSError:
                return
            return
        _send_bytes(req, 404, b"missing")

    srv = make_server(handler)
    transport = CurlCffiTransport()
    cfg = _make_config(max_html_bytes=2048)
    try:
        with pytest.raises(ResponseTooLargeError) as cl_exc:
            await transport.fetch(f"{srv.base_url}/cl-big", config=cfg)
        assert cl_exc.value.limit_bytes == 2048
        assert cl_exc.value.received_bytes == 100000

        with pytest.raises(ResponseTooLargeError) as ch_exc:
            await transport.fetch(f"{srv.base_url}/chunked-big", config=cfg)
        assert ch_exc.value.limit_bytes == 2048
        assert ch_exc.value.received_bytes > 2048
    finally:
        await transport.aclose()


async def test_304_not_modified_with_if_none_match(make_server) -> None:
    seen_inm: str | None = None

    def handler(req: BaseHTTPRequestHandler) -> None:
        nonlocal seen_inm
        seen_inm = req.headers.get("If-None-Match")
        if seen_inm == '"etag-1"':
            req.send_response(304)
            req.send_header("ETag", '"etag-1"')
            req.send_header("Connection", "close")
            req.end_headers()
            return
        _send_bytes(req, 200, b"fresh body", [("ETag", '"etag-1"')])

    srv = make_server(handler)
    transport = CurlCffiTransport()
    try:
        resp = await transport.fetch(
            f"{srv.base_url}/doc",
            config=_make_config(),
            conditional_headers={"If-None-Match": '"etag-1"'},
        )
    finally:
        await transport.aclose()

    assert seen_inm == '"etag-1"'
    assert resp.status_code == 304
    assert resp.not_modified is True
    assert resp.body == b""
    assert resp.etag == '"etag-1"'


class _RecordingCurlTransport:
    def __init__(self, outcomes: list[FetchResponse | BaseException]) -> None:
        self._outcomes = list(outcomes)
        self.calls: list[dict[str, Any]] = []

    async def fetch(self, url: str, **kwargs: Any) -> FetchResponse:
        self.calls.append({"url": url, **kwargs})
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    async def aclose(self) -> None:
        return None


def _resp(
    url: str,
    status: int,
    *,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    proxy_used: bool = False,
) -> FetchResponse:
    return FetchResponse(
        requested_url=url,
        final_url=url,
        status_code=status,
        headers=headers or {},
        body=body,
        proxy_used=proxy_used,
    )


async def test_adaptive_soft_block_escalates_and_hard_challenge_fails_fast() -> None:
    url = "https://example.com/article"
    soft_fake = _RecordingCurlTransport(
        [
            _resp(url, 403, headers={"server": "cloudflare"}, body=b"Access denied"),
            _resp(url, 200, body=b"<html>ok</html>"),
        ]
    )
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    adaptive = AdaptiveTlsTransport(curl_transport=soft_fake, sleep_fn=fake_sleep)  # type: ignore[arg-type]
    cfg = _make_config(
        allow_private_urls=False,
        profile="chrome",
        escalation_profiles=("firefox", "safari"),
        max_retries=2,
        retry_backoff_base_s=0.25,
    )
    resp = await adaptive.fetch(url, config=cfg)
    assert resp.status_code == 200
    assert resp.retry_count == 1
    assert len(soft_fake.calls) == 2
    assert soft_fake.calls[0]["profile"].family == "chrome"
    assert soft_fake.calls[1]["profile"].family == "firefox"
    assert soft_fake.calls[1]["referer"] == "https://example.com/"
    assert sleeps == [0.25]

    hard_fake = _RecordingCurlTransport(
        [
            _resp(
                url,
                403,
                headers={"server": "cloudflare", "cf-mitigated": "challenge"},
                body=b"<title>Just a moment...</title>",
            ),
            _resp(url, 200, body=b"should-never-run"),
        ]
    )
    adaptive_hard = AdaptiveTlsTransport(curl_transport=hard_fake, sleep_fn=fake_sleep)  # type: ignore[arg-type]
    cfg_fb = _make_config(
        allow_private_urls=False,
        proxy_mode="auto",
        fallback_proxy="http://fb.example:8080",
        max_retries=2,
    )
    hard_resp = await adaptive_hard.fetch(url, config=cfg_fb, env={})
    assert hard_resp.status_code == 403
    assert hard_resp.retry_count == 0
    assert len(hard_fake.calls) == 1
    assert hard_fake.calls[0]["proxy_url"] is None


async def test_adaptive_direct_first_fallback_proxy_rules() -> None:
    url = "https://example.com/page"

    async def noop_sleep(delay: float) -> None:
        return None

    # Eligible: direct first -> retry escalates -> final retry uses fallback_proxy.
    fake = _RecordingCurlTransport(
        [
            _resp(url, 403, headers={"server": "cloudflare"}, body=b"blocked"),
            _resp(url, 403, headers={"server": "cloudflare"}, body=b"still blocked"),
            _resp(url, 200, body=b"ok", proxy_used=True),
        ]
    )
    adaptive = AdaptiveTlsTransport(curl_transport=fake, sleep_fn=noop_sleep)  # type: ignore[arg-type]
    cfg = _make_config(
        allow_private_urls=False,
        proxy_mode="auto",
        fallback_proxy="http://fb.example:8080",
        max_retries=2,
    )
    resp = await adaptive.fetch(url, config=cfg, env={})
    assert resp.status_code == 200
    assert resp.retry_count == 2
    assert [c["proxy_url"] for c in fake.calls] == [None, None, "http://fb.example:8080"]

    # proxy_mode="direct" disables fallback_proxy.
    direct_fake = _RecordingCurlTransport(
        [
            _resp(url, 403, headers={"server": "cloudflare"}, body=b"blocked"),
            _resp(url, 403, headers={"server": "cloudflare"}, body=b"blocked"),
        ]
    )
    adaptive_direct = AdaptiveTlsTransport(curl_transport=direct_fake, sleep_fn=noop_sleep)  # type: ignore[arg-type]
    cfg_direct = _make_config(
        allow_private_urls=False,
        proxy_mode="direct",
        fallback_proxy="http://fb.example:8080",
        max_retries=1,
    )
    await adaptive_direct.fetch(url, config=cfg_direct, env={})
    assert all(c["proxy_url"] is None for c in direct_fake.calls)

    # rule.bypass_proxy=True disables fallback_proxy.
    bypass_fake = _RecordingCurlTransport(
        [
            _resp(url, 403, headers={"server": "cloudflare"}, body=b"blocked"),
            _resp(url, 403, headers={"server": "cloudflare"}, body=b"blocked"),
        ]
    )
    adaptive_bypass = AdaptiveTlsTransport(curl_transport=bypass_fake, sleep_fn=noop_sleep)  # type: ignore[arg-type]
    cfg_bypass = _make_config(
        allow_private_urls=False,
        proxy_mode="auto",
        fallback_proxy="http://fb.example:8080",
        domain_rules=(DomainRule(pattern="example.com", bypass_proxy=True),),
        max_retries=1,
    )
    await adaptive_bypass.fetch(url, config=cfg_bypass, env={})
    assert all(c["proxy_url"] is None for c in bypass_fake.calls)

    # Non-retryable exceptions never retry or touch fallback proxy.
    ssrf_fake = _RecordingCurlTransport([SSRFBlockedError("blocked")])
    adaptive_ssrf = AdaptiveTlsTransport(curl_transport=ssrf_fake, sleep_fn=noop_sleep)  # type: ignore[arg-type]
    with pytest.raises(SSRFBlockedError):
        await adaptive_ssrf.fetch(url, config=cfg, env={})
    assert len(ssrf_fake.calls) == 1


async def test_adaptive_429_retry_after_capped() -> None:
    url = "https://example.com/api"
    fake = _RecordingCurlTransport(
        [
            _resp(url, 429, headers={"retry-after": "120"}),
            _resp(url, 200, body=b"ok"),
        ]
    )
    sleeps: list[float] = []

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)

    adaptive = AdaptiveTlsTransport(curl_transport=fake, sleep_fn=fake_sleep)  # type: ignore[arg-type]
    cfg = _make_config(allow_private_urls=False, max_retries=1, max_retry_after_s=3.5)
    resp = await adaptive.fetch(url, config=cfg, env={})
    assert resp.status_code == 200
    assert resp.retry_count == 1
    assert sleeps == [3.5]


async def test_proxy_credential_redaction_in_transport_errors() -> None:
    secret_pass = "SuperSecretPass99"
    proxy_url = f"http://alice:{secret_pass}@proxy.example:8080"

    class _FailingSession:
        async def request(self, *args: Any, **kwargs: Any) -> Any:
            raise RuntimeError(f"failed via {proxy_url} (password={secret_pass})")

        async def close(self) -> None:
            return None

    pool = SessionPool(session_factory=lambda key: _FailingSession())
    transport = CurlCffiTransport(pool=pool)
    try:
        with pytest.raises(TransportError) as err_info:
            await transport.fetch(
                "http://example.com/test",
                config=_make_config(allow_private_urls=False),
                proxy_url=proxy_url,
            )
    finally:
        await transport.aclose()

    assert secret_pass not in str(err_info.value)
    assert "alice:" not in str(err_info.value)

    class _TimeoutSession:
        async def request(self, *args: Any, **kwargs: Any) -> Any:
            raise TimeoutError(f"timeout via {proxy_url} ({secret_pass})")

        async def close(self) -> None:
            return None

    tpool = SessionPool(session_factory=lambda key: _TimeoutSession())
    ttransport = CurlCffiTransport(pool=tpool)
    try:
        with pytest.raises(TransportTimeoutError) as t_info:
            await ttransport.fetch(
                "http://example.com/test",
                config=_make_config(allow_private_urls=False),
                proxy_url=proxy_url,
            )
    finally:
        await ttransport.aclose()

    assert secret_pass not in str(t_info.value)


async def test_cooperative_cancellation_aborts_immediately() -> None:
    transport = CurlCffiTransport()
    try:
        with pytest.raises(ExtractionCancelledError):
            await transport.fetch(
                "http://127.0.0.1:1/never",
                config=_make_config(),
                is_cancelled=lambda: True,
            )
    finally:
        await transport.aclose()


async def test_curl_impersonate_subprocess_security_and_oversize_kill(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    captured: dict[str, Any] = {}
    killed = False

    class _FakeStream:
        def __init__(self, chunks: list[bytes]) -> None:
            self._chunks = list(chunks)

        async def read(self, n: int = -1) -> bytes:
            if not self._chunks:
                return b""
            return self._chunks.pop(0)

    class _FakeProc:
        def __init__(self, chunks: list[bytes], stderr: bytes = b"", rc: int = 0) -> None:
            self.stdout = _FakeStream(chunks)
            self.stderr = _FakeStream([stderr] if stderr else [])
            self.returncode: int | None = None
            self._final_rc = rc

        def kill(self) -> None:
            nonlocal killed
            killed = True
            self.returncode = -9

        async def wait(self) -> int:
            if self.returncode is None:
                self.returncode = self._final_rc
            return self.returncode

    async def fake_exec(*argv: str, **kwargs: Any) -> _FakeProc:
        captured["argv"] = list(argv)
        captured["env"] = kwargs.get("env")
        cfg_idx = argv.index("--config") + 1
        hdr_idx = argv.index("--dump-header") + 1
        cfg_path = Path(argv[cfg_idx])
        hdr_path = Path(argv[hdr_idx])
        captured["cfg_exists_during_run"] = cfg_path.exists()
        captured["cfg_text"] = cfg_path.read_text(encoding="utf-8")
        if os.name != "nt":
            captured["cfg_mode"] = stat.S_IMODE(cfg_path.stat().st_mode)
        hdr_path.write_bytes(("HTTP/2 200 OK\r\nContent-Type: text/plain\r\n\r\n").encode("latin-1"))
        return _FakeProc([b"hello from curl-impersonate"])

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    fake_bin = tmp_path / "curl-impersonate"
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    if os.name != "nt":
        fake_bin.chmod(0o755)

    secret_pass = "VerySecretProxyPw"
    proxy_url = f"socks5h://bob:{secret_pass}@proxy.example:1080"
    adapter = CurlImpersonateTransport(binary_path=str(fake_bin))

    # 1. Proxied call: no secret in argv, 0o600 config file, no --noproxy, no --resolve.
    resp = await adapter.fetch(
        "https://example.com/data",
        config=_make_config(allow_private_urls=False),
        profile=resolve_profile("chrome"),
        proxy_url=proxy_url,
        extra_headers={"Authorization": "Bearer api-secret"},
        env={"HTTPS_PROXY": "http://127.0.0.1:51688", "SSL_CERT_FILE": "/opt/agy-region-fixer/ca/ca-bundle.pem"},
    )
    assert resp.status_code == 200
    assert resp.body == b"hello from curl-impersonate"
    assert resp.transport == "curl_impersonate"
    assert captured["argv"][1] == "-q"
    assert all(secret_pass not in arg for arg in captured["argv"])
    assert all("api-secret" not in arg for arg in captured["argv"])
    assert "--noproxy" in captured["argv"]
    assert captured["argv"][captured["argv"].index("--noproxy") + 1] == ""
    assert "--resolve" not in captured["argv"]
    assert secret_pass in captured["cfg_text"]
    assert "api-secret" in captured["cfg_text"]
    assert "HTTPS_PROXY" not in captured["env"]
    assert "SSL_CERT_FILE" not in captured["env"]
    if os.name != "nt":
        assert captured["cfg_mode"] == 0o600
    cfg_path_after = Path(captured["argv"][captured["argv"].index("--config") + 1])
    assert not cfg_path_after.exists()

    # 2. Direct call with resolver: passes --noproxy '*' and --resolve host:port:ip.
    async def public_resolver(host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    await adapter.fetch(
        "https://example.com/direct",
        config=_make_config(allow_private_urls=False),
        profile=resolve_profile("firefox"),
        resolver=public_resolver,
        env={},
    )
    assert "--noproxy" in captured["argv"]
    assert captured["argv"][captured["argv"].index("--noproxy") + 1] == "*"
    assert "--resolve" in captured["argv"]
    assert captured["argv"][captured["argv"].index("--resolve") + 1] == "example.com:443:93.184.216.34"

    # 3. Oversized streaming response kills subprocess immediately.
    async def fake_oversize_exec(*argv: str, **kwargs: Any) -> _FakeProc:
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        hdr_path.write_bytes(("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n").encode("latin-1"))
        return _FakeProc([b"A" * 2048, b"B" * 2048])

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_oversize_exec)
    killed = False
    with pytest.raises(ResponseTooLargeError):
        await adapter.fetch(
            "https://example.com/big",
            config=_make_config(allow_private_urls=False, max_html_bytes=1024),
            resolver=public_resolver,
            env={},
        )
    assert killed is True


def test_session_pool_aclose_refcount_and_cross_loop_reuse() -> None:
    created: list[dict[str, Any]] = []

    class _MockSession:
        def __init__(self, key: Any, loop: asyncio.AbstractEventLoop) -> None:
            self.key = key
            self.loop = loop
            self.closed = False
            created.append({"key": key, "loop": loop, "session": self})

        async def close(self) -> None:
            self.closed = True

    def factory(key: Any) -> _MockSession:
        return _MockSession(key, asyncio.get_running_loop())

    now = [0.0]
    pool = SessionPool(max_sessions=1, idle_ttl_s=10.0, session_factory=factory, clock=lambda: now[0])
    key_a = ("chrome154", None, True, False, "")
    key_b = ("firefox160", None, True, False, "")

    async def run_one() -> dict[str, Any]:
        # Active borrowed session must NOT be closed even when another key exceeds max_sessions.
        async with pool.borrow(key_a) as sa:
            async with pool.borrow(key_b) as sb:
                assert sa is not sb
                assert sa.closed is False
                assert sb.closed is False
            # Once key_b returns, max_sessions=1 evicts one idle session or key_a stays open.
            assert sa.closed is False
        await pool.aclose()
        return {"sa_closed": sa.closed, "sb_closed": sb.closed}

    r1 = asyncio.run(run_one())
    r2 = asyncio.run(run_one())
    assert r1 == {"sa_closed": True, "sb_closed": True}
    assert r2 == {"sa_closed": True, "sb_closed": True}
    assert len(created) == 4
    assert created[0]["loop"] is not created[2]["loop"]
    assert all(entry["session"].closed for entry in created)


async def test_session_pool_expired_idle_same_key_and_cancel_during_eviction() -> None:
    # M6: expired idle session is NOT reused on the same key and IS closed.
    now = [0.0]
    sessions: list[Any] = []

    class _SimpleSession:
        def __init__(self) -> None:
            self.closed = False
            sessions.append(self)

        async def close(self) -> None:
            self.closed = True

    pool_ttl = SessionPool(
        max_sessions=4,
        idle_ttl_s=1.0,
        session_factory=lambda key: _SimpleSession(),
        clock=lambda: now[0],
    )
    key_a = ("chrome154", None, True, False, "")
    async with pool_ttl.borrow(key_a) as first:
        pass
    assert first.closed is False
    now[0] = 10.0
    async with pool_ttl.borrow(key_a) as second:
        assert second is not first
        assert first.closed is True
    await pool_ttl.aclose()
    assert second.closed is True

    # H3: cancelling borrow during eviction close() still closes both sessions and decrements active_borrows.
    created_h3: list[Any] = []
    borrow_task_ref: list[asyncio.Task[None]] = []

    class _CancelOnCloseSession:
        def __init__(self, should_cancel: bool) -> None:
            self.should_cancel = should_cancel
            self.closed = False
            created_h3.append(self)

        async def close(self) -> None:
            if self.should_cancel and borrow_task_ref:
                borrow_task_ref[0].cancel()
                await asyncio.sleep(0)
            self.closed = True

    key_b = ("firefox160", None, True, False, "")
    now_h3 = [0.0]
    pool_h3 = SessionPool(
        max_sessions=4,
        idle_ttl_s=1.0,
        session_factory=lambda key: _CancelOnCloseSession(should_cancel=(len(created_h3) == 0)),
        clock=lambda: now_h3[0],
    )
    async with pool_h3.borrow(key_a):
        pass
    s1 = created_h3[0]
    now_h3[0] = 10.0

    async def borrow_new() -> None:
        async with pool_h3.borrow(key_b):
            pytest.fail("borrow_new should have been cancelled while closing evicted session")

    task = asyncio.create_task(borrow_new())
    borrow_task_ref.append(task)
    with pytest.raises(asyncio.CancelledError):
        await task
    s2 = created_h3[1]
    assert s1.closed is True
    state = pool_h3._loops[asyncio.get_running_loop()]
    assert state.sessions[key_b].active_borrows == 0
    await pool_h3.aclose()
    assert s2.closed is True


@pytest.mark.parametrize("timeout_s", [None, 1.0])
async def test_session_pool_respects_retired_active_borrow(timeout_s: float | None) -> None:
    closed = False

    class _MockSession:
        async def close(self) -> None:
            nonlocal closed
            closed = True

    pool = SessionPool(session_factory=lambda key: _MockSession())
    key = ("chrome154", None, True, False, "")
    async with pool.borrow(key, timeout_s=timeout_s):
        await pool.aclose()
        assert closed is False
    assert closed is True
    await pool.aclose()
    assert closed is True


async def test_session_pool_aclose_cancel_does_not_skip_queued_background_close() -> None:
    close_count = 0
    closed = False
    close_started_before_cancel: bool | None = None

    class _BgSession:
        async def close(self) -> None:
            nonlocal close_count, closed
            close_count += 1
            await asyncio.sleep(0)
            closed = True

    pool = SessionPool(
        max_sessions=4,
        idle_ttl_s=0.0,
        session_factory=lambda key: _BgSession(),
    )
    key = ("chrome154", None, True, False, "")
    loop = asyncio.get_running_loop()

    # Queue order: [aclose_task._step, _cancel_aclose, bg_close_task._step].
    # Thus aclose() enters shield(bg_close_task) and is cancelled BEFORE bg_close_task starts.
    async with pool.borrow(key, timeout_s=1.0):
        aclose_task = asyncio.create_task(pool.aclose())

        def _cancel_aclose() -> None:
            nonlocal close_started_before_cancel
            close_started_before_cancel = close_count > 0
            aclose_task.cancel()

        loop.call_soon(_cancel_aclose)

    with pytest.raises(asyncio.CancelledError):
        await aclose_task
    assert close_started_before_cancel is False
    assert close_count == 1
    assert closed is True
    assert loop not in pool._closing_tasks


async def test_resolve_pinning_direct_vs_proxied_and_agy_ca_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_keys: list[tuple[Any, ...]] = []

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("Content-Type", "text/plain")]

    class _FakeResp:
        status_code = 200
        reason = "OK"
        headers = _FakeHeaders()
        http_version = 2

        async def aiter_content(self):
            yield b"ok"

        async def aclose(self) -> None:
            return None

    class _FakeSession:
        async def request(self, *args: Any, **kwargs: Any) -> _FakeResp:
            assert kwargs["allow_redirects"] is False
            assert kwargs["discard_cookies"] is True
            return _FakeResp()

        async def close(self) -> None:
            return None

    def factory(key: Any) -> _FakeSession:
        seen_keys.append(key)
        return _FakeSession()

    async def public_resolver(host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "/opt/agy-region-fixer/ca/ca-bundle.pem")
    monkeypatch.setenv("CURL_CA_BUNDLE", "/opt/agy-region-fixer/ca/ca-bundle.pem")
    pool = SessionPool(session_factory=factory)
    transport = CurlCffiTransport(pool=pool)
    try:
        # Direct mode: pins resolved IP in PoolKey and never passes agy CA bundle.
        await transport.fetch(
            "https://example.com/a",
            config=_make_config(allow_private_urls=False),
            resolver=public_resolver,
            env=dict(os.environ),
        )
        # Proxied mode (socks5h): does NOT pin local DNS.
        await transport.fetch(
            "https://example.com/b",
            config=_make_config(allow_private_urls=False),
            proxy_url="socks5h://proxy.example:1080",
            resolver=public_resolver,
            env=dict(os.environ),
        )
    finally:
        await transport.aclose()

    assert seen_keys[0][4] == "example.com:443:93.184.216.34"
    assert seen_keys[1][4] == ""
    assert "agy-region-fixer" not in str(seen_keys[0][2])
    assert "agy-region-fixer" not in str(seen_keys[1][2])
    assert seen_keys[0][2] is not True
    assert isinstance(seen_keys[0][2], str) and os.path.isfile(seen_keys[0][2])


async def test_adaptive_404_fails_fast_and_transient_error_uses_fallback() -> None:
    url = "https://example.com/resource"

    async def noop_sleep(delay: float) -> None:
        return None

    fake_404 = _RecordingCurlTransport([_resp(url, 404, body=b"not found")])
    adaptive_404 = AdaptiveTlsTransport(curl_transport=fake_404, sleep_fn=noop_sleep)  # type: ignore[arg-type]
    cfg = _make_config(
        allow_private_urls=False,
        proxy_mode="auto",
        fallback_proxy="http://fb.example:8080",
        max_retries=2,
    )
    resp_404 = await adaptive_404.fetch(url, config=cfg, env={})
    assert resp_404.status_code == 404
    assert resp_404.retry_count == 0
    assert len(fake_404.calls) == 1

    fake_err = _RecordingCurlTransport(
        [
            TransportTimeoutError("timed out"),
            _resp(url, 200, body=b"recovered", proxy_used=True),
        ]
    )
    adaptive_err = AdaptiveTlsTransport(curl_transport=fake_err, sleep_fn=noop_sleep)  # type: ignore[arg-type]
    cfg_1 = _make_config(
        allow_private_urls=False,
        proxy_mode="auto",
        fallback_proxy="http://fb.example:8080",
        max_retries=1,
    )
    resp_ok = await adaptive_err.fetch(url, config=cfg_1, env={})
    assert resp_ok.status_code == 200
    assert resp_ok.retry_count == 1
    assert [c["proxy_url"] for c in fake_err.calls] == [None, "http://fb.example:8080"]

    for fatal_exc in (
        BinaryContentAbortedError("video/mp4", "video (video/mp4)"),
        ResponseTooLargeError(1024, 2048),
        TooManyRedirectsError(2, ()),
        ExtractionCancelledError("cancelled"),
    ):
        fake_fatal = _RecordingCurlTransport([fatal_exc])
        adaptive_fatal = AdaptiveTlsTransport(curl_transport=fake_fatal, sleep_fn=noop_sleep)  # type: ignore[arg-type]
        with pytest.raises(type(fatal_exc)):
            await adaptive_fatal.fetch(url, config=cfg, env={})
        assert len(fake_fatal.calls) == 1


async def test_curl_impersonate_manual_redirect_and_binary_abort(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    calls: list[list[str]] = []
    killed = False

    class _FakeStream:
        def __init__(self, chunks: list[bytes]) -> None:
            self._chunks = list(chunks)

        async def read(self, n: int = -1) -> bytes:
            return self._chunks.pop(0) if self._chunks else b""

    class _FakeProc:
        def __init__(self, chunks: list[bytes]) -> None:
            self.stdout = _FakeStream(chunks)
            self.stderr = _FakeStream([])
            self.returncode: int | None = None

        def kill(self) -> None:
            nonlocal killed
            killed = True
            self.returncode = -9

        async def wait(self) -> int:
            if self.returncode is None:
                self.returncode = 0
            return self.returncode

    async def fake_exec(*argv: str, **kwargs: Any) -> _FakeProc:
        calls.append(list(argv))
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        target_url = argv[-1]
        if target_url.endswith("/hop1"):
            hdr_path.write_bytes(("HTTP/1.1 302 Found\r\nLocation: https://other.example/bin\r\n\r\n").encode("latin-1"))
            return _FakeProc([])
        hdr_path.write_bytes(("HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\n\r\n").encode("latin-1"))
        return _FakeProc([b"\x00" * 1024])

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    fake_bin = tmp_path / "curl-impersonate"
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    if os.name != "nt":
        fake_bin.chmod(0o755)

    async def public_resolver(host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    adapter = CurlImpersonateTransport(binary_path=str(fake_bin))
    with pytest.raises(BinaryContentAbortedError):
        await adapter.fetch(
            "https://example.com/hop1",
            config=_make_config(allow_private_urls=False),
            resolver=public_resolver,
            env={},
        )
    assert len(calls) == 2
    assert all("-L" not in argv and "--location" not in argv for argv in calls)
    assert killed is True


async def test_proxied_ssrf_userinfo_special_chars_omitted() -> None:
    secret = "p(a)s<s>w'o;rd"
    bad_url = f"https://user:{secret}@example.com/private"
    cfg = _make_config(allow_private_urls=False)
    curl_transport = CurlCffiTransport()
    impersonate_transport = CurlImpersonateTransport(binary_path="/bin/true")
    adaptive = AdaptiveTlsTransport(curl_transport=curl_transport)
    try:
        for coro in (
            curl_transport.fetch(bad_url, config=cfg, proxy_url="socks5h://proxy.example:1080"),
            impersonate_transport.fetch(bad_url, config=cfg, proxy_url="socks5h://proxy.example:1080", env={}),
            adaptive.fetch(bad_url, config=cfg, env={}),
        ):
            with pytest.raises(SSRFBlockedError) as exc_info:
                await coro
            msg = str(exc_info.value)
            assert secret not in msg
            assert "user:" not in msg
            assert "example.com" not in msg
    finally:
        await curl_transport.aclose()


async def test_cross_origin_referer_stripped_to_origin_and_dropped_on_downgrade(make_server) -> None:
    captured_referer: str | None = None

    def target_handler(req: BaseHTTPRequestHandler) -> None:
        nonlocal captured_referer
        captured_referer = req.headers.get("Referer")
        _send_bytes(req, 200, b"ok", [("Content-Type", "text/plain")])

    target_srv = make_server(target_handler)

    def start_handler(req: BaseHTTPRequestHandler) -> None:
        _send_bytes(req, 302, b"", [("Location", f"{target_srv.base_url}/land")])

    start_srv = make_server(start_handler)
    transport = CurlCffiTransport()
    try:
        await transport.fetch(
            f"{start_srv.base_url}/go",
            config=_make_config(),
            referer=f"{start_srv.base_url}/secret/path?token=supersecret",
        )
        assert captured_referer == f"{start_srv.base_url}/"

        captured_referer = "sentinel"
        await transport.fetch(
            f"{start_srv.base_url}/go",
            config=_make_config(),
            referer="https://origin.example/secret?token=supersecret",
        )
        assert captured_referer is None
    finally:
        await transport.aclose()


async def test_curl_impersonate_strips_all_proxy_env_and_drains_bounded_stderr(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    captured_env: dict[str, str] = {}
    captured_argv: list[str] = []

    class _FakeStream:
        def __init__(self, chunks: list[bytes]) -> None:
            self._chunks = list(chunks)

        async def read(self, n: int = -1) -> bytes:
            return self._chunks.pop(0) if self._chunks else b""

    class _HangingStderr:
        async def read(self, n: int = -1) -> bytes:
            await asyncio.sleep(5.0)
            return b""

    class _FakeProc:
        def __init__(self, stdout_chunks: list[bytes], stderr_stream: Any, rc: int = 0) -> None:
            self.stdout = _FakeStream(stdout_chunks)
            self.stderr = stderr_stream
            self.returncode: int | None = None
            self._rc = rc

        def kill(self) -> None:
            self.returncode = -9

        async def wait(self) -> int:
            if self.returncode is None:
                self.returncode = self._rc
            return self.returncode

    async def fake_exec_ok(*argv: str, **kwargs: Any) -> _FakeProc:
        captured_argv[:] = list(argv)
        captured_env.clear()
        captured_env.update(kwargs["env"])
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        hdr_path.write_bytes(
            b"HTTP/1.1 200 Connection established\r\n\r\n"
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
        )
        return _FakeProc([b"ok"], _FakeStream([b"E" * 100_000]))

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec_ok)
    fake_bin = tmp_path / "curl-impersonate"
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    if os.name != "nt":
        fake_bin.chmod(0o755)

    adapter = CurlImpersonateTransport(binary_path=str(fake_bin))
    resp = await adapter.fetch(
        "https://example.com/ok",
        config=_make_config(allow_private_urls=False),
        proxy_url="http://explicit.proxy:8080",
        env={
            "HTTP_PROXY": "http://ambient:8080",
            "http_proxy": "http://ambient:8080",
            "HTTPS_PROXY": "http://ambient:8080",
            "https_proxy": "http://ambient:8080",
            "ALL_PROXY": "http://ambient:8080",
            "all_proxy": "http://ambient:8080",
            "NO_PROXY": "*",
            "no_proxy": "example.com",
            "PATH": "/usr/bin",
        },
    )
    assert resp.status_code == 200
    assert captured_argv[captured_argv.index("--noproxy") + 1] == ""
    for var in (
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ):
        assert var not in captured_env
    assert captured_env["PATH"] == "/usr/bin"

    # Hanging stderr drain wraps TimeoutError into TransportTimeoutError.
    async def fake_exec_hang(*argv: str, **kwargs: Any) -> _FakeProc:
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        hdr_path.write_bytes(("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n").encode("latin-1"))
        return _FakeProc([b"ok"], _HangingStderr())

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec_hang)
    with pytest.raises(TransportTimeoutError):
        await adapter.fetch(
            "https://example.com/hang",
            config=_make_config(allow_private_urls=False, total_timeout_s=0.15, read_timeout_s=0.15),
            proxy_url="http://explicit.proxy:8080",
            env={},
        )


@pytest.mark.parametrize(
    ("case_name", "content_type", "send_content_length", "body", "expected_exc"),
    [
        ("pdf_ct_with_cl", "application/pdf", True, b"%PDF-1.7\n" + b"a" * 2048, None),
        ("octet_stream_chunked_pdf", "application/octet-stream", False, b"%PDF-1.7\n" + b"a" * 2048, None),
        ("text_plain_with_cl_pdf", "text/plain", True, b"%PDF-1.7\n" + b"a" * 2048, None),
        ("text_plain_chunked_pdf", "text/plain", False, b"%PDF-1.7\n" + b"a" * 2048, None),
        ("octet_stream_non_pdf", "application/octet-stream", False, b"\x01\x02\x03\x04non-pdf" * 10, BinaryContentAbortedError),
        ("text_plain_with_cl_non_pdf", "text/plain", True, b"plain non-pdf " + b"x" * 2043, ResponseTooLargeError),
    ],
)
async def test_pdf_and_non_pdf_header_deferral_curl_cffi(
    make_server,
    case_name: str,
    content_type: str,
    send_content_length: bool,
    body: bytes,
    expected_exc: type[BaseException] | None,
) -> None:
    def handler(req: BaseHTTPRequestHandler) -> None:
        req.send_response(200)
        req.send_header("Content-Type", content_type)
        if send_content_length:
            req.send_header("Content-Length", str(len(body)))
        else:
            req.send_header("Transfer-Encoding", "chunked")
        req.send_header("Connection", "close")
        req.end_headers()
        try:
            if send_content_length:
                req.wfile.write(body)
            else:
                req.wfile.write(f"{len(body):x}\r\n".encode("ascii") + body + b"\r\n0\r\n\r\n")
            req.wfile.flush()
        except OSError:
            return

    srv = make_server(handler)
    cfg = _make_config(max_html_bytes=1024, max_pdf_bytes=8192, enable_pdf=True)
    transport = CurlCffiTransport()
    try:
        if expected_exc is None:
            resp = await transport.fetch(f"{srv.base_url}/{case_name}", config=cfg)
            assert resp.status_code == 200
            assert resp.body == body
            assert len(resp.body) == 2057
        else:
            with pytest.raises(expected_exc):
                await transport.fetch(f"{srv.base_url}/{case_name}", config=cfg)
    finally:
        await transport.aclose()


@pytest.mark.parametrize(
    ("case_name", "content_type", "send_content_length", "body", "expected_exc"),
    [
        ("pdf_ct_with_cl", "application/pdf", True, b"%PDF-1.7\n" + b"a" * 2048, None),
        ("octet_stream_chunked_pdf", "application/octet-stream", False, b"%PDF-1.7\n" + b"a" * 2048, None),
        ("text_plain_with_cl_pdf", "text/plain", True, b"%PDF-1.7\n" + b"a" * 2048, None),
        ("text_plain_chunked_pdf", "text/plain", False, b"%PDF-1.7\n" + b"a" * 2048, None),
        ("octet_stream_non_pdf", "application/octet-stream", False, b"\x01\x02\x03\x04non-pdf" * 10, BinaryContentAbortedError),
        ("text_plain_with_cl_non_pdf", "text/plain", True, b"plain non-pdf " + b"x" * 2043, ResponseTooLargeError),
    ],
)
async def test_pdf_and_non_pdf_header_deferral_curl_impersonate(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    case_name: str,
    content_type: str,
    send_content_length: bool,
    body: bytes,
    expected_exc: type[BaseException] | None,
) -> None:
    class _FakeStream:
        def __init__(self, chunks: list[bytes]) -> None:
            self._chunks = list(chunks)

        async def read(self, n: int = -1) -> bytes:
            return self._chunks.pop(0) if self._chunks else b""

    class _FakeProc:
        def __init__(self, data: bytes) -> None:
            self.stdout = _FakeStream([data])
            self.stderr = _FakeStream([])
            self.returncode: int | None = None

        def kill(self) -> None:
            self.returncode = -9

        async def wait(self) -> int:
            if self.returncode is None:
                self.returncode = 0
            return self.returncode

    async def fake_exec(*argv: str, **kwargs: Any) -> _FakeProc:
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        hdr_lines = ["HTTP/1.1 200 OK", f"Content-Type: {content_type}"]
        if send_content_length:
            hdr_lines.append(f"Content-Length: {len(body)}")
        hdr_path.write_bytes(("\r\n".join(hdr_lines) + "\r\n\r\n").encode("latin-1"))
        return _FakeProc(body)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    fake_bin = tmp_path / "curl-impersonate"
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    if os.name != "nt":
        fake_bin.chmod(0o755)

    cfg = _make_config(max_html_bytes=1024, max_pdf_bytes=8192, enable_pdf=True)
    adapter = CurlImpersonateTransport(binary_path=str(fake_bin))
    if expected_exc is None:
        resp = await adapter.fetch(f"http://127.0.0.1:80/{case_name}", config=cfg, env={})
        assert resp.status_code == 200
        assert resp.body == body
        assert len(resp.body) == 2057
    else:
        with pytest.raises(expected_exc):
            await adapter.fetch(f"http://127.0.0.1:80/{case_name}", config=cfg, env={})


async def test_referer_extra_headers_sanitized_curl_cffi_and_impersonate(
    make_server,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    captured_referer: str | None = None

    def target_handler(req: BaseHTTPRequestHandler) -> None:
        nonlocal captured_referer
        captured_referer = req.headers.get("Referer")
        _send_bytes(req, 200, b"ok", [("Content-Type", "text/plain")])

    target_srv = make_server(target_handler)

    def start_handler(req: BaseHTTPRequestHandler) -> None:
        _send_bytes(req, 302, b"", [("Location", f"{target_srv.base_url}/land")])

    start_srv = make_server(start_handler)

    # 1. CurlCffiTransport: extra_headers Referer (both HTTP->HTTP origin strip and HTTPS->HTTP drop).
    curl_transport = CurlCffiTransport()
    try:
        await curl_transport.fetch(
            f"{start_srv.base_url}/go",
            config=_make_config(),
            referer="https://ignored-arg.example/a?x=1",
            extra_headers={"Referer": f"{start_srv.base_url}/secret/page?token=abc"},
        )
        assert captured_referer == f"{start_srv.base_url}/"

        captured_referer = "sentinel"
        await curl_transport.fetch(
            f"{start_srv.base_url}/go",
            config=_make_config(),
            extra_headers={"Referer": "https://origin.example/secret?token=abc"},
        )
        assert captured_referer is None

        # Userinfo in Referer must be stripped on cross-origin redirect (no user/secret/path).
        captured_referer = "sentinel"
        await curl_transport.fetch(
            f"{start_srv.base_url}/go",
            config=_make_config(),
            extra_headers={"Referer": "http://test:secret@source.example:8443/priv?q=1"},
        )
        assert captured_referer == "http://source.example:8443/"
    finally:
        await curl_transport.aclose()

    # 2. CurlImpersonateTransport: verify cfg Referer on hop 2 for both referer= and extra_headers.
    hop2_cfgs: list[str] = []

    class _FakeStream:
        def __init__(self, chunks: list[bytes]) -> None:
            self._chunks = list(chunks)

        async def read(self, n: int = -1) -> bytes:
            return self._chunks.pop(0) if self._chunks else b""

    class _FakeProc:
        def __init__(self, chunks: list[bytes]) -> None:
            self.stdout = _FakeStream(chunks)
            self.stderr = _FakeStream([])
            self.returncode: int | None = None

        def kill(self) -> None:
            self.returncode = -9

        async def wait(self) -> int:
            if self.returncode is None:
                self.returncode = 0
            return self.returncode

    async def fake_exec(*argv: str, **kwargs: Any) -> _FakeProc:
        assert argv[1] == "-q"
        cfg_text = Path(argv[argv.index("--config") + 1]).read_text(encoding="utf-8")
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        target_url = argv[-1]
        if target_url.endswith("/go"):
            hdr_path.write_bytes((f"HTTP/1.1 302 Found\r\nLocation: {target_srv.base_url}/land\r\n\r\n").encode("latin-1"))
            return _FakeProc([])
        hop2_cfgs.append(cfg_text)
        hdr_path.write_bytes(("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n").encode("latin-1"))
        return _FakeProc([b"ok"])

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    fake_bin = tmp_path / "curl-impersonate"
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    if os.name != "nt":
        fake_bin.chmod(0o755)
    adapter = CurlImpersonateTransport(binary_path=str(fake_bin))

    await adapter.fetch(
        f"{start_srv.base_url}/go",
        config=_make_config(),
        referer=f"{start_srv.base_url}/arg-secret?tok=1",
        env={},
    )
    assert f'header = "Referer: {start_srv.base_url}/"' in hop2_cfgs[-1]
    assert "tok=1" not in hop2_cfgs[-1]

    await adapter.fetch(
        f"{start_srv.base_url}/go",
        config=_make_config(),
        extra_headers={"Referer": f"{start_srv.base_url}/hdr-secret?tok=2"},
        env={},
    )
    assert f'header = "Referer: {start_srv.base_url}/"' in hop2_cfgs[-1]
    assert "tok=2" not in hop2_cfgs[-1]

    await adapter.fetch(
        f"{start_srv.base_url}/go",
        config=_make_config(),
        extra_headers={"Referer": "https://origin.example/hdr-secret?tok=3"},
        env={},
    )
    assert "Referer:" not in hop2_cfgs[-1]

    await adapter.fetch(
        f"{start_srv.base_url}/go",
        config=_make_config(),
        extra_headers={"Referer": "http://test:secret@source.example:8443/priv?q=1"},
        env={},
    )
    assert 'header = "Referer: http://source.example:8443/"' in hop2_cfgs[-1]
    assert "test" not in hop2_cfgs[-1]
    assert "secret" not in hop2_cfgs[-1]
    assert "/priv" not in hop2_cfgs[-1]


async def test_terminate_process_full_stdout_pipe_does_not_hang() -> None:
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "import sys; sys.stdout.buffer.write(b'X' * (1024 * 1024)); sys.stdout.buffer.flush()",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    assert proc.stdout is not None
    first = await proc.stdout.read(16)
    assert len(first) == 16
    start = time.monotonic()
    await _terminate_process(proc, drain_timeout_s=1.0, wait_timeout_s=2.0)
    elapsed = time.monotonic() - start
    assert elapsed < 3.0
    assert proc.returncode is not None


async def test_session_pool_double_cancel_and_factory_error_cleanup() -> None:
    # 1. Double cancellation while closing [first, second] still closes all three sessions.
    borrow_task_ref: list[asyncio.Task[None]] = []
    created: list[Any] = []

    class _DoubleCancelSession:
        def __init__(self, idx: int) -> None:
            self.idx = idx
            self.closed = False
            created.append(self)

        async def close(self) -> None:
            if self.idx == 0 and borrow_task_ref:
                borrow_task_ref[0].cancel()
                await asyncio.sleep(0)
                borrow_task_ref[0].cancel()
                await asyncio.sleep(0)
            self.closed = True

    now = [0.0]
    pool = SessionPool(
        max_sessions=4,
        idle_ttl_s=1.0,
        session_factory=lambda key: _DoubleCancelSession(len(created)),
        clock=lambda: now[0],
    )
    key_a = ("chrome154", None, True, False, "")
    key_b = ("firefox160", None, True, False, "")
    key_c = ("safari270", None, True, False, "")
    async with pool.borrow(key_a):
        pass
    async with pool.borrow(key_b):
        pass
    now[0] = 10.0

    async def borrow_c() -> None:
        async with pool.borrow(key_c):
            pytest.fail("borrow_c should have been cancelled during close")

    task = asyncio.create_task(borrow_c())
    borrow_task_ref.append(task)
    with pytest.raises(asyncio.CancelledError):
        await task
    assert created[0].closed is True
    assert created[1].closed is True
    await pool.aclose()
    assert created[2].closed is True

    # 2. session_factory failure after expiring same-key idle session still closes expired session.
    expired_sessions: list[Any] = []

    class _SimpleSession:
        def __init__(self) -> None:
            self.closed = False
            expired_sessions.append(self)

        async def close(self) -> None:
            self.closed = True

    calls = 0

    def flaky_factory(key: Any) -> _SimpleSession:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError("boom creating session")
        return _SimpleSession()

    now_f = [0.0]
    pool_f = SessionPool(
        max_sessions=4,
        idle_ttl_s=1.0,
        session_factory=flaky_factory,
        clock=lambda: now_f[0],
    )
    async with pool_f.borrow(key_a):
        pass
    assert expired_sessions[0].closed is False
    now_f[0] = 10.0
    with pytest.raises(RuntimeError, match="boom creating session"):
        async with pool_f.borrow(key_a):
            pass
    assert expired_sessions[0].closed is True
    await pool_f.aclose()


async def test_adaptive_single_end_to_end_deadline_and_retry_after_budget() -> None:
    url = "https://example.com/slow"
    now = [0.0]
    seen_timeouts: list[float] = []
    sleeps: list[float] = []

    class _ShrinkingFake:
        def __init__(self, outcomes: list[tuple[float, FetchResponse]]) -> None:
            self._outcomes = list(outcomes)

        async def fetch(self, target_url: str, **kwargs: Any) -> FetchResponse:
            seen_timeouts.append(kwargs["timeout_s"])
            elapsed, resp = self._outcomes.pop(0)
            now[0] += elapsed
            return resp

        async def aclose(self) -> None:
            return None

    async def fake_sleep(delay: float) -> None:
        sleeps.append(delay)
        now[0] += delay

    # Attempt 0 takes 0.04s -> attempt 1 sees remaining 0.06s (NOT 0.10s).
    fake = _ShrinkingFake(
        [
            (0.04, _resp(url, 403, headers={"server": "cloudflare"}, body=b"blocked")),
            (0.02, _resp(url, 200, body=b"ok")),
        ]
    )
    adaptive = AdaptiveTlsTransport(curl_transport=fake, sleep_fn=fake_sleep, clock=lambda: now[0])  # type: ignore[arg-type]
    cfg = _make_config(
        allow_private_urls=False,
        total_timeout_s=0.1,
        max_retries=2,
        retry_backoff_base_s=0.01,
    )
    resp = await adaptive.fetch(url, config=cfg, env={})
    assert resp.status_code == 200
    assert seen_timeouts == [pytest.approx(0.1), pytest.approx(0.05)]
    assert sleeps == [0.01]

    # Retry-After (1.0s) exceeding remaining budget (0.1s) returns immediately without sleeping 1.0s.
    now[0] = 0.0
    seen_timeouts.clear()
    sleeps.clear()
    fake_429 = _ShrinkingFake([(0.0, _resp(url, 429, headers={"retry-after": "1"}))])
    adaptive_429 = AdaptiveTlsTransport(
        curl_transport=fake_429,  # type: ignore[arg-type]
        sleep_fn=fake_sleep,
        clock=lambda: now[0],
    )
    cfg_429 = _make_config(
        allow_private_urls=False,
        total_timeout_s=0.1,
        max_retries=1,
        max_retry_after_s=15.0,
    )
    resp_429 = await adaptive_429.fetch(url, config=cfg_429, env={})
    assert resp_429.status_code == 429
    assert resp_429.retry_count == 0
    assert sleeps == []
    assert len(seen_timeouts) == 1


async def test_borrow_eviction_close_respects_total_timeout_and_closes_in_aclose(
    make_server,
) -> None:
    def handler(req: BaseHTTPRequestHandler) -> None:
        _send_bytes(req, 200, b"ok", [("Content-Type", "text/plain")])

    srv = make_server(handler)
    from curl_cffi.requests import AsyncSession

    created: list[Any] = []
    now = [0.0]

    class _SlowCloseSession:
        def __init__(self, idx: int) -> None:
            self.idx = idx
            self.closed = False
            self._inner = AsyncSession(trust_env=False, discard_cookies=True)
            created.append(self)

        async def request(self, *args: Any, **kwargs: Any) -> Any:
            return await self._inner.request(*args, **kwargs)

        async def close(self) -> None:
            if self.idx == 0:
                await asyncio.sleep(0.25)
            await self._inner.close()
            self.closed = True

    pool = SessionPool(
        max_sessions=4,
        idle_ttl_s=1.0,
        session_factory=lambda key: _SlowCloseSession(len(created)),
        clock=lambda: now[0],
    )
    transport = CurlCffiTransport(pool=pool)
    try:
        resp = await transport.fetch(f"{srv.base_url}/first", config=_make_config(total_timeout_s=5.0))
        assert resp.status_code == 200
        assert created[0].closed is False

        # Expire session 0 so the next borrow triggers its slow (0.25s) close under a 0.10s total timeout.
        now[0] = 10.0
        start = time.monotonic()
        with pytest.raises(TransportTimeoutError):
            await transport.fetch(f"{srv.base_url}/second", config=_make_config(total_timeout_s=0.10))
        elapsed = time.monotonic() - start
        assert elapsed < 0.20
    finally:
        await transport.aclose()

    assert all(session.closed for session in created)


@pytest.mark.parametrize(
    "target_suffix",
    [
        "SessionPool._run_aclose",
        "SessionPool._close_entry_once.<locals>._invoke_close",
        "_await_cleanup_uninterrupted.<locals>._run",
    ],
)
async def test_transport_cleanup_rejecting_task_factory_closes_all_resources(
    monkeypatch: pytest.MonkeyPatch,
    target_suffix: str,
) -> None:
    import socket
    import warnings

    from tls_extract.pipeline import TlsExtractor

    session_closed = 0
    response_closed = 0

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/html; charset=utf-8")]

    class _FakeResponse:
        status_code = 200
        reason = "OK"
        http_version = 2
        headers = _FakeHeaders()

        async def aiter_content(self) -> Any:
            yield b"<html><body><p>Cleanup ok</p></body></html>"

        async def aclose(self) -> None:
            nonlocal response_closed
            response_closed += 1

    class _FakeSession:
        async def request(self, *_args: Any, **_kwargs: Any) -> _FakeResponse:
            return _FakeResponse()

        async def close(self) -> None:
            nonlocal session_closed
            session_closed += 1

    async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", lambda _key: _FakeSession())
    loop = asyncio.get_running_loop()
    rejected_count = 0

    def _reject_target(
        _loop: asyncio.AbstractEventLoop,
        coro: Any,
    ) -> asyncio.Task[Any]:
        nonlocal rejected_count
        qualname = getattr(getattr(coro, "cr_code", None), "co_qualname", "")
        if qualname.endswith(target_suffix):
            rejected_count += 1
            raise RuntimeError(f"rejected {target_suffix}")
        return asyncio.Task(coro, loop=_loop)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", RuntimeWarning)
        extractor = TlsExtractor(
            config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
        )
        loop.set_task_factory(_reject_target)
        try:
            res = await extractor.extract_one("https://example.com/r103-h2", resolver=_resolver)
            assert res.error is None
            await extractor.aclose()
        finally:
            loop.set_task_factory(None)

    assert rejected_count >= 1
    assert session_closed == 1
    assert response_closed == 1
    assert len(extractor.transport._curl.pool._loops) == 0
    assert [w for w in caught if "was never awaited" in str(w.message)] == []


@pytest.mark.parametrize("exc_cls", [RuntimeError, ValueError])
async def test_session_pool_eviction_rejecting_factory_timeout_and_aclose(
    monkeypatch: pytest.MonkeyPatch,
    exc_cls: type[Exception],
) -> None:
    import warnings

    closed: list[str] = []
    close_a_entered = asyncio.Event()
    release_a = asyncio.Event()

    class _NamedSession:
        def __init__(self, name: str) -> None:
            self.name = name

        async def close(self) -> None:
            if self.name.startswith("A"):
                close_a_entered.set()
                await release_a.wait()
            closed.append(self.name)

    names = iter(["A", "B", "A2", "B2"])
    pool = SessionPool(
        max_sessions=1,
        idle_ttl_s=60.0,
        session_factory=lambda _key: _NamedSession(next(names)),
    )
    key_a = ("chrome154", None, True, False, "")
    key_b = ("firefox160", None, True, False, "")
    loop = asyncio.get_running_loop()

    def _reject_close_entries(
        _loop: asyncio.AbstractEventLoop,
        coro: Any,
    ) -> asyncio.Task[Any]:
        qualname = getattr(getattr(coro, "cr_code", None), "co_qualname", "")
        if "SessionPool._close_entries" in qualname:
            raise exc_cls("reject close_entries")
        return asyncio.Task(coro, loop=_loop)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", RuntimeWarning)
        loop.set_task_factory(_reject_close_entries)
        try:
            async with pool.borrow(key_a, timeout_s=1.0):
                pass
            start = time.monotonic()
            with pytest.raises(TransportTimeoutError):
                async with pool.borrow(key_b, timeout_s=0.01):
                    pytest.fail("borrow(key_b) should time out waiting on slow close of A")
            assert time.monotonic() - start < 0.20
            assert close_a_entered.is_set()
            assert loop in pool.active_loops()

            close_task = asyncio.create_task(pool.aclose())
            await asyncio.sleep(0.01)
            assert not close_task.done()
            release_a.set()
            await asyncio.wait_for(close_task, timeout=2.0)
        finally:
            release_a.set()
            loop.set_task_factory(None)

    assert closed == ["B", "A"]
    assert len(pool._loops) == 0
    assert len(pool._pending_close_entries) == 0
    assert [w for w in caught if "was never awaited" in str(w.message)] == []

    # Also cover close_task is None fallback (even raw asyncio.Task fails on _close_entries).
    closed.clear()
    close_a_entered = asyncio.Event()
    release_a = asyncio.Event()
    orig_task = asyncio.Task

    def _fail_raw_close_entries(coro: Any, *args: Any, **kwargs: Any) -> Any:
        qualname = getattr(getattr(coro, "cr_code", None), "co_qualname", "")
        if "SessionPool._close_entries" in qualname:
            raise exc_cls("raw Task rejected")
        return orig_task(coro, *args, **kwargs)

    with warnings.catch_warnings(record=True) as caught2:
        warnings.simplefilter("always", RuntimeWarning)
        loop.set_task_factory(_reject_close_entries)
        monkeypatch.setattr(asyncio, "Task", _fail_raw_close_entries)
        try:
            async with pool.borrow(key_a, timeout_s=1.0):
                pass
            start = time.monotonic()
            with pytest.raises(TransportTimeoutError):
                async with pool.borrow(key_b, timeout_s=0.01):
                    pytest.fail("borrow(key_b) should time out on direct close fallback")
            assert time.monotonic() - start < 0.20
            assert close_a_entered.is_set()
            assert loop in pool._pending_close_entries
            assert loop in pool.active_loops()

            release_a.set()
            monkeypatch.setattr(asyncio, "Task", orig_task)
            await asyncio.wait_for(pool.aclose(), timeout=2.0)
        finally:
            release_a.set()
            monkeypatch.setattr(asyncio, "Task", orig_task)
            loop.set_task_factory(None)

    assert sorted(closed) == ["A2", "B2"]
    assert len(pool._loops) == 0
    assert len(pool._pending_close_entries) == 0
    assert [w for w in caught2 if "was never awaited" in str(w.message)] == []


async def test_terminate_process_value_error_factory_no_warning() -> None:
    import warnings

    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "import time; time.sleep(5)",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    loop = asyncio.get_running_loop()

    def _reject_all(_loop: asyncio.AbstractEventLoop, _coro: Any) -> Any:
        raise ValueError("factory rejected")

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", RuntimeWarning)
        loop.set_task_factory(_reject_all)
        try:
            await _terminate_process(proc, drain_timeout_s=0.2, wait_timeout_s=2.0)
        finally:
            loop.set_task_factory(None)

    assert proc.returncode is not None
    assert [w for w in caught if "was never awaited" in str(w.message)] == []


@pytest.mark.parametrize("fail_raw_task", [False, True])
async def test_session_pool_concurrent_aclose_rejecting_factory_and_task_fallback(
    monkeypatch: pytest.MonkeyPatch,
    fail_raw_task: bool,
) -> None:
    import warnings

    close_entered = asyncio.Event()
    release = asyncio.Event()
    closed_count = 0

    class _SlowSession:
        async def close(self) -> None:
            nonlocal closed_count
            close_entered.set()
            await release.wait()
            closed_count += 1

    pool = SessionPool(max_sessions=2, idle_ttl_s=60.0, session_factory=lambda _k: _SlowSession())
    key = ("chrome154", None, True, False, "")
    async with pool.borrow(key):
        pass

    loop = asyncio.get_running_loop()
    orig_task = asyncio.Task

    def _reject_run_aclose(
        _loop: asyncio.AbstractEventLoop,
        coro: Any,
    ) -> asyncio.Task[Any]:
        qualname = getattr(getattr(coro, "cr_code", None), "co_qualname", "")
        if qualname.endswith("SessionPool._run_aclose"):
            raise RuntimeError("reject _run_aclose")
        return orig_task(coro, loop=_loop)

    def _fail_raw_run_aclose(coro: Any, *args: Any, **kwargs: Any) -> Any:
        qualname = getattr(getattr(coro, "cr_code", None), "co_qualname", "")
        if qualname.endswith("SessionPool._run_aclose"):
            raise RuntimeError("raw Task rejected _run_aclose")
        return orig_task(coro, *args, **kwargs)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", RuntimeWarning)
        loop.set_task_factory(_reject_run_aclose)
        if fail_raw_task:
            monkeypatch.setattr(asyncio, "Task", _fail_raw_run_aclose)
        try:
            c1 = orig_task(pool.aclose(), loop=loop)
            await asyncio.wait_for(close_entered.wait(), timeout=2.0)
            assert loop in pool.active_loops()
            c2 = orig_task(pool.aclose(), loop=loop)
            await asyncio.sleep(0.01)
            assert not c1.done()
            assert not c2.done()
            assert loop in pool.active_loops()

            release.set()
            await asyncio.wait_for(asyncio.gather(c1, c2), timeout=2.0)
        finally:
            release.set()
            monkeypatch.setattr(asyncio, "Task", orig_task)
            loop.set_task_factory(None)

    assert closed_count == 1
    assert len(pool._loops) == 0
    assert pool.active_loops() == []
    assert [w for w in caught if "was never awaited" in str(w.message)] == []


async def test_session_pool_aclose_internal_cancelled_error_does_not_retry_infinitely() -> None:
    close_calls = 0
    loop = asyncio.get_running_loop()

    class _CancelledCloseSession:
        async def close(self) -> None:
            nonlocal close_calls
            close_calls += 1
            cancelled_fut: asyncio.Future[None] = loop.create_future()
            cancelled_fut.cancel()
            await cancelled_fut

    pool = SessionPool(
        max_sessions=2,
        idle_ttl_s=60.0,
        session_factory=lambda _k: _CancelledCloseSession(),
    )
    key = ("chrome154", None, True, False, "")
    async with pool.borrow(key):
        pass

    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(pool.aclose(), timeout=1.0)

    assert close_calls == 1
    assert pool.active_loops() == []
    assert len(pool._loops) == 0
    assert len(pool._pending_close_entries) == 0


async def test_session_pool_concurrent_aclose_waits_for_borrow_retired_close_without_double_close() -> None:
    close_calls = 0
    close_entered = asyncio.Event()
    close_release = asyncio.Event()
    events: list[str] = []

    class _SlowCloseSession:
        async def close(self) -> None:
            nonlocal close_calls
            close_calls += 1
            close_entered.set()
            await close_release.wait()
            events.append("session_closed")

    pool = SessionPool(
        max_sessions=2,
        idle_ttl_s=60.0,
        session_factory=lambda _k: _SlowCloseSession(),
    )
    key = ("chrome154", None, True, False, "")
    entered_borrow = asyncio.Event()
    exit_borrow = asyncio.Event()

    async def _borrow_holder() -> None:
        async with pool.borrow(key):
            entered_borrow.set()
            await exit_borrow.wait()

    holder_task = asyncio.create_task(_borrow_holder())
    await asyncio.wait_for(entered_borrow.wait(), timeout=2.0)

    # First aclose() retires the borrowed session while active_borrows == 1.
    await asyncio.wait_for(pool.aclose(), timeout=1.0)
    assert close_calls == 0

    # Exit borrow so finally: starts closing the retired session and pauses inside close().
    exit_borrow.set()
    await asyncio.wait_for(close_entered.wait(), timeout=2.0)
    assert pool.active_loops() != []

    async def _second_aclose() -> None:
        await pool.aclose()
        events.append("second_aclose_returned")

    close2_task = asyncio.create_task(_second_aclose())
    await asyncio.sleep(0.01)
    assert not close2_task.done()

    close_release.set()
    await asyncio.wait_for(asyncio.gather(holder_task, close2_task), timeout=2.0)

    assert close_calls == 1
    assert events == ["session_closed", "second_aclose_returned"]
    assert pool.active_loops() == []


async def test_session_pool_borrow_factory_error_and_idle_eviction_honor_timeout_when_task_creation_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import warnings

    closed: list[str] = []
    release = asyncio.Event()
    now = [0.0]

    class _SlowNamedSession:
        def __init__(self, name: str) -> None:
            self.name = name

        async def close(self) -> None:
            if self.name.startswith("slow"):
                await release.wait()
            closed.append(self.name)

    fail_next_factory = [False]
    names = iter(["slow1", "slow2", "fast2"])

    def _factory(_key: Any) -> _SlowNamedSession:
        if fail_next_factory[0]:
            fail_next_factory[0] = False
            raise RuntimeError("factory boom")
        return _SlowNamedSession(next(names))

    pool = SessionPool(
        max_sessions=1,
        idle_ttl_s=1.0,
        session_factory=_factory,
        clock=lambda: now[0],
    )
    key_a = ("chrome154", None, True, False, "")
    key_b = ("firefox160", None, True, False, "")
    loop = asyncio.get_running_loop()
    orig_task = asyncio.Task

    def _reject_close_entries_factory(
        _loop: asyncio.AbstractEventLoop,
        coro: Any,
    ) -> asyncio.Task[Any]:
        qualname = getattr(getattr(coro, "cr_code", None), "co_qualname", "")
        if "SessionPool._close_entries" in qualname:
            raise RuntimeError("factory rejected _close_entries")
        return orig_task(coro, loop=_loop)

    def _reject_raw_close_entries(coro: Any, *args: Any, **kwargs: Any) -> Any:
        qualname = getattr(getattr(coro, "cr_code", None), "co_qualname", "")
        if "SessionPool._close_entries" in qualname:
            raise RuntimeError("raw Task rejected _close_entries")
        return orig_task(coro, *args, **kwargs)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", RuntimeWarning)
        loop.set_task_factory(_reject_close_entries_factory)
        monkeypatch.setattr(asyncio, "Task", _reject_raw_close_entries)
        try:
            # 1. Factory error after expiring slow1 must return promptly without blocking on slow1.close().
            async with pool.borrow(key_a, timeout_s=1.0):
                pass
            now[0] = 10.0
            fail_next_factory[0] = True
            start = time.monotonic()
            with pytest.raises(RuntimeError, match="factory boom"):
                async with pool.borrow(key_a, timeout_s=0.01):
                    pytest.fail("factory should have raised")
            assert time.monotonic() - start < 0.08
            assert loop in pool.active_loops()

            # 2. Idle exit eviction of slow2 when exiting borrow(key_b) must return promptly too.
            release.set()
            monkeypatch.setattr(asyncio, "Task", orig_task)
            await asyncio.wait_for(pool.aclose(), timeout=2.0)
            assert closed == ["slow1"]

            release.clear()
            pool2_names = iter(["slow_idle", "fast_idle"])
            pool2 = SessionPool(
                max_sessions=2,
                idle_ttl_s=1.0,
                session_factory=lambda _k: _SlowNamedSession(next(pool2_names)),
                clock=lambda: now[0],
            )
            monkeypatch.setattr(asyncio, "Task", _reject_raw_close_entries)
            async with pool2.borrow(key_a, timeout_s=1.0):
                pass
            start_exit = time.monotonic()
            async with pool2.borrow(key_b, timeout_s=0.01):
                now[0] = 100.0
            assert time.monotonic() - start_exit < 0.08
            assert loop in pool2.active_loops()

            release.set()
            monkeypatch.setattr(asyncio, "Task", orig_task)
            await asyncio.wait_for(pool2.aclose(), timeout=2.0)
        finally:
            release.set()
            monkeypatch.setattr(asyncio, "Task", orig_task)
            loop.set_task_factory(None)

    assert "slow1" in closed
    assert "slow_idle" in closed
    assert pool.active_loops() == []
    assert pool2.active_loops() == []
    assert [w for w in caught if "was never awaited" in str(w.message)] == []


async def test_session_pool_close_exception_closes_remaining_and_no_unretrieved_bg_error() -> None:
    closed: list[str] = []
    names = iter(["A", "B", "EVICTED", "NEW"])

    class _ExplodingSession:
        def __init__(self, name: str) -> None:
            self.name = name

        async def close(self) -> None:
            closed.append(self.name)
            if self.name in {"A", "EVICTED"}:
                raise ValueError(f"{self.name} close boom")

    pool = SessionPool(
        max_sessions=2,
        idle_ttl_s=60.0,
        session_factory=lambda _k: _ExplodingSession(next(names)),
    )
    key_a = ("chrome154", None, True, False, "")
    key_b = ("firefox160", None, True, False, "")
    async with pool.borrow(key_a):
        pass
    async with pool.borrow(key_b):
        pass
    await asyncio.wait_for(pool.aclose(), timeout=1.0)
    assert closed == ["A", "B"]
    assert pool.active_loops() == []

    # Background eviction where evicted session's close() raises ValueError must not log unretrieved exception.
    loop = asyncio.get_running_loop()
    loop_messages: list[str] = []
    orig_handler = loop.get_exception_handler()

    def _capture(_loop: asyncio.AbstractEventLoop, context: dict[str, Any]) -> None:
        loop_messages.append(str(context.get("message", "")))

    loop.set_exception_handler(_capture)
    try:
        pool_ev = SessionPool(
            max_sessions=1,
            idle_ttl_s=60.0,
            session_factory=lambda _k: _ExplodingSession(next(names)),
        )
        async with pool_ev.borrow(key_a, timeout_s=1.0):
            pass
        async with pool_ev.borrow(key_b, timeout_s=1.0):
            pass
        await asyncio.wait_for(pool_ev.aclose(), timeout=1.0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
    finally:
        loop.set_exception_handler(orig_handler)

    assert "EVICTED" in closed and "NEW" in closed
    assert not any("never retrieved" in msg for msg in loop_messages), loop_messages


async def test_session_pool_borrow_timeout_when_current_entry_retired() -> None:
    close_calls: dict[str, int] = {"A": 0, "B": 0}
    release_a = asyncio.Event()
    release_b = asyncio.Event()
    names = iter(["A", "B"])

    class _SlowNamed:
        def __init__(self, name: str) -> None:
            self.name = name

        async def close(self) -> None:
            close_calls[self.name] += 1
            if self.name == "A":
                await release_a.wait()
            else:
                await release_b.wait()

    pool = SessionPool(
        max_sessions=1,
        idle_ttl_s=60.0,
        session_factory=lambda _k: _SlowNamed(next(names)),
    )
    key_a = ("chrome154", None, True, False, "")
    key_b = ("firefox160", None, True, False, "")
    async with pool.borrow(key_a, timeout_s=1.0):
        pass

    async def _borrow_b() -> None:
        async with pool.borrow(key_b, timeout_s=0.03):
            pytest.fail("borrow(key_b) should have timed out on slow A")

    borrow_task = asyncio.create_task(_borrow_b())
    await asyncio.sleep(0.01)
    # Mark B retired while borrow_b is waiting on slow A's eviction close.
    close_task = asyncio.create_task(pool.aclose())
    start = time.monotonic()
    with pytest.raises(TransportTimeoutError):
        await borrow_task
    assert time.monotonic() - start < 0.15
    assert not close_task.done()

    release_a.set()
    await asyncio.sleep(0.01)
    assert not close_task.done()
    release_b.set()
    await asyncio.wait_for(close_task, timeout=2.0)

    assert close_calls == {"A": 1, "B": 1}
    assert pool.active_loops() == []


async def test_cleanup_supports_asyncio_timeout_inside_pure_future_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pool_closed = 0
    cleanup_closed = 0

    class _TimeoutCloseSession:
        async def close(self) -> None:
            nonlocal pool_closed
            async with asyncio.timeout(5.0):
                await asyncio.sleep(0)
            pool_closed += 1

    async def _timeout_cleanup_fn() -> None:
        nonlocal cleanup_closed
        async with asyncio.timeout(5.0):
            await asyncio.sleep(0)
        cleanup_closed += 1

    pool = SessionPool(
        max_sessions=2,
        idle_ttl_s=60.0,
        session_factory=lambda _k: _TimeoutCloseSession(),
    )
    key = ("chrome154", None, True, False, "")
    async with pool.borrow(key):
        pass

    loop = asyncio.get_running_loop()
    orig_task = asyncio.Task

    def _reject_all_factory(
        _loop: asyncio.AbstractEventLoop,
        _coro: Any,
    ) -> asyncio.Task[Any]:
        raise RuntimeError("reject all create_task")

    def _reject_all_raw_task(_coro: Any, *_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("reject all asyncio.Task")

    from tls_extract.transport import _await_cleanup_uninterrupted

    loop.set_task_factory(_reject_all_factory)
    monkeypatch.setattr(asyncio, "Task", _reject_all_raw_task)
    try:
        async with asyncio.timeout(2.0):
            await pool.aclose()
        async with asyncio.timeout(2.0):
            await _await_cleanup_uninterrupted(_timeout_cleanup_fn)
    finally:
        monkeypatch.setattr(asyncio, "Task", orig_task)
        loop.set_task_factory(None)

    assert pool_closed == 1
    assert cleanup_closed == 1
    assert pool.active_loops() == []


async def test_cleanup_task_preserves_reentrancy_and_cancel_and_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tls_extract.transport import _await_cleanup_uninterrupted, _CleanupTask

    loop = asyncio.get_running_loop()
    orig_task = asyncio.Task

    def _reject_all_factory(
        _loop: asyncio.AbstractEventLoop,
        _coro: Any,
    ) -> asyncio.Task[Any]:
        raise RuntimeError("reject all create_task")

    def _reject_all_raw_task(_coro: Any, *_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("reject all asyncio.Task")

    # 1. SessionPool session close() re-entrancy guard + mid-close caller cancellation.
    pool_invocations = 0
    pool_started = False
    pool_finished = False
    pool_entered = asyncio.Event()
    pool_release = asyncio.Event()

    class _GuardedSession:
        async def close(self) -> None:
            nonlocal pool_invocations, pool_started, pool_finished
            pool_invocations += 1
            if pool_started:
                return
            pool_started = True
            async with asyncio.timeout(5.0):
                pool_entered.set()
                await pool_release.wait()
            pool_finished = True

    pool = SessionPool(max_sessions=2, idle_ttl_s=60.0, session_factory=lambda _k: _GuardedSession())
    async with pool.borrow(("chrome154", None, True, False, "")):
        pass

    loop.set_task_factory(_reject_all_factory)
    monkeypatch.setattr(asyncio, "Task", _reject_all_raw_task)
    try:
        close_task = orig_task(pool.aclose(), loop=loop)
        async with asyncio.timeout(2.0):
            await pool_entered.wait()
        close_task.cancel()
        await asyncio.sleep(0.01)
        assert not close_task.done()
        pool_release.set()
        with pytest.raises(asyncio.CancelledError):
            await close_task
    finally:
        pool_release.set()
        monkeypatch.setattr(asyncio, "Task", orig_task)
        loop.set_task_factory(None)

    assert pool_invocations == 1
    assert pool_started is True
    assert pool_finished is True
    assert pool.active_loops() == []

    # 2. _await_cleanup_uninterrupted() re-entrancy guard + mid-close caller cancellation.
    cu_invocations = 0
    cu_started = False
    cu_finished = False
    cu_entered = asyncio.Event()
    cu_release = asyncio.Event()

    async def _guarded_cleanup() -> None:
        nonlocal cu_invocations, cu_started, cu_finished
        cu_invocations += 1
        if cu_started:
            return
        cu_started = True
        async with asyncio.timeout(5.0):
            cu_entered.set()
            await cu_release.wait()
        cu_finished = True

    loop.set_task_factory(_reject_all_factory)
    monkeypatch.setattr(asyncio, "Task", _reject_all_raw_task)
    try:
        cu_task = orig_task(_await_cleanup_uninterrupted(_guarded_cleanup), loop=loop)
        async with asyncio.timeout(2.0):
            await cu_entered.wait()
        cu_task.cancel()
        await asyncio.sleep(0.01)
        assert not cu_task.done()
        cu_release.set()
        with pytest.raises(asyncio.CancelledError):
            await cu_task
    finally:
        cu_release.set()
        monkeypatch.setattr(asyncio, "Task", orig_task)
        loop.set_task_factory(None)

    assert cu_invocations == 1
    assert cu_started is True
    assert cu_finished is True

    # 3. asyncio.timeout(0.01) expires cleanly with TimeoutError inside _CleanupTask.
    async def _slow_timeout_coro() -> None:
        async with asyncio.timeout(0.01):
            await asyncio.sleep(5.0)

    runner = _CleanupTask(loop, _slow_timeout_coro())
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(runner, timeout=2.0)


async def test_curl_cffi_transport_handles_missing_aclose_on_aiter() -> None:
    import socket

    class _NoCloseIter:
        def __init__(self, *, fail_mid_stream: bool) -> None:
            self._idx = 0
            self._fail = fail_mid_stream

        def __aiter__(self) -> _NoCloseIter:
            return self

        async def __anext__(self) -> bytes:
            if self._idx == 0:
                self._idx += 1
                return b"<html><body><p>ok</p></body></html>"
            if self._fail:
                raise RuntimeError("socket dropped mid-stream")
            raise StopAsyncIteration

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/html; charset=utf-8")]

    class _NoCloseResponse:
        status_code = 200
        reason = "OK"
        http_version = 2
        headers = _FakeHeaders()

        def __init__(self, *, fail_mid_stream: bool) -> None:
            self._fail = fail_mid_stream

        def aiter_content(self) -> _NoCloseIter:
            return _NoCloseIter(fail_mid_stream=self._fail)

    class _FakeSession:
        def __init__(self, *, fail_mid_stream: bool) -> None:
            self._fail = fail_mid_stream

        async def request(self, *_args: Any, **_kwargs: Any) -> _NoCloseResponse:
            return _NoCloseResponse(fail_mid_stream=self._fail)

        async def close(self) -> None:
            await asyncio.sleep(0)

    async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    ok_pool = SessionPool(max_sessions=2, session_factory=lambda _k: _FakeSession(fail_mid_stream=False))
    ok_transport = CurlCffiTransport(pool=ok_pool)
    try:
        resp = await ok_transport.fetch(
            "https://example.com/r107-ok",
            config=_make_config(max_retries=0),
            resolver=_resolver,
            env={},
        )
        assert resp.body == b"<html><body><p>ok</p></body></html>"
    finally:
        await ok_transport.aclose()

    err_pool = SessionPool(max_sessions=2, session_factory=lambda _k: _FakeSession(fail_mid_stream=True))
    err_transport = CurlCffiTransport(pool=err_pool)
    try:
        with pytest.raises(TransportError, match="socket dropped mid-stream"):
            await err_transport.fetch(
                "https://example.com/r107-err",
                config=_make_config(max_retries=0),
                resolver=_resolver,
                env={},
            )
    finally:
        await err_transport.aclose()


def test_session_pool_multithreaded_active_loops_stress() -> None:
    import threading

    old_interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-5)
    try:
        class _DummySession:
            async def close(self) -> None:
                await asyncio.sleep(0)

        pool = SessionPool(
            max_sessions=2,
            idle_ttl_s=0.0,
            session_factory=lambda _k: _DummySession(),
        )
        errors: list[BaseException] = []
        stop = threading.Event()

        def _worker(tid: int) -> None:
            key = (f"chrome{tid}", None, True, False, "")
            try:
                for _ in range(40):
                    async def _run(_k: Any = key) -> None:
                        async with pool.borrow(_k):
                            await asyncio.sleep(0)
                        await pool.aclose()

                    asyncio.run(_run())
            except BaseException as exc:  # noqa: BLE001 — capture thread failure
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(tid,), daemon=True) for tid in range(4)]
        for t in threads:
            t.start()
        deadline = time.monotonic() + 15.0
        while any(t.is_alive() for t in threads) and not stop.is_set() and time.monotonic() < deadline:
            try:
                pool.active_loops()
            except BaseException as exc:  # noqa: BLE001 — capture reader failure
                errors.append(exc)
                stop.set()
        for t in threads:
            t.join(timeout=5.0)
            assert not t.is_alive()
        assert errors == []
    finally:
        sys.setswitchinterval(old_interval)


async def test_await_cleanup_uninterrupted_preserves_pre_entry_cancel_after_cleanup() -> None:
    from tls_extract.transport import _await_cleanup_uninterrupted

    cleanup_ran = False

    async def _instant_cleanup() -> None:
        nonlocal cleanup_ran
        await asyncio.sleep(0)
        cleanup_ran = True

    async def _run() -> None:
        cur = asyncio.current_task()
        assert cur is not None
        cur.cancel("real")
        await _await_cleanup_uninterrupted(_instant_cleanup)

    with pytest.raises(asyncio.CancelledError) as exc_info:
        await asyncio.wait_for(_run(), timeout=2.0)
    assert exc_info.value.args == ("real",)
    assert cleanup_ran is True


async def test_session_pool_aclose_empty_preserves_pre_entry_cancel() -> None:
    pool = SessionPool(max_sessions=2, idle_ttl_s=60.0)

    async def _run() -> None:
        cur = asyncio.current_task()
        assert cur is not None
        cur.cancel("real")
        await pool.aclose()

    with pytest.raises(asyncio.CancelledError) as exc_info:
        await asyncio.wait_for(_run(), timeout=2.0)
    assert exc_info.value.args == ("real",)


@pytest.mark.parametrize("defer", [False, True])
async def test_session_pool_aclose_pre_entry_cancel_beats_close_error(defer: bool) -> None:
    pool = SessionPool(max_sessions=2, idle_ttl_s=60.0)
    loop = asyncio.get_running_loop()
    pool._pending_close_entries[loop] = {object()}  # type: ignore[assignment]
    calls = 0

    async def _failing_run_aclose(_loop: asyncio.AbstractEventLoop) -> None:
        nonlocal calls
        calls += 1
        if defer:
            await asyncio.sleep(0)
        raise RuntimeError("pool close boom")

    pool._run_aclose = _failing_run_aclose  # type: ignore[method-assign]

    async def _run_cancelled() -> None:
        cur = asyncio.current_task()
        assert cur is not None
        cur.cancel("real")
        await pool.aclose()

    try:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            with pytest.raises(asyncio.CancelledError) as exc_info:
                await asyncio.wait_for(_run_cancelled(), timeout=2.0)
        assert exc_info.value.args == ("real",)
        assert calls == 1
        assert not pool._aclose_tasks
        assert [w for w in caught if "never retrieved" in str(w.message) or "never awaited" in str(w.message)] == []

        # Without pre-entry cancel, the close error still surfaces.
        with pytest.raises(RuntimeError, match="pool close boom"):
            await asyncio.wait_for(pool.aclose(), timeout=2.0)
        assert calls == 2
        assert not pool._aclose_tasks
    finally:
        pool._pending_close_entries.pop(loop, None)


async def test_session_pool_close_entries_cancelled_frees_pool_session_and_task_without_cyclic_gc() -> None:
    import gc
    import weakref

    from tls_extract.transport import _PooledSession

    class _SlowSession:
        def __init__(self, entered: asyncio.Event, release: asyncio.Event) -> None:
            self._entered = entered
            self._release = release

        async def close(self) -> None:
            self._entered.set()
            await self._release.wait()

    entered = asyncio.Event()
    release = asyncio.Event()
    pool: SessionPool | None = SessionPool(max_sessions=2, idle_ttl_s=60.0)
    sess: _SlowSession | None = _SlowSession(entered, release)
    entry: _PooledSession | None = _PooledSession(
        key=("chrome", "", True, None),  # type: ignore[arg-type]
        session=sess,
        last_used=0.0,
    )
    pool_ref = weakref.ref(pool)
    sess_ref = weakref.ref(sess)

    gc.collect()
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        task: asyncio.Task[None] | None = asyncio.create_task(pool._close_entries([entry]))
        task_ref = weakref.ref(task)
        async with asyncio.timeout(2.0):
            await entered.wait()
        task.cancel("cancel-close")
        release.set()
        try:
            async with asyncio.timeout(2.0):
                await task
        except asyncio.CancelledError:
            pass
        del task, entry, sess, pool
        await asyncio.sleep(0)
        assert task_ref() is None, "caller task retained without cyclic GC"
        assert sess_ref() is None, "session retained without cyclic GC"
        assert pool_ref() is None, "SessionPool retained without cyclic GC"
    finally:
        if was_enabled:
            gc.enable()


async def test_session_pool_aclose_and_cleanup_under_asyncio_timeout_inside_run_batch() -> None:
    from tls_extract.models import ExtractConfig
    from tls_extract.scheduler import FetchScheduler
    from tls_extract.transport import _await_cleanup_uninterrupted

    sched = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))

    class _SlowSession:
        def __init__(self, e: asyncio.Event, r: asyncio.Event) -> None:
            self._e = e
            self._r = r

        async def close(self) -> None:
            self._e.set()
            await self._r.wait()

    for _ in range(5):
        entered = asyncio.Event()
        release = asyncio.Event()
        pool = SessionPool(
            max_sessions=2,
            idle_ttl_s=60.0,
            session_factory=lambda _k, _e=entered, _r=release: _SlowSession(_e, _r),
        )
        async with pool.borrow(("chrome", "", True, None)):  # type: ignore[arg-type]
            pass

        async def _timeout_aclose(_item: int, _pool: SessionPool = pool, _r: asyncio.Event = release) -> None:
            loop = asyncio.get_running_loop()
            tm = asyncio.timeout(0)
            loop.call_later(0.01, _r.set)
            with pytest.raises(TimeoutError):
                async with tm:
                    await _pool.aclose()
            assert tm.expired() is True

        await asyncio.wait_for(sched.run_batch([0], _timeout_aclose, return_exceptions=False), timeout=2.0)
        assert entered.is_set() is True
        await asyncio.wait_for(pool.aclose(), timeout=2.0)

    for _ in range(5):
        entered = asyncio.Event()
        release = asyncio.Event()

        async def _slow_close(_e: asyncio.Event = entered, _r: asyncio.Event = release) -> None:
            _e.set()
            await _r.wait()

        async def _timeout_cleanup(_item: int, _fn: Any = _slow_close, _r: asyncio.Event = release) -> None:
            loop = asyncio.get_running_loop()
            tm = asyncio.timeout(0)
            loop.call_later(0.01, _r.set)
            with pytest.raises(TimeoutError):
                async with tm:
                    await _await_cleanup_uninterrupted(_fn)
            assert tm.expired() is True

        await asyncio.wait_for(sched.run_batch([0], _timeout_cleanup, return_exceptions=False), timeout=2.0)
        assert entered.is_set() is True
        await asyncio.sleep(0)


async def test_session_pool_reentrant_aclose_from_session_close_does_not_deadlock() -> None:
    close_entered = asyncio.Event()
    close_release = asyncio.Event()
    reentrant_done = asyncio.Event()
    closed_ids: list[int] = []
    pool_holder: list[SessionPool] = []

    class _ReentrantSession:
        def __init__(self, idx: int) -> None:
            self.idx = idx

        async def close(self) -> None:
            if self.idx == 0:
                close_entered.set()
                await pool_holder[0].aclose()
                reentrant_done.set()
                await close_release.wait()
            closed_ids.append(self.idx)

    seq = [0]

    def _factory(_key: Any) -> _ReentrantSession:
        idx = seq[0]
        seq[0] += 1
        return _ReentrantSession(idx)

    # (a) session.close() calling pool.aclose() during pool.aclose(), with independent waiter.
    pool = SessionPool(max_sessions=2, idle_ttl_s=60.0, session_factory=_factory)
    pool_holder.append(pool)
    async with pool.borrow(("chrome", "", True, None)):  # type: ignore[arg-type]
        pass
    close1 = asyncio.create_task(pool.aclose())
    await asyncio.wait_for(close_entered.wait(), timeout=2.0)
    await asyncio.wait_for(reentrant_done.wait(), timeout=2.0)
    close2 = asyncio.create_task(pool.aclose())
    await asyncio.sleep(0.02)
    assert not close1.done() and not close2.done() and 0 not in closed_ids
    close_release.set()
    await asyncio.wait_for(asyncio.gather(close1, close2), timeout=2.0)
    assert closed_ids == [0]

    # (b) session.close() triggered by eviction inside borrow() calling pool.aclose().
    ev_entered = asyncio.Event()
    ev_reentrant_done = asyncio.Event()
    ev_closed: list[str] = []
    ev_pool_holder: list[SessionPool] = []

    class _EvictSession:
        def __init__(self, label: str) -> None:
            self.label = label

        async def close(self) -> None:
            if self.label == "k1":
                ev_entered.set()
                await ev_pool_holder[0].aclose()
                ev_reentrant_done.set()
            ev_closed.append(self.label)

    ev_pool = SessionPool(
        max_sessions=1,
        idle_ttl_s=60.0,
        session_factory=lambda k: _EvictSession(k[0]),
    )
    ev_pool_holder.append(ev_pool)
    async with ev_pool.borrow(("k1", "", True, None)):  # type: ignore[arg-type]
        pass
    async with asyncio.timeout(2.0):
        async with ev_pool.borrow(("k2", "", True, None)):  # type: ignore[arg-type]
            assert ev_entered.is_set() and ev_reentrant_done.is_set()
    await asyncio.wait_for(ev_pool.aclose(), timeout=2.0)
    assert set(ev_closed) == {"k1", "k2"}


async def test_session_pool_close_context_scoped_to_active_close_future() -> None:
    child_go = asyncio.Event()
    s2_entered = asyncio.Event()
    s2_release = asyncio.Event()
    closed: list[str] = []
    child_holder: list[asyncio.Task[None]] = []
    pool_holder: list[SessionPool] = []

    async def _child_aclose() -> None:
        await child_go.wait()
        await pool_holder[0].aclose()

    class _ScopedSession:
        def __init__(self, label: str) -> None:
            self.label = label

        async def close(self) -> None:
            if self.label == "s1":
                child_holder.append(asyncio.create_task(_child_aclose()))
            elif self.label == "s2":
                s2_entered.set()
                await s2_release.wait()
            closed.append(self.label)

    pool = SessionPool(max_sessions=2, idle_ttl_s=60.0, session_factory=lambda k: _ScopedSession(k[0]))
    pool_holder.append(pool)
    async with pool.borrow(("s1", "", True, None)):  # type: ignore[arg-type]
        pass
    await asyncio.wait_for(pool.aclose(), timeout=2.0)
    assert closed == ["s1"] and len(child_holder) == 1

    async with pool.borrow(("s2", "", True, None)):  # type: ignore[arg-type]
        pass
    close2 = asyncio.create_task(pool.aclose())
    await asyncio.wait_for(s2_entered.wait(), timeout=2.0)
    child_go.set()
    await asyncio.sleep(0.02)
    assert not child_holder[0].done() and not close2.done()
    s2_release.set()
    await asyncio.wait_for(asyncio.gather(child_holder[0], close2), timeout=2.0)
    assert closed == ["s1", "s2"]


async def test_session_pool_eager_task_factory_aclose_registers_before_session_close() -> None:
    loop = asyncio.get_running_loop()

    def _eager(lp: asyncio.AbstractEventLoop, coro: Any) -> asyncio.Task[Any]:
        cur = asyncio.current_task(lp)
        task = asyncio.Task(coro, loop=lp)
        handle = lp._ready.pop()  # type: ignore[attr-defined]
        if cur is not None:
            asyncio.tasks._leave_task(lp, cur)  # type: ignore[attr-defined]
        try:
            handle._run()
        finally:
            if cur is not None:
                asyncio.tasks._enter_task(lp, cur)  # type: ignore[attr-defined]
        return task

    close_calls = 0
    seen_registered: list[bool] = []
    pool_holder: list[SessionPool] = []

    class _EagerSession:
        async def close(self) -> None:
            nonlocal close_calls
            close_calls += 1
            seen_registered.append(loop in pool_holder[0]._aclose_tasks)
            await pool_holder[0].aclose()

    loop.set_task_factory(_eager)
    try:
        pool = SessionPool(max_sessions=2, idle_ttl_s=60.0, session_factory=lambda _k: _EagerSession())
        pool_holder.append(pool)
        async with pool.borrow(("chrome", "", True, None)):  # type: ignore[arg-type]
            pass
        await asyncio.wait_for(pool.aclose(), timeout=2.0)
        assert close_calls == 1
        assert seen_registered == [True]
    finally:
        loop.set_task_factory(None)


async def test_session_pool_cancel_before_session_close_start_retries_and_post_start_closes_once() -> None:
    calls: list[str] = []
    loop = asyncio.get_running_loop()

    class _Sess:
        def __init__(self, label: str) -> None:
            self.label = label

        async def close(self) -> None:
            calls.append(self.label)
            if self.label == "post":
                raise asyncio.CancelledError("post-start cancel")

    # (a) Cancelled BEFORE _invoke_close enters session.close() -> stays pending & retries cleanly
    pool = SessionPool(max_sessions=2, idle_ttl_s=60.0, session_factory=lambda _k: _Sess("pre"))
    async with pool.borrow(("pre", "", True, None)):  # type: ignore[arg-type]
        pass
    entry = next(iter(pool._loops[loop].sessions.values()))
    pool._loops.pop(loop, None)
    pool._register_pending_close_entries(loop, (entry,))

    def _cancel_before_start(lp: asyncio.AbstractEventLoop, coro: Any) -> asyncio.Task[Any]:
        t = asyncio.Task(coro, loop=lp)
        if getattr(getattr(coro, "cr_code", None), "co_name", "") == "_invoke_close":
            t.cancel()
        return t

    loop.set_task_factory(_cancel_before_start)
    try:
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(pool._close_entry_once(loop, entry), timeout=2.0)
    finally:
        loop.set_task_factory(None)
    assert entry.closed is False
    assert calls == []
    assert entry in pool._pending_close_entries[loop]
    await asyncio.wait_for(pool.aclose(), timeout=2.0)
    assert entry.closed is True
    assert calls == ["pre"]

    # (b) Cancelled AFTER session.close() started -> single-attempt protection
    calls.clear()
    pool2 = SessionPool(max_sessions=2, idle_ttl_s=60.0, session_factory=lambda _k: _Sess("post"))
    async with pool2.borrow(("post", "", True, None)):  # type: ignore[arg-type]
        pass
    entry2 = next(iter(pool2._loops[loop].sessions.values()))
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(pool2.aclose(), timeout=2.0)
    assert entry2.closed is True
    assert calls == ["post"]
    await asyncio.wait_for(pool2.aclose(), timeout=2.0)
    assert calls == ["post"]
