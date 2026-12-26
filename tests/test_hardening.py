"""Offline Milestone 5 hardening and edge-case test suite."""

from __future__ import annotations

import asyncio
import codecs
import io
import itertools
import json
import logging
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import AsyncIterator, Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Self
from urllib.parse import urlsplit

import pytest
import yaml

from tls_extract import cli, pipeline, policy
from tls_extract import config as tls_config
from tls_extract.config import safe_config_summary
from tls_extract.extractors.pdf import is_pdf_response
from tls_extract.hermes_provider import TlsExtractProvider
from tls_extract.models import DomainRule, ExtractConfig, ExtractMetadata, ExtractResult, FetchResponse
from tls_extract.pipeline import TlsExtractor
from tls_extract.policy import (
    SSRFBlockedError,
    classify_response_block,
    is_pdf_magic_prefix,
    is_same_origin,
    resolve_and_validate_target,
    strip_cross_origin_headers,
)
from tls_extract.profiles import resolve_profile
from tls_extract.transport import (
    AdaptiveTlsTransport,
    BinaryContentAbortedError,
    CurlCffiTransport,
    CurlImpersonateTransport,
    ResponseTooLargeError,
    TooManyRedirectsError,
    TransportError,
    TransportTimeoutError,
    _evaluate_response_headers,
)

ORIGIN_HTTP_ERROR_RE = re.compile(r"^HTTP \d{3} from origin(?::|$)")


class _LoopbackServer:
    def __init__(self, handler_fn: Callable[[BaseHTTPRequestHandler], None]) -> None:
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

    def start(self) -> _LoopbackServer:
        try:
            self._thread.start()
        except BaseException:
            self.server.server_close()
            raise
        return self

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=2.0)


@pytest.fixture
def make_server():
    servers: list[_LoopbackServer] = []

    def _factory(handler_fn: Callable[[BaseHTTPRequestHandler], None]) -> _LoopbackServer:
        srv = _LoopbackServer(handler_fn).start()
        servers.append(srv)
        return srv

    try:
        yield _factory
    finally:
        for srv in servers:
            srv.stop()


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


def _make_small_limit_config(*, max_html_bytes: int, max_pdf_bytes: int, enable_pdf: bool = True) -> ExtractConfig:
    cfg = _make_config(
        max_html_bytes=max(1024, max_html_bytes),
        max_pdf_bytes=max(1024, max_pdf_bytes),
        enable_pdf=enable_pdf,
    )
    if max_html_bytes < 1024:
        object.__setattr__(cfg, "max_html_bytes", max_html_bytes)
    if max_pdf_bytes < 1024:
        object.__setattr__(cfg, "max_pdf_bytes", max_pdf_bytes)
    return cfg


def _make_fake_curl_bin(tmp_path: Path) -> Path:
    fake_bin = tmp_path / "curl-impersonate"
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    if os.name != "nt":
        fake_bin.chmod(0o755)
    return fake_bin


def _split_chunks(data: bytes, size: int) -> list[bytes]:
    return [data[i : i + size] for i in range(0, len(data), size)]


class _FakeChunkStream:
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = list(chunks)
        self.reads = 0

    async def read(self, n: int = -1) -> bytes:
        self.reads += 1
        if not self._chunks:
            return b""
        return self._chunks.pop(0)


class _FakeProc:
    def __init__(
        self,
        chunks: list[bytes],
        *,
        stderr_chunks: list[bytes] | None = None,
        returncode: int = 0,
    ) -> None:
        self.stdout = _FakeChunkStream(chunks)
        self.stderr = _FakeChunkStream(stderr_chunks or [])
        self._final_rc = returncode
        self.returncode: int | None = None
        self.killed = False
        self.reads_at_kill: int | None = None

    def kill(self) -> None:
        self.killed = True
        self.reads_at_kill = self.stdout.reads
        self.returncode = -9

    async def wait(self) -> int:
        if self.returncode is None:
            self.returncode = self._final_rc
        return self.returncode


class _FakeStreamResponse:
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = list(chunks)
        self.consumed_chunks = 0
        self.iter_closed = False
        self.closed = False

    def aiter_content(self) -> AsyncIterator[bytes]:
        parent = self

        class _Iter:
            def __aiter__(self) -> Self:
                return self

            def __init__(self) -> None:
                self._idx = 0

            async def __anext__(self) -> bytes:
                if self._idx >= len(parent._chunks):
                    raise StopAsyncIteration
                chunk = parent._chunks[self._idx]
                self._idx += 1
                parent.consumed_chunks += 1
                return chunk

            async def aclose(self) -> None:
                parent.iter_closed = True

        return _Iter()

    async def aclose(self) -> None:
        self.closed = True


class _StubAdaptiveTransport:
    def __init__(self, response: FetchResponse) -> None:
        self._response = response
        self.calls = 0

    async def fetch(self, url: str, **kwargs: Any) -> FetchResponse:
        self.calls += 1
        return FetchResponse(
            requested_url=self._response.requested_url,
            final_url=self._response.final_url,
            status_code=self._response.status_code,
            reason=self._response.reason,
            headers=dict(self._response.headers),
            body=self._response.body,
            content_type=self._response.content_type,
            profile=self._response.profile,
            transport=self._response.transport,
            http_version=self._response.http_version,
            elapsed_ms=self._response.elapsed_ms,
            retry_count=self._response.retry_count,
            proxy_used=self._response.proxy_used,
            redirect_chain=self._response.redirect_chain,
        )

    async def aclose(self) -> None:
        return None


# ---------------------------------------------------------------------------
# 1. HTTP 200 JS-challenge / CAPTCHA classification & false-positive guards
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "headers", "body", "expected_vendor"),
    [
        (
            "cf_mitigated_header_json",
            {"cf-mitigated": "challenge", "content-type": "application/json"},
            b'{"ok": false}',
            "cloudflare",
        ),
        (
            "cf_mitigated_header_oversize",
            {"cf-mitigated": "challenge", "content-type": "text/html"},
            b"<html>" + b"x" * 30_000 + b"</html>",
            "cloudflare",
        ),
        (
            "cf_challenge_platform_script",
            {"content-type": "text/html; charset=utf-8"},
            b'<html><body><script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script></body></html>',
            "cloudflare",
        ),
        (
            "cf_challenge_platform_form",
            {"content-type": "text/html"},
            b'<html><body><form action="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1?__cf_chl_f_tk=abc"></form></body></html>',
            "cloudflare",
        ),
        (
            "cf_challenge_platform_iframe",
            {"content-type": "text/html"},
            b'<html><body><iframe src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/test"></iframe></body></html>',
            "cloudflare",
        ),
        (
            "cf_chl_opt_script",
            {"content-type": "text/html"},
            b"<html><head><script>window._cf_chl_opt = {cvId: '3'};</script></head><body>Please wait</body></html>",
            "cloudflare",
        ),
        (
            "cf_title_with_cf_ray",
            {"content-type": "text/html", "cf-ray": "abc123-ORD"},
            b"<html><head><title>Just a moment...</title></head><body></body></html>",
            "cloudflare",
        ),
        (
            "cf_title_with_server_header",
            {"content-type": "text/html", "server": "cloudflare"},
            b"<html><head><title>Just a moment...</title></head><body>Checking...</body></html>",
            "cloudflare",
        ),
        (
            "cf_title_with_enable_js",
            {},
            b"<html><head><title>Just a moment...</title></head><body>Enable JavaScript and cookies to continue</body></html>",
            "cloudflare",
        ),
        (
            "cf_title_unicode_ellipsis_with_turnstile_script",
            {"content-type": "text/html"},
            b'<html><head><title>Just a moment\xe2\x80\xa6</title></head><body><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script></body></html>',
            "cloudflare",
        ),
        (
            "datadome_script",
            {"content-type": "text/html"},
            b'<html><body><script src="https://geo.captcha-delivery.com/captcha/?initialCid=123"></script></body></html>',
            "datadome",
        ),
        (
            "datadome_iframe",
            {"content-type": "text/html"},
            b'<html><body><iframe src="https://geo.captcha-delivery.com/captcha/"></iframe></body></html>',
            "datadome",
        ),
        (
            "datadome_co_captcha_script",
            {"content-type": "text/html"},
            b'<html><body><script src="https://datadome.co/captcha/sdk.js"></script></body></html>',
            "datadome",
        ),
        (
            "perimeterx_id_div",
            {"content-type": "text/html"},
            b'<html><body><div id="px-captcha"></div></body></html>',
            "perimeterx",
        ),
        (
            "perimeterx_class_div",
            {"content-type": "text/html"},
            b'<html><body><div class="box px-captcha"></div></body></html>',
            "perimeterx",
        ),
        (
            "perimeterx_appid_with_framing",
            {"content-type": "text/html"},
            b'<html><body><script>window._pxAppId = "PX123";</script><p>Verify you are human</p></body></html>',
            "perimeterx",
        ),
        (
            "perimeterx_script_src_with_framing",
            {"content-type": "text/html"},
            b'<html><body><script src="/static/px-captcha/main.js"></script><p>Press &amp; Hold</p></body></html>',
            "perimeterx",
        ),
        (
            "aws_waf_header_captcha_non_html",
            {"x-amzn-waf-action": "captcha", "content-type": "application/json"},
            b"",
            "aws_waf",
        ),
        (
            "aws_waf_header_challenge_oversize",
            {"x-amzn-waf-action": "challenge", "content-type": "text/plain"},
            b"z" * 30_000,
            "aws_waf",
        ),
        (
            "aws_waf_div",
            {"content-type": "text/html"},
            b'<html><body><div id="aws-waf-captcha"></div></body></html>',
            "aws_waf",
        ),
        (
            "aws_waf_integration_script",
            {"content-type": "text/html"},
            b"<html><body><script>window.gokuProps={};AwsWafIntegration.getToken();</script></body></html>",
            "aws_waf",
        ),
        (
            "turnstile_interstitial",
            {"content-type": "text/html"},
            b'<html><title>Security check</title><body><div class="cf-turnstile"></div><p>Verify you are human</p></body></html>',
            "cloudflare",
        ),
        (
            "recaptcha_interstitial_class",
            {"content-type": "text/html"},
            b'<html><body><h1>One more step</h1><div class="g-recaptcha" data-sitekey="abc"></div></body></html>',
            "recaptcha",
        ),
        (
            "recaptcha_interstitial_script",
            {"content-type": "text/html"},
            b'<html><head><script src="https://www.google.com/recaptcha/api.js"></script></head><body>Human verification required</body></html>',
            "recaptcha",
        ),
        (
            "hcaptcha_interstitial_class",
            {"content-type": "text/html"},
            b'<html><body><h1>Checking your browser</h1><div class="h-captcha"></div></body></html>',
            "hcaptcha",
        ),
        (
            "hcaptcha_interstitial_script",
            {"content-type": "text/html"},
            b'<html><head><script src="https://js.hcaptcha.com/1/api.js"></script></head><body>Confirm you are not a robot</body></html>',
            "hcaptcha",
        ),
    ],
)
def test_http_200_challenge_classification(
    name: str,
    headers: dict[str, str],
    body: bytes,
    expected_vendor: str,
) -> None:
    block = classify_response_block(200, headers, body)
    assert block.kind == "hard_challenge", name
    assert block.vendor == expected_vendor, name
    assert block.retryable is False
    assert block.hint == "use browser tool"


@pytest.mark.parametrize(
    ("name", "headers", "body"),
    [
        (
            "datadome_protected_header_only",
            {"content-type": "text/html", "x-datadome": "protected"},
            b"<html><title>Shop</title><body><h1>Welcome to our store</h1></body></html>",
        ),
        (
            "article_prose_mentions_markers",
            {"content-type": "text/html"},
            (
                b"<html><title>WAF Notes</title><body><p>Cloudflare uses window._cf_chl_opt, "
                b"/cdn-cgi/challenge-platform/, geo.captcha-delivery.com, px-captcha, "
                b"aws-waf-captcha, and g-recaptcha to defend sites.</p></body></html>"
            ),
        ),
        (
            "code_and_pre_markers_ignored",
            {"content-type": "text/html"},
            (
                b"<html><body><pre><code>window._cf_chl_opt = {};</code></pre>"
                b'<code><div id="px-captcha"></div></code>'
                b'<pre><div id="aws-waf-captcha"></div></pre>'
                b'<pre><script src="https://geo.captcha-delivery.com/captcha.js"></script></pre>'
                b"</body></html>"
            ),
        ),
        (
            "html_comment_markers_ignored",
            {"content-type": "text/html"},
            (
                b"<html><body><!-- <script>window._cf_chl_opt={};</script> "
                b'<div id="px-captcha"></div> --><h1>Docs</h1></body></html>'
            ),
        ),
        (
            "non_executable_json_script_ignored",
            {"content-type": "text/html"},
            (
                b'<html><body><script type="application/json">{"x":"window._cf_chl_opt"}</script>'
                b'<script type="application/ld+json">{"note":"geo.captcha-delivery.com"}</script></body></html>'
            ),
        ),
        (
            "normal_contact_form_recaptcha",
            {"content-type": "text/html"},
            (
                b"<html><title>Contact Us</title><body><form><h1>Send us a message</h1>"
                b'<input name="email"><div class="g-recaptcha" data-sitekey="x"></div>'
                b"<button>Submit</button></form></body></html>"
            ),
        ),
        (
            "normal_login_form_turnstile",
            {"content-type": "text/html"},
            (
                b'<html><title>Sign In</title><body><form><div class="cf-turnstile"></div>'
                b"<button>Log in</button></form></body></html>"
            ),
        ),
        (
            "normal_comment_form_hcaptcha",
            {"content-type": "text/html"},
            (
                b'<html><title>Comments</title><body><form><div class="h-captcha"></div>'
                b"<button>Post comment</button></form></body></html>"
            ),
        ),
        (
            "robotics_form_does_not_false_positive_on_robot_word",
            {"content-type": "text/html"},
            (
                b"<html><title>Robotics Kit</title><body><p>Buy our robot today!</p>"
                b'<div class="g-recaptcha"></div></body></html>'
            ),
        ),
        (
            "perimeterx_telemetry_appid_without_framing",
            {"content-type": "text/html"},
            b'<html><body><script>window._pxAppId = "PX12345";</script><h1>Normal Store</h1></body></html>',
        ),
        (
            "cf_title_phrase_in_blog_post",
            {"content-type": "text/html", "server": "cloudflare"},
            b"<html><title>Just a moment of your time</title><body><p>Newsletter signup</p></body></html>",
        ),
        (
            "cf_title_substring_in_blog_post",
            {"content-type": "text/html", "server": "cloudflare"},
            b"<html><title>How to fix the Just a moment... screen</title><body><main>Check your browser settings and update your browser before trying again.</main></body></html>",
        ),
        (
            "long_visible_article_with_recaptcha_and_framing",
            {"content-type": "text/html"},
            b"<html><body><h1>Article</h1><p>"
            + b"word " * 300
            + b'</p><p>Verify you are human</p><div class="g-recaptcha"></div></body></html>',
        ),
        (
            "oversize_body_over_25kb",
            {"content-type": "text/html"},
            b"<html><script>window._cf_chl_opt={};</script>" + b" " * (25 * 1024) + b"</html>",
        ),
        (
            "json_payload_with_challenge_strings",
            {"content-type": "application/json"},
            b'{"html": "<script>window._cf_chl_opt={};</script><div id=\\"px-captcha\\"></div>"}',
        ),
        (
            "plain_text_with_challenge_strings",
            {"content-type": "text/plain; charset=utf-8"},
            b'<script>window._cf_chl_opt={};</script><div id="aws-waf-captcha"></div>',
        ),
        (
            "pdf_with_challenge_strings",
            {"content-type": "application/pdf"},
            b"%PDF-1.7 window._cf_chl_opt geo.captcha-delivery.com",
        ),
        (
            "xml_with_challenge_strings",
            {"content-type": "application/xml"},
            b"<doc><script>window._cf_chl_opt={};</script></doc>",
        ),
        (
            "markdown_with_challenge_strings",
            {"content-type": "text/markdown"},
            b"# Notes\nwindow._cf_chl_opt\n",
        ),
    ],
)
def test_http_200_false_positive_guards(
    name: str,
    headers: dict[str, str],
    body: bytes,
) -> None:
    block = classify_response_block(200, headers, body)
    assert block.kind == "none", name


@pytest.mark.parametrize("status_code", [201, 204, 301, 302, 304])
def test_non_200_202_sub_400_statuses_remain_none(status_code: int) -> None:
    block = classify_response_block(
        status_code,
        {"cf-mitigated": "challenge", "content-type": "text/html"},
        b"<html><script>window._cf_chl_opt={};</script></html>",
    )
    assert block.kind == "none"


def test_existing_403_and_202_classification_preserved() -> None:
    dd_403 = classify_response_block(403, {"x-datadome": "protected"}, b"")
    assert dd_403.kind == "hard_challenge"
    assert dd_403.vendor == "datadome"

    aws_202 = classify_response_block(202, {}, b"<script>AwsWafIntegration.getToken()</script>")
    assert aws_202.kind == "hard_challenge"
    assert aws_202.vendor == "aws_waf"


async def test_extractor_http_200_challenge_returns_origin_error_without_retry() -> None:
    body = b"<html><head><title>Just a moment...</title><script>window._cf_chl_opt={};</script></head><body>Enable JavaScript and cookies to continue</body></html>"
    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/protected",
            final_url="https://example.com/protected",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html; charset=utf-8"},
            body=body,
            content_type="text/html; charset=utf-8",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(max_retries=3), transport=stub)  # type: ignore[arg-type]
    try:
        result = await extractor.extract_one("https://example.com/protected")
    finally:
        await extractor.aclose()

    assert stub.calls == 1
    assert result.error is not None
    assert ORIGIN_HTTP_ERROR_RE.match(result.error)
    assert result.error.startswith("HTTP 200 from origin: Cloudflare interactive challenge")
    assert "use browser tool" in result.error
    assert result.metadata is not None
    assert result.metadata.block_kind == "hard_challenge"
    assert result.metadata.block_vendor == "cloudflare"
    assert result.metadata.retry_count == 0


async def test_adaptive_transport_does_not_retry_http_200_hard_challenge() -> None:
    calls = 0

    class _FakeCurl:
        class pool:
            @staticmethod
            def is_in_active_close_context() -> bool:
                return False

        async def fetch(self, url: str, **kwargs: Any) -> FetchResponse:
            nonlocal calls
            calls += 1
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html"},
                body=b'<html><body><div id="px-captcha"></div></body></html>',
                content_type="text/html",
            )

        async def aclose(self) -> None:
            return None

    adaptive = AdaptiveTlsTransport(curl_transport=_FakeCurl())  # type: ignore[arg-type]
    resp = await adaptive.fetch(
        "https://example.com/px",
        config=_make_config(max_retries=3),
    )
    assert calls == 1
    assert resp.retry_count == 0
    assert resp.status_code == 200


async def test_extractor_security_article_with_challenge_mentions_extracts_cleanly() -> None:
    html = (
        b"<html><head><title>Understanding Modern WAF Interstitials</title></head>"
        b"<body><article><h1>Understanding Modern WAF Interstitials</h1>"
        b"<p>Cloudflare injects <code>window._cf_chl_opt</code> and loads "
        b"<code>/cdn-cgi/challenge-platform/</code> scripts on challenged responses.</p>"
        b"<pre><code>&lt;div id=\"px-captcha\"&gt;&lt;/div&gt;</code></pre>"
        b"<p>Other vendors include DataDome (geo.captcha-delivery.com) and AWS WAF.</p>"
        b"</article></body></html>"
    )
    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/blog/waf",
            final_url="https://example.com/blog/waf",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html; charset=utf-8"},
            body=html,
            content_type="text/html; charset=utf-8",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        result = await extractor.extract_one("https://example.com/blog/waf")
    finally:
        await extractor.aclose()

    assert result.error is None
    assert "Understanding Modern WAF Interstitials" in result.content
    assert result.metadata is not None
    assert result.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# 2. Chunk-split PDF magic sniffing & leading whitespace vs size limits
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("chunk_size", [1, 4])
@pytest.mark.parametrize(
    ("content_type", "send_cl", "leading_ws", "max_html_bytes", "max_pdf_bytes"),
    [
        ("application/octet-stream", False, b"\xef\xbb\xbf" + b" \t\r\n" * 10, 64, 4096),
        ("text/plain", False, b"\xef\xbb\xbf" + b" " * 140, 64, 4096),
        ("text/plain", True, b" " * 180, 64, 4096),
        ("application/octet-stream", True, b"\r\n" * 60, 40, 4096),
        ("application/octet-stream", False, b"\xef\xbb\xbf" + b" " * 150, 1024, 4096),
    ],
)
async def test_chunk_split_pdf_leading_ws_curl_cffi_stream(
    chunk_size: int,
    content_type: str,
    send_cl: bool,
    leading_ws: bytes,
    max_html_bytes: int,
    max_pdf_bytes: int,
) -> None:
    body = leading_ws + b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n" + b"a" * 1200
    headers = {"content-type": content_type}
    if send_cl:
        headers["content-length"] = str(len(body))
    cfg = _make_small_limit_config(max_html_bytes=max_html_bytes, max_pdf_bytes=max_pdf_bytes, enable_pdf=True)
    policy = _evaluate_response_headers(200, headers, cfg)
    rsp = _FakeStreamResponse(_split_chunks(body, chunk_size))
    transport = CurlCffiTransport()
    try:
        data = await transport._read_stream_bounded(
            rsp,
            config=cfg,
            status_code=200,
            header_policy=policy,
            deadline=time.monotonic() + 5.0,
            proxy_url=None,
            is_cancelled=None,
        )
    finally:
        await transport.aclose()

    assert data == body
    assert rsp.iter_closed is True


@pytest.mark.parametrize("chunk_size", [1, 4])
@pytest.mark.parametrize(
    ("content_type", "send_cl", "leading_ws", "max_html_bytes", "max_pdf_bytes"),
    [
        ("application/octet-stream", False, b"\xef\xbb\xbf" + b" \t\r\n" * 10, 64, 4096),
        ("text/plain", False, b"\xef\xbb\xbf" + b" " * 140, 64, 4096),
        ("text/plain", True, b" " * 180, 64, 4096),
        ("application/octet-stream", True, b"\r\n" * 60, 40, 4096),
        ("application/octet-stream", False, b"\xef\xbb\xbf" + b" " * 150, 1024, 4096),
    ],
)
async def test_chunk_split_pdf_leading_ws_curl_impersonate(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    chunk_size: int,
    content_type: str,
    send_cl: bool,
    leading_ws: bytes,
    max_html_bytes: int,
    max_pdf_bytes: int,
) -> None:
    body = leading_ws + b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n" + b"b" * 1200

    async def fake_exec(*argv: str, **kwargs: Any) -> _FakeProc:
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        hdr_lines = ["HTTP/1.1 200 OK", f"Content-Type: {content_type}"]
        if send_cl:
            hdr_lines.append(f"Content-Length: {len(body)}")
        hdr_path.write_bytes(("\r\n".join(hdr_lines) + "\r\n\r\n").encode("latin-1"))
        return _FakeProc(_split_chunks(body, chunk_size))

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    cfg = _make_small_limit_config(max_html_bytes=max_html_bytes, max_pdf_bytes=max_pdf_bytes, enable_pdf=True)
    adapter = CurlImpersonateTransport(binary_path=str(_make_fake_curl_bin(tmp_path)))
    resp = await adapter.fetch("http://127.0.0.1:80/split.pdf", config=cfg, env={})
    assert resp.status_code == 200
    assert resp.body == body


async def test_chunk_split_pdf_leading_ws_loopback_curl_cffi(make_server) -> None:
    body = b"\xef\xbb\xbf" + b" " * 120 + b"%PDF-1.7\n" + b"x" * 256

    def handler(req: BaseHTTPRequestHandler) -> None:
        req.send_response(200)
        req.send_header("Content-Type", "application/octet-stream")
        req.send_header("Transfer-Encoding", "chunked")
        req.send_header("Connection", "close")
        req.end_headers()
        for part in _split_chunks(body, 4):
            req.wfile.write(f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n")
            req.wfile.flush()
        req.wfile.write(b"0\r\n\r\n")
        req.wfile.flush()

    srv = make_server(handler)
    cfg = _make_small_limit_config(max_html_bytes=64, max_pdf_bytes=4096, enable_pdf=True)
    transport = CurlCffiTransport()
    try:
        resp = await transport.fetch(f"{srv.base_url}/ws.pdf", config=cfg)
        assert resp.status_code == 200
        assert resp.body == body
    finally:
        await transport.aclose()


@pytest.mark.parametrize("ws_len", [150, 1200])
async def test_whitespace_only_non_pdf_exceeding_max_html_bytes_raises_both_transports(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    ws_len: int,
) -> None:
    body = b" " * ws_len
    cfg = _make_small_limit_config(max_html_bytes=64, max_pdf_bytes=4096, enable_pdf=True)
    headers = {"content-type": "text/plain"}

    # CurlCffiTransport streaming helper
    policy = _evaluate_response_headers(200, headers, cfg)
    rsp = _FakeStreamResponse(_split_chunks(body, 8))
    cffi = CurlCffiTransport()
    try:
        with pytest.raises(ResponseTooLargeError) as exc_info:
            await cffi._read_stream_bounded(
                rsp,
                config=cfg,
                status_code=200,
                header_policy=policy,
                deadline=time.monotonic() + 5.0,
                proxy_url=None,
                is_cancelled=None,
            )
        assert exc_info.value.limit_bytes == 64
    finally:
        await cffi.aclose()

    # CurlImpersonateTransport
    async def fake_exec(*argv: str, **kwargs: Any) -> _FakeProc:
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        hdr_path.write_bytes(("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n").encode("latin-1"))
        return _FakeProc(_split_chunks(body, 8))

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    adapter = CurlImpersonateTransport(binary_path=str(_make_fake_curl_bin(tmp_path)))
    with pytest.raises(ResponseTooLargeError) as exc_info_ci:
        await adapter.fetch("http://127.0.0.1:80/ws.txt", config=cfg, env={})
    assert exc_info_ci.value.limit_bytes == 64


async def test_pdf_past_1024_scan_limit_and_defer_oversize_non_pdf() -> None:
    cfg = _make_small_limit_config(max_html_bytes=64, max_pdf_bytes=4096, enable_pdf=True)
    cffi = CurlCffiTransport()
    try:
        # %PDF- after 1024 leading spaces is outside ISO 32000-1 scan window.
        late_pdf = b" " * 1024 + b"%PDF-1.7\nbody"
        policy_octet = _evaluate_response_headers(200, {"content-type": "application/octet-stream"}, cfg)
        rsp_late = _FakeStreamResponse(_split_chunks(late_pdf, 16))
        with pytest.raises(BinaryContentAbortedError):
            await cffi._read_stream_bounded(
                rsp_late,
                config=cfg,
                status_code=200,
                header_policy=policy_octet,
                deadline=time.monotonic() + 5.0,
                proxy_url=None,
                is_cancelled=None,
            )

        # defer_oversize triggers once leading whitespace resolves to HTML.
        html_body = b" " * 80 + b"<html>hello</html>"
        policy_cl = _evaluate_response_headers(
            200,
            {"content-type": "text/plain", "content-length": str(len(html_body))},
            cfg,
        )
        assert policy_cl.defer_oversize is True
        rsp_html = _FakeStreamResponse(_split_chunks(html_body, 10))
        with pytest.raises(ResponseTooLargeError) as exc_info:
            await cffi._read_stream_bounded(
                rsp_html,
                config=cfg,
                status_code=200,
                header_policy=policy_cl,
                deadline=time.monotonic() + 5.0,
                proxy_url=None,
                is_cancelled=None,
            )
        assert exc_info.value.limit_bytes == 64
    finally:
        await cffi.aclose()


@pytest.mark.parametrize(
    ("magic_bytes", "expected_label"),
    [
        (b"\x89PNG\r\n\x1a\n" + b"\x00" * 2048, "png"),
        (b"PK\x03\x04" + b"\x00" * 2048, "zip"),
    ],
)
async def test_split_binary_magic_aborts_early_both_transports(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    magic_bytes: bytes,
    expected_label: str,
) -> None:
    cfg = _make_config(max_html_bytes=16384, max_pdf_bytes=16384, enable_pdf=True)
    chunks = _split_chunks(magic_bytes[:16], 1) + [magic_bytes[16:]]
    policy = _evaluate_response_headers(200, {"content-type": "text/plain"}, cfg)

    rsp = _FakeStreamResponse(chunks)
    cffi = CurlCffiTransport()
    try:
        with pytest.raises(BinaryContentAbortedError) as exc_info:
            await cffi._read_stream_bounded(
                rsp,
                config=cfg,
                status_code=200,
                header_policy=policy,
                deadline=time.monotonic() + 5.0,
                proxy_url=None,
                is_cancelled=None,
            )
        assert expected_label in exc_info.value.label
        assert rsp.consumed_chunks < len(chunks)
    finally:
        await cffi.aclose()

    created: list[_FakeProc] = []

    async def fake_exec(*argv: str, **kwargs: Any) -> _FakeProc:
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        hdr_path.write_bytes(("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n").encode("latin-1"))
        proc = _FakeProc(chunks)
        created.append(proc)
        return proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    adapter = CurlImpersonateTransport(binary_path=str(_make_fake_curl_bin(tmp_path)))
    with pytest.raises(BinaryContentAbortedError) as exc_info_ci:
        await adapter.fetch("http://127.0.0.1:80/blob", config=cfg, env={})
    assert expected_label in exc_info_ci.value.label
    assert created and created[0].killed is True
    assert created[0].reads_at_kill is not None
    assert created[0].reads_at_kill < len(chunks)


# ---------------------------------------------------------------------------
# 3. Redirect loops (A->A, A->B->A, chain > max_redirects)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("pattern", ["self", "cycle", "chain"])
async def test_redirect_loops_bounded_curl_cffi_and_extractor(make_server, pattern: str) -> None:
    hits = 0
    lock = threading.Lock()

    def handler(req: BaseHTTPRequestHandler) -> None:
        nonlocal hits
        with lock:
            hits += 1
        if pattern == "self":
            _send_bytes(req, 302, b"", [("Location", "/a")])
        elif pattern == "cycle":
            nxt = "/b" if req.path == "/a" else "/a"
            _send_bytes(req, 302, b"", [("Location", nxt)])
        else:
            step = int(req.path.lstrip("/")) if req.path.lstrip("/").isdigit() else 0
            _send_bytes(req, 302, b"", [("Location", f"/{step + 1}")])

    srv = make_server(handler)
    cfg = _make_config(max_redirects=3)
    transport = CurlCffiTransport()
    try:
        start_path = "/a" if pattern in {"self", "cycle"} else "/0"
        with pytest.raises(TooManyRedirectsError) as exc_info:
            await transport.fetch(f"{srv.base_url}{start_path}", config=cfg)
        assert exc_info.value.max_redirects == 3
        assert hits == 4
        assert len(exc_info.value.redirect_chain) == 3
    finally:
        await transport.aclose()

    # End-to-end TlsExtractor returns clean error result instead of raising.
    hits = 0
    extractor = TlsExtractor(config=cfg)
    try:
        res = await extractor.extract_one(f"{srv.base_url}{start_path}")
    finally:
        await extractor.aclose()
    assert res.error is not None
    assert "redirect" in res.error.lower()
    assert hits == 4


async def test_redirect_loop_bounded_curl_impersonate(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    calls = 0

    async def fake_exec(*argv: str, **kwargs: Any) -> _FakeProc:
        nonlocal calls
        calls += 1
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        hdr_path.write_bytes(("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:80/loop\r\n\r\n").encode("latin-1"))
        return _FakeProc([])

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    cfg = _make_config(max_redirects=2)
    adapter = CurlImpersonateTransport(binary_path=str(_make_fake_curl_bin(tmp_path)))
    with pytest.raises(TooManyRedirectsError) as exc_info:
        await adapter.fetch("http://127.0.0.1:80/loop", config=cfg, env={})
    assert calls == 3
    assert exc_info.value.max_redirects == 2


# ---------------------------------------------------------------------------
# 4. Cross-origin redirect hygiene & redirect-to-private-IP SSRF blocking
# ---------------------------------------------------------------------------


def test_cross_origin_header_stripping_unit() -> None:
    assert is_same_origin("https://example.com/a", "https://example.com:443/b") is True
    assert is_same_origin("https://example.com/a", "http://example.com/a") is False
    assert is_same_origin("https://example.com/a", "https://example.com:8443/a") is False
    assert is_same_origin("https://example.com/a", "https://other.example/a") is False

    raw = [
        ("Authorization", "Bearer tok-secret"),
        ("Cookie", "sid=cookie-secret"),
        ("X-Api-Key", "api-secret"),
        ("X-Auth-Token", "auth-secret"),
        ("Proxy-Authorization", "Basic cHJveHk="),
        ("Accept-Language", "en-US"),
    ]
    kept = dict(strip_cross_origin_headers(raw))
    assert kept == {"Accept-Language": "en-US"}


async def test_same_and_cross_origin_redirect_headers_curl_cffi(make_server) -> None:
    seen_target: dict[str, str] = {}
    seen_same: dict[str, str] = {}

    def target_handler(req: BaseHTTPRequestHandler) -> None:
        nonlocal seen_target
        seen_target = {k.lower(): v for k, v in req.headers.items()}
        _send_bytes(req, 200, b"cross-origin-ok", [("Content-Type", "text/plain")])

    target_srv = make_server(target_handler)

    def origin_handler(req: BaseHTTPRequestHandler) -> None:
        nonlocal seen_same
        if req.path == "/same-start":
            _send_bytes(req, 302, b"", [("Location", "/same-end")])
        elif req.path == "/same-end":
            seen_same = {k.lower(): v for k, v in req.headers.items()}
            _send_bytes(req, 200, b"same-origin-ok", [("Content-Type", "text/plain")])
        elif req.path == "/cross-start":
            _send_bytes(req, 302, b"", [("Location", f"{target_srv.base_url}/final")])

    origin_srv = make_server(origin_handler)
    sensitive = [
        ("Authorization", "Bearer auth-val"),
        ("Cookie", "session=cookie-val"),
        ("X-Api-Key", "key-val"),
        ("X-Auth-Token", "tok-val"),
        ("Proxy-Authorization", "Basic c2VjcmV0"),
        ("X-Custom-Safe", "keep-me"),
    ]
    cfg = _make_config()
    transport = CurlCffiTransport()
    try:
        resp_same = await transport.fetch(f"{origin_srv.base_url}/same-start", config=cfg, extra_headers=sensitive)
        assert resp_same.body == b"same-origin-ok"
        for hdr in ("authorization", "cookie", "x-api-key", "x-auth-token", "proxy-authorization", "x-custom-safe"):
            assert hdr in seen_same

        resp_cross = await transport.fetch(f"{origin_srv.base_url}/cross-start", config=cfg, extra_headers=sensitive)
        assert resp_cross.body == b"cross-origin-ok"
        for hdr in ("authorization", "cookie", "x-api-key", "x-auth-token", "proxy-authorization"):
            assert hdr not in seen_target
        assert seen_target.get("x-custom-safe") == "keep-me"
    finally:
        await transport.aclose()


@pytest.mark.parametrize(
    "private_target",
    [
        "http://127.0.0.1/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://[::1]/secret",
    ],
)
async def test_redirect_to_private_ip_blocked_mid_chain(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    private_target: str,
) -> None:
    calls = 0

    async def fake_exec(*argv: str, **kwargs: Any) -> _FakeProc:
        nonlocal calls
        calls += 1
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        hdr_path.write_bytes((f"HTTP/1.1 302 Found\r\nLocation: {private_target}\r\n\r\n").encode("latin-1"))
        return _FakeProc([])

    def resolver(host: str, port: int) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    cfg = _make_config(allow_private_urls=False)
    adapter = CurlImpersonateTransport(binary_path=str(_make_fake_curl_bin(tmp_path)))
    with pytest.raises(SSRFBlockedError):
        await adapter.fetch("https://public.example/start", config=cfg, resolver=resolver, env={})
    assert calls == 1


# ---------------------------------------------------------------------------
# 5. DNS rebinding, mixed public+private records & IP pinning
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("family", "private_ip"),
    [
        (socket.AF_INET, "127.0.0.1"),
        (socket.AF_INET, "10.0.0.1"),
        (socket.AF_INET, "169.254.169.254"),
        (socket.AF_INET6, "::ffff:127.0.0.1"),
        (socket.AF_INET6, "64:ff9b::10.0.0.1"),
    ],
)
async def test_mixed_public_and_private_dns_records_blocked(
    family: socket.AddressFamily,
    private_ip: str,
) -> None:
    def resolver(host: str, port: int) -> list[Any]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (family, socket.SOCK_STREAM, 6, "", (private_ip, port)),
        ]

    with pytest.raises(SSRFBlockedError):
        await resolve_and_validate_target(
            "https://dual.example/data",
            allow_private=False,
            resolver=resolver,
        )


async def test_dns_rebinding_between_hops_blocked_and_ip_pinned(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    hop_resolve_args: list[str] = []
    dns_calls = 0

    def rebinding_resolver(host: str, port: int) -> list[Any]:
        nonlocal dns_calls
        dns_calls += 1
        if dns_calls == 1:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    async def fake_exec(*argv: str, **kwargs: Any) -> _FakeProc:
        if "--resolve" in argv:
            hop_resolve_args.append(argv[argv.index("--resolve") + 1])
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        hdr_path.write_bytes(("HTTP/1.1 302 Found\r\nLocation: https://rebind.example/step2\r\n\r\n").encode("latin-1"))
        return _FakeProc([])

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    cfg = _make_config(allow_private_urls=False)
    adapter = CurlImpersonateTransport(binary_path=str(_make_fake_curl_bin(tmp_path)))
    with pytest.raises(SSRFBlockedError):
        await adapter.fetch("https://rebind.example/step1", config=cfg, resolver=rebinding_resolver, env={})

    assert dns_calls == 2
    assert hop_resolve_args == ["rebind.example:443:93.184.216.34"]


async def test_curl_cffi_passes_pinned_resolve_entry() -> None:
    from curl_cffi.const import CurlOpt

    captured_kwargs: list[dict[str, Any]] = []

    class _FakeSession:
        def __init__(self, **kwargs: Any) -> None:
            captured_kwargs.append(kwargs)

        async def request(self, *args: Any, **kwargs: Any) -> Any:
            class _Headers:
                def multi_items(self) -> list[tuple[str, str]]:
                    return [("content-type", "text/plain")]

            class _Resp:
                status_code = 200
                reason = "OK"
                http_version = 2
                headers = _Headers()

                def aiter_content(self) -> AsyncIterator[bytes]:
                    async def _gen() -> AsyncIterator[bytes]:
                        yield b"pinned-ok"

                    return _gen()

                async def aclose(self) -> None:
                    return None

            return _Resp()

        async def close(self) -> None:
            return None

    def resolver(host: str, port: int) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    transport = CurlCffiTransport()
    cfg = _make_config(allow_private_urls=False)
    try:
        from tls_extract import transport as transport_mod

        orig_session = transport_mod.AsyncSession
        transport_mod.AsyncSession = _FakeSession
        try:
            resp = await transport.fetch(
                "https://pinned.example/ok",
                config=cfg,
                profile=resolve_profile("chrome"),
                resolver=resolver,
            )
        finally:
            transport_mod.AsyncSession = orig_session
    finally:
        await transport.aclose()

    assert resp.body == b"pinned-ok"
    assert captured_kwargs
    assert captured_kwargs[0]["curl_options"][CurlOpt.RESOLVE] == ["pinned.example:443:93.184.216.34"]


# ---------------------------------------------------------------------------
# 6. Abrupt stream drops, mid-stream timeouts & clean retry/cleanup
# ---------------------------------------------------------------------------


async def test_abrupt_drop_mid_body_retries_and_recovers_without_leaks(make_server) -> None:
    attempts = 0
    lock = threading.Lock()

    def handler(req: BaseHTTPRequestHandler) -> None:
        nonlocal attempts
        with lock:
            attempts += 1
            current = attempts
        if current == 1:
            req.send_response(200)
            req.send_header("Content-Type", "text/plain")
            req.send_header("Content-Length", "5000")
            req.send_header("Connection", "close")
            req.end_headers()
            req.wfile.write(b"partial-data")
            req.wfile.flush()
            req.connection.close()
            return
        _send_bytes(req, 200, b"recovered-body", [("Content-Type", "text/plain")])

    srv = make_server(handler)
    cfg = _make_config(max_retries=1)
    transport = AdaptiveTlsTransport()
    try:
        resp = await transport.fetch(f"{srv.base_url}/flaky", config=cfg)
        assert resp.body == b"recovered-body"
        assert resp.retry_count == 1
        assert attempts == 2
    finally:
        await transport.aclose()
    assert transport.active_loops() == []


async def test_mid_stream_timeout_aborts_cleanly_without_hanging(make_server) -> None:
    release = threading.Event()

    def handler(req: BaseHTTPRequestHandler) -> None:
        req.send_response(200)
        req.send_header("Content-Type", "text/plain")
        req.send_header("Content-Length", "1024")
        req.send_header("Connection", "close")
        req.end_headers()
        try:
            req.wfile.write(b"hello")
            req.wfile.flush()
            release.wait(timeout=3.0)
        except OSError:
            return

    srv = make_server(handler)
    cfg = _make_config(read_timeout_s=0.15, total_timeout_s=0.4, max_retries=0)
    transport = CurlCffiTransport()
    start = time.monotonic()
    try:
        with pytest.raises(TransportTimeoutError):
            await transport.fetch(f"{srv.base_url}/stall", config=cfg)
    finally:
        release.set()
        await transport.aclose()
    assert time.monotonic() - start < 2.0


async def test_curl_impersonate_nonzero_exit_redacts_secrets(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    proxy_secret = "proxyPass9876"
    proxy_url = f"http://alice:{proxy_secret}@proxy.internal:8080"

    async def fake_exec(*argv: str, **kwargs: Any) -> _FakeProc:
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        hdr_path.write_bytes(("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n").encode("latin-1"))
        return _FakeProc(
            [b"partial"],
            stderr_chunks=[f"curl: (18) transfer closed via {proxy_url} ({proxy_secret})".encode()],
            returncode=18,
        )

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    cfg = _make_config(proxy=proxy_url)
    adapter = CurlImpersonateTransport(binary_path=str(_make_fake_curl_bin(tmp_path)))
    with pytest.raises(TransportError) as exc_info:
        await adapter.fetch("http://127.0.0.1:80/drop", config=cfg, proxy_url=proxy_url, env={})
    assert proxy_secret not in str(exc_info.value)


# ---------------------------------------------------------------------------
# 7. Early binary abort across MIME types
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("content_type", "payload"),
    [
        ("video/mp4", b"\x00\x00\x00\x18ftypisom" + b"v" * 200_000),
        ("audio/mpeg", b"ID3\x03\x00\x00\x00" + b"a" * 200_000),
        ("application/zip", b"PK\x03\x04" + b"z" * 200_000),
        ("image/png", b"\x89PNG\r\n\x1a\n" + b"p" * 200_000),
        ("application/octet-stream", b"\x01\x02\x03\x04" + b"b" * 200_000),
    ],
)
async def test_early_binary_abort_does_not_consume_full_body(
    content_type: str,
    payload: bytes,
) -> None:
    cfg = _make_config(max_html_bytes=500_000, max_pdf_bytes=500_000, enable_pdf=True)
    if content_type == "application/octet-stream":
        policy = _evaluate_response_headers(200, {"content-type": content_type}, cfg)
        rsp = _FakeStreamResponse(_split_chunks(payload, 64))
        cffi = CurlCffiTransport()
        try:
            with pytest.raises(BinaryContentAbortedError):
                await cffi._read_stream_bounded(
                    rsp,
                    config=cfg,
                    status_code=200,
                    header_policy=policy,
                    deadline=time.monotonic() + 5.0,
                    proxy_url=None,
                    is_cancelled=None,
                )
        finally:
            await cffi.aclose()
        assert rsp.consumed_chunks == 1
    else:
        with pytest.raises(BinaryContentAbortedError):
            _evaluate_response_headers(200, {"content-type": content_type}, cfg)


# ---------------------------------------------------------------------------
# 8. End-to-end secret & proxy redaction
# ---------------------------------------------------------------------------


async def test_safe_config_summary_and_extract_result_redaction(
    caplog: pytest.LogCaptureFixture,
) -> None:
    proxy_secret = "cfgTopSecret777"
    hdr_secret = "bearerHeaderSecret888"
    url_secret = "urlInlineSecret999"

    cfg = _make_config(
        proxy=f"http://svc:{proxy_secret}@proxy.example:3128",
        fallback_proxy=f"http://fb:{proxy_secret}@fb.example:3128",
        domain_rules=(
            DomainRule(
                pattern="api.example.com",
                headers=(("Authorization", f"Bearer {hdr_secret}"),),
                proxy=f"http://rule:{proxy_secret}@rule.example:3128",
            ),
        ),
    )
    summary_json = json.dumps(safe_config_summary(cfg))
    assert proxy_secret not in summary_json
    assert hdr_secret not in summary_json

    class _FailingTransport:
        def __init__(self) -> None:
            self.calls: list[str] = []

        async def fetch(self, url: str, **kwargs: Any) -> FetchResponse:
            self.calls.append(url)
            raise TransportError(
                f"Failed fetching https://alice:{url_secret}@example.com/secret-path "
                f"via http://svc:{proxy_secret}@proxy.example:3128"
            )

        async def aclose(self) -> None:
            return None

    # (a) Embedded-credential URL rejected upfront before calling transport.
    precheck_transport = _FailingTransport()
    extractor_a = TlsExtractor(config=cfg, transport=precheck_transport)  # type: ignore[arg-type]
    with caplog.at_level(logging.DEBUG):
        try:
            res_a = await extractor_a.extract_one(f"https://alice:{url_secret}@example.com/path")
        finally:
            await extractor_a.aclose()
    assert precheck_transport.calls == []
    assert res_a.error is not None
    assert url_secret not in json.dumps(res_a.to_hermes_dict())
    assert url_secret not in caplog.text

    # (b) Valid URL invokes transport.fetch() and redacts error/metadata/logs.
    caplog.clear()
    failing_transport = _FailingTransport()
    extractor_b = TlsExtractor(config=cfg, transport=failing_transport)  # type: ignore[arg-type]
    with caplog.at_level(logging.DEBUG):
        try:
            res_b = await extractor_b.extract_one("https://example.com/secret-path")
        finally:
            await extractor_b.aclose()
    assert failing_transport.calls == ["https://example.com/secret-path"]
    assert res_b.error is not None
    payload_b = res_b.to_hermes_dict()
    assert url_secret not in json.dumps(payload_b)
    assert proxy_secret not in json.dumps(payload_b)
    assert url_secret not in caplog.text
    assert proxy_secret not in caplog.text


async def test_provider_extract_redacts_secrets_and_logs(caplog: pytest.LogCaptureFixture) -> None:
    url_secret = "provUrlSecret123"
    proxy_secret = "provProxySecret456"

    class _FakeExtractor:
        def __init__(self, config: ExtractConfig) -> None:
            self.config = config

        async def extract_many(self, urls: list[str], **kwargs: Any) -> list[ExtractResult]:
            return [
                ExtractResult(
                    url="https://example.com/target",
                    error=(
                        f"upstream failed for https://u:{url_secret}@example.com/secret "
                        f"via http://p:{proxy_secret}@proxy.local:8080"
                    ),
                    metadata=ExtractMetadata(
                        source_url=urls[0],
                        final_url="https://example.com/target",
                        status_code=502,
                        proxy_used=True,
                    ),
                )
            ]

        async def aclose(self) -> None:
            return None

    cfg = _make_config(proxy=f"http://p:{proxy_secret}@proxy.local:8080")
    provider = TlsExtractProvider(config=cfg, extractor_factory=_FakeExtractor)
    with caplog.at_level(logging.DEBUG):
        results = await provider.extract([f"https://u:{url_secret}@example.com/secret"])
    await provider.aclose()

    blob = json.dumps(results) + "\n" + caplog.text
    assert url_secret not in blob
    assert proxy_secret not in blob


def test_cli_doctor_fetch_setup_redact_secrets(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    proxy_secret = "cliProxySecret321"
    hdr_secret = "cliHeaderSecret654"
    url_secret = "cliUrlSecret987"
    proxy_url = f"http://bob:{proxy_secret}@proxy.internal:3128"

    cfg_path = tmp_path / "tls.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "proxy": proxy_url,
                "domain_rules": [
                    {
                        "pattern": "example.com",
                        "headers": {"Authorization": f"Bearer {hdr_secret}"},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    hermes_cfg_path = tmp_path / "hermes.yaml"
    hermes_cfg_path.write_text("{}", encoding="utf-8")
    env = {"HTTPS_PROXY": proxy_url}

    # doctor (offline)
    out, err = io.StringIO(), io.StringIO()
    code = cli.run_cli(["doctor", "--config", str(cfg_path), "--json"], stdout=out, stderr=err, env=env)
    assert code == 0
    combined = out.getvalue() + err.getvalue()
    assert proxy_secret not in combined
    assert hdr_secret not in combined

    # setup (dry-run preview against tmp_path)
    out_s, err_s = io.StringIO(), io.StringIO()
    code_s = cli.run_cli(
        [
            "setup",
            "--config",
            str(cfg_path),
            "--hermes-config",
            str(hermes_cfg_path),
            "--dry-run",
            "--json",
        ],
        stdout=out_s,
        stderr=err_s,
        env=env,
    )
    assert code_s == 0
    combined_s = out_s.getvalue() + err_s.getvalue()
    assert proxy_secret not in combined_s
    assert hdr_secret not in combined_s

    # fetch (mocked extractor returning redacted/unredacted error text)
    class _FakeFetchExtractor:
        def __init__(self, config: ExtractConfig, **kwargs: Any) -> None:
            self.config = config

        async def extract_one(self, url: str, **kwargs: Any) -> ExtractResult:
            safe_host = urlsplit(url).hostname or "example.com"
            return ExtractResult(
                url=f"https://{safe_host}/",
                error=f"Fetch error for {url} via {proxy_url} with token {hdr_secret}",
                metadata=ExtractMetadata(
                    source_url=f"https://{safe_host}/",
                    final_url=f"https://{safe_host}/",
                    status_code=502,
                ),
            )

        async def extract_many(self, urls: list[str], **kwargs: Any) -> list[ExtractResult]:
            return [await self.extract_one(url, **kwargs) for url in urls]

        async def __aenter__(self) -> Self:
            return self

        async def __aexit__(self, *exc: object) -> None:
            await self.aclose()

        async def aclose(self) -> None:
            return None

    monkeypatch.setattr(cli, "TlsExtractor", _FakeFetchExtractor)
    out_f, err_f = io.StringIO(), io.StringIO()
    code_f = cli.run_cli(
        [
            "fetch",
            f"https://alice:{url_secret}@example.com/page",
            "--config",
            str(cfg_path),
            "--json",
        ],
        stdout=out_f,
        stderr=err_f,
        env=env,
    )
    assert code_f != 0
    combined_f = out_f.getvalue() + err_f.getvalue()
    assert proxy_secret not in combined_f
    assert hdr_secret not in combined_f
    assert url_secret not in combined_f


# ---------------------------------------------------------------------------
# 9. Hardening regressions (WAF scripts, hidden/void tags, Turnstile, PDF bounds, forms)
# ---------------------------------------------------------------------------


def _build_minimal_pdf(text: str = "Office hours") -> bytes:
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode("latin-1")
    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii")
            + stream
            + b"\nendstream\nendobj\n"
        ),
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        (
            f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(out)


@pytest.mark.parametrize(
    ("name", "body"),
    [
        (
            "cloudflare_jsd_background_script",
            (
                b"<html><head><title>Library</title></head><body>"
                b"<article><h1>Office hours</h1>"
                b"<p>Our library is open from Monday to Friday.</p></article>"
                b'<script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js" defer></script>'
                b"</body></html>"
            ),
        ),
        (
            "aws_waf_background_token_script",
            (
                b"<html><head><title>Library</title></head><body>"
                b"<article><h1>Office hours</h1>"
                b"<p>Our library is open from Monday to Friday.</p></article>"
                b'<script src="https://abc.edge.sdk.awswaf.com/challenge.js"></script>'
                b"<script>AwsWafIntegration.getToken();</script>"
                b"</body></html>"
            ),
        ),
        (
            "datadome_on_real_article_without_framing",
            (
                b"<html><body><article><h1>Office hours</h1>"
                b"<p>Our library is open from Monday to Friday.</p></article>"
                b'<script src="https://geo.captcha-delivery.com/captcha.js"></script>'
                b"</body></html>"
            ),
        ),
        (
            "perimeterx_on_real_article_without_framing",
            (
                b"<html><body><article><h1>Office hours</h1>"
                b"<p>Our library is open from Monday to Friday.</p></article>"
                b'<div id="px-captcha"></div>'
                b"</body></html>"
            ),
        ),
    ],
)
async def test_background_waf_scripts_on_normal_pages_not_flagged(
    name: str,
    body: bytes,
) -> None:
    block = classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, body)
    assert block.kind == "none", name

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/hours",
            final_url="https://example.com/hours",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html; charset=utf-8"},
            body=body,
            content_type="text/html; charset=utf-8",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/hours")
    finally:
        await extractor.aclose()

    assert res.error is None, name
    assert "Office hours" in res.content, name
    assert "Monday to Friday" in res.content, name
    assert res.metadata is not None
    assert res.metadata.block_kind == "none"


@pytest.mark.parametrize(
    ("name", "body", "expected_kind", "expected_vendor"),
    [
        (
            "hidden_span_please_wait_in_contact_form",
            (
                b'<html><body><form><label>Email<input type="email" name="email"></label>'
                b'<div class="g-recaptcha"></div><button>Send message</button>'
                b"<span hidden>Please wait</span></form></body></html>"
            ),
            "none",
            "",
        ),
        (
            "visible_bare_please_wait_in_contact_form",
            (
                b'<html><body><form><div class="g-recaptcha"></div>'
                b"<button>Send message</button><span>Please wait</span></form></body></html>"
            ),
            "none",
            "",
        ),
        (
            "template_inert_px_captcha",
            b'<html><body><template id="dialog"><div id="px-captcha"></div></template></body></html>',
            "none",
            "",
        ),
        (
            "display_none_aws_waf_captcha",
            b'<html><body><div style="display: none"><div id="aws-waf-captcha"></div></div></body></html>',
            "none",
            "",
        ),
        (
            "aria_hidden_px_captcha",
            b'<html><body><div aria-hidden="true"><div id="px-captcha"></div></div></body></html>',
            "none",
            "",
        ),
        (
            "void_input_hidden_does_not_leak_to_following_widget",
            b'<html><body><input type="hidden" name="csrf" value="1"><div id="px-captcha"></div></body></html>',
            "hard_challenge",
            "perimeterx",
        ),
        (
            "void_br_hidden_does_not_leak_to_following_widget",
            b'<html><body><br hidden><div id="px-captcha"></div></body></html>',
            "hard_challenge",
            "perimeterx",
        ),
        (
            "unclosed_p_inside_hidden_div_does_not_leak",
            b'<html><body><div hidden><p>Hidden note</div><div id="px-captcha"></div></body></html>',
            "hard_challenge",
            "perimeterx",
        ),
        (
            "cf_challenge_form_id_still_flagged",
            b'<html><body><form id="challenge-form" action="/verify"></form></body></html>',
            "hard_challenge",
            "cloudflare",
        ),
    ],
)
def test_hidden_template_and_void_element_handling(
    name: str,
    body: bytes,
    expected_kind: str,
    expected_vendor: str,
) -> None:
    block = classify_response_block(200, {"content-type": "text/html"}, body)
    assert block.kind == expected_kind, name
    assert block.vendor == expected_vendor, name


@pytest.mark.parametrize(
    "phrase",
    [
        "Verify that you are human",
        "Verify you're human",
        "Verify you\u2019re human",
        "Please verify you are a human",
    ],
)
async def test_turnstile_natural_human_verification_phrasings(phrase: str) -> None:
    html = (
        f'<html><body><h1>{phrase}</h1><div class="cf-turnstile"></div></body></html>'
    ).encode()
    block = classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, html)
    assert block.kind == "hard_challenge"
    assert block.vendor == "cloudflare"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/check",
            final_url="https://example.com/check",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html; charset=utf-8"},
            body=html,
            content_type="text/html; charset=utf-8",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(max_retries=2), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/check")
    finally:
        await extractor.aclose()

    assert stub.calls == 1
    assert res.error is not None
    assert ORIGIN_HTTP_ERROR_RE.match(res.error)
    assert res.metadata is not None
    assert res.metadata.block_kind == "hard_challenge"
    assert res.metadata.block_vendor == "cloudflare"


@pytest.mark.parametrize(
    ("leading_spaces", "expected_is_pdf"),
    [
        (1019, True),
        (1020, False),
        (1024, False),
    ],
)
async def test_pdf_magic_1024_boundary_consistent_across_transports_and_extractor(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    leading_spaces: int,
    expected_is_pdf: bool,
) -> None:
    body = b" " * leading_spaces + _build_minimal_pdf("Office hours")
    assert is_pdf_magic_prefix(body) is expected_is_pdf
    assert is_pdf_response("text/plain", body) is expected_is_pdf

    cfg = _make_config(max_html_bytes=4096, max_pdf_bytes=1024, enable_pdf=True)
    headers = {"content-type": "text/plain"}

    # CurlCffiTransport
    policy = _evaluate_response_headers(200, headers, cfg)
    rsp = _FakeStreamResponse(_split_chunks(body, 64))
    cffi = CurlCffiTransport()
    try:
        if expected_is_pdf:
            with pytest.raises(ResponseTooLargeError) as exc_info:
                await cffi._read_stream_bounded(
                    rsp,
                    config=cfg,
                    status_code=200,
                    header_policy=policy,
                    deadline=time.monotonic() + 5.0,
                    proxy_url=None,
                    is_cancelled=None,
                )
            assert exc_info.value.limit_bytes == 1024
        else:
            data = await cffi._read_stream_bounded(
                rsp,
                config=cfg,
                status_code=200,
                header_policy=policy,
                deadline=time.monotonic() + 5.0,
                proxy_url=None,
                is_cancelled=None,
            )
            assert data == body
    finally:
        await cffi.aclose()

    # CurlImpersonateTransport
    async def fake_exec(*argv: str, **kwargs: Any) -> _FakeProc:
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        hdr_path.write_bytes(("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n").encode("latin-1"))
        return _FakeProc(_split_chunks(body, 64))

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    adapter = CurlImpersonateTransport(binary_path=str(_make_fake_curl_bin(tmp_path)))
    if expected_is_pdf:
        with pytest.raises(ResponseTooLargeError) as exc_info_ci:
            await adapter.fetch("http://127.0.0.1:80/boundary.pdf", config=cfg, env={})
        assert exc_info_ci.value.limit_bytes == 1024
    else:
        resp = await adapter.fetch("http://127.0.0.1:80/boundary.txt", config=cfg, env={})
        assert resp.body == body


async def test_pipeline_defense_in_depth_rejects_oversize_pdf_without_parsing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _must_not_parse(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("extract_pdf must never be called for oversize PDF")

    monkeypatch.setattr(pipeline, "extract_pdf", _must_not_parse)
    pdf_body = _build_minimal_pdf("Big PDF") + b" " * 1024
    assert len(pdf_body) > 1024

    cfg = _make_config(max_html_bytes=4096, max_pdf_bytes=1024, enable_pdf=True)
    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/big.pdf",
            final_url="https://example.com/big.pdf",
            status_code=200,
            reason="OK",
            headers={"content-type": "application/pdf"},
            body=pdf_body,
            content_type="application/pdf",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=cfg, transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/big.pdf")
    finally:
        await extractor.aclose()

    assert res.error == f"Response body exceeds limit ({len(pdf_body)} > 1024 bytes)"


def test_classify_response_block_str_uses_utf8_byte_length() -> None:
    body_str = "<html><script>window._cf_chl_opt={};</script><!--" + ("文" * 10_000) + "--></html>"
    body_bytes = body_str.encode("utf-8")
    assert len(body_str) < 25 * 1024
    assert len(body_bytes) >= 25 * 1024

    block_str = classify_response_block(200, {"content-type": "text/html"}, body_str)
    block_bytes = classify_response_block(200, {"content-type": "text/html"}, body_bytes)
    assert block_str == block_bytes
    assert block_str.kind == "none"


@pytest.mark.parametrize("chunk_size", [1, 4096])
async def test_http_404_pdf_prefix_never_upgrades_limit_or_aborts_magic(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    chunk_size: int,
) -> None:
    body = b" " * 15 + b"%PDF-1.7\n" + b"e" * 1500
    cfg = _make_config(max_html_bytes=1024, max_pdf_bytes=8192, enable_pdf=True)
    headers = {"content-type": "text/plain"}

    policy = _evaluate_response_headers(404, headers, cfg)
    rsp = _FakeStreamResponse(_split_chunks(body, chunk_size))
    cffi = CurlCffiTransport()
    try:
        with pytest.raises(ResponseTooLargeError) as exc_info:
            await cffi._read_stream_bounded(
                rsp,
                config=cfg,
                status_code=404,
                header_policy=policy,
                deadline=time.monotonic() + 5.0,
                proxy_url=None,
                is_cancelled=None,
            )
        assert exc_info.value.limit_bytes == 1024
    finally:
        await cffi.aclose()

    async def fake_exec(*argv: str, **kwargs: Any) -> _FakeProc:
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        hdr_path.write_bytes(("HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n\r\n").encode("latin-1"))
        return _FakeProc(_split_chunks(body, chunk_size))

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    adapter = CurlImpersonateTransport(binary_path=str(_make_fake_curl_bin(tmp_path)))
    with pytest.raises(ResponseTooLargeError) as exc_info_ci:
        await adapter.fetch("http://127.0.0.1:80/missing.txt", config=cfg, env={})
    assert exc_info_ci.value.limit_bytes == 1024


@pytest.mark.parametrize(
    ("name", "body", "expected_kind", "expected_vendor"),
    [
        (
            "article_mentioning_access_denied_with_contact_form_recaptcha",
            (
                b"<html><body>"
                b"<article><h1>Troubleshooting Access Denied</h1>"
                b"<p>Check your API key permissions and retry the request.</p></article>"
                b'<form><label>Email<input type="email" name="email"></label>'
                b'<div class="g-recaptcha"></div><button>Contact support</button></form>'
                b"</body></html>"
            ),
            "none",
            "",
        ),
        (
            "article_mentioning_access_denied_with_aws_waf_background_script",
            (
                b"<html><body>"
                b"<article><h1>Troubleshooting Access Denied</h1>"
                b"<p>Check your API key permissions and retry the request.</p></article>"
                b'<script src="https://abc.edge.sdk.awswaf.com/challenge.js"></script>'
                b"<script>AwsWafIntegration.getToken();</script>"
                b"</body></html>"
            ),
            "none",
            "",
        ),
        (
            "main_wrapped_turnstile_interstitial_still_flagged",
            (
                b"<html><body><main><h1>Just a moment...</h1>"
                b"<p>example.com needs to review the security of your connection before proceeding.</p>"
                b'<div class="cf-turnstile"></div></main></body></html>'
            ),
            "hard_challenge",
            "cloudflare",
        ),
    ],
)
def test_article_user_form_and_main_turnstile_guards(
    name: str,
    body: bytes,
    expected_kind: str,
    expected_vendor: str,
) -> None:
    block = classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, body)
    assert block.kind == expected_kind, name
    assert block.vendor == expected_vendor, name


# ---------------------------------------------------------------------------
# 10. Hardening regressions (Unicode prose, AWS SDK, forms, JSD form, bounds)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "body", "expected_snippet"),
    [
        (
            "russian_article_aws_waf_background",
            (
                "<html><body>"
                "<article>Библиотека открыта с понедельника по пятницу. "
                "В выходные дни читальный зал закрыт.</article>"
                '<script src="https://abc.edge.sdk.awswaf.com/challenge.js"></script>'
                "<script>AwsWafIntegration.getToken();</script>"
                "</body></html>"
            ).encode(),
            "Библиотека открыта",
        ),
        (
            "russian_non_article_cf_jsd",
            (
                "<html><body>"
                "<main><h1>Часы работы</h1>"
                "<p>Библиотека открыта с понедельника по пятницу для всех посетителей города.</p></main>"
                '<script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js" defer></script>'
                "</body></html>"
            ).encode(),
            "Часы работы",
        ),
        (
            "chinese_article_aws_waf_background",
            (
                "<html><body>"
                "<article>图书馆周一至周五开放欢迎大家前来阅读和借阅书籍</article>"
                '<script src="https://abc.edge.sdk.awswaf.com/challenge.js"></script>'
                "<script>AwsWafIntegration.getToken();</script>"
                "</body></html>"
            ).encode(),
            "图书馆周一至周五开放",
        ),
        (
            "japanese_non_article_aws_waf_background",
            (
                "<html><body>"
                "<main><h1>営業時間</h1>"
                "<p>当図書館は月曜日から金曜日まで午前九時から午後五時まで開館しています。皆さまのご来館をお待ちしております。</p></main>"
                '<script src="https://abc.edge.sdk.awswaf.com/challenge.js"></script>'
                "<script>AwsWafIntegration.getToken();</script>"
                "</body></html>"
            ).encode(),
            "当図書館は月曜日から金曜日まで",
        ),
    ],
)
async def test_unicode_multilingual_pages_with_background_waf_not_flagged(
    name: str,
    body: bytes,
    expected_snippet: str,
) -> None:
    block = classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, body)
    assert block.kind == "none", name

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/i18n",
            final_url="https://example.com/i18n",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html; charset=utf-8"},
            body=body,
            content_type="text/html; charset=utf-8",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/i18n")
    finally:
        await extractor.aclose()

    assert res.error is None, name
    assert expected_snippet in res.content, name
    assert res.metadata is not None
    assert res.metadata.block_kind == "none"


@pytest.mark.parametrize(
    ("name", "body", "expected_kind", "expected_vendor"),
    [
        (
            "short_main_cf_jsd_no_article",
            (
                b"<html><body><main><h1>Office hours</h1><p>Open Mon-Fri</p></main>"
                b'<script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js" defer></script>'
                b"</body></html>"
            ),
            "none",
            "",
        ),
        (
            "jsd_form_action_not_flagged",
            b'<html><body><form action="/cdn-cgi/challenge-platform/h/g/jsd/oneshot"></form></body></html>',
            "none",
            "",
        ),
        (
            "short_main_aws_waf_passive_sdk",
            (
                b"<html><body><main><h1>Office hours</h1><p>Monday to Friday</p></main>"
                b'<script src="https://abc.edge.sdk.awswaf.com/challenge.js"></script>'
                b"<script>AwsWafIntegration.getToken();</script></body></html>"
            ),
            "none",
            "",
        ),
        (
            "long_non_article_aws_waf_passive_sdk",
            (
                b"<html><body><main><h1>Office hours</h1>"
                b"<p>Our neighborhood library is open Monday through Friday from nine until five.</p></main>"
                b'<script src="https://abc.edge.sdk.awswaf.com/challenge.js"></script>'
                b"<script>AwsWafIntegration.getToken();</script></body></html>"
            ),
            "none",
            "",
        ),
        (
            "aws_waf_captcha_sdk_shell_still_flagged",
            b"<html><body><script>AwsWafCaptcha.renderCaptcha(el);</script></body></html>",
            "hard_challenge",
            "aws_waf",
        ),
        (
            "aws_waf_integration_with_framing_short_shell_flagged",
            (
                b"<html><body><h1>Security check</h1>"
                b'<script src="https://abc.edge.sdk.awswaf.com/challenge.js"></script>'
                b"<script>AwsWafIntegration.getToken();</script></body></html>"
            ),
            "hard_challenge",
            "aws_waf",
        ),
        (
            "aws_waf_gokuprops_with_framing_flagged",
            (
                b"<html><body><h1>Verify you are human</h1>"
                b"<script>window.gokuProps={};AwsWafIntegration.getToken();</script></body></html>"
            ),
            "hard_challenge",
            "aws_waf",
        ),
    ],
)
def test_non_article_jsd_and_aws_waf_sdk_guards(
    name: str,
    body: bytes,
    expected_kind: str,
    expected_vendor: str,
) -> None:
    block = classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, body)
    assert block.kind == expected_kind, name
    assert block.vendor == expected_vendor, name



async def test_short_main_aws_waf_passive_sdk_extracts_cleanly() -> None:
    body = (
        b"<html><body><main><h1>Office hours</h1><p>Monday to Friday</p></main>"
        b'<script src="https://abc.edge.sdk.awswaf.com/challenge.js"></script>'
        b"<script>AwsWafIntegration.getToken();</script></body></html>"
    )
    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/office-hours",
            final_url="https://example.com/office-hours",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html; charset=utf-8"},
            body=body,
            content_type="text/html; charset=utf-8",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/office-hours")
    finally:
        await extractor.aclose()

    assert res.error is None
    assert "Office hours" in res.content
    assert "Monday to Friday" in res.content
    assert res.metadata is not None
    assert res.metadata.block_kind == "none"


@pytest.mark.parametrize(
    ("name", "body", "expected_kind", "expected_vendor"),
    [
        (
            "input_default_type_without_article",
            (
                b"<html><body><form><h1>Subscribe to our newsletter</h1>"
                b'<label>Email<input name="email"></label>'
                b'<p>Verify you are human</p><div class="g-recaptcha"></div>'
                b"<button>Subscribe</button></form></body></html>"
            ),
            "none",
            "",
        ),
        (
            "input_type_text_without_article",
            (
                b"<html><body><form><h1>Subscribe</h1>"
                b'<label>Email<input type="text" name="email"></label>'
                b'<p>Verify you are human</p><div class="g-recaptcha"></div>'
                b"<button>Subscribe</button></form></body></html>"
            ),
            "none",
            "",
        ),
        (
            "input_type_email_without_article",
            (
                b"<html><body><form><h1>Subscribe</h1>"
                b'<label>Email<input type="email" name="email"></label>'
                b'<p>Verify you are human</p><div class="g-recaptcha"></div>'
                b"<button>Subscribe</button></form></body></html>"
            ),
            "none",
            "",
        ),
        (
            "textarea_without_article",
            (
                b"<html><body><form><h1>Feedback</h1>"
                b'<textarea name="msg"></textarea>'
                b'<p>Verify you are human</p><div class="g-recaptcha"></div>'
                b"<button>Send</button></form></body></html>"
            ),
            "none",
            "",
        ),
        (
            "select_without_article",
            (
                b"<html><body><form><h1>Register</h1>"
                b'<select name="country"><option>US</option></select>'
                b'<p>Verify you are human</p><div class="g-recaptcha"></div>'
                b"<button>Continue</button></form></body></html>"
            ),
            "none",
            "",
        ),
        (
            "standalone_captcha_form_hidden_and_submit_flagged",
            (
                b"<html><body><form><h1>Security check</h1>"
                b'<input type="hidden" name="token" value="abc">'
                b'<div class="cf-turnstile"></div>'
                b'<input type="submit" value="Continue"></form></body></html>'
            ),
            "hard_challenge",
            "cloudflare",
        ),
    ],
)
def test_user_form_controls_vs_standalone_captcha_form(
    name: str,
    body: bytes,
    expected_kind: str,
    expected_vendor: str,
) -> None:
    block = classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, body)
    assert block.kind == expected_kind, name
    assert block.vendor == expected_vendor, name



@pytest.mark.parametrize(
    ("visible_chars", "expected_kind"),
    [
        (1200, "hard_challenge"),
        (1201, "none"),
    ],
)
def test_challenge_form_visible_char_boundary(visible_chars: int, expected_kind: str) -> None:
    body = f'<html><body><form id="challenge-form" action="/verify"></form><p>{"a" * visible_chars}</p></body></html>'.encode()
    block = classify_response_block(200, {"content-type": "text/html"}, body)
    assert block.kind == expected_kind


# ---------------------------------------------------------------------------
# 11. Hardening regressions (user forms + AWS, non-UTF-8, CJK boundaries)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "field_html"),
    [
        ("default_text_input_with_aws_waf", '<label>Email<input name="email"></label>'),
        ("type_text_input_with_aws_waf", '<label>Email<input type="text" name="email"></label>'),
        ("type_email_input_with_aws_waf", '<label>Email<input type="email" name="email"></label>'),
        ("textarea_with_aws_waf", '<textarea name="message"></textarea>'),
        ("select_with_aws_waf", '<select name="country"><option>US</option></select>'),
    ],
)
async def test_user_form_with_aws_waf_background_sdk_not_blocked(
    name: str,
    field_html: str,
) -> None:
    body = (
        f"<html><body><form><h1>Subscribe to our newsletter</h1>{field_html}"
        '<p>Verify you are human</p><div class="g-recaptcha"></div>'
        "<button>Subscribe</button></form>"
        '<script src="https://abc.edge.sdk.awswaf.com/challenge.js"></script>'
        "<script>AwsWafIntegration.getToken();</script></body></html>"
    ).encode()
    block = classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, body)
    assert block.kind == "none", name

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/newsletter",
            final_url="https://example.com/newsletter",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html; charset=utf-8"},
            body=body,
            content_type="text/html; charset=utf-8",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/newsletter")
    finally:
        await extractor.aclose()

    assert res.error is None, name
    assert "Subscribe" in res.content, name
    assert res.metadata is not None
    assert res.metadata.block_kind == "none"


@pytest.mark.parametrize(
    ("name", "html", "encoding", "content_type", "expected_snippet"),
    [
        (
            "utf8_mixed_access_denied_aws_waf",
            (
                "<html><body>"
                "<article><h1>Troubleshooting Access Denied</h1>"
                "<p>Проверьте разрешения ключа и повторите запрос.</p></article>"
                '<script src="https://abc.edge.sdk.awswaf.com/challenge.js"></script>'
                "<script>AwsWafIntegration.getToken();</script>"
                "</body></html>"
            ),
            "utf-8",
            "text/html; charset=utf-8",
            "Проверьте разрешения ключа",
        ),
        (
            "windows_1251_mixed_access_denied_aws_waf",
            (
                "<html><body>"
                "<article><h1>Troubleshooting Access Denied</h1>"
                "<p>Проверьте разрешения ключа и повторите запрос.</p></article>"
                '<script src="https://abc.edge.sdk.awswaf.com/challenge.js"></script>'
                "<script>AwsWafIntegration.getToken();</script>"
                "</body></html>"
            ),
            "windows-1251",
            "text/html; charset=windows-1251",
            "Проверьте разрешения ключа",
        ),
        (
            "windows_1251_header_russian_article_datadome",
            (
                "<html><body>"
                "<article><h1>Часы работы</h1>"
                "<p>Библиотека открыта с понедельника по пятницу.</p></article>"
                '<script src="https://geo.captcha-delivery.com/captcha.js"></script>'
                "</body></html>"
            ),
            "windows-1251",
            "text/html; charset=windows-1251",
            "Библиотека открыта",
        ),
        (
            "windows_1251_meta_charset_russian_article_datadome",
            (
                '<html><head><meta charset="windows-1251"></head><body>'
                "<article><h1>Часы работы</h1>"
                "<p>Библиотека открыта с понедельника по пятницу.</p></article>"
                '<script src="https://geo.captcha-delivery.com/captcha.js"></script>'
                "</body></html>"
            ),
            "windows-1251",
            "text/html",
            "Библиотека открыта",
        ),
    ],
)
async def test_non_utf8_charset_decoded_before_prose_counting(
    name: str,
    html: str,
    encoding: str,
    content_type: str,
    expected_snippet: str,
) -> None:
    body = html.encode(encoding)
    block = classify_response_block(200, {"content-type": content_type}, body)
    assert block.kind == "none", name

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/ru",
            final_url="https://example.com/ru",
            status_code=200,
            reason="OK",
            headers={"content-type": content_type},
            body=body,
            content_type=content_type,
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/ru")
    finally:
        await extractor.aclose()

    assert res.error is None, name
    assert expected_snippet in res.content, name
    assert res.metadata is not None
    assert res.metadata.block_kind == "none"


@pytest.mark.parametrize("bad_charset", ["base64", "does-not-exist"])
def test_non_text_or_invalid_charset_falls_back_to_utf8(bad_charset: str) -> None:
    body = b'<html><body><div id="px-captcha"></div></body></html>'
    block = classify_response_block(200, {"content-type": f"text/html; charset={bad_charset}"}, body)
    assert block.kind == "hard_challenge"
    assert block.vendor == "perimeterx"


@pytest.mark.parametrize(
    ("name", "body", "expected_kind", "expected_vendor"),
    [
        (
            "russian_article_active_px",
            (
                "<html><body><article>Библиотека открыта с понедельника по пятницу.</article>"
                '<div id="px-captcha"></div></body></html>'
            ).encode(),
            "none",
            "",
        ),
        (
            "russian_non_article_active_datadome",
            (
                "<html><body><main><h1>Часы работы</h1>"
                "<p>Библиотека открыта с понедельника по пятницу для всех посетителей города.</p></main>"
                '<script src="https://geo.captcha-delivery.com/captcha.js"></script>'
                "</body></html>"
            ).encode(),
            "none",
            "",
        ),
        (
            "chinese_article_ge_8_cjk_active_px",
            (
                "<html><body><article>图书馆周一至周五正常开放</article>"
                '<div id="px-captcha"></div></body></html>'
            ).encode(),
            "none",
            "",
        ),
        (
            "chinese_article_lt_8_cjk_active_px",
            (
                "<html><body><article>请稍候</article>"
                '<div id="px-captcha"></div></body></html>'
            ).encode(),
            "hard_challenge",
            "perimeterx",
        ),
        (
            "chinese_non_article_ge_25_cjk_active_datadome",
            (
                "<html><body><main>"
                "<p>图书馆周一至周五上午九点至下午五点正常开放欢迎大家前来阅读和借阅书籍</p></main>"
                '<script src="https://geo.captcha-delivery.com/captcha.js"></script>'
                "</body></html>"
            ).encode(),
            "none",
            "",
        ),
        (
            "chinese_non_article_lt_25_cjk_active_datadome",
            (
                "<html><body><main><p>请开启验证继续</p></main>"
                '<script src="https://geo.captcha-delivery.com/captcha.js"></script>'
                "</body></html>"
            ).encode(),
            "hard_challenge",
            "datadome",
        ),
    ],
)
def test_multilingual_prose_boundaries_with_active_vendor_signals(
    name: str,
    body: bytes,
    expected_kind: str,
    expected_vendor: str,
) -> None:
    block = classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, body)
    assert block.kind == expected_kind, name
    assert block.vendor == expected_vendor, name


# ---------------------------------------------------------------------------
# 12. Hardening regressions (structured charset sniffing & NUL/web codecs)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "html", "content_type"),
    [
        (
            "meta_inside_html_comment_before_windows_1251",
            (
                '<html><head><!-- <meta charset="utf-8"> -->'
                '<meta charset="windows-1251"></head><body>'
                "<article><h1>Часы работы</h1>"
                "<p>Библиотека открыта с понедельника по пятницу.</p></article>"
                '<script src="https://geo.captcha-delivery.com/captcha.js"></script>'
                "</body></html>"
            ),
            "text/html",
        ),
        (
            "meta_inside_script_before_windows_1251",
            (
                '<html><head><script>var s=\'<meta charset="utf-8">\';</script>'
                '<meta charset="windows-1251"></head><body>'
                "<article><h1>Часы работы</h1>"
                "<p>Библиотека открыта с понедельника по пятницу.</p></article>"
                '<script src="https://geo.captcha-delivery.com/captcha.js"></script>'
                "</body></html>"
            ),
            "text/html",
        ),
        (
            "meta_inside_template_before_windows_1251",
            (
                '<html><head><template><meta charset="utf-8"></template>'
                '<meta charset="windows-1251"></head><body>'
                "<article><h1>Часы работы</h1>"
                "<p>Библиотека открыта с понедельника по пятницу.</p></article>"
                '<script src="https://geo.captcha-delivery.com/captcha.js"></script>'
                "</body></html>"
            ),
            "text/html",
        ),
        (
            "meta_description_charset_before_windows_1251",
            (
                '<html><head><meta name="description" content="charset=utf-8">'
                '<meta charset="windows-1251"></head><body>'
                "<article><h1>Часы работы</h1>"
                "<p>Библиотека открыта с понедельника по пятницу.</p></article>"
                '<script src="https://geo.captcha-delivery.com/captcha.js"></script>'
                "</body></html>"
            ),
            "text/html",
        ),
        (
            "quoted_header_param_before_real_windows_1251_charset",
            (
                "<html><body>"
                "<article><h1>Часы работы</h1>"
                "<p>Библиотека открыта с понедельника по пятницу.</p></article>"
                '<script src="https://geo.captcha-delivery.com/captcha.js"></script>'
                "</body></html>"
            ),
            'text/html; note="abc; charset=utf-8"; charset=windows-1251',
        ),
    ],
)
async def test_charset_sniffing_ignores_comments_inert_tags_and_quoted_params(
    name: str,
    html: str,
    content_type: str,
) -> None:
    body = html.encode("windows-1251")
    block = classify_response_block(200, {"content-type": content_type}, body)
    assert block.kind == "none", name

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/ru-cp1251",
            final_url="https://example.com/ru-cp1251",
            status_code=200,
            reason="OK",
            headers={"content-type": content_type},
            body=body,
            content_type=content_type,
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/ru-cp1251")
    finally:
        await extractor.aclose()

    assert res.error is None, name
    assert "Библиотека открыта" in res.content, name
    assert res.metadata is not None
    assert res.metadata.block_kind == "none"


@pytest.mark.parametrize(
    ("status_code", "headers", "expected_kind"),
    [
        (200, {"content-type": 'text/html; charset="utf8\x00"'}, "none"),
        (202, {"content-type": 'text/html; charset="utf8\x00"'}, "none"),
        (404, {"content-type": 'text/html; charset="utf8\x00"'}, "origin_error"),
        (
            200,
            {"content-type": 'text/html; charset="utf8\x00"', "cf-mitigated": "challenge"},
            "hard_challenge",
        ),
    ],
)
def test_embedded_nul_charset_does_not_raise(
    status_code: int,
    headers: dict[str, str],
    expected_kind: str,
) -> None:
    block = classify_response_block(status_code, headers, b"<p>Hello world.</p>")
    assert block.kind == expected_kind


async def test_embedded_nul_charset_extractor_succeeds() -> None:
    ct = 'text/html; charset="utf8\x00"'
    body = b"<html><body><article><h1>Hello</h1><p>World content here.</p></article></body></html>"
    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/nul-cs",
            final_url="https://example.com/nul-cs",
            status_code=200,
            reason="OK",
            headers={"content-type": ct},
            body=body,
            content_type=ct,
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/nul-cs")
    finally:
        await extractor.aclose()

    assert res.error is None
    assert "World content here" in res.content


@pytest.mark.parametrize(
    "non_web_codec",
    ["rot_13", "idna", "punycode", "unicode_escape", "base64"],
)
def test_non_web_codecs_rejected_and_fall_back_to_utf8(non_web_codec: str) -> None:
    body = b'<html><body><div id="px-captcha"></div></body></html>'
    block = classify_response_block(200, {"content-type": f"text/html; charset={non_web_codec}"}, body)
    assert block.kind == "hard_challenge"
    assert block.vendor == "perimeterx"


# ---------------------------------------------------------------------------
# 13. Hardening regressions (XML/wide encodings, truncation, noscript, inputs)
# ---------------------------------------------------------------------------


async def test_xhtml_xml_decl_windows_1251_article_not_blocked() -> None:
    html = (
        '<?xml version="1.0" encoding="windows-1251"?>'
        '<html xmlns="http://www.w3.org/1999/xhtml">'
        "<head><title>Часы работы</title></head>"
        "<body><article>Библиотека открыта с понедельника по пятницу.</article>"
        '<div id="px-captcha"></div></body></html>'
    )
    body = html.encode("windows-1251")
    ct = "application/xhtml+xml"
    block = classify_response_block(200, {"content-type": ct}, body)
    assert block.kind == "none"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/ru.xhtml",
            final_url="https://example.com/ru.xhtml",
            status_code=200,
            reason="OK",
            headers={"content-type": ct},
            body=body,
            content_type=ct,
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/ru.xhtml")
    finally:
        await extractor.aclose()

    assert res.error is None
    assert "Библиотека открыта" in res.content
    assert res.metadata is not None
    assert res.metadata.block_kind == "none"



@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"])
def test_bomless_wide_encodings_classify_challenges_and_articles(encoding: str) -> None:
    challenge_html = '<html><body><div id="px-captcha"></div></body></html>'.encode(encoding)
    block = classify_response_block(200, {"content-type": "text/html"}, challenge_html)
    assert block.kind == "hard_challenge"
    assert block.vendor == "perimeterx"

    article_html = (
        "<html><body>"
        "<article><h1>Часы работы</h1>"
        "<p>Библиотека открыта с понедельника по пятницу.</p></article>"
        '<div id="px-captcha"></div></body></html>'
    ).encode(encoding)
    article_block = classify_response_block(200, {"content-type": "text/html"}, article_html)
    assert article_block.kind == "none"


@pytest.mark.parametrize("globe_offset", [32764, 32766, 32768])
async def test_http_202_utf16le_split_surrogate_at_preview_boundary(globe_offset: int) -> None:
    prefix = "<script>AwsWafIntegration.getToken();</script>"
    prefix_bytes = prefix.encode("utf-16-le")
    pad_chars = (globe_offset - len(prefix_bytes)) // 2
    assert pad_chars >= 0
    html = prefix + ("a" * pad_chars) + "🌍" + ("b" * 16)
    body = html.encode("utf-16-le")
    assert len(body) > 32768
    ct = "text/html; charset=utf-16le"

    block = classify_response_block(202, {"content-type": ct}, body)
    assert block.kind == "hard_challenge"
    assert block.vendor == "aws_waf"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/waf-202",
            final_url="https://example.com/waf-202",
            status_code=202,
            reason="Accepted",
            headers={"content-type": ct},
            body=body,
            content_type=ct,
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(max_retries=2), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/waf-202")
    finally:
        await extractor.aclose()

    assert stub.calls == 1
    assert res.error is not None
    assert ORIGIN_HTTP_ERROR_RE.match(res.error)
    assert res.metadata is not None
    assert res.metadata.block_kind == "hard_challenge"
    assert res.metadata.block_vendor == "aws_waf"


async def test_noscript_ignored_while_active_widget_outside_flagged() -> None:
    benign = b'<html><body><p>Office hours</p><noscript><div class="px-captcha"></div></noscript></body></html>'
    assert classify_response_block(200, {"content-type": "text/html"}, benign).kind == "none"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/noscript",
            final_url="https://example.com/noscript",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=benign,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/noscript")
    finally:
        await extractor.aclose()

    assert res.error is None
    assert "Office hours" in res.content
    assert res.metadata is not None
    assert res.metadata.block_kind == "none"

    active = b'<html><body><p>Office hours</p><div class="px-captcha"></div></body></html>'
    active_block = classify_response_block(200, {"content-type": "text/html"}, active)
    assert active_block.kind == "hard_challenge"
    assert active_block.vendor == "perimeterx"


@pytest.mark.parametrize("input_type", ["radio", "checkbox", "range", "color"])
async def test_non_text_user_input_types_not_misclassified_as_captcha(input_type: str) -> None:
    body = (
        "<html><body><form><h1>Choose a day for our next meeting</h1>"
        f'<label><input type="{input_type}" name="opt" value="mon">Monday</label>'
        '<p>Verify you are human</p><div class="g-recaptcha"></div>'
        "<button>Vote</button></form></body></html>"
    ).encode()
    assert classify_response_block(200, {"content-type": "text/html"}, body).kind == "none"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/poll",
            final_url="https://example.com/poll",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/poll")
    finally:
        await extractor.aclose()

    assert res.error is None
    assert "Choose a day" in res.content
    assert res.metadata is not None
    assert res.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# 14. Hardening regressions (PDF magic vs HTML, HTML5 optional end tags)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "headers"),
    [
        ("pdf_missing_content_type", {}),
        ("pdf_mislabeled_text_html", {"content-type": "text/html; charset=utf-8"}),
        ("pdf_application_pdf", {"content-type": "application/pdf"}),
    ],
)
async def test_pdf_bytes_with_challenge_form_text_not_flagged(
    name: str,
    headers: dict[str, str],
) -> None:
    pdf_body = _build_minimal_pdf('Example: <form id="challenge-form"></form>')
    block = classify_response_block(200, headers, pdf_body)
    assert block.kind == "none", name

    ct = headers.get("content-type", "")
    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/example.pdf",
            final_url="https://example.com/example.pdf",
            status_code=200,
            reason="OK",
            headers=headers,
            body=pdf_body,
            content_type=ct,
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/example.pdf")
    finally:
        await extractor.aclose()

    assert res.error is None, name
    assert "challenge-form" in res.content, name
    assert res.metadata is not None
    assert res.metadata.block_kind == "none"


def test_explicit_cf_mitigated_header_still_wins_over_pdf_bytes() -> None:
    pdf_body = _build_minimal_pdf("Normal PDF text")
    block = classify_response_block(
        200,
        {"content-type": "text/html", "cf-mitigated": "challenge"},
        pdf_body,
    )
    assert block.kind == "hard_challenge"
    assert block.vendor == "cloudflare"


@pytest.mark.parametrize(
    ("name", "body", "expected_snippet", "expected_kind"),
    [
        (
            "hidden_p_implicit_close_by_p_with_radio",
            (
                b"<html><body><form><h1>Vote for a day</h1>"
                b'<p>Verify you are human</p><div class="g-recaptcha"></div>'
                b'<p hidden>Please wait\n<p><input type="radio" name="day">Monday</p>'
                b"</form></body></html>"
            ),
            "Vote for a day",
            "none",
        ),
        (
            "hidden_p_explicit_close_with_radio",
            (
                b"<html><body><form><h1>Vote for a day</h1>"
                b'<p>Verify you are human</p><div class="g-recaptcha"></div>'
                b'<p hidden>Please wait</p><p><input type="radio" name="day">Monday</p>'
                b"</form></body></html>"
            ),
            "Vote for a day",
            "none",
        ),
        (
            "hidden_p_implicit_close_by_article_with_px",
            (
                '<html><body><div class="px-captcha"></div>'
                "<p hidden>Note\n<article>Библиотека открыта с понедельника по пятницу.</article>"
                "</body></html>"
            ).encode(),
            "Библиотека открыта",
            "none",
        ),
        (
            "hidden_p_explicit_close_before_article_with_px",
            (
                '<html><body><div class="px-captcha"></div>'
                "<p hidden>Note</p><article>Библиотека открыта с понедельника по пятницу.</article>"
                "</body></html>"
            ).encode(),
            "Библиотека открыта",
            "none",
        ),
        (
            "unclosed_inline_span_inside_hidden_p_before_article",
            (
                '<html><body><div class="px-captcha"></div>'
                "<p hidden><span>Note\n<article>Библиотека открыта с понедельника по пятницу.</article>"
                "</body></html>"
            ).encode(),
            "Библиотека открыта",
            "none",
        ),
        (
            "ancestor_div_close_closes_hidden_p_before_article",
            (
                '<html><body><div class="px-captcha"></div>'
                "<div><p hidden>Note</div>"
                "<article>Библиотека открыта с понедельника по пятницу.</article>"
                "</body></html>"
            ).encode(),
            "Библиотека открыта",
            "none",
        ),
        (
            "unclosed_hidden_li_before_li_with_radio",
            (
                b"<html><body><form><h1>Vote</h1>"
                b'<p>Verify you are human</p><div class="g-recaptcha"></div>'
                b'<ul><li hidden>Note\n<li><input type="radio" name="day">Monday</li></ul>'
                b"</form></body></html>"
            ),
            "Vote",
            "none",
        ),
        (
            "template_scope_barrier_keeps_px_captcha_ignored",
            b'<html><body><template><p>x<div id="px-captcha"></div></template></body></html>',
            "",
            "none",
        ),
    ],
)
async def test_html5_optional_end_tags_and_scope_barriers(
    name: str,
    body: bytes,
    expected_snippet: str,
    expected_kind: str,
) -> None:
    block = classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, body)
    assert block.kind == expected_kind, name

    if expected_snippet:
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/optional-end",
                final_url="https://example.com/optional-end",
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html; charset=utf-8"},
                body=body,
                content_type="text/html; charset=utf-8",
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/optional-end")
        finally:
            await extractor.aclose()

        assert res.error is None, name
        assert expected_snippet in res.content, name
        assert res.metadata is not None
        assert res.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# 15. Hardening regressions (HTML5 table/colgroup & undeclared cp1251)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "body", "expected_snippet"),
    [
        (
            "hidden_tr_unclosed_td_before_tr_radio",
            (
                b"<html><body><form><h1>Vote</h1>"
                b'<p>Verify you are human</p><div class="g-recaptcha"></div>'
                b'<table><tr hidden><td>Note<tr><td><input type="radio" name="day">Monday</td></tr></table>'
                b"</form></body></html>"
            ),
            "Vote",
        ),
        (
            "hidden_tr_unclosed_th_before_tr_radio",
            (
                b"<html><body><form><h1>Vote</h1>"
                b'<p>Verify you are human</p><div class="g-recaptcha"></div>'
                b'<table><tr hidden><th>Header<tr><td><input type="radio" name="day">Monday</td></tr></table>'
                b"</form></body></html>"
            ),
            "Vote",
        ),
        (
            "hidden_colgroup_before_tr_radio",
            (
                b"<html><body><form><h1>Vote</h1>"
                b'<p>Verify you are human</p><div class="g-recaptcha"></div>'
                b'<table><colgroup hidden><col><tr><td><input type="radio" name="day">Monday</td></tr></table>'
                b"</form></body></html>"
            ),
            "Vote",
        ),
        (
            "explicit_td_tr_close_control",
            (
                b"<html><body><form><h1>Vote</h1>"
                b'<p>Verify you are human</p><div class="g-recaptcha"></div>'
                b'<table><tr hidden><td>Note</td></tr><tr><td><input type="radio" name="day">Monday</td></tr></table>'
                b"</form></body></html>"
            ),
            "Vote",
        ),
    ],
)
async def test_table_and_colgroup_optional_end_tags(
    name: str,
    body: bytes,
    expected_snippet: str,
) -> None:
    # Default markupever (html5ever) path.
    assert classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, body).kind == "none", name
    parsed = policy._parse_interstitial_html(body.decode("utf-8"))
    assert parsed is not None and parsed.has_user_form is True, name

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/table-poll",
            final_url="https://example.com/table-poll",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html; charset=utf-8"},
            body=body,
            content_type="text/html; charset=utf-8",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/table-poll")
    finally:
        await extractor.aclose()

    assert res.error is None, name
    assert expected_snippet in res.content, name
    assert res.metadata is not None
    assert res.metadata.block_kind == "none"


async def test_undeclared_windows_1251_russian_article_detected_via_charset_normalizer() -> None:
    html = (
        "<html><body>"
        "<article><h1>Часы работы</h1>"
        "<p>Библиотека открыта с понедельника по пятницу. "
        "В выходные дни читальный зал закрыт для посетителей.</p></article>"
        '<div id="px-captcha"></div>'
        "</body></html>"
    )
    body = html.encode("windows-1251")
    block = classify_response_block(200, {"content-type": "text/html"}, body)
    assert block.kind == "none"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/ru-undeclared",
            final_url="https://example.com/ru-undeclared",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/ru-undeclared")
    finally:
        await extractor.aclose()

    assert res.error is None
    assert "Библиотека открыта" in res.content
    assert res.metadata is not None
    assert res.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# 16. Hardening regressions (form controls in pre/code, contenteditable, offload)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "control_html", "expected_user_form", "expected_kind"),
    [
        (
            "pre_textarea",
            '<pre><textarea name="message"></textarea></pre>',
            True,
            "none",
        ),
        (
            "pre_input",
            "<pre><input></pre>",
            True,
            "none",
        ),
        (
            "code_input",
            '<code><input name="q"></code>',
            True,
            "none",
        ),
        (
            "contenteditable_true",
            '<div role="textbox" contenteditable="true"></div>',
            True,
            "none",
        ),
        (
            "contenteditable_bare",
            "<div contenteditable></div>",
            True,
            "none",
        ),
        (
            "contenteditable_plaintext_only",
            '<div contenteditable="plaintext-only"></div>',
            True,
            "none",
        ),
        (
            "contenteditable_false_control",
            '<div contenteditable="false"></div>',
            False,
            "hard_challenge",
        ),
        (
            "escaped_inputs_in_pre_control",
            "<pre>&lt;input&gt; &lt;textarea&gt;</pre>",
            False,
            "hard_challenge",
        ),
    ],
)
async def test_form_controls_inside_pre_code_and_contenteditable(
    name: str,
    control_html: str,
    expected_user_form: bool,
    expected_kind: str,
) -> None:
    body = (
        f"<html><body><form><h1>Leave a comment</h1>{control_html}"
        '<p>Verify you are human</p><div class="g-recaptcha"></div>'
        "<button>Post comment</button></form></body></html>"
    ).encode()
    assert classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, body).kind == expected_kind, name
    parsed = policy._parse_interstitial_html(body.decode("utf-8"))
    assert parsed is not None and parsed.has_user_form is expected_user_form, name

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/comment",
            final_url="https://example.com/comment",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html; charset=utf-8"},
            body=body,
            content_type="text/html; charset=utf-8",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/comment")
    finally:
        await extractor.aclose()

    if expected_kind == "none":
        assert res.error is None, name
        assert "Leave a comment" in res.content, name
        assert res.metadata is not None
        assert res.metadata.block_kind == "none"
    else:
        assert res.error is not None, name
        assert ORIGIN_HTTP_ERROR_RE.match(res.error), name
        assert res.metadata is not None
        assert res.metadata.block_kind == "hard_challenge"


async def test_http_200_markupever_parse_never_runs_on_event_loop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import markupever

    loop_tid = threading.get_ident()
    calls: list[tuple[int, bool]] = []
    orig_parse = markupever.parse

    def spy_parse(html: str, *args: Any, **kwargs: Any) -> Any:
        calls.append((len(html), threading.get_ident() == loop_tid))
        return orig_parse(html, *args, **kwargs)

    monkeypatch.setattr(markupever, "parse", spy_parse)

    # 1. Normal 22,815-byte table HTML: zero event-loop calls, at most 1 worker-thread parse total.
    table_body = b"<table>" + b"<tr><td>1<td>2<td>3" * 1200 + b"</table>"
    assert len(table_body) == 22815
    stub_table = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/table",
            final_url="https://example.com/table",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html; charset=utf-8"},
            body=table_body,
            content_type="text/html; charset=utf-8",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub_table)  # type: ignore[arg-type]
    try:
        res_table = await extractor.extract_one("https://example.com/table")
    finally:
        await extractor.aclose()

    assert res_table.error is None
    assert all(not on_loop for _, on_loop in calls)
    assert len(calls) <= 1

    # 2. HTTP 200 Cloudflare/Turnstile challenge HTML: zero event-loop calls, runs on worker thread.
    calls.clear()
    chal_body = (
        b"<html><head><title>Just a moment...</title></head>"
        b'<body><div class="cf-turnstile"></div></body></html>'
    )
    stub_chal = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/cf",
            final_url="https://example.com/cf",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html; charset=utf-8"},
            body=chal_body,
            content_type="text/html; charset=utf-8",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor_chal = TlsExtractor(config=_make_config(max_retries=2), transport=stub_chal)  # type: ignore[arg-type]
    try:
        res_chal = await extractor_chal.extract_one("https://example.com/cf")
    finally:
        await extractor_chal.aclose()

    assert stub_chal.calls == 1
    assert calls and all(not on_loop for _, on_loop in calls)
    assert res_chal.error is not None
    assert ORIGIN_HTTP_ERROR_RE.match(res_chal.error)
    assert "use browser tool" in res_chal.error
    assert res_chal.metadata is not None
    assert res_chal.metadata.block_kind == "hard_challenge"


def test_cheap_policy_exits_skip_decode_preview_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    decode_calls = 0
    orig_decode = policy._decode_preview_bytes

    def spy_decode(*args: Any, **kwargs: Any) -> str:
        nonlocal decode_calls
        decode_calls += 1
        return orig_decode(*args, **kwargs)

    monkeypatch.setattr(policy, "_decode_preview_bytes", spy_decode)

    pdf_body = _build_minimal_pdf("Skip decode")
    assert classify_response_block(200, {"content-type": "text/html"}, pdf_body).kind == "none"
    assert classify_response_block(200, {"content-type": "application/json"}, b'{"ok":true}').kind == "none"
    assert classify_response_block(200, {"content-type": "text/html"}, b"a" * (25 * 1024)).kind == "none"
    assert (
        classify_response_block(200, {"content-type": "text/html", "cf-mitigated": "challenge"}, b"x").kind
        == "hard_challenge"
    )
    assert (
        classify_response_block(202, {"content-type": "text/html", "x-amzn-waf-action": "challenge"}, b"x").kind
        == "hard_challenge"
    )
    assert decode_calls == 0


def test_multiline_just_a_moment_and_article_contenteditable_and_pre_script() -> None:
    multiline_cf = b"<html><head><title>Just\n  a\n  moment...</title></head><body></body></html>"
    block = classify_response_block(200, {"content-type": "text/html", "cf-ray": "abc-ORD"}, multiline_cf)
    assert block.kind == "hard_challenge"
    assert block.vendor == "cloudflare"

    article_ce = (
        b'<html><body><form><article contenteditable="true">Hi</article>'
        b'<p>Verify you are human</p><div class="g-recaptcha"></div></form></body></html>'
    )
    assert classify_response_block(200, {"content-type": "text/html"}, article_ce).kind == "none"
    parsed_ce = policy._parse_interstitial_html(article_ce.decode("utf-8"))
    assert parsed_ce is not None and parsed_ce.has_user_form is True

    pre_script = b"<html><body><pre><script>var secret_js = 1;</script>visible</pre></body></html>"
    parsed_me = policy._parse_interstitial_html(pre_script.decode("utf-8"))
    assert parsed_me is not None and "secret_js" not in " ".join(parsed_me.visible_parts)

    big_mv = memoryview(b"a" * (25 * 1024))
    assert classify_response_block(200, {"content-type": "text/html"}, big_mv).kind == "none"

    textarea_rcdata = (
        b'<html><body><form><textarea><b>fake</textarea>'
        b'<div id="px-captcha"></div></form></body></html>'
    )
    parsed_ta = policy._parse_interstitial_html(textarea_rcdata.decode("utf-8"))
    assert parsed_ta is not None
    assert parsed_ta.has_user_form is True
    assert "px-captcha" in parsed_ta.element_ids


# ---------------------------------------------------------------------------
# 17. Hardening regressions (4xx fast-paths, 202 guards, entities, dup attrs)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("max_retries", [0, 2])
async def test_adaptive_transport_and_pipeline_404_never_parse_or_detect_charset(
    monkeypatch: pytest.MonkeyPatch,
    max_retries: int,
) -> None:
    import charset_normalizer
    import markupever

    from tls_extract import transport as transport_mod

    me_calls = 0
    cn_calls = 0
    pipeline_classify_calls = 0
    transport_classify_calls = 0
    orig_me = markupever.parse
    orig_cn = charset_normalizer.from_bytes
    orig_pipeline_classify = pipeline.classify_response_block
    orig_transport_classify = transport_mod.classify_response_block

    def spy_me(*args: Any, **kwargs: Any) -> Any:
        nonlocal me_calls
        me_calls += 1
        return orig_me(*args, **kwargs)

    def spy_cn(*args: Any, **kwargs: Any) -> Any:
        nonlocal cn_calls
        cn_calls += 1
        return orig_cn(*args, **kwargs)

    def spy_pipeline_classify(*args: Any, **kwargs: Any) -> Any:
        nonlocal pipeline_classify_calls
        pipeline_classify_calls += 1
        return orig_pipeline_classify(*args, **kwargs)

    def spy_transport_classify(*args: Any, **kwargs: Any) -> Any:
        nonlocal transport_classify_calls
        transport_classify_calls += 1
        return orig_transport_classify(*args, **kwargs)

    monkeypatch.setattr(markupever, "parse", spy_me)
    monkeypatch.setattr(charset_normalizer, "from_bytes", spy_cn)
    monkeypatch.setattr(pipeline, "classify_response_block", spy_pipeline_classify)
    monkeypatch.setattr(transport_mod, "classify_response_block", spy_transport_classify)

    table_404 = b"<table>" + b"<tr><td>1<td>2<td>3" * 1200 + b"</table>"
    assert len(table_404) == 22815

    class _FakeCurl:
        class pool:
            @staticmethod
            def is_in_active_close_context() -> bool:
                return False

        async def fetch(self, url: str, **kwargs: Any) -> FetchResponse:
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=404,
                reason="Not Found",
                headers={"content-type": "text/html"},
                body=table_404,
                content_type="text/html",
            )

        async def aclose(self) -> None:
            return None

    adaptive = AdaptiveTlsTransport(curl_transport=_FakeCurl())  # type: ignore[arg-type]
    extractor = TlsExtractor(config=_make_config(max_retries=max_retries), transport=adaptive)
    try:
        res = await extractor.extract_one("https://example.com/missing")
    finally:
        await extractor.aclose()

    assert res.error is not None
    assert ORIGIN_HTTP_ERROR_RE.match(res.error)
    assert me_calls == 0
    assert cn_calls == 0
    assert pipeline_classify_calls == 1
    if max_retries == 0:
        assert transport_classify_calls == 0
    else:
        assert transport_classify_calls == 1


@pytest.mark.parametrize("max_retries", [0, 2])
async def test_403_cf_mitigated_skips_decode_parse_and_charset_normalizer(
    monkeypatch: pytest.MonkeyPatch,
    max_retries: int,
) -> None:
    import charset_normalizer
    import markupever

    me_calls = 0
    cn_calls = 0
    decode_calls = 0

    def spy_me(*args: Any, **kwargs: Any) -> Any:
        nonlocal me_calls
        me_calls += 1
        raise AssertionError("markupever.parse must not run")

    def spy_cn(*args: Any, **kwargs: Any) -> Any:
        nonlocal cn_calls
        cn_calls += 1
        raise AssertionError("charset_normalizer.from_bytes must not run")

    def spy_decode(*args: Any, **kwargs: Any) -> str:
        nonlocal decode_calls
        decode_calls += 1
        raise AssertionError("_decode_preview_bytes must not run")

    monkeypatch.setattr(markupever, "parse", spy_me)
    monkeypatch.setattr(charset_normalizer, "from_bytes", spy_cn)
    monkeypatch.setattr(policy, "_decode_preview_bytes", spy_decode)

    body = "<article>Библиотека открыта с понедельника по пятницу.</article>".encode("windows-1251")

    class _FakeCurl:
        class pool:
            @staticmethod
            def is_in_active_close_context() -> bool:
                return False

        async def fetch(self, url: str, **kwargs: Any) -> FetchResponse:
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=403,
                reason="Forbidden",
                headers={"content-type": "text/html", "cf-mitigated": "challenge"},
                body=body,
                content_type="text/html",
            )

        async def aclose(self) -> None:
            return None

    adaptive = AdaptiveTlsTransport(curl_transport=_FakeCurl())  # type: ignore[arg-type]
    extractor = TlsExtractor(config=_make_config(max_retries=max_retries), transport=adaptive)
    try:
        res = await extractor.extract_one("https://example.com/cf-403")
    finally:
        await extractor.aclose()

    assert res.error is not None
    assert res.metadata is not None
    assert res.metadata.block_kind == "hard_challenge"
    assert res.metadata.block_vendor == "cloudflare"
    assert me_calls == 0
    assert cn_calls == 0
    assert decode_calls == 0


async def test_403_access_denied_retries_without_markupever_or_charset_normalizer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import charset_normalizer
    import markupever

    me_calls = 0
    cn_calls = 0
    fetch_calls = 0
    me_calls_during_403 = 0
    cn_calls_during_403 = 0
    orig_me = markupever.parse
    orig_cn = charset_normalizer.from_bytes

    def spy_me(*args: Any, **kwargs: Any) -> Any:
        nonlocal me_calls
        me_calls += 1
        return orig_me(*args, **kwargs)

    def spy_cn(*args: Any, **kwargs: Any) -> Any:
        nonlocal cn_calls
        cn_calls += 1
        return orig_cn(*args, **kwargs)

    monkeypatch.setattr(markupever, "parse", spy_me)
    monkeypatch.setattr(charset_normalizer, "from_bytes", spy_cn)

    body_403 = (
        '<html><head><meta charset="windows-1251"></head>'
        "<body><h1>Access Denied</h1><p>Попробуйте позже.</p></body></html>"
    ).encode("windows-1251")

    class _FakeCurl:
        class pool:
            @staticmethod
            def is_in_active_close_context() -> bool:
                return False

        async def fetch(self, url: str, **kwargs: Any) -> FetchResponse:
            nonlocal fetch_calls, me_calls_during_403, cn_calls_during_403
            fetch_calls += 1
            if fetch_calls == 1:
                return FetchResponse(
                    requested_url=url,
                    final_url=url,
                    status_code=403,
                    reason="Forbidden",
                    headers={"content-type": "text/html"},
                    body=body_403,
                    content_type="text/html",
                )
            me_calls_during_403 = me_calls
            cn_calls_during_403 = cn_calls
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html; charset=utf-8"},
                body=b"<html><body><article><h1>Recovered</h1><p>OK</p></article></body></html>",
                content_type="text/html; charset=utf-8",
            )

        async def aclose(self) -> None:
            return None

    adaptive = AdaptiveTlsTransport(curl_transport=_FakeCurl())  # type: ignore[arg-type]
    extractor = TlsExtractor(config=_make_config(max_retries=1), transport=adaptive)
    try:
        res = await extractor.extract_one("https://example.com/retry-403")
    finally:
        await extractor.aclose()

    assert fetch_calls == 2
    assert me_calls_during_403 == 0
    assert cn_calls_during_403 == 0
    assert cn_calls == 0
    assert res.error is None
    assert "Recovered" in res.content


async def test_generic_challenge_form_id_distinguished_from_cf_form_action() -> None:
    benign = (
        b"<html><body><article>Our coding challenges are open for submissions.</article>"
        b'<form id="challenge-form"><textarea></textarea>'
        b"<button>Submit solution</button></form></body></html>"
    )
    assert classify_response_block(200, {"content-type": "text/html"}, benign).kind == "none"
    parsed_benign = policy._parse_interstitial_html(benign.decode("utf-8"))
    assert parsed_benign is not None and parsed_benign.has_user_form is True

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/contest",
            final_url="https://example.com/contest",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=benign,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/contest")
    finally:
        await extractor.aclose()

    assert res.error is None
    assert "coding challenges" in res.content

    empty_form = b'<html><body><form id="challenge-form" action="/verify"></form></body></html>'
    blk_empty = classify_response_block(200, {"content-type": "text/html"}, empty_form)
    assert blk_empty.kind == "hard_challenge"
    assert blk_empty.vendor == "cloudflare"

    cf_action = (
        b"<html><body><article>Our coding challenges are open for submissions.</article>"
        b'<form action="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></form></body></html>'
    )
    blk_cf = classify_response_block(200, {"content-type": "text/html"}, cf_action)
    assert blk_cf.kind == "hard_challenge"
    assert blk_cf.vendor == "cloudflare"


def test_http_202_non_html_and_pdf_guards_without_decode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    decode_calls = 0
    orig_decode = policy._decode_preview_bytes

    def spy_decode(*args: Any, **kwargs: Any) -> str:
        nonlocal decode_calls
        decode_calls += 1
        return orig_decode(*args, **kwargs)

    monkeypatch.setattr(policy, "_decode_preview_bytes", spy_decode)

    utf16_json = '{"msg":"AwsWafIntegration.getToken()"}'.encode("utf-16-le")
    utf16_txt = "AwsWafIntegration.getToken()".encode("utf-16-le")
    pdf_waf = _build_minimal_pdf("AwsWafIntegration.getToken()")

    assert classify_response_block(202, {"content-type": "application/json"}, utf16_json).kind == "none"
    assert classify_response_block(202, {"content-type": "text/plain"}, utf16_txt).kind == "none"
    assert classify_response_block(202, {"content-type": "text/html"}, pdf_waf).kind == "none"
    assert classify_response_block(202, {"content-type": "application/pdf"}, pdf_waf).kind == "none"
    assert (
        classify_response_block(
            202,
            {"content-type": "application/json", "x-amzn-waf-action": "challenge"},
            utf16_json,
        ).kind
        == "hard_challenge"
    )
    assert (
        classify_response_block(
            202,
            {"content-type": "application/pdf", "x-amzn-waf-action": "challenge"},
            pdf_waf,
        ).kind
        == "hard_challenge"
    )
    assert decode_calls == 0

    utf16_html = "<script>AwsWafIntegration.getToken();</script>".encode("utf-16-le")
    blk_html = classify_response_block(202, {"content-type": "text/html; charset=utf-16le"}, utf16_html)
    assert blk_html.kind == "hard_challenge"
    assert blk_html.vendor == "aws_waf"


def test_html_entity_candidate_prefilter_and_duplicate_attrs() -> None:
    entity_captcha = b'<p>Verify you are human</p><div class="g-recap&#116;cha"></div>'
    blk = classify_response_block(200, {"content-type": "text/html"}, entity_captcha)
    assert blk.kind == "hard_challenge"
    assert blk.vendor == "recaptcha"
    parsed_entity = policy._parse_interstitial_html(entity_captcha.decode("utf-8"))
    assert parsed_entity is not None and "g-recaptcha" in parsed_entity.element_classes

    dup_attrs = (
        b'<input type="text" type="hidden">'
        b'<p>Verify you are human</p><div class="g-recaptcha"></div>'
    )
    assert classify_response_block(200, {"content-type": "text/html"}, dup_attrs).kind == "none"
    parsed_dup = policy._parse_interstitial_html(dup_attrs.decode("utf-8"))
    assert parsed_dup is not None and parsed_dup.has_user_form is True


# ---------------------------------------------------------------------------
# 18. Hardening regressions (main docs, reCAPTCHA v3, fallback CT)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "tail_html"),
    [
        (
            "main_docs_recaptcha_v3_passive",
            '<script src="https://www.google.com/recaptcha/api.js?render=example"></script>',
        ),
        (
            "main_docs_recaptcha_plain_api_js",
            '<script src="https://www.google.com/recaptcha/api.js"></script>',
        ),
        (
            "main_docs_perimeterx_appid_telemetry",
            '<script>window._pxAppId = "PX123";</script>',
        ),
    ],
)
async def test_main_help_page_with_background_widgets_not_flagged(
    name: str,
    tail_html: str,
) -> None:
    body = (
        "<html><body><main><h1>Troubleshooting Access Denied</h1>"
        "<p>Check your API key permissions and retry the request. "
        "If the error persists, contact support with your request number.</p></main>"
        f"{tail_html}</body></html>"
    ).encode()
    assert classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, body).kind == "none", name

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/help",
            final_url="https://example.com/help",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html; charset=utf-8"},
            body=body,
            content_type="text/html; charset=utf-8",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/help")
    finally:
        await extractor.aclose()

    assert res.error is None, name
    assert "Troubleshooting Access Denied" in res.content, name
    assert "contact support with your request number" in res.content, name
    assert res.metadata is not None
    assert res.metadata.block_kind == "none"


def test_short_main_passive_recaptcha_v3_vs_active_recaptcha_and_cf_turnstile() -> None:
    short_passive_v3 = (
        b"<html><body><main><h1>Troubleshooting Access Denied</h1>"
        b"<p>Check your API key.</p></main>"
        b'<script src="https://www.google.com/recaptcha/api.js?render=example"></script>'
        b"</body></html>"
    )
    assert classify_response_block(200, {"content-type": "text/html"}, short_passive_v3).kind == "none"

    active_plain = (
        b"<html><body><p>Human verification required</p>"
        b'<script src="https://www.google.com/recaptcha/api.js"></script></body></html>'
    )
    blk_plain = classify_response_block(200, {"content-type": "text/html"}, active_plain)
    assert blk_plain.kind == "hard_challenge"
    assert blk_plain.vendor == "recaptcha"

    active_explicit = (
        b"<html><body><p>Human verification required</p>"
        b'<script src="https://www.google.com/recaptcha/api.js?render=explicit"></script></body></html>'
    )
    blk_explicit = classify_response_block(200, {"content-type": "text/html"}, active_explicit)
    assert blk_explicit.kind == "hard_challenge"
    assert blk_explicit.vendor == "recaptcha"

    cf_main = (
        b"<html><body><main><h1>Just a moment...</h1>"
        b"<p>example.com needs to review the security of your connection before proceeding.</p>"
        b'<div class="cf-turnstile"></div></main></body></html>'
    )
    blk_cf = classify_response_block(200, {"content-type": "text/html"}, cf_main)
    assert blk_cf.kind == "hard_challenge"
    assert blk_cf.vendor == "cloudflare"


@pytest.mark.parametrize(
    ("status_code", "body"),
    [
        (200, b'{"message":"<script>window._cf_chl_opt={};</script>"}'),
        (202, b'{"message":"AwsWafIntegration.getToken()"}'),
    ],
)
async def test_extractor_respects_response_content_type_when_header_missing(
    status_code: int,
    body: bytes,
) -> None:
    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/api",
            final_url="https://example.com/api",
            status_code=status_code,
            reason="OK",
            headers={},
            body=body,
            content_type="application/json",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/api")
    finally:
        await extractor.aclose()

    assert res.error is None
    assert res.metadata is not None
    assert res.metadata.extraction_method == "json_pretty"
    assert res.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# 19. Hardening regressions (active widgets vs SDKs, unknown-MIME JSON)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("widget_class", "expected_vendor"),
    [
        ("cf-turnstile", "cloudflare"),
        ("g-recaptcha", "recaptcha"),
        ("h-captcha", "hcaptcha"),
    ],
)
async def test_standalone_solve_captcha_widget_flagged_all_vendors(
    widget_class: str,
    expected_vendor: str,
) -> None:
    body = (
        "<html><body><form><h1>Security check</h1>"
        "<p>Please solve the CAPTCHA below to continue to the requested page.</p>"
        '<input type="hidden" name="token" value="t1">'
        f'<div class="{widget_class}"></div>'
        '<input type="submit" value="Continue"></form></body></html>'
    ).encode()
    blk = classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, body)
    assert blk.kind == "hard_challenge"
    assert blk.vendor == expected_vendor

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/verify",
            final_url="https://example.com/verify",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html; charset=utf-8"},
            body=body,
            content_type="text/html; charset=utf-8",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(max_retries=2), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/verify")
    finally:
        await extractor.aclose()

    assert stub.calls == 1
    assert res.error is not None
    assert ORIGIN_HTTP_ERROR_RE.match(res.error)
    assert "use browser tool" in res.error
    assert res.metadata is not None
    assert res.metadata.block_kind == "hard_challenge"
    assert res.metadata.block_vendor == expected_vendor


def test_main_docs_with_access_denied_and_widget_or_sdks_stay_none() -> None:
    for extra in (
        '<div class="g-recaptcha"></div>',
        '<script src="https://www.google.com/recaptcha/api.js?render=example"></script>',
        '<script src="https://www.google.com/recaptcha/api.js"></script>',
        '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>',
        '<script src="https://js.hcaptcha.com/1/api.js"></script>',
    ):
        body = (
            "<html><body><main><h1>Troubleshooting Access Denied</h1>"
            "<p>Check your API key permissions and retry the request. "
            "If the error persists, contact support with your request number.</p></main>"
            f"{extra}</body></html>"
        ).encode()
        assert classify_response_block(200, {"content-type": "text/html"}, body).kind == "none", extra


@pytest.mark.parametrize(
    ("status_code", "body"),
    [
        (
            200,
            b'{"title":"Office hours","text":"Open Monday to Friday","example":"<div id=px-captcha></div>"}',
        ),
        (
            202,
            b'{"status":"accepted","name":"AwsWafIntegration"}',
        ),
    ],
)
async def test_unknown_mime_valid_json_not_classified_as_html_challenge(
    status_code: int,
    body: bytes,
) -> None:
    assert classify_response_block(status_code, {}, body).kind == "none"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/data",
            final_url="https://example.com/data",
            status_code=status_code,
            reason="OK",
            headers={},
            body=body,
            content_type="",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/data")
    finally:
        await extractor.aclose()

    assert res.error is None
    assert res.metadata is not None
    assert res.metadata.block_kind == "none"
    hdr_name, expected_vendor = (
        ("cf-mitigated", "cloudflare") if status_code == 200 else ("x-amzn-waf-action", "aws_waf")
    )
    blk = classify_response_block(status_code, {hdr_name: "challenge"}, body)
    assert blk.kind == "hard_challenge"
    assert blk.vendor == expected_vendor


# ---------------------------------------------------------------------------
# 20. Hardening regressions (script & metadata tags excluded from tokens)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "tag_html", "token"),
    [
        (
            "script_id_recaptcha_v3",
            '<script id="g-recaptcha" src="https://www.google.com/recaptcha/api.js?render=example"></script>',
            "g-recaptcha",
        ),
        (
            "script_class_recaptcha_plain",
            '<script class="g-recaptcha" src="https://www.google.com/recaptcha/api.js"></script>',
            "g-recaptcha",
        ),
        (
            "script_id_turnstile",
            '<script id="cf-turnstile" src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>',
            "cf-turnstile",
        ),
        (
            "script_class_turnstile",
            '<script class="cf-turnstile" src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>',
            "cf-turnstile",
        ),
        (
            "script_id_hcaptcha",
            '<script id="h-captcha" src="https://js.hcaptcha.com/1/api.js"></script>',
            "h-captcha",
        ),
        (
            "script_class_hcaptcha",
            '<script class="h-captcha" src="https://js.hcaptcha.com/1/api.js"></script>',
            "h-captcha",
        ),
        (
            "link_id_g_recaptcha",
            '<link id="g-recaptcha" rel="preconnect" href="https://www.google.com">',
            "g-recaptcha",
        ),
        (
            "meta_class_cf_turnstile",
            '<meta class="cf-turnstile" name="x" content="y">',
            "cf-turnstile",
        ),
    ],
)
async def test_script_and_metadata_tokens_do_not_trigger_active_widget(
    name: str,
    tag_html: str,
    token: str,
) -> None:
    body = (
        f"<html><head>{tag_html if tag_html.startswith(('<link', '<meta')) else ''}</head>"
        "<body><main><h1>Troubleshooting security checks</h1>"
        "<p>If a security check fails, update your browser and retry. "
        "Contact support with your request number.</p></main>"
        f"{'' if tag_html.startswith(('<link', '<meta')) else tag_html}"
        "</body></html>"
    ).encode()
    assert classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, body).kind == "none", name
    parsed_me = policy._parse_interstitial_html(body.decode("utf-8"))
    assert parsed_me is not None
    assert token not in (parsed_me.element_ids | parsed_me.element_classes), name

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/security-help",
            final_url="https://example.com/security-help",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html; charset=utf-8"},
            body=body,
            content_type="text/html; charset=utf-8",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/security-help")
    finally:
        await extractor.aclose()

    assert res.error is None, name
    assert "Troubleshooting security checks" in res.content, name
    assert res.metadata is not None
    assert res.metadata.block_kind == "none"


@pytest.mark.parametrize(
    ("widget_html", "expected_vendor"),
    [
        ('<div id="g-recaptcha"></div>', "recaptcha"),
        ('<div class="cf-turnstile"></div>', "cloudflare"),
        ('<div class="h-captcha"></div>', "hcaptcha"),
    ],
)
def test_visible_widget_div_still_flagged_in_round_12(
    widget_html: str,
    expected_vendor: str,
) -> None:
    body = (
        "<html><body><form><h1>Security check</h1>"
        "<p>Please solve the CAPTCHA below to continue to the requested page.</p>"
        f"{widget_html}</form></body></html>"
    ).encode()
    blk = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk.kind == "hard_challenge"
    assert blk.vendor == expected_vendor


# ---------------------------------------------------------------------------
# 21. Hardening regressions (widget container allowlist & HTML5 hidden)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "tag_html", "token"),
    [
        ("h2_aws_waf_captcha", '<h2 id="aws-waf-captcha">AWS WAF CAPTCHA</h2>', "aws-waf-captcha"),
        ("h2_g_recaptcha", '<h2 id="g-recaptcha">reCAPTCHA</h2>', "g-recaptcha"),
        ("h3_px_captcha", '<h3 id="px-captcha">PerimeterX</h3>', "px-captcha"),
        ("h4_cf_turnstile", '<h4 id="cf-turnstile">Turnstile</h4>', "cf-turnstile"),
        ("section_aws_waf_captcha", '<section id="aws-waf-captcha">Overview</section>', "aws-waf-captcha"),
        ("anchor_g_recaptcha", '<a id="g-recaptcha" href="#top">reCAPTCHA docs</a>', "g-recaptcha"),
    ],
)
async def test_non_widget_headings_sections_and_anchors_do_not_trigger(
    name: str,
    tag_html: str,
    token: str,
) -> None:
    body = (
        "<html><body><main><h1>Security check reference</h1>"
        f"{tag_html}"
        "<p>Read this guide before contacting support with your request number.</p>"
        "</main></body></html>"
    ).encode()
    assert classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, body).kind == "none", name
    parsed_me = policy._parse_interstitial_html(body.decode("utf-8"))
    assert parsed_me is not None
    assert token not in (parsed_me.element_ids | parsed_me.element_classes), name

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/ref",
            final_url="https://example.com/ref",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html; charset=utf-8"},
            body=body,
            content_type="text/html; charset=utf-8",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/ref")
    finally:
        await extractor.aclose()

    assert res.error is None, name
    assert "Security check reference" in res.content, name
    assert res.metadata is not None
    assert res.metadata.block_kind == "none"


def test_real_div_and_button_widget_containers_still_flagged() -> None:
    aws_div = b'<html><body><div id="aws-waf-captcha"></div></body></html>'
    blk_aws = classify_response_block(200, {"content-type": "text/html"}, aws_div)
    assert blk_aws.kind == "hard_challenge"
    assert blk_aws.vendor == "aws_waf"

    btn_rc = (
        b"<html><body><h1>Security check</h1>"
        b"<p>Please solve the CAPTCHA below to continue.</p>"
        b'<button class="g-recaptcha">Verify</button></body></html>'
    )
    blk_rc = classify_response_block(200, {"content-type": "text/html"}, btn_rc)
    assert blk_rc.kind == "hard_challenge"
    assert blk_rc.vendor == "recaptcha"


@pytest.mark.parametrize(
    ("name", "body", "expected_kind", "summary_text"),
    [
        (
            "closed_dialog_recaptcha",
            (
                b"<html><body><p>Office hours</p><p>Verify you are human</p>"
                b'<dialog><div class="g-recaptcha"></div></dialog></body></html>'
            ),
            "none",
            "",
        ),
        (
            "open_dialog_recaptcha",
            (
                b"<html><body><p>Verify you are human</p>"
                b'<dialog open><div class="g-recaptcha"></div></dialog></body></html>'
            ),
            "hard_challenge",
            "",
        ),
        (
            "open_hidden_dialog_recaptcha",
            (
                b"<html><body><p>Verify you are human</p>"
                b'<dialog open hidden><div class="g-recaptcha"></div></dialog></body></html>'
            ),
            "none",
            "",
        ),
        (
            "popover_recaptcha",
            (
                b"<html><body><p>Verify you are human</p>"
                b'<div popover><div class="g-recaptcha"></div></div></body></html>'
            ),
            "none",
            "",
        ),
        (
            "datalist_recaptcha",
            (
                b"<html><body><p>Verify you are human</p>"
                b'<datalist><div class="g-recaptcha"></div></datalist></body></html>'
            ),
            "none",
            "",
        ),
        (
            "closed_details_preserves_summary_and_hides_body",
            (
                b"<html><body><p>Verify you are human</p>"
                b'<details><summary>Details</summary><div class="g-recaptcha"></div></details>'
                b"</body></html>"
            ),
            "none",
            "Details",
        ),
        (
            "open_details_exposes_body_widget",
            (
                b"<html><body>"
                b'<details open><summary>Security check</summary><div class="g-recaptcha"></div></details>'
                b"</body></html>"
            ),
            "hard_challenge",
            "Security check",
        ),
    ],
)
async def test_native_closed_html5_elements(
    name: str,
    body: bytes,
    expected_kind: str,
    summary_text: str,
) -> None:
    blk = classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, body)
    assert blk.kind == expected_kind, name

    parsed_me = policy._parse_interstitial_html(body.decode("utf-8"))
    assert parsed_me is not None
    assert ("g-recaptcha" in parsed_me.element_classes) is (expected_kind == "hard_challenge"), name
    if summary_text:
        assert summary_text in " ".join(parsed_me.visible_parts), name

    if name == "closed_dialog_recaptcha":
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/dialog",
                final_url="https://example.com/dialog",
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html; charset=utf-8"},
                body=body,
                content_type="text/html; charset=utf-8",
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/dialog")
        finally:
            await extractor.aclose()
        assert res.error is None
        assert "Office hours" in res.content


def test_hidden_details_summary_remains_ignored() -> None:
    body = (
        b"<html><body><details hidden><summary>Verify you are human</summary></details>"
        b'<div class="g-recaptcha"></div></body></html>'
    )
    assert classify_response_block(200, {"content-type": "text/html"}, body).kind == "none"
    parsed_me = policy._parse_interstitial_html(body.decode("utf-8"))
    assert parsed_me is not None
    assert "Verify you are human" not in " ".join(seg for seg, _ in parsed_me.body_segments)


# ---------------------------------------------------------------------------
# 22. Hardening regressions (inline script analytics & iframe fallback)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "page_path"),
    [
        ("datalayer_aws_waf_captcha", "/docs/aws-waf-captcha"),
        ("datalayer_aws_waf_render_captcha", "/docs/AwsWafCaptcha.renderCaptcha"),
        ("datalayer_px_captcha", "/docs/px-captcha"),
        ("datalayer_cf_chl_opt", "/docs/_cf_chl_opt"),
        ("datalayer_datadome_docs", "https://geo.captcha-delivery.com/docs"),
    ],
)
async def test_inline_script_analytics_mentions_do_not_trigger(
    name: str,
    page_path: str,
) -> None:
    body = (
        "<html><body><main><h1>Security check reference</h1>"
        '<h2 id="aws-waf-captcha">AWS WAF CAPTCHA</h2>'
        "<p>Read this guide before contacting support with your request number.</p></main>"
        f'<script>window.dataLayer = [{{"page_path":"{page_path}"}}];</script>'
        "</body></html>"
    ).encode()
    assert classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, body).kind == "none", name
    parsed_an = policy._parse_interstitial_html(body.decode("utf-8"))
    assert parsed_an is not None and parsed_an.script_texts, name

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/analytics",
            final_url="https://example.com/analytics",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html; charset=utf-8"},
            body=body,
            content_type="text/html; charset=utf-8",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/analytics")
    finally:
        await extractor.aclose()

    assert res.error is None, name
    assert "Security check reference" in res.content, name
    assert res.metadata is not None
    assert res.metadata.block_kind == "none"


@pytest.mark.parametrize(
    ("body", "expected_vendor"),
    [
        (b'<html><body><div id="aws-waf-captcha"></div></body></html>', "aws_waf"),
        (b'<html><body><div id="px-captcha"></div></body></html>', "perimeterx"),
        (b"<html><body><script>AwsWafCaptcha.renderCaptcha(el);</script></body></html>", "aws_waf"),
        (b"<html><body><script>window._cf_chl_opt = {cvId: '3'};</script></body></html>", "cloudflare"),
        (b"<html><body><script>window.gokuProps={};AwsWafIntegration.getToken();</script></body></html>", "aws_waf"),
    ],
)
def test_round_14_active_js_and_widget_positive_controls(
    body: bytes,
    expected_vendor: str,
) -> None:
    blk = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk.kind == "hard_challenge"
    assert blk.vendor == expected_vendor


async def test_iframe_fallback_text_excluded_while_src_preserved() -> None:
    benign = (
        b"<html><body><main><h1>Office hours</h1><p>Monday to Friday</p></main>"
        b'<script src="https://www.google.com/recaptcha/api.js"></script>'
        b'<iframe src="/booking">Verify you are human</iframe></body></html>'
    )
    assert classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, benign).kind == "none"
    parsed_me = policy._parse_interstitial_html(benign.decode("utf-8"))
    assert parsed_me is not None
    assert "Verify you are human" not in "".join(parsed_me.visible_parts)
    assert "Verify you are human" not in " ".join(seg for seg, _ in parsed_me.body_segments)
    assert parsed_me.iframe_srcs == ["/booking"]

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/booking-page",
            final_url="https://example.com/booking-page",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html; charset=utf-8"},
            body=benign,
            content_type="text/html; charset=utf-8",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/booking-page")
    finally:
        await extractor.aclose()

    assert res.error is None
    assert "Office hours" in res.content
    assert res.metadata is not None
    assert res.metadata.block_kind == "none"

    dd_iframe = b'<html><body><iframe src="https://geo.captcha-delivery.com/captcha/">Fallback</iframe></body></html>'
    blk_dd = classify_response_block(200, {"content-type": "text/html"}, dd_iframe)
    assert blk_dd.kind == "hard_challenge"
    assert blk_dd.vendor == "datadome"


# ---------------------------------------------------------------------------
# 23. Hardening regressions (JS comment/string stripping & pre>iframe)
# ---------------------------------------------------------------------------


async def test_short_api_docs_datadome_datalayer_and_js_comments_strings_regex() -> None:
    short_dd_docs = (
        b"<html><body><main><h1>API documentation</h1><p>Integration guide</p></main>"
        b'<script>window.dataLayer = [{"page_path":"https://geo.captcha-delivery.com/docs"}];</script>'
        b"</body></html>"
    )
    assert classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, short_dd_docs).kind == "none"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/api-docs",
            final_url="https://example.com/api-docs",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html; charset=utf-8"},
            body=short_dd_docs,
            content_type="text/html; charset=utf-8",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/api-docs")
    finally:
        await extractor.aclose()
    assert res.error is None
    assert "API documentation" in res.content

    commented = (
        b"<html><body><script>"
        b"/* window._cf_chl_opt = {}; */ // AwsWafCaptcha.renderCaptcha(el)\n"
        b"</script></body></html>"
    )
    assert classify_response_block(200, {"content-type": "text/html"}, commented).kind == "none"

    quoted = (
        b'<html><body><script>'
        b'const x = "window._cf_chl_opt = {}; AwsWafCaptcha.renderCaptcha(el)";'
        b"</script></body></html>"
    )
    assert classify_response_block(200, {"content-type": "text/html"}, quoted).kind == "none"

    after_regex_quote = (
        b"<html><body><script>const re = /'/;\nwindow._cf_chl_opt = {};</script></body></html>"
    )
    blk_re = classify_response_block(200, {"content-type": "text/html"}, after_regex_quote)
    assert blk_re.kind == "hard_challenge"
    assert blk_re.vendor == "cloudflare"


def test_iframe_inside_pre_excludes_fallback_text_and_ignores_src() -> None:
    body = (
        b'<html><body><pre><iframe src="/booking">'
        + b"x" * 1201
        + b'</iframe></pre><p>Verify you are human</p><div class="g-recaptcha"></div></body></html>'
    )
    blk = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk.kind == "hard_challenge"
    assert blk.vendor == "recaptcha"

    parsed_me = policy._parse_interstitial_html(body.decode("utf-8"))
    assert parsed_me is not None
    assert len(" ".join("".join(parsed_me.visible_parts).split())) <= 25

    pre_dd_iframe = (
        b'<html><body><pre><iframe src="https://geo.captcha-delivery.com/captcha/">Fallback</iframe></pre>'
        b"</body></html>"
    )
    assert classify_response_block(200, {"content-type": "text/html"}, pre_dd_iframe).kind == "none"


# ---------------------------------------------------------------------------
# 24. Hardening regressions (JS lexer, comparisons, URL host/path)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "script_code", "expected_kind", "expected_vendor"),
    [
        (
            "regex_single_quote_before_string",
            "const re=/'/g;const msg='AwsWafCaptcha.renderCaptcha(el)';",
            "none",
            "",
        ),
        (
            "return_regex_single_quote_before_string",
            "function f(){return /'/g;}const msg='AwsWafCaptcha.renderCaptcha(el)';",
            "none",
            "",
        ),
        (
            "division_before_string",
            "const r = a / b; const msg = 'AwsWafCaptcha.renderCaptcha(el)';",
            "none",
            "",
        ),
        (
            "nested_template_literal_string",
            "const label=`${debug ? `AwsWafCaptcha.renderCaptcha(el)` : `Other`}`;",
            "none",
            "",
        ),
        (
            "executable_code_inside_template_expr",
            "const x = `${window._cf_chl_opt = {}}`;",
            "hard_challenge",
            "cloudflare",
        ),
        (
            "strict_eq_cf_chl_opt",
            "if (window._cf_chl_opt===undefined) {}",
            "none",
            "",
        ),
        (
            "loose_eq_px_appid",
            'if (window._pxAppId=="PX1") {}',
            "none",
            "",
        ),
        (
            "strict_eq_goku_props",
            "if (window.gokuProps===null) {}",
            "none",
            "",
        ),
        (
            "strict_eq_aws_integration",
            "if (window.awsWafIntegration===undefined) {}",
            "none",
            "",
        ),
        (
            "arrow_fn_cf_chl_opt",
            "const f = _cf_chl_opt => 1;",
            "none",
            "",
        ),
        (
            "block_close_before_regex",
            "if(ok){y()}/'/g.test(s);const msg='AwsWafCaptcha.renderCaptcha(el)';",
            "none",
            "",
        ),
        (
            "if_paren_before_regex",
            "if(ok)/'/g.test(s);const msg='AwsWafCaptcha.renderCaptcha(el)';",
            "none",
            "",
        ),
        (
            "dot_return_division_before_string",
            "obj.return / b; const msg = 'AwsWafCaptcha.renderCaptcha(el)';",
            "none",
            "",
        ),
    ],
)
async def test_js_lexer_regex_templates_and_comparisons(
    name: str,
    script_code: str,
    expected_kind: str,
    expected_vendor: str,
) -> None:
    body = (
        "<html><body><main><h1>API documentation</h1><p>Integration guide</p></main>"
        f"<script>{script_code}</script></body></html>"
    ).encode()
    blk = classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, body)
    assert blk.kind == expected_kind, name
    assert blk.vendor == expected_vendor, name

    if expected_kind == "none":
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/api-doc",
                final_url="https://example.com/api-doc",
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html; charset=utf-8"},
                body=body,
                content_type="text/html; charset=utf-8",
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/api-doc")
        finally:
            await extractor.aclose()
        assert res.error is None, name
        assert "API documentation" in res.content, name


@pytest.mark.parametrize(
    ("name", "tag_html"),
    [
        (
            "query_aws_waf_render",
            '<script src="/assets/analytics.js?page_path=/docs/AwsWafCaptcha.renderCaptcha"></script>',
        ),
        (
            "query_datadome_iframe",
            '<iframe src="/analytics?ref=https://geo.captcha-delivery.com/docs"></iframe>',
        ),
        (
            "query_turnstile_script",
            '<script src="/analytics.js?ref=https://challenges.cloudflare.com/turnstile/v0/api.js"></script>',
        ),
        (
            "query_recaptcha_script",
            '<script src="/analytics.js?ref=https://www.google.com/recaptcha/api.js"></script>',
        ),
        (
            "query_px_captcha_script",
            '<script src="/analytics.js?page_path=/docs/px-captcha"></script>',
        ),
        (
            "query_cf_form_action",
            '<form action="/search?next=/cdn-cgi/challenge-platform/h/b"></form>',
        ),
        (
            "fragment_turnstile_script",
            '<script src="/analytics.js#https://challenges.cloudflare.com/turnstile/v0/api.js"></script>',
        ),
        (
            "fragment_datadome_iframe",
            '<iframe src="/analytics#https://geo.captcha-delivery.com/captcha/"></iframe>',
        ),
        (
            "fragment_cf_form_action",
            '<form action="/search#/cdn-cgi/challenge-platform/h/b"></form>',
        ),
        (
            "fragment_aws_waf_script",
            '<script src="/analytics.js#aws-waf-captcha"></script>',
        ),
    ],
)
async def test_analytics_query_strings_do_not_trigger_url_checks(
    name: str,
    tag_html: str,
) -> None:
    body = (
        "<html><body><main><h1>Security check</h1><p>API guide</p></main>"
        f"{tag_html}</body></html>"
    ).encode()
    assert classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, body).kind == "none", name

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/guide",
            final_url="https://example.com/guide",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html; charset=utf-8"},
            body=body,
            content_type="text/html; charset=utf-8",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/guide")
    finally:
        await extractor.aclose()
    assert res.error is None, name
    assert "API guide" in res.content, name


def test_protocol_relative_datadome_iframe_still_flagged() -> None:
    body = b'<html><body><iframe src="//geo.captcha-delivery.com/captcha/">Fallback</iframe></body></html>'
    blk = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk.kind == "hard_challenge"
    assert blk.vendor == "datadome"


# ---------------------------------------------------------------------------
# 25. Hardening regressions (contextual JS, script src, XHTML, $ ids)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "script_tag", "expected_kind", "expected_vendor"),
    [
        (
            "of_division_before_string_no_fp",
            "<script>const of=10; const ratio=of/2; const msg='/docs/AwsWafCaptcha.renderCaptcha(el)';</script>",
            "none",
            "",
        ),
        (
            "of_division_before_real_cf_chl_opt_no_fn",
            "<script>const of=10; const r=of/2; window._cf_chl_opt={}; const s='/a';</script>",
            "hard_challenge",
            "cloudflare",
        ),
        (
            "for_of_regex_literal",
            "<script>for (const m of /'/g[Symbol.matchAll](s)) {} const msg='AwsWafCaptcha.renderCaptcha(el)';</script>",
            "none",
            "",
        ),
        (
            "for_destructure_of_regex_literal",
            "<script>for (const {a} of /'/g) {} const msg='AwsWafCaptcha.renderCaptcha(el)';</script>",
            "none",
            "",
        ),
        (
            "classic_await_var_division",
            "<script>const await=10; const r=await/2; const msg='AwsWafCaptcha.renderCaptcha(el)';</script>",
            "none",
            "",
        ),
        (
            "classic_yield_var_division",
            "<script>const yield=10; const r=yield/2; const msg='AwsWafCaptcha.renderCaptcha(el)';</script>",
            "none",
            "",
        ),
        (
            "async_fn_await_regex",
            "<script>async function f(){ await /'/g; const m='AwsWafCaptcha.renderCaptcha(el)'; }</script>",
            "none",
            "",
        ),
        (
            "generator_fn_yield_regex",
            "<script>function* g(){ yield /'/g; const m='AwsWafCaptcha.renderCaptcha(el)'; }</script>",
            "none",
            "",
        ),
        (
            "module_top_level_await_regex",
            '<script type="module">await /\'/g; const m=\'AwsWafCaptcha.renderCaptcha(el)\';</script>',
            "none",
            "",
        ),
        (
            "object_literal_method_expr_brace_division",
            "<script>const x = { valueOf(){ return 10; } } / 2; const m='AwsWafCaptcha.renderCaptcha(el)';</script>",
            "none",
            "",
        ),
        (
            "call_division_inside_function_block",
            "<script>function calc(x) { getVal(x) / 2; const msg = '/docs/AwsWafCaptcha.renderCaptcha(el)'; }</script>",
            "none",
            "",
        ),
        (
            "call_division_inside_if_block",
            "<script>if (ok) { getVal(x) / 2; const msg = '/docs/AwsWafCaptcha.renderCaptcha(el)'; }</script>",
            "none",
            "",
        ),
        (
            "function_expr_brace_division",
            "<script>const f = function() { return 1; } / 2; const msg = '/docs/AwsWafCaptcha.renderCaptcha(el)';</script>",
            "none",
            "",
        ),
        (
            "class_expr_brace_division",
            "<script>const C = class {} / 2; const msg = '/docs/AwsWafCaptcha.renderCaptcha(el)';</script>",
            "none",
            "",
        ),
        (
            "for_await_of_regex_literal",
            "<script>async function f() { for await (const m of /'/g[Symbol.matchAll](s)) { const msg = 'AwsWafCaptcha.renderCaptcha(el)'; } }</script>",
            "none",
            "",
        ),
        (
            "external_script_src_ignores_inline_body",
            '<script src="/assets/demo.js">window._cf_chl_opt={};</script>',
            "none",
            "",
        ),
        (
            "empty_script_src_ignores_inline_body",
            '<script src="">window._cf_chl_opt={};</script>',
            "none",
            "",
        ),
        (
            "dollar_prefix_cf_chl_opt",
            "<script>const $_cf_chl_opt = 42;</script>",
            "none",
            "",
        ),
        (
            "dollar_prefix_aws_waf_captcha",
            "<script>$AwsWafCaptcha.renderCaptcha(el);</script>",
            "none",
            "",
        ),
        (
            "dollar_prefix_px_appid",
            '<script>const $_pxAppId = "PX1";</script>',
            "none",
            "",
        ),
        (
            "dollar_prefix_goku_props",
            "<script>const $gokuProps = {}; AwsWafIntegration.getToken();</script>",
            "none",
            "",
        ),
        (
            "dollar_prefix_aws_integration",
            "<script>const $awsWafIntegration = {}; window.gokuProps={};</script>",
            "none",
            "",
        ),
    ],
)
async def test_round_17_contextual_js_script_src_and_dollar_ids(
    name: str,
    script_tag: str,
    expected_kind: str,
    expected_vendor: str,
) -> None:
    body = (
        "<html><body><main><h1>Security check</h1><p>API guide</p></main>"
        f"{script_tag}</body></html>"
    ).encode()
    blk_me = classify_response_block(200, {"content-type": "text/html; charset=utf-8"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}"

    if expected_kind == "none":
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/js17",
                final_url="https://example.com/js17",
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html; charset=utf-8"},
                body=body,
                content_type="text/html; charset=utf-8",
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/js17")
        finally:
            await extractor.aclose()
        assert res.error is None, name
        assert "API guide" in res.content, name


@pytest.mark.parametrize(
    ("name", "script_code", "expected_kind", "expected_vendor"),
    [
        (
            "px_appid_eq_primed_negative",
            'if (window._pxAppId=="PX1") {}',
            "none",
            "",
        ),
        (
            "px_appid_assign_primed_positive",
            'window._pxAppId="PX1";',
            "hard_challenge",
            "perimeterx",
        ),
        (
            "goku_props_eq_primed_negative",
            "if (window.gokuProps===null) {} AwsWafIntegration.getToken();",
            "none",
            "",
        ),
        (
            "goku_props_assign_primed_positive",
            "window.gokuProps={}; AwsWafIntegration.getToken();",
            "hard_challenge",
            "aws_waf",
        ),
        (
            "aws_integration_eq_primed_negative",
            "if (window.awsWafIntegration===undefined) {} window.gokuProps={};",
            "none",
            "",
        ),
        (
            "aws_integration_assign_primed_positive",
            "window.awsWafIntegration={}; window.gokuProps={};",
            "hard_challenge",
            "aws_waf",
        ),
    ],
)
def test_comparison_vs_assignment_fully_primed_pairs(
    name: str,
    script_code: str,
    expected_kind: str,
    expected_vendor: str,
) -> None:
    body = (
        "<html><body><h1>Security check</h1>"
        f"<script>{script_code}</script></body></html>"
    ).encode()
    blk = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk.kind == expected_kind, name
    assert blk.vendor == expected_vendor, name


@pytest.mark.parametrize(
    ("name", "content_type", "body", "expected_kind", "expected_vendor"),
    [
        (
            "xhtml_self_closing_script_src_before_widget",
            "application/xhtml+xml",
            (
                b'<html xmlns="http://www.w3.org/1999/xhtml"><body>'
                b'<script src="/main.js"/>'
                b'<div id="px-captcha"/></body></html>'
            ),
            "hard_challenge",
            "perimeterx",
        ),
        (
            "xhtml_self_closing_hidden_div_before_widget",
            "application/xhtml+xml",
            (
                b'<html xmlns="http://www.w3.org/1999/xhtml"><body>'
                b'<div hidden="hidden"/>'
                b'<p>Verify you are human</p><div class="g-recaptcha"/></body></html>'
            ),
            "hard_challenge",
            "recaptcha",
        ),
        (
            "xhtml_cdata_and_svg_ignored",
            "application/xhtml+xml",
            (
                b'<html xmlns="http://www.w3.org/1999/xhtml"><body>'
                b"<main><h1>API guide</h1><p><![CDATA[Office hours Mon-Fri]]></p></main>"
                b'<svg xmlns="http://www.w3.org/2000/svg"><div id="px-captcha"/></svg>'
                b"</body></html>"
            ),
            "none",
            "",
        ),
        (
            "xhtml_namespaceless_widget",
            "application/xhtml+xml",
            b'<html><body><p>Verify you are human</p><div class="g-recaptcha"/></body></html>',
            "hard_challenge",
            "recaptcha",
        ),
        (
            "xhtml_malformed_undeclared_entity_fallback",
            "application/xhtml+xml",
            b'<html><body><p>Verify&nbsp;you are human</p><div class="g-recaptcha"/></body></html>',
            "hard_challenge",
            "recaptcha",
        ),
        (
            "html5_self_closing_hidden_div_does_not_close",
            "text/html",
            b'<html><body><div hidden="hidden"/><p>Verify you are human</p><div class="g-recaptcha"></div></body></html>',
            "none",
            "",
        ),
    ],
)
async def test_xhtml_and_html5_self_closing_parity(
    name: str,
    content_type: str,
    body: bytes,
    expected_kind: str,
    expected_vendor: str,
) -> None:
    blk_me = classify_response_block(200, {"content-type": content_type}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}"

    if name == "xhtml_cdata_and_svg_ignored":
        html_text = body.decode("utf-8")
        assert "Office hours Mon-Fri" in " ".join(
            policy._parse_interstitial_html(html_text, is_xhtml=True).visible_parts
        )
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/guide.xhtml",
                final_url="https://example.com/guide.xhtml",
                status_code=200,
                reason="OK",
                headers={"content-type": content_type},
                body=body,
                content_type=content_type,
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/guide.xhtml")
        finally:
            await extractor.aclose()
        assert res.error is None
        assert "API guide" in res.content


# ---------------------------------------------------------------------------
# Round 18 hardening regressions (LOW-1..4, MEDIUM-1..3)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "script", "should_flag"),
    [
        # LOW-1: capitalized identifiers must NOT be lexed as JS keywords.
        ("cap_IN_div", "const x = IN / 2; window._cf_chl_opt = {}; const y = ' / 2';", True),
        ("cap_Return_div", "const x = Return / 2; window._cf_chl_opt = {}; const y = ' / 2';", True),
        ("cap_For_div", "const x = For / 2; window._cf_chl_opt = {}; const y = ' / 2';", True),
        ("cap_Of_div", "const x = Of / 2; window._cf_chl_opt = {}; const y = ' / 2';", True),
        ("cap_Async_div", "const x = Async / 2; window._cf_chl_opt = {}; const y = ' / 2';", True),
        ("cap_Await_div", "const x = Await / 2; window._cf_chl_opt = {}; const y = ' / 2';", True),
        ("cap_Yield_div", "const x = Yield / 2; window._cf_chl_opt = {}; const y = ' / 2';", True),
        # FP control: lowercase `return /'/g` IS a regex literal, so the trailing opt assignment is inside it? No, inside regex `'`.
        ("lower_return_regex", "function f(){ return /' window._cf_chl_opt = {}; '/g; }", False),
        # LOW-2 / M1: Unicode line terminators U+2028 / U+2029 terminate comments/regexes,
        # NOT ES2019 quoted string literals.
        ("ls_ends_line_comment", "// note\u2028window._cf_chl_opt = {};", True),
        ("ps_ends_line_comment", "// note\u2029window._cf_chl_opt = {};", True),
        ("ls_inside_double_quoted_string", 'const s = "intro\u2028window._cf_chl_opt = {};";', False),
        ("ps_inside_double_quoted_string", 'const s = "intro\u2029window._cf_chl_opt = {};";', False),
        ("ls_inside_single_quoted_string", "const s = 'intro\u2028window._cf_chl_opt = {};';", False),
        ("ps_ends_regex_literal", "const r = /unterminated\u2029window._cf_chl_opt = {};", True),
        # LOW-2: Annex B HTML-like comments in classic scripts.
        ("html_open_comment_hides_opt", "<!-- window._cf_chl_opt = {};\nconst ok = 1;", False),
        ("html_open_comment_ends_at_ls", "<!-- comment\u2028window._cf_chl_opt = {};", True),
        ("html_close_comment_line_start", "const a = 1;\n--> window._cf_chl_opt = {};\nconst b = 2;", False),
        ("html_close_after_multiline_comment_lt", "const a = 1; /* x\n */ --> window._cf_chl_opt = {};\n", False),
        ("html_close_mid_line_decrement", "let n = 2; while (n --> 0) { window._cf_chl_opt = {}; }", True),
        # MEDIUM-1(a): braceless async arrow scope and ternary object literals.
        (
            "braceless_async_arrow_await_regex",
            "const f = async x => ok(x) && await /'/g.test(x); window._cf_chl_opt = {}; const s = 'end';",
            True,
        ),
        (
            "braceless_async_arrow_ternary_obj_no_leak",
            "const f = async () => cond ? { a: 1 } : { b: 2 }; await / 2; window._cf_chl_opt = {}; const z = ' / 2';",
            True,
        ),
        (
            "braceless_async_arrow_ternary_then_await_regex",
            "const f = async () => cond ? { a: 1 } : await /'/g; window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        (
            "braceless_async_arrow_in_call_comma_ends_scope",
            "run(async x => await /'/g, () => { const a = await / 2; window._cf_chl_opt = {}; const b = ' / 2'; });",
            True,
        ),
        (
            "braceless_async_arrow_in_array_bracket_ends_scope",
            "const arr = [async x => await /'/g]; const y = await / 2; window._cf_chl_opt = {}; const z = ' / 2';",
            True,
        ),
        # M2: unified arrow/function scope boundaries (no leak into nested sync fn/arrow or from generator).
        (
            "async_arrow_nested_fn_expr_not_async",
            'const f = async x => function (await) { const a = await / 2; const msg = "/window._cf_chl_opt = {};"; };',
            False,
        ),
        (
            "async_arrow_nested_sync_arrow_not_async",
            'const await = 4; const f = async x => () => await / 2; const msg = "/window._cf_chl_opt = {};";',
            False,
        ),
        (
            "async_arrow_nested_sync_unary_arrow_not_async",
            'const await = 4; const f = async x => y => await / 2; const msg = "/window._cf_chl_opt = {};";',
            False,
        ),
        # Round 20 M1: inner ternary, optional chaining, ternary decimal, ASI newline.
        (
            "async_arrow_inner_ternary_keeps_async",
            "const f = async x => c ? a : await /'/g; const msg = 'window._cf_chl_opt = {};';",
            False,
        ),
        (
            "optional_chaining_keyword_prop_is_div",
            'const v = obj?.return / 2; const msg = "/window._cf_chl_opt = {};";',
            False,
        ),
        (
            "ternary_decimal_not_optional_chain",
            "const f = async x => a ? .5 : await /'/g; const msg = 'window._cf_chl_opt = {};';",
            False,
        ),
        (
            "asi_newline_ends_async_arrow_scope",
            'const await = 4;\nconst f = async x => x\nconst y = await / 2;\nconst msg = "/window._cf_chl_opt = {};";',
            False,
        ),
        (
            "asi_newline_after_arrow_keeps_async",
            "const f = async x =>\n  await /'/g; window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        (
            "asi_newline_after_binary_op_keeps_async",
            "const f = async x => ok(x) &&\n  await /'/g; window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        (
            "asi_newline_before_async_fn_decl_regex",
            "const x = 1\nasync function f() {} /'/g.test(s); window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        # Round 20 M2: string, numeric, and private method names preserve async/generator scope.
        (
            "obj_async_str_method_await_regex",
            "const o = { async \"read\"() { await /window._cf_chl_opt = {}/; } };",
            False,
        ),
        (
            "obj_gen_str_method_yield_regex",
            "const o = { *\"read\"() { yield /window._cf_chl_opt = {}/; } };",
            False,
        ),
        (
            "obj_async_num_method_await_regex",
            "const o = { async 1() { await /window._cf_chl_opt = {}/; } };",
            False,
        ),
        (
            "class_async_private_method_await_regex",
            "class Store { async #read() { await /window._cf_chl_opt = {}/; } }",
            False,
        ),
        (
            "class_gen_private_method_yield_regex",
            "class Store { *#gen() { yield /window._cf_chl_opt = {}/; } }",
            False,
        ),
        (
            "class_static_async_private_method_await_regex",
            "class Store { static async #s() { await /window._cf_chl_opt = {}/; } }",
            False,
        ),
        (
            "obj_async_str_method_reverse_control",
            "const o = { async 'read'() { await /'/g; } }; window._cf_chl_opt = {};",
            True,
        ),
        (
            "private_prop_access_div",
            'class Store { #read = 4; m() { const v = this.#read / 2; const msg = "/window._cf_chl_opt = {};"; } }',
            False,
        ),
        # Round 20 M3: arrow body allows `{}` block, NOT function/async function/class declarations.
        (
            "arrow_body_fn_expr_div",
            'const f = x => function() {} / 2; const msg = "/window._cf_chl_opt = {};";',
            False,
        ),
        (
            "arrow_body_async_fn_expr_div",
            'const f = x => async function() {} / 2; const msg = "/window._cf_chl_opt = {};";',
            False,
        ),
        (
            "arrow_body_class_expr_div",
            'const f = x => class {} / 2; const msg = "/window._cf_chl_opt = {};";',
            False,
        ),
        # Round 20 L1: CRLF line continuation inside quoted strings and template literals.
        (
            "crlf_line_continuation_string",
            'const msg = "line\\\r\nwindow._cf_chl_opt = {};";',
            False,
        ),
        (
            "crlf_line_continuation_template",
            "const msg = `line\\\r\nwindow._cf_chl_opt = {};`;",
            False,
        ),
        # Round 21 M1: != / !== after newline must NOT trigger ASI.
        (
            "asi_strict_neq_keeps_async_arrow",
            "const f = async x => x\n !== await /window._cf_chl_opt = {}/;",
            False,
        ),
        (
            "asi_neq_keeps_async_arrow_reverse",
            "const f = async x => x\n != await /'/; window._cf_chl_opt = {};",
            True,
        ),
        (
            "asi_unary_bang_ends_async_arrow",
            'const await = 4;\nconst f = async x => x\n!await / 2;\nconst msg = "/window._cf_chl_opt = {};";',
            False,
        ),
        # Round 21 M2: ASI inside nested IIFE and [no LineTerminator here] after async.
        (
            "iife_asi_before_fn_decl_regex",
            "(()=>{ const f = async x => x\n function g() {}\n /window._cf_chl_opt = {}/.test(1); })();",
            False,
        ),
        (
            "async_newline_before_function_not_async",
            'const async=0,await=4;\nasync\nfunction f() { const n = await / 2; const msg = "/window._cf_chl_opt = {};"; }',
            False,
        ),
        # Round 21 M3 + siblings: fn_expr_body, case:, label:, static {}.
        (
            "arrow_fn_expr_body_nested_fn_decl_regex",
            "const f = x => function() { function g() {} /window._cf_chl_opt = {}/; };",
            False,
        ),
        (
            "fn_expr_body_nested_fn_decl_regex",
            "const f = function() { function g() {} /window._cf_chl_opt = {}/; };",
            False,
        ),
        (
            "fn_expr_body_not_member_ctx",
            'const f = function() { "str"(); const msg = "window._cf_chl_opt = {};"; };',
            False,
        ),
        (
            "switch_case_fn_decl_regex",
            "switch (1) { case 1: function g() {} /window._cf_chl_opt = {}/; }",
            False,
        ),
        (
            "label_block_regex",
            "label: { 1; } /window._cf_chl_opt = {}/;",
            False,
        ),
        (
            "class_static_block_fn_decl_regex",
            "class C { static { function g() {} /window._cf_chl_opt = {}/; } }",
            False,
        ),
        (
            "class_static_async_method_still_works",
            "class C { static async foo() { await /window._cf_chl_opt = {}/; } }",
            False,
        ),
        # Round 21 L1: leading-dot decimals and exponent signs (plus hex subtraction).
        (
            "obj_async_leading_dot_decimal_method",
            "const o = { async .5() { await /window._cf_chl_opt = {}/; } };",
            False,
        ),
        (
            "obj_async_exponent_method",
            "const o = { async 1e-1() { await /window._cf_chl_opt = {}/; } };",
            False,
        ),
        (
            "hex_minus_not_exponent",
            'const n = 0x1e-1; const msg = "window._cf_chl_opt = {};";',
            False,
        ),
        # Round 21 L2: private class fields must not trigger challenge identifier regexes.
        (
            "class_private_cf_chl_opt_decl",
            "class C { #_cf_chl_opt = 1; }",
            False,
        ),
        (
            "class_private_cf_chl_opt_assign",
            "class C { #_cf_chl_opt = 0; m(v) { this.#_cf_chl_opt = v; } }",
            False,
        ),
        # Round 22 M1: no ASI before '{' of method, generator, or static block.
        (
            "class_async_method_newline_before_brace",
            "class C { async f()\n{ await /window._cf_chl_opt = {}/; } }",
            False,
        ),
        (
            "class_gen_method_newline_before_brace",
            "class C { *f()\n{ yield /window._cf_chl_opt = {}/; } }",
            False,
        ),
        (
            "class_static_newline_before_brace",
            "class C { static\n{ function g() {} /window._cf_chl_opt = {}/; } }",
            False,
        ),
        (
            "class_async_method_newline_before_brace_reverse",
            "class C { async f()\n{ await /'/; } } window._cf_chl_opt = {};",
            True,
        ),
        # Round 22 M2: ASI after newline following return/break/continue/debugger/yield.
        (
            "asi_return_newline_block_regex",
            "function f() { return\n{} /window._cf_chl_opt = {}/; }",
            False,
        ),
        (
            "return_same_line_obj_div",
            'function f() { return {} / 2; } const msg = "/window._cf_chl_opt = {};";',
            False,
        ),
        (
            "asi_break_newline_regex",
            "while (false) { break\n/window._cf_chl_opt = {}/.test(s); }",
            False,
        ),
        (
            "asi_continue_newline_regex",
            "while (false) { continue\n/window._cf_chl_opt = {}/.test(s); }",
            False,
        ),
        (
            "asi_debugger_newline_regex",
            "debugger\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "asi_yield_newline_block_regex",
            "function* g() { yield\n{} /window._cf_chl_opt = {}/; }",
            False,
        ),
        # Round 22 M3: spread '...' must not set prev_was_dot before await.
        (
            "spread_await_regex",
            "async function f(s) { return [...await /window._cf_chl_opt = {}/.exec(s)]; }",
            False,
        ),
        # Round 22 L1: keyword-named methods in object literals and class bodies.
        (
            "obj_method_named_async",
            "const o = { async() { function g() {} /window._cf_chl_opt = {}/; } };",
            False,
        ),
        (
            "obj_async_method_named_class",
            "const o = { async class() { await /window._cf_chl_opt = {}/; } };",
            False,
        ),
        (
            "obj_async_method_named_function",
            "const o = { async function() { await /window._cf_chl_opt = {}/; } };",
            False,
        ),
        (
            "obj_gen_method_named_class",
            "const o = { *class() { yield /window._cf_chl_opt = {}/; } };",
            False,
        ),
        (
            "class_method_named_static",
            "class C { static() { function g() {} /window._cf_chl_opt = {}/; } }",
            False,
        ),
        (
            "obj_prop_async_arrow_still_works",
            "const o = { f: async () => await /'/g }; window._cf_chl_opt = {};",
            True,
        ),
        (
            "async_arrow_object_literal_stays_async",
            "const f = async x => ({ a: await /'/g }); window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        (
            "gen_nested_plain_arrow_yield_is_div",
            'function* g() { const f = () => yield / 2; const msg = "/window._cf_chl_opt = {};"; }',
            False,
        ),
        # L2: contextual identifiers as async-arrow params or object/class method names.
        (
            "obj_async_of_method_await_regex",
            "const o = { async of() { await /'/g; } }; window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        (
            "obj_gen_yield_method_yield_regex",
            "const o = { *yield() { yield /'/g; } }; window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        (
            "async_of_arrow_param_await_regex",
            "const f = async of => await /'/g; window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        (
            "async_async_arrow_param_await_regex",
            "const f = async async => await /'/g; window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        (
            "async_yield_arrow_param_await_regex",
            "const f = async yield => await /'/g; window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        (
            "for_const_async_of_regex",
            "for (const async of /'/g) {} window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        # MEDIUM-1(b): async function declaration vs expression and export default async function.
        (
            "async_fn_decl_followed_by_regex",
            "async function f() {} /'/g.test(s); window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        (
            "async_fn_expr_followed_by_div",
            "const f = async function() {} / 2; window._cf_chl_opt = {}; const z = ' / 2';",
            True,
        ),
        # MEDIUM-1(c): optional catch binding followed by regex literal.
        (
            "optional_catch_followed_by_regex",
            "try {} catch {} /'/g.test(s); window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        # MEDIUM-1(d): for (const of of /'/g) and for (const x of of / 2).
        (
            "for_const_of_of_regex",
            "for (const of of /'/g) {} window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        (
            "for_const_x_of_of_div",
            "for (const x of of / 2) {} window._cf_chl_opt = {}; const z = ' / 2';",
            True,
        ),
        (
            "for_destructuring_of_regex",
            "for (const { of } of /'/g) {} window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        # MEDIUM-1(e): computed async and generator method names.
        (
            "obj_computed_async_method_await_regex",
            "const o = { async [key]() { await /'/g; } }; window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        (
            "class_static_async_and_gen_computed_methods",
            "class C { static async [k]() { await /'/g; } *[g]() { yield /'/g; } } window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        (
            "class_computed_async_gen_method",
            "class C { async *[k]() { await /'/g; yield /'/g; } } window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
    ],
)
def test_round18_classic_js_lexer_parity(
    name: str,
    script: str,
    should_flag: bool,
) -> None:
    body = f"<html><body><script>{script}</script></body></html>".encode()
    expected_kind = "hard_challenge" if should_flag else "none"
    expected_vendor = "cloudflare" if should_flag else ""

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


@pytest.mark.parametrize(
    ("name", "script", "should_flag"),
    [
        # L4/L5: module mode HTML-like comment semantics tested directly on lexer;
        # HTML integration tests use valid ES module syntax.
        ("module_html_open_comment_disabled", "let a = 0, b = 2; if (a < ! --b) { window._cf_chl_opt = {}; }", True),
        ("module_html_close_comment_disabled", "let n = 1; if (n-- > 0) { window._cf_chl_opt = {}; }", True),
        # Round 20 M1: ternary false branch ends inner braceless arrow scope.
        (
            "module_ternary_false_branch_ends_arrow",
            "false ? () => 1 : await /window._cf_chl_opt = {}/g;",
            False,
        ),
        (
            "module_ternary_false_branch_reverse_control",
            "false ? () => 1 : await /'/g; window._cf_chl_opt = {};",
            True,
        ),
        # M3: export default regex, object literal division, and declarations.
        (
            "export_default_regex",
            "export default /'/g; window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        (
            "export_default_obj_literal_div",
            "export default { valueOf() { return 10; } } / 2; window._cf_chl_opt = {}; const z = ' / 2';",
            True,
        ),
        (
            "export_default_fn_regex",
            "export default function() {} /'/g.test(s); window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        (
            "export_default_class_regex",
            "export default class {} /'/g.test(s); window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        (
            "export_default_async_fn_regex",
            "export default async function() {} /'/g.test(s); window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
        (
            "export_async_fn_regex",
            "export async function f() {} /'/g.test(s); window._cf_chl_opt = {}; const z = 'end';",
            True,
        ),
    ],
)
def test_round18_module_js_lexer_parity(
    name: str,
    script: str,
    should_flag: bool,
) -> None:
    body = f'<html><body><script type="module">{script}</script></body></html>'.encode()
    expected_kind = "hard_challenge" if should_flag else "none"
    expected_vendor = "cloudflare" if should_flag else ""

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


@pytest.mark.parametrize(
    ("name", "content_type", "body", "expected_kind", "expected_vendor"),
    [
        # MEDIUM-2: multi-text-node single <script> (CDATA split in XHTML) MUST accumulate.
        (
            "xhtml_single_script_cdata_split",
            "application/xhtml+xml",
            b"<html><body><script>window._cf_chl<![CDATA[_opt = {};]]></script></body></html>",
            "hard_challenge",
            "cloudflare",
        ),
        # L1: XHTML comment-split token inside single <script> MUST NOT fast-exit.
        (
            "xhtml_single_script_comment_split",
            "application/xhtml+xml",
            b"<html><body><script>window._cf_chl<!-- x -->_opt = {};</script></body></html>",
            "hard_challenge",
            "cloudflare",
        ),
        # Round 20 L2: XHTML processing instruction splitting token MUST NOT fast-exit.
        (
            "xhtml_single_script_pi_split",
            "application/xhtml+xml",
            b"<html><body><script>window._cf_chl<?split x?>_opt = {};</script></body></html>",
            "hard_challenge",
            "cloudflare",
        ),
        # Round 20 L3: non-HTTP(S) script src schemes ignored.
        (
            "data_uri_script_src_ignored",
            "text/html",
            b"<html><body><p>Just a moment</p><script src=\"data:text/javascript,const%20label='AwsWafCaptcha';\"></script></body></html>",
            "none",
            "",
        ),
        (
            "javascript_uri_script_src_ignored",
            "text/html",
            b'<html><body><p>Just a moment</p><script src="javascript:/*challenges.cloudflare.com/turnstile*/void(0)"></script></body></html>',
            "none",
            "",
        ),
        (
            "blob_uri_script_src_ignored",
            "text/html",
            b'<html><body><p>Just a moment</p><script src="blob:https://challenges.cloudflare.com/turnstile/123"></script></body></html>',
            "none",
            "",
        ),
        # Round 21 L3: relative paths without leading '/' normalized.
        (
            "relative_cf_challenge_script_no_leading_slash",
            "text/html",
            b'<html><body><script src="cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script></body></html>',
            "hard_challenge",
            "cloudflare",
        ),
        (
            "dot_relative_cf_challenge_script",
            "text/html",
            b'<html><body><script src="./cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script></body></html>',
            "hard_challenge",
            "cloudflare",
        ),
        (
            "relative_cf_jsd_script_no_leading_slash_ignored",
            "text/html",
            b'<html><body><script src="cdn-cgi/challenge-platform/scripts/jsd/main.js"></script></body></html>',
            "none",
            "",
        ),
        # Round 21 L4: Cloudflare /jsd/ iframe excluded just like script.
        (
            "cf_jsd_iframe_ignored",
            "text/html",
            b'<html><body><iframe src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></iframe></body></html>',
            "none",
            "",
        ),
        # Round 22 L2: private #ident excluded from AWS WAF challenge/captcha substring check.
        (
            "aws_waf_private_ident_ignored",
            "text/html",
            b"<html><body><p>Just a moment</p><script>class C { #AwsWafCaptcha; } AwsWafIntegration.getToken();</script></body></html>",
            "none",
            "",
        ),
        # Round 22 bonus: /jsd/ on challenges.cloudflare.com excluded even with Just a moment title.
        (
            "cf_jsd_challenges_domain_ignored",
            "text/html",
            b'<html><head><title>Just a moment...</title></head><body><script src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script></body></html>',
            "none",
            "",
        ),
        # L3: MathML <math> ignored by canonical markupever parser.
        (
            "html5_mathml_script_ignored",
            "text/html",
            b"<html><body><math><script>window._cf_chl_opt = {};</script></math></body></html>",
            "none",
            "",
        ),
        (
            "html5_mathml_self_closing_mrow",
            "text/html",
            b"<html><body><math><mrow/></math><p>visible</p></body></html>",
            "none",
            "",
        ),
        # MEDIUM-2: separate <script> elements MUST NOT bridge tokens/parens across boundaries.
        (
            "separate_scripts_no_opt_bridge",
            "text/html",
            b"<html><body><script>window._cf_chl_opt</script><script>= {};</script></body></html>",
            "none",
            "",
        ),
        (
            "separate_scripts_no_waf_call_bridge",
            "text/html",
            b"<html><body><script>AwsWafCaptcha.renderCaptcha</script><script>();</script></body></html>",
            "none",
            "",
        ),
        (
            "separate_scripts_no_challenge_word_bridge",
            "text/html",
            b"<html><body><p>Just a moment</p><script>AwsWafIntegration.getToken(); chal</script><script>lenge();</script></body></html>",
            "none",
            "",
        ),
        # MEDIUM-3: script type/language/nomodule strictly follow HTML spec.
        (
            "script_type_module_with_param_ignored",
            "text/html",
            b'<html><body><script type="module;example">window._cf_chl_opt = {};</script></body></html>',
            "none",
            "",
        ),
        (
            "script_type_js_with_charset_param_ignored",
            "text/html",
            b'<html><body><script type="text/javascript; charset=utf-8">window._cf_chl_opt = {};</script></body></html>',
            "none",
            "",
        ),
        (
            "script_type_module_exact_active",
            "text/html",
            b'<html><body><script type="module">window._cf_chl_opt = {};</script></body></html>',
            "hard_challenge",
            "cloudflare",
        ),
        (
            "script_type_js15_active",
            "text/html",
            b'<html><body><script type="text/javascript1.5">window._cf_chl_opt = {};</script></body></html>',
            "hard_challenge",
            "cloudflare",
        ),
        (
            "script_legacy_language_js_active",
            "text/html",
            b'<html><body><script language="JavaScript">window._cf_chl_opt = {};</script></body></html>',
            "hard_challenge",
            "cloudflare",
        ),
        (
            "script_legacy_language_unknown_ignored",
            "text/html",
            b'<html><body><script language="vbscript">window._cf_chl_opt = {};</script></body></html>',
            "none",
            "",
        ),
        (
            "script_classic_nomodule_ignored",
            "text/html",
            b"<html><body><script nomodule>window._cf_chl_opt = {};</script></body></html>",
            "none",
            "",
        ),
        (
            "script_module_nomodule_still_active",
            "text/html",
            b'<html><body><script type="module" nomodule>window._cf_chl_opt = {};</script></body></html>',
            "hard_challenge",
            "cloudflare",
        ),
        # MEDIUM-3: iframe srcdoc overrides src.
        (
            "iframe_srcdoc_overrides_datadome_src",
            "text/html",
            b'<html><body><iframe srcdoc="<p>Hello</p>" src="https://geo.captcha-delivery.com/captcha/"></iframe></body></html>',
            "none",
            "",
        ),
        (
            "iframe_without_srcdoc_datadome_src_active",
            "text/html",
            b'<html><body><iframe src="https://geo.captcha-delivery.com/captcha/"></iframe></body></html>',
            "hard_challenge",
            "datadome",
        ),
        # LOW-3: non-void <div/> inside hidden HTML element must NOT close <div hidden>.
        (
            "html5_hidden_div_nested_self_closing_div",
            "text/html",
            b'<html><body><div hidden="hidden"><div/></div><div id="px-captcha"></div></body></html>',
            "none",
            "",
        ),
        # LOW-3 FN control: after hidden div is properly closed, px-captcha IS detected.
        (
            "html5_hidden_div_closed_then_px_captcha",
            "text/html",
            b'<html><body><div hidden="hidden"><div></div></div><div id="px-captcha"></div></body></html>',
            "hard_challenge",
            "perimeterx",
        ),
        # LOW-4: case-sensitive XHTML element and attribute names.
        (
            "xhtml_uppercase_script_ignored",
            "application/xhtml+xml",
            b"<html><body><SCRIPT>window._cf_chl_opt={};</SCRIPT></body></html>",
            "none",
            "",
        ),
        (
            "xhtml_uppercase_src_attr_ignored",
            "application/xhtml+xml",
            b'<html><body><p>Just a moment</p><script SRC="https://challenges.cloudflare.com/turnstile/v0/api.js"></script></body></html>',
            "none",
            "",
        ),
        (
            "xhtml_lowercase_script_and_src_active",
            "application/xhtml+xml",
            b'<html><body><p>Just a moment</p><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script></body></html>',
            "hard_challenge",
            "cloudflare",
        ),
        (
            "xhtml_uppercase_srcdoc_does_not_override_src",
            "application/xhtml+xml",
            b'<html><body><iframe SRCDOC="&lt;p&gt;hi&lt;/p&gt;" src="https://geo.captcha-delivery.com/captcha/"></iframe></body></html>',
            "hard_challenge",
            "datadome",
        ),
        (
            "xhtml_lowercase_srcdoc_overrides_src",
            "application/xhtml+xml",
            b'<html><body><iframe srcdoc="&lt;p&gt;hi&lt;/p&gt;" src="https://geo.captcha-delivery.com/captcha/"></iframe></body></html>',
            "none",
            "",
        ),
        (
            "html5_hidden_div_with_svg_then_px_captcha",
            "text/html",
            b'<html><body><div hidden="hidden"><svg><g/></svg></div><div id="px-captcha"></div></body></html>',
            "hard_challenge",
            "perimeterx",
        ),
        (
            "html5_hidden_div_with_unclosed_math_does_not_break_after_close",
            "text/html",
            b'<html><body><div hidden="hidden"><math><mi/></math><div/></div><div id="px-captcha"></div></body></html>',
            "none",
            "",
        ),
        (
            "script_empty_type_classic_active",
            "text/html",
            b'<html><body><script type="">window._cf_chl_opt = {};</script></body></html>',
            "hard_challenge",
            "cloudflare",
        ),
        (
            "script_nomodule_external_turnstile_ignored",
            "text/html",
            b'<html><body><p>Just a moment</p><script nomodule src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script></body></html>',
            "none",
            "",
        ),
        (
            "script_module_nomodule_external_turnstile_active",
            "text/html",
            b'<html><body><p>Just a moment</p><script type="module" nomodule src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script></body></html>',
            "hard_challenge",
            "cloudflare",
        ),
        (
            "script_legacy_language_empty_active",
            "text/html",
            b'<html><body><script language="">window._cf_chl_opt = {};</script></body></html>',
            "hard_challenge",
            "cloudflare",
        ),
        (
            "script_legacy_language_js15_active",
            "text/html",
            b'<html><body><script language="JavaScript1.5">window._cf_chl_opt = {};</script></body></html>',
            "hard_challenge",
            "cloudflare",
        ),
    ],
)
async def test_round18_script_iframe_hidden_xhtml_parity(
    name: str,
    content_type: str,
    body: bytes,
    expected_kind: str,
    expected_vendor: str,
) -> None:
    blk_me = classify_response_block(200, {"content-type": content_type}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"

    if name in {
        "separate_scripts_no_opt_bridge",
        "script_type_module_with_param_ignored",
        "html5_hidden_div_nested_self_closing_div",
        "xhtml_uppercase_script_ignored",
        "xhtml_uppercase_src_attr_ignored",
        "xhtml_single_script_cdata_split",
    }:
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r18",
                final_url="https://example.com/r18",
                status_code=200,
                reason="OK",
                headers={"content-type": content_type},
                body=body,
                content_type=content_type,
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r18")
        finally:
            await extractor.aclose()
        if expected_kind == "hard_challenge":
            assert res.error is not None
            assert res.error.startswith("HTTP 200 from origin:")
            assert "use browser tool" in res.error
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"


def test_round18_script_eof_unclosed_classification() -> None:
    parsed = policy._parse_interstitial_html("<script>window._cf_chl_opt = {};")
    assert parsed is not None
    assert parsed.script_texts == [("window._cf_chl_opt = {};", False)]
    assert (
        classify_response_block(
            200,
            {"content-type": "text/html"},
            b"<html><body><script>window._cf_chl_opt = {};",
        ).kind
        == "hard_challenge"
    )


def test_round19_strip_js_module_html_comments_direct() -> None:
    open_js = "if (a <!-- b) { window._cf_chl_opt = {}; }"
    assert "_cf_chl_opt" not in policy._strip_js_strings_and_comments(open_js, is_module=False)
    assert "_cf_chl_opt" in policy._strip_js_strings_and_comments(open_js, is_module=True)

    close_js = "a\n--> window._cf_chl_opt = {};"
    assert "_cf_chl_opt" not in policy._strip_js_strings_and_comments(close_js, is_module=False)
    assert "_cf_chl_opt" in policy._strip_js_strings_and_comments(close_js, is_module=True)


async def test_round19_es2019_line_sep_in_string_and_mathml_extract_one() -> None:
    for ch in ("\u2028", "\u2029"):
        body = f'<html><body><script>const s = "intro{ch}window._cf_chl_opt = {{}};";</script></body></html>'.encode()
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r19-str",
                final_url="https://example.com/r19-str",
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html"},
                body=body,
                content_type="text/html",
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r19-str")
        finally:
            await extractor.aclose()
        assert res.error is None
        assert res.metadata.block_kind == "none"

    math_html = "<html><body><math><mrow/></math><p>visible</p></body></html>"
    me_parsed = policy._parse_interstitial_html(math_html)
    assert me_parsed is not None
    assert " ".join(me_parsed.visible_parts).strip() == "visible"

    comment_split_body = b"<html><body><script>window._cf_chl<!-- x -->_opt = {};</script></body></html>"
    stub_xhtml = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/r19.xhtml",
            final_url="https://example.com/r19.xhtml",
            status_code=200,
            reason="OK",
            headers={"content-type": "application/xhtml+xml"},
            body=comment_split_body,
            content_type="application/xhtml+xml",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub_xhtml)  # type: ignore[arg-type]
    try:
        res_xhtml = await extractor.extract_one("https://example.com/r19.xhtml")
    finally:
        await extractor.aclose()
    assert res_xhtml.error is not None
    assert res_xhtml.error.startswith("HTTP 200 from origin:")
    assert stub_xhtml.calls == 1


async def test_round20_crlf_pi_and_data_uri_extract_one() -> None:
    cases = [
        (
            "text/html",
            b'<p>Docs</p><script>const msg = "line\\\r\nwindow._cf_chl_opt = {};";</script>',
            False,
        ),
        (
            "application/xhtml+xml",
            b"<html><body><script>window._cf_chl<?split x?>_opt = {};</script></body></html>",
            True,
        ),
        (
            "text/html",
            b"<html><body><p>Just a moment</p><script src=\"data:text/javascript,const%20label='AwsWafCaptcha';\"></script></body></html>",
            False,
        ),
        (
            "text/html",
            b"<html><body><script>const o = { async 'read'() { await /'/g; } }; window._cf_chl_opt = {};</script></body></html>",
            True,
        ),
    ]
    for content_type, body, should_block in cases:
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r20",
                final_url="https://example.com/r20",
                status_code=200,
                reason="OK",
                headers={"content-type": content_type},
                body=body,
                content_type=content_type,
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r20")
        finally:
            await extractor.aclose()
        if should_block:
            assert res.error is not None
            assert res.error.startswith("HTTP 200 from origin:")
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"


async def test_round21_m1_m3_l2_l4_extract_one() -> None:
    cases = [
        (
            b"<html><body><script>const f = async x => x\n !== await /window._cf_chl_opt = {}/;</script></body></html>",
            False,
        ),
        (
            b"<html><body><script>const f = x => function() { function g() {} /window._cf_chl_opt = {}/; };</script></body></html>",
            False,
        ),
        (
            b"<html><body><script>class C { #_cf_chl_opt = 0; m(v) { this.#_cf_chl_opt = v; } }</script></body></html>",
            False,
        ),
        (
            b'<html><body><script src="cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script></body></html>',
            True,
        ),
        (
            b'<html><body><iframe src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></iframe></body></html>',
            False,
        ),
    ]
    for body, should_block in cases:
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r21",
                final_url="https://example.com/r21",
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html"},
                body=body,
                content_type="text/html",
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r21")
        finally:
            await extractor.aclose()
        if should_block:
            assert res.error is not None
            assert res.error.startswith("HTTP 200 from origin:")
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"


async def test_round22_json_strings_and_extract_one() -> None:
    assert classify_response_block(200, {}, b'"<div id=px-captcha></div>"').kind == "none"
    assert classify_response_block(202, {}, b'"AwsWafIntegration"').kind == "none"

    cases = [
        (
            b"<html><body><script>class C { async f()\n{ await /'/; } } window._cf_chl_opt = {};</script></body></html>",
            True,
        ),
        (
            b"<html><body><script>function f() { return\n{} /window._cf_chl_opt = {}/; }</script></body></html>",
            False,
        ),
        (
            b"<html><body><script>async function f(s) { return [...await /window._cf_chl_opt = {}/.exec(s)]; }</script></body></html>",
            False,
        ),
        (
            b"<html><body><p>Just a moment</p><script>class C { #AwsWafCaptcha; } AwsWafIntegration.getToken();</script></body></html>",
            False,
        ),
        (
            b'<html><head><title>Just a moment...</title></head><body><script src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script></body></html>',
            False,
        ),
    ]
    for body, should_block in cases:
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r22",
                final_url="https://example.com/r22",
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html"},
                body=body,
                content_type="text/html",
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r22")
        finally:
            await extractor.aclose()
        if should_block:
            assert res.error is not None
            assert res.error.startswith("HTTP 200 from origin:")
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# Round 23 hardening regressions (MEDIUM-1..3, LOW-1..4)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "script", "should_flag"),
    [
        # MEDIUM-1: comma inside nested array/call in object literal must NOT start a member header.
        (
            "obj_nested_array_comma_await_regex",
            "async function f() { return {x: [0, await /window._cf_chl_opt = {}/]}; }",
            False,
        ),
        (
            "obj_nested_array_comma_await_regex_reverse",
            "async function f() { return {x: [0, await /'/]}; } window._cf_chl_opt = {};",
            True,
        ),
        (
            "obj_nested_array_comma_yield_regex",
            "function* f() { return {x: [0, yield /window._cf_chl_opt = {}/]}; }",
            False,
        ),
        (
            "obj_nested_call_comma_await_regex",
            "async function f() { return {x: foo(0, await /window._cf_chl_opt = {}/)}; }",
            False,
        ),
        (
            "obj_nested_array_comma_async_arrow_await_regex",
            "const o = {x: [0, async () => await /window._cf_chl_opt = {}/]};",
            False,
        ),
        (
            "obj_nested_obj_close_no_member_header",
            "async function f() { const o = { a: { b: 1 }, c: await /window._cf_chl_opt = {}/ }; }",
            False,
        ),
        (
            "class_field_nested_obj_close_then_semicolon_method",
            "class C { x = { a: 1 }; async y() { await /window._cf_chl_opt = {}/; } }",
            False,
        ),
        # MEDIUM-2: ASI after break <label> and continue <label>.
        (
            "break_label_newline_regex",
            "outer: while (false) { break outer\n /window._cf_chl_opt = {}/.test(s) }",
            False,
        ),
        (
            "continue_label_newline_regex",
            "outer: while (false) { continue outer\n /window._cf_chl_opt = {}/.test(s) }",
            False,
        ),
        (
            "break_contextual_label_newline_regex",
            "async: while (false) { break async\n /window._cf_chl_opt = {}/.test(s) }",
            False,
        ),
        (
            "break_label_newline_regex_reverse",
            "outer: while (false) { break outer\n /'/.test(s) } window._cf_chl_opt = {};",
            True,
        ),
        # LOW-1: nested sync function/method parameter defaults must NOT inherit outer async/gen scope.
        (
            "nested_sync_fn_params_dont_inherit_async",
            "async function f() { function g(await, a = await / 2) {} window._cf_chl_opt = {}; }",
            True,
        ),
        (
            "nested_sync_fn_params_dont_inherit_gen",
            "function* f() { function g(yield, a = yield / 2) {} window._cf_chl_opt = {}; }",
            True,
        ),
        (
            "nested_sync_method_params_dont_inherit_async",
            "async function f() { const o = { m(await, a = await / 2) {} }; window._cf_chl_opt = {}; }",
            True,
        ),
        (
            "param_default_inner_async_arrow_stays_async",
            "function g(a = async () => await /window._cf_chl_opt = {}/) {}",
            False,
        ),
        # LOW-2: hashbang comment at start of classic script.
        (
            "classic_hashbang_ignored",
            "#! window._cf_chl_opt = {}\nconst x = 1;",
            False,
        ),
        (
            "classic_hashbang_body_still_active",
            "#! comment\nwindow._cf_chl_opt = {};",
            True,
        ),
        # LOW-3: Unicode identifier continuations and U+FEFF whitespace.
        (
            "unicode_combining_mark_prefix_not_cf_opt",
            "const cafe\u0301_cf_chl_opt = 0;",
            False,
        ),
        (
            "unicode_combining_mark_suffix_not_cf_opt",
            "const _cf_chl_opt\u0301 = 0;",
            False,
        ),
        (
            "unicode_ident_before_dot_cf_opt_active",
            "const cafe\u0301 = {}; cafe\u0301._cf_chl_opt = {};",
            True,
        ),
        (
            "ufeff_whitespace_before_assign_active",
            "window._cf_chl_opt\ufeff= {};",
            True,
        ),
        (
            "unicode_turkish_dotted_I_not_cf_opt",
            "const \u0130_cf_chl_opt = {};",
            False,
        ),
        (
            "unicode_kelvin_k_not_goku_props",
            "const go\u212auProps = {}; AwsWafIntegration.getToken();",
            False,
        ),
    ],
)
def test_round23_classic_js_lexer_parity(
    name: str,
    script: str,
    should_flag: bool,
) -> None:
    body = f"<html><body><script>{script}</script></body></html>".encode()
    expected_kind = "hard_challenge" if should_flag else "none"
    expected_vendor = "cloudflare" if should_flag else ""

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


@pytest.mark.parametrize(
    ("name", "script", "should_flag"),
    [
        # MEDIUM-3: static import / export ... from followed by newline + RegExp.
        (
            "module_import_default_regex",
            "import x from 'x'\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "module_import_side_effect_regex",
            "import 'x'\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "module_import_star_as_regex",
            "import * as ns from 'x'\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "module_import_named_regex",
            "import { a, b as c } from 'x'\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "module_import_default_and_named_regex",
            "import x, { a } from 'x'\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "module_import_with_attrs_regex",
            "import x from 'x' with { type: 'json' }\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "module_export_named_from_regex",
            "export { x } from 'x'\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "module_export_star_from_regex",
            "export * from 'x'\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "module_export_star_as_from_regex",
            "export * as ns from 'x'\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "module_import_default_regex_reverse",
            "import x from 'x'\n/'/.test(s)\nwindow._cf_chl_opt = {};",
            True,
        ),
        (
            "module_import_async_ident_from_regex",
            "import async from 'x'\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "module_import_from_ident_from_regex",
            "import from from 'x'\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "module_import_star_as_from_regex",
            "import * as from from 'x'\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "module_export_clause_no_leak_after_regex",
            "const x = 1; export { x }\n/re/\nlet from; from = 'x'\n/ 2; window._cf_chl_opt = {}; const z = ' / 2';",
            True,
        ),
        # Dynamic import(), import.meta, and export default string stay expressions (division).
        (
            "module_dynamic_import_div",
            "import('x')\n/ 2; window._cf_chl_opt = {}; const z = ' / 2';",
            True,
        ),
        (
            "module_import_meta_div",
            "import.meta\n/ 2; window._cf_chl_opt = {}; const z = ' / 2';",
            True,
        ),
        (
            "module_export_default_str_div",
            'export default "s"\n/ 2; window._cf_chl_opt = {}; const z = " / 2";',
            True,
        ),
        # LOW-2: hashbang in module mode.
        (
            "module_hashbang_ignored",
            "#! window._cf_chl_opt = {}\nexport const x = 1;",
            False,
        ),
    ],
)
def test_round23_module_js_lexer_parity(
    name: str,
    script: str,
    should_flag: bool,
) -> None:
    body = f'<html><body><script type="module">{script}</script></body></html>'.encode()
    expected_kind = "hard_challenge" if should_flag else "none"
    expected_vendor = "cloudflare" if should_flag else ""

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


async def test_round23_private_unicode_json_huge_int_bom_and_extract_one(
) -> None:
    # LOW-3: Unicode combining mark in private class field must not trigger AWS WAF substring match.
    aws_body = (
        "<html><body><p>Just a moment</p>"
        "<script>class C { #cafe\u0301Captcha; } AwsWafIntegration.getToken();</script>"
        "</body></html>"
    ).encode()
    assert classify_response_block(200, {"content-type": "text/html"}, aws_body).kind == "none"

    # LOW-4: >4300-digit ints & BOM parity on HTTP 200 and 202 JSON payloads without Content-Type.
    huge_202 = b'["AwsWafIntegration",' + b"1" * 4301 + b"]"
    huge_200 = b'["<!--",' + b"1" * 4301 + b',\"--><div id=px-captcha></div>\"]'
    bom_str = '\ufeff["AwsWafIntegration"]'
    bom_bytes = b'\xef\xbb\xbf["AwsWafIntegration"]'
    bom_huge = b'\xef\xbb\xbf["AwsWafIntegration",' + b"1" * 4301 + b"," + b'"a",' * 10000 + b'"b"]'
    assert classify_response_block(202, {}, huge_202).kind == "none"
    assert classify_response_block(200, {}, huge_200).kind == "none"
    assert classify_response_block(202, {}, bom_str).kind == "none"
    assert classify_response_block(202, {}, bom_bytes).kind == "none"
    assert classify_response_block(202, {}, bom_huge).kind == "none"
    assert policy._is_json_container_payload(bom_huge[:32768].decode("utf-8", errors="ignore"), bom_huge)
    assert policy._is_json_container_payload(bom_str)

    cases = [
        (
            200,
            "text/html",
            b"<html><body><script>async function f() { return {x: [0, await /window._cf_chl_opt = {}/]}; }</script></body></html>",
            False,
        ),
        (
            200,
            "text/html",
            b"<html><body><script>outer: while (false) { break outer\n /window._cf_chl_opt = {}/.test(s) }</script></body></html>",
            False,
        ),
        (
            200,
            "text/html",
            b"<html><body><script type=\"module\">import x from 'x'\n/window._cf_chl_opt = {}/.test(s);</script></body></html>",
            False,
        ),
        (
            200,
            "text/html",
            b"<html><body><script>async function f() { function g(await, a = await / 2) {} window._cf_chl_opt = {}; }</script></body></html>",
            True,
        ),
        (
            200,
            "text/html",
            b"<html><body><script>#! window._cf_chl_opt = {}\nconst x = 1;</script></body></html>",
            False,
        ),
        (
            200,
            "text/html",
            aws_body,
            False,
        ),
        (
            200,
            "",
            huge_200,
            False,
        ),
    ]
    for status, content_type, body, should_block in cases:
        hdrs = {"content-type": content_type} if content_type else {}
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r23",
                final_url="https://example.com/r23",
                status_code=status,
                reason="OK",
                headers=hdrs,
                body=body,
                content_type=content_type,
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r23")
        finally:
            await extractor.aclose()
        if should_block:
            assert res.error is not None
            assert res.error.startswith("HTTP 200 from origin:")
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# Round 24 hardening regressions (MEDIUM-1..5, LOW-1..4)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "script", "should_flag"),
    [
        # MEDIUM-2: ASI after uninitialized let/var declarations (and controls).
        ("let_uninit_newline_regex", "let x\n/window._cf_chl_opt = {}/.test(s);", False),
        ("var_uninit_newline_regex", "var x\n/window._cf_chl_opt = {}/.test(s);", False),
        ("let_multi_uninit_newline_regex", "let x, y\n/window._cf_chl_opt = {}/.test(s);", False),
        ("let_init_then_uninit_newline_regex", "let a = 1, b\n/window._cf_chl_opt = {}/.test(s);", False),
        ("var_async_uninit_newline_regex", "var async\n/window._cf_chl_opt = {}/.test(s);", False),
        ("let_uninit_newline_regex_reverse", "let x\n/'/.test(s);\nwindow._cf_chl_opt = {};", True),
        ("let_init_newline_div", "let x = 1\n/ 2; window._cf_chl_opt = {}; const z = ' / 2';", True),
        ("sloppy_let_assign_newline_div", "let = 1\n/ 2; window._cf_chl_opt = {}; const z = ' / 2';", True),
        ("sloppy_let_ident_newline_div", "let\n/ 2; window._cf_chl_opt = {}; const z = ' / 2';", True),
        # MEDIUM-3: computed property names inside class bodies inherit enclosing scope; static {} isolates.
        (
            "class_computed_key_inherits_async",
            "async function f() { class C { [await /window._cf_chl_opt = {}/]() {} } }",
            False,
        ),
        (
            "class_computed_key_inherits_gen",
            "function* f() { class C { [yield /window._cf_chl_opt = {}/]() {} } }",
            False,
        ),
        (
            "class_static_computed_key_inherits_async",
            "async function f() { class C { static [await /window._cf_chl_opt = {}/]() {} } }",
            False,
        ),
        (
            "class_getter_computed_key_inherits_async",
            "async function f() { class C { get [await /window._cf_chl_opt = {}/]() {} } }",
            False,
        ),
        (
            "class_static_block_with_computed_sibling",
            "async function f() { class C { static { function g() {} /window._cf_chl_opt = {}/; } [await /window._cf_chl_opt = {}/]() {} } }",
            False,
        ),
        # MEDIUM-4: nested {} inside class extends clause.
        (
            "class_extends_mixin_obj_newline_regex",
            "class C extends mixin({}) {}\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "class_extends_class_expr_newline_regex",
            "class C extends (class {}) {}\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "class_extends_paren_obj_prop_newline_regex",
            "class C extends ({ a: 1 }).B {}\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "class_extends_arrow_iife_regex",
            "class C extends (() => { return /window._cf_chl_opt = {}/; })() {}",
            False,
        ),
        # LOW-1: computed getter/setter keeps sync method boundary.
        (
            "obj_computed_getter_sync_boundary",
            "async function f() { const o = { get [x]() { let await = 1; return await / 2; } }; } window._cf_chl_opt = {};",
            True,
        ),
        (
            "obj_computed_setter_sync_boundary",
            "async function f() { const o = { set [x](v) { let await = 1; return await / 2; } }; } window._cf_chl_opt = {};",
            True,
        ),
        (
            "class_computed_getter_sync_boundary",
            "async function f() { class C { get [x]() { let await = 1; return await / 2; } } } window._cf_chl_opt = {};",
            True,
        ),
        # LOW-2: Unicode escapes \uXXXX and \u{H+} in JS identifiers.
        ("escape_braced_prefix_not_cf_opt", "const \\u{61}_cf_chl_opt = {};", False),
        ("escape_hex4_prefix_not_cf_opt", "const \\u0061_cf_chl_opt = {};", False),
        ("escape_braced_suffix_not_cf_opt", "const _cf_chl_opt\\u{61} = {};", False),
        ("escape_combining_prefix_not_cf_opt", "const cafe\\u{301}_cf_chl_opt = {};", False),
        ("escape_dot_prop_decodes_cf_opt", "window.\\u005fcf_chl_opt = {};", True),
        (
            "escape_async_not_modifier_sync_method",
            "async function f() { const o = { a\\u0073ync() { let await = 1; return await / 2; } }; window._cf_chl_opt = {}; }",
            True,
        ),
        (
            "var_arrow_block_newline_no_stale_asi",
            "var x = () => {}\nfoo(), bar\n/ 2;\nwindow._cf_chl_opt = {}; const z = ' / 2';",
            True,
        ),
        (
            "var_arrow_block_newline_comma_still_asi",
            "var x = () => {}\n, y\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
    ],
)
def test_round24_classic_js_lexer_parity(
    name: str,
    script: str,
    should_flag: bool,
) -> None:
    body = f"<html><body><script>{script}</script></body></html>".encode()
    expected_kind = "hard_challenge" if should_flag else "none"
    expected_vendor = "cloudflare" if should_flag else ""

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


@pytest.mark.parametrize(
    ("name", "script", "should_flag"),
    [
        # MEDIUM-1: newline before `with` in ES modules.
        (
            "module_import_newline_with_attrs_regex",
            'import x from "x"\nwith { type: "json" }\n/window._cf_chl_opt = {}/.test(s);',
            False,
        ),
        (
            "module_export_star_newline_with_attrs_regex",
            'export * from "x"\nwith { type: "json" }\n/window._cf_chl_opt = {}/.test(s);',
            False,
        ),
        # MEDIUM-3: module top-level computed class key inherits module async scope.
        (
            "module_top_class_computed_key_await_regex",
            "class C { [await /window._cf_chl_opt = {}/]() {} }",
            False,
        ),
        (
            "module_top_class_computed_key_reverse",
            "class C { [await /'/]() {} }\nwindow._cf_chl_opt = {};",
            True,
        ),
    ],
)
def test_round24_module_js_lexer_parity(
    name: str,
    script: str,
    should_flag: bool,
) -> None:
    body = f'<html><body><script type="module">{script}</script></body></html>'.encode()
    expected_kind = "hard_challenge" if should_flag else "none"
    expected_vendor = "cloudflare" if should_flag else ""

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


async def test_round24_deep_json_html_ws_escape_private_linear_time_and_extract_one(
) -> None:
    # MEDIUM-5: O(n) deep nesting sanity (1024 nested blocks with inner await regex).
    deep_js = "async function f() {" + "{ " * 1024 + "await /window._cf_chl_opt = {}/;" + " }" * 1024 + "}"
    stripped = policy._strip_js_strings_and_comments(deep_js)
    assert "_cf_chl_opt" not in stripped

    # LOW-2: escaped private field must not trigger AWS WAF substring match.
    aws_esc = (
        b"<html><body><p>Just a moment</p>"
        b"<script>class C { #\\u{63}aptcha; } AwsWafIntegration.getToken();</script>"
        b"</body></html>"
    )
    assert classify_response_block(200, {"content-type": "text/html"}, aws_esc).kind == "none"

    # LOW-3: depth-1100 valid JSON (no RecursionError crash / false positive) vs invalid depth-1100.
    deep_valid_arr_200 = b"[" * 1100 + b'"<div id=px-captcha></div>"' + b"]" * 1100
    deep_valid_arr_202 = b"[" * 1100 + b'"AwsWafIntegration"' + b"]" * 1100
    deep_valid_obj_200 = b'{"a":' * 1100 + b'"<div id=px-captcha></div>"' + b"}" * 1100
    deep_invalid_unclosed_200 = b"[" * 1100 + b'"<div id=px-captcha></div>"' + b"]" * 1099
    deep_invalid_trailing_200 = deep_valid_arr_200 + b"<div id=px-captcha></div>"
    assert classify_response_block(200, {}, deep_valid_arr_200).kind == "none"
    assert classify_response_block(202, {}, deep_valid_arr_202).kind == "none"
    assert classify_response_block(200, {}, deep_valid_obj_200).kind == "none"
    assert not policy._is_json_container_payload(deep_invalid_unclosed_200.decode(), deep_invalid_unclosed_200)
    assert not policy._is_json_container_payload(deep_invalid_trailing_200.decode(), deep_invalid_trailing_200)
    assert classify_response_block(202, {}, b"[" * 1100 + b'"AwsWafIntegration"' + b"]" * 1099).kind == "hard_challenge"
    assert classify_response_block(200, {}, b"[" * 500 + b'"<div id=px-captcha></div>"' + b"]" * 499).kind == "hard_challenge"
    assert classify_response_block(200, {}, b"[" * 500 + b'"a"' + b"]" * 500 + b"<div id=px-captcha></div>").kind == "hard_challenge"
    assert policy._is_valid_json_container_iterative('{"a": 1, "b": [true, false, null, -1.5e+2, "\\u0041"]}')
    assert not policy._is_valid_json_container_iterative('{"a": 1,}')
    assert not policy._is_valid_json_container_iterative("[1,]")
    assert not policy._is_valid_json_container_iterative("[01]")
    assert classify_response_block(202, {}, '\u00a0["AwsWafIntegration"]').kind == "hard_challenge"
    assert (
        classify_response_block(
            200,
            {"content-type": "application/xhtml+xml"},
            b"<html><body><script>window.&#x5c;u005fcf_chl_opt = {};</script></body></html>",
        ).kind
        == "hard_challenge"
    )

    # LOW-4: HTML class token splitting uses ASCII whitespace only (HTML & XHTML, both parsers).
    ws_cases = [
        ("text/html", '<html><body><div class="abc\u00a0px-captcha"></div></body></html>'.encode(), "none"),
        ("text/html", '<html><body><div class="abc\u2003px-captcha"></div></body></html>'.encode(), "none"),
        ("application/xhtml+xml", '<html><body><div class="abc\u00a0px-captcha"></div></body></html>'.encode(), "none"),
        ("application/xhtml+xml", '<html><body><div class="abc\u2003px-captcha"></div></body></html>'.encode(), "none"),
        ("text/html", b'<html><body><div class="abc\tpx-captcha"></div></body></html>', "hard_challenge"),
    ]
    for ctype, body, expected_kind in ws_cases:
        assert classify_response_block(200, {"content-type": ctype}, body).kind == expected_kind

    # TlsExtractor.extract_one() end-to-end checks.
    cases = [
        (
            200,
            "text/html",
            b'<html><body><script type="module">import x from "x"\nwith { type: "json" }\n/window._cf_chl_opt = {}/.test(s);</script></body></html>',
            False,
        ),
        (
            200,
            "text/html",
            b"<html><body><script>let x\n/window._cf_chl_opt = {}/.test(s);</script></body></html>",
            False,
        ),
        (
            200,
            "text/html",
            b"<html><body><script>class C extends mixin({}) {}\n/window._cf_chl_opt = {}/.test(s);</script></body></html>",
            False,
        ),
        (
            200,
            "text/html",
            b"<html><body><script>window.\\u005fcf_chl_opt = {};</script></body></html>",
            True,
        ),
        (
            200,
            "",
            deep_valid_arr_200,
            False,
        ),
        (
            200,
            "text/html",
            '<html><body><div class="abc\u00a0px-captcha"></div></body></html>'.encode(),
            False,
        ),
    ]
    for status, content_type, body, should_block in cases:
        hdrs = {"content-type": content_type} if content_type else {}
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r24",
                final_url="https://example.com/r24",
                status_code=status,
                reason="OK",
                headers=hdrs,
                body=body,
                content_type=content_type,
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r24")
        finally:
            await extractor.aclose()
        if should_block:
            assert res.error is not None
            assert res.error.startswith("HTTP 200 from origin:")
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# Round 25 hardening regressions (MEDIUM-1..4, LOW-1..3)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "script", "should_flag"),
    [
        # MEDIUM-1: newline before '=' in let/var declaration keeps var_decl_stack.
        ("let_newline_assign_then_uninit_regex", "let x\n= 1, y\n/window._cf_chl_opt = {}/.test(s);", False),
        ("var_newline_assign_then_uninit_regex", "var x\n= 1, y\n/window._cf_chl_opt = {}/.test(s);", False),
        ("let_newline_assign_then_uninit_reverse", "let x\n= 1, y\n/'/.test(s);\nwindow._cf_chl_opt = {};", True),
        # MEDIUM-3: class field initializers do NOT inherit outer async/gen scope; computed keys DO.
        (
            "class_field_init_no_inherit_async",
            'const await = 6; async function f() { class C { x = await / 2; } } const s = "/window._cf_chl_opt = {}";',
            False,
        ),
        (
            "class_computed_key_and_field_init_split_scope",
            'const await = 6; async function f() { class C { [await /window._cf_chl_opt = {}/] = await / 2; } } const s = "/window._cf_chl_opt = {}";',
            False,
        ),
        (
            "class_field_init_async_arrow_regex",
            "async function f() { class C { x = async () => await /window._cf_chl_opt = {}/; } }",
            False,
        ),
        # MEDIUM-4: same-depth '{}' inside class extends clause.
        (
            "class_extends_obj_prop_newline_regex",
            "class C extends {base: Object}.base {}\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "class_extends_fn_call_newline_regex",
            "class C extends function(){return Object;}() {}\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "class_extends_bare_class_expr_newline_regex",
            "class C extends class {} {}\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "class_extends_new_fn_call_newline_regex",
            "class C extends new function(){return Object;}() {}\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "class_extends_new_obj_prop_newline_regex",
            "class C extends new {Base: Object}.Base() {}\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        (
            "class_extends_obj_prop_reverse",
            "class C extends {base: Object}.base {}\n/'/.test(s);\nwindow._cf_chl_opt = {};",
            True,
        ),
        # LOW-1: non-ASCII identifier must emit __u_id__ (never synthesize _cf_chl_opt).
        ("non_ascii_e_acute_cf_chl_opt_not_synthesized", "const \u00e9cf_chl_opt = {};", False),
        ("escaped_e_acute_cf_chl_opt_not_synthesized", "const \\u00E9cf_chl_opt = {};", False),
    ],
)
def test_round25_classic_js_lexer_parity(
    name: str,
    script: str,
    should_flag: bool,
) -> None:
    body = f"<html><body><script>{script}</script></body></html>".encode()
    expected_kind = "hard_challenge" if should_flag else "none"
    expected_vendor = "cloudflare" if should_flag else ""

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


@pytest.mark.parametrize(
    ("name", "script", "should_flag"),
    [
        # MEDIUM-2: escaped binding identifiers in ES module import/export.
        ("module_import_escaped_binding", 'import \\u0078 from "x"\n/window._cf_chl_opt = {}/.test(s);', False),
        ("module_import_star_as_escaped_binding", 'import * as \\u0078 from "x"\n/window._cf_chl_opt = {}/.test(s);', False),
        ("module_export_star_as_escaped_binding", 'export * as \\u0078 from "x"\n/window._cf_chl_opt = {}/.test(s);', False),
        ("module_import_escaped_from_binding", 'import \\u0066rom from "x"\n/window._cf_chl_opt = {}/.test(s);', False),
        ("module_import_escaped_binding_reverse", 'import \\u0078 from "x"\n/\'/.test(s);\nwindow._cf_chl_opt = {};', True),
    ],
)
def test_round25_module_js_lexer_parity(
    name: str,
    script: str,
    should_flag: bool,
) -> None:
    body = f'<html><body><script type="module">{script}</script></body></html>'.encode()
    expected_kind = "hard_challenge" if should_flag else "none"
    expected_vendor = "cloudflare" if should_flag else ""

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


async def test_round25_json_constants_truncated_preview_and_extract_one() -> None:
    # LOW-2: NaN, Infinity, -Infinity rejected identically at depth 1 and depth 1100.
    for tok in (b"NaN", b"Infinity", b"-Infinity"):
        assert classify_response_block(202, {}, b'["AwsWafIntegration",' + tok + b"]").kind == "hard_challenge"
        assert not policy._is_json_container_payload(
            (b"[" * 1100 + tok + b"]" * 1100).decode(),
            b"[" * 1100 + tok + b"]" * 1100,
        )

    # LOW-3: truncated preview that happens to be valid JSON must NOT return True when full raw is invalid.
    prefix = b'["AwsWafIntegration"]'.ljust(policy._PREVIEW_LIMIT_BYTES)
    full_bad = prefix + b"not-json"
    assert not policy._is_json_container_payload(prefix.decode(), full_bad)
    assert classify_response_block(202, {}, full_bad).kind == "hard_challenge"
    assert policy._is_json_container_payload(prefix.decode(), prefix + b"   ")

    # TlsExtractor.extract_one() spot checks across Round 25 items.
    cases = [
        (
            200,
            "text/html",
            b"<html><body><script>const \xc3\xa9cf_chl_opt = {};</script></body></html>",
            False,
        ),
        (
            200,
            "text/html",
            b'<html><body><script type="module">import \\u0078 from "x"\n/window._cf_chl_opt = {}/.test(s);</script></body></html>',
            False,
        ),
        (
            200,
            "text/html",
            b"<html><body><script>class C extends {base: Object}.base {}\n/'/.test(s);\nwindow._cf_chl_opt = {};</script></body></html>",
            True,
        ),
        (
            200,
            "text/html",
            b'<html><body><script>const await = 6; async function f() { class C { x = await / 2; } } const s = "/window._cf_chl_opt = {}";</script></body></html>',
            False,
        ),
    ]
    for status, content_type, body, should_block in cases:
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r25",
                final_url="https://example.com/r25",
                status_code=status,
                reason="OK",
                headers={"content-type": content_type},
                body=body,
                content_type=content_type,
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r25")
        finally:
            await extractor.aclose()
        if should_block:
            assert res.error is not None
            assert res.error.startswith("HTTP 200 from origin:")
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# Round 26 hardening regressions (MEDIUM-1..3, LOW-1..2)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "script", "should_flag"),
    [
        # MEDIUM-1: newline inside incomplete function/class header in var/let initializer.
        ("let_fn_newline_before_brace_comma_regex", "let x = function()\n{}, y\n/window._cf_chl_opt = {}/.test(s);", False),
        ("var_fn_newline_before_brace_comma_regex", "var x = function()\n{}, y\n/window._cf_chl_opt = {}/.test(s);", False),
        ("let_async_fn_newline_before_brace_comma_regex", "let x = async function()\n{}, y\n/window._cf_chl_opt = {}/.test(s);", False),
        ("let_fn_newline_before_name_comma_regex", "let x = function\nf() {}, y\n/window._cf_chl_opt = {}/.test(s);", False),
        ("let_arrow_newline_before_brace_comma_regex", "let x = () =>\n{}, y\n/window._cf_chl_opt = {}/.test(s);", False),
        ("let_class_newline_extends_comma_regex", "let x = class C\nextends Object {}, y\n/window._cf_chl_opt = {}/.test(s);", False),
        ("let_class_newline_name_comma_regex", "let x = class\nC {}, y\n/window._cf_chl_opt = {}/.test(s);", False),
        ("let_class_extends_newline_brace_comma_regex", "let x = class C extends Object\n{}, y\n/window._cf_chl_opt = {}/.test(s);", False),
        # MEDIUM-2: computed class member key after uninitialized field without semicolon.
        (
            "class_field_no_semi_then_computed_async_key",
            "async function f() { class C { x\n [await /window._cf_chl_opt = {}/]() {} } }",
            False,
        ),
        (
            "class_private_field_no_semi_then_computed_async_key",
            "async function f() { class C { #x\n [await /window._cf_chl_opt = {}/]() {} } }",
            False,
        ),
        (
            "class_computed_field_no_semi_then_computed_async_key",
            "async function f() { class C { [1]\n [await /window._cf_chl_opt = {}/]() {} } }",
            False,
        ),
        (
            "class_str_field_no_semi_then_computed_async_key",
            'async function f() { class C { "a"\n [await /window._cf_chl_opt = {}/]() {} } }',
            False,
        ),
        (
            "class_num_field_no_semi_then_computed_async_key",
            "async function f() { class C { 0\n [await /window._cf_chl_opt = {}/]() {} } }",
            False,
        ),
        (
            "class_field_no_semi_then_computed_gen_key",
            "function* f() { class C { x\n [yield /window._cf_chl_opt = {}/]() {} } }",
            False,
        ),
        (
            "class_field_no_semi_then_star_computed_async_key",
            "async function f() { class C { x\n *[await /window._cf_chl_opt = {}/]() {} } }",
            False,
        ),
        (
            "class_field_no_semi_then_computed_async_key_reverse",
            "async function f() { class C { x\n [await /'/]() {} } } window._cf_chl_opt = {};",
            True,
        ),
        (
            "class_init_field_newline_bracket_stays_subscript",
            'const obj = [1], await = 6; async function f() { class C { x = obj\n [await / 2]; } } const s = "/window._cf_chl_opt = {}";',
            False,
        ),
        # MEDIUM-3: x = async[await / 2] must NOT be a computed member key.
        (
            "class_field_init_async_subscript_div",
            'const async = [1], await = 6; async function f() { class C { x = async[await / 2]; } } const s = "/window._cf_chl_opt = {}";',
            False,
        ),
        (
            "class_field_init_async_subscript_reverse",
            "const async = [1], await = 6; async function f() { class C { x = async[await / 2]; } } window._cf_chl_opt = {};",
            True,
        ),
        (
            "class_async_computed_key_still_works",
            "async function f() { class C { async [await /window._cf_chl_opt = {}/]() {} } }",
            False,
        ),
        (
            "class_async_star_computed_key_still_works",
            "async function f() { class C { async *[await /window._cf_chl_opt = {}/]() {} } }",
            False,
        ),
        # LOW-1: exact UAX #31 Other_ID_Start / Other_ID_Continue.
        ("uax31_309b_start", "const \u309b_cf_chl_opt = {};", False),
        ("uax31_309c_start", "const \u309c_cf_chl_opt = {};", False),
        ("uax31_30fb_continue", "const a\u30fb_cf_chl_opt = {};", False),
        ("uax31_ff65_continue", "const a\uff65_cf_chl_opt = {};", False),
        ("uax31_037a_start", "const \u037a_cf_chl_opt = {};", False),
    ],
)
def test_round26_classic_js_lexer_parity(
    name: str,
    script: str,
    should_flag: bool,
) -> None:
    body = f"<html><body><script>{script}</script></body></html>".encode()
    expected_kind = "hard_challenge" if should_flag else "none"
    expected_vendor = "cloudflare" if should_flag else ""

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


@pytest.mark.parametrize(
    ("name", "script", "should_flag"),
    [
        (
            "module_export_let_fn_newline_comma_regex",
            "export let x = function()\n{}, y\n/window._cf_chl_opt = {}/.test(s);",
            False,
        ),
        ("module_uax31_309b_start", "const \u309b_cf_chl_opt = {};", False),
        ("module_uax31_30fb_continue", "const a\u30fb_cf_chl_opt = {};", False),
    ],
)
def test_round26_module_js_lexer_parity(
    name: str,
    script: str,
    should_flag: bool,
) -> None:
    body = f'<html><body><script type="module">{script}</script></body></html>'.encode()
    expected_kind = "hard_challenge" if should_flag else "none"
    expected_vendor = "cloudflare" if should_flag else ""

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


async def test_round26_strict_json_utf_decoding_and_extract_one() -> None:
    pad = b" " * (policy._PREVIEW_LIMIT_BYTES + 32)
    # Invalid raw byte 0xFF (short & long) -> hard_challenge (aws_waf).
    for payload in (b'["AwsWafIntegration\xff"]', b'["AwsWafIntegration\xff",' + pad + b"1]"):
        blk = classify_response_block(202, {}, payload)
        assert blk.kind == "hard_challenge"
        assert blk.vendor == "aws_waf"

    # Raw UTF-8 surrogate bytes ED A0 80 (depth 1 & 1100, short & long) -> hard_challenge (aws_waf).
    for depth in (1, 1100):
        raw_surr = b"[" * depth + b'"\xed\xa0\x80AwsWafIntegration"' + b"]" * depth
        for payload in (raw_surr, raw_surr + pad):
            assert not policy._is_json_container_payload(payload[: policy._PREVIEW_LIMIT_BYTES].decode("utf-8", errors="ignore"), payload)
            blk = classify_response_block(202, {}, payload)
            assert blk.kind == "hard_challenge"
            assert blk.vendor == "aws_waf"

        # Valid RFC 8259 ASCII escape \ud800 (depth 1 & 1100, short & long) -> none.
        esc_surr = b"[" * depth + b'"\\ud800","AwsWafIntegration"' + b"]" * depth
        for payload in (esc_surr, esc_surr + pad):
            assert policy._is_json_container_payload(payload[: policy._PREVIEW_LIMIT_BYTES].decode("utf-8", errors="ignore"), payload)
            assert classify_response_block(202, {}, payload).kind == "none"

    # Valid UTF-16BE JSON (starts with \x00) is not fast-rejected.
    utf16be = '["AwsWafIntegration"]'.encode("utf-16-be")
    assert classify_response_block(202, {}, utf16be).kind == "none"

    # TlsExtractor.extract_one() spot checks across Round 26 items.
    cases = [
        (200, "text/html", b"<html><body><script>let x = function()\n{}, y\n/window._cf_chl_opt = {}/.test(s);</script></body></html>", False),
        (200, "text/html", b"<html><body><script>async function f() { class C { x\n [await /'/]() {} } } window._cf_chl_opt = {};</script></body></html>", True),
        (200, "text/html", "<html><body><script>const \u309b_cf_chl_opt = {};</script></body></html>".encode(), False),
        (202, "", b'["AwsWafIntegration\xff"]', True),
    ]
    for status, content_type, body, should_block in cases:
        hdrs = {"content-type": content_type} if content_type else {}
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r26",
                final_url="https://example.com/r26",
                status_code=status,
                reason="OK",
                headers=hdrs,
                body=body,
                content_type=content_type,
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r26")
        finally:
            await extractor.aclose()
        if should_block:
            assert res.error is not None
            assert f"HTTP {status} from origin:" in res.error
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"



# ---------------------------------------------------------------------------
# Round 27 hardening regressions (MEDIUM-1..3, LOW-1..2)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "script", "should_flag"),
    [
        # MEDIUM-1: newline before object/array destructuring in let/var/const.
        ("let_newline_obj_destruct_regex", "let\n{x} = obj, y\n/window._cf_chl_opt = {}/.test(s);", False),
        ("var_newline_obj_destruct_regex", "var\n{x} = obj, y\n/window._cf_chl_opt = {}/.test(s);", False),
        ("let_newline_arr_destruct_regex", "let\n[x] = arr, y\n/window._cf_chl_opt = {}/.test(s);", False),
        (
            "const_newline_obj_destruct_default_async_arrow",
            "const\n{a: {m = async () => await /window._cf_chl_opt = {}/.test(s)} = {}} = obj;",
            False,
        ),
        ("let_newline_obj_destruct_reverse", "let\n{x} = obj, y\n/'/.test(s);\nwindow._cf_chl_opt = {};", True),
        ("for_const_newline_obj_destruct_of_regex", "for (const\n{x} of /window._cf_chl_opt = {}/.exec(s)) {}", False),
        ("sloppy_let_newline_div_still_div", "let\n/ 2; window._cf_chl_opt = {}; const z = ' / 2';", True),
        # MEDIUM-2: newline after `async *` keeps async generator method scope.
        (
            "class_async_star_newline_method",
            "class C { async *\n m() { await /window._cf_chl_opt = {}/.test(s) } }",
            False,
        ),
        (
            "class_async_star_newline_method_reverse",
            "class C { async *\n m() { await /'/.test(s) } } window._cf_chl_opt = {};",
            True,
        ),
        (
            "class_async_star_newline_computed_key",
            "class C { async *\n[key]() { await /window._cf_chl_opt = {}/.test(s) } }",
            False,
        ),
        (
            "class_async_star_newline_private_method",
            "class C { async *\n#m() { await /window._cf_chl_opt = {}/.test(s) } }",
            False,
        ),
        (
            "class_async_star_newline_str_method",
            'class C { async *\n"m"() { await /window._cf_chl_opt = {}/.test(s) } }',
            False,
        ),
        (
            "class_async_star_newline_num_method",
            "class C { async *\n0() { await /window._cf_chl_opt = {}/.test(s) } }",
            False,
        ),
        (
            "class_async_star_multiline_comment_method",
            "class C { async * /*\n*/ m() { await /window._cf_chl_opt = {}/.test(s) } }",
            False,
        ),
        (
            "obj_async_star_newline_method",
            "const o = { async *\n m() { await /window._cf_chl_opt = {}/.test(s) } };",
            False,
        ),
        (
            "class_static_newline_async_star_newline_method",
            "class C { static\n async *\n m() { await /window._cf_chl_opt = {}/.test(s) } }",
            False,
        ),
        # Newline BETWEEN `async` and `*` produces a sync generator (`await / 2` is division).
        (
            "class_async_newline_star_sync_gen_div",
            'class C { async\n *m() { let await = 1; return await / 2; } } const s = "/window._cf_chl_opt = {}";',
            False,
        ),
        (
            "class_async_newline_star_sync_gen_reverse",
            "class C { async\n *m() { let await = 1; return await / 2; } } window._cf_chl_opt = {};",
            True,
        ),
        # MEDIUM-3: nested ';' inside for(...) destructuring default + parenthesized LHS.
        (
            "for_obj_destruct_default_fn_semi_of_regex",
            "for (const {a = function () { return 1; }}\n of /window._cf_chl_opt = {}/.exec(s)) {}",
            False,
        ),
        (
            "for_arr_destruct_default_fn_semi_of_regex",
            "for (const [a = function () { return 1; }]\n of /window._cf_chl_opt = {}/.exec(s)) {}",
            False,
        ),
        (
            "for_obj_destruct_default_fn_semi_of_reverse",
            "for (const {a = function () { return 1; }}\n of /'/.exec(s)) {} window._cf_chl_opt = {};",
            True,
        ),
        (
            "for_paren_lhs_of_regex",
            "for ((x) of /window._cf_chl_opt = {}/.exec(s)) {}",
            False,
        ),
        (
            "for_paren_lhs_of_reverse",
            "for ((x) of /'/.exec(s)) {} window._cf_chl_opt = {};",
            True,
        ),
        (
            "for_three_clause_of_div",
            "for (let x = 1; of / 2; ) {} window._cf_chl_opt = {}; const z = ' / 2';",
            True,
        ),
        # LOW-1: newer-Unicode (U+11F02 Kawi, unassigned in Python 3.11 UCD 14.0).
        ("unicode16_kawi_start", "const \U00011f02_cf_chl_opt = {};", False),
        ("unicode16_kawi_continue", "const a\U00011f02_cf_chl_opt = {};", False),
        ("unicode16_kawi_escape", "const \\u{11F02}_cf_chl_opt = {};", False),
    ],
)
def test_round27_classic_js_lexer_parity(
    name: str,
    script: str,
    should_flag: bool,
) -> None:
    body = f"<html><body><script>{script}</script></body></html>".encode()
    expected_kind = "hard_challenge" if should_flag else "none"
    expected_vendor = "cloudflare" if should_flag else ""

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


def test_round27_module_let_newline_destruct_and_nonchars() -> None:
    mod_body = b'<html><body><script type="module">export let\n{x} = obj, y\n/window._cf_chl_opt = {}/.test(s);</script></body></html>'
    assert classify_response_block(200, {"content-type": "text/html"}, mod_body).kind == "none"

    for ch in ("\ufdd0", "\ufffe", "\uffff", "\u2e2f"):
        assert not policy._is_js_id_start(ch), f"id_start should reject U+{ord(ch):04X}"
        assert not policy._is_js_id_continue(ch), f"id_continue should reject U+{ord(ch):04X}"


async def test_round27_double_bom_parity_and_extract_one() -> None:
    # Single BOM -> none; double BOM -> hard_challenge across str + 5 BOM byte encodings,
    # depth 1 & 1100, short & long (>64 KB), HTTP 200 & 202.
    def _encode_with_bom(s: str, enc_name: str) -> bytes | str:
        if enc_name == "str":
            return s
        if enc_name == "utf-8-sig":
            return codecs.BOM_UTF8 + s.encode("utf-8")
        if enc_name == "utf-16-le":
            return codecs.BOM_UTF16_LE + s.encode("utf-16-le")
        if enc_name == "utf-16-be":
            return codecs.BOM_UTF16_BE + s.encode("utf-16-be")
        if enc_name == "utf-32-le":
            return codecs.BOM_UTF32_LE + s.encode("utf-32-le")
        if enc_name == "utf-32-be":
            return codecs.BOM_UTF32_BE + s.encode("utf-32-be")
        raise AssertionError(enc_name)

    encs = ("str", "utf-8-sig", "utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be")
    for status, inner in ((200, '"<div id=px-captcha></div>"'), (202, '"AwsWafIntegration"')):
        for depth in (1, 1100):
            base = "[" * depth + inner + "]" * depth
            for extra_pad in ("", " " * (70 * 1024)):
                if status == 200 and extra_pad:
                    continue
                single_str = "\ufeff" + base + extra_pad
                double_str = "\ufeff\ufeff" + base + extra_pad
                for enc_name in encs:
                    single_body = _encode_with_bom(
                        base + extra_pad if enc_name != "str" else single_str,
                        enc_name,
                    )
                    double_body = _encode_with_bom(
                        ("\ufeff" + base + extra_pad) if enc_name != "str" else double_str,
                        enc_name,
                    )
                    raw_arg = None if enc_name == "str" else double_body
                    text_arg = double_body if enc_name == "str" else double_body[: policy._PREVIEW_LIMIT_BYTES].decode("utf-8", errors="ignore")  # type: ignore[union-attr]
                    single_raw = None if enc_name == "str" else single_body
                    single_text = single_body if enc_name == "str" else single_body[: policy._PREVIEW_LIMIT_BYTES].decode("utf-8", errors="ignore")  # type: ignore[union-attr]
                    assert policy._is_json_container_payload(single_text, single_raw), (
                        f"single BOM JSON failed: status={status} depth={depth} enc={enc_name}"
                    )
                    assert not policy._is_json_container_payload(text_arg, raw_arg), (
                        f"double BOM JSON accepted: status={status} depth={depth} enc={enc_name}"
                    )
                    assert classify_response_block(status, {}, single_body).kind == "none", (
                        f"single BOM failed: status={status} depth={depth} enc={enc_name}"
                    )
                    if not (status == 200 and depth == 1100):
                        assert classify_response_block(status, {}, double_body).kind == "hard_challenge", (
                            f"double BOM failed: status={status} depth={depth} enc={enc_name}"
                        )

    # Leading space before BOM -> invalid JSON; BOM then space -> valid JSON.
    assert classify_response_block(202, {}, ' \ufeff["AwsWafIntegration"]').kind == "hard_challenge"
    assert classify_response_block(202, {}, '\ufeff ["AwsWafIntegration"]').kind == "none"

    # TlsExtractor.extract_one() spot checks across Round 27 items.
    cases = [
        (200, "text/html", b"<html><body><script>let\n{x} = obj, y\n/window._cf_chl_opt = {}/.test(s);</script></body></html>", False),
        (200, "text/html", b"<html><body><script>class C { async *\n m() { await /'/.test(s) } } window._cf_chl_opt = {};</script></body></html>", True),
        (200, "text/html", b"<html><body><script>for (const {a = function () { return 1; }}\n of /window._cf_chl_opt = {}/.exec(s)) {}</script></body></html>", False),
        (202, "", codecs.BOM_UTF8 + codecs.BOM_UTF8 + b'["AwsWafIntegration"]', True),
    ]
    for status, content_type, body, should_block in cases:
        hdrs = {"content-type": content_type} if content_type else {}
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r27",
                final_url="https://example.com/r27",
                status_code=status,
                reason="OK",
                headers=hdrs,
                body=body,
                content_type=content_type,
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r27")
        finally:
            await extractor.aclose()
        if should_block:
            assert res.error is not None
            assert f"HTTP {status} from origin:" in res.error
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"



# ---------------------------------------------------------------------------
# Round 28 hardening regressions (MEDIUM-1..3, LOW-1)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "script", "should_flag"),
    [
        # MEDIUM-1: async arrow with parameter `of` inside for(...).
        (
            "for_let_async_of_arrow_regex",
            "for (let f = async of => await /window._cf_chl_opt = {}/.test(of); false;) {}",
            False,
        ),
        (
            "for_bare_async_of_arrow_regex",
            "for (async of => await /window._cf_chl_opt = {}/.test(of); false;) {}",
            False,
        ),
        (
            "for_ternary_async_of_arrow_regex",
            "for (cond ? x : async of => await /window._cf_chl_opt = {}/.test(of); false;) {}",
            False,
        ),
        (
            "for_let_of_eq_async_of_arrow_regex",
            "for (let of = async of => await /window._cf_chl_opt = {}/.test(of); false;) {}",
            False,
        ),
        (
            "for_let_async_of_arrow_reverse",
            "for (let f = async of => await /'/.test(of); false;) {} window._cf_chl_opt = {};",
            True,
        ),
        # MEDIUM-2: for...of LHS forms (member/private/contextual binding keywords).
        ("for_str_dot_of_regex", 'for ("s".x of /window._cf_chl_opt = {}/.exec("") || []) {}', False),
        ("for_num_dot_of_regex", "for (0..x of /window._cf_chl_opt = {}/.exec(\"\") || []) {}", False),
        ("for_num_float_dot_of_regex", "for (0.5.x of /window._cf_chl_opt = {}/.exec(\"\") || []) {}", False),
        ("for_num_hex_dot_of_regex", "for (0x1.x of /window._cf_chl_opt = {}/.exec(\"\") || []) {}", False),
        ("for_num_exp_dot_of_regex", "for (1e2.x of /window._cf_chl_opt = {}/.exec(\"\") || []) {}", False),
        ("for_num_bigint_dot_of_regex", "for (0n.x of /window._cf_chl_opt = {}/.exec(\"\") || []) {}", False),
        ("for_tmpl_dot_of_regex", "for (`s`.x of /window._cf_chl_opt = {}/.exec(\"\") || []) {}", False),
        ("for_regex_dot_of_regex", "for (/a/.x of /window._cf_chl_opt = {}/.exec(\"\") || []) {}", False),
        ("for_this_priv_of_regex", "class C { #x; m() { for (this.#x of /window._cf_chl_opt = {}/.exec(\"\") || []) {} } }", False),
        ("for_var_let_of_regex", "for (var let of /window._cf_chl_opt = {}/.exec(\"\") || []) {}", False),
        ("for_var_nl_let_nl_of_regex", "for (var\nlet\nof\n/window._cf_chl_opt = {}/.exec(\"\") || []) {}", False),
        ("for_var_async_of_regex", "for (var async of /window._cf_chl_opt = {}/.exec(\"\") || []) {}", False),
        ("for_let_async_of_regex", "for (let async of /window._cf_chl_opt = {}/.exec(\"\") || []) {}", False),
        ("for_const_async_of_regex_r28", "for (const async of /window._cf_chl_opt = {}/.exec(\"\") || []) {}", False),
        ("for_var_of_of_regex", "for (var of of /window._cf_chl_opt = {}/.exec(\"\") || []) {}", False),
        ("for_var_async_of_reverse", "for (var async of /'/.exec(\"\") || []) {} window._cf_chl_opt = {};", True),
        # 3-clause for(...) controls with `of / 2` division.
        ("for_three_clause_init_of_div", "for (let x = of / 2; false; ) {} window._cf_chl_opt = {}; const z = ' / 2';", True),
        ("for_three_clause_bare_of_div", "for (of / 2; false; ) {} window._cf_chl_opt = {}; const z = ' / 2';", True),
        ("for_three_clause_plus_of_div", "for (x + of / 2; false; ) {} window._cf_chl_opt = {}; const z = ' / 2';", True),
        # MEDIUM-3: method literally named `async` (and `static`/`get`/`set`) with newline before `()`.
        (
            "obj_async_newline_method_in_async_fn",
            'async function f() { return { async\n() { let await = 4; return await / 2; } }; } const s = "/window._cf_chl_opt = {}/";',
            False,
        ),
        (
            "obj_async_newline_method_in_gen_fn",
            'function* g() { return { async\n() { let yield = 4; return yield / 2; } }; } const s = "/window._cf_chl_opt = {}/";',
            False,
        ),
        (
            "class_async_newline_method_in_async_fn",
            'async function f() { class C { async\n() { let await = 4; return await / 2; } } } const s = "/window._cf_chl_opt = {}/";',
            False,
        ),
        (
            "class_static_async_newline_method_in_async_fn",
            'async function f() { class C { static async\n() { let await = 4; return await / 2; } } } const s = "/window._cf_chl_opt = {}/";',
            False,
        ),
        (
            "obj_async_multiline_comment_method",
            'async function f() { return { async /*\n*/ () { let await = 4; return await / 2; } }; } const s = "/window._cf_chl_opt = {}/";',
            False,
        ),
        (
            "class_static_newline_method_in_async_fn",
            'async function f() { class C { static\n() { let await = 4; return await / 2; } } } const s = "/window._cf_chl_opt = {}/";',
            False,
        ),
        (
            "obj_get_newline_method_in_async_fn",
            'async function f() { return { get\n() { let await = 4; return await / 2; } }; } const s = "/window._cf_chl_opt = {}/";',
            False,
        ),
        (
            "obj_set_newline_method_in_async_fn",
            'async function f() { return { set\n(v) { let await = 4; return await / 2; } }; } const s = "/window._cf_chl_opt = {}/";',
            False,
        ),
        (
            "obj_async_newline_method_reverse",
            "async function f() { return { async\n() { let await = 4; return await / 2; } }; } window._cf_chl_opt = {};",
            True,
        ),
        (
            "class_field_call_async_newline_paren",
            'const async = () => 1; async function f() { class C { x = async\n(); } } const s = "/window._cf_chl_opt = {}/";',
            False,
        ),
        (
            "obj_async_named_method_still_async",
            "const o = { async m() { await /window._cf_chl_opt = {}/; } };",
            False,
        ),
    ],
)
def test_round28_classic_js_lexer_parity(
    name: str,
    script: str,
    should_flag: bool,
) -> None:
    body = f"<html><body><script>{script}</script></body></html>".encode()
    expected_kind = "hard_challenge" if should_flag else "none"
    expected_vendor = "cloudflare" if should_flag else ""

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


async def test_round28_non_contiguous_memoryview_and_extract_one() -> None:
    # LOW-1: strided memoryview[::2] — valid JSON, HTML, and double-BOM.
    valid_bytes = b'["AwsWafIntegration"]'
    strided_valid = memoryview(b"".join(bytes((b, 0x58)) for b in valid_bytes))[::2]
    assert not strided_valid.c_contiguous
    assert policy._is_json_container_payload("", strided_valid)
    assert classify_response_block(202, {}, strided_valid).kind == "none"

    bad_bytes = b'["AwsWafIntegration\xff"]'
    strided_bad = memoryview(b"".join(bytes((b, 0x58)) for b in bad_bytes))[::2]
    assert not policy._is_json_container_payload("", strided_bad)
    assert classify_response_block(202, {}, strided_bad).kind == "hard_challenge"

    dbom_bytes = codecs.BOM_UTF8 + codecs.BOM_UTF8 + b'["AwsWafIntegration"]'
    strided_dbom = memoryview(b"".join(bytes((b, 0x58)) for b in dbom_bytes))[::2]
    assert not policy._is_json_container_payload("", strided_dbom)
    assert classify_response_block(202, {}, strided_dbom).kind == "hard_challenge"

    html_200 = b'<html><body><div id="px-captcha"></div></body></html>'
    strided_html = memoryview(b"".join(bytes((b, 0x58)) for b in html_200))[::2]
    assert classify_response_block(200, {}, strided_html).kind == "hard_challenge"

    # LOW-1: multi-byte C-contiguous memoryview cast('H').
    wide_valid = memoryview(b'["AwsWafIntegration"] ').cast("H")
    assert policy._is_json_container_payload("", wide_valid)
    assert classify_response_block(202, {}, wide_valid).kind == "none"

    wide_bad = memoryview(b'["AwsWafIntegration\xff"]  ').cast("H")
    assert not policy._is_json_container_payload("", wide_bad)
    assert classify_response_block(202, {}, wide_bad).kind == "hard_challenge"

    # TlsExtractor.extract_one() spot checks across Round 28 items.
    cases = [
        (200, "text/html", b"<html><body><script>for (let f = async of => await /window._cf_chl_opt = {}/.test(of); false;) {}</script></body></html>", False),
        (200, "text/html", b"<html><body><script>for (var async of /'/.exec(\"\") || []) {} window._cf_chl_opt = {};</script></body></html>", True),
        (200, "text/html", b'<html><body><script>async function f() { return { async\n() { let await = 4; return await / 2; } }; } const s = "/window._cf_chl_opt = {}/";</script></body></html>', False),
    ]
    for status, content_type, body, should_block in cases:
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r28",
                final_url="https://example.com/r28",
                status_code=status,
                reason="OK",
                headers={"content-type": content_type},
                body=body,
                content_type=content_type,
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r28")
        finally:
            await extractor.aclose()
        if should_block:
            assert res.error is not None
            assert f"HTTP {status} from origin:" in res.error
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# Round 29 hardening regressions (MEDIUM-1..3, LOW-1)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "script", "should_flag"),
    [
        # MEDIUM-1: for await (async of ...)
        (
            "for_await_async_of_regex",
            "async function read() { for await (async of /window._cf_chl_opt = {}/.exec('') || []) {} }",
            False,
        ),
        (
            "for_await_async_of_reverse",
            "async function read() { for await (async of /'/.exec('') || []) {} } window._cf_chl_opt = {};",
            True,
        ),
        (
            "for_await_multiline_async_of_regex",
            "async function read() { for\n await\n (async\n of /window._cf_chl_opt = {}/.exec('') || []) {} }",
            False,
        ),
        (
            "for_await_destructured_async_of_arrow_regex",
            "async function read() { for await (const { f = async of => await /window._cf_chl_opt = {}/.test(of) } of /window._cf_chl_opt = {}/.exec('') || []) {} }",
            False,
        ),
        (
            "for_await_destructured_async_of_arrow_reverse",
            "async function read() { for await (const { f = async of => await /'/.test(of) } of /'/.exec('') || []) {} } window._cf_chl_opt = {};",
            True,
        ),
        # MEDIUM-2: private field after literal in for...of
        (
            "for_regex_priv_of_regex",
            "class C { #x; m() { for (/a/.#x of /window._cf_chl_opt = {}/.exec('') || []) {} } }",
            False,
        ),
        (
            "for_regex_priv_of_reverse",
            "class C { #x; m() { for (/a/.#x of /'/.exec('') || []) {} } } window._cf_chl_opt = {};",
            True,
        ),
        (
            "for_str_priv_of_regex",
            "class C { #x; m() { for ('s'.#x of /window._cf_chl_opt = {}/.exec('') || []) {} } }",
            False,
        ),
        (
            "for_tmpl_priv_of_regex",
            "class C { #x; m() { for (`s`.#x of /window._cf_chl_opt = {}/.exec('') || []) {} } }",
            False,
        ),
        (
            "for_num_dot_priv_of_regex",
            "class C { #x; m() { for (0..#x of /window._cf_chl_opt = {}/.exec('') || []) {} } }",
            False,
        ),
        (
            "for_octal_priv_of_regex",
            "class C { #x; m() { for (0o77.#x of /window._cf_chl_opt = {}/.exec('') || []) {} } }",
            False,
        ),
        (
            "for_octal_priv_of_reverse",
            "class C { #x; m() { for (0o77.#x of /'/.exec('') || []) {} } } window._cf_chl_opt = {};",
            True,
        ),
        # MEDIUM-3: legacy octal & non-octal decimal literals in for...of
        ("for_octal_077_return_regex", "for (077.return of /window._cf_chl_opt = {}/.exec('') || []) {}", False),
        ("for_octal_077_return_reverse", "for (077.return of /'/.exec('') || []) {} window._cf_chl_opt = {};", True),
        ("for_octal_00_return_regex", "for (00.return of /window._cf_chl_opt = {}/.exec('') || []) {}", False),
        ("for_octal_007_return_regex", "for (007.return of /window._cf_chl_opt = {}/.exec('') || []) {}", False),
        ("for_octal_077_new_regex", "for (077.new of /window._cf_chl_opt = {}/.exec('') || []) {}", False),
        ("for_octal_077_let_regex", "for (077.let of /window._cf_chl_opt = {}/.exec('') || []) {}", False),
        ("for_octal_077_class_regex", "for (077.class of /window._cf_chl_opt = {}/.exec('') || []) {}", False),
        ("for_nonoctal_08_dot_return_regex", "for (08..return of /window._cf_chl_opt = {}/.exec('') || []) {}", False),
        ("for_nonoctal_08_5_return_regex", "for (08.5.return of /window._cf_chl_opt = {}/.exec('') || []) {}", False),
        ("for_nonoctal_08_5_return_reverse", "for (08.5.return of /'/.exec('') || []) {} window._cf_chl_opt = {};", True),
        ("for_nonoctal_008_5_return_regex", "for (008.5.return of /window._cf_chl_opt = {}/.exec('') || []) {}", False),
        ("for_nonoctal_08e1_return_regex", "for (08e1.return of /window._cf_chl_opt = {}/.exec('') || []) {}", False),
        ("for_nonoctal_08e1_return_reverse", "for (08e1.return of /'/.exec('') || []) {} window._cf_chl_opt = {};", True),
        ("for_dec_0_dot_return_regex", "for (0..return of /window._cf_chl_opt = {}/.exec('') || []) {}", False),
        ("for_dec_0_5_return_regex", "for (0.5.return of /window._cf_chl_opt = {}/.exec('') || []) {}", False),
        ("for_es6_octal_return_regex", "for (0o777.return of /window._cf_chl_opt = {}/.exec('') || []) {}", False),
        ("for_es6_octal_return_reverse", "for (0o777.return of /'/.exec('') || []) {} window._cf_chl_opt = {};", True),
    ],
)
def test_round29_classic_js_lexer_parity(
    name: str,
    script: str,
    should_flag: bool,
) -> None:
    body = f"<html><body><script>{script}</script></body></html>".encode()
    expected_kind = "hard_challenge" if should_flag else "none"
    expected_vendor = "cloudflare" if should_flag else ""

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


async def test_round29_multidim_0d_memoryview_and_extract_one() -> None:
    # LOW-1: 2-D C-contiguous valid/invalid JSON and HTML.
    mv_2d_valid = memoryview(b'["AwsWafIntegration"] ').cast("B", shape=[2, 11])
    assert mv_2d_valid.ndim == 2
    assert policy._is_json_container_payload("", mv_2d_valid)
    assert classify_response_block(200, {}, mv_2d_valid).kind == "none"
    assert classify_response_block(202, {}, mv_2d_valid).kind == "none"

    mv_2d_bad = memoryview(b'["AwsWafIntegration\xff"]').cast("B", shape=[2, 11])
    assert mv_2d_bad.ndim == 2
    assert not policy._is_json_container_payload("", mv_2d_bad)
    assert classify_response_block(202, {}, mv_2d_bad).kind == "hard_challenge"

    html_200 = b'<html><body><div id="px-captcha"></div></body></html> '
    mv_2d_html = memoryview(html_200).cast("B", shape=[2, len(html_200) // 2])
    assert classify_response_block(200, {}, mv_2d_html).kind == "hard_challenge"

    # LOW-1: 2-D empty view.
    mv_2d_empty = memoryview(b"ab").cast("B", shape=[1, 2])[:0]
    assert mv_2d_empty.ndim == 2
    assert mv_2d_empty.shape == (0, 2)
    assert not policy._is_json_container_payload("", mv_2d_empty)
    assert classify_response_block(200, {}, mv_2d_empty).kind == "none"
    assert classify_response_block(202, {}, mv_2d_empty).kind == "none"

    # LOW-1: 0-D byte view.
    mv_0d_brace = memoryview(b"{").cast("B", shape=[])
    assert mv_0d_brace.ndim == 0
    assert not policy._is_json_container_payload("", mv_0d_brace)
    assert classify_response_block(200, {}, mv_0d_brace).kind == "none"
    assert classify_response_block(202, {}, mv_0d_brace).kind == "none"

    # LOW-1: 2-D strided (non-contiguous) views via single-axis row stride [::2].
    def _strided_2d(payload: bytes) -> memoryview:
        assert len(payload) % 2 == 0
        interleaved = bytearray()
        for off in range(0, len(payload), 2):
            interleaved.extend(payload[off : off + 2])
            interleaved.extend((0x58, 0x58))
        return memoryview(interleaved).cast("B", shape=[len(payload), 2])[::2]

    mv_2d_strided_valid = _strided_2d(b'["AwsWafIntegration"] ')
    assert not mv_2d_strided_valid.c_contiguous
    assert mv_2d_strided_valid.ndim == 2
    assert policy._is_json_container_payload("", mv_2d_strided_valid)
    assert classify_response_block(200, {}, mv_2d_strided_valid).kind == "none"
    assert classify_response_block(202, {}, mv_2d_strided_valid).kind == "none"

    mv_2d_strided_bad = _strided_2d(b'["AwsWafIntegration\xff"]')
    assert not mv_2d_strided_bad.c_contiguous
    assert not policy._is_json_container_payload("", mv_2d_strided_bad)
    assert classify_response_block(202, {}, mv_2d_strided_bad).kind == "hard_challenge"

    mv_2d_strided_html = _strided_2d(html_200)
    assert not mv_2d_strided_html.c_contiguous
    assert classify_response_block(200, {}, mv_2d_strided_html).kind == "hard_challenge"

    # Direct lexer check for sloppy-style octal + private field token sequence.
    assert "window._cf_chl_opt" not in policy._strip_js_strings_and_comments(
        'for (077.#x of /window._cf_chl_opt = {}/.exec("") || []) {}'
    )

    # LOW-1: 0-D wide ('H') views.
    mv_0d_wide_valid = memoryview(b"[]").cast("H", shape=[])
    assert mv_0d_wide_valid.ndim == 0
    assert mv_0d_wide_valid.format == "H"
    assert policy._is_json_container_payload("", mv_0d_wide_valid)
    assert classify_response_block(200, {}, mv_0d_wide_valid).kind == "none"
    assert classify_response_block(202, {}, mv_0d_wide_valid).kind == "none"

    mv_0d_wide_bad = memoryview(b"{\xff").cast("H", shape=[])
    assert not policy._is_json_container_payload("", mv_0d_wide_bad)
    assert classify_response_block(202, {}, mv_0d_wide_bad).kind == "none"

    # TlsExtractor.extract_one() spot checks across Round 29 items.
    cases = [
        (
            200,
            "text/html",
            b"<html><body><script>async function read() { for await (async of /window._cf_chl_opt = {}/.exec('') || []) {} }</script></body></html>",
            False,
        ),
        (
            200,
            "text/html",
            b"<html><body><script>class C { #x; m() { for (/a/.#x of /window._cf_chl_opt = {}/.exec('') || []) {} } }</script></body></html>",
            False,
        ),
        (
            200,
            "text/html",
            b"<html><body><script>for (077.return of /'/.exec('') || []) {} window._cf_chl_opt = {};</script></body></html>",
            True,
        ),
    ]
    for status, content_type, body, should_block in cases:
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r29",
                final_url="https://example.com/r29",
                status_code=status,
                reason="OK",
                headers={"content-type": content_type},
                body=body,
                content_type=content_type,
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r29")
        finally:
            await extractor.aclose()
        if should_block:
            assert res.error is not None
            assert f"HTTP {status} from origin:" in res.error
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# Round 30 hardening regressions (MEDIUM-1..2)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "script", "should_flag"),
    [
        # MEDIUM-1: prefix/postfix ++/-- and non-LHS top-level operators in for(...)
        (
            "for_plus_prefix_inc_of_div",
            'let of = 0, x = 1; for (x + ++of / 2; false;) {} const z = "/window._cf_chl_opt = {}/";',
            False,
        ),
        (
            "for_plus_prefix_inc_of_div_reverse",
            "let of = 0, x = 1; for (x + ++of / 2; false;) {} window._cf_chl_opt = {};",
            True,
        ),
        (
            "for_and_prefix_dec_of_div",
            'let of = 0, x = 1; for (x && --of / 2; false;) {} const z = "/window._cf_chl_opt = {}/";',
            False,
        ),
        (
            "for_and_prefix_dec_of_div_reverse",
            "let of = 0, x = 1; for (x && --of / 2; false;) {} window._cf_chl_opt = {};",
            True,
        ),
        (
            "for_or_prefix_inc_of_div",
            'let of = 0, x = 1; for (x || ++of / 2; false;) {} const z = "/window._cf_chl_opt = {}/";',
            False,
        ),
        (
            "for_or_prefix_inc_of_div_reverse",
            "let of = 0, x = 1; for (x || ++of / 2; false;) {} window._cf_chl_opt = {};",
            True,
        ),
        (
            "for_nullish_prefix_dec_of_div",
            'let of = 0, x = 1; for (x ?? --of / 2; false;) {} const z = "/window._cf_chl_opt = {}/";',
            False,
        ),
        (
            "for_nullish_prefix_dec_of_div_reverse",
            "let of = 0, x = 1; for (x ?? --of / 2; false;) {} window._cf_chl_opt = {};",
            True,
        ),
        (
            "for_postfix_inc_comma_of_div",
            'let of = 0, x = 1; for (x++, of / 2; false;) {} const z = "/window._cf_chl_opt = {}/";',
            False,
        ),
        (
            "for_postfix_inc_comma_of_div_reverse",
            "let of = 0, x = 1; for (x++, of / 2; false;) {} window._cf_chl_opt = {};",
            True,
        ),
        (
            "for_not_of_div",
            'let of = 0; for (!of / 2; false;) {} const z = "/window._cf_chl_opt = {}/";',
            False,
        ),
        (
            "for_not_of_div_reverse",
            "let of = 0; for (!of / 2; false;) {} window._cf_chl_opt = {};",
            True,
        ),
        (
            "for_bitnot_of_div",
            'let of = 0; for (~of / 2; false;) {} const z = "/window._cf_chl_opt = {}/";',
            False,
        ),
        (
            "for_bitnot_of_div_reverse",
            "let of = 0; for (~of / 2; false;) {} window._cf_chl_opt = {};",
            True,
        ),
        # Positive for...of LHS forms must keep working
        (
            "for_computed_postfix_inc_of_regex",
            "let i = 0, a = []; for (a[i++] of /window._cf_chl_opt = {}/.exec('') || []) {}",
            False,
        ),
        (
            "for_destruct_default_postfix_inc_of_regex",
            "let a, i = 0; for ({a = i++} of /window._cf_chl_opt = {}/.exec('') || []) {}",
            False,
        ),
        (
            "for_new_member_of_regex",
            "class C {} for (new C().x of /window._cf_chl_opt = {}/.exec('') || []) {}",
            False,
        ),
        (
            "for_str_member_of_regex_r30",
            "for ('s'.x of /window._cf_chl_opt = {}/.exec('') || []) {}",
            False,
        ),
        (
            "for_regex_priv_of_regex_r30",
            "class C { #x; m() { for (/a/.#x of /window._cf_chl_opt = {}/.exec('') || []) {} } }",
            False,
        ),
        # Postfix x++ / 2 vs prefix x\n++y / 2
        (
            "postfix_inc_div_keeps_division",
            'let x = 2; const y = x++ / 2; const z = "/window._cf_chl_opt = {}/";',
            False,
        ),
        (
            "postfix_inc_div_reverse",
            "let x = 2; const y = x++ / 2; window._cf_chl_opt = {};",
            True,
        ),
        (
            "prefix_inc_after_newline_div",
            'let x = 1, y = 2; x\n++y / 2; const z = "/window._cf_chl_opt = {}/";',
            False,
        ),
        (
            "prefix_inc_after_newline_div_reverse",
            "let x = 1, y = 2; x\n++y / 2; window._cf_chl_opt = {};",
            True,
        ),
    ],
)
def test_round30_classic_js_lexer_parity(
    name: str,
    script: str,
    should_flag: bool,
) -> None:
    body = f"<html><body><script>{script}</script></body></html>".encode()
    expected_kind = "hard_challenge" if should_flag else "none"
    expected_vendor = "cloudflare" if should_flag else ""

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


@pytest.mark.parametrize(
    ("name", "html_body", "should_flag"),
    [
        # 5 Round 30 repros
        ("comment_in_display_none", '<html><body><div style="display:/**/none" id="px-captcha"></div></body></html>', False),
        ("leading_comment_display_none", '<html><body><div style="/* hidden */ display:none" id="px-captcha"></div></body></html>', False),
        ("override_display_none_block", '<html><body><div style="display:none;display:block" id="px-captcha"></div></body></html>', True),
        ("visible_input_after_display_flex", '<html><body><p>Docs</p><div style="display:none; display:flex"><input></div><div id="px-captcha"></div></body></html>', False),
        ("baseline_display_none", '<html><body><div style="display:none" id="px-captcha"></div></body></html>', False),
        # !important precedence
        ("imp_none_then_block", '<html><body><div style="display:none !important; display:block" id="px-captcha"></div></body></html>', False),
        ("imp_none_then_imp_block", '<html><body><div style="display:none !important; display:block !important" id="px-captcha"></div></body></html>', True),
        ("imp_block_then_none", '<html><body><div style="display:block !important; display:none" id="px-captcha"></div></body></html>', True),
        ("imp_comment_between_bang_important", '<html><body><div style="display:none !/**/important; display:block" id="px-captcha"></div></body></html>', False),
        ("imp_bogus_ignored", '<html><body><div style="display:none !bogus" id="px-captcha"></div></body></html>', True),
        ("imp_comment_splits_important", '<html><body><div style="display:none !im/**/portant" id="px-captcha"></div></body></html>', True),
        ("imp_extra_token_ignored", '<html><body><div style="display:none; display:block !important extra" id="px-captcha"></div></body></html>', False),
        # Invalid values ignored
        ("invalid_display_bogus_keeps_none", '<html><body><div style="display:none; display:bogus" id="px-captcha"></div></body></html>', False),
        ("comment_splits_none_invalid", '<html><body><div style="display:no/**/ne" id="px-captcha"></div></body></html>', True),
        ("comment_splits_display_prop_invalid", '<html><body><div style="dis/**/play:none" id="px-captcha"></div></body></html>', True),
        ("invalid_vis_bogus_keeps_hidden", '<html><body><div style="visibility:hidden; visibility:bogus" id="px-captcha"></div></body></html>', False),
        ("vis_hidden_then_visible", '<html><body><div style="visibility:hidden; visibility:visible" id="px-captcha"></div></body></html>', True),
        # Cross-property independence
        ("none_plus_vis_visible", '<html><body><div style="display:none; visibility:visible" id="px-captcha"></div></body></html>', False),
        ("vis_hidden_plus_block", '<html><body><div style="visibility:hidden; display:block" id="px-captcha"></div></body></html>', False),
        ("both_hidden_then_both_visible", '<html><body><div style="display:none; visibility:hidden; display:block; visibility:visible" id="px-captcha"></div></body></html>', True),
        # CSS strings / url / unclosed comments / escapes / multi-keyword display
        ("string_semicolon_fake_none", '<html><body><div style=\'content: "; display: none"\' id="px-captcha"></div></body></html>', True),
        ("quoted_url_semicolon_fake_none", '<html><body><div style=\'background: url("https://x/a;display:none")\' id="px-captcha"></div></body></html>', True),
        ("unquoted_url_slash_star_then_none", '<html><body><div style="background: url(http://x/*); display: none" id="px-captcha"></div></body></html>', False),
        ("trailing_unclosed_comment", '<html><body><div style="display: none /* unclosed" id="px-captcha"></div></body></html>', False),
        ("leading_unclosed_comment", '<html><body><div style="/* unclosed display: none" id="px-captcha"></div></body></html>', True),
        ("css_hex_escape_none", '<html><body><div style="display: \\6e one" id="px-captcha"></div></body></html>', False),
        ("display_block_flex_overrides_none", '<html><body><div style="display: none; display: block flex" id="px-captcha"></div></body></html>', True),
        # CSS escape and property-parsing edge cases
        ("css_hex_escape_prop_dis70", '<html><body><div style="dis\\70 lay: none" id="px-captcha"></div></body></html>', False),
        ("css_hex_escape_prop_64isplay", '<html><body><div style="\\64 isplay: none" id="px-captcha"></div></body></html>', False),
        ("css_escaped_lparen_before_none", '<html><body><div style="foo: \\(; display: none" id="px-captcha"></div></body></html>', False),
        ("css_var_quoted_bang_overrides_none", '<html><body><div style=\'display: none; display: var(--x, "!")\' id="px-captcha"></div></body></html>', True),
        ("css_var_eof_autoclose_paren_iacvt", '<html><body><div style="display: none; display: var(--x, (a)" id="px-captcha"></div></body></html>', True),
        ("css_var_mismatched_bracket_ignored", '<html><body><div style="display: none; display: var(--x, (a]" id="px-captcha"></div></body></html>', False),
        ("css_imp_trailing_escaped_space_ignored", '<html><body><div style="display: none !important\\20" id="px-captcha"></div></body></html>', True),
    ],
)
def test_round30_inline_style_parser_parity(
    name: str,
    html_body: str,
    should_flag: bool,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if should_flag else "none"
    expected_vendor = "perimeterx" if should_flag else ""

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


async def test_round30_extract_one_spot_checks() -> None:
    cases = [
        (
            200,
            "text/html",
            b'<html><body><script>let of = 0, x = 1; for (x + ++of / 2; false;) {} const z = "/window._cf_chl_opt = {}/";</script></body></html>',
            False,
        ),
        (
            200,
            "text/html",
            b"<html><body><script>let of = 0, x = 1; for (x + ++of / 2; false;) {} window._cf_chl_opt = {};</script></body></html>",
            True,
        ),
        (
            200,
            "text/html",
            b'<html><body><div style="display:/**/none" id="px-captcha"></div></body></html>',
            False,
        ),
        (
            200,
            "text/html",
            b'<html><body><div style="display:none;display:block" id="px-captcha"></div></body></html>',
            True,
        ),
    ]
    for status, content_type, body, should_block in cases:
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r30",
                final_url="https://example.com/r30",
                status_code=status,
                reason="OK",
                headers={"content-type": content_type},
                body=body,
                content_type=content_type,
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r30")
        finally:
            await extractor.aclose()
        if should_block:
            assert res.error is not None
            assert f"HTTP {status} from origin:" in res.error
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# Round 31 hardening regressions (CSS MEDIUM-1..2, LOW-1..2)
# ---------------------------------------------------------------------------


_R31_PROSE = " ".join(["Detailed documentation sentence explaining network protocol behavior."] * 8)


@pytest.mark.parametrize(
    ("name", "html_body", "expected_vendor"),
    [
        # MEDIUM-1: visibility: collapse hides elements like visibility: hidden
        ("vis_collapse_hides_widget", '<html><body><div style="visibility:collapse" id="px-captcha"></div></body></html>', ""),
        ("vis_collapse_hides_input", '<html><body><div style="visibility:collapse"><input></div><div id="px-captcha"></div></body></html>', "perimeterx"),
        ("vis_collapse_imp_beats_visible", '<html><body><div style="visibility:collapse !important; visibility:visible" id="px-captcha"></div></body></html>', ""),
        ("vis_collapse_overridden_by_visible", '<html><body><div style="visibility:collapse; visibility:visible" id="px-captcha"></div></body></html>', "perimeterx"),
        # MEDIUM-2: subtree exclusion vs inheritable CSS visibility
        ("vis_hidden_parent_visible_child_widget", '<html><body><div style="visibility:hidden"><div style="visibility:visible" id="px-captcha"></div></div></body></html>', "perimeterx"),
        ("vis_hidden_parent_visible_input", '<html><body><div style="visibility:hidden"><input style="visibility:visible"></div><div id="px-captcha"></div></body></html>', ""),
        ("vis_collapse_parent_visible_child_widget", '<html><body><div style="visibility:collapse"><div style="visibility:visible" id="px-captcha"></div></div></body></html>', "perimeterx"),
        ("vis_hidden_visible_hidden_widget", '<html><body><div style="visibility:hidden"><div style="visibility:visible"><div style="visibility:hidden" id="px-captcha"></div></div></div></body></html>', ""),
        ("vis_hidden_parent_initial_child", '<html><body><div style="visibility:hidden"><div style="visibility:initial" id="px-captcha"></div></div></body></html>', "perimeterx"),
        ("vis_hidden_parent_inherit_child", '<html><body><div style="visibility:hidden"><div style="visibility:inherit" id="px-captcha"></div></div></body></html>', ""),
        ("vis_hidden_parent_unset_child", '<html><body><div style="visibility:hidden"><div style="visibility:unset" id="px-captcha"></div></div></body></html>', ""),
        ("display_none_parent_visible_child_stays_hidden", '<html><body><div style="display:none"><div style="visibility:visible" id="px-captcha"></div></div></body></html>', ""),
        (
            "vis_hidden_parent_visible_article_prose",
            f'<html><body><div style="visibility:hidden"><article><p style="visibility:visible">{_R31_PROSE}</p></article></div><div id="px-captcha"></div></body></html>',
            "",
        ),
        ("vis_hidden_script_ignored", '<html><body><div style="visibility:hidden"><script>window._cf_chl_opt = {};</script></div></body></html>', ""),
        ("vis_hidden_parent_visible_script_active", '<html><body><div style="visibility:hidden"><script style="visibility:visible">window._cf_chl_opt = {};</script></div></body></html>', "cloudflare"),
        # LOW-1: tokenize CSS values before decoding escapes
        ("css_display_none_esc20_invalid", '<html><body><div style="display:none\\20" id="px-captcha"></div></body></html>', "perimeterx"),
        ("css_display_block_esc20_invalid_keeps_none", '<html><body><div style="display:none;display:block\\20" id="px-captcha"></div></body></html>', ""),
        ("css_vis_hidden_esc20_invalid", '<html><body><div style="visibility:hidden\\20" id="px-captcha"></div></body></html>', "perimeterx"),
        ("css_display_hex6e_one_valid_none", '<html><body><div style="display:\\6e one" id="px-captcha"></div></body></html>', ""),
        ("css_display_hex6e_two_spaces_invalid", '<html><body><div style="display:\\6e  one" id="px-captcha"></div></body></html>', "perimeterx"),
        ("css_display_block_escaped_space_invalid", '<html><body><div style="display:none;display:block\\ flex" id="px-captcha"></div></body></html>', ""),
        # LOW-2: strict CSS <dashed-ident> in var() and composite var() values
        ("css_var_invalid_dot_ident_ignored", '<html><body><div style="display:none;display:var(--x.y)" id="px-captcha"></div></body></html>', ""),
        ("css_var_escaped_space_ident_valid", '<html><body><div style="display:none;display:var(--x\\ y, block)" id="px-captcha"></div></body></html>', "perimeterx"),
        ("css_var_escaped_dot_ident_valid", '<html><body><div style="display:none;display:var(--x\\.y, block)" id="px-captcha"></div></body></html>', "perimeterx"),
        ("css_composite_inline_var_valid", '<html><body><div style="--mode:flex;display:none;display:inline var(--mode)" id="px-captcha"></div></body></html>', "perimeterx"),
        ("css_composite_inline_invalid_var_ignored", '<html><body><div style="display:none;display:inline var(--x.y)" id="px-captcha"></div></body></html>', ""),
        ("css_two_vars_valid", '<html><body><div style="display:none;display:var(--a) var(--b)" id="px-captcha"></div></body></html>', "perimeterx"),
        ("css_nested_invalid_var_ignored", '<html><body><div style="display:none;display:var(--a, var(--x.y))" id="px-captcha"></div></body></html>', ""),
        ("css_var_mismatched_brackets_ignored", '<html><body><div style="display:none;display:var(--a, (])" id="px-captcha"></div></body></html>', ""),
        ("css_imp_none_beats_composite_var", '<html><body><div style="display:none !important;display:inline var(--mode)" id="px-captcha"></div></body></html>', ""),
        ("css_vis_invalid_var_ignored", '<html><body><div style="visibility:hidden;visibility:var(--x.y)" id="px-captcha"></div></body></html>', ""),
        ("css_vis_valid_var_overrides_hidden", '<html><body><div style="visibility:hidden;visibility:var(--v)" id="px-captcha"></div></body></html>', "perimeterx"),
        ("css_var_bad_unquoted_url_ignored", '<html><body><div style="display:none;display:var(--a, url(http://x/a b))" id="px-captcha"></div></body></html>', ""),
    ],
)
def test_round31_css_visibility_and_var_parity(
    name: str,
    html_body: str,
    expected_vendor: str,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


def test_round31_xhtml_and_details_visibility_inheritance(
) -> None:
    xhtml_doc = (
        '<html xmlns="http://www.w3.org/1999/xhtml"><body>'
        '<div style="visibility:hidden">'
        '<p style="visibility:visible">shown</p>hidden-tail'
        '<div style="visibility:visible" id="px-captcha"></div>'
        '</div></body></html>'
    )
    details_doc = (
        '<html><body>'
        '<details style="visibility:hidden">'
        '<summary style="visibility:visible">SummaryTitle</summary>'
        '<p>HiddenDetailsBody</p>'
        '</details>'
        '</body></html>'
    )
    details_display_none_doc = (
        '<html><body>'
        '<details style="display:none">'
        '<summary style="visibility:visible">NeverShown</summary>'
        '</details>'
        '</body></html>'
    )

    p_me_x = policy._parse_interstitial_html(xhtml_doc, is_xhtml=True)
    assert p_me_x is not None
    vis = "".join(p_me_x.visible_parts)
    assert "shown" in vis
    assert "hidden-tail" not in vis
    assert "px-captcha" in p_me_x.element_ids

    p_me_d = policy._parse_interstitial_html(details_doc)
    assert p_me_d is not None
    vis_d = "".join(p_me_d.visible_parts)
    assert "SummaryTitle" in vis_d
    assert "HiddenDetailsBody" not in vis_d

    p_me_dn = policy._parse_interstitial_html(details_display_none_doc)
    assert p_me_dn is not None
    assert "NeverShown" not in "".join(p_me_dn.visible_parts)

    assert classify_response_block(200, {"content-type": "application/xhtml+xml"}, xhtml_doc.encode()).kind == "hard_challenge"


def test_round31_deep_nested_var_linear_time() -> None:
    depth = 2000
    valid_nested = "var(--a, " * depth + "block" + ")" * depth
    invalid_nested = "var(--a, " * depth + "var(--x.y)" + ")" * depth
    assert policy._validate_css_decl_value_tokens(policy._tokenize_css(valid_nested)) == (True, True)
    assert policy._validate_css_decl_value_tokens(policy._tokenize_css(invalid_nested)) == (False, False)
    assert policy._parse_inline_style(f"display: none; display: {valid_nested}", {})[:2] == (False, None)
    assert policy._parse_inline_style(f"display: none; display: {invalid_nested}", {})[:2] == (True, None)
    assert policy._parse_inline_style("display: none; display: var(--a, url(http://x/a b))", {})[:2] == (True, None)
    html_valid = f'<html><body><div style="display:none;display:{valid_nested}" id="px-captcha"></div></body></html>'.encode()
    html_invalid = f'<html><body><div style="display:none;display:{invalid_nested}" id="px-captcha"></div></body></html>'.encode()
    assert classify_response_block(200, {"content-type": "text/html"}, html_valid).kind == "hard_challenge"
    assert classify_response_block(200, {"content-type": "text/html"}, html_invalid).kind == "none"


async def test_round31_extract_one_spot_checks() -> None:
    cases = [
        (200, "text/html", b'<html><body><div style="visibility:collapse" id="px-captcha"></div></body></html>', False),
        (200, "text/html", b'<html><body><div style="visibility:hidden"><div style="visibility:visible" id="px-captcha"></div></div></body></html>', True),
        (200, "text/html", b'<html><body><div style="display:none\\20" id="px-captcha"></div></body></html>', True),
        (200, "text/html", b'<html><body><div style="--mode:flex;display:none;display:inline var(--mode)" id="px-captcha"></div></body></html>', True),
        (200, "text/html", b'<html><body><div style="display:none;display:var(--x.y)" id="px-captcha"></div></body></html>', False),
    ]
    for status, content_type, body, should_block in cases:
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r31",
                final_url="https://example.com/r31",
                status_code=status,
                reason="OK",
                headers={"content-type": content_type},
                body=body,
                content_type=content_type,
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r31")
        finally:
            await extractor.aclose()
        if should_block:
            assert res.error is not None
            assert f"HTTP {status} from origin:" in res.error
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# Round 32 hardening regressions (unified CSS Syntax L3 parser + vars + all)
# ---------------------------------------------------------------------------


_BILLION_LAUGHS_STYLE = (
    "--a:x x;"
    "--b:var(--a) var(--a);"
    "--c:var(--b) var(--b);"
    "--d:var(--c) var(--c);"
    "--e:var(--d) var(--d);"
    "--f:var(--e) var(--e);"
    "--g:var(--f) var(--f);"
    "--h:var(--g) var(--g);"
    "--i:var(--h) var(--h);"
    "--j:var(--i) var(--i);"
    "display:none;display:var(--j)"
)


@pytest.mark.parametrize(
    ("name", "html_body", "should_flag"),
    [
        # MEDIUM-1: CSS custom property resolution, inheritance, cycles, billion laughs
        ("var_mode_none", '<html><body><div style="--mode:none;display:var(--mode)" id="px-captcha"></div></body></html>', False),
        ("var_mode_none_reversed_order", '<html><body><div style="display:var(--mode);--mode:none" id="px-captcha"></div></body></html>', False),
        ("var_mode_fallback_none", '<html><body><div style="display:var(--mode,none)" id="px-captcha"></div></body></html>', False),
        ("var_vis_fallback_collapse", '<html><body><div style="visibility:var(--v,collapse)" id="px-captcha"></div></body></html>', False),
        ("var_vis_fallback_hidden", '<html><body><div style="visibility:var(--v,hidden)" id="px-captcha"></div></body></html>', False),
        ("var_inherited_display_none", '<html><body><div style="--mode:none"><div style="display:var(--mode)" id="px-captcha"></div></div></body></html>', False),
        ("var_vis_unresolved_inherits_hidden", '<html><body><div style="visibility:hidden"><div style="visibility:var(--v)" id="px-captcha"></div></div></body></html>', False),
        ("var_vis_unresolved_top_level_visible", '<html><body><div style="visibility:var(--v)" id="px-captcha"></div></body></html>', True),
        ("var_initial_uses_fallback_none", '<html><body><div style="--a:initial;display:var(--a,none)" id="px-captcha"></div></body></html>', False),
        ("var_block_beats_fallback_none", '<html><body><div style="--a:block;display:var(--a,none)" id="px-captcha"></div></body></html>', True),
        ("var_cycle_iacvt_overrides_none", '<html><body><div style="--a:var(--b);--b:var(--a);display:none;display:var(--a)" id="px-captcha"></div></body></html>', True),
        ("var_direct_cycle_ignores_self_fallback", '<html><body><div style="--a:var(--a,none);display:var(--a)" id="px-captcha"></div></body></html>', True),
        ("var_billion_laughs_bounded_iacvt", f'<html><body><div style="{_BILLION_LAUGHS_STYLE}" id="px-captcha"></div></body></html>', True),
        ("var_case_sensitive_mismatch", '<html><body><div style="--Mode:none;display:var(--mode)" id="px-captcha"></div></body></html>', True),
        ("var_nested_fallback_none", '<html><body><div style="display:var(--a, var(--b, none))" id="px-captcha"></div></body></html>', False),
        ("var_empty_value_does_not_use_fallback", '<html><body><div style="--a:;display:var(--a,none)" id="px-captcha"></div></body></html>', True),
        ("var_inherit_from_parent", '<html><body><div style="--a:none"><div style="--a:inherit;display:var(--a)" id="px-captcha"></div></div></body></html>', False),
        # MEDIUM-2: CSS `all` shorthand
        ("all_initial_clears_vis_collapse", '<html><body><div style="visibility:collapse;all:initial" id="px-captcha"></div></body></html>', True),
        ("all_unset_clears_display_none", '<html><body><div style="display:none;all:unset" id="px-captcha"></div></body></html>', True),
        ("all_initial_imp_beats_display_none", '<html><body><div style="all:initial!important;display:none" id="px-captcha"></div></body></html>', True),
        ("display_none_imp_beats_all_initial", '<html><body><div style="display:none!important;all:initial" id="px-captcha"></div></body></html>', False),
        ("all_unset_inherits_parent_vis_hidden", '<html><body><div style="visibility:hidden"><div style="all:unset" id="px-captcha"></div></div></body></html>', False),
        ("all_initial_resets_parent_vis_hidden", '<html><body><div style="visibility:hidden"><div style="all:initial" id="px-captcha"></div></div></body></html>', True),
        ("all_bogus_ignored", '<html><body><div style="display:none;all:bogus" id="px-captcha"></div></body></html>', False),
        ("all_var_initial_clears_vis_collapse", '<html><body><div style="--r:initial;visibility:collapse;all:var(--r)" id="px-captcha"></div></body></html>', True),
        ("all_var_missing_fallback_unset", '<html><body><div style="display:none;all:var(--missing,unset)" id="px-captcha"></div></body></html>', True),
        # LOW-1: comments always separate tokens (no hex-escape gluing)
        ("comment_breaks_display_hex_escape", '<html><body><div style="display:\\6e/**/one" id="px-captcha"></div></body></html>', True),
        ("comment_breaks_vis_hex_escape", '<html><body><div style="visibility:hidd\\65/**/n" id="px-captcha"></div></body></html>', True),
        ("comment_breaks_important", '<html><body><div style="display:none !im/**/portant" id="px-captcha"></div></body></html>', True),
        ("comment_breaks_var_func", '<html><body><div style="display:none;display:var/**/(block)" id="px-captcha"></div></body></html>', False),
        # LOW-2: escaped function name and escaped custom property ident
        ("escaped_var_func_block", '<html><body><div style="display:none;display:\\76 ar(--mode,block)" id="px-captcha"></div></body></html>', True),
        ("escaped_dashed_ident_fallback_block", '<html><body><div style="display:none;display:var(\\2d -mode,block)" id="px-captcha"></div></body></html>', True),
        ("escaped_var_and_dashed_ident_none", '<html><body><div style="display:\\76 ar(\\2d -mode,none)" id="px-captcha"></div></body></html>', False),
        ("invalid_dashed_ident_dot_ignored", '<html><body><div style="display:none;display:var(--x.y)" id="px-captcha"></div></body></html>', False),
        # LOW-3: top-level `;` and `!` forbidden in var() fallback, allowed nested
        ("var_fallback_semicolon_invalid", '<html><body><div style="display:none;display:var(--a,block;inline)" id="px-captcha"></div></body></html>', False),
        ("var_fallback_bang_invalid", '<html><body><div style="display:none;display:var(--a,block!important)" id="px-captcha"></div></body></html>', False),
        ("var_nested_fallback_semicolon_invalid", '<html><body><div style="display:none;display:var(--a,var(--b,block;inline))" id="px-captcha"></div></body></html>', False),
        ("var_fallback_nested_paren_semicolon_valid_iacvt", '<html><body><div style="display:none;display:var(--a,(block;inline))" id="px-captcha"></div></body></html>', True),
        # LOW-4: unquoted url() with `[` does not distort bracket depth
        ("var_url_with_lbracket_imp_beats_none", '<html><body><div style="display:none;display:var(--a,url(https://example.org/a[b)) !important;display:none" id="px-captcha"></div></body></html>', True),
        ("escaped_url_lbracket_before_display_none", '<html><body><div style="background:u\\72 l(https://example.org/a[b);display:none" id="px-captcha"></div></body></html>', False),
        ("var_escaped_url_lbracket_imp_beats_none", '<html><body><div style="display:none;display:var(--a,u\\72 l(https://example.org/a[b)) !important;display:none" id="px-captcha"></div></body></html>', True),
        # CSS var() edge cases: multi-hop cycles + num/dim/hash/at tokens
        ("var_multihop_cycle_with_fallbacks_takes_consumer_fallback_none", '<html><body><div style="--a:var(--b,block);--b:var(--a,flex);display:var(--a,none)" id="px-captcha"></div></body></html>', False),
        ("var_multihop_cycle_no_consumer_fallback_iacvt", '<html><body><div style="--a:var(--b,none);--b:var(--a,none);display:var(--a)" id="px-captcha"></div></body></html>', True),
        ("var_non_cyclic_consumer_of_cycle_uses_fallback", '<html><body><div style="--c:var(--a,none);--a:var(--b,block);--b:var(--a,flex);display:var(--c)" id="px-captcha"></div></body></html>', False),
        ("dim_1var_not_a_var_func", '<html><body><div style="display:none;display:1var(--a,block)" id="px-captcha"></div></body></html>', False),
        ("hash_var_not_a_var_func", '<html><body><div style="display:none;display:#var(--a,block)" id="px-captcha"></div></body></html>', False),
        ("at_var_not_a_var_func", '<html><body><div style="display:none;display:@var(--a,block)" id="px-captcha"></div></body></html>', False),
        ("dim_1_5var_not_a_var_func", '<html><body><div style="display:none;display:1.5var(--a,block)" id="px-captcha"></div></body></html>', False),
        ("var_fallback_dim_1px_valid_iacvt", '<html><body><div style="display:none;display:var(--a,1px)" id="px-captcha"></div></body></html>', True),
    ],
)
def test_round32_css_syntax_l3_parser_parity(
    name: str,
    html_body: str,
    should_flag: bool,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if should_flag else "none"
    expected_vendor = "perimeterx" if should_flag else ""

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


def test_round32_xhtml_custom_props_and_all_inheritance(
) -> None:
    xhtml_inherited_var = (
        b'<html xmlns="http://www.w3.org/1999/xhtml"><body>'
        b'<div style="--mode:none">'
        b'<div style="display:var(--mode)" id="px-captcha"></div>'
        b'</div></body></html>'
    )
    xhtml_all_unset = (
        b'<html xmlns="http://www.w3.org/1999/xhtml"><body>'
        b'<div style="visibility:hidden">'
        b'<div style="all:unset" id="px-captcha"></div>'
        b'</div></body></html>'
    )
    xhtml_all_initial = (
        b'<html xmlns="http://www.w3.org/1999/xhtml"><body>'
        b'<div style="visibility:hidden">'
        b'<div style="all:initial" id="px-captcha"></div>'
        b'</div></body></html>'
    )
    xhtml_details_var = (
        '<html xmlns="http://www.w3.org/1999/xhtml"><body>'
        '<details style="--s:hidden;visibility:var(--s)">'
        '<summary style="visibility:var(--missing)">HiddenSummary</summary>'
        '</details>'
        '<div style="visibility:hidden"><div style="visibility:var(--missing)" id="px-captcha"></div></div>'
        '</body></html>'
    )
    assert classify_response_block(200, {"content-type": "application/xhtml+xml"}, xhtml_inherited_var).kind == "none"
    assert classify_response_block(200, {"content-type": "application/xhtml+xml"}, xhtml_all_unset).kind == "none"
    assert classify_response_block(200, {"content-type": "application/xhtml+xml"}, xhtml_all_initial).kind == "hard_challenge"
    p_me = policy._parse_interstitial_html(xhtml_details_var, is_xhtml=True)
    assert p_me is not None
    assert "HiddenSummary" not in "".join(p_me.visible_parts)
    assert "px-captcha" not in p_me.element_ids


async def test_round32_extract_one_spot_checks() -> None:
    cases = [
        (200, "text/html", b'<html><body><div style="--mode:none;display:var(--mode)" id="px-captcha"></div></body></html>', False),
        (200, "text/html", b'<html><body><div style="visibility:collapse;all:initial" id="px-captcha"></div></body></html>', True),
        (200, "text/html", b'<html><body><div style="display:\\6e/**/one" id="px-captcha"></div></body></html>', True),
        (200, "text/html", b'<html><body><div style="display:none;display:var(--a,url(https://example.org/a[b)) !important;display:none" id="px-captcha"></div></body></html>', True),
        (200, "text/html", b'<html><body><div style="display:none;display:var(--a,block;inline)" id="px-captcha"></div></body></html>', False),
    ]
    for status, content_type, body, should_block in cases:
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r32",
                final_url="https://example.com/r32",
                status_code=status,
                reason="OK",
                headers={"content-type": content_type},
                body=body,
                content_type=content_type,
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r32")
        finally:
            await extractor.aclose()
        if should_block:
            assert res.error is not None
            assert f"HTTP {status} from origin:" in res.error
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# Round 33 hardening regressions (Tarjan SCC, bracket stack, string hex esc, ASCII lower)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "html_body", "should_flag"),
    [
        # MEDIUM-1 & MEDIUM-2: SCC cycles (including unused fallback) & non-cyclic consumer
        (
            "scc_three_node_bc_order",
            '<html><body><div style="--a:var(--b) var(--c);--b:var(--a);--c:var(--a,block);display:var(--c,none)" id="px-captcha"></div></body></html>',
            False,
        ),
        (
            "scc_three_node_cb_order",
            '<html><body><div style="--a:var(--c) var(--b);--b:var(--a);--c:var(--a,block);display:var(--c,none)" id="px-captcha"></div></body></html>',
            False,
        ),
        (
            "scc_self_loop_in_unused_fallback",
            '<html><body><div style="--base:block;--x:var(--base,var(--x));display:var(--x,none)" id="px-captcha"></div></body></html>',
            False,
        ),
        (
            "scc_non_cyclic_consumer_takes_fallback",
            '<html><body><div style="--a:var(--b,block);--b:var(--a,flex);--c:var(--a,none);display:var(--c)" id="px-captcha"></div></body></html>',
            False,
        ),
        # LOW-1: matched bracket stack in decl & !important splitting
        (
            "bracket_unmatched_rbracket_in_rgb_no_leak",
            '<html><body><div style="color:rgb(];display:none;)" id="px-captcha"></div></body></html>',
            True,
        ),
        (
            "bracket_unmatched_rparen_in_lbracket_no_leak",
            '<html><body><div style="color:rgb([);display:none" id="px-captcha"></div></body></html>',
            True,
        ),
        (
            "bracket_recovered_then_display_none",
            '<html><body><div style="color:rgb(];display:none;);display:none" id="px-captcha"></div></body></html>',
            False,
        ),
        (
            "bracket_mismatch_in_var_ignored",
            '<html><body><div style="display:none;display:var(--a,(]!important))" id="px-captcha"></div></body></html>',
            False,
        ),
        # LOW-2: hex escape + newline terminator in CSS strings
        (
            "str_hex_lf_valid",
            '<html><body><div style="--a:block;display:none;display:var(--a,\'\\41\nx\')" id="px-captcha"></div></body></html>',
            True,
        ),
        (
            "str_hex_crlf_valid",
            '<html><body><div style="--a:block;display:none;display:var(--a,\'\\41\r\nx\')" id="px-captcha"></div></body></html>',
            True,
        ),
        (
            "str_hex_double_lf_bad_string",
            '<html><body><div style="--a:block;display:none;display:var(--a,\'\\41\n\nx\')" id="px-captcha"></div></body></html>',
            False,
        ),
        (
            "str_escaped_line_continuation_valid",
            '<html><body><div style="--a:block;display:none;display:var(--a,\'a\\\nb\')" id="px-captcha"></div></body></html>',
            True,
        ),
        # LOW-3: ASCII-only case-insensitive matching (Kelvin sign U+212A != ASCII K)
        (
            "ascii_lower_block_kelvin_ignored",
            '<html><body><div style="display:none;display:bloc\u212a" id="px-captcha"></div></body></html>',
            False,
        ),
        (
            "ascii_lower_block_upper_k_valid",
            '<html><body><div style="display:none;display:blocK" id="px-captcha"></div></body></html>',
            True,
        ),
        (
            "ascii_lower_inline_block_kelvin_ignored",
            '<html><body><div style="display:none;display:inline-bloc\u212a" id="px-captcha"></div></body></html>',
            False,
        ),
        (
            "ascii_lower_var_fallback_kelvin_iacvt",
            '<html><body><div style="display:none;display:var(--a,bloc\u212a)" id="px-captcha"></div></body></html>',
            True,
        ),
        (
            "ascii_lower_prop_kelvin_ignored",
            '<html><body><div style="display:none;displa\u212a:block" id="px-captcha"></div></body></html>',
            False,
        ),
        (
            "ascii_lower_important_kelvin_ignored",
            '<html><body><div style="display:none !importan\u212a" id="px-captcha"></div></body></html>',
            True,
        ),
        # CSS var() edge cases: no artificial fallback depth cap + EOF string/url tokens
        (
            "var_depth_200_fallback_none",
            f'<html><body><div style="display:{"var(--a," * 200}none{")" * 200}" id="px-captcha"></div></body></html>',
            False,
        ),
        (
            "var_depth_200_fallback_visible_in_hidden",
            f'<html><body><div style="visibility:hidden"><div style="visibility:{"var(--a," * 200}visible{")" * 200}" id="px-captcha"></div></div></body></html>',
            True,
        ),
        (
            "eof_string_overrides_inherited_custom_prop_none",
            '<html><body><div style="--x:none"><div style="--x:\'abc"><div style="display:var(--x)" id="px-captcha"></div></div></div></body></html>',
            True,
        ),
        (
            "eof_backslash_string_overrides_inherited_custom_prop_none",
            '<html><body><div style="--x:none"><div style="--x:\'abc\\"><div style="display:var(--x)" id="px-captcha"></div></div></div></body></html>',
            True,
        ),
        (
            "eof_url_overrides_inherited_custom_prop_none",
            '<html><body><div style="--x:none"><div style="--x:url(https://example.org/a"><div style="display:var(--x)" id="px-captcha"></div></div></div></body></html>',
            True,
        ),
        (
            "eof_url_ws_overrides_inherited_custom_prop_none",
            '<html><body><div style="--x:none"><div style="--x:url(https://example.org/a   "><div style="display:var(--x)" id="px-captcha"></div></div></div></body></html>',
            True,
        ),
        (
            "eof_url_trailing_backslash_valid_overrides_inherited_none",
            '<html><body><div style="--x:none"><div style="--x:url(https://example.org/a\\"><div style="display:var(--x)" id="px-captcha"></div></div></div></body></html>',
            True,
        ),
        (
            "eof_url_backslash_newline_is_bad_url_keeps_inherited_none",
            '<html><body><div style="--x:none"><div style="--x:url(https://example.org/a\\\n)"><div style="display:var(--x)" id="px-captcha"></div></div></div></body></html>',
            False,
        ),
    ],
)
def test_round33_css_tarjan_brackets_strings_ascii_lower_parity(
    name: str,
    html_body: str,
    should_flag: bool,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if should_flag else "none"
    expected_vendor = "perimeterx" if should_flag else ""

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


@pytest.mark.parametrize("chain_len", [600, 1000])
@pytest.mark.parametrize("reverse_order", [False, True])
@pytest.mark.parametrize("leaf_val", ["block", "none"])
async def test_round33_long_custom_prop_chain_no_recursion_error(
    chain_len: int,
    reverse_order: bool,
    leaf_val: str,
) -> None:
    decls = [f"--v{idx}:var(--v{idx + 1})" for idx in range(chain_len - 1)]
    decls.append(f"--v{chain_len - 1}:{leaf_val}")
    if reverse_order:
        decls.reverse()
    style = ";".join(decls) + ";display:var(--v0)"
    html_body = f'<html><body><div style="{style}" id="px-captcha"></div></body></html>'.encode()
    expected_kind = "hard_challenge" if leaf_val == "block" else "none"

    blk_me = classify_response_block(200, {"content-type": "text/html"}, html_body)
    assert blk_me.kind == expected_kind

    # Direct inline-style check via _parse_inline_style() (avoids _CAPTCHA_MAX_BODY_BYTES for 1000-node HTML).
    disp_none, vis_state, props = policy._parse_inline_style(style, {})
    assert disp_none is (leaf_val == "none")
    assert vis_state is None
    assert props["--v0"] == (("ident", leaf_val),)

    if chain_len == 600 and not reverse_order:
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r33",
                final_url="https://example.com/r33",
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html"},
                body=html_body,
                content_type="text/html",
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r33")
        finally:
            await extractor.aclose()
        if leaf_val == "block":
            assert res.error is not None
            assert "HTTP 200 from origin:" in res.error
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# Round 34 hardening regressions (content-visibility, UA overrides, EOF, contenteditable)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "html_body", "should_flag"),
    [
        # MEDIUM-1: content-visibility: hidden / auto / visible / !important / all / var
        ("cv_hidden_hides_widget", '<html><body><div style="content-visibility:hidden" id="px-captcha"></div></body></html>', False),
        ("cv_auto_keeps_widget_visible", '<html><body><div style="content-visibility:auto" id="px-captcha"></div></body></html>', True),
        ("cv_visible_keeps_widget_visible", '<html><body><div style="content-visibility:visible" id="px-captcha"></div></body></html>', True),
        ("cv_hidden_imp_beats_visible", '<html><body><div style="content-visibility:hidden !important;content-visibility:visible" id="px-captcha"></div></body></html>', False),
        ("cv_hidden_overridden_by_visible", '<html><body><div style="content-visibility:hidden;content-visibility:visible" id="px-captcha"></div></body></html>', True),
        ("cv_hidden_overridden_by_all_initial", '<html><body><div style="content-visibility:hidden;all:initial" id="px-captcha"></div></body></html>', True),
        ("cv_hidden_blocks_descendant_vis_visible", '<html><body><div style="content-visibility:hidden"><div style="visibility:visible" id="px-captcha"></div></div></body></html>', False),
        ("cv_hidden_blocks_descendant_cv_visible", '<html><body><div style="content-visibility:hidden"><div style="content-visibility:visible" id="px-captcha"></div></div></body></html>', False),
        ("cv_var_hidden", '<html><body><div style="--cv:hidden;content-visibility:var(--cv)" id="px-captcha"></div></body></html>', False),
        ("cv_var_missing_iacvt_visible", '<html><body><div style="content-visibility:hidden;content-visibility:var(--missing)" id="px-captcha"></div></body></html>', True),
        ("cv_bogus_ignored_keeps_hidden", '<html><body><div style="content-visibility:hidden;content-visibility:bogus" id="px-captcha"></div></body></html>', False),
        # MEDIUM-2: HTML attributes overridable by author inline style
        ("hidden_attr_overridden_by_display_block", '<html><body><div hidden style="display:block" id="px-captcha"></div></body></html>', True),
        ("hidden_attr_overridden_by_display_block_input", '<html><body><div hidden style="display:block"><input></div><div id="px-captcha"></div></body></html>', False),
        ("hidden_attr_keeps_hidden_on_display_bogus", '<html><body><div hidden style="display:bogus" id="px-captcha"></div></body></html>', False),
        ("hidden_attr_keeps_hidden_on_display_revert", '<html><body><div hidden style="display:revert" id="px-captcha"></div></body></html>', False),
        ("hidden_attr_overridden_by_all_initial", '<html><body><div hidden style="all:initial" id="px-captcha"></div></body></html>', True),
        ("hidden_attr_keeps_hidden_on_all_revert", '<html><body><div hidden style="all:revert" id="px-captcha"></div></body></html>', False),
        ("hidden_attr_keeps_hidden_on_cv_visible", '<html><body><div hidden style="content-visibility:visible" id="px-captcha"></div></body></html>', False),
        ("hidden_until_found_overridden_by_cv_visible", '<html><body><div hidden="until-found" style="content-visibility:visible" id="px-captcha"></div></body></html>', True),
        ("hidden_until_found_stays_hidden_on_display_block", '<html><body><div hidden="until-found" style="display:block" id="px-captcha"></div></body></html>', False),
        ("hidden_until_found_overridden_by_all_initial", '<html><body><div hidden="until-found" style="all:initial" id="px-captcha"></div></body></html>', True),
        ("hidden_until_found_stays_hidden_on_all_revert", '<html><body><div hidden="until-found" style="all:revert" id="px-captcha"></div></body></html>', False),
        ("dialog_overridden_by_display_block", '<html><body><dialog style="display:block"><div id="px-captcha"></div></dialog></body></html>', True),
        ("dialog_overridden_by_display_block_input", '<html><body><dialog style="display:block"><input></dialog><div id="px-captcha"></div></body></html>', False),
        ("popover_overridden_by_display_block", '<html><body><div popover style="display:block" id="px-captcha"></div></body></html>', True),
        ("datalist_overridden_by_display_block", '<html><body><datalist style="display:block"><input></datalist><div id="px-captcha"></div></body></html>', False),
        ("input_type_hidden_not_overridable", '<html><body><input type="hidden" style="display:block"><div id="px-captcha"></div></body></html>', True),
        ("aria_hidden_true_not_overridable", '<html><body><div aria-hidden="true" style="display:block" id="px-captcha"></div></body></html>', False),
        # LOW-1: EOF auto-closing of open functions/blocks
        ("eof_autoclose_var_no_fallback_iacvt", '<html><body><div style="display:none;display:var(--x" id="px-captcha"></div></body></html>', True),
        ("eof_autoclose_var_with_fallback_none", '<html><body><div style="display:var(--x,none" id="px-captcha"></div></body></html>', False),
        ("eof_autoclose_empty_var_invalid", '<html><body><div style="display:none;display:var(" id="px-captcha"></div></body></html>', False),
        ("eof_autoclose_invalid_var_ident", '<html><body><div style="display:none;display:var(--x.y" id="px-captcha"></div></body></html>', False),
        ("eof_autoclose_mismatched_bracket_invalid", '<html><body><div style="display:none;display:var(--x,(a]" id="px-captcha"></div></body></html>', False),
        ("eof_autoclose_custom_prop_balanced_paren", '<html><body><div style="--x:(a;display:none;display:var(--x)" id="px-captcha"></div></body></html>', True),
        # LOW-2: contenteditable inheritance across details/summary and visibility:hidden->visible
        ("details_contenteditable_no_summary", '<html><body><details contenteditable><p>Body</p></details><div id="px-captcha"></div></body></html>', False),
        ("details_contenteditable_with_summary", '<html><body><details contenteditable><summary>Edit</summary></details><div id="px-captcha"></div></body></html>', False),
        ("details_vis_hidden_ce_summary_visible", '<html><body><details style="visibility:hidden" contenteditable><summary style="visibility:visible">Edit</summary></details><div id="px-captcha"></div></body></html>', False),
        ("details_vis_hidden_ce_summary_ce_false", '<html><body><details style="visibility:hidden" contenteditable><summary contenteditable="false" style="visibility:visible">NoEdit</summary></details><div id="px-captcha"></div></body></html>', True),
        ("div_vis_hidden_ce_span_visible", '<html><body><div style="visibility:hidden" contenteditable><span style="visibility:visible">Edit</span></div><div id="px-captcha"></div></body></html>', False),
        ("div_vis_hidden_ce_span_ce_false", '<html><body><div style="visibility:hidden" contenteditable><span contenteditable="false" style="visibility:visible">NoEdit</span></div><div id="px-captcha"></div></body></html>', True),
        ("code_inherits_ce_from_parent", '<html><body><div style="visibility:hidden" contenteditable><code style="visibility:visible">x</code></div><div id="px-captcha"></div></body></html>', False),
        # LOW-3: trailing backslash before EOF inside unquoted url()
        ("url_eof_backslash_valid_overrides_none", '<html><body><div style="--x:none"><div style="--x:url(abc\\"><div style="display:var(--x)" id="px-captcha"></div></div></div></body></html>', True),
        ("url_backslash_newline_bad_url_keeps_none", '<html><body><div style="--x:none"><div style="--x:url(abc\\\n)"><div style="display:var(--x)" id="px-captcha"></div></div></div></body></html>', False),
        # HTML5 parser parity edge cases
        ("script_contenteditable_ignored", '<html><body><script contenteditable></script><div id="px-captcha"></div></body></html>', True),
        ("head_contenteditable_ignored", '<html><head contenteditable></head><body><div id="px-captcha"></div></body></html>', True),
        ("contenteditable_padded_whitespace_inherits", '<html><body><span contenteditable=" true ">x</span><div id="px-captcha"></div></body></html>', True),
    ],
)
def test_round34_css_html_visibility_eof_contenteditable_parity(
    name: str,
    html_body: str,
    should_flag: bool,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if should_flag else "none"
    expected_vendor = "perimeterx" if should_flag else ""

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


def test_round34_xhtml_details_contenteditable_and_hidden_override(
) -> None:
    xhtml_ce = (
        b'<html xmlns="http://www.w3.org/1999/xhtml"><body>'
        b'<details style="visibility:hidden" contenteditable="true">'
        b'<summary style="visibility:visible">Edit</summary>'
        b'</details>'
        b'<div id="px-captcha"></div></body></html>'
    )
    xhtml_hidden_override = (
        b'<html xmlns="http://www.w3.org/1999/xhtml"><body>'
        b'<div hidden="hidden" style="display:block" id="px-captcha"></div>'
        b'</body></html>'
    )
    assert classify_response_block(200, {"content-type": "application/xhtml+xml"}, xhtml_ce).kind == "none"
    assert classify_response_block(200, {"content-type": "application/xhtml+xml"}, xhtml_hidden_override).kind == "hard_challenge"
    assert policy._resolve_css_vars_in_tokens(policy._tokenize_css("(a"), {}.get) == [
        ("delim", "("),
        ("ident", "a"),
        ("delim", ")"),
    ]



async def test_round34_extract_one_spot_checks() -> None:
    cases = [
        (200, "text/html", b'<html><body><div style="content-visibility:hidden" id="px-captcha"></div></body></html>', False),
        (200, "text/html", b'<html><body><div hidden style="display:block" id="px-captcha"></div></body></html>', True),
        (200, "text/html", b'<html><body><div style="display:var(--x,none" id="px-captcha"></div></body></html>', False),
        (200, "text/html", b'<html><body><details style="visibility:hidden" contenteditable><summary style="visibility:visible">Edit</summary></details><div id="px-captcha"></div></body></html>', False),
        (200, "text/html", b'<html><body><div style="--x:none"><div style="--x:url(abc\\"><div style="display:var(--x)" id="px-captcha"></div></div></div></body></html>', True),
    ]
    for status, content_type, body, should_block in cases:
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r34",
                final_url="https://example.com/r34",
                status_code=status,
                reason="OK",
                headers={"content-type": content_type},
                body=body,
                content_type=content_type,
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r34")
        finally:
            await extractor.aclose()
        if should_block:
            assert res.error is not None
            assert f"HTTP {status} from origin:" in res.error
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# Round 35 hardening regressions (display:contents, cv applicability, input[type], vendor display)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "html_body", "expected_vendor"),
    [
        # MEDIUM-1: display: contents on replaced/unusual HTML elements vs div
        (
            "iframe_display_contents_as_none",
            '<html><body><iframe src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/test" style="display:contents"></iframe></body></html>',
            "",
        ),
        (
            "iframe_display_contents_overridden_block",
            '<html><body><iframe src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/test" style="display:contents;display:block"></iframe></body></html>',
            "cloudflare",
        ),
        (
            "iframe_var_display_contents_as_none",
            '<html><body><iframe src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/test" style="--d:contents;display:var(--d)"></iframe></body></html>',
            "",
        ),
        (
            "input_display_contents_as_none",
            '<html><body><input style="display:contents"><div id="px-captcha"></div></body></html>',
            "perimeterx",
        ),
        (
            "textarea_display_contents_as_none",
            '<html><body><textarea style="display:contents"></textarea><div id="px-captcha"></div></body></html>',
            "perimeterx",
        ),
        (
            "select_display_contents_as_none",
            '<html><body><select style="display:contents"></select><div id="px-captcha"></div></body></html>',
            "perimeterx",
        ),
        (
            "div_display_contents_stays_visible",
            '<html><body><div style="display:contents" id="px-captcha"></div></body></html>',
            "perimeterx",
        ),
        # MEDIUM-2: content-visibility: hidden applicability by resolved display
        (
            "div_contents_cv_hidden_ignored",
            '<html><body><div style="display:contents;content-visibility:hidden" id="px-captcha"></div></body></html>',
            "perimeterx",
        ),
        (
            "div_until_found_display_contents_visible",
            '<html><body><div hidden="until-found" style="display:contents" id="px-captcha"></div></body></html>',
            "perimeterx",
        ),
        (
            "div_inline_cv_hidden_ignored",
            '<html><body><div style="display:inline;content-visibility:hidden" id="px-captcha"></div></body></html>',
            "perimeterx",
        ),
        (
            "div_inline_flow_cv_hidden_ignored",
            '<html><body><div style="display:inline flow;content-visibility:hidden" id="px-captcha"></div></body></html>',
            "perimeterx",
        ),
        (
            "div_inline_ruby_cv_hidden_ignored",
            '<html><body><div style="display:inline ruby;content-visibility:hidden" id="px-captcha"></div></body></html>',
            "perimeterx",
        ),
        (
            "div_inline_block_cv_hidden_hides",
            '<html><body><div style="display:inline-block;content-visibility:hidden" id="px-captcha"></div></body></html>',
            "",
        ),
        (
            "div_table_row_cv_hidden_ignored",
            '<html><body><div style="display:table-row;content-visibility:hidden" id="px-captcha"></div></body></html>',
            "perimeterx",
        ),
        (
            "div_table_cell_cv_hidden_hides",
            '<html><body><div style="display:table-cell;content-visibility:hidden" id="px-captcha"></div></body></html>',
            "",
        ),
        (
            "div_contents_then_block_cv_hidden_hides",
            '<html><body><div style="display:contents;display:block;content-visibility:hidden" id="px-captcha"></div></body></html>',
            "",
        ),
        (
            "iframe_inline_cv_hidden_hides_replaced",
            '<html><body><iframe src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/test" style="display:inline;content-visibility:hidden"></iframe></body></html>',
            "",
        ),
        # LOW-1: exact ASCII case-insensitive input[type] without whitespace stripping
        (
            "input_type_padded_hidden_is_text_control",
            '<html><body><input type=" hidden "><div id="px-captcha"></div></body></html>',
            "",
        ),
        (
            "input_type_padded_submit_is_text_control",
            '<html><body><input type="submit "><div id="px-captcha"></div></body></html>',
            "",
        ),
        (
            "input_type_upper_hidden_is_hidden",
            '<html><body><input type="HIDDEN"><div id="px-captcha"></div></body></html>',
            "perimeterx",
        ),
        (
            "input_type_upper_hidden_not_overridable",
            '<html><body><input type="HIDDEN" style="display:block"><div id="px-captcha"></div></body></html>',
            "perimeterx",
        ),
        # LOW-2: vendor display keywords & math multi-word display
        (
            "display_webkit_inline_box_overrides_none",
            '<html><body><div style="display:none;display:-webkit-inline-box" id="px-captcha"></div></body></html>',
            "perimeterx",
        ),
        (
            "display_ms_inline_flexbox_overrides_none",
            '<html><body><div style="display:none;display:-ms-inline-flexbox" id="px-captcha"></div></body></html>',
            "perimeterx",
        ),
        (
            "display_ms_inline_grid_overrides_none",
            '<html><body><div style="display:none;display:-ms-inline-grid" id="px-captcha"></div></body></html>',
            "perimeterx",
        ),
        (
            "display_block_math_overrides_none",
            '<html><body><div style="display:none;display:block math" id="px-captcha"></div></body></html>',
            "perimeterx",
        ),
        (
            "display_block_math_list_item_invalid",
            '<html><body><div style="display:none;display:block math list-item" id="px-captcha"></div></body></html>',
            "",
        ),
    ],
)
def test_round35_display_contents_cv_input_type_vendor_display_parity(
    name: str,
    html_body: str,
    expected_vendor: str,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


def test_round35_xhtml_spot_checks() -> None:
    xhtml_iframe_contents = (
        b'<html xmlns="http://www.w3.org/1999/xhtml"><body>'
        b'<iframe src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/test" style="display:contents"/>'
        b'</body></html>'
    )
    xhtml_div_cv_inline = (
        b'<html xmlns="http://www.w3.org/1999/xhtml"><body>'
        b'<div style="display:inline;content-visibility:hidden" id="px-captcha"/>'
        b'</body></html>'
    )
    assert classify_response_block(200, {"content-type": "application/xhtml+xml"}, xhtml_iframe_contents).kind == "none"
    assert classify_response_block(200, {"content-type": "application/xhtml+xml"}, xhtml_div_cv_inline).kind == "hard_challenge"



async def test_round35_extract_one_spot_checks() -> None:
    cases = [
        (200, "text/html", b'<html><body><iframe src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/test" style="display:contents"></iframe></body></html>', False),
        (200, "text/html", b'<html><body><div style="display:inline;content-visibility:hidden" id="px-captcha"></div></body></html>', True),
        (200, "text/html", b'<html><body><input type=" hidden "><div id="px-captcha"></div></body></html>', False),
        (200, "text/html", b'<html><body><div style="display:none;display:-webkit-inline-box" id="px-captcha"></div></body></html>', True),
    ]
    for status, content_type, body, should_block in cases:
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r35",
                final_url="https://example.com/r35",
                status_code=status,
                reason="OK",
                headers={"content-type": content_type},
                body=body,
                content_type=content_type,
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r35")
        finally:
            await extractor.aclose()
        if should_block:
            assert res.error is not None
            assert f"HTTP {status} from origin:" in res.error
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# Round 36 hardening regressions (_CSS_ElemState, UA display, inheritance, blockification)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "html_body", "expected_vendor"),
    [
        # MEDIUM-1: HTML UA default display per element tag
        (
            "article_span_cv_hidden_inline_still_visible",
            '<html><body><article><span style="content-visibility:hidden">Today is our monthly market update with full details on releases.</span></article><div id="px-captcha"></div></body></html>',
            "",
        ),
        (
            "span_display_revert_cv_hidden_stays_inline",
            '<html><body><span style="display:revert;content-visibility:hidden" id="px-captcha"></span></body></html>',
            "perimeterx",
        ),
        (
            "div_display_revert_cv_hidden_stays_box",
            '<html><body><div style="display:revert;content-visibility:hidden" id="px-captcha"></div></body></html>',
            "",
        ),
        (
            "tr_cv_hidden_no_cv_visible",
            '<html><body><table><tr style="content-visibility:hidden"><td><div id="px-captcha"></div></td></tr></table></body></html>',
            "perimeterx",
        ),
        (
            "td_cv_hidden_box_hides",
            '<html><body><table><tr><td style="content-visibility:hidden"><div id="px-captcha"></div></td></tr></table></body></html>',
            "",
        ),
        (
            "span_until_found_cv_hidden_inline_visible",
            '<html><body><span hidden="until-found" id="px-captcha"></span></body></html>',
            "perimeterx",
        ),
        # MEDIUM-2: computed display inheritance & flex/grid category
        (
            "iframe_inherits_contents_as_none",
            '<html><body><div style="display:contents"><iframe style="display:inherit" src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/test"></iframe></div></body></html>',
            "",
        ),
        (
            "iframe_all_inherit_contents_as_none",
            '<html><body><div style="display:contents"><iframe style="all:inherit" src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/test"></iframe></div></body></html>',
            "",
        ),
        (
            "multilevel_display_inherit_contents_as_none",
            '<html><body><div style="display:contents"><div style="display:inherit"><iframe style="display:inherit" src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/test"></iframe></div></div></body></html>',
            "",
        ),
        (
            "intermediate_div_resets_inherited_contents",
            '<html><body><div style="display:contents"><div><iframe style="display:inherit" src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/test"></iframe></div></div></body></html>',
            "cloudflare",
        ),
        (
            "display_inherit_propagates_flex_container",
            '<html><body><div style="display:flex"><div style="display:inherit"><span style="display:inline;content-visibility:hidden"><span id="px-captcha"></span></span></div></div></body></html>',
            "",
        ),
        # MEDIUM-3: computed content-visibility separate from applicability
        (
            "span_contents_cv_hidden_inherited_by_block_child",
            '<html><body><span style="display:contents;content-visibility:hidden"><span style="display:block;content-visibility:inherit"><span id="px-captcha"></span></span></span></body></html>',
            "",
        ),
        (
            "span_cv_hidden_inherited_by_div_child",
            '<html><body><span style="content-visibility:hidden"><div style="content-visibility:inherit" id="px-captcha"></div></span></body></html>',
            "",
        ),
        (
            "all_inherit_then_display_block_hides",
            '<html><body><span style="content-visibility:hidden"><span style="all:inherit;display:block"><span id="px-captcha"></span></span></span></body></html>',
            "",
        ),
        (
            "display_block_then_all_inherit_stays_inline_visible",
            '<html><body><span style="content-visibility:hidden"><span style="display:block;all:inherit"><span id="px-captcha"></span></span></span></body></html>',
            "perimeterx",
        ),
        (
            "span_contents_cv_hidden_div_without_inherit_visible",
            '<html><body><span style="display:contents;content-visibility:hidden"><div id="px-captcha"></div></span></body></html>',
            "perimeterx",
        ),
        # MEDIUM-4: blockification in flex/grid containers, contents passthrough, pos_abs, float
        (
            "flex_blockifies_inline_span_for_cv",
            '<html><body><div style="display:flex"><span style="display:inline;content-visibility:hidden"><span id="px-captcha"></span></span></div></body></html>',
            "",
        ),
        (
            "grid_blockifies_inline_span_for_cv",
            '<html><body><div style="display:grid"><span style="display:inline;content-visibility:hidden"><span id="px-captcha"></span></span></div></body></html>',
            "",
        ),
        (
            "inline_flex_blockifies_inline_span_for_cv",
            '<html><body><div style="display:inline-flex"><span style="display:inline;content-visibility:hidden"><span id="px-captcha"></span></span></div></body></html>',
            "",
        ),
        (
            "inline_grid_blockifies_inline_span_for_cv",
            '<html><body><div style="display:inline-grid"><span style="display:inline;content-visibility:hidden"><span id="px-captcha"></span></span></div></body></html>',
            "",
        ),
        (
            "webkit_box_blockifies_inline_span_for_cv",
            '<html><body><div style="display:-webkit-box"><span style="display:inline;content-visibility:hidden"><span id="px-captcha"></span></span></div></body></html>',
            "",
        ),
        (
            "flex_through_contents_blockifies_span",
            '<html><body><div style="display:flex"><div style="display:contents"><span style="content-visibility:hidden"><span id="px-captcha"></span></span></div></div></body></html>',
            "",
        ),
        (
            "flex_broken_by_box_div_stays_inline_visible",
            '<html><body><div style="display:flex"><div><span style="content-visibility:hidden"><span id="px-captcha"></span></span></div></div></body></html>',
            "perimeterx",
        ),
        (
            "flex_blockified_display_inherited_by_grandchild",
            '<html><body><div style="display:flex"><span style="display:inline"><span style="display:inherit;content-visibility:hidden"><span id="px-captcha"></span></span></span></div></body></html>',
            "",
        ),
        (
            "position_absolute_blockifies_span_for_cv",
            '<html><body><span style="position:absolute;content-visibility:hidden"><span id="px-captcha"></span></span></body></html>',
            "",
        ),
        (
            "position_fixed_blockifies_span_for_cv",
            '<html><body><span style="position:fixed;content-visibility:hidden"><span id="px-captcha"></span></span></body></html>',
            "",
        ),
        (
            "float_left_blockifies_span_for_cv",
            '<html><body><span style="float:left;content-visibility:hidden"><span id="px-captcha"></span></span></body></html>',
            "",
        ),
        (
            "position_relative_does_not_blockify_span",
            '<html><body><span style="position:relative;content-visibility:hidden"><span id="px-captcha"></span></span></body></html>',
            "perimeterx",
        ),
    ],
)
def test_round36_computed_display_inheritance_cv_blockification_parity(
    name: str,
    html_body: str,
    expected_vendor: str,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


def test_round36_xhtml_and_root_blockification() -> None:
    xhtml_flex = (
        b'<html xmlns="http://www.w3.org/1999/xhtml"><body>'
        b'<div style="display:flex"><span style="display:inline;content-visibility:hidden">'
        b'<span id="px-captcha"/></span></div></body></html>'
    )
    xhtml_inherit_contents = (
        b'<html xmlns="http://www.w3.org/1999/xhtml"><body>'
        b'<div style="display:contents"><iframe style="display:inherit" '
        b'src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/test"/></div></body></html>'
    )
    xhtml_root_cv = (
        b'<html xmlns="http://www.w3.org/1999/xhtml" style="display:inline;content-visibility:hidden">'
        b'<body><div id="px-captcha"/></body></html>'
    )
    assert classify_response_block(200, {"content-type": "application/xhtml+xml"}, xhtml_flex).kind == "none"
    assert classify_response_block(200, {"content-type": "application/xhtml+xml"}, xhtml_inherit_contents).kind == "none"
    assert classify_response_block(200, {"content-type": "application/xhtml+xml"}, xhtml_root_cv).kind == "none"



async def test_round36_extract_one_spot_checks() -> None:
    cases = [
        (200, "text/html", b'<html><body><span style="display:revert;content-visibility:hidden" id="px-captcha"></span></body></html>', True),
        (200, "text/html", b'<html><body><div style="display:contents"><iframe style="display:inherit" src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/test"></iframe></div></body></html>', False),
        (200, "text/html", b'<html><body><span style="display:contents;content-visibility:hidden"><span style="display:block;content-visibility:inherit"><span id="px-captcha"></span></span></span></body></html>', False),
        (200, "text/html", b'<html><body><div style="display:flex"><span style="display:inline;content-visibility:hidden"><span id="px-captcha"></span></span></div></body></html>', False),
    ]
    for status, content_type, body, should_block in cases:
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r36",
                final_url="https://example.com/r36",
                status_code=status,
                reason="OK",
                headers={"content-type": content_type},
                body=body,
                content_type=content_type,
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r36")
        finally:
            await extractor.aclose()
        if should_block:
            assert res.error is not None
            assert f"HTTP {status} from origin:" in res.error
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# Round 37 hardening regressions (implicit containers, UA pos, root, media, rp, script)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "html_body", "expected_vendor"),
    [
        # MEDIUM-1: implicit HTML containers (body, tbody, tr)
        (
            "html_flex_implicit_body_breaks_flex",
            '<html style="display:flex"><span style="content-visibility:hidden" id="px-captcha"></span></html>',
            "perimeterx",
        ),
        (
            "html_flex_explicit_body_breaks_flex",
            '<html style="display:flex"><body><span style="content-visibility:hidden" id="px-captcha"></span></body></html>',
            "perimeterx",
        ),
        (
            "html_flex_head_implicit_close_and_body",
            '<html style="display:flex"><head><title>T</title><span style="content-visibility:hidden" id="px-captcha"></span></html>',
            "perimeterx",
        ),
        (
            "table_flex_implicit_tbody_breaks_flex",
            '<html><body><table style="display:flex"><tr style="content-visibility:hidden"><td><div id="px-captcha"></div></td></tr></table></body></html>',
            "perimeterx",
        ),
        (
            "table_flex_explicit_contents_tbody_blockifies_tr",
            '<html><body><table style="display:flex"><tbody style="display:contents"><tr style="content-visibility:hidden"><td><div id="px-captcha"></div></td></tr></tbody></table></body></html>',
            "",
        ),
        # MEDIUM-2: UA default position for dialog (absolute) and [popover] (fixed)
        (
            "dialog_open_ua_pos_abs_blockifies_for_cv",
            '<html><body><dialog open style="display:inline;content-visibility:hidden"><span id="px-captcha"></span></dialog></body></html>',
            "",
        ),
        (
            "dialog_open_pos_revert_blockifies_for_cv",
            '<html><body><dialog open style="display:inline;position:revert;content-visibility:hidden"><span id="px-captcha"></span></dialog></body></html>',
            "",
        ),
        (
            "dialog_open_pos_static_stays_inline_visible",
            '<html><body><dialog open style="display:inline;position:static;content-visibility:hidden"><span id="px-captcha"></span></dialog></body></html>',
            "perimeterx",
        ),
        (
            "popover_ua_pos_fixed_blockifies_for_cv",
            '<html><body><div popover style="display:inline;content-visibility:hidden"><span id="px-captcha"></span></div></body></html>',
            "",
        ),
        (
            "popover_pos_static_stays_inline_visible",
            '<html><body><div popover style="display:inline;position:static;content-visibility:hidden"><span id="px-captcha"></span></div></body></html>',
            "perimeterx",
        ),
        (
            "dialog_open_child_inherits_pos_abs_for_cv",
            '<html><body><dialog open style="display:block"><span style="position:inherit;content-visibility:hidden"><span id="px-captcha"></span></span></dialog></body></html>',
            "",
        ),
        # MEDIUM-4: fallback children of video/audio/canvas (and noembed/noframes)
        (
            "video_fallback_widget_ignored",
            '<html><body><video controls><span class="px-captcha">Old</span></video></body></html>',
            "",
        ),
        (
            "canvas_fallback_widget_ignored",
            '<html><body><canvas><span class="px-captcha">Old</span></canvas></body></html>',
            "",
        ),
        (
            "audio_fallback_widget_ignored",
            '<html><body><audio><span class="px-captcha">Old</span></audio></body></html>',
            "",
        ),
        (
            "noembed_widget_ignored",
            '<html><body><noembed><div id="px-captcha"></div></noembed></body></html>',
            "",
        ),
        (
            "noframes_widget_ignored",
            '<html><body><noframes><div id="px-captcha"></div></noframes></body></html>',
            "",
        ),
        # LOW-1: CSS 2.1 §9.7 position: absolute/fixed forces computed float to none
        (
            "pos_abs_clears_float_for_child_inherit",
            '<html><body><div style="position:absolute;float:left"><span style="float:inherit;content-visibility:hidden"><span id="px-captcha"></span></span></div></body></html>',
            "perimeterx",
        ),
        (
            "pos_fixed_clears_float_for_child_inherit",
            '<html><body><div style="position:fixed;float:left"><span style="float:inherit;content-visibility:hidden"><span id="px-captcha"></span></span></div></body></html>',
            "perimeterx",
        ),
        (
            "pos_rel_preserves_float_for_child_inherit",
            '<html><body><div style="position:relative;float:left"><span style="float:inherit;content-visibility:hidden"><span id="px-captcha"></span></span></div></body></html>',
            "",
        ),
        # LOW-2: <rp> UA default display: none (overridable by inline style)
        (
            "rp_default_display_none_hides_framing",
            '<html><body><ruby>漢<rp>Verify you are human</rp><rt>Kan</rt></ruby><div class="g-recaptcha"></div></body></html>',
            "",
        ),
        (
            "rp_inline_display_inline_restores_framing",
            '<html><body><ruby>漢<rp style="display:inline">Verify you are human</rp><rt>Kan</rt></ruby><div class="g-recaptcha"></div></body></html>',
            "recaptcha",
        ),
        # LOW-3: script type/language whitespace rules per HTML Living Standard §4.12.1.1
        (
            "script_type_space_ignored",
            '<html><body><script type=" ">window._cf_chl_opt = {};</script></body></html>',
            "",
        ),
        (
            "script_language_padded_js_ignored",
            '<html><body><script language=" JavaScript ">window._cf_chl_opt = {};</script></body></html>',
            "",
        ),
        (
            "script_language_space_ignored",
            '<html><body><script language=" ">window._cf_chl_opt = {};</script></body></html>',
            "",
        ),
        (
            "script_type_padded_js_active",
            '<html><body><script type=" text/javascript ">window._cf_chl_opt = {};</script></body></html>',
            "cloudflare",
        ),
        (
            "script_type_padded_module_active",
            '<html><body><script type=" module ">window._cf_chl_opt = {};</script></body></html>',
            "cloudflare",
        ),
        (
            "script_type_empty_active",
            '<html><body><script type="">window._cf_chl_opt = {};</script></body></html>',
            "cloudflare",
        ),
        (
            "script_language_empty_active",
            '<html><body><script language="">window._cf_chl_opt = {};</script></body></html>',
            "cloudflare",
        ),
    ],
)
def test_round37_implicit_containers_ua_pos_root_media_rp_script_parity(
    name: str,
    html_body: str,
    expected_vendor: str,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


async def test_round37_xhtml_root_media_tail_and_extract_one(
) -> None:
    # MEDIUM-3: non-<html> XHTML root elements are blockified via is_root=True.
    xhtml_div_root = (
        b'<div xmlns="http://www.w3.org/1999/xhtml" style="display:contents;content-visibility:hidden">'
        b'<span id="px-captcha"/></div>'
    )
    xhtml_span_root = (
        b'<span xmlns="http://www.w3.org/1999/xhtml" style="content-visibility:hidden">'
        b'<span id="px-captcha"/></span>'
    )
    # MEDIUM-4: video fallback ignored while tail text after </video> is preserved.
    xhtml_video_tail = (
        '<html xmlns="http://www.w3.org/1999/xhtml"><body>'
        '<video controls="controls"><span class="px-captcha">FallbackOld</span></video>'
        'AfterVideoTail'
        '</body></html>'
    )
    assert classify_response_block(200, {"content-type": "application/xhtml+xml"}, xhtml_div_root).kind == "none"
    assert classify_response_block(200, {"content-type": "application/xhtml+xml"}, xhtml_span_root).kind == "none"
    p_me_v = policy._parse_interstitial_html(xhtml_video_tail, is_xhtml=True)
    assert p_me_v is not None
    assert "px-captcha" not in p_me_v.element_classes
    assert "FallbackOld" not in "".join(p_me_v.visible_parts)
    assert "AfterVideoTail" in "".join(p_me_v.visible_parts)

    # Extract-one spot checks.
    cases = [
        (200, "application/xhtml+xml", xhtml_div_root, False),
        (200, "text/html", b'<html style="display:flex"><span style="content-visibility:hidden" id="px-captcha"></span></html>', True),
        (200, "text/html", b'<html><body><dialog open style="display:inline;content-visibility:hidden"><span id="px-captcha"></span></dialog></body></html>', False),
        (200, "text/html", b'<html><body><script type=" ">window._cf_chl_opt = {};</script></body></html>', False),
        (200, "text/html", b'<html><body><ruby>X<rp style="display:inline">Verify you are human</rp></ruby><div class="g-recaptcha"></div></body></html>', True),
    ]
    for status, content_type, body, should_block in cases:
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r37",
                final_url="https://example.com/r37",
                status_code=status,
                reason="OK",
                headers={"content-type": content_type},
                body=body,
                content_type=content_type,
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r37")
        finally:
            await extractor.aclose()
        if should_block:
            assert res.error is not None
            assert f"HTTP {status} from origin:" in res.error
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# Round 38 hardening regressions (head/colgroup implicit transitions, rawtext, no undo)
# ---------------------------------------------------------------------------


_R38_PROSE = " ".join(["Long visible article body explaining distributed systems."] * 8)


@pytest.mark.parametrize(
    ("name", "html_body", "expected_vendor"),
    [
        # MEDIUM-1: hidden <head> / implicit <head> -> <body> transitions
        (
            "head_hidden_omitted_html_article_visible",
            f'<head hidden><title>T</title><article>{_R38_PROSE}</article><div id="px-captcha"></div>',
            "",
        ),
        (
            "head_hidden_with_html_omitted_close_article_visible",
            f'<html><head hidden><title>T</title><article>{_R38_PROSE}</article><div id="px-captcha"></div></html>',
            "",
        ),
        (
            "head_hidden_explicit_close_article_visible",
            f'<html><head hidden><title>T</title></head><article>{_R38_PROSE}</article><div id="px-captcha"></div></html>',
            "",
        ),
        (
            "head_hidden_plain_body_text_triggers_framing",
            '<head hidden><title>T</title>Verify you are human<div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "head_hidden_leading_ws_plain_text",
            '<head hidden><title>T</title>  \nVerify you are human<div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "head_vis_hidden_plain_text_visible",
            '<head style="visibility:hidden">Verify you are human<div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "head_custom_prop_does_not_leak_to_article",
            '<head style="--x:none"><article style="display:var(--x)">Verify you are human</article><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "html_hidden_head_article_stays_hidden",
            '<html hidden><head><title>T</title><article><div id="px-captcha"></div></article></html>',
            "",
        ),
        (
            "html_hidden_head_plain_text_stays_hidden",
            '<html hidden><head>Verify you are human<div class="g-recaptcha"></div></html>',
            "",
        ),
        (
            "dup_head_hidden_article_visible",
            f'<html><head hidden><head><article>{_R38_PROSE}</article><div id="px-captcha"></div></html>',
            "",
        ),
        (
            "dup_head_hidden_captcha_visible",
            '<html><head hidden><head><div id="px-captcha"></div></html>',
            "perimeterx",
        ),
        (
            "head_hidden_template_then_article_visible",
            f'<html><head hidden><template><div id="x"></div></template><article>{_R38_PROSE}</article><div id="px-captcha"></div></html>',
            "",
        ),
        (
            "head_hidden_noscript_then_article_visible",
            f'<html><head hidden><noscript><p>js</p></noscript><article>{_R38_PROSE}</article><div id="px-captcha"></div></html>',
            "",
        ),
        (
            "head_hidden_script_then_plain_text",
            '<head hidden><script>window._cf_chl_opt = {};</script>Verify you are human<div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "div_hidden_ignores_in_body_head",
            '<html><body><div hidden><head><div id="px-captcha"></div></head></div></body></html>',
            "",
        ),
        # MEDIUM-2: unclosed colgroup/col/caption/table implicit transitions
        (
            "table_colgroup_hidden_col_td_input",
            '<table><colgroup hidden><col><td><input></td></table><div id="px-captcha"></div>',
            "",
        ),
        (
            "table_colgroup_hidden_col_tr_td_input",
            '<table><colgroup hidden><col><tr><td><input></td></tr></table><div id="px-captcha"></div>',
            "",
        ),
        (
            "table_colgroup_hidden_explicit_close_td_input",
            '<table><colgroup hidden><col></colgroup><td><input></td></table><div id="px-captcha"></div>',
            "",
        ),
        (
            "table_colgroup_hidden_div_input",
            '<table><colgroup hidden><div><input></div></table><div id="px-captcha"></div>',
            "",
        ),
        (
            "table_colgroup_hidden_text_visible",
            '<table><colgroup hidden>Verify you are human</table><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "table_colgroup_hidden_template_col_td_input",
            '<table><colgroup hidden><template><col></template><td><input></td></table><div id="px-captcha"></div>',
            "",
        ),
        (
            "table_caption_hidden_td_input",
            '<table><caption hidden>Cap<td><input></td></table><div id="px-captcha"></div>',
            "",
        ),
        (
            "table_tr_hidden_td_caption_input",
            '<table><tr hidden><td>x<caption><input></caption></table><div id="px-captcha"></div>',
            "",
        ),
        (
            "table_tbody_hidden_tr_td_caption_input",
            '<table><tbody hidden><tr><td>x<caption><input></caption></table><div id="px-captcha"></div>',
            "",
        ),
        (
            "table_tr_hidden_td_colgroup_col_td_input",
            '<table><tr hidden><td>x<colgroup><col><td><input></td></table><div id="px-captcha"></div>',
            "",
        ),
        (
            "table_tr_hidden_td_col_td_input",
            '<table><tr hidden><td>x<col><td><input></td></table><div id="px-captcha"></div>',
            "",
        ),
        (
            "table_col_colgroup_hidden_col_td_input",
            '<table><col><colgroup hidden><col><td><input></td></table><div id="px-captcha"></div>',
            "",
        ),
        (
            "table_tbody_hidden_second_td_stays_hidden",
            '<table><tbody hidden><tr><td>x<td><input></td></table><div id="px-captcha"></div>',
            "perimeterx",
        ),
        # HTML5 tree-building edge cases: basefont/bgsound void, after-head duplicate head, rawtext hidden, table context clear
        (
            "head_hidden_bgsound_then_article_visible",
            f'<html><head hidden><bgsound src="x"><article>{_R38_PROSE}</article><div id="px-captcha"></div></html>',
            "",
        ),
        (
            "head_hidden_basefont_then_article_visible",
            f'<html><head hidden><basefont size="3"><article>{_R38_PROSE}</article><div id="px-captcha"></div></html>',
            "",
        ),
        (
            "after_head_second_head_hidden_ignored",
            f'<html><head><title>T</title></head><head hidden><title>T2</title><article>{_R38_PROSE}</article><div id="px-captcha"></div></html>',
            "",
        ),
        (
            "after_head_second_head_hidden_captcha_visible",
            '<html><head><title>T</title></head><head hidden><title>T2</title><div id="px-captcha"></div></html>',
            "perimeterx",
        ),
        (
            "hidden_title_protects_body_tag_inside",
            '<html><head><title hidden>T<body hidden>x</title></head><body><div id="px-captcha"></div></body></html>',
            "perimeterx",
        ),
        (
            "hidden_iframe_protects_inner_p_tag",
            '<html><body><p>outer <iframe hidden><p>x</iframe></p><div id="px-captcha"></div></body></html>',
            "perimeterx",
        ),
        (
            "table_colgroup_malformed_hidden_div_cleared_by_tr",
            '<table><colgroup><div hidden><span><tr><td><input></td></tr></table><div id="px-captcha"></div>',
            "",
        ),
    ],
)
def test_round38_head_colgroup_table_transitions_parity(
    name: str,
    html_body: str,
    expected_vendor: str,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


async def test_round38_rawtext_protection_ws_split_and_extract_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rawtext_doc = '<p style="visibility:hidden">outer <iframe style="visibility:visible"><p>fallback</iframe> after</p>'
    p_me_rt = policy._parse_interstitial_html(rawtext_doc)
    assert p_me_rt is not None
    vis = "".join(p_me_rt.visible_parts)
    assert "outer" not in vis
    assert "fallback" not in vis
    assert "after" not in vis

    ws_head_doc = "<head>  \nPlain body"
    p_me_ws = policy._parse_interstitial_html(ws_head_doc)
    assert p_me_ws is not None
    assert "Plain body" in "".join(p_me_ws.visible_parts)

    assert (
        classify_response_block(
            200,
            {"content-type": "text/html"},
            b'<html><head hidden><div id="px-captcha"></div></html>',
        ).kind
        == "hard_challenge"
    )
    # Verify monkeypatch context keeps DEFAULT_CONFIG_PATH isolated.
    isolated_path = tls_config.DEFAULT_CONFIG_PATH
    assert isolated_path != Path("~/.config/hermes-tls-extract/config.yaml")
    assert isolated_path != Path("~/.config/hermes-tls-extract/config.yaml").expanduser()
    with monkeypatch.context() as mp:
        assert tls_config.DEFAULT_CONFIG_PATH == isolated_path

        mp.setitem(sys.modules, "markupever", None)
        assert (
            classify_response_block(
                200,
                {"content-type": "text/html"},
                b'<html><head hidden><div id="px-captcha"></div></html>',
            ).kind
            == "none"
        )
    assert tls_config.DEFAULT_CONFIG_PATH == isolated_path


    cases = [
        (200, "text/html", b'<head hidden><title>T</title>Verify you are human<div class="g-recaptcha"></div>', True),
        (200, "text/html", b'<table><colgroup hidden><col><td><input></td></table><div id="px-captcha"></div>', False),
        (200, "text/html", b'<table><tbody hidden><tr><td>x<td><input></td></table><div id="px-captcha"></div>', True),
        (200, "text/html", b'<html hidden><head><title>T</title><div id="px-captcha"></div></html>', False),
    ]
    for status, content_type, body, should_block in cases:
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r38",
                final_url="https://example.com/r38",
                status_code=status,
                reason="OK",
                headers={"content-type": content_type},
                body=body,
                content_type=content_type,
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r38")
        finally:
            await extractor.aclose()
        if should_block:
            assert res.error is not None
            assert f"HTTP {status} from origin:" in res.error
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# Round 39 hardening regressions (after head/body, table foster parenting)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "html_body", "expected_vendor"),
    [
        # MEDIUM-1: after head (</head> + head tags) & after body (</body>/</html>/</frameset>)
        (
            "after_head_hidden_title_ignored",
            '<head hidden></head><title>Verify you are human</title><div class="g-recaptcha"></div>',
            "",
        ),
        (
            "after_head_hidden_script_ignored",
            '<head hidden></head><script>window._cf_chl_opt = {};</script><p>Hi</p>',
            "",
        ),
        (
            "after_head_vis_hidden_title_ignored",
            '<head style="visibility:hidden"></head><title>Verify you are human</title><div class="g-recaptcha"></div>',
            "",
        ),
        (
            "after_head_custom_prop_title_ignored",
            '<head style="--x:none"></head><title style="display:var(--x)">Verify you are human</title><div class="g-recaptcha"></div>',
            "",
        ),
        (
            "after_head_hidden_ws_title_ignored",
            '<head hidden></head>   <title>Verify you are human</title><div class="g-recaptcha"></div>',
            "",
        ),
        (
            "after_head_hidden_dup_head_title_ignored",
            '<head hidden></head><head><title>Verify you are human</title></head><div class="g-recaptcha"></div>',
            "",
        ),
        (
            "after_head_hidden_meta_then_div_visible",
            '<head hidden></head><meta charset="utf-8"><div id="px-captcha"></div>',
            "perimeterx",
        ),
        (
            "after_head_hidden_body_title_visible",
            '<head hidden></head><body><title>Verify you are human</title><div class="g-recaptcha"></div></body>',
            "recaptcha",
        ),
        (
            "after_head_hidden_div_then_title_visible",
            '<head hidden></head><div>A</div><title>Verify you are human</title><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "after_head_hidden_plain_then_title_visible",
            '<head hidden></head>Plain<title>Verify you are human</title><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "after_body_hidden_div_stays_hidden",
            '<html><body hidden></body><div id="px-captcha"></div></html>',
            "",
        ),
        (
            "after_html_hidden_body_div_stays_hidden",
            '<html><body hidden></body></html><div id="px-captcha"></div>',
            "",
        ),
        (
            "after_body_vis_hidden_div_stays_hidden",
            '<html><body style="visibility:hidden"></body><div id="px-captcha"></div></html>',
            "",
        ),
        (
            "after_body_custom_prop_div_inherits",
            '<html><body style="--x:none"></body><div style="display:var(--x)" id="px-captcha"></div></html>',
            "",
        ),
        (
            "after_body_display_none_div_stays_hidden",
            '<html><body style="display:none"></body><div id="px-captcha"></div></html>',
            "",
        ),
        (
            "after_body_dup_body_ignored",
            '<html><body hidden></body><body><div id="px-captcha"></div></body></html>',
            "",
        ),
        (
            "end_body_inside_div_hidden_keeps_hidden",
            '<html><body><div hidden>a</body><span id="px-captcha"></span></div></body></html>',
            "",
        ),
        (
            "end_body_inside_p_hidden_new_p_visible",
            '<html><body><p hidden>a</body><p>Verify you are human</p><div class="g-recaptcha"></div></body></html>',
            "recaptcha",
        ),
        (
            "after_frameset_hidden_div_stays_hidden",
            '<html><frameset hidden></frameset><div id="px-captcha"></div></html>',
            "",
        ),
        # MEDIUM-2: HTML5 table foster parenting & nested table
        (
            "table_hidden_colgroup_col_input_fostered",
            '<table hidden><colgroup><col><input></table><div id="px-captcha"></div>',
            "",
        ),
        (
            "table_hidden_colgroup_text_fostered",
            '<table hidden><colgroup>Verify you are human</table><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "table_hidden_direct_input_fostered",
            '<table hidden><input></table><div id="px-captcha"></div>',
            "",
        ),
        (
            "table_hidden_input_type_hidden_stays_native",
            '<table hidden><input type="hidden"></table><div id="px-captcha"></div>',
            "perimeterx",
        ),
        (
            "table_hidden_tr_input_fostered",
            '<table hidden><tbody><tr><input></tr></tbody></table><div id="px-captcha"></div>',
            "",
        ),
        (
            "table_hidden_tbody_text_fostered",
            '<table hidden><tbody>Verify you are human</tbody></table><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "table_hidden_td_input_stays_hidden",
            '<table hidden><tr><td><input></td></tr></table><div id="px-captcha"></div>',
            "perimeterx",
        ),
        (
            "table_hidden_caption_input_stays_hidden",
            '<table hidden><caption><input></caption></table><div id="px-captcha"></div>',
            "perimeterx",
        ),
        (
            "table_hidden_foster_div_input_then_tr_hidden",
            '<table hidden><div><span>Hello</span><input></div><tr><td><div id="px-captcha"></div></td></tr></table>',
            "",
        ),
        (
            "table_hidden_foster_div_hidden_then_input",
            '<table hidden><div hidden><span>Hidden</span></div><input></table><div id="px-captcha"></div>',
            "",
        ),
        (
            "table_hidden_foster_unclosed_div_cleared_by_tr",
            '<table hidden><div><span>Hi<tr><td><div id="px-captcha"></div></td></tr></table>',
            "",
        ),
        (
            "div_hidden_table_foster_stays_hidden",
            '<div hidden><table><div id="px-captcha"></div></table></div>',
            "",
        ),
        (
            "table_hidden_cell_nested_table_foster_stays_hidden",
            '<table hidden><tr><td><table><div id="px-captcha"></div></table></td></tr></table>',
            "",
        ),
        (
            "table_vis_hidden_foster_div_visible",
            '<table style="visibility:hidden"><div id="px-captcha"></div></table>',
            "perimeterx",
        ),
        (
            "table_custom_prop_foster_div_visible",
            '<table style="--x:none"><div style="display:var(--x)" id="px-captcha"></div></table>',
            "perimeterx",
        ),
        (
            "table_hidden_form_input_fostered",
            '<table hidden><form><input></form></table><div id="px-captcha"></div>',
            "",
        ),
        (
            "table_form_challenge_action_recorded",
            '<table><form action="/cdn-cgi/challenge-platform/x"><input></form></table>',
            "cloudflare",
        ),
        (
            "table_hidden_details_summary_input_fostered",
            '<table hidden><details><summary>Sum<input></summary>HiddenBody</details></table><div id="px-captcha"></div>',
            "",
        ),
        (
            "table_hidden_textarea_fostered",
            '<table hidden><textarea>inside</textarea></table><div id="px-captcha"></div>',
            "",
        ),
        (
            "table_hidden_iframe_fostered",
            '<table hidden><iframe src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/x"></iframe></table>',
            "cloudflare",
        ),
        (
            "table_hidden_nested_table_closes_outer",
            '<table hidden><table><tr><td><div id="px-captcha"></div></td></tr></table></table>',
            "perimeterx",
        ),
        (
            "table_hidden_leading_ws_text_fostered",
            '<table hidden>   Verify you are human</table><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        # HTML5 edge cases: leading text before any tag + visible/in-body frameset
        (
            "leading_plain_text_before_head_hidden_keeps_title_visible",
            'Plain<head hidden><title>Verify you are human</title></head><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "visible_frameset_after_head_ignores_trailing_div",
            '<html><head><title>T</title></head><frameset><frame></frameset><div id="px-captcha"></div></html>',
            "",
        ),
        (
            "frameset_after_body_ignored_keeps_inner_captcha_visible",
            '<html><body><p>A</p><frameset><div id="px-captcha"></div></frameset></body></html>',
            "perimeterx",
        ),
    ],
)
def test_round39_after_head_after_body_and_foster_parenting_parity(
    name: str,
    html_body: str,
    expected_vendor: str,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"

    blk_me = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk_me.kind == expected_kind, f"markupever {name}: {blk_me}"
    assert blk_me.vendor == expected_vendor, f"markupever {name}: {blk_me}"


async def test_round39_article_foster_details_form_and_extract_one(
) -> None:
    article_doc = "<article><table hidden><div>Article news</div></table></article>"
    p_me_a = policy._parse_interstitial_html(article_doc)
    assert p_me_a is not None
    assert "Article news" in " ".join(seg for seg, _ in p_me_a.article_segments)

    details_doc = "<table hidden><details><summary>Sum<input></summary>HiddenBody</details></table>"
    p_me_d = policy._parse_interstitial_html(details_doc)
    assert p_me_d is not None
    assert p_me_d.has_user_form
    vis_d = "".join(p_me_d.visible_parts)
    assert "Sum" in vis_d
    assert "HiddenBody" not in vis_d

    form_doc = '<table><form action="/cdn-cgi/challenge-platform/x"><input></form></table>'
    p_me_f = policy._parse_interstitial_html(form_doc)
    assert p_me_f is not None
    assert p_me_f.form_actions == ["/cdn-cgi/challenge-platform/x"]
    assert p_me_f.has_user_form

    cases = [
        (200, "text/html", b'<head hidden></head><title>Verify you are human</title><div class="g-recaptcha"></div>', False),
        (200, "text/html", b'<html><body hidden></body><div id="px-captcha"></div></html>', False),
        (200, "text/html", b'<table hidden><colgroup>Verify you are human</table><div class="g-recaptcha"></div>', True),
        (200, "text/html", b'<table hidden><colgroup><col><input></table><div id="px-captcha"></div>', False),
    ]
    for status, content_type, body, should_block in cases:
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r39",
                final_url="https://example.com/r39",
                status_code=status,
                reason="OK",
                headers={"content-type": content_type},
                body=body,
                content_type=content_type,
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r39")
        finally:
            await extractor.aclose()
        if should_block:
            assert res.error is not None, f"{body!r}"
            assert f"HTTP {status} from origin:" in res.error
            assert stub.calls == 1
        else:
            assert res.error is None, f"{body!r} -> {res.error}"
            assert res.metadata.block_kind == "none"


# ---------------------------------------------------------------------------
# 40. Round 40: single canonical markupever parser & repro regressions
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "html_body", "expected_vendor"),
    [
        (
            "dup_body_hidden_after_empty_body",
            '<body></body><body hidden><div id="px-captcha"></div>',
            "",
        ),
        (
            "dup_body_hidden_merges_retroactively",
            '<body><div id="px-captcha"></div></body><body hidden>',
            "",
        ),
        (
            "after_head_hidden_noscript_title_visible",
            '<head hidden></head><noscript></noscript><title>Verify you are human</title><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "after_head_hidden_meta_noscript_title_visible",
            '<head hidden></head><meta charset="utf-8"><noscript></noscript><title>Verify you are human</title><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "after_head_hidden_stray_end_body_script_visible",
            '<head hidden></head></body><script>window._cf_chl_opt = {};</script>',
            "cloudflare",
        ),
        (
            "p_frameset_replaces_implicit_body",
            '<p><frameset><frame></frameset><div id="px-captcha"></div>',
            "",
        ),
        (
            "pre_table_form_ignored_as_code",
            '<pre><table><form action="/cdn-cgi/challenge-platform/x"></form></table></pre>',
            "",
        ),
        (
            "nested_form_in_table_ignored",
            '<form><table><form action="/cdn-cgi/challenge-platform/x"></form></table></form>',
            "",
        ),
        (
            "table_hidden_stray_end_tbody_fosters_input",
            '<table hidden><tr><td>Text</tbody><input></table><div id="px-captcha"></div>',
            "",
        ),
    ],
)
async def test_round40_regressions_classify_and_extract_one(
    name: str,
    html_body: str,
    expected_vendor: str,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"
    blk = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk.kind == expected_kind, f"{name}: {blk}"
    assert blk.vendor == expected_vendor, f"{name}: {blk}"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/r40",
            final_url="https://example.com/r40",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/r40")
    finally:
        await extractor.aclose()
    if expected_kind == "hard_challenge":
        assert res.error is not None, name
        assert "HTTP 200 from origin:" in res.error, name
        assert "use browser tool" in res.error, name
        assert stub.calls == 1, name
    else:
        assert res.error is None, f"{name}: {res.error}"
        assert res.metadata.block_kind == "none", name



@pytest.mark.parametrize(
    "malformed_xml",
    [
        b'<html xmlns="http://www.w3.org/1999/xhtml"><body><div id="unclosed"><span>',
        b'<<<not-xml>>>&bogus;</div></html>',
        b'<root attr="unterminated',
        b'\x00\xff<broken></mismatch>',
    ],
)
def test_round40_markupever_malformed_xhtml_safe(malformed_xml: bytes) -> None:
    blk = classify_response_block(200, {"content-type": "application/xhtml+xml"}, malformed_xml)
    assert blk.kind == "none"
    parsed = policy._parse_interstitial_html(
        malformed_xml.decode("utf-8", errors="replace"), is_xhtml=True
    )
    assert parsed is not None


def test_round40_missing_markupever_fails_open(monkeypatch: pytest.MonkeyPatch) -> None:
    isolated_path = tls_config.DEFAULT_CONFIG_PATH
    assert isolated_path != Path("~/.config/hermes-tls-extract/config.yaml")
    assert isolated_path != Path("~/.config/hermes-tls-extract/config.yaml").expanduser()

    with monkeypatch.context() as mp:
        assert tls_config.DEFAULT_CONFIG_PATH == isolated_path

        mp.setitem(sys.modules, "markupever", None)
        assert policy._parse_interstitial_html('<html><body><div id="px-captcha"></div></body></html>') is None
        assert policy._extract_preview_meta_charsets(b'<meta charset="utf-8">') == []
        assert (
            classify_response_block(
                200,
                {"content-type": "text/html"},
                b'<div id="px-captcha"></div>',
            ).kind
            == "none"
        )
        blk_403 = classify_response_block(
            403,
            {"cf-mitigated": "challenge", "content-type": "text/html"},
            b"<html><title>Just a moment...</title></html>",
        )
        assert blk_403.kind == "hard_challenge"
        assert blk_403.vendor == "cloudflare"

    assert tls_config.DEFAULT_CONFIG_PATH == isolated_path


def test_round40_policy_lazy_imports_markupever_in_subprocess() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    proc = subprocess.run(
        [
            sys.executable,
            "-P",
            "-c",
            "import sys, tls_extract.policy; assert 'markupever' not in sys.modules",
        ],
        cwd=repo_root,
        check=True,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0


# ---------------------------------------------------------------------------
# 41. Round 41: exact CF title match, real-content guard, huge charref safety
# ---------------------------------------------------------------------------


async def test_round41_cf_title_exact_match_and_real_content_guard() -> None:
    cf_headers = {"content-type": "text/html", "server": "cloudflare"}
    substring_body = (
        b"<html><head><title>How to fix the Just a moment... screen</title></head>"
        b"<main>Check your browser settings and update your browser before trying again.</main></html>"
    )
    exact_with_prose = (
        b"<html><head><title>Just a moment...</title></head>"
        b"<main>Check your browser settings and update your browser before trying again.</main></html>"
    )
    genuine_challenge = (
        b"<html><head><title>Just a moment...</title></head>"
        b"<body>Enable JavaScript and cookies to continue</body></html>"
    )
    genuine_ellipsis = (
        "<html><head><title>Just a moment\u2026</title></head>"
        "<body>Enable JavaScript and cookies to continue</body></html>"
    ).encode()

    assert classify_response_block(200, cf_headers, substring_body).kind == "none"
    assert classify_response_block(200, cf_headers, exact_with_prose).kind == "none"
    blk_cf = classify_response_block(200, cf_headers, genuine_challenge)
    assert blk_cf.kind == "hard_challenge"
    assert blk_cf.vendor == "cloudflare"
    blk_ell = classify_response_block(200, cf_headers, genuine_ellipsis)
    assert blk_ell.kind == "hard_challenge"
    assert blk_ell.vendor == "cloudflare"

    for body in (substring_body, exact_with_prose):
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r41-cf",
                final_url="https://example.com/r41-cf",
                status_code=200,
                reason="OK",
                headers=cf_headers,
                body=body,
                content_type="text/html",
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r41-cf")
        finally:
            await extractor.aclose()
        assert res.error is None
        assert res.metadata.block_kind == "none"
        assert "Check your browser settings" in (res.content or "")


def test_round41_huge_numeric_charref_prefilter_safe() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    script = r"""
import asyncio
import html
import sys

from tls_extract import policy
from tls_extract.models import ExtractConfig, FetchResponse
from tls_extract.pipeline import TlsExtractor
from tls_extract.policy import classify_response_block


class _StubTransport:
    def __init__(self, response: FetchResponse) -> None:
        self._response = response
        self.calls = 0

    async def fetch(self, url: str, **_kwargs: object) -> FetchResponse:
        self.calls += 1
        return self._response

    async def aclose(self) -> None:
        return None


async def _main() -> None:
    zeros = b"0" * 4300
    huge_benign = b"<p>Copyright &#" + zeros + b"169;</p>"
    huge_challenge = b"<p>Copyright &#" + zeros + b'169;</p><div id="&#112;x-&#99;aptcha"></div>'

    raw_challenge = huge_challenge.decode("utf-8")
    assert not policy._has_http_200_candidate(raw_challenge.lower())
    assert "\\u" not in raw_challenge.lower()
    try:
        html.unescape(raw_challenge)
    except ValueError:
        pass
    else:
        raise AssertionError("expected html.unescape() to raise ValueError under PYTHONINTMAXSTRDIGITS=4300")

    assert classify_response_block(200, {"content-type": "text/html"}, huge_benign).kind == "none"
    blk_ch = classify_response_block(200, {"content-type": "text/html"}, huge_challenge)
    assert blk_ch.kind == "hard_challenge"
    assert blk_ch.vendor == "perimeterx"

    stub_ok = _StubTransport(
        FetchResponse(
            requested_url="https://example.com/r41-charref",
            final_url="https://example.com/r41-charref",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=huge_benign,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    ext_ok = TlsExtractor(config=ExtractConfig(max_retries=0), transport=stub_ok)  # type: ignore[arg-type]
    try:
        res_ok = await ext_ok.extract_one("https://example.com/r41-charref")
    finally:
        await ext_ok.aclose()
    assert res_ok.error is None
    assert res_ok.metadata.block_kind == "none"
    assert "Copyright \u00a9" in (res_ok.content or "")

    stub_ch = _StubTransport(
        FetchResponse(
            requested_url="https://example.com/r41-charref-ch",
            final_url="https://example.com/r41-charref-ch",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=huge_challenge,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    ext_ch = TlsExtractor(config=ExtractConfig(max_retries=0), transport=stub_ch)  # type: ignore[arg-type]
    try:
        res_ch = await ext_ch.extract_one("https://example.com/r41-charref-ch")
    finally:
        await ext_ch.aclose()
    assert res_ch.error is not None
    assert "HTTP 200 from origin:" in res_ch.error
    assert res_ch.metadata.block_kind == "hard_challenge"
    assert res_ch.metadata.block_vendor == "perimeterx"
    assert stub_ch.calls == 1


assert sys.get_int_max_str_digits() == 4300
asyncio.run(_main())
"""
    env = {**os.environ, "PYTHONINTMAXSTRDIGITS": "4300"}
    proc = subprocess.run(
        [sys.executable, "-P", "-c", script],
        cwd=repo_root,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0


# ---------------------------------------------------------------------------
# 42. Round 42: documentation heading/link anchors & title "Just a moment"
# ---------------------------------------------------------------------------


async def test_round42_doc_heading_link_anchors_and_title_just_a_moment() -> None:
    repro_html = (
        b"<title>How to fix the Just a moment... screen</title>"
        b"<main>Check your browser settings and update your browser before trying again. "
        b'<a href="#g-recaptcha">See instructions</a>'
        b'<h2><span id="g-recaptcha">Google reCAPTCHA</span></h2></main>'
    )
    blk = classify_response_block(200, {"content-type": "text/html"}, repro_html)
    assert blk.kind == "none", blk

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/r42-doc",
            final_url="https://example.com/r42-doc",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=repro_html,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/r42-doc")
    finally:
        await extractor.aclose()
    assert res.error is None
    assert res.metadata.block_kind == "none"
    content = res.content or ""
    assert "Check your browser settings" in content
    assert "Google reCAPTCHA" in content

    non_widget_cases = [
        b'<title>Verify you are human</title><h2><span id="g-recaptcha">Google reCAPTCHA</span></h2>',
        b'<title>Verify you are human</title><h3><div id="px-captcha">PerimeterX</div></h3>',
        b'<title>Verify you are human</title><a href="#x"><span id="cf-turnstile">Turnstile</span></a>',
        b'<title>Verify you are human</title><dt><span id="g-recaptcha">Term</span></dt>',
        b'<title>Verify you are human</title><figcaption><span class="g-recaptcha">Fig</span></figcaption>',
        b'<title>Verify you are human</title><legend><span id="px-captcha">Leg</span></legend>',
    ]
    for case in non_widget_cases:
        assert classify_response_block(200, {"content-type": "text/html"}, case).kind == "none", case

    control_cases = [
        (b'<title>Verify you are human</title><div class="g-recaptcha"></div>', "recaptcha"),
        (b'<title>Attention Required!</title><div class="g-recaptcha"></div>', "recaptcha"),
        (b'<h1>Just a moment</h1><div class="g-recaptcha"></div>', "recaptcha"),
    ]
    for body, vendor in control_cases:
        ctrl = classify_response_block(200, {"content-type": "text/html"}, body)
        assert ctrl.kind == "hard_challenge", (body, ctrl)
        assert ctrl.vendor == vendor, (body, ctrl)


# ---------------------------------------------------------------------------
# 43. Round 43: doc anchor IDs (fragment targets, section wrap, pre-heading)
# ---------------------------------------------------------------------------


async def test_round43_title_just_a_moment_substring_independent() -> None:
    sub_body = b'<title>How to fix the Just a moment... screen</title><div class="g-recaptcha"></div>'
    exact_body = b'<title>Just a moment...</title><div class="g-recaptcha"></div>'

    assert classify_response_block(200, {"content-type": "text/html"}, sub_body).kind == "none"
    blk_exact = classify_response_block(200, {"content-type": "text/html"}, exact_body)
    assert blk_exact.kind == "hard_challenge"
    assert blk_exact.vendor == "recaptcha"

    for body, should_block in ((sub_body, False), (exact_body, True)):
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r43-title",
                final_url="https://example.com/r43-title",
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html"},
                body=body,
                content_type="text/html",
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r43-title")
        finally:
            await extractor.aclose()
        if should_block:
            assert res.error is not None
            assert "HTTP 200 from origin:" in res.error
            assert res.metadata.block_kind == "hard_challenge"
            assert res.metadata.block_vendor == "recaptcha"
            assert stub.calls == 1
        else:
            assert res.error is None
            assert res.metadata.block_kind == "none"


async def test_round43_doc_anchor_ids_and_positive_controls() -> None:
    benign_cases = [
        (
            "repro1_with_frag",
            (
                b"<h1>Security check reference</h1>"
                b'<a href="#aws-waf-captcha">See instructions</a>'
                b'<div class="section" id="aws-waf-captcha"><h2>AWS WAF CAPTCHA</h2></div>'
                b"<p>Read this guide before contacting support with your request number.</p>"
            ),
            "AWS WAF CAPTCHA",
        ),
        (
            "repro1_without_frag",
            (
                b"<h1>Security check reference</h1>"
                b'<div class="section" id="aws-waf-captcha"><h2>AWS WAF CAPTCHA</h2></div>'
                b"<p>Read this guide before contacting support with your request number.</p>"
            ),
            "AWS WAF CAPTCHA",
        ),
        (
            "repro2_with_frag",
            (
                b"<h1>Security check reference</h1>"
                b'<a href="#aws-waf-captcha">See instructions</a>'
                b'<span id="aws-waf-captcha"></span><h2>AWS WAF CAPTCHA</h2>'
                b"<p>Read this guide before contacting support with your request number.</p>"
            ),
            "AWS WAF CAPTCHA",
        ),
        (
            "repro2_without_frag",
            (
                b"<h1>Security check reference</h1>"
                b'<span id="aws-waf-captcha"></span><h2>AWS WAF CAPTCHA</h2>'
                b"<p>Read this guide before contacting support with your request number.</p>"
            ),
            "AWS WAF CAPTCHA",
        ),
        (
            "empty_div_before_h2",
            b'<div id="aws-waf-captcha"></div><h2>AWS WAF CAPTCHA</h2>',
            "AWS WAF CAPTCHA",
        ),
        (
            "frag_link_to_explanation_div",
            b'<a href="#px-captcha">PX</a><div id="px-captcha"><p>Explanation...</p></div>',
            "Explanation...",
        ),
        (
            "span_anchor_style_before_h2",
            b'<span id="aws-waf-captcha"></span><style>.x{}</style><h2>AWS WAF CAPTCHA</h2>',
            "AWS WAF CAPTCHA",
        ),
        (
            "vis_hidden_h2_visible_span_section",
            b'<div id="aws-waf-captcha"><h2 style="visibility:hidden"><span style="visibility:visible">AWS WAF CAPTCHA</span></h2></div>',
            "AWS WAF CAPTCHA",
        ),
    ]
    for name, body, expected_text in benign_cases:
        blk = classify_response_block(200, {"content-type": "text/html"}, body)
        assert blk.kind == "none", f"{name}: {blk}"
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r43-doc",
                final_url="https://example.com/r43-doc",
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html"},
                body=body,
                content_type="text/html",
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r43-doc")
        finally:
            await extractor.aclose()
        assert res.error is None, f"{name}: {res.error}"
        assert res.metadata.block_kind == "none", name

        assert expected_text in (res.content or ""), name

    positive_cases = [
        (b'<h1>Security check</h1><div id="aws-waf-captcha"></div>', "aws_waf"),
        (b'<h1>Verify you are human</h1><div id="px-captcha"></div>', "perimeterx"),
        (b'<div id="px-captcha"></div><h1>Human Verification</h1>', "perimeterx"),
        (b'<h1>Verify you are human</h1><div class="g-recaptcha" data-sitekey="abc"></div>', "recaptcha"),
        (b'<div id="aws-waf-captcha"><h2 hidden>Not a visible heading</h2></div><h1>Security check</h1>', "aws_waf"),
        (b'<div id="aws-waf-captcha"><h1>Human Verification</h1></div>', "aws_waf"),
        (b'<div id="aws-waf-captcha"><h2></h2></div><h1>Security check</h1>', "aws_waf"),
        (b'<div id="aws-waf-captcha"><video><h2>Fallback</h2></video></div><h1>Security check</h1>', "aws_waf"),
        (b'<a href="#g-recaptcha">Skip</a><h1>Verify you are human</h1><div id="g-recaptcha" data-sitekey="abc"></div>', "recaptcha"),
    ]
    for body, vendor in positive_cases:
        blk = classify_response_block(200, {"content-type": "text/html"}, body)
        assert blk.kind == "hard_challenge", (body, blk)
        assert blk.vendor == vendor, (body, blk)
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url="https://example.com/r43-ctrl",
                final_url="https://example.com/r43-ctrl",
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html"},
                body=body,
                content_type="text/html",
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one("https://example.com/r43-ctrl")
        finally:
            await extractor.aclose()
        assert res.error is not None, body
        assert "HTTP 200 from origin:" in res.error, body
        assert res.metadata.block_kind == "hard_challenge", body
        assert res.metadata.block_vendor == vendor, body
        assert stub.calls == 1, body


# ---------------------------------------------------------------------------
# 44. Round 44: block-boundary heading text, vis_hidden lookahead, standalone JAM
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "html_body", "expected_vendor"),
    [
        # MEDIUM-1: <br> and block boundaries in _collect_visible_element_text + all-heading scan
        (
            "m1_br_inside_h1_aws",
            '<div id="aws-waf-captcha"><h1>Human<br>Verification</h1></div>',
            "aws_waf",
        ),
        (
            "m1_br_inside_h2_px",
            '<div id="px-captcha"></div><h2>Security<br>check</h2>',
            "perimeterx",
        ),
        (
            "m1_span_before_br_security_check_h2_px",
            '<span id="px-captcha"></span><h2>Security<br>check</h2>',
            "perimeterx",
        ),
        (
            "m1_div_boundaries_inside_h1_aws",
            '<div id="aws-waf-captcha"><h1><div>Human</div><div>Verification</div></h1></div>',
            "aws_waf",
        ),
        (
            "m1_inline_span_glues_human_aws",
            '<div id="aws-waf-captcha"><h1>Hu<span>man</span> Verification</h1></div>',
            "aws_waf",
        ),
        (
            "m1_framing_h1_plus_neutral_h2_aws",
            '<div id="aws-waf-captcha"><h1>Human<br>Verification</h1><h2>Step 1</h2></div>',
            "aws_waf",
        ),
        # MEDIUM-2: visibility:hidden siblings with visible descendants
        (
            "m2_vis_hidden_h2_visible_span_doc",
            (
                "<h1>Security check reference</h1>"
                '<span id="aws-waf-captcha"></span>'
                '<h2 style="visibility:hidden"><span style="visibility:visible">AWS WAF CAPTCHA</span></h2>'
                "<p>Read this guide before contacting support with your request number.</p>"
            ),
            "",
        ),
        (
            "m2_vis_hidden_h2_visible_span_br_framing",
            '<div id="px-captcha"></div><h2 style="visibility:hidden"><span style="visibility:visible">Security<br>check</span></h2>',
            "perimeterx",
        ),
        (
            "m2_intervening_vis_hidden_div_visible_text_breaks_anchor",
            (
                '<span id="aws-waf-captcha"></span>'
                '<div style="visibility:hidden"><span style="visibility:visible">Intervening visible text</span></div>'
                "<h2>AWS WAF CAPTCHA</h2>"
                "<h1>Security check</h1>"
            ),
            "aws_waf",
        ),
        (
            "m2_fully_invisible_h2_skipped_to_doc_h2",
            (
                '<span id="aws-waf-captcha"></span>'
                '<h2 style="visibility:hidden">Hidden</h2>'
                "<h2>AWS WAF CAPTCHA</h2>"
                "<h1>Security check reference</h1>"
            ),
            "",
        ),
        # MEDIUM-3: unified standalone "Just a moment" across title & body segments
        (
            "m3_title_and_h1_substring_with_p",
            (
                "<title>How to fix the Just a moment... screen</title>"
                "<main><h1>How to fix the Just a moment... screen</h1>"
                "<p>Check your browser settings and update your browser before trying again.</p></main>"
                '<div class="g-recaptcha"></div>'
            ),
            "",
        ),
        (
            "m3_short_doc_without_p",
            '<body>How to fix the Just a moment... screen<div class="g-recaptcha"></div></body>',
            "",
        ),
        (
            "m3_br_around_just_a_moment",
            '<h1>How to fix the<br>Just a moment...<br>screen</h1><div class="g-recaptcha"></div>',
            "",
        ),
        (
            "m3_inline_block_span_just_a_moment",
            '<h1>How to fix the <span style="display:inline-block">Just a moment...</span> screen</h1><div class="g-recaptcha"></div>',
            "",
        ),
        (
            "m3_h1_code_error_prefix_just_a_moment",
            '<h1><code>Error:</code> Just a moment...</h1><div class="g-recaptcha"></div>',
            "",
        ),
        (
            "m3_ctrl_h1_standalone_just_a_moment",
            '<h1>Just a moment...</h1><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "m3_ctrl_h1_br_standalone_just_a_moment",
            '<h1>Just<br>a moment...</h1><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "m3_ctrl_div_standalone_just_a_moment",
            '<div>Just a moment...</div><div class="cf-turnstile"></div>',
            "cloudflare",
        ),
        (
            "m3_ctrl_body_standalone_just_a_moment",
            '<body>Just a moment...<div class="g-recaptcha"></div></body>',
            "recaptcha",
        ),
    ],
)
async def test_round44_heading_breaks_vis_hidden_lookahead_and_standalone_jam(
    name: str,
    html_body: str,
    expected_vendor: str,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"
    blk = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk.kind == expected_kind, f"{name}: {blk}"
    assert blk.vendor == expected_vendor, f"{name}: {blk}"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/r44",
            final_url="https://example.com/r44",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/r44")
    finally:
        await extractor.aclose()
    if expected_kind == "hard_challenge":
        assert res.error is not None, name
        assert "HTTP 200 from origin:" in res.error, name
        assert res.metadata.block_kind == "hard_challenge", name
        assert res.metadata.block_vendor == expected_vendor, name
        assert stub.calls == 1, name
    else:
        assert res.error is None, f"{name}: {res.error}"
        assert res.metadata.block_kind == "none", name




# ---------------------------------------------------------------------------
# 45. Round 45: CSS block_level, intra-word assembly, standalone JAM cleaning
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "html_body", "expected_vendor"),
    [
        # MEDIUM-1: intra-word-preserving text assembly across inline tags & comments
        (
            "m1_inline_span_human_recaptcha",
            '<h1>Hu<span>man</span> Verification</h1><div class="g-recaptcha" data-sitekey="abc"></div>',
            "recaptcha",
        ),
        (
            "m1_inline_span_human_turnstile",
            '<h1>Hu<span>man</span> Verification</h1><div class="cf-turnstile" data-sitekey="abc"></div>',
            "cloudflare",
        ),
        (
            "m1_inline_span_human_hcaptcha",
            '<h1>Hu<span>man</span> Verification</h1><div class="h-captcha" data-sitekey="abc"></div>',
            "hcaptcha",
        ),
        (
            "m1_comment_split_h1_verify",
            '<h1>Ver<!-- -->ify you are human</h1><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "m1_comment_split_title_rcdata_literal_html",
            '<title>Ver<!-- -->ify you are human</title><div class="g-recaptcha"></div>',
            "",
        ),
        (
            "m1_charref_title_verify",
            '<title>Ver&#105;fy you are human</title><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "m1_display_inline_div_human",
            '<h1><div style="display:inline">Hu</div><div style="display:inline">man</div> Verification</h1><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "m1_code_does_not_glue_across_words",
            (
                "<p>Ver<code>x</code>ify you are human</p>"
                "<p>Read this long troubleshooting guide about formatting inline code spans safely in HTML documents.</p>"
                '<div class="g-recaptcha"></div>'
            ),
            "",
        ),
        # MEDIUM-2: true CSS block_level separate from content-visibility
        (
            "m2_wbr_just_a_moment",
            '<h1>How to fix the <wbr>Just a moment...<wbr> screen</h1><div class="g-recaptcha"></div>',
            "",
        ),
        (
            "m2_img_button_inline_replaced_just_a_moment",
            '<h1>How to fix the <img alt="">Just a moment...<button>Copy</button> screen</h1><div class="g-recaptcha"></div>',
            "",
        ),
        (
            "m2_ruby_rb_rt_inline_word_sep_jam",
            '<h1>How to fix the <ruby><rb>Just a moment...</rb><rt>note</rt></ruby> screen</h1><div class="g-recaptcha"></div>',
            "",
        ),
        (
            "m2_display_inline_div_just_a_moment",
            '<h1>How to fix the <div style="display:inline">Just a moment...</div> screen</h1><div class="g-recaptcha"></div>',
            "",
        ),
        (
            "m2_span_display_block_h1_aws",
            '<div id="aws-waf-captcha"><h1><span style="display:block">Human</span><span style="display:block">Verification</span></h1></div>',
            "aws_waf",
        ),
        (
            "m2_span_display_block_h2_px",
            '<div id="px-captcha"></div><h2><span style="display:block">Security</span><span style="display:block">check</span></h2>',
            "perimeterx",
        ),
        (
            "m2_flex_h1_blockifies_spans_aws",
            '<div id="aws-waf-captcha"><h1 style="display:flex"><span>Human</span><span>Verification</span></h1></div>',
            "aws_waf",
        ),
        (
            "m2_div_span_display_block_jam_recaptcha",
            '<div><span style="display:block">Just a moment...</span></div><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        # MEDIUM-3: standalone "Just a moment" rule during content cleaning
        (
            "m3_h1_jam_substring_doc",
            '<h1>How to fix the Just a moment... screen</h1><p>Follow these simple steps.</p><div id="px-captcha"></div>',
            "",
        ),
        (
            "m3_article_jam_of_silence",
            '<article>Just a moment of silence</article><div id="px-captcha"></div>',
            "",
        ),
        (
            "m3_ctrl_article_standalone_jam",
            '<article>Just a moment...</article><div id="px-captcha"></div>',
            "perimeterx",
        ),
        (
            "m3_ctrl_h1_standalone_jam_please_wait",
            '<h1>Just a moment...</h1><p>Please wait</p><div id="px-captcha"></div>',
            "perimeterx",
        ),
    ],
)
async def test_round45_block_level_intraword_and_jam_cleaning(
    name: str,
    html_body: str,
    expected_vendor: str,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"
    blk = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk.kind == expected_kind, f"{name}: {blk}"
    assert blk.vendor == expected_vendor, f"{name}: {blk}"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/r45",
            final_url="https://example.com/r45",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/r45")
    finally:
        await extractor.aclose()
    if expected_kind == "hard_challenge":
        assert res.error is not None, name
        assert "HTTP 200 from origin:" in res.error, name
        assert res.metadata.block_kind == "hard_challenge", name
        assert res.metadata.block_vendor == expected_vendor, name
        assert stub.calls == 1, name
    else:
        assert res.error is None, f"{name}: {res.error}"
        assert res.metadata.block_kind == "none", name




async def test_round45_xhtml_comment_split_title_verify() -> None:
    body = (
        b'<html xmlns="http://www.w3.org/1999/xhtml">'
        b"<head><title>Ver<!-- -->ify you are human</title></head>"
        b'<body><div class="g-recaptcha"/></body></html>'
    )
    blk = classify_response_block(200, {"content-type": "application/xhtml+xml"}, body)
    assert blk.kind == "hard_challenge"
    assert blk.vendor == "recaptcha"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/r45-xhtml",
            final_url="https://example.com/r45-xhtml",
            status_code=200,
            reason="OK",
            headers={"content-type": "application/xhtml+xml"},
            body=body,
            content_type="application/xhtml+xml",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/r45-xhtml")
    finally:
        await extractor.aclose()
    assert res.error is not None
    assert "HTTP 200 from origin:" in res.error
    assert res.metadata.block_kind == "hard_challenge"
    assert res.metadata.block_vendor == "recaptcha"
    assert stub.calls == 1


# ---------------------------------------------------------------------------
# 46. Round 46: cross-segment clean, display:flow mapping, ws inside <code>
# ---------------------------------------------------------------------------


def test_round46_exhaustive_css_display_block_level_coverage() -> None:
    single_vocab = (
        policy._CSS_DISPLAY_SINGLE_VALUES
        | policy._CSS_DISPLAY_FLEX_GRID_SINGLE
        | policy._CSS_DISPLAY_NO_CV_ALWAYS
        | policy._CSS_DISPLAY_INLINE_ONLY
        | {"none", "contents", "inherit", "revert", "revert-layer"}
    )
    for word in sorted(single_vocab):
        toks = [("ident", word)]
        if policy._eval_static_display_tokens(toks) is not None:
            assert policy._eval_static_display_block_level(toks) is not None, word

    multi_vocab = sorted(policy._CSS_DISPLAY_OUTSIDE | policy._CSS_DISPLAY_INSIDE | {"list-item"})
    for k in (2, 3):
        for combo in itertools.product(multi_vocab, repeat=k):
            toks = [("ident", word) for word in combo]
            if policy._eval_static_display_tokens(toks) is not None:
                assert policy._eval_static_display_block_level(toks) is not None, combo


@pytest.mark.parametrize(
    ("name", "html_body", "expected_vendor"),
    [
        # MEDIUM-1: cross-segment non-JAM framing stripping
        (
            "m1_article_flex_verify_you_are_human",
            '<article><h1 style="display:flex"><span>Verify</span><span>you are human</span></h1></article><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "m1_article_block_spans_verify_you_are_human",
            '<article><h1><span style="display:block">Verify</span><span style="display:block">you are human</span></h1></article><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        # MEDIUM-2: display:flow maps to block_level=True so content-visibility:hidden applies
        (
            "m2_display_flow_cv_hidden",
            '<h1>Office hours</h1><p>Open Monday to Friday.</p><div style="display:flow;content-visibility:hidden"><div id="px-captcha"></div></div>',
            "",
        ),
        # MEDIUM-3: whitespace-only text nodes inside <code> act as separators; empty <code> does not
        (
            "m3_human_code_space_verification",
            '<h1>Human<code> </code>Verification</h1><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "m3_human_code_nbsp_verification",
            '<h1>Human<code>&nbsp;</code>Verification</h1><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "m3_ver_code_space_ify_none",
            '<h1>Ver<code> </code>ify you are human</h1><div class="g-recaptcha"></div>',
            "",
        ),
        (
            "m3_ver_code_nbsp_ify_none",
            '<h1>Ver<code>&nbsp;</code>ify you are human</h1><div class="g-recaptcha"></div>',
            "",
        ),
        (
            "m3_hu_empty_code_man_verification",
            '<h1>Hu<code></code>man Verification</h1><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
    ],
)
async def test_round46_clean_segments_display_flow_and_code_ws(
    name: str,
    html_body: str,
    expected_vendor: str,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"
    blk = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk.kind == expected_kind, f"{name}: {blk}"
    assert blk.vendor == expected_vendor, f"{name}: {blk}"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/r46",
            final_url="https://example.com/r46",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/r46")
    finally:
        await extractor.aclose()
    if expected_kind == "hard_challenge":
        assert res.error is not None, name
        assert "HTTP 200 from origin:" in res.error, name
        assert res.metadata.block_kind == "hard_challenge", name
        assert res.metadata.block_vendor == expected_vendor, name
        assert stub.calls == 1, name
    else:
        assert res.error is None, f"{name}: {res.error}"
        assert res.metadata.block_kind == "none", name



# ---------------------------------------------------------------------------
# 47. Round 47: wait clauses, opt-chain AWS, heading segs, CF path, tpl sep
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "html_body", "expected_vendor"),
    [
        # M1: compound "Please wait while we verify/check ..." framing phrases
        (
            "m1_please_wait_verify_human",
            '<article><h1>Please wait while we verify that you are a human</h1></article><div class="g-recaptcha" data-sitekey="abc"></div>',
            "recaptcha",
        ),
        (
            "m1_please_wait_check_connection_secure",
            '<article><h1>Please wait while we check if the site connection is secure</h1></article><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        # M2: optional chaining in AwsWafCaptcha.renderCaptcha
        (
            "m2_aws_opt_chain_obj",
            '<h1>Human verification</h1><div id="container"></div><script>AwsWafCaptcha?.renderCaptcha(el);</script>',
            "aws_waf",
        ),
        (
            "m2_aws_opt_chain_call",
            '<h1>Human verification</h1><div id="container"></div><script>AwsWafCaptcha.renderCaptcha?.(el);</script>',
            "aws_waf",
        ),
        (
            "m2_aws_opt_chain_both",
            '<h1>Human verification</h1><div id="container"></div><script>AwsWafCaptcha?.renderCaptcha?.(el);</script>',
            "aws_waf",
        ),
        (
            "m2_aws_opt_chain_no_call_ctrl",
            '<h1>Human verification</h1><div id="container"></div><script>const fn = AwsWafCaptcha?.renderCaptcha;</script>',
            "",
        ),
        # M3: preserve block segment boundaries for standalone "Just a moment" in heading checks
        (
            "m3_aws_wrapper_block_spans_jam_please_wait",
            '<div id="aws-waf-captcha"><h1><span style="display:block">Just a moment...</span><span style="display:block">Please wait</span></h1></div>',
            "aws_waf",
        ),
        (
            "m3_px_empty_div_before_h2_block_spans_jam_please_wait",
            '<div id="px-captcha"></div><h2><span style="display:block">Just a moment...</span><span style="display:block">Please wait</span></h2>',
            "perimeterx",
        ),
        (
            "m3_aws_wrapper_benign_block_spans_ctrl",
            '<div id="aws-waf-captcha"><h2><span style="display:block">AWS WAF</span><span style="display:block">CAPTCHA</span></h2></div>',
            "",
        ),
        # L1: prefix-anchored Cloudflare /cdn-cgi/challenge-platform/ path check
        (
            "l1_docs_subdir_challenge_platform_form_none",
            '<article>Read this guide before contacting support with questions.</article><form action="/docs/cdn-cgi/challenge-platform/feedback"><textarea name="feedback"></textarea></form>',
            "",
        ),
        (
            "l1_dot_relative_challenge_platform_form",
            '<form action="./cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></form>',
            "cloudflare",
        ),
        (
            "l1_bare_relative_challenge_platform_form",
            '<form action="cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></form>',
            "cloudflare",
        ),
        # L2: separate independent JS template literal interpolations
        (
            "l2_tpl_interpolations_no_bridge",
            '<h1>Human verification</h1><div id="container"></div><script>const msg = `${AwsWafCaptcha.renderCaptcha} and ${(el)}`;</script>',
            "",
        ),
        (
            "l2_tpl_real_call_inside_expr",
            '<h1>Human verification</h1><div id="container"></div><script>const msg = `${AwsWafCaptcha?.renderCaptcha(el)}`;</script>',
            "aws_waf",
        ),
    ],
)
async def test_round47_wait_optchain_heading_segs_cf_path_and_tpl_sep(
    name: str,
    html_body: str,
    expected_vendor: str,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"
    blk = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk.kind == expected_kind, f"{name}: {blk}"
    assert blk.vendor == expected_vendor, f"{name}: {blk}"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/r47",
            final_url="https://example.com/r47",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/r47")
    finally:
        await extractor.aclose()
    if expected_kind == "hard_challenge":
        assert res.error is not None, name
        assert "HTTP 200 from origin:" in res.error, name
        assert res.metadata.block_kind == "hard_challenge", name
        assert res.metadata.block_vendor == expected_vendor, name
        assert stub.calls == 1, name
    else:
        assert res.error is None, f"{name}: {res.error}"
        assert res.metadata.block_kind == "none", name


# ---------------------------------------------------------------------------
# 48. Round 48: clause cleanup, AWS script-only branch, NUL code sep, 202 JSON
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "html_body", "expected_vendor"),
    [
        # M1: full-clause framing cleanup inside <article> / <body>
        (
            "m1_article_confirm_not_a_robot",
            '<article><h1>Confirm you are not a robot</h1></article><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "m1_article_please_verify_human_continue",
            '<article><h1>Please verify you are a human to continue</h1></article><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "m1_article_please_solve_captcha_below",
            '<article><h1>Please solve the CAPTCHA below to continue to the requested page.</h1></article><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "m1_article_to_continue_complete_security_check",
            '<article><h1>To continue, please complete the security check below before accessing this site.</h1></article><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "m1_article_press_and_hold_confirm_human",
            '<article><h1>Press and hold the button below to confirm you are human</h1></article><div class="g-recaptcha"></div>',
            "recaptcha",
        ),
        (
            "m1_benign_article_coding_challenges",
            '<article>Our coding challenges are open for submissions.</article><div class="g-recaptcha"></div>',
            "",
        ),
        (
            "m1_benign_article_jam_of_silence",
            '<article>Just a moment of silence</article><div class="g-recaptcha"></div>',
            "",
        ),
        (
            "m1_benign_article_troubleshooting_access_denied",
            '<article><h1>Troubleshooting Access Denied</h1><p>Check your API key permissions and retry the request.</p></article><div class="g-recaptcha"></div>',
            "",
        ),
        # M2: AWS WAF branch 5 restricted to external awswaf challenge/captcha script URLs
        (
            "m2_aws_integration_plus_fn_ref_none",
            "<h1>Security check reference</h1><p>API guide.</p><script>AwsWafIntegration.getToken(); const fn = AwsWafCaptcha?.renderCaptcha;</script>",
            "",
        ),
        (
            "m2_aws_integration_plus_captcha_enabled_false_none",
            "<h1>Security check reference</h1><p>API guide.</p><script>AwsWafIntegration.getToken(); const captchaEnabled = false;</script>",
            "",
        ),
        (
            "m2_aws_integration_plus_tpl_literal_none",
            "<h1>Human verification</h1><div id=\"container\"></div><script>AwsWafIntegration.getToken(); const msg = `${AwsWafCaptcha.renderCaptcha} and ${(el)}`;</script>",
            "",
        ),
        (
            "m2_aws_integration_plus_external_challenge_js",
            '<h1>Security check</h1><script src="https://abc.edge.sdk.awswaf.com/challenge.js"></script><script>AwsWafIntegration.getToken();</script>',
            "aws_waf",
        ),
        # M3: non-whitespace <code>/<pre> content breaks phantom framing phrases
        (
            "m3_security_code_token_check_none",
            (
                "<main><h1>Security <code>token</code> check</h1>"
                "<p>Read this guide before contacting support with your request number.</p></main>"
                '<div class="g-recaptcha"></div>'
            ),
            "",
        ),
        (
            "m3_block_pre_token_between_security_and_check_none",
            (
                "<main><p>Security</p><pre>token</pre><p>check</p>"
                "<p>Read this guide before contacting support with your request number.</p></main>"
                '<div class="g-recaptcha"></div>'
            ),
            "",
        ),
        (
            "m3_ctrl_security_code_space_check_flagged",
            (
                "<main><h1>Security <code> </code> check</h1>"
                "<p>Read this guide before contacting support with your request number.</p></main>"
                '<div class="g-recaptcha"></div>'
            ),
            "recaptcha",
        ),
        (
            "m3_code_only_just_a_moment_none",
            '<p><code>Just a moment...</code></p><div class="g-recaptcha"></div>',
            "",
        ),
    ],
)
async def test_round48_clause_clean_aws_script_only_and_code_nul_sep(
    name: str,
    html_body: str,
    expected_vendor: str,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"
    blk = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk.kind == expected_kind, f"{name}: {blk}"
    assert blk.vendor == expected_vendor, f"{name}: {blk}"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/r48",
            final_url="https://example.com/r48",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/r48")
    finally:
        await extractor.aclose()
    if expected_kind == "hard_challenge":
        assert res.error is not None, name
        assert "HTTP 200 from origin:" in res.error, name
        assert res.metadata.block_kind == "hard_challenge", name
        assert res.metadata.block_vendor == expected_vendor, name
        assert stub.calls == 1, name
    else:
        assert res.error is None, f"{name}: {res.error}"
        assert res.metadata.block_kind == "none", name


def test_round48_http_202_json_without_ct_skips_json_loads_without_aws_markers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0
    orig_loads = policy.json.loads

    def _counting_loads(*args: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        return orig_loads(*args, **kwargs)

    large_plain_json = b'{"data":"' + (b"x" * 170_000) + b'"}'
    aws_marker_json = b'{"sdk":"AwsWafIntegration","data":"' + (b"x" * 1024) + b'"}'

    with monkeypatch.context() as mp:
        mp.setattr(policy.json, "loads", _counting_loads)
        assert classify_response_block(202, {}, large_plain_json).kind == "none"
        assert calls == 0
        assert classify_response_block(202, {}, aws_marker_json).kind == "none"
        assert calls >= 1


# ---------------------------------------------------------------------------
# 49. Round 49: two-stage segment clean, heading code/pre NUL, unified JAM
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "html_body", "expected_vendor", "expected_substr"),
    [
        # MEDIUM-1: two-stage _clean_non_framing_segments
        (
            "m1_article_access_denied_keeps_next_p",
            (
                "<article><h1>Access denied</h1>"
                "<p>To access the service, use HTTPS.</p></article>"
                '<script src="https://www.google.com/recaptcha/api.js"></script>'
            ),
            "",
            "To access the service, use HTTPS.",
        ),
        (
            "m1_article_access_denied_dot_keeps_next_p",
            (
                "<article><h1>Access denied.</h1>"
                "<p>To access the service, use HTTPS.</p></article>"
                '<script src="https://www.google.com/recaptcha/api.js"></script>'
            ),
            "",
            "To access the service, use HTTPS.",
        ),
        (
            "m1_article_flex_verify_human_still_flagged",
            '<article><h1 style="display:flex"><span>Verify</span><span>you are human</span></h1></article><div class="g-recaptcha"></div>',
            "recaptcha",
            "",
        ),
        # MEDIUM-2: <code>/<pre> handling in _collect_visible_element_segments
        (
            "m2_aws_wrapper_h2_code_security_check_ref",
            '<div id="aws-waf-captcha"><h2><code>Security check</code> reference</h2></div>',
            "",
            "Security check",
        ),
        (
            "m2_px_span_before_h2_code_security_check_ref",
            '<span id="px-captcha"></span><h2><code>Security check</code> reference</h2>',
            "",
            "Security check",
        ),
        (
            "m2_aws_wrapper_h2_pre_security_check_ref",
            '<div id="aws-waf-captcha"><h2><pre>Security check</pre> reference</h2></div>',
            "",
            "Security check",
        ),
        (
            "m2_aws_wrapper_h2_security_code_token_check",
            '<div id="aws-waf-captcha"><h2>Security <code>token</code> check</h2></div>',
            "",
            "token",
        ),
        (
            "m2_aws_wrapper_h2_code_aws_waf_captcha",
            '<div id="aws-waf-captcha"><h2><code>AWS WAF CAPTCHA</code></h2></div>',
            "",
            "AWS WAF CAPTCHA",
        ),
        (
            "m2_ctrl_aws_wrapper_h2_security_code_space_check",
            '<div id="aws-waf-captcha"><h2>Security <code> </code> check</h2></div>',
            "aws_waf",
            "",
        ),
        # LOW-1: unified _is_standalone_jam_segment helper
        (
            "l1_h1_code_jam_ellipsis_doc",
            (
                "<h1><code>Just a moment</code>...</h1>"
                "<p>Read this guide before contacting support with your request number.</p>"
                '<div class="g-recaptcha"></div>'
            ),
            "",
            "Just a moment",
        ),
        (
            "l1_aws_wrapper_h2_code_jam_ellipsis",
            '<div id="aws-waf-captcha"><h2><code>Just a moment</code>...</h2></div>',
            "",
            "Just a moment",
        ),
        (
            "l1_h1_just_a_code_moment_ellipsis",
            '<h1>Just a <code>moment</code>...</h1><div class="g-recaptcha"></div>',
            "",
            "Just a",
        ),
        (
            "l1_ctrl_h1_just_code_space_a_moment_ellipsis",
            '<h1>Just<code> </code>a moment...</h1><div class="g-recaptcha"></div>',
            "recaptcha",
            "",
        ),
    ],
)
async def test_round49_two_stage_clean_heading_code_nul_and_unified_jam(
    name: str,
    html_body: str,
    expected_vendor: str,
    expected_substr: str,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"
    blk = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk.kind == expected_kind, f"{name}: {blk}"
    assert blk.vendor == expected_vendor, f"{name}: {blk}"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/r49",
            final_url="https://example.com/r49",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/r49")
    finally:
        await extractor.aclose()
    if expected_kind == "hard_challenge":
        assert res.error is not None, name
        assert "HTTP 200 from origin:" in res.error, name
        assert res.metadata.block_kind == "hard_challenge", name
        assert res.metadata.block_vendor == expected_vendor, name
        assert stub.calls == 1, name
    else:
        assert res.error is None, f"{name}: {res.error}"
        assert res.metadata.block_kind == "none", name
        if expected_substr:
            assert expected_substr in (res.content or ""), name


# ---------------------------------------------------------------------------
# 50. Round 50: split clause regex, non-backtracking bounds, single-pass clean
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "html_body", "expected_vendor", "expected_substr"),
    [
        # M1: flex-split multi-span framing clauses cleaned across joined segments
        (
            "m1_flex_split_please_wait_check_conn_secure",
            (
                '<article><h1 style="display:flex">'
                "<span>Please wait while we check</span>"
                "<span>if the site connection is secure</span>"
                '</h1></article><div class="g-recaptcha"></div>'
            ),
            "recaptcha",
            "",
        ),
        (
            "m1_flex_split_please_solve_captcha_below_page",
            (
                '<article><h1 style="display:flex">'
                "<span>Please solve</span>"
                "<span>the CAPTCHA below to continue to the requested page.</span>"
                '</h1></article><div class="g-recaptcha"></div>'
            ),
            "recaptcha",
            "",
        ),
        # M2: strict clause-end & generic-block suffix guards preserve instruction text
        (
            "m2_access_denied_br_to_access_service",
            (
                "<article><p>Access denied<br>"
                "To access the service, use HTTPS.</p></article>"
                '<div class="g-recaptcha"></div>'
            ),
            "",
            "To access the service, use HTTPS.",
        ),
        (
            "m2_verify_human_br_to_access_service",
            (
                "<article><p>Verify you are human<br>"
                "To access the service, use HTTPS.</p></article>"
                '<div class="g-recaptcha"></div>'
            ),
            "",
            "To access the service, use HTTPS.",
        ),
        (
            "m2_security_check_h1_to_access_page_client_lib",
            (
                "<article><h1>Security check</h1>"
                "<p>To access this page use our client library.</p></article>"
                '<div class="g-recaptcha"></div>'
            ),
            "",
            "To access this page use our client library.",
        ),
        (
            "m2_security_check_non_backtracking_comma_guard",
            (
                "<article><p>Security check to continue to the requested page, use HTTPS.</p></article>"
                '<div class="g-recaptcha"></div>'
            ),
            "",
            "to continue to the requested page, use HTTPS.",
        ),
        # L1: no over-eating "to viewers in France."
        (
            "l1_access_denied_to_viewers_in_france",
            (
                "<article><p>Access denied to viewers in France.</p></article>"
                '<div class="g-recaptcha"></div>'
            ),
            "",
            "to viewers in France.",
        ),
        (
            "l1_security_check_to_viewers_in_france",
            (
                "<article><p>Security check to viewers in France.</p></article>"
                '<div class="g-recaptcha"></div>'
            ),
            "",
            "to viewers in France.",
        ),
        # Segment-boundary & suffix-end guards
        (
            "r51_audit_to_continue_using_tls",
            (
                "<article><h1>Security check</h1><p>To continue using TLS.</p></article>"
                '<div class="g-recaptcha"></div>'
            ),
            "",
            "To continue using TLS.",
        ),
        (
            "r51_audit_to_continue_colon_run_doctor",
            (
                "<article><h1>Security check</h1><p>To continue: run doctor.</p></article>"
                '<div class="g-recaptcha"></div>'
            ),
            "",
            "To continue: run doctor.",
        ),
        (
            "r51_audit_before_continuing_run_doctor",
            (
                "<article><h1>Security check</h1><p>Before continuing run doctor.</p></article>"
                '<div class="g-recaptcha"></div>'
            ),
            "",
            "Before continuing run doctor.",
        ),
        (
            "r51_audit_to_proceed_with_tls",
            (
                "<article><p>Security check<br>To proceed with TLS.</p></article>"
                '<div class="g-recaptcha"></div>'
            ),
            "",
            "To proceed with TLS.",
        ),
        (
            "r51_audit_below_is_tls_setup",
            (
                "<article><h1>Security check</h1><p>Below is TLS setup.</p></article>"
                '<div class="g-recaptcha"></div>'
            ),
            "",
            "Below is TLS setup.",
        ),
        (
            "r51_audit_the_box_uses_tls",
            (
                "<article><h1>Security check</h1><p>The box uses TLS.</p></article>"
                '<div class="g-recaptcha"></div>'
            ),
            "",
            "The box uses TLS.",
        ),
        (
            "r51_audit_mid_sentence_to_continue_before_next_block",
            (
                "<article><p>Run TLS check to continue</p><p>Security check</p></article>"
                '<div class="g-recaptcha"></div>'
            ),
            "",
            "Run TLS check to continue",
        ),
        (
            "r51_audit_ctrl_multi_block_interstitial",
            (
                "<div>Verify you are human to continue</div>"
                "<div>Enable JavaScript and cookies</div>"
                '<div class="g-recaptcha"></div>'
            ),
            "recaptcha",
            "",
        ),
        (
            "r51_audit_ctrl_press_and_hold_button",
            '<article>Press and hold the button.</article><div class="g-recaptcha"></div>',
            "recaptcha",
            "",
        ),
        (
            "r51_audit_ctrl_press_and_hold_button_below",
            '<article>Press and hold the button below.</article><div class="g-recaptcha"></div>',
            "recaptcha",
            "",
        ),
    ],
)
async def test_round50_split_clause_clean_bounds_and_single_pass(
    name: str,
    html_body: str,
    expected_vendor: str,
    expected_substr: str,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"
    blk = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk.kind == expected_kind, f"{name}: {blk}"
    assert blk.vendor == expected_vendor, f"{name}: {blk}"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/r50",
            final_url="https://example.com/r50",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/r50")
    finally:
        await extractor.aclose()
    if expected_kind == "hard_challenge":
        assert res.error is not None, name
        assert "HTTP 200 from origin:" in res.error, name
        assert res.metadata.block_kind == "hard_challenge", name
        assert res.metadata.block_vendor == expected_vendor, name
        assert stub.calls == 1, name
    else:
        assert res.error is None, f"{name}: {res.error}"
        assert res.metadata.block_kind == "none", name
        if expected_substr:
            assert expected_substr in (res.content or ""), name


# ---------------------------------------------------------------------------
# 51. Round 51: 2-level semantic blocks, ellipsis end, compound tail
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "html_body", "expected_vendor", "expected_substr"),
    [
        # MEDIUM-1: flex-blockified spans stay inside one semantic block
        (
            "m1a_flex_to_continue_using_tls",
            (
                '<article><h1>Security check</h1>'
                '<p style="display:flex"><span>To continue</span> <span>using TLS.</span></p>'
                '</article><div class="g-recaptcha"></div>'
            ),
            "",
            "using TLS.",
        ),
        (
            "m1b_flex_to_access_service_comma_use_https",
            (
                '<article><h1>Security check</h1>'
                '<p style="display:flex"><span>To access the service</span><span>, use HTTPS.</span></p>'
                '</article><div class="g-recaptcha"></div>'
            ),
            "",
            "use HTTPS.",
        ),
        (
            "m1c_flex_security_check_to_continue_using_tls",
            (
                '<article><p style="display:flex">'
                "<span>Security check</span><span>To continue</span><span>using TLS.</span>"
                '</p></article><div class="g-recaptcha"></div>'
            ),
            "",
            "using TLS.",
        ),
        # MEDIUM-2: distinct semantic blocks never synthesize framing
        (
            "m2a_security_h1_check_tls_p",
            '<article><h1>Security</h1><p>Check TLS settings.</p></article><div class="g-recaptcha"></div>',
            "",
            "Check TLS settings.",
        ),
        (
            "m2b_access_h1_denied_default_p",
            '<article><h1>Access</h1><p>Denied by default.</p></article><div class="g-recaptcha"></div>',
            "",
            "Denied by default.",
        ),
        (
            "m2c_explicit_block_spans_in_article",
            '<article><span style="display:block">Security</span><span style="display:block">Check TLS settings.</span></article><div class="g-recaptcha"></div>',
            "",
            "Check TLS settings.",
        ),
        # MEDIUM-3: typographic ellipsis & &hellip;
        (
            "m3a_ellipsis_unicode_continue",
            '<article><h1>Please solve the CAPTCHA below to continue\u2026</h1></article><div class="g-recaptcha"></div>',
            "recaptcha",
            "",
        ),
        (
            "m3b_hellip_entity_continue",
            '<article><h1>Please solve the CAPTCHA below to continue&hellip;</h1></article><div class="g-recaptcha"></div>',
            "recaptcha",
            "",
        ),
        # LOW-1: compound "... to verify/confirm ... and continue ..."
        (
            "l1a_press_hold_verify_human_and_continue",
            '<article><h1>Press and hold the button below to verify you are human and continue.</h1></article><div class="g-recaptcha"></div>',
            "recaptcha",
            "",
        ),
        (
            "l1b_press_hold_confirm_not_robot_and_continue_page",
            '<article><h1>Press and hold the button below to confirm you are not a robot and continue to the requested page.</h1></article><div class="g-recaptcha"></div>',
            "recaptcha",
            "",
        ),
        (
            "l1c_benign_security_check_and_continue_using_tls",
            '<article><p>Security check and continue using TLS.</p></article><div class="g-recaptcha"></div>',
            "",
            "continue using TLS.",
        ),
        # Split-block & flex-split JAM positive controls
        (
            "ctrl_split_block_verify_then_standalone_continuation",
            '<article><h1>Verify you are human</h1><p>To continue to the requested page.</p></article><div class="g-recaptcha"></div>',
            "recaptcha",
            "",
        ),
        (
            "ctrl_flex_split_jam",
            '<article><h1 style="display:flex"><span>Just</span><span>a moment</span></h1></article><div class="g-recaptcha"></div>',
            "recaptcha",
            "",
        ),
    ],
)
async def test_round51_semantic_blocks_ellipsis_and_compound_tail(
    name: str,
    html_body: str,
    expected_vendor: str,
    expected_substr: str,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"
    blk = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk.kind == expected_kind, f"{name}: {blk}"
    assert blk.vendor == expected_vendor, f"{name}: {blk}"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/r51",
            final_url="https://example.com/r51",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/r51")
    finally:
        await extractor.aclose()
    if expected_kind == "hard_challenge":
        assert res.error is not None, name
        assert "HTTP 200 from origin:" in res.error, name
        assert res.metadata.block_kind == "hard_challenge", name
        assert res.metadata.block_vendor == expected_vendor, name
        assert stub.calls == 1, name
    else:
        assert res.error is None, f"{name}: {res.error}"
        assert res.metadata.block_kind == "none", name
        if expected_substr:
            assert expected_substr in (res.content or ""), name


# ---------------------------------------------------------------------------
# 52. Round 52: flex inline ws-boundary & semantic tags under inline-block
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "html_body", "expected_vendor", "expected_substrs"),
    [
        # MEDIUM-1: flex-blockified spans use ws boundary, not JAM sub-segments
        (
            "m1a_flex_jam_of_silence",
            (
                '<article><p style="display:flex">'
                "<span>Just a moment</span> <span>of silence</span>"
                '</p></article><div class="g-recaptcha"></div>'
            ),
            "",
            ("Just a moment", "of silence"),
        ),
        (
            "m1b_flex_how_to_fix_jam_screen",
            (
                '<h1 style="display:flex">'
                "<span>How to fix the</span><span>Just a moment...</span><span>screen</span>"
                '</h1><div class="g-recaptcha"></div>'
            ),
            "",
            ("How to fix the",),
        ),
        (
            "m1c_aws_wrapper_flex_how_to_fix_jam_screen",
            (
                '<div id="aws-waf-captcha"><h1 style="display:flex">'
                "<span>How to fix the</span><span>Just a moment...</span><span>screen</span>"
                "</h1></div>"
            ),
            "",
            ("How to fix the",),
        ),
        # MEDIUM-2: semantic block tags keep block boundaries under inline-block/inline
        (
            "m2a_inline_block_h1_p_security_check",
            (
                '<article><h1 style="display:inline-block">Security</h1>'
                '<p style="display:inline-block">Check TLS settings.</p></article>'
                '<div class="g-recaptcha"></div>'
            ),
            "",
            ("Check TLS settings.",),
        ),
        (
            "m2b_inline_block_h1_p_access_denied",
            (
                '<article><h1 style="display:inline-block">Access</h1>'
                '<p style="display:inline-block">Denied by default.</p></article>'
                '<div class="g-recaptcha"></div>'
            ),
            "",
            ("Denied by default.",),
        ),
        (
            "m2c_inline_h1_p_security_check",
            (
                '<article><h1 style="display:inline">Security</h1> '
                '<p style="display:inline">Check TLS settings.</p></article>'
                '<div class="g-recaptcha"></div>'
            ),
            "",
            ("Check TLS settings.",),
        ),
        (
            "m2d_inline_block_divs_security_check",
            (
                '<article><div style="display:inline-block">Security</div> '
                '<div style="display:inline-block">Check TLS settings.</div></article>'
                '<div class="g-recaptcha"></div>'
            ),
            "",
            ("Check TLS settings.",),
        ),
        # Positive controls
        (
            "ctrl_aws_wrapper_flex_split_jam",
            '<div id="aws-waf-captcha"><h1 style="display:flex"><span>Just</span><span>a moment</span></h1></div>',
            "aws_waf",
            (),
        ),
        (
            "ctrl_inline_divs_glue_human_verification",
            '<article><h1><div style="display:inline">Hu</div><div style="display:inline">man</div> Verification</h1></article><div class="g-recaptcha"></div>',
            "recaptcha",
            (),
        ),
    ],
)
async def test_round52_flex_ws_boundary_and_semantic_block_tags(
    name: str,
    html_body: str,
    expected_vendor: str,
    expected_substrs: tuple[str, ...],
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"
    blk = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk.kind == expected_kind, f"{name}: {blk}"
    assert blk.vendor == expected_vendor, f"{name}: {blk}"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/r52",
            final_url="https://example.com/r52",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/r52")
    finally:
        await extractor.aclose()
    if expected_kind == "hard_challenge":
        assert res.error is not None, name
        assert "HTTP 200 from origin:" in res.error, name
        assert res.metadata.block_kind == "hard_challenge", name
        assert res.metadata.block_vendor == expected_vendor, name
        assert stub.calls == 1, name
    else:
        assert res.error is None, f"{name}: {res.error}"
        assert res.metadata.block_kind == "none", name
        content = res.content or ""
        for substr in expected_substrs:
            assert substr in content, f"{name}: missing {substr!r} in {content!r}"


# ---------------------------------------------------------------------------
# 53. Round 53: float has no layout effect on flex/grid items (effective_float)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "html_body", "expected_vendor", "expected_substr"),
    [
        (
            "flex_float_left_benign_how_to_fix_jam",
            (
                '<h1 style="display:flex">'
                '<span>How to fix the</span><span style="float:left">Just a moment...</span><span>screen</span>'
                '</h1><div class="g-recaptcha"></div>'
            ),
            "",
            "How to fix the",
        ),
        (
            "grid_float_left_benign_how_to_fix_jam",
            (
                '<h1 style="display:grid">'
                '<span>How to fix the</span><span style="float:left">Just a moment...</span><span>screen</span>'
                '</h1><div class="g-recaptcha"></div>'
            ),
            "",
            "How to fix the",
        ),
        (
            "aws_wrapper_flex_float_left_benign_jam",
            (
                '<div id="aws-waf-captcha"><h1 style="display:flex">'
                '<span>How to fix the</span><span style="float:left">Just a moment...</span><span>screen</span>'
                "</h1></div>"
            ),
            "",
            "How to fix the",
        ),
        (
            "flex_float_left_positive_jam",
            (
                '<h1 style="display:flex">'
                '<span style="float:left">Just</span><span>a moment</span>'
                '</h1><div class="g-recaptcha"></div>'
            ),
            "recaptcha",
            "",
        ),
        (
            "grid_float_left_positive_jam",
            (
                '<h1 style="display:grid">'
                '<span style="float:left">Just</span><span>a moment</span>'
                '</h1><div class="g-recaptcha"></div>'
            ),
            "recaptcha",
            "",
        ),
        (
            "aws_wrapper_flex_float_left_positive_jam",
            (
                '<div id="aws-waf-captcha"><h1 style="display:flex">'
                '<span style="float:left">Just</span><span>a moment</span>'
                "</h1></div>"
            ),
            "aws_waf",
            "",
        ),
        (
            "contents_inside_flex_float_left_positive_jam",
            (
                '<h1 style="display:flex">'
                '<span style="display:contents"><span style="float:left">Just</span></span>'
                '<span>a moment</span></h1><div class="g-recaptcha"></div>'
            ),
            "recaptcha",
            "",
        ),
        (
            "float_inherit_inside_flex_item_preserves_computed_float",
            (
                '<div style="display:flex"><div style="float:left">'
                '<span style="float:inherit;content-visibility:hidden">'
                '<span id="px-captcha"></span></span></div></div>'
            ),
            "",
            "",
        ),
    ],
)
async def test_round53_effective_float_on_flex_grid_items(
    name: str,
    html_body: str,
    expected_vendor: str,
    expected_substr: str,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"
    blk = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk.kind == expected_kind, f"{name}: {blk}"
    assert blk.vendor == expected_vendor, f"{name}: {blk}"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/r53",
            final_url="https://example.com/r53",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/r53")
    finally:
        await extractor.aclose()
    if expected_kind == "hard_challenge":
        assert res.error is not None, name
        assert "HTTP 200 from origin:" in res.error, name
        assert res.metadata.block_kind == "hard_challenge", name
        assert res.metadata.block_vendor == expected_vendor, name
        assert stub.calls == 1, name
    else:
        assert res.error is None, f"{name}: {res.error}"
        assert res.metadata.block_kind == "none", name
        if expected_substr:
            assert expected_substr in (res.content or ""), name


# ---------------------------------------------------------------------------
# 54. Round 54: visible fragment links inside <code> and <pre>
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "html_body", "expected_vendor", "expected_substr"),
    [
        (
            "code_frag_link_px_explanation_none",
            '<code><a href="#px-captcha">PX</a></code><div id="px-captcha"><p>Explanation...</p></div>',
            "",
            "Explanation",
        ),
        (
            "pre_frag_link_px_explanation_none",
            '<pre><a href="#px-captcha">PX</a></pre><div id="px-captcha"><p>Explanation...</p></div>',
            "",
            "Explanation",
        ),
        (
            "code_frag_link_pct_encoded_px_explanation_none",
            '<code><a href="#px%2Dcaptcha">PX</a></code><div id="px-captcha"><p>Explanation...</p></div>',
            "",
            "Explanation",
        ),
        (
            "code_hidden_frag_link_does_not_suppress",
            '<code><a style="visibility:hidden" href="#px-captcha">PX</a></code><div id="px-captcha"><p>Explanation...</p></div>',
            "perimeterx",
            "",
        ),
        (
            "code_frag_link_data_sitekey_immune",
            '<code><a href="#px-captcha">PX</a></code><div id="px-captcha" data-sitekey="abc"></div>',
            "perimeterx",
            "",
        ),
        (
            "code_nested_widget_still_excluded",
            '<code><div id="px-captcha"></div></code><div id="other">ok</div>',
            "",
            "",
        ),
    ],
)
async def test_round54_fragment_links_inside_code_and_pre(
    name: str,
    html_body: str,
    expected_vendor: str,
    expected_substr: str,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"
    blk = classify_response_block(200, {"content-type": "text/html"}, body)
    assert blk.kind == expected_kind, f"{name}: {blk}"
    assert blk.vendor == expected_vendor, f"{name}: {blk}"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url="https://example.com/r54",
            final_url="https://example.com/r54",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one("https://example.com/r54")
    finally:
        await extractor.aclose()
    if expected_kind == "hard_challenge":
        assert res.error is not None, name
        assert "HTTP 200 from origin:" in res.error, name
        assert res.metadata.block_kind == "hard_challenge", name
        assert res.metadata.block_vendor == expected_vendor, name
        assert stub.calls == 1, name
    else:
        assert res.error is None, f"{name}: {res.error}"
        assert res.metadata.block_kind == "none", name
        if expected_substr:
            assert expected_substr in (res.content or ""), name


# ---------------------------------------------------------------------------
# 55. Round 55: fragment link resolution vs document URL & <base href>
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "doc_url", "html_body", "expected_vendor", "expected_substr"),
    [
        # Same-doc path/relative/absolute/protocol-relative/case-port links
        (
            "same_doc_code_root_path",
            "https://example.com/docs/guide",
            '<code><a href="/docs/guide#px-captcha">PX</a></code><div id="px-captcha"><p>Explanation...</p></div>',
            "",
            "Explanation",
        ),
        (
            "same_doc_pre_root_path",
            "https://example.com/docs/guide",
            '<pre><a href="/docs/guide#px-captcha">PX</a></pre><div id="px-captcha"><p>Explanation...</p></div>',
            "",
            "Explanation",
        ),
        (
            "same_doc_code_dot_relative",
            "https://example.com/docs/guide",
            '<code><a href="./guide#px-captcha">PX</a></code><div id="px-captcha"><p>Explanation...</p></div>',
            "",
            "Explanation",
        ),
        (
            "same_doc_code_absolute_url",
            "https://example.com/docs/guide",
            '<code><a href="https://example.com/docs/guide#px-captcha">PX</a></code><div id="px-captcha"><p>Explanation...</p></div>',
            "",
            "Explanation",
        ),
        (
            "same_doc_case_port_dotdot_pct_encoded",
            "https://example.com/docs/guide",
            '<a href="https://EXAMPLE.COM:443/docs/sub/../guide#px%2Dcaptcha">PX</a><div id="px-captcha"><p>Explanation...</p></div>',
            "",
            "Explanation",
        ),
        (
            "same_doc_protocol_relative",
            "https://example.com/docs/guide",
            '<a href="//example.com/docs/guide#px-captcha">PX</a><div id="px-captcha"><p>Explanation...</p></div>',
            "",
            "Explanation",
        ),
        # Cross-page links and query-string mismatch must NOT suppress
        (
            "cross_doc_path_other",
            "https://example.com/docs/guide",
            '<code><a href="/docs/other#px-captcha">PX</a></code><div id="px-captcha"><p>Explanation...</p></div>',
            "perimeterx",
            "",
        ),
        (
            "cross_doc_other_host",
            "https://example.com/docs/guide",
            '<code><a href="https://other.example/docs/guide#px-captcha">PX</a></code><div id="px-captcha"><p>Explanation...</p></div>',
            "perimeterx",
            "",
        ),
        (
            "query_mismatch_does_not_suppress",
            "https://example.com/docs/guide?v=2",
            '<a href="/docs/guide#px-captcha">PX</a><div id="px-captcha"><p>Explanation...</p></div>',
            "perimeterx",
            "",
        ),
        (
            "query_match_suppresses",
            "https://example.com/docs/guide?v=2",
            '<a href="?v=2#px-captcha">PX</a><div id="px-captcha"><p>Explanation...</p></div>',
            "",
            "Explanation",
        ),
        # <base href> contract (HTML5 §4.2.3)
        (
            "base_other_with_doc_url_hash_does_not_suppress",
            "https://example.com/docs/guide",
            '<base href="/docs/other"><a href="#px-captcha">PX</a><div id="px-captcha"><p>Explanation...</p></div>',
            "perimeterx",
            "",
        ),
        (
            "base_other_without_doc_url_hash_does_not_suppress",
            "",
            '<base href="/docs/other"><a href="#px-captcha">PX</a><div id="px-captcha"><p>Explanation...</p></div>',
            "perimeterx",
            "",
        ),
        (
            "base_other_explicit_doc_url_suppresses",
            "https://example.com/docs/guide",
            '<base href="/docs/other"><a href="/docs/guide#px-captcha">PX</a><div id="px-captcha"><p>Explanation...</p></div>',
            "",
            "Explanation",
        ),
        (
            "base_hash_top_with_doc_url_suppresses",
            "https://example.com/docs/guide",
            '<base href="#top"><a href="#px-captcha">PX</a><div id="px-captcha"><p>Explanation...</p></div>',
            "",
            "Explanation",
        ),
        (
            "base_hash_top_without_doc_url_suppresses",
            "",
            '<base href="#top"><a href="#px-captcha">PX</a><div id="px-captcha"><p>Explanation...</p></div>',
            "",
            "Explanation",
        ),
        (
            "base_target_only_does_not_freeze_before_base_href",
            "https://example.com/docs/guide",
            '<base target="_blank"><base href="/docs/other"><a href="#px-captcha">PX</a><div id="px-captcha"><p>Explanation...</p></div>',
            "perimeterx",
            "",
        ),
        (
            "first_base_href_wins",
            "https://example.com/docs/guide",
            '<base href="/docs/guide"><base href="/docs/other"><a href="#px-captcha">PX</a><div id="px-captcha"><p>Explanation...</p></div>',
            "",
            "Explanation",
        ),
        (
            "template_base_href_ignored",
            "https://example.com/docs/guide",
            '<template><base href="/docs/other"></template><a href="#px-captcha">PX</a><div id="px-captcha"><p>Explanation...</p></div>',
            "",
            "Explanation",
        ),
        (
            "javascript_base_href_ignored",
            "https://example.com/docs/guide",
            '<base href="javascript:alert(1)"><a href="#px-captcha">PX</a><div id="px-captcha"><p>Explanation...</p></div>',
            "",
            "Explanation",
        ),
        # Security controls preserved
        (
            "same_doc_link_data_sitekey_immune",
            "https://example.com/docs/guide",
            '<code><a href="/docs/guide#px-captcha">PX</a></code><div id="px-captcha" data-sitekey="abc"></div>',
            "perimeterx",
            "",
        ),
        (
            "same_doc_hidden_link_does_not_suppress",
            "https://example.com/docs/guide",
            '<code><a style="visibility:hidden" href="/docs/guide#px-captcha">PX</a></code><div id="px-captcha"><p>Explanation...</p></div>',
            "perimeterx",
            "",
        ),
    ],
)
async def test_round55_fragment_resolution_doc_url_and_base_href(
    name: str,
    doc_url: str,
    html_body: str,
    expected_vendor: str,
    expected_substr: str,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"
    blk = classify_response_block(200, {"content-type": "text/html"}, body, url=doc_url)
    assert blk.kind == expected_kind, f"{name}: {blk}"
    assert blk.vendor == expected_vendor, f"{name}: {blk}"

    if doc_url:
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url=doc_url,
                final_url=doc_url,
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html"},
                body=body,
                content_type="text/html",
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one(doc_url)
        finally:
            await extractor.aclose()
        if expected_kind == "hard_challenge":
            assert res.error is not None, name
            assert "HTTP 200 from origin:" in res.error, name
            assert res.metadata.block_kind == "hard_challenge", name
            assert res.metadata.block_vendor == expected_vendor, name
            assert stub.calls == 1, name
        else:
            assert res.error is None, f"{name}: {res.error}"
            assert res.metadata.block_kind == "none", name
            if expected_substr:
                assert expected_substr in (res.content or ""), name

# ---------------------------------------------------------------------------
# 56. Round 56: case-sensitive id/fragment, text fragments, active URL base
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "doc_url", "html_body", "expected_vendor", "expected_substr"),
    [
        # MEDIUM-1: case-sensitive HTML id vs fragment subtraction
        (
            "m1a_case_mismatch_upper_frag_lower_id",
            "https://example.com/docs/guide",
            '<a href="#PX-CAPTCHA">Help</a><p id="PX-CAPTCHA">Help</p><h1>Verify you are human</h1><div id="px-captcha"></div>',
            "perimeterx",
            "",
        ),
        (
            "m1b_case_mismatch_pct_encoded_upper_frag",
            "https://example.com/docs/guide",
            '<a href="#PX%2DCAPTCHA">Help</a><p id="PX-CAPTCHA">Help</p><h1>Verify you are human</h1><div id="px-captcha"></div>',
            "perimeterx",
            "",
        ),
        (
            "m1c_exact_upper_match_suppresses",
            "https://example.com/docs/guide",
            '<a href="#PX-CAPTCHA">Help</a><div id="PX-CAPTCHA"><p>Explanation...</p></div>',
            "",
            "Explanation",
        ),
        # MEDIUM-2: active URLs (form action, script src, iframe src) resolved against doc URL / <base href>
        (
            "m2a_relative_form_action_in_docs",
            "https://example.com/docs/guide",
            '<article>Read this guide before contacting support with questions.</article><form action="cdn-cgi/challenge-platform/feedback"><textarea name="feedback"></textarea></form>',
            "",
            "Read this guide",
        ),
        (
            "m2b_relative_script_src_in_docs",
            "https://example.com/docs/guide",
            '<h1>Security check</h1><script src="cdn-cgi/challenge-platform/test.js"></script>',
            "",
            "Security check",
        ),
        (
            "m2c_relative_iframe_src_in_docs",
            "https://example.com/docs/guide",
            '<h1>Security check</h1><iframe src="cdn-cgi/challenge-platform/test"></iframe>',
            "",
            "Security check",
        ),
        (
            "m2d_base_docs_with_doc_url",
            "https://example.com/page",
            '<base href="/docs/"><article>Read this guide before contacting support with questions.</article><form action="cdn-cgi/challenge-platform/feedback"><textarea name="feedback"></textarea></form>',
            "",
            "Read this guide",
        ),
        (
            "m2d_base_docs_without_doc_url",
            "",
            '<base href="/docs/"><article>Read this guide before contacting support with questions.</article><form action="cdn-cgi/challenge-platform/feedback"><textarea name="feedback"></textarea></form>',
            "",
            "Read this guide",
        ),
        (
            "m2e_parent_dir_form_action_resolves_to_root",
            "https://example.com/docs/guide",
            '<form action="../cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></form>',
            "cloudflare",
            "",
        ),
        (
            "m2e_root_relative_form_action_flagged",
            "https://example.com/docs/guide",
            '<form action="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></form>',
            "cloudflare",
            "",
        ),
        (
            "m2e_relative_from_root_flagged",
            "https://example.com/page",
            '<form action="cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></form>',
            "cloudflare",
            "",
        ),
        # LOW-1: W3C Text Fragment directives (:~:) stripped before recording fragment targets
        (
            "l1a_text_fragment_directive_suppresses",
            "https://example.com/docs/guide",
            '<a href="#px-captcha:~:text=Explanation">PX</a><div id="px-captcha"><p>Explanation...</p></div>',
            "",
            "Explanation",
        ),
        (
            "l1b_text_fragment_pct_encoded_with_path",
            "https://example.com/docs/guide",
            '<a href="/docs/guide#px%2Dcaptcha:~:text=Explanation">PX</a><div id="px-captcha"><p>Explanation...</p></div>',
            "",
            "Explanation",
        ),
        (
            "l1c_pure_text_fragment_no_element_id",
            "https://example.com/docs/guide",
            '<a href="#:~:text=px-captcha">PX</a><h1>Verify you are human</h1><div id="px-captcha"></div>',
            "perimeterx",
            "",
        ),
        (
            "l1d_case_mismatch_with_text_fragment",
            "https://example.com/docs/guide",
            '<a href="#PX-CAPTCHA:~:text=Explanation">PX</a><p id="PX-CAPTCHA">PX</p><h1>Verify you are human</h1><div id="px-captcha"></div>',
            "perimeterx",
            "",
        ),
    ],
)
async def test_round56_case_sensitive_ids_text_fragments_and_active_url_base(
    name: str,
    doc_url: str,
    html_body: str,
    expected_vendor: str,
    expected_substr: str,
) -> None:
    body = html_body.encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"
    blk = classify_response_block(200, {"content-type": "text/html"}, body, url=doc_url)
    assert blk.kind == expected_kind, f"{name}: {blk}"
    assert blk.vendor == expected_vendor, f"{name}: {blk}"

    if doc_url:
        stub = _StubAdaptiveTransport(
            FetchResponse(
                requested_url=doc_url,
                final_url=doc_url,
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html"},
                body=body,
                content_type="text/html",
                profile="chrome136",
                transport="curl_cffi",
            )
        )
        extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
        try:
            res = await extractor.extract_one(doc_url)
        finally:
            await extractor.aclose()
        if expected_kind == "hard_challenge":
            assert res.error is not None, name
            assert "HTTP 200 from origin:" in res.error, name
            assert res.metadata.block_kind == "hard_challenge", name
            assert res.metadata.block_vendor == expected_vendor, name
            assert stub.calls == 1, name
        else:
            assert res.error is None, f"{name}: {res.error}"
            assert res.metadata.block_kind == "none", name
            if expected_substr:
                assert expected_substr in (res.content or ""), name


@pytest.mark.parametrize(
    ("name", "doc_url", "html", "expected_vendor", "expected_substr"),
    [
        # MEDIUM-1: pre-filter considers document URL (including percent-encoded hostnames)
        (
            "m1_url_cf_relative_form",
            "https://example.com/cdn-cgi/challenge-platform/view",
            '<h1>Security check</h1><form action="step"></form>',
            "cloudflare",
            "",
        ),
        (
            "m1_url_cf_relative_script",
            "https://example.com/cdn-cgi/challenge-platform/view",
            '<h1>Security check</h1><script src="step.js"></script>',
            "cloudflare",
            "",
        ),
        (
            "m1_url_cf_relative_iframe",
            "https://example.com/cdn-cgi/challenge-platform/view",
            '<h1>Security check</h1><iframe src="step"></iframe>',
            "cloudflare",
            "",
        ),
        (
            "m1_url_datadome_relative_iframe",
            "https://geo.captcha-delivery.com/captcha/",
            '<h1>Security check</h1><iframe src="frame.html"></iframe>',
            "datadome",
            "",
        ),
        (
            "m1_url_hcaptcha_relative_script",
            "https://hcaptcha.com/1/",
            '<h1>Security check</h1><script src="api.js"></script>',
            "hcaptcha",
            "",
        ),
        (
            "m1_url_pct_encoded_datadome_host",
            "https://geo.%63aptcha-delivery.com/view",
            '<h1>Security check</h1><script src="x.js"></script>',
            "datadome",
            "",
        ),
        (
            "m1_url_cf_jsd_negative_control",
            "https://example.com/cdn-cgi/challenge-platform/view",
            '<h1>Security check</h1><script src="jsd/main.js"></script>',
            "",
            "Security check",
        ),
        # MEDIUM-2: unresolved relative URL with opaque active_base returns "" (never raw relative)
        (
            "m2_base_about_blank_relative_form",
            "https://example.com/docs/guide",
            '<base href="about:blank"><article>Read this guide before asking for help.</article><form action="cdn-cgi/challenge-platform/feedback"><textarea></textarea></form>',
            "",
            "Read this guide",
        ),
        (
            "m2_base_mailto_relative_form",
            "https://example.com/docs/guide",
            '<base href="mailto:help@example.com"><article>Read this guide before asking for help.</article><form action="cdn-cgi/challenge-platform/feedback"><textarea></textarea></form>',
            "",
            "Read this guide",
        ),
        (
            "m2_base_about_blank_relative_script",
            "https://example.com/docs/guide",
            '<base href="about:blank"><h1>Security check</h1><script src="cdn-cgi/challenge-platform/feedback.js"></script>',
            "",
            "Security check",
        ),
        (
            "m2_base_mailto_relative_script",
            "https://example.com/docs/guide",
            '<base href="mailto:help@example.com"><h1>Security check</h1><script src="cdn-cgi/challenge-platform/feedback.js"></script>',
            "",
            "Security check",
        ),
        (
            "m2_base_about_blank_relative_iframe",
            "https://example.com/docs/guide",
            '<base href="about:blank"><h1>Security check</h1><iframe src="cdn-cgi/challenge-platform/feedback"></iframe>',
            "",
            "Security check",
        ),
        (
            "m2_base_mailto_relative_iframe",
            "https://example.com/docs/guide",
            '<base href="mailto:help@example.com"><h1>Security check</h1><iframe src="cdn-cgi/challenge-platform/feedback"></iframe>',
            "",
            "Security check",
        ),
        (
            "m2_base_about_blank_absolute_form_positive",
            "https://example.com/docs/guide",
            '<base href="about:blank"><article>Read this guide before asking for help.</article><form action="https://example.com/cdn-cgi/challenge-platform/step"></form>',
            "cloudflare",
            "",
        ),
        # LOW-1: document-order <base href> for <script> and <iframe>
        (
            "l1_script_before_base_ignored",
            "https://example.com/docs/guide",
            '<head><script src="cdn-cgi/challenge-platform/check.js"></script><base href="/"></head><body><h1>Security check</h1></body>',
            "",
            "Security check",
        ),
        (
            "l1_iframe_before_base_ignored",
            "https://example.com/docs/guide",
            '<head><iframe src="cdn-cgi/challenge-platform/check"></iframe><base href="/"></head><body><h1>Security check</h1></body>',
            "",
            "Security check",
        ),
        (
            "l1_base_before_script_flagged",
            "https://example.com/docs/guide",
            '<head><base href="/"><script src="cdn-cgi/challenge-platform/check.js"></script></head><body><h1>Security check</h1></body>',
            "cloudflare",
            "",
        ),
        (
            "l1_hidden_head_base_before_script_flagged",
            "https://example.com/docs/guide",
            '<head hidden><base href="/"></head><body><h1>Security check</h1><script src="cdn-cgi/challenge-platform/check.js"></script></body>',
            "cloudflare",
            "",
        ),
        # LOW-2: parenthesized AwsWafCaptcha.renderCaptcha invocations
        (
            "l2_aws_direct_call",
            "https://example.com/",
            "<h1>Human verification</h1><script>AwsWafCaptcha.renderCaptcha(el);</script>",
            "aws_waf",
            "",
        ),
        (
            "l2_aws_paren_callee",
            "https://example.com/",
            "<h1>Human verification</h1><script>(AwsWafCaptcha.renderCaptcha)(el);</script>",
            "aws_waf",
            "",
        ),
        (
            "l2_aws_paren_recv",
            "https://example.com/",
            "<h1>Human verification</h1><script>(AwsWafCaptcha).renderCaptcha(el);</script>",
            "aws_waf",
            "",
        ),
        (
            "l2_aws_nested_parens",
            "https://example.com/",
            "<h1>Human verification</h1><script>((AwsWafCaptcha).renderCaptcha)(el);</script>",
            "aws_waf",
            "",
        ),
        (
            "l2_aws_window_paren_recv",
            "https://example.com/",
            "<h1>Human verification</h1><script>(window.AwsWafCaptcha).renderCaptcha(el);</script>",
            "aws_waf",
            "",
        ),
        (
            "l2_aws_optional_chain_parens",
            "https://example.com/",
            "<h1>Human verification</h1><script>(AwsWafCaptcha?.renderCaptcha)?.(el);</script>",
            "aws_waf",
            "",
        ),
        (
            "l2_aws_if_stmt_paren_callee",
            "https://example.com/",
            "<h1>Human verification</h1><script>if (ready) (AwsWafCaptcha.renderCaptcha)(el);</script>",
            "aws_waf",
            "",
        ),
        (
            "l2_aws_reference_only_none",
            "https://example.com/",
            "<h1>Human verification</h1><script>const fn = AwsWafCaptcha.renderCaptcha;</script>",
            "",
            "Human verification",
        ),
        (
            "l2_aws_if_cond_truthy_none",
            "https://example.com/",
            "<h1>Human verification</h1><script>if (AwsWafCaptcha.renderCaptcha) (foo());</script>",
            "",
            "Human verification",
        ),
        (
            "l2_aws_arg_call_none",
            "https://example.com/",
            "<h1>Human verification</h1><script>foo(AwsWafCaptcha.renderCaptcha)(el);</script>",
            "",
            "Human verification",
        ),
        (
            "l2_aws_nested_arg_call_none",
            "https://example.com/",
            "<h1>Human verification</h1><script>foo((AwsWafCaptcha.renderCaptcha))(el);</script>",
            "",
            "Human verification",
        ),
        (
            "l2_aws_member_return_call_none",
            "https://example.com/",
            "<h1>Human verification</h1><script>obj.return(AwsWafCaptcha.renderCaptcha)(el);</script>",
            "",
            "Human verification",
        ),
    ],
)
@pytest.mark.asyncio
async def test_round57_http200_url_base_and_aws_waf(
    name: str,
    doc_url: str,
    html: str,
    expected_vendor: str,
    expected_substr: str,
) -> None:
    body = html.encode("utf-8")
    expected_kind = "hard_challenge" if expected_vendor else "none"
    block = classify_response_block(200, {"content-type": "text/html"}, body, url=doc_url)
    assert block.kind == expected_kind, f"{name}: {block}"
    assert block.vendor == expected_vendor, f"{name}: {block}"

    request_url = "https://example.com/start" if "%" in doc_url else doc_url
    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url=request_url,
            final_url=doc_url,
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one(request_url)
    finally:
        await extractor.aclose()
    if expected_kind == "hard_challenge":
        assert res.error is not None, name
        assert "HTTP 200 from origin:" in res.error, name
        assert res.metadata.block_kind == "hard_challenge", name
        assert res.metadata.block_vendor == expected_vendor, name
        assert stub.calls == 1, name
    else:
        assert res.error is None, f"{name}: {res.error}"
        assert res.metadata.block_kind == "none", name
        if expected_substr:
            assert expected_substr in (res.content or ""), name


def test_round57_stdlib_opaque_base_and_pdf_bom_units() -> None:
    # MEDIUM-2 stdlib fallback parity when ada_url is unavailable
    assert policy._resolve_active_url("cdn-cgi/challenge-platform/feedback", "about:blank", None) == ""
    assert policy._resolve_active_url("cdn-cgi/challenge-platform/feedback", "mailto:help@example.com", None) == ""
    assert policy._resolve_active_url("#frag", "about:blank", None) == "about:blank#frag"

    # LOW-3 exact 3-byte UTF-8 BOM stripping (not individual bytes)
    assert is_pdf_magic_prefix(b"\xbb%PDF-1.7 is an example") is False
    assert is_pdf_magic_prefix(b"\xbf%PDF-1.7 is an example") is False
    assert is_pdf_magic_prefix(b"\xef%PDF-1.7") is False
    assert is_pdf_magic_prefix(b"\xef\xbb%PDF-1.7") is False
    assert is_pdf_magic_prefix(b"\xef\xbb\xbf%PDF-1.7") is True
    assert is_pdf_magic_prefix(b"\xef\xbb\xbf \r\n%PDF-1.7") is True

    assert policy.cannot_be_pdf_magic_prefix(b"\xef") is False
    assert policy.cannot_be_pdf_magic_prefix(b"\xef\xbb") is False
    assert policy.cannot_be_pdf_magic_prefix(b"\xef\xbb\xbf") is False
    assert policy.cannot_be_pdf_magic_prefix(b"\xef\xbb\xbf %P") is False
    assert policy.cannot_be_pdf_magic_prefix(b"\xbb%PDF-1.7") is True
    assert policy.cannot_be_pdf_magic_prefix(b"\xbf%PDF-1.7") is True
    assert policy.cannot_be_pdf_magic_prefix(b"\xef\xbbX") is True


@pytest.mark.asyncio
async def test_round57_pdf_bom_extract_and_1byte_stream() -> None:
    doc_url = "https://example.com/note.txt"
    text_body = b"\xbb%PDF-1.7 is an example"
    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url=doc_url,
            final_url=doc_url,
            status_code=200,
            reason="OK",
            headers={"content-type": "text/plain; charset=windows-1252"},
            body=text_body,
            content_type="text/plain; charset=windows-1252",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one(doc_url)
    finally:
        await extractor.aclose()
    assert res.error is None, res.error
    assert "%PDF-1.7 is an example" in (res.content or "")

    pdf_body = b"\xef\xbb\xbf%PDF-1.7\n1 0 obj\n<<>>\nendobj\n" + b"a" * 1200
    cfg = _make_small_limit_config(max_html_bytes=64, max_pdf_bytes=4096, enable_pdf=True)
    header_policy = _evaluate_response_headers(200, {"content-type": "application/octet-stream"}, cfg)
    rsp = _FakeStreamResponse(_split_chunks(pdf_body, 1))
    transport = CurlCffiTransport()
    try:
        data = await transport._read_stream_bounded(
            rsp,
            config=cfg,
            status_code=200,
            header_policy=header_policy,
            deadline=time.monotonic() + 5.0,
            proxy_url=None,
            is_cancelled=None,
        )
    finally:
        await transport.aclose()
    assert data == pdf_body
    assert is_pdf_magic_prefix(data) is True
    assert rsp.iter_closed is True


# ---------------------------------------------------------------------------
# 58. Round 58: JSON url guard, percent-decoded casing, no-base URL norm, lexer parens
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "headers", "doc_url", "body", "expected_vendor", "expected_substr"),
    [
        # MEDIUM-1: JSON bypass guard respects url candidate
        (
            "m1_json_obj_url_cf_none",
            {},
            "https://example.com/cdn-cgi/challenge-platform/view",
            b'{"html":"<form action=step></form>"}',
            "",
            "action=step",
        ),
        (
            "m1_json_arr_url_cf_none",
            {},
            "https://example.com/cdn-cgi/challenge-platform/view",
            b'["<form action=step></form>"]',
            "",
            "action=step",
        ),
        (
            "m1_json_str_url_cf_none",
            {},
            "https://example.com/cdn-cgi/challenge-platform/view",
            b'"<form action=step></form>"',
            "",
            "action=step",
        ),
        (
            "m1_json_pct_upper_url_datadome_none",
            {},
            "https://geo.%43aptcha-delivery.com/view",
            b'{"html":"<script src=x.js></script>"}',
            "",
            "src=x.js",
        ),
        (
            "m1_json_cf_mitigated_header_positive",
            {"cf-mitigated": "challenge"},
            "https://example.com/cdn-cgi/challenge-platform/view",
            b'{"html":"<form action=step></form>"}',
            "cloudflare",
            "",
        ),
        # LOW-1: lowercase after unquote()
        (
            "l1_body_pct_upper_datadome",
            {"content-type": "text/html"},
            "https://example.com/",
            b'<script src="https://geo.%43aptcha-delivery.com/view"></script>',
            "datadome",
            "",
        ),
        (
            "l1_url_pct_upper_datadome",
            {"content-type": "text/html"},
            "https://geo.%43aptcha-delivery.com/view",
            b'<script src="x.js"></script>',
            "datadome",
            "",
        ),
        # LOW-2: normalize absolute and scheme-relative active URLs without doc_url
        (
            "l2_no_url_pct_lower_datadome",
            {},
            "",
            b'<script src="https://geo.%63aptcha-delivery.com/view"></script>',
            "datadome",
            "",
        ),
        (
            "l2_no_url_pct_upper_datadome",
            {},
            "",
            b'<script src="https://geo.%43aptcha-delivery.com/view"></script>',
            "datadome",
            "",
        ),
        (
            "l2_no_url_scheme_rel_pct_upper_datadome",
            {},
            "",
            b'<script src="//geo.%43aptcha-delivery.com/view"></script>',
            "datadome",
            "",
        ),
        # LOW-3: exact lexer-backed grouping parens for contextual keywords
        (
            "l3_of_call_classic_none",
            {"content-type": "text/html"},
            "https://example.com/",
            b"<h1>Human verification</h1><script>const of = x => y => y; of(AwsWafCaptcha.renderCaptcha)(el);</script>",
            "",
            "Human verification",
        ),
        (
            "l3_await_call_classic_none",
            {"content-type": "text/html"},
            "https://example.com/",
            b"<h1>Human verification</h1><script>function await(x){return y=>y;} await(AwsWafCaptcha.renderCaptcha)(el);</script>",
            "",
            "Human verification",
        ),
        (
            "l3_yield_call_classic_none",
            {"content-type": "text/html"},
            "https://example.com/",
            b"<h1>Human verification</h1><script>function yield(x){return y=>y;} yield(AwsWafCaptcha.renderCaptcha)(el);</script>",
            "",
            "Human verification",
        ),
        (
            "l3_await_async_fn_positive",
            {"content-type": "text/html"},
            "https://example.com/",
            b"<h1>Human verification</h1><script>async function f(){ await (AwsWafCaptcha.renderCaptcha)(el); }</script>",
            "aws_waf",
            "",
        ),
        (
            "l3_await_module_script_positive",
            {"content-type": "text/html"},
            "https://example.com/",
            b'<h1>Human verification</h1><script type="module">await (AwsWafCaptcha.renderCaptcha)(el);</script>',
            "aws_waf",
            "",
        ),
        (
            "l3_yield_generator_positive",
            {"content-type": "text/html"},
            "https://example.com/",
            b"<h1>Human verification</h1><script>function* g(){ yield (AwsWafCaptcha.renderCaptcha)(el); }</script>",
            "aws_waf",
            "",
        ),
        # LOW-4: template literal interpolation grouping paren
        (
            "l4_template_expr_grouping_paren",
            {"content-type": "text/html"},
            "https://example.com/",
            b"<h1>Human verification</h1><script>const msg = `${(AwsWafCaptcha.renderCaptcha)(el)}`;</script>",
            "aws_waf",
            "",
        ),
        # LOW-5: member-chain parens, comma sequence expressions, negative controls, Unicode offset
        (
            "l5_paren_window_member_chain",
            {"content-type": "text/html"},
            "https://example.com/",
            b"<h1>Human verification</h1><script>((window).AwsWafCaptcha.renderCaptcha)(el);</script>",
            "aws_waf",
            "",
        ),
        (
            "l5_call_receiver_member_chain",
            {"content-type": "text/html"},
            "https://example.com/",
            b"<h1>Human verification</h1><script>(getWin().AwsWafCaptcha.renderCaptcha)(el);</script>",
            "aws_waf",
            "",
        ),
        (
            "l5_subscript_receiver_member_chain",
            {"content-type": "text/html"},
            "https://example.com/",
            b'<h1>Human verification</h1><script>(window["self"].AwsWafCaptcha.renderCaptcha)(el);</script>',
            "aws_waf",
            "",
        ),
        (
            "l5_comma_seq_callee",
            {"content-type": "text/html"},
            "https://example.com/",
            b"<h1>Human verification</h1><script>(0, AwsWafCaptcha.renderCaptcha)(el);</script>",
            "aws_waf",
            "",
        ),
        (
            "l5_comma_seq_paren_window",
            {"content-type": "text/html"},
            "https://example.com/",
            b"<h1>Human verification</h1><script>(0, (window).AwsWafCaptcha.renderCaptcha)(el);</script>",
            "aws_waf",
            "",
        ),
        (
            "l5_comma_seq_recv",
            {"content-type": "text/html"},
            "https://example.com/",
            b"<h1>Human verification</h1><script>(0, AwsWafCaptcha).renderCaptcha(el);</script>",
            "aws_waf",
            "",
        ),
        (
            "l5_foo_comma_arg_none",
            {"content-type": "text/html"},
            "https://example.com/",
            b"<h1>Human verification</h1><script>foo(0, AwsWafCaptcha.renderCaptcha)(el);</script>",
            "",
            "Human verification",
        ),
        (
            "l5_plus_expr_none",
            {"content-type": "text/html"},
            "https://example.com/",
            b"<h1>Human verification</h1><script>(x + AwsWafCaptcha.renderCaptcha)(el);</script>",
            "",
            "Human verification",
        ),
        (
            "l5_unicode_dotted_i_paren_indices",
            {"content-type": "text/html"},
            "https://example.com/",
            "<h1>Human verification</h1><script>const İ = 1; (AwsWafCaptcha.renderCaptcha)(el);</script>".encode(),
            "aws_waf",
            "",
        ),
    ],
)
@pytest.mark.asyncio
async def test_round58_json_url_norm_and_lexer_parens(
    name: str,
    headers: dict[str, str],
    doc_url: str,
    body: bytes,
    expected_vendor: str,
    expected_substr: str,
) -> None:
    expected_kind = "hard_challenge" if expected_vendor else "none"
    block = (
        classify_response_block(200, headers, body)
        if not doc_url
        else classify_response_block(200, headers, body, url=doc_url)
    )
    assert block.kind == expected_kind, f"{name}: {block}"
    assert block.vendor == expected_vendor, f"{name}: {block}"

    final_url = doc_url or "https://example.com/page"
    request_url = "https://example.com/start" if "%" in final_url else final_url
    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url=request_url,
            final_url=final_url,
            status_code=200,
            reason="OK",
            headers=headers,
            body=body,
            content_type=headers.get("content-type", ""),
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one(request_url)
    finally:
        await extractor.aclose()
    if expected_kind == "hard_challenge":
        assert res.error is not None, name
        assert "HTTP 200 from origin:" in res.error, name
        assert res.metadata.block_kind == "hard_challenge", name
        assert res.metadata.block_vendor == expected_vendor, name
        assert stub.calls == 1, name
    else:
        assert res.error is None, f"{name}: {res.error}"
        assert res.metadata.block_kind == "none", name
        if expected_substr:
            target = (res.raw_html or "") if name.startswith("m1_json_") else (res.content or "")
            assert expected_substr in target, name


def test_round58_stdlib_active_url_normalization_parity() -> None:
    assert (
        policy._resolve_active_url("https://geo.%43aptcha-delivery.com/view", "", None)
        == "https://geo.captcha-delivery.com/view"
    )
    assert (
        policy._resolve_active_url("https://geo.%63aptcha-delivery.com/view", "", None)
        == "https://geo.captcha-delivery.com/view"
    )
    assert (
        policy._resolve_active_url("//geo.%43aptcha-delivery.com/view", "", None)
        == "https://geo.captcha-delivery.com/view"
    )
    assert (
        policy._resolve_active_url("/CDN-CGI/Challenge-Platform/X", "", None)
        == "/cdn-cgi/challenge-platform/x"
    )


# ---------------------------------------------------------------------------
# 59. Round 59: explicit headers pre-abort, AWS WAF arrows/ternaries, JSON fast path
# ---------------------------------------------------------------------------


_ROUND59_EXPLICIT_HEADER_CASES = [
    (
        "cf_octet_stream",
        {"cf-mitigated": "challenge", "Content-Type": "application/octet-stream"},
        b"{}",
        "cloudflare",
    ),
    (
        "aws_waf_image_png_empty",
        {"x-amzn-waf-action": "captcha", "Content-Type": "image/png"},
        b"",
        "aws_waf",
    ),
    (
        "cf_html_gif_magic",
        {"cf-mitigated": "challenge", "Content-Type": "text/html"},
        b"GIF89a\x01\x00\x01\x00\x00\x00\x00;",
        "cloudflare",
    ),
    (
        "cf_octet_oversize_cl",
        {
            "cf-mitigated": "challenge",
            "Content-Type": "application/octet-stream",
            "Content-Length": "99999999",
        },
        b"{}",
        "cloudflare",
    ),
]


@pytest.mark.parametrize(("name", "resp_headers", "body", "expected_vendor"), _ROUND59_EXPLICIT_HEADER_CASES)
@pytest.mark.asyncio
async def test_round59_explicit_challenge_headers_curl_cffi_e2e(
    make_server,
    name: str,
    resp_headers: dict[str, str],
    body: bytes,
    expected_vendor: str,
) -> None:
    def handler(req: BaseHTTPRequestHandler) -> None:
        req.send_response(200)
        for k, v in resp_headers.items():
            req.send_header(k, v)
        req.send_header("Connection", "close")
        req.end_headers()
        if body:
            req.wfile.write(body)
            req.wfile.flush()

    srv = make_server(handler)
    cfg = _make_small_limit_config(
        max_html_bytes=128,
        max_pdf_bytes=256,
        enable_pdf=True,
    )
    cffi = CurlCffiTransport()
    extractor = TlsExtractor(config=cfg, transport=cffi)
    try:
        res = await extractor.extract_one(f"{srv.base_url}/challenge")
    finally:
        await extractor.aclose()
        await cffi.aclose()
    assert cffi.active_loops() == []
    assert res.error is not None, name
    assert "HTTP 200 from origin:" in res.error, f"{name}: {res.error}"
    assert "BinaryContentAbortedError" not in res.error, f"{name}: {res.error}"
    assert "ResponseTooLargeError" not in res.error, f"{name}: {res.error}"
    assert res.metadata.status_code == 200, name
    assert res.metadata.block_kind == "hard_challenge", name
    assert res.metadata.block_vendor == expected_vendor, name


@pytest.mark.parametrize(("name", "resp_headers", "body", "expected_vendor"), _ROUND59_EXPLICIT_HEADER_CASES)
@pytest.mark.asyncio
async def test_round59_explicit_challenge_headers_impersonate_e2e(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    name: str,
    resp_headers: dict[str, str],
    body: bytes,
    expected_vendor: str,
) -> None:
    created: list[_FakeProc] = []

    async def fake_exec(*argv: str, **kwargs: Any) -> _FakeProc:
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        hdr_lines = ["HTTP/1.1 200 OK", *(f"{k}: {v}" for k, v in resp_headers.items())]
        hdr_path.write_bytes(("\r\n".join(hdr_lines) + "\r\n\r\n").encode("latin-1"))
        proc = _FakeProc([body] if body else [])
        created.append(proc)
        return proc

    with monkeypatch.context() as mp:
        mp.setattr(asyncio, "create_subprocess_exec", fake_exec)
        cfg = _make_small_limit_config(
            max_html_bytes=128,
            max_pdf_bytes=256,
            enable_pdf=True,
        )
        adapter = CurlImpersonateTransport(binary_path=str(_make_fake_curl_bin(tmp_path)))
        extractor = TlsExtractor(config=cfg, transport=adapter)
        try:
            res = await extractor.extract_one("http://127.0.0.1:80/challenge")
        finally:
            await extractor.aclose()

    assert len(created) == 1, name
    assert created[0].killed is True, name
    assert res.error is not None, name
    assert "HTTP 200 from origin:" in res.error, f"{name}: {res.error}"
    assert "BinaryContentAbortedError" not in res.error, f"{name}: {res.error}"
    assert "ResponseTooLargeError" not in res.error, f"{name}: {res.error}"
    assert res.metadata.status_code == 200, name
    assert res.metadata.block_kind == "hard_challenge", name
    assert res.metadata.block_vendor == expected_vendor, name


@pytest.mark.parametrize(
    ("name", "js_body", "expected_vendor"),
    [
        ("l2_arrow_and_iife_none", "(x => x && AwsWafCaptcha.renderCaptcha)(true);", ""),
        ("l2_arrow_ternary_iife_none", "(x => x ? null : AwsWafCaptcha.renderCaptcha)(false);", ""),
        ("l2_arrow_paren_ref_none", "(x => (AwsWafCaptcha.renderCaptcha))(true);", ""),
        ("l2_arrow_comma_ref_none", "(x => (0, AwsWafCaptcha.renderCaptcha))(true);", ""),
        ("l2_arrow_ternary_true_ref_none", "(x => true ? AwsWafCaptcha.renderCaptcha : fallback)(true);", ""),
        ("l2_ternary_comma_seq_none", "(true ? AwsWafCaptcha.renderCaptcha : fallback, other)(el);", ""),
        ("l2_logical_then_ternary_none", "(AwsWafCaptcha.renderCaptcha || fallback ? a : b)(el);", ""),
        ("l3_ternary_true_call", "(true ? AwsWafCaptcha.renderCaptcha : fallback)(el);", "aws_waf"),
        ("l3_ternary_false_call", "(false ? fallback : AwsWafCaptcha.renderCaptcha)(el);", "aws_waf"),
        ("l3_assign_call", "(handler = AwsWafCaptcha.renderCaptcha)(el);", "aws_waf"),
        ("l3_logical_or_assign_call", "(handler ||= AwsWafCaptcha.renderCaptcha)(el);", "aws_waf"),
        ("l3_logical_or_lhs_call", "(AwsWafCaptcha.renderCaptcha || fallback)(el);", "aws_waf"),
        ("l3_nullish_lhs_call", "(AwsWafCaptcha.renderCaptcha ?? fallback)(el);", "aws_waf"),
        ("l3_comma_after_arrow_call", "(() => 1, AwsWafCaptcha.renderCaptcha)(el);", "aws_waf"),
        ("l3_arrow_direct_inner_call", "(x => (AwsWafCaptcha.renderCaptcha)(el))(true);", "aws_waf"),
        ("l3_ternary_true_arrow_alt_call", "(true ? AwsWafCaptcha.renderCaptcha : x => x)(el);", "aws_waf"),
    ],
)
@pytest.mark.asyncio
async def test_round59_aws_waf_arrow_ternary_and_assign(
    name: str,
    js_body: str,
    expected_vendor: str,
) -> None:
    doc_url = "https://example.com/"
    body = f"<h1>Human verification</h1><script>{js_body}</script>".encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"
    block = classify_response_block(200, {"content-type": "text/html"}, body, url=doc_url)
    assert block.kind == expected_kind, f"{name}: {block}"
    assert block.vendor == expected_vendor, f"{name}: {block}"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url=doc_url,
            final_url=doc_url,
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one(doc_url)
    finally:
        await extractor.aclose()
    if expected_kind == "hard_challenge":
        assert res.error is not None, name
        assert "HTTP 200 from origin:" in res.error, name
        assert res.metadata.block_kind == "hard_challenge", name
        assert res.metadata.block_vendor == expected_vendor, name
        assert stub.calls == 1, name
    else:
        assert res.error is None, f"{name}: {res.error}"
        assert res.metadata.block_kind == "none", name
        assert "Human verification" in (res.content or ""), name


# ---------------------------------------------------------------------------
# 60. Round 60: pre-body stream error/stall header recovery & AWS WAF ternary/optional
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "raw_response", "expected_vendor"),
    [
        (
            "cf_premature_close_oversize_cl",
            (
                b"HTTP/1.1 200 OK\r\n"
                b"cf-mitigated: challenge\r\n"
                b"Content-Type: application/octet-stream\r\n"
                b"Content-Length: 99999999\r\n"
                b"Connection: close\r\n\r\n"
            ),
            "cloudflare",
        ),
        (
            "aws_waf_premature_close_oversize_cl",
            (
                b"HTTP/1.1 200 OK\r\n"
                b"x-amzn-waf-action: captcha\r\n"
                b"Content-Type: image/png\r\n"
                b"Content-Length: 99999999\r\n"
                b"Connection: close\r\n\r\n"
            ),
            "aws_waf",
        ),
    ],
)
@pytest.mark.asyncio
async def test_round60_curl_cffi_pre_body_close_recovers_challenge(
    name: str,
    raw_response: bytes,
    expected_vendor: str,
) -> None:
    from contextlib import AsyncExitStack, suppress

    calls = 0
    stop_event = threading.Event()
    async with AsyncExitStack() as stack:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        stack.callback(sock.close)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.listen(4)

        def serve() -> None:
            nonlocal calls
            sock.settimeout(0.1)
            while not stop_event.is_set():
                try:
                    conn, _ = sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                calls += 1
                try:
                    conn.recv(4096)
                    conn.sendall(raw_response)
                except OSError:
                    pass
                finally:
                    conn.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()

        def _stop_server() -> None:
            stop_event.set()
            with suppress(OSError):
                sock.close()
            thread.join(timeout=2.0)

        stack.callback(_stop_server)
        cfg = _make_config(max_retries=1, read_timeout_s=2.0, total_timeout_s=5.0)
        cffi = CurlCffiTransport()
        stack.push_async_callback(cffi.aclose)
        extractor = TlsExtractor(config=cfg, transport=cffi)
        stack.push_async_callback(extractor.aclose)
        res = await extractor.extract_one(f"http://127.0.0.1:{port}/challenge")
    assert cffi.active_loops() == []

    assert calls == 1, name
    assert res.error is not None, name
    assert "HTTP 200 from origin:" in res.error, f"{name}: {res.error}"
    assert res.metadata.status_code == 200, name
    assert res.metadata.block_kind == "hard_challenge", name
    assert res.metadata.block_vendor == expected_vendor, name


class _StallingChunkStream:
    def __init__(self, delay_s: float = 5.0, killed_event: asyncio.Event | None = None) -> None:
        self._delay_s = delay_s
        self._killed_event = killed_event
        self.reads = 0

    async def read(self, n: int = -1) -> bytes:
        self.reads += 1
        if self._killed_event is None:
            await asyncio.sleep(self._delay_s)
            return b""
        try:
            await asyncio.wait_for(self._killed_event.wait(), timeout=self._delay_s)
        except TimeoutError:
            pass
        return b""


class _StallingFakeProc:
    def __init__(self, *, returncode: int = -9, delay_s: float = 5.0) -> None:
        self._killed_event = asyncio.Event()
        self.stdout = _StallingChunkStream(delay_s=delay_s, killed_event=self._killed_event)
        self.stderr = _FakeChunkStream([])
        self._final_rc = returncode
        self.returncode: int | None = None
        self.killed = False

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9
        self._killed_event.set()

    async def wait(self) -> int:
        if self.returncode is None:
            self.returncode = self._final_rc
        return self.returncode


@pytest.mark.asyncio
async def test_round60_impersonate_eof_rc18_and_stalled_stdout(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    bin_path = str(_make_fake_curl_bin(tmp_path))

    # (a) Empty EOF + curl exit code 18 with explicit challenge headers flushed at EOF
    created_rc18: list[_FakeProc] = []

    class _WriteOnEOFStream:
        def __init__(self, target: Path) -> None:
            self._target = target

        async def read(self, n: int = -1) -> bytes:
            self._target.write_bytes((
"HTTP/1.1 200 OK\r\n"
                "cf-mitigated: challenge\r\n"
                "Content-Type: application/octet-stream\r\n"
                "Content-Length: 99999999\r\n\r\n"
).encode("latin-1"))
            return b""

    async def fake_exec_rc18(*argv: str, **kwargs: Any) -> _FakeProc:
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        proc = _FakeProc([], returncode=18)
        proc.stdout = _WriteOnEOFStream(hdr_path)  # type: ignore[assignment]
        created_rc18.append(proc)
        return proc

    with monkeypatch.context() as mp:
        mp.setattr(asyncio, "create_subprocess_exec", fake_exec_rc18)
        cfg = _make_config(max_retries=1, read_timeout_s=0.5, total_timeout_s=2.0)
        extractor = TlsExtractor(config=cfg, transport=CurlImpersonateTransport(binary_path=bin_path))
        try:
            res = await extractor.extract_one("http://127.0.0.1:80/rc18")
        finally:
            await extractor.aclose()
    assert len(created_rc18) == 1
    assert created_rc18[0].killed is False
    assert res.metadata.status_code == 200
    assert res.metadata.block_kind == "hard_challenge"
    assert res.metadata.block_vendor == "cloudflare"

    # (b1) Stalled stdout with headers already written
    created_stall_pre: list[_StallingFakeProc] = []

    async def fake_exec_stall_pre(*argv: str, **kwargs: Any) -> _StallingFakeProc:
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        hdr_path.write_bytes((
"HTTP/1.1 200 OK\r\n"
            "cf-mitigated: challenge\r\n"
            "Content-Type: application/octet-stream\r\n\r\n"
).encode("latin-1"))
        proc = _StallingFakeProc(delay_s=5.0)
        created_stall_pre.append(proc)
        return proc

    t0 = time.monotonic()
    with monkeypatch.context() as mp:
        mp.setattr(asyncio, "create_subprocess_exec", fake_exec_stall_pre)
        cfg = _make_config(max_retries=1, read_timeout_s=0.2, total_timeout_s=2.0)
        extractor = TlsExtractor(config=cfg, transport=CurlImpersonateTransport(binary_path=bin_path))
        try:
            res_pre = await extractor.extract_one("http://127.0.0.1:80/stall-pre")
        finally:
            await extractor.aclose()
    assert time.monotonic() - t0 < 1.0
    assert len(created_stall_pre) == 1
    assert created_stall_pre[0].killed is True
    assert res_pre.metadata.status_code == 200
    assert res_pre.metadata.block_kind == "hard_challenge"
    assert res_pre.metadata.block_vendor == "cloudflare"

    # (b2) Stalled stdout with headers written 30ms later (before read_timeout_s)
    created_stall_delayed: list[_StallingFakeProc] = []
    writer_tasks: list[asyncio.Task[None]] = []

    async def fake_exec_stall_delayed(*argv: str, **kwargs: Any) -> _StallingFakeProc:
        hdr_path = Path(argv[argv.index("--dump-header") + 1])

        async def _write_later() -> None:
            await asyncio.sleep(0.03)
            hdr_path.write_bytes((
"HTTP/1.1 200 OK\r\n"
                "cf-mitigated: challenge\r\n"
                "Content-Type: application/octet-stream\r\n\r\n"
).encode("latin-1"))

        writer_tasks.append(asyncio.create_task(_write_later()))
        proc = _StallingFakeProc(delay_s=5.0)
        created_stall_delayed.append(proc)
        return proc

    t1 = time.monotonic()
    with monkeypatch.context() as mp:
        mp.setattr(asyncio, "create_subprocess_exec", fake_exec_stall_delayed)
        cfg = _make_config(max_retries=1, read_timeout_s=0.2, total_timeout_s=2.0)
        extractor = TlsExtractor(config=cfg, transport=CurlImpersonateTransport(binary_path=bin_path))
        try:
            res_del = await extractor.extract_one("http://127.0.0.1:80/stall-delayed")
        finally:
            await extractor.aclose()
            await asyncio.gather(*writer_tasks, return_exceptions=True)
    assert time.monotonic() - t1 < 1.0
    assert len(created_stall_delayed) == 1
    assert created_stall_delayed[0].killed is True
    assert res_del.metadata.status_code == 200
    assert res_del.metadata.block_kind == "hard_challenge"
    assert res_del.metadata.block_vendor == "cloudflare"

    # Negative control: stalled stdout with normal 200 text/html still times out
    async def fake_exec_stall_normal(*argv: str, **kwargs: Any) -> _StallingFakeProc:
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        hdr_path.write_bytes(("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n").encode("latin-1"))
        return _StallingFakeProc(delay_s=5.0)

    with monkeypatch.context() as mp:
        mp.setattr(asyncio, "create_subprocess_exec", fake_exec_stall_normal)
        cfg = _make_config(max_retries=0, read_timeout_s=0.1, total_timeout_s=0.5)
        extractor = TlsExtractor(config=cfg, transport=CurlImpersonateTransport(binary_path=bin_path))
        try:
            res_norm = await extractor.extract_one("http://127.0.0.1:80/stall-normal")
        finally:
            await extractor.aclose()
    assert res_norm.error is not None
    assert "timed out" in res_norm.error.lower()
    assert res_norm.metadata.block_kind == "none"

    # Negative control: proxy 200 Connection established block is NOT treated as challenge
    async def fake_exec_proxy_connect(*argv: str, **kwargs: Any) -> _StallingFakeProc:
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        hdr_path.write_bytes(("HTTP/1.1 200 Connection established\r\nProxy-Agent: test\r\n\r\n").encode("latin-1"))
        return _StallingFakeProc(delay_s=5.0)

    with monkeypatch.context() as mp:
        mp.setattr(asyncio, "create_subprocess_exec", fake_exec_proxy_connect)
        cfg = _make_config(max_retries=0, read_timeout_s=0.1, total_timeout_s=0.5)
        extractor = TlsExtractor(config=cfg, transport=CurlImpersonateTransport(binary_path=bin_path))
        try:
            res_proxy = await extractor.extract_one("http://127.0.0.1:80/proxy-connect")
        finally:
            await extractor.aclose()
    assert res_proxy.error is not None
    assert "timed out" in res_proxy.error.lower()
    assert res_proxy.metadata.block_kind == "none"


@pytest.mark.parametrize(
    ("name", "js_body", "expected_vendor"),
    [
        ("l1_ternary_false_arrow_alt_call", "(false ? x => x : AwsWafCaptcha.renderCaptcha)(el);", "aws_waf"),
        ("l1_nested_ternary_arrows_alt_call", "(a ? b ? x => x : y => y : AwsWafCaptcha.renderCaptcha)(el);", "aws_waf"),
        ("l1_ternary_arrow_still_live_none", "(true ? x => x && AwsWafCaptcha.renderCaptcha : fallback)(el);", ""),
        ("l1_ternary_alt_arrow_live_none", "(false ? x : y => AwsWafCaptcha.renderCaptcha)(el);", ""),
        ("l2_logical_or_optional_chain_call", "(AwsWafCaptcha.renderCaptcha || fallback?.render)(el);", "aws_waf"),
        ("l2_chained_nullish_call", "(AwsWafCaptcha.renderCaptcha ?? backup ?? fallback)(el);", "aws_waf"),
        ("l3_ternary_true_assign_call", "(true ? handler = AwsWafCaptcha.renderCaptcha : fallback)(el);", "aws_waf"),
        ("l3_ternary_true_logical_or_call", "(true ? AwsWafCaptcha.renderCaptcha || fallback : other)(el);", "aws_waf"),
        ("l3_ternary_true_binary_plus_none", "(true ? x + AwsWafCaptcha.renderCaptcha : fallback)(el);", ""),
    ],
)
@pytest.mark.asyncio
async def test_round60_aws_waf_ternary_arrow_and_optional(
    name: str,
    js_body: str,
    expected_vendor: str,
) -> None:
    doc_url = "https://example.com/"
    body = f"<h1>Human verification</h1><script>{js_body}</script>".encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"
    block = classify_response_block(200, {"content-type": "text/html"}, body, url=doc_url)
    assert block.kind == expected_kind, f"{name}: {block}"
    assert block.vendor == expected_vendor, f"{name}: {block}"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url=doc_url,
            final_url=doc_url,
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one(doc_url)
    finally:
        await extractor.aclose()
    if expected_kind == "hard_challenge":
        assert res.error is not None, name
        assert "HTTP 200 from origin:" in res.error, name
        assert res.metadata.block_kind == "hard_challenge", name
        assert res.metadata.block_vendor == expected_vendor, name
        assert stub.calls == 1, name
    else:
        assert res.error is None, f"{name}: {res.error}"
        assert res.metadata.block_kind == "none", name
        assert "Human verification" in (res.content or ""), name


# ---------------------------------------------------------------------------
# 61. Round 61: curl_cffi ContextVar header observer, real pipe drain, recv symmetry
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_round61_curl_cffi_stalled_challenge_and_concurrency() -> None:
    from contextlib import AsyncExitStack, suppress

    calls: dict[str, int] = {}
    held_conns: list[socket.socket] = []
    release_event = threading.Event()
    ok_body = b"<h1>Normal page ok</h1>"
    stop_event = threading.Event()
    async with AsyncExitStack() as stack:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        stack.callback(sock.close)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.listen(16)

        def _handle_conn(conn: socket.socket) -> None:
            try:
                req_bytes = conn.recv(4096)
                first_line = req_bytes.split(b"\r\n", 1)[0].decode("latin-1", errors="ignore")
                path = first_line.split(" ", 2)[1] if " " in first_line else "/"
                calls[path] = calls.get(path, 0) + 1
                if path in {"/cf-stall", "/cf-stall-concurrent"}:
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"CF-Mitigated: challenge\r\n"
                        b"Content-Length: 1000\r\n\r\n"
                    )
                    release_event.wait(timeout=3.0)
                elif path == "/waf-stall":
                    conn.sendall(
                        b"HTTP/1.1 403 Forbidden\r\n"
                        b"X-Amzn-Waf-Action: captcha\r\n"
                        b"Content-Length: 1000\r\n\r\n"
                    )
                    release_event.wait(timeout=3.0)
                elif path == "/incomplete":
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"CF-Mitigated: challenge\r\n"
                        b"Content-Length: 1000\r\n"
                    )
                    release_event.wait(timeout=3.0)
                elif path == "/ok-delay":
                    time.sleep(0.05)
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: text/html\r\n"
                        + f"Content-Length: {len(ok_body)}\r\n".encode("ascii")
                        + b"Connection: close\r\n\r\n"
                        + ok_body
                    )
                else:
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: text/html\r\n"
                        + f"Content-Length: {len(ok_body)}\r\n".encode("ascii")
                        + b"Connection: close\r\n\r\n"
                        + ok_body
                    )
            except OSError:
                pass
            finally:
                with suppress(OSError):
                    conn.close()

        def serve() -> None:
            sock.settimeout(0.1)
            while not stop_event.is_set():
                try:
                    conn, _ = sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                held_conns.append(conn)
                threading.Thread(target=_handle_conn, args=(conn,), daemon=True).start()

        server_thread = threading.Thread(target=serve, daemon=True)
        server_thread.start()

        def _stop_server() -> None:
            release_event.set()
            stop_event.set()
            with suppress(OSError):
                sock.close()
            for c in held_conns:
                with suppress(OSError):
                    c.close()
            server_thread.join(timeout=2.0)

        stack.callback(_stop_server)
        transport = CurlCffiTransport()
        stack.push_async_callback(transport.aclose)
        cfg = _make_config(max_retries=1, read_timeout_s=0.4, total_timeout_s=0.4)
        extractor = TlsExtractor(config=cfg, transport=transport)
        stack.push_async_callback(extractor.aclose)
        t0 = time.monotonic()
        res_cf = await extractor.extract_one(f"http://127.0.0.1:{port}/cf-stall")
        elapsed_cf = time.monotonic() - t0
        assert elapsed_cf < 0.3, f"expected fast cf-stall, got {elapsed_cf:.3f}s"
        assert calls["/cf-stall"] == 1
        assert res_cf.metadata.status_code == 200
        assert res_cf.metadata.block_kind == "hard_challenge"
        assert res_cf.metadata.block_vendor == "cloudflare"

        t1 = time.monotonic()
        res_waf = await extractor.extract_one(f"http://127.0.0.1:{port}/waf-stall")
        elapsed_waf = time.monotonic() - t1
        assert elapsed_waf < 0.3, f"expected fast waf-stall, got {elapsed_waf:.3f}s"
        assert calls["/waf-stall"] == 1
        assert res_waf.metadata.status_code == 403
        assert res_waf.metadata.block_kind == "hard_challenge"
        assert res_waf.metadata.block_vendor == "aws_waf"

        # Subsequent normal request reusing the same pooled session
        res_ok = await extractor.extract_one(f"http://127.0.0.1:{port}/ok")
        assert res_ok.error is None, res_ok.error
        assert "Normal page ok" in (res_ok.content or "")

        # Concurrent stalled challenge + normal request on same pooled session (no ContextVar cross-talk)
        res_c_cf, res_c_ok = await asyncio.gather(
            extractor.extract_one(f"http://127.0.0.1:{port}/cf-stall-concurrent"),
            extractor.extract_one(f"http://127.0.0.1:{port}/ok-delay"),
        )
        assert calls["/cf-stall-concurrent"] == 1
        assert res_c_cf.metadata.block_kind == "hard_challenge"
        assert res_c_cf.metadata.block_vendor == "cloudflare"
        assert res_c_ok.error is None, res_c_ok.error
        assert res_c_ok.metadata.block_kind == "none"
        assert "Normal page ok" in (res_c_ok.content or "")

        # Negative control: incomplete headers (no \r\n\r\n) + stall must time out
        cfg_inc = _make_config(max_retries=0, read_timeout_s=0.3, total_timeout_s=0.3)
        ext_inc = TlsExtractor(config=cfg_inc, transport=transport)
        stack.push_async_callback(ext_inc.aclose)
        res_inc = await ext_inc.extract_one(f"http://127.0.0.1:{port}/incomplete")
        assert res_inc.error is not None
        assert "timed out" in res_inc.error.lower(), res_inc.error
        assert res_inc.metadata.block_kind == "none"
    assert transport.active_loops() == []


@pytest.mark.asyncio
async def test_round61_impersonate_real_subprocess_pipe_drain(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    bin_path = str(_make_fake_curl_bin(tmp_path))
    real_create = asyncio.create_subprocess_exec
    captured: list[asyncio.subprocess.Process] = []
    child_code = (
        "import sys, time\n"
        "hdr_path = sys.argv[1]\n"
        "with open(hdr_path, 'wb') as f:\n"
        "    f.write(b'HTTP/1.1 200 OK\\r\\ncf-mitigated: challenge\\r\\n"
        "Content-Type: application/octet-stream\\r\\nContent-Length: 300000\\r\\n\\r\\n')\n"
        "sys.stdout.buffer.write(b'x' * 204800)\n"
        "sys.stdout.buffer.flush()\n"
        "time.sleep(10)\n"
    )

    async def spawn_real_child(*argv: str, **kwargs: Any) -> asyncio.subprocess.Process:
        hdr_path = argv[argv.index("--dump-header") + 1]
        proc = await real_create(sys.executable, "-c", child_code, hdr_path, **kwargs)
        captured.append(proc)
        return proc

    t0 = time.monotonic()
    with monkeypatch.context() as mp:
        mp.setattr(asyncio, "create_subprocess_exec", spawn_real_child)
        cfg = _make_config(max_retries=0, read_timeout_s=2.0, total_timeout_s=5.0)
        adapter = CurlImpersonateTransport(binary_path=bin_path)
        resp = await adapter.fetch("http://127.0.0.1:80/real-pipe", config=cfg, env={})
    elapsed = time.monotonic() - t0

    assert elapsed < 0.3, f"expected fast pipe drain cleanup, got {elapsed:.3f}s"
    assert resp.status_code == 200
    assert resp.body == b""
    assert len(captured) == 1
    proc = captured[0]
    expected_returncode = 1 if os.name == "nt" else -signal.SIGKILL
    assert proc.returncode == expected_returncode
    assert proc.stdout is not None
    assert len(getattr(proc.stdout, "_buffer", b"")) == 0
    assert not getattr(proc.stdout, "_paused", False)
    stdout_tr = getattr(proc.stdout, "_transport", None)
    assert stdout_tr is None or stdout_tr.is_closing()
    proc_tr = getattr(proc, "_transport", None)
    assert proc_tr is None or proc_tr.is_closing()


@pytest.mark.asyncio
async def test_round61_impersonate_incomplete_headers_rc18_rejected(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    bin_path = str(_make_fake_curl_bin(tmp_path))

    class _WriteBytesOnEOFStream:
        def __init__(self, target: Path, payload: bytes) -> None:
            self._target = target
            self._payload = payload

        async def read(self, n: int = -1) -> bytes:
            self._target.write_bytes(self._payload)
            return b""

    incomplete = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\ncf-mitigated: challenge\r\n"
    complete = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\ncf-mitigated: challenge\r\n\r\n"

    async def fake_incomplete(*argv: str, **kwargs: Any) -> _FakeProc:
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        proc = _FakeProc([], returncode=18)
        proc.stdout = _WriteBytesOnEOFStream(hdr_path, incomplete)  # type: ignore[assignment]
        return proc

    with monkeypatch.context() as mp:
        mp.setattr(asyncio, "create_subprocess_exec", fake_incomplete)
        cfg = _make_config(max_retries=0, read_timeout_s=0.5, total_timeout_s=2.0)
        adapter = CurlImpersonateTransport(binary_path=bin_path)
        with pytest.raises(TransportError):
            await adapter.fetch("http://127.0.0.1:80/incomplete", config=cfg, env={})

    with monkeypatch.context() as mp:
        mp.setattr(asyncio, "create_subprocess_exec", fake_incomplete)
        cfg = _make_config(max_retries=0, read_timeout_s=0.5, total_timeout_s=2.0)
        extractor = TlsExtractor(config=cfg, transport=CurlImpersonateTransport(binary_path=bin_path))
        try:
            res_inc = await extractor.extract_one("http://127.0.0.1:80/incomplete")
        finally:
            await extractor.aclose()
    assert res_inc.error is not None
    assert res_inc.metadata.block_kind == "none"

    async def fake_complete(*argv: str, **kwargs: Any) -> _FakeProc:
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        proc = _FakeProc([], returncode=18)
        proc.stdout = _WriteBytesOnEOFStream(hdr_path, complete)  # type: ignore[assignment]
        return proc

    with monkeypatch.context() as mp:
        mp.setattr(asyncio, "create_subprocess_exec", fake_complete)
        cfg = _make_config(max_retries=0, read_timeout_s=0.5, total_timeout_s=2.0)
        extractor = TlsExtractor(config=cfg, transport=CurlImpersonateTransport(binary_path=bin_path))
        try:
            res_ok = await extractor.extract_one("http://127.0.0.1:80/complete")
        finally:
            await extractor.aclose()
    assert res_ok.metadata.status_code == 200
    assert res_ok.metadata.block_kind == "hard_challenge"
    assert res_ok.metadata.block_vendor == "cloudflare"


@pytest.mark.parametrize(
    ("name", "js_body", "expected_vendor"),
    [
        ("r2_recv_ternary_true", "(true ? AwsWafCaptcha : fallback).renderCaptcha(el);", "aws_waf"),
        ("r2_recv_ternary_false", "(false ? fallback : AwsWafCaptcha).renderCaptcha(el);", "aws_waf"),
        ("r2_recv_logical_or_lhs", "(AwsWafCaptcha || fallback).renderCaptcha(el);", "aws_waf"),
        ("r2_recv_nullish_lhs", "(AwsWafCaptcha ?? fallback).renderCaptcha(el);", "aws_waf"),
        ("r2_recv_logical_or_rhs", "(fallback || AwsWafCaptcha).renderCaptcha(el);", "aws_waf"),
        ("r2_recv_and_callee_branch", "((true ? AwsWafCaptcha : fallback).renderCaptcha || other)(el);", "aws_waf"),
        ("r2_recv_arrow_none", "(x => AwsWafCaptcha).renderCaptcha(el);", ""),
        ("r2_recv_arrow_ternary_none", "(x => true ? AwsWafCaptcha : fallback).renderCaptcha(el);", ""),
        ("r2_recv_ternary_arrow_live_none", "(true ? x => AwsWafCaptcha : fallback).renderCaptcha(el);", ""),
        ("r2_recv_logical_then_ternary_none", "(AwsWafCaptcha || a ? foo : bar).renderCaptcha(el);", ""),
        ("r2_recv_ternary_comma_none", "(true ? AwsWafCaptcha : fallback, other).renderCaptcha(el);", ""),
        ("r2_recv_typeof_logical_none", "(typeof AwsWafCaptcha || fallback).renderCaptcha(el);", ""),
    ],
)
@pytest.mark.asyncio
async def test_round61_aws_waf_receiver_branch_symmetry(
    name: str,
    js_body: str,
    expected_vendor: str,
) -> None:
    doc_url = "https://example.com/"
    body = f"<h1>Human verification</h1><script>{js_body}</script>".encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"
    block = classify_response_block(200, {"content-type": "text/html"}, body, url=doc_url)
    assert block.kind == expected_kind, f"{name}: {block}"
    assert block.vendor == expected_vendor, f"{name}: {block}"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url=doc_url,
            final_url=doc_url,
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one(doc_url)
    finally:
        await extractor.aclose()
    if expected_kind == "hard_challenge":
        assert res.error is not None, name
        assert "HTTP 200 from origin:" in res.error, name
        assert res.metadata.block_kind == "hard_challenge", name
        assert res.metadata.block_vendor == expected_vendor, name
        assert stub.calls == 1, name
    else:
        assert res.error is None, f"{name}: {res.error}"
        assert res.metadata.block_kind == "none", name
        assert "Human verification" in (res.content or ""), name


# ---------------------------------------------------------------------------
# 62. Round 62: incomplete-header EOF, parent cancel propagation, proxy CONNECT, unary kw
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_round62_incomplete_headers_eof_rejected(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from contextlib import AsyncExitStack, suppress

    incomplete = b"HTTP/1.1 200 OK\r\nCF-Mitigated: challenge\r\nContent-Length: 1000\r\n"
    stop_event = threading.Event()

    # (a) CurlCffiTransport against real TCP server sending incomplete headers + immediate close
    async with AsyncExitStack() as stack:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        stack.callback(sock.close)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.listen(4)

        def serve() -> None:
            sock.settimeout(0.1)
            while not stop_event.is_set():
                try:
                    conn, _ = sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                try:
                    conn.recv(4096)
                    conn.sendall(incomplete)
                except OSError:
                    pass
                finally:
                    with suppress(OSError):
                        conn.close()

        server_thread = threading.Thread(target=serve, daemon=True)
        server_thread.start()

        def _stop_server() -> None:
            stop_event.set()
            with suppress(OSError):
                sock.close()
            server_thread.join(timeout=2.0)

        stack.callback(_stop_server)
        cfg = _make_config(max_retries=0, read_timeout_s=1.0, total_timeout_s=3.0)
        cffi = CurlCffiTransport()
        stack.push_async_callback(cffi.aclose)
        with pytest.raises(TransportError):
            await cffi.fetch(f"http://127.0.0.1:{port}/inc-eof", config=cfg)

        cffi_ext = CurlCffiTransport()
        stack.push_async_callback(cffi_ext.aclose)
        extractor = TlsExtractor(config=cfg, transport=cffi_ext)
        stack.push_async_callback(extractor.aclose)
        res_cffi = await extractor.extract_one(f"http://127.0.0.1:{port}/inc-eof")
    assert cffi_ext.active_loops() == []
    assert res_cffi.error is not None
    assert res_cffi.metadata.block_kind == "none"

    # (b) CurlImpersonateTransport with returncode == 0 and incomplete headers flushed at EOF
    bin_path = str(_make_fake_curl_bin(tmp_path))

    class _WriteIncompleteOnEOF:
        def __init__(self, target: Path) -> None:
            self._target = target

        async def read(self, n: int = -1) -> bytes:
            self._target.write_bytes(incomplete)
            return b""

    async def fake_exec_rc0(*argv: str, **kwargs: Any) -> _FakeProc:
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        proc = _FakeProc([], returncode=0)
        proc.stdout = _WriteIncompleteOnEOF(hdr_path)  # type: ignore[assignment]
        return proc

    with monkeypatch.context() as mp:
        mp.setattr(asyncio, "create_subprocess_exec", fake_exec_rc0)
        cfg = _make_config(max_retries=0, read_timeout_s=1.0, total_timeout_s=3.0)
        adapter = CurlImpersonateTransport(binary_path=bin_path)
        with pytest.raises(TransportError):
            await adapter.fetch("http://127.0.0.1:80/inc-rc0", config=cfg, env={})

    with monkeypatch.context() as mp:
        mp.setattr(asyncio, "create_subprocess_exec", fake_exec_rc0)
        cfg = _make_config(max_retries=0, read_timeout_s=1.0, total_timeout_s=3.0)
        extractor = TlsExtractor(config=cfg, transport=CurlImpersonateTransport(binary_path=bin_path))
        try:
            res_imp = await extractor.extract_one("http://127.0.0.1:80/inc-rc0")
        finally:
            await extractor.aclose()
    assert res_imp.error is not None
    assert res_imp.metadata.block_kind == "none"


@pytest.mark.asyncio
async def test_round62_external_cancel_propagates_and_closes_raced_rsp(
    make_server,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from tls_extract import transport as transport_mod

    # (a) CurlCffiTransport: parent cancellation during challenge_task cleanup propagates & closes rsp
    def ok_handler(req: BaseHTTPRequestHandler) -> None:
        req.send_response(200)
        req.send_header("Content-Type", "text/plain")
        req.send_header("Content-Length", "2")
        req.end_headers()
        req.wfile.write(b"ok")

    srv = make_server(ok_handler)
    closed_count = 0
    real_session_cls = transport_mod._HeaderObservingAsyncSession
    assert real_session_cls is not None
    orig_request = real_session_cls.request
    orig_cancel_wait = transport_mod._cancel_and_await_task
    parent_holder: list[asyncio.Task[Any]] = []
    injected = False

    async def tracked_request(self: Any, *args: Any, **kwargs: Any) -> Any:
        rsp = await orig_request(self, *args, **kwargs)
        orig_aclose = rsp.aclose

        async def spy_aclose() -> None:
            nonlocal closed_count
            closed_count += 1
            await orig_aclose()

        rsp.aclose = spy_aclose
        return rsp

    async def cancel_parent_on_cleanup(task: asyncio.Task[Any]) -> None:
        nonlocal injected
        if not injected and parent_holder:
            injected = True
            parent_holder[0].cancel()
            await asyncio.sleep(0)
        await orig_cancel_wait(task)

    cffi = CurlCffiTransport()
    cfg = _make_config(max_retries=0, read_timeout_s=2.0, total_timeout_s=5.0)
    try:
        with monkeypatch.context() as mp:
            mp.setattr(real_session_cls, "request", tracked_request)
            mp.setattr(transport_mod, "_cancel_and_await_task", cancel_parent_on_cleanup)
            task = asyncio.create_task(cffi.fetch(f"{srv.base_url}/ok", config=cfg))
            parent_holder.append(task)
            with pytest.raises(asyncio.CancelledError):
                await task
    finally:
        await cffi.aclose()
    assert injected is True
    assert task.cancelled() is True
    assert closed_count == 1

    # (b) CurlImpersonateTransport: external cancel during read_task and stderr_task cleanup propagates
    bin_path = str(_make_fake_curl_bin(tmp_path))

    class _CancelOnReadStream:
        def __init__(self, target_task: asyncio.Task[Any], *, delay_cancel: bool) -> None:
            self._target_task = target_task
            self._delay_cancel = delay_cancel
            self.fired = False
            self.reads = 0

        async def read(self, n: int = -1) -> bytes:
            self.reads += 1
            if self.fired:
                return b""
            try:
                await asyncio.sleep(5.0)
            except asyncio.CancelledError:
                if not self.fired:
                    self.fired = True
                    self._target_task.cancel()
                    if self._delay_cancel:
                        await asyncio.sleep(0.01)
                raise
            return b""

    for mode in ("read_task", "stderr_task"):
        holder: list[asyncio.Task[Any]] = []

        async def fake_exec_cancel(*argv: str, _mode: str = mode, _holder: list[asyncio.Task[Any]] = holder, **kwargs: Any) -> _FakeProc:
            hdr_path = Path(argv[argv.index("--dump-header") + 1])
            if _mode == "stderr_task":
                hdr_path.write_bytes(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n")
                proc = _FakeProc([b"hello"])
                proc.stderr = _CancelOnReadStream(_holder[0], delay_cancel=True)  # type: ignore[assignment]
            else:
                hdr_path.write_bytes(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n")
                proc = _FakeProc([])
                proc.stdout = _CancelOnReadStream(_holder[0], delay_cancel=True)  # type: ignore[assignment]
                proc.stderr = _FakeChunkStream([])
            return proc

        with monkeypatch.context() as mp:
            mp.setattr(asyncio, "create_subprocess_exec", fake_exec_cancel)
            adapter = CurlImpersonateTransport(binary_path=bin_path)
            cfg_c = _make_config(max_retries=0, read_timeout_s=0.08, total_timeout_s=1.0)
            t = asyncio.create_task(adapter.fetch("http://127.0.0.1:80/cancel", config=cfg_c, env={}))
            holder.append(t)
            with pytest.raises(asyncio.CancelledError):
                await t
            assert t.cancelled() is True


@pytest.mark.asyncio
async def test_round62_proxy_connect_with_challenge_header_ignored(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from tls_extract import transport as transport_mod

    # Direct _CurlHeaderObserver check with protocol-accurate CURLINFO_HEADER_OUT
    obs = transport_mod._CurlHeaderObserver(asyncio.get_running_loop())
    obs(
        transport_mod._CURLINFO_HEADER_OUT,
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
    )
    obs(
        transport_mod._CURLINFO_HEADER_IN,
        b"HTTP/1.1 200 Connection established\r\nCF-Mitigated: challenge\r\n\r\n",
    )
    assert obs.saw_complete_headers is False
    assert obs.detected_challenge is None
    obs(
        transport_mod._CURLINFO_HEADER_OUT,
        b"GET /proxied HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    obs(
        transport_mod._CURLINFO_HEADER_IN,
        b"HTTP/1.1 200 Connection established\r\nContent-Type: text/plain\r\n\r\n",
    )
    assert obs.saw_complete_headers is True

    # CurlImpersonateTransport check (https:// via http:// proxy -> expects CONNECT block first)
    bin_path = str(_make_fake_curl_bin(tmp_path))
    created: list[_FakeProc] = []

    class _AppendRealHeadersStream:
        def __init__(self, target: Path) -> None:
            self._target = target
            self._sent = False
            self.reads = 0

        async def read(self, n: int = -1) -> bytes:
            self.reads += 1
            if self._sent:
                return b""
            self._sent = True
            with self._target.open("ab") as fh:
                fh.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n")
            return b"ok"

    async def fake_exec_proxy(*argv: str, **kwargs: Any) -> _FakeProc:
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        hdr_path.write_bytes(
            b"HTTP/1.1 200 Connection established\r\nCF-Mitigated: challenge\r\n\r\n"
        )
        proc = _FakeProc([], returncode=0)
        proc.stdout = _AppendRealHeadersStream(hdr_path)  # type: ignore[assignment]
        created.append(proc)
        return proc

    def public_resolver(host: str, port: int) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    with monkeypatch.context() as mp:
        mp.setattr(asyncio, "create_subprocess_exec", fake_exec_proxy)
        cfg = _make_config(
            max_retries=0,
            read_timeout_s=1.0,
            total_timeout_s=3.0,
            proxy_mode="auto",
            proxy="http://127.0.0.1:8888",
        )
        adapter = CurlImpersonateTransport(binary_path=bin_path)
        resp = await adapter.fetch(
            "https://example.com/proxied",
            config=cfg,
            proxy_url="http://127.0.0.1:8888",
            resolver=public_resolver,
            env={},
        )

    assert len(created) == 1
    assert created[0].killed is False
    assert resp.status_code == 200
    assert resp.body == b"ok"


@pytest.mark.parametrize(
    ("name", "js_body", "expected_vendor"),
    [
        ("l2_typeof_window_none", "(typeof window.AwsWafCaptcha || fallback).renderCaptcha?.(el);", ""),
        ("l2_typeof_paren_window_none", "(typeof (window).AwsWafCaptcha || fallback).renderCaptcha?.(el);", ""),
        ("l2_void_paren_window_none", "(void (window).AwsWafCaptcha || fallback).renderCaptcha?.(el);", ""),
        ("l2_delete_paren_window_none", "(delete (window).AwsWafCaptcha || fallback).renderCaptcha?.(el);", ""),
        ("l2_new_paren_window_none", "(new (window).AwsWafCaptcha || fallback).renderCaptcha?.(el);", ""),
        ("l2_paren_window_positive", "((window).AwsWafCaptcha || fallback).renderCaptcha?.(el);", "aws_waf"),
        ("l2_obj_delete_method_positive", "(obj.delete().AwsWafCaptcha || fallback).renderCaptcha?.(el);", "aws_waf"),
    ],
)
@pytest.mark.asyncio
async def test_round62_aws_waf_unary_prefix_keywords(
    name: str,
    js_body: str,
    expected_vendor: str,
) -> None:
    doc_url = "https://example.com/"
    body = f"<h1>Human verification</h1><script>{js_body}</script>".encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"
    block = classify_response_block(200, {"content-type": "text/html"}, body, url=doc_url)
    assert block.kind == expected_kind, f"{name}: {block}"
    assert block.vendor == expected_vendor, f"{name}: {block}"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url=doc_url,
            final_url=doc_url,
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one(doc_url)
    finally:
        await extractor.aclose()
    if expected_kind == "hard_challenge":
        assert res.error is not None, name
        assert "HTTP 200 from origin:" in res.error, name
        assert res.metadata.block_kind == "hard_challenge", name
        assert res.metadata.block_vendor == expected_vendor, name
        assert stub.calls == 1, name
    else:
        assert res.error is None, f"{name}: {res.error}"
        assert res.metadata.block_kind == "none", name
        assert "Human verification" in (res.content or ""), name


# ---------------------------------------------------------------------------
# 63. Round 63: atomic double-cancel cleanup, protocol CONNECT stage, strict JS kw
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_round63_double_cancel_cleans_up_req_task(
    make_server,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from contextlib import AsyncExitStack, suppress

    from tls_extract import transport as transport_mod

    real_session_cls = transport_mod._HeaderObservingAsyncSession
    assert real_session_cls is not None
    orig_request = real_session_cls.request
    orig_cancel_wait = transport_mod._cancel_and_await_task

    # (a) In-flight slow request under double cancel: req_task must be cancelled and done
    stop_slow = threading.Event()
    release_slow = threading.Event()
    async with AsyncExitStack() as stack_a:
        slow_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        stack_a.callback(slow_sock.close)
        slow_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        slow_sock.bind(("127.0.0.1", 0))
        slow_port = slow_sock.getsockname()[1]
        slow_sock.listen(4)

        def serve_slow() -> None:
            slow_sock.settimeout(0.1)
            while not stop_slow.is_set():
                try:
                    conn, _ = slow_sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                try:
                    conn.recv(4096)
                    release_slow.wait(timeout=3.0)
                except OSError:
                    pass
                finally:
                    with suppress(OSError):
                        conn.close()

        slow_thread = threading.Thread(target=serve_slow, daemon=True)
        slow_thread.start()

        def _stop_slow() -> None:
            release_slow.set()
            stop_slow.set()
            with suppress(OSError):
                slow_sock.close()
            slow_thread.join(timeout=2.0)

        stack_a.callback(_stop_slow)
        captured_req_tasks: list[asyncio.Task[Any]] = []
        parent_a: list[asyncio.Task[Any]] = []
        cancel_count_a = 0

        async def slow_req_spy(self: Any, *args: Any, **kwargs: Any) -> Any:
            cur = asyncio.current_task()
            assert cur is not None
            captured_req_tasks.append(cur)
            if parent_a and not parent_a[0].done():
                parent_a[0].cancel()
            return await orig_request(self, *args, **kwargs)

        async def double_cancel_a(task: asyncio.Task[Any]) -> None:
            nonlocal cancel_count_a
            if cancel_count_a == 0 and parent_a:
                cancel_count_a += 1
                parent_a[0].cancel()
                await asyncio.sleep(0)
            await orig_cancel_wait(task)

        cffi_a = CurlCffiTransport()
        stack_a.push_async_callback(cffi_a.aclose)
        cfg = _make_config(max_retries=0, read_timeout_s=2.0, total_timeout_s=5.0)
        with monkeypatch.context() as mp:
            mp.setattr(real_session_cls, "request", slow_req_spy)
            mp.setattr(transport_mod, "_cancel_and_await_task", double_cancel_a)
            t_a = asyncio.create_task(cffi_a.fetch(f"http://127.0.0.1:{slow_port}/slow", config=cfg))
            parent_a.append(t_a)
            with pytest.raises(asyncio.CancelledError):
                await t_a
    assert t_a.cancelled() is True
    assert cancel_count_a == 1
    assert len(captured_req_tasks) == 1
    assert captured_req_tasks[0].done() and captured_req_tasks[0].cancelled()

    # (b) Already-received rsp under double cancel: aclose must still run exactly once
    def ok_handler(req: BaseHTTPRequestHandler) -> None:
        req.send_response(200)
        req.send_header("Content-Type", "text/plain")
        req.send_header("Content-Length", "2")
        req.end_headers()
        req.wfile.write(b"ok")

    srv = make_server(ok_handler)
    aclose_calls = 0
    parent_b: list[asyncio.Task[Any]] = []
    cancel_calls_b = 0
    hooked_b = False
    timer_handles_b: list[asyncio.TimerHandle] = []

    async def tracked_req_b(self: Any, *args: Any, **kwargs: Any) -> Any:
        rsp = await orig_request(self, *args, **kwargs)
        orig_aclose = rsp.aclose

        async def spy_aclose() -> None:
            nonlocal aclose_calls
            aclose_calls += 1
            await orig_aclose()

        rsp.aclose = spy_aclose
        return rsp

    async def double_cancel_b(task: asyncio.Task[Any]) -> None:
        nonlocal hooked_b
        if parent_b:
            target = parent_b[0]
            if not hooked_b:
                hooked_b = True
                target.cancel()
            elif not timer_handles_b:
                loop = asyncio.get_running_loop()
                timer_handles_b.append(loop.call_later(0.01, target.cancel))
                await asyncio.sleep(0.03)
        await orig_cancel_wait(task)

    cffi_b = CurlCffiTransport()
    cfg_b = _make_config(max_retries=0, read_timeout_s=2.0, total_timeout_s=5.0)
    try:
        with monkeypatch.context() as mp:
            mp.setattr(real_session_cls, "request", tracked_req_b)
            mp.setattr(transport_mod, "_cancel_and_await_task", double_cancel_b)
            t_b = asyncio.create_task(cffi_b.fetch(f"{srv.base_url}/ok", config=cfg_b))
            orig_cancel_method = t_b.cancel

            def spy_cancel(msg: Any = None) -> bool:
                nonlocal cancel_calls_b
                cancel_calls_b += 1
                return orig_cancel_method(msg)

            t_b.cancel = spy_cancel  # type: ignore[method-assign]
            parent_b.append(t_b)
            with pytest.raises(asyncio.CancelledError):
                await t_b
    finally:
        for handle in timer_handles_b:
            handle.cancel()
        await cffi_b.aclose()
    assert cffi_b.active_loops() == []
    assert t_b.cancelled() is True
    assert cancel_calls_b == 2
    assert aclose_calls == 1


@pytest.mark.asyncio
async def test_round63_proxy_connect_by_protocol_stage(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from contextlib import AsyncExitStack, suppress

    # (a) Real HTTP proxy returning 200 OK + CF-Mitigated: challenge to CONNECT and closing
    stop_proxy = threading.Event()
    connect_lock = threading.Lock()
    connect_lines: list[bytes] = []
    async with AsyncExitStack() as stack_p:
        proxy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        stack_p.callback(proxy_sock.close)
        proxy_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        proxy_sock.bind(("127.0.0.1", 0))
        proxy_port = proxy_sock.getsockname()[1]
        proxy_sock.listen(8)

        def serve_proxy() -> None:
            proxy_sock.settimeout(0.1)
            while not stop_proxy.is_set():
                try:
                    conn, _ = proxy_sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                try:
                    req = conn.recv(4096)
                    first_line = req.split(b"\r\n", 1)[0]
                    with connect_lock:
                        connect_lines.append(first_line)
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"CF-Mitigated: challenge\r\n"
                        b"Content-Length: 0\r\n"
                        b"Connection: close\r\n\r\n"
                    )
                except OSError:
                    pass
                finally:
                    with suppress(OSError):
                        conn.close()

        proxy_thread = threading.Thread(target=serve_proxy, daemon=True)
        proxy_thread.start()

        def _stop_proxy() -> None:
            stop_proxy.set()
            with suppress(OSError):
                proxy_sock.close()
            proxy_thread.join(timeout=2.0)

        stack_p.callback(_stop_proxy)
        proxy_cfg = _make_config(
            max_retries=0,
            read_timeout_s=1.0,
            total_timeout_s=3.0,
            proxy_mode="auto",
            proxy=f"http://127.0.0.1:{proxy_port}",
        )
        cffi = CurlCffiTransport()
        stack_p.push_async_callback(cffi.aclose)
        with pytest.raises(TransportError):
            await cffi.fetch(
                "https://127.0.0.1:443/",
                config=proxy_cfg,
                proxy_url=f"http://127.0.0.1:{proxy_port}",
            )

        ext = TlsExtractor(config=proxy_cfg)
        stack_p.push_async_callback(ext.aclose)
        res_proxy = await ext.extract_one("https://127.0.0.1:443/")
        assert res_proxy.error is not None
        assert res_proxy.metadata.block_kind == "none"
        with connect_lock:
            assert len(connect_lines) == 2
            assert all(line.startswith(b"CONNECT 127.0.0.1:443 HTTP/") for line in connect_lines)

        # CurlImpersonateTransport with only proxy CONNECT 200 OK + CF-Mitigated block
        bin_path = str(_make_fake_curl_bin(tmp_path))

        async def fake_exec_proxy_only(*argv: str, **kwargs: Any) -> _FakeProc:
            hdr_path = Path(argv[argv.index("--dump-header") + 1])
            hdr_path.write_bytes(
                b"HTTP/1.1 200 OK\r\nCF-Mitigated: challenge\r\n\r\n"
            )
            return _FakeProc([], returncode=0)

        with monkeypatch.context() as mp:
            mp.setattr(asyncio, "create_subprocess_exec", fake_exec_proxy_only)
            imp = CurlImpersonateTransport(binary_path=bin_path)
            with pytest.raises(TransportError):
                await imp.fetch(
                    "https://127.0.0.1:443/",
                    config=proxy_cfg,
                    proxy_url=f"http://127.0.0.1:{proxy_port}",
                    env={},
                )
    assert cffi.active_loops() == []

    # (b) Direct server (no proxy) returning HTTP/1.1 200 Connection established + b"ok" succeeds
    stop_direct = threading.Event()
    async with AsyncExitStack() as stack_d:
        direct_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        stack_d.callback(direct_sock.close)
        direct_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        direct_sock.bind(("127.0.0.1", 0))
        direct_port = direct_sock.getsockname()[1]
        direct_sock.listen(4)

        def serve_direct() -> None:
            direct_sock.settimeout(0.1)
            while not stop_direct.is_set():
                try:
                    conn, _ = direct_sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                try:
                    conn.recv(4096)
                    conn.sendall(
                        b"HTTP/1.1 200 Connection established\r\n"
                        b"Content-Type: text/plain\r\n"
                        b"Content-Length: 2\r\n"
                        b"Connection: close\r\n\r\nok"
                    )
                except OSError:
                    pass
                finally:
                    with suppress(OSError):
                        conn.close()

        direct_thread = threading.Thread(target=serve_direct, daemon=True)
        direct_thread.start()

        def _stop_direct() -> None:
            stop_direct.set()
            with suppress(OSError):
                direct_sock.close()
            direct_thread.join(timeout=2.0)

        stack_d.callback(_stop_direct)
        direct_cfg = _make_config(max_retries=0, read_timeout_s=1.0, total_timeout_s=3.0)
        cffi_d = CurlCffiTransport()
        stack_d.push_async_callback(cffi_d.aclose)
        resp_cffi = await cffi_d.fetch(f"http://127.0.0.1:{direct_port}/direct", config=direct_cfg)
        assert resp_cffi.status_code == 200
        assert resp_cffi.body == b"ok"

        bin_path = str(_make_fake_curl_bin(tmp_path))

        async def fake_exec_direct(*argv: str, **kwargs: Any) -> _FakeProc:
            hdr_path = Path(argv[argv.index("--dump-header") + 1])
            hdr_path.write_bytes(
                b"HTTP/1.1 200 Connection established\r\n"
                b"Content-Type: text/plain\r\n"
                b"Content-Length: 2\r\n\r\n"
            )
            return _FakeProc([b"ok"], returncode=0)

        with monkeypatch.context() as mp:
            mp.setattr(asyncio, "create_subprocess_exec", fake_exec_direct)
            imp_d = CurlImpersonateTransport(binary_path=bin_path)
            resp_imp = await imp_d.fetch("http://127.0.0.1:80/direct", config=direct_cfg, env={})
        assert resp_imp.status_code == 200
        assert resp_imp.body == b"ok"


@pytest.mark.parametrize(
    ("name", "js_body", "expected_vendor"),
    [
        ("l1_of_logical_call", "(of(window).AwsWafCaptcha || fallback).renderCaptcha?.(el);", "aws_waf"),
        ("l1_New_logical_call", "(New(window).AwsWafCaptcha || fallback).renderCaptcha?.(el);", "aws_waf"),
        ("l1_await_logical_call", "(await(window).AwsWafCaptcha || fallback).renderCaptcha?.(el);", "aws_waf"),
        ("l1_yield_logical_call", "(yield(window).AwsWafCaptcha || fallback).renderCaptcha?.(el);", "aws_waf"),
        ("l1_load_logical_call", "(load(window).AwsWafCaptcha || fallback).renderCaptcha?.(el);", "aws_waf"),
        ("l1_Foo_logical_call", "(Foo(window).AwsWafCaptcha || fallback).renderCaptcha?.(el);", "aws_waf"),
        ("l1_of_direct_call", "of(window).AwsWafCaptcha.renderCaptcha(el);", "aws_waf"),
        ("l1_New_direct_call", "New(window).AwsWafCaptcha.renderCaptcha(el);", "aws_waf"),
        ("l1_await_direct_call", "await(window).AwsWafCaptcha.renderCaptcha(el);", "aws_waf"),
        ("l1_yield_direct_call", "yield(window).AwsWafCaptcha.renderCaptcha(el);", "aws_waf"),
        ("l1_load_direct_call", "load(window).AwsWafCaptcha.renderCaptcha(el);", "aws_waf"),
        ("l1_Foo_direct_call", "Foo(window).AwsWafCaptcha.renderCaptcha(el);", "aws_waf"),
        ("l1_typeof_none", "(typeof (window).AwsWafCaptcha || fallback).renderCaptcha?.(el);", ""),
        ("l1_void_none", "(void (window).AwsWafCaptcha || fallback).renderCaptcha?.(el);", ""),
        ("l1_delete_none", "(delete (window).AwsWafCaptcha || fallback).renderCaptcha?.(el);", ""),
        ("l1_new_none", "(new (window).AwsWafCaptcha || fallback).renderCaptcha?.(el);", ""),
    ],
)
@pytest.mark.asyncio
async def test_round63_aws_waf_case_sensitive_reserved_keywords(
    name: str,
    js_body: str,
    expected_vendor: str,
) -> None:
    doc_url = "https://example.com/"
    body = f"<h1>Human verification</h1><script>{js_body}</script>".encode()
    expected_kind = "hard_challenge" if expected_vendor else "none"
    block = classify_response_block(200, {"content-type": "text/html"}, body, url=doc_url)
    assert block.kind == expected_kind, f"{name}: {block}"
    assert block.vendor == expected_vendor, f"{name}: {block}"

    stub = _StubAdaptiveTransport(
        FetchResponse(
            requested_url=doc_url,
            final_url=doc_url,
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )
    )
    extractor = TlsExtractor(config=_make_config(), transport=stub)  # type: ignore[arg-type]
    try:
        res = await extractor.extract_one(doc_url)
    finally:
        await extractor.aclose()
    if expected_kind == "hard_challenge":
        assert res.error is not None, name
        assert "HTTP 200 from origin:" in res.error, name
        assert res.metadata.block_kind == "hard_challenge", name
        assert res.metadata.block_vendor == expected_vendor, name
        assert stub.calls == 1, name
    else:
        assert res.error is None, f"{name}: {res.error}"
        assert res.metadata.block_kind == "none", name
        assert "Human verification" in (res.content or ""), name


# ---------------------------------------------------------------------------
# 64. Round 64: no-cache explicit challenges, bounded impersonate wait, clean teardown
# ---------------------------------------------------------------------------


def test_round64_conditional_cache_never_caches_explicit_challenge() -> None:
    from tls_extract.scheduler import ConditionalCache

    cache = ConditionalCache(max_entries=16, ttl_s=60.0)
    for headers, raw_headers in (
        ({"cf-mitigated": "challenge"}, []),
        ({}, [("CF-Mitigated", "challenge")]),
        ({"x-amzn-waf-action": "captcha"}, []),
        ({}, [("X-Amzn-Waf-Action", "challenge")]),
    ):
        rsp = FetchResponse(
            requested_url="https://example.com/",
            final_url="https://example.com/",
            status_code=200,
            reason="OK",
            headers=headers,
            raw_headers=raw_headers,
            body=b"",
            content_type="",
            profile="chrome136",
            transport="curl_cffi",
        )
        assert cache.should_cache(rsp) is False


@pytest.mark.asyncio
async def test_round64_extract_one_does_not_cache_http200_explicit_challenge() -> None:
    from contextlib import AsyncExitStack, suppress

    req_count = 0
    ok_body = b"<h1>restored</h1>"
    stop_event = threading.Event()
    async with AsyncExitStack() as stack:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        stack.callback(sock.close)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.listen(4)

        def serve() -> None:
            nonlocal req_count
            sock.settimeout(0.1)
            while not stop_event.is_set():
                try:
                    conn, _ = sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                req_count += 1
                try:
                    conn.recv(4096)
                    if req_count == 1:
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\n"
                            b"CF-Mitigated: challenge\r\n"
                            b"Content-Length: 1000\r\n"
                            b"Connection: close\r\n\r\n"
                        )
                    else:
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\n"
                            b"Content-Type: text/html\r\n"
                            + f"Content-Length: {len(ok_body)}\r\n".encode("ascii")
                            + b"Connection: close\r\n\r\n"
                            + ok_body
                        )
                except OSError:
                    pass
                finally:
                    with suppress(OSError):
                        conn.close()

        server_thread = threading.Thread(target=serve, daemon=True)
        server_thread.start()

        def _stop_server() -> None:
            stop_event.set()
            with suppress(OSError):
                sock.close()
            server_thread.join(timeout=2.0)

        stack.callback(_stop_server)
        cffi = CurlCffiTransport()
        stack.push_async_callback(cffi.aclose)
        cfg = _make_config(max_retries=0, cache_ttl_s=60.0, read_timeout_s=1.0, total_timeout_s=3.0)
        extractor = TlsExtractor(config=cfg, transport=cffi)
        stack.push_async_callback(extractor.aclose)
        url = f"http://127.0.0.1:{port}/flaky"
        r1 = await extractor.extract_one(url)
        r2 = await extractor.extract_one(url)

    assert cffi.active_loops() == []
    assert req_count == 2
    assert r1.metadata.block_kind == "hard_challenge"
    assert r1.metadata.block_vendor == "cloudflare"
    assert r2.error is None, r2.error
    assert r2.metadata.from_cache is False
    assert "restored" in (r2.content or "")


@pytest.mark.asyncio
async def test_round64_impersonate_explicit_challenge_bounded_wait(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    bin_path = str(_make_fake_curl_bin(tmp_path))

    class _HangingWaitProc:
        def __init__(self) -> None:
            self.stdout = _FakeChunkStream([])
            self.stderr = _FakeChunkStream([])
            self.returncode: int | None = None
            self.killed = False

        def kill(self) -> None:
            self.killed = True
            # Intentionally keep returncode=None so unbounded proc.wait() would hang

        async def wait(self) -> int:
            await asyncio.Future()
            return 0

    created: list[_HangingWaitProc] = []

    async def fake_exec_hanging(*argv: str, **kwargs: Any) -> _HangingWaitProc:
        hdr_path = Path(argv[argv.index("--dump-header") + 1])
        hdr_path.write_bytes(
            b"HTTP/1.1 200 OK\r\n"
            b"CF-Mitigated: challenge\r\n"
            b"Content-Type: application/octet-stream\r\n\r\n"
        )
        proc = _HangingWaitProc()
        created.append(proc)
        return proc

    with monkeypatch.context() as mp:
        mp.setattr(asyncio, "create_subprocess_exec", fake_exec_hanging)
        cfg = _make_config(max_retries=0, read_timeout_s=1.0, total_timeout_s=3.0)
        imp = CurlImpersonateTransport(binary_path=bin_path)
        resp = await asyncio.wait_for(
            imp.fetch("http://127.0.0.1:80/hang-wait", config=cfg, env={}),
            timeout=2.5,
        )

    assert len(created) == 1
    assert created[0].killed is True
    assert resp.status_code == 200
    assert resp.body == b""


# ---------------------------------------------------------------------------
# 65. Round 65: HTML challenge cache eviction, raw_headers & token normalization
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_round65_http200_html_challenge_evicted_and_not_cached() -> None:
    from contextlib import AsyncExitStack, suppress

    req_count = 0
    chl_body = (
        b"<html><head><title>Just a moment...</title></head>"
        b"<body><p>Enable JavaScript and cookies to continue</p></body></html>"
    )
    ok_body = b"<html><body><h1>restored</h1></body></html>"
    stop_event = threading.Event()
    async with AsyncExitStack() as stack:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        stack.callback(sock.close)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.listen(4)

        def serve() -> None:
            nonlocal req_count
            sock.settimeout(0.1)
            while not stop_event.is_set():
                try:
                    conn, _ = sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                req_count += 1
                try:
                    conn.recv(4096)
                    if req_count == 1:
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\n"
                            b"Content-Type: text/html\r\n"
                            b"Server: cloudflare\r\n"
                            + f"Content-Length: {len(chl_body)}\r\n".encode("ascii")
                            + b"Connection: close\r\n\r\n"
                            + chl_body
                        )
                    else:
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\n"
                            b"Content-Type: text/html\r\n"
                            + f"Content-Length: {len(ok_body)}\r\n".encode("ascii")
                            + b"Connection: close\r\n\r\n"
                            + ok_body
                        )
                except OSError:
                    pass
                finally:
                    with suppress(OSError):
                        conn.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()

        def _stop_server() -> None:
            stop_event.set()
            with suppress(OSError):
                sock.close()
            thread.join(timeout=2.0)

        stack.callback(_stop_server)
        cffi = CurlCffiTransport()
        stack.push_async_callback(cffi.aclose)
        cfg = _make_config(max_retries=0, cache_ttl_s=60.0, read_timeout_s=1.0, total_timeout_s=3.0)
        extractor = TlsExtractor(config=cfg, transport=cffi)
        stack.push_async_callback(extractor.aclose)
        url = f"http://127.0.0.1:{port}/html-chl"
        r1 = await extractor.extract_one(url)
        r2 = await extractor.extract_one(url)
        r3 = await extractor.extract_one(url)

    assert cffi.active_loops() == []
    assert req_count == 2
    assert r1.metadata.block_kind == "hard_challenge"
    assert r1.metadata.block_vendor == "cloudflare"
    assert r1.metadata.from_cache is False
    assert r2.error is None, r2.error
    assert r2.metadata.from_cache is False
    assert "restored" in (r2.content or "")
    assert r3.error is None, r3.error
    assert r3.metadata.from_cache is True
    assert "restored" in (r3.content or "")


def test_round65_stale_challenge_eviction_preserves_newer_cache_version() -> None:
    from tls_extract.scheduler import ConditionalCache

    cache = ConditionalCache(max_entries=16, ttl_s=60.0)
    key = ConditionalCache.make_key("https://example.com/page")
    r_v1 = FetchResponse(
        requested_url="https://example.com/page",
        final_url="https://example.com/page",
        status_code=200,
        reason="OK",
        headers={"content-type": "text/html"},
        body=b"<html><title>Just a moment...</title><p>Enable JavaScript and cookies</p></html>",
        content_type="text/html",
        profile="chrome136",
        transport="curl_cffi",
    )
    v1 = cache._put_with_version(key, r_v1)
    assert v1 is not None
    r_v2 = FetchResponse(
        requested_url="https://example.com/page",
        final_url="https://example.com/page",
        status_code=200,
        reason="OK",
        headers={"content-type": "text/html"},
        body=b"<h1>restored</h1>",
        content_type="text/html",
        profile="chrome136",
        transport="curl_cffi",
    )
    v2 = cache._put_with_version(key, r_v2)
    assert v2 is not None and v2 > v1
    cache.delete(key, expected_version=v1, mark_uncacheable=True)
    fresh = cache.get_fresh(key)
    assert fresh is not None
    assert fresh._version == v2
    assert b"restored" in fresh.response.body


@pytest.mark.parametrize(
    ("name", "dup_header_lines", "expected_vendor"),
    [
        (
            "dup_cf_mitigated",
            b"CF-Mitigated: challenge\r\nCF-Mitigated: challenge\r\n",
            "cloudflare",
        ),
        (
            "dup_aws_waf_action",
            b"X-Amzn-Waf-Action: captcha\r\nX-Amzn-Waf-Action: captcha\r\n",
            "aws_waf",
        ),
    ],
)
@pytest.mark.asyncio
async def test_round65_duplicate_challenge_headers_and_negative_controls(
    name: str,
    dup_header_lines: bytes,
    expected_vendor: str,
) -> None:
    from contextlib import AsyncExitStack, suppress

    # Negative controls: non-matching token substrings must not trigger
    assert policy.has_explicit_challenge_headers(200, {"CF-Mitigated": "challenge-mode"}) is False
    assert policy.has_explicit_challenge_headers(200, {"X-Amzn-Waf-Action": "allow"}) is False
    assert classify_response_block(200, {"CF-Mitigated": "challenge-mode"}, b"<p>ok</p>").kind == "none"
    assert classify_response_block(200, {"X-Amzn-Waf-Action": "allow"}, b"<p>ok</p>").kind == "none"

    req_count = 0
    ok_body = b"<h1>restored</h1>"
    stop_event = threading.Event()
    async with AsyncExitStack() as stack:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        stack.callback(sock.close)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.listen(4)

        def serve() -> None:
            nonlocal req_count
            sock.settimeout(0.1)
            while not stop_event.is_set():
                try:
                    conn, _ = sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                req_count += 1
                try:
                    conn.recv(4096)
                    if req_count == 1:
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\n"
                            + dup_header_lines
                            + b"Content-Length: 1000\r\n"
                            b"Connection: close\r\n\r\n"
                        )
                    else:
                        conn.sendall(
                            b"HTTP/1.1 200 OK\r\n"
                            b"Content-Type: text/html\r\n"
                            + f"Content-Length: {len(ok_body)}\r\n".encode("ascii")
                            + b"Connection: close\r\n\r\n"
                            + ok_body
                        )
                except OSError:
                    pass
                finally:
                    with suppress(OSError):
                        conn.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()

        def _stop_server() -> None:
            stop_event.set()
            with suppress(OSError):
                sock.close()
            thread.join(timeout=2.0)

        stack.callback(_stop_server)
        cffi = CurlCffiTransport()
        stack.push_async_callback(cffi.aclose)
        cfg = _make_config(max_retries=0, cache_ttl_s=60.0, read_timeout_s=1.0, total_timeout_s=3.0)
        extractor = TlsExtractor(config=cfg, transport=cffi)
        stack.push_async_callback(extractor.aclose)
        url = f"http://127.0.0.1:{port}/{name}"
        r1 = await extractor.extract_one(url)
        r2 = await extractor.extract_one(url)

    assert cffi.active_loops() == []
    assert req_count == 2, name
    assert r1.metadata.block_kind == "hard_challenge", name
    assert r1.metadata.block_vendor == expected_vendor, name
    assert r2.error is None, f"{name}: {r2.error}"
    assert r2.metadata.from_cache is False, name
    assert "restored" in (r2.content or ""), name


@pytest.mark.parametrize(
    ("name", "status_code", "raw_hdrs", "hdrs", "expected_vendor"),
    [
        ("cf_empty_hdrs", 200, [("CF-Mitigated", "challenge")], {}, "cloudflare"),
        ("cf_ct_only", 200, [("CF-Mitigated", "challenge")], {"content-type": "text/html"}, "cloudflare"),
        ("cf_matching", 200, [("CF-Mitigated", "challenge")], {"cf-mitigated": "challenge"}, "cloudflare"),
        ("aws_empty_hdrs", 200, [("X-Amzn-Waf-Action", "captcha")], {}, "aws_waf"),
        ("aws_ct_only", 200, [("X-Amzn-Waf-Action", "captcha")], {"content-type": "text/html"}, "aws_waf"),
        ("dd_403_raw_only", 403, [("X-DataDome", "protected")], {"content-type": "text/html"}, "datadome"),
    ],
)
@pytest.mark.asyncio
async def test_round65_raw_headers_only_explicit_challenge_and_no_retry(
    name: str,
    status_code: int,
    raw_hdrs: list[tuple[str, str]],
    hdrs: dict[str, str],
    expected_vendor: str,
) -> None:
    url = "https://example.com/raw-hdr"

    class _SeqStubTransport:
        def __init__(self) -> None:
            self.calls = 0

        async def fetch(self, target_url: str, **kwargs: Any) -> FetchResponse:
            self.calls += 1
            if self.calls == 1:
                return FetchResponse(
                    requested_url=target_url,
                    final_url=target_url,
                    status_code=status_code,
                    reason="OK" if status_code == 200 else "Forbidden",
                    headers=dict(hdrs),
                    raw_headers=list(raw_hdrs),
                    body=b"<p>body</p>",
                    content_type=hdrs.get("content-type", ""),
                    profile="chrome136",
                    transport="curl_cffi",
                )
            return FetchResponse(
                requested_url=target_url,
                final_url=target_url,
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html"},
                raw_headers=[("Content-Type", "text/html")],
                body=b"<h1>restored</h1>",
                content_type="text/html",
                profile="chrome136",
                transport="curl_cffi",
            )

        async def aclose(self) -> None:
            return None

    stub = _SeqStubTransport()
    cfg = _make_config(max_retries=2, cache_ttl_s=60.0)
    extractor = TlsExtractor(config=cfg, transport=stub)  # type: ignore[arg-type]
    try:
        r1 = await extractor.extract_one(url)
        r2 = await extractor.extract_one(url)
    finally:
        await extractor.aclose()
        await stub.aclose()
    assert stub.calls == 2, name
    assert r1.metadata.block_kind == "hard_challenge", name
    assert r1.metadata.block_vendor == expected_vendor, name
    assert r2.error is None, f"{name}: {r2.error}"
    assert r2.metadata.from_cache is False, name
    assert "restored" in (r2.content or ""), name

    # Direct AdaptiveTlsTransport check for 403 DataDome raw_headers-only (must not retry)
    if status_code == 403:
        dd_stub = _SeqStubTransport()
        adaptive = AdaptiveTlsTransport(curl_transport=dd_stub)  # type: ignore[arg-type]
        try:
            resp = await adaptive.fetch(url, config=_make_config(max_retries=2), env={})
        finally:
            await adaptive.aclose()
            await dd_stub.aclose()
        assert dd_stub.calls == 1
        assert resp.status_code == 403


# ---------------------------------------------------------------------------
# 66. Round 66: _on_conc_done challenge eviction & zero-cyclic-GC transport cleanup
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_round66_external_cancel_after_html_challenge_parse_evicts_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from contextlib import AsyncExitStack

    chl_html = (
        b"<html><head><title>Just a moment...</title></head>"
        b"<body><p>Enable JavaScript and cookies to continue</p></body></html>"
    )
    url = "https://example.com/r66-cancel-evict"

    class _SeqStub:
        def __init__(self) -> None:
            self.calls = 0

        async def fetch(self, target_url: str, **kwargs: Any) -> FetchResponse:
            self.calls += 1
            if self.calls == 1:
                return FetchResponse(
                    requested_url=target_url,
                    final_url=target_url,
                    status_code=200,
                    reason="OK",
                    headers={"content-type": "text/html", "server": "cloudflare"},
                    body=chl_html,
                    content_type="text/html",
                    profile="chrome136",
                    transport="curl_cffi",
                )
            return FetchResponse(
                requested_url=target_url,
                final_url=target_url,
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html"},
                body=b"<html><body><h1>restored</h1></body></html>",
                content_type="text/html",
                profile="chrome136",
                transport="curl_cffi",
            )

        async def aclose(self) -> None:
            return None

    real_parse_sync = pipeline._parse_response_sync

    # (a) Worker finishes parsing after task1 is cancelled
    classified_evt = threading.Event()
    release_evt = threading.Event()

    def gated_parse_sync(*args: Any, **kwargs: Any) -> Any:
        parsed = real_parse_sync(*args, **kwargs)
        if parsed.block_kind == "hard_challenge":
            classified_evt.set()
            release_evt.wait(timeout=3.0)
        return parsed

    async with AsyncExitStack() as stack:
        stub = _SeqStub()
        stack.push_async_callback(stub.aclose)
        extractor = TlsExtractor(config=_make_config(max_retries=0, cache_ttl_s=60.0), transport=stub)  # type: ignore[arg-type]
        stack.push_async_callback(extractor.aclose)
        stack.callback(release_evt.set)
        with monkeypatch.context() as mp:
            mp.setattr(pipeline, "_parse_response_sync", gated_parse_sync)
            task1 = asyncio.create_task(extractor.extract_one(url))
            async with asyncio.timeout(5.0):
                while not classified_evt.is_set():
                    if task1.done():
                        pytest.fail(f"task1 finished before classifying challenge: {task1.result()!r}")
                    await asyncio.sleep(0.005)
            task1.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task1
            release_evt.set()
            deadline = time.monotonic() + 2.0
            while extractor.scheduler.cache._entries and time.monotonic() < deadline:
                await asyncio.sleep(0.005)
            assert not extractor.scheduler.cache._entries
        r2 = await extractor.extract_one(url)
    assert stub.calls == 2
    assert r2.error is None, r2.error
    assert r2.metadata.from_cache is False
    assert "restored" in (r2.content or "")

    # (b) Worker finishes parsing BEFORE task1.cancel() runs, before _finish_on_loop delivers parse_fut
    async with AsyncExitStack() as stack:
        stub_b = _SeqStub()
        stack.push_async_callback(stub_b.aclose)
        extractor_b = TlsExtractor(config=_make_config(max_retries=0, cache_ttl_s=60.0), transport=stub_b)  # type: ignore[arg-type]
        stack.push_async_callback(extractor_b.aclose)
        loop = asyncio.get_running_loop()
        orig_call_soon_ts = loop.call_soon_threadsafe
        target_holder: list[asyncio.Task[Any]] = []
        cancel_injected = False

        def intercept_call_soon_ts(cb: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
            nonlocal cancel_injected
            if (
                not cancel_injected
                and getattr(cb, "__name__", "") == "_finish_on_loop"
                and target_holder
            ):
                cancel_injected = True
                orig_call_soon_ts(target_holder[0].cancel)
            return orig_call_soon_ts(cb, *args, **kwargs)

        with monkeypatch.context() as mp:
            mp.setattr(loop, "call_soon_threadsafe", intercept_call_soon_ts)
            task_b = asyncio.create_task(extractor_b.extract_one(url))
            target_holder.append(task_b)
            with pytest.raises(asyncio.CancelledError):
                await task_b
        assert cancel_injected is True
        assert not extractor_b.scheduler.cache._entries
        r2_b = await extractor_b.extract_one(url)
    assert stub_b.calls == 2
    assert r2_b.error is None, r2_b.error
    assert r2_b.metadata.from_cache is False
    assert "restored" in (r2_b.content or "")


@pytest.mark.asyncio
async def test_round66_cancel_during_transport_cleanup_releases_refs_without_gc(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import gc
    import weakref

    from tls_extract import transport as transport_mod

    bin_path = str(_make_fake_curl_bin(tmp_path))

    class _CancelParentOnCancelStream:
        def __init__(self, target_ref: weakref.ReferenceType[asyncio.Task[Any]]) -> None:
            self._target_ref = target_ref
            self.fired = False
            self.reads = 0

        async def read(self, n: int = -1) -> bytes:
            self.reads += 1
            if self.fired:
                return b""
            try:
                await asyncio.sleep(5.0)
            except asyncio.CancelledError:
                if not self.fired:
                    self.fired = True
                    target = self._target_ref()
                    if target is not None and not target.done():
                        target.cancel()
                        await asyncio.sleep(0.01)
                raise
            return b""

    gc_was_enabled = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        # (a) CurlImpersonateTransport._read_subprocess_hop() cancel inside _cancel_and_await_task(read_task)
        holder_a: list[weakref.ReferenceType[asyncio.Task[Any]]] = []
        proc_refs_a: list[weakref.ReferenceType[_FakeProc]] = []

        async def fake_exec_a(*argv: str, **kwargs: Any) -> _FakeProc:
            hdr_path = Path(argv[argv.index("--dump-header") + 1])
            hdr_path.write_bytes(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n")
            proc = _FakeProc([])
            proc.stdout = _CancelParentOnCancelStream(holder_a[0])  # type: ignore[assignment]
            proc.stderr = _FakeChunkStream([])
            proc_refs_a.append(weakref.ref(proc))
            return proc

        with monkeypatch.context() as mp:
            mp.setattr(asyncio, "create_subprocess_exec", fake_exec_a)
            adapter: CurlImpersonateTransport | None = CurlImpersonateTransport(binary_path=bin_path)
            adapter_ref = weakref.ref(adapter)
            cfg = _make_config(max_retries=0, read_timeout_s=0.05, total_timeout_s=1.0)
            task_a: asyncio.Task[Any] | None = asyncio.create_task(
                adapter.fetch("http://127.0.0.1:80/r66-gc-a", config=cfg, env={})
            )
            task_a_ref = weakref.ref(task_a)
            holder_a.append(task_a_ref)
            with pytest.raises(asyncio.CancelledError):
                await task_a
        proc_ref_a = proc_refs_a[0]
        holder_a.clear()
        proc_refs_a.clear()
        fake_exec_a = None  # type: ignore[assignment]
        task_a = None
        adapter = None
        await asyncio.sleep(0)
        assert proc_ref_a() is None
        assert task_a_ref() is None
        assert adapter_ref() is None

        # (b) Direct _terminate_process(proc) cancel mid-drain
        proc_b: _FakeProc | None = _FakeProc([])
        proc_b_ref = weakref.ref(proc_b)

        async def _run_term(p: _FakeProc) -> None:
            await transport_mod._terminate_process(p, drain_timeout_s=0.05, wait_timeout_s=0.2)  # type: ignore[arg-type]

        task_b: asyncio.Task[Any] | None = asyncio.create_task(_run_term(proc_b))
        task_b_ref = weakref.ref(task_b)
        proc_b.stdout = _CancelParentOnCancelStream(task_b_ref)  # type: ignore[assignment]
        proc_b.stderr = _FakeChunkStream([])
        proc_b = None
        with pytest.raises(asyncio.CancelledError):
            await task_b
        task_b = None
        _run_term = None  # type: ignore[assignment]
        await asyncio.sleep(0)
        assert proc_b_ref() is None
        assert task_b_ref() is None
    finally:
        if gc_was_enabled:
            gc.enable()


# ---------------------------------------------------------------------------
# 67. Round 67: unverified cache eviction on pre-submit cancel & verified preservation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_round67_cancel_while_waiting_for_parse_slot_evicts_unverified_challenge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from contextlib import AsyncExitStack

    from tls_extract.scheduler import ConditionalCache

    blocker_url = "https://example.com/r67-blocker"
    target_url = "https://example.com/r67-target"
    chl_html = (
        b"<html><head><title>Just a moment...</title></head>"
        b"<body><p>Enable JavaScript and cookies to continue</p></body></html>"
    )
    target_fetches = 0
    parsed_urls: list[str] = []
    blocker_entered = threading.Event()
    release_blocker = threading.Event()
    real_parse_sync = pipeline._parse_response_sync

    def gated_parse_sync(resp: FetchResponse, *args: Any, **kwargs: Any) -> Any:
        parsed_urls.append(resp.final_url or resp.requested_url)
        if (resp.final_url or resp.requested_url) == blocker_url:
            blocker_entered.set()
            release_blocker.wait(timeout=5.0)
        return real_parse_sync(resp, *args, **kwargs)

    class _Stub:
        async def fetch(self, url: str, **kwargs: Any) -> FetchResponse:
            nonlocal target_fetches
            if url == blocker_url:
                return FetchResponse(
                    requested_url=url,
                    final_url=url,
                    status_code=200,
                    reason="OK",
                    headers={"content-type": "text/html"},
                    body=b"<html><body><h1>blocker</h1></body></html>",
                    content_type="text/html",
                    profile="chrome136",
                    transport="curl_cffi",
                )
            target_fetches += 1
            if target_fetches == 1:
                return FetchResponse(
                    requested_url=url,
                    final_url=url,
                    status_code=200,
                    reason="OK",
                    headers={"content-type": "text/html", "server": "cloudflare"},
                    body=chl_html,
                    content_type="text/html",
                    profile="chrome136",
                    transport="curl_cffi",
                )
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html"},
                body=b"<html><body><h1>restored</h1></body></html>",
                content_type="text/html",
                profile="chrome136",
                transport="curl_cffi",
            )

        async def aclose(self) -> None:
            return None

    async with AsyncExitStack() as stack:
        stub = _Stub()
        stack.push_async_callback(stub.aclose)
        extractor = TlsExtractor(
            config=_make_config(max_retries=0, cache_ttl_s=60.0),
            transport=stub,  # type: ignore[arg-type]
            max_parse_workers=1,
        )
        stack.push_async_callback(extractor.aclose)
        stack.callback(release_blocker.set)

        with monkeypatch.context() as mp:
            mp.setattr(pipeline, "_parse_response_sync", gated_parse_sync)
            blocker_task = asyncio.create_task(extractor.extract_one(blocker_url))
            async with asyncio.timeout(5.0):
                while not blocker_entered.is_set():
                    if blocker_task.done():
                        pytest.fail(f"blocker finished early: {blocker_task.result()!r}")
                    await asyncio.sleep(0.005)

            task_target = asyncio.create_task(extractor.extract_one(target_url))
            async with asyncio.timeout(5.0):
                while not (target_fetches == 1 and len(extractor._parse_waiters) >= 1):
                    if task_target.done():
                        pytest.fail(f"target finished early: {task_target.result()!r}")
                    await asyncio.sleep(0.005)

            assert not task_target.done()
            assert target_url not in parsed_urls
            task_target.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task_target

            assert target_url not in parsed_urls
            # Target cache entry must have been evicted (only blocker may remain).
            assert not any(
                e.url == target_url for e in extractor.scheduler.cache._entries.values()
            )
            release_blocker.set()
            r_blocker = await blocker_task
            assert r_blocker.error is None

            r2 = await extractor.extract_one(target_url)
            assert target_fetches == 2
            assert r2.error is None, r2.error
            assert r2.metadata.from_cache is False
            assert r2.metadata.block_kind == "none"
            assert "restored" in (r2.content or "")

            # Positive control: cancelling a subsequent waiter on an already-verified entry does NOT evict it
            blocker_entered.clear()
            release_blocker.clear()
            blocker_task_2 = asyncio.create_task(extractor.extract_one(blocker_url, bypass_cache=True))
            async with asyncio.timeout(5.0):
                while not blocker_entered.is_set():
                    if blocker_task_2.done():
                        pytest.fail(f"blocker2 finished early: {blocker_task_2.result()!r}")
                    await asyncio.sleep(0.005)

            task_3 = asyncio.create_task(extractor.extract_one(target_url))
            async with asyncio.timeout(5.0):
                while len(extractor._parse_waiters) < 1:
                    if task_3.done():
                        pytest.fail(f"task_3 finished early: {task_3.result()!r}")
                    await asyncio.sleep(0.005)
            task_3.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task_3
            release_blocker.set()
            await blocker_task_2

            r4 = await extractor.extract_one(target_url)
            assert target_fetches == 2
            assert r4.error is None, r4.error
            assert r4.metadata.from_cache is True
            assert "restored" in (r4.content or "")

    # Unit control: stale delete_if_unverified(key, expected_version=v1) never clobbers newer v2
    cache = ConditionalCache(max_entries=16, ttl_s=60.0)
    k = ConditionalCache.make_key("https://example.com/v-ctrl")
    v1 = cache._put_with_version(
        k,
        FetchResponse(
            requested_url="https://example.com/v-ctrl",
            final_url="https://example.com/v-ctrl",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=chl_html,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        ),
    )
    v2 = cache._put_with_version(
        k,
        FetchResponse(
            requested_url="https://example.com/v-ctrl",
            final_url="https://example.com/v-ctrl",
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html"},
            body=b"<h1>restored</h1>",
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        ),
    )
    assert v1 is not None and v2 is not None and v2 > v1
    cache.delete_if_unverified(k, expected_version=v1)
    live = cache.get_fresh(k)
    assert live is not None
    assert live._version == v2
    assert b"restored" in live.response.body


@pytest.mark.parametrize("use_external_scheduler", [False, True])
@pytest.mark.parametrize("cancel_mode", ["task", "event"])
async def test_round68_early_cancel_after_fetch_put_evicts_challenge(
    use_external_scheduler: bool,
    cancel_mode: str,
) -> None:
    """Cancel scheduled right before fetch returns (and after cache put) evicts challenge on both schedulers."""
    from contextlib import AsyncExitStack

    from tls_extract.scheduler import ConditionalCache, FetchScheduler

    cfg = _make_config(max_retries=0, cache_ttl_s=60.0)
    target_url = "https://example.com/r68-early-cancel"
    chl_html = (
        b"<html><head><title>Just a moment...</title></head>"
        b"<body><script>window._cf_chl_opt = {};</script></body></html>"
    )
    calls = 0
    put_versions: list[int] = []
    cancel_event = threading.Event()
    task_holder: list[asyncio.Task[ExtractResult] | None] = [None]
    loop = asyncio.get_running_loop()

    class _Stub:
        async def fetch(self, url: str, **kwargs: Any) -> FetchResponse:
            nonlocal calls
            calls += 1
            if calls == 1:
                if cancel_mode == "task":
                    def _cancel_task() -> None:
                        t = task_holder[0]
                        if t is not None and not t.done():
                            t.cancel()

                    loop.call_soon(_cancel_task)
                else:
                    loop.call_soon(cancel_event.set)
                return FetchResponse(
                    requested_url=url,
                    final_url=url,
                    status_code=200,
                    reason="OK",
                    headers={"content-type": "text/html", "server": "cloudflare"},
                    body=chl_html,
                    content_type="text/html",
                    profile="chrome136",
                    transport="curl_cffi",
                )
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html"},
                body=b"<html><body><h1>restored</h1></body></html>",
                content_type="text/html",
                profile="chrome136",
                transport="curl_cffi",
            )

        async def aclose(self) -> None:
            return None

    async with AsyncExitStack() as stack:
        stub = _Stub()
        stack.push_async_callback(stub.aclose)
        ext_scheduler: FetchScheduler | None = None
        if use_external_scheduler:
            ext_scheduler = FetchScheduler(
                cfg,
                cache=ConditionalCache(max_entries=16, ttl_s=60.0),
            )
            stack.callback(ext_scheduler.cache.close)
        extractor = TlsExtractor(
            config=cfg,
            transport=stub,  # type: ignore[arg-type]
            scheduler=ext_scheduler,
            max_parse_workers=1,
        )
        stack.push_async_callback(extractor.aclose)

        # Confirm _put_with_version actually stored call 1 before cancellation evicted it.
        orig_put = extractor.scheduler.cache._put_with_version

        def _spy_put(*args: Any, **kwargs: Any) -> int | None:
            ver = orig_put(*args, **kwargs)
            if ver is not None:
                put_versions.append(ver)
            return ver

        extractor.scheduler.cache._put_with_version = _spy_put  # type: ignore[method-assign]

        if cancel_mode == "task":
            t1 = asyncio.create_task(extractor.extract_one(target_url))
            task_holder[0] = t1
            with pytest.raises(asyncio.CancelledError):
                await t1
        else:
            r1 = await extractor.extract_one(target_url, is_cancelled=cancel_event.is_set)
            assert r1.error is not None
            assert "cancel" in r1.error.lower()

        assert calls == 1
        assert len(put_versions) == 1
        assert not any(
            e.url == target_url for e in extractor.scheduler.cache._entries.values()
        )

        r2 = await extractor.extract_one(target_url)
        assert calls == 2
        assert r2.error is None, r2.error
        assert r2.metadata.from_cache is False
        assert r2.metadata.block_kind == "none"
        assert "restored" in (r2.content or "")


def test_round68_lru_eviction_304_preserves_verified() -> None:
    """Clones from get_fresh/get_revalidator preserve _verified across LRU eviction + 304 restore."""
    from tls_extract.scheduler import ConditionalCache

    now = [100.0]
    cache = ConditionalCache(max_entries=1, ttl_s=60.0, clock=lambda: now[0])

    # Fresh clone preserves _verified.
    url_f = "https://example.com/r68-fresh"
    key_f = ConditionalCache.make_key(url_f)
    ver_f = cache._put_with_version(
        key_f,
        FetchResponse(
            requested_url=url_f,
            final_url=url_f,
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html", "cache-control": "max-age=60"},
            body=b"<h1>fresh</h1>",
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        ),
    )
    assert ver_f is not None
    cache.mark_verified(key_f, expected_version=ver_f)
    fresh_clone = cache.get_fresh(key_f, acquire_unverified=True)
    assert fresh_clone is not None
    assert fresh_clone._verified is True
    assert cache._entries[key_f]._unverified_consumers == 0

    # Stale no-cache entry with ETag evicted during 304 revalidation still restores _verified=True.
    url_a = "https://example.com/r68-a"
    key_a = ConditionalCache.make_key(url_a)
    ver_a = cache._put_with_version(
        key_a,
        FetchResponse(
            requested_url=url_a,
            final_url=url_a,
            status_code=200,
            reason="OK",
            headers={
                "content-type": "text/html",
                "cache-control": "no-cache",
                "etag": '"v1"',
            },
            body=b"<h1>a</h1>",
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        ),
    )
    assert ver_a is not None
    cache.mark_verified(key_a, expected_version=ver_a)
    reval_a = cache.get_revalidator(key_a)
    assert reval_a is not None
    assert reval_a._verified is True

    # Evict url_a from max_entries=1 cache with url_b.
    url_b = "https://example.com/r68-b"
    key_b = ConditionalCache.make_key(url_b)
    assert cache._put_with_version(
        key_b,
        FetchResponse(
            requested_url=url_b,
            final_url=url_b,
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html", "cache-control": "max-age=60"},
            body=b"<h1>b</h1>",
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        ),
    ) is not None
    assert key_a not in cache._entries

    resp_304 = FetchResponse(
        requested_url=url_a,
        final_url=url_a,
        status_code=304,
        reason="Not Modified",
        headers={"cache-control": "max-age=60", "etag": '"v1"'},
        body=b"",
        content_type="",
        profile="chrome136",
        transport="curl_cffi",
    )
    refreshed, ver_a2, leased = cache._refresh_not_modified_with_version(
        key_a,
        resp_304,
        fallback_entry=reval_a,
        expected_version=reval_a._version,
        acquire_unverified=True,
    )
    assert refreshed is not None
    assert ver_a2 is not None
    assert leased is False
    assert cache._entries[key_a]._verified is True

    cache.release_unverified_consumer(key_a, expected_version=ver_a2)
    restored = cache.get_fresh(key_a)
    assert restored is not None
    assert restored._verified is True
    assert b"<h1>a</h1>" in restored.response.body


async def test_round68_coalesced_waiter_cancel_preserves_survivor_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cancelling one coalesced waiter preserves cache for survivor; cancelling both evicts challenge."""
    from contextlib import AsyncExitStack

    blocker_url = "https://example.com/r68-blocker"
    clean_url = "https://example.com/r68-clean"
    chl_url = "https://example.com/r68-chl"
    chl_html = (
        b"<html><head><title>Just a moment...</title></head>"
        b"<body><script>window._cf_chl_opt = {};</script></body></html>"
    )
    blocker_entered = threading.Event()
    release_blocker = threading.Event()
    clean_fetch_started = asyncio.Event()
    release_clean_fetch = asyncio.Event()
    chl_fetch_started = asyncio.Event()
    release_chl_fetch = asyncio.Event()
    fetches: dict[str, int] = {clean_url: 0, chl_url: 0}
    real_parse_sync = pipeline._parse_response_sync

    def gated_parse_sync(resp: FetchResponse, *args: Any, **kwargs: Any) -> Any:
        if resp.requested_url == blocker_url:
            blocker_entered.set()
            release_blocker.wait(timeout=5.0)
        return real_parse_sync(resp, *args, **kwargs)

    class _Stub:
        async def fetch(self, url: str, **kwargs: Any) -> FetchResponse:
            if url == blocker_url:
                return FetchResponse(
                    requested_url=url,
                    final_url=url,
                    status_code=200,
                    reason="OK",
                    headers={"content-type": "text/html"},
                    body=b"<html><body><h1>blocker</h1></body></html>",
                    content_type="text/html",
                    profile="chrome136",
                    transport="curl_cffi",
                )
            fetches[url] += 1
            if url == clean_url:
                clean_fetch_started.set()
                await release_clean_fetch.wait()
                return FetchResponse(
                    requested_url=url,
                    final_url=url,
                    status_code=200,
                    reason="OK",
                    headers={"content-type": "text/html"},
                    body=b"<html><body><h1>clean</h1></body></html>",
                    content_type="text/html",
                    profile="chrome136",
                    transport="curl_cffi",
                )
            if fetches[chl_url] == 1:
                chl_fetch_started.set()
                await release_chl_fetch.wait()
                return FetchResponse(
                    requested_url=url,
                    final_url=url,
                    status_code=200,
                    reason="OK",
                    headers={"content-type": "text/html", "server": "cloudflare"},
                    body=chl_html,
                    content_type="text/html",
                    profile="chrome136",
                    transport="curl_cffi",
                )
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html"},
                body=b"<html><body><h1>recovered</h1></body></html>",
                content_type="text/html",
                profile="chrome136",
                transport="curl_cffi",
            )

        async def aclose(self) -> None:
            return None

    async with AsyncExitStack() as stack:
        stub = _Stub()
        stack.push_async_callback(stub.aclose)
        extractor = TlsExtractor(
            config=_make_config(max_retries=0, cache_ttl_s=60.0),
            transport=stub,  # type: ignore[arg-type]
            max_parse_workers=1,
        )
        stack.push_async_callback(extractor.aclose)
        stack.callback(release_blocker.set)
        stack.callback(release_clean_fetch.set)
        stack.callback(release_chl_fetch.set)

        with monkeypatch.context() as mp:
            mp.setattr(pipeline, "_parse_response_sync", gated_parse_sync)

            # Part A: two coalesced waiters on a clean page; cancel waiter 2, waiter 1 keeps cache warm.
            blocker_task = asyncio.create_task(extractor.extract_one(blocker_url, bypass_cache=True))
            async with asyncio.timeout(5.0):
                while not blocker_entered.is_set():
                    if blocker_task.done():
                        pytest.fail(f"blocker finished early: {blocker_task.result()!r}")
                    await asyncio.sleep(0.005)

            t1 = asyncio.create_task(extractor.extract_one(clean_url))
            async with asyncio.timeout(5.0):
                await clean_fetch_started.wait()
            loop_state = extractor.scheduler._get_loop_state()
            assert len(loop_state.inflight) == 1
            clean_key, clean_entry = next(iter(loop_state.inflight.items()))
            t2 = asyncio.create_task(extractor.extract_one(clean_url))
            async with asyncio.timeout(5.0):
                while clean_entry.waiters < 2:
                    if t1.done() or t2.done() or loop_state.inflight.get(clean_key) is not clean_entry:
                        pytest.fail("coalesced clean waiter failed to join in-flight entry")
                    await asyncio.sleep(0.002)
            assert clean_entry.waiters == 2
            clean_entry = None
            loop_state = None
            release_clean_fetch.set()

            async with asyncio.timeout(5.0):
                while len(extractor._parse_waiters) < 2:
                    if t1.done() or t2.done():
                        pytest.fail("coalesced clean waiter finished before queueing")
                    await asyncio.sleep(0.005)

            assert fetches[clean_url] == 1
            t2.cancel()
            with pytest.raises(asyncio.CancelledError):
                await t2

            assert sum(
                1 for e in extractor.scheduler.cache._entries.values() if e.url == clean_url
            ) == 1
            release_blocker.set()
            await blocker_task
            r1 = await t1
            assert r1.error is None, r1.error
            assert "clean" in (r1.content or "")
            assert sum(
                1 for e in extractor.scheduler.cache._entries.values() if e.url == clean_url
            ) == 1

            r3 = await extractor.extract_one(clean_url)
            assert r3.error is None, r3.error
            assert r3.metadata.from_cache is True
            assert fetches[clean_url] == 1

            # Part B: two coalesced waiters on a challenge page; cancelling BOTH evicts the entry.
            blocker_entered.clear()
            release_blocker.clear()
            blocker_task_2 = asyncio.create_task(extractor.extract_one(blocker_url, bypass_cache=True))
            async with asyncio.timeout(5.0):
                while not blocker_entered.is_set():
                    if blocker_task_2.done():
                        pytest.fail(f"blocker2 finished early: {blocker_task_2.result()!r}")
                    await asyncio.sleep(0.005)

            w1 = asyncio.create_task(extractor.extract_one(chl_url))
            async with asyncio.timeout(5.0):
                await chl_fetch_started.wait()
            loop_state = extractor.scheduler._get_loop_state()
            assert len(loop_state.inflight) == 1
            chl_key, chl_entry = next(iter(loop_state.inflight.items()))
            w2 = asyncio.create_task(extractor.extract_one(chl_url))
            async with asyncio.timeout(5.0):
                while chl_entry.waiters < 2:
                    if w1.done() or w2.done() or loop_state.inflight.get(chl_key) is not chl_entry:
                        pytest.fail("coalesced challenge waiter failed to join in-flight entry")
                    await asyncio.sleep(0.002)
            assert chl_entry.waiters == 2
            chl_entry = None
            loop_state = None
            release_chl_fetch.set()

            async with asyncio.timeout(5.0):
                while len(extractor._parse_waiters) < 2:
                    if w1.done() or w2.done():
                        pytest.fail("coalesced challenge waiter finished before queueing")
                    await asyncio.sleep(0.005)

            assert fetches[chl_url] == 1
            w1.cancel()
            w2.cancel()
            with pytest.raises(asyncio.CancelledError):
                await w1
            with pytest.raises(asyncio.CancelledError):
                await w2

            assert not any(
                e.url == chl_url for e in extractor.scheduler.cache._entries.values()
            )
            release_blocker.set()
            await blocker_task_2

            r_after = await extractor.extract_one(chl_url)
            assert fetches[chl_url] == 2
            assert r_after.error is None, r_after.error
            assert r_after.metadata.from_cache is False
            assert r_after.metadata.block_kind == "none"
            assert "recovered" in (r_after.content or "")


def test_round68_loopback_server_start_failure_closes_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_LoopbackServer.start() closes the server socket without calling shutdown() if start() raises."""
    srv = _LoopbackServer(lambda h: _send_bytes(h, 200, b"ok"))
    shutdown_called = False

    def _forbid_shutdown() -> None:
        nonlocal shutdown_called
        shutdown_called = True

    def _boom() -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(srv.server, "shutdown", _forbid_shutdown)
    monkeypatch.setattr(srv._thread, "start", _boom)

    with pytest.raises(RuntimeError, match="boom"):
        srv.start()

    assert srv.server.socket.fileno() == -1
    assert shutdown_called is False


async def test_round69_parse_error_lease_accounting_and_cancel_races(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Repeated parse errors keep _unverified_consumers==0; event+error and cancel+error evict cleanly."""
    from contextlib import AsyncExitStack

    from tls_extract.scheduler import ConditionalCache, FetchScheduler

    chl_html = (
        b"<html><head><title>Just a moment...</title></head>"
        b"<body><script>window._cf_chl_opt = {};</script></body></html>"
    )
    cfg = _make_config(max_retries=0, cache_ttl_s=60.0)

    # (a) 3 consecutive synthetic ValueError parse failures keep cached entry with _unverified_consumers == 0.
    url_a = "https://example.com/r69-err-a"
    fetches_a = 0
    blocker_url = "https://example.com/r69-blocker"
    blocker_entered = threading.Event()
    release_blocker = threading.Event()
    real_parse_sync = pipeline._parse_response_sync

    def _parse_err_a(resp: FetchResponse, *args: Any, **kwargs: Any) -> Any:
        if resp.requested_url == blocker_url:
            blocker_entered.set()
            release_blocker.wait(timeout=5.0)
            return real_parse_sync(resp, *args, **kwargs)
        if resp.requested_url == url_a:
            raise ValueError("synthetic parse failure")
        return real_parse_sync(resp, *args, **kwargs)

    class _StubA:
        async def fetch(self, url: str, **kwargs: Any) -> FetchResponse:
            nonlocal fetches_a
            if url == url_a:
                fetches_a += 1
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html"},
                body=b"<html><body><h1>ok</h1></body></html>",
                content_type="text/html",
                profile="chrome136",
                transport="curl_cffi",
            )

        async def aclose(self) -> None:
            return None

    async with AsyncExitStack() as stack:
        stub_a = _StubA()
        stack.push_async_callback(stub_a.aclose)
        ext_scheduler = FetchScheduler(cfg, cache=ConditionalCache(max_entries=16, ttl_s=60.0))
        stack.callback(ext_scheduler.cache.close)
        extractor = TlsExtractor(
            config=cfg,
            transport=stub_a,  # type: ignore[arg-type]
            scheduler=ext_scheduler,
            max_parse_workers=1,
        )
        stack.push_async_callback(extractor.aclose)
        stack.callback(release_blocker.set)

        with monkeypatch.context() as mp:
            mp.setattr(pipeline, "_parse_response_sync", _parse_err_a)
            for _ in range(3):
                res = await extractor.extract_one(url_a)
                assert res.error is not None and "synthetic parse failure" in res.error
                entries_a = [e for e in ext_scheduler.cache._entries.values() if e.url == url_a]
                assert len(entries_a) == 1
                assert entries_a[0]._verified is False
                assert entries_a[0]._unverified_consumers == 0

            await extractor.aclose()
            entries_after_close = [e for e in ext_scheduler.cache._entries.values() if e.url == url_a]
            assert len(entries_after_close) == 1
            assert entries_after_close[0]._unverified_consumers == 0

            # Subsequent cancelled waiter on a fresh extractor sharing ext_scheduler evicts it cleanly.
            extractor2 = TlsExtractor(
                config=cfg,
                transport=stub_a,  # type: ignore[arg-type]
                scheduler=ext_scheduler,
                max_parse_workers=1,
            )
            stack.push_async_callback(extractor2.aclose)
            blocker_task = asyncio.create_task(extractor2.extract_one(blocker_url, bypass_cache=True))
            async with asyncio.timeout(5.0):
                while not blocker_entered.is_set():
                    if blocker_task.done():
                        pytest.fail(f"blocker finished early: {blocker_task.result()!r}")
                    await asyncio.sleep(0.002)
            t_cancel = asyncio.create_task(extractor2.extract_one(url_a))
            async with asyncio.timeout(5.0):
                while len(extractor2._parse_waiters) < 1:
                    if t_cancel.done():
                        pytest.fail(f"t_cancel finished early: {t_cancel.result()!r}")
                    await asyncio.sleep(0.002)
            t_cancel.cancel()
            with pytest.raises(asyncio.CancelledError):
                await t_cancel
            release_blocker.set()
            await blocker_task
            assert not any(e.url == url_a for e in ext_scheduler.cache._entries.values())
            assert fetches_a == 1

    # (b) Simultaneous is_cancelled + parse error on Cloudflare challenge evicts and returns cancelled.
    url_b = "https://example.com/r69-event-err"
    fetches_b = 0
    cancel_evt_b = threading.Event()

    def _parse_err_b(resp: FetchResponse, *args: Any, **kwargs: Any) -> Any:
        if resp.requested_url == url_b and fetches_b == 1:
            cancel_evt_b.set()
            raise RuntimeError("boom after cancel")
        return real_parse_sync(resp, *args, **kwargs)

    class _StubB:
        async def fetch(self, url: str, **kwargs: Any) -> FetchResponse:
            nonlocal fetches_b
            fetches_b += 1
            if fetches_b == 1:
                return FetchResponse(
                    requested_url=url,
                    final_url=url,
                    status_code=200,
                    reason="OK",
                    headers={"content-type": "text/html", "server": "cloudflare"},
                    body=chl_html,
                    content_type="text/html",
                    profile="chrome136",
                    transport="curl_cffi",
                )
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html"},
                body=b"<html><body><h1>restored</h1></body></html>",
                content_type="text/html",
                profile="chrome136",
                transport="curl_cffi",
            )

        async def aclose(self) -> None:
            return None

    async with AsyncExitStack() as stack:
        stub_b = _StubB()
        stack.push_async_callback(stub_b.aclose)
        extractor_b = TlsExtractor(
            config=cfg,
            transport=stub_b,  # type: ignore[arg-type]
            max_parse_workers=1,
        )
        stack.push_async_callback(extractor_b.aclose)
        with monkeypatch.context() as mp:
            mp.setattr(pipeline, "_parse_response_sync", _parse_err_b)
            r1 = await extractor_b.extract_one(url_b, is_cancelled=cancel_evt_b.is_set)
            assert r1.error == "Extraction cancelled"
            assert not any(e.url == url_b for e in extractor_b.scheduler.cache._entries.values())
            r2 = await extractor_b.extract_one(url_b)
            assert fetches_b == 2
            assert r2.error is None, r2.error
            assert r2.metadata.from_cache is False
            assert r2.metadata.block_kind == "none"
            assert "restored" in (r2.content or "")

    # (c) Task.cancel() racing a delivered non-cancelled error outcome evicts unverified entry cleanly.
    url_c = "https://example.com/r69-cancel-err-race"
    fetches_c = 0
    task_c_holder: list[asyncio.Task[ExtractResult] | None] = [None]
    delivered_race_fired = threading.Event()

    def _parse_err_c(resp: FetchResponse, *args: Any, **kwargs: Any) -> Any:
        if resp.requested_url == url_c and fetches_c == 1:
            raise RuntimeError("error before cancel")
        return real_parse_sync(resp, *args, **kwargs)

    class _StubC:
        async def fetch(self, url: str, **kwargs: Any) -> FetchResponse:
            nonlocal fetches_c
            fetches_c += 1
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html", "server": "cloudflare"},
                body=chl_html if fetches_c == 1 else b"<html><body><h1>restored-c</h1></body></html>",
                content_type="text/html",
                profile="chrome136",
                transport="curl_cffi",
            )

        async def aclose(self) -> None:
            return None

    async with AsyncExitStack() as stack:
        stub_c = _StubC()
        stack.push_async_callback(stub_c.aclose)
        extractor_c = TlsExtractor(
            config=cfg,
            transport=stub_c,  # type: ignore[arg-type]
            max_parse_workers=1,
        )
        stack.push_async_callback(extractor_c.aclose)
        loop = asyncio.get_running_loop()
        orig_create_future = loop.create_future

        def _spy_create_future() -> asyncio.Future[Any]:
            fut = orig_create_future()
            orig_set_result = fut.set_result

            def _wrapped_set_result(val: Any) -> None:
                orig_set_result(val)
                if (
                    isinstance(val, pipeline._ParseOutcome)
                    and val.error == "error before cancel"
                    and val.lease_handed_back is True
                    and not delivered_race_fired.is_set()
                ):
                    delivered_race_fired.set()
                    t = task_c_holder[0]
                    if t is not None and not t.done():
                        t.cancel()

            fut.set_result = _wrapped_set_result  # type: ignore[method-assign]
            return fut

        with monkeypatch.context() as mp:
            mp.setattr(pipeline, "_parse_response_sync", _parse_err_c)
            mp.setattr(loop, "create_future", _spy_create_future)
            tc = asyncio.create_task(extractor_c.extract_one(url_c))
            task_c_holder[0] = tc
            with pytest.raises(asyncio.CancelledError):
                await tc
            assert delivered_race_fired.is_set()
            assert not any(e.url == url_c for e in extractor_c.scheduler.cache._entries.values())
            rc2 = await extractor_c.extract_one(url_c)
            assert fetches_c == 2
            assert rc2.error is None, rc2.error
            assert "restored-c" in (rc2.content or "")


async def test_round69_duplicate_and_case_variant_content_type() -> None:
    """Duplicate/case-variant Content-Type headers reduce cleanly in policy, transport, and live loopback."""
    from contextlib import AsyncExitStack

    from tls_extract.policy import (
        _normalize_response_headers,
        is_abortable_binary_content_type,
        normalize_content_type_values,
    )
    from tls_extract.transport import _headers_list_to_dict

    chl_html = (
        b"<html><head><title>Just a moment...</title></head>"
        b"<body><script>window._cf_chl_opt = {};</script></body></html>"
    )

    # Direct classify_response_block with duplicate Content-Type: text/html.
    dup_block = classify_response_block(
        200,
        {},
        chl_html,
        raw_headers=[("Content-Type", "text/html"), ("Content-Type", "text/html")],
    )
    assert dup_block.kind == "hard_challenge"
    assert dup_block.vendor == "cloudflare"

    # Case mismatch between headers dict and raw_headers deduplicates cleanly.
    grouped_case = _normalize_response_headers(
        {"content-type": "TEXT/HTML"},
        [("Content-Type", "text/html")],
    )
    assert len(grouped_case["content-type"]) == 1
    case_block = classify_response_block(
        200,
        {"content-type": "TEXT/HTML"},
        chl_html,
        raw_headers=[("Content-Type", "text/html")],
    )
    assert case_block.kind == "hard_challenge"
    assert case_block.vendor == "cloudflare"

    # Charset inheritance, quoted comma parameter, escaped quote, and conflicting essences (WHATWG Fetch).
    assert (
        normalize_content_type_values(["text/html; charset=windows-1251", "text/html"])
        == "text/html;charset=windows-1251"
    )
    assert (
        normalize_content_type_values(
            ["text/html; charset=WINDOWS-1251", "text/html; charset=windows-1251"]
        )
        == "text/html;charset=windows-1251"
    )
    assert (
        normalize_content_type_values(["text/html; charset=iso-8859-1", "text/html; charset=utf-8"])
        == "text/html;charset=utf-8"
    )
    assert (
        normalize_content_type_values(['text/html; param="a, \\"b\\""'])
        == 'text/html;param="a, \\"b\\""'
    )
    assert (
        normalize_content_type_values(['text/html; param="a, \\"b\\""', "text/html"])
        == "text/html"
    )
    assert normalize_content_type_values(["text/plain", "text/html"]) == "text/html"
    assert normalize_content_type_values(["text/html", "application/json"]) == "application/json"

    assert (
        classify_response_block(
            200,
            {},
            chl_html,
            raw_headers=[("Content-Type", "text/plain"), ("Content-Type", "text/html")],
        ).kind
        == "hard_challenge"
    )
    assert (
        classify_response_block(
            200,
            {},
            chl_html,
            raw_headers=[("Content-Type", "text/html"), ("Content-Type", "application/json")],
        ).kind
        == "none"
    )

    # Duplicate application/pdf & image/png in _headers_list_to_dict, _evaluate_response_headers, and policy.
    cfg = _make_config(max_html_bytes=1024, max_pdf_bytes=8192, enable_pdf=True)
    pdf_hdrs = _headers_list_to_dict(
        [("Content-Type", "application/pdf"), ("Content-Type", "application/pdf")]
    )
    assert pdf_hdrs["content-type"] == "application/pdf"
    pdf_pol = _evaluate_response_headers(200, pdf_hdrs, cfg)
    assert pdf_pol.limit_bytes == 8192
    assert is_abortable_binary_content_type("application/pdf, application/pdf") == (False, "")

    png_hdrs = _headers_list_to_dict(
        [("Content-Type", "image/png"), ("Content-Type", "image/png")]
    )
    assert png_hdrs["content-type"] == "image/png"
    assert is_abortable_binary_content_type("image/png, image/png") == (
        True,
        "image (image/png)",
    )
    with pytest.raises(BinaryContentAbortedError):
        _evaluate_response_headers(200, png_hdrs, cfg)
    with pytest.raises(BinaryContentAbortedError):
        _evaluate_response_headers(200, {"content-type": "image/png, image/png"}, cfg)

    # Via stub FetchResponse through TlsExtractor.
    class _DupStub:
        async def fetch(self, url: str, **kwargs: Any) -> FetchResponse:
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                reason="OK",
                headers={"content-type": "text/html"},
                raw_headers=[("Content-Type", "text/html"), ("Content-Type", "text/html")],
                body=chl_html,
                content_type="text/html",
                profile="chrome136",
                transport="curl_cffi",
            )

        async def aclose(self) -> None:
            return None

    async with AsyncExitStack() as stack:
        stub = _DupStub()
        stack.push_async_callback(stub.aclose)
        extractor = TlsExtractor(config=cfg, transport=stub)  # type: ignore[arg-type]
        stack.push_async_callback(extractor.aclose)
        res = await extractor.extract_one("https://example.com/r69-dup-stub")
        assert res.metadata.block_kind == "hard_challenge"
        assert "use browser tool" in (res.error or "")

    # Via real _LoopbackServer sending duplicate Content-Type headers + CurlCffiTransport.
    def _dup_handler(handler: BaseHTTPRequestHandler) -> None:
        _send_bytes(
            handler,
            200,
            chl_html,
            headers=[
                ("Content-Type", "text/html"),
                ("Content-Type", "text/html"),
                ("Server", "cloudflare"),
            ],
        )

    async with AsyncExitStack() as stack:
        srv = _LoopbackServer(_dup_handler).start()
        stack.callback(srv.stop)
        loop_cfg = ExtractConfig(allow_private_urls=True, max_retries=0, cache_ttl_s=0.0)
        transport = CurlCffiTransport()
        stack.push_async_callback(transport.aclose)
        resp = await transport.fetch(f"{srv.base_url}/dup-ct", config=loop_cfg)
        assert resp.headers["content-type"] == "text/html"
        extractor = TlsExtractor(config=loop_cfg, transport=transport)
        stack.push_async_callback(extractor.aclose)
        res = await extractor.extract_one(f"{srv.base_url}/dup-ct")
        assert res.metadata.block_kind == "hard_challenge"
        assert res.metadata.block_vendor == "cloudflare"
        assert "use browser tool" in (res.error or "")


async def test_round69_schedule_track_unverified_validation_and_rollback() -> None:
    """schedule(track_unverified=True) validates callback presence and rolls back leases if it raises."""
    from contextlib import AsyncExitStack

    from tls_extract.scheduler import ConditionalCache, FetchScheduler

    cfg = _make_config(max_retries=0, cache_ttl_s=60.0)

    def _resp(url: str, body: bytes = b"<h1>ok</h1>") -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            reason="OK",
            headers={"content-type": "text/html", "cache-control": "max-age=60"},
            body=body,
            content_type="text/html",
            profile="chrome136",
            transport="curl_cffi",
        )

    async with AsyncExitStack() as stack:
        cache = ConditionalCache(max_entries=16, ttl_s=60.0)
        sched = FetchScheduler(cfg, cache=cache)
        stack.callback(cache.close)

        # Missing on_cache_version raises ValueError on initial miss without touching cache.
        u_miss = "https://example.com/r69-miss"
        k_miss = ConditionalCache.make_key(u_miss)
        with pytest.raises(ValueError, match="on_cache_version"):
            await sched.schedule(u_miss, lambda _h: asyncio.sleep(0, result=_resp(u_miss)), track_unverified=True)
        assert k_miss not in cache._entries

        # Missing on_cache_version raises ValueError on fresh hit without touching _unverified_consumers.
        u_hit = "https://example.com/r69-hit"
        k_hit = ConditionalCache.make_key(u_hit)
        v_hit = cache._put_with_version(k_hit, _resp(u_hit), initial_unverified_consumers=0)
        assert v_hit is not None
        with pytest.raises(ValueError, match="on_cache_version"):
            await sched.schedule(u_hit, lambda _h: asyncio.sleep(0, result=_resp(u_hit)), track_unverified=True)
        assert cache._entries[k_hit]._unverified_consumers == 0

        # Fresh hit raising on_cache_version rolls back cleanly (0->0 and 1->1, never evicts).
        def _boom(_ver: int | None, _leased: bool) -> None:
            raise RuntimeError("cb boom")

        with pytest.raises(RuntimeError, match="cb boom"):
            await sched.schedule(
                u_hit,
                lambda _h: asyncio.sleep(0, result=_resp(u_hit)),
                track_unverified=True,
                on_cache_version=_boom,
            )
        assert k_hit in cache._entries
        assert cache._entries[k_hit]._unverified_consumers == 0

        assert cache.acquire_unverified_consumer(k_hit, expected_version=v_hit) is True
        assert cache._entries[k_hit]._unverified_consumers == 1
        with pytest.raises(RuntimeError, match="cb boom"):
            await sched.schedule(
                u_hit,
                lambda _h: asyncio.sleep(0, result=_resp(u_hit)),
                track_unverified=True,
                on_cache_version=_boom,
            )
        assert cache._entries[k_hit]._unverified_consumers == 1

        # Sole initial fetch with raising on_cache_version evicts unverified entry.
        u_sole = "https://example.com/r69-sole"
        k_sole = ConditionalCache.make_key(u_sole)
        with pytest.raises(RuntimeError, match="cb boom"):
            await sched.schedule(
                u_sole,
                lambda _h: asyncio.sleep(0, result=_resp(u_sole)),
                track_unverified=True,
                on_cache_version=_boom,
            )
        assert k_sole not in cache._entries

        # Coalesced 2-waiter flight: waiter 1 raises, waiter 2 keeps exactly 1 lease.
        u_coal = "https://example.com/r69-coal"
        k_coal = ConditionalCache.make_key(u_coal)
        fetch_started = asyncio.Event()
        release_fetch = asyncio.Event()
        stack.callback(release_fetch.set)

        async def _gated_fetch(_h: dict[str, str]) -> FetchResponse:
            fetch_started.set()
            await release_fetch.wait()
            return _resp(u_coal)

        seen_w2: list[tuple[int | None, bool]] = []
        w1 = asyncio.create_task(
            sched.schedule(
                u_coal,
                _gated_fetch,
                track_unverified=True,
                on_cache_version=_boom,
            )
        )
        async with asyncio.timeout(5.0):
            await fetch_started.wait()
        loop_state = sched._get_loop_state()
        entry_coal = loop_state.inflight[k_coal]
        w2 = asyncio.create_task(
            sched.schedule(
                u_coal,
                _gated_fetch,
                track_unverified=True,
                on_cache_version=lambda ver, leased: seen_w2.append((ver, leased)),
            )
        )
        async with asyncio.timeout(5.0):
            while entry_coal.waiters < 2:
                if w1.done() or w2.done() or loop_state.inflight.get(k_coal) is not entry_coal:
                    pytest.fail("waiter failed to coalesce")
                await asyncio.sleep(0.002)
        entry_coal = None
        loop_state = None
        release_fetch.set()

        with pytest.raises(RuntimeError, match="cb boom"):
            await w1
        await w2
        assert len(seen_w2) == 1 and seen_w2[0][1] is True
        assert cache._entries[k_coal]._unverified_consumers == 1


async def test_round70_whatwg_mime_extraction_and_header_case_order() -> None:
    """Exact WHATWG Fetch MIME extraction (3-header charset inheritance + edge cases) and header case order."""
    from contextlib import AsyncExitStack

    from tls_extract.policy import normalize_content_type_values

    # (a) 3-header Windows-1251 charset inheritance (direct + real _LoopbackServer + CurlCffiTransport).
    assert (
        normalize_content_type_values(
            [
                "text/plain; charset=windows-1251",
                "text/plain; charset=windows-1252",
                "text/plain",
            ]
        )
        == "text/plain;charset=windows-1251"
    )

    body_cp1251 = "Привет".encode("windows-1251")

    def _cp1251_handler(handler: BaseHTTPRequestHandler) -> None:
        _send_bytes(
            handler,
            200,
            body_cp1251,
            headers=[
                ("Content-Type", "text/plain; charset=windows-1251"),
                ("Content-Type", "text/plain; charset=windows-1252"),
                ("Content-Type", "text/plain"),
            ],
        )

    async with AsyncExitStack() as stack:
        srv = _LoopbackServer(_cp1251_handler).start()
        stack.callback(srv.stop)
        loop_cfg = ExtractConfig(allow_private_urls=True, max_retries=0, cache_ttl_s=0.0)
        transport = CurlCffiTransport()
        stack.push_async_callback(transport.aclose)
        extractor = TlsExtractor(config=loop_cfg, transport=transport)
        stack.push_async_callback(extractor.aclose)
        res = await extractor.extract_one(f"{srv.base_url}/cp1251")
        assert res.error is None, res.error
        assert "Привет" in (res.content or "")

    # (b) Additional WHATWG Fetch MIME extraction / serialization edge cases.
    assert (
        normalize_content_type_values(
            ["text/html", "text/html; charset=windows-1251", "text/html"]
        )
        == "text/html"
    )
    assert (
        normalize_content_type_values(
            ["multipart/mixed; boundary=a", "multipart/mixed; boundary=b"]
        )
        == "multipart/mixed;boundary=b"
    )
    assert (
        normalize_content_type_values(
            ["text/html; charset=windows-1251", "text/html; foo=bar"]
        )
        == "text/html;foo=bar;charset=windows-1251"
    )
    assert (
        normalize_content_type_values(["text/html; charset=utf-8", 'text/html; charset=""'])
        == 'text/html;charset=""'
    )
    assert (
        normalize_content_type_values(["text/html; charset=utf-8", "text/html; charset="])
        == "text/html;charset=utf-8"
    )
    assert (
        normalize_content_type_values(['text/html; param="unclosed', "text/plain"])
        == 'text/html;param="unclosed, text/plain"'
    )
    assert (
        normalize_content_type_values(["text/html; charset=utf\x07-8", "text/html"])
        == "text/html"
    )
    assert (
        normalize_content_type_values(["text/html; charset=utf\x07-8", "text/html; foo=bar"])
        == "text/html;foo=bar"
    )

    # (c) Sequential case-variant headers dict entries preserve insertion order without self-dedup.
    chl_html = (
        b"<html><head><title>Just a moment...</title></head>"
        b"<body><script>window._cf_chl_opt = {};</script></body></html>"
    )
    hdrs_challenge = {
        "Content-Type": "text/html",
        "content-type": "text/plain",
        "CONTENT-TYPE": "TEXT/HTML",
    }
    hdrs_json = {
        "Content-Type": "application/json",
        "content-type": "text/html",
        "CONTENT-TYPE": "APPLICATION/JSON",
    }
    assert classify_response_block(200, hdrs_challenge, chl_html).kind == "hard_challenge"
    assert classify_response_block(200, hdrs_json, chl_html).kind == "none"

    class _CaseStub:
        def __init__(self, hdrs: dict[str, str]) -> None:
            self._hdrs = hdrs

        async def fetch(self, url: str, **kwargs: Any) -> FetchResponse:
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                reason="OK",
                headers=self._hdrs,
                raw_headers=(),
                body=chl_html,
                content_type="text/html",
                profile="chrome136",
                transport="curl_cffi",
            )

        async def aclose(self) -> None:
            return None

    cfg = _make_config(max_retries=0, cache_ttl_s=60.0)
    async with AsyncExitStack() as stack:
        stub_chl = _CaseStub(hdrs_challenge)
        stack.push_async_callback(stub_chl.aclose)
        ex_chl = TlsExtractor(config=cfg, transport=stub_chl, max_parse_workers=1)  # type: ignore[arg-type]
        stack.push_async_callback(ex_chl.aclose)
        u_chl = "https://example.com/r70-case-chl"
        r_chl = await ex_chl.extract_one(u_chl)
        assert r_chl.metadata.block_kind == "hard_challenge"
        assert not any(e.url == u_chl for e in ex_chl.scheduler.cache._entries.values())

        stub_json = _CaseStub(hdrs_json)
        stack.push_async_callback(stub_json.aclose)
        ex_json = TlsExtractor(config=cfg, transport=stub_json, max_parse_workers=1)  # type: ignore[arg-type]
        stack.push_async_callback(ex_json.aclose)
        u_json = "https://example.com/r70-case-json"
        r_json = await ex_json.extract_one(u_json)
        assert r_json.metadata.block_kind == "none"


@pytest.mark.parametrize(
    "fallback_ct",
    [
        "",
        "text/plain",
        "text/plain; charset=windows-1252",
        "text/plain;charset=windows-1251",
    ],
)
async def test_round71_invalid_mime_empty_join_and_effective_content_type(
    fallback_ct: str,
) -> None:
    """Invalid/wildcard MIME yields '', empty elements stay inside unclosed quotes, and single effective CT rules."""
    from contextlib import AsyncExitStack

    from tls_extract.policy import normalize_content_type_values

    # MEDIUM-1: invalid/wildcard MIME values normalize to "" (never bypassing HTTP 200 challenge detection).
    assert normalize_content_type_values(["*/*"]) == ""
    assert normalize_content_type_values(["not-a-type"]) == ""
    assert normalize_content_type_values(["*/*", "not-a-type"]) == ""

    # LOW-1: empty values are preserved before ", " joining (visible inside unclosed quotes).
    assert (
        normalize_content_type_values(['text/plain; charset="abc', "", "text/html"])
        == 'text/plain;charset="abc, , text/html"'
    )
    assert normalize_content_type_values(["", "text/html"]) == "text/html"

    # Stale fallback content_type kwarg must NOT override explicit invalid/wildcard header.
    chl_html = (
        b"<html><head><title>Just a moment...</title></head>"
        b"<body><script>window._cf_chl_opt = {};</script></body></html>"
    )
    assert (
        classify_response_block(
            200,
            {"content-type": "*/*"},
            chl_html,
            content_type="application/json",
        ).kind
        == "hard_challenge"
    )
    assert (
        classify_response_block(
            200,
            {"content-type": "*/*"},
            b'{"ok": true}',
        ).kind
        == "none"
    )

    if fallback_ct == "":
        # Real _LoopbackServer + CurlCffiTransport + repeated extract_one with cache_ttl_s=60.0.
        def _handler(handler: BaseHTTPRequestHandler) -> None:
            path = urlsplit(handler.path).path
            if path == "/wildcard":
                _send_bytes(
                    handler,
                    200,
                    chl_html,
                    headers=[("Content-Type", "*/*"), ("Server", "cloudflare")],
                )
            elif path == "/wildcard-invalid":
                _send_bytes(
                    handler,
                    200,
                    chl_html,
                    headers=[
                        ("Content-Type", "*/*"),
                        ("Content-Type", "not-a-type"),
                        ("Server", "cloudflare"),
                    ],
                )
            else:
                _send_bytes(
                    handler,
                    200,
                    b'{"ok": true}',
                    headers=[("Content-Type", "*/*")],
                )

        async with AsyncExitStack() as stack:
            srv = _LoopbackServer(_handler).start()
            stack.callback(srv.stop)
            loop_cfg = ExtractConfig(allow_private_urls=True, max_retries=0, cache_ttl_s=60.0)
            transport = CurlCffiTransport()
            stack.push_async_callback(transport.aclose)
            extractor = TlsExtractor(config=loop_cfg, transport=transport)
            stack.push_async_callback(extractor.aclose)

            for p in ("/wildcard", "/wildcard-invalid"):
                u = f"{srv.base_url}{p}"
                r1 = await extractor.extract_one(u)
                r2 = await extractor.extract_one(u)
                assert r1.metadata.block_kind == "hard_challenge"
                assert "use browser tool" in (r1.error or "")
                assert r2.metadata.block_kind == "hard_challenge"
                assert r2.metadata.from_cache is False
                assert not any(e.url == u for e in extractor.scheduler.cache._entries.values())

            r_json = await extractor.extract_one(f"{srv.base_url}/json")
            assert r_json.metadata.block_kind == "none"

    # LOW-2: single effective Content-Type governs decode and metadata regardless of stale resp.content_type.
    body_cp1251 = "Привет".encode("windows-1251")
    hdrs = {
        "Content-Type": "text/plain; charset=windows-1251",
        "CONTENT-TYPE": "text/plain; charset=windows-1252",
        "content-type": "text/plain",
    }

    class _EffectiveCtStub:
        async def fetch(self, url: str, **kwargs: Any) -> FetchResponse:
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                reason="OK",
                headers=hdrs,
                raw_headers=(),
                body=body_cp1251,
                content_type=fallback_ct,
                profile="chrome136",
                transport="curl_cffi",
            )

        async def aclose(self) -> None:
            return None

    async with AsyncExitStack() as stack:
        stub = _EffectiveCtStub()
        stack.push_async_callback(stub.aclose)
        extractor = TlsExtractor(
            config=_make_config(max_retries=0, cache_ttl_s=0.0),
            transport=stub,  # type: ignore[arg-type]
            max_parse_workers=1,
        )
        stack.push_async_callback(extractor.aclose)
        res = await extractor.extract_one("https://example.com/r71-effective-ct")
        assert res.error is None, res.error
        assert "Привет" in (res.content or "")
        assert res.metadata.content_type == "text/plain;charset=windows-1251"


async def test_round72_http_ows_strip_parity_and_single_mime_normalization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """HTTP OWS stripping preserves \\xa0 across both transports; single non-canonical MIME normalizes consistently."""
    import shutil
    from contextlib import AsyncExitStack

    from tls_extract.policy import normalize_content_type_values
    from tls_extract.transport import _parse_single_header_block

    # MEDIUM-1 unit check: _parse_single_header_block strips only HTTP OWS (" \t\r\n"), preserving \xa0.
    parsed_blk = _parse_single_header_block(
        "HTTP/1.1 200 OK\nContent-Type:  text/html\t \nX-Nbsp: application/json\xa0 \t"
    )
    assert parsed_blk is not None
    assert parsed_blk[3] == [
        ("Content-Type", "text/html"),
        ("X-Nbsp", "application/json\xa0"),
    ]

    chl_html = (
        b"<html><head><title>Just a moment...</title></head>"
        b"<body><script>window._cf_chl_opt = {};</script></body></html>"
    )
    body_cp1251 = "Привет".encode("windows-1251")
    json_body = b'{"ok":true}'

    def _ows_handler(handler: BaseHTTPRequestHandler) -> None:
        path = urlsplit(handler.path).path
        if path == "/chl-nbsp":
            _send_bytes(
                handler,
                200,
                chl_html,
                headers=[
                    ("Content-Type", "text/html"),
                    ("Content-Type", "application/json\xa0"),
                    ("Server", "cloudflare"),
                ],
            )
        elif path == "/cp1251-nbsp":
            _send_bytes(
                handler,
                200,
                body_cp1251,
                headers=[
                    ("Content-Type", "text/plain; charset=windows-1251"),
                    ("Content-Type", "application/json\xa0"),
                ],
            )
        elif path == "/json-sp":
            _send_bytes(
                handler,
                200,
                json_body,
                headers=[
                    ("Content-Type", "text/html"),
                    ("Content-Type", "application/json "),
                ],
            )
        elif path == "/json-tab":
            _send_bytes(
                handler,
                200,
                json_body,
                headers=[
                    ("Content-Type", "text/html"),
                    ("Content-Type", "application/json\t"),
                ],
            )
        elif path == "/low1-1":
            _send_bytes(
                handler,
                200,
                body_cp1251,
                headers=[("Content-Type", 'text/plain; charset="windows-1251')],
            )
        elif path == "/low1-2":
            _send_bytes(
                handler,
                200,
                body_cp1251,
                headers=[
                    ("Content-Type", "*/*"),
                    ("Content-Type", 'text/plain; charset="windows-1251'),
                ],
            )
        elif path == "/low1-3":
            _send_bytes(
                handler,
                200,
                body_cp1251,
                headers=[("Content-Type", "text/plain; charset =windows-1252; charset=windows-1251")],
            )
        else:
            _send_bytes(
                handler,
                200,
                body_cp1251,
                headers=[
                    ("Content-Type", "*/*"),
                    ("Content-Type", "text/plain; charset =windows-1252; charset=windows-1251"),
                ],
            )

    async def _assert_ows_matrix(
        extractor: TlsExtractor,
        base_url: str,
    ) -> None:
        u_chl = f"{base_url}/chl-nbsp"
        r1 = await extractor.extract_one(u_chl)
        r2 = await extractor.extract_one(u_chl)
        assert r1.metadata.content_type == "text/html"
        assert r1.metadata.block_kind == "hard_challenge"
        assert r2.metadata.block_kind == "hard_challenge"
        assert r2.metadata.from_cache is False
        assert not any(e.url == u_chl for e in extractor.scheduler.cache._entries.values())

        r_cp = await extractor.extract_one(f"{base_url}/cp1251-nbsp")
        assert r_cp.error is None, r_cp.error
        assert "Привет" in (r_cp.content or "")

        for p in ("/json-sp", "/json-tab"):
            rj = await extractor.extract_one(f"{base_url}{p}")
            assert rj.metadata.content_type == "application/json"
            assert rj.metadata.block_kind == "none"

    async with AsyncExitStack() as stack:
        srv = _LoopbackServer(_ows_handler).start()
        stack.callback(srv.stop)
        loop_cfg = ExtractConfig(
            allow_private_urls=True,
            max_retries=0,
            cache_ttl_s=60.0,
            domain_rules=(DomainRule(pattern="127.0.0.1", impersonate=False),),
        )

        cffi_tr = CurlCffiTransport()
        stack.push_async_callback(cffi_tr.aclose)
        ex_cffi = TlsExtractor(config=loop_cfg, transport=cffi_tr)
        stack.push_async_callback(ex_cffi.aclose)
        await _assert_ows_matrix(ex_cffi, srv.base_url)

        # LOW-1: canonical single-header preservation vs non-canonical normalization parity.
        assert normalize_content_type_values(["text/html; charset=utf-8"]) == "text/html; charset=utf-8"
        for p in ("/low1-1", "/low1-2", "/low1-3", "/low1-4"):
            rl = await ex_cffi.extract_one(f"{srv.base_url}{p}")
            assert rl.error is None, rl.error
            assert "Привет" in (rl.content or "")
            assert rl.metadata.content_type == "text/plain;charset=windows-1251"

        # Real CurlImpersonateTransport parity check if system curl is available.
        curl_bin = shutil.which("curl")
        if curl_bin:
            imp_tr = CurlImpersonateTransport(binary_path=curl_bin)
            stack.push_async_callback(imp_tr.aclose)
            ex_imp = TlsExtractor(config=loop_cfg, transport=imp_tr)
            stack.push_async_callback(ex_imp.aclose)
            await _assert_ows_matrix(ex_imp, srv.base_url)

    # Deterministic fake-subprocess check for CurlImpersonateTransport header dump parsing.
    raw_dump = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/html\r\n"
        b"Content-Type: application/json\xa0\r\n"
        b"Server: cloudflare\r\n\r\n"
    )

    class _FakeStdout:
        def __init__(self, payload: bytes) -> None:
            self._buf = io.BytesIO(payload)

        async def read(self, n: int = -1) -> bytes:
            return self._buf.read(n)

    class _FakeProc:
        def __init__(self, hdr_path: str) -> None:
            Path(hdr_path).write_bytes(raw_dump)
            self.stdout = _FakeStdout(chl_html)
            self.stderr = _FakeStdout(b"")
            self.returncode: int | None = 0

        async def wait(self) -> int:
            return 0

        def kill(self) -> None:
            return None

    async def _fake_exec(*args: Any, **kwargs: Any) -> _FakeProc:
        hdr_idx = list(args).index("--dump-header") + 1
        return _FakeProc(str(args[hdr_idx]))

    async with AsyncExitStack() as stack:
        with monkeypatch.context() as mp:
            def _no_dns(*_a: Any, **_kw: Any) -> Any:
                raise AssertionError("unexpected socket.getaddrinfo call")

            mp.setattr(socket, "getaddrinfo", _no_dns)
            mp.setattr(asyncio, "create_subprocess_exec", _fake_exec)
            fake_tr = CurlImpersonateTransport(binary_path="/usr/bin/curl")
            stack.push_async_callback(fake_tr.aclose)
            resp = await fake_tr.fetch(
                "https://example.com/fake-imp-nbsp",
                config=ExtractConfig(
                    max_retries=0,
                    cache_ttl_s=60.0,
                    domain_rules=(DomainRule(pattern="example.com", impersonate=False),),
                ),
                resolver=lambda _host, port: [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
                ],
            )
            assert resp.content_type == "text/html"
            assert (
                classify_response_block(
                    resp.status_code,
                    resp.headers,
                    resp.body,
                    content_type=resp.content_type,
                    raw_headers=resp.raw_headers,
                ).kind
                == "hard_challenge"
            )


async def test_round73_raw_wire_header_parity_and_header_name_ows() -> None:
    """Raw wire bytes (\\x0b/\\x0c/\\xe2\\x98\\x83/\\xa0) match across both transports with HTTP-OWS-only names."""
    import shutil
    from contextlib import AsyncExitStack

    from tls_extract.transport import _extract_curl_cffi_raw_headers

    # _extract_curl_cffi_raw_headers prefers headers.raw (latin-1) over multi_items().
    class _FakeHeaders:
        def __init__(self) -> None:
            self.raw = [(b"Content-Type", b'text/plain; charset="\xe2\x98\x83";charset=windows-1251')]

        def multi_items(self) -> list[tuple[str, str]]:
            return [("Content-Type", 'text/plain; charset="\u2603";charset=windows-1251')]

    class _FakeRsp:
        headers = _FakeHeaders()

    assert _extract_curl_cffi_raw_headers(_FakeRsp()) == [
        ("Content-Type", 'text/plain; charset="\xe2\x98\x83";charset=windows-1251')
    ]

    body_cp1251 = "Привет".encode("windows-1251")
    body_utf8 = "Привет".encode()

    raw_cases: dict[str, tuple[list[bytes], bytes]] = {
        "/vt": (
            [
                b"Content-Type: text/plain; charset=windows-1251",
                b"Content-Type: application/json\x0b",
            ],
            body_cp1251,
        ),
        "/ff": (
            [
                b"Content-Type: text/plain; charset=windows-1251",
                b"Content-Type: application/json\x0c",
            ],
            body_cp1251,
        ),
        "/snowman": (
            [
                b'Content-Type: text/plain; charset="\xe2\x98\x83";charset=windows-1251',
            ],
            body_utf8,
        ),
        "/snowman-nbsp": (
            [
                b'Content-Type: text/plain; charset="\xe2\x98\x83";charset=windows-1251',
                b"X-Note: \xa0",
            ],
            body_utf8,
        ),
        "/name-nbsp": (
            [
                b"Content-Type: text/plain; charset=windows-1251",
                b"Content-Type\xa0: application/json",
            ],
            body_cp1251,
        ),
    }

    def _raw_handler(handler: BaseHTTPRequestHandler) -> None:
        path = urlsplit(handler.path).path
        hdr_lines, body = raw_cases[path]
        raw_resp = (
            b"HTTP/1.1 200 OK\r\n"
            + b"\r\n".join(hdr_lines)
            + f"\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + body
        )
        handler.wfile.write(raw_resp)
        handler.wfile.flush()

    async def _assert_raw_matrix(extractor: TlsExtractor, base_url: str) -> None:
        for path in ("/vt", "/ff"):
            r = await extractor.extract_one(f"{base_url}{path}")
            assert r.error is None, r.error
            assert r.metadata.content_type == "text/plain;charset=windows-1251"
            assert "Привет" in (r.content or "")

        for path in ("/snowman", "/snowman-nbsp"):
            r = await extractor.extract_one(f"{base_url}{path}")
            assert r.error is None, r.error
            assert "Привет" in (r.content or "")
            assert "РџСЂРёРІРµС‚" not in (r.content or "")

        r_name = await extractor.extract_one(f"{base_url}/name-nbsp")
        assert r_name.error is None, r_name.error
        assert r_name.metadata.content_type == "text/plain; charset=windows-1251"
        assert "Привет" in (r_name.content or "")

    async with AsyncExitStack() as stack:
        srv = _LoopbackServer(_raw_handler).start()
        stack.callback(srv.stop)
        loop_cfg = ExtractConfig(
            allow_private_urls=True,
            max_retries=0,
            cache_ttl_s=0.0,
            domain_rules=(DomainRule(pattern="127.0.0.1", impersonate=False),),
        )

        cffi_tr = CurlCffiTransport()
        stack.push_async_callback(cffi_tr.aclose)
        ex_cffi = TlsExtractor(config=loop_cfg, transport=cffi_tr)
        stack.push_async_callback(ex_cffi.aclose)
        await _assert_raw_matrix(ex_cffi, srv.base_url)

        curl_bin = shutil.which("curl")
        if curl_bin:
            imp_tr = CurlImpersonateTransport(binary_path=curl_bin)
            stack.push_async_callback(imp_tr.aclose)
            ex_imp = TlsExtractor(config=loop_cfg, transport=imp_tr)
            stack.push_async_callback(ex_imp.aclose)
            await _assert_raw_matrix(ex_imp, srv.base_url)


async def test_round74_utf8_location_redirect_and_cache_header_name_ows() -> None:
    """UTF-8 Location headers never double-encode; ConditionalCache uses HTTP OWS; outgoing strip matches builder."""
    import shutil
    from contextlib import AsyncExitStack

    from tls_extract.scheduler import (
        ConditionalCache,
        _parse_cache_control,
        _replace_header_values,
    )
    from tls_extract.transport import _build_plain_headers, _decode_location_header

    # Unit checks for _decode_location_header.
    assert _decode_location_header("/caf\xc3\xa9", from_latin1_wire=False) == "/caf\xc3\xa9"
    assert _decode_location_header("/caf\xc3\xa9", from_latin1_wire=True) == "/caf\xe9"
    assert _decode_location_header("/caf\xe9", from_latin1_wire=True) == "/caf\xe9"
    assert _decode_location_header("/caf\u2603", from_latin1_wire=True) == "/caf\u2603"

    # Real _LoopbackServer with 5 Location variants on BOTH transports.
    srv_port_box: list[int] = [0]
    seen_target_paths: list[str] = []

    def _redirect_handler(handler: BaseHTTPRequestHandler) -> None:
        path = urlsplit(handler.path).path
        port = srv_port_box[0]
        redirects: dict[str, list[bytes]] = {
            "/r-pct": [b"Location: /caf%C3%A9"],
            "/r-utf8-rel": [b"Location: /caf\xc3\xa9"],
            "/r-utf8-nbsp": [b"Location: /caf\xc3\xa9", b"X-Note: \xa0"],
            "/r-utf8-abs": [f"Location: http://127.0.0.1:{port}/caf".encode("ascii") + b"\xc3\xa9"],
            "/r-latin1": [b"Location: /caf\xe9"],
        }
        if path in redirects:
            raw = (
                b"HTTP/1.1 302 Found\r\n"
                + b"\r\n".join(redirects[path])
                + b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            handler.wfile.write(raw)
            handler.wfile.flush()
            return
        seen_target_paths.append(path)
        if path == "/caf%C3%A9":
            _send_bytes(handler, 200, b"ok-cafe", headers=[("Content-Type", "text/plain")])
            return
        _send_bytes(handler, 404, b"not-found", headers=[("Content-Type", "text/plain")])

    async def _assert_redirects(tr: Any, base_url: str, cfg: ExtractConfig) -> None:
        for p in ("/r-pct", "/r-utf8-rel", "/r-utf8-nbsp", "/r-utf8-abs", "/r-latin1"):
            seen_target_paths.clear()
            resp = await tr.fetch(f"{base_url}{p}", config=cfg)
            assert resp.status_code == 200, (p, resp.status_code, resp.final_url, seen_target_paths)
            assert resp.body == b"ok-cafe"
            assert seen_target_paths == ["/caf%C3%A9"]
            assert urlsplit(resp.final_url).path in ("/caf%C3%A9", "/caf\xe9")

    async with AsyncExitStack() as stack:
        srv = _LoopbackServer(_redirect_handler).start()
        srv_port_box[0] = srv.port
        stack.callback(srv.stop)
        cfg = ExtractConfig(
            allow_private_urls=True,
            max_retries=0,
            cache_ttl_s=0.0,
            domain_rules=(DomainRule(pattern="127.0.0.1", impersonate=False),),
        )
        cffi_tr = CurlCffiTransport()
        stack.push_async_callback(cffi_tr.aclose)
        await _assert_redirects(cffi_tr, srv.base_url, cfg)

        curl_bin = shutil.which("curl")
        if curl_bin:
            imp_tr = CurlImpersonateTransport(binary_path=curl_bin)
            stack.push_async_callback(imp_tr.aclose)
            await _assert_redirects(imp_tr, srv.base_url, cfg)

    # ConditionalCache HTTP-OWS-only parsing and 304 header replacement.
    now = [100.0]
    cache = ConditionalCache(max_entries=16, ttl_s=60.0, clock=lambda: now[0])
    try:
        # Cache-Control\xa0 does not apply max-age=42 or no-store; real Cache-Control does.
        u1 = "https://example.com/r74-cc-nbsp"
        k1 = ConditionalCache.make_key(u1)
        r_cc_nbsp = FetchResponse(
            requested_url=u1,
            final_url=u1,
            status_code=200,
            reason="OK",
            headers={"content-type": "text/plain", "cache-control\xa0": "no-store, max-age=42"},
            raw_headers=[("Content-Type", "text/plain"), ("Cache-Control\xa0", "no-store, max-age=42")],
            body=b"ok",
            content_type="text/plain",
            profile="chrome136",
            transport="curl_cffi",
        )
        assert cache.should_cache(r_cc_nbsp) is True
        assert cache.put(k1, r_cc_nbsp) is True
        e1 = cache.get_fresh(k1)
        assert e1 is not None and e1.expires_at == 160.0

        u2 = "https://example.com/r74-cc-real"
        k2 = ConditionalCache.make_key(u2)
        r_cc_real = FetchResponse(
            requested_url=u2,
            final_url=u2,
            status_code=200,
            reason="OK",
            headers={"content-type": "text/plain", "cache-control": "max-age=42"},
            raw_headers=[("Content-Type", "text/plain"), ("Cache-Control", "max-age=42")],
            body=b"ok",
            content_type="text/plain",
            profile="chrome136",
            transport="curl_cffi",
        )
        assert cache.put(k2, r_cc_real) is True
        e2 = cache.get_fresh(k2)
        assert e2 is not None and e2.expires_at == 142.0

        # Trailing \xa0 on max-age value is rejected.
        directives, max_age = _parse_cache_control({"cache-control": "max-age=42\xa0"})
        assert "max-age" in directives
        assert max_age is None

        # ETag\xa0 and Last-Modified\xa0 are neither extracted as validators nor replaced on 304 merge.
        u3 = "https://example.com/r74-val-nbsp"
        k3 = ConditionalCache.make_key(u3)
        lm_val = "Wed, 21 Oct 2015 07:28:00 GMT"
        r_val_nbsp = FetchResponse(
            requested_url=u3,
            final_url=u3,
            status_code=200,
            reason="OK",
            headers={
                "content-type": "text/plain",
                "etag\xa0": '"nbsp-v1"',
                "last-modified\xa0": lm_val,
                "etag": '"real-v1"',
            },
            raw_headers=[
                ("Content-Type", "text/plain"),
                ("ETag\xa0", '"nbsp-v1"'),
                ("Last-Modified\xa0", lm_val),
                ("ETag", '"real-v1"'),
            ],
            body=b"ok",
            content_type="text/plain",
            profile="chrome136",
            transport="curl_cffi",
        )
        assert cache.put(k3, r_val_nbsp) is True
        e3 = cache.get_fresh(k3)
        assert e3 is not None
        assert e3.etag == '"real-v1"'
        assert e3.last_modified is None

        hdrs_copy = dict(e3.response.headers)
        raw_copy = list(e3.response.raw_headers)
        _replace_header_values(hdrs_copy, raw_copy, "ETag", ['"real-v2"'])
        _replace_header_values(hdrs_copy, raw_copy, "Last-Modified", ["Thu, 22 Oct 2015 07:28:00 GMT"])
        assert hdrs_copy["etag\xa0"] == '"nbsp-v1"'
        assert hdrs_copy["last-modified\xa0"] == lm_val
        assert hdrs_copy["etag"] == '"real-v2"'
        assert hdrs_copy["Last-Modified"] == "Thu, 22 Oct 2015 07:28:00 GMT"
        assert ("ETag\xa0", '"nbsp-v1"') in raw_copy
        assert ("Last-Modified\xa0", lm_val) in raw_copy
        assert ("ETag", '"real-v2"') in raw_copy
        assert ("Last-Modified", "Thu, 22 Oct 2015 07:28:00 GMT") in raw_copy
    finally:
        cache.close()

    # Outgoing cross-origin redirect header stripping stays consistent with _build_plain_headers.
    stripped = strip_cross_origin_headers(
        [("Authorization\xa0", "Bearer secret"), ("Accept-Language", "en-US")]
    )
    assert stripped == [("Accept-Language", "en-US")]
    built_before_strip = _build_plain_headers(
        accept_language="en-US",
        extra_headers=[("Authorization\xa0", "Bearer secret"), ("Accept-Language", "en-US")],
        referer=None,
    )
    assert any(k.strip().lower() == "authorization" for k in built_before_strip)
    built_after_strip = _build_plain_headers(
        accept_language="en-US",
        extra_headers=stripped,
        referer=None,
    )
    assert all(k.strip().lower() != "authorization" for k in built_after_strip)


async def test_round75_validator_ows_revalidation_and_query_encoding_parity() -> None:
    """Unsendable validators never crash revalidation; non-ASCII query strings percent-encode identically."""
    import shutil
    from contextlib import AsyncExitStack

    from tls_extract.scheduler import CacheEntry, ConditionalCache
    from tls_extract.transport import _encode_url_for_wire

    assert (
        _encode_url_for_wire("http://example.com/caf\xe9?")
        == "http://example.com/caf%C3%A9?"
    )

    # Unit check: build_conditional_headers drops unsendable injected validators.
    dummy_resp = FetchResponse(
        requested_url="https://example.com/r75-u",
        final_url="https://example.com/r75-u",
        status_code=200,
        reason="OK",
        headers={"content-type": "text/plain"},
        body=b"ok",
        content_type="text/plain",
        profile="chrome136",
        transport="curl_cffi",
    )
    bad_entry = CacheEntry(
        key="k",
        url="https://example.com/r75-u",
        response=dummy_resp,
        stored_at=1.0,
        expires_at=0.0,
        etag='"v1"\xa0',
        last_modified="Wed, 21 Oct 2015 07:28:00 GMT\xa0",
    )
    assert ConditionalCache.build_conditional_headers(bad_entry) == {}

    # Unit check: 304 with corrupt ETag\xa0 preserves valid source.etag.
    cache_304 = ConditionalCache(max_entries=8, ttl_s=60.0)
    try:
        k_304 = ConditionalCache.make_key("https://example.com/r75-304")
        cache_304.put(
            k_304,
            FetchResponse(
                requested_url="https://example.com/r75-304",
                final_url="https://example.com/r75-304",
                status_code=200,
                reason="OK",
                headers={"content-type": "text/plain", "etag": '"good-v1"'},
                raw_headers=[("Content-Type", "text/plain"), ("ETag", '"good-v1"')],
                body=b"ok",
                content_type="text/plain",
                profile="chrome136",
                transport="curl_cffi",
            ),
        )
        refreshed = cache_304.refresh_not_modified(
            k_304,
            FetchResponse(
                requested_url="https://example.com/r75-304",
                final_url="https://example.com/r75-304",
                status_code=304,
                reason="Not Modified",
                headers={"etag": '"v2"\xa0'},
                raw_headers=[("ETag", '"v2"\xa0')],
                body=b"",
                content_type="",
                profile="chrome136",
                transport="curl_cffi",
            ),
        )
        assert refreshed is not None
        assert refreshed.etag == '"good-v1"'
    finally:
        cache_304.close()

    # Real _LoopbackServer for both validator revalidation matrix and raw query request-target matrix.
    expected_target = "/caf%C3%A9?q=na%C3%AFve&x=a%2Fb"
    val_cases: dict[str, bytes] = {
        "/val-ok": b'ETag: "v1"',
        "/val-ows": b'ETag: "v1" \t',
        "/val-nbsp": b'ETag: "v1"\xa0',
        "/val-only-nbsp": b"ETag: \xa0",
        "/val-lm-nbsp": b"Last-Modified: Wed, 21 Oct 2015 07:28:00 GMT\xa0",
        "/val-tab-mid": b'ETag: "v1"\t"v2"',
    }
    seen_cond_headers: list[tuple[str | None, str | None]] = []
    seen_raw_targets: list[str] = []

    def _r75_handler(handler: BaseHTTPRequestHandler) -> None:
        raw_target = handler.path
        if raw_target in val_cases:
            inm = handler.headers.get("If-None-Match")
            ims = handler.headers.get("If-Modified-Since")
            seen_cond_headers.append((inm, ims))
            if raw_target in ("/val-ok", "/val-ows") and inm == '"v1"':
                handler.wfile.write(
                    b"HTTP/1.1 304 Not Modified\r\n"
                    b"Cache-Control: no-cache\r\n"
                    b'ETag: "v1"\r\n'
                    b"Connection: close\r\n\r\n"
                )
                handler.wfile.flush()
                return
            body = b"validator-ok"
            raw = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain\r\n"
                b"Cache-Control: no-cache\r\n"
                + val_cases[raw_target]
                + f"\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + body
            )
            handler.wfile.write(raw)
            handler.wfile.flush()
            return
        if raw_target == "/q-redir-utf8":
            raw = (
                b"HTTP/1.1 302 Found\r\n"
                b"Location: /caf\xc3\xa9?q=na\xc3\xafve&x=a%2Fb\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
            handler.wfile.write(raw)
            handler.wfile.flush()
            return
        if raw_target == "/q-redir-pct":
            raw = (
                b"HTTP/1.1 302 Found\r\n"
                b"Location: /caf%C3%A9?q=na%C3%AFve&x=a%2Fb\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
            handler.wfile.write(raw)
            handler.wfile.flush()
            return
        seen_raw_targets.append(raw_target)
        if not raw_target.isascii() or raw_target != expected_target:
            _send_bytes(handler, 400, b"bad-target", headers=[("Content-Type", "text/plain")])
            return
        _send_bytes(handler, 200, b"ok-query", headers=[("Content-Type", "text/plain")])

    async def _assert_r75_transport(tr: Any, base_url: str, cfg: ExtractConfig) -> None:
        async with AsyncExitStack() as inner:
            extractor = TlsExtractor(config=cfg, transport=tr)
            inner.push_async_callback(extractor.aclose)
            for path in ("/val-ok", "/val-ows"):
                seen_cond_headers.clear()
                r1 = await extractor.extract_one(f"{base_url}{path}")
                r2 = await extractor.extract_one(f"{base_url}{path}")
                assert r1.error is None, r1.error
                assert r2.error is None, r2.error
                assert r2.metadata.from_cache is True
                assert "validator-ok" in (r2.content or "")
                assert seen_cond_headers == [(None, None), ('"v1"', None)]
            for path in ("/val-nbsp", "/val-only-nbsp", "/val-lm-nbsp", "/val-tab-mid"):
                seen_cond_headers.clear()
                r1 = await extractor.extract_one(f"{base_url}{path}")
                r2 = await extractor.extract_one(f"{base_url}{path}")
                assert r1.error is None, (path, r1.error)
                assert r2.error is None, (path, r2.error)
                assert r2.metadata.from_cache is False
                assert "validator-ok" in (r2.content or "")
                assert seen_cond_headers == [(None, None), (None, None)]

        for path in ("/q-redir-utf8", "/q-redir-pct", "/caf\xe9?q=na\xefve&x=a%2Fb"):
            seen_raw_targets.clear()
            resp = await tr.fetch(f"{base_url}{path}", config=cfg)
            assert resp.status_code == 200, (path, resp.status_code, seen_raw_targets)
            assert resp.body == b"ok-query"
            assert seen_raw_targets == [expected_target]

    async with AsyncExitStack() as stack:
        srv = _LoopbackServer(_r75_handler).start()
        stack.callback(srv.stop)
        cfg = ExtractConfig(
            allow_private_urls=True,
            max_retries=0,
            cache_ttl_s=60.0,
            domain_rules=(DomainRule(pattern="127.0.0.1", impersonate=False),),
        )
        cffi_tr = CurlCffiTransport()
        stack.push_async_callback(cffi_tr.aclose)
        await _assert_r75_transport(cffi_tr, srv.base_url, cfg)

        curl_bin = shutil.which("curl")
        if curl_bin:
            imp_tr = CurlImpersonateTransport(binary_path=curl_bin)
            stack.push_async_callback(imp_tr.aclose)
            await _assert_r75_transport(imp_tr, srv.base_url, cfg)


async def test_round76_duplicate_empty_validators_trailers_url_parity_and_empty_query() -> None:
    """Duplicate empty validators, chunked trailers, exact URL encoding, and empty trailing '?' parity."""
    import shutil
    import tempfile
    from contextlib import AsyncExitStack

    from tls_extract.policy import resolve_redirect_url, validate_url
    from tls_extract.scheduler import ConditionalCache, _extract_validator, _is_sendable_validator
    from tls_extract.transport import _read_header_dump_with_completeness

    # MEDIUM-1 unit checks.
    assert _is_sendable_validator(",") is False
    assert _is_sendable_validator(", ,") is False
    assert _is_sendable_validator('"a, b"') is True
    dup_empty_resp = FetchResponse(
        requested_url="https://example.com/dup-empty",
        final_url="https://example.com/dup-empty",
        status_code=200,
        reason="OK",
        headers={"etag": ", "},
        raw_headers=[("ETag", ""), ("ETag", "")],
        body=b"ok",
        content_type="text/plain",
        profile="chrome136",
        transport="curl_cffi",
        etag=", ",
    )
    assert _extract_validator(dup_empty_resp.etag, dup_empty_resp, "etag") is None
    mixed_resp = FetchResponse(
        requested_url="https://example.com/mixed",
        final_url="https://example.com/mixed",
        status_code=200,
        reason="OK",
        headers={"etag": ', "v1"'},
        raw_headers=[("ETag", ""), ("ETag", '"v1"')],
        body=b"ok",
        content_type="text/plain",
        profile="chrome136",
        transport="curl_cffi",
        etag=', "v1"',
    )
    assert _extract_validator(mixed_resp.etag, mixed_resp, "etag") == '"v1"'

    # MEDIUM-2 unit checks on _read_header_dump_with_completeness.
    with tempfile.TemporaryDirectory() as tmpdir:
        def _check_dump(raw: bytes, *, expects_proxy_connect: bool = False) -> Any:
            p = Path(tmpdir) / "hdr.txt"
            p.write_bytes(raw)
            return _read_header_dump_with_completeness(
                str(p),
                expects_proxy_connect=expects_proxy_connect,
            )

        res_200_tr = _check_dump(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: Server-Timing\r\n\r\n"
            b"Server-Timing: db;dur=2\r\n"
        )
        assert res_200_tr is not None and res_200_tr[0][0] == 200 and res_200_tr[1] is True

        res_103_tr = _check_dump(
            b"HTTP/1.1 103 Early Hints\r\nLink: <a>\r\n\r\n"
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"Server-Timing: app;dur=5\r\n"
        )
        assert res_103_tr is not None and res_103_tr[0][0] == 200 and res_103_tr[1] is True

        res_conn_tr = _check_dump(
            b"HTTP/1.1 200 Connection established\r\n\r\n"
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"Server-Timing: net;dur=1\r\n",
            expects_proxy_connect=True,
        )
        assert res_conn_tr is not None and res_conn_tr[0][0] == 200 and res_conn_tr[1] is True

        res_inc_403 = _check_dump(b"HTTP/1.1 403 Forbidden\r\nServer: test\r\n")
        assert res_inc_403 is not None and res_inc_403[0][0] == 403 and res_inc_403[1] is False

        assert (
            _check_dump(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\ngarbage-not-header\r\n")
            is None
        )

    # LOW-2 unit checks.
    assert (
        validate_url("http://127.0.0.1:8080/caf\xe9?", allow_private=True).normalized_url
        == "http://127.0.0.1:8080/caf\xe9?"
    )
    assert (
        resolve_redirect_url("http://127.0.0.1:8080/redir?lang=de", "?")
        == "http://127.0.0.1:8080/redir?"
    )
    assert (
        resolve_redirect_url("http://127.0.0.1:8080/redir?lang=de", "/caf\xe9?")
        == "http://127.0.0.1:8080/caf\xe9?"
    )
    assert (
        resolve_redirect_url("http://127.0.0.1:8080/redir?", "#top")
        == "http://127.0.0.1:8080/redir?"
    )
    assert ConditionalCache.make_key("https://example.com/caf\xe9") != ConditionalCache.make_key(
        "https://example.com/caf\xe9?"
    )

    # Real _LoopbackServer matrix for MEDIUM-1, MEDIUM-2, LOW-1, and LOW-2 on BOTH transports.
    lm_good = "Wed, 21 Oct 2015 07:28:00 GMT"
    counts: dict[str, int] = {}
    seen_inm: list[str | None] = []
    seen_ims: list[str | None] = []
    seen_targets: list[str] = []

    def _r76_handler(handler: BaseHTTPRequestHandler) -> None:
        raw_target = handler.path
        if raw_target == "/m1-etag-304":
            counts[raw_target] = counts.get(raw_target, 0) + 1
            seen_inm.append(handler.headers.get("If-None-Match"))
            if counts[raw_target] == 1:
                body = b"etag-body"
                handler.wfile.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: no-cache\r\n"
                    b'ETag: "good"\r\n'
                    + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + body
                )
            else:
                handler.wfile.write(
                    b"HTTP/1.1 304 Not Modified\r\nCache-Control: no-cache\r\n"
                    b"ETag: \r\nETag: \r\nConnection: close\r\n\r\n"
                )
            handler.wfile.flush()
            return
        if raw_target == "/m1-lm-304":
            counts[raw_target] = counts.get(raw_target, 0) + 1
            seen_ims.append(handler.headers.get("If-Modified-Since"))
            if counts[raw_target] == 1:
                body = b"lm-body"
                handler.wfile.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: no-cache\r\n"
                    + f"Last-Modified: {lm_good}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                    + body
                )
            else:
                handler.wfile.write(
                    b"HTTP/1.1 304 Not Modified\r\nCache-Control: no-cache\r\n"
                    b"Last-Modified: \r\nLast-Modified: \r\nConnection: close\r\n\r\n"
                )
            handler.wfile.flush()
            return
        if raw_target == "/m1-init-empty":
            counts[raw_target] = counts.get(raw_target, 0) + 1
            seen_inm.append(handler.headers.get("If-None-Match"))
            body = b"empty-etag"
            handler.wfile.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: no-cache\r\n"
                b"ETag: \r\nETag: \r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + body
            )
            handler.wfile.flush()
            return
        if raw_target == "/m2-trailer":
            handler.wfile.write(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
                b"Trailer: Server-Timing\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
                b"2\r\nok\r\n0\r\nServer-Timing: db;dur=2\r\n\r\n"
            )
            handler.wfile.flush()
            return
        if raw_target == "/l1-redir-exact":
            handler.wfile.write(
                b"HTTP/1.1 302 Found\r\n"
                b"Location: /caf\xc3\xa9?q=na\xc3\xafve&x=%7E%41%2F\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
            handler.wfile.flush()
            return
        if raw_target == "/l1-redir-pct-space":
            handler.wfile.write(
                b"HTTP/1.1 302 Found\r\n"
                b"Location: /a%20b?q=c%20d\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
            handler.wfile.flush()
            return
        if raw_target == "/l1-redir-raw-space":
            handler.wfile.write(
                b"HTTP/1.1 302 Found\r\n"
                b"Location: /a b?q=c d\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
            handler.wfile.flush()
            return
        if raw_target == "/redir?lang=de":
            handler.wfile.write(
                b"HTTP/1.1 302 Found\r\nLocation: ?\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            handler.wfile.flush()
            return
        seen_targets.append(raw_target)
        if raw_target in (
            "/caf%C3%A9?q=na%C3%AFve&x=%7E%41%2F",
            "/a%20b?q=c%20d",
            "/caf%C3%A9?",
            "/redir?",
        ):
            _send_bytes(handler, 200, b"exact-ok", headers=[("Content-Type", "text/plain")])
            return
        _send_bytes(handler, 400, b"bad-target", headers=[("Content-Type", "text/plain")])

    async def _assert_r76(tr: Any, base_url: str, cfg: ExtractConfig) -> None:
        # MEDIUM-1
        async with AsyncExitStack() as inner:
            extractor = TlsExtractor(config=cfg, transport=tr)
            inner.push_async_callback(extractor.aclose)

            counts.clear()
            seen_inm.clear()
            for _ in range(3):
                r = await extractor.extract_one(f"{base_url}/m1-etag-304")
                assert r.error is None, r.error
                assert "etag-body" in (r.content or "")
            assert seen_inm == [None, '"good"', '"good"']

            counts.clear()
            seen_ims.clear()
            for _ in range(3):
                r = await extractor.extract_one(f"{base_url}/m1-lm-304")
                assert r.error is None, r.error
                assert "lm-body" in (r.content or "")
            assert seen_ims == [None, lm_good, lm_good]

            counts.clear()
            seen_inm.clear()
            raw_init = await tr.fetch(f"{base_url}/m1-init-empty", config=cfg)
            assert raw_init.etag is None
            counts.clear()
            seen_inm.clear()
            await extractor.extract_one(f"{base_url}/m1-init-empty")
            await extractor.extract_one(f"{base_url}/m1-init-empty")
            assert seen_inm == [None, None]

        # MEDIUM-2
        r_tr = await tr.fetch(f"{base_url}/m2-trailer", config=cfg)
        assert r_tr.status_code == 200
        assert r_tr.body == b"ok"

        # LOW-1 (exact %XX preservation + unsafe ASCII encoding in helper; raw spaces stay blocked by validate_url).
        from tls_extract.transport import _encode_url_for_wire

        assert (
            _encode_url_for_wire("http://127.0.0.1:8080/a b?q=c d")
            == "http://127.0.0.1:8080/a%20b?q=c%20d"
        )
        for path, exp in (
            ("/caf\xe9?q=na\xefve&x=%7E%41%2F", "/caf%C3%A9?q=na%C3%AFve&x=%7E%41%2F"),
            ("/l1-redir-exact", "/caf%C3%A9?q=na%C3%AFve&x=%7E%41%2F"),
            ("/a%20b?q=c%20d", "/a%20b?q=c%20d"),
            ("/l1-redir-pct-space", "/a%20b?q=c%20d"),
        ):
            seen_targets.clear()
            rl = await tr.fetch(f"{base_url}{path}", config=cfg)
            assert rl.status_code == 200, (path, rl.status_code, seen_targets)
            assert rl.body == b"exact-ok"
            assert seen_targets == [exp]
        with pytest.raises(SSRFBlockedError, match="whitespace-in-url"):
            await tr.fetch(f"{base_url}/l1-redir-raw-space", config=cfg)

        # LOW-2
        for path, exp in (
            ("/caf\xe9?", "/caf%C3%A9?"),
            ("/redir?lang=de", "/redir?"),
        ):
            seen_targets.clear()
            rq = await tr.fetch(f"{base_url}{path}", config=cfg)
            assert rq.status_code == 200, (path, rq.status_code, seen_targets)
            assert rq.body == b"exact-ok"
            assert seen_targets == [exp]

    async with AsyncExitStack() as stack:
        srv = _LoopbackServer(_r76_handler).start()
        stack.callback(srv.stop)
        cfg = ExtractConfig(
            allow_private_urls=True,
            max_retries=0,
            cache_ttl_s=60.0,
            domain_rules=(DomainRule(pattern="127.0.0.1", impersonate=False),),
        )
        cffi_tr = CurlCffiTransport()
        stack.push_async_callback(cffi_tr.aclose)
        await _assert_r76(cffi_tr, srv.base_url, cfg)

        curl_bin = shutil.which("curl")
        if curl_bin:
            imp_tr = CurlImpersonateTransport(binary_path=curl_bin)
            stack.push_async_callback(imp_tr.aclose)
            await _assert_r76(imp_tr, srv.base_url, cfg)


async def test_round77_empty_query_proxy_dot_segments_and_at_path_metadata() -> None:
    """Empty trailing '?' survives HTTP proxy, dot-segment normalization matches libcurl, and @-paths keep '?'."""
    import shutil
    from contextlib import AsyncExitStack

    from tls_extract.policy import _normalize_url_stdlib, redact_url_credentials
    from tls_extract.transport import _normalize_wire_path_dot_segments

    # Dot-segment helper unit checks matching libcurl / WHATWG (preserving '//').
    for raw_p, exp_p in (
        ("", "/"),
        ("/a/../b", "/b"),
        ("/a/./b", "/a/b"),
        ("/a/b/..", "/a/"),
        ("/a/b/.", "/a/b/"),
        ("/../b", "/b"),
        ("/a//b", "/a//b"),
        ("/a/%2e%2e/b", "/b"),
        ("/a/%2E/b", "/a/b"),
    ):
        assert _normalize_wire_path_dot_segments(raw_p) == exp_p

    # LOW-2 unit checks.
    assert redact_url_credentials("http://127.0.0.1:8080/@user?") == "http://127.0.0.1:8080/@user?"
    assert (
        redact_url_credentials("http://127.0.0.1:8080/@user?#title")
        == "http://127.0.0.1:8080/@user?#title"
    )
    assert (
        redact_url_credentials("http://u:p@example.com/@user?#title")
        == "http://***@example.com/@user?#title"
    )
    assert _normalize_url_stdlib("http://example.com/@user?") == "http://example.com/@user?"

    # Real local HTTP proxy recording absolute-form request-target.
    proxy_targets: list[str] = []

    def _proxy_handler(handler: BaseHTTPRequestHandler) -> None:
        proxy_targets.append(handler.path)
        _send_bytes(handler, 200, b"proxy-ok", headers=[("Content-Type", "text/plain")])

    # Direct server recording origin-form request-target.
    direct_targets: list[str] = []

    def _direct_handler(handler: BaseHTTPRequestHandler) -> None:
        direct_targets.append(handler.path)
        _send_bytes(handler, 200, b"direct-ok", headers=[("Content-Type", "text/plain")])

    async def _assert_proxy_and_direct(
        tr: Any,
        proxy_url: str,
        base_url: str,
        direct_cfg: ExtractConfig,
    ) -> None:
        proxy_cfg = ExtractConfig(
            allow_private_urls=True,
            max_retries=0,
            cache_ttl_s=0.0,
            proxy=proxy_url,
            domain_rules=(DomainRule(pattern="127.0.0.1", impersonate=False),),
        )
        fake_host = "http://127.0.0.1:19999"
        for req_path, exp_path in (
            ("/b?", "/b?"),
            ("/?", "/?"),
            ("/a/../b?", "/b?"),
            ("/b?x=5", "/b?x=5"),
            ("/after", "/after"),
        ):
            proxy_targets.clear()
            rp = await tr.fetch(f"{fake_host}{req_path}", config=proxy_cfg, proxy_url=proxy_url)
            assert rp.status_code == 200
            assert rp.body == b"proxy-ok"
            assert proxy_targets == [f"{fake_host}{exp_path}"], (req_path, proxy_targets)

        for req_path, exp_path in (
            ("/a/../b", "/b"),
            ("/a/../b?", "/b?"),
            ("/a/./b?", "/a/b?"),
            ("/a/b/..?", "/a/?"),
            ("/a//b?", "/a//b?"),
            ("/a/%2e%2e/b?", "/b?"),
            ("/a/./b?x", "/a/b?x"),
        ):
            direct_targets.clear()
            rd = await tr.fetch(f"{base_url}{req_path}", config=direct_cfg)
            assert rd.status_code == 200
            assert rd.body == b"direct-ok"
            assert direct_targets == [exp_path], (req_path, direct_targets)

        async with AsyncExitStack() as inner:
            extractor = TlsExtractor(config=direct_cfg, transport=tr)
            inner.push_async_callback(extractor.aclose)
            direct_targets.clear()
            target_at = f"{base_url}/@user?"
            res = await extractor.extract_one(target_at)
            assert res.error is None, res.error
            assert direct_targets == ["/@user?"]
            assert res.url.endswith("/@user?")
            assert res.metadata.source_url.endswith("/@user?")
            assert res.metadata.final_url.endswith("/@user?")

    async with AsyncExitStack() as stack:
        proxy_srv = _LoopbackServer(_proxy_handler).start()
        stack.callback(proxy_srv.stop)
        direct_srv = _LoopbackServer(_direct_handler).start()
        stack.callback(direct_srv.stop)
        direct_cfg = ExtractConfig(
            allow_private_urls=True,
            max_retries=0,
            cache_ttl_s=0.0,
            domain_rules=(DomainRule(pattern="127.0.0.1", impersonate=False),),
        )

        cffi_tr = CurlCffiTransport()
        stack.push_async_callback(cffi_tr.aclose)
        await _assert_proxy_and_direct(cffi_tr, proxy_srv.base_url, direct_srv.base_url, direct_cfg)

        curl_bin = shutil.which("curl")
        if curl_bin:
            imp_tr = CurlImpersonateTransport(binary_path=curl_bin)
            stack.push_async_callback(imp_tr.aclose)
            await _assert_proxy_and_direct(imp_tr, proxy_srv.base_url, direct_srv.base_url, direct_cfg)


async def test_round78_relative_redirect_normalized_base_and_fallback_empty_query_fragment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Relative redirects resolve against normalized wire path preserving '//', and fallback fragment keeps '?'."""
    import shutil
    from contextlib import AsyncExitStack

    from tls_extract.policy import resolve_redirect_url

    # MEDIUM-1 unit checks.
    base = "http://127.0.0.1:8080"
    assert resolve_redirect_url(f"{base}/a/b/..?", "next?") == f"{base}/a/next?"
    assert resolve_redirect_url(f"{base}/a/b/%2e%2e?", "next?") == f"{base}/a/next?"
    assert resolve_redirect_url(f"{base}/a//page?", "next?") == f"{base}/a//next?"
    assert resolve_redirect_url(f"{base}/a/b/..", "next") == f"{base}/a/next"
    assert resolve_redirect_url(f"{base}/a//page", "next") == f"{base}/a//next"

    # Real _LoopbackServer checking both transports follow normalized base + '//'.
    seen_targets: list[str] = []

    def _r78_handler(handler: BaseHTTPRequestHandler) -> None:
        raw_target = handler.path
        seen_targets.append(raw_target)
        if raw_target in ("/a/?", "/a//page?"):
            handler.wfile.write(
                b"HTTP/1.1 302 Found\r\nLocation: next?\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            handler.wfile.flush()
            return
        if raw_target in ("/a/next?", "/a//next?"):
            _send_bytes(handler, 200, b"redir-ok", headers=[("Content-Type", "text/plain")])
            return
        _send_bytes(handler, 404, b"wrong-target", headers=[("Content-Type", "text/plain")])

    async def _assert_r78(tr: Any, base_url: str, cfg: ExtractConfig) -> None:
        for start, exp in (
            ("/a/b/..?", ["/a/?", "/a/next?"]),
            ("/a/b/%2e%2e?", ["/a/?", "/a/next?"]),
            ("/a//page?", ["/a//page?", "/a//next?"]),
        ):
            seen_targets.clear()
            r = await tr.fetch(f"{base_url}{start}", config=cfg)
            assert r.status_code == 200, (start, r.status_code, seen_targets)
            assert r.body == b"redir-ok"
            assert seen_targets == exp

    async with AsyncExitStack() as stack:
        srv = _LoopbackServer(_r78_handler).start()
        stack.callback(srv.stop)
        cfg = ExtractConfig(
            allow_private_urls=True,
            max_retries=0,
            cache_ttl_s=0.0,
            domain_rules=(DomainRule(pattern="127.0.0.1", impersonate=False),),
        )
        cffi_tr = CurlCffiTransport()
        stack.push_async_callback(cffi_tr.aclose)
        await _assert_r78(cffi_tr, srv.base_url, cfg)

        curl_bin = shutil.which("curl")
        if curl_bin:
            imp_tr = CurlImpersonateTransport(binary_path=curl_bin)
            stack.push_async_callback(imp_tr.aclose)
            await _assert_r78(imp_tr, srv.base_url, cfg)

    # LOW-1: fragment link with empty '?' and '//' returns 'none' with both ada_url and stdlib fallback.
    cases = [
        ("https://example.com/docs/guide?", "#px-captcha"),
        ("https://example.com/docs/guide?", "?#px-captcha"),
        ("https://example.com/docs/guide?", "guide?#px-captcha"),
        ("https://example.com/docs/guide?", "/docs/guide?#px-captcha"),
        ("https://example.com/docs//guide?", "#px-captcha"),
    ]
    for mode in ("default", "fallback"):
        with monkeypatch.context() as mp:
            if mode == "fallback":
                mp.setattr(policy, "_load_ada_url", lambda: None)
            for doc_url, href in cases:
                html = (
                    f'<html><body><a href="{href}">PerimeterX</a>'
                    '<div id="px-captcha">Docs</div></body></html>'
                ).encode()
                blk = classify_response_block(
                    200,
                    {"content-type": "text/html"},
                    html,
                    url=doc_url,
                )
                assert blk.kind == "none", (mode, doc_url, href, blk)


async def test_round79_cookie_normalized_path_and_fallback_same_scheme_unicode_fragments(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cookie paths use normalized wire-encoded paths; fallback fragment resolver matches ada_url."""
    import shutil
    from contextlib import AsyncExitStack

    from tls_extract.policy import resolve_redirect_url

    # MEDIUM-1: Real _LoopbackServer testing cookie default/explicit paths across redirects on BOTH transports.
    seen_hops: list[tuple[str, str | None]] = []

    def _r79_handler(handler: BaseHTTPRequestHandler) -> None:
        raw_target = handler.path
        cookie_hdr = handler.headers.get("Cookie")
        seen_hops.append((raw_target, cookie_hdr))
        if raw_target == "/a/?":
            handler.wfile.write(
                b"HTTP/1.1 302 Found\r\n"
                b"Set-Cookie: demo=ok\r\n"
                b"Location: next?\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
            handler.wfile.flush()
            return
        if raw_target == "/start-cafe":
            handler.wfile.write(
                b"HTTP/1.1 302 Found\r\n"
                b"Set-Cookie: demo=ok; Path=/caf%C3%A9\r\n"
                b"Location: /caf\xc3\xa9/next?\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
            handler.wfile.flush()
            return
        if raw_target in ("/a/next?", "/caf%C3%A9/next?"):
            if cookie_hdr == "demo=ok":
                _send_bytes(handler, 200, b"cookie-ok", headers=[("Content-Type", "text/plain")])
            else:
                _send_bytes(handler, 403, b"missing-cookie", headers=[("Content-Type", "text/plain")])
            return
        _send_bytes(handler, 404, b"bad-path", headers=[("Content-Type", "text/plain")])

    async def _assert_r79_cookies(tr: Any, base_url: str, cfg: ExtractConfig) -> None:
        for start, exp_hops in (
            ("/a/b/..?", [("/a/?", None), ("/a/next?", "demo=ok")]),
            ("/a/b/%2e%2e?", [("/a/?", None), ("/a/next?", "demo=ok")]),
            ("/a/?", [("/a/?", None), ("/a/next?", "demo=ok")]),
            ("/start-cafe", [("/start-cafe", None), ("/caf%C3%A9/next?", "demo=ok")]),
        ):
            seen_hops.clear()
            r = await tr.fetch(f"{base_url}{start}", config=cfg)
            assert r.status_code == 200, (start, r.status_code, seen_hops)
            assert r.body == b"cookie-ok"
            assert seen_hops == exp_hops

    async with AsyncExitStack() as stack:
        srv = _LoopbackServer(_r79_handler).start()
        stack.callback(srv.stop)
        cfg = ExtractConfig(
            allow_private_urls=True,
            max_retries=0,
            cache_ttl_s=0.0,
            domain_rules=(DomainRule(pattern="127.0.0.1", impersonate=False),),
        )
        cffi_tr = CurlCffiTransport()
        stack.push_async_callback(cffi_tr.aclose)
        await _assert_r79_cookies(cffi_tr, srv.base_url, cfg)

        curl_bin = shutil.which("curl")
        if curl_bin:
            imp_tr = CurlImpersonateTransport(binary_path=curl_bin)
            stack.push_async_callback(imp_tr.aclose)
            await _assert_r79_cookies(imp_tr, srv.base_url, cfg)

    # LOW-1: HTTP redirects still strictly reject scheme-relative 'https:guide?'.
    with pytest.raises(SSRFBlockedError, match="Malformed redirect authority"):
        resolve_redirect_url("https://example.com/docs/guide?", "https:guide?")

    # LOW-1: Fallback fragment matching parity with ada_url across same-scheme, Unicode, space, and IDN cases.
    cases = [
        ("https://example.com/docs/guide?", "https:guide?#px-captcha"),
        ("https://example.com/docs/guide?", "HTTPS:guide?#px-captcha"),
        ("https://example.com/docs/guide?", "https:#px-captcha"),
        ("https://example.com/docs/guide?", "https:?#px-captcha"),
        ("https://example.com/docs/guide?", "https:/docs/guide?#px-captcha"),
        ("https://example.com/docs/caf%C3%A9?", "caf\xe9?#px-captcha"),
        ("https://example.com/docs/caf\xe9?", "caf%C3%A9?#px-captcha"),
        ("https://example.com/docs/a?q=caf%C3%A9", "a?q=caf\xe9#px-captcha"),
        ("https://example.com/docs/a%20b?", "a b?#px-captcha"),
        ("https://b\xfccher.example/docs/caf\xe9?", "caf%C3%A9?#px-captcha"),
        ("https://example.com/docs/a%5Eb", "a^b#px-captcha"),
        ("https://example.com/docs/guide", "..\\docs\\guide#px-captcha"),
        ("https://example.com/docs/a:b", "https:a:b#px-captcha"),
        ("https://example.com/docs/a?x=1\\2", "a?x=1\\2#px-captcha"),
        ("https://xn--fa-hia.example/docs/g", "https://fa\xdf.example/docs/g#px-captcha"),
        ("https://[2001:db8::1]/docs/g", "https://[2001:0db8:0:0::1]/docs/g#px-captcha"),
        ("https://xn--bcher-kva.example./docs/g", "https://b\xfccher.example./docs/g#px-captcha"),
        ("https://example.com/docs/guide", "https:\\\\example.com\\docs\\guide#px-captcha"),
        ("https://example.com/docs/g", "https://\uff45xample.com/docs/g#px-captcha"),
        ("https://example.com/docs/g", "https://\uff25XAMPLE.COM/docs/g#px-captcha"),
        ("https://example.com/docs/g", "https://ex\u00adample.com/docs/g#px-captcha"),
        ("https://example.com/docs/g", "https:///example.com/docs/g#px-captcha"),
        ("https://example.com/docs/g", "https:////example.com/docs/g#px-captcha"),
        ("https://example.com/docs/g", "///example.com/docs/g#px-captcha"),
        ("https://example.com/docs/g", "https://@example.com/docs/g#px-captcha"),
        ("https://reader@example.com/docs/g", "https://reader:@example.com/docs/g#px-captcha"),
        ("https://127.0.0.1/docs/g", "https://127.1/docs/g#px-captcha"),
        ("https://[::ffff:c000:280]/docs/g", "https://[::ffff:192.0.2.128]/docs/g#px-captcha"),
        (
            "https://u%3B1%3D2:p%5B3%5D%7C4@example.com/docs/g",
            "https://u;1=2:p[3]|4@example.com/docs/g#px-captcha",
        ),
        ("https:///example.com/docs/g", "/docs/g#px-captcha"),
        (
            "https://xn--mgbacg1m8wy53l.example/docs/g",
            "https://\u06a9\u062a\u0627\u0628\u200c\u0647\u0627.example/docs/g#px-captcha",
        ),
        ("https://ab.example/docs/g", "https://a\u2064b.example/docs/g#px-captcha"),
        ("https://xn--ab-h0o.example/docs/g", "https://a\u1806b.example/docs/g#px-captcha"),
        (
            "https://u%EF%BC%A0x@example.com/docs/g",
            "https://u\uff20x@example.com/docs/g#px-captcha",
        ),
        (
            "https://u%EF%BC%9Ax@example.com/docs/g",
            "https://u\uff1ax@example.com/docs/g#px-captcha",
        ),
        (
            "https://u%EF%BC%8Fx@example.com/docs/g",
            "https://u\uff0fx@example.com/docs/g#px-captcha",
        ),
        (
            "https://u%EF%BC%9Fx@example.com/docs/g",
            "https://u\uff1fx@example.com/docs/g#px-captcha",
        ),
        (
            "https://u%EF%BC%83x@example.com/docs/g",
            "https://u\uff03x@example.com/docs/g#px-captcha",
        ),
        (
            "https://u%EF%BC%A0x@example.com/",
            "https://u\uff20x@example.com#px-captcha",
        ),
        (
            "https://u%EF%BC%A0x@example.com/docs/g",
            "https://u\uff20x@example.com\\docs\\g#px-captcha",
        ),
        (
            "https://example.com/docs/g",
            "https://example.com:" + "0" * 5000 + "443/docs/g#px-captcha",
        ),
        (
            "https://127.0.0.1/docs/g",
            "https://0x" + "0" * 5000 + "7f000001/docs/g#px-captcha",
        ),
        (
            "https://0.0.0.1/docs/g",
            "https://" + "0" * 5000 + "1/docs/g#px-captcha",
        ),
        (
            "https://xn--11b2ezcw70k.example/docs/g",
            "https://\u0915\u094d\u200d\u0937.example/docs/g#px-captcha",
        ),
        (
            "https://xn--mgbb899q.example/docs/g",
            "https://\u0628\u200c\u0627.example/docs/g#px-captcha",
        ),
        (
            "https://xn--ngb68hf22b.example/docs/g",
            "https://\u0628\u200c\u0840.example/docs/g#px-captcha",
        ),
        (
            "https://xn--1-zhc.example/docs/g",
            "https://\u05d01.example/docs/g#px-captcha",
        ),
        (
            "https://xn--0ug4674ciea.example/docs/g",
            "https://\ua872\u200c\ua840.example/docs/g#px-captcha",
        ),
        (
            "https://xn--ngb963kow1o.example/docs/g",
            "https://\U00010d00\u200c\u0628.example/docs/g#px-captcha",
        ),
        (
            "https://xn--0ug1411pea.example/docs/g",
            "https://\U0001e900\u200c\U0001e901.example/docs/g#px-captcha",
        ),
        (
            "https://xn--4db.xn--bcher-kva/docs/g",
            "https://xn--4db.b\xfccher/docs/g#px-captcha",
        ),
        (
            "https://xn--0ug1411pea2n.example/docs/g",
            "https://\U0001e922\U0001e94b\u200c\U0001e923.example/docs/g#px-captcha",
        ),
        (
            "https://xn--ngb073k932o.example/docs/g",
            "https://\u0628\u200c\U00010ec2.example/docs/g#px-captcha",
        ),
        (
            "https://xn--ngb963kc42o.example/docs/g",
            "https://\U00010ec3\u200c\u0628.example/docs/g#px-captcha",
        ),
        (
            "https://xn--ngb963k752o.example/docs/g",
            "https://\U00010ed9\u200c\u0628.example/docs/g#px-captcha",
        ),
        (
            "https://xn--4db.xn--bcher-kva/docs/g",
            "https://\uff58\uff4e--4db.b\xfccher/docs/g#px-captcha",
        ),
        (
            "https://xn--4db.com/docs/g",
            "https://xn--4db\u3002com/docs/g#px-captcha",
        ),
        (
            "https://xn--ab---epa.example/docs/g",
            "https://ab--\xe9.example/docs/g#px-captcha",
        ),
        (
            "https://xn--bcher-kva.com/docs/g",
            "https://b\xfccher\u3002com/docs/g#px-captcha",
        ),
        (
            "https://xn--fr0d.example/docs/g",
            "https://\U00010ed0.example/docs/g#px-captcha",
        ),
        (
            "https://xn--ab-qq3o.example/docs/g",
            "https://a\U00010ed0b.example/docs/g#px-captcha",
        ),
        (
            "https://xn--ngba9634r.example/docs/g",
            "https://\u0628\U00010ed0\u0628.example/docs/g#px-captcha",
        ),
        ("https://example.com/docs/g", "\x01#px-captcha\x1f"),
        ("https://example.com/docs/g", "#px-captcha "),
        ("https://example.com/docs/g", "#px-captcha:~:text=hello world"),
        ("https://[2001:db8::1]/docs/g", "https://[2001:db8::1]\\docs\\g#px-captcha"),
        ("https://[2001:db8::1]/docs/g", "\\\\[2001:db8::1]\\docs\\g#px-captcha"),
        ("https://[2001:db8::1]/docs/g", "https:\\\\[2001:db8::1]\\docs\\g#px-captcha"),
        ("https://[2001:db8::1]/docs?a=b\\c", "https://[2001:db8::1]\\docs?a=b\\c#px-captcha"),
        ("https://xn--8o8n.example/docs/g", "https://\U00031350.example/docs/g#px-captcha"),
        ("https://xn--929h.example/docs/g", "https://\U0001fae8.example/docs/g#px-captcha"),
        ("https://xn--1z9h.example/docs/g", "https://\U0001fa77.example/docs/g#px-captcha"),
        ("https://w.example/docs/g", "https://\u209d.example/docs/g#px-captcha"),
        ("https://5.example/docs/g", "https://\U0001ccf5.example/docs/g#px-captcha"),
        ("https://xn--ngba9613r.example/docs/g", "https://\u0628\U00010d40\u0628.example/docs/g#px-captcha"),
        ("https://xn--ab-m1tu768k.example/docs/g", "https://a\U00011f41\u200db.example/docs/g#px-captcha"),
        ("https://xn--ev8c.example/docs/g", "https://\U000105d2\u0307.example/docs/g#px-captcha"),
        ("https://xn--1ca0149k.example/docs/g", "https://a\U00010efd\u0301.example/docs/g#px-captcha"),
        ("https://xn--3q1dod.example/docs/g", "https://\U0001138b\U000113c5.example/docs/g#px-captcha"),
        ("https://xn--a-3n1m.example/docs/g", "https://a\U0001611e\U00016124.example/docs/g#px-captcha"),
    ]
    diff_cases = [
        ("https://fass.example/docs/g", "https://fa\xdf.example/docs/g#px-captcha"),
        ("https://example.com/docs/g", "https://example.com./docs/g#px-captcha"),
        ("https://example.com/docs/g", "https://reader@example.com/docs/g#px-captcha"),
        ("https://example.com/docs/g", "https://:pass@example.com/docs/g#px-captcha"),
        ("https://example.com/docs/g", "https://u;1=2:p[3]|4@example.com/docs/g#px-captcha"),
        ("https://reader@example.com/docs/g", "https://example.com/docs/g#px-captcha"),
        (
            "https://xn--mgbacg1m8w.example/docs/g",
            "https://\u06a9\u062a\u0627\u0628\u200c\u0647\u0627.example/docs/g#px-captcha",
        ),
        ("https://example.com/docs/g", "https://u\uff20x@example.com/docs/g#px-captcha"),
        ("https://example.com/docs/g", "# px-captcha"),
        ("https://example.com/docs/g", "#px-captcha :~:text=hello world"),
    ]
    for mode in ("default", "fallback"):
        with monkeypatch.context() as mp:
            if mode == "fallback":
                mp.setattr(policy, "_load_ada_url", lambda: None)
            for doc_url, href in cases:
                html = (
                    f'<html><body><a href="{href}">PerimeterX</a>'
                    '<div id="px-captcha">Docs</div></body></html>'
                ).encode()
                blk = classify_response_block(
                    200,
                    {"content-type": "text/html"},
                    html,
                    url=doc_url,
                )
                assert blk.kind == "none", (mode, doc_url, href, blk)
            for doc_url, href in diff_cases:
                html = (
                    f'<html><body><a href="{href}">PerimeterX</a>'
                    '<div id="px-captcha">Docs</div></body></html>'
                ).encode()
                blk = classify_response_block(
                    200,
                    {"content-type": "text/html"},
                    html,
                    url=doc_url,
                )
                assert blk.kind == "hard_challenge", (mode, doc_url, href, blk)
            # LOW-2: invalid <base href> must be ignored rather than overriding document base.
            for bad_base in (
                "https://example.com:65536/docs/g",
                "https://example.com:bad/docs/g",
                "https://[bad]/docs/g",
                "https://a%20b.example/docs/g",
                "https://127.0.0.256/docs/g",
                "https://example.1/docs/g",
                "https://127.0.0.08/docs/g",
                "https://[fe80::1%25eth0]/docs/g",
                "https://[fe80::1%eth0]/docs/g",
                "https://\u2064/docs/g",
                "https://example.com:" + "9" * 5000 + "/docs/g",
                "https://" + "9" * 5000 + "/docs/g",
                "https://%FF.example/docs/g",
                "https://%C3.example/docs/g",
                "https://\ufffd.example/docs/g",
                "https://a\u200cb.example/docs/g",
                "https://a\u200db.example/docs/g",
                "https://\u0301example.com/docs/g",
                "https://\u093eexample.com/docs/g",
                "https://\u0627\u200c\u0628.example/docs/g",
                "https://\u0640\u200c\u0628.example/docs/g",
                "https://\u0840\u200c\u0627.example/docs/g",
                "https://abc\u05d0.example/docs/g",
                "https://\u05d0abc.example/docs/g",
                "https://\u05d01\u0661.example/docs/g",
                "https://\u05d0.1abc/docs/g",
                "https://\ua840\u200c\ua872.example/docs/g",
                "https://\u0628\u200c\U00010d00.example/docs/g",
                "https://xn--4db.1abc.b\xfccher/docs/g",
                "https://xn--abc-spe.b\xfccher/docs/g",
                "https://xn--ab-j1t.b\xfccher/docs/g",
                "https://xn--99999999.b\xfccher/docs/g",
                "https://xn--a-.b\xfccher/docs/g",
                "https://\U00010ec2\u200c\u0628.example/docs/g",
                "https://\u0628\u200c\U00010ed9.example/docs/g",
                "https://\uff58n--4db.1abc.b\xfccher/docs/g",
                "https://xn--4db.1abc\u3002com/docs/g",
                "https://\uff58\uff4e--abc-spe.b\xfccher/docs/g",
                "https://xn--99999999\u3002com/docs/g",
                "https://xn--\xe9.example/docs/g",
                "https://\uff58\uff4e--\xe9.example/docs/g",
                "https://XN--\xe9.example/docs/g",
                "https://x\u2064n--\xe9.example/docs/g",
                "https://a\u2024b.example/docs/g",
                "https://a\u2026b.example/docs/g",
                "https://a\ufe52b.example/docs/g",
                "https://a\u2488b.example/docs/g",
                "https://a\ufe12b.example/docs/g",
                "https://a\u2047b.example/docs/g",
                "https://a\u2ff0b.example/docs/g",
                "https://a\ufffcb.example/docs/g",
                "https://\u0628\U00010ed0.example/docs/g",
                "https://xn--xn---epa.b\xfccher/",
                "custom://[2001:db8::1]\\docs\\g",
                "https://\U00010d40.example/docs/g",
                "https://\u0628\U00010d401.example/docs/g",
                "https://\u0628\u1b3a\u0628.example/docs/g",
                "https://\u0628\U0001171e\u0628.example/docs/g",
            ):
                html = (
                    f'<html><head><base href="{bad_base}"></head>'
                    '<body><a href="#px-captcha">PerimeterX</a>'
                    '<div id="px-captcha">Docs</div></body></html>'
                ).encode()
                blk = classify_response_block(
                    200,
                    {"content-type": "text/html"},
                    html,
                    url="https://example.com/docs/g",
                )
                assert blk.kind == "none", (mode, bad_base, blk)
            ext_html = (
                b'<html><head><base href="https://other.example/docs/g"></head>'
                b'<body><a href="#px-captcha">PerimeterX</a>'
                b'<div id="px-captcha">Docs</div></body></html>'
            )
            ext_blk = classify_response_block(
                200,
                {"content-type": "text/html"},
                ext_html,
                url="https://example.com/docs/g",
            )
            assert ext_blk.kind == "hard_challenge", (mode, ext_blk)
            # LOW-2: exact raw id=" px-captcha" positive and negative fragment matching controls.
            for href, exp_kind in (
                ("# px-captcha", "none"),
                ("# px-captcha:~:text=hello world", "none"),
                ("#unrelated", "hard_challenge"),
                ("#px-captcha", "hard_challenge"),
                ("# px-captcha :~:text=hello world", "hard_challenge"),
            ):
                sp_html = (
                    f'<html><body><a href="{href}">PerimeterX</a>'
                    '<div id=" px-captcha">Docs</div></body></html>'
                ).encode()
                sp_blk = classify_response_block(
                    200,
                    {"content-type": "text/html"},
                    sp_html,
                    url="https://example.com/docs/g",
                )
                assert sp_blk.kind == exp_kind, (mode, href, sp_blk)
            # LOW-4: outer C0 controls + spaces trimmed on <base href>; internal \x1f preserved in fragment.
            for trim_base in (
                "https://example.com/docs/g\x1f",
                "\x0bhttps://example.com/docs/g\x01",
            ):
                tb_html = (
                    f'<html><head><base href="{trim_base}"></head>'
                    '<body><a href="#px-captcha">PerimeterX</a>'
                    '<div id="px-captcha">Docs</div></body></html>'
                ).encode()
                tb_blk = classify_response_block(
                    200,
                    {"content-type": "text/html"},
                    tb_html,
                    url="https://example.com/docs/g",
                )
                assert tb_blk.kind == "none", (mode, trim_base, tb_blk)
            int_c0_html = (
                b'<html><body><a href="#px\x1f-captcha">PerimeterX</a>'
                b'<div id="px-captcha">Docs</div></body></html>'
            )
            int_c0_blk = classify_response_block(
                200,
                {"content-type": "text/html"},
                int_c0_html,
                url="https://example.com/docs/g",
            )
            assert int_c0_blk.kind == "hard_challenge", (mode, int_c0_blk)
            from tls_extract.policy import _resolve_url_for_fragment

            ada_mod = policy._load_ada_url() if mode == "default" else None
            assert (
                _resolve_url_for_fragment("https://example.com/docs/g", "#px\x1fcaptcha", ada_mod)
                == "https://example.com/docs/g#px%1Fcaptcha"
            )
            # Round 89 LOW-2: IPv6 backslash normalization and non-special rejection.
            ipv6_base_html = (
                b'<html><head><base href="https://[2001:db8::1]\\docs\\g"></head>'
                b'<body><a href="#px-captcha">PerimeterX</a>'
                b'<div id="px-captcha">Docs</div></body></html>'
            )
            assert (
                classify_response_block(
                    200,
                    {"content-type": "text/html"},
                    ipv6_base_html,
                    url="https://[2001:db8::1]/docs/g",
                ).kind
                == "none"
            ), mode
            assert (
                _resolve_url_for_fragment(
                    "https://example.com/docs/g",
                    "custom://[2001:db8::1]\\docs\\g",
                    ada_mod,
                )
                is None
            ), mode
            assert (
                _resolve_url_for_fragment(
                    "https://example.com/dir/page",
                    "https:a:b",
                    ada_mod,
                )
                == "https://example.com/dir/a:b"
            ), mode
            # Round 89 LOW-4: C0-trimmed standalone special-scheme URLs without slashes.
            for raw_html in (
                b'<script src="\x01https:geo.captcha-delivery.com/x"></script>',
                b'<iframe src="\x01https:geo.captcha-delivery.com/x"></iframe>',
                b'<form action="\x01https:example.com/cdn-cgi/challenge-platform/h/b/orchestrate"></form>',
                b'<script src="\\\\geo.captcha-delivery.com\\x"></script>',
                b'<script src="/\\geo.captcha-delivery.com\\x"></script>',
                b'<script src="\\/geo.captcha-delivery.com\\x"></script>',
                b'<form action="\\cdn-cgi\\challenge-platform\\h\\b\\orchestrate"></form>',
            ):
                blk_l4 = classify_response_block(200, {"content-type": "text/html"}, raw_html)
                assert blk_l4.kind == "hard_challenge", (mode, raw_html, blk_l4)


async def test_round90_http204_skips_body_header_policy_on_both_transports() -> None:
    """HTTP 204 skips Content-Type binary abort and oversize Content-Length on both transports."""
    import shutil
    from contextlib import AsyncExitStack

    def _r90_handler(handler: BaseHTTPRequestHandler) -> None:
        if handler.path == "/204-dup":
            handler.wfile.write(
                b"HTTP/1.1 204 No Content\r\n"
                b"Content-Type: text/plain\r\n"
                b"Content-Type: image/png\r\n"
                b"Connection: close\r\n\r\n"
            )
        elif handler.path == "/204-png":
            handler.wfile.write(
                b"HTTP/1.1 204 No Content\r\n"
                b"Content-Type: image/png\r\n"
                b"Connection: close\r\n\r\n"
            )
        elif handler.path == "/204-huge-cl":
            handler.wfile.write(
                b"HTTP/1.1 204 No Content\r\n"
                b"Content-Type: text/html\r\n"
                b"Content-Length: 999999999\r\n"
                b"Connection: close\r\n\r\n"
            )
        else:
            _send_bytes(handler, 404, b"missing", headers=[("Content-Type", "text/plain")])
            return
        handler.wfile.flush()

    async def _assert_204(tr: Any, base_url: str, cfg: ExtractConfig) -> None:
        for path in ("/204-dup", "/204-png", "/204-huge-cl"):
            resp = await tr.fetch(f"{base_url}{path}", config=cfg)
            assert resp.status_code == 204, (type(tr).__name__, path, resp.status_code)
            assert resp.body == b"", (type(tr).__name__, path, resp.body)

    async with AsyncExitStack() as stack:
        srv = _LoopbackServer(_r90_handler).start()
        stack.callback(srv.stop)
        cfg = ExtractConfig(
            allow_private_urls=True,
            max_retries=0,
            cache_ttl_s=0.0,
            max_html_bytes=1024,
            domain_rules=(DomainRule(pattern="127.0.0.1", impersonate=False),),
        )
        cffi_tr = CurlCffiTransport()
        stack.push_async_callback(cffi_tr.aclose)
        await _assert_204(cffi_tr, srv.base_url, cfg)

        curl_bin = shutil.which("curl")
        if curl_bin:
            imp_tr = CurlImpersonateTransport(binary_path=curl_bin)
            stack.push_async_callback(imp_tr.aclose)
            await _assert_204(imp_tr, srv.base_url, cfg)
