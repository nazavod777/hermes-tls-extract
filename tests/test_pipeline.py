"""Integration tests for tls_extract.pipeline."""

from __future__ import annotations

import ast
import asyncio
import json
import os
import re
import subprocess
import sys
import threading
import warnings
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml

import tls_extract.pipeline as pipeline_mod
from tls_extract.extractors import ExtractedDocument, _iter_markdown_segments
from tls_extract.extractors.html import _analyze_fences, _tokenize_md_html
from tls_extract.models import DomainRule, ExtractConfig, FetchResponse
from tls_extract.pipeline import (
    TlsExtractor,
    extract_url,
    extract_urls,
    extract_urls_async,
)
from tls_extract.scheduler import FetchScheduler
from tls_extract.transport import AdaptiveTlsTransport, TransportError

ORIGIN_HTTP_ERROR_RE = re.compile(r"^HTTP \d{3} from origin(?::|$)")


def _build_pdf_bytes(text: str | None = "Hello from pipeline PDF test") -> bytes:
    """Build a minimal, valid single-page PDF 1.4 document with optional text."""
    objects: list[bytes] = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    ]
    if text is not None:
        safe = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        stream = f"BT /F1 12 Tf 72 720 Td ({safe}) Tj ET".encode("latin-1")
        objects.append(
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        )
        objects.append(b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
        objects.append(
            f"5 0 obj\n<< /Length {len(stream)} >>\nstream\n".encode("ascii")
            + stream
            + b"\nendstream\nendobj\n"
        )
    else:
        objects.append(
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n"
        )

    buf = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(buf)


SAMPLE_ARTICLE_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Pipeline Integration Article</title>
  <meta name="author" content="Ada Lovelace">
</head>
<body>
  <article>
    <h1>Pipeline Integration Article</h1>
    <p>This article verifies end-to-end TLS extraction with redirect handling, clean markdown
    conversion, and strict metadata invariants across the Hermes Agent backend contract.</p>
    <p>Read more in the <a href="/docs/guide">extraction guide</a> for details on how HTML,
    structured data, and PDF documents are normalized into LLM-ready text.</p>
    <p>Every extracted result preserves the originally requested source URL while reporting
    the final post-redirect URL as the canonical result URL.</p>
  </article>
</body>
</html>
"""

SAMPLE_SPA_HTML = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>NextJS App</title></head>
<body>
  <div id="__next"></div>
  <script id="__NEXT_DATA__" type="application/json">
  {
    "props": {
      "pageProps": {
        "article": {
          "title": "Hydrated Next.js Story",
          "author": "Grace Hopper",
          "content": "This story was rendered exclusively inside Next.js hydration JSON and should be rescued into clean markdown by Stage 3 extraction even though the visible HTML body container is empty."
        }
      }
    }
  }
  </script>
</body>
</html>
"""

SAMPLE_RSS_XML = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>TLS Extract Feed</title>
    <description>Latest release notes</description>
    <item>
      <title>Release 0.1.0</title>
      <link>https://example.org/releases/0.1.0</link>
      <description><![CDATA[<p>Initial parallel extraction pipeline.</p>]]></description>
    </item>
  </channel>
</rss>
"""

SAMPLE_JSON_BODY = json.dumps({"service": "hermes-tls-extract", "ok": True, "items": [1, 2, 3]})
SAMPLE_PDF_BYTES = _build_pdf_bytes("Hello from pipeline PDF test")
EMPTY_PDF_BYTES = _build_pdf_bytes(None)
CF_TURNSTILE_HTML = """<!doctype html>
<html>
<head><title>Just a moment...</title></head>
<body><div class="cf-turnstile" data-sitekey="abc"></div>Checking your browser</body>
</html>
"""
AWS_WAF_HTML = "<html><body><script>window.awsWafCookieDomainList=[];</script></body></html>"


SAMPLE_ISO2022JP_RSS = (
    '<?xml version="1.0" encoding="ISO-2022-JP"?>'
    '<rss version="2.0"><channel>'
    "<title>日本語ニュース</title>"
    "<description>エンコーディングテスト</description>"
    "<item><title>記事タイトル</title>"
    "<link>https://example.org/jp/1</link>"
    "<description>本文の日本語テキスト</description></item>"
    "</channel></rss>"
).encode("iso-2022-jp")
INVALID_RSS_XML = b"<rss><channel><title>unclosed"
MALFORMED_YAML_BODY = b"key: bad\x07value\n"


@contextmanager
def _local_server() -> Iterator[tuple[str, dict[str, int], list[tuple[str, dict[str, str]]], dict[str, int]]]:
    counts: dict[str, int] = {}
    recorded_headers: list[tuple[str, dict[str, str]]] = []
    concurrency: dict[str, int] = {"active_slow": 0, "peak_slow": 0}
    two_concurrent = threading.Event()
    lock = threading.Lock()

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(
            self,
            status: int,
            body: bytes,
            content_type: str = "text/html; charset=utf-8",
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            with lock:
                counts[path] = counts.get(path, 0) + 1
                recorded_headers.append((path, hdrs))

            if path == "/redirect":
                self._send(302, b"", extra_headers={"Location": "/article"})
            elif path == "/article":
                self._send(200, SAMPLE_ARTICLE_HTML.encode("utf-8"))
            elif path == "/spa":
                self._send(200, SAMPLE_SPA_HTML.encode("utf-8"))
            elif path == "/doc.pdf":
                self._send(200, SAMPLE_PDF_BYTES, content_type="application/pdf")
            elif path == "/scanned.pdf":
                self._send(200, EMPTY_PDF_BYTES, content_type="application/pdf")
            elif path == "/corrupt.pdf":
                self._send(200, b"%PDF-1.4\nnot-a-real-pdf-object", content_type="application/pdf")
            elif path == "/feed.xml":
                self._send(200, SAMPLE_RSS_XML.encode("utf-8"), content_type="application/rss+xml")
            elif path == "/data.json":
                self._send(200, SAMPLE_JSON_BODY.encode("utf-8"), content_type="application/json")
            elif path == "/missing":
                self._send(404, b"<html><body>Not Found</body></html>")
            elif path == "/echo-lang":
                lang = hdrs.get("accept-language", "")
                self._send(
                    200,
                    f"<html><body><p>{lang}</p></body></html>".encode(),
                    extra_headers={"Cache-Control": "max-age=60"},
                )
            elif path == "/cf-challenge":
                self._send(
                    403,
                    CF_TURNSTILE_HTML.encode("utf-8"),
                    extra_headers={"cf-mitigated": "challenge", "server": "cloudflare"},
                )
            elif path == "/aws-waf":
                self._send(
                    202,
                    AWS_WAF_HTML.encode("utf-8"),
                    extra_headers={"x-amzn-waf-action": "challenge"},
                )
            elif path == "/304":
                self._send(304, b"")
            elif path.startswith("/slow/"):
                with lock:
                    concurrency["active_slow"] += 1
                    concurrency["peak_slow"] = max(concurrency["peak_slow"], concurrency["active_slow"])
                    if concurrency["active_slow"] >= 2:
                        two_concurrent.set()
                try:
                    two_concurrent.wait(timeout=2.0)
                finally:
                    with lock:
                        concurrency["active_slow"] -= 1
                self._send(
                    200,
                    f"<html><body><h1>Slow {path}</h1><p>Completed concurrently.</p></body></html>".encode(),
                )
            elif path == "/feed-jp.xml":
                self._send(200, SAMPLE_ISO2022JP_RSS, content_type="application/rss+xml")
            elif path == "/feed-bad.xml":
                self._send(200, INVALID_RSS_XML, content_type="application/rss+xml")
            elif path == "/bad.yaml":
                self._send(200, MALFORMED_YAML_BODY, content_type="application/yaml")
            elif path == "/cacheable":
                self._send(
                    200,
                    b"<html><body><h1>Cacheable</h1><p>Cache test body content.</p></body></html>",
                    extra_headers={"Cache-Control": "public, max-age=60"},
                )
            else:
                self._send(404, b"Unknown path")

    class _TestHTTPServer(ThreadingHTTPServer):
        request_queue_size = 128
        daemon_threads = True

    server = _TestHTTPServer(("127.0.0.1", 0), _Handler)
    host, port = server.server_address
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://{host}:{port}", counts, recorded_headers, concurrency
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


def _private_config(**overrides: Any) -> ExtractConfig:
    defaults: dict[str, Any] = {
        "allow_private_urls": True,
        "max_concurrency": 12,
        "max_per_host": 12,
        "max_retries": 0,
        "jitter_min_s": 0.0,
        "jitter_max_s": 0.0,
        "total_timeout_s": 10.0,
    }
    defaults.update(overrides)
    return ExtractConfig(**defaults)


class _StubTransport:
    """Minimal transport double matching AdaptiveTlsTransport's async interface."""

    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.calls: list[dict[str, Any]] = []
        self.closed = False

    async def fetch(
        self,
        url: str,
        *,
        config: ExtractConfig,
        extra_headers: Any = (),
        conditional_headers: Any = (),
        resolver: Any = None,
        is_cancelled: Any = None,
        env: Any = None,
    ) -> FetchResponse:
        self.calls.append(
            {
                "url": url,
                "config": config,
                "extra_headers": extra_headers,
                "conditional_headers": conditional_headers,
                "env": env,
            }
        )
        return await self._handler(url, extra_headers=extra_headers, conditional_headers=conditional_headers)

    async def aclose(self) -> None:
        self.closed = True


async def test_parallel_mixed_batch_order_and_contract() -> None:
    with _local_server() as (base_url, _, _, concurrency):
        urls = [
            f"{base_url}/redirect",
            f"{base_url}/spa",
            f"{base_url}/doc.pdf",
            f"{base_url}/feed.xml",
            f"{base_url}/data.json",
            f"{base_url}/missing",
            f"{base_url}/cf-challenge",
            f"{base_url}/aws-waf",
            f"{base_url}/slow/1",
            f"{base_url}/slow/2",
            f"{base_url}/slow/3",
            f"{base_url}/slow/4",
        ]
        cfg = _private_config()
        async with TlsExtractor(config=cfg) as extractor:
            assert extractor._executor is None
            results = await extractor.extract_many(urls)
            used_executor = extractor._executor
            assert used_executor is not None
        assert extractor._executor is None
        assert getattr(used_executor, "_shutdown", False) is True

        assert len(results) == len(urls)
        assert concurrency["peak_slow"] >= 2, f"expected concurrent /slow/* hits, got {concurrency}"

        # 0: Redirected HTML article
        art_res = results[0]
        art_dict = art_res.to_hermes_dict()
        assert art_dict["url"] == f"{base_url}/article"
        assert art_dict["metadata"]["sourceURL"] == f"{base_url}/redirect"
        assert art_dict["metadata"]["finalURL"] == f"{base_url}/article"
        assert art_dict["metadata"]["statusCode"] == 200
        assert art_dict["raw_content"] == art_dict["content"]
        assert "<html" not in art_dict["raw_content"].lower()
        assert "<article" not in art_dict["raw_content"].lower()
        assert "error" not in art_dict
        assert "raw_html" not in art_dict
        assert art_res.raw_html is not None and "<article>" in art_res.raw_html
        assert "redirect handling" in art_dict["content"]

        # 1: SPA __NEXT_DATA__ rescue
        spa_dict = results[1].to_hermes_dict()
        assert "error" not in spa_dict
        assert spa_dict["metadata"]["extractionMethod"] == "spa_rescue"
        assert "Hydrated Next.js Story" in spa_dict["content"]
        assert "Next.js hydration JSON" in spa_dict["content"]

        # 2: Real in-memory PDF
        pdf_dict = results[2].to_hermes_dict()
        assert "error" not in pdf_dict
        assert "Hello from pipeline PDF test" in pdf_dict["content"]
        assert pdf_dict["metadata"]["pageCount"] == 1
        assert pdf_dict["metadata"]["extractionMethod"] in {"pypdf", "pymupdf"}

        # 3: RSS feed
        rss_dict = results[3].to_hermes_dict()
        assert "error" not in rss_dict
        assert "TLS Extract Feed" in rss_dict["content"]
        assert "Release 0.1.0" in rss_dict["content"]

        # 4: JSON
        json_dict = results[4].to_hermes_dict()
        assert "error" not in json_dict
        assert "```json" in json_dict["content"]
        assert '"service": "hermes-tls-extract"' in json_dict["content"]

        # 5: 404 origin error
        err404 = results[5].to_hermes_dict()
        assert "error" in err404 and ORIGIN_HTTP_ERROR_RE.match(err404["error"])
        assert err404["metadata"]["statusCode"] == 404

        # 6: Cloudflare Turnstile 403
        cf_dict = results[6].to_hermes_dict()
        assert "error" in cf_dict and ORIGIN_HTTP_ERROR_RE.match(cf_dict["error"])
        assert cf_dict["error"].startswith("HTTP 403 from origin:")
        assert cf_dict["metadata"]["blockKind"] == "hard_challenge"
        assert cf_dict["metadata"]["blockVendor"] == "cloudflare"

        # 7: AWS WAF HTTP 202
        waf_dict = results[7].to_hermes_dict()
        assert "error" in waf_dict and ORIGIN_HTTP_ERROR_RE.match(waf_dict["error"])
        assert waf_dict["error"].startswith("HTTP 202 from origin:")
        assert waf_dict["metadata"]["blockKind"] == "hard_challenge"
        assert waf_dict["metadata"]["blockVendor"] == "aws_waf"

        # 8..11: exact input order preserved for slow endpoints
        for i in range(4):
            slow_dict = results[8 + i].to_hermes_dict()
            assert "error" not in slow_dict, slow_dict
            assert slow_dict["raw_content"] == slow_dict["content"]
            assert slow_dict["metadata"]["sourceURL"] == f"{base_url}/slow/{i + 1}"
            assert f"Slow /slow/{i + 1}" in slow_dict["content"]


async def test_ssrf_and_userinfo_credentials_isolated_and_redacted() -> None:
    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html"},
            body=b"<html><body><article><h1>Public</h1><p>Sibling succeeded cleanly.</p></article></body></html>",
            content_type="text/html",
            profile="chrome",
            transport="stub",
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(allow_private_urls=False, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    secrets = ("Sup3rS3cretPw", "AnotherS3cret", "BareSecret")
    urls = [
        "http://169.254.169.254/latest/meta-data/",
        "https://admin:Sup3rS3cretPw@example.com/private",
        "http://admin:AnotherS3cret@127.0.0.1:8080/internal",
        "user:BareSecret@internal.local",
        "https://public.example/ok",
    ]

    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        results = await extractor.extract_many(urls)

    assert transport.closed is False  # caller-injected transport must not be closed
    assert len(transport.calls) == 1
    assert transport.calls[0]["url"] == "https://public.example/ok"

    assert len(results) == 5
    for idx in range(4):
        payload = results[idx].to_hermes_dict()
        assert "error" in payload
        assert payload["error"].startswith("Blocked URL (")
        serialized = json.dumps(payload)
        for secret in secrets:
            assert secret not in serialized
    assert results[1].error == "Blocked URL (userinfo-not-allowed)"
    assert results[2].error == "Blocked URL (userinfo-not-allowed)"
    assert results[3].url == "<redacted-url>"
    assert results[4].error is None
    assert "Sibling succeeded cleanly." in results[4].content


async def test_cpu_parsing_runs_off_event_loop_thread(monkeypatch: pytest.MonkeyPatch) -> None:
    loop_thread_id = threading.get_ident()
    parse_threads: list[int] = []

    def _recording_extract_html(
        html: str,
        *,
        url: str = "",
        mode: str = "auto",
        enable_spa_rescue: bool = True,
    ) -> ExtractedDocument:
        parse_threads.append(threading.get_ident())
        return ExtractedDocument(title="Threaded", content=f"mode={mode}", extraction_method="stub")

    monkeypatch.setattr(pipeline_mod, "extract_html", _recording_extract_html)

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html"},
            body=b"<html><body>Hello</body></html>",
            content_type="text/html",
        )

    transport = _StubTransport(_handler)
    async with TlsExtractor(config=ExtractConfig(), transport=transport) as extractor:  # type: ignore[arg-type]
        result = await extractor.extract_one("https://example.org/page")

    assert result.error is None
    assert parse_threads and all(tid != loop_thread_id for tid in parse_threads)


async def test_domain_rule_mode_sensitive_cache_skip_and_proxy_hash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen_modes: list[str] = []
    orig_extract_html = pipeline_mod.extract_html

    def _spy_extract_html(html: str, *, url: str = "", mode: str = "auto", enable_spa_rescue: bool = True) -> ExtractedDocument:
        seen_modes.append(mode)
        return orig_extract_html(html, url=url, mode=mode, enable_spa_rescue=enable_spa_rescue)

    monkeypatch.setattr(pipeline_mod, "extract_html", _spy_extract_html)

    with _local_server() as (base_url, counts, recorded_headers, _):
        cfg = _private_config(
            extract_mode="article",
            proxy="http://proxyuser:SuperProxyPass@127.0.0.1:9999",
            domain_rules=(
                DomainRule(
                    pattern="127.0.0.1",
                    extract_mode="full",
                    headers=(("Authorization", "Bearer top-secret-token"),),
                    bypass_proxy=True,
                ),
            ),
        )
        async with TlsExtractor(config=cfg) as extractor:
            r1 = await extractor.extract_one(f"{base_url}/cacheable")
            r2 = await extractor.extract_one(f"{base_url}/cacheable")

        assert seen_modes == ["full", "full"]
        assert counts["/cacheable"] == 2
        assert r1.metadata is not None and r1.metadata.from_cache is False
        assert r2.metadata is not None and r2.metadata.from_cache is False
        assert any(hdrs.get("authorization") == "Bearer top-secret-token" for path, hdrs in recorded_headers if path == "/cacheable")

        # Verify proxy credentials never appear in built dedup_key.
        ctx = pipeline_mod._build_request_context(
            "https://other.example/doc",
            "other.example",
            cfg,
            mode_override=None,
            caller_headers=(),
            active_env={},
        )
        assert "SuperProxyPass" not in ctx.dedup_key
        assert "proxyuser" not in ctx.dedup_key

        # Non-sensitive custom header varies dedup_key so different rules/headers never collide.
        ctx_a = pipeline_mod._build_request_context(
            "https://other.example/doc",
            "other.example",
            ExtractConfig(),
            mode_override=None,
            caller_headers=(("X-Custom", "alpha"),),
            active_env={},
        )
        ctx_b = pipeline_mod._build_request_context(
            "https://other.example/doc",
            "other.example",
            ExtractConfig(),
            mode_override=None,
            caller_headers=(("X-Custom", "beta"),),
            active_env={},
        )
        assert ctx_a.dedup_key != ctx_b.dedup_key


async def test_github_fast_path_success_fallback_and_cancel() -> None:
    github_url = "https://github.com/octocat/hello-world/blob/main/README.md"
    raw_url = "https://raw.githubusercontent.com/octocat/hello-world/main/README.md"

    # Success case keeps sourceURL as original github.com URL.
    async def _ok_handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/markdown"},
            body=b"# Hello World\n\nFast path markdown.",
            content_type="text/markdown",
        )

    t_ok = _StubTransport(_ok_handler)
    async with TlsExtractor(config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0), transport=t_ok) as extractor:  # type: ignore[arg-type]
        res = await extractor.extract_one(github_url)
    assert res.error is None
    assert res.url == raw_url
    assert res.metadata is not None and res.metadata.source_url == github_url
    assert [c["url"] for c in t_ok.calls] == [raw_url]

    # Fallback case on transport error.
    async def _fallback_handler(url: str, **_kwargs: Any) -> FetchResponse:
        if url == raw_url:
            raise TransportError("raw fetch failed")
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html"},
            body=b"<html><body><article><h1>Fallback Page</h1><p>Loaded from origin.</p></article></body></html>",
            content_type="text/html",
        )

    t_fb = _StubTransport(_fallback_handler)
    async with TlsExtractor(config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0), transport=t_fb) as extractor:  # type: ignore[arg-type]
        res_fb = await extractor.extract_one(github_url)
    assert res_fb.error is None
    assert res_fb.url == github_url
    assert "Loaded from origin." in res_fb.content
    assert [c["url"] for c in t_fb.calls] == [raw_url, github_url]

    # Cancellation right after fast-path failure prevents fallback request.
    cancelled = False

    async def _cancel_handler(url: str, **_kwargs: Any) -> FetchResponse:
        nonlocal cancelled
        cancelled = True
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=404,
            headers={"content-type": "text/plain"},
            body=b"not found",
            content_type="text/plain",
        )

    t_cancel = _StubTransport(_cancel_handler)
    async with TlsExtractor(config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0), transport=t_cancel) as extractor:  # type: ignore[arg-type]
        res_cancel = await extractor.extract_one(github_url, is_cancelled=lambda: cancelled)
    assert res_cancel.error == "Extraction cancelled"
    assert [c["url"] for c in t_cancel.calls] == [raw_url]


async def test_cancellation_pdf_edge_cases_and_304() -> None:
    # Up-front cancellation never invokes transport.
    t_unused = _StubTransport(lambda *_a, **_k: None)
    async with TlsExtractor(config=ExtractConfig(), transport=t_unused) as extractor:  # type: ignore[arg-type]
        res = await extractor.extract_one("https://example.org/", is_cancelled=lambda: True)
    assert res.error == "Extraction cancelled"
    assert t_unused.calls == []

    # Cancel between fetch and parse never spawns executor.
    flag = False

    async def _flip_after_fetch(url: str, **_kwargs: Any) -> FetchResponse:
        nonlocal flag
        flag = True
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html"},
            body=b"<html><body>Hello</body></html>",
            content_type="text/html",
        )

    t_flip = _StubTransport(_flip_after_fetch)
    async with TlsExtractor(config=ExtractConfig(), transport=t_flip) as extractor:  # type: ignore[arg-type]
        res_mid = await extractor.extract_one("https://example.org/", is_cancelled=lambda: flag)
        assert res_mid.error == "Extraction cancelled"
        assert extractor._executor is None

    with _local_server() as (base_url, _, _, _):
        # Scanned/image-only PDF, corrupt PDF, 304 without body.
        cfg = _private_config()
        async with TlsExtractor(config=cfg) as extractor:
            scanned, corrupt, not_mod = await extractor.extract_many(
                [f"{base_url}/scanned.pdf", f"{base_url}/corrupt.pdf", f"{base_url}/304"]
            )
        assert scanned.error is not None and "no extractable text" in scanned.error.lower()
        assert corrupt.error is not None
        assert corrupt.metadata is not None and corrupt.metadata.status_code == 200
        assert not_mod.error is not None and not_mod.error.startswith("HTTP 304 from origin:")

        # PDF extraction disabled in config.
        cfg_no_pdf = _private_config(enable_pdf=False)
        async with TlsExtractor(config=cfg_no_pdf) as extractor:
            disabled = await extractor.extract_one(f"{base_url}/doc.pdf")
        assert disabled.error == "PDF extraction is disabled in config"

        # Empty input list.
        assert await extract_urls_async([], config=cfg) == []


async def test_sync_helpers_raise_inside_running_event_loop() -> None:
    with pytest.raises(RuntimeError, match="running event loop"):
        extract_url("https://example.org/")
    with pytest.raises(RuntimeError, match="running event loop"):
        extract_urls(["https://example.org/"])


def test_sync_helpers_work_outside_event_loop() -> None:
    with _local_server() as (base_url, _, _, _):
        cfg = _private_config()
        single = extract_url(f"{base_url}/article", config=cfg)
        assert single.error is None
        assert "Pipeline Integration Article" in single.content

        batch = extract_urls([f"{base_url}/data.json", f"{base_url}/feed.xml"], config=cfg)
        assert len(batch) == 2
        assert batch[0].error is None and "```json" in batch[0].content
        assert batch[1].error is None and "TLS Extract Feed" in batch[1].content


async def test_aclose_shuts_down_executor_off_loop_and_on_cancel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    loop_thread_id = threading.get_ident()
    shutdown_calls: list[tuple[int, bool, bool]] = []

    class _FakeExecutor:
        def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
            shutdown_calls.append((threading.get_ident(), wait, cancel_futures))

    extractor = TlsExtractor(transport=_StubTransport(lambda *_a, **_k: None))  # type: ignore[arg-type]
    extractor._executor = _FakeExecutor()  # type: ignore[assignment]
    await extractor.aclose()
    assert shutdown_calls == [(shutdown_calls[0][0], True, True)]
    assert shutdown_calls[0][0] != loop_thread_id

    # Cancellation while awaiting off-loop shutdown leaves wait=True running on the shutdown thread.
    cancel_calls: list[tuple[bool, bool]] = []
    shutdown_entered = threading.Event()
    shutdown_release = threading.Event()
    shutdown_done = threading.Event()

    class _CancelExecutor:
        def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
            cancel_calls.append((wait, cancel_futures))
            shutdown_entered.set()
            shutdown_release.wait(timeout=5.0)
            shutdown_done.set()

    extractor2 = TlsExtractor(transport=_StubTransport(lambda *_a, **_k: None))  # type: ignore[arg-type]
    extractor2._executor = _CancelExecutor()  # type: ignore[assignment]
    close_task = asyncio.create_task(extractor2.aclose())
    while not shutdown_entered.is_set():
        await asyncio.sleep(0.005)
    close_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await close_task
    assert cancel_calls == [(True, True)]
    assert not shutdown_done.is_set()
    shutdown_release.set()
    assert shutdown_done.wait(timeout=2.0)
    assert extractor2._executor_shutting_down is False


def test_package_lazy_m3_exports() -> None:
    expected = [
        "ExtractedDocument",
        "PdfExtractionError",
        "TlsExtractor",
        "clean_markdown_text",
        "decode_bytes",
        "detect_structured_kind",
        "extract_html",
        "extract_pdf",
        "extract_structured",
        "extract_url",
        "extract_url_async",
        "extract_urls",
        "extract_urls_async",
        "is_pdf_response",
        "is_safe_link_url",
        "rewrite_fast_path_url",
        "strip_data_uri_images",
    ]
    script = (
        "import sys, tls_extract; "
        "lazy_mods = ("
        "'trafilatura', 'pypdf', 'tls_extract.pipeline', 'tls_extract.extractors', "
        "'tls_extract.extractors.charset', 'tls_extract.extractors.html', "
        "'tls_extract.extractors.pdf', 'tls_extract.extractors.structured'"
        "); "
        "eager = [m for m in lazy_mods if m in sys.modules]; "
        "assert not eager, f'eagerly imported: {eager}'; "
        f"missing = [n for n in {expected!r} if n not in tls_extract.__all__]; "
        "assert not missing, f'missing from __all__: {missing}'; "
        f"resolved = [getattr(tls_extract, n) for n in {expected!r}]; "
        "assert len(resolved) == 17; "
        "assert all(callable(x) or isinstance(x, type) for x in resolved); "
        "assert 'tls_extract.extractors.html' in sys.modules; "
        "assert 'tls_extract.pipeline' in sys.modules; "
        "ok = False\n"
        "try:\n"
        "    tls_extract.no_such_export\n"
        "except AttributeError:\n"
        "    ok = True\n"
        "assert ok"
    )
    repo_root = str(Path(__file__).resolve().parent.parent)
    sub_env = dict(os.environ)
    existing_pp = sub_env.get("PYTHONPATH", "")
    sub_env["PYTHONPATH"] = f"{repo_root}{os.pathsep}{existing_pp}" if existing_pp else repo_root
    proc = subprocess.run(
        [sys.executable, "-c", script],
        check=False,
        capture_output=True,
        text=True,
        env=sub_env,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout


async def test_batch_isolates_unexpected_parse_exception_and_bad_yaml(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orig_parse = pipeline_mod._parse_response_sync

    def _boom_on_article(resp: FetchResponse, effective_mode: Any, config: ExtractConfig) -> Any:
        if resp.final_url.endswith("/article"):
            raise ValueError("unexpected parser crash")
        return orig_parse(resp, effective_mode, config)

    monkeypatch.setattr(pipeline_mod, "_parse_response_sync", _boom_on_article)
    with _local_server() as (base_url, _, _, _):
        cfg = _private_config()
        async with TlsExtractor(config=cfg) as extractor:
            bad_parse, bad_yaml, ok_json = await extractor.extract_many(
                [f"{base_url}/article", f"{base_url}/bad.yaml", f"{base_url}/data.json"]
            )
    assert bad_parse.error is not None and "unexpected parser crash" in bad_parse.error
    assert bad_parse.metadata is not None and bad_parse.metadata.status_code == 200
    assert ok_json.error is None and "hermes-tls-extract" in ok_json.content
    assert bad_yaml.metadata is not None and bad_yaml.metadata.status_code == 200


async def test_extract_many_converts_unexpected_exception_and_rejects_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _fake_run_batch(items: Any, worker: Any, **_kwargs: Any) -> list[Any]:
        return [RuntimeError("boom item")][: len(items)]

    cfg = ExtractConfig()
    extractor = TlsExtractor(config=cfg, transport=_StubTransport(lambda *_a, **_k: None))  # type: ignore[arg-type]
    monkeypatch.setattr(extractor.scheduler, "run_batch", _fake_run_batch)
    res = await extractor.extract_many(["https://example.org/fail"])
    assert len(res) == 1
    assert res[0].error == "boom item"

    await extractor.aclose()
    with pytest.raises(RuntimeError, match="closed"):
        await extractor.extract_one("https://example.org/after-close")
    with pytest.raises(RuntimeError, match="closed"):
        await extractor.extract_many(["https://example.org/after-close"])
    with pytest.raises(RuntimeError, match="closed"):
        await extractor.extract_many([])


async def test_raw_mode_html_keeps_raw_html_local_and_clean_content() -> None:
    with _local_server() as (base_url, _, _, _):
        cfg = _private_config()
        async with TlsExtractor(config=cfg) as extractor:
            result = await extractor.extract_one(f"{base_url}/article", mode="raw")
    payload = result.to_hermes_dict()
    assert result.error is None
    assert result.raw_html is not None and "<html lang=" in result.raw_html.lower()
    assert "<body>" in result.raw_html.lower()
    assert "raw_html" not in payload
    assert payload["metadata"]["extractionMethod"] == "raw"
    assert "Pipeline Integration Article" in payload["content"]
    assert payload["raw_content"] == payload["content"]
    for tag in ("<html", "<body", "<p>", "<article"):
        assert tag not in payload["content"].lower()
        assert tag not in payload["raw_content"].lower()


async def test_source_url_preserved_and_fast_path_checks_raw_url() -> None:
    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html"},
            body=b"<html><body><article><h1>Notes</h1><p>Original source preserved.</p></article></body></html>",
            content_type="text/html",
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    orig_url = "https://Example.org:443/notes#intro"
    gh_port = "https://github.com:443/octocat/hello-world/blob/main/README.md"
    gh_query = "https://github.com/octocat/hello-world/blob/main/README.md?"

    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        r_orig, r_port, r_query = await extractor.extract_many([orig_url, gh_port, gh_query])

    assert r_orig.to_hermes_dict()["metadata"]["sourceURL"] == orig_url
    assert r_port.to_hermes_dict()["metadata"]["sourceURL"] == gh_port
    assert r_query.to_hermes_dict()["metadata"]["sourceURL"] == gh_query
    called_urls = [c["url"] for c in transport.calls]
    assert not any("raw.githubusercontent.com" in u for u in called_urls)
    assert "https://example.org/notes" in called_urls


async def test_structured_empty_warning_and_iso2022jp_rss_feed() -> None:
    with _local_server() as (base_url, _, _, _):
        cfg = _private_config()
        async with TlsExtractor(config=cfg) as extractor:
            bad_feed, jp_feed = await extractor.extract_many(
                [f"{base_url}/feed-bad.xml", f"{base_url}/feed-jp.xml"]
            )
    assert bad_feed.error is not None
    assert bad_feed.content == ""
    assert jp_feed.error is None
    assert "日本語ニュース" in jp_feed.content
    assert "記事タイトル" in jp_feed.content


@pytest.mark.parametrize(
    ("cancel_first", "cancel_second", "expect_abort"),
    [
        (False, False, False),
        (True, False, False),
        (False, True, False),
        (True, True, True),
    ],
)
async def test_single_flight_shared_fetch_cancellation_isolation(
    cancel_first: bool,
    cancel_second: bool,
    expect_abort: bool,
) -> None:
    entered = asyncio.Event()
    release = asyncio.Event()
    observed_cancel: list[bool] = []
    fetch_count = 0

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        nonlocal fetch_count
        fetch_count += 1
        cb = _kwargs.get("is_cancelled")
        entered.set()
        await release.wait()
        is_aborted = bool(cb is not None and cb())
        observed_cancel.append(is_aborted)
        if is_aborted:
            from tls_extract.transport import ExtractionCancelledError

            raise ExtractionCancelledError("Extraction cancelled")
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html"},
            body=b"<html><body><article><h1>Shared</h1><p>Visible</p></article></body></html>",
            content_type="text/html",
        )

    class _CancelAwareStub(_StubTransport):
        async def fetch(
            self,
            url: str,
            *,
            config: ExtractConfig,
            extra_headers: Any = (),
            conditional_headers: Any = (),
            resolver: Any = None,
            is_cancelled: Any = None,
            env: Any = None,
        ) -> FetchResponse:
            self.calls.append({"url": url})
            return await self._handler(url, is_cancelled=is_cancelled)

    transport = _CancelAwareStub(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    c1 = False
    c2 = False
    url = "https://example.org/shared-cancel"

    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        t1 = asyncio.create_task(extractor.extract_one(url, is_cancelled=lambda: c1))
        t2 = asyncio.create_task(extractor.extract_one(url, is_cancelled=lambda: c2))
        await asyncio.wait_for(entered.wait(), timeout=2.0)
        c1 = cancel_first
        c2 = cancel_second
        release.set()
        r1, r2 = await asyncio.gather(t1, t2)

    assert fetch_count == 1
    assert observed_cancel == [expect_abort]
    if cancel_first:
        assert r1.error == "Extraction cancelled"
    else:
        assert r1.error is None and "Visible" in r1.content
    if cancel_second:
        assert r2.error == "Extraction cancelled"
    else:
        assert r2.error is None and "Visible" in r2.content


async def test_github_fast_path_falls_back_on_unexpected_exception() -> None:
    github_url = "https://github.com/octocat/hello-world/blob/main/README.md"
    raw_url = "https://raw.githubusercontent.com/octocat/hello-world/main/README.md"

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        if url == raw_url:
            raise OSError("synthetic read failure")
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html"},
            body=b"<html><body><article><h1>Fallback OK</h1><p>Loaded from origin.</p></article></body></html>",
            content_type="text/html",
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        res = await extractor.extract_one(github_url)

    assert res.error is None
    assert res.url == github_url
    assert "Loaded from origin." in res.content
    assert [c["url"] for c in transport.calls] == [raw_url, github_url]


async def test_no_raw_html_leaks_into_hermes_content_or_raw_content() -> None:
    doctype_comment = b"<!doctype html><!-- template -->"
    next_span_html = (
        b'<html><body><div id="__next"></div>'
        b'<script id="__NEXT_DATA__" type="application/json">'
        b'{"props":{"pageProps":{"article":{"html":"<span>Visible article here</span>"}}}}'
        b"</script></body></html>"
    )

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        body = doctype_comment if url.endswith("/template") else next_span_html
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html"},
            body=body,
            content_type="text/html",
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        r_auto, r_span = await extractor.extract_many(
            ["https://example.org/template", "https://example.org/next-span"]
        )
        r_raw = await extractor.extract_one("https://example.org/template", mode="raw")

    for res in (r_auto, r_raw):
        payload = res.to_hermes_dict()
        assert res.error is None
        assert res.raw_html is not None and "<!-- template -->" in res.raw_html
        assert "raw_html" not in payload
        assert payload["content"] == ""
        assert payload["raw_content"] == ""

    span_payload = r_span.to_hermes_dict()
    assert r_span.error is None
    assert "Visible article here" in span_payload["content"]
    assert "<span" not in span_payload["content"].lower()
    assert "<span" not in span_payload["raw_content"].lower()


async def test_single_flight_cancelled_waiter_when_shared_fetch_raises() -> None:
    entered = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def _failing_handler(url: str, **_kwargs: Any) -> FetchResponse:
        nonlocal calls
        calls += 1
        entered.set()
        await release.wait()
        raise OSError("synthetic read failure")

    transport = _StubTransport(_failing_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    c1 = False
    c2 = False
    url = "https://example.org/shared-error"

    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        t1 = asyncio.create_task(extractor.extract_one(url, is_cancelled=lambda: c1))
        t2 = asyncio.create_task(extractor.extract_one(url, is_cancelled=lambda: c2))
        await asyncio.wait_for(entered.wait(), timeout=2.0)
        c1 = True
        release.set()
        r1, r2 = await asyncio.gather(t1, t2)

    assert calls == 1
    assert r1.error == "Extraction cancelled"
    assert r2.error is not None and "synthetic read failure" in r2.error


async def test_h6_h7_m12_end_to_end_metadata_short_text_and_surrogates() -> None:
    rich_next = (
        b'<html><body><div id="__next"></div>'
        b'<script id="__NEXT_DATA__" type="application/json">'
        b'{"props":{"pageProps":{"title":"<em>Article Title</em>","html":"<span>Visible article here</span>"}}}'
        b"</script></body></html>"
    )
    surrogate_json = json.dumps(
        {
            "props": {
                "pageProps": {
                    "title": "Bad \ud800 Title",
                    "html": "<p>Text \ud800 with valid content preserved after surrogate.</p>",
                }
            }
        },
        ensure_ascii=True,
    ).encode("utf-8")
    surrogate_next = (
        b'<html><body><div id="__next"></div>'
        b'<script id="__NEXT_DATA__" type="application/json">'
        + surrogate_json
        + b"</script></body></html>"
    )
    og_desc = "Long marketing description about our global platform and services."
    short_pages = {
        "https://example.org/closed": f'<html><head><meta property="og:description" content="{og_desc}"></head><body><p>Closed.</p></body></html>'.encode(),
        "https://example.org/jp-closed": f'<html><head><meta property="og:description" content="{og_desc}"></head><body><p>本日休業</p></body></html>'.encode(),
        "https://example.org/mixed-js": f'<html><head><meta property="og:description" content="{og_desc}"></head><body><p>Closed. Please enable JavaScript to view the map.</p></body></html>'.encode(),
        "https://example.org/rich-next": rich_next,
        "https://example.org/surrogate": surrogate_next,
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=short_pages[url],
            content_type="text/html; charset=utf-8",
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "raw"):
            res = await extractor.extract_one("https://example.org/rich-next", mode=mode)
            payload = res.to_hermes_dict()
            assert res.error is None
            assert payload["title"] == "Article Title", (mode, payload)
            assert "Visible article here" in payload["content"]
            assert "<em>" not in payload["content"].lower()
            assert "<span" not in payload["content"].lower()
            assert "<em>" not in payload["raw_content"].lower()
            assert "<span" not in payload["raw_content"].lower()
            assert payload["content"].count("Article Title") <= 1

        r_closed, r_jp, r_mixed, r_surr = await extractor.extract_many(
            [
                "https://example.org/closed",
                "https://example.org/jp-closed",
                "https://example.org/mixed-js",
                "https://example.org/surrogate",
            ]
        )

    assert r_closed.error is None and "Closed." in r_closed.content and og_desc not in r_closed.content
    assert r_jp.error is None and "本日休業" in r_jp.content and og_desc not in r_jp.content
    assert r_mixed.error is None and "Closed." in r_mixed.content and og_desc not in r_mixed.content

    encoded = json.dumps(r_surr.to_hermes_dict(), ensure_ascii=False).encode("utf-8")
    assert b"Visible" not in encoded  # sanity
    assert b"with valid content preserved after surrogate" in encoded and b"Title" in encoded


async def test_h8_h9_h10_l11_end_to_end() -> None:
    og_open_desc = "Our shop is open every day."
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/h8": (
            "text/html; charset=utf-8",
            (
                b'<html><head><meta property="og:title" content="&lt;em&gt;Article Title&lt;/em&gt;"></head>'
                b'<body><div id="__next"></div>'
                b'<script id="__NEXT_DATA__" type="application/json">'
                b'{"props":{"pageProps":{"title":"<em>Article Title</em>","html":"<span>Visible article here</span>"}}}'
                b"</script></body></html>"
            ),
        ),
        "https://example.org/h9": (
            "text/html; charset=utf-8",
            (
                b"<html><body><p>Closed.</p>"
                b'<script id="__NEXT_DATA__" type="application/json">'
                b'{"props":{"pageProps":{"title":"<em>Article   Title</em>"}}}'
                b"</script></body></html>"
            ),
        ),
        "https://example.org/h10-jp": (
            "text/html; charset=utf-8",
            (
                f'<html><head><meta property="og:description" content="{og_open_desc}"></head>'
                "<body><p>本日休業。Please enable JavaScript to view the map.</p></body></html>"
            ).encode(),
        ),
        "https://example.org/h10-dash": (
            "text/html; charset=utf-8",
            (
                f'<html><head><meta property="og:description" content="{og_open_desc}"></head>'
                "<body><p>Closed for maintenance — please enable JavaScript to view the map.</p></body></html>"
            ).encode(),
        ),
        "https://example.org/l11.yaml": (
            "application/yaml",
            b"items: !!pairs\n  - a: 1\nnote: &note |\n  word",
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "raw"):
            r_h8, r_h9, r_h10_jp, r_h10_dash = await extractor.extract_many(
                [
                    "https://example.org/h8",
                    "https://example.org/h9",
                    "https://example.org/h10-jp",
                    "https://example.org/h10-dash",
                ],
                mode=mode,
            )

            p_h8 = r_h8.to_hermes_dict()
            assert r_h8.error is None
            assert p_h8["title"] == "Article Title", (mode, p_h8)
            assert "Visible article here" in p_h8["content"]
            assert "<em>" not in p_h8["content"].lower()
            assert "<span" not in p_h8["content"].lower()
            assert "<em>" not in p_h8["raw_content"].lower()
            assert "<span" not in p_h8["raw_content"].lower()

            p_h9 = r_h9.to_hermes_dict()
            assert r_h9.error is None
            assert "Closed." in p_h9["content"], (mode, p_h9)

            p_jp = r_h10_jp.to_hermes_dict()
            assert r_h10_jp.error is None
            assert "本日休業" in p_jp["content"] and og_open_desc not in p_jp["content"], (mode, p_jp)

            p_dash = r_h10_dash.to_hermes_dict()
            assert r_h10_dash.error is None
            assert "Closed for maintenance" in p_dash["content"] and og_open_desc not in p_dash["content"], (
                mode,
                p_dash,
            )

        (r_yaml,) = await extractor.extract_many(["https://example.org/l11.yaml"])

    assert r_yaml.error is None
    assert r_yaml.content.startswith("```yaml\n") and r_yaml.content.endswith("\n```")
    unfenced = r_yaml.content.removeprefix("```yaml\n").removesuffix("```")
    assert yaml.safe_load(unfenced) == {"items": [("a", 1)], "note": "word"}


async def test_h12_h13_end_to_end_nested_titles_and_closed_vocab_js_boilerplate() -> None:
    og_desc = "Marketing overview of our global platform."
    pages: dict[str, bytes] = {
        "https://example.org/h12-nested": (
            b'<html><body><p>Closed.</p>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"title":{"text":"Article Title"}}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h12-order": (
            b'<html><body><p>Closed.</p>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"text":"Article   Title","seo":{"title":"Article Title"}}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h13-emdash": (
            f'<html><head><meta property="og:description" content="{og_desc}"></head>'
            "<body><p>Please enable JavaScript to view the map—Closed today.</p></body></html>"
        ).encode(),
        "https://example.org/h13-jp": (
            f'<html><head><meta property="og:description" content="{og_desc}"></head>'
            "<body><p>Please enable JavaScript to view the map 本日休業</p></body></html>"
        ).encode(),
        "https://example.org/h13-comma": (
            f'<html><head><meta property="og:description" content="{og_desc}"></head>'
            "<body><p>JavaScript is required for maps, shop closed Friday.</p></body></html>"
        ).encode(),
        "https://example.org/h13-pure": (
            f'<html><head><meta property="og:description" content="{og_desc}"></head>'
            "<body><p>Please enable JavaScript in your browser to continue.</p></body></html>"
        ).encode(),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=pages[url],
            content_type="text/html; charset=utf-8",
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            r_nested, r_order, r_emdash, r_jp, r_comma, r_pure = await extractor.extract_many(
                list(pages),
                mode=mode,
            )
            for res in (r_nested, r_order, r_emdash, r_jp, r_comma, r_pure):
                assert res.error is None
                hermes = res.to_hermes_dict()
                assert "error" not in hermes
                assert hermes["raw_content"] == hermes["content"]
                assert isinstance(hermes["title"], str)
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            h_nested = r_nested.to_hermes_dict()
            assert "Closed." in h_nested["content"] and "Closed." in h_nested["raw_content"], (mode, h_nested)
            h_order = r_order.to_hermes_dict()
            assert "Closed." in h_order["content"] and "Closed." in h_order["raw_content"], (mode, h_order)
            h_emdash = r_emdash.to_hermes_dict()
            assert (
                "Closed today." in h_emdash["content"]
                and "Closed today." in h_emdash["raw_content"]
                and og_desc not in h_emdash["content"]
            ), (mode, h_emdash)
            h_jp = r_jp.to_hermes_dict()
            assert (
                "本日休業" in h_jp["content"]
                and "本日休業" in h_jp["raw_content"]
                and og_desc not in h_jp["content"]
            ), (mode, h_jp)
            h_comma = r_comma.to_hermes_dict()
            assert (
                "shop closed Friday." in h_comma["content"]
                and "shop closed Friday." in h_comma["raw_content"]
                and og_desc not in h_comma["content"]
            ), (mode, h_comma)
            h_pure = r_pure.to_hermes_dict()
            assert og_desc in h_pure["content"] and og_desc in h_pure["raw_content"], (mode, h_pure)


async def test_h15_h16_h17_m18_end_to_end() -> None:
    og_open = "Our shop is open every day."
    pages: dict[str, bytes] = {
        "https://example.org/h15-order1": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"title":"Article Title","headline":"Alternate Article Title","text":"Article Title"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h15-order2": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"text":"Article Title","headline":"Alternate Article Title","title":"Article Title"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h16-nested-desc": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"description":{"text":"Our shop is open every day."}}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h17-noscript": (
            b"<html><body><main><p>Closed.</p></main>"
            b"<noscript>Please enable JavaScript to view the map.</noscript>"
            b"</body></html>"
        ),
        "https://example.org/m18-title-eq-body": (
            f'<html><head><title>Closed.</title><meta property="og:description" content="{og_open}"></head>'
            "<body><p>Closed. Please enable JavaScript to continue.</p></body></html>"
        ).encode(),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=pages[url],
            content_type="text/html; charset=utf-8",
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            r_o1, r_o2, r_desc, r_ns, r_m18 = await extractor.extract_many(list(pages), mode=mode)
            for res, expected_title, expected_content in (
                (r_o1, "", "Closed."),
                (r_o2, "", "Closed."),
                (r_desc, "", "Closed."),
                (r_ns, "", "Closed."),
                (r_m18, "Closed.", "Closed. Please enable JavaScript to continue."),
            ):
                assert res.error is None
                hermes = res.to_hermes_dict()
                assert "error" not in hermes
                assert hermes["title"] == expected_title, (mode, hermes)
                assert hermes["content"] == expected_content, (mode, hermes)
                assert hermes["raw_content"] == expected_content, (mode, hermes)
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")


async def test_h20_h21_h22_m23_m24_end_to_end() -> None:
    og_open = "Our shop is open every day."
    pages: dict[str, bytes] = {
        "https://example.org/h20-noscript-article": (
            b"<html><body><p>Closed.</p><noscript><article>Open today.</article></noscript></body></html>"
        ),
        "https://example.org/h21-tier-dedup": (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"description":"The new timetable starts on Friday.",'
            b'"articleBody":"The new timetable starts on Friday.",'
            b'"aux":"This is an unrelated paragraph from the secondary part of the site."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h22-zwsp-title": (
            rb"<html><body><p>Closed.</p>"
            rb'<script id="__NEXT_DATA__" type="application/json">'
            rb'{"props":{"pageProps":{"title":"Article\u200b Title","body":"Article\u200b Title"}}}'
            rb"</script></body></html>"
        ),
        "https://example.org/m23-short-noscript": (
            b"<html><body><noscript>Maintenance ends on Friday.</noscript></body></html>"
        ),
        "https://example.org/m24-mid-hash": (
            f'<html><head><title>Closed.</title><meta property="og:description" content="{og_open}"></head>'
            "<body><p>Please enable JavaScript to continue. # Closed.</p></body></html>"
        ).encode(),
        "https://example.org/m24-heading-rescue": (
            f'<html><head><title>My App v2.0</title><meta property="og:description" content="{og_open}"></head>'
            "<body><h1>My App v2.0</h1><p>Please enable JavaScript to continue.</p></body></html>"
        ).encode(),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=pages[url],
            content_type="text/html; charset=utf-8",
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            r_h20, r_h21, r_h22, r_m23, r_m24_keep, r_m24_rescue = await extractor.extract_many(
                list(pages),
                mode=mode,
            )
            for res, exp_title, exp_content in (
                (r_h20, "", "Closed."),
                (r_h21, "", "The new timetable starts on Friday."),
                (r_h22, "", "Closed."),
                (r_m23, "", "Maintenance ends on Friday."),
                (r_m24_keep, "Closed.", "Please enable JavaScript to continue. # Closed."),
                (r_m24_rescue, "My App v2.0", f"# My App v2.0\n\n{og_open}"),
            ):
                assert res.error is None
                hermes = res.to_hermes_dict()
                assert "error" not in hermes
                assert hermes["title"] == exp_title, (mode, hermes)
                assert hermes["content"] == exp_content, (mode, hermes)
                assert hermes["raw_content"] == exp_content, (mode, hermes)
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")


async def test_h26_h27_h28_m29_m30_m31_end_to_end() -> None:
    og_open = "Our shop is open every day."
    pages: dict[str, bytes] = {
        "https://example.org/h26-noscript-h1": (
            b"<html><body><p>Closed.</p><noscript><article><h1>Open today.</h1></article></noscript></body></html>"
        ),
        "https://example.org/h26-noscript-jsonld": (
            b"<html><body><p>Closed.</p>"
            b'<noscript><script type="application/ld+json">'
            b'{"@type":"Article","articleBody":"Our shop is open every day."}'
            b"</script></noscript></body></html>"
        ),
        "https://example.org/h27-noscript-style": (
            b'<html><head><meta property="og:description" content="Maintenance ends on Friday."></head>'
            b"<body><noscript><style>.app{display:none}</style></noscript></body></html>"
        ),
        "https://example.org/h28-heading-title": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"title":"Article Title","markdown":"# Article Title"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/m29-canvas": (
            b"<html><body><p>Closed.</p><canvas><article>Open today.</article></canvas></body></html>"
        ),
        "https://example.org/m30-wrapped-js": (
            f'<html><head><title>My App v2.0</title><meta property="og:description" content="{og_open}"></head>'
            "<body><h1>My App v2.0</h1><p>Please enable JavaScript\nto continue.</p></body></html>"
        ).encode(),
        "https://example.org/m31-hash-p": (
            f'<html><head><title>Closed.</title><meta property="og:description" content="{og_open}"></head>'
            "<body><p># Closed.</p><p>Please enable JavaScript to continue.</p></body></html>"
        ).encode(),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=pages[url],
            content_type="text/html; charset=utf-8",
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            r_h26a, r_h26b, r_h27, r_h28, r_m29, r_m30, r_m31 = await extractor.extract_many(
                list(pages),
                mode=mode,
            )
            for res, exp_title, exp_content in (
                (r_h26a, "", "Closed."),
                (r_h26b, "", "Closed."),
                (r_h27, "", "Maintenance ends on Friday."),
                (r_h28, "", "Closed."),
                (r_m29, "", "Closed."),
                (r_m30, "My App v2.0", f"# My App v2.0\n\n{og_open}"),
            ):
                assert res.error is None
                hermes = res.to_hermes_dict()
                assert "error" not in hermes
                assert hermes["title"] == exp_title, (mode, hermes)
                assert hermes["content"] == exp_content, (mode, hermes)
                assert hermes["raw_content"] == exp_content, (mode, hermes)
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            h_m31 = r_m31.to_hermes_dict()
            assert r_m31.error is None and "error" not in h_m31
            assert h_m31["title"] == "Closed.", (mode, h_m31)
            assert "# Closed." in h_m31["content"] and og_open not in h_m31["content"], (mode, h_m31)
            assert h_m31["raw_content"] == h_m31["content"], (mode, h_m31)
            json.dumps(h_m31, ensure_ascii=False).encode("utf-8")


async def test_h32_h33_h34_m35_end_to_end() -> None:
    og_open = "Our shop is open every day."
    pages: dict[str, bytes] = {
        "https://example.org/h32-template-noscript": (
            b'<html><head><meta property="og:description" content="Maintenance ends on Friday."></head>'
            b"<body><template><noscript>Outdated notice.</noscript></template></body></html>"
        ),
        "https://example.org/h33-object-jsonld": (
            b"<html><body><p>Closed.</p>"
            b'<object><script type="application/ld+json">'
            b'{"@type":"Article","articleBody":"Our shop is open every day."}'
            b"</script></object></body></html>"
        ),
        "https://example.org/h33-svg-title": (
            b"<html><body><p>Closed.</p><svg><title>Icon</title></svg></body></html>"
        ),
        "https://example.org/h33-canvas-h1": (
            b"<html><body><p>Closed.</p><canvas><h1>Open today.</h1></canvas></body></html>"
        ),
        "https://example.org/h33-object-next": (
            b"<html><body><p>Closed.</p>"
            b'<object><script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"body":"Our shop is open every day."}}}'
            b"</script></object></body></html>"
        ),
        "https://example.org/h34-title-only": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"title":"Article Title","markdown":"# Article Title #"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h34-title-and-body": (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"title":"Article Title","markdown":"# Article Title #\\n\\nReal body text for readers."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/m35-strong-js": (
            f'<html><head><title>My App v2.0</title><meta property="og:description" content="{og_open}"></head>'
            "<body><h1>My App v2.0</h1><p>Please enable <strong>JavaScript</strong>\nto continue.</p></body></html>"
        ).encode(),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=pages[url],
            content_type="text/html; charset=utf-8",
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            (
                r_h32,
                r_h33_ld,
                r_h33_svg,
                r_h33_cv,
                r_h33_nx,
                r_h34_only,
                r_h34_body,
                r_m35,
            ) = await extractor.extract_many(list(pages), mode=mode)
            for res, exp_title, exp_content in (
                (r_h32, "", "Maintenance ends on Friday."),
                (r_h33_ld, "", "Closed."),
                (r_h33_svg, "", "Closed."),
                (r_h33_cv, "", "Closed."),
                (r_h33_nx, "", "Closed."),
                (r_h34_only, "", "Closed."),
                (r_m35, "My App v2.0", f"# My App v2.0\n\n{og_open}"),
            ):
                assert res.error is None
                hermes = res.to_hermes_dict()
                assert "error" not in hermes
                assert hermes["title"] == exp_title, (mode, hermes)
                assert hermes["content"] == exp_content, (mode, hermes)
                assert hermes["raw_content"] == exp_content, (mode, hermes)
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            h_h34_body = r_h34_body.to_hermes_dict()
            assert r_h34_body.error is None and "error" not in h_h34_body
            assert h_h34_body["title"] == "Article Title", (mode, h_h34_body)
            assert "Real body text for readers." in h_h34_body["content"], (mode, h_h34_body)
            assert h_h34_body["content"].count("Article Title") == 1, (mode, h_h34_body)
            assert h_h34_body["raw_content"] == h_h34_body["content"], (mode, h_h34_body)
            json.dumps(h_h34_body, ensure_ascii=False).encode("utf-8")


async def test_h36_h37_h38_m39_m40_m41_end_to_end() -> None:
    og_open = "Our shop is open every day."
    og_maint = "Maintenance ends on Friday."
    pages: dict[str, bytes] = {
        "https://example.org/h36-next-svg": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"html":"<svg><title>Our shop is open every day.</title></svg>"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h36-jsonld-canvas": (
            b"<html><body><p>Closed.</p>"
            b'<script type="application/ld+json">'
            b'{"@type":"Article","articleBody":"<canvas>Our shop is open every day.</canvas>"}'
            b"</script></body></html>"
        ),
        "https://example.org/h37-dom-title-next": (
            b"<html><head><title>Article Title</title></head><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"markdown":"# Article Title #"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h37-jsonld-title-body": (
            b"<html><body><p>Closed.</p>"
            b'<script type="application/ld+json">'
            b'{"@type":"Article","headline":"Article Title","articleBody":"Article Title"}'
            b"</script></body></html>"
        ),
        "https://example.org/h38-next-js-stub": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"body":"Please enable JavaScript to continue."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/m39-noscript-strong-js": (
            f'<html><head><meta property="og:description" content="{og_maint}"></head>'
            "<body><noscript><p>Please enable <strong>JavaScript</strong> to continue.</p></noscript></body></html>"
        ).encode(),
        "https://example.org/m40-img-alt": (
            f'<html><head><meta property="og:description" content="{og_open}"></head>'
            '<body><p><img alt="Closed on Friday." src="/status.png"></p>'
            "<p>Please enable JavaScript to continue.</p></body></html>"
        ).encode(),
        "https://example.org/m41-zwsp-js": (
            f'<html><head><meta property="og:description" content="{og_maint}"></head>'
            "<body><p>Please enable Java&#8203;Script to continue.</p></body></html>"
        ).encode(),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=pages[url],
            content_type="text/html; charset=utf-8",
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            (
                r_h36a,
                r_h36b,
                r_h37a,
                r_h37b,
                r_h38,
                r_m39,
                r_m40,
                r_m41,
            ) = await extractor.extract_many(list(pages), mode=mode)
            for res, exp_title, exp_content in (
                (r_h36a, "", "Closed."),
                (r_h36b, "", "Closed."),
                (r_h37a, "Article Title", "Closed."),
                (r_h37b, "", "Closed."),
                (r_h38, "", "Closed."),
                (r_m39, "", og_maint),
                (r_m41, "", og_maint),
            ):
                assert res.error is None
                hermes = res.to_hermes_dict()
                assert "error" not in hermes
                assert hermes["title"] == exp_title, (mode, hermes)
                assert hermes["content"] == exp_content, (mode, hermes)
                assert hermes["raw_content"] == exp_content, (mode, hermes)
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            h_m40 = r_m40.to_hermes_dict()
            assert r_m40.error is None and "error" not in h_m40
            assert h_m40["title"] == "", (mode, h_m40)
            assert og_open not in h_m40["content"], (mode, h_m40)
            if mode != "article":
                assert "Closed on Friday." in h_m40["content"], (mode, h_m40)
            assert h_m40["raw_content"] == h_m40["content"], (mode, h_m40)
            json.dumps(h_m40, ensure_ascii=False).encode("utf-8")


async def test_h42_h43_h44_m45_m46_m47_end_to_end() -> None:
    og_open = "Our shop is open every day."
    og_maint = "Maintenance ends on Friday."
    pages: dict[str, bytes] = {
        "https://example.org/h42-jsonld-distinct": (
            b"<html><body><p>Closed.</p>"
            b'<script type="application/ld+json">'
            b'{"@type":"Article","headline":"Article Headline","name":"Old Article Name","articleBody":"Old Article Name"}'
            b"</script></body></html>"
        ),
        "https://example.org/h42-dom-vs-og": (
            b'<html><head><title>Old Page Title</title><meta property="og:title" content="OG Title"></head>'
            b"<body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"body":"Old Page Title"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h43-next-html-stub": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"title":"My App","html":"<h1>My App</h1><p>Please enable JavaScript to continue.</p>"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h43-next-md-strong": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"markdown":"Please enable **JavaScript** to continue."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h44-h1-img-alt": (
            f'<html><head><title>My App</title><meta property="og:description" content="{og_open}"></head>'
            '<body><h1>My App<img alt="Closed on Friday." src="/status.png"></h1>'
            "<p>Please enable JavaScript to continue.</p></body></html>"
        ).encode(),
        "https://example.org/m45-jsonld-desc-fallback": (
            b'<html><body><script type="application/ld+json">'
            b'{"@type":"Article","headline":"My App",'
            b'"articleBody":"Please enable JavaScript to continue.",'
            b'"description":"Maintenance ends on Friday."}'
            b"</script></body></html>"
        ),
        "https://example.org/m46-noscript-h1-js": (
            f'<html><head><title>My App</title><meta property="og:description" content="{og_open}"></head>'
            "<body><noscript><h1>My App</h1><p>Please enable <strong>JavaScript</strong> to continue.</p></noscript></body></html>"
        ).encode(),
        "https://example.org/m47-img-only": (
            f'<html><head><meta property="og:description" content="{og_open}"></head>'
            '<body><img alt="Closed on Friday." src="/status.png"></body></html>'
        ).encode(),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=pages[url],
            content_type="text/html; charset=utf-8",
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            (
                r_h42a,
                r_h42b,
                r_h43a,
                r_h43b,
                r_h44,
                r_m45,
                r_m46,
                r_m47,
            ) = await extractor.extract_many(list(pages), mode=mode)
            for res, exp_title, exp_content in (
                (r_h42a, "", "Closed."),
                (r_h42b, "OG Title", "Closed."),
                (r_h43a, "", "Closed."),
                (r_h43b, "", "Closed."),
                (r_m45, "My App", f"# My App\n\n{og_maint}"),
                (r_m46, "My App", f"# My App\n\n{og_open}"),
            ):
                assert res.error is None
                hermes = res.to_hermes_dict()
                assert "error" not in hermes
                assert hermes["title"] == exp_title, (mode, hermes)
                assert hermes["content"] == exp_content, (mode, hermes)
                assert hermes["raw_content"] == exp_content, (mode, hermes)
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            for img_res, exp_title in ((r_h44, "My App"), (r_m47, "")):
                hermes = img_res.to_hermes_dict()
                assert img_res.error is None and "error" not in hermes
                assert hermes["title"] == exp_title, (mode, hermes)
                assert og_open not in hermes["content"], (mode, hermes)
                if mode != "article":
                    assert "Closed on Friday." in hermes["content"], (mode, hermes)
                assert hermes["raw_content"] == hermes["content"], (mode, hermes)
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")


async def test_h48_h49_h50_m51_m52_m53_end_to_end() -> None:
    og_open = "Our shop is open every day."
    og_maint = "Maintenance ends on Friday."
    pages: dict[str, bytes] = {
        "https://example.org/h48-emph-stub": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"title":"My App",'
            b'"markdown":"# **My App**\\n\\n**Please enable JavaScript to continue.**"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h48-emph-keep": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"markdown":"**Please enable JavaScript to continue.** Closed on Friday."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h49-distinct-h1": (
            f'<html><head><title>My App</title><meta property="og:description" content="{og_open}"></head>'
            "<body><h1>Closed on Friday.</h1><p>Please enable JavaScript to continue.</p></body></html>"
        ).encode(),
        "https://example.org/h49-matching-h1": (
            f'<html><head><title>My App</title><meta property="og:description" content="{og_open}"></head>'
            "<body><h1>My App</h1><p>Please enable JavaScript to continue.</p></body></html>"
        ).encode(),
        "https://example.org/h50-hidden-order1": (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"description":"<div hidden>Closed on Friday.</div>",'
            b'"html":"<p>Closed on Friday.</p>"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h50-hidden-order2": (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"html":"<p>Closed on Friday.</p>",'
            b'"description":"<div hidden>Closed on Friday.</div>"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h50-h1-p-order1": (
            b'<html><head><title>My App</title></head><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{'
            b'"description":"<h1>My App</h1><p>Please enable JavaScript to continue.</p>",'
            b'"html":"<p>My App</p><p>Please enable JavaScript to continue.</p>"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h50-h1-p-order2": (
            b'<html><head><title>My App</title></head><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{'
            b'"html":"<p>My App</p><p>Please enable JavaScript to continue.</p>",'
            b'"description":"<h1>My App</h1><p>Please enable JavaScript to continue.</p>"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/m51-jsonld-md": (
            b'<html><body><script type="application/ld+json">'
            b'{"@type":"Article","headline":"My App",'
            b'"articleBody":"# My App\\n\\nPlease enable JavaScript to continue.",'
            b'"description":"Maintenance ends on Friday."}'
            b"</script></body></html>"
        ),
        "https://example.org/m52-leading-heading": (
            b'<html><head><title>Old DOM Title</title>'
            b'<meta property="og:title" content="Canonical OG Title"></head>'
            b'<body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"markdown":"# Old DOM Title\\n\\nThe ferry is closed on Friday."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/m53-hidden-frag": (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"html":"<div hidden>Old schedule, closed daily.</div><p>Open Monday.</p>"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/m53-hidden-only": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"html":"<div hidden>Closed on Friday.</div>"}}}'
            b"</script></body></html>"
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=pages[url],
            content_type="text/html; charset=utf-8",
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            (
                r_h48_stub,
                r_h48_keep,
                r_h49_diff,
                r_h49_same,
                r_h50_hid1,
                r_h50_hid2,
                r_h50_hp1,
                r_h50_hp2,
                r_m51,
                r_m52,
                r_m53_frag,
                r_m53_only,
            ) = await extractor.extract_many(list(pages), mode=mode)

            for res, exp_title, exp_content in (
                (r_h48_stub, "", "Closed."),
                (r_h49_same, "My App", f"# My App\n\n{og_open}"),
                (r_h50_hid1, "", "Closed on Friday."),
                (r_h50_hid2, "", "Closed on Friday."),
                (r_m51, "My App", f"# My App\n\n{og_maint}"),
                (r_m52, "Canonical OG Title", "# Old DOM Title\n\nThe ferry is closed on Friday."),
                (r_m53_frag, "", "Open Monday."),
                (r_m53_only, "", "Closed."),
            ):
                assert res.error is None
                hermes = res.to_hermes_dict()
                assert "error" not in hermes
                assert hermes["title"] == exp_title, (mode, hermes)
                assert hermes["content"] == exp_content, (mode, hermes)
                assert hermes["raw_content"] == exp_content, (mode, hermes)
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            h_h48_keep = r_h48_keep.to_hermes_dict()
            assert r_h48_keep.error is None and "error" not in h_h48_keep
            assert "Closed on Friday." in h_h48_keep["content"], (mode, h_h48_keep)
            assert h_h48_keep["raw_content"] == h_h48_keep["content"], (mode, h_h48_keep)

            h_h49_diff = r_h49_diff.to_hermes_dict()
            assert r_h49_diff.error is None and "error" not in h_h49_diff
            assert "Closed on Friday." in h_h49_diff["content"], (mode, h_h49_diff)
            assert og_open not in h_h49_diff["content"], (mode, h_h49_diff)
            assert h_h49_diff["raw_content"] == h_h49_diff["content"], (mode, h_h49_diff)

            h_hp1 = r_h50_hp1.to_hermes_dict()
            h_hp2 = r_h50_hp2.to_hermes_dict()
            assert r_h50_hp1.error is None and r_h50_hp2.error is None
            assert h_hp1["title"] == h_hp2["title"] == "My App", (mode, h_hp1, h_hp2)
            assert h_hp1["content"] == h_hp2["content"], (mode, h_hp1, h_hp2)
            assert h_hp1["raw_content"] == h_hp1["content"], (mode, h_hp1)
            assert h_hp2["raw_content"] == h_hp2["content"], (mode, h_hp2)
            assert "My App" in h_hp1["content"] and "Please enable JavaScript to continue." in h_hp1["content"], (
                mode,
                h_hp1,
            )


async def test_h54_to_m62_end_to_end() -> None:
    og_open = "Our shop is open every day."
    html_pages: dict[str, bytes] = {
        "https://example.org/h54-body-title": (
            f'<html><head><meta property="og:description" content="{og_open}"></head>'
            "<body><title>My App</title><h1>My App</h1><p>Please enable JavaScript to continue.</p></body></html>"
        ).encode(),
        "https://example.org/h54-hidden-dc-title": (
            f'<html><head><title>My App</title><meta property="og:title" content="My App">'
            f'<meta property="og:description" content="{og_open}"></head>'
            '<body><div hidden><meta name="dc.title" content="Closed on Friday."></div>'
            "<h1>Closed on Friday.</h1><p>Please enable JavaScript to continue.</p></body></html>"
        ).encode(),
        "https://example.org/h55-sym-emph": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"title":"**My App**","markdown":"# My App"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h56-mixed-md-html": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"title":"My App",'
            b'"html":"# My App\\n\\nPlease enable <b>JavaScript</b> to continue."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h56-dom-emph-js": (
            f'<html><head><title>My App</title><meta property="og:description" content="{og_open}"></head>'
            "<body><h1>My App</h1><p><strong>Please enable JavaScript to continue.</strong></p></body></html>"
        ).encode(),
        "https://example.org/h56-next-html-emph-js": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"title":"My App",'
            b'"html":"<h1>My App</h1><p>**Please enable JavaScript to continue.**</p>"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h57-hidden-article": (
            b'<html><body><p>Closed.</p><article hidden><p>Open today.</p></article>'
            b'<div hidden><article><p>Also hidden.</p></article></div></body></html>'
        ),
        "https://example.org/h58-hidden-og-desc": (
            b'<html><head><meta property="og:description" '
            b'content="&lt;div hidden&gt;Our shop is open every day.&lt;/div&gt;"></head>'
            b"<body><p>Please enable JavaScript to continue.</p></body></html>"
        ),
        "https://example.org/h58-hidden-og-mixed": (
            b'<html><head><meta property="og:description" '
            b'content="&lt;div hidden&gt;Old schedule, closed daily.&lt;/div&gt;&lt;p&gt;Open Monday.&lt;/p&gt;"></head>'
            b"<body></body></html>"
        ),
        "https://example.org/m59-same-tier-order1": (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"title":"My App",'
            b'"body":"# My App Please enable JavaScript to continue.",'
            b'"markdown":"# My App\\n\\nPlease enable JavaScript to continue."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/m59-same-tier-order2": (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"title":"My App",'
            b'"markdown":"# My App\\n\\nPlease enable JavaScript to continue.",'
            b'"body":"# My App Please enable JavaScript to continue."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/m59-hydr-order1": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"title":"My App",'
            b'"description":"My App Please enable JavaScript to continue.",'
            b'"markdown":"# My App\\n\\nPlease enable JavaScript to continue."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/m59-hydr-order2": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"title":"My App",'
            b'"markdown":"# My App\\n\\nPlease enable JavaScript to continue.",'
            b'"description":"My App Please enable JavaScript to continue."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/m59-jsonld-order1": (
            b"<html><body><p>Closed.</p>"
            b'<script type="application/ld+json">'
            b'{"@type":"Article","headline":"My App",'
            b'"description":"My App Please enable JavaScript to continue.",'
            b'"articleBody":"# My App\\n\\nPlease enable JavaScript to continue."}'
            b"</script></body></html>"
        ),
        "https://example.org/m59-jsonld-order2": (
            b"<html><body><p>Closed.</p>"
            b'<script type="application/ld+json">'
            b'{"@type":"Article","headline":"My App",'
            b'"articleBody":"# My App\\n\\nPlease enable JavaScript to continue.",'
            b'"description":"My App Please enable JavaScript to continue."}'
            b"</script></body></html>"
        ),
        "https://example.org/m60-repeated-title": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"title":"My App","markdown":"# My App\\n\\n# My App"}}}'
            b"</script></body></html>"
        ),
    }
    structured_pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/m61.md": (
            "text/markdown; charset=utf-8",
            b"```md\n```python\n# not the title\n```\n# Real title\n\nBody text.\n",
        ),
        "https://example.org/m62-atom.xml": (
            "application/atom+xml; charset=utf-8",
            (
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<feed xmlns="http://www.w3.org/2005/Atom">'
                b"<title>Feed Title</title>"
                b"<entry><title>Item One</title>"
                b'<link href="https://example.org/item1"/>'
                b'<content type="xhtml"><div xmlns="http://www.w3.org/1999/xhtml">'
                b"<p>First line.</p><p>Second line.</p></div></content>"
                b"</entry></feed>"
            ),
        ),
        "https://example.org/m62-xml.xml": (
            "application/xml; charset=utf-8",
            b'<doc xml:space="preserve">line1   \n\n\nline2</doc>',
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        if url in structured_pages:
            ctype, body = structured_pages[url]
        else:
            ctype, body = "text/html; charset=utf-8", html_pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    all_urls = [*html_pages, *structured_pages]
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(all_urls, mode=mode)
            by_url = {r.url: r for r in results}

            # H54: <body><title> and hidden <meta name="dc.title"> are NOT head metadata.
            h54 = by_url["https://example.org/h54-body-title"].to_hermes_dict()
            assert "error" not in h54 and og_open not in h54["content"], (mode, h54)
            assert "My App" in h54["content"] and h54["raw_content"] == h54["content"], (mode, h54)

            h54_dc = by_url["https://example.org/h54-hidden-dc-title"].to_hermes_dict()
            assert "error" not in h54_dc and og_open not in h54_dc["content"], (mode, h54_dc)
            assert "Closed on Friday." in h54_dc["content"] and h54_dc["raw_content"] == h54_dc["content"], (
                mode,
                h54_dc,
            )

            for exact_url, exp_title, exp_content in (
                ("https://example.org/h55-sym-emph", "", "Closed."),
                ("https://example.org/h56-mixed-md-html", "", "Closed."),
                ("https://example.org/h56-dom-emph-js", "My App", f"# My App\n\n{og_open}"),
                ("https://example.org/h56-next-html-emph-js", "", "Closed."),
                ("https://example.org/h57-hidden-article", "", "Closed."),
                ("https://example.org/h58-hidden-og-mixed", "", "Open Monday."),
                ("https://example.org/m59-hydr-order1", "", "Closed."),
                ("https://example.org/m59-hydr-order2", "", "Closed."),
                ("https://example.org/m59-jsonld-order1", "", "Closed."),
                ("https://example.org/m59-jsonld-order2", "", "Closed."),
                ("https://example.org/m60-repeated-title", "", "Closed."),
            ):
                res = by_url[exact_url]
                hermes = res.to_hermes_dict()
                assert res.error is None and "error" not in hermes
                assert hermes["title"] == exp_title, (mode, exact_url, hermes)
                assert hermes["content"] == exp_content, (mode, exact_url, hermes)
                assert hermes["raw_content"] == exp_content, (mode, exact_url, hermes)
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            m59_st1 = by_url["https://example.org/m59-same-tier-order1"].to_hermes_dict()
            m59_st2 = by_url["https://example.org/m59-same-tier-order2"].to_hermes_dict()
            assert "error" not in m59_st1 and "error" not in m59_st2
            assert m59_st1["content"] == m59_st2["content"], (mode, m59_st1, m59_st2)
            assert m59_st1["raw_content"] == m59_st1["content"], (mode, m59_st1)
            assert m59_st2["raw_content"] == m59_st2["content"], (mode, m59_st2)

            # H58: escaped <div hidden> in head og:description must NOT leak via trafilatura metadata.
            h58 = by_url["https://example.org/h58-hidden-og-desc"].to_hermes_dict()
            assert "error" not in h58 and og_open not in h58["content"], (mode, h58)
            assert h58["raw_content"] == h58["content"], (mode, h58)

            # M61: Markdown nested fences must NOT close early.
            m61 = by_url["https://example.org/m61.md"].to_hermes_dict()
            assert "error" not in m61 and m61["title"] == "Real title", (mode, m61)
            assert m61["raw_content"] == m61["content"], (mode, m61)

            # M62: Atom type="xhtml" preserves block separation; xml:space="preserve" preserves whitespace.
            m62_atom = by_url["https://example.org/m62-atom.xml"].to_hermes_dict()
            assert "error" not in m62_atom and "First line. Second line." in m62_atom["content"], (mode, m62_atom)
            assert m62_atom["raw_content"] == m62_atom["content"], (mode, m62_atom)

            m62_xml = by_url["https://example.org/m62-xml.xml"].to_hermes_dict()
            assert "error" not in m62_xml and "line1   \n\n\nline2" in m62_xml["content"], (mode, m62_xml)
            assert m62_xml["raw_content"] == m62_xml["content"], (mode, m62_xml)


async def test_h63_to_m69_end_to_end() -> None:
    og_open = "Our shop is open every day."
    og_maint = "Maintenance ends on Friday."
    html_pages: dict[str, bytes] = {
        "https://example.org/h63-hidden-jsonld": (
            b"<html><body><p>Closed.</p>"
            b'<article hidden><script type="application/ld+json">'
            b'{"@type":"Article","articleBody":"Our shop is open every day."}'
            b"</script></article></body></html>"
        ),
        "https://example.org/h63-hidden-next": (
            b"<html><body><p>Closed.</p>"
            b'<article hidden><script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"body":"Our shop is open every day."}}}'
            b"</script></article></body></html>"
        ),
        "https://example.org/h63-hidden-noscript": (
            f'<html><head><meta property="og:description" content="{og_maint}"></head>'
            "<body><noscript hidden>Outdated notice.</noscript></body></html>"
        ).encode(),
        "https://example.org/h63-div-hidden-noscript": (
            f'<html><head><meta property="og:description" content="{og_maint}"></head>'
            "<body><div hidden><noscript>Outdated notice.</noscript></div></body></html>"
        ).encode(),
        "https://example.org/h64-inline-html-heading": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"title":"My App",'
            b'"html":"# My <em>App</em>\\nPlease enable JavaScript to continue."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h65-literal-star": (
            f'<html><head><title>A* Search</title><meta property="og:description" content="{og_open}"></head>'
            "<body><h1>A Search</h1><p>Please enable JavaScript to continue.</p></body></html>"
        ).encode(),
        "https://example.org/m66-meta-h1-js": (
            b'<html><head><title>My App</title><meta name="description" '
            b'content="&lt;h1&gt;My App&lt;/h1&gt;&lt;p&gt;Please enable JavaScript to continue.&lt;/p&gt;"></head>'
            b"<body><p>Closed.</p></body></html>"
        ),
        "https://example.org/m66-meta-h1-js-empty": (
            b'<html><head><title>My App</title><meta name="description" '
            b'content="&lt;h1&gt;My App&lt;/h1&gt;&lt;p&gt;Please enable JavaScript to continue.&lt;/p&gt;"></head>'
            b"<body></body></html>"
        ),
        "https://example.org/m66-meta-repeated-title": (
            b'<html><head><title>My App</title><meta name="description" '
            b'content="&lt;p&gt;My App&lt;/p&gt;&lt;p&gt;My App&lt;/p&gt;"></head>'
            b"<body><p>Closed.</p></body></html>"
        ),
    }
    structured_pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/m67-comment.xml": (
            "application/atom+xml; charset=utf-8",
            (
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<feed xmlns="http://www.w3.org/2005/Atom"><title>Feed</title>'
                b"<entry><title>Item</title>"
                b'<content type="xhtml"><div xmlns="http://www.w3.org/1999/xhtml">'
                b"<p>First.</p><!-- editor draft --><p>Second.</p>"
                b"<p>Third.</p><?timestamp yesterday?><p>Fourth.</p>"
                b"<p>A<!-- c -->B</p></div></content>"
                b"</entry></feed>"
            ),
        ),
        "https://example.org/m68-table-section.xml": (
            "application/atom+xml; charset=utf-8",
            (
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<feed xmlns="http://www.w3.org/2005/Atom"><title>Feed</title>'
                b"<entry><title>Item</title>"
                b'<content type="xhtml"><div xmlns="http://www.w3.org/1999/xhtml">'
                b"<table><tr><td>First.</td><td>Second.</td></tr></table>"
                b"<section>Third.</section><section>Fourth.</section>"
                b"</div></content></entry></feed>"
            ),
        ),
        "https://example.org/m69-indent.md": (
            "text/markdown; charset=utf-8",
            b"    # comment\n\n# Real title\n",
        ),
        "https://example.org/m69-tab.md": (
            "text/markdown; charset=utf-8",
            b"Intro\n\n\t# comment\n\n# Real title\n",
        ),
        "https://example.org/m69-fence.md": (
            "text/markdown; charset=utf-8",
            b"    ```md\n# Real title\n",
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        if url in structured_pages:
            ctype, body = structured_pages[url]
        else:
            ctype, body = "text/html; charset=utf-8", html_pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    all_urls = [*html_pages, *structured_pages]
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(all_urls, mode=mode)
            by_url = {r.url: r for r in results}

            for exact_url, exp_title, exp_content in (
                ("https://example.org/h63-hidden-jsonld", "", "Closed."),
                ("https://example.org/h63-hidden-next", "", "Closed."),
                ("https://example.org/h63-hidden-noscript", "", og_maint),
                ("https://example.org/h63-div-hidden-noscript", "", og_maint),
                ("https://example.org/h64-inline-html-heading", "", "Closed."),
                ("https://example.org/m66-meta-h1-js", "My App", "Closed."),
                ("https://example.org/m66-meta-h1-js-empty", "My App", ""),
                ("https://example.org/m66-meta-repeated-title", "My App", "Closed."),
            ):
                res = by_url[exact_url]
                hermes = res.to_hermes_dict()
                assert res.error is None and "error" not in hermes
                assert hermes["title"] == exp_title, (mode, exact_url, hermes)
                assert hermes["content"] == exp_content, (mode, exact_url, hermes)
                assert hermes["raw_content"] == exp_content, (mode, exact_url, hermes)
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            h65 = by_url["https://example.org/h65-literal-star"].to_hermes_dict()
            assert "error" not in h65
            assert "A Search" in h65["content"] and og_open not in h65["content"], (mode, h65)
            assert h65["raw_content"] == h65["content"], (mode, h65)

            m67 = by_url["https://example.org/m67-comment.xml"].to_hermes_dict()
            assert "error" not in m67
            assert "editor draft" not in m67["content"] and "yesterday" not in m67["content"], (mode, m67)
            assert "First. Second." in m67["content"] and "Third. Fourth." in m67["content"], (mode, m67)
            assert "AB" in m67["content"] and m67["raw_content"] == m67["content"], (mode, m67)

            m68 = by_url["https://example.org/m68-table-section.xml"].to_hermes_dict()
            assert "error" not in m68
            assert "First. Second." in m68["content"] and "Third. Fourth." in m68["content"], (mode, m68)
            assert m68["raw_content"] == m68["content"], (mode, m68)

            m69_indent = by_url["https://example.org/m69-indent.md"].to_hermes_dict()
            assert "error" not in m69_indent and m69_indent["title"] == "Real title", (mode, m69_indent)
            assert "    # comment" in m69_indent["content"], (mode, m69_indent)
            assert m69_indent["raw_content"] == m69_indent["content"], (mode, m69_indent)

            for md_url in ("https://example.org/m69-tab.md", "https://example.org/m69-fence.md"):
                md_res = by_url[md_url].to_hermes_dict()
                assert "error" not in md_res and md_res["title"] == "Real title", (mode, md_url, md_res)
                assert md_res["raw_content"] == md_res["content"], (mode, md_url, md_res)


async def test_h70_to_m76_end_to_end() -> None:
    og_maint = "Maintenance ends on Friday."
    html_pages: dict[str, bytes] = {
        "https://example.org/h70-body-hidden-noscript": (
            f'<html><head><meta property="og:description" content="{og_maint}"></head>'
            "<body hidden><noscript>Outdated notice.</noscript></body></html>"
        ).encode(),
        "https://example.org/h70-body-hidden-jsonld": (
            f'<html><head><meta property="og:description" content="{og_maint}"></head>'
            '<body hidden><p>Outdated</p><script type="application/ld+json">'
            '{"@type":"Article","articleBody":"Our shop is open every day."}'
            "</script></body></html>"
        ).encode(),
        "https://example.org/h70-html-hidden": (
            b'<html hidden><head><meta property="og:description" content="Hidden"></head>'
            b"<body><p>Hidden</p></body></html>"
        ),
        "https://example.org/h71-nested-heading": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"title":"My App",'
            b'"markdown":"# __My _App___\\nPlease enable JavaScript to continue."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h71-nested-stub": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"markdown":"__Please enable JavaScript to _continue.___"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/m73-table-cells": (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"html":"<table><tr><td>Monday</td><td>Closed</td></tr></table>"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/m73-meta-table-title": (
            b'<html><head><title>My App</title><meta name="description" '
            b'content="&lt;table&gt;&lt;tr&gt;&lt;td&gt;My App&lt;/td&gt;&lt;td&gt;My App&lt;/td&gt;&lt;/tr&gt;&lt;/table&gt;"></head>'
            b"<body><p>Closed.</p></body></html>"
        ),
        "https://example.org/m74-dup-og-desc": (
            b'<html><head><title>My App</title>'
            b'<meta property="og:description" content="&lt;div hidden&gt;Old schedule.&lt;/div&gt;">'
            b'<meta property="og:description" content="Open Monday.">'
            b"</head><body></body></html>"
        ),
        "https://example.org/m76-head-only": (
            b'<head><title>My App</title><meta name="description" '
            b'content="&lt;p&gt;My App&lt;/p&gt;&lt;p&gt;My App&lt;/p&gt;"></head>'
        ),
    }
    structured_pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/m72-atom-comment.xml": (
            "application/atom+xml; charset=utf-8",
            (
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<feed xmlns="http://www.w3.org/2005/Atom"><title>Feed</title>'
                b"<entry><title>Item1</title>"
                b'<summary type="html">&lt;p&gt;First.&lt;/p&gt;<!-- note -->&lt;p&gt;Second.&lt;/p&gt;</summary>'
                b"</entry>"
                b"<entry><title>Item2</title>"
                b'<summary type="html">&lt;p&gt;Third.&lt;/p&gt;<?timestamp today?>&lt;p&gt;Fourth.&lt;/p&gt;</summary>'
                b"</entry></feed>"
            ),
        ),
        "https://example.org/m72-rss-cdata.xml": (
            "application/rss+xml; charset=utf-8",
            (
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<rss version="2.0"><channel><title>Feed</title>'
                b"<item><title>Item</title>"
                b"<description><![CDATA[<p>First.</p>]]><!-- note --><![CDATA[<p>Second.</p>]]></description>"
                b"</item></channel></rss>"
            ),
        ),
        "https://example.org/m75-empty-h1.md": (
            "text/markdown; charset=utf-8",
            b"#   \n# Real title\n",
        ),
        "https://example.org/m75-hash-h1.md": (
            "text/markdown; charset=utf-8",
            b"# ###\n# Real title\n",
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        if url in structured_pages:
            ctype, body = structured_pages[url]
        else:
            ctype, body = "text/html; charset=utf-8", html_pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    all_urls = [*html_pages, *structured_pages]
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(all_urls, mode=mode)
            by_url = {r.url: r for r in results}

            for exact_url, exp_title, exp_content in (
                ("https://example.org/h70-body-hidden-noscript", "", og_maint),
                ("https://example.org/h70-body-hidden-jsonld", "", og_maint),
                ("https://example.org/h70-html-hidden", "", ""),
                ("https://example.org/h71-nested-heading", "", "Closed."),
                ("https://example.org/h71-nested-stub", "", "Closed."),
                ("https://example.org/m73-table-cells", "", "Monday\n\nClosed"),
                ("https://example.org/m73-meta-table-title", "My App", "Closed."),
                ("https://example.org/m74-dup-og-desc", "My App", "# My App\n\nOpen Monday."),
                ("https://example.org/m76-head-only", "My App", ""),
            ):
                res = by_url[exact_url]
                hermes = res.to_hermes_dict()
                assert res.error is None and "error" not in hermes
                assert hermes["title"] == exp_title, (mode, exact_url, hermes)
                assert hermes["content"] == exp_content, (mode, exact_url, hermes)
                assert hermes["raw_content"] == exp_content, (mode, exact_url, hermes)
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            m72_atom = by_url["https://example.org/m72-atom-comment.xml"].to_hermes_dict()
            assert "error" not in m72_atom
            assert "<p>" not in m72_atom["content"]
            assert "First. Second." in m72_atom["content"] and "Third. Fourth." in m72_atom["content"], (
                mode,
                m72_atom,
            )
            assert m72_atom["raw_content"] == m72_atom["content"], (mode, m72_atom)

            m72_rss = by_url["https://example.org/m72-rss-cdata.xml"].to_hermes_dict()
            assert "error" not in m72_rss and "<p>" not in m72_rss["content"]
            assert "First. Second." in m72_rss["content"], (mode, m72_rss)
            assert m72_rss["raw_content"] == m72_rss["content"], (mode, m72_rss)

            for md_url in ("https://example.org/m75-empty-h1.md", "https://example.org/m75-hash-h1.md"):
                md_res = by_url[md_url].to_hermes_dict()
                assert "error" not in md_res and md_res["title"] == "Real title", (mode, md_url, md_res)
                assert md_res["raw_content"] == md_res["content"], (mode, md_url, md_res)


async def test_h77_to_m80_end_to_end() -> None:
    html_pages: dict[str, bytes] = {
        "https://example.org/h77-next-html-hidden": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"html":"<html hidden><body>Outdated schedule content.</body></html>"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h77-next-body-hidden": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"html":"<body hidden>Outdated schedule content.</body>"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h77-next-head-only": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"html":"<head><title>Only Head</title></head>"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h77-og-hidden-body-fallthrough": (
            b"<html><head><title>My App</title>"
            b'<meta property="og:description" content="&lt;body hidden&gt;Outdated&lt;/body&gt;">'
            b'<meta property="og:description" content="Open Monday.">'
            b"</head><body></body></html>"
        ),
        "https://example.org/h78-shared-close-underscore": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"markdown":"_Please enable JavaScript to _continue.__"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h78-shared-close-star": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"markdown":"*Please enable JavaScript to *continue.**"}}}'
            b"</script></body></html>"
        ),
    }
    structured_pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/m80-atom-text.xml": (
            "application/atom+xml; charset=utf-8",
            (
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<feed xmlns="http://www.w3.org/2005/Atom">'
                b"<title>Use &lt;b&gt; tags &amp;amp; entities</title>"
                b"<entry><title>Item1</title>"
                b'<summary type="text">Write &amp;copy;<!--note--> for copyright.</summary>'
                b"</entry>"
                b"<entry><title>Item2</title>"
                b'<summary type="text">Use &lt;div&gt; and &lt;span&gt; tags.</summary>'
                b"</entry></feed>"
            ),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        if url in structured_pages:
            ctype, body = structured_pages[url]
        else:
            ctype, body = "text/html; charset=utf-8", html_pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    all_urls = [*html_pages, *structured_pages]
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(all_urls, mode=mode)
            by_url = {r.url: r for r in results}

            for exact_url, exp_title, exp_content in (
                ("https://example.org/h77-next-html-hidden", "", "Closed."),
                ("https://example.org/h77-next-body-hidden", "", "Closed."),
                ("https://example.org/h77-next-head-only", "", "Closed."),
                ("https://example.org/h77-og-hidden-body-fallthrough", "My App", "# My App\n\nOpen Monday."),
                ("https://example.org/h78-shared-close-underscore", "", "Closed."),
                ("https://example.org/h78-shared-close-star", "", "Closed."),
            ):
                res = by_url[exact_url]
                hermes = res.to_hermes_dict()
                assert res.error is None and "error" not in hermes
                assert hermes["title"] == exp_title, (mode, exact_url, hermes)
                assert hermes["content"] == exp_content, (mode, exact_url, hermes)
                assert hermes["raw_content"] == exp_content, (mode, exact_url, hermes)
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            m80 = by_url["https://example.org/m80-atom-text.xml"].to_hermes_dict()
            assert "error" not in m80
            assert m80["title"] == "Use <b> tags &amp; entities", (mode, m80)
            assert "Write &copy; for copyright." in m80["content"], (mode, m80)
            assert "©" not in m80["content"], (mode, m80)
            assert "Use <div> and <span> tags." in m80["content"], (mode, m80)
            assert m80["raw_content"] == m80["content"], (mode, m80)
            json.dumps(m80, ensure_ascii=False).encode("utf-8")


async def test_h81_to_m86_end_to_end() -> None:
    html_pages: dict[str, bytes] = {
        "https://example.org/h81-noscript-body-hidden": (
            b'<html><head><meta property="og:description" content="Open Monday."></head>'
            b"<body><noscript><body hidden>Outdated</body></noscript></body></html>"
        ),
        "https://example.org/h81-noscript-html-hidden": (
            b'<html><head><meta property="og:description" content="Open Monday."></head>'
            b"<body><noscript><html hidden>Outdated</html></noscript></body></html>"
        ),
        "https://example.org/h81-noscript-head-only": (
            b'<html><head><meta property="og:description" content="Open Monday."></head>'
            b"<body><noscript><head><title>Only Head</title></head></noscript></body></html>"
        ),
        "https://example.org/h82-double-open-star": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"markdown":"**Please enable* JavaScript to continue.*"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h82-double-open-underscore": (
            b"<html><body><p>Closed.</p>"
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"markdown":"__Please enable_ JavaScript to continue._"}}}'
            b"</script></body></html>"
        ),
        "https://example.org/m85-null-charset": (
            b'<html><head><meta charset="utf8\x00"></head><body><p>Hello world.</p></body></html>'
        ),
        "https://example.org/m85-punycode-charset": (
            b'<html><head><meta charset="punycode"></head><body><p>Hello world.</p></body></html>'
        ),
    }
    structured_pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/m83-precision.json": (
            "application/json",
            b'{"n": 1e-400, "v": 0.1234567890123456789}',
        ),
        "https://example.org/m84-int.yaml": (
            "application/yaml",
            b'age: !!int ""\n',
        ),
        "https://example.org/m84-float.yaml": (
            "application/yaml",
            b'age: !!float ""\n',
        ),
        "https://example.org/m84-timestamp.yaml": (
            "application/yaml",
            b"time: !!timestamp unavailable\n",
        ),
        "https://example.org/m86-atom-base.xml": (
            "application/atom+xml; charset=utf-8",
            (
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<feed xmlns="http://www.w3.org/2005/Atom" xml:base="https://blog.example.org/posts/">'
                b"<title>Blog</title>"
                b'<entry xml:base="2026/"><title>Launch</title><link href="launch"/></entry>'
                b"</feed>"
            ),
        ),
        "https://example.org/m86-atom-unsafe-base.xml": (
            "application/atom+xml; charset=utf-8",
            (
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<feed xmlns="http://www.w3.org/2005/Atom" xml:base="javascript:alert(1)/">'
                b"<title>Blog</title>"
                b'<entry><title>Unsafe</title><link href="launch"/></entry>'
                b"</feed>"
            ),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        if url in structured_pages:
            ctype, body = structured_pages[url]
        else:
            ctype, body = "text/html", html_pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    all_urls = [*html_pages, *structured_pages]
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(all_urls, mode=mode)
            by_url = {r.url: r for r in results}

            for exact_url, exp_title, exp_content in (
                ("https://example.org/h81-noscript-body-hidden", "", "Open Monday."),
                ("https://example.org/h81-noscript-html-hidden", "", "Open Monday."),
                ("https://example.org/h81-noscript-head-only", "", "Open Monday."),
                ("https://example.org/h82-double-open-star", "", "Closed."),
                ("https://example.org/h82-double-open-underscore", "", "Closed."),
                ("https://example.org/m85-null-charset", "", "Hello world."),
                ("https://example.org/m85-punycode-charset", "", "Hello world."),
            ):
                res = by_url[exact_url]
                hermes = res.to_hermes_dict()
                assert res.error is None and "error" not in hermes
                assert hermes["title"] == exp_title, (mode, exact_url, hermes)
                assert hermes["content"] == exp_content, (mode, exact_url, hermes)
                assert hermes["raw_content"] == exp_content, (mode, exact_url, hermes)
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            m83 = by_url["https://example.org/m83-precision.json"].to_hermes_dict()
            assert "error" not in m83
            assert m83["metadata"]["extractionMethod"] == "json_raw", (mode, m83)
            assert "1e-400" in m83["content"] and "0.1234567890123456789" in m83["content"], (mode, m83)
            assert m83["raw_content"] == m83["content"], (mode, m83)

            for y_url, snippet in (
                ("https://example.org/m84-int.yaml", 'age: !!int ""'),
                ("https://example.org/m84-float.yaml", 'age: !!float ""'),
                ("https://example.org/m84-timestamp.yaml", "time: !!timestamp unavailable"),
            ):
                y_res = by_url[y_url].to_hermes_dict()
                assert "error" not in y_res and snippet in y_res["content"], (mode, y_url, y_res)
                assert y_res["raw_content"] == y_res["content"], (mode, y_url, y_res)

            m86_ok = by_url["https://example.org/m86-atom-base.xml"].to_hermes_dict()
            assert "error" not in m86_ok
            assert "https://blog.example.org/posts/2026/launch" in m86_ok["content"], (mode, m86_ok)
            assert m86_ok["raw_content"] == m86_ok["content"], (mode, m86_ok)

            m86_bad = by_url["https://example.org/m86-atom-unsafe-base.xml"].to_hermes_dict()
            assert "error" not in m86_bad
            assert "javascript:" not in m86_bad["content"].lower(), (mode, m86_bad)
            assert m86_bad["raw_content"] == m86_bad["content"], (mode, m86_bad)


async def test_h87_to_m92_end_to_end() -> None:
    html_pages: dict[str, bytes] = {
        "https://example.org/h87-noscript-gt-attr": (
            b'<html><head><meta property="og:description" content="Open Monday."></head>'
            b'<body><noscript data-label="A > B"><p>Closed today.</p></noscript></body></html>'
        ),
        "https://example.org/m90-html-charset": (
            '<meta charset="cp1251é"><p>café</p>'.encode()
        ),
    }
    structured_pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/m89-bool.yaml": (
            "application/yaml",
            b"paid: !!bool unknown\n",
        ),
        "https://example.org/m90-atom-charset.xml": (
            "application/atom+xml",
            (
                '<?xml version="1.0" encoding="cp1251é"?>'
                '<feed xmlns="http://www.w3.org/2005/Atom">'
                "<title>café</title><entry><title>café</title></entry></feed>"
            ).encode(),
        ),
        "https://example.org/m91-dup-keys.json": (
            "application/json",
            b'{"a":1e-400,"a":2}',
        ),
        "https://example.org/m92-atom-ctrl-base.xml": (
            "application/atom+xml; charset=utf-8",
            (
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<feed xmlns="http://www.w3.org/2005/Atom" xml:base="&#10;https://blog.example.org/posts/">'
                b"<title>Blog</title>"
                b'<entry><title>Launch</title><link href="launch"/></entry>'
                b"</feed>"
            ),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        if url in structured_pages:
            ctype, body = structured_pages[url]
        else:
            ctype, body = "text/html", html_pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    all_urls = [*html_pages, *structured_pages]
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(all_urls, mode=mode)
            by_url = {r.url: r for r in results}

            for exact_url, exp_title, exp_content in (
                ("https://example.org/h87-noscript-gt-attr", "", "Closed today."),
                ("https://example.org/m90-html-charset", "", "café"),
            ):
                res = by_url[exact_url]
                hermes = res.to_hermes_dict()
                assert res.error is None and "error" not in hermes
                assert hermes["title"] == exp_title, (mode, exact_url, hermes)
                assert hermes["content"] == exp_content, (mode, exact_url, hermes)
                assert hermes["raw_content"] == exp_content, (mode, exact_url, hermes)
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            m89 = by_url["https://example.org/m89-bool.yaml"].to_hermes_dict()
            assert "error" not in m89
            assert m89["metadata"]["extractionMethod"] == "yaml_passthrough", (mode, m89)
            assert "paid: !!bool unknown" in m89["content"], (mode, m89)
            assert m89["raw_content"] == m89["content"], (mode, m89)
            json.dumps(m89, ensure_ascii=False).encode("utf-8")

            m90_atom = by_url["https://example.org/m90-atom-charset.xml"].to_hermes_dict()
            assert "error" not in m90_atom
            assert m90_atom["title"] == "café", (mode, m90_atom)
            assert "café" in m90_atom["content"] and "cafГ©" not in m90_atom["content"], (mode, m90_atom)
            assert m90_atom["raw_content"] == m90_atom["content"], (mode, m90_atom)
            json.dumps(m90_atom, ensure_ascii=False).encode("utf-8")

            m91 = by_url["https://example.org/m91-dup-keys.json"].to_hermes_dict()
            assert "error" not in m91
            assert m91["metadata"]["extractionMethod"] == "json_raw", (mode, m91)
            assert "1e-400" in m91["content"] and '"a":2' in m91["content"], (mode, m91)
            assert m91["raw_content"] == m91["content"], (mode, m91)
            json.dumps(m91, ensure_ascii=False).encode("utf-8")

            m92 = by_url["https://example.org/m92-atom-ctrl-base.xml"].to_hermes_dict()
            assert "error" not in m92
            assert "https://blog.example.org/posts/launch" not in m92["content"], (mode, m92)
            assert m92["raw_content"] == m92["content"], (mode, m92)
            json.dumps(m92, ensure_ascii=False).encode("utf-8")


async def test_h93_to_m96_end_to_end() -> None:
    # H93: duplicate same-name header order varies dedup/cache key; distinct header order shares cache.
    with _local_server() as (base_url, counts, _recorded, _conc):
        cfg = _private_config()
        lang_url = f"{base_url}/echo-lang"
        hdrs_a = [("Accept-Language", "fr"), ("Accept-Language", "en")]
        hdrs_b = [("Accept-Language", "en"), ("Accept-Language", "fr")]
        async with TlsExtractor(config=cfg) as extractor:
            r_a = await extractor.extract_one(lang_url, extra_headers=hdrs_a)
            r_b = await extractor.extract_one(lang_url, extra_headers=hdrs_b)
            r_b_cached = await extractor.extract_one(lang_url, extra_headers=hdrs_b)

            assert r_a.error is None and r_a.content == "en"
            assert r_a.metadata is not None and r_a.metadata.from_cache is False
            assert r_b.error is None and r_b.content == "fr"
            assert r_b.metadata is not None and r_b.metadata.from_cache is False
            assert r_b_cached.error is None and r_b_cached.content == "fr"
            assert r_b_cached.metadata is not None and r_b_cached.metadata.from_cache is True

            # Distinct header order MUST share cache.
            r_ord1 = await extractor.extract_one(
                lang_url,
                extra_headers=[("X-A", "1"), ("X-B", "2")],
            )
            r_ord2 = await extractor.extract_one(
                lang_url,
                extra_headers=[("X-B", "2"), ("X-A", "1")],
            )
            assert r_ord1.metadata is not None and r_ord1.metadata.from_cache is False
            assert r_ord2.metadata is not None and r_ord2.metadata.from_cache is True
            assert counts["/echo-lang"] == 3

        # Concurrent duplicate-order requests must NOT coalesce into the same in-flight fetch.
        async with TlsExtractor(config=cfg) as extractor:
            conc_a, conc_b = await asyncio.gather(
                extractor.extract_one(lang_url, extra_headers=hdrs_a),
                extractor.extract_one(lang_url, extra_headers=hdrs_b),
            )
            assert conc_a.error is None and conc_a.content == "en"
            assert conc_b.error is None and conc_b.content == "fr"
            assert counts["/echo-lang"] == 5

    # H94, M95, M96 across all 4 extraction modes.
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/h94-dotted-tag": (
            "text/html",
            (
                b'<html><head><meta property="og:description" content="Open Monday."></head>'
                b'<body><x-foo.bar data-x="<noscript>"></x-foo.bar>'
                b"<noscript><p>Closed today.</p></noscript></body></html>"
            ),
        ),
        "https://example.org/h94-unicode-tag": (
            "text/html; charset=utf-8",
            (
                '<html><head><meta property="og:description" content="Open Monday."></head>'
                '<body><x-café data-x="<noscript>"></x-café>'
                "<noscript><p>Closed today.</p></noscript></body></html>"
            ).encode(),
        ),
        "https://example.org/h94-iframe": (
            "text/html",
            (
                b'<html><head><meta property="og:description" content="Open Monday."></head>'
                b"<body><iframe><noscript></iframe>"
                b"<noscript><p>Closed today.</p></noscript></body></html>"
            ),
        ),
        "https://example.org/m95-bang-charset": (
            "text/html",
            '<meta charset="cp1251!"><p>café</p>'.encode(),
        ),
        "https://example.org/m95-attr-meta": (
            "text/html",
            "<div data-x='<meta charset=\"cp1251\">'></div><p>café</p>".encode(),
        ),
        "https://example.org/m95-xml-stylesheet": (
            "application/atom+xml",
            (
                '<?xml-stylesheet type="text/xsl" href="sheet.xsl" encoding="cp1251"?>'
                '<feed xmlns="http://www.w3.org/2005/Atom">'
                "<title>café</title><entry><title>café</title></entry></feed>"
            ).encode(),
        ),
        "https://example.org/m95-ct-quoted": (
            'text/html; foo="a; charset=cp1251;"; charset=utf-8',
            "<p>café</p>".encode(),
        ),
        "https://example.org/m96-del-val.json": (
            "application/json",
            b'{"a":"A\x7fB","a":2}',
        ),
        "https://example.org/m96-del-key.json": (
            "application/json",
            b'{"a\x7f":3,"a":1,"a":2}',
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg_stub = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg_stub, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for exact_url, exp_title, exp_content in (
                ("https://example.org/h94-dotted-tag", "", "Closed today."),
                ("https://example.org/h94-unicode-tag", "", "Closed today."),
                ("https://example.org/h94-iframe", "", "Closed today."),
                ("https://example.org/m95-bang-charset", "", "café"),
                ("https://example.org/m95-attr-meta", "", "café"),
                ("https://example.org/m95-ct-quoted", "", "café"),
            ):
                res = by_url[exact_url]
                hermes = res.to_hermes_dict()
                assert res.error is None and "error" not in hermes
                assert hermes["title"] == exp_title, (mode, exact_url, hermes)
                assert hermes["content"] == exp_content, (mode, exact_url, hermes)
                assert hermes["raw_content"] == exp_content, (mode, exact_url, hermes)
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            m95_xml = by_url["https://example.org/m95-xml-stylesheet"].to_hermes_dict()
            assert "error" not in m95_xml and m95_xml["title"] == "café", (mode, m95_xml)
            assert "café" in m95_xml["content"] and "cafГ©" not in m95_xml["content"], (mode, m95_xml)
            assert m95_xml["raw_content"] == m95_xml["content"], (mode, m95_xml)
            json.dumps(m95_xml, ensure_ascii=False).encode("utf-8")

            for j_url, raw_src in (
                ("https://example.org/m96-del-val.json", '{"a":"A\x7fB","a":2}'),
                ("https://example.org/m96-del-key.json", '{"a\x7f":3,"a":1,"a":2}'),
            ):
                j_res = by_url[j_url].to_hermes_dict()
                assert "error" not in j_res
                assert j_res["metadata"]["extractionMethod"] == "json_raw", (mode, j_url, j_res)
                assert "\x7f" not in j_res["content"], (mode, j_url, j_res)
                assert j_res["raw_content"] == j_res["content"], (mode, j_url, j_res)
                unfenced = j_res["content"].removeprefix("```json\n").removesuffix("\n```")
                assert json.loads(unfenced, object_pairs_hook=list) == json.loads(
                    raw_src,
                    object_pairs_hook=list,
                ), (mode, j_url, unfenced)


async def test_h97_to_m100_end_to_end() -> None:
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/h97-dotted": (
            "text/html",
            (
                b'<html><head><meta property="og:description" content="Open Monday."></head>'
                b"<body><noscript><x-foo.bar hidden>Closed today.</x-foo.bar></noscript></body></html>"
            ),
        ),
        "https://example.org/h97-unicode": (
            "text/html; charset=utf-8",
            (
                '<html><head><meta property="og:description" content="Open Monday."></head>'
                "<body><noscript><x-café hidden>Closed today.</x-café></noscript></body></html>"
            ).encode(),
        ),
        "https://example.org/h98-script-close": (
            "text/html",
            '<script>const tag="</div";</script><meta charset="iso-2022-jp"><p>東京</p>'.encode("iso-2022-jp"),
        ),
        "https://example.org/m99-noembed": (
            "text/html",
            (
                b'<html><head><meta property="og:description" content="Open Monday."></head>'
                b"<body><noembed><noscript></noembed><noscript><p>Closed today.</p></noscript></body></html>"
            ),
        ),
        "https://example.org/m99-noframes": (
            "text/html",
            (
                b'<html><head><meta property="og:description" content="Open Monday."></head>'
                b"<body><noframes><noscript></noframes><noscript><p>Closed today.</p></noscript></body></html>"
            ),
        ),
        "https://example.org/m100-bogus-ver.xml": (
            "application/atom+xml",
            (
                '<?xml version="bogus" encoding="cp1251"?>'
                '<feed xmlns="http://www.w3.org/2005/Atom">'
                "<title>café</title><entry><title>café</title></entry></feed>"
            ).encode(),
        ),
        "https://example.org/m100-order.xml": (
            "application/atom+xml",
            (
                '<?xml encoding="cp1251" version="1.0"?>'
                '<feed xmlns="http://www.w3.org/2005/Atom">'
                "<title>café</title><entry><title>café</title></entry></feed>"
            ).encode(),
        ),
        "https://example.org/m100-nospace.xml": (
            "application/atom+xml",
            (
                '<?xml version="1.0"encoding="cp1251"?>'
                '<feed xmlns="http://www.w3.org/2005/Atom">'
                "<title>café</title><entry><title>café</title></entry></feed>"
            ).encode(),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for exact_url, exp_title, exp_content in (
                ("https://example.org/h97-dotted", "", "Open Monday."),
                ("https://example.org/h97-unicode", "", "Open Monday."),
                ("https://example.org/h98-script-close", "", "東京"),
                ("https://example.org/m99-noembed", "", "Closed today."),
                ("https://example.org/m99-noframes", "", "Closed today."),
            ):
                res = by_url[exact_url]
                hermes = res.to_hermes_dict()
                assert res.error is None and "error" not in hermes
                assert hermes["title"] == exp_title, (mode, exact_url, hermes)
                assert hermes["content"] == exp_content, (mode, exact_url, hermes)
                assert hermes["raw_content"] == exp_content, (mode, exact_url, hermes)
                assert "<x-foo.bar" not in hermes["content"] and "<noscript" not in hermes["content"].lower()
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            for xml_url in (
                "https://example.org/m100-bogus-ver.xml",
                "https://example.org/m100-order.xml",
                "https://example.org/m100-nospace.xml",
            ):
                m100 = by_url[xml_url].to_hermes_dict()
                assert "error" not in m100 and m100["title"] == "café", (mode, xml_url, m100)
                assert "café" in m100["content"] and "cafГ©" not in m100["content"], (mode, xml_url, m100)
                assert m100["raw_content"] == m100["content"], (mode, xml_url, m100)
                json.dumps(m100, ensure_ascii=False).encode("utf-8")


async def test_h101_to_m104_end_to_end() -> None:
    pages: dict[str, bytes] = {
        "https://example.org/h101-noscript-comment": (
            b'<html><head><meta property="og:description" content="Open Monday."></head>'
            b"<body><noscript><!-- Old schedule: closed today.</noscript></body></html>"
        ),
        "https://example.org/h101-next-comment": (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"html":"Open Monday.<!-- old schedule: closed today."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h102-uri-autolink": (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"markdown":"Register at <https://example.org/register> today."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h102-email-autolink": (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"markdown":"Write to <editor@example.org> for details."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h102-code-span": (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"markdown":"Use `Vec<String>` in Rust."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/h102-mixed-md-html": (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"markdown":"Use `Vec<String>` at <https://example.org/register> '
            b'<x-foo.bar hidden>Secret</x-foo.bar> today."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/m104-script-close-attr": (
            '<script>const tag="</div";'
            """</script data-x='> <meta charset="cp1251">'>"""
            '<meta charset="utf-8"><p>café</p>'
        ).encode(),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html"},
            body=pages[url],
            content_type="text/html",
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for exact_url, exp_title, exp_content in (
                ("https://example.org/h101-noscript-comment", "", "Open Monday."),
                ("https://example.org/h101-next-comment", "", "Open Monday."),
                ("https://example.org/h102-uri-autolink", "", "Register at <https://example.org/register> today."),
                ("https://example.org/h102-email-autolink", "", "Write to <editor@example.org> for details."),
                ("https://example.org/h102-code-span", "", "Use `Vec<String>` in Rust."),
                ("https://example.org/m104-script-close-attr", "", "café"),
            ):
                res = by_url[exact_url]
                hermes = res.to_hermes_dict()
                assert res.error is None and "error" not in hermes
                assert hermes["title"] == exp_title, (mode, exact_url, hermes)
                assert hermes["content"] == exp_content, (mode, exact_url, hermes)
                assert hermes["raw_content"] == exp_content, (mode, exact_url, hermes)
                assert "<!--" not in hermes["content"] and "cafГ©" not in hermes["content"]
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            mixed = by_url["https://example.org/h102-mixed-md-html"].to_hermes_dict()
            assert "error" not in mixed
            assert "`Vec<String>`" in mixed["content"], (mode, mixed)
            assert "<https://example.org/register>" in mixed["content"], (mode, mixed)
            assert "Secret" not in mixed["content"] and "<x-foo.bar" not in mixed["content"], (mode, mixed)
            assert mixed["raw_content"] == mixed["content"], (mode, mixed)
            json.dumps(mixed, ensure_ascii=False).encode("utf-8")


async def test_round22_end_to_end() -> None:
    pages: dict[str, bytes] = {
        "https://example.org/r22-1-noscript-comment-main": (
            b'<html><head><meta property="og:description" content="Open Monday."></head>'
            b"<body><noscript><!-- Old schedule.</noscript>"
            b"<main><p>Open Tuesday instead.</p></main></body></html>"
        ),
        "https://example.org/r22-2-cross-para-backtick": (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"markdown":"A single ` here.\\n\\n'
            b'<x-foo.bar hidden>Old schedule</x-foo.bar>\\n\\nAnother ` here."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/r22-3-mixed-fenced-code": (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            + json.dumps(
                {
                    "props": {
                        "pageProps": {
                            "markdown": (
                                '```python\nif ready:\n    print("<item>")\n```\n\n'
                                "<x-foo.bar hidden>Old schedule</x-foo.bar>"
                            )
                        }
                    }
                }
            ).encode("utf-8")
            + b"</script></body></html>"
        ),
        "https://example.org/r22-4-stray-lt-autolink": (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"markdown":"Note: a<b and <https://example.org/register> today."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/r22-4-stray-lt-code": (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            b'{"props":{"pageProps":{"markdown":"For a<b see `Vec<String>` in Rust."}}}'
            b"</script></body></html>"
        ),
        "https://example.org/r22-5-faq": (
            b'<html><body><script type="application/ld+json">'
            b'{"@type":"FAQPage","mainEntity":[{"@type":"Question","name":"How?",'
            b'"acceptedAnswer":{"@type":"Answer","text":"Register at <https://example.org/register> using `Vec<String>`."}}]}'
            b"</script></body></html>"
        ),
        "https://example.org/r22-5-product": (
            b'<html><body><script type="application/ld+json">'
            b'{"@type":"Product","name":"Crate","description":"Docs at <https://example.org/register> for `Vec<String>`."}'
            b"</script></body></html>"
        ),
        "https://example.org/r22-6-div-close-attr": (
            """<div></div data-x='> <meta charset="cp1251">'><meta charset="utf-8"><p>café</p>""".encode()
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html"},
            body=pages[url],
            content_type="text/html",
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for exact_url, exp_title, exp_content in (
                ("https://example.org/r22-1-noscript-comment-main", "", "Open Tuesday instead."),
                (
                    "https://example.org/r22-4-stray-lt-autolink",
                    "",
                    "Note: a<b and <https://example.org/register> today.",
                ),
                ("https://example.org/r22-4-stray-lt-code", "", "For a<b see `Vec<String>` in Rust."),
                ("https://example.org/r22-6-div-close-attr", "", "café"),
            ):
                res = by_url[exact_url]
                hermes = res.to_hermes_dict()
                assert res.error is None and "error" not in hermes
                assert hermes["title"] == exp_title, (mode, exact_url, hermes)
                assert hermes["content"] == exp_content, (mode, exact_url, hermes)
                assert hermes["raw_content"] == exp_content, (mode, exact_url, hermes)
                assert "&lt;" not in hermes["content"] and "cafГ©" not in hermes["content"]
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            if mode == "raw":
                raw_html = by_url["https://example.org/r22-1-noscript-comment-main"].raw_html or ""
                assert "<noscript><!-- Old schedule.</noscript>" in raw_html

            r2 = by_url["https://example.org/r22-2-cross-para-backtick"].to_hermes_dict()
            assert "error" not in r2
            assert "Old schedule" not in r2["content"] and "<x-foo.bar" not in r2["content"], (mode, r2)
            assert "A single ` here." in r2["content"] and "Another ` here." in r2["content"], (mode, r2)
            assert r2["raw_content"] == r2["content"], (mode, r2)
            json.dumps(r2, ensure_ascii=False).encode("utf-8")

            r3 = by_url["https://example.org/r22-3-mixed-fenced-code"].to_hermes_dict()
            assert "error" not in r3
            assert 'if ready:\n    print("<item>")' in r3["content"], (mode, r3)
            assert "Old schedule" not in r3["content"], (mode, r3)
            assert r3["raw_content"] == r3["content"], (mode, r3)
            json.dumps(r3, ensure_ascii=False).encode("utf-8")

            for r5_url in ("https://example.org/r22-5-faq", "https://example.org/r22-5-product"):
                r5 = by_url[r5_url].to_hermes_dict()
                assert "error" not in r5
                assert "<https://example.org/register>" in r5["content"], (mode, r5_url, r5)
                assert "`Vec<String>`" in r5["content"], (mode, r5_url, r5)
                assert r5["raw_content"] == r5["content"], (mode, r5_url, r5)
                json.dumps(r5, ensure_ascii=False).encode("utf-8")


async def test_round23_end_to_end() -> None:
    def _next_page(field_name: str, value: str) -> bytes:
        payload = json.dumps({"props": {"pageProps": {field_name: value}}}).encode("utf-8")
        return (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            + payload
            + b"</script></body></html>"
        )

    pages: dict[str, bytes] = {
        "https://example.org/r23-h1": _next_page(
            "markdown",
            "Intro.\n\n# Title `\n<x-foo.bar hidden>Old</x-foo.bar>\nAnother `",
        ),
        "https://example.org/r23-h2": _next_page(
            "markdown",
            'Open Tuesday. <span hidden title="`abc`">Old schedule</span> Today.',
        ),
        "https://example.org/r23-h3-code": _next_page(
            "markdown",
            "For a<b see <span hidden>Old</span> `Vec<String>` today.",
        ),
        "https://example.org/r23-h3-autolink": _next_page(
            "markdown",
            "For a<b see <span hidden>Old</span> <https://example.org/register> today.",
        ),
        "https://example.org/r23-h4": _next_page(
            "html",
            "<noscript><!-- Old schedule.</noscript><main><p>Open Tuesday instead.</p></main>",
        ),
        "https://example.org/r23-m1": _next_page(
            "markdown",
            'Intro.\n\n```python\ns = """a\n\n\nb"""\n```\n\n<span hidden>Old</span>',
        ),
        "https://example.org/r23-m2": _next_page(
            "markdown",
            "Intro. <!-- ` --> Use `Vec<String>` today.",
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=pages[url],
            content_type="text/html; charset=utf-8",
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for exact_url, exp_title, exp_content in (
                ("https://example.org/r23-h2", "", "Open Tuesday. Today."),
                ("https://example.org/r23-h3-code", "", "For a<b see `Vec<String>` today."),
                (
                    "https://example.org/r23-h3-autolink",
                    "",
                    "For a<b see <https://example.org/register> today.",
                ),
                ("https://example.org/r23-h4", "", "Open Tuesday instead."),
                ("https://example.org/r23-m2", "", "Intro. Use `Vec<String>` today."),
            ):
                res = by_url[exact_url]
                hermes = res.to_hermes_dict()
                assert res.error is None and "error" not in hermes
                assert hermes["title"] == exp_title, (mode, exact_url, hermes)
                assert hermes["content"] == exp_content, (mode, exact_url, hermes)
                assert hermes["raw_content"] == exp_content, (mode, exact_url, hermes)
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            h1 = by_url["https://example.org/r23-h1"].to_hermes_dict()
            assert "error" not in h1
            assert "Old" not in h1["content"] and "<x-foo.bar" not in h1["content"], (mode, h1)
            assert "Old" not in h1["raw_content"] and "<x-foo.bar" not in h1["raw_content"], (mode, h1)
            assert h1["raw_content"] == h1["content"], (mode, h1)
            json.dumps(h1, ensure_ascii=False).encode("utf-8")

            m1 = by_url["https://example.org/r23-m1"].to_hermes_dict()
            assert "error" not in m1
            assert 's = """a\n\n\nb"""' in m1["content"], (mode, m1)
            assert "Old" not in m1["content"], (mode, m1)
            assert m1["raw_content"] == m1["content"], (mode, m1)
            json.dumps(m1, ensure_ascii=False).encode("utf-8")


async def test_round24_end_to_end() -> None:
    def _next_md(value: str) -> bytes:
        payload = json.dumps({"props": {"pageProps": {"markdown": value}}}).encode("utf-8")
        return (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            + payload
            + b"</script></body></html>"
        )

    md_fence_body = 'Intro.\n\n```python\ns = """a\n\n\nb"""   \n```\n\nOutro.'
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r24-h1": (
            "text/html; charset=utf-8",
            _next_md("Intro.\n\n<!--\n```\nOld schedule\n-->\n\nOpen Tuesday. <span hidden>Old</span> Today."),
        ),
        "https://example.org/r24-h2": (
            "text/html; charset=utf-8",
            _next_md('Intro. <a title="unfinished <span hidden>Old</span> Today.'),
        ),
        "https://example.org/r24-h3-list": (
            "text/html; charset=utf-8",
            _next_md("- Monday `\n- <span hidden>Old schedule</span> Open Tuesday `"),
        ),
        "https://example.org/r24-h3-setext": (
            "text/html; charset=utf-8",
            _next_md("Intro.\n\nTitle `\n=====\n<span hidden>Old</span>\nAnother `"),
        ),
        "https://example.org/r24-h3-cr": (
            "text/html; charset=utf-8",
            _next_md("Intro.\r\r# Title `\r<x-foo.bar hidden>Old</x-foo.bar>\rAnother `"),
        ),
        "https://example.org/r24-h4": (
            "text/html; charset=utf-8",
            _next_md("Intro.\n\n<style>/* ` */</style>\nOpen Tuesday. Use `Vec<String>` today."),
        ),
        "https://example.org/r24-h5": (
            "text/html; charset=utf-8",
            _next_md("For a<b+c>d see <span hidden>Old</span> `Vec<String>` today."),
        ),
        "https://example.org/r24-m1.md": (
            "text/markdown; charset=utf-8",
            md_fence_body.encode("utf-8"),
        ),
        "https://example.org/r24-m1-plain.md": (
            "text/plain; charset=utf-8",
            md_fence_body.encode("utf-8"),
        ),
        "https://example.org/r24-m2": (
            "text/html; charset=utf-8",
            _next_md('Intro. <span hidden>Old</span> Use `s = "a  b"` today.'),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for exact_url, exp_title, exp_content in (
                ("https://example.org/r24-h1", "", "Intro.\n\nOpen Tuesday. Today."),
                ("https://example.org/r24-h2", "", 'Intro. <a title="unfinished Today.'),
                ("https://example.org/r24-h4", "", "Intro.\n\nOpen Tuesday. Use `Vec<String>` today."),
                ("https://example.org/r24-h5", "", "For a<b+c>d see `Vec<String>` today."),
                ("https://example.org/r24-m1.md", "", md_fence_body),
                ("https://example.org/r24-m1-plain.md", "", md_fence_body),
                ("https://example.org/r24-m2", "", 'Intro. Use `s = "a  b"` today.'),
            ):
                res = by_url[exact_url]
                hermes = res.to_hermes_dict()
                assert res.error is None and "error" not in hermes
                assert hermes["title"] == exp_title, (mode, exact_url, hermes)
                assert hermes["content"] == exp_content, (mode, exact_url, hermes)
                assert hermes["raw_content"] == exp_content, (mode, exact_url, hermes)
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            h3_list = by_url["https://example.org/r24-h3-list"].to_hermes_dict()
            assert "error" not in h3_list
            assert "Old schedule" not in h3_list["content"] and "Open Tuesday" in h3_list["content"], (mode, h3_list)
            assert h3_list["raw_content"] == h3_list["content"], (mode, h3_list)

            h3_setext = by_url["https://example.org/r24-h3-setext"].to_hermes_dict()
            assert "error" not in h3_setext
            assert "Old" not in h3_setext["content"] and "Another" in h3_setext["content"], (mode, h3_setext)
            assert h3_setext["raw_content"] == h3_setext["content"], (mode, h3_setext)

            h3_cr = by_url["https://example.org/r24-h3-cr"].to_hermes_dict()
            assert "error" not in h3_cr
            assert "Old" not in h3_cr["content"] and "<x-foo.bar" not in h3_cr["content"], (mode, h3_cr)
            assert "Another" in h3_cr["content"] and h3_cr["raw_content"] == h3_cr["content"], (mode, h3_cr)


async def test_round25_end_to_end() -> None:
    def _next_md(value: str) -> bytes:
        payload = json.dumps({"props": {"pageProps": {"markdown": value}}}).encode("utf-8")
        return (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            + payload
            + b"</script></body></html>"
        )

    nested_md_body = (
        '- ```python\n  # Fake\n  s = """a\n\n\n  b"""   \n  ```\n\n'
        "# Real Title\n\nBody."
    )
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r25-h1-div": (
            "text/html; charset=utf-8",
            _next_md("<div\n hidden\n>Old schedule</div>\nOpen Tuesday today."),
        ),
        "https://example.org/r25-h1-span": (
            "text/html; charset=utf-8",
            _next_md("<span\n hidden\n>Old schedule</span>\nOpen Tuesday today."),
        ),
        "https://example.org/r25-h1-style": (
            "text/html; charset=utf-8",
            _next_md('<style\n media="all"\n>/* ` */</style>\nOpen Tuesday. Use `Vec<String>` today.'),
        ),
        "https://example.org/r25-h2-bullet": (
            "text/html; charset=utf-8",
            _next_md("- ```html\n  <b>sample</b>\n  ```\n\nOpen Tuesday. <span hidden>Old schedule</span> Today."),
        ),
        "https://example.org/r25-h2-ordered": (
            "text/html; charset=utf-8",
            _next_md("1. ```html\n   <b>sample</b>\n   ```\n\nOpen Tuesday. <span hidden>Old schedule</span> Today."),
        ),
        "https://example.org/r25-h2-bq": (
            "text/html; charset=utf-8",
            _next_md("> ```html\n> <b>sample</b>\n> ```\n\nOpen Tuesday. <span hidden>Old schedule</span> Today."),
        ),
        "https://example.org/r25-h2-standalone.md": (
            "text/markdown; charset=utf-8",
            nested_md_body.encode("utf-8"),
        ),
        "https://example.org/r25-h3-style": (
            "text/html; charset=utf-8",
            _next_md(r"Intro. \<style> is a selector. Open Tuesday today."),
        ),
        "https://example.org/r25-h3-comment": (
            "text/html; charset=utf-8",
            _next_md(r"Use \<!-- for comments. Open Tuesday today."),
        ),
        "https://example.org/r25-h4-div-tick": (
            "text/html; charset=utf-8",
            _next_md("<div>\n`\n<span hidden>Old schedule</span>\n`\n</div>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r25-m4-ordered": (
            "text/html; charset=utf-8",
            _next_md("Use `sample\n2. Vec<String>` then <span hidden>Old schedule</span> Today."),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for exact_url, exp_title, exp_content in (
                ("https://example.org/r25-h1-div", "", "Open Tuesday today."),
                ("https://example.org/r25-h1-span", "", "Open Tuesday today."),
                ("https://example.org/r25-h1-style", "", "Open Tuesday. Use `Vec<String>` today."),
                ("https://example.org/r25-h2-standalone.md", "Real Title", nested_md_body),
                ("https://example.org/r25-h3-style", "", r"Intro. \<style> is a selector. Open Tuesday today."),
                ("https://example.org/r25-h3-comment", "", r"Use \<!-- for comments. Open Tuesday today."),
                ("https://example.org/r25-m4-ordered", "", "Use `sample 2. Vec<String>` then Today."),
            ):
                res = by_url[exact_url]
                hermes = res.to_hermes_dict()
                assert res.error is None and "error" not in hermes
                assert hermes["title"] == exp_title, (mode, exact_url, hermes)
                assert hermes["content"] == exp_content, (mode, exact_url, hermes)
                assert hermes["raw_content"] == exp_content, (mode, exact_url, hermes)
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            for h2_url in (
                "https://example.org/r25-h2-bullet",
                "https://example.org/r25-h2-ordered",
                "https://example.org/r25-h2-bq",
            ):
                h2 = by_url[h2_url].to_hermes_dict()
                assert "error" not in h2
                assert "<b>sample</b>" in h2["content"], (mode, h2_url, h2)
                assert "Old schedule" not in h2["content"] and "<span hidden>" not in h2["content"], (mode, h2_url, h2)
                assert "Open Tuesday. Today." in h2["content"], (mode, h2_url, h2)
                assert h2["raw_content"] == h2["content"], (mode, h2_url, h2)
                json.dumps(h2, ensure_ascii=False).encode("utf-8")

            h4 = by_url["https://example.org/r25-h4-div-tick"].to_hermes_dict()
            assert "error" not in h4
            assert "Old schedule" not in h4["content"] and "<span hidden>" not in h4["content"], (mode, h4)
            assert "Open Tuesday today." in h4["content"] and h4["raw_content"] == h4["content"], (mode, h4)
            json.dumps(h4, ensure_ascii=False).encode("utf-8")


async def test_round26_end_to_end() -> None:
    def _next_md(value: str) -> bytes:
        payload = json.dumps({"props": {"pageProps": {"markdown": value}}}).encode("utf-8")
        return (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            + payload
            + b"</script></body></html>"
        )

    standalone_cont_fence = "- Example:\n\n  ```html\n  <b>sample</b>\n\n# Real Title\n\nBody."
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r26-h1": (
            "text/html; charset=utf-8",
            _next_md('<span class=red\nhidden="hidden"\n>Old schedule</span>\nOpen Tuesday today.'),
        ),
        "https://example.org/r26-h2-list": (
            "text/html; charset=utf-8",
            _next_md("- <style>p{color:red}\n- Open Tuesday today."),
        ),
        "https://example.org/r26-h2-list-tick": (
            "text/html; charset=utf-8",
            _next_md("- <style>/* ` */\n\nOpen Tuesday today."),
        ),
        "https://example.org/r26-h2-bq-list": (
            "text/html; charset=utf-8",
            _next_md("> - <style>p{color:red}\n> - Open Tuesday today."),
        ),
        "https://example.org/r26-h3-div": (
            "text/html; charset=utf-8",
            _next_md("> <div\n> hidden>Old schedule</div>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r26-h3-span": (
            "text/html; charset=utf-8",
            _next_md("> <span\n> hidden>Old schedule</span>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r26-h4-cont-fence": (
            "text/html; charset=utf-8",
            _next_md(
                "- Example:\n\n  ```html\n  <b>sample</b>\n\n"
                "# Real Title\n\nOpen Tuesday. <span hidden>Old schedule</span> Today."
            ),
        ),
        "https://example.org/r26-h4-ord-bq": (
            "text/html; charset=utf-8",
            _next_md(
                "10. > ```html\n    > <b>sample</b>\n    > ```\n\n"
                "Open Tuesday. <span hidden>Old schedule</span> Today."
            ),
        ),
        "https://example.org/r26-h4-standalone.md": (
            "text/markdown; charset=utf-8",
            standalone_cont_fence.encode("utf-8"),
        ),
        "https://example.org/r26-h5": (
            "text/html; charset=utf-8",
            _next_md("1. ```txt\n   sample\n   ```\n2. Monday `\n3. <span hidden>Old schedule</span> Open Tuesday `"),
        ),
        "https://example.org/r26-m3": (
            "text/html; charset=utf-8",
            _next_md("> - <div>One.</div>\n> - Use `Vec<String>` today.\n\nOpen Tuesday today."),
        ),
        "https://example.org/r26-m4": (
            "text/html; charset=utf-8",
            _next_md("<style>p{color:red}</style> ` <span hidden>Old schedule</span> `\n\nOpen Tuesday today."),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            h1 = by_url["https://example.org/r26-h1"].to_hermes_dict()
            assert "error" not in h1 and h1["title"] == ""
            assert h1["content"] == "Open Tuesday today." and h1["raw_content"] == "Open Tuesday today.", (mode, h1)
            json.dumps(h1, ensure_ascii=False).encode("utf-8")

            for h2_url in (
                "https://example.org/r26-h2-list",
                "https://example.org/r26-h2-list-tick",
                "https://example.org/r26-h2-bq-list",
            ):
                h2 = by_url[h2_url].to_hermes_dict()
                assert "error" not in h2
                assert "color:red" not in h2["content"] and "Open Tuesday today." in h2["content"], (mode, h2_url, h2)
                assert h2["raw_content"] == h2["content"], (mode, h2_url, h2)
                json.dumps(h2, ensure_ascii=False).encode("utf-8")

            for h3_url in ("https://example.org/r26-h3-div", "https://example.org/r26-h3-span"):
                h3 = by_url[h3_url].to_hermes_dict()
                assert "error" not in h3
                assert "Old schedule" not in h3["content"] and "hidden>" not in h3["content"], (mode, h3_url, h3)
                assert "Open Tuesday today." in h3["content"] and h3["raw_content"] == h3["content"], (mode, h3_url, h3)
                json.dumps(h3, ensure_ascii=False).encode("utf-8")

            for h4_url in ("https://example.org/r26-h4-cont-fence", "https://example.org/r26-h4-ord-bq"):
                h4 = by_url[h4_url].to_hermes_dict()
                assert "error" not in h4
                assert "<b>sample</b>" in h4["content"] and "Open Tuesday. Today." in h4["content"], (
                    mode,
                    h4_url,
                    h4,
                )
                assert "Old schedule" not in h4["content"] and "<span hidden>" not in h4["content"], (
                    mode,
                    h4_url,
                    h4,
                )
                assert h4["raw_content"] == h4["content"], (mode, h4_url, h4)
                json.dumps(h4, ensure_ascii=False).encode("utf-8")

            h4_md = by_url["https://example.org/r26-h4-standalone.md"].to_hermes_dict()
            assert "error" not in h4_md and h4_md["title"] == "Real Title", (mode, h4_md)
            assert h4_md["content"] == standalone_cont_fence and h4_md["raw_content"] == standalone_cont_fence, (
                mode,
                h4_md,
            )

            h5 = by_url["https://example.org/r26-h5"].to_hermes_dict()
            assert "error" not in h5
            assert "Old schedule" not in h5["content"] and "<span hidden>" not in h5["content"], (mode, h5)
            assert "Open Tuesday" in h5["content"] and h5["raw_content"] == h5["content"], (mode, h5)

            m3 = by_url["https://example.org/r26-m3"].to_hermes_dict()
            assert "error" not in m3 and "`Vec<String>`" in m3["content"], (mode, m3)
            assert m3["raw_content"] == m3["content"], (mode, m3)

            m4 = by_url["https://example.org/r26-m4"].to_hermes_dict()
            assert "error" not in m4
            assert "Old schedule" not in m4["content"] and "<span hidden>" not in m4["content"], (mode, m4)
            assert "Open Tuesday today." in m4["content"] and m4["raw_content"] == m4["content"], (mode, m4)


async def test_round27_end_to_end() -> None:
    def _next_md(value: str) -> bytes:
        payload = json.dumps({"props": {"pageProps": {"markdown": value}}}).encode("utf-8")
        return (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            + payload
            + b"</script></body></html>"
        )

    h2_md = "- Intro\nMonday\n\n  ```html\n  <b>sample</b>\n\n# Real Title\n\nBody."
    m3_blank_md = "Intro\n\n2. ```md\n   # Fake title\n   ```\n\n# Real Title\n\nBody."
    m3_heading_md = "## Intro\n2. ```md\n   # Fake title\n   ```\n\n# Real Title\n\nBody."
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r27-h1-bq": (
            "text/html; charset=utf-8",
            _next_md("Monday `\n> <span hidden>Old schedule</span> Open Tuesday `"),
        ),
        "https://example.org/r27-h1-style": (
            "text/html; charset=utf-8",
            _next_md("Monday\n> <style>p{color:red}\n\nOpen Tuesday today."),
        ),
        "https://example.org/r27-h2-lazy": (
            "text/html; charset=utf-8",
            _next_md(
                "- Intro\nMonday\n\n  ```html\n  <b>sample</b>\n\n"
                "# Real Title\n\nOpen Tuesday. <span hidden>Old schedule</span> Today."
            ),
        ),
        "https://example.org/r27-h2.md": (
            "text/markdown; charset=utf-8",
            h2_md.encode("utf-8"),
        ),
        "https://example.org/r27-h3-list": (
            "text/html; charset=utf-8",
            _next_md("- <!-- sample\n- Open Tuesday today."),
        ),
        "https://example.org/r27-h3-bq": (
            "text/html; charset=utf-8",
            _next_md("> <!-- sample\n\nOpen Tuesday today."),
        ),
        "https://example.org/r27-h3-after-comment": (
            "text/html; charset=utf-8",
            _next_md("<!-- note --> ` <span hidden>Old schedule</span> `\nOpen Tuesday today."),
        ),
        "https://example.org/r27-h4-open-attr": (
            "text/html; charset=utf-8",
            _next_md('- <style type="text/css"\n- Open Tuesday today.'),
        ),
        "https://example.org/r27-h4-open-quote": (
            "text/html; charset=utf-8",
            _next_md('- <style type="text/css\n- Open Tuesday today.'),
        ),
        "https://example.org/r27-m3-blank.md": (
            "text/markdown; charset=utf-8",
            m3_blank_md.encode("utf-8"),
        ),
        "https://example.org/r27-m3-heading.md": (
            "text/markdown; charset=utf-8",
            m3_heading_md.encode("utf-8"),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            h1_bq = by_url["https://example.org/r27-h1-bq"].to_hermes_dict()
            assert "error" not in h1_bq
            assert "Old schedule" not in h1_bq["content"] and "<span hidden>" not in h1_bq["content"], (mode, h1_bq)
            assert "Open Tuesday" in h1_bq["content"] and h1_bq["raw_content"] == h1_bq["content"], (mode, h1_bq)

            h1_style = by_url["https://example.org/r27-h1-style"].to_hermes_dict()
            assert "error" not in h1_style
            assert "Monday" in h1_style["content"] and "Open Tuesday today." in h1_style["content"], (
                mode,
                h1_style,
            )
            assert "color:red" not in h1_style["content"] and h1_style["raw_content"] == h1_style["content"], (
                mode,
                h1_style,
            )

            h2_lazy = by_url["https://example.org/r27-h2-lazy"].to_hermes_dict()
            assert "error" not in h2_lazy
            assert "<b>sample</b>" in h2_lazy["content"] and "Open Tuesday. Today." in h2_lazy["content"], (
                mode,
                h2_lazy,
            )
            assert "Old schedule" not in h2_lazy["content"] and "<span hidden>" not in h2_lazy["content"], (
                mode,
                h2_lazy,
            )
            assert h2_lazy["raw_content"] == h2_lazy["content"], (mode, h2_lazy)

            for h3_url in ("https://example.org/r27-h3-list", "https://example.org/r27-h3-bq"):
                h3 = by_url[h3_url].to_hermes_dict()
                assert "error" not in h3
                assert "sample" not in h3["content"] and "Open Tuesday today." in h3["content"], (mode, h3_url, h3)
                assert h3["raw_content"] == h3["content"], (mode, h3_url, h3)

            h3_after = by_url["https://example.org/r27-h3-after-comment"].to_hermes_dict()
            assert "error" not in h3_after
            assert "Old schedule" not in h3_after["content"] and "<span hidden>" not in h3_after["content"], (
                mode,
                h3_after,
            )
            assert "Open Tuesday today." in h3_after["content"] and h3_after["raw_content"] == h3_after["content"], (
                mode,
                h3_after,
            )

            for h4_url in ("https://example.org/r27-h4-open-attr", "https://example.org/r27-h4-open-quote"):
                h4 = by_url[h4_url].to_hermes_dict()
                assert "error" not in h4
                assert "text/css" not in h4["content"] and "Open Tuesday today." in h4["content"], (
                    mode,
                    h4_url,
                    h4,
                )
                assert h4["raw_content"] == h4["content"], (mode, h4_url, h4)

            for md_url, exp_body in (
                ("https://example.org/r27-h2.md", h2_md),
                ("https://example.org/r27-m3-blank.md", m3_blank_md),
                ("https://example.org/r27-m3-heading.md", m3_heading_md),
            ):
                md_res = by_url[md_url].to_hermes_dict()
                assert "error" not in md_res and md_res["title"] == "Real Title", (mode, md_url, md_res)
                assert md_res["content"] == exp_body and md_res["raw_content"] == exp_body, (mode, md_url, md_res)
                json.dumps(md_res, ensure_ascii=False).encode("utf-8")


async def test_round28_end_to_end() -> None:
    def _next_md(value: str) -> bytes:
        payload = json.dumps({"props": {"pageProps": {"markdown": value}}}).encode("utf-8")
        return (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            + payload
            + b"</script></body></html>"
        )

    m1_comment = "<!-- note -->\n2. ```md\n   # Fake title\n   ```\n\n# Real Title\n"
    m1_style = "<style>x</style>\n2. ```md\n   # Fake title\n   ```\n\n# Real Title\n"
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r28-h1-tick": (
            "text/html; charset=utf-8",
            _next_md("1. > Monday `\n2. <span hidden>Old schedule</span> Open Tuesday `"),
        ),
        "https://example.org/r28-h1-fence": (
            "text/html; charset=utf-8",
            _next_md("1. > Monday\n2. ```html\n   <b>sample</b>\n   ```"),
        ),
        "https://example.org/r28-h2-list": (
            "text/html; charset=utf-8",
            _next_md("- Intro. <!-- note\n  end --> Use `Vec<String>` today."),
        ),
        "https://example.org/r28-h2-bq": (
            "text/html; charset=utf-8",
            _next_md("> Intro. <!-- note\n> end --> Use `Vec<String>` today."),
        ),
        "https://example.org/r28-h3-list": (
            "text/html; charset=utf-8",
            _next_md("- Monday schedule. <style>body{color:red}\n- Open Tuesday today."),
        ),
        "https://example.org/r28-h3-bq": (
            "text/html; charset=utf-8",
            _next_md("> Monday schedule. <style>body{color:red}\n\nOpen Tuesday today."),
        ),
        "https://example.org/r28-m1-comment.md": (
            "text/markdown; charset=utf-8",
            m1_comment.encode("utf-8"),
        ),
        "https://example.org/r28-m1-style.md": (
            "text/markdown; charset=utf-8",
            m1_style.encode("utf-8"),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            h1_tick = by_url["https://example.org/r28-h1-tick"].to_hermes_dict()
            assert "error" not in h1_tick
            assert "Old schedule" not in h1_tick["content"] and "<span hidden>" not in h1_tick["content"], (
                mode,
                h1_tick,
            )
            assert "Open Tuesday" in h1_tick["content"] and h1_tick["raw_content"] == h1_tick["content"], (
                mode,
                h1_tick,
            )
            json.dumps(h1_tick, ensure_ascii=False).encode("utf-8")

            h1_fence = by_url["https://example.org/r28-h1-fence"].to_hermes_dict()
            assert "error" not in h1_fence and "<b>sample</b>" in h1_fence["content"], (mode, h1_fence)
            assert h1_fence["raw_content"] == h1_fence["content"], (mode, h1_fence)
            json.dumps(h1_fence, ensure_ascii=False).encode("utf-8")

            for h2_url in ("https://example.org/r28-h2-list", "https://example.org/r28-h2-bq"):
                h2 = by_url[h2_url].to_hermes_dict()
                assert "error" not in h2
                assert "`Vec<String>`" in h2["content"] and "note" not in h2["content"], (mode, h2_url, h2)
                assert h2["raw_content"] == h2["content"], (mode, h2_url, h2)
                json.dumps(h2, ensure_ascii=False).encode("utf-8")

            for h3_url in ("https://example.org/r28-h3-list", "https://example.org/r28-h3-bq"):
                h3 = by_url[h3_url].to_hermes_dict()
                assert "error" not in h3
                assert "Open Tuesday today." in h3["content"] and "color:red" not in h3["content"], (
                    mode,
                    h3_url,
                    h3,
                )
                assert h3["raw_content"] == h3["content"], (mode, h3_url, h3)
                json.dumps(h3, ensure_ascii=False).encode("utf-8")

            for md_url, exp_src in (
                ("https://example.org/r28-m1-comment.md", m1_comment.rstrip("\n")),
                ("https://example.org/r28-m1-style.md", m1_style.rstrip("\n")),
            ):
                md_res = by_url[md_url].to_hermes_dict()
                assert "error" not in md_res and md_res["title"] == "Real Title", (mode, md_url, md_res)
                assert md_res["content"] == exp_src and md_res["raw_content"] == exp_src, (mode, md_url, md_res)
                json.dumps(md_res, ensure_ascii=False).encode("utf-8")


async def test_round29_end_to_end() -> None:
    def _next_md(value: str) -> bytes:
        payload = json.dumps({"props": {"pageProps": {"markdown": value}}}).encode("utf-8")
        return (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            + payload
            + b"</script></body></html>"
        )

    m3_spaces = "    example\n2. ```md\n   # Fake title\n   ```\n\n# Real Title\n"
    m3_tab = "\texample\n2. ```md\n   # Fake title\n   ```\n\n# Real Title\n"
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r29-h1": (
            "text/html; charset=utf-8",
            _next_md('1. Monday `<span title="\n2. <span hidden>Old schedule</span> Open Tuesday `\n3. Hello " today.'),
        ),
        "https://example.org/r29-h2-comment": (
            "text/html; charset=utf-8",
            _next_md("- <div>Monday schedule.</div> <!-- note\n- Open Tuesday today."),
        ),
        "https://example.org/r29-h2-style": (
            "text/html; charset=utf-8",
            _next_md("> <div>Monday schedule.</div> <style>body{color:red}\n\nOpen Tuesday today."),
        ),
        "https://example.org/r29-h3-cdata": (
            "text/html; charset=utf-8",
            _next_md("- <![CDATA[<b>Old schedule</b>\n- Open Tuesday today."),
        ),
        "https://example.org/r29-h3-pi": (
            "text/html; charset=utf-8",
            _next_md("- <?work a > b <style>x\n- Open Tuesday today."),
        ),
        "https://example.org/r29-m3-spaces.md": (
            "text/markdown; charset=utf-8",
            m3_spaces.encode("utf-8"),
        ),
        "https://example.org/r29-m3-tab.md": (
            "text/markdown; charset=utf-8",
            m3_tab.encode("utf-8"),
        ),
        "https://example.org/r29-m4": (
            "text/html; charset=utf-8",
            _next_md("- Monday <style>x</style\n  > Use `Vec<String>` today.\n- Open Tuesday today."),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            h1 = by_url["https://example.org/r29-h1"].to_hermes_dict()
            assert "error" not in h1
            assert "Old schedule" not in h1["content"] and "<span hidden>" not in h1["content"], (mode, h1)
            assert "Open Tuesday" in h1["content"] and h1["raw_content"] == h1["content"], (mode, h1)
            json.dumps(h1, ensure_ascii=False).encode("utf-8")

            h2_c = by_url["https://example.org/r29-h2-comment"].to_hermes_dict()
            assert "error" not in h2_c
            assert "Monday schedule." in h2_c["content"] and "Open Tuesday today." in h2_c["content"], (mode, h2_c)
            assert "note" not in h2_c["content"] and h2_c["raw_content"] == h2_c["content"], (mode, h2_c)
            json.dumps(h2_c, ensure_ascii=False).encode("utf-8")

            h2_s = by_url["https://example.org/r29-h2-style"].to_hermes_dict()
            assert "error" not in h2_s
            assert "Monday schedule." in h2_s["content"] and "Open Tuesday today." in h2_s["content"], (mode, h2_s)
            assert "color:red" not in h2_s["content"] and h2_s["raw_content"] == h2_s["content"], (mode, h2_s)
            json.dumps(h2_s, ensure_ascii=False).encode("utf-8")

            h3_cd = by_url["https://example.org/r29-h3-cdata"].to_hermes_dict()
            assert "error" not in h3_cd
            assert "Old schedule" not in h3_cd["content"] and "]]>" not in h3_cd["content"], (mode, h3_cd)
            assert "Open Tuesday today." in h3_cd["content"] and h3_cd["raw_content"] == h3_cd["content"], (mode, h3_cd)
            json.dumps(h3_cd, ensure_ascii=False).encode("utf-8")

            h3_pi = by_url["https://example.org/r29-h3-pi"].to_hermes_dict()
            assert "error" not in h3_pi
            assert "work a" not in h3_pi["content"] and "Open Tuesday today." in h3_pi["content"], (mode, h3_pi)
            assert h3_pi["raw_content"] == h3_pi["content"], (mode, h3_pi)
            json.dumps(h3_pi, ensure_ascii=False).encode("utf-8")

            for md_url, exp_src in (
                ("https://example.org/r29-m3-spaces.md", m3_spaces.rstrip("\n")),
                ("https://example.org/r29-m3-tab.md", m3_tab.rstrip("\n")),
            ):
                md_res = by_url[md_url].to_hermes_dict()
                assert "error" not in md_res and md_res["title"] == "Real Title", (mode, md_url, md_res)
                assert md_res["content"] == exp_src and md_res["raw_content"] == exp_src, (mode, md_url, md_res)
                json.dumps(md_res, ensure_ascii=False).encode("utf-8")

            m4 = by_url["https://example.org/r29-m4"].to_hermes_dict()
            assert "error" not in m4
            assert "`Vec<String>`" in m4["content"] and "Open Tuesday today." in m4["content"], (mode, m4)
            assert m4["raw_content"] == m4["content"], (mode, m4)
            json.dumps(m4, ensure_ascii=False).encode("utf-8")


async def test_round30_end_to_end() -> None:
    def _next_md(value: str) -> bytes:
        payload = json.dumps({"props": {"pageProps": {"markdown": value}}}).encode("utf-8")
        return (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            + payload
            + b"</script></body></html>"
        )

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r30-h1-nested-template": (
            "text/html; charset=utf-8",
            _next_md("- Monday schedule. <template><template>Old</template>\n- Open Tuesday today."),
        ),
        "https://example.org/r30-h1-template-comment": (
            "text/html; charset=utf-8",
            _next_md("- Monday schedule. <template><!-- Old</template>\n- Open Tuesday today."),
        ),
        "https://example.org/r30-h1-svg-style": (
            "text/html; charset=utf-8",
            _next_md("- Monday schedule. <svg><style>Old</svg>\n- Open Tuesday today."),
        ),
        "https://example.org/r30-h2-top-template": (
            "text/html; charset=utf-8",
            _next_md("<div>Monday schedule.</div>\n<template>\n\nOld schedule\n\n</template>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r30-h3-indented-style": (
            "text/html; charset=utf-8",
            _next_md("    <style>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r30-h4-inline-plaintext": (
            "text/html; charset=utf-8",
            _next_md("- Monday schedule. <plaintext>text\n- Open Tuesday today. <span hidden>Old</span>"),
        ),
        "https://example.org/r30-m3-noscript-comment": (
            "text/html; charset=utf-8",
            _next_md("- <noscript><!-- Old</noscript> Open Monday.\n- Open Tuesday today."),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for h1_url in (
                "https://example.org/r30-h1-nested-template",
                "https://example.org/r30-h1-template-comment",
                "https://example.org/r30-h1-svg-style",
            ):
                h1 = by_url[h1_url].to_hermes_dict()
                assert "error" not in h1 and h1["title"] == "", (mode, h1_url, h1)
                assert "Old" not in h1["content"], (mode, h1_url, h1)
                assert "Monday schedule." in h1["content"] and "Open Tuesday today." in h1["content"], (
                    mode,
                    h1_url,
                    h1,
                )
                assert h1["raw_content"] == h1["content"], (mode, h1_url, h1)
                json.dumps(h1, ensure_ascii=False).encode("utf-8")

            h2 = by_url["https://example.org/r30-h2-top-template"].to_hermes_dict()
            assert "error" not in h2 and h2["title"] == "", (mode, h2)
            assert "Old schedule" not in h2["content"], (mode, h2)
            assert "Monday schedule." in h2["content"] and "Open Tuesday today." in h2["content"], (mode, h2)
            assert h2["raw_content"] == h2["content"], (mode, h2)
            json.dumps(h2, ensure_ascii=False).encode("utf-8")

            h3 = by_url["https://example.org/r30-h3-indented-style"].to_hermes_dict()
            assert "error" not in h3 and h3["title"] == "", (mode, h3)
            assert "<style>" in h3["content"] and "Open Tuesday today." in h3["content"], (mode, h3)
            assert h3["raw_content"] == h3["content"], (mode, h3)
            json.dumps(h3, ensure_ascii=False).encode("utf-8")

            h4 = by_url["https://example.org/r30-h4-inline-plaintext"].to_hermes_dict()
            assert "error" not in h4 and h4["title"] == "", (mode, h4)
            assert "</div>" not in h4["content"] and "Old" not in h4["content"], (mode, h4)
            assert (
                "Monday schedule." in h4["content"]
                and "text" in h4["content"]
                and "Open Tuesday today." in h4["content"]
            ), (mode, h4)
            assert h4["raw_content"] == h4["content"], (mode, h4)
            json.dumps(h4, ensure_ascii=False).encode("utf-8")

            m3 = by_url["https://example.org/r30-m3-noscript-comment"].to_hermes_dict()
            assert "error" not in m3 and m3["title"] == "", (mode, m3)
            assert "-->" not in m3["content"] and "Old" not in m3["content"], (mode, m3)
            assert "Open Monday." in m3["content"] and "Open Tuesday today." in m3["content"], (mode, m3)
            assert m3["raw_content"] == m3["content"], (mode, m3)
            json.dumps(m3, ensure_ascii=False).encode("utf-8")


async def test_round31_end_to_end() -> None:
    def _next_md(value: str) -> bytes:
        payload = json.dumps({"props": {"pageProps": {"markdown": value}}}).encode("utf-8")
        return (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            + payload
            + b"</script></body></html>"
        )

    h1_html = '<html><body><p>Monday schedule. <embed src="map.pdf"> Open Tuesday today.</p></body></html>'
    rss_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<rss version="2.0"><channel><title>Round 31 Feed</title><link>https://example.org/</link>'
        "<item><title>Schedule</title><link>https://example.org/item</link>"
        "<description><![CDATA["
        '<p>Monday schedule. <embed src="map.pdf"> <script>bad()</script>Open Tuesday today.</p>'
        "]]></description></item></channel></rss>"
    )

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r31-h1-html": (
            "text/html; charset=utf-8",
            h1_html.encode("utf-8"),
        ),
        "https://example.org/r31-h1-spa": (
            "text/html; charset=utf-8",
            _next_md('Monday schedule. <embed src="map.pdf"> Open Tuesday today.'),
        ),
        "https://example.org/r31-h2-template-div": (
            "text/html; charset=utf-8",
            _next_md("- Monday schedule. <template><div>Old\n- Open Tuesday today."),
        ),
        "https://example.org/r31-h2-span-hidden": (
            "text/html; charset=utf-8",
            _next_md("- Monday schedule. <span hidden>Old\n- Open Tuesday today."),
        ),
        "https://example.org/r31-h2-span-aria": (
            "text/html; charset=utf-8",
            _next_md('- Monday schedule. <span aria-hidden="true">Old\n- Open Tuesday today.'),
        ),
        "https://example.org/r31-h3-plaintext-hidden": (
            "text/html; charset=utf-8",
            _next_md("- Monday schedule. <plaintext hidden>Old schedule\n- Open Tuesday today."),
        ),
        "https://example.org/r31-h3-plaintext-unfinished": (
            "text/html; charset=utf-8",
            _next_md('- <plaintext attr="foo\n- Open Tuesday today. <span hidden>Old</span>'),
        ),
        "https://example.org/r31-h4-list-indented-style": (
            "text/html; charset=utf-8",
            _next_md("-     <style>\n\n  Open Tuesday today."),
        ),
        "https://example.org/r31-h4-top-indented-style": (
            "text/html; charset=utf-8",
            _next_md("    <style>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r31-m1-rss.xml": (
            "application/rss+xml; charset=utf-8",
            rss_xml.encode("utf-8"),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            h1_html_obj = by_url["https://example.org/r31-h1-html"]
            h1_html_res = h1_html_obj.to_hermes_dict()
            assert "error" not in h1_html_res and h1_html_res["raw_content"] == h1_html_res["content"], (
                mode,
                h1_html_res,
            )
            assert (
                "Monday schedule." in h1_html_res["content"]
                and "Open Tuesday today." in h1_html_res["content"]
            ), (mode, h1_html_res)
            if mode == "raw":
                assert h1_html_obj.raw_html == h1_html, (mode, h1_html_obj.raw_html)
            json.dumps(h1_html_res, ensure_ascii=False).encode("utf-8")

            h1_spa_obj = by_url["https://example.org/r31-h1-spa"]
            h1_spa = h1_spa_obj.to_hermes_dict()
            assert "error" not in h1_spa and h1_spa["raw_content"] == h1_spa["content"], (mode, h1_spa)
            assert "Monday schedule." in h1_spa["content"] and "Open Tuesday today." in h1_spa["content"], (
                mode,
                h1_spa,
            )
            if mode == "raw":
                assert '<embed src=\\"map.pdf\\">' in (h1_spa_obj.raw_html or ""), (mode, h1_spa_obj.raw_html)
            json.dumps(h1_spa, ensure_ascii=False).encode("utf-8")

            for h2_url in (
                "https://example.org/r31-h2-template-div",
                "https://example.org/r31-h2-span-hidden",
                "https://example.org/r31-h2-span-aria",
            ):
                h2 = by_url[h2_url].to_hermes_dict()
                assert "error" not in h2 and h2["title"] == "", (mode, h2_url, h2)
                assert "Old" not in h2["content"], (mode, h2_url, h2)
                assert "Monday schedule." in h2["content"] and "Open Tuesday today." in h2["content"], (
                    mode,
                    h2_url,
                    h2,
                )
                assert h2["raw_content"] == h2["content"], (mode, h2_url, h2)
                json.dumps(h2, ensure_ascii=False).encode("utf-8")

            h3_hidden = by_url["https://example.org/r31-h3-plaintext-hidden"].to_hermes_dict()
            assert "error" not in h3_hidden and h3_hidden["title"] == "", (mode, h3_hidden)
            assert "Old schedule" not in h3_hidden["content"], (mode, h3_hidden)
            assert (
                "Monday schedule." in h3_hidden["content"]
                and "Open Tuesday today." in h3_hidden["content"]
            ), (mode, h3_hidden)
            assert h3_hidden["raw_content"] == h3_hidden["content"], (mode, h3_hidden)
            json.dumps(h3_hidden, ensure_ascii=False).encode("utf-8")

            h3_unf = by_url["https://example.org/r31-h3-plaintext-unfinished"].to_hermes_dict()
            assert "error" not in h3_unf and h3_unf["title"] == "", (mode, h3_unf)
            assert "</div>" not in h3_unf["content"] and "Old" not in h3_unf["content"], (mode, h3_unf)
            assert "Open Tuesday today." in h3_unf["content"], (mode, h3_unf)
            assert h3_unf["raw_content"] == h3_unf["content"], (mode, h3_unf)
            json.dumps(h3_unf, ensure_ascii=False).encode("utf-8")

            h4_list = by_url["https://example.org/r31-h4-list-indented-style"].to_hermes_dict()
            assert "error" not in h4_list and h4_list["title"] == "", (mode, h4_list)
            assert "<style>" in h4_list["content"] and "Open Tuesday today." in h4_list["content"], (
                mode,
                h4_list,
            )
            assert h4_list["raw_content"] == h4_list["content"], (mode, h4_list)
            json.dumps(h4_list, ensure_ascii=False).encode("utf-8")

            h4_top = by_url["https://example.org/r31-h4-top-indented-style"].to_hermes_dict()
            assert "error" not in h4_top and h4_top["title"] == "", (mode, h4_top)
            assert h4_top["content"] == "    <style>\n\nOpen Tuesday today.", (mode, h4_top)
            assert h4_top["raw_content"] == h4_top["content"], (mode, h4_top)
            json.dumps(h4_top, ensure_ascii=False).encode("utf-8")

            m1_rss = by_url["https://example.org/r31-m1-rss.xml"].to_hermes_dict()
            assert "error" not in m1_rss and m1_rss["title"] == "Round 31 Feed", (mode, m1_rss)
            assert "bad()" not in m1_rss["content"], (mode, m1_rss)
            assert "Monday schedule." in m1_rss["content"] and "Open Tuesday today." in m1_rss["content"], (
                mode,
                m1_rss,
            )
            assert m1_rss["raw_content"] == m1_rss["content"], (mode, m1_rss)
            json.dumps(m1_rss, ensure_ascii=False).encode("utf-8")


async def test_round32_end_to_end() -> None:
    def _next_md(value: str) -> bytes:
        payload = json.dumps({"props": {"pageProps": {"markdown": value}}}).encode("utf-8")
        return (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            + payload
            + b"</script></body></html>"
        )

    def _jsonld_article(value: str) -> bytes:
        payload = json.dumps({"@context": "https://schema.org", "@type": "Article", "articleBody": value}).encode(
            "utf-8"
        )
        return (
            b'<html><head><script type="application/ld+json">'
            + payload
            + b'</script></head><body><div id="root"></div></body></html>'
        )

    def _meta_desc(value: str) -> bytes:
        escaped = value.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")
        return f'<html><head><meta name="description" content="{escaped}"></head><body></body></html>'.encode()

    bom_md = "\ufeff    <style>\n\nOpen Tuesday today."
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r32-h1-list-template": (
            "text/html; charset=utf-8",
            _next_md("- <template>\n  Old info\nOpen Tuesday today."),
        ),
        "https://example.org/r32-h1-bq-template": (
            "text/html; charset=utf-8",
            _next_md("> <template>\nOpen Tuesday today."),
        ),
        "https://example.org/r32-h1-list-span": (
            "text/html; charset=utf-8",
            _next_md("- <span hidden>\nOpen Tuesday today."),
        ),
        "https://example.org/r32-h1-list-second-template": (
            "text/html; charset=utf-8",
            _next_md("- First item\n- <template>\n  Old info\nOpen Tuesday today."),
        ),
        "https://example.org/r32-h1-list-second-indented-style": (
            "text/html; charset=utf-8",
            _next_md("- First item\n-     <style>\n\n  Open Tuesday today."),
        ),
        "https://example.org/r32-h2-lower-xcafe": (
            "text/html; charset=utf-8",
            _next_md("- Monday schedule. <x-cafÉ hidden>Old\n- Open Tuesday today."),
        ),
        "https://example.org/r32-h2-upper-xcafe": (
            "text/html; charset=utf-8",
            _next_md("- <X-CafÉ hidden>Old\n- Open Tuesday today."),
        ),
        "https://example.org/r32-h3-bq-list-tab-hidden": (
            "text/html; charset=utf-8",
            _next_md("> -\t  <span hidden>Old</span> Open Tuesday today."),
        ),
        "https://example.org/r32-h3-bq-ol-tab-style": (
            "text/html; charset=utf-8",
            _next_md("> 1.\t <style>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r32-h3-bq-2sp-tab-style": (
            "text/html; charset=utf-8",
            _next_md(">  \t<style>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r32-m1-nextdata": (
            "text/html; charset=utf-8",
            _next_md(bom_md),
        ),
        "https://example.org/r32-m1-jsonld": (
            "text/html; charset=utf-8",
            _jsonld_article(bom_md),
        ),
        "https://example.org/r32-m1-meta": (
            "text/html; charset=utf-8",
            _meta_desc(bom_md),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for h1_url in (
                "https://example.org/r32-h1-list-template",
                "https://example.org/r32-h1-bq-template",
                "https://example.org/r32-h1-list-span",
                "https://example.org/r32-h1-list-second-template",
            ):
                h1 = by_url[h1_url].to_hermes_dict()
                assert "error" not in h1 and h1["raw_content"] == h1["content"], (mode, h1_url, h1)
                assert "Open Tuesday today." in h1["content"] and "Old info" not in h1["content"], (
                    mode,
                    h1_url,
                    h1,
                )
                json.dumps(h1, ensure_ascii=False).encode("utf-8")

            h1_style = by_url["https://example.org/r32-h1-list-second-indented-style"].to_hermes_dict()
            assert "error" not in h1_style and h1_style["raw_content"] == h1_style["content"], (mode, h1_style)
            assert "<style>" in h1_style["content"] and "Open Tuesday today." in h1_style["content"], (
                mode,
                h1_style,
            )
            json.dumps(h1_style, ensure_ascii=False).encode("utf-8")

            for h2_url in (
                "https://example.org/r32-h2-lower-xcafe",
                "https://example.org/r32-h2-upper-xcafe",
            ):
                h2 = by_url[h2_url].to_hermes_dict()
                assert "error" not in h2 and h2["raw_content"] == h2["content"], (mode, h2_url, h2)
                assert "Open Tuesday today." in h2["content"] and "Old" not in h2["content"], (mode, h2_url, h2)
                json.dumps(h2, ensure_ascii=False).encode("utf-8")

            h3_hidden = by_url["https://example.org/r32-h3-bq-list-tab-hidden"].to_hermes_dict()
            assert "error" not in h3_hidden and h3_hidden["raw_content"] == h3_hidden["content"], (
                mode,
                h3_hidden,
            )
            assert (
                "Open Tuesday today." in h3_hidden["content"]
                and "Old" not in h3_hidden["content"]
                and "<span" not in h3_hidden["content"]
            ), (mode, h3_hidden)
            json.dumps(h3_hidden, ensure_ascii=False).encode("utf-8")

            h3_ol = by_url["https://example.org/r32-h3-bq-ol-tab-style"].to_hermes_dict()
            assert "error" not in h3_ol and h3_ol["raw_content"] == h3_ol["content"], (mode, h3_ol)
            assert "<style>" in h3_ol["content"] and "Open Tuesday today." in h3_ol["content"], (mode, h3_ol)
            json.dumps(h3_ol, ensure_ascii=False).encode("utf-8")

            h3_2sp = by_url["https://example.org/r32-h3-bq-2sp-tab-style"].to_hermes_dict()
            assert "error" not in h3_2sp and h3_2sp["raw_content"] == h3_2sp["content"], (mode, h3_2sp)
            assert "Open Tuesday today." in h3_2sp["content"] and "<style>" not in h3_2sp["content"], (
                mode,
                h3_2sp,
            )
            json.dumps(h3_2sp, ensure_ascii=False).encode("utf-8")

            for m1_url in (
                "https://example.org/r32-m1-nextdata",
                "https://example.org/r32-m1-jsonld",
                "https://example.org/r32-m1-meta",
            ):
                m1 = by_url[m1_url].to_hermes_dict()
                assert "error" not in m1 and m1["raw_content"] == m1["content"], (mode, m1_url, m1)
                assert m1["content"] == "    <style>\n\nOpen Tuesday today.", (mode, m1_url, m1)
                json.dumps(m1, ensure_ascii=False).encode("utf-8")


async def test_round33_end_to_end() -> None:
    def _next_md(value: str) -> bytes:
        payload = json.dumps({"props": {"pageProps": {"markdown": value}}}).encode("utf-8")
        return (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            + payload
            + b"</script></body></html>"
        )

    md_src = "1.   First item\n\n    <style>\n\n# Real title"
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r33-h1-spaces": (
            "text/html; charset=utf-8",
            _next_md("1.   First item\n\n    <style>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r33-h1-tab": (
            "text/html; charset=utf-8",
            _next_md("1.   First item\n\n\t<style>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r33-h1-nested": (
            "text/html; charset=utf-8",
            _next_md("- Outer\n  1.   Inner\n\n      <style>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r33-h2-div-hidden": (
            "text/html; charset=utf-8",
            _next_md("> \t<div hidden>Old\nOpen Tuesday today."),
        ),
        "https://example.org/r33-h2-list-template": (
            "text/html; charset=utf-8",
            _next_md("> Intro\n> \t- <template>\nOpen Tuesday today."),
        ),
        "https://example.org/r33-h2-heading-template": (
            "text/html; charset=utf-8",
            _next_md("> \t# Heading\n> <template>\nOpen Tuesday today."),
        ),
        "https://example.org/r33-h1-markdown.md": (
            "text/markdown; charset=utf-8",
            md_src.encode("utf-8"),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for h1_url in (
                "https://example.org/r33-h1-spaces",
                "https://example.org/r33-h1-tab",
            ):
                h1 = by_url[h1_url].to_hermes_dict()
                assert "error" not in h1 and h1["raw_content"] == h1["content"], (mode, h1_url, h1)
                assert (
                    "First item" in h1["content"]
                    and "<style>" in h1["content"]
                    and "Open Tuesday today." in h1["content"]
                ), (mode, h1_url, h1)
                json.dumps(h1, ensure_ascii=False).encode("utf-8")

            h1_nested = by_url["https://example.org/r33-h1-nested"].to_hermes_dict()
            assert "error" not in h1_nested and h1_nested["raw_content"] == h1_nested["content"], (
                mode,
                h1_nested,
            )
            assert (
                "Outer" in h1_nested["content"]
                and "Inner" in h1_nested["content"]
                and "<style>" in h1_nested["content"]
                and "Open Tuesday today." in h1_nested["content"]
            ), (mode, h1_nested)
            json.dumps(h1_nested, ensure_ascii=False).encode("utf-8")

            h2_div = by_url["https://example.org/r33-h2-div-hidden"].to_hermes_dict()
            assert "error" not in h2_div and h2_div["raw_content"] == h2_div["content"], (mode, h2_div)
            assert "Open Tuesday today." in h2_div["content"] and "Old" not in h2_div["content"], (
                mode,
                h2_div,
            )
            json.dumps(h2_div, ensure_ascii=False).encode("utf-8")

            h2_list = by_url["https://example.org/r33-h2-list-template"].to_hermes_dict()
            assert "error" not in h2_list and h2_list["raw_content"] == h2_list["content"], (mode, h2_list)
            assert "Intro" in h2_list["content"] and "Open Tuesday today." in h2_list["content"], (
                mode,
                h2_list,
            )
            json.dumps(h2_list, ensure_ascii=False).encode("utf-8")

            h2_hd = by_url["https://example.org/r33-h2-heading-template"].to_hermes_dict()
            assert "error" not in h2_hd and h2_hd["raw_content"] == h2_hd["content"], (mode, h2_hd)
            assert (
                "# Heading" in h2_hd["content"]
                and "Open Tuesday today." in h2_hd["content"]
                and "> # Heading >" not in h2_hd["content"]
            ), (mode, h2_hd)
            json.dumps(h2_hd, ensure_ascii=False).encode("utf-8")

            md_res = by_url["https://example.org/r33-h1-markdown.md"].to_hermes_dict()
            assert "error" not in md_res and md_res["title"] == "Real title", (mode, md_res)
            assert md_res["content"] == md_src and md_res["raw_content"] == md_src, (mode, md_res)
            assert "<style>" in md_res["content"], (mode, md_res)
            json.dumps(md_res, ensure_ascii=False).encode("utf-8")


async def test_round34_end_to_end() -> None:
    def _next_md(value: str) -> bytes:
        payload = json.dumps({"props": {"pageProps": {"markdown": value}}}).encode("utf-8")
        return (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            + payload
            + b"</script></body></html>"
        )

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r34-h1-dash": (
            "text/html; charset=utf-8",
            _next_md("Intro\n\n- - -\n    <style>\n    p {color:red}\n    </style>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r34-h1-star": (
            "text/html; charset=utf-8",
            _next_md("Intro\n\n  * * *\n    <style>\n    p {color:red}\n    </style>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r34-h1-bq": (
            "text/html; charset=utf-8",
            _next_md("> \t- - -\n>     <style>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r34-h2-spaces": (
            "text/html; charset=utf-8",
            _next_md("1. Outer\n   - Inner\n    <div hidden>Old\nOpen Tuesday today."),
        ),
        "https://example.org/r34-h2-tab": (
            "text/html; charset=utf-8",
            _next_md("1. Outer\n   - Inner\n\t<div hidden>Old\nOpen Tuesday today."),
        ),
        "https://example.org/r34-m1-list": (
            "text/html; charset=utf-8",
            _next_md("- Outer\n  2. First\n\n      <style>\n\nOpen Tuesday."),
        ),
        "https://example.org/r34-m1-control": (
            "text/html; charset=utf-8",
            _next_md("1. First\n2. <span hidden>Old\n3. Open Tuesday today."),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for h1_url in (
                "https://example.org/r34-h1-dash",
                "https://example.org/r34-h1-star",
                "https://example.org/r34-h1-bq",
            ):
                h1 = by_url[h1_url].to_hermes_dict()
                assert "error" not in h1 and h1["raw_content"] == h1["content"], (mode, h1_url, h1)
                assert "<style>" in h1["content"] and "Open Tuesday today." in h1["content"], (
                    mode,
                    h1_url,
                    h1,
                )
                json.dumps(h1, ensure_ascii=False).encode("utf-8")

            for h2_url in (
                "https://example.org/r34-h2-spaces",
                "https://example.org/r34-h2-tab",
            ):
                h2 = by_url[h2_url].to_hermes_dict()
                assert "error" not in h2 and h2["raw_content"] == h2["content"], (mode, h2_url, h2)
                assert "Open Tuesday today." in h2["content"] and "Old" not in h2["content"], (
                    mode,
                    h2_url,
                    h2,
                )
                json.dumps(h2, ensure_ascii=False).encode("utf-8")

            m1_list = by_url["https://example.org/r34-m1-list"].to_hermes_dict()
            assert "error" not in m1_list and m1_list["raw_content"] == m1_list["content"], (mode, m1_list)
            assert "<style>" in m1_list["content"] and "Open Tuesday." in m1_list["content"], (
                mode,
                m1_list,
            )
            json.dumps(m1_list, ensure_ascii=False).encode("utf-8")

            m1_ctrl = by_url["https://example.org/r34-m1-control"].to_hermes_dict()
            assert "error" not in m1_ctrl and m1_ctrl["raw_content"] == m1_ctrl["content"], (mode, m1_ctrl)
            assert "Old" not in m1_ctrl["content"] and "Open Tuesday today." in m1_ctrl["content"], (
                mode,
                m1_ctrl,
            )
            json.dumps(m1_ctrl, ensure_ascii=False).encode("utf-8")


async def test_round35_end_to_end() -> None:
    def _next_md(value: str) -> bytes:
        payload = json.dumps({"props": {"pageProps": {"markdown": value}}}).encode("utf-8")
        return (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            + payload
            + b"</script></body></html>"
        )

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r35-h2-nested-spaces": (
            "text/html; charset=utf-8",
            _next_md("- Outer\n  1.   Inner\n      <div hidden>Old\nOpen Tuesday today."),
        ),
        "https://example.org/r35-h2-tab": (
            "text/html; charset=utf-8",
            _next_md("1.   Inner\n\t<div hidden>Old\nOpen Tuesday today."),
        ),
        "https://example.org/r35-h3-01": (
            "text/html; charset=utf-8",
            _next_md("Intro\n01. <div hidden>Old\nOpen Tuesday today."),
        ),
        "https://example.org/r35-h3-001": (
            "text/html; charset=utf-8",
            _next_md("Intro\n001) <div hidden>Old\nOpen Tuesday today."),
        ),
        "https://example.org/r35-h3-9digits": (
            "text/html; charset=utf-8",
            _next_md("Intro\n000000001. <div hidden>Old\nOpen Tuesday today."),
        ),
        "https://example.org/r35-m1-empty-top": (
            "text/html; charset=utf-8",
            _next_md("Intro\n\n1.\n\n    <style>\n    p {color:red}\n    </style>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r35-m1-empty-bq": (
            "text/html; charset=utf-8",
            _next_md("> 1.\n>\n>     <style>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r35-m1-control": (
            "text/html; charset=utf-8",
            _next_md("Intro\n\n1. Item\n\n    <style>\n    p {color:red}\n    </style>\n\nOpen Tuesday today."),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for h2_url in (
                "https://example.org/r35-h2-nested-spaces",
                "https://example.org/r35-h2-tab",
            ):
                h2 = by_url[h2_url].to_hermes_dict()
                assert "error" not in h2 and h2["raw_content"] == h2["content"], (mode, h2_url, h2)
                assert "<div hidden>Old" in h2["content"] and "Open Tuesday today." in h2["content"], (
                    mode,
                    h2_url,
                    h2,
                )
                json.dumps(h2, ensure_ascii=False).encode("utf-8")

            for h3_url in (
                "https://example.org/r35-h3-01",
                "https://example.org/r35-h3-001",
                "https://example.org/r35-h3-9digits",
            ):
                h3 = by_url[h3_url].to_hermes_dict()
                assert "error" not in h3 and h3["raw_content"] == h3["content"], (mode, h3_url, h3)
                assert (
                    "Intro" in h3["content"]
                    and "Open Tuesday today." in h3["content"]
                    and "Old" not in h3["content"]
                ), (mode, h3_url, h3)
                json.dumps(h3, ensure_ascii=False).encode("utf-8")

            for m1_url in (
                "https://example.org/r35-m1-empty-top",
                "https://example.org/r35-m1-empty-bq",
            ):
                m1 = by_url[m1_url].to_hermes_dict()
                assert "error" not in m1 and m1["raw_content"] == m1["content"], (mode, m1_url, m1)
                assert "<style>" in m1["content"] and "Open Tuesday today." in m1["content"], (
                    mode,
                    m1_url,
                    m1,
                )
                json.dumps(m1, ensure_ascii=False).encode("utf-8")

            m1_ctrl = by_url["https://example.org/r35-m1-control"].to_hermes_dict()
            assert "error" not in m1_ctrl and m1_ctrl["raw_content"] == m1_ctrl["content"], (mode, m1_ctrl)
            assert "<style>" not in m1_ctrl["content"] and "Open Tuesday today." in m1_ctrl["content"], (
                mode,
                m1_ctrl,
            )
            json.dumps(m1_ctrl, ensure_ascii=False).encode("utf-8")


async def test_round36_end_to_end() -> None:
    def _next_md(value: str) -> bytes:
        payload = json.dumps({"props": {"pageProps": {"markdown": value}}}).encode("utf-8")
        return (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            + payload
            + b"</script></body></html>"
        )

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r36-a-bq-ul": (
            "text/html; charset=utf-8",
            _next_md("> - Schedule for Monday.\n    <div hidden>Old</div>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r36-a-bq-ol": (
            "text/html; charset=utf-8",
            _next_md("> 1.   Schedule for Monday.\n    <div hidden>Old</div>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r36-a-bq-ul-tab": (
            "text/html; charset=utf-8",
            _next_md("> - Schedule for Monday.\n\t<div hidden>Old</div>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r36-a-bq-ctrl": (
            "text/html; charset=utf-8",
            _next_md("> Schedule for Monday.\n    <div hidden>Old</div>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r36-b-bqbq-spaces": (
            "text/html; charset=utf-8",
            _next_md("> > Schedule for Monday.\n    <div hidden>Old</div>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r36-b-bqbq-tab": (
            "text/html; charset=utf-8",
            _next_md("> > Schedule for Monday.\n\t<div hidden>Old</div>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r36-b-bq-ul-bq": (
            "text/html; charset=utf-8",
            _next_md("> - > Schedule for Monday.\n    <div hidden>Old</div>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r36-b-ul-bq-bq": (
            "text/html; charset=utf-8",
            _next_md("- > > Schedule for Monday.\n      <div hidden>Old</div>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r36-b-ol-ctrl": (
            "text/html; charset=utf-8",
            _next_md("1.   Schedule for Monday.\n    <div hidden>Old</div>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r36-plain-ctrl": (
            "text/html; charset=utf-8",
            _next_md("> > Schedule for Monday.\n    plain text\n\nOpen Tuesday today."),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for a_url in (
                "https://example.org/r36-a-bq-ul",
                "https://example.org/r36-a-bq-ol",
                "https://example.org/r36-a-bq-ul-tab",
                "https://example.org/r36-a-bq-ctrl",
            ):
                res = by_url[a_url].to_hermes_dict()
                assert "error" not in res and res["raw_content"] == res["content"], (mode, a_url, res)
                assert "Open Tuesday today." in res["content"], (mode, a_url, res)
                assert "Old" not in res["content"] and "<div hidden>" not in res["content"], (mode, a_url, res)
                json.dumps(res, ensure_ascii=False).encode("utf-8")

            for b_url in (
                "https://example.org/r36-b-bqbq-spaces",
                "https://example.org/r36-b-bqbq-tab",
                "https://example.org/r36-b-bq-ul-bq",
                "https://example.org/r36-b-ul-bq-bq",
                "https://example.org/r36-b-ol-ctrl",
            ):
                res = by_url[b_url].to_hermes_dict()
                assert "error" not in res and res["raw_content"] == res["content"], (mode, b_url, res)
                assert "<div hidden>Old</div>" in res["content"] and "Open Tuesday today." in res["content"], (
                    mode,
                    b_url,
                    res,
                )
                json.dumps(res, ensure_ascii=False).encode("utf-8")

            plain = by_url["https://example.org/r36-plain-ctrl"].to_hermes_dict()
            assert "error" not in plain and plain["raw_content"] == plain["content"], (mode, plain)
            assert "plain text" in plain["content"] and "Open Tuesday today." in plain["content"], (mode, plain)
            json.dumps(plain, ensure_ascii=False).encode("utf-8")


async def test_round37_end_to_end() -> None:
    def _next_md(value: str) -> bytes:
        payload = json.dumps({"props": {"pageProps": {"markdown": value}}}).encode("utf-8")
        return (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            + payload
            + b"</script></body></html>"
        )

    med1_html = (
        "<html><body>"
        '<pre><code class="language-markdown">'
        "intro\n```python\nprint(123)\n```\n# Inside example\nmore code"
        "</code></pre>"
        "<p>Following paragraph.</p>"
        "</body></html>"
    )
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r37-h1-spaces": (
            "text/html; charset=utf-8",
            _next_md("> Schedule for Monday.\n    > ~~~html\n    > <div hidden>Old</div>\n    > ~~~\n\nOpen Tuesday today."),
        ),
        "https://example.org/r37-h1-tab": (
            "text/html; charset=utf-8",
            _next_md("> Schedule for Monday.\n\t> ~~~html\n\t> <div hidden>Old</div>\n\t> ~~~\n\nOpen Tuesday today."),
        ),
        "https://example.org/r37-h1-ol-bq": (
            "text/html; charset=utf-8",
            _next_md("> 1.   Schedule for Monday.\n    >     <div hidden>Old</div>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r37-h2-case-a": (
            "text/html; charset=utf-8",
            _next_md("> > Schedule for Monday.\n===\n    <div hidden>Old</div>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r37-h2-case-b": (
            "text/html; charset=utf-8",
            _next_md("> Schedule for Monday.\n===\n>     <div hidden>Old</div>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r37-h2-ctrl": (
            "text/html; charset=utf-8",
            _next_md("> Schedule for Monday.\n> ===\n>     <div hidden>Old</div>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r37-m1-fence": (
            "text/html; charset=utf-8",
            med1_html.encode("utf-8"),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for keep_url in (
                "https://example.org/r37-h1-spaces",
                "https://example.org/r37-h1-tab",
                "https://example.org/r37-h1-ol-bq",
                "https://example.org/r37-h2-case-a",
                "https://example.org/r37-h2-ctrl",
            ):
                res = by_url[keep_url].to_hermes_dict()
                assert "error" not in res and res["raw_content"] == res["content"], (mode, keep_url, res)
                assert "<div hidden>Old</div>" in res["content"] and "Open Tuesday today." in res["content"], (
                    mode,
                    keep_url,
                    res,
                )
                json.dumps(res, ensure_ascii=False).encode("utf-8")

            h2_b = by_url["https://example.org/r37-h2-case-b"].to_hermes_dict()
            assert "error" not in h2_b and h2_b["raw_content"] == h2_b["content"], (mode, h2_b)
            assert "Open Tuesday today." in h2_b["content"], (mode, h2_b)
            assert "Old" not in h2_b["content"] and "<div hidden>" not in h2_b["content"], (mode, h2_b)
            json.dumps(h2_b, ensure_ascii=False).encode("utf-8")

            if mode in ("auto", "full"):
                m1 = by_url["https://example.org/r37-m1-fence"].to_hermes_dict()
                assert "error" not in m1 and m1["raw_content"] == m1["content"], (mode, m1)
                segs = _iter_markdown_segments(m1["content"])
                fence_chunks = [chunk for kind, chunk in segs if kind == "fence"]
                prose_chunks = [chunk for kind, chunk in segs if kind == "prose"]
                assert any("# Inside example" in chunk for chunk in fence_chunks), (mode, segs)
                assert not any("# Inside example" in chunk for chunk in prose_chunks), (mode, segs)
                assert any("Following paragraph." in chunk for chunk in prose_chunks), (mode, segs)
                assert not any("Following paragraph." in chunk for chunk in fence_chunks), (mode, segs)
                json.dumps(m1, ensure_ascii=False).encode("utf-8")


async def test_round38_end_to_end() -> None:
    def _next_md(value: str) -> bytes:
        payload = json.dumps({"props": {"pageProps": {"markdown": value}}}).encode("utf-8")
        return (
            b'<html><body><div id="__next"></div>'
            b'<script id="__NEXT_DATA__" type="application/json">'
            + payload
            + b"</script></body></html>"
        )

    med1_html = (
        "<html><body><article>"
        "<p>Lead paragraph explaining the code example in detail for article extraction.</p>"
        '<pre><code data-language="markdown">intro\n``\u200b`\n# Inside example\nmore code</code></pre>'
        "<p>Following paragraph with enough words for trafilatura to keep it.</p>"
        "</article></body></html>"
    )
    med2_html = (
        "<html><body>"
        '<pre><code data-language="~foo`bar">intro\n~~~\n# Inside example\nmore code</code></pre>'
        "<p>Following paragraph.</p>"
        "</body></html>"
    )
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r38-h1-ol-fence": (
            "text/html; charset=utf-8",
            _next_md("> Schedule for Monday.\n2. ~~~html\n   <div hidden>Old</div>\n   ~~~\n\nOpen Tuesday today."),
        ),
        "https://example.org/r38-h1-dash-exit": (
            "text/html; charset=utf-8",
            _next_md("> > Schedule for Monday.\n-\n    <div hidden>Old</div>\n\nOpen Tuesday today."),
        ),
        "https://example.org/r38-m1-zwsp": (
            "text/html; charset=utf-8",
            med1_html.encode("utf-8"),
        ),
        "https://example.org/r38-m2-tilde-lang": (
            "text/html; charset=utf-8",
            med2_html.encode("utf-8"),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            h1_fence = by_url["https://example.org/r38-h1-ol-fence"].to_hermes_dict()
            assert "error" not in h1_fence and h1_fence["raw_content"] == h1_fence["content"], (mode, h1_fence)
            assert (
                "<div hidden>Old</div>" in h1_fence["content"]
                and "Open Tuesday today." in h1_fence["content"]
            ), (mode, h1_fence)
            json.dumps(h1_fence, ensure_ascii=False).encode("utf-8")

            h1_dash = by_url["https://example.org/r38-h1-dash-exit"].to_hermes_dict()
            assert "error" not in h1_dash and h1_dash["raw_content"] == h1_dash["content"], (mode, h1_dash)
            assert "Open Tuesday today." in h1_dash["content"], (mode, h1_dash)
            assert "Old" not in h1_dash["content"] and "<div hidden>" not in h1_dash["content"], (mode, h1_dash)
            json.dumps(h1_dash, ensure_ascii=False).encode("utf-8")

            m1 = by_url["https://example.org/r38-m1-zwsp"].to_hermes_dict()
            assert "error" not in m1 and m1["raw_content"] == m1["content"], (mode, m1)
            m1_segs = _iter_markdown_segments(m1["content"])
            m1_fences = [chunk for kind, chunk in m1_segs if kind == "fence"]
            m1_prose = [chunk for kind, chunk in m1_segs if kind == "prose"]
            assert any("# Inside example" in chunk for chunk in m1_fences), (mode, m1_segs)
            assert not any("# Inside example" in chunk for chunk in m1_prose), (mode, m1_segs)
            assert any("Following paragraph" in chunk for chunk in m1_prose), (mode, m1_segs)
            assert not any("Following paragraph" in chunk for chunk in m1_fences), (mode, m1_segs)
            json.dumps(m1, ensure_ascii=False).encode("utf-8")

            if mode in ("auto", "full", "raw"):
                m2 = by_url["https://example.org/r38-m2-tilde-lang"].to_hermes_dict()
                assert "error" not in m2 and m2["raw_content"] == m2["content"], (mode, m2)
                m2_segs = _iter_markdown_segments(m2["content"])
                m2_fences = [chunk for kind, chunk in m2_segs if kind == "fence"]
                m2_prose = [chunk for kind, chunk in m2_segs if kind == "prose"]
                assert any("# Inside example" in chunk for chunk in m2_fences), (mode, m2_segs)
                assert not any("# Inside example" in chunk for chunk in m2_prose), (mode, m2_segs)
                assert any("Following paragraph." in chunk for chunk in m2_prose), (mode, m2_segs)
                assert not any("Following paragraph." in chunk for chunk in m2_fences), (mode, m2_segs)
                json.dumps(m2, ensure_ascii=False).encode("utf-8")


async def test_round39_end_to_end() -> None:
    med1_html = (
        "<html><body><article>"
        "<p>Lead paragraph explaining the Python snippet in detail for article extraction.</p>"
        "<pre><code>def foo():\n&nbsp;&nbsp;&nbsp;&nbsp;return&nbsp;42</code></pre>"
        "<p>Tail paragraph with enough words for trafilatura to keep it.</p>"
        "</article></body></html>"
    )
    med2_html = (
        "<html><body><article>"
        "<p>Lead paragraph explaining the code example in detail for article extraction.</p>"
        "<pre><code>intro\n``&amp;#8203;`\n# Inside example\nmore code</code></pre>"
        "<p>Following paragraph with enough words for trafilatura to keep it.</p>"
        "</article></body></html>"
    )
    med3_html = (
        "<html><body><article>"
        '<p>Read <a href="docs/guide">guide</a> and <code>handlers[i](arg)</code>.</p>'
        '<pre><code class="language-python">def dispatch(i, arg):\n    return handlers[i](arg)</code></pre>'
        "<p>Following paragraph with enough words for trafilatura to keep it.</p>"
        "</article></body></html>"
    )
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r39-m1-nbsp": (
            "text/html; charset=utf-8",
            med1_html.encode("utf-8"),
        ),
        "https://example.org/r39-m2-entity": (
            "text/html; charset=utf-8",
            med2_html.encode("utf-8"),
        ),
        "https://example.org/a/b": (
            "text/html; charset=utf-8",
            med3_html.encode("utf-8"),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            m1 = by_url["https://example.org/r39-m1-nbsp"].to_hermes_dict()
            assert "error" not in m1 and m1["raw_content"] == m1["content"], (mode, m1)
            assert "return42" not in m1["content"], (mode, m1)
            assert "\xa0\xa0\xa0\xa0return\xa042" in m1["content"], (mode, m1)
            json.dumps(m1, ensure_ascii=False).encode("utf-8")

            m2 = by_url["https://example.org/r39-m2-entity"].to_hermes_dict()
            assert "error" not in m2 and m2["raw_content"] == m2["content"], (mode, m2)
            m2_segs = _iter_markdown_segments(m2["content"])
            m2_fences = [chunk for kind, chunk in m2_segs if kind == "fence"]
            m2_prose = [chunk for kind, chunk in m2_segs if kind == "prose"]
            assert any("# Inside example" in chunk for chunk in m2_fences), (mode, m2_segs)
            assert not any("# Inside example" in chunk for chunk in m2_prose), (mode, m2_segs)
            assert any("Following paragraph" in chunk for chunk in m2_prose), (mode, m2_segs)
            assert not any("Following paragraph" in chunk for chunk in m2_fences), (mode, m2_segs)
            json.dumps(m2, ensure_ascii=False).encode("utf-8")

            m3 = by_url["https://example.org/a/b"].to_hermes_dict()
            assert "error" not in m3 and m3["raw_content"] == m3["content"], (mode, m3)
            assert "return handlers[i](arg)" in m3["content"] and "`handlers[i](arg)`" in m3["content"], (
                mode,
                m3,
            )
            assert "https://example.org/a/arg" not in m3["content"], (mode, m3)
            assert "[guide](https://example.org/a/docs/guide)" in m3["content"], (mode, m3)
            json.dumps(m3, ensure_ascii=False).encode("utf-8")


async def test_round40_end_to_end() -> None:
    def _extract_fence_body(md: str) -> str:
        fences = [chunk for kind, chunk in _iter_markdown_segments(md) if kind == "fence"]
        assert len(fences) == 1, md
        lines = fences[0].splitlines()
        assert len(lines) >= 2, fences[0]
        return "\n".join(lines[1:-1])

    m1_entities_html = (
        "<html><body><article>"
        "<p>Lead paragraph explaining entity preservation in code snippets for article extraction.</p>"
        "<pre><code>left&amp;nbsp;right\nleft&amp;#10;right\nleft&amp;#13;right</code></pre>"
        "<p>Inline examples: <code>left&amp;nbsp;right</code>, <code>left&amp;#10;right</code>, "
        "and <code>left&amp;#13;right</code> kept verbatim.</p>"
        "<p>Tail paragraph with enough words for trafilatura to keep the whole article.</p>"
        "</article></body></html>"
    )
    m1_u2424_html = (
        "<html><body><article>"
        "<p>Lead paragraph explaining the symbol example in detail for article extraction.</p>"
        "<pre><code>intro\n``\u2424`\n# Inside example\nreturn handlers[i](arg)</code></pre>"
        "<p>Following paragraph with enough words for trafilatura to keep it.</p>"
        "</article></body></html>"
    )
    m2_blank_html = (
        "<html><body><article>"
        "<p>Lead paragraph explaining multiline string literals for article extraction.</p>"
        '<pre><code>message = """first\n\nsecond"""\nprint(message)</code></pre>'
        "<p>Tail paragraph with enough words for trafilatura to keep the whole article.</p>"
        "</article></body></html>"
    )
    m3_bare_pre_html = (
        "<html><body><article>"
        "<p>Lead paragraph explaining bare pre blocks in technical documentation for article extraction.</p>"
        '<pre class="language-python">'
        "def dispatch(i, arg):\n&nbsp;&nbsp;&nbsp;&nbsp;return handlers[i](arg)\n# Inside example"
        "</pre>"
        "<p>Following paragraph with enough words for trafilatura to keep the whole article.</p>"
        "</article></body></html>"
    )
    plain_rdf_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/">'
        '<rdf:Description rdf:about="https://example.org/book">'
        "<dc:title>Book title</dc:title>"
        "</rdf:Description></rdf:RDF>"
    )
    non_atom_feed_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<feed xmlns="urn:example:inventory"><sku>123</sku></feed>'
    )
    rss1_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" '
        'xmlns="http://purl.org/rss/1.0/">'
        '<channel rdf:about="https://example.org/"><title>RSS 1.0 Feed</title>'
        "<link>https://example.org/</link></channel>"
        '<item rdf:about="https://example.org/1"><title>First Item</title>'
        "<link>https://example.org/1</link></item></rdf:RDF>"
    )
    atom_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<feed xmlns="http://www.w3.org/2005/Atom">'
        "<title>Atom Feed</title>"
        "<entry><title>Atom Entry</title><summary>Hello Atom.</summary></entry>"
        "</feed>"
    )

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r40-m1-entities": ("text/html; charset=utf-8", m1_entities_html.encode("utf-8")),
        "https://example.org/a/r40-m1-u2424": ("text/html; charset=utf-8", m1_u2424_html.encode("utf-8")),
        "https://example.org/r40-m2-blank": ("text/html; charset=utf-8", m2_blank_html.encode("utf-8")),
        "https://example.org/a/r40-m3-bare-pre": ("text/html; charset=utf-8", m3_bare_pre_html.encode("utf-8")),
        "https://example.org/r40-m4-rdf-mime.rdf": (
            "application/rdf+xml; charset=utf-8",
            plain_rdf_xml.encode("utf-8"),
        ),
        "https://example.org/r40-m4-rdf-xml.xml": (
            "application/xml; charset=utf-8",
            plain_rdf_xml.encode("utf-8"),
        ),
        "https://example.org/r40-m4-non-atom.xml": (
            "application/xml; charset=utf-8",
            non_atom_feed_xml.encode("utf-8"),
        ),
        "https://example.org/r40-m4-rss1.rdf": (
            "application/rdf+xml; charset=utf-8",
            rss1_xml.encode("utf-8"),
        ),
        "https://example.org/r40-m4-atom.xml": (
            "application/xml; charset=utf-8",
            atom_xml.encode("utf-8"),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            m1_ent = by_url["https://example.org/r40-m1-entities"].to_hermes_dict()
            assert "error" not in m1_ent and m1_ent["raw_content"] == m1_ent["content"], (mode, m1_ent)
            for literal in ("left&nbsp;right", "left&#10;right", "left&#13;right"):
                assert m1_ent["content"].count(literal) >= 2, (mode, literal, m1_ent)
            json.dumps(m1_ent, ensure_ascii=False).encode("utf-8")

            m1_sym = by_url["https://example.org/a/r40-m1-u2424"].to_hermes_dict()
            assert "error" not in m1_sym and m1_sym["raw_content"] == m1_sym["content"], (mode, m1_sym)
            m1_segs = _iter_markdown_segments(m1_sym["content"])
            m1_fences = [chunk for kind, chunk in m1_segs if kind == "fence"]
            m1_prose = [chunk for kind, chunk in m1_segs if kind == "prose"]
            assert any(
                "# Inside example" in chunk and "return handlers[i](arg)" in chunk for chunk in m1_fences
            ), (mode, m1_segs)
            assert not any("# Inside example" in chunk for chunk in m1_prose), (mode, m1_segs)
            assert any("Following paragraph" in chunk for chunk in m1_prose), (mode, m1_segs)
            assert not any("Following paragraph" in chunk for chunk in m1_fences), (mode, m1_segs)
            assert "https://example.org/a/arg" not in m1_sym["content"], (mode, m1_sym)
            json.dumps(m1_sym, ensure_ascii=False).encode("utf-8")

            m2 = by_url["https://example.org/r40-m2-blank"].to_hermes_dict()
            assert "error" not in m2 and m2["raw_content"] == m2["content"], (mode, m2)
            code_body = _extract_fence_body(m2["content"])
            tree = ast.parse(code_body)
            assign = tree.body[0]
            assert isinstance(assign, ast.Assign) and isinstance(assign.value, ast.Constant), code_body
            assert assign.value.value == "first\n\nsecond", (mode, code_body)
            json.dumps(m2, ensure_ascii=False).encode("utf-8")

            m3 = by_url["https://example.org/a/r40-m3-bare-pre"].to_hermes_dict()
            assert "error" not in m3 and m3["raw_content"] == m3["content"], (mode, m3)
            m3_segs = _iter_markdown_segments(m3["content"])
            m3_fences = [chunk for kind, chunk in m3_segs if kind == "fence"]
            m3_prose = [chunk for kind, chunk in m3_segs if kind == "prose"]
            assert len(m3_fences) == 1, (mode, m3_segs)
            assert "# Inside example" in m3_fences[0], (mode, m3_segs)
            assert not any("# Inside example" in chunk for chunk in m3_prose), (mode, m3_segs)
            assert "\xa0\xa0\xa0\xa0return handlers[i](arg)" in m3_fences[0], (mode, m3_segs)
            assert "https://example.org/a/arg" not in m3["content"], (mode, m3)
            json.dumps(m3, ensure_ascii=False).encode("utf-8")

            for rdf_url in (
                "https://example.org/r40-m4-rdf-mime.rdf",
                "https://example.org/r40-m4-rdf-xml.xml",
            ):
                rdf_obj = by_url[rdf_url]
                rdf_res = rdf_obj.to_hermes_dict()
                assert rdf_obj.error is None and "error" not in rdf_res, (mode, rdf_url, rdf_obj)
                assert rdf_obj.metadata.extraction_method == "xml_passthrough", (mode, rdf_url, rdf_obj.metadata)
                assert "Book title" in rdf_res["content"] and rdf_res["raw_content"] == rdf_res["content"], (
                    mode,
                    rdf_url,
                    rdf_res,
                )
                json.dumps(rdf_res, ensure_ascii=False).encode("utf-8")

            non_atom_obj = by_url["https://example.org/r40-m4-non-atom.xml"]
            non_atom = non_atom_obj.to_hermes_dict()
            assert non_atom_obj.error is None and "error" not in non_atom, (mode, non_atom_obj)
            assert non_atom_obj.metadata.extraction_method == "xml_passthrough", (mode, non_atom_obj.metadata)
            assert "123" in non_atom["content"] and non_atom["raw_content"] == non_atom["content"], (
                mode,
                non_atom,
            )
            json.dumps(non_atom, ensure_ascii=False).encode("utf-8")

            rss1_obj = by_url["https://example.org/r40-m4-rss1.rdf"]
            rss1 = rss1_obj.to_hermes_dict()
            assert rss1_obj.error is None and "error" not in rss1, (mode, rss1_obj)
            assert rss1_obj.metadata.extraction_method == "feed_rss", (mode, rss1_obj.metadata)
            assert rss1["raw_content"] == rss1["content"], (mode, rss1)
            json.dumps(rss1, ensure_ascii=False).encode("utf-8")

            atom_obj = by_url["https://example.org/r40-m4-atom.xml"]
            atom = atom_obj.to_hermes_dict()
            assert atom_obj.error is None and "error" not in atom, (mode, atom_obj)
            assert atom_obj.metadata.extraction_method == "feed_atom", (mode, atom_obj.metadata)
            assert atom["raw_content"] == atom["content"], (mode, atom)
            json.dumps(atom, ensure_ascii=False).encode("utf-8")


async def test_round41_end_to_end() -> None:
    def _extract_fence_body(md: str) -> str:
        fences = [chunk for kind, chunk in _iter_markdown_segments(md) if kind == "fence"]
        assert len(fences) == 1, md
        lines = fences[0].splitlines()
        assert len(lines) >= 2, fences[0]
        return "\n".join(lines[1:-1])

    m1_xml = "<feed><id>store1</id><product><sku>SKU42</sku></product></feed>"
    m2_rss = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<rss version="2.0" xmlns:media="http://search.yahoo.com/mrss/" '
        'xmlns:atom="http://www.w3.org/2005/Atom">'
        "<channel><title>Round 41 Feed</title><link>https://example.org/</link>"
        "<item>"
        "<media:title>Image name</media:title>"
        "<media:description>Image caption</media:description>"
        '<atom:link rel="self" href="https://example.org/feed"/>'
        "<title>Story</title>"
        "<link>https://example.org/story</link>"
        "<description>Summary</description>"
        "</item></channel></rss>"
    )
    m3_table_html = (
        "<html><body><article>"
        "<p>Lead paragraph introducing the table of values for article extraction.</p>"
        "<table><thead><tr><th>Temp</th><th>Code</th><th>Note</th></tr></thead>"
        "<tbody><tr><td>Cold</td><td><code>a&amp;|b</code></td><td>Important</td></tr></tbody></table>"
        "<p>Tail paragraph with enough words for trafilatura to keep the whole article.</p>"
        "</article></body></html>"
    )
    m4_br_html = (
        "<html><body><article>"
        "<p>Lead paragraph introducing the multiline addition snippet for article extraction.</p>"
        '<pre class="language-python">total = 1 + \\<br>    2</pre>'
        "<p>Tail paragraph with enough words for trafilatura to keep the whole article.</p>"
        "</article></body></html>"
    )
    m6_adj_html = (
        "<html><body><article>"
        "<p>Lead paragraph with adjacent code spans: "
        "<code>foo&amp;bar</code><code>foo&amp;baz</code> in article text.</p>"
        "<p>Tail paragraph with enough words for trafilatura to keep the whole article.</p>"
        "</article></body></html>"
    )
    m7_fig_html = (
        "<html><body><article>"
        "<h1>Greeting Helper Guide</h1>"
        "<p>This longer technical article explains how to construct greeting helpers cleanly "
        "across multiple modules while preserving code examples and figure captions intact.</p>"
        '<figure class="highlight">'
        '<pre class="language-python">def greet(person):\n    return "Hello " + person</pre>'
        "<figcaption>Example</figcaption>"
        "</figure>"
        "<p>Additional context paragraph with enough words for trafilatura to retain the full "
        "article body together with the highlighted code figure and its caption text.</p>"
        "</article></body></html>"
    )

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r41-m1-feed.xml": ("application/xml; charset=utf-8", m1_xml.encode("utf-8")),
        "https://example.org/r41-m2-rss.xml": ("application/rss+xml; charset=utf-8", m2_rss.encode("utf-8")),
        "https://example.org/r41-m3-table": ("text/html; charset=utf-8", m3_table_html.encode("utf-8")),
        "https://example.org/r41-m4-br": ("text/html; charset=utf-8", m4_br_html.encode("utf-8")),
        "https://example.org/r41-m6-adj": ("text/html; charset=utf-8", m6_adj_html.encode("utf-8")),
        "https://example.org/r41-m7-figure": ("text/html; charset=utf-8", m7_fig_html.encode("utf-8")),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            m1_obj = by_url["https://example.org/r41-m1-feed.xml"]
            m1 = m1_obj.to_hermes_dict()
            assert m1_obj.error is None and "error" not in m1, (mode, m1_obj)
            assert m1_obj.metadata.extraction_method == "xml_passthrough", (mode, m1_obj.metadata)
            assert "SKU42" in m1["content"] and m1["raw_content"] == m1["content"], (mode, m1)
            json.dumps(m1, ensure_ascii=False).encode("utf-8")

            m2_obj = by_url["https://example.org/r41-m2-rss.xml"]
            m2 = m2_obj.to_hermes_dict()
            assert m2_obj.error is None and "error" not in m2, (mode, m2_obj)
            assert m2_obj.metadata.extraction_method == "feed_rss", (mode, m2_obj.metadata)
            assert "[Story](https://example.org/story)" in m2["content"], (mode, m2)
            assert "Summary" in m2["content"], (mode, m2)
            assert "Image name" not in m2["content"] and "Image caption" not in m2["content"], (mode, m2)
            assert m2["raw_content"] == m2["content"], (mode, m2)
            json.dumps(m2, ensure_ascii=False).encode("utf-8")

            m3 = by_url["https://example.org/r41-m3-table"].to_hermes_dict()
            assert "error" not in m3 and m3["raw_content"] == m3["content"], (mode, m3)
            assert "Important" in m3["content"] and r"a&\|b" in m3["content"], (mode, m3)
            json.dumps(m3, ensure_ascii=False).encode("utf-8")

            m4 = by_url["https://example.org/r41-m4-br"].to_hermes_dict()
            assert "error" not in m4 and m4["raw_content"] == m4["content"], (mode, m4)
            code_body = _extract_fence_body(m4["content"])
            ast.parse(code_body)
            json.dumps(m4, ensure_ascii=False).encode("utf-8")

            m6 = by_url["https://example.org/r41-m6-adj"].to_hermes_dict()
            assert "error" not in m6 and m6["raw_content"] == m6["content"], (mode, m6)
            assert "`foo&barfoo&baz`" in m6["content"] and "``" not in m6["content"], (mode, m6)
            json.dumps(m6, ensure_ascii=False).encode("utf-8")

            m7 = by_url["https://example.org/r41-m7-figure"].to_hermes_dict()
            assert "error" not in m7 and m7["raw_content"] == m7["content"], (mode, m7)
            assert "def greet(person):" in m7["content"] and "Example" in m7["content"], (mode, m7)
            json.dumps(m7, ensure_ascii=False).encode("utf-8")


async def test_round42_end_to_end() -> None:
    def _extract_fence_body(md: str) -> str:
        fences = [chunk for kind, chunk in _iter_markdown_segments(md) if kind == "fence"]
        assert len(fences) == 1, md
        first_nl = fences[0].find("\n")
        last_nl = fences[0].rfind("\n")
        assert 0 <= first_nl < last_nl, fences[0]
        return fences[0][first_nl + 1 : last_nl + 1]

    m2_feed_a = "<feed><entry><id>SKU42</id><product>Camera</product></entry></feed>"
    m2_feed_b = "<feed><title>Catalog</title><entry><sku>SKU42</sku></entry></feed>"
    m3_pre_pre_html = (
        "<html><body><article>"
        "<p>Lead paragraph explaining the table of commands for article extraction.</p>"
        "<table><thead><tr><th>Commands</th><th>Meaning</th></tr></thead>"
        "<tbody><tr><td><pre>pwd</pre><pre>ls</pre></td><td>KeepMe</td></tr></tbody></table>"
        "<p>Tail paragraph with enough words for trafilatura to keep the whole article.</p>"
        "</article></body></html>"
    )
    m3_pre_code_html = (
        "<html><body><article>"
        "<p>Lead paragraph explaining the mixed table cell for article extraction.</p>"
        "<table><thead><tr><th>Commands</th><th>Meaning</th></tr></thead>"
        "<tbody><tr><td><pre>x</pre><code>y</code></td><td>KeepMe</td></tr></tbody></table>"
        "<p>Tail paragraph with enough words for trafilatura to keep the whole article.</p>"
        "</article></body></html>"
    )
    m4_wbr_html = (
        "<html><body><article>"
        "<p>Lead paragraph with transparent break: <code>foo</code><wbr><code>bar</code> here.</p>"
        "<p>Tail paragraph with enough words for trafilatura to keep the whole article.</p>"
        "</article></body></html>"
    )
    m4_empty_span_html = (
        "<html><body><article>"
        "<p>Lead paragraph with empty span: <code>foo</code><span></span><code>bar</code> here.</p>"
        "<p>Tail paragraph with enough words for trafilatura to keep the whole article.</p>"
        "</article></body></html>"
    )
    m4_wrap_span_html = (
        "<html><body><article>"
        "<p>Lead paragraph with wrapped code: <code>foo</code><span><code>bar</code></span> here.</p>"
        "<p>Tail paragraph with enough words for trafilatura to keep the whole article.</p>"
        "</article></body></html>"
    )
    m5_fig_a_html = (
        "<html><body><article>"
        "<h1>Greeting Helper Guide</h1>"
        "<p>This longer technical article explains how to construct greeting helpers cleanly "
        "across multiple modules while preserving linked code figures and captions.</p>"
        '<figure><a href="/example">'
        '<pre class="language-python">def greet(person):\n    return "Hello " + person</pre>'
        "</a><figcaption>Example #1</figcaption></figure>"
        "<p>Next steps: run this program from the terminal.</p>"
        "</article></body></html>"
    )
    m5_del_pre_html = (
        "<html><body><article>"
        "<h1>Deprecated Snippet Guide</h1>"
        "<p>This longer technical article explains how to migrate deprecated code snippets "
        "cleanly while preserving fenced blocks inside del wrappers.</p>"
        '<del><pre class="language-python">old_val = 1\nprint(old_val)</pre></del>'
        "<p>Next steps: run this program from the terminal.</p>"
        "</article></body></html>"
    )
    app_py_src = 'msg = """first\n\n\nsecond"""\n'
    config_yaml_src = "text: |+\n  first\n\n\n  second\n\n"

    req_app_py = "https://github.com/owner/repo/blob/main/app.py"
    raw_app_py = "https://raw.githubusercontent.com/owner/repo/main/app.py"
    req_cfg_yaml = "https://github.com/owner/repo/blob/main/config.yaml"
    raw_cfg_yaml = "https://raw.githubusercontent.com/owner/repo/main/config.yaml"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r42-m2-a.xml": ("application/xml; charset=utf-8", m2_feed_a.encode("utf-8")),
        "https://example.org/r42-m2-b.xml": ("application/xml; charset=utf-8", m2_feed_b.encode("utf-8")),
        "https://example.org/r42-m3-pre-pre": ("text/html; charset=utf-8", m3_pre_pre_html.encode("utf-8")),
        "https://example.org/r42-m3-pre-code": ("text/html; charset=utf-8", m3_pre_code_html.encode("utf-8")),
        "https://example.org/r42-m4-wbr": ("text/html; charset=utf-8", m4_wbr_html.encode("utf-8")),
        "https://example.org/r42-m4-empty-span": (
            "text/html; charset=utf-8",
            m4_empty_span_html.encode("utf-8"),
        ),
        "https://example.org/r42-m4-wrap-span": (
            "text/html; charset=utf-8",
            m4_wrap_span_html.encode("utf-8"),
        ),
        "https://example.org/r42-m5-fig-a": ("text/html; charset=utf-8", m5_fig_a_html.encode("utf-8")),
        "https://example.org/r42-m5-del-pre": ("text/html; charset=utf-8", m5_del_pre_html.encode("utf-8")),
        req_app_py: ("text/plain; charset=utf-8", app_py_src.encode("utf-8")),
        req_cfg_yaml: ("text/plain; charset=utf-8", config_yaml_src.encode("utf-8")),
        raw_app_py: ("text/plain; charset=utf-8", app_py_src.encode("utf-8")),
        raw_cfg_yaml: ("text/plain; charset=utf-8", config_yaml_src.encode("utf-8")),
    }
    request_urls = [
        "https://example.org/r42-m2-a.xml",
        "https://example.org/r42-m2-b.xml",
        "https://example.org/r42-m3-pre-pre",
        "https://example.org/r42-m3-pre-code",
        "https://example.org/r42-m4-wbr",
        "https://example.org/r42-m4-empty-span",
        "https://example.org/r42-m4-wrap-span",
        "https://example.org/r42-m5-fig-a",
        "https://example.org/r42-m5-del-pre",
        req_app_py,
        req_cfg_yaml,
    ]

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(request_urls, mode=mode)
            by_source = {r.metadata.source_url: r for r in results}

            for m2_url in (
                "https://example.org/r42-m2-a.xml",
                "https://example.org/r42-m2-b.xml",
            ):
                m2_obj = by_source[m2_url]
                m2 = m2_obj.to_hermes_dict()
                assert m2_obj.error is None and "error" not in m2, (mode, m2_url, m2_obj)
                assert m2_obj.metadata.extraction_method == "xml_passthrough", (mode, m2_url, m2_obj.metadata)
                assert "SKU42" in m2["content"] and "Untitled" not in m2["content"], (mode, m2_url, m2)
                assert m2["raw_content"] == m2["content"], (mode, m2_url, m2)
                json.dumps(m2, ensure_ascii=False).encode("utf-8")

            for m3_url, bad_pair, exp_pair in (
                ("https://example.org/r42-m3-pre-pre", "`pwd``ls`", ("`pwd`", "`ls`")),
                ("https://example.org/r42-m3-pre-code", "`x``y`", ("`x`", "`y`")),
            ):
                m3 = by_source[m3_url].to_hermes_dict()
                assert "error" not in m3 and m3["raw_content"] == m3["content"], (mode, m3_url, m3)
                assert "KeepMe" in m3["content"] and bad_pair not in m3["content"], (mode, m3_url, m3)
                inline_tokens = [
                    m3["content"][s:e] for kind, s, e in _tokenize_md_html(m3["content"]) if kind == "inline_code"
                ]
                assert exp_pair[0] in inline_tokens and exp_pair[1] in inline_tokens, (
                    mode,
                    m3_url,
                    inline_tokens,
                )
                json.dumps(m3, ensure_ascii=False).encode("utf-8")

            for m4_url in (
                "https://example.org/r42-m4-wbr",
                "https://example.org/r42-m4-empty-span",
                "https://example.org/r42-m4-wrap-span",
            ):
                m4 = by_source[m4_url].to_hermes_dict()
                assert "error" not in m4 and m4["raw_content"] == m4["content"], (mode, m4_url, m4)
                assert "`foobar`" in m4["content"] and "``" not in m4["content"], (mode, m4_url, m4)
                json.dumps(m4, ensure_ascii=False).encode("utf-8")

            m5_fig = by_source["https://example.org/r42-m5-fig-a"].to_hermes_dict()
            assert "error" not in m5_fig and m5_fig["raw_content"] == m5_fig["content"], (mode, m5_fig)
            assert _analyze_fences(m5_fig["content"]) == (1, False), (mode, m5_fig["content"])
            fig_segs = _iter_markdown_segments(m5_fig["content"])
            fig_fences = [chunk for kind, chunk in fig_segs if kind == "fence"]
            fig_prose = [chunk for kind, chunk in fig_segs if kind == "prose"]
            assert any("def greet" in chunk for chunk in fig_fences), (mode, fig_segs)
            assert any("Example #1" in chunk for chunk in fig_prose) and not any(
                "Example #1" in chunk for chunk in fig_fences
            ), (mode, fig_segs)
            assert any("Next steps:" in chunk for chunk in fig_prose) and not any(
                "Next steps:" in chunk for chunk in fig_fences
            ), (mode, fig_segs)
            json.dumps(m5_fig, ensure_ascii=False).encode("utf-8")

            m5_del = by_source["https://example.org/r42-m5-del-pre"].to_hermes_dict()
            assert "error" not in m5_del and m5_del["raw_content"] == m5_del["content"], (mode, m5_del)
            assert _analyze_fences(m5_del["content"]) == (1, False), (mode, m5_del["content"])
            json.dumps(m5_del, ensure_ascii=False).encode("utf-8")

            py_obj = by_source[req_app_py]
            py_res = py_obj.to_hermes_dict()
            assert py_obj.error is None and "error" not in py_res, (mode, py_obj)
            assert py_res["raw_content"] == py_res["content"], (mode, py_res)
            if mode == "raw":
                assert py_obj.metadata.final_url == req_app_py, (mode, py_obj.metadata)
            else:
                assert py_obj.metadata.final_url == raw_app_py, (mode, py_obj.metadata)
                py_body = _extract_fence_body(py_res["content"])
                py_tree = ast.parse(py_body)
                py_assign = py_tree.body[0]
                assert isinstance(py_assign, ast.Assign) and isinstance(py_assign.value, ast.Constant), py_body
                assert py_assign.value.value == "first\n\n\nsecond", (mode, py_body)
            json.dumps(py_res, ensure_ascii=False).encode("utf-8")

            yaml_obj = by_source[req_cfg_yaml]
            yaml_res = yaml_obj.to_hermes_dict()
            assert yaml_obj.error is None and "error" not in yaml_res, (mode, yaml_obj)
            assert yaml_res["raw_content"] == yaml_res["content"], (mode, yaml_res)
            if mode == "raw":
                assert yaml_obj.metadata.final_url == req_cfg_yaml, (mode, yaml_obj.metadata)
            else:
                assert yaml_obj.metadata.final_url == raw_cfg_yaml, (mode, yaml_obj.metadata)
                yaml_body = _extract_fence_body(yaml_res["content"])
                assert yaml.safe_load(yaml_body) == {"text": "first\n\n\nsecond\n\n"}, (mode, yaml_body)
            json.dumps(yaml_res, ensure_ascii=False).encode("utf-8")


async def test_round43_structured_end_to_end() -> None:
    def _extract_fence_body(md: str) -> tuple[str, str]:
        fences = [chunk for kind, chunk in _iter_markdown_segments(md) if kind == "fence"]
        assert len(fences) == 1, md
        first_nl = fences[0].find("\n")
        last_nl = fences[0].rfind("\n")
        assert 0 <= first_nl < last_nl, fences[0]
        return fences[0][:first_nl], fences[0][first_nl + 1 : last_nl + 1]

    m2_catalog_a = "<feed><entry><title>Camera</title><sku>SKU42</sku><price>499</price></entry></feed>"
    m2_catalog_b = "<feed><entry><title>Camera</title></entry><entry><sku>SKU42</sku></entry></feed>"
    js_src = 'const s = "<div>foo</div>";\n'
    csv_src = "id,label\n1,<b>Camera</b>\n"
    html_on_js = "<html><body><article><p>HTML page served with js suffix today.</p></article></body></html>"
    html_on_csv = "<html><body><article><p>HTML page served with csv suffix today.</p></article></body></html>"
    report_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE report [ <!ELEMENT report (#PCDATA)> ]>\n'
        '<?xml-stylesheet type="text/xsl" href="report.xsl"?>\n'
        "<!-- sample -->\n"
        "<report>data</report>\n"
        "<!--footer-->\n"
    )

    req_gh_js = "https://github.com/owner/repo/blob/main/app.js"
    raw_gh_js = "https://raw.githubusercontent.com/owner/repo/main/app.js"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r43-m2-a.xml": ("application/xml; charset=utf-8", m2_catalog_a.encode("utf-8")),
        "https://example.org/r43-m2-b.xml": ("application/xml; charset=utf-8", m2_catalog_b.encode("utf-8")),
        req_gh_js: ("application/javascript; charset=utf-8", js_src.encode("utf-8")),
        "https://example.org/r43-app.js": ("application/javascript; charset=utf-8", js_src.encode("utf-8")),
        "https://example.org/r43-data.csv": ("text/csv; charset=utf-8", csv_src.encode("utf-8")),
        "https://example.org/r43-extless-csv": ("text/csv; charset=utf-8", csv_src.encode("utf-8")),
        "https://example.org/r43-extless-js": ("application/javascript; charset=utf-8", js_src.encode("utf-8")),
        "https://example.org/r43-page.js": ("text/html; charset=utf-8", html_on_js.encode("utf-8")),
        "https://example.org/r43-page.csv": ("text/html; charset=utf-8", html_on_csv.encode("utf-8")),
        "https://example.org/r43-report-xml.xml": ("application/xml; charset=utf-8", report_xml.encode("utf-8")),
        "https://example.org/r43-report-plain.xml": ("text/plain; charset=utf-8", report_xml.encode("utf-8")),
    }
    pages[raw_gh_js] = ("application/javascript; charset=utf-8", js_src.encode("utf-8"))
    request_urls = [
        "https://example.org/r43-m2-a.xml",
        "https://example.org/r43-m2-b.xml",
        req_gh_js,
        "https://example.org/r43-app.js",
        "https://example.org/r43-data.csv",
        "https://example.org/r43-extless-csv",
        "https://example.org/r43-extless-js",
        "https://example.org/r43-page.js",
        "https://example.org/r43-page.csv",
        "https://example.org/r43-report-xml.xml",
        "https://example.org/r43-report-plain.xml",
    ]

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(request_urls, mode=mode)
            by_source = {r.metadata.source_url: r for r in results}

            for m2_url, expect_price in (
                ("https://example.org/r43-m2-a.xml", True),
                ("https://example.org/r43-m2-b.xml", False),
            ):
                m2_obj = by_source[m2_url]
                m2 = m2_obj.to_hermes_dict()
                assert m2_obj.error is None and "error" not in m2, (mode, m2_url, m2_obj)
                assert m2_obj.metadata.extraction_method == "xml_passthrough", (mode, m2_url, m2_obj.metadata)
                assert "<sku>SKU42</sku>" in m2["content"] and "## Untitled" not in m2["content"], (
                    mode,
                    m2_url,
                    m2,
                )
                if expect_price:
                    assert "<price>499</price>" in m2["content"], (mode, m2_url, m2)
                assert m2["raw_content"] == m2["content"], (mode, m2_url, m2)
                json.dumps(m2, ensure_ascii=False).encode("utf-8")

            for js_url in (req_gh_js, "https://example.org/r43-app.js", "https://example.org/r43-extless-js"):
                js_obj = by_source[js_url]
                js_res = js_obj.to_hermes_dict()
                assert js_obj.error is None and "error" not in js_res, (mode, js_url, js_obj)
                opener, body = _extract_fence_body(js_res["content"])
                assert opener == "```javascript" and body == js_src, (mode, js_url, js_res)
                if js_url == req_gh_js:
                    expected_final = req_gh_js if mode == "raw" else raw_gh_js
                    assert js_obj.metadata.final_url == expected_final, (mode, js_obj.metadata)
                assert js_res["raw_content"] == js_res["content"], (mode, js_url, js_res)
                json.dumps(js_res, ensure_ascii=False).encode("utf-8")

            for csv_url in ("https://example.org/r43-data.csv", "https://example.org/r43-extless-csv"):
                csv_obj = by_source[csv_url]
                csv_res = csv_obj.to_hermes_dict()
                assert csv_obj.error is None and "error" not in csv_res, (mode, csv_url, csv_obj)
                opener, body = _extract_fence_body(csv_res["content"])
                assert opener == "```csv" and body == csv_src, (mode, csv_url, csv_res)
                assert csv_res["raw_content"] == csv_res["content"], (mode, csv_url, csv_res)
                json.dumps(csv_res, ensure_ascii=False).encode("utf-8")

            for html_url, expected_phrase in (
                ("https://example.org/r43-page.js", "HTML page served with js suffix today."),
                ("https://example.org/r43-page.csv", "HTML page served with csv suffix today."),
            ):
                html_obj = by_source[html_url]
                html_res = html_obj.to_hermes_dict()
                assert html_obj.error is None and "error" not in html_res, (mode, html_url, html_obj)
                assert expected_phrase in html_res["content"], (mode, html_url, html_res)
                assert "<html>" not in html_res["content"] and "```" not in html_res["content"], (
                    mode,
                    html_url,
                    html_res,
                )
                assert html_res["raw_content"] == html_res["content"], (mode, html_url, html_res)
                json.dumps(html_res, ensure_ascii=False).encode("utf-8")

            for xml_url in (
                "https://example.org/r43-report-xml.xml",
                "https://example.org/r43-report-plain.xml",
            ):
                xml_obj = by_source[xml_url]
                xml_res = xml_obj.to_hermes_dict()
                assert xml_obj.error is None and "error" not in xml_res, (mode, xml_url, xml_obj)
                assert xml_obj.metadata.extraction_method == "xml_passthrough", (mode, xml_url, xml_obj.metadata)
                assert '<?xml-stylesheet type="text/xsl" href="report.xsl"?>' in xml_res["content"], (
                    mode,
                    xml_url,
                    xml_res,
                )
                assert "<!-- sample -->" in xml_res["content"], (mode, xml_url, xml_res)
                assert "<report>data</report>" in xml_res["content"], (mode, xml_url, xml_res)
                assert "<!--footer-->" in xml_res["content"], (mode, xml_url, xml_res)
                assert "<!DOCTYPE" not in xml_res["content"], (mode, xml_url, xml_res)
                assert xml_res["raw_content"] == xml_res["content"], (mode, xml_url, xml_res)
                json.dumps(xml_res, ensure_ascii=False).encode("utf-8")


async def test_round43_html_end_to_end() -> None:
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r43-wrap-right": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                b"<p>Lead paragraph with right wrapper: <code>a</code><span><code>b</code><code>c</code></span> here.</p>"
                b"<p>Tail paragraph with enough words for trafilatura to keep the whole article.</p>"
                b"</article></body></html>"
            ),
        ),
        "https://example.org/r43-wrap-left": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                b"<p>Lead paragraph with left wrapper: <span><code>a</code><code>b</code></span><code>c</code> here.</p>"
                b"<p>Tail paragraph with enough words for trafilatura to keep the whole article.</p>"
                b"</article></body></html>"
            ),
        ),
        "https://example.org/r43-link-tilde": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                b'<p>Guide text.</p><a href="/guide">~~~</a><p>After it.</p>'
                b"</article></body></html>"
            ),
        ),
        "https://example.org/r43-img-tilde": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                b'<p><img src="a.png" alt="steps"></p><p>~~~</p><p>After it.</p>'
                b"</article></body></html>"
            ),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for wrap_url in (
                "https://example.org/r43-wrap-right",
                "https://example.org/r43-wrap-left",
            ):
                res = by_url[wrap_url].to_hermes_dict()
                assert "error" not in res and res["raw_content"] == res["content"], (mode, wrap_url, res)
                assert "`abc`" in res["content"] and "``" not in res["content"], (mode, wrap_url, res)
                json.dumps(res, ensure_ascii=False).encode("utf-8")

            link_res = by_url["https://example.org/r43-link-tilde"].to_hermes_dict()
            assert "error" not in link_res and link_res["raw_content"] == link_res["content"], (mode, link_res)
            assert any(
                link_md in link_res["content"]
                for link_md in ("[~~~](https://example.org/guide)", r"[\~\~\~](https://example.org/guide)")
            ), (mode, link_res)
            link_segs = _iter_markdown_segments(link_res["content"])
            assert any("After it." in chunk for kind, chunk in link_segs if kind == "prose"), (mode, link_segs)
            assert not any("After it." in chunk for kind, chunk in link_segs if kind == "fence"), (mode, link_segs)
            json.dumps(link_res, ensure_ascii=False).encode("utf-8")

            img_res = by_url["https://example.org/r43-img-tilde"].to_hermes_dict()
            assert "error" not in img_res and img_res["raw_content"] == img_res["content"], (mode, img_res)
            if mode in ("auto", "article"):
                assert not _analyze_fences(img_res["content"])[1], (mode, img_res["content"])
                img_segs = _iter_markdown_segments(img_res["content"])
                assert any("After it." in chunk for kind, chunk in img_segs if kind == "prose"), (mode, img_segs)
                assert not any("After it." in chunk for kind, chunk in img_segs if kind == "fence"), (mode, img_segs)
            json.dumps(img_res, ensure_ascii=False).encode("utf-8")


async def test_round44_end_to_end() -> None:
    pi_xml = '<?xml-stylesheet href="style.xsl" type="text/xsl"?>\n<report>data</report>'
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r44-m1.xml": ("application/xml; charset=utf-8", pi_xml.encode("utf-8")),
        "https://example.org/r44-m1-plain.xml": ("text/plain; charset=utf-8", pi_xml.encode("utf-8")),
        "https://example.org/r44-m2-cat.xml": (
            "application/xml; charset=utf-8",
            b"<feed><entry><title>Camera</title><category><sku>SKU42</sku></category></entry></feed>",
        ),
        "https://example.org/r44-m2-src.xml": (
            "application/xml; charset=utf-8",
            b"<feed><entry><title>Camera</title><source><sku>SKU42</sku></source></entry></feed>",
        ),
        "https://example.org/r44-m2-id.xml": (
            "application/xml; charset=utf-8",
            b"<feed><entry><title>Camera</title><id><sku>SKU42</sku></id></entry></feed>",
        ),
        "https://example.org/r44-m3-del": (
            "text/html; charset=utf-8",
            b"<html><body><article><p><del>~~~</del></p><p>After it.</p></article></body></html>",
        ),
        "https://example.org/r44-m3-s": (
            "text/html; charset=utf-8",
            b"<html><body><article><p><s>~</s></p><p>After it.</p></article></body></html>",
        ),
        "https://example.org/r44-m4-ws": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                b"<p><code>a</code><span><code>b</code><em> </em><code>c</code></span></p>"
                b"<p>Following text explains this example with clear instructions.</p>"
                b"</article></body></html>"
            ),
        ),
        "https://example.org/r44-m5-child-code": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                b"<p><code><span>print</span></code><code><span>(42)</span></code></p>"
                b"<p>Following text explains this example with clear instructions.</p>"
                b"</article></body></html>"
            ),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for m1_url in (
                "https://example.org/r44-m1.xml",
                "https://example.org/r44-m1-plain.xml",
            ):
                m1_obj = by_url[m1_url]
                m1 = m1_obj.to_hermes_dict()
                assert m1_obj.error is None and "error" not in m1, (mode, m1_url, m1_obj)
                assert m1_obj.metadata.extraction_method == "xml_passthrough", (mode, m1_url, m1_obj.metadata)
                assert '<?xml-stylesheet href="style.xsl" type="text/xsl"?>' in m1["content"], (
                    mode,
                    m1_url,
                    m1,
                )
                assert "<report>data</report>" in m1["content"] and m1["raw_content"] == m1["content"], (
                    mode,
                    m1_url,
                    m1,
                )
                json.dumps(m1, ensure_ascii=False).encode("utf-8")

            for m2_url in (
                "https://example.org/r44-m2-cat.xml",
                "https://example.org/r44-m2-src.xml",
                "https://example.org/r44-m2-id.xml",
            ):
                m2_obj = by_url[m2_url]
                m2 = m2_obj.to_hermes_dict()
                assert m2_obj.error is None and "error" not in m2, (mode, m2_url, m2_obj)
                assert m2_obj.metadata.extraction_method == "xml_passthrough", (mode, m2_url, m2_obj.metadata)
                assert "SKU42" in m2["content"] and m2["raw_content"] == m2["content"], (mode, m2_url, m2)
                json.dumps(m2, ensure_ascii=False).encode("utf-8")

            for m3_url in (
                "https://example.org/r44-m3-del",
                "https://example.org/r44-m3-s",
            ):
                m3 = by_url[m3_url].to_hermes_dict()
                assert "error" not in m3 and m3["raw_content"] == m3["content"], (mode, m3_url, m3)
                assert _analyze_fences(m3["content"]) == (0, False), (mode, m3_url, m3["content"])
                segs = _iter_markdown_segments(m3["content"])
                assert any("After it." in chunk for kind, chunk in segs if kind == "prose"), (
                    mode,
                    m3_url,
                    segs,
                )
                json.dumps(m3, ensure_ascii=False).encode("utf-8")

            m4 = by_url["https://example.org/r44-m4-ws"].to_hermes_dict()
            assert "error" not in m4 and m4["raw_content"] == m4["content"], (mode, m4)
            assert "`ab` `c`" in m4["content"], (mode, m4)
            json.dumps(m4, ensure_ascii=False).encode("utf-8")

            m5 = by_url["https://example.org/r44-m5-child-code"].to_hermes_dict()
            assert "error" not in m5 and m5["raw_content"] == m5["content"], (mode, m5)
            assert "`print(42)`" in m5["content"], (mode, m5)
            json.dumps(m5, ensure_ascii=False).encode("utf-8")


async def test_round45_end_to_end() -> None:
    filler = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction retains every paragraph, inline code span, and formatted "
        b"price update cleanly without dropping surrounding prose or short examples.</p>"
    )
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r45-m1-del": (
            "text/html; charset=utf-8",
            b"<html><body><article><p>~<del>100</del> 99 USD</p><p>After it.</p></article></body></html>",
        ),
        "https://example.org/r45-m1-span-s": (
            "text/html; charset=utf-8",
            b"<html><body><article><p><span>~</span><s>10</s></p><p>After it.</p></article></body></html>",
        ),
        "https://example.org/r45-m2-nested-strike": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                + filler
                + b"<p><del><s>old</s> price</del> reduced</p><p>After it.</p>"
                + filler
                + b"</article></body></html>"
            ),
        ),
        "https://example.org/r45-m3-source.xml": (
            "application/xml; charset=utf-8",
            b"<feed><entry><title>Camera</title><source>WAREHOUSE42</source></entry></feed>",
        ),
        "https://example.org/r45-m3-author.xml": (
            "application/xml; charset=utf-8",
            b"<feed><entry><title>Camera</title><author>WAREHOUSE42</author></entry></feed>",
        ),
        "https://example.org/r45-m3-contrib.xml": (
            "application/xml; charset=utf-8",
            b"<feed><entry><title>Camera</title><contributor>WAREHOUSE42</contributor></entry></feed>",
        ),
        "https://example.org/r45-m3-author-tail.xml": (
            "application/xml; charset=utf-8",
            b"<feed><entry><title>Camera</title><author><name>Jane</name>WAREHOUSE42</author></entry></feed>",
        ),
        "https://example.org/r45-m3-entry-text.xml": (
            "application/xml; charset=utf-8",
            b"<feed><entry><title>Camera</title>WAREHOUSE42</entry></feed>",
        ),
        "https://example.org/r45-m4-kbd-empty": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                + filler
                + b"<p>Shortcut: <code>a</code><kbd></kbd><code>b</code> works cleanly.</p>"
                + filler
                + b"</article></body></html>"
            ),
        ),
        "https://example.org/r45-m4-samp": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                + filler
                + b"<p>Output: <code>a</code><samp>b</samp> works cleanly.</p>"
                + filler
                + b"</article></body></html>"
            ),
        ),
        "https://example.org/r45-m4-kbd-plus": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                + filler
                + b"<p>Shortcut: <code>a</code><kbd>+</kbd><code>b</code> works cleanly.</p>"
                + filler
                + b"</article></body></html>"
            ),
        ),
        "https://example.org/r45-m4-zwsp": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                + filler
                + b"<p>Value: <code>a</code>&#x200b;<code>b</code> works cleanly.</p>"
                + filler
                + b"</article></body></html>"
            ),
        ),
        "https://example.org/r45-m5-anchor-plain": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                + filler
                + b"<p><code>a</code><span><code>b</code><a> </a><code>c</code></span></p>"
                + filler
                + b"</article></body></html>"
            ),
        ),
        "https://example.org/r45-m5-anchor-href": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                + filler
                + b'<p><code>a</code><span><code>b</code><a href="/x"> </a><code>c</code></span></p>'
                + filler
                + b"</article></body></html>"
            ),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for m1_url in (
                "https://example.org/r45-m1-del",
                "https://example.org/r45-m1-span-s",
            ):
                m1 = by_url[m1_url].to_hermes_dict()
                assert "error" not in m1 and m1["raw_content"] == m1["content"], (mode, m1_url, m1)
                assert _analyze_fences(m1["content"]) == (0, False), (mode, m1_url, m1["content"])
                segs = _iter_markdown_segments(m1["content"])
                assert any("After it." in chunk for kind, chunk in segs if kind == "prose"), (
                    mode,
                    m1_url,
                    segs,
                )
                assert not any("After it." in chunk for kind, chunk in segs if kind == "fence"), (
                    mode,
                    m1_url,
                    segs,
                )
                json.dumps(m1, ensure_ascii=False).encode("utf-8")

            m2 = by_url["https://example.org/r45-m2-nested-strike"].to_hermes_dict()
            assert "error" not in m2 and m2["raw_content"] == m2["content"], (mode, m2)
            assert _analyze_fences(m2["content"]) == (0, False), (mode, m2["content"])
            assert "~~old price~~ reduced" in m2["content"], (mode, m2)
            assert "~~~~" not in m2["content"] and "~~old~~" not in m2["content"], (mode, m2)
            json.dumps(m2, ensure_ascii=False).encode("utf-8")

            for m3_url in (
                "https://example.org/r45-m3-source.xml",
                "https://example.org/r45-m3-author.xml",
                "https://example.org/r45-m3-contrib.xml",
                "https://example.org/r45-m3-author-tail.xml",
                "https://example.org/r45-m3-entry-text.xml",
            ):
                m3_obj = by_url[m3_url]
                m3 = m3_obj.to_hermes_dict()
                assert m3_obj.error is None and "error" not in m3, (mode, m3_url, m3_obj)
                assert m3_obj.metadata.extraction_method == "xml_passthrough", (mode, m3_url, m3_obj.metadata)
                assert "WAREHOUSE42" in m3["content"] and m3["raw_content"] == m3["content"], (
                    mode,
                    m3_url,
                    m3,
                )
                json.dumps(m3, ensure_ascii=False).encode("utf-8")

            for m4_url, expected in (
                ("https://example.org/r45-m4-kbd-empty", "`ab`"),
                ("https://example.org/r45-m4-samp", "`ab`"),
                ("https://example.org/r45-m4-kbd-plus", "`a+b`"),
                ("https://example.org/r45-m4-zwsp", "`ab`"),
            ):
                m4 = by_url[m4_url].to_hermes_dict()
                assert "error" not in m4 and m4["raw_content"] == m4["content"], (mode, m4_url, m4)
                assert expected in m4["content"], (mode, m4_url, m4)
                json.dumps(m4, ensure_ascii=False).encode("utf-8")

            for m5_url in (
                "https://example.org/r45-m5-anchor-plain",
                "https://example.org/r45-m5-anchor-href",
            ):
                m5 = by_url[m5_url].to_hermes_dict()
                assert "error" not in m5 and m5["raw_content"] == m5["content"], (mode, m5_url, m5)
                assert "`ab` `c`" in m5["content"], (mode, m5_url, m5)
                json.dumps(m5, ensure_ascii=False).encode("utf-8")


async def test_round46_end_to_end() -> None:
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r46-m1-code": (
            "text/html; charset=utf-8",
            b"<html><body><article><p>~<code></code><del>100</del> 99 USD</p><p>After it.</p></article></body></html>",
        ),
        "https://example.org/r46-m1-kbd": (
            "text/html; charset=utf-8",
            b"<html><body><article><p>~<kbd></kbd><del>100</del> 99 USD</p><p>After it.</p></article></body></html>",
        ),
        "https://example.org/r46-m1-img": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                b'<p>~<del><img src="old.png" alt="100"></del> 99 USD</p><p>After it.</p>'
                b"</article></body></html>"
            ),
        ),
        "https://example.org/r46-m1-multi": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                b"<p>~~~<span>~</span><del>100</del> 99 USD</p><p>After it.</p>"
                b"</article></body></html>"
            ),
        ),
        "https://example.org/r46-m2-time": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                b"<p>Schedule: <time><code>09</code></time><code>:30</code> sharp.</p>"
                b"</article></body></html>"
            ),
        ),
        "https://example.org/r46-m2-label": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                b"<p>Keys: <label><kbd>a</kbd></label><code>b</code> ready.</p>"
                b"</article></body></html>"
            ),
        ),
        "https://example.org/r46-m2-output": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                b"<p>Price: <output><del>old</del></output><del>price</del> now 10 USD.</p>"
                b"</article></body></html>"
            ),
        ),
        "https://example.org/r46-m3-samp-br": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                b"<p>Sample: <samp>a<br>~~~<br>b</samp> done.</p><p>After.</p>"
                b"</article></body></html>"
            ),
        ),
        "https://example.org/r46-m3-kbd-zwsp": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                b"<p>Key: <kbd>a`&#x200b;`b</kbd> done.</p>"
                b"</article></body></html>"
            ),
        ),
        "https://example.org/r46-m4-b-code": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                b"<p>X: <code>a</code><b><code></code></b><code>b</code> end.</p>"
                b"</article></body></html>"
            ),
        ),
        "https://example.org/r46-m4-a-code": (
            "text/html; charset=utf-8",
            (
                b"<html><body><article>"
                b'<p>X: <code>a</code><a href="/x"><code></code></a><code>b</code> end.</p>'
                b"</article></body></html>"
            ),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for m1_url in (
                "https://example.org/r46-m1-code",
                "https://example.org/r46-m1-kbd",
                "https://example.org/r46-m1-img",
                "https://example.org/r46-m1-multi",
            ):
                m1 = by_url[m1_url].to_hermes_dict()
                assert "error" not in m1 and m1["raw_content"] == m1["content"], (mode, m1_url, m1)
                assert _analyze_fences(m1["content"]) == (0, False), (mode, m1_url, m1["content"])
                segs = _iter_markdown_segments(m1["content"])
                assert any("After it." in chunk for kind, chunk in segs if kind == "prose"), (
                    mode,
                    m1_url,
                    segs,
                )
                assert not any("After it." in chunk for kind, chunk in segs if kind == "fence"), (
                    mode,
                    m1_url,
                    segs,
                )
                if m1_url == "https://example.org/r46-m1-img":
                    assert "~~99 USD~~" not in m1["content"] and "99 USD~~" not in m1["content"], (
                        mode,
                        m1,
                    )
                    assert "~~100~~" in m1["content"] or "~~![100]" in m1["content"], (mode, m1)
                json.dumps(m1, ensure_ascii=False).encode("utf-8")

            for m2_url, expected in (
                ("https://example.org/r46-m2-time", "`09:30`"),
                ("https://example.org/r46-m2-label", "`ab`"),
                ("https://example.org/r46-m2-output", "~~oldprice~~"),
            ):
                m2 = by_url[m2_url].to_hermes_dict()
                assert "error" not in m2 and m2["raw_content"] == m2["content"], (mode, m2_url, m2)
                assert expected in m2["content"], (mode, m2_url, m2)
                assert "``" not in m2["content"] and "~~~~" not in m2["content"], (mode, m2_url, m2)
                json.dumps(m2, ensure_ascii=False).encode("utf-8")

            m3_br = by_url["https://example.org/r46-m3-samp-br"].to_hermes_dict()
            assert "error" not in m3_br and m3_br["raw_content"] == m3_br["content"], (mode, m3_br)
            assert _analyze_fences(m3_br["content"]) == (0, False), (mode, m3_br["content"])
            br_segs = _iter_markdown_segments(m3_br["content"])
            assert any("After." in chunk for kind, chunk in br_segs if kind == "prose"), (mode, br_segs)
            assert not any("After." in chunk for kind, chunk in br_segs if kind == "fence"), (mode, br_segs)
            json.dumps(m3_br, ensure_ascii=False).encode("utf-8")

            m3_zwsp = by_url["https://example.org/r46-m3-kbd-zwsp"].to_hermes_dict()
            assert "error" not in m3_zwsp and m3_zwsp["raw_content"] == m3_zwsp["content"], (mode, m3_zwsp)
            assert "\u200b" not in m3_zwsp["content"], (mode, m3_zwsp)
            assert any(
                tok in m3_zwsp["content"] for tok in ("```a``b```", "``` a``b ```")
            ), (mode, m3_zwsp)
            json.dumps(m3_zwsp, ensure_ascii=False).encode("utf-8")

            for m4_url in (
                "https://example.org/r46-m4-b-code",
                "https://example.org/r46-m4-a-code",
            ):
                m4 = by_url[m4_url].to_hermes_dict()
                assert "error" not in m4 and m4["raw_content"] == m4["content"], (mode, m4_url, m4)
                assert "`ab`" in m4["content"] and "``" not in m4["content"], (mode, m4_url, m4)
                assert "[](" not in m4["content"], (mode, m4_url, m4)
                json.dumps(m4, ensure_ascii=False).encode("utf-8")


async def test_round47_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, inline code span, semantic timestamp, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph is a normal sentence about examples and use cases.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r47-m1-trail": (
            "text/html; charset=utf-8",
            _page(b"<p>~~~&#x200b;~<del>100</del> 99 USD</p>"),
        ),
        "https://example.org/r47-m1-lead": (
            "text/html; charset=utf-8",
            _page(b"<p><del>100</del>~&#x200b;~~ 99 USD</p>"),
        ),
        "https://example.org/r47-m2-del-time": (
            "text/html; charset=utf-8",
            _page(b"<p><del><time>09:30</time></del> 10:30</p>"),
        ),
        "https://example.org/r47-m2-s-output": (
            "text/html; charset=utf-8",
            _page(b"<p><s><output>100</output></s> 99 USD</p>"),
        ),
        "https://example.org/r47-m2-a-time": (
            "text/html; charset=utf-8",
            _page(b'<p><a href="/x"><time>09:30</time></a> 10:30</p>'),
        ),
        "https://example.org/r47-m3-del-zwsp": (
            "text/html; charset=utf-8",
            _page(b"<p><del><code>&#x200b;</code></del> 99 USD</p>"),
        ),
        "https://example.org/r47-m3-b-zwsp": (
            "text/html; charset=utf-8",
            _page(b"<p><code>a</code><b><code>&#x200b;</code></b><code>b</code></p>"),
        ),
        "https://example.org/r47-m4-img-alt": (
            "text/html; charset=utf-8",
            _page(b'<p><del><img src="old.png" alt="100"></del> 99 USD</p>'),
        ),
        "https://example.org/r47-m4-img-empty": (
            "text/html; charset=utf-8",
            _page(b'<p>~<del><img src="old.png" alt=""></del> 99 USD</p>'),
        ),
        "https://example.org/r47-m5-del-code": (
            "text/html; charset=utf-8",
            _page(b"<p><del><code> old</code></del> 99 USD</p>"),
        ),
        "https://example.org/r47-m5-del-span": (
            "text/html; charset=utf-8",
            _page(b"<p><del><span> old</span></del> 99 USD</p>"),
        ),
        "https://example.org/r47-m5-b-code": (
            "text/html; charset=utf-8",
            _page(b"<p><b><code> x</code></b> <code>b</code></p>"),
        ),
        "https://example.org/r47-m5-del-nbsp": (
            "text/html; charset=utf-8",
            _page(b"<p><del><code> left&amp;nbsp;old</code></del> 99 USD</p>"),
        ),
        "https://example.org/r47-m6-time": (
            "text/html; charset=utf-8",
            _page(b"<p><code>a</code><time>09:30</time><code>b</code></p>"),
        ),
        "https://example.org/r47-m6-label": (
            "text/html; charset=utf-8",
            _page(b"<p><code>a</code><label> and </label><code>b</code></p>"),
        ),
        "https://example.org/r47-m6-output": (
            "text/html; charset=utf-8",
            _page(b"<p><code>a</code><output> = </output><code>b</code></p>"),
        ),
        "https://example.org/r47-m6-ruby": (
            "text/html; charset=utf-8",
            _page(b"<p><code>a</code><ruby><code>x</code><rt>ex</rt></ruby><code>b</code></p>"),
        ),
        "https://example.org/r47-m6-button": (
            "text/html; charset=utf-8",
            _page(b"<p><code>a</code><button>Copy</button><code>b</code></p>"),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for m1_url in ("https://example.org/r47-m1-trail", "https://example.org/r47-m1-lead"):
                m1 = by_url[m1_url].to_hermes_dict()
                assert "error" not in m1 and m1["raw_content"] == m1["content"], (mode, m1_url, m1)
                assert _analyze_fences(m1["content"]) == (0, False), (mode, m1_url, m1["content"])
                segs = _iter_markdown_segments(m1["content"])
                assert any(
                    "Following paragraph is a normal sentence" in chunk for kind, chunk in segs if kind == "prose"
                ), (mode, m1_url, segs)
                assert not any(
                    "Following paragraph is a normal sentence" in chunk for kind, chunk in segs if kind == "fence"
                ), (mode, m1_url, segs)
                assert "~~100~~" in m1["content"], (mode, m1_url, m1)
                assert "~~99 USD~~" not in m1["content"] and "99 USD~~" not in m1["content"], (mode, m1_url, m1)
                json.dumps(m1, ensure_ascii=False).encode("utf-8")

            m2_dt = by_url["https://example.org/r47-m2-del-time"].to_hermes_dict()
            assert "error" not in m2_dt and m2_dt["raw_content"] == m2_dt["content"], (mode, m2_dt)
            assert "~~09:30~~" in m2_dt["content"] and "~~~~" not in m2_dt["content"], (mode, m2_dt)
            assert "~~10:30~~" not in m2_dt["content"] and "10:30~~" not in m2_dt["content"], (mode, m2_dt)
            json.dumps(m2_dt, ensure_ascii=False).encode("utf-8")

            m2_so = by_url["https://example.org/r47-m2-s-output"].to_hermes_dict()
            assert "error" not in m2_so and m2_so["raw_content"] == m2_so["content"], (mode, m2_so)
            assert "~~100~~" in m2_so["content"] and "~~~~" not in m2_so["content"], (mode, m2_so)
            assert "~~99 USD~~" not in m2_so["content"] and "99 USD~~" not in m2_so["content"], (mode, m2_so)
            json.dumps(m2_so, ensure_ascii=False).encode("utf-8")

            m2_at = by_url["https://example.org/r47-m2-a-time"].to_hermes_dict()
            assert "error" not in m2_at and m2_at["raw_content"] == m2_at["content"], (mode, m2_at)
            assert "[09:30](https://example.org/x)" in m2_at["content"] and "[](" not in m2_at["content"], (
                mode,
                m2_at,
            )
            json.dumps(m2_at, ensure_ascii=False).encode("utf-8")

            m3_dz = by_url["https://example.org/r47-m3-del-zwsp"].to_hermes_dict()
            assert "error" not in m3_dz and m3_dz["raw_content"] == m3_dz["content"], (mode, m3_dz)
            assert "99 USD" in m3_dz["content"] and "~~~~" not in m3_dz["content"], (mode, m3_dz)
            assert "~~99 USD~~" not in m3_dz["content"] and "99 USD~~" not in m3_dz["content"], (mode, m3_dz)
            json.dumps(m3_dz, ensure_ascii=False).encode("utf-8")

            m3_bz = by_url["https://example.org/r47-m3-b-zwsp"].to_hermes_dict()
            assert "error" not in m3_bz and m3_bz["raw_content"] == m3_bz["content"], (mode, m3_bz)
            assert "`ab`" in m3_bz["content"] and "****" not in m3_bz["content"], (mode, m3_bz)
            json.dumps(m3_bz, ensure_ascii=False).encode("utf-8")

            for m4_url in ("https://example.org/r47-m4-img-alt", "https://example.org/r47-m4-img-empty"):
                m4 = by_url[m4_url].to_hermes_dict()
                assert "error" not in m4 and m4["raw_content"] == m4["content"], (mode, m4_url, m4)
                assert _analyze_fences(m4["content"]) == (0, False), (mode, m4_url, m4["content"])
                assert "~~99 USD~~" not in m4["content"] and "99 USD~~" not in m4["content"], (mode, m4_url, m4)
                segs = _iter_markdown_segments(m4["content"])
                assert any(
                    "Following paragraph is a normal sentence" in chunk for kind, chunk in segs if kind == "prose"
                ), (mode, m4_url, segs)
                json.dumps(m4, ensure_ascii=False).encode("utf-8")

            for m5_url, expected in (
                ("https://example.org/r47-m5-del-code", "~~`old`~~"),
                ("https://example.org/r47-m5-del-span", "~~old~~"),
                ("https://example.org/r47-m5-b-code", "**`x`** `b`"),
                ("https://example.org/r47-m5-del-nbsp", "~~`left&nbsp;old`~~"),
            ):
                m5 = by_url[m5_url].to_hermes_dict()
                assert "error" not in m5 and m5["raw_content"] == m5["content"], (mode, m5_url, m5)
                assert expected in m5["content"], (mode, m5_url, m5)
                without_expected = m5["content"].replace(expected, "", 1)
                assert "~~ " not in without_expected and "** " not in without_expected, (
                    mode,
                    m5_url,
                    m5,
                )
                for ch in ("\u200a", "\u205f", "\u200b"):
                    assert ch not in m5["content"], (mode, m5_url, ch, m5)
                json.dumps(m5, ensure_ascii=False).encode("utf-8")

            for m6_url, expected in (
                ("https://example.org/r47-m6-time", "`a`09:30`b`"),
                ("https://example.org/r47-m6-label", "`a` and `b`"),
                ("https://example.org/r47-m6-output", "`a` = `b`"),
                ("https://example.org/r47-m6-ruby", "`ax`ex`b`"),
            ):
                m6 = by_url[m6_url].to_hermes_dict()
                assert "error" not in m6 and m6["raw_content"] == m6["content"], (mode, m6_url, m6)
                assert expected in m6["content"], (mode, m6_url, m6)
                json.dumps(m6, ensure_ascii=False).encode("utf-8")

            m6_btn = by_url["https://example.org/r47-m6-button"].to_hermes_dict()
            assert "error" not in m6_btn and m6_btn["raw_content"] == m6_btn["content"], (mode, m6_btn)
            assert "`a``b`" not in m6_btn["content"], (mode, m6_btn)
            json.dumps(m6_btn, ensure_ascii=False).encode("utf-8")


async def test_round48_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, inline code span, semantic timestamp, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph is a normal sentence about examples and use cases.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    ruby_body = "<p><code>a</code><ruby>漢<rt><code>kan</code></rt></ruby><code>b</code></p>".encode()
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/r48-m1-input": (
            "text/html; charset=utf-8",
            _page(b'<p>~<input type="hidden"><del>100</del> 99 USD</p>'),
        ),
        "https://example.org/r48-m1-audio": (
            "text/html; charset=utf-8",
            _page(b"<p>~<audio></audio><del>100</del> 99 USD</p>"),
        ),
        "https://example.org/r48-m1-span-input": (
            "text/html; charset=utf-8",
            _page(b"<p>~<span><input></span><del>100</del> 99 USD</p>"),
        ),
        "https://example.org/r48-m1-after": (
            "text/html; charset=utf-8",
            _page(b'<p><del>100</del><input type="hidden">~~~ 99 USD</p>'),
        ),
        "https://example.org/r48-m2-picture": (
            "text/html; charset=utf-8",
            _page(b'<p><del><picture><source srcset="i.webp"><img src="i.png" alt="100"></picture></del> 99 USD</p>'),
        ),
        "https://example.org/r48-m2-figure": (
            "text/html; charset=utf-8",
            # Round 86 H2: <figure> closes <p> in HTML5, so wrap <del><figure> in <div>.
            _page(b'<div><del><figure><img src="i.png" alt="100"></figure></del> 99 USD</div>'),
        ),
        "https://example.org/r48-m3-nbsp": (
            "text/html; charset=utf-8",
            _page(b"<p><del><code>100&#x200b;&nbsp;</code></del>99 USD</p>"),
        ),
        "https://example.org/r48-m3-right": (
            "text/html; charset=utf-8",
            _page(b"<p><del><code>100</code></del>99 USD</p>"),
        ),
        "https://example.org/r48-m3-left": (
            "text/html; charset=utf-8",
            _page(b"<p>99<del><code>100</code></del> USD</p>"),
        ),
        "https://example.org/r48-m3-punct": (
            "text/html; charset=utf-8",
            _page(b"<p><del>100.</del>99 USD</p>"),
        ),
        "https://example.org/r48-m3-bold": (
            "text/html; charset=utf-8",
            _page(b"<p><b><code>100</code></b>99 USD</p>"),
        ),
        "https://example.org/r48-m3-ctrl": (
            "text/html; charset=utf-8",
            _page(b"<p><del>100</del>99 USD</p>"),
        ),
        "https://example.org/r48-m4-ruby-long": (
            "text/html; charset=utf-8",
            _page(ruby_body),
        ),
        "https://example.org/r48-m4-ruby-short": (
            "text/html; charset=utf-8",
            b"<html><body><article>" + ruby_body + b"</article></body></html>",
        ),
        "https://example.org/r48-l1-label": (
            "text/html; charset=utf-8",
            _page(b'<p><code>a</code><label for="">SearchUI</label><code>b</code></p>'),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for m1_url in (
                "https://example.org/r48-m1-input",
                "https://example.org/r48-m1-audio",
                "https://example.org/r48-m1-span-input",
                "https://example.org/r48-m1-after",
            ):
                m1 = by_url[m1_url].to_hermes_dict()
                assert "error" not in m1 and m1["raw_content"] == m1["content"], (mode, m1_url, m1)
                assert _analyze_fences(m1["content"]) == (0, False), (mode, m1_url, m1["content"])
                segs = _iter_markdown_segments(m1["content"])
                assert any(
                    "Following paragraph is a normal sentence" in chunk for kind, chunk in segs if kind == "prose"
                ), (mode, m1_url, segs)
                assert not any(
                    "Following paragraph is a normal sentence" in chunk for kind, chunk in segs if kind == "fence"
                ), (mode, m1_url, segs)
                assert "~~100~~" in m1["content"], (mode, m1_url, m1)
                assert "~~99 USD~~" not in m1["content"] and "99 USD~~" not in m1["content"], (mode, m1_url, m1)
                json.dumps(m1, ensure_ascii=False).encode("utf-8")

            for m2_url in (
                "https://example.org/r48-m2-picture",
                "https://example.org/r48-m2-figure",
            ):
                m2 = by_url[m2_url].to_hermes_dict()
                assert "error" not in m2 and m2["raw_content"] == m2["content"], (mode, m2_url, m2)
                assert _analyze_fences(m2["content"]) == (0, False), (mode, m2_url, m2["content"])
                if mode in ("article", "auto"):
                    assert "~~100~~" in m2["content"], (mode, m2_url, m2)
                else:
                    assert "~~![100]" in m2["content"], (mode, m2_url, m2)
                assert "~~99 USD~~" not in m2["content"] and "99 USD~~" not in m2["content"], (mode, m2_url, m2)
                json.dumps(m2, ensure_ascii=False).encode("utf-8")

            for m3_url, expected in (
                ("https://example.org/r48-m3-nbsp", "~~`100`~~\xa099 USD"),
                ("https://example.org/r48-m3-right", "~~`100`~~ 99 USD"),
                ("https://example.org/r48-m3-left", "99 ~~`100`~~ USD"),
                ("https://example.org/r48-m3-punct", "~~100.~~ 99 USD"),
                ("https://example.org/r48-m3-bold", "**`100`** 99 USD"),
                ("https://example.org/r48-m3-ctrl", "~~100~~99 USD"),
            ):
                m3 = by_url[m3_url].to_hermes_dict()
                assert "error" not in m3 and m3["raw_content"] == m3["content"], (mode, m3_url, m3)
                assert expected in m3["content"], (mode, m3_url, m3)
                if m3_url in ("https://example.org/r48-m3-nbsp", "https://example.org/r48-m3-right"):
                    assert "~~`100`~~99 USD" not in m3["content"], (mode, m3_url, m3)
                json.dumps(m3, ensure_ascii=False).encode("utf-8")

            for m4_url in (
                "https://example.org/r48-m4-ruby-long",
                "https://example.org/r48-m4-ruby-short",
            ):
                m4 = by_url[m4_url].to_hermes_dict()
                assert "error" not in m4 and m4["raw_content"] == m4["content"], (mode, m4_url, m4)
                assert "`a`漢`kanb`" in m4["content"] and "``" not in m4["content"], (mode, m4_url, m4)
                json.dumps(m4, ensure_ascii=False).encode("utf-8")

            l1 = by_url["https://example.org/r48-l1-label"].to_hermes_dict()
            assert "error" not in l1 and l1["raw_content"] == l1["content"], (mode, l1)
            assert "``" not in l1["content"], (mode, l1)
            if mode in ("article", "auto"):
                assert "SearchUI" not in l1["content"], (mode, l1)
            json.dumps(l1, ensure_ascii=False).encode("utf-8")


async def test_round49_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, inline code span, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r49-m1-src": (
            "text/html; charset=utf-8",
            _page(b'<p>~<del><video src="v.mp4"></video></del> 99 USD</p>'),
        ),
        "https://example.org/a/r49-m1-poster": (
            "text/html; charset=utf-8",
            _page(b'<p>~<del><video poster="p.jpg"></video></del> 99 USD</p>'),
        ),
        "https://example.org/a/r49-m2-empty-src": (
            "text/html; charset=utf-8",
            _page(b'<p>~<video><source src=""><source src="v.mp4"></video><del>100</del> 99 USD</p>'),
        ),
        "https://example.org/a/r49-m2-poster-src": (
            "text/html; charset=utf-8",
            _page(b'<p><video poster="poster.jpg" src="v.mp4">Watch</video></p>'),
        ),
        "https://example.org/a/r49-m2-unsafe-poster": (
            "text/html; charset=utf-8",
            _page(b'<p><video poster="javascript:alert(1)" src="v.mp4">Watch</video></p>'),
        ),
        "https://example.org/a/r49-m3-right": (
            "text/html; charset=utf-8",
            _page(b"<p><del><code>100</code>\n</del>99 USD</p>"),
        ),
        "https://example.org/a/r49-m3-left": (
            "text/html; charset=utf-8",
            _page(b"<p>99<del>\n<code>100</code></del> USD</p>"),
        ),
        "https://example.org/a/r49-m3-punct": (
            "text/html; charset=utf-8",
            _page(b"<p><del>100.\n</del>99 USD</p>"),
        ),
        "https://example.org/a/r49-m4-link-bold": (
            "text/html; charset=utf-8",
            _page(b'<p><a href="/buy">100</a><b>.99</b> USD</p>'),
        ),
        "https://example.org/a/r49-m4-bold-link": (
            "text/html; charset=utf-8",
            _page(b'<p><b>100.</b><a href="/buy">99</a> USD</p>'),
        ),
        "https://example.org/a/r49-m5-fig": (
            "text/html; charset=utf-8",
            # Round 86 H2: <figure> closes <p> in HTML5, so wrap <del><figure> in <div>.
            _page(b'<div><del><figure><img src="i.png" alt="100"><figcaption>old</figcaption></figure></del> 99 USD</div>'),
        ),
        "https://example.org/a/r49-m5-fig-rev": (
            "text/html; charset=utf-8",
            _page(b'<div><del><figure><figcaption>old</figcaption><img src="i.png" alt="100"></figure></del> 99 USD</div>'),
        ),
        "https://example.org/a/r49-h1-img": (
            "text/html; charset=utf-8",
            b'<html><body><article><h1>100<img src="i.png" alt=""><b>.99</b> USD</h1>' + intro + b"</article></body></html>",
        ),
        "https://example.org/a/r49-td-video": (
            "text/html; charset=utf-8",
            _page(b'<table><tr><th>H</th></tr><tr><td>100<video src="v.mp4"></video><b>.99</b> USD</td></tr></table>'),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for m1_url, expected_abs in (
                ("https://example.org/a/r49-m1-src", "https://example.org/a/v.mp4"),
                ("https://example.org/a/r49-m1-poster", "https://example.org/a/p.jpg"),
            ):
                m1 = by_url[m1_url].to_hermes_dict()
                assert "error" not in m1 and m1["raw_content"] == m1["content"], (mode, m1_url, m1)
                assert _analyze_fences(m1["content"])[1] is False, (mode, m1_url, m1["content"])
                segs = _iter_markdown_segments(m1["content"])
                assert any("Following paragraph." in chunk for kind, chunk in segs if kind == "prose"), (
                    mode,
                    m1_url,
                    segs,
                )
                assert not any("Following paragraph." in chunk for kind, chunk in segs if kind == "fence"), (
                    mode,
                    m1_url,
                    segs,
                )
                if mode in ("full", "raw"):
                    assert expected_abs in m1["content"], (mode, m1_url, m1)
                json.dumps(m1, ensure_ascii=False).encode("utf-8")

            m2_empty = by_url["https://example.org/a/r49-m2-empty-src"].to_hermes_dict()
            assert "error" not in m2_empty and m2_empty["raw_content"] == m2_empty["content"], (mode, m2_empty)
            assert _analyze_fences(m2_empty["content"])[1] is False, (mode, m2_empty["content"])
            segs = _iter_markdown_segments(m2_empty["content"])
            assert any("Following paragraph." in chunk for kind, chunk in segs if kind == "prose"), (mode, segs)
            json.dumps(m2_empty, ensure_ascii=False).encode("utf-8")

            m2_ps = by_url["https://example.org/a/r49-m2-poster-src"].to_hermes_dict()
            assert "error" not in m2_ps and m2_ps["raw_content"] == m2_ps["content"], (mode, m2_ps)
            assert _analyze_fences(m2_ps["content"])[1] is False, (mode, m2_ps["content"])
            if mode in ("full", "raw"):
                assert "https://example.org/a/poster.jpg" in m2_ps["content"], (mode, m2_ps)
                assert "https://example.org/a/v.mp4" in m2_ps["content"], (mode, m2_ps)
            json.dumps(m2_ps, ensure_ascii=False).encode("utf-8")

            m2_bad = by_url["https://example.org/a/r49-m2-unsafe-poster"].to_hermes_dict()
            assert "error" not in m2_bad and m2_bad["raw_content"] == m2_bad["content"], (mode, m2_bad)
            assert "javascript:" not in m2_bad["content"], (mode, m2_bad)
            assert _analyze_fences(m2_bad["content"])[1] is False, (mode, m2_bad["content"])
            if mode in ("full", "raw"):
                assert "https://example.org/a/v.mp4" in m2_bad["content"], (mode, m2_bad)
            json.dumps(m2_bad, ensure_ascii=False).encode("utf-8")

            for m3_url, forbidden in (
                ("https://example.org/a/r49-m3-right", "~~`100`~~99"),
                ("https://example.org/a/r49-m3-left", "99~~`100`~~"),
                ("https://example.org/a/r49-m3-punct", "~~100.~~99"),
            ):
                m3 = by_url[m3_url].to_hermes_dict()
                assert "error" not in m3 and m3["raw_content"] == m3["content"], (mode, m3_url, m3)
                assert _analyze_fences(m3["content"])[1] is False, (mode, m3_url, m3["content"])
                assert forbidden not in m3["content"], (mode, m3_url, m3)
                json.dumps(m3, ensure_ascii=False).encode("utf-8")

            for m4_url, expected in (
                ("https://example.org/a/r49-m4-link-bold", "[100](https://example.org/buy)**.99** USD"),
                ("https://example.org/a/r49-m4-bold-link", "**100.**[99](https://example.org/buy) USD"),
            ):
                m4 = by_url[m4_url].to_hermes_dict()
                assert "error" not in m4 and m4["raw_content"] == m4["content"], (mode, m4_url, m4)
                assert _analyze_fences(m4["content"])[1] is False, (mode, m4_url, m4["content"])
                assert expected in m4["content"], (mode, m4_url, m4)
                json.dumps(m4, ensure_ascii=False).encode("utf-8")

            for m5_url in (
                "https://example.org/a/r49-m5-fig",
                "https://example.org/a/r49-m5-fig-rev",
            ):
                m5 = by_url[m5_url].to_hermes_dict()
                assert "error" not in m5 and m5["raw_content"] == m5["content"], (mode, m5_url, m5)
                assert _analyze_fences(m5["content"])[1] is False, (mode, m5_url, m5["content"])
                assert "~~99 USD~~" not in m5["content"] and "99 USD~~" not in m5["content"], (mode, m5_url, m5)
                assert " 99 USD" in m5["content"], (mode, m5_url, m5)
                assert "100old" not in m5["content"] and "old100" not in m5["content"], (mode, m5_url, m5)
                if mode in ("full", "raw"):
                    assert "\n\nold" not in m5["content"] and "old\n\n" not in m5["content"], (
                        mode,
                        m5_url,
                        m5,
                    )
                json.dumps(m5, ensure_ascii=False).encode("utf-8")

            for inline_url in (
                "https://example.org/a/r49-h1-img",
                "https://example.org/a/r49-td-video",
            ):
                res = by_url[inline_url].to_hermes_dict()
                assert "error" not in res and res["raw_content"] == res["content"], (mode, inline_url, res)
                assert _analyze_fences(res["content"])[1] is False, (mode, inline_url, res["content"])
                assert "100**.99**" not in res["content"], (mode, inline_url, res)
                assert "100 **.99** USD" in res["content"], (mode, inline_url, res)
                json.dumps(res, ensure_ascii=False).encode("utf-8")


async def test_round50_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    rss_paren_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<rss version="2.0"><channel><title>Round 50 Feed</title>'
        b"<link>https://example.org/</link>"
        b"<item><title>Video</title>"
        b"<link>https://example.org/a/Part)1.mp4</link>"
        b"<description>Clip description.</description>"
        b"</item></channel></rss>"
    )
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r50-m1-custom": (
            "text/html; charset=utf-8",
            _page(b"<p>~<price-tag><del>100</del></price-tag> 99 USD</p>"),
        ),
        "https://example.org/a/r50-m1-audio": (
            "text/html; charset=utf-8",
            _page(b"<p>~<audio><del>100</del></audio> 99 USD</p>"),
        ),
        "https://example.org/a/r50-m1-video": (
            "text/html; charset=utf-8",
            _page(b"<p>~<video><del>100</del></video> 99 USD</p>"),
        ),
        "https://example.org/a/r50-m2-del": (
            "text/html; charset=utf-8",
            _page(b"<p><del>100<br><br>old</del> 99 USD</p>"),
        ),
        "https://example.org/a/r50-m2-link": (
            "text/html; charset=utf-8",
            _page(b'<p><a href="/buy">100<br><br>old</a> 99 USD</p>'),
        ),
        "https://example.org/a/r50-m3-p": (
            "text/html; charset=utf-8",
            # Round 86 H2: nested <p> inside <video> closes an outer <p> in HTML5, so wrap <video> in <div>.
            _page(b'<div><video src="v.mp4"><p>Watch</p></video></div>'),
        ),
        "https://example.org/a/r50-m3-nested-a": (
            "text/html; charset=utf-8",
            _page(b'<p><video src="v.mp4">Download <a href="fallback.mov">here</a></video></p>'),
        ),
        "https://example.org/a/r50-m3-strike": (
            "text/html; charset=utf-8",
            _page(b'<p><video src="v.mp4">100<del>.99</del> USD</video></p>'),
        ),
        "https://example.org/a/r50-m4-html": (
            "text/html; charset=utf-8",
            _page(
                b'<p>Downloads include <a href="Part)1.mp4">Link</a>, '
                b'<img src="Img)1.png" alt="Pic">, '
                b'<video src="Part)1.mp4" poster="Poster)1.jpg">Watch</video>, '
                b'and <a href="Part(1).pdf">Balanced</a> for offline reading.</p>'
            ),
        ),
        "https://example.org/a/r50-m4-rss.xml": (
            "application/rss+xml; charset=utf-8",
            rss_paren_xml,
        ),
        "https://example.org/a/r50-m5-two-fig": (
            "text/html; charset=utf-8",
            # Round 86 H2: <figure> closes <p> in HTML5, so wrap <del><figure> in <div>.
            _page(b"<div><del><figure><figcaption>100</figcaption></figure><figure><figcaption>200</figcaption></figure></del> 99 USD</div>"),
        ),
        "https://example.org/a/r50-m5-text-fig": (
            "text/html; charset=utf-8",
            _page(b"<div><del>100<figure><figcaption>old</figcaption></figure></del> 99 USD</div>"),
        ),
        "https://example.org/a/r50-m6-table": (
            "text/html; charset=utf-8",
            _page(b"<table><caption>Rates</caption><tr><th>Plan</th><th>Cost</th></tr><tr><td>A</td><td>19</td></tr></table>"),
        ),
        "https://example.org/a/r50-m7-ol": (
            "text/html; charset=utf-8",
            _page(b'<ol start="3"><li>First</li><li>Second</li></ol>'),
        ),
        "https://example.org/a/r50-l1-bold": (
            "text/html; charset=utf-8",
            _page(b"<p><b>100</b><strong>99</strong> USD</p>"),
        ),
        "https://example.org/a/r50-l1-italic": (
            "text/html; charset=utf-8",
            _page(b"<p><em>100</em><i>99</i> USD</p>"),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes and hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            for m1_url in (
                "https://example.org/a/r50-m1-custom",
                "https://example.org/a/r50-m1-audio",
                "https://example.org/a/r50-m1-video",
            ):
                m1 = by_url[m1_url].to_hermes_dict()["content"]
                segs = _iter_markdown_segments(m1)
                assert any("Following paragraph." in chunk for kind, chunk in segs if kind == "prose"), (
                    mode,
                    m1_url,
                    segs,
                )
                assert not any("Following paragraph." in chunk for kind, chunk in segs if kind == "fence"), (
                    mode,
                    m1_url,
                    segs,
                )

            m2_del = by_url["https://example.org/a/r50-m2-del"].to_hermes_dict()["content"]
            assert "100\n\nold" not in m2_del, (mode, m2_del)
            m2_link = by_url["https://example.org/a/r50-m2-link"].to_hermes_dict()["content"]
            assert "100\n\nold" not in m2_link, (mode, m2_link)

            if mode in ("full", "raw"):
                m3_p = by_url["https://example.org/a/r50-m3-p"].to_hermes_dict()["content"]
                assert "[Watch](https://example.org/a/v.mp4)" in m3_p, (mode, m3_p)
                m3_na = by_url["https://example.org/a/r50-m3-nested-a"].to_hermes_dict()["content"]
                assert "[Download here](https://example.org/a/v.mp4)" in m3_na, (mode, m3_na)
                m3_st = by_url["https://example.org/a/r50-m3-strike"].to_hermes_dict()["content"]
                assert "[100 ~~.99~~ USD](https://example.org/a/v.mp4)" in m3_st, (mode, m3_st)

            m4_html = by_url["https://example.org/a/r50-m4-html"].to_hermes_dict()["content"]
            assert "[Link](<https://example.org/a/Part)1.mp4>)" in m4_html, (mode, m4_html)
            assert "[Balanced](https://example.org/a/Part(1).pdf)" in m4_html, (mode, m4_html)
            if mode in ("full", "raw"):
                assert "![Pic](<https://example.org/a/Img)1.png>)" in m4_html, (mode, m4_html)
                assert "[![Watch](<https://example.org/a/Poster)1.jpg>)](<https://example.org/a/Part)1.mp4>)" in m4_html, (
                    mode,
                    m4_html,
                )

            m4_rss = by_url["https://example.org/a/r50-m4-rss.xml"].to_hermes_dict()["content"]
            assert "[Video](<https://example.org/a/Part)1.mp4>)" in m4_rss, (mode, m4_rss)

            m5_two = by_url["https://example.org/a/r50-m5-two-fig"].to_hermes_dict()["content"]
            assert "100200" not in m5_two, (mode, m5_two)
            if mode in ("full", "raw"):
                assert "~~100 200~~" in m5_two, (mode, m5_two)
            m5_tf = by_url["https://example.org/a/r50-m5-text-fig"].to_hermes_dict()["content"]
            assert "100old" not in m5_tf, (mode, m5_tf)
            if mode in ("full", "raw"):
                assert "~~100 old~~" in m5_tf, (mode, m5_tf)

            m6_tbl = by_url["https://example.org/a/r50-m6-table"].to_hermes_dict()["content"]
            assert "Rates" in m6_tbl and "| Rates" not in m6_tbl, (mode, m6_tbl)
            seps = re.findall(r"^\|[ -]+\|[ -]+\|$", m6_tbl, re.MULTILINE)
            assert len(seps) == 1 and "---" in seps[0], (mode, m6_tbl, seps)
            assert m6_tbl.index("| Plan | Cost |") < m6_tbl.index(seps[0]) < m6_tbl.index("| A | 19 |"), (
                mode,
                m6_tbl,
            )

            if mode in ("full", "raw"):
                m7_ol = by_url["https://example.org/a/r50-m7-ol"].to_hermes_dict()["content"]
                assert "3. First" in m7_ol and "4. Second" in m7_ol, (mode, m7_ol)

            l1_b = by_url["https://example.org/a/r50-l1-bold"].to_hermes_dict()["content"]
            assert "**100****99**" not in l1_b, (mode, l1_b)
            l1_i = by_url["https://example.org/a/r50-l1-italic"].to_hermes_dict()["content"]
            assert "*100**99*" not in l1_i, (mode, l1_i)


async def test_round51_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r51-m1-a-video": (
            "text/html; charset=utf-8",
            _page(b'<p>~<a href="watch"><video src="v.mp4"></video></a><del>100</del> 99 USD</p>'),
        ),
        "https://example.org/a/r51-m4-caption": (
            "text/html; charset=utf-8",
            _page(b"<table><caption>Rates</caption><tr><th>Plan</th><th>Fee</th></tr><tr><td>A</td><td>19</td></tr></table>"),
        ),
        "https://example.org/a/r51-m5-uneven": (
            "text/html; charset=utf-8",
            _page(b"<table><tr><th>Plan</th></tr><tr><td>Standard</td><td>19 USD</td></tr></table>"),
        ),
        "https://example.org/a/r51-m5-rowspan": (
            "text/html; charset=utf-8",
            _page(
                b"<table><tr><th>Tier</th><th>Price</th></tr>"
                b'<tr><td rowspan="2">Pro</td><td>19 USD</td></tr>'
                b"<tr><td>29 USD</td></tr></table>"
            ),
        ),
        "https://example.org/a/r51-m6-link-br": (
            "text/html; charset=utf-8",
            _page(b'<p>See <a href="plan.pdf">Options<br>1. Standard</a> details.</p>'),
        ),
        "https://example.org/a/r51-m6-del-br": (
            "text/html; charset=utf-8",
            _page(b"<p><del>old<br>- price</del> 99 USD</p>"),
        ),
        "https://example.org/a/r51-m7-bracket": (
            "text/html; charset=utf-8",
            _page(b'<p>Read <a href="page.pdf">1] Documentation</a> here.</p>'),
        ),
        "https://example.org/a/r51-m7-img-alt": (
            "text/html; charset=utf-8",
            _page(b'<p>Preview <img src="i.png" alt="A]B"> here.</p>'),
        ),
        "https://example.org/a/r51-m7-title": (
            "text/html; charset=utf-8",
            _page(b'<p>Read <a href="page.pdf" title="Line1\n\nLine2">Doc</a> here.</p>'),
        ),
        "https://example.org/a/r51-m7-backslash": (
            "text/html; charset=utf-8",
            _page(b'<p>Open <a href="page.pdf">Path\\</a> here.</p>'),
        ),
        "https://example.org/a/r51-m8-nested-fig": (
            "text/html; charset=utf-8",
            # Round 86 H2: <figure> closes <p> in HTML5, so wrap <del><span><figure> in <div>.
            _page(
                b"<div><del><span><figure><figcaption>100</figcaption></figure></span>"
                b"<span><figure><figcaption>200</figcaption></figure></span></del> 99 USD</div>"
            ),
        ),
        "https://example.org/a/r51-m9-ol-sup": (
            "text/html; charset=utf-8",
            _page('<ol start="²"><li>First</li></ol>'.encode()),
        ),
        "https://example.org/a/r51-m9-colspan-sup": (
            "text/html; charset=utf-8",
            _page('<table><tr><td colspan="²">One</td></tr></table>'.encode()),
        ),
        "https://example.org/a/r51-l1-ol-value": (
            "text/html; charset=utf-8",
            _page(b'<ol start="3"><li>three</li><li value="7">seven</li><li>eight</li></ol>'),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "full", "article", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes and hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            m1 = by_url["https://example.org/a/r51-m1-a-video"].to_hermes_dict()["content"]
            segs = _iter_markdown_segments(m1)
            assert any("Following paragraph." in chunk for kind, chunk in segs if kind == "prose"), (mode, segs)
            assert not any("Following paragraph." in chunk for kind, chunk in segs if kind == "fence"), (mode, segs)
            if mode in ("full", "raw"):
                assert "https://example.org/a/v.mp4" in m1 and "https://example.org/a/watch" in m1, (mode, m1)

            m4 = by_url["https://example.org/a/r51-m4-caption"].to_hermes_dict()["content"]
            assert "Rates" in m4 and "| Rates" not in m4, (mode, m4)
            m4_seps = re.findall(r"^\|[ -]+\|[ -]+\|$", m4, re.MULTILINE)
            assert len(m4_seps) == 1 and "---" in m4_seps[0], (mode, m4, m4_seps)
            assert m4.index("| Plan | Fee |") < m4.index(m4_seps[0]) < m4.index("| A | 19 |"), (mode, m4)

            m5_u = by_url["https://example.org/a/r51-m5-uneven"].to_hermes_dict()["content"]
            assert "19 USD" in m5_u and "| Plan |  |" in m5_u, (mode, m5_u)
            assert "| Standard | 19 USD |" in m5_u, (mode, m5_u)
            assert len(re.findall(r"^\|[ -]+\|[ -]+\|$", m5_u, re.MULTILINE)) == 1, (mode, m5_u)

            m5_r = by_url["https://example.org/a/r51-m5-rowspan"].to_hermes_dict()["content"]
            assert "|  | 29 USD |" in m5_r, (mode, m5_r)

            m6_l = by_url["https://example.org/a/r51-m6-link-br"].to_hermes_dict()["content"]
            assert "\n1. Standard" not in m6_l, (mode, m6_l)
            m6_d = by_url["https://example.org/a/r51-m6-del-br"].to_hermes_dict()["content"]
            assert "\n- price" not in m6_d, (mode, m6_d)

            m7_br = by_url["https://example.org/a/r51-m7-bracket"].to_hermes_dict()["content"]
            assert r"[1\] Documentation](https://example.org/a/page.pdf)" in m7_br, (mode, m7_br)
            m7_img = by_url["https://example.org/a/r51-m7-img-alt"].to_hermes_dict()["content"]
            if mode in ("full", "raw"):
                assert r"![A\]B](https://example.org/a/i.png)" in m7_img, (mode, m7_img)
            m7_t = by_url["https://example.org/a/r51-m7-title"].to_hermes_dict()["content"]
            if mode in ("full", "raw"):
                assert '"Line1 Line2"' in m7_t, (mode, m7_t)
            m7_bs = by_url["https://example.org/a/r51-m7-backslash"].to_hermes_dict()["content"]
            assert r"[Path\\](https://example.org/a/page.pdf)" in m7_bs, (mode, m7_bs)

            m8 = by_url["https://example.org/a/r51-m8-nested-fig"].to_hermes_dict()["content"]
            assert "~~100 200~~" in m8 and "100200" not in m8, (mode, m8)

            l1_ol = by_url["https://example.org/a/r51-l1-ol-value"].to_hermes_dict()["content"]
            if mode in ("full", "raw"):
                assert "3. three" in l1_ol and "7. seven" in l1_ol and "8. eight" in l1_ol, (mode, l1_ol)


async def test_round52_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    def _span_table(rowspan_val: bytes) -> bytes:
        return (
            b"<table><thead><tr><th>Plan</th><th>Price</th></tr></thead>"
            b'<tbody><tr><td rowspan="'
            + rowspan_val
            + b'">Pro</td><td>12 USD</td></tr>'
            b"<tr><td>19 USD</td></tr></tbody>"
            b"<tbody><tr><td>Other</td><td>20 USD</td></tr></tbody></table>"
        )

    wide_cells = b'<td colspan="100">x</td>' * 10
    big_zero_one = b"0" * 5000 + b"1"
    big_neg_five = b"-0" + b"0" * 5000 + b"5"
    big_nines = b"9" * 5000

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r52-m1-rs0": (
            "text/html; charset=utf-8",
            _page(_span_table(b"0")),
        ),
        "https://example.org/a/r52-m1-rs5": (
            "text/html; charset=utf-8",
            _page(_span_table(b"5")),
        ),
        "https://example.org/a/r52-m2-split-ol": (
            "text/html; charset=utf-8",
            _page(b'<p>Read <a href="plan">Cost<br><span>1</span>. Basic</a> today.</p>'),
        ),
        "https://example.org/a/r52-m3-tbl-delim": (
            "text/html; charset=utf-8",
            _page(b'<p>Read <a href="plan">Cost | Plan<br>--- | ---<br>10 | Basic</a> today.</p>'),
        ),
        "https://example.org/a/r52-m4-bang-a": (
            "text/html; charset=utf-8",
            _page(b'<p>New!<a href="plan">Read more</a> today.</p>'),
        ),
        "https://example.org/a/r52-m4-bang-video": (
            "text/html; charset=utf-8",
            _page(b'<p>New!<a href="plan"><video src="v.mp4"></video></a> today.</p>'),
        ),
        "https://example.org/a/r52-m4-bang-video-short": (
            "text/html; charset=utf-8",
            b'<html><body><article><p>New!<a href="plan"><video src="v.mp4"></video></a> today.</p></article></body></html>',
        ),
        "https://example.org/a/r52-m4-bang-img": (
            "text/html; charset=utf-8",
            _page(b'<p>New!<img src="i.png" alt="Pic"> today.</p>'),
        ),
        "https://example.org/a/r52-m5-huge-ints": (
            "text/html; charset=utf-8",
            _page(
                b'<ol start="' + big_zero_one + b'">'
                b'<li value="' + big_neg_five + b'">First</li>'
                b'<li value="' + big_nines + b'">Second</li></ol>'
                b'<table><tr><td colspan="' + big_nines + b'" rowspan="' + big_nines + b'">19 USD</td></tr></table>'
            ),
        ),
        "https://example.org/a/r52-m7-wide": (
            "text/html; charset=utf-8",
            _page(
                b"<table><tr><th>Plan</th><th>Price</th></tr>"
                b"<tr>" + wide_cells + b"<td>19 USD</td></tr></table>"
            ),
        ),
        "https://example.org/a/r52-l1-bs": (
            "text/html; charset=utf-8",
            _page(b'<p>Open <a href="plan">Path\\<span>\\</span></a> today.</p>'),
        ),
        "https://example.org/a/r52-l2-poster-code": (
            "text/html; charset=utf-8",
            _page(b'<p>See <a href="plan"><video poster="i.jpg" src="v.mp4"><code>a]b</code></video></a> today.</p>'),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes and hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            for m1_url in ("https://example.org/a/r52-m1-rs0", "https://example.org/a/r52-m1-rs5"):
                m1 = by_url[m1_url].to_hermes_dict()["content"]
                assert "|  | 19 USD |" in m1 and "\n| 19 USD |" not in m1, (mode, m1_url, m1)
                assert "| Other | 20 USD |" in m1, (mode, m1_url, m1)
                other_line = next(ln for ln in m1.splitlines() if "Other" in ln)
                assert other_line.count("|") == 3, (mode, m1_url, other_line)

            m2 = by_url["https://example.org/a/r52-m2-split-ol"].to_hermes_dict()["content"]
            assert "\n1. Basic" not in m2 and "https://example.org/a/plan" in m2, (mode, m2)
            assert "[Cost 1. Basic](https://example.org/a/plan)" in m2, (mode, m2)

            m3 = by_url["https://example.org/a/r52-m3-tbl-delim"].to_hermes_dict()["content"]
            assert "\n--- | ---" not in m3 and "https://example.org/a/plan" in m3, (mode, m3)

            m4_a = by_url["https://example.org/a/r52-m4-bang-a"].to_hermes_dict()["content"]
            assert r"New\![Read more](https://example.org/a/plan)" in m4_a, (mode, m4_a)
            assert "New![Read more]" not in m4_a, (mode, m4_a)

            m4_v = by_url["https://example.org/a/r52-m4-bang-video"].to_hermes_dict()["content"]
            if mode in ("full", "raw"):
                assert r"New\![https://example.org/a/v.mp4](https://example.org/a/plan)" in m4_v, (mode, m4_v)
            else:
                assert "![" not in m4_v, (mode, m4_v)

            m4_vs = by_url["https://example.org/a/r52-m4-bang-video-short"].to_hermes_dict()["content"]
            if mode in ("auto", "full", "raw"):
                assert r"New\![https://example.org/a/v.mp4](https://example.org/a/plan)" in m4_vs, (mode, m4_vs)
            else:
                assert "![" not in m4_vs, (mode, m4_vs)

            if mode in ("full", "raw"):
                m4_i = by_url["https://example.org/a/r52-m4-bang-img"].to_hermes_dict()["content"]
                assert "New!![Pic](https://example.org/a/i.png)" in m4_i, (mode, m4_i)

            m5 = by_url["https://example.org/a/r52-m5-huge-ints"].to_hermes_dict()["content"]
            assert "First" in m5 and "19 USD" in m5, (mode, m5)

            m7 = by_url["https://example.org/a/r52-m7-wide"].to_hermes_dict()["content"]
            tbl_lines = [ln for ln in m7.splitlines() if ln.startswith("|")]
            assert len(tbl_lines) >= 3, (mode, tbl_lines)
            pipe_counts = [ln.count("|") for ln in tbl_lines]
            assert len(set(pipe_counts)) == 1, (mode, pipe_counts)
            assert "19 USD" in m7, (mode, m7[-200:])

            l1 = by_url["https://example.org/a/r52-l1-bs"].to_hermes_dict()["content"]
            assert r"[Path\\\\](https://example.org/a/plan)" in l1, (mode, l1)
            assert r"[Path\\\\\](https://example.org/a/plan)" not in l1, (mode, l1)

            if mode in ("full", "raw"):
                l2 = by_url["https://example.org/a/r52-l2-poster-code"].to_hermes_dict()["content"]
                assert "[![`a]b`](https://example.org/a/i.jpg)](https://example.org/a/plan)" in l2, (mode, l2)
                assert r"!\[`a]b`" not in l2, (mode, l2)


async def test_round53_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    def _tall_table(rowspan_val: bytes) -> bytes:
        rows = [
            f'<tr><td rowspan="{rowspan_val.decode()}">Pro</td><td>1 USD</td></tr>'.encode()
        ]
        rows.extend(f"<tr><td>{i} USD</td></tr>".encode() for i in range(2, 1002))
        return (
            b"<table><thead><tr><th>Plan</th><th>Price</th></tr></thead>"
            b"<tbody>"
            + b"".join(rows)
            + b"</tbody>"
            b"<tbody><tr><td>Other</td><td>FINAL</td></tr></tbody></table>"
        )

    rss_bs_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<rss version="2.0"><channel><title>Round 53 RSS</title>'
        b"<link>https://example.org/</link>"
        b"<item><title>Files C:\\</title>"
        b"<link>https://example.org/p</link>"
        b"<description>Clip.</description>"
        b"</item></channel></rss>"
    )
    atom_bs_xml = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<feed xmlns="http://www.w3.org/2005/Atom">'
        b"<title>Round 53 Atom</title>"
        b"<entry><title>Files C:\\</title>"
        b'<link rel="alternate" href="https://example.org/p"/>'
        b"<summary>Clip.</summary>"
        b"</entry></feed>"
    )

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r53-m1-ol": (
            "text/html; charset=utf-8",
            _page(b'<p>Read <a href="plan">Cost<br>\n<span>1</span>. Basic</a> today.</p>'),
        ),
        "https://example.org/a/r53-m1-tbl": (
            "text/html; charset=utf-8",
            _page(b'<p>Read <a href="plan">Cost | Plan<br>\n--- | ---<br>\n10 | Basic</a> today.</p>'),
        ),
        "https://example.org/a/r53-m2-q-wrap": (
            "text/html; charset=utf-8",
            _page(b'<p>New!<q><a href="plan">Read</a></q> today.</p>'),
        ),
        "https://example.org/a/r53-m2-q-before": (
            "text/html; charset=utf-8",
            _page(b'<p><q>New!</q><a href="plan">Read</a> today.</p>'),
        ),
        "https://example.org/a/r53-m2-label": (
            "text/html; charset=utf-8",
            _page(b'<p>New!<label><a href="plan">Read</a></label> today.</p>'),
        ),
        "https://example.org/a/r53-m3-rs0": (
            "text/html; charset=utf-8",
            _page(_tall_table(b"0")),
        ),
        "https://example.org/a/r53-m3-rs1001": (
            "text/html; charset=utf-8",
            _page(_tall_table(b"1001")),
        ),
        "https://example.org/a/r53-m4-overflow": (
            "text/html; charset=utf-8",
            _page(
                b"<table><tr><th>Plan</th><th>Price</th></tr>"
                b'<tr><td colspan="100">Pro</td>'
                b"<td><ul><li>19 USD</li><li>20 USD</li></ul></td></tr></table>"
            ),
        ),
        "https://example.org/a/r53-m4-normal": (
            "text/html; charset=utf-8",
            _page(
                b"<table><tr><th>List</th><th>Defs</th></tr>"
                b'<tr><td colspan="1"><ol><li>Alpha</li><li>Beta</li></ol></td>'
                b"<td><dl><dt>Term</dt><dd>Desc</dd></dl></td></tr></table>"
            ),
        ),
        "https://example.org/a/r53-l1-rss.xml": (
            "application/rss+xml; charset=utf-8",
            rss_bs_xml,
        ),
        "https://example.org/a/r53-l1-atom.xml": (
            "application/atom+xml; charset=utf-8",
            atom_bs_xml,
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes and hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            m1_ol = by_url["https://example.org/a/r53-m1-ol"].to_hermes_dict()["content"]
            assert "[Cost 1. Basic](https://example.org/a/plan)" in m1_ol, (mode, m1_ol)
            assert "\n1. Basic" not in m1_ol, (mode, m1_ol)

            m1_tbl = by_url["https://example.org/a/r53-m1-tbl"].to_hermes_dict()["content"]
            assert "https://example.org/a/plan" in m1_tbl and "\n--- | ---" not in m1_tbl, (mode, m1_tbl)

            for m2_url in (
                "https://example.org/a/r53-m2-q-wrap",
                "https://example.org/a/r53-m2-q-before",
                "https://example.org/a/r53-m2-label",
            ):
                m2 = by_url[m2_url].to_hermes_dict()["content"]
                assert "New![Read]" not in m2 and "https://example.org/a/plan" in m2, (mode, m2_url, m2)
            m2_qw = by_url["https://example.org/a/r53-m2-q-wrap"].to_hermes_dict()["content"]
            m2_qb = by_url["https://example.org/a/r53-m2-q-before"].to_hermes_dict()["content"]
            m2_lbl = by_url["https://example.org/a/r53-m2-label"].to_hermes_dict()["content"]
            assert r"New\![Read](https://example.org/a/plan)" in m2_lbl, (mode, m2_lbl)
            if mode in ("auto", "article"):
                assert r"New\![Read](https://example.org/a/plan)" in m2_qw, (mode, m2_qw)
                assert r"New\![Read](https://example.org/a/plan)" in m2_qb, (mode, m2_qb)
            else:
                assert 'New!"[Read](https://example.org/a/plan)"' in m2_qw, (mode, m2_qw)
                assert '"New!"[Read](https://example.org/a/plan)' in m2_qb, (mode, m2_qb)

            for m3_url in ("https://example.org/a/r53-m3-rs0", "https://example.org/a/r53-m3-rs1001"):
                m3 = by_url[m3_url].to_hermes_dict()["content"]
                assert "|  | 1001 USD |" in m3 and "\n| 1001 USD |" not in m3, (mode, m3_url, m3[-200:])
                assert "| Other | FINAL |" in m3, (mode, m3_url, m3[-200:])

            m4_ov = by_url["https://example.org/a/r53-m4-overflow"].to_hermes_dict()["content"]
            assert "19 USD" in m4_ov and "20 USD" in m4_ov, (mode, m4_ov[-200:])
            ov_lines = [ln for ln in m4_ov.splitlines() if ln.startswith("|")]
            assert len(ov_lines) >= 3 and len({ln.count("|") for ln in ov_lines}) == 1, (mode, ov_lines)

            m4_n = by_url["https://example.org/a/r53-m4-normal"].to_hermes_dict()["content"]
            for tok in ("Alpha", "Beta", "Term", "Desc"):
                assert tok in m4_n, (mode, tok, m4_n)

            for l1_url in (
                "https://example.org/a/r53-l1-rss.xml",
                "https://example.org/a/r53-l1-atom.xml",
            ):
                l1 = by_url[l1_url].to_hermes_dict()["content"]
                assert r"## [Files C:\\](https://example.org/p)" in l1, (mode, l1_url, l1)


async def test_round54_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r54-m1-ul": (
            "text/html; charset=utf-8",
            _page(b"<table><tr><th>Qty</th></tr><tr><td><ul><li>10<ul><li>20</li></ul><span>30</span></li></ul></td></tr></table>"),
        ),
        "https://example.org/a/r54-m1-ol": (
            "text/html; charset=utf-8",
            _page(b"<table><tr><th>Qty</th></tr><tr><td><ol><li>10<ol><li>20</li></ol><span>30</span></li></ol></td></tr></table>"),
        ),
        "https://example.org/a/r54-m1-dl": (
            "text/html; charset=utf-8",
            _page(b"<table><tr><th>Qty</th></tr><tr><td><dl><dt>10</dt><dd>20</dd></dl><span>30</span></td></tr></table>"),
        ),
        "https://example.org/a/r54-m2-article": (
            "text/html; charset=utf-8",
            _page(b'<div>New!<article>\n</article><a href="plan">Read</a> today.</div>'),
        ),
        "https://example.org/a/r54-m2-h3": (
            "text/html; charset=utf-8",
            _page(b'<div>New!<h3></h3><a href="plan">Read</a> today.</div>'),
        ),
        "https://example.org/a/r54-m2-div": (
            "text/html; charset=utf-8",
            _page(b'<div>New!<div> </div><a href="plan">Read</a> today.</div>'),
        ),
        "https://example.org/a/r54-m2-pbr": (
            "text/html; charset=utf-8",
            _page(b'<div>New!<p><br></p><a href="plan">Read</a> today.</div>'),
        ),
        "https://example.org/a/r54-m2-span-empty": (
            "text/html; charset=utf-8",
            _page(b'<div>New!<span></span><a href="plan">Read</a> today.</div>'),
        ),
        "https://example.org/a/r54-m2-img-ctrl": (
            "text/html; charset=utf-8",
            _page(b'<p>New!<img src="i.png" alt="Pic"> today.</p>'),
        ),
        "https://example.org/a/r54-m3-br-progress": (
            "text/html; charset=utf-8",
            _page(b'<p>Read <a href="plan">Cost<br>\n<progress value="5" max="10">50%</progress>1. Basic</a> today.</p>'),
        ),
        "https://example.org/a/r54-m3-br-audio": (
            "text/html; charset=utf-8",
            _page(b'<p>Read <a href="plan">Cost<br>\n<audio></audio>1. Basic</a> today.</p>'),
        ),
        "https://example.org/a/r54-m3-br-video": (
            "text/html; charset=utf-8",
            _page(b'<p>Read <a href="plan">Cost<br>\n<video></video>1. Basic</a> today.</p>'),
        ),
        "https://example.org/a/r54-m3-br-label": (
            "text/html; charset=utf-8",
            _page(b'<p>Read <a href="plan">Cost<br>\n<label for="x">ok</label>1. Basic</a> today.</p>'),
        ),
        "https://example.org/a/r54-m3-bs-label": (
            "text/html; charset=utf-8",
            _page(b'<p>Read <a href="plan">Files C:\\<label for="x">ok</label></a> today.</p>'),
        ),
        "https://example.org/a/r54-m3-bs-progress": (
            "text/html; charset=utf-8",
            _page(b'<p>Read <a href="plan">Files C:\\<progress value="5" max="10">50%</progress></a> today.</p>'),
        ),
        "https://example.org/a/r54-m3-bs-audio": (
            "text/html; charset=utf-8",
            _page(b'<p>Read <a href="plan">Files C:\\<audio></audio></a> today.</p>'),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes and hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            for m1_url in (
                "https://example.org/a/r54-m1-ul",
                "https://example.org/a/r54-m1-ol",
                "https://example.org/a/r54-m1-dl",
            ):
                m1 = by_url[m1_url].to_hermes_dict()["content"]
                assert "2030" not in m1, (mode, m1_url, m1)
                for num in ("10", "20", "30"):
                    assert re.search(rf"\b{num}\b", m1), (mode, m1_url, num, m1)

            for m2_url in (
                "https://example.org/a/r54-m2-article",
                "https://example.org/a/r54-m2-h3",
                "https://example.org/a/r54-m2-div",
                "https://example.org/a/r54-m2-pbr",
            ):
                m2 = by_url[m2_url].to_hermes_dict()["content"]
                assert "New![Read]" not in m2, (mode, m2_url, m2)
                assert re.search(r"New\\?!\s*(?:###\s*)?\[Read\]\(https://example\.org/a/plan\)", m2), (
                    mode,
                    m2_url,
                    m2,
                )

            m2_span = by_url["https://example.org/a/r54-m2-span-empty"].to_hermes_dict()["content"]
            assert r"New\![Read](https://example.org/a/plan)" in m2_span, (mode, m2_span)

            if mode in ("full", "raw"):
                m2_img = by_url["https://example.org/a/r54-m2-img-ctrl"].to_hermes_dict()["content"]
                assert "New!![Pic](https://example.org/a/i.png)" in m2_img, (mode, m2_img)

            for m3_url in (
                "https://example.org/a/r54-m3-br-progress",
                "https://example.org/a/r54-m3-br-audio",
                "https://example.org/a/r54-m3-br-video",
                "https://example.org/a/r54-m3-br-label",
            ):
                m3 = by_url[m3_url].to_hermes_dict()["content"]
                assert "\n1. Basic" not in m3, (mode, m3_url, m3)
                assert re.search(r"\[Cost[^\]]*1\. Basic\]\(https://example\.org/a/plan\)", m3), (
                    mode,
                    m3_url,
                    m3,
                )

            for m3_url in (
                "https://example.org/a/r54-m3-bs-label",
                "https://example.org/a/r54-m3-bs-progress",
                "https://example.org/a/r54-m3-bs-audio",
            ):
                m3 = by_url[m3_url].to_hermes_dict()["content"]
                if mode in ("auto", "article") or m3_url.endswith("audio"):
                    assert r"[Files C:\\](https://example.org/a/plan)" in m3, (mode, m3_url, m3)
                else:
                    assert re.search(r"\[Files C:\\[^\]]+\]\(https://example\.org/a/plan\)", m3), (
                        mode,
                        m3_url,
                        m3,
                    )


async def test_round55_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r55-m1-div-pbr": (
            "text/html; charset=utf-8",
            _page(b"<div>10<p><br></p>20 USD</div>"),
        ),
        "https://example.org/a/r55-m1-div-ws": (
            "text/html; charset=utf-8",
            _page(b"<div>10<div> </div>20</div>"),
        ),
        "https://example.org/a/r55-m1-td-div": (
            "text/html; charset=utf-8",
            _page(b"<table><tr><th>Qty</th></tr><tr><td>10<div></div>20</td></tr></table>"),
        ),
        "https://example.org/a/r55-m1-td-pbr": (
            "text/html; charset=utf-8",
            _page(b"<table><tr><th>Qty</th></tr><tr><td>10<p><br></p>20 USD</td></tr></table>"),
        ),
        "https://example.org/a/r55-m2-ul": (
            "text/html; charset=utf-8",
            _page(b"<ul><li>10<ul><li>20</li></ul><span>30</span></li></ul>"),
        ),
        "https://example.org/a/r55-m2-ol": (
            "text/html; charset=utf-8",
            _page(b"<ol><li>10<ol><li>20</li></ol><span>30</span></li></ol>"),
        ),
        "https://example.org/a/r55-m3-pipe": (
            "text/html; charset=utf-8",
            _page(b'<table><tr><th>Link</th><th>Price</th></tr><tr><td><a href="plan?a=b|c">abc</a></td><td>99 USD</td></tr></table>'),
        ),
        "https://example.org/a/r55-m3-sp-pipe": (
            "text/html; charset=utf-8",
            _page(b'<table><tr><th>Link</th><th>Price</th></tr><tr><td><a href="plan?a=b |c">abc</a></td><td>99 USD</td></tr></table>'),
        ),
        "https://example.org/a/r55-m3-pct-pipe": (
            "text/html; charset=utf-8",
            _page(b'<table><tr><th>Link</th><th>Price</th></tr><tr><td><a href="plan?a=b%7Cc">abc</a></td><td>99 USD</td></tr></table>'),
        ),
        "https://example.org/a/r55-m4-ol": (
            "text/html; charset=utf-8",
            _page(b"<ol><li>First</li><li></li><li>Third</li></ol>"),
        ),
        "https://example.org/a/r55-m4-ul": (
            "text/html; charset=utf-8",
            _page(b"<ul><li>First</li><li></li><li>Third</li></ul>"),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes and hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            for m1_url, expect_usd in (
                ("https://example.org/a/r55-m1-div-pbr", True),
                ("https://example.org/a/r55-m1-div-ws", False),
                ("https://example.org/a/r55-m1-td-div", False),
                ("https://example.org/a/r55-m1-td-pbr", True),
            ):
                m1 = by_url[m1_url].to_hermes_dict()["content"]
                assert "1020" not in m1, (mode, m1_url, m1)
                assert re.search(r"\b10\b", m1) and re.search(r"\b20\b", m1), (mode, m1_url, m1)
                if expect_usd:
                    assert "20 USD" in m1, (mode, m1_url, m1)

            for m2_url in ("https://example.org/a/r55-m2-ul", "https://example.org/a/r55-m2-ol"):
                m2 = by_url[m2_url].to_hermes_dict()["content"]
                assert re.search(r"20\n\n[ \t]*30", m2), (mode, m2_url, m2)

            for m3_url, stage1_link, stage2_link in (
                (
                    "https://example.org/a/r55-m3-pipe",
                    "[abc](https://example.org/a/plan?a=b%7Cc)",
                    "[abc](https://example.org/a/plan?a=b%7Cc)",
                ),
                (
                    "https://example.org/a/r55-m3-sp-pipe",
                    "[abc](https://example.org/a/plan?a=b%20%7Cc)",
                    "[abc](https://example.org/a/plan?a=b%20%7Cc)",
                ),
                (
                    "https://example.org/a/r55-m3-pct-pipe",
                    "[abc](https://example.org/a/plan?a=b%7Cc)",
                    "[abc](https://example.org/a/plan?a=b%7Cc)",
                ),
            ):
                m3 = by_url[m3_url].to_hermes_dict()["content"]
                expected_link = stage1_link if mode in ("auto", "article") else stage2_link
                assert "%5C|" not in m3 and expected_link in m3 and "99 USD" in m3, (mode, m3_url, m3)
                tbl_lines = [ln for ln in m3.splitlines() if ln.startswith("|")]
                assert len(tbl_lines) == 3 and all(ln.count("|") == 3 for ln in tbl_lines), (
                    mode,
                    m3_url,
                    tbl_lines,
                )

            m4_ol = by_url["https://example.org/a/r55-m4-ol"].to_hermes_dict()["content"]
            assert re.search(r"^1\. First\n2\.[ \t]*\n3\. Third$", m4_ol, re.MULTILINE), (mode, m4_ol)

            m4_ul = by_url["https://example.org/a/r55-m4-ul"].to_hermes_dict()["content"]
            assert re.search(r"^- First\n-[ \t]*\n- Third$", m4_ul, re.MULTILINE), (mode, m4_ul)


async def test_round56_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r56-m1-td-pre": (
            "text/html; charset=utf-8",
            _page(b"<table><tr><th>Qty</th></tr><tr><td>10<pre></pre>20 USD</td></tr></table>"),
        ),
        "https://example.org/a/r56-m1-div-pre-code": (
            "text/html; charset=utf-8",
            _page(b"<div>10<pre><code></code></pre>20 USD</div>"),
        ),
        "https://example.org/a/r56-m1-div-fieldset": (
            "text/html; charset=utf-8",
            _page(b"<div>10<fieldset></fieldset>20 USD</div>"),
        ),
        "https://example.org/a/r56-m1-div-aside": (
            "text/html; charset=utf-8",
            _page(b"<div>10<aside></aside>20 USD</div>"),
        ),
        "https://example.org/a/r56-m1-div-cookie": (
            "text/html; charset=utf-8",
            _page(b'<div>10<div class="cookie-banner">Accept</div>20 USD</div>'),
        ),
        "https://example.org/a/r56-m2-ul-ul": (
            "text/html; charset=utf-8",
            _page(b"<ul><li>10<ul><li></li><li>20</li></ul><span>30</span></li></ul>"),
        ),
        "https://example.org/a/r56-m2-ul-ol": (
            "text/html; charset=utf-8",
            _page(b"<ul><li>10<ol><li></li><li>20</li></ol>30</li></ul>"),
        ),
        "https://example.org/a/r56-m3-start7": (
            "text/html; charset=utf-8",
            _page(b'<ul><li>10<ol start="7"><li>20</li><li>Other</li></ol>30</li></ul>'),
        ),
        "https://example.org/a/r56-m3-start10": (
            "text/html; charset=utf-8",
            _page(b'<ul><li>10<ol start="10"><li>20<ul><li>sub</li></ul></li><li>Other</li></ol>30</li></ul>'),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes and hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            for m1_url in (
                "https://example.org/a/r56-m1-td-pre",
                "https://example.org/a/r56-m1-div-pre-code",
                "https://example.org/a/r56-m1-div-fieldset",
                "https://example.org/a/r56-m1-div-aside",
                "https://example.org/a/r56-m1-div-cookie",
            ):
                m1 = by_url[m1_url].to_hermes_dict()["content"]
                assert "1020" not in m1, (mode, m1_url, m1)
                assert re.search(r"\b10\b", m1) and m1.count("20 USD") == 1, (mode, m1_url, m1)
                if m1_url.endswith("cookie"):
                    assert "Accept" not in m1, (mode, m1_url, m1)

            m2_ul = by_url["https://example.org/a/r56-m2-ul-ul"].to_hermes_dict()["content"]
            assert re.search(r"^- 10\n\n[ \t]+-[ \t]*\n[ \t]+- 20\n\n[ \t]+30$", m2_ul, re.MULTILINE), (
                mode,
                m2_ul,
            )

            m2_ol = by_url["https://example.org/a/r56-m2-ul-ol"].to_hermes_dict()["content"]
            assert re.search(r"^- 10\n\n[ \t]+1\.[ \t]*\n[ \t]+2\. 20\n\n[ \t]+30$", m2_ol, re.MULTILINE), (
                mode,
                m2_ol,
            )

            m3_s7 = by_url["https://example.org/a/r56-m3-start7"].to_hermes_dict()["content"]
            assert re.search(r"^- 10\n\n[ \t]+7\. 20\n[ \t]+8\. Other\n\n[ \t]+30$", m3_s7, re.MULTILINE), (
                mode,
                m3_s7,
            )

            m3_s10 = by_url["https://example.org/a/r56-m3-start10"].to_hermes_dict()["content"]
            assert re.search(
                r"^- 10\n\n([ \t]+)10\. 20\n\1[ \t]+- sub\n\1(?:11\. Other)\n\n[ \t]+30$",
                m3_s10,
                re.MULTILINE,
            ), (mode, m3_s10)


async def test_round57_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r57-m1-aria": (
            "text/html; charset=utf-8",
            _page(b'<div>10<pre aria-hidden="true">test</pre>20 USD</div>'),
        ),
        "https://example.org/a/r57-m1-cookie": (
            "text/html; charset=utf-8",
            _page(b'<div>10<pre class="cookie-banner">test</pre>20 USD</div>'),
        ),
        "https://example.org/a/r57-m2-ul-ol": (
            "text/html; charset=utf-8",
            _page(b'<ul><li><ol start="7"><li></li><li>20</li></ol></li><li>30</li></ul>'),
        ),
        "https://example.org/a/r57-m2-ul-ul": (
            "text/html; charset=utf-8",
            _page(b"<ul><li><ul><li></li><li>20</li></ul></li><li>30</li></ul>"),
        ),
        "https://example.org/a/r57-m3-start10": (
            "text/html; charset=utf-8",
            _page(b'<ol start="10"><li>First<pre>test</pre>Tail</li><li>Second</li></ol>'),
        ),
        "https://example.org/a/r57-m3-default": (
            "text/html; charset=utf-8",
            _page(b"<ol><li>First<pre>test</pre>Tail</li><li>Second</li></ol>"),
        ),
        "https://example.org/a/r57-m4-escaped": (
            "text/html; charset=utf-8",
            _page(b'<ol start="7"><li>123. data</li><li># Header</li><li>- note</li></ol>'),
        ),
        "https://example.org/a/r57-m4-control": (
            "text/html; charset=utf-8",
            _page(b'<ol start="7"><li><h3>Real H3</h3></li><li><ul><li>Real sub</li></ul></li></ol>'),
        ),
        "https://example.org/a/r57-m4-br": (
            "text/html; charset=utf-8",
            _page(b'<ol start="7"><li>First<br>- not list</li><li>Second<br>===</li></ol><p>---</p>'),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes and hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            for m1_url in (
                "https://example.org/a/r57-m1-aria",
                "https://example.org/a/r57-m1-cookie",
            ):
                m1 = by_url[m1_url].to_hermes_dict()["content"]
                assert "1020" not in m1 and "test" not in m1, (mode, m1_url, m1)
                assert re.search(r"\b10\b", m1) and "20 USD" in m1, (mode, m1_url, m1)

            m2_ol = by_url["https://example.org/a/r57-m2-ul-ol"].to_hermes_dict()["content"]
            assert re.search(r"^- 7\.[ \t]*\n[ \t]+8\. 20\n- 30$", m2_ol, re.MULTILINE), (mode, m2_ol)

            m2_ul = by_url["https://example.org/a/r57-m2-ul-ul"].to_hermes_dict()["content"]
            assert re.search(r"^- -[ \t]*\n[ \t]+- 20\n- 30$", m2_ul, re.MULTILINE), (mode, m2_ul)

            for m3_url, first_num, second_num in (
                ("https://example.org/a/r57-m3-start10", "10", "11"),
                ("https://example.org/a/r57-m3-default", "1", "2"),
            ):
                m3 = by_url[m3_url].to_hermes_dict()["content"]
                assert _analyze_fences(m3) == (1, False), (mode, m3_url, m3)
                assert re.search(
                    rf"^{first_num}\. First\n(?:[ \t]*\n)*[ \t]+```[^\n]*\n[ \t]+test\n[ \t]+```\n(?:[ \t]*\n)*[ \t]+Tail\n(?:[ \t]*\n)*{second_num}\. Second$",
                    m3,
                    re.MULTILINE,
                ), (mode, m3_url, m3)

            m4_esc = by_url["https://example.org/a/r57-m4-escaped"].to_hermes_dict()["content"]
            assert r"7. 123\. data" in m4_esc, (mode, m4_esc)
            assert r"8. \# Header" in m4_esc, (mode, m4_esc)
            assert r"9. \- note" in m4_esc, (mode, m4_esc)

            m4_ctrl = by_url["https://example.org/a/r57-m4-control"].to_hermes_dict()["content"]
            assert "### Real H3" in m4_ctrl and r"\#\#\#" not in m4_ctrl, (mode, m4_ctrl)
            assert re.search(r"^(?:8\. |[ \t]+)- Real sub$", m4_ctrl, re.MULTILINE), (mode, m4_ctrl)

            m4_br = by_url["https://example.org/a/r57-m4-br"].to_hermes_dict()["content"]
            assert r"\- not list" in m4_br, (mode, m4_br)
            assert r"\===" in m4_br, (mode, m4_br)
            assert r"\---" in m4_br, (mode, m4_br)
            assert re.search(r"^7\. First\n[ \t]*\\- not list\n8\. Second\n[ \t]*\\===", m4_br, re.MULTILINE), (
                mode,
                m4_br,
            )


async def test_round58_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r58-m1-dash": (
            "text/html; charset=utf-8",
            _page(b"<ul><li>First<pre>abc</pre>- note</li><li>Second</li></ul>"),
        ),
        "https://example.org/a/r58-m1-ol": (
            "text/html; charset=utf-8",
            _page(b"<ul><li>First<pre>abc</pre>123. note</li><li>Second</li></ul>"),
        ),
        "https://example.org/a/r58-m1-bq": (
            "text/html; charset=utf-8",
            _page(b"<ul><li>First<pre>abc</pre>&gt; note</li><li>Second</li></ul>"),
        ),
        "https://example.org/a/r58-l1-h3": (
            "text/html; charset=utf-8",
            _page(b"<ul><li>First<pre>abc</pre><h3>Heading</h3></li><li>Second</li></ul>"),
        ),
        "https://example.org/a/r58-m2-deep-ul": (
            "text/html; charset=utf-8",
            _page(b"<ul><li><ul><li><ul><li></li><li>A</li></ul></li></ul></li><li>B</li></ul>"),
        ),
        "https://example.org/a/r58-m2-hr": (
            "text/html; charset=utf-8",
            _page(b"<ul><li><hr>Text</li><li>Second</li></ul>"),
        ),
        "https://example.org/a/r58-m3-code": (
            "text/html; charset=utf-8",
            _page(b"<p><code>a``b</code> text</p>"),
        ),
        "https://example.org/a/r58-m3-br-code": (
            "text/html; charset=utf-8",
            _page(b"<p>First<br><code>a``b</code> text</p>"),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes and hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            for m1_url, escaped_tail in (
                ("https://example.org/a/r58-m1-dash", r"\- note"),
                ("https://example.org/a/r58-m1-ol", r"123\. note"),
                ("https://example.org/a/r58-m1-bq", r"\> note"),
            ):
                m1 = by_url[m1_url].to_hermes_dict()["content"]
                assert _analyze_fences(m1) == (1, False), (mode, m1_url, m1)
                assert escaped_tail in m1, (mode, m1_url, m1)
                assert m1.index(escaped_tail) < m1.index("- Second"), (mode, m1_url, m1)

            l1 = by_url["https://example.org/a/r58-l1-h3"].to_hermes_dict()["content"]
            assert _analyze_fences(l1) == (1, False), (mode, l1)
            assert "### Heading" in l1 and r"\#\#\#" not in l1, (mode, l1)

            m2_ul = by_url["https://example.org/a/r58-m2-deep-ul"].to_hermes_dict()["content"]
            assert re.search(r"^- - -", m2_ul, re.MULTILINE) is None, (mode, m2_ul)
            assert "A" in m2_ul and "B" in m2_ul, (mode, m2_ul)

            m2_hr = by_url["https://example.org/a/r58-m2-hr"].to_hermes_dict()["content"]
            assert re.search(r"^- ---", m2_hr, re.MULTILINE) is None, (mode, m2_hr)
            assert "Text" in m2_hr and "Second" in m2_hr, (mode, m2_hr)

            for m3_url in (
                "https://example.org/a/r58-m3-code",
                "https://example.org/a/r58-m3-br-code",
            ):
                m3 = by_url[m3_url].to_hermes_dict()["content"]
                assert r"\`\`\`" not in m3, (mode, m3_url, m3)
                assert any(tok in m3 for tok in ("```a``b```", "``` a``b ```")), (mode, m3_url, m3)


async def test_round59_end_to_end() -> None:
    import io

    from pypdf import PdfWriter

    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    empty_pdf_buf = io.BytesIO()
    PdfWriter().write(empty_pdf_buf)
    empty_pdf_bytes = empty_pdf_buf.getvalue()

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r59-m1-ul-pre": (
            "text/html; charset=utf-8",
            _page(b"<ul><li>First<ul><li>Child</li></ul><pre>abc</pre>- note</li><li>Second</li></ul>"),
        ),
        "https://example.org/a/r59-m1-pre-ul": (
            "text/html; charset=utf-8",
            _page(b"<ul><li>First<pre>abc</pre><ul><li>Child</li></ul>- note</li><li>Second</li></ul>"),
        ),
        "https://example.org/a/r59-m2-dash": (
            "text/html; charset=utf-8",
            _page(b"<ul><li>First</li><li>--</li><li>Second</li></ul>"),
        ),
        "https://example.org/a/r59-m3-bq-pre-bq": (
            "text/html; charset=utf-8",
            _page(
                b"<blockquote><ul>"
                b"<li>First<pre>abc</pre><blockquote>- note</blockquote></li>"
                b"<li>Second</li>"
                b"</ul></blockquote>"
            ),
        ),
        "https://example.org/a/r59-l1-h3-p": (
            "text/html; charset=utf-8",
            _page(b"<ul><li>First<pre>abc</pre><h3>Heading</h3><p>Following explanation.</p></li><li>Second</li></ul>"),
        ),
        "https://example.org/a/r59-l2-empty.pdf": (
            "application/pdf",
            empty_pdf_bytes,
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                if url.endswith(".pdf"):
                    assert hermes["error"] == "PDF contains no pages", (mode, url, hermes)
                    assert hermes["content"] == "", (mode, url, hermes)
                    assert res.metadata.page_count == 0, (mode, url, res.metadata)
                else:
                    assert "error" not in hermes, (mode, url, hermes)
                    assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            for m1_url in (
                "https://example.org/a/r59-m1-ul-pre",
                "https://example.org/a/r59-m1-pre-ul",
            ):
                m1 = by_url[m1_url].to_hermes_dict()["content"]
                assert _analyze_fences(m1) == (1, False), (mode, m1_url, m1)
                assert r"\- note" in m1 and "Child" in m1, (mode, m1_url, m1)
                assert m1.index(r"\- note") < m1.index("- Second"), (mode, m1_url, m1)

            m2 = by_url["https://example.org/a/r59-m2-dash"].to_hermes_dict()["content"]
            assert re.search(r"^- --$", m2, re.MULTILINE) is None, (mode, m2)
            assert "First" in m2 and "Second" in m2, (mode, m2)

            m3 = by_url["https://example.org/a/r59-m3-bq-pre-bq"].to_hermes_dict()["content"]
            assert _analyze_fences(m3) == (1, False), (mode, m3)
            assert r">   > \- note" in m3, (mode, m3)

            l1 = by_url["https://example.org/a/r59-l1-h3-p"].to_hermes_dict()["content"]
            assert _analyze_fences(l1) == (1, False), (mode, l1)
            assert re.search(r"### Heading\n\n[ \t]*Following explanation\.", l1), (mode, l1)


async def test_round60_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r60-m1-bq-dash": (
            "text/html; charset=utf-8",
            _page(b"<blockquote>Intro<ul><li>--</li><li>Second</li></ul></blockquote>"),
        ),
        "https://example.org/a/r60-m2-fig": (
            "text/html; charset=utf-8",
            _page(b"<ul><li>10<figure>20<pre>x</pre>30</figure>40</li></ul>"),
        ),
        "https://example.org/a/r60-m2-details": (
            "text/html; charset=utf-8",
            _page(b"<ul><li>10<details><summary>20</summary><pre>x</pre>30</details>40</li></ul>"),
        ),
        "https://example.org/a/r60-m3-nested-bq": (
            "text/html; charset=utf-8",
            _page(b"<blockquote><blockquote><ul><li>First<pre>abc</pre></li></ul></blockquote></blockquote>"),
        ),
        "https://example.org/a/r60-m3-bq-wrap": (
            "text/html; charset=utf-8",
            _page(
                b"<blockquote>One<blockquote>Two<ul><li>First<pre>abc</pre></li></ul>EndTwo</blockquote>EndOne</blockquote>"
            ),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes and hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            m1 = by_url["https://example.org/a/r60-m1-bq-dash"].to_hermes_dict()["content"]
            assert "> Intro\n>\n> -\n>   --\n> - Second" in m1, (mode, m1)

            for m2_url in (
                "https://example.org/a/r60-m2-fig",
                "https://example.org/a/r60-m2-details",
            ):
                m2 = by_url[m2_url].to_hermes_dict()["content"]
                assert _analyze_fences(m2) == (1, False), (mode, m2_url, m2)
                assert "1020" not in m2 and "3040" not in m2, (mode, m2_url, m2)
                for num in ("10", "20", "30", "40"):
                    assert re.search(rf"\b{num}\b", m2), (mode, m2_url, num, m2)

            m3_n = by_url["https://example.org/a/r60-m3-nested-bq"].to_hermes_dict()["content"]
            assert _analyze_fences(m3_n) == (1, False), (mode, m3_n)
            assert "> > - First" in m3_n, (mode, m3_n)

            m3_w = by_url["https://example.org/a/r60-m3-bq-wrap"].to_hermes_dict()["content"]
            assert _analyze_fences(m3_w) == (1, False), (mode, m3_w)
            assert "> > - First" in m3_w, (mode, m3_w)
            assert "OneTwo" not in m3_w and "EndTwoEndOne" not in m3_w, (mode, m3_w)
            for tok in ("One", "Two", "EndTwo", "EndOne"):
                assert tok in m3_w, (mode, tok, m3_w)


async def test_round61_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r61-m1-fig-bq": (
            "text/html; charset=utf-8",
            _page(b"<figure><blockquote>Intro<pre>abc</pre>End</blockquote><figcaption>Chart</figcaption></figure>"),
        ),
        "https://example.org/a/r61-m1-fig-ul": (
            "text/html; charset=utf-8",
            _page(b"<figure><ul><li>Intro<pre>abc</pre>End</li></ul><figcaption>Chart</figcaption></figure>"),
        ),
        "https://example.org/a/r61-m2-div-fig": (
            "text/html; charset=utf-8",
            _page(b"<div>10<figure>20<pre>x</pre>30</figure>40</div>"),
        ),
        "https://example.org/a/r61-m2-div-details": (
            "text/html; charset=utf-8",
            _page(b"<div>10<details><summary>20</summary><pre>x</pre>30</details>40</div>"),
        ),
        "https://example.org/a/r61-m2-bare-details": (
            "text/html; charset=utf-8",
            _page(b"10<details><summary>20</summary><pre>x</pre>30</details>40"),
        ),
        "https://example.org/a/r61-m3-bq-div": (
            "text/html; charset=utf-8",
            _page(b"<blockquote><div>10</div><div>20</div></blockquote>"),
        ),
        "https://example.org/a/r61-m3-bq-details": (
            "text/html; charset=utf-8",
            _page(b"<blockquote>10<details><summary>20</summary>30</details>40</blockquote>"),
        ),
        "https://example.org/a/r61-m3-bq-fig": (
            "text/html; charset=utf-8",
            _page(b"<blockquote>10<figure>20<figcaption>30</figcaption></figure>40</blockquote>"),
        ),
        "https://example.org/a/r61-m4-bq-dash": (
            "text/html; charset=utf-8",
            _page(b"<blockquote>Intro<br>- note</blockquote>"),
        ),
        "https://example.org/a/r61-m4-bq-ol": (
            "text/html; charset=utf-8",
            _page(b"<blockquote>Intro<br>1. note</blockquote>"),
        ),
        "https://example.org/a/r61-m4-bq-hash": (
            "text/html; charset=utf-8",
            _page(b"<blockquote>Intro<br># note</blockquote>"),
        ),
        "https://example.org/a/r61-m4-bq-gt": (
            "text/html; charset=utf-8",
            _page(b"<blockquote>Intro<br>&gt; note</blockquote>"),
        ),
        "https://example.org/a/r61-m4-div-dash": (
            "text/html; charset=utf-8",
            _page(b"<div>Intro<br>- note</div>"),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes and hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            m1_bq = by_url["https://example.org/a/r61-m1-fig-bq"].to_hermes_dict()["content"]
            assert _analyze_fences(m1_bq) == (1, False), (mode, m1_bq)
            assert "> Intro" in m1_bq and "> End" in m1_bq and "Chart" in m1_bq, (mode, m1_bq)

            m1_ul = by_url["https://example.org/a/r61-m1-fig-ul"].to_hermes_dict()["content"]
            assert _analyze_fences(m1_ul) == (1, False), (mode, m1_ul)
            assert "- Intro" in m1_ul and "End" in m1_ul and "Chart" in m1_ul, (mode, m1_ul)

            for m2_url in (
                "https://example.org/a/r61-m2-div-fig",
                "https://example.org/a/r61-m2-div-details",
                "https://example.org/a/r61-m2-bare-details",
            ):
                m2 = by_url[m2_url].to_hermes_dict()["content"]
                assert _analyze_fences(m2) == (1, False), (mode, m2_url, m2)
                assert "1020" not in m2 and "3040" not in m2, (mode, m2_url, m2)
                for num in ("10", "20", "30", "40"):
                    assert re.search(rf"\b{num}\b", m2), (mode, m2_url, num, m2)

            m3_d = by_url["https://example.org/a/r61-m3-bq-div"].to_hermes_dict()["content"]
            assert "1020" not in m3_d and re.search(r"\b10\b", m3_d) and re.search(r"\b20\b", m3_d), (mode, m3_d)

            for m3_url in (
                "https://example.org/a/r61-m3-bq-details",
                "https://example.org/a/r61-m3-bq-fig",
            ):
                m3 = by_url[m3_url].to_hermes_dict()["content"]
                assert "1020" not in m3 and "3040" not in m3, (mode, m3_url, m3)
                for num in ("10", "20", "30", "40"):
                    assert re.search(rf"\b{num}\b", m3), (mode, m3_url, num, m3)

            for m4_url, expected in (
                ("https://example.org/a/r61-m4-bq-dash", r"\- note"),
                ("https://example.org/a/r61-m4-bq-ol", r"1\. note"),
                ("https://example.org/a/r61-m4-bq-hash", r"\# note"),
                ("https://example.org/a/r61-m4-bq-gt", r"\> note"),
                ("https://example.org/a/r61-m4-div-dash", r"\- note"),
            ):
                m4 = by_url[m4_url].to_hermes_dict()["content"]
                assert expected in m4, (mode, m4_url, m4)


async def test_round62_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r62-m1-bq-pre": (
            "text/html; charset=utf-8",
            _page(b"<blockquote>Intro<br>&lt;pre&gt;<pre>x</pre>End</blockquote>"),
        ),
        "https://example.org/a/r62-m2-menu": (
            "text/html; charset=utf-8",
            _page(b"<div>10<menu><li>20</li><li>30</li></menu>40</div>"),
        ),
        "https://example.org/a/r62-m3-fig-link": (
            "text/html; charset=utf-8",
            _page(
                b'<figure><blockquote>Intro<pre>abc</pre>End</blockquote>'
                b'<figcaption><a href="/foo">Chart</a></figcaption></figure>'
            ),
        ),
        "https://example.org/a/r62-m3-details-link": (
            "text/html; charset=utf-8",
            _page(b'<div>100<details><summary><a href="/foo">200</a></summary>300</details>400</div>'),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes and hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            m1 = by_url["https://example.org/a/r62-m1-bq-pre"].to_hermes_dict()["content"]
            assert r"\<pre>" in m1 and _analyze_fences(m1) == (1, False), (mode, m1)
            segs = _iter_markdown_segments(m1)
            assert any("x" in chunk for kind, chunk in segs if kind == "fence"), (mode, segs)
            assert any("End" in chunk for kind, chunk in segs if kind == "prose"), (mode, segs)
            assert not any("End" in chunk for kind, chunk in segs if kind == "fence"), (mode, segs)

            m2 = by_url["https://example.org/a/r62-m2-menu"].to_hermes_dict()["content"]
            assert "- 20\n- 30" in m2 and r"\- 20" not in m2, (mode, m2)
            assert re.search(r"\b10\b", m2) and re.search(r"\b40\b", m2), (mode, m2)

            m3_f = by_url["https://example.org/a/r62-m3-fig-link"].to_hermes_dict()["content"]
            assert _analyze_fences(m3_f) == (1, False), (mode, m3_f)
            assert "[Chart](https://example.org/foo)" in m3_f, (mode, m3_f)
            assert "> Intro" in m3_f and "> End" in m3_f, (mode, m3_f)

            m3_d = by_url["https://example.org/a/r62-m3-details-link"].to_hermes_dict()["content"]
            assert "[200](https://example.org/foo)" in m3_d, (mode, m3_d)
            for num in ("100", "300", "400"):
                assert re.search(rf"\b{num}\b", m3_d), (mode, num, m3_d)


async def test_round63_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r63-m1-autolink": (
            "text/html; charset=utf-8",
            _page(
                b'<details><summary><a href="https://example.org/doc">https://example.org/doc</a></summary>'
                b"300</details>"
            ),
        ),
        "https://example.org/a/r63-m2-split-lt": (
            "text/html; charset=utf-8",
            _page(b"<p>Text &lt;<span>em&gt;example&lt;</span>/em&gt;</p>"),
        ),
        "https://example.org/a/r63-m2-bs-lt": (
            "text/html; charset=utf-8",
            _page(b"<p>Text \\&lt;em&gt;example&lt;/em&gt;</p>"),
        ),
        "https://example.org/a/r63-m3-ins-menu": (
            "text/html; charset=utf-8",
            _page(b"<ins><menu><li>10<blockquote>20<pre>x</pre>30</blockquote>40</li><li>50</li></menu></ins>"),
        ),
        "https://example.org/a/r63-m4-div-menu": (
            "text/html; charset=utf-8",
            _page(
                b'<div>Fee is 10 USD<menu><li><a href="/a">Plan A</a></li>'
                b'<li><a href="/b">Plan B</a></li></menu>Total 40 USD</div>'
            ),
        ),
        "https://example.org/a/r63-l1-details-form": (
            "text/html; charset=utf-8",
            _page(
                b'<details><summary>Details</summary><form><fieldset>'
                b'<legend><a href="/foo">Subscribe</a></legend>'
                b"<input><button>Go</button></fieldset></form></details>"
            ),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes and hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            m1 = by_url["https://example.org/a/r63-m1-autolink"].to_hermes_dict()["content"]
            assert "<https://example.org/doc>" in m1 and r"\<https://example.org/doc>" not in m1, (mode, m1)
            assert re.search(r"\b300\b", m1), (mode, m1)

            m2_split = by_url["https://example.org/a/r63-m2-split-lt"].to_hermes_dict()["content"]
            assert r"\<em>" in m2_split, (mode, m2_split)
            assert re.search(r"(?:^|[^\\])(?:\\\\)*<em", m2_split) is None, (mode, m2_split)

            m2_bs = by_url["https://example.org/a/r63-m2-bs-lt"].to_hermes_dict()["content"]
            assert r"\\\<em" in m2_bs, (mode, m2_bs)
            assert re.search(r"(?:^|[^\\])(?:\\\\)*<em", m2_bs) is None, (mode, m2_bs)

            m3 = by_url["https://example.org/a/r63-m3-ins-menu"].to_hermes_dict()["content"]
            assert _analyze_fences(m3) == (1, False), (mode, m3)
            assert ">" in m3 and "3040" not in m3, (mode, m3)
            for num in ("10", "20", "30", "40", "50"):
                assert re.search(rf"\b{num}\b", m3), (mode, num, m3)
            segs = _iter_markdown_segments(m3)
            assert any("x" in chunk for kind, chunk in segs if kind == "fence"), (mode, segs)
            assert not any(n in chunk for kind, chunk in segs if kind == "fence" for n in ("30", "40", "50")), (
                mode,
                segs,
            )

            m4 = by_url["https://example.org/a/r63-m4-div-menu"].to_hermes_dict()["content"]
            assert "Fee is 10 USD" in m4 and "Total 40 USD" in m4, (mode, m4)

            l1 = by_url["https://example.org/a/r63-l1-details-form"].to_hermes_dict()["content"]
            assert "Details" in l1, (mode, l1)
            if mode in ("auto", "article"):
                assert "Subscribe" not in l1 and "Go" not in l1, (mode, l1)
            else:
                assert "Subscribe" in l1 and "Go" in l1, (mode, l1)


async def test_round64_end_to_end(monkeypatch: pytest.MonkeyPatch) -> None:
    import io

    from pypdf import PdfWriter
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

    orig_extract_pdf = pipeline_mod.extract_pdf
    monkeypatch.setattr(
        pipeline_mod,
        "extract_pdf",
        lambda body, *, url="": orig_extract_pdf(body, url=url, max_pages=2),
    )

    writer = PdfWriter()
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
        }
    )
    font_ref = writer._add_object(font)
    for page_text in ("<pre>", "Second page details", "Third page"):
        page = writer.add_blank_page(width=612, height=792)
        page[NameObject("/Resources")] = DictionaryObject(
            {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font_ref})}
        )
        stream = DecodedStreamObject()
        stream.set_data(f"BT /F1 12 Tf 72 720 Td ({page_text}) Tj ET".encode("latin-1"))
        page[NameObject("/Contents")] = writer._add_object(stream)
    pdf_buf = io.BytesIO()
    writer.write(pdf_buf)
    pdf_bytes = pdf_buf.getvalue()

    atom_bytes = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<feed xmlns="http://www.w3.org/2005/Atom">'
        b"<title>Updates</title>"
        b"<entry><title>A</title>"
        b'<link href="https://example.org/a"/>'
        b'<summary type="text">&lt;pre&gt;</summary></entry>'
        b"<entry><title>B</title>"
        b'<link href="https://example.org/b"/>'
        b'<summary type="text">Second entry body</summary></entry>'
        b"</feed>"
    )

    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r64-m1-div-inline-link": (
            "text/html; charset=utf-8",
            _page(
                b'<div><p>Fee is 10 USD <a href="/pricing">(pricing)</a></p>'
                b'<p><a href="/a">Plan A</a></p></div>'
            ),
        ),
        "https://example.org/a/r64-m2-hash-autolink": (
            "text/html; charset=utf-8",
            _page(b'<p><a href="#intro">#intro</a></p>'),
        ),
        "https://example.org/a/r64-m3-pdf": ("application/pdf", pdf_bytes),
        "https://example.org/a/r64-m3-atom": ("application/atom+xml; charset=utf-8", atom_bytes),
        "https://example.org/a/r64-l2-link": (
            "text/html; charset=utf-8",
            _page(b'<p>Path: C:\\<a href="/dir">docs</a></p>'),
        ),
        "https://example.org/a/r64-l2-autolink": (
            "text/html; charset=utf-8",
            _page(b'<p>Path: C:\\<a href="https://example.org/doc">https://example.org/doc</a></p>'),
        ),
        "https://example.org/a/r64-l3-img-alt": (
            "text/html; charset=utf-8",
            _page(b'<p><img src="i.png" alt="Use &lt;em&gt; for emphasis"></p>'),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes and hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            m1 = by_url["https://example.org/a/r64-m1-div-inline-link"].to_hermes_dict()["content"]
            assert "Fee is 10 USD" in m1, (mode, m1)

            m2 = by_url["https://example.org/a/r64-m2-hash-autolink"].to_hermes_dict()["content"]
            if mode in ("full", "raw"):
                assert "[#intro](#intro)" in m2 and "<#intro>" not in m2, (mode, m2)

            pdf_md = by_url["https://example.org/a/r64-m3-pdf"].to_hermes_dict()["content"]
            assert r"\<pre>" in pdf_md, (mode, pdf_md)
            assert "## Page 2" in pdf_md and "Second page details" in pdf_md, (mode, pdf_md)
            assert "Third page" not in pdf_md, (mode, pdf_md)
            assert "*[Truncated: extracted 2 of 3 pages]*" in pdf_md, (mode, pdf_md)

            atom_md = by_url["https://example.org/a/r64-m3-atom"].to_hermes_dict()["content"]
            assert r"\<pre>" in atom_md and "## [B](https://example.org/b)" in atom_md, (mode, atom_md)

            l2_link = by_url["https://example.org/a/r64-l2-link"].to_hermes_dict()["content"]
            assert r"C:\\[docs](https://example.org/dir)" in l2_link, (mode, l2_link)

            l2_auto = by_url["https://example.org/a/r64-l2-autolink"].to_hermes_dict()["content"]
            if mode in ("auto", "article"):
                assert r"C:\\[https://example.org/doc](https://example.org/doc)" in l2_auto, (mode, l2_auto)
            else:
                assert r"C:\\<https://example.org/doc>" in l2_auto, (mode, l2_auto)

            l3_img = by_url["https://example.org/a/r64-l3-img-alt"].to_hermes_dict()["content"]
            if mode in ("full", "raw"):
                assert r"![Use \<em> for emphasis](https://example.org/a/i.png)" in l3_img, (mode, l3_img)


async def test_round65_end_to_end(monkeypatch: pytest.MonkeyPatch) -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    atom_bytes = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<feed xmlns="http://www.w3.org/2005/Atom">'
        b"<title>Updates</title>"
        b'<entry><title type="text">&lt;br&gt;</title>'
        b'<link href="https://example.org/a"/></entry>'
        b"</feed>"
    )

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r65-m1-nested-div": (
            "text/html; charset=utf-8",
            _page(
                b'<div><div><p>Fee is 10 USD <a href="/pricing">(pricing)</a></p>'
                b'<p><a href="/a">Plan A</a></p></div></div>'
            ),
        ),
        "https://example.org/a/r65-m2-img-backtick": (
            "text/html; charset=utf-8",
            _page(b'<p><img src="i.png" alt="Backtick (`)"> and <img src="j.png" alt="Backtick (`)"></p>'),
        ),
        "https://example.org/a/r65-m2-link-backtick": (
            "text/html; charset=utf-8",
            _page(b'<p>See <a href="/i">Backtick (`)</a> and <a href="/j">Backtick (`)</a> today.</p>'),
        ),
        "https://example.org/a/r65-l1-em-bs": (
            "text/html; charset=utf-8",
            _page(b"<p>Install to <em>C:\\</em> now.</p>"),
        ),
        "https://example.org/a/r65-l2-atom-title": (
            "application/atom+xml; charset=utf-8",
            atom_bytes,
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes and hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            m1 = by_url["https://example.org/a/r65-m1-nested-div"].to_hermes_dict()["content"]
            assert "Fee is 10 USD" in m1, (mode, m1)

            m2_img = by_url["https://example.org/a/r65-m2-img-backtick"].to_hermes_dict()["content"]
            if mode in ("full", "raw"):
                assert r"![Backtick (\`)](https://example.org/a/i.png)" in m2_img, (mode, m2_img)
                assert r"![Backtick (\`)](https://example.org/a/j.png)" in m2_img, (mode, m2_img)

            m2_lnk = by_url["https://example.org/a/r65-m2-link-backtick"].to_hermes_dict()["content"]
            assert r"[Backtick (\`)](https://example.org/i)" in m2_lnk, (mode, m2_lnk)
            assert r"[Backtick (\`)](https://example.org/j)" in m2_lnk, (mode, m2_lnk)

            l1 = by_url["https://example.org/a/r65-l1-em-bs"].to_hermes_dict()["content"]
            assert r"*C:\\*" in l1, (mode, l1)

            l2 = by_url["https://example.org/a/r65-l2-atom-title"].to_hermes_dict()["content"]
            assert r"## [\<br>](https://example.org/a)" in l2, (mode, l2)

        cancel_event = threading.Event()

        def _cancel_and_fail(*_args: Any, **_kwargs: Any) -> Any:
            cancel_event.set()
            raise ValueError("synthetic parse error")

        monkeypatch.setattr(pipeline_mod, "_parse_response_sync", _cancel_and_fail)
        cancelled = await extractor.extract_one(
            "https://example.org/a/r65-l1-em-bs",
            is_cancelled=cancel_event.is_set,
        )
        assert cancelled.error == "Extraction cancelled", cancelled


async def test_round66_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    atom_bytes = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<feed xmlns="http://www.w3.org/2005/Atom">'
        b"<title>`&lt;br&gt;`</title>"
        b"<entry><title>`&lt;br&gt;`</title></entry>"
        b"</feed>"
    )
    rss_bytes = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<rss version="2.0"><channel>'
        b"<title>`&amp;lt;br&amp;gt;`</title>"
        b"<item><title>`&amp;lt;br&amp;gt;`</title></item>"
        b"</channel></rss>"
    )

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r66-m1-code": (
            "text/html; charset=utf-8",
            _page(b'<p>Install to <a href="/i">Backtick (`) <code>x</code></a> now.</p>'),
        ),
        "https://example.org/a/r66-m1-img": (
            "text/html; charset=utf-8",
            _page(b'<p>Install to <a href="/i">Backtick (`) <img src="i.png" title="`" alt="pic"></a> now.</p>'),
        ),
        "https://example.org/a/r66-l1-em-br-bs": (
            "text/html; charset=utf-8",
            _page(b"<p>Install to <em>C:\\<br></em> now.</p>"),
        ),
        "https://example.org/a/r66-l2-a-em-bs": (
            "text/html; charset=utf-8",
            _page(b'<p>Install to <a href="/i"><em>C:\\</em></a> now.</p>'),
        ),
        "https://example.org/a/r66-l3-a-bs-bracket": (
            "text/html; charset=utf-8",
            _page(b'<p>Install to <a href="/i">C:\\[temp]</a> now.</p>'),
        ),
        "https://example.org/a/r66-l4-atom": ("application/atom+xml; charset=utf-8", atom_bytes),
        "https://example.org/a/r66-l4-rss": ("application/rss+xml; charset=utf-8", rss_bytes),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes and hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            m1_code = by_url["https://example.org/a/r66-m1-code"].to_hermes_dict()["content"]
            assert r"[Backtick (\`) `x`](https://example.org/i)" in m1_code, (mode, m1_code)

            m1_img = by_url["https://example.org/a/r66-m1-img"].to_hermes_dict()["content"]
            if mode in ("full", "raw"):
                assert r'[Backtick (\`) ![pic](https://example.org/a/i.png "`")](https://example.org/i)' in m1_img, (
                    mode,
                    m1_img,
                )

            l1 = by_url["https://example.org/a/r66-l1-em-br-bs"].to_hermes_dict()["content"]
            assert r"*C:\\*" in l1, (mode, l1)

            l2 = by_url["https://example.org/a/r66-l2-a-em-bs"].to_hermes_dict()["content"]
            assert r"[*C:\\*](https://example.org/i)" in l2 and r"[*C:\\\\*]" not in l2, (mode, l2)

            l3 = by_url["https://example.org/a/r66-l3-a-bs-bracket"].to_hermes_dict()["content"]
            assert r"[C:\\\[temp\]](https://example.org/i)" in l3, (mode, l3)

            for feed_url in (
                "https://example.org/a/r66-l4-atom",
                "https://example.org/a/r66-l4-rss",
            ):
                feed_md = by_url[feed_url].to_hermes_dict()["content"]
                assert r"# \`\<br>\`" in feed_md and r"## \`\<br>\`" in feed_md, (mode, feed_url, feed_md)


async def test_round67_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    atom_bytes = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<feed xmlns="http://www.w3.org/2005/Atom">'
        b"<title>Version #</title>"
        b"<entry><title>`[manual](guide.pdf)`</title></entry>"
        b"</feed>"
    )
    rss_bytes = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<rss version="2.0"><channel>'
        b"<title>Version #</title>"
        b"<item><title>`[manual](guide.pdf)`</title></item>"
        b"</channel></rss>"
    )

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r67-m1-em-bs-tail": (
            "text/html; charset=utf-8",
            _page(b'<p>Open <a href="/i"><em>C:\\</em>\\</a> now.</p>'),
        ),
        "https://example.org/a/r67-m2-video-bracket": (
            "text/html; charset=utf-8",
            _page(b'<p><a href="/i"><video poster="i.jpg" src="v.mp4">C:\\[temp]</video></a></p>'),
        ),
        "https://example.org/a/r67-l1-unc": (
            "text/html; charset=utf-8",
            _page(b'<p>Open <a href="/i">\\\\server\\share\\</a> now.</p>'),
        ),
        "https://example.org/a/r67-l1-underscore": (
            "text/html; charset=utf-8",
            _page(b'<p>Open <a href="/i">C:\\_temp_</a> now.</p>'),
        ),
        "https://example.org/a/r67-l2-br-bs": (
            "text/html; charset=utf-8",
            _page(b'<p>Path: C:\\<br><a href="/dir">docs</a></p>'),
        ),
        "https://example.org/a/r67-l3-atom": ("application/atom+xml; charset=utf-8", atom_bytes),
        "https://example.org/a/r67-l3-rss": ("application/rss+xml; charset=utf-8", rss_bytes),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes and hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            m1 = by_url["https://example.org/a/r67-m1-em-bs-tail"].to_hermes_dict()["content"]
            assert r"Open [*C:\\*\\](https://example.org/i) now." in m1, (mode, m1)

            m2 = by_url["https://example.org/a/r67-m2-video-bracket"].to_hermes_dict()["content"]
            if mode in ("full", "raw"):
                assert r"[![C:\\\[temp\]](https://example.org/a/i.jpg)](https://example.org/i)" in m2, (mode, m2)

            l1_unc = by_url["https://example.org/a/r67-l1-unc"].to_hermes_dict()["content"]
            assert r"[\\\\server\share\\](https://example.org/i)" in l1_unc, (mode, l1_unc)

            l1_us = by_url["https://example.org/a/r67-l1-underscore"].to_hermes_dict()["content"]
            assert r"[C:\\\_temp\_](https://example.org/i)" in l1_us, (mode, l1_us)

            l2 = by_url["https://example.org/a/r67-l2-br-bs"].to_hermes_dict()["content"]
            assert "Path: C:\\\\\n[docs](https://example.org/dir)" in l2, (mode, l2)

            for feed_url in (
                "https://example.org/a/r67-l3-atom",
                "https://example.org/a/r67-l3-rss",
            ):
                feed_md = by_url[feed_url].to_hermes_dict()["content"]
                assert r"# Version \#" in feed_md, (mode, feed_url, feed_md)
                assert r"## \`\[manual\](guide.pdf)\`" in feed_md, (mode, feed_url, feed_md)


async def test_round68_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    atom_l3 = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<feed xmlns="http://www.w3.org/2005/Atom">'
        b"<title>Contacts &lt;123@example.org&gt;</title>"
        b"<entry><title>&lt;+a@example.org&gt;</title></entry>"
        b"</feed>"
    )
    rss_l3 = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<rss version="2.0"><channel>'
        b"<title>Contacts &amp;lt;123@example.org&amp;gt;</title>"
        b"<item><title>&amp;lt;+a@example.org&amp;gt;</title></item>"
        b"</channel></rss>"
    )
    atom_l4 = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<feed xmlns="http://www.w3.org/2005/Atom">'
        b"<title>&amp;copy; and &amp;#35; vs &amp;copy=foo</title>"
        b"<entry><title>Item &amp;copy;</title>"
        b'<link href="https://example.org/i?x=3&amp;copy;=foo"/></entry>'
        b"</feed>"
    )
    rss_l4 = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<rss version="2.0"><channel>'
        b"<title>&amp;amp;copy; and &amp;amp;#35; vs &amp;amp;copy=foo</title>"
        b"<item><title>Item &amp;amp;copy;</title>"
        b"<link>https://example.org/i?x=3&amp;copy;=foo</link></item>"
        b"</channel></rss>"
    )

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r68-m1-video-poster-a": (
            "text/html; charset=utf-8",
            _page(b'<p><a href="/i">C:\\<video poster="i.jpg" src="v.mp4">pic</video></a></p>'),
        ),
        "https://example.org/a/r68-m1-video-poster-solo": (
            "text/html; charset=utf-8",
            _page(b'<p>C:\\<video poster="i.jpg">pic</video></p>'),
        ),
        "https://example.org/a/r68-m2-video-text": (
            "text/html; charset=utf-8",
            _page(
                b'<p><a href="/i">C:\\<video src="v.mp4">[temp]</video></a> '
                b'and <a href="/j">C:\\<video src="v.mp4"><code>x</code></video></a> '
                b'and <a href="/k">C:\\<video src="v.mp4"><em>x</em></video></a></p>'
            ),
        ),
        "https://example.org/a/r68-m3-video-src-bracket": (
            "text/html; charset=utf-8",
            _page(b'<p><a href="/i"><video src="v].mp4"></video></a></p>'),
        ),
        "https://example.org/a/r68-l1-math": (
            "text/html; charset=utf-8",
            _page(b'<p>Path C:\\(old\\)\\docs and <a href="/i">Open \\[x+1\\] now</a> plus $x+1$.</p>'),
        ),
        "https://example.org/a/r68-l2-headings": (
            "text/html; charset=utf-8",
            _page(b"<h1>Version #</h1><h2>Version ###</h2><h2>#</h2><h2>C# Guide</h2>"),
        ),
        "https://example.org/a/r68-l3-email-html": (
            "text/html; charset=utf-8",
            _page(b"<p>Mail &lt;123@example.org&gt; and &lt;+tag@example.org&gt; vs a &lt; 5.</p>"),
        ),
        "https://example.org/a/r68-l3-atom": ("application/atom+xml; charset=utf-8", atom_l3),
        "https://example.org/a/r68-l3-rss": ("application/rss+xml; charset=utf-8", rss_l3),
        "https://example.org/a/r68-l4-atom": ("application/atom+xml; charset=utf-8", atom_l4),
        "https://example.org/a/r68-l4-rss": ("application/rss+xml; charset=utf-8", rss_l4),
        "https://example.org/a/r68-l4-url": (
            "text/html; charset=utf-8",
            _page(
                b'<p>See the documentation <a href="/i?x=3&amp;copy;=foo">guide</a> for details '
                b'and <a href="/j?x=3&amp;copy=foo">notes</a> for alternate options today.</p>'
            ),
        ),
        "https://example.org/a/r68-l5-delim": (
            "text/html; charset=utf-8",
            _page(
                b'<p><a href="/i">_temp_ ~~old~~</a> and '
                b"<span>~</span>~old<span>~</span>~ and foo_bar_baz</p>"
            ),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes and hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            if mode in ("full", "raw"):
                m1_a = by_url["https://example.org/a/r68-m1-video-poster-a"].to_hermes_dict()["content"]
                assert r"[C:\\![pic](https://example.org/a/i.jpg)](https://example.org/i)" in m1_a, (mode, m1_a)

                m1_s = by_url["https://example.org/a/r68-m1-video-poster-solo"].to_hermes_dict()["content"]
                assert r"C:\\![pic](https://example.org/a/i.jpg)" in m1_s, (mode, m1_s)

                m2 = by_url["https://example.org/a/r68-m2-video-text"].to_hermes_dict()["content"]
                assert r"[C:\\\[temp\]](https://example.org/i)" in m2, (mode, m2)
                assert r"[C:\\`x`](https://example.org/j)" in m2, (mode, m2)
                assert r"[C:\\*x*](https://example.org/k)" in m2, (mode, m2)

                m3 = by_url["https://example.org/a/r68-m3-video-src-bracket"].to_hermes_dict()["content"]
                assert r"[https://example.org/a/v\].mp4](https://example.org/i)" in m3, (mode, m3)

            l1 = by_url["https://example.org/a/r68-l1-math"].to_hermes_dict()["content"]
            assert "$$" not in l1 and "$x+1$" in l1, (mode, l1)
            assert r"C:\\(old\\)\docs" in l1, (mode, l1)
            assert r"[Open \\\[x+1\\\] now](https://example.org/i)" in l1, (mode, l1)

            l2 = by_url["https://example.org/a/r68-l2-headings"].to_hermes_dict()["content"]
            assert r"Version \#" in l2 and r"Version \###" in l2, (mode, l2)
            assert "## \\#" in l2 and "## C# Guide" in l2, (mode, l2)

            l3_html = by_url["https://example.org/a/r68-l3-email-html"].to_hermes_dict()["content"]
            assert r"\<123@example.org>" in l3_html and r"\<+tag@example.org>" in l3_html, (mode, l3_html)
            if mode in ("auto", "article"):
                assert r"a \< 5" in l3_html, (mode, l3_html)
            else:
                assert "a < 5" in l3_html, (mode, l3_html)

            for feed_url in (
                "https://example.org/a/r68-l3-atom",
                "https://example.org/a/r68-l3-rss",
            ):
                feed_md = by_url[feed_url].to_hermes_dict()["content"]
                assert r"\<123@example.org>" in feed_md and r"\<+a@example.org>" in feed_md, (
                    mode,
                    feed_url,
                    feed_md,
                )

            for feed_url in (
                "https://example.org/a/r68-l4-atom",
                "https://example.org/a/r68-l4-rss",
            ):
                feed_md = by_url[feed_url].to_hermes_dict()["content"]
                assert r"\&copy;" in feed_md and r"\&#35;" in feed_md and "&copy=foo" in feed_md, (
                    mode,
                    feed_url,
                    feed_md,
                )
                assert r"https://example.org/i?x=3\&copy;=foo" in feed_md, (mode, feed_url, feed_md)

            l4_url = by_url["https://example.org/a/r68-l4-url"].to_hermes_dict()["content"]
            assert r"https://example.org/i?x=3\&copy;=foo" in l4_url, (mode, l4_url)
            assert "https://example.org/j?x=3&copy=foo" in l4_url, (mode, l4_url)

            l5 = by_url["https://example.org/a/r68-l5-delim"].to_hermes_dict()["content"]
            assert r"[\_temp\_ \~\~old\~\~](https://example.org/i)" in l5, (mode, l5)
            assert r"\~\~old\~\~" in l5.replace(r"[\_temp\_ \~\~old\~\~](https://example.org/i)", ""), (mode, l5)
            assert "~~old~~" not in l5, (mode, l5)
            if mode in ("auto", "article"):
                assert r"foo\_bar\_baz" in l5, (mode, l5)
            else:
                assert "foo_bar_baz" in l5, (mode, l5)


async def test_round69_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    nbsp_run = "\xa0".encode() * 256
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r69-h1-atx": (
            "text/html; charset=utf-8",
            _page(
                b"<h2>Start<code>abc"
                + b" " * 256
                + b"xyz</code>Version #</h2>"
                b"<h2>Start"
                + nbsp_run
                + b"Version #</h2>"
            ),
        ),
        "https://example.org/a/r69-m1-links": (
            "text/html; charset=utf-8",
            _page(
                b'<p>Read <a href="/i?x=3&amp;copy;=foo">first<br>second</a> and '
                b'<a href="/j?x=3&amp;copy;=foo"><code>[x]</code></a> for details today.</p>'
            ),
        ),
        "https://example.org/a/r69-m2-m3-video": (
            "text/html; charset=utf-8",
            _page(
                b'<p><a href="/i"><video src="v\\\\].mp4"></video></a> and '
                b'<a href="/j"><video src="v\\\\[.mp4"></video></a> and '
                b'<a href="/k">C:\\<video src="#frag"></video></a></p>'
            ),
        ),
        "https://example.org/a/r69-l2-img-alt": (
            "text/html; charset=utf-8",
            _page(
                b'<h2>Files <img src="x" alt="C:\\&amp;copy; C:\\#"></h2>'
                b'<h2>C:\\<img src="x" alt="#foo"></h2>'
                b'<table><tr><td>C:\\<img src="x" alt="[x]"></td>'
                b'<td>C:\\<img src="x" alt="&amp;copy;"></td></tr></table>'
            ),
        ),
        "https://example.org/a/r69-m4-prose": (
            "text/html; charset=utf-8",
            _page(b"<p>Use [label](docs) and `x` in prose today.</p>"),
        ),
        "https://example.org/a/r69-l1-zwsp-entity": (
            "text/html; charset=utf-8",
            _page(
                b"<p>Check &amp;co&#8203;py; and &amp;#&#8203;35; and "
                b"&amp;co<span>&#8203;</span>py; and \\&amp;co&#8203;py; today.</p>"
            ),
        ),
        "https://example.org/a/r69-l3-video-tilde": (
            "text/html; charset=utf-8",
            _page(
                b'<p><a href="/i">~<video src="v">~old~</video>~</a> and '
                b'<a href="/j">~<video src="v"><del>old</del></video>~</a></p>'
            ),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes, (mode, url, hermes)
                assert hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert "raw_html" not in hermes, (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            h1 = by_url["https://example.org/a/r69-h1-atx"].to_hermes_dict()["content"]
            assert h1.count(r"Version \#") == 2, (mode, h1)

            m1 = by_url["https://example.org/a/r69-m1-links"].to_hermes_dict()["content"]
            assert r"https://example.org/i?x=3\&copy;=foo" in m1, (mode, m1)
            assert r"[`[x]`](https://example.org/j?x=3\&copy;=foo)" in m1, (mode, m1)

            if mode in ("full", "raw"):
                m2 = by_url["https://example.org/a/r69-m2-m3-video"].to_hermes_dict()["content"]
                # Round 90: WHATWG ada_url normalizes backslashes to '/' on special schemes.
                assert r"[https://example.org/a/v//\].mp4](https://example.org/i)" in m2, (mode, m2)
                assert r"[https://example.org/a/v//\[.mp4](https://example.org/j)" in m2, (mode, m2)
                assert r"[C:\\#frag](https://example.org/k)" in m2, (mode, m2)

                l2 = by_url["https://example.org/a/r69-l2-img-alt"].to_hermes_dict()["content"]
                assert r"C:\\\&copy;" in l2 and r"C:\\#" in l2, (mode, l2)
                assert r"## C:\\#foo" in l2, (mode, l2)
                assert r"| C:\\\[x\] |" in l2 and r"| C:\\\&copy; |" in l2, (mode, l2)

                m4 = by_url["https://example.org/a/r69-m4-prose"].to_hermes_dict()["content"]
                assert r"Use \[label\](docs) and \`x\` in prose today." in m4, (mode, m4)

                l3 = by_url["https://example.org/a/r69-l3-video-tilde"].to_hermes_dict()["content"]
                assert r"[\~\~old\~\~](https://example.org/i)" in l3, (mode, l3)
                assert r"[\~~~old~~\~](https://example.org/j)" in l3, (mode, l3)

            l1 = by_url["https://example.org/a/r69-l1-zwsp-entity"].to_hermes_dict()["content"]
            assert r"\&copy;" in l1 and r"\&#35;" in l1 and r"\\\&copy;" in l1, (mode, l1)


async def test_round70_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    atom_bytes = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<feed xmlns="http://www.w3.org/2005/Atom">'
        b"<title>Items &amp;co&#8203;py;</title>"
        b"<entry><title>&lt;12&#8203;3@example.org&gt;</title></entry>"
        b"</feed>"
    )

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r70-m1-img-bang": (
            "text/html; charset=utf-8",
            _page(b'<h2><img src="i.png" alt="New!"><a href="/guide">Guide</a></h2>'),
        ),
        "https://example.org/a/r70-m2-data-img-ref": (
            "text/html; charset=utf-8",
            _page(
                b'<p><img src="data:image/png;base64,AA==" alt="icon">: Draft</p>'
                b'<p><img src="data:image/png;base64,AA==" alt="icon">(draft)</p>'
            ),
        ),
        "https://example.org/a/r70-m3-del": (
            "text/html; charset=utf-8",
            _page(
                b"<p><del>Backtick (`) then <code>git show HEAD~1</code>.</del></p>"
                b"<p><del>Use [foo](bar~~1~~baz) end</del></p>"
                b"<p><del>See &lt;https://example.org/~~old~~&gt; end</del></p>"
            ),
        ),
        "https://example.org/a/r70-l1-img-hash": (
            "text/html; charset=utf-8",
            _page(b'<h2>Version <img src="x" alt="#"></h2><h2><img src="x" alt="#"></h2>'),
        ),
        "https://example.org/a/r70-l2-zwsp-attrs": (
            "text/html; charset=utf-8",
            _page(
                b'<h2>Files <img src="x" alt="&amp;co&#8203;py;"></h2>'
                b'<p>See documentation <a href="/i?x=3&amp;co&#8203;py;=foo" '
                b'title="&amp;co&#8203;py;">here</a> for full details today.</p>'
            ),
        ),
        "https://example.org/a/r70-l2-feed": (
            "application/atom+xml; charset=utf-8",
            atom_bytes,
        ),
        "https://example.org/a/r70-l3-stage1-dropped": (
            "text/html; charset=utf-8",
            _page(b'<p>Read &amp;co<img src="/pic">py; and &amp;co<video src="/v.mp4">x</video>py; today.</p>'),
        ),
        "https://example.org/a/r70-l4-img-space": (
            "text/html; charset=utf-8",
            _page(b'<h2>First <em><img src="x" alt=" hello"></em> end</h2>'),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes, (mode, url, hermes)
                assert hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert "raw_html" not in hermes, (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            if mode in ("full", "raw"):
                m1 = by_url["https://example.org/a/r70-m1-img-bang"].to_hermes_dict()["content"]
                assert r"## New\![Guide](https://example.org/guide)" in m1, (mode, m1)

                m2 = by_url["https://example.org/a/r70-m2-data-img-ref"].to_hermes_dict()["content"]
                assert r"\[IMAGE: icon\]: Draft" in m2, (mode, m2)
                assert r"\[IMAGE: icon\](draft)" in m2, (mode, m2)

                m3 = by_url["https://example.org/a/r70-m3-del"].to_hermes_dict()["content"]
                assert "`git show HEAD~1`" in m3, (mode, m3)
                assert r"bar\~\~1\~\~baz" in m3, (mode, m3)
                assert r"\<https://example.org/\~\~old\~\~>" in m3, (mode, m3)

                l1 = by_url["https://example.org/a/r70-l1-img-hash"].to_hermes_dict()["content"]
                assert r"## Version \#" in l1 and "## \\#" in l1, (mode, l1)

                l4 = by_url["https://example.org/a/r70-l4-img-space"].to_hermes_dict()["content"]
                assert "## First *hello* end" in l4, (mode, l4)

            l2 = by_url["https://example.org/a/r70-l2-zwsp-attrs"].to_hermes_dict()["content"]
            # Round 90: WHATWG ada_url percent-encodes ZWSP in Stage 1 too.
            assert "https://example.org/i?x=3&co%E2%80%8Bpy;=foo" in l2, (mode, l2)
            if mode not in ("auto", "article"):
                assert r"## Files \&copy;" in l2, (mode, l2)
                assert r'"\&copy;"' in l2, (mode, l2)

            l2_feed = by_url["https://example.org/a/r70-l2-feed"].to_hermes_dict()["content"]
            assert r"\&copy;" in l2_feed and r"\<123@example.org>" in l2_feed, (mode, l2_feed)

            if mode in ("auto", "article"):
                l3 = by_url["https://example.org/a/r70-l3-stage1-dropped"].to_hermes_dict()["content"]
                assert l3.count(r"\&copy;") == 2, (mode, l3)


async def test_round71_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r71-m1-zwsp-md": (
            "text/markdown; charset=utf-8",
            (
                b"![icon](data:image/png;base64,AAAA)\xe2\x80\x8b: Draft\n\n"
                b"![icon](data:image/png;base64,AAAA)\xe2\x80\x8b(draft)\n"
            ),
        ),
        "https://example.org/a/r71-m2-unclosed-md": (
            "text/markdown; charset=utf-8",
            b"![icon](data:image/png;base64,AAAA" + b" " * 2048,
        ),
        "https://example.org/a/r71-m3-del-title": (
            "text/html; charset=utf-8",
            _page(
                b'<p><del>See <a href="/docs" title="Type `)`">docs</a> and '
                b"<code>git show HEAD~1</code>.</del></p>"
            ),
        ),
        "https://example.org/a/r71-l1-img-alt-esc": (
            "text/html; charset=utf-8",
            _page(
                b'<p><img src="data:image/png;base64,AAAA" alt="C:\\"> and '
                b'<img src="data:image/png;base64,AAAA" alt="_init_"></p>'
            ),
        ),
        "https://example.org/a/r71-l2-code-data-img": (
            "text/html; charset=utf-8",
            _page(b'<p><code><img src="data:image/png;base64,AAAA" alt="icon">(draft)</code></p>'),
        ),
        "https://example.org/a/r71-l2-md-code": (
            "text/markdown; charset=utf-8",
            (
                b"```\n![icon](data:image/png;base64,AAAA)(draft)\n```\n\n"
                b"`![icon](data:image/png;base64,AAAA): Draft`\n"
            ),
        ),
        "https://example.org/a/r71-l3-md-alt-esc": (
            "text/markdown; charset=utf-8",
            (
                b"![map\\[local\\](old)](data:image/png;base64,AAAA): Draft\n\n"
                b"![C:\\\\](data:image/png;base64,AAAA)\n"
            ),
        ),
        "https://example.org/a/r71-l4-stage1-empty": (
            "text/html; charset=utf-8",
            _page(
                b"<p>Read &amp;co<ruby></ruby>py; and &amp;co<q></q>py; and "
                b"&amp;co<slot></slot>py; and &amp;co<inline-icon></inline-icon>py; today.</p>"
            ),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes, (mode, url, hermes)
                assert hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert "raw_html" not in hermes, (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            m1 = by_url["https://example.org/a/r71-m1-zwsp-md"].to_hermes_dict()["content"]
            assert r"\[IMAGE: icon\]: Draft" in m1 and r"\[IMAGE: icon\](draft)" in m1, (mode, m1)

            l2_md = by_url["https://example.org/a/r71-l2-md-code"].to_hermes_dict()["content"]
            assert "[IMAGE: icon](draft)" in l2_md and "`[IMAGE: icon]: Draft`" in l2_md, (mode, l2_md)
            assert r"\[IMAGE:" not in l2_md, (mode, l2_md)

            l3_md = by_url["https://example.org/a/r71-l3-md-alt-esc"].to_hermes_dict()["content"]
            assert r"\[IMAGE: map\[local\](old)\]: Draft" in l3_md, (mode, l3_md)
            assert r"[IMAGE: C:\\]" in l3_md, (mode, l3_md)

            if mode in ("full", "raw"):
                m3 = by_url["https://example.org/a/r71-m3-del-title"].to_hermes_dict()["content"]
                assert "`git show HEAD~1`" in m3 and 'Type `)`' in m3, (mode, m3)

                l1 = by_url["https://example.org/a/r71-l1-img-alt-esc"].to_hermes_dict()["content"]
                assert r"[IMAGE: C:\\] and [IMAGE: \_init\_]" in l1, (mode, l1)

                l2_html = by_url["https://example.org/a/r71-l2-code-data-img"].to_hermes_dict()["content"]
                assert "`[IMAGE: icon](draft)`" in l2_html, (mode, l2_html)

            if mode in ("auto", "article"):
                l4 = by_url["https://example.org/a/r71-l4-stage1-empty"].to_hermes_dict()["content"]
                assert l4.count(r"\&copy;") == 4, (mode, l4)


async def test_round72_end_to_end() -> None:
    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )
    follow = b"<p>Following paragraph.</p>"

    def _page(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + follow + b"</article></body></html>"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r72-m2-stage1-parent": (
            "text/html; charset=utf-8",
            _page(
                b'<p>Read <em>&amp;copy;</em> and <strong>&amp;#35;</strong> and '
                b'<a href="/doc">&amp;copy;</a> today.</p>'
            ),
        ),
        "https://example.org/a/r72-m3-md-blank": (
            "text/markdown; charset=utf-8",
            b"Open `tick\n\n## Heading\n\n![icon](data:image/png;base64,AAAA): Draft\n\nClose `tick\n",
        ),
        "https://example.org/a/r72-m4-md-backtick": (
            "text/markdown; charset=utf-8",
            b'![a `code` b](data:image/png;base64,AAAA "Use `one") and `two`\n',
        ),
        "https://example.org/a/r72-m5-gfm-table": (
            "text/markdown; charset=utf-8",
            b'| col | val |\n| --- | --- |\n| <img src="data:image/png;base64,AAAA" alt="a\\|b"> | 1 |\n',
        ),
        "https://example.org/a/r72-l1-nested-brackets": (
            "text/markdown; charset=utf-8",
            b"![map [old]](data:image/png;base64,AAAA): Draft\n",
        ),
        "https://example.org/a/r72-l2-html-img": (
            "text/markdown; charset=utf-8",
            b'<img data-src="/logo" src="data:image/png;base64,AAAA" alt="a > b">\n',
        ),
        "https://example.org/a/r72-l3-ref-def": (
            "text/markdown; charset=utf-8",
            b"![](data:image/png;base64,AAAA)\n\n[image]: /guide\n",
        ),
        "https://example.org/a/r72-l4-html-block": (
            "text/markdown; charset=utf-8",
            b'<img src="data:image/png;base64,AAAA" alt="_init_">\n',
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes, (mode, url, hermes)
                assert hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert "raw_html" not in hermes, (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            m2 = by_url["https://example.org/a/r72-m2-stage1-parent"].to_hermes_dict()["content"]
            assert m2.count(r"\&copy;") == 2 and r"\&#35;" in m2 and "\u00a9" not in m2, (mode, m2)

            m3 = by_url["https://example.org/a/r72-m3-md-blank"].to_hermes_dict()["content"]
            assert r"\[IMAGE: icon\]: Draft" in m3, (mode, m3)

            m4 = by_url["https://example.org/a/r72-m4-md-backtick"].to_hermes_dict()["content"]
            assert r"[IMAGE: a \`code\` b] and `two`" in m4, (mode, m4)

            m5 = by_url["https://example.org/a/r72-m5-gfm-table"].to_hermes_dict()["content"]
            assert r"| [IMAGE: a\|b] | 1 |" in m5, (mode, m5)

            l1 = by_url["https://example.org/a/r72-l1-nested-brackets"].to_hermes_dict()["content"]
            assert r"\[IMAGE: map \[old\]\]: Draft" in l1, (mode, l1)

            l2 = by_url["https://example.org/a/r72-l2-html-img"].to_hermes_dict()["content"]
            assert "[IMAGE: a > b]" in l2, (mode, l2)

            l3 = by_url["https://example.org/a/r72-l3-ref-def"].to_hermes_dict()["content"]
            assert r"\[IMAGE\]" in l3, (mode, l3)

            l4 = by_url["https://example.org/a/r72-l4-html-block"].to_hermes_dict()["content"]
            assert r"[IMAGE: \_init\_]" in l4, (mode, l4)


async def test_round73_end_to_end() -> None:
    laughs_xml = (
        b'<?xml version="1.0"?>'
        b'<!DOCTYPE lolz [<!ENTITY lol "lol">'
        b'<!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
        b'<!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">'
        b'<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">'
        b'<!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">'
        b'<!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">]>'
        b"<lolz>&lol5;</lolz>"
    )
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r73-1-bt": (
            "text/markdown; charset=utf-8",
            b"`` ![a](data:image/png;base64,AAAA)(draft)`\n",
        ),
        "https://example.org/a/r73-2-table-bt": (
            "text/markdown; charset=utf-8",
            b"A|B\n---|---\n` | ![a](data:image/png;base64,AAAA)(draft)`\n",
        ),
        "https://example.org/a/r73-2-ref-bt": (
            "text/markdown; charset=utf-8",
            b'[x]: /doc "`"\n![a](data:image/png;base64,AAAA)(draft)\n',
        ),
        "https://example.org/a/r73-2-html-bt": (
            "text/markdown; charset=utf-8",
            b'foo <img src="/logo" alt="`"> ![a](data:image/png;base64,AAAA)(draft)\n',
        ),
        "https://example.org/a/r73-3-nested": (
            "text/markdown; charset=utf-8",
            b"![a ![b](data:image/png;base64,AAAA)](data:image/png;base64,AAAA)\n",
        ),
        "https://example.org/a/r73-4-bq-ref": (
            "text/markdown; charset=utf-8",
            b"![](data:image/png;base64,AAAA)\n\n> [image]:\n>   /guide\n",
        ),
        "https://example.org/a/r73-5-bq-img": (
            "text/markdown; charset=utf-8",
            b"> Intro\n> ![first\n> second](data:image/png;base64,AAAA)\n> After\n",
        ),
        "https://example.org/a/r73-6-xml-tag": (
            "application/xml; charset=utf-8",
            b"<identity><test></identity>",
        ),
        "https://example.org/a/r73-6-xml-laughs": (
            "application/xml; charset=utf-8",
            laughs_xml,
        ),
        "https://example.org/a/r73-7-svg-parens": (
            "text/markdown; charset=utf-8",
            b"![a](data:image/svg+xml,%3Csvg%20transform=%22rotate(45)%22%3E%3C/svg%3E)\n",
        ),
        "https://example.org/a/r73-8-img-pre": (
            "text/markdown; charset=utf-8",
            (
                b'<img src="data:image/png;base64,AAAA" alt="a">\n'
                b'<pre>\n<img src="data:image/png;base64,AAAA" alt="_init_">\n</pre>\n'
            ),
        ),
        "https://example.org/a/r73-9-html-attr": (
            "text/markdown; charset=utf-8",
            (
                b'<img src="data:image/png;base64,AAAA" alt="x=1&notebook=2">\n'
                b'<img src="data:image/png;base64,AAAA" alt="Print &copycat">\n'
            ),
        ),
        "https://example.org/a/r73-10-fence-indent": (
            "text/markdown; charset=utf-8",
            b"  \n   ```\n   hello\n   ```\n",
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        results = await extractor.extract_many(list(pages), mode="auto")
        by_url = {r.url: r for r in results}

        for url, res in by_url.items():
            hermes = res.to_hermes_dict()
            assert hermes["raw_content"] == hermes["content"], (url, hermes)
            assert "raw_html" not in hermes, (url, hermes)
            assert _analyze_fences(hermes["content"])[1] is False, (url, hermes["content"])
            json.dumps(hermes, ensure_ascii=False).encode("utf-8")
            if url == "https://example.org/a/r73-6-xml-laughs":
                assert hermes["content"] == "", hermes
                assert "Rejected unsafe XML entity expansion" in hermes["error"], hermes
            else:
                assert "error" not in hermes, (url, hermes)

        assert r"`` \[IMAGE: a\](draft)`" in by_url["https://example.org/a/r73-1-bt"].to_hermes_dict()["content"]
        assert (
            r"\[IMAGE: a\](draft)"
            in by_url["https://example.org/a/r73-2-table-bt"].to_hermes_dict()["content"]
        )
        assert (
            r"\[IMAGE: a\](draft)"
            in by_url["https://example.org/a/r73-2-ref-bt"].to_hermes_dict()["content"]
        )
        assert (
            r"\[IMAGE: a\](draft)"
            in by_url["https://example.org/a/r73-2-html-bt"].to_hermes_dict()["content"]
        )
        nested = by_url["https://example.org/a/r73-3-nested"].to_hermes_dict()["content"]
        assert "data:image/" not in nested and "[IMAGE: a" in nested, nested
        assert r"\[IMAGE\]" in by_url["https://example.org/a/r73-4-bq-ref"].to_hermes_dict()["content"]
        assert (
            "> Intro\n> [IMAGE: first second]\n> After"
            in by_url["https://example.org/a/r73-5-bq-img"].to_hermes_dict()["content"]
        )
        xml_tag = by_url["https://example.org/a/r73-6-xml-tag"].to_hermes_dict()["content"]
        assert "```" in xml_tag and "<identity><test></identity>" in xml_tag, xml_tag
        assert "[IMAGE: a]" in by_url["https://example.org/a/r73-7-svg-parens"].to_hermes_dict()["content"]
        img_pre = by_url["https://example.org/a/r73-8-img-pre"].to_hermes_dict()["content"]
        assert "[IMAGE: a]\n<pre>\n[IMAGE: _init_]\n</pre>" in img_pre, img_pre
        html_attr = by_url["https://example.org/a/r73-9-html-attr"].to_hermes_dict()["content"]
        assert "[IMAGE: x=1&notebook=2]" in html_attr and "[IMAGE: Print &copycat]" in html_attr, html_attr
        fence_indent = by_url["https://example.org/a/r73-10-fence-indent"].to_hermes_dict()["content"]
        assert "   ```\n   hello\n   ```" in fence_indent, fence_indent


async def test_round74_end_to_end() -> None:
    deep_xml = b"<section>" * 257 + b"text" + b"</section>" * 257
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r74-h2-paren": (
            "text/markdown; charset=utf-8",
            b"[doc](a(b))![a](data:image/png;base64,AAAA)(draft)\n",
        ),
        "https://example.org/a/r74-m1-nested-title": (
            "text/markdown; charset=utf-8",
            b'![outer ![b [text](/x "a ]")](data:image/png;base64,AAAA)](data:image/png;base64,AAAA)\n',
        ),
        "https://example.org/a/r74-m2-html-alt-data": (
            "text/markdown; charset=utf-8",
            b'<img src="data:image/png;base64,AAAA" alt="data:image/png;base64,AAAA">\n',
        ),
        "https://example.org/a/r74-m3-img-heading-ref": (
            "text/markdown; charset=utf-8",
            b'<img src="data:image/png;base64,AAAA" alt="a">\n# Title\n[image: a]: /doc\n',
        ),
        "https://example.org/a/r74-m4-deep-xml": (
            "application/xml; charset=utf-8",
            deep_xml,
        ),
        "https://example.org/a/r74-l1-num-entity": (
            "text/markdown; charset=utf-8",
            (
                b'<img src="data:image/png;base64,AAAA" alt="&#x41">\n'
                b'<img src="data:image/png;base64,AAAA" alt="&#0000000000000065;">\n'
                b'<img src="data:image/png;base64,AAAA" alt="&#65">\n'
            ),
        ),
        "https://example.org/a/r74-l2-esc-gt": (
            "text/markdown; charset=utf-8",
            b"![a](<data:image/png;base64,AAAA\\>x>)\n",
        ),
        "https://example.org/a/r74-l3-email-bt": (
            "text/markdown; charset=utf-8",
            b"Intro <1`@example.com> ![a](data:image/png;base64,AAAA)(draft)`\n",
        ),
        "https://example.org/a/r74-l4-nested-html-entity": (
            "text/markdown; charset=utf-8",
            b'![outer <img src="data:image/png;base64,AAAA" alt="A &amp; B">](data:image/png;base64,AAAA)\n',
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        results = await extractor.extract_many(list(pages), mode="auto")
        by_url = {r.url: r for r in results}

        for url, res in by_url.items():
            hermes = res.to_hermes_dict()
            assert "error" not in hermes, (url, hermes)
            assert hermes["raw_content"] == hermes["content"], (url, hermes)
            assert "raw_html" not in hermes, (url, hermes)
            assert _analyze_fences(hermes["content"])[1] is False, (url, hermes["content"])
            json.dumps(hermes, ensure_ascii=False).encode("utf-8")

        assert (
            r"[doc](a(b))\[IMAGE: a\](draft)"
            in by_url["https://example.org/a/r74-h2-paren"].to_hermes_dict()["content"]
        )
        m1 = by_url["https://example.org/a/r74-m1-nested-title"].to_hermes_dict()["content"]
        assert "data:image/" not in m1 and r'[IMAGE: outer \[IMAGE: b \[text\](/x "a \]")\]]' in m1, m1
        m2 = by_url["https://example.org/a/r74-m2-html-alt-data"].to_hermes_dict()["content"]
        assert r"[IMAGE: \[IMAGE\]]" in m2 and "data:image/" not in m2, m2
        m3 = by_url["https://example.org/a/r74-m3-img-heading-ref"].to_hermes_dict()["content"]
        assert r"\[IMAGE: a\]" + "\n# Title\n[image: a]: /doc" in m3, m3
        m4 = by_url["https://example.org/a/r74-m4-deep-xml"].to_hermes_dict()["content"]
        assert "```" in m4 and "<section>" in m4 and "text" in m4, m4
        l1 = by_url["https://example.org/a/r74-l1-num-entity"].to_hermes_dict()["content"]
        assert l1.count("[IMAGE: A]") == 3, l1
        assert "[IMAGE: a]" in by_url["https://example.org/a/r74-l2-esc-gt"].to_hermes_dict()["content"]
        assert (
            r"Intro <1`@example.com> \[IMAGE: a\](draft)`"
            in by_url["https://example.org/a/r74-l3-email-bt"].to_hermes_dict()["content"]
        )
        l4 = by_url["https://example.org/a/r74-l4-nested-html-entity"].to_hermes_dict()["content"]
        assert r"[IMAGE: outer \[IMAGE: A & B\]]" in l4, l4


async def test_round75_end_to_end() -> None:
    from tls_extract.extractors import strip_data_uri_images

    nested_html = b'<img src="data:image/png;base64,AAAA" alt="a&#92;*b">'
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r75-m1-idemp": (
            "text/markdown; charset=utf-8",
            (
                b'<img src="data:image/png;base64,AAAA" alt="da&#8203;ta:image/png;base64,BBBB">\n\n'
                b"![data\\:image/png;base64,BBBB](data:image/png;base64,AAAA)\n"
            ),
        ),
        "https://example.org/a/r75-m2-obf-src": (
            "text/markdown; charset=utf-8",
            (
                b'<img src="&#100;ata:image/png;base64,AAAA" alt="a">\n'
                b'<img src="data&colon;image/png;base64,AAAA" alt="b">\n'
                b"![c](&#100;ata:image/png;base64,AAAA)\n"
                b"![d](data\\:image/png;base64,AAAA)\n"
            ),
        ),
        "https://example.org/a/r75-m3-ref-img": (
            "text/markdown; charset=utf-8",
            (
                b"![a][id]\n\n[id]: data:image/png;base64,AAAA\n\n"
                b"![b][id2](draft)\n\n[id2]: data:image/svg+xml,%3Csvg/%3E\n"
            ),
        ),
        "https://example.org/a/r75-l1-email-prefix": (
            "text/markdown; charset=utf-8",
            (
                b"Intro <!`@example.com> ![a](data:image/png;base64,AAAA)(draft)`\n"
                b"Intro </`@example.com> ![b](data:image/png;base64,AAAA)(draft)`\n"
                b"Intro <?`@example.com> ![c](data:image/png;base64,AAAA)(draft)`\n"
                b"Intro <!A`@example.com> ![d](data:image/png;base64,AAAA)(draft)`\n"
            ),
        ),
        "https://example.org/a/r75-l2-nested-bs": (
            "text/markdown; charset=utf-8",
            b"![outer " + nested_html + b"](data:image/png;base64,BBBB)\n",
        ),
        "https://example.org/a/r75-l3-title": (
            "text/markdown; charset=utf-8",
            b'<img src="data:image/png;base64,AAAA" alt="a">\n# Title\n[image: a]: /doc\n',
        ),
        "https://example.org/a/r75-l3-ref-title": (
            "text/markdown; charset=utf-8",
            b"# Title ![a][id]\n\n[id]: data:image/png;base64,AAAA\n",
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        results = await extractor.extract_many(list(pages), mode="auto")
        by_url = {r.url: r for r in results}

        for url, res in by_url.items():
            hermes = res.to_hermes_dict()
            assert "error" not in hermes, (url, hermes)
            assert hermes["raw_content"] == hermes["content"], (url, hermes)
            assert "raw_html" not in hermes, (url, hermes)
            assert _analyze_fences(hermes["content"])[1] is False, (url, hermes["content"])
            assert strip_data_uri_images(hermes["content"]) == hermes["content"], (url, hermes["content"])
            json.dumps(hermes, ensure_ascii=False).encode("utf-8")

        m1 = by_url["https://example.org/a/r75-m1-idemp"].to_hermes_dict()["content"]
        assert m1.count(r"[IMAGE: \[IMAGE\]]") == 2 and "data:image/" not in m1, m1

        m2 = by_url["https://example.org/a/r75-m2-obf-src"].to_hermes_dict()["content"]
        for ch in ("a", "b", "c", "d"):
            assert f"[IMAGE: {ch}]" in m2, (ch, m2)

        m3 = by_url["https://example.org/a/r75-m3-ref-img"].to_hermes_dict()["content"]
        assert "[IMAGE: a]" in m3 and r"\[IMAGE: b\](draft)" in m3 and "data:image/" not in m3, m3

        l1 = by_url["https://example.org/a/r75-l1-email-prefix"].to_hermes_dict()["content"]
        for ch in ("a", "b", "c", "d"):
            assert rf"\[IMAGE: {ch}\](draft)`" in l1, (ch, l1)

        l2 = by_url["https://example.org/a/r75-l2-nested-bs"].to_hermes_dict()["content"]
        assert r"[IMAGE: outer \[IMAGE: a\\\*b\]]" in l2, l2

        l3_res = by_url["https://example.org/a/r75-l3-title"]
        l3 = l3_res.to_hermes_dict()
        assert l3_res.title == "Title" and l3["title"] == "Title", l3
        assert l3["content"] == r"\[IMAGE: a\]" + "\n# Title\n[image: a]: /doc", l3

        l3_ref = by_url["https://example.org/a/r75-l3-ref-title"].to_hermes_dict()
        assert l3_ref["title"] == "Title [IMAGE: a]", l3_ref


async def test_round76_end_to_end() -> None:
    from tls_extract.extractors import strip_data_uri_images

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r76-m1-ul": (
            "text/markdown; charset=utf-8",
            b"- one\n- [id]: data:image/png;base64,AAAA\n  two\n\n![a][id]\n",
        ),
        "https://example.org/a/r76-m1-ol": (
            "text/markdown; charset=utf-8",
            b"1. one\n2. [id]: data:image/png;base64,AAAA\n   two\n\n![a][id]\n",
        ),
        "https://example.org/a/r76-m1-fence": (
            "text/markdown; charset=utf-8",
            b"- [id]: data:image/png;base64,AAAA\n  ```\n  code\n  ```\n\n![a][id]\n",
        ),
        "https://example.org/a/r76-m2-shadowed": (
            "text/markdown; charset=utf-8",
            b"![a][id] [doc][id]\n\n[id]: data:image/png;base64,AAAA\n[id]: /other\n",
        ),
        "https://example.org/a/r76-m3-left-brk-a": (
            "text/markdown; charset=utf-8",
            b"[x]![a](data:image/png;base64,AAAA)\n\n[x]: /doc\n",
        ),
        "https://example.org/a/r76-m3-left-brk-b": (
            "text/markdown; charset=utf-8",
            b"[x]: /doc\n\n![x]![a](data:image/png;base64,AAAA)\n",
        ),
        "https://example.org/a/r76-m4-indent-code": (
            "text/markdown; charset=utf-8",
            b"![a][id]\n\n[doc]: /x\n    [id]: data:image/png;base64,AAAA\n",
        ),
        "https://example.org/a/r76-m4-indent-3": (
            "text/markdown; charset=utf-8",
            b"![a][id]\n\n   [id]: data:image/png;base64,AAAA\n",
        ),
        "https://example.org/a/r76-m5-active-opener": (
            "text/markdown; charset=utf-8",
            (
                b"[doc][id](![a](data&colon;image/png;base64,AAAA))\n\n[id]: /a\n\n"
                b"text ](![b](data&colon;image/png;base64,AAAA))\n"
            ),
        ),
        "https://example.org/a/r76-m6-ws-obf": (
            "text/markdown; charset=utf-8",
            (
                b"[id]: < data&colon;image/png;base64,AAAA>\n\n![a][id]\n\n"
                b"![b](<&#32;data&colon;image/png;base64,AAAA>)\n\n"
                b'<img src="da&#9;ta:image/png;base64,AAAA" alt="c">\n'
                b'<img src="da&#10;ta:image/png;base64,AAAA" alt="d">\n'
            ),
        ),
        "https://example.org/a/r76-m7-gfm-pipe": (
            "text/markdown; charset=utf-8",
            (
                b"| col |\n| --- |\n| ![alt][a\\|b] |\n| ![a\\|b][] |\n| ![a\\|b] |\n\n"
                b"[a|b]: data:image/png;base64,AAAA\n"
            ),
        ),
        "https://example.org/a/r76-m8-setext-no": (
            "text/markdown; charset=utf-8",
            b"===\n[id]: data:image/png;base64,AAAA\n\n![a][id]\n",
        ),
        "https://example.org/a/r76-m8-setext-yes": (
            "text/markdown; charset=utf-8",
            b"Heading\n===\n[id]: data:image/png;base64,AAAA\n\n![a][id]\n",
        ),
        "https://example.org/a/r76-l1-code-ws": (
            "text/markdown; charset=utf-8",
            "`![![a](\u00a0data&colon;image/png;base64,AAAA)](data:image/png;base64,AAAA)`\n".encode(),
        ),
        "https://example.org/a/r76-l2-email-prefix": (
            "text/markdown; charset=utf-8",
            (
                b"Intro <?a@example.com> ![a](data:image/png;base64,AAAA)(draft) ?>\n"
                b"Intro <!--a@example.com> ![b](data:image/png;base64,AAAA)(draft) -->\n"
            ),
        ),
        "https://example.org/a/r76-l3-title-u2028": (
            "text/markdown; charset=utf-8",
            "not heading\u2028# False\n\n# Real\n".encode(),
        ),
        "https://example.org/a/r76-l3-title-ref": (
            "text/markdown; charset=utf-8",
            b"# [id]: data&colon;image/png;base64,AAAA\n\n# Real\n",
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        results = await extractor.extract_many(list(pages), mode="auto")
        by_url = {r.url: r for r in results}

        for url, res in by_url.items():
            hermes = res.to_hermes_dict()
            assert "error" not in hermes, (url, hermes)
            assert hermes["raw_content"] == hermes["content"], (url, hermes)
            assert "raw_html" not in hermes, (url, hermes)
            assert _analyze_fences(hermes["content"])[1] is False, (url, hermes["content"])
            assert strip_data_uri_images(hermes["content"]) == hermes["content"], (url, hermes["content"])
            json.dumps(hermes, ensure_ascii=False).encode("utf-8")

        assert by_url["https://example.org/a/r76-m1-ul"].to_hermes_dict()["content"] == "- one\n-\n  two\n\n[IMAGE: a]"
        assert (
            by_url["https://example.org/a/r76-m1-ol"].to_hermes_dict()["content"]
            == "1. one\n2.\n   two\n\n[IMAGE: a]"
        )
        assert (
            by_url["https://example.org/a/r76-m1-fence"].to_hermes_dict()["content"]
            == "-\n  ```\n  code\n  ```\n\n[IMAGE: a]"
        )
        m2 = by_url["https://example.org/a/r76-m2-shadowed"].to_hermes_dict()["content"]
        assert m2 == "[IMAGE: a] [doc][id]", m2
        assert by_url["https://example.org/a/r76-m3-left-brk-a"].to_hermes_dict()["content"] == (
            r"[x]\[IMAGE: a\]" + "\n\n[x]: /doc"
        )
        assert by_url["https://example.org/a/r76-m3-left-brk-b"].to_hermes_dict()["content"] == (
            "[x]: /doc\n\n" + r"![x]\[IMAGE: a\]"
        )
        assert by_url["https://example.org/a/r76-m4-indent-code"].to_hermes_dict()["content"] == (
            "![a][id]\n\n[doc]: /x\n    [id]: [IMAGE]"
        )
        assert by_url["https://example.org/a/r76-m4-indent-3"].to_hermes_dict()["content"] == "[IMAGE: a]"
        m5 = by_url["https://example.org/a/r76-m5-active-opener"].to_hermes_dict()["content"]
        assert "[doc][id]([IMAGE: a])" in m5 and "text ]([IMAGE: b])" in m5, m5
        m6 = by_url["https://example.org/a/r76-m6-ws-obf"].to_hermes_dict()["content"]
        for ch in ("a", "b", "c", "d"):
            assert f"[IMAGE: {ch}]" in m6, (ch, m6)
        m7 = by_url["https://example.org/a/r76-m7-gfm-pipe"].to_hermes_dict()["content"]
        assert "[IMAGE: alt]" in m7 and m7.count(r"[IMAGE: a\|b]") == 2 and "data:image/" not in m7, m7
        assert (
            by_url["https://example.org/a/r76-m8-setext-no"].to_hermes_dict()["content"]
            == "===\n[id]: [IMAGE]\n\n![a][id]"
        )
        assert (
            by_url["https://example.org/a/r76-m8-setext-yes"].to_hermes_dict()["content"]
            == "Heading\n===\n\n[IMAGE: a]"
        )
        assert (
            by_url["https://example.org/a/r76-l1-code-ws"].to_hermes_dict()["content"] == "`[IMAGE: [IMAGE: a]]`"
        )
        l2 = by_url["https://example.org/a/r76-l2-email-prefix"].to_hermes_dict()["content"]
        assert r"Intro <?a@example.com> \[IMAGE: a\](draft) ?>" in l2, l2
        assert r"Intro <!--a@example.com> \[IMAGE: b\](draft) -->" in l2, l2
        assert by_url["https://example.org/a/r76-l3-title-u2028"].to_hermes_dict()["title"] == "Real"
        assert (
            by_url["https://example.org/a/r76-l3-title-ref"].to_hermes_dict()["title"]
            == "[id]: data&colon;image/png;base64,AAAA"
        )


async def test_round77_end_to_end() -> None:
    from tls_extract.extractors import strip_data_uri_images

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r77-m1-list-after-para": (
            "text/markdown; charset=utf-8",
            b"one\n- [id]: data:image/png;base64,AAAA\n  two\n\n![a][id]\n",
        ),
        "https://example.org/a/r77-m2-consec-dropped": (
            "text/markdown; charset=utf-8",
            b"- [id]: data:image/png;base64,AAAA\n\n  [b]: data:image/png;base64,BBBB\n\n  two\n\n![a][id]\n",
        ),
        "https://example.org/a/r77-m3-nested-lists": (
            "text/markdown; charset=utf-8",
            b"- one\n- - [id]: data:image/png;base64,AAAA\n  - next\n\n![a][id]\n",
        ),
        "https://example.org/a/r77-m4-post-fence-ref": (
            "text/markdown; charset=utf-8",
            b"10. ```\n    ```\n    [id]: data&colon;image/png;base64,AAAA\n\n![a][id]\n",
        ),
        "https://example.org/a/r77-m5-para-sep": (
            "text/markdown; charset=utf-8",
            b"foo\n> [id]: data:image/png;base64,AAAA\n[doc]: /other\n\n![a][id]\n",
        ),
        "https://example.org/a/r77-m6-shortcut-fallback": (
            "text/markdown; charset=utf-8",
            b"[doc](![a](data&colon;image/png;base64,AAAA)\n\n[doc]: /a\n",
        ),
        "https://example.org/a/r77-m7-nested-ref": (
            "text/markdown; charset=utf-8",
            b"![outer [doc][id](![a](data&colon;image/png;base64,AAAA))](data:image/png;base64,AAAA)\n\n[id]: /a\n",
        ),
        "https://example.org/a/r77-m8-code-idemp": (
            "text/markdown; charset=utf-8",
            b"`![outer [doc](![a](data&colon;image/png;base64,AAAA))](data:image/png;base64,AAAA)`\n",
        ),
        "https://example.org/a/r77-m9-may-contain": (
            "text/markdown; charset=utf-8",
            b'<img\tsrc="da&#9;ta:image/png;base64,AAAA" alt="ok">\n',
        ),
        "https://example.org/a/r77-m10-pipe-ref-esc": (
            "text/markdown; charset=utf-8",
            b"| col |\n| --- |\n| ![a\\|b](data:image/png;base64,AAAA) |\n\n[IMAGE: a|b]: /doc\n",
        ),
        "https://example.org/a/r77-m11-phys-setext": (
            "text/markdown; charset=utf-8",
            b"> Heading\n===\n[id]: data:image/png;base64,AAAA\n\n![a][id]\n",
        ),
        "https://example.org/a/r77-m12-gfm-table-ref": (
            "text/markdown; charset=utf-8",
            b"| H |\n| --- |\n| x |\n    [id]: data:image/png;base64,AAAA\n\n![a][id]\n",
        ),
        "https://example.org/a/r77-m13-charset": (
            "text/html",
            b'<script/>const t="<meta charset=cp1251>";</script><meta charset=utf-8><p>caf\xc3\xa9</p>',
        ),
        "https://example.org/a/r77-l2-ref-bs-space": (
            "text/markdown; charset=utf-8",
            b"![\\ ][\\ ]\n\n[\\ ]: data:image/png;base64,AAAA\n",
        ),
        "https://example.org/a/r77-l4-angle-nl": (
            "text/markdown; charset=utf-8",
            b"![a](<\ndata:image/png;base64,AAAA>)\n",
        ),
        "https://example.org/a/r77-l5-contig-indent": (
            "text/markdown; charset=utf-8",
            b"[doc]: /x\n    line1\n\n    ![a](data:image/png;base64,AAAA)\n",
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        results = await extractor.extract_many(list(pages), mode="auto")
        by_url = {r.url: r for r in results}

        for url, res in by_url.items():
            hermes = res.to_hermes_dict()
            assert "error" not in hermes, (url, hermes)
            assert hermes["raw_content"] == hermes["content"], (url, hermes)
            assert "raw_html" not in hermes, (url, hermes)
            assert _analyze_fences(hermes["content"])[1] is False, (url, hermes["content"])
            assert strip_data_uri_images(hermes["content"]) == hermes["content"], (url, hermes["content"])
            json.dumps(hermes, ensure_ascii=False).encode("utf-8")

        assert by_url["https://example.org/a/r77-m1-list-after-para"].to_hermes_dict()["content"] == (
            "one\n\n-\n  two\n\n[IMAGE: a]"
        )
        assert by_url["https://example.org/a/r77-m2-consec-dropped"].to_hermes_dict()["content"] == (
            "-\n  two\n\n[IMAGE: a]"
        )
        assert by_url["https://example.org/a/r77-m3-nested-lists"].to_hermes_dict()["content"] == (
            "- one\n-\n  - next\n\n[IMAGE: a]"
        )
        assert by_url["https://example.org/a/r77-m4-post-fence-ref"].to_hermes_dict()["content"] == (
            "10. ```\n    ```\n\n[IMAGE: a]"
        )
        assert by_url["https://example.org/a/r77-m5-para-sep"].to_hermes_dict()["content"] == (
            "foo\n\n[doc]: /other\n\n[IMAGE: a]"
        )
        assert by_url["https://example.org/a/r77-m6-shortcut-fallback"].to_hermes_dict()["content"] == (
            "[doc]([IMAGE: a]\n\n[doc]: /a"
        )
        m7 = by_url["https://example.org/a/r77-m7-nested-ref"].to_hermes_dict()["content"]
        assert "data:image/" not in m7 and "data&colon;" not in m7 and "[IMAGE: outer" in m7, m7
        m8 = by_url["https://example.org/a/r77-m8-code-idemp"].to_hermes_dict()["content"]
        assert "data:image/" not in m8 and "data&colon;" not in m8, m8
        assert by_url["https://example.org/a/r77-m9-may-contain"].to_hermes_dict()["content"] == "[IMAGE: ok]"
        m10 = by_url["https://example.org/a/r77-m10-pipe-ref-esc"].to_hermes_dict()["content"]
        assert r"\[IMAGE: a\|b\]" in m10, m10
        assert by_url["https://example.org/a/r77-m11-phys-setext"].to_hermes_dict()["content"] == (
            "> Heading\n===\n[id]: [IMAGE]\n\n![a][id]"
        )
        assert by_url["https://example.org/a/r77-m12-gfm-table-ref"].to_hermes_dict()["content"] == (
            "| H |\n| --- |\n| x |\n    [id]: [IMAGE]\n\n![a][id]"
        )
        assert "caf\u00e9" in by_url["https://example.org/a/r77-m13-charset"].to_hermes_dict()["content"]
        l2 = by_url["https://example.org/a/r77-l2-ref-bs-space"].to_hermes_dict()["content"]
        assert l2 == r"[IMAGE: \\]", l2
        l4 = by_url["https://example.org/a/r77-l4-angle-nl"].to_hermes_dict()["content"]
        assert l4.startswith("![a](<\n"), l4
        assert by_url["https://example.org/a/r77-l5-contig-indent"].to_hermes_dict()["content"] == (
            "[doc]: /x\n    line1\n\n    [IMAGE: a]"
        )


async def test_round78_end_to_end() -> None:
    from tls_extract.extractors import strip_data_uri_images

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r78-h1-deep": (
            "text/markdown; charset=utf-8",
            b"![outer " + b"[a][" * 1100 + b"x" + b"]" * 1100 + b"](data:image/png;base64,AAAA)\n\n[a]: /x\n",
        ),
        "https://example.org/a/r78-m1-nested-dropped": (
            "text/markdown; charset=utf-8",
            b"- [a]: data:image/png;base64,AAAA\n  - [b]: data:image/png;base64,BBBB\n    two\n\n![x][a]\n",
        ),
        "https://example.org/a/r78-m2-exit-para-sep": (
            "text/markdown; charset=utf-8",
            b"> foo\n> > [a]: data:image/png;base64,AAAA\n[doc]: /x\n\n![x][a]\n",
        ),
        "https://example.org/a/r78-m3-mixed-tb": (
            "text/markdown; charset=utf-8",
            b"1. - - - [a]: data:image/png;base64,AAAA\n         two\n\n![x][a]\n",
        ),
        "https://example.org/a/r78-m4-wide-spaces": (
            "text/markdown; charset=utf-8",
            b"-    [a]: data:image/png;base64,AAAA\n      [doc]: /x\n\n[doc]\n",
        ),
        "https://example.org/a/r78-m4-wide-tab": (
            "text/markdown; charset=utf-8",
            b"-\t[a]: data:image/png;base64,AAAA\n      [doc]: /x\n\n[doc]\n",
        ),
        "https://example.org/a/r78-m5-after-table": (
            "text/markdown; charset=utf-8",
            b"| H |\n|---|\n2. [i]: data&colon;image/png;base64,AAAA\n\n![x][i]\n",
        ),
        "https://example.org/a/r78-m5-after-ref": (
            "text/markdown; charset=utf-8",
            b"[a]: /url\n2. [i]: data&colon;image/png;base64,AAAA\n\n![x][i]\n",
        ),
        "https://example.org/a/r78-m6-code-idemp": (
            "text/markdown; charset=utf-8",
            b'`![o <span title="![x](data&colon;image/png;base64,AAAA)">](data:image/png;base64,AAAA)`\n',
        ),
        "https://example.org/a/r78-m7-epoch-ok": (
            "text/markdown; charset=utf-8",
            b"[outer ![b [doc](/url)](/pic)](![a](data&colon;image/png;base64,AAAA))\n",
        ),
        "https://example.org/a/r78-m7-epoch-fail": (
            "text/markdown; charset=utf-8",
            b"[outer ![b [doc](/url)] text](![a](data&colon;image/png;base64,AAAA))\n",
        ),
        "https://example.org/a/r78-m8-script-dbl": (
            "text/html",
            b'<script><!--<script></script><meta charset=cp1251>--></script><meta charset=utf-8><p>caf\xc3\xa9</p>',
        ),
        "https://example.org/a/r78-m8-svg-title": (
            "text/html",
            b"<svg><title/></svg><meta charset=utf-8><p>caf\xc3\xa9</p>",
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        results = await extractor.extract_many(list(pages), mode="auto")
        by_url = {r.url: r for r in results}

        for url, res in by_url.items():
            hermes = res.to_hermes_dict()
            assert "error" not in hermes, (url, hermes)
            assert hermes["raw_content"] == hermes["content"], (url, hermes)
            assert "raw_html" not in hermes, (url, hermes)
            assert _analyze_fences(hermes["content"])[1] is False, (url, hermes["content"])
            assert strip_data_uri_images(hermes["content"]) == hermes["content"], (url, hermes["content"])
            json.dumps(hermes, ensure_ascii=False).encode("utf-8")

        h1 = by_url["https://example.org/a/r78-h1-deep"].to_hermes_dict()["content"]
        assert "data:image/" not in h1 and h1.startswith("[IMAGE: outer "), h1[:100]

        assert by_url["https://example.org/a/r78-m1-nested-dropped"].to_hermes_dict()["content"] == (
            "-\n  -\n    two\n\n[IMAGE: x]"
        )
        assert by_url["https://example.org/a/r78-m2-exit-para-sep"].to_hermes_dict()["content"] == (
            "> foo\n\n[doc]: /x\n\n[IMAGE: x]"
        )
        m3 = by_url["https://example.org/a/r78-m3-mixed-tb"].to_hermes_dict()["content"]
        assert "- - -" not in m3 and "[IMAGE: x]" in m3, m3

        assert by_url["https://example.org/a/r78-m4-wide-spaces"].to_hermes_dict()["content"] == (
            "-    [doc]: /x\n\n[doc]"
        )
        assert by_url["https://example.org/a/r78-m4-wide-tab"].to_hermes_dict()["content"] == (
            "-\t[doc]: /x\n\n[doc]"
        )
        m5_t = by_url["https://example.org/a/r78-m5-after-table"].to_hermes_dict()["content"]
        assert "[IMAGE: x]" in m5_t and "data&colon;" not in m5_t, m5_t
        m5_r = by_url["https://example.org/a/r78-m5-after-ref"].to_hermes_dict()["content"]
        assert "[IMAGE: x]" in m5_r and "data&colon;" not in m5_r, m5_r

        assert (
            by_url["https://example.org/a/r78-m6-code-idemp"].to_hermes_dict()["content"]
            == '`[IMAGE: o <span title="[IMAGE: x]">]`'
        )
        assert "data&colon;" in by_url["https://example.org/a/r78-m7-epoch-ok"].to_hermes_dict()["content"]
        assert "[IMAGE: a]" in by_url["https://example.org/a/r78-m7-epoch-fail"].to_hermes_dict()["content"]
        assert "caf\u00e9" in by_url["https://example.org/a/r78-m8-script-dbl"].to_hermes_dict()["content"]
        assert "caf\u00e9" in by_url["https://example.org/a/r78-m8-svg-title"].to_hermes_dict()["content"]


async def test_round79_end_to_end() -> None:
    from tls_extract.extractors import strip_data_uri_images

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r79-1a-nested-ref": (
            "text/markdown; charset=utf-8",
            b"- [a]: /url\n  2. [i]: data&colon;image/png;base64,AAAA\n     two\n\n![x][i]\n",
        ),
        "https://example.org/a/r79-1b-indented-lit": (
            "text/markdown; charset=utf-8",
            b"- [a]: /url\n      ![x][i]\n\n[i]: data:image/png;base64,AAAA\n",
        ),
        "https://example.org/a/r79-2a-foo-open": (
            "text/markdown; charset=utf-8",
            b"![a][[x](/foo[)]\n\n[a]: data:image/png;base64,AAAA\n",
        ),
        "https://example.org/a/r79-2b-foo-close": (
            "text/markdown; charset=utf-8",
            b"![a][[x](/foo])\n\n[a]: data:image/png;base64,AAAA\n",
        ),
        "https://example.org/a/r79-2c-foo-title": (
            "text/markdown; charset=utf-8",
            b'![a][[x](/foo "]")\n\n[a]: data:image/png;base64,AAAA\n',
        ),
        "https://example.org/a/r79-3a-wide-bq": (
            "text/markdown; charset=utf-8",
            b"-    [a]: data:image/png;base64,AAAA\n     > quoted\n     > text\n",
        ),
        "https://example.org/a/r79-3b-wide-tbl": (
            "text/markdown; charset=utf-8",
            b"-    [a]: data:image/png;base64,AAAA\n     - | H |\n       |---|\n       | V |\n",
        ),
        "https://example.org/a/r79-4-wide-indent": (
            "text/markdown; charset=utf-8",
            b"-    [a]: data:image/png;base64,AAAA\n         first\n         second\n      [doc]: /x\n\n[doc]\n",
        ),
        "https://example.org/a/r79-5a-fence-collide": (
            "text/markdown; charset=utf-8",
            b"-    [a]: data:image/png;base64,AAAA\n      ```\n         ```\n      ```\n     tail\n",
        ),
        "https://example.org/a/r79-5b-fence-tabs": (
            "text/markdown; charset=utf-8",
            b"-    [a]: data:image/png;base64,AAAA\n      ```\n\t\tfoo\n      ```\n",
        ),
        "https://example.org/a/r79-6a-svg-cdata": (
            "text/html",
            b"<svg><![CDATA[<meta charset=cp1251>]]></svg><meta charset=utf-8><p>caf\xc3\xa9</p>",
        ),
        "https://example.org/a/r79-6b-svg-font": (
            "text/html",
            (
                b'<svg><font color=red><script>"<meta charset=cp1251>"</script></font></svg>'
                b"<meta charset=utf-8><p>caf\xc3\xa9</p>"
            ),
        ),
        "https://example.org/a/r79-6c-math-annot": (
            "text/html",
            (
                b'<math><annotation-xml encoding="text&#47;html"><script/>'
                b"<meta charset=cp1251></script></annotation-xml></math>"
                b"<meta charset=utf-8><p>caf\xc3\xa9</p>"
            ),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes, (mode, url, hermes)
                assert hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert "raw_html" not in hermes, (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                assert strip_data_uri_images(hermes["content"]) == hermes["content"], (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            r1a = by_url["https://example.org/a/r79-1a-nested-ref"].to_hermes_dict()["content"]
            assert "[IMAGE: x]" in r1a and "data&colon;" not in r1a, (mode, r1a)
            r1b = by_url["https://example.org/a/r79-1b-indented-lit"].to_hermes_dict()["content"]
            assert "![x][i]" in r1b and "data:image/" not in r1b, (mode, r1b)

            r2a = by_url["https://example.org/a/r79-2a-foo-open"].to_hermes_dict()["content"]
            assert r2a.startswith("![a][[x](/foo[)]"), (mode, r2a)
            r2b = by_url["https://example.org/a/r79-2b-foo-close"].to_hermes_dict()["content"]
            assert r2b == r"\[IMAGE: a\][[x](/foo])", (mode, r2b)
            r2c = by_url["https://example.org/a/r79-2c-foo-title"].to_hermes_dict()["content"]
            assert r2c == r'\[IMAGE: a\][[x](/foo "]")', (mode, r2c)

            assert by_url["https://example.org/a/r79-3a-wide-bq"].to_hermes_dict()["content"] == (
                "-    > quoted\n     > text"
            )
            assert by_url["https://example.org/a/r79-3b-wide-tbl"].to_hermes_dict()["content"] == (
                "-    - | H |\n       |---|\n       | V |"
            )
            r4 = by_url["https://example.org/a/r79-4-wide-indent"].to_hermes_dict()["content"]
            assert r4.startswith("-    ```") and "first" in r4 and "second" in r4 and "[doc]: /x" in r4, (mode, r4)

            r5a = by_url["https://example.org/a/r79-5a-fence-collide"].to_hermes_dict()["content"]
            assert _analyze_fences(r5a) == (1, False) and "````" in r5a, (mode, r5a)
            r5a_segs = _iter_markdown_segments(r5a)
            assert any("tail" in chunk for kind, chunk in r5a_segs if kind == "prose"), (mode, r5a_segs)

            r5b = by_url["https://example.org/a/r79-5b-fence-tabs"].to_hermes_dict()["content"]
            assert _analyze_fences(r5b) == (1, False) and "foo" in r5b, (mode, r5b)

            for html_url in (
                "https://example.org/a/r79-6a-svg-cdata",
                "https://example.org/a/r79-6b-svg-font",
                "https://example.org/a/r79-6c-math-annot",
            ):
                assert "caf\u00e9" in by_url[html_url].to_hermes_dict()["content"], (mode, html_url)


async def test_round80_end_to_end() -> None:
    from tls_extract.extractors import strip_data_uri_images

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r80-1-indented-ref": (
            "text/markdown; charset=utf-8",
            b"[a]:\n    /url\n2. [i]: data&colon;image/png;base64,AAAA\n   two\n\n![x][i]\n",
        ),
        "https://example.org/a/r80-2-title-fence": (
            "text/markdown; charset=utf-8",
            b'[a]: /url "one\n```\ntwo"\n```\n\n# Title\n\n[i]: data&colon;image/png;base64,AAAA\n\n![x][i]\n',
        ),
        "https://example.org/a/r80-3a-wide-nested-fence": (
            "text/markdown; charset=utf-8",
            b"-    [a]: data:image/png;base64,AAAA\n      -    ```\n           abc\n              ```\n           tail\n",
        ),
        "https://example.org/a/r80-3b-wide-nested-ref": (
            "text/markdown; charset=utf-8",
            b"-    [a]: data:image/png;base64,AAAA\n      -    item\n\n              [doc]: /x\n\n[doc]\n",
        ),
        "https://example.org/a/r80-4-sibling-split": (
            "text/markdown; charset=utf-8",
            b"-    [a]: data:image/png;base64,AAAA\n         first\n-     b\n  tail\n",
        ),
        "https://example.org/a/r80-5-tab-collide": (
            "text/markdown; charset=utf-8",
            b"-  [a]: data:image/png;base64,AAAA\n    ```\n\t\t```\n    ```\n   tail\n",
        ),
        "https://example.org/a/r80-6a-mglyph": (
            "text/html",
            (
                b"<math><mi><mglyph><mi><script/><meta charset=cp1251></script>"
                b"</mi></mglyph></mi></math><meta charset=utf-8><p>caf\xc3\xa9</p>"
            ),
        ),
        "https://example.org/a/r80-6b-malignmark": (
            "text/html",
            (
                b"<math><mi><malignmark><mtext><script/><meta charset=cp1251></script>"
                b"</mtext></malignmark></mi></math><meta charset=utf-8><p>caf\xc3\xa9</p>"
            ),
        ),
        "https://example.org/a/r80-7-annot-ws": (
            "text/html",
            (
                b'<math><annotation-xml encoding=" text/html "><script/>'
                b"<meta charset=utf-8></script></annotation-xml></math>"
                b"<meta charset=cp1251><p>caf\xc3\xa9</p>"
            ),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes, (mode, url, hermes)
                assert hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert "raw_html" not in hermes, (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                assert strip_data_uri_images(hermes["content"]) == hermes["content"], (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            r1 = by_url["https://example.org/a/r80-1-indented-ref"].to_hermes_dict()["content"]
            assert "[IMAGE: x]" in r1 and "data&colon;" not in r1, (mode, r1)

            r2 = by_url["https://example.org/a/r80-2-title-fence"].to_hermes_dict()
            assert r2["title"] == "Title" and "[IMAGE: x]" in r2["content"], (mode, r2)
            assert "data&colon;" not in r2["content"], (mode, r2)

            r3a = by_url["https://example.org/a/r80-3a-wide-nested-fence"].to_hermes_dict()["content"]
            assert _analyze_fences(r3a) == (1, False) and "abc" in r3a, (mode, r3a)
            assert any("tail" in chunk for kind, chunk in _iter_markdown_segments(r3a) if kind == "prose"), (
                mode,
                r3a,
            )

            r3b = by_url["https://example.org/a/r80-3b-wide-nested-ref"].to_hermes_dict()["content"]
            assert "data:image/" not in r3b and "[doc]: /x" in r3b, (mode, r3b)

            r4 = by_url["https://example.org/a/r80-4-sibling-split"].to_hermes_dict()["content"]
            assert _analyze_fences(r4) == (1, False) and "first" in r4, (mode, r4)
            assert any("tail" in chunk for kind, chunk in _iter_markdown_segments(r4) if kind == "prose"), (
                mode,
                r4,
            )

            r5 = by_url["https://example.org/a/r80-5-tab-collide"].to_hermes_dict()["content"]
            assert _analyze_fences(r5) == (1, False) and "````" in r5, (mode, r5)
            assert any("tail" in chunk for kind, chunk in _iter_markdown_segments(r5) if kind == "prose"), (
                mode,
                r5,
            )

            for html_url in (
                "https://example.org/a/r80-6a-mglyph",
                "https://example.org/a/r80-6b-malignmark",
                "https://example.org/a/r80-7-annot-ws",
            ):
                assert "caf\u00e9" in by_url[html_url].to_hermes_dict()["content"], (mode, html_url)


async def test_round81_end_to_end() -> None:
    from tls_extract.extractors import strip_data_uri_images

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r81-1-after-fence": (
            "text/markdown; charset=utf-8",
            (
                b"-    [a]: data:image/png;base64,AAAA\n"
                b"      -    ```\n"
                b"           ```\n"
                b"           [i]: data&colon;image/png;base64,AAAA\n\n![x][i]\n"
            ),
        ),
        "https://example.org/a/r81-1-after-ic": (
            "text/markdown; charset=utf-8",
            (
                b"-    [a]: data:image/png;base64,AAAA\n"
                b"      -    item\n\n"
                b"               code\n\n"
                b"              [i]: data&colon;image/png;base64,AAAA\n\n![x][i]\n"
            ),
        ),
        "https://example.org/a/r81-1-after-html": (
            "text/markdown; charset=utf-8",
            (
                b"-    [a]: data:image/png;base64,AAAA\n"
                b"      -    item\n\n"
                b"           <div>\n           hi\n           </div>\n\n"
                b"              [i]: data&colon;image/png;base64,AAAA\n\n![x][i]\n"
            ),
        ),
        "https://example.org/a/r81-2-pre-slash": (
            "text/markdown; charset=utf-8",
            b"<pre/>\n[i]: data&colon;image/png;base64,AAAA\n\n![x][i]\n",
        ),
        "https://example.org/a/r81-2-pre-close": (
            "text/markdown; charset=utf-8",
            b"</pre>\n[i]: data&colon;image/png;base64,AAAA\n\n![x][i]\n",
        ),
        "https://example.org/a/r81-3-doctype-lc": (
            "text/markdown; charset=utf-8",
            b"<!doctype html>\n<p>keep</p>\n\n[i]: data&colon;image/png;base64,AAAA\n\n![x][i]\n",
        ),
        "https://example.org/a/r81-4-s1": (
            "text/markdown; charset=utf-8",
            b"-    [a]: data:image/png;base64,AAAA\n        -  ```\n           abc\n           \t```\n           tail\n",
        ),
        "https://example.org/a/r81-4-s2": (
            "text/markdown; charset=utf-8",
            b"-    [a]: data:image/png;base64,AAAA\n        -\t```\n            abc\n               ```\n            tail\n",
        ),
        "https://example.org/a/r81-5-parent-ic": (
            "text/markdown; charset=utf-8",
            b"-    [a]: data:image/png;base64,AAAA\n      -    item\n\n          [doc]: /x\n\n[doc]\n",
        ),
        "https://example.org/a/r81-6-iframe": (
            "text/markdown; charset=utf-8",
            b"<iframe>\n\n# Head\n\n[i]: data&colon;image/png;base64,AAAA\n\n![x][i]\n",
        ),
        "https://example.org/a/r81-6-title": (
            "text/markdown; charset=utf-8",
            b"<title>\n\n# Head\n\n[i]: data&colon;image/png;base64,AAAA\n\n![x][i]\n",
        ),
        "https://example.org/a/r81-7-annot-svg": (
            "text/html",
            (
                b"<math><annotation-xml><svg><desc><script/><meta charset=cp1251></script>"
                b"</desc></svg></annotation-xml></math><meta charset=utf-8><p>caf\xc3\xa9</p>"
            ),
        ),
        "https://example.org/a/r81-7-annot-g-svg": (
            "text/html",
            (
                b"<math><annotation-xml><g><svg><desc><script/><meta charset=cp1251></script>"
                b"</desc></svg></g></annotation-xml></math><meta charset=utf-8><p>caf\xc3\xa9</p>"
            ),
        ),
        "https://example.org/a/r81-8-svg-slash": (
            "text/html",
            (
                b"<math><mi><svg/><mglyph><script/><meta charset=utf-8></script>"
                b"</mglyph></mi></math><meta charset=cp1251><p>caf\xc3\xa9</p>"
            ),
        ),
        "https://example.org/a/r81-8-math-slash": (
            "text/html",
            (
                b"<math><mi><math/><mglyph><script/><meta charset=utf-8></script>"
                b"</mglyph></mi></math><meta charset=cp1251><p>caf\xc3\xa9</p>"
            ),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes, (mode, url, hermes)
                assert hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert "raw_html" not in hermes, (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                assert strip_data_uri_images(hermes["content"]) == hermes["content"], (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            for md_url in (
                "https://example.org/a/r81-1-after-fence",
                "https://example.org/a/r81-1-after-ic",
                "https://example.org/a/r81-1-after-html",
            ):
                txt = by_url[md_url].to_hermes_dict()["content"]
                assert "[IMAGE: x]" in txt and "data&colon;" not in txt, (mode, md_url, txt)

            assert (
                by_url["https://example.org/a/r81-2-pre-slash"].to_hermes_dict()["content"]
                == "<pre/>\n[i]: data&colon;image/png;base64,AAAA\n\n![x][i]"
            )
            assert (
                by_url["https://example.org/a/r81-2-pre-close"].to_hermes_dict()["content"]
                == "</pre>\n[i]: data&colon;image/png;base64,AAAA\n\n![x][i]"
            )

            r3 = by_url["https://example.org/a/r81-3-doctype-lc"].to_hermes_dict()["content"]
            assert "<!doctype html>" in r3 and "<p>keep</p>" in r3 and "[IMAGE: x]" in r3, (mode, r3)

            for s_url in (
                "https://example.org/a/r81-4-s1",
                "https://example.org/a/r81-4-s2",
            ):
                s_md = by_url[s_url].to_hermes_dict()["content"]
                assert _analyze_fences(s_md) == (1, False), (mode, s_url, s_md)
                assert any("tail" in chunk for kind, chunk in _iter_markdown_segments(s_md) if kind == "prose"), (
                    mode,
                    s_url,
                    s_md,
                )

            r5 = by_url["https://example.org/a/r81-5-parent-ic"].to_hermes_dict()["content"]
            assert _analyze_fences(r5) == (1, False), (mode, r5)
            assert any("[doc]: /x" in chunk for kind, chunk in _iter_markdown_segments(r5) if kind == "fence"), (
                mode,
                r5,
            )

            for t_url in (
                "https://example.org/a/r81-6-iframe",
                "https://example.org/a/r81-6-title",
            ):
                t_d = by_url[t_url].to_hermes_dict()
                assert t_d["title"] == "Head" and "[IMAGE: x]" in t_d["content"], (mode, t_url, t_d)
                assert "data&colon;" not in t_d["content"], (mode, t_url, t_d)

            for utf8_url in (
                "https://example.org/a/r81-7-annot-svg",
                "https://example.org/a/r81-8-svg-slash",
                "https://example.org/a/r81-8-math-slash",
            ):
                assert "caf\u00e9" in by_url[utf8_url].to_hermes_dict()["content"], (mode, utf8_url)

            neg = by_url["https://example.org/a/r81-7-annot-g-svg"].to_hermes_dict()["content"]
            assert "caf\u00e9" not in neg and "caf\u0413\u00a9" in neg, (mode, neg)


async def test_round82_end_to_end() -> None:
    from tls_extract.extractors import strip_data_uri_images

    intro = (
        b"<p>This detailed technical documentation article provides plenty of context so "
        b"that article extraction uses the primary article extractor while retaining every "
        b"paragraph, media element, table, list, link, and formatted price update.</p>"
    )

    def _html(body: bytes) -> bytes:
        return b"<html><body><article>" + intro + body + b"</article></body></html>"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r82-h1-script": (
            "text/html; charset=utf-8",
            _html(
                b"<p>before</p><script/>HIDDEN</script>"
                b"<style/>HIDDEN</style><iframe/>HIDDEN</iframe>"
                b"<template/>HIDDEN</template><div hidden/>HIDDEN</div>"
                b"<span hidden/>HIDDEN</span>"
                b"<svg><desc><script/>HIDDEN</script></desc></svg>"
                b"<math><mi><script/>HIDDEN</script></mi></math>"
                b'<p>after <a href=https://example.com/>link</a></p>'
            ),
        ),
        "https://example.org/a/r82-h2-nested-tab": (
            "text/markdown; charset=utf-8",
            (
                b"-    [a]: data:image/png;base64,AAAA\n"
                b"      -    -    -\t```\n"
                b"                    abc\n"
                b"                    ```\n"
                b"                    tail\n"
            ),
        ),
        "https://example.org/a/r82-h3-indented-ref": (
            "text/markdown; charset=utf-8",
            b"- item\n-    [b]: data:image/png;base64,AAAA\n    [i]: data&colon;image/png;base64,AAAA\n\n![x][i]\n",
        ),
        "https://example.org/a/r82-h3-indented-doc": (
            "text/markdown; charset=utf-8",
            b"- item\n-    [b]: data:image/png;base64,AAAA\n    [doc]: /x\n\n[doc]\n",
        ),
        "https://example.org/a/r82-m1-svg-span": (
            "text/html",
            b"<svg><desc><span></desc><script/><meta charset=utf-8></script></svg><meta charset=cp1251><p>caf\xc3\xa9</p>",
        ),
        "https://example.org/a/r82-m1-math-span": (
            "text/html",
            b"<math><mi><span></mi><script/><meta charset=utf-8></script></math><meta charset=cp1251><p>caf\xc3\xa9</p>",
        ),
        "https://example.org/a/r82-m1-svg-div": (
            "text/html",
            (
                b"<svg><desc><div></desc><script/><meta charset=utf-8></script>"
                b"</div></desc></svg><meta charset=cp1251><p>caf\xc3\xa9</p>"
            ),
        ),
        "https://example.org/a/r82-m2-comment": (
            "text/markdown; charset=utf-8",
            b"<!-- sample --!>\n# Hidden\n-->\n# Real\n",
        ),
        "https://example.org/a/r82-m2-pi": (
            "text/markdown; charset=utf-8",
            b"<?>\n# Real\n",
        ),
        "https://example.org/a/r82-m3-longs-open": (
            "text/markdown; charset=utf-8",
            "<\u017fcript>\n\n# Real\n".encode(),
        ),
        "https://example.org/a/r82-m3-longs-close": (
            "text/markdown; charset=utf-8",
            "<pre>\n</\u017fcript>\n# Fake\n</pre>\n# Real\n".encode(),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes, (mode, url, hermes)
                assert hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert "raw_html" not in hermes, (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                assert strip_data_uri_images(hermes["content"]) == hermes["content"], (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            h1 = by_url["https://example.org/a/r82-h1-script"].to_hermes_dict()["content"]
            assert "HIDDEN" not in h1 and "before" in h1 and "after" in h1, (mode, h1)
            assert "https://example.com/" in h1, (mode, h1)

            h2 = by_url["https://example.org/a/r82-h2-nested-tab"].to_hermes_dict()["content"]
            assert _analyze_fences(h2) == (1, False) and "abc" in h2, (mode, h2)
            assert any("tail" in chunk for kind, chunk in _iter_markdown_segments(h2) if kind == "prose"), (mode, h2)

            h3_i = by_url["https://example.org/a/r82-h3-indented-ref"].to_hermes_dict()["content"]
            assert _analyze_fences(h3_i) == (1, False) and "![x][i]" in h3_i, (mode, h3_i)
            assert any("[i]:" in chunk for kind, chunk in _iter_markdown_segments(h3_i) if kind == "fence"), (
                mode,
                h3_i,
            )

            h3_d = by_url["https://example.org/a/r82-h3-indented-doc"].to_hermes_dict()["content"]
            assert _analyze_fences(h3_d) == (1, False) and "[doc]" in h3_d, (mode, h3_d)
            assert any("[doc]: /x" in chunk for kind, chunk in _iter_markdown_segments(h3_d) if kind == "fence"), (
                mode,
                h3_d,
            )

            # Round 91: _extract_html_meta_charsets() now uses markupever (html5ever); </desc> and </mi>
            # do not close open <span>, so all three keep <meta charset=utf-8> in foreign content and pick cp1251.
            for m1_url in (
                "https://example.org/a/r82-m1-svg-span",
                "https://example.org/a/r82-m1-math-span",
            ):
                raw_m1 = by_url[m1_url].raw_html or ""
                assert "caf\u00e9" not in raw_m1 and "caf\u0413\u00a9" in raw_m1, (mode, m1_url, raw_m1)
            m1_div = by_url["https://example.org/a/r82-m1-svg-div"].to_hermes_dict()["content"]
            assert "caf\u00e9" not in m1_div and "caf\u0413\u00a9" in m1_div, (mode, m1_div)

            for title_url in (
                "https://example.org/a/r82-m2-comment",
                "https://example.org/a/r82-m2-pi",
                "https://example.org/a/r82-m3-longs-open",
                "https://example.org/a/r82-m3-longs-close",
            ):
                assert by_url[title_url].to_hermes_dict()["title"] == "Real", (mode, title_url)


async def test_round83_end_to_end() -> None:
    from tls_extract.extractors import strip_data_uri_images

    def _next_data_page(md_content: str) -> bytes:
        payload = json.dumps(
            {
                "props": {
                    "pageProps": {
                        "article": {
                            "title": "R83 Story",
                            "content": md_content,
                        }
                    }
                }
            }
        )
        return (
            '<!doctype html><html><head><meta charset="utf-8"></head><body>'
            '<div id="__next"></div>'
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        ).encode()

    h2_fence_md = "para\n-    [b]: data:image/png;base64,AAAA\n  2. ```\n     foo\n     ```"
    h2_ref_md = "para\n-    [b]: data:image/png;base64,AAAA\n  2. [doc]: /x\n\n[doc]"
    h2_hr_md = "para\n-    [b]: data:image/png;base64,AAAA\n  ---"
    h4_md = "data:image/png;" * 4000 + " trailing"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r83-h1-rss-slash": (
            "application/rss+xml; charset=utf-8",
            (
                b'<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel>'
                b"<title>Feed</title><item><title>T</title>"
                b"<description>before &lt;span hidden/&gt;HIDDEN&lt;/span&gt; after</description>"
                b"</item></channel></rss>"
            ),
        ),
        "https://example.org/a/r83-h1-rss-attr": (
            "application/rss+xml; charset=utf-8",
            (
                b'<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel>'
                b"<title>Feed</title><item><title>T</title>"
                b"<description>before &lt;span hidden&gt;HIDDEN&lt;/span&gt; after</description>"
                b"</item></channel></rss>"
            ),
        ),
        "https://example.org/a/r83-h1-atom-html": (
            "application/atom+xml; charset=utf-8",
            (
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<feed xmlns="http://www.w3.org/2005/Atom"><title>Feed</title>'
                b'<entry><title>T</title><summary type="html">'
                b"before &lt;span hidden&gt;HIDDEN&lt;/span&gt; after"
                b"</summary></entry></feed>"
            ),
        ),
        "https://example.org/a/r83-h1-atom-xhtml": (
            "application/atom+xml; charset=utf-8",
            (
                b'<?xml version="1.0" encoding="utf-8"?>'
                b'<feed xmlns="http://www.w3.org/2005/Atom"><title>Feed</title>'
                b'<entry><title>T</title><summary type="xhtml">'
                b'<div xmlns="http://www.w3.org/1999/xhtml">'
                b'before <span hidden="hidden">HIDDEN</span> after</div>'
                b"</summary></entry></feed>"
            ),
        ),
        "https://example.org/a/r83-h2-fence-md": ("text/markdown; charset=utf-8", h2_fence_md.encode()),
        "https://example.org/a/r83-h2-ref-md": ("text/markdown; charset=utf-8", h2_ref_md.encode()),
        "https://example.org/a/r83-h2-hr-md": ("text/markdown; charset=utf-8", h2_hr_md.encode()),
        "https://example.org/a/r83-h2-fence-spa": ("text/html; charset=utf-8", _next_data_page(h2_fence_md)),
        "https://example.org/a/r83-h2-ref-spa": ("text/html; charset=utf-8", _next_data_page(h2_ref_md)),
        "https://example.org/a/r83-h2-hr-spa": (
            "text/html; charset=utf-8",
            _next_data_page(
                h2_hr_md + "\n\nFollowing detailed context paragraph for SPA rescue threshold."
            ),
        ),
        "https://example.org/a/r83-h3-html": (
            "text/html; charset=utf-8",
            b"<math><mtext><div><p>x</div></mtext><script/>VISIBLE</math><p>after</p>",
        ),
        "https://example.org/a/r83-h3-charset": (
            "text/html",
            (
                b"<math><mtext><div><p>x</div></mtext><script/>"
                b"<meta charset=utf-8></script><meta charset=cp1251><p>caf\xc3\xa9</p>"
            ),
        ),
        "https://example.org/a/r83-h4-md": ("text/markdown; charset=utf-8", h4_md.encode()),
        "https://example.org/a/r83-h4-spa": ("text/html; charset=utf-8", _next_data_page(h4_md)),
        "https://example.org/a/r83-m1-pt-slash": ("text/html; charset=utf-8", b"<plaintext/>literal"),
        "https://example.org/a/r83-m1-pt": ("text/html; charset=utf-8", b"<plaintext>literal"),
        "https://example.org/a/r83-m1-rss": (
            "application/rss+xml; charset=utf-8",
            (
                b'<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel>'
                b"<title>Feed</title><item><title>T</title>"
                b"<description>before &lt;plaintext/&gt;literal</description>"
                b"</item></channel></rss>"
            ),
        ),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes, (mode, url, hermes)
                assert hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert "raw_html" not in hermes, (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                assert strip_data_uri_images(hermes["content"]) == hermes["content"], (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            for feed_url in (
                "https://example.org/a/r83-h1-rss-slash",
                "https://example.org/a/r83-h1-rss-attr",
                "https://example.org/a/r83-h1-atom-html",
                "https://example.org/a/r83-h1-atom-xhtml",
            ):
                txt = by_url[feed_url].to_hermes_dict()["content"]
                assert "before after" in txt and "HIDDEN" not in txt, (mode, feed_url, txt)

            assert by_url["https://example.org/a/r83-h2-fence-md"].to_hermes_dict()["content"] == (
                "para\n\n2.   ```\n     foo\n     ```"
            )
            assert by_url["https://example.org/a/r83-h2-ref-md"].to_hermes_dict()["content"] == (
                "para\n\n2.   [doc]: /x\n\n[doc]"
            )
            assert by_url["https://example.org/a/r83-h2-hr-md"].to_hermes_dict()["content"] == "para\n\n---"

            if mode in ("auto", "article"):
                s_fence = by_url["https://example.org/a/r83-h2-fence-spa"].to_hermes_dict()["content"]
                assert "data:image" not in s_fence and "para\n\n2." in s_fence, (mode, s_fence)
                s_ref = by_url["https://example.org/a/r83-h2-ref-spa"].to_hermes_dict()["content"]
                assert "data:image" not in s_ref and "para\n\n2." in s_ref, (mode, s_ref)
                s_hr = by_url["https://example.org/a/r83-h2-hr-spa"].to_hermes_dict()["content"]
                assert "data:image" not in s_hr and "para\n\n---" in s_hr, (mode, s_hr)

            h3_html = by_url["https://example.org/a/r83-h3-html"].to_hermes_dict()["content"]
            assert "x" in h3_html and "VISIBLE" in h3_html and "after" in h3_html, (mode, h3_html)

            h3_cs = by_url["https://example.org/a/r83-h3-charset"].to_hermes_dict()["content"]
            assert "caf\u00e9" in h3_cs and "caf\u0413\u00a9" not in h3_cs, (mode, h3_cs)

            h4_res = by_url["https://example.org/a/r83-h4-md"].to_hermes_dict()["content"]
            assert "trailing" in h4_res, (mode, h4_res[-80:])
            if mode in ("auto", "article"):
                h4_spa = by_url["https://example.org/a/r83-h4-spa"].to_hermes_dict()["content"]
                assert "trailing" in h4_spa, (mode, h4_spa[-80:])

            for pt_url in (
                "https://example.org/a/r83-m1-pt-slash",
                "https://example.org/a/r83-m1-pt",
            ):
                pt = by_url[pt_url].to_hermes_dict()["content"]
                assert pt == "literal" and "</plaintext>" not in pt and "</body>" not in pt, (mode, pt_url, pt)

            rss_pt = by_url["https://example.org/a/r83-m1-rss"].to_hermes_dict()["content"]
            assert "before literal" in rss_pt and "</div>" not in rss_pt, (mode, rss_pt)


async def test_round84_end_to_end() -> None:
    from tls_extract.extractors import strip_data_uri_images

    def _next_data_page(md_content: str) -> bytes:
        payload = json.dumps(
            {
                "props": {
                    "pageProps": {
                        "article": {
                            "title": "R84 Story",
                            "content": md_content,
                        }
                    }
                }
            }
        )
        return (
            '<!doctype html><html><head><meta charset="utf-8"></head><body>'
            '<div id="__next"></div>'
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        ).encode()

    def _rss_desc(desc_escaped: bytes) -> bytes:
        return (
            b'<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel>'
            b"<title>Feed</title><item><title>T</title><description>"
            + desc_escaped
            + b"</description></item></channel></rss>"
        )

    def _atom_summary(summary_escaped: bytes) -> bytes:
        return (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<feed xmlns="http://www.w3.org/2005/Atom"><title>Feed</title>'
            b'<entry><title>T</title><summary type="html">'
            + summary_escaped
            + b"</summary></entry></feed>"
        )

    h1_md = "data:image/png" * 4000 + ";base64,AAAA"
    m1_md = "para\n-    [b]: data:image/png;base64,AAAA\n  2.     x = 1\n         y = 2"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r84-h1-md": ("text/markdown; charset=utf-8", h1_md.encode()),
        "https://example.org/a/r84-h1-spa": (
            "text/html; charset=utf-8",
            _next_data_page(h1_md + "\n\nTrailing context paragraph for SPA rescue verification."),
        ),
        "https://example.org/a/r84-h2-html": (
            "text/html; charset=utf-8",
            (
                b"<math><mtext><p>x<li>y</li><dd>d</dd><dt>t</dt>"
                b"<button>a<button>b</button></mtext><script/>VISIBLE</math><p>after</p>"
            ),
        ),
        "https://example.org/a/r84-h2-charset": (
            "text/html",
            (
                b"<math><mtext><p>x<li>y</li></mtext><script/>"
                b"<meta charset=utf-8></script><meta charset=cp1251><p>caf\xc3\xa9</p>"
            ),
        ),
        "https://example.org/a/r84-h2-rss": (
            "application/rss+xml; charset=utf-8",
            _rss_desc(
                b"&lt;math&gt;&lt;mtext&gt;&lt;p&gt;x&lt;li&gt;y&lt;/li&gt;&lt;/mtext&gt;"
                b"&lt;script/&gt;VISIBLE&lt;/math&gt;&lt;p&gt;after&lt;/p&gt;"
            ),
        ),
        "https://example.org/a/r84-h3-rss-body": (
            "application/rss+xml; charset=utf-8",
            _rss_desc(b"&lt;body hidden&gt;HIDDEN&lt;/body&gt;"),
        ),
        "https://example.org/a/r84-h3-rss-html": (
            "application/rss+xml; charset=utf-8",
            _rss_desc(b"&lt;html hidden&gt;&lt;body&gt;HIDDEN&lt;/body&gt;&lt;/html&gt;"),
        ),
        "https://example.org/a/r84-h3-atom-body": (
            "application/atom+xml; charset=utf-8",
            _atom_summary(b"&lt;body hidden&gt;HIDDEN&lt;/body&gt;"),
        ),
        "https://example.org/a/r84-h3-atom-html": (
            "application/atom+xml; charset=utf-8",
            _atom_summary(b"&lt;html hidden&gt;&lt;body&gt;HIDDEN&lt;/body&gt;&lt;/html&gt;"),
        ),
        "https://example.org/a/r84-m1-md": ("text/markdown; charset=utf-8", m1_md.encode()),
        "https://example.org/a/r84-m1-spa": (
            "text/html; charset=utf-8",
            _next_data_page(m1_md + "\n\nTrailing context paragraph for SPA rescue verification."),
        ),
    }
    for tag in ("plaintext", "textarea", "xmp", "script", "style", "iframe"):
        pages[f"https://example.org/a/r84-m2-rss-{tag}"] = (
            "application/rss+xml; charset=utf-8",
            _rss_desc(
                f"&lt;p&gt;before&lt;/p&gt;&lt;noscript&gt;&lt;{tag}&gt;HIDDEN"
                f"&lt;/noscript&gt;&lt;p&gt;after&lt;/p&gt;".encode()
            ),
        )

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes, (mode, url, hermes)
                assert hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert "raw_html" not in hermes, (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                assert strip_data_uri_images(hermes["content"]) == hermes["content"], (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            h1_res = by_url["https://example.org/a/r84-h1-md"].to_hermes_dict()["content"]
            assert "[IMAGE]" in h1_res and ";base64,AAAA" not in h1_res, (mode, h1_res[-80:])
            if mode in ("auto", "article"):
                h1_spa = by_url["https://example.org/a/r84-h1-spa"].to_hermes_dict()["content"]
                assert "[IMAGE]" in h1_spa and ";base64,AAAA" not in h1_spa, (mode, h1_spa[-80:])

            h2_html = by_url["https://example.org/a/r84-h2-html"].to_hermes_dict()["content"]
            assert "VISIBLE" in h2_html and "after" in h2_html, (mode, h2_html)
            h2_cs = by_url["https://example.org/a/r84-h2-charset"].to_hermes_dict()["content"]
            assert "caf\u00e9" in h2_cs and "caf\u0413\u00a9" not in h2_cs, (mode, h2_cs)
            h2_rss = by_url["https://example.org/a/r84-h2-rss"].to_hermes_dict()["content"]
            assert "VISIBLE" in h2_rss and "after" in h2_rss, (mode, h2_rss)

            for h3_url in (
                "https://example.org/a/r84-h3-rss-body",
                "https://example.org/a/r84-h3-rss-html",
                "https://example.org/a/r84-h3-atom-body",
                "https://example.org/a/r84-h3-atom-html",
            ):
                assert "HIDDEN" not in by_url[h3_url].to_hermes_dict()["content"], (mode, h3_url)

            assert by_url["https://example.org/a/r84-m1-md"].to_hermes_dict()["content"] == (
                "para\n\n2.     x = 1\n       y = 2"
            )
            if mode in ("auto", "article"):
                m1_spa = by_url["https://example.org/a/r84-m1-spa"].to_hermes_dict()["content"]
                assert "data:image" not in m1_spa and "2.     x = 1\n       y = 2" in m1_spa, (mode, m1_spa)

            for tag in ("plaintext", "textarea", "xmp", "script", "style", "iframe"):
                txt = by_url[f"https://example.org/a/r84-m2-rss-{tag}"].to_hermes_dict()["content"]
                assert "before after" in txt and "HIDDEN" not in txt, (mode, tag, txt)


async def test_round85_end_to_end() -> None:
    from tls_extract.extractors import strip_data_uri_images

    def _rss_desc(desc_escaped: bytes) -> bytes:
        return (
            b'<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel>'
            b"<title>Feed</title><item><title>T</title><description>"
            + desc_escaped
            + b"</description></item></channel></rss>"
        )

    def _atom_summary(summary_escaped: bytes) -> bytes:
        return (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<feed xmlns="http://www.w3.org/2005/Atom"><title>Feed</title>'
            b'<entry><title>T</title><summary type="html">'
            + summary_escaped
            + b"</summary></entry></feed>"
        )

    h1_doc = (
        b"<!doctype html><html><noscript></noscript>"
        b"<body hidden><h1>HIDDEN</h1><p>HIDDEN</p></body></html>"
    )
    h1_escaped = (
        b"&lt;!doctype html&gt;&lt;html&gt;&lt;noscript&gt;&lt;/noscript&gt;"
        b"&lt;body hidden&gt;&lt;p&gt;HIDDEN&lt;/p&gt;&lt;/body&gt;&lt;/html&gt;"
    )
    h2_hidden_esc = (
        b'before &lt;img hidden alt="HIDDEN" src="data:image/png;base64,AAAA"&gt; after'
    )
    h2_script_esc = (
        b'before &lt;img alt="&amp;lt;script&amp;gt;" src="data:image/png;base64,AAAA"&gt; after'
    )
    m1_md = 'para\n-    [b]: data:image/png;base64,AAAA\n  2.     s = """a   \n\n\n         b"""'

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r85-h1-html": ("text/html; charset=utf-8", h1_doc),
        "https://example.org/a/r85-h1-rss": ("application/rss+xml; charset=utf-8", _rss_desc(h1_escaped)),
        "https://example.org/a/r85-h1-atom": ("application/atom+xml; charset=utf-8", _atom_summary(h1_escaped)),
        "https://example.org/a/r85-h2-rss-hidden": ("application/rss+xml; charset=utf-8", _rss_desc(h2_hidden_esc)),
        "https://example.org/a/r85-h2-atom-hidden": (
            "application/atom+xml; charset=utf-8",
            _atom_summary(h2_hidden_esc),
        ),
        "https://example.org/a/r85-h2-rss-script": ("application/rss+xml; charset=utf-8", _rss_desc(h2_script_esc)),
        "https://example.org/a/r85-h2-atom-script": (
            "application/atom+xml; charset=utf-8",
            _atom_summary(h2_script_esc),
        ),
        "https://example.org/a/r85-h3-html": (
            "text/html; charset=utf-8",
            (
                b"<math><mtext><td>a<tr>b<caption>c<thead>d</mtext>"
                b"<script/>VISIBLE</math><p>after</p>"
            ),
        ),
        "https://example.org/a/r85-h3-charset": (
            "text/html",
            (
                b"<math><mtext><td>a</mtext><script/>"
                b"<meta charset=utf-8></script><meta charset=cp1251><p>caf\xc3\xa9</p>"
                b"</math><p>after</p>"
            ),
        ),
        "https://example.org/a/r85-h3-rss": (
            "application/rss+xml; charset=utf-8",
            _rss_desc(
                b"&lt;math&gt;&lt;mtext&gt;&lt;td&gt;a&lt;/mtext&gt;"
                b"&lt;script/&gt;VISIBLE&lt;/math&gt;&lt;p&gt;after&lt;/p&gt;"
            ),
        ),
        "https://example.org/a/r85-m1-md": ("text/markdown; charset=utf-8", m1_md.encode()),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes, (mode, url, hermes)
                assert hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert "raw_html" not in hermes, (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                assert strip_data_uri_images(hermes["content"]) == hermes["content"], (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            h1_html = by_url["https://example.org/a/r85-h1-html"].to_hermes_dict()
            assert h1_html["title"] == "" and h1_html["content"] == "", (mode, h1_html)

            for h1_url in (
                "https://example.org/a/r85-h1-rss",
                "https://example.org/a/r85-h1-atom",
            ):
                assert "HIDDEN" not in by_url[h1_url].to_hermes_dict()["content"], (mode, h1_url)

            for h2_url in (
                "https://example.org/a/r85-h2-rss-hidden",
                "https://example.org/a/r85-h2-atom-hidden",
            ):
                txt = by_url[h2_url].to_hermes_dict()["content"]
                assert "before after" in txt and "HIDDEN" not in txt, (mode, h2_url, txt)

            for h2_url in (
                "https://example.org/a/r85-h2-rss-script",
                "https://example.org/a/r85-h2-atom-script",
            ):
                txt = by_url[h2_url].to_hermes_dict()["content"]
                assert "[IMAGE: <script>]" in txt and "after" in txt, (mode, h2_url, txt)

            h3_html = by_url["https://example.org/a/r85-h3-html"].to_hermes_dict()["content"]
            assert "VISIBLE" in h3_html and "after" in h3_html, (mode, h3_html)
            h3_cs = by_url["https://example.org/a/r85-h3-charset"].to_hermes_dict()["content"]
            assert "caf\u00e9" in h3_cs and "caf\u0413\u00a9" not in h3_cs, (mode, h3_cs)
            h3_rss = by_url["https://example.org/a/r85-h3-rss"].to_hermes_dict()["content"]
            assert "VISIBLE" in h3_rss and "after" in h3_rss, (mode, h3_rss)

            assert by_url["https://example.org/a/r85-m1-md"].to_hermes_dict()["content"] == (
                'para\n\n2.     s = """a   \n\n\n       b"""'
            )


async def test_round86_end_to_end() -> None:
    import html as html_mod

    from tls_extract.extractors import strip_data_uri_images

    def _rss_desc(raw_html: str) -> bytes:
        esc = html_mod.escape(raw_html, quote=False).encode()
        return (
            b'<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel>'
            b"<title>Feed</title><item><title>T</title><description>"
            + esc
            + b"</description></item></channel></rss>"
        )

    def _atom_summary(raw_html: str) -> bytes:
        esc = html_mod.escape(raw_html, quote=False).encode()
        return (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<feed xmlns="http://www.w3.org/2005/Atom"><title>Feed</title>'
            b'<entry><title>T</title><summary type="html">'
            + esc
            + b"</summary></entry></feed>"
        )

    h1_tbl = "<!doctype html><html><body><table><tr><td><select></table><body hidden><p>HIDDEN</p></body></html>"
    h1_svg = "<!doctype html><html><body><select><svg><html hidden></svg></select><p>HIDDEN</p></body></html>"
    h2_art = "<!doctype html><html><body><p hidden>old<article><h1>News</h1><p>VISIBLE</p></article></body></html>"
    h2_span = "<p hidden>old<span><div>VISIBLE</div></span>"
    h3_script = "<html><head>" + "<script><!--</script>" * 200 + "</head><body hidden><br/></body></html>"
    m1_img = '<image hidden src="x">VISIBLE<p>after</p>'
    m1_bg = "<bgsound hidden>VISIBLE<p>after</p>"

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r86-h1-tbl-html": ("text/html; charset=utf-8", h1_tbl.encode()),
        "https://example.org/a/r86-h1-tbl-rss": ("application/rss+xml; charset=utf-8", _rss_desc(h1_tbl)),
        "https://example.org/a/r86-h1-tbl-atom": ("application/atom+xml; charset=utf-8", _atom_summary(h1_tbl)),
        "https://example.org/a/r86-h1-svg-html": ("text/html; charset=utf-8", h1_svg.encode()),
        "https://example.org/a/r86-h1-svg-rss": ("application/rss+xml; charset=utf-8", _rss_desc(h1_svg)),
        "https://example.org/a/r86-h1-svg-atom": ("application/atom+xml; charset=utf-8", _atom_summary(h1_svg)),
        "https://example.org/a/r86-h2-art-html": ("text/html; charset=utf-8", h2_art.encode()),
        "https://example.org/a/r86-h2-art-rss": ("application/rss+xml; charset=utf-8", _rss_desc(h2_art)),
        "https://example.org/a/r86-h2-art-atom": ("application/atom+xml; charset=utf-8", _atom_summary(h2_art)),
        "https://example.org/a/r86-h2-span-html": ("text/html; charset=utf-8", h2_span.encode()),
        "https://example.org/a/r86-h2-span-rss": ("application/rss+xml; charset=utf-8", _rss_desc(h2_span)),
        "https://example.org/a/r86-h2-span-atom": ("application/atom+xml; charset=utf-8", _atom_summary(h2_span)),
        "https://example.org/a/r86-h3-script": ("text/html; charset=utf-8", h3_script.encode()),
        "https://example.org/a/r86-m1-img-html": ("text/html; charset=utf-8", m1_img.encode()),
        "https://example.org/a/r86-m1-img-rss": ("application/rss+xml; charset=utf-8", _rss_desc(m1_img)),
        "https://example.org/a/r86-m1-img-atom": ("application/atom+xml; charset=utf-8", _atom_summary(m1_img)),
        "https://example.org/a/r86-m1-bg-html": ("text/html; charset=utf-8", m1_bg.encode()),
        "https://example.org/a/r86-m1-bg-rss": ("application/rss+xml; charset=utf-8", _rss_desc(m1_bg)),
        "https://example.org/a/r86-m1-bg-atom": ("application/atom+xml; charset=utf-8", _atom_summary(m1_bg)),
    }

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert "error" not in hermes, (mode, url, hermes)
                assert hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert "raw_html" not in hermes, (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                assert strip_data_uri_images(hermes["content"]) == hermes["content"], (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            for empty_url in (
                "https://example.org/a/r86-h1-tbl-html",
                "https://example.org/a/r86-h3-script",
            ):
                d = by_url[empty_url].to_hermes_dict()
                assert d["title"] == "" and d["content"] == "", (mode, empty_url, d)

            # Round 90: customizable <select> (WHATWG PR #10557 / html5ever) keeps <svg> as foreign content,
            # so <html hidden> inside <svg> does not hide document <html>.
            assert "HIDDEN" in by_url["https://example.org/a/r86-h1-svg-html"].to_hermes_dict()["content"], mode

            for feed_url in (
                "https://example.org/a/r86-h1-tbl-rss",
                "https://example.org/a/r86-h1-tbl-atom",
            ):
                assert "HIDDEN" not in by_url[feed_url].to_hermes_dict()["content"], (mode, feed_url)
            for feed_url in (
                "https://example.org/a/r86-h1-svg-rss",
                "https://example.org/a/r86-h1-svg-atom",
            ):
                assert "HIDDEN" in by_url[feed_url].to_hermes_dict()["content"], (mode, feed_url)

            for art_url in (
                "https://example.org/a/r86-h2-art-html",
                "https://example.org/a/r86-h2-art-rss",
                "https://example.org/a/r86-h2-art-atom",
            ):
                txt = by_url[art_url].to_hermes_dict()["content"]
                assert "News" in txt and "VISIBLE" in txt and "old" not in txt, (mode, art_url, txt)

            for sp_url in (
                "https://example.org/a/r86-h2-span-html",
                "https://example.org/a/r86-h2-span-rss",
                "https://example.org/a/r86-h2-span-atom",
            ):
                txt = by_url[sp_url].to_hermes_dict()["content"]
                assert "VISIBLE" in txt and "old" not in txt, (mode, sp_url, txt)

            for m1_url in (
                "https://example.org/a/r86-m1-img-html",
                "https://example.org/a/r86-m1-img-rss",
                "https://example.org/a/r86-m1-img-atom",
                "https://example.org/a/r86-m1-bg-html",
                "https://example.org/a/r86-m1-bg-rss",
                "https://example.org/a/r86-m1-bg-atom",
            ):
                txt = by_url[m1_url].to_hermes_dict()["content"]
                assert "VISIBLE" in txt and "after" in txt, (mode, m1_url, txt)


async def test_round87_end_to_end(monkeypatch: pytest.MonkeyPatch) -> None:
    import html as html_mod
    import importlib.util
    import io

    from pypdf import PdfReader, PdfWriter
    from pypdf.errors import PdfStreamError
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

    from tls_extract.extractors import strip_data_uri_images
    from tls_extract.extractors.charset import parse_html5_to_lxml
    from tls_extract.extractors.pdf import _SCANNED_WARNING

    real_find_spec = importlib.util.find_spec

    def _no_fitz(name: str, package: str | None = None) -> object:
        if name == "fitz":
            return None
        return real_find_spec(name, package)

    monkeypatch.setattr("tls_extract.extractors.pdf.importlib.util.find_spec", _no_fitz)

    def _rss_desc(raw_html: str) -> bytes:
        esc = html_mod.escape(raw_html, quote=False).encode()
        return (
            b'<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel>'
            b"<title>Feed</title><item><title>T</title><description>"
            + esc
            + b"</description></item></channel></rss>"
        )

    def _atom_summary(raw_html: str) -> bytes:
        esc = html_mod.escape(raw_html, quote=False).encode()
        return (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<feed xmlns="http://www.w3.org/2005/Atom"><title>Feed</title>'
            b'<entry><title>T</title><summary type="html">'
            + esc
            + b"</summary></entry></feed>"
        )

    def _build_pdf_bytes(page_texts: list[str]) -> bytes:
        writer = PdfWriter()
        font = DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Font"),
                NameObject("/Subtype"): NameObject("/Type1"),
                NameObject("/BaseFont"): NameObject("/Helvetica"),
                NameObject("/Encoding"): NameObject("/WinAnsiEncoding"),
            }
        )
        font_ref = writer._add_object(font)
        for text in page_texts:
            page = writer.add_blank_page(width=612, height=792)
            if text:
                page[NameObject("/Resources")] = DictionaryObject(
                    {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font_ref})}
                )
                stream = DecodedStreamObject()
                stream.set_data(f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode("latin-1"))
                page[NameObject("/Contents")] = writer._add_object(stream)
        buf = io.BytesIO()
        writer.write(buf)
        return buf.getvalue()

    # MEDIUM-2 PDFs: (a) partial read error with page 2 /ASCIIHexDecode, (b) blank pages 1 & 3 + page 2 PdfStreamError.
    base_pdf = _build_pdf_bytes(["First", "Second", "Third"])
    pdf_writer = PdfWriter()
    pdf_writer.clone_document_from_reader(PdfReader(io.BytesIO(base_pdf)))
    bad_stream = pdf_writer.pages[1]["/Contents"].get_object()
    bad_stream[NameObject("/Filter")] = NameObject("/ASCIIHexDecode")
    partial_buf = io.BytesIO()
    pdf_writer.write(partial_buf)
    partial_pdf_bytes = partial_buf.getvalue()

    blank_plus_bad_pdf = _build_pdf_bytes(["", "BadPageTwo", ""])
    page_cls = type(PdfReader(io.BytesIO(blank_plus_bad_pdf)).pages[0])
    orig_extract_text = page_cls.extract_text

    def _fail_bad_page(self: object, *args: object, **kwargs: object) -> str:
        text = orig_extract_text(self, *args, **kwargs)  # type: ignore[arg-type]
        if "BadPageTwo" in text:
            raise PdfStreamError("corrupt page 2 stream")
        return text

    monkeypatch.setattr(page_cls, "extract_text", _fail_bad_page)

    h1_hid = "<!doctype html><html><head></head>Story<frameset></frameset><body hidden><p>Chapter</p>"
    h1_ws = "<!doctype html><html><head></head> \t\r\n\f&#32;<frameset></frameset><body hidden><p>Chapter</p>"
    h1_ctrl = (
        "<!doctype html><html><head></head><!-- c --><title>T</title><noscript>x</noscript>"
        "<frameset></frameset><body hidden><p>Chapter</p>"
    )
    ws_doc = parse_html5_to_lxml(h1_ws)
    assert ws_doc is not None
    ws_body = ws_doc.find("body")
    assert ws_body is None or "hidden" not in ws_body.attrib

    h2_cases = {
        tag: f"<!doctype html><body><select><{tag}></select><p>NEWS</p>"
        for tag in ("style", "iframe", "noembed", "noframes")
    }
    h3_q = (
        "<html><body><p hidden>old<table><tr><td>Table text</td></tr></table>after table</p>"
        "<article>NEWS</article></body></html>"
    )
    h3_std = "<!doctype html>" + h3_q
    m1_data = '<p>Before <image src="data:image/png;base64,AAAA" alt="Chart"> after.</p>'
    m1_rel = '<p>Before <image src="chart.png" alt="Chart"> after.</p>'
    m3_atom = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<feed xmlns="http://www.w3.org/2005/Atom"><title>Feed</title>'
        b"<entry><title>T</title>"
        b'<link rel="related" href="/other"/>'
        b'<link href="/article"/>'
        b"<summary>Entry summary text.</summary></entry></feed>"
    )

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r87-h1-hid-html": ("text/html; charset=utf-8", h1_hid.encode()),
        "https://example.org/a/r87-h1-hid-rss": ("application/rss+xml; charset=utf-8", _rss_desc(h1_hid)),
        "https://example.org/a/r87-h1-hid-atom": ("application/atom+xml; charset=utf-8", _atom_summary(h1_hid)),
        "https://example.org/a/r87-h1-ws-html": ("text/html; charset=utf-8", h1_ws.encode()),
        "https://example.org/a/r87-h1-ctrl-html": ("text/html; charset=utf-8", h1_ctrl.encode()),
        "https://example.org/a/r87-h3-q-html": ("text/html; charset=utf-8", h3_q.encode()),
        "https://example.org/a/r87-h3-q-rss": ("application/rss+xml; charset=utf-8", _rss_desc(h3_q)),
        "https://example.org/a/r87-h3-q-atom": ("application/atom+xml; charset=utf-8", _atom_summary(h3_q)),
        "https://example.org/a/r87-h3-std-html": ("text/html; charset=utf-8", h3_std.encode()),
        "https://example.org/a/r87-h3-std-rss": ("application/rss+xml; charset=utf-8", _rss_desc(h3_std)),
        "https://example.org/a/r87-h3-std-atom": ("application/atom+xml; charset=utf-8", _atom_summary(h3_std)),
        "https://example.org/a/r87-m1-data-html": ("text/html; charset=utf-8", m1_data.encode()),
        "https://example.org/a/r87-m1-data-rss": ("application/rss+xml; charset=utf-8", _rss_desc(m1_data)),
        "https://example.org/a/r87-m1-data-atom": ("application/atom+xml; charset=utf-8", _atom_summary(m1_data)),
        "https://example.org/a/r87-m1-rel-html": ("text/html; charset=utf-8", m1_rel.encode()),
        "https://example.org/a/r87-m2-partial.pdf": ("application/pdf", partial_pdf_bytes),
        "https://example.org/a/r87-m2-none.pdf": ("application/pdf", blank_plus_bad_pdf),
        "https://example.org/a/r87-m3-atom.xml": ("application/atom+xml; charset=utf-8", m3_atom),
    }
    for tag, html_str in h2_cases.items():
        pages[f"https://example.org/a/r87-h2-{tag}-html"] = ("text/html; charset=utf-8", html_str.encode())
        pages[f"https://example.org/a/r87-h2-{tag}-rss"] = ("application/rss+xml; charset=utf-8", _rss_desc(html_str))
        pages[f"https://example.org/a/r87-h2-{tag}-atom"] = (
            "application/atom+xml; charset=utf-8",
            _atom_summary(html_str),
        )

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert "raw_html" not in hermes, (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                assert strip_data_uri_images(hermes["content"]) == hermes["content"], (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")
                if url != "https://example.org/a/r87-m2-none.pdf":
                    assert "error" not in hermes, (mode, url, hermes)

            # HIGH-1
            d_hid = by_url["https://example.org/a/r87-h1-hid-html"].to_hermes_dict()
            assert d_hid["title"] == "" and d_hid["content"] == "", (mode, d_hid)
            for feed_url in ("https://example.org/a/r87-h1-hid-rss", "https://example.org/a/r87-h1-hid-atom"):
                assert "Chapter" not in by_url[feed_url].to_hermes_dict()["content"], (mode, feed_url)
            # Round 90: real html5lib keeps <frameset> and discards trailing <body> when no body content preceded it.
            ctrl_doc = parse_html5_to_lxml(h1_ctrl)
            assert ctrl_doc is not None and ctrl_doc.find("frameset") is not None and ctrl_doc.find("body") is None
            assert by_url["https://example.org/a/r87-h1-ctrl-html"].to_hermes_dict()["content"] == "", mode

            # HIGH-2 (Round 90: customizable <select> parses <style>/<iframe>/<noembed>/<noframes> as rawtext).
            for tag in h2_cases:
                for suffix in ("html", "rss", "atom"):
                    u = f"https://example.org/a/r87-h2-{tag}-{suffix}"
                    assert "NEWS" not in by_url[u].to_hermes_dict()["content"], (mode, u)

            # HIGH-3
            for suffix in ("html", "rss", "atom"):
                q_txt = by_url[f"https://example.org/a/r87-h3-q-{suffix}"].to_hermes_dict()["content"]
                assert "NEWS" in q_txt, (mode, suffix, q_txt)
                for forbidden in ("Table text", "after table", "old"):
                    assert forbidden not in q_txt, (mode, suffix, forbidden, q_txt)
                std_txt = by_url[f"https://example.org/a/r87-h3-std-{suffix}"].to_hermes_dict()["content"]
                for expected in ("Table text", "after table", "NEWS"):
                    assert expected in std_txt, (mode, suffix, expected, std_txt)
                assert "old" not in std_txt, (mode, suffix, std_txt)

            # MEDIUM-1
            for suffix in ("html", "rss", "atom"):
                d_txt = by_url[f"https://example.org/a/r87-m1-data-{suffix}"].to_hermes_dict()["content"]
                if suffix == "html" and mode == "article":
                    assert "Before" in d_txt and "after." in d_txt, (mode, suffix, d_txt)
                else:
                    assert "Before [IMAGE: Chart] after." in d_txt, (mode, suffix, d_txt)
            rel_txt = by_url["https://example.org/a/r87-m1-rel-html"].to_hermes_dict()["content"]
            if mode == "article":
                assert "Before" in rel_txt and "after." in rel_txt, (mode, rel_txt)
            else:
                assert "![Chart](https://example.org/a/chart.png)" in rel_txt, (mode, rel_txt)

            # MEDIUM-2
            p_res = by_url["https://example.org/a/r87-m2-partial.pdf"]
            p_hermes = p_res.to_hermes_dict()
            assert p_res.error is None and "error" not in p_hermes, (mode, p_hermes)
            assert "First" in p_res.content and "Third" in p_res.content and "Second" not in p_res.content, (
                mode,
                p_res.content,
            )
            assert p_res.metadata is not None and p_res.metadata.page_count == 3, (mode, p_res.metadata)
            assert "page 2" in p_res.metadata.warning, (mode, p_res.metadata.warning)
            assert p_hermes["metadata"]["warning"] == p_res.metadata.warning, (mode, p_hermes)
            assert p_hermes["metadata"]["pageCount"] == 3, (mode, p_hermes)

            n_res = by_url["https://example.org/a/r87-m2-none.pdf"]
            n_hermes = n_res.to_hermes_dict()
            assert n_res.content == "", (mode, n_res.content)
            assert n_res.error is not None and n_res.metadata is not None, (mode, n_res)
            assert "page 2" in n_res.error and n_res.error != _SCANNED_WARNING, (mode, n_res.error)
            assert "scanned" not in n_res.error.lower(), (mode, n_res.error)
            assert n_res.metadata.warning == n_res.error, (mode, n_res.metadata)
            assert n_hermes["metadata"]["warning"] == n_res.error, (mode, n_hermes)

            # MEDIUM-3
            atom_txt = by_url["https://example.org/a/r87-m3-atom.xml"].to_hermes_dict()["content"]
            assert "[T](https://example.org/article)" in atom_txt and "/other" not in atom_txt, (mode, atom_txt)


async def test_round88_pymupdf_partial_warning_end_to_end(monkeypatch: pytest.MonkeyPatch) -> None:
    import importlib.util
    import sys
    import types

    real_find_spec = importlib.util.find_spec

    def _has_fitz(name: str, package: str | None = None) -> object:
        if name == "fitz":
            return object()
        return real_find_spec(name, package)

    class _FakePage:
        def __init__(self, idx: int) -> None:
            self._idx = idx

        def get_text(self, mode: str) -> str:
            if self._idx == 1:
                raise RuntimeError("page 2 fitz failure")
            return f"PyMuPDF page {self._idx + 1}"

    class _FakeDoc:
        needs_pass = False
        page_count = 3

        def __init__(self) -> None:
            self.metadata = {"title": "Fitz Partial", "author": "Tester"}

        def load_page(self, idx: int) -> _FakePage:
            return _FakePage(idx)

        def close(self) -> None:
            pass

    fake_fitz = types.ModuleType("fitz")
    fake_fitz.open = lambda *, stream, filetype: _FakeDoc()  # type: ignore[attr-defined]
    monkeypatch.setattr("tls_extract.extractors.pdf.importlib.util.find_spec", _has_fitz)
    monkeypatch.setitem(sys.modules, "fitz", fake_fitz)

    url = "https://example.org/a/r88-fitz-partial.pdf"

    async def _handler(req_url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=req_url,
            final_url=req_url,
            status_code=200,
            headers={"content-type": "application/pdf"},
            body=b"%PDF-1.4 fake-fitz",
            content_type="application/pdf",
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        res = await extractor.extract_one(url)

    hermes = res.to_hermes_dict()
    assert res.error is None and "error" not in hermes, hermes
    assert hermes["raw_content"] == hermes["content"] and "raw_html" not in hermes
    assert "PyMuPDF page 1" in res.content and "PyMuPDF page 3" in res.content
    assert res.metadata is not None and res.metadata.extraction_method == "pymupdf", res.metadata
    assert res.metadata.page_count == 3 and "page 2" in res.metadata.warning, res.metadata
    assert hermes["metadata"]["warning"] == res.metadata.warning
    assert hermes["metadata"]["pageCount"] == 3


async def test_round88_end_to_end(monkeypatch: pytest.MonkeyPatch) -> None:
    import html as html_mod
    import importlib.util
    import io

    from pypdf import PdfReader, PdfWriter
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject, NumberObject

    from tls_extract.extractors import strip_data_uri_images

    real_find_spec = importlib.util.find_spec

    def _no_fitz(name: str, package: str | None = None) -> object:
        if name == "fitz":
            return None
        return real_find_spec(name, package)

    monkeypatch.setattr("tls_extract.extractors.pdf.importlib.util.find_spec", _no_fitz)

    def _rss_desc(raw_html: str) -> bytes:
        esc = html_mod.escape(raw_html, quote=False).encode()
        return (
            b'<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel>'
            b"<title>Feed</title><item><title>T</title><description>"
            + esc
            + b"</description></item></channel></rss>"
        )

    def _atom_summary(raw_html: str) -> bytes:
        esc = html_mod.escape(raw_html, quote=False).encode()
        return (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<feed xmlns="http://www.w3.org/2005/Atom"><title>Feed</title>'
            b'<entry><title>T</title><summary type="html">'
            + esc
            + b"</summary></entry></feed>"
        )

    def _build_pdf_bytes(page_texts: list[str]) -> bytes:
        writer = PdfWriter()
        font = DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Font"),
                NameObject("/Subtype"): NameObject("/Type1"),
                NameObject("/BaseFont"): NameObject("/Helvetica"),
                NameObject("/Encoding"): NameObject("/WinAnsiEncoding"),
            }
        )
        font_ref = writer._add_object(font)
        for text in page_texts:
            page = writer.add_blank_page(width=612, height=792)
            if text:
                page[NameObject("/Resources")] = DictionaryObject(
                    {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font_ref})}
                )
                stream = DecodedStreamObject()
                stream.set_data(f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode("latin-1"))
                page[NameObject("/Contents")] = writer._add_object(stream)
        buf = io.BytesIO()
        writer.write(buf)
        return buf.getvalue()

    base_pdf = _build_pdf_bytes(["First", "Second", "Third"])
    bad_writer = PdfWriter()
    bad_writer.clone_document_from_reader(PdfReader(io.BytesIO(base_pdf)))
    bad_writer.pages[1][NameObject("/Resources")] = NumberObject(0)
    bad_res_buf = io.BytesIO()
    bad_writer.write(bad_res_buf)
    bad_res_pdf = bad_res_buf.getvalue()

    clean_blank_pdf = _build_pdf_bytes(["First", "", "Third"])

    h1_input = "<select hidden><input><p>NEWS</p>"
    h1_textarea = "<select hidden><textarea>x</textarea><p>NEWS</p>"
    h2_style = "<select><option>1 <<b>style> 9</option></select><p>NEWS</p>"
    h2_entity = "<select><option>Price: &#36<b>5; today</option></select>"
    h3_div = "<p hidden>A<table><tr><td>B</td></tr></table></div>C</p><p>NEWS</p>"
    h4_art = "<article>Alpha\fBeta</article>"
    h4_strong = "<p><strong>A\fB</strong></p>"
    m1_html32 = (
        '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">'
        "<p hidden>A<table><tr><td>B</td></tr></table>C</p><p>NEWS</p>"
    )
    m2_base = (
        '<html><head><base href="/assets/"></head>'
        '<body><p><a href="item">Info</a> <image alt="Map" src="map.png"></p></body></html>'
    )
    m4_atom_self = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<feed xmlns="http://www.w3.org/2005/Atom"><title>Feed</title>'
        b"<entry><title>T</title>"
        b'<link rel="http://www.iana.org/assignments/relation/self" href="/one"/>'
        b'<link rel="related" href="/two"/>'
        b"<summary>Entry summary text.</summary></entry></feed>"
    )
    m4_atom_enc = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<feed xmlns="http://www.w3.org/2005/Atom"><title>Feed</title>'
        b"<entry><title>T</title>"
        b'<link rel="http://www.iana.org/assignments/relation/enclosure" href="/one"/>'
        b'<link rel="related" href="/two"/>'
        b"<summary>Entry summary text.</summary></entry></feed>"
    )

    triple_html = {
        "h1-input": h1_input,
        "h1-textarea": h1_textarea,
        "h2-style": h2_style,
        "h2-entity": h2_entity,
        "h3-div": h3_div,
        "m1-html32": m1_html32,
    }
    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r88-h4-art": ("text/html; charset=utf-8", h4_art.encode()),
        "https://example.org/a/r88-h4-strong": ("text/html; charset=utf-8", h4_strong.encode()),
        "https://example.org/news/today": ("text/html; charset=utf-8", m2_base.encode()),
        "https://example.org/a/r88-m3-bad-res.pdf": ("application/pdf", bad_res_pdf),
        "https://example.org/a/r88-m3-blank-ok.pdf": ("application/pdf", clean_blank_pdf),
        "https://example.org/a/r88-m4-self.xml": ("application/atom+xml; charset=utf-8", m4_atom_self),
        "https://example.org/a/r88-m4-enc.xml": ("application/atom+xml; charset=utf-8", m4_atom_enc),
    }
    for key, raw in triple_html.items():
        pages[f"https://example.org/a/r88-{key}-html"] = ("text/html; charset=utf-8", raw.encode())
        pages[f"https://example.org/a/r88-{key}-rss"] = ("application/rss+xml; charset=utf-8", _rss_desc(raw))
        pages[f"https://example.org/a/r88-{key}-atom"] = ("application/atom+xml; charset=utf-8", _atom_summary(raw))

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    transport = _StubTransport(_handler)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
        for mode in ("auto", "article", "full", "raw"):
            results = await extractor.extract_many(list(pages), mode=mode)
            by_url = {r.url: r for r in results}

            for url, res in by_url.items():
                hermes = res.to_hermes_dict()
                assert res.error is None and "error" not in hermes, (mode, url, hermes)
                assert hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                assert "raw_html" not in hermes, (mode, url, hermes)
                assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                assert strip_data_uri_images(hermes["content"]) == hermes["content"], (mode, url, hermes["content"])
                json.dumps(hermes, ensure_ascii=False).encode("utf-8")

            # H1 (Round 90: customizable <select> keeps <textarea> inside <select hidden>).
            for suffix in ("html", "rss", "atom"):
                u_in = f"https://example.org/a/r88-h1-input-{suffix}"
                assert "NEWS" in by_url[u_in].to_hermes_dict()["content"], (mode, u_in)
                u_ta = f"https://example.org/a/r88-h1-textarea-{suffix}"
                assert "NEWS" not in by_url[u_ta].to_hermes_dict()["content"], (mode, u_ta)

            # H2 (Round 90: customizable <select> renders <b> inside <option> as Markdown bold).
            for suffix in ("html", "rss", "atom"):
                st_txt = by_url[f"https://example.org/a/r88-h2-style-{suffix}"].to_hermes_dict()["content"]
                assert "NEWS" in st_txt, (mode, suffix, st_txt)
                if suffix == "html" and mode != "article":
                    assert "1 <**style> 9**" in st_txt, (mode, suffix, st_txt)
                elif suffix != "html":
                    assert "1 <style> 9" in st_txt or r"1 \<style> 9" in st_txt, (mode, suffix, st_txt)
                en_txt = by_url[f"https://example.org/a/r88-h2-entity-{suffix}"].to_hermes_dict()["content"]
                assert "\u016d" not in en_txt, (mode, suffix, en_txt)
                if suffix == "html" and mode != "article":
                    assert "$**5; today**" in en_txt, (mode, suffix, en_txt)
                elif suffix != "html":
                    assert "$5; today" in en_txt, (mode, suffix, en_txt)

            # H3
            for suffix in ("html", "rss", "atom"):
                h3_txt = by_url[f"https://example.org/a/r88-h3-div-{suffix}"].to_hermes_dict()["content"]
                assert "NEWS" in h3_txt, (mode, suffix, h3_txt)
                for forbidden in ("A", "B", "C"):
                    assert forbidden not in h3_txt.replace("NEWS", ""), (mode, suffix, forbidden, h3_txt)

            # H4
            assert "Alpha Beta" in by_url["https://example.org/a/r88-h4-art"].to_hermes_dict()["content"], mode
            assert "A B" in by_url["https://example.org/a/r88-h4-strong"].to_hermes_dict()["content"], mode

            # M1
            for suffix in ("html", "rss", "atom"):
                m1_txt = by_url[f"https://example.org/a/r88-m1-html32-{suffix}"].to_hermes_dict()["content"]
                assert "NEWS" in m1_txt, (mode, suffix, m1_txt)
                for forbidden in ("A", "B", "C"):
                    assert forbidden not in m1_txt.replace("NEWS", ""), (mode, suffix, forbidden, m1_txt)

            # M2
            m2_txt = by_url["https://example.org/news/today"].to_hermes_dict()["content"]
            assert "[Info](https://example.org/assets/item)" in m2_txt, (mode, m2_txt)
            if mode != "article":
                assert "![Map](https://example.org/assets/map.png)" in m2_txt, (mode, m2_txt)

            # M3
            bad_res = by_url["https://example.org/a/r88-m3-bad-res.pdf"]
            bad_hermes = bad_res.to_hermes_dict()
            assert "First" in bad_res.content and "Third" in bad_res.content and "Second" not in bad_res.content, (
                mode,
                bad_res.content,
            )
            assert bad_res.metadata is not None and bad_res.metadata.page_count == 3, (mode, bad_res.metadata)
            assert "page 2" in bad_res.metadata.warning, (mode, bad_res.metadata.warning)
            assert bad_hermes["metadata"]["warning"] == bad_res.metadata.warning, (mode, bad_hermes)
            assert bad_hermes["metadata"]["pageCount"] == 3, (mode, bad_hermes)

            ok_res = by_url["https://example.org/a/r88-m3-blank-ok.pdf"]
            ok_hermes = ok_res.to_hermes_dict()
            assert "First" in ok_res.content and "Third" in ok_res.content, (mode, ok_res.content)
            assert ok_res.metadata is not None and ok_res.metadata.warning == "", (mode, ok_res.metadata)
            assert "warning" not in ok_hermes["metadata"], (mode, ok_hermes)

            # M4
            for atom_url in ("https://example.org/a/r88-m4-self.xml", "https://example.org/a/r88-m4-enc.xml"):
                atom_txt = by_url[atom_url].to_hermes_dict()["content"]
                assert "[T](https://example.org/two)" in atom_txt and "/one" not in atom_txt, (
                    mode,
                    atom_url,
                    atom_txt,
                )


async def test_round89_end_to_end(monkeypatch: pytest.MonkeyPatch) -> None:
    import html as html_mod
    import importlib.util
    import io
    import logging
    from collections.abc import Callable

    from pypdf import PdfReader, PdfWriter
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject, NumberObject

    from tls_extract.extractors import strip_data_uri_images

    real_find_spec = importlib.util.find_spec

    def _no_fitz(name: str, package: str | None = None) -> object:
        if name == "fitz":
            return None
        return real_find_spec(name, package)

    monkeypatch.setattr("tls_extract.extractors.pdf.importlib.util.find_spec", _no_fitz)

    def _rss_desc(raw_html: str) -> bytes:
        esc = html_mod.escape(raw_html, quote=False).encode()
        return (
            b'<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel>'
            b"<title>Feed</title><item><title>T</title><description>"
            + esc
            + b"</description></item></channel></rss>"
        )

    def _atom_summary(raw_html: str) -> bytes:
        esc = html_mod.escape(raw_html, quote=False).encode()
        return (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<feed xmlns="http://www.w3.org/2005/Atom"><title>Feed</title>'
            b'<entry><title>T</title><summary type="html">'
            + esc
            + b"</summary></entry></feed>"
        )

    def _build_pdf_bytes(page_texts: list[str]) -> bytes:
        writer = PdfWriter()
        font = DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Font"),
                NameObject("/Subtype"): NameObject("/Type1"),
                NameObject("/BaseFont"): NameObject("/Helvetica"),
                NameObject("/Encoding"): NameObject("/WinAnsiEncoding"),
            }
        )
        font_ref = writer._add_object(font)
        for text in page_texts:
            page = writer.add_blank_page(width=612, height=792)
            if text:
                page[NameObject("/Resources")] = DictionaryObject(
                    {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font_ref})}
                )
                stream = DecodedStreamObject()
                stream.set_data(f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode("latin-1"))
                page[NameObject("/Contents")] = writer._add_object(stream)
        buf = io.BytesIO()
        writer.write(buf)
        return buf.getvalue()

    base_pdf = _build_pdf_bytes(["First", "Second", "Third"])

    def _mutate_page2(mutator: Callable[[Any], None]) -> bytes:
        writer = PdfWriter()
        writer.clone_document_from_reader(PdfReader(io.BytesIO(base_pdf)))
        mutator(writer.pages[1])
        buf = io.BytesIO()
        writer.write(buf)
        return buf.getvalue()

    def _set_bad_filter(page: Any) -> None:
        page["/Contents"].get_object()[NameObject("/Filter")] = NameObject("/Bad")

    bad_filter_pdf = _mutate_page2(_set_bad_filter)
    bad_res_pdf = _mutate_page2(lambda p: p.__setitem__(NameObject("/Resources"), NumberObject(0)))
    bad_contents_pdf = _mutate_page2(lambda p: p.__setitem__(NameObject("/Contents"), NumberObject(0)))

    h1_opt = '<select><optgroup hidden label="A"><option>NO<optgroup label="B"><option>YES</select>'
    h2_tbody = "<table><tr><td><select hidden>NO</tbody><tbody><tr><td>YES</table><p>OK</p>"
    h3_nul_html = "<p hidden>A<table></table></x-tls-\x00qp>B</p>C"
    h3_xml_safe = "<p hidden>A<table></table></x-tls-qp>B</p>C"
    h4_body = "<p hidden>A<table></table></body>B</p>C"
    h4_html = "<p hidden>A<table></table></html>B</p>C"
    h5_hidden = "<p hidden>A&#12;B&#65535;</p><p>NEWS</p>"
    h5_inline = "<p>A&#65535;<span hidden>B</span>C</p>"
    m3_frag_base = '<base href="#top"><p><a href="item">Info</a> <img src="map.png" alt="Map"></p>'
    m4_ext_base = '<base href="https://cdn.example/docs/"><p><a href="#more">More</a></p>'
    m5_dbl_slash = '<base href="/x//y/"><p><a href="item">Info</a></p>'
    m6_body = "<p hidden>NO<table><tr><td>YES</td></tr></table>TAIL</p><p>OK</p>"
    m6_cases = {
        "nospace": f"<!DOCTYPEhtml>{m6_body}",
        "sysgarbage": f'<!DOCTYPE html SYSTEM "x" garbage>{m6_body}',
        "entws": f"&#32;<!DOCTYPE html>{m6_body}",
    }
    m7_nonascii = "<select><option>foo<x-é hidden>bar</x-é>baz</select>"
    l1_qp = "<p>un<x-tls-qp-test>break</x-tls-qp-test>able</p>"
    l2_title = '<p><a href="item" title="A&#12;B">Go</a></p>'

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r89-h3-html": ("text/html; charset=utf-8", h3_nul_html.encode()),
        "https://example.org/a/r89-h3-rss": ("application/rss+xml; charset=utf-8", _rss_desc(h3_xml_safe)),
        "https://example.org/a/r89-h3-atom": ("application/atom+xml; charset=utf-8", _atom_summary(h3_xml_safe)),
        "https://example.org/a/r89-h5-hidden": ("text/html; charset=utf-8", h5_hidden.encode()),
        "https://example.org/a/r89-h5-inline": ("text/html; charset=utf-8", h5_inline.encode()),
        "https://example.org/a/r89-h6-bad-filter.pdf": ("application/pdf", bad_filter_pdf),
        "https://example.org/a/r89-m1-bad-res.pdf": ("application/pdf", bad_res_pdf),
        "https://example.org/a/r89-m2-bad-contents.pdf": ("application/pdf", bad_contents_pdf),
        "https://example.org/news/today": ("text/html; charset=utf-8", m3_frag_base.encode()),
        "https://example.org/a/r89-m4-base": ("text/html; charset=utf-8", m4_ext_base.encode()),
        "https://example.org/news/m5": ("text/html; charset=utf-8", m5_dbl_slash.encode()),
        "https://example.org/a/r89-l2-title": ("text/html; charset=utf-8", l2_title.encode()),
    }
    triple_cases = {
        "h1-opt": h1_opt,
        "h2-tbody": h2_tbody,
        "h4-body": h4_body,
        "h4-html": h4_html,
        "m7-nonascii": m7_nonascii,
        "l1-qp": l1_qp,
        **{f"m6-{k}": v for k, v in m6_cases.items()},
    }
    for key, raw in triple_cases.items():
        pages[f"https://example.org/a/r89-{key}-html"] = ("text/html; charset=utf-8", raw.encode())
        pages[f"https://example.org/a/r89-{key}-rss"] = ("application/rss+xml; charset=utf-8", _rss_desc(raw))
        pages[f"https://example.org/a/r89-{key}-atom"] = ("application/atom+xml; charset=utf-8", _atom_summary(raw))

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    pypdf_logger = logging.getLogger("pypdf")
    saved_level = pypdf_logger.level
    pypdf_logger.setLevel(logging.ERROR)
    try:
        transport = _StubTransport(_handler)
        cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
        async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
            for mode in ("auto", "article", "full", "raw"):
                results = await extractor.extract_many(list(pages), mode=mode)
                by_url = {r.url: r for r in results}

                for url, res in by_url.items():
                    hermes = res.to_hermes_dict()
                    assert res.error is None and "error" not in hermes, (mode, url, hermes)
                    assert hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                    assert "raw_html" not in hermes, (mode, url, hermes)
                    assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                    assert strip_data_uri_images(hermes["content"]) == hermes["content"], (mode, url, hermes["content"])
                    json.dumps(hermes, ensure_ascii=False).encode("utf-8")

                # H1
                for suffix in ("html", "rss", "atom"):
                    h1_txt = by_url[f"https://example.org/a/r89-h1-opt-{suffix}"].to_hermes_dict()["content"]
                    assert "NO" not in h1_txt, (mode, suffix, h1_txt)
                    if suffix != "html" or mode != "article":
                        assert "YES" in h1_txt, (mode, suffix, h1_txt)

                # H2
                for suffix in ("html", "rss", "atom"):
                    h2_txt = by_url[f"https://example.org/a/r89-h2-tbody-{suffix}"].to_hermes_dict()["content"]
                    assert "YES" in h2_txt and "OK" in h2_txt and "NO" not in h2_txt, (mode, suffix, h2_txt)

                # H3 & H4
                for key in ("h3", "h4-body", "h4-html"):
                    for suffix in ("html", "rss", "atom"):
                        txt = by_url[f"https://example.org/a/r89-{key}-{suffix}"].to_hermes_dict()["content"]
                        assert "C" in txt, (mode, key, suffix, txt)
                        cleaned = txt.replace("Feed", "")
                        assert "A" not in cleaned and "B" not in cleaned, (mode, key, suffix, txt)

                # H5
                assert "NEWS" in by_url["https://example.org/a/r89-h5-hidden"].to_hermes_dict()["content"], mode
                h5_i = by_url["https://example.org/a/r89-h5-inline"].to_hermes_dict()["content"]
                assert "AC" in h5_i and "B" not in h5_i, (mode, h5_i)

                # H6, M1, M2
                for pdf_url in (
                    "https://example.org/a/r89-h6-bad-filter.pdf",
                    "https://example.org/a/r89-m1-bad-res.pdf",
                    "https://example.org/a/r89-m2-bad-contents.pdf",
                ):
                    p_res = by_url[pdf_url]
                    p_hermes = p_res.to_hermes_dict()
                    assert "First" in p_res.content and "Third" in p_res.content and "Second" not in p_res.content, (
                        mode,
                        pdf_url,
                        p_res.content,
                    )
                    assert p_res.metadata is not None and p_res.metadata.page_count == 3, (mode, pdf_url, p_res.metadata)
                    assert "page 2" in p_res.metadata.warning, (mode, pdf_url, p_res.metadata.warning)
                    assert p_hermes["metadata"]["warning"] == p_res.metadata.warning, (mode, pdf_url, p_hermes)

                # M3, M4, M5
                m3_txt = by_url["https://example.org/news/today"].to_hermes_dict()["content"]
                assert "https://example.org/news/item" in m3_txt, (mode, m3_txt)
                if mode != "article":
                    assert "https://example.org/news/map.png" in m3_txt, (mode, m3_txt)
                m4_txt = by_url["https://example.org/a/r89-m4-base"].to_hermes_dict()["content"]
                assert "[More](https://cdn.example/docs/#more)" in m4_txt, (mode, m4_txt)
                m5_txt = by_url["https://example.org/news/m5"].to_hermes_dict()["content"]
                assert "https://example.org/x//y/item" in m5_txt, (mode, m5_txt)

                # M6
                for k in m6_cases:
                    for suffix in ("html", "rss", "atom"):
                        m6_txt = by_url[f"https://example.org/a/r89-m6-{k}-{suffix}"].to_hermes_dict()["content"]
                        assert "YES" in m6_txt and "TAIL" in m6_txt and "OK" in m6_txt and "NO" not in m6_txt, (
                            mode,
                            k,
                            suffix,
                            m6_txt,
                        )

                # M7 (Round 90: customizable <select> keeps <x-é hidden> as a hidden element, yielding "foobaz").
                for suffix in ("html", "rss", "atom"):
                    m7_txt = by_url[f"https://example.org/a/r89-m7-nonascii-{suffix}"].to_hermes_dict()["content"]
                    if suffix != "html" or mode != "article":
                        assert "foobaz" in m7_txt and "bar" not in m7_txt, (mode, suffix, m7_txt)

                # L1
                for suffix in ("html", "rss", "atom"):
                    l1_txt = by_url[f"https://example.org/a/r89-l1-qp-{suffix}"].to_hermes_dict()["content"]
                    if suffix != "html" or mode in ("full", "raw"):
                        assert "unbreakable" in l1_txt, (mode, suffix, l1_txt)
                    else:
                        assert "un" in l1_txt and "break" in l1_txt and "able" in l1_txt, (mode, suffix, l1_txt)

                # L2
                l2_txt = by_url["https://example.org/a/r89-l2-title"].to_hermes_dict()["content"]
                if mode != "article":
                    assert '[Go](https://example.org/a/item "A B")' in l2_txt, (mode, l2_txt)
    finally:
        pypdf_logger.setLevel(saved_level)


async def test_round90_end_to_end(monkeypatch: pytest.MonkeyPatch) -> None:
    import html as html_mod
    import importlib.util
    import io
    import logging
    import threading
    import time

    from pypdf import PdfReader, PdfWriter
    from pypdf.generic import (
        ArrayObject,
        DecodedStreamObject,
        DictionaryObject,
        NameObject,
        NullObject,
        NumberObject,
    )

    from tls_extract.extractors import strip_data_uri_images
    from tls_extract.extractors.pdf import _SCANNED_WARNING

    real_find_spec = importlib.util.find_spec

    def _no_fitz(name: str, package: str | None = None) -> object:
        if name == "fitz":
            return None
        return real_find_spec(name, package)

    monkeypatch.setattr("tls_extract.extractors.pdf.importlib.util.find_spec", _no_fitz)

    def _rss_desc(raw_html: str) -> bytes:
        esc = html_mod.escape(raw_html, quote=False).encode()
        return (
            b'<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel>'
            b"<title>Feed</title><item><title>T</title><description>"
            + esc
            + b"</description></item></channel></rss>"
        )

    def _atom_summary(raw_html: str) -> bytes:
        esc = html_mod.escape(raw_html, quote=False).encode()
        return (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<feed xmlns="http://www.w3.org/2005/Atom"><title>Feed</title>'
            b'<entry><title>T</title><summary type="html">'
            + esc
            + b"</summary></entry></feed>"
        )

    def _build_pdf_bytes(page_texts: list[str]) -> bytes:
        writer = PdfWriter()
        font = DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Font"),
                NameObject("/Subtype"): NameObject("/Type1"),
                NameObject("/BaseFont"): NameObject("/Helvetica"),
                NameObject("/Encoding"): NameObject("/WinAnsiEncoding"),
            }
        )
        font_ref = writer._add_object(font)
        for text in page_texts:
            page = writer.add_blank_page(width=612, height=792)
            if text:
                page[NameObject("/Resources")] = DictionaryObject(
                    {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font_ref})}
                )
                stream = DecodedStreamObject()
                stream.set_data(f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode("latin-1"))
                page[NameObject("/Contents")] = writer._add_object(stream)
        buf = io.BytesIO()
        writer.write(buf)
        return buf.getvalue()

    base_pdf = _build_pdf_bytes(["First", "Second", "Third"])

    def _mutate_pages(mutator: Any) -> bytes:
        writer = PdfWriter()
        writer.clone_document_from_reader(PdfReader(io.BytesIO(base_pdf)))
        mutator(writer)
        buf = io.BytesIO()
        writer.write(buf)
        return buf.getvalue()

    bad_res_pdf = _mutate_pages(lambda w: w.pages[1].__setitem__(NameObject("/Resources"), NumberObject(0)))
    null_arr_p2_pdf = _mutate_pages(
        lambda w: w.pages[1].__setitem__(NameObject("/Contents"), ArrayObject([NullObject()]))
    )

    def _null_arr_all(w: PdfWriter) -> None:
        for page in w.pages:
            page[NameObject("/Contents")] = ArrayObject([NullObject()])

    null_arr_all_pdf = _mutate_pages(_null_arr_all)

    h1_a = '<p>Text <a href="A&#65535;B">Go</a></p>'
    h1_img = '<p>Text <img src="a&#65534;b" alt="Pic"></p>'
    h1_vid = '<p>Text <video src="a&#65535;b">Watch</video></p>'
    h2_tbl = "<!doctype html><a hidden><table><tr><td>HIDDEN</td></tr></table></a>OK"
    h3_dt = "<dl><dt hidden>A<dt>B<dd>C</dl>D"
    h3_dd = "<dl><dt>Title<dd hidden>A<dd>B</dl>C"
    h4_body = "<p hidden>A<table><tr><td>B</table>C</p>D"
    h4_cases = {
        "vt": f"&#11;<!DOCTYPE html>{h4_body}",
        "us": f"&#x1F;<!DOCTYPE html>{h4_body}",
        "ffff": f"&#xFFFF;<!DOCTYPE html>{h4_body}",
    }
    h5_btn = "<button hidden>A<button>B</button>C"
    h5_hdr = "<h1 hidden>A<h2>B</h2>C"
    h6_empty = {
        "span-p": "<span hidden>A<p>B</span>C",
        "p-btn": "<p hidden>A<button>B</p>C",
    }
    h6_c = {
        "sec-div": "<section hidden>A<div>B</section>C",
        "h1-p": "<h1 hidden>A<p>B</p></h1>C",
        "pre-tbl": "<pre hidden>A<table></table>B</pre>C",
    }
    h7_long_path = "/z" + "/a" * 32768 + "/"
    h7_html = f'<html><head><base href="{h7_long_path}"></head><body><p><a href="item">Go</a></p></body></html>'
    m4_html = '<base href="https://cdn.example/a/.."><p><a href="item">Go</a></p>'
    m5_cases = {
        "proto-rel": (
            "https://example.org/x/",
            '<p><a href="///cdn.example/a">Go</a></p>',
            "https://cdn.example/a",
        ),
        "backslash": (
            "https://example.org/x/",
            r'<p><a href="..\b">Go</a></p>',
            "https://example.org/b",
        ),
        "pct-dotdot": (
            "https://cdn.example/a/%2e%2e/",
            '<p><a href="../y">Go</a></p>',
            "https://cdn.example/y",
        ),
        "single-slash-scheme": (
            "https://cdn.example/a/",
            '<p><a href="https:/b">Go</a></p>',
            "https://cdn.example/b",
        ),
        "empty-href": (
            "https://example.org/news/today",
            '<base href="/x/"><p><a href="">Go</a></p>',
            "https://example.org/x/",
        ),
    }
    m6_atom = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<feed xmlns="http://www.w3.org/2005/Atom" xml:base="https://blog.example.org/x//y/">'
        b"<title>Feed</title><entry><title>T</title>"
        b'<link rel="alternate" href="item"/>'
        b"<summary>Entry summary text.</summary></entry></feed>"
    )
    m7_sel = "<table><tr><td hidden>A<select>B</tbody>C</table>D"
    m8_nbsp = "\u00a0<!DOCTYPE html><p hidden>A<table><tr><td>B</table>C</p>D"
    m9_bogus = "<!--!><!DOCTYPE html><p hidden>A</p>B"
    m10_form = "<form hidden>A<form>B</form>C"
    l1_title = '<p><a href="item" title="A&#12;&#11;B">go</a></p>'
    tpl_head = (
        "<!doctype html><html><head><template><body hidden></template></head>"
        "<body><p>VISIBLE</p></body></html>"
    )
    tpl_table = "<table><tr><td><template></td></tr></table>HIDDEN</template>VISIBLE</td></tr></table>"
    sel_hr = '<select><optgroup hidden label="A"><option>NO<hr><option>YES</select>'
    deep_div = "<div>" * 1500 + "<p>Hello deep world</p>" + "</div>" * 1500

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r90-h1-a": ("text/html; charset=utf-8", h1_a.encode()),
        "https://example.org/a/r90-h1-img": ("text/html; charset=utf-8", h1_img.encode()),
        "https://example.org/a/r90-h1-vid": ("text/html; charset=utf-8", h1_vid.encode()),
        "https://example.org/a/r90-h7-long": ("text/html; charset=utf-8", h7_html.encode()),
        "https://example.org/a/r90-m12-bad-res.pdf": ("application/pdf", bad_res_pdf),
        "https://example.org/a/r90-m3-null-p2.pdf": ("application/pdf", null_arr_p2_pdf),
        "https://example.org/a/r90-m3-null-all.pdf": ("application/pdf", null_arr_all_pdf),
        "https://example.org/a/r90-m4-base": ("text/html; charset=utf-8", m4_html.encode()),
        "https://example.org/a/r90-m6-atom.xml": ("application/atom+xml; charset=utf-8", m6_atom),
        "https://example.org/a/r90-m8-rss": ("application/rss+xml; charset=utf-8", _rss_desc(m8_nbsp)),
        "https://example.org/a/r90-m8-atom": ("application/atom+xml; charset=utf-8", _atom_summary(m8_nbsp)),
        "https://example.org/a/r90-m9-rss": ("application/rss+xml; charset=utf-8", _rss_desc(m9_bogus)),
        "https://example.org/a/r90-m9-atom": ("application/atom+xml; charset=utf-8", _atom_summary(m9_bogus)),
        "https://example.org/news/l1": ("text/html; charset=utf-8", l1_title.encode()),
        "https://example.org/a/r90-tpl-head": ("text/html; charset=utf-8", tpl_head.encode()),
        "https://example.org/a/r90-tpl-table": ("text/html; charset=utf-8", tpl_table.encode()),
        "https://example.org/a/r90-deep-html": ("text/html; charset=utf-8", deep_div.encode()),
        "https://example.org/a/r90-deep-rss": ("application/rss+xml; charset=utf-8", _rss_desc(deep_div)),
    }
    for key, raw in {**h6_empty, **h6_c}.items():
        pages[f"https://example.org/a/r90-h6-{key}"] = ("text/html; charset=utf-8", raw.encode())
    for key, (url, raw, _expected) in m5_cases.items():
        pages[url if key != "proto-rel" and key != "backslash" else f"{url}r90-{key}"] = (
            "text/html; charset=utf-8",
            raw.encode(),
        )
    triple_cases = {
        "h2-tbl": h2_tbl,
        "h3-dt": h3_dt,
        "h3-dd": h3_dd,
        "h5-btn": h5_btn,
        "h5-hdr": h5_hdr,
        "m7-sel": m7_sel,
        "m10-form": m10_form,
        "sel-hr": sel_hr,
        **{f"h4-{k}": v for k, v in h4_cases.items()},
    }
    for key, raw in triple_cases.items():
        pages[f"https://example.org/a/r90-{key}-html"] = ("text/html; charset=utf-8", raw.encode())
        pages[f"https://example.org/a/r90-{key}-rss"] = ("application/rss+xml; charset=utf-8", _rss_desc(raw))
        pages[f"https://example.org/a/r90-{key}-atom"] = ("application/atom+xml; charset=utf-8", _atom_summary(raw))

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    # MEDIUM-1 & MEDIUM-2: pypdf at WARNING, pypdf._page at ERROR, shared root handler + concurrent app.warning.
    class _ListHandler(logging.Handler):
        def __init__(self) -> None:
            super().__init__(level=logging.NOTSET)
            self.records: list[logging.LogRecord] = []
            self._lock = threading.Lock()

        def emit(self, record: logging.LogRecord) -> None:
            with self._lock:
                self.records.append(record)

    root_logger = logging.getLogger()
    pypdf_logger = logging.getLogger("pypdf")
    page_logger = logging.getLogger("pypdf._page")
    app_logger = logging.getLogger("r90.app")
    saved_pypdf_level = pypdf_logger.level
    saved_pypdf_prop = pypdf_logger.propagate
    saved_page_level = page_logger.level
    saved_page_prop = page_logger.propagate
    shared = _ListHandler()
    root_logger.addHandler(shared)
    page_logger.addHandler(shared)
    pypdf_logger.setLevel(logging.WARNING)
    page_logger.setLevel(logging.ERROR)

    stop_noise = threading.Event()

    def _emit_app_warnings() -> None:
        while not stop_noise.is_set():
            app_logger.warning("r90-app-alive")
            time.sleep(0.001)

    noise_thread = threading.Thread(target=_emit_app_warnings, daemon=True)
    noise_thread.start()
    try:
        transport = _StubTransport(_handler)
        cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
        start_s = time.monotonic()
        async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
            for mode in ("auto", "article", "full", "raw"):
                results = await extractor.extract_many(list(pages), mode=mode)
                by_url = {r.url: r for r in results}

                for url, res in by_url.items():
                    hermes = res.to_hermes_dict()
                    assert hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                    assert "raw_html" not in hermes, (mode, url, hermes)
                    assert _analyze_fences(hermes["content"])[1] is False, (mode, url, hermes["content"])
                    assert strip_data_uri_images(hermes["content"]) == hermes["content"], (mode, url, hermes["content"])
                    json.dumps(hermes, ensure_ascii=False).encode("utf-8")
                    if url == "https://example.org/a/r90-m3-null-all.pdf":
                        assert res.error is not None and "error" in hermes, (mode, hermes)
                    else:
                        assert res.error is None and "error" not in hermes, (mode, url, hermes)

                # HIGH-1
                assert "Go" in by_url["https://example.org/a/r90-h1-a"].to_hermes_dict()["content"], mode
                assert "Text" in by_url["https://example.org/a/r90-h1-img"].to_hermes_dict()["content"], mode
                h1_vid_txt = by_url["https://example.org/a/r90-h1-vid"].to_hermes_dict()["content"]
                assert "Text" in h1_vid_txt, (mode, h1_vid_txt)

                # HIGH-2
                for suffix in ("html", "rss", "atom"):
                    t = by_url[f"https://example.org/a/r90-h2-tbl-{suffix}"].to_hermes_dict()["content"]
                    assert "OK" in t and "HIDDEN" not in t, (mode, suffix, t)

                # HIGH-3
                for key in ("h3-dt", "h3-dd"):
                    for suffix in ("html", "rss", "atom"):
                        t = by_url[f"https://example.org/a/r90-{key}-{suffix}"].to_hermes_dict()["content"]
                        assert "B" in t, (mode, key, suffix, t)
                        cleaned = t.replace("Feed", "").replace("Title", "").replace("T", "")
                        assert "A" not in cleaned, (mode, key, suffix, t)

                # HIGH-4
                for k in h4_cases:
                    for suffix in ("html", "rss", "atom"):
                        t = by_url[f"https://example.org/a/r90-h4-{k}-{suffix}"].to_hermes_dict()["content"]
                        assert "D" in t, (mode, k, suffix, t)
                        body_part = t.replace("Feed", "")
                        assert "B" not in body_part and "C" not in body_part, (mode, k, suffix, t)

                # HIGH-5
                for suffix in ("html", "rss", "atom"):
                    t_btn = by_url[f"https://example.org/a/r90-h5-btn-{suffix}"].to_hermes_dict()["content"]
                    assert "C" in t_btn and "A" not in t_btn, (mode, suffix, t_btn)
                    if suffix != "html" or mode != "article":
                        assert "B" in t_btn, (mode, suffix, t_btn)
                    t_hdr = by_url[f"https://example.org/a/r90-h5-hdr-{suffix}"].to_hermes_dict()["content"]
                    assert "B" in t_hdr and "C" in t_hdr and "A" not in t_hdr, (mode, suffix, t_hdr)

                # HIGH-6
                for key in h6_empty:
                    t = by_url[f"https://example.org/a/r90-h6-{key}"].to_hermes_dict()["content"]
                    assert t == "", (mode, key, t)
                for key in h6_c:
                    t = by_url[f"https://example.org/a/r90-h6-{key}"].to_hermes_dict()["content"]
                    assert "C" in t and "A" not in t and "B" not in t, (mode, key, t)

                # HIGH-7
                h7_txt = by_url["https://example.org/a/r90-h7-long"].to_hermes_dict()["content"]
                assert f"https://example.org{h7_long_path}item" in h7_txt, (mode, h7_txt[:120])

                # MEDIUM-1, MEDIUM-2, MEDIUM-3
                for pdf_url in (
                    "https://example.org/a/r90-m12-bad-res.pdf",
                    "https://example.org/a/r90-m3-null-p2.pdf",
                ):
                    p_res = by_url[pdf_url]
                    p_hermes = p_res.to_hermes_dict()
                    assert "First" in p_res.content and "Third" in p_res.content and "Second" not in p_res.content, (
                        mode,
                        pdf_url,
                        p_res.content,
                    )
                    assert p_res.metadata is not None and p_res.metadata.page_count == 3, (mode, pdf_url, p_res.metadata)
                    assert "page 2" in p_res.metadata.warning, (mode, pdf_url, p_res.metadata.warning)
                    assert p_hermes["metadata"]["warning"] == p_res.metadata.warning, (mode, pdf_url, p_hermes)

                all_null = by_url["https://example.org/a/r90-m3-null-all.pdf"]
                assert all_null.error is not None and all_null.error != _SCANNED_WARNING, (mode, all_null.error)
                assert "scanned" not in all_null.error.lower(), (mode, all_null.error)

                # MEDIUM-4
                m4_txt = by_url["https://example.org/a/r90-m4-base"].to_hermes_dict()["content"]
                assert "https://cdn.example/item" in m4_txt, (mode, m4_txt)

                # MEDIUM-5
                for key, (url, _raw, expected) in m5_cases.items():
                    req_url = url if key not in ("proto-rel", "backslash") else f"{url}r90-{key}"
                    m5_txt = by_url[req_url].to_hermes_dict()["content"]
                    assert expected in m5_txt, (mode, key, m5_txt)

                # MEDIUM-6
                m6_txt = by_url["https://example.org/a/r90-m6-atom.xml"].to_hermes_dict()["content"]
                assert "https://blog.example.org/x//y/item" in m6_txt, (mode, m6_txt)

                # MEDIUM-7
                for suffix in ("html", "rss", "atom"):
                    t = by_url[f"https://example.org/a/r90-m7-sel-{suffix}"].to_hermes_dict()["content"]
                    assert "C" in t and "D" in t and "A" not in t and "B" not in t, (mode, suffix, t)

                # MEDIUM-8
                for suffix in ("rss", "atom"):
                    t = by_url[f"https://example.org/a/r90-m8-{suffix}"].to_hermes_dict()["content"]
                    assert "D" in t, (mode, suffix, t)
                    body_part = t.replace("Feed", "")
                    assert "B" not in body_part and "C" not in body_part, (mode, suffix, t)

                # MEDIUM-9
                for suffix in ("rss", "atom"):
                    t = by_url[f"https://example.org/a/r90-m9-{suffix}"].to_hermes_dict()["content"]
                    assert "<p" not in t and "<!" not in t, (mode, suffix, t)
                    body_part = t.replace("Feed", "")
                    assert "A" not in body_part and "B" not in body_part, (mode, suffix, t)

                # MEDIUM-10
                for suffix in ("html", "rss", "atom"):
                    t = by_url[f"https://example.org/a/r90-m10-form-{suffix}"].to_hermes_dict()["content"]
                    assert "C" in t and "A" not in t and "B" not in t, (mode, suffix, t)

                # LOW-1
                l1_txt = by_url["https://example.org/news/l1"].to_hermes_dict()["content"]
                if mode != "article":
                    assert '[go](https://example.org/news/item "A B")' in l1_txt, (mode, l1_txt)

                # markupever regression: <template> isolation, <hr> inside <select>, deep nesting.
                assert "VISIBLE" in by_url["https://example.org/a/r90-tpl-head"].to_hermes_dict()["content"], mode
                tpl_t = by_url["https://example.org/a/r90-tpl-table"].to_hermes_dict()["content"]
                assert "VISIBLE" in tpl_t and "HIDDEN" not in tpl_t, (mode, tpl_t)

                for suffix in ("html", "rss", "atom"):
                    hr_txt = by_url[f"https://example.org/a/r90-sel-hr-{suffix}"].to_hermes_dict()["content"]
                    assert "NO" not in hr_txt, (mode, suffix, hr_txt)
                    if suffix != "html" or mode != "article":
                        assert "YES" in hr_txt, (mode, suffix, hr_txt)

                for deep_url in ("https://example.org/a/r90-deep-html", "https://example.org/a/r90-deep-rss"):
                    assert "Hello deep world" in by_url[deep_url].to_hermes_dict()["content"], (mode, deep_url)
        assert time.monotonic() - start_s < 30.0
    finally:
        stop_noise.set()
        noise_thread.join(timeout=2.0)
        root_logger.removeHandler(shared)
        page_logger.removeHandler(shared)
        pypdf_logger.setLevel(saved_pypdf_level)
        pypdf_logger.propagate = saved_pypdf_prop
        page_logger.setLevel(saved_page_level)
        page_logger.propagate = saved_page_prop

    suppressed = [r for r in shared.records if r.name.startswith("pypdf._page") and r.levelno < logging.ERROR]
    assert suppressed == [], suppressed
    app_seen = [r for r in shared.records if r.name == "r90.app" and r.getMessage() == "r90-app-alive"]
    assert app_seen, "concurrent app.warning must not be dropped by shared handler filter"

    # #564 item 4: pypdf=ERROR + pypdf._page=INFO forwarding while still capturing PDF warnings.
    info_handler = _ListHandler()
    root_logger.addHandler(info_handler)
    pypdf_logger.setLevel(logging.ERROR)
    page_logger.setLevel(logging.INFO)
    try:
        from tls_extract.extractors.pdf import _capture_pypdf_warnings

        captured: list[str] = []
        with _capture_pypdf_warnings(captured):
            page_logger.info("r90-keep-info")
            pypdf_logger.warning("r90-drop-parent-warn")
        transport = _StubTransport(_handler)
        cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
        async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
            info_res = await extractor.extract_one("https://example.org/a/r90-m12-bad-res.pdf")
        assert info_res.error is None and info_res.metadata is not None
        assert "page 2" in info_res.metadata.warning
    finally:
        root_logger.removeHandler(info_handler)
        pypdf_logger.setLevel(saved_pypdf_level)
        pypdf_logger.propagate = saved_pypdf_prop
        page_logger.setLevel(saved_page_level)
        page_logger.propagate = saved_page_prop

    assert any(r.name == "pypdf._page" and r.getMessage() == "r90-keep-info" for r in info_handler.records)
    assert not any(r.name == "pypdf" and r.getMessage() == "r90-drop-parent-warn" for r in info_handler.records)


async def test_round91_end_to_end(monkeypatch: pytest.MonkeyPatch) -> None:
    import importlib.util
    import io
    import logging
    import threading
    import time

    from pypdf import PdfReader, PdfWriter
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject, NumberObject

    from tls_extract.extractors import strip_data_uri_images
    from tls_extract.extractors.charset import parse_html5_to_lxml
    from tls_extract.extractors.html import extract_html
    from tls_extract.extractors.pdf import _capture_pypdf_warnings
    from tls_extract.scheduler import SchedulerCancelledError, resolve_active_cancel_check
    from tls_extract.transport import ExtractionCancelledError

    real_find_spec = importlib.util.find_spec

    def _no_fitz(name: str, package: str | None = None) -> object:
        if name == "fitz":
            return None
        return real_find_spec(name, package)

    monkeypatch.setattr("tls_extract.extractors.pdf.importlib.util.find_spec", _no_fitz)

    # 1. Event-ordered cancel regression via TlsExtractor.extract_one()
    h1_url = "https://example.org/a/r91-h1"
    first_entered = asyncio.Event()
    proceed_to_poll = asyncio.Event()
    poll_observed_cancel = asyncio.Event()
    release_first = asyncio.Event()
    second_entered = asyncio.Event()
    h1_calls = 0

    async def _h1_handler(url: str, **_kwargs: Any) -> FetchResponse:
        nonlocal h1_calls
        h1_calls += 1
        call_num = h1_calls
        if call_num == 1:
            first_entered.set()
            await proceed_to_poll.wait()
            active_cancel = resolve_active_cancel_check(None)
            assert active_cancel is not None and active_cancel() is True
            poll_observed_cancel.set()
            await release_first.wait()
            raise ExtractionCancelledError("Extraction cancelled")
        second_entered.set()
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<p>OK</p>",
            content_type="text/html; charset=utf-8",
        )

    c1_cancelled = False
    async with TlsExtractor(
        config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=0.0),
        transport=_StubTransport(_h1_handler),  # type: ignore[arg-type]
    ) as extractor:
        t1 = asyncio.create_task(extractor.extract_one(h1_url, is_cancelled=lambda: c1_cancelled))
        await asyncio.wait_for(first_entered.wait(), timeout=2.0)
        c1_cancelled = True
        proceed_to_poll.set()
        await asyncio.wait_for(poll_observed_cancel.wait(), timeout=2.0)

        t2 = asyncio.create_task(extractor.extract_one(h1_url))
        await asyncio.wait_for(second_entered.wait(), timeout=2.0)
        release_first.set()

        r1, r2 = await asyncio.gather(t1, t2)
        r3 = await extractor.extract_one(h1_url)
        assert [(r1.error, r1.content), (r2.error, r2.content), (r3.error, r3.content)] == [
            ("Extraction cancelled", ""),
            (None, "OK"),
            (None, "OK"),
        ]
        assert h1_calls == 3

        # Caller 2 joins BEFORE Caller 1 cancels -> shared fetch completes once, C1 cancelled, C2 OK.
        j_entered = asyncio.Event()
        j_release = asyncio.Event()
        j_calls = 0

        async def _join_handler(url: str, **_kwargs: Any) -> FetchResponse:
            nonlocal j_calls
            j_calls += 1
            j_entered.set()
            await j_release.wait()
            active_cancel = resolve_active_cancel_check(None)
            assert active_cancel is not None and active_cancel() is False
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers={"content-type": "text/html; charset=utf-8"},
                body=b"<p>OK</p>",
                content_type="text/html; charset=utf-8",
            )

        j_url = "https://example.org/a/r91-h1-join"
        jc1_cancelled = False
        async with TlsExtractor(
            config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=0.0),
            transport=_StubTransport(_join_handler),  # type: ignore[arg-type]
        ) as j_ext:
            jt1 = asyncio.create_task(j_ext.extract_one(j_url, is_cancelled=lambda: jc1_cancelled))
            await asyncio.wait_for(j_entered.wait(), timeout=2.0)
            jt2 = asyncio.create_task(j_ext.extract_one(j_url))
            await asyncio.sleep(0)
            jc1_cancelled = True
            j_release.set()
            jr1, jr2 = await asyncio.gather(jt1, jt2)
            assert (jr1.error, jr1.content) == ("Extraction cancelled", "")
            assert (jr2.error, jr2.content) == (None, "OK")
            assert j_calls == 1
        assert SchedulerCancelledError is not None

    # 2-9. Remaining Round 91 items across auto, article, full, raw via TlsExtractor.extract_many().
    def _build_pdf_bytes(page_texts: list[str]) -> bytes:
        writer = PdfWriter()
        font = DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Font"),
                NameObject("/Subtype"): NameObject("/Type1"),
                NameObject("/BaseFont"): NameObject("/Helvetica"),
                NameObject("/Encoding"): NameObject("/WinAnsiEncoding"),
            }
        )
        font_ref = writer._add_object(font)
        for text in page_texts:
            page = writer.add_blank_page(width=612, height=792)
            if text:
                page[NameObject("/Resources")] = DictionaryObject(
                    {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font_ref})}
                )
                stream = DecodedStreamObject()
                stream.set_data(f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode("latin-1"))
                page[NameObject("/Contents")] = writer._add_object(stream)
        buf = io.BytesIO()
        writer.write(buf)
        return buf.getvalue()

    bad_writer = PdfWriter()
    bad_writer.clone_document_from_reader(PdfReader(io.BytesIO(_build_pdf_bytes(["First", "Second", "Third"]))))
    bad_writer.pages[1][NameObject("/Resources")] = NumberObject(0)
    bad_buf = io.BytesIO()
    bad_writer.write(bad_buf)
    bad_res_pdf = bad_buf.getvalue()

    h2_inner = (
        '<img src="pic.jpg" alt="Photo"><a href="item">Go</a>'
        "<pre><code>for item in items:\n    print(item)</code></pre>"
    )
    h2_deep = "<div>" * 500 + h2_inner + "</div>" * 500
    m1_select = b"<select><style></select><meta charset=windows-1252></style></select><meta charset=utf-8><p>Caf\xc3\xa9</p>"
    m1_template = b"<template><meta charset=windows-1252></template><meta charset=utf-8><p>Caf\xc3\xa9</p>"
    m5_svg_fo = (
        '<svg><foreignObject><base href="https://cdn.example/b/"></foreignObject></svg>'
        '<p><a href="item">Go</a></p>'
    )
    m5_math = '<math><mtext><base href="/b/"></mtext></math><p><a href="item">Go</a></p>'
    m5_svg_bad = '<svg><base href="/b/"></svg><p><a href="item">Go</a></p>'
    m6_rss = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<rss version="2.0" xml:base="https://cdn.example/b/"><channel><title>Feed</title>'
        b"<item><title>T</title><link>item</link><description>Body</description></item>"
        b"</channel></rss>"
    )
    l1_html = '<p>Text <a href="x&#160;">Go</a> <img src="x&#160;" alt="Photo"></p>'
    l1_rss = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<rss version="2.0"><channel><title>Feed</title>'
        b"<item><title>T</title><link>x&#160;</link><description>Body</description></item>"
        b"</channel></rss>"
    )
    l1_atom = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<feed xmlns="http://www.w3.org/2005/Atom"><title>Feed</title>'
        b'<entry><title>T</title><link href="x&#160;"/><summary>Body</summary></entry>'
        b"</feed>"
    )

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/doc/r91-h2": ("text/html; charset=utf-8", h2_deep.encode()),
        "https://example.org/a/r91-m1-select": ("text/html", m1_select),
        "https://example.org/a/r91-m1-template": ("text/html", m1_template),
        "https://example.org/a/r91-m3.pdf": ("application/pdf", bad_res_pdf),
        "https://example.org/doc/r91-m5-fo": ("text/html; charset=utf-8", m5_svg_fo.encode()),
        "https://example.org/doc/r91-m5-math": ("text/html; charset=utf-8", m5_math.encode()),
        "https://example.org/doc/r91-m5-svg-bad": ("text/html; charset=utf-8", m5_svg_bad.encode()),
        "https://example.org/doc/r91-m6.xml": ("application/rss+xml; charset=utf-8", m6_rss),
        "https://example.org/doc/r91-l1-html": ("text/html; charset=utf-8", l1_html.encode()),
        "https://example.org/doc/r91-l1-rss.xml": ("application/rss+xml; charset=utf-8", l1_rss),
        "https://example.org/doc/r91-l1-atom.xml": ("application/atom+xml; charset=utf-8", l1_atom),
    }

    async def _pages_handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    # MEDIUM-2: linear sanity on parse_html5_to_lxml with 4,000 <br>x siblings.
    t0 = time.monotonic()
    br_doc = parse_html5_to_lxml("<div>" + "<br>x" * 4000 + "</div>")
    assert br_doc is not None and len(br_doc.xpath(".//br")) == 4000
    assert time.monotonic() - t0 < 2.0

    # MEDIUM-4: relative <base href="/assets/"> without doc_url preserves absolute link.
    for m in ("auto", "article", "full"):
        doc = extract_html('<base href="/assets/"><p>Text <a href="https://other.example/b">Go</a></p>', mode=m)
        assert "[Go](https://other.example/b)" in doc.content, (m, doc.content)

    # MEDIUM-3: 3-level pypdf logger hierarchy isolation.
    class _ListHandler(logging.Handler):
        def __init__(self) -> None:
            super().__init__(level=logging.NOTSET)
            self.records: list[logging.LogRecord] = []
            self._lock = threading.Lock()

        def emit(self, record: logging.LogRecord) -> None:
            with self._lock:
                self.records.append(record)

    parent_log = logging.getLogger("pypdf")
    mid_log = logging.getLogger("pypdf.generic")
    leaf_log = logging.getLogger("pypdf.generic._data_structures")
    saved_parent_lvl = parent_log.level
    saved_mid_lvl = mid_log.level
    saved_leaf_lvl = leaf_log.level
    mid_handler = _ListHandler()
    mid_log.addHandler(mid_handler)
    parent_log.setLevel(logging.WARNING)
    mid_log.setLevel(logging.WARNING)
    leaf_log.setLevel(logging.ERROR)
    try:
        captured: list[str] = []
        with _capture_pypdf_warnings(captured):
            leaf_log.warning("r91-leaf-suppressed")
        assert any("r91-leaf-suppressed" in msg for msg in captured)

        transport = _StubTransport(_pages_handler)
        cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
        async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
            for mode in ("auto", "article", "full", "raw"):
                results = await extractor.extract_many(list(pages), mode=mode)
                by_url = {r.url: r for r in results}

                for url, res in by_url.items():
                    hermes = res.to_hermes_dict()
                    assert res.error is None and "error" not in hermes, (mode, url, hermes)
                    assert hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                    assert "raw_html" not in hermes, (mode, url, hermes)
                    assert strip_data_uri_images(hermes["content"]) == hermes["content"], (mode, url, hermes["content"])
                    json.dumps(hermes, ensure_ascii=False).encode("utf-8")

                # HIGH-2: deep <div>*500 matches shallow output exactly; auto/full/raw keep link, image, and indent.
                h2_txt = by_url["https://example.org/doc/r91-h2"].to_hermes_dict()["content"]
                expected_shallow = extract_html(
                    h2_inner,
                    url="https://example.org/doc/r91-h2",
                    mode="full" if mode == "raw" else mode,
                ).content
                assert h2_txt == expected_shallow, (mode, h2_txt, expected_shallow)
                if mode != "article":
                    assert "[Go](https://example.org/doc/item)" in h2_txt, (mode, h2_txt)
                    assert "![Photo](https://example.org/doc/pic.jpg)" in h2_txt, (mode, h2_txt)
                    assert "    print(item)" in h2_txt, (mode, h2_txt)
                else:
                    assert "Go" in h2_txt and "print(item)" in h2_txt, (mode, h2_txt)

                # MEDIUM-1
                assert "Caf\u00e9" in by_url["https://example.org/a/r91-m1-select"].to_hermes_dict()["content"], mode
                assert "Caf\u00e9" in by_url["https://example.org/a/r91-m1-template"].to_hermes_dict()["content"], mode

                # MEDIUM-3
                p_res = by_url["https://example.org/a/r91-m3.pdf"]
                p_hermes = p_res.to_hermes_dict()
                assert p_res.metadata is not None and "page 2" in p_res.metadata.warning, (mode, p_res.metadata)
                assert p_hermes["metadata"]["warning"] == p_res.metadata.warning, (mode, p_hermes)

                # MEDIUM-5
                assert (
                    "https://cdn.example/b/item"
                    in by_url["https://example.org/doc/r91-m5-fo"].to_hermes_dict()["content"]
                ), mode
                assert (
                    "https://example.org/b/item"
                    in by_url["https://example.org/doc/r91-m5-math"].to_hermes_dict()["content"]
                ), mode
                assert (
                    "https://example.org/doc/item"
                    in by_url["https://example.org/doc/r91-m5-svg-bad"].to_hermes_dict()["content"]
                ), mode

                # MEDIUM-6
                assert (
                    "https://cdn.example/b/item"
                    in by_url["https://example.org/doc/r91-m6.xml"].to_hermes_dict()["content"]
                ), mode

                # LOW-1
                l1_txt = by_url["https://example.org/doc/r91-l1-html"].to_hermes_dict()["content"]
                assert "[Go](https://example.org/doc/x%C2%A0)" in l1_txt, (mode, l1_txt)
                if mode != "article":
                    assert "![Photo](https://example.org/doc/x%C2%A0)" in l1_txt, (mode, l1_txt)
                for feed_url in ("https://example.org/doc/r91-l1-rss.xml", "https://example.org/doc/r91-l1-atom.xml"):
                    assert "https://example.org/doc/x%C2%A0" in by_url[feed_url].to_hermes_dict()["content"], (
                        mode,
                        feed_url,
                    )
    finally:
        mid_log.removeHandler(mid_handler)
        parent_log.setLevel(saved_parent_lvl)
        mid_log.setLevel(saved_mid_lvl)
        leaf_log.setLevel(saved_leaf_lvl)

    assert not any(r.getMessage() == "r91-leaf-suppressed" for r in mid_handler.records)


async def test_round92_end_to_end(monkeypatch: pytest.MonkeyPatch) -> None:
    import gc
    import importlib.util
    import io
    import logging
    import weakref

    from pypdf import PdfReader, PdfWriter
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject, NumberObject

    from tls_extract.extractors import strip_data_uri_images
    from tls_extract.extractors.html import extract_html
    from tls_extract.extractors.pdf import _capture_pypdf_warnings
    from tls_extract.extractors.structured import extract_structured

    real_find_spec = importlib.util.find_spec

    def _no_fitz(name: str, package: str | None = None) -> object:
        if name == "fitz":
            return None
        return real_find_spec(name, package)

    monkeypatch.setattr("tls_extract.extractors.pdf.importlib.util.find_spec", _no_fitz)

    # 1. HIGH-1: sequential extract_one calls with cache_ttl_s=0 & gc.disable() retain zero scheduler tasks.
    task_refs: list[weakref.ReferenceType[object]] = []

    async def _leak_handler(url: str, **_kwargs: Any) -> FetchResponse:
        cur = asyncio.current_task()
        assert cur is not None
        task_refs.append(weakref.ref(cur))
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8", "cache-control": "no-store"},
            body=b"<p>" + b"x" * 50_000 + b"</p>",
            content_type="text/html; charset=utf-8",
        )

    gc.collect()
    was_gc_enabled = gc.isenabled()
    gc.disable()
    try:
        async with TlsExtractor(
            config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=0.0),
            transport=_StubTransport(_leak_handler),  # type: ignore[arg-type]
        ) as extractor:
            for _ in range(16):
                res = await extractor.extract_one("https://example.org/a/r92-h1")
                assert res.error is None and len(res.content) == 50_000
                del res
            await asyncio.sleep(0)
    finally:
        if was_gc_enabled:
            gc.enable()
    assert len(task_refs) == 16
    assert [r() for r in task_refs if r() is not None] == []

    # 2. MEDIUM-1: relative <base href="assets/"> applied exactly once across auto/article/full.
    for m in ("auto", "article", "full"):
        d = extract_html('<base href="assets/"><p><a href="item">Go</a></p>', mode=m)
        assert "[Go](assets/item)" in d.content and "assets/assets/" not in d.content, (m, d.content)

    # 3. MEDIUM-2: relative <base> / RSS xml:base preserving // and leading .. with url="".
    for xml_base, raw_link, expected in (
        ("/a//b/", "item", "/a//b/item"),
        ("../assets/", "item", "../assets/item"),
        ("assets/", "../../item", "../item"),
        ("/a/", "x//y", "/a/x//y"),
    ):
        rss_xml = (
            f'<?xml version="1.0" encoding="utf-8"?>'
            f'<rss version="2.0" xml:base="{xml_base}"><channel><title>F</title>'
            f"<item><title>T</title><link>{raw_link}</link><description>Body</description></item>"
            f"</channel></rss>"
        )
        sdoc = extract_structured(rss_xml, kind="feed", url="")
        assert f"[T]({expected})" in sdoc.content, (xml_base, raw_link, sdoc.content)

    # 4-8. Remaining items across auto, article, full, raw via TlsExtractor.extract_many().
    def _build_pdf_bytes(page_texts: list[str]) -> bytes:
        writer = PdfWriter()
        font = DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Font"),
                NameObject("/Subtype"): NameObject("/Type1"),
                NameObject("/BaseFont"): NameObject("/Helvetica"),
                NameObject("/Encoding"): NameObject("/WinAnsiEncoding"),
            }
        )
        font_ref = writer._add_object(font)
        for text in page_texts:
            page = writer.add_blank_page(width=612, height=792)
            if text:
                page[NameObject("/Resources")] = DictionaryObject(
                    {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font_ref})}
                )
                stream = DecodedStreamObject()
                stream.set_data(f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode("latin-1"))
                page[NameObject("/Contents")] = writer._add_object(stream)
        buf = io.BytesIO()
        writer.write(buf)
        return buf.getvalue()

    bad_writer = PdfWriter()
    bad_writer.clone_document_from_reader(PdfReader(io.BytesIO(_build_pdf_bytes(["First", "Second", "Third"]))))
    bad_writer.pages[1][NameObject("/Resources")] = NumberObject(0)
    bad_buf = io.BytesIO()
    bad_writer.write(bad_buf)
    bad_res_pdf = bad_buf.getvalue()

    m3_div_bar = "<div>" * 520 + "<div>foo</div>bar" + "</div>" * 520
    m3_div_tail = "<div>" * 520 + "<div>foo<br>bar</div>tail" + "</div>" * 520
    m4_pages = {
        tag: (
            f'<svg><{tag}><foreignObject><base href="/yes/"></foreignObject></{tag}></svg>'
            '<p><a href="item">Go</a></p>'
        )
        for tag in ("template", "style", "script", "noscript")
    }
    l2_html = '<p><a href="&#160;">Space</a></p>'
    l2_rss = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<rss version="2.0"><channel><title>Feed</title>'
        b"<item><title>Space</title><link>&#160;</link><description>Body</description></item>"
        b"</channel></rss>"
    )
    l2_atom = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<feed xmlns="http://www.w3.org/2005/Atom"><title>Feed</title>'
        b'<entry><title>Space</title><link href="&#160;"/><summary>Body</summary></entry>'
        b"</feed>"
    )
    l3_frag = '<p><a href="#section&#160;">Space</a></p>'

    pages: dict[str, tuple[str, bytes]] = {
        "https://example.org/a/r92-m3-bar": ("text/html; charset=utf-8", m3_div_bar.encode()),
        "https://example.org/a/r92-m3-tail": ("text/html; charset=utf-8", m3_div_tail.encode()),
        "https://example.org/a/r92-l1.pdf": ("application/pdf", bad_res_pdf),
        "https://example.org/doc/path": ("text/html; charset=utf-8", l2_html.encode()),
        "https://example.org/doc/r92-l2-rss.xml": ("application/rss+xml; charset=utf-8", l2_rss),
        "https://example.org/doc/r92-l2-atom.xml": ("application/atom+xml; charset=utf-8", l2_atom),
        "https://example.org/doc/r92-l3": ("text/html; charset=utf-8", l3_frag.encode()),
    }
    for tag, raw in m4_pages.items():
        pages[f"https://example.org/a/r92-m4-{tag}"] = ("text/html; charset=utf-8", raw.encode())

    async def _pages_handler(url: str, **_kwargs: Any) -> FetchResponse:
        ctype, body = pages[url]
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": ctype},
            body=body,
            content_type=ctype,
        )

    # LOW-1: empty root.handlers + pypdf.generic StreamHandler + pypdf.generic.leaf ERROR -> zero stderr duplication.
    root_log = logging.getLogger()
    mid_log = logging.getLogger("pypdf.generic")
    leaf_log = logging.getLogger("pypdf.generic.leaf")
    saved_root_handlers = list(root_log.handlers)
    saved_mid_lvl = mid_log.level
    saved_leaf_lvl = leaf_log.level
    mid_stream = io.StringIO()
    err_stream = io.StringIO()
    mid_handler = logging.StreamHandler(mid_stream)
    saved_last_resort = logging.lastResort
    root_log.handlers.clear()
    mid_log.addHandler(mid_handler)
    mid_log.setLevel(logging.WARNING)
    leaf_log.setLevel(logging.ERROR)
    monkeypatch.setattr(logging, "lastResort", logging.StreamHandler(err_stream))
    try:
        captured: list[str] = []
        with _capture_pypdf_warnings(captured):
            leaf_log.warning("r92-suppressed")
            leaf_log.error("r92-normal")
            mid_log.warning("r92-expected")
        assert err_stream.getvalue() == "", f"unexpected lastResort stderr: {err_stream.getvalue()!r}"

        transport = _StubTransport(_pages_handler)
        cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
        async with TlsExtractor(config=cfg, transport=transport) as extractor:  # type: ignore[arg-type]
            for mode in ("auto", "article", "full", "raw"):
                results = await extractor.extract_many(list(pages), mode=mode)
                by_url = {r.url: r for r in results}

                for url, res in by_url.items():
                    hermes = res.to_hermes_dict()
                    assert res.error is None and "error" not in hermes, (mode, url, hermes)
                    assert hermes["raw_content"] == hermes["content"], (mode, url, hermes)
                    assert "raw_html" not in hermes, (mode, url, hermes)
                    assert strip_data_uri_images(hermes["content"]) == hermes["content"], (mode, url, hermes["content"])
                    json.dumps(hermes, ensure_ascii=False).encode("utf-8")

                # MEDIUM-3
                if mode in ("full", "raw"):
                    assert by_url["https://example.org/a/r92-m3-bar"].to_hermes_dict()["content"] == "foo\n\nbar"
                    assert by_url["https://example.org/a/r92-m3-tail"].to_hermes_dict()["content"] == "foo\nbar\n\ntail"

                # MEDIUM-4
                for tag in m4_pages:
                    m4_txt = by_url[f"https://example.org/a/r92-m4-{tag}"].to_hermes_dict()["content"]
                    assert "[Go](https://example.org/yes/item)" in m4_txt, (mode, tag, m4_txt)

                # LOW-1 PDF check
                p_res = by_url["https://example.org/a/r92-l1.pdf"]
                assert p_res.metadata is not None and "page 2" in p_res.metadata.warning

                # LOW-2
                assert (
                    "[Space](https://example.org/doc/%C2%A0)"
                    in by_url["https://example.org/doc/path"].to_hermes_dict()["content"]
                ), mode
                for feed_url in ("https://example.org/doc/r92-l2-rss.xml", "https://example.org/doc/r92-l2-atom.xml"):
                    assert (
                        "[Space](https://example.org/doc/%C2%A0)"
                        in by_url[feed_url].to_hermes_dict()["content"]
                    ), (mode, feed_url)

                # LOW-3
                assert (
                    "[Space](#section%C2%A0)"
                    in by_url["https://example.org/doc/r92-l3"].to_hermes_dict()["content"]
                ), mode
    finally:
        mid_log.removeHandler(mid_handler)
        root_log.handlers[:] = saved_root_handlers
        mid_log.setLevel(saved_mid_lvl)
        leaf_log.setLevel(saved_leaf_lvl)
        logging.lastResort = saved_last_resort

    mid_out = mid_stream.getvalue()
    assert "r92-suppressed" not in mid_out
    assert "r92-normal" in mid_out and "r92-expected" in mid_out
    err_out = err_stream.getvalue()
    assert "r92-suppressed" not in err_out and "r92-normal" not in err_out and "r92-expected" not in err_out


@pytest.mark.parametrize("bypass_cache", [False, True])
async def test_cancel_mid_body_read_closes_stream_response_and_session_before_exit(
    monkeypatch: pytest.MonkeyPatch,
    bypass_cache: bool,
) -> None:
    import socket

    events: list[str] = []
    body_started = asyncio.Event()
    stall = asyncio.Event()

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/html; charset=utf-8")]

    class _FakeResponse:
        status_code = 200
        reason = "OK"
        http_version = 2
        headers = _FakeHeaders()

        async def aiter_content(self) -> Any:
            try:
                body_started.set()
                yield b"<html><body><p>partial"
                await stall.wait()
                yield b"</p></body></html>"
            finally:
                await asyncio.sleep(0)
                await asyncio.sleep(0)
                events.append("aiter_closed")

        async def aclose(self) -> None:
            await asyncio.sleep(0)
            events.append("response_closed")

    class _FakeSession:
        async def request(self, *_args: Any, **_kwargs: Any) -> _FakeResponse:
            return _FakeResponse()

        async def close(self) -> None:
            await asyncio.sleep(0)
            events.append("session_closed")

    async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", lambda _key: _FakeSession())
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)

    async with TlsExtractor(config=cfg) as extractor:
        task = asyncio.create_task(
            extractor.extract_one(
                "https://example.com/r93-stream",
                bypass_cache=bypass_cache,
                resolver=_resolver,
            )
        )
        await asyncio.wait_for(body_started.wait(), timeout=2.0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    assert events == ["aiter_closed", "response_closed", "session_closed"]
    pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task() and not t.done()]
    assert pending == []


async def test_cancel_unawaited_shared_fetch_and_second_waiter_isolation_real_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import socket

    events: list[str] = []
    body_started = asyncio.Event()
    stall = asyncio.Event()
    requests_started = 0

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/html; charset=utf-8")]

    class _FakeResponse:
        status_code = 200
        reason = "OK"
        http_version = 2
        headers = _FakeHeaders()

        async def aiter_content(self) -> Any:
            try:
                body_started.set()
                yield b"<html><body><p>Hello"
                await stall.wait()
                yield b" world</p></body></html>"
            finally:
                await asyncio.sleep(0)
                events.append("aiter_closed")

        async def aclose(self) -> None:
            await asyncio.sleep(0)
            events.append("response_closed")

    class _FakeSession:
        async def request(self, *_args: Any, **_kwargs: Any) -> _FakeResponse:
            nonlocal requests_started
            requests_started += 1
            return _FakeResponse()

        async def close(self) -> None:
            await asyncio.sleep(0)
            events.append("session_closed")

    async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", lambda _key: _FakeSession())
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)

    # Part A: cancelling one waiter while another remains does not cancel the shared fetch.
    async with TlsExtractor(config=cfg) as extractor:
        t1 = asyncio.create_task(extractor.extract_one("https://example.com/r93-shared", resolver=_resolver))
        await asyncio.wait_for(body_started.wait(), timeout=2.0)
        t2 = asyncio.create_task(extractor.extract_one("https://example.com/r93-shared", resolver=_resolver))
        await asyncio.sleep(0)
        t1.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t1
        assert "aiter_closed" not in events
        assert "response_closed" not in events
        stall.set()
        res2 = await asyncio.wait_for(t2, timeout=2.0)
        assert res2.error is None and "Hello world" in res2.content
        assert requests_started == 1

    assert events == ["aiter_closed", "response_closed", "session_closed"]
    pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task() and not t.done()]
    assert pending == []

    # Part B: exiting async with after cancelling without awaiting the waiter still closes everything.
    events.clear()
    body_started = asyncio.Event()
    stall = asyncio.Event()
    async with TlsExtractor(config=cfg) as extractor:
        unawaited = asyncio.create_task(
            extractor.extract_one("https://example.com/r93-unawaited", resolver=_resolver)
        )
        await asyncio.wait_for(body_started.wait(), timeout=2.0)
        unawaited.cancel()
        await asyncio.sleep(0)
    with pytest.raises(asyncio.CancelledError):
        await unawaited

    assert events == ["aiter_closed", "response_closed", "session_closed"]
    pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task() and not t.done()]
    assert pending == []


async def test_parse_queue_backpressure_and_cancel_skips_queued_parse_extract_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orig_parse = pipeline_mod._parse_response_sync
    parse_entered = threading.Event()
    release_parse = threading.Event()
    parse_lock = threading.Lock()
    parse_calls = 0
    fetch_calls = 0

    def _blocking_parse(resp: FetchResponse, effective_mode: Any, config: ExtractConfig) -> Any:
        nonlocal parse_calls
        with parse_lock:
            parse_calls += 1
            call_num = parse_calls
        if call_num == 1:
            parse_entered.set()
            release_parse.wait(timeout=5.0)
        return orig_parse(resp, effective_mode, config)

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        nonlocal fetch_calls
        fetch_calls += 1
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>Hello world</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    monkeypatch.setattr(pipeline_mod, "_parse_response_sync", _blocking_parse)
    cfg = ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    cancelled = False

    async with TlsExtractor(
        config=cfg,
        transport=_StubTransport(_handler),  # type: ignore[arg-type]
        max_parse_workers=1,
    ) as extractor:
        tasks = [
            asyncio.create_task(
                extractor.extract_one(
                    f"https://example.org/r93-h2-one-{idx}",
                    is_cancelled=lambda: cancelled,
                )
            )
            for idx in range(12)
        ]
        while not parse_entered.is_set():
            await asyncio.sleep(0.005)
        await asyncio.sleep(0.05)
        assert fetch_calls == 2
        assert parse_calls == 1

        cancelled = True
        release_parse.set()
        results = await asyncio.gather(*tasks)
        assert all(res.error == "Extraction cancelled" for res in results)
        assert fetch_calls == 2
        assert parse_calls == 1

        # Verify all permits were released after cancellation.
        cancelled = False
        followup = await extractor.extract_one("https://example.org/r93-h2-one-after")
        assert followup.error is None and "Hello world" in followup.content


async def test_parse_queue_backpressure_and_cancel_skips_queued_parse_extract_many(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orig_parse = pipeline_mod._parse_response_sync
    parse_entered = threading.Event()
    release_parse = threading.Event()
    parse_lock = threading.Lock()
    parse_calls = 0
    fetch_calls = 0

    def _blocking_parse(resp: FetchResponse, effective_mode: Any, config: ExtractConfig) -> Any:
        nonlocal parse_calls
        with parse_lock:
            parse_calls += 1
            call_num = parse_calls
        if call_num == 1:
            parse_entered.set()
            release_parse.wait(timeout=5.0)
        return orig_parse(resp, effective_mode, config)

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        nonlocal fetch_calls
        fetch_calls += 1
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>Batch hello</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    monkeypatch.setattr(pipeline_mod, "_parse_response_sync", _blocking_parse)
    cfg = ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    cancelled = False

    async with TlsExtractor(
        config=cfg,
        transport=_StubTransport(_handler),  # type: ignore[arg-type]
        max_parse_workers=1,
    ) as extractor:
        urls_a = [f"https://example.org/r93-h2-many-a-{idx}" for idx in range(6)]
        urls_b = [f"https://example.org/r93-h2-many-b-{idx}" for idx in range(6)]
        batch_a = asyncio.create_task(extractor.extract_many(urls_a, is_cancelled=lambda: cancelled))
        batch_b = asyncio.create_task(extractor.extract_many(urls_b, is_cancelled=lambda: cancelled))
        while not parse_entered.is_set():
            await asyncio.sleep(0.005)
        await asyncio.sleep(0.05)
        assert fetch_calls == 2
        assert parse_calls == 1

        cancelled = True
        release_parse.set()
        res_a, res_b = await asyncio.gather(batch_a, batch_b)
        assert len(res_a) == 6 and len(res_b) == 6
        assert all(res.error == "Extraction cancelled" for res in (*res_a, *res_b))
        assert fetch_calls == 2
        assert parse_calls == 1

        cancelled = False
        followup = await extractor.extract_one("https://example.org/r93-h2-many-after")
        assert followup.error is None and "Batch hello" in followup.content


async def test_parse_permit_held_until_running_worker_finishes_on_task_cancel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parse_entered = threading.Event()
    release_parse = threading.Event()
    fetch_calls = 0

    def _blocking_parse(_resp: FetchResponse, _effective_mode: Any, _config: ExtractConfig) -> Any:
        parse_entered.set()
        release_parse.wait(timeout=5.0)
        return pipeline_mod._ParsedResponse(doc=ExtractedDocument(content="done"))

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        nonlocal fetch_calls
        fetch_calls += 1
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>Body</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    monkeypatch.setattr(pipeline_mod, "_parse_response_sync", _blocking_parse)
    cfg = ExtractConfig(max_concurrency=1, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)

    async with TlsExtractor(
        config=cfg,
        transport=_StubTransport(_handler),  # type: ignore[arg-type]
        max_parse_workers=1,
    ) as extractor:
        t1 = asyncio.create_task(extractor.extract_one("https://example.org/r93-h2-cancel-1"))
        while not parse_entered.is_set():
            await asyncio.sleep(0.005)
        t2 = asyncio.create_task(extractor.extract_one("https://example.org/r93-h2-cancel-2"))
        t1.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t1
        # Worker 1 is still running; permit must remain held so t2 cannot fetch yet.
        await asyncio.sleep(0.05)
        assert fetch_calls == 1
        release_parse.set()
        res2 = await asyncio.wait_for(t2, timeout=2.0)
        assert res2.error is None and res2.content == "done"
        assert fetch_calls == 2


async def test_owned_scheduler_cache_cleared_on_aclose_external_preserved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import gc
    import weakref

    from tls_extract.scheduler import FetchScheduler

    orig_parse = pipeline_mod._parse_response_sync
    ok_url = "https://example.org/r93-m2-ok"
    fail_url = "https://example.org/r93-m2-fail"

    def _fail_on_target(resp: FetchResponse, effective_mode: Any, config: ExtractConfig) -> Any:
        if resp.final_url == fail_url:
            raise ValueError("synthetic parse failure")
        return orig_parse(resp, effective_mode, config)

    monkeypatch.setattr(pipeline_mod, "_parse_response_sync", _fail_on_target)

    async def _run_case(*, external_scheduler: FetchScheduler | None) -> tuple[list[weakref.ReferenceType[FetchResponse]], int]:
        async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers={"content-type": "text/html; charset=utf-8", "cache-control": "max-age=60"},
                body=b"<html><body><p>Cached body " + b"x" * 10_000 + b"</p></body></html>",
                content_type="text/html; charset=utf-8",
            )

        cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
        extractor = TlsExtractor(
            config=cfg,
            transport=_StubTransport(_handler),  # type: ignore[arg-type]
            scheduler=external_scheduler,
        )
        ok_res = await extractor.extract_one(ok_url)
        fail_res = await extractor.extract_one(fail_url)
        assert ok_res.error is None
        assert fail_res.error is not None and "synthetic parse failure" in fail_res.error
        assert len(extractor.scheduler.cache) == 2
        refs = [weakref.ref(entry.response) for entry in extractor.scheduler.cache._entries.values()]
        assert len(refs) == 2
        del ok_res, fail_res
        await extractor.aclose()
        cache_len = len(extractor.scheduler.cache)
        del extractor
        gc.collect()
        return refs, cache_len

    owned_refs, owned_cache_len = await _run_case(external_scheduler=None)
    assert owned_cache_len == 0
    assert [r() for r in owned_refs if r() is not None] == []

    ext_cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
    ext_scheduler = FetchScheduler(ext_cfg)
    ext_refs, ext_cache_len = await _run_case(external_scheduler=ext_scheduler)
    assert ext_cache_len == 2
    assert len([r() for r in ext_refs if r() is not None]) == 2
    ext_scheduler.cache.clear()
    gc.collect()
    assert [r() for r in ext_refs if r() is not None] == []


async def test_cancelled_queued_parses_do_not_accumulate_in_executor_queue(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import gc
    import weakref

    orig_parse = pipeline_mod._parse_response_sync
    parse_entered = threading.Event()
    release_parse = threading.Event()
    parse_lock = threading.Lock()
    parse_urls: list[str] = []
    queued_resp_refs: list[weakref.ReferenceType[FetchResponse]] = []
    queued_clone_refs: list[weakref.ReferenceType[FetchResponse]] = []

    def _blocking_parse(resp: FetchResponse, effective_mode: Any, config: ExtractConfig) -> Any:
        with parse_lock:
            parse_urls.append(resp.final_url)
            call_num = len(parse_urls)
        if call_num == 1:
            parse_entered.set()
            release_parse.wait(timeout=5.0)
        return orig_parse(resp, effective_mode, config)

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        resp = FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>" + b"q" * 50_000 + b"</p></body></html>",
            content_type="text/html; charset=utf-8",
        )
        if not url.endswith("/first"):
            queued_resp_refs.append(weakref.ref(resp))
        return resp

    monkeypatch.setattr(pipeline_mod, "_parse_response_sync", _blocking_parse)
    cfg = ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)

    gc.collect()
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        async with TlsExtractor(
            config=cfg,
            transport=_StubTransport(_handler),  # type: ignore[arg-type]
            max_parse_workers=1,
        ) as extractor:
            orig_schedule = extractor.scheduler.schedule

            async def _tracking_schedule(url: str, *args: Any, **kwargs: Any) -> FetchResponse:
                cloned = await orig_schedule(url, *args, **kwargs)
                if not url.endswith("/first"):
                    queued_clone_refs.append(weakref.ref(cloned))
                return cloned

            extractor.scheduler.schedule = _tracking_schedule  # type: ignore[method-assign]

            first_task = asyncio.create_task(
                extractor.extract_one("https://example.org/r94-h1/first", bypass_cache=True)
            )
            while not parse_entered.is_set():
                await asyncio.sleep(0.005)

            for idx in range(20):
                t = asyncio.create_task(
                    extractor.extract_one(f"https://example.org/r94-h1/q-{idx}", bypass_cache=True)
                )
                while not extractor._parse_waiters:
                    await asyncio.sleep(0)
                t.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await t
                del t

            assert len(queued_resp_refs) == 20
            assert len(queued_clone_refs) == 20
            assert [r() for r in queued_resp_refs if r() is not None] == []
            assert [r() for r in queued_clone_refs if r() is not None] == []
            assert len(extractor._parse_waiters) == 0
            assert extractor._executor is not None
            assert extractor._executor._work_queue.qsize() == 0

            release_parse.set()
            first_res = await asyncio.wait_for(first_task, timeout=2.0)
            assert first_res.error is None
            assert parse_urls == ["https://example.org/r94-h1/first"]
    finally:
        if was_enabled:
            gc.enable()


@pytest.mark.parametrize(
    ("bypass_cache", "extra_headers"),
    [
        (False, ()),
        (True, ()),
        (False, (("Authorization", "Bearer secret-token"),)),
    ],
)
async def test_aclose_does_not_recancel_paused_cleanup_for_shared_and_bypass_cache(
    monkeypatch: pytest.MonkeyPatch,
    bypass_cache: bool,
    extra_headers: tuple[tuple[str, str], ...],
) -> None:
    import socket

    events: list[str] = []
    body_started = asyncio.Event()
    stall = asyncio.Event()
    aiter_cleanup_entered = asyncio.Event()
    aiter_cleanup_release = asyncio.Event()
    rsp_close_entered = asyncio.Event()
    rsp_close_release = asyncio.Event()

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/html; charset=utf-8")]

    class _FakeResponse:
        status_code = 200
        reason = "OK"
        http_version = 2
        headers = _FakeHeaders()

        async def aiter_content(self) -> Any:
            try:
                body_started.set()
                yield b"<html><body><p>partial"
                await stall.wait()
                yield b"</p></body></html>"
            finally:
                aiter_cleanup_entered.set()
                await aiter_cleanup_release.wait()
                events.append("aiter_closed")

        async def aclose(self) -> None:
            rsp_close_entered.set()
            await rsp_close_release.wait()
            events.append("response_closed")

    class _FakeSession:
        async def request(self, *_args: Any, **_kwargs: Any) -> _FakeResponse:
            return _FakeResponse()

        async def close(self) -> None:
            await asyncio.sleep(0)
            events.append("session_closed")

    async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", lambda _key: _FakeSession())
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)

    extractor = TlsExtractor(config=cfg)
    extract_task = asyncio.create_task(
        extractor.extract_one(
            "https://example.com/r94-h2",
            bypass_cache=bypass_cache,
            extra_headers=extra_headers,
            resolver=_resolver,
        )
    )
    await asyncio.wait_for(body_started.wait(), timeout=2.0)
    extract_task.cancel()
    await asyncio.wait_for(aiter_cleanup_entered.wait(), timeout=2.0)

    aclose_task = asyncio.create_task(extractor.aclose())
    await asyncio.sleep(0.02)
    assert not aclose_task.done()
    assert events == []

    aiter_cleanup_release.set()
    await asyncio.wait_for(rsp_close_entered.wait(), timeout=2.0)
    await asyncio.sleep(0.02)
    assert not aclose_task.done()
    assert events == ["aiter_closed"]

    rsp_close_release.set()
    await asyncio.wait_for(aclose_task, timeout=2.0)
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(extract_task, timeout=2.0)

    assert events == ["aiter_closed", "response_closed", "session_closed"]
    pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task() and not t.done()]
    assert pending == []

    # Also verify calling aclose() directly without pre-cancelling waits for full cleanup.
    events.clear()
    body_started = asyncio.Event()
    stall = asyncio.Event()
    aiter_cleanup_entered = asyncio.Event()
    aiter_cleanup_release = asyncio.Event()
    rsp_close_entered = asyncio.Event()
    rsp_close_release = asyncio.Event()

    extractor2 = TlsExtractor(config=cfg)
    direct_task = asyncio.create_task(
        extractor2.extract_one(
            "https://example.com/r94-h2-direct",
            bypass_cache=bypass_cache,
            extra_headers=extra_headers,
            resolver=_resolver,
        )
    )
    await asyncio.wait_for(body_started.wait(), timeout=2.0)
    aclose_task2 = asyncio.create_task(extractor2.aclose())
    await asyncio.wait_for(aiter_cleanup_entered.wait(), timeout=2.0)
    assert not aclose_task2.done()
    aiter_cleanup_release.set()
    await asyncio.wait_for(rsp_close_entered.wait(), timeout=2.0)
    assert not aclose_task2.done()
    rsp_close_release.set()
    await asyncio.wait_for(aclose_task2, timeout=2.0)
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(direct_task, timeout=2.0)
    assert events == ["aiter_closed", "response_closed", "session_closed"]
    pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task() and not t.done()]
    assert pending == []


async def test_parse_errors_and_corrupt_pdfs_freed_without_cyclic_gc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import gc
    import weakref

    corrupt_pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\ncorrupt-payload" + b"x" * 10_000

    async def _run_leak_check(*, raise_in_parser: bool) -> None:
        resp_refs: list[weakref.ReferenceType[FetchResponse]] = []
        clone_refs: list[weakref.ReferenceType[FetchResponse]] = []

        async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
            resp = FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers={"content-type": "application/pdf"},
                body=corrupt_pdf,
                content_type="application/pdf",
            )
            resp_refs.append(weakref.ref(resp))
            return resp

        if raise_in_parser:
            def _boom(resp: FetchResponse, *_args: Any, **_kwargs: Any) -> Any:
                clone_refs.append(weakref.ref(resp))
                raise ValueError("synthetic parse crash")

            monkeypatch.setattr(pipeline_mod, "_parse_response_sync", _boom)

        gc.collect()
        was_enabled = gc.isenabled()
        gc.disable()
        try:
            extractor = TlsExtractor(
                config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=0.0),
                transport=_StubTransport(_handler),  # type: ignore[arg-type]
                max_parse_workers=2,
            )
            extractor_ref = weakref.ref(extractor)
            if not raise_in_parser:
                orig_schedule = extractor.scheduler.schedule

                async def _tracking_schedule(url: str, *args: Any, **kwargs: Any) -> FetchResponse:
                    cloned = await orig_schedule(url, *args, **kwargs)
                    clone_refs.append(weakref.ref(cloned))
                    return cloned

                extractor.scheduler.schedule = _tracking_schedule  # type: ignore[method-assign]

            for idx in range(12):
                res = await extractor.extract_one(
                    f"https://example.org/r94-m1/{idx}",
                    bypass_cache=True,
                )
                assert res.error is not None
                del res
            await extractor.aclose()
            del extractor
            await asyncio.sleep(0)

            assert len(resp_refs) == 12
            assert len(clone_refs) == 12
            alive_resps = [r() for r in resp_refs if r() is not None]
            alive_clones = [r() for r in clone_refs if r() is not None]
            assert alive_resps == [], f"{len(alive_resps)} FetchResponse objects retained without cyclic GC"
            assert alive_clones == [], f"{len(alive_clones)} cloned FetchResponse objects retained without cyclic GC"
            assert extractor_ref() is None, "closed TlsExtractor retained without cyclic GC"
        finally:
            if was_enabled:
                gc.enable()

    await _run_leak_check(raise_in_parser=False)
    await _run_leak_check(raise_in_parser=True)


async def test_is_cancelled_never_called_in_worker_thread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import contextvars

    orig_parse = pipeline_mod._parse_response_sync
    parse_entered = threading.Event()
    release_parse = threading.Event()
    parse_lock = threading.Lock()
    parse_calls = 0
    ctx_cancelled: contextvars.ContextVar[bool] = contextvars.ContextVar(
        "r94_ctx_cancelled",
        default=True,
    )

    def _blocking_parse(resp: FetchResponse, effective_mode: Any, config: ExtractConfig) -> Any:
        nonlocal parse_calls
        with parse_lock:
            parse_calls += 1
            call_num = parse_calls
        if call_num == 1:
            parse_entered.set()
            release_parse.wait(timeout=5.0)
        return orig_parse(resp, effective_mode, config)

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>Context OK</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    monkeypatch.setattr(pipeline_mod, "_parse_response_sync", _blocking_parse)
    cfg = ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)

    def _loop_check() -> bool:
        return asyncio.get_running_loop().is_closed()

    def _ctx_check() -> bool:
        return ctx_cancelled.get()

    async with TlsExtractor(
        config=cfg,
        transport=_StubTransport(_handler),  # type: ignore[arg-type]
        max_parse_workers=1,
    ) as extractor:
        token = ctx_cancelled.set(False)
        try:
            t1 = asyncio.create_task(
                extractor.extract_one("https://example.org/r94-m2-1", is_cancelled=_loop_check)
            )
            while not parse_entered.is_set():
                await asyncio.sleep(0.005)
            # t2 is queued and dequeued from t1's completion callback on the event loop thread.
            t2 = asyncio.create_task(
                extractor.extract_one("https://example.org/r94-m2-2", is_cancelled=_loop_check)
            )
            t3 = asyncio.create_task(
                extractor.extract_one("https://example.org/r94-m2-3", is_cancelled=_ctx_check)
            )
            await asyncio.sleep(0.02)
            release_parse.set()
            r1, r2, r3 = await asyncio.gather(t1, t2, t3)
        finally:
            ctx_cancelled.reset(token)

    for res in (r1, r2, r3):
        assert res.error is None and "Context OK" in res.content


def test_closed_extractor_releases_closed_event_loop() -> None:
    import gc
    import weakref

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>Loop GC</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    extractor = TlsExtractor(
        config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_StubTransport(_handler),  # type: ignore[arg-type]
    )

    async def _run() -> None:
        res = await extractor.extract_one("https://example.org/r94-l3")
        assert res.error is None and "Loop GC" in res.content
        await extractor.aclose()

    loop = asyncio.new_event_loop()
    loop_ref = weakref.ref(loop)
    try:
        loop.run_until_complete(_run())
    finally:
        loop.close()
    del loop
    gc.collect()

    assert len(extractor._admission_sems) == 0
    assert len(extractor._active_fetches) == 0
    assert len(extractor._owned_transport_tasks) == 0
    assert len(extractor._parse_waiters) == 0
    assert len(extractor._close_tasks) == 0
    assert loop_ref() is None


async def test_concurrent_aclose_waits_for_full_worker_and_transport_shutdown() -> None:
    parse_entered = threading.Event()
    release_parse = threading.Event()
    worker_exited = threading.Event()
    transport_closed = False

    class _TrackingStubTransport(_StubTransport):
        async def aclose(self) -> None:
            nonlocal transport_closed
            await asyncio.sleep(0)
            transport_closed = True

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>Shutdown</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    orig_parse = pipeline_mod._parse_response_sync

    def _blocking_parse(resp: FetchResponse, effective_mode: Any, config: ExtractConfig) -> Any:
        parse_entered.set()
        try:
            release_parse.wait(timeout=5.0)
            return orig_parse(resp, effective_mode, config)
        finally:
            worker_exited.set()

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(pipeline_mod, "_parse_response_sync", _blocking_parse)
    try:
        transport = _TrackingStubTransport(_handler)
        extractor = TlsExtractor(
            config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
            transport=transport,  # type: ignore[arg-type]
            max_parse_workers=1,
        )
        # Mark owned so transport.aclose() executes inside the shared close task.
        extractor._owns_transport = True

        extract_task = asyncio.create_task(extractor.extract_one("https://example.org/r94-l4"))
        while not parse_entered.is_set():
            await asyncio.sleep(0.005)

        close1 = asyncio.create_task(extractor.aclose())
        close2 = asyncio.create_task(extractor.aclose())
        await asyncio.sleep(0.05)
        assert not close1.done()
        assert not close2.done()
        assert transport_closed is True  # transport closes before waiting on parse executor
        assert not worker_exited.is_set()

        release_parse.set()
        await asyncio.wait_for(asyncio.gather(close1, close2), timeout=2.0)
        assert worker_exited.is_set()
        assert transport_closed is True
        await asyncio.wait_for(extract_task, timeout=2.0)
    finally:
        monkeypatch.undo()


async def test_queued_is_cancelled_uses_current_task_and_isolates_callback_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orig_parse = pipeline_mod._parse_response_sync
    parse_entered = threading.Event()
    release_parse = threading.Event()
    parse_lock = threading.Lock()
    parse_calls = 0

    def _blocking_parse(resp: FetchResponse, effective_mode: Any, config: ExtractConfig) -> Any:
        nonlocal parse_calls
        with parse_lock:
            parse_calls += 1
            call_num = parse_calls
        if call_num == 1:
            parse_entered.set()
            release_parse.wait(timeout=5.0)
        return orig_parse(resp, effective_mode, config)

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>Slot OK</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    def _task_cancelling_check() -> bool:
        cur = asyncio.current_task()
        assert cur is not None
        return cur.cancelling() > 0

    raise_now = False

    def _raising_after_fetch_check() -> bool:
        if raise_now:
            raise ValueError("bad cancel predicate")
        return False

    monkeypatch.setattr(pipeline_mod, "_parse_response_sync", _blocking_parse)
    cfg = ExtractConfig(max_concurrency=4, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)

    async with TlsExtractor(
        config=cfg,
        transport=_StubTransport(_handler),  # type: ignore[arg-type]
        max_parse_workers=1,
    ) as extractor:
        t1 = asyncio.create_task(extractor.extract_one("https://example.org/r95-h1-1"))
        while not parse_entered.is_set():
            await asyncio.sleep(0.005)
        t2 = asyncio.create_task(
            extractor.extract_one("https://example.org/r95-h1-2", is_cancelled=_task_cancelling_check)
        )
        t3 = asyncio.create_task(
            extractor.extract_one("https://example.org/r95-h1-3", is_cancelled=_raising_after_fetch_check)
        )
        t4 = asyncio.create_task(extractor.extract_one("https://example.org/r95-h1-4"))
        while len(extractor._parse_waiters) < 3:
            await asyncio.sleep(0)

        raise_now = True
        release_parse.set()
        r1, r2, r3, r4 = await asyncio.wait_for(asyncio.gather(t1, t2, t3, t4), timeout=3.0)

    assert r1.error is None and "Slot OK" in r1.content
    assert r2.error is None and "Slot OK" in r2.content
    assert r3.error is not None and "bad cancel predicate" in r3.error
    assert r4.error is None and "Slot OK" in r4.content


def test_cross_loop_parse_slot_wakeup_when_origin_loop_closes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orig_parse = pipeline_mod._parse_response_sync
    parse_entered = threading.Event()
    release_parse = threading.Event()
    parse_lock = threading.Lock()
    parse_calls = 0

    def _blocking_parse(resp: FetchResponse, effective_mode: Any, config: ExtractConfig) -> Any:
        nonlocal parse_calls
        with parse_lock:
            parse_calls += 1
            call_num = parse_calls
        if call_num == 1:
            parse_entered.set()
            release_parse.wait(timeout=5.0)
        return orig_parse(resp, effective_mode, config)

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>Cross-loop OK</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    monkeypatch.setattr(pipeline_mod, "_parse_response_sync", _blocking_parse)
    extractor = TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_StubTransport(_handler),  # type: ignore[arg-type]
        max_parse_workers=1,
    )

    async def _loop1() -> None:
        t1 = asyncio.create_task(extractor.extract_one("https://example.org/r95-h2-loop1"))
        while not parse_entered.is_set():
            await asyncio.sleep(0.005)
        t1.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t1

    asyncio.run(_loop1())

    async def _loop2() -> None:
        t2 = asyncio.create_task(extractor.extract_one("https://example.org/r95-h2-loop2"))
        while not extractor._parse_waiters:
            await asyncio.sleep(0)
        release_parse.set()
        res2 = await asyncio.wait_for(t2, timeout=3.0)
        assert res2.error is None and "Cross-loop OK" in res2.content
        await extractor.aclose()

    asyncio.run(_loop2())


@pytest.mark.parametrize("bypass_cache", [False, True])
@pytest.mark.parametrize("coop_cancel", [False, True])
async def test_transport_cleanup_uninterrupted_on_aclose_after_normal_and_cooperative_cancel(
    monkeypatch: pytest.MonkeyPatch,
    bypass_cache: bool,
    coop_cancel: bool,
) -> None:
    import socket

    events: list[str] = []
    aiter_entered = asyncio.Event()
    aiter_release = asyncio.Event()
    rsp_close_entered = asyncio.Event()
    rsp_close_release = asyncio.Event()
    cancelled = False

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/html; charset=utf-8")]

    class _FakeAsyncIter:
        def __init__(self) -> None:
            self._yielded = False

        def __aiter__(self) -> Any:
            return self

        async def __anext__(self) -> bytes:
            nonlocal cancelled
            if self._yielded:
                raise StopAsyncIteration
            self._yielded = True
            if coop_cancel:
                cancelled = True
            return b"<html><body><p>Hello world</p></body></html>"

        async def aclose(self) -> None:
            aiter_entered.set()
            await aiter_release.wait()
            events.append("aiter_closed")

    class _FakeResponse:
        status_code = 200
        reason = "OK"
        http_version = 2
        headers = _FakeHeaders()

        def aiter_content(self) -> Any:
            return _FakeAsyncIter()

        async def aclose(self) -> None:
            rsp_close_entered.set()
            await rsp_close_release.wait()
            events.append("response_closed")

    class _FakeSession:
        async def request(self, *_args: Any, **_kwargs: Any) -> _FakeResponse:
            return _FakeResponse()

        async def close(self) -> None:
            await asyncio.sleep(0)
            events.append("session_closed")

    async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", lambda _key: _FakeSession())
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
    extractor = TlsExtractor(config=cfg)

    extract_task = asyncio.create_task(
        extractor.extract_one(
            "https://example.com/r95-h3",
            bypass_cache=bypass_cache,
            is_cancelled=(lambda: cancelled) if coop_cancel else None,
            resolver=_resolver,
        )
    )
    await asyncio.wait_for(aiter_entered.wait(), timeout=2.0)
    # Trigger FIRST cancel via aclose() directly while paused inside aiter.aclose() / response.aclose().
    aclose_task = asyncio.create_task(extractor.aclose())
    await asyncio.sleep(0.02)
    assert not aclose_task.done()
    assert events == []

    aiter_release.set()
    await asyncio.wait_for(rsp_close_entered.wait(), timeout=2.0)
    await asyncio.sleep(0.02)
    assert not aclose_task.done()
    assert events == ["aiter_closed"]

    rsp_close_release.set()
    await asyncio.wait_for(aclose_task, timeout=2.0)
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(extract_task, timeout=2.0)

    assert events == ["aiter_closed", "response_closed", "session_closed"]
    pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task() and not t.done()]
    assert pending == []


async def test_external_scheduler_extractor_a_waits_for_owned_fetcher_before_closing_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import socket

    from tls_extract.scheduler import FetchScheduler

    dns_entered = asyncio.Event()
    dns_release = asyncio.Event()
    sessions_created = 0
    sessions_closed = 0

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/html; charset=utf-8")]

    class _FakeResponse:
        status_code = 200
        reason = "OK"
        http_version = 2
        headers = _FakeHeaders()

        async def aiter_content(self) -> Any:
            yield b"<html><body><p>Shared transport OK</p></body></html>"

        async def aclose(self) -> None:
            await asyncio.sleep(0)

    class _FakeSession:
        async def request(self, *_args: Any, **_kwargs: Any) -> _FakeResponse:
            return _FakeResponse()

        async def close(self) -> None:
            nonlocal sessions_closed
            sessions_closed += 1

    def _make_session(_key: Any) -> _FakeSession:
        nonlocal sessions_created
        sessions_created += 1
        return _FakeSession()

    async def _paused_resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        dns_entered.set()
        await dns_release.wait()
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    async def _fast_resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", _make_session)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
    shared_scheduler = FetchScheduler(cfg)
    loop = asyncio.get_running_loop()

    ext_a = TlsExtractor(config=cfg, scheduler=shared_scheduler)
    ext_b = TlsExtractor(config=cfg, scheduler=shared_scheduler)
    try:
        task_a = asyncio.create_task(
            ext_a.extract_one("https://example.com/r95-h4", resolver=_paused_resolver)
        )
        await asyncio.wait_for(dns_entered.wait(), timeout=2.0)
        task_b = asyncio.create_task(
            ext_b.extract_one("https://example.com/r95-h4", resolver=_fast_resolver)
        )
        await asyncio.sleep(0)

        close_a = asyncio.create_task(ext_a.aclose())
        await asyncio.sleep(0.02)
        assert not close_a.done()

        dns_release.set()
        res_b = await asyncio.wait_for(task_b, timeout=2.0)
        assert res_b.error is None and "Shared transport OK" in res_b.content
        await asyncio.wait_for(close_a, timeout=2.0)
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task_a, timeout=2.0)

        pool_a = ext_a.transport._curl.pool
        assert loop not in pool_a._loops
        assert sessions_created == 1
        assert sessions_closed == 1
    finally:
        await ext_b.aclose()
        shared_scheduler.cache.clear()


def test_cancelling_lone_aclose_waiter_still_frees_closed_event_loop() -> None:
    import gc
    import weakref

    close_entered: asyncio.Event | None = None
    close_release: asyncio.Event | None = None

    class _SlowCloseTransport(_StubTransport):
        async def aclose(self) -> None:
            assert close_entered is not None and close_release is not None
            close_entered.set()
            await close_release.wait()

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>OK</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    extractor = TlsExtractor(
        config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_SlowCloseTransport(_handler),  # type: ignore[arg-type]
    )
    extractor._owns_transport = True

    async def _run() -> None:
        nonlocal close_entered, close_release
        close_entered = asyncio.Event()
        close_release = asyncio.Event()
        res = await extractor.extract_one("https://example.org/r95-m1")
        assert res.error is None
        close_waiter = asyncio.create_task(extractor.aclose())
        await asyncio.wait_for(close_entered.wait(), timeout=2.0)
        close_waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await close_waiter
        close_release.set()
        deadline = asyncio.get_running_loop().time() + 2.0
        while extractor._close_tasks and asyncio.get_running_loop().time() < deadline:
            await asyncio.sleep(0.005)

    loop = asyncio.new_event_loop()
    loop_ref = weakref.ref(loop)
    try:
        loop.run_until_complete(_run())
    finally:
        loop.close()
    close_entered = None
    close_release = None
    del loop
    gc.collect()

    assert len(extractor._close_tasks) == 0
    assert loop_ref() is None


async def test_cancelled_github_fast_path_drops_response_while_traceback_held() -> None:
    import gc
    import weakref

    raw_url = "https://raw.githubusercontent.com/octocat/hello-world/main/README.md"
    gh_url = "https://github.com/octocat/hello-world/blob/main/README.md"
    clone_refs: list[weakref.ReferenceType[FetchResponse]] = []
    cancelled = False

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        if url == raw_url:
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers={"content-type": "text/plain; charset=utf-8"},
                body=b"# Fast path\n" + b"x" * 50_000,
                content_type="text/plain; charset=utf-8",
            )
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>Fallback</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    async with TlsExtractor(
        config=ExtractConfig(
            enable_site_fast_paths=True,
            max_retries=0,
            jitter_min_s=0.0,
            jitter_max_s=0.0,
            cache_ttl_s=0.0,
        ),
        transport=_StubTransport(_handler),  # type: ignore[arg-type]
    ) as extractor:
        orig_schedule = extractor.scheduler.schedule
        cancel_on_return = True

        async def _tracking_schedule(url: str, *args: Any, **kwargs: Any) -> FetchResponse:
            nonlocal cancelled
            cloned = await orig_schedule(url, *args, **kwargs)
            if url == raw_url:
                clone_refs.append(weakref.ref(cloned))
                if cancel_on_return:
                    cancelled = True
            return cloned

        extractor.scheduler.schedule = _tracking_schedule  # type: ignore[method-assign]
        res = await extractor.extract_one(gh_url, is_cancelled=lambda: cancelled)
        assert res.error == "Extraction cancelled"

        # Also verify fast_resp is cleared even when an exception propagates with a saved traceback.
        cancel_on_return = False
        cancelled = False
        orig_validate = pipeline_mod._safe_display_url
        boom_exc: BaseException | None = None

        def _boom_display(url: str, *, reason: str = "") -> str:
            if url == raw_url:
                raise RuntimeError("boom after fast path")
            return orig_validate(url, reason=reason)

        monkeypatch = pytest.MonkeyPatch()
        monkeypatch.setattr(pipeline_mod, "_safe_display_url", _boom_display)
        try:
            try:
                await extractor.extract_one(gh_url)
            except RuntimeError as exc:
                boom_exc = exc
            assert boom_exc is not None
            gc.collect()
            assert len(clone_refs) == 2
            assert [r() for r in clone_refs if r() is not None] == []
        finally:
            del boom_exc
            monkeypatch.undo()


@pytest.mark.parametrize("bypass_cache", [False, True])
async def test_github_fast_path_404_fallback_blocked_after_aclose(
    monkeypatch: pytest.MonkeyPatch,
    bypass_cache: bool,
) -> None:
    import socket

    gh_url = "https://github.com/octocat/hello-world/blob/main/README.md"
    raw_url = "https://raw.githubusercontent.com/octocat/hello-world/main/README.md"
    sessions_created = 0
    sessions_closed = 0
    requests_seen: list[str] = []

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/plain; charset=utf-8")]

    class _FakeResponse:
        status_code = 404
        reason = "Not Found"
        http_version = 2
        headers = _FakeHeaders()

        async def aiter_content(self) -> Any:
            yield b"missing"

        async def aclose(self) -> None:
            await asyncio.sleep(0)

    class _FakeSession:
        async def request(self, _method: str, url: str, **_kwargs: Any) -> _FakeResponse:
            requests_seen.append(url)
            return _FakeResponse()

        async def close(self) -> None:
            nonlocal sessions_closed
            sessions_closed += 1

    def _make_session(_key: Any) -> _FakeSession:
        nonlocal sessions_created
        sessions_created += 1
        return _FakeSession()

    async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", _make_session)
    cfg = ExtractConfig(
        enable_site_fast_paths=True,
        max_retries=0,
        jitter_min_s=0.0,
        jitter_max_s=0.0,
        cache_ttl_s=60.0,
    )
    extractor = TlsExtractor(config=cfg)
    orig_fetch = extractor._fetch_scheduled
    fetch_count = 0

    async def _close_after_fast_path(fetch_url: str, *args: Any, **kwargs: Any) -> FetchResponse:
        nonlocal fetch_count
        fetch_count += 1
        res = await orig_fetch(fetch_url, *args, **kwargs)
        if fetch_count == 1:
            await extractor.aclose()
        return res

    extractor._fetch_scheduled = _close_after_fast_path  # type: ignore[method-assign]
    result = await extractor.extract_one(gh_url, bypass_cache=bypass_cache, resolver=_resolver)
    assert result.error is not None and "closed" in result.error.lower()
    assert requests_seen == [raw_url]
    assert sessions_created == 1
    assert sessions_closed == 1
    assert len(extractor.transport._curl.pool._loops) == 0


async def test_shared_scheduler_separates_size_limits_and_enable_pdf(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import socket
    from dataclasses import replace

    from tls_extract.scheduler import FetchScheduler

    html_body = b"<html><body><p>" + b"a" * 2560 + b"</p></body></html>"
    pdf_body = _build_pdf_bytes("PDF size limit test") + b" " * 2560
    assert len(html_body) > 1024
    assert len(pdf_body) > 1024

    entered = asyncio.Event()
    release = asyncio.Event()
    request_counts: dict[str, int] = {}
    body_map: dict[str, tuple[str, bytes]] = {
        "https://example.com/r96-h2.html": ("text/html; charset=utf-8", html_body),
        "https://example.com/r96-h2.pdf": ("application/pdf", pdf_body),
    }

    class _FakeHeaders:
        def __init__(self, ctype: str) -> None:
            self._ctype = ctype

        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", self._ctype)]

    class _FakeResponse:
        status_code = 200
        reason = "OK"
        http_version = 2

        def __init__(self, ctype: str, data: bytes) -> None:
            self.headers = _FakeHeaders(ctype)
            self._data = data

        async def aiter_content(self) -> Any:
            entered.set()
            await release.wait()
            yield self._data

        async def aclose(self) -> None:
            await asyncio.sleep(0)

    class _FakeSession:
        async def request(self, _method: str, url: str, **_kwargs: Any) -> _FakeResponse:
            request_counts[url] = request_counts.get(url, 0) + 1
            ctype, data = body_map[url]
            return _FakeResponse(ctype, data)

        async def close(self) -> None:
            await asyncio.sleep(0)

    async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", lambda _key: _FakeSession())
    sched_cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
    shared_scheduler = FetchScheduler(sched_cfg)
    cfg_a = ExtractConfig(
        max_retries=0,
        jitter_min_s=0.0,
        jitter_max_s=0.0,
        max_html_bytes=5 * 1024 * 1024,
        max_pdf_bytes=5 * 1024 * 1024,
        enable_pdf=True,
    )
    # Vary exactly one config field at a time relative to cfg_a.
    cfg_html = replace(cfg_a, max_html_bytes=1024)
    cfg_pdf = replace(cfg_a, max_pdf_bytes=1024)
    cfg_nopdf = replace(cfg_a, enable_pdf=False)

    try:
        async with (
            TlsExtractor(config=cfg_a, scheduler=shared_scheduler) as ext_a,
            TlsExtractor(config=cfg_html, scheduler=shared_scheduler) as ext_html,
            TlsExtractor(config=cfg_pdf, scheduler=shared_scheduler) as ext_pdf,
            TlsExtractor(config=cfg_nopdf, scheduler=shared_scheduler) as ext_nopdf,
        ):
            # HTML: simultaneous in-flight + subsequent cache hit (only max_html_bytes differs).
            ta = asyncio.create_task(ext_a.extract_one("https://example.com/r96-h2.html", resolver=_resolver))
            await asyncio.wait_for(entered.wait(), timeout=2.0)
            tb = asyncio.create_task(ext_html.extract_one("https://example.com/r96-h2.html", resolver=_resolver))
            await asyncio.sleep(0)
            release.set()
            res_a, res_b = await asyncio.gather(ta, tb)
            assert res_a.error is None
            assert res_b.error is not None and "limit" in res_b.error.lower()
            res_b_cached = await ext_html.extract_one("https://example.com/r96-h2.html", resolver=_resolver)
            assert res_b_cached.error is not None and "limit" in res_b_cached.error.lower()
            assert request_counts["https://example.com/r96-h2.html"] == 3

            # PDF: simultaneous in-flight + subsequent cache hit (only max_pdf_bytes / only enable_pdf differs).
            entered = asyncio.Event()
            release = asyncio.Event()
            pa = asyncio.create_task(ext_a.extract_one("https://example.com/r96-h2.pdf", resolver=_resolver))
            await asyncio.wait_for(entered.wait(), timeout=2.0)
            pb = asyncio.create_task(ext_pdf.extract_one("https://example.com/r96-h2.pdf", resolver=_resolver))
            pc = asyncio.create_task(ext_nopdf.extract_one("https://example.com/r96-h2.pdf", resolver=_resolver))
            await asyncio.sleep(0)
            release.set()
            pres_a, pres_b, pres_c = await asyncio.gather(pa, pb, pc)
            assert pres_a.error is None and "PDF size limit test" in pres_a.content
            assert pres_b.error is not None and "limit" in pres_b.error.lower()
            assert pres_c.error is not None and "disabled" in pres_c.error.lower()
            pres_b_cached = await ext_pdf.extract_one("https://example.com/r96-h2.pdf", resolver=_resolver)
            pres_c_cached = await ext_nopdf.extract_one("https://example.com/r96-h2.pdf", resolver=_resolver)
            assert pres_b_cached.error is not None and "limit" in pres_b_cached.error.lower()
            assert pres_c_cached.error is not None and "disabled" in pres_c_cached.error.lower()
            # ext_a (1, cached) + ext_pdf (2, uncached error) + ext_nopdf (2, cached separately from ext_a/ext_pdf -> 1 or 2)
            assert request_counts["https://example.com/r96-h2.pdf"] == 4
    finally:
        shared_scheduler.cache.clear()


@pytest.mark.parametrize("use_external_scheduler", [False, True])
def test_aclose_on_other_loop_preserves_live_loop_active_state(
    monkeypatch: pytest.MonkeyPatch,
    use_external_scheduler: bool,
) -> None:
    import socket

    from tls_extract.scheduler import FetchScheduler

    dns_entered = threading.Event()
    dns_release = threading.Event()
    loop1_close_started = threading.Event()
    loop1_close_done = threading.Event()
    loop1_finished = threading.Event()
    sessions_created = 0
    sessions_closed = 0
    loop1_errors: list[BaseException] = []

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/html; charset=utf-8")]

    class _FakeResponse:
        status_code = 200
        reason = "OK"
        http_version = 2
        headers = _FakeHeaders()

        async def aiter_content(self) -> Any:
            yield b"<html><body><p>Loop1 OK</p></body></html>"

        async def aclose(self) -> None:
            await asyncio.sleep(0)

    class _FakeSession:
        async def request(self, *_args: Any, **_kwargs: Any) -> _FakeResponse:
            return _FakeResponse()

        async def close(self) -> None:
            nonlocal sessions_closed
            sessions_closed += 1

    def _make_session(_key: Any) -> _FakeSession:
        nonlocal sessions_created
        sessions_created += 1
        return _FakeSession()

    async def _paused_resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        dns_entered.set()
        try:
            while not dns_release.is_set():
                await asyncio.sleep(0.005)
        finally:
            while not dns_release.is_set():
                await asyncio.sleep(0.005)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", _make_session)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
    ext_sched = FetchScheduler(cfg) if use_external_scheduler else None
    extractor = TlsExtractor(config=cfg, scheduler=ext_sched)
    loop1_close_trigger: dict[str, Any] = {}

    def _thread_loop1() -> None:
        loop1 = asyncio.new_event_loop()
        asyncio.set_event_loop(loop1)
        trigger = asyncio.Event()
        loop1_close_trigger["loop"] = loop1
        loop1_close_trigger["event"] = trigger

        async def _main() -> None:
            t1 = asyncio.create_task(
                extractor.extract_one(
                    "https://example.com/r96-h3",
                    bypass_cache=not use_external_scheduler,
                    resolver=_paused_resolver,
                )
            )
            await trigger.wait()
            loop1_close_started.set()
            await extractor.aclose()
            loop1_close_done.set()
            with pytest.raises((asyncio.CancelledError, RuntimeError)):
                await t1

        try:
            loop1.run_until_complete(_main())
        except BaseException as exc:  # noqa: BLE001 — capture thread failure for assertion
            loop1_errors.append(exc)
        finally:
            loop1.close()
            loop1_finished.set()

    loop2_close_done = threading.Event()
    loop2_errors: list[BaseException] = []

    def _thread_loop2() -> None:
        try:
            asyncio.run(extractor.aclose())
        except BaseException as exc:  # noqa: BLE001 — capture thread failure for assertion
            loop2_errors.append(exc)
        finally:
            loop2_close_done.set()

    thread = threading.Thread(target=_thread_loop1, daemon=True)
    thread2 = threading.Thread(target=_thread_loop2, daemon=True)
    thread.start()
    try:
        assert dns_entered.wait(timeout=2.0)

        # Loop 2 calls aclose() while loop 1 is still paused in DNS; Round 103 HIGH-1 waits for loop 1.
        thread2.start()
        assert not loop2_close_done.wait(timeout=0.05)

        # Trigger loop 1's aclose() while DNS is still paused; it must also wait for loop 1's active task.
        loop1 = loop1_close_trigger["loop"]
        loop1.call_soon_threadsafe(loop1_close_trigger["event"].set)
        assert loop1_close_started.wait(timeout=2.0)
        assert not loop1_close_done.wait(timeout=0.05)

        dns_release.set()
        assert loop2_close_done.wait(timeout=2.0)
        assert loop1_close_done.wait(timeout=2.0)
        assert loop1_finished.wait(timeout=2.0)
        assert loop1_errors == []
        assert loop2_errors == []
        assert sessions_created == sessions_closed
        assert len(extractor.transport._curl.pool._loops) == 0
    finally:
        dns_release.set()
        thread.join(timeout=2.0)
        if thread2.is_alive():
            thread2.join(timeout=2.0)
        if ext_sched is not None:
            ext_sched.cache.clear()


@pytest.mark.parametrize("target", ["aiter", "response"])
@pytest.mark.parametrize("exc_kind", ["cancelled", "runtime"])
async def test_transport_cleanup_internal_cancelled_error_propagates_and_exception_suppressed(
    monkeypatch: pytest.MonkeyPatch,
    target: str,
    exc_kind: str,
) -> None:
    import socket

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/html; charset=utf-8")]

    class _FakeAsyncIter:
        def __init__(self) -> None:
            self._done = False

        def __aiter__(self) -> Any:
            return self

        async def __anext__(self) -> bytes:
            if self._done:
                raise StopAsyncIteration
            self._done = True
            return b"<html><body><p>Cleanup test</p></body></html>"

        async def aclose(self) -> None:
            if target == "aiter":
                if exc_kind == "cancelled":
                    raise asyncio.CancelledError("internal aiter cancel")
                raise RuntimeError("ordinary aiter error")

    class _FakeResponse:
        status_code = 200
        reason = "OK"
        http_version = 2
        headers = _FakeHeaders()

        def aiter_content(self) -> Any:
            return _FakeAsyncIter()

        async def aclose(self) -> None:
            if target == "response":
                if exc_kind == "cancelled":
                    raise asyncio.CancelledError("internal response cancel")
                raise RuntimeError("ordinary response error")

    class _FakeSession:
        async def request(self, *_args: Any, **_kwargs: Any) -> _FakeResponse:
            return _FakeResponse()

        async def close(self) -> None:
            await asyncio.sleep(0)

    async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", lambda _key: _FakeSession())
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=0.0)
    async with TlsExtractor(config=cfg) as extractor:
        if exc_kind == "cancelled":
            with pytest.raises(asyncio.CancelledError):
                await extractor.extract_one("https://example.com/r96-m4", resolver=_resolver)
        else:
            res = await extractor.extract_one("https://example.com/r96-m4", resolver=_resolver)
            assert res.error is None and "Cleanup test" in res.content


@pytest.mark.parametrize("strict_first", [False, True])
async def test_shared_scheduler_separates_timeouts_and_retries_both_orders(
    monkeypatch: pytest.MonkeyPatch,
    strict_first: bool,
) -> None:
    import socket

    from tls_extract.scheduler import FetchScheduler

    delay_by_url: dict[str, float] = {
        "https://example.com/r97-timeout": 0.18,
        "https://example.com/r97-rule-timeout": 0.18,
    }
    retry_attempts = 0
    retry_entered = asyncio.Event()
    retry_release = asyncio.Event()

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/html; charset=utf-8")]

    class _FakeResponse:
        reason = "OK"
        http_version = 2
        headers = _FakeHeaders()

        def __init__(self, status_code: int, body: bytes, delay_s: float) -> None:
            self.status_code = status_code
            self._body = body
            self._delay_s = delay_s

        async def aiter_content(self) -> Any:
            if self._delay_s > 0:
                await asyncio.sleep(self._delay_s)
            yield self._body

        async def aclose(self) -> None:
            await asyncio.sleep(0)

    class _FakeSession:
        async def request(self, _method: str, url: str, **_kwargs: Any) -> _FakeResponse:
            nonlocal retry_attempts
            if url == "https://example.com/r97-retry":
                retry_attempts += 1
                attempt = retry_attempts
                retry_entered.set()
                await retry_release.wait()
                # First request for any client returns 503; retry succeeds with 200.
                if attempt in (1, 2):
                    return _FakeResponse(503, b"<html><body>busy</body></html>", 0.0)
                return _FakeResponse(200, b"<html><body><p>Retry OK</p></body></html>", 0.0)
            return _FakeResponse(200, b"<html><body><p>Slow OK</p></body></html>", delay_by_url[url])

        async def close(self) -> None:
            await asyncio.sleep(0)

    async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", lambda _key: _FakeSession())
    sched = FetchScheduler(ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0))

    cfg_base = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, total_timeout_s=2.0)
    cfg_short = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, total_timeout_s=0.05)
    cfg_rule_short = ExtractConfig(
        max_retries=0,
        jitter_min_s=0.0,
        jitter_max_s=0.0,
        total_timeout_s=2.0,
        domain_rules=(DomainRule(pattern="example.com", timeout_s=0.05),),
    )
    cfg_retry1 = ExtractConfig(
        max_retries=1,
        retry_backoff_base_s=0.01,
        jitter_min_s=0.0,
        jitter_max_s=0.0,
        total_timeout_s=2.0,
    )

    try:
        # 1. total_timeout_s
        async with (
            TlsExtractor(config=cfg_base, scheduler=sched) as ext_ok,
            TlsExtractor(config=cfg_short, scheduler=sched) as ext_short,
        ):
            first, second = (ext_short, ext_ok) if strict_first else (ext_ok, ext_short)
            t1 = asyncio.create_task(first.extract_one("https://example.com/r97-timeout", resolver=_resolver))
            t2 = asyncio.create_task(second.extract_one("https://example.com/r97-timeout", resolver=_resolver))
            r1, r2 = await asyncio.gather(t1, t2)
            r_short, r_ok = (r1, r2) if strict_first else (r2, r1)
            assert r_ok.error is None and "Slow OK" in r_ok.content
            assert r_short.error is not None and "timed out" in r_short.error.lower() or "timeout" in (r_short.error or "").lower()

        # 2. DomainRule.timeout_s
        async with (
            TlsExtractor(config=cfg_base, scheduler=sched) as ext_ok,
            TlsExtractor(config=cfg_rule_short, scheduler=sched) as ext_rule,
        ):
            first, second = (ext_rule, ext_ok) if strict_first else (ext_ok, ext_rule)
            t1 = asyncio.create_task(first.extract_one("https://example.com/r97-rule-timeout", resolver=_resolver))
            t2 = asyncio.create_task(second.extract_one("https://example.com/r97-rule-timeout", resolver=_resolver))
            r1, r2 = await asyncio.gather(t1, t2)
            r_short, r_ok = (r1, r2) if strict_first else (r2, r1)
            assert r_ok.error is None and "Slow OK" in r_ok.content
            assert r_short.error is not None and (
                "timed out" in r_short.error.lower() or "timeout" in r_short.error.lower()
            )

        # 3. max_retries (503 -> retry -> 200)
        async with (
            TlsExtractor(config=cfg_base, scheduler=sched) as ext_no_retry,
            TlsExtractor(config=cfg_retry1, scheduler=sched) as ext_retry,
        ):
            first, second = (ext_no_retry, ext_retry) if strict_first else (ext_retry, ext_no_retry)
            t1 = asyncio.create_task(first.extract_one("https://example.com/r97-retry", resolver=_resolver))
            await asyncio.wait_for(retry_entered.wait(), timeout=2.0)
            t2 = asyncio.create_task(second.extract_one("https://example.com/r97-retry", resolver=_resolver))
            await asyncio.sleep(0)
            retry_release.set()
            r1, r2 = await asyncio.gather(t1, t2)
            r_no_retry, r_retry = (r1, r2) if strict_first else (r2, r1)
            assert r_no_retry.error is not None and "503" in r_no_retry.error
            assert r_retry.error is None and "Retry OK" in r_retry.content
            assert retry_attempts == 3
    finally:
        sched.cache.clear()


def test_aclose_on_other_loop_shuts_down_executor_without_second_aclose(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import socket

    dns_entered = threading.Event()
    dns_release = threading.Event()
    loop1_ready_to_finish = threading.Event()
    loop1_finished = threading.Event()
    loop1_errors: list[BaseException] = []

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/html; charset=utf-8")]

    class _FakeResponse:
        status_code = 200
        reason = "OK"
        http_version = 2
        headers = _FakeHeaders()

        async def aiter_content(self) -> Any:
            yield b"<html><body><p>Warm parse</p></body></html>"

        async def aclose(self) -> None:
            await asyncio.sleep(0)

    class _FakeSession:
        async def request(self, *_args: Any, **_kwargs: Any) -> _FakeResponse:
            return _FakeResponse()

        async def close(self) -> None:
            await asyncio.sleep(0)

    call_idx = 0

    async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        nonlocal call_idx
        call_idx += 1
        if call_idx >= 2:
            dns_entered.set()
            while not dns_release.is_set():
                await asyncio.sleep(0.005)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", lambda _key: _FakeSession())
    extractor = TlsExtractor(
        config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=0.0),
        max_parse_workers=1,
    )

    def _thread_loop1() -> None:
        loop1 = asyncio.new_event_loop()
        asyncio.set_event_loop(loop1)

        async def _main() -> None:
            # 1. Pre-create extractor._executor with a real parse job.
            warm = await extractor.extract_one("https://example.com/r97-m1-warm", resolver=_resolver)
            assert warm.error is None and "Warm parse" in warm.content
            assert extractor._executor is not None
            # 2. Start a second fetch that pauses in DNS; loop 2's aclose cancels it or blocks parsing.
            with pytest.raises((asyncio.CancelledError, RuntimeError)):
                await extractor.extract_one(
                    "https://example.com/r97-m1-paused",
                    bypass_cache=True,
                    resolver=_resolver,
                )
            while not loop1_ready_to_finish.is_set():
                await asyncio.sleep(0.005)
            await extractor.transport.aclose()

        try:
            loop1.run_until_complete(_main())
        except BaseException as exc:  # noqa: BLE001 — capture thread failure for assertion
            loop1_errors.append(exc)
        finally:
            loop1.close()
            loop1_finished.set()

    thread = threading.Thread(target=_thread_loop1, daemon=True)
    thread.start()
    try:
        assert dns_entered.wait(timeout=2.0)

        # Loop 2 calls aclose() once while loop 1 has a DNS-paused fetch.
        asyncio.run(extractor.aclose())
        assert extractor._executor is None
        parse_threads = [t for t in threading.enumerate() if t.name.startswith("tls-extract-parse")]
        assert parse_threads == []

        dns_release.set()
        loop1_ready_to_finish.set()
        assert loop1_finished.wait(timeout=2.0)
        assert loop1_errors == []
        assert extractor._executor is None
        parse_threads = [t for t in threading.enumerate() if t.name.startswith("tls-extract-parse")]
        assert parse_threads == []
    finally:
        dns_release.set()
        loop1_ready_to_finish.set()
        thread.join(timeout=2.0)


@pytest.mark.parametrize("env_key", ["SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE"])
@pytest.mark.parametrize("order", ["ab", "ba"])
async def test_shared_scheduler_separates_effective_ca_env_vars(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    env_key: str,
    order: str,
) -> None:
    from tls_extract.scheduler import FetchScheduler

    ca_a = tmp_path / "ca_a.pem"
    ca_b = tmp_path / "ca_b.pem"
    ca_a.write_text("DUMMY CA A\n", encoding="utf-8")
    ca_b.write_text("DUMMY CA B\n", encoding="utf-8")

    # Clear process-level CA vars so each extractor's explicit env controls _resolve_verify_arg.
    for key in ("SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE"):
        monkeypatch.delenv(key, raising=False)

    entered = asyncio.Event()
    release = asyncio.Event()
    calls = 0

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        nonlocal calls
        calls += 1
        if calls == 1:
            entered.set()
            await release.wait()
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8", "cache-control": "max-age=60"},
            body=b"<html><body><p>CA scoped</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
    sched = FetchScheduler(cfg)
    transport = _StubTransport(_handler)
    url = f"https://example.org/r98-h1-{env_key}-{order}"

    try:
        async with (
            TlsExtractor(config=cfg, scheduler=sched, transport=transport, env={env_key: str(ca_a)}) as ext_a,  # type: ignore[arg-type]
            TlsExtractor(config=cfg, scheduler=sched, transport=transport, env={env_key: str(ca_b)}) as ext_b,  # type: ignore[arg-type]
        ):
            first, second = (ext_a, ext_b) if order == "ab" else (ext_b, ext_a)
            t1 = asyncio.create_task(first.extract_one(url))
            await asyncio.wait_for(entered.wait(), timeout=2.0)
            t2 = asyncio.create_task(second.extract_one(url))
            await asyncio.sleep(0)
            release.set()
            r1, r2 = await asyncio.gather(t1, t2)
            assert r1.error is None and r2.error is None
            assert calls == 2
            assert r1.metadata is not None and r1.metadata.from_cache is False
            assert r2.metadata is not None and r2.metadata.from_cache is False

            # Sequential check: second extractor still misses cache after first populated it.
            url_seq = f"{url}-seq"
            s1 = await first.extract_one(url_seq)
            s2 = await second.extract_one(url_seq)
            assert s1.metadata is not None and s1.metadata.from_cache is False
            assert s2.metadata is not None and s2.metadata.from_cache is False
            assert calls == 4
    finally:
        sched.cache.clear()


@pytest.mark.parametrize(
    ("field_name", "alt_value"),
    [
        ("total_timeout_s", 0.5),
        ("connect_timeout_s", 0.5),
        ("read_timeout_s", 0.5),
        ("max_retries", 1),
        ("retry_backoff_base_s", 0.05),
        ("max_retry_after_s", 5.0),
        ("domain_rule_timeout_s", 0.5),
    ],
)
@pytest.mark.parametrize("order", ["base_first", "alt_first"])
async def test_shared_scheduler_separates_each_timeout_and_retry_field_individually(
    field_name: str,
    alt_value: float,
    order: str,
) -> None:
    from dataclasses import replace

    from tls_extract.scheduler import FetchScheduler

    calls = 0

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        nonlocal calls
        calls += 1
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8", "cache-control": "max-age=60"},
            body=b"<html><body><p>Vary OK</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    base_cfg = ExtractConfig(
        total_timeout_s=2.0,
        connect_timeout_s=2.0,
        read_timeout_s=2.0,
        max_retries=0,
        retry_backoff_base_s=0.01,
        max_retry_after_s=1.0,
        jitter_min_s=0.0,
        jitter_max_s=0.0,
        cache_ttl_s=60.0,
    )
    if field_name == "domain_rule_timeout_s":
        alt_cfg = replace(base_cfg, domain_rules=(DomainRule(pattern="example.org", timeout_s=float(alt_value)),))
    else:
        alt_cfg = replace(base_cfg, **{field_name: alt_value})

    sched = FetchScheduler(base_cfg)
    transport = _StubTransport(_handler)
    url = f"https://example.org/r98-l1-{field_name}-{order}"
    try:
        async with (
            TlsExtractor(config=base_cfg, scheduler=sched, transport=transport) as ext_base,  # type: ignore[arg-type]
            TlsExtractor(config=alt_cfg, scheduler=sched, transport=transport) as ext_alt,  # type: ignore[arg-type]
        ):
            first, second = (ext_base, ext_alt) if order == "base_first" else (ext_alt, ext_base)
            r1 = await first.extract_one(url)
            r2 = await second.extract_one(url)
            assert r1.error is None and r2.error is None
            assert r1.metadata is not None and r1.metadata.from_cache is False
            assert r2.metadata is not None and r2.metadata.from_cache is False
            assert calls == 2
    finally:
        sched.cache.clear()


def test_aclose_on_other_loop_closes_owned_cache_and_loop_a_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import socket

    from tls_extract.scheduler import FetchScheduler

    dns_entered = threading.Event()
    dns_release = threading.Event()
    loop_a_done = threading.Event()
    loop_a_errors: list[BaseException] = []
    sessions_created = 0
    sessions_closed = 0

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/html; charset=utf-8"), ("cache-control", "max-age=60")]

    class _FakeResponse:
        status_code = 200
        reason = "OK"
        http_version = 2
        headers = _FakeHeaders()

        async def aiter_content(self) -> Any:
            yield b"<html><body><p>Should not cache after close</p></body></html>"

        async def aclose(self) -> None:
            await asyncio.sleep(0)

    class _FakeSession:
        async def request(self, *_args: Any, **_kwargs: Any) -> _FakeResponse:
            return _FakeResponse()

        async def close(self) -> None:
            nonlocal sessions_closed
            sessions_closed += 1

    def _make_session(_key: Any) -> _FakeSession:
        nonlocal sessions_created
        sessions_created += 1
        return _FakeSession()

    async def _paused_resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        dns_entered.set()
        while not dns_release.is_set():
            await asyncio.sleep(0.005)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", _make_session)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
    extractor = TlsExtractor(config=cfg)

    def _loop_a() -> None:
        loop_a = asyncio.new_event_loop()
        asyncio.set_event_loop(loop_a)

        async def _main() -> None:
            with pytest.raises((asyncio.CancelledError, RuntimeError)):
                await extractor.extract_one(
                    "https://example.com/r98-m1",
                    bypass_cache=False,
                    resolver=_paused_resolver,
                )

        try:
            loop_a.run_until_complete(_main())
        except BaseException as exc:  # noqa: BLE001 — capture thread failure for assertion
            loop_a_errors.append(exc)
        finally:
            loop_a.close()
            loop_a_done.set()

    thread = threading.Thread(target=_loop_a, daemon=True)
    thread.start()
    try:
        assert dns_entered.wait(timeout=2.0)
        # Loop B closes extractor while Loop A is paused in DNS on the owned scheduler.
        asyncio.run(extractor.aclose())
        assert extractor.scheduler.cache._closed is True
        dns_release.set()
        assert loop_a_done.wait(timeout=2.0)
        assert loop_a_errors == []
        assert len(extractor.scheduler.cache) == 0
        assert sessions_created == sessions_closed
        assert len(extractor.transport._curl.pool._loops) == 0
    finally:
        dns_release.set()
        thread.join(timeout=2.0)

    # External scheduler cache must NOT be closed when an extractor borrowing it closes.
    ext_sched = FetchScheduler(cfg)
    assert ext_sched.cache._closed is False

    async def _run_ext() -> None:
        async with TlsExtractor(config=cfg, scheduler=ext_sched) as ext:
            assert ext.scheduler is ext_sched

    asyncio.run(_run_ext())
    assert ext_sched.cache._closed is False


def test_concurrent_aclose_across_two_loops_waits_for_blocked_worker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import time

    orig_parse = pipeline_mod._parse_response_sync
    parse_entered = threading.Event()
    release_parse = threading.Event()
    worker_finished = threading.Event()
    order_lock = threading.Lock()
    order: list[str] = []
    loop_a_close_started = threading.Event()
    loop_a_done = threading.Event()
    loop_b_done = threading.Event()
    errors: list[BaseException] = []

    def _record(ev: str) -> None:
        with order_lock:
            order.append(ev)

    def _blocking_parse(resp: FetchResponse, effective_mode: Any, config: ExtractConfig) -> Any:
        parse_entered.set()
        try:
            release_parse.wait(timeout=5.0)
            return orig_parse(resp, effective_mode, config)
        finally:
            worker_finished.set()
            _record("parse_done")

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>Cross-loop close</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    monkeypatch.setattr(pipeline_mod, "_parse_response_sync", _blocking_parse)
    extractor = TlsExtractor(
        config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_StubTransport(_handler),  # type: ignore[arg-type]
        max_parse_workers=1,
    )

    def _loop_a() -> None:
        loop_a = asyncio.new_event_loop()
        asyncio.set_event_loop(loop_a)

        async def _main() -> None:
            t = asyncio.create_task(extractor.extract_one("https://example.org/r98-m2"))
            while not parse_entered.is_set():
                await asyncio.sleep(0.005)
            loop_a_close_started.set()
            await extractor.aclose()
            _record("loop_a_close_done")
            await t

        try:
            loop_a.run_until_complete(_main())
        except BaseException as exc:  # noqa: BLE001 — capture thread failure for assertion
            errors.append(exc)
        finally:
            loop_a.close()
            loop_a_done.set()

    def _loop_b() -> None:
        loop_b = asyncio.new_event_loop()
        asyncio.set_event_loop(loop_b)
        try:
            loop_b.run_until_complete(extractor.aclose())
            _record("loop_b_close_done")
        except BaseException as exc:  # noqa: BLE001 — capture thread failure for assertion
            errors.append(exc)
        finally:
            loop_b.close()
            loop_b_done.set()

    ta = threading.Thread(target=_loop_a, daemon=True)
    tb = threading.Thread(target=_loop_b, daemon=True)
    ta.start()
    try:
        assert loop_a_close_started.wait(timeout=2.0)
        # Ensure Loop A has grabbed the executor and entered shutdown(wait=True).
        deadline = time.monotonic() + 2.0
        while not extractor._executor_shutting_down and time.monotonic() < deadline:
            time.sleep(0.002)
        assert extractor._executor_shutting_down is True

        tb.start()
        assert not loop_b_done.wait(timeout=0.05)
        assert not loop_a_done.is_set()
        assert not worker_finished.is_set()

        release_parse.set()
        assert loop_a_done.wait(timeout=2.0)
        assert loop_b_done.wait(timeout=2.0)
        assert errors == []
        assert worker_finished.is_set()
        assert extractor._active_parse_workers == 0
        assert order[0] == "parse_done"
        assert set(order[1:]) == {"loop_a_close_done", "loop_b_close_done"}
    finally:
        release_parse.set()
        ta.join(timeout=2.0)
        if tb.is_alive():
            tb.join(timeout=2.0)


async def test_extract_one_snapshots_env_before_dns_wait(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import socket

    ca_a = tmp_path / "ca_a.pem"
    ca_b = tmp_path / "ca_b.pem"
    ca_a.write_text("DUMMY CA A\n", encoding="utf-8")
    ca_b.write_text("DUMMY CA B\n", encoding="utf-8")

    monkeypatch.delenv("CURL_CA_BUNDLE", raising=False)
    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)
    monkeypatch.setenv("SSL_CERT_FILE", str(ca_a))

    seen_verify: list[Any] = []
    dns_entered = asyncio.Event()
    dns_release = asyncio.Event()
    first_dns = True

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/html; charset=utf-8"), ("cache-control", "max-age=60")]

    class _FakeResponse:
        status_code = 200
        reason = "OK"
        http_version = 2
        headers = _FakeHeaders()

        async def aiter_content(self) -> Any:
            yield b"<html><body><p>Snapshotted CA</p></body></html>"

        async def aclose(self) -> None:
            await asyncio.sleep(0)

    class _FakeSession:
        async def request(self, *_args: Any, **_kwargs: Any) -> _FakeResponse:
            return _FakeResponse()

        async def close(self) -> None:
            await asyncio.sleep(0)

    def _make_session(key: Any) -> _FakeSession:
        seen_verify.append(key[2])
        return _FakeSession()

    async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        nonlocal first_dns
        if first_dns:
            first_dns = False
            dns_entered.set()
            await dns_release.wait()
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", _make_session)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
    url = "https://example.com/r99-h1"

    async with TlsExtractor(config=cfg) as extractor:
        t1 = asyncio.create_task(extractor.extract_one(url, resolver=_resolver))
        await asyncio.wait_for(dns_entered.wait(), timeout=2.0)
        # Mutate process env mid-DNS; session must still use the snapshotted CA A matching key A.
        monkeypatch.setenv("SSL_CERT_FILE", str(ca_b))
        dns_release.set()
        r1 = await asyncio.wait_for(t1, timeout=2.0)
        assert r1.error is None
        assert seen_verify == [str(ca_a)]

        # Mutated env (CA B) must NOT hit cache key A.
        r_b = await extractor.extract_one(url, resolver=_resolver)
        assert r_b.metadata is not None and r_b.metadata.from_cache is False
        assert seen_verify == [str(ca_a), str(ca_b)]

        # Restoring CA A hits cache key A.
        monkeypatch.setenv("SSL_CERT_FILE", str(ca_a))
        r_a = await extractor.extract_one(url, resolver=_resolver)
        assert r_a.metadata is not None and r_a.metadata.from_cache is True


def test_aclose_from_loop_b_closes_idle_session_on_running_loop_a(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import socket

    loop_a_ready = threading.Event()
    loop_a_stop = threading.Event()
    loop_a_done = threading.Event()
    loop_a_errors: list[BaseException] = []
    sessions_created = 0
    sessions_closed = 0

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/html; charset=utf-8")]

    class _FakeResponse:
        status_code = 200
        reason = "OK"
        http_version = 2
        headers = _FakeHeaders()

        async def aiter_content(self) -> Any:
            yield b"<html><body><p>Idle session</p></body></html>"

        async def aclose(self) -> None:
            await asyncio.sleep(0)

    class _FakeSession:
        async def request(self, *_args: Any, **_kwargs: Any) -> _FakeResponse:
            return _FakeResponse()

        async def close(self) -> None:
            nonlocal sessions_closed
            sessions_closed += 1

    def _make_session(_key: Any) -> _FakeSession:
        nonlocal sessions_created
        sessions_created += 1
        return _FakeSession()

    async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", _make_session)
    extractor = TlsExtractor(
        config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
    )

    def _loop_a() -> None:
        loop_a = asyncio.new_event_loop()
        asyncio.set_event_loop(loop_a)

        async def _main() -> None:
            res = await extractor.extract_one("https://example.com/r99-m1", resolver=_resolver)
            assert res.error is None and "Idle session" in res.content
            loop_a_ready.set()
            while not loop_a_stop.is_set():
                await asyncio.sleep(0.005)

        try:
            loop_a.run_until_complete(_main())
        except BaseException as exc:  # noqa: BLE001 — capture thread failure for assertion
            loop_a_errors.append(exc)
        finally:
            loop_a.close()
            loop_a_done.set()

    thread = threading.Thread(target=_loop_a, daemon=True)
    thread.start()
    try:
        assert loop_a_ready.wait(timeout=2.0)
        assert sessions_created == 1
        assert sessions_closed == 0

        # Single aclose() from Loop B closes the idle session on still-running Loop A.
        asyncio.run(extractor.aclose())
        assert sessions_created == 1
        assert sessions_closed == 1
        assert len(extractor.transport._curl.pool._loops) == 0
    finally:
        loop_a_stop.set()
        thread.join(timeout=2.0)
    assert loop_a_done.is_set()
    assert loop_a_errors == []


@pytest.mark.parametrize("bypass_cache", [False, True])
async def test_concurrent_session_pool_aclose_waits_for_session_close(
    monkeypatch: pytest.MonkeyPatch,
    bypass_cache: bool,
) -> None:
    import socket

    close_entered = asyncio.Event()
    close_release = asyncio.Event()
    session_closed = False

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/html; charset=utf-8")]

    class _FakeResponse:
        status_code = 200
        reason = "OK"
        http_version = 2
        headers = _FakeHeaders()

        async def aiter_content(self) -> Any:
            yield b"<html><body><p>Pool close coalesce</p></body></html>"

        async def aclose(self) -> None:
            await asyncio.sleep(0)

    class _FakeSession:
        async def request(self, *_args: Any, **_kwargs: Any) -> _FakeResponse:
            return _FakeResponse()

        async def close(self) -> None:
            nonlocal session_closed
            close_entered.set()
            await close_release.wait()
            session_closed = True

    async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", lambda _key: _FakeSession())
    extractor = TlsExtractor(
        config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
    )
    res = await extractor.extract_one(
        "https://example.com/r99-m2",
        bypass_cache=bypass_cache,
        resolver=_resolver,
    )
    assert res.error is None

    c1 = asyncio.create_task(extractor.transport.aclose())
    await asyncio.wait_for(close_entered.wait(), timeout=2.0)
    c2 = asyncio.create_task(extractor.aclose())
    c3 = asyncio.create_task(extractor.transport.aclose())
    await asyncio.sleep(0.02)
    assert not c1.done()
    assert not c2.done()
    assert not c3.done()
    assert session_closed is False

    close_release.set()
    await asyncio.wait_for(asyncio.gather(c1, c2, c3), timeout=2.0)
    assert session_closed is True
    assert len(extractor.transport._curl.pool._loops) == 0


def test_cancelling_loop_a_aclose_does_not_wake_loop_b_before_worker_finishes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import time

    orig_parse = pipeline_mod._parse_response_sync
    parse_entered = threading.Event()
    release_parse = threading.Event()
    worker_done = threading.Event()
    loop_a_exited = threading.Event()
    loop_b_done = threading.Event()
    errors: list[BaseException] = []

    def _blocking_parse(resp: FetchResponse, effective_mode: Any, config: ExtractConfig) -> Any:
        parse_entered.set()
        try:
            release_parse.wait(timeout=5.0)
            return orig_parse(resp, effective_mode, config)
        finally:
            worker_done.set()

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>Shutdown isolation</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    monkeypatch.setattr(pipeline_mod, "_parse_response_sync", _blocking_parse)
    extractor = TlsExtractor(
        config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_StubTransport(_handler),  # type: ignore[arg-type]
        max_parse_workers=1,
    )
    cancel_loop_a = threading.Event()
    loop_a_closing = threading.Event()

    def _loop_a() -> None:
        async def _main() -> None:
            t = asyncio.create_task(extractor.extract_one("https://example.org/r99-m3"))
            while not parse_entered.is_set():
                await asyncio.sleep(0.005)
            close_a = asyncio.create_task(extractor.aclose())
            loop_a_closing.set()
            while not cancel_loop_a.is_set():
                await asyncio.sleep(0.005)
            close_a.cancel()
            with pytest.raises(asyncio.CancelledError):
                await close_a
            t.cancel()
            with pytest.raises(asyncio.CancelledError):
                await t

        try:
            asyncio.run(_main())
        except BaseException as exc:  # noqa: BLE001 — capture thread failure for assertion
            errors.append(exc)
        finally:
            loop_a_exited.set()

    def _loop_b() -> None:
        try:
            asyncio.run(extractor.aclose())
        except BaseException as exc:  # noqa: BLE001 — capture thread failure for assertion
            errors.append(exc)
        finally:
            loop_b_done.set()

    ta = threading.Thread(target=_loop_a, daemon=True)
    tb = threading.Thread(target=_loop_b, daemon=True)
    ta.start()
    try:
        assert loop_a_closing.wait(timeout=2.0)
        deadline = time.monotonic() + 2.0
        while not extractor._executor_shutting_down and time.monotonic() < deadline:
            time.sleep(0.002)
        assert extractor._executor_shutting_down is True

        tb.start()
        assert not loop_b_done.wait(timeout=0.03)

        # Cancel Loop A's aclose() waiter and tear down Loop A while parser is still blocked.
        cancel_loop_a.set()
        assert loop_a_exited.wait(timeout=2.0)

        # Loop B must remain pending until the blocked parse worker actually finishes.
        assert not worker_done.is_set()
        assert not loop_b_done.wait(timeout=0.05)

        release_parse.set()
        assert worker_done.wait(timeout=2.0)
        assert loop_b_done.wait(timeout=2.0)
        assert errors == []
        assert extractor._active_parse_workers == 0
        assert extractor._executor_shutting_down is False
    finally:
        release_parse.set()
        cancel_loop_a.set()
        ta.join(timeout=2.0)
        if tb.is_alive():
            tb.join(timeout=2.0)


async def test_unset_ca_env_pins_certifi_consistently_when_env_mutates_mid_dns(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import socket

    import certifi

    ca_b = tmp_path / "ca_b.pem"
    ca_b.write_text("DUMMY CA B\n", encoding="utf-8")
    for key in ("SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE"):
        monkeypatch.delenv(key, raising=False)

    seen_verify: list[Any] = []
    dns_entered = asyncio.Event()
    dns_release = asyncio.Event()
    first_dns = True

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/html; charset=utf-8"), ("cache-control", "max-age=60")]

    class _FakeResponse:
        status_code = 200
        reason = "OK"
        http_version = 2
        headers = _FakeHeaders()

        async def aiter_content(self) -> Any:
            yield b"<html><body><p>Certifi pinned</p></body></html>"

        async def aclose(self) -> None:
            await asyncio.sleep(0)

    class _FakeSession:
        async def request(self, *_args: Any, **_kwargs: Any) -> _FakeResponse:
            return _FakeResponse()

        async def close(self) -> None:
            await asyncio.sleep(0)

    def _make_session(key: Any) -> _FakeSession:
        seen_verify.append(key[2])
        return _FakeSession()

    async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        nonlocal first_dns
        if first_dns:
            first_dns = False
            dns_entered.set()
            await dns_release.wait()
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", _make_session)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
    url = "https://example.com/r100-h1"
    expected_ca = certifi.where()

    async with TlsExtractor(config=cfg) as extractor:
        t1 = asyncio.create_task(extractor.extract_one(url, resolver=_resolver))
        await asyncio.wait_for(dns_entered.wait(), timeout=2.0)
        monkeypatch.setenv("SSL_CERT_FILE", str(ca_b))
        dns_release.set()
        r1 = await asyncio.wait_for(t1, timeout=2.0)
        assert r1.error is None
        assert seen_verify == [expected_ca]

        # Request with ca_b misses cache key built for certifi.
        r_b = await extractor.extract_one(url, resolver=_resolver)
        assert r_b.metadata is not None and r_b.metadata.from_cache is False
        assert seen_verify == [expected_ca, str(ca_b)]

        # Unset CA env hits the original certifi-pinned cache key.
        monkeypatch.delenv("SSL_CERT_FILE", raising=False)
        r_default = await extractor.extract_one(url, resolver=_resolver)
        assert r_default.metadata is not None and r_default.metadata.from_cache is True


def test_aclose_does_not_hang_when_other_loop_stops_after_enqueue(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import socket
    import warnings

    def _run_stop_before_callback_case() -> None:
        loop_a_paused = threading.Event()
        callback_enqueued = threading.Event()
        loop_a_done = threading.Event()
        sessions_created = 0
        errors: list[BaseException] = []
        pending_on_a: list[asyncio.Task[Any]] = []

        class _FakeHeaders:
            def multi_items(self) -> list[tuple[str, str]]:
                return [("content-type", "text/html; charset=utf-8")]

        class _FakeResponse:
            status_code = 200
            reason = "OK"
            http_version = 2
            headers = _FakeHeaders()

            async def aiter_content(self) -> Any:
                yield b"<html><body><p>Stop race</p></body></html>"

            async def aclose(self) -> None:
                await asyncio.sleep(0)

        class _FakeSession:
            async def request(self, *_args: Any, **_kwargs: Any) -> _FakeResponse:
                return _FakeResponse()

            async def close(self) -> None:
                await asyncio.sleep(0)

        def _make_session(_key: Any) -> _FakeSession:
            nonlocal sessions_created
            sessions_created += 1
            return _FakeSession()

        async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        monkeypatch.setattr("tls_extract.transport._create_async_session", _make_session)
        extractor = TlsExtractor(
            config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
        )

        def _loop_a() -> None:
            loop_a = asyncio.new_event_loop()
            asyncio.set_event_loop(loop_a)
            orig_call_soon = loop_a.call_soon_threadsafe

            def _intercept_call_soon(callback: Any, *args: Any, **kwargs: Any) -> Any:
                handle = orig_call_soon(callback, *args, **kwargs)
                if getattr(callback, "__name__", "") == "_schedule_close":
                    callback_enqueued.set()
                return handle

            loop_a.call_soon_threadsafe = _intercept_call_soon  # type: ignore[method-assign]

            def _pause_and_stop() -> None:
                loop_a_paused.set()
                assert callback_enqueued.wait(timeout=2.0)
                # Deterministically set _stopping=True BEFORE _schedule_close runs.
                loop_a.stop()

            try:
                res = loop_a.run_until_complete(
                    extractor.extract_one("https://example.com/r101-m1-stop", resolver=_resolver)
                )
                assert res.error is None
                loop_a.call_soon(_pause_and_stop)
                loop_a.run_forever()
                pending_on_a.extend(t for t in asyncio.all_tasks(loop_a) if not t.done())
            except BaseException as exc:  # noqa: BLE001 — capture thread failure for assertion
                errors.append(exc)
            finally:
                # Close Loop A WITHOUT resuming it.
                loop_a.close()
                loop_a_done.set()

        with warnings.catch_warnings(record=True) as caught_warnings:
            warnings.simplefilter("always", RuntimeWarning)
            thread = threading.Thread(target=_loop_a, daemon=True)
            thread.start()
            try:
                assert loop_a_paused.wait(timeout=2.0)
                assert sessions_created == 1
                asyncio.run(asyncio.wait_for(extractor.aclose(), timeout=1.0))
                assert extractor._executor is None
                assert extractor.scheduler.cache._closed is True
                assert loop_a_done.wait(timeout=2.0)
                assert errors == []
                assert pending_on_a == []
            finally:
                callback_enqueued.set()
                thread.join(timeout=2.0)

        unawaited = [w for w in caught_warnings if "was never awaited" in str(w.message)]
        assert unawaited == []

    def _run_non_stopping_pause_then_resume_case() -> None:
        loop_a_paused = threading.Event()
        release_pause = threading.Event()
        loop_a_stop = threading.Event()
        loop_a_done = threading.Event()
        sessions_created = 0
        sessions_closed = 0
        errors: list[BaseException] = []

        class _FakeHeaders:
            def multi_items(self) -> list[tuple[str, str]]:
                return [("content-type", "text/html; charset=utf-8")]

        class _FakeResponse:
            status_code = 200
            reason = "OK"
            http_version = 2
            headers = _FakeHeaders()

            async def aiter_content(self) -> Any:
                yield b"<html><body><p>Resume close</p></body></html>"

            async def aclose(self) -> None:
                await asyncio.sleep(0)

        class _FakeSession:
            async def request(self, *_args: Any, **_kwargs: Any) -> _FakeResponse:
                return _FakeResponse()

            async def close(self) -> None:
                nonlocal sessions_closed
                sessions_closed += 1

        def _make_session(_key: Any) -> _FakeSession:
            nonlocal sessions_created
            sessions_created += 1
            return _FakeSession()

        async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        monkeypatch.setattr("tls_extract.transport._create_async_session", _make_session)
        extractor = TlsExtractor(
            config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
        )

        def _loop_a() -> None:
            loop_a = asyncio.new_event_loop()
            asyncio.set_event_loop(loop_a)

            def _pause_cb() -> None:
                loop_a_paused.set()
                release_pause.wait(timeout=2.0)

            async def _idle_until_stopped() -> None:
                while not loop_a_stop.is_set():
                    await asyncio.sleep(0.005)

            try:
                res = loop_a.run_until_complete(
                    extractor.extract_one("https://example.com/r101-m1-resume", resolver=_resolver)
                )
                assert res.error is None
                loop_a.call_soon(_pause_cb)
                loop_a.run_until_complete(_idle_until_stopped())
            except BaseException as exc:  # noqa: BLE001 — capture thread failure for assertion
                errors.append(exc)
            finally:
                loop_a.close()
                loop_a_done.set()

        with warnings.catch_warnings(record=True) as caught_warnings:
            warnings.simplefilter("always", RuntimeWarning)
            thread = threading.Thread(target=_loop_a, daemon=True)
            thread.start()
            try:
                assert loop_a_paused.wait(timeout=2.0)
                assert sessions_created == 1 and sessions_closed == 0
                close_b_done = threading.Event()

                def _close_b() -> None:
                    asyncio.run(asyncio.wait_for(extractor.aclose(), timeout=2.0))
                    close_b_done.set()

                tb = threading.Thread(target=_close_b, daemon=True)
                tb.start()
                assert not close_b_done.wait(timeout=0.03)
                release_pause.set()
                assert close_b_done.wait(timeout=2.0)
                tb.join(timeout=2.0)
                assert sessions_closed == 1
                assert len(extractor.transport._curl.pool._loops) == 0
                loop_a_stop.set()
                assert loop_a_done.wait(timeout=2.0)
                assert errors == []
            finally:
                release_pause.set()
                loop_a_stop.set()
                thread.join(timeout=2.0)

        unawaited = [w for w in caught_warnings if "was never awaited" in str(w.message)]
        assert unawaited == []

    _run_stop_before_callback_case()
    _run_non_stopping_pause_then_resume_case()


async def test_aclose_recovers_when_shutdown_thread_start_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>Recover</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    extractor = TlsExtractor(
        config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_StubTransport(_handler),  # type: ignore[arg-type]
        max_parse_workers=1,
    )
    res = await extractor.extract_one("https://example.org/r100-m2")
    assert res.error is None and extractor._executor is not None

    orig_start = threading.Thread.start

    def _fail_shutdown_start(self: threading.Thread) -> None:
        if self.name == "tls-extract-shutdown":
            raise RuntimeError("can't start new thread")
        orig_start(self)

    monkeypatch.setattr(threading.Thread, "start", _fail_shutdown_start)
    with pytest.raises(RuntimeError, match="can't start new thread"):
        await extractor.aclose()

    assert extractor._executor is not None
    assert extractor._executor_shutting_down is False
    assert len(extractor._executor_shutdown_waiters) == 0

    monkeypatch.setattr(threading.Thread, "start", orig_start)
    await asyncio.wait_for(extractor.aclose(), timeout=2.0)
    assert extractor._executor is None
    assert extractor._executor_shutting_down is False
    assert len(extractor._executor_shutdown_waiters) == 0


async def test_executor_submit_thread_start_failure_drains_queue_and_recovers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import gc
    import weakref

    orig_parse = pipeline_mod._parse_response_sync
    parsed_urls: list[str] = []
    clone_refs: list[weakref.ReferenceType[FetchResponse]] = []

    def _recording_parse(resp: FetchResponse, effective_mode: Any, config: ExtractConfig) -> Any:
        parsed_urls.append(resp.final_url)
        return orig_parse(resp, effective_mode, config)

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>" + url.encode() + b"</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    monkeypatch.setattr(pipeline_mod, "_parse_response_sync", _recording_parse)
    orig_start = threading.Thread.start
    created_executors: list[Any] = []
    orig_tpe = pipeline_mod.ThreadPoolExecutor

    def _recording_tpe(*args: Any, **kwargs: Any) -> Any:
        ex = orig_tpe(*args, **kwargs)
        created_executors.append(ex)
        return ex

    def _fail_parse_start(self: threading.Thread) -> None:
        if self.name.startswith("tls-extract-parse"):
            raise RuntimeError("can't start new thread")
        orig_start(self)

    monkeypatch.setattr(pipeline_mod, "ThreadPoolExecutor", _recording_tpe)
    extractor = TlsExtractor(
        config=ExtractConfig(max_concurrency=1, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_StubTransport(_handler),  # type: ignore[arg-type]
        max_parse_workers=1,
    )
    orig_schedule = extractor.scheduler.schedule

    async def _tracking_schedule(url: str, *args: Any, **kwargs: Any) -> FetchResponse:
        cloned = await orig_schedule(url, *args, **kwargs)
        if "/fail-" in url:
            clone_refs.append(weakref.ref(cloned))
        return cloned

    extractor.scheduler.schedule = _tracking_schedule  # type: ignore[method-assign]

    gc.collect()
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        monkeypatch.setattr(threading.Thread, "start", _fail_parse_start)
        for idx in range(5):
            res = await extractor.extract_one(f"https://example.org/fail-{idx}", bypass_cache=True)
            assert res.error is not None and "can't start new thread" in res.error
        await asyncio.sleep(0)

        import queue

        assert extractor._active_parse_workers == 0
        assert extractor._executor is None
        assert extractor._retired_executors == []
        assert len(created_executors) == 5
        for ex in created_executors:
            queued_items: list[Any] = []
            while True:
                try:
                    queued_items.append(ex._work_queue.get_nowait())
                except queue.Empty:
                    break
            assert all(item is None for item in queued_items), queued_items
        assert len(clone_refs) == 5
        assert [r() for r in clone_refs if r() is not None] == []
    finally:
        monkeypatch.setattr(threading.Thread, "start", orig_start)
        if was_enabled:
            gc.enable()

    # After thread creation recovers, ONLY the new URL executes (none of the 5 failed items).
    ok = await extractor.extract_one("https://example.org/next", bypass_cache=True)
    assert ok.error is None and "https://example.org/next" in ok.content
    assert parsed_urls == ["https://example.org/next"]
    await asyncio.wait_for(extractor.aclose(), timeout=2.0)
    assert extractor._retired_executors == []


async def test_sibling_parse_resubmits_when_executor_retired_mid_flight(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orig_parse = pipeline_mod._parse_response_sync
    parse_entered = threading.Event()
    release_first = threading.Event()
    parsed_urls: list[str] = []

    def _blocking_first_parse(resp: FetchResponse, effective_mode: Any, config: ExtractConfig) -> Any:
        parsed_urls.append(resp.final_url)
        if resp.final_url.endswith("/first"):
            parse_entered.set()
            release_first.wait(timeout=5.0)
        return orig_parse(resp, effective_mode, config)

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>" + url.encode() + b"</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    monkeypatch.setattr(pipeline_mod, "_parse_response_sync", _blocking_first_parse)
    orig_tpe = pipeline_mod.ThreadPoolExecutor
    cancelled_once = False

    class _CancellingOnceExecutor:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self._inner = orig_tpe(*args, **kwargs)

        def submit(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
            nonlocal cancelled_once
            if parse_entered.is_set() and not cancelled_once:
                cancelled_once = True
                # Simulate a queued sibling cancelled by another submit retiring this executor.
                from concurrent.futures import Future

                cancelled_fut: Future[Any] = Future()
                cancelled_fut.cancel()
                return cancelled_fut
            return self._inner.submit(fn, *args, **kwargs)

        def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
            self._inner.shutdown(wait=wait, cancel_futures=cancel_futures)

        @property
        def _threads(self) -> Any:
            return self._inner._threads

    monkeypatch.setattr(pipeline_mod, "ThreadPoolExecutor", _CancellingOnceExecutor)
    async with TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_StubTransport(_handler),  # type: ignore[arg-type]
        max_parse_workers=2,
    ) as extractor:
        t1 = asyncio.create_task(extractor.extract_one("https://example.org/first", bypass_cache=True))
        while not parse_entered.is_set():
            await asyncio.sleep(0.005)
        res2 = await extractor.extract_one("https://example.org/second-resubmit", bypass_cache=True)
        assert res2.error is None and "https://example.org/second-resubmit" in res2.content
        release_first.set()
        res1 = await asyncio.wait_for(t1, timeout=2.0)
        assert res1.error is None and "https://example.org/first" in res1.content
    assert cancelled_once is True
    assert "https://example.org/second-resubmit" in parsed_urls
    assert extractor._retired_executors == []


def test_aclose_recovers_when_other_loop_create_task_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import socket
    import warnings

    loop_a_ready = threading.Event()
    loop_a_stop = threading.Event()
    loop_a_restore = threading.Event()
    loop_a_restored = threading.Event()
    loop_a_done = threading.Event()
    sessions_created = 0
    sessions_closed = 0
    errors: list[BaseException] = []

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/html; charset=utf-8")]

    class _FakeResponse:
        status_code = 200
        reason = "OK"
        http_version = 2
        headers = _FakeHeaders()

        async def aiter_content(self) -> Any:
            yield b"<html><body><p>Reject task</p></body></html>"

        async def aclose(self) -> None:
            await asyncio.sleep(0)

    class _FakeSession:
        async def request(self, *_args: Any, **_kwargs: Any) -> _FakeResponse:
            return _FakeResponse()

        async def close(self) -> None:
            nonlocal sessions_closed
            sessions_closed += 1

    def _make_session(_key: Any) -> _FakeSession:
        nonlocal sessions_created
        sessions_created += 1
        return _FakeSession()

    async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", _make_session)
    extractor = TlsExtractor(
        config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
    )

    def _loop_a() -> None:
        loop_a = asyncio.new_event_loop()
        asyncio.set_event_loop(loop_a)

        def _reject_factory(_loop: asyncio.AbstractEventLoop, _coro: Any) -> Any:
            raise RuntimeError("task factory rejected")

        async def _main() -> None:
            res = await extractor.extract_one("https://example.com/r101-h2", resolver=_resolver)
            assert res.error is None
            loop_a.set_task_factory(_reject_factory)
            loop_a_ready.set()
            while not loop_a_restore.is_set():
                await asyncio.sleep(0.005)
            loop_a.set_task_factory(None)
            loop_a_restored.set()
            while not loop_a_stop.is_set():
                await asyncio.sleep(0.005)

        try:
            loop_a.run_until_complete(_main())
        except BaseException as exc:  # noqa: BLE001 — capture thread failure for assertion
            errors.append(exc)
        finally:
            loop_a.set_task_factory(None)
            loop_a.close()
            loop_a_done.set()

    with warnings.catch_warnings(record=True) as caught_warnings:
        warnings.simplefilter("always", RuntimeWarning)
        thread = threading.Thread(target=_loop_a, daemon=True)
        thread.start()
        try:
            assert loop_a_ready.wait(timeout=2.0)
            assert sessions_created == 1 and sessions_closed == 0
            # First aclose() surfaces the other-loop task factory error after completing cleanup.
            with pytest.raises(RuntimeError, match="task factory rejected"):
                asyncio.run(asyncio.wait_for(extractor.aclose(), timeout=1.0))
            assert extractor._executor is None
            assert extractor.scheduler.cache._closed is True
            assert sessions_closed == 0
            assert len(extractor.transport._curl.pool._loops) == 1

            # Restoring the task factory lets the second aclose() succeed and close Loop A's session.
            loop_a_restore.set()
            assert loop_a_restored.wait(timeout=2.0)
            asyncio.run(asyncio.wait_for(extractor.aclose(), timeout=1.0))
            assert sessions_closed == 1
            assert len(extractor.transport._curl.pool._loops) == 0

            loop_a_stop.set()
            assert loop_a_done.wait(timeout=2.0)
            assert errors == []
        finally:
            loop_a_restore.set()
            loop_a_stop.set()
            thread.join(timeout=2.0)

    unawaited = [w for w in caught_warnings if "was never awaited" in str(w.message)]
    assert unawaited == []


async def test_two_phase_submit_gate_prevents_worker_parsing_rejected_submission(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orig_parse = pipeline_mod._parse_response_sync
    orig_run_parse = pipeline_mod._run_parse_response_sync
    req1_entered = threading.Event()
    req1_release = threading.Event()
    worker_entered_second = threading.Event()
    parsed_urls: list[str] = []

    def _recording_parse(resp: FetchResponse, effective_mode: Any, config: ExtractConfig) -> Any:
        parsed_urls.append(resp.final_url)
        if resp.final_url.endswith("/first"):
            req1_entered.set()
            req1_release.wait(timeout=5.0)
        return orig_parse(resp, effective_mode, config)

    def _tracking_run_parse(
        submission: Any,
        effective_mode: Any,
        config: ExtractConfig,
    ) -> Any:
        if submission.payload is not None and submission.payload.final_url.endswith("/second-rejected"):
            worker_entered_second.set()
        return orig_run_parse(submission, effective_mode, config)

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>" + url.encode() + b"</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    orig_start = threading.Thread.start
    parse_thread_starts = 0
    start_lock = threading.Lock()

    def _fail_second_parse_start(self: threading.Thread) -> None:
        nonlocal parse_thread_starts
        if self.name.startswith("tls-extract-parse"):
            with start_lock:
                parse_thread_starts += 1
                num = parse_thread_starts
            if num == 2:
                req1_release.set()
                assert worker_entered_second.wait(timeout=2.0)
                raise RuntimeError("can't start second thread")
        orig_start(self)

    monkeypatch.setattr(pipeline_mod, "_parse_response_sync", _recording_parse)
    monkeypatch.setattr(pipeline_mod, "_run_parse_response_sync", _tracking_run_parse)
    monkeypatch.setattr(threading.Thread, "start", _fail_second_parse_start)

    async with TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_StubTransport(_handler),  # type: ignore[arg-type]
        max_parse_workers=2,
    ) as extractor:
        t1 = asyncio.create_task(extractor.extract_one("https://example.org/first", bypass_cache=True))
        while not req1_entered.is_set():
            await asyncio.sleep(0.005)
        res2 = await asyncio.wait_for(
            extractor.extract_one("https://example.org/second-rejected", bypass_cache=True),
            timeout=2.0,
        )
        res1 = await asyncio.wait_for(t1, timeout=2.0)
        assert res1.error is None
        assert res2.error is not None and "can't start second thread" in res2.error
        assert extractor._active_parse_workers == 0

    assert parsed_urls == ["https://example.org/first"]


def test_atomic_retired_executor_prevents_aclose_from_missing_live_worker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orig_parse = pipeline_mod._parse_response_sync
    req1_entered = threading.Event()
    req1_release = threading.Event()
    shutdown_entered = threading.Event()
    shutdown_release = threading.Event()
    worker_done = threading.Event()
    loop_b_done = threading.Event()
    loop_a_done = threading.Event()
    errors: list[BaseException] = []

    def _blocking_parse(resp: FetchResponse, effective_mode: Any, config: ExtractConfig) -> Any:
        if resp.final_url.endswith("/worker1"):
            req1_entered.set()
            try:
                req1_release.wait(timeout=5.0)
                return orig_parse(resp, effective_mode, config)
            finally:
                worker_done.set()
        return orig_parse(resp, effective_mode, config)

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>Atomic retire</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    orig_tpe = pipeline_mod.ThreadPoolExecutor

    class _PausingShutdownExecutor:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self._inner = orig_tpe(*args, **kwargs)

        def submit(self, *args: Any, **kwargs: Any) -> Any:
            return self._inner.submit(*args, **kwargs)

        def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
            if not wait:
                shutdown_entered.set()
                shutdown_release.wait(timeout=5.0)
            self._inner.shutdown(wait=wait, cancel_futures=cancel_futures)

        @property
        def _threads(self) -> Any:
            return self._inner._threads

        @property
        def _shutdown(self) -> Any:
            return self._inner._shutdown

    orig_start = threading.Thread.start
    parse_starts = 0
    start_lock = threading.Lock()

    def _fail_second_parse(self: threading.Thread) -> None:
        nonlocal parse_starts
        if self.name.startswith("tls-extract-parse"):
            with start_lock:
                parse_starts += 1
                num = parse_starts
            if num == 2:
                raise RuntimeError("can't start second worker")
        orig_start(self)

    monkeypatch.setattr(pipeline_mod, "_parse_response_sync", _blocking_parse)
    monkeypatch.setattr(pipeline_mod, "ThreadPoolExecutor", _PausingShutdownExecutor)
    monkeypatch.setattr(threading.Thread, "start", _fail_second_parse)

    extractor = TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_StubTransport(_handler),  # type: ignore[arg-type]
        max_parse_workers=2,
    )

    def _loop_a() -> None:
        try:
            async def _main() -> None:
                t1 = asyncio.create_task(extractor.extract_one("https://example.org/worker1", bypass_cache=True))
                while not req1_entered.is_set():
                    await asyncio.sleep(0.005)
                res2 = await extractor.extract_one("https://example.org/worker2-fail", bypass_cache=True)
                assert res2.error is not None and "can't start second worker" in res2.error
                res1 = await asyncio.wait_for(t1, timeout=2.0)
                assert res1.error is None

            asyncio.run(_main())
        except BaseException as exc:  # noqa: BLE001 — capture thread failure
            errors.append(exc)
        finally:
            loop_a_done.set()

    def _loop_b() -> None:
        try:
            asyncio.run(extractor.aclose())
        except BaseException as exc:  # noqa: BLE001 — capture thread failure
            errors.append(exc)
        finally:
            loop_b_done.set()

    ta = threading.Thread(target=_loop_a, daemon=True)
    tb = threading.Thread(target=_loop_b, daemon=True)
    ta.start()
    try:
        assert shutdown_entered.wait(timeout=2.0)
        # While Loop A is paused inside executor.shutdown(wait=False) (before Lock #2),
        # Loop B calls aclose() and must NOT finish until Worker 1 completes.
        tb.start()
        assert not loop_b_done.wait(timeout=0.05)
        assert not worker_done.is_set()

        shutdown_release.set()
        assert not loop_b_done.wait(timeout=0.05)
        req1_release.set()
        assert worker_done.wait(timeout=2.0)
        assert loop_b_done.wait(timeout=2.0)
        assert loop_a_done.wait(timeout=2.0)
        assert errors == []
    finally:
        shutdown_release.set()
        req1_release.set()
        ta.join(timeout=2.0)
        if tb.is_alive():
            tb.join(timeout=2.0)


def test_stop_before_schedule_close_in_same_batch_does_not_cancel_aclose(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import socket
    import warnings

    loop_a_paused = threading.Event()
    callback_enqueued = threading.Event()
    saw_stopping_in_schedule_close = False
    loop_a_done = threading.Event()
    pending_on_a: list[asyncio.Task[Any]] = []
    errors: list[BaseException] = []

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/html; charset=utf-8")]

    class _FakeResponse:
        status_code = 200
        reason = "OK"
        http_version = 2
        headers = _FakeHeaders()

        async def aiter_content(self) -> Any:
            yield b"<html><body><p>Same batch stop</p></body></html>"

        async def aclose(self) -> None:
            await asyncio.sleep(0)

    class _FakeSession:
        async def request(self, *_args: Any, **_kwargs: Any) -> _FakeResponse:
            return _FakeResponse()

        async def close(self) -> None:
            await asyncio.sleep(0)

    async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", lambda _key: _FakeSession())
    extractor = TlsExtractor(
        config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
    )

    def _loop_a() -> None:
        loop_a = asyncio.new_event_loop()
        asyncio.set_event_loop(loop_a)
        orig_call_soon = loop_a.call_soon_threadsafe

        def _intercept_call_soon(callback: Any, *args: Any, context: Any = None, **kwargs: Any) -> Any:
            if getattr(callback, "__name__", "") == "_schedule_close":
                # Wrap so we can observe _stopping=True when _schedule_close executes.
                def _wrapped() -> Any:
                    nonlocal saw_stopping_in_schedule_close
                    saw_stopping_in_schedule_close = bool(getattr(loop_a, "_stopping", False))
                    return callback(*args)

                handle = orig_call_soon(_wrapped, context=context)
                callback_enqueued.set()
                return handle
            return orig_call_soon(callback, *args, context=context, **kwargs)

        loop_a.call_soon_threadsafe = _intercept_call_soon  # type: ignore[method-assign]

        def _pause_then_queue_stop_before_close() -> None:
            loop_a_paused.set()
            assert callback_enqueued.wait(timeout=2.0)
            # Place loop_a.stop() before the already-enqueued _schedule_close in the same cycle.
            loop_a.stop()

        try:
            res = loop_a.run_until_complete(
                extractor.extract_one("https://example.com/r102-h3", resolver=_resolver)
            )
            assert res.error is None
            loop_a.call_soon(_pause_then_queue_stop_before_close)
            loop_a.run_forever()
            # Run one more tick so the queued _schedule_close actually executes with _stopping=True.
            loop_a.stop()
            loop_a.run_forever()
            pending_on_a.extend(t for t in asyncio.all_tasks(loop_a) if not t.done())
        except BaseException as exc:  # noqa: BLE001 — capture thread failure
            errors.append(exc)
        finally:
            loop_a.close()
            loop_a_done.set()

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", RuntimeWarning)
        thread = threading.Thread(target=_loop_a, daemon=True)
        thread.start()
        try:
            assert loop_a_paused.wait(timeout=2.0)
            # Must return normally (NO CancelledError).
            asyncio.run(asyncio.wait_for(extractor.aclose(), timeout=1.0))
            assert loop_a_done.wait(timeout=2.0)
            assert errors == []
            assert pending_on_a == []
            assert saw_stopping_in_schedule_close is True
        finally:
            callback_enqueued.set()
            thread.join(timeout=2.0)

    assert [w for w in caught if "was never awaited" in str(w.message)] == []


async def test_aclose_rejecting_task_factory_no_warning() -> None:
    import warnings

    loop = asyncio.get_running_loop()
    extractor = TlsExtractor(transport=_StubTransport(lambda *_a, **_k: None))  # type: ignore[arg-type]

    def _reject_factory(_loop: asyncio.AbstractEventLoop, _coro: Any) -> Any:
        raise RuntimeError("local factory rejected")

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", RuntimeWarning)
        loop.set_task_factory(_reject_factory)
        try:
            with pytest.raises(RuntimeError, match="local factory rejected"):
                await extractor.aclose()
        finally:
            loop.set_task_factory(None)

    assert [w for w in caught if "was never awaited" in str(w.message)] == []


async def test_aclose_captures_fast_other_loop_schedule_close_exception() -> None:
    extractor = TlsExtractor()
    loop_a_ready = threading.Event()
    loop_a_stop = threading.Event()
    schedule_close_ran = threading.Event()
    loop_a_holder: list[asyncio.AbstractEventLoop] = []
    loop_a_errors: list[BaseException] = []

    def _run_loop_a() -> None:
        loop_a = asyncio.new_event_loop()
        asyncio.set_event_loop(loop_a)
        loop_a_holder.append(loop_a)
        orig_call_soon = loop_a.call_soon_threadsafe

        def _reject_task_factory(_loop: asyncio.AbstractEventLoop, _coro: Any) -> Any:
            raise RuntimeError("other loop factory rejected")

        def _sync_call_soon(callback: Any, *args: Any, context: Any = None, **kwargs: Any) -> Any:
            if getattr(callback, "__name__", "") == "_schedule_close":

                def _wrapped() -> None:
                    try:
                        callback(*args, **kwargs)
                    finally:
                        schedule_close_ran.set()

                handle = orig_call_soon(_wrapped, context=context)
                assert schedule_close_ran.wait(timeout=2.0)
                return handle
            return orig_call_soon(callback, *args, context=context, **kwargs)

        loop_a.set_task_factory(_reject_task_factory)
        loop_a.call_soon_threadsafe = _sync_call_soon  # type: ignore[method-assign]

        def _poll_stop() -> None:
            if loop_a_stop.is_set():
                loop_a.stop()
            else:
                loop_a.call_later(0.005, _poll_stop)

        try:
            loop_a.call_soon(loop_a_ready.set)
            loop_a.call_later(0.005, _poll_stop)
            loop_a.run_forever()
        except BaseException as exc:  # noqa: BLE001 — capture thread failure
            loop_a_errors.append(exc)
        finally:
            loop_a.set_task_factory(None)
            loop_a.close()

    thread_a = threading.Thread(target=_run_loop_a, daemon=True)
    thread_a.start()
    try:
        assert loop_a_ready.wait(timeout=2.0)
        loop_a = loop_a_holder[0]
        extractor.transport.active_loops = lambda: [loop_a]  # type: ignore[method-assign]

        caller_loop = asyncio.get_running_loop()
        loop_messages: list[str] = []
        orig_handler = caller_loop.get_exception_handler()

        def _capture_handler(
            _loop: asyncio.AbstractEventLoop,
            context: dict[str, Any],
        ) -> None:
            loop_messages.append(str(context.get("message", "")))

        caller_loop.set_exception_handler(_capture_handler)
        try:
            with pytest.raises(RuntimeError, match="other loop factory rejected"):
                await asyncio.wait_for(extractor.aclose(), timeout=2.0)
            await asyncio.sleep(0)
            await asyncio.sleep(0)
        finally:
            caller_loop.set_exception_handler(orig_handler)

        assert schedule_close_ran.is_set()
        assert not any("never retrieved" in msg for msg in loop_messages), loop_messages
        assert loop_a_errors == []
    finally:
        loop_a_stop.set()
        thread_a.join(timeout=2.0)


async def test_aclose_refcounts_concurrent_shutdown_workers_and_start_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _BlockingExecutor:
        def __init__(self, entered: threading.Event, release: threading.Event) -> None:
            self.entered = entered
            self.release = release
            self.shutdown_calls = 0

        def shutdown(self, *, wait: bool = True, cancel_futures: bool = False) -> None:
            assert wait is True and cancel_futures is True
            self.shutdown_calls += 1
            self.entered.set()
            assert self.release.wait(timeout=5.0)

    extractor = TlsExtractor(
        config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_StubTransport(lambda *_a, **_k: None),  # type: ignore[arg-type]
        max_parse_workers=1,
    )

    entered_1, release_1 = threading.Event(), threading.Event()
    entered_2, release_2 = threading.Event(), threading.Event()
    entered_3, release_3 = threading.Event(), threading.Event()
    exec_1 = _BlockingExecutor(entered_1, release_1)
    exec_2 = _BlockingExecutor(entered_2, release_2)
    exec_3 = _BlockingExecutor(entered_3, release_3)

    worker_1_done = threading.Event()
    orig_worker = TlsExtractor._shutdown_executor_worker

    def _tracking_worker(self_ref: Any, executors: Any) -> None:
        try:
            orig_worker(self_ref, executors)
        finally:
            if exec_1 in executors:
                worker_1_done.set()

    monkeypatch.setattr(TlsExtractor, "_shutdown_executor_worker", staticmethod(_tracking_worker))

    done_1, done_2 = threading.Event(), threading.Event()
    errors_1: list[BaseException] = []
    errors_2: list[BaseException] = []

    def _close_on_thread(done: threading.Event, errors: list[BaseException]) -> None:
        try:
            asyncio.run(extractor.aclose())
        except BaseException as exc:  # noqa: BLE001 — capture thread failure
            errors.append(exc)
        finally:
            done.set()

    extractor._executor = exec_1  # type: ignore[assignment]
    t1 = threading.Thread(target=_close_on_thread, args=(done_1, errors_1), daemon=True)
    t1.start()
    assert entered_1.wait(timeout=2.0)
    assert extractor._active_shutdown_workers == 1
    assert extractor._executor_shutting_down is True

    extractor._executor = exec_2  # type: ignore[assignment]
    t2 = threading.Thread(target=_close_on_thread, args=(done_2, errors_2), daemon=True)
    t2.start()
    assert entered_2.wait(timeout=2.0)
    assert extractor._active_shutdown_workers == 2
    assert extractor._executor_shutting_down is True

    # Finishing worker 1 must NOT clear _executor_shutting_down or wake waiters while worker 2 runs.
    release_1.set()
    assert worker_1_done.wait(timeout=2.0)
    assert extractor._active_shutdown_workers == 1
    assert extractor._executor_shutting_down is True
    assert not done_1.wait(timeout=0.05)
    assert not done_2.is_set()
    assert len(extractor._executor_shutdown_waiters) == 2

    # Failing Thread.start() for a 3rd shutdown batch must keep worker 2's waiters alive and restore exec_3.
    orig_start = threading.Thread.start

    def _fail_shutdown_start(self: threading.Thread) -> None:
        if self.name == "tls-extract-shutdown":
            raise RuntimeError("boom-3")
        orig_start(self)

    extractor._executor = exec_3  # type: ignore[assignment]
    monkeypatch.setattr(threading.Thread, "start", _fail_shutdown_start)
    with pytest.raises(RuntimeError, match="boom-3"):
        await extractor.aclose()
    monkeypatch.setattr(threading.Thread, "start", orig_start)

    assert extractor._executor is exec_3
    assert extractor._active_shutdown_workers == 1
    assert extractor._executor_shutting_down is True
    assert not done_1.is_set()
    assert not done_2.is_set()
    assert len(extractor._executor_shutdown_waiters) == 2

    # Releasing worker 2 wakes both waiters and clears shutdown state.
    release_2.set()
    assert done_1.wait(timeout=2.0)
    assert done_2.wait(timeout=2.0)
    t1.join(timeout=2.0)
    t2.join(timeout=2.0)
    assert errors_1 == []
    assert errors_2 == []
    assert extractor._active_shutdown_workers == 0
    assert extractor._executor_shutting_down is False
    assert extractor._executor_shutdown_waiters == []

    # Cleanly drain restored exec_3.
    release_3.set()
    await asyncio.wait_for(extractor.aclose(), timeout=2.0)
    assert extractor._executor is None
    assert exec_1.shutdown_calls == 1
    assert exec_2.shutdown_calls == 1
    assert exec_3.shutdown_calls == 1


def test_cross_loop_aclose_waits_for_external_scheduler_shared_task_paused_in_dns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import socket

    from tls_extract.scheduler import FetchScheduler

    dns_entered = threading.Event()
    dns_release = threading.Event()
    b_joined = threading.Event()
    aclose_scheduled = threading.Event()
    aclose_done = threading.Event()
    loop_a_done = threading.Event()
    sessions_created = 0
    sessions_closed = 0
    events: list[str] = []
    errors: list[BaseException] = []
    res_b_holder: list[Any] = []
    res_a_holder: list[Any] = []

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/html; charset=utf-8")]

    class _FakeResponse:
        status_code = 200
        reason = "OK"
        http_version = 2
        headers = _FakeHeaders()

        async def aiter_content(self) -> Any:
            yield b"<html><body><p>Shared external DNS</p></body></html>"

        async def aclose(self) -> None:
            await asyncio.sleep(0)

    class _FakeSession:
        async def request(self, *_args: Any, **_kwargs: Any) -> _FakeResponse:
            return _FakeResponse()

        async def close(self) -> None:
            nonlocal sessions_closed
            sessions_closed += 1
            events.append("session_closed")

    def _make_session(_key: Any) -> _FakeSession:
        nonlocal sessions_created
        sessions_created += 1
        events.append("session_created")
        return _FakeSession()

    async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        dns_entered.set()
        while not dns_release.is_set():
            await asyncio.sleep(0.005)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", _make_session)
    cfg = ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
    shared_scheduler = FetchScheduler(cfg)
    ext_a = TlsExtractor(config=cfg, scheduler=shared_scheduler, env={})
    ext_b = TlsExtractor(config=cfg, scheduler=shared_scheduler, env={})
    url = "https://example.com/r103-h1"

    def _loop_a() -> None:
        loop_a = asyncio.new_event_loop()
        asyncio.set_event_loop(loop_a)
        orig_call_soon = loop_a.call_soon_threadsafe

        def _watch_call_soon(callback: Any, *args: Any, context: Any = None, **kwargs: Any) -> Any:
            if getattr(callback, "__name__", "") == "_schedule_close":

                def _wrapped() -> Any:
                    try:
                        return callback(*args)
                    finally:
                        aclose_scheduled.set()

                return orig_call_soon(_wrapped, context=context)
            return orig_call_soon(callback, *args, context=context, **kwargs)

        loop_a.call_soon_threadsafe = _watch_call_soon  # type: ignore[method-assign]

        async def _main() -> None:
            task_a = asyncio.create_task(ext_a.extract_one(url, resolver=_resolver))
            while not dns_entered.is_set():
                await asyncio.sleep(0.005)
            # B joins the same shared URL on Loop A while A is still paused in DNS (no session yet).
            task_b = asyncio.create_task(ext_b.extract_one(url, resolver=_resolver))
            await asyncio.sleep(0.02)
            b_joined.set()
            res_b = await asyncio.wait_for(task_b, timeout=5.0)
            res_b_holder.append(res_b)
            try:
                res_a = await asyncio.wait_for(task_a, timeout=5.0)
                res_a_holder.append(res_a)
            except asyncio.CancelledError as exc:
                res_a_holder.append(exc)
            await ext_b.aclose()

        try:
            loop_a.run_until_complete(_main())
        except BaseException as exc:  # noqa: BLE001 — capture thread failure
            errors.append(exc)
        finally:
            loop_a.close()
            loop_a_done.set()

    def _loop_b() -> None:
        try:
            asyncio.run(asyncio.wait_for(ext_a.aclose(), timeout=5.0))
            events.append("aclose_returned")
        except BaseException as exc:  # noqa: BLE001 — capture thread failure
            errors.append(exc)
        finally:
            aclose_done.set()

    ta = threading.Thread(target=_loop_a, daemon=True)
    tb = threading.Thread(target=_loop_b, daemon=True)
    ta.start()
    try:
        assert b_joined.wait(timeout=2.0)
        assert sessions_created == 0
        tb.start()
        assert aclose_scheduled.wait(timeout=2.0)
        assert not aclose_done.wait(timeout=0.05)
        dns_release.set()
        assert aclose_done.wait(timeout=5.0)
        assert loop_a_done.wait(timeout=5.0)
        assert errors == []
        assert len(res_b_holder) == 1 and res_b_holder[0].error is None
        assert sessions_created == 1
        assert sessions_closed == 1
        assert len(ext_a.transport._curl.pool._loops) == 0
        assert events.index("session_closed") < events.index("aclose_returned")
    finally:
        dns_release.set()
        ta.join(timeout=2.0)
        if tb.is_alive():
            tb.join(timeout=2.0)


@pytest.mark.parametrize(
    ("bypass_cache", "fail_raw_task"),
    [(False, False), (True, False), (False, True), (True, True)],
)
async def test_aclose_cancel_mid_response_aclose_with_rejecting_cleanup_factory(
    monkeypatch: pytest.MonkeyPatch,
    bypass_cache: bool,
    fail_raw_task: bool,
) -> None:
    import socket
    import warnings
    from contextlib import suppress

    order: list[str] = []
    resp_close_entered = asyncio.Event()
    resp_close_release = asyncio.Event()

    class _FakeHeaders:
        def multi_items(self) -> list[tuple[str, str]]:
            return [("content-type", "text/html; charset=utf-8")]

    class _FakeResponse:
        status_code = 200
        reason = "OK"
        http_version = 2
        headers = _FakeHeaders()

        async def aiter_content(self) -> Any:
            yield b"<html><body><p>Reject cleanup cancel</p></body></html>"

        async def aclose(self) -> None:
            resp_close_entered.set()
            await resp_close_release.wait()
            order.append("response")

    class _FakeSession:
        async def request(self, *_args: Any, **_kwargs: Any) -> _FakeResponse:
            return _FakeResponse()

        async def close(self) -> None:
            order.append("session")

    async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", lambda _key: _FakeSession())
    loop = asyncio.get_running_loop()
    orig_task = asyncio.Task

    def _reject_cleanup(
        _loop: asyncio.AbstractEventLoop,
        coro: Any,
    ) -> asyncio.Task[Any]:
        qualname = getattr(getattr(coro, "cr_code", None), "co_qualname", "")
        if qualname.endswith("_await_cleanup_uninterrupted.<locals>._run"):
            raise RuntimeError("cleanup factory rejected")
        return orig_task(coro, loop=_loop)

    def _reject_raw_cleanup(coro: Any, *args: Any, **kwargs: Any) -> Any:
        qualname = getattr(getattr(coro, "cr_code", None), "co_qualname", "")
        if qualname.endswith("_await_cleanup_uninterrupted.<locals>._run"):
            raise RuntimeError("raw Task rejected cleanup")
        return orig_task(coro, *args, **kwargs)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", RuntimeWarning)
        extractor = TlsExtractor(
            config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0)
        )
        loop.set_task_factory(_reject_cleanup)
        if fail_raw_task:
            monkeypatch.setattr(asyncio, "Task", _reject_raw_cleanup)
        try:
            fetch_task = orig_task(
                extractor.extract_one(
                    "https://example.com/r104-h2",
                    bypass_cache=bypass_cache,
                    resolver=_resolver,
                ),
                loop=loop,
            )
            await asyncio.wait_for(resp_close_entered.wait(), timeout=2.0)
            close_task = orig_task(extractor.aclose(), loop=loop)
            await asyncio.sleep(0.01)
            assert not close_task.done()
            resp_close_release.set()
            await asyncio.wait_for(close_task, timeout=2.0)
            with suppress(asyncio.CancelledError):
                await fetch_task
        finally:
            resp_close_release.set()
            monkeypatch.setattr(asyncio, "Task", orig_task)
            loop.set_task_factory(None)

    assert order == ["response", "session"]
    assert len(extractor.transport._curl.pool._loops) == 0
    assert [w for w in caught if "was never awaited" in str(w.message)] == []


async def test_sync_parser_cancelled_error_does_not_hang_or_leak_permit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orig_parse = pipeline_mod._parse_response_sync
    raise_cancel = [True]

    def _flaky_parse(resp: FetchResponse, effective_mode: Any, config: ExtractConfig) -> Any:
        if raise_cancel[0]:
            raise_cancel[0] = False
            raise asyncio.CancelledError("simulated cancel inside parser")
        return orig_parse(resp, effective_mode, config)

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>Recovered</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    monkeypatch.setattr(pipeline_mod, "_parse_response_sync", _flaky_parse)
    async with TlsExtractor(
        config=ExtractConfig(max_concurrency=1, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_StubTransport(_handler),  # type: ignore[arg-type]
        max_parse_workers=1,
    ) as extractor:
        res1 = await asyncio.wait_for(
            extractor.extract_one("https://example.org/r106-m5-1", bypass_cache=True),
            timeout=2.0,
        )
        assert res1.error is not None and "cancel" in res1.error.lower()
        res2 = await asyncio.wait_for(
            extractor.extract_one("https://example.org/r106-m5-2", bypass_cache=True),
            timeout=2.0,
        )
        assert res2.error is None and "Recovered" in res2.content


def test_aclose_drains_other_loop_active_fetch_when_transport_is_external() -> None:
    cancel_seen = threading.Event()
    finally_entered = threading.Event()
    finally_release = threading.Event()
    loop_a_done = threading.Event()
    loop_b_done = threading.Event()
    external_aclose_calls = 0
    events: list[str] = []
    errors: list[BaseException] = []

    class _ExternalTransport:
        def __init__(self) -> None:
            self.fetch_started = threading.Event()

        async def fetch(self, _url: str, **_kwargs: Any) -> FetchResponse:
            self.fetch_started.set()
            try:
                while True:
                    await asyncio.sleep(0.01)
            except asyncio.CancelledError:
                cancel_seen.set()
                raise
            finally:
                finally_entered.set()
                while not finally_release.is_set():
                    await asyncio.sleep(0.005)
                events.append("loop_a_finally_done")

        async def aclose(self) -> None:
            nonlocal external_aclose_calls
            external_aclose_calls += 1

    ext_transport = _ExternalTransport()
    extractor = TlsExtractor(
        config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=ext_transport,  # type: ignore[arg-type]
    )

    def _loop_a() -> None:
        async def _main() -> None:
            with pytest.raises((asyncio.CancelledError, RuntimeError)):
                await extractor.extract_one("https://example.org/r107-h1", bypass_cache=True)

        try:
            asyncio.run(_main())
        except BaseException as exc:  # noqa: BLE001 — capture thread failure
            errors.append(exc)
        finally:
            loop_a_done.set()

    def _loop_b() -> None:
        try:
            asyncio.run(asyncio.wait_for(extractor.aclose(), timeout=5.0))
            events.append("loop_b_aclose_done")
        except BaseException as exc:  # noqa: BLE001 — capture thread failure
            errors.append(exc)
        finally:
            loop_b_done.set()

    ta = threading.Thread(target=_loop_a, daemon=True)
    tb = threading.Thread(target=_loop_b, daemon=True)
    ta.start()
    try:
        assert ext_transport.fetch_started.wait(timeout=2.0)
        tb.start()
        assert cancel_seen.wait(timeout=2.0)
        assert finally_entered.wait(timeout=2.0)
        assert not loop_b_done.wait(timeout=0.05)

        finally_release.set()
        assert loop_b_done.wait(timeout=2.0)
        assert loop_a_done.wait(timeout=2.0)
        assert errors == []
        assert external_aclose_calls == 0
        assert events.index("loop_a_finally_done") < events.index("loop_b_aclose_done")
    finally:
        finally_release.set()
        ta.join(timeout=2.0)
        if tb.is_alive():
            tb.join(timeout=2.0)


def test_post_aclose_cached_fetch_paused_before_registration_never_calls_transport() -> None:
    paused = threading.Event()
    release = threading.Event()
    loop_a_done = threading.Event()
    transport_calls = 0
    check_calls = 0
    outcome_a: list[Any] = []

    class _CountingTransport:
        async def fetch(self, url: str, **_kwargs: Any) -> FetchResponse:
            nonlocal transport_calls
            transport_calls += 1
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers={"content-type": "text/html; charset=utf-8"},
                body=b"<html><body><p>Should not run</p></body></html>",
                content_type="text/html; charset=utf-8",
            )

        async def aclose(self) -> None:
            return None

    def _is_cancelled() -> bool:
        nonlocal check_calls
        check_calls += 1
        if check_calls == 3:
            paused.set()
            assert release.wait(timeout=5.0)
        return False

    extractor = TlsExtractor(
        config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0),
        transport=_CountingTransport(),  # type: ignore[arg-type]
    )

    def _loop_a() -> None:
        try:
            res = asyncio.run(
                extractor.extract_one(
                    "https://example.org/r108-h1",
                    is_cancelled=_is_cancelled,
                )
            )
            outcome_a.append(res)
        except BaseException as exc:  # noqa: BLE001 — capture outcome
            outcome_a.append(exc)
        finally:
            loop_a_done.set()

    ta = threading.Thread(target=_loop_a, daemon=True)
    ta.start()
    try:
        assert paused.wait(timeout=2.0)
        asyncio.run(asyncio.wait_for(extractor.aclose(), timeout=1.0))
        release.set()
        assert loop_a_done.wait(timeout=2.0)
    finally:
        release.set()
        ta.join(timeout=2.0)

    assert transport_calls == 0
    assert len(outcome_a) == 1
    item = outcome_a[0]
    if isinstance(item, BaseException):
        assert isinstance(item, RuntimeError) and "TlsExtractor is closed" in str(item)
    else:
        assert item.error is not None and "TlsExtractor is closed" in item.error


def test_aclose_does_not_wait_on_idle_blocked_other_loop() -> None:
    loop_a_idle = threading.Event()
    release_loop_a = threading.Event()
    loop_a_done = threading.Event()
    loop_a_errors: list[BaseException] = []

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>Done</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    extractor = TlsExtractor(
        config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_StubTransport(_handler),  # type: ignore[arg-type]
    )

    def _loop_a() -> None:
        loop_a = asyncio.new_event_loop()
        asyncio.set_event_loop(loop_a)

        async def _run_and_block() -> None:
            res = await extractor.extract_one("https://example.org/r108-m4", bypass_cache=True)
            assert res.error is None
            assert loop_a.is_running()
            loop_a_idle.set()
            # Block loop A's thread INSIDE a running coroutine so loop_a.is_running() stays True.
            assert release_loop_a.wait(timeout=5.0)

        try:
            loop_a.run_until_complete(_run_and_block())
        except BaseException as exc:  # noqa: BLE001 — capture thread failure
            loop_a_errors.append(exc)
        finally:
            loop_a.close()
            loop_a_done.set()

    ta = threading.Thread(target=_loop_a, daemon=True)
    ta.start()
    try:
        assert loop_a_idle.wait(timeout=2.0)
        asyncio.run(asyncio.wait_for(extractor.aclose(), timeout=0.5))
    finally:
        release_loop_a.set()
        ta.join(timeout=2.0)

    assert loop_a_done.wait(timeout=2.0)
    assert loop_a_errors == []
@pytest.mark.parametrize("bypass_cache", [False, True])
def test_eager_task_factory_gates_fetch_until_registered(bypass_cache: bool) -> None:
    import contextvars

    def _custom_eager_factory(
        loop: asyncio.AbstractEventLoop,
        coro: Any,
        **kwargs: Any,
    ) -> asyncio.Future[Any]:
        class _EagerFuture(asyncio.Future[Any]):
            def __init__(self) -> None:
                super().__init__(loop=loop)
                raw_ctx = kwargs.get("context")
                self._ctx = raw_ctx if raw_ctx is not None else contextvars.copy_context()
                self._fut_waiter: asyncio.Future[Any] | None = None
                self._must_cancel = False
                self._num_cancels = 0
                self._name = "eager"
                self._step()

            def get_name(self) -> str:
                return self._name

            def set_name(self, value: Any) -> None:
                self._name = str(value)

            def cancelling(self) -> int:
                return self._num_cancels

            def cancel(self, msg: Any = None) -> bool:
                if self.done():
                    return False
                self._num_cancels += 1
                if self._fut_waiter is not None and self._fut_waiter.cancel(msg):
                    return True
                self._must_cancel = True
                return True

            def _step(self, exc: BaseException | None = None) -> None:
                if self.done():
                    return
                self._fut_waiter = None
                if self._must_cancel and not isinstance(exc, asyncio.CancelledError):
                    exc = asyncio.CancelledError()
                    self._must_cancel = False
                try:
                    nxt = self._ctx.run(coro.throw, exc) if exc is not None else self._ctx.run(coro.send, None)
                except StopIteration as stop:
                    super().set_result(stop.value)
                except asyncio.CancelledError:
                    super().cancel()
                except BaseException as err:  # noqa: BLE001 — relay onto eager future
                    super().set_exception(err)
                else:
                    if isinstance(nxt, asyncio.Future):
                        nxt._asyncio_future_blocking = False  # type: ignore[attr-defined]
                        self._fut_waiter = nxt

                        def _wake(done: asyncio.Future[Any]) -> None:
                            try:
                                done.result()
                            except BaseException as err:  # noqa: BLE001 — forward into coroutine
                                self._step(err)
                            else:
                                self._step()

                        nxt.add_done_callback(_wake)
                    else:
                        loop.call_soon(self._step)

        return _EagerFuture()

    factories: list[Any] = [_custom_eager_factory]
    native_eager = getattr(asyncio, "eager_task_factory", None)
    if callable(native_eager):
        factories.append(native_eager)

    def _run_one_factory(factory: Any) -> None:
        fetch_entered = threading.Event()
        fetch_release = threading.Event()
        b_done = threading.Event()
        a_done = threading.Event()
        after_close = False
        fetch_attr_after_close = False
        events: list[str] = []
        errors: list[BaseException] = []

        class _GatedTransport:
            @property
            def fetch(self) -> Any:
                nonlocal fetch_attr_after_close
                if after_close:
                    fetch_attr_after_close = True
                return self._do_fetch

            async def _do_fetch(self, url: str, **_kwargs: Any) -> FetchResponse:
                fetch_entered.set()
                try:
                    while not fetch_release.is_set():
                        await asyncio.sleep(0.005)
                finally:
                    while not fetch_release.is_set():
                        await asyncio.sleep(0.005)
                    events.append("fetch_done")
                return FetchResponse(
                    requested_url=url,
                    final_url=url,
                    status_code=200,
                    headers={"content-type": "text/html; charset=utf-8"},
                    body=b"<html><body><p>Eager ok</p></body></html>",
                    content_type="text/html; charset=utf-8",
                )

            async def aclose(self) -> None:
                return None

        extractor = TlsExtractor(
            config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0, cache_ttl_s=60.0),
            transport=_GatedTransport(),  # type: ignore[arg-type]
        )

        def _loop_a() -> None:
            loop_a = asyncio.new_event_loop()
            asyncio.set_event_loop(loop_a)

            async def _main() -> None:
                loop_a.set_task_factory(factory)
                try:
                    with pytest.raises((asyncio.CancelledError, RuntimeError)):
                        await extractor.extract_one("https://example.org/r109-h1", bypass_cache=bypass_cache)
                finally:
                    loop_a.set_task_factory(None)

            try:
                loop_a.run_until_complete(_main())
            except BaseException as exc:  # noqa: BLE001 — capture thread failure
                errors.append(exc)
            finally:
                loop_a.set_task_factory(None)
                loop_a.close()
                a_done.set()

        def _loop_b() -> None:
            try:
                asyncio.run(asyncio.wait_for(extractor.aclose(), timeout=5.0))
                events.append("aclose_done")
            except BaseException as exc:  # noqa: BLE001 — capture thread failure
                errors.append(exc)
            finally:
                b_done.set()

        ta = threading.Thread(target=_loop_a, daemon=True)
        tb = threading.Thread(target=_loop_b, daemon=True)
        ta.start()
        try:
            assert fetch_entered.wait(timeout=2.0), f"errors={errors}"
            tb.start()
            assert not b_done.wait(timeout=0.05)
            fetch_release.set()
            assert b_done.wait(timeout=2.0)
            assert a_done.wait(timeout=2.0)
            assert errors == []
            assert events.index("fetch_done") < events.index("aclose_done")

            after_close = True
            post_loop = asyncio.new_event_loop()

            async def _post_main() -> None:
                post_loop.set_task_factory(factory)
                try:
                    with pytest.raises(RuntimeError, match="TlsExtractor is closed"):
                        await extractor.extract_one(
                            "https://example.org/r109-h1-post",
                            bypass_cache=bypass_cache,
                        )
                finally:
                    post_loop.set_task_factory(None)

            try:
                post_loop.run_until_complete(_post_main())
            finally:
                post_loop.set_task_factory(None)
                post_loop.close()
            assert fetch_attr_after_close is False
        finally:
            fetch_release.set()
            ta.join(timeout=2.0)
            if tb.is_alive():
                tb.join(timeout=2.0)

    for factory in factories:
        _run_one_factory(factory)


def test_aclose_does_not_wait_on_other_loop_after_session_factory_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import socket

    loop_a_idle = threading.Event()
    release_loop_a = threading.Event()
    loop_a_done = threading.Event()
    loop_a_errors: list[BaseException] = []

    def _boom_factory(_key: Any) -> Any:
        raise OSError("session create boom")

    async def _resolver(_host: str, port: int) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("tls_extract.transport._create_async_session", _boom_factory)
    extractor = TlsExtractor(
        config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    )

    def _loop_a() -> None:
        loop_a = asyncio.new_event_loop()
        asyncio.set_event_loop(loop_a)

        async def _run_and_block() -> None:
            res = await extractor.extract_one(
                "https://example.com/r109-m1",
                resolver=_resolver,
            )
            assert res.error is not None and "session create boom" in res.error
            assert extractor.transport._curl.pool.active_loops() == []
            assert loop_a.is_running()
            loop_a_idle.set()
            assert release_loop_a.wait(timeout=5.0)

        try:
            loop_a.run_until_complete(_run_and_block())
        except BaseException as exc:  # noqa: BLE001 — capture thread failure
            loop_a_errors.append(exc)
        finally:
            loop_a.close()
            loop_a_done.set()

    ta = threading.Thread(target=_loop_a, daemon=True)
    ta.start()
    try:
        assert loop_a_idle.wait(timeout=2.0)
        asyncio.run(asyncio.wait_for(extractor.aclose(), timeout=0.5))
    finally:
        release_loop_a.set()
        ta.join(timeout=2.0)

    assert loop_a_done.wait(timeout=2.0)
    assert loop_a_errors == []


@pytest.mark.parametrize("bypass_cache", [False, True])
@pytest.mark.parametrize("cancel_depth", [1, 2])
async def test_extract_many_cancelled_before_start_never_calls_transport(
    bypass_cache: bool,
    cancel_depth: int,
) -> None:
    calls = 0

    class _CountingTransport:
        async def fetch(self, url: str, **_kwargs: Any) -> FetchResponse:
            nonlocal calls
            calls += 1
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers={"content-type": "text/html; charset=utf-8"},
                body=b"<html><body><p>no</p></body></html>",
                content_type="text/html; charset=utf-8",
            )

        async def aclose(self) -> None:
            return None

    async with TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_CountingTransport(),  # type: ignore[arg-type]
    ) as extractor:
        loop = asyncio.get_running_loop()
        batch = asyncio.create_task(
            extractor.extract_many(
                ["https://example.org/r110-1", "https://example.org/r110-2"],
                bypass_cache=bypass_cache,
            )
        )
        if cancel_depth == 1:
            loop.call_soon(batch.cancel)
        else:
            loop.call_soon(loop.call_soon, batch.cancel)
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(batch, timeout=2.0)
        assert calls == 0
        assert len(extractor.scheduler.cache) == 0

    # Sibling independence: cancelling extract_many on turn 2 never aborts a healthy coalesced extract_one.
    sibling_calls = 0

    class _SlowSiblingTransport:
        async def fetch(self, url: str, **_kwargs: Any) -> FetchResponse:
            nonlocal sibling_calls
            sibling_calls += 1
            await asyncio.sleep(0.02)
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers={"content-type": "text/html; charset=utf-8"},
                body=b"<html><body><p>Healthy sibling</p></body></html>",
                content_type="text/html; charset=utf-8",
            )

        async def aclose(self) -> None:
            return None

    async with TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_SlowSiblingTransport(),  # type: ignore[arg-type]
    ) as extractor_s:
        loop = asyncio.get_running_loop()
        target = "https://example.org/r111-sibling"
        batch_s = asyncio.create_task(extractor_s.extract_many([target]))
        healthy_s = asyncio.create_task(extractor_s.extract_one(target))
        loop.call_soon(loop.call_soon, batch_s.cancel)
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(batch_s, timeout=2.0)
        healthy_res = await asyncio.wait_for(healthy_s, timeout=2.0)
        assert healthy_res.error is None and "Healthy sibling" in healthy_res.content
        assert sibling_calls == 1


def test_aclose_surfaces_schedule_close_exception_without_hanging() -> None:
    loop_a_ready = threading.Event()
    loop_a_stop = threading.Event()
    loop_a_holder: list[asyncio.AbstractEventLoop] = []
    loop_a_errors: list[BaseException] = []
    active_loops_calls = 0

    extractor = TlsExtractor(
        config=ExtractConfig(max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    )

    def _run_loop_a() -> None:
        loop_a = asyncio.new_event_loop()
        asyncio.set_event_loop(loop_a)
        loop_a_holder.append(loop_a)

        async def _stay_alive() -> None:
            loop_a_ready.set()
            while not loop_a_stop.is_set():
                await asyncio.sleep(0.005)

        try:
            loop_a.run_until_complete(_stay_alive())
        except BaseException as exc:  # noqa: BLE001 — capture thread failure
            loop_a_errors.append(exc)
        finally:
            loop_a.close()

    ta = threading.Thread(target=_run_loop_a, daemon=True)
    ta.start()
    try:
        assert loop_a_ready.wait(timeout=2.0)
        loop_a = loop_a_holder[0]

        def _flaky_active_loops() -> list[asyncio.AbstractEventLoop]:
            nonlocal active_loops_calls
            active_loops_calls += 1
            if active_loops_calls == 1:
                return [loop_a]
            raise RuntimeError("active_loops boom")

        extractor.transport.active_loops = _flaky_active_loops  # type: ignore[method-assign]
        with pytest.raises(RuntimeError, match="active_loops boom"):
            asyncio.run(asyncio.wait_for(extractor.aclose(), timeout=1.0))
        assert active_loops_calls >= 2
        assert loop_a_errors == []
    finally:
        loop_a_stop.set()
        ta.join(timeout=2.0)


def test_extractor_multithreaded_extract_one_and_aclose_stress() -> None:
    import sys

    old_interval = sys.getswitchinterval()
    # On Windows, sub-millisecond intervals truncate (DWORD)(us / 1000) to 0 ms in
    # CPython's PyCOND_TIMEDWAIT, causing 100%-CPU GIL spin-thrashing;
    # 1 ms is still 5x more frequent than the 5 ms default.
    sys.setswitchinterval(0.001 if sys.platform == "win32" else 1e-5)
    try:
        async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers={"content-type": "text/html; charset=utf-8"},
                body=b"<html><body><p>Stress</p></body></html>",
                content_type="text/html; charset=utf-8",
            )

        # 1. 8 threads x 150 (25 on Windows) short-lived loops calling extract_one(bypass_cache=True).
        iterations = 25 if sys.platform == "win32" else 150
        extractor = TlsExtractor(
            config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
            transport=_StubTransport(_handler),  # type: ignore[arg-type]
        )
        errors: list[BaseException] = []

        def _worker() -> None:
            try:
                for _ in range(iterations):
                    res = asyncio.run(
                        extractor.extract_one("https://example.org/", bypass_cache=True)
                    )
                    assert res.error is None
            except BaseException as exc:  # noqa: BLE001 — capture thread failure
                errors.append(exc)

        threads = [threading.Thread(target=_worker, daemon=True) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=45.0)
            assert not t.is_alive()
        asyncio.run(extractor.aclose())
        assert errors == []

        # 2. Concurrent multi-thread aclose() + extract_one() stress.
        extractor2 = TlsExtractor(
            config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
            transport=_StubTransport(_handler),  # type: ignore[arg-type]
        )
        errors2: list[BaseException] = []

        close_iterations = 20 if sys.platform == "win32" else 40

        def _extract_worker() -> None:
            try:
                for _ in range(close_iterations):
                    try:
                        asyncio.run(
                            extractor2.extract_one("https://example.org/close", bypass_cache=True)
                        )
                    except (RuntimeError, asyncio.CancelledError) as exc:
                        if isinstance(exc, RuntimeError) and "closed" not in str(exc).lower():
                            raise
            except BaseException as exc:  # noqa: BLE001 — capture thread failure
                errors2.append(exc)

        def _close_worker() -> None:
            try:
                asyncio.run(extractor2.aclose())
            except BaseException as exc:  # noqa: BLE001 — capture thread failure
                errors2.append(exc)

        t_ext = [threading.Thread(target=_extract_worker, daemon=True) for _ in range(4)]
        t_cls = [threading.Thread(target=_close_worker, daemon=True) for _ in range(4)]
        for t in t_ext:
            t.start()
        for t in t_cls:
            t.start()
        for t in (*t_ext, *t_cls):
            t.join(timeout=45.0)
            assert not t.is_alive()
        assert errors2 == []
    finally:
        sys.setswitchinterval(old_interval)


@pytest.mark.parametrize("bypass_cache", [False, True])
@pytest.mark.parametrize("custom_factory", [False, True])
@pytest.mark.parametrize("external_scheduler", [False, True])
async def test_task_group_residual_cancelling_allows_extract_and_real_cancel(
    bypass_cache: bool,
    custom_factory: bool,
    external_scheduler: bool,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers={"content-type": "text/html; charset=utf-8"},
                body=b"<html><body><p>After TG</p></body></html>",
                content_type="text/html; charset=utf-8",
            )

        async def _fail() -> None:
            raise ValueError("tg boom")

        try:
            async with asyncio.TaskGroup() as tg:
                tg.create_task(_fail())
        except* ValueError:
            pass

        cfg = ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
        ext_sched = FetchScheduler(cfg) if external_scheduler else None
        extractor = TlsExtractor(
            config=cfg,
            transport=_StubTransport(_handler),  # type: ignore[arg-type]
            scheduler=ext_sched,
        )
        tag = f"{bypass_cache}-{custom_factory}-{external_scheduler}"
        res_one = await extractor.extract_one(
            f"https://example.org/r112-tg-1-{tag}",
            bypass_cache=bypass_cache,
        )
        assert res_one.error is None and "After TG" in res_one.content
        res_many = await extractor.extract_many(
            [f"https://example.org/r112-tg-2-{tag}", f"https://example.org/r112-tg-3-{tag}"],
            bypass_cache=bypass_cache,
        )
        assert all(r.error is None and "After TG" in r.content for r in res_many)
        await extractor.aclose()

        # Subsequent genuine cancellation on a fresh extractor still cancels properly.
        entered = asyncio.Event()

        async def _slow(url: str, **_kwargs: Any) -> FetchResponse:
            entered.set()
            await asyncio.Event().wait()
            return await _handler(url)

        async with TlsExtractor(
            config=cfg,
            transport=_StubTransport(_slow),  # type: ignore[arg-type]
            scheduler=ext_sched,
        ) as ext2:
            t = asyncio.create_task(
                ext2.extract_one(
                    f"https://example.org/r112-tg-cancel-{tag}",
                    bypass_cache=bypass_cache,
                )
            )
            await asyncio.wait_for(entered.wait(), timeout=2.0)
            t.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(t, timeout=2.0)
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("bypass_cache", [False, True])
async def test_cancel_batch_inside_is_cancelled_returning_false_blocks_transport(
    bypass_cache: bool,
) -> None:
    calls = 0
    batch_holder: list[asyncio.Task[Any]] = []

    class _CountingTransport:
        async def fetch(self, url: str, **_kwargs: Any) -> FetchResponse:
            nonlocal calls
            calls += 1
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers={"content-type": "text/html; charset=utf-8"},
                body=b"<html><body><p>Should not run</p></body></html>",
                content_type="text/html; charset=utf-8",
            )

        async def aclose(self) -> None:
            return None

    cancelled_once = [False]

    def _cancel_and_return_false() -> bool:
        if batch_holder and not cancelled_once[0]:
            cancelled_once[0] = True
            batch_holder[0].cancel()
        return False

    async with TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_CountingTransport(),  # type: ignore[arg-type]
    ) as extractor:
        batch = asyncio.create_task(
            extractor.extract_many(
                ["https://example.org/r112-h1"],
                bypass_cache=bypass_cache,
                is_cancelled=_cancel_and_return_false,
            )
        )
        batch_holder.append(batch)
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(batch, timeout=2.0)
        assert calls == 0
        assert len(extractor.scheduler.cache) == 0

    # Sibling independence when callback cancels only the batch task.
    sibling_calls = 0
    sib_holder: list[asyncio.Task[Any]] = []
    sib_cancelled = [False]

    class _SlowSiblingTransport:
        async def fetch(self, url: str, **_kwargs: Any) -> FetchResponse:
            nonlocal sibling_calls
            sibling_calls += 1
            await asyncio.sleep(0.02)
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers={"content-type": "text/html; charset=utf-8"},
                body=b"<html><body><p>Healthy sibling 112</p></body></html>",
                content_type="text/html; charset=utf-8",
            )

        async def aclose(self) -> None:
            return None

    def _cancel_sib_batch() -> bool:
        if sib_holder and not sib_cancelled[0]:
            sib_cancelled[0] = True
            sib_holder[0].cancel()
        return False

    async with TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_SlowSiblingTransport(),  # type: ignore[arg-type]
    ) as ext_s:
        target = "https://example.org/r112-h1-sib"
        batch_s = asyncio.create_task(
            ext_s.extract_many([target], is_cancelled=_cancel_sib_batch)
        )
        sib_holder.append(batch_s)
        healthy_s = asyncio.create_task(ext_s.extract_one(target))
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(batch_s, timeout=2.0)
        healthy_res = await asyncio.wait_for(healthy_s, timeout=2.0)
        assert healthy_res.error is None and "Healthy sibling 112" in healthy_res.content
        assert sibling_calls == 1


@pytest.mark.parametrize("bypass_cache", [False, True])
async def test_extract_one_transport_with_handled_taskgroup_succeeds(
    bypass_cache: bool,
) -> None:
    async def _tg_fail() -> None:
        raise ValueError("inner tg boom")

    async def _handler(url: str, **_kwargs: Any) -> FetchResponse:
        try:
            async with asyncio.TaskGroup() as tg:
                tg.create_task(_tg_fail())
        except* ValueError:
            pass
        return FetchResponse(
            requested_url=url,
            final_url=url,
            status_code=200,
            headers={"content-type": "text/html; charset=utf-8"},
            body=b"<html><body><p>TG fetch ok</p></body></html>",
            content_type="text/html; charset=utf-8",
        )

    async with TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_StubTransport(_handler),  # type: ignore[arg-type]
    ) as extractor:
        res = await asyncio.wait_for(
            extractor.extract_one("https://example.org/r113-h2", bypass_cache=bypass_cache),
            timeout=2.0,
        )
        assert res.error is None and "TG fetch ok" in res.content


@pytest.mark.parametrize("bypass_cache", [False, True])
async def test_pre_entry_cancel_and_worker_self_cancel_block_transport(
    bypass_cache: bool,
) -> None:
    calls = 0

    class _CountingTransport:
        async def fetch(self, url: str, **_kwargs: Any) -> FetchResponse:
            nonlocal calls
            calls += 1
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers={"content-type": "text/html; charset=utf-8"},
                body=b"<html><body><p>nope</p></body></html>",
                content_type="text/html; charset=utf-8",
            )

        async def aclose(self) -> None:
            return None

    # 1. Pre-entry current_task().cancel("real") before extract_one().
    async def _run_pre_entry() -> None:
        async with TlsExtractor(
            config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
            transport=_CountingTransport(),  # type: ignore[arg-type]
        ) as ext:
            cur = asyncio.current_task()
            assert cur is not None
            cur.cancel("real")
            with pytest.raises(asyncio.CancelledError) as exc_info:
                await ext.extract_one("https://example.org/r113-h3-1", bypass_cache=bypass_cache)
            assert exc_info.value.args == ("real",)
            assert calls == 0
            assert len(ext.scheduler.cache) == 0
            # Uncancel so __aexit__ exits cleanly (tested separately in HIGH-4).
            cur.uncancel()

    await _run_pre_entry()

    # 2. extract_many() where predicate cancels asyncio.current_task() (worker task) and returns False.
    async with TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_CountingTransport(),  # type: ignore[arg-type]
    ) as ext2:
        def _cancel_worker_and_return_false() -> bool:
            cur = asyncio.current_task()
            if cur is not None:
                cur.cancel("worker-cancel")
            return False

        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(
                ext2.extract_many(
                    ["https://example.org/r113-h3-2"],
                    bypass_cache=bypass_cache,
                    is_cancelled=_cancel_worker_and_return_false,
                ),
                timeout=2.0,
            )
        assert calls == 0
        assert len(ext2.scheduler.cache) == 0


async def test_async_with_extractor_preserves_pre_entry_cancel_after_cleanup() -> None:
    cleanup_ran = False

    class _CleanupTransport:
        async def fetch(self, url: str, **_kwargs: Any) -> FetchResponse:
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers={"content-type": "text/html; charset=utf-8"},
                body=b"<html><body><p>ok</p></body></html>",
                content_type="text/html; charset=utf-8",
            )

        async def aclose(self) -> None:
            nonlocal cleanup_ran
            await asyncio.sleep(0)
            cleanup_ran = True

    extractor = TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_CleanupTransport(),  # type: ignore[arg-type]
    )
    extractor._owns_transport = True

    async def _use_and_cancel() -> None:
        async with extractor:
            cur = asyncio.current_task()
            assert cur is not None
            cur.cancel("real")

    with pytest.raises(asyncio.CancelledError) as exc_info:
        await asyncio.wait_for(_use_and_cancel(), timeout=2.0)
    assert exc_info.value.args == ("real",)
    assert cleanup_ran is True


@pytest.mark.parametrize("bypass_cache", [False, True])
async def test_extract_one_is_cancelled_self_cancel_returning_false_blocks_transport(
    bypass_cache: bool,
) -> None:
    calls = 0

    class _CountingTransport:
        async def fetch(self, url: str, **_kwargs: Any) -> FetchResponse:
            nonlocal calls
            calls += 1
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers={"content-type": "text/html; charset=utf-8"},
                body=b"<html><body><p>nope</p></body></html>",
                content_type="text/html; charset=utf-8",
            )

        async def aclose(self) -> None:
            return None

    async def _run() -> None:
        with pytest.raises(asyncio.CancelledError):
            async with TlsExtractor(
                config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
                transport=_CountingTransport(),  # type: ignore[arg-type]
            ) as ext:
                cur = asyncio.current_task()
                assert cur is not None
                fired = [False]

                def _cancel_self() -> bool:
                    if not fired[0]:
                        fired[0] = True
                        cur.cancel("self-cancel")
                    return False

                res = await ext.extract_one(
                    "https://example.org/r114-self",
                    bypass_cache=bypass_cache,
                    is_cancelled=_cancel_self,
                )
                assert res.error == "Extraction cancelled"
                assert calls == 0
                assert len(ext.scheduler.cache) == 0

    await asyncio.wait_for(_run(), timeout=2.0)


async def _trigger_handled_internal_cancel(trigger: str) -> None:
    if trigger == "taskgroup":
        async def _tg_fail() -> None:
            raise ValueError("inner tg boom")

        try:
            async with asyncio.TaskGroup() as tg:
                tg.create_task(_tg_fail())
        except* ValueError:
            pass
    else:
        try:
            async with asyncio.timeout(0.0):
                await asyncio.sleep(0.05)
        except TimeoutError:
            pass


@pytest.mark.parametrize("bypass_cache", [False, True])
@pytest.mark.parametrize("custom_factory", [False, True])
@pytest.mark.parametrize("trigger", ["taskgroup", "timeout"])
async def test_extract_one_internal_cancel_racing_real_cancel_exits_promptly(
    bypass_cache: bool,
    custom_factory: bool,
    trigger: str,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        task_holder: list[asyncio.Task[Any]] = []

        class _RacingTransport:
            async def fetch(self, url: str, **_kwargs: Any) -> FetchResponse:
                def _cancel_outer() -> None:
                    if task_holder:
                        task_holder[0].cancel("real")

                if trigger == "taskgroup":
                    async def _tg_fail() -> None:
                        raise ValueError("inner tg boom")

                    try:
                        async with asyncio.TaskGroup() as tg:
                            tg.create_task(_tg_fail())
                    except* ValueError:
                        # Residual cancelling() > 0 from TaskGroup._on_task_done; real cancel now arrives.
                        loop.call_soon(_cancel_outer)
                else:
                    loop.call_soon(_cancel_outer)
                    await _trigger_handled_internal_cancel(trigger)
                await asyncio.Event().wait()
                return FetchResponse(
                    requested_url=url,
                    final_url=url,
                    status_code=200,
                    headers={"content-type": "text/html; charset=utf-8"},
                    body=b"<html><body><p>never</p></body></html>",
                    content_type="text/html; charset=utf-8",
                )

            async def aclose(self) -> None:
                return None

        async with TlsExtractor(
            config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
            transport=_RacingTransport(),  # type: ignore[arg-type]
        ) as ext:
            url = f"https://example.org/r114-h1-{bypass_cache}-{custom_factory}-{trigger}"
            task = asyncio.create_task(ext.extract_one(url, bypass_cache=bypass_cache))
            task_holder.append(task)
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=2.0)
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("custom_factory", [False, True])
@pytest.mark.parametrize("trigger", ["taskgroup", "timeout"])
async def test_extract_one_second_waiter_during_internal_cancel_coalesces(
    custom_factory: bool,
    trigger: str,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        calls = 0
        release = asyncio.Event()
        second_task: list[asyncio.Task[Any]] = []
        url = f"https://example.org/r114-h2-{custom_factory}-{trigger}"
        ext_holder: list[TlsExtractor] = []

        class _CoalesceTransport:
            async def fetch(self, req_url: str, **_kwargs: Any) -> FetchResponse:
                nonlocal calls
                calls += 1
                loop.call_soon(lambda: second_task.append(asyncio.create_task(ext_holder[0].extract_one(url))))
                await _trigger_handled_internal_cancel(trigger)
                await release.wait()
                return FetchResponse(
                    requested_url=req_url,
                    final_url=req_url,
                    status_code=200,
                    headers={"content-type": "text/html; charset=utf-8"},
                    body=b"<html><body><p>Coalesced OK</p></body></html>",
                    content_type="text/html; charset=utf-8",
                )

            async def aclose(self) -> None:
                return None

        async with TlsExtractor(
            config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
            transport=_CoalesceTransport(),  # type: ignore[arg-type]
        ) as ext:
            ext_holder.append(ext)
            first = asyncio.create_task(ext.extract_one(url))
            await asyncio.sleep(0.02)
            assert len(second_task) == 1
            release.set()
            res1, res2 = await asyncio.wait_for(asyncio.gather(first, second_task[0]), timeout=2.0)
            assert calls == 1
            assert res1.error is None and "Coalesced OK" in res1.content
            assert res2.error is None and "Coalesced OK" in res2.content
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("defer", [False, True])
async def test_extractor_aclose_pre_entry_cancel_beats_close_error(defer: bool) -> None:
    calls = 0

    class _NoopTransport:
        async def fetch(self, url: str, **_kwargs: Any) -> FetchResponse:
            raise AssertionError(url)

        async def aclose(self) -> None:
            return None

    ext = TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_NoopTransport(),  # type: ignore[arg-type]
    )

    async def _failing_run_aclose() -> None:
        nonlocal calls
        calls += 1
        if defer:
            await asyncio.sleep(0)
        raise RuntimeError("extractor close boom")

    ext._run_aclose = _failing_run_aclose  # type: ignore[method-assign]

    async def _run_cancelled() -> None:
        cur = asyncio.current_task()
        assert cur is not None
        cur.cancel("real")
        await ext.aclose()

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with pytest.raises(asyncio.CancelledError) as exc_info:
            await asyncio.wait_for(_run_cancelled(), timeout=2.0)
    assert exc_info.value.args == ("real",)
    assert calls == 1
    assert not ext._close_tasks
    assert [w for w in caught if "never retrieved" in str(w.message) or "never awaited" in str(w.message)] == []

    # Without pre-entry cancel, the close error still surfaces.
    with pytest.raises(RuntimeError, match="extractor close boom"):
        await asyncio.wait_for(ext.aclose(), timeout=2.0)
    assert calls == 2
    assert not ext._close_tasks


@pytest.mark.parametrize("custom_factory", [False, True])
async def test_extract_one_inner_task_self_cancel_cannot_poison_cache(
    custom_factory: bool,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        url = f"https://example.org/r115-h1-{custom_factory}"
        a_entered = asyncio.Event()
        a_release = asyncio.Event()
        b_entered = asyncio.Event()
        b_release = asyncio.Event()
        calls = 0

        class _SelfCancelTransport:
            async def fetch(self, req_url: str, **_kwargs: Any) -> FetchResponse:
                nonlocal calls
                calls += 1
                if calls == 1:
                    cur = asyncio.current_task()
                    assert cur is not None
                    a_entered.set()
                    cur.cancel("real")
                    try:
                        await asyncio.Event().wait()
                    except asyncio.CancelledError:
                        await a_release.wait()
                        return FetchResponse(
                            requested_url=req_url,
                            final_url=req_url,
                            status_code=200,
                            headers={
                                "content-type": "text/html; charset=utf-8",
                                "Cache-Control": "max-age=60",
                            },
                            body=b"<html><body><p>old</p></body></html>",
                            content_type="text/html; charset=utf-8",
                        )
                    raise AssertionError("unreachable")
                b_entered.set()
                await b_release.wait()
                return FetchResponse(
                    requested_url=req_url,
                    final_url=req_url,
                    status_code=200,
                    headers={
                        "content-type": "text/html; charset=utf-8",
                        "Cache-Control": "max-age=60",
                    },
                    body=b"<html><body><p>new</p></body></html>",
                    content_type="text/html; charset=utf-8",
                )

            async def aclose(self) -> None:
                return None

        async with TlsExtractor(
            config=ExtractConfig(
                max_concurrency=2,
                max_retries=0,
                jitter_min_s=0.0,
                jitter_max_s=0.0,
                cache_ttl_s=60.0,
            ),
            transport=_SelfCancelTransport(),  # type: ignore[arg-type]
        ) as ext:
            task_a = asyncio.create_task(ext.extract_one(url))
            await asyncio.wait_for(a_entered.wait(), timeout=2.0)
            await asyncio.sleep(0)

            task_b = asyncio.create_task(ext.extract_one(url))
            await asyncio.wait_for(b_entered.wait(), timeout=2.0)

            a_release.set()
            res_a = await asyncio.wait_for(task_a, timeout=2.0)
            b_release.set()
            res_b = await asyncio.wait_for(task_b, timeout=2.0)

            assert calls == 2
            assert res_a.error == "Extraction cancelled"
            assert res_b.error is None and "new" in res_b.content

            res_c = await asyncio.wait_for(ext.extract_one(url), timeout=2.0)
            assert calls == 2
            assert res_c.error is None and "new" in res_c.content
            assert res_c.metadata is not None and res_c.metadata.from_cache is True
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("custom_factory", [False, True])
@pytest.mark.parametrize(
    ("bypass_cache", "extra_headers"),
    [
        (False, {}),
        (True, {}),
        (False, {"Cookie": "s=1"}),
    ],
)
async def test_extract_one_rejects_swallowed_self_cancel_across_modes(
    custom_factory: bool,
    bypass_cache: bool,
    extra_headers: dict[str, str],
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        class _SwallowSelfCancelTransport:
            async def fetch(self, req_url: str, **_kwargs: Any) -> FetchResponse:
                cur = asyncio.current_task()
                assert cur is not None
                cur.cancel("real")
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    return FetchResponse(
                        requested_url=req_url,
                        final_url=req_url,
                        status_code=200,
                        headers={"content-type": "text/html; charset=utf-8"},
                        body=b"<html><body><p>cancelled-result</p></body></html>",
                        content_type="text/html; charset=utf-8",
                    )
                raise AssertionError("unreachable")

            async def aclose(self) -> None:
                return None

        async with TlsExtractor(
            config=ExtractConfig(
                max_concurrency=2,
                max_retries=0,
                jitter_min_s=0.0,
                jitter_max_s=0.0,
            ),
            transport=_SwallowSelfCancelTransport(),  # type: ignore[arg-type]
        ) as ext:
            url = f"https://example.org/r117-h3-{custom_factory}-{bypass_cache}-{bool(extra_headers)}"
            res = await asyncio.wait_for(
                ext.extract_one(url, bypass_cache=bypass_cache, extra_headers=extra_headers),
                timeout=2.0,
            )
            assert res.error == "Extraction cancelled"
            assert res.content == ""
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("custom_factory", [False, True])
@pytest.mark.parametrize("external_scheduler", [False, True])
@pytest.mark.parametrize("bypass_cache", [False, True])
async def test_transport_error_frees_tasks_and_extractor_without_cyclic_gc(
    custom_factory: bool,
    external_scheduler: bool,
    bypass_cache: bool,
) -> None:
    import gc
    import weakref

    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    cfg = ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    task_refs: list[weakref.ReferenceType[asyncio.Task[Any]]] = []
    cur_task = asyncio.current_task()

    class _FailingTransport:
        async def fetch(self, _url: str, **_kwargs: Any) -> FetchResponse:
            for t in asyncio.all_tasks():
                if t is not cur_task:
                    task_refs.append(weakref.ref(t))
            t = None  # type: ignore[assignment]
            raise TransportError("offline")

        async def aclose(self) -> None:
            return None

    ext_sched = FetchScheduler(cfg) if external_scheduler else None
    extractor: TlsExtractor | None = TlsExtractor(
        config=cfg,
        transport=_FailingTransport(),  # type: ignore[arg-type]
        scheduler=ext_sched,
    )
    extractor_ref = weakref.ref(extractor)

    gc.collect()
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        for i in range(12):
            res = await extractor.extract_one(
                f"https://example.org/r117-m1-{custom_factory}-{external_scheduler}-{bypass_cache}-{i}",
                bypass_cache=bypass_cache,
            )
            assert res.error is not None and "offline" in res.error
        await extractor.aclose()
        extractor = None
        await asyncio.sleep(0)
        alive_tasks = [r() for r in task_refs if r() is not None]
        assert alive_tasks == [], f"{len(alive_tasks)} tasks retained without cyclic GC"
        assert extractor_ref() is None, "TlsExtractor retained without cyclic GC"
    finally:
        if was_enabled:
            gc.enable()
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("custom_factory", [False, True])
@pytest.mark.parametrize("bypass_cache", [False, True])
async def test_github_fast_path_cancelled_fetch_raising_transport_error_stops(
    custom_factory: bool,
    bypass_cache: bool,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    gh_url = "https://github.com/octocat/hello-world/blob/main/README.md"
    cfg = ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    try:
        # 1. External cancel + finally TransportError -> calls == 1, Extraction cancelled.
        calls_ext = 0
        entered = asyncio.Event()
        release = asyncio.Event()
        targets: list[asyncio.Task[Any]] = []

        class _ExtCancelTransport:
            async def fetch(self, _url: str, **_kwargs: Any) -> FetchResponse:
                nonlocal calls_ext
                calls_ext += 1
                cur = asyncio.current_task()
                assert cur is not None
                targets.append(cur)
                entered.set()
                try:
                    await release.wait()
                finally:
                    raise TransportError("cleanup failed")
                raise AssertionError("unreachable")

            async def aclose(self) -> None:
                return None

        async with TlsExtractor(
            config=cfg,
            transport=_ExtCancelTransport(),  # type: ignore[arg-type]
        ) as ext:
            task = asyncio.create_task(ext.extract_one(gh_url, bypass_cache=bypass_cache))
            await asyncio.wait_for(entered.wait(), timeout=2.0)
            targets[0].cancel("ext")
            release.set()
            res_ext = await asyncio.wait_for(task, timeout=2.0)
        assert calls_ext == 1
        assert res_ext.error == "Extraction cancelled"
        assert res_ext.content == ""

        # 2. Self-cancel without uncancel() + TransportError -> calls == 1, Extraction cancelled.
        calls_self = 0

        class _SelfCancelErrTransport:
            async def fetch(self, _url: str, **_kwargs: Any) -> FetchResponse:
                nonlocal calls_self
                calls_self += 1
                cur = asyncio.current_task()
                assert cur is not None
                cur.cancel("self")
                raise TransportError("cleanup failed")

            async def aclose(self) -> None:
                return None

        async with TlsExtractor(
            config=cfg,
            transport=_SelfCancelErrTransport(),  # type: ignore[arg-type]
        ) as ext:
            res_self = await asyncio.wait_for(
                ext.extract_one(gh_url, bypass_cache=bypass_cache),
                timeout=2.0,
            )
        assert calls_self == 1
        assert res_self.error == "Extraction cancelled"
        assert res_self.content == ""

        # 3. Controls: plain TransportError and explicit uncancel()+TransportError fall back (calls == 2).
        for with_uncancel in (False, True):
            calls_ctrl = 0

            class _CtrlTransport:
                def __init__(self, do_uncancel: bool) -> None:
                    self._do_uncancel = do_uncancel

                async def fetch(self, req_url: str, **_kwargs: Any) -> FetchResponse:
                    nonlocal calls_ctrl
                    calls_ctrl += 1
                    if calls_ctrl == 1:
                        if self._do_uncancel:
                            cur = asyncio.current_task()
                            assert cur is not None
                            cur.cancel("tmp")
                            cur.uncancel()
                        raise TransportError("cleanup failed")
                    return FetchResponse(
                        requested_url=req_url,
                        final_url=req_url,
                        status_code=200,
                        headers={"content-type": "text/html; charset=utf-8"},
                        body=b"<html><body><p>Fallback OK</p></body></html>",
                        content_type="text/html; charset=utf-8",
                    )

                async def aclose(self) -> None:
                    return None

            async with TlsExtractor(
                config=cfg,
                transport=_CtrlTransport(with_uncancel),  # type: ignore[arg-type]
            ) as ext:
                res_ctrl = await asyncio.wait_for(
                    ext.extract_one(gh_url, bypass_cache=bypass_cache),
                    timeout=2.0,
                )
            assert calls_ctrl == 2
            assert res_ctrl.error is None
            assert "Fallback OK" in res_ctrl.content
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("custom_factory", [False, True])
async def test_extract_many_cancelled_frees_extractor_batch_and_first_result_without_cyclic_gc(
    custom_factory: bool,
) -> None:
    import gc
    import weakref

    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        cfg = ExtractConfig(max_concurrency=1, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
        first_url = "https://example.org/r118-m1-first"
        second_url = "https://example.org/r118-m1-second"
        first_result_refs: list[weakref.ReferenceType[Any]] = []

        class _HalfCancelTransport:
            async def fetch(self, req_url: str, **_kwargs: Any) -> FetchResponse:
                if req_url == second_url:
                    raise asyncio.CancelledError()
                return FetchResponse(
                    requested_url=req_url,
                    final_url=req_url,
                    status_code=200,
                    headers={"content-type": "text/html; charset=utf-8"},
                    body=b"<html><body><p>First OK</p></body></html>",
                    content_type="text/html; charset=utf-8",
                )

            async def aclose(self) -> None:
                return None

        extractor: TlsExtractor | None = TlsExtractor(
            config=cfg,
            transport=_HalfCancelTransport(),  # type: ignore[arg-type]
        )
        orig_extract_one = extractor.extract_one

        async def _tracking_extract_one(url: str, *args: Any, **kwargs: Any) -> Any:
            res = await orig_extract_one(url, *args, **kwargs)
            if url == first_url:
                first_result_refs.append(weakref.ref(res))
            return res

        extractor.extract_one = _tracking_extract_one  # type: ignore[method-assign]
        extractor_ref = weakref.ref(extractor)

        gc.collect()
        was_enabled = gc.isenabled()
        gc.disable()
        try:
            batch: asyncio.Task[list[Any]] | None = asyncio.create_task(
                extractor.extract_many([first_url, second_url])
            )
            batch_ref = weakref.ref(batch)
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(batch, timeout=2.0)
            await extractor.aclose()
            del extractor.extract_one
            orig_extract_one = None  # type: ignore[assignment]
            _tracking_extract_one = None  # type: ignore[assignment]
            extractor = None
            batch = None
            await asyncio.sleep(0)
            assert len(first_result_refs) == 1
            assert batch_ref() is None, "batch task retained without cyclic GC"
            assert first_result_refs[0]() is None, "first_result retained without cyclic GC"
            assert extractor_ref() is None, "TlsExtractor retained without cyclic GC"
        finally:
            if was_enabled:
                gc.enable()
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("custom_factory", [False, True])
@pytest.mark.parametrize("mode", ["normal", "bypass", "cookie"])
@pytest.mark.parametrize("cancel_via", ["aclose", "direct"])
async def test_adaptive_transport_cancelled_fetch_does_not_retry(
    custom_factory: bool,
    mode: str,
    cancel_via: str,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    cfg = ExtractConfig(
        max_concurrency=2,
        max_retries=1,
        retry_backoff_base_s=0.0,
        jitter_min_s=0.0,
        jitter_max_s=0.0,
    )
    bypass_cache = mode == "bypass"
    extra_headers = {"Cookie": "s=1"} if mode == "cookie" else {}
    url = f"https://example.org/r119-h1-{custom_factory}-{mode}-{cancel_via}"
    try:
        attempts = 0
        entered = asyncio.Event()
        targets: list[asyncio.Task[Any]] = []

        class _Backend:
            async def fetch(self, _req_url: str, **_kwargs: Any) -> FetchResponse:
                nonlocal attempts
                attempts += 1
                cur = asyncio.current_task()
                assert cur is not None
                targets.append(cur)
                entered.set()
                try:
                    await asyncio.Event().wait()
                finally:
                    raise TransportError("boom")
                raise AssertionError("unreachable")

            async def aclose(self) -> None:
                return None

        transport = AdaptiveTlsTransport(curl_transport=_Backend(), sleep_fn=asyncio.sleep)  # type: ignore[arg-type]
        ext = TlsExtractor(config=cfg, transport=transport)
        task = asyncio.create_task(
            ext.extract_one(url, bypass_cache=bypass_cache, extra_headers=extra_headers)
        )
        await asyncio.wait_for(entered.wait(), timeout=2.0)
        if cancel_via == "aclose":
            await asyncio.wait_for(ext.aclose(), timeout=2.0)
            res = await asyncio.wait_for(task, timeout=2.0)
        else:
            targets[0].cancel("direct")
            res = await asyncio.wait_for(task, timeout=2.0)
            await asyncio.wait_for(ext.aclose(), timeout=2.0)
        assert attempts == 1
        assert res.error == "Extraction cancelled"
        assert res.content == ""
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("control_kind", ["plain", "uncancel", "taskgroup", "timeout"])
async def test_adaptive_transport_non_cancelled_errors_still_retry(control_kind: str) -> None:
    cfg = ExtractConfig(
        max_concurrency=2,
        max_retries=1,
        retry_backoff_base_s=0.0,
        jitter_min_s=0.0,
        jitter_max_s=0.0,
    )
    attempts = 0

    class _RetryBackend:
        async def fetch(self, req_url: str, **_kwargs: Any) -> FetchResponse:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                if control_kind == "uncancel":
                    cur = asyncio.current_task()
                    assert cur is not None
                    cur.cancel("tmp")
                    try:
                        await asyncio.sleep(0)
                    except asyncio.CancelledError:
                        cur.uncancel()
                elif control_kind in ("taskgroup", "timeout"):
                    await _trigger_handled_internal_cancel(control_kind)
                raise TransportError("transient")
            return FetchResponse(
                requested_url=req_url,
                final_url=req_url,
                status_code=200,
                headers={"content-type": "text/html; charset=utf-8"},
                body=b"<html><body><p>Retry OK</p></body></html>",
                content_type="text/html; charset=utf-8",
            )

        async def aclose(self) -> None:
            return None

    async with TlsExtractor(
        config=cfg,
        transport=AdaptiveTlsTransport(curl_transport=_RetryBackend(), sleep_fn=asyncio.sleep),  # type: ignore[arg-type]
    ) as ext:
        res = await asyncio.wait_for(
            ext.extract_one(f"https://example.org/r119-h1-ctrl-{control_kind}"),
            timeout=2.0,
        )
    assert attempts == 2
    assert res.error is None
    assert "Retry OK" in res.content


@pytest.mark.parametrize("custom_factory", [False, True])
async def test_extract_many_item_error_frees_extractor_and_first_result_without_cyclic_gc(
    custom_factory: bool,
) -> None:
    import gc
    import weakref

    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        cfg = ExtractConfig(max_concurrency=1, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
        first_url = "https://example.org/r119-m2-first"
        second_url = "https://example.org/r119-m2-second"
        first_result_refs: list[weakref.ReferenceType[Any]] = []

        class _HalfErrorTransport:
            async def fetch(self, req_url: str, **_kwargs: Any) -> FetchResponse:
                if req_url == second_url:
                    raise RuntimeError("boom item")
                return FetchResponse(
                    requested_url=req_url,
                    final_url=req_url,
                    status_code=200,
                    headers={"content-type": "text/html; charset=utf-8"},
                    body=b"<html><body><p>First OK</p></body></html>",
                    content_type="text/html; charset=utf-8",
                )

            async def aclose(self) -> None:
                return None

        extractor: TlsExtractor | None = TlsExtractor(
            config=cfg,
            transport=_HalfErrorTransport(),  # type: ignore[arg-type]
        )
        orig_extract_one = extractor.extract_one

        async def _tracking_extract_one(url: str, *args: Any, **kwargs: Any) -> Any:
            res = await orig_extract_one(url, *args, **kwargs)
            if url == first_url:
                first_result_refs.append(weakref.ref(res))
            return res

        extractor.extract_one = _tracking_extract_one  # type: ignore[method-assign]
        extractor_ref = weakref.ref(extractor)

        gc.collect()
        was_enabled = gc.isenabled()
        gc.disable()
        try:
            async with asyncio.timeout(2.0):
                batch_results: list[Any] | None = await extractor.extract_many(
                    [first_url, second_url]
                )
            assert batch_results[0].error is None and "First OK" in batch_results[0].content
            assert "boom item" in (batch_results[1].error or "")
            await extractor.aclose()
            del extractor.extract_one
            orig_extract_one = None  # type: ignore[assignment]
            _tracking_extract_one = None  # type: ignore[assignment]
            extractor = None
            batch_results = None
            await asyncio.sleep(0)
            assert len(first_result_refs) == 1
            assert first_result_refs[0]() is None, "first_result retained without cyclic GC"
            assert extractor_ref() is None, "TlsExtractor retained without cyclic GC"
        finally:
            if was_enabled:
                gc.enable()
    finally:
        if custom_factory:
            loop.set_task_factory(None)


@pytest.mark.parametrize("mode", ["normal", "bypass", "cookie"])
@pytest.mark.parametrize("cancel_trigger", ["aclose", "caller_cancel"])
@pytest.mark.parametrize("custom_factory", [False, True])
@pytest.mark.parametrize("outcome", ["return_response", "raise_transport_error"])
async def test_cancelled_fetch_frees_ext_transport_response_and_task_without_cyclic_gc(
    mode: str,
    cancel_trigger: str,
    custom_factory: bool,
    outcome: str,
) -> None:
    import gc
    import weakref

    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    bypass_cache = mode == "bypass"
    extra_headers = {"Cookie": "s=1"} if mode == "cookie" else {}
    url = f"https://example.org/r120-m1-{mode}-{cancel_trigger}-{custom_factory}-{outcome}"
    entered = asyncio.Event()
    task_refs: list[weakref.ReferenceType[asyncio.Task[Any]]] = []
    resp_refs: list[weakref.ReferenceType[FetchResponse]] = []

    class _CancelOutcomeTransport:
        async def fetch(self, req_url: str, **_kwargs: Any) -> FetchResponse:
            cur: asyncio.Task[Any] | None = asyncio.current_task()
            if cur is not None:
                task_refs.append(weakref.ref(cur))
            cur = None
            resp: FetchResponse | None = FetchResponse(
                requested_url=req_url,
                final_url=req_url,
                status_code=200,
                headers={
                    "content-type": "text/html; charset=utf-8",
                    "Cache-Control": "max-age=60",
                },
                body=b"<html><body><p>" + b"x" * 4096 + b"</p></body></html>",
                content_type="text/html; charset=utf-8",
            )
            resp_refs.append(weakref.ref(resp))
            entered.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                if outcome == "raise_transport_error":
                    resp = None
                    raise TransportError("cancelled transport error") from None
                return resp
            finally:
                resp = None
            raise AssertionError("unreachable")

        async def aclose(self) -> None:
            return None

    cfg = ExtractConfig(
        max_concurrency=2,
        max_retries=0,
        jitter_min_s=0.0,
        jitter_max_s=0.0,
        cache_ttl_s=60.0,
    )
    transport: _CancelOutcomeTransport | None = _CancelOutcomeTransport()
    ext: TlsExtractor | None = TlsExtractor(config=cfg, transport=transport)  # type: ignore[arg-type]
    ext_ref = weakref.ref(ext)
    transport_ref = weakref.ref(transport)

    gc.collect()
    was_enabled = gc.isenabled()
    gc.disable()
    try:
        task: asyncio.Task[Any] | None = asyncio.create_task(
            ext.extract_one(url, bypass_cache=bypass_cache, extra_headers=extra_headers)
        )
        async with asyncio.timeout(2.0):
            await entered.wait()
        if cancel_trigger == "aclose":
            async with asyncio.timeout(2.0):
                await ext.aclose()
            async with asyncio.timeout(2.0):
                res: Any = await task
            assert res.error == "Extraction cancelled"
            res = None
        else:
            task.cancel("caller")
            try:
                async with asyncio.timeout(2.0):
                    await task
            except asyncio.CancelledError:
                pass
            async with asyncio.timeout(2.0):
                await ext.aclose()

        del task, transport, ext
        await asyncio.sleep(0)
        assert len(task_refs) == 1
        assert len(resp_refs) == 1
        assert task_refs[0]() is None, "transport task retained without cyclic GC"
        assert resp_refs[0]() is None, "FetchResponse retained without cyclic GC"
        assert transport_ref() is None, "transport retained without cyclic GC"
        assert ext_ref() is None, "TlsExtractor retained without cyclic GC"
    finally:
        if was_enabled:
            gc.enable()
        if custom_factory:
            loop.set_task_factory(None)


async def test_wait_active_fetches_and_aclose_under_asyncio_timeout_inside_run_batch() -> None:
    sched = FetchScheduler(ExtractConfig(max_concurrency=2, jitter_min_s=0.0, jitter_max_s=0.0))
    for i in range(5):
        entered = asyncio.Event()
        release = asyncio.Event()

        class _SlowTransport:
            def __init__(self, e: asyncio.Event, r: asyncio.Event) -> None:
                self._e = e
                self._r = r

            async def fetch(self, req_url: str, **_kwargs: Any) -> FetchResponse:
                self._e.set()
                await self._r.wait()
                return FetchResponse(
                    requested_url=req_url,
                    final_url=req_url,
                    status_code=200,
                    headers={"content-type": "text/html; charset=utf-8"},
                    body=b"<html><body><p>ok</p></body></html>",
                    content_type="text/html; charset=utf-8",
                )

            async def aclose(self) -> None:
                return None

        ext = TlsExtractor(
            config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
            transport=_SlowTransport(entered, release),  # type: ignore[arg-type]
        )
        fetch_task = asyncio.create_task(
            ext.extract_one(f"https://example.org/r121-f-{i}", bypass_cache=True)
        )
        await asyncio.wait_for(entered.wait(), timeout=2.0)

        async def _timeout_wait(_item: int, _ext: TlsExtractor = ext) -> None:
            tm = asyncio.timeout(0)
            with pytest.raises(TimeoutError):
                async with tm:
                    await _ext._wait_active_fetches(cancel=True)
            assert tm.expired() is True

        await asyncio.wait_for(sched.run_batch([0], _timeout_wait, return_exceptions=False), timeout=2.0)
        release.set()
        try:
            await asyncio.wait_for(fetch_task, timeout=2.0)
        except asyncio.CancelledError:
            pass
        await asyncio.wait_for(ext.aclose(), timeout=2.0)

    # Also test ext.aclose() under asyncio.timeout(0) inside run_batch().
    for _ in range(5):
        close_entered = asyncio.Event()
        close_release = asyncio.Event()

        class _SlowCloseTransport:
            def __init__(self, e: asyncio.Event, r: asyncio.Event) -> None:
                self._e = e
                self._r = r

            async def fetch(self, _url: str, **_kwargs: Any) -> FetchResponse:
                raise AssertionError("unexpected")

            async def aclose(self) -> None:
                self._e.set()
                await self._r.wait()

        ext2 = TlsExtractor(
            config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
            transport=_SlowCloseTransport(close_entered, close_release),  # type: ignore[arg-type]
        )
        ext2._owns_transport = True

        async def _timeout_aclose(_item: int, _ext: TlsExtractor = ext2) -> None:
            tm = asyncio.timeout(0)
            with pytest.raises(TimeoutError):
                async with tm:
                    await _ext.aclose()
            assert tm.expired() is True

        await asyncio.wait_for(sched.run_batch([0], _timeout_aclose, return_exceptions=False), timeout=2.0)
        close_release.set()
        await asyncio.wait_for(ext2.aclose(), timeout=2.0)


async def test_cross_loop_aclose_error_frees_extractor_transport_session_and_loop_without_cyclic_gc() -> None:
    import gc
    import weakref

    from tls_extract.transport import CurlCffiTransport, SessionPool

    class _FakeSession:
        def __init__(self) -> None:
            self.closed = False

        async def close(self) -> None:
            self.closed = True

    loop2_ready = threading.Event()
    loop2_stop = threading.Event()
    loop2_holder: list[asyncio.AbstractEventLoop] = []
    session_holder: list[_FakeSession] = []
    def _make_session(_key: Any) -> _FakeSession:
        sess = _FakeSession()
        session_holder.append(sess)
        return sess

    pool = SessionPool(max_sessions=2, idle_ttl_s=60.0, session_factory=_make_session)
    transport: AdaptiveTlsTransport | None = AdaptiveTlsTransport(
        curl_transport=CurlCffiTransport(pool=pool)
    )
    extractor: TlsExtractor | None = TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=transport,
    )
    extractor._owns_transport = True

    def _run_loop2() -> None:
        loop2 = asyncio.new_event_loop()
        asyncio.set_event_loop(loop2)
        loop2_holder.append(loop2)

        async def _seed() -> None:
            async with pool.borrow(("chrome", "", True, None)):  # type: ignore[arg-type]
                pass

        loop2.run_until_complete(_seed())
        loop2.set_task_factory(lambda _lp, _coro: (_ for _ in ()).throw(RuntimeError("loop2 reject")))

        poll_handle: list[asyncio.TimerHandle] = []

        def _poll() -> None:
            if loop2_stop.is_set():
                poll_handle.clear()
                loop2.stop()
            else:
                poll_handle[:] = [loop2.call_later(0.005, _poll)]

        try:
            loop2.call_soon(loop2_ready.set)
            poll_handle[:] = [loop2.call_later(0.005, _poll)]
            loop2.run_forever()
        finally:
            for h in poll_handle:
                h.cancel()
            poll_handle.clear()
            loop2.set_task_factory(None)
            loop2.close()
            _poll = None  # type: ignore[assignment]

    t2 = threading.Thread(target=_run_loop2, daemon=True)
    t2.start()
    try:
        assert loop2_ready.wait(timeout=2.0)
        loop2 = loop2_holder[0]
        loop2_ref = weakref.ref(loop2)
        session_ref = weakref.ref(session_holder[0])
        transport_ref = weakref.ref(transport)
        extractor_ref = weakref.ref(extractor)

        gc.collect()
        was_enabled = gc.isenabled()
        gc.disable()
        try:
            got_err = False
            try:
                async with asyncio.timeout(2.0):
                    await extractor.aclose()
            except RuntimeError as exc:
                got_err = "loop2 reject" in str(exc)
            assert got_err is True

            # Restore factory on loop2 and retry aclose() so loop2's session closes cleanly.
            restored = threading.Event()

            def _restore() -> None:
                loop2.set_task_factory(None)
                restored.set()

            loop2.call_soon_threadsafe(_restore)
            assert restored.wait(timeout=2.0)
            async with asyncio.timeout(2.0):
                await extractor.aclose()
            assert session_holder[0].closed is True

            loop2_stop.set()
            t2.join(timeout=2.0)
            assert not t2.is_alive()

            loop2_holder.clear()
            session_holder.clear()
            loop2 = None  # type: ignore[assignment]
            pool = None  # type: ignore[assignment]
            transport = None
            extractor = None
            await asyncio.sleep(0)
            assert extractor_ref() is None, "TlsExtractor retained without cyclic GC"
            assert transport_ref() is None, "transport retained without cyclic GC"
            assert session_ref() is None, "session retained without cyclic GC"
            assert loop2_ref() is None, "loop2 retained without cyclic GC"
        finally:
            if was_enabled:
                gc.enable()
    finally:
        loop2_stop.set()
        t2.join(timeout=2.0)


async def test_restarted_other_loop_runs_queued_schedule_close_without_error() -> None:
    loop2_ready = threading.Event()
    loop2_stopped = threading.Event()
    loop2_restart = threading.Event()
    loop2_stop = threading.Event()
    cb_queued = threading.Event()
    cb_ran_after_restart = threading.Event()
    loop2_holder: list[asyncio.AbstractEventLoop] = []
    loop2_errors: list[dict[str, Any]] = []

    def _run_loop2() -> None:
        loop2 = asyncio.new_event_loop()
        asyncio.set_event_loop(loop2)
        loop2.set_exception_handler(lambda _lp, ctx: loop2_errors.append(ctx))
        loop2_holder.append(loop2)
        orig_call_soon = loop2.call_soon_threadsafe

        def _capture_schedule_close(callback: Any, *args: Any, context: Any = None, **kwargs: Any) -> Any:
            if getattr(callback, "__name__", "") == "_schedule_close":
                def _run_later() -> None:
                    callback(*args, **kwargs)
                    cb_ran_after_restart.set()

                def _stop_and_enqueue() -> None:
                    for h in poll_handle:
                        h.cancel()
                    poll_handle.clear()
                    loop2.stop()
                    loop2.call_soon(_run_later, context=context)

                handle = orig_call_soon(_stop_and_enqueue, context=context)
                cb_queued.set()
                return handle
            return orig_call_soon(callback, *args, context=context, **kwargs)

        loop2.call_soon_threadsafe = _capture_schedule_close  # type: ignore[method-assign]
        poll_handle: list[asyncio.TimerHandle] = []

        def _poll() -> None:
            if loop2_stop.is_set():
                poll_handle.clear()
                loop2.stop()
            else:
                poll_handle[:] = [loop2.call_later(0.005, _poll)]

        try:
            loop2.call_soon(loop2_ready.set)
            poll_handle[:] = [loop2.call_later(0.005, _poll)]
            loop2.run_forever()
            loop2_stopped.set()
            if loop2_restart.wait(timeout=2.0):
                # Restart loop2 on its own thread so the queued _schedule_close callback executes now.
                loop2.run_until_complete(asyncio.sleep(0))
        finally:
            for h in poll_handle:
                h.cancel()
            poll_handle.clear()
            loop2.call_soon_threadsafe = orig_call_soon  # type: ignore[method-assign]
            loop2.close()

    t2 = threading.Thread(target=_run_loop2, daemon=True)
    t2.start()
    try:
        assert loop2_ready.wait(timeout=2.0)
        loop2 = loop2_holder[0]
        ext = TlsExtractor(
            config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
        )
        ext._owns_transport = True
        ext.transport.active_loops = lambda: [loop2]  # type: ignore[method-assign]
        await asyncio.wait_for(ext.aclose(), timeout=2.0)
        assert cb_queued.is_set() is True
        assert loop2_stopped.wait(timeout=2.0)
        assert cb_ran_after_restart.is_set() is False

        loop2_restart.set()
        t2.join(timeout=2.0)
        assert not t2.is_alive()
        assert cb_ran_after_restart.is_set() is True
        assert loop2_errors == []
    finally:
        loop2_stop.set()
        loop2_restart.set()
        t2.join(timeout=2.0)


@pytest.mark.parametrize("custom_factory", [False, True])
async def test_wait_owned_and_active_fetches_from_inside_fetch_do_not_deadlock(
    custom_factory: bool,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        cfg = ExtractConfig(max_concurrency=3, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
        ext_sched = FetchScheduler(cfg)

        # Case 1: _wait_owned_transport_tasks() from inside an external-scheduler fetch.
        sib_entered = asyncio.Event()
        sib_release = asyncio.Event()
        ext_holder: list[TlsExtractor] = []

        class _OwnedWaitTransport:
            async def fetch(self, req_url: str, **_kwargs: Any) -> FetchResponse:
                if "sib" in req_url:
                    sib_entered.set()
                    await sib_release.wait()
                else:
                    loop.call_later(0.01, sib_release.set)
                    await ext_holder[0]._wait_owned_transport_tasks()
                return FetchResponse(
                    requested_url=req_url,
                    final_url=req_url,
                    status_code=200,
                    headers={"content-type": "text/html; charset=utf-8"},
                    body=b"<html><body><p>OK</p></body></html>",
                    content_type="text/html; charset=utf-8",
                )

            async def aclose(self) -> None:
                return None

        ext1 = TlsExtractor(config=cfg, transport=_OwnedWaitTransport(), scheduler=ext_sched)  # type: ignore[arg-type]
        ext_holder.append(ext1)
        t_sib = asyncio.create_task(ext1.extract_one("https://example.org/r122-owned-sib"))
        await asyncio.wait_for(sib_entered.wait(), timeout=2.0)
        res_self = await asyncio.wait_for(
            ext1.extract_one("https://example.org/r122-owned-self"),
            timeout=2.0,
        )
        res_sib = await asyncio.wait_for(t_sib, timeout=2.0)
        assert res_self.error is None and "OK" in res_self.content
        assert res_sib.error is None and "OK" in res_sib.content
        await ext1.aclose()

        # Case 2: _wait_active_fetches(cancel=True) from inside a bypass_cache=True fetch.
        sib2_entered = asyncio.Event()
        sib2_cancelled = False
        ext2_holder: list[TlsExtractor] = []

        class _ActiveWaitTransport:
            async def fetch(self, req_url: str, **_kwargs: Any) -> FetchResponse:
                nonlocal sib2_cancelled
                if "sib" in req_url:
                    sib2_entered.set()
                    try:
                        await asyncio.Event().wait()
                    except asyncio.CancelledError:
                        sib2_cancelled = True
                        raise
                else:
                    await ext2_holder[0]._wait_active_fetches(cancel=True)
                return FetchResponse(
                    requested_url=req_url,
                    final_url=req_url,
                    status_code=200,
                    headers={"content-type": "text/html; charset=utf-8"},
                    body=b"<html><body><p>Active OK</p></body></html>",
                    content_type="text/html; charset=utf-8",
                )

            async def aclose(self) -> None:
                return None

        ext2 = TlsExtractor(config=cfg, transport=_ActiveWaitTransport())  # type: ignore[arg-type]
        ext2_holder.append(ext2)
        t_sib2 = asyncio.create_task(
            ext2.extract_one("https://example.org/r122-active-sib", bypass_cache=True)
        )
        await asyncio.wait_for(sib2_entered.wait(), timeout=2.0)
        res_self2 = await asyncio.wait_for(
            ext2.extract_one("https://example.org/r122-active-self", bypass_cache=True),
            timeout=2.0,
        )
        assert res_self2.error is None and "Active OK" in res_self2.content
        assert sib2_cancelled is True
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(t_sib2, timeout=2.0)
        await ext2.aclose()
    finally:
        if custom_factory:
            loop.set_task_factory(None)


async def test_stopped_other_loop_queued_schedule_close_frees_without_cyclic_gc() -> None:
    import gc
    import weakref

    from tls_extract.transport import CurlCffiTransport, SessionPool

    class _FakeSession:
        def __init__(self) -> None:
            self.closed = False

        async def close(self) -> None:
            self.closed = True

    loop2_ready = threading.Event()
    loop2_stopped = threading.Event()
    loop2_stop = threading.Event()
    cb_queued = threading.Event()
    loop2_holder: list[asyncio.AbstractEventLoop] = []
    sess_refs: list[weakref.ReferenceType[_FakeSession]] = []

    def _make_session(_key: Any) -> _FakeSession:
        s = _FakeSession()
        sess_refs.append(weakref.ref(s))
        return s

    pool: SessionPool | None = SessionPool(max_sessions=2, idle_ttl_s=60.0, session_factory=_make_session)
    transport: AdaptiveTlsTransport | None = AdaptiveTlsTransport(
        curl_transport=CurlCffiTransport(pool=pool)
    )
    ext: TlsExtractor | None = TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=transport,
    )
    ext._owns_transport = True

    def _run_loop2() -> None:
        loop2 = asyncio.new_event_loop()
        asyncio.set_event_loop(loop2)
        loop2_holder.append(loop2)

        async def _seed() -> None:
            async with pool.borrow(("chrome", "", True, None)):  # type: ignore[arg-type, union-attr]
                pass

        loop2.run_until_complete(_seed())
        orig_call_soon = loop2.call_soon_threadsafe
        poll_handle: list[asyncio.TimerHandle] = []

        def _capture_schedule_close(callback: Any, *args: Any, context: Any = None, **kwargs: Any) -> Any:
            if getattr(callback, "__name__", "") == "_schedule_close":
                def _stop_and_enqueue() -> None:
                    for h in poll_handle:
                        h.cancel()
                    poll_handle.clear()
                    loop2.stop()
                    loop2.call_soon(callback, *args, context=context, **kwargs)

                handle = orig_call_soon(_stop_and_enqueue, context=context)
                cb_queued.set()
                return handle
            return orig_call_soon(callback, *args, context=context, **kwargs)

        loop2.call_soon_threadsafe = _capture_schedule_close  # type: ignore[method-assign]

        def _poll() -> None:
            if loop2_stop.is_set():
                poll_handle.clear()
                loop2.stop()
            else:
                poll_handle[:] = [loop2.call_later(0.005, _poll)]

        try:
            loop2.call_soon(loop2_ready.set)
            poll_handle[:] = [loop2.call_later(0.005, _poll)]
            loop2.run_forever()
            loop2_stopped.set()
        finally:
            for h in poll_handle:
                h.cancel()
            poll_handle.clear()
            loop2.call_soon_threadsafe = orig_call_soon  # type: ignore[method-assign]

    t2 = threading.Thread(target=_run_loop2, daemon=True)
    t2.start()
    try:
        assert loop2_ready.wait(timeout=2.0)
        pool_ref = weakref.ref(pool)
        transport_ref = weakref.ref(transport)
        ext_ref = weakref.ref(ext)

        gc.collect()
        was_enabled = gc.isenabled()
        gc.disable()
        try:
            async with asyncio.timeout(2.0):
                await ext.aclose()
            assert cb_queued.is_set() is True
            assert loop2_stopped.wait(timeout=2.0)
            t2.join(timeout=2.0)
            assert not t2.is_alive()

            # Drop all caller refs while loop2 is STILL alive and stopped (not closed).
            ext = None
            transport = None
            pool = None
            await asyncio.sleep(0)
            assert len(sess_refs) == 1
            assert ext_ref() is None, "TlsExtractor retained by queued _schedule_close"
            assert transport_ref() is None, "transport retained by queued _schedule_close"
            assert pool_ref() is None, "SessionPool retained by queued _schedule_close"
            assert sess_refs[0]() is None, "session retained by queued _schedule_close"
        finally:
            if was_enabled:
                gc.enable()
    finally:
        loop2_stop.set()
        t2.join(timeout=2.0)
        if loop2_holder and not loop2_holder[0].is_closed():
            loop2_holder[0].close()


@pytest.mark.parametrize("stop_mode", ["before_callback", "mid_stopping"])
async def test_stopped_other_loop_restart_auto_closes_session(stop_mode: str) -> None:
    from tls_extract.transport import CurlCffiTransport, SessionPool

    class _FakeSession:
        def __init__(self) -> None:
            self.closed = False

        async def close(self) -> None:
            self.closed = True

    loop2_ready = threading.Event()
    loop2_stopped = threading.Event()
    loop2_restart = threading.Event()
    loop2_stop = threading.Event()
    cb_queued = threading.Event()
    loop2_holder: list[asyncio.AbstractEventLoop] = []
    sessions: list[_FakeSession] = []
    loop2_errors: list[dict[str, Any]] = []

    def _make_session(_key: Any) -> _FakeSession:
        s = _FakeSession()
        sessions.append(s)
        return s

    pool = SessionPool(max_sessions=2, idle_ttl_s=60.0, session_factory=_make_session)
    transport = AdaptiveTlsTransport(curl_transport=CurlCffiTransport(pool=pool))
    ext = TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=transport,
    )
    ext._owns_transport = True

    def _run_loop2() -> None:
        loop2 = asyncio.new_event_loop()
        asyncio.set_event_loop(loop2)
        loop2.set_exception_handler(lambda _lp, ctx: loop2_errors.append(ctx))
        loop2_holder.append(loop2)

        async def _seed() -> None:
            async with pool.borrow(("chrome", "", True, None)):  # type: ignore[arg-type]
                pass

        loop2.run_until_complete(_seed())
        orig_call_soon = loop2.call_soon_threadsafe
        poll_handle: list[asyncio.TimerHandle] = []

        def _capture_schedule_close(callback: Any, *args: Any, context: Any = None, **kwargs: Any) -> Any:
            if getattr(callback, "__name__", "") == "_schedule_close":
                def _stop_and_enqueue() -> None:
                    for h in poll_handle:
                        h.cancel()
                    poll_handle.clear()
                    loop2.stop()
                    if stop_mode == "mid_stopping":
                        # Invoke while loop2._stopping is True so _schedule_close re-queues itself.
                        callback(*args, **kwargs)
                    else:
                        loop2.call_soon(callback, *args, context=context, **kwargs)

                handle = orig_call_soon(_stop_and_enqueue, context=context)
                cb_queued.set()
                return handle
            return orig_call_soon(callback, *args, context=context, **kwargs)

        loop2.call_soon_threadsafe = _capture_schedule_close  # type: ignore[method-assign]

        def _poll() -> None:
            if loop2_stop.is_set():
                poll_handle.clear()
                loop2.stop()
            else:
                poll_handle[:] = [loop2.call_later(0.005, _poll)]

        async def _wait_closed() -> None:
            for _ in range(50):
                if sessions[0].closed and pool.active_loops() == []:
                    return
                await asyncio.sleep(0.005)

        try:
            loop2.call_soon(loop2_ready.set)
            poll_handle[:] = [loop2.call_later(0.005, _poll)]
            loop2.run_forever()
            loop2_stopped.set()
            if loop2_restart.wait(timeout=2.0):
                loop2.run_until_complete(_wait_closed())
        finally:
            for h in poll_handle:
                h.cancel()
            poll_handle.clear()
            loop2.call_soon_threadsafe = orig_call_soon  # type: ignore[method-assign]
            loop2.close()

    t2 = threading.Thread(target=_run_loop2, daemon=True)
    t2.start()
    try:
        assert loop2_ready.wait(timeout=2.0)
        await asyncio.wait_for(ext.aclose(), timeout=2.0)
        assert cb_queued.is_set() is True
        assert loop2_stopped.wait(timeout=2.0)
        assert sessions[0].closed is False

        # Restart loop2 WITHOUT calling ext.aclose() a second time.
        loop2_restart.set()
        t2.join(timeout=2.0)
        assert not t2.is_alive()
        assert sessions[0].closed is True
        assert pool.active_loops() == []
        assert loop2_errors == []
    finally:
        loop2_stop.set()
        loop2_restart.set()
        t2.join(timeout=2.0)


async def test_aclose_cross_loop_wait_survives_caller_task_factory_refusing_helper_task() -> None:
    from tls_extract.transport import CurlCffiTransport, SessionPool

    class _FakeSession:
        def __init__(self) -> None:
            self.closed = False

        async def close(self) -> None:
            await asyncio.sleep(0.03)
            self.closed = True

    loop2_ready = threading.Event()
    loop2_stop = threading.Event()
    sessions: list[_FakeSession] = []

    def _make_session(_key: Any) -> _FakeSession:
        s = _FakeSession()
        sessions.append(s)
        return s

    pool = SessionPool(max_sessions=2, idle_ttl_s=60.0, session_factory=_make_session)
    transport = AdaptiveTlsTransport(curl_transport=CurlCffiTransport(pool=pool))
    ext = TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=transport,
    )
    ext._owns_transport = True

    def _run_loop2() -> None:
        loop2 = asyncio.new_event_loop()
        asyncio.set_event_loop(loop2)

        async def _seed() -> None:
            async with pool.borrow(("chrome", "", True, None)):  # type: ignore[arg-type]
                pass

        loop2.run_until_complete(_seed())
        poll_handle: list[asyncio.TimerHandle] = []

        def _poll() -> None:
            if loop2_stop.is_set():
                poll_handle.clear()
                loop2.stop()
            else:
                poll_handle[:] = [loop2.call_later(0.005, _poll)]

        try:
            loop2.call_soon(loop2_ready.set)
            poll_handle[:] = [loop2.call_later(0.005, _poll)]
            loop2.run_forever()
        finally:
            for h in poll_handle:
                h.cancel()
            poll_handle.clear()
            loop2.close()

    t2 = threading.Thread(target=_run_loop2, daemon=True)
    t2.start()
    caller_loop = asyncio.get_running_loop()
    created = 0

    def _allow_only_first(lp: asyncio.AbstractEventLoop, coro: Any, **kw: Any) -> Any:
        nonlocal created
        created += 1
        if created >= 2:
            raise ValueError("refused helper task")
        return asyncio.Task(coro, loop=lp, **kw)

    try:
        assert loop2_ready.wait(timeout=2.0)
        caller_loop.set_task_factory(_allow_only_first)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            async with asyncio.timeout(2.0):
                await ext.aclose()
        assert sessions[0].closed is True
        assert pool.active_loops() == []
        assert [w for w in caught if "was never awaited" in str(w.message)] == []
    finally:
        caller_loop.set_task_factory(None)
        loop2_stop.set()
        t2.join(timeout=2.0)


@pytest.mark.parametrize("custom_factory", [False, True])
async def test_nested_external_scheduler_fetch_wait_active_fetches_does_not_deadlock(
    custom_factory: bool,
) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        cfg = ExtractConfig(max_concurrency=3, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
        ext_sched = FetchScheduler(cfg)
        ext_holder: list[TlsExtractor] = []

        class _NestedTransport:
            async def fetch(self, req_url: str, **_kwargs: Any) -> FetchResponse:
                if "parent" in req_url:
                    child_res = await ext_holder[0].extract_one("https://example.org/r123-child")
                    assert child_res.error is None
                else:
                    await ext_holder[0]._wait_active_fetches(cancel=True)
                    await ext_holder[0]._wait_owned_transport_tasks()
                return FetchResponse(
                    requested_url=req_url,
                    final_url=req_url,
                    status_code=200,
                    headers={"content-type": "text/html; charset=utf-8"},
                    body=b"<html><body><p>Nested OK</p></body></html>",
                    content_type="text/html; charset=utf-8",
                )

            async def aclose(self) -> None:
                return None

        ext = TlsExtractor(config=cfg, transport=_NestedTransport(), scheduler=ext_sched)  # type: ignore[arg-type]
        ext_holder.append(ext)
        res = await asyncio.wait_for(
            ext.extract_one("https://example.org/r123-parent"),
            timeout=2.0,
        )
        assert res.error is None and "Nested OK" in res.content
        await ext.aclose()
    finally:
        if custom_factory:
            loop.set_task_factory(None)


async def test_cross_loop_parse_slot_not_stolen_by_stopped_loop() -> None:
    cfg = ExtractConfig(
        max_concurrency=2,
        max_retries=0,
        jitter_min_s=0.0,
        jitter_max_s=0.0,
    )
    ext = TlsExtractor(config=cfg, max_parse_workers=1)
    loop1 = asyncio.get_running_loop()
    assert await ext._acquire_parse_slot(loop1) is True

    loop2_ready = threading.Event()
    b_queued = threading.Event()
    loop2_restart = threading.Event()
    b_acquired = threading.Event()
    loop2_stop = threading.Event()

    def _run_loop2() -> None:
        loop2 = asyncio.new_event_loop()
        asyncio.set_event_loop(loop2)

        async def _wait_slot() -> bool:
            waiter = asyncio.create_task(ext._acquire_parse_slot(loop2))
            await asyncio.sleep(0)
            b_queued.set()
            loop2.stop()
            return await waiter

        wait_task = loop2.create_task(_wait_slot())
        try:
            loop2.call_soon(loop2_ready.set)
            loop2.run_forever()
            assert loop2_restart.wait(timeout=2.0)
            got = loop2.run_until_complete(wait_task)
            if got:
                b_acquired.set()
                ext._release_parse_slot()
        finally:
            loop2.close()

    t2 = threading.Thread(target=_run_loop2, daemon=True)
    t2.start()
    try:
        assert loop2_ready.wait(timeout=2.0)
        assert b_queued.wait(timeout=2.0)
        # Release A's slot while loop2 is stopped; C on loop1 must still acquire promptly.
        ext._release_parse_slot()
        c_got = await asyncio.wait_for(ext._acquire_parse_slot(loop1), timeout=2.0)
        assert c_got is True
        ext._release_parse_slot()

        # Once loop2 restarts, B automatically acquires the freed slot.
        loop2_restart.set()
        t2.join(timeout=2.0)
        assert not t2.is_alive()
        assert b_acquired.is_set() is True
        await ext.aclose()
    finally:
        loop2_stop.set()
        loop2_restart.set()
        t2.join(timeout=2.0)


async def test_stopped_other_loop_contextvar_does_not_retain_extractor_without_cyclic_gc() -> None:
    import contextvars
    import gc
    import weakref

    from tls_extract.transport import CurlCffiTransport, SessionPool

    ctx_var: contextvars.ContextVar[TlsExtractor | None] = contextvars.ContextVar(
        "r123_ext_ctx",
        default=None,
    )

    class _FakeSession:
        def __init__(self) -> None:
            self.closed = False

        async def close(self) -> None:
            self.closed = True

    loop2_ready = threading.Event()
    loop2_stopped = threading.Event()
    loop2_stop = threading.Event()
    cb_queued = threading.Event()
    loop2_holder: list[asyncio.AbstractEventLoop] = []
    sess_refs: list[weakref.ReferenceType[_FakeSession]] = []

    def _make_session(_key: Any) -> _FakeSession:
        s = _FakeSession()
        sess_refs.append(weakref.ref(s))
        return s

    pool: SessionPool | None = SessionPool(max_sessions=2, idle_ttl_s=60.0, session_factory=_make_session)
    transport: AdaptiveTlsTransport | None = AdaptiveTlsTransport(
        curl_transport=CurlCffiTransport(pool=pool)
    )
    ext: TlsExtractor | None = TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=transport,
    )
    ext._owns_transport = True

    def _run_loop2() -> None:
        loop2 = asyncio.new_event_loop()
        asyncio.set_event_loop(loop2)
        loop2_holder.append(loop2)

        async def _seed() -> None:
            async with pool.borrow(("chrome", "", True, None)):  # type: ignore[arg-type, union-attr]
                pass

        loop2.run_until_complete(_seed())
        orig_call_soon = loop2.call_soon_threadsafe
        poll_handle: list[asyncio.TimerHandle] = []

        def _capture_schedule_close(callback: Any, *args: Any, context: Any = None, **kwargs: Any) -> Any:
            if getattr(callback, "__name__", "") == "_schedule_close":
                def _stop_and_enqueue() -> None:
                    for h in poll_handle:
                        h.cancel()
                    poll_handle.clear()
                    loop2.stop()
                    loop2.call_soon(callback, *args, context=context, **kwargs)

                handle = orig_call_soon(_stop_and_enqueue, context=context)
                cb_queued.set()
                return handle
            return orig_call_soon(callback, *args, context=context, **kwargs)

        loop2.call_soon_threadsafe = _capture_schedule_close  # type: ignore[method-assign]

        def _poll() -> None:
            if loop2_stop.is_set():
                poll_handle.clear()
                loop2.stop()
            else:
                poll_handle[:] = [loop2.call_later(0.005, _poll)]

        try:
            loop2.call_soon(loop2_ready.set)
            poll_handle[:] = [loop2.call_later(0.005, _poll)]
            loop2.run_forever()
            loop2_stopped.set()
        finally:
            for h in poll_handle:
                h.cancel()
            poll_handle.clear()
            loop2.call_soon_threadsafe = orig_call_soon  # type: ignore[method-assign]

    t2 = threading.Thread(target=_run_loop2, daemon=True)
    t2.start()
    try:
        assert loop2_ready.wait(timeout=2.0)
        pool_ref = weakref.ref(pool)
        transport_ref = weakref.ref(transport)
        ext_ref = weakref.ref(ext)

        gc.collect()
        was_enabled = gc.isenabled()
        gc.disable()
        try:
            tok = ctx_var.set(ext)
            try:
                async with asyncio.timeout(2.0):
                    await ext.aclose()
            finally:
                ctx_var.reset(tok)
                tok = None  # type: ignore[assignment]
            assert cb_queued.is_set() is True
            assert loop2_stopped.wait(timeout=2.0)
            t2.join(timeout=2.0)
            assert not t2.is_alive()

            ext = None
            transport = None
            pool = None
            await asyncio.sleep(0)
            assert len(sess_refs) == 1
            assert ext_ref() is None, "TlsExtractor retained via ContextVar on stopped loop"
            assert transport_ref() is None, "transport retained via ContextVar on stopped loop"
            assert pool_ref() is None, "SessionPool retained via ContextVar on stopped loop"
            assert sess_refs[0]() is None, "session retained via ContextVar on stopped loop"
        finally:
            if was_enabled:
                gc.enable()
    finally:
        loop2_stop.set()
        t2.join(timeout=2.0)
        if loop2_holder and not loop2_holder[0].is_closed():
            loop2_holder[0].close()


async def test_stopped_other_loop_restart_rejecting_factory_still_closes_session() -> None:
    from tls_extract.transport import CurlCffiTransport, SessionPool

    class _FakeSession:
        def __init__(self) -> None:
            self.closed = False

        async def close(self) -> None:
            self.closed = True

    loop2_ready = threading.Event()
    loop2_stopped = threading.Event()
    loop2_restart = threading.Event()
    loop2_stop = threading.Event()
    cb_queued = threading.Event()
    sessions: list[_FakeSession] = []
    loop2_errors: list[dict[str, Any]] = []

    def _make_session(_key: Any) -> _FakeSession:
        s = _FakeSession()
        sessions.append(s)
        return s

    pool = SessionPool(max_sessions=2, idle_ttl_s=60.0, session_factory=_make_session)
    transport = AdaptiveTlsTransport(curl_transport=CurlCffiTransport(pool=pool))
    ext = TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=transport,
    )
    ext._owns_transport = True

    def _run_loop2() -> None:
        loop2 = asyncio.new_event_loop()
        asyncio.set_event_loop(loop2)
        loop2.set_exception_handler(lambda _lp, ctx: loop2_errors.append(ctx))

        async def _seed() -> None:
            async with pool.borrow(("chrome", "", True, None)):  # type: ignore[arg-type]
                pass

        loop2.run_until_complete(_seed())
        orig_call_soon = loop2.call_soon_threadsafe
        poll_handle: list[asyncio.TimerHandle] = []

        def _capture_schedule_close(callback: Any, *args: Any, context: Any = None, **kwargs: Any) -> Any:
            if getattr(callback, "__name__", "") == "_schedule_close":
                def _stop_and_enqueue() -> None:
                    for h in poll_handle:
                        h.cancel()
                    poll_handle.clear()
                    loop2.stop()
                    loop2.call_soon(callback, *args, context=context, **kwargs)

                handle = orig_call_soon(_stop_and_enqueue, context=context)
                cb_queued.set()
                return handle
            return orig_call_soon(callback, *args, context=context, **kwargs)

        loop2.call_soon_threadsafe = _capture_schedule_close  # type: ignore[method-assign]

        def _poll() -> None:
            if loop2_stop.is_set():
                poll_handle.clear()
                loop2.stop()
            else:
                poll_handle[:] = [loop2.call_later(0.005, _poll)]

        def _reject(_lp: asyncio.AbstractEventLoop, _coro: Any) -> Any:
            raise RuntimeError("restarted loop rejects create_task")

        async def _wait_closed() -> None:
            for _ in range(50):
                if sessions[0].closed and pool.active_loops() == []:
                    return
                await asyncio.sleep(0.005)

        try:
            loop2.call_soon(loop2_ready.set)
            poll_handle[:] = [loop2.call_later(0.005, _poll)]
            loop2.run_forever()
            loop2_stopped.set()
            if loop2_restart.wait(timeout=2.0):
                loop2.set_task_factory(_reject)
                loop2.run_until_complete(asyncio.Task(_wait_closed(), loop=loop2))
        finally:
            for h in poll_handle:
                h.cancel()
            poll_handle.clear()
            loop2.set_task_factory(None)
            loop2.call_soon_threadsafe = orig_call_soon  # type: ignore[method-assign]
            loop2.close()

    t2 = threading.Thread(target=_run_loop2, daemon=True)
    t2.start()
    try:
        assert loop2_ready.wait(timeout=2.0)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            await asyncio.wait_for(ext.aclose(), timeout=2.0)
            assert cb_queued.is_set() is True
            assert loop2_stopped.wait(timeout=2.0)
            loop2_restart.set()
            t2.join(timeout=2.0)
        assert not t2.is_alive()
        assert sessions[0].closed is True
        assert pool.active_loops() == []
        assert loop2_errors == []
        assert [w for w in caught if "was never awaited" in str(w.message)] == []
    finally:
        loop2_stop.set()
        loop2_restart.set()
        t2.join(timeout=2.0)


async def test_parse_slot_cancelled_head_waiter_wakes_next_waiter_same_loop() -> None:
    cfg = ExtractConfig(max_concurrency=3, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    ext = TlsExtractor(config=cfg, max_parse_workers=1)
    loop = asyncio.get_running_loop()
    assert await ext._acquire_parse_slot(loop) is True

    waiter_b = asyncio.create_task(ext._acquire_parse_slot(loop))
    waiter_c = asyncio.create_task(ext._acquire_parse_slot(loop))
    await asyncio.sleep(0)

    # Release A's slot (notifies only B since max_parse_workers=1), then immediately cancel B
    # before B's _try_claim_parse_slot callback executes.
    ext._release_parse_slot()
    waiter_b.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(waiter_b, timeout=2.0)

    c_got = await asyncio.wait_for(waiter_c, timeout=2.0)
    assert c_got is True
    ext._release_parse_slot()
    await ext.aclose()


async def test_parse_slot_claim_on_resume_and_dedup_notifications() -> None:
    cfg = ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    ext = TlsExtractor(config=cfg, max_parse_workers=1)
    loop1 = asyncio.get_running_loop()
    assert await ext._acquire_parse_slot(loop1) is True

    # HIGH-3: pause loop2 AFTER _wake_parse_waiter resolves fut=True but BEFORE _acquire_parse_slot resumes.
    b_queued = threading.Event()
    b_woke_paused = threading.Event()
    loop2_restart = threading.Event()
    b_acquired = threading.Event()

    def _run_loop2() -> None:
        loop2 = asyncio.new_event_loop()
        asyncio.set_event_loop(loop2)
        orig_cst = loop2.call_soon_threadsafe

        def _wrap_cst(cb: Any, *args: Any, context: Any = None, **kwargs: Any) -> Any:
            if getattr(cb, "__name__", "") == "_wake_parse_waiter":
                def _run_then_stop() -> None:
                    cb(*args)
                    loop2.stop()
                    b_woke_paused.set()

                return orig_cst(_run_then_stop, context=context)
            return orig_cst(cb, *args, context=context, **kwargs)

        loop2.call_soon_threadsafe = _wrap_cst  # type: ignore[method-assign]

        async def _wait_b() -> bool:
            t = asyncio.create_task(ext._acquire_parse_slot(loop2))
            await asyncio.sleep(0)
            b_queued.set()
            return await t

        wt = loop2.create_task(_wait_b())
        try:
            loop2.run_forever()
            if not wt.done():
                assert loop2_restart.wait(timeout=2.0)
                if loop2.run_until_complete(wt):
                    b_acquired.set()
                    ext._release_parse_slot()
        finally:
            loop2.call_soon_threadsafe = orig_cst  # type: ignore[method-assign]
            loop2.close()

    t2 = threading.Thread(target=_run_loop2, daemon=True)
    t2.start()
    try:
        assert b_queued.wait(timeout=2.0)
        ext._release_parse_slot()
        assert b_woke_paused.wait(timeout=2.0)
        # Live loop1 must still acquire immediately while loop2 sits paused with fut=True.
        assert await asyncio.wait_for(ext._acquire_parse_slot(loop1), timeout=2.0) is True
        ext._release_parse_slot()
        loop2_restart.set()
        t2.join(timeout=2.0)
        assert not t2.is_alive()
        assert b_acquired.is_set() is True
    finally:
        loop2_restart.set()
        t2.join(timeout=2.0)

    # MEDIUM-1: 20 releases with 1 waiter on a stopped loop queue only 1 wakeup callback.
    loop3_holder: list[asyncio.AbstractEventLoop] = []
    w3_holder: list[Any] = []
    fut3_holder: list[asyncio.Future[bool]] = []
    cst_calls = 0
    loop3_ready = threading.Event()
    loop3_restart = threading.Event()
    from tls_extract.pipeline import _ParseWaiter

    def _run_loop3() -> None:
        nonlocal cst_calls
        lp3 = asyncio.new_event_loop()
        asyncio.set_event_loop(lp3)
        loop3_holder.append(lp3)
        fut3: asyncio.Future[bool] = lp3.create_future()
        w3 = _ParseWaiter(lp3, fut3)
        fut3_holder.append(fut3)
        w3_holder.append(w3)
        orig3 = lp3.call_soon_threadsafe

        def _count_cst(cb: Any, *args: Any, context: Any = None, **kwargs: Any) -> Any:
            nonlocal cst_calls
            if getattr(cb, "__name__", "") == "_wake_parse_waiter":
                cst_calls += 1
            return orig3(cb, *args, context=context, **kwargs)

        lp3.call_soon_threadsafe = _count_cst  # type: ignore[method-assign]
        try:
            loop3_ready.set()
            assert loop3_restart.wait(timeout=2.0)
            lp3.run_until_complete(asyncio.sleep(0))
        finally:
            lp3.call_soon_threadsafe = orig3  # type: ignore[method-assign]
            lp3.close()

    t3 = threading.Thread(target=_run_loop3, daemon=True)
    t3.start()
    try:
        assert loop3_ready.wait(timeout=2.0)
        assert await ext._acquire_parse_slot(loop1) is True
        with ext._executor_lock:
            ext._parse_waiters.append(w3_holder[0])
        for _ in range(20):
            ext._release_parse_slot()
            with ext._executor_lock:
                ext._active_parse_workers = 1
        ext._release_parse_slot()
        assert cst_calls == 1
        assert w3_holder[0].notified is True
        loop3_restart.set()
        t3.join(timeout=2.0)
        assert not t3.is_alive()
        assert w3_holder[0].notified is False
        assert fut3_holder[0].result() is True
    finally:
        loop3_restart.set()
        t3.join(timeout=2.0)
    await ext.aclose()


async def test_relay_done_reports_deferred_close_error_after_fut_done() -> None:
    loop2_ready = threading.Event()
    close_started = threading.Event()
    loop2_stopped = threading.Event()
    loop2_restart = threading.Event()
    close_release = threading.Event()
    loop2_errors: list[dict[str, Any]] = []

    class _LateFailTransport:
        def active_loops(self) -> list[asyncio.AbstractEventLoop]:
            return [loop2_holder[0]] if loop2_holder else []

        async def fetch(self, _url: str, **_kwargs: Any) -> FetchResponse:
            raise AssertionError("unexpected")

        async def aclose(self) -> None:
            if threading.current_thread() is t2:
                close_started.set()
                while not close_release.is_set():
                    await asyncio.sleep(0.005)
                raise RuntimeError("deferred close failed")

    loop2_holder: list[asyncio.AbstractEventLoop] = []
    ext = TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_LateFailTransport(),  # type: ignore[arg-type]
    )
    ext._owns_transport = True

    def _run_loop2() -> None:
        loop2 = asyncio.new_event_loop()
        asyncio.set_event_loop(loop2)
        loop2.set_exception_handler(lambda _lp, ctx: loop2_errors.append(ctx))
        loop2_holder.append(loop2)

        def _stop_poll() -> None:
            if close_started.is_set():
                loop2.stop()
            else:
                loop2.call_later(0.005, _stop_poll)

        try:
            loop2.call_soon(loop2_ready.set)
            loop2.call_later(0.005, _stop_poll)
            loop2.run_forever()
            loop2_stopped.set()
            if loop2_restart.wait(timeout=2.0):
                close_release.set()
                loop2.run_until_complete(asyncio.sleep(0.05))
        finally:
            loop2.close()

    t2 = threading.Thread(target=_run_loop2, daemon=True)
    t2.start()
    try:
        assert loop2_ready.wait(timeout=2.0)
        await asyncio.wait_for(ext.aclose(), timeout=2.0)
        assert close_started.is_set() is True
        assert loop2_stopped.wait(timeout=2.0)
        loop2_restart.set()
        t2.join(timeout=2.0)
        assert not t2.is_alive()
        assert any(
            isinstance(err.get("exception"), RuntimeError)
            and "deferred close failed" in str(err.get("exception"))
            for err in loop2_errors
        )
    finally:
        close_release.set()
        loop2_restart.set()
        t2.join(timeout=2.0)


@pytest.mark.parametrize("bypass_cache", [False, True])
async def test_reentrant_aclose_from_cancelling_fetch_does_not_deadlock(
    bypass_cache: bool,
) -> None:
    started = asyncio.Event()
    fin_entered = asyncio.Event()
    reentrant_done = asyncio.Event()
    fin_release = asyncio.Event()
    fin_done = asyncio.Event()
    transport_closed = asyncio.Event()

    class _ReentrantTransport:
        ext: TlsExtractor | None = None

        async def fetch(self, _url: str, **_kwargs: Any) -> FetchResponse:
            started.set()
            try:
                await asyncio.sleep(5.0)
                raise AssertionError("unreachable")
            finally:
                fin_entered.set()
                assert self.ext is not None
                await self.ext.aclose()
                reentrant_done.set()
                await fin_release.wait()
                fin_done.set()

        async def aclose(self) -> None:
            assert self.ext is not None
            await self.ext.aclose()
            transport_closed.set()

    tr = _ReentrantTransport()
    ext = TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=tr,  # type: ignore[arg-type]
    )
    ext._owns_transport = True
    tr.ext = ext
    fetch_task = asyncio.create_task(
        ext.extract_one("https://reent-close.example.com/", bypass_cache=bypass_cache)
    )
    await asyncio.wait_for(started.wait(), timeout=2.0)
    close1 = asyncio.create_task(ext.aclose())
    await asyncio.wait_for(fin_entered.wait(), timeout=2.0)
    await asyncio.wait_for(reentrant_done.wait(), timeout=2.0)
    close2 = asyncio.create_task(ext.aclose())
    await asyncio.sleep(0.02)
    assert not close1.done() and not close2.done() and not fin_done.is_set()
    fin_release.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(fetch_task, timeout=2.0)
    await asyncio.wait_for(asyncio.gather(close1, close2), timeout=2.0)
    assert fin_done.is_set() and transport_closed.is_set()


async def test_reentrant_aclose_from_transport_gather_and_session_pool_close() -> None:
    from tls_extract.transport import CurlCffiTransport, SessionPool

    # (a) transport.aclose() spawning child task calling ext.aclose()
    g_entered = asyncio.Event()
    g_reent = asyncio.Event()
    g_release = asyncio.Event()
    ext_a_holder: list[TlsExtractor] = []

    class _GatherCloseTransport:
        async def fetch(self, _url: str, **_kwargs: Any) -> FetchResponse:
            raise AssertionError("unused")

        async def aclose(self) -> None:
            g_entered.set()
            await asyncio.gather(ext_a_holder[0].aclose())
            g_reent.set()
            await g_release.wait()

    ext_a = TlsExtractor(transport=_GatherCloseTransport())  # type: ignore[arg-type]
    ext_a._owns_transport = True
    ext_a_holder.append(ext_a)
    c1 = asyncio.create_task(ext_a.aclose())
    await asyncio.wait_for(g_entered.wait(), timeout=2.0)
    await asyncio.wait_for(g_reent.wait(), timeout=2.0)
    c2 = asyncio.create_task(ext_a.aclose())
    await asyncio.sleep(0.02)
    assert not c1.done() and not c2.done()
    g_release.set()
    await asyncio.wait_for(asyncio.gather(c1, c2), timeout=2.0)

    # (b) real AdaptiveTlsTransport / SessionPool whose session.close() calls ext.aclose()
    p_entered = asyncio.Event()
    p_reent = asyncio.Event()
    p_release = asyncio.Event()
    ext_b_holder: list[TlsExtractor] = []

    class _Sess:
        async def close(self) -> None:
            p_entered.set()
            await ext_b_holder[0].aclose()
            p_reent.set()
            await p_release.wait()

    pool = SessionPool(max_sessions=2, idle_ttl_s=60.0, session_factory=lambda _k: _Sess())
    ext_b = TlsExtractor(transport=AdaptiveTlsTransport(curl_transport=CurlCffiTransport(pool=pool)))
    ext_b._owns_transport = True
    ext_b_holder.append(ext_b)
    async with pool.borrow(("chrome", "", True, None)):  # type: ignore[arg-type]
        pass
    pc1 = asyncio.create_task(ext_b.aclose())
    await asyncio.wait_for(p_entered.wait(), timeout=2.0)
    await asyncio.wait_for(p_reent.wait(), timeout=2.0)
    pc2 = asyncio.create_task(ext_b.aclose())
    await asyncio.sleep(0.02)
    assert not pc1.done() and not pc2.done()
    p_release.set()
    await asyncio.wait_for(asyncio.gather(pc1, pc2), timeout=2.0)


@pytest.mark.parametrize("custom_factory", [False, True])
async def test_extract_one_join_prestarted_task_aclose_no_deadlock(custom_factory: bool) -> None:
    loop = asyncio.get_running_loop()
    if custom_factory:
        loop.set_task_factory(lambda lp, coro, **kw: asyncio.Task(coro, loop=lp, **kw))
    try:
        url_a = "https://pipe-join-a.example.com/"
        url_b = "https://pipe-join-b.example.com/"
        b_started = asyncio.Event()
        a_joining = asyncio.Event()
        b_go = asyncio.Event()
        ext_holder: list[TlsExtractor] = []

        def _resp(u: str, body: bytes) -> FetchResponse:
            return FetchResponse(
                requested_url=u,
                final_url=u,
                status_code=200,
                headers={"content-type": "text/html"},
                body=body,
                content_type="text/html",
                profile="chrome",
                transport="stub",
            )

        class _JoinTransport:
            async def fetch(self, url: str, **_kwargs: Any) -> FetchResponse:
                if url == url_b:
                    b_started.set()
                    await b_go.wait()
                    await ext_holder[0].aclose()
                    return _resp(url_b, b"<html><body><p>b</p></body></html>")
                a_joining.set()
                await ext_holder[0].extract_one(url_b)
                return _resp(url_a, b"<html><body><p>a</p></body></html>")

            async def aclose(self) -> None:
                return None

        ext = TlsExtractor(
            config=ExtractConfig(max_concurrency=4, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
            transport=_JoinTransport(),  # type: ignore[arg-type]
        )
        ext._owns_transport = True
        ext_holder.append(ext)
        t_b = asyncio.create_task(ext.extract_one(url_b))
        await asyncio.wait_for(b_started.wait(), timeout=2.0)
        t_a = asyncio.create_task(ext.extract_one(url_a))
        await asyncio.wait_for(a_joining.wait(), timeout=2.0)
        await asyncio.sleep(0.01)
        b_go.set()
        res_a, res_b = await asyncio.wait_for(
            asyncio.gather(t_a, t_b, return_exceptions=True),
            timeout=2.0,
        )
        from tls_extract.models import ExtractResult

        for r in (res_a, res_b):
            assert isinstance(r, ExtractResult) or (
                isinstance(r, RuntimeError) and str(r) == "TlsExtractor is closed"
            )
    finally:
        if custom_factory:
            loop.set_task_factory(None)


async def test_eager_task_factory_aclose_registers_before_transport_close() -> None:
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
    ext_holder: list[TlsExtractor] = []

    class _EagerCloseTransport:
        async def fetch(self, _url: str, **_kwargs: Any) -> FetchResponse:
            raise AssertionError("unused")

        async def aclose(self) -> None:
            nonlocal close_calls
            close_calls += 1
            seen_registered.append(loop in ext_holder[0]._close_tasks)
            await ext_holder[0].aclose()

    loop.set_task_factory(_eager)
    try:
        ext = TlsExtractor(transport=_EagerCloseTransport())  # type: ignore[arg-type]
        ext._owns_transport = True
        ext_holder.append(ext)
        await asyncio.wait_for(ext.aclose(), timeout=2.0)
        assert close_calls == 1
        assert seen_registered == [True]
    finally:
        loop.set_task_factory(None)


async def test_reentrant_extract_one_cycle_and_semaphore_deadlock() -> None:
    def _resp(u: str, b: bytes = b"<html><p>ok</p></html>") -> FetchResponse:
        return FetchResponse(
            requested_url=u, final_url=u, status_code=200,
            headers={"content-type": "text/html"}, body=b,
            content_type="text/html", profile="chrome", transport="stub",
        )

    # Self-join cycle + cancel + aclose cleanup
    entered, hold, errs = asyncio.Event(), asyncio.Event(), []
    ext_h: list[TlsExtractor] = []

    class _CycleTr:
        async def fetch(self, u: str, **_kw: Any) -> FetchResponse:
            entered.set()
            r = await ext_h[0].extract_one(u)
            errs.append(r.error or "")
            await hold.wait()
            return _resp(u)

        async def aclose(self) -> None:
            return None

    ext = TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_CycleTr(),  # type: ignore[arg-type]
    )
    ext._owns_transport = True
    ext_h.append(ext)
    t = asyncio.create_task(ext.extract_one("https://pipe-cyc.example.com/"))
    await asyncio.wait_for(entered.wait(), timeout=2.0)
    await asyncio.sleep(0.01)
    assert errs and "Reentrant fetch cycle" in errs[0]
    t.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(t, timeout=2.0)
    await asyncio.wait_for(ext.aclose(), timeout=2.0)

    # Admission/global semaphore deadlock (max_concurrency=1, bypass_cache False/True)
    for bypass in (False, True):
        eh: list[TlsExtractor] = []

        class _Sem1Tr:
            async def fetch(
                self,
                u: str,
                _eh: list[TlsExtractor] = eh,
                _bypass: bool = bypass,
                **_kw: Any,
            ) -> FetchResponse:
                r = await _eh[0].extract_one("https://sem1-b.example.com/", bypass_cache=_bypass)
                assert r.error is not None and "Reentrant concurrency limit deadlock" in r.error
                return _resp(u)

            async def aclose(self) -> None:
                return None

        e1 = TlsExtractor(
            config=ExtractConfig(max_concurrency=1, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
            transport=_Sem1Tr(),  # type: ignore[arg-type]
        )
        eh.append(e1)
        assert (await asyncio.wait_for(e1.extract_one("https://sem1-a.example.com/", bypass_cache=bypass), timeout=2.0)).error is None
        await e1.aclose()

    # Per-host semaphore deadlock (max_concurrency=2, max_per_host=1): same host errors, other host succeeds
    eh2: list[TlsExtractor] = []

    class _Sem2Tr:
        async def fetch(self, u: str, **_kw: Any) -> FetchResponse:
            if u == "https://ph.example.com/1":
                r_same = await eh2[0].extract_one("https://ph.example.com/2")
                assert r_same.error is not None and "Reentrant per-host concurrency limit deadlock" in r_same.error
                r_other = await eh2[0].extract_one("https://other-ph.example.com/1")
                assert r_other.error is None
            return _resp(u)

        async def aclose(self) -> None:
            return None

    e2 = TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_per_host=1, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_Sem2Tr(),  # type: ignore[arg-type]
    )
    eh2.append(e2)
    assert (await asyncio.wait_for(e2.extract_one("https://ph.example.com/1"), timeout=2.0)).error is None
    await e2.aclose()


async def test_reverse_order_pool_aclose_then_ext_aclose_no_deadlock() -> None:
    from tls_extract.transport import CurlCffiTransport, SessionPool

    s_entered, ext_started, reent_done, release = (asyncio.Event() for _ in range(4))
    ext_h: list[TlsExtractor] = []

    class _RevSess:
        async def close(self) -> None:
            s_entered.set()
            await ext_started.wait()
            await ext_h[0].aclose()
            reent_done.set()
            await release.wait()

    pool = SessionPool(max_sessions=2, idle_ttl_s=60.0, session_factory=lambda _k: _RevSess())
    ext = TlsExtractor(transport=AdaptiveTlsTransport(curl_transport=CurlCffiTransport(pool=pool)))
    ext._owns_transport = True
    ext_h.append(ext)
    async with pool.borrow(("chrome", "", True, None)):  # type: ignore[arg-type]
        pass
    pt = asyncio.create_task(pool.aclose())
    await asyncio.wait_for(s_entered.wait(), timeout=2.0)
    ec1 = asyncio.create_task(ext.aclose())
    await asyncio.sleep(0.01)
    ec2 = asyncio.create_task(ext.aclose())
    ext_started.set()
    await asyncio.wait_for(reent_done.wait(), timeout=2.0)
    await asyncio.sleep(0.02)
    assert not ec1.done() and not ec2.done() and not pt.done()
    release.set()
    await asyncio.wait_for(asyncio.gather(pt, ec1, ec2), timeout=2.0)


async def test_shared_fetch_cancelled_waiter_freed_before_sibling_finishes() -> None:
    import gc
    import weakref

    started, poll_evt, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
    checks: list[Any] = []

    class _Payload:
        pass

    payload_refs: list[weakref.ReferenceType[_Payload]] = []

    class _SharedTr:
        async def fetch(self, u: str, *, is_cancelled: Any = None, **_kw: Any) -> FetchResponse:
            if is_cancelled is not None:
                checks.append(is_cancelled)
            started.set()
            await poll_evt.wait()
            if checks:
                checks[0]()
            await release.wait()
            return FetchResponse(
                requested_url=u, final_url=u, status_code=200,
                headers={"content-type": "text/html"}, body=b"<html><p>ok</p></html>",
                content_type="text/html", profile="chrome", transport="stub",
            )

        async def aclose(self) -> None:
            return None

    ext = TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_SharedTr(),  # type: ignore[arg-type]
    )
    url = "https://med1-shared.example.com/"

    async def _waiter1() -> _Payload:
        p = _Payload()
        payload_refs.append(weakref.ref(p))
        try:
            await ext.extract_one(url)
        except asyncio.CancelledError:
            return p
        return p

    t1: asyncio.Task[_Payload] | None = asyncio.create_task(_waiter1())
    t1_ref = weakref.ref(t1)
    await asyncio.wait_for(started.wait(), timeout=2.0)
    t2 = asyncio.create_task(ext.extract_one(url))
    await asyncio.sleep(0.01)
    t1.cancel()
    p_ret: _Payload | None = await asyncio.wait_for(t1, timeout=2.0)
    assert p_ret is not None
    t1 = None
    p_ret = None
    poll_evt.set()
    await asyncio.sleep(0.01)
    gc.collect()
    assert t1_ref() is None
    assert payload_refs[0]() is None
    assert not t2.done()
    release.set()
    assert (await asyncio.wait_for(t2, timeout=2.0)).error is None
    await ext.aclose()


async def test_admission_deadlock_two_concurrent_nested_extract_one() -> None:
    barrier = asyncio.Barrier(2)
    ext_h: list[TlsExtractor] = []

    class _Tr:
        async def fetch(self, u: str, **_kw: Any) -> FetchResponse:
            if not u.endswith("/c"):
                await barrier.wait()
                nested = await ext_h[0].extract_one("https://adm2.example.com/c")
                if nested.error is not None:
                    assert "Reentrant concurrency limit deadlock" in nested.error
            return FetchResponse(
                requested_url=u, final_url=u, status_code=200,
                headers={"content-type": "text/html"}, body=b"<html><p>ok</p></html>",
                content_type="text/html", profile="chrome", transport="stub",
            )

        async def aclose(self) -> None:
            return None

    ext = TlsExtractor(
        config=ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_Tr(),  # type: ignore[arg-type]
    )
    ext_h.append(ext)
    ra, rb = await asyncio.wait_for(
        asyncio.gather(
            ext.extract_one("https://adm2.example.com/a"),
            ext.extract_one("https://adm2.example.com/b"),
        ),
        timeout=2.0,
    )
    assert ra.error is None and rb.error is None
    await ext.aclose()


@pytest.mark.parametrize("eager", [False, True])
async def test_nested_extract_many_under_max_concurrency_one_no_deadlock(eager: bool) -> None:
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

    if eager:
        loop.set_task_factory(_eager)
    try:
        ext_h: list[TlsExtractor] = []

        class _Tr:
            async def fetch(self, u: str, **_kw: Any) -> FetchResponse:
                nested = await ext_h[0].extract_many(["https://em1.example.com/b"])
                assert len(nested) == 1
                assert nested[0].error is not None and "Reentrant concurrency limit deadlock" in nested[0].error
                return FetchResponse(
                    requested_url=u, final_url=u, status_code=200,
                    headers={"content-type": "text/html"}, body=b"<html><p>ok</p></html>",
                    content_type="text/html", profile="chrome", transport="stub",
                )

            async def aclose(self) -> None:
                return None

        ext = TlsExtractor(
            config=ExtractConfig(max_concurrency=1, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
            transport=_Tr(),  # type: ignore[arg-type]
        )
        ext_h.append(ext)
        res = await asyncio.wait_for(ext.extract_one("https://em1.example.com/a"), timeout=2.0)
        assert res.error is None
        await ext.aclose()
    finally:
        if eager:
            loop.set_task_factory(None)


async def test_shared_fetch_three_waiters_frees_cancelled_waiter1_callback_and_payload() -> None:
    import gc
    import weakref

    started, release = asyncio.Event(), asyncio.Event()
    cb_refs: list[weakref.ReferenceType[Any]] = []
    pl_refs: list[weakref.ReferenceType[Any]] = []

    class _PL:
        pass

    class _Tr:
        async def fetch(self, u: str, *, is_cancelled: Any = None, **_kw: Any) -> FetchResponse:
            started.set()
            await release.wait()
            assert is_cancelled is not None and not is_cancelled()
            return FetchResponse(
                requested_url=u, final_url=u, status_code=200,
                headers={"content-type": "text/html"}, body=b"<html><p>ok</p></html>",
                content_type="text/html", profile="chrome", transport="stub",
            )

        async def aclose(self) -> None:
            return None

    ext = TlsExtractor(
        config=ExtractConfig(max_concurrency=3, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_Tr(),  # type: ignore[arg-type]
    )
    url = "https://med3-w1.example.com/"

    def _mk_cb(track: bool) -> Any:
        pl = _PL()
        if track:
            pl_refs.append(weakref.ref(pl))
        cur_ref = weakref.ref(asyncio.current_task())  # type: ignore[arg-type]

        def _cb(_p: _PL = pl) -> bool:
            ct = cur_ref()
            return ct is None or ct.cancelled()

        if track:
            cb_refs.append(weakref.ref(_cb))
        return _cb

    async def _run(track: bool) -> Any:
        return await ext.extract_one(url, is_cancelled=_mk_cb(track))

    t1: asyncio.Task[Any] | None = asyncio.create_task(_run(True))
    t1_ref = weakref.ref(t1)
    await asyncio.wait_for(started.wait(), timeout=2.0)
    t2 = asyncio.create_task(_run(False))
    t3 = asyncio.create_task(_run(False))
    await asyncio.sleep(0.01)
    t1.cancel()
    t2.cancel()
    for tw in (t1, t2):
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(tw, timeout=2.0)
    t1 = None
    del t2
    await asyncio.sleep(0.01)
    gc.collect()
    assert t1_ref() is None
    assert cb_refs[0]() is None
    assert pl_refs[0]() is None
    assert not t3.done()
    release.set()
    assert (await asyncio.wait_for(t3, timeout=2.0)).error is None
    await ext.aclose()


@pytest.mark.parametrize("bypass_cache", [False, True])
@pytest.mark.parametrize("own_scheduler", [True, False])
async def test_cancelled_fetch_finally_nested_extract_one_detects_deadlock(
    bypass_cache: bool,
    own_scheduler: bool,
) -> None:
    started, fin_done = asyncio.Event(), asyncio.Event()
    nest_errs: list[str] = []
    ext_h: list[TlsExtractor] = []

    class _Tr:
        async def fetch(self, _u: str, **_kw: Any) -> FetchResponse:
            started.set()
            try:
                await asyncio.sleep(5.0)
                raise AssertionError("unreachable")
            finally:
                r = await ext_h[0].extract_one("https://h1-nest.example.com/", bypass_cache=bypass_cache)
                nest_errs.append(r.error or "")
                fin_done.set()

        async def aclose(self) -> None:
            return None

    cfg = ExtractConfig(max_concurrency=1, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    sched = None if own_scheduler else FetchScheduler(cfg)
    ext = TlsExtractor(config=cfg, transport=_Tr(), scheduler=sched)  # type: ignore[arg-type]
    ext_h.append(ext)
    t = asyncio.create_task(ext.extract_one("https://h1-outer.example.com/", bypass_cache=bypass_cache))
    await asyncio.wait_for(started.wait(), timeout=2.0)
    t.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(t, timeout=2.0)
    assert fin_done.is_set()
    assert nest_errs and "Reentrant concurrency limit deadlock" in nest_errs[0]
    await ext.aclose()


@pytest.mark.parametrize("max_conc", [2, 3])
@pytest.mark.parametrize("order", ["b_first", "a_first"])
async def test_wait_active_with_admission_nested_extract_one_no_deadlock(
    max_conc: int,
    order: str,
) -> None:
    both_ready = asyncio.Barrier(2)
    b_started, a_waiting = asyncio.Event(), asyncio.Event()
    ext_h: list[TlsExtractor] = []

    class _Tr:
        async def fetch(self, u: str, **_kw: Any) -> FetchResponse:
            if u.endswith("/b"):
                await both_ready.wait()
                if order == "a_first":
                    await a_waiting.wait()
                    await asyncio.sleep(0.01)
                b_started.set()
                await ext_h[0].extract_one("https://wa-adm.example.com/c")
            elif u.endswith("/a"):
                await both_ready.wait()
                if order == "b_first":
                    await b_started.wait()
                    await asyncio.sleep(0.01)
                a_waiting.set()
                await ext_h[0].scheduler.wait_active(cancel=False)
            return FetchResponse(
                requested_url=u, final_url=u, status_code=200,
                headers={"content-type": "text/html"}, body=b"<html><p>ok</p></html>",
                content_type="text/html", profile="chrome", transport="stub",
            )

        async def aclose(self) -> None:
            return None

    ext = TlsExtractor(
        config=ExtractConfig(max_concurrency=max_conc, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_Tr(),  # type: ignore[arg-type]
    )
    ext_h.append(ext)
    ra, rb = await asyncio.wait_for(
        asyncio.gather(
            ext.extract_one("https://wa-adm.example.com/a"),
            ext.extract_one("https://wa-adm.example.com/b"),
        ),
        timeout=2.0,
    )
    assert ra.error is None and rb.error is None
    await ext.aclose()


async def test_timed_out_parse_worker_detach_allows_same_task_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import tls_extract.pipeline as mod

    orig_extract_html = mod.extract_html
    parse_started = threading.Event()
    parse_release = threading.Event()
    calls = 0

    def _blocking_extract_html(*args: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        if calls == 1:
            parse_started.set()
            parse_release.wait(timeout=15.0)
        return orig_extract_html(*args, **kwargs)

    monkeypatch.setattr(mod, "extract_html", _blocking_extract_html)

    class _Tr:
        async def fetch(self, u: str, **_kw: Any) -> FetchResponse:
            return FetchResponse(
                requested_url=u, final_url=u, status_code=200,
                headers={"content-type": "text/html"}, body=b"<html><p>ok</p></html>",
                content_type="text/html", profile="chrome", transport="stub",
            )

        async def aclose(self) -> None:
            return None

    ext = TlsExtractor(
        config=ExtractConfig(max_concurrency=1, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0),
        transport=_Tr(),  # type: ignore[arg-type]
    )
    try:
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.05):
                await ext.extract_one("https://m1-retry.example.com/1")
        assert parse_started.is_set()
        threading.Timer(0.05, parse_release.set).start()
        async with asyncio.timeout(2.0):
            res2 = await ext.extract_one("https://m1-retry.example.com/2")
        assert res2.error is None
    finally:
        parse_release.set()
        await ext.aclose()


async def test_wait_active_fetches_cancel_b_finally_nested_fetch_external_scheduler_no_deadlock() -> None:
    cfg = ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    sched = FetchScheduler(cfg)
    both_ready = asyncio.Barrier(2)
    b_fin_done = asyncio.Event()
    ext_h: list[TlsExtractor] = []

    class _Tr:
        async def fetch(self, u: str, **_kw: Any) -> FetchResponse:
            if u.endswith("/a"):
                await both_ready.wait()
                await asyncio.sleep(0.01)
                await ext_h[0].aclose()
            elif u.endswith("/b"):
                await both_ready.wait()
                try:
                    await asyncio.sleep(5.0)
                    raise AssertionError("unreachable")
                finally:
                    try:
                        await sched.schedule(
                            "https://r130-p-c.example.com/",
                            lambda _h: self.fetch("https://r130-p-c.example.com/"),
                            bypass_cache=True,
                        )
                    except RuntimeError:
                        pass
                    b_fin_done.set()
            return FetchResponse(
                requested_url=u, final_url=u, status_code=200,
                headers={"content-type": "text/html"}, body=b"<html><p>ok</p></html>",
                content_type="text/html", profile="chrome", transport="stub",
            )

        async def aclose(self) -> None:
            return None

    ext = TlsExtractor(config=cfg, transport=_Tr(), scheduler=sched)  # type: ignore[arg-type]
    ext_h.append(ext)
    ra, rb = await asyncio.wait_for(
        asyncio.gather(
            ext.extract_one("https://r130-p.example.com/a", bypass_cache=True),
            ext.extract_one("https://r130-p.example.com/b", bypass_cache=True),
            return_exceptions=True,
        ),
        timeout=2.0,
    )
    assert b_fin_done.is_set()
    assert not isinstance(ra, TimeoutError) and not isinstance(rb, TimeoutError)


@pytest.mark.parametrize("bypass_cache", [False, True])
@pytest.mark.parametrize("external_scheduler", [False, True])
async def test_reentrant_aclose_preserves_live_fetch_for_second_aclose(
    bypass_cache: bool,
    external_scheduler: bool,
) -> None:
    loop = asyncio.get_running_loop()
    first_closed, release, fin_release, fetch_done = (asyncio.Event() for _ in range(4))
    ext_h: list[TlsExtractor] = []

    class _Tr:
        async def fetch(self, u: str, **_kw: Any) -> FetchResponse:
            await ext_h[0].aclose()
            first_closed.set()
            try:
                await release.wait()
            finally:
                await fin_release.wait()
                fetch_done.set()
            return FetchResponse(
                requested_url=u, final_url=u, status_code=200,
                headers={"content-type": "text/html"}, body=b"<html><p>ok</p></html>",
                content_type="text/html", profile="chrome", transport="stub",
            )

        async def aclose(self) -> None:
            return None

    cfg = ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    sched = FetchScheduler(cfg) if external_scheduler else None
    ext = TlsExtractor(config=cfg, transport=_Tr(), scheduler=sched)  # type: ignore[arg-type]
    ext._owns_transport = True
    ext_h.append(ext)
    tf = asyncio.create_task(
        ext.extract_one("https://r131-m1.example.com/", bypass_cache=bypass_cache)
    )
    await asyncio.wait_for(first_closed.wait(), timeout=2.0)
    c2 = asyncio.create_task(ext.aclose())
    await asyncio.sleep(0.02)
    assert not c2.done() and not fetch_done.is_set()
    release.set()
    fin_release.set()
    res, _ = await asyncio.wait_for(asyncio.gather(tf, c2, return_exceptions=True), timeout=2.0)
    assert fetch_done.is_set()
    assert not isinstance(res, TimeoutError)
    await asyncio.sleep(0)
    for mp in (
        ext._active_fetches,
        ext._owned_transport_tasks,
        ext._holding_admission,
        ext._waiting_admission,
        ext._admission_sems,
    ):
        assert mp.get(loop) is None


async def test_reentrant_admission_queued_child_deadlock_detected() -> None:
    queued = asyncio.Event()
    ext_h: list[TlsExtractor] = []

    class _Tr:
        async def fetch(self, u: str, **_kw: Any) -> FetchResponse:
            if u.endswith("/1"):
                async def _child() -> Any:
                    queued.set()
                    return await ext_h[0].extract_one(
                        "https://r132-p-h2.example.com/2", bypass_cache=True
                    )

                ct = asyncio.create_task(_child())
                await queued.wait()
                await asyncio.sleep(0.02)
                res_c = await ct
                assert res_c.error == "Reentrant concurrency limit deadlock"
            return FetchResponse(
                requested_url=u, final_url=u, status_code=200,
                headers={"content-type": "text/html"}, body=b"<html><p>ok</p></html>",
                content_type="text/html", profile="chrome", transport="stub",
            )

        async def aclose(self) -> None:
            return None

    cfg = ExtractConfig(max_concurrency=1, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    ext = TlsExtractor(config=cfg, transport=_Tr())  # type: ignore[arg-type]
    ext_h.append(ext)
    try:
        res = await asyncio.wait_for(
            ext.extract_one("https://r132-p-h2.example.com/1", bypass_cache=True), timeout=2.0
        )
        assert res.error is None
    finally:
        await ext.aclose()


@pytest.mark.parametrize("bypass_cache", [False, True])
@pytest.mark.parametrize("external_scheduler", [False, True])
async def test_overlapping_independent_aclose_waits_for_skipped_reentrant_fetch(
    bypass_cache: bool,
    external_scheduler: bool,
) -> None:
    started, c1_in_close, c1_rel, release, fin_rel, fetch_done = (
        asyncio.Event() for _ in range(6)
    )
    cancelled = False
    close_calls = 0
    ext_h: list[TlsExtractor] = []

    class _Tr:
        async def fetch(self, u: str, **_kw: Any) -> FetchResponse:
            nonlocal cancelled
            started.set()
            await ext_h[0].aclose()
            try:
                await release.wait()
            except asyncio.CancelledError:
                cancelled = True
                raise
            finally:
                await fin_rel.wait()
                fetch_done.set()
            return FetchResponse(
                requested_url=u, final_url=u, status_code=200,
                headers={"content-type": "text/html"}, body=b"<html><p>ok</p></html>",
                content_type="text/html", profile="chrome", transport="stub",
            )

        async def aclose(self) -> None:
            nonlocal close_calls
            close_calls += 1
            if close_calls == 1:
                c1_in_close.set()
                await c1_rel.wait()

    cfg = ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    sched = FetchScheduler(cfg) if external_scheduler else None
    ext = TlsExtractor(config=cfg, transport=_Tr(), scheduler=sched)  # type: ignore[arg-type]
    ext._owns_transport = True
    ext_h.append(ext)
    tf = asyncio.create_task(
        ext.extract_one("https://r132-m1.example.com/", bypass_cache=bypass_cache)
    )
    await asyncio.wait_for(started.wait(), timeout=2.0)
    await asyncio.wait_for(c1_in_close.wait(), timeout=2.0)
    c2 = asyncio.create_task(ext.aclose())
    await asyncio.sleep(0.02)
    assert not c2.done() and not fetch_done.is_set()
    c1_rel.set()
    await asyncio.sleep(0.03)
    assert not c2.done() and not fetch_done.is_set() and cancelled
    fin_rel.set()
    release.set()
    await asyncio.wait_for(asyncio.gather(tf, c2, return_exceptions=True), timeout=2.0)
    assert fetch_done.is_set()


async def test_admission_deadlock_clears_stale_waiter_before_shared_join() -> None:
    loop = asyncio.get_running_loop()
    sched = FetchScheduler(ExtractConfig(max_concurrency=2, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0))
    cfg = ExtractConfig(max_concurrency=1, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    shared_started, shared_rel = asyncio.Event(), asyncio.Event()
    ext_h: list[TlsExtractor] = []

    async def _shared(_h: dict[str, str]) -> FetchResponse:
        shared_started.set()
        await shared_rel.wait()
        return FetchResponse(
            requested_url="https://r133-m1.example.com/s", final_url="https://r133-m1.example.com/s",
            status_code=200, headers={}, body=b"ok", content_type="text/plain",
            profile="chrome", transport="stub",
        )

    class _Tr:
        async def fetch(self, u: str, **_kw: Any) -> FetchResponse:
            if u.endswith("/p"):
                nested = await ext_h[0].extract_one("https://r133-m1.example.com/n", bypass_cache=True)
                assert nested.error == "Reentrant concurrency limit deadlock"
                assert not ext_h[0]._waiting_admission.get(loop)
                shared_rel.set()
                assert (await sched.schedule("https://r133-m1.example.com/s", _shared)).body == b"ok"
            return FetchResponse(
                requested_url=u, final_url=u, status_code=200,
                headers={"content-type": "text/html"}, body=b"<html><p>ok</p></html>",
                content_type="text/html", profile="chrome", transport="stub",
            )

        async def aclose(self) -> None:
            return None

    ext = TlsExtractor(config=cfg, transport=_Tr(), scheduler=sched)  # type: ignore[arg-type]
    ext_h.append(ext)
    try:
        ts = asyncio.create_task(sched.schedule("https://r133-m1.example.com/s", _shared))
        await asyncio.wait_for(shared_started.wait(), timeout=2.0)
        r_p = await asyncio.wait_for(ext.extract_one("https://r133-m1.example.com/p"), timeout=2.0)
        assert r_p.error is None
        assert (await asyncio.wait_for(ts, timeout=2.0)).body == b"ok"
    finally:
        shared_rel.set()
        await ext.aclose()


@pytest.mark.parametrize("bypass_cache", [True, False])
async def test_extract_one_innocent_bystander_survives_deadlock_cycle(
    bypass_cache: bool,
) -> None:
    a_entered, c_ready, b_ready, a_go = (asyncio.Event() for _ in range(4))
    b_h: list[asyncio.Task[Any]] = []

    class _Tr:
        async def fetch(self, u: str, **_kw: Any) -> FetchResponse:
            if u.endswith("/a"):
                a_entered.set()
                await c_ready.wait()
                await b_ready.wait()
                await a_go.wait()
                res_b = await asyncio.shield(b_h[0])
                assert res_b.error == "Reentrant concurrency limit deadlock"
            return FetchResponse(
                requested_url=u, final_url=u, status_code=200,
                headers={"content-type": "text/html"}, body=b"<html><p>ok</p></html>",
                content_type="text/html", profile="chrome", transport="stub",
            )

        async def aclose(self) -> None:
            return None

    cfg = ExtractConfig(max_concurrency=1, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    ext = TlsExtractor(config=cfg, transport=_Tr())  # type: ignore[arg-type]
    try:
        async def _c() -> Any:
            await a_entered.wait()
            c_ready.set()
            return await ext.extract_one("https://r135-p.example.com/c", bypass_cache=bypass_cache)

        async def _b() -> Any:
            await a_entered.wait()
            await c_ready.wait()
            await asyncio.sleep(0.005)
            b_ready.set()
            asyncio.get_running_loop().call_later(0.015, a_go.set)
            return await ext.extract_one("https://r135-p.example.com/b", bypass_cache=bypass_cache)

        ta = asyncio.create_task(ext.extract_one("https://r135-p.example.com/a", bypass_cache=bypass_cache))
        tb = asyncio.create_task(_b())
        b_h.append(tb)
        tc = asyncio.create_task(_c())
        ra, rc = await asyncio.wait_for(asyncio.gather(ta, tc), timeout=2.0)
        rb = await asyncio.wait_for(tb, timeout=2.0)
        assert ra.error is None and rc.error is None
        assert rb.error == "Reentrant concurrency limit deadlock"
    finally:
        await ext.aclose()


@pytest.mark.parametrize("order", ["b_first", "c_first"])
async def test_extract_one_innocent_bystander_immediate_host_shield(order: str) -> None:
    a_entered, first_ready, both_ready = (asyncio.Event() for _ in range(3))
    b_h: list[asyncio.Task[Any]] = []

    class _Tr:
        async def fetch(self, u: str, **_kw: Any) -> FetchResponse:
            if u.endswith("/a"):
                a_entered.set()
                await both_ready.wait()
                res_b = await asyncio.shield(b_h[0])
                assert res_b.error is not None and ("cycle" in res_b.error or "deadlock" in res_b.error)
            return FetchResponse(
                requested_url=u, final_url=u, status_code=200,
                headers={"content-type": "text/html"}, body=b"<html><p>ok</p></html>",
                content_type="text/html", profile="chrome", transport="stub",
            )

        async def aclose(self) -> None:
            return None

    cfg = ExtractConfig(max_concurrency=3, max_per_host=1, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    ext = TlsExtractor(config=cfg, transport=_Tr())  # type: ignore[arg-type]
    try:
        async def _w(name: str) -> Any:
            await a_entered.wait()
            if (order == "b_first" and name == "b") or (order == "c_first" and name == "c"):
                first_ready.set()
            else:
                await first_ready.wait()
                both_ready.set()
            return await ext.extract_one("https://r137-p.example.com/bc")

        ta = asyncio.create_task(ext.extract_one("https://r137-p.example.com/a"))
        tb = asyncio.create_task(_w("b"))
        b_h.append(tb)
        tc = asyncio.create_task(_w("c"))
        ra, rc = await asyncio.wait_for(asyncio.gather(ta, tc), timeout=2.0)
        rb = await asyncio.wait_for(tb, timeout=2.0)
        assert ra.error is None and rc.error is None
        assert rb.error is not None and ("cycle" in rb.error or "deadlock" in rb.error)
    finally:
        await ext.aclose()


@pytest.mark.parametrize("combinator", ["wait_first", "as_completed"])
@pytest.mark.parametrize("bypass_cache", [False, True])
@pytest.mark.parametrize("own_sched", [True, False])
@pytest.mark.parametrize("other_mode", ["pending", "done", "done_cancel_third", "done_shield_gather"])
async def test_aclose_in_or_branch_completes_and_cancels_independent(
    combinator: str,
    bypass_cache: bool,
    own_sched: bool,
    other_mode: str,
) -> None:
    indep_started, indep_cancelled, parent_done = asyncio.Event(), asyncio.Event(), asyncio.Event()
    ext_box: list[TlsExtractor] = []

    class _Tr:
        async def fetch(self, u: str, **_kw: Any) -> FetchResponse:
            if u.endswith("/indep"):
                indep_started.set()
                try:
                    await asyncio.sleep(5.0)
                except asyncio.CancelledError:
                    indep_cancelled.set()
                    raise
            await indep_started.wait()
            closing = asyncio.create_task(ext_box[0].aclose())
            if other_mode == "pending":
                other: asyncio.Future[Any] = asyncio.create_task(asyncio.sleep(5.0))
            else:
                other = asyncio.get_running_loop().create_future()
                other.set_result(None)
            aws: list[Any] = [closing, other]
            pending: asyncio.Task[Any] | None = None
            if other_mode == "done_cancel_third":
                pending = asyncio.create_task(asyncio.sleep(5.0))
                aws.append(pending)
            if combinator == "wait_first":
                await asyncio.wait(aws, return_when=asyncio.FIRST_COMPLETED)
            else:
                await next(iter(asyncio.as_completed(aws)))
            if pending is not None:
                pending.cancel()
                await asyncio.gather(pending, return_exceptions=True)
            if other_mode == "done_shield_gather":
                await asyncio.shield(asyncio.gather(other, return_exceptions=True))
            else:
                if not other.done():
                    other.cancel()
                await asyncio.gather(other, return_exceptions=True)
            await asyncio.wait_for(closing, timeout=2.0)
            assert indep_cancelled.is_set()
            parent_done.set()
            return FetchResponse(
                requested_url=u, final_url=u, status_code=200,
                headers={"content-type": "text/html"}, body=b"<html><p>ok</p></html>",
                content_type="text/html", profile="chrome", transport="stub",
            )

        async def aclose(self) -> None:
            return None

    cfg = ExtractConfig(max_concurrency=4, max_retries=0, jitter_min_s=0.0, jitter_max_s=0.0)
    ext = TlsExtractor(config=cfg, transport=_Tr(), scheduler=None if own_sched else FetchScheduler(cfg))  # type: ignore[arg-type]
    ext_box.append(ext)
    t_indep = asyncio.create_task(ext.extract_one("https://r138-acl.example.com/indep", bypass_cache=bypass_cache))
    t_p = asyncio.create_task(ext.extract_one("https://r138-acl.example.com/p", bypass_cache=bypass_cache))
    try:
        with pytest.raises(RuntimeError, match="closed"):
            await asyncio.wait_for(t_p, timeout=2.0)
        assert parent_done.is_set() and not t_p.cancelled()
        with pytest.raises((asyncio.CancelledError, RuntimeError)):
            r_i = await asyncio.wait_for(t_indep, timeout=2.0)
            if r_i.error is not None and "cancel" in r_i.error.lower():
                raise asyncio.CancelledError
        assert indep_cancelled.is_set()
    finally:
        await ext.aclose()
