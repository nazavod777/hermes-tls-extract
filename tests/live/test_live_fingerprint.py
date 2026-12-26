"""Opt-in live network verification tests for TLS/JA4/HTTP2 fingerprints and extraction."""

from __future__ import annotations

import io
import json
import os
import re
import time
from pathlib import Path
from typing import Any

import pytest

from tls_extract.cli import run_cli
from tls_extract.models import ExtractConfig, ExtractResult
from tls_extract.pipeline import TlsExtractor

pytestmark = pytest.mark.live

PEET_URL = "https://tls.peet.ws/api/all"
EXAMPLE_URL = "https://example.com/"
PYTHON_ASYNCIO_URL = "https://docs.python.org/3/library/asyncio.html"
PYTHON_JSON_URL = "https://docs.python.org/3/library/json.html"
W3_DUMMY_PDF_URL = "https://www.w3.org/WAI/ER/tests/xhtml/testfiles/resources/pdf/dummy.pdf"

_CODE_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})[^\n]*\n(.*?)\n\1\s*$", re.DOTALL)
_JA4_RE = re.compile(r"^[tq](?:1[0-3]|00)[di]\d{4}[a-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}$")
_AKAMAI_H2_RE = re.compile(r"^\d+:\d+(?:;\d+:\d+)*\|\d+\|[0-9,:;]+\|[masp,]+$")
_CHROME_UA_RE = re.compile(r"\bChrome/\d+")
_FIREFOX_UA_RE = re.compile(r"\bFirefox/\d+")
_FORBIDDEN_UA_TOKENS = ("python", "urllib", "requests", "httpx", "aiohttp", "curl/")
_JSON_METHODS = frozenset({"json_pretty", "json_raw"})
_HTML_METHODS = frozenset({"trafilatura", "markdownify", "spa_rescue"})
_PDF_METHODS = frozenset({"pypdf", "pymupdf"})
_CLI_ENV_KEEP_KEYS = frozenset(
    {
        "PATH",
        "TMPDIR",
        "TEMP",
        "TMP",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "SYSTEMROOT",
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    }
)


def _isolated_cli_env(tmp_path: Path) -> dict[str, str]:
    """Return a clean env retaining OS/CA/proxy essentials and isolating user config dirs."""
    env = {key: value for key, value in os.environ.items() if key in _CLI_ENV_KEEP_KEYS}
    home_dir = tmp_path / "home"
    env["HOME"] = str(home_dir)
    env["USERPROFILE"] = str(home_dir)
    env["XDG_CONFIG_HOME"] = str(tmp_path / "xdg-config")
    env["HERMES_HOME"] = str(tmp_path / "hermes-home")
    return env


def _live_config(profile: str = "chrome", *, max_concurrency: int = 4) -> ExtractConfig:
    return ExtractConfig(
        profile=profile,
        max_concurrency=max_concurrency,
        connect_timeout_s=10.0,
        read_timeout_s=15.0,
        total_timeout_s=20.0,
    )


def _parse_json_result(result: ExtractResult) -> dict[str, Any]:
    for raw in (result.raw_content, result.content):
        text = raw.strip()
        if not text:
            continue
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
        match = _CODE_FENCE_RE.match(text)
        if match is not None:
            parsed = json.loads(match.group(2).strip())
            if isinstance(parsed, dict):
                return parsed
    raise AssertionError(f"Expected JSON object payload from {result.url}")


def _extract_user_agent(payload: dict[str, Any]) -> str:
    direct = payload.get("user_agent")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    headers = payload.get("headers")
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).lower() == "user-agent" and isinstance(value, str) and value.strip():
                return value.strip()
    http2 = payload.get("http2")
    if isinstance(http2, dict):
        sent_frames = http2.get("sent_frames")
        if isinstance(sent_frames, list):
            for frame in sent_frames:
                if not isinstance(frame, dict):
                    continue
                frame_headers = frame.get("headers")
                if isinstance(frame_headers, list):
                    for entry in frame_headers:
                        if isinstance(entry, str) and entry.lower().startswith("user-agent:"):
                            return entry.split(":", 1)[1].strip()
    return ""


def _is_http2(value: str) -> bool:
    norm = value.strip().lower()
    return norm in {"h2", "http/2", "http/2.0"}


def _assert_not_python_ua(ua: str) -> None:
    lowered = ua.lower()
    for token in _FORBIDDEN_UA_TOKENS:
        assert token not in lowered, f"Unexpected HTTP client token {token!r} in User-Agent: {ua!r}"


def _assert_tls_payload_basics(payload: dict[str, Any]) -> tuple[str, str, str, str]:
    tls_info = payload.get("tls")
    http2_info = payload.get("http2")
    assert isinstance(tls_info, dict), f"Missing tls object in payload keys: {sorted(payload)}"
    assert isinstance(http2_info, dict), f"Missing http2 object in payload keys: {sorted(payload)}"

    ja4 = str(tls_info.get("ja4") or "").strip()
    assert ja4, f"Missing tls.ja4 in payload: {tls_info}"
    assert _JA4_RE.match(ja4), f"Unexpected JA4 format: {ja4!r}"
    assert ja4.startswith(("t13", "t12")), f"Expected TLS 1.2/1.3 JA4 prefix, got {ja4!r}"

    tls_version = str(tls_info.get("tls_version") or tls_info.get("tls_version_negotiated") or "").strip()
    assert tls_version, f"Missing tls_version in tls payload: {tls_info}"
    assert any(ver in tls_version for ver in ("1.3", "1.2", "772", "771")), (
        f"Unexpected TLS version: {tls_version!r}"
    )

    http_version = str(payload.get("http_version") or "").strip()
    assert _is_http2(http_version), f"Expected HTTP/2 from peet.ws, got {http_version!r}"

    akamai_fp = str(http2_info.get("akamai_fingerprint") or "").strip()
    assert akamai_fp, f"Missing http2.akamai_fingerprint in payload: {http2_info}"
    assert len(akamai_fp.split("|")) == 4, f"Unexpected Akamai H2 format: {akamai_fp!r}"
    assert _AKAMAI_H2_RE.match(akamai_fp), f"Akamai H2 fingerprint failed pattern check: {akamai_fp!r}"

    user_agent = _extract_user_agent(payload)
    assert user_agent, "Missing user_agent in peet.ws payload"
    _assert_not_python_ua(user_agent)

    return ja4, tls_version, akamai_fp, user_agent


async def test_live_chrome_tls_ja4_and_http2_fingerprint() -> None:
    async with TlsExtractor(config=_live_config("chrome")) as extractor:
        result = await extractor.extract_one(PEET_URL, bypass_cache=True)

    assert result.error is None, f"Extraction failed: {result.error}"
    meta = result.metadata
    assert meta is not None
    assert meta.status_code == 200
    assert meta.extraction_method in _JSON_METHODS
    assert meta.elapsed_ms > 0
    assert _is_http2(meta.http_version), f"Expected HTTP/2 transport metadata, got {meta.http_version!r}"

    payload = _parse_json_result(result)
    _ja4, _tls_version, _akamai_fp, user_agent = _assert_tls_payload_basics(payload)
    assert _CHROME_UA_RE.search(user_agent), f"Expected modern Chrome User-Agent, got {user_agent!r}"


async def test_live_secondary_profile_distinct_fingerprint() -> None:
    async with TlsExtractor(config=_live_config("chrome")) as chrome_ext:
        chrome_res = await chrome_ext.extract_one(PEET_URL, bypass_cache=True)

    async with TlsExtractor(config=_live_config("firefox")) as firefox_ext:
        firefox_res = await firefox_ext.extract_one(PEET_URL, bypass_cache=True)

    assert chrome_res.error is None, f"Chrome extraction failed: {chrome_res.error}"
    assert firefox_res.error is None, f"Firefox extraction failed: {firefox_res.error}"
    assert chrome_res.metadata is not None and chrome_res.metadata.status_code == 200
    assert firefox_res.metadata is not None and firefox_res.metadata.status_code == 200

    chrome_ja4, _chrome_tls, chrome_akamai, chrome_ua = _assert_tls_payload_basics(
        _parse_json_result(chrome_res)
    )
    firefox_ja4, _firefox_tls, firefox_akamai, firefox_ua = _assert_tls_payload_basics(
        _parse_json_result(firefox_res)
    )

    assert _FIREFOX_UA_RE.search(firefox_ua), f"Expected Firefox User-Agent, got {firefox_ua!r}"
    assert (firefox_ja4, firefox_akamai, firefox_ua) != (chrome_ja4, chrome_akamai, chrome_ua), (
        "Firefox profile must produce a distinct browser fingerprint from Chrome"
    )
    assert firefox_ja4 != chrome_ja4 or firefox_akamai != chrome_akamai, (
        f"Expected TLS JA4 or Akamai H2 fingerprint to differ (chrome={chrome_ja4}/{chrome_akamai}, "
        f"firefox={firefox_ja4}/{firefox_akamai})"
    )


def test_live_doctor_cli_json(tmp_path: Path) -> None:
    cfg_path = tmp_path / "empty.yaml"
    cfg_path.write_text("{}\n", encoding="utf-8")
    stdout = io.StringIO()
    stderr = io.StringIO()
    exit_code = run_cli(
        ["doctor", "--live", "--json", "--profile", "chrome", "--config", str(cfg_path)],
        stdout=stdout,
        stderr=stderr,
        env=_isolated_cli_env(tmp_path),
    )

    assert exit_code == 0, f"doctor --live --json failed (exit {exit_code}): {stderr.getvalue()}"
    report = json.loads(stdout.getvalue())
    assert report["ready"] is True

    live = report["live"]
    assert live["ok"] is True, f"doctor live check failed: {live}"
    assert live["status_code"] == 200
    assert live["ja4"] and _JA4_RE.match(live["ja4"]), f"Invalid doctor live.ja4: {live['ja4']!r}"
    assert isinstance(live["akamai_hash"], str) and live["akamai_hash"].strip()
    assert _is_http2(str(live["http_version"])), f"Unexpected live.http_version: {live['http_version']!r}"
    assert isinstance(live["user_agent"], str) and _CHROME_UA_RE.search(live["user_agent"])
    _assert_not_python_ua(live["user_agent"])


async def test_live_html_extraction() -> None:
    async with TlsExtractor(config=_live_config("chrome")) as extractor:
        example_res = await extractor.extract_one(EXAMPLE_URL, bypass_cache=True)
        asyncio_res = await extractor.extract_one(PYTHON_ASYNCIO_URL, bypass_cache=True)

    for res, expected_title, expected_body in (
        (example_res, "Example Domain", "documentation examples"),
        (asyncio_res, "asyncio", "asyncio"),
    ):
        assert res.error is None, f"HTML extraction failed for {res.url}: {res.error}"
        meta = res.metadata
        assert meta is not None
        assert meta.status_code == 200
        assert meta.extraction_method in _HTML_METHODS, (
            f"Unexpected HTML extraction_method for {res.url}: {meta.extraction_method!r}"
        )
        assert meta.elapsed_ms > 0
        assert res.title.strip(), f"Expected non-empty title for {res.url}"
        assert expected_title.lower() in res.title.lower(), (
            f"Expected {expected_title!r} in title for {res.url}, got {res.title!r}"
        )
        assert res.content.strip(), f"Expected non-empty extracted markdown for {res.url}"
        assert expected_body.lower() in res.content.lower(), (
            f"Expected {expected_body!r} in extracted markdown for {res.url}"
        )


async def test_live_pdf_extraction() -> None:
    async with TlsExtractor(config=_live_config("chrome")) as extractor:
        result = await extractor.extract_one(W3_DUMMY_PDF_URL, bypass_cache=True)

    assert result.error is None, f"PDF extraction failed: {result.error}"
    meta = result.metadata
    assert meta is not None
    assert meta.status_code == 200
    assert meta.extraction_method in _PDF_METHODS, (
        f"Unexpected PDF extraction_method: {meta.extraction_method!r}"
    )
    assert meta.page_count is not None and meta.page_count >= 1
    assert meta.elapsed_ms > 0
    assert "Dummy PDF file" in result.content, f"Unexpected PDF content: {result.content!r}"


async def test_live_extract_many_diverse_batch() -> None:
    urls = [PEET_URL, EXAMPLE_URL, PYTHON_JSON_URL, W3_DUMMY_PDF_URL]
    t0 = time.monotonic()
    async with TlsExtractor(config=_live_config("chrome", max_concurrency=4)) as extractor:
        results = await extractor.extract_many(urls, bypass_cache=True)
    wall_ms = (time.monotonic() - t0) * 1000.0

    assert len(results) == len(urls)
    assert wall_ms < 30_000.0, f"4-URL live batch took too long: {wall_ms:.1f}ms"

    methods: set[str] = set()
    for expected_url, res in zip(urls, results, strict=True):
        assert res.error is None, f"Batch item failed ({expected_url}): {res.error}"
        assert res.content.strip(), f"Expected non-empty content for {expected_url}"
        meta = res.metadata
        assert meta is not None
        assert meta.source_url == expected_url
        assert meta.status_code == 200
        assert meta.elapsed_ms > 0
        methods.add(meta.extraction_method)

    assert methods & _JSON_METHODS, f"Missing JSON extraction method in batch: {methods}"
    assert methods & _HTML_METHODS, f"Missing HTML extraction method in batch: {methods}"
    assert methods & _PDF_METHODS, f"Missing PDF extraction method in batch: {methods}"


def test_live_bench_cli_json(tmp_path: Path) -> None:
    cfg_path = tmp_path / "empty.yaml"
    cfg_path.write_text("{}\n", encoding="utf-8")
    stdout = io.StringIO()
    stderr = io.StringIO()
    exit_code = run_cli(
        ["bench", "--json", "--profile", "chrome", "--config", str(cfg_path), EXAMPLE_URL, PEET_URL],
        stdout=stdout,
        stderr=stderr,
        env=_isolated_cli_env(tmp_path),
    )

    assert exit_code == 0, f"bench --json failed (exit {exit_code}): {stderr.getvalue()}"
    report = json.loads(stdout.getvalue())

    assert report["runs"] == 3
    assert report["urls_per_run"] == 2
    assert report["total_requests"] == 6
    assert report["succeeded"] == 6
    assert report["failed"] == 0
    assert report["wall_ms"] > 0
    assert report["throughput_urls_per_sec"] > 0
    assert report["total_chars"] > 0

    latency = report["latency_ms"]
    assert 0 < latency["min"] <= latency["median"] <= latency["max"]
    assert len(report["per_run"]) == 3
    for entry in report["per_run"]:
        assert entry["succeeded"] == 2
        assert entry["failed"] == 0
        assert entry["elapsed_ms"] > 0
        assert entry["errors"] == []
