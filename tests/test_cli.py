"""Comprehensive offline tests for tls_extract CLI and Hermes subparser hooks."""

from __future__ import annotations

import argparse
import datetime
import io
import json
import math
import os
import stat
import subprocess
import sys
import types
from pathlib import Path
from typing import Any, ClassVar, Self

import pytest
import yaml

from tls_extract import cli
from tls_extract.models import ExtractConfig, ExtractMetadata, ExtractResult


def _ok_result(
    url: str,
    *,
    title: str = "Example Title",
    content: str = "Extracted body text.",
    raw_content: str | None = None,
    status_code: int = 200,
    profile: str = "chrome146",
    method: str = "trafilatura",
    http_version: str = "h2",
    elapsed_ms: float = 12.5,
) -> ExtractResult:
    return ExtractResult(
        url=url,
        title=title,
        content=content,
        raw_content=content if raw_content is None else raw_content,
        metadata=ExtractMetadata(
            source_url=url,
            final_url=url,
            status_code=status_code,
            title=title,
            profile=profile,
            transport="curl_cffi",
            http_version=http_version,
            elapsed_ms=elapsed_ms,
            extraction_method=method,
        ),
    )


def _err_result(url: str, error: str, *, elapsed_ms: float = 5.0) -> ExtractResult:
    return ExtractResult(
        url=url,
        error=error,
        metadata=ExtractMetadata(
            source_url=url,
            final_url=url,
            status_code=503,
            profile="chrome146",
            transport="curl_cffi",
            elapsed_ms=elapsed_ms,
        ),
    )


class _FakeExtractor:
    """Configurable async context manager double for TlsExtractor."""

    instances: ClassVar[list[_FakeExtractor]] = []
    handler_many: ClassVar[Any] = None
    handler_one: ClassVar[Any] = None

    def __init__(self, config: ExtractConfig | None = None, **kwargs: Any) -> None:
        self.config = config
        self.kwargs = kwargs
        self.many_calls: list[dict[str, Any]] = []
        self.one_calls: list[dict[str, Any]] = []
        self.entered = 0
        self.exited = 0
        self.__class__.instances.append(self)

    async def __aenter__(self) -> Self:
        self.entered += 1
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        self.exited += 1

    async def extract_many(
        self,
        urls: list[str],
        *,
        mode: str | None = None,
        extra_headers: Any = (),
        bypass_cache: bool = False,
    ) -> list[ExtractResult]:
        call = {
            "urls": list(urls),
            "mode": mode,
            "extra_headers": list(extra_headers),
            "bypass_cache": bypass_cache,
        }
        self.many_calls.append(call)
        if self.__class__.handler_many is not None:
            return self.__class__.handler_many(self, call)
        return [_ok_result(u) for u in urls]

    async def extract_one(
        self,
        url: str,
        *,
        mode: str | None = None,
        extra_headers: Any = (),
        bypass_cache: bool = False,
    ) -> ExtractResult:
        call = {
            "url": url,
            "mode": mode,
            "extra_headers": list(extra_headers),
            "bypass_cache": bypass_cache,
        }
        self.one_calls.append(call)
        if self.__class__.handler_one is not None:
            return self.__class__.handler_one(self, call)
        return _ok_result(url)


@pytest.fixture(autouse=True)
def _isolate_cli_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Clear ambient plugin env vars so tests never depend on the parent shell environment."""
    for key in list(os.environ):
        if key.startswith("HERMES_TLS_EXTRACT_") or key == "AGENT_HTTP_IMPERSONATE_BIN":
            monkeypatch.delenv(key, raising=False)


@pytest.fixture
def fake_extractor(monkeypatch: pytest.MonkeyPatch) -> type[_FakeExtractor]:
    _FakeExtractor.instances = []
    _FakeExtractor.handler_many = None
    _FakeExtractor.handler_one = None
    monkeypatch.setattr(cli, "TlsExtractor", _FakeExtractor)
    return _FakeExtractor


def _isolated_subprocess_env(tmp_path: Path, **extra: str) -> dict[str, str]:
    env = {
        "HOME": str(tmp_path),
        "USERPROFILE": str(tmp_path),
        "XDG_CONFIG_HOME": str(tmp_path / "xdg"),
        "HERMES_TLS_EXTRACT_CONFIG": str(tmp_path / "no-config.yaml"),
    }
    if sys.platform == "win32":
        for key in ("SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "COMSPEC", "PATHEXT", "TEMP", "TMP"):
            val = os.environ.get(key)
            if val is not None:
                env[key] = val
    env.update(extra)
    return env


def test_module_help_and_run_cli_help(tmp_path: Path) -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "tls_extract", "--help"],
        capture_output=True,
        text=True,
        env=_isolated_subprocess_env(tmp_path),
        check=False,
    )
    assert proc.returncode == 0
    for cmd in ("fetch", "doctor", "profiles", "setup", "bench"):
        assert cmd in proc.stdout

    out, err = io.StringIO(), io.StringIO()
    code = cli.run_cli(["--help"], stdout=out, stderr=err)
    assert code == 0
    assert "fetch" in out.getvalue()
    assert err.getvalue() == ""


def test_main_handles_keyboard_interrupt(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(_argv: Any = None) -> int:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "run_cli", _boom)
    assert cli.main(["profiles"]) == 130


def test_profiles_text_json_and_family_filter(clean_env: dict[str, str]) -> None:
    out, err = io.StringIO(), io.StringIO()
    assert cli.run_cli(["profiles"], stdout=out, stderr=err, env=clean_env) == 0
    assert "Active Profile:" in out.getvalue()
    assert "Rolling Aliases:" in out.getvalue()
    assert "curl-impersonate=" in out.getvalue()
    assert err.getvalue() == ""

    out_json, err_json = io.StringIO(), io.StringIO()
    assert cli.run_cli(["profiles", "--json"], stdout=out_json, stderr=err_json, env=clean_env) == 0
    data = json.loads(out_json.getvalue())
    assert data["active_profile"]["alias"] == "chrome"
    assert len(data["escalation_chain"]) >= 1
    assert len(data["aliases"]) == 8
    assert len(data["targets"]) >= 1
    assert "curl_impersonate_target" in data["targets"][0]

    out_chrome, err_chrome = io.StringIO(), io.StringIO()
    assert (
        cli.run_cli(
            ["profiles", "--family", "chrome", "--json"],
            stdout=out_chrome,
            stderr=err_chrome,
            env=clean_env,
        )
        == 0
    )
    chrome_data = json.loads(out_chrome.getvalue())
    assert chrome_data["family_filter"] == "chrome"
    assert chrome_data["aliases"]
    assert all(entry["family"] == "chrome" for entry in chrome_data["aliases"])
    assert chrome_data["targets"]
    assert all(entry["family"] == "chrome" for entry in chrome_data["targets"])


def test_doctor_offline_redacts_secrets_and_makes_no_network_calls(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    def _no_network(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("doctor offline must never construct TlsExtractor")

    monkeypatch.setattr(cli, "TlsExtractor", _no_network)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        yaml.safe_dump({"proxy": "http://cfguser:cfgsecret@proxy.internal:3128", "profile": "chrome"}),
        encoding="utf-8",
    )
    env = {
        "HTTPS_PROXY": "http://alice:supersecret@proxy.example:8080",
        "NO_PROXY": "localhost,127.0.0.1",
        "SSL_CERT_FILE": "/etc/ssl/certs/ca-certificates.crt",
    }

    out, err = io.StringIO(), io.StringIO()
    code = cli.run_cli(["doctor", "--config", str(cfg_file), "--json"], stdout=out, stderr=err, env=env)
    assert code == 0
    raw = out.getvalue() + err.getvalue()
    assert "supersecret" not in raw
    assert "cfgsecret" not in raw

    report = json.loads(out.getvalue())
    assert report["ready"] is True
    assert report["config_exists"] is True
    assert report["config"]["proxy"] == "http://***:***@proxy.internal:3128"
    assert report["env_proxy_vars"]["HTTPS_PROXY"] == "http://***:***@proxy.example:8080"
    assert report["env_proxy_vars"]["NO_PROXY"] == "localhost,127.0.0.1"
    assert report["resolved_profile"]["alias"] == "chrome"
    assert report["escalation_chain"]
    assert report["curl_cffi"]["available"] is True
    assert report["plugin_manifest"]["present"] is True
    assert report["plugin_manifest"]["valid"] is True
    assert report["plugin_manifest"]["name"] == "hermes-tls-extract"
    for dep in (
        "trafilatura",
        "lxml",
        "markdownify",
        "pypdf",
        "pymupdf",
        "charset_normalizer",
        "pyyaml",
        "markupever",
        "ada_url",
    ):
        assert dep in report["dependencies"]

    out_text, err_text = io.StringIO(), io.StringIO()
    assert cli.run_cli(["doctor", "--config", str(cfg_file)], stdout=out_text, stderr=err_text, env=env) == 0
    assert "supersecret" not in out_text.getvalue()
    assert "Ready: yes" in out_text.getvalue()
    assert "Env Proxy/CA Vars:" in out_text.getvalue()


def test_doctor_offline_not_ready_when_configured_transport_missing(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(cli, "resolve_curl_impersonate_bin", lambda *a, **kw: None)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text("transport: curl_impersonate\n", encoding="utf-8")

    out, err = io.StringIO(), io.StringIO()
    code = cli.run_cli(["doctor", "--config", str(cfg_file), "--json"], stdout=out, stderr=err, env={})
    assert code == 1
    report = json.loads(out.getvalue())
    assert report["ready"] is False
    assert report["curl_impersonate"]["available"] is False


def test_doctor_offline_not_ready_when_all_transports_missing(
    monkeypatch: pytest.MonkeyPatch,
    clean_env: dict[str, str],
) -> None:
    monkeypatch.setattr(cli, "_check_curl_cffi", lambda: {"available": False, "version": None, "profile_count": 0})
    monkeypatch.setattr(cli, "resolve_curl_impersonate_bin", lambda *a, **kw: None)

    out, err = io.StringIO(), io.StringIO()
    code = cli.run_cli(["doctor", "--json"], stdout=out, stderr=err, env=clean_env)
    assert code == 1
    report = json.loads(out.getvalue())
    assert report["ready"] is False


@pytest.mark.parametrize("fenced", [False, True])
def test_doctor_live_parses_peet_payload(
    fake_extractor: type[_FakeExtractor],
    clean_env: dict[str, str],
    fenced: bool,
) -> None:
    peet = {
        "user_agent": "Mozilla/5.0 Chrome/146.0.0.0",
        "http_version": "h2",
        "tls": {"ja3_hash": "deadbeef1234", "ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1"},
        "http2": {"akamai_fingerprint_hash": "feedface5678"},
    }
    raw_json = json.dumps(peet)
    body = f"```json\n{raw_json}\n```" if fenced else raw_json

    def _handle_one(_ext: _FakeExtractor, call: dict[str, Any]) -> ExtractResult:
        assert call["mode"] == "raw"
        assert call["bypass_cache"] is True
        return _ok_result(
            call["url"],
            content=body,
            raw_content=body,
            method="json",
            http_version="h2",
            elapsed_ms=42.0,
        )

    fake_extractor.handler_one = _handle_one
    out, err = io.StringIO(), io.StringIO()
    code = cli.run_cli(["doctor", "--live", "--json"], stdout=out, stderr=err, env=clean_env)
    assert code == 0
    report = json.loads(out.getvalue())
    live = report["live"]
    assert live["ok"] is True
    assert live["ja3_hash"] == "deadbeef1234"
    assert live["ja4"] == "t13d1516h2_8daaf6152771_e5627efa2ab1"
    assert live["akamai_hash"] == "feedface5678"
    assert live["http_version"] == "h2"
    assert live["user_agent"] == "Mozilla/5.0 Chrome/146.0.0.0"
    assert live["status_code"] == 200
    assert live["profile"] == "chrome146"


def test_doctor_live_failure_redacts_error_and_exits_one(
    fake_extractor: type[_FakeExtractor],
    clean_env: dict[str, str],
) -> None:
    fake_extractor.handler_one = lambda _ext, call: _err_result(
        call["url"],
        "Upstream failed via http://bob:pwsecret@proxy.example:8080",
    )
    out, err = io.StringIO(), io.StringIO()
    code = cli.run_cli(["doctor", "--live", "--json"], stdout=out, stderr=err, env=clean_env)
    assert code == 1
    assert "pwsecret" not in out.getvalue()
    report = json.loads(out.getvalue())
    assert report["live"]["ok"] is False
    assert "***@proxy.example:8080" in report["live"]["error"]


def test_doctor_live_redacts_live_url_credentials(
    fake_extractor: type[_FakeExtractor],
    clean_env: dict[str, str],
    tmp_path: Path,
) -> None:
    live_url = "https://user:secret@example.com/api"
    fake_extractor.handler_one = lambda _ext, call: _err_result(
        call["url"],
        "Failed request to https://user:secret@example.com/api",
    )
    out, err = io.StringIO(), io.StringIO()
    code = cli.run_cli(
        ["doctor", "--live", "--live-url", live_url, "--json"],
        stdout=out,
        stderr=err,
        env=clean_env,
    )
    assert code == 1
    raw = out.getvalue() + err.getvalue()
    assert "user:secret" not in raw
    assert "secret" not in raw
    report = json.loads(out.getvalue())
    assert report["live"]["url"] == "https://***@example.com/api"

    bad_cfg = tmp_path / "bad.yaml"
    bad_cfg.write_text("max_concurrency: nope\n", encoding="utf-8")
    out_bad, err_bad = io.StringIO(), io.StringIO()
    code_bad = cli.run_cli(
        ["doctor", "--config", str(bad_cfg), "--live", "--live-url", live_url, "--json"],
        stdout=out_bad,
        stderr=err_bad,
        env=clean_env,
    )
    assert code_bad == 1
    assert "secret" not in (out_bad.getvalue() + err_bad.getvalue())
    bad_report = json.loads(out_bad.getvalue())
    assert bad_report["live"]["url"] == "https://***@example.com/api"


def test_cli_lazy_import_works_without_curl_cffi(tmp_path: Path) -> None:
    fake_bin = tmp_path / "bin" / "curl-impersonate"
    fake_bin.parent.mkdir(parents=True)
    fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    script = f"""
import io, json, sys
class _DenyCurlCffi:
    def find_spec(self, fullname, path, target=None):
        if fullname == "curl_cffi" or fullname.startswith("curl_cffi."):
            raise ModuleNotFoundError("No module named 'curl_cffi'")
        return None
sys.meta_path.insert(0, _DenyCurlCffi())
from tls_extract import cli
assert "curl_cffi" not in sys.modules
env = {{"HOME": {str(tmp_path)!r}, "PATH": ""}}
out_doc, err_doc = io.StringIO(), io.StringIO()
rc_doc = cli.run_cli(["doctor", "--json"], stdout=out_doc, stderr=err_doc, env=env)
doc = json.loads(out_doc.getvalue())
assert rc_doc == 1, (rc_doc, err_doc.getvalue())
assert doc["curl_cffi"]["available"] is False
assert doc["ready"] is False
assert "curl_cffi" not in sys.modules

# With a valid curl-impersonate binary: curl_cffi -> not ready (1), auto/curl_impersonate -> ready (0).
bin_path = {str(fake_bin)!r}
for transport, expected_rc, expected_ready in (
    ("curl_cffi", 1, False),
    ("auto", 0, True),
    ("curl_impersonate", 0, True),
):
    out_t, err_t = io.StringIO(), io.StringIO()
    env_t = {{
        "HOME": {str(tmp_path)!r},
        "PATH": "",
        "HERMES_TLS_EXTRACT_TRANSPORT": transport,
        "HERMES_TLS_EXTRACT_CURL_BIN": bin_path,
    }}
    rc_t = cli.run_cli(["doctor", "--json"], stdout=out_t, stderr=err_t, env=env_t)
    doc_t = json.loads(out_t.getvalue())
    assert rc_t == expected_rc, (transport, rc_t, doc_t)
    assert doc_t["ready"] is expected_ready, (transport, doc_t)
    assert doc_t["curl_impersonate"]["available"] is True
    assert "curl_cffi" not in sys.modules

out_prof, err_prof = io.StringIO(), io.StringIO()
rc_prof = cli.run_cli(["profiles", "--json"], stdout=out_prof, stderr=err_prof, env=env)
assert rc_prof == 0, (rc_prof, err_prof.getvalue())
prof = json.loads(out_prof.getvalue())
assert prof["targets"]
assert "curl_cffi" not in sys.modules
"""
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        env=_isolated_subprocess_env(tmp_path, PATH=""),
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"


def test_doctor_broken_curl_cffi_import_reports_not_ready(tmp_path: Path) -> None:
    script = f"""
import importlib.machinery, io, json, sys
class _BrokenLoader:
    def create_module(self, spec):
        return None
    def exec_module(self, module):
        raise ImportError("libcurl shared library missing")
class _BrokenFinder:
    def find_spec(self, fullname, path, target=None):
        if fullname == "curl_cffi":
            return importlib.machinery.ModuleSpec(fullname, _BrokenLoader(), is_package=True)
        return None
sys.meta_path.insert(0, _BrokenFinder())
from tls_extract import cli
for transport in ("auto", "curl_cffi"):
    out, err = io.StringIO(), io.StringIO()
    env = {{
        "HOME": {str(tmp_path)!r},
        "USERPROFILE": {str(tmp_path)!r},
        "XDG_CONFIG_HOME": {str(tmp_path / "xdg")!r},
        "HERMES_TLS_EXTRACT_CONFIG": {str(tmp_path / "no-config.yaml")!r},
        "PATH": "",
        "HERMES_TLS_EXTRACT_TRANSPORT": transport,
    }}
    rc = cli.run_cli(["doctor", "--json"], stdout=out, stderr=err, env=env)
    report = json.loads(out.getvalue())
    assert rc == 1, (transport, rc, report)
    assert report["ready"] is False, (transport, report)
    assert report["curl_cffi"]["available"] is False, (transport, report)
    assert "libcurl shared library missing" in report["curl_cffi"]["error"]
"""
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        env=_isolated_subprocess_env(tmp_path, PATH=""),
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"


def test_fetch_and_bench_runtime_errors_return_one_redacted(
    monkeypatch: pytest.MonkeyPatch,
    clean_env: dict[str, str],
) -> None:
    class _BrokenExtractor:
        def __init__(self, config: ExtractConfig | None = None, **kwargs: Any) -> None:
            _ = (config, kwargs)

        async def __aenter__(self) -> Self:
            raise RuntimeError("Missing transport via http://bob:pwsecret@proxy.example:8080")

        async def __aexit__(self, *exc_info: object) -> None:
            return None

    monkeypatch.setattr(cli, "TlsExtractor", _BrokenExtractor)

    for argv in (["fetch", "https://example.com"], ["bench", "https://example.com", "--runs", "1"]):
        out, err = io.StringIO(), io.StringIO()
        code = cli.run_cli(argv, stdout=out, stderr=err, env=clean_env)
        assert code == 1
        err_text = err.getvalue()
        assert "pwsecret" not in err_text
        assert "Traceback" not in err_text
        assert "***@proxy.example:8080" in err_text


def test_fetch_single_multi_json_markdown_and_out_file(
    fake_extractor: type[_FakeExtractor],
    clean_env: dict[str, str],
    tmp_path: Path,
) -> None:
    out_md, err_md = io.StringIO(), io.StringIO()
    code = cli.run_cli(
        [
            "fetch",
            "https://example.com/a",
            "https://example.com/b",
            "--mode",
            "article",
            "--profile",
            "firefox",
            "--transport",
            "curl_cffi",
            "--timeout",
            "12.5",
            "--max-concurrency",
            "4",
            "--max-per-host",
            "1",
            "--max-retries",
            "1",
            "--http3",
            "--no-verify-tls",
            "--no-spa-rescue",
            "--no-pdf",
            "--no-fast-paths",
            "--bypass-cache",
            "--header",
            "X-Test: one",
            "--header",
            "Accept: text/html",
        ],
        stdout=out_md,
        stderr=err_md,
        env=clean_env,
    )
    assert code == 0
    assert err_md.getvalue() == ""
    md = out_md.getvalue()
    assert "# Example Title" in md
    assert "https://example.com/a" in md
    assert "https://example.com/b" in md
    assert "\n---\n" in md

    inst = fake_extractor.instances[-1]
    assert inst.config is not None
    assert inst.config.profile == "firefox"
    assert inst.config.transport == "curl_cffi"
    assert inst.config.total_timeout_s == 12.5
    assert inst.config.max_concurrency == 4
    assert inst.config.max_per_host == 1
    assert inst.config.max_retries == 1
    assert inst.config.http3 is True
    assert inst.config.verify_tls is False
    assert inst.config.enable_spa_rescue is False
    assert inst.config.enable_pdf is False
    assert inst.config.enable_site_fast_paths is False
    assert inst.config.allow_private_urls is False
    assert inst.many_calls[0]["mode"] == "article"
    assert inst.many_calls[0]["bypass_cache"] is True
    assert inst.many_calls[0]["extra_headers"] == [("X-Test", "one"), ("Accept", "text/html")]

    out_file = tmp_path / "nested" / "result.json"
    out_json, err_json = io.StringIO(), io.StringIO()
    code_json = cli.run_cli(
        ["fetch", "https://example.com/c", "--json", "--out", str(out_file)],
        stdout=out_json,
        stderr=err_json,
        env=clean_env,
    )
    assert code_json == 0
    assert out_json.getvalue() == ""
    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["summary"]["total"] == 1
    assert payload["summary"]["succeeded"] == 1
    assert payload["summary"]["failed"] == 0
    assert payload["results"][0]["url"] == "https://example.com/c"


def test_fetch_allow_private_default_false_vs_explicit_true(
    fake_extractor: type[_FakeExtractor],
) -> None:
    env_with_private = {"HERMES_TLS_EXTRACT_ALLOW_PRIVATE_URLS": "true"}

    out1, err1 = io.StringIO(), io.StringIO()
    assert cli.run_cli(["fetch", "http://127.0.0.1:8080"], stdout=out1, stderr=err1, env=env_with_private) == 0
    assert fake_extractor.instances[-1].config is not None
    assert fake_extractor.instances[-1].config.allow_private_urls is False

    out2, err2 = io.StringIO(), io.StringIO()
    assert (
        cli.run_cli(
            ["fetch", "http://127.0.0.1:8080", "--allow-private"],
            stdout=out2,
            stderr=err2,
            env=env_with_private,
        )
        == 0
    )
    assert fake_extractor.instances[-1].config is not None
    assert fake_extractor.instances[-1].config.allow_private_urls is True


def test_fetch_errors_bad_header_and_invalid_proxy_redaction(
    fake_extractor: type[_FakeExtractor],
    clean_env: dict[str, str],
) -> None:
    out_hdr, err_hdr = io.StringIO(), io.StringIO()
    code_hdr = cli.run_cli(
        ["fetch", "https://example.com", "--header", "Authorization Bearer leakme"],
        stdout=out_hdr,
        stderr=err_hdr,
        env=clean_env,
    )
    assert code_hdr == 2
    assert "leakme" not in (out_hdr.getvalue() + err_hdr.getvalue())

    out_ctl, err_ctl = io.StringIO(), io.StringIO()
    code_ctl = cli.run_cli(
        ["fetch", "https://example.com", "--header", "X-Bad: val\r\nInjected: 1"],
        stdout=out_ctl,
        stderr=err_ctl,
        env=clean_env,
    )
    assert code_ctl == 2

    out_proxy, err_proxy = io.StringIO(), io.StringIO()
    code_proxy = cli.run_cli(
        ["fetch", "https://example.com", "--proxy", "http://alice:supersecret@badproxy"],
        stdout=out_proxy,
        stderr=err_proxy,
        env=clean_env,
    )
    assert code_proxy == 2
    assert "supersecret" not in (out_proxy.getvalue() + err_proxy.getvalue())

    fake_extractor.handler_many = lambda _ext, call: [
        _ok_result(call["urls"][0]),
        _err_result(call["urls"][1], "Proxy fail http://bob:pwsecret@proxy.example:8080"),
    ]
    out_fail, err_fail = io.StringIO(), io.StringIO()
    code_fail = cli.run_cli(
        ["fetch", "https://example.com/ok", "https://example.com/bad", "--json"],
        stdout=out_fail,
        stderr=err_fail,
        env=clean_env,
    )
    assert code_fail == 1
    assert "pwsecret" not in (out_fail.getvalue() + err_fail.getvalue())
    parsed = json.loads(out_fail.getvalue())
    assert parsed["summary"]["succeeded"] == 1
    assert parsed["summary"]["failed"] == 1
    assert "***@proxy.example:8080" in parsed["results"][1]["error"]


def test_setup_preview_dry_run_and_atomic_writes(
    monkeypatch: pytest.MonkeyPatch,
    clean_env: dict[str, str],
    tmp_path: Path,
) -> None:
    hermes_home = tmp_path / "hermes"
    hermes_cfg = hermes_home / "config.yaml"
    custom_hermes_cfg = tmp_path / "other-hermes" / "config.yaml"
    standalone_cfg = tmp_path / "standalone" / "tls" / "config.yaml"
    hermes_cfg.parent.mkdir(parents=True)
    hermes_cfg.write_text(
        yaml.safe_dump(
            {
                "model": "gpt-test",
                "web": {"search_backend": "searxng", "extract_backend": "default"},
                "plugins": {
                    "entries": {
                        "other-plugin": {"enabled": True},
                        "hermes-tls-extract": {"enabled": True, "settings": {"keep_me": "yes"}},
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    env = {**clean_env, "HERMES_HOME": str(hermes_home)}

    out_prev, err_prev = io.StringIO(), io.StringIO()
    code_prev = cli.run_cli(
        [
            "setup",
            "--profile",
            "firefox",
            "--proxy",
            "http://alice:supersecret@proxy.example:8080",
            "--hermes-config",
            str(hermes_cfg),
            "--config",
            str(standalone_cfg),
            "--write-hermes",
            "--write-standalone",
            "--dry-run",
            "--json",
        ],
        stdout=out_prev,
        stderr=err_prev,
        env=env,
    )
    assert code_prev == 0
    assert "supersecret" not in (out_prev.getvalue() + err_prev.getvalue())
    assert not standalone_cfg.exists()
    assert yaml.safe_load(hermes_cfg.read_text(encoding="utf-8"))["web"]["extract_backend"] == "default"
    preview = json.loads(out_prev.getvalue())
    assert preview["dry_run"] is True
    assert preview["wrote_hermes"] is False
    assert preview["wrote_hermes_secrets"] is False
    assert preview["pending_hermes_secrets"] == ["HERMES_TLS_EXTRACT_PROXY"]
    assert preview["wrote_standalone"] is False
    hermes_preview_settings = preview["hermes_snippet"]["plugins"]["entries"]["hermes-tls-extract"]["settings"]
    assert "proxy" not in hermes_preview_settings
    assert "fallback_proxy" not in hermes_preview_settings
    assert preview["hermes_secret_env"]["HERMES_TLS_EXTRACT_PROXY"] == "http://***:***@proxy.example:8080"
    assert preview["standalone_snippet"]["proxy"] == "http://***:***@proxy.example:8080"

    # (a) Active Hermes home with save_env_values writer: secrets go to writer, NEVER config.yaml.
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))
    saved_batches: list[dict[str, str]] = []
    fake_pkg = types.ModuleType("hermes_cli")
    fake_wizard = types.ModuleType("hermes_cli.gateway_setup_wizard")
    fake_wizard.save_env_values = lambda vals: saved_batches.append(dict(vals))  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "hermes_cli", fake_pkg)
    monkeypatch.setitem(sys.modules, "hermes_cli.gateway_setup_wizard", fake_wizard)

    out_write, err_write = io.StringIO(), io.StringIO()
    code_write = cli.run_cli(
        [
            "setup",
            "--profile",
            "firefox",
            "--transport",
            "curl_cffi",
            "--proxy",
            "http://alice:supersecret@proxy.example:8080",
            "--fallback-proxy",
            "http://bob:fallsecret@fb.example:8081",
            "--http3",
            "--config",
            str(standalone_cfg),
            "--write-hermes",
            "--write-standalone",
            "--json",
        ],
        stdout=out_write,
        stderr=err_write,
        env=env,
    )
    assert code_write == 0
    raw_write = out_write.getvalue() + err_write.getvalue()
    assert "supersecret" not in raw_write
    assert "fallsecret" not in raw_write
    write_report = json.loads(out_write.getvalue())
    assert write_report["wrote_hermes"] is True
    assert write_report["wrote_hermes_secrets"] is True
    assert write_report["pending_hermes_secrets"] == []
    assert saved_batches == [
        {
            "HERMES_TLS_EXTRACT_PROXY": "http://alice:supersecret@proxy.example:8080",
            "HERMES_TLS_EXTRACT_FALLBACK_PROXY": "http://bob:fallsecret@fb.example:8081",
        }
    ]

    updated_hermes = yaml.safe_load(hermes_cfg.read_text(encoding="utf-8"))
    assert updated_hermes["model"] == "gpt-test"
    assert updated_hermes["web"]["search_backend"] == "searxng"
    assert updated_hermes["web"]["extract_backend"] == "tls-extract"
    assert updated_hermes["plugins"]["entries"]["other-plugin"] == {"enabled": True}
    plugin_entry = updated_hermes["plugins"]["entries"]["hermes-tls-extract"]
    assert plugin_entry["enabled"] is True
    plugin_settings = plugin_entry["settings"]
    assert plugin_settings["keep_me"] == "yes"
    assert plugin_settings["profile"] == "firefox"
    assert plugin_settings["http3"] is True
    assert "proxy" not in plugin_settings
    assert "fallback_proxy" not in plugin_settings
    assert "supersecret" not in hermes_cfg.read_text(encoding="utf-8")
    assert "fallsecret" not in hermes_cfg.read_text(encoding="utf-8")

    standalone_data = yaml.safe_load(standalone_cfg.read_text(encoding="utf-8"))
    assert standalone_data["profile"] == "firefox"
    assert standalone_data["transport"] == "curl_cffi"
    assert standalone_data["proxy"] == "http://alice:supersecret@proxy.example:8080"
    assert standalone_data["fallback_proxy"] == "http://bob:fallsecret@fb.example:8081"
    if os.name != "nt":
        assert stat.S_IMODE(standalone_cfg.stat().st_mode) == 0o600

    # (a2) Fallback to hermes_cli.config.save_env_value when save_env_values is unavailable.
    saved_singles: list[tuple[str, str]] = []
    fake_cfg_mod = types.ModuleType("hermes_cli.config")
    fake_cfg_mod.save_env_value = lambda k, v: saved_singles.append((k, v))  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "hermes_cli.gateway_setup_wizard", None)
    monkeypatch.setitem(sys.modules, "hermes_cli.config", fake_cfg_mod)
    out_fb, err_fb = io.StringIO(), io.StringIO()
    code_fb = cli.run_cli(
        [
            "setup",
            "--proxy",
            "http://carol:fbpw@proxy.example:8080",
            "--write-hermes",
            "--json",
        ],
        stdout=out_fb,
        stderr=err_fb,
        env=env,
    )
    assert code_fb == 0
    assert "fbpw" not in (out_fb.getvalue() + err_fb.getvalue())
    fb_report = json.loads(out_fb.getvalue())
    assert fb_report["wrote_hermes_secrets"] is True
    assert saved_singles == [("HERMES_TLS_EXTRACT_PROXY", "http://carol:fbpw@proxy.example:8080")]
    assert "proxy" not in yaml.safe_load(hermes_cfg.read_text(encoding="utf-8"))["plugins"]["entries"][
        "hermes-tls-extract"
    ]["settings"]

    # (b) Injected env["HERMES_HOME"] != active process HERMES_HOME (no --hermes-config): must NOT call writer.
    alt_hermes_home = tmp_path / "alt-hermes"
    saved_singles.clear()
    out_alt, err_alt = io.StringIO(), io.StringIO()
    code_alt = cli.run_cli(
        [
            "setup",
            "--write-hermes",
            "--proxy",
            "http://eve:altsecret@proxy.example:8080",
            "--json",
        ],
        stdout=out_alt,
        stderr=err_alt,
        env={**clean_env, "HERMES_HOME": str(alt_hermes_home)},
    )
    assert code_alt == 0
    assert saved_singles == []
    assert "altsecret" not in (out_alt.getvalue() + err_alt.getvalue())
    alt_report = json.loads(out_alt.getvalue())
    assert alt_report["wrote_hermes"] is True
    assert alt_report["wrote_hermes_secrets"] is False
    assert alt_report["pending_hermes_secrets"] == ["HERMES_TLS_EXTRACT_PROXY"]
    assert "altsecret" not in (alt_hermes_home / "config.yaml").read_text(encoding="utf-8")

    # (c) No Hermes env writer and custom --hermes-config: reports pending secrets without leaking.
    monkeypatch.setitem(sys.modules, "hermes_cli.config", None)
    out_no_writer, err_no_writer = io.StringIO(), io.StringIO()
    code_no_writer = cli.run_cli(
        [
            "setup",
            "--proxy",
            "http://dave:nowriterpw@proxy.example:8080",
            "--hermes-config",
            str(custom_hermes_cfg),
            "--write-hermes",
        ],
        stdout=out_no_writer,
        stderr=err_no_writer,
        env=env,
    )
    assert code_no_writer == 0
    text_no_writer = out_no_writer.getvalue() + err_no_writer.getvalue()
    assert "nowriterpw" not in text_no_writer
    assert "hermes plugins config hermes-tls-extract" in text_no_writer
    assert "HERMES_TLS_EXTRACT_PROXY" in text_no_writer
    assert "nowriterpw" not in custom_hermes_cfg.read_text(encoding="utf-8")
    assert yaml.safe_load(custom_hermes_cfg.read_text(encoding="utf-8")) == {
        "web": {"extract_backend": "tls-extract"}
    }


def test_doctor_missing_required_dependency_vs_optional_pymupdf(tmp_path: Path) -> None:
    script_missing_pypdf = f"""
import io, json, sys
sys.modules["pypdf"] = None
from tls_extract import cli
out, err = io.StringIO(), io.StringIO()
rc = cli.run_cli(["doctor", "--json"], stdout=out, stderr=err, env={{"HOME": {str(tmp_path)!r}}})
report = json.loads(out.getvalue())
assert rc == 1, (rc, report)
assert report["ready"] is False, report
assert report["dependencies"]["pypdf"]["available"] is False
assert "pypdf" in report["missing_required_dependencies"]
assert report["dependencies"]["beautifulsoup4"]["available"] is True
"""
    proc_req = subprocess.run(
        [sys.executable, "-c", script_missing_pypdf],
        capture_output=True,
        text=True,
        env=_isolated_subprocess_env(tmp_path),
        check=False,
    )
    assert proc_req.returncode == 0, f"stdout={proc_req.stdout}\nstderr={proc_req.stderr}"

    script_missing_fitz = f"""
import io, json, sys
sys.modules["fitz"] = None
from tls_extract import cli
out, err = io.StringIO(), io.StringIO()
rc = cli.run_cli(["doctor", "--json"], stdout=out, stderr=err, env={{"HOME": {str(tmp_path)!r}}})
report = json.loads(out.getvalue())
assert rc == 0, (rc, report)
assert report["ready"] is True, report
assert report["dependencies"]["pymupdf"]["available"] is False
assert report["missing_required_dependencies"] == []
"""
    proc_opt = subprocess.run(
        [sys.executable, "-c", script_missing_fitz],
        capture_output=True,
        text=True,
        env=_isolated_subprocess_env(tmp_path),
        check=False,
    )
    assert proc_opt.returncode == 0, f"stdout={proc_opt.stdout}\nstderr={proc_opt.stderr}"


def test_setup_redacts_domain_rules_proxy_and_headers(
    clean_env: dict[str, str],
    tmp_path: Path,
) -> None:
    standalone_cfg = tmp_path / "standalone-rules.yaml"
    standalone_cfg.write_text(
        yaml.safe_dump(
            {
                "profile": "chrome",
                "domain_rules": [
                    {
                        "pattern": "a.example",
                        "proxy": "http://u1:rulesecret1@proxy.example:8080",
                        "headers": {"Authorization": "Bearer hdrsecret1", "X-Ok": "visible"},
                    },
                    {
                        "pattern": "b.example",
                        "headers": [["Cookie", "sid=hdrsecret2"], ["X-Plain", "ok"]],
                    },
                    {
                        "pattern": "c.example",
                        "headers": [{"name": "X-Api-Key", "value": "hdrsecret3"}],
                    },
                    {
                        "pattern": "d.example",
                        "headers": ["Proxy-Authorization: Basic hdrsecret4"],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    for extra_args in (["--dry-run", "--json"], ["--dry-run"], ["--json"]):
        out, err = io.StringIO(), io.StringIO()
        code = cli.run_cli(
            ["setup", "--config", str(standalone_cfg), "--write-standalone", *extra_args],
            stdout=out,
            stderr=err,
            env=clean_env,
        )
        assert code == 0
        combined = out.getvalue() + err.getvalue()
        for leak in ("rulesecret1", "hdrsecret1", "hdrsecret2", "hdrsecret3", "hdrsecret4"):
            assert leak not in combined
        assert "visible" in combined
        assert "http://***:***@proxy.example:8080" in combined

    if os.name != "nt":
        assert stat.S_IMODE(standalone_cfg.stat().st_mode) == 0o600


def test_setup_rejects_same_hermes_and_standalone_path(
    monkeypatch: pytest.MonkeyPatch,
    clean_env: dict[str, str],
    tmp_path: Path,
) -> None:
    target = tmp_path / "shared" / "config.yaml"
    target.parent.mkdir(parents=True)
    target.write_text("web:\n  search_backend: searxng\n", encoding="utf-8")
    monkeypatch.setenv("HERMES_HOME", str(target.parent))

    saved_calls: list[Any] = []
    fake_pkg = types.ModuleType("hermes_cli")
    fake_wizard = types.ModuleType("hermes_cli.gateway_setup_wizard")
    fake_wizard.save_env_values = lambda vals: saved_calls.append(dict(vals))  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "hermes_cli", fake_pkg)
    monkeypatch.setitem(sys.modules, "hermes_cli.gateway_setup_wizard", fake_wizard)

    # Conflict via explicit --config
    out1, err1 = io.StringIO(), io.StringIO()
    code1 = cli.run_cli(
        [
            "setup",
            "--hermes-config",
            str(target),
            "--config",
            str(target),
            "--proxy",
            "http://alice:pwsecret@proxy.example:8080",
            "--write-hermes",
            "--write-standalone",
        ],
        stdout=out1,
        stderr=err1,
        env=clean_env,
    )
    assert code1 == 2
    assert "cannot target the same file" in err1.getvalue()
    assert saved_calls == []
    assert target.read_text(encoding="utf-8") == "web:\n  search_backend: searxng\n"

    # Conflict via HERMES_TLS_EXTRACT_CONFIG
    out2, err2 = io.StringIO(), io.StringIO()
    code2 = cli.run_cli(
        [
            "setup",
            "--proxy",
            "http://alice:pwsecret@proxy.example:8080",
            "--write-hermes",
            "--write-standalone",
        ],
        stdout=out2,
        stderr=err2,
        env={
            **clean_env,
            "HERMES_HOME": str(target.parent),
            "HERMES_TLS_EXTRACT_CONFIG": str(target),
        },
    )
    assert code2 == 2
    assert "cannot target the same file" in err2.getvalue()
    assert saved_calls == []
    assert target.read_text(encoding="utf-8") == "web:\n  search_backend: searxng\n"


def test_setup_write_standalone_json_handles_yaml_date(
    clean_env: dict[str, str],
    tmp_path: Path,
) -> None:
    standalone_cfg = tmp_path / "standalone-date.yaml"
    standalone_cfg.write_text("profile: firefox\nlast_update: 2026-01-02\n", encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    code = cli.run_cli(
        ["setup", "--config", str(standalone_cfg), "--write-standalone", "--json"],
        stdout=out,
        stderr=err,
        env=clean_env,
    )
    assert code == 0, err.getvalue()
    payload = json.loads(out.getvalue())
    assert payload["standalone_snippet"]["last_update"] == "2026-01-02"
    on_disk = yaml.safe_load(standalone_cfg.read_text(encoding="utf-8"))
    assert on_disk["last_update"] == datetime.date(2026, 1, 2)


@pytest.mark.parametrize(
    ("anchor_body", "secret_markers", "expected_redacted"),
    [
        (
            "  Authorization: Bearer anchorsecret_map\n  X-Ok: visible\n",
            ("anchorsecret_map",),
            {"Authorization": "***", "X-Ok": "visible"},
        ),
        (
            "  - [Authorization, Bearer anchorsecret_pair]\n  - [X-Ok, visible]\n",
            ("anchorsecret_pair",),
            [["Authorization", "***"], ["X-Ok", "visible"]],
        ),
        (
            "  - name: Authorization\n    value: Bearer anchorsecret_nv\n  - name: X-Ok\n    value: visible\n",
            ("anchorsecret_nv",),
            [{"name": "Authorization", "value": "***"}, {"name": "X-Ok", "value": "visible"}],
        ),
        (
            '  - "Authorization: Bearer anchorsecret_str"\n  - "X-Ok: visible"\n',
            ("anchorsecret_str",),
            ["Authorization: ***", "X-Ok: visible"],
        ),
    ],
)
def test_setup_redacts_yaml_anchor_shared_block(
    clean_env: dict[str, str],
    tmp_path: Path,
    anchor_body: str,
    secret_markers: tuple[str, ...],
    expected_redacted: Any,
) -> None:
    standalone_cfg = tmp_path / "standalone-anchor.yaml"
    standalone_cfg.write_text(
        (
            "profile: chrome\n"
            "x-shared: &shared\n"
            f"{anchor_body}"
            "domain_rules:\n"
            "  - pattern: a.example\n"
            "    headers: *shared\n"
        ),
        encoding="utf-8",
    )
    loaded = yaml.safe_load(standalone_cfg.read_text(encoding="utf-8"))
    assert cli._standalone_has_secrets(loaded) is True

    for extra_args in (["--dry-run"], ["--dry-run", "--json"], ["--json"]):
        out, err = io.StringIO(), io.StringIO()
        code = cli.run_cli(
            ["setup", "--config", str(standalone_cfg), "--write-standalone", *extra_args],
            stdout=out,
            stderr=err,
            env=clean_env,
        )
        assert code == 0, err.getvalue()
        combined = out.getvalue() + err.getvalue()
        for marker in secret_markers:
            assert marker not in combined
        assert "***" in combined
        if "--json" in extra_args:
            payload = json.loads(out.getvalue())
            snippet = payload["standalone_snippet"]
            assert snippet["x-shared"] == expected_redacted
            assert snippet["domain_rules"][0]["headers"] == snippet["x-shared"]
            assert "***" in payload["standalone_yaml"]
    if os.name != "nt":
        assert stat.S_IMODE(standalone_cfg.stat().st_mode) == 0o600


def test_setup_redacts_yaml_merge_anchor_with_proxy_and_url_creds(
    clean_env: dict[str, str],
    tmp_path: Path,
) -> None:
    standalone_cfg = tmp_path / "standalone-merge-anchor.yaml"
    standalone_cfg.write_text(
        (
            "profile: chrome\n"
            "x-shared: &shared\n"
            "  Authorization: Bearer mergesecret1\n"
            "  proxy: http://u:mergesecret2@proxy.example:1234\n"
            "  note: https://u2:mergesecret3@note.example/path\n"
            "domain_rules:\n"
            "  - pattern: a.example\n"
            "    <<: *shared\n"
        ),
        encoding="utf-8",
    )
    out, err = io.StringIO(), io.StringIO()
    code = cli.run_cli(
        ["setup", "--config", str(standalone_cfg), "--write-standalone", "--json"],
        stdout=out,
        stderr=err,
        env=clean_env,
    )
    assert code == 0, err.getvalue()
    combined = out.getvalue() + err.getvalue()
    for leak in ("mergesecret1", "mergesecret2", "mergesecret3"):
        assert leak not in combined
    assert "http://***:***@proxy.example:1234" in combined
    assert "https://***@note.example/path" in combined
    if os.name != "nt":
        assert stat.S_IMODE(standalone_cfg.stat().st_mode) == 0o600


def test_setup_redacts_scalar_yaml_anchors_for_headers_and_proxy(
    clean_env: dict[str, str],
    tmp_path: Path,
) -> None:
    from tls_extract.config import load_config

    standalone_cfg = tmp_path / "standalone-scalar-anchors.yaml"
    standalone_cfg.write_text(
        (
            "profile: chrome\n"
            "max_retries: 0\n"
            'x-tok: &tok "Bearer SCALAR_SECRET_MARK"\n'
            'x-pair-tok: &ptok "Bearer PAIR_SECRET_MARK"\n'
            'x-px: &px "http://user:PROXY_PASS_MARK@proxy.example:1234"\n'
            "domain_rules:\n"
            "  - pattern: example.org\n"
            "    proxy: *px\n"
            "    headers:\n"
            "      Authorization: *tok\n"
            "  - pattern: pair.example.org\n"
            "    headers:\n"
            "      - [Authorization, *ptok]\n"
        ),
        encoding="utf-8",
    )
    loaded_cfg = load_config(config_path=standalone_cfg, env=clean_env)
    assert loaded_cfg.domain_rules[0].proxy == "http://user:PROXY_PASS_MARK@proxy.example:1234"
    loaded_raw = yaml.safe_load(standalone_cfg.read_text(encoding="utf-8"))
    assert cli._standalone_has_secrets(loaded_raw) is True

    out, err = io.StringIO(), io.StringIO()
    code = cli.run_cli(
        ["setup", "--config", str(standalone_cfg), "--write-standalone", "--json"],
        stdout=out,
        stderr=err,
        env=clean_env,
    )
    assert code == 0, err.getvalue()
    combined = out.getvalue() + err.getvalue()
    for leak in ("SCALAR_SECRET_MARK", "PAIR_SECRET_MARK", "PROXY_PASS_MARK"):
        assert leak not in combined
    payload = json.loads(out.getvalue())
    snippet = payload["standalone_snippet"]
    assert snippet["profile"] == "chrome"
    assert snippet["max_retries"] == 0
    assert snippet["x-tok"] == "***"
    assert snippet["x-pair-tok"] == "***"
    assert snippet["x-px"] == "http://***:***@proxy.example:1234"
    assert snippet["domain_rules"][0]["proxy"] == "http://***:***@proxy.example:1234"
    assert snippet["domain_rules"][0]["headers"]["Authorization"] == "***"
    assert snippet["domain_rules"][1]["headers"] == [["Authorization", "***"]]
    assert "SCALAR_SECRET_MARK" not in payload["standalone_yaml"]
    assert "PAIR_SECRET_MARK" not in payload["standalone_yaml"]
    assert "PROXY_PASS_MARK" not in payload["standalone_yaml"]

    # Round-trip reload: yaml.safe_dump() expands scalar anchors into distinct str objects.
    for dry_flags in (["--dry-run"], ["--dry-run", "--json"]):
        out2, err2 = io.StringIO(), io.StringIO()
        code2 = cli.run_cli(
            ["setup", "--config", str(standalone_cfg), "--write-standalone", *dry_flags],
            stdout=out2,
            stderr=err2,
            env=clean_env,
        )
        assert code2 == 0, err2.getvalue()
        combined2 = out2.getvalue() + err2.getvalue()
        for leak in ("SCALAR_SECRET_MARK", "PAIR_SECRET_MARK", "PROXY_PASS_MARK"):
            assert leak not in combined2
        if "--json" in dry_flags:
            payload2 = json.loads(out2.getvalue())
            snippet2 = payload2["standalone_snippet"]
            assert snippet2["profile"] == "chrome"
            assert snippet2["max_retries"] == 0
            assert snippet2["x-tok"] == "***"
            assert snippet2["x-pair-tok"] == "***"
            assert snippet2["x-px"] == "http://***:***@proxy.example:1234"
            assert snippet2["domain_rules"][0]["headers"]["Authorization"] == "***"
            assert snippet2["domain_rules"][1]["headers"] == [["Authorization", "***"]]


def test_doctor_redacts_domain_rule_headers_in_text_and_json(
    clean_env: dict[str, str],
    tmp_path: Path,
) -> None:
    cfg_file = tmp_path / "doctor-headers.yaml"
    cfg_file.write_text(
        (
            "profile: chrome\n"
            "domain_rules:\n"
            "  - pattern: example.org\n"
            "    headers:\n"
            '      Authorization: &tok "Bearer authsecret"\n'
            "      X-Same-Rule: *tok\n"
            '      Referer: "https://user:refsecret@example.com/path"\n'
            "      X-Ok: plain\n"
            "  - pattern: other.example.org\n"
            "    headers:\n"
            "      X-Cross-Rule: *tok\n"
            "      X-Distinct: visible\n"
        ),
        encoding="utf-8",
    )

    out_json, err_json = io.StringIO(), io.StringIO()
    rc_json = cli.run_cli(
        ["doctor", "--config", str(cfg_file), "--json"],
        stdout=out_json,
        stderr=err_json,
        env=clean_env,
    )
    assert rc_json == 0, err_json.getvalue()
    raw_json = out_json.getvalue() + err_json.getvalue()
    assert "authsecret" not in raw_json
    assert "refsecret" not in raw_json
    report = json.loads(out_json.getvalue())
    assert report["config"]["domain_rules"][0]["headers"] == [
        {"name": "Authorization", "value": "***"},
        {"name": "X-Same-Rule", "value": "***"},
        {"name": "Referer", "value": "https://***@example.com/path"},
        {"name": "X-Ok", "value": "plain"},
    ]
    assert report["config"]["domain_rules"][1]["headers"] == [
        {"name": "X-Cross-Rule", "value": "***"},
        {"name": "X-Distinct", "value": "visible"},
    ]

    out_text, err_text = io.StringIO(), io.StringIO()
    rc_text = cli.run_cli(
        ["doctor", "--config", str(cfg_file)],
        stdout=out_text,
        stderr=err_text,
        env=clean_env,
    )
    assert rc_text == 0, err_text.getvalue()
    raw_text = out_text.getvalue() + err_text.getvalue()
    assert "authsecret" not in raw_text
    assert "refsecret" not in raw_text


def test_setup_write_standalone_json_handles_non_finite_floats(
    clean_env: dict[str, str],
    tmp_path: Path,
) -> None:
    standalone_cfg = tmp_path / "standalone-nonfinite.yaml"
    standalone_cfg.write_text("profile: firefox\na: .nan\nb: .inf\nc: -.inf\n", encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    code = cli.run_cli(
        ["setup", "--config", str(standalone_cfg), "--write-standalone", "--json"],
        stdout=out,
        stderr=err,
        env=clean_env,
    )
    assert code == 0, err.getvalue()

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"Non-standard JSON constant emitted: {token}")

    payload = json.loads(out.getvalue(), parse_constant=_reject_constant)
    assert payload["standalone_snippet"]["a"] == "nan"
    assert payload["standalone_snippet"]["b"] == "inf"
    assert payload["standalone_snippet"]["c"] == "-inf"
    on_disk = yaml.safe_load(standalone_cfg.read_text(encoding="utf-8"))
    assert math.isnan(on_disk["a"])
    assert math.isinf(on_disk["b"]) and on_disk["b"] > 0
    assert math.isinf(on_disk["c"]) and on_disk["c"] < 0


def test_setup_write_standalone_rejects_cyclic_yaml(
    clean_env: dict[str, str],
    tmp_path: Path,
) -> None:
    standalone_cfg = tmp_path / "standalone-cyclic.yaml"
    original = "profile: chrome\na: &a\n  self: *a\n"
    standalone_cfg.write_text(original, encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    code = cli.run_cli(
        ["setup", "--config", str(standalone_cfg), "--write-standalone", "--json"],
        stdout=out,
        stderr=err,
        env=clean_env,
    )
    assert code == 2
    assert "cyclic" in err.getvalue().lower()
    assert standalone_cfg.read_text(encoding="utf-8") == original


def test_setup_write_hermes_dry_run_validates_existing_yaml(
    clean_env: dict[str, str],
    tmp_path: Path,
) -> None:
    broken = tmp_path / "hermes-broken.yaml"
    broken.write_text("web: not-a-mapping\n", encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    code = cli.run_cli(
        ["setup", "--hermes-config", str(broken), "--write-hermes", "--dry-run"],
        stdout=out,
        stderr=err,
        env=clean_env,
    )
    assert code == 2
    assert broken.read_text(encoding="utf-8") == "web: not-a-mapping\n"


def test_setup_write_standalone_no_flags_preserves_existing_profile(
    clean_env: dict[str, str],
    tmp_path: Path,
) -> None:
    standalone_cfg = tmp_path / "standalone.yaml"
    standalone_cfg.write_text(
        yaml.safe_dump(
            {
                "profile": "firefox",
                "max_retries": 4,
                "proxy": "http://alice:keepsecret@proxy.example:8080",
            }
        ),
        encoding="utf-8",
    )
    out, err = io.StringIO(), io.StringIO()
    code = cli.run_cli(
        ["setup", "--config", str(standalone_cfg), "--write-standalone", "--json"],
        stdout=out,
        stderr=err,
        env=clean_env,
    )
    assert code == 0
    assert "keepsecret" not in (out.getvalue() + err.getvalue())
    payload = json.loads(out.getvalue())
    assert payload["standalone_snippet"]["profile"] == "firefox"
    assert payload["standalone_snippet"]["max_retries"] == 4
    assert payload["standalone_snippet"]["proxy"] == "http://***:***@proxy.example:8080"
    assert "profile: firefox" in payload["standalone_yaml"]
    data = yaml.safe_load(standalone_cfg.read_text(encoding="utf-8"))
    assert data["profile"] == "firefox"
    assert data["max_retries"] == 4
    assert data["proxy"] == "http://alice:keepsecret@proxy.example:8080"


def test_setup_invalid_yaml_and_argparse_errors_redact_secrets(
    clean_env: dict[str, str],
    tmp_path: Path,
) -> None:
    bad_yaml = tmp_path / "secret-bad.yaml"
    bad_yaml.write_text('proxy: "http://alice:yamlsecret@proxy.example:8080\n', encoding="utf-8")
    out_yaml, err_yaml = io.StringIO(), io.StringIO()
    code_yaml = cli.run_cli(
        ["setup", "--hermes-config", str(bad_yaml), "--write-hermes"],
        stdout=out_yaml,
        stderr=err_yaml,
        env=clean_env,
    )
    assert code_yaml == 2
    yaml_output = out_yaml.getvalue() + err_yaml.getvalue()
    assert "yamlsecret" not in yaml_output
    assert "line " in yaml_output

    out_arg, err_arg = io.StringIO(), io.StringIO()
    code_arg = cli.run_cli(
        ["fetch", "https://example.com", "--unknown=https://user:argsecret@example.com/x"],
        stdout=out_arg,
        stderr=err_arg,
        env=clean_env,
    )
    assert code_arg == 2
    arg_output = out_arg.getvalue() + err_arg.getvalue()
    assert "argsecret" not in arg_output
    assert "***@example.com/x" in arg_output


def test_setup_invalid_proxy_and_malformed_existing_yaml(
    clean_env: dict[str, str],
    tmp_path: Path,
) -> None:
    out_bad, err_bad = io.StringIO(), io.StringIO()
    code_bad = cli.run_cli(
        ["setup", "--proxy", "ftp://alice:supersecret@proxy.example:21"],
        stdout=out_bad,
        stderr=err_bad,
        env=clean_env,
    )
    assert code_bad == 2
    assert "supersecret" not in (out_bad.getvalue() + err_bad.getvalue())

    broken = tmp_path / "hermes.yaml"
    broken.write_text("web: not-a-mapping\n", encoding="utf-8")
    out_brk, err_brk = io.StringIO(), io.StringIO()
    code_brk = cli.run_cli(
        ["setup", "--hermes-config", str(broken), "--write-hermes"],
        stdout=out_brk,
        stderr=err_brk,
        env=clean_env,
    )
    assert code_brk == 2
    assert broken.read_text(encoding="utf-8") == "web: not-a-mapping\n"


def test_bench_stats_cache_flag_and_errors(
    fake_extractor: type[_FakeExtractor],
    clean_env: dict[str, str],
) -> None:
    out_bad, err_bad = io.StringIO(), io.StringIO()
    assert cli.run_cli(["bench", "https://example.com", "--runs", "0"], stdout=out_bad, stderr=err_bad, env=clean_env) == 2

    latencies = iter([10.0, 20.0, 30.0, 40.0])

    def _bench_many(_ext: _FakeExtractor, call: dict[str, Any]) -> list[ExtractResult]:
        return [_ok_result(u, content="x" * 100, elapsed_ms=next(latencies)) for u in call["urls"]]

    fake_extractor.handler_many = _bench_many
    out, err = io.StringIO(), io.StringIO()
    code = cli.run_cli(
        [
            "bench",
            "https://example.com/1",
            "https://example.com/2",
            "--runs",
            "2",
            "--use-cache",
            "--json",
        ],
        stdout=out,
        stderr=err,
        env=clean_env,
    )
    assert code == 0
    assert len(fake_extractor.instances) == 1
    inst = fake_extractor.instances[0]
    assert len(inst.many_calls) == 2
    assert all(call["bypass_cache"] is False for call in inst.many_calls)

    data = json.loads(out.getvalue())
    assert data["runs"] == 2
    assert data["urls_per_run"] == 2
    assert data["total_requests"] == 4
    assert data["succeeded"] == 4
    assert data["failed"] == 0
    assert data["total_chars"] == 400
    assert data["latency_ms"] == {"min": 10.0, "median": 25.0, "max": 40.0}
    assert data["throughput_urls_per_sec"] >= 0.0
    assert len(data["per_run"]) == 2

    fake_extractor.handler_many = lambda _ext, call: [_err_result(call["urls"][0], "boom")]
    out_fail, err_fail = io.StringIO(), io.StringIO()
    code_fail = cli.run_cli(
        ["bench", "https://example.com/fail", "--runs", "1"],
        stdout=out_fail,
        stderr=err_fail,
        env=clean_env,
    )
    assert code_fail == 1
    assert "Failed: 1" in out_fail.getvalue()


def test_hermes_cli_subparser_integration(
    capsys: pytest.CaptureFixture[str],
    fake_extractor: type[_FakeExtractor],
) -> None:
    root = argparse.ArgumentParser(prog="hermes")
    root_sub = root.add_subparsers(dest="command", required=True)
    tls_sub = root_sub.add_parser("tls-extract")
    cli.setup_hermes_cli_subparser(tls_sub)

    args_doctor = root.parse_args(["tls-extract", "doctor", "--json"])
    assert args_doctor.command == "tls-extract"
    assert cli.handle_hermes_cli_command(args_doctor) == 0
    doctor_out = json.loads(capsys.readouterr().out)
    assert "ready" in doctor_out

    args_profiles = root.parse_args(["tls-extract", "profiles", "--json"])
    assert args_profiles.command == "tls-extract"
    assert cli.handle_hermes_cli_command(args_profiles) == 0
    profiles_out = json.loads(capsys.readouterr().out)
    assert "aliases" in profiles_out

    args_fetch = root.parse_args(["tls-extract", "fetch", "https://example.com", "--json"])
    assert args_fetch.command == "tls-extract"
    assert cli.handle_hermes_cli_command(args_fetch) == 0
    fetch_out = json.loads(capsys.readouterr().out)
    assert fetch_out["summary"]["succeeded"] == 1
    assert len(fake_extractor.instances) == 1


@pytest.mark.parametrize(
    "argv",
    [
        ["doctor"],
        ["profiles"],
        ["setup", "--dry-run"],
        ["fetch", "https://example.com"],
        ["fetch", "https://example.com", "--out", "~/out.md"],
        ["bench", "https://example.com"],
    ],
)
def test_commands_handle_unresolvable_home_directory(
    monkeypatch: pytest.MonkeyPatch,
    clean_env: dict[str, str],
    argv: list[str],
) -> None:
    import tls_extract.config as tls_config

    real_expanduser = Path.expanduser

    def _fail_tilde(self: Path) -> Path:
        if str(self).startswith("~"):
            raise RuntimeError("Could not determine home directory.")
        return real_expanduser(self)

    monkeypatch.delenv("HERMES_HOME", raising=False)
    monkeypatch.setattr(Path, "expanduser", _fail_tilde)
    monkeypatch.setattr(
        tls_config,
        "DEFAULT_CONFIG_PATH",
        Path("~/.config/hermes-tls-extract/config.yaml"),
    )

    out, err = io.StringIO(), io.StringIO()
    code = cli.run_cli(argv, stdout=out, stderr=err, env=clean_env)
    assert code == 2
    assert err.getvalue().startswith("Error:")
    assert "Traceback" not in (out.getvalue() + err.getvalue())


@pytest.mark.parametrize("extra_flags", [["--dry-run"], []])
def test_setup_abs_paths_unresolvable_home_fails_before_any_write(
    monkeypatch: pytest.MonkeyPatch,
    clean_env: dict[str, str],
    tmp_path: Path,
    extra_flags: list[str],
) -> None:
    real_expanduser = Path.expanduser

    def _fail_tilde(self: Path) -> Path:
        if str(self).startswith("~"):
            raise RuntimeError("Could not determine home directory.")
        return real_expanduser(self)

    write_calls: list[Path] = []
    monkeypatch.delenv("HERMES_HOME", raising=False)
    monkeypatch.setattr(Path, "expanduser", _fail_tilde)
    monkeypatch.setattr(
        cli,
        "_atomic_write_text",
        lambda path, content, *, secret=False: write_calls.append(path),
    )

    hermes_cfg = tmp_path / "hermes.yaml"
    standalone_cfg = tmp_path / "config.yaml"
    out, err = io.StringIO(), io.StringIO()
    code = cli.run_cli(
        [
            "setup",
            "--hermes-config",
            str(hermes_cfg),
            "--config",
            str(standalone_cfg),
            "--proxy",
            "http://user:pwsecret@proxy.example:8080",
            "--write-hermes",
            "--write-standalone",
            *extra_flags,
        ],
        stdout=out,
        stderr=err,
        env=clean_env,
    )
    assert code == 2
    assert write_calls == []
    assert not hermes_cfg.exists()
    assert not standalone_cfg.exists()
    assert err.getvalue().startswith("Error:")
    assert "pwsecret" not in (out.getvalue() + err.getvalue())
    assert "Traceback" not in (out.getvalue() + err.getvalue())


def test_enametoolong_config_path_handled_cleanly(
    clean_env: dict[str, str],
    tmp_path: Path,
) -> None:
    too_long = str(tmp_path / ("a" * 300))

    out_doc_txt, err_doc_txt = io.StringIO(), io.StringIO()
    rc_doc_txt = cli.run_cli(["doctor", "--config", too_long], stdout=out_doc_txt, stderr=err_doc_txt, env=clean_env)
    assert rc_doc_txt == 1
    assert "Config Error:" in out_doc_txt.getvalue()
    assert "Traceback" not in (out_doc_txt.getvalue() + err_doc_txt.getvalue())

    out_doc_json, err_doc_json = io.StringIO(), io.StringIO()
    rc_doc_json = cli.run_cli(
        ["doctor", "--config", too_long, "--json"],
        stdout=out_doc_json,
        stderr=err_doc_json,
        env=clean_env,
    )
    assert rc_doc_json == 1
    report = json.loads(out_doc_json.getvalue())
    assert report["ready"] is False
    assert report["config_exists"] is False
    assert report["config_error"]

    out_setup, err_setup = io.StringIO(), io.StringIO()
    rc_setup = cli.run_cli(
        ["setup", "--write-standalone", "--dry-run", "--config", too_long],
        stdout=out_setup,
        stderr=err_setup,
        env=clean_env,
    )
    assert rc_setup == 2
    assert err_setup.getvalue().startswith("Error:")
    assert "Traceback" not in (out_setup.getvalue() + err_setup.getvalue())

    out_prof, err_prof = io.StringIO(), io.StringIO()
    rc_prof = cli.run_cli(["profiles", "--config", too_long], stdout=out_prof, stderr=err_prof, env=clean_env)
    assert rc_prof == 2
    assert err_prof.getvalue().startswith("Error:")
    assert "Traceback" not in (out_prof.getvalue() + err_prof.getvalue())


def test_symlink_loop_config_path_handled_cleanly(
    monkeypatch: pytest.MonkeyPatch,
    clean_env: dict[str, str],
    tmp_path: Path,
) -> None:
    p1 = tmp_path / "loop1.yaml"
    p2 = tmp_path / "loop2.yaml"
    p1.symlink_to(p2)
    p2.symlink_to(p1)
    abs_cfg = tmp_path / "abs-standalone.yaml"

    write_calls: list[Path] = []
    monkeypatch.setattr(
        cli,
        "_atomic_write_text",
        lambda path, content, *, secret=False: write_calls.append(path),
    )

    out_prof, err_prof = io.StringIO(), io.StringIO()
    rc_prof = cli.run_cli(["profiles", "--config", str(p1)], stdout=out_prof, stderr=err_prof, env=clean_env)
    assert rc_prof == 2
    assert err_prof.getvalue().startswith("Error:")
    assert "Traceback" not in (out_prof.getvalue() + err_prof.getvalue())

    out_doc, err_doc = io.StringIO(), io.StringIO()
    rc_doc = cli.run_cli(
        ["doctor", "--json", "--config", str(p1)],
        stdout=out_doc,
        stderr=err_doc,
        env=clean_env,
    )
    assert rc_doc == 1
    report = json.loads(out_doc.getvalue())
    assert report["ready"] is False
    assert report["config_exists"] is False
    assert report["config_error"]

    out_s1, err_s1 = io.StringIO(), io.StringIO()
    rc_s1 = cli.run_cli(
        ["setup", "--write-standalone", "--dry-run", "--config", str(p1)],
        stdout=out_s1,
        stderr=err_s1,
        env=clean_env,
    )
    assert rc_s1 == 2
    assert err_s1.getvalue().startswith("Error:")
    assert "Traceback" not in (out_s1.getvalue() + err_s1.getvalue())

    out_s2, err_s2 = io.StringIO(), io.StringIO()
    rc_s2 = cli.run_cli(
        [
            "setup",
            "--write-hermes",
            "--write-standalone",
            "--hermes-config",
            str(p1),
            "--config",
            str(abs_cfg),
        ],
        stdout=out_s2,
        stderr=err_s2,
        env=clean_env,
    )
    assert rc_s2 == 2
    assert err_s2.getvalue().startswith("Error:")
    assert "Traceback" not in (out_s2.getvalue() + err_s2.getvalue())

    out_s3, err_s3 = io.StringIO(), io.StringIO()
    rc_s3 = cli.run_cli(
        [
            "setup",
            "--write-hermes",
            "--hermes-config",
            str(p1),
            "--proxy",
            "http://u:pwsecret@proxy.example:80",
        ],
        stdout=out_s3,
        stderr=err_s3,
        env=clean_env,
    )
    assert rc_s3 == 2
    assert err_s3.getvalue().startswith("Error:")
    assert "pwsecret" not in (out_s3.getvalue() + err_s3.getvalue())
    assert "Traceback" not in (out_s3.getvalue() + err_s3.getvalue())
    assert write_calls == []
    assert not abs_cfg.exists()


@pytest.mark.parametrize("mode", ["explicit_config", "env_config", "hermes_home", "active_get_hermes_home"])
@pytest.mark.parametrize("dry_flags", [["--dry-run"], []])
def test_setup_write_standalone_alone_rejects_hermes_config(
    monkeypatch: pytest.MonkeyPatch,
    clean_env: dict[str, str],
    tmp_path: Path,
    mode: str,
    dry_flags: list[str],
) -> None:
    hermes_home = tmp_path / "hermes-home"
    hermes_home.mkdir()
    hermes_cfg = hermes_home / "config.yaml"
    original_hermes = "model: super-private-model\nweb:\n  search_backend: searxng\n"
    hermes_cfg.write_text(original_hermes, encoding="utf-8")

    write_calls: list[Path] = []
    monkeypatch.setattr(
        cli,
        "_atomic_write_text",
        lambda path, content, *, secret=False: write_calls.append(path),
    )

    env = dict(clean_env)
    argv = [
        "setup",
        "--write-standalone",
        "--proxy",
        "http://alice:standsecret@proxy.example:8080",
        *dry_flags,
    ]
    if mode == "explicit_config":
        argv.extend(["--hermes-config", str(hermes_cfg), "--config", str(hermes_cfg)])
    elif mode == "env_config":
        argv.extend(["--hermes-config", str(hermes_cfg)])
        env["HERMES_TLS_EXTRACT_CONFIG"] = str(hermes_cfg)
    elif mode == "hermes_home":
        env["HERMES_HOME"] = str(hermes_home)
        argv.extend(["--config", str(hermes_cfg)])
    else:
        fake_pkg = types.ModuleType("hermes_cli")
        fake_cfg_mod = types.ModuleType("hermes_cli.config")
        fake_cfg_mod.get_hermes_home = lambda: str(hermes_home)  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "hermes_cli", fake_pkg)
        monkeypatch.setitem(sys.modules, "hermes_cli.config", fake_cfg_mod)
        env["HERMES_HOME"] = str(tmp_path / "other-hermes")
        argv.extend(["--config", str(hermes_cfg)])

    out, err = io.StringIO(), io.StringIO()
    code = cli.run_cli(argv, stdout=out, stderr=err, env=env)
    combined = out.getvalue() + err.getvalue()
    assert code == 2
    assert write_calls == []
    assert err.getvalue().startswith("Error:")
    assert "cannot target Hermes config file" in err.getvalue()
    assert "super-private-model" not in combined
    assert "searxng" not in combined
    assert "standsecret" not in combined
    assert hermes_cfg.read_text(encoding="utf-8") == original_hermes


def test_setup_rejects_fifo_without_blocking(
    monkeypatch: pytest.MonkeyPatch,
    clean_env: dict[str, str],
    tmp_path: Path,
) -> None:
    if not hasattr(os, "mkfifo"):
        pytest.skip("os.mkfifo not available on this platform")
    fifo_path = tmp_path / "config.fifo"
    os.mkfifo(fifo_path)

    write_calls: list[Path] = []
    monkeypatch.setattr(
        cli,
        "_atomic_write_text",
        lambda path, content, *, secret=False: write_calls.append(path),
    )

    cases = [
        ["setup", "--write-standalone", "--dry-run", "--config", str(fifo_path)],
        ["setup", "--write-hermes", "--dry-run", "--hermes-config", str(fifo_path)],
        ["setup", "--write-standalone", "--config", str(fifo_path)],
        ["setup", "--write-hermes", "--hermes-config", str(fifo_path)],
    ]
    for argv in cases:
        out, err = io.StringIO(), io.StringIO()
        code = cli.run_cli(argv, stdout=out, stderr=err, env=clean_env)
        assert code == 2, (argv, code, err.getvalue())
        assert "not a regular file" in err.getvalue()
        assert "Traceback" not in (out.getvalue() + err.getvalue())
    assert write_calls == []


@pytest.mark.parametrize(
    ("field_yaml", "expected_doctor_rc", "check_profiles_rc2"),
    [
        ('accept_language: &tok "Bearer OUTSIDE_SECRET_99"\nprofile: chrome\ncurl_impersonate_bin: *tok\n', 0, False),
        ('profile: &tok "Bearer OUTSIDE_SECRET_99"\n', 1, True),
        ('profile: chrome\nescalation_profiles:\n  - &tok "Bearer OUTSIDE_SECRET_99"\n', 1, True),
    ],
)
def test_doctor_redacts_reused_sensitive_value_outside_headers(
    clean_env: dict[str, str],
    tmp_path: Path,
    field_yaml: str,
    expected_doctor_rc: int,
    check_profiles_rc2: bool,
) -> None:
    cfg_file = tmp_path / "doctor-reused.yaml"
    cfg_file.write_text(
        (
            f"{field_yaml}"
            "domain_rules:\n"
            "  - pattern: example.org\n"
            "    headers:\n"
            "      Authorization: *tok\n"
            "      X-Mirror: *tok\n"
            "      X-Ok: plain\n"
        ),
        encoding="utf-8",
    )

    out_json, err_json = io.StringIO(), io.StringIO()
    rc_json = cli.run_cli(
        ["doctor", "--config", str(cfg_file), "--json"],
        stdout=out_json,
        stderr=err_json,
        env=clean_env,
    )
    assert rc_json == expected_doctor_rc, err_json.getvalue()
    assert "OUTSIDE_SECRET_99" not in (out_json.getvalue() + err_json.getvalue())
    report = json.loads(out_json.getvalue())
    assert report["config"]["domain_rules"][0]["headers"] == [
        {"name": "Authorization", "value": "***"},
        {"name": "X-Mirror", "value": "***"},
        {"name": "X-Ok", "value": "plain"},
    ]
    if expected_doctor_rc == 0:
        assert report["config"]["accept_language"] == "***"
        assert report["config"]["curl_impersonate_bin"] == "***"
    else:
        assert report["ready"] is False
        assert report["profile_error"]
        assert "OUTSIDE_SECRET_99" not in report["profile_error"]

    out_text, err_text = io.StringIO(), io.StringIO()
    rc_text = cli.run_cli(
        ["doctor", "--config", str(cfg_file)],
        stdout=out_text,
        stderr=err_text,
        env=clean_env,
    )
    assert rc_text == expected_doctor_rc, err_text.getvalue()
    assert "OUTSIDE_SECRET_99" not in (out_text.getvalue() + err_text.getvalue())

    if check_profiles_rc2:
        out_prof, err_prof = io.StringIO(), io.StringIO()
        rc_prof = cli.run_cli(
            ["profiles", "--config", str(cfg_file)],
            stdout=out_prof,
            stderr=err_prof,
            env=clean_env,
        )
        assert rc_prof == 2
        assert err_prof.getvalue().startswith("Error:")
        assert "OUTSIDE_SECRET_99" not in (out_prof.getvalue() + err_prof.getvalue())


@pytest.mark.parametrize(
    "headers_yaml",
    [
        "      Authorization: Bearer SYNTHETIC_R21_MARK\n      X-Mirror: SYNTHETIC_R21_MARK\n",
        "      Authorization: Basic SYNTHETIC_R21_MARK\n      X-Mirror: SYNTHETIC_R21_MARK\n",
        "      Authorization: Token SYNTHETIC_R21_MARK\n      X-Mirror: SYNTHETIC_R21_MARK\n",
        (
            '      - "Authorization: Bearer SYNTHETIC_R21_MARK"\n'
            '      - "X-Mirror: SYNTHETIC_R21_MARK"\n'
        ),
        (
            "      - [Authorization, Bearer SYNTHETIC_R21_MARK]\n"
            "      - [X-Mirror, SYNTHETIC_R21_MARK]\n"
        ),
        (
            "      - name: Authorization\n"
            "        value: Bearer SYNTHETIC_R21_MARK\n"
            "      - name: X-Mirror\n"
            "        value: SYNTHETIC_R21_MARK\n"
        ),
    ],
)
def test_setup_preview_redacts_scheme_stripped_reused_token(
    clean_env: dict[str, str],
    tmp_path: Path,
    headers_yaml: str,
) -> None:
    cfg_file = tmp_path / "setup-scheme-token.yaml"
    cfg_file.write_text(
        f"profile: chrome\ndomain_rules:\n  - pattern: example.org\n    headers:\n{headers_yaml}",
        encoding="utf-8",
    )

    for flags in (["--dry-run"], ["--dry-run", "--json"]):
        out, err = io.StringIO(), io.StringIO()
        code = cli.run_cli(
            ["setup", "--write-standalone", "--config", str(cfg_file), *flags],
            stdout=out,
            stderr=err,
            env=clean_env,
        )
        assert code == 0, err.getvalue()
        combined = out.getvalue() + err.getvalue()
        assert "SYNTHETIC_R21_MARK" not in combined
        assert "***" in combined
        if "--json" in flags:
            payload = json.loads(out.getvalue())
            assert "SYNTHETIC_R21_MARK" not in json.dumps(payload["standalone_snippet"])
            assert "SYNTHETIC_R21_MARK" not in payload["standalone_yaml"]


@pytest.mark.parametrize(
    "headers_yaml",
    [
        (
            "      X-Api-Key: SYNTHETIC_R22_MARK\n"
            "      X-Mirror: Bearer SYNTHETIC_R22_MARK\n"
            "      X-Ok: visible\n"
        ),
        (
            "      Authorization: Bearer SYNTHETIC_R22_MARK\n"
            "      X-Lower: bearer SYNTHETIC_R22_MARK\n"
            "      X-Token: Token SYNTHETIC_R22_MARK\n"
            "      X-Ok: visible\n"
        ),
    ],
)
def test_reverse_and_changed_scheme_prefix_redacted_in_doctor_and_setup(
    clean_env: dict[str, str],
    tmp_path: Path,
    headers_yaml: str,
) -> None:
    cfg_file = tmp_path / "r22-scheme.yaml"
    cfg_file.write_text(
        (
            "profile: chrome\n"
            "accept_language: Token SYNTHETIC_R22_MARK\n"
            "domain_rules:\n"
            "  - pattern: example.org\n"
            "    headers:\n"
            f"{headers_yaml}"
        ),
        encoding="utf-8",
    )

    for argv in (
        ["doctor", "--config", str(cfg_file), "--json"],
        ["doctor", "--config", str(cfg_file)],
        ["setup", "--write-standalone", "--dry-run", "--config", str(cfg_file)],
        ["setup", "--write-standalone", "--dry-run", "--json", "--config", str(cfg_file)],
    ):
        out, err = io.StringIO(), io.StringIO()
        code = cli.run_cli(argv, stdout=out, stderr=err, env=clean_env)
        assert code == 0, (argv, err.getvalue())
        combined = out.getvalue() + err.getvalue()
        assert "SYNTHETIC_R22_MARK" not in combined
        if argv[0] == "setup" or "--json" in argv:
            assert "***" in combined
        else:
            assert "Ready: yes" in combined
        if "--json" in argv:
            payload = json.loads(out.getvalue())
            if argv[0] == "doctor":
                assert payload["config"]["accept_language"] == "***"
                assert {"name": "X-Ok", "value": "visible"} in payload["config"]["domain_rules"][0]["headers"]
            else:
                assert payload["standalone_snippet"]["accept_language"] == "***"
                assert payload["standalone_snippet"]["domain_rules"][0]["headers"]["X-Ok"] == "visible"


def test_setup_rejects_symlink_write_targets_before_any_write_or_secret_save(
    monkeypatch: pytest.MonkeyPatch,
    clean_env: dict[str, str],
    tmp_path: Path,
) -> None:
    hermes_home = tmp_path / "hermes-home"
    hermes_home.mkdir()
    real_hermes_cfg = hermes_home / "config.yaml"
    real_hermes_cfg.write_text("web:\n  search_backend: searxng\n", encoding="utf-8")
    hermes_link = tmp_path / "hermes-link.yaml"
    hermes_link.symlink_to(real_hermes_cfg)

    real_standalone_cfg = tmp_path / "real-standalone.yaml"
    real_standalone_cfg.write_text("profile: chrome\n", encoding="utf-8")
    standalone_link = tmp_path / "standalone-link.yaml"
    standalone_link.symlink_to(real_standalone_cfg)

    monkeypatch.setenv("HERMES_HOME", str(hermes_home))
    write_calls: list[Path] = []
    secret_calls: list[dict[str, str]] = []
    monkeypatch.setattr(
        cli,
        "_atomic_write_text",
        lambda path, content, *, secret=False: write_calls.append(path),
    )
    monkeypatch.setattr(
        cli,
        "_save_hermes_env_values",
        lambda values: (secret_calls.append(dict(values)), True)[1],
    )

    for argv, link_path in (
        (
            [
                "setup",
                "--write-hermes",
                "--hermes-config",
                str(hermes_link),
                "--proxy",
                "http://alice:symlinksecret@proxy.example:8080",
            ],
            hermes_link,
        ),
        (
            [
                "setup",
                "--write-hermes",
                "--dry-run",
                "--hermes-config",
                str(hermes_link),
                "--proxy",
                "http://alice:symlinksecret@proxy.example:8080",
            ],
            hermes_link,
        ),
        (
            [
                "setup",
                "--write-standalone",
                "--config",
                str(standalone_link),
                "--proxy",
                "http://alice:symlinksecret@proxy.example:8080",
            ],
            standalone_link,
        ),
        (
            [
                "setup",
                "--write-standalone",
                "--dry-run",
                "--config",
                str(standalone_link),
                "--proxy",
                "http://alice:symlinksecret@proxy.example:8080",
            ],
            standalone_link,
        ),
    ):
        out, err = io.StringIO(), io.StringIO()
        code = cli.run_cli(argv, stdout=out, stderr=err, env=clean_env)
        assert code == 2, (argv, code, err.getvalue())
        assert err.getvalue().startswith("Error:")
        assert "symlink" in err.getvalue().lower()
        assert "symlinksecret" not in (out.getvalue() + err.getvalue())
        assert link_path.is_symlink()

    assert write_calls == []
    assert secret_calls == []


@pytest.mark.parametrize("target_kind", ["missing", "directory"])
def test_read_commands_reject_missing_or_non_regular_explicit_config(
    fake_extractor: type[_FakeExtractor],
    clean_env: dict[str, str],
    tmp_path: Path,
    target_kind: str,
) -> None:
    if target_kind == "missing":
        cfg_path = tmp_path / "does-not-exist.yaml"
        expected_msg = "not found"
    else:
        cfg_path = tmp_path / "config-dir"
        cfg_path.mkdir()
        expected_msg = "not a regular file"

    out_dj, err_dj = io.StringIO(), io.StringIO()
    rc_dj = cli.run_cli(["doctor", "--json", "--config", str(cfg_path)], stdout=out_dj, stderr=err_dj, env=clean_env)
    assert rc_dj == 1
    report = json.loads(out_dj.getvalue())
    assert report["ready"] is False
    assert report["config"] is None
    assert report["config_exists"] is False
    assert expected_msg in report["config_error"]

    out_dt, err_dt = io.StringIO(), io.StringIO()
    rc_dt = cli.run_cli(["doctor", "--config", str(cfg_path)], stdout=out_dt, stderr=err_dt, env=clean_env)
    assert rc_dt == 1
    assert "Ready: no" in out_dt.getvalue()
    assert expected_msg in out_dt.getvalue()

    for argv in (
        ["profiles", "--config", str(cfg_path)],
        ["fetch", "https://example.com", "--config", str(cfg_path)],
        ["bench", "https://example.com", "--config", str(cfg_path)],
    ):
        out, err = io.StringIO(), io.StringIO()
        rc = cli.run_cli(argv, stdout=out, stderr=err, env=clean_env)
        assert rc == 2, (argv, rc, err.getvalue())
        assert err.getvalue().startswith("Error:")
        assert expected_msg in err.getvalue()

    assert fake_extractor.instances == []


@pytest.mark.parametrize("direction", ["hermes_parent", "standalone_parent"])
@pytest.mark.parametrize("dry_flags", [["--dry-run"], []])
def test_setup_rejects_nested_hermes_and_standalone_paths(
    monkeypatch: pytest.MonkeyPatch,
    clean_env: dict[str, str],
    tmp_path: Path,
    direction: str,
    dry_flags: list[str],
) -> None:
    if direction == "hermes_parent":
        hermes_cfg = tmp_path / "x" / "config.yaml"
        standalone_cfg = hermes_cfg / "standalone.yaml"
    else:
        standalone_cfg = tmp_path / "y" / "standalone.yaml"
        hermes_cfg = standalone_cfg / "config.yaml"

    write_calls: list[Path] = []
    secret_calls: list[dict[str, str]] = []
    monkeypatch.setattr(
        cli,
        "_atomic_write_text",
        lambda path, content, *, secret=False: write_calls.append(path),
    )
    monkeypatch.setattr(
        cli,
        "_save_hermes_env_values",
        lambda values: (secret_calls.append(dict(values)), True)[1],
    )

    out, err = io.StringIO(), io.StringIO()
    code = cli.run_cli(
        [
            "setup",
            "--write-hermes",
            "--write-standalone",
            "--hermes-config",
            str(hermes_cfg),
            "--config",
            str(standalone_cfg),
            "--proxy",
            "http://alice:nestedsecret@proxy.example:8080",
            *dry_flags,
        ],
        stdout=out,
        stderr=err,
        env=clean_env,
    )
    assert code == 2
    assert err.getvalue().startswith("Error:")
    assert "nested paths" in err.getvalue()
    assert "nestedsecret" not in (out.getvalue() + err.getvalue())
    assert write_calls == []
    assert secret_calls == []


@pytest.mark.parametrize("empty_cfg_args", [["--config", ""], ["--config="], ["--config", "   "]])
def test_empty_explicit_config_and_hermes_config_rejected(
    monkeypatch: pytest.MonkeyPatch,
    fake_extractor: type[_FakeExtractor],
    clean_env: dict[str, str],
    empty_cfg_args: list[str],
) -> None:
    write_calls: list[Path] = []
    secret_calls: list[dict[str, str]] = []
    monkeypatch.setattr(
        cli,
        "_atomic_write_text",
        lambda path, content, *, secret=False: write_calls.append(path),
    )
    monkeypatch.setattr(
        cli,
        "_save_hermes_env_values",
        lambda values: (secret_calls.append(dict(values)), True)[1],
    )

    out_dj, err_dj = io.StringIO(), io.StringIO()
    rc_dj = cli.run_cli(["doctor", "--json", *empty_cfg_args], stdout=out_dj, stderr=err_dj, env=clean_env)
    assert rc_dj == 1
    report = json.loads(out_dj.getvalue())
    assert report["ready"] is False
    assert report["config"] is None
    assert "must not be empty" in report["config_error"]

    for argv in (
        ["profiles", *empty_cfg_args],
        ["fetch", "https://example.com", *empty_cfg_args],
        ["fetch", "https://example.com", "--out", ""],
        ["bench", "https://example.com", *empty_cfg_args],
        ["setup", "--write-standalone", "--dry-run", *empty_cfg_args],
        ["setup", "--write-standalone", *empty_cfg_args],
        ["setup", "--write-hermes", "--dry-run", "--hermes-config", ""],
        ["setup", "--write-hermes", "--hermes-config", ""],
    ):
        out, err = io.StringIO(), io.StringIO()
        rc = cli.run_cli(argv, stdout=out, stderr=err, env=clean_env)
        assert rc == 2, (argv, rc, err.getvalue())
        assert "must not be empty" in err.getvalue()

    assert fake_extractor.instances == []
    assert write_calls == []
    assert secret_calls == []


@pytest.mark.parametrize("env_exists", [False, True])
@pytest.mark.parametrize("dry_flags", [["--dry-run"], []])
def test_setup_rejects_targeting_hermes_dotenv_file(
    monkeypatch: pytest.MonkeyPatch,
    clean_env: dict[str, str],
    tmp_path: Path,
    env_exists: bool,
    dry_flags: list[str],
) -> None:
    hermes_home = tmp_path / "hermes-home"
    hermes_home.mkdir()
    dotenv_path = hermes_home / ".env"
    if env_exists:
        dotenv_path.write_text("EXISTING=keep\n", encoding="utf-8")

    monkeypatch.setenv("HERMES_HOME", str(hermes_home))
    write_calls: list[Path] = []
    secret_calls: list[dict[str, str]] = []
    monkeypatch.setattr(
        cli,
        "_atomic_write_text",
        lambda path, content, *, secret=False: write_calls.append(path),
    )
    monkeypatch.setattr(
        cli,
        "_save_hermes_env_values",
        lambda values: (secret_calls.append(dict(values)), True)[1],
    )

    env = {**clean_env, "HERMES_HOME": str(hermes_home)}
    cases = [
        [
            "setup",
            "--write-hermes",
            "--write-standalone",
            "--config",
            str(dotenv_path),
            "--proxy",
            "http://alice:dotenvsecret@proxy.example:8080",
            *dry_flags,
        ],
        [
            "setup",
            "--write-standalone",
            "--config",
            str(dotenv_path),
            "--proxy",
            "http://alice:dotenvsecret@proxy.example:8080",
            *dry_flags,
        ],
        [
            "setup",
            "--write-hermes",
            "--hermes-config",
            str(dotenv_path),
            "--proxy",
            "http://alice:dotenvsecret@proxy.example:8080",
            *dry_flags,
        ],
    ]
    for argv in cases:
        out, err = io.StringIO(), io.StringIO()
        code = cli.run_cli(argv, stdout=out, stderr=err, env=env)
        assert code == 2, (argv, code, err.getvalue())
        assert ".env" in err.getvalue()
        assert "dotenvsecret" not in (out.getvalue() + err.getvalue())

    assert write_calls == []
    assert secret_calls == []
    if env_exists:
        assert dotenv_path.read_text(encoding="utf-8") == "EXISTING=keep\n"
    else:
        assert not dotenv_path.exists()


@pytest.mark.parametrize("vanish_mode", ["missing", "directory"])
def test_doctor_explicit_config_toctou_fails_instead_of_falling_back(
    monkeypatch: pytest.MonkeyPatch,
    fake_extractor: type[_FakeExtractor],
    clean_env: dict[str, str],
    tmp_path: Path,
    vanish_mode: str,
) -> None:
    cfg_file = tmp_path / "toctou.yaml"
    cfg_file.write_text("profile: firefox\n", encoding="utf-8")
    real_stat = Path.stat
    calls = {"count": 0}

    def _flaky_stat(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self == cfg_file:
            calls["count"] += 1
            if calls["count"] >= 2:
                if vanish_mode == "missing":
                    raise FileNotFoundError(str(self))
                return real_stat(tmp_path, *args, **kwargs)
        return real_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", _flaky_stat)
    out, err = io.StringIO(), io.StringIO()
    rc = cli.run_cli(["doctor", "--json", "--config", str(cfg_file)], stdout=out, stderr=err, env=clean_env)
    assert rc == 1
    report = json.loads(out.getvalue())
    assert report["ready"] is False
    assert report["config"] is None
    assert report["config_exists"] is False
    assert report["config_error"]
    assert fake_extractor.instances == []


@pytest.mark.parametrize("dry_flags", [["--dry-run"], []])
def test_setup_rejects_paths_nested_under_hermes_system_files(
    monkeypatch: pytest.MonkeyPatch,
    clean_env: dict[str, str],
    tmp_path: Path,
    dry_flags: list[str],
) -> None:
    hermes_home = tmp_path / "hermes-home"
    hermes_home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))
    env = {**clean_env, "HERMES_HOME": str(hermes_home)}

    write_calls: list[Path] = []
    secret_calls: list[dict[str, str]] = []
    mkdir_calls: list[Path] = []
    real_mkdir = Path.mkdir

    def _guard_mkdir(self: Path, *args: Any, **kwargs: Any) -> None:
        mkdir_calls.append(self)
        return real_mkdir(self, *args, **kwargs)

    monkeypatch.setattr(
        cli,
        "_atomic_write_text",
        lambda path, content, *, secret=False: write_calls.append(path),
    )
    monkeypatch.setattr(
        cli,
        "_save_hermes_env_values",
        lambda values: (secret_calls.append(dict(values)), True)[1],
    )
    monkeypatch.setattr(Path, "mkdir", _guard_mkdir)

    bad_cases = [
        ["setup", "--write-hermes", "--hermes-config", str(hermes_home / ".env" / "inner.yaml"), *dry_flags],
        [
            "setup",
            "--write-hermes",
            "--hermes-config",
            str(hermes_home / "config.yaml" / "inner.yaml"),
            *dry_flags,
        ],
        [
            "setup",
            "--write-standalone",
            "--config",
            str(hermes_home / "config.yaml" / "inner.yaml"),
            *dry_flags,
        ],
    ]
    for argv in bad_cases:
        out, err = io.StringIO(), io.StringIO()
        code = cli.run_cli(argv, stdout=out, stderr=err, env=env)
        assert code == 2, (argv, code, err.getvalue())
        assert err.getvalue().startswith("Error:")

    assert write_calls == []
    assert secret_calls == []
    assert mkdir_calls == []
    assert not (hermes_home / ".env").exists()
    assert not (hermes_home / "config.yaml").exists()

    # Sibling standalone file and normal Hermes config.yaml still succeed.
    for ok_argv in (
        ["setup", "--write-standalone", "--config", str(hermes_home / "tls-extract.yaml"), *dry_flags],
        ["setup", "--write-hermes", *dry_flags],
    ):
        out_ok, err_ok = io.StringIO(), io.StringIO()
        code_ok = cli.run_cli(ok_argv, stdout=out_ok, stderr=err_ok, env=env)
        assert code_ok == 0, (ok_argv, err_ok.getvalue())


def test_fetch_validates_empty_out_before_loading_config(
    monkeypatch: pytest.MonkeyPatch,
    fake_extractor: type[_FakeExtractor],
    clean_env: dict[str, str],
) -> None:
    import tls_extract.config as tls_config

    load_calls: list[Any] = []
    monkeypatch.setattr(
        tls_config,
        "load_config",
        lambda **kwargs: (load_calls.append(kwargs), None)[1],
    )

    for argv in (
        ["fetch", "https://example.org", "--out", " "],
        ["fetch", "https://example.org", "--out", "", "--config", "/nonexistent/missing"],
    ):
        out, err = io.StringIO(), io.StringIO()
        rc = cli.run_cli(argv, stdout=out, stderr=err, env=clean_env)
        assert rc == 2, (argv, rc, err.getvalue())
        assert "--out must not be empty" in err.getvalue()

    assert load_calls == []
    assert fake_extractor.instances == []


@pytest.mark.parametrize("dry_flags", [["--dry-run"], []])
def test_setup_rejects_dotdot_segments_without_losing_config_or_mkdir(
    monkeypatch: pytest.MonkeyPatch,
    clean_env: dict[str, str],
    tmp_path: Path,
    dry_flags: list[str],
) -> None:
    hermes_home = tmp_path / "hermes-home"
    hermes_home.mkdir()
    real_hermes = hermes_home / "config.yaml"
    orig_hermes = "web:\n  search_backend: searxng\n"
    real_hermes.write_text(orig_hermes, encoding="utf-8")

    real_standalone = tmp_path / "standalone.yaml"
    orig_standalone = "profile: firefox\n"
    real_standalone.write_text(orig_standalone, encoding="utf-8")

    monkeypatch.setenv("HERMES_HOME", str(hermes_home))
    env = {**clean_env, "HERMES_HOME": str(hermes_home)}
    write_calls: list[Path] = []
    secret_calls: list[dict[str, str]] = []
    mkdir_calls: list[Path] = []
    real_mkdir = Path.mkdir

    def _guard_mkdir(self: Path, *args: Any, **kwargs: Any) -> None:
        mkdir_calls.append(self)
        return real_mkdir(self, *args, **kwargs)

    monkeypatch.setattr(
        cli,
        "_atomic_write_text",
        lambda path, content, *, secret=False: write_calls.append(path),
    )
    monkeypatch.setattr(
        cli,
        "_save_hermes_env_values",
        lambda values: (secret_calls.append(dict(values)), True)[1],
    )
    monkeypatch.setattr(Path, "mkdir", _guard_mkdir)

    bad_cases = [
        [
            "setup",
            "--write-hermes",
            "--hermes-config",
            f"{hermes_home}/missing/../config.yaml",
            *dry_flags,
        ],
        [
            "setup",
            "--write-hermes",
            "--hermes-config",
            f"{hermes_home}/.env/../config.yaml",
            *dry_flags,
        ],
        [
            "setup",
            "--write-standalone",
            "--config",
            f"{tmp_path}/missing/../standalone.yaml",
            *dry_flags,
        ],
    ]
    for argv in bad_cases:
        out, err = io.StringIO(), io.StringIO()
        code = cli.run_cli(argv, stdout=out, stderr=err, env=env)
        assert code == 2, (argv, code, err.getvalue())
        assert ".." in err.getvalue()

    assert write_calls == []
    assert secret_calls == []
    assert mkdir_calls == []
    assert not (hermes_home / "missing").exists()
    assert not (hermes_home / ".env").exists()
    assert not (tmp_path / "missing").exists()
    assert real_hermes.read_text(encoding="utf-8") == orig_hermes
    assert real_standalone.read_text(encoding="utf-8") == orig_standalone


def test_fetch_out_rejects_special_files_and_toctou_swap(
    monkeypatch: pytest.MonkeyPatch,
    fake_extractor: type[_FakeExtractor],
    clean_env: dict[str, str],
    tmp_path: Path,
) -> None:
    regular = tmp_path / "out.md"
    regular.write_text("old\n", encoding="utf-8")
    out_ok, err_ok = io.StringIO(), io.StringIO()
    rc_ok = cli.run_cli(
        ["fetch", "https://example.com", "--out", str(regular)],
        stdout=out_ok,
        stderr=err_ok,
        env=clean_env,
    )
    assert rc_ok == 0, err_ok.getvalue()
    assert "Extracted body text." in regular.read_text(encoding="utf-8")
    fake_extractor.instances.clear()

    # Directory target
    dir_target = tmp_path / "out-dir"
    dir_target.mkdir()
    # Symlink target
    link_target = tmp_path / "out-link"
    link_target.symlink_to(regular)
    invalid_targets: list[Path] = [dir_target, link_target]
    # FIFO target
    if hasattr(os, "mkfifo"):
        fifo_target = tmp_path / "out.fifo"
        os.mkfifo(fifo_target)
        invalid_targets.append(fifo_target)

    replace_calls: list[Any] = []
    real_replace = os.replace
    monkeypatch.setattr(os, "replace", lambda src, dst: (replace_calls.append((src, dst)), real_replace(src, dst))[1])

    for target in invalid_targets:
        out_bad, err_bad = io.StringIO(), io.StringIO()
        rc_bad = cli.run_cli(
            ["fetch", "https://example.com", "--out", str(target)],
            stdout=out_bad,
            stderr=err_bad,
            env=clean_env,
        )
        assert rc_bad == 2, (target, rc_bad, err_bad.getvalue())
        assert err_bad.getvalue().startswith("Error:")

    # Simulated Unix socket via lstat returning S_IFSOCK
    sock_target = tmp_path / "out.sock"
    sock_target.write_text("", encoding="utf-8")
    real_lstat = Path.lstat

    def _sock_lstat(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self == sock_target:
            return os.stat_result((stat.S_IFSOCK | 0o600, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        return real_lstat(self, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(Path, "lstat", _sock_lstat)
        out_s, err_s = io.StringIO(), io.StringIO()
        rc_s = cli.run_cli(
            ["fetch", "https://example.com", "--out", str(sock_target)],
            stdout=out_s,
            stderr=err_s,
            env=clean_env,
        )
        assert rc_s == 2, err_s.getvalue()
        assert "not a regular file" in err_s.getvalue()

    assert fake_extractor.instances == []
    assert replace_calls == []
    assert link_target.is_symlink()
    assert dir_target.is_dir()

    # TOCTOU swap: target becomes a symlink right before os.replace in _atomic_write_text
    toctou_target = tmp_path / "toctou.md"
    toctou_target.write_text("initial\n", encoding="utf-8")
    lstat_count = {"n": 0}

    def _toctou_lstat(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self == toctou_target:
            lstat_count["n"] += 1
            if lstat_count["n"] >= 4:
                return os.stat_result((stat.S_IFLNK | 0o777, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        return real_lstat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "lstat", _toctou_lstat)
    out_t, err_t = io.StringIO(), io.StringIO()
    rc_t = cli.run_cli(
        ["fetch", "https://example.com", "--out", str(toctou_target)],
        stdout=out_t,
        stderr=err_t,
        env=clean_env,
    )
    assert rc_t == 2, err_t.getvalue()
    assert "symlink" in err_t.getvalue().lower()
    assert replace_calls == []
    assert toctou_target.read_text(encoding="utf-8") == "initial\n"
