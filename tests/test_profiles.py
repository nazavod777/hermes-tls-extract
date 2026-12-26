"""Unit tests for tls_extract.profiles."""

from __future__ import annotations

import builtins
import hashlib
import os
from pathlib import Path
from typing import Any

import pytest

import tls_extract.profiles as profiles_mod
from tls_extract.profiles import (
    BrowserProfileSpec,
    build_escalation_chain,
    build_navigation_headers,
    list_available_profiles,
    map_profile_to_curl_impersonate_target,
    resolve_curl_impersonate_bin,
    resolve_profile,
)


def _make_stub_exe(path: Path, *, executable: bool = True) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    path.chmod(0o755 if executable else 0o644)
    return path


class TestListAvailableProfiles:
    def test_discovers_curl_cffi_targets_without_legacy_underscore_duplicates(self) -> None:
        profiles = list_available_profiles()
        assert isinstance(profiles, tuple)
        assert len(profiles) > 0
        assert "chrome154" in profiles
        assert "firefox160" in profiles
        assert "safari270" in profiles
        assert "safari2601" in profiles
        assert "safari153" in profiles
        assert "safari180" in profiles
        assert "edge101" in profiles
        assert "tor145" in profiles
        # Legacy underscore duplicates must be excluded when canonical equivalents exist.
        assert "safari15_3" not in profiles
        assert "safari15_5" not in profiles
        assert "safari17_0" not in profiles
        assert "safari17_2_ios" not in profiles
        assert "safari18_0" not in profiles
        assert "safari18_0_ios" not in profiles
        # No duplicates.
        assert len(profiles) == len(set(profiles))

    def test_graceful_fallback_when_curl_cffi_unavailable(self, monkeypatch: pytest.MonkeyPatch) -> None:
        real_import = builtins.__import__

        def fake_import(name: str, *args: Any, **kwargs: Any) -> Any:
            if name == "curl_cffi" or name.startswith("curl_cffi."):
                raise ImportError("simulated missing curl_cffi")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", fake_import)
        fallback = list_available_profiles()
        assert "chrome154" in fallback
        assert "firefox160" in fallback
        assert "safari270" in fallback
        assert "edge101" in fallback
        assert "tor145" in fallback


class TestResolveProfile:
    @pytest.mark.parametrize(
        ("alias", "expected_family", "expected_platform", "expected_mobile", "expected_h3"),
        [
            ("chrome", "chrome", "windows", False, True),
            ("chrome_macos", "chrome", "macos", False, True),
            ("chrome_android", "chrome", "android", True, True),
            ("firefox", "firefox", "windows", False, True),
            ("safari", "safari", "macos", False, True),
            ("safari_ios", "safari", "ios", True, True),
            ("edge", "edge", "windows", False, True),
            ("tor", "tor", "windows", False, False),
        ],
    )
    def test_rolling_aliases_against_live_catalog(
        self,
        alias: str,
        expected_family: str,
        expected_platform: str,
        expected_mobile: bool,
        expected_h3: bool,
    ) -> None:
        available = list_available_profiles()
        spec = resolve_profile(alias, available=available)
        assert isinstance(spec, BrowserProfileSpec)
        assert spec.alias == alias
        assert spec.target in available
        assert spec.family == expected_family
        assert spec.platform == expected_platform
        assert spec.mobile is expected_mobile
        assert spec.supports_http3 is expected_h3

    def test_rolling_alias_prefers_curl_cffi_resolve_latest_when_available(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(profiles_mod, "_resolve_latest_via_curl_cffi", lambda alias: "chrome142")
        spec = resolve_profile("chrome", available=("chrome136", "chrome142", "chrome154"))
        assert spec.target == "chrome142"

    def test_rolling_alias_falls_back_to_numeric_version_when_upstream_missing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(profiles_mod, "_resolve_latest_via_curl_cffi", lambda alias: "chrome999")
        assert resolve_profile("chrome", available=("chrome99", "chrome100", "chrome136")).target == "chrome136"
        assert (
            resolve_profile("firefox", available=("firefox133", "firefox135", "firefox99")).target
            == "firefox135"
        )
        assert resolve_profile("edge", available=("edge99", "edge101")).target == "edge101"

    def test_safari_semantic_version_ordering_2601_vs_270(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(profiles_mod, "_resolve_latest_via_curl_cffi", lambda alias: None)
        assert (
            resolve_profile(
                "safari", available=("safari184", "safari260", "safari2601", "safari270")
            ).target
            == "safari270"
        )
        assert resolve_profile("safari", available=("safari184", "safari260", "safari2601")).target == (
            "safari2601"
        )
        assert (
            resolve_profile("safari_ios", available=("safari184_ios", "safari260_ios", "safari270_ios")).target
            == "safari270_ios"
        )
        # Underscore vs compact ordering equivalence.
        assert resolve_profile("safari", available=("safari18_4", "safari26_0_1", "safari27_0")).target == (
            "safari27_0"
        )

    def test_random_is_deterministic_per_normalized_host(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(profiles_mod, "_resolve_latest_via_curl_cffi", lambda alias: None)
        available = ("chrome136", "chrome154", "firefox147", "firefox160", "safari2601", "safari270", "edge101", "tor145")

        spec_a1 = resolve_profile("random", host="Example.COM.", available=available)
        spec_a2 = resolve_profile("random", host="  example.com  ", available=available)
        spec_a3 = resolve_profile("random", host="EXAMPLE.COM", available=available)
        assert spec_a1 == spec_a2 == spec_a3
        assert spec_a1.alias == "random"
        assert spec_a1.target in {"chrome154", "firefox160", "safari270"}

        # Match exact SHA-256 selection across ("chrome154", "firefox160", "safari270").
        pool = ("chrome154", "firefox160", "safari270")
        expected_idx = int.from_bytes(hashlib.sha256(b"example.com").digest()[:8], "big") % len(pool)
        assert spec_a1.target == pool[expected_idx]

        # Across many distinct hosts, all three desktop families appear.
        seen_targets = {
            resolve_profile("random", host=f"site-{i}.example.org", available=available).target
            for i in range(40)
        }
        assert seen_targets == {"chrome154", "firefox160", "safari270"}

        # Empty host picks deterministically without touching global RNG.
        assert resolve_profile("random", host="", available=available).target == "chrome154"

    def test_random_falls_back_when_desktop_trio_missing(self) -> None:
        spec = resolve_profile("random", host="example.com", available=("edge101",))
        assert spec.alias == "random"
        assert spec.target == "edge101"
        assert spec.family == "edge"

    def test_concrete_target_exact_case_insensitive_and_underscore_alias(self) -> None:
        spec = resolve_profile("CHROME136", available=("chrome136", "chrome154"))
        assert spec.alias == "chrome136"
        assert spec.target == "chrome136"
        assert spec.family == "chrome"

        # Legacy underscore alias maps to canonical target when canonical is in available.
        spec_legacy = resolve_profile("safari18_0", available=("safari180", "safari270"))
        assert spec_legacy.alias == "safari18_0"
        assert spec_legacy.target == "safari180"
        assert spec_legacy.platform == "macos"

        spec_legacy_ios = resolve_profile("safari18_0_ios", available=("safari180_ios", "safari270_ios"))
        assert spec_legacy_ios.target == "safari180_ios"
        assert spec_legacy_ios.platform == "ios"
        assert spec_legacy_ios.mobile is True

        # Exact underscore target is preserved if that is what available contains.
        spec_exact_us = resolve_profile("safari18_0", available=("safari18_0",))
        assert spec_exact_us.target == "safari18_0"

        # Canonical compact name resolves to underscore entry if only underscore exists.
        spec_compact_to_us = resolve_profile("safari180", available=("safari18_0",))
        assert spec_compact_to_us.target == "safari18_0"

    def test_missing_concrete_version_falls_back_to_latest_in_same_family(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(profiles_mod, "_resolve_latest_via_curl_cffi", lambda alias: None)
        available = ("chrome120", "chrome136", "chrome152_macos", "firefox135", "firefox147", "safari2601", "safari270_ios")

        assert resolve_profile("chrome199", available=available).target == "chrome136"
        assert resolve_profile("chrome150_macos", available=available).target == "chrome152_macos"
        assert resolve_profile("firefox120", available=available).target == "firefox147"
        assert resolve_profile("safari199", available=available).target == "safari2601"
        assert resolve_profile("safari199_ios", available=available).target == "safari270_ios"
        # Missing OS variant falls back to desktop target of same family.
        assert resolve_profile("chrome150_android", available=("chrome120", "chrome136")).target == "chrome136"

    def test_chrome_macos_falls_back_to_desktop_when_no_macos_target(self) -> None:
        spec = resolve_profile("chrome_macos", available=("chrome136", "chrome154"))
        assert spec.target == "chrome154"
        assert spec.family == "chrome"

    def test_chrome133a_suffix_supported(self) -> None:
        spec = resolve_profile("chrome133a", available=("chrome131", "chrome133a", "chrome136"))
        assert spec.target == "chrome133a"
        assert spec.family == "chrome"

    @pytest.mark.parametrize(
        "bad_name",
        [
            "",
            "   ",
            "unknown",
            "brave130",
            "chrome_linux",
            "safari_beta",
            "chrome 154",
            "chrome\r\n",
            "chrome\x00",
        ],
    )
    def test_invalid_or_unknown_names_raise_value_error(self, bad_name: str) -> None:
        with pytest.raises(ValueError):
            resolve_profile(bad_name)

    def test_missing_family_or_empty_available_raises_value_error(self) -> None:
        with pytest.raises(ValueError):
            resolve_profile("chrome199", available=("firefox160",))
        with pytest.raises(ValueError):
            resolve_profile("chrome", available=())
        with pytest.raises(ValueError):
            resolve_profile(123)  # type: ignore[arg-type]


class TestEscalationChain:
    def test_preserves_order_and_deduplicates_by_target(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(profiles_mod, "_resolve_latest_via_curl_cffi", lambda alias: None)
        available = ("chrome154", "firefox160", "safari270", "edge101")
        chain = build_escalation_chain(
            "chrome",
            ("chrome154", "firefox", "chrome199", "safari", "firefox160", "edge"),
            available=available,
        )
        assert [spec.target for spec in chain] == ["chrome154", "firefox160", "safari270", "edge101"]
        assert chain[0].alias == "chrome"

    def test_primary_only_never_empty(self) -> None:
        chain = build_escalation_chain("firefox", available=("firefox135", "firefox160"))
        assert len(chain) == 1
        assert chain[0].family == "firefox"

    def test_deduplicates_random_when_matching_primary(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(profiles_mod, "_resolve_latest_via_curl_cffi", lambda alias: None)
        available = ("chrome154", "firefox160", "safari270")
        rand_spec = resolve_profile("random", host="example.com", available=available)
        chain = build_escalation_chain(rand_spec.target, ("random", "chrome"), host="example.com", available=available)
        assert len(chain) == len({spec.target for spec in chain})
        assert chain[0].target == rand_spec.target


class TestBuildNavigationHeaders:
    def _spec(self) -> BrowserProfileSpec:
        return resolve_profile("chrome", available=("chrome154",))

    def test_emits_only_additive_headers_by_default(self) -> None:
        headers = build_navigation_headers(self._spec())
        assert headers == {"Accept-Language": "en-US,en;q=0.9"}
        lower_keys = {key.lower() for key in headers}
        assert "user-agent" not in lower_keys
        assert not any(key.startswith("sec-ch-ua") for key in lower_keys)
        assert not any(key.startswith("sec-fetch-") for key in lower_keys)
        assert "accept" not in lower_keys

    def test_accept_language_and_referer_behavior(self) -> None:
        headers = build_navigation_headers(
            self._spec(),
            accept_language="de-DE,de;q=0.9",
            referer="https://example.com/",
        )
        assert headers == {
            "Accept-Language": "de-DE,de;q=0.9",
            "Referer": "https://example.com/",
        }

        # Empty values omit those headers.
        assert build_navigation_headers(self._spec(), accept_language="", referer="") == {}
        assert build_navigation_headers(self._spec(), accept_language="   ", referer="   ") == {}

        # extra_headers take precedence case-insensitively without duplicating keys.
        overridden = build_navigation_headers(
            self._spec(),
            accept_language="en-US,en;q=0.9",
            referer="https://default.example/",
            extra_headers=[
                ("accept-language", "fr-FR"),
                ("REFERER", "https://custom.example/"),
                ("X-Custom", "1"),
                ("x-custom", "2"),
            ],
        )
        assert overridden == {
            "accept-language": "fr-FR",
            "REFERER": "https://custom.example/",
            "x-custom": "2",
        }

    def test_strips_hop_by_hop_and_forbidden_headers_case_insensitively(self) -> None:
        extra = {
            "Connection": "keep-alive",
            "Keep-Alive": "timeout=5",
            "Proxy-Connection": "keep-alive",
            "TE": "trailers",
            "Trailer": "Expires",
            "Transfer-Encoding": "chunked",
            "Upgrade": "h2c",
            "Host": "evil.example",
            "Content-Length": "42",
            "X-Keep": "ok",
        }
        headers = build_navigation_headers(self._spec(), accept_language="", extra_headers=extra)
        assert headers == {"X-Keep": "ok"}

    @pytest.mark.parametrize(
        "bot_ua",
        [
            "python-requests/2.32.3",
            "Python-urllib/3.11",
            "my-app httpx/0.27.2",
            "aiohttp/3.10.0",
            "curl/8.7.1",
            "Wget/1.21.4",
        ],
    )
    def test_strips_generic_bot_user_agents(self, bot_ua: str) -> None:
        headers = build_navigation_headers(
            self._spec(),
            accept_language="",
            extra_headers={"User-Agent": bot_ua, "X-Trace": "abc"},
        )
        assert headers == {"X-Trace": "abc"}

    def test_preserves_custom_non_bot_user_agent(self) -> None:
        ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) CustomClient/1.0"
        headers = build_navigation_headers(self._spec(), accept_language="", extra_headers={"User-Agent": ua})
        assert headers == {"User-Agent": ua}

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"accept_language": "en-US\r\nX-Evil: 1"},
            {"referer": "https://example.com/\nInjected"},
            {"referer": "https://example.com/\x00"},
            {"extra_headers": {"X-Test\r\n": "val"}},
            {"extra_headers": {"X-Test": "val\r\nX-Injected: 1"}},
            {"extra_headers": {"X-Test": "bad\x7fvalue"}},
            {"extra_headers": {"Connection": "keep-alive\r\nX-Evil: 1"}},
            {"extra_headers": {"User-Agent": "curl/8.0\nEvil"}},
            {"extra_headers": {"": "empty-name"}},
            {"extra_headers": {"Bad Name": "val"}},
            {"extra_headers": {"Bad:Name": "val"}},
        ],
    )
    def test_rejects_control_chars_and_malformed_headers(self, kwargs: dict[str, Any]) -> None:
        with pytest.raises(ValueError):
            build_navigation_headers(self._spec(), **kwargs)


class TestResolveCurlImpersonateBin:
    def test_explicit_configured_valid_binary_wins(self, tmp_path: Path) -> None:
        configured = _make_stub_exe(tmp_path / "custom" / "curl-impersonate")
        env_bin = _make_stub_exe(tmp_path / "env" / "curl-impersonate")
        result = resolve_curl_impersonate_bin(
            str(configured),
            env={"HERMES_TLS_EXTRACT_CURL_BIN": str(env_bin), "HOME": str(tmp_path), "PATH": ""},
        )
        assert result is not None
        assert Path(result) == configured

    def test_explicit_configured_invalid_returns_none_without_fallthrough(self, tmp_path: Path) -> None:
        env_bin = _make_stub_exe(tmp_path / "env" / "curl-impersonate")
        missing = tmp_path / "does-not-exist"
        assert (
            resolve_curl_impersonate_bin(
                str(missing),
                env={"HERMES_TLS_EXTRACT_CURL_BIN": str(env_bin), "HOME": str(tmp_path), "PATH": ""},
            )
            is None
        )
        # Directory path must also be rejected without falling through.
        assert (
            resolve_curl_impersonate_bin(
                str(tmp_path),
                env={"HERMES_TLS_EXTRACT_CURL_BIN": str(env_bin), "HOME": str(tmp_path), "PATH": ""},
            )
            is None
        )

    def test_explicit_configured_non_executable_returns_none(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        non_exec = _make_stub_exe(tmp_path / "not-exec", executable=False)
        env_bin = _make_stub_exe(tmp_path / "env" / "curl-impersonate")
        if os.name == "nt":
            monkeypatch.setattr(os, "access", lambda p, mode: Path(p) != non_exec)
        assert (
            resolve_curl_impersonate_bin(
                str(non_exec),
                env={"HERMES_TLS_EXTRACT_CURL_BIN": str(env_bin), "HOME": str(tmp_path), "PATH": ""},
            )
            is None
        )

    def test_env_precedence_and_invalid_env_falls_through(self, tmp_path: Path) -> None:
        primary = _make_stub_exe(tmp_path / "primary" / "curl-impersonate")
        legacy = _make_stub_exe(tmp_path / "legacy" / "curl-impersonate")

        primary_result = resolve_curl_impersonate_bin(
            "",
            env={
                "HERMES_TLS_EXTRACT_CURL_BIN": str(primary),
                "AGENT_HTTP_IMPERSONATE_BIN": str(legacy),
                "HOME": str(tmp_path),
                "PATH": "",
            },
        )
        assert primary_result is not None
        assert Path(primary_result) == primary

        legacy_result = resolve_curl_impersonate_bin(
            "",
            env={
                "HERMES_TLS_EXTRACT_CURL_BIN": str(tmp_path / "missing"),
                "AGENT_HTTP_IMPERSONATE_BIN": str(legacy),
                "HOME": str(tmp_path),
                "PATH": "",
            },
        )
        assert legacy_result is not None
        assert Path(legacy_result) == legacy

    def test_vendor_dir_picks_highest_numeric_version(self, tmp_path: Path) -> None:
        vendor = tmp_path / ".local" / "share" / "agent-http" / "vendor"
        _make_stub_exe(vendor / "curl-impersonate-0.9.2" / "curl-impersonate")
        highest = _make_stub_exe(vendor / "curl-impersonate-0.10.1" / "curl-impersonate")
        _make_stub_exe(vendor / "curl-impersonate-0.6.1" / "curl-impersonate")

        result = resolve_curl_impersonate_bin("", env={"HOME": str(tmp_path), "PATH": ""})
        assert result is not None
        assert Path(result) == highest

    def test_path_fallback_prefers_curl_impersonate_then_chrome_variant(self, tmp_path: Path) -> None:
        bin_dir = tmp_path / "bin"
        ext = ".exe" if os.name == "nt" else ""
        chrome_bin = _make_stub_exe(bin_dir / f"curl-impersonate-chrome{ext}")
        chrome_result = resolve_curl_impersonate_bin("", env={"HOME": str(tmp_path), "PATH": str(bin_dir)})
        assert chrome_result is not None
        assert Path(chrome_result) == chrome_bin

        generic_bin = _make_stub_exe(bin_dir / f"curl-impersonate{ext}")
        generic_result = resolve_curl_impersonate_bin("", env={"HOME": str(tmp_path), "PATH": str(bin_dir)})
        assert generic_result is not None
        assert Path(generic_result) == generic_bin

    def test_returns_none_when_nothing_available(self, tmp_path: Path) -> None:
        assert resolve_curl_impersonate_bin("", env={"HOME": str(tmp_path), "PATH": ""}) is None


class TestMapProfileTarget:
    def test_returns_spec_target(self) -> None:
        spec = resolve_profile("chrome", available=("chrome154",))
        assert map_profile_to_curl_impersonate_target(spec) == "chrome154"
