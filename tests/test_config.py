"""Unit tests for models, configuration loading, proxy resolution, and plugin manifest."""

from __future__ import annotations

import dataclasses
import math
import re
import tomllib
import traceback
from pathlib import Path

import pytest
import yaml

import tls_extract
from tls_extract import config as config_mod
from tls_extract import policy as policy_mod
from tls_extract.config import (
    load_config,
    match_domain_rule,
    redact_proxy_url,
    resolve_effective_proxy,
    safe_config_summary,
    validate_proxy_url,
)
from tls_extract.models import (
    DomainRule,
    ExtractConfig,
    ExtractMetadata,
    ExtractResult,
    FetchResponse,
)

VALID_HERMES_SCHEMA_TYPES = {"str", "int", "float", "bool", "list", "dict", "secret"}


class TestExtractConfigValidation:
    def test_defaults(self, clean_env: dict[str, str], tmp_path: Path) -> None:
        cfg = load_config(config_path=tmp_path / "missing.yaml", env=clean_env)
        assert cfg.profile == "chrome"
        assert cfg.escalation_profiles == ("firefox", "safari", "chrome136")
        assert cfg.transport == "auto"
        assert cfg.max_concurrency == 8
        assert cfg.max_per_host == 2
        assert cfg.verify_tls is True
        assert cfg.allow_private_urls is False
        assert cfg.proxy is None
        assert cfg.fallback_proxy is None
        assert cfg.proxy_mode == "auto"
        assert cfg.extract_mode == "auto"
        assert cfg.domain_rules == ()

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"profile": ""},
            {"profile": "   "},
            {"escalation_profiles": ["firefox", ""]},
            {"escalation_profiles": "firefox"},
            {"transport": "httpx"},
            {"proxy_mode": "manual"},
            {"extract_mode": "summary"},
            {"max_concurrency": 0},
            {"max_concurrency": True},
            {"max_per_host": 0},
            {"max_redirects": -1},
            {"max_retries": -1},
            {"max_html_bytes": 1023},
            {"max_pdf_bytes": 512},
            {"connect_timeout_s": 0},
            {"connect_timeout_s": -1.0},
            {"read_timeout_s": math.inf},
            {"read_timeout_s": 10**400},
            {"jitter_min_s": -0.1},
            {"jitter_max_s": 10**400},
            {"total_timeout_s": math.nan},
            {"jitter_min_s": 0.5, "jitter_max_s": 0.2},
            {"retry_backoff_base_s": -1.0},
            {"max_retry_after_s": -1.0},
            {"cache_ttl_s": -5.0},
            {"cache_max_entries": -1},
            {"http3": "true"},
            {"verify_tls": 1},
            {"accept_language": "en-US\r\nX-Injected: 1"},
            {"proxy": "ftp://proxy.example.com:8080"},
            {"proxy": "http://proxy.example.com"},
            {"fallback_proxy": "socks4://127.0.0.1:1080"},
            {"domain_rules": [{"pattern": "example.com"}]},
        ],
    )
    def test_invalid_config_values_raise(self, kwargs: dict) -> None:
        with pytest.raises(ValueError):
            ExtractConfig(**kwargs)

    def test_list_coerced_to_tuple(self) -> None:
        cfg = ExtractConfig(escalation_profiles=["safari", "firefox"])  # type: ignore[arg-type]
        assert cfg.escalation_profiles == ("safari", "firefox")


class TestDomainRule:
    @pytest.mark.parametrize(
        ("pattern", "host", "expected"),
        [
            ("example.com", "example.com", True),
            ("EXAMPLE.COM.", "example.com", True),
            ("example.com", "Example.COM\uff0e", True),
            ("example.com", "sub.example.com", False),
            ("*.example.com", "sub.example.com", True),
            ("*.example.com", "a.b.example.com", True),
            ("*.example.com", "example.com", False),
            ("*.example.com", "evil-example.com", False),
            ("*.example.com", ".example.com", False),
            ("*foo*.example.com", "my-foo-1.example.com", True),
            ("*foo*.example.com", "bar.example.com", False),
            ("*.foo.*.example.com", "a.foo.b.example.com", True),
            ("*.foo.*.example.com", "foo.b.example.com", False),
            ("bücher.example", "xn--bcher-kva.example", True),
            ("xn--bcher-kva.example", "bücher.example", True),
            ("*.bücher.example", "sub.bücher.example", True),
            ("*.bücher.example", "sub.xn--bcher-kva.example", True),
            ("*.bücher.example", "bücher.example", False),
            ("*.xn--bcher-kva.example", "sub.bücher.example", True),
            ("example.com", "", False),
        ],
    )
    def test_matches(self, pattern: str, host: str, expected: bool) -> None:
        rule = DomainRule(pattern=pattern)
        assert rule.matches(host) is expected

    def test_headers_mapping_and_validation(self) -> None:
        rule = DomainRule(pattern="example.com", headers={"X-Custom": "val"})  # type: ignore[arg-type]
        assert rule.headers == (("X-Custom", "val"),)

        with pytest.raises(ValueError):
            DomainRule(pattern="example.com", headers={"X-Bad": "a\r\nb"})  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            DomainRule(pattern="   ")
        with pytest.raises(ValueError):
            DomainRule(pattern="example.com", timeout_s=0)

    def test_first_matching_rule_wins(self) -> None:
        r1 = DomainRule(pattern="docs.example.com", profile="firefox")
        r2 = DomainRule(pattern="*.example.com", profile="safari")
        cfg = ExtractConfig(domain_rules=(r1, r2))
        assert match_domain_rule("docs.example.com", cfg) is r1
        assert match_domain_rule("api.example.com", cfg) is r2
        assert match_domain_rule("other.org", cfg) is None


class TestLoadConfigPrecedence:
    def test_missing_yaml_is_ignored(self, tmp_path: Path, clean_env: dict[str, str]) -> None:
        cfg = load_config(config_path=tmp_path / "does-not-exist.yaml", env=clean_env)
        assert cfg.max_concurrency == 8

    def test_empty_yaml_is_ignored(self, tmp_path: Path, clean_env: dict[str, str]) -> None:
        cfg_file = tmp_path / "config.yaml"
        cfg_file.write_text("", encoding="utf-8")
        cfg = load_config(config_path=cfg_file, env=clean_env)
        assert cfg.profile == "chrome"

    def test_invalid_yaml_raises_value_error(self, tmp_path: Path, clean_env: dict[str, str]) -> None:
        secret = "supersecret_yaml_pw_999"
        cfg_file = tmp_path / "bad.yaml"
        cfg_file.write_text(f"proxy: [http://alice:{secret}@proxy.example.com:8080\n", encoding="utf-8")
        try:
            load_config(config_path=cfg_file, env=clean_env)
        except ValueError as exc:
            formatted = traceback.format_exc()
            assert "invalid YAML" in str(exc)
            assert "line" in str(exc)
            assert "column" in str(exc)
            assert secret not in str(exc)
            assert secret not in formatted
            assert exc.__cause__ is None
            assert exc.__suppress_context__ is True
        else:
            pytest.fail("Expected ValueError for malformed YAML")

    def test_non_mapping_yaml_raises_value_error(self, tmp_path: Path, clean_env: dict[str, str]) -> None:
        cfg_file = tmp_path / "list.yaml"
        cfg_file.write_text("- a\n- b\n", encoding="utf-8")
        with pytest.raises(ValueError, match="mapping"):
            load_config(config_path=cfg_file, env=clean_env)

    def test_full_precedence_order(self, tmp_path: Path) -> None:
        cfg_file = tmp_path / "config.yaml"
        cfg_file.write_text(
            yaml.safe_dump(
                {
                    "profile": "safari",
                    "max_concurrency": 4,
                    "max_per_host": 3,
                    "max_retries": 5,
                    "proxy": "http://yamluser:yamlpass@proxy.yaml.local:8080",
                    "escalation_profiles": ["firefox", "chrome136"],
                    "domain_rules": [
                        {
                            "pattern": "*.example.com",
                            "profile": "firefox",
                            "headers": {"Accept": "text/html"},
                            "timeout_s": 12,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        plugin_settings = {
            "profile": "firefox",
            "max_concurrency": 6,
            "max_retries": 4,
            # Empty default materialized from plugin schema must not wipe YAML proxy.
            "proxy": "",
        }
        env = {
            "HERMES_TLS_EXTRACT_CONFIG": str(cfg_file),
            "HERMES_TLS_EXTRACT_PROFILE": "chrome136",
            "HERMES_TLS_EXTRACT_MAX_RETRIES": "3",
            "HERMES_TLS_EXTRACT_VERIFY_TLS": "false",
            "HERMES_TLS_EXTRACT_ESCALATION_PROFILES": "safari, firefox",
        }
        overrides = {
            "profile": "chrome142",
        }

        cfg = load_config(plugin_settings=plugin_settings, env=env, overrides=overrides)
        assert cfg.profile == "chrome142"  # overrides > env > plugin > yaml
        assert cfg.max_retries == 3  # env > plugin > yaml
        assert cfg.max_concurrency == 6  # plugin > yaml
        assert cfg.max_per_host == 3  # yaml > default
        assert cfg.verify_tls is False  # env bool parsed
        assert cfg.escalation_profiles == ("safari", "firefox")  # env csv parsed
        assert cfg.proxy == "http://yamluser:yamlpass@proxy.yaml.local:8080"
        assert len(cfg.domain_rules) == 1
        assert cfg.domain_rules[0].pattern == "*.example.com"
        assert cfg.domain_rules[0].headers == (("Accept", "text/html"),)

    def test_override_none_clears_proxy(self, tmp_path: Path, clean_env: dict[str, str]) -> None:
        cfg_file = tmp_path / "config.yaml"
        cfg_file.write_text("proxy: http://127.0.0.1:8080\n", encoding="utf-8")
        cfg = load_config(config_path=cfg_file, env=clean_env, overrides={"proxy": None})
        assert cfg.proxy is None

    def test_force_disable_private_always_wins(self, tmp_path: Path) -> None:
        cfg_file = tmp_path / "config.yaml"
        cfg_file.write_text("allow_private_urls: true\n", encoding="utf-8")
        cfg = load_config(
            config_path=cfg_file,
            plugin_settings={"allow_private_urls": True},
            env={"HERMES_TLS_EXTRACT_ALLOW_PRIVATE_URLS": "true"},
            overrides={"allow_private_urls": True},
            force_disable_private=True,
        )
        assert cfg.allow_private_urls is False

        cfg_allowed = load_config(
            config_path=cfg_file,
            env={},
            force_disable_private=False,
        )
        assert cfg_allowed.allow_private_urls is True

    def test_malformed_values_raise_without_leaking_secret(self, clean_env: dict[str, str]) -> None:
        secret = "super-secret-password-99"
        with pytest.raises(ValueError) as exc_info:
            load_config(
                env={**clean_env, "HERMES_TLS_EXTRACT_PROXY": f"ftp://alice:{secret}@proxy.example.com:21"}
            )
        assert secret not in str(exc_info.value)

        with pytest.raises(ValueError):
            load_config(env={**clean_env, "HERMES_TLS_EXTRACT_MAX_CONCURRENCY": "not-an-int"})
        with pytest.raises(ValueError):
            load_config(env={**clean_env, "HERMES_TLS_EXTRACT_HTTP3": "maybe"})
        with pytest.raises(ValueError):
            load_config(env={**clean_env, "HERMES_TLS_EXTRACT_READ_TIMEOUT_S": "inf"})
        with pytest.raises(ValueError, match="finite"):
            load_config(overrides={"read_timeout_s": 10**400}, env=clean_env)

    def test_valid_higher_layer_overrides_invalid_lower_layer(
        self, tmp_path: Path, clean_env: dict[str, str]
    ) -> None:
        cfg_file = tmp_path / "bad-values.yaml"
        cfg_file.write_text("max_retries: wrong\nallow_private_urls: bad\n", encoding="utf-8")
        cfg = load_config(
            config_path=cfg_file,
            env=clean_env,
            overrides={"max_retries": 3},
            force_disable_private=True,
        )
        assert cfg.max_retries == 3
        assert cfg.allow_private_urls is False

    def test_default_config_path_isolated_by_conftest(self, clean_env: dict[str, str]) -> None:
        assert not config_mod.DEFAULT_CONFIG_PATH.exists()
        cfg = load_config(env=clean_env)
        assert cfg.profile == "chrome"


class TestProxyHelpersAndRedaction:
    @pytest.mark.parametrize(
        "valid_proxy",
        [
            "http://127.0.0.1:8080",
            "https://user:pass@proxy.example.com:8443",
            "socks5://127.0.0.1:1080",
            "socks5h://u:p@proxy.example.com:1080",
            "http://[::1]:8080",
        ],
    )
    def test_validate_proxy_url_valid(self, valid_proxy: str) -> None:
        assert validate_proxy_url(valid_proxy) == valid_proxy

    @pytest.mark.parametrize(
        "bad_proxy",
        [
            "",
            "http://proxy.example.com",
            "ftp://user:secret@proxy.example.com:21",
            "http://user:secret@proxy.example.com:99999",
            "http://:8080",
            "http://user:secret@proxy.example.com:8080/path",
            "http://user:secret@proxy.example.com:8080?x=1",
            "http://proxy.example.com:8080\r\nX: 1",
        ],
    )
    def test_validate_proxy_url_invalid_never_leaks_secret(self, bad_proxy: str) -> None:
        with pytest.raises(ValueError) as exc_info:
            validate_proxy_url(bad_proxy)
        assert "secret" not in str(exc_info.value)

    def test_redact_proxy_url(self) -> None:
        assert redact_proxy_url(None) is None
        assert redact_proxy_url("") is None
        assert redact_proxy_url("http://proxy.example.com:8080") == "http://proxy.example.com:8080"
        assert (
            redact_proxy_url("socks5h://alice:s3cr3t@proxy.example.com:1080")
            == "socks5h://***:***@proxy.example.com:1080"
        )
        assert redact_proxy_url("http://tokenonly@proxy.example.com:8080") == "http://***@proxy.example.com:8080"
        assert redact_proxy_url("https://u:p@[::1]:8443") == "https://***:***@[::1]:8443"
        assert redact_proxy_url("not a valid :// url s3cr3t") == "<redacted-invalid-proxy>"

    def test_resolve_effective_proxy_modes(self) -> None:
        env = {"HTTPS_PROXY": "http://env-proxy:8080", "NO_PROXY": "internal.example.com,.local"}
        rule_override = DomainRule(pattern="special.example.com", proxy="socks5h://rule-proxy:1080")
        rule_bypass = DomainRule(pattern="direct.example.com", bypass_proxy=True)
        cfg = ExtractConfig(
            proxy="http://global-proxy:8080",
            fallback_proxy="http://fallback-proxy:8080",
            domain_rules=(rule_override, rule_bypass),
        )

        assert resolve_effective_proxy("other.com", cfg, None, env=env) == "http://global-proxy:8080"
        assert (
            resolve_effective_proxy("special.example.com", cfg, rule_override, env=env)
            == "socks5h://rule-proxy:1080"
        )
        assert resolve_effective_proxy("direct.example.com", cfg, rule_bypass, env=env) is None
        assert (
            resolve_effective_proxy("other.com", cfg, None, use_fallback=True, env=env)
            == "http://fallback-proxy:8080"
        )
        assert resolve_effective_proxy("direct.example.com", cfg, rule_bypass, use_fallback=True, env=env) is None

        cfg_direct = ExtractConfig(proxy="http://global-proxy:8080", proxy_mode="direct")
        assert resolve_effective_proxy("other.com", cfg_direct, None, env=env) is None
        assert resolve_effective_proxy("other.com", cfg_direct, None, use_fallback=True, env=env) is None

        cfg_env = ExtractConfig(proxy="http://global-proxy:8080", proxy_mode="env")
        assert resolve_effective_proxy("other.com", cfg_env, None, env=env) == "http://env-proxy:8080"
        assert resolve_effective_proxy("internal.example.com", cfg_env, None, env=env) is None
        assert resolve_effective_proxy("svc.local", cfg_env, None, env=env) is None

        cfg_auto_no_global = ExtractConfig(proxy_mode="auto")
        assert resolve_effective_proxy("other.com", cfg_auto_no_global, None, env=env) == "http://env-proxy:8080"
        assert (
            resolve_effective_proxy("other.com", cfg_auto_no_global, None, use_fallback=True, env=env) is None
        )

    def test_resolve_effective_proxy_idn_no_proxy(self) -> None:
        env = {"HTTPS_PROXY": "http://env-proxy:8080", "NO_PROXY": "bücher.example,.münchen.example"}
        cfg = ExtractConfig(proxy_mode="env")
        assert resolve_effective_proxy("xn--bcher-kva.example", cfg, None, env=env) is None
        assert resolve_effective_proxy("sub.xn--mnchen-3ya.example", cfg, None, env=env) is None
        assert resolve_effective_proxy("public.example", cfg, None, env=env) == "http://env-proxy:8080"

        env_puny = {"HTTPS_PROXY": "http://env-proxy:8080", "NO_PROXY": "xn--bcher-kva.example"}
        assert resolve_effective_proxy("bücher.example", cfg, None, env=env_puny) is None

    def test_resolve_effective_proxy_ipv6_no_proxy_with_port(self) -> None:
        cfg = ExtractConfig(proxy_mode="env")
        env = {"HTTPS_PROXY": "http://env-proxy:8080", "NO_PROXY": "[2001:db8::1]:443,[::1]:8080"}
        assert resolve_effective_proxy("2001:db8::1", cfg, None, env=env) is None
        assert resolve_effective_proxy("[2001:db8::1]", cfg, None, env=env) is None
        assert resolve_effective_proxy("::1", cfg, None, env=env) is None
        assert resolve_effective_proxy("2001:db8::2", cfg, None, env=env) == "http://env-proxy:8080"

        env_no_port = {"HTTPS_PROXY": "http://env-proxy:8080", "NO_PROXY": "[2001:db8::1]"}
        assert resolve_effective_proxy("2001:db8::1", cfg, None, env=env_no_port) is None

    def test_resolve_effective_proxy_sanitizes_agy_env(self) -> None:
        agy_env = {
            "https_proxy": policy_mod.AGY_PROXY_URL,
            "http_proxy": policy_mod.AGY_PROXY_URL,
            "SSL_CERT_FILE": policy_mod.AGY_MITM_CA,
        }
        snapshot = dict(agy_env)
        cfg_auto = ExtractConfig(proxy_mode="auto")
        cfg_env = ExtractConfig(proxy_mode="env")
        cfg_direct = ExtractConfig(proxy_mode="direct")
        rule_bypass = DomainRule(pattern="googleapis.com", bypass_proxy=True)

        # Stripped for external hosts in both auto and env modes
        assert resolve_effective_proxy("example.com", cfg_auto, None, env=agy_env) is None
        assert resolve_effective_proxy("example.com", cfg_env, None, env=agy_env) is None
        # Preserved for googleapis.com unless direct or bypass_proxy
        assert (
            resolve_effective_proxy("storage.googleapis.com", cfg_auto, None, env=agy_env)
            == policy_mod.AGY_PROXY_URL
        )
        assert (
            resolve_effective_proxy("storage.googleapis.com", cfg_env, None, env=agy_env)
            == policy_mod.AGY_PROXY_URL
        )
        assert resolve_effective_proxy("storage.googleapis.com", cfg_direct, None, env=agy_env) is None
        assert resolve_effective_proxy("googleapis.com", cfg_auto, rule_bypass, env=agy_env) is None
        # Never mutates caller env dict
        assert agy_env == snapshot

        # Genuine external proxy is honored even with external host
        ext_env = {"https_proxy": "http://ext-proxy.example.com:8080"}
        assert (
            resolve_effective_proxy("example.com", cfg_auto, None, env=ext_env)
            == "http://ext-proxy.example.com:8080"
        )

    def test_sensitive_header_names_shared_with_policy(self) -> None:
        assert "authorization" in policy_mod.SENSITIVE_HEADER_NAMES
        assert "proxy-authorization" in policy_mod.SENSITIVE_HEADER_NAMES
        assert "cookie" in policy_mod.SENSITIVE_HEADER_NAMES
        assert "x-api-key" in policy_mod.SENSITIVE_HEADER_NAMES
        assert "api-key" in policy_mod.SENSITIVE_HEADER_NAMES
        assert "x-auth-token" in policy_mod.SENSITIVE_HEADER_NAMES
        cfg = ExtractConfig(
            domain_rules=(
                DomainRule(
                    pattern="example.com",
                    headers=tuple((name, f"secret-{i}") for i, name in enumerate(policy_mod.SENSITIVE_HEADER_NAMES)),
                ),
            )
        )
        summary = safe_config_summary(cfg)
        assert all(item["value"] == "***" for item in summary["domain_rules"][0]["headers"])

    def test_safe_config_summary_redacts_all_credentials(self) -> None:
        cfg = ExtractConfig(
            proxy="http://u1:pw1@proxy1.example.com:8080",
            fallback_proxy="socks5h://u2:pw2@proxy2.example.com:1080",
            domain_rules=(
                DomainRule(
                    pattern="*.example.com",
                    proxy="https://u3:pw3@proxy3.example.com:8443",
                    headers=(("Authorization", "Bearer topsecret"), ("X-Mode", "fast")),
                ),
            ),
        )
        summary = safe_config_summary(cfg)
        rendered = repr(summary)
        for secret in ("pw1", "pw2", "pw3", "topsecret", "u1", "u2", "u3"):
            assert secret not in rendered
        assert summary["proxy"] == "http://***:***@proxy1.example.com:8080"
        assert summary["fallback_proxy"] == "socks5h://***:***@proxy2.example.com:1080"
        assert summary["domain_rules"][0]["proxy"] == "https://***:***@proxy3.example.com:8443"
        assert summary["domain_rules"][0]["headers"] == [
            {"name": "Authorization", "value": "***"},
            {"name": "X-Mode", "value": "fast"},
        ]


class TestHermesResultContract:
    def test_success_result_redirect_contract_and_no_raw_html(self) -> None:
        requested_url = "https://example.com/old"
        final_url = "https://example.com/new"
        clean_markdown = "# Hello\n\nBody text."
        meta = ExtractMetadata(
            source_url=requested_url,
            final_url=final_url,
            status_code=200,
            title="Hello",
            author="Ada",
            profile="chrome",
            elapsed_ms=123.456,
            page_count=3,
        )
        result = ExtractResult(
            url=final_url,
            title="Hello",
            content=clean_markdown,
            error=None,
            metadata=meta,
            raw_html="<h1>Hello</h1><p>Body text.</p>",
        )
        payload = result.to_hermes_dict()
        assert "error" not in payload
        assert "raw_html" not in payload
        assert payload["url"] == final_url
        assert payload["title"] == "Hello"
        assert payload["content"] == clean_markdown
        assert (payload["raw_content"] or payload["content"]) == clean_markdown
        assert "<h1>" not in payload["raw_content"]
        assert payload["metadata"]["sourceURL"] == requested_url
        assert payload["metadata"]["finalURL"] == final_url
        assert payload["metadata"]["title"] == "Hello"
        assert payload["metadata"]["statusCode"] == 200
        assert payload["metadata"]["author"] == "Ada"
        assert payload["metadata"]["elapsedMs"] == 123.46
        assert payload["metadata"]["pageCount"] == 3
        assert "blockKind" not in payload["metadata"]
        assert "publishedDate" not in payload["metadata"]

    def test_error_result_includes_error_and_fallback_metadata(self) -> None:
        result = ExtractResult(url="https://example.com/fail", error="HTTP 404 from origin")
        payload = result.to_hermes_dict()
        assert payload["error"] == "HTTP 404 from origin"
        assert payload["metadata"] == {
            "sourceURL": "https://example.com/fail",
            "finalURL": "https://example.com/fail",
            "title": "",
            "statusCode": None,
        }

    def test_fetch_response_defaults(self) -> None:
        resp = FetchResponse(
            requested_url="https://example.com",
            final_url="https://example.com",
            status_code=200,
        )
        assert resp.body == b""
        assert resp.headers == {}
        assert resp.redirect_chain == []
        assert resp.proxy_used is False
        assert resp.from_cache is False
        assert resp.not_modified is False


class TestManifestAndPackaging:
    def test_plugin_yaml_schema(self, repo_root: Path) -> None:
        manifest = yaml.safe_load((repo_root / "plugin.yaml").read_text(encoding="utf-8"))
        assert manifest["manifest_version"] == 2
        assert manifest["name"] == "hermes-tls-extract"
        assert manifest["version"] == tls_extract.__version__
        assert manifest["kind"] == "backend"
        assert manifest["provides_web_providers"] == ["tls-extract"]
        assert manifest["provides_tools"] == []
        assert manifest["provides_hooks"] == []

        schema = manifest["config_schema"]
        config_fields = {f.name for f in dataclasses.fields(ExtractConfig)}
        assert set(schema.keys()).issubset(config_fields)
        for key, spec in schema.items():
            assert spec["type"] in VALID_HERMES_SCHEMA_TYPES, f"invalid schema type for {key}: {spec['type']}"
        assert schema["proxy"]["type"] == "secret"
        assert schema["fallback_proxy"]["type"] == "secret"
        assert schema["domain_rules"]["type"] == "list"

        optional_env = manifest["optional_env"]
        assert isinstance(optional_env, list)
        assert "HERMES_TLS_EXTRACT_PROXY" in optional_env
        assert "HERMES_TLS_EXTRACT_CONFIG" in optional_env
        for entry in optional_env:
            assert re.fullmatch(r"[A-Z][A-Z0-9_]*", entry), f"not UPPER_SNAKE_CASE: {entry}"

    def test_pyproject_toml_consistent(self, repo_root: Path) -> None:
        data = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
        assert data["build-system"]["requires"] == ["setuptools>=77"]
        assert data["project"]["name"] == "hermes-tls-extract"
        assert data["project"]["version"] == tls_extract.__version__
        assert data["project"]["license"] == "MIT"
        assert data["project"]["requires-python"] == ">=3.11"
        assert data["project"]["readme"] == "README.md"
        assert (repo_root / data["project"]["readme"]).is_file()
        assert data["project"]["scripts"] == {"hermes-tls-extract": "tls_extract.cli:main"}

    def test_safe_config_summary_redacts_header_url_credentials(self) -> None:
        from tls_extract.config import safe_config_summary
        from tls_extract.models import DomainRule

        cfg = ExtractConfig(
            domain_rules=(
                DomainRule(
                    pattern="example.org",
                    headers=(
                        ("Authorization", "Bearer topsecret"),
                        ("Referer", "https://user:refsecret@example.com/path"),
                        ("X-Ok", "plain"),
                    ),
                ),
            )
        )
        summary = safe_config_summary(cfg)
        headers = summary["domain_rules"][0]["headers"]
        assert headers == [
            {"name": "Authorization", "value": "***"},
            {"name": "Referer", "value": "https://***@example.com/path"},
            {"name": "X-Ok", "value": "plain"},
        ]

    def test_safe_config_summary_masks_shared_sensitive_header_values_across_rules(self) -> None:
        from tls_extract.config import safe_config_summary
        from tls_extract.models import DomainRule

        cfg = ExtractConfig(
            domain_rules=(
                DomainRule(
                    pattern="one.example.org",
                    headers=(
                        ("Authorization", "Bearer SHARED_TOKEN_1"),
                        ("X-Same-Rule", "Bearer SHARED_TOKEN_1"),
                        ("X-Ok", "plain"),
                    ),
                ),
                DomainRule(
                    pattern="two.example.org",
                    headers=(
                        ("X-Cross-Rule", "Bearer SHARED_TOKEN_1"),
                        ("X-Distinct", "keep-me"),
                    ),
                ),
            )
        )
        summary = safe_config_summary(cfg)
        assert summary["domain_rules"][0]["headers"] == [
            {"name": "Authorization", "value": "***"},
            {"name": "X-Same-Rule", "value": "***"},
            {"name": "X-Ok", "value": "plain"},
        ]
        assert summary["domain_rules"][1]["headers"] == [
            {"name": "X-Cross-Rule", "value": "***"},
            {"name": "X-Distinct", "value": "keep-me"},
        ]

    def test_load_config_rejects_symlink_loop(self, tmp_path: Path, clean_env: dict[str, str]) -> None:
        from tls_extract.config import load_config

        p1 = tmp_path / "loop1.yaml"
        p2 = tmp_path / "loop2.yaml"
        p1.symlink_to(p2)
        p2.symlink_to(p1)
        with pytest.raises(ValueError, match="failed to read config file"):
            load_config(config_path=p1, env=clean_env)

    def test_safe_config_summary_redacts_reused_sensitive_values_outside_headers(self) -> None:
        from tls_extract.config import safe_config_summary
        from tls_extract.models import DomainRule

        marker = "Bearer REUSED_SECRET_MARKER_99"
        proxy_url = "http://user:REUSED_PROXY_PASS_99@proxy.example:8080"
        cfg = ExtractConfig(
            accept_language=marker,
            curl_impersonate_bin=marker,
            escalation_profiles=(marker, "firefox"),
            proxy=proxy_url,
            domain_rules=(
                DomainRule(
                    pattern="one.example.org",
                    headers=(
                        ("Authorization", marker),
                        ("X-Mirror", marker),
                        ("X-Proxy-Copy", proxy_url),
                        ("X-Ok", "keep-visible"),
                    ),
                ),
            ),
        )
        summary = safe_config_summary(cfg)
        serialized = str(summary)
        assert "REUSED_SECRET_MARKER_99" not in serialized
        assert "REUSED_PROXY_PASS_99" not in serialized
        assert summary["accept_language"] == "***"
        assert summary["curl_impersonate_bin"] == "***"
        assert summary["escalation_profiles"] == ["***", "firefox"]
        assert summary["proxy"] == "http://***:***@proxy.example:8080"
        assert summary["domain_rules"][0]["headers"] == [
            {"name": "Authorization", "value": "***"},
            {"name": "X-Mirror", "value": "***"},
            {"name": "X-Proxy-Copy", "value": "http://***:***@proxy.example:8080"},
            {"name": "X-Ok", "value": "keep-visible"},
        ]

    def test_redact_config_text_masks_sensitive_values_and_proxies(self) -> None:
        from tls_extract.config import redact_config_text
        from tls_extract.models import DomainRule

        cfg = ExtractConfig(
            proxy="http://alice:pwsecret@proxy.example:8080",
            domain_rules=(
                DomainRule(
                    pattern="example.org",
                    headers=(
                        ("Authorization", "Bearer TOP_SECRET_TOKEN"),
                        ("X-Short", "plain"),
                        ("Cookie", "x"),
                    ),
                ),
            ),
        )
        assert (
            redact_config_text(cfg, "Unknown browser profile: 'Bearer TOP_SECRET_TOKEN'")
            == "Unknown browser profile: '***'"
        )
        assert (
            redact_config_text(cfg, "Unknown browser profile: 'TOP_SECRET_TOKEN'")
            == "Unknown browser profile: '***'"
        )
        assert (
            redact_config_text(cfg, "Bad token TOP_SECRET_TOKEN via http://alice:pwsecret@proxy.example:8080")
            == "Bad token *** via http://***@proxy.example:8080"
        )
        assert redact_config_text(cfg, "Unknown profile: 'x' in example") == "Unknown profile: '***' in example"
        assert redact_config_text(cfg, "Bearer TOP_SECRET_TOKEN") == "***"

    def test_expand_sensitive_header_tokens(self) -> None:
        from tls_extract.config import expand_sensitive_header_tokens

        assert expand_sensitive_header_tokens("") == ()
        assert expand_sensitive_header_tokens("   ") == ()
        assert expand_sensitive_header_tokens("plain") == ("plain",)
        assert expand_sensitive_header_tokens("  Bearer SYNTH_TOK  ") == (
            "  Bearer SYNTH_TOK  ",
            "Bearer SYNTH_TOK",
            "SYNTH_TOK",
        )
        assert expand_sensitive_header_tokens("Basic dXNlcjpwYXNz") == (
            "Basic dXNlcjpwYXNz",
            "dXNlcjpwYXNz",
        )
        assert expand_sensitive_header_tokens("token MY_API_KEY") == (
            "token MY_API_KEY",
            "MY_API_KEY",
        )

    def test_matches_sensitive_header_value_reverse_and_changed_scheme(self) -> None:
        from tls_extract.config import matches_sensitive_header_value, safe_config_summary
        from tls_extract.models import DomainRule

        sens = {"SYNTHETIC_R22_MARK"}
        assert matches_sensitive_header_value("Bearer SYNTHETIC_R22_MARK", sens) is True
        assert matches_sensitive_header_value("bearer SYNTHETIC_R22_MARK", sens) is True
        assert matches_sensitive_header_value("Token SYNTHETIC_R22_MARK", sens) is True
        assert matches_sensitive_header_value("visible", sens) is False

        cfg = ExtractConfig(
            accept_language="Token SYNTHETIC_R22_MARK",
            domain_rules=(
                DomainRule(
                    pattern="one.example.org",
                    headers=(
                        ("X-Api-Key", "SYNTHETIC_R22_MARK"),
                        ("X-Mirror", "Bearer SYNTHETIC_R22_MARK"),
                        ("X-Ok", "visible"),
                    ),
                ),
                DomainRule(
                    pattern="two.example.org",
                    headers=(
                        ("Authorization", "Bearer SYNTHETIC_R22_OTHER"),
                        ("X-Lower", "bearer SYNTHETIC_R22_OTHER"),
                        ("X-Token", "Token SYNTHETIC_R22_OTHER"),
                        ("X-Keep", "still-visible"),
                    ),
                ),
            ),
        )
        summary = safe_config_summary(cfg)
        text = str(summary)
        assert "SYNTHETIC_R22_MARK" not in text
        assert "SYNTHETIC_R22_OTHER" not in text
        assert summary["accept_language"] == "***"
        assert summary["domain_rules"][0]["headers"] == [
            {"name": "X-Api-Key", "value": "***"},
            {"name": "X-Mirror", "value": "***"},
            {"name": "X-Ok", "value": "visible"},
        ]
        assert summary["domain_rules"][1]["headers"] == [
            {"name": "Authorization", "value": "***"},
            {"name": "X-Lower", "value": "***"},
            {"name": "X-Token", "value": "***"},
            {"name": "X-Keep", "value": "still-visible"},
        ]

    def test_load_config_require_config_file(self, tmp_path: Path, clean_env: dict[str, str]) -> None:
        from tls_extract.config import load_config

        missing = tmp_path / "missing.yaml"
        cfg_dir = tmp_path / "cfg-dir"
        cfg_dir.mkdir()

        assert load_config(config_path=missing, env=clean_env).profile == "chrome"
        assert load_config(config_path=cfg_dir, env=clean_env).profile == "chrome"

        with pytest.raises(ValueError, match="config file not found"):
            load_config(config_path=missing, env=clean_env, require_config_file=True)
        with pytest.raises(ValueError, match="not a regular file"):
            load_config(config_path=cfg_dir, env=clean_env, require_config_file=True)
