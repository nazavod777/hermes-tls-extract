"""Unit tests for tls_extract.policy."""

from __future__ import annotations

import asyncio
import email.utils
import re
import socket
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from curl_cffi import Curl, CurlOpt
from curl_cffi.curl import CurlError

from tls_extract.policy import (
    AGY_CA_BUNDLE,
    AGY_MITM_CA,
    AGY_PROXY_URL,
    SENSITIVE_HEADER_NAMES,
    BlockClassification,
    PolicyError,
    ResolvedTarget,
    SSRFBlockedError,
    URLValidationResult,
    _format_resolve_entry,
    classify_response_block,
    format_origin_http_error,
    is_abortable_binary_content_type,
    is_agy_ca_file,
    is_agy_proxy_value,
    is_private_ip,
    is_same_origin,
    normalize_host,
    redact_text_secrets,
    redact_url_credentials,
    resolve_and_validate_target,
    resolve_redirect_url,
    sanitize_env_for_external,
    strip_cross_origin_headers,
    validate_url,
)

# Exact Hermes Agent origin HTTP error contract.
HERMES_ORIGIN_HTTP_ERROR_RE = re.compile(r"HTTP \d{3} from origin(?::|$)")


def test_exception_hierarchy() -> None:
    assert issubclass(PolicyError, ValueError)
    assert issubclass(SSRFBlockedError, PolicyError)


class TestNormalizeHost:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("Example.COM", "example.com"),
            ("  example.com.  ", "example.com"),
            ("[2606:2800:220:1:248:1893:25c8:1946]", "2606:2800:220:1:248:1893:25c8:1946"),
            ("localhost\u3002", "localhost"),
            ("sub\uff0elocalhost\uff61", "sub.localhost"),
            ("\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54\u3002", "localhost"),
            ("b\u00fccher.example", "xn--bcher-kva.example"),
            ("", ""),
            ("...", ""),
        ],
    )
    def test_normalize_variants(self, raw: str, expected: str) -> None:
        assert normalize_host(raw) == expected

    def test_invalid_idna_falls_back_cleanly(self) -> None:
        result = normalize_host("a" * 70 + "\u00fc.example")
        assert isinstance(result, str)
        assert not result.isascii()

    def test_mismatched_brackets_preserved_for_rejection(self) -> None:
        assert normalize_host("[127.0.0.1") == "[127.0.0.1"


class TestIsPrivateIP:
    @pytest.mark.parametrize(
        ("ip", "reason"),
        [
            ("127.0.0.1", "loopback"),
            ("127.255.255.254", "loopback"),
            ("::1", "loopback"),
            ("[::1]", "loopback"),
            ("0.0.0.0", "unspecified"),
            ("0.1.2.3", "unspecified"),
            ("::", "unspecified"),
            ("10.0.0.1", "private-ip"),
            ("172.16.0.1", "private-ip"),
            ("172.31.255.255", "private-ip"),
            ("192.168.1.1", "private-ip"),
            ("fc00::1", "private-ip"),
            ("fd00:ec2::254", "private-ip"),
            ("100.64.0.1", "cgnat"),
            ("100.127.255.254", "cgnat"),
            ("169.254.169.254", "link-local"),
            ("fe80::1", "link-local"),
            ("fe80::1%eth0", "link-local"),
            ("224.0.0.1", "multicast"),
            ("ff02::1", "multicast"),
            ("198.18.0.1", "reserved"),
            ("192.0.0.1", "reserved"),
            ("192.0.2.1", "reserved"),
            ("198.51.100.1", "reserved"),
            ("203.0.113.1", "reserved"),
            ("240.0.0.1", "reserved"),
            ("255.255.255.255", "reserved"),
            ("2001:db8::1", "reserved"),
            # IPv4-mapped IPv6
            ("::ffff:127.0.0.1", "loopback"),
            ("[::ffff:127.0.0.1]", "loopback"),
            ("::ffff:7f00:1", "loopback"),
            ("0:0:0:0:0:ffff:10.0.0.5", "private-ip"),
            ("::ffff:169.254.169.254", "link-local"),
            # NAT64 & IPv4-compatible & 6to4
            ("64:ff9b::127.0.0.1", "loopback"),
            ("64:ff9b::a9fe:a9fe", "link-local"),
            ("64:ff9b:1::1", "private-ip"),
            ("::127.0.0.1", "loopback"),
            ("2002:7f00:0001::", "loopback"),
            ("2001:0000:4136:e378:8000:63bf:80ff:fffe", "loopback"),
            # Legacy/abbreviated/octal/hex/decimal IPv4 literals
            ("0177.0.0.1", "loopback"),
            ("0x7f000001", "loopback"),
            ("0x7f.0.0.1", "loopback"),
            ("2130706433", "loopback"),
            ("127.1", "loopback"),
            ("127.0.1", "loopback"),
            ("0", "unspecified"),
            ("012.0.0.1", "private-ip"),
            ("0251.0376.0251.0376", "link-local"),
            ("2852039166", "link-local"),
        ],
    )
    def test_blocked_ips(self, ip: str, reason: str) -> None:
        blocked, got_reason = is_private_ip(ip)
        assert blocked is True
        assert got_reason == reason

    @pytest.mark.parametrize(
        "ip",
        [
            "93.184.216.34",
            "1.1.1.1",
            "8.8.8.8",
            "172.15.255.255",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.0",
            "2606:2800:220:1:248:1893:25c8:1946",
            "::ffff:93.184.216.34",
            "64:ff9b::93.184.216.34",
            "example.com",
            "",
        ],
    )
    def test_public_or_non_ip(self, ip: str) -> None:
        assert is_private_ip(ip) == (False, "")


class TestValidateURL:
    def test_valid_urls(self) -> None:
        res = validate_url("https://EXAMPLE.COM:443/docs/page?a=1&b=2#section")
        assert isinstance(res, URLValidationResult)
        assert res.ok is True
        assert res.normalized_url == "https://example.com/docs/page?a=1&b=2"
        assert res.host == "example.com"
        assert res.port == 443
        assert res.scheme == "https"
        assert res.reason == ""

        res_port = validate_url("http://example.com:8080/api")
        assert res_port.ok is True
        assert res_port.normalized_url == "http://example.com:8080/api"
        assert res_port.port == 8080

        res_ipv6 = validate_url("https://[2606:2800:220:1:248:1893:25c8:1946]/index.html#top")
        assert res_ipv6.ok is True
        assert res_ipv6.host == "2606:2800:220:1:248:1893:25c8:1946"
        assert res_ipv6.normalized_url == "https://[2606:2800:220:1:248:1893:25c8:1946]/index.html"

        res_idn = validate_url("https://b\u00fccher.example/path")
        assert res_idn.ok is True
        assert res_idn.host == "xn--bcher-kva.example"
        assert res_idn.normalized_url == "https://xn--bcher-kva.example/path"

    def test_allow_private_permits_loopback(self) -> None:
        res = validate_url("http://127.0.0.1:8080/test", allow_private=True)
        assert res.ok is True
        assert res.normalized_url == "http://127.0.0.1:8080/test"

        res_local = validate_url("http://localhost:3000/", allow_private=True)
        assert res_local.ok is True
        assert res_local.host == "localhost"

    @pytest.mark.parametrize(
        ("url", "expected_reason"),
        [
            (None, "invalid-url-type"),
            (123, "invalid-url-type"),
            ("", "empty-url"),
            ("   ", "empty-url"),
            ("https://example.com/a\nb", "control-chars"),
            ("https://example.com/a\rb", "control-chars"),
            ("https://example.com/\x00", "control-chars"),
            ("https://example.com/\x7f", "control-chars"),
            ("https://example.com/a b", "whitespace-in-url"),
            ("example.com/path", "missing-scheme"),
            ("ftp://example.com/file", "unsupported-scheme"),
            ("file:///etc/passwd", "unsupported-scheme"),
            ("gopher://127.0.0.1:70/", "unsupported-scheme"),
            ("javascript:alert(1)", "unsupported-scheme"),
            ("https:///path", "invalid-authority"),
            ("https://evil.com\\@example.com/", "invalid-authority"),
            ("https://user:pass@example.com/", "userinfo-not-allowed"),
            ("https://user@example.com/", "userinfo-not-allowed"),
            ("https://@example.com/", "userinfo-not-allowed"),
            ("https://example.com:99999/", "invalid-port"),
            ("https://example.com:0/", "invalid-port"),
            ("https://example.com:abc/", "invalid-port"),
            ("https://[example.com]/", "invalid-host"),
            ("https://[127.0.0.1]/", "invalid-host"),
            ("https://local%68ost/", "invalid-host"),
            ("http://localhost/", "localhost"),
            ("http://sub.localhost/", "localhost"),
            ("http://localhost\u3002/", "localhost"),
            ("http://\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54\u3002/", "localhost"),
            ("http://intranet/", "single-label"),
            ("http://metadata/", "single-label"),
            ("http://printer.local/", "local-domain"),
            ("http://db.internal/", "local-domain"),
            ("http://router.lan/", "local-domain"),
            ("http://nas.home.arpa/", "local-domain"),
            ("http://host.localdomain/", "local-domain"),
            ("http://127.0.0.1/", "loopback"),
            ("http://0177.0.0.1/", "loopback"),
            ("http://0x7f000001/", "loopback"),
            ("http://2130706433/", "loopback"),
            ("http://127.1/", "loopback"),
            ("http://[::ffff:127.0.0.1]/", "loopback"),
            ("http://169.254.169.254/latest/meta-data/", "link-local"),
            ("http://0251.0376.0251.0376/", "link-local"),
            ("http://[64:ff9b::169.254.169.254]/", "link-local"),
            ("http://10.0.0.1/", "private-ip"),
        ],
    )
    def test_rejected_urls(self, url: object, expected_reason: str) -> None:
        res = validate_url(url)  # type: ignore[arg-type]
        assert res.ok is False
        assert res.reason == expected_reason

    def test_canonicalizes_public_hex_ipv4(self) -> None:
        res = validate_url("http://0x5db8d822/path")
        assert res.ok is True
        assert res.host == "93.184.216.34"
        assert res.normalized_url == "http://93.184.216.34/path"


class TestResolveAndValidateTarget:
    async def test_ip_literal_skips_dns(self) -> None:
        called = False

        async def resolver(host: str, port: int):
            nonlocal called
            called = True
            return []

        target = await resolve_and_validate_target(
            "https://93.184.216.34:8443/x",
            resolver=resolver,
        )
        assert isinstance(target, ResolvedTarget)
        assert called is False
        assert target.ips == ("93.184.216.34",)
        assert target.pinned_ip == "93.184.216.34"
        assert target.resolve_entry == ""

    async def test_ipv6_literal_has_empty_resolve_entry(self) -> None:
        target = await resolve_and_validate_target("https://[2606:2800:220:1:248:1893:25c8:1946]/")
        assert target.ips == ("2606:2800:220:1:248:1893:25c8:1946",)
        assert target.pinned_ip == "2606:2800:220:1:248:1893:25c8:1946"
        assert target.resolve_entry == ""

    def test_format_resolve_entry_brackets_bare_ipv6_host_defense_in_depth(self) -> None:
        entry = _format_resolve_entry(
            "2606:2800:220:1:248:1893:25c8:1946",
            443,
            "2606:2800:220:1:248:1893:25c8:1946",
        )
        assert entry == (
            "[2606:2800:220:1:248:1893:25c8:1946]:443:[2606:2800:220:1:248:1893:25c8:1946]"
        )

    async def test_prefers_ipv4_and_deduplicates(self) -> None:
        async def resolver(host: str, port: int):
            return [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", port, 0, 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.35", port)),
            ]

        target = await resolve_and_validate_target("https://example.com/page", resolver=resolver)
        assert target.ips == ("93.184.216.34", "93.184.216.35", "2606:2800:220:1:248:1893:25c8:1946")
        assert target.pinned_ip == "93.184.216.34"
        assert target.resolve_entry == "example.com:443:93.184.216.34"

    async def test_ipv6_only_host(self) -> None:
        async def resolver(host: str, port: int):
            return [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", port, 0, 0)),
            ]

        target = await resolve_and_validate_target("https://v6.example.com/", resolver=resolver)
        assert target.pinned_ip == "2606:2800:220:1:248:1893:25c8:1946"
        assert target.resolve_entry == "v6.example.com:443:[2606:2800:220:1:248:1893:25c8:1946]"

        # Validate resolve_entry syntax with actual libcurl perform() (zero network via local file URI).
        local_uri = Path(__file__).resolve().as_uri()
        curl = Curl()
        try:
            curl.setopt(CurlOpt.URL, local_uri)
            curl.setopt(CurlOpt.RESOLVE, [target.resolve_entry, "example.com:443:93.184.216.34"])
            curl.setopt(CurlOpt.WRITEFUNCTION, len)
            curl.perform()
        finally:
            curl.close()

        bad_curl = Curl()
        try:
            bad_curl.setopt(CurlOpt.URL, local_uri)
            bad_curl.setopt(
                CurlOpt.RESOLVE,
                ["2606:2800:220:1:248:1893:25c8:1946:443:[2606:2800:220:1:248:1893:25c8:1946]"],
            )
            bad_curl.setopt(CurlOpt.WRITEFUNCTION, len)
            with pytest.raises(CurlError) as exc_info:
                bad_curl.perform()
            assert exc_info.value.code == 49
        finally:
            bad_curl.close()

    async def test_mixed_public_and_private_records_blocked(self) -> None:
        async def resolver(host: str, port: int):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port)),
            ]

        with pytest.raises(SSRFBlockedError, match="169.254.169.254"):
            await resolve_and_validate_target("https://rebind.example.com/", resolver=resolver)

    async def test_empty_dns_fails_closed(self) -> None:
        async def resolver(host: str, port: int):
            return []

        with pytest.raises(SSRFBlockedError, match="no addresses"):
            await resolve_and_validate_target("https://empty.example.com/", resolver=resolver)

    async def test_dns_error_and_timeout_fail_closed(self) -> None:
        async def failing(host: str, port: int):
            raise socket.gaierror("NXDOMAIN")

        with pytest.raises(SSRFBlockedError, match="DNS resolution failed"):
            await resolve_and_validate_target("https://missing.example.com/", resolver=failing)

        async def slow(host: str, port: int):
            await asyncio.sleep(1.0)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        with pytest.raises(SSRFBlockedError, match="DNS resolution failed"):
            await resolve_and_validate_target("https://slow.example.com/", dns_timeout_s=0.05, resolver=slow)

    async def test_blocking_sync_resolver_times_out(self) -> None:
        def blocking_sync(host: str, port: int):
            time.sleep(0.5)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        with pytest.raises(SSRFBlockedError, match="DNS resolution failed"):
            await resolve_and_validate_target(
                "https://sync-slow.example.com/",
                dns_timeout_s=0.05,
                resolver=blocking_sync,
            )

    async def test_userinfo_url_never_leaks_secret_in_ssrf_error(self) -> None:
        secret = "p(a)s<s>\"w'o;rd_99"
        url = f"https://admin:{secret}@example.com/private"
        with pytest.raises(SSRFBlockedError) as exc_info:
            await resolve_and_validate_target(url)
        msg = str(exc_info.value)
        assert msg == "Blocked URL (userinfo-not-allowed)"
        assert secret not in msg
        assert "admin" not in msg

        # Also verify control-char rejection before userinfo check never leaks secrets when '@' is present.
        with pytest.raises(SSRFBlockedError) as exc_info_ctrl:
            await resolve_and_validate_target(f"https://admin:{secret}@example.com/\n")
        assert secret not in str(exc_info_ctrl.value)
        assert "admin" not in str(exc_info_ctrl.value)

    async def test_allow_private_permits_private_dns_record(self) -> None:
        async def resolver(host: str, port: int):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

        target = await resolve_and_validate_target(
            "http://localhost:8000/ok",
            allow_private=True,
            resolver=resolver,
        )
        assert target.pinned_ip == "127.0.0.1"
        assert target.resolve_entry == "localhost:8000:127.0.0.1"


class TestRedirectsAndOrigin:
    def test_resolve_redirect_relative_and_protocol_relative(self) -> None:
        assert resolve_redirect_url("https://example.com/a/b", "../c?x=1") == "https://example.com/c?x=1"
        assert resolve_redirect_url("https://example.com/a/b", "/next#frag") == "https://example.com/next"
        assert resolve_redirect_url("https://example.com/a", "//cdn.example.com/r") == "https://cdn.example.com/r"

    @pytest.mark.parametrize(
        "location",
        [
            "",
            "   ",
            "/evil\r\nX-Injected: 1",
            "/evil\npath",
            "/evil\x00path",
            "file:///etc/passwd",
            "gopher://127.0.0.1:70/",
            "javascript:alert(1)",
            "ftp://example.com/file",
            "https://[invalid",
            "http://[::1",
            "https://[127.0.0.1]/",
        ],
    )
    def test_resolve_redirect_blocks_bad_locations(self, location: str) -> None:
        with pytest.raises(SSRFBlockedError):
            resolve_redirect_url("https://example.com/start", location)

    def test_is_same_origin(self) -> None:
        assert is_same_origin("https://EXAMPLE.COM/a", "https://example.com:443/b") is True
        assert is_same_origin("http://example.com/a", "http://example.com:80/b") is True
        assert is_same_origin("http://example.com/a", "https://example.com/a") is False
        assert is_same_origin("https://example.com/a", "https://sub.example.com/a") is False
        assert is_same_origin("https://example.com/a", "https://example.com:8443/a") is False
        assert is_same_origin("ftp://example.com/a", "ftp://example.com/a") is False
        assert is_same_origin("https://example.com:bad/", "https://example.com/") is False

    def test_strip_cross_origin_headers(self) -> None:
        assert SENSITIVE_HEADER_NAMES == frozenset(
            {
                "authorization",
                "proxy-authorization",
                "cookie",
                "x-api-key",
                "api-key",
                "x-auth-token",
            }
        )
        headers_dict = {
            "Authorization": "Bearer secret",
            "Proxy-Authorization": "Basic abc",
            "Cookie": "sid=123",
            "X-API-Key": "k",
            "API-Key": "k2",
            "x-auth-token": "t",
            "Accept": "text/html",
            "User-Agent": "Mozilla/5.0",
        }
        assert strip_cross_origin_headers(headers_dict) == [
            ("Accept", "text/html"),
            ("User-Agent", "Mozilla/5.0"),
        ]
        pairs = [("Cookie", "a=1"), ("Accept", "*/*"), ("cookie", "b=2")]
        assert strip_cross_origin_headers(pairs) == [("Accept", "*/*")]


class TestRedaction:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("http://user:pass@proxy.example.com:8080/path", "http://***@proxy.example.com:8080/path"),
            ("https://alice@example.com/secret", "https://***@example.com/secret"),
            ("socks5h://u:p@ss@proxy.example.com:1080", "socks5h://***@proxy.example.com:1080"),
            ("socks5://u:p@[::1]:1080/x", "socks5://***@[::1]:1080/x"),
            ("https://user:p(a)s<s>\"w'o;rd@proxy.example.com:8443/path", "https://***@proxy.example.com:8443/path"),
            ("https://user:p(a)s<s>\"w'o;rd@bad[ipv6/path", "https://***@bad[ipv6/path"),
            ("https://example.com/a@b?email=x@y.com", "https://example.com/a@b?email=x@y.com"),
            ("https://example.com?email=x@y.com", "https://example.com?email=x@y.com"),
            ("https://example.com/r?next=http://u:pw@other.example/x", "https://example.com/r?next=http://***@other.example/x"),
            ("not-a-url", "not-a-url"),
        ],
    )
    def test_redact_url_credentials(self, raw: str, expected: str) -> None:
        assert redact_url_credentials(raw) == expected

    def test_redact_url_credentials_malformed_with_at_falls_back(self) -> None:
        assert redact_url_credentials("http://bad[ipv6/path?user@example.com") == "<redacted-url>"

    def test_redact_text_secrets(self) -> None:
        special_pw = "s3(c)<r>\"e't;x:1%2"
        msg = (
            f"Failed proxy 'socks5h://bob:{special_pw}@[2001:db8::1]:1080' "
            "while fetching https://admin:pw@example.com/data?e=a@b.com "
            "and https://safe.example?email=a@b.com"
        )
        redacted = redact_text_secrets(msg)
        assert "bob" not in redacted
        assert special_pw not in redacted
        assert "admin" not in redacted
        assert "pw" not in redacted
        assert "socks5h://***@[2001:db8::1]:1080" in redacted
        assert "https://***@example.com/data?e=a@b.com" in redacted
        assert "https://safe.example?email=a@b.com" in redacted
        assert redact_text_secrets("plain text") == "plain text"
        assert redact_text_secrets("broken http://[::1") == "broken http://[::1"


class TestAgyEnvSanitization:
    def test_is_agy_proxy_value_and_ca_file(self) -> None:
        assert is_agy_proxy_value(AGY_PROXY_URL) is True
        assert is_agy_proxy_value(AGY_PROXY_URL + "/") is True
        assert is_agy_proxy_value("http://127.0.0.1:7890") is False
        assert is_agy_proxy_value("http://proxy.corp.example:8080") is False

        assert is_agy_ca_file(AGY_MITM_CA) is True
        assert is_agy_ca_file(AGY_CA_BUNDLE) is True
        assert is_agy_ca_file("/opt/agy-region-fixer/custom/ca.pem") is True
        assert is_agy_ca_file("/tmp/agy-region-fixer/ca/mitmproxy.pem") is True
        assert is_agy_ca_file("/etc/ssl/certs/ca-certificates.crt") is False
        assert is_agy_ca_file("") is False
        assert is_agy_ca_file("/opt/agy-region-fixer/ca/\x00bad") is False

    def test_sanitize_strips_agy_for_external_but_keeps_external_proxies(self) -> None:
        env = {
            "PATH": "/usr/bin",
            "http_proxy": AGY_PROXY_URL,
            "HTTPS_PROXY": AGY_PROXY_URL + "/",
            "all_proxy": "http://proxy.corp.example:8080",
            "SSL_CERT_FILE": AGY_MITM_CA,
            "CURL_CA_BUNDLE": AGY_CA_BUNDLE,
            "REQUESTS_CA_BUNDLE": "/etc/ssl/certs/ca-certificates.crt",
        }
        cleaned = sanitize_env_for_external(env, "example.com")
        assert "http_proxy" not in cleaned
        assert "HTTPS_PROXY" not in cleaned
        assert "SSL_CERT_FILE" not in cleaned
        assert "CURL_CA_BUNDLE" not in cleaned
        assert cleaned["all_proxy"] == "http://proxy.corp.example:8080"
        assert cleaned["REQUESTS_CA_BUNDLE"] == "/etc/ssl/certs/ca-certificates.crt"
        assert cleaned["PATH"] == "/usr/bin"
        # Input env must not be mutated.
        assert "http_proxy" in env

    def test_sanitize_strips_loopback_proxy_when_paired_with_agy_ca(self) -> None:
        env = {
            "https_proxy": "http://127.0.0.1:44444",
            "SSL_CERT_FILE": "/opt/agy-region-fixer/ca/mitmproxy-ca-cert.pem",
        }
        cleaned = sanitize_env_for_external(env, "example.com")
        assert cleaned == {}

        # Without AGY CA, unrelated loopback proxy stays intact.
        unrelated = {"https_proxy": "http://127.0.0.1:7890"}
        assert sanitize_env_for_external(unrelated, "example.com") == unrelated

    def test_sanitize_preserves_env_for_googleapis(self) -> None:
        env = {
            "https_proxy": AGY_PROXY_URL,
            "SSL_CERT_FILE": AGY_MITM_CA,
        }
        assert sanitize_env_for_external(env, "generativelanguage.googleapis.com") == env
        assert sanitize_env_for_external(env, "googleapis.com") == env


class TestClassifyResponseBlock:
    def test_ok_and_redirect_are_none(self) -> None:
        assert classify_response_block(200, {"server": "cloudflare"}, b"ok") == BlockClassification(
            "none", "", "", False, ""
        )
        assert classify_response_block(302, {"location": "/next"}, b"").kind == "none"

    def test_cloudflare_turnstile_and_js_challenge(self) -> None:
        cls_hdr = classify_response_block(403, {"CF-Mitigated": "challenge", "cf-ray": "abc"}, b"")
        assert cls_hdr.kind == "hard_challenge"
        assert cls_hdr.vendor == "cloudflare"
        assert cls_hdr.retryable is False
        assert "browser" in cls_hdr.hint

        body = b"<html><head><title>Just a moment...</title></head><script src='https://challenges.cloudflare.com/turnstile/v0/api.js'></script></html>"
        cls_body = classify_response_block(403, {"server": "cloudflare"}, body)
        assert cls_body.kind == "hard_challenge"
        assert cls_body.vendor == "cloudflare"
        assert cls_body.retryable is False

        cls_opt = classify_response_block(503, {}, b"<script>window._cf_chl_opt={};</script>")
        assert cls_opt.kind == "hard_challenge"
        assert cls_opt.vendor == "cloudflare"

    def test_cloudflare_soft_403(self) -> None:
        body = b"<html><title>Attention Required! | Cloudflare</title><body>Sorry, you have been blocked</body></html>"
        cls = classify_response_block(403, {"server": "cloudflare", "cf-ray": "12345-ORD"}, body)
        assert cls.kind == "soft_block"
        assert cls.vendor == "cloudflare"
        assert cls.retryable is True

    def test_datadome_perimeterx_aws_waf_and_generic_captcha(self) -> None:
        dd = classify_response_block(403, {"x-datadome": "protected"}, b"")
        assert (dd.kind, dd.vendor, dd.retryable) == ("hard_challenge", "datadome", False)

        dd_body = classify_response_block(403, {}, b'<iframe src="https://geo.captcha-delivery.com/captcha/"></iframe>')
        assert (dd_body.kind, dd_body.vendor, dd_body.retryable) == ("hard_challenge", "datadome", False)

        px = classify_response_block(403, {}, b'<div id="px-captcha"></div>')
        assert (px.kind, px.vendor, px.retryable) == ("hard_challenge", "perimeterx", False)

        px_hold = classify_response_block(
            403,
            {"set-cookie": "_pxhd=abc; Path=/"},
            b"Access to this page has been denied. Press & Hold to confirm you are a human.",
        )
        assert (px_hold.kind, px_hold.vendor, px_hold.retryable) == ("hard_challenge", "perimeterx", False)

        aws = classify_response_block(405, {"x-amzn-waf-action": "captcha"}, b"")
        assert (aws.kind, aws.vendor, aws.retryable) == ("hard_challenge", "aws_waf", False)

        recap = classify_response_block(403, {}, b'<div class="g-recaptcha" data-sitekey="x"></div>')
        assert (recap.kind, recap.vendor, recap.retryable) == ("hard_challenge", "recaptcha", False)

        # Large normal page mentioning g-recaptcha must not be classified as a CAPTCHA wall.
        large_page = b'<div class="g-recaptcha"></div>' + (b"x" * (26 * 1024))
        assert classify_response_block(403, {}, large_page).kind != "hard_challenge"

    def test_aws_waf_http_202_challenge_and_ordinary_202(self) -> None:
        waf_hdr = classify_response_block(202, {"x-amzn-waf-action": "challenge"}, b"")
        assert (waf_hdr.kind, waf_hdr.vendor, waf_hdr.retryable) == ("hard_challenge", "aws_waf", False)
        assert "browser" in waf_hdr.hint

        waf_captcha = classify_response_block(202, {"x-amzn-waf-action": "captcha"}, b"")
        assert (waf_captcha.kind, waf_captcha.vendor, waf_captcha.retryable) == (
            "hard_challenge",
            "aws_waf",
            False,
        )

        waf_body = classify_response_block(
            202,
            {},
            b"<script src='https://x.awswaf.com/js/challenge.js'></script><script>window.awsWafIntegration={};</script>",
        )
        assert (waf_body.kind, waf_body.vendor, waf_body.retryable) == ("hard_challenge", "aws_waf", False)

        # Ordinary HTTP 202 without WAF markers must remain kind="none".
        ordinary = classify_response_block(202, {"content-type": "application/json"}, b'{"status":"accepted"}')
        assert ordinary == BlockClassification("none", "", "", False, "")

    def test_rate_limit_retry_after_numeric_and_http_date(self) -> None:
        cls_num = classify_response_block(429, {"Retry-After": "12"}, b"Too many requests")
        assert cls_num.kind == "rate_limit"
        assert cls_num.retryable is True
        assert cls_num.retry_after_s == pytest.approx(12.0)

        cls_long = classify_response_block(429, {"Retry-After": "99999"}, b"slow down")
        assert cls_long.kind == "rate_limit"
        assert cls_long.retryable is True
        assert cls_long.retry_after_s == pytest.approx(3600.0)

        future = datetime.now(UTC) + timedelta(seconds=30)
        cls_date = classify_response_block(429, {"Retry-After": email.utils.format_datetime(future)}, b"")
        assert cls_date.kind == "rate_limit"
        assert cls_date.retry_after_s is not None
        assert 20.0 <= cls_date.retry_after_s <= 35.0

        cls_bad = classify_response_block(429, {"Retry-After": "not-a-number"}, b"")
        assert cls_bad.kind == "rate_limit"
        assert cls_bad.retry_after_s is None

    def test_auth_wall_and_origin_errors(self) -> None:
        assert classify_response_block(401, {}).kind == "auth_wall"
        assert classify_response_block(401, {}).retryable is False
        assert classify_response_block(407, {}).kind == "auth_wall"
        assert classify_response_block(407, {}).retryable is False

        err_404 = classify_response_block(404, {}, b"Not Found")
        assert err_404.kind == "origin_error"
        assert err_404.retryable is False

        err_500 = classify_response_block(500, {}, b"Internal Server Error")
        assert err_500.kind == "origin_error"
        assert err_500.retryable is False

        for status in (502, 503, 504):
            err = classify_response_block(status, {}, b"upstream error")
            assert err.kind == "origin_error"
            assert err.retryable is True

    def test_other_waf_soft_blocks(self) -> None:
        for hdrs, expected_vendor in [
            ({"server": "AkamaiGHost"}, "akamai"),
            ({"x-sucuri-id": "12345"}, "sucuri"),
            ({"x-iinfo": "9-123"}, "imperva"),
            ({"x-amz-cf-id": "abc"}, "cloudfront"),
            ({"server": "ddos-guard"}, "ddos-guard"),
        ]:
            cls = classify_response_block(403, hdrs, b"Access Denied")
            assert cls.kind == "soft_block"
            assert cls.vendor == expected_vendor
            assert cls.retryable is True


class TestOriginErrorAndBinaryContentType:
    def test_format_origin_http_error_matches_hermes_regex(self) -> None:
        plain = format_origin_http_error(404)
        assert plain == "HTTP 404 from origin"
        assert HERMES_ORIGIN_HTTP_ERROR_RE.match(plain)

        detailed = format_origin_http_error(503, "  Service Unavailable ")
        assert detailed == "HTTP 503 from origin: Service Unavailable"
        assert HERMES_ORIGIN_HTTP_ERROR_RE.match(detailed)

        assert HERMES_ORIGIN_HTTP_ERROR_RE.match("Prefix: HTTP 404 from origin") is None
        assert HERMES_ORIGIN_HTTP_ERROR_RE.match("http 404 from origin") is None
        assert HERMES_ORIGIN_HTTP_ERROR_RE.match("HTTP 404 from origin extra") is None

    @pytest.mark.parametrize(
        "ct",
        [
            "video/mp4",
            "audio/mpeg; charset=binary",
            "image/png",
            "image/JPEG",
            "image/x-icon",
            "font/woff2",
            "application/octet-stream",
            "application/zip",
            "application/gzip",
            "application/wasm",
            "application/vnd.sqlite3",
            "application/x-msdownload",
        ],
    )
    def test_abortable_binary_types(self, ct: str) -> None:
        abort, label = is_abortable_binary_content_type(ct)
        assert abort is True
        assert label

    @pytest.mark.parametrize(
        "ct",
        [
            "",
            "text/html; charset=utf-8",
            "text/plain",
            "application/xhtml+xml",
            "application/xml",
            "application/json",
            "application/ld+json",
            "application/problem+json",
            "application/atom+xml",
            "application/pdf",
            "application/yaml",
            "application/x-yaml",
            "image/svg+xml",
        ],
    )
    def test_non_abortable_types(self, ct: str) -> None:
        assert is_abortable_binary_content_type(ct) == (False, "")
