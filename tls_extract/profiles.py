"""Browser TLS profile catalog, resolution, header hygiene, and curl-impersonate lookup.

Imports ``curl_cffi`` lazily so this module loads cleanly in minimal environments
and never performs network calls.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from tls_extract.policy import normalize_host

ProfileFamily = Literal["chrome", "firefox", "safari", "edge", "tor"]
ProfilePlatform = Literal["windows", "macos", "ios", "android", "linux"]

_VALID_FAMILIES: frozenset[str] = frozenset({"chrome", "firefox", "safari", "edge", "tor"})
_RANDOM_DESKTOP_ALIASES: tuple[str, ...] = ("chrome", "firefox", "safari")
_RANDOM_FALLBACK_ALIASES: tuple[str, ...] = ("edge", "tor")

_ROLLING_ALIAS_SPECS: dict[str, tuple[ProfileFamily, str | None]] = {
    "chrome": ("chrome", None),
    "chrome_macos": ("chrome", "macos"),
    "chrome_android": ("chrome", "android"),
    "firefox": ("firefox", None),
    "safari": ("safari", None),
    "safari_ios": ("safari", "ios"),
    "edge": ("edge", None),
    "tor": ("tor", None),
}

_FALLBACK_PROFILES: tuple[str, ...] = (
    "edge99",
    "edge101",
    "chrome120",
    "chrome124",
    "chrome131",
    "chrome136",
    "chrome142",
    "chrome146",
    "chrome152_macos",
    "chrome154",
    "chrome131_android",
    "safari184",
    "safari184_ios",
    "safari260",
    "safari260_ios",
    "safari2601",
    "safari270",
    "safari270_ios",
    "firefox133",
    "firefox135",
    "firefox147",
    "firefox160",
    "tor145",
)

_TARGET_RE = re.compile(
    r"^(chrome|firefox|safari|edge|tor)(\d+(?:_\d+)*)([a-z])?(?:_(macos|ios|android|windows|linux))?$"
)
_VENDOR_DIR_GLOB = "curl-impersonate-*"
_VENDOR_SUBDIR = Path(".local") / "share" / "agent-http" / "vendor"
_CURL_BIN_ENV_VARS: tuple[str, ...] = ("HERMES_TLS_EXTRACT_CURL_BIN", "AGENT_HTTP_IMPERSONATE_BIN")
_WHICH_CANDIDATES: tuple[str, ...] = ("curl-impersonate", "curl-impersonate-chrome")

_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    }
)
_BOT_UA_MARKERS: tuple[str, ...] = (
    "python-requests",
    "python-urllib",
    "httpx",
    "aiohttp",
    "curl/",
    "wget/",
)


@dataclass(frozen=True)
class BrowserProfileSpec:
    """Resolved concrete browser impersonation target and derived metadata."""

    alias: str
    target: str
    family: ProfileFamily
    platform: ProfilePlatform
    mobile: bool
    supports_http3: bool


@dataclass(frozen=True)
class _ParsedTarget:
    family: ProfileFamily
    version: tuple[int, int, int]
    suffix: str
    os_tag: str | None
    has_version_underscore: bool

    @property
    def canonical_key(self) -> tuple[ProfileFamily, tuple[int, int, int], str, str | None]:
        return (self.family, self.version, self.suffix, self.os_tag)

    @property
    def sort_key(self) -> tuple[int, int, int, int, str]:
        return (*self.version, 1 if self.suffix else 0, self.suffix)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _parse_version_tuple(family: ProfileFamily, version_raw: str) -> tuple[int, int, int]:
    if "_" in version_raw:
        parts = [int(part) for part in version_raw.split("_")]
        major = parts[0]
        minor = parts[1] if len(parts) > 1 else 0
        patch = parts[2] if len(parts) > 2 else 0
        return (major, minor, patch)

    if family == "safari":
        # Safari encodes versions without separators: 184 -> 18.4.0, 2601 -> 26.0.1, 270 -> 27.0.0.
        if len(version_raw) <= 2:
            return (int(version_raw), 0, 0)
        if len(version_raw) == 3:
            return (int(version_raw[:2]), int(version_raw[2]), 0)
        if len(version_raw) == 4:
            return (int(version_raw[:2]), int(version_raw[2]), int(version_raw[3]))
        return (int(version_raw[:2]), int(version_raw[2]), int(version_raw[3:]))

    return (int(version_raw), 0, 0)


def _parse_target(value: str) -> _ParsedTarget | None:
    match = _TARGET_RE.match(value.strip().lower())
    if match is None:
        return None
    family_raw, version_raw, suffix, os_tag = match.groups()
    if family_raw not in _VALID_FAMILIES:
        return None
    family: ProfileFamily = family_raw  # type: ignore[assignment]
    return _ParsedTarget(
        family=family,
        version=_parse_version_tuple(family, version_raw),
        suffix=suffix or "",
        os_tag=os_tag,
        has_version_underscore="_" in version_raw,
    )


def _derive_spec(alias: str, target: str, parsed: _ParsedTarget) -> BrowserProfileSpec:
    if parsed.os_tag in {"windows", "macos", "ios", "android", "linux"}:
        platform: ProfilePlatform = parsed.os_tag  # type: ignore[assignment]
    elif parsed.family == "safari":
        platform = "macos"
    else:
        platform = "windows"

    mobile = platform in {"ios", "android"}
    supports_http3 = parsed.family != "tor"
    return BrowserProfileSpec(
        alias=alias,
        target=target,
        family=parsed.family,
        platform=platform,
        mobile=mobile,
        supports_http3=supports_http3,
    )


def _load_curl_cffi_targets(*, allow_import: bool = True) -> tuple[list[str], frozenset[str]] | None:
    if not allow_import and (
        sys.modules.get("curl_cffi") is None or sys.modules.get("curl_cffi.requests") is None
    ):
        return None
    try:
        from curl_cffi.requests import BrowserType
    except (ImportError, OSError):
        return None

    try:
        targets = [str(item.value).strip().lower() for item in BrowserType if str(item.value).strip()]
    except (AttributeError, TypeError):
        return None

    deprecated: frozenset[str] = frozenset()
    if allow_import or sys.modules.get("curl_cffi.requests.utils") is not None:
        try:
            from curl_cffi.requests import utils as curl_utils

            raw_deprecated = getattr(curl_utils, "DEPRECATED_NATIVE_TARGET_ALIASES", None)
            if raw_deprecated:
                deprecated = frozenset(str(name).strip().lower() for name in raw_deprecated)
        except (ImportError, OSError):
            pass

    return targets, deprecated


def _resolve_latest_via_curl_cffi(alias: str, *, allow_import: bool = True) -> str | None:
    if not allow_import and (
        sys.modules.get("curl_cffi") is None
        or sys.modules.get("curl_cffi.requests") is None
        or sys.modules.get("curl_cffi.requests.utils") is None
    ):
        return None
    try:
        from curl_cffi.requests import utils as curl_utils
    except (ImportError, OSError):
        return None

    resolver = getattr(curl_utils, "resolve_latest_browser_type", None)
    if not callable(resolver):
        return None

    try:
        resolved = resolver(alias)
    except (KeyError, ValueError, TypeError):
        return None

    if not isinstance(resolved, str):
        return None
    cleaned = resolved.strip().lower()
    if not cleaned or cleaned == alias:
        return None
    return cleaned


def list_available_profiles(*, allow_curl_cffi_import: bool = True) -> tuple[str, ...]:
    """Return canonical impersonation target names available locally without network access."""
    loaded = _load_curl_cffi_targets(allow_import=allow_curl_cffi_import)
    if loaded is None:
        return _FALLBACK_PROFILES

    raw_targets, deprecated = loaded
    non_underscore_keys: set[tuple[ProfileFamily, tuple[int, int, int], str, str | None]] = set()
    for target in raw_targets:
        parsed = _parse_target(target)
        if parsed is not None and not parsed.has_version_underscore:
            non_underscore_keys.add(parsed.canonical_key)

    result: list[str] = []
    seen: set[str] = set()
    for target in raw_targets:
        if target in seen:
            continue
        parsed = _parse_target(target)
        if parsed is None:
            continue
        has_canonical_equiv = parsed.has_version_underscore and parsed.canonical_key in non_underscore_keys
        if has_canonical_equiv or (target in deprecated and parsed.canonical_key in non_underscore_keys):
            continue
        seen.add(target)
        result.append(target)

    return tuple(result) if result else _FALLBACK_PROFILES


def _pick_best_candidate(
    available_parsed: Sequence[tuple[str, _ParsedTarget]],
    family: ProfileFamily,
    os_tag: str | None,
) -> tuple[str, _ParsedTarget] | None:
    exact_os = [item for item in available_parsed if item[1].family == family and item[1].os_tag == os_tag]
    if exact_os:
        return max(exact_os, key=lambda item: (item[1].sort_key, 0 if item[1].has_version_underscore else 1))

    if os_tag is not None:
        desktop = [item for item in available_parsed if item[1].family == family and item[1].os_tag is None]
        if desktop:
            return max(
                desktop, key=lambda item: (item[1].sort_key, 0 if item[1].has_version_underscore else 1)
            )

    any_family = [item for item in available_parsed if item[1].family == family]
    if any_family:
        return max(
            any_family, key=lambda item: (item[1].sort_key, 0 if item[1].has_version_underscore else 1)
        )
    return None


def _resolve_rolling_alias(
    alias: str,
    available_map: Mapping[str, str],
    available_parsed: Sequence[tuple[str, _ParsedTarget]],
    *,
    allow_curl_cffi_import: bool = True,
) -> tuple[str, _ParsedTarget] | None:
    family, os_tag = _ROLLING_ALIAS_SPECS[alias]

    upstream = (
        _resolve_latest_via_curl_cffi(alias)
        if allow_curl_cffi_import
        else _resolve_latest_via_curl_cffi(alias, allow_import=False)
    )
    if upstream is not None:
        matched_target = available_map.get(upstream)
        if matched_target is not None:
            parsed = _parse_target(matched_target)
            if parsed is not None and parsed.family == family and parsed.os_tag == os_tag:
                return (matched_target, parsed)

    return _pick_best_candidate(available_parsed, family, os_tag)


def _normalize_available(
    available: Sequence[str] | None,
    *,
    allow_curl_cffi_import: bool = True,
) -> tuple[
    dict[str, str],
    list[tuple[str, _ParsedTarget]],
    dict[tuple[ProfileFamily, tuple[int, int, int], str, str | None], str],
]:
    source = (
        (
            list_available_profiles()
            if allow_curl_cffi_import
            else list_available_profiles(allow_curl_cffi_import=False)
        )
        if available is None
        else available
    )
    available_map: dict[str, str] = {}
    available_parsed: list[tuple[str, _ParsedTarget]] = []
    canonical_map: dict[tuple[ProfileFamily, tuple[int, int, int], str, str | None], str] = {}

    for raw in source:
        if not isinstance(raw, str):
            continue
        cleaned = raw.strip()
        if not cleaned or _has_control_chars(cleaned):
            continue
        lower = cleaned.lower()
        if lower in available_map:
            continue
        available_map[lower] = cleaned
        parsed = _parse_target(lower)
        if parsed is not None:
            available_parsed.append((cleaned, parsed))
            existing = canonical_map.get(parsed.canonical_key)
            if existing is None:
                canonical_map[parsed.canonical_key] = cleaned
            else:
                existing_parsed = _parse_target(existing)
                if existing_parsed is not None and existing_parsed.has_version_underscore and not parsed.has_version_underscore:
                    canonical_map[parsed.canonical_key] = cleaned

    return available_map, available_parsed, canonical_map


def resolve_profile(
    name: str,
    *,
    host: str = "",
    available: Sequence[str] | None = None,
    allow_curl_cffi_import: bool = True,
) -> BrowserProfileSpec:
    """Resolve a rolling alias, ``random``, or concrete target into a ``BrowserProfileSpec``."""
    if not isinstance(name, str):
        raise ValueError(f"Invalid browser profile name: {name!r}")  # noqa: TRY004
    if _has_control_chars(name):
        raise ValueError("Browser profile name contains control characters")
    cleaned = name.strip().lower()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError(f"Invalid browser profile name: {name!r}")

    available_map, available_parsed, canonical_map = _normalize_available(
        available,
        allow_curl_cffi_import=allow_curl_cffi_import,
    )
    if not available_map:
        raise ValueError("No available browser profiles")

    if cleaned == "random":
        candidates: list[tuple[str, _ParsedTarget]] = []
        seen_targets: set[str] = set()
        for group in (_RANDOM_DESKTOP_ALIASES, _RANDOM_FALLBACK_ALIASES):
            for alias in group:
                chosen = _resolve_rolling_alias(
                    alias,
                    available_map,
                    available_parsed,
                    allow_curl_cffi_import=allow_curl_cffi_import,
                )
                if chosen is None or chosen[0] in seen_targets:
                    continue
                seen_targets.add(chosen[0])
                candidates.append(chosen)
            if candidates:
                break

        if not candidates:
            if not available_parsed:
                raise ValueError("No parseable browser profiles available for 'random'")
            candidates = [max(available_parsed, key=lambda item: item[1].sort_key)]

        normalized_host = normalize_host(host)
        if normalized_host:
            digest = hashlib.sha256(normalized_host.encode("utf-8")).digest()
            index = int.from_bytes(digest[:8], "big") % len(candidates)
        else:
            index = 0
        target, parsed = candidates[index]
        return _derive_spec("random", target, parsed)

    if cleaned in _ROLLING_ALIAS_SPECS:
        chosen = _resolve_rolling_alias(
            cleaned,
            available_map,
            available_parsed,
            allow_curl_cffi_import=allow_curl_cffi_import,
        )
        if chosen is None:
            raise ValueError(f"No available profile for alias {name!r}")
        return _derive_spec(cleaned, chosen[0], chosen[1])

    exact_target = available_map.get(cleaned)
    parsed = _parse_target(cleaned)
    if exact_target is not None and parsed is not None:
        return _derive_spec(cleaned, exact_target, parsed)

    if parsed is None:
        raise ValueError(f"Unknown browser profile: {name!r}")

    canonical_target = canonical_map.get(parsed.canonical_key)
    if canonical_target is not None:
        canonical_parsed = _parse_target(canonical_target)
        if canonical_parsed is not None:
            return _derive_spec(cleaned, canonical_target, canonical_parsed)

    fallback = _pick_best_candidate(available_parsed, parsed.family, parsed.os_tag)
    if fallback is None:
        raise ValueError(f"No available profile for family {parsed.family!r} ({name!r})")
    return _derive_spec(cleaned, fallback[0], fallback[1])


def build_escalation_chain(
    primary: str,
    escalation_profiles: Sequence[str] = (),
    *,
    host: str = "",
    available: Sequence[str] | None = None,
    allow_curl_cffi_import: bool = True,
) -> tuple[BrowserProfileSpec, ...]:
    """Build a deduplicated ordered escalation ladder starting with ``primary``."""
    available_seq = (
        list_available_profiles(allow_curl_cffi_import=allow_curl_cffi_import)
        if available is None
        else tuple(available)
    )
    chain: list[BrowserProfileSpec] = []
    seen_targets: set[str] = set()

    for entry in (primary, *escalation_profiles):
        spec = resolve_profile(
            entry,
            host=host,
            available=available_seq,
            allow_curl_cffi_import=allow_curl_cffi_import,
        )
        if spec.target in seen_targets:
            continue
        seen_targets.add(spec.target)
        chain.append(spec)

    return tuple(chain)


def _validate_header_pair(name: str, value: str) -> tuple[str, str]:
    if not isinstance(name, str) or not isinstance(value, str):
        raise ValueError("Header names and values must be strings")  # noqa: TRY004
    if _has_control_chars(name) or _has_control_chars(value):
        raise ValueError("Header name or value contains control characters")
    cleaned_name = name.strip()
    if not cleaned_name:
        raise ValueError("Header name must not be empty")
    if any(ch.isspace() or ch == ":" for ch in cleaned_name):
        raise ValueError(f"Invalid header name: {name!r}")
    return cleaned_name, value


def _is_bot_user_agent(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in _BOT_UA_MARKERS)


def build_navigation_headers(
    spec: BrowserProfileSpec,
    *,
    accept_language: str = "en-US,en;q=0.9",
    extra_headers: Mapping[str, str] | Sequence[tuple[str, str]] = (),
    referer: str | None = None,
) -> dict[str, str]:
    """Build additive, TLS-consistent navigation headers without overriding browser UA/CH defaults."""
    _ = spec  # Validated profile contract; curl_cffi default_headers=True supplies UA and Sec-CH-UA*.

    if not isinstance(accept_language, str):
        raise ValueError("accept_language must be a string")  # noqa: TRY004
    if _has_control_chars(accept_language):
        raise ValueError("Accept-Language contains control characters")

    if referer is not None:
        if not isinstance(referer, str):
            raise ValueError("referer must be a string or None")
        if _has_control_chars(referer):
            raise ValueError("Referer contains control characters")

    items = extra_headers.items() if isinstance(extra_headers, Mapping) else extra_headers
    sanitized_extra: dict[str, str] = {}
    lower_to_key: dict[str, str] = {}

    for raw_name, raw_value in items:
        header_name, header_value = _validate_header_pair(raw_name, raw_value)
        lower_name = header_name.lower()
        if lower_name in _HOP_BY_HOP_HEADERS:
            continue
        if lower_name == "user-agent" and _is_bot_user_agent(header_value):
            continue

        prev_key = lower_to_key.get(lower_name)
        if prev_key is not None and prev_key != header_name:
            del sanitized_extra[prev_key]
        sanitized_extra[header_name] = header_value
        lower_to_key[lower_name] = header_name

    headers: dict[str, str] = {}
    cleaned_lang = accept_language.strip()
    if cleaned_lang and "accept-language" not in lower_to_key:
        headers["Accept-Language"] = cleaned_lang

    if referer is not None:
        cleaned_referer = referer.strip()
        if cleaned_referer and "referer" not in lower_to_key:
            headers["Referer"] = cleaned_referer

    headers.update(sanitized_extra)
    return headers


def _is_executable_file(path: str) -> str | None:
    if not isinstance(path, str) or "\x00" in path:
        return None
    stripped = path.strip()
    if not stripped:
        return None
    expanded = os.path.expanduser(stripped)
    try:
        if os.path.isfile(expanded) and os.access(expanded, os.X_OK):
            return expanded
    except OSError:
        return None
    return None


def _vendor_version_key(directory_name: str) -> tuple[tuple[int, ...], str]:
    suffix = directory_name.removeprefix("curl-impersonate-")
    numbers = tuple(int(token) for token in re.findall(r"\d+", suffix))
    return (numbers, directory_name)


def _find_vendor_curl_impersonate(env: Mapping[str, str], *, explicit_env: bool) -> str | None:
    home_override = env.get("HOME", "").strip() if explicit_env else ""
    if home_override:
        home_dir = Path(home_override)
    else:
        try:
            home_dir = Path.home()
        except RuntimeError:
            return None

    vendor_root = home_dir / _VENDOR_SUBDIR
    try:
        if not vendor_root.is_dir():
            return None
        candidates = [entry for entry in vendor_root.glob(_VENDOR_DIR_GLOB) if entry.is_dir()]
    except OSError:
        return None

    candidates.sort(key=lambda entry: _vendor_version_key(entry.name), reverse=True)
    for directory in candidates:
        binary = _is_executable_file(str(directory / "curl-impersonate"))
        if binary is not None:
            return binary
    return None


def resolve_curl_impersonate_bin(
    configured: str = "",
    *,
    env: Mapping[str, str] | None = None,
) -> str | None:
    """Resolve an executable ``curl-impersonate`` binary without silently falling back on explicit config."""
    if isinstance(configured, str) and configured.strip():
        return _is_executable_file(configured)

    explicit_env = env is not None
    effective_env = os.environ if env is None else env

    for env_key in _CURL_BIN_ENV_VARS:
        candidate = effective_env.get(env_key, "")
        if isinstance(candidate, str) and candidate.strip():
            resolved = _is_executable_file(candidate)
            if resolved is not None:
                return resolved

    vendor_bin = _find_vendor_curl_impersonate(effective_env, explicit_env=explicit_env)
    if vendor_bin is not None:
        return vendor_bin

    which_path = effective_env.get("PATH") if "PATH" in effective_env else None
    for command in _WHICH_CANDIDATES:
        found = shutil.which(command, path=which_path)
        if found is not None:
            resolved = _is_executable_file(found)
            if resolved is not None:
                return resolved

    return None


def map_profile_to_curl_impersonate_target(spec: BrowserProfileSpec) -> str:
    """Return the ``curl-impersonate`` target name matching ``spec``."""
    return spec.target
