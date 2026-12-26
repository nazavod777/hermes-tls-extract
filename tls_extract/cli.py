"""Command-line interface and Hermes CLI subparser hooks for hermes-tls-extract."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import datetime
import importlib.metadata
import importlib.util
import io
import json
import math
import os
import platform
import re
import stat
import statistics
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, TextIO

import tls_extract.config as tls_config
from tls_extract.models import ExtractConfig, ExtractResult, redact_proxy_url, validate_proxy_url
from tls_extract.policy import SENSITIVE_HEADER_NAMES, redact_text_secrets, redact_url_credentials
from tls_extract.profiles import (
    BrowserProfileSpec,
    build_escalation_chain,
    list_available_profiles,
    map_profile_to_curl_impersonate_target,
    resolve_curl_impersonate_bin,
    resolve_profile,
)

# Populated lazily on first extraction so doctor/profiles/setup/help work without curl_cffi.
TlsExtractor: Any = None

try:
    from hermes_yaml import safe_dump as _yaml_safe_dump_impl
    from hermes_yaml import safe_load as _yaml_safe_load_impl
except ImportError:
    from yaml import safe_dump as _yaml_safe_dump_impl
    from yaml import safe_load as _yaml_safe_load_impl

import yaml as _pyyaml

try:
    from agent.redact import redact_sensitive_text as _hermes_redact
except ImportError:
    _hermes_redact = None

_DEFAULT_LIVE_URL = "https://tls.peet.ws/api/all"
_DEFAULT_HERMES_CONFIG_PATH = Path("~/.hermes/config.yaml")
_HERMES_SECRET_ENV_MAP: dict[str, str] = {
    "proxy": "HERMES_TLS_EXTRACT_PROXY",
    "fallback_proxy": "HERMES_TLS_EXTRACT_FALLBACK_PROXY",
}
_ROLLING_ALIASES: tuple[str, ...] = (
    "chrome",
    "chrome_macos",
    "chrome_android",
    "firefox",
    "safari",
    "safari_ios",
    "edge",
    "tor",
)
# pyyaml is a bootstrap prerequisite of CLI/config loading; listed here for doctor version visibility.
_DEPENDENCY_SPECS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("trafilatura", "trafilatura", ("trafilatura",)),
    ("lxml", "lxml", ("lxml",)),
    ("markdownify", "markdownify", ("markdownify",)),
    ("beautifulsoup4", "bs4", ("beautifulsoup4", "bs4")),
    ("pypdf", "pypdf", ("pypdf",)),
    ("pymupdf", "fitz", ("pymupdf", "PyMuPDF")),
    ("charset_normalizer", "charset_normalizer", ("charset-normalizer", "charset_normalizer")),
    ("pyyaml", "yaml", ("PyYAML", "pyyaml")),
    ("markupever", "markupever", ("markupever",)),
    ("ada_url", "ada_url", ("ada-url", "ada_url")),
)
_OPTIONAL_DEPENDENCY_LABELS: frozenset[str] = frozenset({"pymupdf"})
_ENV_PROXY_VARS: tuple[tuple[str, bool], ...] = (
    ("HTTPS_PROXY", True),
    ("HTTP_PROXY", True),
    ("ALL_PROXY", True),
    ("NO_PROXY", False),
    ("SSL_CERT_FILE", False),
    ("CURL_CA_BUNDLE", False),
    ("REQUESTS_CA_BUNDLE", False),
)
_CODE_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})[^\n]*\n(.*?)\n\1\s*$", re.DOTALL)


def _redact_text(text: str) -> str:
    """Scrub URL credentials and optional Hermes secret patterns from text."""
    cleaned = redact_text_secrets(text)
    if _hermes_redact is not None:
        with contextlib.suppress(Exception):
            try:
                cleaned = _hermes_redact(cleaned, force=True, redact_url_credentials=True)
            except TypeError:
                cleaned = _hermes_redact(cleaned)
    return cleaned


def _redact_config_text(config: ExtractConfig | None, text: str) -> str:
    cleaned = tls_config.redact_config_text(config, text) if config is not None else text
    return _redact_text(cleaned)


def _yaml_safe_load(raw_text: str) -> Any:
    return _yaml_safe_load_impl(raw_text)


def _yaml_safe_dump(data: Any) -> str:
    return _yaml_safe_dump_impl(data, sort_keys=False, allow_unicode=True)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _expand_path(raw: str | Path) -> Path:
    try:
        return Path(raw).expanduser()
    except RuntimeError as exc:
        raise ValueError(f"Could not resolve path: {exc}") from exc


def _resolve_path_safe(path: Path) -> Path:
    try:
        return path.resolve()
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"Could not resolve path {path}: {exc}") from exc


def _paths_overlap(a: Path, b: Path) -> bool:
    return a == b or b in a.parents or a in b.parents


def _paths_strictly_nested(a: Path, b: Path) -> bool:
    return b in a.parents or a in b.parents


def _resolve_explicit_config_arg(raw_path: str) -> Path:
    if not raw_path.strip():
        raise ValueError("--config must not be empty")
    return _expand_path(raw_path)


def _resolve_config_path(explicit: str | None, env: Mapping[str, str]) -> Path:
    if explicit is not None:
        if not explicit.strip():
            raise ValueError("--config must not be empty")
        return _expand_path(explicit)
    env_cfg = env.get("HERMES_TLS_EXTRACT_CONFIG", "").strip()
    if env_cfg:
        return _expand_path(env_cfg)
    return _expand_path(tls_config.DEFAULT_CONFIG_PATH)


def _resolve_hermes_config_path(explicit: str | None, env: Mapping[str, str]) -> Path:
    if explicit is not None:
        if not explicit.strip():
            raise ValueError("--hermes-config must not be empty")
        return _expand_path(explicit)
    hermes_home = env.get("HERMES_HOME", "").strip()
    if hermes_home:
        return _expand_path(hermes_home) / "config.yaml"
    return _expand_path(_DEFAULT_HERMES_CONFIG_PATH)


def _resolve_active_hermes_config_path() -> Path:
    """Resolve the active process Hermes config path used by Hermes env writers."""
    try:
        from hermes_cli.config import get_hermes_home
    except ImportError:
        pass
    else:
        if callable(get_hermes_home):
            return _expand_path(get_hermes_home()) / "config.yaml"
    return _resolve_hermes_config_path(None, os.environ)


def _is_sensitive_header_name(name: Any) -> bool:
    return isinstance(name, str) and name.strip().lower() in SENSITIVE_HEADER_NAMES


def _is_trackable_sensitive_value(value: Any) -> bool:
    if value is None or isinstance(value, bool):
        return False
    if isinstance(value, str) and value == "":
        return False
    return not (isinstance(value, int) and -5 <= value <= 256)


def _record_sensitive_slot(
    value: Any,
    sensitive_ids: set[int],
    sensitive_strs: set[str],
    sensitive_scalars: set[tuple[type[Any], int | float]],
) -> None:
    if _is_trackable_sensitive_value(value):
        sensitive_ids.add(id(value))
    if isinstance(value, str):
        sensitive_strs.update(tls_config.expand_sensitive_header_tokens(value))
    elif (
        _is_trackable_sensitive_value(value)
        and isinstance(value, (int, float))
        and not isinstance(value, bool)
    ):
        sensitive_scalars.add((type(value), value))


def _is_sensitive_match(
    value: Any,
    sensitive_ids: frozenset[int],
    sensitive_strs: frozenset[str],
    sensitive_scalars: frozenset[tuple[type[Any], int | float]],
) -> bool:
    if id(value) in sensitive_ids:
        return True
    if isinstance(value, str):
        return tls_config.matches_sensitive_header_value(value, sensitive_strs)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return (type(value), value) in sensitive_scalars
    return False


def _is_proxy_match(
    value: Any,
    proxy_ids: frozenset[int],
    proxy_strs: frozenset[str],
) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    return id(value) in proxy_ids or value in proxy_strs or value.strip() in proxy_strs


def _collect_sensitive_value_refs(
    data: Any,
    _active_ids: frozenset[int] = frozenset(),
    _sensitive_ids: set[int] | None = None,
    _sensitive_strs: set[str] | None = None,
    _sensitive_scalars: set[tuple[type[Any], int | float]] | None = None,
    _proxy_ids: set[int] | None = None,
    _proxy_strs: set[str] | None = None,
) -> tuple[set[int], set[str], set[tuple[type[Any], int | float]], set[int], set[str]]:
    sensitive_ids = _sensitive_ids if _sensitive_ids is not None else set()
    sensitive_strs = _sensitive_strs if _sensitive_strs is not None else set()
    sensitive_scalars = _sensitive_scalars if _sensitive_scalars is not None else set()
    proxy_ids = _proxy_ids if _proxy_ids is not None else set()
    proxy_strs = _proxy_strs if _proxy_strs is not None else set()

    if isinstance(data, Mapping):
        obj_id = id(data)
        if obj_id in _active_ids:
            raise ValueError("cyclic reference in YAML configuration")
        next_active = _active_ids | {obj_id}
        has_sensitive_name_value = (
            "name" in data and "value" in data and _is_sensitive_header_name(data["name"])
        )
        for key, value in data.items():
            key_norm = str(key).strip().lower()
            if key_norm in ("proxy", "fallback_proxy") and isinstance(value, str) and value.strip():
                proxy_ids.add(id(value))
                proxy_strs.add(value)
                proxy_strs.add(value.strip())
            elif _is_sensitive_header_name(str(key)) or (has_sensitive_name_value and key == "value"):
                _record_sensitive_slot(value, sensitive_ids, sensitive_strs, sensitive_scalars)
            _collect_sensitive_value_refs(
                value,
                next_active,
                sensitive_ids,
                sensitive_strs,
                sensitive_scalars,
                proxy_ids,
                proxy_strs,
            )
    elif isinstance(data, (list, tuple)):
        obj_id = id(data)
        if obj_id in _active_ids:
            raise ValueError("cyclic reference in YAML configuration")
        next_active = _active_ids | {obj_id}
        if len(data) == 2 and _is_sensitive_header_name(data[0]):
            _record_sensitive_slot(data[1], sensitive_ids, sensitive_strs, sensitive_scalars)
        for item in data:
            _collect_sensitive_value_refs(
                item,
                next_active,
                sensitive_ids,
                sensitive_strs,
                sensitive_scalars,
                proxy_ids,
                proxy_strs,
            )
    elif isinstance(data, str) and ":" in data:
        name, _sep, rest = data.partition(":")
        stripped = rest.strip()
        if _is_sensitive_header_name(name) and stripped:
            sensitive_strs.update(tls_config.expand_sensitive_header_tokens(stripped))
    return sensitive_ids, sensitive_strs, sensitive_scalars, proxy_ids, proxy_strs


def _redact_any(
    value: Any,
    _active_ids: frozenset[int] = frozenset(),
    _sensitive_ids: frozenset[int] = frozenset(),
    _sensitive_strs: frozenset[str] = frozenset(),
    _sensitive_scalars: frozenset[tuple[type[Any], int | float]] = frozenset(),
    _proxy_ids: frozenset[int] = frozenset(),
    _proxy_strs: frozenset[str] = frozenset(),
) -> Any:
    if _is_sensitive_match(value, _sensitive_ids, _sensitive_strs, _sensitive_scalars):
        return "***"
    if _is_proxy_match(value, _proxy_ids, _proxy_strs):
        return redact_proxy_url(value) or "<redacted>"
    if isinstance(value, str):
        if ":" in value:
            name, _sep, rest = value.partition(":")
            if _is_sensitive_header_name(name) or tls_config.matches_sensitive_header_value(
                rest, _sensitive_strs
            ):
                return f"{name.strip()}: ***"
        return _redact_text(value)
    if isinstance(value, Mapping):
        return _redact_mapping_secrets(
            value,
            _active_ids,
            _sensitive_ids,
            _sensitive_strs,
            _sensitive_scalars,
            _proxy_ids,
            _proxy_strs,
        )
    if isinstance(value, (list, tuple)):
        val_id = id(value)
        if val_id in _active_ids:
            raise ValueError("cyclic reference in YAML configuration")
        next_active = _active_ids | {val_id}
        if len(value) == 2 and _is_sensitive_header_name(value[0]):
            return (value[0], "***") if isinstance(value, tuple) else [value[0], "***"]
        items = [
            _redact_any(
                item,
                next_active,
                _sensitive_ids,
                _sensitive_strs,
                _sensitive_scalars,
                _proxy_ids,
                _proxy_strs,
            )
            for item in value
        ]
        return tuple(items) if isinstance(value, tuple) else items
    return value


def _redact_mapping_secrets(
    data: Mapping[str, Any],
    _active_ids: frozenset[int] = frozenset(),
    _sensitive_ids: frozenset[int] | None = None,
    _sensitive_strs: frozenset[str] | None = None,
    _sensitive_scalars: frozenset[tuple[type[Any], int | float]] | None = None,
    _proxy_ids: frozenset[int] | None = None,
    _proxy_strs: frozenset[str] | None = None,
) -> dict[str, Any]:
    if (
        _sensitive_ids is None
        or _sensitive_strs is None
        or _sensitive_scalars is None
        or _proxy_ids is None
        or _proxy_strs is None
    ):
        raw_sens_ids, raw_sens_strs, raw_sens_scalars, raw_proxy_ids, raw_proxy_strs = (
            _collect_sensitive_value_refs(data)
        )
        _sensitive_ids = frozenset(raw_sens_ids)
        _sensitive_strs = frozenset(raw_sens_strs)
        _sensitive_scalars = frozenset(raw_sens_scalars)
        _proxy_ids = frozenset(raw_proxy_ids)
        _proxy_strs = frozenset(raw_proxy_strs)
    obj_id = id(data)
    if obj_id in _active_ids:
        raise ValueError("cyclic reference in YAML configuration")
    next_active = _active_ids | {obj_id}
    has_sensitive_name_value = (
        "name" in data and "value" in data and _is_sensitive_header_name(data["name"])
    )
    redacted: dict[str, Any] = {}
    for key, value in data.items():
        key_norm = str(key).strip().lower()
        if (
            _is_sensitive_match(value, _sensitive_ids, _sensitive_strs, _sensitive_scalars)
            or _is_sensitive_header_name(str(key))
            or (has_sensitive_name_value and key == "value")
        ):
            redacted[key] = "***"
        elif (
            isinstance(value, str)
            and value.strip()
            and (
                key_norm in ("proxy", "fallback_proxy")
                or _is_proxy_match(value, _proxy_ids, _proxy_strs)
            )
        ):
            redacted[key] = redact_proxy_url(value) or "<redacted>"
        else:
            redacted[key] = _redact_any(
                value,
                next_active,
                _sensitive_ids,
                _sensitive_strs,
                _sensitive_scalars,
                _proxy_ids,
                _proxy_strs,
            )
    return redacted


def _redact_standalone_mapping(data: Mapping[str, Any]) -> dict[str, Any]:
    return _redact_mapping_secrets(data)


def _standalone_has_secrets(data: Any, _visited: set[int] | None = None) -> bool:
    visited = _visited if _visited is not None else set()
    if isinstance(data, Mapping):
        if id(data) in visited:
            return False
        visited.add(id(data))
        if (
            "name" in data
            and "value" in data
            and _is_sensitive_header_name(data["name"])
            and data["value"] is not None
            and data["value"] != ""
        ):
            return True
        for key, value in data.items():
            key_norm = str(key).strip().lower()
            if key_norm in ("proxy", "fallback_proxy") and bool(value):
                return True
            if _is_sensitive_header_name(str(key)) and value is not None and value != "":
                return True
            if _standalone_has_secrets(value, visited):
                return True
        return False
    if isinstance(data, (list, tuple, set)):
        if id(data) in visited:
            return False
        visited.add(id(data))
        if (
            isinstance(data, (list, tuple))
            and len(data) == 2
            and _is_sensitive_header_name(data[0])
            and data[1] is not None
            and data[1] != ""
        ):
            return True
        return any(_standalone_has_secrets(item, visited) for item in data)
    if isinstance(data, str):
        if ":" in data:
            name, _sep, rest = data.partition(":")
            if _is_sensitive_header_name(name) and rest.strip():
                return True
        if "://" in data and "@" in data and redact_text_secrets(data) != data:
            return True
    return False


def _to_json_compatible(
    value: Any,
    _active_ids: frozenset[int] = frozenset(),
) -> Any:
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, (datetime.datetime, datetime.date)):
        return value.isoformat()
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, Mapping):
        obj_id = id(value)
        if obj_id in _active_ids:
            raise ValueError("cyclic reference in YAML configuration")
        next_active = _active_ids | {obj_id}
        return {str(k): _to_json_compatible(v, next_active) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        obj_id = id(value)
        if obj_id in _active_ids:
            raise ValueError("cyclic reference in YAML configuration")
        next_active = _active_ids | {obj_id}
        return [_to_json_compatible(v, next_active) for v in value]
    return str(value)


def _validate_write_target_stat(path: Path) -> None:
    try:
        st = path.lstat()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise ValueError(f"failed to inspect target path {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(
            f"refusing to overwrite symlink target ({path}); pass the real file path instead"
        )
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"refusing to overwrite target that is not a regular file ({path})")


def _prepare_write_target(raw_path: Path) -> Path:
    if ".." in raw_path.parts:
        raise ValueError(f"write target path must not contain '..' segments ({raw_path})")
    _validate_write_target_stat(raw_path)
    resolved = _resolve_path_safe(raw_path)
    _validate_write_target_stat(resolved)
    return resolved


def _atomic_write_text(path: Path, content: str, *, secret: bool = False) -> None:
    _validate_write_target_stat(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            if secret and os.name != "nt":
                os.chmod(tmp_path, 0o600)
            handle.write(content)
            handle.flush()
        _validate_write_target_stat(path)
        os.replace(tmp_path, path)
        if secret and os.name != "nt":
            os.chmod(path, 0o600)
    except Exception:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink()
        raise


def _parse_header_arg(raw: str) -> tuple[str, str]:
    if _has_control_chars(raw):
        raise ValueError("invalid --header: control characters are not allowed")
    if ":" not in raw:
        raise ValueError("invalid --header: expected 'Name: Value' format")
    name, value = raw.split(":", 1)
    cleaned_name = name.strip()
    if not cleaned_name or any(ch.isspace() for ch in cleaned_name):
        raise ValueError("invalid --header: header name must be non-empty without whitespace")
    return (cleaned_name, value.lstrip(" \t"))


def _profile_to_dict(spec: BrowserProfileSpec) -> dict[str, Any]:
    return {
        "alias": spec.alias,
        "target": spec.target,
        "family": spec.family,
        "platform": spec.platform,
        "mobile": spec.mobile,
        "supports_http3": spec.supports_http3,
        "curl_impersonate_target": map_profile_to_curl_impersonate_target(spec),
    }


def _check_curl_cffi() -> dict[str, Any]:
    try:
        available = importlib.util.find_spec("curl_cffi") is not None
    except (ImportError, ValueError):
        available = False
    if not available:
        return {"available": False, "version": None, "profile_count": 0}
    version: str | None = None
    try:
        version = importlib.metadata.version("curl-cffi")
    except importlib.metadata.PackageNotFoundError:
        try:
            version = importlib.metadata.version("curl_cffi")
        except importlib.metadata.PackageNotFoundError:
            version = None
    try:
        from curl_cffi import CurlECode, CurlHttpVersion, CurlOpt
        from curl_cffi.requests import AsyncSession
        from curl_cffi.requests import exceptions as curl_exceptions
    except (ImportError, OSError) as exc:
        return {
            "available": False,
            "version": version,
            "profile_count": 0,
            "error": _redact_text(str(exc)),
        }
    _ = (CurlECode, CurlHttpVersion, CurlOpt, AsyncSession, curl_exceptions)
    return {
        "available": True,
        "version": version,
        "profile_count": len(list_available_profiles()),
    }


def _check_dependencies() -> dict[str, dict[str, Any]]:
    deps: dict[str, dict[str, Any]] = {}
    for label, module_name, dist_candidates in _DEPENDENCY_SPECS:
        if module_name in sys.modules:
            available = sys.modules[module_name] is not None
        else:
            try:
                available = importlib.util.find_spec(module_name) is not None
            except (ImportError, ValueError):
                available = False
        version: str | None = None
        if available:
            for dist in dist_candidates:
                try:
                    version = importlib.metadata.version(dist)
                    break
                except importlib.metadata.PackageNotFoundError:
                    continue
        deps[label] = {"available": available, "version": version}
    return deps


def _collect_env_proxy_vars(env: Mapping[str, str]) -> dict[str, str]:
    found: dict[str, str] = {}
    for name, is_proxy in _ENV_PROXY_VARS:
        raw = env.get(name)
        if raw is None or not raw.strip():
            lower_raw = env.get(name.lower())
            if lower_raw is None or not lower_raw.strip():
                continue
            raw = lower_raw
        if is_proxy:
            found[name] = redact_proxy_url(raw) or "<redacted>"
        else:
            found[name] = _redact_text(raw.strip())
    return found


def _check_plugin_manifest() -> dict[str, Any]:
    manifest_path = Path(__file__).resolve().parent.parent / "plugin.yaml"
    if not manifest_path.is_file():
        return {"present": False, "valid": False, "name": None, "version": None}
    try:
        parsed = _yaml_safe_load(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, _pyyaml.YAMLError):
        return {"present": True, "valid": False, "name": None, "version": None}
    if not isinstance(parsed, Mapping):
        return {"present": True, "valid": False, "name": None, "version": None}
    name = parsed.get("name")
    version = parsed.get("version")
    valid = isinstance(name, str) and bool(name.strip()) and version is not None and bool(str(version).strip())
    return {
        "present": True,
        "valid": valid,
        "name": name.strip() if isinstance(name, str) else None,
        "version": str(version).strip() if version is not None else None,
    }


def _parse_json_payload(result: ExtractResult) -> dict[str, Any] | None:
    candidates: list[str] = []
    for raw in (result.raw_content, result.content, result.raw_html or ""):
        if raw and raw.strip():
            candidates.append(raw.strip())
    for text in candidates:
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
        except (json.JSONDecodeError, ValueError):
            pass
        match = _CODE_FENCE_RE.match(text)
        if match is not None:
            inner = match.group(2).strip()
            try:
                parsed = json.loads(inner)
                if isinstance(parsed, dict):
                    return parsed
            except (json.JSONDecodeError, ValueError):
                pass
    return None


def _extract_user_agent(payload: Mapping[str, Any]) -> str | None:
    direct = payload.get("user_agent")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    headers = payload.get("headers")
    if isinstance(headers, Mapping):
        for key, value in headers.items():
            if str(key).lower() == "user-agent" and isinstance(value, str) and value.strip():
                return value.strip()
    http2 = payload.get("http2")
    if isinstance(http2, Mapping):
        sent_frames = http2.get("sent_frames")
        if isinstance(sent_frames, list):
            for frame in sent_frames:
                if not isinstance(frame, Mapping):
                    continue
                frame_headers = frame.get("headers")
                if isinstance(frame_headers, list):
                    for entry in frame_headers:
                        if isinstance(entry, str) and entry.lower().startswith("user-agent:"):
                            return entry.split(":", 1)[1].strip() or None
    return None


def _build_config_for_fetch(
    args: argparse.Namespace,
    env: Mapping[str, str],
) -> ExtractConfig:
    overrides: dict[str, Any] = {
        "allow_private_urls": bool(getattr(args, "allow_private", False)),
    }
    if args.profile is not None:
        overrides["profile"] = args.profile
    if args.transport is not None:
        overrides["transport"] = args.transport
    if args.proxy is not None:
        overrides["proxy"] = args.proxy
    if args.fallback_proxy is not None:
        overrides["fallback_proxy"] = args.fallback_proxy
    if args.proxy_mode is not None:
        overrides["proxy_mode"] = args.proxy_mode
    if args.http3:
        overrides["http3"] = True
    if args.timeout is not None:
        overrides["total_timeout_s"] = args.timeout
    if args.max_concurrency is not None:
        overrides["max_concurrency"] = args.max_concurrency
    if args.max_per_host is not None:
        overrides["max_per_host"] = args.max_per_host
    if args.max_retries is not None:
        overrides["max_retries"] = args.max_retries
    if args.no_verify_tls:
        overrides["verify_tls"] = False
    if args.no_spa_rescue:
        overrides["enable_spa_rescue"] = False
    if args.no_pdf:
        overrides["enable_pdf"] = False
    if args.no_fast_paths:
        overrides["enable_site_fast_paths"] = False

    config_path = _resolve_explicit_config_arg(args.config) if args.config is not None else None
    config = tls_config.load_config(
        config_path=config_path,
        env=env,
        overrides=overrides,
        require_config_file=(args.config is not None),
    )
    try:
        resolve_profile(config.profile)
    except ValueError as exc:
        raise ValueError(_redact_config_text(config, str(exc))) from None
    return config


def _make_extractor(config: ExtractConfig, env: Mapping[str, str]) -> Any:
    extractor_cls = TlsExtractor
    if extractor_cls is None:
        from tls_extract.pipeline import TlsExtractor as extractor_cls
    if env is os.environ:
        return extractor_cls(config=config)
    return extractor_cls(config=config, env=env)


def _format_fetch_markdown(
    results: Sequence[ExtractResult],
    *,
    config: ExtractConfig | None = None,
) -> str:
    sections: list[str] = []
    for res in results:
        meta = res.metadata
        display_url = _redact_text(redact_url_credentials(res.url))
        title = res.title.strip() or display_url
        parts: list[str] = [f"URL: {display_url}"]
        if meta is not None:
            if meta.status_code is not None:
                parts.append(f"Status: {meta.status_code}")
            if meta.profile:
                parts.append(f"Profile: {meta.profile}")
            if meta.extraction_method:
                parts.append(f"Method: {meta.extraction_method}")
            if meta.transport:
                parts.append(f"Transport: {meta.transport}")
            if meta.elapsed_ms > 0:
                parts.append(f"Elapsed: {meta.elapsed_ms:.1f}ms")
            if meta.from_cache:
                parts.append("Cache: hit")
        header = f"# {title}\n\n> {' | '.join(parts)}"
        if res.error is not None:
            body = f"Error: {_redact_config_text(config, res.error)}"
        else:
            body = res.content if res.content else res.raw_content
        sections.append(f"{header}\n\n{body}" if body else header)
    return "\n\n---\n\n".join(sections) + "\n"


def _cmd_fetch(
    args: argparse.Namespace,
    *,
    stdout: TextIO,
    stderr: TextIO,
    env: Mapping[str, str],
) -> int:
    try:
        parsed_headers = [_parse_header_arg(raw) for raw in (args.headers or ())]
        if args.out is not None:
            if not args.out.strip():
                raise ValueError("--out must not be empty")
            out_path: Path | None = _prepare_write_target(_expand_path(args.out))
        else:
            out_path = None
        config = _build_config_for_fetch(args, env)
    except ValueError as exc:
        stderr.write(f"Error: {_redact_text(str(exc))}\n")
        return 2

    async def _run() -> tuple[list[ExtractResult], float]:
        t0 = time.monotonic()
        async with _make_extractor(config, env) as extractor:
            items = await extractor.extract_many(
                args.urls,
                mode=args.mode,
                extra_headers=parsed_headers,
                bypass_cache=bool(args.bypass_cache),
            )
        return items, (time.monotonic() - t0) * 1000.0

    try:
        results, elapsed_ms = asyncio.run(_run())
    except (ImportError, RuntimeError, OSError) as exc:
        stderr.write(f"Error: {_redact_config_text(config, str(exc))}\n")
        return 1
    succeeded = sum(1 for item in results if item.error is None)
    failed = len(results) - succeeded

    if args.json_output:
        serialized: list[dict[str, Any]] = []
        for item in results:
            entry = item.to_hermes_dict()
            if "error" in entry and isinstance(entry["error"], str):
                entry["error"] = _redact_config_text(config, entry["error"])
            if "url" in entry and isinstance(entry["url"], str):
                entry["url"] = _redact_text(redact_url_credentials(entry["url"]))
            meta_dict = entry.get("metadata")
            if isinstance(meta_dict, dict):
                for key in ("sourceURL", "finalURL", "warning"):
                    if key in meta_dict and isinstance(meta_dict[key], str):
                        meta_dict[key] = _redact_config_text(config, meta_dict[key])
            serialized.append(entry)
        output_text = (
            json.dumps(
                {
                    "results": serialized,
                    "summary": {
                        "total": len(results),
                        "succeeded": succeeded,
                        "failed": failed,
                        "elapsed_ms": round(elapsed_ms, 2),
                    },
                },
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        )
    else:
        for item in results:
            if item.error is not None:
                safe_url = _redact_text(redact_url_credentials(item.url))
                stderr.write(f"Error fetching {safe_url}: {_redact_config_text(config, item.error)}\n")
        output_text = _format_fetch_markdown(results, config=config)

    if out_path is not None:
        try:
            _atomic_write_text(out_path, output_text)
        except ValueError as exc:
            stderr.write(f"Error: {_redact_text(str(exc))}\n")
            return 2
        except OSError as exc:
            stderr.write(f"Error writing output file: {_redact_text(str(exc))}\n")
            return 1
    else:
        stdout.write(output_text)

    return 0 if failed == 0 else 1


def _run_live_doctor_probe(
    *,
    config: ExtractConfig,
    live_url: str,
    env: Mapping[str, str],
) -> dict[str, Any]:
    live: dict[str, Any] = {
        "url": _redact_text(redact_url_credentials(live_url)),
        "ok": False,
        "status_code": None,
        "profile": "",
        "http_version": "",
        "elapsed_ms": 0.0,
        "ja3_hash": None,
        "ja4": None,
        "akamai_hash": None,
        "user_agent": None,
        "error": None,
    }

    async def _probe() -> tuple[ExtractResult, float]:
        t0 = time.monotonic()
        async with _make_extractor(config, env) as extractor:
            item = await extractor.extract_one(live_url, mode="raw", bypass_cache=True)
        return item, (time.monotonic() - t0) * 1000.0

    try:
        result, wall_ms = asyncio.run(_probe())
    except Exception as exc:  # noqa: BLE001 — live diagnostics report redacted failure
        live["error"] = _redact_config_text(config, str(exc))
        return live

    meta = result.metadata
    if meta is not None:
        live["status_code"] = meta.status_code
        live["profile"] = meta.profile
        live["http_version"] = meta.http_version
        live["elapsed_ms"] = round(meta.elapsed_ms if meta.elapsed_ms > 0 else wall_ms, 2)
    else:
        live["elapsed_ms"] = round(wall_ms, 2)

    if result.error is not None:
        live["error"] = _redact_config_text(config, result.error)
        return live

    payload = _parse_json_payload(result)
    if payload is not None:
        tls_info = payload.get("tls") if isinstance(payload.get("tls"), Mapping) else {}
        http2_info = payload.get("http2") if isinstance(payload.get("http2"), Mapping) else {}
        live["ja3_hash"] = tls_info.get("ja3_hash") or payload.get("ja3_hash")
        live["ja4"] = tls_info.get("ja4") or payload.get("ja4")
        live["akamai_hash"] = (
            http2_info.get("akamai_fingerprint_hash")
            or http2_info.get("akamai_fingerprint")
            or payload.get("akamai_fingerprint_hash")
            or payload.get("akamai_fingerprint")
        )
        if not live["http_version"] and isinstance(payload.get("http_version"), str):
            live["http_version"] = payload["http_version"]
        live["user_agent"] = _extract_user_agent(payload)

    status_code = live["status_code"]
    live["ok"] = status_code is None or 200 <= status_code < 400
    return live


def _format_doctor_text(report: Mapping[str, Any]) -> str:
    lines: list[str] = [
        f"Ready: {'yes' if report['ready'] else 'no'}",
        f"Python: {report['python_version']}",
        f"Platform: {report['platform']}",
        f"Config: {report['config_path']} ({'exists' if report['config_exists'] else 'missing'})",
    ]
    if report.get("config_error"):
        lines.append(f"Config Error: {report['config_error']}")
    cfg = report.get("config")
    if isinstance(cfg, Mapping):
        lines.append(
            f"  transport={cfg.get('transport')} profile={cfg.get('profile')} "
            f"proxy_mode={cfg.get('proxy_mode')} proxy={cfg.get('proxy') or 'none'} "
            f"fallback_proxy={cfg.get('fallback_proxy') or 'none'}"
        )

    cffi = report["curl_cffi"]
    cffi_line = (
        f"curl_cffi: {'available' if cffi['available'] else 'missing'} "
        f"(version={cffi['version'] or 'unknown'}, profiles={cffi['profile_count']})"
    )
    if cffi.get("error"):
        cffi_line += f" error={cffi['error']}"
    lines.append(cffi_line)
    cim = report["curl_impersonate"]
    lines.append(
        f"curl_impersonate: {'available' if cim['available'] else 'missing'} "
        f"(binary={cim['binary'] or 'none'})"
    )

    resolved = report.get("resolved_profile")
    if isinstance(resolved, Mapping):
        lines.append(
            f"Resolved Profile: {resolved['alias']} -> {resolved['target']} "
            f"(family={resolved['family']}, platform={resolved['platform']}, "
            f"http3={'yes' if resolved['supports_http3'] else 'no'})"
        )
    if report.get("profile_error"):
        lines.append(f"Profile Error: {report['profile_error']}")
    chain = report.get("escalation_chain") or []
    if chain:
        lines.append(f"Escalation Chain: {', '.join(chain)}")

    deps = report["dependencies"]
    dep_parts = [f"{name}={'ok' if info['available'] else 'missing'}" for name, info in deps.items()]
    lines.append(f"Dependencies: {', '.join(dep_parts)}")
    missing_deps = report.get("missing_required_dependencies") or []
    if missing_deps:
        lines.append(f"Missing Required Dependencies: {', '.join(missing_deps)}")

    env_proxies = report["env_proxy_vars"]
    if env_proxies:
        lines.append("Env Proxy/CA Vars:")
        for key, value in env_proxies.items():
            lines.append(f"  {key}={value}")
    else:
        lines.append("Env Proxy/CA Vars: none")

    manifest = report["plugin_manifest"]
    lines.append(
        f"Plugin Manifest: present={'yes' if manifest['present'] else 'no'} "
        f"valid={'yes' if manifest['valid'] else 'no'} "
        f"name={manifest['name'] or 'unknown'} version={manifest['version'] or 'unknown'}"
    )

    live = report.get("live")
    if isinstance(live, Mapping):
        lines.append(f"Live Check ({live['url']}): {'ok' if live['ok'] else 'failed'}")
        lines.append(
            f"  status={live.get('status_code')} profile={live.get('profile') or 'unknown'} "
            f"http={live.get('http_version') or 'unknown'} elapsed_ms={live.get('elapsed_ms')}"
        )
        if live.get("ja4"):
            lines.append(f"  ja4={live['ja4']}")
        if live.get("ja3_hash"):
            lines.append(f"  ja3_hash={live['ja3_hash']}")
        if live.get("akamai_hash"):
            lines.append(f"  akamai_hash={live['akamai_hash']}")
        if live.get("user_agent"):
            lines.append(f"  user_agent={live['user_agent']}")
        if live.get("error"):
            lines.append(f"  error={live['error']}")

    return "\n".join(lines) + "\n"


def _cmd_doctor(
    args: argparse.Namespace,
    *,
    stdout: TextIO,
    stderr: TextIO,
    env: Mapping[str, str],
) -> int:
    _ = stderr
    config_exists = False
    config: ExtractConfig | None = None
    config_error: str | None = None
    overrides: dict[str, Any] = {}
    if args.profile is not None:
        overrides["profile"] = args.profile

    if args.config is not None and not args.config.strip():
        config_path = Path("")
        config_error = "--config must not be empty"
    else:
        config_path = _resolve_config_path(args.config, env)
        try:
            st = config_path.stat()
            if stat.S_ISREG(st.st_mode):
                config_exists = True
            elif args.config is not None:
                config_error = _redact_text(f"config path is not a regular file: {config_path}")
        except FileNotFoundError:
            config_exists = False
            if args.config is not None:
                config_error = _redact_text(f"config file not found: {config_path}")
        except OSError as exc:
            config_exists = False
            config_error = _redact_text(f"failed to read config file {config_path}: {exc}")

    if config_error is None:
        try:
            config = tls_config.load_config(
                config_path=config_path if args.config is not None else None,
                env=env,
                overrides=overrides or None,
                require_config_file=(args.config is not None),
            )
        except ValueError as exc:
            err_msg = str(exc)
            if err_msg.startswith(("config file not found:", "config path is not a regular file:")):
                config_exists = False
            config_error = _redact_text(err_msg)

    cffi_info = _check_curl_cffi()
    cim_bin = resolve_curl_impersonate_bin(config.curl_impersonate_bin if config else "", env=env)
    cim_info = {"available": cim_bin is not None, "binary": cim_bin}

    resolved_profile_info: dict[str, Any] | None = None
    escalation_chain: list[str] = []
    profile_error: str | None = None
    if config is not None:
        try:
            spec = resolve_profile(config.profile)
            resolved_profile_info = {
                "alias": spec.alias,
                "target": spec.target,
                "family": spec.family,
                "platform": spec.platform,
                "supports_http3": spec.supports_http3,
            }
            chain_specs = build_escalation_chain(config.profile, config.escalation_profiles)
            escalation_chain = [item.target for item in chain_specs]
        except ValueError as exc:
            profile_error = _redact_config_text(config, str(exc))

    transport_ok = False
    if config is not None:
        if config.transport == "curl_cffi":
            transport_ok = bool(cffi_info["available"])
        elif config.transport == "curl_impersonate":
            transport_ok = bool(cim_info["available"])
        else:
            transport_ok = bool(cffi_info["available"] or cim_info["available"])

    deps = _check_dependencies()
    missing_required_deps = [
        name
        for name, info in deps.items()
        if not info["available"] and name not in _OPTIONAL_DEPENDENCY_LABELS
    ]
    ready = config is not None and profile_error is None and transport_ok and not missing_required_deps
    report: dict[str, Any] = {
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "config_path": str(config_path),
        "config_exists": config_exists,
        "config": (
            _redact_mapping_secrets(tls_config.safe_config_summary(config))
            if config is not None
            else None
        ),
        "config_error": config_error,
        "curl_cffi": cffi_info,
        "curl_impersonate": cim_info,
        "resolved_profile": resolved_profile_info,
        "profile_error": profile_error,
        "escalation_chain": escalation_chain,
        "dependencies": deps,
        "missing_required_dependencies": missing_required_deps,
        "env_proxy_vars": _collect_env_proxy_vars(env),
        "plugin_manifest": _check_plugin_manifest(),
        "ready": ready,
    }

    live_ok = True
    if args.live:
        if config is None:
            report["live"] = {
                "url": _redact_text(redact_url_credentials(args.live_url)),
                "ok": False,
                "status_code": None,
                "profile": "",
                "http_version": "",
                "elapsed_ms": 0.0,
                "ja3_hash": None,
                "ja4": None,
                "akamai_hash": None,
                "user_agent": None,
                "error": config_error or "invalid configuration",
            }
            live_ok = False
        else:
            live_result = _run_live_doctor_probe(config=config, live_url=args.live_url, env=env)
            report["live"] = live_result
            live_ok = bool(live_result["ok"])

    if args.json_output:
        stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    else:
        stdout.write(_format_doctor_text(report))

    return 0 if (ready and live_ok) else 1


def _cmd_profiles(
    args: argparse.Namespace,
    *,
    stdout: TextIO,
    stderr: TextIO,
    env: Mapping[str, str],
) -> int:
    config: ExtractConfig | None = None
    try:
        config_path = _resolve_explicit_config_arg(args.config) if args.config is not None else None
        config = tls_config.load_config(
            config_path=config_path,
            env=env,
            require_config_file=(args.config is not None),
        )
        available = list_available_profiles()
        active_primary = resolve_profile(config.profile, available=available)
        escalation = build_escalation_chain(config.profile, config.escalation_profiles, available=available)
    except ValueError as exc:
        stderr.write(f"Error: {_redact_config_text(config, str(exc))}\n")
        return 2

    family_filter: str | None = args.family
    aliases: list[dict[str, Any]] = []
    for alias in _ROLLING_ALIASES:
        try:
            spec = resolve_profile(alias, available=available)
        except ValueError:
            continue
        if family_filter is not None and spec.family != family_filter:
            continue
        aliases.append(_profile_to_dict(spec))

    targets: list[dict[str, Any]] = []
    for target in available:
        try:
            spec = resolve_profile(target, available=available)
        except ValueError:
            continue
        if family_filter is not None and spec.family != family_filter:
            continue
        targets.append(_profile_to_dict(spec))

    payload: dict[str, Any] = {
        "family_filter": family_filter,
        "active_profile": _profile_to_dict(active_primary),
        "escalation_chain": [_profile_to_dict(item) for item in escalation],
        "aliases": aliases,
        "targets": targets,
    }

    if args.json_output:
        stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        return 0

    lines: list[str] = [
        (
            f"Active Profile: {active_primary.alias} -> {active_primary.target} "
            f"({active_primary.family}/{active_primary.platform})"
        ),
        f"Escalation Chain: {' -> '.join(item.target for item in escalation)}",
        "",
        "Rolling Aliases:",
    ]
    if aliases:
        for entry in aliases:
            h3 = "h3" if entry["supports_http3"] else "no-h3"
            lines.append(
                f"  {entry['alias']:<16} -> {entry['target']:<18} "
                f"({entry['family']}/{entry['platform']}, {h3}, "
                f"curl-impersonate={entry['curl_impersonate_target']})"
            )
    else:
        lines.append("  (none)")

    lines.append("")
    lines.append(f"Available Targets ({len(targets)}):")
    if targets:
        for entry in targets:
            h3 = "h3" if entry["supports_http3"] else "no-h3"
            lines.append(
                f"  {entry['target']:<20} ({entry['family']}/{entry['platform']}, {h3}, "
                f"curl-impersonate={entry['curl_impersonate_target']})"
            )
    else:
        lines.append("  (none)")

    stdout.write("\n".join(lines) + "\n")
    return 0


def _load_existing_yaml_mapping(path: Path) -> dict[str, Any]:
    try:
        st = path.stat()
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise ValueError(f"failed to read {path}: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{path} is not a regular file")
    try:
        raw_text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise ValueError(f"failed to read {path}: {exc}") from exc
    try:
        parsed = _yaml_safe_load(raw_text)
    except _pyyaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        if mark is not None:
            raise ValueError(
                f"invalid YAML in {path} (line {mark.line + 1}, column {mark.column + 1})"
            ) from None
        raise ValueError(f"invalid YAML in {path}") from None
    except ValueError:
        raise ValueError(f"invalid YAML in {path}") from None
    if parsed is None:
        return {}
    if not isinstance(parsed, Mapping):
        raise ValueError(f"YAML root in {path} must be a mapping")  # noqa: TRY004
    return dict(parsed)


def _save_hermes_env_values(values: Mapping[str, str]) -> bool:
    """Persist secret env vars via Hermes's official public env writer when available."""
    try:
        from hermes_cli.gateway_setup_wizard import save_env_values
    except ImportError:
        pass
    else:
        save_env_values(dict(values))
        return True

    try:
        from hermes_cli.config import save_env_value
    except ImportError:
        return False
    for key, value in values.items():
        save_env_value(key, value)
    return True


def _cmd_setup(
    args: argparse.Namespace,
    *,
    stdout: TextIO,
    stderr: TextIO,
    env: Mapping[str, str],
) -> int:
    overrides: dict[str, Any] = {}
    redacted_overrides: dict[str, Any] = {}

    if args.profile is not None:
        try:
            resolve_profile(args.profile)
        except ValueError as exc:
            stderr.write(f"Error: {_redact_text(str(exc))}\n")
            return 2
        overrides["profile"] = args.profile.strip()
        redacted_overrides["profile"] = overrides["profile"]

    if args.transport is not None:
        overrides["transport"] = args.transport
        redacted_overrides["transport"] = args.transport

    if args.proxy is not None:
        try:
            validated_proxy = validate_proxy_url(args.proxy)
        except ValueError as exc:
            stderr.write(f"Error: invalid --proxy: {_redact_text(str(exc))}\n")
            return 2
        overrides["proxy"] = validated_proxy
        redacted_overrides["proxy"] = redact_proxy_url(validated_proxy)

    if args.fallback_proxy is not None:
        try:
            validated_fallback = validate_proxy_url(args.fallback_proxy)
        except ValueError as exc:
            stderr.write(f"Error: invalid --fallback-proxy: {_redact_text(str(exc))}\n")
            return 2
        overrides["fallback_proxy"] = validated_fallback
        redacted_overrides["fallback_proxy"] = redact_proxy_url(validated_fallback)

    if args.proxy_mode is not None:
        overrides["proxy_mode"] = args.proxy_mode
        redacted_overrides["proxy_mode"] = args.proxy_mode

    if args.http3:
        overrides["http3"] = True
        redacted_overrides["http3"] = True

    hermes_path = _resolve_hermes_config_path(args.hermes_config, env)
    standalone_path = _resolve_config_path(args.config, env)
    hermes_target: Path | None = _prepare_write_target(hermes_path) if args.write_hermes else None
    standalone_target: Path | None = (
        _prepare_write_target(standalone_path) if args.write_standalone else None
    )
    if args.write_hermes or args.write_standalone:
        resolved_hermes = hermes_target if hermes_target is not None else _resolve_path_safe(hermes_path)
        resolved_hermes_env = _resolve_path_safe(resolved_hermes.parent / ".env")
        env_hermes_default: Path | None = None
        env_hermes_default_env: Path | None = None
        try:
            env_hermes_default = _resolve_path_safe(_resolve_hermes_config_path(None, env))
            env_hermes_default_env = _resolve_path_safe(env_hermes_default.parent / ".env")
        except ValueError:
            env_hermes_default = None
            env_hermes_default_env = None
        active_hermes_resolved: Path | None = None
        active_hermes_env_resolved: Path | None = None
        try:
            active_hermes_path = _resolve_active_hermes_config_path()
            active_hermes_resolved = _resolve_path_safe(active_hermes_path)
            active_hermes_env_resolved = _resolve_path_safe(active_hermes_path.parent / ".env")
        except ValueError:
            active_hermes_resolved = None
            active_hermes_env_resolved = None

        if args.write_hermes:
            assert hermes_target is not None
            if hermes_target.name == ".env" or any(
                env_target is not None and _paths_overlap(hermes_target, env_target)
                for env_target in (env_hermes_default_env, active_hermes_env_resolved)
            ):
                stderr.write(
                    f"Error: --write-hermes cannot target Hermes .env file ({hermes_path})\n"
                )
                return 2
            if any(
                cfg_target is not None and _paths_strictly_nested(hermes_target, cfg_target)
                for cfg_target in (env_hermes_default, active_hermes_resolved)
            ):
                stderr.write(
                    f"Error: --write-hermes cannot target nested path under Hermes config ({hermes_path})\n"
                )
                return 2

        if args.write_standalone:
            assert standalone_target is not None
            if args.write_hermes and standalone_target == resolved_hermes:
                stderr.write(
                    f"Error: --write-hermes and --write-standalone cannot target the same file ({hermes_path})\n"
                )
                return 2
            if args.write_hermes and _paths_strictly_nested(resolved_hermes, standalone_target):
                stderr.write(
                    "Error: --write-hermes and --write-standalone cannot target nested paths "
                    f"({hermes_path}, {standalone_path})\n"
                )
                return 2
            if any(
                cfg_target is not None and _paths_overlap(standalone_target, cfg_target)
                for cfg_target in (resolved_hermes, env_hermes_default, active_hermes_resolved)
            ):
                stderr.write(
                    f"Error: --write-standalone cannot target Hermes config file ({standalone_path})\n"
                )
                return 2
            if any(
                env_target is not None and _paths_overlap(standalone_target, env_target)
                for env_target in (resolved_hermes_env, env_hermes_default_env, active_hermes_env_resolved)
            ):
                stderr.write(
                    f"Error: --write-standalone cannot target Hermes .env file ({standalone_path})\n"
                )
                return 2

    hermes_non_secret_overrides = {
        key: value for key, value in overrides.items() if key not in _HERMES_SECRET_ENV_MAP
    }
    hermes_non_secret_redacted = {
        key: value for key, value in redacted_overrides.items() if key not in _HERMES_SECRET_ENV_MAP
    }
    hermes_secret_env_values = {
        _HERMES_SECRET_ENV_MAP[key]: ("" if value is None else value)
        for key, value in overrides.items()
        if key in _HERMES_SECRET_ENV_MAP
    }
    hermes_secret_env_redacted = {
        _HERMES_SECRET_ENV_MAP[key]: (
            "" if value is None else (redact_proxy_url(value) or "<redacted>")
        )
        for key, value in overrides.items()
        if key in _HERMES_SECRET_ENV_MAP
    }

    hermes_preview: dict[str, Any] = {"web": {"extract_backend": "tls-extract"}}
    if hermes_non_secret_redacted:
        hermes_preview["plugins"] = {
            "entries": {
                "hermes-tls-extract": {
                    "settings": dict(hermes_non_secret_redacted),
                }
            }
        }

    standalone_preview: dict[str, Any] = dict(redacted_overrides) if redacted_overrides else {"profile": "chrome"}
    existing_hermes: dict[str, Any] | None = None
    has_existing_hermes_secret = False
    existing_standalone: dict[str, Any] | None = None
    json_standalone_snippet: Any = None
    standalone_yaml_text = ""

    wrote_hermes = False
    wrote_hermes_secrets = False
    pending_hermes_secrets: list[str] = []
    wrote_standalone = False
    is_dry_run = bool(args.dry_run)
    same_hermes_home = False

    # Prepare and validate Hermes and standalone configs/output before any write or secret save.
    if args.write_hermes and hermes_secret_env_values and hermes_target is not None:
        same_hermes_home = hermes_target == _resolve_path_safe(_resolve_active_hermes_config_path())
    if args.write_hermes:
        assert hermes_target is not None
        try:
            existing_hermes = _load_existing_yaml_mapping(hermes_target)
            raw_web = existing_hermes.get("web")
            if raw_web is None:
                web_cfg: dict[str, Any] = {}
            elif isinstance(raw_web, Mapping):
                web_cfg = dict(raw_web)
            else:
                raise ValueError(f"'web' in {hermes_path} must be a mapping")
            web_cfg["extract_backend"] = "tls-extract"
            existing_hermes["web"] = web_cfg

            if hermes_non_secret_overrides:
                raw_plugins = existing_hermes.get("plugins")
                if raw_plugins is None:
                    plugins_cfg: dict[str, Any] = {}
                elif isinstance(raw_plugins, Mapping):
                    plugins_cfg = dict(raw_plugins)
                else:
                    raise ValueError(f"'plugins' in {hermes_path} must be a mapping")

                raw_entries = plugins_cfg.get("entries")
                if raw_entries is None:
                    entries_cfg: dict[str, Any] = {}
                elif isinstance(raw_entries, Mapping):
                    entries_cfg = dict(raw_entries)
                else:
                    raise ValueError(f"'plugins.entries' in {hermes_path} must be a mapping")

                raw_plugin_entry = entries_cfg.get("hermes-tls-extract")
                if raw_plugin_entry is None:
                    plugin_entry: dict[str, Any] = {}
                elif isinstance(raw_plugin_entry, Mapping):
                    plugin_entry = dict(raw_plugin_entry)
                else:
                    raise ValueError(
                        f"'plugins.entries.hermes-tls-extract' in {hermes_path} must be a mapping"
                    )

                raw_plugin_settings = plugin_entry.get("settings")
                if raw_plugin_settings is None:
                    plugin_settings: dict[str, Any] = {}
                elif isinstance(raw_plugin_settings, Mapping):
                    plugin_settings = dict(raw_plugin_settings)
                else:
                    raise ValueError(
                        f"'plugins.entries.hermes-tls-extract.settings' in {hermes_path} must be a mapping"
                    )

                plugin_settings.update(hermes_non_secret_overrides)
                has_existing_hermes_secret = _standalone_has_secrets(plugin_settings)
                plugin_entry["settings"] = plugin_settings
                entries_cfg["hermes-tls-extract"] = plugin_entry
                plugins_cfg["entries"] = entries_cfg
                existing_hermes["plugins"] = plugins_cfg
            else:
                raw_plugins = existing_hermes.get("plugins")
                raw_entries = raw_plugins.get("entries") if isinstance(raw_plugins, Mapping) else None
                raw_plugin_entry = (
                    raw_entries.get("hermes-tls-extract") if isinstance(raw_entries, Mapping) else None
                )
                existing_plugin_settings = (
                    raw_plugin_entry.get("settings") if isinstance(raw_plugin_entry, Mapping) else None
                )
                if isinstance(existing_plugin_settings, Mapping):
                    has_existing_hermes_secret = _standalone_has_secrets(existing_plugin_settings)
        except ValueError as exc:
            stderr.write(f"Error: {_redact_text(str(exc))}\n")
            return 2

    if args.write_standalone:
        assert standalone_target is not None
        try:
            existing_standalone = _load_existing_yaml_mapping(standalone_target)
            if overrides:
                existing_standalone.update(overrides)
            else:
                existing_standalone.setdefault("profile", "chrome")
            standalone_preview = _redact_standalone_mapping(existing_standalone)
            standalone_yaml_text = _yaml_safe_dump(standalone_preview)
            if args.json_output:
                json_standalone_snippet = _to_json_compatible(standalone_preview)
                json.dumps(json_standalone_snippet, ensure_ascii=False, allow_nan=False)
        except ValueError as exc:
            stderr.write(f"Error: {_redact_text(str(exc))}\n")
            return 2
    else:
        standalone_yaml_text = _yaml_safe_dump(standalone_preview)
        if args.json_output:
            json_standalone_snippet = _to_json_compatible(standalone_preview)

    if args.write_hermes and not is_dry_run and existing_hermes is not None:
        assert hermes_target is not None
        try:
            _atomic_write_text(
                hermes_target,
                _yaml_safe_dump(existing_hermes),
                secret=has_existing_hermes_secret,
            )
            wrote_hermes = True
        except ValueError as exc:
            stderr.write(f"Error: {_redact_text(str(exc))}\n")
            return 2
        except OSError as exc:
            stderr.write(f"Error writing Hermes config: {_redact_text(str(exc))}\n")
            return 1

        if hermes_secret_env_values:
            if same_hermes_home:
                try:
                    wrote_hermes_secrets = _save_hermes_env_values(hermes_secret_env_values)
                except (OSError, ValueError, RuntimeError) as exc:
                    stderr.write(f"Error saving Hermes secrets: {_redact_text(str(exc))}\n")
                    return 1
            if not wrote_hermes_secrets:
                pending_hermes_secrets = sorted(hermes_secret_env_values)
    elif hermes_secret_env_values:
        pending_hermes_secrets = sorted(hermes_secret_env_values)

    if args.write_standalone and not is_dry_run and existing_standalone is not None:
        assert standalone_target is not None
        try:
            has_secret = _standalone_has_secrets(existing_standalone)
            _atomic_write_text(standalone_target, _yaml_safe_dump(existing_standalone), secret=has_secret)
            wrote_standalone = True
        except ValueError as exc:
            stderr.write(f"Error: {_redact_text(str(exc))}\n")
            return 2
        except OSError as exc:
            stderr.write(f"Error writing standalone config: {_redact_text(str(exc))}\n")
            return 1

    hermes_yaml_text = _yaml_safe_dump(hermes_preview)

    if args.json_output:
        stdout.write(
            json.dumps(
                {
                    "dry_run": is_dry_run or not (args.write_hermes or args.write_standalone),
                    "hermes_config_path": str(hermes_path),
                    "standalone_config_path": str(standalone_path),
                    "wrote_hermes": wrote_hermes,
                    "wrote_hermes_secrets": wrote_hermes_secrets,
                    "pending_hermes_secrets": pending_hermes_secrets,
                    "wrote_standalone": wrote_standalone,
                    "hermes_snippet": hermes_preview,
                    "hermes_secret_env": hermes_secret_env_redacted,
                    "standalone_snippet": json_standalone_snippet,
                    "hermes_yaml": hermes_yaml_text,
                    "standalone_yaml": standalone_yaml_text,
                },
                indent=2,
                ensure_ascii=False,
                allow_nan=False,
            )
            + "\n"
        )
        return 0

    mode_label = "written" if (wrote_hermes or wrote_standalone) else "preview (no files written)"
    lines = [
        f"Setup status: {mode_label}",
        "",
        f"Hermes config ({hermes_path}){' [updated]' if wrote_hermes else ''}:",
        hermes_yaml_text.rstrip(),
    ]
    if hermes_secret_env_redacted:
        lines.append("")
        lines.append("Hermes env secrets (never written to config.yaml):")
        for env_key in sorted(hermes_secret_env_redacted):
            lines.append(f"  {env_key}={hermes_secret_env_redacted[env_key]}")
        if wrote_hermes_secrets:
            lines.append("  Status: saved via Hermes env writer")
        elif pending_hermes_secrets:
            joined = ", ".join(pending_hermes_secrets)
            lines.append(
                f"  Note: set {joined} via 'hermes plugins config hermes-tls-extract' "
                "(or Hermes env configuration)."
            )
    lines.extend(
        [
            "",
            f"Standalone config ({standalone_path}){' [updated]' if wrote_standalone else ''}:",
            standalone_yaml_text.rstrip(),
        ]
    )
    stdout.write("\n".join(lines) + "\n")
    return 0


def _cmd_bench(
    args: argparse.Namespace,
    *,
    stdout: TextIO,
    stderr: TextIO,
    env: Mapping[str, str],
) -> int:
    if args.runs < 1:
        stderr.write("Error: --runs must be >= 1\n")
        return 2

    overrides: dict[str, Any] = {
        "allow_private_urls": bool(getattr(args, "allow_private", False)),
    }
    if args.profile is not None:
        overrides["profile"] = args.profile
    if args.max_concurrency is not None:
        overrides["max_concurrency"] = args.max_concurrency
    if args.max_per_host is not None:
        overrides["max_per_host"] = args.max_per_host

    config: ExtractConfig | None = None
    try:
        config_path = _resolve_explicit_config_arg(args.config) if args.config is not None else None
        config = tls_config.load_config(
            config_path=config_path,
            env=env,
            overrides=overrides,
            require_config_file=(args.config is not None),
        )
        resolve_profile(config.profile)
    except ValueError as exc:
        stderr.write(f"Error: {_redact_config_text(config, str(exc))}\n")
        return 2

    urls: list[str] = list(args.urls)
    runs = int(args.runs)
    bypass_cache = not bool(args.use_cache)

    async def _run_bench() -> tuple[list[dict[str, Any]], list[float], int, int, int, float]:
        per_run: list[dict[str, Any]] = []
        latencies: list[float] = []
        total_ok = 0
        total_fail = 0
        total_chars = 0
        wall_start = time.monotonic()

        async with _make_extractor(config, env) as extractor:
            for run_idx in range(1, runs + 1):
                run_start = time.monotonic()
                results = await extractor.extract_many(
                    urls,
                    mode=args.mode,
                    bypass_cache=bypass_cache,
                )
                run_ms = (time.monotonic() - run_start) * 1000.0
                run_ok = 0
                run_fail = 0
                run_chars = 0
                run_errors: list[str] = []
                for item in results:
                    meta = item.metadata
                    item_ms = meta.elapsed_ms if (meta is not None and meta.elapsed_ms > 0) else run_ms
                    latencies.append(float(item_ms))
                    if item.error is None:
                        run_ok += 1
                    else:
                        run_fail += 1
                        run_errors.append(_redact_config_text(config, item.error))
                    run_chars += len(item.content)
                total_ok += run_ok
                total_fail += run_fail
                total_chars += run_chars
                per_run.append(
                    {
                        "run": run_idx,
                        "succeeded": run_ok,
                        "failed": run_fail,
                        "elapsed_ms": round(run_ms, 2),
                        "total_chars": run_chars,
                        "errors": run_errors,
                    }
                )

        wall_ms = (time.monotonic() - wall_start) * 1000.0
        return per_run, latencies, total_ok, total_fail, total_chars, wall_ms

    try:
        per_run, latencies, succeeded, failed, total_chars, wall_ms = asyncio.run(_run_bench())
    except (ImportError, RuntimeError, OSError) as exc:
        stderr.write(f"Error: {_redact_config_text(config, str(exc))}\n")
        return 1
    total_requests = runs * len(urls)
    throughput = round(total_requests / (wall_ms / 1000.0), 2) if wall_ms > 0 else 0.0
    latency_stats = {
        "min": round(min(latencies), 2) if latencies else 0.0,
        "median": round(statistics.median(latencies), 2) if latencies else 0.0,
        "max": round(max(latencies), 2) if latencies else 0.0,
    }
    report: dict[str, Any] = {
        "runs": runs,
        "urls_per_run": len(urls),
        "total_requests": total_requests,
        "succeeded": succeeded,
        "failed": failed,
        "wall_ms": round(wall_ms, 2),
        "throughput_urls_per_sec": throughput,
        "latency_ms": latency_stats,
        "total_chars": total_chars,
        "per_run": per_run,
    }

    if args.json_output:
        stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    else:
        lines = [
            f"Runs: {runs} x {len(urls)} URL(s) = {total_requests} requests",
            f"Succeeded: {succeeded} | Failed: {failed}",
            f"Wall Time: {report['wall_ms']} ms | Throughput: {throughput} URLs/s",
            (
                f"Latency (ms): min={latency_stats['min']} "
                f"median={latency_stats['median']} max={latency_stats['max']}"
            ),
            f"Total Chars: {total_chars}",
        ]
        for entry in per_run:
            lines.append(
                f"  run {entry['run']}: ok={entry['succeeded']} fail={entry['failed']} "
                f"elapsed_ms={entry['elapsed_ms']} chars={entry['total_chars']}"
            )
            for err_msg in entry["errors"]:
                lines.append(f"    error: {err_msg}")
        stdout.write("\n".join(lines) + "\n")

    return 0 if failed == 0 else 1


def setup_hermes_cli_subparser(parser: argparse.ArgumentParser) -> None:
    """Register all ``hermes-tls-extract`` subcommands onto an argparse parser."""
    subparsers = parser.add_subparsers(
        dest="tls_extract_command",
        required=True,
        metavar="command",
    )

    fetch_parser = subparsers.add_parser("fetch", help="Extract clean content from one or more URLs.")
    fetch_parser.add_argument("urls", nargs="+", metavar="url", help="Target HTTP(S) URL(s).")
    fetch_parser.add_argument(
        "--mode",
        choices=("auto", "article", "full", "raw"),
        default=None,
        help="Extraction mode override.",
    )
    fetch_parser.add_argument("--profile", type=str, default=None, help="Browser TLS profile or alias.")
    fetch_parser.add_argument(
        "--transport",
        choices=("auto", "curl_cffi", "curl_impersonate"),
        default=None,
        help="Transport backend override.",
    )
    fetch_parser.add_argument("--proxy", type=str, default=None, help="Primary outbound proxy URL.")
    fetch_parser.add_argument("--fallback-proxy", type=str, default=None, help="Fallback outbound proxy URL.")
    fetch_parser.add_argument(
        "--proxy-mode",
        choices=("auto", "direct", "env"),
        default=None,
        help="Proxy resolution mode.",
    )
    fetch_parser.add_argument(
        "--http3",
        action="store_true",
        default=None,
        help="Enable HTTP/3 negotiation when supported.",
    )
    fetch_parser.add_argument("--timeout", type=float, default=None, help="Override total_timeout_s.")
    fetch_parser.add_argument("--max-concurrency", type=int, default=None, help="Max concurrent requests.")
    fetch_parser.add_argument("--max-per-host", type=int, default=None, help="Max concurrent requests per host.")
    fetch_parser.add_argument("--max-retries", type=int, default=None, help="Max retry attempts.")
    fetch_parser.add_argument(
        "--allow-private",
        action="store_true",
        default=False,
        help="Explicitly allow private/loopback URLs (blocked by default).",
    )
    fetch_parser.add_argument(
        "--no-verify-tls",
        action="store_true",
        default=None,
        help="Disable TLS certificate verification.",
    )
    fetch_parser.add_argument(
        "--no-spa-rescue",
        action="store_true",
        default=None,
        help="Disable SPA hydration JSON rescue.",
    )
    fetch_parser.add_argument("--no-pdf", action="store_true", default=None, help="Disable PDF extraction.")
    fetch_parser.add_argument(
        "--no-fast-paths",
        action="store_true",
        default=None,
        help="Disable site fast-path extractors.",
    )
    fetch_parser.add_argument(
        "--header",
        action="append",
        default=[],
        dest="headers",
        metavar="Name: Value",
        help="Extra request header (repeatable).",
    )
    fetch_parser.add_argument("--bypass-cache", action="store_true", default=False, help="Bypass cache.")
    fetch_parser.add_argument("--config", type=str, default=None, help="Path to standalone YAML config.")
    fetch_parser.add_argument("--json", action="store_true", default=False, dest="json_output", help="JSON output.")
    fetch_parser.add_argument("--out", type=str, default=None, help="Write output atomically to file path.")

    doctor_parser = subparsers.add_parser(
        "doctor",
        help="Inspect environment, dependencies, config, and optional live TLS fingerprint.",
    )
    doctor_parser.add_argument("--live", action="store_true", default=False, help="Run opt-in live probe.")
    doctor_parser.add_argument(
        "--live-url",
        type=str,
        default=_DEFAULT_LIVE_URL,
        help=f"URL for --live probe (default: {_DEFAULT_LIVE_URL}).",
    )
    doctor_parser.add_argument("--profile", type=str, default=None, help="Profile override to inspect.")
    doctor_parser.add_argument("--config", type=str, default=None, help="Path to standalone YAML config.")
    doctor_parser.add_argument("--json", action="store_true", default=False, dest="json_output", help="JSON output.")

    profiles_parser = subparsers.add_parser("profiles", help="List available browser TLS profiles and aliases.")
    profiles_parser.add_argument(
        "--family",
        choices=("chrome", "firefox", "safari", "edge", "tor"),
        default=None,
        help="Filter profiles by browser family.",
    )
    profiles_parser.add_argument("--config", type=str, default=None, help="Path to standalone YAML config.")
    profiles_parser.add_argument(
        "--json", action="store_true", default=False, dest="json_output", help="JSON output."
    )

    setup_parser = subparsers.add_parser("setup", help="Preview or write Hermes and standalone YAML config.")
    setup_parser.add_argument("--profile", type=str, default=None, help="Primary browser TLS profile.")
    setup_parser.add_argument(
        "--transport",
        choices=("auto", "curl_cffi", "curl_impersonate"),
        default=None,
        help="Transport backend.",
    )
    setup_parser.add_argument("--proxy", type=str, default=None, help="Primary outbound proxy URL.")
    setup_parser.add_argument("--fallback-proxy", type=str, default=None, help="Fallback outbound proxy URL.")
    setup_parser.add_argument(
        "--proxy-mode",
        choices=("auto", "direct", "env"),
        default=None,
        help="Proxy resolution mode.",
    )
    setup_parser.add_argument("--http3", action="store_true", default=False, help="Enable HTTP/3.")
    setup_parser.add_argument("--hermes-config", type=str, default=None, help="Path to Hermes config.yaml.")
    setup_parser.add_argument("--config", type=str, default=None, help="Path to standalone config.yaml.")
    setup_parser.add_argument(
        "--write-hermes",
        action="store_true",
        default=False,
        help="Write Hermes config.yaml atomically preserving existing keys.",
    )
    setup_parser.add_argument(
        "--write-standalone",
        action="store_true",
        default=False,
        help="Write standalone config.yaml atomically.",
    )
    setup_parser.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Preview config changes without writing files.",
    )
    setup_parser.add_argument("--json", action="store_true", default=False, dest="json_output", help="JSON output.")

    bench_parser = subparsers.add_parser("bench", help="Benchmark repeated extraction runs against URL(s).")
    bench_parser.add_argument("urls", nargs="+", metavar="url", help="Target HTTP(S) URL(s).")
    bench_parser.add_argument("--runs", type=int, default=3, help="Number of benchmark rounds (>= 1).")
    bench_parser.add_argument(
        "--mode",
        choices=("auto", "article", "full", "raw"),
        default=None,
        help="Extraction mode override.",
    )
    bench_parser.add_argument("--profile", type=str, default=None, help="Browser TLS profile or alias.")
    bench_parser.add_argument("--max-concurrency", type=int, default=None, help="Max concurrent requests.")
    bench_parser.add_argument("--max-per-host", type=int, default=None, help="Max concurrent requests per host.")
    bench_parser.add_argument("--use-cache", action="store_true", default=False, help="Allow conditional cache.")
    bench_parser.add_argument(
        "--allow-private",
        action="store_true",
        default=False,
        help="Explicitly allow private/loopback URLs (blocked by default).",
    )
    bench_parser.add_argument("--config", type=str, default=None, help="Path to standalone YAML config.")
    bench_parser.add_argument("--json", action="store_true", default=False, dest="json_output", help="JSON output.")


def build_parser(prog: str = "hermes-tls-extract") -> argparse.ArgumentParser:
    """Build the standalone CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Local TLS/HTTP2/HTTP3 browser-impersonating web extraction CLI.",
    )
    setup_hermes_cli_subparser(parser)
    return parser


def _dispatch(
    args: argparse.Namespace,
    *,
    stdout: TextIO,
    stderr: TextIO,
    env: Mapping[str, str],
) -> int:
    command = getattr(args, "tls_extract_command", None)
    handlers = {
        "fetch": _cmd_fetch,
        "doctor": _cmd_doctor,
        "profiles": _cmd_profiles,
        "setup": _cmd_setup,
        "bench": _cmd_bench,
    }
    handler = handlers.get(command)
    if handler is None:
        stderr.write(f"Error: unknown command {command!r}\n")
        return 2
    try:
        return handler(args, stdout=stdout, stderr=stderr, env=env)
    except KeyboardInterrupt:
        return 130
    except ValueError as exc:
        stderr.write(f"Error: {_redact_text(str(exc))}\n")
        return 2


def handle_hermes_cli_command(args: argparse.Namespace) -> int:
    """Execute parsed Hermes CLI subcommand args and return an exit code."""
    return _dispatch(args, stdout=sys.stdout, stderr=sys.stderr, env=os.environ)


def run_cli(
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    env: Mapping[str, str] | None = None,
) -> int:
    """Parse arguments and execute the CLI with injectable I/O streams and env."""
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    active_env = os.environ if env is None else env
    parser = build_parser()
    parse_out = io.StringIO()
    parse_err = io.StringIO()
    try:
        with contextlib.redirect_stdout(parse_out), contextlib.redirect_stderr(parse_err):
            args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        if isinstance(code, int):
            return code
        parse_err.write(f"{code}\n")
        return 2
    except KeyboardInterrupt:
        return 130
    finally:
        captured_out = parse_out.getvalue()
        captured_err = parse_err.getvalue()
        if captured_out:
            out.write(_redact_text(captured_out))
        if captured_err:
            err.write(_redact_text(captured_err))
    return _dispatch(args, stdout=out, stderr=err, env=active_env)


def main(argv: Sequence[str] | None = None) -> int:
    """Console entrypoint returning process exit code."""
    try:
        return run_cli(argv)
    except KeyboardInterrupt:
        return 130


__all__ = [
    "build_parser",
    "handle_hermes_cli_command",
    "main",
    "run_cli",
    "setup_hermes_cli_subparser",
]
