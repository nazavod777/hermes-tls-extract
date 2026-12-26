"""Offline Hermes Agent plugin admission, capability, isolation, and scanner contract tests.

Embeds the exact allowlists and limits from Hermes upstream references so this suite runs
identically offline and on CI without depending on any local upstream checkout. When
``HERMES_UPSTREAM_REF_DIR`` is set and points to a local upstream reference directory,
consistency cross-checks verify the embedded constants have not drifted.
"""

from __future__ import annotations

import ast
import dataclasses
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

from tls_extract.models import ExtractConfig

try:
    from packaging.requirements import InvalidRequirement, Requirement
except ImportError:  # pragma: no cover - packaging is installed with pytest
    InvalidRequirement = ValueError  # type: ignore[assignment,misc]
    Requirement = None  # type: ignore[assignment,misc]

REPO_ROOT = Path(__file__).resolve().parent.parent
_UPSTREAM_REF_ENV = "HERMES_UPSTREAM_REF_DIR"

# Mirrors hermes_cli/plugins_manifest.py::_CONFIG_SCHEMA_TYPES
CONFIG_SCHEMA_TYPES: frozenset[str] = frozenset({"str", "int", "float", "bool", "list", "secret"})

# Mirrors hermes_cli/plugin_validate.py::_UPPER_SNAKE_RE and version comparator parsing
UPPER_SNAKE_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
VERSION_COMPARATOR_RE = re.compile(r"^(>=|<=|==|!=|>|<)\s*(.+)$")
VERSION_TUPLE_RE = re.compile(r"^\d+(?:\.\d+)*$")

# Fallback PEP-508 pattern (no direct URL references allowed) used only if packaging is absent.
_PEP508_FALLBACK_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
    r"(?:\[[A-Za-z0-9,._\s-]+\])?"
    r"(?:\s*(?:===|==|~=|!=|<=|>=|<|>)\s*[A-Za-z0-9.*+!-]+"
    r"(?:\s*,\s*(?:===|==|~=|!=|<=|>=|<|>)\s*[A-Za-z0-9.*+!-]+)*)?"
    r"(?:\s*;.*)?$"
)
_FORBIDDEN_URL_TOKENS: tuple[str, ...] = ("http://", "https://", "git+", "file://")

# Mirrors hermes_cli/plugin_validate.py::_PROBE_SENTINEL / _PROBE_TIMEOUT
PROBE_SENTINEL = "HERMES_VALIDATE_JSON:"
PROBE_TIMEOUT_S = 30

# Top-level Hermes core namespaces audited against PLUGIN_API_ALLOWLIST.
HERMES_CORE_NAMESPACES: frozenset[str] = frozenset(
    {
        "agent",
        "hermes_cli",
        "tools",
        "plugins",
        "gateway",
        "utils",
        "hermes_yaml",
        "hermes_state",
        "hermes_constants",
        "hermes_platform",
        "hermes_time",
        "pm",
        "providers",
        "cron",
        "persistence",
        "cli",
        "tui_gateway",
    }
)

# Private Hermes modules that runtime code must NEVER import.
FORBIDDEN_PRIVATE_MODULES: frozenset[str] = frozenset(
    {
        "tools.context",
        "plugins.web._common",
        "tools.web_tools",
        "tools.website_policy",
        "utils.url_safety",
    }
)

# Exact entries from hermes_cli/data/plugin_api.json
PLUGIN_API_ALLOWLIST: frozenset[str] = frozenset(
    {
        # developer-guide / plugins docs
        "agent.account_usage",
        "agent.acp_client",
        "agent.browser_page_backend:BrowserPageBackend",
        "agent.browser_provider",
        "agent.context_engine",
        "agent.credential_pool",
        "agent.credential_pool_plugin:external_process_pool_key",
        "agent.delegation_backends",
        "agent.delegation_provider",
        "hermes_cli.auth_model_picker:prompt_model_selection",
        "hermes_cli.auth:resolve_external_process_provider_credentials",
        "hermes_cli.auth_zai_kimi:detect_cached_zai_base_url",
        "hermes_cli.model_setup",
        "agent.image_gen_provider",
        "agent.memory_manager",
        "agent.memory_provider",
        "agent.secret_scope",
        "agent.secret_sources.base",
        "agent.subagent_lifecycle",
        "agent.terminal_env_provider",
        "agent.transports",
        "agent.transports.chat_completions",
        "agent.vault_backends.base:LoginBackend",
        "agent.vault_store:VaultItemMeta",
        "agent.video_gen_provider",
        "agent.web_search_provider",
        "cli",
        "gateway.config",
        "gateway.platform_registry",
        "gateway.platforms._shared",
        "gateway.platforms.base",
        "gateway.platforms.event",
        "gateway.platforms.helpers",
        "gateway.status",
        "hermes_cli.auth_oauth_pkce_plugin",
        "hermes_cli.config",
        "hermes_cli.plugin_events",
        "hermes_cli.plugin_provider_requests",
        "hermes_constants",
        "hermes_platform",
        "hermes_secret_port",
        "hermes_state:AsyncSessionDB",
        "hermes_state:DEFAULT_DB_PATH",
        "hermes_state:DeletedWalGenerationError",
        "hermes_state:SessionCompressionInProgressError",
        "hermes_state:SessionDB",
        "hermes_state:SessionExportTooLargeError",
        "hermes_state:SessionResumeTooLargeError",
        "hermes_state:StateDbCorruptError",
        "hermes_state:StateDbReplacedError",
        "hermes_state:WriterMutexTimeout",
        "hermes_state:apply_database_pragmas",
        "hermes_state:apply_wal_with_fallback",
        "hermes_state:classify_persistence_error",
        "hermes_state:divert_session_transcript_jsonl",
        "hermes_state:format_session_db_unavailable",
        "hermes_state:get_hermes_home",
        "hermes_state:get_last_init_error",
        "hermes_state:holder_pid_checkable",
        "hermes_state:is_malformed_db_error",
        "hermes_state:is_sqlite_lock_error",
        "hermes_state:maintain_after_commit",
        "hermes_state:make_user_dir",
        "hermes_state:mkdir_under_hermes_home",
        "hermes_state:note_read_pool_exhausted",
        "hermes_state:preflight_db_writability",
        "hermes_state:read_only_db_uri",
        "hermes_state:resolved_max_export_messages",
        "hermes_state:resolved_max_resume_messages",
        "hermes_state:storage_corrupt_reason",
        "hermes_state:storage_state",
        "hermes_state:write_site",
        "hermes_state:writer_mutex_until",
        "hermes_state_registry:acquire",
        "hermes_state_registry:release",
        "hermes_state_registry:release_or_close",
        "hermes_time:deadline_clock",
        "plugins.plugin_storage",
        "plugins.plugin_utils",
        "pm",
        "providers",
        "providers.base",
        "tools.browser_supervisor",
        "tools.browser_supervisor_capture",
        "tools.computer_use.backend",
        "tools.registry",
        # developer-guide/plugins/index.md § hermes_state deprecated replacements
        "persistence",
        "persistence.conversation.messages",
        "persistence.conversation.search",
        "persistence.conversation.sessions",
        "persistence.housekeeping.maintenance",
        "persistence.housekeeping.state_meta",
        "persistence_assembly",
        "sqlite_support:apply_wal_with_fallback",
        "sqlite_support:apply_database_pragmas",
        "sqlite_support:preflight_db_writability",
        "sqlite_support:read_only_db_uri",
        "storage_errors:classify_persistence_error",
        "storage_errors:is_sqlite_lock_error",
        "storage_errors:is_malformed_db_error",
        "session_rescue:divert_session_transcript_jsonl",
        "storage_user_copy:format_session_db_unavailable",
        "storage_user_copy:get_last_init_error",
        "storage_limits:resolved_max_export_messages",
        "storage_limits:resolved_max_resume_messages",
        "process_identity:holder_pid_checkable",
        "hermes_dir_acl:make_user_dir",
        # PluginContext (hermes_cli/plugins_context.py)
        "agent.context_references",
        "agent.plugin_llm",
        "agent.transcription_provider",
        "agent.tts_provider",
        "cron.execution_identity",
        "hermes_cli.dashboard_auth",
        "hermes_cli.platform_actions",
        "hermes_cli.plugins:PluginContext",
        "hermes_cli.plugins_ledger:PluginRegistration",
        "hermes_cli.plugins_state:PluginState",
        # prose in memory-provider / model-provider / terminal-environment plugin pages
        "agent.runtime_cwd:resolve_agent_cwd",
        "agent.usage_pricing:CostResult",
        "hermes_cli.auth_constants:AuthError",
        "plugins.memory.config_schema",
        "tools.environments.base:BaseEnvironment",
        "tools.environments:BaseEnvironment",
        "utils:atomic_json_write",
        "utils:read_json_or_empty",
        # adding-platform-adapters.md § Public helpers for platform plugins
        "gateway.platforms.access_policy_mixin:OwnAccessPolicyMixin",
        "tools.approval:resolve_gateway_approval",
        "tools.approval:resolve_gateway_approval_card",
        "gateway.approval_actor:approval_refusal",
        "gateway.approval_actor:approval_is_list_only",
        "gateway.approval_actor:refusal_text",
        "gateway.approval_actor:slash_confirm_refusal",
        "approval.slash_confirm:resolve",
        "gateway.approval_actor:clarify_refusal",
        "gateway.approval_actor:picker_refusal",
        "gateway.approval_actor:update_prompt_refusal",
        "tools.clarify_gateway:get_pending",
        "tools.clarify_gateway:resolve_gateway_clarify",
        "tools.clarify_gateway:mark_awaiting_text",
        "tools.clarify_gateway:SKIPPED",
        "tools.url_safety:is_safe_url",
        "tools.url_safety:create_ssrf_safe_async_client",
        "tools.url_safety:create_ssrf_safe_client",
        "gateway.platforms._http_client_limits:platform_httpx_limits",
        "hermes_cli.gateway_setup_wizard:print_setup_header",
        "hermes_cli.gateway_setup_wizard:confirm_reconfigure",
        "hermes_cli.gateway_setup_wizard:offer_home_channel",
        "hermes_cli.gateway_setup_wizard:save_env_values",
        "hermes_cli.gateway_setup_wizard:prompt_csv",
        "hermes_cli.setup:prompt",
        "hermes_cli.setup:prompt_choice",
        "hermes_cli.setup:prompt_yes_no",
        "hermes_cli.cli_output",
        "gateway.response_filters:is_autonomous_silence_response",
        "gateway.response_filters:is_intentional_silence_response",
        "gateway.response_filters:strip_trailing_silence_marker",
        # adding-platform-adapters.md § Conversation model settings and picker providers
        "gateway.platforms.session_model:SessionModelPickerProvider",
        "gateway.platforms.session_model:SessionModelSettings",
        # plugins/index.md § Read the skill catalog
        "tools.skills_tool:find_all_skills",
        "tools.skills_tool:sort_skills",
        "tools.skills_tool:skill_search_dirs",
        "tools.skills_tool:locate_skill",
        "tools.skills_tool:skill_lookup_path_error",
        "tools.skills_sync:dir_hash",
        "tools.skill_usage:read_skill_name",
        # plugins/index.md § platform plugins: read session identity
        "gateway.session_context:get_session_env",
        # plugin-llm-access.md § From the plugin's frontend
        "agent.redact:redact_sensitive_text",
        # developer-guide/plugins/index.md § Asking your desktop half
        "hermes_cli.plugin_rpc:PluginClientRequestError",
        # user-guide/features/plugins.md § Plugin code inside the gateway
        "hermes_cli.plugin_session:session_client",
        "hermes_cli.plugin_session:turn_client",
        "hermes_cli.plugin_session:turn_origin",
        "hermes_cli.plugin_session:session_viewers",
        "hermes_cli.plugin_session:active_clients",
        "hermes_cli.plugin_session:webhook_delivery_platforms",
        "hermes_cli.plugin_session:session_source",
        "hermes_cli.plugin_session:in_delegated_child",
        "hermes_cli.plugin_session:fork_origin",
        # plugins/index.md § Check file paths and read YAML with Hermes's own helpers
        "agent.file_safety:get_read_block_error",
        "agent.file_safety:raise_if_read_blocked",
        "agent.file_safety:is_write_denied",
        "agent.file_safety:get_write_denied_error",
        "hermes_yaml:safe_load",
        "hermes_yaml:safe_dump",
        # plugins/index.md § Send a credentialed HTTP request without leaking it on redirect
        "hermes_cli.urllib_security:open_credentialed_url",
        # plugins/index.md § Read a Retry-After header the way Hermes does
        "agent.retry_utils:parse_retry_after_seconds",
        # plugins/index.md § Price a main-endpoint call with the key Hermes uses
        "agent.aux_accounting:main_endpoint_pricing_key",
        # plugins/index.md § Send the Hermes User-Agent header
        "hermes_cli.version_info:hermes_user_agent",
        # plugins/index.md § Call xAI with the credentials Hermes resolves
        "hermes_cli.auth_xai:resolve_xai_http_credentials",
        "hermes_cli.auth_xai:has_xai_credentials",
        # user-guide/features/plugins.md § A plugin with its own chat client
        "hermes_cli.chat_launch:hermes_command",
        "hermes_cli.chat_launch:print_exit_summary",
        "hermes_cli.gateway_chat:shell_client_env",
        "hermes_cli.session_worktree:create",
        "hermes_cli.session_worktree:restore",
        "hermes_cli.session_worktree:finish",
        # user-guide/multi-profile-gateways.md § Profiles a plugin runs elsewhere
        "hermes_cli.profiles_run_elsewhere:mark_profile_run_elsewhere",
        "hermes_cli.profiles_run_elsewhere:clear_profile_run_elsewhere",
        "hermes_cli.profiles_run_elsewhere:run_elsewhere",
        # plugins/index.md § Schedule a job once and read where cron delivers it
        "cron.plugin_api",
        # plugins/index.md § Reconcile a profile's platforms in a running gateway
        "hermes_cli.gateway_platform_live:reconcile_running_gateway_platforms",
        # model-provider-plugin.md § Public helpers for native Gemini reasoning
        "agent.bounded_response:read_streaming_error_body",
        "agent.gemini_model_family",
        "agent.gemini_urls",
        "agent.output_budget_timeout",
        "agent.process_bootstrap:build_keepalive_http_client",
        "agent.reasoning_effort:bare_gemini_model_id",
        "agent.reasoning_effort:clamp_effort",
        "agent.reasoning_effort:gemini_thinking_config",
        "agent.reasoning_effort:gemini_top_thinking_level",
        "agent.ssl_verify:resolve_httpx_verify",
        "hermes_cli.auth:default_httpx_verify",
        "hermes_cli.auth:get_provider_auth_state",
        "hermes_cli.auth:nous_portal_base_url",
        "hermes_cli.auth:resolve_nous_access_token",
        "hermes_cli.config_providers:get_custom_provider_tls_settings",
        "tools.schema_sanitizer:normalize_type_array",
        # plugins/index.md § Read the root Hermes home's config
        "hermes_cli.config_effective:load_root_config",
        "hermes_cli.config_effective:RootConfigUnavailable",
        # plugins/index.md § Hold new work while Hermes is paused
        "agent.estop:check_paused",
    }
)

# Exact tables from hermes_cli/plugin_isolation.py
HOST_UNSUPPORTED_CTX_METHODS: frozenset[str] = frozenset(
    {
        "register_login_backend",
        "register_browser_page_backend",
        "register_platform",
        "register_platform_handler",
        "register_telegram_handler",
        "register_slack_action_handler",
        "register_dashboard_auth_provider",
        "register_approval_transport",
        "post_message",
        "apost_message",
        "fork_session",
        "post_card",
        "apost_card",
    }
)
HOST_DEGRADED_HOOKS: frozenset[str] = frozenset({"pre_gateway_dispatch"})

# Exact structural limits & exclusions from hermes_cli/plugins_install_scan.py
SCANNER_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "__pycache__",
        "node_modules",
        ".venv",
        "venv",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
    }
)
MAX_PLUGIN_FILE_COUNT = 400
MAX_PLUGIN_TOTAL_SIZE_KB = 10 * 1024
MAX_PLUGIN_SINGLE_FILE_KB = 1024
BYTECODE_SUFFIXES: tuple[str, ...] = (".pyc", ".pyo")
SUSPICIOUS_BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".bin",
        ".whl",
        ".zip",
        ".tar",
        ".gz",
        ".jar",
        ".class",
        ".wasm",
    }
)

# Representative built-in Hermes tool names for collision verification.
KNOWN_BUILTIN_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "web_extract",
        "web_search",
        "terminal",
        "read_file",
        "write_file",
        "patch",
        "search_files",
        "browser_navigate",
    }
)

_PROBE_SCRIPT = r"""
import importlib.util
import json
import socket
import sys

plugin_dir = sys.argv[1]
sentinel = sys.argv[2]
cli_mode = sys.argv[3]  # "normal" | "no_cli_method" | "cli_returns_none"


def _blocked_network(*args, **kwargs):
    raise RuntimeError("network call blocked during capability probe")


socket.create_connection = _blocked_network
socket.socket.connect = _blocked_network
socket.socket.connect_ex = _blocked_network


class _ProbeRegistration:
    def __init__(self, kind, key):
        self.kind = kind
        self.key = key
        self.plugin_key = "hermes_validate_probe_plugin"

    def unregister(self):
        return None


recorded = {
    "tools": [],
    "hooks": [],
    "middleware": [],
    "commands": [],
    "web_providers": [],
    "provider_details": [],
    "eager_imports": [],
}


class _BaseRecordingContext:
    plugin_config = {}
    profile_name = "default"
    plugin_id = "hermes_validate_probe_plugin"

    def register_tool(self, name, *args, **kwargs):
        recorded["tools"].append(str(name))
        return _ProbeRegistration("tool", str(name))

    def register_hook(self, hook_name, callback, *, hold_stream=False):
        recorded["hooks"].append(str(hook_name))
        return _ProbeRegistration("hook", str(hook_name))

    def register_middleware(self, kind, callback):
        recorded["middleware"].append(str(kind))
        return _ProbeRegistration("middleware", str(kind))

    def register_command(self, name, *args, **kwargs):
        recorded["commands"].append(str(name))
        return _ProbeRegistration("command", str(name))

    def register_web_search_provider(self, provider):
        name = getattr(provider, "name", None)
        recorded["web_providers"].append(str(name))
        detail = {
            "name": name,
            "display_name": getattr(provider, "display_name", None),
            "supports_search": provider.supports_search(),
            "supports_extract": provider.supports_extract(),
            "is_keyless_available": provider.is_keyless_available(),
            "is_available": provider.is_available(),
            "setup_schema": provider.get_setup_schema(),
        }
        recorded["provider_details"].append(detail)
        return _ProbeRegistration("web_search_provider", str(name))

    def get_config(self, key, default=None):
        return default


class _NormalContext(_BaseRecordingContext):
    def register_cli_command(self, name, *args, **kwargs):
        recorded["commands"].append(str(name))
        return _ProbeRegistration("cli_command", str(name))


class _CliReturnsNoneContext(_BaseRecordingContext):
    def register_cli_command(self, name, *args, **kwargs):
        recorded["commands"].append(str(name))
        return None


ctx_classes = {
    "normal": _NormalContext,
    "no_cli_method": _BaseRecordingContext,
    "cli_returns_none": _CliReturnsNoneContext,
}


def emit(payload):
    print(sentinel + json.dumps(payload))


try:
    spec = importlib.util.spec_from_file_location(
        "hermes_validate_probe_plugin",
        plugin_dir + "/__init__.py",
        submodule_search_locations=[plugin_dir],
    )
    module = importlib.util.module_from_spec(spec)
    module.__path__ = [plugin_dir]
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
except Exception as exc:
    emit({"error": f"import failed: {type(exc).__name__}: {exc}"})
    sys.exit(0)

register = getattr(module, "register", None)
if register is None:
    emit({"error": "no register() function"})
    sys.exit(0)

try:
    register(ctx_classes[cli_mode]())
except Exception as exc:
    emit({"error": f"register() raised: {type(exc).__name__}: {exc}"})
    sys.exit(0)

for mod_name in sorted(sys.modules):
    if mod_name in ("curl_cffi", "trafilatura") or mod_name.startswith(("curl_cffi.", "trafilatura.")):
        recorded["eager_imports"].append(mod_name)

emit(recorded)
"""


def _load_manifest() -> dict[str, Any]:
    manifest_path = REPO_ROOT / "plugin.yaml"
    assert manifest_path.is_file(), f"missing {manifest_path}"
    data = yaml.safe_load(manifest_path.read_text(encoding="utf-8-sig"))
    assert isinstance(data, dict), "plugin.yaml root must be a mapping"
    return data


def _load_pyproject() -> dict[str, Any]:
    pyproject_path = REPO_ROOT / "pyproject.toml"
    assert pyproject_path.is_file(), f"missing {pyproject_path}"
    return tomllib.loads(pyproject_path.read_text(encoding="utf-8"))


def _runtime_python_files() -> list[Path]:
    files: list[Path] = []
    root_init = REPO_ROOT / "__init__.py"
    assert root_init.is_file(), f"missing root plugin entry point {root_init}"
    files.append(root_init)
    pkg_dir = REPO_ROOT / "tls_extract"
    assert pkg_dir.is_dir(), f"missing package directory {pkg_dir}"
    files.extend(sorted(pkg_dir.rglob("*.py")))
    return files


def _build_api_allowlist() -> tuple[frozenset[str], dict[str, frozenset[str]]]:
    modules: set[str] = set()
    symbols: dict[str, set[str]] = {}
    for entry in PLUGIN_API_ALLOWLIST:
        if ":" in entry:
            mod, sym = entry.split(":", 1)
            symbols.setdefault(mod, set()).add(sym)
        else:
            modules.add(entry)
    return frozenset(modules), {mod: frozenset(syms) for mod, syms in symbols.items()}


def _requires_hermes_spec_valid(spec: str) -> bool:
    clauses = [clause.strip() for clause in spec.split(",")]
    if not clauses or any(not clause for clause in clauses):
        return False
    for clause in clauses:
        match = VERSION_COMPARATOR_RE.match(clause)
        target = (match.group(2) if match else clause).strip()
        if not VERSION_TUPLE_RE.fullmatch(target):
            return False
    return True


def _assert_valid_pep508_no_url(spec: str) -> None:
    assert isinstance(spec, str) and spec.strip(), f"empty dependency specifier: {spec!r}"
    lowered = spec.lower()
    for token in _FORBIDDEN_URL_TOKENS:
        assert token not in lowered, f"direct URL requirement forbidden: {spec!r}"
    if Requirement is not None:
        try:
            req = Requirement(spec)
        except InvalidRequirement as exc:
            pytest.fail(f"invalid PEP-508 requirement {spec!r}: {exc}")
        assert req.url is None, f"direct URL requirement forbidden: {spec!r}"
    else:  # pragma: no cover
        assert " @ " not in spec, f"direct URL requirement forbidden: {spec!r}"
        assert _PEP508_FALLBACK_RE.fullmatch(spec.strip()), f"invalid PEP-508 requirement: {spec!r}"


def _run_probe(cli_mode: str = "normal") -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="hermes-validate-") as scratch:
        scratch_path = Path(scratch)
        env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("HERMES_TLS_EXTRACT_") and key != "AGENT_HTTP_IMPERSONATE_BIN"
        }
        env.pop("PYTHONPATH", None)
        env["HERMES_HOME"] = scratch
        env["HOME"] = scratch
        env["USERPROFILE"] = scratch
        env["XDG_CONFIG_HOME"] = str(scratch_path / "xdg-config")
        env["HERMES_TLS_EXTRACT_CONFIG"] = str(scratch_path / "no-user-config.yaml")
        result = subprocess.run(
            [sys.executable, "-P", "-c", _PROBE_SCRIPT, str(REPO_ROOT), PROBE_SENTINEL, cli_mode],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=PROBE_TIMEOUT_S,
            env=env,
            cwd=scratch,
            check=False,
        )
    payload: dict[str, Any] | None = None
    for line in (result.stdout or "").splitlines():
        if line.startswith(PROBE_SENTINEL):
            payload = json.loads(line[len(PROBE_SENTINEL) :])
    assert payload is not None, (
        f"capability probe ({cli_mode}) produced no JSON result "
        f"(exit {result.returncode}): {result.stderr.strip()}"
    )
    assert "error" not in payload, f"capability probe ({cli_mode}) failed: {payload['error']}"
    return payload


def _is_forbidden_private_module(module_name: str) -> bool:
    return any(
        module_name == forbidden or module_name.startswith(f"{forbidden}.")
        for forbidden in FORBIDDEN_PRIVATE_MODULES
    )


def _walk_scannable(root: Path) -> list[tuple[Path, str]]:
    entries: list[tuple[Path, str]] = []
    for path in sorted(root.rglob("*")):
        try:
            rel_parts = path.relative_to(root).parts
        except ValueError:
            continue
        if any(part in SCANNER_EXCLUDED_DIRS for part in rel_parts):
            continue
        entries.append((path, "/".join(rel_parts)))
    return entries


# ─── 1. Manifest v2 & config_schema sync ─────────────────────────────────────


def test_manifest_v2_metadata_and_capabilities() -> None:
    manifest = _load_manifest()

    assert manifest.get("manifest_version") == 2
    assert manifest.get("name") == "hermes-tls-extract"
    assert isinstance(manifest.get("version"), str) and manifest["version"].strip()
    assert isinstance(manifest.get("description"), str) and manifest["description"].strip()
    assert manifest.get("kind") == "backend"
    assert manifest.get("license") == "MIT"

    requires_hermes = manifest.get("requires_hermes")
    assert isinstance(requires_hermes, str) and requires_hermes.strip()
    assert _requires_hermes_spec_valid(requires_hermes), (
        f"requires_hermes {requires_hermes!r} failed comparator syntax validation"
    )
    assert requires_hermes.strip() == ">=0.20"

    assert manifest.get("provides_web_providers") == ["tls-extract"]
    assert manifest.get("provides_tools") == []
    assert manifest.get("provides_hooks") == []

    optional_env = manifest.get("optional_env")
    assert isinstance(optional_env, list) and optional_env
    for idx, entry in enumerate(optional_env):
        assert isinstance(entry, str), f"optional_env[{idx}] must be a string"
        assert UPPER_SNAKE_RE.match(entry), f"optional_env[{idx}]={entry!r} is not UPPER_SNAKE_CASE"

    requires_env = manifest.get("requires_env") or []
    assert isinstance(requires_env, list)
    for idx, entry in enumerate(requires_env):
        env_name = entry if isinstance(entry, str) else str(entry.get("name") or "")
        assert UPPER_SNAKE_RE.match(env_name), f"requires_env[{idx}]={env_name!r} is not UPPER_SNAKE_CASE"


def test_manifest_config_schema_synced_with_extract_config() -> None:
    manifest = _load_manifest()
    schema = manifest.get("config_schema")
    assert isinstance(schema, dict) and schema, "config_schema must be a non-empty mapping"

    defaults = ExtractConfig()
    config_fields = {f.name for f in dataclasses.fields(ExtractConfig)}
    optional_env = set(manifest.get("optional_env") or [])

    for key, spec in schema.items():
        assert isinstance(spec, dict), f"config_schema.{key} must be a mapping"
        typ = spec.get("type")
        assert isinstance(typ, str) and typ.lower() in CONFIG_SCHEMA_TYPES, (
            f"config_schema.{key}.type={typ!r} not in {sorted(CONFIG_SCHEMA_TYPES)}"
        )
        if "required" in spec and spec["required"] is not None:
            assert isinstance(spec["required"], bool), f"config_schema.{key}.required must be a bool"
        assert key in config_fields, f"config_schema.{key} is not a field on ExtractConfig"
        assert "default" in spec, f"config_schema.{key} is missing 'default'"

        schema_default = spec["default"]
        config_default = getattr(defaults, key)
        norm_type = typ.lower()

        if norm_type == "secret":
            assert schema_default == "", f"secret config_schema.{key} default must be empty string"
            assert config_default is None, f"secret ExtractConfig.{key} default expected None"
            env_name = spec.get("env")
            assert isinstance(env_name, str) and UPPER_SNAKE_RE.match(env_name), (
                f"secret config_schema.{key}.env={env_name!r} must be UPPER_SNAKE_CASE"
            )
            assert env_name in optional_env, (
                f"secret config_schema.{key}.env={env_name!r} must be listed in optional_env"
            )
        elif norm_type == "list":
            assert isinstance(schema_default, list), f"config_schema.{key}.default must be a list"
            expected = list(config_default) if isinstance(config_default, tuple) else config_default
            assert schema_default == expected, (
                f"config_schema.{key}.default={schema_default!r} != ExtractConfig.{key}={config_default!r}"
            )
        elif norm_type == "bool":
            assert type(schema_default) is bool, f"config_schema.{key}.default must be bool"
            assert schema_default is config_default
        elif norm_type == "int":
            assert type(schema_default) is int, f"config_schema.{key}.default must be int"
            assert schema_default == config_default
        elif norm_type == "float":
            assert isinstance(schema_default, (int, float)) and not isinstance(schema_default, bool)
            assert float(schema_default) == float(config_default)
        elif norm_type == "str":
            assert isinstance(schema_default, str), f"config_schema.{key}.default must be str"
            expected_str = "" if config_default is None else config_default
            assert schema_default == expected_str, (
                f"config_schema.{key}.default={schema_default!r} != ExtractConfig.{key}={config_default!r}"
            )


# ─── 2. pyproject.toml PEP-508 & Script Entrypoint ───────────────────────────


def test_pyproject_pep508_and_script_entrypoint() -> None:
    pyproject = _load_pyproject()
    project = pyproject.get("project")
    assert isinstance(project, dict), "pyproject.toml missing [project] table"

    manifest = _load_manifest()
    assert project.get("name") == manifest["name"]
    assert project.get("version") == manifest["version"]

    dependencies = project.get("dependencies")
    assert isinstance(dependencies, list) and dependencies, "[project].dependencies must be non-empty"
    for dep in dependencies:
        _assert_valid_pep508_no_url(dep)

    optional_deps = project.get("optional-dependencies") or {}
    assert isinstance(optional_deps, dict)
    for group_name, group_deps in optional_deps.items():
        assert isinstance(group_deps, list), f"optional-dependencies.{group_name} must be a list"
        for dep in group_deps:
            _assert_valid_pep508_no_url(dep)

    scripts = project.get("scripts")
    assert isinstance(scripts, dict), "pyproject.toml missing [project.scripts] table"
    assert scripts.get("hermes-tls-extract") == "tls_extract.cli:main"


# ─── 3. Subprocess-Isolated Capability Probe ─────────────────────────────────


def test_subprocess_capability_probe_isolated_offline_and_lazy() -> None:
    manifest = _load_manifest()
    recorded = _run_probe(cli_mode="normal")

    assert recorded["web_providers"] == ["tls-extract"]
    assert len(recorded["provider_details"]) == 1
    provider = recorded["provider_details"][0]
    assert provider["name"] == "tls-extract"
    assert provider["display_name"] == "TLS Extract"
    assert provider["supports_search"] is False
    assert provider["supports_extract"] is True
    assert provider["is_keyless_available"] is False
    assert provider["is_available"] is True

    setup_schema = provider["setup_schema"]
    assert isinstance(setup_schema, dict)
    for required_key in ("name", "badge", "tag", "env_vars"):
        assert required_key in setup_schema, f"get_setup_schema() missing {required_key!r}"
    assert isinstance(setup_schema["env_vars"], list)

    assert recorded["commands"] == ["tls-extract"]
    assert recorded["tools"] == manifest["provides_tools"] == []
    assert recorded["hooks"] == manifest["provides_hooks"] == []
    assert recorded["middleware"] == []
    assert not (set(recorded["tools"]) & KNOWN_BUILTIN_TOOL_NAMES)
    assert recorded["eager_imports"] == [], (
        f"heavy dependencies eagerly imported during register()/is_available(): {recorded['eager_imports']}"
    )


def test_subprocess_capability_probe_ignores_ambient_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HERMES_TLS_EXTRACT_TRANSPORT", "curl_impersonate")
    monkeypatch.setenv("HERMES_TLS_EXTRACT_CURL_BIN", "/nonexistent/binary")
    recorded = _run_probe(cli_mode="normal")
    assert recorded["web_providers"] == ["tls-extract"]
    assert recorded["provider_details"][0]["is_available"] is True
    assert recorded["eager_imports"] == []


# ─── 4. AST Public-API Import Audit ──────────────────────────────────────────


def test_ast_public_api_import_allowlist() -> None:
    allowed_modules, allowed_symbols = _build_api_allowlist()
    violations: list[str] = []

    for py_file in _runtime_python_files():
        rel = py_file.relative_to(REPO_ROOT).as_posix()
        tree = ast.parse(py_file.read_text(encoding="utf-8-sig"), filename=rel)

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    mod = alias.name
                    if _is_forbidden_private_module(mod):
                        violations.append(f"{rel}:{node.lineno}: forbidden private import {mod!r}")
                        continue
                    top = mod.split(".", 1)[0]
                    if top in HERMES_CORE_NAMESPACES and mod not in allowed_modules:
                        violations.append(f"{rel}:{node.lineno}: non-allowlisted Hermes import {mod!r}")

            elif isinstance(node, ast.ImportFrom):
                if node.level > 0 or not node.module:
                    continue
                mod = node.module
                if _is_forbidden_private_module(mod):
                    violations.append(f"{rel}:{node.lineno}: forbidden private import from {mod!r}")
                    continue
                top = mod.split(".", 1)[0]
                for alias in node.names:
                    full_name = f"{mod}.{alias.name}"
                    if _is_forbidden_private_module(full_name):
                        violations.append(f"{rel}:{node.lineno}: forbidden private import {full_name!r}")
                        continue
                    if top not in HERMES_CORE_NAMESPACES:
                        continue
                    if alias.name == "*":
                        violations.append(f"{rel}:{node.lineno}: wildcard import from Hermes core {mod!r}")
                        continue
                    mod_ok = mod in allowed_modules and not alias.name.startswith("_")
                    sym_ok = alias.name in allowed_symbols.get(mod, frozenset())
                    submod_ok = full_name in allowed_modules
                    if not (mod_ok or sym_ok or submod_ok):
                        violations.append(
                            f"{rel}:{node.lineno}: non-allowlisted Hermes import {mod}:{alias.name}"
                        )

            elif isinstance(node, ast.Call):
                # Catch dynamic imports of forbidden private modules via literal strings.
                func = node.func
                is_dynamic_import = (
                    (isinstance(func, ast.Name) and func.id == "__import__")
                    or (isinstance(func, ast.Attribute) and func.attr == "import_module")
                )
                if is_dynamic_import and node.args and isinstance(node.args[0], ast.Constant):
                    arg = node.args[0].value
                    if isinstance(arg, str) and _is_forbidden_private_module(arg):
                        violations.append(f"{rel}:{node.lineno}: dynamic private import {arg!r}")

    assert not violations, "Hermes import audit violations:\n" + "\n".join(violations)


def test_embedded_upstream_reference_consistency_if_present() -> None:
    raw_dir = os.environ.get(_UPSTREAM_REF_ENV, "").strip()
    if not raw_dir:
        return
    api_json = Path(raw_dir) / "hermes_cli_data_plugin_api.json"
    assert api_json.is_file(), (
        f"{_UPSTREAM_REF_ENV} is set to {raw_dir!r}, but expected {api_json} was not found"
    )
    raw = json.loads(api_json.read_text(encoding="utf-8"))
    upstream_entries = {entry for group in raw["groups"] for entry in group["entries"]}
    assert PLUGIN_API_ALLOWLIST == upstream_entries


def test_embedded_upstream_reference_consistency_env_contract(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv(_UPSTREAM_REF_ENV, raising=False)
    test_embedded_upstream_reference_consistency_if_present()

    monkeypatch.setenv(_UPSTREAM_REF_ENV, "   \t ")
    test_embedded_upstream_reference_consistency_if_present()

    missing_dir = tmp_path / "missing-upstream"
    monkeypatch.setenv(_UPSTREAM_REF_ENV, str(missing_dir))
    with pytest.raises(
        AssertionError, match=rf"{_UPSTREAM_REF_ENV}.*hermes_cli_data_plugin_api\.json"
    ):
        test_embedded_upstream_reference_consistency_if_present()

    valid_dir = tmp_path / "valid-upstream"
    valid_dir.mkdir()
    api_json = valid_dir / "hermes_cli_data_plugin_api.json"
    api_json.write_text(
        json.dumps({"groups": [{"entries": sorted(PLUGIN_API_ALLOWLIST)}]}),
        encoding="utf-8",
    )
    monkeypatch.setenv(_UPSTREAM_REF_ENV, str(valid_dir))
    test_embedded_upstream_reference_consistency_if_present()

    api_json.write_text(
        json.dumps({"groups": [{"entries": sorted(PLUGIN_API_ALLOWLIST | {"extra.entry"})}]}),
        encoding="utf-8",
    )
    with pytest.raises(AssertionError):
        test_embedded_upstream_reference_consistency_if_present()


# ─── 5. plugins.isolation: host Compatibility Audit ──────────────────────────


def test_ast_host_isolation_compatibility() -> None:
    violations: list[str] = []

    for py_file in _runtime_python_files():
        rel = py_file.relative_to(REPO_ROOT).as_posix()
        tree = ast.parse(py_file.read_text(encoding="utf-8-sig"), filename=rel)

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr in HOST_UNSUPPORTED_CTX_METHODS:
                violations.append(
                    f"{rel}:{node.lineno}: host-unsupported ctx method call {func.attr!r}"
                )
            elif isinstance(func, ast.Name) and func.id == "getattr" and len(node.args) >= 2:
                attr_arg = node.args[1]
                if isinstance(attr_arg, ast.Constant) and attr_arg.value in HOST_UNSUPPORTED_CTX_METHODS:
                    violations.append(
                        f"{rel}:{node.lineno}: dynamic access to host-unsupported ctx method "
                        f"{attr_arg.value!r}"
                    )

            is_register_hook = (
                (isinstance(func, ast.Attribute) and func.attr == "register_hook")
                or (isinstance(func, ast.Name) and func.id == "register_hook")
            )
            if is_register_hook:
                hook_arg: ast.expr | None = node.args[0] if node.args else None
                for kw in node.keywords:
                    if kw.arg == "hook_name":
                        hook_arg = kw.value
                if isinstance(hook_arg, ast.Constant) and hook_arg.value in HOST_DEGRADED_HOOKS:
                    violations.append(
                        f"{rel}:{node.lineno}: registration of host-degraded hook {hook_arg.value!r}"
                    )

    assert not violations, "plugins.isolation: host audit violations:\n" + "\n".join(violations)


@pytest.mark.parametrize("cli_mode", ["no_cli_method", "cli_returns_none"])
def test_register_succeeds_under_host_isolation_cli_skip(cli_mode: str) -> None:
    recorded = _run_probe(cli_mode=cli_mode)
    assert recorded["web_providers"] == ["tls-extract"]
    assert recorded["provider_details"][0]["is_available"] is True
    assert recorded["tools"] == []
    assert recorded["hooks"] == []
    assert recorded["middleware"] == []
    assert recorded["eager_imports"] == []


# ─── 6. Install Scanner Structural Audit ─────────────────────────────────────


def test_install_scanner_structural_limits() -> None:
    resolved_root = REPO_ROOT.resolve()
    file_count = 0
    total_size = 0
    oversized_files: list[str] = []
    escaping_symlinks: list[str] = []
    broken_symlinks: list[str] = []
    bytecode_files: list[str] = []
    binary_files: list[str] = []

    for path, rel in _walk_scannable(REPO_ROOT):
        if path.is_symlink():
            file_count += 1
            try:
                resolved = path.resolve(strict=True)
            except (OSError, RuntimeError):
                broken_symlinks.append(rel)
                continue
            if not resolved.is_relative_to(resolved_root):
                escaping_symlinks.append(f"{rel} -> {resolved}")
            continue
        if not path.is_file():
            continue

        file_count += 1
        size = path.stat().st_size
        total_size += size
        if size > MAX_PLUGIN_SINGLE_FILE_KB * 1024:
            oversized_files.append(f"{rel} ({size // 1024}KB > {MAX_PLUGIN_SINGLE_FILE_KB}KB)")
        if rel.endswith(BYTECODE_SUFFIXES):
            bytecode_files.append(rel)
        if path.suffix.lower() in SUSPICIOUS_BINARY_EXTENSIONS:
            binary_files.append(rel)

    assert file_count <= MAX_PLUGIN_FILE_COUNT, (
        f"file count {file_count} exceeds MAX_PLUGIN_FILE_COUNT ({MAX_PLUGIN_FILE_COUNT})"
    )
    assert total_size <= MAX_PLUGIN_TOTAL_SIZE_KB * 1024, (
        f"total size {total_size} exceeds {MAX_PLUGIN_TOTAL_SIZE_KB * 1024} bytes"
    )
    assert not oversized_files, "oversized files:\n" + "\n".join(oversized_files)
    assert not escaping_symlinks, "symlinks escaping repo root:\n" + "\n".join(escaping_symlinks)
    assert not broken_symlinks, "broken symlinks:\n" + "\n".join(broken_symlinks)
    assert not bytecode_files, "loose bytecode files outside excluded dirs:\n" + "\n".join(bytecode_files)
    assert not binary_files, "suspicious binary files:\n" + "\n".join(binary_files)
