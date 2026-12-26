"""Hermes Agent plugin entrypoint for hermes-tls-extract."""

from __future__ import annotations

import importlib
import sys
from pathlib import Path
from typing import Any

__version__ = "0.1.0"

_PLUGIN_ROOT = str(Path(__file__).resolve().parent)

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "ExtractConfig": ("tls_extract.models", "ExtractConfig"),
    "ExtractResult": ("tls_extract.models", "ExtractResult"),
    "TlsExtractProvider": ("tls_extract.hermes_provider", "TlsExtractProvider"),
    "TlsExtractor": ("tls_extract.pipeline", "TlsExtractor"),
    "extract_url": ("tls_extract.pipeline", "extract_url"),
    "extract_url_async": ("tls_extract.pipeline", "extract_url_async"),
    "extract_urls": ("tls_extract.pipeline", "extract_urls"),
    "extract_urls_async": ("tls_extract.pipeline", "extract_urls_async"),
}


def _ensure_plugin_root_on_path() -> None:
    if _PLUGIN_ROOT not in sys.path:
        sys.path.insert(0, _PLUGIN_ROOT)


def _setup_cli_subparser(subparser: Any) -> None:
    _ensure_plugin_root_on_path()
    from tls_extract.cli import setup_hermes_cli_subparser

    setup_hermes_cli_subparser(subparser)


def _handle_cli_command(args: Any) -> Any:
    _ensure_plugin_root_on_path()
    from tls_extract.cli import handle_hermes_cli_command

    return handle_hermes_cli_command(args)


def register(ctx: Any) -> None:
    """Register the tls-extract web provider, unload cleanup, and optional CLI subcommand."""
    _ensure_plugin_root_on_path()
    from tls_extract.hermes_provider import TlsExtractProvider

    provider = TlsExtractProvider(ctx)
    ctx.register_web_search_provider(provider)

    on_unload = getattr(ctx, "on_unload", None)
    if callable(on_unload):
        on_unload(provider.close)

    register_cli = getattr(ctx, "register_cli_command", None)
    if callable(register_cli):
        register_cli(
            "tls-extract",
            "Inspect and test the local TLS-impersonating web_extract backend",
            _setup_cli_subparser,
            _handle_cli_command,
        )


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    _ensure_plugin_root_on_path()
    module_name, attr_name = target
    value = getattr(importlib.import_module(module_name), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


__all__ = [
    "ExtractConfig",
    "ExtractResult",
    "TlsExtractProvider",
    "TlsExtractor",
    "__version__",
    "extract_url",
    "extract_url_async",
    "extract_urls",
    "extract_urls_async",
    "register",
]
