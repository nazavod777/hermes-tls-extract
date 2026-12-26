"""hermes-tls-extract: local TLS-impersonating web_extract backend for Hermes Agent."""

import importlib
from typing import Any

from tls_extract.config import (
    DEFAULT_CONFIG_PATH,
    load_config,
    match_domain_rule,
    redact_proxy_url,
    resolve_effective_proxy,
    safe_config_summary,
    validate_proxy_url,
)
from tls_extract.models import (
    ALLOWED_PROXY_SCHEMES,
    VALID_BLOCK_KINDS,
    VALID_EXTRACT_MODES,
    VALID_PROXY_MODES,
    VALID_TRANSPORTS,
    BlockKind,
    DomainRule,
    ExtractConfig,
    ExtractMetadata,
    ExtractMode,
    ExtractResult,
    FetchResponse,
    ProxyMode,
    TransportKind,
)
from tls_extract.profiles import (
    BrowserProfileSpec,
    ProfileFamily,
    ProfilePlatform,
    build_escalation_chain,
    build_navigation_headers,
    list_available_profiles,
    map_profile_to_curl_impersonate_target,
    resolve_curl_impersonate_bin,
    resolve_profile,
)
from tls_extract.scheduler import (
    CacheEntry,
    ConditionalCache,
    FetchScheduler,
    SchedulerCancelledError,
)

__version__ = "0.1.0"

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "AdaptiveTlsTransport": ("tls_extract.transport", "AdaptiveTlsTransport"),
    "BinaryContentAbortedError": ("tls_extract.transport", "BinaryContentAbortedError"),
    "CurlCffiTransport": ("tls_extract.transport", "CurlCffiTransport"),
    "CurlImpersonateTransport": ("tls_extract.transport", "CurlImpersonateTransport"),
    "ExtractedDocument": ("tls_extract.extractors", "ExtractedDocument"),
    "ExtractionCancelledError": ("tls_extract.transport", "ExtractionCancelledError"),
    "PdfExtractionError": ("tls_extract.extractors.pdf", "PdfExtractionError"),
    "ResponseTooLargeError": ("tls_extract.transport", "ResponseTooLargeError"),
    "SessionPool": ("tls_extract.transport", "SessionPool"),
    "TlsExtractProvider": ("tls_extract.hermes_provider", "TlsExtractProvider"),
    "TlsExtractor": ("tls_extract.pipeline", "TlsExtractor"),
    "TooManyRedirectsError": ("tls_extract.transport", "TooManyRedirectsError"),
    "TransportError": ("tls_extract.transport", "TransportError"),
    "TransportTimeoutError": ("tls_extract.transport", "TransportTimeoutError"),
    "clean_markdown_text": ("tls_extract.extractors", "clean_markdown_text"),
    "decode_bytes": ("tls_extract.extractors.charset", "decode_bytes"),
    "detect_structured_kind": ("tls_extract.extractors.structured", "detect_structured_kind"),
    "extract_html": ("tls_extract.extractors.html", "extract_html"),
    "extract_pdf": ("tls_extract.extractors.pdf", "extract_pdf"),
    "extract_structured": ("tls_extract.extractors.structured", "extract_structured"),
    "extract_url": ("tls_extract.pipeline", "extract_url"),
    "extract_url_async": ("tls_extract.pipeline", "extract_url_async"),
    "extract_urls": ("tls_extract.pipeline", "extract_urls"),
    "extract_urls_async": ("tls_extract.pipeline", "extract_urls_async"),
    "is_pdf_response": ("tls_extract.extractors.pdf", "is_pdf_response"),
    "is_safe_link_url": ("tls_extract.extractors", "is_safe_link_url"),
    "rewrite_fast_path_url": ("tls_extract.extractors.structured", "rewrite_fast_path_url"),
    "sniff_binary_magic": ("tls_extract.transport", "sniff_binary_magic"),
    "strip_data_uri_images": ("tls_extract.extractors", "strip_data_uri_images"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    value = getattr(importlib.import_module(module_name), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


__all__ = [
    "ALLOWED_PROXY_SCHEMES",
    "DEFAULT_CONFIG_PATH",
    "VALID_BLOCK_KINDS",
    "VALID_EXTRACT_MODES",
    "VALID_PROXY_MODES",
    "VALID_TRANSPORTS",
    "AdaptiveTlsTransport",
    "BinaryContentAbortedError",
    "BlockKind",
    "BrowserProfileSpec",
    "CacheEntry",
    "ConditionalCache",
    "CurlCffiTransport",
    "CurlImpersonateTransport",
    "DomainRule",
    "ExtractConfig",
    "ExtractMetadata",
    "ExtractMode",
    "ExtractResult",
    "ExtractedDocument",
    "ExtractionCancelledError",
    "FetchResponse",
    "FetchScheduler",
    "PdfExtractionError",
    "ProfileFamily",
    "ProfilePlatform",
    "ProxyMode",
    "ResponseTooLargeError",
    "SchedulerCancelledError",
    "SessionPool",
    "TlsExtractProvider",
    "TlsExtractor",
    "TooManyRedirectsError",
    "TransportError",
    "TransportKind",
    "TransportTimeoutError",
    "__version__",
    "build_escalation_chain",
    "build_navigation_headers",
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
    "list_available_profiles",
    "load_config",
    "map_profile_to_curl_impersonate_target",
    "match_domain_rule",
    "redact_proxy_url",
    "resolve_curl_impersonate_bin",
    "resolve_effective_proxy",
    "resolve_profile",
    "rewrite_fast_path_url",
    "safe_config_summary",
    "sniff_binary_magic",
    "strip_data_uri_images",
    "validate_proxy_url",
]
