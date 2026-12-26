"""Security, SSRF, redirect, env sanitization, and block classification policy.

Top-level imports are stdlib-only so this module can be imported safely from any
layer of ``hermes-tls-extract``; HTTP 200 interstitial parsing and preview charset
detection lazily use ``markupever`` (``html5ever``/``xml5ever``), failing open if
``markupever`` is unavailable. Preview charset detection also lazily uses
``charset_normalizer`` with stdlib fallbacks.
"""

from __future__ import annotations

import asyncio
import codecs
import email.utils
import html
import inspect
import ipaddress
import json
import math
import os
import posixpath
import re
import socket
import unicodedata
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal, NamedTuple
from urllib.parse import parse_qs, unquote, urlsplit, urlunsplit

BlockKind = Literal[
    "none",
    "soft_block",
    "hard_challenge",
    "auth_wall",
    "rate_limit",
    "origin_error",
]


class PolicyError(ValueError):
    """Base error raised when a URL, redirect, or target violates policy."""


class SSRFBlockedError(PolicyError):
    """Raised when a URL or resolved IP is blocked by SSRF policy."""


@dataclass(frozen=True)
class URLValidationResult:
    ok: bool
    normalized_url: str
    host: str
    port: int
    scheme: str
    reason: str = ""


@dataclass(frozen=True)
class ResolvedTarget:
    host: str
    port: int
    ips: tuple[str, ...]
    pinned_ip: str
    resolve_entry: str


@dataclass(frozen=True)
class BlockClassification:
    kind: BlockKind
    vendor: str
    reason: str
    retryable: bool
    hint: str
    retry_after_s: float | None = None


AGY_PROXY_URL = "http://127.0.0.1:51688"
AGY_MITM_CA = "/opt/agy-region-fixer/ca/mitmproxy-ca-cert.pem"
AGY_CA_BUNDLE = "/opt/agy-region-fixer/ca/ca-bundle.pem"
AGY_CA_FILES = frozenset({AGY_MITM_CA, AGY_CA_BUNDLE})
_AGY_ROOT_PREFIX = "/opt/agy-region-fixer/"

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_DEFAULT_PORTS = {"http": 80, "https": 443}
_LOCAL_DOMAIN_SUFFIXES = ("local", "internal", "lan", "home.arpa", "localdomain")
_IDN_DOT_TRANSLATION = str.maketrans("\u3002\uff0e\uff61", "...")

_BLOCKED_NETWORKS: tuple[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str], ...] = tuple(
    (ipaddress.ip_network(network), reason)
    for network, reason in (
        ("127.0.0.0/8", "loopback"),
        ("::1/128", "loopback"),
        ("0.0.0.0/8", "unspecified"),
        ("::/128", "unspecified"),
        ("169.254.0.0/16", "link-local"),
        ("fe80::/10", "link-local"),
        ("10.0.0.0/8", "private-ip"),
        ("172.16.0.0/12", "private-ip"),
        ("192.168.0.0/16", "private-ip"),
        ("fc00::/7", "private-ip"),
        ("100.64.0.0/10", "cgnat"),
        ("224.0.0.0/4", "multicast"),
        ("ff00::/8", "multicast"),
        ("198.18.0.0/15", "reserved"),
        ("192.0.0.0/24", "reserved"),
        ("192.0.2.0/24", "reserved"),
        ("198.51.100.0/24", "reserved"),
        ("203.0.113.0/24", "reserved"),
        ("240.0.0.0/4", "reserved"),
        ("2001:db8::/32", "reserved"),
        ("64:ff9b:1::/48", "private-ip"),
    )
)
_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
_IPV4_COMPATIBLE = ipaddress.ip_network("::/96")

SENSITIVE_HEADER_NAMES: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
    }
)
_CROSS_ORIGIN_STRIP_HEADERS = SENSITIVE_HEADER_NAMES
_PROXY_ENV_KEYS = frozenset({"http_proxy", "https_proxy", "all_proxy"})
_CA_ENV_KEYS = frozenset({"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE"})

_URL_WITH_CREDS_RE = re.compile(
    r"(?P<prefix>[a-zA-Z][a-zA-Z0-9+.-]*://)[^\s/?#]+@(?P<host>[^\s/?#]+)"
)

_PREVIEW_LIMIT_BYTES = 32 * 1024
_CAPTCHA_MAX_BODY_BYTES = 25 * 1024
_SOFT_BLOCK_MAX_BODY_BYTES = 16 * 1024
_INTERSTITIAL_MAX_VISIBLE_CHARS = 1200
_MAX_RETRY_AFTER_S = 3600.0

PDF_MAGIC_PREFIX = b"%PDF-"
PDF_MAGIC_SCAN_LIMIT = 1024
PDF_UTF8_BOM = b"\xef\xbb\xbf"
PDF_MAGIC_WS_BYTES = b" \t\r\n"
_URL_STRIP_TAB_NL_TRANS = str.maketrans("", "", "\t\r\n")

_CLASSIC_JS_MIME_TYPES = frozenset(
    {
        "application/ecmascript",
        "application/javascript",
        "application/x-ecmascript",
        "application/x-javascript",
        "text/ecmascript",
        "text/javascript",
        "text/javascript1.0",
        "text/javascript1.1",
        "text/javascript1.2",
        "text/javascript1.3",
        "text/javascript1.4",
        "text/javascript1.5",
        "text/jscript",
        "text/livescript",
        "text/x-ecmascript",
        "text/x-javascript",
    }
)
_JS_LINE_TERMINATORS = frozenset({"\r", "\n", "\u2028", "\u2029"})
_JS_STR_LINE_BREAKS = frozenset({"\r", "\n"})
_HTTP_200_HTML_MIMES = frozenset({"text/html", "application/xhtml+xml"})
_NON_USER_FORM_INPUT_TYPES = frozenset({"hidden", "submit", "button", "reset", "image"})
_HTTP_200_CANDIDATE_TOKENS = (
    "challenge",
    "captcha",
    "_cf_chl_opt",
    "_pxappid",
    "awswaf",
    "turnstile",
)
_INTERSTITIAL_MAX_NON_FRAMING_CHARS = 250
_FALLBACK_MEDIA_TAGS = frozenset({"video", "audio", "canvas"})
_WIDGET_CONTAINER_TAGS = frozenset({"div", "span", "button", "form", "iframe"})
_NON_WIDGET_ANCESTOR_TAGS = frozenset(
    {"h1", "h2", "h3", "h4", "h5", "h6", "a", "dt", "figcaption", "legend"}
)
_HEADING_TAGS = frozenset({"h1", "h2", "h3", "h4", "h5", "h6"})
_CAPTCHA_WIDGET_IDS = frozenset(
    {"px-captcha", "aws-waf-captcha", "g-recaptcha", "h-captcha", "cf-turnstile"}
)
_INERT_ANCHOR_SCAN_TAGS = frozenset(
    {
        "svg",
        "math",
        "template",
        "noscript",
        "noembed",
        "noframes",
        "style",
        "script",
        "title",
        "iframe",
        "textarea",
    }
) | _FALLBACK_MEDIA_TAGS
_NON_RENDERED_SIBLING_TAGS = frozenset(
    {"style", "script", "title", "template", "noscript", "noembed", "noframes", "meta", "link", "base"}
)
_XHTML_NS = "http://www.w3.org/1999/xhtml"
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_CSS_WS = " \t\n\r\f"
_ASCII_LOWER_TRANS = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_CSS_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_CSS_WIDE_KEYWORDS = frozenset({"initial", "inherit", "unset", "revert", "revert-layer"})
_CSS_INHERIT_LIKE_KEYWORDS = frozenset({"inherit", "unset", "revert", "revert-layer"})
_CSS_HIDDEN_VISIBILITY_VALUES = frozenset({"hidden", "collapse"})
_CSS_VISIBLE_VISIBILITY_VALUES = frozenset({"visible", "initial"})
_CSS_INHERIT_VISIBILITY_VALUES = _CSS_INHERIT_LIKE_KEYWORDS
_CSS_Tok = tuple[str, str]
_CSS_CustomProps = Mapping[str, tuple[_CSS_Tok, ...] | None]
_EMPTY_CSS_CUSTOM_PROPS: _CSS_CustomProps = {}
_CSS_DISPLAY_OUTSIDE = frozenset({"block", "inline", "run-in"})
_CSS_DISPLAY_INSIDE = frozenset({"flow", "flow-root", "table", "flex", "grid", "ruby", "math"})
_CSS_DISPLAY_INLINE_ONLY = frozenset({"inline", "initial", "unset"})
_CSS_DISPLAY_FLEX_GRID_SINGLE = frozenset(
    {
        "flex",
        "inline-flex",
        "grid",
        "inline-grid",
        "-webkit-box",
        "-webkit-inline-box",
        "-webkit-flex",
        "-webkit-inline-flex",
        "-ms-flexbox",
        "-ms-inline-flexbox",
        "-ms-grid",
        "-ms-inline-grid",
    }
)
_CSS_DISPLAY_NO_CV_ALWAYS = frozenset(
    {
        "table-row",
        "table-row-group",
        "table-header-group",
        "table-footer-group",
        "table-column",
        "table-column-group",
        "ruby",
        "ruby-base",
        "ruby-text",
        "ruby-base-container",
        "ruby-text-container",
    }
)
_HTML_UA_BOX_DISPLAY_TAGS = frozenset(
    {
        "html",
        "body",
        "address",
        "article",
        "aside",
        "blockquote",
        "center",
        "dd",
        "details",
        "dialog",
        "dir",
        "div",
        "dl",
        "dt",
        "fieldset",
        "figcaption",
        "figure",
        "footer",
        "form",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "header",
        "hgroup",
        "hr",
        "legend",
        "li",
        "listing",
        "main",
        "marquee",
        "menu",
        "nav",
        "ol",
        "p",
        "plaintext",
        "pre",
        "search",
        "section",
        "summary",
        "ul",
        "xmp",
        "table",
        "caption",
        "td",
        "th",
        "button",
        "input",
        "textarea",
        "select",
        "iframe",
        "img",
        "video",
        "audio",
        "canvas",
        "embed",
        "object",
        "meter",
        "progress",
        "br",
        "wbr",
        "frame",
        "frameset",
    }
)
_HTML_UA_BLOCK_LEVEL_TAGS = frozenset(
    {
        "html",
        "body",
        "address",
        "article",
        "aside",
        "blockquote",
        "center",
        "dd",
        "details",
        "dialog",
        "dir",
        "div",
        "dl",
        "dt",
        "fieldset",
        "figcaption",
        "figure",
        "footer",
        "form",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "header",
        "hgroup",
        "hr",
        "legend",
        "li",
        "listing",
        "main",
        "marquee",
        "menu",
        "nav",
        "ol",
        "p",
        "plaintext",
        "pre",
        "search",
        "section",
        "summary",
        "table",
        "caption",
        "thead",
        "tbody",
        "tfoot",
        "tr",
        "td",
        "th",
        "ul",
        "xmp",
        "frame",
        "frameset",
    }
)
_RUBY_BOUNDARY_TAGS = frozenset({"rp", "rt", "rtc", "rb"})
_PHRASING_BLOCK_CONTAINERS = frozenset(
    {"h1", "h2", "h3", "h4", "h5", "h6", "p", "dt", "figcaption", "legend", "summary"}
)
_SEMANTIC_BLOCK_TAGS = _HTML_UA_BLOCK_LEVEL_TAGS - {"div"}
_CSS_DISPLAY_BLOCK_LEVEL_SINGLE = frozenset(
    {
        "block",
        "flow",
        "flow-root",
        "list-item",
        "table",
        "table-row",
        "table-row-group",
        "table-header-group",
        "table-footer-group",
        "table-column",
        "table-column-group",
        "table-cell",
        "table-caption",
        "flex",
        "grid",
        "-webkit-box",
        "-webkit-flex",
        "-ms-flexbox",
        "-ms-grid",
        "math",
        "run-in",
    }
)
_CSS_DISPLAY_INLINE_LEVEL_SINGLE = frozenset(
    {
        "inline",
        "inline-block",
        "inline-flex",
        "inline-grid",
        "inline-table",
        "-webkit-inline-box",
        "-webkit-inline-flex",
        "-ms-inline-flexbox",
        "-ms-inline-grid",
        "ruby",
        "ruby-base",
        "ruby-text",
        "ruby-base-container",
        "ruby-text-container",
        "contents",
        "none",
        "initial",
        "unset",
    }
)
_HTML_UA_NO_CV_DISPLAY_TAGS = frozenset(
    {"tr", "thead", "tbody", "tfoot", "col", "colgroup", "ruby", "rb", "rt", "rtc"}
)
_CSS_POS_ABS_VALUES = frozenset({"absolute", "fixed"})
_CSS_POS_NORM_VALUES = frozenset({"static", "relative", "sticky", "initial", "unset"})
_CSS_FLOAT_VALUES = frozenset({"left", "right", "inline-start", "inline-end"})
_CSS_FLOAT_NORM_VALUES = frozenset({"none", "initial", "unset", "revert", "revert-layer"})


class _CSS_ElemState(NamedTuple):
    vis_hidden: bool = False
    custom_props: _CSS_CustomProps = _EMPTY_CSS_CUSTOM_PROPS
    editable: bool = False
    display: str = "box"
    cv_hidden: bool = False
    box_parent_is_flex_grid: bool = False
    pos_abs: bool = False
    floated: bool = False
    effective_float: bool = False
    block_level: bool = True
    explicit_block_level: bool = True


_INITIAL_ELEM_STATE = _CSS_ElemState()
_HIDDEN_ELEM_STATE = _CSS_ElemState(vis_hidden=True, block_level=False, explicit_block_level=False)
_CSS_CONTENTS_AS_NONE_TAGS = frozenset(
    {
        "br",
        "wbr",
        "meter",
        "progress",
        "canvas",
        "embed",
        "object",
        "audio",
        "iframe",
        "img",
        "video",
        "frame",
        "frameset",
        "input",
        "textarea",
        "select",
    }
)
_CSS_DISPLAY_SINGLE_VALUES = frozenset(
    {
        "block",
        "inline",
        "inline-block",
        "flex",
        "inline-flex",
        "grid",
        "inline-grid",
        "flow-root",
        "flow",
        "table",
        "inline-table",
        "table-row",
        "table-row-group",
        "table-header-group",
        "table-footer-group",
        "table-column",
        "table-column-group",
        "table-cell",
        "table-caption",
        "list-item",
        "run-in",
        "ruby",
        "ruby-base",
        "ruby-text",
        "ruby-base-container",
        "ruby-text-container",
        "contents",
        "math",
        "initial",
        "inherit",
        "unset",
        "revert",
        "revert-layer",
        "-webkit-box",
        "-webkit-inline-box",
        "-webkit-flex",
        "-webkit-inline-flex",
        "-ms-flexbox",
        "-ms-inline-flexbox",
        "-ms-grid",
        "-ms-inline-grid",
    }
)
_CF_JSD_SCRIPT_RE = re.compile(
    r"/cdn-cgi/challenge-platform/(?:[^?#]*/)?jsd(?:/|$|\?)",
    re.IGNORECASE,
)
_CF_CHL_OPT_ASSIGN_RE = re.compile(r"(?<![\w$#])_cf_chl_opt(?![\w$])\s*=(?![=>])")
_PX_APP_ID_ASSIGN_RE = re.compile(r"(?<![\w$#])_pxappid(?![\w$])\s*=(?![=>])")
_AWS_WAF_OBJ_RE = re.compile(r"(?<![\w$#])awswafcaptcha(?![\w$])")
_AWS_WAF_METHOD_RE = re.compile(r"\s*(?:\?\.|\.)\s*rendercaptcha(?![\w$])")
_AWS_WAF_OPEN_CALL_RE = re.compile(r"\s*(?:\?\.\s*)?\(")
_URL_SCHEME_PREFIX_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
_GOKU_PROPS_ASSIGN_RE = re.compile(r"(?<![\w$#])gokuprops(?![\w$])\s*=(?![=>])")
_AWS_WAF_INTEGRATION_CALL_RE = re.compile(
    r"(?<![\w$#])awswafintegration(?![\w$])\s*(?:\?\.|\.|=(?![=>]))"
)
_JS_REGEX_PREFIX_KEYWORDS = frozenset(
    {
        "return",
        "throw",
        "case",
        "in",
        "instanceof",
        "typeof",
        "void",
        "delete",
        "new",
        "else",
        "do",
        "var",
        "const",
    }
)
_JS_STMT_PAREN_KEYWORDS = frozenset({"if", "while", "for", "with", "switch", "catch"})
_JS_BLOCK_BEFORE_KEYWORDS = frozenset({"else", "do", "try", "catch", "finally"})
_VERIFICATION_FRAMING_NO_JUST_A_MOMENT_SRC = (
    r"\b(?:verify|confirm|prove)\s+(?:that\s+)?you(?:'re|\s+are)\s+(?:a\s+)?human\b"
    r"|\bhuman\s+verification\b"
    r"|\bhuman\s+challenge\b"
    r"|\b(?:(?:verify|confirm|prove)\s+(?:that\s+)?)?(?:you(?:'re|\s+are)\s+|i(?:'m|\s+am)\s+)?not\s+a\s+robot\b"
    r"|\bare\s+you\s+a\s+robot\b"
    r"|\byou\s+are\s+a\s+robot\b"
    r"|\brobot\s+check\b"
    r"|\bchecking\s+your\s+browser\b"
    r"|\bchecking\s+if\s+the\s+site\s+connection\s+is\s+secure\b"
    r"|\bneeds\s+to\s+review\s+the\s+security\s+of\s+your\s+connection(?:\s+before\s+proceeding)?\b"
    r"|\battention\s+required\b"
    r"|\bone\s+more\s+step\b"
    r"|\bsecurity\s+check\b"
    r"|\benable\s+javascript\s+and\s+cookies\b"
    r"|\bplease\s+wait\s+while\s+we\s+(?:verify|check)"
    r"(?:\s+(?:(?:that\s+)?you(?:'re|\s+are)\s+(?:a\s+)?human"
    r"|if\s+the\s+site\s+connection\s+is\s+secure"
    r"|(?:the\s+security\s+of\s+)?your\s+(?:browser|connection|request|session|identity)))?\b"
    r"|\b(?:complete|solve|pass|finish)\s+(?:the\s+)?(?:security\s+)?(?:check|captcha|challenge|verification)\b"
    r"|\bpress\s*(?:&|and)\s*hold\b"
    r"|\bunusual\s+traffic\b"
)
_GENERIC_BLOCK_FRAMING_SRC = (
    r"\bbot\s+protection\b"
    r"|\bddos\s+protection\b"
    r"|\baccess\s+denied\b"
    r"|\baccess\s+to\s+this\s+page\s+has\s+been\s+denied\b"
    r"|\brequest\s+blocked\b"
    r"|\bsorry,\s+you\s+have\s+been\s+blocked\b"
)
_VERIFICATION_FRAMING_NO_JUST_A_MOMENT_RE = re.compile(
    rf"(?:{_VERIFICATION_FRAMING_NO_JUST_A_MOMENT_SRC})",
    re.IGNORECASE,
)
_GENERIC_BLOCK_FRAMING_RE = re.compile(rf"(?:{_GENERIC_BLOCK_FRAMING_SRC})", re.IGNORECASE)
_NON_JAM_INTERSTITIAL_FRAMING_RE = re.compile(
    rf"(?:{_VERIFICATION_FRAMING_NO_JUST_A_MOMENT_SRC}|{_GENERIC_BLOCK_FRAMING_SRC})",
    re.IGNORECASE,
)
_CLAUSE_START_SRC = r"(?:^|(?<=[\n.!?;:(\[\u2026]))[ \t]*"
_CLAUSE_END_SRC = r"(?=[ \t]*(?:$|\n|[.!?;\)\]\u2026]))"
_CLAUSE_TARGET_NOUN_SRC = (
    r"(?:the|this)\s+(?:(?:requested|protected|target)\s+)?"
    r"(?:page|site|website|content|resource|service)\b"
)
_CLAUSE_CONTINUE_TAIL_SRC = (
    rf"(?:continue|proceed)\s+(?:to|with)\s+{_CLAUSE_TARGET_NOUN_SRC}"
    rf"|(?:access|view|unlock)\s+{_CLAUSE_TARGET_NOUN_SRC}"
    rf"|(?:continue|proceed)\b"
)
_STANDALONE_CONTINUATION_SRC = (
    rf"(?:in\s+order\s+)?to\s+(?:{_CLAUSE_CONTINUE_TAIL_SRC}){_CLAUSE_END_SRC}"
    rf"|before\s+(?:accessing\s+{_CLAUSE_TARGET_NOUN_SRC}|continuing\b|proceeding\b){_CLAUSE_END_SRC}"
    rf"|(?:in\s+order\s+)?to\s+(?:verify|confirm|prove)\s+(?:that\s+)?you(?:'re|\s+are)\s+(?:(?:a\s+)?human|not\s+a\s+robot)\b"
    rf"(?:\s+(?:(?:in\s+order\s+)?to|and)\s+(?:{_CLAUSE_CONTINUE_TAIL_SRC})|\s+before\s+(?:accessing\s+{_CLAUSE_TARGET_NOUN_SRC}|continuing\b|proceeding\b))?{_CLAUSE_END_SRC}"
)
_CLAUSE_CONTINUATION_SRC = (
    rf"{_STANDALONE_CONTINUATION_SRC}"
    rf"|and\s+(?:{_CLAUSE_CONTINUE_TAIL_SRC}){_CLAUSE_END_SRC}"
)
_STANDALONE_CONTINUATION_BLOCK_RE = re.compile(
    rf"^(?:{_STANDALONE_CONTINUATION_SRC})[.!?;\)\]\u2026\s]*$",
    re.IGNORECASE,
)
_VERIFICATION_CLAUSE_CLEAN_SRC = (
    rf"(?:{_CLAUSE_START_SRC}(?:(?:to\s+(?:continue|proceed),?\s+|before\s+(?:continuing|proceeding),?\s+)(?:please\s+)?|please\s+|to\s+))?"
    rf"(?:{_VERIFICATION_FRAMING_NO_JUST_A_MOMENT_SRC})"
    rf"(?:"
    rf"(?:\s+the\s+(?:button|box|checkbox)\b)?(?:\s+(?:shown\s+)?(?:below|above)\b)?\s+(?:{_CLAUSE_CONTINUATION_SRC})"
    rf"|(?:\s+the\s+(?:button|box|checkbox)\b)?\s+(?:shown\s+)?(?:below|above)\b{_CLAUSE_END_SRC}"
    rf"|\s+the\s+(?:button|box|checkbox)\b{_CLAUSE_END_SRC}"
    rf")?"
)
_GENERIC_BLOCK_CLAUSE_CLEAN_SRC = (
    rf"(?:{_GENERIC_BLOCK_FRAMING_SRC})"
    rf"(?:\s+from\s+accessing\s+{_CLAUSE_TARGET_NOUN_SRC}{_CLAUSE_END_SRC})?"
)
_FRAMING_CLAUSE_CLEAN_RE = re.compile(
    rf"(?:{_VERIFICATION_CLAUSE_CLEAN_SRC}|{_GENERIC_BLOCK_CLAUSE_CLEAN_SRC})",
    re.IGNORECASE,
)
_CJK_SCRIPT_CHAR_RE = re.compile(
    r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af\u0e00-\u0e7f]"
)
_CONTENT_TOKEN_RE = re.compile(
    r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af\u0e00-\u0e7f]"
    r"|[^\W_\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af\u0e00-\u0e7f]+"
)
_ASCII_WS = " \t\r\n\f"
_HTML_ASCII_WS_RE = re.compile(r"[ \t\n\f\r]+")
_JSON_WS = " \t\r\n"
_VALID_CHARSET_LABEL_RE = re.compile(r"^[a-z0-9]+(?:[-_][a-z0-9]+)*(?::[0-9]{4})?$")
_EXTRA_VALID_CHARSET_LABELS: frozenset[str] = frozenset(
    {"ansi_x3.4-1968", "ansi_x3.4-1986", "iso_646.irv:1991", "iso_646.irv-1991"}
)
_HTML_LATIN1_ALIASES: frozenset[str] = frozenset(
    {
        "iso-8859-1",
        "iso8859-1",
        "iso88591",
        "latin1",
        "latin-1",
        "l1",
        "csisolatin1",
        "cp819",
        "ibm819",
    }
)
_NON_ASCII_COMPATIBLE_META_CODECS: frozenset[str] = frozenset(
    {"utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-le", "utf-32-be"}
)
_NON_WEB_CODECS: frozenset[str] = frozenset(
    {"idna", "punycode", "unicode_escape", "raw_unicode_escape", "rot_13", "undefined"}
)
_PREVIEW_BOMS: tuple[tuple[bytes, str], ...] = (
    (codecs.BOM_UTF8, "utf-8"),
    (codecs.BOM_UTF32_LE, "utf-32-le"),
    (codecs.BOM_UTF32_BE, "utf-32-be"),
    (codecs.BOM_UTF16_LE, "utf-16-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
)
_META_SNIFF_BYTES = 4096
_XML_MIME_TYPES: frozenset[str] = frozenset(
    {"application/xml", "text/xml", "application/rss+xml", "application/atom+xml"}
)
_XML_WIDE_PREFIXES: tuple[tuple[bytes, str, int], ...] = (
    (b"\x00\x00\x00<\x00\x00\x00?\x00\x00\x00x\x00\x00\x00m\x00\x00\x00l", "utf-32-be", 4),
    (b"<\x00\x00\x00?\x00\x00\x00x\x00\x00\x00m\x00\x00\x00l\x00\x00\x00", "utf-32-le", 4),
    (b"\x00<\x00?\x00x\x00m\x00l", "utf-16-be", 2),
    (b"<\x00?\x00x\x00m\x00l\x00", "utf-16-le", 2),
)
_XML_DECL_STRICT_RE = re.compile(
    rb"""^<\?xml"""
    rb"""[ \t\r\n]+version[ \t\r\n]*=[ \t\r\n]*(?:"1\.[0-9]+"|'1\.[0-9]+')"""
    rb"""(?:[ \t\r\n]+encoding[ \t\r\n]*=[ \t\r\n]*(?:"([A-Za-z][A-Za-z0-9._-]*)"|'([A-Za-z][A-Za-z0-9._-]*)'))?"""
    rb"""(?:[ \t\r\n]+standalone[ \t\r\n]*=[ \t\r\n]*(?:"(?:yes|no)"|'(?:yes|no)'))?"""
    rb"""[ \t\r\n]*\?>$"""
)
_WIDE_MARKUP_WS = frozenset((0x09, 0x0A, 0x0D, 0x20))
_WIDE_MARKUP_FORMATS: tuple[tuple[str, int, bool, re.Pattern[bytes]], ...] = (
    ("utf-32-be", 4, True, re.compile(rb"(?:\x00\x00\x00[\x09\x0a\x0d\x20])*")),
    ("utf-32-le", 4, False, re.compile(rb"(?:[\x09\x0a\x0d\x20]\x00\x00\x00)*")),
    ("utf-16-be", 2, True, re.compile(rb"(?:\x00[\x09\x0a\x0d\x20])*")),
    ("utf-16-le", 2, False, re.compile(rb"(?:[\x09\x0a\x0d\x20]\x00)*")),
)

_ACCESS_DENIED_MARKERS = (
    "access denied",
    "attention required",
    "request blocked",
    "sorry, you have been blocked",
    "you don't have permission to access",
)

_ABORTABLE_IMAGE_TYPES = frozenset(
    {
        "image/png",
        "image/jpeg",
        "image/jpg",
        "image/gif",
        "image/webp",
        "image/bmp",
        "image/tiff",
        "image/avif",
        "image/ico",
        "image/x-icon",
    }
)
_ABORTABLE_APP_TYPES = frozenset(
    {
        "application/octet-stream",
        "application/zip",
        "application/gzip",
        "application/x-gzip",
        "application/x-tar",
        "application/x-7z-compressed",
        "application/x-rar-compressed",
        "application/vnd.rar",
        "application/x-bzip2",
        "application/x-xz",
        "application/wasm",
        "application/x-executable",
        "application/x-mach-binary",
        "application/x-msdownload",
        "application/vnd.sqlite3",
    }
)
_TEXT_APP_TYPES = frozenset(
    {
        "application/xhtml+xml",
        "application/xml",
        "application/json",
        "application/ld+json",
        "application/pdf",
        "application/yaml",
        "application/x-yaml",
    }
)

ResolverFn = Callable[[str, int], Awaitable[Sequence[Any]] | Sequence[Any]]


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _domain_matches(host: str, suffix: str) -> bool:
    return host == suffix or host.endswith("." + suffix)


def normalize_host(host: str) -> str:
    """Normalize a hostname or IP literal for policy comparison and IDNA safety."""
    if not isinstance(host, str):
        return ""
    cleaned = host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    cleaned = cleaned.translate(_IDN_DOT_TRANSLATION).rstrip(".").lower()
    if not cleaned:
        return ""
    if not cleaned.isascii():
        try:
            cleaned = cleaned.encode("idna").decode("ascii").rstrip(".").lower()
        except (UnicodeError, ValueError):
            return cleaned
    return cleaned


def _parse_ip_literal(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = value.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    cleaned = cleaned.rstrip(".")
    if not cleaned or _has_control_chars(cleaned) or any(ch.isspace() for ch in cleaned):
        return None
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        pass
    # POSIX inet_aton accepts legacy octal, hexadecimal, decimal, and abbreviated IPv4.
    try:
        packed = socket.inet_aton(cleaned)
    except OSError:
        return None
    return ipaddress.IPv4Address(packed)


def _check_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[bool, str]:
    if isinstance(address, ipaddress.IPv6Address):
        if address.scope_id:
            for network, reason in _BLOCKED_NETWORKS:
                if isinstance(network, ipaddress.IPv6Network) and address in network:
                    return True, reason
            return True, "scoped-ipv6"
        if address.ipv4_mapped is not None:
            return _check_address(address.ipv4_mapped)
        for network, reason in _BLOCKED_NETWORKS:
            if isinstance(network, ipaddress.IPv6Network) and address in network:
                return True, reason
        if address in _NAT64_WELL_KNOWN or address in _IPV4_COMPATIBLE:
            return _check_address(ipaddress.IPv4Address(address.packed[12:16]))
        if address.sixtofour is not None:
            blocked, reason = _check_address(address.sixtofour)
            if blocked:
                return True, reason
        if address.teredo is not None:
            server, client = address.teredo
            for embedded in (server, client):
                blocked, reason = _check_address(embedded)
                if blocked:
                    return True, reason
        return False, ""

    for network, reason in _BLOCKED_NETWORKS:
        if isinstance(network, ipaddress.IPv4Network) and address in network:
            return True, reason
    return False, ""


def is_private_ip(ip_str: str) -> tuple[bool, str]:
    """Return ``(True, reason)`` if ``ip_str`` is a private, loopback, or reserved IP literal."""
    if not isinstance(ip_str, str):
        return False, ""
    address = _parse_ip_literal(ip_str)
    if address is None:
        return False, ""
    return _check_address(address)


def _bracket_if_ipv6(value: str) -> str:
    if ":" in value and not (value.startswith("[") and value.endswith("]")):
        return f"[{value}]"
    return value


def _format_resolve_entry(host: str, port: int, ip_str: str) -> str:
    return f"{_bracket_if_ipv6(host)}:{port}:{_bracket_if_ipv6(ip_str)}"


def _is_async_resolver(resolver: ResolverFn) -> bool:
    if inspect.iscoroutinefunction(resolver):
        return True
    if not inspect.isfunction(resolver) and not inspect.ismethod(resolver) and callable(resolver):
        return inspect.iscoroutinefunction(resolver.__call__)
    return False


def validate_url(url: str, *, allow_private: bool = False) -> URLValidationResult:
    """Validate and normalize an HTTP(S) URL against SSRF and parser-confusion attacks."""
    if not isinstance(url, str):
        return URLValidationResult(False, "", "", 0, "", "invalid-url-type")
    if not url:
        return URLValidationResult(False, "", "", 0, "", "empty-url")
    if _has_control_chars(url):
        return URLValidationResult(False, "", "", 0, "", "control-chars")

    stripped = url.strip(" ")
    if not stripped:
        return URLValidationResult(False, "", "", 0, "", "empty-url")
    if any(ch.isspace() for ch in stripped):
        return URLValidationResult(False, "", "", 0, "", "whitespace-in-url")

    try:
        parsed = urlsplit(stripped)
    except ValueError as exc:
        err_l = str(exc).lower()
        reason = "invalid-host" if any(tok in err_l for tok in ("ipv4", "ipv6", "brackets")) else "malformed-url"
        return URLValidationResult(False, "", "", 0, "", reason)

    scheme = parsed.scheme.lower()
    if not scheme:
        return URLValidationResult(False, "", "", 0, "", "missing-scheme")
    if scheme not in _ALLOWED_SCHEMES:
        return URLValidationResult(False, "", "", 0, scheme, "unsupported-scheme")

    netloc = parsed.netloc
    if not netloc or netloc.startswith("/") or any(ch in netloc for ch in "\\{}"):
        return URLValidationResult(False, "", "", 0, scheme, "invalid-authority")
    if "@" in netloc or parsed.username is not None or parsed.password is not None:
        return URLValidationResult(False, "", "", 0, scheme, "userinfo-not-allowed")

    if "[" in netloc or "]" in netloc:
        if not netloc.startswith("[") or "]" not in netloc:
            return URLValidationResult(False, "", "", 0, scheme, "invalid-host")
        bracket_inner = netloc[1 : netloc.index("]")]
        try:
            ipaddress.IPv6Address(bracket_inner)
        except ValueError:
            return URLValidationResult(False, "", "", 0, scheme, "invalid-host")

    try:
        parsed_port = parsed.port
    except ValueError:
        return URLValidationResult(False, "", "", 0, scheme, "invalid-port")

    if parsed_port is None:
        port = _DEFAULT_PORTS[scheme]
    elif 1 <= parsed_port <= 65535:
        port = parsed_port
    else:
        return URLValidationResult(False, "", "", 0, scheme, "invalid-port")

    raw_host = parsed.hostname or ""
    if "%" in raw_host:
        return URLValidationResult(False, "", "", port, scheme, "invalid-host")

    host = normalize_host(raw_host)
    if not host:
        return URLValidationResult(False, "", "", port, scheme, "empty-host")
    if (
        not host.isascii()
        or _has_control_chars(host)
        or any(ch in "[]/@?#\\" or ch.isspace() for ch in host)
    ):
        return URLValidationResult(False, "", host, port, scheme, "invalid-host")

    ip_obj = _parse_ip_literal(host)
    if ip_obj is not None:
        host = str(ip_obj)
    else:
        if len(host) > 253 or host.startswith(".") or ".." in host:
            return URLValidationResult(False, "", host, port, scheme, "invalid-host")
        if any(len(label) == 0 or len(label) > 63 for label in host.split(".")):
            return URLValidationResult(False, "", host, port, scheme, "invalid-host")

    if not allow_private:
        if ip_obj is not None:
            blocked, reason = _check_address(ip_obj)
            if blocked:
                return URLValidationResult(False, "", host, port, scheme, reason)
        else:
            if _domain_matches(host, "localhost"):
                return URLValidationResult(False, "", host, port, scheme, "localhost")
            if "." not in host:
                return URLValidationResult(False, "", host, port, scheme, "single-label")
            if any(_domain_matches(host, suffix) for suffix in _LOCAL_DOMAIN_SUFFIXES):
                return URLValidationResult(False, "", host, port, scheme, "local-domain")

    host_for_url = f"[{host}]" if ":" in host else host
    normalized_netloc = host_for_url if port == _DEFAULT_PORTS[scheme] else f"{host_for_url}:{port}"
    normalized_url = urlunsplit((scheme, normalized_netloc, parsed.path, parsed.query, ""))
    if not parsed.query and stripped.split("#", 1)[0].endswith("?"):
        normalized_url += "?"
    return URLValidationResult(True, normalized_url, host, port, scheme, "")


async def resolve_and_validate_target(
    url: str,
    *,
    allow_private: bool = False,
    dns_timeout_s: float = 5.0,
    resolver: ResolverFn | None = None,
) -> ResolvedTarget:
    """Validate URL, resolve all DNS records, enforce SSRF policy, and pin one IP."""
    validated = validate_url(url, allow_private=allow_private)
    if not validated.ok:
        if validated.reason == "userinfo-not-allowed" or (isinstance(url, str) and "@" in url):
            raise SSRFBlockedError(f"Blocked URL ({validated.reason})")
        safe_url = redact_url_credentials(url) if isinstance(url, str) else repr(url)
        raise SSRFBlockedError(f"Blocked URL ({validated.reason}): {safe_url}")

    ip_obj = _parse_ip_literal(validated.host)
    if ip_obj is not None:
        canonical = str(ip_obj)
        if not allow_private:
            blocked, reason = _check_address(ip_obj)
            if blocked:
                raise SSRFBlockedError(f"Blocked IP {canonical} ({reason})")
        return ResolvedTarget(
            host=validated.host,
            port=validated.port,
            ips=(canonical,),
            pinned_ip=canonical,
            resolve_entry="",
        )

    if dns_timeout_s <= 0:
        raise SSRFBlockedError(f"DNS timeout expired for {validated.host}")

    try:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + dns_timeout_s
        if resolver is None:
            addrinfo = await asyncio.wait_for(
                loop.getaddrinfo(validated.host, validated.port, type=socket.SOCK_STREAM),
                timeout=dns_timeout_s,
            )
        elif _is_async_resolver(resolver):
            addrinfo = await asyncio.wait_for(
                resolver(validated.host, validated.port),
                timeout=dns_timeout_s,
            )
        else:
            maybe = await asyncio.wait_for(
                asyncio.to_thread(resolver, validated.host, validated.port),
                timeout=dns_timeout_s,
            )
            if inspect.isawaitable(maybe):
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise TimeoutError("DNS resolution timed out")
                addrinfo = await asyncio.wait_for(maybe, timeout=remaining)
            else:
                addrinfo = maybe
    except (OSError, TimeoutError, ValueError) as exc:
        raise SSRFBlockedError(f"DNS resolution failed for {validated.host}: {exc}") from exc

    if not addrinfo:
        raise SSRFBlockedError(f"DNS resolution returned no addresses for {validated.host}")

    ipv4_list: list[str] = []
    ipv6_list: list[str] = []
    seen: set[str] = set()

    for entry in addrinfo:
        try:
            sockaddr = entry[4]
            raw_ip = sockaddr[0]
        except (IndexError, TypeError) as exc:
            raise SSRFBlockedError(f"Malformed DNS record for {validated.host}") from exc
        if not isinstance(raw_ip, str):
            raise SSRFBlockedError(f"Malformed DNS address for {validated.host}")
        try:
            parsed_ip = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise SSRFBlockedError(
                f"Invalid IP address returned by DNS for {validated.host}: {raw_ip}"
            ) from exc

        canonical = str(parsed_ip)
        if not allow_private:
            blocked, reason = _check_address(parsed_ip)
            if blocked:
                raise SSRFBlockedError(
                    f"DNS resolved {validated.host} to blocked IP {canonical} ({reason})"
                )

        if canonical in seen:
            continue
        seen.add(canonical)
        if isinstance(parsed_ip, ipaddress.IPv4Address):
            ipv4_list.append(canonical)
        else:
            ipv6_list.append(canonical)

    ips = tuple(ipv4_list + ipv6_list)
    if not ips:
        raise SSRFBlockedError(f"DNS resolution returned no addresses for {validated.host}")

    pinned_ip = ips[0]
    return ResolvedTarget(
        host=validated.host,
        port=validated.port,
        ips=ips,
        pinned_ip=pinned_ip,
        resolve_entry=_format_resolve_entry(validated.host, validated.port, pinned_ip),
    )


def normalize_url_path_dot_segments(path: str) -> str:
    """Normalize RFC 3986 §5.2.4 dot segments matching libcurl/WHATWG (preserving ``//``)."""
    if not path:
        return "/"
    if not path.startswith("/"):
        path = f"/{path}"
    segments = path.split("/")
    out: list[str] = []
    last_idx = len(segments) - 1
    for idx, seg in enumerate(segments):
        if idx == 0:
            continue
        seg_l = seg.lower()
        if seg_l in (".", "%2e"):
            if idx == last_idx:
                out.append("")
            continue
        if seg_l in ("..", ".%2e", "%2e.", "%2e%2e"):
            if out:
                out.pop()
            if idx == last_idx:
                out.append("")
            continue
        out.append(seg)
    return "/" + "/".join(out)


_SPECIAL_URL_SCHEMES = frozenset({"http", "https", "ws", "wss", "ftp", "file"})
_SPECIAL_NON_FILE_SCHEMES = frozenset({"http", "https", "ws", "wss", "ftp"})
_ASCII_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_ASCII_OCT_DIGITS = frozenset("01234567")


def _normalize_special_backslashes(url_no_frag: str, *, default_special: bool) -> str:
    """Replace ``\\`` with ``/`` in the pre-query part for special-scheme URLs (WHATWG)."""
    if "\\" not in url_no_frag:
        return url_no_frag
    head, sep, query = url_no_frag.partition("?")
    if "\\" not in head:
        return url_no_frag
    m = _URL_SCHEME_PREFIX_RE.match(head)
    scheme = m.group(0)[:-1].lower() if m else ""
    if (scheme and scheme in _SPECIAL_URL_SCHEMES) or (not scheme and default_special):
        return f"{head.replace(chr(92), '/')}{sep}{query}"
    return url_no_frag


def _collapse_special_scheme_slashes(url_no_frag: str) -> str:
    colon = url_no_frag.find(":")
    if colon > 0:
        cand = url_no_frag[:colon].lower()
        if cand in _SPECIAL_NON_FILE_SCHEMES:
            rest = url_no_frag[colon + 1 :]
            if rest:
                return f"{cand}://{rest.lstrip('/')}"
    return url_no_frag


def _urlsplit_whatwg(url_no_frag: str) -> Any:
    try:
        return urlsplit(url_no_frag)
    except ValueError:
        if url_no_frag.startswith("//"):
            auth_pos = 2
        else:
            sep_idx = url_no_frag.find("://")
            if sep_idx == -1 or _URL_SCHEME_PREFIX_RE.match(url_no_frag[: sep_idx + 1]) is None:
                raise
            auth_pos = sep_idx + 3
        auth_end = len(url_no_frag)
        for delim in ("/", "?", "#"):
            idx = url_no_frag.find(delim, auth_pos)
            if idx != -1 and idx < auth_end:
                auth_end = idx
        authority = url_no_frag[auth_pos:auth_end]
        userinfo, at_sep, hostport = authority.rpartition("@")
        if not at_sep:
            raise
        fixed_userinfo = "".join(
            "".join(f"%{b:02X}" for b in ch.encode("utf-8"))
            if (ord(ch) >= 0x80 or ch in "[]")
            else ch
            for ch in userinfo
        )
        if fixed_userinfo == userinfo:
            raise
        return urlsplit(
            f"{url_no_frag[:auth_pos]}{fixed_userinfo}@{hostport}{url_no_frag[auth_end:]}"
        )


def _join_url_rfc3986(
    base: str,
    ref: str,
    *,
    allow_same_scheme_relative: bool = False,
) -> str:
    """Resolve ``ref`` against ``base`` per RFC 3986 §5.2.2/§5.2.3 (preserving ``//`` and empty ``?``)."""
    b_no_frag = base.split("#", 1)[0]
    if allow_same_scheme_relative:
        b_no_frag = _collapse_special_scheme_slashes(
            _normalize_special_backslashes(b_no_frag, default_special=False)
        )
        b = _urlsplit_whatwg(b_no_frag)
    else:
        b = urlsplit(b_no_frag)
    b_empty_q = not b.query and b_no_frag.endswith("?")

    r_no_frag, r_has_frag, r_frag = ref.partition("#")
    if allow_same_scheme_relative:
        r_no_frag = _normalize_special_backslashes(
            r_no_frag,
            default_special=(b.scheme.lower() in _SPECIAL_URL_SCHEMES),
        )
        r = _urlsplit_whatwg(r_no_frag)
    else:
        r = urlsplit(r_no_frag)
    r_empty_q = not r.query and r_no_frag.endswith("?")

    same_scheme_rel = False
    r_path = r.path
    r_query = r.query
    if allow_same_scheme_relative:
        if r.scheme and r.scheme.lower() in _SPECIAL_NON_FILE_SCHEMES:
            rest = r_no_frag[len(r.scheme) + 1 :]
            if r.scheme.lower() == b.scheme.lower():
                if rest.startswith("//"):
                    r_no_frag = f"{r.scheme}://{rest.lstrip('/')}"
                    r = _urlsplit_whatwg(r_no_frag)
                    r_path = r.path
                    r_query = r.query
                    r_empty_q = not r.query and r_no_frag.endswith("?")
                else:
                    # Do not re-run urlsplit(rest): e.g. 'https:a:b' must keep 'a:b' as a relative path.
                    r_path, r_has_q, r_query = rest.partition("?")
                    r_empty_q = r_has_q and not r_query
                    same_scheme_rel = True
            else:
                r_no_frag = f"{r.scheme}://{rest.lstrip('/')}"
                r = _urlsplit_whatwg(r_no_frag)
                r_path = r.path
                r_query = r.query
                r_empty_q = not r.query and r_no_frag.endswith("?")
        elif (
            not r.scheme
            and r_no_frag.startswith("//")
            and b.scheme.lower() in _SPECIAL_NON_FILE_SCHEMES
        ):
            r_no_frag = "//" + r_no_frag.lstrip("/")
            r = _urlsplit_whatwg(r_no_frag)
            r_path = r.path
            r_query = r.query
            r_empty_q = not r.query and r_no_frag.endswith("?")

    if not same_scheme_rel and r.scheme:
        scheme = r.scheme.lower()
        netloc = r.netloc
        path = normalize_url_path_dot_segments(r_path) if netloc else r_path
        query, empty_q = r_query, r_empty_q
    elif not same_scheme_rel and (r.netloc or r_no_frag.startswith("//")):
        scheme = b.scheme.lower()
        netloc = r.netloc
        path = normalize_url_path_dot_segments(r_path)
        query, empty_q = r_query, r_empty_q
    else:
        scheme = b.scheme.lower()
        netloc = b.netloc
        base_norm_path = normalize_url_path_dot_segments(b.path) if netloc else b.path
        if not r_path:
            path = base_norm_path
            if r_query or r_empty_q:
                query, empty_q = r_query, r_empty_q
            else:
                query, empty_q = b.query, b_empty_q
        else:
            if r_path.startswith("/"):
                path = normalize_url_path_dot_segments(r_path)
            else:
                merged = (
                    f"/{r_path}"
                    if (netloc and not base_norm_path)
                    else f"{base_norm_path.rsplit('/', 1)[0]}/{r_path}"
                )
                path = normalize_url_path_dot_segments(merged)
            query, empty_q = r_query, r_empty_q

    result = urlunsplit((scheme, netloc, path, query, ""))
    if not query and empty_q:
        result += "?"
    if r_has_frag:
        result += f"#{r_frag}"
    return result


def resolve_redirect_url(current_url: str, location: str) -> str:
    """Resolve an HTTP ``Location`` header safely against ``current_url``."""
    if not isinstance(location, str) or not location:
        raise SSRFBlockedError("Empty redirect location")
    if _has_control_chars(location):
        raise SSRFBlockedError("Redirect location contains control characters")
    if not isinstance(current_url, str) or _has_control_chars(current_url):
        raise SSRFBlockedError("Invalid redirect base URL")

    stripped_loc = location.strip()
    if not stripped_loc:
        raise SSRFBlockedError("Empty redirect location")

    try:
        joined = _join_url_rfc3986(current_url, stripped_loc)
        if _has_control_chars(joined):
            raise SSRFBlockedError("Resolved redirect URL contains control characters")
        parsed = urlsplit(joined)
    except ValueError as exc:
        raise SSRFBlockedError("Malformed redirect URL") from exc

    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise SSRFBlockedError(f"Blocked redirect scheme: {scheme or 'missing'}")
    if not parsed.netloc or parsed.netloc.startswith("/"):
        raise SSRFBlockedError("Malformed redirect authority")

    resolved = urlunsplit((scheme, parsed.netloc, parsed.path, parsed.query, ""))
    if not parsed.query and joined.split("#", 1)[0].endswith("?"):
        resolved += "?"
    return resolved


def is_same_origin(url_a: str, url_b: str) -> bool:
    """Return True if two HTTP(S) URLs share scheme, normalized host, and effective port."""
    try:
        parsed_a = urlsplit(url_a)
        parsed_b = urlsplit(url_b)
        scheme_a = parsed_a.scheme.lower()
        scheme_b = parsed_b.scheme.lower()
        if scheme_a not in _ALLOWED_SCHEMES or scheme_b not in _ALLOWED_SCHEMES:
            return False
        if scheme_a != scheme_b:
            return False
        host_a = normalize_host(parsed_a.hostname or "")
        host_b = normalize_host(parsed_b.hostname or "")
        if not host_a or not host_b or host_a != host_b:
            return False
        port_a = parsed_a.port if parsed_a.port is not None else _DEFAULT_PORTS[scheme_a]
        port_b = parsed_b.port if parsed_b.port is not None else _DEFAULT_PORTS[scheme_b]
    except (AttributeError, TypeError, ValueError):
        return False
    return port_a == port_b


def strip_cross_origin_headers(
    headers: Mapping[str, str] | Sequence[tuple[str, str]],
) -> list[tuple[str, str]]:
    """Strip sensitive auth/session headers before following a cross-origin redirect."""
    items = headers.items() if isinstance(headers, Mapping) else headers
    return [
        (key, value)
        for key, value in items
        if key.strip().lower() not in _CROSS_ORIGIN_STRIP_HEADERS
    ]


def redact_text_secrets(text: str) -> str:
    """Redact ``scheme://userinfo@host`` credentials embedded in arbitrary strings."""
    if not isinstance(text, str) or "://" not in text or "@" not in text:
        return text if isinstance(text, str) else ""
    try:
        return _URL_WITH_CREDS_RE.sub(r"\g<prefix>***@\g<host>", text)
    except (re.error, ValueError, TypeError):
        return text


def redact_url_credentials(url: str) -> str:
    """Mask ``user:pass@`` or ``user@`` userinfo in a URL with ``***@``."""
    if not isinstance(url, str):
        return ""
    if "@" not in url:
        return url
    try:
        parsed = urlsplit(url)
    except ValueError:
        prefix, sep, rest = url.partition("://")
        if sep:
            authority, slash, tail = rest.partition("/")
            if "@" in authority:
                _, _, hostpart = authority.rpartition("@")
                return redact_text_secrets(f"{prefix}{sep}***@{hostpart}{slash}{tail}")
        return "<redacted-url>"

    netloc = parsed.netloc
    query = redact_text_secrets(parsed.query)
    fragment = redact_text_secrets(parsed.fragment)
    if parsed.username is not None or parsed.password is not None or "@" in netloc:
        _, _, hostport = netloc.rpartition("@")
        netloc = f"***@{hostport}"
    redacted = urlunsplit((parsed.scheme, netloc, parsed.path, query, fragment))
    if not query and url.split("#", 1)[0].endswith("?"):
        if fragment:
            head, frag = redacted.split("#", 1)
            return f"{head}?#{frag}"
        return f"{redacted}?"
    return redacted


def is_agy_proxy_value(value: str) -> bool:
    """Return True if ``value`` matches the local ``agy-region-fixer`` proxy URL."""
    if not isinstance(value, str):
        return False
    return value.strip().rstrip("/").lower() == AGY_PROXY_URL.lower()


def _is_loopback_proxy_url(value: str) -> bool:
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if not stripped:
        return False
    candidate = stripped if "://" in stripped else f"http://{stripped}"
    try:
        parsed = urlsplit(candidate)
        host = normalize_host(parsed.hostname or "")
    except ValueError:
        return False
    return host in {"127.0.0.1", "localhost", "::1"}


def is_agy_ca_file(path: str) -> bool:
    """Return True if ``path`` points at an ``agy-region-fixer`` CA file."""
    if not isinstance(path, str) or not path or "\x00" in path:
        return False
    if path in AGY_CA_FILES:
        return True
    normalized = posixpath.normpath(path.replace("\\", "/"))
    if (
        normalized in AGY_CA_FILES
        or normalized.startswith(_AGY_ROOT_PREFIX)
        or "agy-region-fixer/ca/" in normalized
    ):
        return True
    try:
        resolved = os.path.realpath(path).replace("\\", "/")
    except (OSError, ValueError):
        return False
    if resolved.startswith(_AGY_ROOT_PREFIX) or "agy-region-fixer/ca/" in resolved:
        return True
    for candidate in AGY_CA_FILES:
        try:
            if resolved == os.path.realpath(candidate).replace("\\", "/"):
                return True
        except (OSError, ValueError):
            continue
    return False


def sanitize_env_for_external(env: Mapping[str, str], target_host: str) -> dict[str, str]:
    """Drop local ``agy-region-fixer`` MITM proxy/CA env vars for external hosts.

    Preserves all env vars for ``googleapis.com`` and never strips genuine
    external proxies.
    """
    host = normalize_host(target_host)
    if _domain_matches(host, "googleapis.com"):
        return dict(env)

    has_agy_ca = any(key in _CA_ENV_KEYS and is_agy_ca_file(value) for key, value in env.items())
    sanitized: dict[str, str] = {}
    for key, value in env.items():
        if key in _CA_ENV_KEYS and is_agy_ca_file(value):
            continue
        if key.lower() in _PROXY_ENV_KEYS and (
            is_agy_proxy_value(value) or (has_agy_ca and _is_loopback_proxy_url(value))
        ):
            continue
        sanitized[key] = value
    return sanitized


def _parse_retry_after(value: str) -> float | None:
    stripped = value.strip()
    if not stripped:
        return None
    try:
        seconds = float(stripped)
    except ValueError:
        pass
    else:
        if not math.isfinite(seconds):
            return None
        return max(0.0, min(seconds, _MAX_RETRY_AFTER_S))

    try:
        target_dt = email.utils.parsedate_to_datetime(stripped)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if target_dt.tzinfo is None:
        target_dt = target_dt.replace(tzinfo=UTC)
    delta = (target_dt - datetime.now(UTC)).total_seconds()
    if not math.isfinite(delta):
        return None
    return max(0.0, min(delta, _MAX_RETRY_AFTER_S))


def _detect_waf_vendor(hdrs: Mapping[str, str]) -> str:
    server_l = hdrs.get("server", "").lower()
    via_l = hdrs.get("via", "").lower()
    set_cookie_l = hdrs.get("set-cookie", "").lower()

    if "cf-ray" in hdrs or "cloudflare" in server_l:
        return "cloudflare"
    if (
        "akamai" in server_l
        or "x-akamai-transformed" in hdrs
        or "akamai-grn" in hdrs
        or "ak_bmsc" in set_cookie_l
    ):
        return "akamai"
    if "x-sucuri-id" in hdrs or "sucuri" in server_l:
        return "sucuri"
    if "x-iinfo" in hdrs or "incap_ses" in set_cookie_l or "incapsula" in server_l:
        return "imperva"
    if "x-amz-cf-id" in hdrs or "cloudfront" in server_l or "cloudfront" in via_l:
        return "cloudfront"
    if "fastly" in server_l or "x-fastly-request-id" in hdrs or "fastly" in via_l:
        return "fastly"
    if "ddos-guard" in server_l or "ddos-guard" in set_cookie_l or "__ddg" in set_cookie_l:
        return "ddos-guard"
    return ""


_CF_MITIGATED_CHALLENGE_TOKENS = frozenset({"challenge"})
_AWS_WAF_CHALLENGE_TOKENS = frozenset({"captcha", "challenge"})
_HTTP_WS = " \t\r\n"
_HTTP_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


def _is_http_quoted_string_token_value(value: str) -> bool:
    return all(
        ch == "\t" or 0x20 <= ord(ch) <= 0x7E or 0x80 <= ord(ch) <= 0xFF
        for ch in value
    )


def _parse_mime_type(value: str) -> tuple[str, dict[str, str]] | None:
    """Parse a MIME type per WHATWG MIME Sniffing §4.4 (stdlib-only)."""
    s = value.strip(_HTTP_WS)
    slash = s.find("/")
    if slash == -1:
        return None
    type_part = s[:slash]
    if not type_part or _HTTP_TOKEN_RE.fullmatch(type_part) is None:
        return None
    semi = s.find(";", slash + 1)
    if semi == -1:
        semi = len(s)
    subtype_part = s[slash + 1 : semi].rstrip(_HTTP_WS)
    if not subtype_part or _HTTP_TOKEN_RE.fullmatch(subtype_part) is None:
        return None
    essence = f"{type_part.lower()}/{subtype_part.lower()}"
    params: dict[str, str] = {}
    pos = semi
    n = len(s)
    while pos < n:
        pos += 1  # advance past ';'
        while pos < n and s[pos] in _HTTP_WS:
            pos += 1
        name_start = pos
        while pos < n and s[pos] not in ";=":
            pos += 1
        param_name = s[name_start:pos].lower()
        if pos < n:
            if s[pos] == ";":
                continue
            pos += 1  # advance past '='
        if pos >= n:
            break
        if s[pos] == '"':
            pos += 1
            val_chars: list[str] = []
            while pos < n:
                ch = s[pos]
                if ch == "\\":
                    if pos + 1 < n:
                        val_chars.append(s[pos + 1])
                        pos += 2
                    else:
                        val_chars.append("\\")
                        pos += 1
                        break
                elif ch == '"':
                    pos += 1
                    break
                else:
                    val_chars.append(ch)
                    pos += 1
            param_val = "".join(val_chars)
            while pos < n and s[pos] != ";":
                pos += 1
        else:
            val_start = pos
            while pos < n and s[pos] != ";":
                pos += 1
            param_val = s[val_start:pos].rstrip(_HTTP_WS)
            if not param_val:
                continue
        if (
            param_name
            and _HTTP_TOKEN_RE.fullmatch(param_name) is not None
            and _is_http_quoted_string_token_value(param_val)
            and param_name not in params
        ):
            params[param_name] = param_val
    return essence, params


def _serialize_mime_type(essence: str, params: Mapping[str, str]) -> str:
    """Serialize a MIME type per WHATWG MIME Sniffing §4.5."""
    out = [essence]
    for name, val in params.items():
        if not val or _HTTP_TOKEN_RE.fullmatch(val) is None:
            escaped = val.replace("\\", "\\\\").replace('"', '\\"')
            formatted = f'"{escaped}"'
        else:
            formatted = val
        out.append(f";{name}={formatted}")
    return "".join(out)


def _split_unquoted_commas(value: str) -> list[str]:
    parts: list[str] = []
    start = 0
    in_quotes = False
    escaped = False
    for idx, ch in enumerate(value):
        if escaped:
            escaped = False
            continue
        if in_quotes:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_quotes = False
        elif ch == '"':
            in_quotes = True
        elif ch == ",":
            parts.append(value[start:idx])
            start = idx + 1
    parts.append(value[start:])
    return parts


def _is_canonical_single_mime_spelling(
    raw: str,
    essence: str,
    params: Mapping[str, str],
) -> bool:
    segments = raw.split(";")
    if segments[0].strip(_HTTP_WS).lower() != essence:
        return False
    if len(segments) - 1 != len(params):
        return False
    for seg, (pname, pval) in zip(segments[1:], params.items(), strict=True):
        cleaned_seg = seg.strip(_HTTP_WS)
        if "=" not in cleaned_seg:
            return False
        raw_name, raw_val = cleaned_seg.split("=", 1)
        if raw_name.lower() != pname:
            return False
        if raw_val != pval or not raw_val or _HTTP_TOKEN_RE.fullmatch(raw_val) is None:
            return False
    return True


def normalize_content_type_values(values: Sequence[str]) -> str:
    """Reduce ``Content-Type`` header values per WHATWG Fetch ``extract a MIME type``."""
    trimmed = [str(v).strip(_HTTP_WS) for v in values]
    if not any(trimmed):
        return ""
    parts = _split_unquoted_commas(", ".join(trimmed))
    chosen_mime: tuple[str, dict[str, str]] | None = None
    last_essence: str | None = None
    inherited_charset: str | None = None
    for raw_part in parts:
        cleaned = raw_part.strip(_HTTP_WS)
        if not cleaned:
            continue
        parsed = _parse_mime_type(cleaned)
        if parsed is None or parsed[0] == "*/*":
            continue
        essence, params = parsed
        chosen_mime = (essence, params)
        if essence != last_essence:
            inherited_charset = params.get("charset")
            last_essence = essence
        elif "charset" not in params and inherited_charset is not None:
            params["charset"] = inherited_charset
    if chosen_mime is None:
        return ""
    if (
        len(trimmed) == 1
        and len(parts) == 1
        and _is_canonical_single_mime_spelling(trimmed[0], chosen_mime[0], chosen_mime[1])
    ):
        return trimmed[0]
    return _serialize_mime_type(chosen_mime[0], chosen_mime[1])


def resolve_effective_content_type(
    headers: Mapping[str, str] | None,
    raw_headers: Sequence[tuple[str, str]] = (),
    *,
    content_type: str = "",
) -> str:
    """Resolve the single effective ``Content-Type`` across headers, raw headers, and fallback."""
    grouped = _normalize_response_headers(headers, raw_headers)
    ct_vals = grouped.get("content-type")
    if ct_vals and any(str(v).strip(_HTTP_WS) for v in ct_vals):
        return normalize_content_type_values(ct_vals)
    if content_type:
        return normalize_content_type_values([str(content_type)])
    return ""


def _normalize_response_headers(
    headers: Mapping[str, str] | None,
    raw_headers: Sequence[tuple[str, str]] = (),
) -> dict[str, list[str]]:
    from_raw: dict[str, list[str]] = {}
    for key, value in raw_headers:
        key_l = str(key).strip(_HTTP_WS).lower()
        if not key_l:
            continue
        from_raw.setdefault(key_l, []).append(str(value))
    from_headers: dict[str, list[str]] = {}
    if headers:
        for key, value in headers.items():
            key_l = str(key).strip(_HTTP_WS).lower()
            if not key_l:
                continue
            from_headers.setdefault(key_l, []).append(str(value))
    grouped = {k: list(v) for k, v in from_raw.items()}
    for key_l, hdr_vals in from_headers.items():
        if key_l not in grouped:
            grouped[key_l] = list(hdr_vals)
            continue
        raw_vals = grouped[key_l]
        raw_stripped = [v.strip(_HTTP_WS) for v in raw_vals]
        if key_l == "content-type":
            if not any(v.strip(_HTTP_WS) for v in hdr_vals):
                continue
            raw_cmp = [v.lower() for v in raw_stripped]
            if (
                normalize_content_type_values(hdr_vals).lower()
                == normalize_content_type_values(raw_vals).lower()
            ):
                continue
            non_empty_hdrs = [v for v in hdr_vals if v.strip(_HTTP_WS)]
            if len(non_empty_hdrs) == 1 and non_empty_hdrs[0].strip(_HTTP_WS).lower() in (
                set(raw_cmp)
                | {", ".join(raw_cmp), ",".join(raw_cmp), "\n".join(raw_cmp)}
            ):
                continue
            raw_vals.extend(hdr_vals)
            continue
        for val_str in hdr_vals:
            val_stripped = val_str.strip(_HTTP_WS)
            if not val_stripped:
                continue
            if (
                val_stripped in raw_stripped
                or val_stripped == ", ".join(raw_stripped)
                or val_stripped == ",".join(raw_stripped)
                or val_stripped == "\n".join(raw_stripped)
            ):
                continue
            raw_vals.append(val_str)
    return grouped


def _header_has_token(values: Sequence[str], targets: frozenset[str]) -> bool:
    for val in values:
        for part in val.split(","):
            if part.strip(_HTTP_WS).lower() in targets:
                return True
    return False


def _classify_explicit_challenge_headers(
    status_code: int,
    grouped_headers: Mapping[str, Sequence[str]],
) -> BlockClassification | None:
    if not grouped_headers or (status_code < 400 and status_code not in {200, 202}):
        return None
    if _header_has_token(grouped_headers.get("cf-mitigated", ()), _CF_MITIGATED_CHALLENGE_TOKENS):
        return BlockClassification(
            "hard_challenge",
            "cloudflare",
            "Cloudflare interactive challenge",
            False,
            "use browser tool",
        )
    if _header_has_token(grouped_headers.get("x-amzn-waf-action", ()), _AWS_WAF_CHALLENGE_TOKENS):
        return BlockClassification(
            "hard_challenge",
            "aws_waf",
            "AWS WAF challenge",
            False,
            "use browser tool",
        )
    if status_code >= 400 and "x-datadome" in grouped_headers:
        return BlockClassification(
            "hard_challenge",
            "datadome",
            "DataDome challenge",
            False,
            "use browser tool",
        )
    return None


def _is_aws_waf_challenge(hdrs: Mapping[str, str], text_l: str, *, status_code: int) -> bool:
    if _header_has_token([hdrs.get("x-amzn-waf-action", "")], _AWS_WAF_CHALLENGE_TOKENS):
        return True
    if "aws-waf-captcha" in text_l:
        return True
    return status_code == 202 and (
        "awswafintegration" in text_l
        or ("awswaf" in text_l and any(tok in text_l for tok in ("challenge", "captcha", "gokuprops")))
    )


def _strip_pdf_leading(data: bytes) -> bytes:
    head = data[:PDF_MAGIC_SCAN_LIMIT].removeprefix(PDF_UTF8_BOM)
    return head.lstrip(PDF_MAGIC_WS_BYTES)


def is_pdf_magic_prefix(data: bytes) -> bool:
    """Return True if ``data`` contains ``%PDF-`` within the first 1024 bytes after BOM/whitespace."""
    if not data:
        return False
    return _strip_pdf_leading(data).startswith(PDF_MAGIC_PREFIX)


def cannot_be_pdf_magic_prefix(data: bytes) -> bool:
    """Return True if ``data`` can never become a valid PDF prefix with additional bytes."""
    if not data:
        return False
    head = data[:PDF_MAGIC_SCAN_LIMIT]
    if len(head) < len(PDF_UTF8_BOM) and PDF_UTF8_BOM.startswith(head):
        return False
    stripped = _strip_pdf_leading(head)
    if not stripped:
        return False
    return not PDF_MAGIC_PREFIX.startswith(stripped) and not stripped.startswith(PDF_MAGIC_PREFIX)


def _ascii_lower(s: str) -> str:
    return s.translate(_ASCII_LOWER_TRANS)


def _decode_css_escape_at(s: str, i: int) -> tuple[str, int] | None:
    """Decode CSS escape starting at ``s[i] == '\\\\'``; return ``(decoded, next_idx)`` or None if invalid."""
    n = len(s)
    if i + 1 >= n:
        return ("\ufffd", n)
    nxt = s[i + 1]
    if nxt in _CSS_HEX_DIGITS:
        j = i + 1
        while j < n and j - i <= 6 and s[j] in _CSS_HEX_DIGITS:
            j += 1
        cp = int(s[i + 1 : j], 16)
        ch = "\ufffd" if cp == 0 or 0xD800 <= cp <= 0xDFFF or cp > 0x10FFFF else chr(cp)
        if j < n and s[j] in _CSS_WS:
            j += 2 if s[j] == "\r" and j + 1 < n and s[j + 1] == "\n" else 1
        return (ch, j)
    if nxt in "\n\r\f":
        return None
    return (nxt, i + 2)


def _is_css_ident_start_char(ch: str) -> bool:
    return (ch.isascii() and (ch.isalpha() or ch == "_")) or ord(ch) >= 0x80


def _is_css_ident_char(ch: str) -> bool:
    return (ch.isascii() and (ch.isalnum() or ch in "_-")) or ord(ch) >= 0x80


def _starts_css_ident(s: str, i: int) -> bool:
    n = len(s)
    if i >= n:
        return False
    ch = s[i]
    if _is_css_ident_start_char(ch):
        return True
    if ch == "\\":
        return i + 1 >= n or s[i + 1] not in "\n\r\f"
    if ch == "-":
        if i + 1 >= n:
            return False
        nxt = s[i + 1]
        if nxt == "-" or _is_css_ident_start_char(nxt):
            return True
        if nxt == "\\":
            return i + 2 >= n or s[i + 2] not in "\n\r\f"
    return False


def _consume_css_ident(s: str, i: int) -> tuple[str, int]:
    parts: list[str] = []
    n = len(s)
    while i < n:
        ic = s[i]
        if _is_css_ident_char(ic):
            parts.append(ic)
            i += 1
            continue
        if ic == "\\":
            esc = _decode_css_escape_at(s, i)
            if esc is None:
                break
            parts.append(esc[0])
            i = esc[1]
            continue
        break
    return ("".join(parts), i)


def _consume_css_bad_url_remnants(s: str, i: int) -> int:
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == ")":
            return i + 1
        if ch == "\\" and i + 1 < n:
            esc = _decode_css_escape_at(s, i)
            i = esc[1] if esc is not None else i + 1
            continue
        i += 1
    return n


def _tokenize_css(s: str) -> list[_CSS_Tok]:
    tokens: list[_CSS_Tok] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch in _CSS_WS:
            i += 1
            continue
        if ch == "/" and i + 1 < n and s[i + 1] == "*":
            end = s.find("*/", i + 2)
            if end == -1:
                break
            i = end + 2
            continue
        if ch in ("'", '"'):
            start = i
            quote = ch
            i += 1
            bad = False
            while i < n:
                sc = s[i]
                if sc == "\\":
                    if i + 1 >= n:
                        i = n
                        break
                    if s[i + 1] in "\n\r\f":
                        i += 3 if s[i + 1] == "\r" and i + 2 < n and s[i + 2] == "\n" else 2
                        continue
                    esc = _decode_css_escape_at(s, i)
                    i = esc[1] if esc is not None else i + 1
                    continue
                if sc in "\n\r\f":
                    bad = True
                    break
                i += 1
                if sc == quote:
                    break
            tokens.append(("bad_string", "") if bad else ("string", s[start:i]))
            continue
        if ch == "#" and i + 1 < n and (
            _is_css_ident_char(s[i + 1])
            or (s[i + 1] == "\\" and (i + 2 >= n or s[i + 2] not in "\n\r\f"))
        ):
            _, i = _consume_css_ident(s, i + 1)
            tokens.append(("hash", ""))
            continue
        if ch == "@" and _starts_css_ident(s, i + 1):
            _, i = _consume_css_ident(s, i + 1)
            tokens.append(("at", ""))
            continue
        if (
            ("0" <= ch <= "9")
            or (ch == "." and i + 1 < n and "0" <= s[i + 1] <= "9")
            or (
                ch in "+-"
                and i + 1 < n
                and (
                    "0" <= s[i + 1] <= "9"
                    or (s[i + 1] == "." and i + 2 < n and "0" <= s[i + 2] <= "9")
                )
            )
        ):
            if ch in "+-":
                i += 1
            while i < n and "0" <= s[i] <= "9":
                i += 1
            if i + 1 < n and s[i] == "." and "0" <= s[i + 1] <= "9":
                i += 1
                while i < n and "0" <= s[i] <= "9":
                    i += 1
            if i + 1 < n and s[i] in "eE":
                if "0" <= s[i + 1] <= "9":
                    i += 1
                    while i < n and "0" <= s[i] <= "9":
                        i += 1
                elif i + 2 < n and s[i + 1] in "+-" and "0" <= s[i + 2] <= "9":
                    i += 2
                    while i < n and "0" <= s[i] <= "9":
                        i += 1
            if _starts_css_ident(s, i):
                _, i = _consume_css_ident(s, i)
                tokens.append(("dim", ""))
            elif i < n and s[i] == "%":
                i += 1
                tokens.append(("pct", ""))
            else:
                tokens.append(("num", ""))
            continue
        if _starts_css_ident(s, i):
            ident_val, i = _consume_css_ident(s, i)
            if i < n and s[i] == "(":
                i += 1
                if _ascii_lower(ident_val) == "url":
                    k = i
                    while k < n and s[k] in _CSS_WS:
                        k += 1
                    if k < n and s[k] in ("'", '"'):
                        tokens.append(("func", ident_val))
                        continue
                    idx = k
                    valid_url = False
                    while idx < n:
                        uc = s[idx]
                        if uc == ")":
                            valid_url = True
                            i = idx + 1
                            break
                        if uc in _CSS_WS:
                            while idx < n and s[idx] in _CSS_WS:
                                idx += 1
                            if idx >= n or s[idx] == ")":
                                valid_url = True
                                i = idx + 1 if idx < n else n
                            else:
                                i = _consume_css_bad_url_remnants(s, idx)
                            break
                        if (
                            uc in ("'", '"', "(")
                            or ord(uc) <= 0x08
                            or uc == "\x0b"
                            or 0x0E <= ord(uc) <= 0x1F
                            or uc == "\x7f"
                        ):
                            i = _consume_css_bad_url_remnants(s, idx)
                            break
                        if uc == "\\":
                            esc = _decode_css_escape_at(s, idx)
                            if esc is None:
                                i = _consume_css_bad_url_remnants(s, idx + 1)
                                break
                            idx = esc[1]
                            continue
                        idx += 1
                    else:
                        valid_url = True
                        i = n
                    tokens.append(("url", "") if valid_url else ("bad_url", ""))
                else:
                    tokens.append(("func", ident_val))
            else:
                tokens.append(("ident", ident_val))
            continue
        tokens.append(("delim", ch))
        i += 1
    return tokens


def _validate_css_decl_value_tokens(tokens: list[_CSS_Tok]) -> tuple[bool, bool]:
    closing = {"(": ")", "[": "]", "{": "}"}
    # Frame: [expected_close, is_var, saw_comma, arg_tokens_count, first_arg_tok]
    stack: list[list[Any]] = []
    has_var = False
    for tok in tokens:
        kind, val = tok
        if kind in ("bad_string", "bad_url"):
            return (False, False)
        if kind == "func":
            if stack and stack[-1][1] and not stack[-1][2]:
                stack[-1][3] += 1
                if stack[-1][3] == 1:
                    stack[-1][4] = tok
            stack.append([")", _ascii_lower(val) == "var", False, 0, None])
            continue
        if kind == "delim" and val in "([{":
            if stack and stack[-1][1] and not stack[-1][2]:
                stack[-1][3] += 1
                if stack[-1][3] == 1:
                    stack[-1][4] = tok
            stack.append([closing[val], False, False, 0, None])
            continue
        if kind == "delim" and val in ")]}":
            if not stack or val != stack[-1][0]:
                return (False, False)
            frame = stack.pop()
            if frame[1]:
                if not frame[2] and not (
                    frame[3] == 1 and frame[4][0] == "ident" and frame[4][1].startswith("--")
                ):
                    return (False, False)
                has_var = True
            continue
        if kind == "delim" and val == "," and stack and stack[-1][1] and not stack[-1][2]:
            if not (stack[-1][3] == 1 and stack[-1][4][0] == "ident" and stack[-1][4][1].startswith("--")):
                return (False, False)
            stack[-1][2] = True
            continue
        if kind == "delim" and val in (";", "!") and (not stack or (stack[-1][1] and stack[-1][2])):
            return (False, False)
        if stack and stack[-1][1] and not stack[-1][2]:
            stack[-1][3] += 1
            if stack[-1][3] == 1:
                stack[-1][4] = tok
    while stack:
        frame = stack.pop()
        if frame[1]:
            if not frame[2] and not (
                frame[3] == 1 and frame[4][0] == "ident" and frame[4][1].startswith("--")
            ):
                return (False, False)
            has_var = True
    return (True, has_var)


def _eval_static_display_tokens(tokens: list[_CSS_Tok]) -> str | None:
    if not tokens or any(kind != "ident" for kind, _ in tokens):
        return None
    words = [_ascii_lower(val) for _, val in tokens]
    if len(words) == 1:
        word = words[0]
        if word == "none":
            return "none"
        if word == "contents":
            return "contents"
        if word == "inherit":
            return "inherit"
        if word in ("revert", "revert-layer"):
            return "revert"
        if word in _CSS_DISPLAY_INLINE_ONLY:
            return "inline"
        if word in _CSS_DISPLAY_NO_CV_ALWAYS:
            return "no_cv"
        if word in _CSS_DISPLAY_FLEX_GRID_SINGLE:
            return "flex_grid"
        if word in _CSS_DISPLAY_SINGLE_VALUES:
            return "box"
        return None
    if len(words) <= 3:
        outside = 0
        inside = 0
        list_item = 0
        inside_val = ""
        for word in words:
            if word in _CSS_DISPLAY_OUTSIDE:
                outside += 1
            elif word in _CSS_DISPLAY_INSIDE:
                inside += 1
                inside_val = word
            elif word == "list-item":
                list_item += 1
            else:
                return None
        if (
            outside > 1
            or inside > 1
            or list_item > 1
            or (list_item and inside_val and inside_val not in ("flow", "flow-root"))
        ):
            return None
        if inside_val in ("flex", "grid"):
            return "flex_grid"
        if not list_item and outside == 1 and "inline" in words and inside_val == "flow":
            return "inline"
        if not list_item and inside_val == "ruby":
            return "no_cv"
        return "box"
    return None


def _eval_static_display_block_level(tokens: list[_CSS_Tok]) -> bool | str | None:
    if _eval_static_display_tokens(tokens) is None:
        return None
    words = [_ascii_lower(val) for _, val in tokens]
    if len(words) == 1:
        word = words[0]
        if word == "inherit":
            return "inherit"
        if word in ("revert", "revert-layer"):
            return "revert"
        if word in _CSS_DISPLAY_BLOCK_LEVEL_SINGLE:
            return True
        if word in _CSS_DISPLAY_INLINE_LEVEL_SINGLE:
            return False
        return None
    if "inline" in words:
        return False
    if "block" in words:
        return True
    return "ruby" not in words


def _eval_static_visibility_tokens(tokens: list[_CSS_Tok]) -> str | None:
    if len(tokens) != 1 or tokens[0][0] != "ident":
        return None
    word = _ascii_lower(tokens[0][1])
    if word in _CSS_HIDDEN_VISIBILITY_VALUES:
        return "hidden"
    if word in _CSS_VISIBLE_VISIBILITY_VALUES:
        return "visible"
    if word in _CSS_INHERIT_VISIBILITY_VALUES:
        return "inherit"
    return None


def _eval_static_content_visibility_tokens(tokens: list[_CSS_Tok]) -> str | None:
    if len(tokens) != 1 or tokens[0][0] != "ident":
        return None
    word = _ascii_lower(tokens[0][1])
    if word == "hidden":
        return "hidden"
    if word in ("visible", "auto", "initial", "unset"):
        return "visible"
    if word == "inherit":
        return "inherit"
    if word in ("revert", "revert-layer"):
        return "revert"
    return None


def _eval_static_position_tokens(tokens: list[_CSS_Tok]) -> str | None:
    if len(tokens) != 1 or tokens[0][0] != "ident":
        return None
    word = _ascii_lower(tokens[0][1])
    if word in _CSS_POS_ABS_VALUES:
        return "abs"
    if word in _CSS_POS_NORM_VALUES:
        return "norm"
    if word == "inherit":
        return "inherit"
    if word in ("revert", "revert-layer"):
        return "revert"
    return None


def _eval_static_float_tokens(tokens: list[_CSS_Tok]) -> str | None:
    if len(tokens) != 1 or tokens[0][0] != "ident":
        return None
    word = _ascii_lower(tokens[0][1])
    if word in _CSS_FLOAT_VALUES:
        return "floated"
    if word in _CSS_FLOAT_NORM_VALUES:
        return "norm"
    if word == "inherit":
        return "inherit"
    return None


def _is_inherit_keyword_tokens(tokens: list[_CSS_Tok]) -> bool:
    return len(tokens) == 1 and tokens[0][0] == "ident" and _ascii_lower(tokens[0][1]) == "inherit"


def _is_revert_keyword_tokens(tokens: list[_CSS_Tok]) -> bool:
    return (
        len(tokens) == 1
        and tokens[0][0] == "ident"
        and _ascii_lower(tokens[0][1]) in ("revert", "revert-layer")
    )


def _resolve_css_vars_in_tokens(
    tokens: list[_CSS_Tok],
    lookup_var_fn: Any,
    *,
    max_tokens: int = 64,
) -> list[_CSS_Tok] | None:
    closing = {"(": ")", "[": "]", "{": "}"}
    out: list[_CSS_Tok] = []
    # Frame: [is_var, state, close_delim]
    #   non-var: is_var=False, state=1 (active) or 4 (skip)
    #   var: is_var=True, state=0 (expect name), 1 (resolved; skip fallback),
    #        2 (active fallback), 3 (unresolved; need comma), 4 (inactive skip)
    frames: list[list[Any]] = []
    for tok in tokens:
        kind, val = tok
        cur_active = not frames or frames[-1][1] in (1, 2)
        if frames and frames[-1][0] and frames[-1][1] == 0:
            resolved = lookup_var_fn(val)
            if resolved is not None:
                if len(out) + len(resolved) > max_tokens:
                    return None
                out.extend(resolved)
                frames[-1][1] = 1
            else:
                frames[-1][1] = 3
            continue
        if kind == "delim" and val == "," and frames and frames[-1][0] and frames[-1][1] in (1, 3):
            frames[-1][1] = 2 if frames[-1][1] == 3 else 4
            continue
        if kind == "func" and _ascii_lower(val) == "var":
            frames.append([True, 0 if cur_active else 4, ")"])
            continue
        if kind == "func" or (kind == "delim" and val in "([{"):
            close_delim = ")" if kind == "func" else closing[val]
            if cur_active:
                if len(out) >= max_tokens:
                    return None
                out.append(tok)
                frames.append([False, 1, close_delim])
            else:
                frames.append([False, 4, close_delim])
            continue
        if kind == "delim" and val in ")]}":
            if not frames:
                return None
            frame = frames.pop()
            if frame[0]:
                if frame[1] == 3:
                    return None
            elif frame[1] == 1:
                if len(out) >= max_tokens:
                    return None
                out.append(tok)
            continue
        if cur_active:
            if len(out) >= max_tokens:
                return None
            out.append(tok)
    while frames:
        frame = frames.pop()
        if frame[0]:
            if frame[1] in (0, 3):
                return None
        elif frame[1] == 1:
            if len(out) >= max_tokens:
                return None
            out.append(("delim", frame[2]))
    return out


def _tarjan_sccs_iterative(nodes: list[str], deps: Mapping[str, tuple[str, ...]]) -> list[list[str]]:
    """Return SCCs in reverse topological (dependency-first) order without recursion."""
    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    on_stack: set[str] = set()
    tj_stack: list[str] = []
    sccs: list[list[str]] = []
    call_stack: list[list[Any]] = []
    for root in nodes:
        if root in indices:
            continue
        indices[root] = lowlink[root] = index_counter
        index_counter += 1
        tj_stack.append(root)
        on_stack.add(root)
        call_stack.append([root, 0])
        while call_stack:
            frame = call_stack[-1]
            u: str = frame[0]
            di: int = frame[1]
            u_deps = deps[u]
            if di < len(u_deps):
                frame[1] = di + 1
                v = u_deps[di]
                if v not in indices:
                    indices[v] = lowlink[v] = index_counter
                    index_counter += 1
                    tj_stack.append(v)
                    on_stack.add(v)
                    call_stack.append([v, 0])
                elif v in on_stack and indices[v] < lowlink[u]:
                    lowlink[u] = indices[v]
                continue
            call_stack.pop()
            if call_stack:
                parent = call_stack[-1][0]
                lowlink[parent] = min(lowlink[parent], lowlink[u])
            if lowlink[u] == indices[u]:
                comp: list[str] = []
                while True:
                    w = tj_stack.pop()
                    on_stack.remove(w)
                    comp.append(w)
                    if w == u:
                        break
                sccs.append(comp)
    return sccs


def _split_css_token_declarations(tokens: list[_CSS_Tok]) -> list[list[_CSS_Tok]]:
    closing = {"(": ")", "[": "]", "{": "}"}
    decls: list[list[_CSS_Tok]] = []
    cur: list[_CSS_Tok] = []
    closing_stack: list[str] = []
    for tok in tokens:
        kind, val = tok
        if kind == "func":
            closing_stack.append(")")
        elif kind == "delim" and val in "([{":
            closing_stack.append(closing[val])
        elif kind == "delim" and val in ")]}":
            if closing_stack and val == closing_stack[-1]:
                closing_stack.pop()
        elif kind == "delim" and val == ";" and not closing_stack:
            decls.append(cur)
            cur = []
            continue
        cur.append(tok)
    if cur:
        decls.append(cur)
    return decls


def _parse_inline_style_state(
    style_val: str,
    parent_state: _CSS_ElemState,
    *,
    ua_display: str,
    ua_cv_hidden: bool,
    ua_pos_abs: bool = False,
    ua_block_level: bool = True,
) -> tuple[str, bool, bool, str | None, _CSS_CustomProps, bool, bool]:
    closing = {"(": ")", "[": "]", "{": "}"}
    tokens = _tokenize_css(style_val)
    local_custom: dict[str, tuple[list[_CSS_Tok], bool]] = {}
    win_display: tuple[str, list[_CSS_Tok], bool, bool] | None = None
    win_vis: tuple[str, list[_CSS_Tok], bool, bool] | None = None
    win_cv: tuple[str, list[_CSS_Tok], bool, bool] | None = None
    win_pos: tuple[str, list[_CSS_Tok], bool, bool] | None = None
    win_float: tuple[str, list[_CSS_Tok], bool, bool] | None = None

    for decl in _split_css_token_declarations(tokens):
        if len(decl) < 2 or decl[0][0] != "ident" or decl[1] != ("delim", ":"):
            continue
        prop_name = decl[0][1]
        val_tokens = decl[2:]

        closing_stack: list[str] = []
        bang_idx = -1
        for idx, (kind, val) in enumerate(val_tokens):
            if kind == "func":
                closing_stack.append(")")
            elif kind == "delim" and val in "([{":
                closing_stack.append(closing[val])
            elif kind == "delim" and val in ")]}":
                if closing_stack and val == closing_stack[-1]:
                    closing_stack.pop()
            elif kind == "delim" and val == "!" and not closing_stack:
                bang_idx = idx
                break
        is_important = False
        if bang_idx != -1:
            prio_tokens = val_tokens[bang_idx + 1 :]
            if (
                len(prio_tokens) != 1
                or prio_tokens[0][0] != "ident"
                or _ascii_lower(prio_tokens[0][1]) != "important"
            ):
                continue
            is_important = True
            val_tokens = val_tokens[:bang_idx]

        if prop_name.startswith("--"):
            ok, _ = _validate_css_decl_value_tokens(val_tokens)
            if not ok:
                continue
            existing = local_custom.get(prop_name)
            if existing is None or is_important or not existing[1]:
                local_custom[prop_name] = (val_tokens, is_important)
            continue

        prop_l = _ascii_lower(prop_name)
        if prop_l not in ("display", "visibility", "content-visibility", "position", "float", "all") or not val_tokens:
            continue
        ok, has_var = _validate_css_decl_value_tokens(val_tokens)
        if not ok:
            continue
        if not has_var:
            if prop_l == "all":
                if (
                    len(val_tokens) != 1
                    or val_tokens[0][0] != "ident"
                    or _ascii_lower(val_tokens[0][1]) not in _CSS_WIDE_KEYWORDS
                ):
                    continue
            elif prop_l == "display":
                if _eval_static_display_tokens(val_tokens) is None:
                    continue
            elif prop_l == "content-visibility":
                if _eval_static_content_visibility_tokens(val_tokens) is None:
                    continue
            elif prop_l == "position":
                if _eval_static_position_tokens(val_tokens) is None:
                    continue
            elif prop_l == "float":
                if _eval_static_float_tokens(val_tokens) is None:
                    continue
            elif _eval_static_visibility_tokens(val_tokens) is None:
                continue

        if prop_l in ("display", "all") and (
            win_display is None or is_important or not win_display[2]
        ):
            win_display = (prop_l, val_tokens, is_important, has_var)
        if prop_l in ("visibility", "all") and (
            win_vis is None or is_important or not win_vis[2]
        ):
            win_vis = (prop_l, val_tokens, is_important, has_var)
        if prop_l in ("content-visibility", "all") and (
            win_cv is None or is_important or not win_cv[2]
        ):
            win_cv = (prop_l, val_tokens, is_important, has_var)
        if prop_l in ("position", "all") and (
            win_pos is None or is_important or not win_pos[2]
        ):
            win_pos = (prop_l, val_tokens, is_important, has_var)
        if prop_l in ("float", "all") and (
            win_float is None or is_important or not win_float[2]
        ):
            win_float = (prop_l, val_tokens, is_important, has_var)

    parent_custom_props = parent_state.custom_props
    if local_custom:
        el_custom_props: dict[str, tuple[_CSS_Tok, ...] | None] = dict(parent_custom_props)
        deps: dict[str, tuple[str, ...]] = {}
        for cname, (raw_toks, _) in local_custom.items():
            if len(raw_toks) == 1 and raw_toks[0][0] == "ident":
                kw = _ascii_lower(raw_toks[0][1])
                if kw == "initial" or kw in _CSS_INHERIT_LIKE_KEYWORDS:
                    deps[cname] = ()
                    continue
            refs: list[str] = []
            seen_refs: set[str] = set()
            for idx in range(len(raw_toks) - 1):
                t_kind, t_val = raw_toks[idx]
                if t_kind == "func" and _ascii_lower(t_val) == "var":
                    n_kind, n_val = raw_toks[idx + 1]
                    if n_kind == "ident" and n_val in local_custom and n_val not in seen_refs:
                        seen_refs.add(n_val)
                        refs.append(n_val)
            deps[cname] = tuple(refs)

        for scc in _tarjan_sccs_iterative(list(local_custom), deps):
            if len(scc) > 1 or scc[0] in deps[scc[0]]:
                for u in scc:
                    el_custom_props[u] = None
                continue
            u = scc[0]
            raw_toks = local_custom[u][0]
            if len(raw_toks) == 1 and raw_toks[0][0] == "ident":
                kw = _ascii_lower(raw_toks[0][1])
                if kw == "initial":
                    el_custom_props[u] = None
                    continue
                if kw in _CSS_INHERIT_LIKE_KEYWORDS:
                    el_custom_props[u] = parent_custom_props.get(u)
                    continue
            sub = _resolve_css_vars_in_tokens(raw_toks, el_custom_props.get)
            el_custom_props[u] = None if sub is None else tuple(sub)
    else:
        el_custom_props = parent_custom_props  # type: ignore[assignment]

    display_kind = ua_display
    block_level = ua_block_level
    if win_display is not None:
        src_prop, w_toks, _, w_has_var = win_display
        resolved_toks = _resolve_css_vars_in_tokens(w_toks, el_custom_props.get) if w_has_var else w_toks
        if resolved_toks is None:
            display_kind = "inline"
            block_level = False
        elif src_prop == "all":
            if _is_revert_keyword_tokens(resolved_toks):
                display_kind = ua_display
                block_level = ua_block_level
            elif _is_inherit_keyword_tokens(resolved_toks):
                display_kind = parent_state.display
                block_level = parent_state.block_level
            else:
                display_kind = "inline"
                block_level = False
        else:
            d_st = _eval_static_display_tokens(resolved_toks)
            bl_st = _eval_static_display_block_level(resolved_toks)
            if d_st == "revert":
                display_kind = ua_display
                block_level = ua_block_level
            elif d_st == "inherit":
                display_kind = parent_state.display
                block_level = parent_state.block_level
            elif d_st is None or bl_st is None:
                display_kind = "inline"
                block_level = False
            else:
                display_kind = d_st
                block_level = bool(bl_st)

    cv_hidden = ua_cv_hidden
    if win_cv is not None:
        src_prop, w_toks, _, w_has_var = win_cv
        resolved_toks = _resolve_css_vars_in_tokens(w_toks, el_custom_props.get) if w_has_var else w_toks
        if resolved_toks is None:
            cv_hidden = False
        elif src_prop == "all":
            if _is_revert_keyword_tokens(resolved_toks):
                cv_hidden = ua_cv_hidden
            elif _is_inherit_keyword_tokens(resolved_toks):
                cv_hidden = parent_state.cv_hidden
            else:
                cv_hidden = False
        else:
            cv_st = _eval_static_content_visibility_tokens(resolved_toks)
            if cv_st == "hidden":
                cv_hidden = True
            elif cv_st == "inherit":
                cv_hidden = parent_state.cv_hidden
            elif cv_st == "revert":
                cv_hidden = ua_cv_hidden
            else:
                cv_hidden = False

    pos_abs = ua_pos_abs
    if win_pos is not None:
        src_prop, w_toks, _, w_has_var = win_pos
        resolved_toks = _resolve_css_vars_in_tokens(w_toks, el_custom_props.get) if w_has_var else w_toks
        if resolved_toks is None:
            pos_abs = False
        elif src_prop == "all":
            if _is_revert_keyword_tokens(resolved_toks):
                pos_abs = ua_pos_abs
            elif _is_inherit_keyword_tokens(resolved_toks):
                pos_abs = parent_state.pos_abs
            else:
                pos_abs = False
        else:
            p_st = _eval_static_position_tokens(resolved_toks)
            if p_st == "abs":
                pos_abs = True
            elif p_st == "inherit":
                pos_abs = parent_state.pos_abs
            elif p_st == "revert":
                pos_abs = ua_pos_abs
            else:
                pos_abs = False

    floated = False
    if win_float is not None:
        src_prop, w_toks, _, w_has_var = win_float
        resolved_toks = _resolve_css_vars_in_tokens(w_toks, el_custom_props.get) if w_has_var else w_toks
        if resolved_toks is not None:
            if src_prop == "all":
                floated = parent_state.floated if _is_inherit_keyword_tokens(resolved_toks) else False
            else:
                f_st = _eval_static_float_tokens(resolved_toks)
                if f_st == "floated":
                    floated = True
                elif f_st == "inherit":
                    floated = parent_state.floated

    vis_state: str | None = None
    if win_vis is not None:
        src_prop, w_toks, _, w_has_var = win_vis
        resolved_toks = _resolve_css_vars_in_tokens(w_toks, el_custom_props.get) if w_has_var else w_toks
        if resolved_toks is None:
            vis_state = "inherit"
        elif src_prop == "all":
            if (
                len(resolved_toks) == 1
                and resolved_toks[0][0] == "ident"
                and _ascii_lower(resolved_toks[0][1]) == "initial"
            ):
                vis_state = "visible"
            else:
                vis_state = "inherit"
        else:
            vis_state = _eval_static_visibility_tokens(resolved_toks) or "inherit"

    return (display_kind, block_level, cv_hidden, vis_state, el_custom_props, pos_abs, floated)


def _parse_inline_style(
    style_val: str,
    parent_custom_props: _CSS_CustomProps,
) -> tuple[bool, str | None, _CSS_CustomProps]:
    parent_state = _CSS_ElemState(custom_props=parent_custom_props)
    d_kind, _, cv_hidden, vis_state, el_custom_props, pos_abs, floated = _parse_inline_style_state(
        style_val,
        parent_state,
        ua_display="box",
        ua_cv_hidden=False,
    )
    if d_kind in ("inline", "no_cv") and (pos_abs or floated):
        d_kind = "box"
    cv_applies = d_kind in ("box", "flex_grid")
    return ((d_kind == "none") or (cv_hidden and cv_applies), vis_state, el_custom_props)


def _classify_element_visibility(
    tag_l: str,
    attr_map: Mapping[str, str],
    parent_state: _CSS_ElemState,
    *,
    is_root: bool = False,
) -> tuple[bool, _CSS_ElemState]:
    if _ascii_lower(attr_map.get("aria-hidden", "").strip(_ASCII_WS)) == "true":
        return (True, _HIDDEN_ELEM_STATE)
    if tag_l == "input" and _ascii_lower(attr_map.get("type", "")) == "hidden":
        return (True, _HIDDEN_ELEM_STATE)
    has_hidden_attr = "hidden" in attr_map
    is_until_found = has_hidden_attr and _ascii_lower(attr_map["hidden"]) == "until-found"
    ua_display_none = (
        (has_hidden_attr and not is_until_found)
        or ("popover" in attr_map)
        or (tag_l == "datalist")
        or (tag_l == "rp")
        or (tag_l == "dialog" and "open" not in attr_map)
    )
    if ua_display_none:
        ua_display = "none"
    elif tag_l in _HTML_UA_BOX_DISPLAY_TAGS:
        ua_display = "box"
    elif tag_l in _HTML_UA_NO_CV_DISPLAY_TAGS:
        ua_display = "no_cv"
    else:
        ua_display = "inline"
    ua_cv_hidden = is_until_found
    ua_pos_abs = (tag_l == "dialog") or ("popover" in attr_map)
    ua_block_level = (not ua_display_none) and (tag_l in _HTML_UA_BLOCK_LEVEL_TAGS)
    style_val = attr_map.get("style", "")
    if style_val:
        display_kind, block_level, cv_hidden, vis_state, el_custom_props, pos_abs, floated = (
            _parse_inline_style_state(
                style_val,
                parent_state,
                ua_display=ua_display,
                ua_cv_hidden=ua_cv_hidden,
                ua_pos_abs=ua_pos_abs,
                ua_block_level=ua_block_level,
            )
        )
    else:
        display_kind = ua_display
        block_level = ua_block_level
        cv_hidden = ua_cv_hidden
        vis_state = None
        el_custom_props = parent_state.custom_props
        pos_abs = ua_pos_abs
        floated = False

    if pos_abs:
        floated = False

    effective_float = (
        floated
        and not is_root
        and not parent_state.box_parent_is_flex_grid
        and display_kind not in ("none", "contents")
    )

    is_replaced = tag_l in _CSS_CONTENTS_AS_NONE_TAGS
    if (
        (is_root and display_kind in ("inline", "no_cv", "contents"))
        or (
            display_kind in ("inline", "no_cv")
            and (parent_state.box_parent_is_flex_grid or pos_abs or effective_float)
        )
    ):
        display_kind = "box"

    if display_kind in ("none", "contents"):
        block_level = False
        explicit_block_level = False
    else:
        explicit_block_level = bool(block_level or is_root or pos_abs or effective_float)
        if is_root or parent_state.box_parent_is_flex_grid or pos_abs or effective_float:
            block_level = True

    display_none = (display_kind == "none") or (display_kind == "contents" and is_replaced)
    cv_applies = (display_kind in ("box", "flex_grid")) or (display_kind == "inline" and is_replaced)
    subtree_hidden = display_none or (cv_hidden and cv_applies)
    if vis_state == "hidden":
        el_vis_hidden = True
    elif vis_state == "visible":
        el_vis_hidden = False
    else:
        el_vis_hidden = parent_state.vis_hidden
    next_box_parent_is_flex_grid = (
        parent_state.box_parent_is_flex_grid if display_kind == "contents" else (display_kind == "flex_grid")
    )
    el_editable = _resolve_contenteditable(attr_map, parent_state.editable)
    el_state = _CSS_ElemState(
        vis_hidden=el_vis_hidden,
        custom_props=el_custom_props,
        editable=el_editable,
        display=display_kind,
        cv_hidden=cv_hidden,
        box_parent_is_flex_grid=next_box_parent_is_flex_grid,
        pos_abs=pos_abs,
        floated=floated,
        effective_float=effective_float,
        block_level=block_level,
        explicit_block_level=explicit_block_level,
    )
    return (subtree_hidden, el_state)


def _resolve_preview_codec(label: str, *, is_html: bool) -> str | None:
    cleaned = label.strip(_ASCII_WS).lower()
    if not cleaned or not cleaned.isascii():
        return None
    if cleaned not in _EXTRA_VALID_CHARSET_LABELS and not _VALID_CHARSET_LABEL_RE.fullmatch(cleaned):
        return None
    if is_html and cleaned in _HTML_LATIN1_ALIASES:
        return "cp1252"
    try:
        info = codecs.lookup(cleaned)
    except (LookupError, ValueError):
        return None
    if not getattr(info, "_is_text_encoding", True):
        return None
    if cleaned.replace("-", "_") in _NON_WEB_CODECS or info.name.replace("-", "_") in _NON_WEB_CODECS:
        return None
    if is_html and info.name == "iso8859-1":
        return "cp1252"
    return info.name


def _is_xml_content_type(content_type: str) -> bool:
    if not content_type:
        return False
    mime = content_type.split(";", 1)[0].strip(_ASCII_WS).lower()
    return mime in _XML_MIME_TYPES or mime.endswith("+xml")


def _has_xml_decl_prefix(body: bytes) -> bool:
    head = body[:_META_SNIFF_BYTES]
    if not head.startswith(b"<?xml"):
        return False
    decl_end = head.find(b"?>", 5)
    return decl_end != -1 and _XML_DECL_STRICT_RE.fullmatch(head[: decl_end + 2]) is not None


def _match_wide_xml_decl_prefix(body: bytes) -> tuple[str, int] | None:
    n = len(body)
    for prefix, wide_enc, step in _XML_WIDE_PREFIXES:
        plen = len(prefix)
        if not body.startswith(prefix) or n < plen + step:
            continue
        pad = b"\x00" * (step - 1)
        if wide_enc.endswith("-be"):
            if body[plen : plen + step - 1] == pad and body[plen + step - 1] in _WIDE_MARKUP_WS:
                return (wide_enc, step)
        elif body[plen] in _WIDE_MARKUP_WS and body[plen + 1 : plen + step] == pad:
            return (wide_enc, step)
    return None


def _detect_bomless_wide_xml_encoding(body: bytes) -> str | None:
    matched = _match_wide_xml_decl_prefix(body)
    return matched[0] if matched is not None else None


def _is_xml_name_start_char(ch: str) -> bool:
    if len(ch) != 1:
        return False
    cp = ord(ch)
    if cp < 0x80:
        return ch in (":", "_") or (0x41 <= cp <= 0x5A) or (0x61 <= cp <= 0x7A)
    return (
        (0xC0 <= cp <= 0xD6)
        or (0xD8 <= cp <= 0xF6)
        or (0xF8 <= cp <= 0x2FF)
        or (0x370 <= cp <= 0x37D)
        or (0x37F <= cp <= 0x1FFF)
        or (0x200C <= cp <= 0x200D)
        or (0x2070 <= cp <= 0x218F)
        or (0x2C00 <= cp <= 0x2FEF)
        or (0x3001 <= cp <= 0xD7FF)
        or (0xF900 <= cp <= 0xFDCF)
        or (0xFDF0 <= cp <= 0xFFFD)
        or (0x10000 <= cp <= 0xEFFFF)
    )


def _detect_bomless_wide_markup_encoding(body: bytes) -> str | None:
    xml_enc = _detect_bomless_wide_xml_encoding(body)
    if xml_enc is not None:
        return xml_enc
    n = len(body)
    for wide_enc, step, is_be, ws_re in _WIDE_MARKUP_FORMATS:
        pad = b"\x00" * (step - 1)
        ws_match = ws_re.match(body)
        pos = ws_match.end() if ws_match is not None else 0
        if pos + 2 * step > n:
            continue
        if is_be:
            is_lt = body[pos : pos + step - 1] == pad and body[pos + step - 1] == 0x3C
        else:
            is_lt = body[pos] == 0x3C and body[pos + 1 : pos + step] == pad
        if not is_lt:
            continue
        next_pos = pos + step
        if step == 4:
            char_bytes = body[next_pos : next_pos + 4]
        else:
            cu = int.from_bytes(body[next_pos : next_pos + 2], "big" if is_be else "little")
            if 0xD800 <= cu <= 0xDBFF:
                if next_pos + 4 > n:
                    continue
                char_bytes = body[next_pos : next_pos + 4]
            else:
                char_bytes = body[next_pos : next_pos + 2]
        try:
            ch = char_bytes.decode(wide_enc, errors="strict")
        except UnicodeDecodeError:
            continue
        if len(ch) == 1 and (ch in ("!", "?") or _is_xml_name_start_char(ch)):
            return wide_enc
    return None


def _detect_wide_xml_decl_codec(body: bytes) -> str | None:
    matched = _match_wide_xml_decl_prefix(body)
    if matched is None:
        return None
    wide_enc, step = matched
    raw_head = body[: _META_SNIFF_BYTES * step]
    rem = len(raw_head) % step
    if rem:
        raw_head = raw_head[:-rem]
    head_str = raw_head.decode(wide_enc, errors="replace")
    decl_end = head_str.find("?>", 5)
    if decl_end == -1:
        return None
    decl_str = head_str[: decl_end + 2]
    if not decl_str.isascii():
        return None
    match = _XML_DECL_STRICT_RE.fullmatch(decl_str.encode("ascii"))
    if match is None:
        return None
    raw_enc = match.group(1) or match.group(2)
    if raw_enc is not None:
        decl_codec = _resolve_preview_codec(raw_enc.decode("ascii"), is_html=False)
        family = "utf-32" if wide_enc.startswith("utf-32") else "utf-16"
        if decl_codec not in (wide_enc, family):
            return None
    return wide_enc


def _extract_xml_decl_encoding(body: bytes) -> str | None:
    head = body[:_META_SNIFF_BYTES]
    if not head.startswith(b"<?xml"):
        return None
    decl_end = head.find(b"?>", 5)
    if decl_end == -1:
        return None
    match = _XML_DECL_STRICT_RE.fullmatch(head[: decl_end + 2])
    if match is None:
        return None
    raw_enc = match.group(1) or match.group(2)
    return raw_enc.decode("ascii") if raw_enc else None


def _refine_bomless_wide_http_codec(codec: str, body: bytes) -> str:
    if codec not in ("utf-16", "utf-32"):
        return codec
    wide_decl = _detect_wide_xml_decl_codec(body)
    if wide_decl is not None and wide_decl.startswith(f"{codec}-"):
        return wide_decl
    if codec == "utf-16" and len(body) >= 2:
        if body[0] == 0 and 0x09 <= body[1] <= 0x7E:
            return "utf-16-be"
        if 0x09 <= body[0] <= 0x7E and body[1] == 0:
            return "utf-16-le"
    elif codec == "utf-32" and len(body) >= 4:
        if body[:3] == b"\x00\x00\x00" and 0x09 <= body[3] <= 0x7E:
            return "utf-32-be"
        if 0x09 <= body[0] <= 0x7E and body[1:4] == b"\x00\x00\x00":
            return "utf-32-le"
    return codec


def _extract_media_type_charsets(value: str, *, require_media_type: bool) -> list[str]:
    """Extract charset parameter values outside quoted strings (RFC 9110)."""
    if not value:
        return []
    n = len(value)
    i = 0
    if require_media_type:
        while i < n and value[i] != ";":
            i += 1
        if i >= n:
            return []
        i += 1

    charsets: list[str] = []
    while i < n:
        while i < n and value[i] in _ASCII_WS:
            i += 1
        if i >= n:
            break
        if value[i] == ";":
            i += 1
            continue
        name_start = i
        while i < n and value[i] not in "=;" and value[i] not in _ASCII_WS:
            i += 1
        param_name = value[name_start:i].lower()
        while i < n and value[i] in _ASCII_WS:
            i += 1
        if i >= n:
            break
        if value[i] == ";":
            i += 1
            continue
        if value[i] != "=":
            while i < n and value[i] != ";":
                if value[i] in ('"', "'"):
                    q = value[i]
                    i += 1
                    while i < n and value[i] != q:
                        if q == '"' and value[i] == "\\" and i + 1 < n:
                            i += 2
                        else:
                            i += 1
                    if i < n:
                        i += 1
                else:
                    i += 1
            continue

        i += 1
        while i < n and value[i] in _ASCII_WS:
            i += 1
        if i >= n:
            break

        param_val = ""
        end_chars = ";," if require_media_type else ";"
        if value[i] == '"' or (not require_media_type and value[i] == "'"):
            quote = value[i]
            i += 1
            chars: list[str] = []
            closed = False
            while i < n:
                ch = value[i]
                if quote == '"' and ch == "\\" and i + 1 < n:
                    chars.append(value[i + 1])
                    i += 2
                    continue
                if ch == quote:
                    i += 1
                    closed = True
                    break
                chars.append(ch)
                i += 1
            if closed and param_name == "charset":
                param_val = "".join(chars)
        else:
            val_start = i
            while i < n and value[i] not in end_chars and value[i] not in _ASCII_WS:
                i += 1
            if param_name == "charset":
                param_val = value[val_start:i]

        trailing_bad = False
        while i < n and value[i] not in end_chars:
            if value[i] not in _ASCII_WS:
                trailing_bad = True
            i += 1
        if trailing_bad:
            param_val = ""

        if param_name == "charset" and param_val:
            charsets.append(param_val)
        if i < n and value[i] == ",":
            i += 1
            while i < n and value[i] != ";":
                i += 1
            if i < n and value[i] == ";":
                i += 1
        elif i < n and value[i] == ";":
            i += 1

    return charsets


def _extract_preview_meta_charsets(preview: bytes) -> list[str]:
    head_bytes = preview[:_META_SNIFF_BYTES]
    if not head_bytes or b"meta" not in head_bytes.lower():
        return []
    head = head_bytes.decode("latin1")
    try:
        import markupever
        from markupever import dom as _me_dom
    except ImportError:
        return []

    dom = markupever.parse(
        _LONE_SURROGATE_RE.sub("\ufffd", head),
        markupever.HtmlOptions(scripting_enabled=True),
    )
    candidates: list[str] = []
    stack: list[_me_dom.Node] = [dom.root()]
    while stack:
        node = stack.pop()
        if isinstance(node, _me_dom.Element) and node.name.ns == _XHTML_NS:
            local = node.name.local.lower()
            if local in {"template", "noscript"}:
                continue
            if local == "meta":
                attrs = {k.local.lower(): v for k, v in node.attrs.items() if not k.ns}
                charset_val = attrs.get("charset", "").strip(_ASCII_WS)
                if charset_val:
                    candidates.append(charset_val)
                elif attrs.get("http-equiv", "").strip(_ASCII_WS).lower() == "content-type":
                    content_val = attrs.get("content", "")
                    if content_val:
                        candidates.extend(
                            _extract_media_type_charsets(content_val, require_media_type=False)
                        )
        children = [child for child in node.children() if isinstance(child, _me_dom.Element)]
        if children:
            stack.extend(reversed(children))
    return candidates


def _trim_incomplete_utf8_tail(data: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return data
    i = n - 1
    while i >= max(0, n - 4) and (data[i] & 0xC0) == 0x80:
        i -= 1
    if i < 0:
        return data
    lead = data[i]
    if 0xF0 <= lead <= 0xF4:
        expected = 4
    elif 0xE0 <= lead <= 0xEF:
        expected = 3
    elif 0xC2 <= lead <= 0xDF:
        expected = 2
    else:
        return data
    return data[:i] if (n - i) < expected else data


def _try_decode_preview(preview: bytes, codec: str, *, truncated: bool) -> str | None:
    try:
        return preview.decode(codec, errors="replace" if truncated else "strict")
    except (UnicodeError, LookupError, ValueError):
        return None


def _decode_preview_bytes(
    preview: bytes,
    hdrs: Mapping[str, str],
    *,
    truncated: bool,
    ascii_markers_only: bool = False,
) -> str:
    # 1. BOM detection (UTF-32 before UTF-16).
    for bom, encoding in _PREVIEW_BOMS:
        if preview.startswith(bom):
            payload = preview[len(bom) :]
            decoded = _try_decode_preview(payload, encoding, truncated=truncated)
            if decoded is not None:
                return decoded
            return payload.decode(encoding, errors="replace")

    content_type = normalize_content_type_values([hdrs.get("content-type", "")])
    mime = content_type.split(";", 1)[0].strip(_ASCII_WS).lower()
    is_xml = _is_xml_content_type(content_type)
    is_html = (not mime) or mime in _HTTP_200_HTML_MIMES

    # 2. HTTP header charset parameters (outside quoted strings).
    for header_charset in _extract_media_type_charsets(content_type, require_media_type=True):
        codec = _resolve_preview_codec(header_charset, is_html=is_html)
        if not codec:
            continue
        codec = _refine_bomless_wide_http_codec(codec, preview)
        decoded = _try_decode_preview(preview, codec, truncated=truncated)
        if decoded is not None:
            return decoded

    # 3a. BOM-less wide XML declaration.
    wide_codec = _detect_wide_xml_decl_codec(preview)
    if wide_codec is not None:
        decoded = _try_decode_preview(preview, wide_codec, truncated=truncated)
        if decoded is not None:
            return decoded

    # 3b. BOM-less wide markup without <?xml declaration.
    if (
        wide_codec is None
        and _detect_bomless_wide_xml_encoding(preview) is None
        and (is_html or is_xml)
    ):
        wide_markup_codec = _detect_bomless_wide_markup_encoding(preview)
        if wide_markup_codec is not None:
            decoded = _try_decode_preview(preview, wide_markup_codec, truncated=truncated)
            if decoded is not None:
                return decoded

    if ascii_markers_only:
        return preview.decode("utf-8", errors="replace")

    # 3c. ASCII XML declaration.
    if is_html or is_xml or _has_xml_decl_prefix(preview):
        xml_charset = _extract_xml_decl_encoding(preview)
        if xml_charset:
            codec = _resolve_preview_codec(xml_charset, is_html=(is_html and not is_xml))
            if codec and codec not in _NON_ASCII_COMPATIBLE_META_CODECS:
                decoded = _try_decode_preview(preview, codec, truncated=truncated)
                if decoded is not None:
                    return decoded

    # 4. HTML <meta> charset declarations (excluding comments and raw/inert tags).
    if is_html and preview:
        for meta_charset in _extract_preview_meta_charsets(preview):
            codec = _resolve_preview_codec(meta_charset, is_html=True)
            if not codec or codec in _NON_ASCII_COMPATIBLE_META_CODECS:
                continue
            decoded = _try_decode_preview(preview, codec, truncated=truncated)
            if decoded is not None:
                return decoded

    # 5. Strict UTF-8 fast-path (trim partial trailing codepoint when truncated).
    utf8_sample = _trim_incomplete_utf8_tail(preview) if truncated else preview
    try:
        utf8_sample.decode("utf-8")
    except UnicodeDecodeError:
        pass
    else:
        return preview.decode("utf-8", errors="replace" if truncated else "strict")

    # 6. Statistical fallback via lazy charset-normalizer (matches charset.py).
    try:
        from charset_normalizer import from_bytes
    except ImportError:
        from_bytes = None
    if from_bytes is not None:
        try:
            best = from_bytes(preview).best()
            if best is not None and best.encoding:
                codec = _resolve_preview_codec(best.encoding, is_html=is_html)
                if codec:
                    decoded = _try_decode_preview(preview, codec, truncated=truncated)
                    if decoded is not None:
                        return decoded
                    return preview.decode(codec, errors="replace")
        except (UnicodeError, LookupError, ValueError):
            pass

    # 7. Lossy UTF-8 replacement fallback.
    return preview.decode("utf-8", errors="replace")


def _normalize_framing_text(value: str) -> str:
    return " ".join(value.replace("\u2019", "'").replace("\u2018", "'").split()).lower()


def _clean_non_framing_blocks(blocks: Sequence[Sequence[tuple[str, str]]]) -> str:
    cleaned_parts: list[str] = []
    prev_was_verif_only = False
    for blk in blocks:
        if not blk:
            continue
        joined_seg = " ".join(seg for seg, _ in blk)
        joined_full = " ".join(full for _, full in blk)
        if _is_standalone_jam_segment(joined_seg, joined_full):
            prev_was_verif_only = True
            continue
        kept_subsegs = [
            seg for seg, full in blk if not _is_standalone_jam_segment(seg, full)
        ]
        block_norm = _normalize_framing_text(" ".join(kept_subsegs))
        if not block_norm:
            prev_was_verif_only = True
            continue
        if prev_was_verif_only and _STANDALONE_CONTINUATION_BLOCK_RE.fullmatch(block_norm):
            continue
        stripped = _FRAMING_CLAUSE_CLEAN_RE.sub(" ", block_norm)
        cleaned = " ".join(stripped.replace("\x00", " ").split())
        prev_was_verif_only = bool(
            _VERIFICATION_FRAMING_NO_JUST_A_MOMENT_RE.search(block_norm)
        ) and not _CONTENT_TOKEN_RE.search(cleaned)
        if cleaned:
            cleaned_parts.append(cleaned)
    return " ".join(cleaned_parts)


def _is_substantial_prose(
    clean_text: str,
    *,
    min_chars: int,
    min_tokens: int,
    min_cjk_chars: int,
) -> bool:
    if len(clean_text) >= min_chars and len(_CONTENT_TOKEN_RE.findall(clean_text)) >= min_tokens:
        return True
    return len(_CJK_SCRIPT_CHAR_RE.findall(clean_text)) >= min_cjk_chars


_NON_EDITABLE_METADATA_TAGS = frozenset({"head", "meta", "link", "base"})


def _resolve_contenteditable(attr_map: Mapping[str, str], parent_editable: bool) -> bool:
    if "contenteditable" not in attr_map:
        return parent_editable
    val = _ascii_lower(attr_map["contenteditable"])
    if val in {"", "true", "plaintext-only"}:
        return True
    if val == "false":
        return False
    return parent_editable


def _is_contenteditable(attr_map: Mapping[str, str]) -> bool:
    return _resolve_contenteditable(attr_map, False)


def _is_user_form_control(tag_l: str, attr_map: Mapping[str, str]) -> bool:
    if tag_l in _NON_EDITABLE_METADATA_TAGS:
        return False
    if tag_l in {"textarea", "select"}:
        return True
    if tag_l == "input":
        input_type = _ascii_lower(attr_map.get("type", "")) or "text"
        return input_type not in _NON_USER_FORM_INPUT_TYPES
    return _is_contenteditable(attr_map)


def _split_html_tokens(value: str) -> list[str]:
    return [tok for tok in _HTML_ASCII_WS_RE.split(value) if tok]


def _classify_script_attrs(attr_map: Mapping[str, str]) -> tuple[bool, bool, bool, str]:
    """Return ``(is_executable, is_module, has_src, external_src)`` per HTML spec."""
    is_module = False
    if "type" in attr_map:
        raw_type_attr = attr_map["type"]
        if raw_type_attr == "":
            is_exec = True
        else:
            norm_type = _ascii_lower(raw_type_attr.strip(_ASCII_WS))
            if norm_type == "module":
                is_exec = True
                is_module = True
            elif norm_type in _CLASSIC_JS_MIME_TYPES:
                is_exec = True
            else:
                is_exec = False
    elif "language" in attr_map:
        raw_lang_attr = attr_map["language"]
        is_exec = (raw_lang_attr == "") or (f"text/{_ascii_lower(raw_lang_attr)}" in _CLASSIC_JS_MIME_TYPES)
    else:
        is_exec = True
    if is_exec and not is_module and "nomodule" in attr_map:
        is_exec = False
    has_src = "src" in attr_map
    external_src = attr_map.get("src", "").strip(_WHATWG_URL_TRIM_CHARS) if (is_exec and has_src) else ""
    return (is_exec, is_module, has_src, external_src)


def _active_iframe_src(attr_map: Mapping[str, str]) -> str | None:
    """Return stripped active iframe ``src``, or ``None`` if overridden by ``srcdoc`` or absent."""
    if "srcdoc" in attr_map:
        return None
    return attr_map.get("src", "").strip(_WHATWG_URL_TRIM_CHARS) or None


def _is_standalone_just_a_moment(normalized_text: str) -> bool:
    return normalized_text.strip(" \t\r\n.!\u2026") == "just a moment"


def _is_standalone_jam_segment(seg_text: str, full_vis_text: str) -> bool:
    return _is_standalone_just_a_moment(
        _normalize_framing_text(full_vis_text)
    ) and _is_standalone_just_a_moment(
        _normalize_framing_text(seg_text.replace("\x00", " "))
    )


def _has_framing_segments(segments: Sequence[tuple[str, str]]) -> bool:
    if any(_is_standalone_jam_segment(seg, full_seg) for seg, full_seg in segments):
        return True
    joined_seg = " ".join(seg for seg, _ in segments)
    joined_full = " ".join(full for _, full in segments)
    if _is_standalone_jam_segment(joined_seg, joined_full):
        return True
    joined = _normalize_framing_text(joined_seg)
    return bool(_NON_JAM_INTERSTITIAL_FRAMING_RE.search(joined))


@dataclass
class _ParsedInterstitial:
    has_user_form: bool = False
    title_parts: list[str] = field(default_factory=list)
    visible_parts: list[str] = field(default_factory=list)
    body_blocks: list[list[tuple[str, str]]] = field(default_factory=list)
    article_blocks: list[list[tuple[str, str]]] = field(default_factory=list)
    script_srcs: list[str] = field(default_factory=list)
    script_texts: list[tuple[str, bool]] = field(default_factory=list)
    iframe_srcs: list[str] = field(default_factory=list)
    form_actions: list[str] = field(default_factory=list)
    form_ids: set[str] = field(default_factory=set)
    element_ids: set[str] = field(default_factory=set)
    strict_element_ids: set[str] = field(default_factory=set)
    element_classes: set[str] = field(default_factory=set)
    fragment_targets: set[str] = field(default_factory=set)

    @property
    def body_segments(self) -> list[tuple[str, str]]:
        return [seg for blk in self.body_blocks for seg in blk]

    @property
    def article_segments(self) -> list[tuple[str, str]]:
        return [seg for blk in self.article_blocks for seg in blk]


_BASE_SCAN_SKIP_TAGS = frozenset(
    {
        "svg",
        "math",
        "template",
        "noscript",
        "noembed",
        "noframes",
        "script",
        "style",
        "iframe",
        "textarea",
        "title",
    }
)
_DOC_BASE_SENTINEL = "https://tls-extract.invalid/__doc__"


def _load_ada_url() -> Any | None:
    try:
        import ada_url
    except ImportError:
        return None
    return ada_url


_WHATWG_PATH_ENCODE_CHARS = frozenset(' "#<>?^`{}')
_WHATWG_SPECIAL_QUERY_ENCODE_CHARS = frozenset(' "#\'<>')
_WHATWG_FRAGMENT_ENCODE_CHARS = frozenset(' "<>`')
_WHATWG_USERINFO_ENCODE_CHARS = _WHATWG_PATH_ENCODE_CHARS | frozenset("/: ;=@[\\]|".replace(" ", ""))
_DISALLOWED_HOST_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp", "Zs"})
_JOINING_D_RANGES = (
    (0x0620, 0x0620), (0x0626, 0x0626), (0x0628, 0x0628), (0x062A, 0x062E),
    (0x0633, 0x063F), (0x0641, 0x0647), (0x0649, 0x064A), (0x066E, 0x066F),
    (0x0679, 0x0687), (0x069A, 0x06BF), (0x06C1, 0x06C2), (0x06CC, 0x06CC),
    (0x06CE, 0x06CE), (0x06D0, 0x06D1), (0x06FA, 0x06FC), (0x06FF, 0x06FF),
    (0x0712, 0x0714), (0x071A, 0x071D), (0x071F, 0x0727), (0x0729, 0x0729),
    (0x072B, 0x072B), (0x072D, 0x072E), (0x074E, 0x0758), (0x075C, 0x076A),
    (0x076D, 0x0770), (0x0772, 0x0772), (0x0775, 0x0777), (0x077A, 0x077F),
    (0x07CA, 0x07EA), (0x0841, 0x0845), (0x0848, 0x0848), (0x084A, 0x0853),
    (0x0855, 0x0855), (0x0860, 0x0860), (0x0862, 0x0865), (0x0868, 0x0868),
    (0x0886, 0x0886), (0x0889, 0x088D), (0x088F, 0x088F), (0x08A0, 0x08A9),
    (0x08AF, 0x08B0), (0x08B3, 0x08B8), (0x08BA, 0x08C8), (0x1807, 0x1807),
    (0x1820, 0x1878), (0x1887, 0x18A8), (0x18AA, 0x18AA),
    (0xA840, 0xA871), (0x10AC0, 0x10AC4), (0x10AD3, 0x10AD6),
    (0x10AD8, 0x10ADC), (0x10ADE, 0x10AE0), (0x10AEB, 0x10AEE),
    (0x10B80, 0x10B80), (0x10B82, 0x10B82), (0x10B86, 0x10B88),
    (0x10B8A, 0x10B8B), (0x10B8D, 0x10B8D), (0x10B90, 0x10B90),
    (0x10BAD, 0x10BAE), (0x10D01, 0x10D21), (0x10D23, 0x10D23),
    (0x10F30, 0x10F32), (0x10F34, 0x10F44), (0x10F51, 0x10F53),
    (0x10F70, 0x10F73), (0x10F76, 0x10F81), (0x10FB0, 0x10FB0),
    (0x10FB2, 0x10FB3), (0x10FB8, 0x10FB8), (0x10FBB, 0x10FBC),
    (0x10FBE, 0x10FBF), (0x10FC1, 0x10FC1), (0x10FC4, 0x10FC4),
    (0x10FCA, 0x10FCA), (0x10EC3, 0x10EC4), (0x10EC6, 0x10EC7),
    (0x1E900, 0x1E943),
)
_JOINING_R_RANGES = (
    (0x0622, 0x0625), (0x0627, 0x0627), (0x0629, 0x0629), (0x062F, 0x0632),
    (0x0648, 0x0648), (0x0671, 0x0673), (0x0675, 0x0678), (0x0688, 0x0699),
    (0x06C0, 0x06C0), (0x06C3, 0x06CB), (0x06CD, 0x06CD), (0x06CF, 0x06CF),
    (0x06D2, 0x06D3), (0x06D5, 0x06D5), (0x06EE, 0x06EF), (0x0710, 0x0710),
    (0x0715, 0x0719), (0x071E, 0x071E), (0x0728, 0x0728), (0x072A, 0x072A),
    (0x072C, 0x072C), (0x072F, 0x072F), (0x074D, 0x074D), (0x0759, 0x075B),
    (0x076B, 0x076C), (0x0771, 0x0771), (0x0773, 0x0774), (0x0778, 0x0779),
    (0x0840, 0x0840), (0x0846, 0x0847), (0x0849, 0x0849), (0x0854, 0x0854),
    (0x0856, 0x0858), (0x0867, 0x0867), (0x0869, 0x086A), (0x0870, 0x0882),
    (0x088E, 0x088E), (0x08AA, 0x08AC), (0x08AE, 0x08AE), (0x08B1, 0x08B2),
    (0x08B9, 0x08B9),
    (0x10AC5, 0x10AC5), (0x10AC7, 0x10AC7), (0x10AC9, 0x10ACA),
    (0x10ACE, 0x10AD2), (0x10ADD, 0x10ADD), (0x10AE1, 0x10AE1),
    (0x10AE4, 0x10AE4), (0x10AEF, 0x10AEF), (0x10B81, 0x10B81),
    (0x10B83, 0x10B85), (0x10B89, 0x10B89), (0x10B8C, 0x10B8C),
    (0x10B8E, 0x10B8F), (0x10B91, 0x10B91), (0x10BA9, 0x10BAC),
    (0x10D22, 0x10D22), (0x10F33, 0x10F33), (0x10F54, 0x10F54),
    (0x10F74, 0x10F75), (0x10FB4, 0x10FB6), (0x10FB9, 0x10FBA),
    (0x10FBD, 0x10FBD), (0x10FC2, 0x10FC3), (0x10FC9, 0x10FC9),
    (0x10EC2, 0x10EC2),
)
_JOINING_L_CPS = frozenset({0xA872, 0x10ACD, 0x10AD7, 0x10D00, 0x10FCB} | set(range(0x10ED9, 0x10EEF)))
_UNICODE_POST14_AL_RANGES = (
    (0x088F, 0x088F), (0x10940, 0x10959), (0x10D4A, 0x10D4F), (0x10D6F, 0x10D85),
    (0x10D8E, 0x10D8F), (0x10EC2, 0x10EC7), (0x10EC9, 0x10ECA), (0x10ED9, 0x10EEE),
)
_UNICODE_POST14_AN_RANGES = (
    (0x10D40, 0x10D49),
)
_UNICODE_POST14_NSM_RANGES = (
    (0x05C8, 0x05C9), (0x0897, 0x0897), (0x0B53, 0x0B54), (0x0ECE, 0x0ECE),
    (0x1ACF, 0x1AF0), (0x10D69, 0x10D6D), (0x10ECB, 0x10ECF), (0x10EF0, 0x10EFF),
    (0x11241, 0x11241), (0x113BB, 0x113C0), (0x113CE, 0x113CE), (0x113D0, 0x113D0),
    (0x113D2, 0x113D2), (0x113E1, 0x113E2), (0x11B60, 0x11B60), (0x11B62, 0x11B64),
    (0x11B66, 0x11B66), (0x11DF0, 0x11DF0), (0x11F00, 0x11F01), (0x11F36, 0x11F3A),
    (0x11F40, 0x11F40), (0x11F42, 0x11F42), (0x11F5A, 0x11F5A), (0x13440, 0x13440),
    (0x13447, 0x13455), (0x1611E, 0x16129), (0x1612D, 0x1612F), (0x1D127, 0x1D128),
    (0x1D25B, 0x1D25C), (0x1E08F, 0x1E08F), (0x1E4EC, 0x1E4EF), (0x1E5EE, 0x1E5EF),
    (0x1E6E3, 0x1E6E3), (0x1E6E6, 0x1E6E6), (0x1E6EE, 0x1E6EF), (0x1E6F5, 0x1E6F5),
)
_UNICODE_POST14_MC_RANGES = (
    (0x0CF3, 0x0CF3), (0x113B8, 0x113BA), (0x113C2, 0x113C2), (0x113C5, 0x113C5),
    (0x113C7, 0x113CA), (0x113CC, 0x113CD), (0x113CF, 0x113CF), (0x11B61, 0x11B61),
    (0x11B65, 0x11B65), (0x11B67, 0x11B67), (0x11F03, 0x11F03), (0x11F34, 0x11F35),
    (0x11F3E, 0x11F3F), (0x11F41, 0x11F41), (0x1612A, 0x1612C), (0x1D250, 0x1D252),
    (0x1D25F, 0x1D25F), (0x1D280, 0x1D281),
)
_UNICODE_POST14_L_RANGES = (
    (0x0C5C, 0x0C5C), (0x0CDC, 0x0CDC), (0x1B4E, 0x1B4F), (0x1B7F, 0x1B7F),
    (0x1C8A, 0x1C8A), (0xA7CD, 0xA7CD), (0xA7CF, 0xA7CF), (0xA7DB, 0xA7DB),
    (0x105C0, 0x105F3), (0x1123F, 0x11240), (0x11380, 0x11389), (0x1138B, 0x1138B),
    (0x1138E, 0x1138E), (0x11390, 0x113B5), (0x113B7, 0x113B7), (0x113D1, 0x113D1),
    (0x113D3, 0x113D5), (0x113D7, 0x113D8), (0x116D0, 0x116E3), (0x11B00, 0x11B0A),
    (0x11BC0, 0x11BE1), (0x11BF0, 0x11BF9), (0x11DB0, 0x11DDB), (0x11DE0, 0x11DE9),
    (0x11DF1, 0x11DF1), (0x11F02, 0x11F02), (0x11F04, 0x11F10), (0x11F12, 0x11F33),
    (0x11F43, 0x11F59), (0x1246F, 0x1246F), (0x12475, 0x1247F), (0x12550, 0x12686),
    (0x1342F, 0x1342F), (0x13441, 0x13446), (0x13460, 0x143FA), (0x16100, 0x1611D),
    (0x16130, 0x16139), (0x16D40, 0x16D79), (0x16EBB, 0x16ED3), (0x16FF2, 0x16FF6),
    (0x187F8, 0x187FF), (0x18CD6, 0x18CDA), (0x18CFF, 0x18CFF), (0x18D09, 0x18D20),
    (0x18D80, 0x18DF2), (0x18E00, 0x19191), (0x191A0, 0x191D2), (0x1B127, 0x1B128),
    (0x1B132, 0x1B132), (0x1B155, 0x1B155), (0x1B168, 0x1B168), (0x1D1EB, 0x1D1FF),
    (0x1D253, 0x1D25A), (0x1D25D, 0x1D25E), (0x1D260, 0x1D27F), (0x1D2C0, 0x1D2D3),
    (0x1DF1F, 0x1DF3F), (0x1DF41, 0x1DF47), (0x1DF49, 0x1DF49), (0x1DF4B, 0x1DF4C),
    (0x1DF4E, 0x1DF50), (0x1DF52, 0x1DF67), (0x1DF69, 0x1DF69), (0x1DF6B, 0x1DF6B),
    (0x1DF6D, 0x1DF6D), (0x1DF6F, 0x1DF71), (0x1DF73, 0x1DF73), (0x1DF75, 0x1DF75),
    (0x1DF77, 0x1DF77), (0x1DF79, 0x1DF79), (0x1DF7B, 0x1DF7B), (0x1DF7D, 0x1DF7D),
    (0x1DF7F, 0x1DF81), (0x1DF90, 0x1DF94), (0x1DF96, 0x1DF96), (0x1E4D0, 0x1E4EB),
    (0x1E4F0, 0x1E4F9), (0x1E5D0, 0x1E5ED), (0x1E5F0, 0x1E5FA), (0x1E5FF, 0x1E5FF),
    (0x1E6C0, 0x1E6DE), (0x1E6E0, 0x1E6E2), (0x1E6E4, 0x1E6E5), (0x1E6E7, 0x1E6ED),
    (0x1E6F0, 0x1E6F4), (0x1E6FE, 0x1E6FF), (0x1F1AE, 0x1F1AE), (0x1F7DA, 0x1F7DA),
    (0x2B739, 0x2B73F), (0x2B81E, 0x2B81E), (0x2CEA2, 0x2CEAD), (0x2EBF0, 0x2EE5D),
    (0x31350, 0x33479), (0x3D000, 0x3FC3F),
)
_UNICODE_POST14_ON_RANGES = (
    (0x208F, 0x208F), (0x20C1, 0x20C4), (0x2427, 0x2429), (0x2B96, 0x2B96),
    (0x2E60, 0x2E63), (0x31E4, 0x31E5), (0xFBC3, 0xFBD2), (0xFD90, 0xFD91),
    (0xFDC8, 0xFDCE), (0x10D6E, 0x10D6E), (0x10ED0, 0x10ED8), (0x1CC00, 0x1CCD5),
    (0x1CCFA, 0x1CCFC), (0x1CD00, 0x1CEB3), (0x1CEBA, 0x1CED0), (0x1CED2, 0x1CED4),
    (0x1CEDD, 0x1CEFD), (0x1DB00, 0x1DB1C), (0x1F6D8, 0x1F6D9), (0x1F6DC, 0x1F6DC),
    (0x1F774, 0x1F77F), (0x1F7D9, 0x1F7D9), (0x1F7DB, 0x1F7DB), (0x1F7F1, 0x1F7FF),
    (0x1F8B2, 0x1F8BB), (0x1F8C0, 0x1F8C1), (0x1F8D0, 0x1F8D8), (0x1FA54, 0x1FA57),
    (0x1FA75, 0x1FA77), (0x1FA87, 0x1FA8F), (0x1FAAD, 0x1FAAF), (0x1FABB, 0x1FABF),
    (0x1FAC6, 0x1FAC6), (0x1FAC8, 0x1FAC8), (0x1FACC, 0x1FACF), (0x1FADA, 0x1FADD),
    (0x1FADF, 0x1FADF), (0x1FAE8, 0x1FAEB), (0x1FAEF, 0x1FAEF), (0x1FAF7, 0x1FAFA),
    (0x1FBCB, 0x1FBEF), (0x1FBFA, 0x1FBFA),
)
_UNICODE_POST14_MN_TO_MC_CPS = frozenset({0x1B3A, 0x1B3C, 0x1B42, 0x1171E})
_UNICODE_POST14_CCC: dict[int, int] = {
    cp: ccc
    for ccc, cps in (
        (1, (0x1D25B, 0x1D25C)),
        (9, (0x113CE, 0x113CF, 0x113D0, 0x11F41, 0x11F42, 0x1612F)),
        (10, (0x05C8,)),
        (21, (0x05C9,)),
        (216, (0x1D250, 0x1D251, 0x1D252, 0x1D25F, 0x1D280, 0x1D281)),
        (
            220,
            (
                0x1ADD, 0x1AE6, 0x1AEE, 0x1AEF, 0x10ECC, 0x10ECD, 0x10EF0, 0x10EF1,
                0x10EF2, 0x10EF4, 0x10EF6, 0x10EFA, 0x10EFB, 0x10EFD, 0x10EFE, 0x10EFF,
                0x1D127, 0x1D128, 0x1E4EE, 0x1E5EF,
            ),
        ),
        (
            230,
            (
                0x0897, 0x1ACF, 0x1AD0, 0x1AD1, 0x1AD2, 0x1AD3, 0x1AD4, 0x1AD5,
                0x1AD6, 0x1AD7, 0x1AD8, 0x1AD9, 0x1ADA, 0x1ADB, 0x1ADC, 0x1ADE,
                0x1ADF, 0x1AE0, 0x1AE1, 0x1AE2, 0x1AE3, 0x1AE4, 0x1AE5, 0x1AE7,
                0x1AE8, 0x1AE9, 0x1AEA, 0x1AEC, 0x1AED, 0x1AF0, 0x10D69, 0x10D6A,
                0x10D6B, 0x10D6C, 0x10D6D, 0x10ECB, 0x10ECE, 0x10ECF, 0x10EF3, 0x10EF5,
                0x10EF7, 0x10EF8, 0x10EF9, 0x1E08F, 0x1E4EF, 0x1E5EE, 0x1E6E3, 0x1E6E6,
                0x1E6EE, 0x1E6EF, 0x1E6F5,
            ),
        ),
        (232, (0x1E4EC, 0x1E4ED)),
        (234, (0x1AEB,)),
    )
    for cp in cps
}
_UNICODE_POST14_DECOMP: dict[int, tuple[int, int]] = {
    0x105C9: (0x105D2, 0x0307),
    0x105E4: (0x105DA, 0x0307),
    0x11383: (0x11382, 0x113C9),
    0x11385: (0x11384, 0x113BB),
    0x1138E: (0x1138B, 0x113C2),
    0x11391: (0x11390, 0x113C9),
    0x113C5: (0x113C2, 0x113C2),
    0x113C7: (0x113C2, 0x113B8),
    0x113C8: (0x113C2, 0x113C9),
    0x16121: (0x1611E, 0x1611E),
    0x16122: (0x1611E, 0x16129),
    0x16123: (0x1611E, 0x1611F),
    0x16124: (0x16129, 0x1611F),
    0x16125: (0x1611E, 0x16120),
    0x16126: (0x16121, 0x1611F),
    0x16127: (0x16122, 0x1611F),
    0x16128: (0x16121, 0x16120),
}
_UNICODE_POST14_COMP: dict[tuple[int, int], int] = {
    pair: cp for cp, pair in _UNICODE_POST14_DECOMP.items()
}
_UNICODE_POST14_NFC_TRIGGER_CPS = frozenset(
    _UNICODE_POST14_CCC.keys()
    | _UNICODE_POST14_DECOMP.keys()
    | {pair[0] for pair in _UNICODE_POST14_COMP}
)
_UNICODE_POST14_MAPPED: dict[int, str] = {
    0x0558: "\u0567", 0x058B: "\u056b", 0x058C: "\u0575", 0x1C89: "\u1c8a",
    0x209D: "w", 0x209E: "y", 0x209F: "z", 0xA7CB: "\u0264",
    0xA7CC: "\ua7cd", 0xA7CE: "\ua7cf", 0xA7D2: "\ua7d3", 0xA7D4: "\ua7d5",
    0xA7DA: "\ua7db", 0xA7DC: "\u019b", 0xA7DD: "\u0277", 0xA7E2: "\u027c",
    0xA7F1: "s", 0xAB6C: "\uab4b", 0xAB6D: "\uab4c", 0x107BB: "\u0287",
    0x107BC: "\u0296", 0x107BD: "\u0297", 0x107BE: "\u029e", 0x107BF: "\U0001df0b",
    0x10D50: "\U00010d70", 0x10D51: "\U00010d71", 0x10D52: "\U00010d72", 0x10D53: "\U00010d73",
    0x10D54: "\U00010d74", 0x10D55: "\U00010d75", 0x10D56: "\U00010d76", 0x10D57: "\U00010d77",
    0x10D58: "\U00010d78", 0x10D59: "\U00010d79", 0x10D5A: "\U00010d7a", 0x10D5B: "\U00010d7b",
    0x10D5C: "\U00010d7c", 0x10D5D: "\U00010d7d", 0x10D5E: "\U00010d7e", 0x10D5F: "\U00010d7f",
    0x10D60: "\U00010d80", 0x10D61: "\U00010d81", 0x10D62: "\U00010d82", 0x10D63: "\U00010d83",
    0x10D64: "\U00010d84", 0x10D65: "\U00010d85", 0x16EA0: "\U00016ebb", 0x16EA1: "\U00016ebc",
    0x16EA2: "\U00016ebd", 0x16EA3: "\U00016ebe", 0x16EA4: "\U00016ebf", 0x16EA5: "\U00016ec0",
    0x16EA6: "\U00016ec1", 0x16EA7: "\U00016ec2", 0x16EA8: "\U00016ec3", 0x16EA9: "\U00016ec4",
    0x16EAA: "\U00016ec5", 0x16EAB: "\U00016ec6", 0x16EAC: "\U00016ec7", 0x16EAD: "\U00016ec8",
    0x16EAE: "\U00016ec9", 0x16EAF: "\U00016eca", 0x16EB0: "\U00016ecb", 0x16EB1: "\U00016ecc",
    0x16EB2: "\U00016ecd", 0x16EB3: "\U00016ece", 0x16EB4: "\U00016ecf", 0x16EB5: "\U00016ed0",
    0x16EB6: "\U00016ed1", 0x16EB7: "\U00016ed2", 0x16EB8: "\U00016ed3", 0x1B123: "\u3053\u3068",
    0x1B124: "\u30c8\u30ad", 0x1B125: "\u30c8\u30c6", 0x1B126: "\u30e8\u30ea", 0x1CCD6: "a",
    0x1CCD7: "b", 0x1CCD8: "c", 0x1CCD9: "d", 0x1CCDA: "e",
    0x1CCDB: "f", 0x1CCDC: "g", 0x1CCDD: "h", 0x1CCDE: "i",
    0x1CCDF: "j", 0x1CCE0: "k", 0x1CCE1: "l", 0x1CCE2: "m",
    0x1CCE3: "n", 0x1CCE4: "o", 0x1CCE5: "p", 0x1CCE6: "q",
    0x1CCE7: "r", 0x1CCE8: "s", 0x1CCE9: "t", 0x1CCEA: "u",
    0x1CCEB: "v", 0x1CCEC: "w", 0x1CCED: "x", 0x1CCEE: "y",
    0x1CCEF: "z", 0x1CCF0: "0", 0x1CCF1: "1", 0x1CCF2: "2",
    0x1CCF3: "3", 0x1CCF4: "4", 0x1CCF5: "5", 0x1CCF6: "6",
    0x1CCF7: "7", 0x1CCF8: "8", 0x1CCF9: "9", 0x1D6A6: "ss",
    0x1DF40: "\U0001df41", 0x1DF48: "\U0001df49", 0x1DF4A: "\U0001df4b", 0x1DF4D: "\U0001df4e",
    0x1DF51: "\U0001df52", 0x1DF68: "\U0001df69", 0x1DF6A: "\U0001df6b", 0x1DF6C: "\U0001df6d",
    0x1DF6E: "\U0001df6f", 0x1DF72: "\U0001df73", 0x1DF74: "\U0001df75", 0x1DF76: "\U0001df77",
    0x1DF78: "\U0001df79", 0x1DF7A: "\U0001df7b", 0x1DF7C: "\U0001df7d", 0x1DF7E: "\U0001df7f",
    0x1DF95: "ss", 0x1DFCD: "\U0001df57", 0x1DFCE: "\U0001df58", 0x1DFCF: "\U0001df59",
    0x1DFD0: "\u0263", 0x1DFD1: "\u1d18", 0x1DFD2: "\u0180", 0x1DFD3: "\u0111",
    0x1DFD4: "\u01e5", 0x1DFD5: "\u0142", 0x1DFD6: "\u019a", 0x1DFD7: "\U0001df50",
    0x1DFD8: "\U0001df3e", 0x1DFD9: "\u0249", 0x1DFDA: "\u1d7f", 0x1DFDB: "\U0001df3f",
    0x1DFDC: "\u019e", 0x1DFDD: "\u027c", 0x1DFDE: "\u0238", 0x1DFDF: "\u0239",
    0x1DFE0: "\U0001df2b", 0x1DFE1: "\U0001df19", 0x1DFE2: "\u0286", 0x1DFE3: "\u1d98",
    0x1DFE4: "\U0001df2c", 0x1DFE5: "\U0001df1c", 0x1DFE6: "\u0293", 0x1DFE7: "\u1d9a",
    0x1DFE8: "\u1d05", 0x1DFE9: "\u1d00", 0x1DFEA: "\u1d07", 0x1DFEB: "\u027f",
    0x1DFEC: "\u0285", 0x1DFED: "\u02ae", 0x1DFEE: "\u02af", 0x1DFEF: "\u0221",
    0x1DFF0: "\u0234", 0x1DFF1: "\u0235", 0x1DFF2: "\u0236", 0x1DFF3: "\u03c8",
    0x1DFF4: "\u03c9", 0x1DFF5: "\u1d81", 0x1DFF6: "\ua795", 0x1DFF7: "\u1d87",
    0x1DFF8: "\u1d8a", 0x1DFF9: "\u1d8e", 0x1DFFA: "\u0188", 0x1DFFB: "\u0199",
    0x1DFFC: "\u01a5", 0x1DFFD: "\u02a0", 0x1DFFE: "\u01ad", 0x1DFFF: "\U0001df09",
    0x1E030: "\u0430", 0x1E031: "\u0431", 0x1E032: "\u0432", 0x1E033: "\u0433",
    0x1E034: "\u0434", 0x1E035: "\u0435", 0x1E036: "\u0436", 0x1E037: "\u0437",
    0x1E038: "\u0438", 0x1E039: "\u043a", 0x1E03A: "\u043b", 0x1E03B: "\u043c",
    0x1E03C: "\u043e", 0x1E03D: "\u043f", 0x1E03E: "\u0440", 0x1E03F: "\u0441",
    0x1E040: "\u0442", 0x1E041: "\u0443", 0x1E042: "\u0444", 0x1E043: "\u0445",
    0x1E044: "\u0446", 0x1E045: "\u0447", 0x1E046: "\u0448", 0x1E047: "\u044b",
    0x1E048: "\u044d", 0x1E049: "\u044e", 0x1E04A: "\ua689", 0x1E04B: "\u04d9",
    0x1E04C: "\u0456", 0x1E04D: "\u0458", 0x1E04E: "\u04e9", 0x1E04F: "\u04af",
    0x1E050: "\u04cf", 0x1E051: "\u0430", 0x1E052: "\u0431", 0x1E053: "\u0432",
    0x1E054: "\u0433", 0x1E055: "\u0434", 0x1E056: "\u0435", 0x1E057: "\u0436",
    0x1E058: "\u0437", 0x1E059: "\u0438", 0x1E05A: "\u043a", 0x1E05B: "\u043b",
    0x1E05C: "\u043e", 0x1E05D: "\u043f", 0x1E05E: "\u0441", 0x1E05F: "\u0443",
    0x1E060: "\u0444", 0x1E061: "\u0445", 0x1E062: "\u0446", 0x1E063: "\u0447",
    0x1E064: "\u0448", 0x1E065: "\u044a", 0x1E066: "\u044b", 0x1E067: "\u0491",
    0x1E068: "\u0456", 0x1E069: "\u0455", 0x1E06A: "\u045f", 0x1E06B: "\u04ab",
    0x1E06C: "\ua651", 0x1E06D: "\u04b1",
}
_WHATWG_URL_TRIM_CHARS = "".join(chr(c) for c in range(0x21))
_IDN_DOT_CHARS = frozenset("\u3002\uff0e\uff61")
_BIDI_RTL_ALLOWED = frozenset({"R", "AL", "AN", "EN", "ES", "CS", "ET", "ON", "BN", "NSM"})
_BIDI_LTR_ALLOWED = frozenset({"L", "EN", "ES", "CS", "ET", "ON", "BN", "NSM"})


def _cp_in_ranges(cp: int, ranges: tuple[tuple[int, int], ...]) -> bool:
    return any(lo <= cp <= hi for lo, hi in ranges)


def _unicode_cat_uts46(ch: str) -> str:
    cat = unicodedata.category(ch)
    if cat == "Mn" and ord(ch) in _UNICODE_POST14_MN_TO_MC_CPS:
        return "Mc"
    if cat == "Cn":
        cp = ord(ch)
        if _cp_in_ranges(cp, _UNICODE_POST14_AL_RANGES) or _cp_in_ranges(cp, _UNICODE_POST14_L_RANGES):
            return "Lo"
        if _cp_in_ranges(cp, _UNICODE_POST14_AN_RANGES):
            return "Nd"
        if _cp_in_ranges(cp, _UNICODE_POST14_NSM_RANGES):
            return "Mn"
        if _cp_in_ranges(cp, _UNICODE_POST14_MC_RANGES):
            return "Mc"
        if _cp_in_ranges(cp, _UNICODE_POST14_ON_RANGES):
            return "So"
    return cat


def _unicode_bidi_uts46(ch: str) -> str:
    bidi = unicodedata.bidirectional(ch)
    if bidi == "NSM" and ord(ch) in _UNICODE_POST14_MN_TO_MC_CPS:
        return "L"
    if not bidi:
        cp = ord(ch)
        if _cp_in_ranges(cp, _UNICODE_POST14_AL_RANGES):
            return "AL"
        if _cp_in_ranges(cp, _UNICODE_POST14_AN_RANGES):
            return "AN"
        if _cp_in_ranges(cp, _UNICODE_POST14_NSM_RANGES):
            return "NSM"
        if _cp_in_ranges(cp, _UNICODE_POST14_MC_RANGES) or _cp_in_ranges(cp, _UNICODE_POST14_L_RANGES):
            return "L"
        if _cp_in_ranges(cp, _UNICODE_POST14_ON_RANGES):
            return "ON"
    return bidi


def _uts46_combining(ch: str) -> int:
    return unicodedata.combining(ch) or (
        _UNICODE_POST14_CCC.get(ord(ch), 0) if unicodedata.category(ch) == "Cn" else 0
    )


def _expand_nfd_uts46(text: str) -> list[str]:
    out: list[str] = []
    for ch in text:
        for dc in unicodedata.normalize("NFD", ch):
            cp = ord(dc)
            pair = (
                _UNICODE_POST14_DECOMP.get(cp)
                if unicodedata.category(dc) == "Cn"
                else None
            )
            if pair is not None:
                out.extend(_expand_nfd_uts46(chr(pair[0]) + chr(pair[1])))
            else:
                out.append(dc)
    return out


def _normalize_nfc_uts46(text: str) -> str:
    if not any(
        ord(c) in _UNICODE_POST14_NFC_TRIGGER_CPS and unicodedata.category(c) == "Cn"
        for c in text
    ):
        return unicodedata.normalize("NFC", text)
    ordered = _expand_nfd_uts46(text)
    i = 0
    n = len(ordered)
    while i < n:
        if _uts46_combining(ordered[i]) == 0:
            i += 1
            continue
        j = i + 1
        while j < n and _uts46_combining(ordered[j]) > 0:
            j += 1
        if j - i > 1:
            ordered[i:j] = sorted(ordered[i:j], key=_uts46_combining)
        i = j
    out: list[str] = []
    starter_idx: int | None = None
    last_ccc = 0
    for ch in ordered:
        ccc = _uts46_combining(ch)
        if starter_idx is not None and (last_ccc == 0 or last_ccc < ccc):
            starter = out[starter_idx]
            comp_cp = _UNICODE_POST14_COMP.get((ord(starter), ord(ch)))
            if comp_cp is not None and unicodedata.category(chr(comp_cp)) == "Cn":
                out[starter_idx] = chr(comp_cp)
                continue
            composed = unicodedata.normalize("NFC", starter + ch)
            if len(composed) == 1:
                out[starter_idx] = composed
                continue
        if ccc == 0:
            starter_idx = len(out)
            last_ccc = 0
        else:
            last_ccc = ccc
        out.append(ch)
    return "".join(out)


def _joining_type_contextj(ch: str) -> str:
    cp = ord(ch)
    if _unicode_cat_uts46(ch) in ("Mn", "Me") or cp == 0x1E94B:
        return "T"
    if cp in _JOINING_L_CPS:
        return "L"
    if _cp_in_ranges(cp, _JOINING_D_RANGES):
        return "D"
    if _cp_in_ranges(cp, _JOINING_R_RANGES):
        return "R"
    return "U"


def _check_bidi_domain_stdlib(unicode_labels: list[str]) -> bool:
    if not any(
        _unicode_bidi_uts46(c) in ("R", "AL", "AN")
        for lbl in unicode_labels
        for c in lbl
    ):
        return True
    for lbl in unicode_labels:
        if not lbl:
            continue
        cats = [_unicode_bidi_uts46(c) for c in lbl]
        if cats[0] not in ("L", "R", "AL"):
            return False
        last_non_nsm = next((c for c in reversed(cats) if c != "NSM"), None)
        if cats[0] in ("R", "AL"):
            if any(c not in _BIDI_RTL_ALLOWED for c in cats):
                return False
            if last_non_nsm not in ("R", "AL", "EN", "AN"):
                return False
            if "EN" in cats and "AN" in cats:
                return False
        else:
            if any(c not in _BIDI_LTR_ALLOWED for c in cats):
                return False
            if last_non_nsm not in ("L", "EN"):
                return False
    return True


def _check_uts46_label_validity_stdlib(sub: str) -> bool:
    if not sub:
        return True
    if _unicode_cat_uts46(sub[0]).startswith("M"):
        return False
    n = len(sub)
    for idx, ch in enumerate(sub):
        if ch == "\u200d":
            if not (idx > 0 and _uts46_combining(sub[idx - 1]) == 9):
                return False
        elif ch == "\u200c":
            if idx > 0 and _uts46_combining(sub[idx - 1]) == 9:
                continue
            j = idx - 1
            while j >= 0 and _joining_type_contextj(sub[j]) == "T":
                j -= 1
            if j < 0 or _joining_type_contextj(sub[j]) not in ("L", "D"):
                return False
            k = idx + 1
            while k < n and _joining_type_contextj(sub[k]) == "T":
                k += 1
            if k >= n or _joining_type_contextj(sub[k]) not in ("R", "D"):
                return False
    return True


_FORBIDDEN_HOST_CHARS = frozenset(" #%/:<>?@[\\]^|")


def _is_uts46_ignored_cp(cp: int) -> bool:
    return (
        cp in (0x00AD, 0x034F, 0x200B, 0x3164, 0xFEFF, 0xFFA0)
        or 0x115F <= cp <= 0x1160
        or 0x17B4 <= cp <= 0x17B5
        or 0x180B <= cp <= 0x180F
        or 0x2060 <= cp <= 0x2064
        or 0x206A <= cp <= 0x206F
        or 0xFE00 <= cp <= 0xFE0F
        or 0x1BCA0 <= cp <= 0x1BCA3
        or 0x1D173 <= cp <= 0x1D17A
        or 0xE0100 <= cp <= 0xE01EF
    )


def _uts46_map_label_stdlib(lbl: str) -> str | None:
    out: list[str] = []
    for ch in lbl:
        if _is_uts46_ignored_cp(ord(ch)):
            continue
        if ch == "\u1e9e":
            out.append("\u00df")
        elif ch in ("\u00df", "\u03c2", "\u200c", "\u200d"):
            out.append(ch)
        elif ch == "\u0130":
            out.append("i\u0307")
        elif unicodedata.category(ch) == "Cn" and ord(ch) in _UNICODE_POST14_MAPPED:
            out.append(_UNICODE_POST14_MAPPED[ord(ch)])
        elif (
            ch in ("\ufffd", "\ufffc")
            or 0x2FF0 <= ord(ch) <= 0x2FFB
            or _unicode_cat_uts46(ch) in _DISALLOWED_HOST_CATEGORIES
        ):
            return None
        else:
            mapped_ch = unicodedata.normalize(
                "NFKC",
                unicodedata.normalize("NFKC", ch).casefold(),
            )
            if any(
                mc == "\ufffd"
                or mc == "."
                or mc in _IDN_DOT_CHARS
                or mc in _FORBIDDEN_HOST_CHARS
                or ord(mc) <= 0x1F
                or ord(mc) == 0x7F
                or _unicode_cat_uts46(mc) in _DISALLOWED_HOST_CATEGORIES
                for mc in mapped_ch
            ):
                return None
            out.append(mapped_ch)
    return _normalize_nfc_uts46("".join(out))


def _ends_in_a_number_whatwg(domain: str) -> bool:
    parts = domain.split(".")
    if parts and parts[-1] == "":
        if len(parts) == 1:
            return False
        parts.pop()
    last = parts[-1]
    if not last:
        return False
    if last.isascii() and last.isdigit():
        return True
    if len(last) >= 2 and last[:2] in ("0x", "0X"):
        return all(ch in _ASCII_HEX_DIGITS for ch in last[2:])
    return False


def _parse_whatwg_port_stdlib(port_str: str) -> tuple[bool, int | None]:
    if not port_str:
        return True, None
    if not (port_str.isascii() and port_str.isdigit()):
        return False, None
    trimmed = port_str.lstrip("0") or "0"
    if len(trimmed) > 5:
        return False, None
    val = int(trimmed)
    return (True, val) if val <= 65535 else (False, None)


def _try_whatwg_ipv4_stdlib(ascii_host: str) -> str | None:
    if not ascii_host:
        return None
    candidate = ascii_host.removesuffix(".")
    if not candidate:
        return None
    parts = candidate.split(".")
    if len(parts) > 4 or any(not p for p in parts):
        return None
    nums: list[int] = []
    for part in parts:
        if len(part) >= 2 and part[:2] in ("0x", "0X"):
            digits = part[2:]
            if not digits:
                nums.append(0)
            elif all(ch in _ASCII_HEX_DIGITS for ch in digits):
                trimmed = digits.lstrip("0") or "0"
                if len(trimmed) > 8:
                    return None
                nums.append(int(trimmed, 16))
            else:
                return None
        elif len(part) >= 2 and part[0] == "0":
            if all(ch in _ASCII_OCT_DIGITS for ch in part):
                trimmed = part.lstrip("0") or "0"
                if len(trimmed) > 11:
                    return None
                nums.append(int(trimmed, 8))
            else:
                return None
        elif part.isascii() and part.isdigit():
            trimmed = part.lstrip("0") or "0"
            if len(trimmed) > 10:
                return None
            nums.append(int(trimmed, 10))
        else:
            return None
    if any(n > 255 for n in nums[:-1]):
        return None
    if nums[-1] >= 256 ** (5 - len(nums)):
        return None
    ipv4 = nums[-1]
    for idx, n in enumerate(nums[:-1]):
        ipv4 += n * (256 ** (3 - idx))
    return (
        f"{(ipv4 >> 24) & 0xFF}.{(ipv4 >> 16) & 0xFF}."
        f"{(ipv4 >> 8) & 0xFF}.{ipv4 & 0xFF}"
    )


def _format_ipv6_whatwg(addr: ipaddress.IPv6Address) -> str:
    packed = addr.packed
    pieces = [(packed[i] << 8) | packed[i + 1] for i in range(0, 16, 2)]
    best_start = -1
    best_len = 0
    cur_start = -1
    cur_len = 0
    for idx, piece in enumerate(pieces):
        if piece == 0:
            if cur_start == -1:
                cur_start = idx
                cur_len = 1
            else:
                cur_len += 1
            if cur_len > best_len:
                best_start = cur_start
                best_len = cur_len
        else:
            cur_start = -1
            cur_len = 0
    if best_len < 2:
        return "[" + ":".join(f"{p:x}" for p in pieces) + "]"
    left = ":".join(f"{p:x}" for p in pieces[:best_start])
    right = ":".join(f"{p:x}" for p in pieces[best_start + best_len :])
    return f"[{left}::{right}]"


def _decode_validate_punycode_label_stdlib(low: str) -> str | None:
    body = low[4:]
    if not body:
        return None
    try:
        decoded = body.encode("ascii").decode("punycode")
    except (UnicodeError, ValueError):
        return None
    if not decoded or decoded.isascii() or "." in decoded or decoded.lower().startswith("xn--"):
        return None
    if _uts46_map_label_stdlib(decoded) != decoded:
        return None
    if not _check_uts46_label_validity_stdlib(decoded):
        return None
    try:
        if decoded.encode("punycode").decode("ascii") != body:
            return None
    except (UnicodeError, ValueError):
        return None
    return decoded


def _normalize_host_whatwg_stdlib(host: str) -> str | None:
    """Normalize IPv6, IPv4, or domain host per WHATWG/UTS #46 non-transitional IDNA (stdlib-only)."""
    if ":" in host:
        inner = host[1:-1] if (host.startswith("[") and host.endswith("]")) else host
        if "%" in inner:
            return None
        try:
            return _format_ipv6_whatwg(ipaddress.IPv6Address(inner))
        except ValueError:
            return None
    has_non_ascii = not host.isascii()
    translated = host.translate(_IDN_DOT_TRANSLATION)
    labels: list[str] = []
    unicode_labels: list[str] = []
    for lbl in translated.split("."):
        if not lbl:
            labels.append("")
            continue
        if lbl.isascii():
            low = lbl.lower()
            if has_non_ascii and low.startswith("xn--"):
                decoded = _decode_validate_punycode_label_stdlib(low)
                if decoded is None:
                    return None
                labels.append(low)
                unicode_labels.append(decoded)
                continue
            labels.append(low)
            unicode_labels.append(low)
            continue
        mapped = _uts46_map_label_stdlib(lbl)
        if mapped is None or "." in mapped:
            return None
        for sub in mapped.split("."):
            if not sub:
                labels.append("")
                continue
            if not _check_uts46_label_validity_stdlib(sub):
                return None
            if sub.isascii():
                low = sub.lower()
                if has_non_ascii and low.startswith("xn--"):
                    decoded = _decode_validate_punycode_label_stdlib(low)
                    if decoded is None:
                        return None
                    labels.append(low)
                    unicode_labels.append(decoded)
                    continue
                labels.append(low)
                unicode_labels.append(low)
            else:
                if sub.lower().startswith("xn--"):
                    return None
                unicode_labels.append(sub)
                try:
                    labels.append("xn--" + sub.encode("punycode").decode("ascii"))
                except (UnicodeError, ValueError):
                    labels.append(sub)
    domain = ".".join(labels)
    if not domain:
        return None
    if not _check_bidi_domain_stdlib(unicode_labels):
        return None
    if _ends_in_a_number_whatwg(domain):
        return _try_whatwg_ipv4_stdlib(domain)
    return domain


def _percent_encode_whatwg_set(value: str, extra_chars: frozenset[str]) -> str:
    return "".join(
        "".join(f"%{b:02X}" for b in ch.encode("utf-8"))
        if (ord(ch) <= 0x1F or ord(ch) >= 0x7F or ch in extra_chars)
        else ch
        for ch in value
    )


def _normalize_url_stdlib(url: str) -> str:
    try:
        cleaned = url.strip(_WHATWG_URL_TRIM_CHARS).translate(_URL_STRIP_TAB_NL_TRANS)
        cleaned_no_frag = cleaned.split("#", 1)[0]
        cleaned_no_frag = _normalize_special_backslashes(cleaned_no_frag, default_special=False)
        cleaned_no_frag = _collapse_special_scheme_slashes(cleaned_no_frag)
        parts = _urlsplit_whatwg(cleaned_no_frag)
    except ValueError:
        return ""
    scheme = parts.scheme.lower()
    if not scheme or not parts.netloc:
        return ""
    userinfo, at_sep, hostport = parts.netloc.rpartition("@")
    if at_sep:
        user, _colon, pwd = userinfo.partition(":")
        enc_user = _percent_encode_whatwg_set(user, _WHATWG_USERINFO_ENCODE_CHARS)
        enc_pwd = _percent_encode_whatwg_set(pwd, _WHATWG_USERINFO_ENCODE_CHARS)
        userinfo_prefix = (
            f"{enc_user}:{enc_pwd}@"
            if enc_pwd
            else (f"{enc_user}@" if enc_user else "")
        )
    else:
        userinfo_prefix = ""

    port: int | None = None
    if hostport.startswith("["):
        close = hostport.find("]")
        if close == -1:
            return ""
        raw_host = hostport[: close + 1]
        after = hostport[close + 1 :]
        if after:
            if not after.startswith(":"):
                return ""
            ok_port, port = _parse_whatwg_port_stdlib(after[1:])
            if not ok_port:
                return ""
    else:
        if ":" in hostport:
            raw_host, _colon, port_str = hostport.rpartition(":")
            ok_port, port = _parse_whatwg_port_stdlib(port_str)
            if not ok_port:
                return ""
        else:
            raw_host = hostport
    if not raw_host:
        return ""
    if raw_host.startswith("["):
        inner_v6 = raw_host[1:-1]
        if "%" in inner_v6:
            return ""
        try:
            host = _format_ipv6_whatwg(ipaddress.IPv6Address(inner_v6))
        except ValueError:
            return ""
    else:
        if "%" in raw_host:
            try:
                raw_host = unquote(raw_host, errors="strict")
            except UnicodeDecodeError:
                return ""
        maybe_host = _normalize_host_whatwg_stdlib(raw_host)
        if not maybe_host:
            return ""
        host = maybe_host
        if any(ord(c) <= 0x1F or ord(c) == 0x7F or c in _FORBIDDEN_HOST_CHARS for c in host):
            return ""
    default_port = _DEFAULT_PORTS.get(scheme)
    host_out = host if port is None or port == default_port else f"{host}:{port}"
    netloc = f"{userinfo_prefix}{host_out}"
    norm_path = normalize_url_path_dot_segments(
        _percent_encode_whatwg_set(parts.path, _WHATWG_PATH_ENCODE_CHARS)
    )
    query_chars = (
        _WHATWG_SPECIAL_QUERY_ENCODE_CHARS
        if scheme in _SPECIAL_URL_SCHEMES
        else frozenset(' "#<>')
    )
    norm_query = _percent_encode_whatwg_set(parts.query, query_chars)
    normalized = urlunsplit((scheme, netloc, norm_path, norm_query, ""))
    if not norm_query and cleaned_no_frag.endswith("?"):
        normalized += "?"
    return normalized


def _normalize_doc_url(url: str, ada_url_mod: Any | None) -> str:
    if not url:
        return ""
    if ada_url_mod is not None:
        try:
            return str(ada_url_mod.URL(url).href).split("#", 1)[0]
        except (ValueError, TypeError):
            return ""
    return _normalize_url_stdlib(url)


def _resolve_url_for_fragment(base: str, ref: str, ada_url_mod: Any | None) -> str | None:
    if ada_url_mod is not None:
        try:
            return str(ada_url_mod.join_url(base, ref))
        except (ValueError, TypeError):
            return None
    base_cleaned = base.strip(_WHATWG_URL_TRIM_CHARS).translate(_URL_STRIP_TAB_NL_TRANS)
    ref_cleaned = ref.strip(_WHATWG_URL_TRIM_CHARS).translate(_URL_STRIP_TAB_NL_TRANS)
    try:
        base_parts = _urlsplit_whatwg(
            _collapse_special_scheme_slashes(
                _normalize_special_backslashes(base_cleaned.split("#", 1)[0], default_special=False)
            )
        )
        ref_no_frag = _normalize_special_backslashes(
            ref_cleaned.split("#", 1)[0],
            default_special=(base_parts.scheme.lower() in _SPECIAL_URL_SCHEMES),
        )
        ref_parts = _urlsplit_whatwg(ref_no_frag)
    except ValueError:
        return None
    if not ref_parts.scheme and not base_parts.netloc and not base_parts.path.startswith("/"):
        if ref_cleaned.startswith("#"):
            enc_frag = _percent_encode_whatwg_set(ref_cleaned[1:], _WHATWG_FRAGMENT_ENCODE_CHARS)
            return f"{base_cleaned.split('#', 1)[0]}#{enc_frag}"
        return None
    try:
        joined = _join_url_rfc3986(
            base_cleaned,
            ref_cleaned,
            allow_same_scheme_relative=True,
        )
        parts = _urlsplit_whatwg(joined)
    except ValueError:
        return None
    if not parts.scheme:
        return None
    base_norm = _normalize_url_stdlib(joined)
    if not base_norm:
        if parts.scheme.lower() in _SPECIAL_NON_FILE_SCHEMES or parts.netloc:
            return None
        if "#" in joined:
            j_no_frag, j_frag = joined.split("#", 1)
            return f"{j_no_frag}#{_percent_encode_whatwg_set(j_frag, _WHATWG_FRAGMENT_ENCODE_CHARS)}"
        return joined
    if "#" in joined:
        return (
            f"{base_norm}#"
            f"{_percent_encode_whatwg_set(parts.fragment, _WHATWG_FRAGMENT_ENCODE_CHARS)}"
        )
    return base_norm


def _url_protocol_for_base(url: str, ada_url_mod: Any | None) -> str | None:
    if ada_url_mod is not None:
        try:
            return str(ada_url_mod.URL(url).protocol).lower()
        except (ValueError, TypeError):
            return None
    try:
        scheme = _urlsplit_whatwg(url).scheme.lower()
    except ValueError:
        return None
    return f"{scheme}:" if scheme else ""


def _find_first_base_href(
    dom_root: Any,
    allowed_ns: tuple[str, ...],
    is_xhtml: bool,
    element_cls: Any,
) -> str | None:
    scan_stack: list[Any] = list(reversed(list(dom_root.children())))
    while scan_stack:
        cur = scan_stack.pop()
        if not isinstance(cur, element_cls) or cur.name.ns not in allowed_ns:
            continue
        cur_local = cur.name.local if is_xhtml else cur.name.local.lower()
        if cur_local in _BASE_SCAN_SKIP_TAGS:
            continue
        if cur_local == "base":
            cur_attrs = {
                (k.local if is_xhtml else k.local.lower()): str(v or "")
                for k, v in cur.attrs.items()
                if not k.ns
            }
            if "href" in cur_attrs:
                return cur_attrs["href"]
        scan_stack.extend(reversed(list(cur.children())))
    return None


def _compute_document_base_context(
    doc_url: str,
    raw_base_href: str | None,
    ada_url_mod: Any | None,
) -> tuple[str, str, bool, str]:
    norm_doc_no_frag = _normalize_doc_url(doc_url, ada_url_mod) if doc_url else ""
    if norm_doc_no_frag:
        effective_base = norm_doc_no_frag
        if raw_base_href is not None:
            resolved_base = _resolve_url_for_fragment(norm_doc_no_frag, raw_base_href, ada_url_mod)
            if resolved_base is not None:
                proto = _url_protocol_for_base(resolved_base, ada_url_mod)
                if proto is not None and proto not in {"data:", "javascript:"}:
                    effective_base = resolved_base
        has_external_base = effective_base.split("#", 1)[0] != norm_doc_no_frag
        return (norm_doc_no_frag, effective_base, has_external_base, effective_base)

    has_external_base = False
    active_base = ""
    if raw_base_href is not None:
        resolved_base = _resolve_url_for_fragment(_DOC_BASE_SENTINEL, raw_base_href, ada_url_mod)
        if resolved_base is not None:
            proto = _url_protocol_for_base(resolved_base, ada_url_mod)
            if proto is not None and proto not in {"data:", "javascript:"}:
                has_external_base = resolved_base.split("#", 1)[0] != _DOC_BASE_SENTINEL
                if has_external_base:
                    active_base = resolved_base
    return ("", "", has_external_base, active_base)


def _is_special_netpath_prefix(value: str) -> bool:
    return len(value) >= 2 and value[0] in "/\\" and value[1] in "/\\"


def _resolve_active_url(raw_url: str, active_base: str, ada_url_mod: Any | None) -> str:
    cleaned = raw_url.strip(_WHATWG_URL_TRIM_CHARS)
    if not cleaned:
        return ""
    if active_base:
        resolved = _resolve_url_for_fragment(active_base, cleaned, ada_url_mod)
        return resolved if resolved is not None else ""
    compact = cleaned.translate(_URL_STRIP_TAB_NL_TRANS)
    if _is_special_netpath_prefix(compact):
        resolved = _resolve_url_for_fragment(_DOC_BASE_SENTINEL, cleaned, ada_url_mod)
        return resolved if resolved is not None else ""
    if _URL_SCHEME_PREFIX_RE.match(compact):
        if ada_url_mod is not None:
            try:
                return str(ada_url_mod.URL(cleaned).href)
            except (ValueError, TypeError):
                return ""
        return _normalize_url_stdlib(cleaned)
    no_frag, hash_sep, frag = compact.partition("#")
    return f"{_normalize_special_backslashes(no_frag, default_special=True)}{hash_sep}{frag}".lower()


def _record_fragment_target(
    parsed: _ParsedInterstitial,
    attr_map: Mapping[str, str],
    *,
    norm_doc_no_frag: str,
    effective_base: str,
    has_external_base: bool,
    ada_url_mod: Any | None,
) -> None:
    if "href" not in attr_map:
        return
    raw_href = attr_map["href"]
    if not raw_href.strip(_WHATWG_URL_TRIM_CHARS):
        return
    if norm_doc_no_frag:
        resolved = _resolve_url_for_fragment(effective_base, raw_href, ada_url_mod)
        if resolved is None or "#" not in resolved:
            return
        res_no_frag, frag_raw = resolved.split("#", 1)
        if res_no_frag != norm_doc_no_frag:
            return
        frag = frag_raw
    else:
        if has_external_base:
            return
        cleaned = raw_href.strip(_WHATWG_URL_TRIM_CHARS).translate(_URL_STRIP_TAB_NL_TRANS)
        if not cleaned.startswith("#"):
            return
        frag = _percent_encode_whatwg_set(cleaned[1:], _WHATWG_FRAGMENT_ENCODE_CHARS)
    frag = frag.split(":~:", 1)[0]
    if frag:
        parsed.fragment_targets.add(frag)
        parsed.fragment_targets.add(unquote(frag))


def _record_element_tokens(
    parsed: _ParsedInterstitial,
    attr_map: Mapping[str, str],
    *,
    suppress_id: bool = False,
    strict_id: bool = False,
) -> None:
    if not suppress_id:
        elem_id = attr_map.get("id", "")
        if elem_id:
            if strict_id:
                parsed.strict_element_ids.add(elem_id)
            else:
                parsed.element_ids.add(elem_id)
    class_val = attr_map.get("class", "").lower()
    if class_val:
        parsed.element_classes.update(_split_html_tokens(class_val))


def _has_visible_heading_descendant(
    root_node: Any,
    allowed_ns: tuple[str, ...],
    is_xhtml: bool,
    root_state: _CSS_ElemState,
    text_cls: Any,
    element_cls: Any,
) -> bool:
    found_non_empty = False
    scan_stack: list[tuple[Any, _CSS_ElemState]] = [
        (child, root_state) for child in reversed(list(root_node.children()))
    ]
    while scan_stack:
        cur, cur_parent_state = scan_stack.pop()
        if not isinstance(cur, element_cls) or cur.name.ns not in allowed_ns:
            continue
        cur_local = cur.name.local if is_xhtml else cur.name.local.lower()
        if cur_local in _INERT_ANCHOR_SCAN_TAGS:
            continue
        cur_attrs = {
            (k.local if is_xhtml else k.local.lower()): str(v or "")
            for k, v in cur.attrs.items()
            if not k.ns
        }
        cur_hidden, cur_state = _classify_element_visibility(
            cur_local, cur_attrs, cur_parent_state, is_root=False
        )
        if cur_hidden:
            continue
        if cur_local in _HEADING_TAGS:
            h_segs = _collect_visible_element_segments(
                cur, allowed_ns, is_xhtml, cur_state, text_cls, element_cls
            )
            if h_segs:
                if _has_framing_segments(h_segs):
                    return False
                found_non_empty = True
            continue
        if cur_local == "details" and "open" not in cur_attrs:
            for child in cur.children():
                child_local = (
                    child.name.local if is_xhtml else child.name.local.lower()
                ) if isinstance(child, element_cls) else ""
                if (
                    isinstance(child, element_cls)
                    and child.name.ns in allowed_ns
                    and child_local == "summary"
                ):
                    scan_stack.append((child, cur_state))
                    break
            continue
        for child in reversed(list(cur.children())):
            scan_stack.append((child, cur_state))
    return found_non_empty


def _is_empty_anchor_node(node: Any, text_cls: Any, element_cls: Any) -> bool:
    for child in node.children():
        if isinstance(child, element_cls):
            return False
        if isinstance(child, text_cls) and child.content.strip(_ASCII_WS):
            return False
    return True


def _collect_visible_element_segments(
    root_node: Any,
    allowed_ns: tuple[str, ...],
    is_xhtml: bool,
    root_state: _CSS_ElemState,
    text_cls: Any,
    element_cls: Any,
) -> list[tuple[str, str]]:
    segments: list[tuple[str, str]] = []
    cur_body_parts: list[str] = []
    cur_full_parts: list[str] = []

    def _flush() -> None:
        if cur_body_parts or cur_full_parts:
            body_seg = "".join(cur_body_parts)
            full_seg = "".join(cur_full_parts)
            if body_seg.strip() or full_seg.strip():
                segments.append((body_seg, full_seg))
            cur_body_parts.clear()
            cur_full_parts.clear()

    scan_stack: list[tuple[Any, _CSS_ElemState, bool] | str] = [
        (child, root_state, False) for child in reversed(list(root_node.children()))
    ]
    while scan_stack:
        entry = scan_stack.pop()
        if isinstance(entry, str):
            if entry == "seg":
                _flush()
            else:
                cur_body_parts.append(" ")
                cur_full_parts.append(" ")
            continue
        cur, cur_parent_state, cur_in_code = entry
        if isinstance(cur, text_cls):
            if cur.content and not cur_parent_state.vis_hidden:
                cur_full_parts.append(cur.content)
                if cur_in_code:
                    cur_body_parts.append(" \x00 " if cur.content.strip() else " ")
                else:
                    cur_body_parts.append(cur.content)
            continue
        if not isinstance(cur, element_cls) or cur.name.ns not in allowed_ns:
            continue
        cur_local = cur.name.local if is_xhtml else cur.name.local.lower()
        if cur_local in _INERT_ANCHOR_SCAN_TAGS:
            continue
        cur_attrs = {
            (k.local if is_xhtml else k.local.lower()): str(v or "")
            for k, v in cur.attrs.items()
            if not k.ns
        }
        cur_hidden, cur_state = _classify_element_visibility(
            cur_local, cur_attrs, cur_parent_state, is_root=False
        )
        if cur_hidden:
            continue
        if cur_local == "br":
            cur_body_parts.append(" ")
            cur_full_parts.append(" ")
            continue
        if cur_state.explicit_block_level and cur_local != "wbr":
            _flush()
            scan_stack.append("seg")
        elif (cur_state.block_level or cur_local in _RUBY_BOUNDARY_TAGS) and cur_local != "wbr":
            cur_body_parts.append(" ")
            cur_full_parts.append(" ")
            scan_stack.append("ws")
        next_in_code = cur_in_code or cur_local in {"code", "pre"}
        if cur_local == "details" and "open" not in cur_attrs:
            for child in cur.children():
                child_local = (
                    child.name.local if is_xhtml else child.name.local.lower()
                ) if isinstance(child, element_cls) else ""
                if (
                    isinstance(child, element_cls)
                    and child.name.ns in allowed_ns
                    and child_local == "summary"
                ):
                    scan_stack.append((child, cur_state, next_in_code))
                    break
            continue
        for child in reversed(list(cur.children())):
            scan_stack.append((child, cur_state, next_in_code))
    _flush()
    return segments


def _next_visible_heading_sibling(
    siblings: Sequence[Any],
    sib_idx: int,
    parent_state: _CSS_ElemState,
    allowed_ns: tuple[str, ...],
    is_xhtml: bool,
    text_cls: Any,
    element_cls: Any,
) -> tuple[str, list[tuple[str, str]]] | None:
    for sib in siblings[sib_idx + 1 :]:
        if isinstance(sib, text_cls):
            if not parent_state.vis_hidden and sib.content.strip(_ASCII_WS):
                return None
            continue
        if not isinstance(sib, element_cls) or sib.name.ns not in allowed_ns:
            continue
        sib_local = sib.name.local if is_xhtml else sib.name.local.lower()
        if sib_local in _NON_RENDERED_SIBLING_TAGS:
            continue
        sib_attrs = {
            (k.local if is_xhtml else k.local.lower()): str(v or "")
            for k, v in sib.attrs.items()
            if not k.ns
        }
        sib_hidden, sib_state = _classify_element_visibility(
            sib_local, sib_attrs, parent_state, is_root=False
        )
        if sib_hidden:
            continue
        if sib_local in _HEADING_TAGS:
            heading_segs = _collect_visible_element_segments(
                sib, allowed_ns, is_xhtml, sib_state, text_cls, element_cls
            )
            if heading_segs:
                return (sib_local, heading_segs)
            if sib_state.vis_hidden:
                continue
            return None
        if sib_state.vis_hidden:
            if _collect_visible_element_segments(
                sib, allowed_ns, is_xhtml, sib_state, text_cls, element_cls
            ):
                return None
            continue
        if sib_local in {"span", "a"} and _is_empty_anchor_node(sib, text_cls, element_cls):
            continue
        return None
    return None


def _collect_markupever_text(root: Any, text_cls: Any, element_cls: Any) -> str:
    parts: list[str] = []
    t_stack = list(reversed(list(root.children())))
    while t_stack:
        cur = t_stack.pop()
        if isinstance(cur, text_cls):
            if cur.content:
                parts.append(cur.content)
        elif isinstance(cur, element_cls):
            t_stack.extend(reversed(list(cur.children())))
    return "".join(parts)


def _parse_interstitial_html(
    text: str,
    *,
    is_xhtml: bool = False,
    doc_url: str = "",
) -> _ParsedInterstitial | None:
    try:
        import markupever
        from markupever import dom as _me_dom
    except ImportError:
        return None

    opts = markupever.XmlOptions() if is_xhtml else markupever.HtmlOptions(scripting_enabled=True)
    allowed_ns = (_XHTML_NS, "") if is_xhtml else (_XHTML_NS,)
    dom = markupever.parse(_LONE_SURROGATE_RE.sub("\ufffd", text), opts)
    raw_base_href = _find_first_base_href(dom.root(), allowed_ns, is_xhtml, _me_dom.Element)
    ada_url_loaded = bool(doc_url or raw_base_href is not None)
    ada_url_mod = _load_ada_url() if ada_url_loaded else None

    def _get_ada_url(raw_val: str = "") -> Any | None:
        nonlocal ada_url_loaded, ada_url_mod
        if not ada_url_loaded and raw_val:
            compact_val = raw_val.strip(_WHATWG_URL_TRIM_CHARS).translate(_URL_STRIP_TAB_NL_TRANS)
            if _is_special_netpath_prefix(compact_val) or _URL_SCHEME_PREFIX_RE.match(compact_val):
                ada_url_mod = _load_ada_url()
                ada_url_loaded = True
        return ada_url_mod

    norm_doc_no_frag, effective_base, has_external_base, active_base = _compute_document_base_context(
        doc_url, raw_base_href, ada_url_mod
    )
    parsed = _ParsedInterstitial()
    seen_first_base = False
    cur_body_block: list[tuple[str, str]] = []
    cur_article_block: list[tuple[str, str]] = []
    cur_body_seg_parts: list[str] = []
    cur_full_seg_parts: list[str] = []
    cur_article_seg_parts: list[str] = []
    cur_article_full_seg_parts: list[str] = []

    def _flush_subseg() -> None:
        if cur_body_seg_parts or cur_full_seg_parts or cur_article_seg_parts or cur_article_full_seg_parts:
            body_seg = "".join(cur_body_seg_parts)
            full_seg = "".join(cur_full_seg_parts)
            art_seg = "".join(cur_article_seg_parts)
            art_full_seg = "".join(cur_article_full_seg_parts)
            if body_seg.strip():
                cur_body_block.append((body_seg, full_seg))
            if art_seg.strip():
                cur_article_block.append((art_seg, art_full_seg))
            cur_body_seg_parts.clear()
            cur_full_seg_parts.clear()
            cur_article_seg_parts.clear()
            cur_article_full_seg_parts.clear()

    def _flush_block() -> None:
        _flush_subseg()
        if cur_body_block:
            parsed.body_blocks.append(list(cur_body_block))
            cur_body_block.clear()
        if cur_article_block:
            parsed.article_blocks.append(list(cur_article_block))
            cur_article_block.clear()

    root_children = list(dom.root().children())
    stack: list[
        tuple[_me_dom.Node, bool, bool, bool, bool, bool, bool, _CSS_ElemState, bool, list[_me_dom.Node], int]
        | str
    ] = [
        (root_children[idx], False, False, False, False, False, False, _INITIAL_ELEM_STATE, True, root_children, idx)
        for idx in range(len(root_children) - 1, -1, -1)
    ]
    while stack:
        entry = stack.pop()
        if isinstance(entry, str):
            if entry == "base_seen":
                seen_first_base = True
                continue
            if entry == "blk":
                _flush_block()
            elif entry == "seg":
                _flush_subseg()
            elif entry in ("ws", "ws_art"):
                cur_full_seg_parts.append(" ")
                cur_body_seg_parts.append(" ")
                if entry == "ws_art":
                    cur_article_seg_parts.append(" ")
                    cur_article_full_seg_parts.append(" ")
            else:
                parsed.title_parts.append(" ")
            parsed.visible_parts.append(" ")
            continue
        (
            node,
            in_article,
            in_code,
            in_textarea,
            in_title,
            in_non_widget,
            in_phrasing_block,
            parent_state,
            is_root,
            siblings,
            sib_idx,
        ) = entry
        if isinstance(node, _me_dom.Text):
            data = node.content
            if not data or parent_state.vis_hidden:
                continue
            parsed.visible_parts.append(data)
            if in_textarea:
                continue
            if in_title:
                if not in_code:
                    parsed.title_parts.append(data)
                continue
            cur_full_seg_parts.append(data)
            if in_article:
                cur_article_full_seg_parts.append(data)
            if in_code:
                sep = " \x00 " if data.strip() else " "
                cur_body_seg_parts.append(sep)
                if in_article:
                    cur_article_seg_parts.append(sep)
            else:
                cur_body_seg_parts.append(data)
                if in_article:
                    cur_article_seg_parts.append(data)
            continue
        if not isinstance(node, _me_dom.Element) or node.name.ns not in allowed_ns:
            continue

        local = node.name.local if is_xhtml else node.name.local.lower()
        if local in {"svg", "math", "template", "noscript", "noembed", "noframes", "style"}:
            continue
        attr_map = {
            (k.local if is_xhtml else k.local.lower()): str(v or "")
            for k, v in node.attrs.items()
            if not k.ns
        }
        if local == "base" and "href" in attr_map and not in_textarea and not in_title:
            seen_first_base = True
        subtree_hidden, el_state = _classify_element_visibility(
            local, attr_map, parent_state, is_root=is_root
        )
        if subtree_hidden:
            if (
                raw_base_href is not None
                and not seen_first_base
                and not in_textarea
                and not in_title
                and local not in _BASE_SCAN_SKIP_TAGS
                and _find_first_base_href(node, allowed_ns, is_xhtml, _me_dom.Element) is not None
            ):
                seen_first_base = True
            continue
        if local == "br":
            parsed.visible_parts.append(" ")
            if not in_title and not in_textarea:
                cur_full_seg_parts.append(" ")
                cur_body_seg_parts.append(" ")
                if in_article:
                    cur_article_seg_parts.append(" ")
                    cur_article_full_seg_parts.append(" ")
            continue
        is_block_boundary = (
            not in_title and not in_textarea and local != "wbr" and el_state.block_level
        )
        is_semantic_block = (
            not in_title
            and not in_textarea
            and local != "wbr"
            and (
                local in _SEMANTIC_BLOCK_TAGS
                or (local == "div" and el_state.display in ("box", "flex_grid"))
                or (
                    el_state.block_level
                    and (
                        el_state.pos_abs
                        or el_state.effective_float
                        or is_root
                        or (el_state.explicit_block_level and not in_phrasing_block)
                    )
                )
            )
        )
        is_subseg_boundary = (
            not is_semantic_block
            and is_block_boundary
            and el_state.explicit_block_level
        )
        is_ws_boundary = (
            not is_semantic_block
            and not is_subseg_boundary
            and not in_title
            and not in_textarea
            and local != "wbr"
            and (el_state.block_level or local in _RUBY_BOUNDARY_TAGS)
        )
        exit_sentinel: str | None = None
        if is_semantic_block:
            _flush_block()
            parsed.visible_parts.append(" ")
            exit_sentinel = "blk"
        elif is_subseg_boundary:
            _flush_subseg()
            parsed.visible_parts.append(" ")
            exit_sentinel = "seg"
        elif is_ws_boundary:
            parsed.visible_parts.append(" ")
            cur_full_seg_parts.append(" ")
            cur_body_seg_parts.append(" ")
            if in_article:
                cur_article_seg_parts.append(" ")
                cur_article_full_seg_parts.append(" ")
                exit_sentinel = "ws_art"
            else:
                exit_sentinel = "ws"
        next_in_phrasing_block = (
            (local in _PHRASING_BLOCK_CONTAINERS)
            or (in_phrasing_block and not is_semantic_block)
        )
        if local in _FALLBACK_MEDIA_TAGS:
            if not el_state.vis_hidden and (_is_user_form_control(local, attr_map) or el_state.editable):
                parsed.has_user_form = True
            if (
                raw_base_href is not None
                and not seen_first_base
                and not in_textarea
                and not in_title
                and _find_first_base_href(node, allowed_ns, is_xhtml, _me_dom.Element) is not None
            ):
                seen_first_base = True
            continue
        if local == "details" and "open" not in attr_map:
            if not el_state.vis_hidden and el_state.editable:
                parsed.has_user_form = True
            details_children = list(node.children())
            summary_idx = -1
            for c_idx, child in enumerate(details_children):
                child_local = (
                    child.name.local if is_xhtml else child.name.local.lower()
                ) if isinstance(child, _me_dom.Element) else ""
                if (
                    isinstance(child, _me_dom.Element)
                    and child.name.ns in allowed_ns
                    and child_local == "summary"
                ):
                    summary_idx = c_idx
                    break
            push_base_seen = False
            if raw_base_href is not None and not seen_first_base and not in_textarea and not in_title:
                def _node_has_base_href(el: Any) -> bool:
                    if not isinstance(el, _me_dom.Element) or el.name.ns not in allowed_ns:
                        return False
                    el_local = el.name.local if is_xhtml else el.name.local.lower()
                    if el_local in _BASE_SCAN_SKIP_TAGS:
                        return False
                    if el_local == "base":
                        el_attrs = {
                            (k.local if is_xhtml else k.local.lower()): str(v or "")
                            for k, v in el.attrs.items()
                            if not k.ns
                        }
                        if "href" in el_attrs:
                            return True
                    return _find_first_base_href(el, allowed_ns, is_xhtml, _me_dom.Element) is not None

                if summary_idx == -1:
                    if any(_node_has_base_href(ch) for ch in details_children):
                        seen_first_base = True
                elif any(_node_has_base_href(ch) for ch in details_children[:summary_idx]):
                    seen_first_base = True
                elif any(_node_has_base_href(ch) for ch in details_children[summary_idx + 1 :]):
                    push_base_seen = True
            if summary_idx != -1:
                if exit_sentinel is not None:
                    stack.append(exit_sentinel)
                if push_base_seen:
                    stack.append("base_seen")
                stack.append(
                    (details_children[summary_idx], in_article, in_code, False, in_title, in_non_widget, next_in_phrasing_block, el_state, False, details_children, summary_idx)
                )
            continue
        if in_textarea:
            continue
        if local == "textarea":
            if not el_state.vis_hidden:
                parsed.has_user_form = True
            children = list(node.children())
            if exit_sentinel is not None:
                stack.append(exit_sentinel)
            for c_idx in range(len(children) - 1, -1, -1):
                stack.append(
                    (children[c_idx], in_article, in_code, True, in_title, in_non_widget, next_in_phrasing_block, el_state, False, children, c_idx)
                )
            continue
        if in_code:
            if local in {"script", "iframe"}:
                continue
            if not el_state.vis_hidden:
                if local in {"a", "area"}:
                    _record_fragment_target(
                        parsed,
                        attr_map,
                        norm_doc_no_frag=norm_doc_no_frag,
                        effective_base=effective_base,
                        has_external_base=has_external_base,
                        ada_url_mod=ada_url_mod,
                    )
                if _is_user_form_control(local, attr_map) or (
                    el_state.editable and local not in _NON_EDITABLE_METADATA_TAGS
                ):
                    parsed.has_user_form = True
            children = list(node.children())
            if exit_sentinel is not None:
                stack.append(exit_sentinel)
            for c_idx in range(len(children) - 1, -1, -1):
                stack.append(
                    (children[c_idx], in_article, True, False, in_title, in_non_widget, next_in_phrasing_block, el_state, False, children, c_idx)
                )
            continue
        if local in {"code", "pre"}:
            if not el_state.vis_hidden and el_state.editable:
                parsed.has_user_form = True
            children = list(node.children())
            if exit_sentinel is not None:
                stack.append(exit_sentinel)
            for c_idx in range(len(children) - 1, -1, -1):
                stack.append(
                    (children[c_idx], in_article, True, False, in_title, in_non_widget, next_in_phrasing_block, el_state, False, children, c_idx)
                )
            continue
        if local == "title":
            children = list(node.children())
            stack.append("title")
            for c_idx in range(len(children) - 1, -1, -1):
                stack.append(
                    (children[c_idx], in_article, False, False, True, in_non_widget, False, el_state, False, children, c_idx)
                )
            continue
        if local == "script":
            if not el_state.vis_hidden:
                is_exec, is_module, has_src, external_src = _classify_script_attrs(attr_map)
                if external_src:
                    current_active_base = active_base if seen_first_base else norm_doc_no_frag
                    resolved_src = _resolve_active_url(
                        external_src,
                        current_active_base,
                        ada_url_mod if current_active_base else _get_ada_url(external_src),
                    )
                    if resolved_src:
                        parsed.script_srcs.append(resolved_src)
                if is_exec and not has_src:
                    raw_script = _collect_markupever_text(node, _me_dom.Text, _me_dom.Element)
                    if raw_script:
                        parsed.script_texts.append((raw_script, is_module))
            continue

        next_article = in_article or local == "article"
        next_non_widget = in_non_widget or local in _NON_WIDGET_ANCESTOR_TAGS
        if not el_state.vis_hidden:
            if local in {"a", "area"}:
                _record_fragment_target(
                    parsed,
                    attr_map,
                    norm_doc_no_frag=norm_doc_no_frag,
                    effective_base=effective_base,
                    has_external_base=has_external_base,
                    ada_url_mod=ada_url_mod,
                )
            if _is_user_form_control(local, attr_map) or (
                el_state.editable and local not in _NON_EDITABLE_METADATA_TAGS
            ):
                parsed.has_user_form = True
            if not in_non_widget and local in _WIDGET_CONTAINER_TAGS:
                elem_id = attr_map.get("id", "").strip(_ASCII_WS).lower()
                class_tokens = set(_split_html_tokens(attr_map.get("class", "").lower()))
                has_sitekey = "data-sitekey" in attr_map
                suppress_id = False
                if (
                    elem_id in _CAPTCHA_WIDGET_IDS
                    and not has_sitekey
                    and not (class_tokens & _CAPTCHA_WIDGET_IDS)
                ):
                    if _has_visible_heading_descendant(
                        node, allowed_ns, is_xhtml, el_state, _me_dom.Text, _me_dom.Element
                    ):
                        suppress_id = True
                    elif local in {"span", "div"} and _is_empty_anchor_node(
                        node, _me_dom.Text, _me_dom.Element
                    ):
                        next_heading = _next_visible_heading_sibling(
                            siblings,
                            sib_idx,
                            parent_state,
                            allowed_ns,
                            is_xhtml,
                            _me_dom.Text,
                            _me_dom.Element,
                        )
                        if next_heading is not None:
                            h_tag, h_segs = next_heading
                            if (
                                (local == "span" or (local == "div" and h_tag != "h1"))
                                and not _has_framing_segments(h_segs)
                            ):
                                suppress_id = True
                _record_element_tokens(
                    parsed, attr_map, suppress_id=suppress_id, strict_id=has_sitekey
                )
            if local == "iframe":
                src = _active_iframe_src(attr_map)
                if src:
                    current_active_base = active_base if seen_first_base else norm_doc_no_frag
                    resolved_src = _resolve_active_url(
                        src,
                        current_active_base,
                        ada_url_mod if current_active_base else _get_ada_url(src),
                    )
                    if resolved_src:
                        parsed.iframe_srcs.append(resolved_src)
                continue
            if local == "form":
                action = attr_map.get("action", "").strip(_WHATWG_URL_TRIM_CHARS)
                if action:
                    resolved_action = _resolve_active_url(
                        action,
                        active_base,
                        ada_url_mod if active_base else _get_ada_url(action),
                    )
                    if resolved_action:
                        parsed.form_actions.append(resolved_action)
                form_id = attr_map.get("id", "").strip(_ASCII_WS).lower()
                if form_id:
                    parsed.form_ids.add(form_id)
        elif local == "iframe":
            continue

        children = list(node.children())
        if exit_sentinel is not None:
            stack.append(exit_sentinel)
        for c_idx in range(len(children) - 1, -1, -1):
            stack.append(
                (children[c_idx], next_article, False, False, in_title, next_non_widget, next_in_phrasing_block, el_state, False, children, c_idx)
            )

    _flush_block()
    return parsed


_JS_OTHER_ID_START = frozenset({0x1885, 0x1886, 0x2118, 0x212E, 0x309B, 0x309C})
_JS_OTHER_ID_CONTINUE = frozenset(
    {0x00B7, 0x0387, *range(0x1369, 0x1372), 0x19DA, 0x200C, 0x200D, 0x30FB, 0xFF65}
)
_JS_ID_START_CATS = frozenset({"Lu", "Ll", "Lt", "Lm", "Lo", "Nl"})
_JS_ID_CONTINUE_CATS = _JS_ID_START_CATS | frozenset({"Mn", "Mc", "Nd", "Pc"})


def _is_unassigned_future_unicode(cp: int, cat: str) -> bool:
    return cat == "Cn" and not (0xFDD0 <= cp <= 0xFDEF or (cp & 0xFFFF) >= 0xFFFE)


def _is_js_id_start(ch: str) -> bool:
    if ch.isascii():
        return ch.isalpha() or ch in "_$"
    cp = ord(ch)
    if cp == 0x2E2F:
        return False
    cat = unicodedata.category(ch)
    return (
        cp in _JS_OTHER_ID_START
        or cat in _JS_ID_START_CATS
        or _is_unassigned_future_unicode(cp, cat)
    )


def _is_js_id_continue(ch: str) -> bool:
    if ch.isascii():
        return ch.isalnum() or ch in "_$"
    cp = ord(ch)
    if cp == 0x2E2F:
        return False
    cat = unicodedata.category(ch)
    return (
        cp in _JS_OTHER_ID_START
        or cp in _JS_OTHER_ID_CONTINUE
        or cat in _JS_ID_CONTINUE_CATS
        or _is_unassigned_future_unicode(cp, cat)
    )


def _scan_js_unicode_escape(script: str, pos: int) -> tuple[str, int] | None:
    """Decode a JS ``\\uXXXX`` or ``\\u{H+}`` escape at ``pos``; return ``(char, next_pos)`` or ``None``."""
    n = len(script)
    if pos + 1 >= n or script[pos] != "\\" or script[pos + 1] != "u":
        return None
    if pos + 2 < n and script[pos + 2] == "{":
        end = pos + 3
        while end < n and script[end] != "}":
            if script[end] not in "0123456789abcdefABCDEF":
                return None
            end += 1
        if end == pos + 3 or end >= n:
            return None
        cp = int(script[pos + 3 : end], 16)
        if cp > 0x10FFFF:
            return None
        return (chr(cp), end + 1)
    if pos + 6 > n:
        return None
    hex_part = script[pos + 2 : pos + 6]
    if not all(c in "0123456789abcdefABCDEF" for c in hex_part):
        return None
    return (chr(int(hex_part, 16)), pos + 6)


def _scan_js_ident(script: str, pos: int) -> tuple[str, bool, int] | None:
    n = len(script)
    if pos >= n:
        return None
    ch = script[pos]
    has_escape = False
    if _is_js_id_start(ch):
        chars = [ch]
        i = pos + 1
    elif ch == "\\":
        esc = _scan_js_unicode_escape(script, pos)
        if esc is None or not _is_js_id_start(esc[0]):
            return None
        chars = [esc[0]]
        has_escape = True
        i = esc[1]
    else:
        return None
    while i < n:
        cur = script[i]
        if _is_js_id_continue(cur):
            chars.append(cur)
            i += 1
        elif cur == "\\":
            esc = _scan_js_unicode_escape(script, i)
            if esc is None or not _is_js_id_continue(esc[0]):
                break
            chars.append(esc[0])
            has_escape = True
            i = esc[1]
        else:
            break
    return ("".join(chars), has_escape, i)


def _strip_js_strings_and_comments_with_parens(
    script: str, *, is_module: bool = False
) -> tuple[str, dict[int, int]]:
    """Strip JS comments, strings, nested template literals, and RegExp literals in linear time.

    Also returns a mapping ``{close_paren_idx: open_paren_idx}`` covering only true grouping parens.
    """
    if not script:
        return ("", {})
    out: list[str] = []
    out_len = 0
    grouping_close_to_open: dict[int, int] = {}

    def _emit(piece: str) -> None:
        nonlocal out_len
        out.append(piece)
        out_len += len(piece)

    n = len(script)
    i = 0
    at_line_start = True
    prev_tok = ""
    prev_was_dot = False
    prev_block_allowed = True
    after_export = False
    after_export_default = False
    arrow_body_brace_allowed = False
    saw_newline_since_tok = False
    asi_after_newline_kw = False
    expect_label_after_kw = False
    pending_static_member = False
    pending_accessor_member = False
    pending_async_member = False
    module_decl_state: str | None = None
    pending_stmt_kind: str | None = None
    # Each paren entry: [kind, seen_semi, fn_meta_or_None, arrow_cand, for_has_binding, for_seen_of, brace_d, bracket_d, for_expect_decl_binding, is_grouping, open_idx]
    paren_stack: list[list[Any]] = []
    # Each brace entry: (kind, is_async, is_gen, is_fn_boundary, paren_d, bracket_d)
    brace_stack: list[tuple[str, bool, bool, bool, int, int]] = []
    # O(1) active function scope stacks: (stack_idx, paren_d + brace_d + bracket_d, is_async, is_gen)
    fn_brace_scopes: list[tuple[int, int, bool, bool]] = []
    fn_paren_scopes: list[tuple[int, int, bool, bool]] = []
    class_outer_scopes: list[tuple[int, bool, bool]] = []
    comp_bracket_scopes: list[tuple[int, int, bool, bool]] = []
    # Each bracket entry: (is_computed_method_key, is_async, is_gen)
    bracket_stack: list[tuple[bool, bool, bool]] = []
    # Saved (len(paren_stack), len(brace_stack), len(bracket_stack)) for active ternary '?'.
    ternary_stack: list[tuple[int, int, int]] = []
    # Saved (len(paren_stack), len(brace_stack), len(bracket_stack), arrow_is_async, len(ternary_stack)).
    arrow_scopes: list[tuple[int, int, int, bool, int]] = []
    # Active class headers: (is_expr, brace_d, paren_d, bracket_d)
    class_header_stack: list[tuple[bool, int, int, int]] = []
    # Active uninitialized var/let declarations: [state, brace_d, paren_d, bracket_d]
    var_decl_stack: list[list[Any]] = []
    in_template = False

    pending_async = False
    async_block_allowed = False
    pending_arrow_async = False
    in_fn_header = False
    fn_header_async = False
    fn_header_gen = False
    fn_header_is_expr = False
    pending_gen = False
    ready_body_scope: tuple[bool, bool, bool, bool] | None = None
    member_header_allowed = False
    pending_method_name = False
    pending_method_async = False
    pending_method_gen = False

    def _push_brace(frame: tuple[str, bool, bool, bool, int, int]) -> None:
        brace_stack.append(frame)
        if frame[3]:
            fn_brace_scopes.append(
                (len(brace_stack) - 1, frame[4] + len(brace_stack) + frame[5], frame[1], frame[2])
            )

    def _cur_scope() -> tuple[bool, bool]:
        best_key: tuple[int, int, int] | None = None
        best_scope = (is_module, False)
        if fn_brace_scopes:
            idx, depth_key, b_async, b_gen = fn_brace_scopes[-1]
            best_key = (depth_key, 0, idx)
            best_scope = (b_async, b_gen)
        if fn_paren_scopes:
            idx, depth_key, p_async, p_gen = fn_paren_scopes[-1]
            cand_key = (depth_key, 0, idx)
            if best_key is None or cand_key > best_key:
                best_key = cand_key
                best_scope = (p_async, p_gen)
        if comp_bracket_scopes:
            idx, depth_key, o_async, o_gen = comp_bracket_scopes[-1]
            cand_key = (depth_key, 0, idx)
            if best_key is None or cand_key > best_key:
                best_key = cand_key
                best_scope = (o_async, o_gen)
        if arrow_scopes:
            top = arrow_scopes[-1]
            cand_key = (top[0] + top[1] + top[2], 1, len(arrow_scopes) - 1)
            if best_key is None or cand_key > best_key:
                best_scope = (top[3], False)
        return best_scope

    def _at_class_body_brace(
        ready_scope: tuple[bool, bool, bool, bool] | None,
        arrow_brace_ok: bool,
    ) -> bool:
        return bool(
            class_header_stack
            and (len(brace_stack), len(paren_stack), len(bracket_stack)) == class_header_stack[-1][1:]
            and prev_tok == "value"
            and ready_scope is None
            and not arrow_brace_ok
        )

    def _var_decl_at_top() -> list[Any] | None:
        if (
            var_decl_stack
            and var_decl_stack[-1][1:] == [len(brace_stack), len(paren_stack), len(bracket_stack)]
        ):
            return var_decl_stack[-1]
        return None

    def _pop_var_decls_for_boundary() -> None:
        bd, pd, kd = len(brace_stack), len(paren_stack), len(bracket_stack)
        while var_decl_stack and bd <= var_decl_stack[-1][1] and pd <= var_decl_stack[-1][2] and kd <= var_decl_stack[-1][3]:
            var_decl_stack.pop()

    def _pop_class_headers_for_boundary() -> None:
        bd, pd, kd = len(brace_stack), len(paren_stack), len(bracket_stack)
        while class_header_stack and bd <= class_header_stack[-1][1] and pd <= class_header_stack[-1][2] and kd <= class_header_stack[-1][3]:
            class_header_stack.pop()

    def _in_member_ctx() -> bool:
        if not brace_stack:
            return False
        top = brace_stack[-1]
        return (
            top[0] in ("class_body", "class_body_expr", "expr")
            and len(paren_stack) == top[4]
            and len(bracket_stack) == top[5]
        )

    def _at_module_top() -> bool:
        return is_module and not brace_stack and not paren_stack and not bracket_stack

    def _for_paren_at_binding_pos() -> list[Any] | None:
        if not paren_stack:
            return None
        top = paren_stack[-1]
        if (
            top[0] in ("for", "for_await")
            and not top[1]
            and not top[5]
            and len(brace_stack) == top[6]
            and len(bracket_stack) == top[7]
        ):
            return top
        return None

    def _pop_scopes_for_boundary() -> None:
        pd = len(paren_stack)
        bd = len(brace_stack)
        kd = len(bracket_stack)
        while arrow_scopes and pd <= arrow_scopes[-1][0] and bd <= arrow_scopes[-1][1] and kd <= arrow_scopes[-1][2]:
            arrow_scopes.pop()
        while ternary_stack and pd <= ternary_stack[-1][0] and bd <= ternary_stack[-1][1] and kd <= ternary_stack[-1][2]:
            ternary_stack.pop()

    def _at_stmt_level() -> bool:
        if not brace_stack:
            return not paren_stack and not bracket_stack
        top = brace_stack[-1]
        return (
            top[0] in ("block", "fn_expr_body", "class_body", "class_body_expr")
            and len(paren_stack) == top[4]
            and len(bracket_stack) == top[5]
        )

    def _apply_asi_if_needed() -> None:
        nonlocal prev_block_allowed, member_header_allowed
        _pop_scopes_for_boundary()
        _pop_var_decls_for_boundary()
        if _at_stmt_level():
            if brace_stack and brace_stack[-1][0] in ("class_body", "class_body_expr"):
                member_header_allowed = True
                prev_block_allowed = False
            else:
                prev_block_allowed = True

    if script.startswith("#!"):
        i = 2
        while i < n and script[i] not in _JS_LINE_TERMINATORS:
            i += 1
        if i < n:
            _emit(script[i])
            at_line_start = True
            saw_newline_since_tok = True
            i += 1

    while i < n:
        if in_template:
            ch = script[i]
            if ch == "\\" and i + 1 < n:
                i += 3 if (script[i + 1] == "\r" and i + 2 < n and script[i + 2] == "\n") else 2
                continue
            if ch == "`":
                _emit('""')
                prev_tok = "value"
                prev_was_dot = False
                prev_block_allowed = False
                after_export = False
                after_export_default = False
                arrow_body_brace_allowed = False
                saw_newline_since_tok = False
                pending_stmt_kind = None
                in_template = False
                at_line_start = False
                i += 1
                continue
            if ch == "$" and i + 1 < n and script[i + 1] == "{":
                _emit(' "" ')
                c_async, c_gen = _cur_scope()
                _push_brace(("template_expr", c_async, c_gen, False, len(paren_stack), len(bracket_stack)))
                prev_tok = "regex_prefix"
                prev_was_dot = False
                prev_block_allowed = False
                after_export = False
                after_export_default = False
                arrow_body_brace_allowed = False
                saw_newline_since_tok = False
                pending_stmt_kind = None
                in_template = False
                at_line_start = False
                i += 2
                continue
            i += 1
            continue

        ch = script[i]
        nxt = script[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and script[i] not in _JS_LINE_TERMINATORS:
                i += 1
            if i < n:
                _emit(script[i])
                at_line_start = True
                saw_newline_since_tok = True
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            saw_lt = False
            while i + 1 < n and not (script[i] == "*" and script[i + 1] == "/"):
                if script[i] in _JS_LINE_TERMINATORS:
                    saw_lt = True
                i += 1
            i = i + 2 if i + 1 < n else n
            _emit(" ")
            if saw_lt:
                at_line_start = True
                saw_newline_since_tok = True
            continue
        if not is_module and ch == "<" and script[i : i + 4] == "<!--":
            i += 4
            while i < n and script[i] not in _JS_LINE_TERMINATORS:
                i += 1
            if i < n:
                _emit(script[i])
                at_line_start = True
                saw_newline_since_tok = True
                i += 1
            continue
        if not is_module and at_line_start and ch == "-" and script[i : i + 3] == "-->":
            i += 3
            while i < n and script[i] not in _JS_LINE_TERMINATORS:
                i += 1
            if i < n:
                _emit(script[i])
                at_line_start = True
                saw_newline_since_tok = True
                i += 1
            continue
        if ch.isspace() or ch == "\ufeff" or ch in _JS_LINE_TERMINATORS:
            _emit(" " if ch == "\ufeff" else ch)
            if ch in _JS_LINE_TERMINATORS:
                at_line_start = True
                saw_newline_since_tok = True
            i += 1
            continue

        at_line_start = False
        prev_saw_newline = saw_newline_since_tok
        saw_newline_since_tok = False
        if prev_saw_newline:
            if not pending_gen:
                pending_async = False
                async_block_allowed = False
            pending_arrow_async = False
        saved_ready_body_scope = ready_body_scope
        ready_body_scope = None
        prev_after_export = after_export
        after_export = False
        prev_after_export_default = after_export_default
        after_export_default = False
        prev_arrow_body_brace_allowed = arrow_body_brace_allowed
        arrow_body_brace_allowed = False
        prev_asi_after_newline_kw = asi_after_newline_kw
        asi_after_newline_kw = False
        prev_expect_label_after_kw = expect_label_after_kw
        expect_label_after_kw = False
        prev_pending_static_member = pending_static_member
        pending_static_member = False
        prev_pending_accessor_member = pending_accessor_member
        pending_accessor_member = False
        prev_pending_async_member = pending_async_member
        pending_async_member = False
        prev_module_decl_state = module_decl_state
        if _at_module_top() and module_decl_state in (
            "import_start",
            "export_after_clause",
            "module_spec_done",
            "import_attrs",
        ):
            module_decl_state = None
        is_decl_assign = ch == "=" and nxt not in (">", "=")
        if prev_saw_newline and prev_asi_after_newline_kw:
            vd_top = _var_decl_at_top()
            if vd_top is not None and ch != "," and not is_decl_assign:
                var_decl_stack.pop()
            _pop_scopes_for_boundary()
            module_decl_state = None
            prev_tok = "regex_prefix"
            if _at_stmt_level() and (
                not brace_stack or brace_stack[-1][0] in ("block", "fn_expr_body")
            ):
                prev_block_allowed = True
        if (
            prev_saw_newline
            and prev_block_allowed
            and ch != ","
            and not is_decl_assign
            and saved_ready_body_scope is None
            and not prev_arrow_body_brace_allowed
            and not _at_class_body_brace(saved_ready_body_scope, prev_arrow_body_brace_allowed)
        ):
            _pop_var_decls_for_boundary()
        vd_top = _var_decl_at_top()
        if vd_top is not None:
            if ch == ",":
                if vd_top[0] not in ("after_binding", "in_init"):
                    var_decl_stack.pop()
            elif ch == "=" and nxt not in (">", "="):
                if vd_top[0] == "expect_binding":
                    var_decl_stack.pop()
            elif ch in ("[", "{"):
                if vd_top[0] == "after_binding":
                    var_decl_stack.pop()
            elif (
                not (_is_js_id_start(ch) or ch == "\\")
                and vd_top[0] in ("expect_binding", "after_binding")
            ):
                var_decl_stack.pop()

        if ch in ("'", '"'):
            if prev_saw_newline and prev_tok == "value":
                _apply_asi_if_needed()
            quote = ch
            _emit('""')
            i += 1
            while i < n:
                cur = script[i]
                if cur == "\\" and i + 1 < n:
                    i += 3 if (script[i + 1] == "\r" and i + 2 < n and script[i + 2] == "\n") else 2
                    continue
                if cur == quote:
                    i += 1
                    break
                if cur in _JS_STR_LINE_BREAKS:
                    _emit(cur)
                    at_line_start = True
                    saw_newline_since_tok = True
                    i += 1
                    break
                i += 1
            if _in_member_ctx() and (member_header_allowed or pending_gen):
                pending_method_name = True
                pending_method_async = pending_async
                pending_method_gen = pending_gen
            else:
                pending_method_name = False
            if _at_module_top():
                if prev_module_decl_state == "import_start" or module_decl_state == "expect_module_spec":
                    asi_after_newline_kw = True
                    module_decl_state = "module_spec_done"
                elif module_decl_state == "export_star_as":
                    module_decl_state = "export_star"
            prev_tok = "value"
            prev_was_dot = False
            prev_block_allowed = False
            pending_stmt_kind = None
            pending_async = False
            async_block_allowed = False
            pending_arrow_async = False
            pending_gen = False
            member_header_allowed = False
            continue
        if ch == "`":
            in_template = True
            prev_was_dot = False
            prev_block_allowed = False
            pending_stmt_kind = None
            pending_async = False
            async_block_allowed = False
            pending_arrow_async = False
            pending_gen = False
            pending_method_name = False
            member_header_allowed = False
            i += 1
            continue
        if ch == "/" and prev_tok in ("", "regex_prefix"):
            i += 1
            in_char_class = False
            while i < n:
                cur = script[i]
                if cur == "\\" and i + 1 < n:
                    i += 2
                    continue
                if cur in _JS_LINE_TERMINATORS:
                    _emit(cur)
                    at_line_start = True
                    saw_newline_since_tok = True
                    i += 1
                    break
                if cur == "[":
                    in_char_class = True
                elif cur == "]":
                    in_char_class = False
                elif cur == "/" and not in_char_class:
                    i += 1
                    while i < n and script[i].isascii() and script[i].isalpha():
                        i += 1
                    break
                i += 1
            _emit(" / / ")
            prev_tok = "value"
            prev_was_dot = False
            prev_block_allowed = False
            pending_stmt_kind = None
            pending_async = False
            async_block_allowed = False
            pending_arrow_async = False
            pending_gen = False
            pending_method_name = False
            member_header_allowed = False
            continue
        if ch == "=" and nxt == ">":
            for_top = _for_paren_at_binding_pos()
            if for_top is not None:
                for_top[1] = True
            _emit("=>")
            prev_tok = "regex_prefix"
            prev_was_dot = False
            prev_block_allowed = False
            arrow_body_brace_allowed = True
            pending_stmt_kind = None
            arrow_is_async = pending_arrow_async
            pending_arrow_async = False
            arrow_scopes.append(
                (len(paren_stack), len(brace_stack), len(bracket_stack), arrow_is_async, len(ternary_stack))
            )
            ready_body_scope = (arrow_is_async, False, False, True)
            pending_async = False
            async_block_allowed = False
            pending_gen = False
            pending_method_name = False
            member_header_allowed = False
            i += 2
            continue
        if ch == "{":
            vd_top = _var_decl_at_top()
            if (
                prev_saw_newline
                and prev_tok == "value"
                and not _at_class_body_brace(saved_ready_body_scope, prev_arrow_body_brace_allowed)
                and saved_ready_body_scope is None
                and not prev_block_allowed
                and not prev_arrow_body_brace_allowed
                and not (vd_top is not None and vd_top[0] == "expect_binding")
            ):
                _apply_asi_if_needed()
                vd_top = _var_decl_at_top()
            if vd_top is not None and vd_top[0] == "expect_binding":
                vd_top[0] = "in_init"
            if _at_module_top() and prev_after_export:
                _push_brace(("export_clause", False, False, False, len(paren_stack), len(bracket_stack)))
                _emit(ch)
                prev_tok = "regex_prefix"
                prev_was_dot = False
                prev_block_allowed = False
                pending_stmt_kind = None
                pending_async = False
                async_block_allowed = False
                pending_arrow_async = False
                pending_gen = False
                pending_method_name = False
                member_header_allowed = False
                i += 1
                continue
            if _at_module_top() and (prev_module_decl_state == "import_start" or module_decl_state == "import_clause"):
                module_decl_state = "import_clause"
                c_async, c_gen = _cur_scope()
                _push_brace(("expr", c_async, c_gen, False, len(paren_stack), len(bracket_stack)))
                _emit(ch)
                prev_tok = "regex_prefix"
                prev_was_dot = False
                prev_block_allowed = False
                pending_stmt_kind = None
                pending_async = False
                async_block_allowed = False
                pending_arrow_async = False
                pending_gen = False
                pending_method_name = False
                member_header_allowed = True
                i += 1
                continue
            if _at_class_body_brace(saved_ready_body_scope, prev_arrow_body_brace_allowed):
                c_is_expr, _, _, _ = class_header_stack.pop()
                c_kind = "class_body_expr" if c_is_expr else "class_body"
                outer_async, outer_gen = _cur_scope()
                class_outer_scopes.append((len(brace_stack), outer_async, outer_gen))
                _push_brace((c_kind, False, False, True, len(paren_stack), len(bracket_stack)))
                member_header_allowed = True
            elif prev_block_allowed or prev_arrow_body_brace_allowed:
                if saved_ready_body_scope is not None:
                    b_async, b_gen, b_is_expr, pops_arrow = saved_ready_body_scope
                    if pops_arrow and arrow_scopes:
                        arrow_scopes.pop()
                    b_kind = "fn_expr_body" if b_is_expr else "block"
                    _push_brace((b_kind, b_async, b_gen, True, len(paren_stack), len(bracket_stack)))
                elif prev_pending_static_member:
                    _push_brace(("block", False, False, True, len(paren_stack), len(bracket_stack)))
                else:
                    b_async, b_gen = _cur_scope()
                    _push_brace(("block", b_async, b_gen, False, len(paren_stack), len(bracket_stack)))
                member_header_allowed = False
            else:
                c_async, c_gen = _cur_scope()
                _push_brace(("expr", c_async, c_gen, False, len(paren_stack), len(bracket_stack)))
                member_header_allowed = True
            _emit(ch)
            prev_tok = "regex_prefix"
            prev_was_dot = False
            prev_block_allowed = brace_stack[-1][0] in ("block", "fn_expr_body", "class_body")
            pending_stmt_kind = None
            pending_async = False
            async_block_allowed = False
            pending_arrow_async = False
            pending_gen = False
            pending_method_name = False
            i += 1
            continue
        if ch == "}":
            prev_was_dot = False
            pending_stmt_kind = None
            pending_async = False
            async_block_allowed = False
            pending_arrow_async = False
            pending_gen = False
            pending_method_name = False
            if brace_stack:
                b_kind, _, _, _, _, _ = brace_stack.pop()
                if fn_brace_scopes and fn_brace_scopes[-1][0] == len(brace_stack):
                    fn_brace_scopes.pop()
                if class_outer_scopes and class_outer_scopes[-1][0] == len(brace_stack):
                    class_outer_scopes.pop()
                while arrow_scopes and len(brace_stack) < arrow_scopes[-1][1]:
                    arrow_scopes.pop()
                while ternary_stack and len(brace_stack) < ternary_stack[-1][1]:
                    ternary_stack.pop()
                while class_header_stack and len(brace_stack) < class_header_stack[-1][1]:
                    class_header_stack.pop()
                while var_decl_stack and len(brace_stack) < var_decl_stack[-1][1]:
                    var_decl_stack.pop()
                if b_kind == "template_expr":
                    _emit(' "" ')
                    prev_tok = "value"
                    prev_block_allowed = False
                    in_template = True
                    member_header_allowed = False
                    i += 1
                    continue
                _emit(ch)
                if b_kind == "export_clause":
                    prev_tok = "regex_prefix"
                    prev_block_allowed = True
                    module_decl_state = "export_after_clause"
                elif b_kind in ("block", "class_body"):
                    prev_tok = "regex_prefix"
                    prev_block_allowed = True
                else:
                    prev_tok = "value"
                    prev_block_allowed = False
                    for_top = _for_paren_at_binding_pos()
                    if for_top is not None:
                        for_top[4] = True
                        for_top[8] = False
                member_header_allowed = bool(
                    _in_member_ctx()
                    and brace_stack
                    and brace_stack[-1][0] in ("class_body", "class_body_expr")
                    and b_kind in ("block", "class_body")
                )
            else:
                _emit(ch)
                prev_tok = "regex_prefix"
                prev_block_allowed = True
                member_header_allowed = False
            i += 1
            continue
        if ch == "(":
            p_kind = pending_stmt_kind or "expr"
            fn_meta: tuple[bool, bool, bool] | None = None
            arrow_cand = False
            if in_fn_header:
                fn_meta = (fn_header_async, fn_header_gen, fn_header_is_expr)
                in_fn_header = False
                fn_header_async = False
                fn_header_gen = False
                fn_header_is_expr = False
            elif pending_method_name:
                fn_meta = (pending_method_async, pending_method_gen, False)
                pending_method_name = False
                pending_method_async = False
                pending_method_gen = False
                pending_async = False
                async_block_allowed = False
                pending_gen = False
            elif prev_pending_static_member or prev_pending_accessor_member or prev_pending_async_member:
                fn_meta = (False, False, False)
                pending_async = False
                async_block_allowed = False
            elif pending_async:
                arrow_cand = True
                pending_async = False
                async_block_allowed = False
            is_grouping = (
                fn_meta is None
                and p_kind == "expr"
                and not arrow_cand
                and not prev_was_dot
                and prev_tok in ("", "regex_prefix")
            )
            paren_stack.append(
                [
                    p_kind,
                    False,
                    fn_meta,
                    arrow_cand,
                    False,
                    False,
                    len(brace_stack),
                    len(bracket_stack),
                    False,
                    is_grouping,
                    out_len,
                ]
            )
            if fn_meta is not None:
                fn_paren_scopes.append(
                    (
                        len(paren_stack) - 1,
                        len(paren_stack) + len(brace_stack) + len(bracket_stack),
                        fn_meta[0],
                        fn_meta[1],
                    )
                )
            pending_stmt_kind = None
            pending_arrow_async = False
            pending_gen = False
            member_header_allowed = False
            prev_was_dot = False
            prev_block_allowed = False
            _emit(ch)
            prev_tok = "regex_prefix"
            i += 1
            continue
        if ch == ")":
            if paren_stack:
                p_kind, _, fn_meta, arrow_cand, _, _, _, _, _, is_grouping, open_idx = paren_stack.pop()
                if is_grouping:
                    grouping_close_to_open[out_len] = open_idx
                if fn_paren_scopes and fn_paren_scopes[-1][0] == len(paren_stack):
                    fn_paren_scopes.pop()
            else:
                p_kind, fn_meta, arrow_cand = "expr", None, False
            while arrow_scopes and len(paren_stack) < arrow_scopes[-1][0]:
                arrow_scopes.pop()
            while ternary_stack and len(paren_stack) < ternary_stack[-1][0]:
                ternary_stack.pop()
            while class_header_stack and len(paren_stack) < class_header_stack[-1][2]:
                class_header_stack.pop()
            while var_decl_stack and len(paren_stack) < var_decl_stack[-1][2]:
                var_decl_stack.pop()
            pending_stmt_kind = None
            pending_async = False
            async_block_allowed = False
            pending_gen = False
            pending_method_name = False
            member_header_allowed = False
            prev_was_dot = False
            if fn_meta is not None:
                ready_body_scope = (fn_meta[0], fn_meta[1], fn_meta[2], False)
                prev_block_allowed = True
                prev_tok = "value"
            elif p_kind in ("for", "for_await", "stmt"):
                prev_block_allowed = True
                prev_tok = "regex_prefix"
            else:
                prev_block_allowed = False
                prev_tok = "value"
                for_top = _for_paren_at_binding_pos()
                if for_top is not None:
                    for_top[4] = True
                    for_top[8] = False
                if arrow_cand:
                    pending_arrow_async = True
            _emit(ch)
            i += 1
            continue
        if ch == "?" and nxt == "?":
            for_top = _for_paren_at_binding_pos()
            if for_top is not None:
                for_top[1] = True
            _emit("??")
            prev_tok = "regex_prefix"
            prev_was_dot = False
            prev_block_allowed = False
            pending_stmt_kind = None
            pending_async = False
            async_block_allowed = False
            pending_arrow_async = False
            pending_gen = False
            pending_method_name = False
            member_header_allowed = False
            i += 2
            continue
        if ch == "?" and nxt == "." and not (i + 2 < n and script[i + 2].isdigit()):
            _emit("?.")
            prev_tok = "regex_prefix"
            prev_was_dot = True
            prev_block_allowed = False
            pending_stmt_kind = None
            pending_async = False
            async_block_allowed = False
            pending_arrow_async = False
            pending_gen = False
            pending_method_name = False
            member_header_allowed = False
            i += 2
            continue
        if ch in ("+", "-") and nxt == ch:
            is_postfix_update = not prev_saw_newline and prev_tok == "value"
            if prev_saw_newline and prev_tok == "value":
                _apply_asi_if_needed()
            for_top = _for_paren_at_binding_pos()
            if for_top is not None:
                for_top[1] = True
            _emit(ch * 2)
            prev_tok = "value" if is_postfix_update else "regex_prefix"
            prev_was_dot = False
            prev_block_allowed = False
            pending_stmt_kind = None
            pending_async = False
            async_block_allowed = False
            pending_arrow_async = False
            pending_gen = False
            pending_method_name = False
            member_header_allowed = False
            i += 2
            continue
        if ch == "#" and i + 1 < n:
            priv_ident = _scan_js_ident(script, i + 1)
            if priv_ident is not None:
                if not prev_was_dot and prev_saw_newline and prev_tok == "value":
                    _apply_asi_if_needed()
                i = priv_ident[2]
                _emit("#priv")
                for_top = _for_paren_at_binding_pos()
                if for_top is not None:
                    for_top[4] = True
                    for_top[8] = False
                if not prev_was_dot and _in_member_ctx() and (
                    member_header_allowed or pending_gen
                ):
                    pending_method_name = True
                    pending_method_async = pending_async
                    pending_method_gen = pending_gen
                else:
                    pending_method_name = False
                prev_tok = "value"
                prev_was_dot = False
                prev_block_allowed = False
                pending_stmt_kind = None
                pending_async = False
                async_block_allowed = False
                pending_arrow_async = False
                pending_gen = False
                member_header_allowed = False
                continue
        ident_res = _scan_js_ident(script, i)
        if ident_res is not None:
            word, has_escape, i = ident_res
            if word.isascii():
                _emit(word)
            else:
                _emit("__u_id__")
            if prev_was_dot:
                for_top = _for_paren_at_binding_pos()
                if for_top is not None:
                    for_top[4] = True
                    for_top[8] = False
                prev_tok = "value"
                prev_block_allowed = False
                pending_stmt_kind = None
                pending_async = False
                async_block_allowed = False
                pending_arrow_async = False
                pending_gen = False
                pending_method_name = False
                member_header_allowed = False
                prev_was_dot = False
                continue

            if prev_expect_label_after_kw and not prev_saw_newline and not prev_was_dot:
                asi_after_newline_kw = True
                prev_tok = "value"
                prev_block_allowed = False
                pending_stmt_kind = None
                pending_async = False
                async_block_allowed = False
                pending_arrow_async = False
                pending_gen = False
                pending_method_name = False
                member_header_allowed = False
                prev_was_dot = False
                continue

            vd_top = _var_decl_at_top()
            if vd_top is not None:
                if vd_top[0] == "expect_binding":
                    vd_top[0] = "after_binding"
                    asi_after_newline_kw = True
                    prev_tok = "value"
                    prev_block_allowed = False
                    pending_stmt_kind = None
                    pending_async = False
                    async_block_allowed = False
                    pending_arrow_async = False
                    pending_gen = False
                    pending_method_name = False
                    member_header_allowed = False
                    prev_was_dot = False
                    continue
                if vd_top[0] == "after_binding":
                    var_decl_stack.pop()

            if (
                prev_saw_newline
                and prev_tok == "value"
                and not in_fn_header
                and not (
                    class_header_stack
                    and (len(brace_stack), len(paren_stack), len(bracket_stack))
                    == class_header_stack[-1][1:]
                )
                and (has_escape or word not in ("in", "instanceof"))
                and not (not has_escape and word == "of" and _for_paren_at_binding_pos() is not None)
            ):
                _apply_asi_if_needed()

            if _at_module_top():
                if (
                    not has_escape
                    and prev_module_decl_state == "module_spec_done"
                    and (word == "with" or (not prev_saw_newline and word == "assert"))
                ):
                    module_decl_state = "import_attrs"
                    prev_block_allowed = True
                    prev_tok = "value"
                    pending_stmt_kind = None
                    pending_async = False
                    async_block_allowed = False
                    pending_arrow_async = False
                    pending_gen = False
                    pending_method_name = False
                    member_header_allowed = False
                    prev_was_dot = False
                    continue
                if not has_escape and prev_module_decl_state == "export_after_clause" and word == "from":
                    module_decl_state = "expect_module_spec"
                    prev_tok = "value"
                    prev_block_allowed = False
                    pending_stmt_kind = None
                    pending_async = False
                    async_block_allowed = False
                    pending_arrow_async = False
                    pending_gen = False
                    pending_method_name = False
                    member_header_allowed = False
                    prev_was_dot = False
                    continue
                if prev_module_decl_state == "import_start":
                    module_decl_state = "import_clause"
                    prev_tok = "value"
                    prev_block_allowed = False
                    pending_stmt_kind = None
                    pending_async = False
                    async_block_allowed = False
                    pending_arrow_async = False
                    pending_gen = False
                    pending_method_name = False
                    member_header_allowed = False
                    prev_was_dot = False
                    continue
                if module_decl_state == "import_clause":
                    if not has_escape and word == "from":
                        module_decl_state = "expect_module_spec"
                    elif not has_escape and word == "as":
                        module_decl_state = "import_clause_as"
                    prev_tok = "value"
                    prev_block_allowed = False
                    pending_stmt_kind = None
                    pending_async = False
                    async_block_allowed = False
                    pending_arrow_async = False
                    pending_gen = False
                    pending_method_name = False
                    member_header_allowed = False
                    prev_was_dot = False
                    continue
                if module_decl_state == "import_clause_as":
                    module_decl_state = "import_clause"
                    prev_tok = "value"
                    prev_block_allowed = False
                    pending_stmt_kind = None
                    pending_async = False
                    async_block_allowed = False
                    pending_arrow_async = False
                    pending_gen = False
                    pending_method_name = False
                    member_header_allowed = False
                    prev_was_dot = False
                    continue
                if module_decl_state == "export_star":
                    if not has_escape and word == "from":
                        module_decl_state = "expect_module_spec"
                        prev_tok = "value"
                        prev_block_allowed = False
                        pending_stmt_kind = None
                        pending_async = False
                        async_block_allowed = False
                        pending_arrow_async = False
                        pending_gen = False
                        pending_method_name = False
                        member_header_allowed = False
                        prev_was_dot = False
                        continue
                    if not has_escape and word == "as":
                        module_decl_state = "export_star_as"
                        prev_tok = "value"
                        prev_block_allowed = False
                        pending_stmt_kind = None
                        pending_async = False
                        async_block_allowed = False
                        pending_arrow_async = False
                        pending_gen = False
                        pending_method_name = False
                        member_header_allowed = False
                        prev_was_dot = False
                        continue
                    module_decl_state = None
                elif module_decl_state == "export_star_as":
                    module_decl_state = "export_star"
                    prev_tok = "value"
                    prev_block_allowed = False
                    pending_stmt_kind = None
                    pending_async = False
                    async_block_allowed = False
                    pending_arrow_async = False
                    pending_gen = False
                    pending_method_name = False
                    member_header_allowed = False
                    prev_was_dot = False
                    continue
                elif not has_escape and word == "import" and prev_block_allowed and module_decl_state is None:
                    module_decl_state = "import_start"
                    prev_tok = "value"
                    prev_block_allowed = False
                    pending_stmt_kind = None
                    pending_async = False
                    async_block_allowed = False
                    pending_arrow_async = False
                    pending_gen = False
                    pending_method_name = False
                    member_header_allowed = False
                    prev_was_dot = False
                    continue

            if _in_member_ctx() and (member_header_allowed or pending_gen):
                if (
                    not has_escape
                    and word == "async"
                    and not pending_async
                    and not pending_gen
                    and not prev_pending_accessor_member
                ):
                    for_top = _for_paren_at_binding_pos()
                    if for_top is not None:
                        for_top[4] = True
                        for_top[8] = False
                    async_block_allowed = prev_block_allowed or prev_after_export_default
                    pending_async = True
                    pending_async_member = True
                    pending_arrow_async = False
                    pending_method_name = False
                    prev_tok = "value"
                    prev_block_allowed = False
                    pending_stmt_kind = None
                    prev_was_dot = False
                    continue
                if (
                    not has_escape
                    and word == "static"
                    and not pending_async
                    and not pending_gen
                    and not prev_pending_accessor_member
                    and brace_stack
                    and brace_stack[-1][0] in ("class_body", "class_body_expr")
                ):
                    pending_static_member = True
                    prev_tok = "value"
                    prev_block_allowed = True
                    pending_stmt_kind = None
                    prev_was_dot = False
                    continue
                if (
                    not has_escape
                    and word in ("get", "set")
                    and not pending_async
                    and not pending_gen
                    and not prev_pending_accessor_member
                ):
                    pending_accessor_member = True
                    prev_tok = "value"
                    prev_block_allowed = False
                    pending_stmt_kind = None
                    prev_was_dot = False
                    continue
                pending_method_name = True
                pending_method_async = pending_async
                pending_method_gen = pending_gen
                pending_async = False
                async_block_allowed = False
                pending_arrow_async = False
                pending_gen = False
                prev_tok = "value"
                prev_block_allowed = False
                pending_stmt_kind = None
                member_header_allowed = False
                prev_was_dot = False
                continue

            if has_escape:
                for_top = _for_paren_at_binding_pos()
                if for_top is not None:
                    for_top[4] = True
                    for_top[8] = False
                if pending_async:
                    pending_arrow_async = True
                    pending_async = False
                    async_block_allowed = False
                prev_tok = "value"
                prev_block_allowed = False
                pending_stmt_kind = None
                member_header_allowed = False
                prev_was_dot = False
                continue

            if word == "async":
                if pending_async or pending_gen:
                    if member_header_allowed or pending_gen:
                        pending_method_name = True
                        pending_method_async = pending_async
                        pending_method_gen = pending_gen
                        pending_arrow_async = False
                        member_header_allowed = False
                    else:
                        pending_arrow_async = True
                        pending_method_name = False
                        member_header_allowed = False
                    pending_async = False
                    async_block_allowed = False
                    pending_gen = False
                    for_top = _for_paren_at_binding_pos()
                    if for_top is not None:
                        for_top[4] = True
                        for_top[8] = False
                else:
                    for_top = _for_paren_at_binding_pos()
                    if for_top is not None and for_top[8]:
                        for_top[4] = True
                        for_top[8] = False
                        prev_tok = "value"
                        prev_block_allowed = False
                        pending_stmt_kind = None
                        prev_was_dot = False
                        continue
                    if for_top is not None:
                        for_top[4] = True
                        for_top[8] = False
                    async_block_allowed = prev_block_allowed or prev_after_export_default
                    pending_async = True
                    pending_arrow_async = False
                    pending_method_name = False
                prev_tok = "value"
                prev_block_allowed = False
                pending_stmt_kind = None
                prev_was_dot = False
                continue
            if word == "function":
                in_fn_header = True
                fn_header_async = pending_async
                fn_header_gen = False
                fn_header_is_expr = not (
                    async_block_allowed
                    if pending_async
                    else (prev_block_allowed or prev_after_export_default)
                )
                pending_async = False
                async_block_allowed = False
                pending_arrow_async = False
                pending_gen = False
                pending_method_name = False
                prev_tok = "value"
                prev_block_allowed = False
                pending_stmt_kind = None
                member_header_allowed = False
                prev_was_dot = False
                continue
            if (
                word == "extends"
                and class_header_stack
                and (len(brace_stack), len(paren_stack), len(bracket_stack)) == class_header_stack[-1][1:]
            ):
                prev_tok = "regex_prefix"
                prev_block_allowed = False
                pending_stmt_kind = None
                pending_async = False
                async_block_allowed = False
                pending_arrow_async = False
                pending_gen = False
                pending_method_name = False
                member_header_allowed = False
                prev_was_dot = False
                continue
            if word == "class":
                class_header_stack.append(
                    (
                        not (prev_block_allowed or prev_after_export_default),
                        len(brace_stack),
                        len(paren_stack),
                        len(bracket_stack),
                    )
                )
                pending_async = False
                async_block_allowed = False
                pending_arrow_async = False
                pending_gen = False
                pending_method_name = False
                prev_tok = "value"
                prev_block_allowed = False
                pending_stmt_kind = None
                member_header_allowed = False
                prev_was_dot = False
                continue
            if word in ("of", "await", "yield"):
                if member_header_allowed or pending_gen:
                    pending_method_name = True
                    pending_method_async = pending_async
                    pending_method_gen = pending_gen
                    pending_async = False
                    async_block_allowed = False
                    pending_arrow_async = False
                    pending_gen = False
                    prev_tok = "value"
                    prev_block_allowed = False
                    pending_stmt_kind = None
                    member_header_allowed = False
                    prev_was_dot = False
                    continue
                for_top = _for_paren_at_binding_pos()
                if word == "of":
                    if pending_async and not (for_top is not None and for_top[0] == "for_await"):
                        if for_top is not None:
                            for_top[1] = True
                        pending_arrow_async = True
                        prev_tok = "value"
                    elif for_top is not None:
                        if not for_top[4]:
                            for_top[4] = True
                            for_top[8] = False
                            prev_tok = "value"
                        elif prev_tok == "value":
                            for_top[5] = True
                            for_top[8] = False
                            prev_tok = "regex_prefix"
                        else:
                            prev_tok = "value"
                        pending_arrow_async = False
                    else:
                        pending_arrow_async = False
                        prev_tok = "value"
                elif pending_async:
                    if for_top is not None:
                        for_top[4] = True
                        for_top[8] = False
                    pending_arrow_async = True
                    prev_tok = "value"
                elif word == "await":
                    if for_top is not None:
                        for_top[4] = True
                        for_top[8] = False
                    c_async, _ = _cur_scope()
                    prev_tok = "regex_prefix" if c_async else "value"
                    pending_arrow_async = False
                else:
                    if for_top is not None:
                        for_top[4] = True
                        for_top[8] = False
                    _, c_gen = _cur_scope()
                    prev_tok = "regex_prefix" if c_gen else "value"
                    asi_after_newline_kw = c_gen
                    pending_arrow_async = False
                prev_block_allowed = False
                if word == "await" and pending_stmt_kind == "for":
                    pending_stmt_kind = "for_await"
                else:
                    pending_stmt_kind = None
                pending_async = False
                async_block_allowed = False
                pending_gen = False
                pending_method_name = False
                member_header_allowed = False
                prev_was_dot = False
                continue

            if in_fn_header:
                # Named function declaration/expression name.
                prev_tok = "value"
                prev_block_allowed = False
                pending_stmt_kind = None
            else:
                if (
                    word in ("var", "let")
                    and _at_stmt_level()
                    and prev_block_allowed
                    and (not brace_stack or brace_stack[-1][0] in ("block", "fn_expr_body"))
                ):
                    var_decl_stack.append(
                        ["expect_binding", len(brace_stack), len(paren_stack), len(bracket_stack)]
                    )
                if word == "export":
                    prev_tok = "value"
                    prev_block_allowed = True
                    after_export = True
                    pending_stmt_kind = None
                    pending_async = False
                    async_block_allowed = False
                    pending_arrow_async = False
                    pending_gen = False
                    pending_method_name = False
                    member_header_allowed = False
                    prev_was_dot = False
                    continue
                if word == "default" and prev_after_export:
                    prev_tok = "regex_prefix"
                    prev_block_allowed = False
                    after_export_default = True
                    pending_stmt_kind = None
                    pending_async = False
                    async_block_allowed = False
                    pending_arrow_async = False
                    pending_gen = False
                    pending_method_name = False
                    member_header_allowed = False
                    prev_was_dot = False
                    continue
                for_top = _for_paren_at_binding_pos()
                if for_top is not None:
                    if word in ("var", "let", "const"):
                        if for_top[8] and word == "let":
                            for_top[4] = True
                            for_top[8] = False
                        elif not for_top[4]:
                            for_top[8] = True
                    else:
                        for_top[4] = True
                        for_top[8] = False
                if member_header_allowed or pending_gen:
                    pending_method_name = True
                    pending_method_async = pending_async
                    pending_method_gen = pending_gen
                    pending_async = False
                    async_block_allowed = False
                    pending_gen = False
                elif pending_async:
                    pending_arrow_async = True
                    pending_async = False
                    async_block_allowed = False
                prev_tok = "regex_prefix" if word in _JS_REGEX_PREFIX_KEYWORDS else "value"
                prev_block_allowed = word in _JS_BLOCK_BEFORE_KEYWORDS
                if word in ("return", "break", "continue", "debugger"):
                    asi_after_newline_kw = True
                    if word in ("break", "continue"):
                        expect_label_after_kw = True
                if word == "for":
                    pending_stmt_kind = "for"
                elif word in _JS_STMT_PAREN_KEYWORDS:
                    pending_stmt_kind = "stmt"
                else:
                    pending_stmt_kind = None
            member_header_allowed = False
            prev_was_dot = False
            continue
        if ch == "." and script[i : i + 3] == "...":
            _emit("...")
            prev_tok = "regex_prefix"
            prev_was_dot = False
            prev_block_allowed = False
            pending_stmt_kind = None
            pending_async = False
            async_block_allowed = False
            pending_arrow_async = False
            pending_gen = False
            pending_method_name = False
            member_header_allowed = False
            i += 3
            continue
        if ("0" <= ch <= "9") or (ch == "." and i + 1 < n and "0" <= script[i + 1] <= "9"):
            if prev_saw_newline and prev_tok == "value":
                _apply_asi_if_needed()
            start = i
            radix_prefix = script[i : i + 2].lower()
            radix_digits = (
                "0123456789abcdefABCDEF_"
                if radix_prefix == "0x"
                else "01_"
                if radix_prefix == "0b"
                else "01234567_"
                if radix_prefix == "0o"
                else ""
            )
            saw_dot = ch == "."
            saw_exp = False
            is_legacy_octal = False
            is_non_octal_decimal = False
            if not radix_digits and ch == "0" and i + 1 < n and "0" <= script[i + 1] <= "9":
                j = i + 1
                while j < n and "0" <= script[j] <= "9":
                    j += 1
                if all(d in "01234567" for d in script[i + 1 : j]):
                    is_legacy_octal = True
                else:
                    is_non_octal_decimal = True
                i = j
            else:
                i += 2 if (radix_digits or ch == ".") else 1
            while not is_legacy_octal and i < n:
                cur = script[i]
                if radix_digits:
                    if cur in radix_digits:
                        i += 1
                        continue
                    if cur == "n":
                        i += 1
                    break
                if ("0" <= cur <= "9") or cur == "_":
                    i += 1
                    continue
                if cur == "." and not saw_dot and not saw_exp:
                    saw_dot = True
                    i += 1
                    continue
                if cur in "eE" and not saw_exp:
                    saw_exp = True
                    i += 2 if (i + 1 < n and script[i + 1] in "+-") else 1
                    continue
                if cur == "n" and not saw_dot and not saw_exp and not is_non_octal_decimal:
                    i += 1
                    break
                break
            _emit(script[start:i])
            if _in_member_ctx() and (member_header_allowed or pending_gen):
                pending_method_name = True
                pending_method_async = pending_async
                pending_method_gen = pending_gen
            else:
                pending_method_name = False
            prev_tok = "value"
            prev_was_dot = False
            prev_block_allowed = False
            pending_stmt_kind = None
            pending_async = False
            async_block_allowed = False
            pending_arrow_async = False
            pending_gen = False
            member_header_allowed = False
            continue
        if ch == "[":
            vd_top = _var_decl_at_top()
            if vd_top is not None and vd_top[0] == "expect_binding":
                vd_top[0] = "in_init"
            if (
                prev_saw_newline
                and pending_method_name
                and _in_member_ctx()
                and brace_stack[-1][0] in ("class_body", "class_body_expr")
            ):
                member_header_allowed = True
                pending_method_name = False
                pending_async = False
                pending_gen = False
            is_comp = bool(
                _in_member_ctx() and (member_header_allowed or pending_gen)
            )
            bracket_stack.append(
                (is_comp, pending_async if is_comp else False, pending_gen if is_comp else False)
            )
            if (
                is_comp
                and brace_stack
                and brace_stack[-1][0] in ("class_body", "class_body_expr")
                and class_outer_scopes
                and class_outer_scopes[-1][0] == len(brace_stack) - 1
            ):
                comp_bracket_scopes.append(
                    (
                        len(bracket_stack) - 1,
                        len(paren_stack) + len(brace_stack) + len(bracket_stack),
                        class_outer_scopes[-1][1],
                        class_outer_scopes[-1][2],
                    )
                )
            _emit(ch)
            prev_tok = "regex_prefix"
            prev_was_dot = False
            prev_block_allowed = False
            pending_stmt_kind = None
            pending_async = False
            async_block_allowed = False
            pending_arrow_async = False
            pending_gen = False
            pending_method_name = False
            member_header_allowed = False
            i += 1
            continue
        if ch == "]":
            if bracket_stack:
                is_comp, comp_async, comp_gen = bracket_stack.pop()
                if comp_bracket_scopes and comp_bracket_scopes[-1][0] == len(bracket_stack):
                    comp_bracket_scopes.pop()
            else:
                is_comp, comp_async, comp_gen = False, False, False
            while arrow_scopes and len(bracket_stack) < arrow_scopes[-1][2]:
                arrow_scopes.pop()
            while ternary_stack and len(bracket_stack) < ternary_stack[-1][2]:
                ternary_stack.pop()
            while class_header_stack and len(bracket_stack) < class_header_stack[-1][3]:
                class_header_stack.pop()
            while var_decl_stack and len(bracket_stack) < var_decl_stack[-1][3]:
                var_decl_stack.pop()
            _emit(ch)
            prev_tok = "value"
            prev_was_dot = False
            prev_block_allowed = False
            pending_stmt_kind = None
            pending_async = False
            async_block_allowed = False
            pending_arrow_async = False
            pending_gen = False
            if is_comp:
                pending_method_name = True
                pending_method_async = comp_async
                pending_method_gen = comp_gen
            else:
                pending_method_name = False
                for_top = _for_paren_at_binding_pos()
                if for_top is not None:
                    for_top[4] = True
                    for_top[8] = False
            member_header_allowed = False
            i += 1
            continue
        if ch == "*" and in_fn_header:
            fn_header_gen = True
            _emit(ch)
            prev_tok = "regex_prefix"
            prev_was_dot = False
            i += 1
            continue
        if (
            ch == "*"
            and prev_saw_newline
            and pending_method_name
            and _in_member_ctx()
            and brace_stack[-1][0] in ("class_body", "class_body_expr")
        ):
            member_header_allowed = True
            pending_method_name = False
            pending_async = False
            pending_gen = False
        if ch == "*" and member_header_allowed:
            pending_gen = True
            _emit(ch)
            prev_tok = "regex_prefix"
            prev_was_dot = False
            i += 1
            continue
        if ch == "*" and _at_module_top() and (prev_after_export or prev_module_decl_state == "import_start"):
            module_decl_state = "export_star" if prev_after_export else "import_clause"
            _emit(ch)
            prev_tok = "value"
            prev_was_dot = False
            prev_block_allowed = False
            pending_stmt_kind = None
            pending_async = False
            async_block_allowed = False
            pending_arrow_async = False
            pending_gen = False
            pending_method_name = False
            member_header_allowed = False
            i += 1
            continue
        if ((ch == "!" and nxt != "=") or ch == "~") and prev_saw_newline and prev_tok == "value":
            _apply_asi_if_needed()
        _emit(ch)
        if ch == ";":
            if (
                paren_stack
                and len(brace_stack) == paren_stack[-1][6]
                and len(bracket_stack) == paren_stack[-1][7]
            ):
                paren_stack[-1][1] = True
            prev_block_allowed = True
            member_header_allowed = bool(
                _in_member_ctx() and brace_stack[-1][0] in ("class_body", "class_body_expr")
            )
            module_decl_state = None
            _pop_scopes_for_boundary()
            _pop_class_headers_for_boundary()
            _pop_var_decls_for_boundary()
            in_fn_header = False
        elif ch == ",":
            for_top = _for_paren_at_binding_pos()
            if for_top is not None:
                for_top[1] = True
            vd_top = _var_decl_at_top()
            if vd_top is not None and vd_top[0] in ("after_binding", "in_init"):
                vd_top[0] = "expect_binding"
            prev_block_allowed = False
            member_header_allowed = bool(_in_member_ctx() and brace_stack[-1][0] == "expr")
            _pop_scopes_for_boundary()
        elif ch == "=" and nxt not in (">", "="):
            for_top = _for_paren_at_binding_pos()
            if for_top is not None:
                for_top[1] = True
            vd_top = _var_decl_at_top()
            if vd_top is not None and vd_top[0] == "after_binding":
                vd_top[0] = "in_init"
            prev_block_allowed = False
            member_header_allowed = False
        elif ch == "?":
            ternary_stack.append((len(paren_stack), len(brace_stack), len(bracket_stack)))
            prev_block_allowed = False
            member_header_allowed = False
        elif ch == ":":
            cur_depth = (len(paren_stack), len(brace_stack), len(bracket_stack))
            if ternary_stack and cur_depth == ternary_stack[-1]:
                ternary_stack.pop()
                new_tlen = len(ternary_stack)
                while arrow_scopes and arrow_scopes[-1][:3] == cur_depth and arrow_scopes[-1][4] > new_tlen:
                    arrow_scopes.pop()
                prev_block_allowed = False
            elif _at_stmt_level() and (not brace_stack or brace_stack[-1][0] in ("block", "fn_expr_body")):
                prev_block_allowed = True
            else:
                prev_block_allowed = False
            member_header_allowed = False
        else:
            prev_block_allowed = False
            member_header_allowed = False
        if ch != ".":
            for_top = _for_paren_at_binding_pos()
            if for_top is not None:
                for_top[1] = True
        prev_was_dot = ch == "."
        pending_stmt_kind = None
        pending_async = False
        async_block_allowed = False
        pending_arrow_async = False
        pending_gen = False
        pending_method_name = False
        prev_tok = "regex_prefix"
        i += 1

    return ("".join(out), grouping_close_to_open)


def _strip_js_strings_and_comments(script: str, *, is_module: bool = False) -> str:
    """Strip JS comments, strings, nested template literals, and RegExp literals in linear time."""
    return _strip_js_strings_and_comments_with_parens(script, is_module=is_module)[0]


def _is_cf_challenge_platform_path(path: str) -> bool:
    norm = path
    while norm.startswith(("/./", "//")):
        norm = norm[2:] if norm.startswith("/./") else norm[1:]
    return norm.startswith("/cdn-cgi/challenge-platform/")


def _url_host_and_path(url: str) -> tuple[str, str]:
    if not url:
        return ("", "")
    try:
        parsed = urlsplit(url)
    except ValueError:
        return ("", "")
    scheme = (parsed.scheme or "").lower()
    if scheme and scheme not in {"http", "https"}:
        return ("", "")
    path = (parsed.path or "").lower()
    if path and not path.startswith("/"):
        path = "/" + path
    return ((parsed.hostname or "").strip(".").lower(), path)


def _is_passive_recaptcha_v3_url(url: str) -> bool:
    host, path = _url_host_and_path(url)
    if not ((_domain_matches(host, "google.com") or _domain_matches(host, "recaptcha.net")) and "/recaptcha" in path):
        return False
    try:
        query = urlsplit(url).query
    except ValueError:
        return False
    if not query:
        return False
    render_vals = [
        val
        for k, vals in parse_qs(query, keep_blank_values=False).items()
        if k.lower() == "render"
        for val in vals
    ]
    return any(val.strip().lower() not in {"", "explicit"} for val in render_vals)


_JS_NON_CALLABLE_PREFIX_KEYWORDS: frozenset[str] = frozenset(
    {
        "typeof",
        "void",
        "delete",
        "new",
        "in",
        "instanceof",
        "return",
        "throw",
        "case",
    }
)


def _walk_back_member_chain(
    chunk: str,
    start_limit: int,
    left: int,
    orig_chunk: str | None = None,
) -> int:
    src = orig_chunk if orig_chunk is not None else chunk
    while left > start_limit:
        p = left
        while p > start_limit and chunk[p - 1].isspace():
            p -= 1
        if p <= start_limit or chunk[p - 1] != ".":
            break
        dot_p = p - 1
        if dot_p > start_limit and chunk[dot_p - 1] == "?":
            dot_p -= 1
        p2 = dot_p
        progressed = False
        while p2 > start_limit:
            while p2 > start_limit and chunk[p2 - 1].isspace():
                p2 -= 1
            if p2 <= start_limit:
                break
            tail_ch = chunk[p2 - 1]
            if tail_ch in (")", "]"):
                open_ch = "(" if tail_ch == ")" else "["
                depth = 1
                q = p2 - 1
                while q > start_limit and depth > 0:
                    q -= 1
                    cur = chunk[q]
                    if cur == tail_ch:
                        depth += 1
                    elif cur == open_ch:
                        depth -= 1
                if depth != 0:
                    return left
                left = q
                progressed = True
                p2 = q
                while p2 > start_limit and chunk[p2 - 1].isspace():
                    p2 -= 1
                if p2 >= start_limit + 2 and chunk[p2 - 1] == "." and chunk[p2 - 2] == "?":
                    p2 -= 2
                continue
            id_end = p2
            while p2 > start_limit and (chunk[p2 - 1].isalnum() or chunk[p2 - 1] in "_$"):
                p2 -= 1
            if p2 == id_end:
                break
            pre = p2
            while pre > start_limit and chunk[pre - 1].isspace():
                pre -= 1
            preceded_by_dot = pre > start_limit and chunk[pre - 1] == "."
            if not preceded_by_dot and src[p2:id_end] in _JS_NON_CALLABLE_PREFIX_KEYWORDS:
                break
            left = p2
            progressed = True
            break
        if not progressed:
            break
    return left


def _is_ternary_question(chunk: str, idx: int, end: int) -> bool:
    if chunk[idx] != "?":
        return False
    if idx + 1 < end and chunk[idx + 1] == "?":
        return False
    return not (
        idx + 1 < end
        and chunk[idx + 1] == "."
        and not (idx + 2 < end and chunk[idx + 2].isdigit())
    )


def _top_level_tail_after_comma(chunk: str, start: int, end: int) -> tuple[str, bool, int]:
    depth_p = depth_b = depth_c = 0
    last_comma = -1
    ternary_depth = 0
    arrow_depths: list[int] = []
    i = start
    while i < end:
        ch = chunk[i]
        if ch == "(":
            depth_p += 1
        elif ch == ")" and depth_p > 0:
            depth_p -= 1
        elif ch == "[":
            depth_b += 1
        elif ch == "]" and depth_b > 0:
            depth_b -= 1
        elif ch == "{":
            depth_c += 1
        elif ch == "}" and depth_c > 0:
            depth_c -= 1
        elif depth_p == 0 and depth_b == 0 and depth_c == 0:
            if ch == ",":
                last_comma = i
                ternary_depth = 0
                arrow_depths.clear()
            elif ch == "?":
                if _is_ternary_question(chunk, i, end):
                    ternary_depth += 1
                elif i + 1 < end and chunk[i + 1] in ("?", "."):
                    i += 1
            elif ch == ":":
                if ternary_depth > 0:
                    ternary_depth -= 1
                    while arrow_depths and arrow_depths[-1] > ternary_depth:
                        arrow_depths.pop()
            elif ch == "=" and i + 1 < end and chunk[i + 1] == ">":
                arrow_depths.append(ternary_depth)
                i += 1
        i += 1
    tail_start = last_comma + 1 if last_comma >= start else start
    return (chunk[tail_start:end].strip(), bool(arrow_depths), ternary_depth)


def _is_valid_aws_waf_value_prefix(tail: str, *, allow_question: bool) -> bool:
    if not tail:
        return True
    if tail.endswith(("&&", "||", "??", ":")):
        return True
    if allow_question and tail.endswith("?"):
        return True
    if tail.endswith(("&&=", "||=", "??=")):
        return True
    return tail.endswith("=") and not tail.endswith(
        ("==", "!=", "<=", ">=", "=>", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=")
    )


def _scan_branch_close_paren(chunk: str, pos: int, *, is_ternary_true: bool) -> tuple[int, str] | None:
    depth_p = depth_b = depth_c = 0
    n = len(chunk)
    i = pos
    while i < n:
        ch = chunk[i]
        if ch == "(":
            depth_p += 1
        elif ch == ")":
            if depth_p == 0 and depth_b == 0 and depth_c == 0:
                return (i, "ternary_true" if is_ternary_true else "logical_lhs")
            if depth_p > 0:
                depth_p -= 1
        elif ch == "[":
            depth_b += 1
        elif ch == "]" and depth_b > 0:
            depth_b -= 1
        elif ch == "{":
            depth_c += 1
        elif ch == "}" and depth_c > 0:
            depth_c -= 1
        elif depth_p == 0 and depth_b == 0 and depth_c == 0:
            if ch == ",":
                return None
            if ch == "?":
                if (
                    i + 1 < n
                    and chunk[i + 1] == "."
                    and not (i + 2 < n and chunk[i + 2].isdigit())
                ):
                    i += 2
                    continue
                if i + 1 < n and chunk[i + 1] == "?" and (i + 2 >= n or chunk[i + 2] != "="):
                    i += 2
                    continue
                if not is_ternary_true:
                    return None
            elif not is_ternary_true:
                if ch == "=" and i + 1 < n and chunk[i + 1] == ">":
                    return None
                if ch == ":":
                    is_ternary_true = True
        i += 1
    return None


def _collect_aws_waf_branch_closes(
    chunk: str,
    pos: int,
    grouping_close_to_open: Mapping[int, int],
) -> tuple[list[tuple[int, str]], int]:
    n = len(chunk)
    closes: list[tuple[int, str]] = []
    while True:
        p = pos
        while p < n and chunk[p].isspace():
            p += 1
        if p < n and chunk[p] == ")":
            if p in grouping_close_to_open:
                closes.append((p, "direct"))
                pos = p + 1
                continue
            break
        if p < n and chunk[p] == ":":
            branch_res = _scan_branch_close_paren(chunk, p + 1, is_ternary_true=True)
            if branch_res is not None and branch_res[0] in grouping_close_to_open:
                closes.append(branch_res)
                pos = branch_res[0] + 1
                continue
            break
        if (
            p + 1 < n
            and chunk[p : p + 2] in ("||", "??")
            and (p + 2 >= n or chunk[p + 2] != "=")
        ):
            branch_res = _scan_branch_close_paren(chunk, p + 2, is_ternary_true=False)
            if branch_res is not None and branch_res[0] in grouping_close_to_open:
                closes.append(branch_res)
                pos = branch_res[0] + 1
                continue
            break
        break
    return (closes, pos)


def _has_aws_waf_captcha_call(
    chunk: str,
    grouping_close_to_open: Mapping[int, int],
    orig_chunk: str | None = None,
) -> bool:
    if "awswafcaptcha" not in chunk or "rendercaptcha" not in chunk:
        return False
    for m in _AWS_WAF_OBJ_RE.finditer(chunk):
        recv_closes, pos = _collect_aws_waf_branch_closes(chunk, m.end(), grouping_close_to_open)
        method_m = _AWS_WAF_METHOD_RE.match(chunk, pos)
        if method_m is None:
            continue
        callee_closes, pos = _collect_aws_waf_branch_closes(
            chunk, method_m.end(), grouping_close_to_open
        )
        if _AWS_WAF_OPEN_CALL_RE.match(chunk, pos) is None:
            continue
        if not recv_closes and not callee_closes:
            return True

        left = m.start()
        all_valid = True
        for close_idx, branch_kind in recv_closes + callee_closes:
            open_idx = grouping_close_to_open[close_idx]
            if open_idx >= left:
                all_valid = False
                break
            left = _walk_back_member_chain(chunk, open_idx + 1, left, orig_chunk=orig_chunk)
            tail, has_live_arrow, ternary_depth = _top_level_tail_after_comma(
                chunk, open_idx + 1, left
            )
            if has_live_arrow:
                all_valid = False
                break
            if branch_kind == "ternary_true":
                if ternary_depth <= 0 or not _is_valid_aws_waf_value_prefix(
                    tail, allow_question=True
                ):
                    all_valid = False
                    break
            elif branch_kind == "logical_lhs":
                if not _is_valid_aws_waf_value_prefix(tail, allow_question=True):
                    all_valid = False
                    break
            elif not _is_valid_aws_waf_value_prefix(tail, allow_question=False):
                all_valid = False
                break
            left = open_idx
        if all_valid:
            return True
    return False


def _has_http_200_url_candidate(url: str) -> bool:
    if not url:
        return False
    url_l = url.lower().translate(_URL_STRIP_TAB_NL_TRANS)
    if any(token in url_l for token in _HTTP_200_CANDIDATE_TOKENS):
        return True
    if "%" in url_l:
        decoded = unquote(url_l).lower().translate(_URL_STRIP_TAB_NL_TRANS)
        if any(token in decoded for token in _HTTP_200_CANDIDATE_TOKENS):
            return True
    return False


def _has_http_200_candidate(text_l: str) -> bool:
    if any(token in text_l for token in _HTTP_200_CANDIDATE_TOKENS) or (
        "just" in text_l and "moment" in text_l
    ):
        return True
    compact = text_l.translate(_URL_STRIP_TAB_NL_TRANS)
    if compact != text_l and any(token in compact for token in _HTTP_200_CANDIDATE_TOKENS):
        return True
    if "%" in compact:
        decoded = unquote(compact).lower().translate(_URL_STRIP_TAB_NL_TRANS)
        if any(token in decoded for token in _HTTP_200_CANDIDATE_TOKENS):
            return True
    return False


def _has_http_200_any_candidate(text_l: str, url: str) -> bool:
    return _has_http_200_candidate(text_l) or _has_http_200_url_candidate(url)


def _is_valid_json_container_iterative(text: str) -> bool:
    """Strictly validate RFC 8259 JSON whose root is an object, array, or string without recursion."""
    n = len(text)
    i = 0

    def _skip_ws(pos: int) -> int:
        while pos < n and text[pos] in _JSON_WS:
            pos += 1
        return pos

    def _scan_string(pos: int) -> int | None:
        if pos >= n or text[pos] != '"':
            return None
        pos += 1
        while pos < n:
            ch = text[pos]
            if ch == '"':
                return pos + 1
            if ord(ch) < 0x20:
                return None
            if ch == "\\":
                pos += 1
                if pos >= n:
                    return None
                esc = text[pos]
                if esc in '"\\/bfnrt':
                    pos += 1
                elif esc == "u":
                    if pos + 4 >= n:
                        return None
                    hex_part = text[pos + 1 : pos + 5]
                    if not all(c in "0123456789abcdefABCDEF" for c in hex_part):
                        return None
                    pos += 5
                else:
                    return None
            else:
                pos += 1
        return None

    def _scan_number(pos: int) -> int | None:
        if pos < n and text[pos] == "-":
            pos += 1
        if pos >= n:
            return None
        if text[pos] == "0":
            pos += 1
        elif "1" <= text[pos] <= "9":
            pos += 1
            while pos < n and "0" <= text[pos] <= "9":
                pos += 1
        else:
            return None
        if pos < n and text[pos] == ".":
            pos += 1
            if pos >= n or not ("0" <= text[pos] <= "9"):
                return None
            while pos < n and "0" <= text[pos] <= "9":
                pos += 1
        if pos < n and text[pos] in "eE":
            pos += 1
            if pos < n and text[pos] in "+-":
                pos += 1
            if pos >= n or not ("0" <= text[pos] <= "9"):
                return None
            while pos < n and "0" <= text[pos] <= "9":
                pos += 1
        return pos

    i = _skip_ws(i)
    if i >= n or text[i] not in '{["':
        return False
    stack: list[str] = []
    while True:
        i = _skip_ws(i)
        if not stack:
            if i >= n:
                return False
            ch = text[i]
            if ch == "{":
                stack.append("obj_start")
                i += 1
                continue
            if ch == "[":
                stack.append("arr_start")
                i += 1
                continue
            if ch == '"':
                end = _scan_string(i)
                if end is None:
                    return False
                return _skip_ws(end) == n
            return False

        state = stack[-1]
        if state == "arr_start":
            if i >= n:
                return False
            if text[i] == "]":
                stack.pop()
                i += 1
                if not stack:
                    return _skip_ws(i) == n
                continue
            stack[-1] = "arr_after_val"
            state = "need_val"
        elif state == "arr_after_val":
            if i >= n:
                return False
            if text[i] == "]":
                stack.pop()
                i += 1
                if not stack:
                    return _skip_ws(i) == n
                continue
            if text[i] == ",":
                stack[-1] = "arr_need_val"
                i += 1
                continue
            return False
        elif state == "arr_need_val":
            stack[-1] = "arr_after_val"
            state = "need_val"
        elif state == "obj_start":
            if i >= n:
                return False
            if text[i] == "}":
                stack.pop()
                i += 1
                if not stack:
                    return _skip_ws(i) == n
                continue
            end = _scan_string(i)
            if end is None:
                return False
            stack[-1] = "obj_need_colon"
            i = end
            continue
        elif state == "obj_need_key":
            end = _scan_string(i)
            if end is None:
                return False
            stack[-1] = "obj_need_colon"
            i = end
            continue
        elif state == "obj_need_colon":
            if i >= n or text[i] != ":":
                return False
            stack[-1] = "obj_need_val"
            i += 1
            continue
        elif state == "obj_need_val":
            stack[-1] = "obj_after_val"
            state = "need_val"
        elif state == "obj_after_val":
            if i >= n:
                return False
            if text[i] == "}":
                stack.pop()
                i += 1
                if not stack:
                    return _skip_ws(i) == n
                continue
            if text[i] == ",":
                stack[-1] = "obj_need_key"
                i += 1
                continue
            return False

        if i >= n:
            return False
        ch = text[i]
        if ch == "{":
            stack.append("obj_start")
            i += 1
        elif ch == "[":
            stack.append("arr_start")
            i += 1
        elif ch == '"':
            end = _scan_string(i)
            if end is None:
                return False
            i = end
        elif ch == "t" and text[i : i + 4] == "true":
            i += 4
        elif ch == "f" and text[i : i + 5] == "false":
            i += 5
        elif ch == "n" and text[i : i + 4] == "null":
            i += 4
        elif ch == "-" or ("0" <= ch <= "9"):
            end = _scan_number(i)
            if end is None:
                return False
            i = end
        else:
            return False


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-RFC-8259 JSON constant: {token}")


def _normalize_byte_buffer(
    raw: bytes | bytearray | memoryview,
) -> tuple[memoryview, bytes | None]:
    if isinstance(raw, bytes):
        return memoryview(raw), raw
    mv = memoryview(raw)
    if not mv.c_contiguous:
        data = mv.tobytes()
        return memoryview(data), data
    if mv.ndim != 1 or mv.format != "B":
        try:
            return mv.cast("B"), None
        except TypeError:
            data = mv.tobytes()
            return memoryview(data), data
    return mv, None


def _is_json_container_payload(
    text: str,
    raw: bytes | bytearray | memoryview | None = None,
) -> bool:
    if raw is not None:
        raw_mv, raw_bytes = _normalize_byte_buffer(raw)
        if len(raw_mv) == 0:
            return False
        prefix4 = raw_mv[:4].tobytes()
        if not (
            prefix4.startswith((codecs.BOM_UTF8, codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
            or b"\x00" in prefix4
        ):
            idx = 0
            mv_len = len(raw_mv)
            while idx < mv_len and raw_mv[idx] in (0x20, 0x09, 0x0A, 0x0D):
                idx += 1
            if idx >= mv_len or raw_mv[idx] not in (0x7B, 0x5B, 0x22):
                return False
        if raw_bytes is None:
            raw_bytes = raw_mv.tobytes()
        if raw_bytes.startswith(codecs.BOM_UTF8):
            raw_bytes = raw_bytes[len(codecs.BOM_UTF8) :]
            enc = "utf-8"
        else:
            enc = json.detect_encoding(raw_bytes)
        try:
            candidate = raw_bytes.decode(enc, errors="strict")
        except (UnicodeError, LookupError):
            return False
    else:
        candidate = text.removeprefix("\ufeff")
    stripped = candidate.lstrip(_JSON_WS)
    if not stripped or stripped[0] not in '{["':
        return False
    try:
        loaded = json.loads(
            stripped,
            parse_int=str,
            parse_float=str,
            parse_constant=_reject_json_constant,
        )
        return isinstance(loaded, (dict, list, str))
    except RecursionError:
        return _is_valid_json_container_iterative(stripped)
    except ValueError:
        return False


def _classify_http_200_challenge(
    hdrs: Mapping[str, str],
    text: str,
    body_len: int,
    *,
    is_pdf_body: bool = False,
    url: str = "",
) -> BlockClassification:
    # Explicit challenge headers always classify on HTTP 200 regardless of content-type or body.
    if _header_has_token([hdrs.get("cf-mitigated", "")], _CF_MITIGATED_CHALLENGE_TOKENS):
        return BlockClassification(
            "hard_challenge",
            "cloudflare",
            "Cloudflare interactive challenge",
            False,
            "use browser tool",
        )
    if _header_has_token([hdrs.get("x-amzn-waf-action", "")], _AWS_WAF_CHALLENGE_TOKENS):
        return BlockClassification(
            "hard_challenge",
            "aws_waf",
            "AWS WAF challenge",
            False,
            "use browser tool",
        )

    if is_pdf_body:
        return BlockClassification("none", "", "", False, "")

    # Never trigger on x-datadome alone on HTTP 200 (e.g. x-datadome: protected).
    mime = (
        normalize_content_type_values([hdrs.get("content-type", "")])
        .split(";", 1)[0]
        .strip(_ASCII_WS)
        .lower()
    )
    if mime and mime not in _HTTP_200_HTML_MIMES:
        return BlockClassification("none", "", "", False, "")

    if body_len <= 0 or body_len >= _CAPTCHA_MAX_BODY_BYTES:
        return BlockClassification("none", "", "", False, "")

    is_xhtml = mime == "application/xhtml+xml"
    text_l = text.lower()
    if (
        not _has_http_200_any_candidate(text_l, url)
        and "\\u" not in text_l
        and not (is_xhtml and ("<![CDATA[" in text or "<!--" in text or "<?" in text))
    ):
        if "&" not in text_l:
            return BlockClassification("none", "", "", False, "")
        try:
            unescaped_l = html.unescape(text).lower()
        except ValueError:
            pass
        else:
            if not _has_http_200_candidate(unescaped_l) and "\\u" not in unescaped_l:
                return BlockClassification("none", "", "", False, "")

    parser = _parse_interstitial_html(text, is_xhtml=is_xhtml, doc_url=url)
    if parser is None:
        return BlockClassification("none", "", "", False, "")

    visible_text = " ".join("".join(parser.visible_parts).split())
    if len(visible_text) > _INTERSTITIAL_MAX_VISIBLE_CHARS:
        return BlockClassification("none", "", "", False, "")

    title_l = _normalize_framing_text("".join(parser.title_parts))
    norm_body_blocks: list[str] = []
    has_block_jam = False
    for blk in parser.body_blocks:
        joined_seg = " ".join(seg for seg, _ in blk)
        joined_full = " ".join(full for _, full in blk)
        norm_body_blocks.append(_normalize_framing_text(joined_seg))
        if not has_block_jam and (
            _is_standalone_jam_segment(joined_seg, joined_full)
            or any(_is_standalone_jam_segment(seg, full_seg) for seg, full_seg in blk)
        ):
            has_block_jam = True
    is_cf_title = _is_standalone_just_a_moment(title_l)
    has_standalone_just_a_moment = is_cf_title or has_block_jam
    has_verification_framing = (
        has_standalone_just_a_moment
        or bool(_VERIFICATION_FRAMING_NO_JUST_A_MOMENT_RE.search(title_l))
        or any(_VERIFICATION_FRAMING_NO_JUST_A_MOMENT_RE.search(b) for b in norm_body_blocks)
    )
    has_framing = (
        has_verification_framing
        or bool(_GENERIC_BLOCK_FRAMING_RE.search(title_l))
        or any(_GENERIC_BLOCK_FRAMING_RE.search(b) for b in norm_body_blocks)
    )
    article_clean = _clean_non_framing_blocks(parser.article_blocks)
    body_clean = _clean_non_framing_blocks(parser.body_blocks)
    has_real_article = _is_substantial_prose(
        article_clean,
        min_chars=15,
        min_tokens=3,
        min_cjk_chars=8,
    )
    is_real_content = has_real_article or _is_substantial_prose(
        body_clean,
        min_chars=50,
        min_tokens=10,
        min_cjk_chars=25,
    )
    is_interstitial = has_framing or not is_real_content
    server_l = hdrs.get("server", "").lower()

    script_hp = [_url_host_and_path(src) for src in parser.script_srcs]
    iframe_hp = [_url_host_and_path(src) for src in parser.iframe_srcs]
    form_hp = [_url_host_and_path(action) for action in parser.form_actions]
    embed_hp = script_hp + iframe_hp
    non_jsd_script_hp = [(h, p) for h, p in script_hp if not _CF_JSD_SCRIPT_RE.search(p)]
    non_jsd_iframe_hp = [(h, p) for h, p in iframe_hp if not _CF_JSD_SCRIPT_RE.search(p)]
    non_jsd_form_hp = [(h, p) for h, p in form_hp if not _CF_JSD_SCRIPT_RE.search(p)]
    non_jsd_active_hp = non_jsd_script_hp + non_jsd_iframe_hp + non_jsd_form_hp
    script_code_with_parens = [
        (stripped, _ascii_lower(stripped), parens)
        for s, is_mod in parser.script_texts
        for stripped, parens in [_strip_js_strings_and_comments_with_parens(s, is_module=is_mod)]
    ]
    script_code_chunks = [chunk for _, chunk, _ in script_code_with_parens]
    element_tokens = (
        {eid.strip(_ASCII_WS).lower() for eid in parser.strict_element_ids}
        | {eid.strip(_ASCII_WS).lower() for eid in (parser.element_ids - parser.fragment_targets)}
        | parser.element_classes
    )

    # 1a. Cloudflare-specific challenge form action (bounded by HTTP 200 body/visible-text limits above;
    # explicit HTTP headers take unconditional priority before body parsing).
    if any(_is_cf_challenge_platform_path(p) for _, p in non_jsd_form_hp):
        return BlockClassification(
            "hard_challenge",
            "cloudflare",
            "Cloudflare interactive challenge",
            False,
            "use browser tool",
        )

    # Real <article> content or visible user form controls guard all remaining body-based checks (1b-5).
    if has_real_article or parser.has_user_form:
        return BlockClassification("none", "", "", False, "")

    # 1b. Cloudflare HTTP 200 JS challenge (never flags background /jsd/ scripts).
    if (
        (
            not is_real_content
            and is_cf_title
            and (
                "cf-ray" in hdrs
                or "cloudflare" in server_l
                or any(_domain_matches(h, "challenges.cloudflare.com") for h, _ in non_jsd_active_hp)
                or "enable javascript and cookies" in title_l
                or any("enable javascript and cookies" in b for b in norm_body_blocks)
            )
        )
        or (not is_real_content and "challenge-form" in parser.form_ids)
        or (
            is_interstitial
            and any(_is_cf_challenge_platform_path(p) for _, p in (non_jsd_script_hp + non_jsd_iframe_hp))
        )
        or (
            not is_real_content
            and any(_CF_CHL_OPT_ASSIGN_RE.search(chunk) is not None for chunk in script_code_chunks)
        )
    ):
        return BlockClassification(
            "hard_challenge",
            "cloudflare",
            "Cloudflare interactive challenge",
            False,
            "use browser tool",
        )

    # 2. DataDome HTTP 200 challenge (active script/iframe host+path on interstitial shell/framed page).
    if is_interstitial and any(
        _domain_matches(h, "geo.captcha-delivery.com")
        or (_domain_matches(h, "datadome.co") and "/captcha" in p)
        for h, p in embed_hp
    ):
        return BlockClassification(
            "hard_challenge",
            "datadome",
            "DataDome challenge",
            False,
            "use browser tool",
        )

    # 3. PerimeterX / HUMAN HTTP 200 challenge.
    if (is_interstitial and "px-captcha" in element_tokens) or (
        has_framing
        and not is_real_content
        and (
            any("px-captcha" in p or "px-captcha" in h for h, p in script_hp)
            or any(_PX_APP_ID_ASSIGN_RE.search(chunk) is not None for chunk in script_code_chunks)
        )
    ):
        return BlockClassification(
            "hard_challenge",
            "perimeterx",
            "PerimeterX/HUMAN challenge",
            False,
            "use browser tool",
        )

    # 4. AWS WAF HTTP 200 challenge (never flags passive challenge.js/getToken() SDK alone).
    has_aws_integration = any("awswafintegration" in f"{h}{p}" for h, p in script_hp) or any(
        _AWS_WAF_INTEGRATION_CALL_RE.search(chunk) is not None for chunk in script_code_chunks
    )
    if (
        (is_interstitial and "aws-waf-captcha" in element_tokens)
        or (
            not is_real_content
            and any(
                "aws-waf-captcha" in f"{h}{p}" or "awswafcaptcha" in f"{h}{p}"
                for h, p in script_hp
            )
        )
        or (
            (not is_real_content or has_verification_framing)
            and any(
                _has_aws_waf_captcha_call(chunk, parens, orig_chunk=orig)
                for orig, chunk, parens in script_code_with_parens
            )
        )
        or (
            (has_framing or not visible_text.strip())
            and not is_real_content
            and any(_GOKU_PROPS_ASSIGN_RE.search(chunk) is not None for chunk in script_code_chunks)
            and has_aws_integration
        )
        or (
            has_framing
            and not is_real_content
            and has_aws_integration
            and any(
                ("awswaf" in h or "awswaf" in p) and ("challenge" in p or "captcha" in p)
                for h, p in script_hp
            )
        )
    ):
        return BlockClassification(
            "hard_challenge",
            "aws_waf",
            "AWS WAF challenge",
            False,
            "use browser tool",
        )

    # 5. Generic Turnstile / reCAPTCHA / hCaptcha HTTP 200 interstitial.
    if len(body_clean) < _INTERSTITIAL_MAX_NON_FRAMING_CHARS:
        active_widget_allowed = (has_framing and not is_real_content) or has_verification_framing
        embed_only_allowed = has_framing and not is_real_content
        if active_widget_allowed or embed_only_allowed:
            has_turnstile_embed = any(
                _domain_matches(h, "challenges.cloudflare.com") and "/turnstile" in p
                for h, p in embed_hp
            )
            has_recaptcha_embed = any(
                (_domain_matches(h, "google.com") or _domain_matches(h, "recaptcha.net"))
                and "/recaptcha" in p
                and not _is_passive_recaptcha_v3_url(url)
                for url, (h, p) in zip(parser.script_srcs + parser.iframe_srcs, embed_hp, strict=True)
            )
            has_hcaptcha_embed = any(
                _domain_matches(h, "hcaptcha.com") and "/1/api.js" in p
                for h, p in embed_hp
            )
            for has_active_widget, has_embed_only, vendor in (
                ("cf-turnstile" in element_tokens, has_turnstile_embed, "cloudflare"),
                ("g-recaptcha" in element_tokens, has_recaptcha_embed, "recaptcha"),
                ("h-captcha" in element_tokens, has_hcaptcha_embed, "hcaptcha"),
            ):
                if (active_widget_allowed and has_active_widget) or (
                    embed_only_allowed and has_embed_only
                ):
                    return BlockClassification(
                        "hard_challenge",
                        vendor,
                        f"Interactive CAPTCHA ({vendor})",
                        False,
                        "use browser tool",
                    )

    return BlockClassification("none", "", "", False, "")


def has_explicit_challenge_headers(
    status_code: int,
    headers: Mapping[str, str],
    raw_headers: Sequence[tuple[str, str]] = (),
) -> bool:
    """Return True when response headers unconditionally classify as a challenge."""
    return (
        _classify_explicit_challenge_headers(
            status_code, _normalize_response_headers(headers, raw_headers)
        )
        is not None
    )


def classify_response_block(
    status_code: int,
    headers: Mapping[str, str],
    body_preview: bytes | str = b"",
    *,
    content_type: str = "",
    url: str = "",
    raw_headers: Sequence[tuple[str, str]] = (),
) -> BlockClassification:
    """Classify an HTTP response as clean, soft block, hard challenge, auth wall, rate limit, or error."""
    if status_code < 400 and status_code not in {200, 202}:
        return BlockClassification("none", "", "", False, "")

    grouped = _normalize_response_headers(headers, raw_headers)
    explicit_block = _classify_explicit_challenge_headers(status_code, grouped)
    if explicit_block is not None:
        return explicit_block

    hdrs = {
        key: (
            "\n".join(vals)
            if key == "set-cookie"
            else (
                normalize_content_type_values(vals)
                if key == "content-type"
                else ", ".join(vals)
            )
        )
        for key, vals in grouped.items()
    }
    has_header_ct = any(str(v).strip(_HTTP_WS) for v in grouped.get("content-type", ()))
    if content_type and not has_header_ct:
        hdrs["content-type"] = normalize_content_type_values([str(content_type)])

    # Check cheap O(1) exits before decoding any preview bytes.
    mime = hdrs.get("content-type", "").split(";", 1)[0].strip(_HTTP_WS).lower()
    if status_code in {200, 202} and mime and mime not in _HTTP_200_HTML_MIMES:
        return BlockClassification("none", "", "", False, "")

    raw_body_for_json: bytes | bytearray | memoryview | None = None
    if isinstance(body_preview, (bytes, bytearray, memoryview)):
        if isinstance(body_preview, memoryview) and (
            not body_preview.c_contiguous or body_preview.ndim != 1 or body_preview.format != "B"
        ):
            norm_mv, norm_bytes = _normalize_byte_buffer(body_preview)
            body_preview = norm_bytes if norm_bytes is not None else norm_mv
        body_len = len(body_preview)
        is_pdf_body = is_pdf_magic_prefix(bytes(body_preview[:PDF_MAGIC_SCAN_LIMIT]))
        if status_code == 200 and (
            is_pdf_body or body_len <= 0 or body_len >= _CAPTCHA_MAX_BODY_BYTES
        ):
            return BlockClassification("none", "", "", False, "")
        if status_code == 200 and not mime and _is_json_container_payload("", body_preview):
            return BlockClassification("none", "", "", False, "")
        if status_code == 202 and (is_pdf_body or body_len <= 0):
            return BlockClassification("none", "", "", False, "")
        if body_len == 0:
            text = ""
        else:
            raw_body_for_json = body_preview
            preview_bytes = (
                body_preview
                if isinstance(body_preview, bytes) and body_len <= _PREVIEW_LIMIT_BYTES
                else bytes(body_preview[:_PREVIEW_LIMIT_BYTES])
            )
            text = _decode_preview_bytes(
                preview_bytes,
                hdrs,
                truncated=(body_len > _PREVIEW_LIMIT_BYTES),
                ascii_markers_only=(status_code != 200),
            )
    else:
        body_str = str(body_preview)
        is_pdf_body = is_pdf_magic_prefix(body_str[:PDF_MAGIC_SCAN_LIMIT].encode("utf-8", errors="ignore"))
        raw = body_str.encode("utf-8", errors="ignore")
        body_len = len(raw)
        if status_code == 200 and (
            is_pdf_body or body_len <= 0 or body_len >= _CAPTCHA_MAX_BODY_BYTES
        ):
            return BlockClassification("none", "", "", False, "")
        if status_code == 200 and not mime and _is_json_container_payload(body_str, None):
            return BlockClassification("none", "", "", False, "")
        if status_code == 202 and (is_pdf_body or body_len <= 0):
            return BlockClassification("none", "", "", False, "")
        text = "" if body_len == 0 else raw[:_PREVIEW_LIMIT_BYTES].decode("utf-8", errors="ignore")

    text_l = text.lower()
    json_candidate_str = text if isinstance(body_preview, (bytes, bytearray, memoryview)) else body_str
    if status_code == 200:
        return _classify_http_200_challenge(hdrs, text, body_len, is_pdf_body=is_pdf_body, url=url)

    if status_code == 202:
        if not _is_aws_waf_challenge(hdrs, text_l, status_code=202):
            return BlockClassification("none", "", "", False, "")
        if not mime and _is_json_container_payload(json_candidate_str, raw_body_for_json):
            return BlockClassification("none", "", "", False, "")
        return BlockClassification(
            "hard_challenge",
            "aws_waf",
            "AWS WAF challenge",
            False,
            "use browser tool",
        )

    server_l = hdrs.get("server", "").lower()
    set_cookie_l = hdrs.get("set-cookie", "").lower()
    waf_vendor = _detect_waf_vendor(hdrs)

    # 1. Hard interactive challenges (checked before 429/403/503 soft classifications).
    if (
        _header_has_token([hdrs.get("cf-mitigated", "")], _CF_MITIGATED_CHALLENGE_TOKENS)
        or "challenges.cloudflare.com" in text_l
        or "_cf_chl_opt" in text_l
        or "cf-chl-opt" in text_l
        or (
            "<title>just a moment...</title>" in text_l
            and ("cloudflare" in text_l or "cf-ray" in hdrs or "cloudflare" in server_l)
        )
    ):
        return BlockClassification(
            "hard_challenge",
            "cloudflare",
            "Cloudflare interactive challenge",
            False,
            "use browser tool",
        )

    if (
        "x-datadome" in hdrs
        or "geo.captcha-delivery.com" in text_l
        or "datadome.co/captcha" in text_l
    ):
        return BlockClassification(
            "hard_challenge",
            "datadome",
            "DataDome challenge",
            False,
            "use browser tool",
        )

    if "px-captcha" in text_l or (
        ("_pxhd" in text_l or "_pxhd" in set_cookie_l)
        and (
            "press & hold" in text_l
            or "press and hold" in text_l
            or "perimeterx" in text_l
            or "access to this page has been denied" in text_l
        )
    ) or (
        "press & hold" in text_l
        and ("confirm you are" in text_l or "perimeterx" in text_l or "human challenge" in text_l)
    ):
        return BlockClassification(
            "hard_challenge",
            "perimeterx",
            "PerimeterX/HUMAN challenge",
            False,
            "use browser tool",
        )

    if _is_aws_waf_challenge(hdrs, text_l, status_code=status_code):
        return BlockClassification(
            "hard_challenge",
            "aws_waf",
            "AWS WAF challenge",
            False,
            "use browser tool",
        )

    if status_code in {403, 429, 503} and body_len < _CAPTCHA_MAX_BODY_BYTES:
        for marker, vendor in (
            ("cf-turnstile", "cloudflare"),
            ("g-recaptcha", "recaptcha"),
            ("h-captcha", "hcaptcha"),
        ):
            if marker in text_l:
                return BlockClassification(
                    "hard_challenge",
                    vendor,
                    f"Interactive CAPTCHA ({vendor})",
                    False,
                    "use browser tool",
                )

    # 2. Rate limiting.
    if status_code == 429:
        retry_after = _parse_retry_after(hdrs.get("retry-after", ""))
        hint = "back off and retry after Retry-After" if retry_after is not None else "back off and retry"
        return BlockClassification(
            "rate_limit",
            waf_vendor,
            "HTTP 429 rate limit",
            True,
            hint,
            retry_after_s=retry_after,
        )

    # 3. Authentication walls.
    if status_code in {401, 407}:
        if status_code == 407:
            return BlockClassification(
                "auth_wall",
                "",
                "HTTP 407 proxy authentication required",
                False,
                "configure proxy credentials",
            )
        return BlockClassification(
            "auth_wall",
            "",
            "HTTP 401 authentication required",
            False,
            "provide authentication credentials",
        )

    # 4. Soft WAF/CDN blocks (no interactive CAPTCHA markers).
    if status_code in {403, 406, 418, 503}:
        has_denied_marker = body_len < _SOFT_BLOCK_MAX_BODY_BYTES and any(
            marker in text_l for marker in _ACCESS_DENIED_MARKERS
        )
        if waf_vendor or has_denied_marker:
            vendor_label = f" ({waf_vendor})" if waf_vendor else ""
            return BlockClassification(
                "soft_block",
                waf_vendor,
                f"HTTP {status_code} soft block{vendor_label}",
                True,
                "retry with escalated TLS profile or proxy",
            )

    # 5. Generic origin HTTP errors.
    retryable = status_code in {502, 503, 504}
    hint = "retry transient origin error" if retryable else "do not retry non-transient origin error"
    return BlockClassification(
        "origin_error",
        "",
        f"HTTP {status_code} origin error",
        retryable,
        hint,
    )


def format_origin_http_error(status_code: int, detail: str = "") -> str:
    """Format an origin HTTP error matching Hermes ``is_origin_http_error`` contract."""
    clean_detail = detail.strip()
    if clean_detail:
        return f"HTTP {status_code} from origin: {clean_detail}"
    return f"HTTP {status_code} from origin"


def is_abortable_binary_content_type(content_type: str) -> tuple[bool, str]:
    """Return ``(True, label)`` for binary media/archive MIME types that should abort early."""
    if not isinstance(content_type, str) or not content_type.strip():
        return False, ""
    mime = normalize_content_type_values([content_type]).split(";", 1)[0].strip(_ASCII_WS).lower()
    if not mime:
        return False, ""
    if mime.startswith("text/") or mime in _TEXT_APP_TYPES:
        return False, ""
    if mime.startswith("application/") and mime.endswith(("+json", "+xml")):
        return False, ""
    if mime.startswith("video/"):
        return True, f"video ({mime})"
    if mime.startswith("audio/"):
        return True, f"audio ({mime})"
    if mime.startswith("font/"):
        return True, f"font ({mime})"
    if mime in _ABORTABLE_IMAGE_TYPES:
        return True, f"image ({mime})"
    if mime in _ABORTABLE_APP_TYPES:
        return True, f"binary ({mime})"
    return False, ""
