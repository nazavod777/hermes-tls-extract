"""Structured document, feed (RSS/Atom/RDF), and GitHub fast-path extractors."""

from __future__ import annotations

import json
import math
import re
import string
from decimal import Decimal, InvalidOperation
from pathlib import PurePosixPath
from typing import Any, Literal, NoReturn
from urllib.parse import unquote, urlsplit

import yaml
from lxml import etree

from tls_extract.extractors import (
    ExtractedDocument,
    _iter_markdown_segments,
    _strip_invisible_chars,
    clean_markdown_text,
    escape_md_block_boundaries,
    format_md_url,
    is_md_entity_at,
    is_md_html_or_autolink_open,
    resolve_url_whatwg,
)
from tls_extract.extractors.charset import (
    detect_bomless_wide_markup_encoding,
    parse_html5_to_lxml,
)

StructuredKind = Literal["markdown", "plaintext", "json", "yaml", "xml", "feed", "none"]

_MAX_FEED_ENTRIES = 100
_MAX_FEED_SUMMARY_CHARS = 2000
_MAX_JSON_DEPTH = 64
_MAX_YAML_DEPTH = 64
_MAX_YAML_NODES = 10_000
_MAX_YAML_ALIASES = 40
_MIN_YAML_EXPANSION_LIMIT = 64 * 1024
_YAML_EXPANSION_FACTOR = 4
_MAX_XML_SNIFF_BYTES = 4096
_MAX_FEED_SNIFF_PARSE_BYTES = 1_048_576

_FAST_PATH_EXTENSIONS = frozenset(
    {
        ".md",
        ".markdown",
        ".txt",
        ".rst",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".xml",
        ".csv",
        ".py",
        ".js",
        ".ts",
        ".tsx",
        ".jsx",
        ".go",
        ".rs",
        ".c",
        ".h",
        ".cpp",
        ".java",
        ".sh",
        ".ini",
        ".cfg",
        ".conf",
    }
)

_ATX_H1_PREFIX_RE = re.compile(r"^[ ]{0,3}#(?:[ \t]+(.*))?$")
_TRAILING_ATX_HASH_RE = re.compile(r"(?:^|[ \t])(#+)$")
_CM_ASCII_PUNCT: frozenset[str] = frozenset(string.punctuation)
_BACKTICK_RUN_RE = re.compile(r"`+")
_TILDE_RUN_RE = re.compile(r"~+")
_XML_DECL_RE = re.compile(r"^\ufeff?[ \t\r\n]*<\?xml[ \t\r\n]+[^>]*\?>", re.IGNORECASE)
_ATOM_NAMESPACES: frozenset[str] = frozenset({"http://www.w3.org/2005/Atom", "http://purl.org/atom/ns#"})
_RDF_NAMESPACE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
_RSS1_CORE_NAMESPACES: frozenset[str] = frozenset(
    {"http://purl.org/rss/1.0/", "http://my.netscape.com/rdf/simple/0.9/"}
)
_RSS1_NAMESPACES: frozenset[str] = frozenset({"", *_RSS1_CORE_NAMESPACES})
_RSS2_NAMESPACES: frozenset[str] = frozenset(
    {"", "http://backend.userland.com/rss2", "http://purl.org/rss/2.0/"}
)
_DC_NAMESPACE = "http://purl.org/dc/elements/1.1/"
_CONTENT_NAMESPACE = "http://purl.org/rss/1.0/modules/content/"
_DC_NS_SET: frozenset[str] = frozenset({_DC_NAMESPACE})
_CONTENT_NS_SET: frozenset[str] = frozenset({_CONTENT_NAMESPACE})
_ATOM_ENTRY_VISIBLE_FIELDS: frozenset[str] = frozenset({"title", "summary", "content"})
_ATOM_ENTRY_KNOWN_CHILDREN: frozenset[str] = frozenset(
    {
        "author",
        "category",
        "content",
        "contributor",
        "id",
        "link",
        "published",
        "rights",
        "source",
        "summary",
        "title",
        "updated",
    }
)
_ATOM_PERSON_KNOWN_CHILDREN: frozenset[str] = frozenset({"name", "uri", "email"})
_ATOM_LEAF_CONSTRUCTS: frozenset[str] = frozenset(
    {"id", "updated", "published", "icon", "logo", "generator", "link", "category"}
)
_ATOM_PERSON_CONSTRUCTS: frozenset[str] = frozenset({"author", "contributor"})
_ATOM_TEXT_CONSTRUCTS: frozenset[str] = frozenset(
    {"title", "subtitle", "summary", "rights", "content"}
)
_ATOM_FEED_KNOWN_CHILDREN: frozenset[str] = frozenset(
    {
        "id",
        "title",
        "subtitle",
        "updated",
        "published",
        "author",
        "contributor",
        "link",
        "category",
        "generator",
        "icon",
        "logo",
        "rights",
        "entry",
    }
)
_ATOM_SOURCE_KNOWN_CHILDREN: frozenset[str] = _ATOM_FEED_KNOWN_CHILDREN - {"entry"}
_UNNAMESPACED_ATOM_HEADER_COMPANIONS: frozenset[str] = frozenset(
    {"subtitle", "updated", "published", "author"}
)
_MIME_TO_CODE_LANG: dict[str, str] = {
    "application/javascript": "javascript",
    "text/javascript": "javascript",
    "application/x-javascript": "javascript",
    "application/ecmascript": "javascript",
    "text/ecmascript": "javascript",
    "text/jsx": "jsx",
    "application/jsx": "jsx",
    "application/typescript": "typescript",
    "text/typescript": "typescript",
    "text/x-typescript": "typescript",
    "text/tsx": "tsx",
    "application/tsx": "tsx",
    "text/csv": "csv",
    "application/csv": "csv",
    "text/x-csv": "csv",
    "text/tab-separated-values": "tsv",
    "text/tsv": "tsv",
    "text/x-python": "python",
    "application/x-python": "python",
    "application/x-python-code": "python",
    "text/x-script.python": "python",
    "application/toml": "toml",
    "text/toml": "toml",
    "text/x-toml": "toml",
    "text/x-sh": "bash",
    "application/x-sh": "bash",
    "application/x-shellscript": "bash",
    "text/x-shellscript": "bash",
    "application/sh": "bash",
    "text/x-go": "go",
    "application/x-go": "go",
    "text/rust": "rust",
    "text/x-rust": "rust",
    "application/x-rust": "rust",
    "text/x-c": "c",
    "text/x-csrc": "c",
    "text/x-chdr": "c",
    "text/x-c++": "cpp",
    "text/x-c++src": "cpp",
    "text/x-c++hdr": "cpp",
    "text/x-java": "java",
    "text/x-java-source": "java",
    "application/x-java-source": "java",
    "text/x-rst": "rst",
    "text/prs.fallenstein.rst": "rst",
    "text/x-ini": "ini",
    "text/ini": "ini",
    "text/x-properties": "ini",
    "text/x-config": "conf",
    "text/css": "css",
    "application/sql": "sql",
    "text/x-sql": "sql",
    "text/x-diff": "diff",
    "text/x-patch": "diff",
}
_SAME_FAMILY_LANG_REFINEMENTS: dict[str, frozenset[str]] = {
    "javascript": frozenset({"jsx"}),
    "typescript": frozenset({"tsx"}),
    "c": frozenset({"cpp"}),
}
_CODE_EXT_TO_LANG: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".jsx": "jsx",
    ".go": "go",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".hpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".java": "java",
    ".sh": "bash",
    ".toml": "toml",
    ".ini": "ini",
    ".cfg": "ini",
    ".conf": "conf",
    ".csv": "csv",
    ".tsv": "tsv",
    ".rst": "rst",
    ".css": "css",
    ".sql": "sql",
    ".diff": "diff",
    ".patch": "diff",
}
_FEED_OPEN_TAG_RE = re.compile(rb"<(?:([A-Za-z_][\w.-]*):)?(rss|feed|RDF)(?=[\s>/])")
_XMLNS_ATTR_RE = re.compile(rb"""\bxmlns(?::([A-Za-z_][\w.-]*))?\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_CHANNEL_SNIFF_RE = re.compile(rb"<channel(?=[\s>/])")
_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_YAML_CTRL_SANITIZE_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_YAML_ALIAS_RE = re.compile(r"(?:^|[\s,\[\{:])\*[A-Za-z0-9_-]+", re.MULTILINE)
_YAML_SCALAR_PREFIX_RE = re.compile(
    r"(?:[ \t\r\n]+|#[^\n]*|&[^\s,\[\]{}]+|!<[^>]+>|![^\s,\[\]{}]*)"
)
_BLOCK_SCALAR_HEADER_AT_RE = re.compile(
    r"(?P<style>[|>])(?P<ind1>[1-9])?(?P<chomp>\+)?(?P<ind2>[1-9])?(?P<comment>[ \t]+#[^\n]*|[ \t]*)(?=\n|$)"
)
_BLOCK_BREAK_TAGS = frozenset(
    {
        "address",
        "article",
        "aside",
        "blockquote",
        "br",
        "caption",
        "dd",
        "details",
        "div",
        "dl",
        "dt",
        "figcaption",
        "figure",
        "footer",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "header",
        "hr",
        "li",
        "main",
        "nav",
        "ol",
        "p",
        "pre",
        "section",
        "summary",
        "table",
        "tbody",
        "td",
        "tfoot",
        "th",
        "thead",
        "tr",
        "ul",
    }
)
_YAML_PARSE_ERRORS = (
    yaml.YAMLError,
    ValueError,
    RecursionError,
    IndexError,
    AttributeError,
    TypeError,
    OverflowError,
    KeyError,
)
_XML_BASE_ATTR = "{http://www.w3.org/XML/1998/namespace}base"
_DROP_HTML_TAGS: frozenset[str] = frozenset(
    {
        "script",
        "style",
        "noscript",
        "noembed",
        "noframes",
        "template",
        "iframe",
        "svg",
        "object",
        "embed",
    }
)


class _YamlBombError(ValueError):
    """Raised when YAML exceeds structural, node, depth, or alias-expansion bounds."""


class _BoundedSafeLoader(yaml.SafeLoader):
    """SafeLoader subclass that bounds node count, alias count, and nesting depth."""

    def __init__(
        self,
        stream: str,
        *,
        max_aliases: int = _MAX_YAML_ALIASES,
        max_nodes: int = _MAX_YAML_NODES,
        max_depth: int = _MAX_YAML_DEPTH,
    ) -> None:
        super().__init__(stream)
        self._max_aliases = max_aliases
        self._max_nodes = max_nodes
        self._max_depth = max_depth
        self._alias_count = 0
        self._node_count = 0
        self._depth = 0

    def compose_node(self, parent: yaml.Node | None, index: object) -> yaml.Node | None:
        if self.check_event(yaml.AliasEvent):
            self._alias_count += 1
            if self._alias_count > self._max_aliases:
                raise _YamlBombError("YAML alias count limit exceeded")
            return super().compose_node(parent, index)

        self._node_count += 1
        if self._node_count > self._max_nodes:
            raise _YamlBombError("YAML node count limit exceeded")

        self._depth += 1
        if self._depth > self._max_depth:
            raise _YamlBombError("YAML nesting depth limit exceeded")
        try:
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1


def _make_safe_xml_parser() -> etree.XMLParser:
    return etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        huge_tree=False,
        collect_ids=False,
        dtd_validation=False,
        load_dtd=False,
    )


def _skip_xml_prolog(data: bytes) -> bytes:
    """Linearly skip BOM, whitespace, XML declarations, comments, and DOCTYPE headers."""
    pos = 0
    length = len(data)
    if data.startswith(b"\xef\xbb\xbf"):
        pos = 3

    while pos < length:
        while pos < length and data[pos] in b" \t\r\n":
            pos += 1
        if data.startswith(b"<?", pos):
            end = data.find(b"?>", pos + 2)
            if end == -1:
                return b""
            pos = end + 2
        elif data.startswith(b"<!--", pos):
            end = data.find(b"-->", pos + 4)
            if end == -1:
                return b""
            pos = end + 3
        elif data.startswith(b"<!DOCTYPE", pos) or data.startswith(b"<!doctype", pos):
            # Track bracket depth for optional internal subset without regex backtracking.
            pos += 9
            bracket_depth = 0
            while pos < length:
                byte = data[pos]
                pos += 1
                if byte == ord("["):
                    bracket_depth += 1
                elif byte == ord("]") and bracket_depth > 0:
                    bracket_depth -= 1
                elif byte == ord(">") and bracket_depth == 0:
                    break
        else:
            break
    return data[pos:]


def _find_xml_tag_end(data: bytes, start: int) -> int:
    n = len(data)
    i = start
    while i < n:
        byte = data[i]
        if byte in (ord('"'), ord("'")):
            end_q = data.find(byte, i + 1)
            if end_q == -1:
                return -1
            i = end_q + 1
            continue
        if byte == ord(">"):
            return i + 1
        i += 1
    return -1


def _extract_url_ext(url: str) -> str:
    if not url:
        return ""
    try:
        path = unquote(urlsplit(url).path)
    except ValueError:
        return ""
    return PurePosixPath(path).suffix.lower()


def _looks_like_feed_xml(body: bytes) -> bool:
    if not body:
        return False
    wide_enc = detect_bomless_wide_markup_encoding(body)
    if body.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        sniff_enc: str | None = "utf-32"
        step = 4
    elif body.startswith((b"\xff\xfe", b"\xfe\xff")):
        sniff_enc = "utf-16"
        step = 2
    elif wide_enc is not None:
        sniff_enc = wide_enc
        step = 4 if wide_enc.startswith("utf-32") else 2
    else:
        sniff_enc = None
        step = 1
    if sniff_enc is not None:
        sniff_raw = body[: _MAX_XML_SNIFF_BYTES * step]
        rem = len(sniff_raw) % step
        if rem:
            sniff_raw = sniff_raw[:-rem]
        sniff_bytes = sniff_raw.decode(sniff_enc, errors="ignore").encode("utf-8")
    else:
        sniff_bytes = body[:_MAX_XML_SNIFF_BYTES]
    head = _skip_xml_prolog(sniff_bytes)
    match = _FEED_OPEN_TAG_RE.match(head)
    if match is None:
        return False
    pfx = match.group(1) or b""
    local = match.group(2)
    tag_end = _find_xml_tag_end(head, match.end())
    open_tag, rest = (head, b"") if tag_end == -1 else (head[:tag_end], head[tag_end:])

    ns_map: dict[bytes, str] = {}
    for ns_match in _XMLNS_ATTR_RE.finditer(open_tag):
        ns_pfx = ns_match.group(1) or b""
        ns_uri = (ns_match.group(2) if ns_match.group(2) is not None else ns_match.group(3)) or b""
        ns_map[ns_pfx] = ns_uri.decode("latin-1")

    root_ns = ns_map.get(pfx, "")
    if local == b"feed":
        if root_ns in _ATOM_NAMESPACES:
            return True
        if root_ns:
            return False
        if len(body) > _MAX_FEED_SNIFF_PARSE_BYTES:
            return False
        try:
            text = body.decode(sniff_enc) if sniff_enc is not None else body.decode("utf-8")
            root = _parse_xml_safely(text)
        except (UnicodeDecodeError, etree.XMLSyntaxError, ValueError):
            return False
        return _classify_feed_root(root) == "atom"
    if local == b"RDF":
        if root_ns not in ("", _RDF_NAMESPACE):
            return False
        if any(uri in _RSS1_CORE_NAMESPACES for uri in ns_map.values()):
            return True
        return ns_map.get(b"", "") in _RSS1_NAMESPACES and bool(_CHANNEL_SNIFF_RE.search(rest))
    if local == b"rss":
        if root_ns not in _RSS2_NAMESPACES:
            return False
        if not pfx:
            return bool(_CHANNEL_SNIFF_RE.search(rest))
        prefixed_channel = re.compile(rb"<" + re.escape(pfx) + rb":channel(?=[\s>/])")
        return bool(prefixed_channel.search(rest))
    return False


def detect_structured_kind(content_type: str, body: bytes = b"", url: str = "") -> StructuredKind:
    """Classify response content into a structured extractor kind or 'none'."""
    mime = content_type.split(";", 1)[0].strip().lower()
    if mime in ("text/html", "application/xhtml+xml"):
        return "none"
    if mime in ("text/markdown", "text/x-markdown"):
        return "markdown"
    if mime in ("application/rss+xml", "application/atom+xml"):
        return "feed"
    if mime in ("application/json", "text/json") or mime.endswith("+json"):
        return "json"
    if mime in ("application/yaml", "application/x-yaml", "text/yaml", "text/x-yaml"):
        return "yaml"
    if mime in ("application/xml", "text/xml") or mime.endswith("+xml"):
        return "feed" if _looks_like_feed_xml(body) else "xml"
    if mime == "text/plain":
        ext = _extract_url_ext(url)
        if ext in (".md", ".markdown"):
            return "markdown"
        if ext == ".json":
            return "json"
        if ext in (".yaml", ".yml"):
            return "yaml"
        if ext == ".xml":
            return "xml"
        return "plaintext"
    if mime in _MIME_TO_CODE_LANG or mime.startswith("text/"):
        return "plaintext"
    return "none"


def _wrap_fenced(body: str, lang: str) -> str:
    # Compute fence sizing on invisible-stripped text so downstream markdown cleanup
    # cannot merge backtick/tilde runs, while preserving exact body bytes (e.g. JSON ZWJ).
    sizing_body = _strip_invisible_chars(body)
    clean_lang_raw = _strip_invisible_chars(lang).strip()
    clean_lang = clean_lang_raw.splitlines()[0].strip() if clean_lang_raw else ""
    fence_char = "~" if "`" in clean_lang else "`"
    fence_run_re = _TILDE_RUN_RE if fence_char == "~" else _BACKTICK_RUN_RE
    longest = max((len(m.group(0)) for m in fence_run_re.finditer(sizing_body)), default=0)
    fence = fence_char * max(3, longest + 1)
    sep = " " if (clean_lang and clean_lang[0] == fence_char) else ""
    if not body:
        return f"{fence}{sep}{clean_lang}\n{fence}"
    suffix = "" if body.endswith("\n") else "\n"
    return f"{fence}{sep}{clean_lang}\n{body}{suffix}{fence}"


def _extract_markdown_title(text: str) -> str:
    for kind, segment in _iter_markdown_segments(text):
        if kind != "prose":
            continue
        for line in segment.split("\n"):
            heading_match = _ATX_H1_PREFIX_RE.match(line)
            if heading_match:
                raw_heading = (heading_match.group(1) or "").strip(" \t")
                no_hash = raw_heading.rstrip("#")
                if no_hash != raw_heading and (not no_hash or no_hash[-1] in " \t"):
                    raw_heading = no_hash.rstrip(" \t")
                cleaned_heading = _strip_invisible_chars(raw_heading).strip(" \t")
                if cleaned_heading:
                    return cleaned_heading
    return ""


def _exceeds_json_depth(text: str, max_depth: int) -> bool:
    """Linear-time check preventing deeply nested JSON from hitting recursion limits."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                return True
        elif ch in "}]" and depth > 0:
            depth -= 1
    return False


def _measure_yaml_node_weight(node: yaml.Node, *, limit: int) -> int:
    """Memoized DAG expansion weight check detecting alias bombs and cycles in O(V+E)."""
    memo: dict[int, int] = {}
    visiting: set[int] = set()

    def _visit(current: yaml.Node) -> int:
        node_id = id(current)
        if node_id in visiting:
            raise _YamlBombError("Cyclic YAML alias detected")
        if node_id in memo:
            return memo[node_id]

        visiting.add(node_id)
        try:
            if isinstance(current, yaml.ScalarNode):
                weight = 1 + len(current.value)
            elif isinstance(current, yaml.SequenceNode):
                weight = 1
                for child in current.value:
                    weight += _visit(child)
                    if weight > limit:
                        raise _YamlBombError("YAML expansion limit exceeded")
            elif isinstance(current, yaml.MappingNode):
                weight = 1
                for key_node, val_node in current.value:
                    weight += _visit(key_node)
                    if weight > limit:
                        raise _YamlBombError("YAML expansion limit exceeded")
                    weight += _visit(val_node)
                    if weight > limit:
                        raise _YamlBombError("YAML expansion limit exceeded")
            else:
                weight = 1
        finally:
            visiting.remove(node_id)

        if weight > limit:
            raise _YamlBombError("YAML expansion limit exceeded")
        memo[node_id] = weight
        return weight

    return _visit(node)


def _escape_lone_surrogates(text: str) -> str:
    return _LONE_SURROGATE_RE.sub(lambda m: f"\\u{ord(m.group(0)):04x}", text)


def _reject_json_constant(token: str) -> NoReturn:
    raise ValueError(f"Non-standard JSON constant not allowed: {token}")


def _sanitize_raw_json(raw: str) -> str:
    """Escape DEL/lone surrogates inside JSON strings and drop invalid raw control chars."""
    normalized = raw.replace("\r\n", "\n").replace("\r", "\n")
    out: list[str] = []
    in_string = False
    escaped = False
    for ch in normalized:
        code = ord(ch)
        is_bad_ctrl = ch == "\x7f" or (code < 0x20 and ch not in ("\t", "\n"))
        is_surrogate = 0xD800 <= code <= 0xDFFF
        if in_string:
            if escaped:
                if is_bad_ctrl:
                    pass
                elif is_surrogate:
                    out.append(f"\\u{code:04x}")
                else:
                    out.append(ch)
                escaped = False
            elif ch == "\\":
                out.append(ch)
                escaped = True
            elif ch == '"':
                out.append(ch)
                in_string = False
            elif ch == "\x7f" or is_surrogate:
                out.append(f"\\u{code:04x}")
            elif is_bad_ctrl:
                pass
            else:
                out.append(ch)
        elif ch == '"':
            out.append(ch)
            in_string = True
        elif is_bad_ctrl:
            pass
        elif is_surrogate:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    return "".join(out)


class _DuplicateJsonKeyError(ValueError):
    """Raised when a JSON object contains duplicate keys."""


def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise _DuplicateJsonKeyError(f"Duplicate JSON object key: {key!r}")
        obj[key] = val
    return obj


def _extract_json(text: str) -> ExtractedDocument:
    raw = text.lstrip("\ufeff").strip()
    if _exceeds_json_depth(raw, _MAX_JSON_DEPTH):
        return ExtractedDocument(
            content=_wrap_fenced(_sanitize_raw_json(raw), "json"),
            extraction_method="json_raw",
            warning="JSON nesting depth limit exceeded; returned raw content",
        )
    try:
        parsed_exact = json.loads(
            raw,
            parse_float=Decimal,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_strict_object_pairs_hook,
        )
        parsed_float = json.loads(raw, parse_constant=_reject_json_constant)
        pretty = json.dumps(parsed_float, indent=2, ensure_ascii=False, allow_nan=False)
        roundtripped_exact = json.loads(pretty, parse_float=Decimal, parse_constant=_reject_json_constant)
    except _DuplicateJsonKeyError:
        return ExtractedDocument(
            content=_wrap_fenced(_sanitize_raw_json(raw), "json"),
            extraction_method="json_raw",
            warning="JSON contains duplicate object keys; returned raw content",
        )
    except (json.JSONDecodeError, ValueError, RecursionError, TypeError, InvalidOperation, OverflowError):
        return ExtractedDocument(
            content=_wrap_fenced(_sanitize_raw_json(raw), "json"),
            extraction_method="json_raw",
            warning="Invalid JSON; returned raw content",
        )

    if parsed_exact != roundtripped_exact:
        return ExtractedDocument(
            content=_wrap_fenced(_sanitize_raw_json(raw), "json"),
            extraction_method="json_raw",
            warning="JSON numeric precision would change on pretty-printing; returned raw content",
        )

    return ExtractedDocument(
        content=_wrap_fenced(_escape_lone_surrogates(pretty).replace("\x7f", "\\u007f"), "json"),
        extraction_method="json_pretty",
    )


_UNHASHABLE_KEY = object()


def _yaml_hashable_key(obj: Any) -> Any:
    """Return a type-strict, NaN-consistent hashable bucket key for YAML dict keys."""
    if isinstance(obj, float):
        return (float, "nan") if math.isnan(obj) else (float, obj)
    if isinstance(obj, tuple):
        return (tuple, tuple(_yaml_hashable_key(item) for item in obj))
    return (type(obj), obj)


def _yaml_bucket_key(obj: Any) -> Any:
    try:
        key = _yaml_hashable_key(obj)
        hash(key)
    except TypeError:
        return _UNHASHABLE_KEY
    return key


def _yaml_docs_equal(left: Any, right: Any, seen: set[tuple[int, int]] | None = None) -> bool:
    """NaN-safe, type-strict structural equality for parsed YAML values."""
    if seen is None:
        seen = set()
    pair = (id(left), id(right))
    if pair in seen:
        return True
    if type(left) is not type(right):
        return False
    if isinstance(left, float):
        return left == right or (math.isnan(left) and math.isnan(right))
    if isinstance(left, list):
        if len(left) != len(right):
            return False
        seen.add(pair)
        return all(_yaml_docs_equal(a, b, seen) for a, b in zip(left, right, strict=True))
    if isinstance(left, tuple):
        if len(left) != len(right):
            return False
        seen.add(pair)
        return all(_yaml_docs_equal(a, b, seen) for a, b in zip(left, right, strict=True))
    if isinstance(left, dict):
        if len(left) != len(right):
            return False
        seen.add(pair)
        right_buckets: dict[Any, list[tuple[Any, Any]]] = {}
        for rk, rv in right.items():
            right_buckets.setdefault(_yaml_bucket_key(rk), []).append((rk, rv))
        for lk, lv in left.items():
            bucket = right_buckets.get(_yaml_bucket_key(lk))
            if not bucket:
                return False
            for idx, (rk, rv) in enumerate(bucket):
                if _yaml_docs_equal(lk, rk, seen) and _yaml_docs_equal(lv, rv, seen):
                    bucket.pop(idx)
                    break
            else:
                return False
        return True
    return bool(left == right)


def _find_last_block_scalar_index(root_node: yaml.Node) -> int | None:
    """Return the start character offset of the last literal/folded block scalar node."""
    visited: set[int] = set()
    stack = [root_node]
    best_index: int | None = None
    while stack:
        current = stack.pop()
        node_id = id(current)
        if node_id in visited:
            continue
        visited.add(node_id)
        if isinstance(current, yaml.ScalarNode):
            if current.style in ("|", ">") and current.start_mark is not None:
                idx = current.start_mark.index
                if best_index is None or idx > best_index:
                    best_index = idx
        elif isinstance(current, yaml.SequenceNode):
            stack.extend(current.value)
        elif isinstance(current, yaml.MappingNode):
            for key_node, val_node in current.value:
                stack.append(key_node)
                stack.append(val_node)
    return best_index


def _patch_trailing_block_scalar(text: str, start_index: int | None) -> str | None:
    """Switch a trailing block scalar's clip/keep chomping indicator to strip (`-`)."""
    if start_index is None:
        return None
    pos = start_index
    length = len(text)
    while pos < length:
        if text[pos] in ("|", ">"):
            break
        prefix_match = _YAML_SCALAR_PREFIX_RE.match(text, pos)
        if prefix_match is None or prefix_match.end() == pos:
            return None
        pos = prefix_match.end()
    else:
        return None

    match = _BLOCK_SCALAR_HEADER_AT_RE.match(text, pos)
    if match is None:
        return None
    style = match.group("style")
    ind1 = match.group("ind1") or ""
    ind2 = match.group("ind2") or ""
    comment = match.group("comment") or ""
    patched_header = f"{style}{ind1}-{ind2}{comment}"
    return f"{text[:match.start()]}{patched_header}{text[match.end():]}"


def _parse_yaml_docs_bounded(text: str, *, max_expanded: int) -> tuple[list[Any], int | None]:
    loader: _BoundedSafeLoader | None = None
    docs: list[Any] = []
    last_block_index: int | None = None
    try:
        loader = _BoundedSafeLoader(text)
        total_weight = 0
        while loader.check_node():
            root_node = loader.get_node()
            if root_node is not None:
                total_weight += _measure_yaml_node_weight(root_node, limit=max_expanded - total_weight)
                if total_weight > max_expanded:
                    raise _YamlBombError("YAML expansion limit exceeded")
                node_block_idx = _find_last_block_scalar_index(root_node)
                if node_block_idx is not None and (
                    last_block_index is None or node_block_idx > last_block_index
                ):
                    last_block_index = node_block_idx
                docs.append(loader.construct_document(root_node))
    finally:
        if loader is not None:
            loader.dispose()
    return docs, last_block_index


def _extract_yaml(text: str) -> ExtractedDocument:
    # Preserve significant blank lines and indentation (e.g. block scalars) instead of running markdown cleanup.
    normalized = text.replace("\r\n", "\n").replace("\r", "\n").lstrip("\ufeff")
    fenced_raw = _wrap_fenced(normalized, "yaml")
    max_expanded = max(_MIN_YAML_EXPANSION_LIMIT, len(normalized) * _YAML_EXPANSION_FACTOR)

    alias_count = len(_YAML_ALIAS_RE.findall(normalized))
    if alias_count > _MAX_YAML_ALIASES:
        sanitized = _YAML_CTRL_SANITIZE_RE.sub("", normalized)
        return ExtractedDocument(
            content=_wrap_fenced(sanitized, "yaml"),
            extraction_method="yaml_passthrough",
            warning="YAML alias expansion limit exceeded; skipped parsing",
        )

    if not normalized.strip():
        return ExtractedDocument(content=_wrap_fenced("", "yaml"), extraction_method="yaml_passthrough")

    try:
        docs, last_block_index = _parse_yaml_docs_bounded(normalized, max_expanded=max_expanded)
    except _YamlBombError:
        sanitized = _YAML_CTRL_SANITIZE_RE.sub("", normalized)
        return ExtractedDocument(
            content=_wrap_fenced(sanitized, "yaml"),
            extraction_method="yaml_passthrough",
            warning="YAML alias expansion limit exceeded; skipped parsing",
        )
    except _YAML_PARSE_ERRORS:
        sanitized = _YAML_CTRL_SANITIZE_RE.sub("", normalized)
        return ExtractedDocument(
            content=_wrap_fenced(sanitized, "yaml"),
            extraction_method="yaml_passthrough",
            warning="Invalid YAML; returned raw content",
        )

    if not normalized.endswith("\n"):
        try:
            docs_with_nl, _ = _parse_yaml_docs_bounded(normalized + "\n", max_expanded=max_expanded)
            matches_with_nl = _yaml_docs_equal(docs, docs_with_nl)
        except (_YamlBombError, *_YAML_PARSE_ERRORS):
            matches_with_nl = False
        if not matches_with_nl:
            patched = _patch_trailing_block_scalar(normalized, last_block_index)
            if patched is not None:
                try:
                    patched_docs, _ = _parse_yaml_docs_bounded(patched + "\n", max_expanded=max_expanded)
                    if _yaml_docs_equal(docs, patched_docs):
                        return ExtractedDocument(
                            content=_wrap_fenced(patched, "yaml"),
                            extraction_method="yaml_passthrough",
                        )
                except (_YamlBombError, *_YAML_PARSE_ERRORS):
                    pass

            try:
                dumped = yaml.safe_dump_all(docs, sort_keys=False, allow_unicode=True)
                if len(dumped) <= max_expanded:
                    dumped_docs, _ = _parse_yaml_docs_bounded(dumped, max_expanded=max_expanded)
                    if _yaml_docs_equal(docs, dumped_docs):
                        return ExtractedDocument(
                            content=_wrap_fenced(dumped, "yaml"),
                            extraction_method="yaml_passthrough",
                        )
            except (_YamlBombError, *_YAML_PARSE_ERRORS):
                pass

            return ExtractedDocument(
                content=fenced_raw,
                extraction_method="yaml_passthrough",
                warning="YAML trailing newline normalization could not preserve exact document structure",
            )

    return ExtractedDocument(content=fenced_raw, extraction_method="yaml_passthrough")


def _local_name(elem: etree._Element) -> str:
    tag = elem.tag
    if not isinstance(tag, str):
        return ""
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _child_in_ns(
    parent: etree._Element,
    local_names: tuple[str, ...],
    allowed_ns: frozenset[str],
) -> etree._Element | None:
    wanted = set(local_names)
    for child in parent:
        if _local_name(child) in wanted and _namespace(child) in allowed_ns:
            return child
    return None


def _children_in_ns(
    parent: etree._Element,
    local_names: tuple[str, ...],
    allowed_ns: frozenset[str],
) -> list[etree._Element]:
    wanted = set(local_names)
    return [
        child for child in parent if _local_name(child) in wanted and _namespace(child) in allowed_ns
    ]


def _element_text(elem: etree._Element | None, *, strip: bool = True) -> str:
    if elem is None:
        return ""
    parts: list[str] = []
    stack: list[tuple[etree._Element, bool]] = [(elem, False)]
    while stack:
        node, exiting = stack.pop()
        if exiting:
            if node is not elem and node.tail:
                parts.append(node.tail)
            continue
        if not isinstance(node.tag, str):
            if node is not elem and node.tail:
                parts.append(node.tail)
            continue
        if node.text:
            parts.append(node.text)
        stack.append((node, True))
        for child in reversed(node):
            stack.append((child, False))
    text = "".join(parts)
    return text.strip() if strip else text


def _is_hidden_feed_node(node: etree._Element) -> bool:
    attrib = node.attrib
    if not attrib:
        return False
    if "hidden" in attrib:
        return True
    for key in attrib:
        local = key.rsplit("}", 1)[-1] if "}" in key else key
        if local.lower() == "hidden":
            return True
    return False


def _append_data_uri_img_placeholder(node: etree._Element, parts: list[str]) -> None:
    """Append plain-text placeholder for a visible data:image/ <img> node."""
    src = (node.get("src") or "").strip()
    if src[:11].isascii() and src[:11].lower() == "data:image/":
        alt = re.sub(r"[ \t\r\n]+", " ", (node.get("alt") or "")).strip()
        parts.append(f"[IMAGE: {alt}]" if alt else "[IMAGE]")


def _feed_elem_to_text(elem: etree._Element | None, *, is_atom: bool = False) -> str:
    """Convert a feed XML element (respecting Atom text/html/xhtml types) to clean text."""
    if elem is None:
        return ""
    has_element_children = any(isinstance(child.tag, str) for child in elem)
    if is_atom:
        raw_type = (elem.get("type") or "").split(";", 1)[0].strip().lower()
        if raw_type in ("html", "text/html"):
            return _strip_html_to_text(_element_text(elem, strip=False))
        if raw_type not in ("xhtml", "application/xhtml+xml") and not has_element_children:
            plain = re.sub(r"[ \t\r\n]+", " ", _element_text(elem)).strip()
            return clean_markdown_text(plain)
    elif not has_element_children:
        return _strip_html_to_text(_element_text(elem, strip=False))

    parts: list[str] = []
    stack: list[tuple[etree._Element, bool, bool]] = [(elem, False, False)]
    while stack:
        node, exiting, is_block = stack.pop()
        if exiting:
            if is_block:
                parts.append(" ")
            if node is not elem and node.tail:
                parts.append(node.tail)
            continue
        if not isinstance(node.tag, str):
            if node is not elem and node.tail:
                parts.append(node.tail)
            continue
        tag = _local_name(node).lower()
        if tag in _DROP_HTML_TAGS or (node is not elem and _is_hidden_feed_node(node)):
            if node is not elem and node.tail:
                parts.append(node.tail)
            continue
        if tag == "img":
            _append_data_uri_img_placeholder(node, parts)
        node_is_block = tag in _BLOCK_BREAK_TAGS
        if node_is_block:
            parts.append(" ")
        if node.text:
            parts.append(node.text)
        stack.append((node, True, node_is_block))
        for child in reversed(node):
            stack.append((child, False, False))
    text = re.sub(r"[ \t\r\n]+", " ", "".join(parts))
    return clean_markdown_text(text)


def _strip_html_to_text(raw: str) -> str:
    """Safely strip HTML markup from feed fields into concise plain text."""
    if not raw or not raw.strip():
        return ""
    if "<" not in raw and "&" not in raw:
        return clean_markdown_text(re.sub(r"[ \t\r\n\f\v]+", " ", raw).strip())

    try:
        doc = parse_html5_to_lxml(raw, scripting=True)
    except (etree.Error, ValueError, TypeError, RecursionError):
        return ""
    if doc is None or _is_hidden_feed_node(doc):
        return ""
    body_el = doc.find("body")
    if body_el is None or _is_hidden_feed_node(body_el):
        return ""

    parts: list[str] = []
    stack: list[tuple[etree._Element, bool, bool]] = [(body_el, False, False)]
    while stack:
        node, exiting, is_block = stack.pop()
        if exiting:
            if is_block:
                parts.append(" ")
            if node is not body_el and node.tail:
                parts.append(node.tail)
            continue
        if not isinstance(node.tag, str):
            if node is not body_el and node.tail:
                parts.append(node.tail)
            continue
        tag = node.tag.lower()
        if tag in _DROP_HTML_TAGS or (node is not body_el and _is_hidden_feed_node(node)):
            if node is not body_el and node.tail:
                parts.append(node.tail)
            continue
        if tag == "img":
            _append_data_uri_img_placeholder(node, parts)
        node_is_block = tag in _BLOCK_BREAK_TAGS
        if node_is_block:
            parts.append(" ")
        if node.text:
            parts.append(node.text)
        stack.append((node, True, node_is_block))
        for child in reversed(node):
            stack.append((child, False, False))
    text = re.sub(r"[ \t\r\n\f\v]+", " ", "".join(parts))
    return clean_markdown_text(text)


def _truncate_summary(text: str, limit: int = _MAX_FEED_SUMMARY_CHARS) -> str:
    if len(text) <= limit:
        return text
    cutoff = text.rfind(" ", 0, limit)
    if cutoff < limit // 2:
        cutoff = limit
    return text[:cutoff].rstrip() + "..."


def _resolve_safe_link(raw_link: str, base_url: str) -> str:
    return resolve_url_whatwg(raw_link, base_url, resolve_fragments=True) or ""


def _single_line_text(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _is_flanking_underscore(text: str, idx: int) -> bool:
    prev_alnum = idx > 0 and text[idx - 1].isascii() and text[idx - 1].isalnum()
    next_alnum = idx + 1 < len(text) and text[idx + 1].isascii() and text[idx + 1].isalnum()
    return not (prev_alnum and next_alnum)


def _escape_md_link_text(title: str) -> str:
    single_line = _strip_invisible_chars(_single_line_text(title))
    n = len(single_line)
    has_paired_tilde = single_line.count("~~") >= 2
    out: list[str] = []
    i = 0
    while i < n:
        ch = single_line[i]
        if ch == "\\":
            out.append(r"\\")
            i += 1
        elif ch in "[]`*":
            out.append("\\" + ch)
            i += 1
        elif ch == "<" and is_md_html_or_autolink_open(single_line, i):
            out.append(r"\<")
            i += 1
        elif ch == "&" and is_md_entity_at(single_line, i):
            out.append(r"\&")
            i += 1
        elif ch == "_" and _is_flanking_underscore(single_line, i):
            out.append(r"\_")
            i += 1
        elif has_paired_tilde and ch == "~" and i + 1 < n and single_line[i + 1] == "~":
            out.append(r"\~\~")
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _escape_md_heading_text(title: str) -> str:
    single_line = _strip_invisible_chars(_single_line_text(title))
    if not single_line:
        return ""
    n = len(single_line)
    has_paired_tilde = single_line.count("~~") >= 2
    atx_match = _TRAILING_ATX_HASH_RE.search(single_line)
    atx_hash_start = atx_match.start(1) if atx_match is not None else -1
    out: list[str] = []
    i = 0
    while i < n:
        ch = single_line[i]
        if ch == "\\":
            j = i
            while j < n and single_line[j] == "\\":
                j += 1
            bs_len = j - i
            if bs_len >= 2 or (j < n and single_line[j] in _CM_ASCII_PUNCT):
                out.append("\\" * (bs_len * 2))
            else:
                out.append("\\" * bs_len)
            i = j
            continue
        if i == atx_hash_start:
            out.append(r"\#")
            i += 1
        elif ch in "[]`*":
            out.append("\\" + ch)
            i += 1
        elif ch == "<" and is_md_html_or_autolink_open(single_line, i):
            out.append(r"\<")
            i += 1
        elif ch == "&" and is_md_entity_at(single_line, i):
            out.append(r"\&")
            i += 1
        elif ch == "_" and _is_flanking_underscore(single_line, i):
            out.append(r"\_")
            i += 1
        elif has_paired_tilde and ch == "~" and i + 1 < n and single_line[i + 1] == "~":
            out.append(r"\~\~")
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _resolve_element_base_url(elem: etree._Element, doc_base_url: str) -> str | None:
    """Resolve effective base URL by applying ancestor ``xml:base`` attributes from root down."""
    if doc_base_url and _CTRL_CHAR_RE.search(doc_base_url):
        return None
    chain: list[str] = []
    current: etree._Element | None = elem
    while current is not None:
        xml_base = current.get(_XML_BASE_ATTR)
        if xml_base is not None:
            if _CTRL_CHAR_RE.search(xml_base):
                return None
            cleaned = xml_base.strip(" \t\r\n")
            if cleaned:
                chain.append(cleaned)
        current = current.getparent()

    effective = doc_base_url
    for base in reversed(chain):
        resolved = resolve_url_whatwg(base, effective, resolve_fragments=True)
        if resolved is None:
            return None
        effective = resolved
    return effective


_ATOM_IANA_REL_PREFIX = "http://www.iana.org/assignments/relation/"


def _extract_atom_link(
    entry: etree._Element,
    base_url: str,
    *,
    atom_ns: frozenset[str],
) -> str:
    fallback = ""
    for link_el in _children_in_ns(entry, ("link",), atom_ns):
        raw_href = link_el.get("href", "")
        if _CTRL_CHAR_RE.search(raw_href):
            continue
        href = raw_href.strip(" \t\r\n\f")
        if not href:
            continue
        effective_base = _resolve_element_base_url(link_el, base_url)
        if effective_base is None:
            continue
        safe = _resolve_safe_link(raw_href, effective_base)
        if not safe:
            continue
        raw_rel = (link_el.get("rel") or "").strip().lower()
        if not raw_rel:
            rel = "alternate"
        elif raw_rel.startswith(_ATOM_IANA_REL_PREFIX):
            rel = raw_rel[len(_ATOM_IANA_REL_PREFIX) :]
        else:
            rel = raw_rel
        if rel == "alternate":
            return safe
        if not fallback and rel not in ("self", "enclosure", "via", "replies"):
            fallback = safe
    return fallback


def _namespace(elem: etree._Element) -> str:
    tag = elem.tag
    if isinstance(tag, str) and tag.startswith("{") and "}" in tag:
        return tag[1 : tag.index("}")]
    return ""


def _has_any_unnamespaced_element_child(elem: etree._Element) -> bool:
    return any(isinstance(c.tag, str) and _namespace(c) == "" for c in elem)


def _has_direct_text(elem: etree._Element) -> bool:
    return bool((elem.text and elem.text.strip()) or any(c.tail and c.tail.strip() for c in elem))


def _is_valid_unnamespaced_atom_child(elem: etree._Element, *, allow_source: bool = False) -> bool:
    name = _local_name(elem)
    if name in _ATOM_LEAF_CONSTRUCTS:
        if _has_any_unnamespaced_element_child(elem):
            return False
        return not (name in ("link", "category") and _has_direct_text(elem))
    if name in _ATOM_PERSON_CONSTRUCTS:
        if _has_direct_text(elem):
            return False
        for sub in elem:
            if not isinstance(sub.tag, str) or _namespace(sub) != "":
                continue
            if _local_name(sub) not in _ATOM_PERSON_KNOWN_CHILDREN:
                return False
            if _has_any_unnamespaced_element_child(sub):
                return False
        return True
    if name in _ATOM_TEXT_CONSTRUCTS:
        if _has_any_unnamespaced_element_child(elem):
            raw_type = (elem.get("type") or "").split(";", 1)[0].strip().lower()
            if name == "content":
                return (
                    raw_type in ("xhtml", "application/xhtml+xml", "xml", "text/xml", "application/xml")
                    or raw_type.endswith("+xml")
                )
            return raw_type in ("xhtml", "application/xhtml+xml")
        return True
    if name == "source" and allow_source:
        if _has_direct_text(elem):
            return False
        for sub in elem:
            if not isinstance(sub.tag, str) or _namespace(sub) != "":
                continue
            if _local_name(sub) not in _ATOM_SOURCE_KNOWN_CHILDREN:
                return False
            if not _is_valid_unnamespaced_atom_child(sub, allow_source=False):
                return False
        return True
    return False


def _is_substantive_unnamespaced_atom_entry(entry: etree._Element) -> bool:
    for gc in entry:
        if not isinstance(gc.tag, str) or _namespace(gc) != "":
            continue
        gc_name = _local_name(gc)
        if gc_name in _ATOM_ENTRY_VISIBLE_FIELDS:
            if _element_text(gc) or any(isinstance(sub.tag, str) for sub in gc):
                return True
        elif gc_name == "link" and (gc.get("href") or "").strip(" \t\r\n\f"):
            return True
    return False


def _is_valid_unnamespaced_atom_entry(entry: etree._Element) -> bool:
    if _has_direct_text(entry):
        return False
    for gc in entry:
        if not isinstance(gc.tag, str) or _namespace(gc) != "":
            continue
        if _local_name(gc) not in _ATOM_ENTRY_KNOWN_CHILDREN:
            return False
        if not _is_valid_unnamespaced_atom_child(gc, allow_source=True):
            return False
    return _is_substantive_unnamespaced_atom_entry(entry)


def _classify_feed_root(root: etree._Element) -> Literal["rss", "rdf_rss", "atom", "none"]:
    root_name = _local_name(root)
    ns = _namespace(root)
    if root_name == "feed":
        if ns in _ATOM_NAMESPACES:
            return "atom"
        if ns:
            return "none"
        if _has_direct_text(root):
            return "none"
        entries: list[etree._Element] = []
        has_title = False
        has_companion = False
        for child in root:
            if not isinstance(child.tag, str) or _namespace(child) != "":
                continue
            child_name = _local_name(child)
            if child_name == "entry":
                entries.append(child)
                continue
            if child_name not in _ATOM_FEED_KNOWN_CHILDREN:
                return "none"
            if not _is_valid_unnamespaced_atom_child(child, allow_source=False):
                return "none"
            if child_name == "title":
                if _element_text(child):
                    has_title = True
            elif (child_name in _UNNAMESPACED_ATOM_HEADER_COMPANIONS and _element_text(child)) or (
                child_name == "link" and (child.get("href") or "").strip(" \t\r\n\f")
            ):
                has_companion = True
        if entries:
            return "atom" if all(_is_valid_unnamespaced_atom_entry(e) for e in entries) else "none"
        return "atom" if (has_title and has_companion) else "none"
    if root_name == "RDF":
        if ns not in ("", _RDF_NAMESPACE):
            return "none"
        for child in root:
            if _local_name(child) == "channel" and _namespace(child) in _RSS1_NAMESPACES:
                return "rdf_rss"
        return "none"
    if root_name == "rss":
        if ns not in _RSS2_NAMESPACES:
            return "none"
        for child in root:
            if _local_name(child) == "channel" and _namespace(child) in _RSS2_NAMESPACES:
                return "rss"
        return "none"
    return "none"


def _extract_rss_or_rdf_feed(
    root: etree._Element,
    *,
    feed_kind: Literal["rss", "rdf_rss"],
    url: str,
) -> ExtractedDocument:
    allowed_ns = _RSS1_NAMESPACES if feed_kind == "rdf_rss" else _RSS2_NAMESPACES
    channel = _child_in_ns(root, ("channel",), allowed_ns)
    if channel is None:
        return ExtractedDocument(
            content="",
            extraction_method="feed_rss",
            warning="RSS feed is missing <channel> element",
        )

    feed_title = _feed_elem_to_text(_child_in_ns(channel, ("title",), allowed_ns))
    feed_desc = _feed_elem_to_text(_child_in_ns(channel, ("description",), allowed_ns))
    raw_items = _children_in_ns(root if feed_kind == "rdf_rss" else channel, ("item",), allowed_ns)
    total_entries = len(raw_items)
    items = raw_items[:_MAX_FEED_ENTRIES]

    lines: list[str] = []
    if feed_title:
        escaped_feed_title = _escape_md_heading_text(feed_title)
        if escaped_feed_title:
            lines.append(f"# {escaped_feed_title}")
    if feed_desc:
        lines.append(escape_md_block_boundaries(feed_desc))

    for item in items:
        item_title = _feed_elem_to_text(_child_in_ns(item, ("title",), allowed_ns)) or "Untitled"
        link_el = _child_in_ns(item, ("link",), allowed_ns)
        item_link = ""
        if link_el is not None:
            raw_link = _element_text(link_el, strip=False)
            if raw_link.strip(" \t\r\n\f"):
                effective_base = _resolve_element_base_url(link_el, url)
                if effective_base is not None:
                    item_link = _resolve_safe_link(raw_link, effective_base)
        date_el = _child_in_ns(item, ("pubDate",), allowed_ns)
        if date_el is None:
            date_el = _child_in_ns(item, ("date",), _DC_NS_SET)
        item_date = _element_text(date_el)
        author_el = _child_in_ns(item, ("author",), allowed_ns)
        if author_el is None:
            author_el = _child_in_ns(item, ("creator",), _DC_NS_SET)
        item_author = _feed_elem_to_text(author_el)
        summary_text = _feed_elem_to_text(_child_in_ns(item, ("description",), allowed_ns))
        if not summary_text:
            summary_text = _feed_elem_to_text(_child_in_ns(item, ("encoded",), _CONTENT_NS_SET))
        summary = _truncate_summary(summary_text)

        if item_link:
            heading = f"## [{_escape_md_link_text(item_title)}]({format_md_url(item_link)})"
        else:
            heading = f"## {_escape_md_heading_text(item_title)}"

        entry_parts = [heading]
        meta_parts = [s for p in (item_date, item_author) if (s := _single_line_text(p))]
        if meta_parts:
            entry_parts.append(f"*{' · '.join(meta_parts)}*")
        if summary:
            entry_parts.append(escape_md_block_boundaries(summary))
        lines.append("\n\n".join(entry_parts))

    if total_entries > _MAX_FEED_ENTRIES:
        lines.append(f"*[Truncated: showing {_MAX_FEED_ENTRIES} of {total_entries} entries]*")

    return ExtractedDocument(
        title=feed_title,
        content=clean_markdown_text("\n\n".join(lines)),
        extraction_method="feed_rss",
    )


def _extract_atom_feed_with_status(
    root: etree._Element,
    *,
    url: str,
) -> tuple[ExtractedDocument, bool, bool]:
    atom_ns: frozenset[str] = frozenset({_namespace(root)})
    feed_title = _feed_elem_to_text(_child_in_ns(root, ("title",), atom_ns), is_atom=True)
    feed_subtitle = _feed_elem_to_text(_child_in_ns(root, ("subtitle",), atom_ns), is_atom=True)
    raw_entries = _children_in_ns(root, ("entry",), atom_ns)
    total_entries = len(raw_entries)
    entries = raw_entries[:_MAX_FEED_ENTRIES]
    had_entries = bool(entries)
    all_entries_real = True

    lines: list[str] = []
    if feed_title:
        escaped_feed_title = _escape_md_heading_text(feed_title)
        if escaped_feed_title:
            lines.append(f"# {escaped_feed_title}")
    if feed_subtitle:
        lines.append(escape_md_block_boundaries(feed_subtitle))

    for entry in entries:
        raw_title = _feed_elem_to_text(_child_in_ns(entry, ("title",), atom_ns), is_atom=True)
        entry_title = raw_title or "Untitled"
        entry_link = _extract_atom_link(entry, url, atom_ns=atom_ns)
        entry_date = _element_text(_child_in_ns(entry, ("published", "updated"), atom_ns))

        authors: list[str] = []
        for author_el in _children_in_ns(entry, ("author",), atom_ns):
            name_text = _feed_elem_to_text(_child_in_ns(author_el, ("name",), atom_ns), is_atom=True)
            if name_text:
                authors.append(name_text)
        entry_author = ", ".join(authors)

        summary_text = _feed_elem_to_text(_child_in_ns(entry, ("summary",), atom_ns), is_atom=True)
        if not summary_text:
            summary_text = _feed_elem_to_text(_child_in_ns(entry, ("content",), atom_ns), is_atom=True)
        summary = _truncate_summary(summary_text)
        if not (raw_title or entry_link or summary or entry_date or entry_author):
            all_entries_real = False

        if entry_link:
            heading = f"## [{_escape_md_link_text(entry_title)}]({format_md_url(entry_link)})"
        else:
            heading = f"## {_escape_md_heading_text(entry_title)}"

        entry_parts = [heading]
        meta_parts = [s for p in (entry_date, entry_author) if (s := _single_line_text(p))]
        if meta_parts:
            entry_parts.append(f"*{' · '.join(meta_parts)}*")
        if summary:
            entry_parts.append(escape_md_block_boundaries(summary))
        lines.append("\n\n".join(entry_parts))

    if total_entries > _MAX_FEED_ENTRIES:
        lines.append(f"*[Truncated: showing {_MAX_FEED_ENTRIES} of {total_entries} entries]*")

    return (
        ExtractedDocument(
            title=feed_title,
            content=clean_markdown_text("\n\n".join(lines)),
            extraction_method="feed_atom",
        ),
        had_entries,
        all_entries_real,
    )


def _extract_atom_feed(root: etree._Element, *, url: str) -> ExtractedDocument:
    return _extract_atom_feed_with_status(root, url=url)[0]


def _extract_feed_from_root(
    root: etree._Element,
    *,
    feed_kind: Literal["rss", "rdf_rss", "atom"],
    url: str,
) -> ExtractedDocument:
    if feed_kind == "atom":
        return _extract_atom_feed(root, url=url)
    return _extract_rss_or_rdf_feed(root, feed_kind=feed_kind, url=url)


def _extract_feed_checked(
    root: etree._Element,
    *,
    feed_kind: Literal["rss", "rdf_rss", "atom"],
    url: str,
) -> ExtractedDocument | None:
    if feed_kind == "atom":
        doc, had_entries, all_entries_real = _extract_atom_feed_with_status(root, url=url)
        if _namespace(root) == "" and (not doc.content or (had_entries and not all_entries_real)):
            return None
        return doc
    return _extract_rss_or_rdf_feed(root, feed_kind=feed_kind, url=url)


_XML_ENTITY_ATTACK_CODES: frozenset[int] = frozenset(
    code
    for name in (
        "ERR_ENTITY_LOOP",
        "ERR_ENTITY_PROCESSING",
        "ERR_ENTITY_IS_EXTERNAL",
        "ERR_ENTITY_IS_PARAMETER",
        "ERR_EXT_ENTITY_STANDALONE",
        "ERR_UNPARSED_ENTITY",
        "DTD_LOAD_ERROR",
    )
    if (code := getattr(etree.ErrorTypes, name, None)) is not None
)
_XML_CONDITIONAL_ERROR_CODES: frozenset[int] = frozenset(
    code
    for name in ("ERR_RESOURCE_LIMIT", "ERR_INTERNAL_ERROR", "ERR_USER_STOP")
    if (code := getattr(etree.ErrorTypes, name, None)) is not None
)
_XML_ENTITY_ATTACK_PHRASES: tuple[str, ...] = (
    "entity amplification",
    "maximum entity",
    "entity reference loop",
    "entity expansion",
    "amplification factor",
)


def _parse_xml_safely(text: str) -> etree._Element:
    # Strip any leading XML declaration (which may carry an obsolete charset) before UTF-8 encoding.
    normalized = _XML_DECL_RE.sub("", text, count=1).lstrip("\ufeff")
    parser = _make_safe_xml_parser()
    return etree.fromstring(normalized.encode("utf-8"), parser=parser)


def _parse_xml_checked(
    text: str,
) -> tuple[etree._Element | None, Exception | None, frozenset[int], tuple[tuple[int, str], ...]]:
    normalized = _XML_DECL_RE.sub("", text, count=1).lstrip("\ufeff")
    parser = _make_safe_xml_parser()
    try:
        root = etree.fromstring(normalized.encode("utf-8"), parser=parser)
    except (etree.XMLSyntaxError, ValueError) as exc:
        entries = tuple(
            (e.type, e.message or "") for e in parser.error_log if isinstance(e.type, int)
        )
        codes = {code for code, _ in entries}
        exc_code = getattr(exc, "code", None)
        if isinstance(exc_code, int):
            codes.add(exc_code)
        return None, exc, frozenset(codes), entries
    return root, None, frozenset(), ()


def _is_entity_attack_error(
    exc: Exception,
    *,
    error_codes: frozenset[int] = frozenset(),
    error_entries: tuple[tuple[int, str], ...] = (),
) -> bool:
    codes = set(error_codes)
    exc_code = getattr(exc, "code", None)
    if isinstance(exc_code, int):
        codes.add(exc_code)
    if codes & _XML_ENTITY_ATTACK_CODES:
        return True
    if error_entries:
        for entry_code, entry_msg in error_entries:
            if entry_code in _XML_CONDITIONAL_ERROR_CODES:
                msg_lower = entry_msg.lower()
                if any(phrase in msg_lower for phrase in _XML_ENTITY_ATTACK_PHRASES):
                    return True
        return False
    if codes and not (codes <= _XML_CONDITIONAL_ERROR_CODES):
        return False
    msg = str(exc).lower()
    return any(phrase in msg for phrase in _XML_ENTITY_ATTACK_PHRASES)


def _sanitize_xml_text(text: str) -> str:
    """Sanitize XML text without mutating significant trailing spaces or blank lines."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    normalized = _LONE_SURROGATE_RE.sub("\ufffd", normalized)
    return _YAML_CTRL_SANITIZE_RE.sub("", normalized)


def _serialize_xml_document(root: etree._Element) -> str:
    """Serialize root element together with top-level comments and PIs (excluding DOCTYPE)."""
    preceding = [
        sib
        for sib in root.itersiblings(preceding=True)
        if isinstance(sib, (etree._Comment, etree._ProcessingInstruction))
    ]
    parts = [etree.tostring(sib, encoding="unicode") for sib in reversed(preceding)]
    parts.append(etree.tostring(root, encoding="unicode"))
    for sib in root.itersiblings(preceding=False):
        if isinstance(sib, (etree._Comment, etree._ProcessingInstruction)):
            parts.append(etree.tostring(sib, encoding="unicode"))
    return "\n".join(parts)


def _extract_xml(text: str, *, url: str) -> ExtractedDocument:
    if not text.strip():
        return ExtractedDocument(content="", extraction_method="xml_passthrough")
    root, exc, error_codes, error_entries = _parse_xml_checked(text)
    if exc is not None or root is None:
        if exc is not None and _is_entity_attack_error(
            exc, error_codes=error_codes, error_entries=error_entries
        ):
            return ExtractedDocument(
                content="",
                extraction_method="xml_passthrough",
                warning="Rejected unsafe XML entity expansion",
            )
        return ExtractedDocument(
            content=_wrap_fenced(_sanitize_xml_text(text), "xml"),
            extraction_method="xml_passthrough",
            warning="Invalid XML; returned raw content",
        )

    feed_kind = _classify_feed_root(root)
    if feed_kind != "none":
        doc = _extract_feed_checked(root, feed_kind=feed_kind, url=url)
        if doc is not None:
            return doc

    serialized = _serialize_xml_document(root)
    return ExtractedDocument(
        content=_wrap_fenced(_sanitize_xml_text(serialized), "xml"),
        extraction_method="xml_passthrough",
    )


def _extract_feed(text: str, *, url: str) -> ExtractedDocument:
    if not text.strip():
        return ExtractedDocument(content="", extraction_method="feed_rss")
    root, exc, error_codes, error_entries = _parse_xml_checked(text)
    if exc is not None or root is None:
        warning = (
            "Rejected unsafe XML entity expansion in feed"
            if exc is not None
            and _is_entity_attack_error(exc, error_codes=error_codes, error_entries=error_entries)
            else f"Invalid feed XML: {exc}"
        )
        return ExtractedDocument(content="", extraction_method="feed_rss", warning=warning)

    feed_kind = _classify_feed_root(root)
    if feed_kind != "none":
        doc = _extract_feed_checked(root, feed_kind=feed_kind, url=url)
        if doc is not None:
            return doc

    serialized = _serialize_xml_document(root)
    return ExtractedDocument(
        content=_wrap_fenced(_sanitize_xml_text(serialized), "xml"),
        extraction_method="xml_passthrough",
        warning="Document root is not a recognized RSS/Atom/RDF feed",
    )


def extract_structured(
    text: str,
    *,
    kind: StructuredKind,
    url: str = "",
    content_type: str = "",
) -> ExtractedDocument:
    """Extract clean Markdown and metadata from non-HTML structured text."""
    if kind == "markdown":
        content = clean_markdown_text(
            text,
            preserve_leading_indent=True,
            preserve_hard_breaks=True,
        )
        title = _extract_markdown_title(content)
        return ExtractedDocument(
            title=title,
            content=content,
            extraction_method="markdown_passthrough",
        )
    if kind == "plaintext":
        mime = content_type.split(";", 1)[0].strip().lower() if content_type else ""
        ext = _extract_url_ext(url)
        mime_lang = _MIME_TO_CODE_LANG.get(mime)
        ext_lang = _CODE_EXT_TO_LANG.get(ext)
        if mime_lang is not None:
            if ext_lang is not None and ext_lang in _SAME_FAMILY_LANG_REFINEMENTS.get(mime_lang, ()):
                lang: str | None = ext_lang
            else:
                lang = mime_lang
        else:
            lang = ext_lang
        if lang is not None:
            if not text.strip():
                return ExtractedDocument(content="", extraction_method="plaintext_passthrough")
            sanitized = _sanitize_xml_text(text.lstrip("\ufeff"))
            return ExtractedDocument(
                content=_wrap_fenced(sanitized, lang),
                extraction_method="plaintext_passthrough",
            )
        return ExtractedDocument(
            content=clean_markdown_text(text),
            extraction_method="plaintext_passthrough",
        )
    if kind == "json":
        return _extract_json(text)
    if kind == "yaml":
        return _extract_yaml(text)
    if kind == "xml":
        return _extract_xml(text, url=url)
    if kind == "feed":
        return _extract_feed(text, url=url)
    return ExtractedDocument(content=clean_markdown_text(text), extraction_method="plaintext_passthrough")


def rewrite_fast_path_url(url: str, *, enabled: bool = True) -> str | None:
    """Pure transform rewriting safe GitHub blob text/code URLs to raw.githubusercontent.com."""
    if not enabled or not url or not isinstance(url, str):
        return None
    if _CTRL_CHAR_RE.search(url) or "?" in url:
        return None

    try:
        parsed = urlsplit(url)
    except ValueError:
        return None

    if parsed.scheme.lower() != "https":
        return None
    if parsed.netloc.lower() != "github.com":
        return None
    if parsed.query:
        return None
    if not parsed.path.startswith("/"):
        return None

    parts = parsed.path[1:].split("/")
    if len(parts) < 5 or parts[2] != "blob":
        return None

    for seg in parts:
        if not seg:
            return None
        decoded = unquote(unquote(seg))
        if decoded in ("", ".", ".."):
            return None
        if "/" in decoded or "\\" in decoded or _CTRL_CHAR_RE.search(decoded):
            return None

    last_decoded = unquote(unquote(parts[-1]))
    ext = PurePosixPath(last_decoded).suffix.lower()
    if ext not in _FAST_PATH_EXTENSIONS:
        return None

    owner, repo = parts[0], parts[1]
    rest = "/".join(parts[3:])
    return f"https://raw.githubusercontent.com/{owner}/{repo}/{rest}"
