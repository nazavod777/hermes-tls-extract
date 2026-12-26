"""Three-stage HTML-to-Markdown extractor with SPA hydration and JSON-LD rescue."""

from __future__ import annotations

import html as html_module
import json
import re
import secrets
import unicodedata
from copy import deepcopy
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlsplit

import lxml.html
import markdownify
import trafilatura
from bs4 import Comment, Declaration, Doctype, NavigableString, ProcessingInstruction, Tag
from lxml import etree

from tls_extract.extractors import (
    _CM_ASCII_PUNCT,
    _CM_EMAIL_LOCAL_CHARS,
    _HTML_COMMENT_END_RE,
    _HTML_WS,
    _MD_ATX_START_RE,
    _MD_BLK_HTML_TAGS,
    _MD_BQ_START_RE,
    _MD_COMMENT_BLOCK_RE,
    _MD_DELIMITED_BLOCK_RE,
    _MD_RAWTEXT_BLOCK_RE,
    _MD_SETEXT_UNDERLINE_START_RE,
    _MD_THEMATIC_BREAK_START_RE,
    ContainerFrame,
    ExtractedDocument,
    _advance_line_containers_ex,
    _analyze_markdown_fences,
    _build_md_code_span_end,
    _can_lazy_continue,
    _collapse_consecutive_lists,
    _container_indices,
    _drop_on_blank,
    _find_html_close_tag,
    _find_html_close_tag_state,
    _find_html_tag_end,
    _is_indented_code_line,
    _is_md_html_block_start_inner,
    _is_md_type7_html_block_line,
    _iter_markdown_segments,
    _match_containers_prefix,
    _match_containers_prefix_ex,
    _match_md_fence_open,
    _next_line_bounds,
    _peek_next_vis_char,
    _scan_comment_block,
    _scan_delimited_html_block,
    _scan_md_fence_end,
    _scan_rawtext_block,
    _scan_rawtext_open_gt,
    _strip_containers_from_line,
    _strip_invisible_chars,
    _strip_md_indent_le3,
    clean_markdown_text,
    escape_md_plain_bracket_label,
    format_md_url,
    is_md_entity_at,
    is_md_html_or_autolink_open,
    is_safe_link_url,
    resolve_url_whatwg,
    strip_data_uri_images,
)
from tls_extract.extractors.charset import (
    _HTML_VOID_TAGS,
    parse_html5_to_lxml,
    sanitize_xml_ctrl_str,
)
from tls_extract.models import ExtractMode

__all__ = ["extract_html"]

_STAGE1_MIN_CHARS = 200
_STAGE3_TRIGGER_CHARS = 180
_STAGE2_GROWTH_RATIO = 1.5

_MAX_JSON_CHARS = 2 * 1024 * 1024
_MAX_PARSE_DEPTH = 48
_MAX_TRAVERSAL_DEPTH = 16
_MAX_VISITED_NODES = 5000
_MAX_RESCUED_BLOCKS = 40

_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def _strip_url_fragment(url: str) -> str:
    return url.split("#", 1)[0]


def _resolve_document_base_url(
    tree: lxml.html.HtmlElement | None,
    doc_url: str,
) -> str:
    if tree is None:
        return doc_url
    stack: list[lxml.html.HtmlElement] = [tree]
    while stack:
        el = stack.pop()
        if not isinstance(el.tag, str):
            continue
        if el.tag.lower() == "base" and "href" in el.attrib:
            raw_href = (el.get("href") or "").strip(" \t\r\n\f")
            if not raw_href:
                return doc_url
            if raw_href.startswith("#") and not doc_url:
                return doc_url
            return _resolve_and_check_url(raw_href, doc_url, resolve_fragments=True) or doc_url
        if len(el):
            stack.extend(reversed(el))
    return doc_url
_MD_FENCE_STRIP_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+")
_BACKTICK_RUN_RE = re.compile(r"`+")
_TILDE_RUN_RE = re.compile(r"~+")
_TABLE_SEP_RE = re.compile(r"^\|[ \t]*:?-{3,}", re.MULTILINE)
_NON_WS_RE = re.compile(r"\s+")
_LANG_CLASS_RE = re.compile(
    r"(?:^|\s)(?:language|lang|highlight-source)-([A-Za-z0-9_+#.-]+)",
    re.IGNORECASE,
)
_BRUSH_CLASS_RE = re.compile(r"\bbrush\s*:\s*([A-Za-z0-9_+#.-]+)", re.IGNORECASE)
_MD_LINK_RE = re.compile(
    r"(?<!!)\[(?P<label>[^\[\]\n\\]*(?:\\.[^\[\]\n\\]*)*)\]"
    r"\(\s*(?P<target><(?:[^<>\\\n]|\\.)+>|[^)\s]+)(?P<title>\s+(?:\"[^\"]*\"|'[^']*'))?\s*\)"
)
_MD_URL_UNESCAPE_RE = re.compile(r"\\([\\<>|()])")

_ALWAYS_REMOVE_TAGS: frozenset[str] = frozenset(
    {
        "script",
        "style",
        "noscript",
        "template",
        "svg",
        "iframe",
        "noembed",
        "noframes",
        "canvas",
        "object",
        "embed",
    }
)
_ACTIVE_PRUNE_TAGS: frozenset[str] = _ALWAYS_REMOVE_TAGS - {"script"}
_NOSCRIPT_PRUNE_TAGS: frozenset[str] = _ALWAYS_REMOVE_TAGS - {"noscript"}
_HEADING_TAGS: frozenset[str] = frozenset({"h1", "h2", "h3", "h4", "h5", "h6"})
_BLOCK_SPLIT_TAGS: frozenset[str] = frozenset(
    {
        "address",
        "article",
        "aside",
        "blockquote",
        "br",
        "caption",
        "center",
        "dd",
        "details",
        "dialog",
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
        "main",
        "menu",
        "nav",
        "ol",
        "p",
        "pre",
        "search",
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
_CHROME_REMOVE_TAGS: frozenset[str] = frozenset({"nav", "footer", "aside"})
_PROTECTED_TAGS: frozenset[str] = frozenset({"html", "body", "main", "article"})
_NOISE_ATTR_RE = re.compile(
    r"(?:^|[\s_-])(?:"
    r"cookie[-_ ]?(?:banner|consent|notice|popup|modal|wall|bar|dialog)|"
    r"consent[-_ ]?(?:banner|modal|popup|dialog)|"
    r"gdpr[-_ ]?(?:banner|modal|notice)|"
    r"onetrust[-_ ]?consent|"
    r"cc-window|cookiebot|modal-backdrop"
    r")(?:$|[\s_-])",
    re.IGNORECASE,
)

_WINDOW_NUXT_RE = re.compile(r"\bwindow\.__NUXT__\s*=\s*")
_MD_URI_AUTOLINK_RE = re.compile(
    r"<(?:(?:https?|ftp|ftps|ws|wss)://[^\s<>]+|(?:mailto|tel|urn):[^\s<>]+)>",
    re.IGNORECASE,
)
_MD_EMAIL_AUTOLINK_RE = re.compile(
    r"<[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+>"
)
_RAWTEXT_SKIP_TAGS: frozenset[str] = frozenset(
    {"script", "style", "textarea", "title", "iframe", "noembed", "noframes", "xmp"}
)
_CODE_SPAN_RE = re.compile(r"`([^`\n]+)`")
_STRIKE_RE = re.compile(r"~~(?=\S)((?:[^~\n]|~(?!~))+?)(?<=\S)~~")
_CLAUSE_SPLIT_RE = re.compile(r"(?<=[.!?。！？…])|\n+|\s[—–|•·]\s|;")
_JS_APP_NOUN = (
    r"(?:this\s+|the\s+)?(?:app|application|site|website|page|web\s+app|web\s+application|content|experience|it)"
)
_JS_ACTION = r"(?:run|view|use|load|access|display|open|continue|work(?:\s+properly)?)"
_JS_IN_BROWSER = r"(?:\s+in\s+your\s+browser)?"
_JS_TO_ACTION = rf"(?:\s+to\s+{_JS_ACTION}(?:\s+{_JS_APP_NOUN})?)?"
_PURE_JS_BOILERPLATE_CLAUSE_RE = re.compile(
    rf"^(?:"
    rf"(?:we['’]?re\s+sorry,?\s+but\s+)?{_JS_APP_NOUN}\s+(?:does\s+not|doesn['’]?t)\s+work(?:\s+properly)?\s+without\s+javascript(?:\s+enabled)?"
    rf"|(?:please\s+|you\s+(?:must|need\s+to)\s+)?(?:enable|turn\s+on)\s+javascript{_JS_IN_BROWSER}{_JS_TO_ACTION}"
    rf"|(?:please\s+)?enable\s+it{_JS_IN_BROWSER}\s+to\s+continue"
    rf"|(?:{_JS_APP_NOUN}\s+)?requires?\s+javascript(?:\s+(?:enabled|to\s+be\s+enabled))?{_JS_TO_ACTION}"
    rf"|javascript\s+(?:is\s+)?(?:required|disabled|not\s+enabled|turned\s+off|unsupported){_JS_IN_BROWSER}{_JS_TO_ACTION}"
    rf"|(?:sorry,?\s+)?(?:your\s+)?browser\s+does\s+not\s+support\s+javascript"
    rf")[.!?。！？\s]*$",
    re.IGNORECASE,
)
_SEAL_RAWTEXT_TAGS: frozenset[str] = _RAWTEXT_SKIP_TAGS | frozenset({"noscript"})
_MD_INLINE_SEAL_TAGS: frozenset[str] = _SEAL_RAWTEXT_TAGS
_MD_TYPE6_BLOCK_RE = re.compile(r"^[ ]{0,3}</?([A-Za-z][A-Za-z0-9-]*)(?:[ \t]+|>|/>|$)")
_MD_PARA_INTERRUPT_LIST_RE = re.compile(r"^[ ]{0,3}(?:[-+*]|0{0,8}1[.)])[ \t]+\S")
_MD_SETEXT_UNDERLINE_RE = _MD_SETEXT_UNDERLINE_START_RE
_MD_THEMATIC_BREAK_RE = _MD_THEMATIC_BREAK_START_RE
_MD_BLOCK_HTML_TAGS = _MD_BLK_HTML_TAGS
_MD_BQ_PREFIX_RE = _MD_BQ_START_RE


def _strip_blockquote_prefix(line: str) -> tuple[int, str]:
    depth = 0
    p = 0
    n = len(line)
    while p < n:
        sp = 0
        q = p
        while q < n and line[q] == " " and sp < 3:
            q += 1
            sp += 1
        if q < n and line[q] == ">":
            q += 1
            if q < n and line[q] == " ":
                q += 1
            depth += 1
            p = q
        else:
            break
    return (depth, line[p:])


def _is_md_html_block_start(inner: str) -> bool:
    return _is_md_html_block_start_inner(inner)


def _is_md_tag_name_char(ch: str) -> bool:
    code = ord(ch)
    if code < 0x80:
        return ("a" <= ch <= "z") or ("A" <= ch <= "Z") or ("0" <= ch <= "9") or ch in "-_.:"
    return ch.isalnum() or ch == "\u00b7"


_ASCII_LOWER_TABLE = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _ascii_lower(s: str) -> str:
    return s.translate(_ASCII_LOWER_TABLE)


def _match_md_html_tag_end(
    s: str,
    lt: int,
    block_end: int,
    *,
    last_dquote: int,
    last_squote: int,
    line_containers: tuple[ContainerFrame, ...] = (),
    has_bq: bool | None = None,
) -> tuple[int, str, bool, bool]:
    """Strict CommonMark Section 6.6 tag/doctype boundary within ``[lt, block_end)``.

    Returns ``(end_idx, tag_lower, is_close, is_self_closing)`` where ``end_idx > 0``
    is past ``>``, ``0`` means not a tag start, and ``-1`` aborts only this ``<``.
    """
    check_bq = any(kind == "bq" for kind, _ in line_containers) if has_bq is None else has_bq
    if (
        lt + 9 <= block_end
        and s[lt + 1 : lt + 9].isascii()
        and s[lt + 1 : lt + 9].lower() == "!doctype"
        and (lt + 9 == block_end or s[lt + 9] in (_HTML_WS + ">"))
    ):
        p = lt + 9
        quote = ""
        while p < block_end:
            ch = s[p]
            if quote:
                last_q = last_dquote if quote == '"' else last_squote
                if p > last_q:
                    return (-1, "", False, False)
                q_end = s.find(quote, p, block_end)
                if q_end == -1:
                    return (-1, "", False, False)
                if check_bq:
                    scan = p
                    while scan < q_end:
                        c_end, c_next = _next_line_bounds(s, scan, q_end)
                        if c_end >= q_end:
                            break
                        n_end, _ = _next_line_bounds(s, c_next, block_end)
                        matched, _inner, _left = _match_containers_prefix(
                            s,
                            c_next,
                            n_end,
                            line_containers,
                            allow_blank_list=False,
                        )
                        if matched < len(line_containers):
                            return (-1, "", False, False)
                        scan = c_next
                p = q_end + 1
                quote = ""
            elif check_bq and ch in "\r\n":
                _c_end, c_next = _next_line_bounds(s, p, block_end)
                if c_next >= block_end:
                    return (-1, "", False, False)
                n_end, _ = _next_line_bounds(s, c_next, block_end)
                matched, n_inner, _left = _match_containers_prefix(
                    s,
                    c_next,
                    n_end,
                    line_containers,
                    allow_blank_list=False,
                )
                if matched < len(line_containers):
                    return (-1, "", False, False)
                p = n_inner
            elif ch in ('"', "'"):
                quote = ch
                p += 1
            elif ch == "<":
                return (-1, "", False, False)
            elif ch == ">":
                return (p + 1, "", False, False)
            else:
                p += 1
        return (-1, "", False, False)
    if lt + 2 < block_end and s[lt + 1] == "/" and ("A" <= s[lt + 2] <= "Z" or "a" <= s[lt + 2] <= "z"):
        name_end = lt + 3
        while name_end < block_end and _is_md_tag_name_char(s[name_end]):
            name_end += 1
        p = name_end
        while p < block_end and s[p] in _HTML_WS:
            if check_bq and s[p] in "\r\n":
                _c_end, c_next = _next_line_bounds(s, p, block_end)
                if c_next >= block_end:
                    return (-1, "", False, False)
                n_end, _ = _next_line_bounds(s, c_next, block_end)
                matched, n_inner, _left = _match_containers_prefix(
                    s,
                    c_next,
                    n_end,
                    line_containers,
                    allow_blank_list=False,
                )
                if matched < len(line_containers):
                    return (-1, "", False, False)
                p = n_inner
                continue
            p += 1
        if p < block_end and s[p] == ">":
            raw_name = s[lt + 2 : name_end]
            return (p + 1, _ascii_lower(raw_name), True, False)
        return (-1, "", False, False)
    if lt + 1 < block_end and ("A" <= s[lt + 1] <= "Z" or "a" <= s[lt + 1] <= "z"):
        name_end = lt + 2
        while name_end < block_end and _is_md_tag_name_char(s[name_end]):
            name_end += 1
        if name_end >= block_end or s[name_end] not in (_HTML_WS + "/>"):
            return (-1, "", False, False)
        open_end, self_closing = _find_html_tag_end(
            s,
            name_end,
            block_end,
            strict_md=True,
            last_dquote=last_dquote,
            last_squote=last_squote,
            line_containers=line_containers,
            has_bq=check_bq,
        )
        if open_end >= 0:
            raw_name = s[lt + 1 : name_end]
            return (open_end + 1, _ascii_lower(raw_name), False, self_closing)
        return (-1, "", False, False)
    return (0, "", False, False)


def _scan_line_open_tag_state(
    line: str,
    state: tuple[bool, str, str],
    *,
    line_offset: int,
    last_dquote_doc: int,
    last_squote_doc: int,
) -> tuple[tuple[bool, str, str], bool]:
    """Track whether an inline HTML opening tag remains open across line breaks."""
    in_open, tag_state, tag_quote = state
    n = len(line)
    i = 0
    continued_cleanly = in_open
    bs_count = 0
    next_lt = -1
    next_bs = -1

    while i < n:
        if in_open:
            ch = line[i]
            if tag_state == "quoted_val":
                last_q = last_dquote_doc if tag_quote == '"' else last_squote_doc
                if line_offset + i > last_q:
                    return ((False, "", ""), False)
                q_end = line.find(tag_quote, i)
                if q_end == -1:
                    return ((True, "quoted_val", tag_quote), continued_cleanly)
                i = q_end + 1
                tag_state = "before_attr"
                tag_quote = ""
                continue
            if tag_state == "before_attr":
                if ch in _HTML_WS:
                    i += 1
                elif ch == "/":
                    tag_state = "self_closing"
                    i += 1
                elif ch == ">":
                    in_open = False
                    tag_state = ""
                    i += 1
                elif not (ch.isalpha() or ch in "_:"):
                    in_open = False
                    tag_state = ""
                    continued_cleanly = False
                else:
                    tag_state = "attr_name"
                    i += 1
            elif tag_state == "self_closing":
                if ch == ">":
                    in_open = False
                    tag_state = ""
                    i += 1
                else:
                    in_open = False
                    tag_state = ""
                    continued_cleanly = False
            elif tag_state == "attr_name":
                if ch in _HTML_WS:
                    tag_state = "after_attr_name"
                    i += 1
                elif ch == "=":
                    tag_state = "before_attr_val"
                    i += 1
                elif ch == "/":
                    tag_state = "self_closing"
                    i += 1
                elif ch == ">":
                    in_open = False
                    tag_state = ""
                    i += 1
                elif ch in "<`\"'":
                    in_open = False
                    tag_state = ""
                    continued_cleanly = False
                else:
                    i += 1
            elif tag_state == "after_attr_name":
                if ch in _HTML_WS:
                    i += 1
                elif ch == "=":
                    tag_state = "before_attr_val"
                    i += 1
                elif ch == "/":
                    tag_state = "self_closing"
                    i += 1
                elif ch == ">":
                    in_open = False
                    tag_state = ""
                    i += 1
                elif not (ch.isalpha() or ch in "_:"):
                    in_open = False
                    tag_state = ""
                    continued_cleanly = False
                else:
                    tag_state = "attr_name"
                    i += 1
            elif tag_state == "before_attr_val":
                if ch in _HTML_WS:
                    i += 1
                elif ch in ('"', "'"):
                    tag_quote = ch
                    tag_state = "quoted_val"
                    i += 1
                elif ch == ">":
                    in_open = False
                    tag_state = ""
                    i += 1
                elif ch in "<`=":
                    in_open = False
                    tag_state = ""
                    continued_cleanly = False
                else:
                    tag_state = "unquoted_val"
                    i += 1
            else:  # unquoted_val
                if ch in _HTML_WS:
                    tag_state = "before_attr"
                    i += 1
                elif ch == ">":
                    in_open = False
                    tag_state = ""
                    i += 1
                elif ch in "<`\"'=":
                    in_open = False
                    tag_state = ""
                    continued_cleanly = False
                else:
                    i += 1
            bs_count = 0
            continue

        ch = line[i]
        if ch == "\\":
            bs_count += 1
            i += 1
            continue
        if ch == "<":
            escaped_lt = (bs_count % 2) == 1
            bs_count = 0
            if not escaped_lt and i + 1 < n and ("A" <= line[i + 1] <= "Z" or "a" <= line[i + 1] <= "z"):
                name_end = i + 2
                while name_end < n and _is_md_tag_name_char(line[name_end]):
                    name_end += 1
                if name_end == n:
                    return ((True, "before_attr", ""), continued_cleanly)
                if line[name_end] in " \t":
                    in_open = True
                    tag_state = "before_attr"
                    i = name_end + 1
                    continue
                if line[name_end] == "/":
                    in_open = True
                    tag_state = "self_closing"
                    i = name_end + 1
                    continue
                if line[name_end] == ">":
                    i = name_end + 1
                    continue
            i += 1
            continue
        bs_count = 0
        if next_lt < i:
            next_lt = line.find("<", i)
            if next_lt == -1:
                next_lt = n
        if next_bs < i:
            next_bs = line.find("\\", i)
            if next_bs == -1:
                next_bs = n
        i = min(next_lt, next_bs)

    if in_open:
        if tag_state == "unquoted_val":
            tag_state = "before_attr"
        elif tag_state == "attr_name":
            tag_state = "after_attr_name"
        elif tag_state == "self_closing":
            in_open = False
            tag_state = ""

    return ((in_open, tag_state, tag_quote), continued_cleanly)


def _find_md_block_end(
    s: str,
    pos: int,
    *,
    at_line_start: bool,
    base_containers: tuple[ContainerFrame, ...],
    inner_start: int,
    last_dquote_doc: int,
    last_squote_doc: int,
    in_paragraph: bool = False,
    first_leftover: int = 0,
    first_line_col: int = 0,
    last_bq_idx: int | None = None,
    prev_bq_idx: int | None = None,
    last_list_idx: int | None = None,
) -> int:
    n = len(s)
    content_end, next_pos = _next_line_bounds(s, pos)
    first_inner = s[inner_start:content_end]
    if last_bq_idx is None or prev_bq_idx is None or last_list_idx is None:
        last_bq_idx, prev_bq_idx, last_list_idx = _container_indices(base_containers)
    has_bq = last_bq_idx >= 0
    first_dedented = _strip_md_indent_le3(first_inner, first_leftover, first_line_col)
    if at_line_start and (
        (not in_paragraph and first_dedented is None)
        or (
            first_dedented is not None
            and (
                _MD_ATX_START_RE.match(first_dedented) is not None
                or _MD_THEMATIC_BREAK_RE.match(first_dedented) is not None
            )
        )
    ):
        return next_pos
    open_state, _ = _scan_line_open_tag_state(
        first_inner,
        (False, "", ""),
        line_offset=inner_start,
        last_dquote_doc=last_dquote_doc,
        last_squote_doc=last_squote_doc,
    )
    cur = next_pos
    while cur < n:
        c_end, c_next = _next_line_bounds(s, cur)
        line = s[cur:c_end]
        if open_state[0]:
            if base_containers:
                matched, c_inner, leftover, c_col = _match_containers_prefix_ex(
                    s,
                    cur,
                    c_end,
                    base_containers,
                    allow_blank_list=False,
                    last_bq_idx=last_bq_idx,
                )
                if matched < len(base_containers):
                    if last_bq_idx >= matched:
                        return cur
                    if not _can_lazy_continue(
                        s,
                        c_inner,
                        c_end,
                        has_list_container=(last_list_idx >= matched),
                        first_unmatched_is_bq=(base_containers[matched][0] == "bq"),
                        two_unmatched_bqs=(prev_bq_idx >= matched),
                        next_unmatched_is_list=(
                            matched + 1 < len(base_containers) and base_containers[matched + 1][0] != "bq"
                        ),
                        leftover=leftover,
                        line_col=c_col,
                    ):
                        return cur
                scan_line = s[c_inner:c_end]
                scan_offset = c_inner
            else:
                scan_line = line
                scan_offset = cur
            if not scan_line.strip(" \t"):
                return cur
            next_state, continued_cleanly = _scan_line_open_tag_state(
                scan_line,
                open_state,
                line_offset=scan_offset,
                last_dquote_doc=last_dquote_doc,
                last_squote_doc=last_squote_doc,
            )
            if continued_cleanly:
                open_state = next_state
                cur = c_next
                continue
            open_state = next_state
        matched, c_inner, leftover, c_col = _match_containers_prefix_ex(
            s,
            cur,
            c_end,
            base_containers,
            allow_blank_list=False,
            last_bq_idx=last_bq_idx,
        )
        cur_inner = s[c_inner:c_end]
        if not cur_inner.strip(" \t"):
            return cur
        if matched < len(base_containers):
            if _can_lazy_continue(
                s,
                c_inner,
                c_end,
                has_list_container=(last_list_idx >= matched),
                first_unmatched_is_bq=(base_containers[matched][0] == "bq"),
                two_unmatched_bqs=(prev_bq_idx >= matched),
                next_unmatched_is_list=(
                    matched + 1 < len(base_containers) and base_containers[matched + 1][0] != "bq"
                ),
                leftover=leftover,
                line_col=c_col,
            ):
                cur = c_next
                continue
            return cur
        cur_dedented = _strip_md_indent_le3(cur_inner, leftover, c_col)
        if (
            cur_dedented is not None
            and (
                _MD_BQ_PREFIX_RE.match(cur_dedented) is not None
                or _MD_ATX_START_RE.match(cur_dedented) is not None
                or _MD_PARA_INTERRUPT_LIST_RE.match(cur_dedented) is not None
                or _is_md_html_block_start(cur_dedented)
                or _MD_THEMATIC_BREAK_RE.match(cur_dedented) is not None
            )
        ) or _match_md_fence_open(
            s,
            cur,
            c_end,
            base_containers,
            in_paragraph=True,
            active_has_bq=has_bq,
            active_last_bq_idx=last_bq_idx,
            active_prev_bq_idx=prev_bq_idx,
            active_last_list_idx=last_list_idx,
        ) is not None:
            return cur
        if cur_dedented is not None and _MD_SETEXT_UNDERLINE_RE.match(cur_dedented) is not None:
            return c_next
        open_state, _ = _scan_line_open_tag_state(
            cur_inner,
            (False, "", ""),
            line_offset=c_inner,
            last_dquote_doc=last_dquote_doc,
            last_squote_doc=last_squote_doc,
        )
        cur = c_next
    return n


def _index_backtick_runs(s: str, start: int, end: int) -> dict[int, list[int]]:
    runs_by_len: dict[int, list[int]] = {}
    i = start
    while i < end:
        bt = s.find("`", i, end)
        if bt == -1:
            break
        run_end = bt + 1
        while run_end < end and s[run_end] == "`":
            run_end += 1
        runs_by_len.setdefault(run_end - bt, []).append(bt)
        i = run_end
    return runs_by_len


def _is_trackable_container_tag(tag_lower: str) -> bool:
    if not tag_lower:
        return False
    return not (
        tag_lower.isascii()
        and (tag_lower in _HTML_VOID_TAGS or tag_lower in _SEAL_RAWTEXT_TAGS or tag_lower == "plaintext")
    )


def _update_container_open_tags_from_chunk(
    chunk: str,
    depth: int,
    stack: list[tuple[int, str]],
    counts: dict[str, int],
) -> None:
    """Track non-void, non-rawtext HTML elements opened/closed in a container block chunk."""
    if depth <= 0 or "<" not in chunk:
        return
    n = len(chunk)
    i = 0
    while i < n:
        lt = chunk.find("<", i)
        if lt == -1:
            break
        if chunk.startswith("<!-->", lt):
            i = lt + 5
            continue
        if chunk.startswith("<!--->", lt):
            i = lt + 6
            continue
        if chunk.startswith("<!--", lt):
            end_match = _HTML_COMMENT_END_RE.search(chunk, lt + 4)
            if end_match is None:
                break
            i = end_match.end()
            continue
        if chunk.startswith("<?", lt):
            pi_end = chunk.find("?>", lt + 2)
            if pi_end == -1:
                break
            i = pi_end + 2
            continue
        if chunk.startswith("<![CDATA[", lt):
            cd_end = chunk.find("]]>", lt + 9)
            if cd_end == -1:
                break
            i = cd_end + 3
            continue
        if lt + 2 < n and chunk[lt + 1] == "!" and ("A" <= chunk[lt + 2] <= "Z" or "a" <= chunk[lt + 2] <= "z"):
            decl_end = chunk.find(">", lt + 3)
            if decl_end == -1:
                break
            i = decl_end + 1
            continue
        if lt + 2 < n and chunk[lt + 1] == "/" and ("A" <= chunk[lt + 2] <= "Z" or "a" <= chunk[lt + 2] <= "z"):
            name_end = lt + 3
            while name_end < n and chunk[name_end] not in (_HTML_WS + "/>"):
                name_end += 1
            raw_name = chunk[lt + 2 : name_end]
            tag_lower = _ascii_lower(raw_name)
            gt, _sc, _state = _scan_rawtext_open_gt(chunk, name_end, n, ("before_attr", ""))
            if _is_trackable_container_tag(tag_lower) and counts.get(tag_lower, 0) > 0:
                while stack:
                    _d, popped = stack.pop()
                    counts[popped] -= 1
                    if popped == tag_lower:
                        break
            if gt == -1:
                break
            i = gt + 1
            continue
        if lt + 1 < n and ("A" <= chunk[lt + 1] <= "Z" or "a" <= chunk[lt + 1] <= "z"):
            name_end = lt + 2
            while name_end < n and chunk[name_end] not in (_HTML_WS + "/>"):
                name_end += 1
            raw_name = chunk[lt + 1 : name_end]
            is_ascii = raw_name.isascii()
            tag_lower = _ascii_lower(raw_name)
            gt, self_closing, _state = _scan_rawtext_open_gt(chunk, name_end, n, ("before_attr", ""))
            if gt == -1:
                if _is_trackable_container_tag(tag_lower):
                    stack.append((depth, tag_lower))
                    counts[tag_lower] = counts.get(tag_lower, 0) + 1
                break
            if not self_closing and is_ascii and tag_lower == "plaintext":
                break
            if not self_closing and is_ascii and tag_lower in _SEAL_RAWTEXT_TAGS:
                cend, _cstate = _find_html_close_tag_state(chunk, gt + 1, tag_lower, n)
                if cend == -1:
                    break
                i = cend
                continue
            if not self_closing and _is_trackable_container_tag(tag_lower):
                stack.append((depth, tag_lower))
                counts[tag_lower] = counts.get(tag_lower, 0) + 1
            i = gt + 1
            continue
        i = lt + 1


def _tokenize_md_html_full(
    s: str,
) -> tuple[
    list[tuple[str, int, int]],
    dict[int, tuple[tuple[ContainerFrame, ...], str, bool]],
    dict[int, str],
]:
    """Unified single-pass O(n) CommonMark+HTML tokenizer returning ``(tokens, html_meta, close_before)``.

    Token kinds: ``"fence"``, ``"inline_code"``, ``"autolink"``, ``"html"``, ``"literal_lt"``, ``"text"``.
    Preserves the exact partition invariant ``"".join(s[a:b] for _, a, b in tokens) == s``.
    """
    if not s:
        return ([], {}, {})
    n = len(s)
    if "<" not in s and "`" not in s and "~" not in s:
        return ([("text", 0, n)], {}, {})

    tokens: list[tuple[str, int, int]] = []
    html_meta: dict[int, tuple[tuple[ContainerFrame, ...], str, bool]] = {}
    close_before: dict[int, str] = {}
    container_open_tags: list[tuple[int, str]] = []
    container_open_counts: dict[str, int] = {}

    def _flush_container_open_tags(kept_depth: int, tok_idx: int) -> None:
        if not container_open_tags or container_open_tags[-1][0] <= kept_depth:
            return
        closing_parts: list[str] = []
        while container_open_tags and container_open_tags[-1][0] > kept_depth:
            _d, tag_name = container_open_tags.pop()
            container_open_counts[tag_name] -= 1
            closing_parts.append(f"</{tag_name}>")
        if closing_parts:
            suffix = "".join(closing_parts)
            prev = close_before.get(tok_idx)
            close_before[tok_idx] = (prev + suffix) if prev is not None else suffix

    def _track_block_remove_tags(block_start: int, block_end: int, line_containers: tuple[ContainerFrame, ...], collapsed: tuple[ContainerFrame, ...], line_has_bq: bool) -> None:
        depth = len(line_containers)
        if depth <= 0:
            return
        raw_chunk = s[block_start:block_end]
        if "<" not in raw_chunk:
            return
        if line_has_bq and collapsed:
            scan_chunk = "\n".join(_strip_containers_from_line(ln, collapsed) for ln in raw_chunk.split("\n"))
        else:
            scan_chunk = raw_chunk
        _update_container_open_tags_from_chunk(
            scan_chunk,
            depth,
            container_open_tags,
            container_open_counts,
        )

    last_dquote_doc = s.rfind('"')
    last_squote_doc = s.rfind("'")
    active_containers: tuple[ContainerFrame, ...] = ()
    active_last_bq_idx = -1
    active_prev_bq_idx = -1
    active_last_list_idx = -1
    active_has_bq = False
    active_has_empty_list = False
    in_paragraph = False
    pos = 0
    while pos < n:
        if s[pos] in "\r\n":
            at_line_start = pos == 0 or s[pos - 1] in "\r\n"
            _c_end, next_pos = _next_line_bounds(s, pos)
            if at_line_start and (active_has_bq or active_has_empty_list):
                active_containers = _drop_on_blank(active_containers)
                active_last_bq_idx = -1
                active_prev_bq_idx = -1
                active_last_list_idx = len(active_containers) - 1
                active_has_bq = False
                active_has_empty_list = False
                _flush_container_open_tags(len(active_containers), len(tokens))
            tokens.append(("text", pos, next_pos))
            in_paragraph = False
            pos = next_pos
            continue
        at_line_start = pos == 0 or s[pos - 1] in "\n\r"
        content_end, next_pos = _next_line_bounds(s, pos)
        if at_line_start:
            inner_start, line_containers, leftover, kept_depth, line_col = _advance_line_containers_ex(
                s,
                pos,
                content_end,
                active_containers,
                in_paragraph=in_paragraph,
                active_has_bq=active_has_bq,
                active_last_bq_idx=active_last_bq_idx,
                active_prev_bq_idx=active_prev_bq_idx,
                active_last_list_idx=active_last_list_idx,
            )
            if kept_depth < len(active_containers):
                _flush_container_open_tags(kept_depth, len(tokens))
            same_block_container = (
                kept_depth == len(active_containers) and len(line_containers) == len(active_containers)
            )
            line_in_paragraph = in_paragraph and same_block_container
            inner_line = s[inner_start:content_end]
            if not inner_line.strip(" \t"):
                tokens.append(("text", pos, next_pos))
                if line_containers is not active_containers:
                    active_containers = line_containers
                    active_last_bq_idx, active_prev_bq_idx, active_last_list_idx = _container_indices(
                        active_containers
                    )
                    active_has_bq = active_last_bq_idx >= 0
                    active_has_empty_list = bool(active_containers and active_containers[-1][0] == "list_empty")
                in_paragraph = False
                pos = next_pos
                continue
            dedented = _strip_md_indent_le3(inner_line, leftover, line_col)
            if not line_in_paragraph and dedented is None:
                collapsed_ic = _collapse_consecutive_lists(line_containers)
                ic_last_bq_idx = _container_indices(collapsed_ic)[0]
                last_code_end = content_end
                scan = next_pos
                while scan < n:
                    s_end, s_next = _next_line_bounds(s, scan)
                    if collapsed_ic:
                        matched_ic, c_inner_ic, c_left_ic, c_col_ic = _match_containers_prefix_ex(
                            s,
                            scan,
                            s_end,
                            collapsed_ic,
                            allow_blank_list=True,
                            last_bq_idx=ic_last_bq_idx,
                        )
                        if matched_ic < len(collapsed_ic):
                            break
                        rem_ic = s[c_inner_ic:s_end]
                    else:
                        c_left_ic = 0
                        c_col_ic = 0
                        rem_ic = s[scan:s_end]
                    if not rem_ic.strip(" \t"):
                        scan = s_next
                        continue
                    if not _is_indented_code_line(rem_ic, c_left_ic, c_col_ic):
                        break
                    last_code_end = s_end
                    scan = s_next
                tokens.append(("fence", pos, last_code_end))
                if line_containers is not active_containers:
                    active_containers = line_containers
                    active_last_bq_idx, active_prev_bq_idx, active_last_list_idx = _container_indices(
                        active_containers
                    )
                    active_has_bq = active_last_bq_idx >= 0
                    active_has_empty_list = bool(active_containers and active_containers[-1][0] == "list_empty")
                in_paragraph = False
                pos = last_code_end
                continue
            fence = _match_md_fence_open(
                s,
                pos,
                content_end,
                active_containers,
                in_paragraph=in_paragraph,
                active_has_bq=active_has_bq,
                active_last_bq_idx=active_last_bq_idx,
                active_prev_bq_idx=active_prev_bq_idx,
                active_last_list_idx=active_last_list_idx,
            )
            if fence is not None:
                fence_char, fence_len, containers = fence
                fence_end = _scan_md_fence_end(
                    s,
                    next_pos,
                    content_end,
                    fence_char,
                    fence_len,
                    containers,
                )
                tokens.append(("fence", pos, fence_end))
                if containers is not active_containers:
                    active_containers = containers
                    active_last_bq_idx, active_prev_bq_idx, active_last_list_idx = _container_indices(
                        active_containers
                    )
                    active_has_bq = active_last_bq_idx >= 0
                    active_has_empty_list = bool(active_containers and active_containers[-1][0] == "list_empty")
                in_paragraph = False
                pos = fence_end
                continue
            if dedented is not None and _MD_COMMENT_BLOCK_RE.match(dedented) is not None:
                collapsed_line = _collapse_consecutive_lists(line_containers)
                html_end, _closed = _scan_comment_block(
                    s,
                    inner_start,
                    content_end,
                    next_pos,
                    collapsed_line,
                )
                tok_idx = len(tokens)
                tokens.append(("html", pos, html_end))
                html_meta[tok_idx] = (collapsed_line, "", True)
                if line_containers is not active_containers:
                    active_containers = line_containers
                    active_last_bq_idx, active_prev_bq_idx, active_last_list_idx = _container_indices(
                        active_containers
                    )
                    active_has_bq = active_last_bq_idx >= 0
                    active_has_empty_list = bool(active_containers and active_containers[-1][0] == "list_empty")
                _track_block_remove_tags(pos, html_end, line_containers, collapsed_line, active_has_bq)
                in_paragraph = False
                pos = html_end
                continue
            delim_match = _MD_DELIMITED_BLOCK_RE.match(dedented) if dedented is not None else None
            if delim_match is not None:
                collapsed_line = _collapse_consecutive_lists(line_containers)
                opener = delim_match.group(1)
                if opener == "?":
                    close_marker, search_offset = "?>", 0
                elif opener == "![CDATA[":
                    close_marker, search_offset = "]]>", 9
                else:
                    close_marker, search_offset = ">", 3
                html_end, _closed = _scan_delimited_html_block(
                    s,
                    inner_start,
                    content_end,
                    next_pos,
                    collapsed_line,
                    close_marker,
                    search_offset=search_offset,
                )
                tok_idx = len(tokens)
                tokens.append(("html", pos, html_end))
                html_meta[tok_idx] = (collapsed_line, "", True)
                if line_containers is not active_containers:
                    active_containers = line_containers
                    active_last_bq_idx, active_prev_bq_idx, active_last_list_idx = _container_indices(
                        active_containers
                    )
                    active_has_bq = active_last_bq_idx >= 0
                    active_has_empty_list = bool(active_containers and active_containers[-1][0] == "list_empty")
                _track_block_remove_tags(pos, html_end, line_containers, collapsed_line, active_has_bq)
                in_paragraph = False
                pos = html_end
                continue
            raw_match = _MD_RAWTEXT_BLOCK_RE.match(dedented) if dedented is not None else None
            if raw_match is not None:
                collapsed_line = _collapse_consecutive_lists(line_containers)
                tag_lower = raw_match.group(1).lower()
                lt = s.find("<", inner_start, content_end)
                name_end = lt + 1 + len(tag_lower)
                html_end, _closed, _od, _oq = _scan_rawtext_block(
                    s,
                    content_end,
                    next_pos,
                    tag_lower,
                    name_end,
                    collapsed_line,
                )
                tok_idx = len(tokens)
                tokens.append(("html", pos, html_end))
                html_meta[tok_idx] = (collapsed_line, "", True)
                if line_containers is not active_containers:
                    active_containers = line_containers
                    active_last_bq_idx, active_prev_bq_idx, active_last_list_idx = _container_indices(
                        active_containers
                    )
                    active_has_bq = active_last_bq_idx >= 0
                    active_has_empty_list = bool(active_containers and active_containers[-1][0] == "list_empty")
                _track_block_remove_tags(pos, html_end, line_containers, collapsed_line, active_has_bq)
                in_paragraph = False
                pos = html_end
                continue
            type6_match = _MD_TYPE6_BLOCK_RE.match(dedented) if dedented is not None else None
            is_type6 = type6_match is not None and type6_match.group(1).lower() in _MD_BLOCK_HTML_TAGS
            if dedented is not None and (
                is_type6 or (not line_in_paragraph and _is_md_type7_html_block_line(dedented))
            ):
                collapsed_t6 = _collapse_consecutive_lists(line_containers)
                last_end = content_end
                scan = next_pos
                while scan < n:
                    s_end, s_next = _next_line_bounds(s, scan)
                    if collapsed_t6:
                        matched, c_inner, _left = _match_containers_prefix(
                            s,
                            scan,
                            s_end,
                            collapsed_t6,
                            allow_blank_list=False,
                        )
                        if matched < len(collapsed_t6):
                            break
                        rem = s[c_inner:s_end]
                    else:
                        rem = s[scan:s_end]
                    if not rem.strip(" \t"):
                        break
                    last_end = s_end
                    scan = s_next
                tok_idx = len(tokens)
                tokens.append(("html", pos, last_end))
                html_meta[tok_idx] = (collapsed_t6, "", True)
                if line_containers is not active_containers:
                    active_containers = line_containers
                    active_last_bq_idx, active_prev_bq_idx, active_last_list_idx = _container_indices(
                        active_containers
                    )
                    active_has_bq = active_last_bq_idx >= 0
                    active_has_empty_list = bool(active_containers and active_containers[-1][0] == "list_empty")
                _track_block_remove_tags(pos, last_end, line_containers, collapsed_t6, active_has_bq)
                in_paragraph = False
                pos = last_end
                continue
            base_containers = line_containers
            block_inner_start = inner_start
            first_leftover = leftover
            first_line_col = line_col
        else:
            base_containers = active_containers
            block_inner_start = pos
            first_leftover = 0
            first_line_col = 0

        if base_containers is active_containers:
            base_last_bq_idx = active_last_bq_idx
            base_prev_bq_idx = active_prev_bq_idx
            base_last_list_idx = active_last_list_idx
        else:
            base_last_bq_idx, base_prev_bq_idx, base_last_list_idx = _container_indices(base_containers)
        has_bq_container = base_last_bq_idx >= 0
        collapsed_base = _collapse_consecutive_lists(base_containers)
        base_depth = len(base_containers)
        block_end = _find_md_block_end(
            s,
            pos,
            at_line_start=at_line_start,
            base_containers=base_containers,
            inner_start=block_inner_start,
            last_dquote_doc=last_dquote_doc,
            last_squote_doc=last_squote_doc,
            in_paragraph=in_paragraph,
            first_leftover=first_leftover,
            first_line_col=first_line_col,
            last_bq_idx=base_last_bq_idx,
            prev_bq_idx=base_prev_bq_idx,
            last_list_idx=base_last_list_idx,
        )
        runs_by_len = _index_backtick_runs(s, pos, block_end)
        cursor_by_len: dict[int, int] = {}
        last_gt = s.rfind(">", pos, block_end)
        last_dquote = s.rfind('"', pos, block_end)
        last_squote = s.rfind("'", pos, block_end)
        i = pos
        text_start = pos
        bs_count = 0
        next_lt = -1
        next_bt = -1
        next_bs = -1
        cur_line_end = -1
        cur_line_next = -1
        jumped_past_block = False

        while i < block_end:
            ch = s[i]
            if ch == "\\":
                bs_count += 1
                i += 1
                continue
            if ch == "`":
                run_end = i + 1
                while run_end < block_end and s[run_end] == "`":
                    run_end += 1
                run_len = run_end - i
                can_open = (bs_count % 2) == 0
                bs_count = 0
                if can_open:
                    pos_list = runs_by_len.get(run_len)
                    if pos_list is not None:
                        cursor = cursor_by_len.get(run_len, 0)
                        while cursor < len(pos_list) and pos_list[cursor] <= i:
                            cursor += 1
                        if cursor < len(pos_list):
                            close_end = pos_list[cursor] + run_len
                            cursor_by_len[run_len] = cursor + 1
                            if i > text_start:
                                tokens.append(("text", text_start, i))
                            tokens.append(("inline_code", i, close_end))
                            i = text_start = close_end
                            continue
                        cursor_by_len[run_len] = cursor
                i = run_end
                continue
            if ch == "<":
                escaped_lt = (bs_count % 2) == 1
                bs_count = 0
                if escaped_lt:
                    if i > text_start:
                        tokens.append(("text", text_start, i))
                    tokens.append(("literal_lt", i, i + 1))
                    i = text_start = i + 1
                    continue
                if s.startswith("<!--", i):
                    if s.startswith("<!-->", i):
                        comment_end = i + 5
                        closed_cleanly = True
                    elif s.startswith("<!--->", i):
                        comment_end = i + 6
                        closed_cleanly = True
                    else:
                        if i >= cur_line_end:
                            cur_line_end, cur_line_next = _next_line_bounds(s, i, block_end)
                        end_match = _HTML_COMMENT_END_RE.search(s, i + 4, cur_line_end)
                        if end_match is not None:
                            comment_end = end_match.end()
                            closed_cleanly = True
                        elif collapsed_base:
                            comment_end, closed_cleanly = _scan_comment_block(
                                s,
                                i,
                                cur_line_end,
                                cur_line_next,
                                collapsed_base,
                                consume_closing_line=False,
                            )
                        else:
                            end_match_full = _HTML_COMMENT_END_RE.search(s, i + 4)
                            comment_end = end_match_full.end() if end_match_full is not None else n
                            closed_cleanly = end_match_full is not None
                    if i > text_start:
                        tokens.append(("text", text_start, i))
                    tok_idx = len(tokens)
                    tokens.append(("html", i, comment_end))
                    comment_synth = "-->" if (not closed_cleanly and collapsed_base) else ""
                    if comment_synth or (
                        has_bq_container
                        and (s.find("\n", i, comment_end) != -1 or s.find("\r", i, comment_end) != -1)
                    ):
                        html_meta[tok_idx] = (collapsed_base, comment_synth, False)
                    if comment_end > block_end:
                        pos = comment_end
                        jumped_past_block = True
                        break
                    i = text_start = comment_end
                    continue
                autolink = _MD_URI_AUTOLINK_RE.match(s, i, block_end) or _MD_EMAIL_AUTOLINK_RE.match(
                    s, i, block_end
                )
                if autolink is not None:
                    if i > text_start:
                        tokens.append(("text", text_start, i))
                    tokens.append(("autolink", i, autolink.end()))
                    i = text_start = autolink.end()
                    continue
                if i < last_gt:
                    tag_end, tag_lower, is_close, is_self_closing = _match_md_html_tag_end(
                        s,
                        i,
                        block_end,
                        last_dquote=last_dquote,
                        last_squote=last_squote,
                        line_containers=collapsed_base,
                        has_bq=has_bq_container,
                    )
                    if tag_end > 0:
                        html_end = tag_end
                        closed_cleanly = True
                        if not is_close and not is_self_closing and (
                            tag_lower == "plaintext" or tag_lower in _MD_INLINE_SEAL_TAGS
                        ):
                            if tag_end >= cur_line_end:
                                cur_line_end, cur_line_next = _next_line_bounds(s, tag_end, block_end)
                            if tag_lower != "plaintext":
                                close_end, init_close_state = _find_html_close_tag_state(
                                    s,
                                    tag_end,
                                    tag_lower,
                                    cur_line_end,
                                )
                            else:
                                close_end = -1
                                init_close_state = None
                            if close_end != -1:
                                html_end = close_end
                            elif collapsed_base:
                                html_end, closed_cleanly, _od, _oq = _scan_rawtext_block(
                                    s,
                                    cur_line_end,
                                    cur_line_next,
                                    tag_lower,
                                    tag_end,
                                    collapsed_base,
                                    open_done=True,
                                    consume_closing_line=False,
                                    close_state=init_close_state,
                                )
                            elif tag_lower == "plaintext":
                                html_end = n
                                closed_cleanly = False
                            else:
                                _clt, close_end = _find_html_close_tag(s, tag_end, tag_lower)
                                html_end = close_end if close_end != -1 else n
                                closed_cleanly = close_end != -1
                        if i > text_start:
                            tokens.append(("text", text_start, i))
                        tok_idx = len(tokens)
                        tokens.append(("html", i, html_end))
                        if base_depth > 0 and not is_self_closing and _is_trackable_container_tag(tag_lower):
                            if is_close:
                                if container_open_counts.get(tag_lower, 0) > 0:
                                    while container_open_tags:
                                        _d, popped = container_open_tags.pop()
                                        container_open_counts[popped] -= 1
                                        if popped == tag_lower:
                                            break
                            else:
                                container_open_tags.append((base_depth, tag_lower))
                                container_open_counts[tag_lower] = (
                                    container_open_counts.get(tag_lower, 0) + 1
                                )
                        if not is_close and not is_self_closing and tag_lower == "plaintext":
                            raw_synth = "</plaintext>"
                        elif not closed_cleanly and collapsed_base and tag_lower != "plaintext":
                            raw_synth = f"</{tag_lower}>"
                        else:
                            raw_synth = ""
                        if raw_synth or (
                            has_bq_container
                            and (s.find("\n", i, html_end) != -1 or s.find("\r", i, html_end) != -1)
                        ):
                            html_meta[tok_idx] = (collapsed_base, raw_synth, False)
                        if html_end > block_end:
                            pos = html_end
                            jumped_past_block = True
                            break
                        i = text_start = html_end
                        continue
                if i > text_start:
                    tokens.append(("text", text_start, i))
                tokens.append(("literal_lt", i, i + 1))
                i = text_start = i + 1
                continue

            bs_count = 0
            if next_lt < i:
                next_lt = s.find("<", i, block_end)
                if next_lt == -1:
                    next_lt = block_end
            if next_bt < i:
                next_bt = s.find("`", i, block_end)
                if next_bt == -1:
                    next_bt = block_end
            if next_bs < i:
                next_bs = s.find("\\", i, block_end)
                if next_bs == -1:
                    next_bs = block_end
            i = min(next_lt, next_bt, next_bs)

        if not jumped_past_block:
            if text_start < block_end:
                tokens.append(("text", text_start, block_end))
            pos = block_end
        if base_containers is not active_containers:
            active_containers = base_containers
            active_last_bq_idx, active_prev_bq_idx, active_last_list_idx = _container_indices(
                active_containers
            )
            active_has_bq = active_last_bq_idx >= 0
            active_has_empty_list = bool(active_containers and active_containers[-1][0] == "list_empty")
        in_paragraph = False
    return (tokens, html_meta, close_before)


def _tokenize_md_html_detailed(
    s: str,
) -> tuple[list[tuple[str, int, int]], dict[int, tuple[tuple[ContainerFrame, ...], str, bool]]]:
    """Unified single-pass O(n) CommonMark+HTML tokenizer returning ``(tokens, html_meta)``."""
    tokens, html_meta, _close_before = _tokenize_md_html_full(s)
    return (tokens, html_meta)


def _tokenize_md_html(s: str) -> list[tuple[str, int, int]]:
    """Unified single-pass O(n) left-to-right CommonMark+HTML tokenizer."""
    return _tokenize_md_html_full(s)[0]


def _seal_html_block_fragment(chunk: str) -> str:
    """Seal unclosed HTML constructs and drop Type 3-5 declarations in a single O(n) pass."""
    if "<" not in chunk:
        return chunk
    n = len(chunk)
    i = 0
    last_emit = 0
    out: list[str] = []
    while i < n:
        lt = chunk.find("<", i)
        if lt == -1:
            break
        if chunk.startswith("<!-->", lt):
            i = lt + 5
            continue
        if chunk.startswith("<!--->", lt):
            i = lt + 6
            continue
        if chunk.startswith("<!--", lt):
            end_match = _HTML_COMMENT_END_RE.search(chunk, lt + 4)
            if end_match is None:
                out.append(chunk[last_emit:])
                out.append("-->")
                last_emit = n
                break
            i = end_match.end()
            continue
        if chunk.startswith("<?", lt):
            pi_end = chunk.find("?>", lt + 2)
            out.append(chunk[last_emit:lt])
            if pi_end == -1:
                last_emit = n
                break
            i = last_emit = pi_end + 2
            continue
        if chunk.startswith("<![CDATA[", lt):
            cd_end = chunk.find("]]>", lt + 9)
            out.append(chunk[last_emit:lt])
            if cd_end == -1:
                last_emit = n
                break
            i = last_emit = cd_end + 3
            continue
        if lt + 2 < n and chunk[lt + 1] == "!" and ("A" <= chunk[lt + 2] <= "Z" or "a" <= chunk[lt + 2] <= "z"):
            decl_end = chunk.find(">", lt + 3)
            out.append(chunk[last_emit:lt])
            if decl_end == -1:
                last_emit = n
                break
            i = last_emit = decl_end + 1
            continue
        if lt + 2 < n and chunk[lt + 1] == "/" and ("A" <= chunk[lt + 2] <= "Z" or "a" <= chunk[lt + 2] <= "z"):
            name_end = lt + 3
            while name_end < n and chunk[name_end] not in (_HTML_WS + "/>"):
                name_end += 1
            gt, _sc, state = _scan_rawtext_open_gt(chunk, name_end, n, ("before_attr", ""))
            if gt == -1:
                out.append(chunk[last_emit:])
                out.append(f"{state[1]}>")
                last_emit = n
                break
            i = gt + 1
            continue
        if lt + 1 < n and ("A" <= chunk[lt + 1] <= "Z" or "a" <= chunk[lt + 1] <= "z"):
            name_end = lt + 2
            while name_end < n and chunk[name_end] not in (_HTML_WS + "/>"):
                name_end += 1
            raw_name = chunk[lt + 1 : name_end]
            tag_lower = raw_name.lower() if raw_name.isascii() else ""
            gt, self_closing, state = _scan_rawtext_open_gt(chunk, name_end, n, ("before_attr", ""))
            if gt == -1:
                if tag_lower == "plaintext":
                    out.append(chunk[last_emit:lt])
                    out.append(f"<pre{chunk[name_end:]}{state[1]}></pre>")
                    last_emit = n
                    break
                out.append(chunk[last_emit:])
                out.append(f"{state[1]}>")
                if tag_lower in _SEAL_RAWTEXT_TAGS:
                    out.append(f"</{tag_lower}>")
                last_emit = n
                break
            if not self_closing and tag_lower == "plaintext":
                out.append(chunk[last_emit:lt])
                out.append(f"<pre{chunk[name_end:gt]}>{html_module.escape(chunk[gt + 1 :], quote=False)}</pre>")
                last_emit = n
                break
            if not self_closing and tag_lower in _SEAL_RAWTEXT_TAGS:
                cend, cstate = _find_html_close_tag_state(chunk, gt + 1, tag_lower, n)
                if cend != -1:
                    i = cend
                    continue
                out.append(chunk[last_emit:])
                if cstate is not None:
                    out.append(f"{cstate[1]}></{tag_lower}>")
                else:
                    out.append(f"</{tag_lower}>")
                last_emit = n
                break
            i = gt + 1
            continue
        i = lt + 1
    if last_emit == 0:
        return chunk
    if last_emit < n:
        out.append(chunk[last_emit:])
    return "".join(out)


def _escape_md_code_and_autolinks(s: str) -> str:
    normalized = s.replace("\r\n", "\n").replace("\r", "\n")
    tokens, html_meta, close_before = _tokenize_md_html_full(normalized)
    if not tokens:
        return normalized
    out: list[str] = []
    for idx, (kind, start, end) in enumerate(tokens):
        pending_close = close_before.get(idx)
        if pending_close is not None:
            out.append(pending_close)
        if kind == "fence":
            escaped = html_module.escape(normalized[start:end], quote=False)
            out.append(f'<pre data-md-fence="1">{escaped}</pre>')
        elif kind == "inline_code":
            escaped = html_module.escape(normalized[start:end], quote=False)
            out.append(f'<code data-md-code="1">{escaped}</code>')
        elif kind == "autolink":
            out.append(html_module.escape(normalized[start:end], quote=False))
        elif kind == "literal_lt":
            out.append("&lt;")
        elif kind == "html" and idx in html_meta:
            containers, synth_suffix, strip_first_line = html_meta[idx]
            chunk = normalized[start:end]
            if containers:
                lines = chunk.split("\n")
                if strip_first_line:
                    chunk = "\n".join(_strip_containers_from_line(ln, containers) for ln in lines)
                elif len(lines) > 1:
                    chunk = "\n".join(
                        [lines[0], *(_strip_containers_from_line(ln, containers) for ln in lines[1:])]
                    )
            if strip_first_line or synth_suffix:
                chunk = _seal_html_block_fragment(chunk)
            out.append(chunk)
        else:
            out.append(normalized[start:end])
    return "".join(out)


def _match_html_markup_end(s: str, lt: int, limit: int) -> int:
    """Return index past the HTML5 comment, doctype, or tag starting at ``lt``; ``-1`` if unclosed."""
    if s.startswith("<!--", lt):
        if s.startswith("<!-->", lt):
            return lt + 5 if lt + 5 <= limit else -1
        if s.startswith("<!--->", lt):
            return lt + 6 if lt + 6 <= limit else -1
        end_match = _HTML_COMMENT_END_RE.search(s, lt + 4, limit)
        if end_match is not None:
            return end_match.end()
        return limit if limit == len(s) else -1
    if (
        lt + 9 <= limit
        and s[lt + 1 : lt + 9].isascii()
        and s[lt + 1 : lt + 9].lower() == "!doctype"
        and (lt + 9 == limit or s[lt + 9] in (_HTML_WS + ">"))
    ):
        gt = s.find(">", lt + 9, limit)
        return gt + 1 if gt != -1 else -1
    if lt + 2 < limit and s[lt + 1] == "/" and ("A" <= s[lt + 2] <= "Z" or "a" <= s[lt + 2] <= "z"):
        name_end = lt + 3
        while name_end < limit and s[name_end] not in (_HTML_WS + "/>"):
            name_end += 1
        if name_end >= limit:
            return -1
        gt, _ = _find_html_tag_end(s, name_end, limit)
        return gt + 1 if gt != -1 else -1
    if lt + 1 < limit and ("A" <= s[lt + 1] <= "Z" or "a" <= s[lt + 1] <= "z"):
        name_end = lt + 2
        while name_end < limit and s[name_end] not in (_HTML_WS + "/>"):
            name_end += 1
        if name_end >= limit:
            return -1
        open_end, _ = _find_html_tag_end(s, name_end, limit)
        return open_end + 1 if open_end != -1 else -1
    return 0


def _contains_html_markup(s: str, *, skip_md_code: bool = False) -> bool:
    if "<" not in s:
        return False
    if skip_md_code:
        normalized = s.replace("\r\n", "\n").replace("\r", "\n")
        return any(kind == "html" for kind, _start, _end in _tokenize_md_html(normalized))
    n = len(s)
    i = 0
    while i < n:
        lt = s.find("<", i)
        if lt == -1:
            return False
        end = _match_html_markup_end(s, lt, n)
        if end > 0:
            return True
        if end == -1:
            return False
        i = lt + 1
    return False


def _strip_html_markup_fallback(s: str) -> str:
    if "<" not in s:
        return s
    n = len(s)
    i = 0
    last_emit = 0
    out: list[str] = []
    while i < n:
        lt = s.find("<", i)
        if lt == -1:
            break
        end = _match_html_markup_end(s, lt, n)
        if end > 0:
            out.append(s[last_emit:lt])
            out.append(" ")
            last_emit = end
            i = end
        elif end == -1:
            break
        else:
            i = lt + 1
    if last_emit == 0:
        return s
    out.append(s[last_emit:])
    return "".join(out)

_DESCRIPTION_KEYS: frozenset[str] = frozenset(
    {
        "description",
        "summary",
        "excerpt",
        "metadescription",
        "meta_description",
        "ogdescription",
        "og_description",
        "twitterdescription",
        "twitter_description",
    }
)
_TITLE_KEYS: frozenset[str] = frozenset({"title", "headline"})
_METADATA_ONLY_KEYS: frozenset[str] = frozenset(
    {"author", "datepublished", "publishedat", "published_date", "sitename", "site_name"}
)
_PREFERRED_CONTENT_KEYS: frozenset[str] = frozenset(
    {
        "articlebody",
        "body",
        "content",
        "markdown",
        "html",
        "text",
        "caption",
        "subtitle",
        "paragraphs",
    }
)
_ATX_HEADING_PREFIX_RE = re.compile(r"^[ ]{0,3}#{1,6}(?:[ \t]+(.*))?$")


def _strip_atx_heading_text(line: str) -> str | None:
    match = _ATX_HEADING_PREFIX_RE.match(line)
    if not match:
        return None
    raw = (match.group(1) or "").strip(" \t")
    no_hash = raw.rstrip("#")
    if no_hash != raw and (not no_hash or no_hash[-1] in " \t"):
        raw = no_hash.rstrip(" \t")
    return raw or None
_SKIP_KEYS: frozenset[str] = frozenset(
    {
        "__n_ssg",
        "__n_ssp",
        "__n_isr",
        "buildid",
        "assetprefix",
        "query",
        "locale",
        "locales",
        "defaultlocale",
        "router",
        "webpack",
        "css",
        "script",
        "scripts",
        "nonce",
        "token",
        "csrf",
        "cookie",
        "cookies",
        "id",
        "uuid",
        "slug",
        "url",
        "href",
        "src",
        "image",
        "images",
        "avatar",
        "icon",
        "style",
        "styles",
        "classname",
        "theme",
        "config",
        "env",
        "apikey",
        "secret",
        "gssp",
        "gip",
        "isFallback".lower(),
        "nextexport",
        "autoexport",
        "dynamicids",
        "runtimeconfig",
    }
)
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_HEX_TOKEN_RE = re.compile(r"^[0-9a-f]{16,}$", re.IGNORECASE)
_URL_ONLY_RE = re.compile(r"^(?:https?:)?//\S+$", re.IGNORECASE)


_INVISIBLE_CHARS_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]")


@dataclass(frozen=True)
class _RescueCandidate:
    text: str
    raw_html: str | None = None


def _strip_emphasis_line(line: str) -> str:
    runs: list[tuple[int, int, str, bool, bool]] = []
    n = len(line)
    i = 0
    while i < n:
        ch = line[i]
        if ch in ("*", "_"):
            start = i
            while i < n and line[i] == ch:
                i += 1
            before = line[start - 1] if start > 0 else ""
            after = line[i] if i < n else ""
            before_ws = (not before) or before.isspace()
            after_ws = (not after) or after.isspace()
            before_alnum = bool(before) and before.isalnum()
            after_alnum = bool(after) and after.isalnum()
            can_open = (not after_ws) and (ch != "_" or not before_alnum)
            can_close = (not before_ws) and (ch != "_" or not after_alnum)
            runs.append((start, i - start, ch, can_open, can_close))
        else:
            i += 1

    if not runs:
        return line

    deleted = [False] * n
    stacks: dict[str, list[list[int]]] = {"*": [], "_": []}

    for start, rem, ch, can_open, can_close in runs:
        stack = stacks[ch]
        closer_pos = start
        closer_rem = rem
        if can_close:
            while closer_rem > 0 and stack:
                top = stack[-1]
                use = 2 if (closer_rem >= 2 and top[1] >= 2) else 1
                op_del_end = top[0] + top[1]
                for k in range(op_del_end - use, op_del_end):
                    deleted[k] = True
                for k in range(closer_pos, closer_pos + use):
                    deleted[k] = True
                top[1] -= use
                closer_pos += use
                closer_rem -= use
                if top[1] == 0:
                    stack.pop()
        if closer_rem > 0 and can_open:
            stack.append([closer_pos, closer_rem])

    return "".join(ch for idx, ch in enumerate(line) if not deleted[idx])


def _strip_md_emphasis(text: str) -> str:
    cleaned = _CODE_SPAN_RE.sub(r"\1", text)
    cleaned = _STRIKE_RE.sub(r"\1", cleaned)
    if "*" not in cleaned and "_" not in cleaned:
        return cleaned
    return "\n".join(_strip_emphasis_line(line) for line in cleaned.split("\n"))


def _add_known_title(target: set[str], raw_title: str) -> None:
    norm = _norm_compare_key(raw_title)
    if norm:
        target.add(norm)
    stripped = _norm_compare_key(_strip_md_emphasis(raw_title))
    if stripped:
        target.add(stripped)


def _matches_known_title(text: str, known_titles: frozenset[str] | set[str]) -> bool:
    if not known_titles:
        return False
    return (
        _norm_compare_key(text) in known_titles
        or _norm_compare_key(_strip_md_emphasis(text)) in known_titles
    )


def _clean_inline(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = _LONE_SURROGATE_RE.sub("\ufffd", value)
    cleaned = _INVISIBLE_CHARS_RE.sub("", cleaned)
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def _norm_compare_key(text: str) -> str:
    return _clean_inline(clean_markdown_text(text)).lower()


def _clean_metadata_text(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    text = (
        _html_fragment_to_text(value, preserve_md_syntax=True)
        if _contains_html_markup(value, skip_md_code=True)
        else value
    )
    return _clean_inline(text)


def _parse_html_tree(html: str) -> lxml.html.HtmlElement | None:
    return parse_html5_to_lxml(html, scripting=True)


def _parse_doc_or_fragment_dom(
    raw_html: str,
    tags_to_remove: frozenset[str],
) -> lxml.html.HtmlElement | None:
    node = parse_html5_to_lxml(raw_html, scripting=True)
    if node is None:
        return None
    pruned = _prune_tree(node, tags_to_remove, drop_hidden=True)
    _remove_elements_preserving_tails(list(pruned.xpath("//head")))
    body_list = pruned.xpath("//body")
    return body_list[0] if body_list else pruned


def _clean_html_fragment_dom(fragment: str) -> lxml.html.HtmlElement | None:
    if not fragment:
        return None
    target = _parse_doc_or_fragment_dom(fragment, _ALWAYS_REMOVE_TAGS)
    if target is None:
        return None
    _remove_noise_elements(target)
    return target


def _normalize_candidate_raw(raw_val: str) -> str:
    normalized = raw_val.replace("\r\n", "\n").replace("\r", "\n")
    pos = 0
    n = len(normalized)
    while pos < n:
        nl = normalized.find("\n", pos)
        line_end = n if nl == -1 else nl
        line = normalized[pos:line_end].lstrip("\ufeff")
        if line.strip(" \t"):
            return (line + normalized[line_end:]).rstrip("\n")
        if nl == -1:
            return ""
        pos = nl + 1
    return ""


def _clean_spa_markdown(text: str) -> str:
    if not text:
        return ""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    first_nonblank = ""
    pos = 0
    n = len(normalized)
    while pos < n:
        nl = normalized.find("\n", pos)
        line_end = n if nl == -1 else nl
        candidate = normalized[pos:line_end].lstrip("\ufeff")
        if candidate.strip(" \t"):
            first_nonblank = candidate
            break
        if nl == -1:
            break
        pos = nl + 1
    return clean_markdown_text(text, preserve_leading_indent=_is_indented_code_line(first_nonblank))


def _dom_html_to_text(dom_input: str) -> str:
    if not dom_input:
        return ""
    cleaned = _LONE_SURROGATE_RE.sub("\ufffd", dom_input.replace("\x00", ""))
    pruned = _clean_html_fragment_dom(cleaned)
    if pruned is None:
        return _clean_spa_markdown(_strip_html_markup_fallback(cleaned))
    blocks = _collect_plain_blocks(pruned, preserve_md_breaks=True)
    return _clean_spa_markdown("\n\n".join(blocks))


def _make_rescue_candidate(raw_val: str, *, preserve_md_syntax: bool = True) -> _RescueCandidate:
    normalized = _normalize_candidate_raw(raw_val) if preserve_md_syntax else raw_val
    if _contains_html_markup(normalized, skip_md_code=preserve_md_syntax):
        dom_input = _escape_md_code_and_autolinks(normalized) if preserve_md_syntax else normalized
        return _RescueCandidate(text=_dom_html_to_text(dom_input), raw_html=dom_input)
    return _RescueCandidate(text=_clean_spa_markdown(normalized), raw_html=None)


def _html_fragment_to_text(fragment: str, *, preserve_md_syntax: bool = False) -> str:
    if not fragment:
        return ""
    cleaned_fragment = _LONE_SURROGATE_RE.sub("\ufffd", fragment.replace("\x00", ""))
    if preserve_md_syntax:
        cleaned_fragment = _normalize_candidate_raw(cleaned_fragment)
    if not _contains_html_markup(cleaned_fragment, skip_md_code=preserve_md_syntax):
        return (
            _clean_spa_markdown(cleaned_fragment)
            if preserve_md_syntax
            else clean_markdown_text(cleaned_fragment)
        )
    dom_input = _escape_md_code_and_autolinks(cleaned_fragment) if preserve_md_syntax else cleaned_fragment
    return _dom_html_to_text(dom_input)


def _prune_tree(
    tree: lxml.html.HtmlElement,
    tags_to_remove: frozenset[str],
    *,
    drop_hidden: bool = True,
) -> lxml.html.HtmlElement:
    cloned = deepcopy(tree)
    if drop_hidden and cloned.get("hidden") is not None:
        cloned.clear()
        return cloned
    to_remove: list[lxml.html.HtmlElement] = []
    stack: list[lxml.html.HtmlElement] = list(reversed(cloned))
    while stack:
        el = stack.pop()
        if isinstance(el.tag, str) and (
            el.tag.lower() in tags_to_remove or (drop_hidden and el.get("hidden") is not None)
        ):
            to_remove.append(el)
            continue
        if len(el):
            stack.extend(reversed(el))
    _remove_elements_preserving_tails(to_remove)
    return cloned


def _is_js_boilerplate_only(
    text: str,
    *,
    title: str = "",
    known_titles: frozenset[str] | set[str] | None = None,
    known_titles_normalized: bool = False,
) -> bool:
    if not text or not text.strip():
        return False
    title_keys: frozenset[str] | set[str]
    if known_titles_normalized:
        if title:
            mutable_keys: set[str] = set(known_titles or ())
            _add_known_title(mutable_keys, title)
            title_keys = mutable_keys
        else:
            title_keys = known_titles if known_titles is not None else frozenset()
    else:
        mutable_keys = set()
        for t in known_titles or ():
            _add_known_title(mutable_keys, t)
        if title:
            _add_known_title(mutable_keys, title)
        title_keys = mutable_keys
    matched_boilerplate = False
    for raw_para in re.split(r"\n{2,}", text.strip()):
        kept_lines: list[str] = []
        for raw_line in raw_para.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            heading_text = _strip_atx_heading_text(line)
            if title_keys and heading_text is not None and _matches_known_title(heading_text, title_keys):
                continue
            kept_lines.append(line)
        para = _clean_inline(" ".join(kept_lines))
        if not para:
            continue
        plain_para = _clean_inline(_strip_md_emphasis(para))
        if not plain_para:
            return False
        for raw_part in _CLAUSE_SPLIT_RE.split(plain_para):
            cleaned = _clean_inline(raw_part)
            if not cleaned:
                continue
            if _PURE_JS_BOILERPLATE_CLAUSE_RE.fullmatch(cleaned):
                matched_boilerplate = True
                continue
            return False
    return matched_boilerplate


def _clean_inline_keep_edges(value: str) -> str:
    cleaned = _LONE_SURROGATE_RE.sub("\ufffd", value)
    cleaned = _INVISIBLE_CHARS_RE.sub("", cleaned)
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", cleaned)
    return re.sub(r"\s+", " ", cleaned)


def _render_md_inline_pieces(pieces: list[tuple[bool, str]]) -> str:
    out: list[str] = []
    for is_code, chunk in pieces:
        if is_code:
            out.append(chunk)
        else:
            cleaned = _clean_inline_keep_edges(chunk)
            if cleaned:
                out.append(cleaned)
    return "".join(out).strip(" ")


def _coalesce_md_pieces(pieces: list[tuple[bool, str]]) -> list[tuple[bool, str]]:
    merged: list[tuple[bool, str]] = []
    prose_buf: list[str] = []
    for is_code, chunk in pieces:
        if not chunk:
            continue
        if is_code:
            if prose_buf:
                merged.append((False, "".join(prose_buf)))
                prose_buf.clear()
            merged.append((True, chunk))
        else:
            prose_buf.append(chunk.replace("\r\n", "\n").replace("\r", "\n"))
    if prose_buf:
        merged.append((False, "".join(prose_buf)))
    return merged


def _collect_plain_blocks(
    root: lxml.html.HtmlElement,
    *,
    preserve_md_breaks: bool = False,
) -> list[str]:
    blocks: list[str] = []
    current: list[tuple[bool, str]] = []

    def _flush() -> None:
        if not current:
            return
        if preserve_md_breaks:
            merged = _coalesce_md_pieces(current)
            current.clear()
            lines: list[list[tuple[bool, str]]] = [[]]
            for is_code, piece in merged:
                if is_code:
                    lines[-1].append((True, piece))
                else:
                    parts = piece.split("\n")
                    if parts[0]:
                        lines[-1].append((False, parts[0]))
                    for part in parts[1:]:
                        lines.append([(False, part)] if part else [])
            acc: list[tuple[bool, str]] = []
            for line_pieces in lines:
                line_text = _render_md_inline_pieces(line_pieces)
                if not line_text:
                    if acc:
                        para_text = _render_md_inline_pieces(_coalesce_md_pieces(acc))
                        if para_text:
                            blocks.append(para_text)
                        acc.clear()
                    continue
                if _strip_atx_heading_text(line_text) is not None:
                    if acc:
                        para_text = _render_md_inline_pieces(_coalesce_md_pieces(acc))
                        if para_text:
                            blocks.append(para_text)
                        acc.clear()
                    blocks.append(line_text)
                else:
                    if acc:
                        acc.append((False, " "))
                    acc.extend(line_pieces)
            if acc:
                para_text = _render_md_inline_pieces(_coalesce_md_pieces(acc))
                if para_text:
                    blocks.append(para_text)
        else:
            text = _clean_inline("".join(chunk for _is_code, chunk in current))
            current.clear()
            if text:
                blocks.append(text)

    stack: list[tuple[str, Any]] = [("enter", root)]
    while stack:
        kind, obj = stack.pop()
        if kind == "text":
            current.append((False, obj))
        elif kind == "flush":
            _flush()
        else:
            tag = obj.tag.lower() if isinstance(obj.tag, str) else ""
            if preserve_md_breaks and tag == "pre" and obj.get("data-md-fence") == "1":
                _flush()
                raw_pre = (obj.text or "").replace("\r\n", "\n").replace("\r", "\n")
                raw_pre = _LONE_SURROGATE_RE.sub("\ufffd", raw_pre)
                raw_pre = _MD_FENCE_STRIP_RE.sub("", raw_pre).strip("\n")
                if raw_pre:
                    blocks.append(raw_pre)
                if obj is not root and obj.tail:
                    stack.append(("text", obj.tail))
                continue
            if preserve_md_breaks and tag == "code" and obj.get("data-md-code") == "1" and len(obj) == 0:
                raw_code = (obj.text or "").replace("\r\n", "\n").replace("\r", "\n")
                raw_code = _LONE_SURROGATE_RE.sub("\ufffd", raw_code)
                raw_code = _MD_FENCE_STRIP_RE.sub("", raw_code).replace("\n", " ")
                if raw_code:
                    current.append((True, raw_code))
                if obj is not root and obj.tail:
                    stack.append(("text", obj.tail))
                continue
            is_block = tag in _BLOCK_SPLIT_TAGS
            if is_block:
                _flush()
            if obj is not root and obj.tail:
                stack.append(("text", obj.tail))
            if is_block:
                stack.append(("flush", None))
            if tag == "img":
                alt = _clean_inline(obj.get("alt") or "")
                if alt:
                    stack.append(("text", f" {alt} "))
            else:
                for child in reversed(list(obj)):
                    stack.append(("enter", child))
                if obj.text:
                    stack.append(("text", obj.text))
    _flush()
    return blocks


def _classify_dom_state(
    root: lxml.html.HtmlElement,
    *,
    known_titles: frozenset[str] | set[str] = frozenset(),
    known_titles_normalized: bool = False,
) -> Literal["empty", "js_stub", "content"]:
    dom = deepcopy(root)
    if dom.get("hidden") is not None:
        return "empty"
    _remove_elements_preserving_tails(list(dom.xpath("//head")))
    body_list = dom.xpath("//body")
    target = body_list[0] if body_list else dom
    if target.get("hidden") is not None:
        return "empty"

    _remove_noise_elements(target)

    raw_blocks = _collect_plain_blocks(target)
    if not raw_blocks:
        return "empty"

    norm_titles: frozenset[str] | set[str]
    if known_titles_normalized:
        norm_titles = known_titles
    else:
        mutable_norm: set[str] = set()
        for t in known_titles:
            if t:
                _add_known_title(mutable_norm, t)
        norm_titles = mutable_norm
    if norm_titles:
        headings_to_remove: list[lxml.html.HtmlElement] = []
        h_stack: list[lxml.html.HtmlElement] = list(reversed(target))
        while h_stack:
            el = h_stack.pop()
            if isinstance(el.tag, str) and el.tag.lower() in _HEADING_TAGS:
                heading_text = " ".join(_collect_plain_blocks(el))
                if _matches_known_title(heading_text, norm_titles):
                    headings_to_remove.append(el)
                    continue
            if len(el):
                h_stack.extend(reversed(el))
        _remove_elements_preserving_tails(headings_to_remove)

    remaining_blocks = _collect_plain_blocks(target)
    if not remaining_blocks:
        return "content"

    matched_boilerplate = False
    for para in remaining_blocks:
        plain_para = _clean_inline(_strip_md_emphasis(para))
        if not plain_para:
            return "content"
        for raw_part in _CLAUSE_SPLIT_RE.split(plain_para):
            cleaned = _clean_inline(raw_part)
            if not cleaned:
                continue
            if _PURE_JS_BOILERPLATE_CLAUSE_RE.fullmatch(cleaned):
                matched_boilerplate = True
                continue
            return "content"
    return "js_stub" if matched_boilerplate else "content"


def _has_hidden_ancestor(el: lxml.html.HtmlElement) -> bool:
    curr: lxml.html.HtmlElement | None = el
    while curr is not None:
        if curr.get("hidden") is not None:
            return True
        curr = curr.getparent()
    return False


_DESC_META_KEYS: frozenset[str] = frozenset({"og:description", "twitter:description", "description"})


def _collect_meta_tags(tree: lxml.html.HtmlElement | None) -> tuple[dict[str, str], list[str]]:
    meta: dict[str, str] = {}
    raw_descs_by_key: dict[str, list[str]] = {}
    if tree is None:
        return meta, []

    html_els = tree.xpath("/html")
    if html_els:
        lang = _clean_inline(html_els[0].get("lang") or html_els[0].get("xml:lang") or "")
        if lang:
            meta["__lang__"] = lang

    heads = tree.xpath("/html/head")
    if heads:
        head = heads[0]
        if not _has_hidden_ancestor(head):
            for title_el in head.xpath(".//title"):
                if _has_hidden_ancestor(title_el):
                    continue
                title_text = _clean_metadata_text(title_el.text_content())
                if title_text:
                    meta["__title__"] = title_text
                    break
            for el in head.xpath(".//meta"):
                if _has_hidden_ancestor(el):
                    continue
                key = (el.get("property") or el.get("name") or "").strip().lower()
                raw_content = el.get("content")
                if key in _DESC_META_KEYS and raw_content is not None:
                    meta["__has_head_desc_meta__"] = "1"
                    if raw_content.strip():
                        raw_descs_by_key.setdefault(key, []).append(raw_content)
                content = _clean_metadata_text(raw_content or "")
                if key and content and key not in meta:
                    meta[key] = content

    for time_el in tree.xpath("//time[@datetime]"):
        if _has_hidden_ancestor(time_el):
            continue
        dt = _clean_metadata_text(time_el.get("datetime") or "")
        if dt:
            meta.setdefault("__time_datetime__", dt)
            break

    raw_descriptions: list[str] = []
    for k in ("og:description", "twitter:description", "description"):
        raw_descriptions.extend(raw_descs_by_key.get(k, ()))
    return meta, raw_descriptions


def _prepare_meta_tree(tree: lxml.html.HtmlElement) -> lxml.html.HtmlElement:
    meta_tree = deepcopy(tree)
    if meta_tree.get("hidden") is not None:
        meta_tree.clear()
        return meta_tree
    for body in list(meta_tree.xpath("/html/body")):
        if body.get("hidden") is not None:
            parent = body.getparent()
            if parent is not None:
                parent.remove(body)
            continue
        hidden_els: list[lxml.html.HtmlElement] = []
        b_stack: list[lxml.html.HtmlElement] = list(reversed(body))
        while b_stack:
            el = b_stack.pop()
            if el.get("hidden") is not None:
                hidden_els.append(el)
                continue
            if len(el):
                b_stack.extend(reversed(el))
        _remove_elements_preserving_tails(hidden_els)
    for el in list(meta_tree.xpath("//meta[@content]")):
        if _has_hidden_ancestor(el):
            parent = el.getparent()
            if parent is not None:
                parent.remove(el)
            continue
        cleaned_val = _clean_metadata_text(el.get("content") or "")
        if cleaned_val:
            el.set("content", cleaned_val)
        else:
            parent = el.getparent()
            if parent is not None:
                parent.remove(el)
    for head in meta_tree.xpath("/html/head"):
        for title_el in list(head.xpath(".//title")):
            if _has_hidden_ancestor(title_el):
                parent = title_el.getparent()
                if parent is not None:
                    parent.remove(title_el)
                continue
            cleaned_title = _clean_metadata_text(title_el.text_content() or "")
            if cleaned_title:
                for child in list(title_el):
                    title_el.remove(child)
                title_el.text = cleaned_title
            else:
                parent = title_el.getparent()
                if parent is not None:
                    parent.remove(title_el)
    return meta_tree


def _extract_metadata(tree: lxml.html.HtmlElement | None, *, url: str) -> dict[str, Any]:
    known_titles: set[str] = set()
    dom_h1_titles: set[str] = set()
    result: dict[str, Any] = {
        "title": "",
        "author": "",
        "published_date": "",
        "site_name": "",
        "language": "",
        "description": "",
        "raw_descriptions": [],
        "has_head_desc_meta": False,
        "known_titles": known_titles,
        "dom_h1_titles": dom_h1_titles,
    }
    if tree is None:
        return result

    meta_tree = _prepare_meta_tree(tree)
    try:
        traf_meta = trafilatura.extract_metadata(meta_tree, default_url=url or None)
    except (etree.Error, ValueError, TypeError, AttributeError, KeyError, IndexError, RuntimeError):
        traf_meta = None

    if traf_meta is not None:
        result["title"] = _clean_metadata_text(getattr(traf_meta, "title", "") or "")
        result["author"] = _clean_metadata_text(getattr(traf_meta, "author", "") or "")
        result["published_date"] = _clean_metadata_text(getattr(traf_meta, "date", "") or "")
        result["site_name"] = _clean_metadata_text(getattr(traf_meta, "sitename", "") or "")
        result["language"] = _clean_inline(getattr(traf_meta, "language", "") or "")
        result["description"] = _clean_metadata_text(getattr(traf_meta, "description", "") or "")

    dom_meta, raw_descriptions = _collect_meta_tags(tree)
    result["raw_descriptions"] = raw_descriptions
    result["has_head_desc_meta"] = bool(dom_meta.get("__has_head_desc_meta__"))
    dom_title = dom_meta.get("__title__") or ""
    has_explicit_title = bool(dom_meta.get("og:title") or dom_meta.get("twitter:title"))
    if result["title"]:
        if result["title"] != dom_title:
            has_explicit_title = True
    else:
        result["title"] = dom_meta.get("og:title") or dom_meta.get("twitter:title") or dom_title
    result["_has_explicit_title"] = "1" if has_explicit_title else ""

    # Strictly populate known_titles from non-hidden <head> metadata only (never body/traf_meta.title/<h1>).
    for candidate in (
        dom_title,
        dom_meta.get("og:title") or "",
        dom_meta.get("twitter:title") or "",
        dom_meta.get("title") or "",
        dom_meta.get("dc.title") or "",
        dom_meta.get("dc:title") or "",
        dom_meta.get("dcterms.title") or "",
    ):
        if candidate:
            _add_known_title(known_titles, candidate)
    for h1 in meta_tree.xpath("//h1"):
        h1_text = " ".join(_collect_plain_blocks(h1))
        if h1_text:
            _add_known_title(dom_h1_titles, h1_text)
    if not result["site_name"]:
        result["site_name"] = dom_meta.get("og:site_name") or dom_meta.get("application-name") or ""
    if not result["author"]:
        result["author"] = (
            dom_meta.get("author")
            or dom_meta.get("article:author")
            or dom_meta.get("twitter:creator")
            or ""
        )
    if not result["published_date"]:
        result["published_date"] = (
            dom_meta.get("article:published_time")
            or dom_meta.get("og:published_time")
            or dom_meta.get("pubdate")
            or dom_meta.get("date")
            or dom_meta.get("__time_datetime__")
            or ""
        )
    if not result["language"]:
        result["language"] = dom_meta.get("__lang__") or ""
    if dom_meta.get("__has_head_desc_meta__"):
        result["description"] = (
            dom_meta.get("og:description")
            or dom_meta.get("twitter:description")
            or dom_meta.get("description")
            or ""
        )
    return result


def _resolve_and_check_url(
    raw_url: str,
    base_url: str,
    *,
    resolve_fragments: bool = False,
    allow_empty: bool = False,
) -> str | None:
    return resolve_url_whatwg(
        raw_url,
        base_url,
        resolve_fragments=resolve_fragments,
        allow_empty=allow_empty,
    )


def _sanitize_markdown_links(
    text: str,
    base_url: str,
    *,
    resolve_fragments: bool = False,
) -> str:
    stripped = strip_data_uri_images(text)
    if "](" not in stripped:
        return stripped

    def _format_link(chunk: str, open_pos: int, close_br: int, d_start: int, d_end: int, c_paren: int) -> str:
        label = chunk[open_pos + 1 : close_br]
        raw_target = chunk[d_start:d_end]
        title = chunk[d_end:c_paren].rstrip()
        is_angle = raw_target.startswith("<") and raw_target.endswith(">")
        target = raw_target[1:-1] if is_angle else raw_target
        target = _MD_URL_UNESCAPE_RE.sub(r"\1", target)
        safe_target = _resolve_and_check_url(target, base_url, resolve_fragments=resolve_fragments)
        if safe_target is None:
            return label
        formatted = format_md_url(safe_target)
        return f"[{label}]({formatted}{title})"

    tokens = _tokenize_md_html(stripped)
    out: list[str] = []
    run_start = -1
    run_end = -1

    def _flush_run() -> None:
        nonlocal run_start, run_end
        if run_start == -1:
            return
        chunk = stripped[run_start:run_end]
        if "](" not in chunk:
            out.append(chunk)
        else:
            m = len(chunk)
            code_span_end = _build_md_code_span_end(chunk) if "`" in chunk else {}
            dest_index = _build_md_bare_dest_index(chunk)
            open_stack: list[tuple[int, bool]] = []
            deactivated_before = -1
            matches: list[tuple[int, int, int, int, int]] = []
            i = 0
            bs_run = 0
            while i < m:
                if bs_run % 2 == 0 and i in code_span_end:
                    i = code_span_end[i]
                    bs_run = 0
                    continue
                ch = chunk[i]
                if ch == "\\":
                    bs_run += 1
                    i += 1
                    continue
                escaped = (bs_run % 2) == 1
                bs_run = 0
                if ch == "\n":
                    k = i + 1
                    while k < m and chunk[k] in " \t":
                        k += 1
                    if k < m and chunk[k] == "\n":
                        open_stack.clear()
                        deactivated_before = -1
                    i += 1
                    continue
                if not escaped and ch == "!" and i + 1 < m and chunk[i + 1] == "[":
                    open_stack.append((i, True))
                    i += 2
                    continue
                if not escaped and ch == "[":
                    open_stack.append((i, False))
                    i += 1
                    continue
                if not escaped and ch == "]" and open_stack:
                    open_pos, is_image = open_stack.pop()
                    if (
                        (is_image or open_pos >= deactivated_before)
                        and i + 1 < m
                        and chunk[i + 1] == "("
                    ):
                        parsed = _parse_md_inline_dest_and_title(chunk, i + 1, dest_index)
                        if parsed is not None:
                            d_start, d_end, c_paren = parsed
                            if is_image:
                                i = c_paren + 1
                                continue
                            matches.append((open_pos, i, d_start, d_end, c_paren))
                            deactivated_before = open_pos
                            i = c_paren + 1
                            continue
                    i += 1
                    continue
                i += 1
            if not matches:
                out.append(chunk)
            else:
                last_emit = 0
                for open_pos, close_br, d_start, d_end, c_paren in matches:
                    if open_pos < last_emit:
                        continue
                    out.append(chunk[last_emit:open_pos])
                    out.append(_format_link(chunk, open_pos, close_br, d_start, d_end, c_paren))
                    last_emit = c_paren + 1
                out.append(chunk[last_emit:m])
        run_start = -1
        run_end = -1

    for kind, start, end in tokens:
        if kind == "fence":
            _flush_run()
            out.append(stripped[start:end])
        else:
            if run_start == -1:
                run_start = start
            run_end = end
    _flush_run()
    return "".join(out)


def _extract_elem_code_text(el: lxml.html.HtmlElement) -> str:
    """Extract raw text inside a ``<pre>`` or ``<code>`` element iteratively."""
    parts: list[str] = []
    stack: list[tuple[lxml.html.HtmlElement, bool, int]] = [(el, True, 0)]
    while stack:
        node, is_root, stage = stack.pop()
        if stage == 1:
            if not is_root and node.tail:
                parts.append(node.tail)
            continue
        if not isinstance(node.tag, str):
            if not is_root and node.tail:
                parts.append(node.tail)
            continue
        tag = node.tag.lower()
        if not is_root and tag == "br":
            parts.append("\n")
            if node.tail:
                parts.append(node.tail)
            continue
        if not is_root:
            stack.append((node, False, 1))
        if node.text:
            parts.append(node.text)
        if len(node):
            for child in reversed(node):
                stack.append((child, False, 0))
    return "".join(parts).replace("\r\n", "\n").replace("\r", "\n")


def _detect_pre_lang_lxml(pre: lxml.html.HtmlElement) -> str:
    """Detect code language using the same element priority as Stage 2."""
    code_child = pre.find(".//code")
    if code_child is not None:
        lang = _extract_lang_from_attrs(code_child)
        if lang:
            return lang
    lang = _extract_lang_from_attrs(pre)
    if lang:
        return lang
    parent = pre.getparent()
    if parent is not None and isinstance(parent.tag, str) and parent.tag.lower() in {"div", "figure"}:
        return _extract_lang_from_attrs(parent)
    return ""


def _format_fenced_code(text: str, lang: str) -> str:
    """Format code text as a CommonMark fenced block with pre-sized delimiters."""
    cleaned = markdownify.strip_pre(_strip_invisible_chars(text, strip_nonprintable=True))
    if not cleaned:
        return ""
    clean_lang = ""
    if lang:
        lines = _strip_invisible_chars(str(lang), strip_nonprintable=True).splitlines()
        clean_lang = lines[0].strip() if lines else ""
    if "`" in clean_lang:
        longest = max((len(m.group(0)) for m in _TILDE_RUN_RE.finditer(cleaned)), default=0)
        fence = "~" * max(3, longest + 1)
    else:
        longest = max((len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(cleaned)), default=0)
        fence = "`" * max(3, longest + 1)
    sep = " " if (clean_lang and clean_lang[0] == fence[0]) else ""
    return f"{fence}{sep}{clean_lang}\n{cleaned}\n{fence}"


def _format_inline_code(text: str, *, in_table_cell: bool = False) -> str:
    """Format inline code text with CommonMark backtick sizing before restoration."""
    cleaned = re.sub(r"[\r\n]+", " ", _strip_invisible_chars(text, strip_nonprintable=True))
    if in_table_cell:
        cleaned = cleaned.replace("|", "\\|")
    if not cleaned:
        return ""
    stripped = cleaned.strip()
    if not stripped:
        return cleaned
    longest = max((len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(stripped)), default=0)
    ticks = "`" * (longest + 1)
    inner = f" {stripped} " if (stripped.startswith("`") or stripped.endswith("`")) else stripped
    return cleaned.replace(stripped, f"{ticks}{inner}{ticks}", 1)


def _needs_inline_code_shield(raw: str) -> bool:
    """Return True when inline ``<code>`` needs shielding against trafilatura corruption."""
    if any(ch in raw for ch in ("&", "\u2424", "\n", "\r", "`")):
        return True
    return _strip_invisible_chars(raw, strip_nonprintable=True) != raw


_INLINE_CODE_TAGS: frozenset[str] = frozenset({"code", "kbd", "samp"})
_STRIKE_TAGS: frozenset[str] = frozenset({"del", "s", "strike"})
_TRANSPARENT_INLINE_WRAPPERS: frozenset[str] = frozenset(
    {
        "span",
        "font",
        "abbr",
        "time",
        "data",
        "bdi",
        "bdo",
        "small",
        "dfn",
        "u",
        "ins",
        "mark",
        "cite",
        "sub",
        "sup",
        "var",
        "label",
        "output",
        "big",
        "ruby",
        "tt",
        "acronym",
        "nobr",
        "rt",
        "rp",
        "rtc",
        "rb",
    }
)
_TRAFILATURA_DROPPED_WRAPPERS: frozenset[str] = frozenset({"label", "output", "time"})
_STAGE1_FORM_CONTROL_TAGS: frozenset[str] = frozenset(
    {
        "input",
        "select",
        "textarea",
        "button",
        "datalist",
        "fieldset",
        "legend",
        "optgroup",
        "option",
        "meter",
        "progress",
    }
)
_STAGE1_DROPPED_TAGS: frozenset[str] = frozenset(trafilatura.settings.MANUALLY_CLEANED) | {"img"}
_EMPTY_TRANSPARENT_TAGS: frozenset[str] = frozenset(
    {
        "wbr",
        *_TRANSPARENT_INLINE_WRAPPERS,
        *_INLINE_CODE_TAGS,
        "em",
        "strong",
        "b",
        "i",
        "del",
        "s",
        "strike",
        "a",
    }
)
_ANCHOR_KEEP_TAGS: frozenset[str] = frozenset(
    {
        "img",
        "svg",
        "picture",
        "video",
        "audio",
        "canvas",
        "iframe",
        "object",
        "embed",
        "pre",
        "table",
        "hr",
        "br",
        "input",
        "button",
        "select",
        "textarea",
    }
)
_INLINE_WRAP_PRE_TAGS: frozenset[str] = frozenset(
    {"a", "del", "s", "strike", "em", "strong", "b", "i", "u", "ins", "mark", "small", "sub", "sup"}
)


def _has_visible_text(text: str | None) -> bool:
    return bool(_strip_invisible_chars(text)) if text else False


def _is_transparent_wrapper(node: lxml.html.HtmlElement, tag: str) -> bool:
    return tag in _TRANSPARENT_INLINE_WRAPPERS or (tag == "a" and not (node.get("href") or "").strip(" \t\r\n\f"))


def _is_empty_transparent(el: lxml.html.HtmlElement, cache: dict[Any, bool]) -> bool:
    """Return True iteratively if ``el`` is an empty comment/PI/transparent inline tag."""
    if el in cache:
        return cache[el]
    stack: list[tuple[lxml.html.HtmlElement, int]] = [(el, 0)]
    while stack:
        node, stage = stack.pop()
        if node in cache:
            continue
        if not isinstance(node.tag, str):
            cache[node] = True
            continue
        tag = node.tag.lower()
        if tag not in _EMPTY_TRANSPARENT_TAGS or _has_visible_text(node.text):
            cache[node] = False
            continue
        children = list(node)
        if not children:
            cache[node] = True
            continue
        if any(_has_visible_text(child.tail) for child in children):
            cache[node] = False
            continue
        if stage == 0:
            stack.append((node, 1))
            for child in children:
                if child not in cache:
                    stack.append((child, 0))
            continue
        cache[node] = all(cache.get(child, False) for child in children)
    return cache[el]


def _normalize_empty_anchors_in_dom(
    root: lxml.html.HtmlElement,
    *,
    base_url: str = "",
    resolve_fragments: bool = False,
) -> None:
    """Convert empty, ws-only, href-less, or unsafe-href ``<a>`` elements to ``<span>``."""
    stack: list[lxml.html.HtmlElement] = [root]
    while stack:
        el = stack.pop()
        tag = el.tag.lower() if isinstance(el.tag, str) else ""
        if tag == "pre" or tag in _INLINE_CODE_TAGS:
            continue
        if tag == "a":
            raw_href = el.get("href")
            if (
                raw_href is None
                or _resolve_and_check_url(
                    raw_href, base_url, resolve_fragments=resolve_fragments, allow_empty=True
                )
                is None
            ):
                el.tag = "span"
                el.attrib.clear()
                children = list(el)
                if children:
                    stack.extend(reversed(children))
                continue
            has_keep = False
            sub_stack: list[lxml.html.HtmlElement] = list(reversed(el))
            while sub_stack:
                desc = sub_stack.pop()
                dtag = desc.tag.lower() if isinstance(desc.tag, str) else ""
                if dtag in _ANCHOR_KEEP_TAGS:
                    has_keep = True
                    break
                children = list(desc)
                if children:
                    sub_stack.extend(reversed(children))
            if has_keep:
                continue
            raw = _strip_invisible_chars(el.text_content())
            if not raw.strip():
                el.tag = "span"
                el.attrib.clear()
                del el[:]
                el.text = " " if raw else None
            continue
        children = list(el)
        if children:
            stack.extend(reversed(children))


def _unwrap_inline_around_pre(
    root: lxml.html.HtmlElement,
    *,
    base_url: str = "",
    resolve_fragments: bool = False,
) -> None:
    """Promote inline formatting/link ancestors of non-table-cell ``<pre>``/list/blockquote blocks to ``<div>``."""
    non_cell_blocks: list[lxml.html.HtmlElement] = []
    stack: list[tuple[lxml.html.HtmlElement, bool]] = [(root, False)]
    while stack:
        el, in_cell = stack.pop()
        tag = el.tag.lower() if isinstance(el.tag, str) else ""
        if tag in {"pre", "ul", "ol", "blockquote"}:
            if not in_cell:
                non_cell_blocks.append(el)
            if tag == "pre":
                continue
        child_in_cell = in_cell or tag in {"td", "th"}
        if len(el):
            stack.extend((child, child_in_cell) for child in reversed(el))
    if not non_cell_blocks:
        return
    visited: set[Any] = set()
    for block_el in non_cell_blocks:
        cur = block_el.getparent()
        while cur is not None and cur not in visited:
            visited.add(cur)
            tag = cur.tag.lower() if isinstance(cur.tag, str) else ""
            if tag in _INLINE_WRAP_PRE_TAGS:
                if tag == "a":
                    href = cur.get("href")
                    safe = (
                        _resolve_and_check_url(
                            href, base_url, resolve_fragments=resolve_fragments, allow_empty=True
                        )
                        if href is not None
                        else None
                    )
                    cur.tag = "div"
                    cur.attrib.pop("href", None)
                    if safe:
                        a_el = lxml.html.Element("a", href=safe)
                        a_el.text = safe
                        cur.append(a_el)
                else:
                    cur.tag = "div"
            cur = cur.getparent()


def _flush_merged_code_text(
    prev_code: lxml.html.HtmlElement | None,
    prev_last_child: lxml.html.HtmlElement | None,
    pending_parts: list[str],
) -> None:
    if prev_code is None or not pending_parts:
        return
    joined = "".join(pending_parts)
    pending_parts.clear()
    if prev_last_child is not None:
        prev_last_child.tail = joined or None
    else:
        prev_code.text = joined or None


def _seed_new_code_run(
    code_el: lxml.html.HtmlElement,
    pending_parts: list[str],
) -> lxml.html.HtmlElement | None:
    pending_parts.clear()
    children = list(code_el)
    if children:
        last_child = children[-1]
        if last_child.tail:
            pending_parts.append(last_child.tail)
            last_child.tail = None
        return last_child
    if code_el.text:
        pending_parts.append(code_el.text)
        code_el.text = None
    return None


_NO_OUTPUT_BLOCK_SKIP_TAGS: frozenset[str] = frozenset(
    {"br", "hr", "pre", "table", "ul", "ol", "dl", "blockquote", "h1", "h2", "h3", "h4", "h5", "h6"}
)


_MD_INLINE_ONLY_PARENTS: frozenset[str] = frozenset({"h1", "h2", "h3", "h4", "h5", "h6", "td", "th"})


def _find_inline_media_suppressed(root: lxml.html.HtmlElement) -> frozenset[Any]:
    """Return ``<img>`` elements descended from ``h1..h6``/``td``/``th`` in O(N)."""
    suppressed: set[Any] = set()
    stack: list[tuple[lxml.html.HtmlElement, bool]] = [(root, False)]
    while stack:
        node, in_md_inline = stack.pop()
        if not isinstance(node.tag, str):
            continue
        tag = node.tag.lower()
        if in_md_inline and tag == "img":
            suppressed.add(node)
        child_in_inline = in_md_inline or tag in _MD_INLINE_ONLY_PARENTS
        children = list(node)
        if children:
            stack.extend((child, child_in_inline) for child in reversed(children))
    return frozenset(suppressed)


def _find_videos_with_media(root: lxml.html.HtmlElement) -> frozenset[Any]:
    """Return ``<video>`` elements with non-empty ``src``, ``poster``, or ``<source src>`` in O(N)."""
    has_media: set[Any] = set()
    unmarked_videos: list[lxml.html.HtmlElement] = []
    stack: list[tuple[lxml.html.HtmlElement, int, bool]] = [(root, 0, False)]
    while stack:
        node, stage, in_md_inline = stack.pop()
        if stage == 1:
            if unmarked_videos and unmarked_videos[-1] is node:
                unmarked_videos.pop()
            continue
        if not isinstance(node.tag, str):
            continue
        tag = node.tag.lower()
        if not in_md_inline:
            if tag == "video":
                if (node.get("src") or "").strip(" \t\r\n\f") or (node.get("poster") or "").strip(" \t\r\n\f"):
                    has_media.add(node)
                else:
                    unmarked_videos.append(node)
                    stack.append((node, 1, False))
            elif tag == "source" and unmarked_videos and (node.get("src") or "").strip(" \t\r\n\f"):
                has_media.update(unmarked_videos)
                unmarked_videos.clear()
        child_in_inline = in_md_inline or tag in _MD_INLINE_ONLY_PARENTS
        children = list(node)
        if children:
            stack.extend((child, 0, child_in_inline) for child in reversed(children))
    return frozenset(has_media)


_WS_STRIPPING_BLOCK_TAGS: frozenset[str] = frozenset(
    {
        "div",
        "p",
        "article",
        "section",
        "main",
        "aside",
        "header",
        "footer",
        "nav",
        "address",
        "details",
        "summary",
        "figure",
        "figcaption",
        "caption",
        "form",
        "fieldset",
        "legend",
        "dialog",
        "hgroup",
        "search",
        "menu",
        "center",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "blockquote",
        "ul",
        "ol",
        "li",
        "dl",
        "dt",
        "dd",
        "table",
        "thead",
        "tbody",
        "tfoot",
        "tr",
        "td",
        "th",
        "pre",
    }
)


def _text_output_level(text: str | None) -> int:
    if not text:
        return 0
    vis = _strip_invisible_chars(text)
    if not vis:
        return 0
    return 1 if vis.isspace() else 2


def _inline_output_level(
    el: lxml.html.HtmlElement,
    cache: dict[Any, int],
    *,
    dropped_tags: frozenset[str],
    pre_ancestors: frozenset[Any],
    videos_with_media: frozenset[Any] | None = None,
    suppressed_imgs: frozenset[Any] = frozenset(),
) -> int:
    """Return 3-state inline output lattice (0=none, 1=ws-only, 2=non-ws visible) in O(N)."""
    if el in cache:
        return cache[el]
    stack: list[tuple[lxml.html.HtmlElement, int]] = [(el, 0)]
    while stack:
        node, stage = stack.pop()
        if node in cache:
            continue
        if not isinstance(node.tag, str):
            cache[node] = 0
            continue
        tag = node.tag.lower()
        if tag in dropped_tags and node not in pre_ancestors:
            cache[node] = 0
            continue
        if tag == "wbr":
            cache[node] = 0
            continue
        if tag == "hr":
            cache[node] = 2
            continue
        if tag == "br":
            cache[node] = 1
            continue
        if tag == "img":
            if node in suppressed_imgs:
                cache[node] = _text_output_level(node.get("alt"))
            elif (node.get("src") or "").strip(" \t\r\n\f"):
                cache[node] = 2
            else:
                cache[node] = _text_output_level(node.get("alt"))
            continue
        if tag == "video":
            if videos_with_media is not None:
                if node in videos_with_media:
                    cache[node] = 2
                    continue
            elif (
                (node.get("src") or "").strip(" \t\r\n\f")
                or (node.get("poster") or "").strip(" \t\r\n\f")
                or any(
                    isinstance(c.tag, str)
                    and c.tag.lower() == "source"
                    and (c.get("src") or "").strip(" \t\r\n\f")
                    for c in node.iterdescendants()
                )
            ):
                cache[node] = 2
                continue
        own_lvl = _text_output_level(node.text)
        if own_lvl == 2:
            cache[node] = 2
            continue
        children = list(node)
        if not children:
            cache[node] = 0 if tag in _WS_STRIPPING_BLOCK_TAGS else own_lvl
            continue
        if any(_text_output_level(child.tail) == 2 for child in children):
            cache[node] = 2
            continue
        if stage == 0:
            stack.append((node, 1))
            for child in children:
                if child not in cache:
                    stack.append((child, 0))
            continue
        lvl = own_lvl
        for child in children:
            lvl = max(lvl, cache.get(child, 0), _text_output_level(child.tail))
        cache[node] = (2 if lvl == 2 else 0) if tag in _WS_STRIPPING_BLOCK_TAGS else lvl
    return cache[el]


def _produces_no_inline_output(
    el: lxml.html.HtmlElement,
    cache: dict[Any, int],
    *,
    dropped_tags: frozenset[str],
    pre_ancestors: frozenset[Any],
    videos_with_media: frozenset[Any] | None = None,
    suppressed_imgs: frozenset[Any] = frozenset(),
) -> bool:
    """Return True iteratively if ``el`` emits no visible inline text or media."""
    return (
        _inline_output_level(
            el,
            cache,
            dropped_tags=dropped_tags,
            pre_ancestors=pre_ancestors,
            videos_with_media=videos_with_media,
            suppressed_imgs=suppressed_imgs,
        )
        == 0
    )


def _merge_adjacent_inline_runs(
    root: lxml.html.HtmlElement,
    target_tags: frozenset[str],
    *,
    skip_tags: frozenset[str],
    extra_transparent_wrappers: frozenset[str] = frozenset(),
    dropped_separator_tags: frozenset[str] = frozenset(),
    pre_ancestors: frozenset[Any] = frozenset(),
    videos_with_media: frozenset[Any] | None = None,
    suppressed_imgs: frozenset[Any] | None = None,
) -> None:
    """Merge adjacent inline ``target_tags`` runs in document order in O(N)."""
    if videos_with_media is None:
        videos_with_media = _find_videos_with_media(root)
    if suppressed_imgs is None:
        suppressed_imgs = _find_inline_media_suppressed(root) if "img" not in dropped_separator_tags else frozenset()
    empty_cache: dict[Any, bool] = {}
    no_output_cache: dict[Any, int] = {}
    prev_el: lxml.html.HtmlElement | None = None
    prev_last_child: lxml.html.HtmlElement | None = None
    pending_parts: list[str] = []

    stack: list[tuple[lxml.html.HtmlElement, int, bool]] = [(root, 0, False)]
    while stack:
        node, stage, is_barrier = stack.pop()
        if stage == 1:
            if is_barrier or _has_visible_text(node.tail):
                _flush_merged_code_text(prev_el, prev_last_child, pending_parts)
                prev_el = None
                prev_last_child = None
            continue

        if not isinstance(node.tag, str):
            if _has_visible_text(node.tail):
                _flush_merged_code_text(prev_el, prev_last_child, pending_parts)
                prev_el = None
                prev_last_child = None
            continue

        tag = node.tag.lower()
        if tag in skip_tags:
            _flush_merged_code_text(prev_el, prev_last_child, pending_parts)
            prev_el = None
            prev_last_child = None
            continue

        if tag in target_tags:
            if prev_el is not None:
                if node.text and _has_visible_text(node.text):
                    pending_parts.append(node.text)
                curr_children = list(node)
                if curr_children:
                    _flush_merged_code_text(prev_el, prev_last_child, pending_parts)
                    prev_el.extend(curr_children)
                    prev_last_child = curr_children[-1]
                    if prev_last_child.tail:
                        pending_parts.append(prev_last_child.tail)
                        prev_last_child.tail = None
                saved_tail = node.tail
                tail_visible = _has_visible_text(saved_tail)
                parent = node.getparent()
                if tail_visible and parent is not None:
                    prev_sib = node.getprevious()
                    if prev_sib is not None:
                        prev_sib.tail = (prev_sib.tail or "") + (saved_tail or "")
                    else:
                        parent.text = (parent.text or "") + (saved_tail or "")
                if parent is not None:
                    parent.remove(node)
                if tail_visible:
                    _flush_merged_code_text(prev_el, prev_last_child, pending_parts)
                    prev_el = None
                    prev_last_child = None
            elif not _has_visible_text(node.tail):
                if node.tail:
                    node.tail = None
                prev_el = node
                prev_last_child = _seed_new_code_run(node, pending_parts)
            continue

        if node is not root and tag in dropped_separator_tags and node not in pre_ancestors:
            if prev_el is not None:
                if target_tags == _INLINE_CODE_TAGS:
                    if not _has_visible_text(prev_el.tail):
                        prev_el.tail = " " + (prev_el.tail or "")
                elif not _has_visible_text(node.tail):
                    node.tail = " " + (node.tail or "")
                _flush_merged_code_text(prev_el, prev_last_child, pending_parts)
                prev_el = None
                prev_last_child = None
            continue

        if node is not root and (tag == "wbr" or _is_empty_transparent(node, empty_cache)):
            if _has_visible_text(node.tail):
                _flush_merged_code_text(prev_el, prev_last_child, pending_parts)
                prev_el = None
                prev_last_child = None
            continue

        if node is not root and (_is_transparent_wrapper(node, tag) or tag in extra_transparent_wrappers):
            if _has_visible_text(node.text):
                _flush_merged_code_text(prev_el, prev_last_child, pending_parts)
                prev_el = None
                prev_last_child = None
            stack.append((node, 1, False))
            children = list(node)
            if children:
                stack.extend((child, 0, False) for child in reversed(children))
            continue

        if (
            node is not root
            and prev_el is not None
            and _produces_no_inline_output(
                node,
                no_output_cache,
                dropped_tags=dropped_separator_tags,
                pre_ancestors=pre_ancestors,
                videos_with_media=videos_with_media,
                suppressed_imgs=suppressed_imgs,
            )
        ):
            if target_tags == _INLINE_CODE_TAGS:
                if not _has_visible_text(prev_el.tail):
                    prev_el.tail = " " + (prev_el.tail or "")
            elif not _has_visible_text(node.tail):
                node.tail = " " + (node.tail or "")

        _flush_merged_code_text(prev_el, prev_last_child, pending_parts)
        prev_el = None
        prev_last_child = None
        if node is not root:
            stack.append((node, 1, True))
        children = list(node)
        if children:
            stack.extend((child, 0, False) for child in reversed(children))

    _flush_merged_code_text(prev_el, prev_last_child, pending_parts)


def _merge_adjacent_inline_code(
    root: lxml.html.HtmlElement,
    *,
    extra_transparent_wrappers: frozenset[str] = frozenset(),
    dropped_separator_tags: frozenset[str] = frozenset(),
    pre_ancestors: frozenset[Any] = frozenset(),
) -> None:
    """Merge adjacent inline ``<code>``/``<kbd>``/``<samp>`` runs in O(N) (skipping ``<pre>``)."""
    _merge_adjacent_inline_runs(
        root,
        _INLINE_CODE_TAGS,
        skip_tags=frozenset({"pre"}),
        extra_transparent_wrappers=extra_transparent_wrappers,
        dropped_separator_tags=dropped_separator_tags,
        pre_ancestors=pre_ancestors,
    )


_PARAGRAPH_INLINE_WRAPPERS: frozenset[str] = frozenset(
    {"a", "del", "s", "strike", "b", "strong", "em", "i", "u", "sub", "sup"}
)
_STAGE1_EDITORIAL_PROSE_PARENTS: frozenset[str] = (
    frozenset(
        {"p", "li", "td", "th", "blockquote", "h1", "h2", "h3", "h4", "h5", "h6", "figcaption", "dt", "dd"}
    )
    | _PARAGRAPH_INLINE_WRAPPERS
    | _INLINE_CODE_TAGS
    | _STRIKE_TAGS
    | _TRANSPARENT_INLINE_WRAPPERS
)


def _make_ws_sentinel(dom: lxml.html.HtmlElement) -> str:
    """Generate a collision-free 24-char pure-whitespace sentinel from U+200A / U+205F."""
    serialized = lxml.html.tostring(dom, encoding="unicode")
    chars = ("\u200a", "\u205f")
    while True:
        cand = "".join(chars[b & 1] for b in secrets.token_bytes(24))
        if cand not in serialized:
            return cand


def _replace_strike_images_with_alt(root: lxml.html.HtmlElement) -> frozenset[Any]:
    """Replace ``<img>`` with visible alt inside ``<del>``/``<s>`` with ``<span>`` for Stage 1."""
    visited: set[Any] = set()
    promoted_figures: set[Any] = set()
    stack: list[tuple[lxml.html.HtmlElement, bool]] = [(root, False)]
    while stack:
        el, in_strike = stack.pop()
        tag = el.tag.lower() if isinstance(el.tag, str) else ""
        if tag == "pre" or tag in _INLINE_CODE_TAGS:
            continue
        if tag == "img" and in_strike:
            alt = _strip_invisible_chars(sanitize_xml_ctrl_str(el.get("alt") or "")).strip()
            if alt:
                el.tag = "span"
                el.attrib.clear()
                el.text = alt
                cur = el.getparent()
                while cur is not None and cur not in visited:
                    visited.add(cur)
                    ctag = cur.tag.lower() if isinstance(cur.tag, str) else ""
                    if ctag in _STRIKE_TAGS:
                        break
                    if ctag in ("picture", "figure"):
                        if ctag == "figure":
                            promoted_figures.add(cur)
                        cur.tag = "span"
                        cur.attrib.clear()
                    cur = cur.getparent()
            continue
        child_in_strike = in_strike or tag in _STRIKE_TAGS
        children = list(el)
        if children:
            stack.extend((child, child_in_strike) for child in reversed(children))
    return frozenset(promoted_figures)


def _canonicalize_stage1_code_tags(root: lxml.html.HtmlElement) -> None:
    """Canonicalize ``<var>`` and ``<tt>`` outside ``<pre>`` to ``<code>`` for Stage 1."""
    stack: list[lxml.html.HtmlElement] = [root]
    while stack:
        el = stack.pop()
        tag = el.tag.lower() if isinstance(el.tag, str) else ""
        if tag == "pre":
            continue
        if tag in ("var", "tt"):
            el.tag = "code"
        children = list(el)
        if children:
            stack.extend(reversed(children))


def _preserve_stage1_editorial_tags(root: lxml.html.HtmlElement) -> None:
    """Promote editorial ``<time>``/``<output>``/``<label>`` and ruby annotations to ``<span>`` in O(N)."""
    code_or_strike = _INLINE_CODE_TAGS | _STRIKE_TAGS
    has_form_ctrl: dict[Any, bool] = {}
    has_code_strike: dict[Any, bool] = {}
    stack: list[tuple[lxml.html.HtmlElement, int, bool]] = [(root, 0, False)]
    while stack:
        node, stage, in_ruby = stack.pop()
        if not isinstance(node.tag, str):
            continue
        tag = node.tag.lower()
        if stage == 0:
            if tag in ("pre", "form"):
                has_form_ctrl[node] = tag == "form"
                has_code_strike[node] = False
                continue
            children = list(node)
            if children:
                child_in_ruby = in_ruby or tag == "ruby"
                stack.append((node, 1, in_ruby))
                stack.extend((child, 0, child_in_ruby) for child in reversed(children))
                continue
            has_form_ctrl[node] = tag in _STAGE1_FORM_CONTROL_TAGS
            has_code_strike[node] = tag in code_or_strike
        else:
            fc = tag in _STAGE1_FORM_CONTROL_TAGS
            cs = tag in code_or_strike
            for child in node:
                if not fc and has_form_ctrl.get(child, False):
                    fc = True
                if not cs and has_code_strike.get(child, False):
                    cs = True
            has_form_ctrl[node] = fc
            has_code_strike[node] = cs

        if in_ruby and tag in ("rt", "rp", "rtc"):
            node.tag = "span"
            continue
        if (
            tag in _TRAFILATURA_DROPPED_WRAPPERS
            and (tag != "label" or node.get("for") is None)
            and not has_form_ctrl[node]
        ):
            promote = has_code_strike[node]
            if not promote:
                parent = node.getparent()
                if (
                    parent is not None
                    and isinstance(parent.tag, str)
                    and parent.tag.lower() in _STAGE1_EDITORIAL_PROSE_PARENTS
                ):
                    promote = True
            if not promote:
                for sib in (node.getprevious(), node.getnext()):
                    if sib is not None and isinstance(sib.tag, str) and sib.tag.lower() in code_or_strike:
                        promote = True
                        break
            if promote:
                node.tag = "span"


def _strip_invisible_in_prose_dom(root: lxml.html.HtmlElement) -> None:
    """Strip invisible chars from prose text/tails outside ``<pre>`` and inline code."""
    stack: list[lxml.html.HtmlElement] = [root]
    while stack:
        node = stack.pop()
        if node is not root and node.tail:
            cleaned_tail = _strip_invisible_chars(node.tail)
            if cleaned_tail != node.tail:
                node.tail = cleaned_tail or None
        if not isinstance(node.tag, str):
            continue
        tag = node.tag.lower()
        if tag == "pre" or tag in _INLINE_CODE_TAGS:
            continue
        if node.text:
            cleaned_text = _strip_invisible_chars(node.text)
            if cleaned_text != node.text:
                node.text = cleaned_text or None
        children = list(node)
        if children:
            stack.extend(reversed(children))


def _neutralize_stage1_empty_inline(root: lxml.html.HtmlElement) -> frozenset[Any]:
    """Neutralize empty/dropped inline wrappers and invisible-only code tags in Stage 1 in O(N)."""
    has_surviving: dict[Any, bool] = {}
    has_pre: dict[Any, bool] = {}
    stack: list[tuple[lxml.html.HtmlElement, int]] = [(root, 0)]
    while stack:
        node, stage = stack.pop()
        if not isinstance(node.tag, str):
            has_surviving[node] = False
            has_pre[node] = False
            continue
        tag = node.tag.lower()
        if stage == 0:
            if tag == "pre":
                has_surviving[node] = True
                has_pre[node] = True
                continue
            if tag in _INLINE_CODE_TAGS:
                raw = _extract_elem_code_text(node)
                cleaned = _strip_invisible_chars(raw, strip_nonprintable=True)
                if not cleaned.strip():
                    node.tag = "span"
                    node.attrib.clear()
                    del node[:]
                    node.text = " " if cleaned else None
                    has_surviving[node] = False
                else:
                    has_surviving[node] = True
                has_pre[node] = False
                continue
            children = list(node)
            if children:
                stack.append((node, 1))
                stack.extend((child, 0) for child in reversed(children))
                continue
            if tag in _STAGE1_DROPPED_TAGS:
                has_surviving[node] = False
            else:
                has_surviving[node] = bool(_strip_invisible_chars(node.text).strip()) if node.text else False
            has_pre[node] = False
            if tag in _PARAGRAPH_INLINE_WRAPPERS and not has_surviving[node]:
                node.tag = "span"
                node.attrib.clear()
            continue

        hp = False
        hs = bool(_strip_invisible_chars(node.text).strip()) if node.text else False
        for child in node:
            if not hp and has_pre.get(child, False):
                hp = True
            if not hs and (
                has_surviving.get(child, False)
                or (child.tail and _strip_invisible_chars(child.tail).strip())
            ):
                hs = True
        has_pre[node] = hp
        if tag in _STAGE1_DROPPED_TAGS and not (tag == "figure" and hp):
            has_surviving[node] = False
        else:
            has_surviving[node] = hs
        if tag in _PARAGRAPH_INLINE_WRAPPERS and not has_surviving[node] and not hp:
            node.tag = "span"
            node.attrib.clear()
    return frozenset(node for node, flag in has_pre.items() if flag)


def _preserve_paragraph_inline_wrappers(root: lxml.html.HtmlElement, ws_sentinel: str) -> None:
    """Insert ``ws_sentinel`` into childed paragraph inline wrappers lacking ``.text`` in O(N)."""
    stack: list[tuple[lxml.html.HtmlElement, int, bool, bool]] = [(root, 0, False, False)]
    has_visible: dict[Any, bool] = {}
    while stack:
        node, stage, in_p, in_pre = stack.pop()
        tag = node.tag.lower() if isinstance(node.tag, str) else ""
        if stage == 1:
            if tag == "pre" or tag in _STAGE1_DROPPED_TAGS:
                has_visible[node] = False
            else:
                vis = bool(_strip_invisible_chars(node.text).strip()) if node.text else False
                if not vis:
                    for child in node:
                        if has_visible.get(child, False):
                            vis = True
                            break
                        if child.tail and _strip_invisible_chars(child.tail).strip():
                            vis = True
                            break
                has_visible[node] = vis
                if (
                    in_p
                    and not in_pre
                    and vis
                    and not node.text
                    and tag in _PARAGRAPH_INLINE_WRAPPERS
                    and (tag != "a" or bool((node.get("href") or "").strip(" \t\r\n\f")))
                ):
                    node.text = ws_sentinel
            continue

        if not isinstance(node.tag, str) or tag == "pre" or tag in _STAGE1_DROPPED_TAGS:
            has_visible[node] = False
            continue
        children = list(node)
        if not children:
            has_visible[node] = bool(_strip_invisible_chars(node.text).strip()) if node.text else False
            continue
        child_in_p = in_p or tag == "p"
        stack.append((node, 1, in_p, in_pre))
        stack.extend((child, 0, child_in_p, in_pre) for child in reversed(children))


_BOLD_TAGS: frozenset[str] = frozenset({"b", "strong"})
_ITALIC_TAGS: frozenset[str] = frozenset({"em", "i"})
_STAR_DELIMITER_TAGS: frozenset[str] = _BOLD_TAGS | _ITALIC_TAGS
_STAGE2_TILDE_BARRIER_TAGS: frozenset[str] = frozenset(
    {
        "p",
        "div",
        "article",
        "section",
        "blockquote",
        "pre",
        "ul",
        "ol",
        "li",
        "dl",
        "dt",
        "dd",
        "table",
        "thead",
        "tbody",
        "tfoot",
        "tr",
        "td",
        "th",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "hr",
        "br",
        "figcaption",
        "caption",
        "header",
        "footer",
        "nav",
        "aside",
        "body",
        "html",
        "em",
        "strong",
        "b",
        "i",
        "q",
    }
)
_MAX_TABLE_COLS = 1000
_MAX_STAGE1_TABLE_COLS = 100
_ASCII_SIGNED_INT_RE = re.compile(r"^[ \t\r\n\f]*([+-]?[0-9]+)")
_ASCII_UNSIGNED_INT_RE = re.compile(r"^[ \t\r\n\f]*([0-9]+)")
_MD_ATX_PREFIX_RE = re.compile(r"#{1,6}(?:[ \t]|$)")
_MD_OL_PREFIX_RE = re.compile(r"[0-9]{1,9}[.)](?:[ \t]|$)")
_MD_HTML_TAG_PREFIX_RE = re.compile(r"</?([A-Za-z][A-Za-z0-9-]*)(?:[ \t/>]|$)")


def _parse_html_digits_clamped(digits: str, *, negative: bool, minimum: int, maximum: int) -> int:
    stripped = digits.lstrip("0")
    if not stripped:
        return 0
    limit_len = max(12, len(str(abs(minimum))), len(str(abs(maximum))))
    if len(stripped) > limit_len:
        return minimum if negative else maximum
    val = int(stripped)
    if negative:
        val = -val
    return max(minimum, min(val, maximum))


def _parse_html_positive_int(raw: Any, *, default: int = 1, maximum: int = 100) -> int:
    if raw is None:
        return default
    m = _ASCII_UNSIGNED_INT_RE.match(str(raw))
    if m is None:
        return default
    val = _parse_html_digits_clamped(m.group(1), negative=False, minimum=0, maximum=maximum)
    return default if val <= 0 else val


def _parse_html_nonneg_int(raw: Any, *, default: int = 1, maximum: int = 1000) -> int:
    if raw is None:
        return default
    m = _ASCII_UNSIGNED_INT_RE.match(str(raw))
    if m is None:
        return default
    return _parse_html_digits_clamped(m.group(1), negative=False, minimum=0, maximum=maximum)


def _parse_html_signed_int(
    raw: Any,
    *,
    default: int | None = None,
    minimum: int = -1_000_000,
    maximum: int = 1_000_000,
) -> int | None:
    if raw is None:
        return default
    m = _ASCII_SIGNED_INT_RE.match(str(raw))
    if m is None:
        return default
    token = m.group(1)
    negative = token[0] == "-"
    digits = token[1:] if token[0] in "+-" else token
    return _parse_html_digits_clamped(digits, negative=negative, minimum=minimum, maximum=maximum)


def _is_gfm_table_delimiter(rest: str) -> bool:
    """Return True if ``rest`` is a GFM table delimiter row (with or without outer pipes) in O(N)."""
    if "|" not in rest or "-" not in rest:
        return False
    for ch in rest:
        if ch not in " \t-:|":
            return False
    parts = rest.split("|")
    if rest.startswith("|"):
        parts = parts[1:]
    if parts and rest.rstrip(" \t").endswith("|"):
        parts = parts[:-1]
    if not parts:
        return False
    for part in parts:
        cell = part.strip(" \t")
        if not cell:
            return False
        cell = cell.removeprefix(":")
        cell = cell.removesuffix(":")
        if not cell or not all(ch == "-" for ch in cell):
            return False
    return True


def _is_md_rule_or_setext(rest: str) -> bool:
    stripped = rest.rstrip(" \t")
    if not stripped:
        return False
    first = stripped[0]
    if first == "=":
        return all(ch == "=" for ch in stripped)
    if first == "-" and all(ch == "-" for ch in stripped):
        return True
    if first in "-*_":
        count = 0
        for ch in stripped:
            if ch == first:
                count += 1
            elif ch not in " \t":
                return False
        return count >= 3
    return False


def _line_starts_md_block_interrupt(line: str) -> bool:
    """Return True if ``line`` begins a CommonMark/GFM block construct (linear, zero backtracking)."""
    i = 0
    n = len(line)
    while i < n and i < 3 and line[i] == " ":
        i += 1
    if i >= n:
        return False
    rest = line[i:]
    ch = rest[0]
    if ch in ">|":
        return True
    if _is_gfm_table_delimiter(rest):
        return True
    if ch == "#":
        return _MD_ATX_PREFIX_RE.match(rest) is not None
    if ch == "`" and rest.startswith("```"):
        return True
    if ch == "~" and rest.startswith("~~~"):
        return True
    if ch in "-+*" and (len(rest) == 1 or rest[1] in " \t"):
        return True
    if "0" <= ch <= "9" and _MD_OL_PREFIX_RE.match(rest) is not None:
        return True
    if ch in "-*_=" and _is_md_rule_or_setext(rest):
        return True
    if ch == "<":
        if rest.startswith(("<!--", "<?", "<![CDATA[")):
            return True
        if len(rest) >= 3 and rest[1] == "!" and rest[2].isascii() and rest[2].isalpha():
            return True
        m = _MD_HTML_TAG_PREFIX_RE.match(rest)
        if m is not None and m.group(1).lower() in _MD_BLK_HTML_TAGS:
            return True
    return False


def _collapse_inline_blank_lines(text: str) -> str:
    """Collapse blank lines and block-interrupting breaks inside inline formatting in O(N)."""
    if "\n" not in text:
        return text
    lines = text.split("\n")
    out: list[str] = []
    pending_blank = False
    for line in lines:
        if not line.strip(" \t"):
            if out:
                pending_blank = True
            continue
        if out:
            if pending_blank or _line_starts_md_block_interrupt(line):
                out[-1] = out[-1].rstrip(" \t")
                out.append(" ")
                out.append(line.lstrip(" \t"))
                pending_blank = False
            else:
                out.append("\n")
                out.append(line)
        else:
            out.append(line)
    return "".join(out)


def _format_md_title(title: str | None) -> str:
    if not title:
        return ""
    cleaned = re.sub(
        r"[ \t\r\n\f\v]+",
        " ",
        _strip_invisible_chars(sanitize_xml_ctrl_str(title)),
    ).strip()
    if not cleaned:
        return ""
    escaped = cleaned.replace("\\", "\\\\").replace('"', '\\"')
    if "&" in escaped:
        out: list[str] = []
        changed = False
        for i, ch in enumerate(escaped):
            if ch == "&" and is_md_entity_at(escaped, i):
                out.append(r"\&")
                changed = True
            else:
                out.append(ch)
        if changed:
            escaped = "".join(out)
    return f' "{escaped}"'


_escape_md_plain_bracket_label = escape_md_plain_bracket_label


def _skip_md_ws_no_blank(text: str, i: int) -> tuple[int, bool, bool]:
    n = len(text)
    start = i
    seen_nl = False
    while i < n and text[i] in " \t\r\n":
        ch = text[i]
        if ch in "\r\n":
            if seen_nl:
                return (i, True, False)
            seen_nl = True
            if ch == "\r" and i + 1 < n and text[i + 1] == "\n":
                i += 2
                continue
        i += 1
    return (i, i > start, True)


def _scan_md_title(text: str, i: int) -> int:
    n = len(text)
    opener = text[i]
    closer = ")" if opener == "(" else opener
    i += 1
    seen_nl = False
    while i < n:
        ch = text[i]
        if ch == "\\":
            seen_nl = False
            i += 2
            continue
        if ch in "\r\n":
            if seen_nl:
                return -1
            seen_nl = True
            if ch == "\r" and i + 1 < n and text[i + 1] == "\n":
                i += 2
                continue
            i += 1
            continue
        if ch in " \t":
            i += 1
            continue
        seen_nl = False
        if opener == "(" and ch == "(":
            return -1
        if ch == closer:
            return i + 1
        i += 1
    return -1


def _build_md_bare_dest_index(
    text: str,
) -> tuple[dict[int, int], dict[int, int], dict[int, int], dict[int, bool], dict[int, int]]:
    """Precompute balanced paren / run-boundary tables for CommonMark bare link destinations in O(N)."""
    n = len(text)
    match_paren: dict[int, int] = {}
    first_unmatched_rp: dict[int, int] = {}
    run_end_map: dict[int, int] = {}
    run_balanced_at_end: dict[int, bool] = {}
    top_open_at_run_end: dict[int, int] = {}
    pos = 0
    while pos < n:
        if text[pos] <= " " or text[pos] == "\x7f":
            pos += 1
            continue
        run_l = pos
        while pos < n and text[pos] > " " and text[pos] != "\x7f":
            pos += 1
        run_r = pos
        stack: list[int] = []
        k = run_l
        while k < run_r:
            ck = text[k]
            if ck == "\\" and k + 1 < run_r and text[k + 1] in _MD_ASCII_PUNCT:
                k += 2
                continue
            if ck == "(":
                stack.append(k)
            elif ck == ")":
                if stack:
                    match_paren[stack.pop()] = k
                elif run_l not in first_unmatched_rp:
                    first_unmatched_rp[run_l] = k
            k += 1
        run_end_map[run_l] = run_r
        run_balanced_at_end[run_l] = not stack
        if stack:
            top_open_at_run_end[stack[-1]] = run_r
    return (match_paren, first_unmatched_rp, run_end_map, run_balanced_at_end, top_open_at_run_end)


def _parse_md_inline_dest_and_title(
    text: str,
    open_paren: int,
    dest_index: tuple[dict[int, int], dict[int, int], dict[int, int], dict[int, bool], dict[int, int]],
) -> tuple[int, int, int] | None:
    """Parse a CommonMark §6.3 inline destination+optional title in O(1) amortized."""
    n = len(text)
    i, _has_ws, ok = _skip_md_ws_no_blank(text, open_paren + 1)
    if not ok or i >= n:
        return None
    if text[i] == ")":
        return (i, i, i)
    dest_start = i
    if text[i] == "<":
        i += 1
        while i < n:
            ch = text[i]
            if ch == "\\":
                i += 2
                continue
            if ch == ">":
                i += 1
                break
            if ch in "<\r\n":
                return None
            i += 1
        else:
            return None
        dest_end = i
        has_ws = False
    else:
        match_paren, first_unmatched_rp, run_end_map, run_balanced_at_end, top_open_at_run_end = (
            dest_index
        )
        if i == open_paren + 1:
            if open_paren in match_paren:
                c_paren = match_paren[open_paren]
                return (dest_start, c_paren, c_paren)
            if open_paren in top_open_at_run_end:
                i = top_open_at_run_end[open_paren]
                dest_end = i
                has_ws = True
            else:
                return None
        elif i in first_unmatched_rp:
            c_paren = first_unmatched_rp[i]
            return (dest_start, c_paren, c_paren)
        elif run_balanced_at_end.get(i, False):
            i = run_end_map[i]
            dest_end = i
            has_ws = True
        else:
            return None
    i, ws_after, ok = _skip_md_ws_no_blank(text, i)
    if not ok or i >= n:
        return None
    has_ws = has_ws or ws_after
    if text[i] == ")":
        return (dest_start, dest_end, i)
    if has_ws and text[i] in ('"', "'", "("):
        end_title = _scan_md_title(text, i)
        if end_title == -1:
            return None
        i, _ws_end, ok = _skip_md_ws_no_blank(text, end_title)
        if not ok or i >= n:
            return None
        if text[i] == ")":
            return (dest_start, dest_end, i)
    return None


def _scan_md_inline_dest_and_title(
    text: str,
    open_paren: int,
    dest_index: tuple[dict[int, int], dict[int, int], dict[int, int], dict[int, bool], dict[int, int]],
) -> int:
    """Return index of closing ``)`` for a CommonMark inline destination+optional title, or ``-1``."""
    n = len(text)
    i, has_ws, ok = _skip_md_ws_no_blank(text, open_paren + 1)
    if not ok or i >= n:
        return -1
    if text[i] == ")":
        return i
    if text[i] == "<":
        i += 1
        while i < n:
            ch = text[i]
            if ch == "\\":
                i += 2
                continue
            if ch == ">":
                i += 1
                break
            if ch in "<\r\n":
                return -1
            i += 1
        else:
            return -1
        has_ws = False
    else:
        match_paren, first_unmatched_rp, run_end_map, run_balanced_at_end, top_open_at_run_end = dest_index
        if i == open_paren + 1:
            if open_paren in match_paren:
                return match_paren[open_paren]
            if open_paren in top_open_at_run_end:
                i = top_open_at_run_end[open_paren]
                has_ws = True
            else:
                return -1
        elif i in first_unmatched_rp:
            return first_unmatched_rp[i]
        elif run_balanced_at_end.get(i, False):
            i = run_end_map[i]
            has_ws = True
        else:
            return -1
    i, ws_after, ok = _skip_md_ws_no_blank(text, i)
    if not ok or i >= n:
        return -1
    has_ws = has_ws or ws_after
    if text[i] == ")":
        return i
    if has_ws and text[i] in ('"', "'", "("):
        end_title = _scan_md_title(text, i)
        if end_title == -1:
            return -1
        i, _ws_end, ok = _skip_md_ws_no_blank(text, end_title)
        if not ok or i >= n:
            return -1
        if text[i] == ")":
            return i
    return -1


def _escape_md_link_label_md(text: str) -> str:
    """Escape unescaped brackets, unpaired backticks, and odd trailing backslashes in strict O(N)."""
    if not text:
        return text
    if "[" not in text and "]" not in text and "\\" not in text and "`" not in text:
        return text
    n = len(text)
    code_span_end = _build_md_code_span_end(text) if "`" in text else {}
    dest_index = _build_md_bare_dest_index(text) if ("![" in text and "](" in text) else None

    out: list[str] = []
    i = 0
    bs_run = 0
    while i < n:
        if bs_run % 2 == 0 and i in code_span_end:
            end_pos = code_span_end[i]
            out.append(text[i:end_pos])
            i = end_pos
            bs_run = 0
            continue
        ch = text[i]
        if ch == "\\":
            bs_run += 1
            out.append(ch)
            i += 1
            continue
        if ch == "`":
            out.append("\\" * (bs_run + 1))
            out.append("`")
            bs_run = 0
            i += 1
            continue
        escaped = (bs_run % 2) == 1
        bs_run = 0
        if not escaped and ch == "!" and i + 1 < n and text[i + 1] == "[":
            j = i + 2
            j_bs = 0
            rb = -1
            while j < n:
                if j_bs % 2 == 0 and j in code_span_end:
                    j = code_span_end[j]
                    j_bs = 0
                    continue
                cj = text[j]
                if cj == "\\":
                    j_bs += 1
                    j += 1
                    continue
                cj_esc = (j_bs % 2) == 1
                j_bs = 0
                if not cj_esc and cj == "[":
                    break
                if not cj_esc and cj == "]":
                    rb = j
                    break
                j += 1
            if rb != -1 and dest_index is not None and rb + 1 < n and text[rb + 1] == "(":
                rp = _scan_md_inline_dest_and_title(text, rb + 1, dest_index)
                if rp != -1:
                    out.append(text[i : rp + 1])
                    i = rp + 1
                    continue
            out.append("!\\[")
            i += 2
            continue
        if not escaped and ch in "[]":
            out.append("\\")
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    if bs_run % 2 == 1:
        out.append("\\")
    return "".join(out)


def _hoist_table_captions_for_stage1(dom: lxml.html.HtmlElement) -> None:
    """Hoist direct ``<caption>`` children out of ``<table>`` as ``<p>`` before the table in O(N)."""
    tables: list[lxml.html.HtmlElement] = []
    stack: list[lxml.html.HtmlElement] = [dom]
    while stack:
        node = stack.pop()
        if not isinstance(node.tag, str):
            continue
        tag = node.tag.lower()
        if tag == "pre":
            continue
        if tag == "table":
            tables.append(node)
        children = list(node)
        if children:
            stack.extend(reversed(children))
    for table in tables:
        if table.getparent() is None:
            continue
        children = list(table)
        if not any(isinstance(c.tag, str) and c.tag.lower() == "caption" for c in children):
            continue
        pending_tails: list[str] = []
        prev_kept: lxml.html.HtmlElement | None = None
        for child in children:
            if isinstance(child.tag, str) and child.tag.lower() == "caption":
                if child.tail:
                    pending_tails.append(child.tail)
                    child.tail = None
                table.remove(child)
                if _has_visible_text(child.text) or next(iter(child), None) is not None:
                    child.tag = "p"
                    child.attrib.clear()
                    table.addprevious(child)
            else:
                if pending_tails:
                    extra = "".join(pending_tails)
                    if prev_kept is not None:
                        prev_kept.tail = (prev_kept.tail or "") + extra
                    else:
                        table.text = (table.text or "") + extra
                    pending_tails.clear()
                prev_kept = child
        if pending_tails:
            extra = "".join(pending_tails)
            if prev_kept is not None:
                prev_kept.tail = (prev_kept.tail or "") + extra
            else:
                table.text = (table.text or "") + extra


def _normalize_table_spans_for_stage1(dom: lxml.html.HtmlElement) -> None:
    """Expand HTML5-sectioned ``rowspan`` and normalize ``colspan`` for Stage 1 in O(N)."""
    tables: list[lxml.html.HtmlElement] = []
    stack: list[lxml.html.HtmlElement] = [dom]
    while stack:
        node = stack.pop()
        if not isinstance(node.tag, str):
            continue
        tag = node.tag.lower()
        if tag == "pre":
            continue
        if tag == "table":
            tables.append(node)
        children = list(node)
        if children:
            stack.extend(reversed(children))

    for table in tables:
        sections: list[list[lxml.html.HtmlElement]] = []
        direct_run: list[lxml.html.HtmlElement] = []
        for child in list(table):
            if not isinstance(child.tag, str):
                continue
            cname = child.tag.lower()
            if cname in ("caption", "colgroup", "col"):
                continue
            if cname == "tr":
                direct_run.append(child)
            elif cname in ("thead", "tbody", "tfoot"):
                if direct_run:
                    sections.append(direct_run)
                    direct_run = []
                trs = [sub for sub in list(child) if isinstance(sub.tag, str) and sub.tag.lower() == "tr"]
                if trs:
                    sections.append(trs)
        if direct_run:
            sections.append(direct_run)

        for trs in sections:
            occupied: dict[int, int] = {}
            n_trs = len(trs)
            for idx, tr in enumerate(trs):
                sec_remaining = n_trs - idx
                direct_cells = [
                    c for c in list(tr) if isinstance(c.tag, str) and c.tag.lower() in ("td", "th")
                ]
                pad_tag = "th" if (direct_cells and all(c.tag.lower() == "th" for c in direct_cells)) else "td"
                col = 0
                last_kept_cell: lxml.html.HtmlElement | None = None
                overflow_cells: list[lxml.html.HtmlElement] = []
                for cell in direct_cells:
                    while occupied.get(col, 0) > 0 and col < _MAX_STAGE1_TABLE_COLS:
                        filler = lxml.html.Element(pad_tag)
                        cell.addprevious(filler)
                        last_kept_cell = filler
                        col += 1
                    colspan = _parse_html_positive_int(cell.get("colspan"), default=1, maximum=100)
                    raw_rs = _parse_html_nonneg_int(cell.get("rowspan"), default=1, maximum=sec_remaining)
                    cell.attrib.pop("rowspan", None)
                    if col >= _MAX_STAGE1_TABLE_COLS:
                        overflow_cells.append(cell)
                        continue
                    eff_colspan = min(colspan, _MAX_STAGE1_TABLE_COLS - col)
                    if eff_colspan > 1:
                        cell.set("colspan", str(eff_colspan))
                    else:
                        cell.attrib.pop("colspan", None)
                    rowspan = sec_remaining if raw_rs == 0 else raw_rs
                    if rowspan > 1:
                        for c in range(col, min(col + eff_colspan, _MAX_STAGE1_TABLE_COLS)):
                            occupied[c] = max(occupied.get(c, 0), rowspan)
                    col += eff_colspan
                    last_kept_cell = cell
                if occupied:
                    max_target = min(max(occupied) + 1, _MAX_STAGE1_TABLE_COLS)
                    while col < max_target:
                        filler = lxml.html.Element(pad_tag)
                        tr.append(filler)
                        if last_kept_cell is None:
                            last_kept_cell = filler
                        col += 1
                if overflow_cells and last_kept_cell is not None:
                    overflow_set = set(overflow_cells)
                    pending_tr_tails: list[str] = []
                    prev_kept_tr: lxml.html.HtmlElement | None = None
                    for child in list(tr):
                        if child in overflow_set:
                            if child.tail:
                                pending_tr_tails.append(child.tail)
                                child.tail = None
                            tr.remove(child)
                        else:
                            if pending_tr_tails:
                                extra_tr = "".join(pending_tr_tails)
                                if prev_kept_tr is not None:
                                    prev_kept_tr.tail = (prev_kept_tr.tail or "") + extra_tr
                                else:
                                    tr.text = (tr.text or "") + extra_tr
                                pending_tr_tails.clear()
                            prev_kept_tr = child
                    if pending_tr_tails:
                        extra_tr = "".join(pending_tr_tails)
                        if prev_kept_tr is not None:
                            prev_kept_tr.tail = (prev_kept_tr.tail or "") + extra_tr
                        else:
                            tr.text = (tr.text or "") + extra_tr

                    kept_children = list(last_kept_cell)
                    last_kept_child: lxml.html.HtmlElement | None = kept_children[-1] if kept_children else None
                    pending_text: list[str] = []
                    for ocell in overflow_cells:
                        pending_text.append(" ")
                        if ocell.text:
                            pending_text.append(ocell.text)
                        ochildren = list(ocell)
                        if ochildren:
                            extra = "".join(pending_text)
                            pending_text.clear()
                            if extra:
                                if last_kept_child is not None:
                                    last_kept_child.tail = (last_kept_child.tail or "") + extra
                                else:
                                    last_kept_cell.text = (last_kept_cell.text or "") + extra
                            last_kept_cell.extend(ochildren)
                            last_kept_child = ochildren[-1]
                    if pending_text:
                        extra = "".join(pending_text)
                        if last_kept_child is not None:
                            last_kept_child.tail = (last_kept_child.tail or "") + extra
                        else:
                            last_kept_cell.text = (last_kept_cell.text or "") + extra
                expired = [c for c, rem in occupied.items() if rem <= 1]
                for c in expired:
                    del occupied[c]
                for c in occupied:
                    occupied[c] -= 1


def _collect_inline_events(target: lxml.html.HtmlElement) -> list[tuple[str, Any, str, str]]:
    events: list[tuple[str, Any, str, str]] = []
    estk: list[tuple[lxml.html.HtmlElement, int]] = [(target, 0)]
    while estk:
        cur, stage = estk.pop()
        if stage == 1:
            if isinstance(cur.tag, str) and cur.tag.lower() in _FLANKING_DELIMITER_TAGS:
                events.append(("delim", cur, "", ""))
            if cur.tail:
                events.append(("text", cur, "tail", cur.tail))
            continue
        if not isinstance(cur.tag, str):
            if cur.tail:
                events.append(("text", cur, "tail", cur.tail))
            continue
        ctag = cur.tag.lower()
        if cur is not target and ctag in _STAGE1_DROPPED_TAGS:
            if cur.tail:
                events.append(("text", cur, "tail", cur.tail))
            continue
        if cur is not target and (ctag == "pre" or ctag in _INLINE_CODE_TAGS):
            events.append(("code", cur, "", ""))
            if cur.tail:
                events.append(("text", cur, "tail", cur.tail))
            continue
        if cur is not target and ctag == "br":
            events.append(("br", cur, "", ""))
            if cur.tail:
                events.append(("text", cur, "tail", cur.tail))
            continue
        if cur is not target and ctag in _FLANKING_DELIMITER_TAGS:
            events.append(("delim", cur, "", ""))
        if cur.text:
            events.append(("text", cur, "text", cur.text))
        children = list(cur)
        if cur is not target:
            estk.append((cur, 1))
        if children:
            estk.extend((ch, 0) for ch in reversed(children))
    return events


_RAW_NEWLINE_RE = re.compile(r"[\r\n]+")
_STAGE1_CELL_LIST_TAGS: frozenset[str] = frozenset({"ul", "ol", "dl", "li", "dt", "dd"})


def _flatten_stage1_table_cell_lists(dom: lxml.html.HtmlElement) -> None:
    """Promote list tags inside Stage 1 table cells to ``<span>`` with boundary spaces in O(N)."""
    cell_roots: set[Any] = set()
    padded_before: set[Any] = set()
    padded_after: set[Any] = set()
    stack: list[tuple[lxml.html.HtmlElement, bool]] = [(dom, False)]
    while stack:
        node, in_cell = stack.pop()
        if not isinstance(node.tag, str):
            continue
        tag = node.tag.lower()
        if tag == "pre" or tag in _INLINE_CODE_TAGS:
            continue
        if tag in ("td", "th"):
            cell_roots.add(node)
        if in_cell and tag in _STAGE1_CELL_LIST_TAGS:
            node.tag = "span"
            node.attrib.clear()
            cur: lxml.html.HtmlElement | None = node
            while cur is not None and cur not in cell_roots and cur not in padded_before:
                padded_before.add(cur)
                prev = cur.getprevious()
                if prev is not None:
                    if not prev.tail or not _strip_invisible_chars(prev.tail) or not prev.tail[-1].isspace():
                        prev.tail = (prev.tail or "") + " "
                    break
                parent = cur.getparent()
                if parent is None:
                    break
                if parent.text and _strip_invisible_chars(parent.text):
                    if not parent.text[-1].isspace():
                        parent.text = parent.text + " "
                    break
                cur = parent
            cur = node
            while cur is not None and cur not in cell_roots and cur not in padded_after:
                padded_after.add(cur)
                if cur.tail and _strip_invisible_chars(cur.tail):
                    if not cur.tail[0].isspace():
                        cur.tail = " " + cur.tail
                    break
                if cur.getnext() is not None:
                    cur.tail = " " + (cur.tail or "")
                    break
                cur = cur.getparent()
        child_in_cell = in_cell or tag in ("td", "th")
        children = list(node)
        if children:
            stack.extend((child, child_in_cell) for child in reversed(children))


def _sanitize_stage1_anchor_contents(dom: lxml.html.HtmlElement) -> None:
    """Guard block-interrupting ``<br>`` and normalize raw newlines inside Stage 1 links in O(N)."""
    br_targets: list[lxml.html.HtmlElement] = []
    stack: list[tuple[lxml.html.HtmlElement, bool]] = [(dom, False)]
    while stack:
        node, in_br_target = stack.pop()
        if not isinstance(node.tag, str):
            continue
        tag = node.tag.lower()
        if tag == "pre" or tag in _INLINE_CODE_TAGS:
            continue
        is_href_a = tag == "a" and bool((node.get("href") or "").strip(" \t\r\n\f"))
        next_in_br = in_br_target
        if not in_br_target and (is_href_a or tag in _FLANKING_DELIMITER_TAGS):
            br_targets.append(node)
            next_in_br = True
        children = list(node)
        if children:
            stack.extend((child, next_in_br) for child in reversed(children))

    br_mutations: dict[lxml.html.HtmlElement, str | None] = {}
    for target in br_targets:
        events = _collect_inline_events(target)
        for idx_e, (kind, ev_node, attr, txt) in enumerate(events):
            if kind == "text" and ("\n" in txt or "\r" in txt):
                norm = _RAW_NEWLINE_RE.sub(" ", txt)
                setattr(ev_node, attr, norm)
                events[idx_e] = (kind, ev_node, attr, norm)
        next_is_br = False
        next_line = ""
        for kind, ev_node, _attr, txt in reversed(events):
            if kind == "delim":
                continue
            if kind == "code":
                next_line = ("x" + next_line)[:128]
                next_is_br = False
            elif kind == "text":
                vis = _strip_invisible_chars(txt)
                if not vis:
                    continue
                nl_pos = -1
                for idx_c, ch_c in enumerate(vis):
                    if ch_c in "\r\n":
                        nl_pos = idx_c
                        break
                if nl_pos != -1:
                    before_nl = vis[:nl_pos]
                    next_line = before_nl[:128]
                    next_is_br = not before_nl.strip(" \t")
                else:
                    next_line = (vis + next_line)[:128]
                    if vis.strip(" \t"):
                        next_is_br = False
            elif kind == "br":
                if ev_node not in br_mutations and (
                    (next_is_br and not next_line.strip(" \t"))
                    or _line_starts_md_block_interrupt(next_line)
                    or _line_starts_md_block_interrupt(next_line.lstrip(" \t"))
                ):
                    br_mutations[ev_node] = "" if (ev_node.tail and ev_node.tail[0] == " ") else " "
                next_line = ""
                next_is_br = True

    _apply_element_mutations(br_mutations)


def _escape_stage1_anchor_trailing_bs(dom: lxml.html.HtmlElement) -> None:
    """Double trailing backslashes directly before ``]`` in Stage 1 href anchors in O(N)."""
    href_a_targets: list[lxml.html.HtmlElement] = []
    stack: list[tuple[lxml.html.HtmlElement, bool]] = [(dom, False)]
    while stack:
        node, in_href_a = stack.pop()
        if not isinstance(node.tag, str):
            continue
        tag = node.tag.lower()
        if tag == "pre" or tag in _INLINE_CODE_TAGS:
            continue
        is_href_a = tag == "a" and bool((node.get("href") or "").strip(" \t\r\n\f"))
        next_in_a = in_href_a
        if not in_href_a and is_href_a:
            href_a_targets.append(node)
            next_in_a = True
        children = list(node)
        if children:
            stack.extend((child, next_in_a) for child in reversed(children))

    for target in href_a_targets:
        events = _collect_inline_events(target)
        last_bs_ref: tuple[Any, str, int] | None = None
        total_bs = 0
        for kind, ev_node, attr, txt in reversed(events):
            if kind in ("code", "delim"):
                break
            if kind == "br":
                if last_bs_ref is not None:
                    break
                continue
            pos = len(txt) - 1
            if last_bs_ref is None:
                while pos >= 0 and (txt[pos].isspace() or not _strip_invisible_chars(txt[pos])):
                    pos -= 1
                if pos < 0:
                    continue
                if txt[pos] != "\\":
                    break
                last_bs_ref = (ev_node, attr, pos)
            done = False
            while pos >= 0:
                if not _strip_invisible_chars(txt[pos]):
                    pos -= 1
                    continue
                if txt[pos] == "\\":
                    total_bs += 1
                    pos -= 1
                else:
                    done = True
                    break
            if done:
                break
        if last_bs_ref is not None and total_bs > 0:
            ref_node, ref_attr, ref_pos = last_bs_ref
            raw_val = getattr(ref_node, ref_attr)
            setattr(
                ref_node,
                ref_attr,
                raw_val[: ref_pos + 1] + ("\\" * total_bs) + raw_val[ref_pos + 1 :],
            )


def _find_videos_with_safe_src(root: lxml.html.HtmlElement) -> frozenset[Any]:
    """Return ``<video>`` elements with non-empty ``src`` or descendant ``<source src>`` in O(N)."""
    has_src: set[Any] = set()
    unmarked_videos: list[lxml.html.HtmlElement] = []
    stack: list[tuple[lxml.html.HtmlElement, int, bool]] = [(root, 0, False)]
    while stack:
        node, stage, in_md_inline = stack.pop()
        if stage == 1:
            if unmarked_videos and unmarked_videos[-1] is node:
                unmarked_videos.pop()
            continue
        if not isinstance(node.tag, str):
            continue
        tag = node.tag.lower()
        if not in_md_inline:
            if tag == "video":
                if (node.get("src") or "").strip(" \t\r\n\f"):
                    has_src.add(node)
                else:
                    unmarked_videos.append(node)
                    stack.append((node, 1, False))
            elif tag == "source" and unmarked_videos and (node.get("src") or "").strip(" \t\r\n\f"):
                has_src.update(unmarked_videos)
                unmarked_videos.clear()
        child_in_inline = in_md_inline or tag in _MD_INLINE_ONLY_PARENTS
        children = list(node)
        if children:
            stack.extend((child, 0, child_in_inline) for child in reversed(children))
    return frozenset(has_src)


def _has_visible_inner_dom(
    el: lxml.html.HtmlElement,
    cache: dict[Any, bool],
    *,
    stage2: bool,
    dropped_tags: frozenset[str],
    empty_cache: dict[Any, bool],
    no_output_cache: dict[Any, int],
    videos_with_media: frozenset[Any],
    suppressed_imgs: frozenset[Any],
) -> bool:
    """Return True iteratively (memoized O(N)) if ``el`` emits any visible inline interior."""
    stack_vi: list[tuple[lxml.html.HtmlElement, int]] = [(el, 0)]
    while stack_vi:
        cur, st = stack_vi.pop()
        if cur in cache:
            continue
        if not isinstance(cur.tag, str):
            cache[cur] = False
            continue
        ctag = cur.tag.lower()
        if cur is not el and (
            ctag in ("source", "track", "wbr")
            or _is_empty_transparent(cur, empty_cache)
            or _produces_no_inline_output(
                cur,
                no_output_cache,
                dropped_tags=dropped_tags,
                pre_ancestors=frozenset(),
                videos_with_media=videos_with_media,
                suppressed_imgs=suppressed_imgs,
            )
        ):
            cache[cur] = False
            continue
        if cur is not el and (
            ctag in ("pre", "br")
            or (
                ctag == "img"
                and (
                    (stage2 and cur not in suppressed_imgs)
                    or bool(_strip_invisible_chars(cur.get("alt") or ""))
                )
            )
        ):
            cache[cur] = True
            continue
        if _has_visible_text(cur.text):
            cache[cur] = True
            continue
        cur_children = list(cur)
        if not cur_children:
            cache[cur] = False
            continue
        if st == 0:
            stack_vi.append((cur, 1))
            for ch in reversed(cur_children):
                if ch not in cache:
                    stack_vi.append((ch, 0))
            continue
        cache[cur] = any(cache.get(ch, False) or _has_visible_text(ch.tail) for ch in cur_children)
    return cache.get(el, False)


_STAGE1_TRAF_BS_SPECIALS: frozenset[str] = frozenset("*_`~[]<")


def _escape_bangs_before_links_in_dom(
    root: lxml.html.HtmlElement,
    *,
    stage2: bool,
    base_url: str,
    resolve_fragments: bool = False,
    videos_with_media: frozenset[Any] = frozenset(),
    suppressed_imgs: frozenset[Any] = frozenset(),
    math_guard: str = "",
) -> None:
    """Escape literal ``!`` and CommonMark §2.4 backslashes across inline nodes in O(N)."""
    videos_with_src = _find_videos_with_safe_src(root) if stage2 else frozenset()
    dropped_tags: frozenset[str] = frozenset() if stage2 else _STAGE1_DROPPED_TAGS
    bang_barriers = _STAGE2_BANG_BARRIER_TAGS if stage2 else _STAGE1_BANG_BARRIER_TAGS
    empty_cache: dict[Any, bool] = {}
    no_output_cache: dict[Any, int] = {}
    ws_start_cache: dict[Any, int] = {}
    vis_inner_cache: dict[Any, bool] = {}
    bang_ref: tuple[lxml.html.HtmlElement, str, int] | None = None
    bang_bs = 0
    trailing_bs = 0
    bs_ref: tuple[lxml.html.HtmlElement, str, int] | None = None
    nonws_trailing_bs = 0
    nonws_bs_ref: tuple[lxml.html.HtmlElement, str, int] | None = None
    nonws_had_ws = False

    def _double_trailing_bs() -> None:
        if trailing_bs > 0 and bs_ref is not None:
            ref_node, ref_attr, idx = bs_ref
            val = getattr(ref_node, ref_attr)
            setattr(ref_node, ref_attr, val[: idx + 1] + ("\\" * trailing_bs) + val[idx + 1 :])

    def _double_nonws_trailing_bs() -> None:
        if nonws_trailing_bs > 0 and nonws_bs_ref is not None:
            ref_node, ref_attr, idx = nonws_bs_ref
            val = getattr(ref_node, ref_attr)
            setattr(ref_node, ref_attr, val[: idx + 1] + ("\\" * nonws_trailing_bs) + val[idx + 1 :])

    def _flush_bang_bs() -> None:
        if bang_ref is not None and bang_bs > 0:
            ref_node, ref_attr, idx = bang_ref
            val = getattr(ref_node, ref_attr)
            setattr(ref_node, ref_attr, val[:idx] + ("\\" * bang_bs) + val[idx:])

    def _clear(*, flush_multi: bool = True, flush_bang: bool = True) -> None:
        nonlocal bang_ref, bang_bs, trailing_bs, bs_ref, nonws_trailing_bs, nonws_bs_ref, nonws_had_ws
        if flush_bang:
            _flush_bang_bs()
        if flush_multi and nonws_trailing_bs >= 2:
            _double_nonws_trailing_bs()
        bang_ref = None
        bang_bs = 0
        trailing_bs = 0
        bs_ref = None
        nonws_trailing_bs = 0
        nonws_bs_ref = None
        nonws_had_ws = False

    def _text_first_vis(raw: str | None) -> int:
        if not raw:
            return 0
        cleaned = _strip_invisible_chars(raw)
        if not cleaned:
            return 0
        return 1 if cleaned[0].isspace() else 2

    def _starts_with_visible_ws(el: lxml.html.HtmlElement) -> bool:
        stack_ws: list[tuple[lxml.html.HtmlElement, int]] = [(el, 0)]
        while stack_ws:
            cur, st = stack_ws.pop()
            if cur in ws_start_cache:
                continue
            if not isinstance(cur.tag, str):
                ws_start_cache[cur] = 0
                continue
            ctag = cur.tag.lower()
            if cur is not el and (
                ctag == "wbr"
                or _is_empty_transparent(cur, empty_cache)
                or _produces_no_inline_output(
                    cur,
                    no_output_cache,
                    dropped_tags=dropped_tags,
                    pre_ancestors=frozenset(),
                    videos_with_media=videos_with_media,
                    suppressed_imgs=suppressed_imgs,
                )
            ):
                ws_start_cache[cur] = 0
                continue
            if ctag == "br":
                ws_start_cache[cur] = 1
                continue
            if ctag == "pre":
                ws_start_cache[cur] = 2
                continue
            if ctag == "img":
                if not stage2:
                    ws_start_cache[cur] = 0
                elif cur in suppressed_imgs:
                    ws_start_cache[cur] = _text_first_vis(cur.get("alt"))
                else:
                    ws_start_cache[cur] = 2
                continue
            if stage2 and ctag == "video" and cur in videos_with_media and cur not in suppressed_imgs:
                ws_start_cache[cur] = 2
                continue
            head_kind = _text_first_vis(cur.text)
            if head_kind:
                ws_start_cache[cur] = head_kind
                continue
            cur_children = list(cur)
            if not cur_children:
                ws_start_cache[cur] = 0
                continue
            if st == 0:
                stack_ws.append((cur, 1))
                for ch in reversed(cur_children):
                    if ch not in ws_start_cache:
                        stack_ws.append((ch, 0))
                continue
            res = 0
            for ch in cur_children:
                ck = ws_start_cache.get(ch, 0)
                if ck:
                    res = ck
                    break
                tk = _text_first_vis(ch.tail)
                if tk:
                    res = tk
                    break
            ws_start_cache[cur] = res
        return ws_start_cache.get(el, 0) == 1

    def _has_visible_inner(el: lxml.html.HtmlElement) -> bool:
        return _has_visible_inner_dom(
            el,
            vis_inner_cache,
            stage2=stage2,
            dropped_tags=dropped_tags,
            empty_cache=empty_cache,
            no_output_cache=no_output_cache,
            videos_with_media=videos_with_media,
            suppressed_imgs=suppressed_imgs,
        )

    def _find_next_vis(s: str, start: int) -> int:
        n = len(s)
        p = start
        while p < n and not _strip_invisible_chars(s[p]):
            p += 1
        return p if p < n else -1

    def _escape_interior_bs(
        s: str,
        scan_start: int,
        *,
        in_av: bool,
    ) -> str:
        n = len(s)
        last_nonws = n - 1
        while last_nonws >= scan_start:
            c_clean = _strip_invisible_chars(s[last_nonws])
            if not c_clean or c_clean.isspace():
                last_nonws -= 1
            else:
                break
        if last_nonws < scan_start:
            return s
        has_trailing_ws = last_nonws + 1 < n and any(
            ch.isspace() for ch in _strip_invisible_chars(s[last_nonws + 1 :])
        )
        out: list[str] = []
        i = scan_start
        changed = False
        prefix_kept = s[:scan_start]
        while i <= last_nonws:
            bs_pos = s.find("\\", i, last_nonws + 1)
            if bs_pos == -1:
                break
            if bs_pos > i:
                out.append(s[i:bs_pos])
            e = bs_pos
            k = 0
            while e <= last_nonws:
                if s[e] == "\\":
                    k += 1
                    e += 1
                elif not _strip_invisible_chars(s[e]):
                    e += 1
                else:
                    break
            nxt_pos = _find_next_vis(s, e)
            if nxt_pos == -1 or nxt_pos > last_nonws:
                out.append(s[bs_pos:])
                i = n
                break
            nxt = s[nxt_pos]
            if nxt == "!" and nxt_pos == last_nonws and not has_trailing_ws:
                out.append(s[bs_pos:])
                i = n
                break
            if nxt in _CM_ASCII_PUNCT:
                if not stage2:
                    if nxt not in _STAGE1_TRAF_BS_SPECIALS:
                        out.append("\\" * k)
                        out.append(s[bs_pos:e])
                        if math_guard and nxt in "()":
                            out.append(math_guard)
                        changed = True
                        i = e
                    elif math_guard and nxt == "[":
                        out.append("\\" * k)
                        out.append(s[bs_pos:e])
                        out.append(math_guard)
                        changed = True
                        i = e
                    else:
                        out.append(s[bs_pos:e])
                        i = e
                elif nxt in "<`[]":
                    out.append(s[bs_pos:e])
                    i = e
                else:
                    out.append("\\" * k)
                    out.append(s[bs_pos:e])
                    changed = True
                    i = e
            elif k >= 2:
                out.append("\\" * k)
                out.append(s[bs_pos:e])
                changed = True
                i = e
            else:
                out.append(s[bs_pos:e])
                i = e
        if not changed:
            return s
        if i < n:
            out.append(s[i:])
        return prefix_kept + "".join(out)

    def _consume_text(
        owner: lxml.html.HtmlElement,
        attr: str,
        raw: str | None,
        *,
        in_av: bool,
    ) -> None:
        nonlocal bang_ref, bang_bs, trailing_bs, bs_ref, nonws_trailing_bs, nonws_bs_ref, nonws_had_ws
        if not raw:
            return
        n = len(raw)
        first_idx = _find_next_vis(raw, 0)
        if first_idx == -1:
            return
        first_nonws = first_idx
        while first_nonws < n:
            c_clean = _strip_invisible_chars(raw[first_nonws])
            if not c_clean or c_clean.isspace():
                first_nonws += 1
            else:
                break
        if first_nonws >= n:
            _flush_bang_bs()
            bang_ref = None
            bang_bs = 0
            trailing_bs = 0
            bs_ref = None
            nonws_had_ws = True
            return

        scan_start = 0
        mutated = raw
        if first_nonws > first_idx:
            _flush_bang_bs()
            if nonws_trailing_bs >= 2:
                _double_nonws_trailing_bs()
            bang_ref = None
            bang_bs = 0
            trailing_bs = 0
            bs_ref = None
            nonws_trailing_bs = 0
            nonws_bs_ref = None
            nonws_had_ws = False
        else:
            first_ch = raw[first_idx]
            if first_ch == "\\":
                _flush_bang_bs()
                bang_ref = None
                bang_bs = 0
                e = first_idx
                lead_bs = 0
                last_lead_bs = first_idx
                while e < n:
                    if raw[e] == "\\":
                        lead_bs += 1
                        last_lead_bs = e
                        e += 1
                    elif not _strip_invisible_chars(raw[e]):
                        e += 1
                    else:
                        break
                after_pos = _find_next_vis(raw, e)
                if after_pos == -1:
                    if nonws_had_ws and nonws_trailing_bs >= 2:
                        _double_nonws_trailing_bs()
                    trailing_bs = trailing_bs + lead_bs
                    bs_ref = (owner, attr, last_lead_bs)
                    nonws_trailing_bs = (
                        (nonws_trailing_bs + lead_bs) if not nonws_had_ws else lead_bs
                    )
                    nonws_bs_ref = (owner, attr, last_lead_bs)
                    nonws_had_ws = False
                    return
                next_nonws = after_pos
                while next_nonws < n:
                    c_clean = _strip_invisible_chars(raw[next_nonws])
                    if not c_clean or c_clean.isspace():
                        next_nonws += 1
                    else:
                        break
                if next_nonws >= n:
                    if nonws_had_ws and nonws_trailing_bs >= 2:
                        _double_nonws_trailing_bs()
                    nonws_trailing_bs = (
                        (nonws_trailing_bs + lead_bs) if not nonws_had_ws else lead_bs
                    )
                    nonws_bs_ref = (owner, attr, last_lead_bs)
                    nonws_had_ws = True
                    trailing_bs = 0
                    bs_ref = None
                    return
                if trailing_bs > 0:
                    after_ch = raw[after_pos]
                    last_nonws_idx = n - 1
                    while last_nonws_idx >= after_pos:
                        c_clean = _strip_invisible_chars(raw[last_nonws_idx])
                        if not c_clean or c_clean.isspace():
                            last_nonws_idx -= 1
                        else:
                            break
                    has_tws = last_nonws_idx + 1 < n and any(
                        ch.isspace() for ch in _strip_invisible_chars(raw[last_nonws_idx + 1 :])
                    )
                    if after_ch == "!" and after_pos == last_nonws_idx and not has_tws:
                        bang_ref = (owner, attr, after_pos)
                        bang_bs = lead_bs + trailing_bs
                        trailing_bs = 0
                        bs_ref = None
                        nonws_trailing_bs = 0
                        nonws_bs_ref = None
                        nonws_had_ws = False
                        return
                    if after_ch in _CM_ASCII_PUNCT:
                        if not stage2:
                            if after_ch not in _STAGE1_TRAF_BS_SPECIALS:
                                _double_trailing_bs()
                                guard = math_guard if after_ch in "()" else ""
                                mutated = (
                                    raw[:first_idx]
                                    + ("\\" * lead_bs)
                                    + raw[first_idx:after_pos]
                                    + guard
                                    + raw[after_pos:]
                                )
                                scan_start = after_pos + lead_bs + len(guard)
                            elif math_guard and after_ch == "[":
                                _double_trailing_bs()
                                mutated = (
                                    raw[:first_idx]
                                    + ("\\" * lead_bs)
                                    + raw[first_idx:after_pos]
                                    + math_guard
                                    + raw[after_pos:]
                                )
                                scan_start = after_pos + lead_bs + len(math_guard)
                            else:
                                scan_start = after_pos
                        elif after_ch in "<`[]":
                            scan_start = after_pos
                        else:
                            _double_trailing_bs()
                            mutated = raw[:first_idx] + ("\\" * lead_bs) + raw[first_idx:]
                            scan_start = after_pos + lead_bs
                    elif trailing_bs + lead_bs >= 2:
                        _double_trailing_bs()
                        mutated = raw[:first_idx] + ("\\" * lead_bs) + raw[first_idx:]
                        scan_start = after_pos + lead_bs
                    else:
                        scan_start = after_pos
                    trailing_bs = 0
                    bs_ref = None
                    nonws_trailing_bs = 0
                    nonws_bs_ref = None
                    nonws_had_ws = False
                else:
                    if nonws_trailing_bs >= 2:
                        _double_nonws_trailing_bs()
                    nonws_trailing_bs = 0
                    nonws_bs_ref = None
                    nonws_had_ws = False
                    scan_start = first_idx
            else:
                _flush_bang_bs()
                bang_ref = None
                bang_bs = 0
                if trailing_bs > 0:
                    has_vis_after = _find_next_vis(raw, first_idx + 1) != -1
                    if first_ch == "!" and not has_vis_after:
                        bang_ref = (owner, attr, first_idx)
                        bang_bs = trailing_bs
                        trailing_bs = 0
                        bs_ref = None
                        nonws_trailing_bs = 0
                        nonws_bs_ref = None
                        nonws_had_ws = False
                        return
                    if first_ch in _CM_ASCII_PUNCT:
                        if not stage2:
                            if first_ch not in _STAGE1_TRAF_BS_SPECIALS:
                                _double_trailing_bs()
                                if math_guard and first_ch in "()":
                                    mutated = raw[:first_idx] + math_guard + raw[first_idx:]
                                    scan_start = first_idx + len(math_guard)
                            elif math_guard and first_ch == "[":
                                _double_trailing_bs()
                                mutated = raw[:first_idx] + math_guard + raw[first_idx:]
                                scan_start = first_idx + len(math_guard)
                        elif first_ch in "<`[]":
                            pass
                        else:
                            _double_trailing_bs()
                    elif trailing_bs >= 2:
                        _double_trailing_bs()
                elif nonws_trailing_bs >= 2:
                    _double_nonws_trailing_bs()
                trailing_bs = 0
                bs_ref = None
                nonws_trailing_bs = 0
                nonws_bs_ref = None
                nonws_had_ws = False

        mutated = _escape_interior_bs(mutated, scan_start, in_av=in_av)
        if mutated != raw:
            setattr(owner, attr, mutated)
            raw = mutated

        npos = len(raw) - 1
        while npos >= 0:
            ch_cleaned = _strip_invisible_chars(raw[npos])
            if not ch_cleaned or ch_cleaned.isspace():
                npos -= 1
            else:
                break
        if npos < 0:
            if any(ch.isspace() for ch in _strip_invisible_chars(raw)):
                nonws_had_ws = True
        elif raw[npos] == "\\":
            nbs = 0
            p = npos
            while p >= 0:
                ch_cleaned = _strip_invisible_chars(raw[p])
                if not ch_cleaned:
                    p -= 1
                    continue
                if raw[p] == "\\":
                    nbs += 1
                    p -= 1
                else:
                    break
            nonws_trailing_bs = nbs
            nonws_bs_ref = (owner, attr, npos)
            nonws_had_ws = any(ch.isspace() for ch in _strip_invisible_chars(raw[npos + 1 :]))
        else:
            nonws_trailing_bs = 0
            nonws_bs_ref = None
            nonws_had_ws = False
        pos = len(raw) - 1
        while pos >= 0 and not _strip_invisible_chars(raw[pos]):
            pos -= 1
        if pos < 0:
            return
        last_ch = raw[pos]
        if last_ch == "!":
            idx = pos
            bs = 0
            p = pos - 1
            while p >= 0:
                if not _strip_invisible_chars(raw[p]):
                    p -= 1
                    continue
                if raw[p] == "\\":
                    bs += 1
                    p -= 1
                else:
                    break
            bang_ref = (owner, attr, idx)
            bang_bs = bs
            trailing_bs = 0
            bs_ref = None
            return
        if last_ch == "\\":
            bs = 0
            p = pos
            while p >= 0:
                if not _strip_invisible_chars(raw[p]):
                    p -= 1
                    continue
                if raw[p] == "\\":
                    bs += 1
                    p -= 1
                else:
                    break
            trailing_bs = bs
            bs_ref = (owner, attr, pos)
            bang_ref = None
            bang_bs = 0
            return
        trailing_bs = 0
        bs_ref = None
        bang_ref = None
        bang_bs = 0

    def _visit_tail(node: Any, *, in_av: bool) -> None:
        _consume_text(node, "tail", node.tail, in_av=in_av)

    stack: list[tuple[lxml.html.HtmlElement, int, bool, bool, bool, bool, bool]] = [
        (root, 0, False, False, False, False, False)
    ]
    while stack:
        node, stage, is_barrier, is_closing_delim, close_link_or_video, in_href_a, in_video_link = (
            stack.pop()
        )
        in_av = in_href_a or in_video_link
        if stage == 1:
            if is_closing_delim and nonws_trailing_bs > 0:
                _double_nonws_trailing_bs()
                _clear(flush_multi=False)
            elif close_link_or_video:
                _clear(flush_multi=False)
            elif is_barrier:
                _clear(flush_multi=True)
            _visit_tail(node, in_av=in_av)
            continue
        if not isinstance(node.tag, str):
            _visit_tail(node, in_av=in_av)
            continue
        tag = node.tag.lower()
        if node is not root and (
            tag == "wbr"
            or _is_empty_transparent(node, empty_cache)
            or _produces_no_inline_output(
                node,
                no_output_cache,
                dropped_tags=dropped_tags,
                pre_ancestors=frozenset(),
                videos_with_media=videos_with_media,
                suppressed_imgs=suppressed_imgs,
            )
        ):
            _visit_tail(node, in_av=in_av)
            continue
        if tag == "pre":
            _clear(flush_multi=True)
            _visit_tail(node, in_av=in_av)
            continue
        if tag in _INLINE_CODE_TAGS:
            if trailing_bs > 0 and not _starts_with_visible_ws(node):
                _double_trailing_bs()
                _clear(flush_multi=False)
            else:
                _clear(flush_multi=True)
            _visit_tail(node, in_av=in_av)
            continue
        if stage2 and tag == "img":
            if node not in suppressed_imgs or _has_visible_text(node.get("alt")):
                if trailing_bs > 0:
                    _double_trailing_bs()
                    _clear(flush_multi=False)
                else:
                    _clear(flush_multi=True)
            _visit_tail(node, in_av=in_av)
            continue
        href_attr = node.get("href") if tag == "a" else None
        is_href_a = (
            href_attr is not None
            and _resolve_and_check_url(
                href_attr, base_url, resolve_fragments=resolve_fragments, allow_empty=True
            )
            is not None
        )
        if is_href_a:
            if bang_ref is not None:
                if not _starts_with_visible_ws(node):
                    ref_node, ref_attr, idx = bang_ref
                    val = getattr(ref_node, ref_attr)
                    setattr(ref_node, ref_attr, val[:idx] + ("\\" * (bang_bs + 1)) + val[idx:])
                    _clear(flush_multi=False, flush_bang=False)
                else:
                    _clear(flush_multi=True)
            elif trailing_bs > 0 and not _starts_with_visible_ws(node):
                _double_trailing_bs()
                _clear(flush_multi=False)
            else:
                _clear(flush_multi=True)
            if node is not root:
                stack.append((node, 1, True, False, True, in_href_a, in_video_link))
            _consume_text(node, "text", node.text, in_av=True)
            children = list(node)
            if children:
                stack.extend(
                    (child, 0, False, False, False, True, in_video_link)
                    for child in reversed(children)
                )
            continue
        if stage2 and tag == "video" and node in videos_with_media and node not in suppressed_imgs:
            has_poster = bool((node.get("poster") or "").strip(" \t\r\n\f"))
            has_src = node in videos_with_src
            if in_video_link:
                stack.append((node, 1, False, False, False, in_href_a, in_video_link))
                _consume_text(node, "text", node.text, in_av=True)
                children = list(node)
                if children:
                    stack.extend(
                        (child, 0, False, False, False, in_href_a, in_video_link)
                        for child in reversed(children)
                    )
                continue
            if in_href_a:
                if has_poster:
                    if trailing_bs > 0:
                        _double_trailing_bs()
                        _clear(flush_multi=False)
                    else:
                        _clear(flush_multi=True)
                    stack.append((node, 1, True, False, True, in_href_a, in_video_link))
                    _consume_text(node, "text", node.text, in_av=True)
                    children = list(node)
                    if children:
                        stack.extend(
                            (child, 0, False, False, False, True, True)
                            for child in reversed(children)
                        )
                    continue
                if has_src and _has_visible_inner(node):
                    stack.append((node, 1, False, False, False, in_href_a, in_video_link))
                    _consume_text(node, "text", node.text, in_av=True)
                    children = list(node)
                    if children:
                        stack.extend(
                            (child, 0, False, False, False, True, False)
                            for child in reversed(children)
                        )
                    continue
                if has_src:
                    if trailing_bs > 0:
                        _double_trailing_bs()
                        _clear(flush_multi=False)
                    else:
                        _clear(flush_multi=True)
                else:
                    _clear(flush_multi=True)
                _visit_tail(node, in_av=in_av)
                continue
            if has_src:
                if bang_ref is not None:
                    ref_node, ref_attr, idx = bang_ref
                    val = getattr(ref_node, ref_attr)
                    setattr(ref_node, ref_attr, val[:idx] + ("\\" * (bang_bs + 1)) + val[idx:])
                    _clear(flush_multi=False, flush_bang=False)
                elif trailing_bs > 0:
                    _double_trailing_bs()
                    _clear(flush_multi=False)
                else:
                    _clear(flush_multi=True)
            elif trailing_bs > 0:
                _double_trailing_bs()
                _clear(flush_multi=False)
            else:
                _clear(flush_multi=True)
            stack.append((node, 1, True, False, True, in_href_a, in_video_link))
            _consume_text(node, "text", node.text, in_av=True)
            children = list(node)
            if children:
                stack.extend(
                    (child, 0, False, False, False, in_href_a, True)
                    for child in reversed(children)
                )
            continue
        is_delim_tag = tag in _FLANKING_DELIMITER_TAGS or (stage2 and tag == "q")
        did_double_open = False
        if is_delim_tag and trailing_bs > 0 and not _starts_with_visible_ws(node):
            _double_trailing_bs()
            did_double_open = True
        if tag == "br":
            saved_nonws = (nonws_trailing_bs, nonws_bs_ref, True)
            _clear(flush_multi=False)
            nonws_trailing_bs, nonws_bs_ref, nonws_had_ws = saved_nonws
            _visit_tail(node, in_av=in_av)
            continue
        is_barrier_tag = tag in bang_barriers or tag == "img"
        if is_barrier_tag:
            _clear(flush_multi=not did_double_open)
            if node is not root:
                stack.append((node, 1, True, is_delim_tag, False, in_href_a, in_video_link))
        else:
            stack.append((node, 1, False, False, False, in_href_a, in_video_link))
        _consume_text(node, "text", node.text, in_av=in_av)
        children = list(node)
        if children:
            stack.extend(
                (child, 0, False, False, False, in_href_a, in_video_link)
                for child in reversed(children)
            )
    _clear(flush_multi=True)


def _unwrap_links_inside_media_videos(
    root: lxml.html.HtmlElement,
    videos_with_media: frozenset[Any],
) -> None:
    """Promote ``<a>`` elements descended from media-bearing ``<video>`` to ``<span>`` in O(N)."""
    if not videos_with_media:
        return
    stack: list[tuple[lxml.html.HtmlElement, bool]] = [(root, False)]
    while stack:
        node, in_media_video = stack.pop()
        if not isinstance(node.tag, str):
            continue
        tag = node.tag.lower()
        if in_media_video and tag == "a":
            node.tag = "span"
            node.attrib.pop("href", None)
        child_in_video = in_media_video or (tag == "video" and node in videos_with_media)
        children = list(node)
        if children:
            stack.extend((child, child_in_video) for child in reversed(children))


def _normalize_emphasis_in_dom(
    root: lxml.html.HtmlElement,
    *,
    videos_with_media: frozenset[Any] | None = None,
    suppressed_imgs: frozenset[Any] | None = None,
) -> None:
    """Flatten nested bold/italic tags and merge adjacent equivalent runs in O(N)."""
    stack: list[tuple[lxml.html.HtmlElement, bool, bool]] = [(root, False, False)]
    while stack:
        el, in_bold, in_italic = stack.pop()
        tag = el.tag.lower() if isinstance(el.tag, str) else ""
        if tag == "pre" or tag in _INLINE_CODE_TAGS:
            continue
        child_in_bold = in_bold
        child_in_italic = in_italic
        if tag in _BOLD_TAGS:
            if in_bold:
                el.tag = "span"
            else:
                child_in_bold = True
        elif tag in _ITALIC_TAGS:
            if in_italic:
                el.tag = "span"
            else:
                child_in_italic = True
        children = list(el)
        if children:
            stack.extend((child, child_in_bold, child_in_italic) for child in reversed(children))
    skip = frozenset({"pre"}) | _INLINE_CODE_TAGS
    _merge_adjacent_inline_runs(
        root,
        _BOLD_TAGS,
        skip_tags=skip,
        videos_with_media=videos_with_media,
        suppressed_imgs=suppressed_imgs,
    )
    _merge_adjacent_inline_runs(
        root,
        _ITALIC_TAGS,
        skip_tags=skip,
        videos_with_media=videos_with_media,
        suppressed_imgs=suppressed_imgs,
    )


def _normalize_strikethrough_in_dom(root: lxml.html.HtmlElement) -> None:
    """Flatten nested strikethrough tags and merge adjacent runs in O(N)."""
    stack: list[tuple[lxml.html.HtmlElement, bool]] = [(root, False)]
    while stack:
        el, in_strike = stack.pop()
        tag = el.tag.lower() if isinstance(el.tag, str) else ""
        if tag == "pre" or tag in _INLINE_CODE_TAGS:
            continue
        child_in_strike = in_strike
        if tag in _STRIKE_TAGS:
            if in_strike:
                el.tag = "span"
            else:
                if tag == "strike":
                    el.tag = "del"
                child_in_strike = True
        children = list(el)
        if children:
            stack.extend((child, child_in_strike) for child in reversed(children))
    _merge_adjacent_inline_runs(root, _STRIKE_TAGS, skip_tags=frozenset({"pre"}) | _INLINE_CODE_TAGS)


def _escape_trailing_tildes(text: str) -> str:
    p = len(text) - 1
    while p >= 0 and not _strip_invisible_chars(text[p]):
        p -= 1
    if p < 0 or text[p] != "~":
        return text
    tilde_indices: list[int] = []
    while p >= 0:
        ch = text[p]
        if not _strip_invisible_chars(ch):
            p -= 1
            continue
        if ch != "~":
            break
        tilde_indices.append(p)
        p -= 1
    bs = 0
    while p >= 0:
        ch = text[p]
        if not _strip_invisible_chars(ch):
            p -= 1
            continue
        if ch != "\\":
            break
        bs += 1
        p -= 1
    if bs % 2 == 1:
        tilde_indices.pop()
    if not tilde_indices:
        return text
    esc_set = set(tilde_indices)
    return "".join(f"\\{ch}" if i in esc_set else ch for i, ch in enumerate(text))


def _escape_leading_tildes_ex(text: str) -> tuple[str, bool]:
    n = len(text)
    p = 0
    while p < n and not _strip_invisible_chars(text[p]):
        p += 1
    if p >= n or text[p] != "~":
        return text, False
    out: list[str] = [text[:p]]
    while p < n:
        ch = text[p]
        if not _strip_invisible_chars(ch):
            out.append(ch)
            p += 1
            continue
        if ch != "~":
            break
        out.append("\\~")
        p += 1
    rest = p
    while rest < n and not _strip_invisible_chars(text[rest]):
        rest += 1
    out.append(text[p:])
    return "".join(out), rest >= n


_MD_ASCII_PUNCT: frozenset[str] = frozenset("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")
_FLANKING_DELIMITER_TAGS: frozenset[str] = frozenset({"del", "s", "strike", "b", "strong", "em", "i"})
_STAGE1_BANG_BARRIER_TAGS: frozenset[str] = _FLANKING_DELIMITER_TAGS | frozenset(
    {
        "p",
        "div",
        "blockquote",
        "pre",
        "ul",
        "ol",
        "li",
        "dl",
        "dt",
        "dd",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "table",
        "tr",
        "td",
        "th",
        "br",
        "hr",
    }
)
_STAGE2_BANG_BARRIER_TAGS: frozenset[str] = _FLANKING_DELIMITER_TAGS | frozenset(
    {
        "q",
        "p",
        "blockquote",
        "pre",
        "ul",
        "ol",
        "li",
        "dl",
        "dt",
        "dd",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "table",
        "tr",
        "td",
        "th",
        "br",
        "hr",
        "figcaption",
        "caption",
    }
)
_FLANKING_BLOCK_TAGS: frozenset[str] = frozenset(
    {
        "html",
        "body",
        "article",
        "main",
        "section",
        "div",
        "p",
        "li",
        "ul",
        "ol",
        "dl",
        "dt",
        "dd",
        "blockquote",
        "table",
        "thead",
        "tbody",
        "tfoot",
        "tr",
        "td",
        "th",
        "figure",
        "figcaption",
        "header",
        "footer",
        "nav",
        "aside",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "br",
        "hr",
        "pre",
    }
)


def _is_md_punct(ch: str) -> bool:
    return ch in _MD_ASCII_PUNCT or unicodedata.category(ch)[0] == "P"


def _char_md_kind(ch: str) -> str:
    if ch.isspace():
        return "ws"
    if _is_md_punct(ch):
        return "punct"
    return "word"


def _text_md_kinds(text: str | None) -> tuple[str | None, str | None]:
    if not text:
        return (None, None)
    vis = _strip_invisible_chars(text)
    if not vis:
        return (None, None)
    return (_char_md_kind(vis[0]), _char_md_kind(vis[-1]))


def _inline_figures_inside_inline_formatting(
    root: lxml.html.HtmlElement,
    *,
    stage2: bool,
    videos_with_media: frozenset[Any] | None = None,
    suppressed_imgs: frozenset[Any] | None = None,
    initial_promoted: frozenset[Any] = frozenset(),
) -> None:
    """Promote ``<figure>``/``<figcaption>`` inside inline formatting tags to ``<span>`` in O(N)."""
    if videos_with_media is None:
        videos_with_media = _find_videos_with_media(root) if stage2 else frozenset()
    if suppressed_imgs is None:
        suppressed_imgs = _find_inline_media_suppressed(root) if stage2 else frozenset()
    dropped_tags: frozenset[str] = frozenset() if stage2 else _STAGE1_DROPPED_TAGS
    inline_tags = _FLANKING_DELIMITER_TAGS | {"a"}
    ws_edges: dict[Any, tuple[bool | None, bool | None]] = {}
    promoted_blocks: set[Any] = set(initial_promoted)
    promoted_edges: dict[Any, tuple[bool, bool]] = {}

    def _text_ws_edge(text: str | None) -> tuple[bool | None, bool | None]:
        fk, lk = _text_md_kinds(text)
        return (
            None if fk is None else fk == "ws",
            None if lk is None else lk == "ws",
        )

    def _separate_promoted_blocks(parent: lxml.html.HtmlElement, children: list[Any]) -> None:
        if not any(
            child in promoted_blocks or any(promoted_edges.get(child, (False, False)))
            for child in children
        ):
            return
        n = len(children)
        before_ends_ws: list[bool | None] = [None] * n
        _p_fs, prev_ends_ws = _text_ws_edge(parent.text)
        for i, child in enumerate(children):
            before_ends_ws[i] = prev_ends_ws
            _c_fs, c_es = ws_edges.get(child, (None, None))
            if c_es is not None:
                prev_ends_ws = c_es
            _t_fs, t_es = _text_ws_edge(child.tail)
            if t_es is not None:
                prev_ends_ws = t_es

        after_starts_ws: list[bool | None] = [None] * n
        next_starts_ws: bool | None = None
        for i in range(n - 1, -1, -1):
            child = children[i]
            t_fs, _t_es = _text_ws_edge(child.tail)
            if t_fs is not None:
                next_starts_ws = t_fs
            after_starts_ws[i] = next_starts_ws
            c_fs, _c_es = ws_edges.get(child, (None, None))
            if c_fs is not None:
                next_starts_ws = c_fs

        for i, child in enumerate(children):
            c_fs, c_es = ws_edges.get(child, (None, None))
            if c_fs is None:
                continue
            starts_prom, ends_prom = promoted_edges.get(child, (False, False))
            if child in promoted_blocks:
                starts_prom = True
                ends_prom = True
            if starts_prom and before_ends_ws[i] is False and c_fs is False:
                if i > 0:
                    children[i - 1].tail = (children[i - 1].tail or "") + " "
                else:
                    parent.text = (parent.text or "") + " "
            if ends_prom and after_starts_ws[i] is False and c_es is False:
                child.tail = " " + (child.tail or "")
                j = i + 1
                while j < n:
                    before_ends_ws[j] = True
                    next_child = children[j]
                    _nf, ne = ws_edges.get(next_child, (None, None))
                    _ntf, nte = _text_ws_edge(next_child.tail)
                    if ne is not None or nte is not None:
                        break
                    j += 1
            ws_edges[child] = (c_fs, c_es)

    stack: list[tuple[lxml.html.HtmlElement, int, bool]] = [(root, 0, False)]
    while stack:
        node, stage, in_inline = stack.pop()
        if not isinstance(node.tag, str):
            ws_edges[node] = (None, None)
            continue
        tag = node.tag.lower()
        if stage == 0:
            if tag == "pre":
                ws_edges[node] = (False, False)
                continue
            if tag in _INLINE_CODE_TAGS:
                if in_inline:
                    vis = _strip_invisible_chars(node.text_content())
                    if not vis:
                        ws_edges[node] = (None, None)
                    elif vis.isspace():
                        ws_edges[node] = (True, True)
                    else:
                        ws_edges[node] = (False, False)
                continue
            if in_inline:
                if tag in ("figure", "figcaption"):
                    promoted_blocks.add(node)
                    node.tag = "span"
                    node.attrib.clear()
                    tag = "span"
                elif tag in dropped_tags:
                    ws_edges[node] = (None, None)
                    continue
                elif tag == "img":
                    if not stage2:
                        ws_edges[node] = (None, None)
                    elif node in suppressed_imgs:
                        ws_edges[node] = _text_ws_edge(node.get("alt"))
                    else:
                        has_img = bool((node.get("src") or "").strip(" \t\r\n\f")) or _has_visible_text(node.get("alt"))
                        ws_edges[node] = (False, False) if has_img else (None, None)
                    continue
                elif tag == "video" and node in videos_with_media:
                    ws_edges[node] = (False, False)
                    continue
                elif tag == "br":
                    ws_edges[node] = (True, True)
                    continue
                elif tag == "hr":
                    ws_edges[node] = (False, False)
                    continue
            child_in_inline = in_inline or tag in inline_tags
            children = list(node)
            if child_in_inline and children:
                stack.append((node, 1, in_inline))
                stack.extend((child, 0, child_in_inline) for child in reversed(children))
                continue
            if in_inline:
                ws_edges[node] = _text_ws_edge(node.text)
            elif children:
                stack.extend((child, 0, child_in_inline) for child in reversed(children))
            continue

        children = list(node)
        if in_inline:
            _separate_promoted_blocks(node, children)
            fs, es = _text_ws_edge(node.text)
            starts_prom = False
            ends_prom = False
            if node in promoted_blocks:
                starts_prom = True
                ends_prom = True
            for child in children:
                c_fs, c_es = ws_edges.get(child, (None, None))
                if c_fs is not None:
                    if fs is None:
                        fs = c_fs
                        if node not in promoted_blocks:
                            starts_prom = promoted_edges.get(child, (False, False))[0]
                    es = c_es
                    if node not in promoted_blocks:
                        ends_prom = promoted_edges.get(child, (False, False))[1]
                t_fs, t_es = _text_ws_edge(child.tail)
                if t_fs is not None:
                    if fs is None:
                        fs = t_fs
                        if node not in promoted_blocks:
                            starts_prom = False
                    es = t_es
                    if node not in promoted_blocks:
                        ends_prom = False
            ws_edges[node] = (fs, es)
            if fs is not None and (starts_prom or ends_prom):
                promoted_edges[node] = (starts_prom, ends_prom)
        else:
            _separate_promoted_blocks(node, children)


def _ensure_md_flanking_spaces_in_dom(
    root: lxml.html.HtmlElement,
    *,
    stage2: bool,
    videos_with_media: frozenset[Any] | None = None,
    suppressed_imgs: frozenset[Any] | None = None,
) -> None:
    """Insert ASCII spaces around CommonMark delimiter tags when needed for §6.2 flanking."""
    dropped_tags: frozenset[str] = frozenset() if stage2 else _STAGE1_DROPPED_TAGS
    if videos_with_media is None:
        videos_with_media = _find_videos_with_media(root) if stage2 else frozenset()
    if suppressed_imgs is None:
        suppressed_imgs = _find_inline_media_suppressed(root) if stage2 else frozenset()
    no_output_cache: dict[Any, int] = {}
    edge_kinds: dict[Any, tuple[str | None, str | None]] = {}
    inner_kinds: dict[Any, tuple[str | None, str | None]] = {}

    # Pass 1: bottom-up edge kind computation.
    post_stack: list[tuple[lxml.html.HtmlElement, int]] = [(root, 0)]
    while post_stack:
        node, stage = post_stack.pop()
        if not isinstance(node.tag, str):
            edge_kinds[node] = (None, None)
            continue
        tag = node.tag.lower()
        if stage == 0:
            if tag == "pre":
                edge_kinds[node] = (None, None)
                continue
            if node is not root and _produces_no_inline_output(
                node,
                no_output_cache,
                dropped_tags=dropped_tags,
                pre_ancestors=frozenset(),
                videos_with_media=videos_with_media,
                suppressed_imgs=suppressed_imgs,
            ):
                edge_kinds[node] = (None, None)
                continue
            if tag in _INLINE_CODE_TAGS:
                fk, lk = _text_md_kinds(node.text_content())
                edge_kinds[node] = (
                    "ws" if fk == "ws" else ("punct" if fk is not None else None),
                    "ws" if lk == "ws" else ("punct" if lk is not None else None),
                )
                continue
            if tag == "img":
                if not stage2:
                    edge_kinds[node] = (None, None)
                elif node in suppressed_imgs:
                    edge_kinds[node] = _text_md_kinds(node.get("alt"))
                else:
                    edge_kinds[node] = ("punct", "punct")
                continue
            children = list(node)
            if children:
                post_stack.append((node, 1))
                post_stack.extend((child, 0) for child in reversed(children))
                continue
            fk, lk = _text_md_kinds(node.text)
        else:
            fk, lk = _text_md_kinds(node.text)
            for child in node:
                cfk, clk = edge_kinds.get(child, (None, None))
                if cfk is not None:
                    if fk is None:
                        fk = cfk
                    lk = clk
                tfk, tlk = _text_md_kinds(child.tail)
                if tfk is not None:
                    if fk is None:
                        fk = tfk
                    lk = tlk

        if tag in _FLANKING_DELIMITER_TAGS:
            inner_kinds[node] = (fk, lk)
            if fk is not None:
                fk = "ws" if fk == "ws" else "punct"
                lk = "ws" if lk == "ws" else "punct"
        elif stage2 and tag == "video" and node in videos_with_media:
            if fk is None:
                fk, lk = ("punct", "punct")
            else:
                fk = "ws" if fk == "ws" else "punct"
                lk = "ws" if lk == "ws" else "punct"
        elif fk is not None and (
            (tag == "a" and bool((node.get("href") or "").strip(" \t\r\n\f"))) or (stage2 and tag == "q")
        ):
            fk = "ws" if fk == "ws" else "punct"
            lk = "ws" if lk == "ws" else "punct"
        edge_kinds[node] = (fk, lk)

    # Pass 2: forward document-order spacing pass.
    prev_kind: str | None = None
    pending_close: list[lxml.html.HtmlElement] = []

    def _consume_kind(fk: str | None, lk: str | None) -> None:
        nonlocal prev_kind
        if fk is None:
            return
        if pending_close and fk == "word":
            outer = pending_close[-1]
            outer.tail = " " + (outer.tail or "")
        pending_close.clear()
        prev_kind = lk

    def _consume_tail(node: Any) -> None:
        tfk, tlk = _text_md_kinds(node.tail)
        if tfk is not None:
            _consume_kind(tfk, tlk)

    fwd_stack: list[tuple[lxml.html.HtmlElement, int, str]] = [(root, 0, "block")]
    while fwd_stack:
        node, stage, kind_tag = fwd_stack.pop()
        if stage == 1:
            if kind_tag == "block":
                pending_close.clear()
                prev_kind = None
            elif kind_tag == "delim":
                _in_fk, in_lk = inner_kinds.get(node, (None, None))
                if in_lk == "punct":
                    pending_close.append(node)
                    prev_kind = "punct"
                elif in_lk is not None:
                    pending_close.clear()
                    prev_kind = in_lk
            elif kind_tag == "punct_wrap":
                pending_close.clear()
                _, out_lk = edge_kinds.get(node, (None, None))
                if out_lk is not None:
                    prev_kind = out_lk
            _consume_tail(node)
            continue

        if not isinstance(node.tag, str):
            _consume_tail(node)
            continue
        tag = node.tag.lower()
        if node is not root and _produces_no_inline_output(
            node,
            no_output_cache,
            dropped_tags=dropped_tags,
            pre_ancestors=frozenset(),
            videos_with_media=videos_with_media,
            suppressed_imgs=suppressed_imgs,
        ):
            _consume_tail(node)
            continue

        if tag in _FLANKING_BLOCK_TAGS:
            pending_close.clear()
            prev_kind = None
            if tag in ("br", "hr", "pre"):
                _consume_tail(node)
                continue
            if node is not root:
                fwd_stack.append((node, 1, "block"))
            _consume_kind(*_text_md_kinds(node.text))
            children = list(node)
            if children:
                fwd_stack.extend((child, 0, "") for child in reversed(children))
            continue

        if tag in _INLINE_CODE_TAGS or tag == "img":
            _consume_kind(*edge_kinds.get(node, (None, None)))
            _consume_tail(node)
            continue

        if tag in _FLANKING_DELIMITER_TAGS:
            in_fk, _in_lk = inner_kinds.get(node, (None, None))
            if in_fk is not None:
                if (
                    pending_close
                    and tag in _STAR_DELIMITER_TAGS
                    and isinstance(pending_close[-1].tag, str)
                    and pending_close[-1].tag.lower() in _STAR_DELIMITER_TAGS
                ):
                    outer = pending_close[-1]
                    outer.tail = " " + (outer.tail or "")
                elif prev_kind == "word" and in_fk == "punct":
                    prev_sib = node.getprevious()
                    if prev_sib is not None:
                        prev_sib.tail = (prev_sib.tail or "") + " "
                    else:
                        parent = node.getparent()
                        if parent is not None:
                            parent.text = (parent.text or "") + " "
                pending_close.clear()
                prev_kind = "punct"
            fwd_stack.append((node, 1, "delim"))
            _consume_kind(*_text_md_kinds(node.text))
            children = list(node)
            if children:
                fwd_stack.extend((child, 0, "") for child in reversed(children))
            continue

        if (
            (tag == "a" and bool((node.get("href") or "").strip(" \t\r\n\f")))
            or (stage2 and tag == "q")
            or (stage2 and tag == "video" and node in videos_with_media)
        ):
            a_fk, _a_lk = edge_kinds.get(node, (None, None))
            if a_fk is not None:
                _consume_kind(a_fk, "punct")
            fwd_stack.append((node, 1, "punct_wrap"))
            _consume_kind(*_text_md_kinds(node.text))
            children = list(node)
            if children:
                fwd_stack.extend((child, 0, "") for child in reversed(children))
            continue

        fwd_stack.append((node, 1, "inline"))
        _consume_kind(*_text_md_kinds(node.text))
        children = list(node)
        if children:
            fwd_stack.extend((child, 0, "") for child in reversed(children))


def _escape_tildes_adjacent_to_strike(
    root: lxml.html.HtmlElement,
    *,
    videos_with_media: frozenset[Any] | None = None,
    suppressed_imgs: frozenset[Any] | None = None,
) -> None:
    """Escape visible ``~`` runs directly touching non-empty ``<del>``/``<s>`` tags in O(N)."""
    if videos_with_media is None:
        videos_with_media = _find_videos_with_media(root)
    if suppressed_imgs is None:
        suppressed_imgs = _find_inline_media_suppressed(root)
    videos_with_src = _find_videos_with_safe_src(root)
    empty_cache: dict[Any, bool] = {}
    no_output_cache: dict[Any, int] = {}
    vis_inner_cache: dict[Any, bool] = {}
    tilde_tail_refs: list[tuple[lxml.html.HtmlElement, str]] = []
    after_strike = False

    def _update_tilde_tail_refs(owner: lxml.html.HtmlElement, attr: str, text: str) -> None:
        vis = _strip_invisible_chars(text)
        if not vis or not vis.endswith("~"):
            tilde_tail_refs.clear()
        elif all(ch == "~" for ch in vis):
            tilde_tail_refs.append((owner, attr))
        else:
            tilde_tail_refs[:] = [(owner, attr)]

    def _flush_tilde_pair(owner: lxml.html.HtmlElement, attr: str, text: str) -> str:
        vis_idx = 0
        tn = len(text)
        while vis_idx < tn and not _strip_invisible_chars(text[vis_idx]):
            vis_idx += 1
        if tilde_tail_refs and vis_idx < tn and text[vis_idx] == "~":
            for ref_node, ref_attr in tilde_tail_refs:
                setattr(ref_node, ref_attr, _escape_trailing_tildes(getattr(ref_node, ref_attr)))
            tilde_tail_refs.clear()
            escaped, _all_tildes = _escape_leading_tildes_ex(text)
            setattr(owner, attr, escaped)
            return escaped
        return text

    def _visit_tail(node: Any) -> None:
        nonlocal after_strike
        tail = node.tail
        if _has_visible_text(tail):
            if after_strike:
                escaped, all_tildes = _escape_leading_tildes_ex(tail)
                node.tail = escaped
                tail = escaped
                if not all_tildes:
                    after_strike = False
            else:
                tail = _flush_tilde_pair(node, "tail", tail)
            _update_tilde_tail_refs(node, "tail", tail)

    stack: list[tuple[lxml.html.HtmlElement, int, bool, bool, bool]] = [
        (root, 0, False, False, False)
    ]
    while stack:
        node, stage, is_barrier, in_href_a, in_video_link = stack.pop()
        if stage == 1:
            if is_barrier:
                tilde_tail_refs.clear()
                after_strike = False
            _visit_tail(node)
            continue

        if not isinstance(node.tag, str):
            _visit_tail(node)
            continue

        tag = node.tag.lower()
        if node is not root and (
            tag == "wbr"
            or _is_empty_transparent(node, empty_cache)
            or _produces_no_inline_output(
                node,
                no_output_cache,
                dropped_tags=frozenset(),
                pre_ancestors=frozenset(),
                videos_with_media=videos_with_media,
                suppressed_imgs=suppressed_imgs,
            )
        ):
            _visit_tail(node)
            continue

        if tag == "pre" or tag in _INLINE_CODE_TAGS:
            tilde_tail_refs.clear()
            after_strike = False
            _visit_tail(node)
            continue

        if tag in _STRIKE_TAGS:
            tc = node.text_content()
            if _strip_invisible_chars(tc).strip() or any(
                desc in videos_with_media
                or (
                    isinstance(desc.tag, str)
                    and (
                        desc.tag.lower() == "hr"
                        or (
                            desc.tag.lower() == "img"
                            and (
                                desc not in suppressed_imgs
                                or bool(_strip_invisible_chars(desc.get("alt") or "").strip())
                            )
                        )
                    )
                )
                for desc in node.iterdescendants()
            ):
                for ref_node, ref_attr in tilde_tail_refs:
                    setattr(ref_node, ref_attr, _escape_trailing_tildes(getattr(ref_node, ref_attr)))
                tilde_tail_refs.clear()
                after_strike = True
            elif _has_visible_text(tc):
                tilde_tail_refs.clear()
                after_strike = False
            _visit_tail(node)
            continue

        is_href_a = tag == "a" and bool((node.get("href") or "").strip(" \t\r\n\f"))
        is_media_video = tag == "video" and node in videos_with_media and node not in suppressed_imgs
        is_transparent_video = False
        is_video_barrier = False
        child_in_href_a = in_href_a or is_href_a
        child_in_video_link = in_video_link
        if is_media_video:
            raw_poster = (node.get("poster") or "").strip(" \t\r\n\f")
            has_poster = bool(raw_poster) and is_safe_link_url(raw_poster)
            has_src = node in videos_with_src
            if in_video_link or (
                in_href_a
                and not has_poster
                and _has_visible_inner_dom(
                    node,
                    vis_inner_cache,
                    stage2=True,
                    dropped_tags=frozenset(),
                    empty_cache=empty_cache,
                    no_output_cache=no_output_cache,
                    videos_with_media=videos_with_media,
                    suppressed_imgs=suppressed_imgs,
                )
            ):
                is_transparent_video = True
            else:
                is_video_barrier = True
                if not in_href_a and has_src:
                    child_in_video_link = True

        is_md_barrier = (
            tag in _STAGE2_TILDE_BARRIER_TAGS
            or is_href_a
            or is_video_barrier
            or (tag == "img" and node not in suppressed_imgs)
        )
        if node is not root and (is_transparent_video or not is_md_barrier):
            stack.append((node, 1, False, in_href_a, in_video_link))
            if _has_visible_text(node.text):
                txt = node.text
                if after_strike:
                    escaped, all_tildes = _escape_leading_tildes_ex(txt)
                    node.text = escaped
                    txt = escaped
                    if not all_tildes:
                        after_strike = False
                else:
                    txt = _flush_tilde_pair(node, "text", txt)
                _update_tilde_tail_refs(node, "text", txt)
            children = list(node)
            if children:
                stack.extend(
                    (child, 0, False, child_in_href_a, child_in_video_link)
                    for child in reversed(children)
                )
            continue

        tilde_tail_refs.clear()
        after_strike = False
        if node is not root:
            stack.append((node, 1, True, in_href_a, in_video_link))
        if _has_visible_text(node.text):
            _update_tilde_tail_refs(node, "text", node.text)
        children = list(node)
        if children:
            stack.extend(
                (child, 0, False, child_in_href_a, child_in_video_link)
                for child in reversed(children)
            )


def _shield_code_in_dom(dom: lxml.html.HtmlElement) -> tuple[str, list[tuple[str, str]], list[str]]:
    """Replace ``<pre>`` and sensitive inline ``<code>`` contents with collision-free ASCII tokens."""
    serialized = lxml.html.tostring(dom, encoding="unicode")
    nonce = f"TC{secrets.token_hex(8).upper()}"
    while nonce in serialized:
        nonce = f"TC{secrets.token_hex(8).upper()}"

    pre_items: list[tuple[str, str]] = []
    shielded_pres: list[lxml.html.HtmlElement] = []
    inline_items: list[str] = []
    stack: list[lxml.html.HtmlElement] = [dom]
    while stack:
        el = stack.pop()
        tag = el.tag.lower() if isinstance(el.tag, str) else ""
        if tag == "pre":
            raw = _extract_elem_code_text(el)
            if not markdownify.strip_pre(_strip_invisible_chars(raw, strip_nonprintable=True)):
                continue
            lang = _detect_pre_lang_lxml(el)
            idx = len(pre_items)
            pre_items.append((raw, lang))
            shielded_pres.append(el)
            del el[:]
            el.text = None
            code_el = lxml.html.Element("code")
            code_el.text = f"{nonce}PA{idx}X\n{nonce}PB{idx}X"
            el.append(code_el)
            continue
        if tag in _INLINE_CODE_TAGS:
            raw = _extract_elem_code_text(el)
            cleaned = re.sub(r"[\r\n]+", " ", _strip_invisible_chars(raw, strip_nonprintable=True))
            stripped = cleaned.strip()
            if not stripped:
                el.tag = "span"
                el.attrib.clear()
                del el[:]
                el.text = " " if cleaned else None
                continue
            has_children = next(iter(el), None) is not None
            if has_children or _needs_inline_code_shield(raw):
                lead = cleaned[: len(cleaned) - len(cleaned.lstrip())]
                trail = cleaned[len(cleaned.rstrip()) :]
                idx = len(inline_items)
                inline_items.append(stripped)
                del el[:]
                el.text = f"{lead}{nonce}I{idx}X{trail}"
            continue
        if len(el):
            stack.extend(reversed(el))

    if shielded_pres:
        visited_anc: set[lxml.html.HtmlElement] = set()
        converted_figs: list[lxml.html.HtmlElement] = []
        for pre_el in shielded_pres:
            cur = pre_el.getparent()
            while cur is not None and cur not in visited_anc:
                visited_anc.add(cur)
                if isinstance(cur.tag, str) and cur.tag.lower() == "figure":
                    cur.tag = "div"
                    converted_figs.append(cur)
                cur = cur.getparent()
        fc_visited: set[lxml.html.HtmlElement] = set()
        for fig in converted_figs:
            fc_stack: list[lxml.html.HtmlElement] = list(fig)
            while fc_stack:
                node = fc_stack.pop()
                if node in fc_visited or not isinstance(node.tag, str):
                    continue
                fc_visited.add(node)
                ntag = node.tag.lower()
                if ntag == "pre":
                    continue
                if ntag == "figcaption":
                    node.tag = "p"
                    continue
                if len(node):
                    fc_stack.extend(node)

    return nonce, pre_items, inline_items


def _restore_shielded_code(
    text: str,
    nonce: str,
    pre_items: list[tuple[str, str]],
    inline_items: list[str],
) -> str:
    """Restore shielded ``<pre>`` and inline ``<code>`` placeholders in strictly O(N) linear passes."""
    if (not pre_items and not inline_items) or nonce not in text:
        return text

    pa_marker = f"{nonce}PA"
    if pre_items and pa_marker in text:
        n_pre = len(pre_items)

        def _render_prefixed(idx: int, prefix: str) -> str:
            raw, lang = pre_items[idx]
            formatted = _format_fenced_code(raw, lang)
            if not formatted or not prefix:
                return formatted
            empty_prefix = prefix.rstrip(" \t")
            return "\n".join(f"{prefix}{line}" if line else empty_prefix for line in formatted.split("\n"))

        pa_line_re = re.compile(rf"^(?P<prefix>(?:[ \t]*>)*[ \t]*){nonce}PA(?P<idx>\d+)X[ \t]*$")
        pa_inline_re = re.compile(rf"{nonce}PA(?P<idx>\d+)X")
        lines = text.split("\n")
        out_lines: list[str] = []
        i = 0
        n_lines = len(lines)
        while i < n_lines:
            ln = lines[i]
            if pa_marker not in ln:
                out_lines.append(ln)
                i += 1
                continue
            m = pa_line_re.match(ln)
            if m is not None and i + 1 < n_lines:
                prefix = m.group("prefix")
                idx = int(m.group("idx"))
                if 0 <= idx < n_pre and lines[i + 1].rstrip(" \t") == f"{prefix}{nonce}PB{idx}X":
                    if out_lines and i + 2 < n_lines and lines[i + 2].rstrip(" \t") == f"{prefix}```":
                        prev_ln = out_lines[-1]
                        if prev_ln.startswith(f"{prefix}```") and "`" not in prev_ln[len(prefix) + 3 :]:
                            out_lines.pop()
                            out_lines.append(_render_prefixed(idx, prefix))
                            i += 3
                            continue
                        bt_pos = prev_ln.rfind("```")
                        if bt_pos > len(prefix) and "`" not in prev_ln[bt_pos + 3 :]:
                            out_lines.pop()
                            head = prev_ln[:bt_pos].rstrip()
                            sep_line = prefix.rstrip(" \t")
                            out_lines.append(f"{head}\n{sep_line}\n{_render_prefixed(idx, prefix)}")
                            i += 3
                            continue
                    out_lines.append(_render_prefixed(idx, prefix))
                    i += 2
                    continue

            parts: list[str] = []
            pos = 0
            last_char = ""
            ln_len = len(ln)
            for pm in pa_inline_re.finditer(ln):
                s, e = pm.span()
                if s < pos:
                    continue
                idx = int(pm.group("idx"))
                if not (0 <= idx < n_pre):
                    continue
                j = e
                while j < ln_len and ln[j] in " \t":
                    j += 1
                if j == e:
                    continue
                pb_tok = f"{nonce}PB{idx}X"
                if not ln.startswith(pb_tok, j):
                    continue
                pb_e = j + len(pb_tok)
                tok_start = s
                tok_end = pb_e
                k_right = pb_e
                while k_right < ln_len and ln[k_right] in " \t":
                    k_right += 1
                if k_right > pb_e and ln.startswith("```", k_right):
                    k_left = s
                    while k_left > pos and ln[k_left - 1] in " \t":
                        k_left -= 1
                    if k_left < s:
                        bt_left = ln.rfind("```", pos, k_left)
                        if bt_left != -1 and "`" not in ln[bt_left + 3 : k_left]:
                            tok_start = bt_left
                            tok_end = k_right + 3
                prefix_chunk = ln[pos:tok_start]
                if prefix_chunk:
                    parts.append(prefix_chunk)
                    last_char = prefix_chunk[-1]
                repl = _format_inline_code(pre_items[idx][0], in_table_cell=True)
                if repl:
                    if last_char == "`":
                        repl = " " + repl
                    if tok_end < ln_len and ln[tok_end] == "`":
                        repl = repl + " "
                    parts.append(repl)
                    last_char = repl[-1]
                pos = tok_end
            if pos:
                parts.append(ln[pos:])
                out_lines.append("".join(parts))
            else:
                out_lines.append(ln)
            i += 1
        text = "\n".join(out_lines)

    inline_marker = f"{nonce}I"
    if inline_items and inline_marker in text:
        n_inline = len(inline_items)
        inline_tok_re = re.compile(rf"{nonce}I(?P<idx>\d+)X")
        lines = text.split("\n")
        for i, ln in enumerate(lines):
            if inline_marker not in ln:
                continue
            is_table_row = ln.lstrip(" \t>").startswith("|") and ln.rstrip().endswith("|")
            parts = []
            pos = 0
            ln_len = len(ln)
            for m in inline_tok_re.finditer(ln):
                s, e = m.span()
                if s < pos:
                    continue
                idx = int(m.group("idx"))
                if not (0 <= idx < n_inline):
                    continue
                left = s
                while left > pos and ln[left - 1] == "`":
                    left -= 1
                right = e
                while right < ln_len and ln[right] == "`":
                    right += 1
                bt = min(s - left, right - e, 1)
                parts.append(ln[pos : s - bt])
                parts.append(_format_inline_code(inline_items[idx], in_table_cell=is_table_row))
                pos = e + bt
            if pos:
                parts.append(ln[pos:])
                lines[i] = "".join(parts)
        text = "\n".join(lines)

    return text


_STAGE1_LIST_BQ_RE = re.compile(r"^(?P<bq>(?:[ \t]*>+)*)(?P<indent>[ ]*)(?P<rest>.*)$")
_STAGE1_LIST_LINE_RE = re.compile(r"^(?P<marker>[-*+]|\d+\.)(?: (?P<rest>.*))?$")
_LI_BLOCK_MD_TAGS: frozenset[str] = frozenset(
    {
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "blockquote",
        "pre",
        "hr",
        "table",
        "code",
        "kbd",
        "samp",
        "img",
        "video",
        "a",
        "strong",
        "b",
        "em",
        "i",
        "del",
        "s",
        "strike",
        "sub",
        "sup",
        "q",
    }
)
_MD_ATX_HEADING_RE = re.compile(r"^#{1,6}(?:[ \t]|$)")
_MD_FENCE_LEAD_RE = re.compile(r"^(`{3,}|~{3,})")
_MD_THEMATIC_BREAK_RE = re.compile(r"^(?:(?:-[ \t]*){3,}|(?:\*[ \t]*){3,}|(?:_[ \t]*){3,})$")
_MD_UL_LEAD_RE = re.compile(r"^[-*+](?:[ \t]|$)")
_MD_OL_LEAD_RE = re.compile(r"^(\d{1,9})([.)])(?:[ \t]|$)")
_MD_SETEXT_LEAD_RE = re.compile(r"^(?:=+|-+)[ \t]*$")
_MD_HTML_OPEN_RE = re.compile(r"<(?=[A-Za-z/!?])")
_CM_AUTOLINK_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{1,31}:")


def _escape_leading_md_block_marker(line: str, *, allow_setext: bool = False) -> str:
    """Escape a leading CommonMark block marker on a plain-text line in O(N)."""
    if not line:
        return line
    n = len(line)
    lead_end = 0
    while lead_end < n and line[lead_end] == " ":
        lead_end += 1
    if lead_end == n:
        return line
    lead = line[:lead_end]
    body = line[lead_end:]
    ch = body[0]
    if ch == "<" and len(body) >= 2 and ((body[1].isascii() and body[1].isalpha()) or body[1] in ("/", "!", "?")):
        return lead + "\\" + body
    if ch == "#" and _MD_ATX_HEADING_RE.match(body) is not None:
        return lead + "\\" + body
    if ch == ">":
        return lead + "\\" + body
    if ch in ("`", "~"):
        fm = _MD_FENCE_LEAD_RE.match(body)
        if fm is not None:
            run = fm.group(1)
            return lead + "".join(f"\\{c}" for c in run) + body[len(run) :]
    if ch in ("-", "*", "_") and _MD_THEMATIC_BREAK_RE.match(body) is not None:
        return lead + "\\" + body
    if ch in ("-", "*", "+") and _MD_UL_LEAD_RE.match(body) is not None:
        return lead + "\\" + body
    if "0" <= ch <= "9":
        om = _MD_OL_LEAD_RE.match(body)
        if om is not None:
            return f"{lead}{om.group(1)}\\{om.group(2)}{body[om.end(2) :]}"
    if allow_setext and ch in ("=", "-") and _MD_SETEXT_LEAD_RE.match(body) is not None:
        return lead + "\\" + body
    return line


def _inspect_lead_and_optionally_prepend(
    node: lxml.html.HtmlElement,
    tok: str | None,
    no_output_cache: dict[Any, int],
    *,
    dropped_tags: frozenset[str],
    pre_ancestors: frozenset[Any],
    is_li_root: bool,
) -> Literal["empty", "nested_list", "block_md", "plain"]:
    """Classify the first visible construct inside ``node`` and optionally prepend ``tok`` to plain text."""
    if not isinstance(node.tag, str):
        return "empty"
    ntag = node.tag.lower()
    if ntag in dropped_tags and node not in pre_ancestors:
        return "empty"
    if _produces_no_inline_output(
        node,
        no_output_cache,
        dropped_tags=dropped_tags,
        pre_ancestors=pre_ancestors,
    ):
        return "empty"
    if not is_li_root:
        if ntag in ("ul", "ol"):
            return "nested_list"
        if ntag in _LI_BLOCK_MD_TAGS:
            return "block_md"
    if _text_output_level(node.text) == 2:
        if tok is not None:
            node.text = tok + (node.text or "")
        return "plain"
    frames: list[tuple[list[lxml.html.HtmlElement], int]] = [(list(node), 0)]
    while frames:
        children, idx = frames[-1]
        if idx >= len(children):
            frames.pop()
            if frames:
                p_children, p_idx = frames[-1]
                prev_child = p_children[p_idx - 1]
                if _text_output_level(prev_child.tail) == 2:
                    if tok is not None:
                        prev_child.tail = tok + (prev_child.tail or "")
                    return "plain"
            continue
        frames[-1] = (children, idx + 1)
        child = children[idx]
        if not isinstance(child.tag, str):
            if _text_output_level(child.tail) == 2:
                if tok is not None:
                    child.tail = tok + (child.tail or "")
                return "plain"
            continue
        ctag = child.tag.lower()
        if ctag in dropped_tags and child not in pre_ancestors:
            if _text_output_level(child.tail) == 2:
                if tok is not None:
                    child.tail = tok + (child.tail or "")
                return "plain"
            continue
        if _produces_no_inline_output(
            child,
            no_output_cache,
            dropped_tags=dropped_tags,
            pre_ancestors=pre_ancestors,
        ):
            if _text_output_level(child.tail) == 2:
                if tok is not None:
                    child.tail = tok + (child.tail or "")
                return "plain"
            continue
        if ctag in ("ul", "ol"):
            return "nested_list"
        if ctag in _LI_BLOCK_MD_TAGS:
            return "block_md"
        if _text_output_level(child.text) == 2:
            if tok is not None:
                child.text = tok + (child.text or "")
            return "plain"
        frames.append((list(child), 0))
    return "empty"


def _li_lead_kind(
    li: lxml.html.HtmlElement,
    no_output_cache: dict[Any, int],
    *,
    dropped_tags: frozenset[str],
    pre_ancestors: frozenset[Any],
) -> Literal["empty", "nested_list", "block_md", "plain"]:
    """Classify the first visible construct inside ``li`` without descending into nested blocks."""
    return _inspect_lead_and_optionally_prepend(
        li,
        None,
        no_output_cache,
        dropped_tags=dropped_tags,
        pre_ancestors=pre_ancestors,
        is_li_root=True,
    )


def _prepend_first_plain_text(
    node: lxml.html.HtmlElement,
    tok: str,
    no_output_cache: dict[Any, int],
    *,
    dropped_tags: frozenset[str],
    pre_ancestors: frozenset[Any],
) -> bool:
    """Prepend ``tok`` to ``node``'s leading plain text if its lead kind is ``'plain'``."""
    return (
        _inspect_lead_and_optionally_prepend(
            node,
            tok,
            no_output_cache,
            dropped_tags=dropped_tags,
            pre_ancestors=pre_ancestors,
            is_li_root=False,
        )
        == "plain"
    )


_STAGE1_BR_SKIP_ANCESTORS: frozenset[str] = frozenset(
    {
        "td",
        "th",
        "a",
        "del",
        "s",
        "strike",
        "q",
        "em",
        "i",
        "strong",
        "b",
        "sub",
        "sup",
        "video",
    }
)


def _prepare_stage1_list_markers(
    dom: lxml.html.HtmlElement,
    nonce: str,
    *,
    pre_ancestors: frozenset[Any],
) -> tuple[list[tuple[int, bool]], bool, bool, bool]:
    """Attach collision-free OL number, empty/nested-list LI, BR, and post-PRE plain markers in O(N)."""
    no_output_cache: dict[Any, int] = {}
    ol_items: list[tuple[int, bool]] = []
    eli_token = f"{nonce}ELI"
    br_token = f"{nonce}BRX"
    ptx_token = f"{nonce}PTX"
    has_eli = False
    has_ptx = False
    visited_after_pre: set[Any] = set()
    br_mutations: dict[lxml.html.HtmlElement, str | None] = {}
    stack: list[tuple[lxml.html.HtmlElement, bool, bool, lxml.html.HtmlElement | None]] = [
        (dom, False, False, None)
    ]
    while stack:
        node, in_br_container, in_br_skip, enclosing_li = stack.pop()
        if not isinstance(node.tag, str):
            continue
        tag = node.tag.lower()
        if tag == "pre":
            if (
                enclosing_li is not None
                and _inline_output_level(
                    node,
                    no_output_cache,
                    dropped_tags=_STAGE1_DROPPED_TAGS,
                    pre_ancestors=pre_ancestors,
                )
                == 2
            ):
                cur: lxml.html.HtmlElement | None = node
                while cur is not None and cur is not enclosing_li:
                    if _text_output_level(cur.tail) == 2:
                        cur.tail = ptx_token + (cur.tail or "")
                        has_ptx = True
                        break
                    found_visible = False
                    sib = cur.getnext()
                    while sib is not None:
                        if sib in visited_after_pre:
                            found_visible = True
                            break
                        visited_after_pre.add(sib)
                        if _produces_no_inline_output(
                            sib,
                            no_output_cache,
                            dropped_tags=_STAGE1_DROPPED_TAGS,
                            pre_ancestors=pre_ancestors,
                        ):
                            if _text_output_level(sib.tail) == 2:
                                sib.tail = ptx_token + (sib.tail or "")
                                has_ptx = True
                                found_visible = True
                                break
                            sib = sib.getnext()
                            continue
                        if _prepend_first_plain_text(
                            sib,
                            ptx_token,
                            no_output_cache,
                            dropped_tags=_STAGE1_DROPPED_TAGS,
                            pre_ancestors=pre_ancestors,
                        ):
                            has_ptx = True
                        found_visible = True
                        break
                    if found_visible:
                        break
                    cur = cur.getparent()
            continue
        if tag in _INLINE_CODE_TAGS:
            continue
        if tag == "br":
            if in_br_container and not in_br_skip:
                br_mutations[node] = br_token
            continue
        children = list(node)
        child_in_br_skip = in_br_skip or tag in _STAGE1_BR_SKIP_ANCESTORS
        child_in_br_container = in_br_container
        child_enclosing_li = node if tag == "li" else enclosing_li
        if tag in ("ol", "ul", "li", "p"):
            node_lvl = _inline_output_level(
                node,
                no_output_cache,
                dropped_tags=_STAGE1_DROPPED_TAGS,
                pre_ancestors=pre_ancestors,
            )
            if tag in ("li", "p"):
                child_in_br_container = node_lvl == 2
            elif node_lvl == 2:
                direct_lis = [
                    child for child in children if isinstance(child.tag, str) and child.tag.lower() == "li"
                ]
                mark_ol = False
                nums: list[int] = []
                if tag == "ol":
                    is_reversed = "reversed" in node.attrib
                    default_start = len(direct_lis) if is_reversed else 1
                    num = _parse_html_signed_int(node.get("start"), default=default_start)
                    if num is None:
                        num = default_start
                    delta = -1 if is_reversed else 1
                    for li in direct_lis:
                        if "value" in li.attrib:
                            explicit = _parse_html_signed_int(li.get("value"), default=None)
                            if explicit is not None:
                                num = explicit
                        nums.append(num)
                        num += delta
                    mark_ol = any(n != i for i, n in enumerate(nums, start=1))
                if mark_ol:
                    for li, item_num in zip(direct_lis, nums):
                        lead_kind = _li_lead_kind(
                            li,
                            no_output_cache,
                            dropped_tags=_STAGE1_DROPPED_TAGS,
                            pre_ancestors=pre_ancestors,
                        )
                        tok = f"{nonce}OLN{len(ol_items)}X"
                        li.text = tok + (li.text or "")
                        ol_items.append((item_num, lead_kind == "plain"))
                else:
                    for li in direct_lis:
                        lead_kind = _li_lead_kind(
                            li,
                            no_output_cache,
                            dropped_tags=_STAGE1_DROPPED_TAGS,
                            pre_ancestors=pre_ancestors,
                        )
                        if lead_kind in ("empty", "nested_list"):
                            li.text = eli_token + (li.text or "")
                            has_eli = True
        if children:
            stack.extend(
                (child, child_in_br_container, child_in_br_skip, child_enclosing_li)
                for child in reversed(children)
            )
    if br_mutations:
        _apply_element_mutations(br_mutations)
    return ol_items, has_eli, bool(br_mutations), has_ptx


def _restore_stage1_list_markers(
    text: str,
    nonce: str,
    ol_items: list[tuple[int, bool]],
    has_eli: bool,
    *,
    has_pre: bool = False,
    has_br: bool = False,
    has_ptx: bool = False,
) -> str:
    """Restore OL numbering, strip empty-LI/PTX tokens, restore BR lines, indent fences, and escape markers in O(N)."""
    ol_marker = f"{nonce}OLN"
    eli_tok = f"{nonce}ELI"
    br_tok = f"{nonce}BRX"
    ptx_tok = f"{nonce}PTX"
    pa_marker = f"{nonce}PA"
    need_ol = bool(ol_items) and ol_marker in text
    need_eli = has_eli and eli_tok in text
    need_br = has_br and br_tok in text
    need_ptx = has_ptx and ptx_tok in text
    need_pre = has_pre and pa_marker in text
    need_tb = any(s in text for s in ("--", "**", "__", "- -", "* *", "_ _"))
    need_html = "<" in text
    if not need_ol and not need_eli and not need_br and not need_ptx and not need_pre and not need_tb and not need_html:
        return text

    def _needs_plain_escape(s: str) -> bool:
        return (need_tb and _MD_THEMATIC_BREAK_RE.match(s) is not None) or (
            need_html and _MD_HTML_OPEN_RE.match(s) is not None
        )

    esc_nonce = re.escape(nonce)
    ol_lead_re = re.compile(rf"^{esc_nonce}OLN(?P<idx>\d+)X")
    ol_stray_re = re.compile(rf"{esc_nonce}OLN\d+X")
    pa_exact_re = re.compile(rf"^{esc_nonce}PA(?P<idx>\d+)X$")
    n_ol = len(ol_items)
    max_idx_len = len(str(max(n_ol - 1, 0)))

    def _strip_stray(s: str) -> str:
        if ol_items and ol_marker in s:
            s = ol_stray_re.sub("", s)
        if has_eli and eli_tok in s:
            s = s.replace(f" {eli_tok}", "").replace(eli_tok, "")
        if has_ptx and ptx_tok in s:
            s = s.replace(f" {ptx_tok}", "").replace(ptx_tok, "")
        return s

    def _emit_br_conts(
        cont_segs: list[str],
        prefix: str,
        bq_str: str,
        prev_nonempty: bool,
    ) -> bool:
        blank_ln = bq_str.rstrip(" \t")
        for seg_raw in cont_segs:
            seg = seg_raw.strip(" ")
            if not seg:
                out_lines.append(blank_ln)
                prev_nonempty = False
            else:
                out_lines.append(f"{prefix}{_escape_leading_md_block_marker(seg, allow_setext=prev_nonempty)}")
                prev_nonempty = True
        return prev_nonempty

    lines = text.split("\n")
    n_lines = len(lines)

    def _match_attached_pre(start_i: int, bq: str) -> tuple[str, str] | None:
        if not need_pre or start_i + 2 >= n_lines:
            return None
        m0 = _STAGE1_LIST_BQ_RE.match(lines[start_i])
        m1 = _STAGE1_LIST_BQ_RE.match(lines[start_i + 1])
        m2 = _STAGE1_LIST_BQ_RE.match(lines[start_i + 2])
        assert m0 is not None and m1 is not None and m2 is not None
        if not (m0.group("bq") == bq and m1.group("bq") == bq and m2.group("bq") == bq):
            return None
        r0 = m0.group("rest").rstrip(" \t")
        r1 = m1.group("rest").rstrip(" \t")
        r2 = m2.group("rest").rstrip(" \t")
        if r2 != "```":
            return None
        pa_m = pa_exact_re.match(r0)
        if pa_m is None:
            return None
        if r1 != f"{nonce}PB{pa_m.group('idx')}X":
            return None
        return r0, r1

    out_lines: list[str] = []
    cur_bq: str | None = None
    indent_shifts: list[tuple[int, int]] = []
    total_shift = 0
    active_list_levels: list[tuple[int, str]] = []
    prev_has_content = False
    prev_is_empty_li = False
    prev_empty_li_indent = -1
    li_pre_cont: tuple[str, str, bool] | None = None

    i = 0
    while i < n_lines:
        line = lines[i]
        bm = _STAGE1_LIST_BQ_RE.match(line)
        assert bm is not None
        bq = bm.group("bq")
        orig_indent = len(bm.group("indent"))
        rest = bm.group("rest")

        if bq != cur_bq:
            cur_bq = bq
            indent_shifts.clear()
            total_shift = 0
            active_list_levels.clear()
            prev_has_content = False
            prev_is_empty_li = False
            prev_empty_li_indent = -1
            li_pre_cont = None

        if li_pre_cont is not None:
            cont_bq, cont_prefix, cont_needs_blank = li_pre_cont
            is_ptx_tail = (
                bq == cont_bq
                and orig_indent <= (1 if cont_bq else 0)
                and need_ptx
                and rest.startswith(ptx_tok)
            )
            if not is_ptx_tail and (
                bq != cont_bq
                or not rest
                or orig_indent > (1 if cont_bq else 0)
                or _STAGE1_LIST_LINE_RE.match(rest) is not None
            ):
                li_pre_cont = None
            else:
                rest_clean = (
                    _strip_stray(rest[len(ptx_tok) :]).lstrip(" ") if is_ptx_tail else _strip_stray(rest)
                )
                rest_r = rest_clean.rstrip(" \t")
                attached = _match_attached_pre(i + 1, cont_bq) if rest_r.endswith("```") else None
                if attached is not None:
                    pa_tok, pb_tok = attached
                    if cont_needs_blank:
                        out_lines.append(cont_bq.rstrip(" \t"))
                    mid_head = rest_r[:-3].rstrip(" ")
                    if mid_head:
                        mid_parts = mid_head.split(br_tok) if (need_br and br_tok in mid_head) else [mid_head]
                        mid_first = mid_parts[0].strip(" ")
                        if mid_first:
                            if is_ptx_tail or _needs_plain_escape(mid_first):
                                mid_first = _escape_leading_md_block_marker(mid_first)
                            out_lines.append(f"{cont_prefix}{mid_first}")
                            mid_nonempty = True
                        else:
                            mid_nonempty = False
                        mid_nonempty = _emit_br_conts(mid_parts[1:], cont_prefix, cont_bq, mid_nonempty)
                        if mid_nonempty:
                            out_lines.append(cont_bq.rstrip(" \t"))
                    out_lines.append(f"{cont_prefix}```")
                    out_lines.append(f"{cont_prefix}{pa_tok}")
                    out_lines.append(f"{cont_prefix}{pb_tok}")
                    out_lines.append(f"{cont_prefix}```")
                    li_pre_cont = (cont_bq, cont_prefix, True)
                    prev_has_content = True
                    prev_is_empty_li = False
                    i += 4
                    continue
                if cont_needs_blank:
                    out_lines.append(cont_bq.rstrip(" \t"))
                if need_br and br_tok in rest_clean:
                    r_parts = rest_clean.split(br_tok)
                    r_first = r_parts[0].strip(" ")
                    if r_first:
                        if is_ptx_tail or _needs_plain_escape(r_first):
                            r_first = _escape_leading_md_block_marker(r_first)
                        out_lines.append(f"{cont_prefix}{r_first}")
                        r_nonempty = True
                    else:
                        r_nonempty = False
                    _emit_br_conts(r_parts[1:], cont_prefix, cont_bq, r_nonempty)
                elif is_ptx_tail or _needs_plain_escape(rest_clean):
                    out_lines.append(f"{cont_prefix}{_escape_leading_md_block_marker(rest_clean)}")
                else:
                    out_lines.append(f"{cont_prefix}{rest_clean}")
                li_pre_cont = (cont_bq, cont_prefix, False)
                prev_has_content = True
                prev_is_empty_li = False
                i += 1
                continue

        if not rest:
            out_lines.append(line)
            prev_has_content = False
            prev_is_empty_li = False
            i += 1
            continue

        while indent_shifts and orig_indent <= indent_shifts[-1][0]:
            total_shift -= indent_shifts.pop()[1]
        eff_indent = max(0, orig_indent + total_shift)

        lm = _STAGE1_LIST_LINE_RE.match(rest)
        if lm is not None:
            marker = lm.group("marker")
            item_rest = lm.group("rest") or ""
            list_kind = "ol" if marker[-1] == "." else "ul"
            delta = 0
            ol_num = 0
            replaced = False
            is_plain_lead = False
            if list_kind == "ol":
                if ol_items and ol_marker in item_rest:
                    om = ol_lead_re.match(item_rest)
                    if om is not None:
                        idx_str = om.group("idx")
                        if len(idx_str) <= max_idx_len:
                            idx = int(idx_str)
                            if 0 <= idx < n_ol:
                                new_num, is_plain_lead = ol_items[idx]
                                new_marker = f"{new_num}."
                                delta = len(new_marker) - len(marker)
                                marker = new_marker
                                ol_num = new_num
                                item_rest = item_rest[om.end() :].removeprefix(" ")
                                replaced = True
                if not replaced:
                    ol_num = 1 if marker[:-1].lstrip("0") == "1" else 2

            had_eli = has_eli and eli_tok in item_rest
            item_rest = _strip_stray(item_rest)
            if had_eli and not item_rest.strip(" "):
                item_rest = ""

            item_rest_r = item_rest.rstrip(" \t")
            attached = _match_attached_pre(i + 1, bq) if item_rest_r.endswith("```") else None
            if attached is not None:
                pa_tok, pb_tok = attached
                head = item_rest_r[:-3].rstrip(" ")
                head_parts = head.split(br_tok) if (need_br and br_tok in head) else [head]
                first_seg = head_parts[0].strip(" ")
                cont_segs = head_parts[1:]
                if (replaced and is_plain_lead and first_seg) or (
                    not replaced and _needs_plain_escape(first_seg)
                ):
                    first_seg = _escape_leading_md_block_marker(first_seg)
                is_empty_item = not first_seg

                while active_list_levels and active_list_levels[-1][0] > eff_indent:
                    active_list_levels.pop()
                is_sibling = bool(active_list_levels and active_list_levels[-1] == (eff_indent, list_kind))
                if active_list_levels and active_list_levels[-1][0] == eff_indent and not is_sibling:
                    active_list_levels.pop()

                needs_blank = (
                    (is_empty_item or (list_kind == "ol" and ol_num != 1))
                    and not is_sibling
                    and prev_has_content
                    and not (prev_is_empty_li and eff_indent > prev_empty_li_indent)
                )
                if needs_blank:
                    out_lines.append(bq.rstrip(" \t"))

                li_content_prefix = f"{bq}{' ' * (eff_indent + len(marker) + 1)}"
                if first_seg:
                    out_lines.append(f"{bq}{' ' * eff_indent}{marker} {first_seg}")
                    last_nonempty = True
                else:
                    out_lines.append(f"{bq}{' ' * eff_indent}{marker}")
                    last_nonempty = False
                if cont_segs:
                    last_nonempty = _emit_br_conts(cont_segs, li_content_prefix, bq, last_nonempty)
                if last_nonempty:
                    out_lines.append(bq.rstrip(" \t"))
                out_lines.append(f"{li_content_prefix}```")
                out_lines.append(f"{li_content_prefix}{pa_tok}")
                out_lines.append(f"{li_content_prefix}{pb_tok}")
                out_lines.append(f"{li_content_prefix}```")

                if delta != 0:
                    indent_shifts.append((orig_indent, delta))
                    total_shift += delta
                if not is_sibling:
                    active_list_levels.append((eff_indent, list_kind))
                li_pre_cont = (bq, li_content_prefix, True)
                prev_has_content = True
                prev_is_empty_li = False
                prev_empty_li_indent = -1
                i += 4
                continue

            item_parts = item_rest.split(br_tok) if (need_br and br_tok in item_rest) else [item_rest]
            first_seg = item_parts[0].strip(" ") if len(item_parts) > 1 else item_parts[0]
            cont_segs = item_parts[1:]
            if (replaced and is_plain_lead and first_seg) or (
                not replaced and _needs_plain_escape(first_seg)
            ):
                first_seg = _escape_leading_md_block_marker(first_seg)
            is_empty_item = not first_seg
            split_tb_marker = bool(
                first_seg and need_tb and _MD_THEMATIC_BREAK_RE.match(f"{marker} {first_seg}") is not None
            )

            while active_list_levels and active_list_levels[-1][0] > eff_indent:
                active_list_levels.pop()
            is_sibling = bool(active_list_levels and active_list_levels[-1] == (eff_indent, list_kind))
            if active_list_levels and active_list_levels[-1][0] == eff_indent and not is_sibling:
                active_list_levels.pop()

            needs_blank = (
                (is_empty_item or split_tb_marker or (list_kind == "ol" and ol_num != 1))
                and not is_sibling
                and prev_has_content
                and not (prev_is_empty_li and eff_indent > prev_empty_li_indent)
            )
            if needs_blank:
                out_lines.append(bq.rstrip(" \t"))

            if split_tb_marker:
                li_content_prefix = f"{bq}{' ' * (eff_indent + len(marker) + 1)}"
                out_lines.append(f"{bq}{' ' * eff_indent}{marker}")
                out_lines.append(f"{li_content_prefix}{first_seg}")
                emitted_empty_li = False
            elif first_seg:
                out_lines.append(f"{bq}{' ' * eff_indent}{marker} {first_seg}")
                emitted_empty_li = False
            else:
                out_lines.append(f"{bq}{' ' * eff_indent}{marker}")
                emitted_empty_li = True
            if cont_segs:
                li_content_prefix = f"{bq}{' ' * (eff_indent + len(marker) + 1)}"
                _emit_br_conts(cont_segs, li_content_prefix, bq, bool(first_seg))

            if delta != 0:
                indent_shifts.append((orig_indent, delta))
                total_shift += delta
            if not is_sibling:
                active_list_levels.append((eff_indent, list_kind))
            prev_has_content = True
            prev_is_empty_li = emitted_empty_li and not cont_segs
            prev_empty_li_indent = eff_indent if prev_is_empty_li else -1
        else:
            while active_list_levels and active_list_levels[-1][0] >= eff_indent:
                active_list_levels.pop()
            rest = _strip_stray(rest)
            line_prefix = f"{bq}{' ' * eff_indent}"
            if need_br and br_tok in rest:
                r_parts = rest.split(br_tok)
                r_first = r_parts[0].strip(" ")
                if _needs_plain_escape(r_first):
                    r_first = _escape_leading_md_block_marker(r_first)
                if r_first:
                    out_lines.append(f"{line_prefix}{r_first}")
                    r_nonempty = True
                else:
                    out_lines.append(bq.rstrip(" \t"))
                    r_nonempty = False
                _emit_br_conts(r_parts[1:], line_prefix, bq, r_nonempty)
            else:
                if _needs_plain_escape(rest):
                    rest = _escape_leading_md_block_marker(rest)
                out_lines.append(f"{line_prefix}{rest}")
            prev_has_content = True
            prev_is_empty_li = False
        i += 1

    return "\n".join(out_lines)


_STAGE1_COMPLEX_LIST_TAGS: frozenset[str] = frozenset(
    {
        "ul",
        "ol",
        "pre",
        "blockquote",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "hr",
        "table",
        "dl",
        "div",
        "p",
        "section",
        "article",
        "main",
        "header",
        "footer",
        "aside",
        "details",
        "summary",
        "figure",
        "figcaption",
        "address",
        "hgroup",
        "search",
        "fieldset",
        "legend",
        "form",
        "dialog",
        "center",
        "menu",
    }
)
_STAGE1_COMPLEX_BLOCKQUOTE_TAGS: frozenset[str] = (_STAGE1_COMPLEX_LIST_TAGS - {"p"}) | {"br"}
_LIST_SHIELD_WORD_RE = re.compile(r"[^\w\s]+|_")
_LIST_SHIELD_BQ_PREFIX_RE = re.compile(r"^(?P<prefix>(?:[ \t]*>[ \t]*)*)")


def _canonicalize_menu_lists(root: lxml.html.HtmlElement) -> None:
    """Convert ``<menu>`` elements containing direct ``<li>`` children to ``<ul>`` in O(N)."""
    stack: list[lxml.html.HtmlElement] = [root]
    while stack:
        node = stack.pop()
        if not isinstance(node.tag, str):
            continue
        tag = node.tag.lower()
        if tag == "pre" or tag in _INLINE_CODE_TAGS:
            continue
        children = list(node)
        if tag == "menu" and any(isinstance(c.tag, str) and c.tag.lower() == "li" for c in children):
            node.tag = "ul"
        if children:
            stack.extend(reversed(children))


def _shield_complex_lists_in_dom(
    dom: lxml.html.HtmlElement,
    *,
    url: str,
    resolve_fragments: bool = False,
) -> tuple[str, list[str]]:
    """Render complex top-level lists/blockquotes/HTML5 blocks via Stage 2 in O(N)."""
    has_nonempty_text: set[Any] = set()
    has_complex_list_desc: set[Any] = set()
    has_complex_bq_desc: set[Any] = set()
    pre_stack: list[tuple[lxml.html.HtmlElement, int]] = [(dom, 0)]
    while pre_stack:
        cur, stage = pre_stack.pop()
        if not isinstance(cur.tag, str):
            continue
        if stage == 0:
            pre_stack.append((cur, 1))
            children = list(cur)
            if children:
                pre_stack.extend((c, 0) for c in reversed(children))
            continue
        children = list(cur)
        if (cur.text and cur.text.strip()) or any(
            (c in has_nonempty_text) or (c.tail and c.tail.strip()) for c in children
        ):
            has_nonempty_text.add(cur)
        if any(
            (isinstance(c.tag, str) and c.tag.lower() in _STAGE1_COMPLEX_LIST_TAGS)
            or (c in has_complex_list_desc)
            for c in children
        ):
            has_complex_list_desc.add(cur)
        if any(
            (isinstance(c.tag, str) and c.tag.lower() in _STAGE1_COMPLEX_BLOCKQUOTE_TAGS)
            or (c in has_complex_bq_desc)
            for c in children
        ):
            has_complex_bq_desc.add(cur)

    list_nonce = ""
    serialized = ""
    shielded_lists: list[str] = []
    unwrapped_ancestors: set[Any] = set()
    deferred_removals: dict[lxml.html.HtmlElement, str | None] = {}
    stack: list[tuple[lxml.html.HtmlElement, bool, bool, bool, bool, bool]] = [
        (dom, False, False, False, False, False)
    ]
    while stack:
        node, in_table, in_list, in_blockquote, in_form, in_inline = stack.pop()
        if not isinstance(node.tag, str):
            continue
        tag = node.tag.lower()
        if tag == "pre" or tag in _INLINE_CODE_TAGS:
            continue
        should_shield = (
            not in_table
            and not in_list
            and not in_blockquote
            and not in_form
            and (
                (tag in ("ul", "ol") and node in has_complex_list_desc)
                or (tag == "blockquote" and node in has_complex_bq_desc)
                or (
                    not in_inline
                    and tag in ("figure", "details", "fieldset")
                    and node in has_nonempty_text
                )
            )
        )
        if should_shield:
            parent = node.getparent()
            if parent is not None:
                wrapper = lxml.html.Element("div")
                node_copy = deepcopy(node)
                node_copy.tail = None
                form_mutations: dict[lxml.html.HtmlElement, str | None] = {}
                f_stack: list[lxml.html.HtmlElement] = list(reversed(list(node_copy)))
                while f_stack:
                    cur_f = f_stack.pop()
                    if not isinstance(cur_f.tag, str):
                        continue
                    if cur_f.tag.lower() == "form":
                        form_mutations[cur_f] = " "
                        continue
                    f_children = list(cur_f)
                    if f_children:
                        f_stack.extend(reversed(f_children))
                if form_mutations:
                    _apply_element_mutations(form_mutations)
                wrapper.append(node_copy)
                rendered = _extract_stage2_markdownify(
                    wrapper, url=url, resolve_fragments=resolve_fragments
                )
                if rendered:
                    if not list_nonce:
                        serialized = lxml.html.tostring(dom, encoding="unicode")
                        list_nonce = f"TL{secrets.token_hex(8).upper()}"
                        while list_nonce in serialized:
                            list_nonce = f"TL{secrets.token_hex(8).upper()}"
                    idx = len(shielded_lists)
                    shielded_lists.append(rendered)
                    plain_preview = re.sub(r"\s+", " ", node_copy.text_content()).strip()
                    safe_words = re.sub(r"\s+", " ", _LIST_SHIELD_WORD_RE.sub(" ", plain_preview)).strip()
                    if len(safe_words) > 2000:
                        safe_words = safe_words[:2000].rstrip()
                    placeholder = lxml.html.Element("p")
                    placeholder.text = (
                        f"{list_nonce}LS{idx}X {safe_words} {list_nonce}LE{idx}X"
                        if safe_words
                        else f"{list_nonce}LS{idx}X {list_nonce}LE{idx}X"
                    )
                    placeholder.tail = node.tail
                    parent.replace(node, placeholder)
                    anc = parent
                    while anc is not None and anc not in unwrapped_ancestors:
                        unwrapped_ancestors.add(anc)
                        atag = anc.tag.lower() if isinstance(anc.tag, str) else ""
                        if atag in _INLINE_WRAP_PRE_TAGS:
                            if atag == "a":
                                href = anc.get("href")
                                safe = (
                                    _resolve_and_check_url(
                                        href, url, resolve_fragments=resolve_fragments, allow_empty=True
                                    )
                                    if href is not None
                                    else None
                                )
                                anc.tag = "div"
                                anc.attrib.pop("href", None)
                                if safe:
                                    a_el = lxml.html.Element("a", href=safe)
                                    a_el.text = safe
                                    anc.append(a_el)
                            else:
                                anc.tag = "div"
                        anc = anc.getparent()
                    continue
                if form_mutations:
                    deferred_removals[node] = " "
                    continue
        children = list(node)
        if children:
            next_in_table = in_table or tag == "table"
            next_in_list = in_list or tag in ("ul", "ol")
            next_in_blockquote = in_blockquote or tag == "blockquote"
            next_in_form = in_form or tag == "form"
            next_in_inline = in_inline or tag in _STAGE1_NORM_INLINE_ANCESTOR_TAGS
            stack.extend(
                (child, next_in_table, next_in_list, next_in_blockquote, next_in_form, next_in_inline)
                for child in reversed(children)
            )
    if deferred_removals:
        _apply_element_mutations(deferred_removals)
    return list_nonce, shielded_lists


def _restore_shielded_lists(text: str, list_nonce: str, shielded_lists: list[str]) -> str:
    """Restore shielded Stage-2-rendered complex lists/blockquotes in a provably O(N) pass."""
    if not list_nonce or not shielded_lists:
        return text
    ls_marker = f"{list_nonce}LS"
    le_marker = f"{list_nonce}LE"
    if ls_marker not in text and le_marker not in text:
        return text
    n_lists = len(shielded_lists)
    max_idx_len = len(str(max(n_lists - 1, 0)))
    esc_nonce = re.escape(list_nonce)
    tok_re = re.compile(rf"{esc_nonce}L(?P<kind>[SE])(?P<idx>\d+)X")
    stray_re = re.compile(rf"{esc_nonce}L[SE]\d*X?")
    multi_ws_re = re.compile(r"[ \t]{2,}")

    def _strip_stray(s: str) -> str:
        if ls_marker not in s and le_marker not in s:
            return s
        return multi_ws_re.sub(" ", stray_re.sub("", s))

    def _format_block(idx: int, prefix: str, empty_prefix: str) -> list[str]:
        block = shielded_lists[idx]
        if not prefix:
            return block.split("\n")
        return [f"{prefix}{ln}" if ln else empty_prefix for ln in block.split("\n")]

    out_lines: list[str] = []
    pending_post_sep: str | None = None
    for line in text.split("\n"):
        if pending_post_sep is not None:
            if (
                line.strip()
                and line.rstrip(" \t") != pending_post_sep
                and (pending_post_sep == "" or line.lstrip(" \t").startswith(">"))
            ):
                out_lines.append(pending_post_sep)
            pending_post_sep = None
        if ls_marker not in line:
            out_lines.append(_strip_stray(line) if le_marker in line else line)
            continue
        pm = _LIST_SHIELD_BQ_PREFIX_RE.match(line)
        assert pm is not None
        raw_prefix = pm.group("prefix")
        prefix = f"{raw_prefix} " if raw_prefix.endswith(">") else raw_prefix
        empty_prefix = raw_prefix.rstrip(" \t")
        body = line[len(raw_prefix) :]

        tokens: list[tuple[int, int, str, int]] = []
        le_map: dict[int, list[tuple[int, int]]] = {}
        for m in tok_re.finditer(body):
            idx_str = m.group("idx")
            if len(idx_str) > max_idx_len:
                continue
            idx = int(idx_str)
            if not (0 <= idx < n_lists):
                continue
            s_pos, e_pos = m.span()
            kind = m.group("kind")
            tokens.append((s_pos, e_pos, kind, idx))
            if kind == "E":
                le_map.setdefault(idx, []).append((s_pos, e_pos))

        le_ptr: dict[int, int] = {}
        emit_pos = 0
        min_tok_start = 0
        found_any = False
        for start, end, kind, idx in tokens:
            if kind != "S" or start < min_tok_start:
                continue
            le_list = le_map.get(idx)
            if le_list is None:
                continue
            ptr = le_ptr.get(idx, 0)
            while ptr < len(le_list) and le_list[ptr][0] < end:
                ptr += 1
            le_ptr[idx] = ptr
            if ptr >= len(le_list):
                continue
            _le_start, le_end = le_list[ptr]
            le_ptr[idx] = ptr + 1
            before = _strip_stray(body[emit_pos:start]).strip(" \t")
            if before:
                if found_any:
                    out_lines.append(empty_prefix)
                out_lines.append(f"{prefix}{before}")
                out_lines.append(empty_prefix)
            elif found_any or (
                out_lines and out_lines[-1].rstrip(" \t") != empty_prefix and out_lines[-1].strip() != ""
            ):
                out_lines.append(empty_prefix)
            out_lines.extend(_format_block(idx, prefix, empty_prefix))
            emit_pos = le_end
            min_tok_start = le_end
            found_any = True

        if not found_any:
            cleaned = _strip_stray(body).strip(" \t")
            if cleaned:
                out_lines.append(f"{prefix}{cleaned}")
            elif empty_prefix:
                out_lines.append(empty_prefix)
            else:
                out_lines.append("")
        else:
            after = _strip_stray(body[emit_pos:]).strip(" \t")
            if after:
                out_lines.append(empty_prefix)
                out_lines.append(f"{prefix}{after}")
            else:
                pending_post_sep = empty_prefix
    return "\n".join(out_lines)


_STAGE1_CONTAINER_TO_DIV_TAGS: frozenset[str] = frozenset(
    {"figure", "details", "fieldset", "dialog", "address", "hgroup", "search", "center", "menu"}
)
_STAGE1_CAPTION_TO_P_TAGS: frozenset[str] = frozenset({"figcaption", "summary", "legend"})
_STAGE1_FLOW_CONTAINERS: frozenset[str] = frozenset(
    {"div", "section", "article", "main", "blockquote", "body"}
)
_STAGE1_ALL_BLOCK_TAGS: frozenset[str] = (
    _STAGE1_FLOW_CONTAINERS
    | _STAGE1_CONTAINER_TO_DIV_TAGS
    | _STAGE1_CAPTION_TO_P_TAGS
    | frozenset(
        {
            "p",
            "header",
            "footer",
            "aside",
            "nav",
            "pre",
            "ul",
            "ol",
            "li",
            "dl",
            "dt",
            "dd",
            "table",
            "thead",
            "tbody",
            "tfoot",
            "tr",
            "td",
            "th",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "hr",
            "form",
        }
    )
)
_STAGE1_NORM_SKIP_SUBTREE_TAGS: frozenset[str] = frozenset(
    {"pre", "head", "table", "ul", "ol", "dl", "form"}
)
_STAGE1_NORM_INLINE_ANCESTOR_TAGS: frozenset[str] = _INLINE_WRAP_PRE_TAGS | frozenset(
    {
        "span",
        "q",
        "cite",
        "abbr",
        "time",
        "small",
        "label",
        "button",
        "sub",
        "sup",
        "bdi",
        "bdo",
        "ruby",
        "rt",
        "rp",
    }
)


def _has_alnum(text: str | None) -> bool:
    return bool(text) and any(ch.isalnum() for ch in text)


def _flush_stage1_inline_run(
    parent: lxml.html.HtmlElement,
    before_block: lxml.html.HtmlElement | None,
    lead_text: str | None,
    inline_run: list[Any],
    has_block: set[Any],
    has_nonlink_text: set[Any],
    has_nonlink_prose: set[Any],
) -> None:
    has_lead = bool(lead_text and lead_text.strip())
    is_sole_bare_anchor = (
        not has_lead
        and len(inline_run) == 1
        and isinstance(inline_run[0].tag, str)
        and inline_run[0].tag.lower() == "a"
        and not (inline_run[0].tail and inline_run[0].tail.strip())
    )
    if not is_sole_bare_anchor and (
        has_lead or any(isinstance(x.tag, str) or (x.tail and x.tail.strip()) for x in inline_run)
    ):
        p = parent.makeelement("p")
        p_has_nonlink = _has_alnum(lead_text) or any(
            (x in has_nonlink_text) or _has_alnum(x.tail) for x in inline_run
        )
        p.text = lead_text
        p.extend(inline_run)
        if before_block is not None:
            before_block.addprevious(p)
        else:
            parent.append(p)
        has_block.add(p)
        if p_has_nonlink:
            has_nonlink_text.add(p)
            has_nonlink_prose.add(p)
    inline_run.clear()


def _normalize_stage1_block_containers(
    dom: lxml.html.HtmlElement,
    *,
    wrap_anonymous: bool = True,
) -> None:
    """Normalize HTML5 block containers and wrap anonymous inline runs in ``<p>`` in-place.

    In-place ``addprevious`` / ``append`` insertion avoids detaching unchanged block subtrees
    (linear in Python operations and on HTML parsed by ``libxml2``, whose depth is <= 255).
    """
    has_block: set[Any] = set()
    has_nonlink_text: set[Any] = set()
    has_nonlink_prose: set[Any] = set()
    stack: list[tuple[lxml.html.HtmlElement, int, bool]] = [(dom, 0, False)]
    while stack:
        node, stage, in_inline = stack.pop()
        if not isinstance(node.tag, str):
            continue
        tag = node.tag.lower()
        if stage == 0:
            if tag in _STAGE1_NORM_SKIP_SUBTREE_TAGS:
                if tag in _STAGE1_ALL_BLOCK_TAGS:
                    has_block.add(node)
                continue
            children = list(node)
            stack.append((node, 1, in_inline))
            if children:
                child_in_inline = (
                    in_inline
                    or tag in _STAGE1_NORM_INLINE_ANCESTOR_TAGS
                    or tag in _INLINE_CODE_TAGS
                )
                stack.extend((child, 0, child_in_inline) for child in reversed(children))
            continue

        children = list(node)
        if tag != "a" and (
            _has_alnum(node.text)
            or any((c in has_nonlink_text) or _has_alnum(c.tail) for c in children)
        ):
            has_nonlink_text.add(node)
        if in_inline or tag in _STAGE1_NORM_INLINE_ANCESTOR_TAGS or tag in _INLINE_CODE_TAGS:
            continue
        child_has_block = any(
            (isinstance(c.tag, str) and c.tag.lower() in _STAGE1_ALL_BLOCK_TAGS) or (c in has_block)
            for c in children
        )
        if child_has_block or tag in _STAGE1_ALL_BLOCK_TAGS:
            has_block.add(node)

        if tag in _STAGE1_CONTAINER_TO_DIV_TAGS:
            node.tag = "div"
            tag = "div"
        elif tag in _STAGE1_CAPTION_TO_P_TAGS:
            node.tag = "div" if child_has_block else "p"
            tag = node.tag
        elif tag == "p" and child_has_block:
            node.tag = "div"
            tag = "div"

        if wrap_anonymous and tag in _STAGE1_FLOW_CONTAINERS:
            needs_wrap = bool(node.text and node.text.strip()) or any(
                (
                    not (
                        (isinstance(c.tag, str) and c.tag.lower() in _STAGE1_ALL_BLOCK_TAGS)
                        or (c in has_block)
                    )
                    and (isinstance(c.tag, str) or (c.tail and c.tail.strip()))
                )
                or (
                    (
                        (isinstance(c.tag, str) and c.tag.lower() in _STAGE1_ALL_BLOCK_TAGS)
                        or (c in has_block)
                    )
                    and bool(c.tail and c.tail.strip())
                )
                for c in children
            )
            if needs_wrap:
                lead_text: str | None = node.text
                node.text = None
                inline_run: list[Any] = []
                for child in children:
                    is_blk = (
                        isinstance(child.tag, str) and child.tag.lower() in _STAGE1_ALL_BLOCK_TAGS
                    ) or (child in has_block)
                    if is_blk:
                        _flush_stage1_inline_run(
                            node,
                            child,
                            lead_text,
                            inline_run,
                            has_block,
                            has_nonlink_text,
                            has_nonlink_prose,
                        )
                        lead_text = child.tail
                        child.tail = None
                    else:
                        inline_run.append(child)
                _flush_stage1_inline_run(
                    node,
                    None,
                    lead_text,
                    inline_run,
                    has_block,
                    has_nonlink_text,
                    has_nonlink_prose,
                )

        cur_children = list(node)
        if tag == "p" and node in has_nonlink_text:
            has_nonlink_prose.add(node)
        elif (
            wrap_anonymous
            and tag in ("div", "section")
            and not node.get("class")
            and not node.get("id")
            and not node.get("role")
            and any(c in has_nonlink_prose for c in cur_children)
        ):
            has_nonlink_prose.add(node)
            if tag == "div":
                node.tag = "section"


def _escape_trailing_backslash_before_newline(md: str) -> str:
    """Double odd trailing backslash runs before newlines in prose so CommonMark keeps ``\\``."""
    if not md or "\\\n" not in md:
        return md
    segments = _iter_markdown_segments(md)
    out: list[str] = []
    changed = False
    n_segs = len(segments)
    for seg_idx, (kind, chunk) in enumerate(segments):
        if kind != "prose" or "\\" not in chunk:
            out.append(chunk)
            continue
        lines = chunk.split("\n")
        next_seg_head = segments[seg_idx + 1][1].split("\n", 1)[0] if seg_idx + 1 < n_segs else ""
        seg_changed = False
        for i, line in enumerate(lines):
            if not line.endswith("\\"):
                continue
            if i + 1 < len(lines):
                next_line = lines[i + 1]
                if i + 1 == len(lines) - 1 and not next_line and next_seg_head:
                    next_line = next_seg_head
            else:
                next_line = next_seg_head
            if not next_line.strip(" \t"):
                continue
            bs = 0
            j = len(line) - 1
            while j >= 0 and line[j] == "\\":
                bs += 1
                j -= 1
            if bs % 2 == 1:
                lines[i] = line + "\\"
                seg_changed = True
        if seg_changed:
            out.append("\n".join(lines))
            changed = True
        else:
            out.append(chunk)
    return "".join(out) if changed else md


def _escape_atx_trailing_hashes(body: str) -> str:
    """Escape the first ``#`` of a trailing CommonMark ATX closing hash sequence in O(N)."""
    hash_start = len(body)
    while hash_start > 0 and body[hash_start - 1] == "#":
        hash_start -= 1
    if hash_start < len(body) and (hash_start == 0 or body[hash_start - 1] in (" ", "\t")):
        return f"{body[:hash_start]}\\{body[hash_start:]}"
    return body


def _escape_atx_heading_lines(md: str) -> str:
    """Escape trailing ATX closing hash runs on prose heading lines in strict O(N)."""
    if not md or "#" not in md:
        return md
    segments = _iter_markdown_segments(md)
    out: list[str] = []
    changed = False
    for kind, chunk in segments:
        if kind != "prose" or "#" not in chunk:
            out.append(chunk)
            continue
        lines = chunk.split("\n")
        seg_changed = False
        for i, line in enumerate(lines):
            if "#" not in line:
                continue
            n = len(line)
            p = 0
            while p < n:
                sp = p
                while sp < n and sp - p < 3 and line[sp] == " ":
                    sp += 1
                if sp < n and line[sp] == ">":
                    p = sp + 1
                    if p < n and line[p] == " ":
                        p += 1
                else:
                    break
            sp = p
            while sp < n and sp - p < 3 and line[sp] == " ":
                sp += 1
            h_start = sp
            while sp < n and sp - h_start < 6 and line[sp] == "#":
                sp += 1
            h_len = sp - h_start
            if h_len == 0 or sp >= n or line[sp] not in (" ", "\t"):
                continue
            body_start = sp
            while body_start < n and line[body_start] in (" ", "\t"):
                body_start += 1
            body_end = n
            while body_end > body_start and line[body_end - 1] in (" ", "\t"):
                body_end -= 1
            if body_end <= body_start:
                continue
            body = line[body_start:body_end]
            new_body = _escape_atx_trailing_hashes(body)
            if new_body != body:
                lines[i] = f"{line[:body_start]}{new_body}{line[body_end:]}"
                seg_changed = True
        if seg_changed:
            out.append("\n".join(lines))
            changed = True
        else:
            out.append(chunk)
    return "".join(out) if changed else md


_STAGE1_ENTITY_BREAK_TAGS: frozenset[str] = (
    _BLOCK_SPLIT_TAGS
    | _HEADING_TAGS
    | frozenset(
        {
            "br",
            "hr",
            "table",
            "thead",
            "tbody",
            "tfoot",
            "tr",
            "td",
            "th",
            "caption",
            "colgroup",
            "col",
            "ul",
            "ol",
            "li",
            "dl",
            "dt",
            "dd",
            "html",
            "body",
            "head",
            "pre",
        }
    )
)
_STAGE1_ENTITY_FMT_TAGS: frozenset[str] = frozenset(
    {"a", "em", "i", "strong", "b", "del", "s", "strike"}
)


def _guard_stage1_md_entities(dom: lxml.html.HtmlElement, ws_sentinel: str) -> None:
    """Escape CommonMark §2.5 character references across transparent/empty tags in Stage 1 in O(N)."""
    if not ws_sentinel:
        return

    has_vis_text: dict[Any, bool] = {}
    vis_stack: list[tuple[lxml.html.HtmlElement, int]] = [(dom, 0)]
    while vis_stack:
        cur, st = vis_stack.pop()
        if cur in has_vis_text:
            continue
        if not isinstance(cur.tag, str):
            has_vis_text[cur] = False
            continue
        ctag = cur.tag.lower()
        if ctag == "wbr" or ctag in _STAGE1_DROPPED_TAGS:
            has_vis_text[cur] = False
            continue
        cur_children = list(cur)
        if not cur_children:
            has_vis_text[cur] = _has_visible_text(cur.text)
            continue
        if st == 0:
            vis_stack.append((cur, 1))
            for ch in reversed(cur_children):
                if ch not in has_vis_text:
                    vis_stack.append((ch, 0))
            continue
        has_vis_text[cur] = _has_visible_text(cur.text) or any(
            has_vis_text.get(ch, False) or _has_visible_text(ch.tail) for ch in cur_children
        )

    def _flush_run(run: list[tuple[lxml.html.HtmlElement, str]]) -> None:
        if not run:
            return
        n_refs = len(run)
        for r_idx, (owner, attr) in enumerate(run):
            raw = getattr(owner, attr)
            if not raw or "&" not in raw:
                continue
            out: list[str] = []
            changed = False
            raw_len = len(raw)
            for i, ch in enumerate(raw):
                if ch == "&":
                    if i + 34 <= raw_len:
                        is_ent = is_md_entity_at(raw, i)
                    else:
                        parts: list[str] = [raw[i:]]
                        total = raw_len - i
                        k_idx = r_idx + 1
                        while total < 34 and k_idx < n_refs:
                            nxt_raw = getattr(run[k_idx][0], run[k_idx][1]) or ""
                            if nxt_raw:
                                need = 34 - total
                                slice_txt = nxt_raw[:need]
                                parts.append(slice_txt)
                                total += len(slice_txt)
                            k_idx += 1
                        is_ent = is_md_entity_at("".join(parts), 0)
                    if is_ent:
                        out.append(f"\\&{ws_sentinel}")
                        changed = True
                        continue
                out.append(ch)
            if changed:
                setattr(owner, attr, "".join(out))
        run.clear()

    cur_run: list[tuple[lxml.html.HtmlElement, str]] = []
    stack: list[tuple[lxml.html.HtmlElement, int, bool]] = [(dom, 0, False)]
    while stack:
        node, stage, break_after = stack.pop()
        if stage == 1:
            if break_after:
                _flush_run(cur_run)
            if node.tail:
                cur_run.append((node, "tail"))
            continue
        if not isinstance(node.tag, str):
            if node.tail:
                cur_run.append((node, "tail"))
            continue
        tag = node.tag.lower()
        if tag == "wbr" or tag in _STAGE1_DROPPED_TAGS:
            if node.tail:
                cur_run.append((node, "tail"))
            continue
        if tag == "pre" or tag in _INLINE_CODE_TAGS:
            _flush_run(cur_run)
            if node.tail:
                cur_run.append((node, "tail"))
            continue
        if tag in _STAGE1_ENTITY_BREAK_TAGS:
            _flush_run(cur_run)
            if tag in ("br", "hr"):
                if node.tail:
                    cur_run.append((node, "tail"))
                continue
            if node.text:
                cur_run.append((node, "text"))
            stack.append((node, 1, True))
            children = list(node)
            if children:
                stack.extend((child, 0, False) for child in reversed(children))
            continue
        if tag in _STAGE1_ENTITY_FMT_TAGS:
            if not has_vis_text.get(node, False):
                if node.tail:
                    cur_run.append((node, "tail"))
                continue
            _flush_run(cur_run)
            if node.text:
                cur_run.append((node, "text"))
            stack.append((node, 1, True))
            children = list(node)
            if children:
                stack.extend((child, 0, False) for child in reversed(children))
            continue
        if node.text:
            cur_run.append((node, "text"))
        stack.append((node, 1, False))
        children = list(node)
        if children:
            stack.extend((child, 0, False) for child in reversed(children))
    _flush_run(cur_run)


def _extract_stage1_trafilatura(
    visible_tree: lxml.html.HtmlElement,
    *,
    url: str,
    resolve_fragments: bool = False,
) -> str:
    dom = deepcopy(visible_tree)
    _remove_elements_preserving_tails(list(dom.xpath("//base")))
    if url:
        for anchor in dom.iter("a"):
            href = anchor.get("href")
            if href is None:
                continue
            safe = _resolve_and_check_url(
                href, url, resolve_fragments=resolve_fragments, allow_empty=True
            )
            if safe is None:
                del anchor.attrib["href"]
            else:
                anchor.set("href", safe)
        for img_el in dom.iter("img"):
            src = (img_el.get("src") or "").strip(" \t\r\n\f")
            if not src or src.lower().startswith("data:image/"):
                continue
            safe = _resolve_and_check_url(src, url, resolve_fragments=resolve_fragments)
            if safe is None:
                img_el.attrib.pop("src", None)
            else:
                img_el.set("src", safe)
    post_dom_base = url if (url and urlsplit(url).scheme) else ""
    _remove_noise_elements(dom)
    _canonicalize_menu_lists(dom)
    list_nonce, shielded_lists = _shield_complex_lists_in_dom(
        dom, url=post_dom_base, resolve_fragments=resolve_fragments
    )
    _unwrap_inline_around_pre(dom, base_url=post_dom_base, resolve_fragments=resolve_fragments)
    promoted_figures = _replace_strike_images_with_alt(dom)
    _inline_figures_inside_inline_formatting(dom, stage2=False, initial_promoted=promoted_figures)
    _normalize_stage1_block_containers(dom, wrap_anonymous=False)
    _normalize_empty_anchors_in_dom(dom, base_url=post_dom_base, resolve_fragments=resolve_fragments)
    _hoist_table_captions_for_stage1(dom)
    _normalize_table_spans_for_stage1(dom)
    _flatten_stage1_table_cell_lists(dom)
    _canonicalize_stage1_code_tags(dom)
    _preserve_stage1_editorial_tags(dom)
    pre_ancestors = _neutralize_stage1_empty_inline(dom)
    _replace_empty_block_elements(dom, dropped_tags=_STAGE1_DROPPED_TAGS, pre_ancestors=pre_ancestors)
    _normalize_stage1_block_containers(dom)
    _normalize_strikethrough_in_dom(dom)
    _merge_adjacent_inline_code(
        dom,
        extra_transparent_wrappers=frozenset({"q"}),
        dropped_separator_tags=_STAGE1_DROPPED_TAGS,
        pre_ancestors=pre_ancestors,
    )
    _sanitize_stage1_anchor_contents(dom)
    _ensure_md_flanking_spaces_in_dom(dom, stage2=False)
    _collapse_lxml_inline_whitespace(dom)
    serialized_dom = lxml.html.tostring(dom, encoding="unicode")
    guard_sentinel = f"TMG{secrets.token_hex(6).upper()}X"
    while guard_sentinel in serialized_dom:
        guard_sentinel = f"TMG{secrets.token_hex(6).upper()}X"
    _escape_bangs_before_links_in_dom(
        dom,
        stage2=False,
        base_url=post_dom_base,
        resolve_fragments=resolve_fragments,
        math_guard=guard_sentinel,
    )
    _escape_stage1_anchor_trailing_bs(dom)
    nonce, pre_items, inline_items = _shield_code_in_dom(dom)
    ol_items, has_eli, has_br, has_ptx = _prepare_stage1_list_markers(
        dom, nonce, pre_ancestors=pre_ancestors
    )
    _strip_invisible_in_prose_dom(dom)
    _guard_stage1_md_entities(dom, guard_sentinel)
    ws_sentinel = _make_ws_sentinel(dom)
    _preserve_paragraph_inline_wrappers(dom, ws_sentinel)
    try:
        extracted = trafilatura.extract(
            dom,
            url=None,
            output_format="markdown",
            include_tables=True,
            include_links=True,
            include_formatting=True,
            include_comments=False,
            with_metadata=False,
        )
    except (etree.Error, ValueError, TypeError, AttributeError, KeyError, IndexError, RuntimeError):
        return ""
    if not extracted:
        return ""
    extracted = extracted.replace(ws_sentinel, "").replace(guard_sentinel, "")
    extracted = _restore_stage1_list_markers(
        extracted,
        nonce,
        ol_items,
        has_eli,
        has_pre=bool(pre_items),
        has_br=has_br,
        has_ptx=has_ptx,
    )
    sanitized = _sanitize_markdown_links(extracted, post_dom_base, resolve_fragments=resolve_fragments)
    restored = _restore_shielded_code(sanitized, nonce, pre_items, inline_items)
    restored = _restore_shielded_lists(restored, list_nonce, shielded_lists)
    return _escape_atx_heading_lines(
        _escape_trailing_backslash_before_newline(clean_markdown_text(restored))
    )


def _apply_element_mutations(mutations: dict[lxml.html.HtmlElement, str | None]) -> None:
    """Remove or replace elements with text in O(N), preserving tails via batched joins."""
    if not mutations:
        return
    by_parent: dict[lxml.html.HtmlElement, set[lxml.html.HtmlElement]] = {}
    for el in mutations:
        parent = el.getparent()
        if parent is not None:
            by_parent.setdefault(parent, set()).add(el)
    for parent, doomed in by_parent.items():
        prev_kept: lxml.html.HtmlElement | None = None
        pending_parts: list[str] = []
        to_detach: list[lxml.html.HtmlElement] = []
        for child in list(parent):
            if child in doomed:
                replacement = mutations[child]
                if replacement:
                    pending_parts.append(replacement)
                if child.tail:
                    pending_parts.append(child.tail)
                to_detach.append(child)
            else:
                if pending_parts:
                    extra = "".join(pending_parts)
                    if prev_kept is not None:
                        prev_kept.tail = (prev_kept.tail or "") + extra
                    else:
                        parent.text = (parent.text or "") + extra
                    pending_parts.clear()
                prev_kept = child
        if pending_parts:
            extra = "".join(pending_parts)
            if prev_kept is not None:
                prev_kept.tail = (prev_kept.tail or "") + extra
            else:
                parent.text = (parent.text or "") + extra
        for child in to_detach:
            parent.remove(child)


def _remove_elements_preserving_tails(elements: list[lxml.html.HtmlElement]) -> None:
    if not elements:
        return
    _apply_element_mutations(dict.fromkeys(elements))


def _collect_noise_elements(root: lxml.html.HtmlElement) -> list[lxml.html.HtmlElement]:
    landmark_ancestors: set[lxml.html.HtmlElement] = set()
    lm_stack: list[lxml.html.HtmlElement] = list(root)
    while lm_stack:
        cur = lm_stack.pop()
        if not isinstance(cur.tag, str):
            continue
        if cur.tag.lower() in {"main", "article"}:
            anc = cur.getparent()
            while anc is not None and anc is not root and anc not in landmark_ancestors:
                landmark_ancestors.add(anc)
                anc = anc.getparent()
        children = list(cur)
        if children:
            lm_stack.extend(children)
    to_remove: list[lxml.html.HtmlElement] = []
    stack: list[lxml.html.HtmlElement] = list(reversed(root))
    while stack:
        el = stack.pop()
        if _is_noise_element(el, landmark_ancestors=landmark_ancestors):
            to_remove.append(el)
            continue
        children = list(el)
        if children:
            stack.extend(reversed(children))
    return to_remove


_NOISE_SPACE_BLOCK_TAGS: frozenset[str] = _WS_STRIPPING_BLOCK_TAGS - frozenset(
    {"thead", "tbody", "tfoot", "tr", "td", "th"}
)


def _remove_noise_elements(root: lxml.html.HtmlElement) -> None:
    """Remove noise/hidden elements in O(N), spacing non-hidden removable block elements."""
    mutations: dict[lxml.html.HtmlElement, str | None] = {}
    for el in _collect_noise_elements(root):
        if (
            not _is_explicitly_hidden(el)
            and isinstance(el.tag, str)
            and el.tag.lower() in _NOISE_SPACE_BLOCK_TAGS
        ):
            mutations[el] = " "
        else:
            mutations[el] = None
    _apply_element_mutations(mutations)


def _contains_protected_landmark(el: lxml.html.HtmlElement) -> bool:
    for desc in el.iterdescendants():
        if isinstance(desc.tag, str) and desc.tag.lower() in {"main", "article"}:
            return True
    return False


def _is_explicitly_hidden(el: lxml.html.HtmlElement) -> bool:
    tag = el.tag.lower() if isinstance(el.tag, str) else ""
    if not tag:
        return False
    return tag in _ALWAYS_REMOVE_TAGS or el.get("hidden") is not None


def _is_noise_element(
    el: lxml.html.HtmlElement,
    *,
    landmark_ancestors: set[lxml.html.HtmlElement] | None = None,
) -> bool:
    if _is_explicitly_hidden(el):
        return True
    tag = el.tag.lower() if isinstance(el.tag, str) else ""
    if not tag or tag in _PROTECTED_TAGS:
        return False
    is_candidate = (
        tag in _CHROME_REMOVE_TAGS
        or (el.get("aria-hidden") or "").strip().lower() == "true"
        or (
            (el.get("role") or "").strip().lower() in {"dialog", "alertdialog"}
            and (el.get("aria-modal") or "").strip().lower() == "true"
        )
    )
    if not is_candidate:
        ident = f"{el.get('id') or ''} {el.get('class') or ''}".strip()
        is_candidate = bool(ident and _NOISE_ATTR_RE.search(ident))
    if not is_candidate:
        return False
    if landmark_ancestors is not None:
        return el not in landmark_ancestors
    return not _contains_protected_landmark(el)


def _extract_lang_from_attrs(tag: Any) -> str:
    if tag is None or not hasattr(tag, "get"):
        return ""
    for attr in ("data-language", "data-lang"):
        val = tag.get(attr)
        if isinstance(val, str) and val.strip():
            return val.strip().splitlines()[0].strip().lower()
    raw_classes = tag.get("class")
    if not raw_classes:
        return ""
    class_str = " ".join(raw_classes) if isinstance(raw_classes, (list, tuple)) else str(raw_classes)
    brush_match = _BRUSH_CLASS_RE.search(class_str)
    if brush_match:
        return brush_match.group(1).strip().rstrip(";").lower()
    lang_match = _LANG_CLASS_RE.search(class_str)
    if lang_match:
        return lang_match.group(1).strip().rstrip(";").lower()
    return ""


def _code_language_callback(el: Any) -> str:
    candidates: list[Any] = []
    name = getattr(el, "name", "")
    if name == "pre" and hasattr(el, "find"):
        code_child = el.find("code")
        if code_child is not None:
            candidates.append(code_child)
        candidates.append(el)
    else:
        candidates.append(el)
        parent = getattr(el, "parent", None)
        if parent is not None and getattr(parent, "name", "") == "pre":
            candidates.append(parent)
    parent = getattr(el, "parent", None)
    if parent is not None and getattr(parent, "name", "") in {"div", "figure"}:
        candidates.append(parent)
    for candidate in candidates:
        lang = _extract_lang_from_attrs(candidate)
        if lang:
            return lang
    return ""


def _escape_tilde_outside_code_and_urls(
    text: str,
    *,
    a_lit_sentinel: str = "",
    lt_sentinel: str = "",
) -> str:
    """Escape ``~`` outside inline code spans, autolinks, and link destinations in O(N)."""
    if "~" not in text:
        return text
    n = len(text)
    bt_positions: dict[int, list[int]] | None = None
    bt_ptrs: dict[int, int] = {}
    dest_index: (
        tuple[dict[int, int], dict[int, int], dict[int, int], dict[int, bool], dict[int, int]]
        | None
    ) = None

    def _find_matching_backticks(run_len: int, after: int) -> int:
        nonlocal bt_positions
        if bt_positions is None:
            bt_positions = {}
            p = 0
            while p < n:
                if text[p] == "`":
                    if a_lit_sentinel and text.endswith(a_lit_sentinel, 0, p):
                        p += 1
                        continue
                    q = p
                    while q < n and text[q] == "`":
                        q += 1
                    bt_positions.setdefault(q - p, []).append(p)
                    p = q
                else:
                    p += 1
        positions = bt_positions.get(run_len)
        if not positions:
            return -1
        ptr = bt_ptrs.get(run_len, 0)
        while ptr < len(positions) and positions[ptr] < after:
            ptr += 1
        bt_ptrs[run_len] = ptr
        return positions[ptr] if ptr < len(positions) else -1

    out: list[str] = []
    i = 0
    bs = 0
    while i < n:
        ch = text[i]
        if ch == "`" and bs % 2 == 0:
            if a_lit_sentinel and text.endswith(a_lit_sentinel, 0, i):
                out.append("`")
                i += 1
                bs = 0
                continue
            end = i
            while end < n and text[end] == "`":
                end += 1
            k = end - i
            close_pos = _find_matching_backticks(k, end)
            if close_pos != -1:
                out.append(text[i : close_pos + k])
                i = close_pos + k
            else:
                out.append(text[i:end])
                i = end
            bs = 0
            continue
        if (
            ch == "<"
            and bs % 2 == 0
            and not (lt_sentinel and text.endswith(lt_sentinel, 0, i))
        ):
            prefix = text[i + 1 : i + 9].lower()
            if prefix.startswith(("http://", "https://", "mailto:")):
                j = i + 1
                gt = -1
                while j < n:
                    c = text[j]
                    if c == ">":
                        gt = j
                        break
                    if c == "<" or c.isspace():
                        break
                    j += 1
                if gt != -1:
                    out.append(text[i : gt + 1])
                    i = gt + 1
                    bs = 0
                    continue
        if (
            ch == "]"
            and i + 1 < n
            and text[i + 1] == "("
            and bs % 2 == 0
            and not (a_lit_sentinel and text.endswith(a_lit_sentinel, 0, i))
        ):
            if dest_index is None:
                dest_index = _build_md_bare_dest_index(text)
            close_paren = _scan_md_inline_dest_and_title(text, i + 1, dest_index)
            if close_paren != -1:
                out.append(text[i : close_paren + 1])
                i = close_paren + 1
            else:
                out.append("](")
                i += 2
            bs = 0
            continue
        if ch == "~":
            out.append("\\~" if bs % 2 == 0 else "~")
            i += 1
            bs = 0
            continue
        out.append(ch)
        if ch == "\\":
            bs += 1
        else:
            bs = 0
        i += 1
    return "".join(out)


def _ws_inline_guard(text: str) -> str | None:
    cleaned = _strip_invisible_chars(text)
    if not cleaned:
        return ""
    if not cleaned.strip():
        return " "
    return None


def _collapse_edge_ws(ws: str) -> str:
    if not ws:
        return ""
    if all(ch in " \t\r\n" for ch in ws):
        return " "
    return ws.replace("\r", "").replace("\n", "")


def _unicode_chomp(text: str) -> tuple[str, str, str]:
    n = len(text)
    i = 0
    while i < n and text[i].isspace():
        i += 1
    if i == n:
        return (_collapse_edge_ws(text), "", "")
    j = n
    while j > i and text[j - 1].isspace():
        j -= 1
    return (_collapse_edge_ws(text[:i]), _collapse_edge_ws(text[j:]), text[i:j])


_HTML_WS_RUN_RE = re.compile(r"[ \t\r\n\f]+")
_BS4_IGNORED_NODES = (Comment, Doctype, ProcessingInstruction, Declaration)
_BS4_WS_SKIP_TAGS: frozenset[str] = frozenset({"script", "style"})
_BS4_WS_RAW_TAGS: frozenset[str] = frozenset({"pre"})
_BS4_WS_ATOMIC_RAW_TAGS: frozenset[str] = frozenset({"textarea"})
_BS4_WS_BREAK_TAGS: frozenset[str] = frozenset({"br", "hr"})
_BS4_WS_ROOT_TAGS: frozenset[str] = frozenset({"[document]", "html", "body", "head"})


def _collapse_lxml_inline_whitespace(root: lxml.html.HtmlElement) -> None:
    """Collapse ordinary HTML ASCII whitespace across inline boundaries on an lxml DOM in O(N).

    Leaves ``<pre>``, ``<textarea>``, internal ``<code>``/``<kbd>``/``<samp>`` spacing,
    and non-breaking spaces (``\\u00a0``) untouched.
    """

    def _get_slot(slot: tuple[lxml.html.HtmlElement, bool]) -> str:
        node, is_tail = slot
        return (node.tail if is_tail else node.text) or ""

    def _set_slot(slot: tuple[lxml.html.HtmlElement, bool], val: str) -> None:
        node, is_tail = slot
        if is_tail:
            node.tail = val or None
        else:
            node.text = val or None

    def _strip_trailing_space(state: list[Any]) -> None:
        last_slot = state[2]
        if last_slot is not None:
            txt = _get_slot(last_slot)
            if txt.endswith(" "):
                _set_slot(last_slot, txt[:-1])
            state[2] = None
        state[1] = False

    def _process_slot(slot: tuple[lxml.html.HtmlElement, bool], state: list[Any]) -> None:
        raw = _get_slot(slot)
        if not raw:
            return
        collapsed = _HTML_WS_RUN_RE.sub(" ", raw)
        if collapsed.startswith(" ") and (state[0] or state[1]):
            collapsed = collapsed[1:]
        if collapsed != raw:
            _set_slot(slot, collapsed)
        if not collapsed:
            return
        state[0] = False
        if collapsed.endswith(" "):
            state[1] = True
            state[2] = slot
        else:
            state[1] = False
            state[2] = None

    def _process_inline_code(el: lxml.html.HtmlElement, state: list[Any]) -> None:
        slots: list[tuple[lxml.html.HtmlElement, bool]] = []
        has_atom = False
        has_non_ws = False
        has_leading_ws = False
        has_trailing_ws = False

        def _visit_raw(slot: tuple[lxml.html.HtmlElement, bool]) -> None:
            nonlocal has_non_ws, has_leading_ws, has_trailing_ws
            raw = _get_slot(slot)
            if not raw:
                return
            slots.append(slot)
            if not has_non_ws and not has_atom:
                if raw[0] in _HTML_WS:
                    has_leading_ws = True
                if any(ch not in _HTML_WS for ch in raw):
                    has_non_ws = True
                    has_trailing_ws = raw[-1] in _HTML_WS
            else:
                has_trailing_ws = raw[-1] in _HTML_WS

        _visit_raw((el, False))
        c_stack: list[tuple[int, lxml.html.HtmlElement]] = []
        for child in reversed(list(el)):
            if child.tail:
                c_stack.append((1, child))
            c_stack.append((0, child))
        while c_stack:
            kind, child = c_stack.pop()
            if kind == 1:
                _visit_raw((child, True))
                continue
            if not isinstance(child.tag, str):
                continue
            cname = child.tag.lower()
            if cname in _BS4_WS_SKIP_TAGS:
                continue
            if cname in _BS4_WS_BREAK_TAGS:
                has_atom = True
                has_trailing_ws = False
            _visit_raw((child, False))
            for sub in reversed(list(child)):
                if sub.tail:
                    c_stack.append((1, sub))
                c_stack.append((0, sub))

        if not has_non_ws and not has_atom:
            if not has_leading_ws:
                return
            if state[0] or state[1]:
                for slot in slots:
                    _set_slot(slot, "")
            else:
                state[0] = False
                state[1] = True
                state[2] = None
            return
        if has_leading_ws:
            keep_one = not (state[0] or state[1])
            for slot in slots:
                raw = _get_slot(slot)
                stripped = raw.lstrip(_HTML_WS)
                if stripped != raw:
                    if keep_one:
                        _set_slot(slot, " " + stripped)
                        keep_one = False
                    else:
                        _set_slot(slot, stripped)
                if stripped:
                    break
        trailing_slot: tuple[lxml.html.HtmlElement, bool] | None = None
        if has_trailing_ws:
            keep_one = True
            for slot in reversed(slots):
                raw = _get_slot(slot)
                stripped = raw.rstrip(_HTML_WS)
                if stripped != raw:
                    if keep_one:
                        _set_slot(slot, stripped + " ")
                        trailing_slot = slot
                        keep_one = False
                    else:
                        _set_slot(slot, stripped)
                if stripped:
                    break
        state[0] = False
        state[1] = has_trailing_ws
        state[2] = trailing_slot

    # Frame format: (0, node) enter, (1, None) exit block, (2, node) tail, (3, None) exit inline.
    root_state: list[Any] = [True, False, None]
    state_stack: list[list[Any]] = [root_state]
    inline_depth = 0
    stack: list[tuple[int, lxml.html.HtmlElement | None]] = []
    if root.text:
        _process_slot((root, False), root_state)
    for child in reversed(list(root)):
        if child.tail:
            stack.append((2, child))
        stack.append((0, child))
    while stack:
        kind, obj = stack.pop()
        if kind == 1:
            _strip_trailing_space(state_stack.pop())
            outer = state_stack[-1]
            # Inside an inline wrapper, a nested block does not start a new prose line.
            outer[0] = inline_depth == 0
            outer[1] = False
            outer[2] = None
            continue
        if kind == 3:
            inline_depth -= 1
            continue
        if obj is None:
            continue
        if kind == 2:
            _process_slot((obj, True), state_stack[-1])
            continue
        if not isinstance(obj.tag, str):
            continue
        tname = obj.tag.lower()
        if tname in _BS4_WS_SKIP_TAGS:
            continue
        state = state_stack[-1]
        if tname in _BS4_WS_RAW_TAGS:
            _strip_trailing_space(state)
            state[0] = True
            state[1] = False
            state[2] = None
            continue
        if tname in _BS4_WS_ATOMIC_RAW_TAGS:
            if _extract_elem_code_text(obj):
                state[0] = False
                state[1] = False
                state[2] = None
            continue
        if tname in _BS4_WS_BREAK_TAGS:
            # Leave whitespace adjacent to <br>/<hr> intact for Stage 1's own <br> marker handling.
            state[0] = False
            state[1] = False
            state[2] = None
            continue
        if tname in _INLINE_CODE_TAGS:
            _process_inline_code(obj, state)
            continue
        if tname in _BLOCK_SPLIT_TAGS or tname in _BS4_WS_ROOT_TAGS:
            _strip_trailing_space(state)
            inner_state: list[Any] = [True, False, None]
            state_stack.append(inner_state)
            stack.append((1, None))
            if obj.text:
                _process_slot((obj, False), inner_state)
            for child in reversed(list(obj)):
                if child.tail:
                    stack.append((2, child))
                stack.append((0, child))
            continue
        inline_depth += 1
        stack.append((3, None))
        if obj.text:
            _process_slot((obj, False), state)
        for child in reversed(list(obj)):
            if child.tail:
                stack.append((2, child))
            stack.append((0, child))
    _strip_trailing_space(root_state)


def _bs4_video_has_media(el: Any) -> bool:
    if (el.attrs.get("src") or "").strip(" \t\r\n\f"):
        return True
    if (el.attrs.get("poster") or "").strip(" \t\r\n\f"):
        return True
    return any(
        (source.attrs.get("src") or "").strip(" \t\r\n\f")
        for source in el.find_all("source", attrs={"src": True})
    )


def _collapse_bs4_inline_whitespace(soup: Any) -> dict[int, str]:
    """Collapse ordinary HTML ASCII whitespace across inline boundaries in O(N).

    Returns a mapping ``id(NavigableString) -> normalized_text`` without mutating
    the BeautifulSoup tree (avoiding O(N^2) ``replace_with`` scans). Leaves
    ``<pre>``, ``<textarea>``, internal ``<code>``/``<kbd>``/``<samp>`` spacing,
    and non-breaking spaces (``\\u00a0``) untouched.
    """
    overrides: dict[int, str] = {}

    def _strip_trailing_space(state: list[Any]) -> None:
        last_node = state[2]
        if last_node is not None:
            last_id = id(last_node)
            txt = overrides.get(last_id, str(last_node))
            if txt.endswith(" "):
                overrides[last_id] = txt[:-1]
            state[2] = None
        state[1] = False

    def _process_inline_code(el: Any, state: list[Any]) -> None:
        text_nodes: list[Any] = []
        has_atom = False
        has_non_ws = False
        has_leading_ws = False
        has_trailing_ws = False
        c_stack: list[Any] = list(reversed(list(el.children)))
        while c_stack:
            child = c_stack.pop()
            if isinstance(child, _BS4_IGNORED_NODES):
                continue
            if isinstance(child, Tag):
                cname = (child.name or "").lower()
                if cname in _BS4_WS_SKIP_TAGS:
                    continue
                if cname in ("img", "br", "hr") or (cname == "video" and _bs4_video_has_media(child)):
                    has_atom = True
                    has_trailing_ws = False
                c_children = list(child.children)
                if c_children:
                    c_stack.extend(reversed(c_children))
            elif isinstance(child, NavigableString):
                raw = str(child)
                if not raw:
                    continue
                text_nodes.append(child)
                if not has_non_ws and not has_atom:
                    if raw[0] in _HTML_WS:
                        has_leading_ws = True
                    if any(ch not in _HTML_WS for ch in raw):
                        has_non_ws = True
                        has_trailing_ws = raw[-1] in _HTML_WS
                else:
                    has_trailing_ws = raw[-1] in _HTML_WS
        if not has_non_ws and not has_atom:
            if not has_leading_ws:
                return
            if state[0] or state[1]:
                for tnode in text_nodes:
                    overrides[id(tnode)] = ""
            else:
                state[0] = False
                state[1] = True
                state[2] = None
            return
        if has_leading_ws and (state[0] or state[1]):
            if state[2] is not None and not state[0]:
                _strip_trailing_space(state)
            else:
                for tnode in text_nodes:
                    raw = overrides.get(id(tnode), str(tnode))
                    stripped = raw.lstrip(_HTML_WS)
                    if stripped != raw:
                        overrides[id(tnode)] = stripped
                    if stripped:
                        break
        state[0] = False
        state[1] = has_trailing_ws
        state[2] = None

    # Frame format: (0, node) enter, (1, parent_state) exit block boundary.
    root_state: list[Any] = [True, False, None]
    state_stack: list[list[Any]] = [root_state]
    stack: list[tuple[int, Any]] = [(0, child) for child in reversed(list(soup.children))]
    while stack:
        kind, obj = stack.pop()
        if kind == 1:
            _strip_trailing_space(state_stack.pop())
            outer = state_stack[-1]
            outer[0] = True
            outer[1] = False
            outer[2] = None
            continue
        if isinstance(obj, _BS4_IGNORED_NODES):
            continue
        if isinstance(obj, NavigableString):
            raw = str(obj)
            if not raw:
                continue
            collapsed = _HTML_WS_RUN_RE.sub(" ", raw)
            state = state_stack[-1]
            if collapsed.startswith(" ") and (state[0] or state[1]):
                collapsed = collapsed[1:]
            if collapsed != raw:
                overrides[id(obj)] = collapsed
            if not collapsed:
                continue
            state[0] = False
            if collapsed.endswith(" "):
                state[1] = True
                state[2] = obj
            else:
                state[1] = False
                state[2] = None
            continue
        if not isinstance(obj, Tag):
            continue
        tname = (obj.name or "").lower()
        if tname in _BS4_WS_SKIP_TAGS:
            continue
        state = state_stack[-1]
        if tname in _BS4_WS_RAW_TAGS:
            _strip_trailing_space(state)
            state[0] = True
            state[1] = False
            state[2] = None
            continue
        if tname in _BS4_WS_ATOMIC_RAW_TAGS:
            has_text = any(
                isinstance(c, NavigableString) and not isinstance(c, _BS4_IGNORED_NODES) and bool(str(c))
                for c in obj.children
            )
            if has_text:
                state[0] = False
                state[1] = False
                state[2] = None
            continue
        if tname in _BS4_WS_BREAK_TAGS:
            _strip_trailing_space(state)
            state[0] = True
            state[1] = False
            state[2] = None
            continue
        if tname == "img":
            state[0] = False
            state[1] = False
            state[2] = None
            continue
        if tname in _INLINE_CODE_TAGS:
            _process_inline_code(obj, state)
            continue
        if tname in _BLOCK_SPLIT_TAGS or tname in _BS4_WS_ROOT_TAGS:
            _strip_trailing_space(state)
            state_stack.append([True, False, None])
            stack.append((1, None))
            children = list(obj.children)
            if children:
                stack.extend((0, child) for child in reversed(children))
            continue
        if tname == "video":
            children = list(obj.children)
            ws_nodes: list[Any] = []
            has_visible_child = False
            v_stack: list[tuple[Any, int]] = [(c, 1) for c in reversed(children)]
            while v_stack:
                vc, vdepth = v_stack.pop()
                if isinstance(vc, _BS4_IGNORED_NODES):
                    continue
                if isinstance(vc, NavigableString):
                    raw_vc = str(vc)
                    if raw_vc.strip(_HTML_WS):
                        has_visible_child = True
                        break
                    if raw_vc:
                        ws_nodes.append(vc)
                    continue
                if not isinstance(vc, Tag):
                    continue
                vc_name = (vc.name or "").lower()
                if vc_name in ("track", *_BS4_WS_SKIP_TAGS):
                    continue
                if vc_name == "source":
                    if vdepth >= 2 and (vc.attrs.get("src") or "").strip(" \t\r\n\f"):
                        has_visible_child = True
                        break
                    continue
                if vc_name in ("img", "svg", "iframe", "object", "embed", "canvas", "hr", "br"):
                    has_visible_child = True
                    break
                if vc_name in _BS4_WS_ATOMIC_RAW_TAGS:
                    if any(
                        isinstance(tc, NavigableString)
                        and not isinstance(tc, _BS4_IGNORED_NODES)
                        and bool(str(tc))
                        for tc in vc.children
                    ):
                        has_visible_child = True
                        break
                    continue
                next_vdepth = vdepth + 1 if vc_name == "video" else vdepth
                if vc_name == "video" and (
                    (vc.attrs.get("src") or "").strip(" \t\r\n\f")
                    or (vc.attrs.get("poster") or "").strip(" \t\r\n\f")
                ):
                    has_visible_child = True
                    break
                vc_children = list(vc.children)
                if vc_children:
                    v_stack.extend((sub, next_vdepth) for sub in reversed(vc_children))
            if has_visible_child:
                stack.extend((0, child) for child in reversed(children))
            else:
                for wn in ws_nodes:
                    overrides[id(wn)] = ""
                if _bs4_video_has_media(obj):
                    state[0] = False
                    state[1] = False
                    state[2] = None
            continue
        children = list(obj.children)
        if children:
            stack.extend((0, child) for child in reversed(children))
    _strip_trailing_space(root_state)
    return overrides


class _SafeFenceMarkdownConverter(markdownify.MarkdownConverter):
    """MarkdownConverter emitting CommonMark fences longer than any embedded run."""

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self._pre_ancestors: set[int] = set()
        self._table_meta: dict[int, dict[str, Any]] = {}
        self._ol_item_numbers: dict[int, int] = {}
        self._ol_indexed: set[int] = set()
        self._ul_depths: dict[int, int] = {}
        self._video_emits_link_cache: dict[int, bool] = {}
        self._ancestor_video_link_cache: dict[int, bool] = {}
        self._ancestor_a_href_cache: dict[int, bool] = {}
        self._table_row_overflow: dict[int, list[str]] = {}
        self._text_overrides: dict[int, str] = {}
        self._md_block_sentinel: str = ""
        self._md_lt_sentinel: str = ""
        self._md_a_lit_sentinel: str = ""
        self._md_amp_sentinel: str = ""
        self._md_bs_done_sentinel: str = ""

    def convert_soup(self, soup: Any) -> Any:
        self._text_overrides = _collapse_bs4_inline_whitespace(soup)
        try:
            return super().convert_soup(soup)
        finally:
            self._text_overrides = {}

    def process_text(self, el: Any, parent_tags: Any = None) -> str:
        if parent_tags is None:
            parent_tags = set()
        if "pre" in parent_tags:
            return super().process_text(el, parent_tags=parent_tags)
        text = self._text_overrides.get(id(el), str(el))
        if "_noformat" not in parent_tags:
            text = self.escape(text, parent_tags)
        return text

    def _resolve_a_literals(self, text: str, *, double_trailing_bs: bool = True) -> str:
        if not text:
            return text
        a_lit = self._md_a_lit_sentinel
        if a_lit and a_lit in text:
            n = len(text)
            a_len = len(a_lit)
            out: list[str] = []
            i = 0
            while i < n:
                pos = text.find(a_lit, i)
                if pos == -1:
                    break
                if pos > i:
                    out.append(text[i:pos])
                ch_pos = pos + a_len
                if ch_pos < n and text[ch_pos] in ("`", "[", "]"):
                    k = 0
                    for chunk in reversed(out):
                        j = len(chunk) - 1
                        while j >= 0 and chunk[j] == "\\":
                            k += 1
                            j -= 1
                        if j >= 0:
                            break
                    out.append("\\" * (k + 1))
                    out.append(text[ch_pos])
                    i = ch_pos + 1
                else:
                    i = ch_pos
            if i < n:
                out.append(text[i:])
            resolved = "".join(out)
        else:
            resolved = text
        if double_trailing_bs:
            end_k = 0
            j = len(resolved) - 1
            while j >= 0 and resolved[j] == "\\":
                end_k += 1
                j -= 1
            if end_k > 0:
                resolved += "\\" * end_k
        return resolved

    def _escape_attr_inline(self, val: str, parent_tags: Any) -> str:
        if "_noformat" in parent_tags:
            return self.escape(val, parent_tags)
        val = _strip_invisible_chars(val)
        if "\\" in val:
            s_out: list[str] = []
            si = 0
            sn = len(val)
            while si < sn:
                if val[si] == "\\":
                    sj = si
                    while sj < sn and val[sj] == "\\":
                        sj += 1
                    srun = sj - si
                    if sj == sn:
                        s_out.append("\\" * (srun * 2))
                        s_out.append(self._md_bs_done_sentinel)
                    elif val[sj] in "<[]`":
                        s_out.append("\\" * srun)
                    elif srun >= 2 or val[sj] in _CM_ASCII_PUNCT:
                        s_out.append("\\" * (srun * 2))
                    else:
                        s_out.append("\\")
                    si = sj
                else:
                    s_out.append(val[si])
                    si += 1
            val = "".join(s_out)
        escaped = self.escape(val, parent_tags)
        if not val:
            return escaped
        return f"{self._md_bs_done_sentinel}{escaped}"

    def _skip_sentinels(self, text: str, pos: int) -> int:
        n = len(text)
        lt_s = self._md_lt_sentinel
        blk_s = self._md_block_sentinel
        al_s = self._md_a_lit_sentinel
        am_s = self._md_amp_sentinel
        bd_s = self._md_bs_done_sentinel
        while pos < n:
            if lt_s and text.startswith(lt_s, pos):
                pos += len(lt_s)
            elif blk_s and text.startswith(blk_s, pos):
                pos += len(blk_s)
            elif al_s and text.startswith(al_s, pos):
                pos += len(al_s)
            elif am_s and text.startswith(am_s, pos):
                pos += len(am_s)
            elif bd_s and text.startswith(bd_s, pos):
                pos += len(bd_s)
            else:
                break
        return pos

    def _resolve_literal_amp(self, text: str) -> str:
        amp_s = self._md_amp_sentinel
        if not text or not amp_s or amp_s not in text:
            return text
        n = len(text)
        amp_len = len(amp_s)
        out: list[str] = []
        i = 0
        while i < n:
            pos = text.find(amp_s, i)
            if pos == -1:
                break
            if pos > i:
                out.append(text[i:pos])
            amp_pos = pos + amp_len
            if amp_pos < n and text[amp_pos] == "&":
                cand_parts: list[str] = ["&"]
                scan = amp_pos + 1
                collected = 1
                while collected < 34 and scan < n:
                    next_scan = self._skip_sentinels(text, scan)
                    if next_scan != scan:
                        scan = next_scan
                        continue
                    c = text[scan]
                    cand_parts.append(c)
                    collected += 1
                    scan += 1
                    if c == ";":
                        break
                if is_md_entity_at("".join(cand_parts), 0):
                    out.append("\\")
                out.append("&")
                i = amp_pos + 1
            else:
                i = amp_pos
        if i < n:
            out.append(text[i:])
        return "".join(out)

    def _resolve_literal_lt(self, text: str) -> str:
        lt_sentinel = self._md_lt_sentinel
        if not text or not lt_sentinel or lt_sentinel not in text:
            return text
        n = len(text)
        lt_len = len(lt_sentinel)
        out: list[str] = []
        i = 0
        while i < n:
            pos = text.find(lt_sentinel, i)
            if pos == -1:
                break
            if pos > i:
                out.append(text[i:pos])
            lt_pos = pos + lt_len
            if lt_pos < n and text[lt_pos] == "<":
                nxt_pos = self._skip_sentinels(text, lt_pos + 1)
                needs_escape = False
                if nxt_pos < n:
                    nxt_ch = text[nxt_pos]
                    if (nxt_ch.isascii() and nxt_ch.isalpha()) or nxt_ch in ("/", "!", "?"):
                        needs_escape = True
                    elif nxt_ch in _CM_EMAIL_LOCAL_CHARS:
                        cand_parts: list[str] = ["<"]
                        scan = nxt_pos
                        while scan < n:
                            next_scan = self._skip_sentinels(text, scan)
                            if next_scan != scan:
                                scan = next_scan
                                continue
                            c = text[scan]
                            if c == ">":
                                cand_parts.append(">")
                                needs_escape = is_md_html_or_autolink_open("".join(cand_parts), 0)
                                break
                            if c in _CM_EMAIL_LOCAL_CHARS or c == "@":
                                cand_parts.append(c)
                                scan += 1
                            else:
                                break
                if needs_escape:
                    k = 0
                    for chunk in reversed(out):
                        j = len(chunk) - 1
                        while j >= 0 and chunk[j] == "\\":
                            k += 1
                            j -= 1
                        if j >= 0:
                            break
                    out.append("\\" * (k + 1))
                else:
                    k = 0
                    for chunk in reversed(out):
                        j = len(chunk) - 1
                        while j >= 0 and chunk[j] == "\\":
                            k += 1
                            j -= 1
                        if j >= 0:
                            break
                    if k > 0:
                        out.append("\\" * k)
                out.append("<")
                i = lt_pos + 1
            else:
                i = lt_pos
        if i < n:
            out.append(text[i:])
        return "".join(out)

    def _mark_block_lines(self, out: str) -> str:
        sentinel = self._md_block_sentinel
        if not out or not sentinel:
            return out
        parts: list[str] = []
        for ln in out.split("\n"):
            if not ln.strip(" \t"):
                parts.append(ln)
                continue
            pos = 0
            n = len(ln)
            while pos < n and ln[pos] == " ":
                pos += 1
            if ln.startswith(sentinel, pos):
                parts.append(ln)
            else:
                parts.append(f"{ln[:pos]}{sentinel}{ln[pos:]}")
        return "\n".join(parts)

    def _escape_unmarked_lines(self, text: str) -> str:
        text = self._resolve_literal_lt(text)
        text = self._resolve_literal_amp(text)
        text = self._resolve_a_literals(text, double_trailing_bs=False)
        sentinel = self._md_block_sentinel
        if not text or not sentinel:
            return text
        out_lines: list[str] = []
        prev_nonempty = False
        for ln in text.split("\n"):
            if not ln.strip(" \t"):
                out_lines.append(ln)
                prev_nonempty = False
                continue
            pos = 0
            n = len(ln)
            while pos < n and ln[pos] == " ":
                pos += 1
            if ln.startswith(sentinel, pos):
                out_lines.append(ln)
            else:
                out_lines.append(_escape_leading_md_block_marker(ln, allow_setext=prev_nonempty))
            prev_nonempty = True
        return "\n".join(out_lines)

    def escape(self, text: str, parent_tags: Any) -> str:
        text = super().escape(text, parent_tags)
        if "_noformat" not in parent_tags:
            if "_" in text or "~~" in text:
                out: list[str] = []
                i = 0
                n = len(text)
                changed = False
                while i < n:
                    ch = text[i]
                    if ch == "_":
                        prev_alnum = i > 0 and text[i - 1].isalnum()
                        next_alnum = i + 1 < n and text[i + 1].isalnum()
                        if not (prev_alnum and next_alnum):
                            out.append(r"\_")
                            changed = True
                        else:
                            out.append("_")
                        i += 1
                    elif ch == "~":
                        j = i
                        while j < n and text[j] == "~":
                            j += 1
                        run_len = j - i
                        if run_len >= 2:
                            out.append(r"\~" * run_len)
                            changed = True
                        else:
                            out.append("~")
                        i = j
                    else:
                        out.append(ch)
                        i += 1
                if changed:
                    text = "".join(out)
            if "&" in text and self._md_amp_sentinel:
                text = text.replace("&", f"{self._md_amp_sentinel}&")
            if "<" in text and self._md_lt_sentinel:
                text = text.replace("<", f"{self._md_lt_sentinel}<")
            if self._md_a_lit_sentinel and ("`" in text or "[" in text or "]" in text):
                al = self._md_a_lit_sentinel
                text = text.replace("`", f"{al}`").replace("[", f"{al}[").replace("]", f"{al}]")
        return text

    def convert(self, html: str) -> str:
        self._pre_ancestors = set()
        self._table_meta = {}
        self._ol_item_numbers = {}
        self._ol_indexed = set()
        self._ul_depths = {}
        self._video_emits_link_cache = {}
        self._ancestor_video_link_cache = {}
        self._ancestor_a_href_cache = {}
        self._table_row_overflow = {}
        sentinel = f"MDBG{secrets.token_hex(4)}X"
        while sentinel in html:
            sentinel = f"MDBG{secrets.token_hex(4)}X"
        lt_sentinel = f"MDLT{secrets.token_hex(4)}X"
        while lt_sentinel in html or lt_sentinel == sentinel:
            lt_sentinel = f"MDLT{secrets.token_hex(4)}X"
        a_lit_sentinel = f"MDAL{secrets.token_hex(4)}X"
        while a_lit_sentinel in html or a_lit_sentinel in (sentinel, lt_sentinel):
            a_lit_sentinel = f"MDAL{secrets.token_hex(4)}X"
        amp_sentinel = f"MDAM{secrets.token_hex(4)}X"
        while amp_sentinel in html or amp_sentinel in (sentinel, lt_sentinel, a_lit_sentinel):
            amp_sentinel = f"MDAM{secrets.token_hex(4)}X"
        bs_done_sentinel = f"MDBD{secrets.token_hex(4)}X"
        while bs_done_sentinel in html or bs_done_sentinel in (
            sentinel,
            lt_sentinel,
            a_lit_sentinel,
            amp_sentinel,
        ):
            bs_done_sentinel = f"MDBD{secrets.token_hex(4)}X"
        self._md_block_sentinel = sentinel
        self._md_lt_sentinel = lt_sentinel
        self._md_a_lit_sentinel = a_lit_sentinel
        self._md_amp_sentinel = amp_sentinel
        self._md_bs_done_sentinel = bs_done_sentinel
        result = super().convert(html)
        result = self._escape_unmarked_lines(result)
        return (
            result.replace(sentinel, "")
            .replace(lt_sentinel, "")
            .replace(a_lit_sentinel, "")
            .replace(amp_sentinel, "")
            .replace(bs_done_sentinel, "")
        )

    def convert_hN(self, n: int, el: Any, text: str, parent_tags: Any) -> str:
        out = super().convert_hN(n, el, text, parent_tags)
        if "_inline" not in parent_tags:
            if str(self.options["heading_style"]).lower() == "atx":
                out_len = len(out)
                p = 0
                while p < out_len and out[p] in " \t\r\n":
                    p += 1
                h_start = p
                while p < out_len and p - h_start < 6 and out[p] == "#":
                    p += 1
                if p > h_start and p < out_len and out[p] in " \t":
                    body_start = p
                    while body_start < out_len and out[body_start] in " \t":
                        body_start += 1
                    body_end = out_len
                    while body_end > body_start and out[body_end - 1] in " \t\r\n":
                        body_end -= 1
                    if body_end > body_start and "\n" not in out[body_start:body_end]:
                        body = out[body_start:body_end]
                        new_body = _escape_atx_trailing_hashes(body)
                        if new_body != body:
                            out = f"{out[:body_start]}{new_body}{out[body_end:]}"
            return self._mark_block_lines(out)
        return out

    def convert_hr(self, el: Any, text: str, parent_tags: Any) -> str:
        return self._mark_block_lines(super().convert_hr(el, text, parent_tags))

    def convert_blockquote(self, el: Any, text: str, parent_tags: Any) -> str:
        if "_inline" not in parent_tags:
            text = self._escape_unmarked_lines(text)
            out = super().convert_blockquote(el, text, parent_tags)
            return self._mark_block_lines(out)
        return super().convert_blockquote(el, text, parent_tags)

    def convert_pre(self, el: Any, text: str, parent_tags: Any) -> str:
        if not text:
            return ""
        if "td" in parent_tags or "th" in parent_tags:
            formatted = _format_inline_code(text, in_table_cell=False)
            return f" {formatted} " if formatted else ""
        text = _strip_invisible_chars(text, strip_nonprintable=True)
        if not text:
            return ""
        code_language = self.options["code_language"]
        if self.options["code_language_callback"]:
            code_language = self.options["code_language_callback"](el) or code_language
        if code_language:
            lines = _strip_invisible_chars(str(code_language), strip_nonprintable=True).splitlines()
            code_language = lines[0].strip() if lines else ""

        strip_mode = self.options["strip_pre"]
        if strip_mode == markdownify.STRIP:
            text = markdownify.strip_pre(text)
        elif strip_mode == markdownify.STRIP_ONE:
            text = markdownify.strip1_pre(text)
        elif strip_mode is None:
            pass
        else:
            raise ValueError(f"Invalid value for strip_pre: {strip_mode}")

        if "`" in code_language:
            longest = max((len(m.group(0)) for m in _TILDE_RUN_RE.finditer(text)), default=0)
            fence = "~" * max(3, longest + 1)
        else:
            longest = max((len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(text)), default=0)
            fence = "`" * max(3, longest + 1)
        sep = " " if (code_language and code_language[0] == fence[0]) else ""
        cur = getattr(el, "parent", None)
        while cur is not None:
            cid = id(cur)
            if cid in self._pre_ancestors:
                break
            self._pre_ancestors.add(cid)
            cur = getattr(cur, "parent", None)
        return self._mark_block_lines(f"\n\n{fence}{sep}{code_language}\n{text}\n{fence}\n\n")

    def _convert_inline_code(self, el: Any, text: str, parent_tags: Any) -> str:
        if "_noformat" not in parent_tags:
            text = _strip_invisible_chars(text)
            if "pre" not in parent_tags and ("\n" in text or "\r" in text):
                text = re.sub(r"[\r\n]+", " ", text)
            prefix, suffix, inner = _unicode_chomp(text)
            if not inner:
                return " " if (prefix or suffix) else ""
            rendered = super().convert_code(el, inner, parent_tags)
            if rendered.startswith("```"):
                rendered = f"{self._md_block_sentinel}{rendered}"
            return f"{prefix}{rendered}{suffix}"
        return super().convert_code(el, text, parent_tags)

    def convert_code(self, el: Any, text: str, parent_tags: Any) -> str:
        return self._convert_inline_code(el, text, parent_tags)

    def convert_br(self, el: Any, text: str, parent_tags: Any) -> str:
        if "pre" in parent_tags:
            return "\n" + text
        if any(t in parent_tags for t in _INLINE_CODE_TAGS):
            return " " + text if text else " "
        return super().convert_br(el, text, parent_tags)

    def _convert_table_cell(self, el: Any, text: str) -> str:
        empty_before = 0
        eff_colspan = _parse_html_positive_int(el.attrs.get("colspan"), default=1, maximum=100)
        is_overflow = False
        tr_el = getattr(el, "parent", None)
        tr_parent = getattr(tr_el, "parent", None) if tr_el is not None else None
        table_el = (
            tr_parent
            if getattr(tr_parent, "name", None) == "table"
            else (getattr(tr_parent, "parent", None) if tr_parent is not None else None)
        )
        if table_el is not None and getattr(table_el, "name", None) == "table":
            meta = self._get_table_meta(table_el)
            planned = meta["cell_plan"].get(id(el))
            if planned is not None:
                empty_before, eff_colspan, is_overflow = planned
        cell = text.strip().replace("\n", " ").replace("|", "\\|")
        if is_overflow:
            if cell and tr_el is not None:
                self._table_row_overflow.setdefault(id(tr_el), []).append(cell)
            return ""
        return "  |" * empty_before + " " + cell + " |" * eff_colspan

    def convert_td(self, el: Any, text: str, parent_tags: Any) -> str:
        return self._convert_table_cell(el, text)

    def convert_th(self, el: Any, text: str, parent_tags: Any) -> str:
        return self._convert_table_cell(el, text)

    def _get_table_meta(self, table_el: Any) -> dict[str, Any]:
        tid = id(table_el)
        meta = self._table_meta.get(tid)
        if meta is not None:
            return meta
        first_table_row_id: int | None = None
        thead_tr_counts: dict[int, int] = {}
        first_tbody_no_prev_section: set[int] = set()
        has_thead = False
        seen_section = False
        cell_plan: dict[int, tuple[int, int, bool]] = {}
        row_emitted: dict[int, int] = {}
        max_cols = 0

        # Group consecutive direct <tr>s as implicit sections and explicit thead/tbody/tfoot as sections.
        sections: list[tuple[str, Any, list[Any]]] = []
        direct_run: list[Any] = []
        for child in table_el.children:
            cname = getattr(child, "name", None)
            if not cname or cname in ("caption", "colgroup", "col"):
                continue
            if cname == "tr":
                if first_table_row_id is None:
                    first_table_row_id = id(child)
                direct_run.append(child)
                seen_section = True
            elif cname in ("thead", "tbody", "tfoot"):
                if direct_run:
                    sections.append(("table", table_el, direct_run))
                    direct_run = []
                trs = [sub for sub in child.children if getattr(sub, "name", None) == "tr"]
                if trs and first_table_row_id is None:
                    first_table_row_id = id(trs[0])
                if cname == "thead":
                    thead_tr_counts[id(child)] = len(trs)
                    if trs:
                        has_thead = True
                elif cname == "tbody" and not seen_section:
                    first_tbody_no_prev_section.add(id(child))
                if trs:
                    sections.append((cname, child, trs))
                seen_section = True
        if direct_run:
            sections.append(("table", table_el, direct_run))

        for _sec_name, _sec_el, trs in sections:
            occupied: dict[int, int] = {}
            n_trs = len(trs)
            for idx, tr in enumerate(trs):
                sec_remaining_rows = n_trs - idx
                col = 0
                actual_emitted = 0
                for cell in tr.children:
                    if getattr(cell, "name", None) not in ("td", "th"):
                        continue
                    empty_before = 0
                    while occupied.get(col, 0) > 0 and col < _MAX_TABLE_COLS:
                        empty_before += 1
                        col += 1
                    colspan = _parse_html_positive_int(cell.attrs.get("colspan"), default=1, maximum=100)
                    raw_rs = _parse_html_nonneg_int(cell.attrs.get("rowspan"), default=1, maximum=sec_remaining_rows)
                    if col >= _MAX_TABLE_COLS:
                        cell_plan[id(cell)] = (0, 0, True)
                        continue
                    eff_colspan = min(colspan, _MAX_TABLE_COLS - col)
                    rowspan = sec_remaining_rows if raw_rs == 0 else raw_rs
                    cell_plan[id(cell)] = (empty_before, eff_colspan, False)
                    if rowspan > 1:
                        for c in range(col, col + eff_colspan):
                            occupied[c] = max(occupied.get(c, 0), rowspan)
                    col += eff_colspan
                    actual_emitted += empty_before + eff_colspan
                max_occ = max((c + 1 for c, rem in occupied.items() if rem > 0), default=0)
                row_width = min(max(col, max_occ), _MAX_TABLE_COLS)
                row_emitted[id(tr)] = actual_emitted
                max_cols = max(max_cols, row_width)
                expired = [c for c, rem in occupied.items() if rem <= 1]
                for c in expired:
                    del occupied[c]
                for c in occupied:
                    occupied[c] -= 1

        meta = {
            "first_table_row_id": first_table_row_id,
            "thead_tr_counts": thead_tr_counts,
            "has_thead": has_thead,
            "first_tbody_no_prev_section": first_tbody_no_prev_section,
            "cell_plan": cell_plan,
            "row_emitted": row_emitted,
            "max_cols": max_cols,
        }
        self._table_meta[tid] = meta
        return meta

    def convert_tr(self, el: Any, text: str, parent_tags: Any) -> str:
        overflow_parts = self._table_row_overflow.pop(id(el), None)
        cells = [c for c in el.children if getattr(c, "name", None) in ("td", "th")]
        parent = el.parent
        parent_name = getattr(parent, "name", None)
        table_el = parent if parent_name == "table" else (parent.parent if parent is not None else None)
        if table_el is None or getattr(table_el, "name", None) != "table":
            return super().convert_tr(el, text, parent_tags)
        meta = self._get_table_meta(table_el)
        max_cols = meta["max_cols"]
        if max_cols == 0:
            return ""
        is_first_row = id(el) == meta["first_table_row_id"]
        is_headrow = all(c.name == "th" for c in cells) or (
            parent_name == "thead" and meta["thead_tr_counts"].get(id(parent), 0) == 1
        )
        is_head_row_missing = (is_first_row and parent_name != "tbody") or (
            is_first_row and parent_name == "tbody" and not meta["has_thead"]
        )
        pad = max(0, max_cols - meta["row_emitted"].get(id(el), 0))
        if pad:
            text = text + "  |" * pad
        if overflow_parts and text.endswith("|"):
            overflow_str = " ".join(overflow_parts)
            text = f"{text[:-1].rstrip(' ')} {overflow_str} |"
        overline = ""
        underline = ""
        if (is_headrow or (is_head_row_missing and self.options["table_infer_header"])) and is_first_row:
            underline += "| " + " | ".join(["---"] * max_cols) + " |\n"
        elif (is_head_row_missing and not self.options["table_infer_header"]) or (
            is_first_row
            and (
                parent_name == "table"
                or (parent_name == "tbody" and id(parent) in meta["first_tbody_no_prev_section"])
            )
        ):
            overline += "| " + " | ".join([""] * max_cols) + " |\n"
            overline += "| " + " | ".join(["---"] * max_cols) + " |\n"
        return self._mark_block_lines(overline + "|" + text + "\n" + underline)

    def convert_li(self, el: Any, text: str, parent_tags: Any) -> str:
        parent = el.parent
        if parent is not None and parent.name == "ol":
            pid = id(parent)
            if pid not in self._ol_indexed:
                self._ol_indexed.add(pid)
                direct_lis = [c for c in parent.children if getattr(c, "name", None) == "li"]
                is_reversed = "reversed" in parent.attrs
                default_start = len(direct_lis) if is_reversed else 1
                num = _parse_html_signed_int(parent.get("start"), default=default_start)
                if num is None:
                    num = default_start
                delta = -1 if is_reversed else 1
                for li in direct_lis:
                    if "value" in li.attrs:
                        explicit = _parse_html_signed_int(li.get("value"), default=None)
                        if explicit is not None:
                            num = explicit
                    self._ol_item_numbers[id(li)] = num
                    num += delta
            bullet = f"{self._ol_item_numbers.get(id(el), 1)}."
        else:
            chain: list[Any] = []
            cur = el
            depth = -1
            while cur is not None:
                cid = id(cur)
                if cid in self._ul_depths:
                    depth = self._ul_depths[cid]
                    break
                chain.append(cur)
                cur = getattr(cur, "parent", None)
            for node in reversed(chain):
                if getattr(node, "name", None) == "ul":
                    depth += 1
                self._ul_depths[id(node)] = depth
            bullets = self.options["bullets"]
            bullet = bullets[depth % len(bullets)]
        text = (text or "").strip()
        if not text:
            return f"{bullet}\n"
        text = self._escape_unmarked_lines(text)
        bullet_width = len(bullet) + 1
        bullet_indent = " " * bullet_width

        def _indent_for_li(match: re.Match[str]) -> str:
            line_content = match.group(1)
            return bullet_indent + line_content if line_content else ""

        first_text_line = text.split("\n", 1)[0]
        first_out_clean = f"{bullet} {first_text_line.replace(self._md_block_sentinel, '')}"
        if _MD_THEMATIC_BREAK_RE.match(first_out_clean) is not None:
            indented = markdownify.re_line_with_content.sub(_indent_for_li, text)
            return f"{bullet}\n{indented}\n"
        bullet = bullet + " "
        text = markdownify.re_line_with_content.sub(_indent_for_li, text)
        text = bullet + text[bullet_width:]
        return f"{text}\n"

    def _video_el_emits_link(self, el: Any) -> bool:
        vid = id(el)
        cached = self._video_emits_link_cache.get(vid)
        if cached is not None:
            return cached
        emits = False
        src = (el.attrs.get("src") or "").strip(" \t\r\n\f")
        if src and is_safe_link_url(src):
            emits = True
        else:
            for source in el.find_all("source", attrs={"src": True}):
                cand = (source.attrs.get("src") or "").strip(" \t\r\n\f")
                if cand and is_safe_link_url(cand):
                    emits = True
                    break
        self._video_emits_link_cache[vid] = emits
        return emits

    def _ancestor_video_emits_link(self, el: Any, parent_tags: Any) -> bool:
        if "video" not in parent_tags:
            return False
        cur = getattr(el, "parent", None)
        chain: list[int] = []
        result = False
        while cur is not None:
            cid = id(cur)
            if cid in self._ancestor_video_link_cache:
                result = self._ancestor_video_link_cache[cid]
                break
            chain.append(cid)
            if getattr(cur, "name", None) == "video" and self._video_el_emits_link(cur):
                result = True
                break
            cur = getattr(cur, "parent", None)
        for cid in chain:
            self._ancestor_video_link_cache[cid] = result
        return result

    def _ancestor_a_has_href(self, el: Any, parent_tags: Any) -> bool:
        if "a" not in parent_tags:
            return False
        cur = getattr(el, "parent", None)
        chain: list[int] = []
        result = False
        while cur is not None:
            cid = id(cur)
            if cid in self._ancestor_a_href_cache:
                result = self._ancestor_a_href_cache[cid]
                break
            chain.append(cid)
            if getattr(cur, "name", None) == "a" and bool((cur.get("href") or "").strip(" \t\r\n\f")):
                result = True
                break
            cur = getattr(cur, "parent", None)
        for cid in chain:
            self._ancestor_a_href_cache[cid] = result
        return result

    def _wrap_inline_chomp(
        self,
        el: Any,
        text: str,
        parent_tags: Any,
        conv_fn: Any,
        *,
        escape_tilde: bool = False,
    ) -> str:
        if id(el) in self._pre_ancestors:
            return text
        if "_noformat" not in parent_tags and text:
            cleaned = _strip_invisible_chars(text)
            if not cleaned:
                return ""
            prefix, suffix, inner = _unicode_chomp(cleaned)
            if not inner:
                return " "
            if escape_tilde and "~" in inner:
                inner = _escape_tilde_outside_code_and_urls(
                    inner,
                    a_lit_sentinel=self._md_a_lit_sentinel,
                    lt_sentinel=self._md_lt_sentinel,
                )
            inner = _collapse_inline_blank_lines(inner)
            return f"{prefix}{conv_fn(el, inner, parent_tags)}{suffix}"
        return conv_fn(el, text, parent_tags)

    def _format_a(self, el: Any, text: str, parent_tags: Any) -> str:
        if "_noformat" in parent_tags or self._ancestor_video_emits_link(el, parent_tags):
            return text
        if not text:
            return ""
        href = el.get("href")
        title = el.get("title")
        if (
            self.options["autolinks"]
            and href
            and _CM_AUTOLINK_SCHEME_RE.match(href) is not None
            and text.replace(r"\_", "_") == href
            and not title
            and not self.options["default_title"]
            and not any(ch <= " " or ch == "\x7f" or ch in "<>" for ch in href)
        ):
            return f"{self._md_block_sentinel}<{href}>"
        if self.options["default_title"] and not title:
            title = href
        if not href:
            return text
        title_part = _format_md_title(title)
        safe_label = self._resolve_a_literals(text)
        return f"[{safe_label}]({format_md_url(href)}{title_part})"

    def convert_a(self, el: Any, text: str, parent_tags: Any) -> str:
        if id(el) in self._pre_ancestors:
            href = el.get("href")
            if href and is_safe_link_url(href):
                return f"{text}\n\n[{_escape_md_plain_bracket_label(href)}]({format_md_url(href)})\n\n"
            return text
        return self._wrap_inline_chomp(el, text, parent_tags, self._format_a)

    def convert_img(self, el: Any, text: str, parent_tags: Any) -> str:
        alt = sanitize_xml_ctrl_str(el.attrs.get("alt", None) or "")
        src = el.attrs.get("src", None) or ""
        title = el.attrs.get("title", None) or ""
        if (
            "_inline" in parent_tags
            and el.parent is not None
            and el.parent.name not in self.options["keep_inline_images_in"]
        ):
            return self._escape_attr_inline(alt, parent_tags)
        title_part = _format_md_title(title)
        return f"![{_escape_md_plain_bracket_label(alt)}]({format_md_url(src)}{title_part})"

    def convert_del(self, el: Any, text: str, parent_tags: Any) -> str:
        return self._wrap_inline_chomp(el, text, parent_tags, super().convert_del, escape_tilde=True)

    def convert_s(self, el: Any, text: str, parent_tags: Any) -> str:
        return self._wrap_inline_chomp(el, text, parent_tags, super().convert_s, escape_tilde=True)

    def convert_em(self, el: Any, text: str, parent_tags: Any) -> str:
        return self._wrap_inline_chomp(el, text, parent_tags, super().convert_em)

    def convert_strong(self, el: Any, text: str, parent_tags: Any) -> str:
        return self._wrap_inline_chomp(el, text, parent_tags, super().convert_strong)

    def convert_b(self, el: Any, text: str, parent_tags: Any) -> str:
        return self._wrap_inline_chomp(el, text, parent_tags, super().convert_b)

    def convert_i(self, el: Any, text: str, parent_tags: Any) -> str:
        return self._wrap_inline_chomp(el, text, parent_tags, super().convert_i)

    def convert_sub(self, el: Any, text: str, parent_tags: Any) -> str:
        return self._wrap_inline_chomp(el, text, parent_tags, super().convert_sub)

    def convert_sup(self, el: Any, text: str, parent_tags: Any) -> str:
        return self._wrap_inline_chomp(el, text, parent_tags, super().convert_sup)

    def convert_kbd(self, el: Any, text: str, parent_tags: Any) -> str:
        return self._convert_inline_code(el, text, parent_tags)

    def convert_samp(self, el: Any, text: str, parent_tags: Any) -> str:
        return self._convert_inline_code(el, text, parent_tags)

    def convert_q(self, el: Any, text: str, parent_tags: Any) -> str:
        if id(el) in self._pre_ancestors:
            return text
        if "_noformat" not in parent_tags:
            cleaned = _strip_invisible_chars(text)
            if not cleaned:
                return ""
            prefix, suffix, inner = _unicode_chomp(cleaned)
            if not inner:
                return " "
            inner = _collapse_inline_blank_lines(inner)
            return f'{prefix}"{inner}"{suffix}'
        return super().convert_q(el, text, parent_tags)

    def convert_figcaption(self, el: Any, text: str, parent_tags: Any) -> str:
        if "pre" in parent_tags:
            return text
        stripped = text.strip()
        if not stripped:
            return ""
        if "_inline" in parent_tags or any(t in parent_tags for t in _INLINE_WRAP_PRE_TAGS):
            return f" {stripped} "
        return f"\n\n{stripped}\n\n"

    def _convert_block_container(self, el: Any, text: str, parent_tags: Any) -> str:
        if "pre" in parent_tags:
            return text
        stripped = text.strip()
        if not stripped:
            return ""
        if "_inline" in parent_tags or any(t in parent_tags for t in _INLINE_WRAP_PRE_TAGS):
            return f" {stripped} "
        return f"\n\n{stripped}\n\n"

    convert_main = _convert_block_container
    convert_header = _convert_block_container
    convert_footer = _convert_block_container
    convert_aside = _convert_block_container
    convert_nav = _convert_block_container
    convert_details = _convert_block_container
    convert_summary = _convert_block_container
    convert_figure = _convert_block_container
    convert_address = _convert_block_container
    convert_hgroup = _convert_block_container
    convert_search = _convert_block_container
    convert_fieldset = _convert_block_container
    convert_legend = _convert_block_container
    convert_form = _convert_block_container
    convert_dialog = _convert_block_container
    convert_center = _convert_block_container
    convert_menu = _convert_block_container

    def convert_caption(self, el: Any, text: str, parent_tags: Any) -> str:
        if "pre" in parent_tags:
            return text
        stripped = text.strip()
        if not stripped:
            return ""
        if "_inline" in parent_tags or any(t in parent_tags for t in _INLINE_WRAP_PRE_TAGS):
            return f" {stripped} "
        return f"{stripped}\n\n"

    def convert_list(self, el: Any, text: str, parent_tags: Any) -> str:
        stripped = (text or "").rstrip()
        if not stripped.strip():
            return ""
        if "li" in parent_tags:
            first_line = stripped.lstrip("\n").split("\n", 1)[0].replace(self._md_block_sentinel, "")
            needs_leading_blank = (
                first_line in ("-", "*", "+")
                or (el.name == "ol" and not first_line.startswith("1. "))
            )
            return ("\n\n" if needs_leading_blank else "\n") + self._mark_block_lines(stripped) + "\n\n"
        before_paragraph = False
        next_sibling = markdownify._next_block_content_sibling(el)
        if next_sibling and next_sibling.name not in ("ul", "ol"):
            before_paragraph = True
        return "\n\n" + self._mark_block_lines(stripped) + ("\n\n" if before_paragraph else "\n")

    convert_ul = convert_list
    convert_ol = convert_list

    def convert_video(self, el: Any, text: str, parent_tags: Any) -> str:
        if id(el) in self._pre_ancestors:
            return text
        if (
            "_inline" in parent_tags
            and el.parent is not None
            and el.parent.name not in self.options["keep_inline_images_in"]
        ):
            return text
        src = (el.attrs.get("src") or "").strip(" \t\r\n\f")
        if src and not is_safe_link_url(src):
            src = ""
        if not src:
            for source in el.find_all("source", attrs={"src": True}):
                cand = (source.attrs.get("src") or "").strip(" \t\r\n\f")
                if cand and is_safe_link_url(cand):
                    src = cand
                    break
        poster = (el.attrs.get("poster") or "").strip(" \t\r\n\f")
        if poster and not is_safe_link_url(poster):
            poster = ""
        if not src and not poster:
            return text
        if self._ancestor_video_emits_link(el, parent_tags):
            return text
        if "_noformat" not in parent_tags:
            cleaned = _strip_invisible_chars(text)
            if cleaned:
                prefix, suffix, inner = _unicode_chomp(cleaned)
                inner = _collapse_inline_blank_lines(inner)
            else:
                prefix, suffix, inner = "", "", ""
        else:
            prefix, suffix, inner = "", "", text
        if self._ancestor_a_has_href(el, parent_tags):
            if poster:
                return f"{prefix}![{self._resolve_a_literals(inner)}]({format_md_url(poster)}){suffix}"
            if inner:
                return text
            return f"{prefix}{self._escape_attr_inline(src, parent_tags)}{suffix}"
        safe_inner = self._resolve_a_literals(inner)
        if src and poster:
            return f"{prefix}[![{safe_inner}]({format_md_url(poster)})]({format_md_url(src)}){suffix}"
        if src:
            return f"{prefix}[{safe_inner}]({format_md_url(src)}){suffix}"
        return f"{prefix}![{safe_inner}]({format_md_url(poster)}){suffix}"


_REMOVABLE_EMPTY_BLOCKS: frozenset[str] = frozenset(
    {
        "div",
        "p",
        "article",
        "section",
        "main",
        "header",
        "footer",
        "nav",
        "aside",
        "address",
        "details",
        "summary",
        "figure",
        "figcaption",
        "caption",
        "fieldset",
        "legend",
        "form",
        "dialog",
        "hgroup",
        "search",
        "menu",
        "center",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "blockquote",
        "dl",
        "ul",
        "ol",
    }
)


def _replace_empty_block_elements(
    root: lxml.html.HtmlElement,
    *,
    dropped_tags: frozenset[str],
    pre_ancestors: frozenset[Any] = frozenset(),
    videos_with_media: frozenset[Any] = frozenset(),
    suppressed_imgs: frozenset[Any] = frozenset(),
) -> None:
    """Replace zero-output non-structural block elements with a single space separator in O(N)."""
    no_output_cache: dict[Any, int] = {}
    mutations: dict[lxml.html.HtmlElement, str | None] = {}
    stack: list[lxml.html.HtmlElement] = [root]
    while stack:
        node = stack.pop()
        if not isinstance(node.tag, str):
            continue
        tag = node.tag.lower()
        if tag == "pre":
            if node is not root and _produces_no_inline_output(
                node,
                no_output_cache,
                dropped_tags=dropped_tags,
                pre_ancestors=frozenset(),
                videos_with_media=videos_with_media,
                suppressed_imgs=suppressed_imgs,
            ):
                mutations[node] = " "
            continue
        if tag in _INLINE_CODE_TAGS:
            continue
        if (
            node is not root
            and tag in _REMOVABLE_EMPTY_BLOCKS
            and _produces_no_inline_output(
                node,
                no_output_cache,
                dropped_tags=dropped_tags,
                pre_ancestors=pre_ancestors,
                videos_with_media=videos_with_media,
                suppressed_imgs=suppressed_imgs,
            )
        ):
            mutations[node] = " "
            continue
        children = list(node)
        if children:
            stack.extend(reversed(children))
    _apply_element_mutations(mutations)


def _restore_stage2_image_placeholders(
    text: str,
    nonce: str,
    placeholders: list[tuple[str, bool, bool]],
) -> str:
    """Restore shielded Stage 2 ``[IMAGE: ...]`` / ``[IMAGE]`` placeholders safely in strict O(N)."""
    if not text or not nonce or not placeholders or nonce not in text:
        return text
    prefix = f"{nonce}I"
    prefix_len = len(prefix)
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        pos = text.find(prefix, i)
        if pos == -1:
            break
        d_start = pos + prefix_len
        d_end = d_start
        while d_end < n and "0" <= text[d_end] <= "9":
            d_end += 1
        if d_end == d_start or d_end >= n or text[d_end] != "X":
            out.append(text[i:d_start])
            i = d_start
            continue
        idx = int(text[d_start:d_end])
        if idx >= len(placeholders):
            out.append(text[i : d_end + 1])
            i = d_end + 1
            continue
        if (
            pos - i >= 2
            and text[pos - 2 : pos] == r"\["
            and d_end + 2 < n
            and text[d_end + 1 : d_end + 3] == r"\]"
        ):
            emit_end = pos - 2
            close_end = d_end + 3
        elif (
            pos - i >= 1
            and text[pos - 1] == "["
            and d_end + 1 < n
            and text[d_end + 1] == "]"
        ):
            emit_end = pos - 1
            close_end = d_end + 2
        else:
            emit_end = pos
            close_end = d_end + 1
        if emit_end > i:
            out.append(text[i:emit_end])
        alt, in_strike, in_table_cell = placeholders[idx]
        if alt:
            safe_alt = _escape_md_plain_bracket_label(alt)
            if in_strike and "~" in safe_alt:
                s_out: list[str] = []
                s_bs = 0
                for sc in safe_alt:
                    if sc == "~" and s_bs % 2 == 0:
                        s_out.append(r"\~")
                        s_bs = 0
                    else:
                        s_out.append(sc)
                        s_bs = s_bs + 1 if sc == "\\" else 0
                safe_alt = "".join(s_out)
            if in_table_cell and "|" in safe_alt:
                safe_alt = safe_alt.replace("|", r"\|")
        else:
            safe_alt = ""
        k = 0
        for chunk in reversed(out):
            j = len(chunk) - 1
            while j >= 0 and chunk[j] == "\\":
                k += 1
                j -= 1
            if j >= 0:
                break
        if k % 2 == 1:
            out.append("\\")
        next_ch = _peek_next_vis_char(text, close_end)
        if next_ch in ("(", "[", ":"):
            if safe_alt:
                out.append(r"\[IMAGE: ")
                out.append(safe_alt)
                out.append(r"\]")
            else:
                out.append(r"\[IMAGE\]")
        elif safe_alt:
            out.append("[IMAGE: ")
            out.append(safe_alt)
            out.append("]")
        else:
            out.append("[IMAGE]")
        i = close_end
    if i < n:
        out.append(text[i:])
    return "".join(out)


_DEEP_UNWRAP_WRAPPER_TAGS: frozenset[str] = frozenset(
    {
        "div",
        "span",
        "section",
        "article",
        "main",
        "aside",
        "header",
        "footer",
        "nav",
        "font",
        "center",
        "form",
        "fieldset",
        "label",
        "figure",
        "figcaption",
        "address",
        "hgroup",
        "search",
    }
)
_DEEP_SEMANTIC_PRESERVE_TAGS: frozenset[str] = frozenset(
    {
        "a",
        "img",
        "video",
        "source",
        "pre",
        "code",
        "table",
        "thead",
        "tbody",
        "tfoot",
        "tr",
        "th",
        "td",
        "ul",
        "ol",
        "li",
        "blockquote",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "p",
        "strong",
        "b",
        "em",
        "i",
        "del",
        "s",
        "hr",
        "br",
        "dl",
        "dt",
        "dd",
    }
)


def _flush_out_state(state: list[Any]) -> None:
    pending: list[str] = state[2]
    if not pending:
        return
    joined = "".join(pending)
    pending.clear()
    last_el: lxml.html.HtmlElement | None = state[1]
    if last_el is None:
        out_el: lxml.html.HtmlElement = state[0]
        out_el.text = (out_el.text or "") + joined
    else:
        last_el.tail = (last_el.tail or "") + joined


def _append_out_text(state: list[Any], text: str | None) -> None:
    if not text:
        return
    if state[3] and any(ch not in _HTML_WS for ch in text):
        state[3] = False
        _append_block_break(state)
    state[2].append(text)


def _append_out_child(state: list[Any], child: lxml.html.HtmlElement) -> None:
    if state[3] and not (isinstance(child.tag, str) and child.tag.lower() == "br"):
        state[3] = False
        _append_block_break(state)
    _flush_out_state(state)
    state[0].append(child)
    state[1] = child


def _append_block_break(state: list[Any]) -> None:
    pending: list[str] = state[2]
    if any(ch not in _HTML_WS for chunk in pending for ch in chunk):
        _append_out_child(state, lxml.html.Element("br"))
        _append_out_child(state, lxml.html.Element("br"))
        return
    trailing_brs = 0
    cur: lxml.html.HtmlElement | None = state[1]
    while cur is not None and isinstance(cur.tag, str) and cur.tag.lower() == "br":
        trailing_brs += 1
        if trailing_brs >= 2:
            pending.clear()
            return
        prev = cur.getprevious()
        if prev is None:
            if any(ch not in _HTML_WS for ch in (state[0].text or "")):
                break
        elif any(ch not in _HTML_WS for ch in (prev.tail or "")):
            break
        cur = prev
    if trailing_brs > 0:
        pending.clear()
    for _ in range(2 - trailing_brs):
        _append_out_child(state, lxml.html.Element("br"))


def _state_has_preceding_content(state: list[Any]) -> bool:
    if state[1] is not None:
        return True
    if any(chunk.strip() for chunk in state[2]):
        return True
    return bool((state[0].text or "").strip())


def _flatten_deep_dom_copy(
    root: lxml.html.HtmlElement,
    *,
    max_depth: int = 80,
) -> lxml.html.HtmlElement:
    """Iteratively copy ``root`` in O(N), unwrapping deep layout wrappers while preserving semantics."""
    root_tag = root.tag if isinstance(root.tag, str) else "div"
    out_root = lxml.html.Element(root_tag, dict(root.attrib))
    out_state: list[Any] = [out_root, None, [root.text] if root.text else [], False]
    open_counts: dict[str, int] = {root_tag.lower(): 1}
    cap_depth = max(8, max_depth - 12)
    stack: list[tuple[Any, ...]] = []
    root_children = list(root)
    root_in_wrapper = root_tag.lower() in _DEEP_UNWRAP_WRAPPER_TAGS
    root_in_pre = root_tag.lower() == "pre"
    for idx in range(len(root_children) - 1, -1, -1):
        stack.append((0, root_children[idx], out_state, 1, root_in_wrapper, root_in_pre))
    while stack:
        frame = stack.pop()
        event = frame[0]
        if event == 1:
            _append_out_text(frame[1], frame[2])
            continue
        if event == 2:
            _flush_out_state(frame[1])
            tag_key = frame[2]
            remaining = open_counts.get(tag_key, 0) - 1
            if remaining <= 0:
                open_counts.pop(tag_key, None)
            else:
                open_counts[tag_key] = remaining
            continue
        if event == 3:
            frame[1][3] = True
            continue
        _, node, parent_state, depth, in_wrapper, in_pre = frame
        if not isinstance(node.tag, str):
            _append_out_text(parent_state, node.tail)
            continue
        tag = node.tag.lower()
        is_wrapper = tag in _DEEP_UNWRAP_WRAPPER_TAGS
        should_unwrap = is_wrapper and (depth >= 4 or (in_wrapper and depth >= 2))
        if not should_unwrap and depth >= cap_depth:
            should_unwrap = (
                depth >= max_depth
                or tag not in _DEEP_SEMANTIC_PRESERVE_TAGS
                or open_counts.get(tag, 0) > 0
            )
        children = list(node)
        if should_unwrap:
            is_block_wrap = not in_pre and tag in _BLOCK_SPLIT_TAGS and tag not in ("br", "hr")
            if node.tail:
                stack.append((1, parent_state, node.tail))
            if is_block_wrap:
                stack.append((3, parent_state))
                parent_state[3] = False
                if _state_has_preceding_content(parent_state):
                    _append_block_break(parent_state)
            next_in_wrapper = in_wrapper or is_wrapper
            for idx in range(len(children) - 1, -1, -1):
                stack.append((0, children[idx], parent_state, depth, next_in_wrapper, in_pre))
            _append_out_text(parent_state, node.text)
        else:
            new_el = lxml.html.Element(node.tag, dict(node.attrib))
            _append_out_child(parent_state, new_el)
            child_state: list[Any] = [new_el, None, [node.text] if node.text else [], False]
            open_counts[tag] = open_counts.get(tag, 0) + 1
            if node.tail:
                stack.append((1, parent_state, node.tail))
            stack.append((2, child_state, tag))
            next_in_pre = in_pre or tag == "pre"
            for idx in range(len(children) - 1, -1, -1):
                stack.append((0, children[idx], child_state, depth + 1, is_wrapper, next_in_pre))
    _flush_out_state(out_state)
    return out_root


def _dom_to_plain_text_iterative(root: lxml.html.HtmlElement) -> str:
    """Iteratively extract plain text from ``root`` as a last-resort ``RecursionError`` fallback."""
    parts: list[str] = []
    stack: list[tuple[lxml.html.HtmlElement | str, bool]] = [(root, False)]
    while stack:
        item, is_close = stack.pop()
        if isinstance(item, str):
            parts.append(item)
            continue
        if not isinstance(item.tag, str):
            if item.tail:
                parts.append(item.tail)
            continue
        tag = item.tag.lower()
        is_block = tag in _BLOCK_SPLIT_TAGS
        if is_close:
            if is_block:
                parts.append("\n\n")
            if item.tail:
                parts.append(item.tail)
            continue
        stack.append((item, True))
        children = list(item)
        if children:
            stack.extend((child, False) for child in reversed(children))
        if item.text:
            parts.append(item.text)
        if is_block:
            parts.append("\n\n")
    return "".join(parts)


def _extract_stage2_markdownify(
    tree: lxml.html.HtmlElement,
    *,
    url: str,
    resolve_fragments: bool = False,
) -> str:
    dom = deepcopy(tree)
    if dom.get("hidden") is not None:
        return ""
    _remove_elements_preserving_tails(list(dom.xpath("//head")))
    body_list = dom.xpath("//body")
    root = body_list[0] if body_list else dom

    _remove_noise_elements(root)
    _canonicalize_menu_lists(root)
    post_dom_base = url if (url and urlsplit(url).scheme) else ""
    for anchor in list(root.iter("a")):
        href = anchor.get("href")
        if href is None:
            continue
        safe = _resolve_and_check_url(
            href, url, resolve_fragments=resolve_fragments, allow_empty=True
        )
        if safe is None:
            del anchor.attrib["href"]
        else:
            anchor.set("href", safe)
    _unwrap_inline_around_pre(root, base_url=post_dom_base, resolve_fragments=resolve_fragments)
    _normalize_empty_anchors_in_dom(root, base_url=post_dom_base, resolve_fragments=resolve_fragments)
    _normalize_strikethrough_in_dom(root)

    for media_el in root.iter("video", "source"):
        src = (media_el.get("src") or "").strip(" \t\r\n\f")
        safe_src = _resolve_and_check_url(src, url, resolve_fragments=resolve_fragments) if src else None
        if safe_src is None:
            media_el.attrib.pop("src", None)
        else:
            media_el.set("src", safe_src)
        if isinstance(media_el.tag, str) and media_el.tag.lower() == "video" and "poster" in media_el.attrib:
            poster = (media_el.get("poster") or "").strip(" \t\r\n\f")
            safe_poster = (
                _resolve_and_check_url(poster, url, resolve_fragments=resolve_fragments)
                if poster
                else None
            )
            if safe_poster is None:
                media_el.attrib.pop("poster", None)
            else:
                media_el.set("poster", safe_poster)
    videos_with_media = _find_videos_with_media(root)

    img_mutations: dict[lxml.html.HtmlElement, str | None] = {}
    img_ph_nonce = ""
    img_placeholders: list[tuple[str, bool, bool]] = []
    img_stack: list[tuple[lxml.html.HtmlElement, bool, bool, bool, bool]] = [
        (root, False, False, False, False)
    ]
    while img_stack:
        cur_el, in_av_el, in_code, in_strike, in_table_cell = img_stack.pop()
        if not isinstance(cur_el.tag, str):
            continue
        cur_tag = cur_el.tag.lower()
        if cur_tag == "img":
            src = (cur_el.get("src") or "").strip(" \t\r\n\f")
            alt = re.sub(r"\s+", " ", sanitize_xml_ctrl_str(cur_el.get("alt") or "")).strip()
            needs_ph = False
            if src.lower().startswith("data:image/"):
                needs_ph = True
            elif not src:
                if alt:
                    needs_ph = True
                else:
                    img_mutations[cur_el] = None
                    continue
            else:
                safe = _resolve_and_check_url(src, url, resolve_fragments=resolve_fragments)
                if safe is None:
                    needs_ph = True
                else:
                    cur_el.set("src", safe)
                    continue
            if needs_ph:
                if in_code or in_av_el:
                    img_mutations[cur_el] = f"[IMAGE: {alt}]" if alt else "[IMAGE]"
                else:
                    if not img_ph_nonce:
                        ser = lxml.html.tostring(root, encoding="unicode")
                        img_ph_nonce = f"TLIMG{secrets.token_hex(6).upper()}X"
                        while img_ph_nonce in ser:
                            img_ph_nonce = f"TLIMG{secrets.token_hex(6).upper()}X"
                    idx = len(img_placeholders)
                    img_placeholders.append((alt, in_strike, in_table_cell))
                    img_mutations[cur_el] = f"[{img_ph_nonce}I{idx}X]"
            continue
        next_in_av = (
            in_av_el
            or (cur_tag == "a" and bool(cur_el.get("href")))
            or (cur_tag == "video" and cur_el in videos_with_media)
        )
        next_in_code = in_code or cur_tag == "pre" or cur_tag in _INLINE_CODE_TAGS
        next_in_strike = in_strike or cur_tag in _STRIKE_TAGS
        next_in_cell = in_table_cell or cur_tag in ("td", "th")
        children = list(cur_el)
        if children:
            img_stack.extend(
                (child, next_in_av, next_in_code, next_in_strike, next_in_cell)
                for child in reversed(children)
            )
    _apply_element_mutations(img_mutations)
    suppressed_imgs = _find_inline_media_suppressed(root)
    _unwrap_links_inside_media_videos(root, videos_with_media)
    _normalize_emphasis_in_dom(root, videos_with_media=videos_with_media, suppressed_imgs=suppressed_imgs)
    _inline_figures_inside_inline_formatting(
        root,
        stage2=True,
        videos_with_media=videos_with_media,
        suppressed_imgs=suppressed_imgs,
    )
    _replace_empty_block_elements(
        root,
        dropped_tags=frozenset(),
        videos_with_media=videos_with_media,
        suppressed_imgs=suppressed_imgs,
    )
    _merge_adjacent_inline_code(root)
    suppressed_imgs = _find_inline_media_suppressed(root)
    if suppressed_imgs:
        sup_mutations: dict[lxml.html.HtmlElement, str | None] = {}
        sup_stack: list[lxml.html.HtmlElement] = [root]
        while sup_stack:
            cur_el = sup_stack.pop()
            if not isinstance(cur_el.tag, str):
                continue
            cur_tag = cur_el.tag.lower()
            if cur_tag == "pre" or cur_tag in _INLINE_CODE_TAGS:
                continue
            if cur_el in suppressed_imgs:
                raw_alt = sanitize_xml_ctrl_str(cur_el.get("alt") or "")
                if "\r" in raw_alt or "\n" in raw_alt:
                    raw_alt = re.sub(r"[\r\n]+", " ", raw_alt)
                sup_mutations[cur_el] = raw_alt or None
                continue
            children = list(cur_el)
            if children:
                sup_stack.extend(reversed(children))
        if sup_mutations:
            _apply_element_mutations(sup_mutations)
            suppressed_imgs = _find_inline_media_suppressed(root)
    _strip_invisible_in_prose_dom(root)
    _ensure_md_flanking_spaces_in_dom(
        root,
        stage2=True,
        videos_with_media=videos_with_media,
        suppressed_imgs=suppressed_imgs,
    )
    _escape_bangs_before_links_in_dom(
        root,
        stage2=True,
        base_url=post_dom_base,
        resolve_fragments=resolve_fragments,
        videos_with_media=videos_with_media,
        suppressed_imgs=suppressed_imgs,
    )
    _escape_tildes_adjacent_to_strike(
        root,
        videos_with_media=videos_with_media,
        suppressed_imgs=suppressed_imgs,
    )

    # Prevent libxml2 HTML4 serializer from omitting </li> on empty <li> (which bs4 nests).
    for li_el in root.iter("li"):
        if not li_el.text and next(iter(li_el), None) is None:
            li_el.text = " "

    for pt_el in root.iter("plaintext"):
        pt_el.tag = "div"

    html_fragment = lxml.html.tostring(root, encoding="unicode")
    conv = _SafeFenceMarkdownConverter(
        heading_style="ATX",
        bullets="-",
        escape_underscores=False,
        code_language_callback=_code_language_callback,
    )
    try:
        converted = conv.convert(html_fragment)
    except RecursionError:
        try:
            flat_root = _flatten_deep_dom_copy(root, max_depth=80)
            converted = conv.convert(lxml.html.tostring(flat_root, encoding="unicode"))
        except RecursionError:
            try:
                flat_root = _flatten_deep_dom_copy(root, max_depth=40)
                converted = conv.convert(lxml.html.tostring(flat_root, encoding="unicode"))
            except RecursionError:
                converted = _dom_to_plain_text_iterative(root)
    if img_ph_nonce:
        converted = _restore_stage2_image_placeholders(converted, img_ph_nonce, img_placeholders)
    return _escape_trailing_backslash_before_newline(clean_markdown_text(converted))


def _non_ws_len(text: str) -> int:
    return len(_NON_WS_RE.sub("", text))


def _has_rich_code_or_table_blocks(tree: lxml.html.HtmlElement) -> bool:
    for pre in tree.xpath("//pre"):
        if len(_clean_inline(pre.text_content())) >= 20:
            return True
    for table in tree.xpath("//table"):
        rows = table.xpath(".//tr")
        if len(rows) >= 2 and len(_clean_inline(table.text_content())) >= 20:
            return True
    return False


def _analyze_fences(md: str) -> tuple[int, bool]:
    """Return ``(closed_fence_count, has_unclosed_fence)`` for CommonMark code blocks."""
    return _analyze_markdown_fences(md)


def _count_fences(md: str) -> int:
    return _analyze_fences(md)[0]


def _count_main_code_blocks(tree: lxml.html.HtmlElement) -> int:
    seen: set[lxml.html.HtmlElement] = set()
    count = 0
    for landmark in tree.xpath("//article | //main"):
        if _is_noise_element(landmark):
            continue
        stack: list[lxml.html.HtmlElement] = [landmark]
        while stack:
            el = stack.pop()
            if el in seen:
                continue
            seen.add(el)
            if el is not landmark and _is_noise_element(el):
                continue
            tag = el.tag.lower() if isinstance(el.tag, str) else ""
            if tag == "pre":
                if len(_clean_inline(el.text_content())) >= 20:
                    count += 1
                continue
            if len(el):
                stack.extend(reversed(el))
    return count


def _stage2_has_missing_structured_content(stage1: str, stage2: str) -> bool:
    s1_fences = _count_fences(stage1)
    s2_fences = _count_fences(stage2)
    s1_tables = len(_TABLE_SEP_RE.findall(stage1))
    s2_tables = len(_TABLE_SEP_RE.findall(stage2))
    return s2_fences > s1_fences or s2_tables > s1_tables


def _exceeds_json_nesting(raw: str, start: int = 0, *, max_depth: int = _MAX_PARSE_DEPTH) -> bool:
    depth = 0
    in_string = False
    escaped = False
    length = len(raw)
    i = start
    while i < length:
        ch = raw[i]
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch in "{[":
                depth += 1
                if depth > max_depth:
                    return True
            elif ch in "}]":
                depth -= 1
                if depth == 0 and start > 0:
                    return False
        i += 1
    return False


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token}")


def _safe_json_loads(raw: str, *, start: int = 0, use_raw_decode: bool = False) -> Any | None:
    if not raw:
        return None
    if len(raw) - start > _MAX_JSON_CHARS:
        return None
    if _exceeds_json_nesting(raw, start=start, max_depth=_MAX_PARSE_DEPTH):
        return None
    try:
        if use_raw_decode:
            obj, _ = json.JSONDecoder(parse_constant=_reject_json_constant).raw_decode(raw, start)
            return obj
        return json.loads(raw[start:], parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, RecursionError, ValueError, TypeError):
        return None


def _normalize_schema_types(raw_type: Any) -> set[str]:
    types: set[str] = set()
    items = raw_type if isinstance(raw_type, list) else [raw_type]
    for item in items:
        if isinstance(item, str):
            val = item.strip().lower()
            for prefix in ("https://schema.org/", "http://schema.org/"):
                val = val.removeprefix(prefix)
            if val:
                types.add(val)
    return types


def _extract_person_name(raw_author: Any) -> str:
    if isinstance(raw_author, str):
        return _clean_metadata_text(raw_author)
    if isinstance(raw_author, dict):
        return _clean_metadata_text(raw_author.get("name") or "")
    if isinstance(raw_author, list):
        names = [_extract_person_name(item) for item in raw_author]
        return ", ".join(name for name in names if name)
    return ""


def _extract_jsonld_objects(tree: lxml.html.HtmlElement) -> dict[str, Any]:
    title = ""
    seen_titles: set[str] = set()
    author = ""
    published_date = ""
    site_name = ""
    sections: list[_RescueCandidate] = []
    seen_sections: set[tuple[str, str | None]] = set()
    descriptions: list[_RescueCandidate] = []
    seen_descriptions: set[tuple[str, str | None]] = set()

    def _record_node_titles(node: dict[str, Any]) -> str:
        headline = _clean_metadata_text(node.get("headline") or "")
        name = _clean_metadata_text(node.get("name") or "")
        for val in (headline, name):
            if val:
                _add_known_title(seen_titles, val)
        return headline or name

    def _add_candidate(
        cand: _RescueCandidate,
        target: list[_RescueCandidate],
        seen_set: set[tuple[str, str | None]],
    ) -> None:
        if not cand.text:
            return
        key = (cand.text, cand.raw_html)
        if key not in seen_set:
            seen_set.add(key)
            target.append(cand)

    def _add_raw_block(raw_val: str, target_is_desc: bool = False) -> None:
        cand = _make_rescue_candidate(raw_val)
        if target_is_desc:
            _add_candidate(cand, descriptions, seen_descriptions)
        else:
            _add_candidate(cand, sections, seen_sections)

    def _add_section(text: str) -> None:
        cleaned = clean_markdown_text(text)
        if cleaned:
            _add_candidate(_RescueCandidate(text=cleaned), sections, seen_sections)

    article_types = {"article", "newsarticle", "blogposting", "techarticle", "scholarlyarticle"}

    for script in tree.xpath("//script"):
        script_type = (script.get("type") or "").split(";", 1)[0].strip().lower()
        if script_type != "application/ld+json":
            continue
        raw = script.text_content() or ""
        data = _safe_json_loads(raw.strip())
        if data is None:
            continue

        stack: list[tuple[Any, int]] = [(data, 0)]
        visited = 0
        while stack and visited < _MAX_VISITED_NODES:
            node, depth = stack.pop()
            if depth > _MAX_TRAVERSAL_DEPTH:
                continue
            visited += 1
            if isinstance(node, list):
                for item in reversed(node):
                    stack.append((item, depth + 1))
                continue
            if not isinstance(node, dict):
                continue

            graph = node.get("@graph")
            if isinstance(graph, list):
                for item in reversed(graph):
                    stack.append((item, depth + 1))

            types = _normalize_schema_types(node.get("@type"))
            if types & article_types:
                headline = _record_node_titles(node)
                if headline and not title:
                    title = headline
                auth = _extract_person_name(node.get("author"))
                if auth and not author:
                    author = auth
                pub_date = _clean_metadata_text(node.get("datePublished") or node.get("dateModified") or "")
                if pub_date and not published_date:
                    published_date = pub_date
                publisher = node.get("publisher")
                if isinstance(publisher, dict) and not site_name:
                    site_name = _clean_metadata_text(publisher.get("name") or "")
                body = node.get("articleBody")
                desc = node.get("description")
                if isinstance(body, str) and body.strip():
                    _add_raw_block(body, target_is_desc=False)
                if isinstance(desc, str) and desc.strip():
                    _add_raw_block(desc, target_is_desc=True)

            elif "faqpage" in types:
                main_entity = node.get("mainEntity")
                faq_items = main_entity if isinstance(main_entity, list) else ([main_entity] if main_entity else [])
                faq_blocks: list[str] = []
                for entry in faq_items[:_MAX_RESCUED_BLOCKS]:
                    if not isinstance(entry, dict):
                        continue
                    question = _clean_metadata_text(entry.get("name") or "")
                    accepted = entry.get("acceptedAnswer")
                    answer_text = ""
                    if isinstance(accepted, dict):
                        answer_text = _html_fragment_to_text(
                            str(accepted.get("text") or ""),
                            preserve_md_syntax=True,
                        )
                    elif isinstance(accepted, list):
                        parts = [
                            _html_fragment_to_text(
                                a if isinstance(a, str) else str(a.get("text") or ""),
                                preserve_md_syntax=True,
                            )
                            for a in accepted
                            if isinstance(a, dict | str)
                        ]
                        answer_text = "\n\n".join(p for p in parts if p)
                    elif isinstance(accepted, str):
                        answer_text = _html_fragment_to_text(accepted, preserve_md_syntax=True)
                    if question and answer_text:
                        faq_blocks.append(f"### {question}\n\n{answer_text}")
                if faq_blocks:
                    _add_section("## FAQ\n\n" + "\n\n".join(faq_blocks))

            elif "product" in types:
                name = _record_node_titles(node)
                if name and not title:
                    title = name
                parts: list[str] = []
                desc = node.get("description")
                desc_text = (
                    _html_fragment_to_text(desc, preserve_md_syntax=True)
                    if isinstance(desc, str) and desc.strip()
                    else ""
                )
                if desc_text:
                    parts.append(desc_text)
                has_product_facts = False
                brand = node.get("brand")
                brand_name = _extract_person_name(brand)
                if brand_name:
                    parts.append(f"- **Brand:** {brand_name}")
                    has_product_facts = True
                offers = node.get("offers")
                offer_list = offers if isinstance(offers, list) else ([offers] if isinstance(offers, dict) else [])
                for offer in offer_list[:5]:
                    if not isinstance(offer, dict):
                        continue
                    price = offer.get("price")
                    currency = _clean_metadata_text(str(offer.get("priceCurrency") or ""))
                    if price is not None and str(price).strip():
                        price_str = f"{str(price).strip()} {currency}".strip()
                        parts.append(f"- **Price:** {price_str}")
                        has_product_facts = True
                        break
                if has_product_facts and parts:
                    _add_section("\n\n".join(parts))
                elif desc_text:
                    _add_raw_block(desc, target_is_desc=True)

            elif "webpage" in types:
                page_name = _record_node_titles(node)
                if page_name and not title:
                    title = page_name
                auth = _extract_person_name(node.get("author"))
                if auth and not author:
                    author = auth
                pub_date = _clean_metadata_text(node.get("datePublished") or "")
                if pub_date and not published_date:
                    published_date = pub_date
                publisher = node.get("publisher")
                if isinstance(publisher, dict) and not site_name:
                    site_name = _clean_metadata_text(publisher.get("name") or "")
                desc = node.get("description")
                if isinstance(desc, str) and desc.strip():
                    _add_raw_block(desc, target_is_desc=True)

    return {
        "title": title,
        "seen_titles": seen_titles,
        "author": author,
        "published_date": published_date,
        "site_name": site_name,
        "sections": sections,
        "descriptions": descriptions,
    }


def _is_meaningful_hydration_text(text: str, *, preferred: bool) -> bool:
    if not text:
        return False
    if _URL_ONLY_RE.match(text) or _UUID_RE.match(text) or _HEX_TOKEN_RE.match(text):
        return False
    if preferred:
        return len(text) >= 12
    return len(text) >= 35 and " " in text


def _collect_strings(value: Any, *, max_items: int = 16, max_depth: int = 8) -> list[str]:
    strings: list[str] = []
    stack: list[tuple[Any, int]] = [(value, 0)]
    visited = 0
    while stack and len(strings) < max_items and visited < 200:
        node, depth = stack.pop()
        if depth > max_depth:
            continue
        visited += 1
        if isinstance(node, str):
            cleaned = _clean_metadata_text(node)
            if cleaned:
                strings.append(cleaned)
        elif isinstance(node, dict):
            for child in reversed(list(node.values())):
                stack.append((child, depth + 1))
        elif isinstance(node, list):
            for child in reversed(node):
                stack.append((child, depth + 1))
    return strings


def _is_title_only_block(block: str, seen_titles: set[str]) -> bool:
    if not seen_titles:
        return False
    if _matches_known_title(block, seen_titles):
        return True
    non_empty_lines = [line.strip() for line in block.splitlines() if line.strip()]
    if not non_empty_lines:
        return False
    return all(
        _matches_known_title(
            heading if (heading := _strip_atx_heading_text(line)) is not None else line,
            seen_titles,
        )
        for line in non_empty_lines
    )


def _extract_hydration_payload(root: Any) -> dict[str, Any]:
    title = ""
    seen_titles: set[str] = set()
    author = ""
    published_date = ""
    site_name = ""
    preferred_sections: list[_RescueCandidate] = []
    other_sections: list[_RescueCandidate] = []
    description_sections: list[_RescueCandidate] = []
    seen_preferred: set[tuple[str, str | None]] = set()
    seen_other: set[tuple[str, str | None]] = set()
    seen_description: set[tuple[str, str | None]] = set()

    stack: list[tuple[Any, int, str, bool]] = [(root, 0, "", False)]
    visited = 0

    while stack and visited < _MAX_VISITED_NODES:
        node, depth, key_lower, in_description = stack.pop()
        if depth > _MAX_TRAVERSAL_DEPTH:
            continue
        visited += 1

        if isinstance(node, dict):
            items = list(node.items())
            # Extract metadata in forward document order and collect all title/headline strings.
            for k, v in items:
                kl = str(k).strip().lower()
                if kl in _SKIP_KEYS:
                    continue
                if kl in _TITLE_KEYS:
                    for candidate in _collect_strings(v, max_items=16):
                        if not _URL_ONLY_RE.match(candidate):
                            _add_known_title(seen_titles, candidate)
                            if not title and isinstance(v, str):
                                title = candidate
                elif kl in _METADATA_ONLY_KEYS:
                    if kl == "author" and not author:
                        candidate = _extract_person_name(v)
                        if candidate:
                            author = candidate
                    elif kl in {"datepublished", "publishedat", "published_date"} and isinstance(v, str) and not published_date:
                        published_date = _clean_metadata_text(v)
                    elif kl in {"sitename", "site_name"} and isinstance(v, str) and not site_name:
                        site_name = _clean_metadata_text(v)
            # Push non-metadata children in reverse order so DFS matches forward document order.
            for k, v in reversed(items):
                kl = str(k).strip().lower()
                if kl in _SKIP_KEYS or kl in _TITLE_KEYS or kl in _METADATA_ONLY_KEYS:
                    continue
                child_in_desc = in_description or (kl in _DESCRIPTION_KEYS)
                stack.append((v, depth + 1, kl, child_in_desc))
        elif isinstance(node, list):
            for item in reversed(node):
                stack.append((item, depth + 1, key_lower, in_description))
        elif isinstance(node, str):
            if not node.strip():
                continue
            raw = _normalize_candidate_raw(node)
            is_explicit_html = key_lower == "html" or key_lower.endswith("html")
            has_html_tags = _contains_html_markup(raw, skip_md_code=not is_explicit_html)
            if is_explicit_html or has_html_tags:
                dom_input = _escape_md_code_and_autolinks(raw) if (not is_explicit_html and has_html_tags) else raw
                text = _dom_html_to_text(dom_input) if has_html_tags else _html_fragment_to_text(dom_input)
                cand = _RescueCandidate(text=text, raw_html=dom_input if has_html_tags else None)
            else:
                text = _clean_spa_markdown(raw)
                cand = _RescueCandidate(text=text, raw_html=None)
            norm_text = _norm_compare_key(text)
            if not text or not norm_text or _matches_known_title(text, seen_titles):
                continue
            cand_key = (text, cand.raw_html)
            is_desc = in_description or (key_lower in _DESCRIPTION_KEYS)
            is_pref = (not is_desc) and (key_lower in _PREFERRED_CONTENT_KEYS)
            if _is_meaningful_hydration_text(text, preferred=(is_pref or is_desc)):
                if is_desc:
                    if cand_key not in seen_description and len(description_sections) < _MAX_RESCUED_BLOCKS:
                        seen_description.add(cand_key)
                        description_sections.append(cand)
                elif is_pref:
                    if cand_key not in seen_preferred and len(preferred_sections) < _MAX_RESCUED_BLOCKS:
                        seen_preferred.add(cand_key)
                        preferred_sections.append(cand)
                elif cand_key not in seen_other and len(other_sections) < _MAX_RESCUED_BLOCKS:
                    seen_other.add(cand_key)
                    other_sections.append(cand)

    if seen_titles:
        preferred_sections = [c for c in preferred_sections if not _is_title_only_block(c.text, seen_titles)]
        other_sections = [c for c in other_sections if not _is_title_only_block(c.text, seen_titles)]
        description_sections = [c for c in description_sections if not _is_title_only_block(c.text, seen_titles)]

    return {
        "title": title,
        "seen_titles": seen_titles,
        "author": author,
        "published_date": published_date,
        "site_name": site_name,
        "preferred_sections": preferred_sections,
        "other_sections": other_sections,
        "descriptions": description_sections,
    }


def _extract_hydration_scripts(tree: lxml.html.HtmlElement) -> dict[str, Any]:
    merged: dict[str, Any] = {
        "title": "",
        "seen_titles": set(),
        "author": "",
        "published_date": "",
        "site_name": "",
        "preferred_sections": [],
        "other_sections": [],
        "descriptions": [],
    }
    seen_preferred: set[tuple[str, str | None]] = set()
    seen_other: set[tuple[str, str | None]] = set()
    seen_descriptions: set[tuple[str, str | None]] = set()

    def _merge_candidates(
        items: list[_RescueCandidate],
        target: list[_RescueCandidate],
        seen_set: set[tuple[str, str | None]],
    ) -> None:
        for cand in items:
            if not cand.text:
                continue
            key = (cand.text, cand.raw_html)
            if key not in seen_set:
                seen_set.add(key)
                target.append(cand)

    def _merge(info: dict[str, Any]) -> None:
        merged["seen_titles"].update(info.get("seen_titles", ()))
        for key in ("title", "author", "published_date", "site_name"):
            if not merged[key] and info.get(key):
                merged[key] = info[key]
        _merge_candidates(info.get("preferred_sections", []), merged["preferred_sections"], seen_preferred)
        _merge_candidates(info.get("other_sections", []), merged["other_sections"], seen_other)
        _merge_candidates(info.get("descriptions", []), merged["descriptions"], seen_descriptions)

    for script in tree.xpath("//script"):
        script_id = (script.get("id") or "").strip()
        raw = (script.text_content() or "").strip()
        if not raw:
            continue

        if script_id == "__NEXT_DATA__":
            data = _safe_json_loads(raw)
            if isinstance(data, dict):
                props = data.get("props")
                target = props.get("pageProps") if isinstance(props, dict) and "pageProps" in props else data
                _merge(_extract_hydration_payload(target))
            continue

        if script_id == "__NUXT_DATA__":
            data = _safe_json_loads(raw)
            if data is not None:
                _merge(_extract_hydration_payload(data))
            continue

        nuxt_match = _WINDOW_NUXT_RE.search(raw)
        if nuxt_match:
            pos = nuxt_match.end()
            while pos < len(raw) and raw[pos].isspace():
                pos += 1
            if pos < len(raw) and raw[pos] in "{[":
                data = _safe_json_loads(raw, start=pos, use_raw_decode=True)
                if data is not None:
                    _merge(_extract_hydration_payload(data))

    return merged


def _extract_noscript_text(
    tree: lxml.html.HtmlElement,
    *,
    url: str = "",
    resolve_fragments: bool = False,
    known_titles: frozenset[str] | set[str] = frozenset(),
    known_titles_normalized: bool = False,
) -> list[str]:
    blocks: list[str] = []
    seen: set[str] = set()
    for node in tree.xpath("//noscript"):
        clone = deepcopy(node)
        clone.tail = None
        dom_node: lxml.html.HtmlElement | None = None
        if len(clone) == 0 and clone.text and _contains_html_markup(clone.text):
            dom_node = _parse_doc_or_fragment_dom(clone.text, _NOSCRIPT_PRUNE_TAGS)
            if dom_node is None:
                cleaned_text = _LONE_SURROGATE_RE.sub("\ufffd", clone.text.replace("\x00", ""))
                text = clean_markdown_text(_strip_html_markup_fallback(cleaned_text))
        elif len(clone) > 0:
            clone.tag = "div"
            dom_node = _prune_tree(clone, _NOSCRIPT_PRUNE_TAGS)
        else:
            text = clean_markdown_text(clone.text or "")

        if dom_node is not None:
            if (
                _classify_dom_state(
                    dom_node,
                    known_titles=known_titles,
                    known_titles_normalized=known_titles_normalized,
                )
                in ("empty", "js_stub")
            ):
                continue
            text = _extract_stage2_markdownify(
                dom_node, url=url, resolve_fragments=resolve_fragments
            )
        if not text:
            continue
        if _is_js_boilerplate_only(
            text,
            known_titles=known_titles,
            known_titles_normalized=known_titles_normalized,
        ):
            continue
        norm = _norm_compare_key(text)
        if norm and norm not in seen:
            seen.add(norm)
            blocks.append(text)
    return blocks


def _extract_stage3_spa_rescue(
    active_tree: lxml.html.HtmlElement,
    metadata: dict[str, Any],
    *,
    url: str = "",
    resolve_fragments: bool = False,
    noscript_tree: lxml.html.HtmlElement | None = None,
) -> tuple[str, dict[str, Any], bool, set[str], set[str]]:
    merged_meta = dict(metadata)
    sections: list[str] = []
    seen: set[str] = set()
    descriptions: list[str] = []
    seen_descriptions: set[str] = set()
    url_host = (urlsplit(url).hostname or "").lower() if url else ""

    def _add_sections(items: list[str]) -> None:
        for item in items:
            cleaned = _clean_spa_markdown(item)
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                sections.append(cleaned)

    def _add_descriptions(items: list[str]) -> None:
        for item in items:
            cleaned = _clean_spa_markdown(item)
            if cleaned and cleaned not in seen_descriptions:
                seen_descriptions.add(cleaned)
                descriptions.append(cleaned)

    def _fill_meta(source: dict[str, Any]) -> None:
        has_explicit_title = bool(merged_meta.get("_has_explicit_title"))
        for key in ("title", "author", "published_date", "site_name"):
            incoming = source.get(key)
            if not incoming:
                continue
            current = merged_meta.get(key) or ""
            if (
                not current
                or (key == "site_name" and url_host and current.lower() == url_host)
                or (key == "title" and not has_explicit_title)
            ):
                merged_meta[key] = incoming
                if key == "title":
                    merged_meta["_has_explicit_title"] = "1"
                    has_explicit_title = True

    jsonld = _extract_jsonld_objects(active_tree)
    _fill_meta(jsonld)

    hydration = _extract_hydration_scripts(active_tree)
    _fill_meta(hydration)

    # Strictly keep metadata-only titles separate from traf_meta.title / DOM <h1> text
    # so a visible <h1> with unique content can never erase itself in _classify_dom_state().
    meta_known_titles: set[str] = set()
    meta_known_titles.update(metadata.get("known_titles", ()))
    meta_known_titles.update(jsonld.get("seen_titles", ()))
    meta_known_titles.update(hydration.get("seen_titles", ()))

    all_known_titles: set[str] = set(meta_known_titles)
    all_known_titles.update(metadata.get("dom_h1_titles", ()))
    for raw_t in (metadata.get("title", ""), merged_meta.get("title", "")):
        if raw_t:
            _add_known_title(all_known_titles, raw_t)

    noscript_blocks = _extract_noscript_text(
        noscript_tree if noscript_tree is not None else active_tree,
        url=url,
        resolve_fragments=resolve_fragments,
        known_titles=all_known_titles,
        known_titles_normalized=True,
    )

    def _is_usable_candidate(cand: _RescueCandidate) -> bool:
        text = clean_markdown_text(cand.text)
        if not text:
            return False
        if _is_title_only_block(text, all_known_titles):
            return False
        if _is_js_boilerplate_only(
            text,
            title="",
            known_titles=all_known_titles,
            known_titles_normalized=True,
        ):
            return False
        if cand.raw_html is not None:
            frag_dom = _clean_html_fragment_dom(cand.raw_html)
            if (
                frag_dom is not None
                and _classify_dom_state(
                    frag_dom,
                    known_titles=all_known_titles,
                    known_titles_normalized=True,
                )
                in ("empty", "js_stub")
            ):
                return False
        return True

    usable_jsonld = [c.text for c in jsonld["sections"] if _is_usable_candidate(c)]
    usable_pref = [c.text for c in hydration["preferred_sections"] if _is_usable_candidate(c)]
    usable_other = [c.text for c in hydration["other_sections"] if _is_usable_candidate(c)]
    _add_sections(usable_jsonld)
    _add_sections(usable_pref if usable_pref else usable_other)

    usable_jsonld_descs = [c.text for c in jsonld["descriptions"] if _is_usable_candidate(c)]
    usable_hyd_descs = [c.text for c in hydration["descriptions"] if _is_usable_candidate(c)]
    raw_meta_descs: list[str] = list(merged_meta.get("raw_descriptions") or [])
    meta_desc_candidates: list[_RescueCandidate] = []
    if raw_meta_descs:
        meta_desc_candidates.extend(_make_rescue_candidate(raw) for raw in raw_meta_descs)
    elif not merged_meta.get("has_head_desc_meta") and merged_meta.get("description"):
        meta_desc_candidates.append(_make_rescue_candidate(merged_meta["description"]))
    usable_meta_descs = [c.text for c in meta_desc_candidates if _is_usable_candidate(c)]
    _add_descriptions(usable_jsonld_descs)
    _add_descriptions(usable_hyd_descs)
    _add_descriptions(usable_meta_descs)

    noscript_blocks = [b for b in noscript_blocks if _is_usable_candidate(_RescueCandidate(text=b))]

    fallback_only = False
    if not sections:
        if noscript_blocks:
            _add_sections(noscript_blocks)
            fallback_only = True
        elif descriptions:
            _add_sections(descriptions[:1])
            fallback_only = True

    title = merged_meta.get("title") or ""
    if title and sections:
        raw_first_line = sections[0].splitlines()[0]
        first_heading = _strip_atx_heading_text(raw_first_line)
        compare_first = first_heading if first_heading is not None else raw_first_line
        if _matches_known_title(compare_first, all_known_titles):
            content = "\n\n".join(sections)
        else:
            content = f"# {title}\n\n" + "\n\n".join(sections)
    elif sections:
        content = "\n\n".join(sections)
    else:
        content = ""

    return _clean_spa_markdown(content), merged_meta, fallback_only, all_known_titles, meta_known_titles


def extract_html(
    html: str,
    *,
    url: str = "",
    mode: ExtractMode = "auto",
    enable_spa_rescue: bool = True,
) -> ExtractedDocument:
    """Extract clean Markdown and metadata from HTML using a 3-stage pipeline."""
    if not html or not html.strip():
        return ExtractedDocument(extraction_method="raw" if mode == "raw" else "trafilatura")

    tree = _parse_html_tree(html)
    active_tree = _prune_tree(tree, _ACTIVE_PRUNE_TAGS) if tree is not None else None
    meta = _extract_metadata(active_tree, url=url)

    if mode == "raw":
        return ExtractedDocument(
            title=meta["title"],
            content=clean_markdown_text(html),
            author=meta["author"],
            published_date=meta["published_date"],
            site_name=meta["site_name"],
            language=meta["language"],
            extraction_method="raw",
        )

    if tree is None or active_tree is None:
        return ExtractedDocument(
            title=meta["title"],
            content="",
            author=meta["author"],
            published_date=meta["published_date"],
            site_name=meta["site_name"],
            language=meta["language"],
            extraction_method="markdownify" if mode == "full" else "trafilatura",
        )

    visible_tree = _prune_tree(active_tree, frozenset({"script"}))
    noscript_tree = _prune_tree(tree, _NOSCRIPT_PRUNE_TAGS)
    base_url = _resolve_document_base_url(tree, url)
    has_external_base = bool(
        base_url and _strip_url_fragment(base_url) != _strip_url_fragment(url)
    )

    content = ""
    method = ""

    if mode == "full":
        content = _extract_stage2_markdownify(
            visible_tree, url=base_url, resolve_fragments=has_external_base
        )
        method = "markdownify"
    elif mode == "article":
        content = _extract_stage1_trafilatura(
            visible_tree, url=base_url, resolve_fragments=has_external_base
        )
        method = "trafilatura"
    else:
        # mode == "auto"
        stage1 = _extract_stage1_trafilatura(
            visible_tree, url=base_url, resolve_fragments=has_external_base
        )
        content = stage1
        method = "trafilatura"

        needs_stage2 = len(stage1) < _STAGE1_MIN_CHARS or _has_rich_code_or_table_blocks(visible_tree)
        if needs_stage2:
            stage2 = _extract_stage2_markdownify(
                visible_tree, url=base_url, resolve_fragments=has_external_base
            )
            s1_fences, s1_unclosed = _analyze_fences(stage1)
            s2_fences, s2_unclosed = _analyze_fences(stage2)
            if not (s2_unclosed and not s1_unclosed):
                if len(stage1) < _STAGE1_MIN_CHARS:
                    if len(stage2) > len(content):
                        content = stage2
                        method = "markdownify"
                elif _stage2_has_missing_structured_content(stage1, stage2):
                    s1_len = _non_ws_len(stage1)
                    s2_len = _non_ws_len(stage2)
                    if s2_len >= _STAGE2_GROWTH_RATIO * s1_len or (
                        _count_main_code_blocks(visible_tree) > s1_fences
                        and s2_fences > s1_fences
                        and s2_len >= s1_len
                    ):
                        content = stage2
                        method = "markdownify"

    if enable_spa_rescue and len(content) < _STAGE3_TRIGGER_CHARS:
        rescued, rescued_meta, fallback_only, all_known_titles, meta_known_titles = _extract_stage3_spa_rescue(
            active_tree,
            meta,
            url=base_url,
            resolve_fragments=has_external_base,
            noscript_tree=noscript_tree,
        )
        dom_state = _classify_dom_state(
            visible_tree,
            known_titles=meta_known_titles,
            known_titles_normalized=True,
        )
        is_thin_dom = dom_state in ("empty", "js_stub")
        rescued_is_js_stub = _is_js_boilerplate_only(
            rescued,
            title="",
            known_titles=all_known_titles,
            known_titles_normalized=True,
        )
        if fallback_only:
            should_replace = bool(rescued) and not rescued_is_js_stub and is_thin_dom
        else:
            should_replace = (
                bool(rescued)
                and not rescued_is_js_stub
                and (len(rescued) > len(content) or is_thin_dom)
            )
        if should_replace:
            content = rescued
            meta = rescued_meta
            method = "spa_rescue"

    return ExtractedDocument(
        title=meta["title"],
        content=content,
        author=meta["author"],
        published_date=meta["published_date"],
        site_name=meta["site_name"],
        language=meta["language"],
        extraction_method=method,
    )
