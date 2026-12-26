"""Shared extractor primitives and document contract for hermes-tls-extract.

This module intentionally avoids eager imports of heavyweight extractor submodules
(`html`, `pdf`, `structured`) so callers can import shared types and sanitizers
without pulling in optional or expensive parsers.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass
from html import unescape as _html_unescape
from html.entities import html5 as _HTML5_ENTITIES
from urllib.parse import urlsplit

import ada_url

__all__ = [
    "ExtractedDocument",
    "clean_markdown_text",
    "escape_md_block_boundaries",
    "escape_md_plain_bracket_label",
    "format_md_url",
    "is_md_entity_at",
    "is_md_html_or_autolink_open",
    "is_safe_link_url",
    "resolve_url_whatwg",
    "strip_data_uri_images",
]

SAFE_LINK_SCHEMES: frozenset[str] = frozenset({"http", "https", "mailto"})
_CM_ASCII_PUNCT: frozenset[str] = frozenset("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")
_CM_EMAIL_LOCAL_CHARS: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.!#$%&'*+/=?^_`{|}~-"
)

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060]")
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_MULTI_NEWLINE_RE = re.compile(r"\n{3,}")
_LINE_BREAK_RE = re.compile(r"\r\n?|\n")
_HTML_WS = " \t\r\n\f"
_HTML_COMMENT_END_RE = re.compile(r"--!?>")
_MD_LIST_MARKER_OPEN_RE = re.compile(r"(?:[-+*]|[0-9]{1,9}[.)])(?:[ \t]+|$)")
_MD_PARA_LIST_MARKER_RE = re.compile(r"(?:[-+*]|0{0,8}1[.)])[ \t]+(?=\S)")
_MD_BQ_START_RE = re.compile(r"^[ ]{0,3}>")
_MD_ATX_START_RE = re.compile(r"^[ ]{0,3}#{1,6}(?:[ \t]+.*|[ \t]*)$")
_MD_THEMATIC_BREAK_START_RE = re.compile(r"^[ ]{0,3}(?:(?:-[ \t]*){3,}|(?:\*[ \t]*){3,}|(?:_[ \t]*){3,})$")
_MD_SETEXT_UNDERLINE_START_RE = re.compile(r"^[ ]{0,3}(?:=+|-+)[ \t]*$")
_MD_COMMENT_BLOCK_RE = re.compile(r"^[ ]{0,3}<!--")
_MD_DELIMITED_BLOCK_RE = re.compile(r"^[ ]{0,3}<(\?|![A-Za-z]|!\[CDATA\[)")
_MD_TYPE1_HTML_BLOCK_RE = re.compile(
    r"^[ ]{0,3}<(pre|script|style|textarea)(?:[ \t]+|>|$)",
    re.IGNORECASE | re.ASCII,
)
_MD_TYPE1_HTML_END_RE = re.compile(r"</(?:pre|script|style|textarea)>", re.IGNORECASE | re.ASCII)
_MD_RAWTEXT_BLOCK_RE = re.compile(
    r"^[ ]{0,3}<(script|style|textarea|pre|noscript|noembed|noframes|iframe|title|xmp|plaintext)"
    r"(?:[ \t]+|>|/>|$)",
    re.IGNORECASE | re.ASCII,
)
_MD_HTML_BLK_PREFIX_RE = re.compile(r"^[ ]{0,3}<(?:!--|\?|![A-Za-z]|!\[CDATA\[)")
_MD_HTML_BLK_TAG_RE = re.compile(r"^[ ]{0,3}</?([A-Za-z][A-Za-z0-9-]*)(?:[ \t]+|>|/>|$)")
_MD_TYPE6_HTML_TAGS: frozenset[str] = frozenset(
    {
        "address",
        "article",
        "aside",
        "base",
        "basefont",
        "blockquote",
        "body",
        "caption",
        "center",
        "col",
        "colgroup",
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
        "frame",
        "frameset",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "head",
        "header",
        "hr",
        "html",
        "iframe",
        "legend",
        "li",
        "link",
        "main",
        "menu",
        "menuitem",
        "nav",
        "noframes",
        "ol",
        "optgroup",
        "option",
        "p",
        "param",
        "search",
        "section",
        "summary",
        "table",
        "tbody",
        "td",
        "tfoot",
        "th",
        "thead",
        "title",
        "tr",
        "track",
        "ul",
    }
)
_MD_BLK_HTML_TAGS: frozenset[str] = frozenset(
    {
        "pre",
        "script",
        "style",
        "textarea",
        "address",
        "article",
        "aside",
        "base",
        "basefont",
        "blockquote",
        "body",
        "caption",
        "center",
        "col",
        "colgroup",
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
        "frame",
        "frameset",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "head",
        "header",
        "hr",
        "html",
        "iframe",
        "legend",
        "li",
        "link",
        "main",
        "menu",
        "menuitem",
        "nav",
        "noembed",
        "noframes",
        "noscript",
        "ol",
        "optgroup",
        "option",
        "p",
        "param",
        "plaintext",
        "search",
        "section",
        "summary",
        "table",
        "tbody",
        "td",
        "tfoot",
        "th",
        "thead",
        "title",
        "tr",
        "track",
        "ul",
        "xmp",
    }
)
ContainerFrame = tuple[str, int]

_GFM_DELIM_CELL_RE = re.compile(r"^:?-{1,}:?$")
_REF_LABEL_WS_RE = re.compile(r"[ \t\r\n]+")

# Stray data:image/...;base64,... scanning tables (strictly O(N), zero regex backtracking).
_ASCII_LOWER_TRANS = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "abcdefghijklmnopqrstuvwxyz",
)
_DATA_URI_SUBTYPE_CHARS: frozenset[str] = frozenset("abcdefghijklmnopqrstuvwxyz0123456789.+-")
_DATA_URI_STOP_CHARS: frozenset[str] = frozenset(" \t\n\r\f\v,")
_B64_CHARS: frozenset[str] = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
)


def _iter_stray_data_uri_spans(text: str):
    """Yield ``(start, end)`` spans of stray ``data:image/...;base64,...`` URIs in strictly O(N)."""
    lower = text.translate(_ASCII_LOWER_TRANS)
    if ";base64," not in lower or "data:image/" not in lower:
        return
    n = len(text)
    search_pos = 0
    min_back = 0
    while True:
        b64 = lower.find(";base64,", search_pos)
        if b64 == -1:
            break
        if b64 <= min_back or lower[b64 - 1] == ";":
            search_pos = b64 + 8
            min_back = b64 + 8
            continue
        j = b64 - 1
        valid_start = min_back
        while j >= min_back:
            ch = lower[j]
            if ch in _DATA_URI_STOP_CHARS:
                valid_start = j + 1
                break
            if ch == ";" and j + 1 < b64 and lower[j + 1] == ";":
                valid_start = j + 2
                break
            j -= 1
        match_start = -1
        scan = valid_start
        while scan < b64:
            di = lower.find("data:image/", scan, b64)
            if di == -1:
                break
            sub_start = di + 11
            k = sub_start
            while k < b64 and lower[k] in _DATA_URI_SUBTYPE_CHARS:
                k += 1
            if k > sub_start and (k == b64 or lower[k] == ";"):
                match_start = di
                break
            if k == sub_start:
                scan = sub_start + 1
            elif lower[k] == ":":
                scan = max(sub_start, k - 4)
            else:
                scan = k + 1
        if match_start == -1:
            search_pos = b64 + 8
            min_back = b64 + 8
            continue
        p = b64 + 8
        while p < n and text[p] in _B64_CHARS:
            p += 1
        while p < n:
            ws = p
            while ws < n and text[ws] in " \t":
                ws += 1
            if ws < n and text[ws] == "\r" and ws + 1 < n and text[ws + 1] == "\n":
                nl_end = ws + 2
            elif ws < n and text[ws] == "\n":
                nl_end = ws + 1
            else:
                break
            run_start = nl_end
            while run_start < n and text[run_start] in " \t":
                run_start += 1
            q = run_start
            while q < n and text[q] in _B64_CHARS:
                q += 1
            run_len = q - run_start
            if run_len >= 20:
                p = q
                continue
            if run_len >= 2:
                last_eq = text.rfind("=", run_start + 1, q)
                if last_eq != -1:
                    p = last_eq + 1
            break
        yield (match_start, p)
        search_pos = p
        min_back = p


@dataclass(frozen=True)
class ExtractedDocument:
    """Normalized document output produced by HTML, PDF, and structured extractors."""

    title: str = ""
    content: str = ""
    author: str = ""
    published_date: str = ""
    site_name: str = ""
    language: str = ""
    extraction_method: str = ""
    page_count: int | None = None
    warning: str = ""


def _image_placeholder(alt: str) -> str:
    cleaned = re.sub(r"\s+", " ", alt).strip()
    return f"[IMAGE: {cleaned}]" if cleaned else "[IMAGE]"


_INVIS_CHAR_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u2060\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _peek_next_vis_char(text: str, pos: int) -> str:
    n = len(text)
    while pos < n and _INVIS_CHAR_RE.match(text[pos]) is not None:
        pos += 1
    return text[pos] if pos < n else ""


def _build_md_code_span_end(text: str) -> dict[int, int]:
    """Map starting index of each valid inline code span to its exclusive end index in O(N).

    Backtick runs never pair across blank lines (``\\n[ \\t]*\\n``).
    """
    if "`" not in text:
        return {}
    n = len(text)
    bt_positions: dict[tuple[int, int], list[int]] = {}
    para_id = 0
    line_has_content = False
    in_blank = True
    p = 0
    while p < n:
        ch = text[p]
        if ch in "\r\n":
            p += 2 if ch == "\r" and p + 1 < n and text[p + 1] == "\n" else 1
            if not line_has_content and not in_blank:
                para_id += 1
                in_blank = True
            line_has_content = False
            continue
        if ch in " \t":
            p += 1
            continue
        line_has_content = True
        in_blank = False
        if ch == "`":
            q = p
            while q < n and text[q] == "`":
                q += 1
            bt_positions.setdefault((para_id, q - p), []).append(p)
            p = q
        else:
            p += 1
    if not bt_positions:
        return {}
    bt_ptrs: dict[tuple[int, int], int] = {}
    code_span_end: dict[int, int] = {}
    scan_state: dict[str, object] = {}
    open_brackets: list[tuple[int, bool]] = []
    deactivated_before = -1
    para_id = 0
    line_has_content = False
    in_blank = True
    p = 0
    bs_run = 0
    prev_unescaped_bang = False

    def _advance_para_state(start: int, end: int) -> None:
        nonlocal para_id, line_has_content, in_blank
        if "\n" not in text[start:end] and "\r" not in text[start:end]:
            return
        k = start
        while k < end:
            c = text[k]
            if c in "\r\n":
                k += 2 if c == "\r" and k + 1 < end and text[k + 1] == "\n" else 1
                if not line_has_content and not in_blank:
                    para_id += 1
                    in_blank = True
                line_has_content = False
                continue
            if c not in " \t":
                line_has_content = True
                in_blank = False
            k += 1

    while p < n:
        ch = text[p]
        if ch in "\r\n":
            p += 2 if ch == "\r" and p + 1 < n and text[p + 1] == "\n" else 1
            if not line_has_content and not in_blank:
                para_id += 1
                in_blank = True
                open_brackets.clear()
                deactivated_before = -1
            line_has_content = False
            bs_run = 0
            prev_unescaped_bang = False
            continue
        if ch in " \t":
            bs_run = 0
            prev_unescaped_bang = False
            p += 1
            continue
        line_has_content = True
        in_blank = False
        if ch == "\\":
            bs_run += 1
            prev_unescaped_bang = False
            p += 1
            continue
        escaped = (bs_run % 2) == 1
        bs_run = 0
        was_bang = prev_unescaped_bang
        prev_unescaped_bang = not escaped and ch == "!"
        if not escaped and ch == "<":
            html_end = _skip_md_inline_html_or_autolink(text, p, scan_state)
            if html_end != -1:
                _advance_para_state(p, html_end)
                p = html_end
                continue
        if not escaped and ch == "[":
            open_brackets.append((p, was_bang))
            p += 1
            continue
        if not escaped and ch == "]" and open_brackets:
            open_pos, is_img = open_brackets.pop()
            if (is_img or open_pos >= deactivated_before) and p + 1 < n and text[p + 1] == "(":
                paren_end = _skip_md_link_dest_and_title(text, p + 1, scan_state)
                if paren_end != -1:
                    if not is_img:
                        deactivated_before = max(deactivated_before, open_pos)
                    _advance_para_state(p, paren_end + 1)
                    p = paren_end + 1
                    continue
            p += 1
            continue
        if not escaped and ch == "`":
            q = p
            while q < n and text[q] == "`":
                q += 1
            key = (para_id, q - p)
            positions = bt_positions.get(key)
            if positions:
                ptr = bt_ptrs.get(key, 0)
                while ptr < len(positions) and positions[ptr] < q:
                    ptr += 1
                bt_ptrs[key] = ptr
                if ptr < len(positions):
                    end_pos = positions[ptr] + key[1]
                    code_span_end[p] = end_pos
                    _advance_para_state(p, end_pos)
                    p = end_pos
                    continue
            p = q
            continue
        p += 1
    return code_span_end


def escape_md_plain_bracket_label(text: str) -> str:
    """Escape brackets, backticks, ``*``, flanking ``_``, ``~~``, openers, entities, and ``\\`` in O(N)."""
    if not text:
        return text
    text = _strip_invisible_chars(text)
    if not text:
        return text
    if "\r" in text or "\n" in text:
        text = re.sub(r"[\r\n]+", " ", text)
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            j = i
            while j < n and text[j] == "\\":
                j += 1
            run = j - i
            if j == n or run >= 2 or text[j] in _CM_ASCII_PUNCT:
                out.append("\\" * (run * 2))
            else:
                out.append("\\" * run)
            i = j
            continue
        if ch in "[]`*":
            out.append("\\")
            out.append(ch)
            i += 1
            continue
        if ch == "_":
            prev_alnum = i > 0 and text[i - 1].isalnum()
            next_alnum = i + 1 < n and text[i + 1].isalnum()
            out.append("_" if (prev_alnum and next_alnum) else r"\_")
            i += 1
            continue
        if ch == "~":
            j = i
            while j < n and text[j] == "~":
                j += 1
            run_len = j - i
            out.append(r"\~" * run_len if run_len >= 2 else "~")
            i = j
            continue
        if is_md_html_or_autolink_open(text, i) or is_md_entity_at(text, i):
            out.append("\\")
            out.append(ch)
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _unescape_cm_punct(text: str) -> str:
    if "\\" not in text:
        return text
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "\\" and i + 1 < n and text[i + 1] in _CM_ASCII_PUNCT:
            out.append(text[i + 1])
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _escape_cm_punct_all(text: str) -> str:
    """Backslash-escape every CommonMark ASCII punctuation character (left-inverse of ``_unescape_cm_punct``)."""
    return "".join(f"\\{ch}" if ch in _CM_ASCII_PUNCT else ch for ch in text)


def _may_contain_data_image(text: str) -> bool:
    """Fast O(N) guard allowing entity/escape-obfuscated ``data:image/`` candidates."""
    if not text:
        return False
    low = text.lower()
    if "data:image/" in low:
        return True
    if "<img" in low and (
        "&" in text
        or "\t" in text
        or "\n" in text
        or "\r" in text
        or _INVIS_CHAR_RE.search(text) is not None
    ):
        return True
    if "&" not in text and "\\" not in text and _INVIS_CHAR_RE.search(text) is None:
        return False
    return "<img" in low or "![" in text or "]:" in text


def _decode_html_attr_ref_at(text: str, amp: int, n: int) -> tuple[str, int]:
    """Decode one HTML5 attribute-value character reference starting at ``amp``."""
    p = amp + 1
    if p >= n:
        return ("&", n)
    if text[p] == "#":
        q = p + 1
        is_hex = False
        if q < n and text[q] in "xX":
            is_hex = True
            q += 1
        d_start = q
        if is_hex:
            while q < n and text[q] in "0123456789abcdefABCDEF":
                q += 1
        else:
            while q < n and "0" <= text[q] <= "9":
                q += 1
        if q > d_start:
            end_pos = q + 1 if q < n and text[q] == ";" else q
            digits = text[d_start:q].lstrip("0") or "0"
            if len(digits) > 7:
                return ("\ufffd", end_pos)
            ref = f"&#x{digits};" if is_hex else f"&#{digits};"
            return (_html_unescape(ref), end_pos)
        return ("&", p)
    if not (text[p].isascii() and text[p].isalpha()):
        return ("&", p)
    semi = text.find(";", p + 1, min(n, p + 33))
    if semi != -1:
        name_semi = text[p : semi + 1]
        if name_semi in _HTML5_ENTITIES:
            return (_HTML5_ENTITIES[name_semi], semi + 1)
    max_end = min(n, p + 32)
    q = p
    while q < max_end and text[q].isascii() and text[q].isalnum():
        q += 1
    for end in range(q, p + 1, -1):
        cand = text[p:end]
        if cand in _HTML5_ENTITIES:
            nxt = text[end] if end < n else ""
            if nxt and (nxt == "=" or (nxt.isascii() and nxt.isalnum())):
                break
            return (_HTML5_ENTITIES[cand], end)
    return ("&", p)


def _decode_cm_entity_at(text: str, amp: int, end: int) -> tuple[str, int] | None:
    """Decode one semicolon-terminated CommonMark §2.5 character reference at ``amp``, or ``None``."""
    p = amp + 1
    if p + 1 >= end:
        return None
    if text[p] == "#":
        q = p + 1
        is_hex = False
        if q < end and text[q] in "xX":
            is_hex = True
            q += 1
        d_start = q
        if is_hex:
            while q < end and text[q] in "0123456789abcdefABCDEF":
                q += 1
        else:
            while q < end and "0" <= text[q] <= "9":
                q += 1
        if q > d_start and q < end and text[q] == ";":
            digits = text[d_start:q].lstrip("0") or "0"
            if len(digits) > 7:
                return ("\ufffd", q + 1)
            ref = f"&#x{digits};" if is_hex else f"&#{digits};"
            return (_html_unescape(ref), q + 1)
        return None
    if not (text[p].isascii() and text[p].isalpha()):
        return None
    semi = text.find(";", p + 1, min(end, p + 33))
    if semi == -1:
        return None
    name_semi = text[p : semi + 1]
    if name_semi in _HTML5_ENTITIES:
        return (_HTML5_ENTITIES[name_semi], semi + 1)
    return None


def _peek_prev_vis_char(text: str, pos: int) -> str:
    while pos > 0 and _INVIS_CHAR_RE.match(text[pos - 1]) is not None:
        pos -= 1
    return text[pos - 1] if pos > 0 else ""


def _starts_with_html_data_image(src_val: str) -> bool:
    """Return True if HTML ``src`` starts with ``data:image/`` after HTML5 entity decoding (O(1) prefix)."""
    n = len(src_val)
    i = 0
    while i < n and ord(src_val[i]) <= 0x20:
        i += 1
    if src_val[i : i + 11].lower() == "data:image/":
        return True
    vis: list[str] = []
    while i < n and len(vis) < 11:
        if src_val[i] == "&":
            decoded, i = _decode_html_attr_ref_at(src_val, i, n)
            for dc in decoded:
                if dc in "\t\r\n" or _INVIS_CHAR_RE.match(dc) is not None:
                    continue
                if not vis and ord(dc) <= 0x20:
                    continue
                vis.append(dc.lower())
                if len(vis) == 11:
                    break
            continue
        ch = src_val[i]
        i += 1
        if ch in "\t\r\n" or _INVIS_CHAR_RE.match(ch) is not None:
            continue
        if not vis and ord(ch) <= 0x20:
            continue
        vis.append(ch.lower())
    return "".join(vis) == "data:image/"


def _starts_with_cm_data_image(
    text: str,
    start: int,
    end: int,
    *,
    allow_angle_ws: bool = False,
) -> bool:
    """Return True if CM destination ``text[start:end]`` starts with ``data:image/`` (O(1) prefix)."""
    if end - start < 11:
        return False
    if text[start : start + 11].lower() == "data:image/":
        return True
    vis: list[str] = []
    i = start
    while i < end and len(vis) < 11:
        ch = text[i]
        if ch == "\\" and i + 1 < end and text[i + 1] in _CM_ASCII_PUNCT:
            lit = text[i + 1]
            i += 2
            if _INVIS_CHAR_RE.match(lit) is None:
                vis.append(lit.lower())
            continue
        if ch == "&":
            decoded = _decode_cm_entity_at(text, i, end)
            if decoded is not None:
                val, i = decoded
                for dc in val:
                    if dc in "\t\r\n" or _INVIS_CHAR_RE.match(dc) is not None:
                        continue
                    if not vis and ord(dc) <= 0x20:
                        continue
                    vis.append(dc.lower())
                    if len(vis) == 11:
                        break
                continue
        if _INVIS_CHAR_RE.match(ch) is not None:
            i += 1
            continue
        if allow_angle_ws and not vis and ch in " \t":
            i += 1
            continue
        if ch in " \t\r\n>)":
            break
        vis.append(ch.lower())
        i += 1
    return "".join(vis) == "data:image/"


def _unescape_html_attr(text: str) -> str:
    """Decode HTML5 attribute-value character references per WHATWG §13.2.5.72 in O(N)."""
    if "&" not in text:
        return text
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        amp = text.find("&", i)
        if amp == -1:
            out.append(text[i:])
            break
        if amp > i:
            out.append(text[i:amp])
        decoded, i = _decode_html_attr_ref_at(text, amp, n)
        out.append(decoded)
    return "".join(out)


def _normalize_md_ref_label(
    text: str,
    start: int = 0,
    end: int | None = None,
    *,
    unescape_gfm_pipe: bool = False,
) -> str | None:
    """Validate and normalize a CommonMark §4.7 link label without pre-slicing > 999 chars."""
    stop = len(text) if end is None else end
    length = stop - start
    max_raw = 1998 if unescape_gfm_pipe else 999
    if length <= 0 or length > max_raw:
        return None
    has_non_ws = False
    decoded_len = 0
    p = start
    while p < stop:
        ch = text[p]
        if ch == "\\":
            q = p + 1
            while q < stop and text[q] == "\\":
                q += 1
            bs_cnt = q - p
            has_non_ws = True
            if unescape_gfm_pipe and q < stop and text[q] == "|":
                decoded_len += bs_cnt
                if decoded_len > 999:
                    return None
                p = q + 1
                continue
            if bs_cnt % 2 == 1:
                if q >= stop:
                    return None
                if text[q] in "\r\n":
                    decoded_len += bs_cnt
                    if decoded_len > 999:
                        return None
                    p = q
                    continue
                decoded_len += bs_cnt + 1
                if decoded_len > 999:
                    return None
                p = q + 1
                continue
            decoded_len += bs_cnt
            if decoded_len > 999:
                return None
            p = q
            continue
        if ch in "[]":
            return None
        if ch in "\r\n":
            p_next = p + 2 if ch == "\r" and p + 1 < stop and text[p + 1] == "\n" else p + 1
            decoded_len += p_next - p
            if decoded_len > 999:
                return None
            chk = p_next
            while chk < stop and text[chk] in " \t":
                chk += 1
            if chk < stop and text[chk] in "\r\n":
                return None
            p = p_next
            continue
        decoded_len += 1
        if decoded_len > 999:
            return None
        if ch not in " \t":
            has_non_ws = True
        p += 1
    if not has_non_ws:
        return None
    raw = text[start:stop]
    if unescape_gfm_pipe and r"\|" in raw:
        raw = raw.replace(r"\|", "|")
    return _REF_LABEL_WS_RE.sub(" ", raw.strip()).casefold()


def _scan_md_ref_label_end(
    text: str,
    start: int,
    state: dict[str, object] | None = None,
    *,
    unescape_gfm_pipe: bool = False,
) -> int:
    """If ``text[start:]`` is a valid non-empty CommonMark ``[label]``, return index of ``]`` else ``-1``."""
    n = len(text)
    if start + 2 >= n or text[start] != "[":
        return -1
    if state is not None:
        cached_rb = state.get("last_rb")
        if not isinstance(cached_rb, int):
            cached_rb = text.rfind("]")
            state["last_rb"] = cached_rb
        last_rb = cached_rb
    else:
        last_rb = text.rfind("]")
    if start >= last_rb:
        return -1
    limit = min(n, start + (2000 if unescape_gfm_pipe else 1001))
    p = start + 1
    has_non_ws = False
    decoded_len = 0
    while p < limit:
        ch = text[p]
        if ch == "\\":
            q = p + 1
            while q < limit and text[q] == "\\":
                q += 1
            bs_cnt = q - p
            has_non_ws = True
            if unescape_gfm_pipe and q < limit and text[q] == "|":
                decoded_len += bs_cnt
                if decoded_len > 999:
                    return -1
                p = q + 1
                continue
            if bs_cnt % 2 == 1:
                if q >= limit:
                    return -1
                if text[q] in "\r\n":
                    decoded_len += bs_cnt
                    if decoded_len > 999:
                        return -1
                    p = q
                    continue
                decoded_len += bs_cnt + 1
                if decoded_len > 999:
                    return -1
                p = q + 1
                continue
            decoded_len += bs_cnt
            if decoded_len > 999:
                return -1
            p = q
            continue
        if ch == "[":
            return -1
        if ch == "]":
            return p if has_non_ws else -1
        if ch in "\r\n":
            p_next = p + 2 if ch == "\r" and p + 1 < n and text[p + 1] == "\n" else p + 1
            decoded_len += p_next - p
            if decoded_len > 999:
                return -1
            chk = p_next
            while chk < n and text[chk] in " \t":
                chk += 1
            if chk < n and text[chk] in "\r\n":
                return -1
            p = p_next
            continue
        decoded_len += 1
        if decoded_len > 999:
            return -1
        if ch not in " \t":
            has_non_ws = True
        p += 1
    return -1


def _strip_nested_alt_data_uris(
    alt: str,
    *,
    escape_md: bool = True,
    outer_is_md: bool = False,
    data_img_ref_labels: frozenset[str] = frozenset(),
    all_ref_labels: frozenset[str] = frozenset(),
    unescape_gfm_pipe: bool = False,
) -> str:
    """Iteratively collapse nested ``data:image/...`` Markdown/HTML/stray images inside ``alt`` in O(N)."""
    if not _may_contain_data_image(alt) and not (data_img_ref_labels and "![" in alt):
        return alt
    n = len(alt)
    find_bt = _make_bt_finder(_build_bt_positions(alt))
    scan_state: dict[str, object] = {}
    frames: list[tuple[list[object], bool, int]] = [([], False, 0)]
    kind_stack: list[tuple[str, int, int, int]] = []
    link_epoch = 0
    i = 0
    bs_run = 0
    while i < n:
        ch = alt[i]
        if ch == "\\":
            bs_run += 1
            parts, _nw, oi = frames[-1]
            parts.append(ch)
            frames[-1] = (parts, True, oi)
            i += 1
            continue
        escaped = (bs_run % 2) == 1
        bs_run = 0
        if escape_md and not escaped and ch == "`" and find_bt is not None:
            q_bt = i
            while q_bt < n and alt[q_bt] == "`":
                q_bt += 1
            bt_close: int = find_bt(q_bt - i, q_bt)  # type: ignore[operator]
            p_parts, _p_nw, p_oi = frames[-1]
            if bt_close != -1:
                span_txt = alt[i:bt_close]
                if _may_contain_data_image(span_txt):
                    span_txt = _strip_data_uri_plain(span_txt, escape_md=False)
                p_parts.append(span_txt)
                frames[-1] = (p_parts, True, p_oi)
                i = bt_close
                continue
            p_parts.append(alt[i:q_bt])
            frames[-1] = (p_parts, True, p_oi)
            i = q_bt
            continue
        if not escaped and ch == "!" and i + 1 < n and alt[i + 1] == "[":
            kind_stack.append(("img", i + 2, link_epoch, link_epoch))
            frames.append(([], False, i + 2))
            i += 2
            continue
        if not escaped and ch == "[":
            kind_stack.append(("brk", i + 1, link_epoch, link_epoch))
            parts, _nw, oi = frames[-1]
            parts.append("[")
            frames[-1] = (parts, True, oi)
            i += 1
            continue
        if not escaped and ch == "]" and kind_stack:
            top_kind, top_open, top_epoch, top_saved_epoch = kind_stack.pop()
            if top_kind == "brk":
                parts, _nw, oi = frames[-1]
                if escape_md and top_epoch == link_epoch:
                    blocked_shortcut = False
                    if i + 1 < n and alt[i + 1] == "(":
                        close_paren = _skip_md_link_dest_and_title(alt, i + 1, scan_state)
                        if close_paren != -1:
                            link_epoch += 1
                            link_tail = alt[i : close_paren + 1]
                            if "data:image/" in link_tail.lower():
                                link_tail = _replace_stray_data_uri(link_tail, escape_md=False)
                            parts.append(link_tail)
                            frames[-1] = (parts, True, oi)
                            i = close_paren + 1
                            continue
                    if i + 1 < n and alt[i + 1] == "[":
                        if alt[i + 2 : i + 3] == "]":
                            if all_ref_labels:
                                lbl = _normalize_md_ref_label(
                                    alt,
                                    top_open,
                                    i,
                                    unescape_gfm_pipe=unescape_gfm_pipe,
                                )
                                if lbl is not None and lbl in all_ref_labels:
                                    link_epoch += 1
                                    parts.append(alt[i : i + 3])
                                    frames[-1] = (parts, True, oi)
                                    i += 3
                                    continue
                            blocked_shortcut = True
                        else:
                            ref_end = _scan_md_ref_label_end(
                                alt,
                                i + 1,
                                scan_state,
                                unescape_gfm_pipe=unescape_gfm_pipe,
                            )
                            if ref_end != -1:
                                if all_ref_labels:
                                    lbl = _normalize_md_ref_label(
                                        alt,
                                        i + 2,
                                        ref_end,
                                        unescape_gfm_pipe=unescape_gfm_pipe,
                                    )
                                    if lbl is not None and lbl in all_ref_labels:
                                        link_epoch += 1
                                        parts.append(alt[i : ref_end + 1])
                                        frames[-1] = (parts, True, oi)
                                        i = ref_end + 1
                                        continue
                                blocked_shortcut = True
                            elif all_ref_labels and _has_balanced_rbracket(
                                alt,
                                i + 1,
                                scan_state,
                                find_bt,
                                all_ref_labels=all_ref_labels,
                                unescape_gfm_pipe=unescape_gfm_pipe,
                            ):
                                blocked_shortcut = True
                    if not blocked_shortcut and all_ref_labels:
                        lbl = _normalize_md_ref_label(
                            alt,
                            top_open,
                            i,
                            unescape_gfm_pipe=unescape_gfm_pipe,
                        )
                        if lbl is not None and lbl in all_ref_labels:
                            link_epoch += 1
                parts.append("]")
                frames[-1] = (parts, True, oi)
                i += 1
                continue
            inner_parts, inner_has_nw, open_idx = frames.pop()
            cand_close = -1
            close_paren = -1
            if i + 1 < n and alt[i + 1] == "(":
                cand_close = _skip_md_link_dest_and_title(alt, i + 1, scan_state)
                if cand_close != -1:
                    d_start = i + 2
                    while d_start < cand_close and alt[d_start] in " \t\r\n":
                        d_start += 1
                    is_angle_dest = False
                    if d_start < cand_close and alt[d_start] == "<":
                        is_angle_dest = True
                        d_start += 1
                        while d_start < cand_close and alt[d_start] in " \t":
                            d_start += 1
                    if _starts_with_cm_data_image(
                        alt,
                        d_start,
                        cand_close,
                        allow_angle_ws=is_angle_dest,
                    ):
                        close_paren = cand_close
            p_parts, _p_nw, p_oi = frames[-1]
            if close_paren != -1:
                if escape_md:
                    link_epoch = top_saved_epoch
                if inner_has_nw:
                    p_parts.append("[IMAGE: ")
                    p_parts.append(inner_parts)
                    p_parts.append("]")
                else:
                    p_parts.append("[IMAGE]")
                frames[-1] = (p_parts, True, p_oi)
                i = close_paren + 1
                continue
            if cand_close == -1 and (data_img_ref_labels or (escape_md and all_ref_labels)):
                if i + 1 < n and alt[i + 1] == "[":
                    if alt[i + 2 : i + 3] == "]":
                        norm = _normalize_md_ref_label(
                            alt,
                            open_idx,
                            i,
                            unescape_gfm_pipe=unescape_gfm_pipe,
                        )
                        if norm is not None and norm in data_img_ref_labels:
                            if escape_md:
                                link_epoch = top_saved_epoch
                            if inner_has_nw:
                                p_parts.append("[IMAGE: ")
                                p_parts.append(inner_parts)
                                p_parts.append("]")
                            else:
                                p_parts.append("[IMAGE]")
                            frames[-1] = (p_parts, True, p_oi)
                            i += 3
                            continue
                        if escape_md and norm is not None and norm in all_ref_labels:
                            link_epoch = top_saved_epoch
                            p_parts.append("![")
                            p_parts.append(inner_parts)
                            p_parts.append(alt[i : i + 3])
                            frames[-1] = (p_parts, True, p_oi)
                            i += 3
                            continue
                    else:
                        ref_end = _scan_md_ref_label_end(
                            alt,
                            i + 1,
                            scan_state,
                            unescape_gfm_pipe=unescape_gfm_pipe,
                        )
                        if ref_end != -1:
                            norm = _normalize_md_ref_label(
                                alt,
                                i + 2,
                                ref_end,
                                unescape_gfm_pipe=unescape_gfm_pipe,
                            )
                            if norm is not None and norm in data_img_ref_labels:
                                if escape_md:
                                    link_epoch = top_saved_epoch
                                if inner_has_nw:
                                    p_parts.append("[IMAGE: ")
                                    p_parts.append(inner_parts)
                                    p_parts.append("]")
                                else:
                                    p_parts.append("[IMAGE]")
                                frames[-1] = (p_parts, True, p_oi)
                                i = ref_end + 1
                                continue
                            if escape_md and norm is not None and norm in all_ref_labels:
                                link_epoch = top_saved_epoch
                                p_parts.append("![")
                                p_parts.append(inner_parts)
                                p_parts.append(alt[i : ref_end + 1])
                                frames[-1] = (p_parts, True, p_oi)
                                i = ref_end + 1
                                continue
                            p_parts.append("![")
                            p_parts.append(inner_parts)
                            p_parts.append("]")
                            frames[-1] = (p_parts, True, p_oi)
                            i += 1
                            continue
                        if _has_balanced_rbracket(
                            alt,
                            i + 1,
                            scan_state,
                            find_bt,
                            all_ref_labels=all_ref_labels,
                            unescape_gfm_pipe=unescape_gfm_pipe,
                        ):
                            p_parts.append("![")
                            p_parts.append(inner_parts)
                            p_parts.append("]")
                            frames[-1] = (p_parts, True, p_oi)
                            i += 1
                            continue
                norm = _normalize_md_ref_label(
                    alt,
                    open_idx,
                    i,
                    unescape_gfm_pipe=unescape_gfm_pipe,
                )
                if norm is not None and norm in data_img_ref_labels:
                    if escape_md:
                        link_epoch = top_saved_epoch
                    if inner_has_nw:
                        p_parts.append("[IMAGE: ")
                        p_parts.append(inner_parts)
                        p_parts.append("]")
                    else:
                        p_parts.append("[IMAGE]")
                    frames[-1] = (p_parts, True, p_oi)
                    i += 1
                    continue
                if escape_md and norm is not None and norm in all_ref_labels:
                    link_epoch = top_saved_epoch
            p_parts.append("![")
            p_parts.append(inner_parts)
            if escape_md and cand_close != -1:
                link_epoch = top_saved_epoch
                img_tail = alt[i : cand_close + 1]
                if "data:image/" in img_tail.lower():
                    img_tail = _replace_stray_data_uri(img_tail, escape_md=False)
                p_parts.append(img_tail)
                frames[-1] = (p_parts, True, p_oi)
                i = cand_close + 1
                continue
            p_parts.append("]")
            frames[-1] = (p_parts, True, p_oi)
            i += 1
            continue
        if not escaped and ch == "<":
            if alt[i : i + 4].lower() == "<img":
                matched = _scan_html_img_tag_at(alt, i, scan_state)
                if matched is not None:
                    end_pos, raw_alt = matched
                    if escape_md and "&" in raw_alt:
                        raw_alt = _unescape_html_attr(raw_alt)
                    if escape_md:
                        raw_alt = _strip_invisible_chars(raw_alt)
                    if _may_contain_data_image(raw_alt) or (data_img_ref_labels and "![" in raw_alt):
                        raw_alt = _strip_nested_alt_data_uris(
                            raw_alt,
                            escape_md=escape_md,
                            outer_is_md=False,
                            data_img_ref_labels=data_img_ref_labels,
                            all_ref_labels=all_ref_labels,
                            unescape_gfm_pipe=False,
                        )
                    ph = _image_placeholder(raw_alt)
                    if escape_md and outer_is_md:
                        ph = _escape_cm_punct_all(ph)
                    p_parts, _p_nw, p_oi = frames[-1]
                    p_parts.append(ph)
                    frames[-1] = (p_parts, True, p_oi)
                    i = end_pos
                    continue
            if escape_md:
                tag_end = _skip_md_inline_html_or_autolink(alt, i, scan_state)
                if tag_end != -1:
                    seg = alt[i:tag_end]
                    if "data:image/" in seg.lower():
                        seg = _replace_stray_data_uri(seg, escape_md=False)
                    p_parts, _p_nw, p_oi = frames[-1]
                    p_parts.append(seg)
                    frames[-1] = (p_parts, True, p_oi)
                    i = tag_end
                    continue
        parts, nw, oi = frames[-1]
        parts.append(ch)
        if not nw and not ch.isspace():
            frames[-1] = (parts, True, oi)
        i += 1
    while kind_stack:
        top_kind, _top_open, _top_epoch, _top_saved_epoch = kind_stack.pop()
        if top_kind == "img":
            inner_parts, _inner_has_nw, _oi = frames.pop()
            p_parts, _p_nw, p_oi = frames[-1]
            p_parts.append("![")
            p_parts.append(inner_parts)
            frames[-1] = (p_parts, True, p_oi)
    flat: list[str] = []
    flat_stack: list[object] = [frames[0][0]]
    while flat_stack:
        item = flat_stack.pop()
        if isinstance(item, str):
            flat.append(item)
        else:
            flat_stack.extend(reversed(item))  # type: ignore[arg-type]
    return _replace_stray_data_uri("".join(flat), escape_md=False)


def _format_data_img_ph(
    alt: str,
    *,
    escape_md: bool,
    next_ch: str,
    prev_ch: str = "",
    escape_pipe: bool = False,
    ref_labels: frozenset[str] = frozenset(),
    data_img_ref_labels: frozenset[str] = frozenset(),
    all_ref_labels: frozenset[str] = frozenset(),
    is_html: bool = False,
    unescape_gfm_pipe: bool = False,
) -> str:
    if not escape_md:
        alt = re.sub(r"\s+", " ", alt).strip()
        if _may_contain_data_image(alt) or (data_img_ref_labels and "![" in alt):
            alt = _strip_nested_alt_data_uris(
                alt,
                escape_md=False,
                outer_is_md=not is_html,
                data_img_ref_labels=data_img_ref_labels,
                all_ref_labels=all_ref_labels,
                unescape_gfm_pipe=unescape_gfm_pipe,
            )
        return _image_placeholder(alt)
    if is_html:
        raw = alt.replace(r"\|", "|") if (unescape_gfm_pipe and r"\|" in alt) else alt
        unescaped = _unescape_html_attr(raw) if "&" in raw else raw
        unescaped = _strip_invisible_chars(unescaped)
        if _may_contain_data_image(unescaped) or (data_img_ref_labels and "![" in unescaped):
            unescaped = _strip_nested_alt_data_uris(
                unescaped,
                escape_md=True,
                outer_is_md=False,
                data_img_ref_labels=data_img_ref_labels,
                all_ref_labels=all_ref_labels,
                unescape_gfm_pipe=False,
            )
    else:
        if _may_contain_data_image(alt) or (data_img_ref_labels and "![" in alt):
            alt = _strip_nested_alt_data_uris(
                alt,
                escape_md=True,
                outer_is_md=True,
                data_img_ref_labels=data_img_ref_labels,
                all_ref_labels=all_ref_labels,
                unescape_gfm_pipe=unescape_gfm_pipe,
            )
        unescaped = _unescape_cm_punct(alt)
    cleaned = re.sub(r"\s+", " ", _strip_invisible_chars(unescaped)).strip()
    if "data:image/" in cleaned.lower():
        cleaned = re.sub(r"\s+", " ", _replace_stray_data_uri(cleaned, escape_md=False)).strip()
    safe_alt = escape_md_plain_bracket_label(cleaned) if cleaned else ""
    if escape_pipe and "|" in safe_alt:
        safe_alt = safe_alt.replace("|", r"\|")
    ph = f"[IMAGE: {safe_alt}]" if safe_alt else "[IMAGE]"
    inner_norm = _REF_LABEL_WS_RE.sub(" ", ph[1:-1].strip()).casefold() if ref_labels else ""
    inner_norm_pipe = (
        _REF_LABEL_WS_RE.sub(" ", ph[1:-1].replace(r"\|", "|").strip()).casefold()
        if ref_labels and (escape_pipe or unescape_gfm_pipe) and r"\|" in ph
        else ""
    )
    if next_ch in ("(", "[", ":") or (
        ref_labels and (inner_norm in ref_labels or inner_norm_pipe in ref_labels or prev_ch == "]")
    ):
        return f"\\{ph[:-1]}\\]"
    return ph


def _skip_md_ws_no_blank(text: str, pos: int, n: int) -> tuple[int, bool]:
    """Skip spaces/tabs and up to one line ending (CRLF/CR/LF); return ``(end, ok)``."""
    nl_seen = False
    while pos < n:
        ch = text[pos]
        if ch in " \t":
            pos += 1
        elif ch == "\r":
            if nl_seen:
                return (pos, False)
            nl_seen = True
            pos += 2 if pos + 1 < n and text[pos + 1] == "\n" else 1
        elif ch == "\n":
            if nl_seen:
                return (pos, False)
            nl_seen = True
            pos += 1
        else:
            break
    return (pos, True)


def _build_bt_positions(text: str) -> dict[int, list[int]]:
    """Map exact maximal backtick run lengths to sorted start indices in O(N)."""
    if "`" not in text:
        return {}
    pos_map: dict[int, list[int]] = {}
    p = 0
    n = len(text)
    while p < n:
        if text[p] == "`":
            q = p
            while q < n and text[q] == "`":
                q += 1
            pos_map.setdefault(q - p, []).append(p)
            p = q
        else:
            p += 1
    return pos_map


def _make_bt_finder(bt_positions: dict[int, list[int]]) -> object | None:
    if not bt_positions:
        return None

    def _find(run_len: int, after: int) -> int:
        positions = bt_positions.get(run_len)
        if not positions:
            return -1
        idx = bisect.bisect_left(positions, after)
        return positions[idx] + run_len if idx < len(positions) else -1

    return _find


def _scan_md_title_end(
    text: str,
    ws_end: int,
    n: int,
    state: dict[str, object] | None = None,
) -> int:
    """Scan a CommonMark §6.3 link title starting at ``ws_end``; return exclusive end or ``-1``."""
    if ws_end >= n or text[ws_end] not in ('"', "'", "("):
        return -1
    opener = text[ws_end]
    closer = ")" if opener == "(" else opener
    t_start = ws_end + 1
    if state is not None:
        no_close = state.get("no_title_close")
        if isinstance(no_close, dict):
            prev = no_close.get(closer)
            if prev is not None and prev[0] <= t_start < prev[1]:
                return -1
    tp = t_start
    closed = False
    stop_pos = n
    while tp < n:
        ch = text[tp]
        if ch == "\\":
            tp += 2
            continue
        if ch == closer:
            closed = True
            tp += 1
            break
        if opener == "(" and ch == "(":
            stop_pos = tp
            break
        if ch in "\r\n":
            tp += 2 if ch == "\r" and tp + 1 < n and text[tp + 1] == "\n" else 1
            chk = tp
            while chk < n and text[chk] in " \t":
                chk += 1
            if chk < n and text[chk] in "\r\n":
                stop_pos = chk
                break
            continue
        tp += 1
    if not closed:
        if state is not None:
            no_close = state.setdefault("no_title_close", {})
            if isinstance(no_close, dict):
                no_close[closer] = (t_start, stop_pos)
        return -1
    return tp


def _skip_md_inline_html_or_autolink(
    text: str,
    start: int,
    state: dict[str, object] | None = None,
) -> int:
    """Skip a CommonMark inline HTML tag/comment/PI/declaration/CDATA or autolink in O(N).

    Returns the exclusive end offset if valid, or ``-1``.
    """
    n = len(text)
    if start + 2 >= n or text[start] != "<":
        return -1
    if state is not None:
        cached_gt = state.get("last_gt")
        if not isinstance(cached_gt, int):
            cached_gt = text.rfind(">")
            state["last_gt"] = cached_gt
        last_gt = cached_gt
    else:
        last_gt = text.rfind(">")
    if start > last_gt:
        return -1
    nxt = text[start + 1]
    if nxt in _CM_EMAIL_LOCAL_CHARS:
        email_end = _scan_md_email_autolink_end(text, start)
        if email_end != -1:
            return email_end
    if nxt == "!":
        if text.startswith("<!--", start):
            if text.startswith("<!-->", start):
                return start + 5
            if text.startswith("<!--->", start):
                return start + 6
            if state is not None:
                no_cm = state.get("no_cm_from", n + 1)
                if isinstance(no_cm, int) and start + 4 >= no_cm:
                    no_cm_hit = True
                else:
                    no_cm_hit = False
            else:
                no_cm_hit = False
            if not no_cm_hit:
                end = text.find("-->", start + 4)
                if end != -1:
                    return end + 3
                if state is not None:
                    prev = state.get("no_cm_from", n + 1)
                    if isinstance(prev, int):
                        state["no_cm_from"] = min(prev, start + 4)
        elif text.startswith("<![CDATA[", start):
            if state is not None:
                no_cd = state.get("no_cd_from", n + 1)
                if isinstance(no_cd, int) and start + 9 >= no_cd:
                    no_cd_hit = True
                else:
                    no_cd_hit = False
            else:
                no_cd_hit = False
            if not no_cd_hit:
                end = text.find("]]>", start + 9)
                if end != -1:
                    return end + 3
                if state is not None:
                    prev = state.get("no_cd_from", n + 1)
                    if isinstance(prev, int):
                        state["no_cd_from"] = min(prev, start + 9)
        elif start + 2 < n and text[start + 2].isascii() and text[start + 2].isalpha():
            p = start + 3
            while p < n and text[p].isascii() and text[p].isalpha():
                p += 1
            if p < n and text[p] in " \t\r\n":
                end = text.find(">", p + 1)
                if end != -1:
                    return end + 1
    elif nxt == "?":
        if state is not None:
            no_pi = state.get("no_pi_from", n + 1)
            no_pi_hit = isinstance(no_pi, int) and start + 2 >= no_pi
        else:
            no_pi_hit = False
        if not no_pi_hit:
            end = text.find("?>", start + 2)
            if end != -1:
                return end + 2
            if state is not None:
                prev = state.get("no_pi_from", n + 1)
                if isinstance(prev, int):
                    state["no_pi_from"] = min(prev, start + 2)
    elif nxt == "/":
        p = start + 2
        if p < n and text[p].isascii() and text[p].isalpha():
            p += 1
            while p < n and text[p].isascii() and (text[p].isalnum() or text[p] == "-"):
                p += 1
            while p < n and text[p] in " \t\r\n":
                p += 1
            if p < n and text[p] == ">":
                return p + 1
    if not (nxt.isascii() and nxt.isalpha()):
        return -1
    # Check URI autolink first (e.g. <https://example.org/[1]>).
    p = start + 2
    while p < n and text[p].isascii() and (text[p].isalnum() or text[p] in "+.-"):
        p += 1
    if p < n and text[p] == ":" and (p - (start + 1)) >= 2:
        q = p + 1
        while q < n and text[q] not in "<> \t\r\n":
            if ord(text[q]) < 32 or ord(text[q]) == 127:
                break
            q += 1
        if q < n and text[q] == ">":
            return q + 1
    # Parse CommonMark §6.8 inline HTML open tag.
    p = start + 2
    while p < n and text[p].isascii() and (text[p].isalnum() or text[p] == "-"):
        p += 1
    syntax_fail: set[int] | None = None
    if state is not None:
        cached_sf = state.get("inline_html_fail")
        if not isinstance(cached_sf, set):
            cached_sf = set()
            state["inline_html_fail"] = cached_sf
        syntax_fail = cached_sf
    visited: list[int] = []
    while p < n:
        had_ws = False
        while p < n and text[p] in " \t\r\n":
            had_ws = True
            p += 1
        if p >= n:
            break
        if syntax_fail is not None and p in syntax_fail:
            syntax_fail.update(visited)
            return -1
        visited.append(p)
        ch = text[p]
        if ch == ">":
            return p + 1
        if ch == "/" and p + 1 < n and text[p + 1] == ">":
            return p + 2
        if not had_ws:
            break
        if not ((ch.isascii() and ch.isalpha()) or ch in "_:"):
            break
        p += 1
        while p < n and text[p].isascii() and (text[p].isalnum() or text[p] in "_.:-"):
            p += 1
        ws_after_name = p
        while ws_after_name < n and text[ws_after_name] in " \t\r\n":
            ws_after_name += 1
        if ws_after_name < n and text[ws_after_name] == "=":
            p = ws_after_name + 1
            while p < n and text[p] in " \t\r\n":
                p += 1
            if p >= n:
                break
            qch = text[p]
            if qch in ('"', "'"):
                v_start = p + 1
                if state is not None:
                    no_q = state.get("no_inline_html_quote")
                    if isinstance(no_q, dict):
                        prev = no_q.get(qch)
                        if prev is not None and prev[0] <= v_start < prev[1]:
                            break
                vp = text.find(qch, v_start)
                if vp == -1:
                    if state is not None:
                        no_q = state.setdefault("no_inline_html_quote", {})
                        if isinstance(no_q, dict):
                            no_q[qch] = (v_start, n)
                    break
                p = vp + 1
            else:
                v_start = p
                while p < n and text[p] not in " \t\r\n\"'=<>`":
                    p += 1
                if p == v_start:
                    break
    if syntax_fail is not None:
        syntax_fail.update(visited)
    return -1


def _scan_md_email_autolink_end(text: str, start: int) -> int:
    """If ``text[start:]`` is a CommonMark §6.5 email autolink, return exclusive end else ``-1``."""
    n = len(text)
    if start + 3 >= n or text[start] != "<":
        return -1
    p = start + 1
    while p < n and text[p] in _CM_EMAIL_LOCAL_CHARS:
        p += 1
    if p == start + 1 or p >= n or text[p] != "@":
        return -1
    p += 1
    while True:
        label_start = p
        while p < n and text[p].isascii() and (text[p].isalnum() or text[p] == "-"):
            p += 1
        label_len = p - label_start
        if label_len == 0 or label_len > 63:
            return -1
        if text[label_start] == "-" or text[p - 1] == "-":
            return -1
        if p < n and text[p] == ".":
            p += 1
            continue
        return p + 1 if p < n and text[p] == ">" else -1


def _build_bare_paren_index(
    text: str,
    run_start: int,
    run_end: int,
) -> tuple[list[int], list[int], list[int], int]:
    """Precompute O(1)-amortized balanced-paren lookup arrays over ``text[run_start:run_end]``."""
    ev_pos: list[int] = []
    ev_depth: list[int] = []
    ev_kind: list[str] = []
    depth = 0
    p = run_start
    while p < run_end:
        ch = text[p]
        if ch == "\\" and p + 1 < run_end and text[p + 1] in _CM_ASCII_PUNCT:
            p += 2
            continue
        if ch == "(":
            ev_pos.append(p)
            ev_depth.append(depth)
            ev_kind.append("(")
            depth += 1
        elif ch == ")":
            ev_pos.append(p)
            ev_depth.append(depth)
            ev_kind.append(")")
            depth -= 1
        p += 1
    end_depth = depth
    m = len(ev_pos)
    drop_pos = [-1] * m
    first_at_depth: dict[int, int] = {}
    for k in range(m - 1, -1, -1):
        d_before = ev_depth[k]
        if ev_kind[k] == ")":
            first_at_depth[d_before - 1] = ev_pos[k]
            drop_pos[k] = ev_pos[k]
        else:
            drop_pos[k] = first_at_depth.get(d_before - 1, -1)
    return (ev_pos, ev_depth, drop_pos, end_depth)


def _match_bare_url_end(
    text: str,
    url_start: int,
    n: int,
    state: dict[str, object] | None = None,
) -> int:
    """Scan a CommonMark bare destination with ``\\`` escapes and balanced ``(...)`` in O(N)."""
    if state is not None:
        r_start = state.get("bare_p_start", -1)
        r_end = state.get("bare_p_end", -1)
        if isinstance(r_start, int) and isinstance(r_end, int) and r_start <= url_start < r_end:
            idx_data = state.get("bare_p_index")
            if isinstance(idx_data, tuple):
                ev_pos, ev_depth, drop_pos, end_depth = idx_data
                k = bisect.bisect_left(ev_pos, url_start)
                if k >= len(ev_pos):
                    return r_end
                d_before = ev_depth[k]
                dp = drop_pos[k]
                if dp != -1:
                    return dp
                return r_end if end_depth == d_before else -1
            # No parens in this cached run: stop at first ')' or run end.
            no_p_rp = state.get("bare_np_rp", r_end)
            if isinstance(no_p_rp, int):
                return no_p_rp if url_start <= no_p_rp < r_end else r_end
    p = url_start
    has_lparen = False
    first_rparen = -1
    while p < n:
        ch = text[p]
        if ch in " \t\r\n" or ord(ch) < 32 or ord(ch) == 127:
            break
        if ch == "\\" and p + 1 < n and text[p + 1] in _CM_ASCII_PUNCT:
            p += 2
            continue
        if ch == "(":
            has_lparen = True
        elif ch == ")" and first_rparen == -1:
            first_rparen = p
            if not has_lparen:
                if state is not None:
                    state["bare_p_start"] = url_start
                    state["bare_p_end"] = p
                    state["bare_p_index"] = None
                    state["bare_np_rp"] = p
                return p
        p += 1
    run_end = p
    if not has_lparen:
        if state is not None:
            state["bare_p_start"] = url_start
            state["bare_p_end"] = run_end
            state["bare_p_index"] = None
            state["bare_np_rp"] = first_rparen if first_rparen != -1 else run_end
        return first_rparen if first_rparen != -1 else run_end
    ev_pos, ev_depth, drop_pos, end_depth = _build_bare_paren_index(text, url_start, run_end)
    if state is not None:
        state["bare_p_start"] = url_start
        state["bare_p_end"] = run_end
        state["bare_p_index"] = (ev_pos, ev_depth, drop_pos, end_depth)
    if not ev_pos:
        return run_end
    d_before = ev_depth[0]
    dp = drop_pos[0]
    if dp != -1:
        return dp
    return run_end if end_depth == d_before else -1


def _skip_md_link_dest_and_title(
    text: str,
    paren_start: int,
    state: dict[str, object] | None = None,
) -> int:
    """Scan CommonMark §6.3 ``(dest ["title"])`` starting at ``(``; return index of ``)`` or ``-1``."""
    n = len(text)
    if paren_start >= n or text[paren_start] != "(":
        return -1
    q, q_ok = _skip_md_ws_no_blank(text, paren_start + 1, n)
    if not q_ok or q >= n:
        return -1
    if text[q] == ")":
        return q
    if text[q] == "<":
        p = q + 1
        while p < n:
            ch = text[p]
            if ch == "\\" and p + 1 < n and text[p + 1] not in "\r\n":
                p += 2
                continue
            if ch == ">":
                dest_end = p + 1
                break
            if ch in "<\r\n":
                return -1
            p += 1
        else:
            return -1
    else:
        dest_end = _match_bare_url_end(text, q, n, state)
        if dest_end == -1:
            return -1
    ws_end, ws_ok = _skip_md_ws_no_blank(text, dest_end, n)
    if not ws_ok or ws_end >= n:
        return -1
    if text[ws_end] == ")":
        return ws_end
    if ws_end == dest_end or text[ws_end] not in ('"', "'", "("):
        return -1
    tp = _scan_md_title_end(text, ws_end, n, state)
    if tp == -1:
        return -1
    end_ws, end_ws_ok = _skip_md_ws_no_blank(text, tp, n)
    if not end_ws_ok or end_ws >= n or text[end_ws] != ")":
        return -1
    return end_ws


def _has_balanced_rbracket(
    text: str,
    open_pos: int,
    state: dict[str, object] | None = None,
    find_bt: object | None = None,
    *,
    all_ref_labels: frozenset[str] = frozenset(),
    unescape_gfm_pipe: bool = False,
) -> bool:
    """Return True if ``text[open_pos] == '['`` has a balanced ``]`` (single iterative O(N) pass)."""
    balanced_map: dict[int, int]
    if state is not None:
        cached = state.get("balanced_rbrackets")
        if isinstance(cached, dict):
            return cached.get(open_pos, -1) != -1
        balanced_map = {}
        state["balanced_rbrackets"] = balanced_map
    else:
        balanced_map = {}
    n = len(text)
    open_stack: list[tuple[int, bool, int, int]] = []
    link_epoch = 0
    p = 0
    while p < n:
        ch = text[p]
        if ch == "\\":
            p += 2
            continue
        if ch == "`" and find_bt is not None:
            q_bt = p
            while q_bt < n and text[q_bt] == "`":
                q_bt += 1
            bt_close: int = find_bt(q_bt - p, q_bt)  # type: ignore[operator]
            if bt_close != -1:
                p = bt_close
                continue
            p = q_bt
            continue
        if ch in "\r\n":
            p_next = p + 2 if ch == "\r" and p + 1 < n and text[p + 1] == "\n" else p + 1
            q_nl = p_next
            while q_nl < n and text[q_nl] in " \t":
                q_nl += 1
            if q_nl < n and text[q_nl] in "\r\n":
                open_stack.clear()
                link_epoch = 0
            p = p_next
            continue
        if ch == "<":
            html_end = _skip_md_inline_html_or_autolink(text, p, state)
            if html_end != -1:
                p = html_end
                continue
            p += 1
            continue
        if ch == "!" and p + 1 < n and text[p + 1] == "[":
            open_stack.append((p + 1, True, link_epoch, link_epoch))
            p += 2
            continue
        if ch == "[":
            open_stack.append((p, False, link_epoch, link_epoch))
            p += 1
            continue
        if ch == "]" and open_stack:
            m_open, m_is_img, m_epoch, m_saved = open_stack.pop()
            balanced_map[m_open] = p
            if m_is_img or m_epoch == link_epoch:
                if p + 1 < n and text[p + 1] == "(":
                    inner_close = _skip_md_link_dest_and_title(text, p + 1, state)
                    if inner_close != -1:
                        link_epoch = m_saved if m_is_img else link_epoch + 1
                        p = inner_close + 1
                        continue
                if all_ref_labels and p + 1 < n and text[p + 1] == "[":
                    if text[p + 2 : p + 3] == "]":
                        lbl = _normalize_md_ref_label(
                            text,
                            m_open + 1,
                            p,
                            unescape_gfm_pipe=unescape_gfm_pipe,
                        )
                        if lbl is not None and lbl in all_ref_labels:
                            link_epoch = m_saved if m_is_img else link_epoch + 1
                            p += 3
                            continue
                    else:
                        ref_end = _scan_md_ref_label_end(
                            text,
                            p + 1,
                            state,
                            unescape_gfm_pipe=unescape_gfm_pipe,
                        )
                        if ref_end != -1:
                            lbl = _normalize_md_ref_label(
                                text,
                                p + 2,
                                ref_end,
                                unescape_gfm_pipe=unescape_gfm_pipe,
                            )
                            if lbl is not None and lbl in all_ref_labels:
                                link_epoch = m_saved if m_is_img else link_epoch + 1
                                p = ref_end + 1
                                continue
                elif all_ref_labels:
                    lbl = _normalize_md_ref_label(
                        text,
                        m_open + 1,
                        p,
                        unescape_gfm_pipe=unescape_gfm_pipe,
                    )
                    if lbl is not None and lbl in all_ref_labels:
                        link_epoch = m_saved if m_is_img else link_epoch + 1
        p += 1
    return balanced_map.get(open_pos, -1) != -1


def _find_md_rbracket(
    text: str,
    open_pos: int,
    state: dict[str, object] | None = None,
    find_bt: object | None = None,
    *,
    all_ref_labels: frozenset[str] = frozenset(),
    unescape_gfm_pipe: bool = False,
) -> int:
    """Find matching ``]`` for ``text[open_pos] == '['`` with memoized O(N) caching."""
    n = len(text)
    rbracket_cache: dict[int, int] | None = None
    if state is not None:
        cached_rb = state.get("rbracket_cache")
        if not isinstance(cached_rb, dict):
            cached_rb = {}
            state["rbracket_cache"] = cached_rb
        rbracket_cache = cached_rb
    if rbracket_cache is not None and open_pos in rbracket_cache:
        return rbracket_cache[open_pos]
    alt_end = -1
    open_stack: list[tuple[int, bool, int, int]] = [(open_pos, False, 0, 0)]
    link_epoch = 0
    skipped_tail = False
    p = open_pos + 1
    while p < n:
        ch = text[p]
        if ch == "\\":
            p += 2
            continue
        if ch == "`" and find_bt is not None:
            q_bt = p
            while q_bt < n and text[q_bt] == "`":
                q_bt += 1
            bt_close: int = find_bt(q_bt - p, q_bt)  # type: ignore[operator]
            if bt_close != -1:
                p = bt_close
                continue
            p = q_bt
            continue
        if ch in "\r\n":
            p_next = p + 2 if ch == "\r" and p + 1 < n and text[p + 1] == "\n" else p + 1
            q_nl = p_next
            while q_nl < n and text[q_nl] in " \t":
                q_nl += 1
            if q_nl < n and text[q_nl] in "\r\n":
                break
            p = p_next
            continue
        if ch == "<":
            html_end = _skip_md_inline_html_or_autolink(text, p, state)
            if html_end != -1:
                p = html_end
                continue
            p += 1
            continue
        if ch == "!" and p + 1 < n and text[p + 1] == "[":
            open_stack.append((p + 1, True, link_epoch, link_epoch))
            p += 2
            continue
        if ch == "[":
            open_stack.append((p, False, link_epoch, link_epoch))
            p += 1
            continue
        if ch == "]":
            matched_open, m_is_img, m_epoch, m_saved_epoch = open_stack.pop()
            if (m_is_img or not skipped_tail) and rbracket_cache is not None:
                rbracket_cache[matched_open] = p
            if not open_stack:
                alt_end = p
                if rbracket_cache is not None:
                    rbracket_cache[open_pos] = p
                break
            if m_is_img or m_epoch == link_epoch:
                blocked_shortcut = False
                if p + 1 < n and text[p + 1] == "(":
                    inner_close = _skip_md_link_dest_and_title(text, p + 1, state)
                    if inner_close != -1:
                        link_epoch = m_saved_epoch if m_is_img else link_epoch + 1
                        skipped_tail = True
                        p = inner_close + 1
                        continue
                if p + 1 < n and text[p + 1] == "[":
                    if text[p + 2 : p + 3] == "]":
                        if all_ref_labels:
                            lbl = _normalize_md_ref_label(
                                text,
                                matched_open + 1,
                                p,
                                unescape_gfm_pipe=unescape_gfm_pipe,
                            )
                            if lbl is not None and lbl in all_ref_labels:
                                link_epoch = m_saved_epoch if m_is_img else link_epoch + 1
                                skipped_tail = True
                                p += 3
                                continue
                        blocked_shortcut = True
                    else:
                        ref_end = _scan_md_ref_label_end(
                            text,
                            p + 1,
                            state,
                            unescape_gfm_pipe=unescape_gfm_pipe,
                        )
                        if ref_end != -1:
                            if all_ref_labels:
                                lbl = _normalize_md_ref_label(
                                    text,
                                    p + 2,
                                    ref_end,
                                    unescape_gfm_pipe=unescape_gfm_pipe,
                                )
                                if lbl is not None and lbl in all_ref_labels:
                                    link_epoch = m_saved_epoch if m_is_img else link_epoch + 1
                                    skipped_tail = True
                                    p = ref_end + 1
                                    continue
                            blocked_shortcut = True
                        elif all_ref_labels and _has_balanced_rbracket(
                            text,
                            p + 1,
                            state,
                            find_bt,
                            all_ref_labels=all_ref_labels,
                            unescape_gfm_pipe=unescape_gfm_pipe,
                        ):
                            blocked_shortcut = True
                if not blocked_shortcut and all_ref_labels:
                    lbl = _normalize_md_ref_label(
                        text,
                        matched_open + 1,
                        p,
                        unescape_gfm_pipe=unescape_gfm_pipe,
                    )
                    if lbl is not None and lbl in all_ref_labels:
                        link_epoch = m_saved_epoch if m_is_img else link_epoch + 1
            p += 1
            continue
        p += 1
    if alt_end == -1 and rbracket_cache is not None:
        rbracket_cache[open_pos] = -1
        for u_pos, u_is_img, _u_epoch, _u_saved_epoch in open_stack:
            if u_is_img or not skipped_tail:
                rbracket_cache[u_pos] = -1
    return alt_end


def _scan_md_data_image_at(
    text: str,
    start: int,
    state: dict[str, object] | None = None,
    find_bt: object | None = None,
    *,
    all_ref_labels: frozenset[str] = frozenset(),
    unescape_gfm_pipe: bool = False,
) -> tuple[int, str] | None:
    """Strictly linear-time match for ``![alt](data:image/... ["title"])`` starting at ``start``."""
    n = len(text)
    if start + 15 >= n or text[start] != "!" or text[start + 1] != "[":
        return None
    alt_end = _find_md_rbracket(
        text,
        start + 1,
        state,
        find_bt,
        all_ref_labels=all_ref_labels,
        unescape_gfm_pipe=unescape_gfm_pipe,
    )
    if alt_end == -1 or alt_end + 1 >= n or text[alt_end + 1] != "(":
        return None
    q = alt_end + 2
    while q < n and text[q] in " \t\r\n":
        q += 1
    if q >= n:
        return None
    if text[q] == "<":
        q += 1
        while q < n and text[q] in " \t":
            q += 1
        if not _starts_with_cm_data_image(text, q, n, allow_angle_ws=True):
            return None
        if (
            state is not None
            and state.get("angle_start", -1) <= q < state.get("angle_stop", -1)  # type: ignore[operator]
        ):
            q = state["angle_stop"]  # type: ignore[assignment]
        else:
            a_start = q
            while q < n:
                if text[q] == "\\" and q + 1 < n and text[q + 1] in _CM_ASCII_PUNCT:
                    q += 2
                    continue
                if text[q] == ">":
                    break
                if text[q] in "<\r\n":
                    return None
                q += 1
            if state is not None:
                state["angle_start"] = a_start
                state["angle_stop"] = q
        if q >= n or text[q] != ">":
            return None
        dest_end = q + 1
        ws_end, ws_ok = _skip_md_ws_no_blank(text, dest_end, n)
    else:
        if not _starts_with_cm_data_image(text, q, n, allow_angle_ws=True):
            return None
        dest_end = _match_bare_url_end(text, q, n, state)
        if dest_end == -1:
            return None
        ws_end, ws_ok = _skip_md_ws_no_blank(text, dest_end, n)
    if not ws_ok or ws_end >= n:
        return None
    if text[ws_end] == ")":
        return (ws_end + 1, text[start + 2 : alt_end])
    if ws_end == dest_end or text[ws_end] not in ('"', "'", "("):
        return None
    tp = _scan_md_title_end(text, ws_end, n, state)
    if tp == -1:
        return None
    end_ws, end_ws_ok = _skip_md_ws_no_blank(text, tp, n)
    if not end_ws_ok or end_ws >= n or text[end_ws] != ")":
        return None
    return (end_ws + 1, text[start + 2 : alt_end])


def _scan_md_ref_data_image_at(
    text: str,
    start: int,
    data_img_ref_labels: frozenset[str],
    state: dict[str, object] | None = None,
    find_bt: object | None = None,
    *,
    all_ref_labels: frozenset[str] = frozenset(),
    unescape_gfm_pipe: bool = False,
) -> tuple[int, str] | None:
    """Strictly linear-time CommonMark §6.5 reference-style data-URI image match at ``start``."""
    n = len(text)
    if not data_img_ref_labels or start + 2 >= n or text[start] != "!" or text[start + 1] != "[":
        return None
    alt_end = _find_md_rbracket(
        text,
        start + 1,
        state,
        find_bt,
        all_ref_labels=all_ref_labels,
        unescape_gfm_pipe=unescape_gfm_pipe,
    )
    if alt_end == -1:
        return None
    if (
        alt_end + 1 < n
        and text[alt_end + 1] == "("
        and _skip_md_link_dest_and_title(text, alt_end + 1, state) != -1
    ):
        return None
    if alt_end + 1 < n and text[alt_end + 1] == "[":
        if text[alt_end + 2 : alt_end + 3] == "]":
            norm = _normalize_md_ref_label(
                text,
                start + 2,
                alt_end,
                unescape_gfm_pipe=unescape_gfm_pipe,
            )
            if norm is not None and norm in data_img_ref_labels:
                return (alt_end + 3, text[start + 2 : alt_end])
            return None
        ref_end = _scan_md_ref_label_end(
            text,
            alt_end + 1,
            state,
            unescape_gfm_pipe=unescape_gfm_pipe,
        )
        if ref_end != -1:
            norm = _normalize_md_ref_label(
                text,
                alt_end + 2,
                ref_end,
                unescape_gfm_pipe=unescape_gfm_pipe,
            )
            if norm is not None and norm in data_img_ref_labels:
                return (ref_end + 1, text[start + 2 : alt_end])
            return None
        if _has_balanced_rbracket(
            text,
            alt_end + 1,
            state,
            find_bt,
            all_ref_labels=all_ref_labels,
            unescape_gfm_pipe=unescape_gfm_pipe,
        ):
            return None
    norm = _normalize_md_ref_label(
        text,
        start + 2,
        alt_end,
        unescape_gfm_pipe=unescape_gfm_pipe,
    )
    if norm is not None and norm in data_img_ref_labels:
        return (alt_end + 1, text[start + 2 : alt_end])
    return None


def _scan_html_img_tag_at(
    text: str,
    start: int,
    state: dict[str, object] | None = None,
) -> tuple[int, str] | None:
    """Strictly linear-time match for ``<img ...>`` with a ``data:image/`` ``src`` attribute."""
    n = len(text)
    if start + 5 > n or text[start] != "<":
        return None
    if text[start + 1 : start + 4].lower() != "img":
        return None
    if text[start + 4] not in " \t\r\n\f/>":
        return None
    if state is not None:
        cached_gt = state.get("last_gt")
        if not isinstance(cached_gt, int):
            cached_gt = text.rfind(">")
            state["last_gt"] = cached_gt
        last_gt = cached_gt
        syntax_fail = state.get("html_syntax_fail")
        if not isinstance(syntax_fail, set):
            syntax_fail = set()
            state["html_syntax_fail"] = syntax_fail
        no_src_fail = state.get("html_no_src")
        if not isinstance(no_src_fail, set):
            no_src_fail = set()
            state["html_no_src"] = no_src_fail
    else:
        last_gt = text.rfind(">")
        syntax_fail = None
        no_src_fail = None
    if start > last_gt:
        return None

    def _skip_ws_no_blank(pos: int) -> int:
        while pos < n:
            ch = text[pos]
            if ch in " \t\f":
                pos += 1
            elif ch in "\r\n":
                pos += 2 if ch == "\r" and pos + 1 < n and text[pos + 1] == "\n" else 1
                chk = pos
                while chk < n and text[chk] in " \t\f":
                    chk += 1
                if chk < n and text[chk] in "\r\n":
                    return -1
                pos = chk
            else:
                break
        return pos

    visited_out: list[int] = []
    visited_no_src: list[int] = []
    p = start + 4
    src_val: str | None = None
    alt_val: str | None = None
    end_pos = -1

    while p < n:
        p = _skip_ws_no_blank(p)
        if p == -1 or p >= n:
            if syntax_fail is not None:
                syntax_fail.update(visited_out)
            return None
        if syntax_fail is not None and p in syntax_fail:
            syntax_fail.update(visited_out)
            return None
        if src_val is None and no_src_fail is not None and p in no_src_fail:
            no_src_fail.update(visited_no_src)
            return None
        visited_out.append(p)
        if src_val is None:
            visited_no_src.append(p)
        ch = text[p]
        if ch == ">":
            end_pos = p + 1
            break
        if ch == "/":
            p += 1
            if p < n and text[p] == ">":
                end_pos = p + 1
                break
            continue
        if ch == "<":
            if syntax_fail is not None:
                syntax_fail.update(visited_out)
            return None
        name_start = p
        while p < n and text[p] not in " \t\r\n\f=></\"'":
            p += 1
        if p == name_start:
            if syntax_fail is not None:
                syntax_fail.update(visited_out)
            return None
        attr_name = text[name_start:p].lower()
        p = _skip_ws_no_blank(p)
        if p == -1 or p >= n:
            if syntax_fail is not None:
                syntax_fail.update(visited_out)
            return None
        attr_val = ""
        if text[p] == "=":
            p += 1
            p = _skip_ws_no_blank(p)
            if p == -1 or p >= n:
                if syntax_fail is not None:
                    syntax_fail.update(visited_out)
                return None
            qch = text[p]
            if qch in ('"', "'"):
                v_start = p + 1
                if state is not None:
                    no_q = state.get("no_html_quote")
                    if isinstance(no_q, dict):
                        prev = no_q.get(qch)
                        if prev is not None and prev[0] <= v_start < prev[1]:
                            if syntax_fail is not None:
                                syntax_fail.update(visited_out)
                            return None
                vp = v_start
                closed = False
                stop_pos = n
                while vp < n:
                    vc = text[vp]
                    if vc == qch:
                        closed = True
                        break
                    if vc in "\r\n":
                        vp_next = vp + 2 if vc == "\r" and vp + 1 < n and text[vp + 1] == "\n" else vp + 1
                        chk = vp_next
                        while chk < n and text[chk] in " \t\f":
                            chk += 1
                        if chk < n and text[chk] in "\r\n":
                            stop_pos = chk
                            break
                        vp = chk
                        continue
                    vp += 1
                if not closed:
                    if state is not None:
                        no_q = state.setdefault("no_html_quote", {})
                        if isinstance(no_q, dict):
                            no_q[qch] = (v_start, stop_pos)
                    if syntax_fail is not None:
                        syntax_fail.update(visited_out)
                    return None
                attr_val = text[v_start:vp]
                p = vp + 1
            else:
                v_start = p
                while p < n and text[p] not in " \t\r\n\f><":
                    p += 1
                if p == v_start:
                    if syntax_fail is not None:
                        syntax_fail.update(visited_out)
                    return None
                attr_val = text[v_start:p]
        if attr_name == "src" and src_val is None:
            src_val = attr_val
        elif attr_name == "alt" and alt_val is None:
            alt_val = attr_val
    if end_pos == -1:
        if syntax_fail is not None:
            syntax_fail.update(visited_out)
        return None
    if src_val is None:
        if no_src_fail is not None:
            no_src_fail.update(visited_no_src)
        return None
    if not _starts_with_html_data_image(src_val):
        return None
    return (end_pos, alt_val or "")


def _replace_stray_data_uri(
    text: str,
    *,
    escape_md: bool,
    ref_labels: frozenset[str] = frozenset(),
) -> str:
    if "data:image/" not in text.lower():
        return text
    out: list[str] = []
    pos = 0
    esc_ref = "image" in ref_labels
    for start, end in _iter_stray_data_uri_spans(text):
        if start > pos:
            out.append(text[pos:start])
        if not escape_md:
            out.append("[IMAGE]")
        else:
            next_ch = _peek_next_vis_char(text, end)
            prev_ch = _peek_prev_vis_char(text, start) if ref_labels else ""
            out.append(
                r"\[IMAGE\]" if (esc_ref or prev_ch == "]" or next_ch in ("(", "[", ":")) else "[IMAGE]"
            )
        pos = end
    if pos == 0:
        return text
    if pos < len(text):
        out.append(text[pos:])
    return "".join(out)


def _line_pipe_bounds(s: str, pos: int, n: int, cache: list[int]) -> tuple[int, int]:
    """Return ``(first_pipe, last_pipe)`` for the line containing ``pos`` with O(1) line caching."""
    if cache[0] <= pos <= cache[1]:
        return (cache[2], cache[3])
    ls = s.rfind("\n", 0, pos) + 1
    le = s.find("\n", pos)
    if le == -1:
        le = n
    fp = s.find("|", ls, le)
    lp = s.rfind("|", ls, le)
    cache[0] = ls
    cache[1] = le
    cache[2] = fp
    cache[3] = lp
    return (fp, lp)


def _strip_data_uri_plain(
    chunk: str,
    *,
    escape_md: bool,
    ref_labels: frozenset[str] = frozenset(),
    base_offset: int = 0,
    nl_offsets: list[int] | None = None,
    line_seps: list[str] | None = None,
) -> str:
    if not _may_contain_data_image(chunk):
        if line_seps and nl_offsets is not None:
            return _emit_stray_with_seps(
                chunk,
                base_offset,
                escape_md=escape_md,
                ref_labels=ref_labels,
                nl_offsets=nl_offsets,
                line_seps=line_seps,
            )
        return chunk
    out: list[str] = []
    scan_state: dict[str, object] = {}
    p_cache = [-1, -1, -1, -1]
    i = 0
    last_emit = 0
    bs_run = 0
    n = len(chunk)
    while i < n:
        ch = chunk[i]
        if ch == "\\":
            bs_run += 1
            i += 1
            continue
        escaped = (bs_run % 2) == 1
        bs_run = 0
        if not escaped and ch == "!" and i + 1 < n and chunk[i + 1] == "[":
            matched = _scan_md_data_image_at(chunk, i, scan_state)
            if matched is not None:
                end_pos, raw_alt = matched
                if i > last_emit:
                    out.append(
                        _emit_stray_with_seps(
                            chunk[last_emit:i],
                            base_offset + last_emit,
                            escape_md=escape_md,
                            ref_labels=ref_labels,
                            nl_offsets=nl_offsets,
                            line_seps=line_seps,
                        )
                    )
                next_ch = _peek_next_vis_char(chunk, end_pos) if escape_md else ""
                escape_pipe = False
                if escape_md and "|" in raw_alt:
                    fp, _ = _line_pipe_bounds(chunk, i, n, p_cache)
                    if fp != -1 and fp < i:
                        escape_pipe = True
                    else:
                        _, lp = _line_pipe_bounds(chunk, end_pos, n, p_cache)
                        if lp != -1 and lp >= end_pos:
                            escape_pipe = True
                out.append(
                    _format_data_img_ph(
                        raw_alt,
                        escape_md=escape_md,
                        next_ch=next_ch,
                        escape_pipe=escape_pipe,
                        ref_labels=ref_labels,
                    )
                )
                i = end_pos
                last_emit = end_pos
                continue
        elif not escaped and ch == "<" and chunk[i : i + 4].lower() == "<img":
            matched = _scan_html_img_tag_at(chunk, i, scan_state)
            if matched is not None:
                end_pos, raw_alt = matched
                if i > last_emit:
                    out.append(
                        _emit_stray_with_seps(
                            chunk[last_emit:i],
                            base_offset + last_emit,
                            escape_md=escape_md,
                            ref_labels=ref_labels,
                            nl_offsets=nl_offsets,
                            line_seps=line_seps,
                        )
                    )
                next_ch = _peek_next_vis_char(chunk, end_pos) if escape_md else ""
                out.append(
                    _format_data_img_ph(
                        raw_alt,
                        escape_md=escape_md,
                        next_ch=next_ch,
                        ref_labels=ref_labels,
                        is_html=True,
                    )
                )
                i = end_pos
                last_emit = end_pos
                continue
        i += 1
    if last_emit < n:
        out.append(
            _emit_stray_with_seps(
                chunk[last_emit:n],
                base_offset + last_emit,
                escape_md=escape_md,
                ref_labels=ref_labels,
                nl_offsets=nl_offsets,
                line_seps=line_seps,
            )
        )
    return "".join(out)


def _split_gfm_cells(line: str) -> list[str]:
    stripped = line.strip(" \t")
    if not stripped:
        return []
    parts: list[str] = []
    start = 0
    for i, ch in enumerate(stripped):
        if ch == "|" and (i == 0 or stripped[i - 1] != "\\"):
            parts.append(stripped[start:i])
            start = i + 1
    parts.append(stripped[start:])
    if len(parts) > 1 and parts[0] == "":
        parts.pop(0)
    if len(parts) > 1 and parts[-1] == "":
        parts.pop()
    return parts


def _gfm_table_delim_cell_count(inner: str) -> int | None:
    if "|" not in inner or "-" not in inner:
        return None
    cells = _split_gfm_cells(inner)
    if not cells:
        return None
    for cell in cells:
        if _GFM_DELIM_CELL_RE.match(cell.strip(" \t")) is None:
            return None
    return len(cells)


def _emit_stray_with_seps(
    text: str,
    start_offset: int,
    *,
    escape_md: bool,
    ref_labels: frozenset[str],
    nl_offsets: list[int] | None,
    line_seps: list[str] | None,
) -> str:
    """Apply ``_replace_stray_data_uri`` while restoring original line separators on unchanged newlines."""
    if not line_seps or nl_offsets is None:
        return _replace_stray_data_uri(text, escape_md=escape_md, ref_labels=ref_labels)

    def _restore_nls(seg: str, abs_start: int) -> str:
        if "\n" not in seg:
            return seg
        parts: list[str] = []
        cur = 0
        while True:
            rel = seg.find("\n", cur)
            if rel == -1:
                parts.append(seg[cur:])
                break
            parts.append(seg[cur:rel])
            abs_nl = abs_start + rel
            nl_idx = bisect.bisect_left(nl_offsets, abs_nl)
            if nl_idx < len(line_seps):
                parts.append(line_seps[nl_idx])
            else:
                parts.append("\n")
            cur = rel + 1
        return "".join(parts)

    if "data:image/" not in text.lower():
        return _restore_nls(text, start_offset)
    esc_ref = "image" in ref_labels
    out: list[str] = []
    pos = 0
    for start, end in _iter_stray_data_uri_spans(text):
        if start > pos:
            out.append(_restore_nls(text[pos:start], start_offset + pos))
        if not escape_md:
            out.append("[IMAGE]")
        else:
            next_ch = _peek_next_vis_char(text, end)
            prev_ch = _peek_prev_vis_char(text, start) if ref_labels else ""
            out.append(r"\[IMAGE\]" if (esc_ref or prev_ch == "]" or next_ch in ("(", "[", ":")) else "[IMAGE]")
        pos = end
    if pos < len(text):
        out.append(_restore_nls(text[pos:], start_offset + pos))
    return "".join(out)


def _strip_data_uri_block(
    block: str,
    *,
    in_gfm_table: bool,
    ref_labels: frozenset[str],
    data_img_ref_labels: frozenset[str] = frozenset(),
    all_ref_labels: frozenset[str] = frozenset(),
    line_seps: list[str] | None = None,
) -> str:
    if not _may_contain_data_image(block) and not (data_img_ref_labels and "![" in block):
        if not line_seps:
            return block
        nl_offsets_fast = [idx for idx, ch in enumerate(block) if ch == "\n"]
        return _emit_stray_with_seps(
            block,
            0,
            escape_md=True,
            ref_labels=ref_labels,
            nl_offsets=nl_offsets_fast,
            line_seps=line_seps,
        )
    nl_offsets: list[int] | None = (
        [idx for idx, ch in enumerate(block) if ch == "\n"] if line_seps else None
    )
    n = len(block)
    find_bt = _make_bt_finder(_build_bt_positions(block))
    out: list[str] = []
    scan_state: dict[str, object] = {}
    p_cache = [-1, -1, -1, -1]
    open_brackets: list[tuple[int, bool, int, int]] = []
    link_epoch = 0
    i = 0
    last_emit = 0
    bs_run = 0
    while i < n:
        ch = block[i]
        if ch == "\\":
            bs_run += 1
            i += 1
            continue
        escaped = (bs_run % 2) == 1
        bs_run = 0
        if not escaped and ch == "`" and find_bt is not None:
            q_bt = i
            while q_bt < n and block[q_bt] == "`":
                q_bt += 1
            close_end: int = find_bt(q_bt - i, q_bt)  # type: ignore[operator]
            if close_end != -1:
                if i > last_emit:
                    out.append(
                        _emit_stray_with_seps(
                            block[last_emit:i],
                            last_emit,
                            escape_md=True,
                            ref_labels=ref_labels,
                            nl_offsets=nl_offsets,
                            line_seps=line_seps,
                        )
                    )
                out.append(
                    _strip_data_uri_plain(
                        block[i:close_end],
                        escape_md=False,
                        base_offset=i,
                        nl_offsets=nl_offsets,
                        line_seps=line_seps,
                    )
                )
                i = close_end
                last_emit = close_end
                continue
            i = q_bt
            continue
        elif not escaped and ch == "!" and i + 1 < n and block[i + 1] == "[":
            matched = _scan_md_data_image_at(
                block,
                i,
                scan_state,
                find_bt=find_bt,
                all_ref_labels=all_ref_labels,
                unescape_gfm_pipe=in_gfm_table,
            )
            if matched is None and data_img_ref_labels:
                matched = _scan_md_ref_data_image_at(
                    block,
                    i,
                    data_img_ref_labels,
                    scan_state,
                    find_bt=find_bt,
                    all_ref_labels=all_ref_labels,
                    unescape_gfm_pipe=in_gfm_table,
                )
            if matched is not None:
                end_pos, raw_alt = matched
                if i > last_emit:
                    out.append(
                        _emit_stray_with_seps(
                            block[last_emit:i],
                            last_emit,
                            escape_md=True,
                            ref_labels=ref_labels,
                            nl_offsets=nl_offsets,
                            line_seps=line_seps,
                        )
                    )
                next_ch = _peek_next_vis_char(block, end_pos)
                prev_ch = _peek_prev_vis_char(block, i) if ref_labels else ""
                escape_pipe = in_gfm_table
                if not escape_pipe and "|" in raw_alt:
                    fp, _ = _line_pipe_bounds(block, i, n, p_cache)
                    if fp != -1 and fp < i:
                        escape_pipe = True
                    else:
                        _, lp = _line_pipe_bounds(block, end_pos, n, p_cache)
                        if lp != -1 and lp >= end_pos:
                            escape_pipe = True
                out.append(
                    _format_data_img_ph(
                        raw_alt,
                        escape_md=True,
                        next_ch=next_ch,
                        prev_ch=prev_ch,
                        escape_pipe=escape_pipe,
                        ref_labels=ref_labels,
                        data_img_ref_labels=data_img_ref_labels,
                        all_ref_labels=all_ref_labels,
                        is_html=False,
                        unescape_gfm_pipe=in_gfm_table,
                    )
                )
                i = end_pos
                last_emit = end_pos
                continue
            open_brackets.append((i + 1, True, link_epoch, link_epoch))
            i += 2
            continue
        elif not escaped and ch == "[":
            open_brackets.append((i, False, link_epoch, link_epoch))
            i += 1
            continue
        elif not escaped and ch == "<":
            if block[i : i + 4].lower() == "<img":
                matched = _scan_html_img_tag_at(block, i, scan_state)
                if matched is not None:
                    end_pos, raw_alt = matched
                    if i > last_emit:
                        out.append(
                            _emit_stray_with_seps(
                                block[last_emit:i],
                                last_emit,
                                escape_md=True,
                                ref_labels=ref_labels,
                                nl_offsets=nl_offsets,
                                line_seps=line_seps,
                            )
                        )
                    next_ch = _peek_next_vis_char(block, end_pos)
                    prev_ch = _peek_prev_vis_char(block, i) if ref_labels else ""
                    out.append(
                        _format_data_img_ph(
                            raw_alt,
                            escape_md=True,
                            next_ch=next_ch,
                            prev_ch=prev_ch,
                            escape_pipe=in_gfm_table,
                            ref_labels=ref_labels,
                            data_img_ref_labels=data_img_ref_labels,
                            all_ref_labels=all_ref_labels,
                            is_html=True,
                            unescape_gfm_pipe=in_gfm_table,
                        )
                    )
                    i = end_pos
                    last_emit = end_pos
                    continue
            tag_end = _skip_md_inline_html_or_autolink(block, i, scan_state)
            if tag_end != -1:
                if _may_contain_data_image(block[i:tag_end]):
                    if i > last_emit:
                        out.append(
                            _emit_stray_with_seps(
                                block[last_emit:i],
                                last_emit,
                                escape_md=True,
                                ref_labels=ref_labels,
                                nl_offsets=nl_offsets,
                                line_seps=line_seps,
                            )
                        )
                    out.append(
                        _strip_data_uri_plain(
                            block[i:tag_end],
                            escape_md=False,
                            base_offset=i,
                            nl_offsets=nl_offsets,
                            line_seps=line_seps,
                        )
                    )
                    last_emit = tag_end
                i = tag_end
                continue
        elif not escaped and ch == "]" and open_brackets:
            b_pos, b_is_img, b_epoch, b_saved_epoch = open_brackets.pop()
            if b_is_img or b_epoch == link_epoch:
                blocked_shortcut = False
                if i + 1 < n and block[i + 1] == "(":
                    close_paren = _skip_md_link_dest_and_title(block, i + 1, scan_state)
                    if close_paren != -1:
                        link_epoch = b_saved_epoch if b_is_img else link_epoch + 1
                        if _may_contain_data_image(block[i + 1 : close_paren + 1]):
                            out.append(
                                _emit_stray_with_seps(
                                    block[last_emit : i + 1],
                                    last_emit,
                                    escape_md=True,
                                    ref_labels=ref_labels,
                                    nl_offsets=nl_offsets,
                                    line_seps=line_seps,
                                )
                            )
                            out.append(
                                _emit_stray_with_seps(
                                    block[i + 1 : close_paren + 1],
                                    i + 1,
                                    escape_md=False,
                                    ref_labels=ref_labels,
                                    nl_offsets=nl_offsets,
                                    line_seps=line_seps,
                                )
                            )
                            last_emit = close_paren + 1
                        i = close_paren + 1
                        continue
                if i + 1 < n and block[i + 1] == "[":
                    if block[i + 2 : i + 3] == "]":
                        if all_ref_labels:
                            lbl = _normalize_md_ref_label(
                                block,
                                b_pos + 1,
                                i,
                                unescape_gfm_pipe=in_gfm_table,
                            )
                            if lbl is not None and lbl in all_ref_labels:
                                link_epoch = b_saved_epoch if b_is_img else link_epoch + 1
                                i += 3
                                continue
                        blocked_shortcut = True
                    else:
                        ref_end = _scan_md_ref_label_end(
                            block,
                            i + 1,
                            scan_state,
                            unescape_gfm_pipe=in_gfm_table,
                        )
                        if ref_end != -1:
                            if all_ref_labels:
                                lbl = _normalize_md_ref_label(
                                    block,
                                    i + 2,
                                    ref_end,
                                    unescape_gfm_pipe=in_gfm_table,
                                )
                                if lbl is not None and lbl in all_ref_labels:
                                    link_epoch = b_saved_epoch if b_is_img else link_epoch + 1
                                    i = ref_end + 1
                                    continue
                            blocked_shortcut = True
                        elif all_ref_labels and _has_balanced_rbracket(
                            block,
                            i + 1,
                            scan_state,
                            find_bt,
                            all_ref_labels=all_ref_labels,
                            unescape_gfm_pipe=in_gfm_table,
                        ):
                            blocked_shortcut = True
                if not blocked_shortcut and all_ref_labels:
                    lbl = _normalize_md_ref_label(
                        block,
                        b_pos + 1,
                        i,
                        unescape_gfm_pipe=in_gfm_table,
                    )
                    if lbl is not None and lbl in all_ref_labels:
                        link_epoch = b_saved_epoch if b_is_img else link_epoch + 1
        i += 1
    if last_emit < n:
        out.append(
            _emit_stray_with_seps(
                block[last_emit:n],
                last_emit,
                escape_md=True,
                ref_labels=ref_labels,
                nl_offsets=nl_offsets,
                line_seps=line_seps,
            )
        )
    return "".join(out)


def _strip_gfm_table_row(
    row_body: str,
    *,
    ref_labels: frozenset[str],
    data_img_ref_labels: frozenset[str] = frozenset(),
    all_ref_labels: frozenset[str] = frozenset(),
) -> str:
    """Process each GFM table cell independently so backticks never pair across ``|``."""
    if not _may_contain_data_image(row_body) and not (data_img_ref_labels and "![" in row_body):
        return row_body
    out: list[str] = []
    start = 0
    for i, ch in enumerate(row_body):
        if ch == "|" and (i == 0 or row_body[i - 1] != "\\"):
            if i > start:
                out.append(
                    _strip_data_uri_block(
                        row_body[start:i],
                        in_gfm_table=True,
                        ref_labels=ref_labels,
                        data_img_ref_labels=data_img_ref_labels,
                        all_ref_labels=all_ref_labels,
                    )
                )
            out.append("|")
            start = i + 1
    if start < len(row_body):
        out.append(
            _strip_data_uri_block(
                row_body[start:],
                in_gfm_table=True,
                ref_labels=ref_labels,
                data_img_ref_labels=data_img_ref_labels,
                all_ref_labels=all_ref_labels,
            )
        )
    return "".join(out)


_MdProseLine = tuple[
    int,
    int,
    int,
    int,
    str | None,
    tuple[ContainerFrame, ...],
    int,
    int,
    bool,
]


def _is_gfm_table_start(
    lines: list[_MdProseLine],
    idx: int,
) -> bool:
    """Return True if ``lines[idx]`` and ``lines[idx + 1]`` start a GFM table in the same container."""
    if idx + 1 >= len(lines):
        return False
    dedented = lines[idx][4]
    if (
        dedented is None
        or not dedented
        or _MD_ATX_START_RE.match(dedented) is not None
        or _MD_THEMATIC_BREAK_START_RE.match(dedented) is not None
    ):
        return False
    _ns, _ni, _ne, _nn, nxt_dedented, nxt_cont, nxt_kept, nxt_prev_len, _nxt_ps = lines[idx + 1]
    if nxt_dedented is None or not nxt_dedented or not (nxt_kept == nxt_prev_len and len(nxt_cont) == nxt_prev_len):
        return False
    delim_cells = _gfm_table_delim_cell_count(nxt_dedented)
    return delim_cells is not None and len(_split_gfm_cells(dedented)) == delim_cells


def _container_prefix_end(
    s: str,
    line_start: int,
    inner_start: int,
    cur_cont: tuple[ContainerFrame, ...],
    cur_kept: int,
    keep_depth: int,
) -> tuple[int, int, list[tuple[int, int]], bool]:
    """Return ``(kept_end, prefix_end, new_frame_spans, has_wide)`` for ``keep_depth`` frames in O(prefix)."""
    pre_depth = min(keep_depth, cur_kept)
    if pre_depth > 0:
        _matched, p, leftover, p_col = _match_containers_prefix_ex(
            s,
            line_start,
            inner_start,
            cur_cont[:pre_depth],
            allow_blank_list=False,
        )
    else:
        p = line_start
        leftover = 0
        p_col = 0
    kept_end = p
    new_frame_spans: list[tuple[int, int]] = []
    has_wide = False
    need = keep_depth - cur_kept
    if need <= 0:
        return (kept_end, p, new_frame_spans, False)
    for _ in range(need):
        if p >= inner_start and leftover <= 0:
            break
        q = p
        q_col = leftover
        q_abs = p_col
        while q < inner_start and q_col < 3:
            ch = s[q]
            if ch == " ":
                q += 1
                q_col += 1
                q_abs += 1
            elif ch == "\t":
                step = 4 - (q_abs % 4)
                if q_col + step > 3:
                    break
                q += 1
                q_col += step
                q_abs += step
            else:
                break
        if q >= inner_start or q_col > 3:
            break
        if s[q] == ">":
            f_start = q
            q += 1
            q_abs += 1
            leftover = 0
            if q < inner_start and s[q] == " ":
                q += 1
                q_abs += 1
            elif q < inner_start and s[q] == "\t":
                tab_step = 4 - (q_abs % 4)
                q += 1
                q_abs += tab_step
                leftover = max(0, tab_step - 1)
            new_frame_spans.append((f_start, f_start + 1))
            p = q
            p_col = q_abs
            continue
        marker = _MD_LIST_MARKER_OPEN_RE.match(s, q, inner_start)
        if marker is None:
            break
        after_marker = q
        while after_marker < marker.end() and s[after_marker] not in " \t":
            after_marker += 1
        marker_len = after_marker - q
        after_abs = q_abs + marker_len
        new_frame_spans.append((q, after_marker))
        if after_marker >= inner_start:
            p = inner_start
            p_col = after_abs
            leftover = 0
            continue
        ws_end = after_marker
        ws_abs = after_abs
        while ws_end < inner_start and s[ws_end] in " \t":
            ws_abs += 1 if s[ws_end] == " " else (4 - (ws_abs % 4))
            ws_end += 1
        total_ws_cols = ws_abs - after_abs
        if 2 <= total_ws_cols <= 4:
            has_wide = True
        if ws_end >= inner_start:
            p = inner_start
            p_col = ws_abs
            leftover = 0
            continue
        if total_ws_cols >= 5:
            if s[after_marker] == " ":
                p = after_marker + 1
                p_col = after_abs + 1
                leftover = 0
            else:
                step = 4 - (after_abs % 4)
                p = after_marker + 1
                p_col = after_abs + step
                leftover = max(0, step - 1)
        else:
            p = ws_end
            p_col = ws_abs
            leftover = 0
    return (kept_end, p, new_frame_spans, has_wide)


def _kept_bq_blank_prefix(
    chunk: str,
    l_start: int,
    l_inner: int,
    cur_cont: tuple[ContainerFrame, ...],
    cur_kept: int,
) -> str:
    """Return the trimmed prefix up to the deepest pre-existing ``bq`` frame (or ``""``)."""
    last_pre_bq = max((k for k in range(cur_kept) if cur_cont[k][0] == "bq"), default=-1)
    if last_pre_bq < 0:
        return ""
    _ke, bq_end, _spans, _hw = _container_prefix_end(
        chunk,
        l_start,
        l_inner,
        cur_cont,
        cur_kept,
        last_pre_bq + 1,
    )
    return chunk[l_start:bq_end].rstrip(" \t")


def _emit_pending_list_prefix(
    out: list[str],
    chunk: str,
    l_start: int,
    l_inner: int,
    p_nl: str,
    p_cur_cont: tuple[ContainerFrame, ...],
    p_cur_kept: int,
    keep_depth: int,
    precomputed: tuple[int, int, list[tuple[int, int]], bool] | None = None,
) -> None:
    """Emit ``keep_depth`` container frames via one slice (avoiding trailing 3+ TB markers)."""
    kept_end, p_end, new_spans, _hw = (
        precomputed
        if precomputed is not None
        else _container_prefix_end(
            chunk,
            l_start,
            l_inner,
            p_cur_cont,
            p_cur_kept,
            keep_depth,
        )
    )
    is_tb_risk = False
    if len(new_spans) >= 3:
        m1 = chunk[new_spans[-1][0] : new_spans[-1][1]]
        m2 = chunk[new_spans[-2][0] : new_spans[-2][1]]
        m3 = chunk[new_spans[-3][0] : new_spans[-3][1]]
        is_tb_risk = m1 in ("-", "*") and m2 == m1 and m3 == m1
    if is_tb_risk:
        if len(new_spans) > 8:
            last_s, last_e = new_spans[-1]
            out.append(chunk[l_start:last_s] + "+" + chunk[last_e:p_end].rstrip(" \t"))
            out.append(p_nl)
            return
        last_pre_bq = max((k for k in range(p_cur_kept) if p_cur_cont[k][0] == "bq"), default=-1)
        if last_pre_bq >= 0:
            _ke_bq, bq_end, _spans_bq, _hw_bq = _container_prefix_end(
                chunk,
                l_start,
                l_inner,
                p_cur_cont,
                p_cur_kept,
                last_pre_bq + 1,
            )
            cont_pfx = chunk[l_start:bq_end]
            if cont_pfx and cont_pfx[-1] not in " \t":
                cont_pfx += " "
            pad = sum(p_cur_cont[k][1] for k in range(last_pre_bq + 1, p_cur_kept))
            cont_pfx += " " * pad
        else:
            pad = sum(p_cur_cont[k][1] for k in range(p_cur_kept))
            cont_pfx = " " * pad
        cur_line = chunk[l_start:kept_end]
        prev_end = kept_end
        line_has_list = False
        for j, (f_s, f_e) in enumerate(new_spans):
            f_kind, f_width = p_cur_cont[p_cur_kept + j]
            tok = chunk[f_s:f_e]
            if f_kind == "bq":
                flushed = line_has_list
                if flushed:
                    out.append(cur_line.rstrip(" \t"))
                    out.append(p_nl)
                    cur_line = cont_pfx
                    line_has_list = False
                gap = "" if flushed else chunk[prev_end:f_s]
                cur_line += gap + tok
                cont_pfx += gap + tok + " "
                prev_end = f_e
            else:
                if line_has_list:
                    out.append(cur_line.rstrip(" \t"))
                    out.append(p_nl)
                    cur_line = cont_pfx + tok
                else:
                    cur_line += chunk[prev_end:f_s] + tok
                cont_pfx += " " * f_width
                line_has_list = True
                prev_end = f_e
        out.append(cur_line.rstrip(" \t"))
        out.append(p_nl)
    else:
        out.append(chunk[l_start:p_end].rstrip(" \t"))
        out.append(p_nl)


def _norm_container_prefix(
    s: str,
    line_start: int,
    line_end: int,
    top_kept_cont: tuple[ContainerFrame, ...],
) -> str:
    """Return normalized column-aligned continuation prefix for ``top_kept_cont`` (preserving ``>``)."""
    last_bq = max((k for k in range(len(top_kept_cont)) if top_kept_cont[k][0] == "bq"), default=-1)
    if last_bq >= 0:
        _m, bq_after, bq_left, _bq_col = _match_containers_prefix_ex(
            s,
            line_start,
            line_end,
            top_kept_cont[: last_bq + 1],
            allow_blank_list=False,
        )
        if bq_left > 0 and bq_after > line_start and s[bq_after - 1] == "\t":
            bq_pfx = s[line_start : bq_after - 1] + " "
        else:
            bq_pfx = s[line_start:bq_after]
        return bq_pfx + " " * sum(w for _, w in top_kept_cont[last_bq + 1 :])
    return " " * sum(w for _, w in top_kept_cont)


def _strip_cols_after_cont(
    s: str,
    after_pos: int,
    line_end: int,
    leftover: int,
    col: int,
    cols_to_strip: int,
) -> tuple[int, int, int]:
    """Strip up to ``cols_to_strip`` columns of spaces/tabs -> ``(new_pos, new_leftover, new_col)``."""
    sp_rem = cols_to_strip
    if leftover > 0:
        take = min(leftover, sp_rem)
        leftover -= take
        sp_rem -= take
    sp_pos = after_pos
    while sp_rem > 0 and sp_pos < line_end:
        ch_f = s[sp_pos]
        if ch_f == " ":
            sp_pos += 1
            col += 1
            sp_rem -= 1
        elif ch_f == "\t":
            step = 4 - (col % 4)
            if step <= sp_rem:
                sp_pos += 1
                col += step
                sp_rem -= step
            else:
                leftover = step - sp_rem
                sp_pos += 1
                col += step
                sp_rem = 0
        else:
            break
    return (sp_pos, leftover, col)


def _convert_pulled_up_indented_code(
    chunk: str,
    start: int,
    end: int,
    w_pfx: str,
    top_kept_cont: tuple[ContainerFrame, ...],
) -> str:
    """Wrap pulled-up wide-list indented code in a backtick fence preserving ``top_kept_cont`` width."""
    rows: list[tuple[str, str]] = []
    max_bt_run = 0
    close_pfx = ""
    pos = start
    while pos < end:
        fl_end, fl_next = _next_line_bounds(chunk, pos, end)
        nl = chunk[fl_end:fl_next]
        if chunk[pos] in "\r\n":
            rows.append((chunk[pos:fl_end], nl))
            pos = fl_next
            continue
        m_cnt, fc_after, fc_left, fc_col = _match_containers_prefix_ex(
            chunk,
            pos,
            fl_end,
            top_kept_cont,
            allow_blank_list=False,
        )
        if m_cnt < len(top_kept_cont):
            rows.append((chunk[pos:fl_end], nl))
            pos = fl_next
            continue
        norm_pfx = _norm_container_prefix(chunk, pos, fl_end, top_kept_cont)
        if not close_pfx:
            close_pfx = norm_pfx
        sp_pos, new_left, _new_col = _strip_cols_after_cont(
            chunk,
            fc_after,
            fl_end,
            fc_left,
            fc_col,
            4,
        )
        body_txt = (" " * new_left) + chunk[sp_pos:fl_end]
        chk_bt = _strip_md_indent_le3(
            chunk[sp_pos:fl_end],
            new_left,
            _str_end_col(norm_pfx) + new_left,
        )
        if chk_bt is not None and chk_bt.startswith("`"):
            r_len = 0
            while r_len < len(chk_bt) and chk_bt[r_len] == "`":
                r_len += 1
            if not chk_bt[r_len:].strip(" \t") and r_len > max_bt_run:
                max_bt_run = r_len
        rows.append((norm_pfx + body_txt, nl))
        pos = fl_next
    if not close_pfx:
        close_pfx = _norm_container_prefix(chunk, start, end, top_kept_cont)
    open_nl = "\r\n" if "\r\n" in chunk[start:end] else "\n"
    fence_str = "`" * max(3, max_bt_run + 1)
    parts = [w_pfx, fence_str, open_nl]
    for line_txt, line_nl in rows:
        parts.append(line_txt)
        parts.append(line_nl if line_nl else open_nl)
    parts.append(close_pfx)
    parts.append(fence_str)
    return "".join(parts)


def _str_end_col(s: str) -> int:
    """Return column position after ``s`` using 4-column CommonMark tab stops."""
    col = 0
    for ch in s:
        col += (4 - (col % 4)) if ch == "\t" else 1
    return col


def _is_md_para_interrupting_fence(ded: str) -> bool:
    """Return True if ``ded`` opens a valid CommonMark backtick or tilde fenced code block."""
    if len(ded) < 3 or ded[0] not in ("`", "~"):
        return False
    fc = ded[0]
    fl = 0
    while fl < len(ded) and ded[fl] == fc:
        fl += 1
    if fl < 3:
        return False
    return fc == "~" or "`" not in ded[fl:]


def _expand_leading_structural_tabs_ex(
    s: str,
    start: int,
    end: int,
    orig_col: int,
    *,
    max_cols: int = 4,
    expand_containers: bool = False,
) -> tuple[str, int, list[tuple[int, int]]]:
    """Expand leading structural/container tabs in O(consumed) preserving literal body tabs."""
    if start >= end or max_cols <= 0:
        return ("", start, [])
    buf: list[str] = []
    spans: list[tuple[int, int]] = []
    buf_len = 0
    i = start
    col = orig_col
    cols = 0
    cur_max = max_cols
    while i < end:
        while i < end and cols < cur_max:
            ch = s[i]
            if ch == " ":
                buf.append(" ")
                buf_len += 1
                i += 1
                col += 1
                cols += 1
            elif ch == "\t":
                step = 4 - (col % 4)
                buf.append(" " * step)
                buf_len += step
                i += 1
                col += step
                cols += step
            else:
                break
        if not expand_containers or cols >= 4 or i >= end:
            break
        if s[i] == ">":
            buf.append(">")
            buf_len += 1
            i += 1
            col += 1
            if i < end and s[i] == " ":
                buf.append(" ")
                buf_len += 1
                i += 1
                col += 1
                cols = 0
                cur_max = 4
            elif i < end and s[i] == "\t":
                step = 4 - (col % 4)
                buf.append(" " * step)
                buf_len += step
                i += 1
                col += step
                cols = max(0, step - 1)
                cur_max = 4
            else:
                cols = 0
                cur_max = 4
            continue
        if _MD_THEMATIC_BREAK_START_RE.match(s, i, end) is not None:
            break
        n_lm = _MD_LIST_MARKER_OPEN_RE.match(s, i, end)
        if n_lm is None:
            break
        lm_end = i
        while lm_end < n_lm.end() and s[lm_end] not in " \t":
            lm_end += 1
        m_tok = s[i:lm_end]
        spans.append((buf_len, buf_len + len(m_tok)))
        buf.append(m_tok)
        buf_len += len(m_tok)
        col += len(m_tok)
        i = lm_end
        ws_cols = 0
        while i < end and ws_cols < 5:
            ch = s[i]
            if ch == " ":
                buf.append(" ")
                buf_len += 1
                i += 1
                col += 1
                ws_cols += 1
            elif ch == "\t":
                step = 4 - (col % 4)
                buf.append(" " * step)
                buf_len += step
                i += 1
                col += step
                ws_cols += step
            else:
                break
        if ws_cols >= 5 or i >= end:
            break
        cols = 0
        cur_max = 4
    return ("".join(buf), i, spans)


def _expand_leading_structural_tabs(
    s: str,
    start: int,
    end: int,
    orig_col: int,
    *,
    max_cols: int = 4,
    expand_containers: bool = False,
) -> str:
    """Expand leading structural/container tabs in ``s[start:end]`` using ``orig_col``."""
    if start >= end or max_cols <= 0 or "\t" not in s[start:end]:
        return s[start:end]
    pfx, c_end, _spans = _expand_leading_structural_tabs_ex(
        s,
        start,
        end,
        orig_col,
        max_cols=max_cols,
        expand_containers=expand_containers,
    )
    return pfx + s[c_end:end]


def _fence_open_indent(line_after_cont: str, leftover: int, orig_col: int) -> int:
    """Return 0..3 leading columns before an opening fence marker, or 0 if not a fence."""
    ded = _strip_md_indent_le3(line_after_cont, leftover, orig_col)
    if ded is None or not _is_md_para_interrupting_fence(ded):
        return 0
    raw_len = len(line_after_cont) - len(ded)
    col = orig_col
    total = leftover
    for k in range(raw_len):
        if line_after_cont[k] == "\t":
            step = 4 - (col % 4)
            total += step
            col += step
        else:
            total += 1
            col += 1
    return total


@dataclass(frozen=True, slots=True)
class _ActiveShrink:
    orig_inner_cont: tuple[ContainerFrame, ...]
    shrink_cols: int
    shrunk_cont: tuple[ContainerFrame, ...]
    outer_cont: tuple[ContainerFrame, ...]
    shrunk_inner_w: int
    collapsed_orig: tuple[ContainerFrame, ...]
    collapsed_shrunk: tuple[ContainerFrame, ...]
    collapsed_outer: tuple[ContainerFrame, ...]
    bq_idx: int
    has_bq: bool


def _make_active_shrink(
    orig_inner_cont: tuple[ContainerFrame, ...],
    shrink_cols: int,
) -> _ActiveShrink:
    shrunk_inner_w = orig_inner_cont[-1][1] - shrink_cols
    outer_cont = orig_inner_cont[:-1]
    shrunk_cont = outer_cont + ((orig_inner_cont[-1][0], shrunk_inner_w),)
    collapsed_orig = _collapse_consecutive_lists(orig_inner_cont)
    collapsed_shrunk = _collapse_consecutive_lists(shrunk_cont)
    collapsed_outer = _collapse_consecutive_lists(outer_cont)
    bq_idx = max((k for k, (fk, _fw) in enumerate(collapsed_orig) if fk == "bq"), default=-1)
    return _ActiveShrink(
        orig_inner_cont=orig_inner_cont,
        shrink_cols=shrink_cols,
        shrunk_cont=shrunk_cont,
        outer_cont=outer_cont,
        shrunk_inner_w=shrunk_inner_w,
        collapsed_orig=collapsed_orig,
        collapsed_shrunk=collapsed_shrunk,
        collapsed_outer=collapsed_outer,
        bq_idx=bq_idx,
        has_bq=(bq_idx >= 0),
    )


def _dedent_active_shrink(
    seg_text: str,
    active_shrink: _ActiveShrink | None,
    *,
    starts_after_block_eol: bool = False,
    expand_tabs_cols: int = 4,
    expand_containers: bool = False,
    is_closed_fence: bool = False,
    allow_lazy_exit: bool = False,
    extra_cont: tuple[ContainerFrame, ...] = (),
) -> tuple[str, _ActiveShrink | None]:
    """Dedent lines matching ``orig_inner_cont`` by ``shrink_cols`` while ``active_shrink`` is active."""
    if active_shrink is None or not seg_text:
        return (seg_text, active_shrink)
    collapsed_orig = active_shrink.collapsed_orig
    collapsed_shrunk = active_shrink.collapsed_shrunk
    collapsed_outer = active_shrink.collapsed_outer
    bq_idx = active_shrink.bq_idx
    has_bq = active_shrink.has_bq
    collapsed_full_orig = (
        _collapse_consecutive_lists(active_shrink.orig_inner_cont + extra_cont)
        if extra_cont
        else ()
    )
    collapsed_full_shrunk = (
        _collapse_consecutive_lists(active_shrink.shrunk_cont + extra_cont)
        if extra_cont
        else ()
    )
    out: list[str] = []
    pos = 0
    n = len(seg_text)
    while pos < n:
        l_end, l_next = _next_line_bounds(seg_text, pos)
        if seg_text[pos] in "\r\n":
            if has_bq and not (pos == 0 and starts_after_block_eol):
                out.append(seg_text[pos:])
                return ("".join(out), None)
            out.append(seg_text[pos:l_next])
            pos = l_next
            continue
        if collapsed_full_orig:
            m_full, ff_after, ff_left, ff_col = _match_containers_prefix_ex(
                seg_text,
                pos,
                l_end,
                collapsed_full_orig,
                allow_blank_list=False,
            )
            if m_full == len(collapsed_full_orig):
                is_cl_line = is_closed_fence and l_next == n
                line_max = 4 if is_cl_line else expand_tabs_cols
                eff_max = max(0, line_max - ff_left)
                rest_exp = _expand_leading_structural_tabs(
                    seg_text,
                    ff_after,
                    l_end,
                    ff_col,
                    max_cols=eff_max,
                    expand_containers=False,
                )
                out.append(
                    _norm_container_prefix(seg_text, pos, l_end, collapsed_full_shrunk)
                    + (" " * ff_left)
                    + rest_exp
                    + seg_text[l_end:l_next]
                )
                pos = l_next
                continue
        m_cnt, fc_after, fc_left, fc_col = _match_containers_prefix_ex(
            seg_text,
            pos,
            l_end,
            collapsed_orig,
            allow_blank_list=False,
        )
        if m_cnt == len(collapsed_orig):
            is_cl_line = is_closed_fence and l_next == n
            line_max = 4 if is_cl_line else expand_tabs_cols
            line_cont = False if is_cl_line else expand_containers
            eff_max = max(0, line_max - fc_left)
            rest_exp = _expand_leading_structural_tabs(
                seg_text,
                fc_after,
                l_end,
                fc_col,
                max_cols=eff_max,
                expand_containers=line_cont,
            )
            out.append(
                _norm_container_prefix(seg_text, pos, l_end, collapsed_shrunk)
                + (" " * fc_left)
                + rest_exp
                + seg_text[l_end:l_next]
            )
            pos = l_next
            continue
        if not seg_text[fc_after:l_end].strip(" \t"):
            if has_bq and m_cnt <= bq_idx:
                out.append(seg_text[pos:])
                return ("".join(out), None)
            out.append(seg_text[pos:l_next])
            pos = l_next
            continue
        m_s, sc_after, _sc_left, sc_col = _match_containers_prefix_ex(
            seg_text,
            pos,
            l_end,
            collapsed_shrunk,
            allow_blank_list=False,
        )
        if m_s == len(collapsed_shrunk):
            m_o, o_after, o_left, o_col = _match_containers_prefix_ex(
                seg_text,
                pos,
                l_end,
                collapsed_outer,
                allow_blank_list=False,
            )
            if m_o == len(collapsed_outer):
                outer_ded = _strip_md_indent_le3(seg_text[o_after:l_end], o_left, o_col)
                if outer_ded is not None:
                    out.append(
                        _norm_container_prefix(seg_text, pos, l_end, collapsed_outer)
                        + outer_ded
                        + seg_text[l_end:l_next]
                    )
                    if l_next < n:
                        out.append(seg_text[l_next:])
                    return ("".join(out), None)
                if allow_lazy_exit and active_shrink.shrunk_inner_w >= 5:
                    lazy_rest = _expand_leading_structural_tabs(
                        seg_text,
                        sc_after,
                        l_end,
                        sc_col,
                        max_cols=4,
                    ).lstrip(" \t")
                    out.append(
                        _norm_container_prefix(seg_text, pos, l_end, collapsed_outer)
                        + "    "
                        + lazy_rest
                        + seg_text[l_end:l_next]
                    )
                    pos = l_next
                    continue
        out.append(seg_text[pos:])
        return ("".join(out), None)
    return ("".join(out), active_shrink)


def _match_pass1_ref_def_end(
    text: str,
    first_c_end: int,
    first_next_pos: int,
    first_inner: str,
    active_containers: tuple[ContainerFrame, ...],
    active_last_bq_idx: int,
    active_prev_bq_idx: int,
    active_last_list_idx: int,
    active_has_bq: bool,
    active_has_empty_list: bool,
    ref_cache: dict[str, object],
) -> int:
    """Return ``content_end`` of a valid ref def starting at the already-parsed line 0, strictly O(N)."""
    n = len(text)
    prev_len = len(active_containers)
    bodies: list[str] = [first_inner]
    grp_ends: list[int] = [first_c_end]
    grp_starts: list[int] = [first_c_end - len(first_inner)]
    scan = first_next_pos

    def _append_next_line() -> bool:
        nonlocal scan
        if scan >= n or text[scan] in "\r\n":
            return False
        s_end, s_next = _next_line_bounds(text, scan)
        s_inner_start, s_lc, s_left, s_kept, s_col = _advance_line_containers_ex(
            text,
            scan,
            s_end,
            active_containers,
            in_paragraph=True,
            active_has_bq=active_has_bq,
            active_last_bq_idx=active_last_bq_idx,
            active_prev_bq_idx=active_prev_bq_idx,
            active_last_list_idx=active_last_list_idx,
        )
        if not (s_kept == prev_len and len(s_lc) == prev_len):
            return False
        s_inner = text[s_inner_start:s_end]
        if not s_inner.strip(" \t"):
            return False
        s_ded = _strip_md_indent_le3(s_inner, s_left, s_col)
        if s_ded is not None and (
            _MD_ATX_START_RE.match(s_ded) is not None
            or _MD_THEMATIC_BREAK_START_RE.match(s_ded) is not None
            or _is_md_para_interrupting_fence(s_ded)
            or _is_md_cm_html_block_start_inner(s_ded)
        ):
            return False
        bodies.append(s_inner)
        grp_ends.append(s_end)
        grp_starts.append(s_inner_start)
        scan = s_next
        return True

    def _validate(upto_li: int) -> int:
        joined = "\n".join(bodies[: upto_li + 1])
        lead_ws = 0
        j_n = len(joined)
        while lead_ws < j_n and joined[lead_ws] in " \t":
            lead_ws += 1
        matched = _match_md_ref_def_label(joined, lead_ws, j_n)
        if matched is None:
            return -1
        consumed = joined.count("\n", lead_ws, matched[1]) + 1
        return grp_ends[consumed - 1]

    # 1. Label + ':' scan (strictly bounded <= 1001 chars across continuation lines).
    l0 = bodies[0]
    lead = 0
    while lead < len(l0) and l0[lead] in " \t":
        lead += 1
    if lead >= len(l0) or l0[lead] != "[":
        return -1
    lbl_li = 0
    p = lead + 1
    total_lbl_chars = 0
    has_non_ws = False
    while True:
        cur_line = bodies[lbl_li]
        c_len = len(cur_line)
        while p < c_len and total_lbl_chars <= 1000:
            ch = cur_line[p]
            if ch == "\\":
                q = p + 1
                while q < c_len and cur_line[q] == "\\":
                    q += 1
                bs_cnt = q - p
                has_non_ws = True
                total_lbl_chars += bs_cnt
                if bs_cnt % 2 == 1:
                    if q < c_len:
                        total_lbl_chars += 1
                        p = q + 1
                        continue
                    p = q
                    continue
                p = q
                continue
            if ch == "[":
                return -1
            if ch == "]":
                break
            if ch not in " \t":
                has_non_ws = True
            total_lbl_chars += 1
            p += 1
        if total_lbl_chars > 1000:
            return -1
        if p < c_len and cur_line[p] == "]":
            break
        # Label continues onto next line (newline counts as 1 char; reject blank lines).
        total_lbl_chars += 1
        if total_lbl_chars > 1000 or not _append_next_line():
            return -1
        lbl_li += 1
        p = 0
    if not has_non_ws or p + 1 >= len(bodies[lbl_li]) or bodies[lbl_li][p + 1] != ":":
        return -1

    # 2. Destination scan (at most 1 continuation line if only [ \t]* follows ':').
    d_li = lbl_li
    d_col = p + 2
    cur_line = bodies[d_li]
    while d_col < len(cur_line) and cur_line[d_col] in " \t":
        d_col += 1
    if d_col >= len(cur_line):
        if not _append_next_line():
            return -1
        d_li += 1
        cur_line = bodies[d_li]
        d_col = 0
        while d_col < len(cur_line) and cur_line[d_col] in " \t":
            d_col += 1
    if d_col >= len(cur_line):
        return -1
    if cur_line[d_col] == "<":
        q = d_col + 1
        clen = len(cur_line)
        while q < clen:
            ch = cur_line[q]
            if ch == "\\" and q + 1 < clen and cur_line[q + 1] in _CM_ASCII_PUNCT:
                q += 2
                continue
            if ch == ">":
                d_end = q + 1
                break
            if ch == "<":
                return -1
            q += 1
        else:
            return -1
    else:
        d_end = _match_bare_url_end(cur_line, d_col, len(cur_line))
        if d_end == -1 or d_end == d_col:
            return -1

    # 3. Optional title scan with 1-line peek and unclosed-delimiter caching.
    after_raw = cur_line[d_end:]
    after_stripped = after_raw.lstrip(" \t")
    if after_stripped:
        if len(after_stripped) == len(after_raw) or after_stripped[0] not in ('"', "'", "("):
            return -1
        t_delim = after_stripped[0]
        t_start_li = d_li
        t_start_col = len(cur_line) - len(after_stripped)
        dest_only_end = -1
    else:
        dest_only_end = _validate(d_li)
        if dest_only_end == -1:
            return -1
        if not _append_next_line():
            return dest_only_end
        nxt_line = bodies[d_li + 1]
        nxt_stripped = nxt_line.lstrip(" \t")
        if not nxt_stripped or nxt_stripped[0] not in ('"', "'", "("):
            return dest_only_end
        t_delim = nxt_stripped[0]
        t_start_li = d_li + 1
        t_start_col = len(nxt_line) - len(nxt_stripped)

    no_close_obj = ref_cache.get("no_close")
    if not isinstance(no_close_obj, dict):
        no_close_obj = {}
        ref_cache["no_close"] = no_close_obj
    nc_key = (t_delim, active_containers)
    scan_key_pos = grp_starts[t_start_li] + t_start_col
    cached_nc = no_close_obj.get(nc_key)
    if cached_nc is not None and cached_nc[0] <= scan_key_pos < cached_nc[1]:
        return dest_only_end

    close_ch = ")" if t_delim == "(" else t_delim
    t_li = t_start_li
    t_col = t_start_col + 1
    while True:
        t_line = bodies[t_li]
        t_len = len(t_line)
        while t_col < t_len:
            ch = t_line[t_col]
            if ch == "\\" and t_col + 1 < t_len and t_line[t_col + 1] in _CM_ASCII_PUNCT:
                t_col += 2
                continue
            if t_delim == "(" and ch == "(":
                return dest_only_end
            if ch == close_ch:
                if t_line[t_col + 1 :].strip(" \t"):
                    return dest_only_end
                valid_end = _validate(t_li)
                return valid_end if valid_end != -1 else dest_only_end
            t_col += 1
        if not _append_next_line():
            no_close_obj[nc_key] = (scan_key_pos, scan)
            return dest_only_end
        t_li += 1
        t_col = 0


def _parse_md_prose_lines(
    chunk: str,
    *,
    initial_containers: tuple[ContainerFrame, ...] = (),
    starts_after_block_eol: bool = False,
) -> list[_MdProseLine]:
    """Pass 1 line parser shared by ``_strip_data_uri_prose`` and ``_collect_md_ref_defs``."""
    n = len(chunk)
    has_ref_colon = "]:" in chunk
    lines: list[_MdProseLine] = []
    active_containers: tuple[ContainerFrame, ...] = initial_containers
    active_last_bq_idx, active_prev_bq_idx, active_last_list_idx = _container_indices(
        active_containers
    )
    active_has_bq = active_last_bq_idx >= 0
    active_has_empty_list = bool(active_containers and active_containers[-1][0] == "list_empty")
    in_paragraph = False
    in_gfm_table = False
    prev_header_cols = 0
    ref_def_until = -1
    pass1_ref_cache: dict[str, object] = {}
    pos = 0
    while pos < n:
        c_end, next_pos = _next_line_bounds(chunk, pos)
        if chunk[pos] in "\r\n":
            if (
                not (pos == 0 and starts_after_block_eol)
                and (pos == 0 or chunk[pos - 1] in "\r\n")
                and (active_has_bq or active_has_empty_list)
            ):
                active_containers = _drop_on_blank(active_containers)
                active_last_bq_idx = -1
                active_prev_bq_idx = -1
                active_last_list_idx = len(active_containers) - 1
                active_has_bq = False
                active_has_empty_list = False
            lines.append((pos, pos, c_end, next_pos, "", active_containers, -1, 0, False))
            in_paragraph = False
            in_gfm_table = False
            prev_header_cols = 0
            pos = next_pos
            continue
        if pos <= ref_def_until:
            inner_start, line_containers, leftover, kept_depth, line_col = _advance_line_containers_ex(
                chunk,
                pos,
                c_end,
                active_containers,
                in_paragraph=True,
                active_has_bq=active_has_bq,
                active_last_bq_idx=active_last_bq_idx,
                active_prev_bq_idx=active_prev_bq_idx,
                active_last_list_idx=active_last_list_idx,
            )
            inner = chunk[inner_start:c_end]
            dedented = _strip_md_indent_le3(inner, leftover, line_col)
            prev_len = len(active_containers)
            lines.append(
                (
                    pos,
                    inner_start,
                    c_end,
                    next_pos,
                    dedented,
                    active_containers,
                    kept_depth,
                    prev_len,
                    False,
                )
            )
            in_paragraph = False
            prev_header_cols = 0
            pos = next_pos
            continue
        inner_start, line_containers, leftover, kept_depth, line_col = _advance_line_containers_ex(
            chunk,
            pos,
            c_end,
            active_containers,
            in_paragraph=in_paragraph,
            active_has_bq=active_has_bq,
            active_last_bq_idx=active_last_bq_idx,
            active_prev_bq_idx=active_prev_bq_idx,
            active_last_list_idx=active_last_list_idx,
        )
        inner = chunk[inner_start:c_end]
        if not inner.strip(" \t"):
            if line_containers is not active_containers:
                active_containers = line_containers
                active_last_bq_idx, active_prev_bq_idx, active_last_list_idx = _container_indices(
                    active_containers
                )
                active_has_bq = active_last_bq_idx >= 0
                active_has_empty_list = bool(
                    active_containers and active_containers[-1][0] == "list_empty"
                )
            lines.append((pos, inner_start, c_end, next_pos, "", active_containers, kept_depth, 0, False))
            in_paragraph = False
            in_gfm_table = False
            prev_header_cols = 0
            pos = next_pos
            continue
        dedented = _strip_md_indent_le3(inner, leftover, line_col)
        prev_active = active_containers
        prev_last_bq = active_last_bq_idx
        prev_len = len(active_containers)
        same_cont = kept_depth == prev_len and len(line_containers) == prev_len
        line_in_para_pre = in_paragraph and same_cont
        if line_containers is not active_containers:
            active_containers = line_containers
            active_last_bq_idx, active_prev_bq_idx, active_last_list_idx = _container_indices(
                active_containers
            )
            active_has_bq = active_last_bq_idx >= 0
            active_has_empty_list = bool(active_containers and active_containers[-1][0] == "list_empty")
        is_atx = dedented is not None and _MD_ATX_START_RE.match(dedented) is not None
        is_tb = dedented is not None and _MD_THEMATIC_BREAK_START_RE.match(dedented) is not None
        is_phys_setext = (
            dedented is not None
            and _MD_SETEXT_UNDERLINE_START_RE.match(dedented) is not None
            and (
                not prev_active
                or _match_containers_prefix_ex(
                    chunk,
                    pos,
                    c_end,
                    prev_active,
                    allow_blank_list=False,
                    last_bq_idx=prev_last_bq,
                )[0]
                == len(prev_active)
            )
        )
        lines.append(
            (
                pos,
                inner_start,
                c_end,
                next_pos,
                dedented,
                active_containers,
                kept_depth,
                prev_len,
                is_phys_setext,
            )
        )
        if in_gfm_table:
            if same_cont and dedented is not None and not is_atx and not is_tb:
                in_paragraph = False
                prev_header_cols = 0
                pos = next_pos
                continue
            in_gfm_table = False
        if (
            same_cont
            and prev_header_cols > 0
            and dedented is not None
            and _gfm_table_delim_cell_count(dedented) == prev_header_cols
        ):
            in_gfm_table = True
            in_paragraph = False
            prev_header_cols = 0
            pos = next_pos
            continue
        if (
            not line_in_para_pre
            and has_ref_colon
            and dedented is not None
            and dedented[0] == "["
            and not is_atx
            and not is_tb
        ):
            def_end_pos = _match_pass1_ref_def_end(
                chunk,
                c_end,
                next_pos,
                inner,
                active_containers,
                active_last_bq_idx,
                active_prev_bq_idx,
                active_last_list_idx,
                active_has_bq,
                active_has_empty_list,
                pass1_ref_cache,
            )
            if def_end_pos != -1:
                ref_def_until = def_end_pos
                in_paragraph = False
                prev_header_cols = 0
                pos = next_pos
                continue
        is_setext = line_in_para_pre and is_phys_setext
        if not line_in_para_pre and dedented is None:
            in_paragraph = False
            prev_header_cols = 0
        else:
            in_paragraph = dedented is None or (not is_atx and not is_tb and not is_setext)
            prev_header_cols = (
                len(_split_gfm_cells(dedented))
                if dedented is not None and not is_atx and not is_tb and not is_setext
                else 0
            )
        pos = next_pos
    return lines


_PendingListMarker = tuple[
    int,
    int,
    str,
    tuple[ContainerFrame, ...],
    int,
    int,
    int,
    bool,
    str,
]


_PullUpResult = tuple[str, int, int, tuple[ContainerFrame, ...], _ActiveShrink | None]


def _build_wide_pullup(
    wide_pfx: str,
    m_rel_spans: list[tuple[int, int]],
    target_s: str,
    line_start: int,
    line_end: int,
    top_kept_cont: tuple[ContainerFrame, ...],
    after_cont: int,
    leftover: int,
    p_col: int,
    rem_ded: str,
) -> _PullUpResult:
    """Absorb nested list markers/tabs into ``wide_pfx`` and guard against thematic breaks."""
    skip_to = line_end - len(rem_ded)
    fence_extra = leftover
    f_col = p_col
    for f_idx in range(after_cont, skip_to):
        if target_s[f_idx] == "\t":
            step = 4 - (f_col % 4)
            fence_extra += step
            f_col += step
        else:
            fence_extra += 1
            f_col += 1
    shrink_dir: _ActiveShrink | None = None
    if fence_extra > 0 and _MD_THEMATIC_BREAK_START_RE.match(rem_ded) is None:
        n_lm = _MD_LIST_MARKER_OPEN_RE.match(target_s, skip_to, line_end)
        if n_lm is not None:
            lm_end = skip_to
            while lm_end < n_lm.end() and target_s[lm_end] not in " \t":
                lm_end += 1
            ws_end = lm_end
            ws_col = f_col + (lm_end - skip_to)
            ws_start_col = ws_col
            while ws_end < line_end and target_s[ws_end] in " \t":
                ws_col += 1 if target_s[ws_end] == " " else (4 - (ws_col % 4))
                ws_end += 1
            ws_cols = ws_col - ws_start_col
            if 1 <= ws_cols and ws_end < line_end:
                base = len(wide_pfx)
                m_tok = target_s[skip_to:lm_end]
                if ws_cols + fence_extra <= 4:
                    wide_pfx += m_tok + (" " * (ws_cols + fence_extra))
                    m_rel_spans.append((base, base + len(m_tok)))
                    skip_to = ws_end
                    fence_extra = 0
                elif ws_cols <= 4:
                    absorb = 4 - ws_cols
                    rem_shrink = fence_extra - absorb
                    orig_inner_w = fence_extra + (lm_end - skip_to) + ws_cols
                    wide_pfx += m_tok + "    "
                    m_rel_spans.append((base, base + len(m_tok)))
                    skip_to = ws_end
                    shrink_dir = _make_active_shrink(
                        top_kept_cont + (("list", orig_inner_w),),
                        rem_shrink,
                    )
                    fence_extra = 0
                else:
                    orig_inner_w = fence_extra + (lm_end - skip_to) + 1
                    wide_pfx += m_tok + (" " * ws_cols)
                    m_rel_spans.append((base, base + len(m_tok)))
                    skip_to = ws_end
                    shrink_dir = _make_active_shrink(
                        top_kept_cont + (("list", orig_inner_w),),
                        fence_extra,
                    )
                    fence_extra = 0
                if skip_to < line_end and "\t" in target_s[skip_to:line_end]:
                    t_pfx, t_end, t_spans = _expand_leading_structural_tabs_ex(
                        target_s,
                        skip_to,
                        line_end,
                        ws_col,
                        max_cols=4,
                        expand_containers=True,
                    )
                    if t_end > skip_to:
                        t_base = len(wide_pfx)
                        wide_pfx += t_pfx
                        m_rel_spans.extend((t_base + ts, t_base + te) for ts, te in t_spans)
                        skip_to = t_end
    if m_rel_spans and top_kept_cont and top_kept_cont[-1][0] != "bq":
        lm_s, lm_e = m_rel_spans[-1]
        lm_tok = wide_pfx[lm_s:lm_e]
        if lm_tok in ("-", "*"):
            run_start = lm_s
            for rs, re_ in reversed(m_rel_spans[:-1]):
                if wide_pfx[rs:re_] == lm_tok:
                    run_start = rs
                else:
                    break
            if (
                _MD_THEMATIC_BREAK_START_RE.match(
                    wide_pfx[run_start:] + target_s[skip_to:line_end]
                )
                is not None
            ):
                wide_pfx = wide_pfx[:lm_s] + "+" + wide_pfx[lm_e:]
    return (wide_pfx, skip_to, fence_extra, top_kept_cont, shrink_dir)


def _strip_data_uri_prose(
    chunk: str,
    *,
    ref_labels: frozenset[str] = frozenset(),
    data_img_ref_labels: frozenset[str] = frozenset(),
    all_ref_labels: frozenset[str] = frozenset(),
    next_seg_head: str = "",
    initial_containers: tuple[ContainerFrame, ...] = (),
    starts_after_block_eol: bool = False,
    carry_out: list[_PullUpResult] | None = None,
    shrink_box: list[_ActiveShrink | None] | None = None,
) -> str:
    if not _may_contain_data_image(chunk) and not (
        data_img_ref_labels and ("![" in chunk or "]:" in chunk)
    ):
        return chunk
    has_ref_colon = "]:" in chunk
    lines = _parse_md_prose_lines(
        chunk,
        initial_containers=initial_containers,
        starts_after_block_eol=starts_after_block_eol,
    )

    out: list[str] = []
    pending_list_markers: list[_PendingListMarker] = []
    pending_blanks: list[str] = []
    pending_para_sep: tuple[tuple[ContainerFrame, ...], str] | None = None
    active_shrink: _ActiveShrink | None = None

    def _emit_with_shrink(piece: str) -> None:
        nonlocal active_shrink
        if active_shrink is not None:
            piece, active_shrink = _dedent_active_shrink(
                piece,
                active_shrink,
                expand_tabs_cols=4,
                expand_containers=True,
                allow_lazy_exit=True,
            )
        out.append(piece)

    def _emit_pending_para_sep(
        line_start: int | None,
        line_end: int | None,
        target_s: str,
    ) -> None:
        nonlocal pending_para_sep
        if pending_para_sep is None:
            return
        prev_para_cont, ps_nl = pending_para_sep
        if (
            line_start is not None
            and line_end is not None
            and target_s[line_start:line_end].strip(" \t")
        ):
            m_prev = (
                _match_containers_prefix(
                    target_s,
                    line_start,
                    line_end,
                    prev_para_cont,
                    allow_blank_list=False,
                )[0]
                if prev_para_cont
                else 0
            )
            needs_sep = m_prev == len(prev_para_cont)
            if not needs_sep:
                _adv_i, adv_cont, _adv_l, adv_kept, _adv_c = _advance_line_containers_ex(
                    target_s,
                    line_start,
                    line_end,
                    prev_para_cont,
                    in_paragraph=True,
                )
                needs_sep = adv_kept == len(prev_para_cont) and adv_cont == prev_para_cont
            if needs_sep:
                last_bq = max(
                    (k for k in range(m_prev) if prev_para_cont[k][0] == "bq"),
                    default=-1,
                )
                if last_bq >= 0:
                    _ke, bq_end, _spans, _hw = _container_prefix_end(
                        target_s,
                        line_start,
                        line_end,
                        prev_para_cont,
                        m_prev,
                        last_bq + 1,
                    )
                    out.append(target_s[line_start:bq_end].rstrip(" \t") + ps_nl)
                else:
                    out.append(ps_nl)
        pending_para_sep = None

    def _flush_pending_before(
        line_start: int | None,
        line_end: int | None,
        target_s: str,
        *,
        allow_pull_up: bool = False,
    ) -> _PullUpResult | None:
        nonlocal pending_para_sep
        if pending_list_markers:
            top_cont = pending_list_markers[-1][3]
            cont_depth = (
                _match_containers_prefix(
                    target_s,
                    line_start,
                    line_end,
                    top_cont,
                    allow_blank_list=False,
                )[0]
                if line_start is not None and line_end is not None
                else 0
            )
            kept_markers = [m for m in pending_list_markers if cont_depth >= m[5]]
            dropped_markers = [m for m in pending_list_markers if cont_depth < m[5]]
            pending_list_markers.clear()
            if kept_markers:
                need_sep = kept_markers[0][7]
                sep_pfx = kept_markers[0][8]
                sep_nl = kept_markers[0][2]
                marker_infos: list[
                    tuple[_PendingListMarker, int, tuple[int, int, list[tuple[int, int]], bool]]
                ] = []
                first_wide_j = -1
                for j, m in enumerate(kept_markers):
                    k_depth = min(m[6], cont_depth)
                    info = _container_prefix_end(chunk, m[0], m[1], m[3], m[4], k_depth)
                    marker_infos.append((m, k_depth, info))
                    if first_wide_j == -1 and info[3]:
                        first_wide_j = j
                if need_sep:
                    out.append(sep_pfx + sep_nl)
                pending_blanks.clear()
                pending_para_sep = None
                if (
                    first_wide_j != -1
                    and allow_pull_up
                    and line_start is not None
                    and line_end is not None
                ):
                    for j in range(first_wide_j):
                        mj, k_depth_j, info_j = marker_infos[j]
                        _emit_pending_list_prefix(
                            out,
                            chunk,
                            mj[0],
                            mj[1],
                            mj[2],
                            mj[3],
                            mj[4],
                            k_depth_j,
                            precomputed=info_j,
                        )
                    m_first, _kd_first, info_first = marker_infos[first_wide_j]
                    _ke_f, p_end_f, spans_f, _hw_f = info_first
                    wide_pfx = chunk[m_first[0] : p_end_f]
                    m_rel_spans = [(fs - m_first[0], fe - m_first[0]) for fs, fe in spans_f]
                    for j in range(first_wide_j + 1, len(marker_infos)):
                        mj, _kd_j, (ke_j, p_end_j, spans_j, _hw_j) = marker_infos[j]
                        base = len(wide_pfx)
                        wide_pfx += chunk[ke_j:p_end_j]
                        m_rel_spans.extend(
                            (base + fs - ke_j, base + fe - ke_j) for fs, fe in spans_j
                        )
                    last_m, last_k_depth, _last_info = marker_infos[-1]
                    top_kept_cont = last_m[3][:last_k_depth]
                    _m_c, after_cont, leftover, p_col = _match_containers_prefix_ex(
                        target_s,
                        line_start,
                        line_end,
                        top_kept_cont,
                        allow_blank_list=False,
                    )
                    rem_ded = _strip_md_indent_le3(
                        target_s[after_cont:line_end],
                        leftover,
                        p_col,
                    )
                    if rem_ded is not None:
                        return _build_wide_pullup(
                            wide_pfx,
                            m_rel_spans,
                            target_s,
                            line_start,
                            line_end,
                            top_kept_cont,
                            after_cont,
                            leftover,
                            p_col,
                            rem_ded,
                        )
                    if m_rel_spans and top_kept_cont and top_kept_cont[-1][0] != "bq":
                        return (wide_pfx, after_cont, -1, top_kept_cont, None)
                    return (wide_pfx + " " * leftover, after_cont, 0, top_kept_cont, None)
                for m, k_depth, info in marker_infos:
                    _emit_pending_list_prefix(
                        out,
                        chunk,
                        m[0],
                        m[1],
                        m[2],
                        m[3],
                        m[4],
                        k_depth,
                        precomputed=info,
                    )
                return None
            if (
                dropped_markers
                and allow_pull_up
                and line_start is not None
                and line_end is not None
                and out
            ):
                d0 = dropped_markers[0]
                if cont_depth < len(d0[3]) and d0[3][cont_depth][0] != "bq":
                    outer_cont = d0[3][:cont_depth]
                    _m_o, after_outer, o_left, o_col = _match_containers_prefix_ex(
                        target_s,
                        line_start,
                        line_end,
                        outer_cont,
                        allow_blank_list=False,
                    )
                    outer_ded = _strip_md_indent_le3(
                        target_s[after_outer:line_end],
                        o_left,
                        o_col,
                    )
                    if outer_ded is None:
                        if pending_blanks:
                            out.extend(pending_blanks)
                            pending_blanks.clear()
                        pending_para_sep = None
                        return (
                            _norm_container_prefix(target_s, line_start, line_end, outer_cont),
                            after_outer,
                            -1,
                            outer_cont,
                            None,
                        )
                    if outer_ded:
                        outer_extra = o_left
                        fe_col = o_col
                        for f_idx in range(after_outer, line_end - len(outer_ded)):
                            if target_s[f_idx] == "\t":
                                step = 4 - (fe_col % 4)
                                outer_extra += step
                                fe_col += step
                            else:
                                outer_extra += 1
                                fe_col += 1
                        if outer_extra > 0:
                            is_outer_para_int = (
                                _MD_ATX_START_RE.match(outer_ded) is not None
                                or (
                                    _MD_THEMATIC_BREAK_START_RE.match(outer_ded) is not None
                                    and _MD_SETEXT_UNDERLINE_START_RE.match(outer_ded) is None
                                )
                                or _is_md_para_interrupting_fence(outer_ded)
                                or _MD_BQ_START_RE.match(outer_ded) is not None
                                or _is_md_cm_html_block_start_inner(outer_ded)
                                or _MD_PARA_LIST_MARKER_RE.match(outer_ded) is not None
                            )
                            if pending_blanks:
                                out.extend(pending_blanks)
                                pending_blanks.clear()
                            elif not is_outer_para_int:
                                if d0[7]:
                                    out.append(d0[8] + d0[2])
                                elif pending_para_sep is not None:
                                    _emit_pending_para_sep(line_start, line_end, target_s)
                            pending_para_sep = None
                            return _build_wide_pullup(
                                _norm_container_prefix(target_s, line_start, line_end, outer_cont),
                                [],
                                target_s,
                                line_start,
                                line_end,
                                outer_cont,
                                after_outer,
                                o_left,
                                o_col,
                                outer_ded,
                            )
            if pending_blanks:
                out.extend(pending_blanks)
                pending_blanks.clear()
                pending_para_sep = None
                return None
        _emit_pending_para_sep(line_start, line_end, target_s)
        return None

    num_lines = len(lines)
    idx = 0
    line_in_para = False
    c_grp_start = -1
    c_grp_end = -1
    c_inner = ""
    c_offsets: list[int] = []
    c_state: dict[str, object] = {}
    while idx < num_lines:
        (
            l_start,
            l_inner,
            l_end,
            l_next,
            dedented,
            cur_cont_out,
            cur_kept_out,
            cur_prev_out,
            cur_is_phys_setext,
        ) = lines[idx]
        if dedented == "":
            if cur_kept_out != -1 and len(cur_cont_out) > cur_kept_out:
                pull_up = _flush_pending_before(l_start, l_end, chunk, allow_pull_up=True)
                if pull_up is not None:
                    w_pfx, skip_to, _fe, _tc, sd = pull_up
                    out.append(w_pfx)
                    out.append(chunk[skip_to:l_next])
                    active_shrink = sd
                else:
                    _emit_with_shrink(chunk[l_start:l_next])
            elif pending_list_markers:
                pending_blanks.append(chunk[l_start:l_next])
            else:
                pending_para_sep = None
                if active_shrink is not None and not active_shrink.has_bq:
                    out.append(chunk[l_start:l_next])
                else:
                    _emit_with_shrink(chunk[l_start:l_next])
            line_in_para = False
            idx += 1
            continue
        same_cont_out = cur_kept_out == cur_prev_out and len(cur_cont_out) == cur_prev_out
        cur_in_para = line_in_para and same_cont_out
        if not cur_in_para and dedented is None:
            pull_up = _flush_pending_before(l_start, l_end, chunk, allow_pull_up=True)
            ic_cont = cur_cont_out
            ic_start = l_start
            ic_end = l_end
            ic_next = l_next
            last_ic = idx
            scan = idx + 1
            while scan < num_lines:
                _s_start, _s_inner, s_end, s_next, s_ded, s_cont, s_kept, _s_prev, _s_ps = lines[scan]
                if s_ded == "":
                    scan += 1
                    continue
                if s_ded is None and s_cont == ic_cont and s_kept == len(ic_cont):
                    ic_end = s_end
                    ic_next = s_next
                    last_ic = scan
                    scan += 1
                    continue
                break
            if pull_up is not None:
                w_pfx, skip_to, fe, tc, sd = pull_up
                if fe == -1:
                    plain_ic = _strip_data_uri_plain(chunk[ic_start:ic_end], escape_md=False)
                    out.append(_convert_pulled_up_indented_code(plain_ic, 0, len(plain_ic), w_pfx, tc))
                else:
                    out.append(w_pfx)
                    out.append(_strip_data_uri_plain(chunk[skip_to:ic_end], escape_md=False))
                out.append(chunk[ic_end:ic_next])
                active_shrink = sd
            else:
                _emit_with_shrink(
                    _strip_data_uri_plain(chunk[ic_start:ic_end], escape_md=False)
                    + chunk[ic_end:ic_next]
                )
            line_in_para = False
            idx = last_ic + 1
            continue
        # Emit leading link reference definitions separately so backticks in titles never leak into prose.
        if not cur_in_para and has_ref_colon and dedented is not None and dedented[0] == "[":
            if not (c_grp_start <= idx < c_grp_end):
                grp_end = idx + 1
                while grp_end < num_lines:
                    _gs, _gi, _ge, _gn, g_ded, g_cont, g_kept, g_prev_len, _g_ps = lines[grp_end]
                    if (
                        g_ded == ""
                        or not (g_kept == g_prev_len and len(g_cont) == g_prev_len)
                        or (
                            g_ded is not None
                            and (
                                _MD_ATX_START_RE.match(g_ded) is not None
                                or _MD_THEMATIC_BREAK_START_RE.match(g_ded) is not None
                            )
                        )
                    ):
                        break
                    grp_end += 1
                bodies = [chunk[lines[k][1] : lines[k][2]] for k in range(idx, grp_end)]
                c_inner = "\n".join(bodies)
                c_offsets = []
                off = 0
                for body in bodies:
                    c_offsets.append(off)
                    off += len(body) + 1
                c_grp_start = idx
                c_grp_end = grp_end
                c_state = {}
            j_len = len(c_inner)
            j_pos = c_offsets[idx - c_grp_start]
            matched_any = False
            while idx < c_grp_end and j_pos < j_len:
                if lines[idx][4] is None:
                    break
                lead = 0
                while j_pos + lead < j_len and c_inner[j_pos + lead] in " \t":
                    lead += 1
                if j_pos + lead >= j_len or c_inner[j_pos + lead] != "[":
                    break
                ref_match = _match_md_ref_def_label(c_inner, j_pos + lead, j_len, c_state)
                if ref_match is None:
                    break
                lbl, def_end, is_data_img = ref_match
                consumed = c_inner.count("\n", j_pos, def_end) + 1
                last_ref_idx = idx + consumed - 1
                if is_data_img or lbl in data_img_ref_labels:
                    rl_start, rl_inner, rl_end, rl_next, _r_ded, cur_cont, cur_kept, cur_prev, _r_ps = (
                        lines[idx]
                    )
                    if active_shrink is not None:
                        _s_tmp, active_shrink = _dedent_active_shrink(
                            chunk[rl_start:rl_end],
                            active_shrink,
                            expand_tabs_cols=4,
                            expand_containers=True,
                            allow_lazy_exit=True,
                        )
                    r_nl = chunk[rl_end:rl_next] or "\n"
                    if pending_list_markers:
                        cont_depth = _match_containers_prefix(
                            chunk,
                            rl_start,
                            rl_end,
                            pending_list_markers[-1][3],
                            allow_blank_list=False,
                        )[0]
                        while pending_list_markers and cont_depth < pending_list_markers[-1][5]:
                            pending_list_markers.pop()
                        if pending_list_markers:
                            top_m = pending_list_markers[-1]
                            if cont_depth < top_m[6]:
                                pending_list_markers[-1] = (
                                    top_m[0],
                                    top_m[1],
                                    top_m[2],
                                    top_m[3],
                                    top_m[4],
                                    top_m[5],
                                    cont_depth,
                                    top_m[7],
                                    top_m[8],
                                )
                            pending_blanks.clear()
                        elif pending_blanks:
                            out.extend(pending_blanks)
                            pending_blanks.clear()
                            pending_para_sep = None
                    opened_list_indices = [
                        k for k in range(cur_kept, len(cur_cont)) if cur_cont[k][0] != "bq"
                    ]
                    if opened_list_indices:
                        min_req_depth = opened_list_indices[0] + 1
                        need_blank_sep = (
                            False
                            if pending_list_markers
                            else (
                                (line_in_para and cur_kept == cur_prev)
                                or (
                                    pending_para_sep is not None
                                    and pending_para_sep[0] == cur_cont[:cur_kept]
                                )
                            )
                        )
                        kept_blank_pfx = (
                            _kept_bq_blank_prefix(chunk, rl_start, rl_inner, cur_cont, cur_kept)
                            if need_blank_sep
                            else ""
                        )
                        pending_list_markers.append(
                            (
                                rl_start,
                                rl_inner,
                                r_nl,
                                cur_cont,
                                cur_kept,
                                min_req_depth,
                                len(cur_cont),
                                need_blank_sep,
                                kept_blank_pfx,
                            )
                        )
                        if line_in_para and pending_para_sep is None:
                            prev_para_cont = lines[idx - 1][5] if idx > 0 else ()
                            pending_para_sep = (prev_para_cont, r_nl)
                    elif line_in_para and pending_para_sep is None:
                        prev_para_cont = lines[idx - 1][5] if idx > 0 else ()
                        pending_para_sep = (prev_para_cont, r_nl)
                else:
                    pull_up = _flush_pending_before(
                        lines[idx][0],
                        lines[idx][2],
                        chunk,
                        allow_pull_up=True,
                    )
                    if pull_up is not None:
                        w_pfx, skip_to, _fe, _tc, sd = pull_up
                        out.append(w_pfx)
                        if sd is not None and last_ref_idx > idx:
                            l0_n_r = lines[idx][3]
                            r_rest, sd = _dedent_active_shrink(
                                chunk[l0_n_r : lines[last_ref_idx][3]],
                                sd,
                                expand_tabs_cols=4,
                                expand_containers=True,
                                allow_lazy_exit=True,
                            )
                            ref_in = chunk[skip_to:l0_n_r] + r_rest
                        else:
                            ref_in = chunk[skip_to : lines[last_ref_idx][3]]
                        out.append(
                            _replace_stray_data_uri(
                                ref_in,
                                escape_md=True,
                                ref_labels=ref_labels,
                            )
                        )
                        active_shrink = sd
                    else:
                        _emit_with_shrink(
                            _replace_stray_data_uri(
                                chunk[lines[idx][0] : lines[last_ref_idx][3]],
                                escape_md=True,
                                ref_labels=ref_labels,
                            )
                        )
                idx = last_ref_idx + 1
                line_in_para = False
                matched_any = True
                next_nl = c_inner.find("\n", def_end)
                if next_nl == -1:
                    break
                j_pos = next_nl + 1
            if matched_any:
                line_in_para = False
                continue
        # Detect GFM table header + delimiter row in the same container.
        if _is_gfm_table_start(lines, idx):
            pull_up = _flush_pending_before(l_start, l_end, chunk, allow_pull_up=True)
            nxt_start, _nxt_inner, _nxt_end, nxt_next, _nxt_ded, _nxt_c, _nxt_k, _nxt_pl, _nxt_ps = (
                lines[idx + 1]
            )
            if pull_up is not None:
                w_pfx, skip_to, _fe, _tc, sd = pull_up
                if skip_to < l_inner:
                    hdr_pfx = w_pfx + chunk[skip_to:l_inner]
                    row_start = l_inner
                else:
                    hdr_pfx = w_pfx
                    row_start = skip_to
                out.append(
                    hdr_pfx
                    + _strip_gfm_table_row(
                        chunk[row_start:l_end],
                        ref_labels=ref_labels,
                        data_img_ref_labels=data_img_ref_labels,
                        all_ref_labels=all_ref_labels,
                    )
                    + chunk[l_end:l_next]
                )
                active_shrink = sd
            else:
                _emit_with_shrink(
                    chunk[l_start:l_inner]
                    + _strip_gfm_table_row(
                        chunk[l_inner:l_end],
                        ref_labels=ref_labels,
                        data_img_ref_labels=data_img_ref_labels,
                        all_ref_labels=all_ref_labels,
                    )
                    + chunk[l_end:l_next]
                )
            _emit_with_shrink(chunk[nxt_start:nxt_next])
            idx += 2
            while idx < num_lines:
                r_start, r_inner, r_end, r_next, r_ded, r_cont, r_kept, r_prev_len, _r_ps = lines[idx]
                if r_ded == "" or r_ded is None:
                    break
                if not (r_kept == r_prev_len and len(r_cont) == r_prev_len):
                    break
                if (
                    _MD_ATX_START_RE.match(r_ded) is not None
                    or _MD_THEMATIC_BREAK_START_RE.match(r_ded) is not None
                ):
                    break
                _emit_with_shrink(
                    chunk[r_start:r_inner]
                    + _strip_gfm_table_row(
                        chunk[r_inner:r_end],
                        ref_labels=ref_labels,
                        data_img_ref_labels=data_img_ref_labels,
                        all_ref_labels=all_ref_labels,
                    )
                    + chunk[r_end:r_next]
                )
                idx += 1
            line_in_para = False
            continue
        is_setext_out = cur_in_para and cur_is_phys_setext
        if dedented is not None and (
            _MD_ATX_START_RE.match(dedented) is not None
            or _MD_THEMATIC_BREAK_START_RE.match(dedented) is not None
            or is_setext_out
        ):
            pull_up = _flush_pending_before(l_start, l_end, chunk, allow_pull_up=True)
            if pull_up is not None:
                w_pfx, skip_to, _fe, _tc, sd = pull_up
                out.append(
                    w_pfx
                    + _strip_data_uri_block(
                        chunk[skip_to:l_end],
                        in_gfm_table=False,
                        ref_labels=ref_labels,
                        data_img_ref_labels=data_img_ref_labels,
                        all_ref_labels=all_ref_labels,
                    )
                    + chunk[l_end:l_next]
                )
                active_shrink = sd
            else:
                _emit_with_shrink(
                    _strip_data_uri_block(
                        chunk[l_start:l_end],
                        in_gfm_table=False,
                        ref_labels=ref_labels,
                        data_img_ref_labels=data_img_ref_labels,
                        all_ref_labels=all_ref_labels,
                    )
                    + chunk[l_end:l_next]
                )
            line_in_para = False
            idx += 1
            continue
        # Accumulate contiguous lines of the same leaf paragraph block.
        pull_up = _flush_pending_before(l_start, l_end, chunk, allow_pull_up=True)
        b_line_start = idx
        b_start = l_start
        b_end = l_end
        b_next = l_next
        idx += 1
        while idx < num_lines:
            _p_start, _p_inner, p_end, p_next, p_ded, p_cont, p_kept, p_prev_len, p_is_phys_setext = (
                lines[idx]
            )
            if p_ded == "":
                break
            if not (p_kept == p_prev_len and len(p_cont) == p_prev_len):
                break
            if (
                (
                    p_ded is not None
                    and (
                        _MD_ATX_START_RE.match(p_ded) is not None
                        or _MD_THEMATIC_BREAK_START_RE.match(p_ded) is not None
                        or p_is_phys_setext
                    )
                )
                or _is_gfm_table_start(lines, idx)
            ):
                break
            b_end = p_end
            b_next = p_next
            idx += 1
        has_bq_cont = any(
            ">" in chunk[lines[k][0] : lines[k][1]] for k in range(b_line_start + 1, idx)
        )
        if has_bq_cont:
            bodies = [chunk[lines[k][1] : lines[k][2]] for k in range(b_line_start, idx)]
            line_seps = [
                chunk[lines[k][2] : lines[k][3]] + chunk[lines[k + 1][0] : lines[k + 1][1]]
                for k in range(b_line_start, idx - 1)
            ]
            if pull_up is not None:
                w_pfx, skip_to, _fe, _tc, sd = pull_up
                b0_inner = lines[b_line_start][1]
                if skip_to < b0_inner:
                    lead_pfx = w_pfx + chunk[skip_to:b0_inner]
                else:
                    lead_pfx = w_pfx
                    if skip_to > b0_inner:
                        bodies[0] = chunk[skip_to : lines[b_line_start][2]]
                if sd is not None:
                    for k in range(b_line_start + 1, idx):
                        k_raw = chunk[lines[k][0] : lines[k][2]]
                        k_ded, sd = _dedent_active_shrink(
                            k_raw,
                            sd,
                            expand_tabs_cols=4,
                            expand_containers=True,
                            allow_lazy_exit=True,
                        )
                        k_body = bodies[k - b_line_start]
                        k_eol = chunk[lines[k - 1][2] : lines[k - 1][3]]
                        if k_ded.endswith(k_body):
                            line_seps[k - b_line_start - 1] = (
                                k_eol + k_ded[: len(k_ded) - len(k_body)]
                            )
                        else:
                            k_stripped = k_body.lstrip(" \t")
                            if k_stripped and k_ded.endswith(k_stripped):
                                line_seps[k - b_line_start - 1] = (
                                    k_eol + k_ded[: len(k_ded) - len(k_stripped)]
                                )
                                bodies[k - b_line_start] = k_stripped
                            else:
                                line_seps[k - b_line_start - 1] = k_eol
                                bodies[k - b_line_start] = k_ded
                inner_block = "\n".join(bodies)
                block_out = (
                    lead_pfx
                    + _strip_data_uri_block(
                        inner_block,
                        in_gfm_table=False,
                        ref_labels=ref_labels,
                        data_img_ref_labels=data_img_ref_labels,
                        all_ref_labels=all_ref_labels,
                        line_seps=line_seps,
                    )
                    + chunk[b_end:b_next]
                )
                out.append(block_out)
                active_shrink = sd
            else:
                inner_block = "\n".join(bodies)
                _emit_with_shrink(
                    chunk[lines[b_line_start][0] : lines[b_line_start][1]]
                    + _strip_data_uri_block(
                        inner_block,
                        in_gfm_table=False,
                        ref_labels=ref_labels,
                        data_img_ref_labels=data_img_ref_labels,
                        all_ref_labels=all_ref_labels,
                        line_seps=line_seps,
                    )
                    + chunk[b_end:b_next]
                )
        else:
            if pull_up is not None:
                w_pfx, skip_to, _fe, _tc, sd = pull_up
                b0_next = lines[b_line_start][3]
                if sd is not None and b_end > b0_next:
                    rest_ded, sd = _dedent_active_shrink(
                        chunk[b0_next:b_end],
                        sd,
                        expand_tabs_cols=4,
                        expand_containers=True,
                        allow_lazy_exit=True,
                    )
                    para_in = chunk[skip_to:b0_next] + rest_ded
                else:
                    para_in = chunk[skip_to:b_end]
                out.append(
                    w_pfx
                    + _strip_data_uri_block(
                        para_in,
                        in_gfm_table=False,
                        ref_labels=ref_labels,
                        data_img_ref_labels=data_img_ref_labels,
                        all_ref_labels=all_ref_labels,
                    )
                    + chunk[b_end:b_next]
                )
                active_shrink = sd
            else:
                _emit_with_shrink(
                    _strip_data_uri_block(
                        chunk[b_start:b_end],
                        in_gfm_table=False,
                        ref_labels=ref_labels,
                        data_img_ref_labels=data_img_ref_labels,
                        all_ref_labels=all_ref_labels,
                    )
                    + chunk[b_end:b_next]
                )
        line_in_para = True
    if next_seg_head:
        pull_up = _flush_pending_before(
            0,
            len(next_seg_head),
            next_seg_head,
            allow_pull_up=(carry_out is not None),
        )
        if pull_up is not None and carry_out is not None:
            carry_out.append(pull_up)
    else:
        _flush_pending_before(None, None, "")
    if shrink_box is not None and active_shrink is not None:
        shrink_box[0] = active_shrink
    return "".join(out)


def _match_md_ref_def_label(
    chunk: str,
    start: int,
    n: int,
    state: dict[str, object] | None = None,
) -> tuple[str, int, bool] | None:
    """Match a CommonMark §4.7 link reference definition; return ``(norm_label, def_end, is_data_img)``."""
    if start >= n or chunk[start] != "[":
        return None
    limit = min(n, start + 1001)
    p = start + 1
    has_non_ws = False
    while p < limit:
        ch = chunk[p]
        if ch == "\\":
            q = p + 1
            while q < limit and chunk[q] == "\\":
                q += 1
            bs_cnt = q - p
            has_non_ws = True
            if bs_cnt % 2 == 1:
                if q >= limit:
                    return None
                if chunk[q] in "\r\n":
                    p = q
                    continue
                p = q + 1
                continue
            p = q
            continue
        if ch == "[":
            return None
        if ch == "]":
            break
        if ch in "\r\n":
            p_next = p + 2 if ch == "\r" and p + 1 < n and chunk[p + 1] == "\n" else p + 1
            chk = p_next
            while chk < n and chunk[chk] in " \t":
                chk += 1
            if chk < n and chunk[chk] in "\r\n":
                return None
            p = p_next
            continue
        if ch not in " \t":
            has_non_ws = True
        p += 1
    else:
        return None
    if not has_non_ws or p >= limit or chunk[p] != "]" or p + 1 >= n or chunk[p + 1] != ":":
        return None
    d_pos, d_ok = _skip_md_ws_no_blank(chunk, p + 2, n)
    if not d_ok or d_pos >= n:
        return None
    if chunk[d_pos] == "<":
        q = d_pos + 1
        while q < n:
            ch = chunk[q]
            if ch == "\\" and q + 1 < n and chunk[q + 1] in _CM_ASCII_PUNCT:
                q += 2
                continue
            if ch == ">":
                dest_end = q + 1
                break
            if ch in "<\r\n":
                return None
            q += 1
        else:
            return None
        is_data_img = _starts_with_cm_data_image(chunk, d_pos + 1, q, allow_angle_ws=True)
    else:
        dest_end = _match_bare_url_end(chunk, d_pos, n, state)
        if dest_end == -1 or dest_end == d_pos:
            return None
        is_data_img = _starts_with_cm_data_image(chunk, d_pos, dest_end)
    def_end = dest_end
    dest_line_end, _ = _next_line_bounds(chunk, dest_end)
    after_dest = dest_end
    while after_dest < dest_line_end and chunk[after_dest] in " \t":
        after_dest += 1
    if after_dest < dest_line_end:
        if after_dest == dest_end or chunk[after_dest] not in ('"', "'", "("):
            return None
        t_end = _scan_md_title_end(chunk, after_dest, n, state)
        if t_end == -1:
            return None
        t_line_end, _ = _next_line_bounds(chunk, t_end)
        if chunk[t_end:t_line_end].strip(" \t"):
            return None
        def_end = t_end
    else:
        t_start, t_ok = _skip_md_ws_no_blank(chunk, dest_end, n)
        if t_ok and t_start < n and chunk[t_start] in ('"', "'", "("):
            t_end = _scan_md_title_end(chunk, t_start, n, state)
            if t_end != -1:
                t_line_end, _ = _next_line_bounds(chunk, t_end)
                if not chunk[t_end:t_line_end].strip(" \t"):
                    def_end = t_end
    raw_label = chunk[start + 1 : p]
    return (_REF_LABEL_WS_RE.sub(" ", raw_label.strip()).casefold(), def_end, is_data_img)


def _collect_md_ref_defs(
    segments: list[tuple[str, str, bool]],
    seg_contexts: list[tuple[tuple[ContainerFrame, ...], bool]] | None = None,
) -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """Collect CommonMark §4.7 ref defs -> ``(non_data_labels, data_img_labels, all_labels)`` in O(N)."""
    seen_all: set[str] = set()
    non_data: set[str] = set()
    data_img: set[str] = set()
    for seg_idx, (kind, chunk, _is_closed) in enumerate(segments):
        if kind != "prose" or "]:" not in chunk:
            continue
        initial_containers, starts_after_block_eol = (
            seg_contexts[seg_idx] if seg_contexts is not None else ((), False)
        )
        lines = _parse_md_prose_lines(
            chunk,
            initial_containers=initial_containers,
            starts_after_block_eol=starts_after_block_eol,
        )

        num_lines = len(lines)
        idx = 0
        line_in_para = False
        c_grp_start = -1
        c_grp_end = -1
        c_inner = ""
        c_offsets: list[int] = []
        c_state: dict[str, object] = {}
        while idx < num_lines:
            _ls, _li, _le, _ln, dedented, _cont, kept, prev_len, cur_is_phys_setext = lines[idx]
            if dedented == "":
                line_in_para = False
                idx += 1
                continue
            same_cont = kept == prev_len and len(_cont) == prev_len
            cur_in_para = line_in_para and same_cont
            if not cur_in_para and dedented is not None and dedented[0] == "[":
                if not (c_grp_start <= idx < c_grp_end):
                    grp_end = idx + 1
                    while grp_end < num_lines:
                        _gs, _gi, _ge, _gn, g_ded, g_cont, g_kept, g_prev, _g_ps = lines[grp_end]
                        if (
                            g_ded == ""
                            or not (g_kept == g_prev and len(g_cont) == g_prev)
                            or (
                                g_ded is not None
                                and (
                                    _MD_ATX_START_RE.match(g_ded) is not None
                                    or _MD_THEMATIC_BREAK_START_RE.match(g_ded) is not None
                                )
                            )
                        ):
                            break
                        grp_end += 1
                    bodies = [chunk[lines[k][1] : lines[k][2]] for k in range(idx, grp_end)]
                    c_inner = "\n".join(bodies)
                    c_offsets = []
                    off = 0
                    for body in bodies:
                        c_offsets.append(off)
                        off += len(body) + 1
                    c_grp_start = idx
                    c_grp_end = grp_end
                    c_state = {}
                j_len = len(c_inner)
                j_pos = c_offsets[idx - c_grp_start]
                matched_any = False
                while idx < c_grp_end and j_pos < j_len:
                    if lines[idx][4] is None:
                        break
                    lead = 0
                    while j_pos + lead < j_len and c_inner[j_pos + lead] in " \t":
                        lead += 1
                    if j_pos + lead >= j_len or c_inner[j_pos + lead] != "[":
                        break
                    matched = _match_md_ref_def_label(c_inner, j_pos + lead, j_len, c_state)
                    if matched is None:
                        break
                    lbl, def_end, is_data_img = matched
                    if lbl not in seen_all:
                        seen_all.add(lbl)
                        if is_data_img:
                            data_img.add(lbl)
                    if not is_data_img and lbl not in data_img:
                        non_data.add(lbl)
                    consumed = c_inner.count("\n", j_pos, def_end) + 1
                    idx += consumed
                    matched_any = True
                    next_nl = c_inner.find("\n", def_end)
                    if next_nl == -1:
                        break
                    j_pos = next_nl + 1
                if matched_any:
                    line_in_para = False
                    continue
            if _is_gfm_table_start(lines, idx):
                idx += 2
                while idx < num_lines:
                    _rs, _ri, _re, _rn, r_ded, r_cont, r_kept, r_prev_len, _r_ps = lines[idx]
                    if r_ded == "" or r_ded is None:
                        break
                    if not (r_kept == r_prev_len and len(r_cont) == r_prev_len):
                        break
                    if (
                        _MD_ATX_START_RE.match(r_ded) is not None
                        or _MD_THEMATIC_BREAK_START_RE.match(r_ded) is not None
                    ):
                        break
                    idx += 1
                line_in_para = False
                continue
            is_setext_out = cur_in_para and cur_is_phys_setext
            if not cur_in_para and dedented is None:
                line_in_para = False
            else:
                line_in_para = dedented is None or (
                    _MD_ATX_START_RE.match(dedented) is None
                    and _MD_THEMATIC_BREAK_START_RE.match(dedented) is None
                    and not is_setext_out
                )
            idx += 1
    return (
        frozenset(non_data) if non_data else frozenset(),
        frozenset(data_img) if data_img else frozenset(),
        frozenset(seen_all) if seen_all else frozenset(),
    )


def _merge_following_indented_code(
    segments: list[tuple[str, str, bool]],
    seg_idx: int,
    top_kept_cont: tuple[ContainerFrame, ...],
) -> tuple[str, int]:
    """Merge consecutive ``(blank-only prose, same-container indented_code)`` segments."""
    num_segs = len(segments)
    merged_parts = [segments[seg_idx][1]]
    m_idx = seg_idx
    last_bq_ic = max(
        (k for k in range(len(top_kept_cont)) if top_kept_cont[k][0] == "bq"),
        default=-1,
    )
    bq_frames = top_kept_cont[: last_bq_ic + 1] if last_bq_ic >= 0 else ()
    while (
        m_idx + 2 < num_segs
        and segments[m_idx + 1][0] == "prose"
        and segments[m_idx + 2][0] == "indented_code"
    ):
        p_chk = segments[m_idx + 1][1]
        if not p_chk or p_chk[0] not in "\r\n":
            break
        _p0_e, p0_n = _next_line_bounds(p_chk, 0)
        p_pos = p0_n
        p_ok = True
        while p_pos < len(p_chk):
            pl_e, pl_n = _next_line_bounds(p_chk, p_pos)
            if p_chk[p_pos] in "\r\n":
                if bq_frames:
                    p_ok = False
                    break
                p_pos = pl_n
                continue
            if bq_frames:
                m_b, b_after, _b_left, _b_col = _match_containers_prefix_ex(
                    p_chk,
                    p_pos,
                    pl_e,
                    bq_frames,
                    allow_blank_list=False,
                )
                if m_b < len(bq_frames) or p_chk[b_after:pl_e].strip(" \t"):
                    p_ok = False
                    break
            elif p_chk[p_pos:pl_e].strip(" \t"):
                p_ok = False
                break
            p_pos = pl_n
        if not p_ok:
            break
        ic2 = segments[m_idx + 2][1]
        ic2_e0, _ic2_n0 = _next_line_bounds(ic2, 0)
        m_ic2, ic2_after, ic2_left, ic2_col = _match_containers_prefix_ex(
            ic2,
            0,
            ic2_e0,
            top_kept_cont,
            allow_blank_list=False,
        )
        if (
            m_ic2 < len(top_kept_cont)
            or _strip_md_indent_le3(ic2[ic2_after:ic2_e0], ic2_left, ic2_col) is not None
        ):
            break
        merged_parts.append(p_chk)
        merged_parts.append(ic2)
        m_idx += 2
    return ("".join(merged_parts), m_idx)


def strip_data_uri_images(text: str) -> str:
    """Replace inline data:image/... URIs with compact ``[IMAGE]`` placeholders in O(N)."""
    if not _may_contain_data_image(text):
        return text
    seg_contexts: list[tuple[tuple[ContainerFrame, ...], bool]] = []
    segments = _iter_markdown_segments_ex(
        text,
        split_indented_code=True,
        split_standalone_data_img=True,
        seg_contexts=seg_contexts,
    )
    if "]:" in text:
        non_data_refs, data_img_refs, all_refs = _collect_md_ref_defs(
            segments,
            seg_contexts=seg_contexts,
        )
    else:
        non_data_refs = data_img_refs = all_refs = frozenset()
    out: list[str] = []
    carry_out: list[_PullUpResult] = []
    shrink_box: list[_ActiveShrink | None] = [None]
    num_segs = len(segments)
    seg_idx = 0
    while seg_idx < num_segs:
        kind, chunk, is_closed = segments[seg_idx]
        if kind in ("fence", "indented_code", "html_block"):
            if carry_out:
                w_pfx, skip_to, fence_extra, top_kept_cont, shrink_dir = carry_out.pop()
                if kind == "indented_code" and fence_extra == -1:
                    merged_raw, m_idx = _merge_following_indented_code(
                        segments,
                        seg_idx,
                        top_kept_cont,
                    )
                    merged_ic = _strip_data_uri_plain(merged_raw, escape_md=False)
                    out.append(
                        _convert_pulled_up_indented_code(
                            merged_ic,
                            0,
                            len(merged_ic),
                            w_pfx,
                            top_kept_cont,
                        )
                    )
                    active_shrink = shrink_dir
                    shrink_box[0] = active_shrink
                    seg_idx = m_idx + 1
                    continue
                if kind == "fence" and shrink_dir is not None:
                    f_end0, f_next0 = _next_line_bounds(chunk, 0)
                    shrunk_cont = shrink_dir.shrunk_cont
                    emitted_line0 = w_pfx + chunk[skip_to:f_end0]
                    f0_ms, _f0_sa, _f0_sl, _f0_sc = _match_containers_prefix_ex(
                        emitted_line0,
                        0,
                        len(emitted_line0),
                        shrunk_cont,
                        allow_blank_list=False,
                    )
                    init_fc = shrunk_cont[:f0_ms]
                    fc_last_bq, fc_prev_bq, fc_last_list = _container_indices(init_fc)
                    f0_in, fence_cont, f0_l, _f0_k, f0_c = _advance_line_containers_ex(
                        emitted_line0,
                        0,
                        len(emitted_line0),
                        init_fc,
                        active_has_bq=(fc_last_bq >= 0),
                        active_last_bq_idx=fc_last_bq,
                        active_prev_bq_idx=fc_prev_bq,
                        active_last_list_idx=fc_last_list,
                    )
                    fence_extra_cont = (
                        fence_cont[len(shrunk_cont) :]
                        if len(fence_cont) >= len(shrunk_cont)
                        else ()
                    )
                    f0_ded = _strip_md_indent_le3(emitted_line0[f0_in:], f0_l, f0_c)
                    is_l0_fence = f0_ded is not None and _is_md_para_interrupting_fence(f0_ded)
                    open_indent = (
                        _fence_open_indent(emitted_line0[f0_in:], f0_l, f0_c)
                        if is_l0_fence
                        else 0
                    )
                    f_tail, next_shrink = _dedent_active_shrink(
                        chunk[f_next0:],
                        shrink_dir,
                        expand_tabs_cols=open_indent,
                        is_closed_fence=is_closed,
                        extra_cont=fence_extra_cont,
                    )
                    shrink_box[0] = next_shrink
                    if is_l0_fence and f0_ded is not None:
                        fence_ch = f0_ded[0]
                        open_len = 0
                        while open_len < len(f0_ded) and f0_ded[open_len] == fence_ch:
                            open_len += 1
                        f_open_off = len(emitted_line0) - len(f0_ded)
                        f_parts = [emitted_line0 + chunk[f_end0:f_next0]]
                        max_collision_run = 0
                        close_line_idx = -1
                        close_meta: tuple[str, int, int, int, int, int] | None = None
                        f_pos = 0
                        t_len = len(f_tail)
                        while f_pos < t_len:
                            fl_end, fl_next = _next_line_bounds(f_tail, f_pos)
                            f_parts.append(f_tail[f_pos:fl_next])
                            if f_tail[f_pos] not in "\r\n":
                                m_cnt, fc_after, fc_left, _fc_col = _match_containers_prefix_ex(
                                    f_tail,
                                    f_pos,
                                    fl_end,
                                    fence_cont,
                                    allow_blank_list=False,
                                )
                                if m_cnt == len(fence_cont):
                                    em_col = _str_end_col(f_tail[f_pos:fc_after]) + fc_left
                                    is_close_line = is_closed and fl_next == t_len
                                    if is_close_line:
                                        close_line_idx = len(f_parts) - 1
                                        close_meta = (
                                            f_tail[f_pos:fc_after],
                                            fc_left,
                                            em_col,
                                            fc_after,
                                            fl_end,
                                            fl_next,
                                        )
                                    else:
                                        chk_s = _strip_md_indent_le3(
                                            f_tail[fc_after:fl_end],
                                            fc_left,
                                            em_col,
                                        )
                                        if chk_s is not None and chk_s.startswith(fence_ch):
                                            r_len = 0
                                            while r_len < len(chk_s) and chk_s[r_len] == fence_ch:
                                                r_len += 1
                                            if (
                                                r_len >= open_len
                                                and not chk_s[r_len:].strip(" \t")
                                                and r_len > max_collision_run
                                            ):
                                                max_collision_run = r_len
                            f_pos = fl_next
                        if max_collision_run >= open_len:
                            target_len = max_collision_run + 1
                            f_parts[0] = (
                                emitted_line0[:f_open_off]
                                + (fence_ch * target_len)
                                + emitted_line0[f_open_off + open_len :]
                                + chunk[f_end0:f_next0]
                            )
                            if is_closed and close_line_idx != -1 and close_meta is not None:
                                c_pfx, c_left, c_col, c_sp, c_end, c_next = close_meta
                                chk_c = _strip_md_indent_le3(f_tail[c_sp:c_end], c_left, c_col)
                                if chk_c is not None and chk_c.startswith(fence_ch):
                                    c_run = 0
                                    while c_run < len(chk_c) and chk_c[c_run] == fence_ch:
                                        c_run += 1
                                    if c_run < target_len:
                                        f_parts[close_line_idx] = (
                                            c_pfx
                                            + (fence_ch * target_len)
                                            + chk_c[c_run:]
                                            + f_tail[c_end:c_next]
                                        )
                        chunk = "".join(f_parts)
                    else:
                        chunk = emitted_line0 + chunk[f_end0:f_next0] + f_tail
                elif (
                    kind == "fence"
                    and fence_extra > 0
                    and skip_to < len(chunk)
                    and chunk[skip_to] in ("`", "~")
                ):
                    f_end0, f_next0 = _next_line_bounds(chunk, 0)
                    fence_ch = chunk[skip_to]
                    open_len = 0
                    while skip_to + open_len < f_end0 and chunk[skip_to + open_len] == fence_ch:
                        open_len += 1
                    f_parts = [w_pfx + chunk[skip_to:f_next0]]
                    max_collision_run = 0
                    close_line_idx = -1
                    close_meta = None
                    f_pos = f_next0
                    c_len = len(chunk)
                    while f_pos < c_len:
                        fl_end, fl_next = _next_line_bounds(chunk, f_pos)
                        if chunk[f_pos] in "\r\n":
                            f_parts.append(chunk[f_pos:fl_next])
                            f_pos = fl_next
                            continue
                        m_cnt, fc_after, fc_left, fc_col = _match_containers_prefix_ex(
                            chunk,
                            f_pos,
                            fl_end,
                            top_kept_cont,
                            allow_blank_list=False,
                        )
                        if m_cnt < len(top_kept_cont):
                            f_parts.append(chunk[f_pos:fl_next])
                            f_pos = fl_next
                            continue
                        sp_pos, new_left, new_col = _strip_cols_after_cont(
                            chunk,
                            fc_after,
                            fl_end,
                            fc_left,
                            fc_col,
                            fence_extra,
                        )
                        norm_pfx = _norm_container_prefix(chunk, f_pos, fl_end, top_kept_cont)
                        em_col = _str_end_col(norm_pfx) + new_left
                        is_close_line = is_closed and fl_next == c_len
                        if is_close_line:
                            exp_close = _expand_leading_structural_tabs(
                                chunk,
                                sp_pos,
                                fl_end,
                                new_col,
                                max_cols=max(0, 4 - new_left),
                            )
                            f_parts.append(
                                norm_pfx + (" " * new_left) + exp_close + chunk[fl_end:fl_next]
                            )
                            close_line_idx = len(f_parts) - 1
                            close_meta_exp = (norm_pfx, new_left, em_col, exp_close, fl_end, fl_next)
                        else:
                            f_parts.append(norm_pfx + (" " * new_left) + chunk[sp_pos:fl_next])
                            chk_s = _strip_md_indent_le3(
                                chunk[sp_pos:fl_end],
                                new_left,
                                em_col,
                            )
                            if chk_s is not None and chk_s.startswith(fence_ch):
                                r_len = 0
                                while r_len < len(chk_s) and chk_s[r_len] == fence_ch:
                                    r_len += 1
                                if (
                                    r_len >= open_len
                                    and not chk_s[r_len:].strip(" \t")
                                    and r_len > max_collision_run
                                ):
                                    max_collision_run = r_len
                        f_pos = fl_next
                    if max_collision_run >= open_len:
                        target_len = max_collision_run + 1
                        f_parts[0] = (
                            w_pfx
                            + (fence_ch * target_len)
                            + chunk[skip_to + open_len : f_next0]
                        )
                        if is_closed and close_line_idx != -1 and close_meta_exp is not None:
                            c_pfx, c_left, c_col, c_exp, c_end, c_next = close_meta_exp
                            chk_c = _strip_md_indent_le3(c_exp, c_left, c_col)
                            if chk_c is not None and chk_c.startswith(fence_ch):
                                c_run = 0
                                while c_run < len(chk_c) and chk_c[c_run] == fence_ch:
                                    c_run += 1
                                if c_run < target_len:
                                    f_parts[close_line_idx] = (
                                        c_pfx
                                        + (fence_ch * target_len)
                                        + chk_c[c_run:]
                                        + chunk[c_end:c_next]
                                    )
                    chunk = "".join(f_parts)
                    shrink_box[0] = shrink_dir
                elif shrink_dir is not None:
                    _l0_end, l0_next = _next_line_bounds(chunk, 0)
                    l0_out = w_pfx + chunk[skip_to:l0_next]
                    if l0_next < len(chunk):
                        tail_out, shrink_box[0] = _dedent_active_shrink(
                            chunk[l0_next:],
                            shrink_dir,
                            expand_tabs_cols=4 if kind == "indented_code" else 0,
                        )
                        chunk = l0_out + tail_out
                    else:
                        chunk = l0_out
                        shrink_box[0] = shrink_dir
                else:
                    chunk = w_pfx + chunk[skip_to:]
                    shrink_box[0] = None
            elif shrink_box[0] is not None:
                prev_shrink = shrink_box[0]
                orig_inner_cont = prev_shrink.orig_inner_cont
                shrunk_cont = prev_shrink.shrunk_cont
                outer_cont = prev_shrink.outer_cont
                if kind == "indented_code" and chunk:
                    l0_end, l0_next = _next_line_bounds(chunk, 0)
                    m0, _f0_after, _f0_left, _f0_col = _match_containers_prefix_ex(
                        chunk,
                        0,
                        l0_end,
                        orig_inner_cont,
                        allow_blank_list=False,
                    )
                    if m0 == len(orig_inner_cont):
                        l0_out, s_after0 = _dedent_active_shrink(
                            chunk[:l0_next],
                            prev_shrink,
                            expand_tabs_cols=4,
                            expand_containers=True,
                        )
                        tail_out, shrink_box[0] = _dedent_active_shrink(
                            chunk[l0_next:],
                            s_after0,
                            expand_tabs_cols=4,
                        )
                        chunk = l0_out + tail_out
                    else:
                        shrink_box[0] = None
                        m_s, _sc_after, _sc_left, _sc_col = _match_containers_prefix_ex(
                            chunk,
                            0,
                            l0_end,
                            shrunk_cont,
                            allow_blank_list=False,
                        )
                        if m_s == len(shrunk_cont):
                            m_o, o_after, o_left, o_col = _match_containers_prefix_ex(
                                chunk,
                                0,
                                l0_end,
                                outer_cont,
                                allow_blank_list=False,
                            )
                            if (
                                m_o == len(outer_cont)
                                and _strip_md_indent_le3(chunk[o_after:l0_end], o_left, o_col)
                                is None
                            ):
                                merged_raw, m_idx = _merge_following_indented_code(
                                    segments,
                                    seg_idx,
                                    outer_cont,
                                )
                                merged_ic = _strip_data_uri_plain(merged_raw, escape_md=False)
                                ml0_end, _ml0_next = _next_line_bounds(merged_ic, 0)
                                out.append(
                                    _convert_pulled_up_indented_code(
                                        merged_ic,
                                        0,
                                        len(merged_ic),
                                        _norm_container_prefix(
                                            merged_ic,
                                            0,
                                            ml0_end,
                                            outer_cont,
                                        ),
                                        outer_cont,
                                    )
                                )
                                seg_idx = m_idx + 1
                                continue
                elif kind == "fence" and chunk:
                    f_end0, f_next0 = _next_line_bounds(chunk, 0)
                    m0, _f0_orig_after, _f0_orig_left, _f0_orig_col = _match_containers_prefix_ex(
                        chunk,
                        0,
                        f_end0,
                        orig_inner_cont,
                        allow_blank_list=False,
                    )
                    if m0 == len(orig_inner_cont):
                        l0_out, s_after0 = _dedent_active_shrink(
                            chunk[:f_next0],
                            prev_shrink,
                            expand_tabs_cols=4,
                            expand_containers=True,
                        )
                        l0_out_end, _l0_out_next = _next_line_bounds(l0_out, 0)
                        fc_last_bq, fc_prev_bq, fc_last_list = _container_indices(shrunk_cont)
                        f0_in, fence_cont, f0_l, _f0_k, f0_c = _advance_line_containers_ex(
                            l0_out,
                            0,
                            l0_out_end,
                            shrunk_cont,
                            active_has_bq=(fc_last_bq >= 0),
                            active_last_bq_idx=fc_last_bq,
                            active_prev_bq_idx=fc_prev_bq,
                            active_last_list_idx=fc_last_list,
                        )
                        fence_extra_cont = (
                            fence_cont[len(shrunk_cont) :]
                            if len(fence_cont) >= len(shrunk_cont)
                            else ()
                        )
                        f0_ded = _strip_md_indent_le3(l0_out[f0_in:l0_out_end], f0_l, f0_c)
                        is_l0_fence = f0_ded is not None and _is_md_para_interrupting_fence(f0_ded)
                        open_indent = (
                            _fence_open_indent(l0_out[f0_in:l0_out_end], f0_l, f0_c)
                            if is_l0_fence
                            else 0
                        )
                        tail_out, shrink_box[0] = _dedent_active_shrink(
                            chunk[f_next0:],
                            s_after0,
                            expand_tabs_cols=open_indent,
                            is_closed_fence=is_closed,
                            extra_cont=fence_extra_cont,
                        )
                        chunk = l0_out + tail_out
                        f_end0, f_next0 = _next_line_bounds(chunk, 0)
                        if is_l0_fence and f0_ded is not None and len(fence_cont) >= len(shrunk_cont):
                            fence_ch = f0_ded[0]
                            open_len = 0
                            while open_len < len(f0_ded) and f0_ded[open_len] == fence_ch:
                                open_len += 1
                            f_open_off = f_end0 - len(f0_ded)
                            f_parts = [chunk[:f_next0]]
                            max_collision_run = 0
                            close_line_idx = -1
                            close_meta = None
                            f_pos = f_next0
                            c_len = len(chunk)
                            while f_pos < c_len:
                                fl_end, fl_next = _next_line_bounds(chunk, f_pos)
                                f_parts.append(chunk[f_pos:fl_next])
                                if chunk[f_pos] not in "\r\n":
                                    mc, fca, fcl, _fcc = _match_containers_prefix_ex(
                                        chunk,
                                        f_pos,
                                        fl_end,
                                        fence_cont,
                                        allow_blank_list=False,
                                    )
                                    if mc == len(fence_cont):
                                        emc = _str_end_col(chunk[f_pos:fca]) + fcl
                                        is_cl = is_closed and fl_next == c_len
                                        if is_cl:
                                            close_line_idx = len(f_parts) - 1
                                            close_meta = (
                                                chunk[f_pos:fca],
                                                fcl,
                                                emc,
                                                fca,
                                                fl_end,
                                                fl_next,
                                            )
                                        else:
                                            chk_s = _strip_md_indent_le3(
                                                chunk[fca:fl_end],
                                                fcl,
                                                emc,
                                            )
                                            if chk_s is not None and chk_s.startswith(fence_ch):
                                                rl = 0
                                                while rl < len(chk_s) and chk_s[rl] == fence_ch:
                                                    rl += 1
                                                if (
                                                    rl >= open_len
                                                    and not chk_s[rl:].strip(" \t")
                                                    and rl > max_collision_run
                                                ):
                                                    max_collision_run = rl
                                f_pos = fl_next
                            if max_collision_run >= open_len:
                                target_len = max_collision_run + 1
                                f_parts[0] = (
                                    chunk[:f_open_off]
                                    + (fence_ch * target_len)
                                    + chunk[f_open_off + open_len : f_next0]
                                )
                                if is_closed and close_line_idx != -1 and close_meta is not None:
                                    cp, cl, cc, cs, ce, cn = close_meta
                                    chk_c = _strip_md_indent_le3(chunk[cs:ce], cl, cc)
                                    if chk_c is not None and chk_c.startswith(fence_ch):
                                        cr = 0
                                        while cr < len(chk_c) and chk_c[cr] == fence_ch:
                                            cr += 1
                                        if cr < target_len:
                                            f_parts[close_line_idx] = (
                                                cp
                                                + (fence_ch * target_len)
                                                + chk_c[cr:]
                                                + chunk[ce:cn]
                                            )
                                chunk = "".join(f_parts)
                    else:
                        shrink_box[0] = None
                        m_s, _sc_after, _sc_left, _sc_col = _match_containers_prefix_ex(
                            chunk,
                            0,
                            f_end0,
                            shrunk_cont,
                            allow_blank_list=False,
                        )
                        if m_s == len(shrunk_cont):
                            m_o, o_after, o_left, o_col = _match_containers_prefix_ex(
                                chunk,
                                0,
                                f_end0,
                                outer_cont,
                                allow_blank_list=False,
                            )
                            if m_o == len(outer_cont):
                                outer_ded = _strip_md_indent_le3(
                                    chunk[o_after:f_end0],
                                    o_left,
                                    o_col,
                                )
                                if (
                                    outer_ded is not None
                                    and outer_ded
                                    and outer_ded[0] in ("`", "~")
                                    and _is_md_para_interrupting_fence(outer_ded)
                                ):
                                    fence_ch = outer_ded[0]
                                    open_len = 0
                                    while (
                                        open_len < len(outer_ded)
                                        and outer_ded[open_len] == fence_ch
                                    ):
                                        open_len += 1
                                    removed_indent = o_left
                                    r_col = o_col
                                    for r_idx in range(o_after, f_end0 - len(outer_ded)):
                                        if chunk[r_idx] == "\t":
                                            step = 4 - (r_col % 4)
                                            removed_indent += step
                                            r_col += step
                                        else:
                                            removed_indent += 1
                                            r_col += 1
                                    outer_pfx0 = _norm_container_prefix(
                                        chunk,
                                        0,
                                        f_end0,
                                        outer_cont,
                                    )
                                    f_parts = [outer_pfx0 + outer_ded + chunk[f_end0:f_next0]]
                                    max_collision_run = 0
                                    close_line_idx = -1
                                    close_meta_exp = None
                                    f_pos = f_next0
                                    c_len = len(chunk)
                                    while f_pos < c_len:
                                        fl_end, fl_next = _next_line_bounds(chunk, f_pos)
                                        if chunk[f_pos] in "\r\n":
                                            f_parts.append(chunk[f_pos:fl_next])
                                            f_pos = fl_next
                                            continue
                                        mc, fca, fcl, fcc = _match_containers_prefix_ex(
                                            chunk,
                                            f_pos,
                                            fl_end,
                                            outer_cont,
                                            allow_blank_list=False,
                                        )
                                        if mc < len(outer_cont):
                                            f_parts.append(chunk[f_pos:fl_next])
                                            f_pos = fl_next
                                            continue
                                        sp_pos, new_left, new_col = _strip_cols_after_cont(
                                            chunk,
                                            fca,
                                            fl_end,
                                            fcl,
                                            fcc,
                                            removed_indent,
                                        )
                                        norm_pfx = _norm_container_prefix(
                                            chunk,
                                            f_pos,
                                            fl_end,
                                            outer_cont,
                                        )
                                        em_col = _str_end_col(norm_pfx) + new_left
                                        is_cl = is_closed and fl_next == c_len
                                        if is_cl:
                                            exp_close = _expand_leading_structural_tabs(
                                                chunk,
                                                sp_pos,
                                                fl_end,
                                                new_col,
                                                max_cols=max(0, 4 - new_left),
                                            )
                                            f_parts.append(
                                                norm_pfx
                                                + (" " * new_left)
                                                + exp_close
                                                + chunk[fl_end:fl_next]
                                            )
                                            close_line_idx = len(f_parts) - 1
                                            close_meta_exp = (
                                                norm_pfx,
                                                new_left,
                                                em_col,
                                                exp_close,
                                                fl_end,
                                                fl_next,
                                            )
                                        else:
                                            f_parts.append(
                                                norm_pfx
                                                + (" " * new_left)
                                                + chunk[sp_pos:fl_next]
                                            )
                                            chk_s = _strip_md_indent_le3(
                                                chunk[sp_pos:fl_end],
                                                new_left,
                                                em_col,
                                            )
                                            if chk_s is not None and chk_s.startswith(fence_ch):
                                                rl = 0
                                                while rl < len(chk_s) and chk_s[rl] == fence_ch:
                                                    rl += 1
                                                if (
                                                    rl >= open_len
                                                    and not chk_s[rl:].strip(" \t")
                                                    and rl > max_collision_run
                                                ):
                                                    max_collision_run = rl
                                        f_pos = fl_next
                                    if max_collision_run >= open_len:
                                        target_len = max_collision_run + 1
                                        f_parts[0] = (
                                            outer_pfx0
                                            + (fence_ch * target_len)
                                            + outer_ded[open_len:]
                                            + chunk[f_end0:f_next0]
                                        )
                                        if (
                                            is_closed
                                            and close_line_idx != -1
                                            and close_meta_exp is not None
                                        ):
                                            cp, cl, cc, c_exp, ce, cn = close_meta_exp
                                            chk_c = _strip_md_indent_le3(c_exp, cl, cc)
                                            if chk_c is not None and chk_c.startswith(fence_ch):
                                                cr = 0
                                                while cr < len(chk_c) and chk_c[cr] == fence_ch:
                                                    cr += 1
                                                if cr < target_len:
                                                    f_parts[close_line_idx] = (
                                                        cp
                                                        + (fence_ch * target_len)
                                                        + chk_c[cr:]
                                                        + chunk[ce:cn]
                                                    )
                                    chunk = "".join(f_parts)
                elif chunk:
                    l0_end, l0_next = _next_line_bounds(chunk, 0)
                    l0_out, s_after0 = _dedent_active_shrink(
                        chunk[:l0_next],
                        prev_shrink,
                        expand_tabs_cols=4,
                        expand_containers=True,
                    )
                    tail_out, shrink_box[0] = _dedent_active_shrink(
                        chunk[l0_next:],
                        s_after0,
                        expand_tabs_cols=4,
                    )
                    chunk = l0_out + tail_out
                else:
                    chunk, shrink_box[0] = _dedent_active_shrink(
                        chunk,
                        prev_shrink,
                        expand_tabs_cols=4,
                    )
            out.append(_strip_data_uri_plain(chunk, escape_md=False))
        else:
            carry_out.clear()
            next_seg_head = ""
            if seg_idx + 1 < num_segs:
                nxt_chunk = segments[seg_idx + 1][1]
                nxt_end, _ = _next_line_bounds(nxt_chunk, 0)
                next_seg_head = nxt_chunk[:nxt_end]
            init_cont, after_eol = seg_contexts[seg_idx]
            if shrink_box[0] is not None:
                prev_orig = shrink_box[0].orig_inner_cont
                prev_cols = shrink_box[0].shrink_cols
                chunk, shrink_box[0] = _dedent_active_shrink(
                    chunk,
                    shrink_box[0],
                    starts_after_block_eol=after_eol,
                    expand_tabs_cols=4,
                    expand_containers=True,
                    allow_lazy_exit=True,
                )
                if len(init_cont) >= len(prev_orig) and all(
                    a[1] == b[1] and (a[0] == b[0] or (a[0] != "bq" and b[0] != "bq"))
                    for a, b in zip(init_cont, prev_orig)
                ):
                    idx_s = len(prev_orig) - 1
                    init_cont = (
                        init_cont[:idx_s]
                        + ((init_cont[idx_s][0], init_cont[idx_s][1] - prev_cols),)
                        + init_cont[idx_s + 1 :]
                    )
            out.append(
                _strip_data_uri_prose(
                    chunk,
                    ref_labels=non_data_refs,
                    data_img_ref_labels=data_img_refs,
                    all_ref_labels=all_refs,
                    next_seg_head=next_seg_head,
                    initial_containers=init_cont,
                    starts_after_block_eol=after_eol,
                    carry_out=carry_out,
                    shrink_box=shrink_box,
                )
            )
        seg_idx += 1
    return "".join(out)


def _next_line_bounds(s: str, pos: int, end: int | None = None) -> tuple[int, int]:
    """Return ``(content_end, next_pos)`` for the line starting at ``pos`` in O(1) amortized."""
    limit = len(s) if end is None else end
    match = _LINE_BREAK_RE.search(s, pos, limit)
    if match is None:
        return (limit, limit)
    return (match.start(), match.end())


def _collapse_consecutive_lists(containers: tuple[ContainerFrame, ...]) -> tuple[ContainerFrame, ...]:
    """Merge adjacent list frames so deeply nested list scans stay O(1) per line."""
    if len(containers) < 2:
        return containers
    out: list[ContainerFrame] = []
    for kind, width in containers:
        if kind != "bq" and out and out[-1][0] != "bq":
            out[-1] = (out[-1][0], out[-1][1] + width)
        else:
            out.append((kind, width))
    return tuple(out) if len(out) != len(containers) else containers


def _container_indices(containers: tuple[ContainerFrame, ...]) -> tuple[int, int, int]:
    """Return ``(last_bq_idx, prev_bq_idx, last_list_idx)`` in ``containers`` (``-1`` if absent)."""
    last_bq = -1
    prev_bq = -1
    last_list = -1
    for idx in range(len(containers) - 1, -1, -1):
        kind = containers[idx][0]
        if kind == "bq":
            if last_bq == -1:
                last_bq = idx
            elif prev_bq == -1:
                prev_bq = idx
        elif last_list == -1:
            last_list = idx
        if prev_bq != -1 and last_list != -1:
            break
    return (last_bq, prev_bq, last_list)


_MD_TYPE7_EXCLUDED_TAGS: frozenset[str] = frozenset({"pre", "script", "style", "textarea"})


def _is_indented_code_line(inner: str, leftover: int = 0, line_col: int = 0) -> bool:
    """Return True if ``inner`` has a non-blank token starting at relative column >= 4."""
    rel_col = leftover
    abs_col = line_col
    for ch in inner:
        if ch == " ":
            rel_col += 1
            abs_col += 1
        elif ch == "\t":
            step = 4 - (abs_col % 4)
            rel_col += step
            abs_col += step
        else:
            return rel_col >= 4
    return False


def _strip_md_indent_le3(inner: str, leftover: int = 0, line_col: int = 0) -> str | None:
    """Strip 0..3 relative indent columns (expanding tabs at ``line_col``); return ``None`` if >= 4."""
    rel_col = leftover
    if rel_col > 3:
        return None
    abs_col = line_col
    for i, ch in enumerate(inner):
        if ch == " ":
            rel_col += 1
            abs_col += 1
            if rel_col > 3:
                return None
        elif ch == "\t":
            step = 4 - (abs_col % 4)
            rel_col += step
            abs_col += step
            if rel_col > 3:
                return None
        else:
            return inner[i:]
    return ""


def _is_md_type7_html_block_line(inner: str, leftover: int = 0, line_col: int = 0) -> bool:
    """Return True if ``inner`` is a CommonMark §4.6 Type 7 HTML block line (O(len(inner)))."""
    dedented = _strip_md_indent_le3(inner, leftover, line_col)
    if dedented is None or not dedented or dedented[0] != "<":
        return False
    inner = dedented
    n = len(inner)
    i = 1
    if i >= n:
        return False
    if inner[i] == "/":
        i += 1
        if i >= n or not ("A" <= inner[i] <= "Z" or "a" <= inner[i] <= "z"):
            return False
        i += 1
        while i < n and (
            ("A" <= inner[i] <= "Z")
            or ("a" <= inner[i] <= "z")
            or ("0" <= inner[i] <= "9")
            or inner[i] == "-"
        ):
            i += 1
        while i < n and inner[i] in " \t":
            i += 1
        if i >= n or inner[i] != ">":
            return False
        i += 1
        while i < n and inner[i] in " \t":
            i += 1
        return i == n
    if not ("A" <= inner[i] <= "Z" or "a" <= inner[i] <= "z"):
        return False
    name_start = i
    i += 1
    while i < n and (
        ("A" <= inner[i] <= "Z")
        or ("a" <= inner[i] <= "z")
        or ("0" <= inner[i] <= "9")
        or inner[i] == "-"
    ):
        i += 1
    if inner[name_start:i].lower() in _MD_TYPE7_EXCLUDED_TAGS:
        return False
    while i < n:
        ws_start = i
        while i < n and inner[i] in " \t":
            i += 1
        if i >= n:
            return False
        ch = inner[i]
        if ch == "/":
            i += 1
            if i >= n or inner[i] != ">":
                return False
            i += 1
            while i < n and inner[i] in " \t":
                i += 1
            return i == n
        if ch == ">":
            i += 1
            while i < n and inner[i] in " \t":
                i += 1
            return i == n
        if i == ws_start:
            return False
        if not (ch.isascii() and (ch.isalpha() or ch in "_:")):
            return False
        i += 1
        while i < n and (
            ("A" <= inner[i] <= "Z")
            or ("a" <= inner[i] <= "z")
            or ("0" <= inner[i] <= "9")
            or inner[i] in "_.:-"
        ):
            i += 1
        val_ws_start = i
        while i < n and inner[i] in " \t":
            i += 1
        if i < n and inner[i] == "=":
            i += 1
            while i < n and inner[i] in " \t":
                i += 1
            if i >= n:
                return False
            vq = inner[i]
            if vq in ("'", '"'):
                q_end = inner.find(vq, i + 1)
                if q_end == -1:
                    return False
                i = q_end + 1
            else:
                v_start = i
                while i < n and inner[i] not in " \t\r\n\f\"'=<>`":
                    i += 1
                if i == v_start:
                    return False
        else:
            i = val_ws_start
    return False


def _drop_on_blank(containers: tuple[ContainerFrame, ...]) -> tuple[ContainerFrame, ...]:
    for idx, (kind, _width) in enumerate(containers):
        if kind in ("bq", "list_empty"):
            return containers[:idx]
    return containers


def _drop_empty_lists(containers: tuple[ContainerFrame, ...]) -> tuple[ContainerFrame, ...]:
    if not containers or containers[-1][0] != "list_empty":
        return containers
    for idx, (kind, _width) in enumerate(containers):
        if kind == "list_empty":
            return containers[:idx]
    return containers


def _drop_bq_on_blank(containers: tuple[ContainerFrame, ...]) -> tuple[ContainerFrame, ...]:
    for idx, (kind, _width) in enumerate(containers):
        if kind == "bq":
            return containers[:idx]
    return containers


def _is_md_html_block_start_inner(inner: str) -> bool:
    if "<" not in inner:
        return False
    if _MD_HTML_BLK_PREFIX_RE.match(inner) is not None:
        return True
    match = _MD_HTML_BLK_TAG_RE.match(inner)
    return match is not None and match.group(1).lower() in _MD_BLK_HTML_TAGS


def _is_md_cm_html_block_start_inner(inner: str) -> bool:
    """Return True iff ``inner`` starts a CommonMark 0.31.2 §4.6 HTML block (Types 1-6)."""
    if "<" not in inner:
        return False
    if _MD_HTML_BLK_PREFIX_RE.match(inner) is not None:
        return True
    if _MD_TYPE1_HTML_BLOCK_RE.match(inner) is not None:
        return True
    match = _MD_HTML_BLK_TAG_RE.match(inner)
    return match is not None and match.group(1).lower() in _MD_TYPE6_HTML_TAGS


def _can_lazy_continue(
    s: str,
    start: int,
    content_end: int,
    *,
    has_list_container: bool = False,
    first_unmatched_is_bq: bool = False,
    two_unmatched_bqs: bool = False,
    next_unmatched_is_list: bool = False,
    leftover: int = 0,
    line_col: int = 0,
) -> bool:
    """Return True iff ``s[start:content_end]`` is a non-blank CommonMark lazy continuation line."""
    raw = s[start:content_end]
    if not raw.strip(" \t"):
        return False
    line = _strip_md_indent_le3(raw, leftover, line_col)
    if line is None:
        if first_unmatched_is_bq:
            if not two_unmatched_bqs:
                return True
            stripped = raw.lstrip(" \t")
            if (
                _MD_ATX_START_RE.match(stripped) is not None
                or _MD_THEMATIC_BREAK_START_RE.match(stripped) is not None
                or _is_md_cm_html_block_start_inner(stripped)
                or _MD_LIST_MARKER_OPEN_RE.match(stripped) is not None
            ):
                return False
            if stripped and stripped[0] in ("`", "~"):
                fc = stripped[0]
                p = 1
                while p < len(stripped) and stripped[p] == fc:
                    p += 1
                if p >= 3 and not (fc == "`" and "`" in stripped[p:]):
                    return False
            return True
        if not has_list_container:
            return True
        stripped = raw.lstrip(" \t")
        if (
            _MD_BQ_START_RE.match(stripped) is not None
            or _MD_ATX_START_RE.match(stripped) is not None
            or _MD_THEMATIC_BREAK_START_RE.match(stripped) is not None
            or _is_md_cm_html_block_start_inner(stripped)
            or (
                (next_unmatched_is_list or two_unmatched_bqs)
                and _MD_LIST_MARKER_OPEN_RE.match(stripped) is not None
            )
        ):
            return False
        if stripped and stripped[0] in ("`", "~"):
            fc = stripped[0]
            p = 1
            while p < len(stripped) and stripped[p] == fc:
                p += 1
            if p >= 3 and not (fc == "`" and "`" in stripped[p:]):
                return False
        return True
    if (
        _MD_BQ_START_RE.match(line) is not None
        or _MD_ATX_START_RE.match(line) is not None
        or _MD_THEMATIC_BREAK_START_RE.match(line) is not None
    ):
        return False
    if line and line[0] in ("`", "~"):
        fc = line[0]
        p = 1
        while p < len(line) and line[p] == fc:
            p += 1
        if p >= 3 and not (fc == "`" and "`" in line[p:]):
            return False
    if _MD_LIST_MARKER_OPEN_RE.match(line) is not None:
        return False
    return not _is_md_cm_html_block_start_inner(line)


def _match_containers_prefix_ex(
    s: str,
    line_start: int,
    content_end: int,
    containers: tuple[ContainerFrame, ...],
    *,
    allow_blank_list: bool = True,
    last_bq_idx: int | None = None,
) -> tuple[int, int, int, int]:
    """Match leading frames of ``containers`` on ``s[line_start:content_end]``.

    Returns ``(matched_count, inner_start, leftover_spaces, p_col)``.
    """
    p = line_start
    p_col = 0
    leftover = 0
    matched = 0
    n_containers = len(containers)
    idx = 0
    while idx < n_containers:
        kind, width = containers[idx]
        if kind == "bq":
            q = p
            q_abs = p_col
            while q < content_end:
                ch = s[q]
                if ch == " ":
                    q += 1
                    q_abs += 1
                elif ch == "\t":
                    step = 4 - (q_abs % 4)
                    q += 1
                    q_abs += step
                else:
                    break
            if q >= content_end or s[q] != ">":
                break
            q += 1
            q_abs += 1
            leftover = 0
            if q < content_end and s[q] == " ":
                q += 1
                q_abs += 1
            elif q < content_end and s[q] == "\t":
                tab_step = 4 - (q_abs % 4)
                q += 1
                q_abs += tab_step
                leftover = max(0, tab_step - 1)
            p = q
            p_col = q_abs
            matched += 1
            idx += 1
        else:  # "list"
            q = p
            col = leftover
            abs_col = p_col
            while q < content_end and col < width:
                ch = s[q]
                if ch == " ":
                    col += 1
                    abs_col += 1
                    q += 1
                elif ch == "\t":
                    step = 4 - (abs_col % 4)
                    col += step
                    abs_col += step
                    q += 1
                else:
                    break
            if col >= width:
                p = q
                p_col = abs_col
                leftover = col - width
                matched += 1
                idx += 1
                continue
            r = q
            while r < content_end and s[r] in " \t":
                r += 1
            if r == content_end and allow_blank_list:
                if last_bq_idx is not None and idx > last_bq_idx:
                    matched += n_containers - idx
                    idx = n_containers
                else:
                    while idx < n_containers and containers[idx][0] != "bq":
                        matched += 1
                        idx += 1
                p = content_end
                p_col = abs_col
                leftover = 0
            break
    return (matched, p, leftover, p_col)


def _match_containers_prefix(
    s: str,
    line_start: int,
    content_end: int,
    containers: tuple[ContainerFrame, ...],
    *,
    allow_blank_list: bool = True,
    last_bq_idx: int | None = None,
) -> tuple[int, int, int]:
    """Match leading frames of ``containers`` on ``s[line_start:content_end]``.

    Returns ``(matched_count, inner_start, leftover_spaces)``.
    """
    matched, p, leftover, _p_col = _match_containers_prefix_ex(
        s,
        line_start,
        content_end,
        containers,
        allow_blank_list=allow_blank_list,
        last_bq_idx=last_bq_idx,
    )
    return (matched, p, leftover)


def _parse_new_containers_ex(
    s: str,
    start: int,
    content_end: int,
    *,
    in_paragraph: bool = False,
    initial_spaces: int = 0,
    start_col: int = 0,
) -> tuple[int, tuple[ContainerFrame, ...], int, int]:
    """Parse zero or more new CommonMark blockquote/list prefixes from ``start``."""
    p = start
    p_col = start_col
    leftover = initial_spaces
    frames: list[ContainerFrame] = []
    para = in_paragraph
    tb_checked = False
    tb_marker = ""
    tb_run_start = content_end
    tb_third = -1
    while p < content_end or leftover > 0:
        q = p
        q_col = leftover
        q_abs = p_col
        while q < content_end and q_col < 3:
            ch = s[q]
            if ch == " ":
                q += 1
                q_col += 1
                q_abs += 1
            elif ch == "\t":
                step = 4 - (q_abs % 4)
                if q_col + step > 3:
                    break
                q += 1
                q_col += step
                q_abs += step
            else:
                break
        if q_col > 3:
            break
        if q < content_end and s[q] == ">":
            q += 1
            q_abs += 1
            leftover = 0
            if q < content_end and s[q] == " ":
                q += 1
                q_abs += 1
            elif q < content_end and s[q] == "\t":
                tab_step = 4 - (q_abs % 4)
                q += 1
                q_abs += tab_step
                leftover = max(0, tab_step - 1)
            frames.append(("bq", 0))
            para = False
            p = q
            p_col = q_abs
            continue
        if q < content_end and s[q] in "*-_":
            if not tb_checked:
                tb_checked = True
                end_idx = content_end - 1
                while end_idx >= start and s[end_idx] in " \t":
                    end_idx -= 1
                if end_idx >= start and s[end_idx] in "*-_":
                    cand = s[end_idx]
                    seen_markers = 0
                    third_idx = -1
                    k = end_idx
                    while k >= start and (s[k] == cand or s[k] in " \t"):
                        if s[k] == cand:
                            seen_markers += 1
                            if seen_markers == 3:
                                third_idx = k
                        k -= 1
                    if third_idx != -1:
                        tb_marker = cand
                        tb_run_start = k + 1
                        tb_third = third_idx
            if s[q] == tb_marker and tb_run_start <= q <= tb_third:
                break
        list_re = _MD_PARA_LIST_MARKER_RE if para else _MD_LIST_MARKER_OPEN_RE
        marker = list_re.match(s, q, content_end)
        if marker is not None:
            after_marker = q
            while after_marker < marker.end() and s[after_marker] not in " \t":
                after_marker += 1
            marker_len = after_marker - q
            after_col = q_col + marker_len
            after_abs = q_abs + marker_len
            if after_marker >= content_end:
                frames.append(("list_empty", after_col + 1))
                p = content_end
                p_col = after_abs
                leftover = 0
                para = False
                continue
            ws_end = after_marker
            ws_abs = after_abs
            while ws_end < content_end and s[ws_end] in " \t":
                ws_abs += 1 if s[ws_end] == " " else (4 - (ws_abs % 4))
                ws_end += 1
            if ws_end >= content_end:
                frames.append(("list_empty", after_col + 1))
                p = content_end
                p_col = ws_abs
                leftover = 0
                para = False
                continue
            total_ws_cols = ws_abs - after_abs
            if total_ws_cols >= 5:
                frames.append(("list", after_col + 1))
                if s[after_marker] == " ":
                    p = after_marker + 1
                    p_col = after_abs + 1
                    leftover = 0
                else:
                    step = 4 - (after_abs % 4)
                    p = after_marker + 1
                    p_col = after_abs + step
                    leftover = max(0, step - 1)
            else:
                frames.append(("list", after_col + total_ws_cols))
                p = ws_end
                p_col = ws_abs
                leftover = 0
            para = False
            continue
        break
    return (p, tuple(frames), leftover, p_col)


def _parse_new_containers(
    s: str,
    start: int,
    content_end: int,
    *,
    in_paragraph: bool = False,
    initial_spaces: int = 0,
    start_col: int = 0,
) -> tuple[int, tuple[ContainerFrame, ...], int]:
    """Parse zero or more new CommonMark blockquote/list prefixes from ``start``."""
    p, frames, leftover, _p_col = _parse_new_containers_ex(
        s,
        start,
        content_end,
        in_paragraph=in_paragraph,
        initial_spaces=initial_spaces,
        start_col=start_col,
    )
    return (p, frames, leftover)


def _advance_line_containers_ex(
    s: str,
    line_start: int,
    content_end: int,
    active: tuple[ContainerFrame, ...],
    *,
    in_paragraph: bool = False,
    active_has_bq: bool | None = None,
    active_last_bq_idx: int | None = None,
    active_prev_bq_idx: int | None = None,
    active_last_list_idx: int | None = None,
) -> tuple[int, tuple[ContainerFrame, ...], int, int, int]:
    """Update active stack and return ``(inner_start, containers, leftover, kept_depth, line_col)``."""
    if active_last_bq_idx is None:
        if active_has_bq is False:
            last_bq_idx = -1
            prev_bq_idx = -1
            last_list_idx = len(active) - 1 if active else -1
        else:
            last_bq_idx, prev_bq_idx, last_list_idx = _container_indices(active)
    else:
        last_bq_idx = active_last_bq_idx
        if active_prev_bq_idx is None or active_last_list_idx is None:
            _lb, _pb, _ll = _container_indices(active)
            prev_bq_idx = _pb if active_prev_bq_idx is None else active_prev_bq_idx
            last_list_idx = _ll if active_last_list_idx is None else active_last_list_idx
        else:
            prev_bq_idx = active_prev_bq_idx
            last_list_idx = active_last_list_idx

    r = line_start
    while r < content_end and s[r] in " \t":
        r += 1
    if r == content_end:
        if last_bq_idx < 0 and not (active and active[-1][0] == "list_empty"):
            return (content_end, active, 0, len(active), 0)
        dropped = _drop_on_blank(active)
        return (content_end, dropped, 0, len(dropped), 0)

    matched, inner_start, leftover, inner_col = _match_containers_prefix_ex(
        s,
        line_start,
        content_end,
        active,
        allow_blank_list=True,
        last_bq_idx=last_bq_idx,
    )
    r_inner = inner_start
    while r_inner < content_end and s[r_inner] in " \t":
        r_inner += 1
    if r_inner == content_end:
        base_slice = active if matched == len(active) else active[:matched]
        new_active = (
            _drop_empty_lists(base_slice)
            if (base_slice and base_slice[-1][0] == "list_empty")
            else base_slice
        )
        return (inner_start, new_active, 0, len(new_active), inner_col)
    if (
        in_paragraph
        and matched < len(active)
        and _can_lazy_continue(
            s,
            inner_start,
            content_end,
            has_list_container=(last_list_idx >= matched),
            first_unmatched_is_bq=(active[matched][0] == "bq"),
            two_unmatched_bqs=(prev_bq_idx >= matched),
            next_unmatched_is_list=(matched + 1 < len(active) and active[matched + 1][0] != "bq"),
            leftover=leftover,
            line_col=inner_col,
        )
    ):
        return (inner_start, active, leftover, len(active), inner_col)
    if matched > 0 and active[matched - 1][0] == "list_empty":
        promoted_base: tuple[ContainerFrame, ...] = tuple(
            ("list", width) if kind == "list_empty" else (kind, width)
            for kind, width in active[:matched]
        )
    else:
        promoted_base = active[:matched]
    final_start, new_frames, final_leftover, final_col = _parse_new_containers_ex(
        s,
        inner_start,
        content_end,
        in_paragraph=(in_paragraph and matched == len(active)),
        initial_spaces=leftover,
        start_col=inner_col,
    )
    return (final_start, promoted_base + new_frames, final_leftover, matched, final_col)


def _advance_line_containers(
    s: str,
    line_start: int,
    content_end: int,
    active: tuple[ContainerFrame, ...],
    *,
    in_paragraph: bool = False,
    active_has_bq: bool | None = None,
    active_last_bq_idx: int | None = None,
    active_prev_bq_idx: int | None = None,
    active_last_list_idx: int | None = None,
) -> tuple[int, tuple[ContainerFrame, ...], int]:
    """Update active container stack for ``s[line_start:content_end]``."""
    inner_start, containers, leftover, _kept_depth, _line_col = _advance_line_containers_ex(
        s,
        line_start,
        content_end,
        active,
        in_paragraph=in_paragraph,
        active_has_bq=active_has_bq,
        active_last_bq_idx=active_last_bq_idx,
        active_prev_bq_idx=active_prev_bq_idx,
        active_last_list_idx=active_last_list_idx,
    )
    return (inner_start, containers, leftover)


def _strip_containers_from_line(line: str, containers: tuple[ContainerFrame, ...]) -> str:
    """Strip ``containers`` prefixes from ``line``, preserving partial tab indentation."""
    if not line or not containers:
        return line
    _matched, inner_start, leftover = _match_containers_prefix(
        line,
        0,
        len(line),
        containers,
        allow_blank_list=True,
    )
    if leftover:
        return " " * leftover + line[inner_start:]
    return line[inner_start:]


def _find_html_tag_end(
    s: str,
    start: int,
    end: int | None = None,
    *,
    strict_md: bool = False,
    last_dquote: int | None = None,
    last_squote: int | None = None,
    line_containers: tuple[ContainerFrame, ...] = (),
    has_bq: bool | None = None,
) -> tuple[int, bool]:
    """Scan HTML5 attributes from ``start`` (after tag name) to closing ``>``."""
    n = len(s) if end is None else end
    i = start
    state = "before_attr"
    quote = ""
    if not strict_md:
        check_bq = False
    elif has_bq is not None:
        check_bq = has_bq
    else:
        check_bq = any(kind == "bq" for kind, _ in line_containers)
    while i < n:
        ch = s[i]
        if check_bq and ch in "\r\n" and state != "quoted_val":
            if state == "unquoted_val":
                state = "before_attr"
            elif state == "attr_name":
                state = "after_attr_name"
            elif state == "self_closing":
                return (-1, False)
            _c_end, c_next = _next_line_bounds(s, i, n)
            if c_next >= n:
                return (-1, False)
            n_end, _ = _next_line_bounds(s, c_next, n)
            matched, n_inner, _left = _match_containers_prefix(
                s,
                c_next,
                n_end,
                line_containers,
                allow_blank_list=False,
            )
            if matched < len(line_containers):
                return (-1, False)
            i = n_inner
            continue
        if state == "before_attr":
            if ch in _HTML_WS:
                i += 1
            elif ch == "/":
                state = "self_closing"
                i += 1
            elif ch == ">":
                return (i, False)
            elif strict_md and not (ch.isalpha() or ch in "_:"):
                return (-1, False)
            else:
                state = "attr_name"
                i += 1
        elif state == "self_closing":
            if ch == ">":
                return (i, True)
            if strict_md:
                return (-1, False)
            if ch in _HTML_WS or ch == "/":
                i += 1
            else:
                state = "attr_name"
                i += 1
        elif state == "attr_name":
            if ch in _HTML_WS:
                state = "after_attr_name"
                i += 1
            elif ch == "=":
                state = "before_attr_val"
                i += 1
            elif ch == "/":
                state = "self_closing"
                i += 1
            elif ch == ">":
                return (i, False)
            elif strict_md and ch in "<`\"'":
                return (-1, False)
            else:
                i += 1
        elif state == "after_attr_name":
            if ch in _HTML_WS:
                i += 1
            elif ch == "=":
                state = "before_attr_val"
                i += 1
            elif ch == "/":
                state = "self_closing"
                i += 1
            elif ch == ">":
                return (i, False)
            elif strict_md and not (ch.isalpha() or ch in "_:"):
                return (-1, False)
            else:
                state = "attr_name"
                i += 1
        elif state == "before_attr_val":
            if ch in _HTML_WS:
                i += 1
            elif ch in ('"', "'"):
                quote = ch
                state = "quoted_val"
                i += 1
            elif ch == ">":
                return (i, False)
            elif strict_md and ch in "<`=":
                return (-1, False)
            else:
                state = "unquoted_val"
                i += 1
        elif state == "quoted_val":
            if strict_md:
                last_q = last_dquote if quote == '"' else last_squote
                if last_q is not None and i > last_q:
                    return (-1, False)
            quote_end = s.find(quote, i, n)
            if quote_end == -1:
                return (-1, False)
            if check_bq:
                scan = i
                while scan < quote_end:
                    c_end, c_next = _next_line_bounds(s, scan, quote_end)
                    if c_end >= quote_end:
                        break
                    n_end, _ = _next_line_bounds(s, c_next, n)
                    matched, _n_inner, _left = _match_containers_prefix(
                        s,
                        c_next,
                        n_end,
                        line_containers,
                        allow_blank_list=False,
                    )
                    if matched < len(line_containers):
                        return (-1, False)
                    scan = c_next
            i = quote_end + 1
            state = "before_attr"
        else:  # unquoted_val
            if ch in _HTML_WS:
                state = "before_attr"
                i += 1
            elif ch == ">":
                return (i, False)
            elif strict_md and ch in "<`\"'=":
                return (-1, False)
            else:
                i += 1
    return (-1, False)


def _find_html_close_tag(
    s: str,
    start: int,
    tag_lower: str,
    *,
    end: int | None = None,
) -> tuple[int, int]:
    """Find matching ``</tag_lower ...>`` starting at ``start``."""
    n = len(s) if end is None else end
    tag_len = len(tag_lower)
    pos = start
    while pos < n:
        lt = s.find("</", pos, n)
        if lt == -1:
            return (-1, -1)
        name_start = lt + 2
        name_end = name_start + tag_len
        if name_end < n:
            candidate = s[name_start:name_end]
            if candidate.isascii() and candidate.lower() == tag_lower and s[name_end] in (_HTML_WS + "/>"):
                gt, _ = _find_html_tag_end(s, name_end, n)
                return (lt, gt + 1) if gt != -1 else (-1, -1)
        pos = name_start
    return (-1, -1)


def _scan_rawtext_open_gt(
    s: str,
    start: int,
    end: int,
    state: tuple[str, str],
) -> tuple[int, bool, tuple[str, str]]:
    """Advance HTML5 start-tag scan across ``s[start:end]``; return ``(gt, self_closing, state)``."""
    tag_state, quote = state
    i = start
    while i < end:
        ch = s[i]
        if tag_state == "quoted_val":
            q_end = s.find(quote, i, end)
            if q_end == -1:
                return (-1, False, ("quoted_val", quote))
            i = q_end + 1
            tag_state = "before_attr"
            quote = ""
            continue
        if tag_state == "before_attr":
            if ch in _HTML_WS:
                i += 1
            elif ch == "/":
                tag_state = "self_closing"
                i += 1
            elif ch == ">":
                return (i, False, ("done", ""))
            else:
                tag_state = "attr_name"
                i += 1
        elif tag_state == "self_closing":
            if ch == ">":
                return (i, True, ("done", ""))
            if ch in _HTML_WS or ch == "/":
                i += 1
            else:
                tag_state = "attr_name"
                i += 1
        elif tag_state in ("attr_name", "after_attr_name"):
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
                return (i, False, ("done", ""))
            else:
                tag_state = "attr_name"
                i += 1
        elif tag_state == "before_attr_val":
            if ch in _HTML_WS:
                i += 1
            elif ch in ('"', "'"):
                quote = ch
                tag_state = "quoted_val"
                i += 1
            elif ch == ">":
                return (i, False, ("done", ""))
            else:
                tag_state = "unquoted_val"
                i += 1
        else:  # unquoted_val
            if ch in _HTML_WS:
                tag_state = "before_attr"
                i += 1
            elif ch == ">":
                return (i, False, ("done", ""))
            else:
                i += 1
    if tag_state == "unquoted_val":
        tag_state = "before_attr"
    elif tag_state == "attr_name":
        tag_state = "after_attr_name"
    return (-1, False, (tag_state, quote))


def _find_html_close_tag_state(
    s: str,
    start: int,
    tag_lower: str,
    end: int,
) -> tuple[int, tuple[str, str] | None]:
    """Find ``</tag_lower ...>`` within ``s[start:end]``, tracking unfinished closing tag state.

    Returns ``(close_end, None)`` when closed within ``end``, ``(-1, state)`` when a matching
    ``</tag_lower`` started on this line without reaching ``>``, or ``(-1, None)`` otherwise.
    """
    tag_len = len(tag_lower)
    pos = start
    while pos < end:
        lt = s.find("</", pos, end)
        if lt == -1:
            return (-1, None)
        name_start = lt + 2
        name_end = name_start + tag_len
        if name_end <= end:
            candidate = s[name_start:name_end]
            if (
                candidate.isascii()
                and candidate.lower() == tag_lower
                and (name_end == end or s[name_end] in (_HTML_WS + "/>"))
            ):
                gt, _self_closing, state = _scan_rawtext_open_gt(
                    s,
                    name_end,
                    end,
                    ("before_attr", ""),
                )
                if gt != -1:
                    return (gt + 1, None)
                return (-1, state)
        pos = name_start
    return (-1, None)


def _scan_comment_block(
    s: str,
    inner_start: int,
    content_end: int,
    next_pos: int,
    containers: tuple[ContainerFrame, ...],
    *,
    consume_closing_line: bool = True,
) -> tuple[int, bool]:
    """Scan a Type 2 HTML comment block line-by-line within ``containers`` in O(n)."""
    collapsed = _collapse_consecutive_lists(containers)
    if consume_closing_line:
        lt = s.find("<!--", inner_start, content_end)
        if lt != -1:
            if s.startswith("<!-->", lt) or s.startswith("<!--->", lt):
                return (content_end, True)
            if _HTML_COMMENT_END_RE.search(s, lt + 4, content_end) is not None:
                return (content_end, True)
    n = len(s)
    last_in_block_end = content_end
    scan = next_pos
    while scan < n:
        c_end, c_next = _next_line_bounds(s, scan)
        if collapsed:
            matched, c_inner, _left = _match_containers_prefix(
                s,
                scan,
                c_end,
                collapsed,
                allow_blank_list=True,
            )
            if matched < len(collapsed):
                return (last_in_block_end, False)
        else:
            c_inner = scan
        if not s[c_inner:c_end].strip(" \t"):
            if collapsed and collapsed[-1][0] == "bq":
                last_in_block_end = c_end
            scan = c_next
            continue
        last_in_block_end = c_end
        end_match = _HTML_COMMENT_END_RE.search(s, c_inner, c_end)
        if end_match is not None:
            return (c_end if consume_closing_line else end_match.end(), True)
        scan = c_next
    return (n, False)


def _scan_cm_type1_html_block(
    s: str,
    inner_start: int,
    content_end: int,
    next_pos: int,
    containers: tuple[ContainerFrame, ...],
) -> tuple[int, bool]:
    """Scan CommonMark 0.31.2 §4.6 Type 1 HTML block (pre/script/style/textarea) in O(n)."""
    collapsed = _collapse_consecutive_lists(containers)
    if _MD_TYPE1_HTML_END_RE.search(s, inner_start, content_end) is not None:
        return (content_end, True)
    n = len(s)
    last_in_block_end = content_end
    scan = next_pos
    while scan < n:
        c_end, c_next = _next_line_bounds(s, scan)
        if collapsed:
            matched, c_inner, _left = _match_containers_prefix(
                s,
                scan,
                c_end,
                collapsed,
                allow_blank_list=True,
            )
            if matched < len(collapsed):
                return (last_in_block_end, False)
        else:
            c_inner = scan
        if not s[c_inner:c_end].strip(" \t"):
            if collapsed and collapsed[-1][0] == "bq":
                last_in_block_end = c_end
            scan = c_next
            continue
        last_in_block_end = c_end
        if _MD_TYPE1_HTML_END_RE.search(s, c_inner, c_end) is not None:
            return (c_end, True)
        scan = c_next
    return (n, False)


def _scan_delimited_html_block(
    s: str,
    inner_start: int,
    content_end: int,
    next_pos: int,
    containers: tuple[ContainerFrame, ...],
    close_marker: str,
    *,
    search_offset: int = 0,
) -> tuple[int, bool]:
    """Scan CommonMark HTML block Types 3 (``?>``), 4 (``>``), or 5 (``]]>``) in O(n)."""
    collapsed = _collapse_consecutive_lists(containers)
    lt = s.find("<", inner_start, content_end)
    if lt != -1 and s.find(close_marker, lt + search_offset, content_end) != -1:
        return (content_end, True)
    n = len(s)
    last_in_block_end = content_end
    scan = next_pos
    while scan < n:
        c_end, c_next = _next_line_bounds(s, scan)
        if collapsed:
            matched, c_inner, _left = _match_containers_prefix(
                s,
                scan,
                c_end,
                collapsed,
                allow_blank_list=True,
            )
            if matched < len(collapsed):
                return (last_in_block_end, False)
        else:
            c_inner = scan
        if not s[c_inner:c_end].strip(" \t"):
            if collapsed and collapsed[-1][0] == "bq":
                last_in_block_end = c_end
            scan = c_next
            continue
        last_in_block_end = c_end
        if s.find(close_marker, c_inner, c_end) != -1:
            return (c_end, True)
        scan = c_next
    return (n, False)


def _scan_rawtext_block(
    s: str,
    content_end: int,
    next_pos: int,
    tag_lower: str,
    name_end: int,
    containers: tuple[ContainerFrame, ...],
    *,
    open_done: bool = False,
    consume_closing_line: bool = True,
    close_state: tuple[str, str] | None = None,
) -> tuple[int, bool, bool, str]:
    """Scan a Type 1 rawtext HTML block line-by-line within ``containers`` in O(n).

    Returns ``(end_pos, closed_cleanly, open_done, open_quote)``.
    """
    collapsed = _collapse_consecutive_lists(containers)
    n = len(s)
    last_in_block_end = content_end
    open_state: tuple[str, str] = ("done" if open_done else "before_attr", "")
    cur_close_state = close_state
    if not open_done and tag_lower != "plaintext":
        gt, self_closing, open_state = _scan_rawtext_open_gt(s, name_end, content_end, open_state)
        if gt != -1:
            open_done = True
            if self_closing:
                return (content_end, True, True, "")
            cend, cur_close_state = _find_html_close_tag_state(s, gt + 1, tag_lower, content_end)
            if cend != -1:
                return (content_end if consume_closing_line else cend, True, True, "")

    scan = next_pos
    while scan < n:
        c_end, c_next = _next_line_bounds(s, scan)
        if collapsed:
            matched, inner_start, _left = _match_containers_prefix(
                s,
                scan,
                c_end,
                collapsed,
                allow_blank_list=True,
            )
            if matched < len(collapsed):
                return (last_in_block_end, False, open_done, open_state[1] if not open_done else "")
        else:
            inner_start = scan
        if not s[inner_start:c_end].strip(" \t"):
            if collapsed and collapsed[-1][0] == "bq":
                last_in_block_end = c_end
            scan = c_next
            continue
        last_in_block_end = c_end
        if tag_lower != "plaintext":
            if not open_done:
                gt, self_closing, open_state = _scan_rawtext_open_gt(s, inner_start, c_end, open_state)
                if gt != -1:
                    open_done = True
                    if self_closing:
                        return (c_end, True, True, "")
                    cend, cur_close_state = _find_html_close_tag_state(s, gt + 1, tag_lower, c_end)
                    if cend != -1:
                        return (c_end if consume_closing_line else cend, True, True, "")
            elif cur_close_state is not None:
                gt, _sc, cur_close_state = _scan_rawtext_open_gt(s, inner_start, c_end, cur_close_state)
                if gt != -1:
                    return (c_end if consume_closing_line else gt + 1, True, True, "")
            else:
                cend, cur_close_state = _find_html_close_tag_state(s, inner_start, tag_lower, c_end)
                if cend != -1:
                    return (c_end if consume_closing_line else cend, True, True, "")
        scan = c_next
    return (n, False, open_done, open_state[1] if not open_done else "")


def _match_md_fence_open(
    s: str,
    line_start: int,
    content_end: int,
    active_containers: tuple[ContainerFrame, ...] = (),
    *,
    in_paragraph: bool = False,
    active_has_bq: bool | None = None,
    active_last_bq_idx: int | None = None,
    active_prev_bq_idx: int | None = None,
    active_last_list_idx: int | None = None,
) -> tuple[str, int, tuple[ContainerFrame, ...]] | None:
    """Match a CommonMark fenced code block opener, including inside blockquotes/lists.

    Returns ``(fence_char, fence_len, containers)`` or ``None``.
    """
    inner_start, containers, leftover, _kept_depth, line_col = _advance_line_containers_ex(
        s,
        line_start,
        content_end,
        active_containers,
        in_paragraph=in_paragraph,
        active_has_bq=active_has_bq,
        active_last_bq_idx=active_last_bq_idx,
        active_prev_bq_idx=active_prev_bq_idx,
        active_last_list_idx=active_last_list_idx,
    )
    dedented = _strip_md_indent_le3(s[inner_start:content_end], leftover, line_col)
    if dedented is None or not dedented or dedented[0] not in ("`", "~"):
        return None
    fence_char = dedented[0]
    p = 1
    while p < len(dedented) and dedented[p] == fence_char:
        p += 1
    fence_len = p
    if fence_len < 3:
        return None
    if fence_char == "`" and "`" in dedented[p:]:
        return None
    return (fence_char, fence_len, containers)


def _is_md_fence_close_inner(inner: str, fence_char: str, min_len: int, *, line_col: int = 0) -> bool:
    dedented = _strip_md_indent_le3(inner, 0, line_col)
    if dedented is None or not dedented or dedented[0] != fence_char:
        return False
    p = 1
    n = len(dedented)
    while p < n and dedented[p] == fence_char:
        p += 1
    if p < min_len:
        return False
    while p < n:
        if dedented[p] not in " \t":
            return False
        p += 1
    return True


def _scan_md_fence_end_ex(
    s: str,
    after_open_pos: int,
    open_content_end: int,
    fence_char: str,
    fence_len: int,
    containers: tuple[ContainerFrame, ...],
) -> tuple[int, bool]:
    """Scan forward from ``after_open_pos`` and return ``(end_offset, is_closed)``."""
    collapsed = _collapse_consecutive_lists(containers)
    n = len(s)
    last_in_fence_end = open_content_end
    scan = after_open_pos
    while scan < n:
        c_end, c_next = _next_line_bounds(s, scan)
        matched, inner_start, leftover, p_col = _match_containers_prefix_ex(
            s,
            scan,
            c_end,
            collapsed,
            allow_blank_list=True,
        )
        if matched < len(collapsed):
            return (last_in_fence_end, False)
        rem = (" " * leftover + s[inner_start:c_end]) if leftover else s[inner_start:c_end]
        if not rem.strip(" \t"):
            if collapsed and collapsed[-1][0] == "bq":
                last_in_fence_end = c_end
            scan = c_next
            continue
        if _is_md_fence_close_inner(rem, fence_char, fence_len, line_col=p_col - leftover):
            return (c_end, True)
        last_in_fence_end = c_end
        scan = c_next
    return (n, False)


def _scan_md_fence_end(
    s: str,
    after_open_pos: int,
    open_content_end: int,
    fence_char: str,
    fence_len: int,
    containers: tuple[ContainerFrame, ...],
) -> int:
    """Scan forward from ``after_open_pos`` and return the end offset of the fenced block."""
    return _scan_md_fence_end_ex(s, after_open_pos, open_content_end, fence_char, fence_len, containers)[0]


def _iter_markdown_segments_ex(
    text: str,
    *,
    split_indented_code: bool = False,
    split_standalone_data_img: bool = False,
    initial_in_paragraph: bool = False,
    seg_contexts: list[tuple[tuple[ContainerFrame, ...], bool]] | None = None,
) -> list[tuple[str, str, bool]]:
    """Split Markdown into ``(kind, chunk, is_closed)`` in a single O(n) pass."""
    n = len(text)
    segments: list[tuple[str, str, bool]] = []
    active_containers: tuple[ContainerFrame, ...] = ()
    active_last_bq_idx = -1
    active_prev_bq_idx = -1
    active_last_list_idx = -1
    active_has_bq = False
    active_has_empty_list = False
    in_paragraph = initial_in_paragraph
    in_gfm_table = False
    prev_header_cols = 0
    ref_def_until = -1
    has_ref_colon = "]:" in text
    pass1_ref_cache: dict[str, object] = {}
    prose_start = 0
    prose_init_cont: tuple[ContainerFrame, ...] = ()
    prose_after_eol = False
    ic_start = -1
    ic_end = -1
    pos = 0
    while pos < n:
        content_end, next_pos = _next_line_bounds(text, pos)
        if text[pos] in "\r\n":
            if ic_start != -1:
                segments.append(("indented_code", text[ic_start:ic_end], True))
                if seg_contexts is not None:
                    seg_contexts.append(((), False))
                prose_init_cont = active_containers
                prose_after_eol = prose_start < n and text[prose_start] in "\r\n"
                ic_start = -1
            if (pos == 0 or text[pos - 1] in "\r\n") and (active_has_bq or active_has_empty_list):
                active_containers = _drop_on_blank(active_containers)
                active_last_bq_idx = -1
                active_prev_bq_idx = -1
                active_last_list_idx = len(active_containers) - 1
                active_has_bq = False
                active_has_empty_list = False
            in_paragraph = False
            in_gfm_table = False
            prev_header_cols = 0
            pos = next_pos
            continue
        if pos <= ref_def_until:
            in_paragraph = False
            prev_header_cols = 0
            pos = next_pos
            continue
        inner_start, line_containers, leftover, kept_depth, line_col = _advance_line_containers_ex(
            text,
            pos,
            content_end,
            active_containers,
            in_paragraph=in_paragraph,
            active_has_bq=active_has_bq,
            active_last_bq_idx=active_last_bq_idx,
            active_prev_bq_idx=active_prev_bq_idx,
            active_last_list_idx=active_last_list_idx,
        )
        same_block_container = (
            kept_depth == len(active_containers) and len(line_containers) == len(active_containers)
        )
        line_in_paragraph = in_paragraph and same_block_container
        inner = text[inner_start:content_end]
        if not inner.strip(" \t"):
            if ic_start != -1:
                segments.append(("indented_code", text[ic_start:ic_end], True))
                if seg_contexts is not None:
                    seg_contexts.append(((), False))
                prose_init_cont = active_containers
                prose_after_eol = prose_start < n and text[prose_start] in "\r\n"
                ic_start = -1
            if line_containers is not active_containers:
                active_containers = line_containers
                active_last_bq_idx, active_prev_bq_idx, active_last_list_idx = _container_indices(
                    active_containers
                )
                active_has_bq = active_last_bq_idx >= 0
                active_has_empty_list = bool(active_containers and active_containers[-1][0] == "list_empty")
            in_paragraph = False
            in_gfm_table = False
            prev_header_cols = 0
            pos = next_pos
            continue
        dedented = _strip_md_indent_le3(inner, leftover, line_col)
        if not line_in_paragraph and dedented is None:
            prev_active_containers = active_containers
            if line_containers is not active_containers:
                active_containers = line_containers
                active_last_bq_idx, active_prev_bq_idx, active_last_list_idx = _container_indices(
                    active_containers
                )
                active_has_bq = active_last_bq_idx >= 0
                active_has_empty_list = bool(active_containers and active_containers[-1][0] == "list_empty")
            if split_indented_code:
                if ic_start != -1 and not same_block_container:
                    segments.append(("indented_code", text[ic_start:ic_end], True))
                    if seg_contexts is not None:
                        seg_contexts.append(((), False))
                    prose_init_cont = prev_active_containers
                    prose_after_eol = prose_start < n and text[prose_start] in "\r\n"
                    ic_start = -1
                if ic_start == -1:
                    if pos > prose_start:
                        segments.append(("prose", text[prose_start:pos], True))
                        if seg_contexts is not None:
                            seg_contexts.append((prose_init_cont, prose_after_eol))
                    ic_start = pos
                ic_end = content_end
                prose_start = content_end
            in_paragraph = False
            in_gfm_table = False
            prev_header_cols = 0
            pos = next_pos
            continue
        if ic_start != -1:
            segments.append(("indented_code", text[ic_start:ic_end], True))
            if seg_contexts is not None:
                seg_contexts.append(((), False))
            prose_init_cont = active_containers
            prose_after_eol = prose_start < n and text[prose_start] in "\r\n"
            ic_start = -1
        fence = _match_md_fence_open(
            text,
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
            if pos > prose_start:
                segments.append(("prose", text[prose_start:pos], True))
                if seg_contexts is not None:
                    seg_contexts.append((prose_init_cont, prose_after_eol))
            fence_char, fence_len, containers = fence
            fence_end, is_closed = _scan_md_fence_end_ex(
                text,
                next_pos,
                content_end,
                fence_char,
                fence_len,
                containers,
            )
            segments.append(("fence", text[pos:fence_end], is_closed))
            if seg_contexts is not None:
                seg_contexts.append(((), False))
            if containers is not active_containers:
                active_containers = containers
                active_last_bq_idx, active_prev_bq_idx, active_last_list_idx = _container_indices(
                    active_containers
                )
                active_has_bq = active_last_bq_idx >= 0
                active_has_empty_list = bool(active_containers and active_containers[-1][0] == "list_empty")
            in_paragraph = False
            in_gfm_table = False
            prev_header_cols = 0
            prose_start = pos = fence_end
            prose_init_cont = active_containers
            prose_after_eol = prose_start < n and text[prose_start] in "\r\n"
            continue
        if line_containers is not active_containers:
            active_containers = line_containers
            active_last_bq_idx, active_prev_bq_idx, active_last_list_idx = _container_indices(
                active_containers
            )
            active_has_bq = active_last_bq_idx >= 0
            active_has_empty_list = bool(active_containers and active_containers[-1][0] == "list_empty")
        html_end = -1
        if dedented is not None:
            if _MD_COMMENT_BLOCK_RE.match(dedented) is not None:
                html_end, _closed = _scan_delimited_html_block(
                    text,
                    inner_start,
                    content_end,
                    next_pos,
                    active_containers,
                    "-->",
                    search_offset=0,
                )
            else:
                if _MD_TYPE1_HTML_BLOCK_RE.match(dedented) is not None:
                    html_end, _closed = _scan_cm_type1_html_block(
                        text,
                        inner_start,
                        content_end,
                        next_pos,
                        active_containers,
                    )
                else:
                    delim_match = _MD_DELIMITED_BLOCK_RE.match(dedented)
                    if delim_match is not None:
                        opener = delim_match.group(1)
                        if opener == "?":
                            close_marker, search_offset = "?>", 0
                        elif opener == "![CDATA[":
                            close_marker, search_offset = "]]>", 9
                        else:
                            close_marker, search_offset = ">", 3
                        html_end, _closed = _scan_delimited_html_block(
                            text,
                            inner_start,
                            content_end,
                            next_pos,
                            active_containers,
                            close_marker,
                            search_offset=search_offset,
                        )
                    else:
                        type6_match = _MD_HTML_BLK_TAG_RE.match(dedented)
                        is_type6 = (
                            type6_match is not None
                            and type6_match.group(1).lower() in _MD_TYPE6_HTML_TAGS
                        )
                        is_type7 = not line_in_paragraph and _is_md_type7_html_block_line(dedented)
                        if (
                            is_type7
                            and split_standalone_data_img
                            and dedented[:4].lower() == "<img"
                            and _scan_html_img_tag_at(dedented, 0) is not None
                        ):
                            is_type7 = False
                        if is_type6 or is_type7:
                            collapsed_t6 = _collapse_consecutive_lists(active_containers)
                            last_end = content_end
                            scan = next_pos
                            while scan < n:
                                s_end, s_next = _next_line_bounds(text, scan)
                                if collapsed_t6:
                                    matched, c_inner, _left = _match_containers_prefix(
                                        text,
                                        scan,
                                        s_end,
                                        collapsed_t6,
                                        allow_blank_list=False,
                                    )
                                    if matched < len(collapsed_t6):
                                        break
                                    rem = text[c_inner:s_end]
                                else:
                                    rem = text[scan:s_end]
                                if not rem.strip(" \t"):
                                    break
                                last_end = s_end
                                scan = s_next
                            html_end = last_end
        if html_end != -1:
            if pos > prose_start:
                segments.append(("prose", text[prose_start:pos], True))
                if seg_contexts is not None:
                    seg_contexts.append((prose_init_cont, prose_after_eol))
            segments.append(("html_block", text[pos:html_end], True))
            if seg_contexts is not None:
                seg_contexts.append(((), False))
            in_paragraph = False
            in_gfm_table = False
            prev_header_cols = 0
            prose_start = pos = html_end
            prose_init_cont = active_containers
            prose_after_eol = prose_start < n and text[prose_start] in "\r\n"
            continue
        is_atx = dedented is not None and _MD_ATX_START_RE.match(dedented) is not None
        is_tb = dedented is not None and _MD_THEMATIC_BREAK_START_RE.match(dedented) is not None
        if in_gfm_table:
            if same_block_container and dedented is not None and not is_atx and not is_tb:
                in_paragraph = False
                prev_header_cols = 0
                pos = next_pos
                continue
            in_gfm_table = False
        if (
            same_block_container
            and prev_header_cols > 0
            and dedented is not None
            and _gfm_table_delim_cell_count(dedented) == prev_header_cols
        ):
            in_gfm_table = True
            in_paragraph = False
            prev_header_cols = 0
            pos = next_pos
            continue
        if (
            not line_in_paragraph
            and has_ref_colon
            and dedented is not None
            and dedented[0] == "["
            and not is_atx
            and not is_tb
        ):
            def_end_pos = _match_pass1_ref_def_end(
                text,
                content_end,
                next_pos,
                inner,
                active_containers,
                active_last_bq_idx,
                active_prev_bq_idx,
                active_last_list_idx,
                active_has_bq,
                active_has_empty_list,
                pass1_ref_cache,
            )
            if def_end_pos != -1:
                ref_def_until = def_end_pos
                in_paragraph = False
                prev_header_cols = 0
                pos = next_pos
                continue
        is_setext_underline = (
            line_in_paragraph
            and dedented is not None
            and _MD_SETEXT_UNDERLINE_START_RE.match(dedented) is not None
            and (
                not active_containers
                or _match_containers_prefix_ex(
                    text,
                    pos,
                    content_end,
                    active_containers,
                    allow_blank_list=False,
                    last_bq_idx=active_last_bq_idx,
                )[0]
                == len(active_containers)
            )
        )
        in_paragraph = dedented is None or bool(not is_atx and not is_tb and not is_setext_underline)
        prev_header_cols = (
            len(_split_gfm_cells(dedented))
            if dedented is not None and not is_atx and not is_tb and not is_setext_underline
            else 0
        )
        pos = next_pos
    if ic_start != -1:
        segments.append(("indented_code", text[ic_start:ic_end], True))
        if seg_contexts is not None:
            seg_contexts.append(((), False))
        prose_init_cont = active_containers
        prose_after_eol = prose_start < n and text[prose_start] in "\r\n"
    if prose_start < n:
        segments.append(("prose", text[prose_start:n], True))
        if seg_contexts is not None:
            seg_contexts.append((prose_init_cont, prose_after_eol))
    return segments


def _iter_markdown_segments(text: str) -> list[tuple[str, str]]:
    """Split Markdown into ``("fence" | "html_block" | "prose", chunk)`` in a single O(n) pass."""
    return [(kind, chunk) for kind, chunk, _is_closed in _iter_markdown_segments_ex(text)]


def _analyze_markdown_fences(text: str) -> tuple[int, bool]:
    """Return ``(closed_fence_count, has_unclosed_fence)`` using the CommonMark segmenter."""
    if "```" not in text and "~~~" not in text:
        return (0, False)
    closed = 0
    has_unclosed = False
    for kind, _chunk, is_closed in _iter_markdown_segments_ex(text):
        if kind != "fence":
            continue
        if is_closed:
            closed += 1
        else:
            has_unclosed = True
    return (closed, has_unclosed)


def _split_fenced_segments(text: str) -> list[tuple[bool, str]]:
    segments: list[tuple[bool, str]] = []
    prose_parts: list[str] = []
    for kind, chunk in _iter_markdown_segments(text):
        if kind == "fence":
            if prose_parts:
                segments.append((False, "".join(prose_parts)))
                prose_parts.clear()
            segments.append((True, chunk))
        else:
            prose_parts.append(chunk)
    if prose_parts:
        segments.append((False, "".join(prose_parts)))
    return segments


def _strip_trailing_spaces_per_line(
    chunk: str,
    *,
    preserve_hard_breaks: bool = False,
    initial_containers: tuple[ContainerFrame, ...] = (),
    starts_after_block_eol: bool = False,
) -> str:
    if " " not in chunk and "\t" not in chunk:
        return chunk
    if not preserve_hard_breaks or ("  " not in chunk and "`" not in chunk):
        return "\n".join(line.rstrip(" \t") for line in chunk.split("\n"))
    lines = _parse_md_prose_lines(
        chunk,
        initial_containers=initial_containers,
        starts_after_block_eol=starts_after_block_eol,
    )
    if not lines:
        return chunk
    num_lines = len(lines)
    is_para_line = [False] * num_lines
    para_group = [-1] * num_lines
    para_ranges: list[tuple[int, int]] = []
    in_paragraph = False
    in_gfm_table = False
    prev_header_cols = 0
    has_ref_colon = "]:" in chunk
    ref_def_until = -1
    pass1_ref_cache: dict[str, object] = {}
    cur_group = -1
    cur_group_start = -1
    cur_group_end = -1

    def _close_group() -> None:
        nonlocal cur_group, cur_group_start, cur_group_end
        if cur_group != -1:
            para_ranges.append((cur_group_start, cur_group_end))
            cur_group = -1
            cur_group_start = -1
            cur_group_end = -1

    for idx, (
        pos,
        inner_start,
        c_end,
        next_pos,
        dedented,
        active_containers,
        kept_depth,
        prev_len,
        is_phys_setext,
    ) in enumerate(lines):
        if dedented == "":
            _close_group()
            in_paragraph = False
            in_gfm_table = False
            prev_header_cols = 0
            continue
        same_cont = kept_depth == prev_len and len(active_containers) == prev_len
        line_in_para_pre = in_paragraph and same_cont
        if pos <= ref_def_until:
            _close_group()
            in_paragraph = False
            prev_header_cols = 0
            continue
        is_atx = dedented is not None and _MD_ATX_START_RE.match(dedented) is not None
        is_tb = dedented is not None and _MD_THEMATIC_BREAK_START_RE.match(dedented) is not None
        if in_gfm_table:
            _close_group()
            if same_cont and dedented is not None and not is_atx and not is_tb:
                in_paragraph = False
                prev_header_cols = 0
                continue
            in_gfm_table = False
        if (
            same_cont
            and prev_header_cols > 0
            and dedented is not None
            and _gfm_table_delim_cell_count(dedented) == prev_header_cols
        ):
            if idx > 0 and is_para_line[idx - 1]:
                is_para_line[idx - 1] = False
                para_group[idx - 1] = -1
                if cur_group_start == idx - 1:
                    _close_group()
                elif cur_group != -1:
                    cur_group_end = idx - 2
                    _close_group()
            else:
                _close_group()
            in_gfm_table = True
            in_paragraph = False
            prev_header_cols = 0
            continue
        if (
            not line_in_para_pre
            and has_ref_colon
            and dedented is not None
            and dedented[0] == "["
            and not is_atx
            and not is_tb
        ):
            last_bq_idx, prev_bq_idx, last_list_idx = _container_indices(active_containers)
            def_end_pos = _match_pass1_ref_def_end(
                chunk,
                c_end,
                next_pos,
                chunk[inner_start:c_end],
                active_containers,
                last_bq_idx,
                prev_bq_idx,
                last_list_idx,
                last_bq_idx >= 0,
                bool(active_containers and active_containers[-1][0] == "list_empty"),
                pass1_ref_cache,
            )
            if def_end_pos != -1:
                _close_group()
                ref_def_until = def_end_pos
                in_paragraph = False
                prev_header_cols = 0
                continue
        is_setext = line_in_para_pre and is_phys_setext
        if is_atx or is_tb or is_setext or (not line_in_para_pre and dedented is None):
            _close_group()
            in_paragraph = False
            prev_header_cols = 0
            continue
        is_para_line[idx] = True
        if line_in_para_pre and cur_group != -1:
            para_group[idx] = cur_group
            cur_group_end = idx
        else:
            _close_group()
            cur_group = len(para_ranges)
            cur_group_start = idx
            cur_group_end = idx
            para_group[idx] = cur_group
        in_paragraph = True
        prev_header_cols = len(_split_gfm_cells(dedented)) if dedented is not None else 0
    _close_group()

    line_end_in_code_span = [False] * num_lines
    for g_start, g_end in para_ranges:
        if g_start >= g_end:
            continue
        p_start = lines[g_start][0]
        p_end = lines[g_end][2]
        slice_text = chunk[p_start:p_end]
        if "`" not in slice_text:
            continue
        span_map = _build_md_code_span_end(slice_text)
        if not span_map:
            continue
        spans = list(span_map.items())
        s_idx = 0
        num_spans = len(spans)
        for line_idx in range(g_start, g_end):
            rel_end = lines[line_idx][2] - p_start
            while s_idx < num_spans and spans[s_idx][1] <= rel_end:
                s_idx += 1
            if s_idx < num_spans and spans[s_idx][0] < rel_end < spans[s_idx][1]:
                line_end_in_code_span[line_idx] = True

    out: list[str] = []
    last_idx = num_lines - 1
    for idx, (
        pos,
        _inner_start,
        c_end,
        next_pos,
        dedented,
        _cont,
        _kept,
        _plen,
        _setext,
    ) in enumerate(lines):
        raw_line = chunk[pos:c_end]
        eol = chunk[c_end:next_pos]
        if line_end_in_code_span[idx]:
            out.append(raw_line)
            out.append(eol)
            continue
        if (
            idx < last_idx
            and is_para_line[idx]
            and is_para_line[idx + 1]
            and para_group[idx] == para_group[idx + 1]
            and raw_line.endswith("  ")
            and dedented != ""
        ):
            out.append(raw_line.rstrip(" ") + "  ")
        else:
            out.append(raw_line.rstrip(" \t"))
        out.append(eol)
    return "".join(out)


def _strip_invisible_chars(text: str, *, strip_nonprintable: bool = False) -> str:
    """Strip zero-width and control chars matching ``clean_markdown_text`` (and optionally non-printables)."""
    if not text:
        return ""
    cleaned = _LONE_SURROGATE_RE.sub("\ufffd", text)
    cleaned = _ZERO_WIDTH_RE.sub("", cleaned)
    cleaned = _CONTROL_CHARS_RE.sub("", cleaned)
    if strip_nonprintable and not cleaned.isascii():
        cleaned = "".join(ch for ch in cleaned if ch.isprintable() or ch.isspace())
    return cleaned


def clean_markdown_text(
    text: str,
    *,
    preserve_leading_indent: bool = False,
    preserve_hard_breaks: bool = False,
) -> str:
    """Normalize Markdown text by stripping data URIs, junk chars, and excess whitespace."""
    if not text:
        return ""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    normalized = _LONE_SURROGATE_RE.sub("\ufffd", normalized)
    normalized = _ZERO_WIDTH_RE.sub("", normalized)
    normalized = _CONTROL_CHARS_RE.sub("", normalized)
    if not preserve_leading_indent and normalized:
        n_norm = len(normalized)
        start_pos = 0
        while start_pos < n_norm:
            nl_pos = normalized.find("\n", start_pos)
            if nl_pos == -1:
                break
            if not normalized[start_pos:nl_pos].strip(" \t"):
                start_pos = nl_pos + 1
                continue
            break
        if start_pos:
            normalized = normalized[start_pos:]
        if normalized:
            first_nl = normalized.find("\n")
            first_line_end = len(normalized) if first_nl == -1 else first_nl
            if _match_md_fence_open(normalized, 0, first_line_end) is None:
                normalized = normalized.lstrip(" \t")
    normalized = strip_data_uri_images(normalized)
    if (
        "```" not in normalized
        and "~~~" not in normalized
        and "    " not in normalized
        and "\t" not in normalized
        and not (preserve_hard_breaks and "<" in normalized)
    ):
        normalized = _strip_trailing_spaces_per_line(
            normalized,
            preserve_hard_breaks=preserve_hard_breaks,
        )
        normalized = _MULTI_NEWLINE_RE.sub("\n\n", normalized)
        return normalized.strip("\n") if preserve_leading_indent else normalized.strip()
    seg_contexts: list[tuple[tuple[ContainerFrame, ...], bool]] = []
    segments = _iter_markdown_segments_ex(
        normalized,
        split_indented_code=True,
        seg_contexts=seg_contexts,
    )
    num_segs = len(segments)
    is_verbatim = [kind in ("fence", "indented_code") for kind, _chunk, _closed in segments]
    for i in range(1, num_segs - 1):
        if (
            segments[i][0] == "prose"
            and segments[i - 1][0] == "indented_code"
            and segments[i + 1][0] == "indented_code"
        ):
            p_chk = segments[i][1]
            if not p_chk or p_chk[0] not in "\r\n":
                continue
            cont, _after_eol = seg_contexts[i]
            _p0_e, p0_n = _next_line_bounds(p_chk, 0)
            p_pos = p0_n
            p_ok = True
            last_bq_ic = max(
                (k for k in range(len(cont)) if cont[k][0] == "bq"),
                default=-1,
            )
            bq_frames = cont[: last_bq_ic + 1] if last_bq_ic >= 0 else ()
            while p_pos < len(p_chk):
                pl_e, pl_n = _next_line_bounds(p_chk, p_pos)
                if p_chk[p_pos] in "\r\n":
                    if bq_frames:
                        p_ok = False
                        break
                    p_pos = pl_n
                    continue
                if bq_frames:
                    m_b, b_after, _b_left, _b_col = _match_containers_prefix_ex(
                        p_chk,
                        p_pos,
                        pl_e,
                        bq_frames,
                        allow_blank_list=False,
                    )
                    if m_b < len(bq_frames) or p_chk[b_after:pl_e].strip(" \t"):
                        p_ok = False
                        break
                elif p_chk[p_pos:pl_e].strip(" \t"):
                    p_ok = False
                    break
                p_pos = pl_n
            if not p_ok:
                continue
            ic_next = segments[i + 1][1]
            l0_end, _l0_next = _next_line_bounds(ic_next, 0)
            m_ic, ic_after, ic_left, ic_col = _match_containers_prefix_ex(
                ic_next,
                0,
                l0_end,
                cont,
                allow_blank_list=False,
            )
            if (
                m_ic == len(cont)
                and _strip_md_indent_le3(ic_next[ic_after:l0_end], ic_left, ic_col) is None
            ):
                is_verbatim[i] = True
    last_idx = num_segs - 1
    out: list[str] = []
    for idx, (kind, chunk, _closed) in enumerate(segments):
        if is_verbatim[idx]:
            cleaned = chunk.lstrip("\n") if idx == 0 else chunk
            if idx == last_idx:
                cleaned = cleaned.rstrip("\n")
        else:
            if preserve_hard_breaks and kind == "prose":
                cont, after_eol = seg_contexts[idx]
                cleaned = _strip_trailing_spaces_per_line(
                    chunk,
                    preserve_hard_breaks=True,
                    initial_containers=cont,
                    starts_after_block_eol=after_eol,
                )
            else:
                cleaned = _strip_trailing_spaces_per_line(chunk)
            cleaned = _MULTI_NEWLINE_RE.sub("\n\n", cleaned)
            if idx == 0:
                cleaned = cleaned.lstrip("\n") if preserve_leading_indent else cleaned.lstrip()
            if idx == last_idx:
                cleaned = cleaned.rstrip("\n") if preserve_leading_indent else cleaned.rstrip()
        out.append(cleaned)
    return "".join(out)


def is_md_html_or_autolink_open(text: str, idx: int) -> bool:
    """Return True if ``text[idx:]`` starts a CommonMark HTML opener or email autolink in O(N)."""
    n = len(text)
    if idx < 0 or idx + 1 >= n or text[idx] != "<":
        return False
    nxt = text[idx + 1]
    if (nxt.isascii() and nxt.isalpha()) or nxt in "/!?":
        return True
    if nxt not in _CM_EMAIL_LOCAL_CHARS:
        return False
    p = idx + 1
    while p < n and text[p] in _CM_EMAIL_LOCAL_CHARS:
        p += 1
    if p >= n or text[p] != "@":
        return False
    p += 1
    while True:
        label_start = p
        while p < n and text[p].isascii() and (text[p].isalnum() or text[p] == "-"):
            p += 1
        label_len = p - label_start
        if label_len == 0 or label_len > 63:
            return False
        if text[label_start] == "-" or text[p - 1] == "-":
            return False
        if p < n and text[p] == ".":
            p += 1
            continue
        return p < n and text[p] == ">"


def is_md_entity_at(text: str, idx: int) -> bool:
    """Return True if ``text[idx:]`` starts a CommonMark §2.5 character reference in O(1)."""
    n = len(text)
    if idx < 0 or idx + 2 >= n or text[idx] != "&":
        return False
    p = idx + 1
    if text[p] == "#":
        p += 1
        if p >= n:
            return False
        if text[p] in "xX":
            p += 1
            start = p
            limit = min(n, start + 6)
            while p < limit and text[p] in "0123456789abcdefABCDEF":
                p += 1
            return p > start and p < n and text[p] == ";"
        start = p
        limit = min(n, start + 7)
        while p < limit and "0" <= text[p] <= "9":
            p += 1
        return p > start and p < n and text[p] == ";"
    if not (text[p].isascii() and text[p].isalpha()):
        return False
    start = p
    p += 1
    limit = min(n, start + 32)
    while p < limit and text[p].isascii() and text[p].isalnum():
        p += 1
    if p <= start + 1 or p >= n or text[p] != ";":
        return False
    return text[start : p + 1] in _HTML5_ENTITIES


def escape_md_block_boundaries(text: str) -> str:
    """Escape line-leading HTML block openers and fenced-code runs in plain text in O(N)."""
    if not text or ("<" not in text and "`" not in text and "~" not in text):
        return text
    lines = text.split("\n")
    changed = False
    for idx, line in enumerate(lines):
        n = len(line)
        lead = 0
        while lead < 4 and lead < n and line[lead] == " ":
            lead += 1
        if lead > 3 or lead >= n:
            continue
        body = line[lead:]
        ch = body[0]
        if ch == "<" and is_md_html_or_autolink_open(body, 0):
            lines[idx] = f"{line[:lead]}\\{body}"
            changed = True
        elif ch in ("`", "~"):
            run_len = 1
            body_len = len(body)
            while run_len < body_len and body[run_len] == ch:
                run_len += 1
            if run_len >= 3:
                escaped_run = f"\\{ch}" * run_len
                lines[idx] = f"{line[:lead]}{escaped_run}{body[run_len:]}"
                changed = True
    return "\n".join(lines) if changed else text


def format_md_url(url: str) -> str:
    """Format a URL destination per CommonMark §6.3 (bare when safe, else angle-bracketed)."""
    if not url:
        return url
    url = _ZERO_WIDTH_RE.sub("", url)
    if not url:
        return url
    if "|" in url:
        url = url.replace("|", "%7C")
    needs_angle = url[0] == "<"
    if not needs_angle:
        depth = 0
        for ch in url:
            if ch <= " " or ch == "\x7f" or ch in "<>\\":
                needs_angle = True
                break
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth < 0:
                    needs_angle = True
                    break
        if depth != 0:
            needs_angle = True
    if needs_angle:
        escaped = (
            url.replace("\\", "%5C")
            .replace("<", "%3C")
            .replace(">", "%3E")
            .replace("\r", "%0D")
            .replace("\n", "%0A")
        )
        formatted = f"<{escaped}>"
    else:
        formatted = url
    if "&" in formatted:
        out: list[str] = []
        changed = False
        i = 0
        n = len(formatted)
        while i < n:
            if formatted[i] == "&" and is_md_entity_at(formatted, i):
                out.append(r"\&")
                changed = True
            else:
                out.append(formatted[i])
            i += 1
        if changed:
            return "".join(out)
    return formatted


_URL_LEAD_TRAIL_FORBIDDEN_RE = re.compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f\ud800-\udfff\ufffe\uffff]")
_URL_FORBIDDEN_CTRL_RE = re.compile(r"[\x00-\x1f\x7f\ud800-\udfff\ufffe\uffff]")


def _strip_https_prefix(resolved: str) -> str:
    return resolved[6:] if resolved.startswith("https://") else resolved


def _resolve_relative_base_whatwg(base_url: str, cleaned: str) -> str | None:
    """Resolve ``cleaned`` against a non-absolute ``base_url`` using ``ada_url``."""
    try:
        if cleaned and urlsplit(cleaned).scheme:
            return str(ada_url.URL(cleaned))
    except ValueError:
        return None
    if cleaned.startswith("//"):
        try:
            abs_res = str(ada_url.URL("https:" + cleaned))
        except ValueError:
            return None
        return _strip_https_prefix(abs_res)
    if base_url.startswith("//"):
        try:
            abs_res = ada_url.join_url("https:" + base_url, cleaned)
        except ValueError:
            return None
        return _strip_https_prefix(abs_res)
    origin = "https://tls-extract.invalid"
    if base_url.startswith("/"):
        try:
            abs_res = ada_url.join_url(origin + base_url, cleaned)
        except ValueError:
            return None
        return abs_res.removeprefix(origin)
    pad_seg = "__tlspad__"
    while pad_seg in base_url or pad_seg in cleaned:
        pad_seg += "x"
    n_up = (
        sum(
            1
            for seg in re.split(r"[/\\]", f"{base_url}/{cleaned}")
            if seg.lower() in ("..", "%2e.", ".%2e", "%2e%2e")
        )
        + 1
    )
    sentinel_base = origin + (f"/{pad_seg}" * n_up) + "/"
    try:
        abs_base = ada_url.join_url(sentinel_base, base_url)
        abs_res = ada_url.join_url(abs_base, cleaned)
    except ValueError:
        return None
    if not abs_res.startswith(origin + "/"):
        return abs_res
    if cleaned.startswith(("/", "\\")):
        return abs_res[len(origin) :]
    rest = abs_res[len(origin) :]
    q_idx = rest.find("?")
    h_idx = rest.find("#")
    if q_idx == -1:
        split_idx = h_idx
    elif h_idx == -1:
        split_idx = q_idx
    else:
        split_idx = min(q_idx, h_idx)
    if split_idx == -1:
        path, suffix = rest, ""
    else:
        path, suffix = rest[:split_idx], rest[split_idx:]
    seg_prefix = f"/{pad_seg}"
    kept = 0
    pos = 0
    while kept < n_up and path.startswith(seg_prefix, pos):
        end = pos + len(seg_prefix)
        if end == len(path) or path[end] == "/":
            kept += 1
            pos = end
        else:
            break
    went_up = n_up - kept
    rem = path[pos + 1 :] if pos < len(path) and path[pos] == "/" else path[pos:]
    result = ("../" * went_up) + rem + suffix
    return result if result else "./"


def resolve_url_whatwg(
    raw_url: str,
    base_url: str = "",
    *,
    resolve_fragments: bool = False,
    allow_empty: bool = False,
) -> str | None:
    """Resolve and validate a URL against ``base_url`` using WHATWG ``ada_url``."""
    if not isinstance(raw_url, str):
        return None
    if _URL_LEAD_TRAIL_FORBIDDEN_RE.search(raw_url) is not None:
        return None
    cleaned = raw_url.strip(" \t\r\n\f")
    if _URL_FORBIDDEN_CTRL_RE.search(cleaned) is not None:
        return None
    if not cleaned:
        if allow_empty and base_url:
            try:
                resolved = ada_url.join_url(base_url, "")
            except ValueError:
                try:
                    ada_url.URL(base_url)
                    return None
                except ValueError:
                    resolved = _resolve_relative_base_whatwg(base_url, "")
                    return resolved if resolved and is_safe_link_url(resolved) else None
            return resolved if is_safe_link_url(resolved) else None
        return None
    if not is_safe_link_url(cleaned):
        return None
    if cleaned.startswith("#"):
        if not resolve_fragments or not base_url:
            try:
                parsed_frag = ada_url.URL("https://tls-extract.invalid/" + cleaned)
            except ValueError:
                return None
            frag_part = parsed_frag.href.split("#", 1)[1] if "#" in parsed_frag.href else ""
            encoded = f"#{frag_part}"
            return encoded if is_safe_link_url(encoded) else None
        try:
            resolved = ada_url.join_url(base_url, cleaned)
        except ValueError:
            try:
                ada_url.URL(base_url)
                return None
            except ValueError:
                resolved = _resolve_relative_base_whatwg(base_url, cleaned)
                return resolved if resolved and is_safe_link_url(resolved) else None
        return resolved if is_safe_link_url(resolved) else None
    if base_url:
        try:
            resolved = ada_url.join_url(base_url, cleaned)
        except ValueError:
            try:
                ada_url.URL(base_url)
                return None
            except ValueError:
                resolved = _resolve_relative_base_whatwg(base_url, cleaned)
                return resolved if resolved and is_safe_link_url(resolved) else None
        return resolved if is_safe_link_url(resolved) else None
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return None
    if parsed.scheme:
        try:
            resolved = str(ada_url.URL(cleaned))
        except ValueError:
            return None
        return resolved if is_safe_link_url(resolved) else None
    return cleaned


def is_safe_link_url(url: str) -> bool:
    """Return True only for relative URLs or URLs using http, https, or mailto schemes."""
    if not isinstance(url, str):
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        return False
    cleaned = url.strip(" \t\r\n\f")
    if not cleaned:
        return False
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return False
    if parsed.scheme:
        return parsed.scheme.lower() in SAFE_LINK_SCHEMES
    # Guard against obfuscated pseudo-schemes containing whitespace before a colon (e.g. "java script:").
    prefix = cleaned.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    return not (":" in prefix and any(ch.isspace() for ch in prefix.split(":", 1)[0]))
