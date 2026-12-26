"""Deterministic byte-to-text charset detection and decoding."""

from __future__ import annotations

import codecs
import re

import lxml.html
import markupever
from charset_normalizer import from_bytes
from markupever import dom as _me_dom

__all__ = [
    "decode_bytes",
    "detect_bomless_wide_markup_encoding",
    "detect_bomless_wide_xml_encoding",
]

_XHTML_NS = "http://www.w3.org/1999/xhtml"
_HTML_SNIFF_BYTES = 4096
_ASCII_WS = " \t\r\n\f"
_ASCII_LOWER_TRANS = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_XML_WS_CTRL_RE = re.compile(r"[\x0b\x0c]+")
_XML_STRIP_CTRL_RE = re.compile(r"[\x00-\x08\x0e-\x1f\ud800-\udfff\ufffe\uffff]")
_XML_ANY_INVALID_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")
_URL_ATTR_NAMES: frozenset[str] = frozenset(
    {
        "href",
        "src",
        "poster",
        "action",
        "formaction",
        "data",
        "cite",
        "srcset",
        "data-src",
        "data-original",
        "data-lazy-src",
    }
)
_HTML_VOID_TAGS: frozenset[str] = frozenset(
    {
        "area",
        "base",
        "basefont",
        "bgsound",
        "br",
        "col",
        "command",
        "embed",
        "frame",
        "hr",
        "image",
        "img",
        "input",
        "keygen",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)


def sanitize_xml_ctrl_str(value: str) -> str:
    """Replace XML-invalid vertical-tab/form-feed runs with a space and strip other invalid chars."""
    if not value or _XML_ANY_INVALID_CTRL_RE.search(value) is None:
        return value
    return _XML_STRIP_CTRL_RE.sub("", _XML_WS_CTRL_RE.sub(" ", value))


def _build_lxml_element(me_node: _me_dom.Element) -> tuple[lxml.html.HtmlElement, bool]:
    qname = me_node.name
    is_xhtml = qname.ns == _XHTML_NS
    tag_name = qname.local.translate(_ASCII_LOWER_TRANS)
    is_html_template = is_xhtml and tag_name == "template"
    if is_xhtml and tag_name == "plaintext":
        tag_name = "div"
    try:
        lx_el = lxml.html.Element(tag_name)
    except ValueError:
        lx_el = lxml.html.Element("span")
        tag_name = "span"
    unprefixed_attrs: set[str] = set()
    for raw_k, raw_v in me_node.attrs.items():
        if raw_k.ns and raw_k.prefix:
            attr_name = f"{raw_k.prefix}:{raw_k.local}".translate(_ASCII_LOWER_TRANS)
            is_namespaced = True
        else:
            attr_name = raw_k.local.translate(_ASCII_LOWER_TRANS)
            is_namespaced = False
        if is_namespaced and attr_name in unprefixed_attrs:
            continue
        if tag_name == "base" and not is_xhtml and attr_name == "href":
            continue
        if attr_name in _URL_ATTR_NAMES:
            if _XML_ANY_INVALID_CTRL_RE.search(raw_v) is not None:
                if is_xhtml and tag_name == "base" and attr_name == "href":
                    lx_el.set("href", "")
                    if not is_namespaced:
                        unprefixed_attrs.add(attr_name)
                continue
            try:
                lx_el.set(attr_name, raw_v)
                if not is_namespaced:
                    unprefixed_attrs.add(attr_name)
            except ValueError:
                continue
        else:
            try:
                lx_el.set(attr_name, sanitize_xml_ctrl_str(raw_v))
                if not is_namespaced:
                    unprefixed_attrs.add(attr_name)
            except ValueError:
                continue
    return (lx_el, is_html_template)


def _flush_pending_text(
    lx_el: lxml.html.HtmlElement,
    last_el: lxml.html.HtmlElement | None,
    pending_text: list[str],
) -> None:
    if not pending_text:
        return
    joined = "".join(pending_text)
    pending_text.clear()
    if last_el is None:
        lx_el.text = (lx_el.text or "") + joined
    else:
        last_el.tail = (last_el.tail or "") + joined


def parse_html5_to_lxml(html_str: str, *, scripting: bool = True) -> lxml.html.HtmlElement | None:
    """Parse HTML5 with ``markupever`` (Servo ``html5ever``) and iteratively build an ``lxml.html`` tree."""
    if not html_str or not html_str.strip():
        return None
    sanitized = _LONE_SURROGATE_RE.sub("\ufffd", html_str)
    dom = markupever.parse(sanitized, markupever.HtmlOptions(scripting_enabled=scripting))
    me_root = next(
        (child for child in dom.root().children() if isinstance(child, _me_dom.Element)),
        None,
    )
    if me_root is None:
        return None
    lx_root, is_root_template = _build_lxml_element(me_root)
    if is_root_template:
        return lx_root
    stack: list[tuple[_me_dom.Element, lxml.html.HtmlElement]] = [(me_root, lx_root)]
    while stack:
        me_node, lx_el = stack.pop()
        last_el: lxml.html.HtmlElement | None = None
        pending_text: list[str] = []
        for child in me_node.children():
            if isinstance(child, _me_dom.Text):
                txt = sanitize_xml_ctrl_str(child.content)
                if txt:
                    pending_text.append(txt)
            elif isinstance(child, _me_dom.Element):
                _flush_pending_text(lx_el, last_el, pending_text)
                lx_child, is_child_template = _build_lxml_element(child)
                lx_el.append(lx_child)
                last_el = lx_child
                if not is_child_template:
                    stack.append((child, lx_child))
        _flush_pending_text(lx_el, last_el, pending_text)
    return lx_root


# Order matters: UTF-32 LE BOM (\xff\xfe\x00\x00) shares a prefix with UTF-16 LE BOM (\xff\xfe).
_BOMS: tuple[tuple[bytes, str], ...] = (
    (codecs.BOM_UTF8, "utf-8"),
    (codecs.BOM_UTF32_LE, "utf-32-le"),
    (codecs.BOM_UTF32_BE, "utf-32-be"),
    (codecs.BOM_UTF16_LE, "utf-16-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
)
# XML 1.0 Appendix F.1 BOM-less wide-encoding <?xml prefixes (UTF-32 before UTF-16).
_XML_WIDE_PREFIXES: tuple[tuple[bytes, str, int], ...] = (
    (b"\x00\x00\x00<\x00\x00\x00?\x00\x00\x00x\x00\x00\x00m\x00\x00\x00l", "utf-32-be", 4),
    (b"<\x00\x00\x00?\x00\x00\x00x\x00\x00\x00m\x00\x00\x00l\x00\x00\x00", "utf-32-le", 4),
    (b"\x00<\x00?\x00x\x00m\x00l", "utf-16-be", 2),
    (b"<\x00?\x00x\x00m\x00l\x00", "utf-16-le", 2),
)

_XML_MIME_TYPES: frozenset[str] = frozenset(
    {"application/xml", "text/xml", "application/rss+xml", "application/atom+xml"}
)
_XML_DECL_STRICT_RE = re.compile(
    rb"""^<\?xml"""
    rb"""[ \t\r\n]+version[ \t\r\n]*=[ \t\r\n]*(?:"1\.[0-9]+"|'1\.[0-9]+')"""
    rb"""(?:[ \t\r\n]+encoding[ \t\r\n]*=[ \t\r\n]*(?:"([A-Za-z][A-Za-z0-9._-]*)"|'([A-Za-z][A-Za-z0-9._-]*)'))?"""
    rb"""(?:[ \t\r\n]+standalone[ \t\r\n]*=[ \t\r\n]*(?:"(?:yes|no)"|'(?:yes|no)'))?"""
    rb"""[ \t\r\n]*\?>$"""
)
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


def _resolve_codec(label: str, *, is_html: bool) -> str | None:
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


def _is_xml_content_type(content_type: str) -> bool:
    if not content_type:
        return False
    mime = content_type.split(";", 1)[0].strip(_ASCII_WS).lower()
    return mime in _XML_MIME_TYPES or mime.endswith("+xml")


def _has_xml_decl_prefix(body: bytes) -> bool:
    head = body[:_HTML_SNIFF_BYTES]
    if not head.startswith(b"<?xml"):
        return False
    decl_end = head.find(b"?>", 5)
    return decl_end != -1 and _XML_DECL_STRICT_RE.fullmatch(head[: decl_end + 2]) is not None


_WIDE_MARKUP_WS = frozenset((0x09, 0x0A, 0x0D, 0x20))
_WIDE_MARKUP_FORMATS: tuple[tuple[str, int, bool, re.Pattern[bytes]], ...] = (
    ("utf-32-be", 4, True, re.compile(rb"(?:\x00\x00\x00[\x09\x0a\x0d\x20])*")),
    ("utf-32-le", 4, False, re.compile(rb"(?:[\x09\x0a\x0d\x20]\x00\x00\x00)*")),
    ("utf-16-be", 2, True, re.compile(rb"(?:\x00[\x09\x0a\x0d\x20])*")),
    ("utf-16-le", 2, False, re.compile(rb"(?:[\x09\x0a\x0d\x20]\x00)*")),
)


def _match_wide_xml_decl_prefix(body: bytes) -> tuple[str, int] | None:
    """Match a BOM-less UTF-32/UTF-16 ``<?xml`` prefix followed by XML whitespace."""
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


def detect_bomless_wide_xml_encoding(body: bytes) -> str | None:
    """Return the wide codec name for a BOM-less UTF-32/UTF-16 ``<?xml`` prefix, if present."""
    matched = _match_wide_xml_decl_prefix(body)
    return matched[0] if matched is not None else None


def _is_xml_name_start_char(ch: str) -> bool:
    """Return True if ``ch`` matches W3C XML 1.0 (5th Ed.) ``NameStartChar``."""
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


def detect_bomless_wide_markup_encoding(body: bytes) -> str | None:
    """Return the wide codec name for BOM-less UTF-32/UTF-16 XML/HTML markup (with or without ``<?xml``)."""
    xml_enc = detect_bomless_wide_xml_encoding(body)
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
    raw_head = body[: _HTML_SNIFF_BYTES * step]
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
        decl_codec = _resolve_codec(raw_enc.decode("ascii"), is_html=False)
        family = "utf-32" if wide_enc.startswith("utf-32") else "utf-16"
        if decl_codec not in (wide_enc, family):
            return None
    return wide_enc


def _refine_bomless_wide_http_codec(codec: str, body: bytes) -> str:
    """Infer endianness for BOM-less generic ``utf-16`` / ``utf-32`` HTTP charsets."""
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


def _extract_xml_decl_encoding(body: bytes) -> str | None:
    head = body[:_HTML_SNIFF_BYTES]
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


def _extract_html_meta_charsets(body: bytes) -> list[str]:
    """Extract ``<meta>`` charset candidates from the first 4096 bytes using ``markupever`` (HTML5)."""
    head = body[:_HTML_SNIFF_BYTES].decode("latin1")
    if not head:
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
            local = node.name.local.translate(_ASCII_LOWER_TRANS)
            if local == "template":
                continue
            if local == "meta":
                attrs = {
                    k.local.translate(_ASCII_LOWER_TRANS): v
                    for k, v in node.attrs.items()
                    if not k.ns
                }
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


def decode_bytes(
    body: bytes,
    *,
    content_type: str = "",
    is_html: bool = False,
    is_xml: bool = False,
) -> tuple[str, str]:
    """Decode raw HTTP bytes into ``(text, encoding_name)`` with deterministic priority."""
    if not body:
        return ("", "utf-8")

    # 1. BOM detection (UTF-32 checked before UTF-16).
    for bom, encoding in _BOMS:
        if body.startswith(bom):
            payload = body[len(bom) :]
            try:
                return (payload.decode(encoding), encoding)
            except UnicodeError:
                return (payload.decode(encoding, errors="replace"), encoding)

    # 2. Explicit charset parameter(s) in HTTP Content-Type header (outside quoted strings).
    for header_charset in _extract_media_type_charsets(content_type, require_media_type=True):
        codec = _resolve_codec(header_charset, is_html=is_html)
        if codec:
            codec = _refine_bomless_wide_http_codec(codec, body)
            try:
                return (body.decode(codec), codec)
            except (UnicodeError, LookupError, ValueError):
                continue

    # 3a. XML 1.0 encoding declaration (BOM-less wide UTF-32/UTF-16 first, then ASCII <?xml).
    wide_codec = _detect_wide_xml_decl_codec(body)
    if wide_codec is not None:
        try:
            return (body.decode(wide_codec), wide_codec)
        except (UnicodeError, LookupError, ValueError):
            pass

    if (
        wide_codec is None
        and detect_bomless_wide_xml_encoding(body) is None
        and (is_xml or is_html or _is_xml_content_type(content_type))
    ):
        wide_markup_codec = detect_bomless_wide_markup_encoding(body)
        if wide_markup_codec is not None:
            try:
                return (body.decode(wide_markup_codec), wide_markup_codec)
            except (UnicodeError, LookupError, ValueError):
                pass

    check_xml_decl = is_xml or is_html or _is_xml_content_type(content_type) or _has_xml_decl_prefix(body)
    if check_xml_decl:
        xml_charset = _extract_xml_decl_encoding(body)
        if xml_charset:
            codec = _resolve_codec(xml_charset, is_html=(is_html and not is_xml))
            if codec and codec not in _NON_ASCII_COMPATIBLE_META_CODECS:
                try:
                    return (body.decode(codec), codec)
                except (UnicodeError, LookupError, ValueError):
                    pass

    # 3b. HTML <meta charset> and <meta http-equiv="Content-Type" content="...; charset=...">.
    if is_html:
        for meta_charset in _extract_html_meta_charsets(body):
            codec = _resolve_codec(meta_charset, is_html=True)
            if codec and codec not in _NON_ASCII_COMPATIBLE_META_CODECS:
                try:
                    return (body.decode(codec), codec)
                except (UnicodeError, LookupError, ValueError):
                    continue

    # 4. Strict UTF-8 check prevents misdetecting valid UTF-8 / ASCII documents.
    try:
        return (body.decode("utf-8"), "utf-8")
    except UnicodeDecodeError:
        pass

    # 5. Statistical fallback via charset-normalizer.
    try:
        best = from_bytes(body).best()
        if best is not None and best.encoding:
            codec = _resolve_codec(best.encoding, is_html=is_html)
            if codec:
                try:
                    return (body.decode(codec), codec)
                except (UnicodeError, LookupError, ValueError):
                    return (body.decode(codec, errors="replace"), codec)
    except (UnicodeError, LookupError, ValueError):
        pass

    # 6. Lossy UTF-8 fallback.
    return (body.decode("utf-8", errors="replace"), "utf-8")
