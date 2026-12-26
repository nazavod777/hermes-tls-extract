"""Offline validation for documentation, SVG assets, CI workflow, and config sync."""

from __future__ import annotations

import dataclasses
import os
import re
import stat
import tomllib
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
import yaml

from tls_extract import config as tls_config
from tls_extract import hermes_provider
from tls_extract.models import DomainRule, ExtractConfig

REPO_ROOT = Path(__file__).resolve().parent.parent
ASSETS_DIR = REPO_ROOT / "assets"
DOCS_DIR = REPO_ROOT / "docs"
MAX_FILE_BYTES = 1024 * 1024

EXPECTED_SVGS: frozenset[str] = frozenset(
    {
        "hero.svg",
        "before-after.svg",
        "b-hermes.svg",
        "b-python.svg",
        "b-tls.svg",
        "b-async.svg",
        "b-spa-pdf.svg",
        "b-zero-keys.svg",
        "b-mit.svg",
        "c-hermes.svg",
        "c-python.svg",
        "c-chrome.svg",
        "c-firefox.svg",
        "c-safari.svg",
        "c-linux.svg",
        "c-macos.svg",
        "c-windows.svg",
        "c-gemini.svg",
        "c-codex.svg",
        "c-t3code.svg",
        "site.svg",
        "telegram.svg",
        "github.svg",
        "x.svg",
        "antidrain.svg",
        "coffee.svg",
    }
)

README_FILES: tuple[str, ...] = ("README.md", "README.ru.md", "README.zh.md")
_README_KEY_DEFAULT_FIELDS: tuple[str, ...] = (
    "profile",
    "escalation_profiles",
    "transport",
    "http3",
    "max_concurrency",
    "max_per_host",
    "connect_timeout_s",
    "read_timeout_s",
    "total_timeout_s",
    "max_redirects",
    "max_retries",
    "max_html_bytes",
    "max_pdf_bytes",
    "proxy_mode",
    "extract_mode",
    "accept_language",
    "enable_spa_rescue",
    "enable_pdf",
    "enable_site_fast_paths",
    "cache_ttl_s",
    "cache_max_entries",
)
ALL_DOC_FILES: tuple[str, ...] = (
    *README_FILES,
    "AGENTS.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "docs/architecture.md",
    "docs/configuration.md",
)

_ALLOWED_SVG_NS_URLS: frozenset[str] = frozenset(
    {
        "http://www.w3.org/2000/svg",
        "http://www.w3.org/1999/xlink",
    }
)
_URL_SCHEME_RE = re.compile(r"https?://[^\s\"'<>)]+")
_DATA_BASE64_RE = re.compile(r"data:[^;\s\"']+[^\"']*;base64,", re.IGNORECASE)
_FENCED_CODE_RE = re.compile(r"(```|~~~).*?\1", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
_MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
_HTML_ATTR_RE = re.compile(r"""<(?:img|a)\b[^>]*?\b(?:src|href)\s*=\s*(["'])([^"']+)\1""", re.IGNORECASE)
_ASSET_SVG_REF_RE = re.compile(r"(?:\./)?assets/([A-Za-z0-9._-]+\.svg)")
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$", re.MULTILINE)
_HTML_ANCHOR_ID_RE = re.compile(r"""<a\b[^>]*?\b(?:id|name)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_UNESCAPED_PIPE_RE = re.compile(r"(?<!\\)\|")
_PIPE_INSTALL_RE = re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", re.IGNORECASE)
_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("shell-pipe-install", _PIPE_INSTALL_RE),
    ("token-sk-", re.compile(r"\bsk-[A-Za-z0-9_-]{8,}")),
    ("token-ghp_", re.compile(r"\bghp_[A-Za-z0-9]{8,}")),
    ("token-AKIA", re.compile(r"\bAKIA[0-9A-Z]{8,}")),
    ("token-glpat-", re.compile(r"\bglpat-[A-Za-z0-9_-]{8,}")),
    ("private-key-header", re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")),
    ("hermes-dot-env", re.compile(r"~/\.hermes/\.env")),
)
_CSS_URL_OPEN_RE = re.compile(r"(?<![A-Za-z0-9_-])url\(", re.IGNORECASE)
_FORBIDDEN_SVG_TAGS: frozenset[str] = frozenset({"image", "foreignObject", "script"})
_SVG_REF_ATTRS: tuple[str, ...] = ("href", "{http://www.w3.org/1999/xlink}href", "src")
_VIEWBOX_NUM_RE = re.compile(r"^-?\d+(?:\.\d+)?$")
_POS_NUM_RE = re.compile(r"^\d+(?:\.\d+)?(?:px)?$")


def _strip_code(markdown: str) -> str:
    without_fences = _FENCED_CODE_RE.sub("", markdown)
    return _INLINE_CODE_RE.sub("", without_fences)


def _github_slug(heading: str) -> str:
    text = heading.strip().lower()
    text = re.sub(r"[`*_~]", "", text)
    # Match GitHub heading anchor generation: keep word chars, spaces, and hyphens.
    text = re.sub(r"[^\w\s-]", "", text)
    return text.replace(" ", "-")


def _extract_heading_anchors(markdown: str) -> set[str]:
    stripped = _FENCED_CODE_RE.sub("", markdown)
    seen: dict[str, int] = {}
    anchors: set[str] = set(_HTML_ANCHOR_ID_RE.findall(stripped))
    for _hashes, raw_title in _HEADING_RE.findall(stripped):
        base = _github_slug(raw_title)
        if not base:
            continue
        count = seen.get(base, 0)
        seen[base] = count + 1
        anchors.add(base if count == 0 else f"{base}-{count}")
    return anchors


def _assert_text_hygiene(path: Path) -> str:
    raw = path.read_bytes()
    assert len(raw) < MAX_FILE_BYTES, f"{path} exceeds 1 MiB ({len(raw)} bytes)"
    assert b"\r\n" not in raw and b"\r" not in raw, f"{path} must use LF-only line endings"
    assert raw.endswith(b"\n"), f"{path} must end with a trailing newline"
    return raw.decode("utf-8")


def _extract_local_refs(markdown: str) -> list[str]:
    cleaned = _strip_code(markdown)
    refs: list[str] = []
    for match in _MD_LINK_RE.finditer(cleaned):
        target = match.group(1).strip()
        if target.startswith("<") and target.endswith(">"):
            target = target[1:-1].strip()
        else:
            target = target.split(None, 1)[0]
        refs.append(target)
    for match in _HTML_ATTR_RE.finditer(cleaned):
        refs.append(match.group(2).strip())
    return refs


def _extract_css_url_targets(text: str) -> list[str]:
    """Extract CSS url(...) targets from decoded SVG attribute or <style> text."""
    targets: list[str] = []
    pos = 0
    length = len(text)
    while True:
        match = _CSS_URL_OPEN_RE.search(text, pos)
        if match is None:
            break
        idx = match.end()
        while idx < length and text[idx].isspace():
            idx += 1
        assert idx < length, f"Malformed unclosed url( in {text!r}"
        if text[idx] in ("'", '"'):
            quote = text[idx]
            idx += 1
            chars: list[str] = []
            closed_quote = False
            while idx < length:
                ch = text[idx]
                if ch == "\\" and idx + 1 < length:
                    chars.append(text[idx + 1])
                    idx += 2
                    continue
                if ch == quote:
                    idx += 1
                    closed_quote = True
                    break
                chars.append(ch)
                idx += 1
            assert closed_quote, f"Malformed unterminated quoted url( in {text!r}"
            while idx < length and text[idx].isspace():
                idx += 1
            assert idx < length and text[idx] == ")", f"Malformed quoted url(...) in {text!r}"
            targets.append("".join(chars).strip())
            pos = idx + 1
        else:
            start = idx
            while idx < length and text[idx] != ")":
                idx += 1
            assert idx < length, f"Malformed unclosed url( in {text!r}"
            targets.append(text[start:idx].strip())
            pos = idx + 1
    return targets


def _assert_svg_url_refs_local(svg_name: str, root: ET.Element, defined_ids: set[str]) -> None:
    css_sources: list[str] = []
    for el in root.iter():
        el_tag = el.tag.rsplit("}", 1)[-1]
        assert el_tag not in _FORBIDDEN_SVG_TAGS, (
            f"{svg_name}: forbidden non-vector element <{el_tag}>"
        )
        for attr in _SVG_REF_ATTRS:
            if attr in el.attrib:
                ref_val = el.attrib[attr].strip()
                assert ref_val.startswith("#") and ref_val[1:] in defined_ids, (
                    f"{svg_name}: invalid or external {attr}={ref_val!r}"
                )
        css_sources.extend(el.attrib.values())
        if el_tag == "style":
            css_sources.append("".join(el.itertext()))
    for source in css_sources:
        for target in _extract_css_url_targets(source):
            assert target.startswith("#") and target[1:] in defined_ids, (
                f"{svg_name}: invalid or external url({target!r})"
            )


def _strip_keyframes(css: str) -> str:
    """Remove @keyframes blocks using brace counting so static SVG styles stay visible."""
    out: list[str] = []
    pos = 0
    while True:
        match = _KEYFRAMES_START_RE.search(css, pos)
        if match is None:
            out.append(css[pos:])
            break
        out.append(css[pos : match.start()])
        depth = 1
        idx = match.end()
        while idx < len(css) and depth > 0:
            if css[idx] == "{":
                depth += 1
            elif css[idx] == "}":
                depth -= 1
            idx += 1
        pos = idx
    return "".join(out)


def _parse_markdown_table_rows(section_text: str) -> list[list[str]]:
    rows: list[list[str]] = []
    for line in section_text.splitlines():
        stripped = line.strip()
        if not (stripped.startswith("|") and stripped.endswith("|")):
            continue
        cells = [cell.strip() for cell in _UNESCAPED_PIPE_RE.split(stripped[1:-1])]
        if cells and all(re.fullmatch(r":?-+:?", cell) for cell in cells):
            continue
        rows.append(cells)
    return rows


def _markdown_section(text: str, heading_prefix: str) -> str:
    start = text.index(heading_prefix)
    rest = text[start + len(heading_prefix) :]
    match = re.search(r"^#{1,3}\s+", rest, re.MULTILINE)
    return rest[: match.start()] if match is not None else rest


def _extract_backtick_token(cell: str) -> str | None:
    match = re.search(r"`([^`]+)`", cell)
    return match.group(1).strip() if match is not None else None


def _parse_doc_default(raw: str) -> object:
    token = _extract_backtick_token(raw)
    assert token is not None, f"Expected backticked default value in {raw!r}"
    if token == "None":
        return None
    if token in ("True", "true"):
        return True
    if token in ("False", "false"):
        return False
    if token == "()":
        return ()
    if token.startswith("(") and token.endswith(")"):
        import ast

        return ast.literal_eval(token)
    if token.startswith("[") and token.endswith("]"):
        inner = token[1:-1].strip()
        if not inner:
            return ()
        return tuple(part.strip().strip("\"'") for part in inner.split(","))
    if token.startswith('"') and token.endswith('"'):
        return token[1:-1]
    if re.fullmatch(r"-?\d+", token):
        return int(token)
    if re.fullmatch(r"-?\d+\.\d+", token):
        return float(token)
    return token


def test_gitattributes_enforces_lf() -> None:
    ga_path = REPO_ROOT / ".gitattributes"
    assert ga_path.is_file(), ".gitattributes is missing"
    text = _assert_text_hygiene(ga_path)
    assert "eol=lf" in text, ".gitattributes must enforce eol=lf"


def test_svg_assets_valid_and_self_contained() -> None:
    assert ASSETS_DIR.is_dir(), "assets/ directory is missing"
    found = {p.name for p in ASSETS_DIR.glob("*.svg")}
    missing = sorted(EXPECTED_SVGS - found)
    assert not missing, f"Missing expected SVG assets: {missing}"

    for svg_path in sorted(ASSETS_DIR.glob("*.svg")):
        text = _assert_text_hygiene(svg_path)
        root = ET.fromstring(text)
        local_tag = root.tag.rsplit("}", 1)[-1]
        assert local_tag == "svg", f"{svg_path.name}: root element must be <svg>, got {root.tag}"

        width = root.attrib.get("width", "")
        height = root.attrib.get("height", "")
        assert _POS_NUM_RE.match(width), f"{svg_path.name}: invalid numeric width={width!r}"
        assert _POS_NUM_RE.match(height), f"{svg_path.name}: invalid numeric height={height!r}"

        viewbox = root.attrib.get("viewBox", "")
        parts = viewbox.split()
        assert len(parts) == 4 and all(_VIEWBOX_NUM_RE.match(p) for p in parts), (
            f"{svg_path.name}: invalid viewBox={viewbox!r}"
        )
        assert float(parts[2]) > 0 and float(parts[3]) > 0, (
            f"{svg_path.name}: viewBox width/height must be positive ({viewbox!r})"
        )

        assert root.attrib.get("role") == "img", f"{svg_path.name}: missing role='img'"
        aria_label = root.attrib.get("aria-label", "").strip()
        assert aria_label, f"{svg_path.name}: aria-label must be non-empty"

        title_el = next(
            (el for el in root if el.tag.rsplit("}", 1)[-1] == "title"),
            None,
        )
        if svg_path.name != "coffee.svg" or title_el is not None:
            assert title_el is not None and (title_el.text or "").strip(), (
                f"{svg_path.name}: missing non-empty <title> element"
            )

        external_urls = [
            url for url in _URL_SCHEME_RE.findall(text) if url not in _ALLOWED_SVG_NS_URLS
        ]
        assert not external_urls, f"{svg_path.name}: contains external URL(s): {external_urls}"
        assert _DATA_BASE64_RE.search(text) is None, f"{svg_path.name}: contains data:...;base64 blob"

        defined_ids = {el.attrib["id"] for el in root.iter() if el.attrib.get("id")}
        _assert_svg_url_refs_local(svg_path.name, root, defined_ids)

    hero_text = (ASSETS_DIR / "hero.svg").read_text(encoding="utf-8")
    assert "prefers-reduced-motion" in hero_text, "assets/hero.svg must respect prefers-reduced-motion"
    coffee_text = (ASSETS_DIR / "coffee.svg").read_text(encoding="utf-8")
    assert "prefers-reduced-motion" in coffee_text, (
        "assets/coffee.svg must respect prefers-reduced-motion"
    )
    style_blocks = re.findall(r"<style[^>]*>(.*?)</style>", hero_text, re.DOTALL | re.IGNORECASE)
    non_keyframe_css = "\n".join(_strip_keyframes(block) for block in style_blocks)
    bad_opacity = _HERO_LINE_OPACITY_ZERO_RE.search(non_keyframe_css)
    assert bad_opacity is None, (
        f"assets/hero.svg must not set opacity:0 on .l0..l8 outside @keyframes: {bad_opacity.group(0)!r}"
    )

    xml_space_attr = "{http://www.w3.org/XML/1998/namespace}space"
    for svg_name in ("hero.svg", "before-after.svg"):
        svg_root = ET.fromstring((ASSETS_DIR / svg_name).read_text(encoding="utf-8"))
        for el in svg_root.iter():
            if el.tag.rsplit("}", 1)[-1] != "text":
                continue
            has_tspan = any(child.tag.rsplit("}", 1)[-1] == "tspan" for child in el)
            if has_tspan:
                assert el.attrib.get(xml_space_attr) == "preserve", (
                    f"assets/{svg_name}: <text> with <tspan> children must set xml:space='preserve'"
                )


def test_doc_local_links_and_docs_url_anchor() -> None:
    for rel_path in ALL_DOC_FILES:
        doc_path = REPO_ROOT / rel_path
        assert doc_path.is_file(), f"Missing doc file: {rel_path}"
        content = _assert_text_hygiene(doc_path)
        for ref in _extract_local_refs(content):
            if not ref or ref.startswith(("http://", "https://", "mailto:", "tel:")):
                continue
            path_part, sep, fragment = ref.partition("#")
            if not path_part:
                anchors = _extract_heading_anchors(content)
                assert fragment in anchors, f"{rel_path}: broken anchor #{fragment}"
                continue
            target_path = (doc_path.parent / path_part).resolve()
            assert target_path.exists(), f"{rel_path}: broken local link {ref!r} -> {target_path}"
            if sep and fragment and target_path.is_file() and target_path.suffix == ".md":
                target_anchors = _extract_heading_anchors(target_path.read_text(encoding="utf-8"))
                assert fragment in target_anchors, (
                    f"{rel_path}: broken cross-file anchor {ref!r}"
                )

    docs_url = hermes_provider._DOCS_URL
    assert "#" in docs_url, f"_DOCS_URL missing fragment: {docs_url}"
    expected_anchor = docs_url.split("#", 1)[1]
    readme_en = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert expected_anchor in _extract_heading_anchors(readme_en), (
        f"README.md missing anchor #{expected_anchor} required by _DOCS_URL"
    )


_YAML_FENCE_RE = re.compile(r"```yaml\s*\n(.*?)```", re.DOTALL)
_KEYFRAMES_START_RE = re.compile(r"@keyframes\b[^{]*\{")
_HERO_LINE_OPACITY_ZERO_RE = re.compile(
    r"(?:^|[},;])\s*[^{}]*\.l[0-8]?\b[^{}]*\{[^{}]*\bopacity\s*:\s*0(?:\.0+)?(?:\s*!important)?\s*(?:;|})",
    re.MULTILINE,
)
_STALE_PLUGINS_SETTINGS_RE = re.compile(r"(?m)^plugins:\s*\n\s+settings:")


def test_readme_trilingual_parity() -> None:
    asset_sets: dict[str, set[str]] = {}
    heading_levels: dict[str, list[int]] = {}
    yaml_blocks: dict[str, list[object]] = {}
    key_default_fields: dict[str, list[str]] = {}
    defaults_instance = ExtractConfig()

    for name in README_FILES:
        text = (REPO_ROOT / name).read_text(encoding="utf-8")
        asset_sets[name] = set(_ASSET_SVG_REF_RE.findall(text))
        for target_readme in README_FILES:
            assert target_readme in text, f"{name} must link to {target_readme}"
        stripped = _FENCED_CODE_RE.sub("", text)
        heading_levels[name] = [len(m.group(1)) for m in _HEADING_RE.finditer(stripped)]
        assert "```mermaid" in text, f"{name} must include a mermaid diagram block"
        for token in ("5242880", "15728640", "tls-extract"):
            assert token in text, f"{name} must reference default/backend token {token!r}"
        assert _STALE_PLUGINS_SETTINGS_RE.search(text) is None, (
            f"{name} must use plugins.entries.hermes-tls-extract.settings, not plugins.settings"
        )
        assert (
            "entries:" in text and "hermes-tls-extract:" in text and "settings:" in text
        ), f"{name} must document plugins.entries.hermes-tls-extract.settings"
        assert "configuration--tweaks" in _extract_heading_anchors(text), (
            f"{name} must contain anchor #configuration--tweaks"
        )
        parsed_yaml = [yaml.safe_load(block) for block in _YAML_FENCE_RE.findall(text)]
        assert parsed_yaml, f"{name} must contain fenced yaml examples"
        hermes_yaml = [block for block in parsed_yaml if isinstance(block, dict) and "web" in block]
        assert len(hermes_yaml) == 1, f"{name} must contain exactly one Hermes 'web:' YAML snippet"
        web_snippet = hermes_yaml[0]
        assert "web.keyless_rescue" not in web_snippet, (
            f"{name} must nest keyless_rescue under web:, not as dotted key"
        )
        assert web_snippet["web"]["extract_backend"] == "tls-extract", (
            f"{name} Hermes YAML snippet must set web.extract_backend to 'tls-extract'"
        )
        assert web_snippet["web"]["keyless_rescue"] is False, (
            f"{name} Hermes YAML snippet must set web.keyless_rescue to False"
        )
        yaml_blocks[name] = parsed_yaml

        # Verify every row in the README key-defaults table matches ExtractConfig().
        key_defaults_match = re.search(
            r"^### .*?[(\uff08]`tls_extract/models\.py`[)\uff09]\s*\n(.*?)(?=^#{1,3}\s|\Z)",
            text,
            re.MULTILINE | re.DOTALL,
        )
        assert key_defaults_match is not None, f"{name} missing key-defaults table section"
        table_rows = _parse_markdown_table_rows(key_defaults_match.group(1))
        assert len(table_rows) >= 2, f"{name} key-defaults table is empty"
        fields_order: list[str] = []
        for row in table_rows[1:]:
            field_name = _extract_backtick_token(row[0])
            assert field_name is not None and hasattr(defaults_instance, field_name), (
                f"{name}: unknown ExtractConfig field {row[0]!r} in key-defaults table"
            )
            doc_default = _parse_doc_default(row[1])
            actual_default = getattr(defaults_instance, field_name)
            assert doc_default == actual_default, (
                f"{name}: key-defaults mismatch for {field_name}: doc={doc_default!r} != {actual_default!r}"
            )
            fields_order.append(field_name)
        key_default_fields[name] = fields_order

    assert asset_sets["README.md"] == EXPECTED_SVGS, (
        f"README.md SVG set mismatch: "
        f"missing={sorted(EXPECTED_SVGS - asset_sets['README.md'])}, "
        f"extra={sorted(asset_sets['README.md'] - EXPECTED_SVGS)}"
    )
    for name in README_FILES[1:]:
        assert asset_sets[name] == EXPECTED_SVGS, (
            f"{name} SVG references differ from EXPECTED_SVGS: "
            f"missing={sorted(EXPECTED_SVGS - asset_sets[name])}, "
            f"extra={sorted(asset_sets[name] - EXPECTED_SVGS)}"
        )

    base_levels = heading_levels["README.md"]
    assert base_levels.count(2) > 0
    for name in README_FILES:
        fields = key_default_fields[name]
        assert len(fields) == len(set(fields)), f"{name} has duplicate key-defaults rows: {fields}"
        assert tuple(fields) == _README_KEY_DEFAULT_FIELDS, (
            f"{name} key-defaults field list {tuple(fields)} != {_README_KEY_DEFAULT_FIELDS}"
        )
    for name in README_FILES[1:]:
        assert heading_levels[name] == base_levels, (
            f"{name} heading level sequence {heading_levels[name]} != README.md {base_levels}"
        )
        assert yaml_blocks[name] == yaml_blocks["README.md"], (
            f"{name} fenced YAML blocks do not match README.md"
        )


def test_configuration_doc_synced_with_runtime() -> None:
    doc = (DOCS_DIR / "configuration.md").read_text(encoding="utf-8")

    extract_fields = dataclasses.fields(ExtractConfig)
    domain_fields = dataclasses.fields(DomainRule)
    env_map = dict(tls_config._ENV_KEY_MAP)
    manifest = yaml.safe_load((REPO_ROOT / "plugin.yaml").read_text(encoding="utf-8"))
    schema_keys = set(manifest["config_schema"])

    assert len(extract_fields) == 31
    assert len(domain_fields) == 8
    assert len(env_map) == 30
    assert len(schema_keys) == 24

    defaults_cfg = ExtractConfig()
    extract_rows = _parse_markdown_table_rows(_markdown_section(doc, "## `ExtractConfig` Fields"))
    parsed_extract: dict[str, tuple[object, bool]] = {}
    for row in extract_rows[1:]:
        field_name = _extract_backtick_token(row[0])
        assert field_name is not None, f"Invalid ExtractConfig table row: {row}"
        assert field_name not in parsed_extract, f"Duplicate ExtractConfig row: {field_name}"
        parsed_extract[field_name] = (_parse_doc_default(row[2]), not row[4].startswith("No"))

    assert set(parsed_extract) == {f.name for f in extract_fields}
    for f in extract_fields:
        doc_default, doc_in_schema = parsed_extract[f.name]
        actual_default = getattr(defaults_cfg, f.name)
        assert doc_default == actual_default, (
            f"docs/configuration.md default mismatch for {f.name}: doc={doc_default!r} != {actual_default!r}"
        )
        assert doc_in_schema == (f.name in schema_keys), (
            f"docs/configuration.md plugin.yaml flag mismatch for {f.name}"
        )

    domain_rows = _parse_markdown_table_rows(_markdown_section(doc, "## `DomainRule` Fields"))
    parsed_domain: dict[str, object] = {}
    for row in domain_rows[1:]:
        field_name = _extract_backtick_token(row[0])
        assert field_name is not None, f"Invalid DomainRule table row: {row}"
        assert field_name not in parsed_domain, f"Duplicate DomainRule row: {field_name}"
        parsed_domain[field_name] = "Required" if row[2] == "Required" else _parse_doc_default(row[2])

    assert set(parsed_domain) == {f.name for f in domain_fields}
    for f in domain_fields:
        expected = "Required" if f.default is dataclasses.MISSING else f.default
        assert parsed_domain[f.name] == expected, (
            f"docs/configuration.md DomainRule default mismatch for {f.name}: "
            f"doc={parsed_domain[f.name]!r} != {expected!r}"
        )

    env_rows = _parse_markdown_table_rows(_markdown_section(doc, "## Environment Variables"))
    parsed_env: dict[str, str] = {}
    for row in env_rows[1:]:
        env_var = _extract_backtick_token(row[0])
        assert env_var is not None, f"Invalid Environment Variables row: {row}"
        assert env_var not in parsed_env, f"Duplicate Environment Variables row: {env_var}"
        target = _extract_backtick_token(row[1])
        parsed_env[env_var] = target if target is not None else row[1]

    expected_env = {
        **env_map,
        "HERMES_TLS_EXTRACT_CONFIG": "Config YAML path",
        "AGENT_HTTP_IMPERSONATE_BIN": "curl_impersonate_bin",
    }
    assert parsed_env == expected_env

    cfg_yaml = [yaml.safe_load(block) for block in _YAML_FENCE_RE.findall(doc)]
    cfg_hermes_yaml = [block for block in cfg_yaml if isinstance(block, dict) and "web" in block]
    assert len(cfg_hermes_yaml) == 1, "docs/configuration.md must contain one Hermes 'web:' YAML snippet"
    cfg_web = cfg_hermes_yaml[0]
    assert "web.keyless_rescue" not in cfg_web
    assert cfg_web["web"]["extract_backend"] == "tls-extract"
    assert cfg_web["web"]["keyless_rescue"] is False


_SCAN_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".tox",
        ".nox",
        "node_modules",
        "dist",
        "build",
        "htmlcov",
        ".idea",
        ".vscode",
    }
)
_SCAN_BINARY_SUFFIXES: frozenset[str] = frozenset(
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
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".pdf",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
    }
)
_HOME_USER_SEG = r"""[^\s/\\"'<>|:*?,;()[\]{}]+(?: [^\s/\\"'<>|:*?,;()[\]{}]+)*"""
# Build local-path and internal-jargon tokens dynamically so this module never self-matches.
_LOCAL_PATH_AND_JARGON_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("linux-home-path", re.compile(r"(?<![A-Za-z0-9_.-])/" + "ho" + rf"me/{_HOME_USER_SEG}/")),
    ("macos-home-path", re.compile(r"(?<![A-Za-z0-9_.-])/" + "Us" + rf"ers/{_HOME_USER_SEG}/")),
    (
        "windows-home-path",
        re.compile(
            r"(?<![A-Za-z0-9_.-])[A-Za-z]:[\\/]" + "Us" + rf"ers[\\/]{_HOME_USER_SEG}(?:[\\/]|$)",
            re.IGNORECASE,
        ),
    ),
    ("handoff-dir", re.compile("migration-" + "handoff", re.IGNORECASE)),
    ("work-dir", re.compile("work" + "WORK")),
    (
        "internal-provider",
        re.compile(r"\bfree" + r"hand(?:_codex|\s+login|\s+turn)\b", re.IGNORECASE),
    ),
    ("internal-model", re.compile(r"\bgpt-\d+(?:\.\d+)?-as" + r"tra\b", re.IGNORECASE)),
    ("internal-review", re.compile(r"\bas" + r"tra[\s_-]+(?:review|repro|round)\b", re.IGNORECASE)),
)


def _validate_pyproject_metadata(pyproject: dict[str, object], repo_root: Path) -> None:
    project = pyproject["project"]
    assert isinstance(project, dict), "pyproject.toml must define [project]"
    readme_rel = project.get("readme")
    assert readme_rel == "README.md", f"pyproject.toml project.readme must be 'README.md', got {readme_rel!r}"
    assert (repo_root / readme_rel).is_file(), "pyproject.toml readme target does not exist"
    assert project.get("license") == "MIT", (
        f"pyproject.toml project.license must be 'MIT', got {project.get('license')!r}"
    )
    assert (repo_root / "LICENSE").is_file(), "LICENSE file is missing"

    keywords = project.get("keywords")
    assert isinstance(keywords, list) and keywords and all(
        isinstance(k, str) and k.strip() for k in keywords
    ), "pyproject.toml project.keywords must be a non-empty list of non-empty strings"

    classifiers = project.get("classifiers")
    assert isinstance(classifiers, list) and classifiers and all(
        isinstance(c, str) and c.strip() for c in classifiers
    ), "pyproject.toml project.classifiers must be a non-empty list of non-empty strings"
    license_classifiers = [c for c in classifiers if c.startswith("License ::")]
    assert not license_classifiers, (
        "pyproject.toml must not include 'License ::' classifiers alongside PEP 639 license expression: "
        f"{license_classifiers}"
    )

    urls = project.get("urls")
    assert isinstance(urls, dict), "pyproject.toml must define [project.urls]"
    expected_url_keys = {"Homepage", "Repository", "Issues", "Changelog", "Documentation"}
    assert expected_url_keys <= set(urls), (
        f"pyproject.toml [project.urls] missing keys: {sorted(expected_url_keys - set(urls))}"
    )
    for key, val in urls.items():
        assert isinstance(val, str) and val and not any(ch.isspace() for ch in val), (
            f"pyproject.toml [project.urls].{key} must be a non-empty URL without whitespace, got {val!r}"
        )
        parsed = urllib.parse.urlsplit(val)
        assert parsed.scheme == "https" and bool(parsed.hostname), (
            f"pyproject.toml [project.urls].{key} must be a valid https:// URL with hostname, got {val!r}"
        )


def _validate_changelog_version(changelog: str, version: str) -> None:
    escaped = re.escape(version)
    heading_re = re.compile(rf"^## \[{escaped}\] - \d{{4}}-\d{{2}}-\d{{2}}$", re.MULTILINE)
    assert heading_re.search(changelog) is not None, (
        f"CHANGELOG.md missing Keep a Changelog level-2 heading for version {version!r}"
    )
    tag_re = re.compile(
        rf"^\[{escaped}\]: https://github\.com/nazavod777/hermes-tls-extract/releases/tag/v{escaped}$",
        re.MULTILINE,
    )
    assert tag_re.search(changelog) is not None, (
        f"CHANGELOG.md missing release tag link definition for v{version}"
    )


def _should_skip_scan_filename(filename: str) -> bool:
    return (
        filename in {".git", ".env", ".DS_Store"}
        or filename.startswith((".env.", ".coverage"))
        or filename.endswith((".pyc", ".pyo"))
        or Path(filename).suffix.lower() in _SCAN_BINARY_SUFFIXES
    )


def _iter_publishable_text_files(root: Path) -> list[tuple[str, str]]:
    results: list[tuple[str, str]] = []
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = [
            d for d in sorted(dirs) if d not in _SCAN_EXCLUDED_DIRS and not d.endswith(".egg-info")
        ]
        for filename in sorted(files):
            if _should_skip_scan_filename(filename):
                continue
            path = Path(dirpath) / filename
            try:
                st = path.lstat()
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
                continue
            try:
                raw = path.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw:
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if any(ord(ch) < 32 and ch not in "\t\n\r" for ch in text):
                continue
            results.append((path.relative_to(root).as_posix(), text))
    return results


def _find_local_path_or_jargon_matches(text: str, rel: str) -> list[str]:
    matches: list[str] = []
    for label, pattern in _LOCAL_PATH_AND_JARGON_PATTERNS:
        match = pattern.search(text)
        if match is not None:
            matches.append(f"{rel}: {label} matched {match.group(0)!r}")
    return matches


def test_pyproject_readme_and_license() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    _validate_pyproject_metadata(pyproject, REPO_ROOT)


def _extract_module_version(path: Path) -> str:
    match = re.search(
        r'^__version__\s*=\s*["\']([^"\']+)["\']',
        path.read_text(encoding="utf-8"),
        re.MULTILINE,
    )
    assert match is not None, f"Missing __version__ assignment in {path}"
    return match.group(1)


def test_release_version_consistency() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    manifest = yaml.safe_load((REPO_ROOT / "plugin.yaml").read_text(encoding="utf-8"))
    version = pyproject["project"]["version"]
    assert manifest["version"] == version, f"plugin.yaml version {manifest['version']!r} != {version!r}"
    assert _extract_module_version(REPO_ROOT / "__init__.py") == version
    assert _extract_module_version(REPO_ROOT / "tls_extract" / "__init__.py") == version
    changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    _validate_changelog_version(changelog, version)


def test_metadata_and_changelog_validators_reject_invalid() -> None:
    base = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    missing_license = {"project": {k: v for k, v in base["project"].items() if k != "license"}}
    with pytest.raises(AssertionError):
        _validate_pyproject_metadata(missing_license, REPO_ROOT)

    non_mit = {"project": {**base["project"], "license": "Apache-2.0"}}
    with pytest.raises(AssertionError):
        _validate_pyproject_metadata(non_mit, REPO_ROOT)

    bad_url = {"project": {**base["project"], "urls": {**base["project"]["urls"], "Homepage": "https://"}}}
    with pytest.raises(AssertionError):
        _validate_pyproject_metadata(bad_url, REPO_ROOT)

    ws_url = {
        "project": {
            **base["project"],
            "urls": {**base["project"]["urls"], "Issues": "https://example.com/a b"},
        }
    }
    with pytest.raises(AssertionError):
        _validate_pyproject_metadata(ws_url, REPO_ROOT)

    for extra_url in ("http://invalid host", "http://example.com"):
        bad_extra = {"project": {**base["project"], "urls": {**base["project"]["urls"], "Support": extra_url}}}
        with pytest.raises(AssertionError):
            _validate_pyproject_metadata(bad_extra, REPO_ROOT)

    bad_classifier = {
        "project": {
            **base["project"],
            "classifiers": [*base["project"]["classifiers"], "License :: OSI Approved :: MIT License"],
        }
    }
    with pytest.raises(AssertionError):
        _validate_pyproject_metadata(bad_classifier, REPO_ROOT)

    valid_changelog = (
        "## [0.1.0] - 2026-12-26\n\n"
        "[0.1.0]: https://github.com/nazavod777/hermes-tls-extract/releases/tag/v0.1.0\n"
    )
    _validate_changelog_version(valid_changelog, "0.1.0")

    wrong_heading = valid_changelog.replace("## [0.1.0]", "### [0.1.0]")
    with pytest.raises(AssertionError):
        _validate_changelog_version(wrong_heading, "0.1.0")

    wrong_tag = valid_changelog.replace("/tag/v0.1.0", "/tag/v0.1.1")
    with pytest.raises(AssertionError):
        _validate_changelog_version(wrong_tag, "0.1.0")


def test_no_local_paths_or_internal_jargon() -> None:
    matches: list[str] = []
    for rel, text in _iter_publishable_text_files(REPO_ROOT):
        matches.extend(_find_local_path_or_jargon_matches(text, rel))
    assert not matches, "Found hardcoded local paths or internal jargon:\n" + "\n".join(matches)


def test_iter_publishable_text_files_filters(tmp_path: Path) -> None:
    good = tmp_path / "good.txt"
    good.write_text("clean content\n", encoding="utf-8")

    for name in (
        ".env",
        ".env.local",
        ".DS_Store",
        ".coverage",
        ".coverage.1",
        ".coverage-branch",
        "a.pyc",
        "b.pyo",
        "i.png",
    ):
        (tmp_path / name).write_text("skip\n", encoding="utf-8")
    (tmp_path / ".git").write_text(
        "gitdir: /" + "ho" + "me/alice/project/.git/worktrees/release\n",
        encoding="utf-8",
    )

    for dirname, fname in (
        (".mypy_cache", "index.json"),
        ("htmlcov", "index.html"),
        ("venv", "sample.txt"),
        ("node_modules", "sample.txt"),
        (".venv", "sample.txt"),
        ("pkg.egg-info", "PKG-INFO"),
    ):
        subdir = tmp_path / dirname
        subdir.mkdir()
        (subdir / fname).write_text("skip\n", encoding="utf-8")

    (tmp_path / "bad_utf8.txt").write_bytes(b"\xff\xfe\xfd")
    (tmp_path / "ctrl.txt").write_bytes(b"hello\x07world")
    (tmp_path / "nul.txt").write_bytes(b"hello\x00world")
    (tmp_path / "big.txt").write_bytes(b"a" * (MAX_FILE_BYTES + 1))

    try:
        (tmp_path / "broken_link.txt").symlink_to(tmp_path / "missing_target")
        (tmp_path / "valid_link.txt").symlink_to(good)
    except OSError:
        pass

    found = [rel for rel, _ in _iter_publishable_text_files(tmp_path)]
    assert found == ["good.txt"]


def test_find_local_path_or_jargon_matches() -> None:
    bad_samples = (
        "/" + "ho" + "me/alice/project",
        "/" + "Us" + "ers/alice/project",
        "C:\\" + "Us" + "ers\\alice\\project",
        "C:/" + "Us" + "ers/alice/project",
        "c:\\" + "us" + "ers\\alice\\project",
        "C:\\" + "Us" + "ers\\Alice Smith\\repo",
        "C:\\" + "Us" + "ers\\Пётр\\repo",
        "/" + "ho" + "me/测试/repo",
        "/" + "Us" + "ers/Alice Smith/repo",
        "/" + "ho" + "me/dev_user/project",
        "see migration-" + "handoff notes",
        "path/work" + "WORK/repo",
        "run free" + "hand_codex now",
        "use free" + "hand login",
        "next free" + "hand turn",
        "review by gpt-6.3-as" + "tra",
        "note as" + "tra_repro case",
        "see as" + "tra review",
        "after as" + "tra-round check",
    )
    for sample in bad_samples:
        assert _find_local_path_or_jargon_matches(sample, "sample.txt"), (
            f"Expected match for {sample!r}"
        )

    clean_samples = (
        "Freehand drawing tool",
        "C:\\escaped\\path",
        "https://example.com/Users/docs",
        "https://example.com/Users/docs/guide",
        "~/.config/hermes-tls-extract/config.yaml",
    )
    for sample in clean_samples:
        assert not _find_local_path_or_jargon_matches(sample, "sample.txt"), (
            f"Unexpected match for {sample!r}"
        )


def test_ci_workflow_contract() -> None:
    ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    text = _assert_text_hygiene(ci_path)
    data = yaml.safe_load(text)
    test_job = data["jobs"]["test"]
    matrix = test_job["strategy"]["matrix"]
    assert set(matrix["os"]) == {"ubuntu-latest", "macos-latest", "windows-latest"}
    assert set(matrix["python-version"]) == {"3.11", "3.12", "3.13"}

    runs = [step.get("run", "") for step in test_job["steps"]]
    assert any("ruff check __init__.py tls_extract tests" in cmd for cmd in runs), (
        "CI must run 'ruff check __init__.py tls_extract tests'"
    )
    assert any("pytest" in cmd for cmd in runs), "CI must run pytest"


def test_docs_and_assets_scanner_hygiene() -> None:
    paths = [REPO_ROOT / rel for rel in ALL_DOC_FILES]
    paths.extend(sorted(ASSETS_DIR.glob("*.svg")))
    for path in paths:
        text = _assert_text_hygiene(path)
        for label, pattern in _FORBIDDEN_PATTERNS:
            match = pattern.search(text)
            assert match is None, f"{path}: forbidden pattern {label} matched {match.group(0)!r}"


def test_agents_md_constraints() -> None:
    agents_path = REPO_ROOT / "AGENTS.md"
    text = _assert_text_hygiene(agents_path)
    line_count = len(text.splitlines())
    assert line_count <= 120, f"AGENTS.md must be <= 120 lines, got {line_count}"
    for cmd in ("fetch", "doctor", "profiles", "setup", "bench"):
        assert cmd in text, f"AGENTS.md must reference CLI command {cmd!r}"
    for link in ("docs/configuration.md", "docs/architecture.md"):
        assert link in text, f"AGENTS.md must link to {link!r}"
