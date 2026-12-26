"""Unit tests for shared extractor primitives, charset decoding, and 3-stage HTML extraction."""

from __future__ import annotations

import codecs
import json

import pytest

from tls_extract.extractors import (
    ExtractedDocument,
    clean_markdown_text,
    escape_md_block_boundaries,
    is_safe_link_url,
    strip_data_uri_images,
)
from tls_extract.extractors.charset import decode_bytes
from tls_extract.extractors.html import extract_html

# ---------------------------------------------------------------------------
# Shared primitives (tls_extract.extractors)
# ---------------------------------------------------------------------------


def test_extracted_document_defaults_and_frozen() -> None:
    doc = ExtractedDocument()
    assert doc.title == ""
    assert doc.content == ""
    assert doc.author == ""
    assert doc.published_date == ""
    assert doc.site_name == ""
    assert doc.language == ""
    assert doc.extraction_method == ""
    assert doc.page_count is None
    assert doc.warning == ""
    with pytest.raises(AttributeError):
        doc.title = "nope"  # type: ignore[misc]


def test_strip_data_uri_images_variants() -> None:
    md = (
        "Intro\n"
        "![Architecture Diagram](data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==)\n"
        "![](<data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=>)\n"
        "![Chart](<data:image/webp;base64,UklGRgAA>)\n"
        "![Normal Logo](https://example.com/logo.png)\n"
        '<img alt="Banner" src="data:image/jpeg;base64,/9j/4AAQSkZJRg==">\n'
        "<img src='data:image/png;base64,AAAA'>\n"
        "Stray data:image/png;base64,QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n"
        "Wrapped data:image/png;base64,QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\n"
        "Trailing==\n"
        "After paragraph"
    )
    cleaned = strip_data_uri_images(md)
    assert "data:image/" not in cleaned
    assert "iVBORw0KGgo" not in cleaned
    assert "PHN2Zz4" not in cleaned
    assert "QUJDREVGR0h" not in cleaned
    assert "ABCDEFGHIJKLMNOPQRSTUVWXYZ" not in cleaned
    assert "[IMAGE: Architecture Diagram]" in cleaned
    assert "[IMAGE: Chart]" in cleaned
    assert "[IMAGE: Banner]" in cleaned
    assert "[IMAGE]" in cleaned
    assert "![Normal Logo](https://example.com/logo.png)" in cleaned
    assert "After paragraph" in cleaned


def test_strip_data_uri_preserves_trailing_prose_on_same_line() -> None:
    text = "Prefix data:image/png;base64,AAAA== suffix words remain"
    assert strip_data_uri_images(text) == "Prefix [IMAGE] suffix words remain"


def test_clean_markdown_text_normalizes_whitespace_and_control_chars() -> None:
    raw = (
        "\ufeffLine 1\u200b\u200c\u200d\u2060   \r\n"
        "Line\x00\x07\x08\x0b\x0c\x1f\x7f\t2\t \r"
        "\n\n\n"
        "![pic](data:image/png;base64,AAAA==)   \n\n\n\n"
        "Line 3  \n"
    )
    assert clean_markdown_text(raw) == "Line 1\nLine\t2\n\n[IMAGE: pic]\n\nLine 3"


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://example.com/page", True),
        ("http://example.com/page?a=1", True),
        ("mailto:user@example.com", True),
        ("/docs/getting-started", True),
        ("./relative.html", True),
        ("../parent/index.html", True),
        ("#section-2", True),
        ("/wiki/Category:Python", True),
        ("javascript:alert(1)", False),
        ("JAVASCRIPT:void(0)", False),
        ("  java\tscript:alert(1)", False),
        ("java script:alert(1)", False),
        ("vbscript:msgbox(1)", False),
        ("data:text/html,<script>alert(1)</script>", False),
        ("file:///etc/passwd", False),
        ("ftp://example.com/archive.tar", False),
        ("https://example.com/\x00bad", False),
        ("", False),
        ("   ", False),
    ],
)
def test_is_safe_link_url(url: str, expected: bool) -> None:
    assert is_safe_link_url(url) is expected


# ---------------------------------------------------------------------------
# Charset decoding (tls_extract.extractors.charset)
# ---------------------------------------------------------------------------


def test_decode_bytes_empty() -> None:
    assert decode_bytes(b"") == ("", "utf-8")


def test_decode_bytes_utf8() -> None:
    raw = "Привет, мир! 🌍 Café 日本語".encode()
    text, enc = decode_bytes(raw)
    assert text == "Привет, мир! 🌍 Café 日本語"
    assert enc == "utf-8"


def test_decode_bytes_boms() -> None:
    sample = "Hello — мир!"
    for bom, expected_codec in [
        (codecs.BOM_UTF8, "utf-8"),
        (codecs.BOM_UTF32_LE, "utf-32-le"),
        (codecs.BOM_UTF32_BE, "utf-32-be"),
        (codecs.BOM_UTF16_LE, "utf-16-le"),
        (codecs.BOM_UTF16_BE, "utf-16-be"),
    ]:
        raw = bom + sample.encode(expected_codec)
        text, enc = decode_bytes(raw, content_type="text/html; charset=iso-8859-1", is_html=True)
        assert text == sample
        assert enc == expected_codec
        assert not text.startswith("\ufeff")


def test_decode_bytes_windows_1251_cyrillic_header_and_meta() -> None:
    html_str = (
        '<html><head><meta charset="windows-1251"></head>'
        "<body><h1>Заголовок статьи</h1><p>Проверка кириллицы в документе.</p></body></html>"
    )
    raw = html_str.encode("windows-1251")

    text_hdr, enc_hdr = decode_bytes(raw, content_type='text/html; charset="windows-1251"', is_html=True)
    assert "Проверка кириллицы" in text_hdr
    assert enc_hdr == "cp1251"

    text_meta, enc_meta = decode_bytes(raw, content_type="text/html", is_html=True)
    assert "Проверка кириллицы" in text_meta
    assert enc_meta == "cp1251"


def test_decode_bytes_windows_1251_statistical_fallback() -> None:
    sample = (
        "Привет! Это достаточно длинный русский текст в кодировке Windows-1251 "
        "для проверки статистического определения кодировки без заголовка и мета-тега."
    )
    raw = sample.encode("windows-1251")
    text, enc = decode_bytes(raw, content_type="text/plain", is_html=False)
    assert "русский текст" in text
    assert enc.lower() in {"cp1251", "windows-1251"}


def test_decode_bytes_windows_1251_single_corrupt_byte_preserves_detected_codec(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sample = (
        "Привет! Это длинный русский текст в кодировке Windows-1251 с одним битым байтом "
        "в середине страницы, чтобы проверить сохранение определённой кодировки."
    )
    prefix, suffix = sample.split(" с одним ", 1)
    # 0x98 is unassigned in cp1251 and raises UnicodeDecodeError under strict decoding.
    corrupt_raw = prefix.encode("windows-1251") + b"\x98" + (" с одним " + suffix).encode("windows-1251")
    with pytest.raises(UnicodeDecodeError):
        corrupt_raw.decode("cp1251")

    class _FakeBest:
        encoding = "cp1251"

    class _FakeMatches:
        def best(self) -> _FakeBest:
            return _FakeBest()

    # Verify with real charset-normalizer first (still preserves Cyrillic rather than UTF-8 replacement),
    # then explicitly guard the UnicodeDecodeError -> errors="replace" branch for cp1251.
    text_real, enc_real = decode_bytes(corrupt_raw, content_type="text/plain", is_html=False)
    assert "русский текст" in text_real
    assert enc_real != "utf-8"

    monkeypatch.setattr("tls_extract.extractors.charset.from_bytes", lambda _: _FakeMatches())
    text_forced, enc_forced = decode_bytes(corrupt_raw, content_type="text/plain", is_html=False)
    assert enc_forced == "cp1251"
    assert "Привет! Это длинный русский текст" in text_forced
    assert "\ufffd" in text_forced
    assert "сохранение определённой кодировки" in text_forced


def test_decode_bytes_shift_jis_cjk() -> None:
    html_str = (
        '<html><head><meta http-equiv="Content-Type" content="text/html; charset=Shift_JIS"></head>'
        "<body><h1>日本語のテスト</h1><p>シフトJISのデコード確認です。</p></body></html>"
    )
    raw = html_str.encode("shift_jis")
    text, enc = decode_bytes(raw, content_type="text/html", is_html=True)
    assert "日本語のテスト" in text
    assert "シフトJIS" in text
    assert enc == "shift_jis"


def test_decode_bytes_whatwg_latin1_only_for_html_and_ignores_utf16_meta() -> None:
    # Byte 0x80 is Euro sign (€) in cp1252, C1 control char in iso8859-1.
    raw = b"Price: \x8010"
    html_text, html_enc = decode_bytes(raw, content_type="text/html; charset=iso-8859-1", is_html=True)
    assert html_enc == "cp1252"
    assert "€10" in html_text

    plain_text, plain_enc = decode_bytes(raw, content_type="text/plain; charset=latin-1", is_html=False)
    assert plain_enc == "iso8859-1"
    assert "\x8010" in plain_text

    # UTF-16 meta tag in ASCII-compatible HTML must be ignored so subsequent meta/UTF-8 wins.
    meta_html = (
        '<html><head><meta charset="utf-16">'
        '<meta content="text/html; charset=windows-1251" http-equiv="Content-Type">'
        "</head><body><p>Привет</p></body></html>"
    ).encode("windows-1251")
    text, enc = decode_bytes(meta_html, is_html=True)
    assert "Привет" in text
    assert enc == "cp1251"


def test_decode_bytes_commented_meta_ignored_and_xml_decl_supported() -> None:
    xml_html = (
        '<?xml version="1.0" encoding="windows-1251"?>'
        '<!-- <meta charset="shift_jis"> -->'
        "<html><body><p>Привет</p></body></html>"
    ).encode("windows-1251")
    text, enc = decode_bytes(xml_html, is_html=True)
    assert "Привет" in text
    assert enc == "cp1251"


def test_decode_bytes_invalid_header_charset_and_lossy_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_utf8 = "Valid UTF-8 café".encode()
    text, enc = decode_bytes(raw_utf8, content_type="text/html; charset=nonexistent-enc-999", is_html=True)
    assert text == "Valid UTF-8 café"
    assert enc == "utf-8"

    # BOM takes precedence even when Content-Type declares something else.
    text_bom, enc_bom = decode_bytes(b"\xff\xfe", content_type="text/plain")
    assert enc_bom == "utf-16-le"
    assert text_bom == ""

    # Without mocking, invalid UTF-8 bytes fall through to charset-normalizer safely.
    raw_corrupt = b"abc\x81\x8d\x8f\x90\x9dxyz"
    cn_text, cn_enc = decode_bytes(raw_corrupt, content_type="text/plain; charset=utf-8")
    assert "abc" in cn_text
    assert isinstance(cn_enc, str) and cn_enc

    # When charset-normalizer finds no candidate, fall back to lossy UTF-8 replacement.
    class _EmptyMatches:
        def best(self) -> None:
            return None

    monkeypatch.setattr("tls_extract.extractors.charset.from_bytes", lambda _: _EmptyMatches())
    fb_text, fb_enc = decode_bytes(b"abc\x80\xffxyz")
    assert fb_enc == "utf-8"
    assert "abc" in fb_text and "xyz" in fb_text and "\ufffd" in fb_text


def test_decode_bytes_xml_decl_iso_2022_jp_rss() -> None:
    rss = (
        '<?xml version="1.0" encoding="ISO-2022-JP"?>'
        "<rss version=\"2.0\"><channel><title>日本語フィード</title>"
        "<item><title>テスト記事</title><description>これは日本語のRSSです。</description></item>"
        "</channel></rss>"
    ).encode("iso-2022-jp")
    # ISO-2022-JP is pure 7-bit ASCII bytes, so strict UTF-8 would have misdecoded it without XML decl check.
    text, enc = decode_bytes(rss, content_type="application/rss+xml", is_html=False)
    assert enc == "iso2022_jp"
    assert "日本語フィード" in text
    assert "これは日本語のRSSです。" in text

    text_flag, enc_flag = decode_bytes(rss, content_type="application/octet-stream", is_xml=True)
    assert enc_flag == "iso2022_jp"
    assert "テスト記事" in text_flag


def test_decode_bytes_meta_attr_parser_ignores_charset_inside_other_attrs() -> None:
    html_utf8 = (
        '<html><head>'
        '<meta name="description" content="charset=iso-8859-1">'
        '<meta charset="utf-8">'
        "</head><body><p>café</p></body></html>"
    ).encode()
    text, enc = decode_bytes(html_utf8, is_html=True)
    assert (text, enc) == (html_utf8.decode("utf-8"), "utf-8")
    assert "café" in text

    # Quoted ">" and bogus charset in description must not shadow a subsequent windows-1251 meta tag.
    html_1251 = (
        '<html><head>'
        '<meta name="description" content="a > b charset=iso-8859-1">'
        '<meta http-equiv="Content-Type" content="text/html; charset=windows-1251">'
        "</head><body><p>Привет мир</p></body></html>"
    ).encode("windows-1251")
    text_1251, enc_1251 = decode_bytes(html_1251, is_html=True)
    assert enc_1251 == "cp1251"
    assert "Привет мир" in text_1251


def test_decode_bytes_ignores_meta_inside_script_style_and_custom_tags() -> None:
    html_1251 = (
        "<html><head>"
        "<script>const tpl = '<meta charset=\"shift_jis\">'; const open = '<!--';</script>"
        '<style>/* <meta charset="iso-8859-1"> */</style>'
        '<!-- <script> -->'
        '<meta-item charset="windows-1252">'
        '<meta charset="windows-1251">'
        "</head><body><p>Привет из скрипта</p></body></html>"
    ).encode("windows-1251")
    text, enc = decode_bytes(html_1251, is_html=True)
    assert enc == "cp1251"
    assert "Привет из скрипта" in text

    # Trailing unclosed <script> inside the 4KB sniff window must not spoof charset.
    unclosed_script = (
        "<html><head><script>const x = '<meta charset=\"shift_jis\">'"
        + ("a" * 5000)
        + "</script></head><body><p>café</p></body></html>"
    ).encode()
    text_unclosed, enc_unclosed = decode_bytes(unclosed_script, is_html=True)
    assert enc_unclosed == "utf-8"
    assert "café" in text_unclosed

    # Trailing unclosed HTML comment closing past byte 4096 must not spoof charset.
    unclosed_comment = (
        '<html><head><!-- <meta charset="windows-1252"> '
        + ("x" * 5000)
        + " --></head><body><p>café</p></body></html>"
    ).encode()
    text_comment, enc_comment = decode_bytes(unclosed_comment, is_html=True)
    assert enc_comment == "utf-8"
    assert "café" in text_comment


# ---------------------------------------------------------------------------
# Stage 1: trafilatura article + metadata
# ---------------------------------------------------------------------------


def test_stage1_trafilatura_article_and_metadata() -> None:
    article_html = """
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <title>Fallback Title</title>
      <meta property="og:title" content="Deep Dive into Async Extractors">
      <meta property="og:site_name" content="Engineering Notes">
      <meta name="author" content="Ada Lovelace">
      <meta property="article:published_time" content="2026-04-15T10:00:00Z">
    </head>
    <body>
      <nav><a href="/home">Home</a> | <a href="/about">About</a></nav>
      <article>
        <h1>Deep Dive into Async Extractors</h1>
        <p>Modern extraction pipelines must remain responsive under slow networks and large documents.
        By isolating CPU-heavy HTML parsing off the event loop, concurrent requests continue making progress
        without head-of-line blocking or memory spikes across parallel hosts.</p>
        <p>Read the <a href="/docs/architecture">architecture guide</a> for details on scheduling,
        domain rules, and safe URL resolution. Avoid clicking
        <a href="javascript:alert(1)">unsafe script links</a> in untrusted web pages.</p>
        <p>Careful sanitization strips embedded thumbnails like
        <img alt="Inline thumb" src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==">
        before sending compact Markdown downstream to language models.</p>
        <p>Benchmarking shows deterministic throughput improvements when combining persistent HTTP/2
        connections with bounded worker pools and strict charset detection across legacy websites.</p>
      </article>
      <footer>Copyright 2026 Engineering Notes</footer>
    </body>
    </html>
    """
    doc = extract_html(article_html, url="https://notes.example.com/posts/async", mode="auto")
    assert doc.extraction_method == "trafilatura"
    assert "Deep Dive into Async Extractors" in doc.title
    assert doc.author == "Ada Lovelace"
    assert doc.site_name == "Engineering Notes"
    assert doc.published_date.startswith("2026-04-15")
    assert doc.language == "en"
    assert "head-of-line blocking" in doc.content
    assert "https://notes.example.com/docs/architecture" in doc.content
    assert "javascript:" not in doc.content.lower()
    assert "data:image/" not in doc.content.lower()
    assert "iVBORw0KGgo" not in doc.content


def test_mode_article_with_xml_declaration_and_empty_html() -> None:
    empty_doc = extract_html("   \n  ", mode="auto")
    assert empty_doc.content == ""

    xml_prefixed = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<!DOCTYPE html><html lang="en"><head><title>XML HTML</title></head><body>'
        "<article><h1>XML HTML</h1>"
        + "<p>This is a full paragraph of meaningful prose meant for article extraction.</p>" * 5
        + "</article></body></html>"
    )
    doc = extract_html(xml_prefixed, url="https://example.com/xml", mode="article")
    assert doc.extraction_method == "trafilatura"
    assert "meaningful prose" in doc.content
    assert doc.language == "en"


# ---------------------------------------------------------------------------
# Stage 2: lxml + markdownify tech docs
# ---------------------------------------------------------------------------


def test_stage2_markdownify_code_fences_tables_links_and_noise_removal() -> None:
    tech_html = """
    <!DOCTYPE html>
    <html lang="en">
    <head><title>TLS Extract SDK Reference</title></head>
    <body>
      <nav><ul><li><a href="/nav">Top Nav Link</a></li></ul></nav>
      <div id="cookie-banner" class="cookie-consent">Accept all cookies to proceed.</div>
      <div role="dialog" aria-modal="true">Subscribe to our newsletter modal!</div>
      <aside>Sidebar advertisement text here.</aside>
      <div hidden>Secret hidden element text.</div>
      <div aria-hidden="true">Screen reader hidden junk.</div>
      <main>
        <article>
          <h1>TLS Extract SDK Reference</h1>
          <p>See the <a href="../guide/install">install guide</a> or
          <a href="javascript:void(0)">click here safely</a>.</p>
          <p><img alt="Flowchart" src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUg=="></p>
          <p><img alt="Logo" src="/assets/logo.png"></p>
          <h2>Python Example</h2>
          <pre><code class="language-python">async def fetch(url: str) -> str:
    return await client.get(url)</code></pre>
          <h2>TypeScript Example</h2>
          <pre><code class="lang-ts">export const run = async (url: string) => fetch(url);</code></pre>
          <h2>Rust Example</h2>
          <div class="highlight highlight-source-rust"><pre><code>fn main() {
    println!("hello rust");
}</code></pre></div>
          <h2>JS Brush Example</h2>
          <pre class="brush: js;">console.log("brush syntax");</pre>
          <h2>Go Data Attribute</h2>
          <pre data-language="go"><code>package main
func main() {}</code></pre>
          <h2>Options Table</h2>
          <table>
            <thead><tr><th>Option</th><th>Default</th><th>Notes</th></tr></thead>
            <tbody>
              <tr><td>mode</td><td>auto</td><td>Extraction stage</td></tr>
              <tr><td>timeout</td><td>30s</td><td>Total request cap</td></tr>
            </tbody>
          </table>
        </article>
      </main>
      <footer>Site footer boilerplate</footer>
    </body>
    </html>
    """
    doc = extract_html(tech_html, url="https://docs.example.com/v1/ref/index.html", mode="full")
    assert doc.extraction_method == "markdownify"
    content = doc.content

    # Noise removed while preserving <main>/<article>
    assert "Top Nav Link" not in content
    assert "Accept all cookies" not in content
    assert "newsletter modal" not in content
    assert "Sidebar advertisement" not in content
    assert "Secret hidden element" not in content
    assert "Screen reader hidden" not in content
    assert "Site footer boilerplate" not in content

    # Code fences with detected languages
    assert "```python\n" in content
    assert "```ts\n" in content
    assert "```rust\n" in content
    assert "```js\n" in content
    assert "```go\n" in content

    # GFM table preserved
    assert "| Option | Default | Notes |" in content
    assert "| --- | --- | --- |" in content
    assert "| timeout | 30s | Total request cap |" in content

    # Link resolution & safety
    assert "[install guide](https://docs.example.com/v1/guide/install)" in content
    assert "click here safely" in content
    assert "javascript:" not in content.lower()
    assert "[IMAGE: Flowchart]" in content
    assert "data:image/" not in content.lower()
    assert "![Logo](https://docs.example.com/assets/logo.png)" in content


def test_stage2_auto_fallback_when_stage1_thin_or_drops_structured_blocks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    doc_html = """
    <html><body><main>
      <h1>API Reference</h1>
      <p>Summary introduction explaining the core interface.</p>
      <pre><code class="language-python">def compute(items):
    return [x * 2 for x in items if x > 0]</code></pre>
      <table>
        <thead><tr><th>Field</th><th>Type</th><th>Description</th></tr></thead>
        <tbody>
          <tr><td>url</td><td>str</td><td>Final post-redirect URL</td></tr>
          <tr><td>title</td><td>str</td><td>Extracted document title</td></tr>
        </tbody>
      </table>
    </main></body></html>
    """
    # Force Stage 1 to simulate trafilatura dropping rich code/table blocks while still >= 200 chars.
    short_s1 = "API Reference summary intro text. " * 7
    assert len(short_s1) >= 200
    monkeypatch.setattr(
        "tls_extract.extractors.html.trafilatura.extract",
        lambda *args, **kwargs: short_s1,
    )
    big_doc_html = doc_html.replace(
        "</table>",
        "".join(
            f"<tr><td>field_{i}</td><td>string</td><td>Detailed documentation for parameter number {i}</td></tr>"
            for i in range(12)
        )
        + "</table>",
    )
    doc = extract_html(big_doc_html, url="https://docs.example.com/api", mode="auto")
    assert doc.extraction_method == "markdownify"
    assert "```python" in doc.content
    assert "| field_11 | string |" in doc.content


def test_stage2_auto_fallback_when_stage1_returns_under_200_chars(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    html = (
        "<html><body><main><h1>Docs</h1>"
        "<p>" + "Structured documentation paragraph text. " * 12 + "</p>"
        "</main></body></html>"
    )
    monkeypatch.setattr("tls_extract.extractors.html.trafilatura.extract", lambda *a, **kw: "Too short.")
    doc = extract_html(html, url="https://docs.example.com", mode="auto")
    assert doc.extraction_method == "markdownify"
    assert "Structured documentation paragraph text." in doc.content


# ---------------------------------------------------------------------------
# Stage 3: SPA hydration & JSON-LD rescue
# ---------------------------------------------------------------------------


def test_stage3_jsonld_article_faq_and_product() -> None:
    ld_payload = {
        "@context": "https://schema.org",
        "@graph": [
            {
                "@type": "TechArticle",
                "headline": "Rescuing SPA Pages",
                "articleBody": (
                    "<p>Client-rendered web applications often ship empty root containers "
                    "alongside rich structured metadata in JSON-LD script blocks.</p>"
                ),
                "author": {"@type": "Person", "name": "Grace Hopper"},
                "datePublished": "2026-03-01",
                "publisher": {"@type": "Organization", "name": "Systems Daily"},
            },
            {
                "@type": "FAQPage",
                "mainEntity": [
                    {
                        "@type": "Question",
                        "name": "Does it execute JavaScript?",
                        "acceptedAnswer": {
                            "@type": "Answer",
                            "text": "No, only strict JSON parsing is performed.",
                        },
                    }
                ],
            },
            {
                "@type": "Product",
                "name": "TLS Extract Pro",
                "description": "Fast local extraction library with zero API keys.",
                "brand": {"@type": "Brand", "name": "Hermes"},
                "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"},
            },
        ],
    }
    spa_html = (
        "<html><head>"
        f'<script type="application/ld+json">{json.dumps(ld_payload)}</script>'
        '</head><body><div id="root"></div></body></html>'
    )
    doc = extract_html(spa_html, url="https://spa.example.com/article", mode="auto")
    assert doc.extraction_method == "spa_rescue"
    assert doc.title == "Rescuing SPA Pages"
    assert doc.author == "Grace Hopper"
    assert doc.published_date == "2026-03-01"
    assert doc.site_name == "Systems Daily"
    assert "empty root containers" in doc.content
    assert "## FAQ" in doc.content
    assert "### Does it execute JavaScript?" in doc.content
    assert "No, only strict JSON parsing is performed." in doc.content
    assert "**Brand:** Hermes" in doc.content
    assert "**Price:** 0 USD" in doc.content


def test_stage3_next_data_rescue() -> None:
    next_data = {
        "buildId": "abc123build",
        "props": {
            "pageProps": {
                "title": "Next.js Hydrated Post",
                "author": "Alan Turing",
                "publishedAt": "2026-02-10",
                "siteName": "Next Blog",
                "articleBody": (
                    "<p>This article content was embedded inside Next.js hydration props "
                    "and rescued cleanly without executing a headless browser.</p>"
                ),
                "token": "should-be-ignored-secret-token-value-123456",
            }
        },
    }
    html = (
        "<html><head><title>NextJS App</title></head><body>"
        '<div id="__next"></div>'
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(next_data)}</script>'
        "</body></html>"
    )
    doc = extract_html(html, url="https://next.example.com/post", mode="auto")
    assert doc.extraction_method == "spa_rescue"
    assert doc.title == "Next.js Hydrated Post"
    assert "# Next.js Hydrated Post" in doc.content
    assert doc.author == "Alan Turing"
    assert doc.published_date == "2026-02-10"
    assert doc.site_name == "Next Blog"
    assert "rescued cleanly without executing a headless browser" in doc.content
    assert "should-be-ignored-secret-token" not in doc.content


def test_stage3_nuxt_data_and_window_nuxt_strict_json_only() -> None:
    nuxt_payload = [
        {"article": 1},
        {"title": "Nuxt 3 Release Notes"},
        "Nuxt 3 serializes hydration payloads as flat JSON arrays inside the script element for fast startup.",
    ]
    nuxt_html = (
        "<html><body><div id='__nuxt'></div>"
        f'<script id="__NUXT_DATA__" type="application/json">{json.dumps(nuxt_payload)}</script>'
        "</body></html>"
    )
    doc = extract_html(nuxt_html, url="https://nuxt.example.com", mode="auto")
    assert doc.extraction_method == "spa_rescue"
    assert "flat JSON arrays inside the script element" in doc.content

    win_nuxt_json = {
        "data": [
            {
                "content": (
                    "Window Nuxt JSON payload rescued safely using json.JSONDecoder raw_decode only."
                )
            }
        ]
    }
    win_html = (
        "<html><body><div id='__nuxt'></div>"
        f"<script>window.__NUXT__={json.dumps(win_nuxt_json)};</script>"
        "</body></html>"
    )
    doc2 = extract_html(win_html, url="https://nuxt.example.com/win", mode="auto")
    assert doc2.extraction_method == "spa_rescue"
    assert "raw_decode only" in doc2.content

    # Non-JSON JavaScript expression must be silently ignored (never eval'd!).
    js_html = (
        "<html><body><div id='__nuxt'></div>"
        "<script>window.__NUXT__=(function(){return {content: 'unsafe'};})()</script>"
        "</body></html>"
    )
    doc3 = extract_html(js_html, url="https://nuxt.example.com/js", mode="auto")
    assert "unsafe" not in doc3.content


def test_stage3_opengraph_and_noscript_fallback_and_disable_flag() -> None:
    html = """
    <html>
      <head>
        <meta property="og:title" content="OG Fallback Title">
        <meta property="og:description" content="Concise OpenGraph description for thin SPAs.">
        <meta name="twitter:description" content="Twitter summary fallback.">
      </head>
      <body>
        <div id="app"></div>
        <noscript>Please enable JavaScript to run this app.</noscript>
      </body>
    </html>
    """
    doc = extract_html(html, url="https://og.example.com", mode="auto", enable_spa_rescue=True)
    assert doc.extraction_method == "spa_rescue"
    assert doc.title == "OG Fallback Title"
    assert "# OG Fallback Title" in doc.content
    assert "Concise OpenGraph description for thin SPAs." in doc.content
    assert "enable JavaScript" not in doc.content

    disabled = extract_html(html, url="https://og.example.com", mode="auto", enable_spa_rescue=False)
    assert disabled.extraction_method != "spa_rescue"
    assert "# OG Fallback Title" not in disabled.content

    og_only = (
        "<html><head>"
        '<meta property="og:title" content="OG Only App">'
        '<meta property="og:description" content="Concise OpenGraph description for empty SPA shell.">'
        '</head><body><div id="app"></div></body></html>'
    )
    rescued_og = extract_html(og_only, url="https://og.example.com", mode="auto", enable_spa_rescue=True)
    assert rescued_og.extraction_method == "spa_rescue"
    assert "# OG Only App" in rescued_og.content
    assert "Concise OpenGraph description" in rescued_og.content

    disabled_og = extract_html(og_only, url="https://og.example.com", mode="auto", enable_spa_rescue=False)
    assert disabled_og.extraction_method != "spa_rescue"
    assert "Concise OpenGraph description" not in disabled_og.content


def test_stage3_does_not_overwrite_real_page_text_with_og_or_jsonld_description() -> None:
    og_html = (
        "<html><head>"
        '<meta property="og:title" content="Example Inc.">'
        '<meta property="og:description" content="The corporate website of Example Inc. offering enterprise '
        'cloud solutions worldwide since 1998.">'
        "</head><body><main><p>Closed on Friday.</p></main></body></html>"
    )
    webpage_ld = json.dumps(
        {
            "@context": "https://schema.org",
            "@type": "WebPage",
            "name": "Example Hours",
            "description": (
                "The corporate website of Example Inc. offering enterprise cloud solutions worldwide "
                "since 1998 with 24/7 support."
            ),
        }
    )
    ld_html = (
        f'<html><head><script type="application/ld+json">{webpage_ld}</script></head>'
        "<body><main><p>Closed on Friday.</p></main></body></html>"
    )
    mixed_js_html = (
        "<html><head>"
        '<meta property="og:description" content="The corporate website of Example Inc. offering enterprise '
        'cloud solutions worldwide since 1998.">'
        "</head><body><main>"
        "<p>Maintenance: closed on Friday. Please enable JavaScript to view the map.</p>"
        "</main></body></html>"
    )
    for mode in ("auto", "full"):
        doc_og = extract_html(og_html, url="https://example.com/hours", mode=mode, enable_spa_rescue=True)
        assert doc_og.content == "Closed on Friday."
        assert doc_og.extraction_method != "spa_rescue"
        assert "corporate website" not in doc_og.content

        doc_ld = extract_html(ld_html, url="https://example.com/hours", mode=mode, enable_spa_rescue=True)
        assert doc_ld.content == "Closed on Friday."
        assert doc_ld.extraction_method != "spa_rescue"
        assert "corporate website" not in doc_ld.content

        doc_mixed = extract_html(
            mixed_js_html,
            url="https://example.com/hours",
            mode=mode,
            enable_spa_rescue=True,
        )
        assert "Maintenance: closed on Friday." in doc_mixed.content
        assert doc_mixed.extraction_method != "spa_rescue"
        assert "corporate website" not in doc_mixed.content


def test_never_emits_raw_html_for_empty_tree_or_hydration_html_key() -> None:
    for mode in ("auto", "full"):
        doc = extract_html("<!doctype html><!-- template -->", url="https://example.com/empty", mode=mode)
        assert doc.content == ""
        assert "<!doctype" not in doc.content.lower()
        assert "<!--" not in doc.content

    next_payload = {
        "props": {
            "pageProps": {
                "html": "<span>Visible article here</span>",
                "content": "<section><b>Secondary block</b></section>",
            }
        }
    }
    spa_html = (
        '<html><body><div id="__next"></div>'
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(next_payload)}</script>'
        "</body></html>"
    )
    spa_doc = extract_html(spa_html, url="https://example.com/spa", mode="auto")
    assert spa_doc.extraction_method == "spa_rescue"
    assert "Visible article here" in spa_doc.content
    assert "Secondary block" in spa_doc.content
    assert "<span" not in spa_doc.content.lower()
    assert "<section" not in spa_doc.content.lower()
    assert "<b" not in spa_doc.content.lower()


def test_stage3_strips_html_from_metadata_preserves_style_tail_and_replaces_surrogates() -> None:
    next_payload = {
        "props": {
            "pageProps": {
                "title": "<em>Article Title</em>",
                "author": "<b>Ada Lovelace</b>",
                "siteName": "<span>Notes Site</span>",
                "html": "<style>p{color:red}</style>Visible article here",
            }
        }
    }
    html = (
        '<html><body><div id="__next"></div>'
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(next_payload)}</script>'
        "</body></html>"
    )
    doc = extract_html(html, url="https://example.com/meta-html", mode="auto")
    assert doc.extraction_method == "spa_rescue"
    assert doc.title == "Article Title"
    assert doc.author == "Ada Lovelace"
    assert doc.site_name == "Notes Site"
    assert doc.content == "# Article Title\n\nVisible article here"
    assert "color:red" not in doc.content

    surrogate_payload = {
        "props": {
            "pageProps": {
                "title": "Bad \ud800 Title",
                "html": "<span>Body with \ud800 lone surrogate</span>",
            }
        }
    }
    surrogate_html = (
        '<html><body><div id="__next"></div>'
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(surrogate_payload)}</script>'
        "</body></html>"
    )
    surrogate_doc = extract_html(surrogate_html, url="https://example.com/surrogate", mode="auto")
    assert surrogate_doc.title == "Bad \ufffd Title"
    assert "Body with \ufffd lone surrogate" in surrogate_doc.content
    surrogate_doc.title.encode("utf-8")
    surrogate_doc.content.encode("utf-8")
    json.dumps(
        {"title": surrogate_doc.title, "content": surrogate_doc.content},
        ensure_ascii=False,
    ).encode("utf-8")
    assert "\ufffd" in clean_markdown_text("raw \ud800 text")


@pytest.mark.parametrize(
    ("body_text", "expect_rescue"),
    [
        ("Closed.", False),
        ("Open 9–5", False),
        ("Ошибка 404", False),
        ("本日休業", False),
        ("Closed. Please enable JavaScript to view the map.", False),
        ("本日休業。Please enable JavaScript to view the map.", False),
        ("Closed for maintenance — please enable JavaScript to view the map.", False),
        ("Please enable JavaScript to view the map—Closed today.", False),
        ("Please enable JavaScript to view the map 本日休業", False),
        ("JavaScript is required for maps, shop closed Friday.", False),
        ("本日休業 please enable JavaScript to view the map.", False),
        ("Closed on Friday.", False),
        ("You need to enable JavaScript to run this app.", True),
        ("Please enable JavaScript to continue.", True),
        ("Please enable JavaScript in your browser to continue.", True),
        (
            (
                "We're sorry but this app doesn't work properly without JavaScript enabled. "
                "Please enable it to continue."
            ),
            True,
        ),
    ],
)
@pytest.mark.parametrize("mode", ["auto", "full", "article"])
def test_stage3_js_boilerplate_only_preserves_short_real_text(
    body_text: str,
    expect_rescue: bool,
    mode: str,
) -> None:
    og_desc = (
        "The corporate website of Example Inc. offering enterprise cloud solutions worldwide since 1998."
    )
    html = (
        "<html><head>"
        f'<meta property="og:description" content="{og_desc}">'
        f"</head><body><main><p>{body_text}</p></main></body></html>"
    )
    doc = extract_html(html, url="https://example.com/short", mode=mode, enable_spa_rescue=True)
    if expect_rescue:
        assert doc.extraction_method == "spa_rescue"
        assert og_desc in doc.content
        assert "enable JavaScript" not in doc.content
    else:
        assert doc.extraction_method != "spa_rescue"
        assert og_desc not in doc.content
        assert body_text in doc.content


def test_h8_h9_cleans_og_title_markup_and_never_treats_hydration_title_as_body() -> None:
    # H8: escaped HTML markup inside og:title plus matching Next.js hydration title/html.
    h8_payload = {
        "props": {
            "pageProps": {
                "title": "<em>Article Title</em>",
                "html": "<span>Visible article here</span>",
            }
        }
    }
    h8_html = (
        "<html><head>"
        '<meta property="og:title" content="&lt;em&gt;Article Title&lt;/em&gt;">'
        "</head><body>"
        '<div id="__next"></div>'
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(h8_payload)}</script>'
        "</body></html>"
    )
    doc = extract_html(h8_html, url="https://example.com/h8", mode="auto")
    assert doc.extraction_method == "spa_rescue"
    assert doc.title == "Article Title"
    assert doc.content == "# Article Title\n\nVisible article here"
    assert "<em" not in doc.title.lower()
    assert "<em" not in doc.content.lower()
    assert "<span" not in doc.content.lower()

    # H9: hydration title/headline (even with extra whitespace or newlines) must never replace real text.
    for raw_title in ("<em>Article   Title</em>", "<em>Article\n  Title</em>"):
        h9_payload = {"props": {"pageProps": {"title": raw_title}}}
        h9_html = (
            "<html><body><main><p>Closed.</p></main>"
            f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(h9_payload)}</script>'
            "</body></html>"
        )
        for mode in ("auto", "full", "article"):
            h9_doc = extract_html(h9_html, url="https://example.com/h9", mode=mode)
            assert h9_doc.content == "Closed."
            assert h9_doc.extraction_method != "spa_rescue"
            assert "Article" not in h9_doc.content

    # H12: nested title subtree and key-order-insensitive title deduplication.
    h12_payloads = [
        {"props": {"pageProps": {"title": {"text": "Article Title"}}}},
        {"props": {"pageProps": {"text": "Article   Title", "seo": {"title": "Article Title"}}}},
        {"props": {"pageProps": {"seo": {"title": "Article Title"}, "text": "Article   Title"}}},
    ]
    for payload in h12_payloads:
        h12_html = (
            "<html><body><main><p>Closed.</p></main>"
            f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(payload)}</script>'
            "</body></html>"
        )
        for mode in ("auto", "full", "article"):
            h12_doc = extract_html(h12_html, url="https://example.com/h12", mode=mode)
            assert h12_doc.content == "Closed."
            assert h12_doc.extraction_method != "spa_rescue"
            assert "Article" not in h12_doc.content


def test_h15_h16_h17_m18_stage3_hardening() -> None:
    # H15: order-independent filtering across all title/headline keys (including nested objects).
    h15_payloads = [
        {"props": {"pageProps": {"title": "Article Title", "headline": "Alternate Article Title", "text": "Article Title"}}},
        {"props": {"pageProps": {"headline": "Alternate Article Title", "title": "Article Title", "text": "Article Title"}}},
        {"props": {"pageProps": {"title": {"text": "Article Title"}, "body": "Article Title"}}},
    ]
    for payload in h15_payloads:
        html = (
            "<html><body><main><p>Closed.</p></main>"
            f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(payload)}</script>'
            "</body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/h15", mode=mode)
            assert doc.content == "Closed."
            assert doc.extraction_method != "spa_rescue"
            assert "Article" not in doc.content

    # H16: nested dict/list under description/summary/excerpt stays fallback-only.
    h16_payloads = [
        {"props": {"pageProps": {"description": {"text": "Our shop is open every day."}}}},
        {"props": {"pageProps": {"description": ["Our shop is open every day."]}}},
        {"props": {"pageProps": {"summary": {"text": "Our shop is open every day."}}}},
        {"props": {"pageProps": {"excerpt": {"text": "Our shop is open every day."}}}},
    ]
    for payload in h16_payloads:
        html = (
            "<html><body><main><p>Closed.</p></main>"
            f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(payload)}</script>'
            "</body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/h16", mode=mode)
            assert doc.content == "Closed."
            assert doc.extraction_method != "spa_rescue"
            assert "open every day" not in doc.content

    # H17: <noscript> is fallback-only and never replaces real visible DOM text.
    h17_real_html = (
        "<html><body><main><p>Closed.</p></main>"
        "<noscript>This long noscript fallback message should never replace visible page content.</noscript>"
        "</body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h17_real_html, url="https://example.com/h17-real", mode=mode)
        assert doc.content == "Closed."
        assert doc.extraction_method != "spa_rescue"
        assert "noscript fallback" not in doc.content

    h17_stub_html = (
        "<html><body><div id='app'></div>"
        "<noscript>This static noscript content rescues a completely empty JavaScript shell page.</noscript>"
        "</body></html>"
    )
    stub_doc = extract_html(h17_stub_html, url="https://example.com/h17-stub", mode="auto")
    assert stub_doc.extraction_method == "spa_rescue"
    assert "rescues a completely empty JavaScript shell page" in stub_doc.content

    # M18: plain paragraph equal to <title> must not be skipped as an ATX heading.
    m18_real_html = (
        "<html><head>"
        "<title>Closed.</title>"
        '<meta property="og:description" content="Our shop is open every day.">'
        "</head><body><main><p>Closed. Please enable JavaScript to continue.</p></main></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m18_real_html, url="https://example.com/m18-real", mode=mode)
        assert doc.content == "Closed. Please enable JavaScript to continue."
        assert doc.extraction_method != "spa_rescue"
        assert "open every day" not in doc.content

    # ATX heading matching <title> alongside pure JS stub still rescues cleanly.
    m18_stub_html = (
        "<html><head>"
        "<title>My App</title>"
        '<meta property="og:description" content="Our real product summary for the empty SPA shell.">'
        "</head><body><main><h1>My App</h1><p>You need to enable JavaScript to run this app.</p></main></body></html>"
    )
    m18_stub_doc = extract_html(m18_stub_html, url="https://example.com/m18-stub", mode="full")
    assert m18_stub_doc.extraction_method == "spa_rescue"
    assert "Our real product summary" in m18_stub_doc.content


def test_h20_h21_h22_m23_m24_edge_cases() -> None:
    # H20: <noscript> removed unconditionally even when wrapping <article> or <main>.
    for landmark in ("article", "main"):
        h20_html = f"<html><body><p>Closed.</p><noscript><{landmark}>Open today.</{landmark}></noscript></body></html>"
        for mode in ("auto", "full", "article"):
            doc = extract_html(h20_html, url="https://example.com/h20", mode=mode)
            assert doc.content == "Closed."

    # H21: description never blocks identical articleBody/preferred block across either key order.
    h21_payloads = [
        {
            "props": {
                "pageProps": {
                    "description": "The new timetable starts on Friday.",
                    "articleBody": "The new timetable starts on Friday.",
                    "aux": "This is an unrelated paragraph from the secondary part of the site.",
                }
            }
        },
        {
            "props": {
                "pageProps": {
                    "articleBody": "The new timetable starts on Friday.",
                    "description": "The new timetable starts on Friday.",
                    "aux": "This is an unrelated paragraph from the secondary part of the site.",
                }
            }
        },
    ]
    for payload in h21_payloads:
        h21_html = (
            '<html><body><div id="__next"></div>'
            f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(payload)}</script>'
            "</body></html>"
        )
        doc = extract_html(h21_html, url="https://example.com/h21", mode="auto")
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "The new timetable starts on Friday."
        assert "unrelated paragraph" not in doc.content

    # H22: zero-width / soft-hyphen normalization unified across title/body dedup.
    h22_payload = {"props": {"pageProps": {"title": "Article\u200b Title", "body": "Article\u200b Title"}}}
    h22_html = (
        "<html><body><p>Closed.</p>"
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(h22_payload)}</script>'
        "</body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h22_html, url="https://example.com/h22", mode=mode)
        assert doc.content == "Closed."
        assert doc.extraction_method != "spa_rescue"

    # M23: short non-boilerplate <noscript> fallback is preserved on empty DOM.
    m23_html = "<html><body><noscript>Maintenance ends on Friday.</noscript></body></html>"
    for mode in ("auto", "full", "article"):
        doc = extract_html(m23_html, url="https://example.com/m23", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "Maintenance ends on Friday."

    # M24: whole-line ATX heading check before sentence splitting.
    m24_preserve_html = (
        "<html><head>"
        "<title>Closed.</title>"
        '<meta property="og:description" content="Our shop is open every day.">'
        "</head><body><main><p>Please enable JavaScript to continue. # Closed.</p></main></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m24_preserve_html, url="https://example.com/m24-keep", mode=mode)
        assert doc.content == "Please enable JavaScript to continue. # Closed."
        assert doc.extraction_method != "spa_rescue"

    m24_rescue_html = (
        "<html><head>"
        "<title>My App v2.0</title>"
        '<meta property="og:description" content="Our shop is open every day.">'
        "</head><body><main><h1>My App v2.0</h1><p>Please enable JavaScript to continue.</p></main></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m24_rescue_html, url="https://example.com/m24-rescue", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "# My App v2.0\n\nOur shop is open every day."

    # Bare <body> (no <main>): trafilatura strips ATX "# " from <h1>, yet Stage 2 cross-check rescues cleanly.
    m24_bare_rescue_html = (
        "<html><head>"
        "<title>My App v2.0</title>"
        '<meta property="og:description" content="Our shop is open every day.">'
        "</head><body><h1>My App v2.0</h1><p>Please enable JavaScript to continue.</p></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m24_bare_rescue_html, url="https://example.com/m24-bare", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "# My App v2.0\n\nOur shop is open every day."

    # When <p>Closed.</p> duplicates <h1>Closed.</h1>, the real paragraph must still prevent rescue.
    m24_dup_para_html = (
        "<html><head>"
        "<title>Closed.</title>"
        '<meta property="og:description" content="Our shop is open every day.">'
        "</head><body><h1>Closed.</h1><p>Closed.</p><p>Please enable JavaScript to continue.</p></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m24_dup_para_html, url="https://example.com/m24-dup", mode=mode)
        assert doc.extraction_method != "spa_rescue"
        assert "Closed." in doc.content
        assert "open every day" not in doc.content


def test_h26_h27_h28_m29_m30_m31_structural_hardening() -> None:
    # H26: <noscript> / <template> cannot hijack metadata, title, JSON-LD, or hydration.
    h26_heading_html = (
        "<html><body><p>Closed.</p><noscript><article><h1>Open today.</h1></article></noscript></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h26_heading_html, url="https://example.com/h26-h", mode=mode)
        assert doc.title == ""
        assert doc.content == "Closed."

    h26_jsonld_html = (
        "<html><body><p>Closed.</p>"
        '<noscript><script type="application/ld+json">'
        '{"@type":"Article","articleBody":"Our shop is open every day."}'
        "</script></noscript></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h26_jsonld_html, url="https://example.com/h26-ld", mode=mode)
        assert doc.content == "Closed."

    # M29: <canvas>, <iframe>, <object> pruned identically in Stage 1 and Stage 2.
    for tag in ("canvas", "iframe", "object"):
        m29_html = f"<html><body><p>Closed.</p><{tag}><article>Open today.</article></{tag}></body></html>"
        for mode in ("auto", "full", "article"):
            doc = extract_html(m29_html, url="https://example.com/m29", mode=mode)
            assert doc.content == "Closed."

    # H27: clean DOM pruning inside <noscript> removes <style>/<script>, preserves tail and <p> breaks.
    h27_style_only = (
        '<html><head><meta property="og:description" content="Maintenance ends on Friday."></head>'
        "<body><noscript><style>.app{display:none}</style></noscript></body></html>"
    )
    doc_h27_only = extract_html(h27_style_only, url="https://example.com/h27-only", mode="auto")
    assert doc_h27_only.extraction_method == "spa_rescue"
    assert doc_h27_only.content == "Maintenance ends on Friday."
    assert ".app" not in doc_h27_only.content

    h27_style_tail = (
        "<html><body><noscript><style>.app{display:none}</style>Maintenance ends on Friday.</noscript></body></html>"
    )
    doc_h27_tail = extract_html(h27_style_tail, url="https://example.com/h27-tail", mode="auto")
    assert doc_h27_tail.extraction_method == "spa_rescue"
    assert doc_h27_tail.content == "Maintenance ends on Friday."

    h27_paras = "<html><body><noscript><p>First line.</p><p>Second line.</p></noscript></body></html>"
    doc_h27_paras = extract_html(h27_paras, url="https://example.com/h27-paras", mode="auto")
    assert doc_h27_paras.extraction_method == "spa_rescue"
    assert doc_h27_paras.content == "First line.\n\nSecond line."

    # H28: single-line Markdown ATX heading matching any title is excluded; multi-line body kept.
    h28_only_payload = {"props": {"pageProps": {"title": "Article Title", "markdown": "# Article Title"}}}
    h28_only_html = (
        "<html><body><p>Closed.</p>"
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(h28_only_payload)}</script>'
        "</body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h28_only_html, url="https://example.com/h28-only", mode=mode)
        assert doc.content == "Closed."
        assert doc.extraction_method != "spa_rescue"

    h28_body_payload = {
        "props": {"pageProps": {"title": "Article Title", "markdown": "# Article Title\n\nReal body text."}}
    }
    h28_body_html = (
        '<html><body><div id="__next"></div>'
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(h28_body_payload)}</script>'
        "</body></html>"
    )
    doc_h28_body = extract_html(h28_body_html, url="https://example.com/h28-body", mode="auto")
    assert doc_h28_body.extraction_method == "spa_rescue"
    assert "Real body text." in doc_h28_body.content

    # M30: soft newline inside JS-boilerplate paragraph collapses cleanly so SPA rescues.
    m30_html = (
        "<html><head>"
        "<title>My App v2.0</title>"
        '<meta property="og:description" content="Our shop is open every day.">'
        "</head><body><h1>My App v2.0</h1><p>Please enable JavaScript\nto continue.</p></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m30_html, url="https://example.com/m30", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "# My App v2.0\n\nOur shop is open every day."

    # M31: literal <p># Closed.</p> is never treated as an HTML heading matching <title>Closed.</title>.
    m31_html = (
        "<html><head>"
        "<title>Closed.</title>"
        '<meta property="og:description" content="Our shop is open every day.">'
        "</head><body><p># Closed.</p><p>Please enable JavaScript to continue.</p></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m31_html, url="https://example.com/m31", mode=mode)
        assert doc.extraction_method != "spa_rescue"
        assert "# Closed." in doc.content
        assert "open every day" not in doc.content


def test_h32_h33_h34_m35_symmetric_pruning_atx_and_plain_dom_blocks() -> None:
    # H32: <template> (and <canvas>/<object>/<iframe>) wrapping <noscript> cannot leak into rescue.
    for wrapper in ("template", "canvas", "object", "iframe"):
        h32_html = (
            '<html><head><meta property="og:description" content="Maintenance ends on Friday."></head>'
            f"<body><{wrapper}><noscript>Outdated notice.</noscript></{wrapper}></body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(h32_html, url="https://example.com/h32", mode=mode)
            assert doc.extraction_method == "spa_rescue"
            assert doc.content == "Maintenance ends on Friday."
            assert "Outdated notice" not in doc.content

    # H33: inert containers pruned before metadata, JSON-LD, and hydration.
    h33_cases = [
        (
            "<html><body><p>Closed.</p><object>"
            '<script type="application/ld+json">'
            '{"@type":"Article","articleBody":"Our shop is open every day."}'
            "</script></object></body></html>"
        ),
        (
            "<html><body><p>Closed.</p><object>"
            '<script id="__NEXT_DATA__" type="application/json">'
            '{"props":{"pageProps":{"body":"Our shop is open every day."}}}'
            "</script></object></body></html>"
        ),
        "<html><body><p>Closed.</p><svg><title>Icon</title></svg></body></html>",
        "<html><body><p>Closed.</p><canvas><h1>Open today.</h1></canvas></body></html>",
    ]
    for html in h33_cases:
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/h33", mode=mode)
            assert doc.title == ""
            assert doc.content == "Closed."

    # H34: CommonMark ATX closing "#" normalized in both filtering and rescue heading dedup.
    h34_only = {"props": {"pageProps": {"title": "Article Title", "markdown": "# Article Title #"}}}
    h34_only_html = (
        "<html><body><p>Closed.</p>"
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(h34_only)}</script>'
        "</body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h34_only_html, url="https://example.com/h34-only", mode=mode)
        assert doc.content == "Closed."
        assert doc.extraction_method != "spa_rescue"

    h34_body = {
        "props": {"pageProps": {"title": "Article Title", "markdown": "# Article Title #\n\nReal body."}}
    }
    h34_body_html = (
        '<html><body><div id="__next"></div>'
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(h34_body)}</script>'
        "</body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h34_body_html, url="https://example.com/h34-body", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "# Article Title #\n\nReal body."

    # M35: plain DOM blocks ignore inline <strong> formatting while keeping <# Closed.> and mixed notices.
    m35_rescue_html = (
        "<html><head>"
        "<title>My App v2.0</title>"
        '<meta property="og:description" content="Our shop is open every day.">'
        "</head><body><h1>My App v2.0</h1>"
        "<p>Please enable <strong>JavaScript</strong>\nto continue.</p></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m35_rescue_html, url="https://example.com/m35-rescue", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "# My App v2.0\n\nOur shop is open every day."

    m35_mixed_html = (
        "<html><head>"
        "<title>My App v2.0</title>"
        '<meta property="og:description" content="Our shop is open every day.">'
        "</head><body><p>Please enable <strong>JavaScript</strong> to view the map—Closed today.</p>"
        "</body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m35_mixed_html, url="https://example.com/m35-mixed", mode=mode)
        assert doc.extraction_method != "spa_rescue"
        assert "Closed today." in doc.content
        assert "open every day" not in doc.content


def test_h36_h37_h38_m39_m40_m41_edge_cases() -> None:
    # H36: prune all _ALWAYS_REMOVE_TAGS inside _html_fragment_to_text and separate blocks.
    h36_next = {"props": {"pageProps": {"html": "<svg><title>Our shop is open every day.</title></svg>"}}}
    h36_next_html = (
        "<html><body><p>Closed.</p>"
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(h36_next)}</script>'
        "</body></html>"
    )
    h36_ld_html = (
        "<html><body><p>Closed.</p>"
        '<script type="application/ld+json">'
        '{"@type":"Article","articleBody":"<canvas>Our shop is open every day.</canvas>"}'
        "</script></body></html>"
    )
    for html in (h36_next_html, h36_ld_html):
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/h36", mode=mode)
            assert doc.content == "Closed."
            assert doc.extraction_method != "spa_rescue"

    h36_mixed = {
        "props": {"pageProps": {"html": "<svg><title>Icon</title></svg><p>Real article body.</p><p>Second.</p>"}}
    }
    h36_mixed_html = (
        '<html><body><div id="__next"></div>'
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(h36_mixed)}</script>'
        "</body></html>"
    )
    doc_h36_mixed = extract_html(h36_mixed_html, url="https://example.com/h36-mixed", mode="auto")
    assert doc_h36_mixed.extraction_method == "spa_rescue"
    assert doc_h36_mixed.content == "Real article body.\n\nSecond."

    # H37: filter title-only sections against all known titles across DOM, JSON-LD, and hydration.
    h37_dom_next = (
        "<html><head><title>Article Title</title></head><body><p>Closed.</p>"
        '<script id="__NEXT_DATA__" type="application/json">'
        '{"props":{"pageProps":{"markdown":"# Article Title #"}}}'
        "</script></body></html>"
    )
    h37_ld = (
        "<html><body><p>Closed.</p>"
        '<script type="application/ld+json">'
        '{"@type":"Article","headline":"Article Title","articleBody":"Article Title"}'
        "</script></body></html>"
    )
    for html in (h37_dom_next, h37_ld):
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/h37", mode=mode)
            assert doc.content == "Closed."
            assert doc.extraction_method != "spa_rescue"

    # H38: never replace real page content with a rescued JS-boilerplate stub.
    h38_payloads = [
        {"props": {"pageProps": {"body": "Please enable JavaScript to continue."}}},
        {"props": {"pageProps": {"title": "My App", "markdown": "# My App\n\nPlease enable JavaScript to continue."}}},
    ]
    for payload in h38_payloads:
        h38_html = (
            "<html><body><p>Closed.</p>"
            f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(payload)}</script>'
            "</body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(h38_html, url="https://example.com/h38", mode=mode)
            assert doc.content == "Closed."
            assert doc.extraction_method != "spa_rescue"

    # M39: DOM-level JS boilerplate check inside <noscript> before Markdown conversion.
    m39_html = (
        '<html><head><meta property="og:description" content="Maintenance ends on Friday."></head>'
        "<body><noscript><p>Please enable <strong>JavaScript</strong> to continue.</p></noscript></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m39_html, url="https://example.com/m39", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "Maintenance ends on Friday."

    # M40: meaningful <img alt> prevents false JS-stub rescue; empty alt still rescues.
    m40_keep_html = (
        '<html><head><meta property="og:description" content="Our shop is open every day."></head>'
        '<body><p><img alt="Closed on Friday." src="/status.png"></p>'
        "<p>Please enable JavaScript to continue.</p></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m40_keep_html, url="https://example.com/m40-keep", mode=mode)
        assert doc.extraction_method != "spa_rescue"
        assert "open every day" not in doc.content
        if mode != "article":
            assert "Closed on Friday." in doc.content

    m40_empty_alt_html = (
        '<html><head><meta property="og:description" content="Our shop is open every day."></head>'
        '<body><p><img alt="" src="/spacer.gif"></p>'
        "<p>Please enable JavaScript to continue.</p></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m40_empty_alt_html, url="https://example.com/m40-empty", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "Our shop is open every day."

    # M41: invisible zero-width chars stripped before JS-boilerplate fullmatch.
    m41_html = (
        '<html><head><meta property="og:description" content="Maintenance ends on Friday."></head>'
        "<body><p>Please enable Java&#8203;Script to continue.</p></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m41_html, url="https://example.com/m41", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "Maintenance ends on Friday."


def test_h42_h43_h44_m45_m46_m47_tri_state_classifier() -> None:
    # H42: all title variants recorded independently (JSON-LD headline+name, DOM <title>+og:title).
    h42_ld_html = (
        "<html><body><p>Closed.</p>"
        '<script type="application/ld+json">'
        '{"@type":"Article","headline":"Article Headline","name":"Old Article Name",'
        '"articleBody":"Old Article Name"}'
        "</script></body></html>"
    )
    h42_dom_html = (
        "<html><head><title>Old DOM Title</title>"
        '<meta property="og:title" content="Canonical OG Title"></head>'
        "<body><p>Closed.</p>"
        '<script id="__NEXT_DATA__" type="application/json">'
        '{"props":{"pageProps":{"markdown":"# Old DOM Title #"}}}'
        "</script></body></html>"
    )
    for html in (h42_ld_html, h42_dom_html):
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/h42", mode=mode)
            assert doc.content == "Closed."
            assert doc.extraction_method != "spa_rescue"

    # H43: HTML fragments and Markdown emphasis classified against JS stubs using full known titles.
    h43_payloads = [
        {
            "props": {
                "pageProps": {
                    "title": "My App",
                    "html": "<h1>My App</h1><p>Please enable JavaScript to continue.</p>",
                }
            }
        },
        {"props": {"pageProps": {"markdown": "Please enable **JavaScript** to continue."}}},
    ]
    for payload in h43_payloads:
        h43_html = (
            "<html><body><p>Closed.</p>"
            f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(payload)}</script>'
            "</body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(h43_html, url="https://example.com/h43", mode=mode)
            assert doc.content == "Closed."
            assert doc.extraction_method != "spa_rescue"

    # H44: <h1> containing <img alt> is not stripped as a title-only heading.
    h44_html = (
        "<html><head><title>My App</title>"
        '<meta property="og:description" content="Our shop is open every day."></head>'
        '<body><h1>My App<img alt="Closed on Friday." src="/status.png"></h1>'
        "<p>Please enable JavaScript to continue.</p></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h44_html, url="https://example.com/h44", mode=mode)
        assert doc.extraction_method != "spa_rescue"
        assert "open every day" not in doc.content
        if mode != "article":
            assert "Closed on Friday." in doc.content

    # M45: JSON-LD description collected independently when articleBody is a JS stub.
    m45_html = (
        "<html><body><div id='root'></div>"
        '<script type="application/ld+json">'
        '{"@type":"Article","headline":"My App",'
        '"articleBody":"Please enable JavaScript to continue.",'
        '"description":"Maintenance ends on Friday."}'
        "</script></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m45_html, url="https://example.com/m45", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "# My App\n\nMaintenance ends on Friday."

    # M46: known_titles passed into _extract_noscript_text drops title+JS-stub <noscript>.
    m46_html = (
        "<html><head><title>My App</title>"
        '<meta property="og:description" content="Our shop is open every day."></head>'
        "<body><noscript><h1>My App</h1>"
        "<p>Please enable <strong>JavaScript</strong> to continue.</p></noscript></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m46_html, url="https://example.com/m46", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "# My App\n\nOur shop is open every day."

    # M47: image-only page and title-only heading page classify as "content" (never fallback-replaced).
    m47_img_only = (
        '<html><head><meta property="og:description" content="Our shop is open every day."></head>'
        '<body><img alt="Closed on Friday." src="/status.png"></body></html>'
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m47_img_only, url="https://example.com/m47-img", mode=mode)
        assert doc.extraction_method != "spa_rescue"
        assert "open every day" not in doc.content
        if mode != "article":
            assert "Closed on Friday." in doc.content

    m47_heading_only = (
        "<html><head><title>Closed.</title>"
        '<meta property="og:description" content="Our shop is open every day."></head>'
        "<body><h1>Closed.</h1></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m47_heading_only, url="https://example.com/m47-h1", mode=mode)
        assert doc.extraction_method != "spa_rescue"
        assert "Closed." in doc.content
        assert "open every day" not in doc.content


def test_h48_h49_h50_m51_m52_m53_round12_consistency() -> None:
    # H48: Markdown emphasis stripped before clause splitting and in title/heading comparisons.
    h48_stubs = [
        {"props": {"pageProps": {"markdown": "**Please enable JavaScript to continue.**"}}},
        {"props": {"pageProps": {"markdown": "_Please enable JavaScript to continue._"}}},
        {"props": {"pageProps": {"markdown": "***Please enable JavaScript to continue.***"}}},
        {
            "props": {
                "pageProps": {
                    "title": "My App",
                    "markdown": "# **My App**\n\nPlease enable JavaScript to continue.",
                }
            }
        },
        {"props": {"pageProps": {"title": "My App", "markdown": "# _My App_ #"}}},
        {"props": {"pageProps": {"title": "My App", "markdown": "**My App**"}}},
    ]
    for payload in h48_stubs:
        html = (
            "<html><body><p>Closed.</p>"
            f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(payload)}</script>'
            "</body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/h48", mode=mode)
            assert doc.content == "Closed."
            assert doc.extraction_method != "spa_rescue"

    # Mixed emphasized JS clause + real sentence must remain preserved (not dropped as stub).
    h48_mixed = {
        "props": {"pageProps": {"markdown": "**Please enable JavaScript to continue.** Closed."}}
    }
    h48_mixed_html = (
        '<html><body><div id="__next"></div>'
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(h48_mixed)}</script>'
        "</body></html>"
    )
    doc_h48_mixed = extract_html(h48_mixed_html, url="https://example.com/h48-mixed", mode="auto")
    assert doc_h48_mixed.extraction_method == "spa_rescue"
    assert "Closed." in doc_h48_mixed.content

    # H49: visible <h1> different from <title> is never erased via traf_meta.title.
    h49_keep_html = (
        "<html><head><title>My App</title>"
        '<meta property="og:description" content="Our shop is open every day."></head>'
        "<body><h1>Closed on Friday.</h1><p>Please enable JavaScript to continue.</p></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h49_keep_html, url="https://example.com/h49-keep", mode=mode)
        assert doc.extraction_method != "spa_rescue"
        assert "Closed on Friday." in doc.content
        assert "open every day" not in doc.content

    h49_rescue_html = (
        "<html><head><title>My App</title>"
        '<meta property="og:description" content="Our shop is open every day."></head>'
        "<body><h1>My App</h1><p>Please enable JavaScript to continue.</p></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h49_rescue_html, url="https://example.com/h49-rescue", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "# My App\n\nOur shop is open every day."

    # H50: per-candidate raw_html preservation in both JSON key orders (hidden vs visible, h1 vs p).
    h50_hidden_orders = [
        {
            "props": {
                "pageProps": {
                    "description": "<div hidden>Closed on Friday.</div>",
                    "html": "<p>Closed on Friday.</p>",
                }
            }
        },
        {
            "props": {
                "pageProps": {
                    "html": "<p>Closed on Friday.</p>",
                    "description": "<div hidden>Closed on Friday.</div>",
                }
            }
        },
    ]
    for payload in h50_hidden_orders:
        html = (
            '<html><body><div id="__next"></div>'
            f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(payload)}</script>'
            "</body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/h50-hidden", mode=mode)
            assert doc.extraction_method == "spa_rescue"
            assert doc.content == "Closed on Friday."

    h50_same_text_orders = [
        {
            "props": {
                "pageProps": {
                    "description": "<h1>My App</h1><p>Please enable JavaScript to continue.</p>",
                    "html": "<p>My App</p><p>Please enable JavaScript to continue.</p>",
                }
            }
        },
        {
            "props": {
                "pageProps": {
                    "html": "<p>My App</p><p>Please enable JavaScript to continue.</p>",
                    "description": "<h1>My App</h1><p>Please enable JavaScript to continue.</p>",
                }
            }
        },
    ]
    results_h50 = []
    for payload in h50_same_text_orders:
        html = (
            '<html><head><title>My App</title></head><body><div id="__next"></div>'
            f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(payload)}</script>'
            "</body></html>"
        )
        doc = extract_html(html, url="https://example.com/h50-same", mode="auto")
        results_h50.append((doc.extraction_method, doc.content))
    assert results_h50[0] == results_h50[1]
    assert results_h50[0][0] == "spa_rescue"
    assert "My App" in results_h50[0][1]

    # M51: Markdown line boundaries preserved in JSON-LD so ATX heading + JS stub is rejected.
    m51_html = (
        '<html><body><div id="root"></div>'
        '<script type="application/ld+json">'
        '{"@type":"Article","headline":"My App",'
        '"articleBody":"# My App\\n\\nPlease enable JavaScript to continue.",'
        '"description":"Maintenance ends on Friday."}'
        "</script></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m51_html, url="https://example.com/m51", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "# My App\n\nMaintenance ends on Friday."

    # M52: leading-heading dedup checks all_known_titles (no duplicate # Canonical OG Title).
    m52_payload = {
        "props": {"pageProps": {"markdown": "# Old DOM Title\n\nThe ferry is closed on Friday."}}
    }
    m52_html = (
        "<html><head><title>Old DOM Title</title>"
        '<meta property="og:title" content="Canonical OG Title"></head>'
        '<body><div id="__next"></div>'
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(m52_payload)}</script>'
        "</body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m52_html, url="https://example.com/m52", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.title == "Canonical OG Title"
        assert doc.content == "# Old DOM Title\n\nThe ferry is closed on Friday."

    # M53: hidden/noise elements cleaned inside HTML fragments identically to _classify_dom_state.
    m53_mixed = {
        "props": {
            "pageProps": {"html": "<div hidden>Old schedule, closed daily.</div><p>Open Monday.</p>"}
        }
    }
    m53_mixed_html = (
        '<html><body><div id="__next"></div>'
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(m53_mixed)}</script>'
        "</body></html>"
    )
    doc_m53_mixed = extract_html(m53_mixed_html, url="https://example.com/m53-mixed", mode="auto")
    assert doc_m53_mixed.extraction_method == "spa_rescue"
    assert doc_m53_mixed.content == "Open Monday."

    m53_hidden_only = {"props": {"pageProps": {"html": "<div hidden>Closed on Friday.</div>"}}}
    m53_hidden_html = (
        "<html><body><p>Open Monday.</p>"
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(m53_hidden_only)}</script>'
        "</body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m53_hidden_html, url="https://example.com/m53-hidden", mode=mode)
        assert doc.content == "Open Monday."
        assert doc.extraction_method != "spa_rescue"


def test_h54_h55_h56_h57_h58_m59_m60_round13_hardening() -> None:
    # H54: <title>/<meta> inside <body> must never enter independent head known_titles.
    h54_html = (
        "<html><head><title>Site Name</title>"
        '<meta property="og:description" content="Our shop is open every day."></head>'
        "<body><title>Closed on Friday.</title>"
        '<meta property="og:title" content="Closed on Friday.">'
        "<h1>Closed on Friday.</h1>"
        "<p>Please enable JavaScript to continue.</p></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h54_html, url="https://example.com/h54", mode=mode)
        assert doc.extraction_method != "spa_rescue"
        assert "Closed on Friday." in doc.content
        assert "open every day" not in doc.content

    # H55: symmetric emphasis matching (title="**My App**" matches "# My App" and vice versa).
    h55_payload = {
        "props": {
            "pageProps": {
                "title": "**My App**",
                "markdown": "# My App\n\nPlease enable JavaScript to continue.",
            }
        }
    }
    h55_html = (
        "<html><body><p>Closed.</p>"
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(h55_payload)}</script>'
        "</body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h55_html, url="https://example.com/h55", mode=mode)
        assert doc.content == "Closed."
        assert doc.extraction_method != "spa_rescue"

    h55_dedup_html = (
        "<html><head><title>**My App**</title></head><body><div id='__next'></div>"
        '<script id="__NEXT_DATA__" type="application/json">'
        '{"props":{"pageProps":{"markdown":"# My App\\n\\nThe ferry is closed on Friday."}}}'
        "</script></body></html>"
    )
    doc_h55_dedup = extract_html(h55_dedup_html, url="https://example.com/h55-dedup", mode="auto")
    assert doc_h55_dedup.extraction_method == "spa_rescue"
    assert doc_h55_dedup.content == "# My App\n\nThe ferry is closed on Friday."

    # H56: mixed Markdown+HTML preserves heading/paragraph breaks; emphasized JS stub inside <p> caught.
    h56_mixed_payloads = [
        {
            "props": {
                "pageProps": {
                    "title": "My App",
                    "html": "# My App\n\nPlease enable <b>JavaScript</b> to continue.",
                }
            }
        },
        {
            "props": {
                "pageProps": {
                    "title": "My App",
                    "html": "# My App\n<!-- note -->\nPlease enable JavaScript to continue.",
                }
            }
        },
    ]
    for payload in h56_mixed_payloads:
        html = (
            "<html><body><p>Closed.</p>"
            f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(payload)}</script>'
            "</body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/h56-mixed", mode=mode)
            assert doc.content == "Closed."
            assert doc.extraction_method != "spa_rescue"

    h56_dom_stub = (
        "<html><head><title>My App</title>"
        '<meta property="og:description" content="Our shop is open every day."></head>'
        "<body><h1>My App</h1><p>**Please enable JavaScript to continue.**</p></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h56_dom_stub, url="https://example.com/h56-dom", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "# My App\n\nOur shop is open every day."

    h56_dom_real = (
        "<html><head><title>My App</title>"
        '<meta property="og:description" content="Our shop is open every day."></head>'
        "<body><p>**Closed.**</p></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h56_dom_real, url="https://example.com/h56-real", mode=mode)
        assert doc.extraction_method != "spa_rescue"
        assert "Closed." in doc.content
        assert "open every day" not in doc.content

    # H57: explicit hidden overrides <article>/<main> and wrapper landmarks in Stage 1 and Stage 2.
    h57_cases = [
        "<html><body><p>Open Monday.</p><article hidden><p>Secret closed.</p></article></body></html>",
        "<html><body><p>Open Monday.</p><main hidden><p>Secret closed.</p></main></body></html>",
        "<html><body><p>Open Monday.</p><div hidden><article><p>Secret closed.</p></article></div></body></html>",
    ]
    for html in h57_cases:
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/h57", mode=mode)
            assert doc.content == "Open Monday."
            assert "Secret closed" not in doc.content

    # H58: trafilatura.extract_metadata cannot resurrect hidden HTML inside og:description.
    h58_html = (
        "<html><head>"
        '<meta property="og:description" content="&lt;div hidden&gt;Secret schedule.&lt;/div&gt;">'
        "</head><body><div id='app'></div></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h58_html, url="https://example.com/h58", mode=mode)
        assert "Secret schedule" not in doc.content
        assert doc.content == ""

    # M59: pre-filter dedup preserves Markdown line boundaries across both JSON key orders.
    m59_orders = [
        {
            "props": {
                "pageProps": {
                    "title": "My App",
                    "description": "# My App Please enable JavaScript to continue.",
                    "markdown": "# My App\n\nPlease enable JavaScript to continue.",
                }
            }
        },
        {
            "props": {
                "pageProps": {
                    "title": "My App",
                    "markdown": "# My App\n\nPlease enable JavaScript to continue.",
                    "description": "# My App Please enable JavaScript to continue.",
                }
            }
        },
    ]
    for payload in m59_orders:
        m59_html = (
            "<html><body><p>Closed.</p>"
            f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(payload)}</script>'
            "</body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(m59_html, url="https://example.com/m59", mode=mode)
            assert doc.content == "Closed."
            assert doc.extraction_method != "spa_rescue"

    # M60: multi-line block where ALL non-empty lines are known titles is rejected.
    m60_payload = {"props": {"pageProps": {"title": "My App", "markdown": "# My App\n\n# My App"}}}
    m60_html = (
        "<html><body><p>Closed.</p>"
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(m60_payload)}</script>'
        "</body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m60_html, url="https://example.com/m60", mode=mode)
        assert doc.content == "Closed."
        assert doc.extraction_method != "spa_rescue"

    # Additional regression variants (H56, H57, H58, M59 same-tier).
    h56_exact_payload = {
        "props": {
            "pageProps": {
                "title": "My App",
                "html": "<h1>My App</h1><p>**Please enable JavaScript to continue.**</p>",
            }
        }
    }
    h56_exact_html = (
        "<html><body><p>Closed.</p>"
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(h56_exact_payload)}</script>'
        "</body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h56_exact_html, url="https://example.com/h56-exact", mode=mode)
        assert doc.content == "Closed."
        assert doc.extraction_method != "spa_rescue"

    h57_exact_payload = {
        "props": {
            "pageProps": {
                "html": "<article hidden>Old schedule, closed daily.</article><p>Open Monday.</p>"
            }
        }
    }
    h57_exact_html = (
        '<html><body><div id="__next"></div>'
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(h57_exact_payload)}</script>'
        "</body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h57_exact_html, url="https://example.com/h57-exact", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "Open Monday."

    h58_exact_html = (
        "<html><head>"
        '<meta property="og:description" '
        'content="&lt;div hidden&gt;Old schedule, closed daily.&lt;/div&gt;&lt;p&gt;Open Monday.&lt;/p&gt;">'
        '</head><body><div id="app"></div></body></html>'
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h58_exact_html, url="https://example.com/h58-exact", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "Open Monday."
        assert "Old schedule" not in doc.content

    m59_same_tier_orders = [
        {
            "props": {
                "pageProps": {
                    "title": "My App",
                    "body": "# My App\n\nPlease enable JavaScript to continue.",
                    "markdown": "# My App Please enable JavaScript to continue.",
                }
            }
        },
        {
            "props": {
                "pageProps": {
                    "title": "My App",
                    "markdown": "# My App Please enable JavaScript to continue.",
                    "body": "# My App\n\nPlease enable JavaScript to continue.",
                }
            }
        },
    ]
    m59_contents = []
    for payload in m59_same_tier_orders:
        m59_st_html = (
            '<html><body><div id="__next"></div>'
            f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(payload)}</script>'
            "</body></html>"
        )
        m59_contents.append(extract_html(m59_st_html, url="https://example.com/m59-st", mode="auto").content)
    assert m59_contents[0] == m59_contents[1]
    assert "My App Please enable JavaScript" in m59_contents[0]


def test_h63_h64_h65_m66_round14_hardening() -> None:
    from tls_extract.extractors.html import _strip_md_emphasis

    # H63: [hidden] pruned uniformly from active_tree, visible_tree, and noscript_tree.
    h63_cases = [
        (
            "<html><body><p>Closed.</p><article hidden>"
            '<script type="application/ld+json">'
            '{"@type":"Article","articleBody":"Our shop is open every day."}'
            "</script></article></body></html>"
        ),
        (
            "<html><body><p>Closed.</p><article hidden>"
            '<script id="__NEXT_DATA__" type="application/json">'
            '{"props":{"pageProps":{"body":"Our shop is open every day."}}}'
            "</script></article></body></html>"
        ),
        (
            '<html><head><meta property="og:description" content="Maintenance ends on Friday."></head>'
            "<body><noscript hidden>Outdated notice.</noscript></body></html>"
        ),
        (
            '<html><head><meta property="og:description" content="Maintenance ends on Friday."></head>'
            "<body><div hidden><noscript>Outdated notice.</noscript></div></body></html>"
        ),
    ]
    for idx, html in enumerate(h63_cases):
        expected = "Closed." if idx < 2 else "Maintenance ends on Friday."
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/h63", mode=mode)
            assert doc.content == expected
            assert "Our shop is open every day." not in doc.content
            assert "Outdated notice." not in doc.content

    # H64: inline HTML inside Markdown heading merged before ATX heading line detection.
    h64_payload = {
        "props": {
            "pageProps": {
                "title": "My App",
                "html": "# My <em>App</em>\nPlease enable JavaScript to continue.",
            }
        }
    }
    h64_html = (
        "<html><body><p>Closed.</p>"
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(h64_payload)}</script>'
        "</body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h64_html, url="https://example.com/h64", mode=mode)
        assert doc.content == "Closed."
        assert doc.extraction_method != "spa_rescue"

    # H65: strictly paired Markdown emphasis stripping never drops bare literal "*".
    assert _strip_md_emphasis("A* Search") == "A* Search"
    assert _strip_md_emphasis("**A+ Search**") == "A+ Search"
    assert _strip_md_emphasis("2 * 3 = 6") == "2 * 3 = 6"
    assert _strip_md_emphasis("A* and B*") == "A* and B*"
    assert _strip_md_emphasis("foo_bar") == "foo_bar"
    assert _strip_md_emphasis("***") == "***"
    assert _strip_md_emphasis("**My App**") == "My App"
    assert _strip_md_emphasis("_My App_") == "My App"
    assert _strip_md_emphasis("*My App*") == "My App"
    assert _strip_md_emphasis("***My App***") == "My App"
    assert _strip_md_emphasis("**Please enable JavaScript to continue.**") == "Please enable JavaScript to continue."
    assert _strip_md_emphasis("_Please enable JavaScript to continue._") == "Please enable JavaScript to continue."
    assert _strip_md_emphasis("Please enable **JavaScript** to continue.") == "Please enable JavaScript to continue."

    h65_html = (
        "<html><head><title>A* Search</title>"
        '<meta property="og:description" content="Our shop is open every day."></head>'
        "<body><h1>A Search</h1><p>Please enable JavaScript to continue.</p></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h65_html, url="https://example.com/h65", mode=mode)
        assert doc.extraction_method != "spa_rescue"
        assert "A Search" in doc.content
        assert "open every day" not in doc.content

    # M66: raw <meta> description preserved as _RescueCandidate before _is_usable_candidate.
    m66_js_html = (
        "<html><head><title>My App</title>"
        '<meta name="description" '
        'content="&lt;h1&gt;My App&lt;/h1&gt;&lt;p&gt;Please enable JavaScript to continue.&lt;/p&gt;">'
        '</head><body><div id="app"></div></body></html>'
    )
    m66_titles_html = (
        "<html><head><title>My App</title>"
        '<meta name="description" content="&lt;p&gt;My App&lt;/p&gt;&lt;p&gt;My App&lt;/p&gt;">'
        '</head><body><div id="app"></div></body></html>'
    )
    for html in (m66_js_html, m66_titles_html):
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/m66-reject", mode=mode)
            assert doc.content == ""

    m66_hidden_html = (
        "<html><head>"
        '<meta property="og:description" '
        'content="&lt;div hidden&gt;Old schedule, closed daily.&lt;/div&gt;&lt;p&gt;Open Monday.&lt;/p&gt;">'
        '</head><body><div id="app"></div></body></html>'
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m66_hidden_html, url="https://example.com/m66-hidden", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "Open Monday."
        assert "Old schedule" not in doc.content


def test_h70_h71_m73_m74_m76_round15_hardening() -> None:
    from tls_extract.extractors.html import _strip_atx_heading_text, _strip_md_emphasis

    # H70: [hidden] applies to <body> and <html> (root element).
    h70_body_noscript = (
        '<html><head><meta property="og:description" content="Maintenance ends on Friday."></head>'
        "<body hidden><noscript>Outdated notice.</noscript></body></html>"
    )
    h70_body_ld = (
        '<html><head><meta property="og:description" content="Maintenance ends on Friday."></head>'
        "<body hidden><p>Outdated</p>"
        '<script type="application/ld+json">{"@type":"Article","articleBody":"Outdated LD"}</script>'
        "</body></html>"
    )
    for html in (h70_body_noscript, h70_body_ld):
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/h70-body", mode=mode)
            assert doc.extraction_method == "spa_rescue"
            assert doc.content == "Maintenance ends on Friday."
            assert "Outdated" not in doc.content

    h70_root_hidden = (
        '<html hidden><head><meta property="og:description" content="Hidden"></head>'
        "<body><p>Hidden</p></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h70_root_hidden, url="https://example.com/h70-root", mode=mode)
        assert doc.title == ""
        assert doc.content == ""

    # H71: deterministic O(n) delimiter stack for nested * / _ emphasis.
    assert _strip_md_emphasis("# __My _App___") == "# My App"
    assert (
        _strip_md_emphasis("__Please enable JavaScript to _continue.___")
        == "Please enable JavaScript to continue."
    )
    assert _strip_md_emphasis("**My *App***") == "My App"
    assert _strip_md_emphasis("***My App***") == "My App"
    assert _strip_md_emphasis("___My_ App__") == "My App"
    assert _strip_md_emphasis("**A+ Search**") == "A+ Search"
    assert _strip_md_emphasis("A* Search") == "A* Search"
    assert _strip_md_emphasis("2 * 3 = 6") == "2 * 3 = 6"
    assert _strip_md_emphasis("A* and B*") == "A* and B*"
    assert _strip_md_emphasis("foo_bar_baz") == "foo_bar_baz"
    assert _strip_md_emphasis("***") == "***"

    h71_payload = {
        "props": {
            "pageProps": {
                "title": "My App",
                "markdown": "# __My _App___\n\n__Please enable JavaScript to _continue.___",
            }
        }
    }
    h71_html = (
        "<html><body><p>Closed.</p>"
        f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(h71_payload)}</script>'
        "</body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h71_html, url="https://example.com/h71", mode=mode)
        assert doc.content == "Closed."
        assert doc.extraction_method != "spa_rescue"

    # M73: expanded _BLOCK_SPLIT_TAGS separates table cells cleanly and rejects title-only tables.
    m73_keep_html = (
        "<html><head><title>My App</title>"
        '<meta property="og:description" content="Our shop is open every day."></head>'
        "<body><script id='__NEXT_DATA__' type='application/json'>"
        '{"props":{"pageProps":{"html":"<table><tr><td>Monday</td><td>Closed</td></tr></table>"}}}'
        "</script></body></html>"
    )
    doc_m73 = extract_html(m73_keep_html, url="https://example.com/m73", mode="auto")
    assert doc_m73.extraction_method == "spa_rescue"
    assert doc_m73.content == "# My App\n\nMonday\n\nClosed"

    m73_titles_html = (
        "<html><head><title>My App</title>"
        '<meta name="description" content="&lt;table&gt;&lt;tr&gt;&lt;td&gt;My App&lt;/td&gt;'
        '&lt;td&gt;My App&lt;/td&gt;&lt;/tr&gt;&lt;/table&gt;">'
        '</head><body><div id="app"></div></body></html>'
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m73_titles_html, url="https://example.com/m73-titles", mode=mode)
        assert doc.content == ""

    # M74: duplicate og:description tags fall through from hidden-only first to usable second.
    m74_html = (
        "<html><head><title>My App</title>"
        '<meta property="og:description" content="&lt;div hidden&gt;Old schedule.&lt;/div&gt;">'
        '<meta property="og:description" content="Open Monday.">'
        '</head><body><div id="app"></div></body></html>'
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m74_html, url="https://example.com/m74", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "# My App\n\nOpen Monday."

    # M76: head-only page with no <body> returns "" across all modes; empty ATX heading returns None.
    assert _strip_atx_heading_text("# ###") is None
    assert _strip_atx_heading_text("#   ") is None
    assert _strip_atx_heading_text("# C# Guide ###") == "C# Guide"
    assert _strip_atx_heading_text("# Real title#") == "Real title#"

    m76_html = (
        "<html><head><title>My App</title>"
        '<meta name="description" content="&lt;p&gt;My App&lt;/p&gt;&lt;p&gt;My App&lt;/p&gt;">'
        "</head></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m76_html, url="https://example.com/m76", mode=mode)
        assert doc.content == ""


def test_h77_h78_h79_round16_hardening() -> None:
    import sys

    from tls_extract.extractors.html import _strip_emphasis_line, _strip_md_emphasis

    # H77: full-document hidden / head-only HTML preserved in fragments and meta descriptions.
    h77_payloads = [
        {"props": {"pageProps": {"html": "<html hidden><body>Outdated schedule content.</body></html>"}}},
        {"props": {"pageProps": {"html": "<body hidden>Outdated schedule content.</body>"}}},
        {"props": {"pageProps": {"html": "<head><title>Only Head</title></head>"}}},
    ]
    for payload in h77_payloads:
        html = (
            "<html><body><p>Closed.</p>"
            f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(payload)}</script>'
            "</body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/h77", mode=mode)
            assert doc.content == "Closed."
            assert doc.extraction_method != "spa_rescue"

    h77_meta_html = (
        "<html><head>"
        '<meta property="og:description" content="&lt;body hidden&gt;Outdated&lt;/body&gt;">'
        '<meta property="og:description" content="Open Monday.">'
        '</head><body><div id="app"></div></body></html>'
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h77_meta_html, url="https://example.com/h77-meta", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "Open Monday."

    h77_noscript_html = (
        '<html><head><meta property="og:description" content="Open Monday."></head>'
        "<body><noscript><body hidden>Outdated</body></noscript></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h77_noscript_html, url="https://example.com/h77-ns", mode=mode)
        assert doc.extraction_method == "spa_rescue"
        assert doc.content == "Open Monday."

    h77_noscript_escaped = (
        '<html><head><meta property="og:description" content="Open Monday."></head>'
        "<body><noscript>&lt;body hidden&gt;Outdated&lt;/body&gt;</noscript></body></html>"
    )
    assert extract_html(h77_noscript_escaped, url="https://example.com/h77-ns-esc", mode="full").content == (
        "&lt;body hidden&gt;Outdated&lt;/body&gt;"
    )

    # H78: shared closing pair for two single openers + literal markers preserved.
    assert _strip_md_emphasis("_Please enable JavaScript to _continue.__") == "Please enable JavaScript to continue."
    assert _strip_md_emphasis("*Please enable JavaScript to *continue.**") == "Please enable JavaScript to continue."
    assert _strip_md_emphasis("# __My _App___") == "# My App"
    assert (
        _strip_md_emphasis("__Please enable JavaScript to _continue.___")
        == "Please enable JavaScript to continue."
    )
    assert _strip_md_emphasis("A* Search") == "A* Search"
    assert _strip_md_emphasis("**A+ Search**") == "A+ Search"
    assert _strip_md_emphasis("2 * 3 = 6") == "2 * 3 = 6"
    assert _strip_md_emphasis("foo_bar_baz") == "foo_bar_baz"
    assert (
        _strip_md_emphasis("**Please enable* JavaScript to continue.*")
        == "Please enable JavaScript to continue."
    )
    assert (
        _strip_md_emphasis("__Please enable_ JavaScript to continue._")
        == "Please enable JavaScript to continue."
    )

    for stub in (
        "_Please enable JavaScript to _continue.__",
        "*Please enable JavaScript to *continue.**",
        "**Please enable* JavaScript to continue.*",
        "__Please enable_ JavaScript to continue._",
    ):
        payload = {"props": {"pageProps": {"markdown": stub}}}
        html = (
            "<html><body><p>Closed.</p>"
            f'<script id="__NEXT_DATA__" type="application/json">{json.dumps(payload)}</script>'
            "</body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/h78", mode=mode)
            assert doc.content == "Closed."
            assert doc.extraction_method != "spa_rescue"

    # H79: deterministic O(n) scaling on adversarial unmatched delimiters via sys.settrace line counts.
    def _trace_ops(sample: str) -> int:
        count = 0
        target_code = _strip_emphasis_line.__code__

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal count
            if event == "line" and frame.f_code is target_code:  # type: ignore[attr-defined]
                count += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            _strip_emphasis_line(sample)
        finally:
            sys.settrace(old_trace)
        return count

    for pattern in (lambda n: "_a " * n + "b* " * n, lambda n: "**a " * n + "b* " * n):
        ops_64 = _trace_ops(pattern(64))
        ops_256 = _trace_ops(pattern(256))
        assert ops_64 > 0
        assert ops_256 / ops_64 < 6.0


def test_h81_unescaped_raw_noscript_doc_level_tags() -> None:
    h81_cases = [
        (
            '<html><head><meta property="og:description" content="Open Monday."></head>'
            "<body><noscript><body hidden>Outdated</body></noscript></body></html>"
        ),
        (
            '<html><head><meta property="og:description" content="Open Monday."></head>'
            "<body><noscript><html hidden>Outdated</html></noscript></body></html>"
        ),
        (
            '<html><head><meta property="og:description" content="Open Monday."></head>'
            "<body><noscript><head><title>Only Head</title></head></noscript></body></html>"
        ),
    ]
    for html in h81_cases:
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/h81", mode=mode)
            assert doc.extraction_method == "spa_rescue"
            assert doc.content == "Open Monday."
            assert "Outdated" not in doc.content
            assert "Only Head" not in doc.content


def test_h87_h88_noscript_scanner_quoted_gt_and_linear_complexity() -> None:
    import sys

    from tls_extract.extractors.charset import parse_html5_to_lxml
    from tls_extract.extractors.html import (
        _find_html_close_tag,
        _find_html_tag_end,
    )

    # H87: quoted ">" inside attributes, single quotes, apostrophes, quoted <noscript>, Turkish İ.
    h87_cases = [
        (
            (
                '<html><head><meta property="og:description" content="Open Monday."></head>'
                '<body><noscript data-label="A > B"><p>Closed today.</p></noscript></body></html>'
            ),
            "Closed today.",
        ),
        (
            (
                '<html><head><meta property="og:description" content="Open Monday."></head>'
                "<body><noscript data-label='A > B'><p>Closed today.</p></noscript></body></html>"
            ),
            "Closed today.",
        ),
        (
            (
                '<html><head><meta property="og:description" content="Open Monday."></head>'
                '<body><noscript hidden data-label="don\'t > break"><p>Hidden.</p></noscript></body></html>'
            ),
            "Open Monday.",
        ),
        (
            (
                '<html><body><div data-x="<noscript><p>Fake</p></noscript>">'
                "<noscript><p>Real</p></noscript></div></body></html>"
            ),
            "Real",
        ),
        (
            "<html><body><!-- \u0130 --><noscript><p>Real</p></noscript></body></html>",
            "Real",
        ),
        (
            (
                '<html><head><meta property="og:description" content="Open Monday."></head>'
                "<body><!--><noscript><body hidden>Outdated</body></noscript></body></html>"
            ),
            "Open Monday.",
        ),
        (
            (
                '<html><head><meta property="og:description" content="Open Monday."></head>'
                "<body><!---><noscript><body hidden>Outdated</body></noscript></body></html>"
            ),
            "Open Monday.",
        ),
        (
            (
                '<html><head><meta property="og:description" content="Open Monday."></head>'
                "<body><!-- x --!><noscript><p>Closed today.</p></noscript></body></html>"
            ),
            "Closed today.",
        ),
        (
            (
                '<html><head><meta property="og:description" content="Open Monday."></head>'
                "<body><noscript><p>Closed today.</p></noscript/></body></html>"
            ),
            "Closed today.",
        ),
        (
            (
                '<html><head><meta property="og:description" content="Open Monday."></head>'
                "<body><noscript><p>Closed today.</p></noscript foo></body></html>"
            ),
            "Closed today.",
        ),
        (
            (
                '<html><head><meta property="og:description" content="Open Monday."></head>'
                '<body><x-foo.bar data-x="<noscript>"></x-foo.bar>'
                "<noscript><p>Closed today.</p></noscript></body></html>"
            ),
            "Closed today.",
        ),
        (
            (
                '<html><head><meta property="og:description" content="Open Monday."></head>'
                '<body><x-caf\u00e9 data-x="<noscript>"></x-caf\u00e9>'
                "<noscript><p>Closed today.</p></noscript></body></html>"
            ),
            "Closed today.",
        ),
        (
            (
                '<html><head><meta property="og:description" content="Open Monday."></head>'
                "<body><iframe><noscript></iframe>"
                "<noscript><p>Closed today.</p></noscript></body></html>"
            ),
            "Closed today.",
        ),
        (
            (
                '<html><head><meta property="og:description" content="Open Monday."></head>'
                "<body><plaintext/><noscript><p>Closed today.</p></noscript></body></html>"
            ),
            "PLAINTEXT_EOF",
        ),
    ]
    for html, expected in h87_cases:
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/h87", mode=mode)
            if expected == "Real":
                assert expected in doc.content
                assert "Fake" not in doc.content
            elif expected == "PLAINTEXT_EOF":
                # HTML5 §13.2.6.4.7: <plaintext/> is non-void and enters plaintext rawtext to EOF.
                assert "noscript" in doc.content and "Closed today." in doc.content
            else:
                assert doc.content == expected
                assert "Hidden." not in doc.content
    t_turk = parse_html5_to_lxml("<html><body>\u0130<noscript><p>Real</p></noscript></body></html>")
    assert t_turk is not None and t_turk.find(".//noscript").text == "<p>Real</p>"  # type: ignore[union-attr]
    for rawtext_tag in ("noembed", "noframes", "xmp"):
        raw_html = (
            f"<html><body><{rawtext_tag}><noscript></{rawtext_tag}>"
            "<noscript><p>Closed today.</p></noscript></body></html>"
        )
        t_raw = parse_html5_to_lxml(raw_html)
        assert t_raw is not None and t_raw.find(".//noscript").text == "<p>Closed today.</p>"  # type: ignore[union-attr]
    plaintext_html = "<html><body><plaintext><noscript><p>Fake</p></noscript></body></html>"
    t_pt = parse_html5_to_lxml(plaintext_html)
    assert t_pt is not None and t_pt.find(".//noscript") is None

    # H88: linear scaling of html5lib parsing on repeated unclosed blocks / tag fragments.
    target_codes = {
        parse_html5_to_lxml.__code__,
        _find_html_tag_end.__code__,
        _find_html_close_tag.__code__,
    }

    def _trace_ops(sample: str) -> int:
        count = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal count
            if event == "line" and frame.f_code in target_codes:  # type: ignore[attr-defined]
                count += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            parse_html5_to_lxml(sample)
        finally:
            sys.settrace(old_trace)
        return count

    for pattern in (
        lambda n: "<noscript>" * n,
        lambda n: "<script>" * n,
        lambda n: "<iframe>" * n,
        lambda n: "<plaintext>" * n,
        lambda n: "<x-foo.bar " * n,
        lambda n: "<noscript></noscrip" * n,
    ):
        ops_64 = _trace_ops(pattern(64))
        ops_256 = _trace_ops(pattern(256))
        assert ops_64 > 0
        assert ops_256 / ops_64 < 6.0


def test_h97_m99_html5_markup_detection_and_legacy_fallback_tags() -> None:
    import sys

    from tls_extract.extractors.html import (
        _contains_html_markup,
        _find_html_tag_end,
        _match_html_markup_end,
        _strip_html_markup_fallback,
    )

    assert _contains_html_markup("1 < 2 and 3 > 2") is False
    assert _contains_html_markup("a<b") is False
    assert _contains_html_markup("<x-foo.bar hidden>x</x-foo.bar>") is True
    assert _contains_html_markup('<x-foo.bar data-x="a > b">') is True
    assert _strip_html_markup_fallback('<x-foo.bar data-x="a > b" hidden>Closed</x-foo.bar>') == " Closed "

    # H97: custom elements with "." / non-ASCII names and quoted ">" in attributes.
    hidden_cases = [
        (
            '<html><head><meta property="og:description" content="Open Monday."></head>'
            "<body><noscript><x-foo.bar hidden>Closed today.</x-foo.bar></noscript></body></html>"
        ),
        (
            '<html><head><meta property="og:description" content="Open Monday."></head>'
            "<body><noscript><x-caf\u00e9 hidden>Closed today.</x-caf\u00e9></noscript></body></html>"
        ),
        (
            '<html><head><meta property="og:description" content="Open Monday."></head>'
            '<body><noscript><x-foo.bar data-x="a > b" hidden>Closed today.</x-foo.bar>'
            "</noscript></body></html>"
        ),
    ]
    for html in hidden_cases:
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/h97", mode=mode)
            assert doc.content == "Open Monday."
            assert "<x-foo.bar" not in doc.content
            assert "<x-caf\u00e9" not in doc.content
            assert "Closed today." not in doc.content

    visible_custom = (
        '<html><head><meta property="og:description" content="Open Monday."></head>'
        "<body><noscript><x-foo.bar>Closed today.</x-foo.bar></noscript></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(visible_custom, url="https://example.com/h97-vis", mode=mode)
        assert doc.content == "Closed today."
        assert "<x-foo.bar" not in doc.content

    next_hidden_html = (
        "<html><body><div id='__next'></div>"
        '<script id="__NEXT_DATA__" type="application/json">'
        '{"props":{"pageProps":{"text":"<x-foo.bar hidden>Secret</x-foo.bar>"}}}'
        "</script><p>Closed.</p></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(next_hidden_html, url="https://example.com/h97-next", mode=mode)
        assert doc.content == "Closed."
        assert "Secret" not in doc.content
        assert "<x-foo.bar" not in doc.content

    # M99: <noembed> and <noframes> are pruned cleanly from DOM across all modes.
    for tag in ("noembed", "noframes"):
        legacy_html = (
            '<html><head><meta property="og:description" content="Open Monday."></head>'
            f"<body><{tag}><noscript></{tag}>"
            "<noscript><p>Closed today.</p></noscript></body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(legacy_html, url="https://example.com/m99", mode=mode)
            assert doc.content == "Closed today."
            assert "&lt;noscript&gt;" not in doc.content
            assert "\\<noscript>" not in doc.content

    # Deterministic O(n) scaling for _contains_html_markup on unclosed tags/comments.
    target_codes = {
        _contains_html_markup.__code__,
        _match_html_markup_end.__code__,
        _find_html_tag_end.__code__,
    }

    def _trace_markup(sample: str) -> int:
        count = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal count
            if event == "line" and frame.f_code in target_codes:  # type: ignore[attr-defined]
                count += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            _contains_html_markup(sample)
        finally:
            sys.settrace(old_trace)
        return count

    for pattern in (
        lambda n: "<x-foo.bar " * n,
        lambda n: "<a " * n,
        lambda n: "</div " * n,
        lambda n: "<!-- " * n,
        lambda n: "<!doctype " * n,
    ):
        ops_64 = _trace_markup(pattern(64))
        ops_256 = _trace_markup(pattern(256))
        assert ops_64 > 0
        assert ops_256 / ops_64 < 6.0


def test_h101_to_m104_round21_regressions() -> None:
    import sys
    from unittest.mock import patch

    import tls_extract.extractors.html as html_mod

    # H101: unclosed HTML comments extend to EOF and are stripped cleanly.
    h101_noscript = (
        '<html><head><meta property="og:description" content="Open Monday."></head>'
        "<body><noscript><!-- Old schedule: closed today.</noscript></body></html>"
    )
    h101_next = (
        "<html><body><div id='__next'></div>"
        '<script id="__NEXT_DATA__" type="application/json">'
        '{"props":{"pageProps":{"html":"Open Monday.<!-- old schedule: closed today."}}}'
        "</script></body></html>"
    )
    for html in (h101_noscript, h101_next):
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/h101", mode=mode)
            assert doc.content == "Open Monday."
            assert "<!--" not in doc.content
            assert "closed today" not in doc.content

    # H102: Markdown autolinks, inline code spans, and fenced code blocks preserved.
    md_cases = [
        ("Register at <https://example.org/register> today.", "<https://example.org/register>"),
        ("Write to <editor@example.org> for details.", "<editor@example.org>"),
        ("Use `Vec<String>` in Rust.", "`Vec<String>`"),
        ("```rust\nlet x: Vec<String>;\n```", "let x: Vec<String>;"),
    ]
    for md_text, expected in md_cases:
        payload = json.dumps({"props": {"pageProps": {"markdown": md_text}}})
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/h102", mode=mode)
            assert expected in doc.content

    mixed_md = (
        "Use `Vec<String>` at <https://example.org/register> "
        "<x-foo.bar hidden>Secret</x-foo.bar> today."
    )
    mixed_html = (
        "<html><body><div id='__next'></div>"
        f'<script id="__NEXT_DATA__" type="application/json">'
        f"{json.dumps({'props': {'pageProps': {'markdown': mixed_md}}})}"
        "</script></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(mixed_html, url="https://example.com/h102-mixed", mode=mode)
        assert "`Vec<String>`" in doc.content
        assert "<https://example.org/register>" in doc.content
        assert "Secret" not in doc.content
        assert "<x-foo.bar" not in doc.content

    unmatched_bt = "It`s <x-foo.bar hidden>Secret</x-foo.bar> visible."
    unmatched_html = (
        "<html><body><div id='__next'></div>"
        f'<script id="__NEXT_DATA__" type="application/json">'
        f"{json.dumps({'props': {'pageProps': {'markdown': unmatched_bt}}})}"
        "</script></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(unmatched_html, url="https://example.com/h102-unmatched", mode=mode)
        assert doc.content == "It`s visible."

    # Deterministic O(n) scaling for _tokenize_md_html on adversarial backtick patterns.
    from tls_extract.extractors import _match_md_fence_open, _next_line_bounds, _scan_md_fence_end
    from tls_extract.extractors.html import (
        _find_md_block_end,
        _index_backtick_runs,
        _match_md_html_tag_end,
        _tokenize_md_html,
    )

    md_target_codes = {
        _tokenize_md_html.__code__,
        _find_md_block_end.__code__,
        _next_line_bounds.__code__,
        _index_backtick_runs.__code__,
        _match_md_html_tag_end.__code__,
        _match_md_fence_open.__code__,
        _scan_md_fence_end.__code__,
    }

    def _trace_md(sample: str) -> int:
        count = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal count
            if event == "line" and frame.f_code in md_target_codes:  # type: ignore[attr-defined]
                count += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            _tokenize_md_html(sample)
        finally:
            sys.settrace(old_trace)
        return count

    for pattern in (
        lambda n: " `" * n,
        lambda n: "".join("`" * (i % 7 + 1) + "a" for i in range(n)),
        lambda n: "```\n" + "code line\n" * n,
    ):
        ops_64 = _trace_md(pattern(64))
        ops_256 = _trace_md(pattern(256))
        assert ops_64 > 0
        assert ops_256 / ops_64 < 6.0

    # H103: linear _add_known_title call count on large JSON-LD @graph.
    def _count_title_norm(count: int) -> int:
        graph = [
            {
                "@type": "Article",
                "headline": f"Unique Story Headline {idx}",
                "articleBody": f"Detailed body content paragraph number {idx} for verification.",
            }
            for idx in range(count)
        ]
        html = (
            "<html><body><div id='root'></div>"
            f'<script type="application/ld+json">{json.dumps({"@graph": graph})}</script>'
            "</body></html>"
        )
        with patch.object(html_mod, "_add_known_title", wraps=html_mod._add_known_title) as spy:
            extract_html(html, url="https://example.com/h103", mode="auto")
            return spy.call_count

    calls_32 = _count_title_norm(32)
    calls_128 = _count_title_norm(128)
    assert calls_32 > 0
    assert calls_128 / calls_32 < 5.0

    # M104: quoted ">" inside closing tag attributes (e.g. </script data-x='> ...'>).
    m104_html = (
        '<html><head><meta property="og:description" content="Open Monday."></head>'
        "<body><script>const x = 1;"
        "</script data-x='> <noscript><p>Fake</p></noscript>'>"
        "<noscript><p>Closed today.</p></noscript></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m104_html, url="https://example.com/m104", mode=mode)
        assert doc.content == "Closed today."
        assert "Fake" not in doc.content


def test_round22_regressions() -> None:
    import sys

    from tls_extract.extractors import _match_md_fence_open, _next_line_bounds, _scan_md_fence_end
    from tls_extract.extractors.html import (
        _escape_md_code_and_autolinks,
        _find_html_tag_end,
        _find_md_block_end,
        _index_backtick_runs,
        _match_md_html_tag_end,
        _tokenize_md_html,
    )

    # 1. Unclosed comment inside <noscript> must not swallow following <main> or __NEXT_DATA__.
    ns_main_html = (
        '<html><head><meta property="og:description" content="Open Monday."></head>'
        "<body><noscript><!-- Old schedule.</noscript>"
        "<main><p>Open Tuesday instead.</p></main></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(ns_main_html, url="https://example.com/r22-1a", mode=mode)
        assert doc.content == "Open Tuesday instead."
        assert "Old schedule" not in doc.content

    ns_next_html = (
        '<html><head><meta property="og:description" content="Open Monday."></head>'
        "<body><noscript><!-- Old schedule.</noscript>"
        '<script id="__NEXT_DATA__" type="application/json">'
        '{"props":{"pageProps":{"body":"Rescued Next payload after unclosed noscript comment."}}}'
        "</script></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(ns_next_html, url="https://example.com/r22-1b", mode=mode)
        assert "Rescued Next payload after unclosed noscript comment." in doc.content
        assert "Old schedule" not in doc.content

    # 2. Inline backticks must not span across blank lines or ATX headings.
    cross_para_md = "A single ` here.\n\n<x-foo.bar hidden>Old schedule</x-foo.bar>\n\nAnother ` here."
    atx_md = "# Title `\n<x-foo.bar hidden>Old</x-foo.bar>\nAnother `"
    for md_text, forbidden in ((cross_para_md, "Old schedule"), (atx_md, "Old")):
        payload = json.dumps({"props": {"pageProps": {"markdown": md_text}}})
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/r22-2", mode=mode)
            assert forbidden not in doc.content
            assert "<x-foo.bar" not in doc.content
            assert "Another `" in doc.content

    # 3. Mixed HTML + Markdown preserves multiline fenced code blocks (``` and ~~~).
    for fence in ("```", "~~~"):
        code_block = f'{fence}python\nif ready:\n\n    print("<item>")\n{fence}'
        mixed_fence_md = f"Intro.\n\n{code_block}\n\n<x-foo.bar hidden>Old schedule</x-foo.bar>"
        payload = json.dumps({"props": {"pageProps": {"markdown": mixed_fence_md}}})
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/r22-3", mode=mode)
            assert 'if ready:\n\n    print("<item>")' in doc.content
            assert "Old schedule" not in doc.content
            assert "<x-foo.bar" not in doc.content

    # 4. Plain comparison a<b must not span into protected Markdown spans or leak &lt;.
    cmp_cases = [
        ("Note: a<b and <https://example.org/register> today.", "<https://example.org/register>"),
        ("For a<b see `Vec<String>` in Rust.", "`Vec<String>`"),
        (
            "Note: a<b and <https://example.org/register> <x-foo.bar hidden>Secret</x-foo.bar> today.",
            "<https://example.org/register>",
        ),
    ]
    for md_text, expected in cmp_cases:
        payload = json.dumps({"props": {"pageProps": {"markdown": md_text}}})
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/r22-4", mode=mode)
            assert expected in doc.content
            assert "&lt;" not in doc.content
            assert "Secret" not in doc.content
            assert "<x-foo.bar" not in doc.content

    # 5. JSON-LD FAQPage (dict, list with dict & str, str) and Product preserve Markdown syntax.
    faq_ld = {
        "@context": "https://schema.org",
        "@type": "FAQPage",
        "mainEntity": [
            {
                "@type": "Question",
                "name": "Dict?",
                "acceptedAnswer": {
                    "@type": "Answer",
                    "text": "Visit <https://example.org/register> for `Vec<String>`.",
                },
            },
            {
                "@type": "Question",
                "name": "List?",
                "acceptedAnswer": [
                    {"@type": "Answer", "text": "See <https://example.org/a>."},
                    "Use `Result<T, E>` here.",
                ],
            },
            {
                "@type": "Question",
                "name": "Str?",
                "acceptedAnswer": "Email <editor@example.org> about `Option<u8>`.",
            },
        ],
    }
    product_ld = {
        "@context": "https://schema.org",
        "@type": "Product",
        "name": "Widget",
        "description": "Docs at <https://example.org/register> using `Vec<String>`.",
        "offers": {"@type": "Offer", "price": "19.99", "priceCurrency": "USD"},
    }
    for ld_obj, expected_items in (
        (
            faq_ld,
            (
                "<https://example.org/register>",
                "`Vec<String>`",
                "<https://example.org/a>",
                "`Result<T, E>`",
                "<editor@example.org>",
                "`Option<u8>`",
            ),
        ),
        (product_ld, ("<https://example.org/register>", "`Vec<String>`")),
    ):
        html = (
            "<html><body><div id='root'></div>"
            f'<script type="application/ld+json">{json.dumps(ld_obj)}</script>'
            "</body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/r22-5", mode=mode)
            for item in expected_items:
                assert item in doc.content

    # 6. Quoted <noscript> inside ordinary closing tag attribute.
    close_attr_html = (
        '<html><head><meta property="og:description" content="Open Monday."></head>'
        "<body><div></div data-x='> <noscript><p>Fake</p></noscript>'>"
        "<noscript><p>Closed today.</p></noscript></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(close_attr_html, url="https://example.com/r22-6", mode=mode)
        assert doc.content == "Closed today."
        assert "Fake" not in doc.content

    # Abrupt comment <!--> inside mixed markdown must not swallow trailing text.
    assert "after" in _escape_md_code_and_autolinks("<!--> `Vec<String>` after")

    # Closed HTML comments containing inline code spans or autolinks inside Markdown.
    from tls_extract.extractors.html import _html_fragment_to_text

    for short_comment in ("Visible. <!-- `secret` -->", "Visible. <!-- <https://example.org> -->"):
        assert _html_fragment_to_text(short_comment, preserve_md_syntax=True) == "Visible."

    for md_comment in (
        "Visible text. <!-- `secret` -->",
        "Visible text. <!-- <https://example.org> -->",
    ):
        payload = json.dumps({"props": {"pageProps": {"markdown": md_comment}}})
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/r22-comment", mode=mode)
            assert doc.content == "Visible text."
            assert "<!--" not in doc.content
            assert "secret" not in doc.content
            assert "example.org" not in doc.content

    # 7. Deterministic O(n) scaling on _tokenize_md_html & _escape_md_code_and_autolinks.
    target_codes = {
        _tokenize_md_html.__code__,
        _find_md_block_end.__code__,
        _next_line_bounds.__code__,
        _index_backtick_runs.__code__,
        _match_md_html_tag_end.__code__,
        _find_html_tag_end.__code__,
        _match_md_fence_open.__code__,
        _scan_md_fence_end.__code__,
        _escape_md_code_and_autolinks.__code__,
    }

    def _trace(fn_call: object) -> int:
        count = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal count
            if event == "line" and frame.f_code in target_codes:  # type: ignore[attr-defined]
                count += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            fn_call()  # type: ignore[operator]
        finally:
            sys.settrace(old_trace)
        return count

    for pattern in (
        lambda n: "a<b " * n + "<https://example.org/x>",
        lambda n: " `\n\n" * n,
        lambda n: "```python\nx = 1\n```\n" * n,
    ):
        ops_64 = _trace(lambda p=pattern: _escape_md_code_and_autolinks(p(64)))
        ops_256 = _trace(lambda p=pattern: _escape_md_code_and_autolinks(p(256)))
        assert ops_64 > 0
        assert ops_256 / ops_64 < 6.0


def test_round23_regressions() -> None:
    import sys

    from tls_extract.extractors import (
        _match_md_fence_open,
        _next_line_bounds,
        _scan_md_fence_end,
        clean_markdown_text,
    )
    from tls_extract.extractors.html import (
        _find_html_tag_end,
        _find_md_block_end,
        _index_backtick_runs,
        _match_md_html_tag_end,
        _tokenize_md_html,
    )

    # H1: ATX heading anywhere in doc (not just index 0) isolates its lone backtick.
    h1_md = "Intro.\n\n# Title `\n<x-foo.bar hidden>Old</x-foo.bar>\nAnother `"
    h1_html = (
        "<html><body><div id='__next'></div>"
        f'<script id="__NEXT_DATA__" type="application/json">'
        f"{json.dumps({'props': {'pageProps': {'markdown': h1_md}}})}"
        "</script></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h1_html, url="https://example.com/r23-h1", mode=mode)
        assert "Old" not in doc.content
        assert "<x-foo.bar" not in doc.content
        assert "Another `" in doc.content

    # H2: Backticks inside quoted HTML attribute values must not pair with text backticks.
    h2_md = 'Open Tuesday. <span hidden title="`abc`">Old schedule</span> Today.'
    h2_html = (
        "<html><body><div id='__next'></div>"
        f'<script id="__NEXT_DATA__" type="application/json">'
        f"{json.dumps({'props': {'pageProps': {'markdown': h2_md}}})}"
        "</script></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h2_html, url="https://example.com/r23-h2", mode=mode)
        assert doc.content == "Open Tuesday. Today."

    # H3: Plain comparison a<b before real HTML tag, inline code, or autolink.
    h3_cases = [
        (
            "For a<b see <span hidden>Old</span> `Vec<String>` today.",
            "For a<b see `Vec<String>` today.",
        ),
        (
            "For a<b see <span hidden>Old</span> <https://example.org/register> today.",
            "For a<b see <https://example.org/register> today.",
        ),
        ("For a<b see `Vec` > 0", "For a<b see `Vec` > 0"),
        ("Note: a<b and 1 > 0", "Note: a<b and 1 > 0"),
    ]
    for md_text, expected in h3_cases:
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">'
            f"{json.dumps({'props': {'pageProps': {'markdown': md_text}}})}"
            "</script></body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/r23-h3", mode=mode)
            assert doc.content == expected
            assert "Old" not in doc.content

    # H4: Unclosed comment inside <noscript> inside nested JSON HTML fragment.
    h4_frag = "<noscript><!-- Old schedule.</noscript><main><p>Open Tuesday instead.</p></main>"
    h4_html = (
        "<html><body><div id='__next'></div>"
        f'<script id="__NEXT_DATA__" type="application/json">'
        f"{json.dumps({'props': {'pageProps': {'html': h4_frag}}})}"
        "</script></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(h4_html, url="https://example.com/r23-h4", mode=mode)
        assert doc.content == "Open Tuesday instead."
        assert "Old schedule" not in doc.content

    # M1: clean_markdown_text preserves multiple blank lines & trailing spaces inside fences.
    m1_raw = 'Intro.   \n\n\n\n```python\ns = """a\n\n\nb"""   \n```\n\n\n\nOutro.'
    m1_clean = clean_markdown_text(m1_raw)
    assert m1_clean == 'Intro.\n\n```python\ns = """a\n\n\nb"""   \n```\n\nOutro.'
    assert clean_markdown_text(m1_clean) == m1_clean

    m1_mixed = 'Intro.\n\n\n\n```python\ns = """a\n\n\nb"""\n```\n\n\n\n<span hidden>Old</span>'
    m1_html = (
        "<html><body><div id='__next'></div>"
        f'<script id="__NEXT_DATA__" type="application/json">'
        f"{json.dumps({'props': {'pageProps': {'markdown': m1_mixed}}})}"
        "</script></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m1_html, url="https://example.com/r23-m1", mode=mode)
        assert 'Intro.\n\n```python\ns = """a\n\n\nb"""\n```' == doc.content
        assert "Old" not in doc.content

    # M2: HTML comments consume backticks before inline code span matching (including multiline).
    m2_cases = [
        ("Intro. <!-- ` --> Use `Vec<String>` today.", "Intro. Use `Vec<String>` today."),
        ("Intro. <!-- first\n\n` --> Use `Vec<String>` today.", "Intro. Use `Vec<String>` today."),
        ("Intro. `<!--` Use `Vec<String>` today.", "Intro. `<!--` Use `Vec<String>` today."),
    ]
    for md_text, expected in m2_cases:
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">'
            f"{json.dumps({'props': {'pageProps': {'markdown': md_text}}})}"
            "</script></body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.com/r23-m2", mode=mode)
            assert doc.content == expected

    # Deterministic O(n) scaling on _tokenize_md_html for adversarial inputs.
    tok_codes = {
        _tokenize_md_html.__code__,
        _find_md_block_end.__code__,
        _next_line_bounds.__code__,
        _index_backtick_runs.__code__,
        _match_md_html_tag_end.__code__,
        _find_html_tag_end.__code__,
        _match_md_fence_open.__code__,
        _scan_md_fence_end.__code__,
    }

    def _trace_tok(sample: str) -> int:
        count = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal count
            if event == "line" and frame.f_code in tok_codes:  # type: ignore[attr-defined]
                count += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            _tokenize_md_html(sample)
        finally:
            sys.settrace(old_trace)
        return count

    for pattern in (
        lambda n: "<a " * n,
        lambda n: '<a x="" ' * n,
        lambda n: " `" * n,
        lambda n: "<!-- ` -->" * n,
    ):
        ops_64 = _trace_tok(pattern(64))
        ops_256 = _trace_tok(pattern(256))
        assert ops_64 > 0
        assert ops_256 / ops_64 < 6.0


def test_round24_regressions() -> None:
    import sys
    import time

    from tls_extract.extractors import (
        _match_md_fence_open,
        _next_line_bounds,
        _scan_md_fence_end,
        clean_markdown_text,
    )
    from tls_extract.extractors.html import (
        _find_html_tag_end,
        _find_md_block_end,
        _index_backtick_runs,
        _match_md_html_tag_end,
        _strip_atx_heading_text,
        _tokenize_md_html,
    )

    def _assert_partition(sample: str) -> None:
        toks = _tokenize_md_html(sample)
        prev = 0
        for _kind, start, end in toks:
            assert start == prev
            assert end > start
            prev = end
        assert prev == len(sample)
        assert "".join(sample[a:b] for _k, a, b in toks) == sample

    def _next_md(md_text: str, *, mode: str = "auto", key: str = "markdown") -> str:
        payload = json.dumps({"props": {"pageProps": {key: md_text}}}).replace("</", "<\\/")
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        )
        return extract_html(html, url="https://example.com/r24", mode=mode).content

    # H1: fence marker inside HTML comment must not hijack subsequent page content.
    h1_md = "Intro.\n\n<!--\n```\nOld schedule\n-->\n\nOpen Tuesday. <span hidden>Old</span> Today."
    _assert_partition(h1_md)
    for mode in ("auto", "full", "article"):
        assert _next_md(h1_md, mode=mode) == "Intro.\n\nOpen Tuesday. Today."

    # H2: unclosed quotes inside tags or doctypes must not disable later tags.
    h2_cases = [
        ('Intro. <a title="unfinished <span hidden>Old</span> Today.', 'Intro. <a title="unfinished Today.'),
        ("Intro. <a title='unfinished <span hidden>Old</span> Today.", "Intro. <a title='unfinished Today."),
        ('Intro. <!doctype " <span hidden>Old</span> Today.', 'Intro. <!doctype " Today.'),
    ]
    for md_text, expected in h2_cases:
        _assert_partition(md_text)
        for mode in ("auto", "full", "article"):
            assert _next_md(md_text, mode=mode) == expected

    # H3: list items, Setext headings, standalone \r, blockquote blank lines, HTML block interrupts.
    h3_list = "- Monday `\n- <span hidden>Old schedule</span> Open Tuesday `"
    h3_setext = "Intro.\n\nTitle `\n=====\n<span hidden>Old</span>\nAnother `"
    h3_cr = "Intro.\r\r# Title `\r<x-foo.bar hidden>Old</x-foo.bar>\rAnother `"
    h3_bq = "> Intro `\n>\n> <span hidden>Old</span> `"
    h3_html_blk = "Intro `\n<div hidden>Old</div>\nAnother `"
    for sample in (h3_list, h3_setext, h3_cr, h3_bq, h3_html_blk):
        _assert_partition(sample)
    for mode in ("auto", "full", "article"):
        assert "Old schedule" not in _next_md(h3_list, mode=mode)
        assert "Open Tuesday" in _next_md(h3_list, mode=mode)
        assert "Old" not in _next_md(h3_setext, mode=mode)
        assert "Another `" in _next_md(h3_setext, mode=mode)
        assert "Old" not in _next_md(h3_cr, mode=mode)
        assert "<x-foo.bar" not in _next_md(h3_cr, mode=mode)
        assert "Old" not in _next_md(h3_bq, mode=mode)
        assert "Old" not in _next_md(h3_html_blk, mode=mode)
        assert "Another `" in _next_md(h3_html_blk, mode=mode)

    # H4: rawtext HTML blocks (<style>, <script>, multiline <style>) consume backticks cleanly.
    h4_cases = [
        "Intro.\n\n<style>/* ` */</style>\nOpen Tuesday. Use `Vec<String>` today.",
        "Intro.\n\n<script>const x = '`';</script>\nOpen Tuesday. Use `Vec<String>` today.",
        "Intro.\n\n<style>\n\n/* ` */\n\n</style>\nOpen Tuesday. Use `Vec<String>` today.",
    ]
    for md_text in h4_cases:
        _assert_partition(md_text)
        for mode in ("auto", "full", "article"):
            assert _next_md(md_text, mode=mode) == "Intro.\n\nOpen Tuesday. Use `Vec<String>` today."

    h4_ns_interrupt = "Intro `\n<noscript>`</noscript>\n<span hidden>Old</span>\nAnother `"
    h4_unclosed_pre = "Intro.\n\n<pre>const s = `\nOpen Tuesday. <span hidden>Old</span> Today."
    _assert_partition(h4_ns_interrupt)
    _assert_partition(h4_unclosed_pre)
    for mode in ("auto", "full", "article"):
        ns_res = _next_md(h4_ns_interrupt, mode=mode)
        assert "<noscript" not in ns_res
        assert "Old" not in ns_res
        assert "Another `" in ns_res
        pre_res = _next_md(h4_unclosed_pre, mode=mode)
        assert "Old" not in pre_res
        assert "<span" not in pre_res
        assert "Open Tuesday." in pre_res
        assert "Today." in pre_res

    # H5: math comparisons a<b+c>d and a<b/c>d never match as tags; custom elements still strip.
    h5_cases = [
        (
            "For a<b+c>d see <span hidden>Old</span> `Vec<String>` today.",
            "For a<b+c>d see `Vec<String>` today.",
        ),
        (
            "For a<b/c>d see <span hidden>Old</span> `Vec<String>` today.",
            "For a<b/c>d see `Vec<String>` today.",
        ),
        (
            "Open <x-foo.bar hidden>Old</x-foo.bar> <x-caf\u00e9 hidden>Old</x-caf\u00e9> Tuesday.",
            "Open Tuesday.",
        ),
    ]
    for md_text, expected in h5_cases:
        _assert_partition(md_text)
        for mode in ("auto", "full", "article"):
            assert _next_md(md_text, mode=mode) == expected

    # M1: clean_markdown_text(..., preserve_leading_indent=True).
    # Round 85 M1: 4-space indented lines are CommonMark indented code blocks whose trailing spaces are literal.
    m1_raw = '    lead line   \n\n\n\n```python\ns = """a\n\n\nb"""   \n```\n\n\n\ntail   \n\n'
    m1_clean = clean_markdown_text(m1_raw, preserve_leading_indent=True)
    assert m1_clean == '    lead line   \n\n```python\ns = """a\n\n\nb"""   \n```\n\ntail'
    assert clean_markdown_text(m1_clean, preserve_leading_indent=True) == m1_clean
    assert clean_markdown_text("    indented   \n\n", preserve_leading_indent=True) == "    indented   "

    # M2: internal spaces inside inline code spans preserved in mixed HTML+Markdown.
    m2_cases = [
        ('Intro. <span hidden>Old</span> Use `s = "a  b"` today.', 'Intro. Use `s = "a  b"` today.'),
        ("# Heading `a  b` <span hidden>Old</span>", "# Heading `a  b`"),
        ("Compare `a  b` `c   d` <span hidden>Old</span>", "Compare `a  b` `c   d`"),
    ]
    for md_text, expected in m2_cases:
        _assert_partition(md_text)
        for mode in ("auto", "full", "article"):
            assert _next_md(md_text, mode=mode) == expected

    # M3: non-quadratic trailing-space stripping and ATX closing-hash stripping.
    t0 = time.perf_counter()
    assert clean_markdown_text("a" + " " * 6000 + "b") == "a" + " " * 6000 + "b"
    assert _strip_atx_heading_text("# " + " " * 6000 + "b") == "b"
    assert (time.perf_counter() - t0) < 0.5
    assert _strip_atx_heading_text("# Title ###") == "Title"
    assert _strip_atx_heading_text("# Title#") == "Title#"
    assert _strip_atx_heading_text("# ###") is None

    # Deterministic O(n) scaling on _tokenize_md_html for unclosed quotes, rawtext/pre, math <.
    tok_codes = {
        _tokenize_md_html.__code__,
        _find_md_block_end.__code__,
        _next_line_bounds.__code__,
        _index_backtick_runs.__code__,
        _match_md_html_tag_end.__code__,
        _find_html_tag_end.__code__,
        _match_md_fence_open.__code__,
        _scan_md_fence_end.__code__,
    }

    def _trace_tok(sample: str) -> int:
        count = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal count
            if event == "line" and frame.f_code in tok_codes:  # type: ignore[attr-defined]
                count += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            _tokenize_md_html(sample)
        finally:
            sys.settrace(old_trace)
        return count

    for pattern in (
        lambda n: '<a title="' * n,
        lambda n: '<a title="x ' * n + "<span>hi</span>",
        lambda n: "<style>" * n,
        lambda n: "<pre>" * n,
        lambda n: "a<b+c " * n,
    ):
        ops_64 = _trace_tok(pattern(64))
        ops_256 = _trace_tok(pattern(256))
        assert ops_64 > 0
        assert ops_256 / ops_64 < 6.0


def test_round25_regressions() -> None:
    import sys
    import time

    from tls_extract.extractors import (
        _match_md_fence_open,
        _next_line_bounds,
        _scan_md_fence_end,
        clean_markdown_text,
    )
    from tls_extract.extractors.html import (
        _CLAUSE_SPLIT_RE,
        _coalesce_md_pieces,
        _find_html_tag_end,
        _find_md_block_end,
        _index_backtick_runs,
        _is_js_boilerplate_only,
        _match_md_html_tag_end,
        _sanitize_markdown_links,
        _scan_line_open_tag_state,
        _tokenize_md_html,
    )

    def _assert_partition(sample: str) -> None:
        toks = _tokenize_md_html(sample)
        prev = 0
        for _kind, start, end in toks:
            assert start == prev
            assert end > start
            prev = end
        assert prev == len(sample)
        assert "".join(sample[a:b] for _k, a, b in toks) == sample

    def _next_md(md_text: str, *, mode: str = "auto") -> str:
        payload = json.dumps({"props": {"pageProps": {"markdown": md_text}}}).replace("</", "<\\/")
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        )
        return extract_html(html, url="https://example.com/r25", mode=mode).content

    # H1: multi-line opening tags (block, inline, rawtext, quoted newline with >).
    h1_cases = [
        ("<div\n hidden\n>Old schedule</div>\nOpen Tuesday today.", "Open Tuesday today."),
        ("<span\n hidden\n>Old schedule</span>\nOpen Tuesday today.", "Open Tuesday today."),
        (
            '<style\n media="all"\n>/* ` */</style>\nOpen Tuesday. Use `Vec<String>` today.',
            "Open Tuesday. Use `Vec<String>` today.",
        ),
        ('<span\n title="a\n>b"\n hidden\n>Old</span>\nOpen Tuesday today.', "Open Tuesday today."),
    ]
    for md_text, expected in h1_cases:
        _assert_partition(md_text)
        for mode in ("auto", "full", "article"):
            assert _next_md(md_text, mode=mode) == expected

    # H2: fenced code blocks inside lists and blockquotes (closed and unclosed).
    assert _match_md_fence_open("```html", 0, 7) == ("`", 3, ())
    assert _match_md_fence_open("- ```html", 0, 9) == ("`", 3, (("list", 2),))
    assert _match_md_fence_open("1. ```html", 0, 10) == ("`", 3, (("list", 3),))
    assert _match_md_fence_open("> ```html", 0, 9) == ("`", 3, (("bq", 0),))
    assert _match_md_fence_open("> - ```html", 0, 11) == ("`", 3, (("bq", 0), ("list", 2)))

    h2_cases = [
        "- ```html\n  <b>sample</b>\n  ```\n\nOpen Tuesday. <span hidden>Old schedule</span> Today.",
        "1. ```html\n   <b>sample</b>\n   ```\n\nOpen Tuesday. <span hidden>Old schedule</span> Today.",
        "> ```html\n> <b>sample</b>\n> ```\n\nOpen Tuesday. <span hidden>Old schedule</span> Today.",
        "> ```html\n> <b>sample</b>\n\nOpen Tuesday. <span hidden>Old schedule</span> Today.",
    ]
    for md_text in h2_cases:
        _assert_partition(md_text)
        for mode in ("auto", "full", "article"):
            res = _next_md(md_text, mode=mode)
            assert "<b>sample</b>" in res
            assert "Old schedule" not in res
            assert "<span hidden>" not in res
            assert "Open Tuesday." in res
            assert "Today." in res

    nested_md = '- ```python\n  s = """a\n\n\n  b"""   \n  ```\n\nOutro.'
    assert clean_markdown_text(nested_md) == nested_md
    bq_md = '> ```python\n> s = """a\n>\n>\n> b"""   \n> ```\n\nOutro.'
    assert clean_markdown_text(bq_md) == bq_md

    # H3: backslash-escaped < must not start tags/rawtext/comments; even backslashes still strip.
    h3_cases = [
        (r"Intro. \<style> is a selector. Open Tuesday today.", r"Intro. \<style> is a selector. Open Tuesday today."),
        (r"Use \<!-- for comments. Open Tuesday today.", r"Use \<!-- for comments. Open Tuesday today."),
        (
            r"Intro. \<style> <span hidden>Old</span> Open Tuesday today.",
            r"Intro. \<style> Open Tuesday today.",
        ),
        (
            r"Use \\<span hidden>Old</span> Open Tuesday today.",
            r"Use \\ Open Tuesday today.",
        ),
    ]
    for md_text, expected in h3_cases:
        _assert_partition(md_text)
        for mode in ("auto", "full", "article"):
            assert _next_md(md_text, mode=mode) == expected

    # H4: Type 6 HTML block consumes lines until blank line so stray backticks cannot hide nested tags.
    for h4_md in (
        "<div>\n`\n<span hidden>Old schedule</span>\n`\n</div>\n\nOpen Tuesday today.",
        "> <div>\n> `\n> <span hidden>Old schedule</span>\n> `\n> </div>\n\nOpen Tuesday today.",
        "- <div>\n  `\n  <span hidden>Old schedule</span>\n  `\n  </div>\n\nOpen Tuesday today.",
    ):
        _assert_partition(h4_md)
        for mode in ("auto", "full", "article"):
            res = _next_md(h4_md, mode=mode)
            assert "Old schedule" not in res
            assert "<span hidden>" not in res
            assert "Open Tuesday today." in res

    h4_bq_unclosed_style = "> <style>/* ` */\n\nOpen Tuesday today."
    _assert_partition(h4_bq_unclosed_style)
    for mode in ("auto", "full", "article"):
        res = _next_md(h4_bq_unclosed_style, mode=mode)
        assert "/*" not in res
        assert "<style" not in res
        assert "Open Tuesday today." in res

    h4_bq_closed_style = "> <style>\n> /* ` */\n> </style>\n\nOpen Tuesday today."
    _assert_partition(h4_bq_closed_style)
    for mode in ("auto", "full", "article"):
        res = _next_md(h4_bq_closed_style, mode=mode)
        assert "/*" not in res
        assert "</style>" not in res
        assert "Open Tuesday today." in res

    # M1 + M2 + M3: linear-time checks on regexes, coalescing, and standalone \r documents.
    t0 = time.perf_counter()
    assert _is_js_boilerplate_only("a" + " " * 6000 + "b") is False
    assert _CLAUSE_SPLIT_RE.split("a" + " " * 6000 + "b") == ["a" + " " * 6000 + "b"]
    assert _sanitize_markdown_links("[" * 4000, "https://example.org") == "[" * 4000
    assert _coalesce_md_pieces([(False, "x")] * 16000) == [(False, "x" * 16000)]
    cr_sample = "line `\r" * 4000
    _assert_partition(cr_sample)
    assert (time.perf_counter() - t0) < 0.5

    tok_codes = {
        _tokenize_md_html.__code__,
        _find_md_block_end.__code__,
        _scan_line_open_tag_state.__code__,
        _next_line_bounds.__code__,
        _index_backtick_runs.__code__,
        _match_md_html_tag_end.__code__,
        _find_html_tag_end.__code__,
        _match_md_fence_open.__code__,
        _scan_md_fence_end.__code__,
    }

    def _trace_tok(sample: str) -> int:
        count = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal count
            if event == "line" and frame.f_code in tok_codes:  # type: ignore[attr-defined]
                count += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            _tokenize_md_html(sample)
        finally:
            sys.settrace(old_trace)
        return count

    ops_64 = _trace_tok("line `\r" * 64)
    ops_256 = _trace_tok("line `\r" * 256)
    assert ops_64 > 0
    assert ops_256 / ops_64 < 6.0

    # M4: ordered-list paragraph interruption only for 1./1), while continuing lists break on 2..
    m4_para = "Use `sample\n2. Vec<String>` then <span hidden>Old schedule</span> Today."
    m4_list = "1. Monday `\n2. <span hidden>Old schedule</span> Open Tuesday `"
    _assert_partition(m4_para)
    _assert_partition(m4_list)
    for mode in ("auto", "full", "article"):
        assert _next_md(m4_para, mode=mode) == "Use `sample 2. Vec<String>` then Today."
        list_res = _next_md(m4_list, mode=mode)
        assert "Old schedule" not in list_res
        assert "Open Tuesday" in list_res


def test_round26_regressions() -> None:
    import sys
    import time

    from tls_extract.extractors import (
        _advance_line_containers,
        _match_containers_prefix,
        _match_md_fence_open,
        _next_line_bounds,
        _parse_new_containers,
        _scan_md_fence_end,
        _scan_rawtext_open_gt,
    )
    from tls_extract.extractors.html import (
        _find_html_close_tag,
        _find_html_tag_end,
        _find_md_block_end,
        _index_backtick_runs,
        _match_md_html_tag_end,
        _scan_line_open_tag_state,
        _scan_rawtext_block,
        _tokenize_md_html,
        _tokenize_md_html_detailed,
    )

    def _assert_partition(sample: str) -> None:
        toks = _tokenize_md_html(sample)
        prev = 0
        for _kind, start, end in toks:
            assert start == prev
            assert end > start
            prev = end
        assert prev == len(sample)
        assert "".join(sample[a:b] for _k, a, b in toks) == sample

    def _next_md(md_text: str, *, mode: str = "auto") -> str:
        payload = json.dumps({"props": {"pageProps": {"markdown": md_text}}}).replace("</", "<\\/")
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        )
        return extract_html(html, url="https://example.com/r26", mode=mode).content

    # H1: multi-line unquoted_val / attr_name EOL transitions.
    h1_cases = [
        '<span class=red\nhidden="hidden"\n>Old schedule</span>\nOpen Tuesday today.',
        '<span\n hidden\n="hidden"\n>Old</span>\nOpen Tuesday today.',
    ]
    for md_text in h1_cases:
        _assert_partition(md_text)
        for mode in ("auto", "full", "article"):
            assert _next_md(md_text, mode=mode) == "Open Tuesday today."

    # H2: unclosed rawtext HTML blocks inside list / nested blockquote+list containers.
    h2_cases = [
        "- <style>p{color:red}\n- Open Tuesday today.",
        "- <style>/* ` */\n\nOpen Tuesday today.",
        "> - <style>p{color:red}\n> - Open Tuesday today.",
    ]
    for md_text in h2_cases:
        _assert_partition(md_text)
        for mode in ("auto", "full", "article"):
            res = _next_md(md_text, mode=mode)
            assert "Open Tuesday today." in res
            assert "color:red" not in res
            assert "<style" not in res

    # H3: multi-line block and inline HTML tags inside blockquotes strip continuation prefixes.
    h3_cases = [
        "> <div\n> hidden>Old schedule</div>\n\nOpen Tuesday today.",
        "> <span\n> hidden>Old schedule</span>\n\nOpen Tuesday today.",
    ]
    for md_text in h3_cases:
        _assert_partition(md_text)
        for mode in ("auto", "full", "article"):
            res = _next_md(md_text, mode=mode)
            assert "Old schedule" not in res
            assert "hidden>" not in res
            assert "Open Tuesday today." in res

    # H4: continuation fence inside list item and ordered-list + blockquote fence.
    h4_cases = [
        "- Example:\n\n  ```html\n  <b>sample</b>\n\n# Real Title\n\nOpen Tuesday. <span hidden>Old schedule</span> Today.",
        "10. > ```html\n    > <b>sample</b>\n    > ```\n\nOpen Tuesday. <span hidden>Old</span> Today.",
    ]
    for md_text in h4_cases:
        _assert_partition(md_text)
        for mode in ("auto", "full", "article"):
            res = _next_md(md_text, mode=mode)
            assert "<b>sample</b>" in res
            assert "Open Tuesday." in res
            assert "Today." in res
            assert "Old" not in res
            assert "<span hidden>" not in res

    # H5: line-ending consumption after fence keeps next list item at_line_start.
    h5_md = "1. ```txt\n   sample\n   ```\n2. Monday `\n3. <span hidden>Old schedule</span> Open Tuesday `"
    _assert_partition(h5_md)
    for mode in ("auto", "full", "article"):
        res = _next_md(h5_md, mode=mode)
        assert "Old schedule" not in res
        assert "<span hidden>" not in res
        assert "Open Tuesday" in res

    # M3: Type 6 block inside > - stops on next > - item so code span is preserved.
    m3_md = "> - <div>One.</div>\n> - Use `Vec<String>` today.\n\nOpen Tuesday today."
    _assert_partition(m3_md)
    for mode in ("auto", "full", "article"):
        res = _next_md(m3_md, mode=mode)
        assert "`Vec<String>`" in res
        assert "Open Tuesday today." in res

    # M4: closed Type 1 rawtext block ends on the closing line.
    m4_md = "<style>p{color:red}</style> ` <span hidden>Old schedule</span> `\n\nOpen Tuesday today."
    _assert_partition(m4_md)
    for mode in ("auto", "full", "article"):
        res = _next_md(m4_md, mode=mode)
        assert "Old schedule" not in res
        assert "<span hidden>" not in res
        assert "Open Tuesday today." in res

    # M1 + M2: strict O(n) scaling on repeated > <style>...</style> and _scan_line_open_tag_state.
    m1_sample = "> <style>a</style>\n" * 512
    m2_sample = "<b>word</b>" * 20000
    t0 = time.perf_counter()
    _assert_partition(m1_sample)
    assert (time.perf_counter() - t0) < 0.5
    t1 = time.perf_counter()
    _scan_line_open_tag_state(
        m2_sample,
        (False, "", ""),
        line_offset=0,
        last_dquote_doc=-1,
        last_squote_doc=-1,
    )
    assert (time.perf_counter() - t1) < 0.5

    tok_codes = {
        _tokenize_md_html_detailed.__code__,
        _scan_rawtext_block.__code__,
        _scan_rawtext_open_gt.__code__,
        _find_html_close_tag.__code__,
        _find_md_block_end.__code__,
        _scan_line_open_tag_state.__code__,
        _next_line_bounds.__code__,
        _index_backtick_runs.__code__,
        _match_md_html_tag_end.__code__,
        _find_html_tag_end.__code__,
        _match_md_fence_open.__code__,
        _scan_md_fence_end.__code__,
        _advance_line_containers.__code__,
        _match_containers_prefix.__code__,
        _parse_new_containers.__code__,
    }

    def _trace(fn_call: object) -> int:
        count = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal count
            if event == "line" and frame.f_code in tok_codes:  # type: ignore[attr-defined]
                count += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            fn_call()  # type: ignore[operator]
        finally:
            sys.settrace(old_trace)
        return count

    for n1, n2 in ((64, 128), (128, 256)):
        c1 = _trace(lambda n=n1: _tokenize_md_html_detailed("> <style>a</style>\n" * n))
        c2 = _trace(lambda n=n2: _tokenize_md_html_detailed("> <style>a</style>\n" * n))
        assert c1 > 0
        assert c2 / c1 < 2.6

        s1 = _trace(
            lambda n=n1: _scan_line_open_tag_state(
                "<b>word</b>" * n,
                (False, "", ""),
                line_offset=0,
                last_dquote_doc=-1,
                last_squote_doc=-1,
            )
        )
        s2 = _trace(
            lambda n=n2: _scan_line_open_tag_state(
                "<b>word</b>" * n,
                (False, "", ""),
                line_offset=0,
                last_dquote_doc=-1,
                last_squote_doc=-1,
            )
        )
        assert s1 > 0
        assert s2 / s1 < 2.6


def test_round27_regressions() -> None:
    import sys
    import time

    from tls_extract.extractors import (
        _advance_line_containers,
        _can_lazy_continue,
        _collapse_consecutive_lists,
        _match_containers_prefix,
        _match_md_fence_open,
        _next_line_bounds,
        _parse_new_containers,
        _scan_md_fence_end,
        _scan_rawtext_open_gt,
        _split_fenced_segments,
        clean_markdown_text,
    )
    from tls_extract.extractors.html import (
        _find_html_close_tag,
        _find_html_tag_end,
        _find_md_block_end,
        _index_backtick_runs,
        _match_md_html_tag_end,
        _scan_comment_block,
        _scan_line_open_tag_state,
        _scan_rawtext_block,
        _tokenize_md_html,
        _tokenize_md_html_detailed,
    )

    def _assert_partition(sample: str) -> None:
        toks = _tokenize_md_html(sample)
        prev = 0
        for _kind, start, end in toks:
            assert start == prev
            assert end > start
            prev = end
        assert prev == len(sample)
        assert "".join(sample[a:b] for _k, a, b in toks) == sample

    def _next_md(md_text: str, *, mode: str = "auto") -> str:
        payload = json.dumps({"props": {"pageProps": {"markdown": md_text}}}).replace("</", "<\\/")
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        )
        return extract_html(html, url="https://example.com/r27", mode=mode).content

    # H1: blockquote line interrupts preceding paragraph even after lone backtick.
    h1_cases = [
        ("Monday `\n> <span hidden>Old schedule</span> Open Tuesday `", "Old schedule", "Open Tuesday"),
        ("Monday\n> <style>p{color:red}\n\nOpen Tuesday today.", "color:red", "Open Tuesday today."),
        ("> Monday `\n> > <span hidden>Old</span> `", "Old", "Monday"),
        ("- Monday `\n  > <span hidden>Old</span> `", "Old", "Monday"),
    ]
    for md_text, forbidden, expected in h1_cases:
        _assert_partition(md_text)
        for mode in ("auto", "full", "article"):
            res = _next_md(md_text, mode=mode)
            assert forbidden not in res
            assert "<span hidden>" not in res
            assert expected in res

    # H2: lazy continuation preserves active list container for continuation fence.
    h2_md = (
        "- Intro\nMonday\n\n  ```html\n  <b>sample</b>\n\n"
        "# Real Title\n\nOpen Tuesday. <span hidden>Old schedule</span> Today."
    )
    _assert_partition(h2_md)
    for mode in ("auto", "full", "article"):
        res = _next_md(h2_md, mode=mode)
        assert "<b>sample</b>" in res
        assert "Open Tuesday. Today." in res
        assert "Old schedule" not in res
        assert "<span hidden>" not in res

    # H3: Type 2 block HTML comments (list/bq unclosed + same-line closing + inline control).
    h3_cases = [
        ("- <!-- sample\n- Open Tuesday today.", "sample", "Open Tuesday today."),
        ("> <!-- sample\n\nOpen Tuesday today.", "sample", "Open Tuesday today."),
        ("<!-- note --> ` <span hidden>Old schedule</span> `\nOpen Tuesday today.", "Old schedule", "Open Tuesday today."),
    ]
    for md_text, forbidden, expected in h3_cases:
        _assert_partition(md_text)
        for mode in ("auto", "full", "article"):
            res = _next_md(md_text, mode=mode)
            assert forbidden not in res
            assert "<span hidden>" not in res
            assert expected in res

    h3_control = "Intro. <!-- ` --> Use `Vec<String>` today."
    _assert_partition(h3_control)
    for mode in ("auto", "full", "article"):
        assert _next_md(h3_control, mode=mode) == "Intro. Use `Vec<String>` today."

    # H4: unfinished Type 1 opening tag (with and without open attribute quote).
    h4_cases = [
        '- <style type="text/css"\n- Open Tuesday today.',
        '- <style type="text/css\n- Open Tuesday today.',
    ]
    for md_text in h4_cases:
        _assert_partition(md_text)
        for mode in ("auto", "full", "article"):
            res = _next_md(md_text, mode=mode)
            assert "Open Tuesday today." in res
            assert "text/css" not in res
            assert "<style" not in res

    # M1: bounded _next_line_bounds inside quoted_val keeps repeated quoted tags inside > linear.
    m1_sample = "> " + '<b title="x">word</b>' * 2048
    t0 = time.perf_counter()
    _assert_partition(m1_sample)
    assert (time.perf_counter() - t0) < 0.5

    tok_codes = {
        _tokenize_md_html_detailed.__code__,
        _scan_rawtext_block.__code__,
        _scan_rawtext_open_gt.__code__,
        _scan_comment_block.__code__,
        _find_html_close_tag.__code__,
        _find_md_block_end.__code__,
        _scan_line_open_tag_state.__code__,
        _next_line_bounds.__code__,
        _index_backtick_runs.__code__,
        _match_md_html_tag_end.__code__,
        _find_html_tag_end.__code__,
        _match_md_fence_open.__code__,
        _scan_md_fence_end.__code__,
        _advance_line_containers.__code__,
        _match_containers_prefix.__code__,
        _parse_new_containers.__code__,
        _collapse_consecutive_lists.__code__,
        _can_lazy_continue.__code__,
    }

    def _trace(fn_call: object) -> int:
        count = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal count
            if event == "line" and frame.f_code in tok_codes:  # type: ignore[attr-defined]
                count += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            fn_call()  # type: ignore[operator]
        finally:
            sys.settrace(old_trace)
        return count

    for n1, n2 in ((256, 512), (512, 1024)):
        c1 = _trace(lambda n=n1: _tokenize_md_html_detailed("> " + '<b title="x">word</b>' * n))
        c2 = _trace(lambda n=n2: _tokenize_md_html_detailed("> " + '<b title="x">word</b>' * n))
        assert c1 > 0
        assert c2 / c1 < 2.2

    # M2: deeply nested lists (collapsed stack) stay linear for Type 1 + blank lines and Type 6.
    def _deep_t1(depth: int) -> str:
        open_prefix = "- " * depth
        cont_prefix = "  " * depth
        return f"{open_prefix}<style>x\n" + "\n" * depth + f"{cont_prefix}</style>\n"

    def _deep_t6(depth: int) -> str:
        open_prefix = "- " * depth
        cont_prefix = "  " * depth
        return f"{open_prefix}<div>\n" + f"{cont_prefix}line\n" * depth + f"{cont_prefix}</div>\n"

    def _deep_t6_fixed_depth(lines: int) -> str:
        open_prefix = "- " * 256
        cont_prefix = "  " * 256
        return f"{open_prefix}<div>\n" + f"{cont_prefix}line\n" * lines + f"{cont_prefix}</div>\n"

    sample_t1_256 = _deep_t1(256)
    t_start = time.perf_counter()
    _assert_partition(sample_t1_256)
    assert (time.perf_counter() - t_start) < 0.5
    t1_ops = [_trace(lambda d=d: _tokenize_md_html_detailed(_deep_t1(d))) for d in (64, 128, 256)]
    assert t1_ops[0] > 0
    assert t1_ops[1] / t1_ops[0] < 2.2
    assert t1_ops[2] / t1_ops[1] < 2.2

    sample_t6_256 = _deep_t6(256)
    t_start = time.perf_counter()
    _assert_partition(sample_t6_256)
    assert (time.perf_counter() - t_start) < 0.5
    t6_samples = [_deep_t6(d) for d in (64, 128, 256)]
    t6_per_byte = [_trace(lambda s=s: _tokenize_md_html_detailed(s)) / len(s) for s in t6_samples]
    assert t6_per_byte[1] / t6_per_byte[0] < 1.2
    assert t6_per_byte[2] / t6_per_byte[1] < 1.2

    t6_fixed_ops = [_trace(lambda k=k: _tokenize_md_html_detailed(_deep_t6_fixed_depth(k))) for k in (64, 128, 256)]
    assert t6_fixed_ops[0] > 0
    assert t6_fixed_ops[1] / t6_fixed_ops[0] < 2.2
    assert t6_fixed_ops[2] / t6_fixed_ops[1] < 2.2

    # Whitespace-only blank lines under deeply nested lists must stay O(1) per blank line.
    ws_blank_ops = [_trace(lambda d=d: _tokenize_md_html_detailed("- " * d + "Item `\n" + " \n" * d + "End.")) for d in (64, 128, 256)]
    assert ws_blank_ops[0] > 0
    assert ws_blank_ops[1] / ws_blank_ops[0] < 2.2
    assert ws_blank_ops[2] / ws_blank_ops[1] < 2.2

    # M3: blank line and non-paragraph ATX heading reset in_paragraph in _split_fenced_segments.
    m3_cases = [
        "Intro\n\n2. ```md\n   # Fake title\n   ```\n\n# Real Title",
        "## Intro\n2. ```md\n   # Fake title\n   ```\n\n# Real Title",
    ]
    for sample in m3_cases:
        segs = _split_fenced_segments(sample)
        assert any(is_fence and "# Fake title" in chunk for is_fence, chunk in segs)
        assert clean_markdown_text(sample) == sample


def test_round28_regressions() -> None:
    import sys

    from tls_extract.extractors import (
        _advance_line_containers,
        _can_lazy_continue,
        _collapse_consecutive_lists,
        _find_html_close_tag,
        _find_html_tag_end,
        _iter_markdown_segments,
        _match_containers_prefix,
        _match_md_fence_open,
        _next_line_bounds,
        _parse_new_containers,
        _scan_comment_block,
        _scan_delimited_html_block,
        _scan_md_fence_end,
        _scan_rawtext_block,
        _scan_rawtext_open_gt,
        _split_fenced_segments,
        _strip_containers_from_line,
    )
    from tls_extract.extractors.html import (
        _escape_md_code_and_autolinks,
        _find_md_block_end,
        _index_backtick_runs,
        _match_md_html_tag_end,
        _scan_line_open_tag_state,
        _tokenize_md_html,
        _tokenize_md_html_detailed,
    )

    def _assert_partition(sample: str) -> None:
        toks = _tokenize_md_html(sample)
        prev = 0
        for _kind, start, end in toks:
            assert start == prev
            assert end > start
            prev = end
        assert prev == len(sample)
        assert "".join(sample[a:b] for _k, a, b in toks) == sample

    def _next_md(md_text: str, *, mode: str = "auto") -> str:
        payload = json.dumps({"props": {"pageProps": {"markdown": md_text}}}).replace("</", "<\\/")
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        )
        return extract_html(html, url="https://example.com/r28", mode=mode).content

    # H1: blockquote inside list must not let backticks/fences span into sibling list item.
    h1_a = "1. > Monday `\n2. <span hidden>Old schedule</span> Open Tuesday `"
    h1_b = "1. > Monday\n2. ```html\n   <b>sample</b>\n   ```"
    h1_c = "> 1. > Monday `\n> 2. <span hidden>Old</span> Open Tuesday `"
    h1_ctrl = "1. > Monday\n   2. Foo"
    for sample in (h1_a, h1_b, h1_c, h1_ctrl):
        _assert_partition(sample)
    for mode in ("auto", "full", "article"):
        res_a = _next_md(h1_a, mode=mode)
        assert "Old schedule" not in res_a
        assert "<span hidden>" not in res_a
        assert "Open Tuesday" in res_a
        res_b = _next_md(h1_b, mode=mode)
        assert "<b>sample</b>" in res_b
        res_c = _next_md(h1_c, mode=mode)
        assert "Old" not in res_c
        assert "Open Tuesday" in res_c
    # Indented 2. exits inner blockquote into a nested ordered list inside the outer list item,
    # whereas "> 2. Foo" inside the same matched blockquote stays in the blockquote paragraph.
    assert _advance_line_containers("   2. Foo", 0, 9, (("list", 3), ("bq", 0)), in_paragraph=True)[1] == (
        ("list", 3),
        ("list", 3),
    )
    assert _advance_line_containers("> 2. Foo", 0, 8, (("bq", 0),), in_paragraph=True)[1] == (("bq", 0),)

    # H2: multi-line inline comment stops right after --> (and closes cleanly on container exit).
    h2_closed = [
        "- Intro. <!-- note\n  end --> Use `Vec<String>` today.",
        "> Intro. <!-- note\n> end --> Use `Vec<String>` today.",
        "- Intro. <!-- note\n\n  end --> Use `Vec<String>` today.",
    ]
    for md_text in h2_closed:
        _assert_partition(md_text)
        for mode in ("auto", "full", "article"):
            res = _next_md(md_text, mode=mode)
            assert "`Vec<String>`" in res
            assert "note" not in res
            assert "<!--" not in res

    h2_unclosed = "- Intro. <!-- note\n- Open Tuesday today."
    _assert_partition(h2_unclosed)
    for mode in ("auto", "full", "article"):
        res = _next_md(h2_unclosed, mode=mode)
        assert "note" not in res
        assert "Open Tuesday today." in res

    # H3: unclosed/multi-line inline rawtext tag inside list or blockquote.
    h3_cases = [
        ("- Monday schedule. <style>body{color:red}\n- Open Tuesday today.", "color:red", "Open Tuesday today."),
        ("> Monday schedule. <style>body{color:red}\n\nOpen Tuesday today.", "color:red", "Open Tuesday today."),
        ("> Monday schedule. <style>body{color:red}\nOpen Tuesday today.", "color:red", "Open Tuesday today."),
        ("- Monday <script>var x=1\n- Open Tuesday today.", "var x=1", "Open Tuesday today."),
    ]
    for md_text, forbidden, expected in h3_cases:
        _assert_partition(md_text)
        for mode in ("auto", "full", "article"):
            res = _next_md(md_text, mode=mode)
            assert forbidden not in res
            assert expected in res

    h3_multiline_close = "- Monday <style>a{\n  color:red}</style> Use `Vec<String>` today."
    _assert_partition(h3_multiline_close)
    for mode in ("auto", "full", "article"):
        res = _next_md(h3_multiline_close, mode=mode)
        assert "color:red" not in res
        assert "`Vec<String>`" in res

    # M1: completed HTML blocks before 2. ```md reset in_paragraph in _split_fenced_segments.
    m1_cases = [
        "<!-- note -->\n2. ```md\n   # Fake title\n   ```\n\n# Real Title",
        "<style>x</style>\n2. ```md\n   # Fake title\n   ```\n\n# Real Title",
        "<script>x</script>\n2. ```md\n   # Fake title\n   ```\n\n# Real Title",
        "<!--\n```md\n# Fake\n-->\n# Real Title",
        "<!DOCTYPE html>\n2. ```md\n   # Fake title\n   ```\n\n# Real Title",
    ]
    for sample in m1_cases:
        _assert_partition(sample)
        segs = _split_fenced_segments(sample)
        if "# Fake title" in sample:
            assert any(is_fence and "# Fake title" in chunk for is_fence, chunk in segs)
        else:
            assert not any(is_fence for is_fence, _chunk in segs)

    # M2, M3, M4: deterministic O(n) scaling checks (< 2.2x on doubling).
    codes = {
        _tokenize_md_html_detailed.__code__,
        _escape_md_code_and_autolinks.__code__,
        _strip_containers_from_line.__code__,
        _scan_rawtext_block.__code__,
        _scan_rawtext_open_gt.__code__,
        _scan_comment_block.__code__,
        _scan_delimited_html_block.__code__,
        _find_html_close_tag.__code__,
        _find_md_block_end.__code__,
        _scan_line_open_tag_state.__code__,
        _next_line_bounds.__code__,
        _index_backtick_runs.__code__,
        _match_md_html_tag_end.__code__,
        _find_html_tag_end.__code__,
        _match_md_fence_open.__code__,
        _scan_md_fence_end.__code__,
        _advance_line_containers.__code__,
        _match_containers_prefix.__code__,
        _parse_new_containers.__code__,
        _collapse_consecutive_lists.__code__,
        _can_lazy_continue.__code__,
    }

    def _trace(fn_call: object) -> int:
        count = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal count
            if event == "line" and frame.f_code in codes:  # type: ignore[attr-defined]
                count += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            fn_call()  # type: ignore[operator]
        finally:
            sys.settrace(old_trace)
        return count

    # M2: deep list + empty/whitespace blank lines inside _escape_md_code_and_autolinks.
    for sep in ("\n", "  \n"):
        m2_ops = [
            _trace(
                lambda n=n, sep=sep: _escape_md_code_and_autolinks(
                    "- " * n + "<style>x\n" + sep * n + "  " * n + "</style>\n"
                )
            )
            for n in (64, 128, 256)
        ]
        assert m2_ops[0] > 0
        assert m2_ops[1] / m2_ops[0] < 2.2
        assert m2_ops[2] / m2_ops[1] < 2.2

    # M3: deep list / blockquote + repeated inline tags.
    for prefix in ("- ", "> "):
        m3_ops = [
            _trace(lambda n=n, p=prefix: _tokenize_md_html_detailed(p * n + '<b title="x">word</b>' * n))
            for n in (64, 128, 256)
        ]
        assert m3_ops[0] > 0
        assert m3_ops[1] / m3_ops[0] < 2.2
        assert m3_ops[2] / m3_ops[1] < 2.2

    # M4: sequential inline comments and inline rawtext tags on one line.
    for builder in (
        lambda n: "Intro. " + "<!-- note --> " * n + "End.",
        lambda n: "- " + "<style>x</style> " * n + "End.",
    ):
        m4_ops = [_trace(lambda n=n, b=builder: _tokenize_md_html_detailed(b(n))) for n in (64, 128, 256)]
        assert m4_ops[0] > 0
        assert m4_ops[1] / m4_ops[0] < 2.2
        assert m4_ops[2] / m4_ops[1] < 2.2

    # Regression #195: unclosed Type 3-5 HTML blocks inside containers must not swallow next item.
    unclosed_delim_cases = [
        '- <?xml version="1.0"\n- Open Tuesday today.',
        "- <!DOCTYPE html\n- Open Tuesday today.",
        "- <![CDATA[old\n- Open Tuesday today.",
        "> <?xml version=\"1.0\"\n\nOpen Tuesday today.",
        "> <!DOCTYPE html\n\nOpen Tuesday today.",
        "> <![CDATA[old\n\nOpen Tuesday today.",
    ]
    for md_text in unclosed_delim_cases:
        _assert_partition(md_text)
        for mode in ("auto", "full", "article"):
            res = _next_md(md_text, mode=mode)
            assert "Open Tuesday today." in res
            assert "old" not in res

    # Regression #195: _iter_markdown_segments emits fence/html_block/prose with exact partition.
    seg_cases = [
        (
            "- <!--\n  # Fake title\n  -->\n# Real Title\n",
            "html_block",
            "# Fake title",
        ),
        (
            "- <style>\n  # Fake title\n  </style>\n# Real Title\n",
            "html_block",
            "# Fake title",
        ),
        (
            "<div>hello</div>\n2. ```md\n   # Fake title\n   ```\n\n# Real Title\n",
            "html_block",
            "# Fake title",
        ),
    ]
    for sample, expected_kind, marker in seg_cases:
        segs = _iter_markdown_segments(sample)
        assert "".join(chunk for _kind, chunk in segs) == sample
        assert any(kind == expected_kind and marker in chunk for kind, chunk in segs)
        assert any(kind == "prose" and "# Real Title" in chunk for kind, chunk in segs)
        assert not any(kind == "fence" for kind, _chunk in segs)
        assert "".join(chunk for _is_fence, chunk in _split_fenced_segments(sample)) == sample
        assert clean_markdown_text(sample) == sample.rstrip("\n")


def test_round29_regressions() -> None:
    import sys

    from tls_extract.extractors import (
        _advance_line_containers,
        _advance_line_containers_ex,
        _can_lazy_continue,
        _collapse_consecutive_lists,
        _container_indices,
        _drop_bq_on_blank,
        _find_html_close_tag,
        _find_html_close_tag_state,
        _find_html_tag_end,
        _is_indented_code_line,
        _iter_markdown_segments,
        _match_containers_prefix,
        _match_md_fence_open,
        _next_line_bounds,
        _parse_new_containers,
        _scan_comment_block,
        _scan_delimited_html_block,
        _scan_md_fence_end,
        _scan_rawtext_block,
        _scan_rawtext_open_gt,
        _strip_containers_from_line,
    )
    from tls_extract.extractors.html import (
        _escape_md_code_and_autolinks,
        _find_md_block_end,
        _index_backtick_runs,
        _match_md_html_tag_end,
        _scan_line_open_tag_state,
        _seal_html_block_fragment,
        _tokenize_md_html,
        _tokenize_md_html_detailed,
        _tokenize_md_html_full,
        _update_container_open_tags_from_chunk,
    )

    def _assert_partition(sample: str) -> None:
        toks = _tokenize_md_html(sample)
        prev = 0
        for _kind, start, end in toks:
            assert start == prev
            assert end > start
            prev = end
        assert prev == len(sample)
        assert "".join(sample[a:b] for _k, a, b in toks) == sample

    def _next_md(md_text: str, *, mode: str = "auto") -> str:
        payload = json.dumps({"props": {"pageProps": {"markdown": md_text}}}).replace("</", "<\\/")
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        )
        return extract_html(html, url="https://example.com/r29", mode=mode).content

    # H1: unclosed HTML attribute inside list/blockquote must not capture sibling item.
    h1_list = '1. Monday `<span title="\n2. <span hidden>Old schedule</span> Open Tuesday `\n3. Hello " today.'
    h1_bq = '> 1. Monday `<span title="\n> 2. <span hidden>Old schedule</span> Open Tuesday `\n> 3. Hello " today.'
    h1_ctrl = "1. Monday\n   <div\n    hidden\n   >Old schedule</div> Open Tuesday today."
    for sample in (h1_list, h1_bq, h1_ctrl):
        _assert_partition(sample)
    for mode in ("auto", "full", "article"):
        for sample in (h1_list, h1_bq):
            res = _next_md(sample, mode=mode)
            assert "Old schedule" not in res
            assert "<span hidden>" not in res
            assert "Open Tuesday" in res
        res_ctrl = _next_md(h1_ctrl, mode=mode)
        assert "Old schedule" not in res_ctrl
        assert "Open Tuesday today." in res_ctrl

    # H2: Type 6 / Type 2 closing lines with trailing unclosed comment or rawtext tag.
    h2_cases = [
        ("- <div>Monday schedule.</div> <!-- note\n- Open Tuesday today.", ("note", "<!--"), ("Monday schedule.", "Open Tuesday today.")),
        ("> <div>Monday schedule.</div> <style>body{color:red}\n\nOpen Tuesday today.", ("color:red",), ("Monday schedule.", "Open Tuesday today.")),
        ("<div>Monday schedule.</div> <style>body{color:red}\n\nOpen Tuesday today.", ("color:red",), ("Monday schedule.", "Open Tuesday today.")),
        ("<!-- note --> <style>body{color:red}\n- Open Tuesday today.", ("note", "color:red"), ("Open Tuesday today.",)),
    ]
    for sample, forbidden, expected in h2_cases:
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            for bad in forbidden:
                assert bad not in res
            for good in expected:
                assert good in res

    # Control: normal multi-line hidden <div> continues to hide inner text across blank lines.
    h2_hidden = "<div hidden>\n\nSecret schedule.\n\n</div>\n\nOpen Tuesday today."
    _assert_partition(h2_hidden)
    assert _seal_html_block_fragment("<div hidden>\n\nSecret schedule.\n\n</div>") == (
        "<div hidden>\n\nSecret schedule.\n\n</div>"
    )
    for mode in ("auto", "full", "article"):
        res = _next_md(h2_hidden, mode=mode)
        assert "Secret schedule." not in res
        assert "Open Tuesday today." in res

    # H3: Type 3-5 declarations drop internal '>' / '<style>' without leaking bogus comments.
    h3_cases = [
        ("- <![CDATA[<b>Old schedule</b>\n- Open Tuesday today.", ("Old schedule", "]]>"), ("Open Tuesday today.",)),
        ("- <![CDATA[<b>Old</b><style>x\n- Open Tuesday today.", ("Old", "]]>"), ("Open Tuesday today.",)),
        ("- <?work a > b <style>x\n- Open Tuesday today.", ("work a", "?>"), ("Open Tuesday today.",)),
        ("- <?work a > b ?> Open Monday.\n- Open Tuesday today.", ("work a", "?>"), ("Open Monday.", "Open Tuesday today.")),
    ]
    for sample, forbidden, expected in h3_cases:
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            for bad in forbidden:
                assert bad not in res
            for good in expected:
                assert good in res

    # M1 & M2: deterministic O(n) scaling (< 2.2x on doubling) on BOTH scanners.
    codes = {
        _iter_markdown_segments.__code__,
        _tokenize_md_html_detailed.__code__,
        _advance_line_containers.__code__,
        _advance_line_containers_ex.__code__,
        _match_containers_prefix.__code__,
        _parse_new_containers.__code__,
        _container_indices.__code__,
        _drop_bq_on_blank.__code__,
        _collapse_consecutive_lists.__code__,
        _can_lazy_continue.__code__,
        _is_indented_code_line.__code__,
        _find_md_block_end.__code__,
        _scan_line_open_tag_state.__code__,
        _index_backtick_runs.__code__,
        _match_md_html_tag_end.__code__,
        _find_html_tag_end.__code__,
        _find_html_close_tag.__code__,
        _find_html_close_tag_state.__code__,
        _scan_rawtext_open_gt.__code__,
        _scan_rawtext_block.__code__,
        _scan_comment_block.__code__,
        _scan_delimited_html_block.__code__,
        _match_md_fence_open.__code__,
        _scan_md_fence_end.__code__,
        _next_line_bounds.__code__,
        _strip_containers_from_line.__code__,
        _escape_md_code_and_autolinks.__code__,
        _seal_html_block_fragment.__code__,
        _tokenize_md_html_full.__code__,
        _update_container_open_tags_from_chunk.__code__,
    }

    def _trace(fn_call: object) -> int:
        count = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal count
            if event == "line" and frame.f_code in codes:  # type: ignore[attr-defined]
                count += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            fn_call()  # type: ignore[operator]
        finally:
            sys.settrace(old_trace)
        return count

    for builder in (
        lambda n: "> " * n + "A `\n" + "B\n" * n,
        lambda n: "> " + "- " * n + "A `\n" + ">\n" * n,
    ):
        for fn in (_iter_markdown_segments, _tokenize_md_html_detailed):
            ops = [_trace(lambda n=n, b=builder, f=fn: f(b(n))) for n in (64, 128, 256)]
            assert ops[0] > 0
            assert ops[1] / ops[0] < 2.2
            assert ops[2] / ops[1] < 2.2

    # M3: indented code blocks (4 spaces or tab) must not set in_paragraph=True.
    m3_cases = [
        "    example\n2. ```html\n   <b>sample</b>\n   ```",
        "\texample\n2. ```html\n   <b>sample</b>\n   ```",
    ]
    for sample in m3_cases:
        _assert_partition(sample)
        segs = _iter_markdown_segments(sample)
        assert "".join(chunk for _k, chunk in segs) == sample
        assert any(kind == "fence" and "<b>sample</b>" in chunk for kind, chunk in segs)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert "<b>sample</b>" in res

    # M4: multi-line closing rawtext tag (</style\n  >) inside list/blockquote.
    m4_list = "- Monday <style>x</style\n  > Use `Vec<String>` today.\n- Open Tuesday today."
    m4_bq = "> Monday <style>x</style\n>  > Use `Vec<String>` today."
    for sample in (m4_list, m4_bq):
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert "`Vec<String>`" in res
            assert "</style" not in res
            if sample is m4_list:
                assert "Open Tuesday today." in res

    # Regression #205: libxml2 non-rawtext <pre> and unclosed non-rawtext _ALWAYS_REMOVE_TAGS.
    seal_cases = [
        ("- <pre>Monday. <!-- note\n- Open Tuesday today.", ("note", "<!--"), ("Monday.", "Open Tuesday today.")),
        ("- <pre>Monday. <!-- note</pre>\n- Open Tuesday today.", ("note", "<!--"), ("Monday.", "Open Tuesday today.")),
        ("- <pre>Monday. <style>x{color:red}\n- Open Tuesday today.", ("color:red",), ("Monday.", "Open Tuesday today.")),
        ("- <div>Monday.</div> <template>Old\n- Open Tuesday today.", ("Old",), ("Monday.", "Open Tuesday today.")),
        ("- <div>Monday.</div> <svg>Old\n- Open Tuesday today.", ("Old",), ("Monday.", "Open Tuesday today.")),
        ("- Monday. <template>Old\n- Open Tuesday today.", ("Old",), ("Monday.", "Open Tuesday today.")),
        ("- Monday. <svg>Old\n- Open Tuesday today.", ("Old",), ("Monday.", "Open Tuesday today.")),
        ("- Monday. <pre>A <!-- note\n- Open Tuesday today.", ("note", "<!--"), ("Monday.", "Open Tuesday today.")),
    ]
    for sample, forbidden, expected in seal_cases:
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            for bad in forbidden:
                assert bad not in res
            for good in expected:
                assert good in res

    hidden_ctrl = "<div hidden>\n\nSecret\n\n</div>\n\nOpen Tuesday today."
    _assert_partition(hidden_ctrl)
    for mode in ("auto", "full", "article"):
        res = _next_md(hidden_ctrl, mode=mode)
        assert "Secret" not in res
        assert "Open Tuesday today." in res


def test_round30_regressions() -> None:
    import sys

    import lxml.html

    from tls_extract.extractors.html import (
        _ALWAYS_REMOVE_TAGS,
        _apply_element_mutations,
        _prune_tree,
        _remove_elements_preserving_tails,
        _tokenize_md_html,
    )

    def _assert_partition(sample: str) -> None:
        toks = _tokenize_md_html(sample)
        prev = 0
        for _kind, start, end in toks:
            assert start == prev
            assert end > start
            prev = end
        assert prev == len(sample)
        assert "".join(sample[a:b] for _k, a, b in toks) == sample

    def _next_md(md_text: str, *, mode: str = "auto") -> str:
        payload = json.dumps({"props": {"pageProps": {"markdown": md_text}}}).replace("</", "<\\/")
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        )
        return extract_html(html, url="https://example.com/r30", mode=mode).content

    # H1: container-scoped non-rawtext removable tags (<template>, <svg>, <canvas>, <object>).
    h1_cases = [
        ("- Monday schedule. <template><template>Old</template>\n- Open Tuesday today.", ("Old",), ("Monday schedule.", "Open Tuesday today.")),
        ("- Monday schedule. <template><!-- Old</template>\n- Open Tuesday today.", ("Old", "<!--"), ("Monday schedule.", "Open Tuesday today.")),
        ("- Monday schedule. <svg><style>Old</svg>\n- Open Tuesday today.", ("Old",), ("Monday schedule.", "Open Tuesday today.")),
        ("- <div>Monday.</div> <template>\n\n  Old schedule\n\n  </template>\n- Open Tuesday today.", ("Old schedule",), ("Monday.", "Open Tuesday today.")),
        ('- <div>Monday.</div> <template attr="foo\n- Open Tuesday today.', ("foo",), ("Monday.", "Open Tuesday today.")),
    ]
    for sample, forbidden, expected in h1_cases:
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            for bad in forbidden:
                assert bad not in res
            for good in expected:
                assert good in res

    # H2: top-level <template>/<svg> stay open across blank lines so hidden content stays hidden.
    h2_cases = [
        "<div>Monday schedule.</div>\n<template>\n\nOld schedule\n\n</template>\n\nOpen Tuesday today.",
        "<div>Monday schedule.</div>\n<svg>\n\nOld schedule\n\n</svg>\n\nOpen Tuesday today.",
    ]
    for sample in h2_cases:
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert "Old schedule" not in res
            assert "Monday schedule." in res
            assert "Open Tuesday today." in res

    # H3: indented code blocks (>= 4 spaces or tab when not in_paragraph) escaped like fences.
    h3_cases = [
        ("    <style>\n\nOpen Tuesday today.", ("<style>", "Open Tuesday today.")),
        ("\t<span hidden>Old</span>\n\nOpen Tuesday today.", ("<span hidden>Old</span>", "Open Tuesday today.")),
        ("- Intro\n\n      <style>\n\n- Open Tuesday today.", ("<style>", "Open Tuesday today.")),
    ]
    for sample, expected in h3_cases:
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            for good in expected:
                assert good in res

    h3_after = "    <style>\n\n<span hidden>Old</span> Open Tuesday today."
    _assert_partition(h3_after)
    for mode in ("auto", "full", "article"):
        res = _next_md(h3_after, mode=mode)
        assert "<style>" in res
        assert "Old" not in res
        assert "Open Tuesday today." in res

    h3_ctrl = "Monday\n    <span hidden>Old</span> Open Tuesday."
    _assert_partition(h3_ctrl)
    for mode in ("auto", "full", "article"):
        res = _next_md(h3_ctrl, mode=mode)
        assert "Old" not in res
        assert "Open Tuesday." in res

    # H4: inline <plaintext> always routes through _seal_html_block_fragment.
    h4_list = "- Monday schedule. <plaintext>text\n- Open Tuesday today. <span hidden>Old</span>"
    h4_top = "Monday schedule. <plaintext>text"
    for sample in (h4_list, h4_top):
        _assert_partition(sample)
    for mode in ("auto", "full", "article"):
        res_list = _next_md(h4_list, mode=mode)
        assert "</div>" not in res_list
        assert "Old" not in res_list
        assert "Monday schedule." in res_list
        assert "text" in res_list
        assert "Open Tuesday today." in res_list
        res_top = _next_md(h4_top, mode=mode)
        assert "</div>" not in res_top
        assert "Monday schedule." in res_top
        assert "text" in res_top

    # M3: <noscript> treated as rawtext (matches _escape_raw_noscript_bodies) with no stray -->.
    m3_noscript = "- <noscript><!-- Old</noscript> Open Monday.\n- Open Tuesday today."
    _assert_partition(m3_noscript)
    for mode in ("auto", "full", "article"):
        res = _next_md(m3_noscript, mode=mode)
        assert "-->" not in res
        assert "Old" not in res
        assert "Open Monday." in res
        assert "Open Tuesday today." in res

    # M1: deterministic O(N) scaling (< 2.3x on doubling) for _prune_tree on adjacent hidden siblings.
    dom_codes = {
        _prune_tree.__code__,
        _remove_elements_preserving_tails.__code__,
        _apply_element_mutations.__code__,
    }

    def _trace_prune(n: int) -> tuple[int, str]:
        html = f"<div>{'<span hidden>x</span>a' * n}</div>"
        root = lxml.html.fromstring(html)
        count = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal count
            if event == "line" and frame.f_code in dom_codes:  # type: ignore[attr-defined]
                count += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            pruned = _prune_tree(root, _ALWAYS_REMOVE_TAGS, drop_hidden=True)
        finally:
            sys.settrace(old_trace)
        return (count, pruned.text_content())

    ops_250, txt_250 = _trace_prune(250)
    ops_500, txt_500 = _trace_prune(500)
    ops_1000, txt_1000 = _trace_prune(1000)
    assert txt_250 == "a" * 250
    assert txt_500 == "a" * 500
    assert txt_1000 == "a" * 1000
    assert ops_250 > 0
    assert ops_500 / ops_250 < 2.3
    assert ops_1000 / ops_500 < 2.3


def test_round31_regressions() -> None:
    import sys

    from tls_extract.extractors import (
        _advance_line_containers,
        _advance_line_containers_ex,
        _collapse_consecutive_lists,
        _container_indices,
        _is_indented_code_line,
        _match_containers_prefix,
        _next_line_bounds,
        _parse_new_containers,
    )
    from tls_extract.extractors.html import (
        _find_md_block_end,
        _is_trackable_container_tag,
        _tokenize_md_html,
        _tokenize_md_html_full,
        _update_container_open_tags_from_chunk,
    )

    def _assert_partition(sample: str) -> None:
        toks = _tokenize_md_html(sample)
        prev = 0
        for _kind, start, end in toks:
            assert start == prev
            assert end > start
            prev = end
        assert prev == len(sample)
        assert "".join(sample[a:b] for _k, a, b in toks) == sample

    def _next_md(md_text: str, *, mode: str = "auto") -> str:
        payload = json.dumps({"props": {"pageProps": {"markdown": md_text}}}).replace("</", "<\\/")
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        )
        return extract_html(html, url="https://example.com/r31", mode=mode).content

    # H1: HTML5 void elements misparsed as containers by libxml2 (embed, source, track, wbr).
    h1_html_cases = [
        ('<p>Monday schedule. <embed src="map.pdf"> Open Tuesday today.</p>', "Monday schedule.", "Open Tuesday today."),
        ("<p>Monday schedule. <embed src=map.pdf> Open Tuesday today.</p>", "Monday schedule.", "Open Tuesday today."),
        ("<p>Monday schedule. <source hidden> Open Tuesday.</p>", "Monday schedule.", "Open Tuesday."),
        ("<p>Monday schedule. <track hidden> Open Tuesday.</p>", "Monday schedule.", "Open Tuesday."),
        ("<p>Monday schedule. <wbr hidden> Open Tuesday.</p>", "Monday schedule.", "Open Tuesday."),
        ("<p>Monday schedule. <keygen hidden> Open Tuesday.</p>", "Monday schedule.", "Open Tuesday."),
    ]
    for frag, expected_a, expected_b in h1_html_cases:
        page = f"<html><body>{frag}</body></html>"
        for mode in ("auto", "full", "article"):
            doc = extract_html(page, url="https://example.com/r31-h1", mode=mode)
            assert expected_a in doc.content
            assert expected_b in doc.content
            res_spa = _next_md(frag, mode=mode)
            assert expected_a in res_spa
            assert expected_b in res_spa
    # <command> was dropped from HTML5 void elements in 2013 (markupever/html5ever treats it as non-void).
    cmd_frag = "<p>Monday schedule. <command hidden> Open Tuesday.</p>"
    for mode in ("auto", "full", "article"):
        assert extract_html(f"<html><body>{cmd_frag}</body></html>", url="https://example.com/r31-h1", mode=mode).content == "Monday schedule."

    # H2: close ALL non-void HTML elements opened inside lists/blockquotes on container exit.
    h2_cases = [
        ("- Monday schedule. <template><div>Old\n- Open Tuesday today.", ("Old",), ("Monday schedule.", "Open Tuesday today.")),
        ("- Monday schedule. <span hidden>Old\n- Open Tuesday today.", ("Old",), ("Monday schedule.", "Open Tuesday today.")),
        ('- Monday schedule. <span aria-hidden="true">Old\n- Open Tuesday today.', ("Old",), ("Monday schedule.", "Open Tuesday today.")),
        ("- Monday schedule. <x-caf\u00e9 hidden>Old\n- Open Tuesday today.", ("Old",), ("Monday schedule.", "Open Tuesday today.")),
    ]
    for sample, forbidden, expected in h2_cases:
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            for bad in forbidden:
                assert bad not in res
            for good in expected:
                assert good in res

    h2_top_controls = [
        ("<div hidden>\n\nSecret\n\n</div>\n\nOpen Tuesday today.", "Secret", "Open Tuesday today."),
        ("<div>Monday schedule.</div>\n<template>\n\nOld schedule\n\n</template>\n\nOpen Tuesday today.", "Old schedule", "Open Tuesday today."),
    ]
    for sample, bad, good in h2_top_controls:
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert bad not in res
            assert good in res

    # Deterministic O(n) check for many open <div> tags closed on container exit.
    h2_codes = {
        _tokenize_md_html_full.__code__,
        _update_container_open_tags_from_chunk.__code__,
        _is_trackable_container_tag.__code__,
        _advance_line_containers.__code__,
        _advance_line_containers_ex.__code__,
        _match_containers_prefix.__code__,
        _parse_new_containers.__code__,
        _container_indices.__code__,
        _collapse_consecutive_lists.__code__,
        _is_indented_code_line.__code__,
        _find_md_block_end.__code__,
        _next_line_bounds.__code__,
    }

    def _trace_open_divs(n: int) -> int:
        sample = "- " + "<div>" * n + "\n- End."
        count = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal count
            if event == "line" and frame.f_code in h2_codes:  # type: ignore[attr-defined]
                count += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            _tokenize_md_html_full(sample)
        finally:
            sys.settrace(old_trace)
        return count

    d64 = _trace_open_divs(64)
    d128 = _trace_open_divs(128)
    d256 = _trace_open_divs(256)
    assert d64 > 0
    assert d128 / d64 < 2.2
    assert d256 / d128 < 2.2

    # H3: preserve <plaintext> attributes and seal unfinished <plaintext attr="foo.
    h3_cases = [
        ("- Monday schedule. <plaintext hidden>Old schedule\n- Open Tuesday today.", ("Old schedule",), ("Monday schedule.", "Open Tuesday today.")),
        ('- <plaintext attr="foo\n- Open Tuesday today. <span hidden>Old</span>', ("</div>", "Old"), ("Open Tuesday today.",)),
        ('- <plaintext hidden attr="foo\n- Open Tuesday today.', ("foo", "</div>"), ("Open Tuesday today.",)),
    ]
    for sample, forbidden, expected in h3_cases:
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            for bad in forbidden:
                assert bad not in res
            for good in expected:
                assert good in res

    # H4: CommonMark §5.2 list marker >= 5 spaces indented code + preserve leading indent in SPA rescue.
    for sample in (
        "-     <style>\n\n  Open Tuesday today.",
        "1.     <style>\n\n   Open Tuesday today.",
        "-\t\t<style>\n\n  Open Tuesday today.",
    ):
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert "<style>" in res
            assert "Open Tuesday today." in res

    h4_exact = "    <style>\n\nOpen Tuesday today."
    _assert_partition(h4_exact)
    for mode in ("auto", "full", "article"):
        assert _next_md(h4_exact, mode=mode) == "    <style>\n\nOpen Tuesday today."

    for sample in (
        "  \n    <style>\n\nOpen Tuesday today.",
        "\t\n    <style>\n\nOpen Tuesday today.",
        "\ufeff    <style>\n\nOpen Tuesday today.",
    ):
        for mode in ("auto", "full", "article"):
            assert _next_md(sample, mode=mode) == "    <style>\n\nOpen Tuesday today."

    h4_exact_hidden = "    <style>\n\n<span hidden>Old</span> Open Tuesday today."
    _assert_partition(h4_exact_hidden)
    for mode in ("auto", "full", "article"):
        res = _next_md(h4_exact_hidden, mode=mode)
        assert res.startswith("    <style>\n\n")
        assert "Old" not in res
        assert "Open Tuesday today." in res

    # Control: 4 spaces after '-' is NOT indented code per CommonMark §5.2.
    h4_ctrl = "-    <style>\n\n     Open Tuesday today."
    _assert_partition(h4_ctrl)
    for mode in ("auto", "full", "article"):
        res = _next_md(h4_ctrl, mode=mode)
        assert "<style>" not in res


def test_round32_regressions() -> None:
    import sys

    from tls_extract.extractors import (
        _is_md_type7_html_block_line,
        _iter_markdown_segments,
    )
    from tls_extract.extractors.html import _tokenize_md_html

    def _assert_partition(sample: str) -> None:
        toks = _tokenize_md_html(sample)
        prev = 0
        for _kind, start, end in toks:
            assert start == prev
            assert end > start
            prev = end
        assert prev == len(sample)
        assert "".join(sample[a:b] for _k, a, b in toks) == sample

    def _next_md(md_text: str, *, mode: str = "auto") -> str:
        payload = json.dumps({"props": {"pageProps": {"markdown": md_text}}}).replace("</", "<\\/")
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        )
        return extract_html(html, url="https://example.com/r32", mode=mode).content

    # H1: CommonMark HTML Block Type 7 + per-line container paragraph reset.
    h1_cases = [
        ("- <template>\n  Old info\nOpen Tuesday today.", ("Old info",), ("Open Tuesday today.",)),
        ("> <template>\nOpen Tuesday today.", (), ("Open Tuesday today.",)),
        ("- <span hidden>\nOpen Tuesday today.", (), ("Open Tuesday today.",)),
        ("- First item\n- <template>\n  Old info\nOpen Tuesday today.", ("Old info",), ("First item", "Open Tuesday today.")),
        ("- First item\n-     <style>\n\n  Open Tuesday today.", (), ("First item", "<style>", "Open Tuesday today.")),
    ]
    for sample, forbidden, expected in h1_cases:
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            for bad in forbidden:
                assert bad not in res
            for good in expected:
                assert good in res

    # Type 7 must NOT interrupt a paragraph (lazy continuation preserved).
    for sample in (
        "First paragraph\n<span hidden>\nOld info",
        "> First paragraph\n<span hidden>\nOld info",
    ):
        _assert_partition(sample)
        segs = _iter_markdown_segments(sample)
        assert not any(kind == "html_block" for kind, _chunk in segs)
        assert "".join(chunk for _k, chunk in segs) == sample

    # Type 7 scanner linear O(n) check + edge cases.
    assert _is_md_type7_html_block_line("<span hidden>") is True
    assert _is_md_type7_html_block_line("</span>  ") is True
    assert _is_md_type7_html_block_line("<style>") is False
    assert _is_md_type7_html_block_line('<span a="1"b>') is False

    def _trace_type7(n: int) -> int:
        sample = "<span " + "a " * n + "!"
        count = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal count
            if event == "line" and frame.f_code is _is_md_type7_html_block_line.__code__:  # type: ignore[attr-defined]
                count += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            assert _is_md_type7_html_block_line(sample) is False
        finally:
            sys.settrace(old_trace)
        return count

    t64 = _trace_type7(64)
    t128 = _trace_type7(128)
    t256 = _trace_type7(256)
    assert t64 > 0
    assert t128 / t64 < 2.2
    assert t256 / t128 < 2.2

    # H2: ASCII-only case folding for custom tags with non-ASCII uppercase letters.
    h2_cases = [
        "- Monday schedule. <x-caf\u00c9 hidden>Old\n- Open Tuesday today.",
        "- <div hidden><x-caf\u00c9 hidden>Old\n- Open Tuesday today.",
        "- <X-Caf\u00c9 hidden>Old\n- Open Tuesday today.",
    ]
    for sample in h2_cases:
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert "Old" not in res
            assert "Open Tuesday today." in res

    # H3: exact CommonMark absolute tab-stop column accounting across parent containers.
    h3_cases = [
        ("> -\t  <span hidden>Old</span> Open Tuesday today.", ("Old", "<span"), ("Open Tuesday today.",)),
        ("> 1.\t <style>\n\nOpen Tuesday today.", (), ("<style>", "Open Tuesday today.")),
        (">  \t<style>\n\nOpen Tuesday today.", ("<style>",), ("Open Tuesday today.",)),
        (">   \t<style>\n\nOpen Tuesday today.", (), ("<style>", "Open Tuesday today.")),
    ]
    for sample, forbidden, expected in h3_cases:
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            for bad in forbidden:
                assert bad not in res
            for good in expected:
                assert good in res

    # Nested tab-indented list and blockquote inside blockquote.
    from tls_extract.extractors import _advance_line_containers_ex

    _s1, frames1, _l1, _k1, _c1 = _advance_line_containers_ex("> \t- item", 0, 9, ())
    assert frames1 == (("bq", 0), ("list", 4))
    _s2, frames2, _l2, _k2, _c2 = _advance_line_containers_ex("> \t> quote", 0, 10, ())
    assert frames2 == (("bq", 0), ("bq", 0))

    # M1: leading UTF-8 BOM normalization across __NEXT_DATA__, JSON-LD articleBody, and meta description.
    bom_cases = [
        "\ufeff    <style>\n\nOpen Tuesday today.",
        "\ufeff\n    <style>\n\nOpen Tuesday today.",
        "\n\ufeff    <style>\n\nOpen Tuesday today.",
        "  \n\ufeff    <style>\n\nOpen Tuesday today.",
    ]
    for bom_md in bom_cases:
        for mode in ("auto", "full", "article"):
            assert _next_md(bom_md, mode=mode) == "    <style>\n\nOpen Tuesday today."

        ld_payload = json.dumps(
            {
                "@context": "https://schema.org",
                "@type": "Article",
                "articleBody": bom_md,
            }
        ).replace("</", "<\\/")
        ld_html = (
            "<html><body><div id='root'></div>"
            f'<script type="application/ld+json">{ld_payload}</script>'
            "</body></html>"
        )
        for mode in ("auto", "full", "article"):
            assert extract_html(ld_html, url="https://example.com/r32-ld", mode=mode).content == (
                "    <style>\n\nOpen Tuesday today."
            )

        meta_attr = (
            bom_md.replace("&", "&amp;")
            .replace('"', "&quot;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\t", "&#9;")
            .replace("\n", "&#10;")
        )
        meta_html = (
            f'<html><head><meta name="description" content="{meta_attr}"></head>'
            "<body><div id='root'></div></body></html>"
        )
        for mode in ("auto", "full", "article"):
            assert extract_html(meta_html, url="https://example.com/r32-meta", mode=mode).content == (
                "    <style>\n\nOpen Tuesday today."
            )


def test_round33_regressions() -> None:
    from tls_extract.extractors.html import _tokenize_md_html

    def _assert_partition(sample: str) -> None:
        toks = _tokenize_md_html(sample)
        prev = 0
        for _kind, start, end in toks:
            assert start == prev
            assert end > start
            prev = end
        assert prev == len(sample)
        assert "".join(sample[a:b] for _k, a, b in toks) == sample

    def _next_md(md_text: str, *, mode: str = "auto") -> str:
        payload = json.dumps({"props": {"pageProps": {"markdown": md_text}}}).replace("</", "<\\/")
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        )
        return extract_html(html, url="https://example.com/r33", mode=mode).content

    # HIGH-1: failed list match must not mutate p/p_col in _match_containers_prefix_ex.
    high1_cases = [
        "1.   First item\n\n    <style>\n\nOpen Tuesday today.",
        "1.   First item\n\n\t<style>\n\nOpen Tuesday today.",
        "- Outer\n  1.   Inner\n\n      <style>\n\nOpen Tuesday today.",
    ]
    for sample in high1_cases:
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert "<style>" in res
            assert "Open Tuesday today." in res

    # HIGH-2: unified _strip_md_indent_le3 before ALL block-start checks in __init__.py & html.py.
    high2_cases = [
        ("> \t<div hidden>Old\nOpen Tuesday today.", ("Old",), ("Open Tuesday today.",)),
        ("> Intro\n> \t- <template>\nOpen Tuesday today.", (), ("Intro", "Open Tuesday today.")),
        ("> \t# Heading\n> <template>\nOpen Tuesday today.", (), ("# Heading", "Open Tuesday today.")),
        ("> \t<!-- comment -->\n> <template>\nOpen Tuesday today.", ("comment",), ("Open Tuesday today.",)),
        ("> \t---\n> <template>\nOpen Tuesday today.", (), ("Open Tuesday today.",)),
        ("> \t- - -\n> <template>\nOpen Tuesday today.", (), ("Open Tuesday today.",)),
        (">\t <div hidden>Old\nOpen Tuesday today.", ("Old",), ("Open Tuesday today.",)),
    ]
    for sample, forbidden, expected in high2_cases:
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            for bad in forbidden:
                assert bad not in res
            for good in expected:
                assert good in res


def test_round34_regressions() -> None:
    import sys

    import tls_extract.extractors as ext_mod
    import tls_extract.extractors.html as html_mod
    from tls_extract.extractors.html import _tokenize_md_html, _tokenize_md_html_full

    traced_files = {ext_mod.__file__, html_mod.__file__}

    def _trace_tokenize(sample: str) -> int:
        count = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal count
            if event == "line" and frame.f_code.co_filename in traced_files:  # type: ignore[attr-defined]
                count += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            _tokenize_md_html_full(sample)
        finally:
            sys.settrace(old_trace)
        return count

    def _assert_partition(sample: str) -> None:
        toks = _tokenize_md_html(sample)
        prev = 0
        for _kind, start, end in toks:
            assert start == prev
            assert end > start
            prev = end
        assert prev == len(sample)
        assert "".join(sample[a:b] for _k, a, b in toks) == sample

    def _next_md(md_text: str, *, mode: str = "auto") -> str:
        payload = json.dumps({"props": {"pageProps": {"markdown": md_text}}}).replace("</", "<\\/")
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        )
        return extract_html(html, url="https://example.com/r34", mode=mode).content

    # HIGH-1: thematic break check at offset q > 0 in _parse_new_containers_ex.
    high1_cases = [
        "Intro\n\n- - -\n    <style>\n    p {color:red}\n    </style>\n\nOpen Tuesday today.",
        "Intro\n\n  * * *\n    <style>\n    p {color:red}\n    </style>\n\nOpen Tuesday today.",
        "> \t- - -\n>     <style>\n\nOpen Tuesday today.",
    ]
    for sample in high1_cases:
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert "<style>" in res
            assert "Open Tuesday today." in res

    # HIGH-2: uncollapsed base_containers preserved in _find_md_block_end.
    high2_cases = [
        "1. Outer\n   - Inner\n    <div hidden>Old\nOpen Tuesday today.",
        "1. Outer\n   - Inner\n\t<div hidden>Old\nOpen Tuesday today.",
    ]
    for sample in high2_cases:
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert "Old" not in res
            assert "Open Tuesday today." in res

    high2_ctrl = "1. Outer\n   - Inner\n   2. Sibling"
    _assert_partition(high2_ctrl)
    for mode in ("auto", "full", "article"):
        res = _next_md(high2_ctrl, mode=mode)
        assert "Outer" in res
        assert "Inner" in res
        assert "Sibling" in res

    # Deterministic O(n) scaling check on deeply nested "- " * n with backtick (< 2.2x on doubling).
    for builder in (
        lambda n: "- " * n + "a\n`b`",
        lambda n: "- " * n + "a" + "- " * n + "\n`b`",
    ):
        ops_250, ops_500, ops_1000 = (_trace_tokenize(builder(n)) for n in (250, 500, 1000))
        assert ops_250 > 0
        assert ops_500 / ops_250 < 2.2
        assert ops_1000 / ops_500 < 2.2

    # MEDIUM-1: _MD_PARA_INTERRUPT_LIST_RE on full match inside _find_md_block_end.
    med1 = "- Outer\n  2. First\n\n      <style>\n\nOpen Tuesday."
    _assert_partition(med1)
    for mode in ("auto", "full", "article"):
        res = _next_md(med1, mode=mode)
        assert "<style>" in res
        assert "Open Tuesday." in res

    med1_ctrl = "1. First\n2. <span hidden>Old\n3. Open Tuesday today."
    _assert_partition(med1_ctrl)
    for mode in ("auto", "full", "article"):
        res = _next_md(med1_ctrl, mode=mode)
        assert "Old" not in res
        assert "3. Open Tuesday today." in res


def test_round35_regressions() -> None:
    import sys

    import tls_extract.extractors as ext_mod
    import tls_extract.extractors.html as html_mod
    from tls_extract.extractors.html import _tokenize_md_html, _tokenize_md_html_full

    traced_files = {ext_mod.__file__, html_mod.__file__}

    def _trace_tokenize(sample: str) -> int:
        count = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal count
            if event == "line" and frame.f_code.co_filename in traced_files:  # type: ignore[attr-defined]
                count += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            _tokenize_md_html_full(sample)
        finally:
            sys.settrace(old_trace)
        return count

    def _assert_partition(sample: str) -> None:
        toks = _tokenize_md_html(sample)
        prev = 0
        for _kind, start, end in toks:
            assert start == prev
            assert end > start
            prev = end
        assert prev == len(sample)
        assert "".join(sample[a:b] for _k, a, b in toks) == sample

    def _next_md(md_text: str, *, mode: str = "auto") -> str:
        payload = json.dumps({"props": {"pageProps": {"markdown": md_text}}}).replace("</", "<\\/")
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        )
        return extract_html(html, url="https://example.com/r35", mode=mode).content

    # HIGH-1: O(1)-amortized thematic-break suffix descriptor in _parse_new_containers_ex.
    for builder in (
        lambda n: "- " * n + "a\n`b`",
        lambda n: "- " * n + "a" + "- " * n + "\n`b`",
    ):
        ops_250, ops_500, ops_1000 = (_trace_tokenize(builder(n)) for n in (250, 500, 1000))
        assert ops_250 > 0
        assert ops_500 / ops_250 < 2.2
        assert ops_1000 / ops_500 < 2.2

    # HIGH-2: indented paragraph-interrupting block exiting wide list item becomes indented code.
    high2_cases = [
        "- Outer\n  1.   Inner\n      <div hidden>Old\nOpen Tuesday today.",
        "1.   Inner\n    <div hidden>Old\nOpen Tuesday today.",
        "1.   Inner\n\t<div hidden>Old\nOpen Tuesday today.",
        "- Outer\n  1.   Inner\n\t  <div hidden>Old\nOpen Tuesday today.",
    ]
    for sample in high2_cases:
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert "<div hidden>Old" in res
            assert "Open Tuesday today." in res

    # Controls that MUST stay lazy continuations (never turned into indented code fences).
    high2_lazy_controls = [
        "- Outer\n  1.   Inner\n      just text\nOpen Tuesday today.",
        "> Inner\n    <div hidden>Old\nOpen Tuesday today.",
        "1.   Inner\n    ===\nOpen Tuesday today.",
        "1.   Inner\n    <template>\nOpen Tuesday today.",
        "1.   Inner\n    1. sub\nOpen Tuesday today.",
    ]
    for sample in high2_lazy_controls:
        _assert_partition(sample)
        assert not any(kind == "fence" for kind, _a, _b in _tokenize_md_html(sample))
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert "<div hidden>Old" not in res
            assert "<template>" not in res
            if "<div hidden>" not in sample and "<template>" not in sample:
                assert "Open Tuesday today." in res

    # HIGH-3: leading-zero '1' (1..9 digits) interrupts paragraph; 10-digit and '02.' do not.
    for sample in (
        "Intro\n01. <div hidden>Old\nOpen Tuesday today.",
        "Intro\n001) <div hidden>Old\nOpen Tuesday today.",
        "Intro\n000000001. <div hidden>Old\nOpen Tuesday today.",
    ):
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert "Intro" in res
            assert "Old" not in res
            assert "Open Tuesday today." in res

    for sample in (
        "Intro\n0000000001. <div hidden>Old\nOpen Tuesday today.",
        "Intro\n02. <div hidden>Old\nOpen Tuesday today.",
    ):
        _assert_partition(sample)
        toks = _tokenize_md_html(sample)
        assert not any(kind == "fence" for kind, _a, _b in toks)

    # MEDIUM-1: terminate empty list items on blank line (CommonMark §5.2 Rule 3).
    med1_cases = [
        "Intro\n\n1.\n\n    <style>\n    p {color:red}\n    </style>\n\nOpen Tuesday today.",
        "1.\n   \n    <style>\n\nOpen Tuesday.",
        "> 1.\n>\n>     <style>\n\nOpen Tuesday.",
        "-\n\n    <style>\n\nOpen Tuesday.",
        "- -\n\n      <style>\n\nOpen Tuesday.",
    ]
    for sample in med1_cases:
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert "<style>" in res
            assert "Open Tuesday" in res

    med1_html_ctrl = "1. Item\n\n    <style>\n\nOpen Tuesday."
    _assert_partition(med1_html_ctrl)
    for mode in ("auto", "full", "article"):
        res = _next_md(med1_html_ctrl, mode=mode)
        assert "<style>" not in res
        assert "Open Tuesday." in res

    med1_promote_ctrl = "1.\n   foo\n\n       <style>\n\nOpen Tuesday."
    _assert_partition(med1_promote_ctrl)
    for mode in ("auto", "full", "article"):
        res = _next_md(med1_promote_ctrl, mode=mode)
        assert "foo" in res
        assert "<style>" in res
        assert "Open Tuesday." in res


def test_round36_regressions() -> None:
    import sys

    import tls_extract.extractors as ext_mod
    import tls_extract.extractors.html as html_mod
    from tls_extract.extractors import clean_markdown_text
    from tls_extract.extractors.html import _tokenize_md_html, _tokenize_md_html_full

    traced_files = {ext_mod.__file__, html_mod.__file__}

    def _trace(fn_call: object) -> int:
        count = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal count
            if event == "line" and frame.f_code.co_filename in traced_files:  # type: ignore[attr-defined]
                count += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            fn_call()  # type: ignore[operator]
        finally:
            sys.settrace(old_trace)
        return count

    def _assert_partition(sample: str) -> None:
        toks = _tokenize_md_html(sample)
        prev = 0
        for _kind, start, end in toks:
            assert start == prev
            assert end > start
            prev = end
        assert prev == len(sample)
        assert "".join(sample[a:b] for _k, a, b in toks) == sample

    def _next_md(md_text: str, *, mode: str = "auto") -> str:
        payload = json.dumps({"props": {"pageProps": {"markdown": md_text}}}).replace("</", "<\\/")
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        )
        return extract_html(html, url="https://example.com/r36", mode=mode).content

    # HIGH-1: O(n) scaling on repeated blockquote blank lines and lazy continuation lines.
    for builder in (
        lambda n: "> " + "- " * n + "x\n" + ">\n" * n + "```\ntext\n```",
        lambda n: "> " + "- " * n + "x\n" + ">   \n" * n + "```\ntext\n```",
        lambda n: "> " + "- " * n + "> x\n" + ">\n" * n + "```\ntext\n```",
        lambda n: "> " * n + "x\n" + "    lazy\n" * n + "```\ntext\n```",
    ):
        for fn in (_tokenize_md_html_full, clean_markdown_text):
            ops_250, ops_500, ops_1000 = (_trace(lambda n=n, b=builder, f=fn: f(b(n))) for n in (250, 500, 1000))
            assert ops_250 > 0
            assert ops_500 / ops_250 < 2.2
            assert ops_1000 / ops_500 < 2.2

    # HIGH-2 Case A: single unmatched bq (even with following lists) stays lazy continuation.
    case_a = [
        "> - Schedule for Monday.\n    <div hidden>Old</div>\n\nOpen Tuesday today.",
        "> 1.   Schedule for Monday.\n    <div hidden>Old</div>\n\nOpen Tuesday today.",
        "> - - Schedule for Monday.\n    <div hidden>Old</div>\n\nOpen Tuesday today.",
        "- > - Schedule for Monday.\n      <div hidden>Old</div>\n\nOpen Tuesday today.",
        "> - Schedule for Monday.\n\t<div hidden>Old</div>\n\nOpen Tuesday today.",
        "> Schedule for Monday.\n    <div hidden>Old</div>\n\nOpen Tuesday today.",
    ]
    for sample in case_a:
        _assert_partition(sample)
        assert not any(kind == "fence" for kind, _a, _b in _tokenize_md_html(sample))
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert "Old" not in res
            assert "<div hidden>" not in res
            assert "Open Tuesday today." in res

    # HIGH-2 Case B: two unmatched bqs or wide list -> indented code block preserved.
    case_b = [
        "> > Schedule for Monday.\n    <div hidden>Old</div>\n\nOpen Tuesday today.",
        "> > Schedule for Monday.\n\t<div hidden>Old</div>\n\nOpen Tuesday today.",
        "> > - Schedule for Monday.\n    <div hidden>Old</div>\n\nOpen Tuesday today.",
        "> - > Schedule for Monday.\n    <div hidden>Old</div>\n\nOpen Tuesday today.",
        "- > > Schedule for Monday.\n      <div hidden>Old</div>\n\nOpen Tuesday today.",
        "1.   Schedule for Monday.\n    <div hidden>Old</div>\n\nOpen Tuesday today.",
    ]
    for sample in case_b:
        _assert_partition(sample)
        assert any(kind == "fence" for kind, _a, _b in _tokenize_md_html(sample))
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert "<div hidden>Old</div>" in res
            assert "Open Tuesday today." in res

    # Plain-text control: stays lazy even in "> > ".
    plain_ctrl = "> > Schedule for Monday.\n    plain text\n\nOpen Tuesday today."
    _assert_partition(plain_ctrl)
    assert not any(kind == "fence" for kind, _a, _b in _tokenize_md_html(plain_ctrl))
    for mode in ("auto", "full", "article"):
        res = _next_md(plain_ctrl, mode=mode)
        assert "plain text" in res
        assert "Open Tuesday today." in res


def test_round37_regressions() -> None:
    import sys

    import tls_extract.extractors as ext_mod
    import tls_extract.extractors.html as html_mod
    from tls_extract.extractors import _iter_markdown_segments, clean_markdown_text
    from tls_extract.extractors.html import _tokenize_md_html, _tokenize_md_html_full

    traced_files = {ext_mod.__file__, html_mod.__file__}

    def _trace(fn_call: object) -> int:
        count = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal count
            if event == "line" and frame.f_code.co_filename in traced_files:  # type: ignore[attr-defined]
                count += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            fn_call()  # type: ignore[operator]
        finally:
            sys.settrace(old_trace)
        return count

    def _assert_partition(sample: str) -> None:
        toks = _tokenize_md_html(sample)
        prev = 0
        for _kind, start, end in toks:
            assert start == prev
            assert end > start
            prev = end
        assert prev == len(sample)
        assert "".join(sample[a:b] for _k, a, b in toks) == sample

    def _next_md(md_text: str, *, mode: str = "auto") -> str:
        payload = json.dumps({"props": {"pageProps": {"markdown": md_text}}}).replace("</", "<\\/")
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        )
        return extract_html(html, url="https://example.com/r37", mode=mode).content

    # HIGH-1: active blockquote continuation after >= 4 spaces/tabs.
    high1_cases = [
        "> Schedule for Monday.\n    > ~~~html\n    > <div hidden>Old</div>\n    > ~~~\n\nOpen Tuesday today.",
        "> Schedule for Monday.\n\t> ~~~html\n\t> <div hidden>Old</div>\n\t> ~~~\n\nOpen Tuesday today.",
        "> > Schedule for Monday.\n    > > ~~~html\n    > > <div hidden>Old</div>\n    > > ~~~\n\nOpen Tuesday today.",
        "> 1.   Schedule for Monday.\n    >     <div hidden>Old</div>\n\nOpen Tuesday today.",
        "> Schedule for Monday.\n> ~~~html\n> <div hidden>Old</div>\n> ~~~\n\nOpen Tuesday today.",
    ]
    for sample in high1_cases:
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert "<div hidden>Old</div>" in res
            assert "Open Tuesday today." in res
        if "~~~html" in sample:
            assert clean_markdown_text(sample) == sample

    # Control: blank line ends blockquote, so indented '> ~~~html' is indented code (not bq).
    high1_blank_ctrl = "> Schedule.\n\n    > ~~~html\n    > <div hidden>Old</div>\n    > ~~~\n\nOpen Tuesday today."
    _assert_partition(high1_blank_ctrl)
    for mode in ("auto", "full", "article"):
        res = _next_md(high1_blank_ctrl, mode=mode)
        assert "> <div hidden>Old</div>" in res
        assert "Open Tuesday today." in res

    # HIGH-2: '===' / '--' outside matched container must NOT terminate lazy continuation.
    high2_a = [
        "> > Schedule for Monday.\n===\n    <div hidden>Old</div>\n\nOpen Tuesday today.",
        "> > Schedule for Monday.\n--\n    <div hidden>Old</div>\n\nOpen Tuesday today.",
        "> > Schedule for Monday.\n> ===\n    <div hidden>Old</div>\n\nOpen Tuesday today.",
    ]
    for sample in high2_a:
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert "<div hidden>Old</div>" in res
            assert "Open Tuesday today." in res

    high2_b = [
        "> Schedule for Monday.\n===\n>     <div hidden>Old</div>\n\nOpen Tuesday today.",
        "> Schedule for Monday.\n--\n>     <div hidden>Old</div>\n\nOpen Tuesday today.",
    ]
    for sample in high2_b:
        _assert_partition(sample)
        assert not any(kind == "fence" for kind, _a, _b in _tokenize_md_html(sample))
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert "Old" not in res
            assert "<div hidden>" not in res
            assert "Open Tuesday today." in res

    # Controls: real setext underline inside matched container and thematic break '---' still end paragraph.
    for sample in (
        "> Schedule for Monday.\n> ===\n>     <div hidden>Old</div>\n\nOpen Tuesday today.",
        "> Schedule for Monday.\n---\n>     <div hidden>Old</div>\n\nOpen Tuesday today.",
    ):
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert "<div hidden>Old</div>" in res
            assert "Open Tuesday today." in res

    # O(N) deterministic scaling on repeated '===' lines inside blockquote/list.
    setext_builder = lambda n: "> " + "- " * n + "x\n" + "===\n" * n + "```\ntext\n```"
    for fn in (_tokenize_md_html_full, clean_markdown_text):
        ops_250, ops_500, ops_1000 = (_trace(lambda n=n, f=fn: f(setext_builder(n))) for n in (250, 500, 1000))
        assert ops_250 > 0
        assert ops_500 / ops_250 < 2.2
        assert ops_1000 / ops_500 < 2.2

    # MEDIUM-1: dynamic code-fence length in Stage 2 markdownify.
    md_nested_3 = (
        '<html><body><pre><code class="language-markdown">intro\n```python\nprint(123)\n```\n'
        "# Inside example\nmore code</code></pre><p>Following paragraph.</p></body></html>"
    )
    for mode in ("full", "auto"):
        doc = extract_html(md_nested_3, url="https://example.com/r37-m1", mode=mode)
        assert "````markdown\n" in doc.content
        segs = _iter_markdown_segments(doc.content)
        fences = [chunk for kind, chunk in segs if kind == "fence"]
        prose = "".join(chunk for kind, chunk in segs if kind == "prose")
        assert len(fences) == 1
        assert "# Inside example" in fences[0]
        assert "# Inside example" not in prose
        assert "Following paragraph." in prose

    md_nested_4 = (
        '<html><body><pre><code class="language-markdown">````md\ninner\n````</code></pre>'
        "<p>After 4.</p></body></html>"
    )
    doc4 = extract_html(md_nested_4, url="https://example.com/r37-m1-4", mode="full")
    assert "`````markdown\n" in doc4.content
    segs4 = _iter_markdown_segments(doc4.content)
    assert sum(1 for kind, _ in segs4 if kind == "fence") == 1
    assert "After 4." in "".join(chunk for kind, chunk in segs4 if kind == "prose")

    md_bt_lang = (
        '<html><body><pre><code data-language="foo`bar">x = 1\n~~~nested\n~~~</code></pre>'
        "<p>After tilde.</p></body></html>"
    )
    doc_tilde = extract_html(md_bt_lang, url="https://example.com/r37-m1-tilde", mode="full")
    assert "~~~~foo`bar\n" in doc_tilde.content
    segs_tilde = _iter_markdown_segments(doc_tilde.content)
    assert sum(1 for kind, _ in segs_tilde if kind == "fence") == 1
    assert "After tilde." in "".join(chunk for kind, chunk in segs_tilde if kind == "prose")


def test_round38_regressions() -> None:
    from tls_extract.extractors import _iter_markdown_segments
    from tls_extract.extractors.html import _tokenize_md_html

    def _assert_partition(sample: str) -> None:
        toks = _tokenize_md_html(sample)
        prev = 0
        for _kind, start, end in toks:
            assert start == prev
            assert end > start
            prev = end
        assert prev == len(sample)
        assert "".join(sample[a:b] for _k, a, b in toks) == sample

    def _next_md(md_text: str, *, mode: str = "auto") -> str:
        payload = json.dumps({"props": {"pageProps": {"markdown": md_text}}}).replace("</", "<\\/")
        html = (
            "<html><body><div id='__next'></div>"
            f'<script id="__NEXT_DATA__" type="application/json">{payload}</script>'
            "</body></html>"
        )
        return extract_html(html, url="https://example.com/r38", mode=mode).content

    # HIGH-1: all list markers exiting a blockquote terminate the blockquote.
    h1_fence = "> Schedule for Monday.\n2. ~~~html\n   <div hidden>Old</div>\n   ~~~\n\nOpen Tuesday today."
    _assert_partition(h1_fence)
    for mode in ("auto", "full", "article"):
        res = _next_md(h1_fence, mode=mode)
        assert "<div hidden>Old</div>" in res
        assert "Open Tuesday today." in res

    h1_dash = "> > Schedule for Monday.\n-\n    <div hidden>Old</div>\n\nOpen Tuesday today."
    _assert_partition(h1_dash)
    assert not any(kind == "fence" for kind, _a, _b in _tokenize_md_html(h1_dash))
    for mode in ("auto", "full", "article"):
        res = _next_md(h1_dash, mode=mode)
        assert "Old" not in res
        assert "<div hidden>" not in res
        assert "Open Tuesday today." in res

    for marker in ("*", "+", "1."):
        sample = f"> Schedule.\n{marker}\n\n    <div hidden>Old</div>\n\nOpen Tuesday."
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert "<div hidden>Old</div>" in res
            assert "Open Tuesday." in res

    # Controls: same-container 2. does not interrupt paragraph; ===/-- outside container remain lazy.
    for sample in (
        "Intro\n2. <div hidden>Old</div>\nOpen Tuesday.",
        "> Schedule.\n> 2. <div hidden>Old</div>\nOpen Tuesday.",
    ):
        _assert_partition(sample)
        assert not any(kind == "fence" for kind, _a, _b in _tokenize_md_html(sample))

    for sample in (
        "> > Schedule for Monday.\n===\n    <div hidden>Old</div>\n\nOpen Tuesday today.",
        "> > Schedule for Monday.\n--\n    <div hidden>Old</div>\n\nOpen Tuesday today.",
    ):
        _assert_partition(sample)
        for mode in ("auto", "full", "article"):
            res = _next_md(sample, mode=mode)
            assert "<div hidden>Old</div>" in res
            assert "Open Tuesday today." in res

    # MEDIUM-1: invisible / zero-width / non-printable chars inside code blocks in Stage 1 & Stage 2.
    for ch in ("\u200b", "\ufeff", "\u00ad", "\u200c", "\x07"):
        page = (
            "<html><body><article>"
            "<p>Lead paragraph explaining the code example in detail.</p>"
            f'<pre><code data-language="markdown">intro\n``{ch}`\n# Inside example\nmore code</code></pre>'
            "<p>Following paragraph with words.</p>"
            "</article></body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(page, url="https://example.com/r38-m1", mode=mode)
            assert "````" in doc.content
            segs = _iter_markdown_segments(doc.content)
            fences = [chunk for kind, chunk in segs if kind == "fence"]
            prose = "".join(chunk for kind, chunk in segs if kind == "prose")
            assert len(fences) == 1
            assert "# Inside example" in fences[0]
            assert "# Inside example" not in prose
            assert "Following paragraph" in prose

    # MEDIUM-2: space separating fence and language info string when first char matches fence char.
    for lang in ("~foo`bar", "\u200b~foo`bar", "~~foo`bar"):
        page = (
            f'<html><body><pre><code data-language="{lang}">intro\n~~~\n# Inside example\nmore code</code></pre>'
            "<p>Following paragraph.</p></body></html>"
        )
        expected_lang = lang.lstrip("\u200b")
        for mode in ("full", "auto"):
            doc = extract_html(page, url="https://example.com/r38-m2", mode=mode)
            assert f"~~~~ {expected_lang}" in doc.content
            segs = _iter_markdown_segments(doc.content)
            fences = [chunk for kind, chunk in segs if kind == "fence"]
            prose = "".join(chunk for kind, chunk in segs if kind == "prose")
            assert len(fences) == 1
            assert "# Inside example" in fences[0]
            assert "# Inside example" not in prose
            assert "Following paragraph." in prose


def test_round39_regressions() -> None:
    from tls_extract.extractors import _iter_markdown_segments
    from tls_extract.extractors.html import _sanitize_markdown_links

    # MEDIUM-1: preserve significant Unicode whitespace (U+00A0, U+202F, U+3000) in code blocks.
    for ws, expected in (
        ("&nbsp;&nbsp;&nbsp;&nbsp;return&nbsp;42", "\xa0\xa0\xa0\xa0return\xa042"),
        ("\u202f\u202freturn\u202f42", "\u202f\u202freturn\u202f42"),
        ("\u3000return\u300042", "\u3000return\u300042"),
    ):
        page = (
            "<html><body><article>"
            "<p>Lead paragraph explaining the Python snippet in detail.</p>"
            f"<pre><code>def foo():\n{ws}</code></pre>"
            "<p>Tail paragraph.</p>"
            "</article></body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(page, url="https://example.com/r39-m1", mode=mode)
            assert "return42" not in doc.content
            assert expected in doc.content

    # MEDIUM-2: shield <pre>/<code> from trafilatura double HTML-entity decoding.
    for entity in ("&amp;#8203;", "&amp;shy;", "&amp;zwnj;"):
        expected_entity = entity.replace("&amp;", "&")
        page = (
            "<html><body><article>"
            "<p>Lead paragraph explaining the code example in detail for article extraction.</p>"
            f"<pre><code>intro\n``{entity}`\n# Inside example\nmore code</code></pre>"
            "<p>Following paragraph with enough words for trafilatura to keep it.</p>"
            "</article></body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(page, url="https://example.com/r39-m2", mode=mode)
            segs = _iter_markdown_segments(doc.content)
            fences = [chunk for kind, chunk in segs if kind == "fence"]
            prose = "".join(chunk for kind, chunk in segs if kind == "prose")
            assert len(fences) == 1
            assert "# Inside example" in fences[0]
            assert expected_entity in fences[0]
            assert "# Inside example" not in prose
            assert "Following paragraph" in prose

    amp_ctrl = (
        "<html><body><article>"
        "<p>Lead paragraph explaining the code example in detail for article extraction.</p>"
        "<pre><code>x = a &amp; b\ny = c &amp;&amp; d</code></pre>"
        "<p>Following paragraph with enough words for trafilatura to keep it.</p>"
        "</article></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(amp_ctrl, url="https://example.com/r39-m2-ctrl", mode=mode)
        assert "x = a & b" in doc.content
        assert "y = c && d" in doc.content

    # MEDIUM-3: _sanitize_markdown_links skips fenced, indented, and inline code spans.
    m3_page = (
        "<html><body><article>"
        '<p>See <a href="docs/guide">guide</a>, <a href="docs/api"><code>api</code></a>, '
        '<a href="javascript:alert(1)"><code>bad</code></a>, and inline <code>handlers[i](arg)</code>.</p>'
        '<pre><code class="language-python">def dispatch(i, arg):\n    return handlers[i](arg)</code></pre>'
        "<p>Following paragraph with enough words for trafilatura to keep it.</p>"
        "</article></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(m3_page, url="https://example.org/a/b", mode=mode)
        assert "return handlers[i](arg)" in doc.content
        assert "`handlers[i](arg)`" in doc.content
        assert "https://example.org/a/arg" not in doc.content
        assert "[guide](https://example.org/a/docs/guide)" in doc.content
        assert "[`api`](https://example.org/a/docs/api)" in doc.content
        assert "javascript:" not in doc.content

    direct_md = (
        "See [guide](docs/guide), [`foo`](docs/api), [`bad`](javascript:alert(1)), "
        "and `handlers[i](arg)`.\n\n"
        "```python\nreturn handlers[i](arg)\n```\n\n"
        "    return handlers[i](arg)\n"
    )
    sanitized = _sanitize_markdown_links(direct_md, "https://example.org/a/b")
    assert "[guide](https://example.org/a/docs/guide)" in sanitized
    assert "[`foo`](https://example.org/a/docs/api)" in sanitized
    assert "`bad`" in sanitized
    assert "javascript:" not in sanitized
    assert "`handlers[i](arg)`" in sanitized
    assert sanitized.count("return handlers[i](arg)") == 2
    assert "https://example.org/a/arg" not in sanitized

    # Fast/linear behavior on pathological '[' run.
    assert _sanitize_markdown_links("[" * 4000, "https://example.org/a/b") == "[" * 4000


def test_stage3_rejects_non_rfc8259_json_constants() -> None:
    ld_nan = (
        '{"@context":"https://schema.org","@type":"Article","headline":"Bad JSON",'
        '"score":NaN,"articleBody":"Should not be rescued because NaN is invalid RFC 8259 JSON."}'
    )
    nuxt_inf = (
        'window.__NUXT__={"ratio":Infinity,"neg":-Infinity,'
        '"content":"Should not be rescued because Infinity is invalid RFC 8259 JSON."};'
    )
    html = (
        "<html><body><div id='root'></div>"
        f'<script type="application/ld+json">{ld_nan}</script>'
        f"<script>{nuxt_inf}</script>"
        "</body></html>"
    )
    doc = extract_html(html, url="https://badjson.example.com", mode="auto", enable_spa_rescue=True)
    assert "Should not be rescued" not in doc.content
    assert doc.extraction_method != "spa_rescue"


def test_stage3_hostile_deeply_nested_and_wide_json_dos_protection() -> None:
    # Depth 2000 exceeds Python's recursion limit; must not raise RecursionError.
    ultra_deep = '{"a":' * 2000 + '"boom"' + "}" * 2000
    # Depth 22 inside pageProps parses safely but stops strictly at traversal depth 16.
    moderately_deep = (
        '{"props":{"pageProps":' + '{"a":' * 22 + '"too_deep_secret_payload_string_here"' + "}" * 22 + "}}"
    )
    # Wide object with 10,000 entries must stop cleanly at max visited nodes.
    wide_obj = {"props": {"pageProps": {f"k{i}": f"Meaningful text entry number {i} for test" for i in range(10000)}}}

    html = (
        "<html><body><div id='__next'></div>"
        f'<script type="application/ld+json">{ultra_deep}</script>'
        f'<script id="__NEXT_DATA__" type="application/json">{moderately_deep}</script>'
        f'<script id="__NUXT_DATA__" type="application/json">{json.dumps(wide_obj)}</script>'
        "</body></html>"
    )
    doc = extract_html(html, url="https://hostile.example.com", mode="auto")
    assert "too_deep_secret_payload_string_here" not in doc.content
    assert isinstance(doc.content, str)


# ---------------------------------------------------------------------------
# Raw mode
# ---------------------------------------------------------------------------


def test_mode_raw_preserves_markup_and_sanitizes_data_uri_and_controls() -> None:
    raw_html = (
        "<html><head><title>Raw Doc</title></head><body>"
        "<nav>Keep raw nav</nav>"
        "<p>Hello\x00world</p>"
        '<img alt="Raw pic" src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==">'
        "</body></html>"
    )
    doc = extract_html(raw_html, url="https://example.com/raw", mode="raw")
    assert doc.extraction_method == "raw"
    assert doc.title == "Raw Doc"
    assert "<nav>Keep raw nav</nav>" in doc.content
    assert "\x00" not in doc.content
    assert "data:image/" not in doc.content
    assert "[IMAGE: Raw pic]" in doc.content


# ---------------------------------------------------------------------------
# Round 40 regressions (Stage 1 DOM code shield & single-pass restoration)
# ---------------------------------------------------------------------------


def test_round40_regressions() -> None:
    import ast
    import sys

    import lxml.html

    from tls_extract.extractors import _iter_markdown_segments
    from tls_extract.extractors.html import _has_rich_code_or_table_blocks

    filler_intro = (
        "This is a comprehensive technical article explaining how HTML code blocks, "
        "inline code spans, HTML entities, blank lines, and tables are preserved during "
        "automated extraction into clean Markdown output for downstream tooling."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and ensures that no "
        "closing code fence swallows subsequent prose into the block."
    )

    # MEDIUM-1a: literal escaped HTML entities in both <pre><code> and inline <code>.
    entity_html = (
        "<html><head><title>Entities</title></head><body><article>"
        f"<h1>Entities</h1><p>{filler_intro}</p>"
        "<p>Inline literals: <code>left&amp;nbsp;right</code>, "
        "<code>left&amp;#10;right</code>, <code>left&amp;#13;right</code>, "
        "and <code>left&amp;#8203;right</code> must stay verbatim.</p>"
        "<pre><code>left&amp;nbsp;right\nleft&amp;#10;right\n"
        "left&amp;#13;right\nleft&amp;#8203;right</code></pre>"
        f"<p>{filler_outro}</p>"
        "</article></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(entity_html, url="https://example.org/a/page", mode=mode)
        segs = list(_iter_markdown_segments(doc.content))
        fences = [body for kind, body in segs if kind == "fence"]
        prose = "\n".join(body for kind, body in segs if kind == "prose")
        assert len(fences) == 1, f"{mode}: expected 1 fence, got {fences!r}"
        for expected in ("left&nbsp;right", "left&#10;right", "left&#13;right", "left&#8203;right"):
            assert expected in fences[0], f"{mode}: missing {expected!r} in fence {fences[0]!r}"
            assert expected in prose, f"{mode}: missing {expected!r} in prose {prose!r}"
        assert "Following paragraph" in prose

    # MEDIUM-1b: U+2424 and U+200B adjacent to backticks must not break fence/span sizing.
    backtick_html = (
        "<html><head><title>Backticks</title></head><body><article>"
        f"<h1>Backticks</h1><p>{filler_intro}</p>"
        "<p>Inline spans <code>``\u2424`</code> and <code>``\u200b`</code> stay closed.</p>"
        "<pre><code>intro\n``\u2424`\n``\u200b`\n# Inside example\n"
        "return handlers[i](arg)</code></pre>"
        f"<p>{filler_outro}</p>"
        "</article></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(backtick_html, url="https://example.org/a/page", mode=mode)
        segs = list(_iter_markdown_segments(doc.content))
        fences = [body for kind, body in segs if kind == "fence"]
        prose = "\n".join(body for kind, body in segs if kind == "prose")
        assert len(fences) == 1, f"{mode}: expected 1 fence, got {fences!r}"
        assert "# Inside example" in fences[0]
        assert "# Inside example" not in prose
        assert "handlers[i](arg)" in fences[0]
        assert "https://example.org/a/arg" not in doc.content
        assert "Following paragraph" in prose

    # MEDIUM-2: internal blank lines preserved in <pre><code> and <blockquote><pre class="language-python">.
    def _extract_python_assignment_value(fence_md: str) -> str:
        import textwrap

        lines = fence_md.splitlines()
        code_body = textwrap.dedent("\n".join(lines[1:-1]))
        tree = ast.parse(code_body)
        assign = tree.body[0]
        assert isinstance(assign, ast.Assign)
        assert isinstance(assign.value, ast.Constant)
        assert isinstance(assign.value.value, str)
        return assign.value.value

    blank_pre_html = (
        "<html><head><title>Blank Lines</title></head><body><article>"
        f"<h1>Blank Lines</h1><p>{filler_intro}</p>"
        '<pre><code>message = """first\n\nsecond"""\nprint(message)</code></pre>'
        f"<p>{filler_outro}</p>"
        "</article></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(blank_pre_html, url="https://example.org/a/page", mode=mode)
        fences = [body for kind, body in _iter_markdown_segments(doc.content) if kind == "fence"]
        assert len(fences) == 1, f"{mode}: expected 1 fence, got {doc.content!r}"
        assert _extract_python_assignment_value(fences[0]) == "first\n\nsecond"

    blank_bq_html = (
        "<html><head><title>Blockquote Blank Lines</title></head><body><article>"
        f"<h1>Blockquote Blank Lines</h1><p>{filler_intro}</p>"
        '<blockquote><pre class="language-python">'
        'message = """first\n\nsecond"""\nprint(message)'
        "</pre></blockquote>"
        f"<p>{filler_outro}</p>"
        "</article></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(blank_bq_html, url="https://example.org/a/page", mode=mode)
        stripped_bq = "\n".join(
            ln[2:] if ln.startswith("> ") else ("" if ln == ">" else ln) for ln in doc.content.splitlines()
        )
        fences = [body for kind, body in _iter_markdown_segments(stripped_bq) if kind == "fence"]
        assert len(fences) == 1, f"{mode}: expected 1 fence in blockquote, got {doc.content!r}"
        assert fences[0].splitlines()[0].startswith("```python"), f"{mode}: {fences[0]!r}"
        assert _extract_python_assignment_value(fences[0]) == "first\n\nsecond"
        for ln in doc.content.splitlines():
            if ln.lstrip() == ">":
                assert ln == ">", f"{mode}: trailing whitespace on empty quote line: {ln!r}"

    # MEDIUM-3: <pre class="language-python"> without nested <code>.
    bare_pre_html = (
        "<html><head><title>Bare Pre</title></head><body><article>"
        f"<h1>Bare Pre</h1><p>{filler_intro}</p>"
        '<pre class="language-python">def dispatch(i, arg):\n'
        "&nbsp;&nbsp;&nbsp;&nbsp;return handlers[i](arg)\n"
        "# Inside example</pre>"
        f"<p>{filler_outro}</p>"
        "</article></body></html>"
    )
    assert _has_rich_code_or_table_blocks(lxml.html.fromstring(bare_pre_html)) is True
    for mode in ("auto", "full", "article"):
        doc = extract_html(bare_pre_html, url="https://example.org/a/page", mode=mode)
        segs = list(_iter_markdown_segments(doc.content))
        fences = [body for kind, body in segs if kind == "fence"]
        prose = "\n".join(body for kind, body in segs if kind == "prose")
        assert len(fences) == 1, f"{mode}: expected 1 fence, got {doc.content!r}"
        assert fences[0].splitlines()[0].startswith("```python"), f"{mode}: {fences[0]!r}"
        assert "\xa0\xa0\xa0\xa0return handlers[i](arg)" in fences[0]
        assert "# Inside example" in fences[0]
        assert "# Inside example" not in prose
        assert "https://example.org/a/arg" not in doc.content

    # Extra edge cases: <pre><code> in <td>, <code> inside <a> (safe & javascript:), <br>+<span>+<comment>.
    edge_html = (
        "<html><head><title>Edges</title></head><body><article>"
        f"<h1>Edges</h1><p>{filler_intro}</p>"
        '<table><tr><th>Col</th><th>Snippet</th></tr>'
        '<tr><td>Cell</td><td><pre><code>left&amp;nbsp;cell\nsecond&amp;#10;line</code></pre></td></tr>'
        "</table>"
        '<p>Consult the <a href="docs/ent"><code>left&amp;nbsp;right</code></a> specification '
        'and never execute <a href="javascript:alert(1)"><code>bad&amp;nbsp;x</code></a> calls '
        "when handling untrusted markup in production pipelines.</p>"
        '<pre class="language-text"><span>line1</span><br><!-- ignored -->'
        "<span>line2</span>tail</pre>"
        f"<p>{filler_outro}</p>"
        "</article></body></html>"
    )
    doc_edge = extract_html(edge_html, url="https://example.org/a/page", mode="article")
    assert doc_edge.extraction_method == "trafilatura"
    assert "left&nbsp;cell second&#10;line" in doc_edge.content
    assert "[`left&nbsp;right`](https://example.org/a/docs/ent)" in doc_edge.content
    assert "`bad&nbsp;x`" in doc_edge.content
    assert "javascript:" not in doc_edge.content
    assert "line1\nline2tail" in doc_edge.content
    assert "ignored" not in doc_edge.content

    # Glued opening fences in list items (plain & blockquoted)
    # and inline <code> wrapping <a>.
    list_pre_html = (
        "<html><head><title>List Pre</title></head><body><article>"
        f"<h1>List Pre</h1><p>{filler_intro}</p>"
        "<ul><li>First item with code:<pre><code>x = 1\n\ny = 2</code></pre></li>"
        "<li>Second item with enough words.</li></ul>"
        f"<p>{filler_outro}</p>"
        "</article></body></html>"
    )
    for mode in ("auto", "full", "article"):
        import textwrap

        doc = extract_html(list_pre_html, url="https://example.org/a/page", mode=mode)
        fences = [body for kind, body in _iter_markdown_segments(doc.content) if kind == "fence"]
        assert len(fences) == 1, f"{mode}: expected 1 fence for list pre, got {doc.content!r}"
        assert textwrap.dedent("\n".join(fences[0].splitlines()[1:-1])) == "x = 1\n\ny = 2"
        assert "\n  ```\n" in doc.content and "\n```\n" not in doc.content, f"{mode}: {doc.content!r}"

    bq_list_pre_html = (
        "<html><head><title>Quoted List Pre</title></head><body><article>"
        f"<h1>Quoted List Pre</h1><p>{filler_intro}</p>"
        '<blockquote><ul><li>Quoted item:<pre class="language-python">'
        'message = """first\n\nsecond"""\nprint(message)</pre></li></ul></blockquote>'
        f"<p>{filler_outro}</p>"
        "</article></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(bq_list_pre_html, url="https://example.org/a/page", mode=mode)
        stripped_bq = "\n".join(
            ln[2:] if ln.startswith("> ") else ("" if ln == ">" else ln) for ln in doc.content.splitlines()
        )
        fences = [body for kind, body in _iter_markdown_segments(stripped_bq) if kind == "fence"]
        assert len(fences) == 1, f"{mode}: expected 1 fence in quoted list, got {doc.content!r}"
        assert _extract_python_assignment_value(fences[0]) == "first\n\nsecond"
        assert "\n>   ```python\n" in doc.content, f"{mode}: {doc.content!r}"

    code_wrap_a_html = (
        "<html><head><title>Code Wrap Anchor</title></head><body><article>"
        f"<h1>Code Wrap Anchor</h1><p>{filler_intro}</p>"
        '<p>Check <code><a href="docs/api">left&amp;nbsp;right</a></code> in detail '
        "when verifying how entity escaping behaves inside nested inline elements.</p>"
        f"<p>{filler_outro}</p>"
        "</article></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(code_wrap_a_html, url="https://example.org/a/page", mode=mode)
        assert "left&nbsp;right" in doc.content, f"{mode}: {doc.content!r}"
        assert "\xa0" not in doc.content, f"{mode}: {doc.content!r}"

    # Deterministic O(N) scaling check across many <pre> and inline <code> elements.
    from tls_extract.extractors import _strip_invisible_chars
    from tls_extract.extractors.html import _restore_shielded_code, _shield_code_in_dom

    tracked_files = {
        _shield_code_in_dom.__code__.co_filename,
        _restore_shielded_code.__code__.co_filename,
        _strip_invisible_chars.__code__.co_filename,
    }

    def _measure_shield_restore(count: int) -> int:
        blocks = "".join(
            f'<pre class="language-python"><code>x_{i} = "left&amp;nbsp;{i}"\n\nprint(x_{i})</code></pre>'
            f"<p>Inline <code>a&amp;nbsp;{i}</code> prose segment {i}.</p>"
            for i in range(count)
        )
        doc_html = f"<html><body><article>{blocks}</article></body></html>"
        dom = lxml.html.fromstring(doc_html)

        lines = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_files:  # type: ignore[attr-defined]
                lines += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            nonce, pre_items, inline_items = _shield_code_in_dom(dom)
            md_parts = [
                f"```\n{nonce}PA{i}X\n{nonce}PB{i}X\n```\n`{nonce}I{i}X`" for i in range(count)
            ]
            restored = _restore_shielded_code("\n".join(md_parts), nonce, pre_items, inline_items)
        finally:
            sys.settrace(old_trace)
        assert nonce not in restored
        assert len(pre_items) == count
        assert len(inline_items) == count
        return lines

    c50 = _measure_shield_restore(50)
    c100 = _measure_shield_restore(100)
    c200 = _measure_shield_restore(200)
    assert c50 > 0
    assert c100 < c50 * 2.3, f"superlinear scaling 50->100: {c50} -> {c100}"
    assert c200 < c100 * 2.3, f"superlinear scaling 100->200: {c100} -> {c200}"


# ---------------------------------------------------------------------------
# Round 41 regressions (tables, <br>, linear restore, adjacent <code>, <figure>)
# ---------------------------------------------------------------------------


def test_round41_regressions() -> None:
    import ast
    import itertools
    import sys

    from tls_extract.extractors import _iter_markdown_segments
    from tls_extract.extractors.html import _restore_shielded_code

    filler_intro = (
        "This is a comprehensive technical article explaining how HTML tables, line breaks "
        "inside preformatted blocks, adjacent inline code elements, and figure code listings "
        "behave during extraction into clean Markdown output for downstream LLM agents."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and ensures that no "
        "closing code fence swallows subsequent prose into the block."
    )

    # MEDIUM-3: pipe escaping inside <td>/<th> (inline <code>, plain text, and <pre><code>).
    table_html = (
        "<html><head><title>Table Pipes</title></head><body><article>"
        f"<h1>Table Pipes</h1><p>{filler_intro}</p>"
        "<table><tr><th>Name</th><th>Expr</th><th>Note</th></tr>"
        "<tr><td>Cold</td><td><code>a&amp;|b</code></td><td>Important</td></tr>"
        "<tr><td>Plain</td><td>a | b</td><td>KeptPlain</td></tr>"
        "<tr><td>Block</td><td><pre><code>x | y\nz | w</code></pre></td><td>KeptBlock</td></tr>"
        "</table>"
        f"<p>{filler_outro}</p>"
        "</article></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(table_html, url="https://example.org/a/page", mode=mode)
        assert "a&\\|b" in doc.content, f"{mode}: {doc.content!r}"
        assert "Important" in doc.content, f"{mode}: {doc.content!r}"
        assert "a \\| b" in doc.content, f"{mode}: {doc.content!r}"
        assert "KeptPlain" in doc.content, f"{mode}: {doc.content!r}"
        assert "x \\| y z \\| w" in doc.content, f"{mode}: {doc.content!r}"
        assert "KeptBlock" in doc.content, f"{mode}: {doc.content!r}"

    # MEDIUM-4: <br> inside <pre> preserves valid Python line continuation.
    br_pre_html = (
        "<html><head><title>BR Pre</title></head><body><article>"
        f"<h1>BR Pre</h1><p>{filler_intro}</p>"
        '<pre class="language-python">total = 1 + \\<br>    2</pre>'
        f"<p>{filler_outro}</p>"
        "</article></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(br_pre_html, url="https://example.org/a/page", mode=mode)
        fences = [body for kind, body in _iter_markdown_segments(doc.content) if kind == "fence"]
        assert len(fences) == 1, f"{mode}: {doc.content!r}"
        code_body = "\n".join(fences[0].splitlines()[1:-1])
        tree = ast.parse(code_body)
        assert isinstance(tree.body[0], ast.Assign)
        assert isinstance(tree.body[0].value, ast.BinOp)
        assert isinstance(tree.body[0].value.left, ast.Constant)
        assert isinstance(tree.body[0].value.right, ast.Constant)
        assert (tree.body[0].value.left.value, tree.body[0].value.right.value) == (1, 2)

    # MEDIUM-5: strictly linear _restore_shielded_code with huge backtick runs next to inline token.
    tracked_files = {_restore_shielded_code.__code__.co_filename}

    def _measure_backtick_restore(n: int) -> int:
        nonce = "TC0123456789ABCDEF"
        pre_items = [("`" * n, "")]
        inline_items = ["left&nbsp;right"]
        # First verify full pre+inline table row restoration and line-count scaling.
        md = f"| ``` {nonce}PA0X {nonce}PB0X ``` | `{nonce}I0X` |"
        restored = _restore_shielded_code(md, nonce, pre_items, inline_items)
        assert "`left&nbsp;right`" in restored
        assert ("`" * (n + 1)) in restored

        # Measure raw inline scan directly with n raw backticks before the inline token.
        bt_line = f"| {'`' * n} | `{nonce}I0X` |"
        lines = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_files:  # type: ignore[attr-defined]
                lines += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            out = _restore_shielded_code(bt_line, nonce, [], inline_items)
        finally:
            sys.settrace(old_trace)
        assert "`left&nbsp;right`" in out
        return lines

    # Also test real HTML extraction with 4000 backticks in <pre> next to inline <code>.
    big_bt_html = (
        "<html><head><title>Backtick Table</title></head><body><article>"
        f"<h1>Backtick Table</h1><p>{filler_intro}</p>"
        "<table><tr><th>Fence</th><th>Entity</th></tr>"
        f"<tr><td><pre><code>{'`' * 4000}</code></pre></td>"
        "<td><code>left&amp;nbsp;right</code></td></tr></table>"
        f"<p>{filler_outro}</p>"
        "</article></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(big_bt_html, url="https://example.org/a/page", mode=mode)
        assert "left&nbsp;right" in doc.content, f"{mode}: missing entity"

    counts = [_measure_backtick_restore(n) for n in (500, 1000, 2000, 4000)]
    assert counts[0] > 0
    for a, b in itertools.pairwise(counts):
        assert b < a * 2.3, f"superlinear backtick restore: {counts}"

    # MEDIUM-6: merge immediately adjacent inline <code> siblings (incl. transparent comments).
    adj_html = (
        "<html><head><title>Adjacent Code</title></head><body><article>"
        f"<h1>Adjacent Code</h1><p>{filler_intro}</p>"
        "<p>Merged entities: <code>foo&amp;bar</code><code>foo&amp;baz</code> "
        "and comment: <code>alpha</code><!-- gapless --><code>beta</code> "
        "and spaced: <code>left</code> <code>right</code> stay separate.</p>"
        f"<p>{filler_outro}</p>"
        "</article></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(adj_html, url="https://example.org/a/page", mode=mode)
        assert "`foo&barfoo&baz`" in doc.content, f"{mode}: {doc.content!r}"
        assert "``" not in doc.content, f"{mode}: {doc.content!r}"
        assert "`alphabeta`" in doc.content, f"{mode}: {doc.content!r}"
        assert "`left` `right`" in doc.content, f"{mode}: {doc.content!r}"

    # MEDIUM-7: preserve <figure> code blocks + <figcaption> in long articles while dropping <nav><pre>.
    long_prose = " ".join([filler_intro] * 4)
    figure_html = (
        "<html><head><title>Figure Code</title></head><body>"
        '<nav><pre>nav_code = "ignore me completely"</pre></nav>'
        "<article>"
        f"<h1>Figure Code</h1><p>{long_prose}</p>"
        '<figure class="highlight">'
        '<pre class="language-python">def greet(person):\n    return "Hello " + person</pre>'
        "<figcaption>Example</figcaption>"
        "</figure>"
        f"<p>{filler_outro}</p>"
        "</article></body></html>"
    )
    for mode in ("auto", "article", "full"):
        doc = extract_html(figure_html, url="https://example.org/a/page", mode=mode)
        fences = [body for kind, body in _iter_markdown_segments(doc.content) if kind == "fence"]
        assert any("def greet(person):" in f for f in fences), f"{mode}: {doc.content!r}"
        assert "Example" in doc.content, f"{mode}: {doc.content!r}"
        if mode in ("auto", "article"):
            assert "nav_code" not in doc.content, f"{mode}: {doc.content!r}"


# ---------------------------------------------------------------------------
# Round 42 regressions (O(N) merge, transparent wrappers, table pre, wrapped pre)
# ---------------------------------------------------------------------------


def test_round42_regressions() -> None:
    import sys
    import time

    import lxml.html

    from tls_extract.extractors import _iter_markdown_segments
    from tls_extract.extractors.html import (
        _analyze_fences,
        _merge_adjacent_inline_code,
        _tokenize_md_html,
    )

    filler_intro = (
        "This is a comprehensive technical article explaining how adjacent inline code "
        "elements, transparent inline wrappers, table cell preformatted blocks, and "
        "inline-wrapped code listings behave during extraction into Markdown."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    # MEDIUM-1: strictly O(N) merging on thousands of adjacent <code> elements (32 chars each).
    def _bench_merge(count: int) -> float:
        payload = "x" * 32
        frag = f"<p>{''.join(f'<code>{payload}</code>' for _ in range(count))}</p>"
        dom = lxml.html.fromstring(f"<html><body>{frag}</body></html>")
        t0 = time.perf_counter()
        _merge_adjacent_inline_code(dom)
        elapsed = time.perf_counter() - t0
        codes = dom.xpath("//code")
        assert len(codes) == 1
        assert len(codes[0].text or "") == 32 * count
        return elapsed

    _t1000 = _bench_merge(1000)
    t4000 = _bench_merge(4000)
    assert t4000 < 0.5, f"merge too slow at n=4000: {t4000:.4f}s (n=1000: {_t1000:.4f}s)"

    tracked_merge = {_merge_adjacent_inline_code.__code__.co_filename}
    merge_counts: list[int] = []
    for n in (256, 512, 1024):
        payload = "x" * 32
        frag = f"<p>{''.join(f'<code>{payload}</code>' for _ in range(n))}</p>"
        dom = lxml.html.fromstring(f"<html><body>{frag}</body></html>")
        lines = 0

        def _merge_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_merge:  # type: ignore[attr-defined]
                lines += 1
            return _merge_tracer

        old_trace = sys.gettrace()
        sys.settrace(_merge_tracer)
        try:
            _merge_adjacent_inline_code(dom)
        finally:
            sys.settrace(old_trace)
        codes = dom.xpath("//code")
        assert len(codes) == 1
        assert len(codes[0].text or "") == 32 * n
        merge_counts.append(lines)
    assert merge_counts[0] > 0
    assert merge_counts[1] < merge_counts[0] * 2.2, merge_counts
    assert merge_counts[2] < merge_counts[1] * 2.2, merge_counts

    # MEDIUM-3: adjacent <pre>/<pre>, <pre>/<code>, and <code>/<pre> inside table cells stay separate.
    table_adj_html = (
        "<html><head><title>Table Adjacent</title></head><body><article>"
        f"<h1>Table Adjacent</h1><p>{filler_intro}</p>"
        "<table><tr><th>Commands</th><th>Meaning</th></tr>"
        "<tr><td><pre>pwd</pre><pre>ls</pre></td><td>KeepMe</td></tr>"
        "<tr><td><pre>x</pre><code>y</code></td><td>KeepPC</td></tr>"
        "<tr><td><code>x</code><pre>y</pre></td><td>KeepCP</td></tr>"
        "</table>"
        f"<p>{filler_outro}</p>"
        "</article></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(table_adj_html, url="https://example.org/a/page", mode=mode)
        assert "KeepMe" in doc.content, f"{mode}: {doc.content!r}"
        assert "`pwd``ls`" not in doc.content, f"{mode}: {doc.content!r}"
        assert "`x``y`" not in doc.content, f"{mode}: {doc.content!r}"
        inline_tokens = [
            doc.content[s:e] for kind, s, e in _tokenize_md_html(doc.content) if kind == "inline_code"
        ]
        assert inline_tokens.count("`pwd`") == 1, f"{mode}: {inline_tokens!r}"
        assert inline_tokens.count("`ls`") == 1, f"{mode}: {inline_tokens!r}"
        assert inline_tokens.count("`x`") == 2, f"{mode}: {inline_tokens!r}"
        assert inline_tokens.count("`y`") == 2, f"{mode}: {inline_tokens!r}"

    # MEDIUM-4: transparent inline separators & wrappers merge; real separators stay separate.
    merge_html = (
        "<html><head><title>Transparent Merge</title></head><body><article>"
        f"<h1>Transparent Merge</h1><p>{filler_intro}</p>"
        "<p>A: <code>foo</code><wbr><code>bar</code> "
        "B: <code>foo</code><span></span><code>bar</code> "
        "C: <code>foo</code><span><code>bar</code></span> "
        "D: <span><code>foo</code></span><span><code>bar</code></span></p>"
        "<p>Sep1: <code>alpha</code><wbr> <code>beta</code> "
        "Sep2: <code>gamma</code><span> </span><code>delta</code> "
        "Sep3: <code>eps</code><br><code>zeta</code></p>"
        f"<p>{filler_outro}</p>"
        "</article></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(merge_html, url="https://example.org/a/page", mode=mode)
        assert doc.content.count("`foobar`") == 4, f"{mode}: {doc.content!r}"
        assert "``" not in doc.content, f"{mode}: {doc.content!r}"
        assert "`alpha` `beta`" in doc.content, f"{mode}: {doc.content!r}"
        assert "`gamma` `delta`" in doc.content, f"{mode}: {doc.content!r}"
        assert "`epszeta`" not in doc.content, f"{mode}: {doc.content!r}"

    # MEDIUM-5: <pre> wrapped in <a> or <del> produces clean closed fences and preserves prose/link.
    long_prose = " ".join([filler_intro] * 4)
    fig_link_html = (
        "<html><head><title>Linked Figure</title></head><body><article>"
        f"<h1>Linked Figure</h1><p>{long_prose}</p>"
        '<figure><a href="/example"><pre class="language-python">'
        'def greet(person):\n    return "Hello " + person</pre></a>'
        "<figcaption>Example #1</figcaption></figure>"
        "<p>Next steps: run this program from the terminal.</p>"
        "</article></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(fig_link_html, url="https://example.org/base/page", mode=mode)
        assert _analyze_fences(doc.content) == (1, False), f"{mode}: {doc.content!r}"
        segs = list(_iter_markdown_segments(doc.content))
        fences = "\n".join(body for kind, body in segs if kind == "fence")
        prose = "\n".join(body for kind, body in segs if kind == "prose")
        assert "def greet(person):" in fences
        assert "Example #1" in prose and "Example #1" not in fences
        assert "Next steps:" in prose and "Next steps:" not in fences
        assert "https://example.org/example" in doc.content

    del_pre_html = (
        "<html><head><title>Deleted Pre</title></head><body><article>"
        f"<h1>Deleted Pre</h1><p>{long_prose}</p>"
        '<del><pre class="language-python">old_val = 1\nprint(old_val)</pre></del>'
        f"<p>{filler_outro}</p>"
        "</article></body></html>"
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(del_pre_html, url="https://example.org/base/page", mode=mode)
        assert _analyze_fences(doc.content) == (1, False), f"{mode}: {doc.content!r}"
        assert "old_val = 1" in doc.content
        assert "~~```" not in doc.content

    # Also verify _analyze_fences flags an unclosed fence directly.
    assert _analyze_fences("```python\nprint(1)\n") == (0, True)
    assert _analyze_fences("```python\nprint(1)\n```") == (1, False)


# ---------------------------------------------------------------------------
# Round 43 regressions (nested <code> O(N) merge, multi-code wrappers, fences)
# ---------------------------------------------------------------------------


def test_round43_regressions() -> None:
    import sys
    import time

    import lxml.html

    from tls_extract.extractors import _analyze_markdown_fences
    from tls_extract.extractors.html import _analyze_fences, _merge_adjacent_inline_code

    filler_intro = (
        "This is a comprehensive technical article explaining how nested inline code "
        "elements, transparent multi-code wrappers, and CommonMark fence checks behave "
        "during extraction into clean Markdown output for downstream tooling."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    # MEDIUM-1: O(N) merge even when each adjacent <code> contains child markup.
    def _bench_nested_merge(count: int) -> tuple[float, int]:
        chunk = '<code><span class="kw">const</span> v</code>'
        frag = f"<p>{chunk * count}</p>"
        dom = lxml.html.fromstring(f"<html><body>{frag}</body></html>")
        tracked = {_merge_adjacent_inline_code.__code__.co_filename}
        lines = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked:  # type: ignore[attr-defined]
                lines += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            _merge_adjacent_inline_code(dom)
        finally:
            sys.settrace(old_trace)
        codes = dom.xpath("//code")
        assert len(codes) == 1
        assert len(codes[0]) == count
        assert codes[0].text_content() == "const v" * count

        dom2 = lxml.html.fromstring(f"<html><body>{frag}</body></html>")
        t0 = time.perf_counter()
        _merge_adjacent_inline_code(dom2)
        elapsed = time.perf_counter() - t0
        return elapsed, lines

    _t1k, l1k = _bench_nested_merge(1000)
    t4k, l4k = _bench_nested_merge(4000)
    assert l1k > 0
    assert l4k < l1k * 4.5, f"superlinear nested merge trace lines: 1k={l1k}, 4k={l4k}"
    assert t4k < 0.25, f"nested merge too slow at n=4000: {t4k:.4f}s"

    # Also verify 8000 nested <code> elements finish swiftly in linear time.
    chunk8k = '<code><span class="kw">const</span> v</code>'
    frag8k = f"<p>{chunk8k * 8000}</p>"
    dom8k = lxml.html.fromstring(f"<html><body>{frag8k}</body></html>")
    t0 = time.perf_counter()
    _merge_adjacent_inline_code(dom8k)
    t8k = time.perf_counter() - t0
    assert len(dom8k.xpath("//code")) == 1
    assert t8k < 0.5, f"nested merge too slow at n=8000: {t8k:.4f}s"

    # MEDIUM-3: transparent inline wrappers with multiple <code> elements and boundaries.
    multi_cases = [
        ("<code>a</code><span><code>b</code><code>c</code></span>", "`abc`"),
        ("<span><code>a</code><code>b</code></span><code>c</code>", "`abc`"),
        ("<span><code>a</code><span><code>b</code><code>c</code></span></span><code>d</code>", "`abcd`"),
        ("<code>a</code><span><code>b</code> <code>c</code></span>", "`ab` `c`"),
        ("<span><code>a</code> <code>b</code></span><code>c</code>", "`a` `bc`"),
        (
            "<span><code>a</code> <code>b</code></span><span><code>c</code> <code>d</code></span>",
            "`a` `bc` `d`",
        ),
        ("<code>a</code><span><code>b</code> text</span>", "`ab` text"),
        ("<code>a</code><wbr> <code>b</code>", "`a` `b`"),
        ("<code>a</code><em></em><code>b</code>", "`ab`"),
    ]
    for snippet, expected in multi_cases:
        html = (
            "<html><head><title>Multi</title></head><body><article>"
            f"<h1>Multi</h1><p>{filler_intro}</p>"
            f"<p>Case: {snippet} end.</p>"
            f"<p>{filler_outro}</p>"
            "</article></body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.org/a/page", mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: expected {expected!r} in {doc.content!r}"
            assert "``" not in doc.content, f"{mode} {snippet!r}: phantom backticks in {doc.content!r}"

    # MEDIUM-5a: exact CommonMark fence open/close detection via _analyze_markdown_fences.
    for sample, expected in (
        ("- ```py\n  x", (0, True)),
        ("```\nx\n> ```", (0, True)),
        ("- ```py\n  x\n  ```", (1, False)),
        ("> ```\n> x\n> ```", (1, False)),
        ("no fences here", (0, False)),
    ):
        assert _analyze_markdown_fences(sample) == expected, sample
        assert _analyze_fences(sample) == expected, sample

    # MEDIUM-5b: no false-positive unwrapping for inline tags containing literal fence markers.
    marker_html = (
        "<html><head><title>Markers</title></head><body><article>"
        f"<h1>Markers</h1><p>{filler_intro}</p>"
        '<p>See <a href="/guide">~~~</a> and <del>~~~</del> and <em>```</em> safely.</p>'
        f"<p>{filler_outro}</p>"
        "</article></body></html>"
    )
    doc_full = extract_html(marker_html, url="https://example.org/a/page", mode="full")
    assert r"[\~\~\~](https://example.org/guide)" in doc_full.content
    assert r"~~\~\~\~~~" in doc_full.content
    assert _analyze_fences(doc_full.content) == (0, False)
    assert r"*\`\`\`*" in doc_full.content

    # MEDIUM-4: short article in mode='auto' must not promote stage2 when stage2 introduces unclosed fence.
    from tls_extract.extractors.html import (
        _ACTIVE_PRUNE_TAGS,
        _extract_stage1_trafilatura,
        _extract_stage2_markdownify,
        _parse_html_tree,
        _prune_tree,
    )

    short_unclosed_html = (
        "<html><head><title>Short</title></head><body>"
        "<article><p>Main article body with short readable sentence here.</p></article>"
        '<div><p>~~~</p><p>Read more <a href="/a">alpha</a> <a href="/b">beta</a> <a href="/c">gamma</a>.</p></div>'
        "</body></html>"
    )
    vt = _prune_tree(
        _prune_tree(_parse_html_tree(short_unclosed_html), _ACTIVE_PRUNE_TAGS), frozenset({"script"})
    )
    s1 = _extract_stage1_trafilatura(vt, url="https://example.org/a/page")
    s2 = _extract_stage2_markdownify(vt, url="https://example.org/a/page")
    assert len(s1) < 200 and len(s2) > len(s1)
    assert _analyze_fences(s1) == (0, False)
    # Round 57 MEDIUM-4 escapes top-level <p>~~~</p> in Stage 2 so it no longer opens an unclosed fence.
    assert _analyze_fences(s2) == (0, False) and r"\~\~\~" in s2

    # Still exercise mode='auto' refusing to promote a stage2 output with an unclosed fence.
    from unittest.mock import patch

    unclosed_s2 = s2 + "\n\n~~~\nunclosed"
    assert _analyze_fences(unclosed_s2) == (0, True)
    with patch("tls_extract.extractors.html._extract_stage2_markdownify", return_value=unclosed_s2):
        doc_auto = extract_html(short_unclosed_html, url="https://example.org/a/page", mode="auto")
    assert doc_auto.extraction_method == "trafilatura", doc_auto
    assert _analyze_fences(doc_auto.content) == (0, False), doc_auto.content


# ---------------------------------------------------------------------------
# Round 44 regressions (tilde escaping, ws-only inline tags, childed <code>)
# ---------------------------------------------------------------------------


def test_round44_regressions() -> None:
    from tls_extract.extractors import _iter_markdown_segments
    from tls_extract.extractors.html import _analyze_fences

    filler_intro = (
        "This is a comprehensive technical article explaining how strikethrough tildes, "
        "whitespace-only inline formatting elements, and inline code containing nested "
        "span markup behave during Markdown extraction for downstream LLM agents."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    # MEDIUM-3: <del>/<s> containing tildes must never create unclosed tilde fences,
    # while preserving literal tildes inside inline code and URLs.
    for tag, inner in (("del", "~~~"), ("s", "~"), ("del", "~foo")):
        html = (
            "<html><head><title>Tilde</title></head><body><article>"
            f"<h1>Tilde</h1><p>{filler_intro}</p>"
            f"<p><{tag}>{inner}</{tag}></p><p>After it.</p>"
            f"<p>{filler_outro}</p>"
            "</article></body></html>"
        )
        for mode in ("auto", "full", "article", "raw"):
            doc = extract_html(html, url="https://example.org/a/page", mode=mode)
            assert _analyze_fences(doc.content) == (0, False), f"{mode} {tag}:{inner}: {doc.content!r}"
            if mode == "raw":
                assert "After it." in doc.content
            else:
                prose = "\n".join(
                    body for kind, body in _iter_markdown_segments(doc.content) if kind == "prose"
                )
                assert "After it." in prose, f"{mode} {tag}:{inner}: {doc.content!r}"

    tilde_preserve_html = (
        "<html><head><title>Tilde Preserve</title></head><body><article>"
        f"<h1>Tilde Preserve</h1><p>{filler_intro}</p>"
        '<p><del><code>~~~</code></del> and <del><a href="https://example.com/~user">~user</a></del></p>'
        f"<p>{filler_outro}</p>"
        "</article></body></html>"
    )
    doc_tp = extract_html(tilde_preserve_html, url="https://example.org/a/page", mode="full")
    assert _analyze_fences(doc_tp.content) == (0, False)
    assert "`~~~`" in doc_tp.content
    assert "https://example.com/~user" in doc_tp.content
    assert r"[\~user](https://example.com/~user)" in doc_tp.content

    # MEDIUM-4: whitespace-only inline formatting tags keep word separation; truly empty stay empty.
    from tls_extract.extractors.html import _SafeFenceMarkdownConverter

    conv = _SafeFenceMarkdownConverter()
    assert conv.convert("<em></em>") == ""
    assert conv.convert("<a></a>") == ""
    assert conv.convert('<a href="/x"><img src="a.png" alt=""></a>') == "[![](a.png)](/x)"
    assert conv.convert("<code>a</code><code> </code><code>b</code>") == "`a` `b`"

    inline_tags = ("em", "strong", "b", "i", "del", "s", "a", "sub", "sup", "kbd", "samp", "code")
    for tag in inline_tags:
        ws_html = (
            "<html><head><title>WS Inline</title></head><body><article>"
            f"<h1>WS Inline</h1><p>{filler_intro}</p>"
            f"<p>Example: <code>a</code><span><code>b</code><{tag}> </{tag}><code>c</code></span> end.</p>"
            f"<p>{filler_outro}</p>"
            "</article></body></html>"
        )
        for mode in ("auto", "full", "article"):
            doc = extract_html(ws_html, url="https://example.org/a/page", mode=mode)
            assert "``" not in doc.content, f"{mode} {tag}: {doc.content!r}"
            if tag in {"code", "kbd", "samp"}:
                expected = "`ab c`" if mode == "full" else "`ab` `c`"
                assert expected in doc.content, f"{mode} {tag}: {doc.content!r}"
            else:
                assert "`ab` `c`" in doc.content, f"{mode} {tag}: {doc.content!r}"

    nested_ws_html = (
        "<html><head><title>Nested WS</title></head><body><article>"
        f"<h1>Nested WS</h1><p>{filler_intro}</p>"
        "<p><code>x</code><em><span> </span></em><code>y</code></p>"
        '<p>Empty: <code>p</code><em></em><a></a><a href="/x"><img src="a.png" alt=""></a><code>q</code></p>'
        f"<p>{filler_outro}</p>"
        "</article></body></html>"
    )
    doc_nws = extract_html(nested_ws_html, url="https://example.org/a/page", mode="full")
    assert "`x` `y`" in doc_nws.content, doc_nws.content
    assert "``" not in doc_nws.content, doc_nws.content
    assert "`p``q`" not in doc_nws.content, doc_nws.content
    assert "<em></em>" not in doc_nws.content

    # MEDIUM-5: inline <code> with nested <span> children stays single-line `print(42)`.
    merged_span_html = (
        "<html><head><title>Span Code</title></head><body><article>"
        "<p><code><span>print</span></code><code><span>(42)</span></code></p>"
        "<p>Following text explains this example with clear instructions.</p>"
        "</article></body></html>"
    )
    single_span_html = (
        "<html><head><title>Single Span Code</title></head><body><article>"
        '<p><code><span class="fn">print</span><span class="p">(42)</span></code></p>'
        "<p>Following text explains this example with clear instructions.</p>"
        "</article></body></html>"
    )
    for html in (merged_span_html, single_span_html):
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.org/a/page", mode=mode)
            assert "`print(42)`" in doc.content, f"{mode}: {doc.content!r}"
        doc_raw = extract_html(html, url="https://example.org/a/page", mode="raw")
        assert "print" in doc_raw.content and "(42)" in doc_raw.content

    # Strictly O(N) _escape_tilde_outside_code_and_urls on repeated unclosed "](" and "<https://".
    import itertools
    import sys

    from tls_extract.extractors.html import _escape_tilde_outside_code_and_urls

    tracked_files = {_escape_tilde_outside_code_and_urls.__code__.co_filename}
    assert (
        _escape_tilde_outside_code_and_urls("<https://example.com/~u> ~x [a](<https://x.org/~y(1)>) ~z")
        == r"<https://example.com/~u> \~x [a](<https://x.org/~y(1)>) \~z"
    )
    for token in ("](", "<https://"):
        counts: list[int] = []
        for n in (250, 500, 1000):
            sample = token * n + "~"
            lines = 0

            def _tracer(frame: object, event: str, _arg: object) -> object:
                nonlocal lines
                if event == "line" and frame.f_code.co_filename in tracked_files:  # type: ignore[attr-defined]
                    lines += 1
                return _tracer

            old_trace = sys.gettrace()
            sys.settrace(_tracer)
            try:
                out = _escape_tilde_outside_code_and_urls(sample)
            finally:
                sys.settrace(old_trace)
            assert out.endswith(r"\~")
            counts.append(lines)
        assert counts[0] > 0
        for a, b in itertools.pairwise(counts):
            assert b < a * 2.2, f"superlinear tilde escape for {token!r}: {counts}"


# ---------------------------------------------------------------------------
# Round 45 regressions (strike norm/tildes, kbd/samp/invisible, empty <a>)
# ---------------------------------------------------------------------------


def test_round45_regressions() -> None:
    import sys

    from tls_extract.extractors.html import (
        _analyze_fences,
        _merge_adjacent_inline_code,
        _normalize_strikethrough_in_dom,
    )

    filler_intro = (
        "This is a comprehensive technical article explaining how strikethrough runs, "
        "adjacent inline code tags including kbd and samp, invisible separators, and "
        "empty anchor elements behave cleanly across every extraction mode."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R45</title></head><body><article>"
            f"<h1>R45</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    # MEDIUM-1: tildes adjacent to <del>/<s> must never open a tilde fence; controls stay unescaped.
    strike_tilde_cases = [
        "<p>~<del>100</del> 99 USD</p>",
        "<p><span>~</span><s>10</s></p>",
        "<p><u>~</u><s>10</s></p>",
        "<p><a>~</a><s>10</s></p>",
        "<p>~&#x200b;<del>100</del></p>",
        "<p>~~<del>100</del></p>",
        "<blockquote><p>~<del>100</del></p></blockquote>",
        "<ul><li>~<del>100</del></li></ul>",
        "<p><del>100</del>~</p>",
        "<p><s>10</s><span>~</span></p>",
    ]
    for snippet in strike_tilde_cases:
        html = _wrap_article(snippet)
        for mode in ("auto", "full", "article", "raw"):
            doc = extract_html(html, url="https://example.org/a/page", mode=mode)
            assert _analyze_fences(doc.content) == (0, False), f"{mode} {snippet!r}: {doc.content!r}"
            assert "Following paragraph" in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    # Controls: standalone ~, space-separated ~, and <code>~</code> stay unescaped.
    ctrl_html = _wrap_article(
        "<p>~100 USD</p><p>~ <del>100</del></p><p><code>~</code><del>100</del></p>"
    )
    doc_ctrl = extract_html(ctrl_html, url="https://example.org/a/page", mode="full")
    assert _analyze_fences(doc_ctrl.content) == (0, False)
    assert "~100 USD" in doc_ctrl.content
    assert "~ ~~100~~" in doc_ctrl.content
    assert "`~~~" not in doc_ctrl.content and "`~`~~100~~" in doc_ctrl.content

    # MEDIUM-2: nested <del><s>old</s> price</del> and adjacent <del>~</del><del>10</del>.
    nested_strike_html = _wrap_article("<p><del><s>old</s> price</del></p>")
    for mode in ("auto", "full", "article", "raw"):
        doc = extract_html(nested_strike_html, url="https://example.org/a/page", mode=mode)
        assert _analyze_fences(doc.content) == (0, False), f"{mode}: {doc.content!r}"
        assert "~~~~" not in doc.content, f"{mode}: {doc.content!r}"
        if mode == "full":
            assert "~~old price~~" in doc.content, doc.content

    adj_strike_html = _wrap_article("<p><del>~</del><del>10</del> and <del>a</del> <del>b</del></p>")
    doc_as = extract_html(adj_strike_html, url="https://example.org/a/page", mode="full")
    assert _analyze_fences(doc_as.content) == (0, False)
    assert r"~~\~10~~" in doc_as.content
    assert "~~a~~ ~~b~~" in doc_as.content

    strike_canon_html = _wrap_article("<p><strike>a</strike><del>b</del></p>")
    for mode in ("auto", "full", "article"):
        doc_sc = extract_html(strike_canon_html, url="https://example.org/a/page", mode=mode)
        assert _analyze_fences(doc_sc.content) == (0, False), f"{mode}: {doc_sc.content!r}"
        assert "~~ab~~" in doc_sc.content, f"{mode}: {doc_sc.content!r}"

    unsafe_code_link_html = _wrap_article(
        '<p>Unsafe: <code>a</code><a href="javascript:alert(1)"><code>b</code></a> end.</p>'
    )
    for mode in ("auto", "full", "article"):
        doc_ucl = extract_html(unsafe_code_link_html, url="https://example.org/a/page", mode=mode)
        assert "`ab`" in doc_ucl.content, f"{mode}: {doc_ucl.content!r}"
        assert "``" not in doc_ucl.content, f"{mode}: {doc_ucl.content!r}"
        assert "javascript:" not in doc_ucl.content, f"{mode}: {doc_ucl.content!r}"

    # MEDIUM-4: _INLINE_CODE_TAGS (code/kbd/samp), expanded wrappers, and invisible separators.
    inline_merge_cases = [
        ("<code>a</code><kbd></kbd><code>b</code>", "`ab`"),
        ("<code>a</code><samp>b</samp>", "`ab`"),
        ("<code>a</code><kbd>+</kbd><code>b</code>", "`a+b`"),
        ("<kbd>Ctrl</kbd><kbd>+</kbd><kbd>C</kbd>", "`Ctrl+C`"),
        ("<code>a</code><u><code>b</code></u>", "`ab`"),
        ("<code>a</code><a><code>b</code></a>", "`ab`"),
        ("<code>a</code>&#x200b;<code>b</code>", "`ab`"),
        ("<code>a</code><span>&#x200b;</span><code>b</code>", "`ab`"),
        ("<code>a</code>&#xfeff;<code>b</code>", "`ab`"),
        ("<code>a</code> <code>b</code>", "`a` `b`"),
        ("<code>a</code>&#x200b; <code>b</code>", "`a` `b`"),
        ("<kbd><span>Ctrl</span></kbd>", "`Ctrl`"),
        ("<samp><span>out</span></samp>", "`out`"),
    ]
    for snippet, expected in inline_merge_cases:
        html = _wrap_article(f"<p>Case: {snippet} end.</p>")
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.org/a/page", mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            assert "``" not in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    # MEDIUM-5: empty/whitespace-only anchors become <span>, preserving spaces & media/real links.
    anchor_html = _wrap_article(
        '<p>Empty: <code>a</code><span><code>b</code><a href="/x"> </a><code>c</code></span> '
        '<a href="/y"><span> </span></a><code>d</code> '
        '<a id="top"></a><a href="/pic"><img src="pic.png" alt="Logo"></a> '
        '<a href="/real">Real</a></p>'
    )
    for mode in ("auto", "full", "article"):
        doc = extract_html(anchor_html, url="https://example.org/a/page", mode=mode)
        assert "`ab` `c`" in doc.content, f"{mode}: {doc.content!r}"
        assert "[Real](https://example.org/real)" in doc.content, f"{mode}: {doc.content!r}"
        assert "https://example.org/x" not in doc.content, f"{mode}: {doc.content!r}"
        assert "https://example.org/y" not in doc.content, f"{mode}: {doc.content!r}"
        assert "``" not in doc.content, f"{mode}: {doc.content!r}"

    # Deterministic O(N) check for strikethrough + code merging on repeated nested nodes.
    import lxml.html

    tracked = {_merge_adjacent_inline_code.__code__.co_filename}
    counts: list[int] = []
    for n in (250, 500, 1000):
        frag = "<p>" + "<del><span>~</span>x</del>" * n + "<code>a</code>" * n + "</p>"
        dom = lxml.html.fromstring(f"<html><body>{frag}</body></html>")
        lines = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked:  # type: ignore[attr-defined]
                lines += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            _normalize_strikethrough_in_dom(dom)
            _merge_adjacent_inline_code(dom)
        finally:
            sys.settrace(old_trace)
        assert len(dom.xpath("//del")) == 1
        assert len(dom.xpath("//code")) == 1
        counts.append(lines)
    assert counts[0] > 0
    assert counts[1] < counts[0] * 2.2, counts
    assert counts[2] < counts[1] * 2.2, counts


# ---------------------------------------------------------------------------
# Round 46 regressions (empty nested code, strike tilde edges, dropped wrappers)
# ---------------------------------------------------------------------------


def test_round46_regressions() -> None:
    import sys

    import lxml.html

    from tls_extract.extractors.html import _analyze_fences, _escape_tildes_adjacent_to_strike

    filler_intro = (
        "This is a comprehensive technical article explaining how empty nested code tags, "
        "tildes around strikethrough elements, semantic wrapper tags, and inline line breaks "
        "behave cleanly across every extraction mode for downstream LLM agents."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R46</title></head><body><article>"
            f"<h1>R46</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    # MEDIUM-1: empty code/kbd barriers, <img> inside <del>, and multi-node tilde runs.
    strike_edges = [
        ("<p>~<code></code><del>100</del></p>", r"\~~~100~~"),
        ("<p>~<kbd></kbd><del>100</del></p>", r"\~~~100~~"),
        ("<p>~<del><img src=\"old.png\" alt=\"100\"></del></p>", r"\~~~![100]"),
        ("<p>~~~<span>~</span><del>100</del></p>", r"\~\~\~\~~~100~~"),
        ("<p><del>100</del>~<span>~</span></p>", r"~~100~~\~\~"),
    ]
    for snippet, full_expected in strike_edges:
        html = _wrap_article(snippet)
        for mode in ("auto", "full", "article", "raw"):
            doc = extract_html(html, url="https://example.org/a/page", mode=mode)
            assert _analyze_fences(doc.content) == (0, False), f"{mode} {snippet!r}: {doc.content!r}"
            assert "Following paragraph" in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            if mode == "full":
                assert full_expected in doc.content, f"{snippet!r}: {doc.content!r}"

    # Also test alt="" image inside <del> in full mode.
    empty_alt_del = _wrap_article('<p>~<del><img src="old.png" alt=""></del></p>')
    doc_ea = extract_html(empty_alt_del, url="https://example.org/a/page", mode="full")
    assert _analyze_fences(doc_ea.content) == (0, False), doc_ea.content
    assert r"\~~~![]" in doc_ea.content, doc_ea.content

    # MEDIUM-2: <time>, <label>, <output> wrapping inline code or strike stay intact in Stage 1.
    wrapper_cases = [
        ("<p>At <time><code>09</code></time><code>:30</code> sharp.</p>", "`09:30`"),
        ("<p>Press <label><kbd>a</kbd></label><code>b</code> now.</p>", "`ab`"),
        ("<p>Was <output><del>old</del></output><del>price</del> now.</p>", "~~oldprice~~"),
        ("<p>At <code>09</code><time><code>:30</code></time> sharp.</p>", "`09:30`"),
        ("<p>At <time><span><code>09</code></span></time><code>:30</code> sharp.</p>", "`09:30`"),
        ("<p>At <time><code>09</code></time> sharp.</p>", "`09`"),
    ]
    for snippet, expected in wrapper_cases:
        html_with_art = _wrap_article(snippet)
        for mode in ("auto", "full", "article"):
            doc = extract_html(html_with_art, url="https://example.org/a/page", mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            assert "``" not in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    # Standalone <time><code>09</code></time><code>:30</code> without <article>.
    bare_time_html = "<html><body><p><time><code>09</code></time><code>:30</code></p></body></html>"
    for mode in ("auto", "full", "article"):
        doc = extract_html(bare_time_html, url="https://example.org/a/page", mode=mode)
        assert "`09:30`" in doc.content, f"{mode}: {doc.content!r}"

    # Form <label> without code/strike is NOT promoted into fake article content.
    form_label_html = _wrap_article("<form><label>Unused form label text</label></form>")
    doc_fl = extract_html(form_label_html, url="https://example.org/a/page", mode="article")
    assert "Unused form label text" not in doc_fl.content

    # MEDIUM-3: <br> & raw newlines inside code/kbd/samp and invisible chars in kbd.
    inline_brk_cases = [
        ("<p>Out: <samp>a<br>~~~<br>b</samp> end.</p>", ("`a ~~~ b`",)),
        ("<p>Key: <kbd>a`&#x200b;`b</kbd> end.</p>", ("```a``b```", "``` a``b ```")),
        ("<p>Code: <code>a\n~~~\nb</code> end.</p>", ("`a ~~~ b`",)),
    ]
    for snippet, expected_opts in inline_brk_cases:
        html = _wrap_article(snippet)
        for mode in ("auto", "full", "article", "raw"):
            doc = extract_html(html, url="https://example.org/a/page", mode=mode)
            assert _analyze_fences(doc.content) == (0, False), f"{mode} {snippet!r}: {doc.content!r}"
            if mode != "raw":
                assert any(exp in doc.content for exp in expected_opts), f"{mode} {snippet!r}: {doc.content!r}"

    # MEDIUM-4: empty nested <code>/<b><code></code></b> and empty/ws/non-empty <a><code>...</code></a>.
    empty_code_cases = [
        ("<p>X: <code>a</code><b><code></code></b><code>b</code> end.</p>", "`ab`"),
        ('<p>X: <code>a</code><a href="/x"><code></code></a><code>b</code> end.</p>', "`ab`"),
        ('<p>X: <code>a</code><a href="/x"><code> </code></a><code>b</code> end.</p>', "`a` `b`"),
        ('<p>See <a href="/x"><code>x</code></a> here.</p>', "[`x`](https://example.org/x)"),
    ]
    for snippet, expected in empty_code_cases:
        html = _wrap_article(snippet)
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.org/a/page", mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            assert "``" not in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
    # Verify non-empty <a><code>x</code></a> directly between <code> tags is kept in full mode.
    doc_cal = extract_html(
        _wrap_article('<p>X: <code>a</code><a href="/x"><code>x</code></a><code>b</code> end.</p>'),
        url="https://example.org/a/page",
        mode="full",
    )
    assert "[`x`](https://example.org/x)" in doc_cal.content, doc_cal.content

    # Deterministic O(N) scaling check for multi-node tilde tracking.
    tracked = {_escape_tildes_adjacent_to_strike.__code__.co_filename}
    counts: list[int] = []
    for n in (250, 500, 1000):
        frag = "<p>" + "~~~<span>~</span>" * n + "<del>100</del></p>"
        dom = lxml.html.fromstring(f"<html><body>{frag}</body></html>")
        lines = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked:  # type: ignore[attr-defined]
                lines += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            _escape_tildes_adjacent_to_strike(dom)
        finally:
            sys.settrace(old_trace)
        assert r"\~" in (dom.text_content() or "")
        counts.append(lines)
    assert counts[0] > 0
    assert counts[1] < counts[0] * 2.2, counts
    assert counts[2] < counts[1] * 2.2, counts


# ---------------------------------------------------------------------------
# Inline wrapper regressions (trafilatura inline wrappers, var/tt/q/big/ruby, bt cap)
# ---------------------------------------------------------------------------


def test_round46_inline_wrapper_hardening() -> None:
    import sys

    import lxml.html

    from tls_extract.extractors.html import _preserve_paragraph_inline_wrappers

    filler_intro = (
        "This is a comprehensive technical article explaining how inline links, "
        "formatting wrappers around code elements, and semantic inline tags behave "
        "cleanly inside paragraphs across every HTML extraction mode."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap(body: str) -> str:
        return (
            "<html><head><title>R46H</title></head><body><article>"
            f"<h1>R46H</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    # 1. <a><code>...</code></a> adjacent to <code> and whitespace tail across article/auto/full.
    link_code_cases = [
        (
            '<p>X: <code>a</code><a href="/x"><code>x</code></a><code>b</code> end.</p>',
            "`a`[`x`](https://example.org/x)`b`",
        ),
        (
            '<p>See <a href="/x"><code>x</code></a> <code>b</code> end.</p>',
            "[`x`](https://example.org/x) `b`",
        ),
        (
            '<p>X: <code>a</code><a href="/x"><code>left&amp;nbsp;x</code></a><code>b</code> end.</p>',
            "`a`[`left&nbsp;x`](https://example.org/x)`b`",
        ),
    ]
    for snippet, expected in link_code_cases:
        html = _wrap(snippet)
        for mode in ("article", "auto", "full"):
            doc = extract_html(html, url="https://example.org/a/page", mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            assert "\u200b" not in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            assert "``" not in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    # 2. Inline formatting wrappers around <code> followed by space + <code> in article mode.
    fmt_cases = [
        ("<p>F: <b><code>x</code></b> <code>b</code> end.</p>", "**`x`** `b`"),
        ("<p>F: <del><code>x</code></del> <code>b</code> end.</p>", "~~`x`~~ `b`"),
        ("<p>F: <u><code>x</code></u> <code>b</code> end.</p>", "<u>`x`</u> `b`"),
        (
            '<p>F: <em><a href="/x"><code>x</code></a></em> <code>b</code> end.</p>',
            "*[`x`](https://example.org/x)* `b`",
        ),
    ]
    for snippet, expected in fmt_cases:
        doc = extract_html(_wrap(snippet), url="https://example.org/a/page", mode="article")
        assert expected in doc.content, f"{snippet!r}: {doc.content!r}"
        assert "\u200b" not in doc.content, f"{snippet!r}: {doc.content!r}"
        assert "``" not in doc.content, f"{snippet!r}: {doc.content!r}"

    # 3. <var>, <tt>, <q> (Stage 1), <big>, <ruby> adjacent to / wrapping inline code.
    tag_cases = [
        ("<p>T: <code>a</code><var>x</var><code>b</code> end.</p>", "`axb`", ("article", "auto")),
        ("<p>T: <var><code>x</code></var> <code>b</code> end.</p>", "`x` `b`", ("article", "auto")),
        (
            "<p>T: <code>a</code><tt><code>x</code></tt><code>b</code> end.</p>",
            "`axb`",
            ("article", "auto", "full"),
        ),
        (
            "<p>T: <code>a</code><tt><code></code></tt><code>b</code> end.</p>",
            "`ab`",
            ("article", "auto", "full"),
        ),
        ("<p>T: <tt>a<br>~~~<br>b</tt> end.</p>", "`a ~~~ b`", ("article", "auto")),
        ("<p>T: <code>a</code><q><code>x</code></q><code>b</code> end.</p>", "`axb`", ("article", "auto")),
        (
            "<p>T: <code>a</code><big><code>x</code></big><code>b</code> end.</p>",
            "`axb`",
            ("article", "auto", "full"),
        ),
        (
            "<p>T: <code>a</code><ruby><code>x</code></ruby><code>b</code> end.</p>",
            "`axb`",
            ("article", "auto", "full"),
        ),
    ]
    for snippet, expected, modes in tag_cases:
        html = _wrap(snippet)
        for mode in modes:
            doc = extract_html(html, url="https://example.org/a/page", mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            assert "``" not in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    # 4. Negative guards: image-only link and table-cell <b><pre> must not emit empty []() or ****.
    neg_html = _wrap(
        '<p><a href="/x"><img src="https://example.org/i.png" alt="pic"></a></p>'
        "<table><tr><th>H</th></tr><tr><td><b><pre>x = 1</pre></b></td></tr></table>"
    )
    doc_neg = extract_html(neg_html, url="https://example.org/a/page", mode="article")
    assert "[](https://example.org/x)" not in doc_neg.content, doc_neg.content
    assert "****" not in doc_neg.content, doc_neg.content

    # 5. Deterministic O(N) sys.settrace check for deeply nested <b> wrappers inside <p>.
    from tls_extract.extractors.html import _make_ws_sentinel

    tracked = {_preserve_paragraph_inline_wrappers.__code__.co_filename}
    counts: list[int] = []
    for n in (250, 500, 1000):
        dom = lxml.html.Element("html")
        body = lxml.html.Element("body")
        dom.append(body)
        cur = lxml.html.Element("p")
        body.append(cur)
        for _ in range(n):
            nxt = lxml.html.Element("b")
            cur.append(nxt)
            cur = nxt
        code_el = lxml.html.Element("code")
        code_el.text = "x"
        cur.append(code_el)
        ws_sentinel = _make_ws_sentinel(dom)
        lines = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked:  # type: ignore[attr-defined]
                lines += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            _preserve_paragraph_inline_wrappers(dom, ws_sentinel)
        finally:
            sys.settrace(old_trace)
        assert all(b.text == ws_sentinel for b in dom.iter("b"))
        counts.append(lines)
    assert counts[0] > 0
    assert counts[1] < counts[0] * 2.2, counts
    assert counts[2] < counts[1] * 2.2, counts


# ---------------------------------------------------------------------------
# Round 47 regressions (M1-M6, L1)
# ---------------------------------------------------------------------------


def test_round47_regressions() -> None:
    import sys

    import lxml.html

    from tls_extract.extractors import _iter_markdown_segments
    from tls_extract.extractors.html import (
        _analyze_fences,
        _neutralize_stage1_empty_inline,
        _preserve_stage1_editorial_tags,
    )

    filler_intro = (
        "This is a comprehensive technical article explaining how trailing tildes with "
        "invisible characters, editorial inline semantic tags, empty wrappers around "
        "dropped elements, and flanking whitespace inside code spans are handled cleanly."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R47</title></head><body><article>"
            f"<h1>R47</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    # M1: invisible chars inside leading/trailing tilde runs adjacent to <del>.
    for snippet in (
        "<p>~~~&#x200b;~<del>100</del> 99 USD</p>",
        "<p><del>100</del>~&#x200b;~~ 99 USD</p>",
    ):
        for html in (_wrap_article(snippet), f"<html><body>{snippet}<p>Following prose.</p></body></html>"):
            for mode in ("auto", "full", "article", "raw"):
                doc = extract_html(html, url="https://example.org/a/page", mode=mode)
                assert _analyze_fences(doc.content) == (0, False), f"{mode} {snippet!r}: {doc.content!r}"
                if mode != "raw":
                    prose = "\n".join(b for k, b in _iter_markdown_segments(doc.content) if k == "prose")
                    assert "Following" in prose, f"{mode} {snippet!r}: {doc.content!r}"

    # M2: editorial <time>/<output>/<label> in prose & negative guards for form/standalone chrome.
    m2_cases = [
        ("<p><del><time>09:30</time></del> 10:30</p>", "~~09:30~~ 10:30"),
        ("<p><s><output>100</output></s> 99 USD</p>", "~~100~~ 99 USD"),
        ('<p><a href="/x"><time>09:30</time></a> 10:30</p>', "[09:30](https://example.org/x) 10:30"),
    ]
    for snippet, expected in m2_cases:
        for mode in ("auto", "full", "article"):
            doc = extract_html(_wrap_article(snippet), url="https://example.org/a/page", mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    neg_chrome = _wrap_article(
        "<form><label>SearchForm</label><input></form>"
        '<label for="q">SearchFor</label>'
        "<div><label>Standalone UI</label></div>"
    )
    for mode in ("auto", "article"):
        doc_nc = extract_html(neg_chrome, url="https://example.org/a/page", mode=mode)
        for bad in ("SearchForm", "SearchFor", "Standalone UI"):
            assert bad not in doc_nc.content, f"{mode}: leaked {bad!r} in {doc_nc.content!r}"

    # M3: invisible-only <code> inside <del> or <b> must not leave ~~~~ or ****.
    doc_m3a = extract_html(
        _wrap_article("<p><del><code>&#x200b;</code></del> 99 USD</p>"),
        url="https://example.org/a/page",
        mode="article",
    )
    assert "99 USD" in doc_m3a.content and "~~~~" not in doc_m3a.content, doc_m3a.content
    doc_m3b = extract_html(
        _wrap_article("<p><code>a</code><b><code>&#x200b;</code></b><code>b</code></p>"),
        url="https://example.org/a/page",
        mode="article",
    )
    assert "`ab`" in doc_m3b.content and "****" not in doc_m3b.content, doc_m3b.content

    # M4: <img> inside <del> must never steal trailing "99 USD" into strikethrough.
    for mode in ("auto", "full", "article", "raw"):
        for snippet in (
            '<p>~<del><img src="old.png" alt="100"></del> 99 USD</p>',
            '<p><del><img src="old.png" alt="100"></del> 99 USD</p>',
            '<p>~<del><img src="old.png" alt=""></del> 99 USD</p>',
        ):
            doc = extract_html(_wrap_article(snippet), url="https://example.org/a/page", mode=mode)
            assert _analyze_fences(doc.content) == (0, False), f"{mode} {snippet!r}: {doc.content!r}"
            if mode != "raw":
                assert "~~99 USD~~" not in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
                assert "99 USD" in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
                if 'alt="100"' in snippet and mode in ("auto", "article"):
                    assert "~~100~~" in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    # M5: flanking whitespace inside shielded/formatted inline wrappers must not emit "~~ " / "** ".
    m5_cases = [
        ("<p><del><code> old</code></del> 99 USD</p>", "~~`old`~~"),
        ("<p><del><span> old</span></del> 99 USD</p>", "~~old~~"),
        ("<p><b><code> x</code></b> <code>b</code></p>", "**`x`** `b`"),
        ("<p><del><code> left&amp;nbsp;old</code></del> 99 USD</p>", "~~`left&nbsp;old`~~"),
        ("<p><del><code>&#x200b; old</code></del> 99 USD</p>", "~~`old`~~"),
    ]
    for snippet, expected in m5_cases:
        for mode in ("auto", "article"):
            doc = extract_html(_wrap_article(snippet), url="https://example.org/a/page", mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            assert "~~ `" not in doc.content and "~~ old" not in doc.content, f"{mode}: {doc.content!r}"
            assert "** `x`" not in doc.content, f"{mode}: {doc.content!r}"
            assert "\u200a" not in doc.content and "\u205f" not in doc.content, f"{mode}: {doc.content!r}"

    # M6: Stage 1 editorial separators, ruby <rt>, <button>, and empty-alt <img>.
    m6_cases = [
        ("<p><code>a</code><time>09:30</time><code>b</code></p>", "`a`09:30`b`"),
        ("<p><code>a</code><label> and </label><code>b</code></p>", "`a` and `b`"),
        ("<p><code>a</code><output> = </output><code>b</code></p>", "`a` = `b`"),
        ("<p><code>a</code><ruby><code>x</code><rt>ex</rt></ruby><code>b</code></p>", "`ax`ex`b`"),
        ("<p><code>a</code><button>Copy</button><code>b</code></p>", "`a` `b`"),
        ('<p><code>a</code><img src="x.png" alt=""><code>b</code></p>', "`a` `b`"),
    ]
    for snippet, expected in m6_cases:
        for mode in ("auto", "article"):
            doc = extract_html(_wrap_article(snippet), url="https://example.org/a/page", mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            assert "``" not in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    # Edge cases: invisible char in prose wrapper before space,
    # and zero-output barriers between inline <code> spans in Stage 1 and Stage 2.
    inv_prose_html = _wrap_article("<p><del><span>&#x200b; old</span></del> 99 USD</p>")
    for mode in ("auto", "full", "article"):
        doc_ip = extract_html(inv_prose_html, url="https://example.org/a/page", mode=mode)
        assert "~~old~~" in doc_ip.content, f"{mode}: {doc_ip.content!r}"
        assert "~~ old" not in doc_ip.content, f"{mode}: {doc_ip.content!r}"

    zero_output_barriers = [
        '<p><code>a</code><figure><img src="x.png" alt="fig"></figure><code>b</code></p>',
        '<p><code>a</code><input type="checkbox"><code>b</code></p>',
        '<p><code>a</code><meter value="0.5"></meter><code>b</code></p>',
        "<p><code>a</code><figure></figure><code>b</code></p>",
        "<p><code>a</code><audio></audio><code>b</code></p>",
        '<p><code>a</code><picture><source srcset="a.webp"></picture><code>b</code></p>',
    ]
    for snippet in zero_output_barriers:
        for mode in ("auto", "full", "article"):
            doc_zb = extract_html(_wrap_article(snippet), url="https://example.org/a/page", mode=mode)
            assert "`a``b`" not in doc_zb.content, f"{mode} {snippet!r}: {doc_zb.content!r}"

    # Deterministic O(N) sys.settrace check for _preserve_stage1_editorial_tags & _neutralize_stage1_empty_inline.
    tracked = {_preserve_stage1_editorial_tags.__code__.co_filename}
    counts: list[int] = []
    for n in (256, 512, 1024):
        frag = "<p>" + "<time><span>09</span></time><b><span></span></b>" * n + "</p>"
        dom = lxml.html.fromstring(f"<html><body>{frag}</body></html>")
        lines = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked:  # type: ignore[attr-defined]
                lines += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            _preserve_stage1_editorial_tags(dom)
            _neutralize_stage1_empty_inline(dom)
        finally:
            sys.settrace(old_trace)
        counts.append(lines)
    assert counts[0] > 0
    assert counts[1] < counts[0] * 2.2, counts
    assert counts[2] < counts[1] * 2.2, counts


# ---------------------------------------------------------------------------
# Round 48 regressions (M1-M4, L1)
# ---------------------------------------------------------------------------


def test_round48_regressions() -> None:
    import sys

    import lxml.html

    from tls_extract.extractors import _iter_markdown_segments
    from tls_extract.extractors.html import (
        _analyze_fences,
        _ensure_md_flanking_spaces_in_dom,
        _SafeFenceMarkdownConverter,
    )

    filler_intro = (
        "This is a comprehensive technical article explaining how zero-output inline "
        "elements, picture and figure strike wrappers, CommonMark flanking delimiter "
        "spacing, ruby annotations, and label attributes behave across extraction modes."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R48</title></head><body><article>"
            f"<h1>R48</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    # M1: zero-output barriers between ~ and <del> in Stage 2 (plus controls).
    m1_cases = [
        ('<p>~<input type="hidden"><del>100</del> 99 USD</p>', r"\~~~100~~"),
        ("<p>~<audio></audio><del>100</del> 99 USD</p>", r"\~~~100~~"),
        ("<p>~<meter></meter><del>100</del> 99 USD</p>", r"\~~~100~~"),
        ("<p>~<button></button><del>100</del> 99 USD</p>", r"\~~~100~~"),
        ("<p>~<span><input></span><del>100</del> 99 USD</p>", r"\~~~100~~"),
        ("<p><del>100</del><input>~~~ 99 USD</p>", r"~~100~~\~\~\~"),
    ]
    for snippet, full_expected in m1_cases:
        for html in (_wrap_article(snippet), f"<html><body>{snippet}<p>After.</p></body></html>"):
            for mode in ("auto", "full", "article"):
                doc = extract_html(html, url="https://example.org/a/page", mode=mode)
                assert _analyze_fences(doc.content) == (0, False), f"{mode} {snippet!r}: {doc.content!r}"
                if mode == "full":
                    assert full_expected in doc.content, f"{snippet!r}: {doc.content!r}"

    # Controls: non-empty <button> and <video src="..."> stay real separators in full mode.
    doc_vid = extract_html(
        _wrap_article('<p>~<video src="v.mp4"></video><del>100</del></p>'),
        url="https://example.org/a/page",
        mode="full",
    )
    assert r"\~~~100~~" not in doc_vid.content, doc_vid.content
    doc_btn = extract_html(
        _wrap_article("<p>~<button>Copy</button><del>100</del></p>"),
        url="https://example.org/a/page",
        mode="full",
    )
    assert r"\~Copy" not in doc_btn.content and "~Copy~~100~~" in doc_btn.content, doc_btn.content

    # Sanitize unsafe <video src> / <source src> before M1/merge passes & in convert_video.
    unsafe_vid_strike = '<p>~<video src="javascript:alert(1)"></video><del>100</del> 99 USD</p>'
    for html in (_wrap_article(unsafe_vid_strike), f"<html><body>{unsafe_vid_strike}<p>After.</p></body></html>"):
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.org/a/page", mode=mode)
            assert "javascript:" not in doc.content.lower(), f"{mode}: {doc.content!r}"
            assert _analyze_fences(doc.content) == (0, False), f"{mode}: {doc.content!r}"
            if "After." in html:
                prose = "".join(t for k, t in _iter_markdown_segments(doc.content) if k == "prose")
                assert "After." in prose, f"{mode}: {doc.content!r}"
            if mode == "full":
                assert r"\~~~100~~" in doc.content, doc.content

    unsafe_vid_code = '<p><code>a</code><video src="javascript:alert(1)"></video><code>b</code></p>'
    for html in (_wrap_article(unsafe_vid_code), f"<html><body>{unsafe_vid_code}<p>After.</p></body></html>"):
        for mode in ("auto", "full", "article"):
            doc = extract_html(html, url="https://example.org/a/page", mode=mode)
            assert "javascript:" not in doc.content.lower(), f"{mode}: {doc.content!r}"
            assert "`a``b`" not in doc.content, f"{mode}: {doc.content!r}"
            assert _analyze_fences(doc.content) == (0, False), f"{mode}: {doc.content!r}"

    conv = _SafeFenceMarkdownConverter()
    assert conv.convert('<video src="javascript:alert(1)">Watch</video>') == "Watch"
    assert conv.convert('<video><source src="javascript:alert(1)">Watch</video>') == "Watch"

    # M2: <picture>/<figure> wrapping <img alt="100"> inside <del> in Stage 1.
    # Round 86 H2: <figure> closes <p> in HTML5, so wrap <del><figure> in <div>.
    for snippet in (
        '<p><del><picture><source srcset="i.webp"><img src="i.png" alt="100"></picture></del> 99 USD</p>',
        '<div><del><figure><img src="i.png" alt="100"></figure></del> 99 USD</div>',
    ):
        for mode in ("auto", "article"):
            doc = extract_html(_wrap_article(snippet), url="https://example.org/a/page", mode=mode)
            assert "~~100~~ 99 USD" in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            assert "~~99 USD~~" not in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    # M3: Unicode edge whitespace & CommonMark §6.2 flanking delimiter guard.
    m3_cases = [
        ("<p><del><code>100&#x200b;&nbsp;</code></del>99 USD</p>", "~~`100`~~\xa099 USD"),
        ("<p><del><code>100</code></del>99 USD</p>", "~~`100`~~ 99 USD"),
        ("<p>99<del><code>100</code></del> USD</p>", "99 ~~`100`~~ USD"),
        ("<p><del>100.</del>99 USD</p>", "~~100.~~ 99 USD"),
        ("<p><del><b>100</b></del>99 USD</p>", "~~**100**~~ 99 USD"),
        ('<p><del><a href="/x">100</a></del>99 USD</p>', "~~[100](https://example.org/x)~~ 99 USD"),
        ("<p><b><code>100</code></b>99 USD</p>", "**`100`** 99 USD"),
    ]
    for snippet, expected in m3_cases:
        for mode in ("auto", "full", "article"):
            doc = extract_html(_wrap_article(snippet), url="https://example.org/a/page", mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    doc_nb = extract_html(
        _wrap_article("<p><b><code>&nbsp;100&nbsp;</code></b>99 USD</p>"),
        url="https://example.org/a/page",
        mode="full",
    )
    assert "\xa0**`100`**\xa099 USD" in doc_nb.content, doc_nb.content

    # M3 untouched controls.
    for snippet, expected in (
        ("<p><del>100</del>99 USD</p>", "~~100~~99 USD"),
        ("<p><del><code>100</code></del>.99</p>", "~~`100`~~.99"),
        ("<p><code>a</code><b><code>x</code></b><code>b</code></p>", "`a`**`x`**`b`"),
    ):
        for mode in ("auto", "full", "article"):
            doc = extract_html(_wrap_article(snippet), url="https://example.org/a/page", mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    # M4: ruby <rt>/<rp>/<rtc>/<rb> transparent annotations across all modes.
    for snippet, expected in (
        ("<p><code>a</code><ruby>漢<rt><code>kan</code></rt></ruby><code>b</code></p>", "`a`漢`kanb`"),
        ("<p><code>a</code><ruby><code>x</code><rt>ex</rt></ruby><code>b</code></p>", "`ax`ex`b`"),
    ):
        for mode in ("auto", "full", "article"):
            doc = extract_html(_wrap_article(snippet), url="https://example.org/a/page", mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            assert "``" not in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    # L1: <label for=""> and <label for="  "> must NOT be promoted in Stage 1.
    for attr in ('for=""', 'for="  "'):
        doc_l1 = extract_html(
            _wrap_article(f"<p><code>a</code><label {attr}>SearchUI</label><code>b</code></p>"),
            url="https://example.org/a/page",
            mode="article",
        )
        assert "SearchUI" not in doc_l1.content, doc_l1.content
        assert "`a``b`" not in doc_l1.content, doc_l1.content

    # Deterministic O(N) sys.settrace check for _ensure_md_flanking_spaces_in_dom().
    tracked = {_ensure_md_flanking_spaces_in_dom.__code__.co_filename}
    counts: list[int] = []
    for n in (256, 512, 1024):
        frag = "<p>" + "99<del><code>100</code></del>" * n + "</p>"
        dom = lxml.html.fromstring(f"<html><body>{frag}</body></html>")
        lines = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked:  # type: ignore[attr-defined]
                lines += 1
            return _tracer

        old_trace = sys.gettrace()
        sys.settrace(_tracer)
        try:
            _ensure_md_flanking_spaces_in_dom(dom, stage2=True)
        finally:
            sys.settrace(old_trace)
        counts.append(lines)
    assert counts[0] > 0
    assert counts[1] < counts[0] * 2.2, counts
    assert counts[2] < counts[1] * 2.2, counts


def test_round49_regressions() -> None:
    import sys

    import lxml.html

    from tls_extract.extractors.html import (
        _analyze_fences,
        _find_videos_with_media,
        _inline_figures_inside_inline_formatting,
        _SafeFenceMarkdownConverter,
    )

    filler_intro = (
        "This is a comprehensive technical article explaining how video media detection, "
        "boundary newline whitespace, link and quotation punctuation wrapping, and inline "
        "figure captions behave consistently across extraction modes."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R49</title></head><body><article>"
            f"<h1>R49</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    base_url = "https://example.org/a/page"

    # M1: <video>, <source>, poster, <hr>, and empty <q></q> inside/adjacent to <del>.
    m1_full_cases = [
        ('<p>~<del><video src="v.mp4"></video></del> 99 USD</p>', r"\~~~[](https://example.org/a/v.mp4)~~ 99 USD"),
        (
            '<p>~<del><video><source src="v.mp4"></video></del> 99 USD</p>',
            r"\~~~[](https://example.org/a/v.mp4)~~ 99 USD",
        ),
        (
            '<p>~<del><video poster="p.jpg"></video></del> 99 USD</p>',
            r"\~~~![](https://example.org/a/p.jpg)~~ 99 USD",
        ),
        ('<p><del><video src="v.mp4"></video></del>~</p>', r"~~[](https://example.org/a/v.mp4)~~\~"),
        ('<p><del><video src="v.mp4"></video></del>99 USD</p>', "~~[](https://example.org/a/v.mp4)~~ 99 USD"),
        # Round 86 H2: <hr> closes <p> in HTML5, so wrap <del><hr> in <div>.
        ("<div>~<del><hr></del> 99 USD</div>", r"\~ ~~---~~ 99 USD"),
    ]
    for snippet, expected_full in m1_full_cases:
        for mode in ("article", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert _analyze_fences(doc.content) == (0, False), f"{mode} {snippet!r}: {doc.content!r}"
            if mode == "full":
                assert expected_full in doc.content, f"{snippet!r}: {doc.content!r}"

    for mode in ("article", "full"):
        doc_q = extract_html(_wrap_article("<p>~<del><q></q></del> 99 USD</p>"), url=base_url, mode=mode)
        assert _analyze_fences(doc_q.content) == (0, False), f"{mode}: {doc_q.content!r}"
        assert '""' not in doc_q.content and "~~~" not in doc_q.content, f"{mode}: {doc_q.content!r}"

    # M2 + L1: empty/unsafe <source src> and <video poster> resolution and defense-in-depth.
    m2_cases = [
        (
            '<p>~<video><source src=""><source src="v.mp4"></video><del>100</del> 99 USD</p>',
            "~[](https://example.org/a/v.mp4)~~100~~ 99 USD",
        ),
        (
            '<p><video><source src="javascript:alert(1)"><source src="v.mp4"></video></p>',
            "[](https://example.org/a/v.mp4)",
        ),
        (
            '<p><video poster="poster.jpg" src="v.mp4">Watch</video></p>',
            "[![Watch](https://example.org/a/poster.jpg)](https://example.org/a/v.mp4)",
        ),
        (
            '<p><video poster="javascript:alert(1)" src="v.mp4">Watch</video></p>',
            "[Watch](https://example.org/a/v.mp4)",
        ),
    ]
    for snippet, expected_full in m2_cases:
        doc = extract_html(_wrap_article(snippet), url=base_url, mode="full")
        assert _analyze_fences(doc.content) == (0, False), f"{snippet!r}: {doc.content!r}"
        assert "javascript:" not in doc.content.lower(), f"{snippet!r}: {doc.content!r}"
        assert expected_full in doc.content, f"{snippet!r}: {doc.content!r}"

    conv = _SafeFenceMarkdownConverter()
    assert (
        conv.convert('<video><source src=""><source src="https://example.org/v.mp4">Watch</video>')
        == "[Watch](https://example.org/v.mp4)"
    )
    assert (
        conv.convert('<video><source src="javascript:alert(1)"><source src="https://example.org/v.mp4">Watch</video>')
        == "[Watch](https://example.org/v.mp4)"
    )
    assert (
        conv.convert('<video poster="javascript:alert(1)" src="https://example.org/v.mp4">Watch</video>')
        == "[Watch](https://example.org/v.mp4)"
    )
    assert conv.convert('<video poster="javascript:alert(1)">Watch</video>') == "Watch"

    # M3: boundary ASCII newlines preserved as space in _collapse_edge_ws().
    m3_cases = [
        ("<p><del><code>100</code>\n</del>99 USD</p>", "~~`100`~~ 99 USD", "~~`100`~~ 99 USD"),
        ("<p>99<del>\n<code>100</code></del> USD</p>", "99 ~~`100`~~ USD", "99 ~~`100`~~ USD"),
        ("<p><del>100.\n</del>99 USD</p>", "~~100.~~ 99 USD", "~~100.~~ 99 USD"),
        ("<p><b>100.\n</b>99 USD</p>", "**100.** 99 USD", "**100.** 99 USD"),
        ("<p>99<b>\n.100</b> USD</p>", "99 **.100** USD", "99 **.100** USD"),
    ]
    for snippet, exp_article, exp_full in m3_cases:
        doc_art = extract_html(_wrap_article(snippet), url=base_url, mode="article")
        assert exp_article in doc_art.content, f"article {snippet!r}: {doc_art.content!r}"
        doc_full = extract_html(_wrap_article(snippet), url=base_url, mode="full")
        assert exp_full in doc_full.content, f"full {snippet!r}: {doc_full.content!r}"

    # M4: <a> and Stage 2 <q> punctuation wrapping in Pass 2.
    m4_both_cases = [
        ('<p><a href="/buy">100</a><b>.99</b> USD</p>', "[100](https://example.org/buy)**.99** USD"),
        ('<p><b>100.</b><a href="/buy">99</a> USD</p>', "**100.**[99](https://example.org/buy) USD"),
        ('<p><a href="/buy"><b>100.</b></a>99 USD</p>', "[**100.**](https://example.org/buy)99 USD"),
        ('<p>99<a href="/buy"><b>.100</b></a> USD</p>', "99[**.100**](https://example.org/buy) USD"),
        ('<p><a href="/buy">100<b>.99</b></a> USD</p>', "[100 **.99**](https://example.org/buy) USD"),
        ('<p><a href="/buy"><b>100.</b>99</a> USD</p>', "[**100.** 99](https://example.org/buy) USD"),
    ]
    for snippet, expected in m4_both_cases:
        for mode in ("article", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    for snippet, expected in (
        ('<p><a href="/buy">100<b>.99</b></a></p>', "[100 **.99**](https://example.org/buy)"),
        ('<p><a href="/buy"><b>100.</b>99</a></p>', "[**100.** 99](https://example.org/buy)"),
    ):
        doc_full = extract_html(_wrap_article(snippet), url=base_url, mode="full")
        assert expected in doc_full.content, f"full {snippet!r}: {doc_full.content!r}"

    doc_q_full = extract_html(_wrap_article("<p><q>100</q><b>.99</b> USD</p>"), url=base_url, mode="full")
    assert '"100"**.99** USD' in doc_q_full.content, doc_q_full.content
    doc_q_art = extract_html(_wrap_article("<p><q>100</q><b>.99</b> USD</p>"), url=base_url, mode="article")
    assert "100 **.99** USD" in doc_q_art.content, doc_q_art.content

    # M5: inline <figure>/<figcaption> and block <div> inside inline formatting.
    # Round 86 H2: <figure>/<div> close <p> in HTML5, so wrap these blocks in <div>.
    m5_cases = [
        (
            '<div><del><figure><img src="i.png" alt="100"><figcaption>old</figcaption></figure></del> 99 USD</div>',
            "~~100 old~~ 99 USD",
            "~~![100](https://example.org/a/i.png) old~~ 99 USD",
        ),
        (
            '<div><del><figure><figcaption>old</figcaption><img src="i.png" alt="100"></figure></del> 99 USD</div>',
            "~~old 100~~ 99 USD",
            "~~old ![100](https://example.org/a/i.png)~~ 99 USD",
        ),
        (
            "<div><del><figure><figcaption>old</figcaption></figure></del> 99 USD</div>",
            "~~old~~ 99 USD",
            "~~old~~ 99 USD",
        ),
        (
            '<div><b><figure><img src="i.png" alt="100"><figcaption>old</figcaption></figure></b> 99 USD</div>',
            "**old** 99 USD",
            "**![100](https://example.org/a/i.png) old** 99 USD",
        ),
        (
            "<div><del><div>100</div><div>old</div></del> 99 USD</div>",
            "~~100 old~~ 99 USD",
            "~~100 old~~ 99 USD",
        ),
    ]
    for snippet, exp_article, exp_full in m5_cases:
        doc_art = extract_html(_wrap_article(snippet), url=base_url, mode="article")
        assert _analyze_fences(doc_art.content) == (0, False), doc_art.content
        assert exp_article in doc_art.content, f"article {snippet!r}: {doc_art.content!r}"
        doc_full = extract_html(_wrap_article(snippet), url=base_url, mode="full")
        assert _analyze_fences(doc_full.content) == (0, False), doc_full.content
        assert exp_full in doc_full.content, f"full {snippet!r}: {doc_full.content!r}"

    # Deterministic O(N) sys.settrace checks for _find_videos_with_media and _inline_figures_inside_inline_formatting.
    tracked_vid = {_find_videos_with_media.__code__.co_filename}
    vid_counts: list[int] = []
    for n in (256, 512, 1024):
        root = lxml.html.Element("body")
        cur = root
        for _ in range(n):
            vid = lxml.html.Element("video")
            cur.append(vid)
            cur = vid
        src = lxml.html.Element("source", src="v.mp4")
        cur.append(src)
        lines = 0

        def _vid_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_vid:  # type: ignore[attr-defined]
                lines += 1
            return _vid_tracer

        old_trace = sys.gettrace()
        sys.settrace(_vid_tracer)
        try:
            found = _find_videos_with_media(root)
        finally:
            sys.settrace(old_trace)
        assert len(found) == n
        vid_counts.append(lines)
    assert vid_counts[0] > 0
    assert vid_counts[1] < vid_counts[0] * 2.5, vid_counts
    assert vid_counts[2] < vid_counts[1] * 2.5, vid_counts

    tracked_fig = {_inline_figures_inside_inline_formatting.__code__.co_filename}
    fig_counts: list[int] = []
    for n in (256, 512, 1024):
        root = lxml.html.Element("body")
        d = lxml.html.Element("del")
        fig = lxml.html.Element("figure")
        first = lxml.html.Element("span")
        first.text = "100"
        fig.append(first)
        for _ in range(n):
            fig.append(lxml.html.Element("span"))
        cap = lxml.html.Element("figcaption")
        cap.text = "old"
        fig.append(cap)
        for _ in range(n):
            fig.append(lxml.html.Element("span"))
        last = lxml.html.Element("span")
        last.text = "end"
        fig.append(last)
        d.append(fig)
        root.append(d)
        lines = 0

        def _fig_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_fig:  # type: ignore[attr-defined]
                lines += 1
            return _fig_tracer

        old_trace = sys.gettrace()
        sys.settrace(_fig_tracer)
        try:
            _inline_figures_inside_inline_formatting(root, stage2=True)
        finally:
            sys.settrace(old_trace)
        assert cap.getprevious().tail == " "
        assert cap.tail == " "
        fig_counts.append(lines)
    assert fig_counts[0] > 0
    assert fig_counts[1] < fig_counts[0] * 2.5, fig_counts
    assert fig_counts[2] < fig_counts[1] * 2.5, fig_counts

    # Inline-context (h1..h6, td, th) media suppression in Stage 2.
    inline_media_cases = [
        ('<h1>100<img src="i.png" alt=""><b>.99</b> USD</h1>', "# 100 **.99** USD"),
        ('<h1>100<a href="/buy"><img src="i.png" alt=""></a><b>.99</b> USD</h1>', "# 100 **.99** USD"),
        (
            '<table><tr><th>Col</th></tr><tr><td>100<a href="/buy"><img src="i.png" alt=""></a><b>.99</b> USD</td></tr></table>',
            "| 100 **.99** USD |",
        ),
        (
            '<table><tr><th>Col</th></tr><tr><td>100<video src="v.mp4"></video><b>.99</b> USD</td></tr></table>',
            "| 100 **.99** USD |",
        ),
        ('<h1><img src="i.png" alt="100"><b>.99</b> USD</h1>', "# 100 **.99** USD"),
        (
            '<table><tr><th>Col</th></tr><tr><td><del>100</del><video src="v.mp4"></video>~ 99 USD</td></tr></table>',
            r"| ~~100~~\~ 99 USD |",
        ),
        (
            '<table><tr><th>Col</th></tr><tr><td><del>100</del><img src="i.png" alt="">~ 99 USD</td></tr></table>',
            r"| ~~100~~\~ 99 USD |",
        ),
    ]
    for snippet, expected_full in inline_media_cases:
        doc = extract_html(_wrap_article(snippet), url=base_url, mode="full")
        assert _analyze_fences(doc.content) == (0, False), f"{snippet!r}: {doc.content!r}"
        assert expected_full in doc.content, f"{snippet!r}: {doc.content!r}"


def test_round50_regressions() -> None:
    import sys

    from tls_extract.extractors import format_md_url
    from tls_extract.extractors.html import _analyze_fences, _SafeFenceMarkdownConverter

    filler_intro = (
        "This is a comprehensive technical article explaining how CommonMark URL formatting, "
        "tilde barriers, inline blank-line collapsing, video fallback normalization, table "
        "headers after captions, ordered list scaling, and emphasis merging behave."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R50</title></head><body><article>"
            f"<h1>R50</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    base_url = "https://example.org/a/page"

    # M4: format_md_url unit tests + wiring in links, images, videos.
    assert format_md_url("") == ""
    assert format_md_url("https://example.org/Part(1).pdf") == "https://example.org/Part(1).pdf"
    assert format_md_url("https://example.org/a b.pdf") == "<https://example.org/a b.pdf>"
    assert format_md_url("https://example.org/a(b") == "<https://example.org/a(b>"
    assert format_md_url("https://example.org/a)b") == "<https://example.org/a)b>"
    assert format_md_url("https://example.org/a<b\\c>d") == "<https://example.org/a%3Cb%5Cc%3Ed>"
    assert format_md_url("<foo") == "<%3Cfoo>"

    m4_url_cases = [
        ('<p><a href="Part(1).pdf">Doc</a></p>', "[Doc](https://example.org/a/Part(1).pdf)"),
        ('<p><a href="a b.pdf">Doc</a></p>', "[Doc](https://example.org/a/a%20b.pdf)"),
        ('<p><a href="a(b">Doc</a></p>', "[Doc](<https://example.org/a/a(b>)"),
        ('<p><img src="a b.png" alt="Pic"></p>', "![Pic](https://example.org/a/a%20b.png)"),
        (
            '<p><video src="a b.mp4" poster="p c.jpg">Watch</video></p>',
            "[![Watch](https://example.org/a/p%20c.jpg)](https://example.org/a/a%20b.mp4)",
        ),
    ]
    for snippet, expected in m4_url_cases:
        doc = extract_html(_wrap_article(snippet), url=base_url, mode="full")
        assert _analyze_fences(doc.content) == (0, False), doc.content
        assert expected in doc.content, f"{snippet!r}: {doc.content!r}"
    raw_conv = _SafeFenceMarkdownConverter()
    assert raw_conv.convert('<a href="https://example.org/a b.pdf">Doc</a>') == "[Doc](<https://example.org/a b.pdf>)"
    assert raw_conv.convert('<img src="https://example.org/a b.png" alt="Pic">') == "![Pic](<https://example.org/a b.png>)"
    assert (
        raw_conv.convert('<video src="https://example.org/a b.mp4" poster="https://example.org/p c.jpg">Watch</video>')
        == "[![Watch](<https://example.org/p c.jpg>)](<https://example.org/a b.mp4>)"
    )

    # M1: inverted Stage 2 tilde barriers (custom elements, sub/sup, href-less <a>, media-less <video>).
    m1_cases = [
        ("<p>~<price-tag></price-tag><del>100</del> 99 USD</p>", r"\~~~100~~ 99 USD"),
        ("<p><del>100</del><sup>~</sup> 99 USD</p>", r"~~100~~\~ 99 USD"),
        ("<p><del>100</del><sub>~</sub> 99 USD</p>", r"~~100~~\~ 99 USD"),
        ("<p><price-tag>~</price-tag><del>100</del> 99 USD</p>", r"\~~~100~~ 99 USD"),
        ("<p>~<price-tag>ok</price-tag><del>100</del> 99 USD</p>", "~ok~~100~~ 99 USD"),
        ('<p>~<a name="x"></a><del>100</del> 99 USD</p>', r"\~~~100~~ 99 USD"),
        ("<p>~<video></video><del>100</del> 99 USD</p>", r"\~~~100~~ 99 USD"),
    ]
    for snippet, expected in m1_cases:
        doc = extract_html(_wrap_article(snippet), url=base_url, mode="full")
        assert _analyze_fences(doc.content) == (0, False), f"{snippet!r}: {doc.content!r}"
        assert expected in doc.content, f"{snippet!r}: {doc.content!r}"

    # M2: whitespace-only blank lines (<br><br>) collapsed inside inline formatting; single <br> kept.
    doc_br2 = extract_html(_wrap_article("<p><del>100<br><br>old</del> 99 USD</p>"), url=base_url, mode="full")
    assert "~~100 old~~ 99 USD" in doc_br2.content, doc_br2.content
    doc_br1 = extract_html(_wrap_article("<p><del>100<br>old</del> 99 USD</p>"), url=base_url, mode="full")
    assert "~~100\nold~~ 99 USD" in doc_br1.content, doc_br1.content
    doc_q_br2 = extract_html(_wrap_article("<p><q>100<br><br>old</q></p>"), url=base_url, mode="full")
    assert '"100 old"' in doc_q_br2.content, doc_q_br2.content

    # M3: <video> fallback content, nested <a> unwrap, <a> wrapping <video>, flanking inside <video>.
    m3_vid_cases = [
        (
            '<p><video src="v.mp4">100<del>.99</del> USD</video></p>',
            "[100 ~~.99~~ USD](https://example.org/a/v.mp4)",
        ),
        (
            '<p><video src="v.mp4">See <a href="fallback.mov">here</a></video></p>',
            "[See here](https://example.org/a/v.mp4)",
        ),
        (
            '<p>before<video src="v.mp4"> Watch<br><br>now </video>after</p>',
            "before [Watch now](https://example.org/a/v.mp4) after",
        ),
        (
            '<p><a href="/x"><video poster="p.jpg" src="v.mp4">Watch</video></a></p>',
            "[![Watch](https://example.org/a/p.jpg)](https://example.org/x)",
        ),
        (
            '<p><a href="/x"><video src="v.mp4">Watch</video></a></p>',
            "[Watch](https://example.org/x)",
        ),
    ]
    for snippet, expected in m3_vid_cases:
        doc = extract_html(_wrap_article(snippet), url=base_url, mode="full")
        assert _analyze_fences(doc.content) == (0, False), f"{snippet!r}: {doc.content!r}"
        assert expected in doc.content, f"{snippet!r}: {doc.content!r}"

    conv = _SafeFenceMarkdownConverter()
    assert (
        conv.convert('<video src="https://example.org/v.mp4"><a href="https://example.org/f">here</a></video>')
        == "[here](https://example.org/v.mp4)"
    )
    assert (
        conv.convert('<video src="https://example.org/v.mp4"><video src="https://example.org/v2.mp4">inner</video></video>')
        == "[inner](https://example.org/v.mp4)"
    )

    # M5: separate BOTH promoted <figure> and <figcaption> with a single space (no double space).
    # Round 86 H2: <figure> closes <p> in HTML5, so wrap <del><figure> in <div>.
    m5_cases = [
        (
            '<div><del><figure><img src="i1.png" alt="100"></figure><figure><img src="i2.png" alt="200"></figure></del> 99 USD</div>',
            "~~100 200~~ 99 USD",
            "~~![100](https://example.org/a/i1.png) ![200](https://example.org/a/i2.png)~~ 99 USD",
        ),
        (
            '<div><del><figure><img src="i.png" alt="100"><figcaption>old</figcaption></figure><span></span><figcaption>extra</figcaption></del> 99 USD</div>',
            "~~100 old extra~~ 99 USD",
            "~~![100](https://example.org/a/i.png) old extra~~ 99 USD",
        ),
    ]
    for snippet, exp_art, exp_full in m5_cases:
        doc_art = extract_html(_wrap_article(snippet), url=base_url, mode="article")
        assert _analyze_fences(doc_art.content) == (0, False), doc_art.content
        assert exp_art in doc_art.content, f"article {snippet!r}: {doc_art.content!r}"
        assert "  " not in exp_art
        doc_full = extract_html(_wrap_article(snippet), url=base_url, mode="full")
        assert _analyze_fences(doc_full.content) == (0, False), doc_full.content
        assert exp_full in doc_full.content, f"full {snippet!r}: {doc_full.content!r}"

    # M6: convert_tr when <caption> or <colgroup> precedes first <tr> / <tbody>.
    m6_cases = [
        (
            "<table><caption>Rates</caption><tr><th>Plan</th><th>Fee</th></tr><tr><td>A</td><td>1</td></tr></table>",
            "Rates\n\n| Plan | Fee |\n| --- | --- |\n| A | 1 |",
        ),
        (
            "<table><caption>Rates</caption><tbody><tr><th>Plan</th><th>Fee</th></tr><tr><td>A</td><td>1</td></tr></tbody></table>",
            "Rates\n\n| Plan | Fee |\n| --- | --- |\n| A | 1 |",
        ),
        (
            "<table><caption>Rates</caption><tbody><tr><td>A</td><td>1</td></tr></tbody></table>",
            "Rates\n\n|  |  |\n| --- | --- |\n| A | 1 |",
        ),
        (
            "<table><colgroup><col><col></colgroup><tr><th>Plan</th><th>Fee</th></tr><tr><td>A</td><td>1</td></tr></table>",
            "| Plan | Fee |\n| --- | --- |\n| A | 1 |",
        ),
        (
            "<table><tbody><tr><th>H</th></tr></tbody><tbody><tr><td>V</td></tr></tbody></table>",
            "| H |\n| --- |\n| V |",
        ),
        (
            "<table><caption>Rates</caption><tfoot><tr><td>Total</td><td>19</td></tr></tfoot><tbody><tr><td>A</td><td>19</td></tr></tbody></table>",
            "Rates\n\n|  |  |\n| --- | --- |\n| Total | 19 |\n| A | 19 |",
        ),
    ]
    for snippet, expected in m6_cases:
        doc = extract_html(_wrap_article(snippet), url=base_url, mode="full")
        assert expected in doc.content, f"{snippet!r}: {doc.content!r}"
        assert sum(1 for ln in doc.content.splitlines() if ln.startswith("| ---")) == 1, (
            f"{snippet!r}: {doc.content!r}"
        )

    # L1: flatten & merge adjacent equivalent bold/italic emphasis in Stage 2.
    l1_cases = [
        ("<p><b>100</b><strong>99</strong></p>", "**10099**"),
        ("<p><b>100</b> <strong>99</strong></p>", "**100** **99**"),
        ("<p><em>100</em><i>99</i></p>", "*10099*"),
        ("<p><b><strong>100</strong></b></p>", "**100**"),
        ("<p><b><i>100</i></b><strong><i>99</i></strong></p>", "***10099***"),
    ]
    for snippet, expected in l1_cases:
        doc = extract_html(_wrap_article(snippet), url=base_url, mode="full")
        assert expected in doc.content, f"{snippet!r}: {doc.content!r}"

    # Same-asterisk-delimiter pending_close separation across article and full.
    for snippet, expected in (
        ("<p><b>100.</b><i>99</i> USD</p>", "**100.** *99* USD"),
        ("<p><i>100.</i><b>99</b> USD</p>", "*100.* **99** USD"),
        ("<p><b>100</b><i>99</i> USD</p>", "**100***99* USD"),
    ):
        for mode in ("article", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    # M7: O(N) convert_li() with <ol start="...">, nested <ul>, and deterministic sys.settrace scaling check.
    doc_ol = extract_html(
        _wrap_article('<ol start="3"><li>first</li><li>second</li><li>third</li></ol><ul><li>a<ul><li>b</li></ul></li></ul>'),
        url=base_url,
        mode="full",
    )
    assert "3. first\n4. second\n5. third" in doc_ol.content, doc_ol.content
    assert "- a\n  - b" in doc_ol.content, doc_ol.content

    tracked_li = {_SafeFenceMarkdownConverter.convert_li.__code__.co_filename}
    li_counts: list[int] = []
    for n in (256, 512, 1024):
        ol_html = "<ol>" + "".join(f"<li>item {i}</li>" for i in range(n)) + "</ol>"
        li_conv = _SafeFenceMarkdownConverter(heading_style="ATX", bullets="-")
        lines = 0

        def _li_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_li:  # type: ignore[attr-defined]
                lines += 1
            return _li_tracer

        old_trace = sys.gettrace()
        sys.settrace(_li_tracer)
        try:
            rendered = li_conv.convert(ol_html)
        finally:
            sys.settrace(old_trace)
        assert f"{n}. item {n - 1}" in rendered
        li_counts.append(lines)
    assert li_counts[0] > 0
    assert li_counts[1] < li_counts[0] * 2.5, li_counts
    assert li_counts[2] < li_counts[1] * 2.5, li_counts


def test_round51_regressions() -> None:
    import sys

    from tls_extract.extractors import _iter_markdown_segments
    from tls_extract.extractors.html import (
        _analyze_fences,
        _collapse_inline_blank_lines,
        _escape_md_link_label_md,
        _escape_md_plain_bracket_label,
        _SafeFenceMarkdownConverter,
    )

    filler_intro = (
        "This is a comprehensive technical article explaining how nested video links, "
        "inline block-interrupting breaks, table captions and spans, link label escaping, "
        "promoted figure boundaries, and ASCII integer attribute parsing behave."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R51</title></head><body><article>"
            f"<h1>R51</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    base_url = "https://example.org/a/page"

    # M1: <a href="watch"><video src="v.mp4"></video></a> + <a name> + empty <video> inside <a>.
    m1_html = _wrap_article(
        '<p>~<a href="watch"><video src="v.mp4"></video></a><del>100</del> 99 USD</p>'
        "<p>Following paragraph.</p>"
    )
    doc_m1 = extract_html(m1_html, url=base_url, mode="full")
    assert _analyze_fences(doc_m1.content) == (0, False), doc_m1.content
    assert "[https://example.org/a/v.mp4](https://example.org/a/watch)~~100~~ 99 USD" in doc_m1.content, doc_m1.content
    prose_m1 = "".join(t for k, t in _iter_markdown_segments(doc_m1.content) if k == "prose")
    assert "Following paragraph." in prose_m1

    doc_m1_name = extract_html(
        _wrap_article('<p><a name="x"><video src="v.mp4"></video></a></p>'),
        url=base_url,
        mode="full",
    )
    assert "[](https://example.org/a/v.mp4)" in doc_m1_name.content, doc_m1_name.content

    doc_m1_empty = extract_html(
        _wrap_article('<p>~<a href="watch"><video></video></a><del>100</del> 99 USD</p>'),
        url=base_url,
        mode="full",
    )
    assert _analyze_fences(doc_m1_empty.content) == (0, False), doc_m1_empty.content
    assert r"\~~~100~~ 99 USD" in doc_m1_empty.content, doc_m1_empty.content

    conv = _SafeFenceMarkdownConverter()
    assert (
        conv.convert('<a name="x"><video src="https://example.org/v.mp4"></video></a>')
        == "[](https://example.org/v.mp4)"
    )

    # M2: deterministic O(N) sys.settrace on <video> containing n links <a>.
    tracked_html = {_SafeFenceMarkdownConverter._ancestor_video_emits_link.__code__.co_filename}
    vid_a_counts: list[int] = []
    for n in (64, 128, 256):
        html_va = '<video src="https://example.org/v.mp4">' + "".join(
            f'<a href="https://example.org/{i}">link{i}</a> ' for i in range(n)
        ) + "</video>"
        c_va = _SafeFenceMarkdownConverter()
        lines = 0

        def _va_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_html:  # type: ignore[attr-defined]
                lines += 1
            return _va_tracer

        old_trace = sys.gettrace()
        sys.settrace(_va_tracer)
        try:
            rendered = c_va.convert(html_va)
        finally:
            sys.settrace(old_trace)
        assert rendered.startswith("[link0 ")
        vid_a_counts.append(lines)
    assert vid_a_counts[0] > 0
    assert vid_a_counts[1] < vid_a_counts[0] * 2.5, vid_a_counts
    assert vid_a_counts[2] < vid_a_counts[1] * 2.5, vid_a_counts

    # M3: deterministic O(N) sys.settrace on _collapse_inline_blank_lines with many spaces + single <br>.
    ws_counts: list[int] = []
    for n in (1024, 2048, 4096):
        sample = "100" + (" " * n) + "\n" + (" " * n) + "old"
        lines = 0

        def _ws_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_html:  # type: ignore[attr-defined]
                lines += 1
            return _ws_tracer

        old_trace = sys.gettrace()
        sys.settrace(_ws_tracer)
        try:
            out = _collapse_inline_blank_lines(sample)
        finally:
            sys.settrace(old_trace)
        assert out == sample
        ws_counts.append(lines)
    assert ws_counts[0] > 0
    assert ws_counts[1] < ws_counts[0] * 2.5, ws_counts
    assert ws_counts[2] < ws_counts[1] * 2.5, ws_counts

    # M4: Stage 1 & Stage 2 <caption> hoisted before table with single separator row.
    cap_table = "<table><caption>Rates</caption><tr><th>Plan</th><th>Fee</th></tr><tr><td>A</td><td>19</td></tr></table>"
    for mode in ("article", "full"):
        doc = extract_html(_wrap_article(cap_table), url=base_url, mode=mode)
        c = doc.content
        assert "Rates" in c and c.index("Rates") < c.index("Plan"), f"{mode}: {c!r}"
        sep_lines = [ln for ln in c.splitlines() if ln.startswith(("| ---", "|---"))]
        assert len(sep_lines) == 1, f"{mode}: {c!r}"
        assert "Plan | Fee" in c and "A | 19" in c, f"{mode}: {c!r}"

    # M5: uneven table padding + rowspan="2" in Stage 2 (and clean output in Stage 1).
    uneven_table = "<table><tr><th>Plan</th></tr><tr><td>Standard</td><td>19 USD</td></tr></table>"
    doc_un_full = extract_html(_wrap_article(uneven_table), url=base_url, mode="full")
    assert "| Plan |  |\n| --- | --- |\n| Standard | 19 USD |" in doc_un_full.content, doc_un_full.content
    doc_un_art = extract_html(_wrap_article(uneven_table), url=base_url, mode="article")
    assert "Standard" in doc_un_art.content and "19 USD" in doc_un_art.content, doc_un_art.content

    rs_table = '<table><tr><th rowspan="2">Plan</th><th>Price</th></tr><tr><td>29 USD</td></tr></table>'
    doc_rs_full = extract_html(_wrap_article(rs_table), url=base_url, mode="full")
    assert "| Plan | Price |\n| --- | --- |\n|  | 29 USD |" in doc_rs_full.content, doc_rs_full.content
    doc_rs_art = extract_html(_wrap_article(rs_table), url=base_url, mode="article")
    assert "29 USD" in doc_rs_art.content, doc_rs_art.content

    # M6: block-interrupting single <br> collapsed to space across article and full; harmless <br> kept.
    m6_cases = [
        (
            '<p>Read <a href="plan.pdf">Options<br>1. Standard</a> for full details.</p>',
            "Read [Options 1. Standard](https://example.org/a/plan.pdf) for full details.",
        ),
        ("<p><del>old<br>- price</del> 99 USD</p>", "~~old - price~~ 99 USD"),
        (
            '<p>Read <a href="plan.pdf">Options<br># Heading</a> for full details.</p>',
            "Read [Options # Heading](https://example.org/a/plan.pdf) for full details.",
        ),
        ("<p><del>old<br>&gt; quote</del> 99 USD</p>", "~~old > quote~~ 99 USD"),
        ("<p><del>old<br>---</del> 99 USD</p>", "~~old ---~~ 99 USD"),
    ]
    for snippet, expected in m6_cases:
        for mode in ("article", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert _analyze_fences(doc.content) == (0, False), f"{mode} {snippet!r}: {doc.content!r}"
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    doc_br_ctrl = extract_html(_wrap_article("<p><del>100<br>old</del> 99 USD</p>"), url=base_url, mode="full")
    assert "~~100\nold~~ 99 USD" in doc_br_ctrl.content, doc_br_ctrl.content

    # M7: link & image label escaping + title newline normalization + O(N) "![" * n + "]".
    assert _escape_md_plain_bracket_label("A]B") == r"A\]B"
    assert _escape_md_plain_bracket_label("Path\\") == r"Path\\"
    assert _escape_md_plain_bracket_label("A\\]B") == r"A\\\]B"
    assert _escape_md_plain_bracket_label("C:\\temp") == r"C:\temp"

    m7_cases = [
        ('<p><a href="page.pdf">1] Documentation</a> USD</p>', r"[1\] Documentation](https://example.org/a/page.pdf) USD"),
        ('<p><img src="i.png" alt="A]B"></p>', r"![A\]B](https://example.org/a/i.png)"),
        ('<p><a href="page.pdf" title="Line1\n\nLine2">Doc</a> USD</p>', '[Doc](https://example.org/a/page.pdf "Line1 Line2") USD'),
        ('<p><a href="page.pdf">Path\\</a> USD</p>', r"[Path\\](https://example.org/a/page.pdf) USD"),
        ('<p><a href="page.pdf"><code>a]b</code></a> USD</p>', "[`a]b`](https://example.org/a/page.pdf) USD"),
        ('<p><a href="page.pdf"><img src="i.png" alt="A]B"></a> USD</p>', r"[![A\]B](https://example.org/a/i.png)](https://example.org/a/page.pdf) USD"),
    ]
    for snippet, expected in m7_cases:
        doc = extract_html(_wrap_article(snippet), url=base_url, mode="full")
        assert _analyze_fences(doc.content) == (0, False), doc.content
        assert expected in doc.content, f"{snippet!r}: {doc.content!r}"

    doc_bs_art = extract_html(
        _wrap_article('<p>Read <a href="page.pdf">Path\\</a> for full details.</p>'),
        url=base_url,
        mode="article",
    )
    assert r"Read [Path\\](https://example.org/a/page.pdf) for full details." in doc_bs_art.content, doc_bs_art.content

    esc_counts: list[int] = []
    for n in (512, 1024, 2048):
        hostile = "![" * n + "]"
        lines = 0

        def _esc_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_html:  # type: ignore[attr-defined]
                lines += 1
            return _esc_tracer

        old_trace = sys.gettrace()
        sys.settrace(_esc_tracer)
        try:
            escaped = _escape_md_link_label_md(hostile)
        finally:
            sys.settrace(old_trace)
        assert escaped == r"!\[" * n + r"\]"
        esc_counts.append(lines)
    assert esc_counts[0] > 0
    assert esc_counts[1] < esc_counts[0] * 2.5, esc_counts
    assert esc_counts[2] < esc_counts[1] * 2.5, esc_counts

    # M8: promoted <figure>/<figcaption> boundaries propagated through wrapper <span>.
    # Round 86 H2: <figure> closes <p> in HTML5, so wrap <del><span><figure> in <div>.
    m8_html = _wrap_article(
        "<div><del><span><figure><figcaption>100</figcaption></figure></span>"
        "<span><figure><figcaption>200</figcaption></figure></span></del> 99 USD</div>"
    )
    for mode in ("article", "full"):
        doc = extract_html(m8_html, url=base_url, mode=mode)
        assert "~~100 200~~ 99 USD" in doc.content, f"{mode}: {doc.content!r}"

    # M9 + L1: safe ASCII integer parsing + <li value> + <ol reversed> + negative start.
    m9_cases = [
        ('<ol start="²"><li>First</li></ol>', "1. First"),
        ('<table><tr><td colspan="²">One</td></tr></table>', "| One |"),
        ('<table><tr><td rowspan="²">One</td></tr></table>', "| One |"),
        ('<ol start="3"><li>three</li><li value="7">seven</li><li>eight</li></ol>', "3. three\n7. seven\n8. eight"),
        ("<ol reversed><li>a</li><li>b</li><li>c</li></ol>", "3. a\n2. b\n1. c"),
        ('<ol start="-1"><li>a</li><li>b</li><li>c</li></ol>', "-1. a\n0. b\n1. c"),
    ]
    for snippet, expected in m9_cases:
        doc = extract_html(_wrap_article(snippet), url=base_url, mode="full")
        assert expected in doc.content, f"{snippet!r}: {doc.content!r}"


def test_round52_regressions() -> None:
    import sys

    import lxml.html

    from tls_extract.extractors.html import (
        _analyze_fences,
        _escape_md_link_label_md,
        _hoist_table_captions_for_stage1,
    )

    filler_intro = (
        "This is a comprehensive technical article explaining how strict linear link-label "
        "escaping, HTML5 table section span normalization, table delimiter interruption guards, "
        "literal exclamation escapes before links, and bounded ASCII integer parsing work."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R52</title></head><body><article>"
            f"<h1>R52</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    base_url = "https://example.org/a/page"
    tracked_html = {_escape_md_link_label_md.__code__.co_filename}

    # H1: provably strict O(N) _escape_md_link_label_md() on repeated incomplete image syntaxes.
    for label, pattern in (
        ("dest_open", "![a](x"),
        ("nested_lparen", "![a](("),
        ("angle_open", "![a](<x"),
        ("title_open", '![a](u "t'),
        ("bare_open", "!["),
    ):
        counts: list[int] = []
        for n in (256, 512, 1024):
            hostile = pattern * n + ("]" if label == "bare_open" else "")
            lines = 0

            def _tracer(frame: object, event: str, _arg: object) -> object:
                nonlocal lines
                if event == "line" and frame.f_code.co_filename in tracked_html:  # type: ignore[attr-defined]
                    lines += 1
                return _tracer

            old_trace = sys.gettrace()
            sys.settrace(_tracer)
            try:
                _escape_md_link_label_md(hostile)
            finally:
                sys.settrace(old_trace)
            counts.append(lines)
        assert counts[0] > 0, label
        assert counts[1] < counts[0] * 2.3, f"{label}: {counts}"
        assert counts[2] < counts[1] * 2.3, f"{label}: {counts}"

    # L2: inline code span containing ']' inside poster image alt text of video inside link.
    doc_l2 = extract_html(
        _wrap_article('<p>Read <a href="plan"><video poster="i.jpg" src="v.mp4"><code>a]b</code></video></a> now.</p>'),
        url=base_url,
        mode="full",
    )
    assert "[![`a]b`](https://example.org/a/i.jpg)](https://example.org/a/plan)" in doc_l2.content, doc_l2.content

    # M1: rowspan="0" and rowspan="5" clamped strictly to their own <tbody> section in Stage 1 & Stage 2.
    m1_table = (
        "<table>"
        "<thead><tr><th>Col1</th><th>Col2</th></tr></thead>"
        '<tbody><tr><td rowspan="0">A</td><td>10 USD</td></tr><tr><td>19 USD</td></tr></tbody>'
        '<tbody><tr><td rowspan="5">B</td><td>20 USD</td></tr><tr><td>29 USD</td></tr></tbody>'
        "<tbody><tr><td>C</td><td>30 USD</td></tr></tbody>"
        "</table>"
    )
    for mode in ("article", "full"):
        doc = extract_html(_wrap_article(m1_table), url=base_url, mode=mode)
        c = doc.content
        assert "19 USD" in c and "29 USD" in c and "30 USD" in c, f"{mode}: {c!r}"
        lines = [ln.strip() for ln in c.splitlines() if ln.strip().startswith("|")]
        assert len(lines) == 7, f"{mode}: {c!r}"
        # Row after rowspan="0" keeps 19 USD in column 2; row after rowspan="5" keeps 29 USD in column 2;
        # next <tbody> starts cleanly with C in column 1 and 30 USD in column 2.
        assert [x.strip() for x in lines[3].strip("|").split("|")] == ["", "19 USD"], f"{mode}: {lines[3]!r}"
        assert [x.strip() for x in lines[5].strip("|").split("|")] == ["", "29 USD"], f"{mode}: {lines[5]!r}"
        assert [x.strip() for x in lines[6].strip("|").split("|")] == ["C", "30 USD"], f"{mode}: {lines[6]!r}"

    # M2: multi-node prefix after <br> inside <a>.
    m2_html = _wrap_article('<p>Read <a href="plan">Cost<br><span>1</span>. Basic</a> for details.</p>')
    for mode in ("article", "full"):
        doc = extract_html(m2_html, url=base_url, mode=mode)
        assert _analyze_fences(doc.content) == (0, False), f"{mode}: {doc.content!r}"
        assert "Read [Cost 1. Basic](https://example.org/a/plan) for details." in doc.content, (
            f"{mode}: {doc.content!r}"
        )

    # M3: GFM table delimiter without outer pipes after <br> inside <a>.
    for delim in ("--- | ---", ":--- | ---:"):
        m3_html = _wrap_article(
            f'<p>Read <a href="plan">Cost | Plan<br>{delim}<br>10 | Basic</a> for details.</p>'
        )
        for mode in ("article", "full"):
            doc = extract_html(m3_html, url=base_url, mode=mode)
            assert _analyze_fences(doc.content) == (0, False), f"{mode}: {doc.content!r}"
            assert f"Read [Cost | Plan {delim}\n10 | Basic](https://example.org/a/plan) for details." in doc.content, (
                f"{mode} {delim!r}: {doc.content!r}"
            )

    # M4: literal '!' immediately before Markdown links escaped in both stages (real images untouched).
    m4_both_cases = [
        (
            '<p>New!<a href="plan">Read more</a> now.</p>',
            r"New\![Read more](https://example.org/a/plan) now.",
        ),
        (
            '<p><span>New!</span><a href="plan">Read</a> now.</p>',
            r"New\![Read](https://example.org/a/plan) now.",
        ),
        (
            '<p>New!<span><a href="plan">Read</a></span> now.</p>',
            r"New\![Read](https://example.org/a/plan) now.",
        ),
        (
            '<p>Alert!<sup><a href="plan">1</a></sup> now.</p>',
            r"Alert\!<sup>[1](https://example.org/a/plan)</sup> now.",
            r"Alert\![1](https://example.org/a/plan) now.",
        ),
    ]
    for case in m4_both_cases:
        if len(case) == 2:
            snippet, exp_art = case
            exp_full = exp_art
        else:
            snippet, exp_art, exp_full = case
        doc_art = extract_html(_wrap_article(snippet), url=base_url, mode="article")
        assert exp_art in doc_art.content, f"article {snippet!r}: {doc_art.content!r}"
        doc_full = extract_html(_wrap_article(snippet), url=base_url, mode="full")
        assert exp_full in doc_full.content, f"full {snippet!r}: {doc_full.content!r}"

    doc_m4_vid_a = extract_html(
        _wrap_article('<p>New!<a href="plan"><video src="v.mp4"></video></a> now.</p>'),
        url=base_url,
        mode="full",
    )
    assert r"New\![https://example.org/a/v.mp4](https://example.org/a/plan) now." in doc_m4_vid_a.content, (
        doc_m4_vid_a.content
    )
    doc_m4_vid = extract_html(
        _wrap_article('<p>New!<video src="v.mp4">Watch</video> now.</p>'),
        url=base_url,
        mode="full",
    )
    assert r"New\![Watch](https://example.org/a/v.mp4) now." in doc_m4_vid.content, doc_m4_vid.content
    doc_m4_img = extract_html(
        _wrap_article('<p>New!<img src="i.png" alt="Pic"> now.</p>'),
        url=base_url,
        mode="full",
    )
    assert "New!![Pic](https://example.org/a/i.png) now." in doc_m4_img.content, doc_m4_img.content
    doc_m4_poster = extract_html(
        _wrap_article('<p>New!<video poster="i.jpg">Watch</video> now.</p>'),
        url=base_url,
        mode="full",
    )
    assert "New!![Watch](https://example.org/a/i.jpg) now." in doc_m4_poster.content, doc_m4_poster.content

    # M5: safe ASCII integer parsing for >4300-digit attributes and leading zeros.
    z5000 = "0" * 5000
    n5000 = "9" * 5000
    m5_cases = [
        (f'<ol start="{z5000}1"><li>First</li></ol>', "1. First"),
        (f'<ol start="-{z5000}5"><li>Neg</li><li>Next</li></ol>', "-5. Neg\n-4. Next"),
        (f'<ol start="{n5000}"><li>Big</li></ol>', "1000000. Big"),
        (f'<ol start="-{n5000}"><li>Small</li></ol>', "-1000000. Small"),
        (f'<ol><li value="{z5000}7">Seven</li></ol>', "7. Seven"),
        (f'<ol><li value="-{z5000}3">Minus</li></ol>', "-3. Minus"),
        (f'<table><tr><td colspan="{z5000}1">One</td></tr></table>', "| One |"),
        (f'<table><tr><td colspan="{n5000}">Wide</td></tr></table>', "| Wide |"),
        (f'<table><tr><td rowspan="{z5000}1">R1</td></tr></table>', "| R1 |"),
        (f'<table><tr><td rowspan="{n5000}">RN</td></tr></table>', "| RN |"),
    ]
    for snippet, expected in m5_cases:
        doc = extract_html(_wrap_article(snippet), url=base_url, mode="full")
        assert expected in doc.content, f"{snippet[:40]!r}: {doc.content[:200]!r}"

    # M6: deterministic O(N) sys.settrace for _hoist_table_captions_for_stage1().
    cap_counts: list[int] = []
    for n in (200, 400, 800):
        body = lxml.html.Element("body")
        for i in range(n):
            tbl = lxml.html.Element("table")
            cap = lxml.html.Element("caption")
            cap.text = f"Cap {i}"
            cap.tail = " "
            tbl.append(cap)
            tr = lxml.html.Element("tr")
            td = lxml.html.Element("td")
            td.text = f"V{i}"
            tr.append(td)
            tbl.append(tr)
            body.append(tbl)
        lines = 0

        def _cap_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_html:  # type: ignore[attr-defined]
                lines += 1
            return _cap_tracer

        old_trace = sys.gettrace()
        sys.settrace(_cap_tracer)
        try:
            _hoist_table_captions_for_stage1(body)
        finally:
            sys.settrace(old_trace)
        assert len(body.xpath(".//caption")) == 0
        assert len(body.xpath("./p")) == n
        cap_counts.append(lines)
    assert cap_counts[0] > 0
    assert cap_counts[1] < cap_counts[0] * 2.3, cap_counts
    assert cap_counts[2] < cap_counts[1] * 2.3, cap_counts

    # M7: Stage 1 caps at 100 cols (matching trafilatura._MAX_SPAN), Stage 2 at 1000 cols;
    # both preserve equal pipe counts and all overflow content, including uneven wide tables.
    hdr_cells = "".join('<th colspan="100">H</th>' for _ in range(10)) + "<th>Extra</th>"
    dat_cells = "".join('<td colspan="100">D</td>' for _ in range(10)) + "<td>19 USD</td>"
    wide_cases = [
        (f"<table><tr>{hdr_cells}</tr><tr>{dat_cells}</tr></table>", "19 USD"),
        (f"<table><tr><th>Plan</th><th>Price</th></tr><tr>{dat_cells}</tr></table>", "19 USD"),
        (f"<table><tr>{hdr_cells}</tr><tr><td>Basic</td><td>19 USD</td></tr></table>", "19 USD"),
    ]
    for tbl_html, marker in wide_cases:
        for mode, exp_pipes in (("article", [101, 101, 101]), ("full", [1001, 1001, 1001])):
            doc = extract_html(_wrap_article(tbl_html), url=base_url, mode=mode)
            tbl_lines = [ln for ln in doc.content.splitlines() if ln.startswith("|")]
            pipe_counts = [ln.count("|") for ln in tbl_lines]
            assert pipe_counts == exp_pipes, f"{mode}: {pipe_counts}"
            assert marker in doc.content, f"{mode}: missing {marker!r}"

    # 100% rowspan-occupied row + overflow cell still preserves trailing content in Stage 1.
    full_occ_table = (
        '<table><tr><th rowspan="2" colspan="100">Span</th></tr>'
        "<tr><td>OverFlowVal</td></tr></table>"
    )
    doc_occ = extract_html(_wrap_article(full_occ_table), url=base_url, mode="article")
    assert "OverFlowVal" in doc_occ.content, doc_occ.content

    # L1: multi-node trailing backslashes inside href'd <a> (doubled for exact CommonMark rendering).
    doc_l1_even = extract_html(
        _wrap_article('<p>Read <a href="plan">Path\\<span>\\</span></a> for details.</p>'),
        url=base_url,
        mode="article",
    )
    assert r"Read [Path\\\\](https://example.org/a/plan) for details." in doc_l1_even.content, doc_l1_even.content
    doc_l1_odd = extract_html(
        _wrap_article('<p>Read <a href="plan">Path\\\\<span>\\</span></a> for details.</p>'),
        url=base_url,
        mode="article",
    )
    assert r"Read [Path\\\\\\](https://example.org/a/plan) for details." in doc_l1_odd.content, doc_l1_odd.content


def test_round53_regressions() -> None:
    from tls_extract.extractors.html import _analyze_fences

    filler_intro = (
        "This is a comprehensive technical article explaining how raw HTML newlines inside "
        "inline link targets, stage-specific bang barriers, tall table rowspans above one "
        "thousand rows, and list flattening inside table cells behave."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R53</title></head><body><article>"
            f"<h1>R53</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    base_url = "https://example.org/a/page"

    # M1: raw HTML newlines inside protected Stage 1 inline targets + safe <br>\n controls.
    m1_cases = [
        (
            '<p>Read <a href="plan">Cost<br>\n<span>1</span>. Basic</a> today.</p>',
            "[Cost 1. Basic](https://example.org/a/plan)",
        ),
        (
            '<p>Read <a href="plan">Cost<br>\n# Basic</a> today.</p>',
            "[Cost # Basic](https://example.org/a/plan)",
        ),
        (
            '<p>Read <a href="plan">Cost | Plan<br>\n--- | ---<br>\n10 | Basic</a> today.</p>',
            "[Cost | Plan --- | ---\n 10 | Basic](https://example.org/a/plan)",
        ),
        (
            '<p>Read <a href="plan">Cost\n<span>1</span>. Basic</a> today.</p>',
            "[Cost 1. Basic](https://example.org/a/plan)",
        ),
        (
            "<p><del>Cost<br>\n<span>1</span>. Basic</del> 99 USD</p>",
            "~~Cost 1. Basic~~ 99 USD",
        ),
    ]
    for snippet, expected in m1_cases:
        for mode in ("auto", "article"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert _analyze_fences(doc.content) == (0, False), f"{mode} {snippet!r}: {doc.content!r}"
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    # Controls: harmless single <br>\n kept; double <br>\n<br>\n collapsed; inline code untouched.
    doc_ctrl_br = extract_html(
        _wrap_article('<p>Read <a href="plan">Line 1<br>\nLine 2</a> today.</p>'),
        url=base_url,
        mode="article",
    )
    assert "[Line 1\n Line 2](https://example.org/a/plan)" in doc_ctrl_br.content, doc_ctrl_br.content

    doc_ctrl_br2 = extract_html(
        _wrap_article('<p>Read <a href="plan">Cost<br>\n<br>\nLine 2</a> today.</p>'),
        url=base_url,
        mode="article",
    )
    assert "\n\nLine 2" not in doc_ctrl_br2.content, doc_ctrl_br2.content
    assert "Line 2](https://example.org/a/plan)" in doc_ctrl_br2.content, doc_ctrl_br2.content

    doc_ctrl_code = extract_html(
        _wrap_article('<p>Read <a href="plan"><code>a\nb</code></a> today.</p>'),
        url=base_url,
        mode="article",
    )
    assert "[`a b`](https://example.org/a/plan)" in doc_ctrl_code.content, doc_ctrl_code.content

    # M2: Stage 1 vs Stage 2 bang barriers + pass ordering (<q>, <label>, <time>, controls).
    for snippet in (
        '<p>New!<label><a href="plan">Read</a></label> today.</p>',
        '<p>New!<time><a href="plan">Read</a></time> today.</p>',
    ):
        for mode in ("auto", "article", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert r"New\![Read](https://example.org/a/plan)" in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    for mode in ("auto", "article"):
        doc_q1 = extract_html(
            _wrap_article('<p>New!<q><a href="plan">Read</a></q> today.</p>'),
            url=base_url,
            mode=mode,
        )
        assert r"New\![Read](https://example.org/a/plan)" in doc_q1.content, f"{mode}: {doc_q1.content!r}"
        doc_q2 = extract_html(
            _wrap_article('<p><q>New!</q><a href="plan">Read</a> today.</p>'),
            url=base_url,
            mode=mode,
        )
        assert r"New\![Read](https://example.org/a/plan)" in doc_q2.content, f"{mode}: {doc_q2.content!r}"

    doc_q_full = extract_html(
        _wrap_article('<p>New!<q><a href="plan">Read</a></q> today.</p>'),
        url=base_url,
        mode="full",
    )
    assert 'New!"[Read](https://example.org/a/plan)"' in doc_q_full.content, doc_q_full.content

    doc_lbl_for_art = extract_html(
        _wrap_article('<p>New!<label for="x"><a href="plan">Read</a></label> today.</p>'),
        url=base_url,
        mode="article",
    )
    assert "Read" not in doc_lbl_for_art.content, doc_lbl_for_art.content
    doc_lbl_for_full = extract_html(
        _wrap_article('<p>New!<label for="x"><a href="plan">Read</a></label> today.</p>'),
        url=base_url,
        mode="full",
    )
    assert r"New\![Read](https://example.org/a/plan)" in doc_lbl_for_full.content, doc_lbl_for_full.content

    doc_img_ctrl = extract_html(
        _wrap_article('<p>New!<img src="i.png" alt="Pic"> today.</p>'),
        url=base_url,
        mode="full",
    )
    assert "New!![Pic](https://example.org/a/i.png)" in doc_img_ctrl.content, doc_img_ctrl.content

    # M3: 1001-row <tbody> with rowspan="0" and rowspan="1001" + second <tbody>.
    for rs_val in ("0", "1001"):
        rows = [f'<tr><td rowspan="{rs_val}">Span</td><td>1 USD</td></tr>']
        rows.extend(f"<tr><td>{i} USD</td></tr>" for i in range(2, 1002))
        tall_table = (
            "<table>"
            "<thead><tr><th>Col1</th><th>Col2</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody>"
            "<tbody><tr><td>Other</td><td>FINAL</td></tr></tbody>"
            "</table>"
        )
        for mode in ("article", "full"):
            doc = extract_html(_wrap_article(tall_table), url=base_url, mode=mode)
            tlines = [ln.strip() for ln in doc.content.splitlines() if ln.strip().startswith("|")]
            assert [x.strip() for x in tlines[-3].strip("|").split("|")] == ["", "1000 USD"], (
                f"{mode} rs={rs_val}: {tlines[-3]!r}"
            )
            assert [x.strip() for x in tlines[-2].strip("|").split("|")] == ["", "1001 USD"], (
                f"{mode} rs={rs_val}: {tlines[-2]!r}"
            )
            assert [x.strip() for x in tlines[-1].strip("|").split("|")] == ["Other", "FINAL"], (
                f"{mode} rs={rs_val}: {tlines[-1]!r}"
            )

    # M4: lists inside Stage 1 & Stage 2 table cells (ul, ol, dl, nested ul, links/code, overflow).
    hdr_100 = "".join('<th colspan="100">H</th>' for _ in range(10))
    dat_100 = "".join('<td colspan="100">D</td>' for _ in range(10))
    m4_tables = [
        "<table><tr><th>Items</th></tr><tr><td><ul><li>19 USD</li><li>20 USD</li></ul></td></tr></table>",
        "<table><tr><th>Items</th></tr><tr><td><ol><li>19 USD</li><li>20 USD</li></ol></td></tr></table>",
        "<table><tr><th>Items</th></tr><tr><td><dl><dt>19 USD</dt><dd>20 USD</dd></dl></td></tr></table>",
        "<table><tr><th>Items</th></tr><tr><td><ul><li>19 USD<ul><li>20 USD</li></ul></li></ul></td></tr></table>",
        (
            "<table><tr><th>Items</th></tr><tr><td>"
            '<ul><li><a href="p1">19 USD</a></li><li><code>20 USD</code></li></ul>'
            "</td></tr></table>"
        ),
        (
            f"<table><tr>{hdr_100}<th>Items</th></tr>"
            f"<tr>{dat_100}<td><ul><li>19 USD</li><li>20 USD</li></ul></td></tr></table>"
        ),
    ]
    for tbl in m4_tables:
        for mode in ("article", "full"):
            doc = extract_html(_wrap_article(tbl), url=base_url, mode=mode)
            assert "19 USD" in doc.content and "20 USD" in doc.content, f"{mode}: {doc.content!r}"
            assert "19 USD20 USD" not in doc.content, f"{mode}: {doc.content!r}"


def test_round54_regressions() -> None:
    import re

    from tls_extract.extractors.html import _analyze_fences

    filler_intro = (
        "This is a comprehensive technical article explaining how nested lists inside "
        "table cells and prose, empty or whitespace-only HTML block elements, and "
        "Stage 1 dropped elements inside anchor links behave across extraction modes."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R54</title></head><body><article>"
            f"<h1>R54</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    base_url = "https://example.org/a/page"

    # MEDIUM-1: nested lists in table cells (and prose) keep separate numeric tokens 10, 20, 30.
    m1_table_cases = [
        "<table><tr><th>Qty</th></tr><tr><td><ul><li>10<ul><li>20</li></ul><span>30</span></li></ul></td></tr></table>",
        "<table><tr><th>Qty</th></tr><tr><td><ol><li>10<ol><li>20</li></ol><span>30</span></li></ol></td></tr></table>",
        "<table><tr><th>Qty</th></tr><tr><td><dl><dt>10</dt><dd>20</dd></dl><span>30</span></td></tr></table>",
        (
            "<table><tr><th>Qty</th></tr><tr><td>"
            '<span>10</span><a href="x"><ul><li>20</li></ul></a><span>30</span>'
            "</td></tr></table>"
        ),
    ]
    for tbl in m1_table_cases:
        for mode in ("auto", "article", "full"):
            doc = extract_html(_wrap_article(tbl), url=base_url, mode=mode)
            assert "2030" not in doc.content and "1020" not in doc.content, f"{mode} {tbl!r}: {doc.content!r}"
            for tok in ("10", "20", "30"):
                assert re.search(rf"\b{tok}\b", doc.content), f"{mode} missing {tok} in {doc.content!r}"

    doc_prose_nested = extract_html(
        _wrap_article("<ul><li>10<ul><li>20</li></ul><span>30</span></li></ul>"),
        url=base_url,
        mode="full",
    )
    assert "2030" not in doc_prose_nested.content, doc_prose_nested.content
    assert "- 10\n  - 20\n\n  30" in doc_prose_nested.content, doc_prose_nested.content

    # MEDIUM-2: empty/whitespace-only HTML blocks must not suppress !, ~, flanking *, or code-sep guards.
    empty_blocks = [
        "<article>\n</article>",
        "<div> </div>",
        "<p>   </p>",
        "<section><p> </p></section>",
        "<span><p> </p></span>",
        "<article><span> </span></article>",
        "<p><br></p>",
        "<div><br></div>",
    ]
    for blk in empty_blocks:
        # '!' before link across empty/ws block (replaced with " " or escaped, never "New![Read]").
        doc_bang = extract_html(
            _wrap_article(f'<div>New!{blk}<a href="plan">Read</a> today.</div>'),
            url=base_url,
            mode="full",
        )
        assert "New![Read]" not in doc_bang.content, f"full bang {blk!r}: {doc_bang.content!r}"
        assert re.search(r"New\\?!\s*\[Read\]\(https://example\.org/a/plan\)", doc_bang.content), (
            f"full bang {blk!r}: {doc_bang.content!r}"
        )
        # '~' before <del> across empty/ws block.
        doc_tilde = extract_html(
            _wrap_article(f"<div>~{blk}<del>100</del> 99 USD</div>"),
            url=base_url,
            mode="full",
        )
        assert _analyze_fences(doc_tilde.content) == (0, False), f"tilde {blk!r}: {doc_tilde.content!r}"
        assert (r"\~~~100~~" in doc_tilde.content) or ("~ ~~100~~" in doc_tilde.content), (
            f"tilde {blk!r}: {doc_tilde.content!r}"
        )
        # flanking <em> across empty/ws block.
        doc_flank = extract_html(
            _wrap_article(f"<div>a{blk}<em>(b)</em>c</div>"),
            url=base_url,
            mode="full",
        )
        assert "a *(b)* c" in doc_flank.content, f"flank {blk!r}: {doc_flank.content!r}"
        # adjacent <code> across empty/ws block.
        doc_code = extract_html(
            _wrap_article(f"<div><code>foo</code>{blk}<code>bar</code></div>"),
            url=base_url,
            mode="full",
        )
        assert "`foo``bar`" not in doc_code.content, f"code {blk!r}: {doc_code.content!r}"

    # Empty <h3></h3> is replaced with a space separator (no New![Read]); empty inline <span> still escapes \!.
    doc_h3_full = extract_html(
        _wrap_article('<div>New!<h3></h3><a href="plan">Read</a> today.</div>'),
        url=base_url,
        mode="full",
    )
    assert "New![Read]" not in doc_h3_full.content and "New! [Read](https://example.org/a/plan)" in doc_h3_full.content, (
        doc_h3_full.content
    )
    doc_span_empty = extract_html(
        _wrap_article('<div>New!<span></span><a href="plan">Read</a> today.</div>'),
        url=base_url,
        mode="full",
    )
    assert r"New\![Read](https://example.org/a/plan)" in doc_span_empty.content, doc_span_empty.content

    # Stage 1 checks for empty/ws <article>\n</article> and <h3></h3> before link.
    for blk in ("<article>\n</article>", "<h3></h3>"):
        for mode in ("auto", "article"):
            doc_s1 = extract_html(
                _wrap_article(f'<div>New!{blk}<a href="plan">Read</a> today.</div>'),
                url=base_url,
                mode=mode,
            )
            assert "New![Read]" not in doc_s1.content, f"{mode} {blk!r}: {doc_s1.content!r}"
            assert re.search(r"New\\?!\s*\[Read\]\(https://example\.org/a/plan\)", doc_s1.content), (
                f"{mode} {blk!r}: {doc_s1.content!r}"
            )

    # Controls: real <img> stays image; ws-only inline <span> </span> emits clean space without \!.
    doc_img = extract_html(
        _wrap_article('<div>New!<img src="i.png" alt="Pic"> today.</div>'),
        url=base_url,
        mode="full",
    )
    assert "New!![Pic](https://example.org/a/i.png)" in doc_img.content, doc_img.content
    doc_ws_span = extract_html(
        _wrap_article('<div>New!<span> </span><a href="plan">Read</a> today.</div>'),
        url=base_url,
        mode="full",
    )
    assert "New! [Read](https://example.org/a/plan)" in doc_ws_span.content, doc_ws_span.content
    assert r"\!" not in doc_ws_span.content, doc_ws_span.content

    # MEDIUM-3: Stage 1 _collect_inline_events() skips _STAGE1_DROPPED_TAGS subtrees.
    dropped_elems = [
        '<progress value="5" max="10">50%</progress>',
        "<audio>fallback</audio>",
        "<video>fallback</video>",
        '<label for="x">ok</label>',
    ]
    for elem in dropped_elems:
        for mode in ("auto", "article"):
            doc_br = extract_html(
                _wrap_article(f'<p>Read <a href="plan">Cost<br>\n{elem}1. Basic</a> today.</p>'),
                url=base_url,
                mode=mode,
            )
            assert "\n1. Basic" not in doc_br.content, f"{mode} {elem!r}: {doc_br.content!r}"
            assert "[Cost 1. Basic](https://example.org/a/plan)" in doc_br.content, (
                f"{mode} {elem!r}: {doc_br.content!r}"
            )
            doc_bs = extract_html(
                _wrap_article(f'<p>Read <a href="plan">Files C:\\{elem}</a> today.</p>'),
                url=base_url,
                mode=mode,
            )
            assert r"[Files C:\\](https://example.org/a/plan)" in doc_bs.content, (
                f"{mode} {elem!r}: {doc_bs.content!r}"
            )

    doc_dbl_br = extract_html(
        _wrap_article('<p>Read <a href="plan">Cost<br><progress>50%</progress><br>More</a> today.</p>'),
        url=base_url,
        mode="article",
    )
    assert "\n\nMore" not in doc_dbl_br.content, doc_dbl_br.content
    assert "More](https://example.org/a/plan)" in doc_dbl_br.content, doc_dbl_br.content

    # Empty structural elements must NOT be removed in Stage 2.
    doc_empty_td = extract_html(
        _wrap_article("<table><tr><th>A</th><th>B</th><th>C</th></tr><tr><td>1</td><td></td><td>3</td></tr></table>"),
        url=base_url,
        mode="full",
    )
    assert "| 1 |  | 3 |" in doc_empty_td.content, doc_empty_td.content

    doc_empty_tr = extract_html(
        _wrap_article(
            '<table><tr><th>A</th><th>B</th></tr><tr><td rowspan="2">R1</td><td rowspan="2">B1</td></tr>'
            "<tr></tr><tr><td>R3</td><td>B3</td></tr></table>"
        ),
        url=base_url,
        mode="full",
    )
    assert "| R3 | B3 |" in doc_empty_tr.content, doc_empty_tr.content

    doc_empty_li = extract_html(
        _wrap_article("<ol><li>First</li><li></li><li>Third</li></ol>"),
        url=base_url,
        mode="full",
    )
    assert "1. First\n2.\n3. Third" in doc_empty_li.content, doc_empty_li.content

    doc_td_div = extract_html(
        _wrap_article("<table><tr><th>A</th></tr><tr><td>10<div></div>20</td></tr></table>"),
        url=base_url,
        mode="full",
    )
    assert "1020" not in doc_td_div.content, doc_td_div.content
    assert re.search(r"\b10\b", doc_td_div.content) and re.search(r"\b20\b", doc_td_div.content), doc_td_div.content

    # Adjacent <code> across empty blocks emits `foo` `bar` (not `foo``bar`) in both Stage 1 and Stage 2.
    for code_html in (
        "<div><code>foo</code><article>\n</article><code>bar</code></div>",
        "<div><code>foo</code><div> </div><code>bar</code></div>",
        "<div><code>foo</code><span><div> </div></span><code>bar</code></div>",
    ):
        for mode in ("article", "full"):
            doc_cc = extract_html(_wrap_article(code_html), url=base_url, mode=mode)
            assert "`foo``bar`" not in doc_cc.content, f"{mode} {code_html!r}: {doc_cc.content!r}"
            assert "`foo` `bar`" in doc_cc.content, f"{mode} {code_html!r}: {doc_cc.content!r}"


def test_round55_regressions() -> None:
    import re

    from tls_extract.extractors import format_md_url
    from tls_extract.extractors.html import _analyze_fences

    filler_intro = (
        "This is a comprehensive technical article explaining how empty block space "
        "replacement, nested list closing blank lines, table link pipe percent-encoding, "
        "and empty list item marker preservation behave across extraction modes."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R55</title></head><body><article>"
            f"<h1>R55</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    base_url = "https://example.org/a/page"

    # MEDIUM-1: empty blocks replaced with " " before !/~/*/code passes keep separate numbers & text.
    m1_cases = [
        ("<div>10<p><br></p>20 USD</div>", "20 USD"),
        ("<div>10<div> </div>20</div>", None),
        ("<table><tr><th>Qty</th></tr><tr><td>10<div></div>20</td></tr></table>", None),
        ("<table><tr><th>Qty</th></tr><tr><td>10<p><br></p>20 USD</td></tr></table>", "20 USD"),
        ("<div>10<article>\n</article>20</div>", None),
    ]
    for snippet, extra in m1_cases:
        for mode in ("auto", "article", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert "1020" not in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            assert re.search(r"\b10\b", doc.content) and re.search(r"\b20\b", doc.content), (
                f"{mode} {snippet!r}: {doc.content!r}"
            )
            if extra is not None:
                assert extra in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    # Empty structural <td>, <tr> with rowspan, and !/~/<code> regressions remain intact.
    doc_td = extract_html(
        _wrap_article("<table><tr><th>A</th><th>B</th><th>C</th></tr><tr><td>1</td><td></td><td>3</td></tr></table>"),
        url=base_url,
        mode="full",
    )
    assert "| 1 |  | 3 |" in doc_td.content, doc_td.content
    doc_rs = extract_html(
        _wrap_article(
            '<table><tr><th>A</th><th>B</th></tr><tr><td rowspan="2">R1</td><td rowspan="2">B1</td></tr>'
            "<tr></tr><tr><td>R3</td><td>B3</td></tr></table>"
        ),
        url=base_url,
        mode="full",
    )
    assert "| R3 | B3 |" in doc_rs.content, doc_rs.content
    doc_tilde = extract_html(
        _wrap_article("<div>~<article>\n</article><del>100</del> 99 USD</div>"),
        url=base_url,
        mode="full",
    )
    assert _analyze_fences(doc_tilde.content) == (0, False) and "~ ~~100~~" in doc_tilde.content, doc_tilde.content
    doc_code = extract_html(
        _wrap_article("<div><code>foo</code><article>\n</article><code>bar</code></div>"),
        url=base_url,
        mode="article",
    )
    assert "`foo` `bar`" in doc_code.content, doc_code.content

    # MEDIUM-2: nested list followed by trailing text in parent <li> emits blank line closing nested list.
    doc_ul_trail = extract_html(
        _wrap_article("<ul><li>10<ul><li>20</li></ul><span>30</span></li></ul>"),
        url=base_url,
        mode="full",
    )
    assert "- 10\n  - 20\n\n  30" in doc_ul_trail.content, doc_ul_trail.content
    doc_ol_trail = extract_html(
        _wrap_article("<ol><li>10<ol><li>20</li></ol><span>30</span></li></ol>"),
        url=base_url,
        mode="full",
    )
    assert "1. 10\n   1. 20\n\n   30" in doc_ol_trail.content, doc_ol_trail.content
    # Tight nested list (no trailing sibling) stays tight.
    doc_ul_tight = extract_html(
        _wrap_article("<ul><li>10<ul><li>20</li></ul></li><li>30</li></ul>"),
        url=base_url,
        mode="full",
    )
    assert "- 10\n  - 20\n- 30" in doc_ul_tight.content, doc_ul_tight.content

    # MEDIUM-3: '|' in URLs percent-encoded to %7C so GFM tables stay intact across all modes.
    assert format_md_url("https://example.org/a?x=1|2") == "https://example.org/a?x=1%7C2"
    m3_cases = [
        (
            '<a href="plan?a=b|c">abc</a>',
            "[abc](https://example.org/a/plan?a=b%7Cc)",
            "[abc](https://example.org/a/plan?a=b%7Cc)",
        ),
        (
            '<a href="plan?a=b |c">abc</a>',
            "[abc](https://example.org/a/plan?a=b%20%7Cc)",
            "[abc](https://example.org/a/plan?a=b%20%7Cc)",
        ),
        (
            '<a href="plan?a=b%7Cc">abc</a>',
            "[abc](https://example.org/a/plan?a=b%7Cc)",
            "[abc](https://example.org/a/plan?a=b%7Cc)",
        ),
        (
            '<a href="plan?a=<1>">abc</a>',
            "[abc](https://example.org/a/plan?a=%3C1%3E)",
            "[abc](https://example.org/a/plan?a=%3C1%3E)",
        ),
    ]
    for link_html, exp_art, exp_full in m3_cases:
        tbl = f"<table><tr><th>Plan</th><th>Price</th></tr><tr><td>{link_html}</td><td>99 USD</td></tr></table>"
        for mode in ("auto", "article", "full"):
            expected_link = exp_full if mode == "full" else exp_art
            doc = extract_html(_wrap_article(tbl), url=base_url, mode=mode)
            assert "%5C|" not in doc.content, f"{mode} {link_html!r}: {doc.content!r}"
            assert expected_link in doc.content, f"{mode} {link_html!r}: {doc.content!r}"
            assert "99 USD" in doc.content, f"{mode} {link_html!r}: {doc.content!r}"
            tlines = [ln for ln in doc.content.splitlines() if ln.startswith("|")]
            assert all(ln.count("|") == 3 for ln in tlines), f"{mode} {link_html!r}: {tlines!r}"

    # MEDIUM-4: empty <li> markers preserved in non-empty <ol>/<ul> (start, middle, end) across modes.
    m4_lists = [
        ("<ol><li>First</li><li></li><li>Third</li></ol>", "1. First\n2.\n3. Third"),
        ("<ol><li></li><li>Second</li><li>Third</li></ol>", "1.\n2. Second\n3. Third"),
        ("<ol><li>First</li><li>Second</li><li></li></ol>", "1. First\n2. Second\n3."),
        ("<ul><li>First</li><li></li><li>Third</li></ul>", "- First\n-\n- Third"),
    ]
    for list_html, expected in m4_lists:
        for mode in ("auto", "article", "full"):
            doc = extract_html(_wrap_article(list_html), url=base_url, mode=mode)
            assert expected in doc.content, f"{mode} {list_html!r}: {doc.content!r}"

    # Completely empty list produces no stray markers.
    doc_empty_ol = extract_html(_wrap_article("<ol><li></li></ol>"), url=base_url, mode="full")
    assert "\n1.\n" not in doc_empty_ol.content, doc_empty_ol.content


def test_round56_regressions() -> None:
    """Round 56: empty pre/chrome spacing, O(N) noise removal, nested empty-first/OL-start lists."""
    import re
    import sys

    import lxml.html

    import tls_extract.extractors.html as html_mod
    from tls_extract.extractors.html import (
        _prepare_stage1_list_markers,
        _remove_noise_elements,
        _restore_stage1_list_markers,
    )

    filler_intro = (
        "This is a comprehensive technical article explaining how empty pre and noise "
        "block spacing, nested empty-first lists, and custom ordered list numbering "
        "behave consistently across all extraction modes."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R56</title></head><body><article>"
            f"<h1>R56</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    base_url = "https://example.org/a/page"

    # MEDIUM-1: empty <pre>, <pre><code></code></pre>, form/dialog/hgroup/search/menu/center,
    # and removed non-hidden chrome blocks keep adjacent numbers/text separated without duplication.
    m1_cases = [
        "<table><tr><th>Qty</th></tr><tr><td>10<pre></pre>20 USD</td></tr></table>",
        "<div>10<pre></pre>20 USD</div>",
        "<div>10<pre>   </pre>20 USD</div>",
        "<div>10<pre><code></code></pre>20 USD</div>",
        "<div>10<pre><code>   </code></pre>20 USD</div>",
        "<div>10<fieldset></fieldset>20 USD</div>",
        "<div>10<form></form>20 USD</div>",
        "<div>10<dialog></dialog>20 USD</div>",
        "<div>10<hgroup></hgroup>20 USD</div>",
        "<div>10<search></search>20 USD</div>",
        "<div>10<menu></menu>20 USD</div>",
        "<div>10<center></center>20 USD</div>",
        "<div>10<aside></aside>20 USD</div>",
        "<div>10<nav></nav>20 USD</div>",
        "<div>10<footer></footer>20 USD</div>",
        '<div>10<div aria-hidden="true">icon</div>20 USD</div>',
        '<div>10<div class="cookie-banner">Accept</div>20 USD</div>',
    ]
    for snippet in m1_cases:
        for mode in ("auto", "article", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert "1020" not in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            assert doc.content.count("20 USD") == 1, f"{mode} {snippet!r}: {doc.content!r}"
            assert re.search(r"\b10\b", doc.content), f"{mode} {snippet!r}: {doc.content!r}"

    # MEDIUM-1 controls: non-empty <pre> preserved; <script> and [hidden] deleted without injecting spaces.
    for mode in ("auto", "article", "full"):
        doc_pre = extract_html(_wrap_article("<div>10<pre><code>x = 1</code></pre>20 USD</div>"), url=base_url, mode=mode)
        assert "x = 1" in doc_pre.content and "20 USD" in doc_pre.content, f"{mode}: {doc_pre.content!r}"
        doc_script = extract_html(_wrap_article("<div>10<script>var a=1;</script>20 USD</div>"), url=base_url, mode=mode)
        assert "1020 USD" in doc_script.content, f"{mode}: {doc_script.content!r}"
        doc_hidden = extract_html(_wrap_article("<div>10<div hidden>secret</div>20 USD</div>"), url=base_url, mode=mode)
        assert "secret" not in doc_hidden.content and "1020 USD" in doc_hidden.content, f"{mode}: {doc_hidden.content!r}"

    # MEDIUM-2: nested empty-first <ul>/<ol> in all combinations and inside <blockquote>.
    m2_cases = [
        (
            "<ul><li>10<ul><li></li><li>20</li></ul><span>30</span></li></ul>",
            "- 10\n\n  -\n  - 20\n\n  30",
        ),
        (
            "<ul><li>10<ol><li></li><li>20</li></ol>30</li></ul>",
            "- 10\n\n  1.\n  2. 20\n\n  30",
        ),
        (
            "<ol><li>10<ul><li></li><li>20</li></ul>30</li></ol>",
            "1. 10\n\n   -\n   - 20\n\n   30",
        ),
        (
            "<ol><li>10<ol><li></li><li>20</li></ol>30</li></ol>",
            "1. 10\n\n   1.\n   2. 20\n\n   30",
        ),
        (
            "<blockquote><ul><li>10<ul><li></li><li>20</li></ul><span>30</span></li></ul></blockquote>",
            "> - 10\n>\n>   -\n>   - 20\n>\n>   30",
        ),
        (
            "<blockquote><ul><li>10<ol><li></li><li>20</li></ol>30</li></ul></blockquote>",
            "> - 10\n>\n>   1.\n>   2. 20\n>\n>   30",
        ),
    ]
    for snippet, expected in m2_cases:
        for mode in ("auto", "article", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            assert "ELI" not in doc.content and "OLN" not in doc.content, f"{mode}: {doc.content!r}"

    # Tight nested list control stays tight across modes.
    for mode in ("auto", "article", "full"):
        doc_tight = extract_html(
            _wrap_article("<ul><li>10<ul><li>20</li></ul></li><li>30</li></ul>"),
            url=base_url,
            mode=mode,
        )
        assert "- 10\n  - 20\n- 30" in doc_tight.content, f"{mode}: {doc_tight.content!r}"

    # MEDIUM-3: <ol start>, reversed, <li value>, indent shift, empty first <li>, and <blockquote> nesting.
    m3_cases = [
        (
            '<ol start="7"><li>20</li><li>Other</li></ol>',
            "7. 20\n8. Other",
        ),
        (
            '<ul><li>10<ol start="7"><li>20</li><li>Other</li></ol>30</li></ul>',
            "- 10\n\n  7. 20\n  8. Other\n\n  30",
        ),
        (
            '<ul><li>10<ol start="10"><li>20<ul><li>sub</li></ul></li><li>Other</li></ol>30</li></ul>',
            "- 10\n\n  10. 20\n      - sub\n  11. Other\n\n  30",
        ),
        (
            '<ul><li>10<ol start="0"><li>20</li><li>30</li></ol></li></ul>',
            "- 10\n\n  0. 20\n  1. 30",
        ),
        (
            "<ul><li>10<ol reversed><li>a</li><li>b</li></ol></li></ul>",
            "- 10\n\n  2. a\n  1. b",
        ),
        (
            '<ul><li>10<ol><li value="7">a</li><li>b</li></ol></li></ul>',
            "- 10\n\n  7. a\n  8. b",
        ),
        (
            '<ul><li>10<ol start="7"><li></li><li>20</li></ol>30</li></ul>',
            "- 10\n\n  7.\n  8. 20\n\n  30",
        ),
        (
            '<blockquote><ul><li>10<ol start="7"><li>20</li><li>Other</li></ol>30</li></ul></blockquote>',
            "> - 10\n>\n>   7. 20\n>   8. Other\n>\n>   30",
        ),
        (
            '<blockquote><ul><li>10<ol start="10"><li>20<ul><li>sub</li></ul></li><li>Other</li></ol>30</li></ul></blockquote>',
            "> - 10\n>\n>   10. 20\n>       - sub\n>   11. Other\n>\n>   30",
        ),
    ]
    for snippet, expected in m3_cases:
        for mode in ("auto", "article", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            assert "OLN" not in doc.content and "ELI" not in doc.content, f"{mode}: {doc.content!r}"
    # No preceding text in outer <li>: Stage 1 & Stage 2 now match cleanly.
    no_lead_html = _wrap_article('<ul><li><ol start="7"><li>20</li></ol></li></ul>')
    for mode in ("auto", "article", "full"):
        doc_no_lead = extract_html(no_lead_html, url=base_url, mode=mode)
        assert "- 7. 20" in doc_no_lead.content and "OLN" not in doc_no_lead.content, doc_no_lead.content
    ol_nest_html = _wrap_article('<ol start="10"><li><ul><li>a</li></ul></li><li>b</li></ol>')
    for mode in ("auto", "article", "full"):
        doc_ol_nest = extract_html(ol_nest_html, url=base_url, mode=mode)
        assert "10. - a\n11. b" in doc_ol_nest.content, doc_ol_nest.content

    # Deterministic O(N) sys.settrace check for _remove_noise_elements() on deep nested noise wrapping <article>.
    tracked_html = {html_mod.__file__}
    noise_counts: list[int] = []
    for n in (150, 300, 600):
        body = lxml.html.Element("body")
        cur = body
        for _ in range(n):
            wrap = lxml.html.Element("div", attrib={"class": "cookie-banner"})
            cur.append(wrap)
            cur = wrap
        art = lxml.html.Element("article")
        art.text = "keep"
        cur.append(art)
        lines = 0

        def _noise_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_html:  # type: ignore[attr-defined]
                lines += 1
            return _noise_tracer

        old_trace = sys.gettrace()
        sys.settrace(_noise_tracer)
        try:
            _remove_noise_elements(body)
        finally:
            sys.settrace(old_trace)
        assert body.xpath(".//article")[0].text == "keep"
        noise_counts.append(lines)
    assert noise_counts[0] > 0
    assert noise_counts[1] < noise_counts[0] * 2.3, noise_counts
    assert noise_counts[2] < noise_counts[1] * 2.3, noise_counts

    # Deterministic O(N) sys.settrace check for Stage 1 list marker prep + restore on large <ol start="100">.
    list_counts: list[int] = []
    for n in (200, 400, 800):
        body = lxml.html.Element("body")
        ol = lxml.html.Element("ol", attrib={"start": "100"})
        md_lines: list[str] = []
        nonce = "R56NONCE"
        for i in range(n):
            li = lxml.html.Element("li")
            li.text = f"Item {i}"
            sub_ul = lxml.html.Element("ul")
            sub_li = lxml.html.Element("li")
            sub_li.text = f"sub {i}"
            sub_ul.append(sub_li)
            li.append(sub_ul)
            ol.append(li)
            md_lines.append(f"{i + 1}. {nonce}OLN{i}XItem {i}")
            md_lines.append(f"   - sub {i}")
        body.append(ol)
        md_input = "\n".join(md_lines)
        lines = 0

        def _list_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_html:  # type: ignore[attr-defined]
                lines += 1
            return _list_tracer

        old_trace = sys.gettrace()
        sys.settrace(_list_tracer)
        try:
            ol_items, has_eli, has_br, has_ptx = _prepare_stage1_list_markers(
                body, nonce, pre_ancestors=frozenset()
            )
            restored = _restore_stage1_list_markers(
                md_input, nonce, ol_items, has_eli, has_br=has_br, has_ptx=has_ptx
            )
        finally:
            sys.settrace(old_trace)
        assert len(ol_items) == n and not has_eli and not has_br and not has_ptx
        assert restored.startswith("100. Item 0\n     - sub 0\n101. Item 1")
        list_counts.append(lines)
    assert list_counts[0] > 0
    assert list_counts[1] < list_counts[0] * 2.3, list_counts
    assert list_counts[2] < list_counts[1] * 2.3, list_counts


def test_round57_regressions() -> None:
    """Round 57: non-table-row block noise spacing, nested-list parent marker, list <pre> indent, block marker escaping."""
    import re
    import sys

    import lxml.html

    import tls_extract.extractors.html as html_mod
    from tls_extract.extractors.html import (
        _escape_leading_md_block_marker,
        _li_lead_kind,
        _prepare_stage1_list_markers,
        _remove_noise_elements,
        _restore_stage1_list_markers,
    )

    filler_intro = (
        "This is a comprehensive technical article explaining how noise block spacing, "
        "nested list parent markers, code blocks inside list items, and plain-text "
        "CommonMark block marker escaping behave consistently across all extraction modes."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R57</title></head><body><article>"
            f"<h1>R57</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    base_url = "https://example.org/a/page"

    # MEDIUM-1: non-hidden <pre> and other non-table-row block noise elements space adjacent numbers.
    m1_cases = [
        '<div>10<pre aria-hidden="true">test</pre>20 USD</div>',
        '<div>10<pre class="cookie-banner">test</pre>20 USD</div>',
        '<div>10<table aria-hidden="true"><tr><td>x</td></tr></table>20 USD</div>',
    ]
    for snippet in m1_cases:
        for mode in ("auto", "article", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert "1020" not in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            assert doc.content.count("20 USD") == 1, f"{mode} {snippet!r}: {doc.content!r}"
            assert re.search(r"\b10\b", doc.content), f"{mode} {snippet!r}: {doc.content!r}"
    # Control: [hidden] <pre> still removed without injecting a space.
    for mode in ("auto", "article", "full"):
        doc_hid = extract_html(_wrap_article("<div>10<pre hidden>secret</pre>20 USD</div>"), url=base_url, mode=mode)
        assert "secret" not in doc_hid.content and "1020 USD" in doc_hid.content, f"{mode}: {doc_hid.content!r}"

    # MEDIUM-2: Stage 1 & Stage 2 unify on nested complex lists with empty first <li>.
    m2_cases = [
        (
            '<ul><li><ol start="7"><li></li><li>20</li></ol></li><li>30</li></ul>',
            "- 7.\n  8. 20\n- 30",
        ),
        (
            "<ul><li><ul><li></li><li>20</li></ul></li><li>30</li></ul>",
            "- -\n  - 20\n- 30",
        ),
        (
            "<ol><li></li><li><ul><li></li><li>20</li></ul></li></ol>",
            "1.\n2. -\n   - 20",
        ),
        (
            '<ul><li><div><ol start="7"><li>20</li></ol></div></li></ul>',
            "- 7. 20",
        ),
    ]
    for snippet, expected in m2_cases:
        for mode in ("auto", "article", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            assert "ELI" not in doc.content and "OLN" not in doc.content, f"{mode}: {doc.content!r}"

    # MEDIUM-3: <pre> blocks and trailing text inside <li> stay properly indented across all modes.
    m3_cases = [
        (
            '<ol start="10"><li>First<pre>test</pre>Tail</li><li>Second</li></ol>',
            "10. First\n\n    ```\n    test\n    ```\n\n    Tail\n11. Second",
            "10. First\n\n    ```\n    test\n    ```\n\n    Tail\n11. Second",
        ),
        (
            "<ol><li>First<pre>test</pre>Tail</li><li>Second</li></ol>",
            "1. First\n\n   ```\n   test\n   ```\n\n   Tail\n2. Second",
            "1. First\n\n   ```\n   test\n   ```\n\n   Tail\n2. Second",
        ),
        (
            "<ul><li>First<pre>test</pre>Tail</li><li>Second</li></ul>",
            "- First\n\n  ```\n  test\n  ```\n\n  Tail\n- Second",
            "- First\n\n  ```\n  test\n  ```\n\n  Tail\n- Second",
        ),
        (
            '<ul><li>10<ol start="10"><li>First<pre>test</pre>Tail</li><li>Second</li></ol>30</li></ul>',
            "- 10\n\n  10. First\n\n      ```\n      test\n      ```\n\n      Tail\n  11. Second\n\n  30",
            "- 10\n\n  10. First\n\n      ```\n      test\n      ```\n\n      Tail\n  11. Second\n\n  30",
        ),
        (
            '<blockquote><ol start="10"><li>First<pre>test</pre>Tail</li><li>Second</li></ol></blockquote>',
            "> 10. First\n>\n>     ```\n>     test\n>     ```\n>\n>     Tail\n> 11. Second",
            "> 10. First\n>\n>     ```\n>     test\n>     ```\n>\n>     Tail\n> 11. Second",
        ),
        (
            "<ol><li>First<pre>t1</pre>Mid<pre>t2</pre>Tail</li><li>Second</li></ol>",
            "1. First\n\n   ```\n   t1\n   ```\n\n   Mid\n\n   ```\n   t2\n   ```\n\n   Tail\n2. Second",
            "1. First\n\n   ```\n   t1\n   ```\n\n   Mid\n\n   ```\n   t2\n   ```\n\n   Tail\n2. Second",
        ),
        (
            "<ol><li><pre>test</pre>Tail</li><li>Second</li></ol>",
            "1. ```\n   test\n   ```\n\n   Tail\n2. Second",
            "1. ```\n   test\n   ```\n\n   Tail\n2. Second",
        ),
        (
            "<ol><li>First<pre>test</pre></li></ol><p>After list</p>",
            "1. First\n\n   ```\n   test\n   ```\n\nAfter list",
            "1. First\n\n   ```\n   test\n   ```\n\nAfter list",
        ),
    ]
    for snippet, exp_s1, exp_s2 in m3_cases:
        for mode in ("auto", "article", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            expected = exp_s2 if mode == "full" else exp_s1
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    # MEDIUM-4: unit checks for _escape_leading_md_block_marker.
    assert _escape_leading_md_block_marker("123. data") == r"123\. data"
    assert _escape_leading_md_block_marker("123) paren") == r"123\) paren"
    assert _escape_leading_md_block_marker("# Header") == r"\# Header"
    assert _escape_leading_md_block_marker("- note") == r"\- note"
    assert _escape_leading_md_block_marker("+ plus") == r"\+ plus"
    assert _escape_leading_md_block_marker("> quote") == r"\> quote"
    assert _escape_leading_md_block_marker("```fence") == r"\`\`\`fence"
    assert _escape_leading_md_block_marker("~~~tilde") == r"\~\~\~tilde"
    assert _escape_leading_md_block_marker("---") == r"\---"
    assert _escape_leading_md_block_marker("===", allow_setext=True) == r"\==="
    assert _escape_leading_md_block_marker("===", allow_setext=False) == "==="
    assert _escape_leading_md_block_marker("#hashtag") == "#hashtag"
    assert _escape_leading_md_block_marker("-nospace") == "-nospace"
    assert _escape_leading_md_block_marker("1234567890. too long") == "1234567890. too long"

    # MEDIUM-4: Stage 1 & Stage 2 escape plain block markers inside <ol start="7"> and plain <li>/<p>.
    m4_ol7 = _wrap_article(
        '<ol start="7">'
        "<li>123. data</li>"
        "<li>123) paren</li>"
        "<li># Header</li>"
        "<li>- note</li>"
        "<li>+ plus</li>"
        "<li>&gt; quote</li>"
        "<li>```fence</li>"
        "<li>~~~tilde</li>"
        "<li>---</li>"
        "<li><span>-</span> span note</li>"
        "<li><p># Para header</p></li>"
        "<li>#hashtag</li>"
        "<li>-nospace</li>"
        "</ol>"
    )
    for mode in ("auto", "article", "full"):
        doc = extract_html(m4_ol7, url=base_url, mode=mode)
        for token in (
            r"7. 123\. data",
            r"8. 123\) paren",
            r"9. \# Header",
            r"10. \- note",
            r"11. \+ plus",
            r"12. \> quote",
            r"13. \`\`\`fence",
            r"14. \~\~\~tilde",
            r"15. \---",
            r"16. \- span note",
            r"17. \# Para header",
            "18. #hashtag",
            "19. -nospace",
        ):
            assert token in doc.content, f"{mode} missing {token!r} in {doc.content!r}"

    # Plain start="1" / <ul> thematic break --- escaped across modes.
    for list_html, exp_tb in (
        ("<ul><li>---</li><li>Second</li></ul>", r"- \---"),
        ("<ol><li>---</li><li>Second</li></ol>", r"1. \---"),
    ):
        for mode in ("auto", "article", "full"):
            doc = extract_html(_wrap_article(list_html), url=base_url, mode=mode)
            assert exp_tb in doc.content, f"{mode} {list_html!r}: {doc.content!r}"

    # Stage 1 & Stage 2 <br> linebreaks inside <li>/<p> and standalone <p>---</p> block-marker escaping.
    br_html = _wrap_article(
        "<ul><li>First<br>- not list</li><li>Second<br>===</li><li>Third<br>---</li></ul>"
        '<ol start="7"><li>First<br>- not list</li><li>Second<br>===</li></ol>'
        "<p>First<br>- not list</p><p>Second<br>===</p><p>---</p>"
    )
    for mode in ("auto", "article", "full"):
        doc_br = extract_html(br_html, url=base_url, mode=mode)
        for token in (
            "- First\n  \\- not list\n- Second\n  \\===\n- Third\n  \\---",
            "7. First\n   \\- not list\n8. Second\n   \\===",
            "First\n\\- not list",
            "Second\n\\===",
            "\\---",
        ):
            assert token in doc_br.content, f"{mode} missing {token!r} in {doc_br.content!r}"
        assert "BRX" not in doc_br.content, f"{mode}: {doc_br.content!r}"

    # Stage 2 top-level <p> block-marker escaping.
    doc_top = extract_html(
        _wrap_article("<p>123. top</p><p># top</p><p>- top</p><p>---</p>"),
        url=base_url,
        mode="full",
    )
    for token in (r"123\. top", r"\# top", r"\- top", r"\---"):
        assert token in doc_top.content, f"missing {token!r} in {doc_top.content!r}"

    # Controls: real <h3>, nested <ul>, <blockquote>, <pre><code>, <hr>, inline <code> stay unescaped.
    m4_ctrl = _wrap_article(
        '<ol start="7">'
        "<li><h3>Real H3</h3></li>"
        "<li><ul><li>Real sub</li></ul></li>"
        "<li><blockquote><p>Real quote</p></blockquote></li>"
        "<li><pre><code>Real code</code></pre></li>"
        "<li><code>- code</code></li>"
        "</ol><hr>"
    )
    for mode in ("auto", "article", "full"):
        doc = extract_html(m4_ctrl, url=base_url, mode=mode)
        assert "7. ### Real H3" in doc.content or (mode != "full" and "7. Real H3" in doc.content), doc.content
        assert "Real sub" in doc.content and r"\-" not in doc.content, doc.content
        assert "Real quote" in doc.content and r"\>" not in doc.content, doc.content
        assert "Real code" in doc.content and r"\`\`\`" not in doc.content, doc.content
        assert "`- code`" in doc.content, doc.content
    doc_ctrl_full = extract_html(m4_ctrl, url=base_url, mode="full")
    assert "7. ### Real H3" in doc_ctrl_full.content, doc_ctrl_full.content
    assert "\n\n---\n\n" in doc_ctrl_full.content, doc_ctrl_full.content
    assert "8. - Real sub\n" in doc_ctrl_full.content, doc_ctrl_full.content
    assert "9. > Real quote\n" in doc_ctrl_full.content, doc_ctrl_full.content

    # Deterministic O(N) sys.settrace checks for _li_lead_kind, _remove_noise_elements, and Stage 1 list pre/restore.
    tracked_html = {html_mod.__file__}
    lead_counts: list[int] = []
    for n in (200, 400, 800):
        ul = lxml.html.Element("ul")
        for i in range(n):
            li = lxml.html.Element("li")
            for _ in range(3):
                li.append(lxml.html.Element("span"))
            sub = lxml.html.Element("ul")
            sli = lxml.html.Element("li")
            sli.text = f"x{i}"
            sub.append(sli)
            li.append(sub)
            ul.append(li)
        lines = 0

        def _lead_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_html:  # type: ignore[attr-defined]
                lines += 1
            return _lead_tracer

        old_trace = sys.gettrace()
        sys.settrace(_lead_tracer)
        try:
            cache: dict[object, int] = {}
            kinds = [
                _li_lead_kind(li, cache, dropped_tags=frozenset(), pre_ancestors=frozenset())
                for li in list(ul)
            ]
        finally:
            sys.settrace(old_trace)
        assert all(k == "nested_list" for k in kinds)
        lead_counts.append(lines)
    assert lead_counts[0] > 0
    assert lead_counts[1] < lead_counts[0] * 2.3, lead_counts
    assert lead_counts[2] < lead_counts[1] * 2.3, lead_counts

    pre_counts: list[int] = []
    for n in (150, 300, 600):
        body = lxml.html.Element("body")
        ol = lxml.html.Element("ol", attrib={"start": "10"})
        md_lines = []
        nonce = "R57NONCE"
        for i in range(n):
            li = lxml.html.Element("li")
            li.text = f"Head {i}"
            pre = lxml.html.Element("pre")
            pre.text = f"code {i}"
            pre.tail = f"Tail {i}"
            li.append(pre)
            ol.append(li)
            md_lines.extend(
                [
                    f"{i + 1}. {nonce}OLN{i}XHead {i}```",
                    f"{nonce}PA{i}X",
                    f"{nonce}PB{i}X",
                    "```",
                    f"Tail {i}",
                ]
            )
        body.append(ol)
        md_input = "\n".join(md_lines)
        lines = 0

        def _pre_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_html:  # type: ignore[attr-defined]
                lines += 1
            return _pre_tracer

        old_trace = sys.gettrace()
        sys.settrace(_pre_tracer)
        try:
            ol_items, has_eli, has_br, has_ptx = _prepare_stage1_list_markers(
                body, nonce, pre_ancestors=frozenset()
            )
            restored = _restore_stage1_list_markers(
                md_input, nonce, ol_items, has_eli, has_pre=True, has_br=has_br, has_ptx=has_ptx
            )
        finally:
            sys.settrace(old_trace)
        assert len(ol_items) == n and not has_eli and not has_br and has_ptx
        assert restored.startswith(f"10. Head 0\n\n    ```\n    {nonce}PA0X\n    {nonce}PB0X\n    ```\n\n    Tail 0")
        pre_counts.append(lines)
    assert pre_counts[0] > 0
    assert pre_counts[1] < pre_counts[0] * 2.3, pre_counts
    assert pre_counts[2] < pre_counts[1] * 2.3, pre_counts

    # Confirm _remove_noise_elements stays linear with <pre> noise nodes.
    noise_body = lxml.html.Element("body")
    div = lxml.html.Element("div")
    div.text = "10"
    pre_noise = lxml.html.Element("pre", attrib={"aria-hidden": "true"})
    pre_noise.text = "drop"
    pre_noise.tail = "20 USD"
    div.append(pre_noise)
    noise_body.append(div)
    _remove_noise_elements(noise_body)
    assert div.text == "10 20 USD"


def test_round58_regressions() -> None:
    """Round 58: Stage 1 post-PRE PTX origin, Stage 2 thematic-break LI collision, 3+-backtick inline code."""
    import sys

    import lxml.html

    import tls_extract.extractors.html as html_mod
    from tls_extract.extractors.html import (
        _prepare_stage1_list_markers,
        _restore_stage1_list_markers,
    )

    filler_intro = (
        "This is a comprehensive technical article explaining how DOM origin tracking "
        "after fenced code blocks inside list items, nested empty list thematic-break "
        "collisions, and multi-backtick inline code spans behave across all modes."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R58</title></head><body><article>"
            f"<h1>R58</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    base_url = "https://example.org/a/page"

    # MEDIUM-1: plain text following <pre> inside <li> stays inside <li> and is escaped.
    m1_cases = [
        ("<ul><li>First<pre>abc</pre>- note</li><li>Second</li></ul>", "  \\- note\n- Second"),
        ("<ul><li>First<pre>abc</pre>123. note</li><li>Second</li></ul>", "  123\\. note\n- Second"),
        ("<ul><li>First<pre>abc</pre>&gt; note</li><li>Second</li></ul>", "  \\> note\n- Second"),
        ("<ul><li>First<pre>abc</pre><p>- note</p></li><li>Second</li></ul>", "  \\- note\n- Second"),
        ("<ul><li>First<pre>abc</pre><span>- note</span></li><li>Second</li></ul>", "  \\- note\n- Second"),
        ("<ul><li>First<div><pre>abc</pre></div>- note</li><li>Second</li></ul>", "  \\- note\n- Second"),
        (
            "<blockquote><ul><li>First<pre>abc</pre>&gt; note</li><li>Second</li></ul></blockquote>",
            ">   \\> note\n> - Second",
        ),
    ]
    for snippet, expected_tail in m1_cases:
        for mode in ("auto", "article", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert expected_tail in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            assert "PTX" not in doc.content, f"{mode}: {doc.content!r}"

    # LOW-1: real <h3> after <pre> inside <li> stays unescaped heading.
    low1_html = _wrap_article("<ul><li>First<pre>abc</pre><h3>Heading</h3></li><li>Second</li></ul>")
    for mode in ("auto", "article", "full"):
        doc = extract_html(low1_html, url=base_url, mode=mode)
        assert "  ### Heading\n- Second" in doc.content, f"{mode}: {doc.content!r}"
        assert r"\###" not in doc.content and "PTX" not in doc.content, f"{mode}: {doc.content!r}"

    # MEDIUM-2: Stage 2 nested empty-first <ul> and <li><hr> never emit '- - -' or '- ---'.
    m2_nested = [
        ("<ul><li><ul><li><ul><li></li><li>A</li></ul></li></ul></li><li>B</li></ul>", 3),
        ("<ul><li><ul><li><ul><li><ul><li></li><li>A</li></ul></li></ul></li></ul></li><li>B</li></ul>", 4),
        (
            "<ul><li><ul><li><ul><li><ul><li><ul><li></li><li>A</li></ul></li></ul></li></ul></li></ul></li><li>B</li></ul>",
            5,
        ),
    ]
    for snippet, _depth in m2_nested:
        for mode in ("auto", "article", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            lines = doc.content.splitlines()
            assert not any(ln.strip() in ("- - -", "- ---") for ln in lines), f"{mode}: {doc.content!r}"
            assert "A" in doc.content and "\n- B" in doc.content, f"{mode}: {doc.content!r}"
    doc_n3_full = extract_html(_wrap_article(m2_nested[0][0]), url=base_url, mode="full")
    assert "-\n  - -\n    - A\n- B" in doc_n3_full.content, doc_n3_full.content

    doc_hr_text = extract_html(
        _wrap_article("<ul><li><hr>Text</li><li>Second</li></ul>"), url=base_url, mode="full"
    )
    assert "-\n  ---\n\n  Text\n- Second" in doc_hr_text.content, doc_hr_text.content
    doc_hr_only = extract_html(
        _wrap_article("<ul><li><hr></li><li>Second</li></ul>"), url=base_url, mode="full"
    )
    assert "-\n  ---\n- Second" in doc_hr_only.content, doc_hr_only.content

    # MEDIUM-3: 3+-backtick inline <code>/<kbd>/<samp> spans stay unescaped; plain ```fence still escaped.
    m3_code_cases = [
        ("<p><code>a``b</code> text</p>", "``` a``b ``` text"),
        ("<p><code>a``b</code></p>", "``` a``b ```"),
        ("<p>First<br><code>a``b</code> text</p>", "First\n``` a``b ``` text"),
        ("<ul><li><code>a``b</code> text</li></ul>", "- ``` a``b ``` text"),
        ("<p><kbd>a``b</kbd> text</p>", "``` a``b ``` text"),
        ("<p><samp>a``b</samp> text</p>", "``` a``b ``` text"),
        ("<p><del><code>a``b~c</code></del></p>", "~~``` a``b~c ```~~"),
    ]
    for snippet, expected in m3_code_cases:
        doc = extract_html(_wrap_article(snippet), url=base_url, mode="full")
        assert expected in doc.content, f"{snippet!r}: {doc.content!r}"
        assert r"\`\`\`" not in doc.content and "MDBG" not in doc.content, f"{snippet!r}: {doc.content!r}"
    doc_plain_fence = extract_html(_wrap_article("<p>```fence</p>"), url=base_url, mode="full")
    assert r"\`\`\`fence" in doc_plain_fence.content, doc_plain_fence.content

    # Deterministic O(N) sys.settrace check on <pre> + PTX sibling chains inside <li>.
    tracked_html = {html_mod.__file__}
    ptx_counts: list[int] = []
    for n in (150, 300, 600):
        body = lxml.html.Element("body")
        ul = lxml.html.Element("ul")
        nonce = "R58NONCE"
        md_lines: list[str] = []
        for i in range(n):
            li = lxml.html.Element("li")
            li.text = f"First {i}"
            pre = lxml.html.Element("pre")
            pre.text = f"code {i}"
            pre.tail = f"- note {i}"
            li.append(pre)
            ul.append(li)
            md_lines.extend(
                [
                    f"- First {i}```",
                    f"{nonce}PA{i}X",
                    f"{nonce}PB{i}X",
                    "```",
                    f"{nonce}PTX- note {i}",
                ]
            )
        body.append(ul)
        md_input = "\n".join(md_lines)
        lines = 0

        def _ptx_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_html:  # type: ignore[attr-defined]
                lines += 1
            return _ptx_tracer

        old_trace = sys.gettrace()
        sys.settrace(_ptx_tracer)
        try:
            ol_items, has_eli, has_br, has_ptx = _prepare_stage1_list_markers(
                body, nonce, pre_ancestors=frozenset()
            )
            restored = _restore_stage1_list_markers(
                md_input, nonce, ol_items, has_eli, has_pre=True, has_br=has_br, has_ptx=has_ptx
            )
        finally:
            sys.settrace(old_trace)
        assert has_ptx and not has_eli and not has_br and not ol_items
        assert "  \\- note 0" in restored and "PTX" not in restored
        ptx_counts.append(lines)
    assert ptx_counts[0] > 0
    assert ptx_counts[1] < ptx_counts[0] * 2.3, ptx_counts
    assert ptx_counts[2] < ptx_counts[1] * 2.3, ptx_counts


def test_round59_regressions() -> None:
    """Round 59: Stage 1 complex-list shielding via Stage 2 + flat list thematic-break split."""
    import sys

    import lxml.html

    import tls_extract.extractors.html as html_mod
    from tls_extract.extractors.html import (
        _restore_shielded_lists,
        _shield_complex_lists_in_dom,
    )

    filler_intro = (
        "This is a comprehensive technical article explaining how complex lists containing "
        "nested lists, code blocks, blockquotes, headings, and paragraphs are shielded during "
        "article extraction so every mode preserves exact CommonMark structure."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R59</title></head><body><article>"
            f"<h1>R59</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    def _wrap_short(body: str) -> str:
        return f"<html><head><title>R59</title></head><body><article>{body}</article></body></html>"

    base_url = "https://example.org/a/page"

    # MEDIUM-1: mixed nested list + <pre> + plain trailing '- note' across both orders & <ol start="10">.
    m1_cases = [
        (
            "<ul><li>First<ul><li>Child</li></ul><pre>abc</pre>- note</li><li>Second</li></ul>",
            "- First\n  - Child\n\n  ```\n  abc\n  ```\n\n  \\- note\n- Second",
        ),
        (
            "<ul><li>First<pre>abc</pre><ul><li>Child</li></ul>- note</li><li>Second</li></ul>",
            "- First\n\n  ```\n  abc\n  ```\n\n  - Child\n\n  \\- note\n- Second",
        ),
        (
            "<ul><li>First<ul><li>Child</li></ul>- note</li><li>Second</li></ul>",
            "- First\n  - Child\n\n  \\- note\n- Second",
        ),
        (
            '<ol start="10"><li>First<ul><li>Child</li></ul><pre>abc</pre>- note</li><li>Second</li></ol>',
            "10. First\n    - Child\n\n    ```\n    abc\n    ```\n\n    \\- note\n11. Second",
        ),
    ]
    for snippet, expected in m1_cases:
        for html_src in (_wrap_article(snippet), _wrap_short(snippet)):
            for mode in ("auto", "article", "full"):
                doc = extract_html(html_src, url=base_url, mode=mode)
                assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
                assert "LS0X" not in doc.content and "LE0X" not in doc.content, doc.content

    # MEDIUM-2: Stage 1 flat list items forming thematic breaks ('- --', '- - -', '- ---').
    m2_cases = [
        ("<ul><li>First</li><li>--</li><li>Second</li></ul>", "- First\n-\n  --\n- Second"),
        ("<ul><li>First</li><li>- -</li><li>Second</li></ul>", "- First\n- \\- -\n- Second"),
        (
            "<blockquote><ul><li>First</li><li>--</li><li>Second</li></ul></blockquote>",
            "> - First\n> -\n>   --\n> - Second",
        ),
    ]
    for snippet, expected in m2_cases:
        for mode in ("auto", "article", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            assert not any(ln.strip() in ("- --", "- - -", "- ---") for ln in doc.content.splitlines()), (
                f"{mode}: {doc.content!r}"
            )
    for mode in ("auto", "article", "full"):
        doc_tb3 = extract_html(_wrap_article("<ul><li>First</li><li>---</li><li>Second</li></ul>"), url=base_url, mode=mode)
        assert not any(ln.strip() == "- ---" for ln in doc_tb3.content.splitlines()), doc_tb3.content
        assert r"\---" in doc_tb3.content, doc_tb3.content

    # MEDIUM-3: <blockquote> inside <li> after <pre>, both inside outer <blockquote> and standalone.
    m3_bq_cases = [
        (
            "<blockquote><ul><li>First<pre>abc</pre><blockquote>- note</blockquote></li><li>Second</li></ul></blockquote>",
            "> - First\n>\n>   ```\n>   abc\n>   ```\n>\n>   > \\- note\n> - Second",
        ),
        (
            "<ul><li>First<pre>abc</pre><blockquote><p>- note</p></blockquote></li><li>Second</li></ul>",
            "- First\n\n  ```\n  abc\n  ```\n\n  > \\- note\n- Second",
        ),
    ]
    for snippet, expected in m3_bq_cases:
        for mode in ("auto", "article", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    # LOW-1: real <h3> and <p> after <pre> inside <li> remain separate unescaped blocks.
    low1_html = _wrap_article(
        "<ul><li>First<pre>abc</pre><h3>Heading</h3><p>Following explanation.</p></li><li>Second</li></ul>"
    )
    for mode in ("auto", "article", "full"):
        doc = extract_html(low1_html, url=base_url, mode=mode)
        assert (
            "- First\n\n  ```\n  abc\n  ```\n\n  ### Heading\n\n  Following explanation.\n- Second"
            in doc.content
        ), f"{mode}: {doc.content!r}"

    # Controls: flat link list stays unshielded; <li><hr>Text</li> and nested <ol> with <pre> match across modes.
    flat_dom = lxml.html.fromstring(
        '<html><body><ul><li><a href="https://example.org/a">A</a></li><li>B</li></ul></body></html>'
    )
    lnonce, llists = _shield_complex_lists_in_dom(flat_dom, url=base_url)
    assert not lnonce and not llists
    for mode in ("auto", "article", "full"):
        doc_hr = extract_html(_wrap_article("<ul><li><hr>Text</li><li>Second</li></ul>"), url=base_url, mode=mode)
        assert "-\n  ---\n\n  Text\n- Second" in doc_hr.content, f"{mode}: {doc_hr.content!r}"
        doc_nest_pre = extract_html(
            _wrap_article("<ol><li>Outer<ol><li>Inner<pre>x = 1</pre></li></ol></li></ol>"),
            url=base_url,
            mode=mode,
        )
        assert "1. Outer\n   1. Inner\n\n      ```\n      x = 1\n      ```" in doc_nest_pre.content, (
            f"{mode}: {doc_nest_pre.content!r}"
        )

    # Deterministic O(N) sys.settrace check on _shield_complex_lists_in_dom + _restore_shielded_lists.
    tracked_html = {html_mod.__file__}
    shield_counts: list[int] = []
    for n in (100, 200, 400):
        body = lxml.html.Element("body")
        for i in range(n):
            ul = lxml.html.Element("ul")
            li = lxml.html.Element("li")
            li.text = f"Item {i}"
            sub = lxml.html.Element("ul")
            sli = lxml.html.Element("li")
            sli.text = f"Sub {i}"
            sub.append(sli)
            li.append(sub)
            ul.append(li)
            body.append(ul)
        lines = 0

        def _shield_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_html:  # type: ignore[attr-defined]
                lines += 1
            return _shield_tracer

        old_trace = sys.gettrace()
        sys.settrace(_shield_tracer)
        try:
            nonce_s, lists_s = _shield_complex_lists_in_dom(body, url=base_url)
            md_in = "\n".join(p.text or "" for p in body.findall("p"))
            restored = _restore_shielded_lists(md_in, nonce_s, lists_s)
        finally:
            sys.settrace(old_trace)
        assert len(lists_s) == n and nonce_s not in restored
        assert restored.startswith("- Item 0\n  - Sub 0")
        shield_counts.append(lines)
    assert shield_counts[0] > 0
    assert shield_counts[1] < shield_counts[0] * 2.3, shield_counts
    assert shield_counts[2] < shield_counts[1] * 2.3, shield_counts

    # Regression assertions: tail dedup, inline-ancestor promotion, bq blank-line isolation,
    # block-container separation (<details>/<summary>, <div> inside <li>), direct <hr> inside <ul>.
    for mode in ("auto", "article", "full"):
        doc_bq_io = extract_html(
            _wrap_article(
                '<blockquote>Intro<ol start="10"><li>First<pre>abc</pre></li></ol>Outro</blockquote>'
            ),
            url=base_url,
            mode=mode,
        )
        assert doc_bq_io.content.count("Outro") == 1, f"{mode}: {doc_bq_io.content!r}"
        assert (
            "> Intro\n>\n> 10. First\n>\n>     ```\n>     abc\n>     ```\n>\n> Outro"
            in doc_bq_io.content
        ), f"{mode}: {doc_bq_io.content!r}"

        doc_div_tail = extract_html(
            _wrap_article("<div>Before<ul><li>A<pre>1</pre></li></ul>After</div>"),
            url=base_url,
            mode=mode,
        )
        assert doc_div_tail.content.count("After") == 1, f"{mode}: {doc_div_tail.content!r}"

        for wrap_tag, bad_tok in (("em", "*"), ("b", "**")):
            doc_inline_wrap = extract_html(
                _wrap_article(
                    f"<div><{wrap_tag}><ul><li>First<pre>abc</pre></li></ul></{wrap_tag}></div>"
                ),
                url=base_url,
                mode=mode,
            )
            assert "- First\n\n  ```\n  abc\n  ```" in doc_inline_wrap.content, (
                f"{mode} {wrap_tag}: {doc_inline_wrap.content!r}"
            )
            assert bad_tok not in doc_inline_wrap.content, f"{mode} {wrap_tag}: {doc_inline_wrap.content!r}"

        doc_em_nested = extract_html(
            _wrap_article("<div><em><ul><li>First<ul><li>Child</li></ul></li></ul></em></div>"),
            url=base_url,
            mode=mode,
        )
        assert "- First\n  - Child" in doc_em_nested.content and "*" not in doc_em_nested.content, (
            f"{mode}: {doc_em_nested.content!r}"
        )

        doc_details = extract_html(
            _wrap_article("<div>10<details><summary>20</summary><p>30</p></details>40</div>"),
            url=base_url,
            mode=mode,
        )
        assert "1020" not in doc_details.content and "3040" not in doc_details.content, (
            f"{mode}: {doc_details.content!r}"
        )
        assert "10" in doc_details.content and "20" in doc_details.content, f"{mode}: {doc_details.content!r}"
        assert "30" in doc_details.content and "40" in doc_details.content, f"{mode}: {doc_details.content!r}"

        doc_li_divs = extract_html(
            _wrap_article("<ul><li><div>10</div><div>20 USD</div></li><li>Second</li></ul>"),
            url=base_url,
            mode=mode,
        )
        assert "1020" not in doc_li_divs.content and "- 10\n\n  20 USD\n- Second" in doc_li_divs.content, (
            f"{mode}: {doc_li_divs.content!r}"
        )

        doc_direct_hr = extract_html(
            _wrap_article("<ul><li>A</li><hr><li>B</li></ul>"),
            url=base_url,
            mode=mode,
        )
        assert "- A\n\n---\n\n- B" in doc_direct_hr.content, f"{mode}: {doc_direct_hr.content!r}"


def test_round60_regressions() -> None:
    """Round 60: split_tb_marker blank line, block-container pre parent check, nested blockquote shielding, O(N) list restore."""
    import sys
    import time

    import tls_extract.extractors.html as html_mod
    from tls_extract.extractors.html import (
        _restore_shielded_lists,
        _restore_stage1_list_markers,
        _shield_complex_lists_in_dom,
    )

    filler_intro = (
        "This is a comprehensive technical article explaining how flat list thematic break "
        "markers, block containers wrapping code fences, nested blockquotes, and single-pass "
        "shielded list restoration behave cleanly across every extraction mode."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R60</title></head><body><article>"
            f"<h1>R60</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    def _wrap_short(body: str) -> str:
        return f"<html><head><title>R60</title></head><body><article>{body}</article></body></html>"

    base_url = "https://example.org/a/page"

    # MEDIUM-1: split_tb_marker computed before needs_blank so '> Intro\n>\n> -\n>   --' is not Setext H2.
    m1_html = "<blockquote>Intro<ul><li>--</li><li>Second</li></ul></blockquote>"
    for src in (_wrap_article(m1_html), _wrap_short(m1_html)):
        for mode in ("auto", "article", "full"):
            doc = extract_html(src, url=base_url, mode=mode)
            assert "> Intro\n>\n> -\n>   --\n> - Second" in doc.content, f"{mode}: {doc.content!r}"
    restored_tb = _restore_stage1_list_markers("Intro\n- --\n- Second", "R60NONCE", [], False)
    assert restored_tb == "Intro\n\n-\n  --\n- Second", repr(restored_tb)

    # MEDIUM-2: _convert_block_container checks 'pre' in parent_tags, not id(el) in _pre_ancestors.
    m2_cases = [
        "<ul><li>10<figure>20<pre>x</pre>30</figure>40</li></ul>",
        "<ul><li>10<details><summary>20</summary><pre>x</pre>30</details>40</li></ul>",
    ]
    for snippet in m2_cases:
        for mode in ("auto", "article", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert "1020" not in doc.content and "3040" not in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            for tok in ("10", "20", "30", "40"):
                assert tok in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
    for mode in ("auto", "article", "full"):
        doc_pre_det = extract_html(
            _wrap_article("<pre>10<details>20</details>30</pre>"), url=base_url, mode=mode
        )
        assert "102030" in doc_pre_det.content, f"{mode}: {doc_pre_det.content!r}"

    # MEDIUM-3: complex top-level <blockquote> shielding preserves nested depth and escaping after <pre>.
    m3_cases = [
        (
            "<blockquote><blockquote><ul><li>First<pre>abc</pre></li></ul></blockquote></blockquote>",
            "> > - First\n> >\n> >   ```\n> >   abc\n> >   ```",
        ),
        (
            "<blockquote>One<blockquote>Two<ul><li>First<pre>abc</pre></li></ul>EndTwo</blockquote>EndOne</blockquote>",
            "> One\n> > Two\n> >\n> > - First\n> >\n> >   ```\n> >   abc\n> >   ```\n> >\n> > EndTwo\n>\n> EndOne",
        ),
        (
            "<blockquote>One<blockquote>Two</blockquote>EndOne</blockquote>",
            "> One\n> > Two\n>\n> EndOne",
        ),
        (
            "<blockquote>Intro<pre>abc</pre>- note</blockquote>",
            "> Intro\n>\n> ```\n> abc\n> ```\n>\n> \\- note",
        ),
    ]
    for snippet, expected in m3_cases:
        for src in (_wrap_article(snippet), _wrap_short(snippet)):
            for mode in ("auto", "article", "full"):
                doc = extract_html(src, url=base_url, mode=mode)
                assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
                assert "OneTwo" not in doc.content and "EndTwoEndOne" not in doc.content, doc.content
                assert "LS0X" not in doc.content and "LE0X" not in doc.content, doc.content
    # Simple prose blockquote remains unshielded in Stage 1.
    import lxml.html

    simple_bq_dom = lxml.html.fromstring("<html><body><blockquote><p>A wise quote.</p></blockquote></body></html>")
    bq_nonce, bq_lists = _shield_complex_lists_in_dom(simple_bq_dom, url=base_url)
    assert not bq_nonce and not bq_lists
    # Stage 2 unwraps <em> around nested <blockquote> cleanly (no dangling '*').
    doc_em_bq = extract_html(
        _wrap_article("<div><em><blockquote><blockquote>Nested</blockquote></blockquote></em></div>"),
        url=base_url,
        mode="full",
    )
    assert "> > Nested" in doc_em_bq.content and "*" not in doc_em_bq.content, doc_em_bq.content

    # LOW-1: preserve text before unmatched LS tokens and guarantee O(N) single-pass restoration.
    assert (
        _restore_shielded_lists("Intro TLTESTLS0X word TLTESTLS1X other TLTESTLE1X", "TLTEST", ["- One", "- Two"])
        == "Intro word\n\n- Two"
    )
    tracked_html = {html_mod.__file__}
    counts: list[int] = []
    times: list[float] = []
    for n in (500, 1000):
        sample = " ".join(f"TLTESTLS{i}X word{i}" for i in range(n))
        lists = [f"- Item {i}" for i in range(n)]
        lines = 0

        def _restore_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_html:  # type: ignore[attr-defined]
                lines += 1
            return _restore_tracer

        old_trace = sys.gettrace()
        sys.settrace(_restore_tracer)
        try:
            out = _restore_shielded_lists(sample, "TLTEST", lists)
        finally:
            sys.settrace(old_trace)
        assert "TLTEST" not in out and out.startswith("word0 word1")
        counts.append(lines)
        t0 = time.perf_counter()
        _restore_shielded_lists(sample, "TLTEST", lists)
        times.append(time.perf_counter() - t0)
    assert counts[0] > 0 and counts[1] < counts[0] * 2.3, counts
    assert times[1] < 0.5, times


def test_round61_regressions() -> None:
    """Round 61: Stage 1 block-container normalization, anonymous <p> runs, and complex <blockquote> shielding."""
    import re
    import sys

    import lxml.html

    import tls_extract.extractors.html as html_mod
    from tls_extract.extractors.html import (
        _normalize_stage1_block_containers,
        _shield_complex_lists_in_dom,
    )

    filler_intro = (
        "This is a comprehensive technical article explaining how HTML5 block containers "
        "such as figure, figcaption, details, summary, fieldset, and legend normalize in "
        "article mode so surrounding text and complex blockquotes stay intact across modes."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R61</title></head><body><article>"
            f"<h1>R61</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    base_url = "https://example.org/a/page"

    # MEDIUM-1: <figure> wrapping shielded <blockquote>/<ul> or <p> preserves both content and <figcaption>.
    m1_cases = [
        (
            "<figure><blockquote>Intro<pre>abc</pre>End</blockquote><figcaption>Chart</figcaption></figure>",
            "> Intro\n>\n> ```\n> abc\n> ```\n>\n> End\n\nChart",
        ),
        (
            "<figure><ul><li>Intro<pre>abc</pre>End</li></ul><figcaption>Chart</figcaption></figure>",
            "- Intro\n\n  ```\n  abc\n  ```\n\n  End\n\nChart",
        ),
        (
            "<figure><p>Inside figure</p><figcaption>Chart</figcaption></figure>",
            "Inside figure\n\nChart",
        ),
    ]
    for snippet, expected in m1_cases:
        for mode in ("article", "auto", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    # MEDIUM-2: <div>/<p>/bare around <figure>/<details>/<fieldset>/<div> never glues adjacent numbers or drops trailing text.
    m2_cases = [
        "<div>10<figure>20<pre>x</pre>30</figure>40</div>",
        "<div>10<details><summary>20</summary><pre>x</pre>30</details>40</div>",
        "10<details><summary>20</summary><pre>x</pre>30</details>40",
        "<div>10<fieldset><legend>20</legend><pre>x</pre>30</fieldset>40</div>",
        "<p>10<figure>20<pre>x</pre>30</figure>40</p>",
    ]
    for snippet in m2_cases:
        for mode in ("article", "auto", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert "1020" not in doc.content and "3040" not in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            for num in ("10", "20", "30", "40"):
                assert re.search(rf"\b{num}\b", doc.content), f"{mode} {snippet!r} missing {num}: {doc.content!r}"
    for mode in ("article", "auto", "full"):
        doc_divs = extract_html(_wrap_article("<div>10<div>20</div>30</div>"), url=base_url, mode=mode)
        assert "1020" not in doc_divs.content and "2030" not in doc_divs.content, f"{mode}: {doc_divs.content!r}"
        for num in ("10", "20", "30"):
            assert re.search(rf"\b{num}\b", doc_divs.content), f"{mode}: {doc_divs.content!r}"

    # MEDIUM-3: complex <blockquote> with <div>/<details>/<figure> keeps separated quoted lines.
    m3_cases = [
        ("<blockquote><div>10</div><div>20</div></blockquote>", "> 10\n>\n> 20"),
        ("<blockquote>10<div>20</div>30</blockquote>", "> 10\n>\n> 20\n>\n> 30"),
        (
            "<blockquote>10<details><summary>20</summary>30</details>40</blockquote>",
            "> 10\n>\n> 20\n>\n> 30\n>\n> 40",
        ),
        (
            "<blockquote>10<figure>20<figcaption>30</figcaption></figure>40</blockquote>",
            "> 10\n>\n> 20\n>\n> 30\n>\n> 40",
        ),
    ]
    for snippet, expected in m3_cases:
        for mode in ("article", "auto", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    # MEDIUM-4: <br> inside <blockquote>, <div>, and <section> escapes leading Markdown block markers.
    m4_bq_cases = [
        ("<blockquote>Intro<br>- note</blockquote>", "> Intro\n> \\- note"),
        ("<blockquote>Intro<br>1. note</blockquote>", "> Intro\n> 1\\. note"),
        ("<blockquote>Intro<br># note</blockquote>", "> Intro\n> \\# note"),
        ("<blockquote>Intro<br>&gt; note</blockquote>", "> Intro\n> \\> note"),
        ("<div>Intro<br>- note</div>", "Intro\n\\- note"),
        ("<section>Intro<br>- note</section>", "Intro\n\\- note"),
    ]
    for snippet, expected in m4_bq_cases:
        for mode in ("article", "auto", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"

    # Controls: simple prose <blockquote> stays unshielded; boilerplate <form><fieldset> still pruned in Stage 1.
    simple_bq_dom = lxml.html.fromstring(
        "<html><body><blockquote><p>Simple quote.</p></blockquote></body></html>"
    )
    bq_nonce, bq_lists = _shield_complex_lists_in_dom(simple_bq_dom, url=base_url)
    assert not bq_nonce and not bq_lists
    doc_simple = extract_html(
        _wrap_article("<blockquote><p>Simple quote.</p></blockquote>"), url=base_url, mode="article"
    )
    assert "> Simple quote." in doc_simple.content, doc_simple.content
    doc_form = extract_html(
        _wrap_article("<form><fieldset><legend>Subscribe</legend></fieldset></form>"),
        url=base_url,
        mode="article",
    )
    assert "Subscribe" not in doc_form.content, doc_form.content

    # Deterministic O(N) sys.settrace check on _normalize_stage1_block_containers().
    tracked_html = {html_mod.__file__}
    norm_counts: list[int] = []
    for n in (256, 512, 1024):
        body = lxml.html.Element("body")
        for i in range(n):
            fig = lxml.html.Element("figure")
            fig.text = f"lead {i}"
            det = lxml.html.Element("details")
            summ = lxml.html.Element("summary")
            summ.text = f"sum {i}"
            summ.tail = f"body {i}"
            det.append(summ)
            det.tail = f"tail {i}"
            fig.append(det)
            body.append(fig)
        lines = 0

        def _norm_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_html:  # type: ignore[attr-defined]
                lines += 1
            return _norm_tracer

        old_trace = sys.gettrace()
        sys.settrace(_norm_tracer)
        try:
            _normalize_stage1_block_containers(body)
        finally:
            sys.settrace(old_trace)
        assert not body.xpath(".//figure|.//details|.//summary")
        norm_counts.append(lines)
    assert norm_counts[0] > 0
    assert norm_counts[1] < norm_counts[0] * 2.3, norm_counts
    assert norm_counts[2] < norm_counts[1] * 2.3, norm_counts


def test_round62_regressions() -> None:
    """Round 62: HTML-block text escaping, <menu> list canonicalization, link-caption shielding, in-place block norm."""
    import re
    import sys
    import time

    import lxml.html

    import tls_extract.extractors.html as html_mod
    from tls_extract.extractors import _iter_markdown_segments
    from tls_extract.extractors.html import (
        _analyze_fences,
        _normalize_stage1_block_containers,
    )

    filler_intro = (
        "This is a comprehensive technical article explaining how literal HTML text "
        "escaping, menu list canonicalization, link captions inside HTML5 containers, "
        "and in-place anonymous paragraph wrapping work consistently across modes."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R62</title></head><body><article>"
            f"<h1>R62</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    base_url = "https://example.org/a/page"

    # MEDIUM-1: literal HTML openers from plain text are escaped so they cannot open html_block.
    m1_fence_cases = [
        "<blockquote>Intro<br>&lt;pre&gt;<pre>x</pre>End</blockquote>",
        "<p>Intro<br>&lt;pre&gt;</p><pre>x</pre><p>End</p>",
        "<blockquote>Intro<br>&lt;<span>pre&gt;</span><pre>x</pre>End</blockquote>",
    ]
    for snippet in m1_fence_cases:
        for mode in ("article", "auto", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert r"\<pre>" in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            assert _analyze_fences(doc.content) == (1, False), f"{mode} {snippet!r}: {doc.content!r}"
            segs = list(_iter_markdown_segments(doc.content))
            fences = "\n".join(body for kind, body in segs if kind == "fence")
            prose = "\n".join(body for kind, body in segs if kind == "prose")
            assert "x" in fences and "End" in prose and "End" not in fences, f"{mode}: {segs!r}"
    for snippet, expected_esc in (
        ("<p>&lt;!--</p><p>After</p>", r"\<!--"),
        ("<p>&lt;?xml</p><p>After</p>", r"\<?xml"),
        ("<p>&lt;!DOCTYPE html&gt;</p><p>After</p>", r"\<!DOCTYPE html>"),
        ("<p>&lt;script&gt;</p><p>After</p>", r"\<script>"),
    ):
        for mode in ("article", "auto", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert expected_esc in doc.content and "After" in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
    # Controls: Stage 2 leaves math comparisons unescaped (Stage 1 trafilatura already escapes \<); raw <pre>/<code> stay unescaped.
    for mode in ("article", "auto", "full"):
        doc_math = extract_html(_wrap_article("<p>x &lt; 5 and y &lt;= 10</p>"), url=base_url, mode=mode)
        if mode == "full":
            assert "x < 5 and y <= 10" in doc_math.content and r"\<" not in doc_math.content, doc_math.content
        else:
            assert r"x \< 5 and y \<= 10" in doc_math.content and r"\\<" not in doc_math.content, doc_math.content
        doc_pre = extract_html(_wrap_article("<pre>&lt;pre&gt;raw&lt;/pre&gt;</pre>"), url=base_url, mode=mode)
        assert "<pre>raw</pre>" in doc_pre.content and r"\<pre>" not in doc_pre.content, doc_pre.content
        doc_code = extract_html(_wrap_article("<p><code>&lt;pre&gt;</code></p>"), url=base_url, mode=mode)
        assert "`<pre>`" in doc_code.content, doc_code.content

    # MEDIUM-2: <menu> with direct <li> children behaves as <ul> across all modes.
    for mode in ("article", "auto", "full"):
        doc_menu = extract_html(
            _wrap_article("<div>10<menu><li>20</li><li>30</li></menu>40</div>"),
            url=base_url,
            mode=mode,
        )
        assert "- 20\n- 30" in doc_menu.content and r"\-" not in doc_menu.content, f"{mode}: {doc_menu.content!r}"
        assert re.search(r"\b10\b", doc_menu.content) and re.search(r"\b40\b", doc_menu.content), doc_menu.content
        doc_nested_menu = extract_html(
            _wrap_article("<menu><li>A<menu><li>B</li></menu></li></menu>"),
            url=base_url,
            mode=mode,
        )
        assert "- A\n  - B" in doc_nested_menu.content, f"{mode}: {doc_nested_menu.content!r}"
        doc_complex_menu = extract_html(
            _wrap_article("<menu><li>First<pre>x</pre></li><li>Second</li></menu>"),
            url=base_url,
            mode=mode,
        )
        assert "- First\n\n  ```\n  x\n  ```\n- Second" in doc_complex_menu.content, doc_complex_menu.content
        # Controls: non-list <menu> stays block container; <nav><menu> still removed.
        doc_empty_menu = extract_html(
            _wrap_article("<div>10<menu></menu>20 USD</div>"), url=base_url, mode=mode
        )
        assert "1020" not in doc_empty_menu.content and "20 USD" in doc_empty_menu.content, doc_empty_menu.content
        doc_pre_menu = extract_html(
            _wrap_article("<div>10<menu>20<pre>x</pre>30</menu>40</div>"), url=base_url, mode=mode
        )
        assert "1020" not in doc_pre_menu.content and "3040" not in doc_pre_menu.content, doc_pre_menu.content
        doc_nav_menu = extract_html(
            _wrap_article("<nav><menu><li>Home</li></menu></nav>"), url=base_url, mode=mode
        )
        assert "Home" not in doc_nav_menu.content, doc_nav_menu.content

    # MEDIUM-3: link captions in <figure>/<details>/non-form <fieldset> survive Stage 1 link-density pruning.
    for mode in ("article", "auto", "full"):
        doc_fig_link = extract_html(
            _wrap_article(
                '<figure><blockquote>Intro<pre>abc</pre>End</blockquote>'
                '<figcaption><a href="/foo">Chart</a></figcaption></figure>'
            ),
            url=base_url,
            mode=mode,
        )
        assert "[Chart](https://example.org/foo)" in doc_fig_link.content, f"{mode}: {doc_fig_link.content!r}"
        assert _analyze_fences(doc_fig_link.content) == (1, False), doc_fig_link.content
        for snippet in (
            '<div>100<details><summary><a href="/foo">200</a></summary>300</details>400</div>',
            '<p>10<details><summary><a href="/foo">200</a></summary>300</details>400</p>',
        ):
            doc_det = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert "[200](https://example.org/foo)" in doc_det.content, f"{mode} {snippet!r}: {doc_det.content!r}"
            assert "300" in doc_det.content and "400" in doc_det.content, f"{mode} {snippet!r}: {doc_det.content!r}"
        doc_fs = extract_html(
            _wrap_article('<fieldset><legend><a href="/foo">200</a></legend>300</fieldset>'),
            url=base_url,
            mode=mode,
        )
        assert "[200](https://example.org/foo)" in doc_fs.content and "300" in doc_fs.content, doc_fs.content
    # Control: boilerplate <form><fieldset><legend><a ...>Subscribe</a></legend>... still pruned in article mode.
    doc_form_sub = extract_html(
        _wrap_article(
            '<form><fieldset><legend><a href="/foo">Subscribe</a></legend>'
            "<input><button>Go</button></fieldset></form>"
        ),
        url=base_url,
        mode="article",
    )
    assert "Subscribe" not in doc_form_sub.content, doc_form_sub.content

    # LOW-1: deep parsed HTML with in-place addprevious/append scales linearly.
    tracked_html = {html_mod.__file__}
    counts: list[int] = []
    times: list[float] = []
    for n in (60, 120, 240):
        raw_html = f"<html><body>{'<div>lead' * n}x{'</div>end' * n}</body></html>"
        dom = lxml.html.fromstring(raw_html)
        lines = 0

        def _deep_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_html:  # type: ignore[attr-defined]
                lines += 1
            return _deep_tracer

        old_trace = sys.gettrace()
        sys.settrace(_deep_tracer)
        try:
            _normalize_stage1_block_containers(dom)
        finally:
            sys.settrace(old_trace)
        assert len(dom.xpath(".//p")) >= n
        counts.append(lines)
        dom2 = lxml.html.fromstring(raw_html)
        t0 = time.perf_counter()
        _normalize_stage1_block_containers(dom2)
        times.append(time.perf_counter() - t0)
    assert counts[0] > 0
    assert counts[1] < counts[0] * 2.3, counts
    assert counts[2] < counts[1] * 2.3, counts

    assert times[2] < 2.0, times



def test_round63_regressions() -> None:
    """Round 63: autolink sentinel, split/backslash literal '<', inline-wrapped complex lists, div->section prose, form strip, O(N) shield."""
    import re
    import sys
    import time

    import lxml.html

    import tls_extract.extractors.html as html_mod
    from tls_extract.extractors.html import _analyze_fences, _shield_complex_lists_in_dom

    filler_intro = (
        "This is a comprehensive technical article explaining how autolinks, split and "
        "backslash-preceded literal HTML tags, inline-wrapped complex lists, mixed prose "
        "containers, embedded forms, and precomputed shielding behave across all modes."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R63</title></head><body><article>"
            f"<h1>R63</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    base_url = "https://example.org/a/page"

    # MEDIUM-1: autolinks at line start stay genuine <https://...> autolinks (never \<https://...>).
    m1_cases = [
        '<details><summary><a href="https://example.org/doc">https://example.org/doc</a></summary>300</details>',
        '<p><a href="https://example.org/doc">https://example.org/doc</a></p>',
        '<p>See:<br><a href="https://example.org/doc">https://example.org/doc</a></p>',
        '<ul><li><a href="https://example.org/doc">https://example.org/doc</a></li></ul>',
    ]
    for snippet in m1_cases:
        for mode in ("article", "auto", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert r"\<https://example.org/doc>" not in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            if mode == "full" or "<details>" in snippet or "See:" in snippet:
                assert (
                    "<https://example.org/doc>" in doc.content
                    or "(https://example.org/doc)" in doc.content
                ), f"{mode} {snippet!r}: {doc.content!r}"
    doc_det_auto = extract_html(_wrap_article(m1_cases[0]), url=base_url, mode="article")
    assert "<https://example.org/doc>" in doc_det_auto.content and "300" in doc_det_auto.content, (
        doc_det_auto.content
    )

    # MEDIUM-2: split inline and backslash-preceded literal HTML escaped with 2*k+1 backslashes in Stage 2.
    m2_cases = [
        ("<p>Text &lt;<span>em&gt;example&lt;</span>/em&gt;</p>", r"\<em>example\</em>"),
        ("<p>Text \\&lt;em&gt;example&lt;/em&gt;</p>", r"\\\<em>example\</em>"),
        ("<p>Text \\\\&lt;em&gt;example&lt;/em&gt;</p>", r"\\\\\<em>example\</em>"),
        ("<p>Text \\<span>&lt;em&gt;</span>example</p>", r"\\\<em>example"),
        (
            "<details><summary>Info</summary>Text &lt;<span>em&gt;example&lt;</span>/em&gt;</details>",
            r"\<em>example\</em>",
        ),
        (
            "<details><summary>Info</summary>Text \\&lt;em&gt;example&lt;/em&gt;</details>",
            r"\\\<em>example\</em>",
        ),
        ("<table><tr><th>C</th></tr><tr><td>&lt;<span>em&gt;hi&lt;</span>/em&gt;</td></tr></table>", r"\<em>hi\</em>"),
        ('<p><a href="https://example.org/x">&lt;<span>em&gt;hi&lt;</span>/em&gt;</a></p>', r"\<em>hi\</em>"),
        ('<h2><img src="https://example.org/a.png" alt="&lt;em&gt;foo&lt;/em&gt;"></h2>', r"\<em>foo\</em>"),
    ]
    for snippet, expected in m2_cases:
        for mode in ("full", "article", "auto"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            if mode == "full" or "<details>" in snippet:
                assert expected in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
                assert "MDLT" not in doc.content and "MDBG" not in doc.content, doc.content
    # Controls: math, <3, raw <pre>/<code>, and angle-bracketed URLs with spaces untouched.
    for snippet, expected in (
        ("<p>x &lt; 5 and y &lt;= 10</p>", "x < 5 and y <= 10"),
        ("<p>love &lt;3</p>", "love <3"),
        ("<pre>&lt;em&gt;x&lt;/em&gt;</pre>", "<em>x</em>"),
        ("<p><code>&lt;em&gt;x&lt;/em&gt;</code></p>", "`<em>x</em>`"),
        ('<p><a href="https://example.org/a b">label</a></p>', "[label](https://example.org/a%20b)"),
        ('<p><video poster="https://example.org/a b"></video></p>', "![](https://example.org/a%20b)"),
    ):
        doc = extract_html(_wrap_article(snippet), url=base_url, mode="full")
        assert expected in doc.content, f"{snippet!r}: {doc.content!r}"
        assert r"\<em" not in doc.content and r"\<3" not in doc.content, doc.content

    # MEDIUM-3: complex lists/blockquotes inside <ins>/<em> shield cleanly; <del><figure> control stays intact.
    for wrap_tag in ("ins", "em"):
        snippet = f"<{wrap_tag}><menu><li>10<blockquote>20<pre>x</pre>30</blockquote>40</li><li>50</li></menu></{wrap_tag}>"
        for mode in ("article", "auto", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert _analyze_fences(doc.content) == (1, False), f"{mode} {wrap_tag}: {doc.content!r}"
            assert "> 20" in doc.content and "> 30" in doc.content, f"{mode} {wrap_tag}: {doc.content!r}"
            assert "3040" not in doc.content, f"{mode} {wrap_tag}: {doc.content!r}"
            for tok in ("10", "20", "30", "40", "50"):
                assert re.search(rf"\b{tok}\b", doc.content), f"{mode} {wrap_tag}: {doc.content!r}"
    for mode in ("article", "auto", "full"):
        doc_del_fig = extract_html(
            _wrap_article(
                '<div><del><figure><img src="i.png" alt="100"><figcaption>old</figcaption></figure></del> 99 USD</div>'
            ),
            url=base_url,
            mode=mode,
        )
        assert "old~~ 99 USD" in doc_del_fig.content, f"{mode}: {doc_del_fig.content!r}"

    # MEDIUM-4: plain <div> mixing non-link prose with link-only <menu>/<ul>/<p> preserves prose in Stage 1.
    m4_cases = [
        (
            '<div>Fee is 10 USD<menu><li><a href="/a">Plan A</a></li><li><a href="/b">Plan B</a></li></menu>Total 40 USD</div>',
            ("Fee is 10 USD", "Total 40 USD"),
        ),
        (
            '<div><p>Fee is 10 USD</p><ul><li><a href="/a">Plan A</a></li><li><a href="/b">Plan B</a></li></ul><p>Total 40 USD</p></div>',
            ("Fee is 10 USD", "Total 40 USD"),
        ),
        (
            '<div>100<p><a href="/a">Link</a></p>200</div>',
            ("100", "200"),
        ),
    ]
    for snippet, must_keep in m4_cases:
        for mode in ("article", "auto", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            for tok in must_keep:
                assert tok in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
    # Controls: sidebar and pure-link <div> still pruned in article mode.
    doc_sb = extract_html(
        _wrap_article('<div class="sidebar"><p>Sidebar junk</p></div>'),
        url=base_url,
        mode="article",
    )
    assert "Sidebar junk" not in doc_sb.content, doc_sb.content
    doc_pure_links = extract_html(
        _wrap_article('<div><ul><li><a href="/a">NavA</a></li><li><a href="/b">NavB</a></li></ul></div>'),
        url=base_url,
        mode="article",
    )
    assert "NavA" not in doc_pure_links.content and "NavB" not in doc_pure_links.content, doc_pure_links.content

    # LOW-1: <form> inside shielded <details> is removed in article/auto (preserved in full) without gluing.
    form_det = (
        "<details><summary>Details</summary><form><fieldset>"
        '<legend><a href="/foo">Subscribe</a></legend><input><button>Go</button>'
        "</fieldset></form></details>"
    )
    for mode in ("article", "auto"):
        doc_fd = extract_html(_wrap_article(form_det), url=base_url, mode=mode)
        assert "Details" in doc_fd.content, f"{mode}: {doc_fd.content!r}"
        assert "Subscribe" not in doc_fd.content and "Go" not in doc_fd.content, f"{mode}: {doc_fd.content!r}"
    doc_fd_full = extract_html(_wrap_article(form_det), url=base_url, mode="full")
    assert "Details" in doc_fd_full.content and "Subscribe" in doc_fd_full.content and "Go" in doc_fd_full.content
    for mode in ("article", "auto", "full"):
        doc_fg = extract_html(
            _wrap_article("<details><summary>10<form><input></form>20</summary>30</details>"),
            url=base_url,
            mode=mode,
        )
        assert "1020" not in doc_fg.content and "10" in doc_fg.content and "20" in doc_fg.content and "30" in doc_fg.content, (
            f"{mode}: {doc_fg.content!r}"
        )

    # LOW-2: nested empty <details> with image scales strictly O(N) in _shield_complex_lists_in_dom().
    tracked_html = {html_mod.__file__}
    counts: list[int] = []
    times: list[float] = []
    for n in (60, 120, 240):
        raw_html = f"<html><body>{'<details>' * n}<img src=\"a\">{'</details>' * n}</body></html>"
        dom = lxml.html.fromstring(raw_html)
        lines = 0

        def _det_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_html:  # type: ignore[attr-defined]
                lines += 1
            return _det_tracer

        old_trace = sys.gettrace()
        sys.settrace(_det_tracer)
        try:
            lnonce, llists = _shield_complex_lists_in_dom(dom, url=base_url)
        finally:
            sys.settrace(old_trace)
        assert not lnonce and not llists
        counts.append(lines)
        dom2 = lxml.html.fromstring(raw_html)
        t0 = time.perf_counter()
        _shield_complex_lists_in_dom(dom2, url=base_url)
        times.append(time.perf_counter() - t0)
    assert counts[0] > 0
    assert counts[1] < counts[0] * 2.3, counts
    assert counts[2] < counts[1] * 2.3, counts

    assert times[2] < 2.0, times


def test_round64_regressions() -> None:
    import sys
    import time

    import lxml.html

    import tls_extract.extractors.html as html_mod
    from tls_extract.extractors.html import (
        _escape_md_plain_bracket_label,
        _shield_complex_lists_in_dom,
    )

    base_url = "https://example.org/"
    filler_intro = (
        "This is a comprehensive technical article explaining how mixed prose containers, "
        "autolink schemes, deferred sibling removal, trailing backslashes before inline "
        "Markdown constructs, and HTML tags inside image alt text behave across all modes."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R64</title></head><body><article>"
            f"<h1>R64</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    # Shared helper: escape_md_block_boundaries()
    assert escape_md_block_boundaries("<pre>\nbody") == "\\<pre>\nbody"
    assert escape_md_block_boundaries("<!--\n-->") == "\\<!--\n-->"
    assert escape_md_block_boundaries("<?xml version='1.0'?>") == "\\<?xml version='1.0'?>"
    assert escape_md_block_boundaries("<![CDATA[x]]>") == "\\<![CDATA[x]]>"
    assert escape_md_block_boundaries("   </div>") == "   \\</div>"
    assert escape_md_block_boundaries("```python\nx") == "\\`\\`\\`python\nx"
    assert escape_md_block_boundaries("   ~~~~") == "   \\~\\~\\~\\~"
    for unchanged in (
        "",
        "Use <div> and <span> tags.",
        "x < 5",
        "< 5",
        "    <pre>",
        "    ```",
        "``inline``",
    ):
        assert escape_md_block_boundaries(unchanged) is unchanged

    # MEDIUM-1: plain <div> with <p> mixing non-link alnum prose and <a> is preserved in Stage 1.
    for snippet, must_keep in (
        (
            '<div><p>Fee is 10 USD <a href="/pricing">(pricing)</a></p><p><a href="/a">Plan A</a></p></div>',
            ("Fee is 10 USD", "[(pricing)](https://example.org/pricing)"),
        ),
        (
            '<div><p><a href="/a">Plan A</a> costs 10 USD</p><p><a href="/b">Plan B</a></p></div>',
            ("costs 10 USD",),
        ),
    ):
        for mode in ("article", "auto", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            for tok in must_keep:
                assert tok in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
    # Controls: punctuation-separated link bars, styled link text, pure-link <div>, and sidebar stay pruned.
    for pruned_html, forbidden in (
        ('<p><a href="/a">Plan A</a></p>', ("Plan A",)),
        (
            '<div><p><a href="/a">LinkA</a> | <a href="/b">LinkB</a></p><p><a href="/c">LinkC</a></p></div>',
            ("LinkA", "LinkB", "LinkC"),
        ),
        (
            '<div><p><a href="/a"><em>StyledA</em></a></p><p><a href="/b">StyledB</a></p></div>',
            ("StyledA", "StyledB"),
        ),
        (
            '<div><ul><li><a href="/a">NavA</a></li><li><a href="/b">NavB</a></li></ul></div>',
            ("NavA", "NavB"),
        ),
        ('<div class="sidebar"><p>Sidebar junk</p></div>', ("Sidebar junk",)),
    ):
        doc_pruned = extract_html(_wrap_article(pruned_html), url=base_url, mode="article")
        for tok in forbidden:
            assert tok not in doc_pruned.content, f"{pruned_html!r}: {doc_pruned.content!r}"

    # MEDIUM-2: relative URLs and #fragment links never become invalid CommonMark autolinks.
    doc_frag = extract_html(
        _wrap_article('<p>See <a href="#intro">#intro</a> and <a href="doc">doc</a> and <a href="/path">/path</a>.</p>'),
        url="",
        mode="full",
    )
    assert "[#intro](#intro)" in doc_frag.content and "<#intro>" not in doc_frag.content, doc_frag.content
    assert "[doc](doc)" in doc_frag.content and "<doc>" not in doc_frag.content, doc_frag.content
    assert "[/path](/path)" in doc_frag.content and "</path>" not in doc_frag.content, doc_frag.content
    doc_auto_ok = extract_html(
        _wrap_article(
            '<p>See <a href="https://example.org/doc">https://example.org/doc</a> '
            'and <a href="mailto:user@example.org">mailto:user@example.org</a>.</p>'
        ),
        url="",
        mode="full",
    )
    assert "<https://example.org/doc>" in doc_auto_ok.content, doc_auto_ok.content
    assert "<mailto:user@example.org>" in doc_auto_ok.content, doc_auto_ok.content

    # LOW-1: deferred sibling removal after form stripping in _shield_complex_lists_in_dom() is O(N).
    tracked_html = {html_mod.__file__}
    counts: list[int] = []
    times: list[float] = []
    for n in (32, 64, 128, 256):
        raw_html = f"<html><body><div>{'<details><form>Text</form></details>' * n}</div></body></html>"
        dom = lxml.html.fromstring(raw_html)
        lines = 0

        def _form_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_html:  # type: ignore[attr-defined]
                lines += 1
            return _form_tracer

        old_trace = sys.gettrace()
        sys.settrace(_form_tracer)
        try:
            lnonce, llists = _shield_complex_lists_in_dom(dom, url=base_url)
        finally:
            sys.settrace(old_trace)
        assert not lnonce and not llists
        counts.append(lines)
        dom2 = lxml.html.fromstring(raw_html)
        t0 = time.perf_counter()
        _shield_complex_lists_in_dom(dom2, url=base_url)
        times.append(time.perf_counter() - t0)
    assert counts[0] > 0
    assert counts[1] < counts[0] * 2.3, counts
    assert counts[2] < counts[1] * 2.3, counts

    assert counts[3] < counts[2] * 2.3, counts
    assert times[3] < 2.0, times

    # LOW-2: trailing backslash before inline Markdown openers doubled across Markdown modes.
    for mode in ("article", "auto", "full"):
        doc_l = extract_html(
            _wrap_article('<p>Path: C:\\<a href="/dir">docs</a></p>'),
            url=base_url,
            mode=mode,
        )
        assert "C:\\\\[docs](https://example.org/dir)" in doc_l.content, f"{mode}: {doc_l.content!r}"
        doc_al = extract_html(
            _wrap_article('<p>Path: C:\\<a href="https://example.org/doc">https://example.org/doc</a></p>'),
            url=base_url,
            mode=mode,
        )
        if mode == "full":
            assert "C:\\\\<https://example.org/doc>" in doc_al.content, f"{mode}: {doc_al.content!r}"
        else:
            assert (
                "C:\\\\<https://example.org/doc>" in doc_al.content
                or "C:\\\\[https://example.org/doc](https://example.org/doc)" in doc_al.content
            ), f"{mode}: {doc_al.content!r}"
        doc_2bs = extract_html(
            _wrap_article('<p>Path: C:\\\\<a href="/dir">docs</a></p>'),
            url=base_url,
            mode=mode,
        )
        assert "C:\\\\\\\\[docs](https://example.org/dir)" in doc_2bs.content, f"{mode}: {doc_2bs.content!r}"
        doc_sp = extract_html(
            _wrap_article('<p>Path: C:<span>\\</span><a href="/dir">docs</a></p>'),
            url=base_url,
            mode=mode,
        )
        assert "C:\\\\[docs](https://example.org/dir)" in doc_sp.content, f"{mode}: {doc_sp.content!r}"
        doc_code = extract_html(
            _wrap_article("<p>Path: C:\\<code>x</code></p>"),
            url=base_url,
            mode=mode,
        )
        assert "C:\\\\`x`" in doc_code.content, f"{mode}: {doc_code.content!r}"
        doc_em = extract_html(
            _wrap_article("<p>Path: C:\\<em>x</em></p>"),
            url=base_url,
            mode=mode,
        )
        assert "C:\\\\*x*" in doc_em.content or "C:\\\\_x_" in doc_em.content, f"{mode}: {doc_em.content!r}"
        doc_del = extract_html(
            _wrap_article("<p>Path: C:\\<del>x</del></p>"),
            url=base_url,
            mode=mode,
        )
        assert "C:\\\\~~x~~" in doc_del.content, f"{mode}: {doc_del.content!r}"
        doc_bang = extract_html(
            _wrap_article('<p>Path: C:\\!<a href="/dir">docs</a></p>'),
            url=base_url,
            mode=mode,
        )
        assert "C:\\\\\\![docs](https://example.org/dir)" in doc_bang.content, f"{mode}: {doc_bang.content!r}"
        doc_ws = extract_html(
            _wrap_article('<p>Path: C:\\<a href="/dir"> docs</a></p>'),
            url=base_url,
            mode=mode,
        )
        assert "C:\\\\[docs]" not in doc_ws.content and "[docs](https://example.org/dir)" in doc_ws.content, (
            f"{mode}: {doc_ws.content!r}"
        )
        doc_plain = extract_html(
            _wrap_article("<p>Path: C:\\Windows\\System32</p>"),
            url=base_url,
            mode=mode,
        )
        assert "C:\\Windows\\System32" in doc_plain.content and "C:\\\\Windows" not in doc_plain.content, (
            f"{mode}: {doc_plain.content!r}"
        )
        doc_js = extract_html(
            _wrap_article('<p>Path: C:\\<a href="javascript:alert(1)">docs</a></p>'),
            url=base_url,
            mode=mode,
        )
        assert "C:\\docs" in doc_js.content and "C:\\\\docs" not in doc_js.content, f"{mode}: {doc_js.content!r}"
    doc_img_bs = extract_html(
        _wrap_article('<p>Path: C:\\<img src="i.png" alt="pic"></p>'),
        url=base_url,
        mode="full",
    )
    assert "C:\\\\![pic](https://example.org/i.png)" in doc_img_bs.content, doc_img_bs.content

    # LOW-3: literal HTML tags in image alt text are escaped (and preceding backslashes doubled).
    assert _escape_md_plain_bracket_label("Use <em> for emphasis") == "Use \\<em> for emphasis"
    assert _escape_md_plain_bracket_label("Use \\<em> for emphasis") == "Use \\\\\\<em> for emphasis"
    assert _escape_md_plain_bracket_label("a < 5") == "a < 5"
    assert _escape_md_plain_bracket_label("a <!-- c -->") == "a \\<!-- c -->"
    assert _escape_md_plain_bracket_label("a <?xml?>") == "a \\<?xml?>"
    assert _escape_md_plain_bracket_label("a </em >") == "a \\</em >"
    doc_alt = extract_html(
        _wrap_article('<p><img src="i.png" alt="Use &lt;em&gt; for emphasis"></p>'),
        url=base_url,
        mode="full",
    )
    assert "![Use \\<em> for emphasis](https://example.org/i.png)" in doc_alt.content, doc_alt.content
    doc_alt_ctrl = extract_html(
        _wrap_article('<p><img src="i.png" alt="a &lt; 5"></p>'),
        url=base_url,
        mode="full",
    )
    assert "![a < 5](https://example.org/i.png)" in doc_alt_ctrl.content, doc_alt_ctrl.content


def test_round65_regressions() -> None:
    """Round 65: nested plain <div> promotion, backtick escaping in alt/link labels, closing-delim backslash."""
    from tls_extract.extractors.html import (
        _escape_md_link_label_md,
        _escape_md_plain_bracket_label,
    )

    base_url = "https://example.org/"
    filler_intro = (
        "This is a comprehensive technical article explaining how nested plain div promotion, "
        "backtick escaping inside image alt text and link labels, and trailing backslashes "
        "before closing inline emphasis delimiters behave consistently across extraction modes."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R65</title></head><body><article>"
            f"<h1>R65</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    # MEDIUM-1: nested plain <div>s wrapping non-link alnum prose + <a> promote unconditionally.
    inner_prose = (
        '<p>Fee is 10 USD <a href="/pricing">(pricing)</a></p><p><a href="/a">Plan A</a></p>'
    )
    for snippet in (
        f"<div><div>{inner_prose}</div></div>",
        f"<div><div><div>{inner_prose}</div></div></div>",
    ):
        for mode in ("article", "auto", "full"):
            doc = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert "Fee is 10 USD" in doc.content, f"{mode} {snippet!r}: {doc.content!r}"
            assert "[(pricing)](https://example.org/pricing)" in doc.content, (
                f"{mode} {snippet!r}: {doc.content!r}"
            )
    # Controls: sidebar wrapping nested <div>, nested pure-link <div>, and punctuation link bar stay pruned.
    for pruned_html, forbidden in (
        (f'<div class="sidebar"><div>{inner_prose}</div></div>', ("Fee is 10 USD",)),
        (
            '<div><div><ul><li><a href="/a">NavA</a></li><li><a href="/b">NavB</a></li></ul></div></div>',
            ("NavA", "NavB"),
        ),
        (
            '<div><div><p><a href="/a">BarA</a> | <a href="/b">BarB</a></p><p><a href="/c">BarC</a></p></div></div>',
            ("BarA", "BarB", "BarC"),
        ),
    ):
        doc_pruned = extract_html(_wrap_article(pruned_html), url=base_url, mode="article")
        for tok in forbidden:
            assert tok not in doc_pruned.content, f"{pruned_html!r}: {doc_pruned.content!r}"

    # MEDIUM-2: backticks inside image alt and link labels are escaped (code spans kept intact).
    assert _escape_md_plain_bracket_label("Backtick (`)") == "Backtick (\\`)"
    assert _escape_md_plain_bracket_label("Backtick (\\`)") == "Backtick (\\\\\\`)"
    assert _escape_md_link_label_md("Backtick (`)") == "Backtick (\\`)"
    assert _escape_md_link_label_md("Backtick (\\`)") == "Backtick (\\\\\\`)"
    assert _escape_md_link_label_md("`foo`") == "`foo`"
    assert _escape_md_link_label_md("\\`foo`") == "\\\\\\`foo\\`"
    doc_imgs = extract_html(
        _wrap_article('<p><img src="i.png" alt="Backtick (`)"> and <img src="j.png" alt="Backtick (`)"></p>'),
        url=base_url,
        mode="full",
    )
    assert "![Backtick (\\`)](https://example.org/i.png)" in doc_imgs.content, doc_imgs.content
    assert "![Backtick (\\`)](https://example.org/j.png)" in doc_imgs.content, doc_imgs.content
    for mode in ("article", "auto", "full"):
        doc_links = extract_html(
            _wrap_article('<p>See <a href="/i">Backtick (`)</a> and <a href="/j">Backtick (`)</a> today.</p>'),
            url=base_url,
            mode=mode,
        )
        assert "[Backtick (\\`)](https://example.org/i)" in doc_links.content, f"{mode}: {doc_links.content!r}"
        assert "[Backtick (\\`)](https://example.org/j)" in doc_links.content, f"{mode}: {doc_links.content!r}"
        doc_code_link = extract_html(
            _wrap_article('<p>See <a href="/i"><code>foo</code></a> today.</p>'),
            url=base_url,
            mode=mode,
        )
        assert "[`foo`](https://example.org/i)" in doc_code_link.content, f"{mode}: {doc_code_link.content!r}"

    # LOW-1: trailing backslashes before closing emphasis/strong/del/q delimiters are doubled.
    closing_cases = [
        ("<p>Install to <em>C:\\</em> now.</p>", ("*C:\\\\*", "_C:\\\\_")),
        ("<p>Install to <em>C:\\ </em> now.</p>", ("*C:\\\\*", "_C:\\\\_")),
        ("<p>Install to <em>C:\\\\</em> now.</p>", ("*C:\\\\\\\\*", "_C:\\\\\\\\_")),
        ("<p>Install to <strong>C:\\</strong> now.</p>", ("**C:\\\\**",)),
        ("<p>Install to <del>C:\\</del> now.</p>", ("~~C:\\\\~~",)),
        ("<p>Install to <strong><em>C:\\</em></strong> now.</p>", ("***C:\\\\***", "**_C:\\\\_**")),
        ("<p>Install to <em><span>C:\\</span></em> now.</p>", ("*C:\\\\*", "_C:\\\\_")),
        ("<p>Install to <code>C:\\</code> now.</p>", ("`C:\\`",)),
        ("<p>Install to <em>C:\\<span>  </span>\\</em> now.</p>", ("\\ \\\\*", "\\  \\\\*", "\\ \\\\_", "\\  \\\\_")),
    ]
    for mode in ("article", "auto", "full"):
        for snippet, valid in closing_cases:
            doc_c = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert any(v in doc_c.content for v in valid), f"{mode} {snippet!r}: {doc_c.content!r}"
    doc_q = extract_html(_wrap_article("<p>Install to <q>C:\\</q> now.</p>"), url=base_url, mode="full")
    assert '"C:\\\\"' in doc_q.content, doc_q.content


def test_round66_regressions() -> None:
    """Round 66: anchor literal sentinel, <br> closing-delim backslash, Stage 1/2 double-escape, C:\\[temp]."""
    base_url = "https://example.org/"
    filler_intro = (
        "This is a comprehensive technical article explaining how anchor literal sentinels, "
        "trailing line breaks inside emphasis delimiters, backslash escaping inside links, "
        "and mixed code spans or images inside anchor labels behave across all modes."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R66</title></head><body><article>"
            f"<h1>R66</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    # MEDIUM-1: literal backticks / brackets inside <a> stay escaped without touching <code> or <img>.
    for mode in ("article", "auto", "full"):
        doc_bt_code = extract_html(
            _wrap_article('<p>Install to <a href="/i">Backtick (`) <code>x</code></a> now.</p>'),
            url=base_url,
            mode=mode,
        )
        assert "[Backtick (\\`) `x`](https://example.org/i)" in doc_bt_code.content, (
            f"{mode}: {doc_bt_code.content!r}"
        )
        assert "MDAL" not in doc_bt_code.content, doc_bt_code.content
        doc_code_br = extract_html(
            _wrap_article('<p>Install to <a href="/i"><code>[x]</code></a> now.</p>'),
            url=base_url,
            mode=mode,
        )
        assert "[`[x]`](https://example.org/i)" in doc_code_br.content, f"{mode}: {doc_code_br.content!r}"
        doc_no_href = extract_html(
            _wrap_article("<p><a>Backtick (`) [x]</a></p>"),
            url=base_url,
            mode=mode,
        )
        assert "MDAL" not in doc_no_href.content and "MDLT" not in doc_no_href.content, (
            f"{mode}: {doc_no_href.content!r}"
        )
    doc_bt_img = extract_html(
        _wrap_article('<p>Install to <a href="/i">Backtick (`) <img src="i.png" title="`" alt="pic"></a> now.</p>'),
        url=base_url,
        mode="full",
    )
    assert '[Backtick (\\`) ![pic](https://example.org/i.png "`")](https://example.org/i)' in doc_bt_img.content, (
        doc_bt_img.content
    )
    assert "MDAL" not in doc_bt_img.content, doc_bt_img.content

    # LOW-1: trailing <br> inside emphasis preserves nonws_trailing_bs without affecting links after <br>.
    for mode in ("article", "auto", "full"):
        doc_em_br = extract_html(
            _wrap_article("<p>Install to <em>C:\\<br></em> now.</p>"),
            url=base_url,
            mode=mode,
        )
        assert "*C:\\\\*" in doc_em_br.content or "_C:\\\\_" in doc_em_br.content, (
            f"{mode}: {doc_em_br.content!r}"
        )
        doc_em_2br = extract_html(
            _wrap_article("<p>Install to <em>C:\\<br><br> </em> now.</p>"),
            url=base_url,
            mode=mode,
        )
        assert "*C:\\\\*" in doc_em_2br.content or "_C:\\\\_" in doc_em_2br.content, (
            f"{mode}: {doc_em_2br.content!r}"
        )
        doc_em_br_more = extract_html(
            _wrap_article("<p>Install to <em>C:\\<br>more</em> now.</p>"),
            url=base_url,
            mode=mode,
        )
        if mode == "full":
            assert "*C:\\\\\nmore*" in doc_em_br_more.content, f"{mode}: {doc_em_br_more.content!r}"
        else:
            assert (
                "*C:\\ more*" in doc_em_br_more.content
                or "_C:\\ more_" in doc_em_br_more.content
                or "*C:\\\\\nmore*" in doc_em_br_more.content
            ), f"{mode}: {doc_em_br_more.content!r}"
        doc_br_a = extract_html(
            _wrap_article('<p>Path: C:\\<br><a href="/dir">docs</a></p>'),
            url=base_url,
            mode=mode,
        )
        assert "C:\\\\\n[docs](https://example.org/dir)" in doc_br_a.content, (
            f"{mode}: {doc_br_a.content!r}"
        )

    # LOW-2: exact backslash counts inside <a><em>...</em></a> and plain <a>...</a> across all Markdown modes.
    for mode in ("article", "auto", "full"):
        doc_a_em1 = extract_html(
            _wrap_article('<p>Install to <a href="/i"><em>C:\\</em></a> now.</p>'),
            url=base_url,
            mode=mode,
        )
        assert (
            "[*C:\\\\*](https://example.org/i)" in doc_a_em1.content
            or "[_C:\\\\_](https://example.org/i)" in doc_a_em1.content
        ), f"{mode}: {doc_a_em1.content!r}"
        assert "\\\\\\\\*" not in doc_a_em1.content and "\\\\\\\\_" not in doc_a_em1.content, doc_a_em1.content
        doc_a_em2 = extract_html(
            _wrap_article('<p>Install to <a href="/i"><em>C:\\\\</em></a> now.</p>'),
            url=base_url,
            mode=mode,
        )
        assert (
            "[*C:\\\\\\\\*](https://example.org/i)" in doc_a_em2.content
            or "[_C:\\\\\\\\_](https://example.org/i)" in doc_a_em2.content
        ), f"{mode}: {doc_a_em2.content!r}"
        doc_a_em_tail = extract_html(
            _wrap_article('<p>Install to <a href="/i"><em>foo</em> C:\\</a> now.</p>'),
            url=base_url,
            mode=mode,
        )
        assert (
            "[*foo* C:\\\\](https://example.org/i)" in doc_a_em_tail.content
            or "[_foo_ C:\\\\](https://example.org/i)" in doc_a_em_tail.content
        ), f"{mode}: {doc_a_em_tail.content!r}"
        doc_a1 = extract_html(
            _wrap_article('<p>Install to <a href="/i">C:\\</a> now.</p>'),
            url=base_url,
            mode=mode,
        )
        assert "[C:\\\\](https://example.org/i)" in doc_a1.content, f"{mode}: {doc_a1.content!r}"
        doc_a2 = extract_html(
            _wrap_article('<p>Install to <a href="/i">C:\\\\</a> now.</p>'),
            url=base_url,
            mode=mode,
        )
        assert "[C:\\\\\\\\](https://example.org/i)" in doc_a2.content, f"{mode}: {doc_a2.content!r}"

    # LOW-3: literal backslashes before brackets/backticks inside <a> get exact 2*k+1 backslashes.
    for mode in ("article", "auto", "full"):
        for snippet, expected in (
            ('<p>Install to <a href="/i">C:\\[temp]</a> now.</p>', "[C:\\\\\\[temp\\]](https://example.org/i)"),
            (
                '<p>Install to <a href="/i">C:\\<span>[temp]</span></a> now.</p>',
                "[C:\\\\\\[temp\\]](https://example.org/i)",
            ),
            ('<p>Install to <a href="/i">C:\\`x`</a> now.</p>', "[C:\\\\\\`x\\`](https://example.org/i)"),
            (
                '<p>Install to <a href="/i">C:\\[&lt;em&gt;x&lt;/em&gt;]</a> now.</p>',
                "[C:\\\\\\[\\<em>x\\</em>\\]](https://example.org/i)",
            ),
        ):
            doc_l3 = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert expected in doc_l3.content, f"{mode} {snippet!r}: {doc_l3.content!r}"
            assert "MDAL" not in doc_l3.content and "MDLT" not in doc_l3.content, doc_l3.content


def test_round67_regressions() -> None:
    """Round 67: delim boundary in Stage 1 trailing bs, video MDAL, §2.4 backslashes, newline bs."""
    import sys

    import lxml.html

    import tls_extract.extractors.html as html_mod
    from tls_extract.extractors.html import (
        _escape_bangs_before_links_in_dom,
        _escape_trailing_backslash_before_newline,
    )

    base_url = "https://example.org/"
    filler_intro = (
        "This is a comprehensive technical article explaining how delimiter boundaries inside "
        "anchor trailing backslash escaping, video fallback labels, CommonMark backslash "
        "escaping for Windows paths, and trailing backslashes before newlines behave across modes."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R67</title></head><body><article>"
            f"<h1>R67</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    # MEDIUM-1: Stage 1 trailing-bs scan stops at </em/> delimiter boundary (no summing across </em>).
    for mode in ("article", "auto", "full"):
        doc_m1 = extract_html(
            _wrap_article('<p>Open <a href="/i"><em>C:\\</em>\\</a> now.</p>'),
            url=base_url,
            mode=mode,
        )
        assert (
            "[*C:\\\\*\\\\](https://example.org/i)" in doc_m1.content
            or "[_C:\\\\_\\\\](https://example.org/i)" in doc_m1.content
        ), f"{mode}: {doc_m1.content!r}"
        doc_m1_2 = extract_html(
            _wrap_article('<p>Open <a href="/i"><em>C:\\\\</em>\\\\</a> now.</p>'),
            url=base_url,
            mode=mode,
        )
        assert (
            "[*C:\\\\\\\\*\\\\\\\\](https://example.org/i)" in doc_m1_2.content
            or "[_C:\\\\\\\\_\\\\\\\\](https://example.org/i)" in doc_m1_2.content
        ), f"{mode}: {doc_m1_2.content!r}"
        doc_m1_only = extract_html(
            _wrap_article('<p>Open <a href="/i"><em>C:\\</em></a> now.</p>'),
            url=base_url,
            mode=mode,
        )
        assert (
            "[*C:\\\\*](https://example.org/i)" in doc_m1_only.content
            or "[_C:\\\\_](https://example.org/i)" in doc_m1_only.content
        ), f"{mode}: {doc_m1_only.content!r}"

    # MEDIUM-2: <video> fallback labels use _resolve_a_literals() (no leaked MDAL, exact C:\[temp]).
    doc_m2_a = extract_html(
        _wrap_article('<p><a href="/i"><video poster="i.jpg" src="v.mp4">C:\\[temp]</video></a></p>'),
        url=base_url,
        mode="full",
    )
    assert "[![C:\\\\\\[temp\\]](https://example.org/i.jpg)](https://example.org/i)" in doc_m2_a.content, (
        doc_m2_a.content
    )
    assert "MDAL" not in doc_m2_a.content, doc_m2_a.content
    doc_m2_solo = extract_html(
        _wrap_article('<p><video poster="i.jpg" src="v.mp4">C:\\[temp]</video></p>'),
        url=base_url,
        mode="full",
    )
    assert "[![C:\\\\\\[temp\\]](https://example.org/i.jpg)](https://example.org/v.mp4)" in doc_m2_solo.content, (
        doc_m2_solo.content
    )
    doc_m2_bt = extract_html(
        _wrap_article('<p><video poster="i.jpg" src="v.mp4">Backtick (`) <code>x</code></video></p>'),
        url=base_url,
        mode="full",
    )
    assert "[![Backtick (\\`) `x`](https://example.org/i.jpg)](https://example.org/v.mp4)" in doc_m2_bt.content, (
        doc_m2_bt.content
    )

    # LOW-1: CommonMark §2.4 backslashes in Windows paths across all Markdown modes.
    for mode in ("article", "auto", "full"):
        doc_unc = extract_html(
            _wrap_article('<p>Share <a href="/i">\\\\server\\share\\</a> here.</p>'),
            url=base_url,
            mode=mode,
        )
        assert "[\\\\\\\\server\\share\\\\](https://example.org/i)" in doc_unc.content, (
            f"{mode}: {doc_unc.content!r}"
        )
        doc_u = extract_html(
            _wrap_article('<p>Dir <a href="/i">C:\\_temp_</a> here.</p>'),
            url=base_url,
            mode=mode,
        )
        assert (
            "[C:\\\\\\_temp_](https://example.org/i)" in doc_u.content
            or "[C:\\\\\\_temp\\_](https://example.org/i)" in doc_u.content
        ), f"{mode}: {doc_u.content!r}"
        doc_star = extract_html(
            _wrap_article('<p>Glob <a href="/i">C:\\*temp*</a> here.</p>'),
            url=base_url,
            mode=mode,
        )
        assert "[C:\\\\\\*temp\\*](https://example.org/i)" in doc_star.content, (
            f"{mode}: {doc_star.content!r}"
        )
        doc_dash = extract_html(
            _wrap_article('<p>Flag <a href="/i">C:\\-temp</a> here.</p>'),
            url=base_url,
            mode=mode,
        )
        assert "[C:\\\\-temp](https://example.org/i)" in doc_dash.content, (
            f"{mode}: {doc_dash.content!r}"
        )
        doc_split_u = extract_html(
            _wrap_article("<p>Dir C:\\<span>_temp_</span> here.</p>"),
            url=base_url,
            mode=mode,
        )
        assert "C:\\\\\\_temp_" in doc_split_u.content or "C:\\\\\\_temp\\_" in doc_split_u.content, (
            f"{mode}: {doc_split_u.content!r}"
        )
        doc_split_unc = extract_html(
            _wrap_article("<p>Share <span>\\</span>\\server\\share here.</p>"),
            url=base_url,
            mode=mode,
        )
        assert "\\\\\\\\server\\share" in doc_split_unc.content, f"{mode}: {doc_split_unc.content!r}"
        doc_ctrl_win = extract_html(
            _wrap_article("<p>Path: C:\\Windows\\System32</p>"),
            url=base_url,
            mode=mode,
        )
        assert "C:\\Windows\\System32" in doc_ctrl_win.content and "C:\\\\Windows" not in doc_ctrl_win.content, (
            f"{mode}: {doc_ctrl_win.content!r}"
        )
        doc_bang_t = extract_html(
            _wrap_article("<p>Path: C:\\!temp</p>"),
            url=base_url,
            mode=mode,
        )
        assert "C:\\\\!temp" in doc_bang_t.content, f"{mode}: {doc_bang_t.content!r}"
        doc_bang_sp = extract_html(
            _wrap_article("<p>Path: C:\\!<span>temp</span></p>"),
            url=base_url,
            mode=mode,
        )
        assert "C:\\\\!temp" in doc_bang_sp.content, f"{mode}: {doc_bang_sp.content!r}"
        doc_eof_2bs = extract_html(
            _wrap_article("<p>Path: C:\\\\</p>"),
            url=base_url,
            mode=mode,
        )
        assert "C:\\\\\\\\" in doc_eof_2bs.content, f"{mode}: {doc_eof_2bs.content!r}"

    doc_tilde = extract_html(
        _wrap_article("<p>Price C:\\~<del>100</del> now.</p>"),
        url=base_url,
        mode="full",
    )
    assert "C:\\\\\\~~~100~~" in doc_tilde.content, doc_tilde.content
    doc_lt_bs = extract_html(
        _wrap_article("<p>Check C:\\&lt; 5 and a &lt; 5 now.</p>"),
        url=base_url,
        mode="full",
    )
    assert "C:\\\\< 5 and a < 5" in doc_lt_bs.content, doc_lt_bs.content
    for mode in ("article", "auto", "full"):
        doc_a_bang = extract_html(
            _wrap_article('<p>See <a href="/i">C:\\!</a> here.</p>'),
            url=base_url,
            mode=mode,
        )
        assert "[C:\\\\!](https://example.org/i)" in doc_a_bang.content, f"{mode}: {doc_a_bang.content!r}"
        doc_a_bang_sp = extract_html(
            _wrap_article('<p>See <a href="/i">C:\\<span>!</span></a> here.</p>'),
            url=base_url,
            mode=mode,
        )
        assert "[C:\\\\!](https://example.org/i)" in doc_a_bang_sp.content, (
            f"{mode}: {doc_a_bang_sp.content!r}"
        )
        doc_em_ws_bs = extract_html(
            _wrap_article("<p>Install to <em>C:\\\\<span>  </span>\\</em> now.</p>"),
            url=base_url,
            mode=mode,
        )
        assert any(
            v in doc_em_ws_bs.content
            for v in ("*C:\\\\\\\\ \\\\*", "*C:\\\\\\\\  \\\\*", "_C:\\\\\\\\ \\\\_", "_C:\\\\\\\\  \\\\_")
        ), f"{mode}: {doc_em_ws_bs.content!r}"
        doc_em_ws_bs2 = extract_html(
            _wrap_article("<p>Install to <em>C:\\\\<span>  </span>\\ </em> now.</p>"),
            url=base_url,
            mode=mode,
        )
        assert any(
            v in doc_em_ws_bs2.content
            for v in ("*C:\\\\\\\\ \\\\*", "*C:\\\\\\\\  \\\\*", "_C:\\\\\\\\ \\\\_", "_C:\\\\\\\\  \\\\_")
        ), f"{mode}: {doc_em_ws_bs2.content!r}"

    # LOW-2: trailing odd backslash before newline doubled in prose, untouched in fenced code.
    for mode in ("article", "auto", "full"):
        doc_2bs_br = extract_html(
            _wrap_article('<p>Path: C:\\\\<br><a href="/dir">docs</a></p>'),
            url=base_url,
            mode=mode,
        )
        assert "C:\\\\\\\\\n[docs](https://example.org/dir)" in doc_2bs_br.content, (
            f"{mode}: {doc_2bs_br.content!r}"
        )
    assert _escape_trailing_backslash_before_newline("```\nfoo\\\nbar\n```") == "```\nfoo\\\nbar\n```"
    assert _escape_trailing_backslash_before_newline("Path: C:\\\nNext") == "Path: C:\\\\\nNext"
    assert _escape_trailing_backslash_before_newline("Path: C:\\\\\nNext") == "Path: C:\\\\\nNext"
    assert _escape_trailing_backslash_before_newline("Path: C:\\\n\nNext") == "Path: C:\\\n\nNext"

    # O(N) check on _escape_bangs_before_links_in_dom() with mixed backslashes and punctuation.
    tracked_html = {html_mod.__file__}
    counts: list[int] = []
    for n in (64, 128, 256):
        raw_html = (
            "<html><body><p>"
            + "C:\\_a_ <span>\\</span>\\b\\-c " * n
            + "</p></body></html>"
        )
        dom = lxml.html.fromstring(raw_html)
        lines = 0

        def _bs_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_html:  # type: ignore[attr-defined]
                lines += 1
            return _bs_tracer

        old_trace = sys.gettrace()
        sys.settrace(_bs_tracer)
        try:
            _escape_bangs_before_links_in_dom(dom, stage2=True, base_url=base_url)
        finally:
            sys.settrace(old_trace)
        counts.append(lines)
    assert counts[0] > 0
    assert counts[1] < counts[0] * 2.3, counts
    assert counts[2] < counts[1] * 2.3, counts


def test_round68_regressions() -> None:
    """Round 68: video poster/transparent, video src escaping, Stage 1 math guard, ATX #, email autolink, entities, flanking _/~~."""
    from tls_extract.extractors import (
        format_md_url,
        is_md_entity_at,
        is_md_html_or_autolink_open,
    )
    from tls_extract.extractors.html import _escape_md_plain_bracket_label

    base_url = "https://example.org/"
    filler_intro = (
        "This is a comprehensive technical article explaining how media video elements, "
        "Stage 1 math guards, ATX heading closing hashes, email autolinks, CommonMark "
        "character references, flanking underscores, and tilde runs behave across all modes."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R68</title></head><body><article>"
            f"<h1>R68</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    # Shared helpers (L3 + L4)
    assert is_md_html_or_autolink_open("<123@example.org>", 0) is True
    assert is_md_html_or_autolink_open("<+tag@example.org>", 0) is True
    assert is_md_html_or_autolink_open("a < 5", 2) is False
    assert is_md_html_or_autolink_open("a <5", 2) is False
    assert is_md_html_or_autolink_open("<1@-b.com>", 0) is False
    assert is_md_entity_at("&copy;", 0) is True
    assert is_md_entity_at("&#35;", 0) is True
    assert is_md_entity_at("&#x23;", 0) is True
    assert is_md_entity_at("&copy=foo", 0) is False
    assert is_md_entity_at("a & b", 2) is False
    assert is_md_entity_at("&notanentity;", 0) is False
    assert is_md_entity_at("&#12345678;", 0) is False
    assert format_md_url("https://example.org/i?x=3&copy;=foo") == "https://example.org/i?x=3\\&copy;=foo"
    assert (
        format_md_url("https://example.org/i?x=3&copy;=a)b")
        == "<https://example.org/i?x=3\\&copy;=a)b>"
    )
    assert format_md_url("https://example.org/i?x=3&copy=foo") == "https://example.org/i?x=3&copy=foo"
    assert (
        format_md_url("https://example.org/i?x=\\&copy;=foo")
        == "<https://example.org/i?x=%5C\\&copy;=foo>"
    )

    # M1: trailing backslash before <video poster="..."> (inside <a> and standalone).
    doc_m1_a = extract_html(
        _wrap_article('<p><a href="/i">C:\\<video poster="i.jpg">x</video></a></p>'),
        url=base_url,
        mode="full",
    )
    assert "[C:\\\\![x](https://example.org/i.jpg)](https://example.org/i)" in doc_m1_a.content, (
        doc_m1_a.content
    )
    doc_m1_solo = extract_html(
        _wrap_article('<p>Look C:\\<video poster="i.jpg">x</video> here.</p>'),
        url=base_url,
        mode="full",
    )
    assert "Look C:\\\\![x](https://example.org/i.jpg) here." in doc_m1_solo.content, doc_m1_solo.content

    # M2: <a href="/i"><video src="v.mp4">...</video></a> is transparent (keeps MDAL & inner escaping).
    doc_m2_br = extract_html(
        _wrap_article('<p><a href="/i"><video src="v.mp4">C:\\[temp]</video></a></p>'),
        url=base_url,
        mode="full",
    )
    assert "[C:\\\\\\[temp\\]](https://example.org/i)" in doc_m2_br.content, doc_m2_br.content
    doc_m2_code = extract_html(
        _wrap_article('<p><a href="/i">C:\\<video src="v.mp4"><code>x</code></video></a></p>'),
        url=base_url,
        mode="full",
    )
    assert "[C:\\\\`x`](https://example.org/i)" in doc_m2_code.content, doc_m2_code.content
    doc_m2_em = extract_html(
        _wrap_article('<p><a href="/i">C:\\<video src="v.mp4"><em>x</em></video></a></p>'),
        url=base_url,
        mode="full",
    )
    assert "[C:\\\\*x*](https://example.org/i)" in doc_m2_em.content, doc_m2_em.content

    # M3: <a href="/i"><video src="v].mp4"></video></a> escapes ] via self.escape().
    doc_m3 = extract_html(
        _wrap_article('<p><a href="/i"><video src="v].mp4"></video></a></p>'),
        url=base_url,
        mode="full",
    )
    assert "[https://example.org/v\\].mp4](https://example.org/i)" in doc_m3.content, doc_m3.content

    # L1: Stage 1 trafilatura math guard preserves C:\(old\)\docs and <a>Open \[x+1\] now</a>.
    for mode in ("article", "auto", "full"):
        doc_l1_p = extract_html(
            _wrap_article("<p>Path C:\\(old\\)\\docs here.</p>"),
            url=base_url,
            mode=mode,
        )
        assert "C:\\\\(old\\\\)\\docs" in doc_l1_p.content, f"{mode}: {doc_l1_p.content!r}"
        doc_l1_a = extract_html(
            _wrap_article('<p>See <a href="/i">Open \\[x+1\\] now</a> here.</p>'),
            url=base_url,
            mode=mode,
        )
        assert "[Open \\\\\\[x+1\\\\\\] now](https://example.org/i)" in doc_l1_a.content, (
            f"{mode}: {doc_l1_a.content!r}"
        )
    doc_l1_math = extract_html(
        _wrap_article("<p>Formula $x+1$ stays intact.</p>"),
        url=base_url,
        mode="article",
    )
    assert "$x+1$" in doc_l1_math.content, doc_l1_math.content

    # L2: ATX heading trailing '#' escaped in all Markdown modes (C# Guide untouched).
    for mode in ("article", "auto", "full"):
        doc_l2 = extract_html(
            _wrap_article(
                "<h1>Version #</h1><h2>Version ###</h2><h2>#</h2><h2>C# Guide</h2>"
            ),
            url=base_url,
            mode=mode,
        )
        assert "# Version \\#" in doc_l2.content, f"{mode}: {doc_l2.content!r}"
        assert "## Version \\###" in doc_l2.content, f"{mode}: {doc_l2.content!r}"
        assert "## \\#" in doc_l2.content, f"{mode}: {doc_l2.content!r}"
        assert "## C# Guide" in doc_l2.content, f"{mode}: {doc_l2.content!r}"

    # L3: email autolinks escaped; math a < 5 untouched.
    for mode in ("full",):
        doc_l3 = extract_html(
            _wrap_article("<p>&lt;123@example.org&gt; and &lt;+tag@example.org&gt; and a &lt; 5</p>"),
            url=base_url,
            mode=mode,
        )
        assert "\\<123@example.org>" in doc_l3.content, f"{mode}: {doc_l3.content!r}"
        assert "\\<+tag@example.org>" in doc_l3.content, f"{mode}: {doc_l3.content!r}"
        assert "a < 5" in doc_l3.content, f"{mode}: {doc_l3.content!r}"
    assert _escape_md_plain_bracket_label("<123@example.org>") == "\\<123@example.org>"
    assert _escape_md_plain_bracket_label("\\&copy;") == "\\\\\\&copy;"

    # L4: CommonMark §2.5 entities escaped in prose and formatted URLs (<code> untouched).
    for mode in ("article", "auto", "full"):
        doc_l4 = extract_html(
            _wrap_article(
                '<p>&amp;copy; and &amp;#35; and <a href="/i?x=3&amp;copy;=foo">e</a> '
                'and <a href="/i?x=3&amp;copy=foo">q</a></p>'
            ),
            url=base_url,
            mode=mode,
        )
        assert "\\&copy;" in doc_l4.content and "\\&#35;" in doc_l4.content, (
            f"{mode}: {doc_l4.content!r}"
        )
        assert "[e](https://example.org/i?x=3\\&copy;=foo)" in doc_l4.content, (
            f"{mode}: {doc_l4.content!r}"
        )
        assert "[q](https://example.org/i?x=3&copy=foo)" in doc_l4.content, (
            f"{mode}: {doc_l4.content!r}"
        )
    doc_l4_code = extract_html(
        _wrap_article("<p><code>left&amp;nbsp;right</code></p>"),
        url=base_url,
        mode="article",
    )
    assert "`left&nbsp;right`" in doc_l4_code.content, doc_l4_code.content

    # L5: flanking '_' and '~~' escaped in Stage 2 (plus cross-span '~'), foo_bar_baz & real em/del untouched.
    for mode in ("article", "auto", "full"):
        doc_l5 = extract_html(
            _wrap_article(
                '<p><a href="/i">_temp_ ~~old~~</a> foo_bar_baz <em>hi</em> <del>bye</del></p>'
            ),
            url=base_url,
            mode=mode,
        )
        assert "[\\_temp\\_ \\~\\~old\\~\\~](https://example.org/i)" in doc_l5.content, (
            f"{mode}: {doc_l5.content!r}"
        )
        if mode == "full":
            assert "foo_bar_baz" in doc_l5.content, f"{mode}: {doc_l5.content!r}"
        else:
            assert "foo_bar_baz" in doc_l5.content or "foo\\_bar\\_baz" in doc_l5.content, (
                f"{mode}: {doc_l5.content!r}"
            )
        assert ("*hi*" in doc_l5.content or "_hi_" in doc_l5.content), f"{mode}: {doc_l5.content!r}"
        assert "~~bye~~" in doc_l5.content, f"{mode}: {doc_l5.content!r}"
    doc_l5_span = extract_html(
        _wrap_article("<p><span>~</span>~old<span>~</span>~</p>"),
        url=base_url,
        mode="full",
    )
    assert "\\~\\~old\\~\\~" in doc_l5_span.content, doc_l5_span.content

    # Markdown escaping and bracket-label assertions:
    # (1) _escape_md_plain_bracket_label handles all §2.4 backslashes, '*', flanking '_', and '~~'.
    assert (
        _escape_md_plain_bracket_label("C:\\# and C:\\\\foo and *b* _t_ ~~s~~")
        == "C:\\\\# and C:\\\\\\\\foo and \\*b\\* \\_t\\_ \\~\\~s\\~\\~"
    )
    doc_img_alt = extract_html(
        _wrap_article('<p><img src="/p.png" alt="C:\\# and C:\\\\foo and *b* _t_ ~~s~~"></p>'),
        url=base_url,
        mode="full",
    )
    assert (
        "![C:\\\\# and C:\\\\\\\\foo and \\*b\\* \\_t\\_ \\~\\~s\\~\\~](https://example.org/p.png)"
        in doc_img_alt.content
    ), doc_img_alt.content
    # (2) Cross-span HTML entities escaped in both Stage 1 and Stage 2.
    for mode in ("article", "auto", "full"):
        doc_xent = extract_html(
            _wrap_article("<p>Check <span>&amp;</span>copy; and <span>&amp;#</span>35; now.</p>"),
            url=base_url,
            mode=mode,
        )
        assert "\\&copy;" in doc_xent.content and "\\&#35;" in doc_xent.content, (
            f"{mode}: {doc_xent.content!r}"
        )
        assert "MDAM" not in doc_xent.content, doc_xent.content
        doc_xent_bs = extract_html(
            _wrap_article("<p>Check C:\\<span>&amp;</span>copy; now.</p>"),
            url=base_url,
            mode=mode,
        )
        assert "C:\\\\\\&copy;" in doc_xent_bs.content, f"{mode}: {doc_xent_bs.content!r}"
        doc_xent_ctrl = extract_html(
            _wrap_article("<p>Check a <span>&amp;</span> b now.</p>"),
            url=base_url,
            mode=mode,
        )
        assert "a & b" in doc_xent_ctrl.content and "\\&" not in doc_xent_ctrl.content, (
            f"{mode}: {doc_xent_ctrl.content!r}"
        )
    # (3) Stage 1 math_guard protects \[...\] in prose while preserving $$...$$.
    for mode in ("article", "auto", "full"):
        doc_br_math = extract_html(
            _wrap_article("<p>Use \\[x+1\\] here.</p>"),
            url=base_url,
            mode=mode,
        )
        assert "Use \\\\\\[x+1\\\\\\] here." in doc_br_math.content and "$$" not in doc_br_math.content, (
            f"{mode}: {doc_br_math.content!r}"
        )
    doc_real_math = extract_html(
        _wrap_article("<p>Formula $$E=mc^2$$ stays.</p>"),
        url=base_url,
        mode="article",
    )
    assert "$$E=mc^2$$" in doc_real_math.content, doc_real_math.content
    # (4) convert_video() empty-inner <a href> fallback escapes backslashes/entities in src.
    for src_attr, expected in (
        ("https://example.org/v\\&amp;copy;=1", "[https://example.org/v/\\&copy;=1](https://example.org/i)"),
        ("https://example.org/v\\\\1.mp4", "[https://example.org/v//1.mp4](https://example.org/i)"),
        ("https://example.org/v\\].mp4", "[https://example.org/v/\\].mp4](https://example.org/i)"),
        ("https://example.org/v\\", "[https://example.org/v/](https://example.org/i)"),
        ("https://example.org/v\\1.mp4", "[https://example.org/v/1.mp4](https://example.org/i)"),
    ):
        doc_vsrc = extract_html(
            _wrap_article(f'<p><a href="/i"><video src="{src_attr}"></video></a></p>'),
            url=base_url,
            mode="full",
        )
        assert expected in doc_vsrc.content, f"{src_attr!r}: {doc_vsrc.content!r}"


def test_round69_regressions() -> None:
    """Round 69: O(N) ATX scan, O(N) link sanitizer, _escape_attr_inline+MDBD, Stage 2 MDAL prose, L1 entity order, L3 video tilde."""
    import sys

    import tls_extract.extractors.html as html_mod
    from tls_extract.extractors.html import (
        _escape_atx_heading_lines,
        _sanitize_markdown_links,
    )

    base_url = "https://example.org/"
    filler_intro = (
        "This is a comprehensive technical article explaining how linear ATX heading scans, "
        "linear CommonMark link sanitization, attribute inline escaping with termination "
        "sentinels, Stage 2 prose literal escaping, entity ordering, and video tilde barriers work."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R69</title></head><body><article>"
            f"<h1>R69</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    tracked_html = {html_mod.__file__}

    def _trace_lines(fn: object) -> int:
        lines = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_html:  # type: ignore[attr-defined]
                lines += 1
            return _tracer

        old = sys.gettrace()
        sys.settrace(_tracer)
        try:
            fn()  # type: ignore[operator]
        finally:
            sys.settrace(old)
        return lines

    # H1: O(N) ATX heading escaping in Stage 1 and Stage 2 (no regex backtracking).
    c1 = _trace_lines(
        lambda: extract_html(
            _wrap_article(f"<h2>Start<code>abc{' ' * 1024}xyz</code>Version #</h2>"),
            url=base_url,
            mode="article",
        )
    )
    c2 = _trace_lines(
        lambda: extract_html(
            _wrap_article(f"<h2>Start<code>abc{' ' * 4096}xyz</code>Version #</h2>"),
            url=base_url,
            mode="article",
        )
    )
    assert c1 > 0 and c2 < c1 * 4.5, (c1, c2)
    s1 = _trace_lines(
        lambda: extract_html(
            _wrap_article(f"<h2>Start{'&#160;' * 1024}Version #</h2>"),
            url=base_url,
            mode="full",
        )
    )
    s2 = _trace_lines(
        lambda: extract_html(
            _wrap_article(f"<h2>Start{'&#160;' * 4096}Version #</h2>"),
            url=base_url,
            mode="full",
        )
    )
    assert s1 > 0 and s2 < s1 * 4.5, (s1, s2)
    assert _escape_atx_heading_lines("## Version #") == "## Version \\#"
    assert _escape_atx_heading_lines("> ### Title ###   ") == "> ### Title \\###   "
    assert _escape_atx_heading_lines("## C# Guide") == "## C# Guide"
    doc_h_nbsp = extract_html(
        _wrap_article("<h2>Start&#160;&#160;Version #</h2>"),
        url=base_url,
        mode="full",
    )
    assert "## Start\xa0\xa0Version \\#" in doc_h_nbsp.content, doc_h_nbsp.content

    # M1: O(N) CommonMark §6.3 _sanitize_markdown_links().
    assert (
        _sanitize_markdown_links("[`[x]`](/i?x=3&copy;=foo)", base_url)
        == "[`[x]`](https://example.org/i?x=3\\&copy;=foo)"
    )
    assert (
        _sanitize_markdown_links("[first\nsecond](/i?x=3&copy;=foo)", base_url)
        == "[first\nsecond](https://example.org/i?x=3\\&copy;=foo)"
    )
    assert (
        _sanitize_markdown_links("[![alt](https://example.org/a.png)](/go)", base_url)
        == "[![alt](https://example.org/a.png)](https://example.org/go)"
    )
    assert _sanitize_markdown_links("[bad](javascript:alert(1))", base_url) == "bad"
    assert (
        _sanitize_markdown_links("[a\n\nb](/i?x=3&copy;=foo)", base_url)
        == "[a\n\nb](/i?x=3&copy;=foo)"
    )
    for pat_name, make_s in (
        ("open_br", lambda n: "[" * n),
        ("link_open", lambda n: "[a](u" * n),
        ("img_link", lambda n: "![" * n + "[x](u)" * n),
    ):
        s_small = make_s(256)
        s_big = make_s(1024)
        lc1 = _trace_lines(lambda s=s_small: _sanitize_markdown_links(s, base_url))
        lc2 = _trace_lines(lambda s=s_big: _sanitize_markdown_links(s, base_url))
        assert lc1 > 0 and lc2 < lc1 * 4.6, f"{pat_name}: {(lc1, lc2)}"

    # M2 + M3: _escape_attr_inline() + MDBD sentinel on <video src> inside <a>.
    for src_attr, expected in (
        ("https://example.org/v\\\\].mp4", "[https://example.org/v//\\].mp4](https://example.org/i)"),
        ("https://example.org/v\\\\[.mp4", "[https://example.org/v//\\[.mp4](https://example.org/i)"),
        ("https://example.org/v\\\\`1.mp4", "[https://example.org/v//%601.mp4](https://example.org/i)"),
        (
            "https://example.org/v\\\\&lt;123@b.com&gt;",
            "[https://example.org/v//%3C123@b.com%3E](https://example.org/i)",
        ),
        ("https://example.org/v\\", "[https://example.org/v/](https://example.org/i)"),
    ):
        doc_m = extract_html(
            _wrap_article(f'<p><a href="/i"><video src="{src_attr}"></video></a></p>'),
            url=base_url,
            mode="full",
        )
        assert expected in doc_m.content, f"{src_attr!r}: {doc_m.content!r}"
        assert "MDBD" not in doc_m.content, doc_m.content
    doc_m2_tail = extract_html(
        _wrap_article('<p><a href="/i"><video src="https://example.org/v\\"></video>[x]</a></p>'),
        url=base_url,
        mode="full",
    )
    assert "[https://example.org/v/\\[x\\]](https://example.org/i)" in doc_m2_tail.content, (
        doc_m2_tail.content
    )
    assert "MDBD" not in doc_m2_tail.content, doc_m2_tail.content

    # L2: suppressed <img> alt in <h2> and <td> uses _escape_attr_inline().
    doc_l2_h = extract_html(
        _wrap_article('<h2>Files <img src="x" alt="C:\\&amp;copy; C:\\#"></h2>'),
        url=base_url,
        mode="full",
    )
    assert "## Files C:\\\\\\&copy; C:\\\\#" in doc_l2_h.content, doc_l2_h.content
    assert "MDBD" not in doc_l2_h.content and "MDAM" not in doc_l2_h.content, doc_l2_h.content
    doc_l2_td = extract_html(
        _wrap_article('<table><tr><th>H</th></tr><tr><td><img src="x" alt="C:\\&amp;copy; C:\\#"></td></tr></table>'),
        url=base_url,
        mode="full",
    )
    assert "C:\\\\\\&copy; C:\\\\#" in doc_l2_td.content, doc_l2_td.content

    # M4: literal `, [, ] escaped in ALL Stage 2 prose (outside _noformat).
    doc_m4 = extract_html(
        _wrap_article(
            "<p>Use [label](docs) and `x` and C:\\[y\\] and C:\\`z` "
            'and &lt;a`b@example.org&gt; and <a href="/ok">real</a> and <code>code</code>.</p>'
        ),
        url=base_url,
        mode="full",
    )
    assert "Use \\[label\\](docs) and \\`x\\` and C:\\\\\\[y\\\\\\] and C:\\\\\\`z\\`" in doc_m4.content, (
        doc_m4.content
    )
    assert "\\<a\\`b@example.org>" in doc_m4.content, doc_m4.content
    assert "[real](https://example.org/ok)" in doc_m4.content and "`code`" in doc_m4.content, (
        doc_m4.content
    )
    assert "MDAL" not in doc_m4.content, doc_m4.content
    # Trailing '\' in non-link prose is NOT doubled by _resolve_a_literals(double_trailing_bs=False).
    doc_m4_bs = extract_html(_wrap_article("<p>Tail C:\\</p>"), url=base_url, mode="full")
    assert "Tail C:\\\n" in doc_m4_bs.content and "Tail C:\\\\" not in doc_m4_bs.content, doc_m4_bs.content

    # L1: _guard_stage1_md_entities() runs AFTER _strip_invisible_in_prose_dom().
    for mode in ("article", "auto", "full"):
        for snippet, expected in (
            ("<p>Check &amp;co&#8203;py; now.</p>", "\\&copy;"),
            ("<p>Check &amp;#&#8203;35; now.</p>", "\\&#35;"),
            ("<p>Check &amp;co<span>&#8203;</span>py; now.</p>", "\\&copy;"),
            ("<p>Check \\&amp;co&#8203;py; now.</p>", "\\\\\\&copy;"),
        ):
            doc_l1 = extract_html(_wrap_article(snippet), url=base_url, mode=mode)
            assert expected in doc_l1.content, f"{mode} {snippet!r}: {doc_l1.content!r}"

    # L3: transparent <video> inside _escape_tildes_adjacent_to_strike().
    doc_l3_a = extract_html(
        _wrap_article('<p><a href="/i">~<video src="v">~old~</video>~</a></p>'),
        url=base_url,
        mode="full",
    )
    assert "[\\~\\~old\\~\\~](https://example.org/i)" in doc_l3_a.content, doc_l3_a.content
    doc_l3_del = extract_html(
        _wrap_article('<p><a href="/i">~<video src="v"><del>old</del></video>~</a></p>'),
        url=base_url,
        mode="full",
    )
    assert "[\\~~~old~~\\~](https://example.org/i)" in doc_l3_del.content, doc_l3_del.content
    doc_l3_nest = extract_html(
        _wrap_article('<p><video src="v1">~<video src="v2">~old~</video>~</video></p>'),
        url=base_url,
        mode="full",
    )
    assert "[\\~\\~old\\~\\~](https://example.org/v1)" in doc_l3_nest.content, doc_l3_nest.content
    doc_data_img_a = extract_html(
        _wrap_article('<p><a href="/i"><img alt="Pic" src="data:image/png;base64,AAAA"></a></p>'),
        url=base_url,
        mode="full",
    )
    assert "[\\[IMAGE: Pic\\]](https://example.org/i)" in doc_data_img_a.content, doc_data_img_a.content

    # #410 polish: backslash before suppressed <img> / empty-inner <video src> inside <a>, plus deactivated outer '['.
    for snippet, url_arg, expected in (
        ('<h2>C:\\<img src="x" alt="#foo"></h2>', base_url, "## C:\\\\#foo"),
        ('<table><tr><th>H</th></tr><tr><td>C:\\<img src="x" alt="[x]"></td></tr></table>', base_url, "| C:\\\\\\[x\\] |"),
        ('<table><tr><th>H</th></tr><tr><td>C:\\<img src="x" alt="&amp;copy;"></td></tr></table>', base_url, "| C:\\\\\\&copy; |"),
        ('<table><tr><th>H</th></tr><tr><td>C:\\<img src="x" alt="*x*"></td></tr></table>', base_url, "| C:\\\\\\*x\\* |"),
        ('<table><tr><th>H</th></tr><tr><td>C:\\<img src="x" alt="\\foo"></td></tr></table>', base_url, "| C:\\\\\\\\foo |"),
        ('<p><a href="/i">C:\\<video src="#frag"></video></a></p>', base_url, "[C:\\\\#frag](https://example.org/i)"),
        ('<p><a href="/i">C:\\<video src="/v.mp4"></video></a></p>', "", "[C:\\\\/v.mp4](/i)"),
    ):
        doc_p = extract_html(_wrap_article(snippet), url=url_arg, mode="full")
        assert expected in doc_p.content, f"{snippet!r}: {doc_p.content!r}"
        assert "MDBD" not in doc_p.content, doc_p.content
    assert (
        _sanitize_markdown_links("[outer [inner](/u1) end]([second](/u2))", base_url)
        == "[outer [inner](https://example.org/u1) end]([second](https://example.org/u2))"
    )


def test_round70_regressions() -> None:
    """Round 70: materialized suppressed <img>, safe [IMAGE] restore, MDAL/MDLT in tilde escaper, L2 invisibles, L3 dropped tags."""
    from tls_extract.extractors import format_md_url

    base_url = "https://example.org/"
    filler_intro = (
        "This is a comprehensive technical article explaining how materialized suppressed images, "
        "safe data URI image placeholder restoration, tilde escaping with sentinels, invisible "
        "character stripping in attributes, and dropped tags in entity lookahead behave."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R70</title></head><body><article>"
            f"<h1>R70</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    # M1 + L1 + L2 (suppressed <img>) + L4: suppressed <img> materialized as plain DOM text in Stage 2.
    for snippet, expected in (
        ('<h2><img src="i.png" alt="New!"><a href="/guide">Guide</a></h2>', "## New\\![Guide](https://example.org/guide)"),
        (
            '<table><tr><th>H</th></tr><tr><td><img src="i.png" alt="New!"><a href="/guide">Guide</a></td></tr></table>',
            "| New\\![Guide](https://example.org/guide) |",
        ),
        ('<h2>Version <img src="x" alt="#"></h2>', "## Version \\#"),
        ('<h2><img src="x" alt="#"></h2>', "## \\#"),
        ('<h2>Files <img src="x" alt="&amp;co&#8203;py;"></h2>', "## Files \\&copy;"),
        ('<h2>First <em><img src="x" alt=" hello"></em> end</h2>', "## First *hello* end"),
    ):
        doc_s = extract_html(_wrap_article(snippet), url=base_url, mode="full")
        assert expected in doc_s.content, f"{snippet!r}: {doc_s.content!r}"

    # L2 (remaining): invisible chars stripped in title, alt, and URL before entity/HTML/bs checks.
    assert format_md_url("https://example.org/i?x=3&co\u200bpy;=foo") == "https://example.org/i?x=3\\&copy;=foo"
    for mode in ("article", "auto", "full"):
        doc_u = extract_html(
            _wrap_article('<p>See <a href="/i?x=3&amp;co&#8203;py;=foo">here</a> now.</p>'),
            url=base_url,
            mode=mode,
        )
        if mode == "full":
            assert "[here](https://example.org/i?x=3&co%E2%80%8Bpy;=foo)" in doc_u.content, (
                f"{mode}: {doc_u.content!r}"
            )
        else:
            assert (
                "[here](https://example.org/i?x=3&co%E2%80%8Bpy;=foo)" in doc_u.content
            ), f"{mode}: {doc_u.content!r}"
    doc_attr = extract_html(
        _wrap_article(
            '<p><a href="/i" title="&amp;co&#8203;py;">here</a> '
            '<img src="p.png" alt="&amp;co&#8203;py;" title="&amp;co&#8203;py;"></p>'
        ),
        url=base_url,
        mode="full",
    )
    assert '[here](https://example.org/i "\\&copy;")' in doc_attr.content, doc_attr.content
    assert '![\\&copy;](https://example.org/p.png "\\&copy;")' in doc_attr.content, doc_attr.content

    # M2: safe [IMAGE: ...] / [IMAGE] restoration in Stage 2 and strip_data_uri_images().
    for snippet, expected in (
        ('<p><img src="data:image/png;base64,AAAA" alt="icon">: Draft</p>', "\\[IMAGE: icon\\]: Draft"),
        ('<p><img src="data:image/png;base64,AAAA" alt="icon">(draft)</p>', "\\[IMAGE: icon\\](draft)"),
        ('<p>!<img src="data:image/png;base64,AAAA" alt="icon">(draft)</p>', "!\\[IMAGE: icon\\](draft)"),
        ('<p><img src="data:image/png;base64,AAAA" alt="icon">[ref]</p>', "[IMAGE: icon]\\[ref\\]"),
        ('<p><img src="data:image/png;base64,AAAA">: Draft</p>', "\\[IMAGE\\]: Draft"),
        ('<p>C:\\<img src="data:image/png;base64,AAAA" alt="icon"></p>', "C:\\\\[IMAGE: icon]"),
        ('<p>C:\\\\<img src="data:image/png;base64,AAAA" alt="icon"></p>', "C:\\\\\\\\[IMAGE: icon]"),
        ('<p>C:\\<img src="data:image/png;base64,AAAA" alt="icon">(draft)</p>', "C:\\\\\\[IMAGE: icon\\](draft)"),
        ('<p><img src="data:image/png;base64,AAAA" alt="Flowchart"></p>', "\n\n[IMAGE: Flowchart]\n\n"),
    ):
        doc_ph = extract_html(_wrap_article(snippet), url=base_url, mode="full")
        assert expected in doc_ph.content, f"{snippet!r}: {doc_ph.content!r}"
        assert "TLIMG" not in doc_ph.content, doc_ph.content
    assert strip_data_uri_images("![icon](data:image/png;base64,AAAA): Draft") == "\\[IMAGE: icon\\]: Draft"
    assert strip_data_uri_images("![icon](data:image/png;base64,AAAA)(draft)") == "\\[IMAGE: icon\\](draft)"
    assert strip_data_uri_images("![icon](data:image/png;base64,AAAA)[ref]") == "\\[IMAGE: icon\\][ref]"
    assert strip_data_uri_images("![icon](data:image/png;base64,AAAA) text") == "[IMAGE: icon] text"

    # M3: _escape_tilde_outside_code_and_urls ignores MDAL/MDLT-tagged literals.
    doc_m3_bt = extract_html(
        _wrap_article("<p><del>Backtick (`) then <code>git show HEAD~1</code>.</del></p>"),
        url=base_url,
        mode="full",
    )
    assert "~~Backtick (\\`) then `git show HEAD~1`.~~" in doc_m3_bt.content, doc_m3_bt.content
    doc_m3_url = extract_html(
        _wrap_article("<p><del>Use [foo](bar~~1~~baz) end</del></p>"),
        url=base_url,
        mode="full",
    )
    assert "~~Use \\[foo\\](bar\\~\\~1\\~\\~baz) end~~" in doc_m3_url.content, doc_m3_url.content
    doc_m3_auto = extract_html(
        _wrap_article("<p><del>See &lt;https://example.org/~~old~~&gt; end</del></p>"),
        url=base_url,
        mode="full",
    )
    assert "~~See \\<https://example.org/\\~\\~old\\~\\~> end~~" in doc_m3_auto.content, doc_m3_auto.content
    doc_m3_real = extract_html(
        _wrap_article('<p><del>Visit <a href="https://example.org/~user">u</a> and <code>a~b</code></del></p>'),
        url=base_url,
        mode="full",
    )
    assert "[u](https://example.org/~user)" in doc_m3_real.content and "`a~b`" in doc_m3_real.content, (
        doc_m3_real.content
    )

    # L3: Stage 1 entity guard stays contiguous across _STAGE1_DROPPED_TAGS.
    for mode in ("article", "auto", "full"):
        doc_l3_img = extract_html(
            _wrap_article('<p>Read &amp;co<img src="/pic">py; today.</p>'),
            url=base_url,
            mode=mode,
        )
        if mode in ("article", "auto"):
            assert "\\&copy;" in doc_l3_img.content, f"{mode}: {doc_l3_img.content!r}"
    doc_l3_vid = extract_html(
        _wrap_article('<p>Read &amp;co<video src="/v.mp4">x</video>py; today.</p>'),
        url=base_url,
        mode="article",
    )
    assert "\\&copy;" in doc_l3_vid.content, doc_l3_vid.content
    doc_l3_em = extract_html(
        _wrap_article("<p>Read &amp;co<em></em>py; today.</p>"),
        url=base_url,
        mode="article",
    )
    assert "\\&copy;" in doc_l3_em.content, doc_l3_em.content

    # O(N) check on is_md_html_or_autolink_open() for hostile repeated '<' and digits.
    import sys

    from tls_extract.extractors import is_md_html_or_autolink_open

    tracked_init = {is_md_html_or_autolink_open.__code__.co_filename}
    counts: list[int] = []
    for n in (128, 256, 512):
        hostile = "<1" * n + "<" + "a" * n
        lines = 0

        def _auto_tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_init:  # type: ignore[attr-defined]
                lines += 1
            return _auto_tracer

        old_trace = sys.gettrace()
        sys.settrace(_auto_tracer)
        try:
            for idx in range(len(hostile)):
                if hostile[idx] == "<":
                    is_md_html_or_autolink_open(hostile, idx)
        finally:
            sys.settrace(old_trace)
        counts.append(lines)
    assert counts[0] > 0
    assert counts[1] < counts[0] * 2.3, counts
    assert counts[2] < counts[1] * 2.3, counts


def test_round71_regressions() -> None:
    """Round 71: O(N) strip_data_uri_images, ZWSP ordering, code-safe [IMAGE], alt re-escape, M3 title, L4 Stage 1 entities."""
    import sys

    base_url = "https://example.org/"
    filler_intro = (
        "This is a comprehensive technical article explaining how linear data URI image "
        "stripping, zero-width ordering, code-safe image placeholders, shielded placeholder "
        "restoration, quoted link titles inside strikethrough, and transparent Stage 1 entities work."
    )
    filler_outro = (
        "Following paragraph continues the explanation with enough prose so that the "
        "article extractor keeps every surrounding section intact and clean."
    )

    def _wrap_article(body: str) -> str:
        return (
            "<html><head><title>R71</title></head><body><article>"
            f"<h1>R71</h1><p>{filler_intro}</p>{body}<p>{filler_outro}</p>"
            "</article></body></html>"
        )

    # M1: invisible chars stripped before strip_data_uri_images() (and skipped directly inside it).
    assert clean_markdown_text("![icon](data:image/png;base64,AAAA)\u200b: Draft") == "\\[IMAGE: icon\\]: Draft"
    assert clean_markdown_text("![icon](data:image/png;base64,AAAA)\u200b(draft)") == "\\[IMAGE: icon\\](draft)"
    assert strip_data_uri_images("![icon](data:image/png;base64,AAAA)\u200b: Draft") == "\\[IMAGE: icon\\]\u200b: Draft"
    assert strip_data_uri_images("![icon](data:image/png;base64,AAAA)\u200b(draft)") == "\\[IMAGE: icon\\]\u200b(draft)"

    # M2: strict O(N) scaling on hostile unclosed data URI image strings.
    tracked_init = {strip_data_uri_images.__code__.co_filename}

    def _trace_init(fn: object) -> int:
        lines = 0

        def _tracer(frame: object, event: str, _arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code.co_filename in tracked_init:  # type: ignore[attr-defined]
                lines += 1
            return _tracer

        old = sys.gettrace()
        sys.settrace(_tracer)
        try:
            fn()  # type: ignore[operator]
        finally:
            sys.settrace(old)
        return lines

    for pat_name, make_s in (
        ("unclosed_ws", lambda n: "![icon](data:image/png;base64,AAAA" + " " * n),
        ("many_img_open", lambda n: "![" * n + "data:image/png;base64,AAAA"),
    ):
        s_small = make_s(2048)
        s_big = make_s(8192)
        c1 = _trace_init(lambda s=s_small: strip_data_uri_images(s))
        c2 = _trace_init(lambda s=s_big: strip_data_uri_images(s))
        assert c1 > 0 and c2 < c1 * 4.5, f"{pat_name}: {(c1, c2)}"

    # L2: plain unescaped [IMAGE: ...] inside fenced code, inline code, and HTML <code>/<pre>.
    assert strip_data_uri_images("`![icon](data:image/png;base64,AAAA): Draft`") == "`[IMAGE: icon]: Draft`"
    assert (
        strip_data_uri_images("```\n![icon](data:image/png;base64,AAAA): Draft\n```")
        == "```\n[IMAGE: icon]: Draft\n```"
    )
    doc_code_img = extract_html(
        _wrap_article('<p><code><img src="data:image/png;base64,AAAA" alt="icon">(draft)</code></p>'),
        url=base_url,
        mode="full",
    )
    assert "`[IMAGE: icon](draft)`" in doc_code_img.content, doc_code_img.content

    # L3: unescape + re-escape alt in strip_data_uri_images().
    assert (
        strip_data_uri_images("![map\\[local\\](old)](data:image/png;base64,AAAA): Draft")
        == "\\[IMAGE: map\\[local\\](old)\\]: Draft"
    )
    assert strip_data_uri_images("![C:\\\\](data:image/png;base64,AAAA)") == "[IMAGE: C:\\\\]"
    assert strip_data_uri_images("![\\_init\\_](data:image/png;base64,AAAA)") == "[IMAGE: \\_init\\_]"
    assert (
        strip_data_uri_images("![Architecture Diagram](data:image/png;base64,AAAA)")
        == "[IMAGE: Architecture Diagram]"
    )

    # L1: shielded Stage 2 image placeholders preserve alt escaping + strike/table context.
    doc_l1 = extract_html(
        _wrap_article(
            '<p><img src="data:image/png;base64,AAAA" alt="C:\\"> '
            'and <img src="data:image/png;base64,AAAA" alt="_init_"></p>'
        ),
        url=base_url,
        mode="full",
    )
    assert "[IMAGE: C:\\\\] and [IMAGE: \\_init\\_]" in doc_l1.content, doc_l1.content
    assert "TLIMG" not in doc_l1.content, doc_l1.content
    doc_l1_ctx = extract_html(
        _wrap_article(
            '<p><del><img src="data:image/png;base64,AAAA" alt="a~b"></del></p>'
            '<table><tr><th>H</th></tr><tr><td><img src="data:image/png;base64,AAAA" alt="a|b"></td></tr></table>'
        ),
        url=base_url,
        mode="full",
    )
    assert "~~[IMAGE: a\\~b]~~" in doc_l1_ctx.content, doc_l1_ctx.content
    assert "| [IMAGE: a\\|b] |" in doc_l1_ctx.content, doc_l1_ctx.content

    # M3: _escape_tilde_outside_code_and_urls skips quoted titles containing ')' and '`'.
    doc_m3 = extract_html(
        _wrap_article(
            '<p><del>See <a href="/docs" title="Type `)`">docs</a> '
            "and <code>git show HEAD~1</code>.</del></p>"
        ),
        url=base_url,
        mode="full",
    )
    assert '[docs](https://example.org/docs "Type `)`")' in doc_m3.content, doc_m3.content
    assert "`git show HEAD~1`" in doc_m3.content, doc_m3.content

    # L4: generalized Stage 1 entity guard across transparent and empty formatting/custom tags.
    for snippet in (
        "<p>Read &amp;co<ruby></ruby>py; today.</p>",
        "<p>Read &amp;co<q></q>py; today.</p>",
        "<p>Read &amp;co<slot></slot>py; today.</p>",
        "<p>Read &amp;co<inline-icon></inline-icon>py; today.</p>",
        "<p>Read &amp;co<q>py;</q> today.</p>",
    ):
        doc_l4 = extract_html(_wrap_article(snippet), url=base_url, mode="article")
        assert "\\&copy;" in doc_l4.content, f"{snippet!r}: {doc_l4.content!r}"
    doc_l4_ctrl = extract_html(
        _wrap_article("<p>Read &amp;co<em>py;</em> today.</p>"),
        url=base_url,
        mode="article",
    )
    assert "\\&copy;" not in doc_l4_ctrl.content, doc_l4_ctrl.content


def test_round72_regressions() -> None:
    import sys

    from tls_extract.extractors import strip_data_uri_images

    base_url = "https://example.org"

    def _wrap_article(body: str) -> str:
        return f"<html><body><article>{body}</article></body></html>"

    def _trace_init(fn: object) -> int:
        lines = 0
        old = sys.gettrace()

        def _tracer(frame: object, event: str, arg: object) -> object:
            nonlocal lines
            if event == "line":
                filename = frame.f_code.co_filename  # type: ignore[attr-defined]
                if filename == strip_data_uri_images.__code__.co_filename:
                    lines += 1
            return _tracer

        sys.settrace(_tracer)
        try:
            fn()  # type: ignore[operator]
        finally:
            sys.settrace(old)
        return lines

    # Items 1 & 2 + L1 + L2: O(N) scaling (using OS-independent co_filename matching, M1).
    for pat_name, make_s in (
        ("unclosed_md_url", lambda n: "![a](data:image/png;base64," * n),
        ("unclosed_md_angle", lambda n: "![a](<data:image/png;base64," * n),
        ("many_nested_img_open", lambda n: "![" * n + " data:image/png;base64,AAAA"),
        ("nested_alt_unclosed", lambda n: "![a [b" * n + " data:image/png;base64,AAAA"),
        ("unclosed_html_img", lambda n: '<img src="data:image/png;base64,' * n),
        ("nested_html_quotes", lambda n: '<img a="' * n + 'b"> data:image/png;base64,AAAA'),
        ("unclosed_md_title", lambda n: '![a](data:image/png;base64,AAAA "' + '![b](data:image/png;base64,BBBB \'' * n),
        ("many_piped_imgs", lambda n: "| " + "![a \\| b](data:image/png;base64,AAAA) " * n + "|"),
    ):
        s_small = make_s(1000)
        s_big = make_s(4000)
        c1 = _trace_init(lambda s=s_small: strip_data_uri_images(s))
        c2 = _trace_init(lambda s=s_big: strip_data_uri_images(s))
        assert c1 >= 1000 and c2 < c1 * 4.5, f"{pat_name}: {(c1, c2)}"

    # Item 2 peek past last_gt + 1 when text has trailing unclosed '<img'.
    from tls_extract.extractors import _scan_html_img_tag_at

    s_peek = '<img src="data:image/png;base64,AAAA">(draft)<img src="data:image/png;base64,'
    assert _scan_html_img_tag_at(s_peek, 0) == (38, "")
    assert _scan_html_img_tag_at(s_peek, 45) is None
    assert strip_data_uri_images(s_peek) == '\\[IMAGE\\](draft)<img src="[IMAGE]'

    # Item 3: optional CommonMark title on Markdown data-URI images.
    assert strip_data_uri_images('![icon](data:image/png;base64,AAAA "My Title")') == "[IMAGE: icon]"
    assert strip_data_uri_images("![icon](data:image/png;base64,AAAA 'My Title')") == "[IMAGE: icon]"
    assert strip_data_uri_images("![icon](data:image/png;base64,AAAA (My Title))") == "[IMAGE: icon]"
    assert strip_data_uri_images('![icon](<data:image/png;base64,AAAA> "My Title"): note') == "\\[IMAGE: icon\\]: note"
    assert strip_data_uri_images('![icon](data:image/png;base64,AAAA "Say \\"Hi\\"")') == "[IMAGE: icon]"
    assert strip_data_uri_images("![icon](data:image/png;base64,AAAA (a\\(b\\)))") == "[IMAGE: icon]"
    assert "My Title" not in strip_data_uri_images('![icon](data:image/png;base64,AAAA "My Title")')
    assert "Line 1" in strip_data_uri_images('![icon](data:image/png;base64,AAAA "Line 1\n\nLine 2")')
    assert "(a(b))" in strip_data_uri_images("![icon](data:image/png;base64,AAAA (a(b)))")

    # Item 4: indented code blocks and HTML blocks keep unescaped [IMAGE: ...].
    assert (
        strip_data_uri_images("    ![icon](data:image/png;base64,AAAA): note\n")
        == "    [IMAGE: icon]: note\n"
    )
    assert (
        strip_data_uri_images("    ![a](data:image/png;base64,AAAA): 1\n    ![b](data:image/png;base64,BBBB): 2\n")
        == "    [IMAGE: a]: 1\n    [IMAGE: b]: 2\n"
    )
    assert (
        strip_data_uri_images("<div>![icon](data:image/png;base64,AAAA): note</div>\n")
        == "<div>[IMAGE: icon]: note</div>\n"
    )
    assert (
        strip_data_uri_images('<div><img src="data:image/png;base64,AAAA" alt="icon">: note</div>\n')
        == "<div>[IMAGE: icon]: note</div>\n"
    )

    # Item 5: GFM table pipe inside Markdown data-URI alt.
    assert (
        strip_data_uri_images("| ![a \\| b](data:image/png;base64,AAAA) | c |")
        == "| [IMAGE: a \\| b] | c |"
    )
    assert (
        strip_data_uri_images("![a \\| b](data:image/png;base64,AAAA) | c")
        == "[IMAGE: a \\| b] | c"
    )
    assert (
        strip_data_uri_images("| `x` | ![a \\| b](data:image/png;base64,AAAA) | c |")
        == "| `x` | [IMAGE: a \\| b] | c |"
    )
    assert (
        strip_data_uri_images("![a \\| b](data:image/png;base64,AAAA)`x` | c")
        == "[IMAGE: a \\| b]`x` | c"
    )
    assert (
        strip_data_uri_images("See ![a \\| b](data:image/png;base64,AAAA) here")
        == "See [IMAGE: a | b] here"
    )

    # Item 6: Stage 2 real-bracket placeholder preserves flanking, underscore escaping, backslashes, and <a id>.
    doc_strong = extract_html(
        _wrap_article('<p>foo<strong><img src="data:image/png;base64,AAAA" alt="a"></strong>bar</p>'),
        url=base_url,
        mode="full",
    )
    assert doc_strong.content == "foo **[IMAGE: a]** bar", doc_strong.content
    doc_em = extract_html(
        _wrap_article('<p>foo<em><img src="data:image/png;base64,AAAA" alt="a"></em>bar</p>'),
        url=base_url,
        mode="full",
    )
    assert doc_em.content == "foo *[IMAGE: a]* bar", doc_em.content
    doc_del = extract_html(
        _wrap_article('<p>foo<del><img src="data:image/png;base64,AAAA" alt="a"></del>bar</p>'),
        url=base_url,
        mode="full",
    )
    assert doc_del.content == "foo ~~[IMAGE: a]~~ bar", doc_del.content
    doc_under = extract_html(
        _wrap_article(
            '<p><img src="data:image/png;base64,AAAA" alt="a">_x_'
            '<img src="data:image/png;base64,AAAA" alt="b"></p>'
        ),
        url=base_url,
        mode="full",
    )
    assert doc_under.content == "[IMAGE: a]\\_x\\_[IMAGE: b]", doc_under.content
    doc_bs = extract_html(
        _wrap_article('<p>C:\\<img src="data:image/png;base64,AAAA" alt="icon"></p>'),
        url=base_url,
        mode="full",
    )
    assert doc_bs.content == "C:\\\\[IMAGE: icon]", doc_bs.content
    doc_bs2 = extract_html(
        _wrap_article('<p>C:\\\\<img src="data:image/png;base64,AAAA" alt="icon"></p>'),
        url=base_url,
        mode="full",
    )
    assert doc_bs2.content == "C:\\\\\\\\[IMAGE: icon]", doc_bs2.content
    doc_bs_paren = extract_html(
        _wrap_article('<p>C:\\<img src="data:image/png;base64,AAAA" alt="icon">(draft)</p>'),
        url=base_url,
        mode="full",
    )
    assert doc_bs_paren.content == "C:\\\\\\[IMAGE: icon\\](draft)", doc_bs_paren.content
    doc_a_id = extract_html(
        _wrap_article('<p><a id="top"><img src="data:image/png;base64,AAAA" alt="_init_"></a></p>'),
        url=base_url,
        mode="full",
    )
    assert doc_a_id.content == "[IMAGE: \\_init\\_]", doc_a_id.content
    doc_a_id_colon = extract_html(
        _wrap_article('<p><a id="top"><img src="data:image/png;base64,AAAA" alt="icon"></a>: hi</p>'),
        url=base_url,
        mode="full",
    )
    assert doc_a_id_colon.content == "\\[IMAGE: icon\\]: hi", doc_a_id_colon.content
    doc_bare_video = extract_html(
        _wrap_article('<p><video><img src="data:image/png;base64,AAAA" alt="_init_"></video></p>'),
        url=base_url,
        mode="full",
    )
    assert doc_bare_video.content == "[IMAGE: \\_init\\_]", doc_bare_video.content
    doc_media_video = extract_html(
        _wrap_article(
            '<p><video src="https://example.org/v.mp4">'
            '<img src="data:image/png;base64,AAAA" alt="_init_"></video></p>'
        ),
        url=base_url,
        mode="full",
    )
    assert doc_media_video.content == "[\\[IMAGE: \\_init\\_\\]](https://example.org/v.mp4)", doc_media_video.content
    assert "TLIMG" not in doc_strong.content
    doc_invis_next = extract_html(
        _wrap_article('<p><img src="data:image/png;base64,AAAA" alt="icon">\u200b(draft)</p>'),
        url=base_url,
        mode="full",
    )
    assert doc_invis_next.content == "\\[IMAGE: icon\\](draft)", doc_invis_next.content

    # Round 72 M2: _guard_stage1_md_entities visits children of parents with visible text.
    for open_tag, close_tag in (("em", "em"), ("strong", "strong"), ('a href="/x"', "a")):
        doc_m2 = extract_html(
            _wrap_article(f"<p>Read <{open_tag}>&amp;copy;</{close_tag}> today.</p>"),
            url=base_url,
            mode="article",
        )
        assert "\\&copy;" in doc_m2.content, f"{open_tag}: {doc_m2.content!r}"

    # Round 72 M3: backticks never pair across blank lines or ATX headings.
    from tls_extract.extractors import _build_md_code_span_end, clean_markdown_text

    assert _build_md_code_span_end("``a\n\nb``\n\n`c`") == {10: 13}
    assert (
        strip_data_uri_images("# H `\n![a](data:image/png;base64,AAAA): note`")
        == "# H `\n\\[IMAGE: a\\]: note`"
    )
    assert (
        strip_data_uri_images("# H `\n\n![a](data:image/png;base64,AAAA): note`")
        == "# H `\n\n\\[IMAGE: a\\]: note`"
    )

    # Round 72 M4: backticks inside image title/alt never corrupt outer code spans.
    assert strip_data_uri_images('![a](data:image/png;base64,AAAA "Use `title`")') == "[IMAGE: a]"
    assert strip_data_uri_images("![a `code` b](data:image/png;base64,AAAA)") == "[IMAGE: a \\`code\\` b]"
    assert (
        strip_data_uri_images('![a](data:image/png;base64,AAAA "Use `one") and `two`')
        == "[IMAGE: a] and `two`"
    )
    assert strip_data_uri_images("![a `]` b](data:image/png;base64,AAAA)") == "[IMAGE: a \\`\\]\\` b]"

    # Round 72 M5: GFM table detection (1-col, 2-col HTML, header row, blockquoted table).
    assert (
        strip_data_uri_images("| H |\n|---|\n![a \\| b](data:image/png;base64,AAAA)")
        == "| H |\n|---|\n[IMAGE: a \\| b]"
    )
    assert (
        strip_data_uri_images('A|B\n---|---\n<img src="data:image/png;base64,AAAA" alt="a\\|b">|right')
        == "A|B\n---|---\n[IMAGE: a\\|b]|right"
    )
    assert (
        strip_data_uri_images("| ![a \\| b](data:image/png;base64,AAAA) | c |\n|---|---|\n| d | e |")
        == "| [IMAGE: a \\| b] | c |\n|---|---|\n| d | e |"
    )
    assert (
        strip_data_uri_images("> | H |\n> |---|\n> ![a \\| b](data:image/png;base64,AAAA)")
        == "> | H |\n> |---|\n> [IMAGE: a \\| b]"
    )

    # Round 72 L1: balanced nested brackets in Markdown image alt.
    assert (
        strip_data_uri_images("![map [old]](data:image/png;base64,AAAA): note")
        == "\\[IMAGE: map \\[old\\]\\]: note"
    )
    assert strip_data_uri_images("![a ![b](data:image/png;base64,AAAA)") == "![a [IMAGE: b]"

    # Round 72 L2: pure-Python HTML <img> scanner (alt with '>', data-src before src, entities).
    assert strip_data_uri_images('<img src="data:image/png;base64,AAAA" alt="a > b">') == "[IMAGE: a > b]"
    assert (
        strip_data_uri_images('<img data-src="/logo" src="data:image/png;base64,AAAA" alt="ok">')
        == "[IMAGE: ok]"
    )
    assert (
        strip_data_uri_images('<img data-src="data:image/png;base64,AAAA" alt="no">')
        == '<img data-src="[IMAGE]" alt="no">'
    )
    assert strip_data_uri_images('<img src="data:image/png;base64,AAAA" alt="a &amp; b">') == "[IMAGE: a & b]"

    # Round 72 L3: shortcut reference link collisions.
    assert (
        strip_data_uri_images("![](data:image/png;base64,AAAA)\n\n[image]: /guide")
        == "\\[IMAGE\\]\n\n[image]: /guide"
    )
    assert (
        strip_data_uri_images("![logo](data:image/png;base64,AAAA)\n\n[image: logo]: /guide")
        == "\\[IMAGE: logo\\]\n\n[image: logo]: /guide"
    )
    assert (
        strip_data_uri_images("data:image/png;base64,AAAA\n\n[image]: /guide")
        == "\\[IMAGE\\]\n\n[image]: /guide"
    )

    # Round 72 L4: standalone Type-7 <img> vs container HTML block.
    assert (
        strip_data_uri_images('<img src="data:image/png;base64,AAAA" alt="_init_">\n')
        == "[IMAGE: \\_init\\_]\n"
    )
    assert (
        strip_data_uri_images('<div>\n<img src="data:image/png;base64,AAAA" alt="_init_">\n</div>\n')
        == "<div>\n[IMAGE: _init_]\n</div>\n"
    )
    assert (
        strip_data_uri_images(
            '<img src="https://example.org/a.png">\n'
            '<img src="data:image/png;base64,AAAA" alt="_init_">\n'
        )
        == '<img src="https://example.org/a.png">\n[IMAGE: _init_]\n'
    )

    # Round 72 L5: clean_markdown_text strips leading indent before strip_data_uri_images().
    assert clean_markdown_text("    ![icon](data:image/png;base64,AAAA): Draft") == "\\[IMAGE: icon\\]: Draft"
    assert (
        clean_markdown_text("    ![icon](data:image/png;base64,AAAA): Draft", preserve_leading_indent=True)
        == "    [IMAGE: icon]: Draft"
    )
    assert (
        clean_markdown_text("   ```\n![icon](data:image/png;base64,AAAA): Draft\n```")
        == "   ```\n[IMAGE: icon]: Draft\n```"
    )

    # Markdown table and setext heading edge cases.
    assert (
        strip_data_uri_images("Title\n===\n| H |\n|---|\n![a \\| b](data:image/png;base64,AAAA)")
        == "Title\n===\n| H |\n|---|\n[IMAGE: a \\| b]"
    )
    assert (
        strip_data_uri_images("Intro\n| H |\n|---|\n![a \\| b](data:image/png;base64,AAAA)")
        == "Intro\n| H |\n|---|\n[IMAGE: a \\| b]"
    )
    assert (
        strip_data_uri_images("Intro `\n| H |\n|---|\n![a \\| b](data:image/png;base64,AAAA)`")
        == "Intro `\n| H |\n|---|\n[IMAGE: a \\| b]`"
    )
    assert (
        strip_data_uri_images('![a <span title="]">b</span>](data:image/png;base64,AAAA)')
        == '[IMAGE: a \\<span title="\\]">b\\</span>]'
    )
    assert (
        strip_data_uri_images("![](data:image/png;base64,AAAA)\n\n[foo]:\n  /bar\n[image]: /guide")
        == "\\[IMAGE\\]\n\n[foo]:\n  /bar\n[image]: /guide"
    )
    assert (
        strip_data_uri_images('![](data:image/png;base64,AAAA)\n\n[foo]: /bar\n  "t"\n[image]: /guide')
        == '\\[IMAGE\\]\n\n[foo]: /bar\n  "t"\n[image]: /guide'
    )
    assert (
        strip_data_uri_images("![a](data:image/png;base64,AAAA)\n\nTitle\n===\n[image: a]: /guide")
        == "\\[IMAGE: a\\]\n\nTitle\n===\n[image: a]: /guide"
    )
    for pat_name, make_s in (
        ("inline_html_unclosed", lambda n: '![a <span x="' * n + 'b">data:image/png;base64,AAAA'),
        ("ref_def_unclosed_title", lambda n: '![](data:image/png;base64,AAAA)\n\n' + '[a]: /b "' * n),
    ):
        s_small = make_s(1000)
        s_big = make_s(4000)
        c1 = _trace_init(lambda s=s_small: strip_data_uri_images(s))
        c2 = _trace_init(lambda s=s_big: strip_data_uri_images(s))
        assert c1 >= 1000 and c2 < c1 * 4.5, f"{pat_name}: {(c1, c2)}"


def test_round73_regressions() -> None:
    import sys

    from tls_extract.extractors import clean_markdown_text, strip_data_uri_images

    def _trace_init(fn: object) -> int:
        lines = 0
        old = sys.gettrace()

        def _tracer(frame: object, event: str, arg: object) -> object:
            nonlocal lines
            if event == "line":
                filename = frame.f_code.co_filename  # type: ignore[attr-defined]
                if filename == strip_data_uri_images.__code__.co_filename:
                    lines += 1
            return _tracer

        sys.settrace(_tracer)
        try:
            fn()  # type: ignore[operator]
        finally:
            sys.settrace(old)
        return lines

    # #1: quadratic backticks & unequal-length pairing.
    assert (
        strip_data_uri_images("`` ![a](data:image/png;base64,AAAA)(draft)`")
        == "`` \\[IMAGE: a\\](draft)`"
    )
    for pat_name, make_s in (
        ("many_backticks", lambda n: "text " + "`" * n + " ![i](data:image/png;base64,AAAA)"),
        ("deep_nested_alt", lambda n: "![x " * n + "y" + "](data:image/png;base64,A)" * n),
        ("unmatched_bare_paren", lambda n: "![a](data:image/png;base64,(" * n),
    ):
        s_small = make_s(500)
        s_big = make_s(2000)
        c1 = _trace_init(lambda s=s_small: strip_data_uri_images(s))
        c2 = _trace_init(lambda s=s_big: strip_data_uri_images(s))
        assert c1 >= 500 and c2 < c1 * 4.5, f"{pat_name}: {(c1, c2)}"

    # #2: backticks never pair across table cells, ref defs, non-data HTML tags, or non-data link titles.
    assert (
        strip_data_uri_images("A|B\n---|---\n` | ![a](data:image/png;base64,AAAA)(draft)`")
        == "A|B\n---|---\n` | \\[IMAGE: a\\](draft)`"
    )
    assert (
        strip_data_uri_images('[x]: /doc "`"\n![a](data:image/png;base64,AAAA)(draft)`')
        == '[x]: /doc "`"\n\\[IMAGE: a\\](draft)`'
    )
    assert (
        strip_data_uri_images('foo <img src="/logo" alt="`"> ![a](data:image/png;base64,AAAA)(draft)`')
        == 'foo <img src="/logo" alt="`"> \\[IMAGE: a\\](draft)`'
    )
    assert (
        strip_data_uri_images('[link](url "`") ![a](data:image/png;base64,AAAA)(draft)`')
        == '[link](url "`") \\[IMAGE: a\\](draft)`'
    )

    # #3: nested data-URI images (idempotent, deep-safe) & nested link with ']' in title.
    nested = strip_data_uri_images("![a ![b](data:image/png;base64,BBBB)](data:image/png;base64,AAAA)")
    assert nested == "[IMAGE: a \\[IMAGE: b\\]]"
    assert strip_data_uri_images(nested) == nested
    assert (
        strip_data_uri_images("`![a ![b](data:image/png;base64,BBBB)](data:image/png;base64,AAAA)`")
        == "`[IMAGE: a [IMAGE: b]]`"
    )
    deep_out = strip_data_uri_images("![x " * 1200 + "y" + "](data:image/png;base64,A)" * 1200)
    assert "data:image/" not in deep_out.lower()
    assert strip_data_uri_images(deep_out) == deep_out
    assert (
        strip_data_uri_images('![a [text](/x "a ]")](data:image/png;base64,AAAA)')
        == '[IMAGE: a \\[text\\](/x "a \\]")]'
    )

    # #4: empty <>, escaped \>, and blockquote multiline ref defs.
    assert (
        strip_data_uri_images("![](data:image/png;base64,AAAA)\n\n[image]: <>")
        == "\\[IMAGE\\]\n\n[image]: <>"
    )
    assert (
        strip_data_uri_images("![](data:image/png;base64,AAAA)\n\n[image]: </p\\>ath>")
        == "\\[IMAGE\\]\n\n[image]: </p\\>ath>"
    )
    assert (
        strip_data_uri_images("> ![](data:image/png;base64,AAAA)\n>\n> [image]:\n>   /guide")
        == "> \\[IMAGE\\]\n>\n> [image]:\n>   /guide"
    )
    assert (
        strip_data_uri_images("> ![a](data:image/png;base64,AAAA)\n>\n> [image:\n> a]: /guide")
        == "> \\[IMAGE: a\\]\n>\n> [image:\n> a]: /guide"
    )

    # #5: multiline data-URI images inside blockquotes (with and without surrounding lines).
    assert strip_data_uri_images("> ![a](\n> data:image/png;base64,AAAA)") == "> [IMAGE: a]"
    assert strip_data_uri_images("> ![first\n> second](data:image/png;base64,AAAA)") == "> [IMAGE: first second]"
    assert (
        strip_data_uri_images("> Intro\n> ![first\n> second](data:image/png;base64,AAAA)\n> After")
        == "> Intro\n> [IMAGE: first second]\n> After"
    )
    assert (
        strip_data_uri_images("> > `code\n> > ![a](data:image/png;base64,AAAA): Draft`\n> > after")
        == "> > `code\n> > [IMAGE: a]: Draft`\n> > after"
    )

    # #7: balanced parens in bare data:image/... URL.
    assert (
        strip_data_uri_images("![a](data:image/svg+xml,%3Csvg%20transform=%22rotate(45)%22%3E%3C/svg%3E)")
        == "[IMAGE: a]"
    )

    # #8: standalone <img> followed immediately by <pre>/<div> or another <img>.
    assert (
        strip_data_uri_images(
            '<img src="data:image/png;base64,AAAA" alt="a">\n'
            '<pre>\n<img src="data:image/png;base64,BBBB" alt="_init_">\n</pre>'
        )
        == '[IMAGE: a]\n<pre>\n[IMAGE: _init_]\n</pre>'
    )
    assert (
        strip_data_uri_images(
            '<img src="data:image/png;base64,AAAA" alt="a">\n'
            '<div>\n<img src="data:image/png;base64,BBBB" alt="_init_">\n</div>'
        )
        == '[IMAGE: a]\n<div>\n[IMAGE: _init_]\n</div>'
    )
    assert (
        strip_data_uri_images(
            '<img src="data:image/png;base64,AAAA" alt="_a_">\n'
            '<img src="data:image/png;base64,BBBB" alt="*b*">'
        )
        == "[IMAGE: \\_a\\_]\n[IMAGE: \\*b\\*]"
    )

    # #9: HTML5 §13.2.5.72 attribute entity decoding.
    assert (
        strip_data_uri_images('<img src="data:image/png;base64,AAAA" alt="x=1&notebook=2">')
        == "[IMAGE: x=1&notebook=2]"
    )
    assert (
        strip_data_uri_images('<img src="data:image/png;base64,AAAA" alt="Print &copycat">')
        == "[IMAGE: Print &copycat]"
    )
    assert (
        strip_data_uri_images('<img src="data:image/png;base64,AAAA" alt="a=1&not=2">')
        == "[IMAGE: a=1&not=2]"
    )
    assert (
        strip_data_uri_images('<img src="data:image/png;base64,AAAA" alt="a &lt; b &amp; c &copy;">')
        == "[IMAGE: a < b & c ©]"
    )

    # #10: clean_markdown_text preserves 0-3 space fence indent after leading whitespace-only blank lines.
    assert clean_markdown_text("  \n   ```\n   hello\n   ```") == "   ```\n   hello\n   ```"
    assert clean_markdown_text("  \n    ![icon](data:image/png;base64,AAAA): Draft") == "\\[IMAGE: icon\\]: Draft"


def test_round74_regressions() -> None:
    import sys

    from tls_extract.extractors import strip_data_uri_images

    def _trace_init(fn: object) -> int:
        lines = 0
        old = sys.gettrace()

        def _tracer(frame: object, event: str, arg: object) -> object:
            nonlocal lines
            if event == "line":
                filename = frame.f_code.co_filename  # type: ignore[attr-defined]
                if filename == strip_data_uri_images.__code__.co_filename:
                    lines += 1
            return _tracer

        sys.settrace(_tracer)
        try:
            fn()  # type: ignore[operator]
        finally:
            sys.settrace(old)
        return lines

    # H1: O(N) scaling with repeated ref-defs/headings and repeated bracketed non-ref lines.
    for pat_name, make_s in (
        ("ref_defs_and_headings", lambda n: ("[note]: /doc\n# Section\n" * n) + "![a](data:image/png;base64,AAAA)"),
        ("non_ref_bracket_lines", lambda n: ("[not a ref\n" * n) + "![a](data:image/png;base64,AAAA)"),
    ):
        s_small = make_s(500)
        s_big = make_s(2000)
        c1 = _trace_init(lambda s=s_small: strip_data_uri_images(s))
        c2 = _trace_init(lambda s=s_big: strip_data_uri_images(s))
        assert c1 >= 500 and c2 < c1 * 4.5, f"{pat_name}: {(c1, c2)}"

    # H2: _build_bare_paren_index drop_pos off-by-one when ')' starts the query slice.
    assert (
        strip_data_uri_images("[doc](a(b))![a](data:image/png;base64,AAAA)(draft)")
        == "[doc](a(b))\\[IMAGE: a\\](draft)"
    )
    assert (
        strip_data_uri_images("[doc](a(b))![a](data:image/png;base64,AAAA)")
        == "[doc](a(b))[IMAGE: a]"
    )
    assert (
        strip_data_uri_images("![a](data:image/svg+xml,%3Csvg%20transform=%22rotate(45)%22%3E%3C/svg%3E)")
        == "[IMAGE: a]"
    )

    # M1 & L4: nested alt with inner link ']' in title, code span, and HTML entities.
    assert (
        strip_data_uri_images('![outer ![b [text](/x "a ]")](data:image/png;base64,AAAA)](data:image/png;base64,AAAA)')
        == '[IMAGE: outer \\[IMAGE: b \\[text\\](/x "a \\]")\\]]'
    )
    assert (
        strip_data_uri_images('![outer ![b [text](/x "a ]")](data:image/svg+xml,%3Csvg/%3E)](data:image/png;base64,AAAA)')
        == '[IMAGE: outer \\[IMAGE: b \\[text\\](/x "a \\]")\\]]'
    )
    assert (
        strip_data_uri_images('![outer `]` ![b](data:image/png;base64,BBBB)](data:image/png;base64,AAAA)')
        == "[IMAGE: outer \\`\\]\\` \\[IMAGE: b\\]]"
    )
    assert (
        strip_data_uri_images('![outer <img src="data:image/png;base64,AAAA" alt="A &amp; B">](data:image/png;base64,AAAA)')
        == "[IMAGE: outer \\[IMAGE: A & B\\]]"
    )
    assert (
        strip_data_uri_images(
            '![outer ![mid ![b](https://example.com/x.png "a ]")](data:image/png;base64,AAAA)]'
            "(data:image/png;base64,AAAA)"
        )
        == '[IMAGE: outer \\[IMAGE: mid !\\[b\\](https://example.com/x.png "a \\]")\\]]'
    )

    # M2: idempotence for HTML <img> whose alt itself contains data:image/...
    html_nested_alt = '<img src="data:image/png;base64,AAAA" alt="data:image/png;base64,AAAA">'
    out_m2 = strip_data_uri_images(html_nested_alt)
    assert out_m2 == "[IMAGE: \\[IMAGE\\]]"
    assert strip_data_uri_images(out_m2) == out_m2
    html_entity_obf = '<img src="data:image/png;base64,AAAA" alt="&#100;ata:image/png;base64,AAAA">'
    assert strip_data_uri_images(html_entity_obf) == "[IMAGE: \\[IMAGE\\]]"

    # M3: ref_labels collected after expanding standalone Type-7 <img> blocks.
    assert (
        strip_data_uri_images('<img src="data:image/png;base64,AAAA" alt="a">\n# Title\n[image: a]: /doc')
        == "\\[IMAGE: a\\]\n# Title\n[image: a]: /doc"
    )
    assert (
        strip_data_uri_images('<img src="data:image/png;base64,AAAA" alt="a">\n[image: a]: /doc')
        == "[IMAGE: a]\n[image: a]: /doc"
    )

    # L1: HTML5 numeric entities without semicolon and with arbitrary leading zeros.
    assert strip_data_uri_images('<img src="data:image/png;base64,AAAA" alt="&#x41">') == "[IMAGE: A]"
    assert strip_data_uri_images('<img src="data:image/png;base64,AAAA" alt="&#65">') == "[IMAGE: A]"
    assert (
        strip_data_uri_images('<img src="data:image/png;base64,AAAA" alt="&#0000000000000065;">')
        == "[IMAGE: A]"
    )
    assert strip_data_uri_images('<img src="data:image/png;base64,AAAA" alt="&#0;">') == "[IMAGE: \ufffd]"

    # L2: escaped \> inside <data:image/...> destination.
    assert strip_data_uri_images(r"![a](<data:image/png;base64,AAAA\>x>)") == "[IMAGE: a]"

    # L3: digit/symbol-leading email autolinks skipped in _skip_md_inline_html_or_autolink.
    assert (
        strip_data_uri_images("Intro <1`@example.com> ![a](data:image/png;base64,AAAA)(draft)`")
        == "Intro <1`@example.com> \\[IMAGE: a\\](draft)`"
    )


def test_round75_regressions() -> None:
    import sys

    import tls_extract.extractors as ex
    from tls_extract.extractors import strip_data_uri_images

    def _trace_init(fn: object) -> int:
        lines = 0
        old = sys.gettrace()

        def _tracer(frame: object, event: str, arg: object) -> object:
            nonlocal lines
            if event == "line":
                filename = frame.f_code.co_filename  # type: ignore[attr-defined]
                if filename == strip_data_uri_images.__code__.co_filename:
                    lines += 1
            return _tracer

        sys.settrace(_tracer)
        try:
            fn()  # type: ignore[operator]
        finally:
            sys.settrace(old)
        return lines

    # H1: single-pass segmentation on alternating standalone <img src="data:..."> + ATX headings.
    orig_seg = ex._iter_markdown_segments_ex
    seg_calls: list[int] = []

    def _counting_seg(text: str, **kwargs: object) -> list[tuple[str, str, bool]]:
        seg_calls.append(len(text))
        return orig_seg(text, **kwargs)  # type: ignore[arg-type]

    ex._iter_markdown_segments_ex = _counting_seg  # type: ignore[assignment]
    try:
        s_h1 = ('<img src="data:image/png;base64,AAAA">\n# Section\n' * 200) + "![a](data:image/png;base64,AAAA)"
        out_h1 = strip_data_uri_images(s_h1)
        assert len(seg_calls) == 1 and sum(seg_calls) == len(s_h1)
        assert "data:image/" not in out_h1.lower()
    finally:
        ex._iter_markdown_segments_ex = orig_seg

    s_h1_small = ('<img src="data:image/png;base64,AAAA">\n# Section\n' * 250) + "![a](data:image/png;base64,AAAA)"
    s_h1_big = ('<img src="data:image/png;base64,AAAA">\n# Section\n' * 1000) + "![a](data:image/png;base64,AAAA)"
    c1 = _trace_init(lambda s=s_h1_small: strip_data_uri_images(s))
    c2 = _trace_init(lambda s=s_h1_big: strip_data_uri_images(s))
    assert c1 >= 500 and c2 < c1 * 4.5, f"h1_alt_img_hdr: {(c1, c2)}"

    assert (
        strip_data_uri_images(
            '<img src="data:image/png;base64,AAAA" alt="a">\n'
            '<pre>\n<img src="data:image/png;base64,BBBB" alt="_init_">\n</pre>'
        )
        == '[IMAGE: a]\n<pre>\n[IMAGE: _init_]\n</pre>'
    )
    assert (
        strip_data_uri_images('<img src="data:image/png;base64,AAAA" alt="a">\n# Title\n[image: a]: /doc')
        == "\\[IMAGE: a\\]\n# Title\n[image: a]: /doc"
    )
    assert (
        strip_data_uri_images('<img src="data:image/png;base64,AAAA" alt="a">\n[image: a]: /doc')
        == "[IMAGE: a]\n[image: a]: /doc"
    )

    # M1: strict idempotence after invisible-char stripping and CommonMark unescaping.
    for s_m1 in (
        '<img src="data:image/png;base64,AAAA" alt="da&#8203;ta:image/png;base64,BBBB">',
        r"![data\:image/png;base64,BBBB](data:image/png;base64,AAAA)",
        "![da\u200bta:image/png;base64,BBBB](data:image/png;base64,AAAA)",
    ):
        out_m1 = strip_data_uri_images(s_m1)
        assert out_m1 == "[IMAGE: \\[IMAGE\\]]", f"{s_m1!r}: {out_m1!r}"
        assert strip_data_uri_images(out_m1) == out_m1

    # M2: HTML entities & CM escapes in data:image/ destinations + early-exit guards.
    for s_m2 in (
        '<img src="&#100;ata:image/png;base64,AAAA" alt="a">',
        '<img src="data&colon;image/png;base64,AAAA" alt="a">',
        '<img src="da&#8203;ta:image/png;base64,AAAA" alt="a">',
        "![a](&#100;ata:image/png;base64,AAAA)",
        "![a](data&colon;image/png;base64,AAAA)",
        r"![a](data\:image/png;base64,AAAA)",
    ):
        assert strip_data_uri_images(s_m2) == "[IMAGE: a]", s_m2

    # M3: CommonMark §4.7 + §6.5 reference-style data-URI images.
    assert strip_data_uri_images("![a][id]\n\n[id]: data:image/png;base64,AAAA") == "[IMAGE: a]\n\n"
    assert strip_data_uri_images("![a][id]\n\n[id]: data:image/svg+xml,%3Csvg/%3E") == "[IMAGE: a]\n\n"
    assert strip_data_uri_images("![id][]\n\n[id]: data:image/png;base64,AAAA") == "[IMAGE: id]\n\n"
    assert strip_data_uri_images("![id]\n\n[id]: data:image/png;base64,AAAA") == "[IMAGE: id]\n\n"
    assert strip_data_uri_images("![a][id](draft)\n\n[id]: data:image/png;base64,AAAA") == "\\[IMAGE: a\\](draft)\n\n"
    assert (
        strip_data_uri_images("![a][id]\n\n[id]: https://example.com\n[id]: data:image/png;base64,AAAA")
        == "![a][id]\n\n[id]: https://example.com\n"
    )
    assert strip_data_uri_images("`![a][id]`\n\n[id]: data:image/png;base64,AAAA") == "`![a][id]`\n\n"
    assert strip_data_uri_images("![a][id]\n\n[id]: &#100;ata:image/png;base64,AAAA") == "[IMAGE: a]\n\n"
    assert strip_data_uri_images("![a][id]\n\n[id]: data&colon;image/png;base64,AAAA") == "[IMAGE: a]\n\n"
    assert strip_data_uri_images("![a][id]\n\n[id]: data\\:image/png;base64,AAAA") == "[IMAGE: a]\n\n"
    assert strip_data_uri_images("- [id]: data:image/png;base64,AAAA\n  more\n\n![a][id]") == "-\n  more\n\n[IMAGE: a]"
    assert (
        strip_data_uri_images("![outer ![a][id]](data:image/png;base64,BBBB)\n\n[id]: data:image/png;base64,AAAA")
        == "[IMAGE: outer \\[IMAGE: a\\]]\n\n"
    )

    # L1: email autolinks starting with '!', '/', '?', '1', plus CommonMark §6.8 declarations/comments.
    for prefix in ("!", "/", "?", "1"):
        s_l1 = f"Intro <{prefix}`@example.com> ![a](data:image/png;base64,AAAA)(draft)`"
        assert strip_data_uri_images(s_l1) == f"Intro <{prefix}`@example.com> \\[IMAGE: a\\](draft)`"
    assert (
        strip_data_uri_images("Intro <!A`@example.com> ![a](data:image/png;base64,AAAA)(draft)`")
        == "Intro <!A`@example.com> \\[IMAGE: a\\](draft)`"
    )
    assert (
        strip_data_uri_images("Intro </a`@example.com> ![a](data:image/png;base64,AAAA)(draft)`")
        == "Intro </a`@example.com> \\[IMAGE: a\\](draft)`"
    )
    assert (
        strip_data_uri_images("Intro <!-- a@b.com --> ![a](data:image/png;base64,AAAA)(draft)`")
        == "Intro <!-- a@b.com --> \\[IMAGE: a\\](draft)`"
    )
    assert (
        strip_data_uri_images("Intro <!DOCTYPE html> ![a](data:image/png;base64,AAAA)(draft)`")
        == "Intro <!DOCTYPE html> \\[IMAGE: a\\](draft)`"
    )

    # L2: preserve literal backslash in nested HTML <img> alt inside Markdown alt.
    img_l2 = '<img src="data:image/png;base64,AAAA" alt="a&#92;*b">'
    assert strip_data_uri_images(img_l2) == r"[IMAGE: a\\\*b]"
    assert strip_data_uri_images(f"![outer {img_l2}](data:image/png;base64,BBBB)") == r"[IMAGE: outer \[IMAGE: a\\\*b\]]"

    # Markdown link title and image-stripping edge cases.
    assert (
        strip_data_uri_images(
            '[doc](https://example.com/a?x=1&y=2 "use ` ![x](y)")![a](data:image/png;base64,AAAA)(draft)`'
        )
        == '[doc](https://example.com/a?x=1&y=2 "use ` ![x](y)")\\[IMAGE: a\\](draft)`'
    )
    assert (
        strip_data_uri_images('<a title="x&y ![x](y) `">![a](data:image/png;base64,AAAA)(draft)`')
        == '<a title="x&y ![x](y) `">\\[IMAGE: a\\](draft)`'
    )
    assert (
        strip_data_uri_images(
            '[doc](https://example.com "use ` data:image/png;base64,AAAA")![a](data:image/png;base64,AAAA)(draft)`'
        )
        == '[doc](https://example.com "use ` [IMAGE]")\\[IMAGE: a\\](draft)`'
    )
    assert (
        strip_data_uri_images("- [id]: data:image/png;base64,AAAA\n\n  Second para in list\n\n![a][id]")
        == "-\n  Second para in list\n\n[IMAGE: a]"
    )
    assert strip_data_uri_images("![id][a[b]]\n\n[id]: data:image/png;base64,AAAA") == "![id][a[b]]\n\n"
    assert strip_data_uri_images("![id][unclosed\n\n[id]: data:image/png;base64,AAAA") == "\\[IMAGE: id\\][unclosed\n\n"
    assert (
        strip_data_uri_images("![outer ![id][a[b]]](data:image/png;base64,BBBB)\n\n[id]: data:image/png;base64,AAAA")
        == "[IMAGE: outer !\\[id\\]\\[a\\[b\\]\\]]\n\n"
    )


def test_round76_regressions() -> None:
    import sys

    import tls_extract.extractors as ex
    from tls_extract.extractors import strip_data_uri_images

    def _trace_init(fn: object) -> int:
        lines = 0
        old = sys.gettrace()

        def _tracer(frame: object, event: str, arg: object) -> object:
            nonlocal lines
            if event == "line":
                filename = frame.f_code.co_filename  # type: ignore[attr-defined]
                if filename == strip_data_uri_images.__code__.co_filename:
                    lines += 1
            return _tracer

        sys.settrace(_tracer)
        try:
            fn()  # type: ignore[operator]
        finally:
            sys.settrace(old)
        return lines

    # H1: zero pre-slicing in _normalize_md_ref_label + strict O(N) scaling (L1: _SliceCounterStr).
    class _SliceCounterStr(str):
        total = 0

        def __getitem__(self, key: object) -> str:
            res = super().__getitem__(key)  # type: ignore[index]
            if isinstance(key, slice):
                _SliceCounterStr.total += len(res)
                return _SliceCounterStr(res)
            return res

    orig_norm = ex._normalize_md_ref_label
    assert orig_norm("x" * 2000, 0, 2000) is None
    assert orig_norm("a [b]", 0, 5) is None
    assert orig_norm("  Foo\nBar  ", 0, 11) == "foo bar"
    for pat_name, make_s in (
        ("h1_outer", lambda n: "![" * n + "x" + "]" * n + "\n\n[id]: data:image/png;base64,AAAA"),
        (
            "h1_nested",
            lambda n: "![outer " + "![" * n + "x" + "]" * n + "](data:image/png;base64,AAAA)\n\n[id]: data:image/png;base64,AAAA",
        ),
    ):
        s_small = make_s(500)
        s_big = make_s(1500)
        c1 = _trace_init(lambda s=s_small: strip_data_uri_images(s))
        c2 = _trace_init(lambda s=s_big: strip_data_uri_images(s))
        assert c1 >= 500 and c2 < c1 * 4.5, f"{pat_name}: {(c1, c2)}"
        _SliceCounterStr.total = 0
        strip_data_uri_images(_SliceCounterStr(s_small))
        sc1 = _SliceCounterStr.total
        _SliceCounterStr.total = 0
        strip_data_uri_images(_SliceCounterStr(s_big))
        sc2 = _SliceCounterStr.total
        assert sc1 >= 500 and sc2 < sc1 * 4.5, f"{pat_name} slice: {(sc1, sc2)}"

    # M1: sibling list items, cross-segment continuations, and dropping trailing '>' frames.
    assert (
        strip_data_uri_images("- one\n- [id]: data:image/png;base64,AAAA\n  two\n\n![a][id]")
        == "- one\n-\n  two\n\n[IMAGE: a]"
    )
    assert (
        strip_data_uri_images("1. one\n2. [id]: data:image/png;base64,AAAA\n   two\n\n![a][id]")
        == "1. one\n2.\n   two\n\n[IMAGE: a]"
    )
    assert (
        strip_data_uri_images("- [id]: data:image/png;base64,AAAA\n  ```\n  code\n  ```\n\n![a][id]")
        == "-\n  ```\n  code\n  ```\n\n[IMAGE: a]"
    )
    assert (
        strip_data_uri_images("- > [id]: data:image/png;base64,AAAA\n\n  two\n\n![a][id]")
        == "-\n  two\n\n[IMAGE: a]"
    )

    # M2: shadowed fallback ref def after a dropped data:image/ first def stays dropped.
    assert (
        strip_data_uri_images("![a][id] [doc][id]\n\n[id]: data:image/png;base64,AAAA\n[id]: /other")
        == "[IMAGE: a] [doc][id]\n\n"
    )

    # M3: escape [IMAGE...] when left-adjacent to ']' while non-data ref_labels is non-empty.
    assert (
        strip_data_uri_images("[x]![a](data:image/png;base64,AAAA)\n\n[x]: /doc")
        == "[x]\\[IMAGE: a\\]\n\n[x]: /doc"
    )
    assert (
        strip_data_uri_images("[x]: /doc\n\n![x]![a](data:image/png;base64,AAAA)")
        == "[x]: /doc\n\n![x]\\[IMAGE: a\\]"
    )
    assert strip_data_uri_images("[x]: /doc\n\n[x]data:image/png;base64,AAAA") == "[x]: /doc\n\n[x]\\[IMAGE\\]"

    # M4: <= 3 column indent (with tab stops) before every ref def; indented code stays code.
    assert (
        strip_data_uri_images("![a][id]\n\n[doc]: /x\n    [id]: data:image/png;base64,AAAA")
        == "![a][id]\n\n[doc]: /x\n    [id]: [IMAGE]"
    )
    assert (
        strip_data_uri_images("![a][id]\n\n[doc]: /x\n    [id]: data:image/svg+xml,%3Csvg/%3E")
        == "![a][id]\n\n[doc]: /x\n    [id]: data:image/svg+xml,%3Csvg/%3E"
    )
    assert (
        strip_data_uri_images("![a][id]\n\n[doc]: /x\n\t[id]: data:image/png;base64,AAAA")
        == "![a][id]\n\n[doc]: /x\n\t[id]: [IMAGE]"
    )
    assert (
        strip_data_uri_images("![a][id]\n\n[doc]: /x\n   [id]: data:image/png;base64,AAAA")
        == "[IMAGE: a]\n\n[doc]: /x\n"
    )
    assert strip_data_uri_images("![a][id]\n\n> \t[id]: data:image/png;base64,AAAA") == "[IMAGE: a]\n\n"
    assert (
        strip_data_uri_images("![a][id]\n\n>    \t[id]: data:image/png;base64,AAAA")
        == "![a][id]\n\n>    \t[id]: [IMAGE]"
    )

    # M5: only skip (dest "title") on ']' when closing an active '[' / '![' opener.
    assert (
        strip_data_uri_images("[doc][id](![a](data&colon;image/png;base64,AAAA))\n\n[id]: /a")
        == "[doc][id]([IMAGE: a])\n\n[id]: /a"
    )
    assert (
        strip_data_uri_images("text ](![a](data&colon;image/png;base64,AAAA))")
        == "text ]([IMAGE: a])"
    )
    assert (
        strip_data_uri_images("[doc][](![a](data&colon;image/png;base64,AAAA))\n\n[doc]: /a")
        == "[doc][]([IMAGE: a])\n\n[doc]: /a"
    )
    assert (
        strip_data_uri_images('[doc](https://example.com "use ` title")![a](data:image/png;base64,AAAA)(draft)`')
        == '[doc](https://example.com "use ` title")\\[IMAGE: a\\](draft)`'
    )

    # M6: unified WHATWG leading C0/space & anywhere TAB/LF/CR stripping.
    assert strip_data_uri_images("![a][id]\n\n[id]: < data&colon;image/png;base64,AAAA>") == "[IMAGE: a]\n\n"
    assert strip_data_uri_images("![a](<&#32;data&colon;image/png;base64,AAAA>)") == "[IMAGE: a]"
    assert strip_data_uri_images('<img src="da&#9;ta:image/png;base64,AAAA" alt="x">') == "[IMAGE: x]"
    assert strip_data_uri_images('<img src="da&#10;ta:image/png;base64,AAAA" alt="x">') == "[IMAGE: x]"

    # M7: unescape GFM table cell \| before reference label lookup.
    assert (
        strip_data_uri_images("| ![alt][a\\|b] | x |\n|---|---|\n\n[a|b]: data:image/png;base64,AAAA")
        == "| [IMAGE: alt] | x |\n|---|---|\n\n"
    )
    assert (
        strip_data_uri_images("| ![a\\|b][] | x |\n|---|---|\n\n[a|b]: data:image/png;base64,AAAA")
        == "| [IMAGE: a\\|b] | x |\n|---|---|\n\n"
    )
    assert (
        strip_data_uri_images("| ![a\\|b] | x |\n|---|---|\n\n[a|b]: data:image/png;base64,AAAA")
        == "| [IMAGE: a\\|b] | x |\n|---|---|\n\n"
    )

    # M8: === / --- only count as setext underlines inside a paragraph.
    assert strip_data_uri_images("===\n[id]: data:image/png;base64,AAAA\n\n![a][id]") == "===\n[id]: [IMAGE]\n\n![a][id]"
    assert (
        strip_data_uri_images("[doc]: /x\n===\n[id]: data:image/png;base64,AAAA\n\n![a][id]")
        == "[doc]: /x\n===\n[id]: [IMAGE]\n\n![a][id]"
    )
    assert strip_data_uri_images("Heading\n===\n[id]: data:image/png;base64,AAAA\n\n![a][id]") == "Heading\n===\n\n[IMAGE: a]"

    # L1: whitespace collapse before nested alt stripping when escape_md=False.
    s_l1 = "`![![a](\u00a0data&colon;image/png;base64,AAAA)](data:image/png;base64,AAAA)`"
    out_l1 = strip_data_uri_images(s_l1)
    assert out_l1 == "`[IMAGE: [IMAGE: a]]`"
    assert strip_data_uri_images(out_l1) == out_l1

    # L2: email autolink check before '!'/'?'/'/' HTML branches.
    assert (
        strip_data_uri_images("Intro <?a@example.com> ![a](data:image/png;base64,AAAA)(draft) ?>")
        == "Intro <?a@example.com> \\[IMAGE: a\\](draft) ?>"
    )
    assert (
        strip_data_uri_images("Intro <!--a@example.com> ![a](data:image/png;base64,AAAA)(draft) -->")
        == "Intro <!--a@example.com> \\[IMAGE: a\\](draft) -->"
    )
    assert (
        strip_data_uri_images("Intro <?a@example.com?> ![a](data:image/png;base64,AAAA)(draft) `")
        == "Intro <?a@example.com?> \\[IMAGE: a\\](draft) `"
    )
    assert (
        strip_data_uri_images("Intro <!-- a@b.com --> ![a](data:image/png;base64,AAAA)(draft) `")
        == "Intro <!-- a@b.com --> \\[IMAGE: a\\](draft) `"
    )
    assert (
        strip_data_uri_images("Intro <!DOCTYPE html> ![a](data:image/png;base64,AAAA)(draft) `")
        == "Intro <!DOCTYPE html> \\[IMAGE: a\\](draft) `"
    )
    assert (
        strip_data_uri_images("Intro </div> ![a](data:image/png;base64,AAAA)(draft) `")
        == "Intro </div> \\[IMAGE: a\\](draft) `"
    )
    assert (
        strip_data_uri_images("Intro <https://user@example.com> ![a](data:image/png;base64,AAAA)(draft) `")
        == "Intro <https://user@example.com> \\[IMAGE: a\\](draft) `"
    )


def test_round77_regressions() -> None:
    import tls_extract.extractors as ex
    from tls_extract.extractors import strip_data_uri_images
    from tls_extract.extractors.charset import decode_bytes

    class _SliceCounterStr(str):
        total = 0

        def __getitem__(self, key: object) -> str:
            res = super().__getitem__(key)  # type: ignore[index]
            if isinstance(key, slice):
                _SliceCounterStr.total += len(res)
                return _SliceCounterStr(res)
            return res

    # H1 + L1: O(len(kept_prefix)) single-slice prefix emission.
    def make_h1(n: int) -> str:
        return "- " + "> " * n + "[id]: data:image/png;base64,AAAA\n\n  two\n\n![a][id]"
    _SliceCounterStr.total = 0
    out_200 = strip_data_uri_images(_SliceCounterStr(make_h1(200)))
    sc1 = _SliceCounterStr.total
    _SliceCounterStr.total = 0
    out_800 = strip_data_uri_images(_SliceCounterStr(make_h1(800)))
    sc2 = _SliceCounterStr.total
    assert out_200 == "-\n  two\n\n[IMAGE: a]"
    assert out_800 == "-\n  two\n\n[IMAGE: a]"
    assert sc1 > 0 and sc2 < sc1 * 5, (sc1, sc2)

    # M1: blank-line separator before bare list marker when interrupting a paragraph, plus 3+ marker TB safety.
    assert strip_data_uri_images("one\n- [id]: data:image/png;base64,AAAA\n  two") == "one\n\n-\n  two"
    assert strip_data_uri_images("one\n+ [id]: data:image/png;base64,AAAA\n  two") == "one\n\n+\n  two"
    assert strip_data_uri_images("one\n1. [id]: data:image/png;base64,AAAA\n   two") == "one\n\n1.\n   two"
    assert strip_data_uri_images("- one\n  - [id]: data:image/png;base64,AAAA\n    two") == "- one\n\n  -\n    two"
    assert strip_data_uri_images("> one\n> - [id]: data:image/png;base64,AAAA\n>   two") == "> one\n>\n> -\n>   two"
    assert (
        strip_data_uri_images("- one\n- [id]: data:image/png;base64,AAAA\n  two\n\n![a][id]")
        == "- one\n-\n  two\n\n[IMAGE: a]"
    )
    assert strip_data_uri_images("- - - [id]: data:image/png;base64,AAAA\n      two") == "-\n  -\n    -\n      two"
    assert strip_data_uri_images("> - - - [id]: data:image/png;base64,AAAA\n>       two") == "> -\n>   -\n>     -\n>       two"

    # M2: consecutive, blank-separated, kept-after-dropped, fence-after-dropped, and sibling-after-para ref defs.
    assert (
        strip_data_uri_images("- [a]: data:image/png;base64,AAAA\n  [b]: data:image/png;base64,BBBB\n  two")
        == "-\n  two"
    )
    assert (
        strip_data_uri_images("- [a]: data:image/png;base64,AAAA\n\n  [b]: data:image/png;base64,BBBB\n\n  two")
        == "-\n  two"
    )
    assert strip_data_uri_images("- [a]: data:image/png;base64,AAAA\n  [doc]: /other") == "-\n  [doc]: /other"
    assert (
        strip_data_uri_images("- [a]: data:image/png;base64,AAAA\n  [b]: data:image/png;base64,BBBB\n  ```\n  x\n  ```")
        == "-\n  ```\n  x\n  ```"
    )
    assert (
        strip_data_uri_images("> foo\n> - [a]: data:image/png;base64,AAAA\n> - [b]: data:image/png;base64,BBBB\n>   two")
        == "> foo\n>\n> -\n>   two"
    )

    # M3: outermost opened list index determines min_req_depth.
    assert strip_data_uri_images("- one\n- - [id]: data:image/png;base64,AAAA\n  - next") == "- one\n-\n  - next"

    # M4: container stack preserved across prose segments (after fence / wide list / blockquote).
    assert (
        strip_data_uri_images("[doc][id]\n\n[id]: data:image/png;base64,AAAA\n\n10. ```\n    ```\n    [id]: /other")
        == "[doc][id]\n\n\n10. ```\n    ```\n"
    )
    assert (
        strip_data_uri_images("10. ```\n    ```\n    [id]: data&colon;image/png;base64,AAAA\n\n![a][id]")
        == "10. ```\n    ```\n\n[IMAGE: a]"
    )
    assert (
        strip_data_uri_images("> 10. ```\n>     ```\n>     [id]: data&colon;image/png;base64,AAAA\n\n![a][id]")
        == "> 10. ```\n>     ```\n\n[IMAGE: a]"
    )
    assert (
        strip_data_uri_images("> ```\n> ```\n\n[id]: data:image/png;base64,AAAA\n\n![a][id]")
        == "> ```\n> ```\n\n\n[IMAGE: a]"
    )

    # M5: paragraph separator emitted when dropped ref def(s) sit between paragraph and surviving line.
    assert strip_data_uri_images("foo\n> [id]: data:image/png;base64,AAAA\n[doc]: /other") == "foo\n\n[doc]: /other"
    assert (
        strip_data_uri_images("> foo\n> > [id]: data:image/png;base64,AAAA\n> [doc]: /other")
        == "> foo\n>\n> [doc]: /other"
    )
    assert strip_data_uri_images("foo\n- [id]: data:image/png;base64,AAAA\n[doc]: /other") == "foo\n\n[doc]: /other"

    # M6: failed (dest falls back to shortcut ref link; valid []/[ref]/[a [b]] blocks shortcut.
    assert (
        strip_data_uri_images("[outer [doc](x](![a](data&colon;image/png;base64,AAAA))\n\n[doc]: /ok")
        == "[outer [doc](x]([IMAGE: a])\n\n[doc]: /ok"
    )
    assert (
        strip_data_uri_images("[doc][a [b]](![a](data&colon;image/png;base64,AAAA))\n\n[doc]: /ok")
        == "[doc][a [b]](![a](data&colon;image/png;base64,AAAA))\n\n[doc]: /ok"
    )

    # M7: active-bracket & ref-link tracking inside _find_md_rbracket and _strip_nested_alt_data_uris.
    assert (
        strip_data_uri_images(
            "![outer [doc][id](![a](data&colon;image/png;base64,AAAA))](data:image/png;base64,AAAA)\n\n[id]: /ok"
        )
        == "[IMAGE: outer \\[doc\\]\\[id\\](\\[IMAGE: a\\])]\n\n[id]: /ok"
    )
    assert (
        strip_data_uri_images(
            "![outer ![b][id](![a](data&colon;image/png;base64,AAAA))](data:image/png;base64,AAAA)\n\n[id]: /ok"
        )
        == "[IMAGE: outer !\\[b\\]\\[id\\](\\[IMAGE: a\\])]\n\n[id]: /ok"
    )
    assert (
        strip_data_uri_images(
            "![outer ![b][](![a](data&colon;image/png;base64,AAAA))](data:image/png;base64,AAAA)\n\n[b]: /ok"
        )
        == "[IMAGE: outer !\\[b\\]\\[\\](\\[IMAGE: a\\])]\n\n[b]: /ok"
    )
    assert (
        strip_data_uri_images(
            "![outer [x [doc](unclosed](![a](data&colon;image/png;base64,AAAA))](data:image/png;base64,AAAA)\n\n[doc]: /ok"
        )
        == "[IMAGE: outer \\[x \\[doc\\](unclosed\\](\\[IMAGE: a\\])]\n\n[doc]: /ok"
    )
    assert (
        strip_data_uri_images(
            "![outer ![b][unknown](![a](data&colon;image/png;base64,AAAA))](data:image/png;base64,AAAA)\n\n[id]: data:image/png;base64,BBBB"
        )
        == "[IMAGE: outer !\\[b\\]\\[unknown\\](!\\[a\\](data\\&colon;image/png;base64,AAAA))]\n\n"
    )

    # M8: idempotence inside code spans when non-data links/images wrap data-URI images.
    for s_m8, exp_m8 in (
        (
            "`![outer [doc](![a](data&colon;image/png;base64,AAAA))](data:image/png;base64,AAAA)`",
            "`[IMAGE: outer [doc]([IMAGE: a])]`",
        ),
        (
            "`![outer ![b](![a](data&colon;image/png;base64,AAAA))](data:image/png;base64,AAAA)`",
            "`[IMAGE: outer ![b]([IMAGE: a])]`",
        ),
    ):
        out_m8 = strip_data_uri_images(s_m8)
        assert out_m8 == exp_m8
        assert strip_data_uri_images(out_m8) == out_m8

    # M9: _may_contain_data_image allows <img with tab/newline/CR/invisible chars.
    assert strip_data_uri_images('<img\tsrc="data\t:image/png;base64,AAAA" alt="x">') == "[IMAGE: x]"
    assert strip_data_uri_images('<img src="data\u200b:image/png;base64,AAAA" alt="x">') == "[IMAGE: x]"
    assert ex._may_contain_data_image('<img\nsrc="data\n:image/png;base64,AAAA">') is True

    # M10: unescape \| when checking placeholder collision with ref_labels in GFM tables.
    assert (
        strip_data_uri_images("| ![a\\|b](data:image/png;base64,AAAA) | c |\n| --- | --- |\n| 1 | 2 |\n\n[IMAGE: a|b]: /x")
        == "| \\[IMAGE: a\\|b\\] | c |\n| --- | --- |\n| 1 | 2 |\n\n[IMAGE: a|b]: /x"
    )

    # M11: lazy Setext underline does not terminate blockquote paragraph in ref def collection or prose.
    assert (
        strip_data_uri_images("> foo\n--\n[id]: data:image/png;base64,AAAA\n\n![a][id]")
        == "> foo\n--\n[id]: [IMAGE]\n\n![a][id]"
    )

    # M12: GFM tables skipped in _collect_md_ref_defs and terminated by indented code.
    assert (
        strip_data_uri_images("| h |\n| --- |\n| [id]: data:image/png;base64,AAAA |\n\n![a][id]")
        == "| h |\n| --- |\n| [id]: [IMAGE] |\n\n![a][id]"
    )
    assert (
        strip_data_uri_images("| h |\n| --- |\n    [id]: data:image/png;base64,AAAA\n\n![a][id]")
        == "| h |\n| --- |\n    [id]: [IMAGE]\n\n![a][id]"
    )

    # M13: rawtext/RCDATA/plaintext tags ignore trailing '/' self-closing flag per HTML5.
    for tag in ("script", "style", "textarea", "title", "xmp"):
        payload = f'<{tag}/><meta charset=cp1251></{tag}><meta charset=utf-8><p>café</p>'.encode()
        text, enc = decode_bytes(payload, is_html=True)
        assert enc == "utf-8" and "café" in text, (tag, enc, text)
    pt_text, pt_enc = decode_bytes(b"<plaintext/><meta charset=cp1251><p>caf\xc3\xa9</p>", is_html=True)
    assert pt_enc == "utf-8" and "café" in pt_text

    # L2 + L3: backslash runs, [\ ], blank line after odd backslash, and GFM \| decoded length <= 999.
    assert strip_data_uri_images("[\\ ]: data:image/png;base64,AAAA\n\n![a][\\ ]") == "\n[IMAGE: a]"
    assert strip_data_uri_images("[\\\n]: data:image/png;base64,AAAA\n\n![a][\\\n]") == "\n[IMAGE: a]"
    assert (
        strip_data_uri_images("[\\\n\n]: data:image/png;base64,AAAA\n\n![a][\\\n\n]")
        == "[\\\n\n]: [IMAGE]\n\n![a][\\\n\n]"
    )
    assert ex._normalize_md_ref_label(r"\|" * 999, unescape_gfm_pipe=True) == "|" * 999
    assert ex._normalize_md_ref_label(r"\|" * 1000, unescape_gfm_pipe=True) is None
    assert ex._scan_md_ref_label_end("[" + r"\|" * 999 + "]x", 0, unescape_gfm_pipe=True) == 1999
    assert ex._scan_md_ref_label_end("[" + r"\|" * 1000 + "]x", 0, unescape_gfm_pipe=True) == -1
    assert (
        strip_data_uri_images(
            "| ![img][" + r"\|" * 999 + "] |\n| --- |\n| x |\n\n[" + "|" * 999 + "]: data:image/png;base64,AAAA"
        )
        == "| [IMAGE: img] |\n| --- |\n| x |\n\n"
    )
    bad_1000 = strip_data_uri_images(
        "| ![img][" + r"\|" * 1000 + "] |\n| --- |\n| x |\n\n[" + "|" * 1000 + "]: data:image/png;base64,AAAA"
    )
    assert "[IMAGE: img]" not in bad_1000

    # L4: forbid \r/\n immediately after '<' in angle-bracket destinations.
    assert strip_data_uri_images("![a](<\ndata:image/png;base64,AAAA>)") == "![a](<\n[IMAGE]>)"
    assert (
        strip_data_uri_images("![outer ![a](<\ndata&colon;image/png;base64,AAAA>)](data:image/png;base64,AAAA)")
        == "[IMAGE: outer !\\[a\\](< data\\&colon;image/png;base64,AAAA>)]"
    )
    assert ex._strip_nested_alt_data_uris("![a](<\ndata&colon;image/png;base64,AAAA>)") == "![a](<\ndata&colon;image/png;base64,AAAA>)"

    # L5: accumulate contiguous indented-code lines after ref defs as one block.
    assert (
        strip_data_uri_images(
            "[id]: data:image/png;base64,AAAA\n    ![a](data:image/png;base64,AAAA)\n\n    data:image/png;base64,BBBB"
        )
        == "    [IMAGE: a]\n\n    [IMAGE]"
    )

    # Pre-R78 #1: deep dash-chain thematic-break safety stays strictly O(N) in output length and slice volume.
    dash_outs: list[int] = []
    dash_slices: list[int] = []
    for n in (100, 200, 400):
        s_dash = "- " * n + "[id]: data:image/png;base64,AAAA\n\n" + "  " * n + "two\n\n![a][id]"
        _SliceCounterStr.total = 0
        out_dash = strip_data_uri_images(_SliceCounterStr(s_dash))
        dash_slices.append(_SliceCounterStr.total)
        dash_outs.append(len(out_dash))
        assert out_dash == "- " * (n - 1) + "+\n" + "  " * n + "two\n\n[IMAGE: a]"
    assert dash_outs[1] < dash_outs[0] * 2.5 and dash_outs[2] < dash_outs[1] * 2.5, dash_outs
    assert dash_slices[1] < dash_slices[0] * 2.5 and dash_slices[2] < dash_slices[1] * 2.5, dash_slices

    # Pre-R78 #2: GFM §4.10 treats any '|' preceded by '\\' (even '\\\\|') as escaped inside table cells.
    lbl_raw = "a" * 997 + r"\\|"
    lbl_def = "a" * 997 + r"\|"
    assert (
        strip_data_uri_images(
            f"| ![a][{lbl_raw}] | x |\n|---|---|\n\n[{lbl_def}]: data:image/png;base64,AAAA"
        )
        == "| [IMAGE: a] | x |\n|---|---|\n\n"
    )


def test_round78_regressions() -> None:
    import sys

    import tls_extract.extractors as ex
    from tls_extract.extractors import strip_data_uri_images
    from tls_extract.extractors.charset import decode_bytes

    def _trace_rbracket(fn: object) -> int:
        lines = 0
        old = sys.gettrace()
        target_code = ex._find_md_rbracket.__code__

        def _tracer(frame: object, event: str, arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code is target_code:  # type: ignore[attr-defined]
                lines += 1
            return _tracer

        sys.settrace(_tracer)
        try:
            fn()  # type: ignore[operator]
        finally:
            sys.settrace(old)
        return lines

    # H1: iterative O(N) _has_balanced_rbracket eliminates recursion and quadratic rescanning.
    for suffix in ("", "\n\n[a]: /x"):
        s1100 = "![outer " + "[a][" * 1100 + "x" + "]" * 1100 + "](data:image/png;base64,AAAA)" + suffix
        out1100 = strip_data_uri_images(s1100)
        assert out1100.startswith("[IMAGE: outer ")
        counts = [
            _trace_rbracket(
                lambda n=n, suf=suffix: strip_data_uri_images(
                    "![outer " + "[a][" * n + "x" + "]" * n + "](data:image/png;base64,AAAA)" + suf
                )
            )
            for n in (25, 50, 100, 200)
        ]
        for idx in range(1, len(counts)):
            assert counts[idx] < counts[idx - 1] * 2.6, (suffix, counts)

    # M1: stacked pending_list_markers preserve nested dropped ref def list structure.
    assert (
        strip_data_uri_images("- [a]: data:image/png;base64,AAAA\n  - [b]: data:image/png;base64,BBBB\n    two")
        == "-\n  -\n    two"
    )
    assert (
        strip_data_uri_images("- [a]: data:image/png;base64,AAAA\n  - [b]: data:image/png;base64,BBBB\n      [doc]: /x")
        == "-\n  -\n      [doc]: /x"
    )
    assert (
        strip_data_uri_images("- [a]: data:image/png;base64,AAAA\n  - [b]: data:image/png;base64,BBBB\n  two")
        == "-\n  two"
    )
    assert (
        strip_data_uri_images("- [a]: data:image/png;base64,AAAA\n  >   [c]: data:image/png;base64,CCCC\n      two")
        == "-\n      two"
    )

    # M2: paragraph separator emitted on lazy continuation when exiting container(s), not tight siblings.
    assert strip_data_uri_images("> foo\n> > [a]: data:image/png;base64,AAAA\n[doc]: /x") == "> foo\n\n[doc]: /x"
    assert strip_data_uri_images("- foo\n  > [a]: data:image/png;base64,AAAA\n[doc]: /x") == "- foo\n\n[doc]: /x"
    assert strip_data_uri_images("- one\n- [a]: data:image/png;base64,AAAA\n[doc]: /x") == "- one\n\n[doc]: /x"
    assert strip_data_uri_images("- one\n- [a]: data:image/png;base64,AAAA\n- two") == "- one\n- two"
    assert strip_data_uri_images("> > foo\n> > > [a]: data:image/png;base64,AAAA\n> [doc]: /x") == "> > foo\n>\n> [doc]: /x"

    # M3: trailing 3+ identical '-' or '*' markers after mixed markers avoid thematic breaks.
    assert (
        strip_data_uri_images("1. - - - [id]: data:image/png;base64,AAAA\n         two")
        == "1.\n   -\n     -\n       -\n         two"
    )
    assert (
        strip_data_uri_images("+ - - - [id]: data:image/png;base64,AAAA\n        two")
        == "+\n  -\n    -\n      -\n        two"
    )
    assert (
        strip_data_uri_images("- > - - - [id]: data:image/png;base64,AAAA\n  >       two")
        == "-\n  > -\n  >   -\n  >     -\n  >       two"
    )
    assert (
        strip_data_uri_images("1. " + "- " * 9 + "[id]: data:image/png;base64,AAAA\n   " + "  " * 9 + "two")
        == "1. " + "- " * 8 + "+\n   " + "  " * 9 + "two"
    )

    # M4: wide list marker width preserved by pulling up surviving content (incl. cross-segment fences).
    assert strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n      [doc]: /x\n\n[doc]") == "-    [doc]: /x\n\n[doc]"
    assert (
        strip_data_uri_images("10.    [a]: data:image/png;base64,AAAA\n        [doc]: /x\n\n[doc]")
        == "10.    [doc]: /x\n\n[doc]"
    )
    assert strip_data_uri_images("-\t[a]: data:image/png;base64,AAAA\n      [doc]: /x\n\n[doc]") == "-\t[doc]: /x\n\n[doc]"
    assert (
        strip_data_uri_images(
            "-    [a]: data:image/png;base64,AAAA\n     -    [b]: data:image/png;base64,BBBB\n           [doc]: /x\n\n[doc]"
        )
        == "-    -    [doc]: /x\n\n[doc]"
    )
    assert strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n      ```\n      code\n      ```") == "-    ```\n     code\n     ```"
    assert strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n      - -\n          two\n") == "-    +  -\n          two\n"
    assert strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n         code") == "-    ```\n     code\n     ```"
    assert strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n     ---") == "+    ---"
    assert strip_data_uri_images("one\n-    [a]: data:image/png;base64,AAAA\n     two") == "one\n\n-    two"
    assert (
        strip_data_uri_images("- [a]: data:image/png;base64,AAAA\n  -    [b]: data:image/png;base64,BBBB\n       [doc]: /x\n\n[doc]")
        == "-\n  -    [doc]: /x\n\n[doc]"
    )

    # M5: Pass 1 resets in_paragraph=False after GFM tables and link reference definitions.
    assert strip_data_uri_images("| H |\n|---|\n2. [i]: data&colon;image/png;base64,AAAA\n   two\n\n![a][i]") == "| H |\n|---|\n2.\n   two\n\n[IMAGE: a]"
    assert strip_data_uri_images("| H |\n|---|\n2. ```\n   code\n   ```") == "| H |\n|---|\n2. ```\n   code\n   ```"
    assert strip_data_uri_images("[a]: /url\n2. [i]: data&colon;image/png;base64,AAAA\n   two\n\n![a][i]") == "[a]: /url\n2.\n   two\n\n[IMAGE: a]"
    assert strip_data_uri_images("[a]:\n  /url\n2. [i]: data&colon;image/png;base64,AAAA\n   two\n\n![a][i]") == "[a]:\n  /url\n2.\n   two\n\n[IMAGE: a]"
    assert strip_data_uri_images("> [a]: /url\n> 2. [i]: data&colon;image/png;base64,AAAA\n>    two\n\n![a][i]") == "> [a]: /url\n> 2.\n>    two\n\n[IMAGE: a]"
    assert strip_data_uri_images("[a]: /url\n2. ```\n   code\n   ```") == "[a]: /url\n2. ```\n   code\n   ```"

    # M6: non-<img> HTML tag and backtick skipping gated on escape_md inside _strip_nested_alt_data_uris.
    for s_m6, exp_m6 in (
        (
            '`![o <span title="![x](data&colon;image/png;base64,AAAA)">](data:image/png;base64,AAAA)`',
            '`[IMAGE: o <span title="[IMAGE: x]">]`',
        ),
        (
            '``![o `![x](data&colon;image/png;base64,AAAA)`](data:image/png;base64,AAAA)``',
            '``[IMAGE: o `[IMAGE: x]`]``',
        ),
    ):
        out_m6 = strip_data_uri_images(s_m6)
        assert out_m6 == exp_m6
        assert strip_data_uri_images(out_m6) == out_m6

    # M7: successful images restore saved_link_epoch so outer [...] links stay active; failed ![ does not.
    assert (
        strip_data_uri_images("[outer ![b [doc](/url)](/pic)](![a](data&colon;image/png;base64,AAAA))")
        == "[outer ![b [doc](/url)](/pic)](![a](data&colon;image/png;base64,AAAA))"
    )
    assert (
        strip_data_uri_images("[outer ![b [doc](/url)] text](![a](data&colon;image/png;base64,AAAA))")
        == "[outer ![b [doc](/url)] text]([IMAGE: a])"
    )
    assert (
        strip_data_uri_images("[outer ![b [doc][r]](/pic)](![a](data&colon;image/png;base64,AAAA))\n\n[r]: /url")
        == "[outer ![b [doc][r]](/pic)](![a](data&colon;image/png;base64,AAAA))\n\n[r]: /url"
    )

    # M8: HTML5 <script> double-escaped state + <svg>/<math> foreign content in charset.py.
    for raw, exp_enc, expect_cafe in (
        (
            '<script><!--<script></script><meta charset=cp1251>--></script><meta charset=utf-8><p>café</p>'.encode(),
            "utf-8",
            True,
        ),
        ("<svg><title/></svg><meta charset=utf-8><p>café</p>".encode(), "utf-8", True),
        ("<svg><script/></svg><meta charset=utf-8><p>café</p>".encode(), "utf-8", True),
        ("<math><style/></math><meta charset=utf-8><p>café</p>".encode(), "utf-8", True),
        ("<svg><title><meta charset=utf-8></title></svg><p>café</p>".encode(), "utf-8", True),
        (
            '<svg><foreignObject><script>var t="<meta charset=cp1251>";</script></foreignObject></svg><meta charset=utf-8><p>café</p>'.encode(),
            "utf-8",
            True,
        ),
        ("<svg><script/><meta charset=cp1251></svg><meta charset=utf-8><p>café</p>".encode(), "cp1251", False),
        (
            '<math><mtext><script>var x="<meta charset=cp1251>";</script></mtext></math><meta charset=utf-8><p>café</p>'.encode(),
            "utf-8",
            True,
        ),
        (
            "<math><annotation-xml><script/><meta charset=cp1251></script></annotation-xml></math><meta charset=utf-8><p>café</p>".encode(),
            "cp1251",
            False,
        ),
        (
            '<math><annotation-xml encoding="text/html"><script/><meta charset=cp1251></script></annotation-xml></math><meta charset=utf-8><p>café</p>'.encode(),
            "utf-8",
            True,
        ),
        (
            '<math><annotation-xml encoding="application/xhtml+xml"><script/><meta charset=cp1251></script></annotation-xml></math><meta charset=utf-8><p>café</p>'.encode(),
            "utf-8",
            True,
        ),
    ):
        txt, enc = decode_bytes(raw, is_html=True)
        assert enc == exp_enc, (raw, enc, exp_enc)
        assert ("café" in txt) is expect_cafe, (raw, txt)


def test_round79_regressions() -> None:
    import sys

    import tls_extract.extractors as ex
    from tls_extract.extractors import strip_data_uri_images
    from tls_extract.extractors.charset import decode_bytes

    def _trace_code(code_obj: object, fn: object) -> int:
        lines = 0
        old = sys.gettrace()

        def _tracer(frame: object, event: str, arg: object) -> object:
            nonlocal lines
            if event == "line" and frame.f_code is code_obj:  # type: ignore[attr-defined]
                lines += 1
            return _tracer

        sys.settrace(_tracer)
        try:
            fn()  # type: ignore[operator]
        finally:
            sys.settrace(old)
        return lines

    # #1: _match_pass1_ref_def_end handles already-parsed line 0, nested lists, indented code, and stays O(N).
    assert (
        strip_data_uri_images("- [a]: /url\n  2. [i]: data&colon;image/png;base64,AAAA\n     two\n\n![x][i]")
        == "- [a]: /url\n  2.\n     two\n\n[IMAGE: x]"
    )
    assert (
        strip_data_uri_images("- [a]: /url\n      ![x][i]\n\n[i]: data:image/png;base64,AAAA")
        == "- [a]: /url\n      ![x][i]\n\n"
    )
    assert (
        strip_data_uri_images("[a]:\n  /url\n  2. [i]: data&colon;image/png;base64,AAAA\n     two\n\n![x][i]")
        == "[a]:\n  /url\n  2.\n     two\n\n[IMAGE: x]"
    )
    c_nested = [
        _trace_code(
            ex._match_pass1_ref_def_end.__code__,
            lambda n=n: strip_data_uri_images(
                "[a]: /x\n"
                + "".join("   " * k + "2. [a]: /x\n" for k in range(1, n))
                + "\n![a](data:image/png;base64,AAAA)"
            ),
        )
        for n in (20, 40, 80)
    ]
    assert c_nested[1] < c_nested[0] * 2.6 and c_nested[2] < c_nested[1] * 2.6, c_nested
    c_unclosed = [
        _trace_code(
            ex._match_pass1_ref_def_end.__code__,
            lambda n=n: strip_data_uri_images(
                "".join('[a]: /x "unclosed\n===\n' for _ in range(n))
                + "\n![a](data:image/png;base64,AAAA)"
            ),
        )
        for n in (50, 100, 200)
    ]
    assert c_unclosed[1] < c_unclosed[0] * 2.6 and c_unclosed[2] < c_unclosed[1] * 2.6, c_unclosed

    # #2: _has_balanced_rbracket skips inline links, titles, ref links, and stays iterative at depth 2500.
    assert strip_data_uri_images("![a][[x](/foo[)]\n\n[a]: data:image/png;base64,AAAA") == "![a][[x](/foo[)]\n\n"
    assert strip_data_uri_images("![a][[x](/foo])\n\n[a]: data:image/png;base64,AAAA") == "\\[IMAGE: a\\][[x](/foo])\n\n"
    assert (
        strip_data_uri_images('![a][[x](/foo "]")\n\n[a]: data:image/png;base64,AAAA')
        == '\\[IMAGE: a\\][[x](/foo "]")\n\n'
    )
    assert (
        strip_data_uri_images("![a][[doc](/u) [x](/foo])\n\n[a]: data:image/png;base64,AAAA")
        == "\\[IMAGE: a\\][[doc](/u) [x](/foo])\n\n"
    )
    deep_2500 = "![outer " + "[a][" * 2500 + "x" + "]" * 2500 + "](data:image/png;base64,AAAA)\n\n[a]: /x"
    assert strip_data_uri_images(deep_2500).startswith("[IMAGE: outer ")

    # #3: wide pull-up preserves nested '>' or '-' markers before tables and blockquoted paragraphs.
    assert strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n     > quoted\n     > text") == "-    > quoted\n     > text"
    assert (
        strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n     - | H |\n       |---|\n       | V |")
        == "-    - | H |\n       |---|\n       | V |"
    )

    # #4: wide pull-up of indented code wraps in a fence preserving wide list width (incl. blank lines/bq/tabs/backticks).
    assert (
        strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n         code\n      [doc]: /x\n\n[doc]")
        == "-    ```\n     code\n     ```\n      [doc]: /x\n\n[doc]"
    )
    assert (
        strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n         first\n         second\n      [doc]: /x\n\n[doc]")
        == "-    ```\n     first\n     second\n     ```\n      [doc]: /x\n\n[doc]"
    )
    assert (
        strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n         first\n\n         second\n      [doc]: /x\n\n[doc]")
        == "-    ```\n     first\n\n     second\n     ```\n      [doc]: /x\n\n[doc]"
    )
    assert (
        strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n         first\n          \n         second\n      [doc]: /x\n\n[doc]")
        == "-    ```\n     first\n      \n     second\n     ```\n      [doc]: /x\n\n[doc]"
    )
    assert (
        strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n      - ```\n        code\n        ```")
        == "-    -  ```\n        code\n        ```"
    )
    assert (
        strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n      - item\n           para")
        == "-    -  item\n           para"
    )
    assert (
        strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n         ```\n         code\n      [doc]: /x\n\n[doc]")
        == "-    ````\n     ```\n     code\n     ````\n      [doc]: /x\n\n[doc]"
    )
    assert (
        strip_data_uri_images("> -    [a]: data:image/png;base64,AAAA\n>          first\n> \n>          second\n>       [doc]: /x\n\n[doc]")
        == "> -    ```\n>      first\n> \n>      second\n>      ```\n>       [doc]: /x\n\n[doc]"
    )
    assert (
        strip_data_uri_images("-\t[a]: data:image/png;base64,AAAA\n        code\n     [doc]: /x\n\n[doc]")
        == "-\t```\n    code\n    ```\n     [doc]: /x\n\n[doc]"
    )

    # #5: fence_extra lengthens fence on collision (closed/unclosed) and normalizes tabs without double-spacing.
    assert (
        strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n      ```\n         ```\n      ```\n     tail")
        == "-    ````\n        ```\n     ````\n     tail"
    )
    assert strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n      ```\n         ```") == "-    ````\n        ```"
    assert strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n      ```\n\t\tfoo\n      ```") == "-    ```\n       foo\n     ```"
    assert strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n      ```\n       \tfoo\n      ```") == "-    ```\n      \tfoo\n     ```"

    # #6: SVG/MathML CDATA, conditional <font> breakout, entity-decoded encoding/<meta>, <mglyph>, bogus comments.
    for raw, exp_enc in (
        (b"<svg><![CDATA[<meta charset=cp1251>]]></svg><meta charset=utf-8><p>caf\xc3\xa9</p>", "utf-8"),
        (b"<math><![CDATA[<meta charset=cp1251>]]></math><meta charset=utf-8><p>caf\xc3\xa9</p>", "utf-8"),
        (b"<svg><desc><![CDATA[<meta charset=cp1251>]]></desc></svg><meta charset=utf-8><p>caf\xc3\xa9</p>", "utf-8"),
        (b"<svg><desc><div><![CDATA[x]]><meta charset=cp1251></div></desc></svg><meta charset=utf-8><p>caf\xc3\xa9</p>", "cp1251"),
        (b"<svg><desc><div><![CDATA[><meta charset=cp1251>]]></div></desc></svg><meta charset=utf-8><p>caf\xc3\xa9</p>", "cp1251"),
        (b'<svg><font color=red><script>"<meta charset=cp1251>"</script></font></svg><meta charset=utf-8><p>caf\xc3\xa9</p>', "utf-8"),
        (b'<svg><font face=arial><script>"<meta charset=cp1251>"</script></font></svg><meta charset=utf-8><p>caf\xc3\xa9</p>', "utf-8"),
        (b'<svg><font size=2><script>"<meta charset=cp1251>"</script></font></svg><meta charset=utf-8><p>caf\xc3\xa9</p>', "utf-8"),
        (b"<svg><font><script/><meta charset=cp1251></font></svg><meta charset=utf-8><p>caf\xc3\xa9</p>", "cp1251"),
        (b'<math><annotation-xml encoding="text&#47;html"><script/><meta charset=cp1251></script></annotation-xml></math><meta charset=utf-8><p>caf\xc3\xa9</p>', "utf-8"),
        (b"<math><mi><mglyph><script/><meta charset=cp1251></mglyph></mi></math><meta charset=utf-8><p>caf\xc3\xa9</p>", "cp1251"),
        (b"<!bogus <meta charset=cp1251>><meta charset=utf-8><p>caf\xc3\xa9</p>", "utf-8"),
        (b"<?xml-stylesheet <meta charset=cp1251>?><meta charset=utf-8><p>caf\xc3\xa9</p>", "utf-8"),
        (b"</1 <meta charset=cp1251>><meta charset=utf-8><p>caf\xc3\xa9</p>", "utf-8"),
        (b'<meta charset="utf&#45;8"><p>caf\xc3\xa9</p>', "utf-8"),
        (b'<meta charset="windows&#45;1251"><p>\xcf\xf0\xe8\xe2\xe5\xf2</p>', "cp1251"),
    ):
        _t, enc = decode_bytes(raw, is_html=True)
        assert enc == exp_enc, (raw, enc, exp_enc)

    # #7: _extract_html_meta_charsets (markupever/html5ever) handles long unclosed script comments cleanly.
    for n in (100, 200, 400):
        raw_c = ("<script><!--" + "<x>" * n + "</script><meta charset=utf-8><p>café</p>").encode("utf-8")
        assert decode_bytes(raw_c, is_html=True)[1] == "utf-8"


def test_round80_regressions() -> None:
    from tls_extract.extractors import strip_data_uri_images
    from tls_extract.extractors.charset import decode_bytes

    # #1: indented continuation lines (>= 4 cols) allowed in ref defs; line 0 indented stays code.
    assert (
        strip_data_uri_images("[a]:\n    /url\n2. [i]: data&colon;image/png;base64,AAAA\n   two\n\n![x][i]")
        == "[a]:\n    /url\n2.\n   two\n\n[IMAGE: x]"
    )
    assert (
        strip_data_uri_images("[a\n    b]: /url\n2. [i]: data&colon;image/png;base64,AAAA\n   two\n\n![x][i]")
        == "[a\n    b]: /url\n2.\n   two\n\n[IMAGE: x]"
    )
    assert (
        strip_data_uri_images('[a]: /url\n    "title"\n2. [i]: data&colon;image/png;base64,AAAA\n   two\n\n![x][i]')
        == '[a]: /url\n    "title"\n2.\n   two\n\n[IMAGE: x]'
    )
    assert (
        strip_data_uri_images("- [a]:\n      /url\n  2. [i]: data&colon;image/png;base64,AAAA\n     two\n\n![x][i]")
        == "- [a]:\n      /url\n  2.\n     two\n\n[IMAGE: x]"
    )
    assert strip_data_uri_images("    [a]: /url\n![x][a]\n\n[a]: data:image/png;base64,AAAA") == "    [a]: /url\n[IMAGE: x]\n\n"

    # #2: valid fences & HTML blocks Types 1-6 interrupt ref def titles; invalid fence/Type 7/Setext/|---| do not.
    assert (
        strip_data_uri_images('[a]: /url "one\n```\ntwo"\n```\n\n# Title\n\n[i]: data&colon;image/png;base64,AAAA\n\n![x][i]')
        == '[a]: /url "one\n```\ntwo"\n```\n\n# Title\n\n\n[IMAGE: x]'
    )
    assert (
        strip_data_uri_images('[a]: /url "one\n~~~\ntwo"\n~~~\n\n[i]: data&colon;image/png;base64,AAAA\n\n![x][i]')
        == '[a]: /url "one\n~~~\ntwo"\n~~~\n\n\n[IMAGE: x]'
    )
    assert (
        strip_data_uri_images('[a]: /url "one\n<div>\ntwo"\n\n[i]: data&colon;image/png;base64,AAAA\n\n![x][i]')
        == '[a]: /url "one\n<div>\ntwo"\n\n\n[IMAGE: x]'
    )
    assert (
        strip_data_uri_images('[a]: /url "one\n<!--\ntwo"\n-->\n\n[i]: data&colon;image/png;base64,AAAA\n\n![x][i]')
        == '[a]: /url "one\n<!--\ntwo"\n-->\n\n\n[IMAGE: x]'
    )
    assert (
        strip_data_uri_images('[a]: /url "one\n``` a`b\ntwo"\n2. [i]: data&colon;image/png;base64,AAAA\n   two\n\n![x][i]')
        == '[a]: /url "one\n``` a`b\ntwo"\n2.\n   two\n\n[IMAGE: x]'
    )
    assert (
        strip_data_uri_images('[a]: /url "one\n<span>\ntwo"\n2. [i]: data&colon;image/png;base64,AAAA\n   two\n\n![x][i]')
        == '[a]: /url "one\n<span>\ntwo"\n2.\n   two\n\n[IMAGE: x]'
    )
    assert (
        strip_data_uri_images('[a]: /url "one\n===\ntwo"\n2. [i]: data&colon;image/png;base64,AAAA\n   two\n\n![x][i]')
        == '[a]: /url "one\n===\ntwo"\n2.\n   two\n\n[IMAGE: x]'
    )
    assert (
        strip_data_uri_images('[a]: /url "one\n|---|\ntwo"\n2. [i]: data&colon;image/png;base64,AAAA\n   two\n\n![x][i]')
        == '[a]: /url "one\n|---|\ntwo"\n2.\n   two\n\n[IMAGE: x]'
    )

    # #3: nested wide list marker pull-up (ws_cols + fence_extra > 4) with active_shrink dedent & 5sp boundary.
    assert (
        strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n      -    ```\n           abc\n              ```\n           tail")
        == "-    -    ```\n          abc\n             ```\n          tail"
    )
    assert (
        strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n      -    item\n\n              [doc]: /x\n\n[doc]")
        == "-    -    item\n\n             [doc]: /x\n\n[doc]"
    )
    assert (
        strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n      -     code\n       tail")
        == "-    -     code\n     tail"
    )
    assert (
        strip_data_uri_images("> -    [a]: data:image/png;base64,AAAA\n>       -    item\n> \n>               [doc]: /x\n\n[doc]")
        == "> -    -    item\n> \n>              [doc]: /x\n\n[doc]"
    )
    assert (
        strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n      -    ```\n            \t```\n              ```\n           tail")
        == "-    -    ````\n           \t```\n          ````\n          tail"
    )
    assert (
        strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n      -    item\n\n               code\n\n              [doc]: /x\n\n[doc]")
        == "-    -    item\n\n              code\n\n             [doc]: /x\n\n[doc]"
    )
    assert (
        strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n      -    item\n\n           <div>\n           hi\n           </div>\n\n              [doc]: /x\n\n[doc]")
        == "-    -    item\n\n          <div>\n          hi\n          </div>\n\n             [doc]: /x\n\n[doc]"
    )

    # #4: adjacent indented_code lines in different containers are never merged.
    assert (
        strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n         first\n-     b\n  tail")
        == "-    ```\n     first\n     ```\n-     b\n  tail"
    )
    assert (
        strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n         first\n>     b\n> tail")
        == "-    ```\n     first\n     ```\n>     b\n> tail"
    )
    assert (
        strip_data_uri_images("-    [a]: data:image/png;base64,AAAA\n         first\n    top_code")
        == "-    ```\n     first\n     ```\n    top_code"
    )

    # #5: closing-fence collision check uses emitted column after tab normalization.
    assert (
        strip_data_uri_images("-  [a]: data:image/png;base64,AAAA\n    ```\n\t\t```\n    ```\n   tail")
        == "-  ````\n   \t```\n   ````\n   tail"
    )
    assert (
        strip_data_uri_images("-  [a]: data:image/png;base64,AAAA\n       \t```\n   [doc]: /x\n\n[doc]")
        == "-  ````\n   \t```\n   ````\n   [doc]: /x\n\n[doc]"
    )

    # #6 + #7: ns_stack tracks namespace separately from tag; no .strip() on annotation-xml[encoding].
    for raw, exp_enc in (
        (b"<math><mi><mglyph><mi><script/><meta charset=cp1251></script></mi></mglyph></mi></math><meta charset=utf-8><p>caf\xc3\xa9</p>", "utf-8"),
        (b"<math><mi><malignmark><mtext><script/><meta charset=cp1251></script></mtext></malignmark></mi></math><meta charset=utf-8><p>caf\xc3\xa9</p>", "utf-8"),
        (b'<math><annotation-xml encoding="text/html"><math><mi><mglyph><script/><meta charset=cp1251></mglyph></mi></math></annotation-xml></math><meta charset=utf-8><p>caf\xc3\xa9</p>', "cp1251"),
        (b'<math><annotation-xml encoding=" text/html "><script/><meta charset=utf-8></script></annotation-xml></math><meta charset=cp1251><p>caf\xc3\xa9</p>', "utf-8"),
        (b'<math><annotation-xml encoding="application/xhtml+xml "><script/><meta charset=utf-8></script></annotation-xml></math><meta charset=cp1251><p>caf\xc3\xa9</p>', "utf-8"),
        (b'<math><annotation-xml encoding="TEXT/HTML"><script/><meta charset=cp1251></script></annotation-xml></math><meta charset=utf-8><p>caf\xc3\xa9</p>', "utf-8"),
        (b'<math><annotation-xml encoding="text&#47;html"><script/><meta charset=cp1251></script></annotation-xml></math><meta charset=utf-8><p>caf\xc3\xa9</p>', "utf-8"),
        (b"<math><mi><mglyph><svg><desc><script/><meta charset=cp1251></script></desc></svg></mglyph></mi></math><meta charset=utf-8>", "cp1251"),
        (b"<svg><math><mi><script/><meta charset=cp1251></script></mi></math></svg><meta charset=utf-8>", "cp1251"),
    ):
        _t, enc = decode_bytes(raw, is_html=True)
        assert enc == exp_enc, (raw, enc, exp_enc)


def test_round81_regressions() -> None:
    """Verify Round 81 fixes across shrunk-container state, CM HTML blocks, tabs, and charset."""
    import sys

    from tls_extract.extractors import (
        _MD_TYPE6_HTML_TAGS,
        _analyze_markdown_fences,
        _is_md_cm_html_block_start_inner,
        strip_data_uri_images,
    )
    from tls_extract.extractors.charset import _extract_html_meta_charsets, decode_bytes
    from tls_extract.extractors.html import _line_starts_md_block_interrupt

    # #1: initial_containers updated after _dedent_active_shrink on prose segments (single-pass idempotent).
    for src, expected in (
        (
            "-    [a]: data:image/png;base64,AAAA\n      -    ```\n           ```\n           [i]: data&colon;image/png;base64,AAAA\n\n![x][i]",
            "-    -    ```\n          ```\n\n[IMAGE: x]",
        ),
        (
            "-    [a]: data:image/png;base64,AAAA\n      -    item\n\n               code\n           [i]: data&colon;image/png;base64,AAAA\n\n![x][i]",
            "-    -    item\n\n              code\n\n[IMAGE: x]",
        ),
        (
            "-    [a]: data:image/png;base64,AAAA\n      -    <div>x</div>\n\n           [i]: data&colon;image/png;base64,AAAA\n\n![x][i]",
            "-    -    <div>x</div>\n\n\n[IMAGE: x]",
        ),
        (
            "-    [a]: data:image/png;base64,AAAA\n      -    <!-- c -->\n           [i]: data&colon;image/png;base64,AAAA\n\n![x][i]",
            "-    -    <!-- c -->\n\n[IMAGE: x]",
        ),
    ):
        once = strip_data_uri_images(src)
        assert once == expected, (src, once, expected)
        assert strip_data_uri_images(once) == once


    # #2, #3, #6: strict CommonMark 0.31.2 §4.6 HTML block rules + html.py lowercase <!a alignment.
    for non_cm in (
        "<pre/>",
        "<script/>",
        "<style/>",
        "<textarea/>",
        "</pre>",
        "</script>",
        "</style>",
        "</textarea>",
        "<noscript>",
        "<noembed>",
        "<xmp>",
        "<plaintext>",
        "<source>",
    ):
        assert not _is_md_cm_html_block_start_inner(non_cm), non_cm
    assert _is_md_cm_html_block_start_inner("<!doctype html>")
    assert _is_md_cm_html_block_start_inner("<iframe src=x>")
    assert _is_md_cm_html_block_start_inner("<title>hi")
    assert _is_md_cm_html_block_start_inner("<noframes>hi")
    assert _line_starts_md_block_interrupt("<!doctype html>")
    assert len(_MD_TYPE6_HTML_TAGS) == 62
    assert not ({"pre", "script", "style", "textarea", "noscript", "noembed", "xmp", "plaintext", "source"} & _MD_TYPE6_HTML_TAGS)

    for src, expected in (
        ("para\n<pre/>\n[a]: data:image/png;base64,AAAA\n![x][a]", "para\n<pre/>\n[a]: [IMAGE]\n![x][a]"),
        ("para\n</pre>\n[a]: data:image/png;base64,AAAA\n![x][a]", "para\n</pre>\n[a]: [IMAGE]\n![x][a]"),
        ("para\n<script/>\n[a]: data:image/png;base64,AAAA\n![x][a]", "para\n<script/>\n[a]: [IMAGE]\n![x][a]"),
        ("para\n<style/>\n[a]: data:image/png;base64,AAAA\n![x][a]", "para\n<style/>\n[a]: [IMAGE]\n![x][a]"),
        ("para\n<textarea/>\n[a]: data:image/png;base64,AAAA\n![x][a]", "para\n<textarea/>\n[a]: [IMAGE]\n![x][a]"),
        ("para\n<!doctype html>\n[a]: data:image/png;base64,AAAA\n![x][a]", "para\n<!doctype html>\n[IMAGE: x]"),
        ("[a]: /x\n<pre/>\n![a][a]", "[a]: /x\n<pre/>\n![a][a]"),
        ("[a]: /x\n</pre>\n![a][a]", "[a]: /x\n</pre>\n![a][a]"),
        ("[a]: /x\n<!doctype html>\n![a][a]", "[a]: /x\n<!doctype html>\n![a][a]"),
        ("- [a]: /x\n  <!doctype html>\n  [b]: data:image/png;base64,AAAA\n  ![x][b]", "- [a]: /x\n  <!doctype html>\n  [IMAGE: x]"),
        ("- [a]: /x\n  <pre/>\n  [b]: data:image/png;base64,AAAA\n  ![x][b]", "- [a]: /x\n  <pre/>\n  [b]: [IMAGE]\n  ![x][b]"),
        ("- [a]: /x\n  </pre>\n  [b]: data:image/png;base64,AAAA\n  ![x][b]", "- [a]: /x\n  </pre>\n  [b]: [IMAGE]\n  ![x][b]"),
        ("<iframe src=x>\n\n[a]: data:image/png;base64,AAAA\n![x][a]", "<iframe src=x>\n\n[IMAGE: x]"),
        ("<title>hi\n\n[a]: data:image/png;base64,AAAA\n![x][a]", "<title>hi\n\n[IMAGE: x]"),
        ("<noframes>hi\n\n[a]: data:image/png;base64,AAAA\n![x][a]", "<noframes>hi\n\n[IMAGE: x]"),
        (
            "<pre>\n[a]: data:image/png;base64,AAAA\n</script>\n[b]: data:image/png;base64,BBBB\n![x][a] ![y][b]",
            "<pre>\n[a]: [IMAGE]\n</script>\n![x][a] [IMAGE: y]",
        ),
        ("[a]: /x\n<noscript>\n[b]: data:image/png;base64,AAAA\n![x][b]", "[a]: /x\n<noscript>\n[b]: [IMAGE]\n![x][b]"),
    ):
        once = strip_data_uri_images(src)
        assert once == expected, (src, once, expected)
        assert strip_data_uri_images(once) == once


    # #4: tab shifts across wide-marker shrink & fence_extra > 0 (plus adjacent cases).
    for src, expected, exp_fences in (
        (
            "-    [a]: data:image/png;base64,AAAA\n        -  ```\n           abc\n           \t```\n           tail",
            "-    -    ```\n          abc\n           ```\n          tail",
            (1, False),
        ),
        (
            "-    [a]: data:image/png;base64,AAAA\n        -\t```\n            abc\n               ```\n            tail",
            "-    -    ```\n          abc\n             ```\n          tail",
            (1, False),
        ),
        (
            "-    [a]: data:image/png;base64,AAAA\n      ```\n      abc\n      \t```\n      tail",
            "-    ```\n     abc\n       ```\n      tail",
            (1, False),
        ),
        (
            "-    [a]: data:image/png;base64,AAAA\n        -  item\n\n           \t[doc]: /x\n\n[doc]",
            "-    -    item\n\n           [doc]: /x\n\n[doc]",
            (0, False),
        ),
        (
            "-    [a]: data:image/png;base64,AAAA\n        -   -\t```\n                abc\n                ```\n                tail",
            "-    -    -   ```\n              abc\n              ```\n              tail",
            (1, False),
        ),
        # Non-carry_out fence with open_fence_indent > 0 and tab inside closing line.
        (
            "-    [a]: data:image/png;base64,AAAA\n        -  item\n\n             ```\n             abc\n           \t```\n           tail",
            "-    -    item\n\n            ```\n            abc\n           ```\n          tail",
            (1, False),
        ),
        # fence_extra > 0 collision lengthening preserves expanded tab column on close line.
        (
            "-    [a]: data:image/png;base64,AAAA\n      ```\n         ```\n      \t```\n      tail",
            "-    ````\n        ```\n     ````\n      tail",
            (1, False),
        ),
        # Non-carry_out block line 0 expands nested container tab.
        (
            "-    [a]: data:image/png;base64,AAAA\n        -   item\n\n            -\t```\n                abc\n                ```\n                tail",
            "-    -    item\n\n          -   ```\n              abc\n              ```\n              tail",
            (1, False),
        ),
        # Full fence_cont (incl. 2nd nested marker) for tail dedent & collision check.
        (
            "-    [a]: data:image/png;base64,AAAA\n        -   -\t```\n                abc\n                \t```\n                tail",
            "-    -    -   ````\n              abc\n              \t```\n              tail",
            (0, True),
        ),
        # Real closing fence with tab inside a 2nd nested marker.
        (
            "-    [a]: data:image/png;base64,AAAA\n       -   -   ```\n               abc\n               \t```\n               tail",
            "-    -    -   ```\n              abc\n               ```\n              tail",
            (1, False),
        ),
        # Non-carry_out 2nd nested marker collision check + deep outer list.
        (
            "-    [a]: data:image/png;base64,AAAA\n        -   item\n\n            -\t```\n                abc\n                \t```\n                tail",
            "-    -    item\n\n          -   ````\n              abc\n              \t```\n              tail",
            (0, True),
        ),
        (
            "-    [a]: /x\n     -    [b]: data:image/png;base64,AAAA\n             -   -\t```\n                     abc\n                     \t```\n                     tail",
            "-    [a]: /x\n     -    -    -  ````\n                   abc\n                   \t```\n                   tail",
            (0, True),
        ),
    ):
        once = strip_data_uri_images(src)
        assert once == expected, (src, once, expected)
        assert strip_data_uri_images(once) == once

        assert _analyze_markdown_fences(once) == exp_fences, (src, once)

    # #5: exiting shrunk nested list into parent indented_code, parent fence, and lazy continuation.
    for src, expected, exp_fences in (
        (
            "-    [a]: data:image/png;base64,AAAA\n      -    item\n\n          [doc]: /x\n\n[doc]",
            "-    -    item\n\n     ```\n      [doc]: /x\n     ```\n\n[doc]",
            (1, False),
        ),
        (
            "-    [a]: data:image/png;base64,AAAA\n      -    item\n\n          [doc]: /x\n\n          line2\n\n[doc]",
            "-    -    item\n\n     ```\n      [doc]: /x\n\n      line2\n     ```\n\n[doc]",
            (1, False),
        ),
        (
            "-    [a]: data:image/png;base64,AAAA\n       -     item\n\n       ```\n       abc\n       \t```\n       tail",
            "-    -     item\n\n     ```\n     abc\n      ```\n       tail",
            (1, False),
        ),
        (
            "-    [a]: data:image/png;base64,AAAA\n      -    para\n          - sub\n           more",
            "-    -    para\n         - sub\n          more",
            (0, False),
        ),
        (
            "-    [a]: data:image/png;base64,AAAA\n       -    para\n           - sub\n            more",
            "-    -    para\n         - sub\n          more",
            (0, False),
        ),
        (
            "> -    [a]: data:image/png;base64,AAAA\n>       -    para\n>           - sub\n>            more",
            "> -    -    para\n>          - sub\n>           more",
            (0, False),
        ),
        (
            "-    [a]: data:image/png;base64,AAAA\n      -    [r]\n           : /x\n\n[r]",
            "-    -    [r]\n          : /x\n\n[r]",
            (0, False),
        ),
    ):
        once = strip_data_uri_images(src)
        assert once == expected, (src, once, expected)
        assert strip_data_uri_images(once) == once

        assert _analyze_markdown_fences(once) == exp_fences, (src, once)

    # #7 & #8: SVG inside MathML annotation-xml, self-closing <svg/>/<math/>, and O(N) ns_stack boundaries.
    for raw, exp_list, exp_enc in (
        (
            b"<math><annotation-xml><svg><desc><script/><meta charset=cp1251></script></desc></svg></annotation-xml></math><meta charset=utf-8><p>caf\xc3\xa9</p>",
            ["utf-8"],
            "utf-8",
        ),
        (
            b"<math><annotation-xml><g><svg><desc><script/><meta charset=cp1251></script></desc></svg></g></annotation-xml></math><meta charset=utf-8>",
            ["cp1251", "utf-8"],
            "cp1251",
        ),
        (
            b"<math><mi><svg/><mglyph><script/><meta charset=utf-8></script></mglyph></mi></math><meta charset=cp1251><p>caf\xc3\xa9</p>",
            ["utf-8", "cp1251"],
            "utf-8",
        ),
        (
            b"<math><mi><math/><mglyph><script/><meta charset=utf-8></script></mglyph></mi></math><meta charset=cp1251><p>caf\xc3\xa9</p>",
            ["utf-8", "cp1251"],
            "utf-8",
        ),
        (
            b"<svg><desc><div><svg><g></div><script/><meta charset=cp1251></script></desc></svg><meta charset=utf-8>",
            ["utf-8"],
            "utf-8",
        ),
        (
            b"<svg><desc><div><svg><g></desc><script/><meta charset=cp1251></script></g></svg></div></desc></svg><meta charset=utf-8>",
            ["cp1251", "utf-8"],
            "cp1251",
        ),
        (
            b'<math><annotation-xml encoding="text/html"><div></annotation-xml><script/><meta charset=cp1251></script></math><meta charset=utf-8>',
            ["utf-8"],
            "utf-8",
        ),
    ):
        assert _extract_html_meta_charsets(raw) == exp_list, raw
        _text, enc = decode_bytes(raw, is_html=True)
        assert enc == exp_enc, (raw, enc, exp_enc)

    # O(N) unclosed foreign tags + unmatched closing tags deterministic trace check.
    def _trace_unclosed(count: int) -> int:
        payload = b"<svg>" + b"<g>" * count + b"</zzz>" * count + b"<meta charset=utf-8>"
        hits = 0
        old_trace = sys.gettrace()

        def _tr(frame: object, event: str, _arg: object) -> object:
            nonlocal hits
            if event == "line":
                hits += 1
            return _tr

        sys.settrace(_tr)
        try:
            assert _extract_html_meta_charsets(payload) == ["utf-8"]
        finally:
            sys.settrace(old_trace)
        return hits

    c100, c200, c400 = _trace_unclosed(100), _trace_unclosed(200), _trace_unclosed(400)
    assert c200 / c100 < 2.3 and c400 / c200 < 2.3, (c100, c200, c400)


def test_round82_regressions() -> None:
    """Verify Round 82 fixes (H1-H4, M1-M3, L1) with deterministic O(N) trace checks."""
    import sys

    from tls_extract.extractors import (
        _analyze_markdown_fences,
        _iter_markdown_segments_ex,
        strip_data_uri_images,
    )
    from tls_extract.extractors.charset import _extract_html_meta_charsets, decode_bytes, parse_html5_to_lxml
    from tls_extract.extractors.html import extract_html

    def _trace_lines(fn: object) -> int:
        hits = 0
        old_trace = sys.gettrace()

        def _tr(_frame: object, event: str, _arg: object) -> object:
            nonlocal hits
            if event == "line":
                hits += 1
            return _tr

        sys.settrace(_tr)
        try:
            fn()  # type: ignore[operator]
        finally:
            sys.settrace(old_trace)
        return hits

    # M1: markupever (html5ever) ignores foreign end tags when current node is in HTML namespace.
    for raw, exp_list, exp_enc in (
        (
            b"<svg><desc><span></desc><script/><meta charset=utf-8></script><meta charset=cp1251><p>caf\xc3\xa9</p>",
            ["cp1251"],
            "cp1251",
        ),
        (
            b"<math><mi><span></mi><script/><meta charset=utf-8></script><meta charset=cp1251><p>caf\xc3\xa9</p>",
            ["cp1251"],
            "cp1251",
        ),
        (
            b"<svg><desc><div></desc><script/><meta charset=utf-8></script><meta charset=cp1251><p>caf\xc3\xa9</p>",
            ["cp1251"],
            "cp1251",
        ),
        (
            b"<svg><foreignObject><span></foreignObject><script/><meta charset=utf-8></script><meta charset=cp1251>",
            ["cp1251"],
            "cp1251",
        ),
        (
            b"<svg><desc><div><p><svg><g></div><script/><meta charset=utf-8></script><meta charset=cp1251>",
            ["cp1251"],
            "cp1251",
        ),
    ):
        assert _extract_html_meta_charsets(raw) == exp_list, raw
        _text, enc = decode_bytes(raw, is_html=True)
        assert enc == exp_enc, (raw, enc, exp_enc)

    # H1: normalize self-closing non-void HTML elements before libxml while preserving foreign/unquoted URLs.
    for html_in in (
        "<p>before</p><script/>HIDDEN</script><p>after</p>",
        "<p>before</p><script//>HIDDEN</script><p>after</p>",
        "<p>before</p><style/>HIDDEN</style><p>after</p>",
        "<p>before</p><iframe/>HIDDEN</iframe><p>after</p>",
        "<p>before</p><template/>HIDDEN</template><p>after</p>",
        "<p>before</p><div hidden/>HIDDEN</div><p>after</p>",
        "<p>before</p><span hidden/>HIDDEN</span><p>after</p>",
        "<p>before</p><noscript/>HIDDEN</noscript><p>after</p>",
        "<p>before</p><svg><desc><script/>HIDDEN</script></desc></svg><p>after</p>",
        "<p>before</p><math><mi><script/>HIDDEN</script></mi></math><p>after</p>",
        "<p>before</p><math><mi><mglyph/><script/>HIDDEN</script></mi></math><p>after</p>",
    ):
        full_doc = extract_html(html_in, mode="full")
        assert "HIDDEN" not in full_doc.content, (html_in, full_doc.content)
        assert "before" in full_doc.content and "after" in full_doc.content, (html_in, full_doc.content)
    assert "HIDDEN" in extract_html("<p>before</p><plaintext/>HIDDEN<p>after</p>", mode="full").content
    svg_doc = parse_html5_to_lxml("<p>before</p><svg><script/>VISIBLE</script></svg><p>after</p>")
    assert svg_doc is not None and svg_doc.find(".//svg/script") is not None and svg_doc.find(".//svg/script").tail == "VISIBLE"  # type: ignore[union-attr]
    assert "after" in extract_html("<p>before</p><svg/><p>after</p>", mode="full").content
    assert "after" in extract_html("<p>before</p><math/><p>after</p>", mode="full").content
    unq_a = "<p>before</p><a href=https://example.com/>link</a><p>after</p>"
    assert "[link](https://example.com/)" in extract_html(unq_a, mode="full").content

    # H2: _expand_leading_structural_tabs_ex expands up to ws_cols < 5 (nested marker + tab).
    for src, expected, exp_fences in (
        (
            "-    [a]: data:image/png;base64,AAAA\n      -    -    -\t```\n                    abc\n                    ```\n                    tail",
            "-    -    -    -   ```\n                   abc\n                   ```\n                   tail",
            (1, False),
        ),
        (
            "-    [a]: data:image/png;base64,AAAA\n      -    item\n\n           -    -\t```\n                    abc\n                    ```\n                    tail",
            "-    -    item\n\n          -    -   ```\n                   abc\n                   ```\n                   tail",
            (1, False),
        ),
    ):
        once = strip_data_uri_images(src)
        assert once == expected, (src, once, expected)
        assert strip_data_uri_images(once) == once

        assert _analyze_markdown_fences(once) == exp_fences

    # H3: dropped list marker exposing indented code / indented non-code blocks to preceding sibling.
    for src, expected in (
        (
            "- item\n-    [b]: data:image/png;base64,AAAA\n    [i]: data&colon;image/png;base64,AAAA\n\n![x][i]",
            "- item\n```\n[i]: data&colon;image/png;base64,AAAA\n```\n\n![x][i]",
        ),
        (
            "- item\n-    [b]: data:image/png;base64,AAAA\n    [doc]: /x\n\n[doc]",
            "- item\n```\n[doc]: /x\n```\n\n[doc]",
        ),
        (
            "- outer\n  - inner\n  -    [b]: data:image/png;base64,AAAA\n      [doc]: /x\n\n[doc]",
            "- outer\n  - inner\n  ```\n  [doc]: /x\n  ```\n\n[doc]",
        ),
        (
            "para\n-    [b]: data:image/png;base64,AAAA\n    [doc]: /x",
            "para\n```\n[doc]: /x\n```",
        ),
        (
            "- item\n-    [b]: data:image/png;base64,AAAA\n  hello",
            "- item\n\nhello",
        ),
        (
            "> - item\n> -    [b]: data:image/png;base64,AAAA\n>   hello",
            "> - item\n>\n> hello",
        ),
        (
            "> para\n> -    [b]: data:image/png;base64,AAAA\n>   hello",
            "> para\n>\n> hello",
        ),
        (
            "para\n-    [b]: data:image/png;base64,AAAA\n  hello",
            "para\n\nhello",
        ),
        (
            "- item\n-    [b]: data:image/png;base64,AAAA\n  - sub\n    child",
            "- item\n-   sub\n    child",
        ),
        (
            "- item\n-    [b]: data:image/png;base64,AAAA\n  ```\n    code\n  ```",
            "- item\n```\n  code\n```",
        ),
    ):
        once = strip_data_uri_images(src)
        assert once == expected, (src, once, expected)
        assert strip_data_uri_images(once) == once


    # M2 & M3: strict CommonMark Type 2 (-->), Type 3 (<?>), and re.ASCII on tag/URI regexes.
    assert _iter_markdown_segments_ex("<!-- sample --!>\n# Hidden\n-->\n# Real") == [
        ("html_block", "<!-- sample --!>\n# Hidden\n-->", True),
        ("prose", "\n# Real", True),
    ]
    assert _iter_markdown_segments_ex("<?>\n# Real") == [
        ("html_block", "<?>", True),
        ("prose", "\n# Real", True),
    ]
    assert _iter_markdown_segments_ex("<\u017fcript>\n\n# Real") == [
        ("prose", "<\u017fcript>\n\n# Real", True),
    ]
    assert _iter_markdown_segments_ex("<pre>\n</\u017fcript>\n# Fake\n</pre>\n# Real") == [
        ("html_block", "<pre>\n</\u017fcript>\n# Fake\n</pre>", True),
        ("prose", "\n# Real", True),
    ]

    # H4 & M1 & L1: deterministic sys.settrace O(N) scaling checks.
    def _mk_h4_blank(n: int) -> str:
        return "- " * n + "-    [a]: data:image/png;base64,AAAA\n" + " " * (2 * n + 6) + "-    item\n" + "\n" * n + "end"

    b_counts = []
    for n in (100, 200, 400):
        s_b = _mk_h4_blank(n)
        b_counts.append(_trace_lines(lambda s=s_b: strip_data_uri_images(s)))
    b100, b200, b400 = b_counts
    assert b200 / b100 < 2.3 and b400 / b200 < 2.3, (b100, b200, b400)

    def _mk_h4_nonblank(n: int) -> str:
        return "- " * n + "-    [a]: data:image/png;base64,AAAA\n" + " " * (2 * n + 6) + "-    item\n" + (" " * (2 * n + 11) + "x\n") * n

    nb_per_byte = []
    for n in (50, 100, 200):
        s_nb = _mk_h4_nonblank(n)
        hits = _trace_lines(lambda s=s_nb: strip_data_uri_images(s))
        nb_per_byte.append(hits / len(s_nb))
    assert nb_per_byte[1] / nb_per_byte[0] < 1.2 and nb_per_byte[2] / nb_per_byte[1] < 1.2, nb_per_byte

    def _mk_m1_norm(n: int) -> str:
        prefix = "<svg><desc><span>" + "<div>" * (n // 2) + "</desc>" * n + "</zzz>" * n
        return prefix + "<script/>HIDDEN</script>"

    mn_counts = []
    for n in (50, 100, 200):
        raw_m = _mk_m1_norm(n)
        mn_counts.append(_trace_lines(lambda s=raw_m: _assert_eq(parse_html5_to_lxml(s) is not None, True)))
    assert mn_counts[1] / mn_counts[0] < 2.6 and mn_counts[2] / mn_counts[1] < 2.6, mn_counts

    for n in (50, 100, 150):
        p_m = b"<svg>" + b"<g>" * n + b"<span>" + b"</desc>" * n + b"</zzz>" * n + b"<meta charset=utf-8>"
        assert len(p_m) <= 4096
        assert _extract_html_meta_charsets(p_m) == ["utf-8"], n


def _assert_eq(got: object, expected: object) -> None:
    assert got == expected, (got, expected)


def test_round83_regressions() -> None:
    """Verify Round 83 fixes (H2, H3, H4, M1, L1) across HTML, charset, and Markdown."""
    import json
    import re
    import sys

    from tls_extract.extractors import _iter_stray_data_uri_spans, strip_data_uri_images
    from tls_extract.extractors.charset import _extract_html_meta_charsets, decode_bytes, parse_html5_to_lxml
    from tls_extract.extractors.html import extract_html

    def _trace_lines(fn: object) -> int:
        hits = 0
        old_trace = sys.gettrace()

        def _tr(_frame: object, event: str, _arg: object) -> object:
            nonlocal hits
            if event == "line":
                hits += 1
            return _tr

        sys.settrace(_tr)
        try:
            fn()  # type: ignore[operator]
        finally:
            sys.settrace(old_trace)
        return hits

    # H2: dropped sibling list marker must not treat 2., empty markers, or Setext --- as para interrupters.
    for src, expected in (
        (
            "para\n-    [b]: data:image/png;base64,AAAA\n  2. ```\n     foo\n     ```",
            "para\n\n2.   ```\n     foo\n     ```",
        ),
        (
            "para\n-    [b]: data:image/png;base64,AAAA\n  2. [doc]: /x\n\n[doc]",
            "para\n\n2.   [doc]: /x\n\n[doc]",
        ),
        (
            "para\n-    [b]: data:image/png;base64,AAAA\n  ---",
            "para\n\n---",
        ),
        (
            "para\n-    [b]: data:image/png;base64,AAAA\n  ---   ",
            "para\n\n---   ",
        ),
        (
            "para\n-    [b]: data:image/png;base64,AAAA\n  - - -",
            "para\n- - -",
        ),
        (
            "para\n-    [b]: data:image/png;base64,AAAA\n  -\n  x",
            "para\n\n-\n  x",
        ),
        (
            "para\n-    [b]: data:image/png;base64,AAAA\n  1.\n  x",
            "para\n\n1.\n  x",
        ),
        (
            "> para\n> -    [b]: data:image/png;base64,AAAA\n>   2. ```\n>      foo\n>      ```",
            "> para\n>\n> 2.   ```\n>      foo\n>      ```",
        ),
        (
            "> para\n> -    [b]: data:image/png;base64,AAAA\n>   ---",
            "> para\n>\n> ---",
        ),
    ):
        once = strip_data_uri_images(src)
        assert once == expected, (src, once, expected)
        assert strip_data_uri_images(once) == once


    # H3: _Html5NamespaceStack element-in-scope end-tags, implied closes, foreign delegation, doctype.
    h3_html = "<math><mtext><div><p>x</div></mtext><script/>VISIBLE</math><p>after</p>"
    h3_doc = extract_html(h3_html, mode="full")
    assert all(tok in h3_doc.content for tok in ("x", "VISIBLE", "after")), h3_doc.content

    h3_bytes = "<math><mtext><div><p>x</div></mtext><script/><meta charset=utf-8></script><meta charset=cp1251><p>café</p>".encode()
    decoded, enc = decode_bytes(h3_bytes, is_html=True)
    assert enc == "utf-8" and "café" in decoded, (enc, decoded)

    for raw, exp_list in (
        (
            b"<div><svg><foreignObject><math><mrow></div><script/><meta charset=utf-8></script><meta charset=cp1251>",
            ["utf-8", "cp1251"],
        ),
        (
            b"<math><mtext><div><p>x<svg><g></div></mtext><script/><meta charset=utf-8></script><meta charset=cp1251>",
            ["utf-8", "cp1251"],
        ),
        (
            b"<!doctype html><math><mtext><p>x<table></p><script/><meta charset=utf-8></script><meta charset=cp1251>",
            ["cp1251"],
        ),
        (
            b"<math><mtext><ul><li><p>a<li>b</ul></mtext><script/><meta charset=utf-8></script><meta charset=cp1251>",
            ["utf-8", "cp1251"],
        ),
        (
            b"<math><mtext><li>a<li>b</li></mtext><script/><meta charset=utf-8></script><meta charset=cp1251>",
            ["utf-8", "cp1251"],
        ),
        (
            b"<math><mtext><h1>a<h2>b</h2></mtext><script/><meta charset=utf-8></script><meta charset=cp1251>",
            ["utf-8", "cp1251"],
        ),
        (
            b"<math><mtext><div><h1>a</h2></div></mtext><script/><meta charset=utf-8></script><meta charset=cp1251>",
            ["utf-8", "cp1251"],
        ),
    ):
        assert _extract_html_meta_charsets(raw) == exp_list, raw

    # Verify HTML5 parser scales linearly on repeated foreign/integration-point close tags.
    ns_counts = []
    for n in (50, 100, 200):
        pfx = "<math><mtext>" + "<div><p>" * (n // 2) + "</div>" * (n // 2) + "<span>" + "</ul>" * n
        raw_h = pfx + "<script/>HIDDEN</script>"
        ns_counts.append(_trace_lines(lambda s=raw_h: _assert_eq(parse_html5_to_lxml(s) is not None, True)))
    assert ns_counts[1] / ns_counts[0] < 2.6 and ns_counts[2] / ns_counts[1] < 2.6, ns_counts

    # H4: _iter_stray_data_uri_spans parity + strictly O(N) scaling (zero regex backtracking).
    ref_re = re.compile(
        r"data:image/[a-zA-Z0-9.+-]+(?:;[^,;\s]+)*;base64,"
        r"[A-Za-z0-9+/=]*"
        r"(?:[ \t]*\r?\n[ \t]*[A-Za-z0-9+/=]{20,})*"
        r"(?:[ \t]*\r?\n[ \t]*[A-Za-z0-9+/=]+=+)?"
        r"",
        re.IGNORECASE | re.ASCII,
    )
    for sample in (
        "x data:image/png;base64,AAAA y",
        "data:image/svg+xml;charset=utf-8;base64,PHN2Zz4=",
        "data:image/png;base64,AAA\r\n" + "A" * 24 + "\r\nBBBB== tail",
        "data:image/png;base64,AAA\n" + "A" * 20 + "\n=BBB",
        "data:image/png;base64,AAA\n====",
        "data:image/png;;base64,AAAA",
        "data:image/png;;data:image/jpeg;base64,BBBB",
        "data:image/;base64,AAAA",
        "data:image/pngdata:image/png;base64,CCCC",
        "data:image/png;a=1;base64,AAAA;base64,BBBB",
        "foo;base64,bar data:image/gif;base64,R0lG",
        "\u0130 data:image/png;base64,AAAA tail",
    ):
        assert list(_iter_stray_data_uri_spans(sample)) == [m.span() for m in ref_re.finditer(sample)], sample

    for adv in (
        "data:image/png;" * 400,
        "data:image/png;" * 400 + ";base64,AAAA",
        "data:image/png;;" * 400 + "data:image/png;base64,AAAA",
    ):
        hits = _trace_lines(lambda s=adv: list(_iter_stray_data_uri_spans(s)))
        assert hits < 500, (len(adv), hits)

    col_counts = []
    for n in (100, 200, 400):
        s_col = "data:image/" + ("a" * 50 + ":") * n + ";base64,AAAA"
        col_counts.append(_trace_lines(lambda s=s_col: list(_iter_stray_data_uri_spans(s))))
    assert col_counts[1] / col_counts[0] < 2.3 and col_counts[2] / col_counts[1] < 2.3, col_counts

    # M1: <plaintext> / <plaintext/> produce no synthetic </plaintext>, </body>, </div>, or &lt;.
    for mode in ("auto", "article", "full"):
        assert extract_html("<plaintext/>literal", mode=mode).content == "literal"
        assert extract_html("<plaintext>literal", mode=mode).content == "literal"
        assert extract_html("<plaintext hidden>SECRET", mode=mode).content == ""
        lit_doc = extract_html("<p>before</p><plaintext><b>lit</b>", mode=mode).content
        assert "before" in lit_doc and "lit" in lit_doc, (mode, lit_doc)
        for bad in ("</plaintext>", "</body>", "</div>", "&lt;"):
            assert bad not in lit_doc, (mode, bad, lit_doc)
        next_payload = json.dumps(
            {
                "props": {
                    "pageProps": {
                        "post": {
                            "title": "T",
                            "body_html": "<p>before</p><plaintext/>literal " + "word " * 15,
                        }
                    }
                }
            }
        )
        frag_html = f'<html><body><div id="__next"></div><script id="__NEXT_DATA__" type="application/json">{next_payload}</script></body></html>'
        frag_doc = extract_html(frag_html, mode=mode)
        if mode != "full":
            assert "literal" in frag_doc.content and "</div>" not in frag_doc.content, (mode, frag_doc.content)
            assert "</plaintext>" not in frag_doc.content and "&lt;" not in frag_doc.content, (mode, frag_doc.content)


def test_round84_regressions() -> None:
    """Verify Round 84 fixes (H1, H2, M1) with deterministic O(N) checks."""
    import re
    import sys
    import time

    from tls_extract.extractors import _iter_stray_data_uri_spans, strip_data_uri_images
    from tls_extract.extractors.charset import _extract_html_meta_charsets, decode_bytes, parse_html5_to_lxml
    from tls_extract.extractors.html import extract_html

    def _trace_lines(fn: object) -> int:
        hits = 0
        old_trace = sys.gettrace()

        def _tr(_frame: object, event: str, _arg: object) -> object:
            nonlocal hits
            if event == "line":
                hits += 1
            return _tr

        sys.settrace(_tr)
        try:
            fn()  # type: ignore[operator]
        finally:
            sys.settrace(old_trace)
        return hits

    # H1: _iter_stray_data_uri_spans parity + strictly O(N) on "data:image/png" * n + ";base64,AAAA".
    ref_re = re.compile(
        r"data:image/[a-zA-Z0-9.+-]+(?:;[^,;\s]+)*;base64,"
        r"[A-Za-z0-9+/=]*"
        r"(?:[ \t]*\r?\n[ \t]*[A-Za-z0-9+/=]{20,})*"
        r"(?:[ \t]*\r?\n[ \t]*[A-Za-z0-9+/=]+=+)?"
        r"",
        re.IGNORECASE | re.ASCII,
    )
    for sample in (
        "data:image/png;base64,AAAA",
        "data:image/bad_data:image/png;base64,AAAA",
        "data:image/data:image/png;base64,AAAA",
        "data:image/;data:image/png;base64,AAAA",
        "data:image/png" * 50 + ";base64,AAAA",
        "x data:image/png;base64,AAAA y",
        "data:image/svg+xml;charset=utf-8;base64,PHN2Zz4=",
        "data:image/png;base64,AAA\r\n" + "A" * 24 + "\r\nBBBB== tail",
        "data:image/png;base64,AAA\n" + "A" * 20 + "\n=BBB",
        "data:image/png;base64,AAA\n====",
        "data:image/png;;base64,AAAA",
        "data:image/png;;data:image/jpeg;base64,BBBB",
        "data:image/;base64,AAAA",
        "data:image/pngdata:image/png;base64,CCCC",
        "data:image/png;a=1;base64,AAAA;base64,BBBB",
        "foo;base64,bar data:image/gif;base64,R0lG",
        "\u0130 data:image/png;base64,AAAA tail",
    ):
        assert list(_iter_stray_data_uri_spans(sample)) == [m.span() for m in ref_re.finditer(sample)], sample

    h1_counts = []
    for n in (1000, 2000, 4000):
        s_h1 = "data:image/png" * n + ";base64,AAAA"
        exp_h1 = [(14 * (n - 1), 14 * n + 12)]
        h1_counts.append(_trace_lines(lambda s=s_h1, e=exp_h1: _assert_eq(list(_iter_stray_data_uri_spans(s)), e)))
    assert h1_counts[1] / h1_counts[0] < 2.3 and h1_counts[2] / h1_counts[1] < 2.3, h1_counts

    for n in (16000, 32000):
        s_wall = "data:image/png" * n + ";base64,AAAA"
        t0 = time.perf_counter()
        assert list(_iter_stray_data_uri_spans(s_wall)) == [(14 * (n - 1), 14 * n + 12)]
        assert time.perf_counter() - t0 < 1.0, n

    # H2: complete HTML5 implied close rules inside MathML/SVG integration points.
    for html_case in (
        "<math><mtext><p>x<li>y</li></mtext><script/>VISIBLE</math><p>after</p>",
        "<math><mtext><p>x<dd>y</dd></mtext><script/>VISIBLE</math><p>after</p>",
        "<math><mtext><p>x<dt>y</dt></mtext><script/>VISIBLE</math><p>after</p>",
        "<math><mtext><button>x<button>y</button></mtext><script/>VISIBLE</math><p>after</p>",
        "<math><mtext><select><option>a<select></mtext><script/>VISIBLE</math><p>after</p>",
        "<math><mtext><select><option>a<input></mtext><script/>VISIBLE</math><p>after</p>",
        "<math><mtext><select><option>a<div>b</select></mtext><script/>VISIBLE</math><p>after</p>",
        "<math><mtext><form>a<form>b</form></mtext><script/>VISIBLE</math><p>after</p>",
        "<math><mtext><table><table></table></mtext><script/>VISIBLE</math><p>after</p>",
        "<math><mtext><head></mtext><script/>VISIBLE</math><p>after</p>",
        "<math><mtext><body></mtext><script/>VISIBLE</math><p>after</p>",
        "<math><mtext><html></mtext><script/>VISIBLE</math><p>after</p>",
    ):
        doc = extract_html(html_case, mode="full")
        assert "VISIBLE" in doc.content and "after" in doc.content, (html_case, doc.content)
        raw_b = html_case.replace("VISIBLE", "<meta charset=utf-8></script><meta charset=cp1251><p>café</p>").encode("utf-8")
        assert _extract_html_meta_charsets(raw_b) == ["utf-8", "cp1251"], html_case
        decoded, enc = decode_bytes(raw_b, is_html=True)
        assert enc == "utf-8" and "café" in decoded, (html_case, enc)
    # Customizable <select> (WHATWG PR #10557 / html5ever): <textarea> stays inside <select>, so </mtext> is ignored.
    ta_case = "<math><mtext><select><option>a<textarea>x</textarea></mtext><script/>VISIBLE</math><p>after</p>"
    assert extract_html(ta_case, mode="full").content == "ax"
    ta_raw = ta_case.replace("VISIBLE", "<meta charset=utf-8></script><meta charset=cp1251><p>café</p>").encode("utf-8")
    assert _extract_html_meta_charsets(ta_raw) == ["cp1251"]

    # Linear scaling check for H2 implied closes via parse_html5_to_lxml.
    h2_counts = []
    for n in (50, 100, 200):
        pfx = "<math><mtext><select>" + "<option>a<div>" * n + "</select></mtext>"
        raw_h = pfx + "<script/>VISIBLE</math>"
        h2_counts.append(_trace_lines(lambda s=raw_h: _assert_eq(parse_html5_to_lxml(s) is not None, True)))
    assert h2_counts[1] / h2_counts[0] < 2.6 and h2_counts[2] / h2_counts[1] < 2.6, h2_counts

    # M1: continuation lines of pulled-up indented_code are dedented by shrink_dir.
    for src, expected in (
        (
            "para\n-    [b]: data:image/png;base64,AAAA\n  2.     x = 1\n         y = 2",
            "para\n\n2.     x = 1\n       y = 2",
        ),
        (
            "-    [a]: data:image/png;base64,AAAA\n       2.     x = 1\n              y = 2",
            "-    2.     x = 1\n            y = 2",
        ),
        (
            "> para\n> -    [b]: data:image/png;base64,AAAA\n>   2.     x = 1\n>          y = 2",
            "> para\n>\n> 2.     x = 1\n>        y = 2",
        ),
        (
            "para\n-    [b]: data:image/png;base64,AAAA\n  2.     x = 1\n\n         y = 2",
            "para\n\n2.     x = 1\n\n       y = 2",
        ),
        (
            "para\n-    [b]: data:image/png;base64,AAAA\n  2.     x = 1\n         y = 2\n\nout",
            "para\n\n2.     x = 1\n       y = 2\n\nout",
        ),
    ):
        once = strip_data_uri_images(src)
        assert once == expected, (src, once, expected)
        assert strip_data_uri_images(once) == once


def test_round85_regressions() -> None:
    """Verify Round 85 fixes (H1, H3, M1) under html5lib and clean_markdown_text."""
    import ast
    import json
    import sys

    from tls_extract.extractors import clean_markdown_text
    from tls_extract.extractors.charset import decode_bytes, parse_html5_to_lxml
    from tls_extract.extractors.html import extract_html

    def _root_hidden_flags(raw_html: str) -> tuple[bool, bool]:
        root = parse_html5_to_lxml(raw_html)
        assert root is not None
        body = root.find("body")
        return (root.get("hidden") is not None, body is not None and body.get("hidden") is not None)

    def _trace_lines(fn: object) -> int:
        hits = 0
        old_trace = sys.gettrace()

        def _tr(_frame: object, event: str, _arg: object) -> object:
            nonlocal hits
            if event == "line":
                hits += 1
            return _tr

        sys.settrace(_tr)
        try:
            fn()  # type: ignore[operator]
        finally:
            sys.settrace(old_trace)
        return hits

    # H1: parse_html5_to_lxml() catches root <html>/<body> hidden per HTML5.
    for hidden_html, exp_title in (
        ("<!doctype html><html><noscript></noscript><body hidden><h1>HIDDEN</h1><p>HIDDEN</p></body></html>", ""),
        ("<!doctype html><html><head><title>Real</title></head><noscript></noscript><body hidden><h1>H</h1></body></html>", "Real"),
        ("<!doctype html><html><template>x</template><body hidden><p>HIDDEN</p></body></html>", ""),
    ):
        assert _root_hidden_flags(hidden_html) == (False, True), hidden_html
        for mode in ("auto", "article", "full"):
            doc = extract_html(hidden_html, mode=mode)
            assert doc.content == "" and doc.title == exp_title, (hidden_html, mode, doc)
        raw_doc = extract_html(hidden_html, mode="raw")
        assert raw_doc.title == exp_title, (hidden_html, raw_doc)

    for vis_html, exp_token in (
        ("<!doctype html><html><template><body hidden></template><body>VISIBLE</body></html>", "VISIBLE"),
        ("<!doctype html><html><noscript><body hidden></noscript><body>VISIBLE</body></html>", "VISIBLE"),
        ("<!doctype html><html><body><p>before</p><plaintext><body hidden>LITERAL", "LITERAL"),
    ):
        assert _root_hidden_flags(vis_html) == (False, False), vis_html
        for mode in ("auto", "article", "full"):
            doc = extract_html(vis_html, mode=mode)
            assert exp_token in doc.content, (vis_html, mode, doc.content)

    # Customizable <select> (WHATWG PR #10557 / Servo html5ever): <body hidden> merges onto document <body>.
    assert _root_hidden_flags("<!doctype html><html><select><body hidden></select><body>VISIBLE</body></html>") == (
        False,
        True,
    )
    assert _root_hidden_flags("<svg><desc><body hidden></desc></svg><body>VISIBLE</body>") == (False, True)
    assert _root_hidden_flags("<math><mtext><body hidden></mtext></math><body>VISIBLE</body>") == (False, True)
    assert _root_hidden_flags("<select><html hidden></select><body>VISIBLE</body>") == (True, False)

    # __NEXT_DATA__ doc rescue honors HTML5 root hidden detection.
    next_payload = json.dumps(
        {
            "props": {
                "pageProps": {
                    "post": {
                        "title": "HiddenDoc",
                        "body_html": "<!doctype html><html><noscript></noscript><body hidden><p>SECRET " + "word " * 20 + "</p></body></html>",
                    }
                }
            }
        }
    )
    spa_html = f'<html><body><div id="__next"></div><script id="__NEXT_DATA__" type="application/json">{next_payload}</script></body></html>'
    spa_doc = extract_html(spa_html, mode="auto")
    assert "SECRET" not in spa_doc.content, spa_doc.content

    # H3: table-child, frame, image, and implied table closes inside MathML/SVG integration points.
    for tag in ("td", "tr", "caption", "thead", "tbody", "tfoot", "th", "colgroup", "col", "frame", "image"):
        h = f"<math><mtext><{tag}>a</mtext><script/>VISIBLE</math><p>after</p>"
        doc = extract_html(h, mode="full")
        assert "VISIBLE" in doc.content and "after" in doc.content, (tag, doc.content)
        raw_b = h.replace("VISIBLE", "<meta charset=utf-8></script><meta charset=cp1251><p>café</p>").encode("utf-8")
        decoded, enc = decode_bytes(raw_b, is_html=True)
        assert enc == "utf-8" and "café" in decoded, (tag, enc)
    # <command> was dropped from HTML5 void elements in 2013 (non-void under markupever/html5ever).
    assert extract_html("<math><mtext><command>a</mtext><script/>VISIBLE</math><p>after</p>", mode="full").content == "a"

    for tbl_case in (
        "<math><mtext><table><tr><td>a<td>b</td></tr></table></mtext><script/>VISIBLE</math>",
        "<math><mtext><table><tr><td>a<tr><td>b</td></tr></table></mtext><script/>VISIBLE</math>",
        "<math><mtext><table><tbody><tr><td>a<tfoot><tr><td>b</tfoot></table></mtext><script/>VISIBLE</math>",
        "<math><mtext><table><caption>a<caption>b</caption></table></mtext><script/>VISIBLE</math>",
    ):
        assert "VISIBLE" in extract_html(tbl_case, mode="full").content, tbl_case

    # Linear scaling check for H3 table children via parse_html5_to_lxml.
    h3_counts = []
    for n in (50, 100, 200):
        s_h3 = "<math><mtext>" + "<td><tr><caption>" * n + "</mtext><script/>VISIBLE</math>"
        h3_counts.append(_trace_lines(lambda s=s_h3: _assert_eq(parse_html5_to_lxml(s) is not None, True)))
    assert h3_counts[1] / h3_counts[0] < 2.6 and h3_counts[2] / h3_counts[1] < 2.6, h3_counts

    # M1: clean_markdown_text() preserves indented_code trailing spaces & internal blank lines.
    m1_src = 'para\n-    [b]: data:image/png;base64,AAAA\n  2.     s = """a   \n\n\n         b"""'
    m1_out = clean_markdown_text(m1_src, preserve_leading_indent=True)
    assert m1_out == 'para\n\n2.     s = """a   \n\n\n       b"""', repr(m1_out)
    code_snippet = 's = """a   \n\n\n       b"""'
    assert m1_out.endswith(code_snippet)
    mod = ast.parse(code_snippet, "<m1>", "exec")
    assert len(mod.body) == 1 and isinstance(mod.body[0], ast.Assign)
    assert ast.literal_eval(mod.body[0].value) == "a   \n\n\n       b"

    assert clean_markdown_text('>     s = """a   \n>\n>\n>     b"""', preserve_leading_indent=True) == (
        '>     s = """a   \n>\n>\n>     b"""'
    )
    assert clean_markdown_text('    s = """a   \n        \n\n    b"""', preserve_leading_indent=True) == (
        '    s = """a   \n        \n\n    b"""'
    )
    assert clean_markdown_text("1.     a\n\n\n2.     b", preserve_leading_indent=True) == "1.     a\n\n2.     b"


def test_round86_regressions() -> None:
    """Verify Round 86 behavioral regressions under real html5lib HTML5 parsing."""
    from tls_extract.extractors.charset import parse_html5_to_lxml
    from tls_extract.extractors.html import extract_html

    def _root_hidden_flags(raw_html: str) -> tuple[bool, bool]:
        root = parse_html5_to_lxml(raw_html)
        assert root is not None
        body = root.find("body")
        return (root.get("hidden") is not None, body is not None and body.get("hidden") is not None)

    for h_in, exp_roots in (
        ("<table><tr><td><select></table><body hidden><p>HIDDEN</p></body>", (False, True)),
        ("<table><tr><td><select></td><body hidden><p>HIDDEN</p></body>", (False, True)),
        ("<table><tr><td><select></tr><body hidden><p>HIDDEN</p></body>", (False, True)),
        ("<table><tr><td><select><td><body hidden><p>HIDDEN</p></body>", (False, True)),
        ("<table><tr><td><select></tbody><body hidden><p>HIDDEN</p></body>", (False, True)),
        # Customizable <select> (WHATWG PR #10557 / Servo html5ever).
        ("<table><select></tbody><body hidden><p>HIDDEN</p></body>", (False, True)),
        ("<table><tr><td><select><colgroup><body hidden><p>HIDDEN</p></body>", (False, True)),
        ("<table><tr><td><select></colgroup><body hidden><p>HIDDEN</p></body>", (False, True)),
        ("<select></html><body hidden><p>HIDDEN</p></body>", (False, True)),
        ("<select><svg><html hidden></svg></select><p>HIDDEN</p>", (False, False)),
        ("<select><math><html hidden></math></select><p>HIDDEN</p>", (False, False)),
        ("<select><plaintext></select><body hidden><p>HIDDEN</p></body>", (False, False)),
        ("<select><style></select><body hidden><p>HIDDEN</p></body>", (False, False)),
        ("<select><noscript></select><body hidden><p>HIDDEN</p></body>", (False, False)),
        ("<select><script></select></script><body hidden><p>HIDDEN</p></body>", (False, True)),
        ("<select><html hidden></select><p>HIDDEN</p>", (True, False)),
        ("<!doctype html><html><body><p><select><hr><body hidden><p>VISIBLE</p></body></html>", (False, True)),
        ("<frameset><body hidden>", (False, False)),
        ("<body><p>x</p><frameset><body hidden>", (False, True)),
        ("<frameset><html hidden>", (True, False)),
    ):
        assert _root_hidden_flags(h_in) == exp_roots, h_in
        if any(exp_roots):
            for mode in ("auto", "article", "full"):
                doc = extract_html(h_in, mode=mode)
                assert "HIDDEN" not in doc.content, (h_in, mode, doc.content)
            raw_doc = extract_html(h_in, mode="raw")
            assert raw_doc.title == "", (h_in, raw_doc.title)
    for foreign_sel in (
        "<select><svg><html hidden></svg></select><p>HIDDEN</p>",
        "<select><math><html hidden></math></select><p>HIDDEN</p>",
    ):
        assert extract_html(foreign_sel, mode="full").content == "HIDDEN", foreign_sel

    for tag in ("article", "section", "main", "aside", "details", "figure", "dialog", "search"):
        h_p = f"<p hidden>old<{tag}><h1>News</h1><p>VISIBLE</p></{tag}>"
        for mode in ("auto", "article", "full"):
            doc = extract_html(h_p, mode=mode)
            assert "old" not in doc.content, (tag, mode, doc.content)
            if tag != "aside":
                assert "VISIBLE" in doc.content, (tag, mode, doc.content)
        raw_doc = extract_html(h_p, mode="raw")
        assert "old" in raw_doc.content and "VISIBLE" in raw_doc.content

    for h_p, must_have, must_not in (
        ("<p hidden>old<plaintext>VISIBLE", ("VISIBLE",), ("old",)),
        ("<p hidden>old<article/><h1>News</h1><p>VISIBLE</p></article>", ("News", "VISIBLE"), ("old",)),
        ("<p hidden>old<span><div>VISIBLE</div></span>", ("VISIBLE",), ("old",)),
        ("<!doctype html><p hidden>old<span><table><tr><td>VISIBLE</td></tr></table></span>", ("VISIBLE",), ("old",)),
        ("<p hidden>old<button><article>IN_BTN</article></button><p>VISIBLE</p>", ("VISIBLE",), ("old", "IN_BTN")),
    ):
        for mode in ("auto", "article", "full"):
            doc = extract_html(h_p, mode=mode)
            for tok in must_have:
                assert tok in doc.content, (h_p, mode, tok, doc.content)
            for tok in must_not:
                assert tok not in doc.content, (h_p, mode, tok, doc.content)
        assert "VISIBLE" in extract_html(h_p, mode="raw").content

    for h_m1 in (
        '<image hidden src="x">VISIBLE<p>after</p>',
        "<bgsound hidden>VISIBLE<p>after</p>",
    ):
        for mode in ("auto", "article", "full"):
            doc = extract_html(h_m1, mode=mode)
            assert "VISIBLE" in doc.content and "after" in doc.content, (h_m1, mode, doc.content)
        assert "VISIBLE" in extract_html(h_m1, mode="raw").content
    svg_tree = parse_html5_to_lxml('<svg><image href="x.png"/></svg><p>VISIBLE</p>')
    assert svg_tree is not None and svg_tree.find(".//svg/image") is not None


def test_round87_regressions() -> None:
    """Verify Round 87 behavioral regressions under real html5lib HTML5 parsing."""
    from tls_extract.extractors.charset import parse_html5_to_lxml
    from tls_extract.extractors.html import extract_html

    def _root_hidden_flags(raw_html: str) -> tuple[bool, bool]:
        root = parse_html5_to_lxml(raw_html)
        assert root is not None
        body = root.find("body")
        return (root.get("hidden") is not None, body is not None and body.get("hidden") is not None)

    for h_hid in (
        "<!doctype html><html><head></head>Story<frameset></frameset><body hidden><p>Chapter</p>",
        "<!doctype html><html><head></head>\u00a0<frameset></frameset><body hidden><p>Chapter</p>",
        "<!doctype html><html><head></head>&nbsp;<frameset></frameset><body hidden><p>Chapter</p>",
        "<!doctype html><html><head></head>&amp;<frameset></frameset><body hidden><p>Chapter</p>",
        "<!doctype html><html><head></head>< 5 <frameset></frameset><body hidden><p>Chapter</p>",
        "<!doctype html><html><head>Story</head><frameset></frameset><body hidden><p>Chapter</p>",
    ):
        assert _root_hidden_flags(h_hid) == (False, True), h_hid
        for mode in ("auto", "article", "full"):
            doc = extract_html(h_hid, mode=mode)
            assert doc.content == "" and doc.title == "", (h_hid, mode, doc)
        assert extract_html(h_hid, mode="raw").title == "", h_hid

    for h_vis in (
        "<!doctype html><html><head></head> \t\r\n\f<frameset></frameset><body hidden><p>Chapter</p>",
        "<!doctype html><html><head></head>&#32;&#x20;&#9;&#10;<frameset></frameset><body hidden><p>Chapter</p>",
        (
            "<!doctype html><html><head></head><!-- c --><?foo?><title>T</title><style></style>"
            "<script></script><template>y</template>"
            "<frameset></frameset><body hidden><p>Chapter</p>"
        ),
    ):
        assert _root_hidden_flags(h_vis) == (False, False), h_vis
        assert extract_html(h_vis, mode="full").extraction_method == "markdownify", h_vis

    # Customizable <select> (WHATWG PR #10557 / Servo html5ever).
    for kept_tag in ("p hidden", "select", "noscript", "xmp", "title", "plaintext"):
        h_sel = f"<!doctype html><body><select><{kept_tag}></select><p>NEWS</p>"
        for mode in ("auto", "article", "full", "raw"):
            assert "NEWS" in extract_html(h_sel, mode=mode).content, (kept_tag, mode)
    for rawtext_dropped_tag in ("style", "iframe", "noembed", "noframes"):
        h_sel = f"<!doctype html><body><select><{rawtext_dropped_tag}></select><p>NEWS</p>"
        for mode in ("auto", "article", "full"):
            assert extract_html(h_sel, mode=mode).content == "", (rawtext_dropped_tag, mode)
        assert "NEWS" in extract_html(h_sel, mode="raw").content, rawtext_dropped_tag

    h_sel_html = "<select><svg><html hidden></svg></select><p>HIDDEN</p>"
    assert _root_hidden_flags(h_sel_html) == (False, False)
    assert extract_html(h_sel_html, mode="full").content == "HIDDEN"

    h_sel_div = "<div hidden><select></div><p>HIDDEN</p></select><p>STILL_HIDDEN</p>"
    for mode in ("auto", "article", "full"):
        content = extract_html(h_sel_div, mode=mode).content
        assert "HIDDEN" not in content and "STILL_HIDDEN" not in content, (mode, content)

    for h_q in (
        (
            "<html><body><p hidden>old<table><tr><td>Table text</td></tr></table>after table</p>"
            "<article>NEWS</article></body></html>"
        ),
        (
            "<html><body><p hidden>old<table><tr><td>Table text</td></tr></table>after table"
            "<article>NEWS</article></body></html>"
        ),
        (
            "<html><body><p hidden>old<table><tr><td>Table text</td></tr></table>after table"
            "<p>NEWS</p></body></html>"
        ),
        (
            "<html><body><p hidden>old<table><tr><td>Table text</td></tr></table>after table"
            "<div>NEWS</div></body></html>"
        ),
        (
            "<html><body><div><p hidden>old<table><tr><td>Table text</td></tr></table>after table</div>"
            "<article>NEWS</article></body></html>"
        ),
        (
            "<html><body><p hidden>old<span><table><tr><td>Table text</td></tr></table></span>after table</p>"
            "<article>NEWS</article></body></html>"
        ),
        (
            '<html><body><p aria-hidden="true">old<table><tr><td>Table text</td></tr></table>after table</p>'
            "<article>NEWS</article></body></html>"
        ),
    ):
        for mode in ("auto", "article", "full"):
            content = extract_html(h_q, mode=mode).content
            assert "NEWS" in content, (h_q, mode, content)
            for forbidden in ("Table text", "after table", "old"):
                assert forbidden not in content, (h_q, mode, forbidden, content)

    h_std = (
        "<!doctype html><html><body><p hidden>old<table><tr><td>Table text</td></tr></table>"
        "after table</p><article>NEWS</article></body></html>"
    )
    for mode in ("auto", "article", "full"):
        content = extract_html(h_std, mode=mode).content
        for expected in ("Table text", "after table", "NEWS"):
            assert expected in content, (mode, expected, content)
        assert "old" not in content, (mode, content)

    h_q_vis = "<p>intro<table><tr><td>Cell</td></tr></table>after</p>"
    for mode in ("auto", "article", "full"):
        content = extract_html(h_q_vis, mode=mode).content
        for expected in ("intro", "Cell", "after"):
            assert expected in content, (mode, expected, content)

    for h_quirks_dt in (
        "<p hidden>old<!doctype html><table><tr><td>Table text</td></tr></table>after</p><article>NEWS</article>",
        "Story<!doctype html><p hidden>old<table><tr><td>Table text</td></tr></table>after</p><article>NEWS</article>",
        (
            '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">'
            "<html><body><p hidden>old<table><tr><td>Table text</td></tr></table>after</p><article>NEWS</article></body></html>"
        ),
        "<!doctype><p hidden>old<table><tr><td>Table text</td></tr></table>after</p><article>NEWS</article>",
        "<!doctype foo><p hidden>old<table><tr><td>Table text</td></tr></table>after</p><article>NEWS</article>",
    ):
        content = extract_html(h_quirks_dt, mode="full").content
        assert "Table text" not in content and "NEWS" in content, (h_quirks_dt, content)

    h_cmt_dt = (
        "<!-- c --> \t\n<!doctype html><p hidden>old<table><tr><td>Table text</td></tr></table>"
        "after</p><article>NEWS</article>"
    )
    assert "Table text" in extract_html(h_cmt_dt, mode="full").content

    h_img_data = '<p>Before <image src="data:image/png;base64,AAAA" alt="Chart"> after.</p>'
    for mode in ("auto", "full"):
        assert extract_html(h_img_data, mode=mode).content == "Before [IMAGE: Chart] after.", mode
    assert extract_html(h_img_data, mode="article").content == "Before after."

    h_img_rel = '<p>Before <image src="chart.png" alt="Chart"> after.</p>'
    for mode in ("auto", "full"):
        doc = extract_html(h_img_rel, url="https://example.com/post", mode=mode)
        assert "![Chart](https://example.com/chart.png)" in doc.content, (mode, doc.content)

    h_img_hid = '<image hidden src="x">VISIBLE<p>after</p>'
    for mode in ("auto", "article", "full"):
        doc = extract_html(h_img_hid, mode=mode)
        assert "VISIBLE" in doc.content and "after" in doc.content, (mode, doc.content)

    svg_tree = parse_html5_to_lxml('<svg><image href="x.png" /></svg>')
    assert svg_tree is not None and svg_tree.find(".//svg/image") is not None


def test_round88_regressions() -> None:
    """Verify Round 88 behavioral regressions under html5lib and ada_url."""
    from tls_extract.extractors import resolve_url_whatwg
    from tls_extract.extractors.html import extract_html

    for h_sel in (
        "<select hidden><input><p>NEWS</p>",
        "<table><tr><td><select hidden><td>NEWS</td></tr></table>",
    ):
        for mode in ("auto", "article", "full"):
            assert "NEWS" in extract_html(h_sel, mode=mode).content, (h_sel, mode)
    # Customizable <select> (WHATWG PR #10557 / html5ever): <textarea> and <keygen> stay inside <select hidden>.
    for h_sel_in in (
        "<select hidden><textarea>x</textarea><p>NEWS</p>",
        "<select hidden><keygen><p>NEWS</p>",
    ):
        for mode in ("auto", "article", "full"):
            assert extract_html(h_sel_in, mode=mode).content == "", (h_sel_in, mode)

    h_tok = "<select><option>1 <<b>style> 9</option></select><p>NEWS</p>"
    for mode in ("auto", "article", "full"):
        content = extract_html(h_tok, mode=mode).content
        assert "NEWS" in content and "style>" in content and "1 " in content and " 9" in content, (mode, content)

    # Customizable <select> (WHATWG PR #10557 / html5ever): <b> is a real element inside <option>.
    h_ent = "<select><option>Price: &#36<b>5; today</option></select>"
    for mode in ("auto", "article", "full"):
        content = extract_html(h_ent, mode=mode).content
        assert "Price: $" in content and "5; today" in content and "\u016d" not in content, (mode, content)
        if mode in ("auto", "full"):
            assert content == "Price: $**5; today**", (mode, content)

    h_end = "<select><option>1 <</b>style> 9</option></select><p>NEWS</p>"
    for mode in ("auto", "article", "full"):
        assert "NEWS" in extract_html(h_end, mode=mode).content, mode

    h_stray_div = "<p hidden>A<table><tr><td>B</td></tr></table></div>C</p><p>NEWS</p>"
    for mode in ("auto", "article", "full"):
        assert extract_html(h_stray_div, mode=mode).content == "NEWS", mode

    h_coll = "<p hidden>x-tls-qp<table><tr><td>B</td></tr></table></x-tls-qp>C</p><p>NEWS</p>"
    for mode in ("auto", "article", "full"):
        assert extract_html(h_coll, mode=mode).content == "NEWS", mode

    h_vis_qp = "<p>A<table><tr><td>B</td></tr></table></div>C</p>"
    for mode in ("auto", "article", "full"):
        content = extract_html(h_vis_qp, mode=mode).content
        for expected in ("A", "B", "C"):
            assert expected in content, (mode, expected, content)

    for mode in ("auto", "article", "full"):
        assert extract_html("<article>Alpha\fBeta</article>", mode=mode).content == "Alpha Beta", mode
    for mode in ("auto", "full"):
        assert extract_html("<p><strong>A\fB</strong></p>", mode=mode).content == "**A B**", mode
    assert extract_html("<p>A&#12;B C&#1;D</p>", mode="full").content == "A B CD"
    assert extract_html('<p><img alt="A&#1;B" src="data:image/png;base64,AAAA"></p>', mode="full").content == (
        "[IMAGE: AB]"
    )

    for dt_quirks in (
        '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">',
        '<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">',
        '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">',
        '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Frameset//EN">',
        '<!DOCTYPE HTML SYSTEM "http://www.ibm.com/data/dtd/v11/ibmxhtml1-transitional.dtd">',
        '<!DOCTYPE HTML PUBLIC "-//W3O//DTD W3 HTML Strict 3.0//EN//">',
        '<!DOCTYPE HTML PUBLIC "-/W3C/DTD HTML 4.0 Transitional/EN">',
        '<!DOCTYPE HTML PUBLIC "html">',
    ):
        h_dt = f"{dt_quirks}<p hidden>old<table><tr><td>B</td></tr></table></p><p>NEWS</p>"
        assert extract_html(h_dt, mode="full").content == "NEWS", dt_quirks

    for dt_std in (
        "<!doctype html>",
        '<!DOCTYPE HTML SYSTEM "about:legacy-compat">',
        '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN" "http://www.w3.org/TR/html4/loose.dtd">',
    ):
        h_dt = f"{dt_std}<p hidden>old<table><tr><td>B</td></tr></table></p><p>NEWS</p>"
        assert "B" in extract_html(h_dt, mode="full").content, dt_std

    doc_url = "https://example.org/news/today"
    for h_base, exp_link, exp_img in (
        (
            (
                '<head><base href="/assets/"></head><body><p><a href="item">Info</a> '
                '<image alt="Map" src="map.png"></p></body>'
            ),
            "[Info](https://example.org/assets/item)",
            "![Map](https://example.org/assets/map.png)",
        ),
        (
            (
                '<head><base href="subdir/"></head><body><p><a href="item">Info</a> '
                '<img alt="Map" src="map.png"></p></body>'
            ),
            "[Info](https://example.org/news/subdir/item)",
            "![Map](https://example.org/news/subdir/map.png)",
        ),
        (
            (
                '<head><base target="_blank"><base href="/assets/"></head><body><p><a href="item">Info</a> '
                '<img alt="Map" src="map.png"></p></body>'
            ),
            "[Info](https://example.org/assets/item)",
            "![Map](https://example.org/assets/map.png)",
        ),
        (
            (
                '<head><base href="/first/"><base href="/second/"></head><body><p><a href="item">Info</a> '
                '<img alt="Map" src="map.png"></p></body>'
            ),
            "[Info](https://example.org/first/item)",
            "![Map](https://example.org/first/map.png)",
        ),
        (
            (
                '<head><template><base href="/bad/"></template></head><body><p><a href="item">Info</a> '
                '<img alt="Map" src="map.png"></p></body>'
            ),
            "[Info](https://example.org/news/item)",
            "![Map](https://example.org/news/map.png)",
        ),
        (
            (
                '<head><base href="javascript:alert(1)"><base href="/second/"></head><body><p><a href="item">Info</a> '
                '<img alt="Map" src="map.png"></p></body>'
            ),
            "[Info](https://example.org/news/item)",
            "![Map](https://example.org/news/map.png)",
        ),
    ):
        for mode in ("auto", "article", "full"):
            doc = extract_html(h_base, url=doc_url, mode=mode)
            assert exp_link in doc.content, (h_base, mode, doc.content)
            if mode != "article":
                assert exp_img in doc.content, (h_base, mode, doc.content)

    h_ns_stray_div = (
        "<noscript><p hidden>A<table><tr><td>B</td></tr></table></div>C</p><p>NEWS</p></noscript>"
    )
    for mode in ("auto", "article", "full"):
        assert extract_html(h_ns_stray_div, mode=mode).content == "NEWS", mode

    h_next_stray = (
        '<html><head><script id="__NEXT_DATA__" type="application/json">'
        '{"props":{"pageProps":{"article":{"title":"Story","content":'
        '"<p hidden>A<table><tr><td>B</td></tr></table></div>C</p>'
        "<p>NEWS " + ("visible prose " * 18) + '</p>"'
        "}}}}</script></head><body></body></html>"
    )
    doc_next = extract_html(h_next_stray, mode="auto")
    assert "NEWS visible prose" in doc_next.content
    for forbidden in ("A", "B", "C"):
        assert f" {forbidden} " not in f" {doc_next.content} ", (forbidden, doc_next.content)

    for h_init_quirks in (
        "<<!DOCTYPE html><p hidden>A<table><tr><td>B</td></tr></table>C</p><p>NEWS</p>",
        (
            '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN"><!DOCTYPE html>'
            "<p hidden>A<table><tr><td>B</td></tr></table>C</p><p>NEWS</p>"
        ),
        "<!DOCTYPE foo><!DOCTYPE html><p hidden>A<table><tr><td>B</td></tr></table>C</p><p>NEWS</p>",
    ):
        for mode in ("auto", "article", "full"):
            content = extract_html(h_init_quirks, mode=mode).content
            assert "NEWS" in content and "B" not in content and "C" not in content, (
                h_init_quirks,
                mode,
                content,
            )

    h_pi_std = '<?xml version="1.0"?><!DOCTYPE html><p hidden>A<table><tr><td>B</td></tr></table>C</p><p>NEWS</p>'
    assert "B" in extract_html(h_pi_std, mode="full").content
    assert resolve_url_whatwg("", "https://example.org/news/today#top", allow_empty=True) == "https://example.org/news/today"
    assert resolve_url_whatwg("", "https://example.org/news/today?a=1#top", allow_empty=True) == "https://example.org/news/today?a=1"
    assert resolve_url_whatwg("?", "https://example.org/news/today?a=1#top") == "https://example.org/news/today?"
    assert resolve_url_whatwg("#", "https://example.org/news/today?a=1#top", resolve_fragments=True) == "https://example.org/news/today?a=1#"


def test_round89_regressions() -> None:
    """Verify Round 89 behavioral regressions under html5lib 1.1 and ada_url."""
    from tls_extract.extractors import resolve_url_whatwg
    from tls_extract.extractors.html import extract_html

    h_optgrp = '<select><optgroup hidden label="A"><option>NO<optgroup label="B"><option>YES</select>'
    for mode in ("auto", "article", "full"):
        content = extract_html(h_optgrp, mode=mode).content
        assert "YES" in content and "NO" not in content, (mode, content)

    h_opt = "<select><option hidden>NO<option>YES</select>"
    for mode in ("auto", "article", "full"):
        content = extract_html(h_opt, mode=mode).content
        assert "YES" in content and "NO" not in content, (mode, content)

    # HTML5 <hr> closes <optgroup> inside <select> under markupever (html5ever).
    h_opt_hr = '<select><optgroup hidden label="A"><option>NO<hr><option>YES</select>'
    for mode in ("auto", "article", "full"):
        content = extract_html(h_opt_hr, mode=mode).content
        assert "YES" in content and "NO" not in content, (mode, content)

    h_mis_opt = "<select><optgroup hidden><option>NO</optgroup><p>STILL_OPT_CLOSED</p></select>"
    assert "NO" not in extract_html(h_mis_opt, mode="full").content

    h_end_sel = "<table><tr><td><select hidden>NO</tbody><tbody><tr><td>YES</table><p>OK</p>"
    for mode in ("auto", "article", "full"):
        content = extract_html(h_end_sel, mode=mode).content
        assert "YES" in content and "OK" in content and "NO" not in content, (mode, content)

    h_nul_qp = "<p hidden>A<table></table></x-tls-\x00qp>B</p>C"
    for mode in ("auto", "article", "full"):
        assert extract_html(h_nul_qp, mode=mode).content == "C", mode

    h_user_qp = "<p>un<x-tls-qp-test>break</x-tls-qp-test>able</p>"
    assert extract_html(h_user_qp, mode="full").content == "unbreakable"

    for h_prem in (
        "<p hidden>A<table></table></body>B</p>C",
        "<p hidden>A<table></table></html>B</p>C",
        "<div hidden>A</body>B</div>C",
        "<div hidden>A</html>B</div>C",
    ):
        for mode in ("auto", "article", "full"):
            assert extract_html(h_prem, mode=mode).content == "C", (h_prem, mode)

    for mode in ("auto", "article", "full"):
        assert extract_html("<p hidden>A&#12;B&#65535;</p><p>NEWS</p>", mode=mode).content == "NEWS", mode
        assert extract_html("<p>A&#65535;<span hidden>B</span>C</p>", mode=mode).content == "AC", mode
        assert extract_html("<p>A&#65534;B</p>", mode=mode).content == "AB", mode
    for mode in ("auto", "full"):
        assert (
            extract_html('<p><a href="item" title="A&#12;B">Go</a></p>', url="https://example.org/p", mode=mode).content
            == '[Go](https://example.org/item "A B")'
        ), mode

    doc_url = "https://example.org/news/today"
    h_m3 = '<base href="#top"><p><a href="item">Info</a> <img src="map.png" alt="Map"></p>'
    for mode in ("auto", "article", "full"):
        content = extract_html(h_m3, url=doc_url, mode=mode).content
        assert "[Info](https://example.org/news/item)" in content, (mode, content)
        if mode != "article":
            assert "![Map](https://example.org/news/map.png)" in content, (mode, content)

    h_m4_ext = '<base href="https://cdn.example/docs/"><p><a href="#more">More</a></p>'
    for mode in ("auto", "article", "full"):
        assert extract_html(h_m4_ext, url=doc_url, mode=mode).content == "[More](https://cdn.example/docs/#more)", mode

    h_m4_same = '<p><a href="#more">More</a></p>'
    for mode in ("auto", "article", "full"):
        assert extract_html(h_m4_same, url=doc_url, mode=mode).content == "[More](#more)", mode

    h_m5 = '<base href="/x//y/"><p><a href="item">Info</a></p>'
    for mode in ("auto", "article", "full"):
        assert extract_html(h_m5, url=doc_url, mode=mode).content == "[Info](https://example.org/x//y/item)", mode

    assert resolve_url_whatwg("", "https://example.org/news/today#top", allow_empty=True) == "https://example.org/news/today"
    assert resolve_url_whatwg("", "https://example.org/news/today?a=1#top", allow_empty=True) == "https://example.org/news/today?a=1"
    assert resolve_url_whatwg("?", "https://example.org/news/today?a=1#top") == "https://example.org/news/today?"
    assert resolve_url_whatwg("#", "https://example.org/news/today?a=1#top", resolve_fragments=True) == "https://example.org/news/today?a=1#"

    for ws_ent in ("&#32;", "&#9;", "&#10;", "&#12;", "&#13;", "&#x20;", "&Tab;", "&NewLine;"):
        h_ws = f"{ws_ent}<!DOCTYPE html><p hidden>NO<table><tr><td>YES</td></tr></table>TAIL</p><p>OK</p>"
        content = extract_html(h_ws, mode="full").content
        assert "YES" in content and "TAIL" in content and "OK" in content and "NO" not in content, (ws_ent, content)

    for nw_ent in ("&nbsp;", "&#160;"):
        h_nw = f"{nw_ent}<!DOCTYPE html><p hidden>NO<table><tr><td>YES</td></tr></table>TAIL</p><p>OK</p>"
        assert extract_html(h_nw, mode="full").content == "OK", nw_ent

    # Customizable <select> (WHATWG PR #10557 / html5ever): <x-é hidden> is a real hidden element.
    h_m7 = "<select><option>foo<x-\u00e9 hidden>bar</x-\u00e9>baz</select>"
    for mode in ("auto", "article", "full"):
        assert extract_html(h_m7, mode=mode).content == "foobaz", mode


def test_round90_regressions() -> None:
    """Verify Round 90 markupever (html5ever) + ada_url upgrade and deep-nesting safety."""
    import time

    from tls_extract.extractors import resolve_url_whatwg
    from tls_extract.extractors.html import extract_html

    doc_url = "https://example.org/news/today"

    # HIGH-1: corrupt XML-invalid chars in URL attributes never crash lxml and first <base href> still wins.
    for mode in ("auto", "article", "full"):
        assert extract_html('<p>Text <a href="A&#65535;B">Go</a></p>', url=doc_url, mode=mode).content == "Text Go", mode
        assert extract_html('<video src="a&#65535;b">Watch</video>', url=doc_url, mode=mode).content == "Watch", mode
        assert (
            extract_html(
                '<head><base href="A&#65535;B"><base href="/second/"></head><body><p><a href="item">Go</a></p></body>',
                url=doc_url,
                mode=mode,
            ).content
            == "[Go](https://example.org/news/item)"
        ), mode
    for mode in ("auto", "full"):
        assert extract_html('<img src="a&#65534;b" alt="X">', url=doc_url, mode=mode).content == "[IMAGE: X]", mode

    # HIGH-2: adoption agency for <a hidden> wrapping <table>.
    for mode in ("auto", "article", "full"):
        assert (
            extract_html("<!doctype html><a hidden><table><tr><td>HIDDEN</td></tr></table></a>OK", mode=mode).content
            == "OK"
        ), mode

    # HIGH-3: <dt>/<dd> implicit closes in <dl>.
    for h_dl in (
        "<dl><dt hidden>A<dt>B<dd>C</dl>D",
        "<dl><dt>Title<dd hidden>A<dd>B</dl>C",
    ):
        for mode in ("auto", "article", "full"):
            content = extract_html(h_dl, mode=mode).content
            assert "B" in content and "A" not in content, (h_dl, mode, content)

    # HIGH-4: non-HTML-whitespace entities before <!DOCTYPE html> trigger quirks mode.
    for prefix in ("&#11;", "&#x1F;", "&#xFFFF;"):
        h_q = f"{prefix}<!DOCTYPE html><p hidden>A<table><tr><td>B</table>C</p>D"
        for mode in ("auto", "article", "full"):
            assert extract_html(h_q, mode=mode).content == "D", (prefix, mode)

    # HIGH-5: <button> and heading implied closes.
    for h_imp in ("<button hidden>A<button>B</button>C", "<h1 hidden>A<h2>B</h2>C"):
        for mode in ("auto", "article", "full"):
            content = extract_html(h_imp, mode=mode).content
            assert "B" in content and "C" in content and "A" not in content, (h_imp, mode, content)

    # HIGH-6: exact HTML5 end-tag scope rules.
    for h_scope, expected in (
        ("<span hidden>A<p>B</span>C", ""),
        ("<p hidden>A<button>B</p>C", ""),
        ("<section hidden>A<div>B</section>C", "C"),
        ("<h1 hidden>A<p>B</p></h1>C", "C"),
        ("<pre hidden>A<table></table>B</pre>C", "C"),
    ):
        for mode in ("auto", "article", "full"):
            assert extract_html(h_scope, mode=mode).content == expected, (h_scope, mode)

    # HIGH-7: O(N) WHATWG resolution on 65,536-segment path.
    long_base = "https://example.org/z" + "/a" * 65536 + "/"
    t0 = time.perf_counter()
    long_res = resolve_url_whatwg("item", long_base)
    assert long_res is not None and long_res.endswith("/a/item")
    assert time.perf_counter() - t0 < 1.0
    doc_long = extract_html(f'<head><base href="{long_base}"></head><body><p><a href="item">Go</a></p></body>', mode="full")
    assert doc_long.content.endswith("/a/item)")

    # MEDIUM-4: dot-segment normalization on <base href> without trailing slash.
    for mode in ("auto", "article", "full"):
        assert (
            extract_html('<base href="https://cdn.example/a/.."><p><a href="item">Go</a></p>', url=doc_url, mode=mode).content
            == "[Go](https://cdn.example/item)"
        ), mode

    # MEDIUM-5: all 5 WHATWG URL resolution cases (including empty <a href="">).
    for h_url, expected in (
        ('<base href="/x/"><p><a href="///cdn.example/a">Go</a></p>', "[Go](https://cdn.example/a)"),
        ('<base href="/x/"><p><a href="..\\b">Go</a></p>', "[Go](https://example.org/b)"),
        ('<base href="https://cdn.example/a/%2e%2e/"><p><a href="../y">Go</a></p>', "[Go](https://cdn.example/y)"),
        ('<base href="https://cdn.example/a/"><p><a href="https:/b">Go</a></p>', "[Go](https://cdn.example/b)"),
        ('<base href="/x/"><p><a href="">Go</a></p>', "[Go](https://example.org/x/)"),
    ):
        for mode in ("auto", "article", "full"):
            assert extract_html(h_url, url=doc_url, mode=mode).content == expected, (h_url, mode)

    # MEDIUM-7: foster-parenting out of hidden <td><select> on </tbody>.
    for mode in ("auto", "article", "full"):
        content = extract_html("<table><tr><td hidden>A<select>B</tbody>C</table>D", mode=mode).content
        assert "C" in content and "D" in content and "A" not in content and "B" not in content, (mode, content)

    # MEDIUM-9: <!--!> abruptly-closed comment enters quirks and does not leak raw markup.
    for mode in ("auto", "article", "full"):
        assert extract_html("<!--!><!DOCTYPE html><p hidden>A</p>B", mode=mode).content == "", mode

    # MEDIUM-10: nested <form> ignored inside <form hidden>.
    for mode in ("auto", "article", "full"):
        assert extract_html("<form hidden>A<form>B</form>C", mode=mode).content == "C", mode

    # LOW-1: adjacent \f/\v collapse to a single space in Markdown link title.
    for mode in ("auto", "full"):
        assert (
            extract_html('<p><a href="item" title="A&#12;&#11;B">go</a></p>', url=doc_url, mode=mode).content
            == '[go](https://example.org/news/item "A B")'
        ), mode

    # Real HTML5 <template> insertion mode & inert isolation under markupever (html5ever).
    t_body = "<!doctype html><html><head><template><body hidden></template></head><body><p>VISIBLE</p></body></html>"
    for mode in ("auto", "article", "full"):
        assert "VISIBLE" in extract_html(t_body, mode=mode).content, mode

    t_table = "<table><tr><td><template></td></tr></table>HIDDEN</template>VISIBLE</td></tr></table>"
    for mode in ("auto", "article", "full"):
        t_content = extract_html(t_table, mode=mode).content
        assert "VISIBLE" in t_content and "HIDDEN" not in t_content, (mode, t_content)

    t_head = (
        '<!doctype html><html><head><template><title>BAD</title>'
        '<base href="https://evil.example/"></template><title>GOOD</title></head>'
        '<body><p><a href="item">Go</a></p></body></html>'
    )
    for mode in ("auto", "article", "full"):
        t_doc = extract_html(t_head, url=doc_url, mode=mode)
        assert t_doc.title == "GOOD", (mode, t_doc.title)
        assert "[Go](https://example.org/news/item)" in t_doc.content, (mode, t_doc.content)

    # Deep nesting safety (no RecursionError across auto/article/full/raw).
    for deep_html, needle in (
        ("<div>" * 1500 + "<p>Hello deep world</p>" + "</div>" * 1500, "Hello deep world"),
        ("<blockquote>" * 500 + "<p>Nested quote</p>" + "</blockquote>" * 500, "Nested quote"),
    ):
        for mode in ("auto", "article", "full", "raw"):
            deep_doc = extract_html(deep_html, mode=mode)
            assert needle in deep_doc.content, (needle, mode, deep_doc.content[:80])


def test_round91_regressions() -> None:
    """Verify Round 91 fixes: HIGH-2, MEDIUM-1, MEDIUM-2, MEDIUM-4, MEDIUM-5, LOW-1."""
    import sys
    import time

    from tls_extract.extractors import resolve_url_whatwg
    from tls_extract.extractors.charset import (
        _extract_html_meta_charsets,
        decode_bytes,
        parse_html5_to_lxml,
    )
    from tls_extract.extractors.html import extract_html

    def _trace_lines(fn: object) -> int:
        hits = 0
        old_trace = sys.gettrace()

        def _tr(_frame: object, event: str, _arg: object) -> object:
            nonlocal hits
            if event == "line":
                hits += 1
            return _tr

        sys.settrace(_tr)
        try:
            fn()  # type: ignore[operator]
        finally:
            sys.settrace(old_trace)
        return hits

    # HIGH-2: deep HTML preserves links, images, and indented <pre><code> blocks across modes.
    doc_url = "https://example.org/doc/"
    inner = (
        '<p>Text <a href="item">Go</a> <img src="pic.jpg" alt="Photo"></p>'
        '<pre><code class="language-python">for item in items:\n    print(item)</code></pre>'
    )
    div500 = "<div>" * 500 + inner + "</div>" * 500
    shallow = f"<div>{inner}</div>"
    for mode in ("auto", "article", "full"):
        assert extract_html(div500, url=doc_url, mode=mode).content == extract_html(
            shallow, url=doc_url, mode=mode
        ).content, mode
    assert inner in extract_html(div500, url=doc_url, mode="raw").content

    bq500 = "<blockquote>" * 500 + inner + "</blockquote>" * 500
    for mode in ("auto", "article", "full"):
        content = extract_html(bq500, url=doc_url, mode=mode).content
        assert "[Go](https://example.org/doc/item)" in content, (mode, content[:120])
        assert "![Photo](https://example.org/doc/pic.jpg)" in content, (mode, content[:120])
        assert "```python" in content and "    print(item)" in content, (mode, content[-120:])
    assert inner in extract_html(bq500, url=doc_url, mode="raw").content

    b500 = "<b>" * 500 + '<a href="item">Go</a> <img src="pic.jpg" alt="Photo">' + "</b>" * 500
    b_content = extract_html(b500, url=doc_url, mode="full").content
    assert "[Go](https://example.org/doc/item)" in b_content, b_content
    assert "![Photo](https://example.org/doc/pic.jpg)" in b_content, b_content

    # MEDIUM-1: markupever-backed _extract_html_meta_charsets handles customizable <select> and <template>.
    for raw_meta in (
        b"<select><style></select><meta charset=windows-1252></style></select><meta charset=utf-8><p>Caf\xc3\xa9</p>",
        b"<template><meta charset=windows-1252></template><meta charset=utf-8><p>Caf\xc3\xa9</p>",
    ):
        assert _extract_html_meta_charsets(raw_meta) == ["utf-8"], raw_meta
        decoded, enc = decode_bytes(raw_meta, is_html=True)
        assert enc == "utf-8" and "Café" in decoded, (enc, decoded)

    # MEDIUM-2: parse_html5_to_lxml scales strictly O(N) on many sibling elements and comments.
    for pat in ("<br>x", "x<!--c-->"):
        counts = []
        for n in (500, 1000, 2000):
            sample = f"<div>{pat * n}</div>"
            counts.append(_trace_lines(lambda s=sample: _assert_eq(parse_html5_to_lxml(s) is not None, True)))
        assert counts[1] / counts[0] < 2.6 and counts[2] / counts[1] < 2.6, (pat, counts)
        big = f"<div>{pat * 16000}</div>"
        t0 = time.perf_counter()
        parsed_big = parse_html5_to_lxml(big)
        assert parsed_big is not None and parsed_big.text_content().count("x") == 16000
        assert time.perf_counter() - t0 < 1.0, pat

    # MEDIUM-4: relative <base> without doc_url does not drop absolute links.
    for rel_base in ("/assets/", "assets/", "//example.org/static/"):
        assert resolve_url_whatwg("https://other.example/b", rel_base) == "https://other.example/b"
        assert resolve_url_whatwg("item", rel_base) == f"{rel_base}item"
        assert resolve_url_whatwg("", rel_base, allow_empty=True) == rel_base
        assert resolve_url_whatwg("#top", rel_base, resolve_fragments=True) == f"{rel_base}#top"
        assert resolve_url_whatwg("#top", rel_base, resolve_fragments=False) == "#top"
        assert resolve_url_whatwg("http://[::1", rel_base) is None
        h_rel = f'<base href="{rel_base}"><p>Text <a href="https://other.example/b">Go</a></p>'
        for mode in ("auto", "article", "full"):
            assert extract_html(h_rel, mode=mode).content == "Text [Go](https://other.example/b)", (rel_base, mode)

    # MEDIUM-5: honor genuine XHTML <base> inside <svg><foreignObject> and <math><mtext>; ignore foreign <base>.
    for h_base, expected in (
        ('<svg><base href="/bad/"></svg><p><a href="item">Go</a></p>', "[Go](https://example.org/doc/item)"),
        (
            '<svg><foreignObject><base href="https://cdn.example/b/"></foreignObject></svg><p><a href="item">Go</a></p>',
            "[Go](https://cdn.example/b/item)",
        ),
        ('<math><mtext><base href="/b/"></mtext></math><p><a href="item">Go</a></p>', "[Go](https://example.org/b/item)"),
        (
            '<svg><base href="https://evil.example/"><foreignObject><base href="https://cdn.example/b/"></foreignObject></svg><p><a href="item">Go</a></p>',
            "[Go](https://cdn.example/b/item)",
        ),
    ):
        for mode in ("auto", "article", "full"):
            assert extract_html(h_base, url=doc_url, mode=mode).content == expected, (h_base, mode)

    # LOW-1: do not strip Unicode whitespace (\u00a0) from URL attributes before resolve_url_whatwg().
    h_nbsp = '<p>Text <a href="x&#160;">Go</a> <img src="x&#160;" alt="Photo"></p>'
    for mode in ("auto", "full"):
        assert (
            extract_html(h_nbsp, url=doc_url, mode=mode).content
            == "Text [Go](https://example.org/doc/x%C2%A0) ![Photo](https://example.org/doc/x%C2%A0)"
        ), mode
    assert extract_html(h_nbsp, url=doc_url, mode="article").content == "Text [Go](https://example.org/doc/x%C2%A0)"
    assert "x&#160;" in extract_html(h_nbsp, url=doc_url, mode="raw").content


def test_round92_regressions() -> None:
    """Verify Round 92 fixes: MEDIUM-1, MEDIUM-2, MEDIUM-3, MEDIUM-4, LOW-2, LOW-3."""
    from tls_extract.extractors import is_safe_link_url, resolve_url_whatwg
    from tls_extract.extractors.html import extract_html

    doc_url = "https://example.org/doc/path"

    # MEDIUM-1: relative <base> is never applied twice across Stage 1 or Stage 2.
    for h_rel, expected in (
        ('<base href="assets/"><p><a href="item">Go</a></p>', "[Go](assets/item)"),
        ('<base href="../assets/"><p><a href="item">Go</a></p>', "[Go](../assets/item)"),
    ):
        for mode in ("auto", "article", "full"):
            assert extract_html(h_rel, mode=mode).content == expected, (h_rel, mode)
    h_rel_ul = '<base href="assets/"><ul><li><a href="item">Go</a></li></ul>'
    for mode in ("auto", "full"):
        assert extract_html(h_rel_ul, mode=mode).content == "- [Go](assets/item)", mode
    # Pre-existing trafilatura behavior drops links in bare <ul><li> even for absolute <base>.
    assert "assets/assets/" not in extract_html(h_rel_ul, mode="article").content
    h_rel_nested_ul = '<base href="assets/"><ul><li><a href="item">Go</a><ul><li>Sub</li></ul></li></ul>'
    for mode in ("auto", "article", "full"):
        nested_out = extract_html(h_rel_nested_ul, mode=mode).content
        assert "[Go](assets/item)" in nested_out and "assets/assets/" not in nested_out, (mode, nested_out)

    # MEDIUM-2: exact WHATWG relative-on-relative resolution via ada_url.
    for raw_url, base_url, expected in (
        ("item", "/a//b/", "/a//b/item"),
        ("item", "../assets/", "../assets/item"),
        ("../../item", "assets/", "../item"),
        ("x//y", "/a/", "/a/x//y"),
        ("item", "a//b/", "a//b/item"),
        ("https://other.example/b", "/a//b/", "https://other.example/b"),
        ("item", "//example.org/a//b/", "//example.org/a//b/item"),
        ("../", "assets/", "./"),
        ("?q=1", "../assets/", "../assets/?q=1"),
        ("#top", "/a//b/", "/a//b/#top"),
    ):
        res_frag = raw_url.startswith("#")
        assert resolve_url_whatwg(raw_url, base_url, resolve_fragments=res_frag) == expected, (
            raw_url,
            base_url,
            expected,
        )
    assert resolve_url_whatwg("", "assets/", allow_empty=True) == "assets/"

    # MEDIUM-3: deep DOM unwrapping preserves block breaks without merging words.
    for inner, expected in (
        ("<div>foo</div>bar", "foo\n\nbar"),
        ("foo<div>bar</div>", "foo\n\nbar"),
        ("<div>foo<br>bar</div>tail", "foo\nbar\n\ntail"),
        ("<div>foo</div><div>bar</div>", "foo\n\nbar"),
    ):
        for depth in (1, 520):
            html_in = "<div>" * depth + inner + "</div>" * depth
            for mode in ("auto", "full"):
                assert extract_html(html_in, mode=mode).content == expected, (inner, depth, mode)
            assert inner in extract_html(html_in, mode="raw").content

    # MEDIUM-4: SVG foreign <template>/<style>/<script>/<noscript> wrapping <foreignObject><base>.
    for wrap_tag in ("template", "style", "script", "noscript"):
        h_svg_base = (
            f'<svg><{wrap_tag}><foreignObject><base href="/yes/"></foreignObject></{wrap_tag}></svg>'
            '<p><a href="item">Go</a></p>'
        )
        for mode in ("auto", "article", "full"):
            assert extract_html(h_svg_base, url=doc_url, mode=mode).content == "[Go](https://example.org/yes/item)", (
                wrap_tag,
                mode,
            )
    for h_bad_base in (
        '<template><base href="/bad/"></template><p><a href="item">Go</a></p>',
        '<noscript><base href="/bad/"></noscript><p><a href="item">Go</a></p>',
        '<svg><base href="/bad/"></svg><p><a href="item">Go</a></p>',
    ):
        for mode in ("auto", "article", "full"):
            assert extract_html(h_bad_base, url=doc_url, mode=mode).content == "[Go](https://example.org/doc/item)", (
                h_bad_base,
                mode,
            )

    # LOW-2: NBSP-only URL is not dropped by is_safe_link_url().
    assert is_safe_link_url("\u00a0") is True
    assert resolve_url_whatwg("\u00a0", doc_url) == "https://example.org/doc/%C2%A0"
    h_nbsp_only = '<p><a href="&#160;">Space</a></p>'
    for mode in ("auto", "article", "full"):
        assert extract_html(h_nbsp_only, url=doc_url, mode=mode).content == "[Space](https://example.org/doc/%C2%A0)", mode
    assert "&#160;" in extract_html(h_nbsp_only, url=doc_url, mode="raw").content

    # LOW-3: local fragment encoding is consistent across auto, article, full.
    assert resolve_url_whatwg("#section\u00a0", doc_url, resolve_fragments=False) == "#section%C2%A0"
    assert resolve_url_whatwg("#", doc_url, resolve_fragments=False) == "#"
    h_frag_nbsp = '<p><a href="#section&#160;">Space</a></p>'
    for mode in ("auto", "article", "full"):
        assert extract_html(h_frag_nbsp, url=doc_url, mode=mode).content == "[Space](#section%C2%A0)", mode
    assert "#section&#160;" in extract_html(h_frag_nbsp, url=doc_url, mode="raw").content


def test_round93_regressions() -> None:
    """Verify Round 93 fixes: MEDIUM-3 (HTML), MEDIUM-4, and MEDIUM-5."""
    from tls_extract.extractors.html import extract_html

    # MEDIUM-3: scheme-relative URLs preserve fragments under relative <base>.
    for rel_base in ("assets/", "/a/", "//site.org/base/"):
        for raw_href in (
            "//docs.example/chapter?q=x#section",
            "//docs.example/chapter#",
            "//docs.example/chapter#a#b",
        ):
            h_sr = f'<base href="{rel_base}"><p><a href="{raw_href}">Go</a></p>'
            expected_sr = f"[Go]({raw_href})"
            for mode in ("auto", "article", "full"):
                assert extract_html(h_sr, mode=mode).content == expected_sr, (rel_base, raw_href, mode)

    # MEDIUM-4: deep HTML flattening preserves block boundaries and double breaks after <br>.
    for inner, expected in (
        ("10<form>20</form>30", "10\n\n20\n\n30"),
        ("10<fieldset>20</fieldset>30", "10\n\n20\n\n30"),
        ("10<center>20</center>30", "10\n\n20\n\n30"),
        ("10<hgroup>20</hgroup>30", "10\n\n20\n\n30"),
        ("10<search>20</search>30", "10\n\n20\n\n30"),
        ("10<dialog>20</dialog>30", "10\n\n20\n\n30"),
        ("10<legend>20</legend>30", "10\n\n20\n\n30"),
        ("10<menu>20</menu>30", "10\n\n20\n\n30"),
        ("<div>foo<br></div>tail", "foo\n\ntail"),
        ("foo<br><div>bar</div>", "foo\n\nbar"),
        ("<div>foo<br>\n</div>tail", "foo\n\ntail"),
        ("foo<br>\n<div>bar</div>", "foo\n\nbar"),
        ("<div>foo<br><br></div>tail", "foo\n\ntail"),
        ("<div>foo<br></div><div>bar</div>", "foo\n\nbar"),
    ):
        for depth in (1, 520):
            html_in = "<div>" * depth + inner + "</div>" * depth
            for mode in ("full", "auto"):
                assert extract_html(html_in, mode=mode).content == expected, (inner, depth, mode)

    # MEDIUM-4 controls: <pre> and true inline tags stay intact at normal and deep nesting.
    for inner, expected_full in (
        ("10<span>20</span>30", "102030"),
        ("10<font>20</font>30", "102030"),
        ("10<label>20</label>30", "102030"),
        ("10<a>20</a>30", "102030"),
        ("10<em>20</em>30", "10*20*30"),
        ("10<strong>20</strong>30", "10**20**30"),
        ("<pre>10\n<form>20</form>\n30</pre>", "```\n10\n20\n30\n```"),
    ):
        for depth in (1, 520):
            html_in = "<div>" * depth + inner + "</div>" * depth
            assert extract_html(html_in, mode="full").content == expected_full, (inner, depth)
            if inner.startswith("<pre>"):
                assert extract_html(html_in, mode="auto").content == expected_full, (inner, depth)

    # MEDIUM-5: ordinary HTML whitespace and source newlines collapse across inline boundaries.
    for html_in, expected in (
        ("<p>Alpha\n<span>\n</span>\nBeta</p>", "Alpha Beta"),
        ("<p>Alpha\n<br>\nBeta</p>", "Alpha\nBeta"),
        ("<p>a <span> b </span> c</p>", "a b c"),
        ("<p>Alpha <span>\n</span> Beta</p>", "Alpha Beta"),
        ("<p>Alpha\n  \nBeta</p>", "Alpha Beta"),
        ("<p>Alpha <span>\n</span><br>\nBeta</p>", "Alpha\nBeta"),
        # Controls: <br>, separate <p>, <pre>, <code>, &nbsp;, and inline spans.
        ("<p>Alpha<br>Beta</p>", "Alpha\nBeta"),
        ("<p>Alpha</p><p>Beta</p>", "Alpha\n\nBeta"),
        ("<pre>Alpha\n<span>\n</span>\nBeta</pre>", "```\nAlpha\n\n\nBeta\n```"),
        ("<pre><code>a  b\n  c</code></pre>", "```\na  b\n  c\n```"),
        ("<p><code>a  b</code></p>", "`a  b`"),
        ("<p>Alpha\u00a0\u00a0Beta</p>", "Alpha\u00a0\u00a0Beta"),
        ("<p>a&nbsp;<span>&nbsp;b&nbsp;</span>&nbsp;c</p>", "a\u00a0\u00a0b\u00a0\u00a0c"),
        ('<p>a <a href="https://example.com">b</a> c</p>', "a [b](https://example.com/) c"),
        ("<p>a <strong>b</strong> c</p>", "a **b** c"),
        ("<p>a <em>b</em> c</p>", "a *b* c"),
    ):
        for mode in ("auto", "full"):
            assert extract_html(html_in, mode=mode).content == expected, (html_in, mode)

    # MEDIUM-5 Stage 2 inline-padded formatting tags collapse outer duplicate spaces.
    for html_in, expected in (
        ("<p>a <strong> b </strong> c</p>", "a **b** c"),
        ("<p>a <em> b </em> c</p>", "a *b* c"),
        ('<p>a <a href="https://example.com"> b </a> c</p>', "a [b](https://example.com/) c"),
        ("<p>a <code> b </code> c</p>", "a `b` c"),
        ("<p>a <code>\n</code> b</p>", "a b"),
        ("<p>a<code> </code>b</p>", "a b"),
        ("<p>x<br><code> b</code></p>", "x\n`b`"),
        ('<p>a <video src="https://example.com/v.mp4"><source src="https://example.com/v.mp4"></video> c</p>', "a [](https://example.com/v.mp4) c"),
    ):
        assert extract_html(html_in, mode="full").content == expected, html_in


def test_round94_regressions() -> None:
    """Verify Round 94 fixes: MEDIUM-3, MEDIUM-4, LOW-1, and LOW-2."""
    from tls_extract.extractors.html import extract_html

    # MEDIUM-3: deep HTML flattening propagates pending block breaks out of inline wrappers.
    for inner, expected in (
        ("10<span><fieldset>20</fieldset></span>30", "10\n\n20\n\n30"),
        ("10<label><div>20</div></label>30", "10\n\n20\n\n30"),
        ("10<span><span><fieldset>20</fieldset></span></span>30", "10\n\n20\n\n30"),
        ("10<span><fieldset>20</fieldset></span><div>30</div>", "10\n\n20\n\n30"),
        ("<span><div>10</div></span><span>20</span>", "10\n\n20"),
        ("10<span><fieldset>20</fieldset></span>   ", "10\n\n20"),
        ("10<span><em><fieldset>20</fieldset></em></span>30", "10 *20* 30"),
    ):
        for depth in (1, 520):
            html_in = "<div>" * depth + inner + "</div>" * depth
            for mode in ("full", "auto"):
                assert extract_html(html_in, mode=mode).content == expected, (inner, depth, mode)

    # MEDIUM-4: <textarea> preserves internal text verbatim while keeping surrounding spaces.
    for html_in, expected_full, allowed_auto in (
        ("<p>10 <textarea>20</textarea> 30</p>", "10 20 30", ("10 20 30", "10\n20\n30")),
        ("<p>10 <textarea>20\n  30</textarea> 40</p>", "10 20\n  30 40", ("10 20\n  30 40",)),
        (
            "<table><tr><td>10 <textarea>20</textarea> 30</td></tr></table>",
            "|  |\n| --- |\n| 10 20 30 |",
            ("|  |\n| --- |\n| 10 20 30 |",),
        ),
        (
            "<table><tr><td>10 <textarea>20\n  30</textarea> 40</td></tr></table>",
            "|  |\n| --- |\n| 10 20   30 40 |",
            ("|  |\n| --- |\n| 10 20   30 40 |",),
        ),
        ("<p>10 <textarea></textarea> 30</p>", "10 30", ("10 30",)),
        ("<p>10<textarea>20</textarea>30</p>", "102030", ("102030", "10\n20\n30")),
    ):
        assert extract_html(html_in, mode="full").content == expected_full, html_in
        auto_out = extract_html(html_in, mode="auto").content
        if html_in == "<p>10 <textarea>20</textarea> 30</p>":
            assert "102030" not in auto_out, (html_in, auto_out)
        assert auto_out in allowed_auto, (html_in, auto_out)

    # LOW-1: auto, article, and full all emit single spaces around inline-padded formatting tags.
    for html_in, expected in (
        ("<p>10 <strong> 20 </strong> 30</p>", "10 **20** 30"),
        ("<p>10 <em> 20 </em> 30</p>", "10 *20* 30"),
        ('<p>10 <a href="https://example.com"> 20 </a> 30</p>', "10 [20](https://example.com/) 30"),
        ("<p>10 <code> 20 </code> 30</p>", "10 `20` 30"),
        ("<p>10 <strong><em> 20 </em></strong> 30</p>", "10 ***20*** 30"),
        ("<p>10 <strong> <em> 20 </em> </strong> 30</p>", "10 ***20*** 30"),
        ('<p>10 <a href="https://example.com"><strong> 20 </strong></a> 30</p>', "10 [**20**](https://example.com/) 30"),
        ("<p>10 <strong><code> 20 </code></strong> 30</p>", "10 **`20`** 30"),
        ("<p>10 <span><strong> 20 </strong></span> 30</p>", "10 **20** 30"),
        ("<p>10 <b> <i> 20 </i> </b> 30</p>", "10 ***20*** 30"),
        ("<p>10 <del> 20 </del> 30</p>", "10 ~~20~~ 30"),
        # Controls: internal <code> spaces, outer multi-space <code> edges, and <pre>.
        ("<p>10 <code>a  b</code> 30</p>", "10 `a  b` 30"),
        ("<p>10 <code>  a  b  </code> 30</p>", "10 `a  b` 30"),
        ("<pre>10  20\n  30</pre>", "```\n10  20\n  30\n```"),
    ):
        for mode in ("auto", "article", "full"):
            assert extract_html(html_in, mode=mode).content == expected, (html_in, mode)

    # LOW-2: <video> and <audio> with internal HTML whitespace keep surrounding spaces cleanly.
    for html_in, expected_full in (
        ('<p>10 <video src="v.mp4">\n<source src="v.mp4">\n</video> 30</p>', "10 [](v.mp4) 30"),
        ('<p>10 <video src="v.mp4">\n<span></span>\n</video> 30</p>', "10 [](v.mp4) 30"),
        ('<div>10 <video src="v.mp4"><div><span> </span></div></video> 30</div>', "10 [](v.mp4) 30"),
        ('<p>10 <video src="v.mp4">\n</video> 30</p>', "10 [](v.mp4) 30"),
        ('<p>10 <video src="v.mp4"> </video> 30</p>', "10 [](v.mp4) 30"),
        ('<p>10 <video src="v.mp4">&nbsp;</video> 30</p>', "10 \u00a0[](v.mp4) 30"),
        ('<p>10 <video src="v.mp4">\nWatch\n</video> 30</p>', "10 [Watch](v.mp4) 30"),
        ('<p>10 <audio src="a.mp3">\n<source src="a.mp3">\n</audio> 30</p>', "10 30"),
        ('<p>10 <audio src="a.mp3">\n<span></span>\n</audio> 30</p>', "10 30"),
        ('<p>10 <audio src="a.mp3">\nFallback\n</audio> 30</p>', "10 Fallback 30"),
    ):
        assert extract_html(html_in, mode="full").content == expected_full, html_in
        auto_out = extract_html(html_in, mode="auto").content
        if "<audio" in html_in and "Fallback" in html_in:
            assert auto_out in ("10 Fallback 30", "10\nFallback\n30"), (html_in, auto_out)
        else:
            assert auto_out == expected_full, (html_in, auto_out)


def test_round125_bomless_wide_xml_and_xhtml() -> None:
    """Verify Round 125 MEDIUM-2: BOM-less UTF-16/UTF-32 XML/XHTML decoding."""
    import asyncio

    from tls_extract.extractors.charset import decode_bytes, detect_bomless_wide_xml_encoding
    from tls_extract.models import FetchResponse
    from tls_extract.pipeline import TlsExtractor

    def _xhtml(decl_enc: str | None) -> str:
        enc_attr = f' encoding="{decl_enc}"' if decl_enc is not None else ""
        return (
            f'<?xml version="1.0"{enc_attr}?>'
            '<html xmlns="http://www.w3.org/1999/xhtml">'
            "<head><title>Привет</title></head>"
            "<body><article><h1>Привет</h1><p>Статья про кодировки.</p></article></body>"
            "</html>"
        )

    for codec, explicit_labels in (
        ("utf-16-le", ("UTF-16LE", "UTF-16", None)),
        ("utf-16-be", ("UTF-16BE", "UTF-16", None)),
        ("utf-32-le", ("UTF-32LE", "UTF-32", None)),
        ("utf-32-be", ("UTF-32BE", "UTF-32", None)),
    ):
        for decl_enc in explicit_labels:
            src = _xhtml(decl_enc)
            raw = src.encode(codec)
            assert detect_bomless_wide_xml_encoding(raw) == codec
            for is_html, is_xml, ctype in (
                (True, False, "text/html"),
                (False, True, "application/xhtml+xml"),
                (False, False, ""),
            ):
                text, enc = decode_bytes(raw, content_type=ctype, is_html=is_html, is_xml=is_xml)
                assert enc == codec, (codec, decl_enc, ctype, enc)
                assert text == src, (codec, decl_enc, ctype)

    # BOM priority remains #1 and explicit HTTP charset priority remains #2.
    utf16be_bom_raw = b"\xfe\xff" + _xhtml("UTF-16BE").encode("utf-16-be")
    assert detect_bomless_wide_xml_encoding(utf16be_bom_raw) is None
    text_bom, enc_bom = decode_bytes(
        utf16be_bom_raw,
        content_type="application/xhtml+xml; charset=utf-8",
        is_xml=True,
    )
    assert enc_bom == "utf-16-be" and "Привет" in text_bom and "Статья" in text_bom

    utf16le_raw = _xhtml("UTF-16LE").encode("utf-16-le")
    text_hdr, enc_hdr = decode_bytes(
        utf16le_raw,
        content_type="application/xhtml+xml; charset=utf-8",
        is_xml=True,
    )
    assert enc_hdr == "utf-8" and "Привет" not in text_hdr

    # Contradictory declarations are rejected (never misdecoded as the claimed wide encoding).
    ascii_claiming_u16 = _xhtml("UTF-16LE").encode("utf-8")
    assert detect_bomless_wide_xml_encoding(ascii_claiming_u16) is None
    text_asc, enc_asc = decode_bytes(ascii_claiming_u16, content_type="application/xhtml+xml", is_xml=True)
    assert enc_asc == "utf-8" and text_asc == _xhtml("UTF-16LE")

    u16le_claiming_be = _xhtml("UTF-16BE").encode("utf-16-le")
    _, enc_contra = decode_bytes(u16le_claiming_be, content_type="application/xhtml+xml", is_xml=True)
    assert enc_contra not in ("utf-16-be", "utf-16-le")

    # End-to-end TlsExtractor.extract_one() with local mock transport (no network).
    class _FakeTransport:
        def __init__(self, payload: bytes, content_type: str) -> None:
            self._payload = payload
            self._content_type = content_type

        async def fetch(self, url: str, **_kwargs: object) -> FetchResponse:
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers={"Content-Type": self._content_type},
                raw_headers=[("Content-Type", self._content_type)],
                body=self._payload,
                content_type=self._content_type,
                redirect_chain=[url],
            )

        async def aclose(self) -> None:
            return None

    async def _run_e2e() -> None:
        for codec, label in (("utf-16-le", "UTF-16LE"), ("utf-16-be", "UTF-16BE")):
            payload = _xhtml(label).encode(codec)
            for ctype in ("application/xhtml+xml", "text/html"):
                async with TlsExtractor(transport=_FakeTransport(payload, ctype)) as ext:
                    doc = await ext.extract_one(f"https://example.org/doc-{codec}")
                assert doc.error is None, (codec, ctype, doc.error)
                assert doc.title == "Привет", (codec, ctype, doc.title)
                assert "Статья" in doc.content, (codec, ctype, doc.content)

    asyncio.run(_run_e2e())


def test_round126_bomless_wide_generic_http_charset() -> None:
    """Verify Round 126 MEDIUM-3: generic charset=UTF-16/UTF-32 infers BOM-less byte order."""
    from tls_extract.extractors.charset import decode_bytes

    def _xhtml(decl: str) -> str:
        return (
            f"{decl}"
            '<html xmlns="http://www.w3.org/1999/xhtml">'
            "<head><title>Привет</title></head>"
            "<body><article><h1>Привет</h1><p>Статья</p></article></body>"
            "</html>"
        )

    for codec, generic_hdr, explicit_wrong_hdr in (
        ("utf-16-be", "UTF-16", "UTF-16LE"),
        ("utf-16-le", "UTF-16", "UTF-16BE"),
        ("utf-32-be", "UTF-32", "UTF-32LE"),
        ("utf-32-le", "UTF-32", "UTF-32BE"),
    ):
        for decl in (f'<?xml version="1.0" encoding="{generic_hdr}"?>', ""):
            src = _xhtml(decl)
            raw = src.encode(codec)
            text, enc = decode_bytes(
                raw,
                content_type=f"application/xhtml+xml; charset={generic_hdr}",
                is_xml=True,
            )
            assert enc == codec, (codec, decl, enc)
            assert text == src, (codec, decl)

        # Explicit endianness HTTP charset is respected verbatim (never overridden).
        raw_explicit_ok = _xhtml("").encode(codec)
        explicit_hdr = codec.upper().replace("-BE", "BE").replace("-LE", "LE")
        text_explicit, enc_explicit = decode_bytes(
            raw_explicit_ok,
            content_type=f"application/xhtml+xml; charset={explicit_hdr}",
            is_xml=True,
        )
        assert enc_explicit == codec and text_explicit == _xhtml(""), (codec, enc_explicit)

        # Wrong explicit endianness is never overridden while it decodes; if it fails with
        # UnicodeDecodeError (UTF-32), step #2 falls through to step #3a recovery.
        _, enc_wrong = decode_bytes(
            raw_explicit_ok,
            content_type=f"application/xhtml+xml; charset={explicit_wrong_hdr}",
            is_xml=True,
        )
        wrong_codec = explicit_wrong_hdr.lower().replace("16", "16-").replace("32", "32-")
        if codec.startswith("utf-16"):
            assert enc_wrong == wrong_codec, (codec, explicit_wrong_hdr, enc_wrong)
        else:
            assert enc_wrong == codec, (codec, explicit_wrong_hdr, enc_wrong)

    # BOM priority remains #1 over generic HTTP charset=UTF-16/UTF-32.
    for bom, codec, hdr in (
        (b"\xfe\xff", "utf-16-be", "UTF-16LE"),
        (b"\xff\xfe", "utf-16-le", "UTF-16BE"),
        (b"\x00\x00\xfe\xff", "utf-32-be", "UTF-32LE"),
        (b"\xff\xfe\x00\x00", "utf-32-le", "UTF-32BE"),
    ):
        src = _xhtml("")
        raw_bom = bom + src.encode(codec)
        text_bom, enc_bom = decode_bytes(
            raw_bom,
            content_type=f"application/xhtml+xml; charset={hdr}",
            is_xml=True,
        )
        assert enc_bom == codec and text_bom == src


def test_round127_bomless_prologless_wide_xhtml() -> None:
    """Verify Round 127 MEDIUM-2: prolog-less BOM-less UTF-16/UTF-32 HTML/XHTML."""
    import asyncio

    from tls_extract.extractors.charset import (
        decode_bytes,
        detect_bomless_wide_markup_encoding,
    )
    from tls_extract.models import FetchResponse
    from tls_extract.pipeline import TlsExtractor

    html_src = (
        "<html><head><title>Привет</title></head>"
        "<body><article><h1>Привет</h1><p>Статья без пролога.</p></article></body></html>"
    )
    for codec in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
        for prefix_ws in ("", "\n  \t"):
            raw = (prefix_ws + html_src).encode(codec)
            assert detect_bomless_wide_markup_encoding(raw) == codec
            for is_html, is_xml, ctype in (
                (True, False, "text/html"),
                (False, True, "application/xhtml+xml"),
            ):
                text, enc = decode_bytes(raw, content_type=ctype, is_html=is_html, is_xml=is_xml)
                assert enc == codec, (codec, prefix_ws, ctype, enc)
                assert text == prefix_ws + html_src

    # BOM priority #1, explicit HTTP charset priority #2, and contradictory <?xml rejection remain intact.
    bom_raw = b"\xfe\xff" + html_src.encode("utf-16-be")
    text_bom, enc_bom = decode_bytes(bom_raw, content_type="text/html; charset=utf-8", is_html=True)
    assert enc_bom == "utf-16-be" and text_bom == html_src

    u16le_raw = html_src.encode("utf-16-le")
    _, enc_hdr = decode_bytes(u16le_raw, content_type="text/html; charset=utf-8", is_html=True)
    assert enc_hdr == "utf-8"

    contra_raw = f'<?xml version="1.0" encoding="UTF-16BE"?>{html_src}'.encode("utf-16-le")
    _, enc_contra = decode_bytes(contra_raw, content_type="application/xhtml+xml", is_xml=True)
    assert enc_contra not in ("utf-16-be", "utf-16-le")

    class _FakeTransport:
        def __init__(self, payload: bytes, content_type: str) -> None:
            self._payload = payload
            self._content_type = content_type

        async def fetch(self, url: str, **_kwargs: object) -> FetchResponse:
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers={"Content-Type": self._content_type},
                raw_headers=[("Content-Type", self._content_type)],
                body=self._payload,
                content_type=self._content_type,
                redirect_chain=[url],
            )

        async def aclose(self) -> None:
            return None

    async def _run_e2e() -> None:
        for codec in ("utf-16-le", "utf-16-be"):
            payload = html_src.encode(codec)
            for ctype in ("application/xhtml+xml", "text/html"):
                async with TlsExtractor(transport=_FakeTransport(payload, ctype)) as ext:
                    doc = await ext.extract_one(f"https://example.org/prologless-{codec}")
                assert doc.error is None, (codec, ctype, doc.error)
                assert doc.title == "Привет", (codec, ctype, doc.title)
                assert "Статья без пролога" in doc.content, (codec, ctype, doc.content)

    asyncio.run(_run_e2e())


def test_round128_bomless_xml_stylesheet_pi_xhtml() -> None:
    """Verify Round 128 MEDIUM-4: <?xml-stylesheet ...?> does not block wide-markup fallback."""
    import asyncio

    from tls_extract.extractors.charset import (
        decode_bytes,
        detect_bomless_wide_markup_encoding,
        detect_bomless_wide_xml_encoding,
    )
    from tls_extract.models import FetchResponse
    from tls_extract.pipeline import TlsExtractor

    doc_src = (
        '<?xml-stylesheet type="text/xsl" href="feed.xsl"?>'
        '<html xmlns="http://www.w3.org/1999/xhtml">'
        "<head><title>Привет</title></head>"
        "<body><article><h1>Привет</h1><p>Новости дня.</p></article></body></html>"
    )

    class _FakeTransport:
        def __init__(self, payload: bytes) -> None:
            self._payload = payload

        async def fetch(self, url: str, **_kwargs: object) -> FetchResponse:
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers={"Content-Type": "application/xhtml+xml"},
                raw_headers=[("Content-Type", "application/xhtml+xml")],
                body=self._payload,
                content_type="application/xhtml+xml",
                redirect_chain=[url],
            )

        async def aclose(self) -> None:
            return None

    async def _run_e2e() -> None:
        for codec in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
            raw = doc_src.encode(codec)
            assert detect_bomless_wide_xml_encoding(raw) is None, codec
            assert detect_bomless_wide_markup_encoding(raw) == codec
            text, enc = decode_bytes(raw, content_type="application/xhtml+xml", is_xml=True)
            assert enc == codec and text == doc_src, (codec, enc)
            async with TlsExtractor(transport=_FakeTransport(raw)) as ext:
                doc = await ext.extract_one(f"https://example.org/pi-{codec}.xhtml")
            assert doc.error is None, (codec, doc.error)
            assert doc.title == "Привет", (codec, doc.title)
            assert "Новости дня" in doc.content, (codec, doc.content)

    asyncio.run(_run_e2e())

    # Contradictory real <?xml declaration (whitespace after <?xml) is still rejected.
    contra_raw = (
        '<?xml version="1.0" encoding="UTF-16BE"?>'
        '<html xmlns="http://www.w3.org/1999/xhtml"><head><title>Привет</title></head></html>'
    ).encode("utf-16-le")
    assert detect_bomless_wide_xml_encoding(contra_raw) == "utf-16-le"
    _, enc_contra = decode_bytes(contra_raw, content_type="application/xhtml+xml", is_xml=True)
    assert enc_contra not in ("utf-16-be", "utf-16-le")
