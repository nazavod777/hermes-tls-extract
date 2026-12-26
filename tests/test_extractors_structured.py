"""Unit tests for structured/feed extractors and GitHub fast-path URL rewriting."""

from __future__ import annotations

import ast
import json
import sys
import time
from typing import Self

import pytest
import yaml

from tls_extract.extractors.charset import decode_bytes
from tls_extract.extractors.structured import (
    _yaml_docs_equal,
    detect_structured_kind,
    extract_structured,
    rewrite_fast_path_url,
)


def test_detect_structured_kind() -> None:
    assert detect_structured_kind("text/html; charset=utf-8") == "none"
    assert detect_structured_kind("application/xhtml+xml") == "none"
    assert detect_structured_kind("text/markdown") == "markdown"
    assert detect_structured_kind("text/x-markdown; charset=utf-8") == "markdown"
    assert detect_structured_kind("application/rss+xml") == "feed"
    assert detect_structured_kind("application/atom+xml") == "feed"
    assert detect_structured_kind("application/json") == "json"
    assert detect_structured_kind("application/problem+json") == "json"
    assert detect_structured_kind("application/x-yaml") == "yaml"
    assert detect_structured_kind("text/yaml") == "yaml"
    assert detect_structured_kind("text/plain") == "plaintext"
    assert detect_structured_kind("text/plain", url="https://example.com/README.md") == "markdown"
    assert detect_structured_kind("text/plain", url="https://example.com/notes.markdown?v=1") == "markdown"
    assert detect_structured_kind("application/octet-stream") == "none"

    rss_bytes = b'<?xml version="1.0"?><rss version="2.0"><channel/></rss>'
    atom_bytes = b'<?xml version="1.0" encoding="utf-8"?><!-- c --><feed xmlns="http://www.w3.org/2005/Atom"/>'
    rdf_rss_bytes = (
        b'\xef\xbb\xbf<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"'
        b' xmlns="http://purl.org/rss/1.0/"><channel/></rdf:RDF>'
    )
    plain_rdf_bytes = (
        b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"'
        b' xmlns:dc="http://purl.org/dc/elements/1.1/"><rdf:Description/></rdf:RDF>'
    )
    non_atom_feed = b'<feed xmlns="urn:example:inventory"/>'
    non_rss_bytes = b'<rss xmlns="urn:example:custom"/>'
    plain_xml = b'<?xml version="1.0"?><catalog><item/></catalog>'
    assert detect_structured_kind("application/xml", rss_bytes) == "feed"
    assert detect_structured_kind("text/xml", atom_bytes) == "feed"
    assert detect_structured_kind("application/custom+xml", rdf_rss_bytes) == "feed"
    assert detect_structured_kind("application/rdf+xml", plain_rdf_bytes) == "xml"
    assert detect_structured_kind("application/xml", plain_rdf_bytes) == "xml"
    assert detect_structured_kind("application/xml", non_atom_feed) == "xml"
    assert detect_structured_kind("application/xml", non_rss_bytes) == "xml"
    assert detect_structured_kind("application/xml", plain_xml) == "xml"


def test_extract_markdown_ignores_h1_in_code_fence() -> None:
    md = "```bash\n# not a title\necho hi\n```\n\n# Real Heading\n\nBody text.\u200b\n"
    doc = extract_structured(md, kind="markdown")
    assert doc.title == "Real Heading"
    assert doc.extraction_method == "markdown_passthrough"
    assert "\u200b" not in doc.content
    assert "Body text." in doc.content

    # CommonMark nested/info-string fences: ```python must NOT close an open ```md fence.
    nested_md = "```md\n```python\n# not the title\n```\n# Real title\n"
    assert extract_structured(nested_md, kind="markdown").title == "Real title"

    four_bt = "````md\n```\n# still inside\n````\n# Outer Title\n"
    assert extract_structured(four_bt, kind="markdown").title == "Outer Title"

    tilde_info = "~~~md\n~~~python\n```\n# still inside tilde\n~~~\n# Tilde Title\n"
    assert extract_structured(tilde_info, kind="markdown").title == "Tilde Title"

    inline_bt_info = "```foo`bar\n# Not Fenced\n"
    assert extract_structured(inline_bt_info, kind="markdown").title == "Not Fenced"

    # CommonMark indentation rules (4 spaces or tab = indented code block, not ATX heading/fence).
    indented_comment = extract_structured("    # comment\n\n# Real title\n", kind="markdown")
    assert indented_comment.title == "Real title"
    assert "    # comment" in indented_comment.content

    tab_comment = extract_structured("Intro\n\n\t# comment\n\n# Real title\n", kind="markdown")
    assert tab_comment.title == "Real title"

    indented_fence = extract_structured("    ```md\n# Real title\n", kind="markdown")
    assert indented_fence.title == "Real title"

    # M75: Empty ATX headings (blank or closing hashes only) are skipped per CommonMark §4.2.
    assert extract_structured("# \n# Real title\n", kind="markdown").title == "Real title"
    assert extract_structured("#   \n# Real title\n", kind="markdown").title == "Real title"
    assert extract_structured("# ###\n# Real title\n", kind="markdown").title == "Real title"
    assert extract_structured("# C# Guide ###\n", kind="markdown").title == "C# Guide"
    assert extract_structured("# Real title#\n", kind="markdown").title == "Real title#"

    # Round 24 M1: Preserve fenced code block blank lines/trailing spaces and line-1 indentation.
    fenced_doc = extract_structured(
        'Intro.   \n\n```python\ns = """a\n\n\nb"""   \n```\n\nOutro.  \n',
        kind="markdown",
    )
    assert fenced_doc.content == 'Intro.\n\n```python\ns = """a\n\n\nb"""   \n```\n\nOutro.'
    indented_block = extract_structured("    indented code\n\nNext.\n", kind="markdown")
    assert indented_block.content == "    indented code\n\nNext."

    # Round 24 M3: Linear time on long whitespace runs (no O(n^2) trailing-space or ATX-hash regexes).
    long_prose = "a" + " " * 6000 + "b"
    long_heading = "# " + " " * 6000 + "b"
    t0 = time.monotonic()
    assert extract_structured(long_prose, kind="markdown").content == long_prose
    heading_doc = extract_structured(long_heading, kind="markdown")
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    assert heading_doc.title == "b"
    assert elapsed_ms < 50.0

    # Round 25 H2: Nested container fences (bullet list, ordered list, blockquote).
    for container_md, expected_snippet in (
        (
            '- ```python\n  # Not a title\n  s = """a\n\n\n  b"""   \n  ```\n\n# Real Title\n',
            's = """a\n\n\n  b"""   ',
        ),
        (
            '1. ```python\n   # Not a title\n   s = """a\n\n\n   b"""   \n   ```\n\n# Real Title\n',
            's = """a\n\n\n   b"""   ',
        ),
        (
            '> ```python\n> # Not a title\n> s = """a\n>\n>\n> b"""   \n> ```\n\n# Real Title\n',
            's = """a\n>\n>\n> b"""   ',
        ),
    ):
        nested_doc = extract_structured(container_md, kind="markdown")
        assert nested_doc.title == "Real Title"
        assert expected_snippet in nested_doc.content

    # Round 26 H4: Unclosed continuation fence in list item & ordered-list + blockquote fence.
    cont_fence_md = "- Example:\n\n  ```html\n  <b>sample</b>\n\n# Real Title\n\nOpen Tuesday.\n"
    cont_doc = extract_structured(cont_fence_md, kind="markdown")
    assert cont_doc.title == "Real Title"
    assert "  ```html\n  <b>sample</b>" in cont_doc.content
    assert "# Real Title" in cont_doc.content

    ol_bq_md = (
        '10. > ```python\n'
        '    > # Not a title\n'
        '    > s = """a\n'
        '    >\n'
        '    >\n'
        '    > b"""   \n'
        '    > ```\n\n'
        '# Real Title\n'
    )
    ol_bq_doc = extract_structured(ol_bq_md, kind="markdown")
    assert ol_bq_doc.title == "Real Title"
    assert '> s = """a\n    >\n    >\n    > b"""   ' in ol_bq_doc.content

    # Round 27 H2: Lazy continuation inside list item keeps fence container active.
    lazy_md = "- Intro\nMonday\n\n  ```html\n  <b>sample</b>\n\n# Real Title\n\nOpen Tuesday.\n"
    lazy_doc = extract_structured(lazy_md, kind="markdown")
    assert lazy_doc.title == "Real Title"
    assert "  ```html\n  <b>sample</b>" in lazy_doc.content
    assert "# Real Title" in lazy_doc.content

    # Round 27 M3: Blank line and non-paragraph heading reset in_paragraph before `2.` fence.
    for m3_md in (
        "Intro\n\n2. ```md\n   # Fake title\n   ```\n\n# Real Title\n",
        "## Intro\n2. ```md\n   # Fake title\n   ```\n\n# Real Title\n",
    ):
        m3_doc = extract_structured(m3_md, kind="markdown")
        assert m3_doc.title == "Real Title"

    # Round 28 M1 & H1: Completed HTML blocks and nested blockquote-in-list before `2.` fence.
    for r28_md in (
        "<!-- note -->\n2. ```md\n   # Fake title\n   ```\n\n# Real Title\n",
        "<style>x</style>\n2. ```md\n   # Fake title\n   ```\n\n# Real Title\n",
        "<script>x</script>\n2. ```md\n   # Fake title\n   ```\n\n# Real Title\n",
        "<!--\n```md\n# Fake title\n-->\n\n# Real Title\n",
        "<!DOCTYPE html>\n2. ```md\n   # Fake title\n   ```\n\n# Real Title\n",
        "1. > Monday\n2. ```md\n   # Fake title\n   ```\n\n# Real Title\n",
        "- <!--\n  # Fake title\n  -->\n# Real Title\n",
        "- <style>\n  # Fake title\n  </style>\n# Real Title\n",
        "<div>hello</div>\n2. ```md\n   # Fake title\n   ```\n\n# Real Title\n",
        "    example\n2. ```md\n   # Fake title\n   ```\n\n# Real Title\n",
        "\texample\n2. ```md\n   # Fake title\n   ```\n\n# Real Title\n",
        ">     example\n> 2. ```md\n>    # Fake title\n>    ```\n\n# Real Title\n",
    ):
        r28_doc = extract_structured(r28_md, kind="markdown")
        assert r28_doc.title == "Real Title"

    # Round 33 HIGH-1 parity: Indented <style> after active width-5 list exits list and stays intact.
    r33_doc = extract_structured("1.   First item\n\n    <style>\n\n# Real title", kind="markdown")
    assert r33_doc.title == "Real title"
    assert "<style>" in r33_doc.content


def test_extract_plaintext() -> None:
    doc = extract_structured("Line 1\r\nLine 2\u200b\n\n\n\nLine 3   ", kind="plaintext")
    assert doc.extraction_method == "plaintext_passthrough"
    assert doc.content == "Line 1\nLine 2\n\nLine 3"


def test_extract_json_valid_and_invalid_and_deep() -> None:
    doc = extract_structured('{"b":2,"a":[1,"hi"]}', kind="json")
    assert doc.extraction_method == "json_pretty"
    assert doc.warning == ""
    assert doc.content.startswith("```json\n")
    assert '  "b": 2,' in doc.content

    bad = extract_structured("{not valid json", kind="json")
    assert bad.extraction_method == "json_raw"
    assert bad.warning
    assert "{not valid json" in bad.content

    deep = "[" * 200 + "]" * 200
    deep_doc = extract_structured(deep, kind="json")
    assert deep_doc.extraction_method == "json_raw"
    assert "depth" in deep_doc.warning.lower()

    for bad_const in ('{"x": NaN}', '{"x": Infinity}', '{"x": -Infinity}', '{"n": 1e309}'):
        const_doc = extract_structured(bad_const, kind="json")
        assert const_doc.extraction_method == "json_raw"
        assert const_doc.warning

    # Lone UTF-16 surrogates remain valid JSON and encode cleanly as UTF-8.
    surrogate_doc = extract_structured('{"word": "\\ud800", "ok": "привет"}', kind="json")
    assert surrogate_doc.extraction_method == "json_pretty"
    assert surrogate_doc.warning == ""
    surrogate_doc.content.encode("utf-8")
    surrogate_inner = surrogate_doc.content.removeprefix("```json\n").removesuffix("\n```")
    assert json.loads(surrogate_inner) == {"word": "\ud800", "ok": "привет"}

    # U+200D ZWJ inside JSON strings must NOT be stripped.
    zwj_raw = '{"sequences": ["\U0001f469\u200d\U0001f4bb", "\U0001f469\U0001f4bb"]}'
    zwj_doc = extract_structured(zwj_raw, kind="json")
    assert zwj_doc.extraction_method == "json_pretty"
    zwj_inner = zwj_doc.content.removeprefix("```json\n").removesuffix("\n```")
    seqs = json.loads(zwj_inner)["sequences"]
    assert len(seqs) == 2
    assert seqs[0] != seqs[1]

    # M83: Exact JSON numeric precision must not silently round or underflow during pretty-printing.
    precision_doc = extract_structured('{"n": 1e-400, "v": 0.1234567890123456789}', kind="json")
    assert precision_doc.extraction_method == "json_raw"
    assert precision_doc.warning
    assert "1e-400" in precision_doc.content
    assert "0.1234567890123456789" in precision_doc.content

    # M91: Duplicate object keys (top-level, nested, escaped) must not silently overwrite earlier values.
    for dup_json in (
        '{"a":1e-400,"a":2}',
        '{"outer":{"k":1,"k":2}}',
        '{"\\u0061":1,"a":2}',
    ):
        dup_doc = extract_structured(dup_json, kind="json")
        assert dup_doc.extraction_method == "json_raw"
        assert "duplicate" in dup_doc.warning.lower()
        assert dup_json in dup_doc.content

    # M96: Raw DEL (0x7f) inside JSON strings must be escaped losslessly, never stripped.
    for raw_del_json, expected_method in (
        ('{"a":"A\x7fB","a":2}', "json_raw"),
        ('{"a\x7f":3,"a":1,"a":2}', "json_raw"),
        ('{"a":"A\x7fB"}', "json_pretty"),
    ):
        del_doc = extract_structured(raw_del_json, kind="json")
        assert del_doc.extraction_method == expected_method
        assert "\x7f" not in del_doc.content
        fenced_body = del_doc.content.removeprefix("```json\n").removesuffix("\n```")
        assert json.loads(fenced_body, object_pairs_hook=list) == json.loads(
            raw_del_json, object_pairs_hook=list
        )


def test_extract_yaml_valid_invalid_and_alias_bomb() -> None:
    valid_yaml = "name: hermes\nitems:\n  - one\n  - two\n"
    doc = extract_structured(valid_yaml, kind="yaml")
    assert doc.extraction_method == "yaml_passthrough"
    assert doc.warning == ""
    assert doc.content.startswith("```yaml\n")
    assert "name: hermes" in doc.content

    invalid_yaml = "key: [unclosed\n  bad: :"
    bad = extract_structured(invalid_yaml, kind="yaml")
    assert bad.extraction_method == "yaml_passthrough"
    assert bad.warning

    # Classic YAML billion-laughs alias bomb must NOT expand or hang.
    bomb_lines = ['a: &a ["lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol"]']
    prev = "a"
    for i in range(1, 10):
        name = f"a{i}"
        refs = ", ".join(f"*{prev}" for _ in range(9))
        bomb_lines.append(f"{name}: &{name} [{refs}]")
        prev = name
    bomb_doc = extract_structured("\n".join(bomb_lines), kind="yaml")
    assert bomb_doc.extraction_method == "yaml_passthrough"
    assert "alias" in bomb_doc.warning.lower()
    assert bomb_doc.content.count("lol") < 20

    # Small legitimate anchor reuse (e.g. docker-compose style) should succeed without warning.
    compose_yaml = (
        "x-common: &common\n  restart: unless-stopped\n"
        + "".join(f"svc{i}:\n  <<: *common\n" for i in range(6))
    )
    compose_doc = extract_structured(compose_yaml, kind="yaml")
    assert compose_doc.warning == ""
    assert "svc5:" in compose_doc.content

    # Smaller exponential YAML bomb (30 aliases, below raw count threshold) is caught by DAG weight.
    small_bomb = (
        'a: &a ["x", "x", "x", "x", "x", "x", "x", "x", "x", "x"]\n'
        "b: &b [*a, *a, *a, *a, *a, *a]\n"
        "c: &c [*b, *b, *b, *b, *b, *b]\n"
        "d: &d [*c, *c, *c, *c, *c, *c]\n"
        "e: &e [*d, *d, *d, *d, *d, *d]\n"
        "f: &f [*e, *e, *e, *e, *e, *e]\n"
    )
    small_bomb_doc = extract_structured(small_bomb, kind="yaml")
    assert small_bomb_doc.extraction_method == "yaml_passthrough"
    assert "alias" in small_bomb_doc.warning.lower()

    # Multi-document YAML (e.g. Kubernetes manifests) parses cleanly without warning.
    multi_doc = extract_structured("kind: A\n---\nkind: B\n", kind="yaml")
    assert multi_doc.warning == ""
    assert "kind: B" in multi_doc.content

    # Significant blank lines and EOF block scalars (with or without trailing newline) round-trip identically.
    for scalar_yaml in (
        "note: |\n  paragraph one\n\n\n  paragraph two\n",
        "note: |\n  paragraph",
        "note: |+\n  line1\n  line2",
        "items: !!pairs\n  - a: 1\n  - a: 2\nnote: |\n  word",
        "items: !!omap\n  - a: 1\n  - b: 2\nnote: |\n  word",
        "items: !!pairs\n  - a: 1\nnote: |2+ # trailing comment\n  word",
        "items: !!pairs\n  - a: 1\nnote: &note |\n  word",
        "items: !!pairs\n  - a: 1\nnote: !!str |\n  word",
        "items: !!pairs\n  - a: 1\nnote: !!str &n |2+ # comment\n  word",
    ):
        scalar_doc = extract_structured(scalar_yaml, kind="yaml")
        assert scalar_doc.warning == ""
        assert scalar_doc.content.startswith("```yaml\n")
        assert scalar_doc.content.endswith("\n```")
        inner_yaml = scalar_doc.content.removeprefix("```yaml\n").removesuffix("```")
        expected = yaml.safe_load(scalar_yaml)
        actual = yaml.safe_load(inner_yaml)
        assert actual == expected
        if "items" in expected:
            assert type(actual["items"]) is type(expected["items"])
            assert all(type(elem) is tuple for elem in actual["items"])
            assert actual["note"] == "word"

    # Non-printable control chars trigger yaml.reader.ReaderError during SafeLoader.__init__.
    reader_err_doc = extract_structured("key: \x00value\n", kind="yaml")
    assert reader_err_doc.extraction_method == "yaml_passthrough"
    assert reader_err_doc.warning
    assert "\x00" not in reader_err_doc.content

    # M84: Invalid typed YAML tags raise constructor ValueError/IndexError/AttributeError/TypeError.
    for bad_typed_yaml in ('age: !!int ""\n', 'age: !!float ""\n', "time: !!timestamp unavailable\n"):
        typed_doc = extract_structured(bad_typed_yaml, kind="yaml")
        assert typed_doc.extraction_method == "yaml_passthrough"
        assert typed_doc.warning

    # M89: Invalid !!bool value raises KeyError in PyYAML SafeConstructor.
    bool_err_doc = extract_structured("paid: !!bool unknown\n", kind="yaml")
    assert bool_err_doc.extraction_method == "yaml_passthrough"
    assert bool_err_doc.warning
    assert "paid: !!bool unknown" in bool_err_doc.content

    valid_bool_doc = extract_structured("paid: !!bool yes\n", kind="yaml")
    assert valid_bool_doc.extraction_method == "yaml_passthrough"
    assert valid_bool_doc.warning == ""


def test_extract_xml_valid_invalid_and_feed_delegation() -> None:
    xml_doc = extract_structured('<?xml version="1.0"?><note><to>Bob</to></note>', kind="xml")
    assert xml_doc.extraction_method == "xml_passthrough"
    assert xml_doc.content.startswith("```xml\n")
    assert "<to>Bob</to>" in xml_doc.content

    bad_xml = extract_structured("<root><unclosed>", kind="xml")
    assert bad_xml.extraction_method == "xml_passthrough"
    assert bad_xml.warning

    rss = (
        '<?xml version="1.0" encoding="ISO-8859-1"?>'
        '<rss version="2.0"><channel><title>Delegated Feed</title>'
        "<item><title>Hello</title><link>https://example.com/1</link></item>"
        "</channel></rss>"
    )
    delegated = extract_structured(rss, kind="xml")
    assert delegated.extraction_method == "feed_rss"
    assert delegated.title == "Delegated Feed"

    # Preserve exact trailing spaces and multiple blank lines inside xml:space="preserve".
    preserved = '<root><pre xml:space="preserve">alpha   \n\n\nbeta   </pre></root>'
    preserved_doc = extract_structured(preserved, kind="xml")
    assert preserved_doc.extraction_method == "xml_passthrough"
    assert "alpha   \n\n\nbeta   " in preserved_doc.content

    # Non-feed fallback in feed mode must also preserve xml:space="preserve".
    feed_fallback_doc = extract_structured(preserved, kind="feed")
    assert feed_fallback_doc.extraction_method == "xml_passthrough"
    assert "alpha   \n\n\nbeta   " in feed_fallback_doc.content


def test_extract_xml_blocks_xxe_and_billion_laughs() -> None:
    xxe = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        "<root><data>&xxe;</data></root>"
    )
    xxe_doc = extract_structured(xxe, kind="xml")
    assert "root:x:0:0" not in xxe_doc.content
    assert "root:" not in xxe_doc.content
    assert "file:///etc/passwd" not in xxe_doc.content

    lol = (
        '<?xml version="1.0"?>'
        "<!DOCTYPE lolz ["
        '<!ENTITY lol "lol">'
        '<!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
        '<!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">'
        '<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">'
        '<!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">'
        '<!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">'
        '<!ENTITY lol6 "&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;">'
        '<!ENTITY lol7 "&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;">'
        '<!ENTITY lol8 "&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;">'
        '<!ENTITY lol9 "&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;">'
        "]><lolz>&lol9;</lolz>"
    )
    lol_doc = extract_structured(lol, kind="xml")
    assert "lol" * 10 not in lol_doc.content
    assert lol_doc.warning


def test_extract_rss2_and_rdf_feeds() -> None:
    rss = """<?xml version="1.0" encoding="utf-8"?>
    <rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/">
      <channel>
        <title>Example News</title>
        <description>&lt;p&gt;Daily updates&lt;/p&gt;</description>
        <item>
          <title>Relative Post</title>
          <link>/posts/hello</link>
          <pubDate>Mon, 01 Dec 2025 10:00:00 GMT</pubDate>
          <dc:creator>Alice</dc:creator>
          <description>&lt;p&gt;Safe &lt;a href="javascript:alert(1)"&gt;text&lt;/a&gt;&lt;/p&gt;</description>
        </item>
        <item>
          <title>Unsafe Link</title>
          <link>javascript:alert(1)</link>
          <description>Still included without bad link.</description>
        </item>
      </channel>
    </rss>"""
    doc = extract_structured(rss, kind="feed", url="https://example.com/rss.xml")
    assert doc.extraction_method == "feed_rss"
    assert doc.title == "Example News"
    assert "# Example News" in doc.content
    assert "Daily updates" in doc.content
    assert "[Relative Post](https://example.com/posts/hello)" in doc.content
    assert "Alice" in doc.content
    assert "javascript:" not in doc.content.lower()
    assert "<p>" not in doc.content
    assert "## Unsafe Link" in doc.content

    rdf = """<?xml version="1.0"?>
    <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
             xmlns="http://purl.org/rss/1.0/">
      <channel><title>RDF Feed</title><description>Legacy</description></channel>
      <item><title>RDF Item</title><link>/rdf/1</link><description>Body</description></item>
    </rdf:RDF>"""
    rdf_doc = extract_structured(rdf, kind="feed", url="https://example.com/index.rdf")
    assert rdf_doc.extraction_method == "feed_rss"
    assert "[RDF Item](https://example.com/rdf/1)" in rdf_doc.content

    many_items = "".join(f"<item><title>Item {i}</title></item>" for i in range(105))
    big_rss = f'<rss version="2.0"><channel><title>Big</title>{many_items}</channel></rss>'
    big_doc = extract_structured(big_rss, kind="feed")
    assert "Item 99" in big_doc.content
    assert "Item 100" not in big_doc.content
    assert "*[Truncated: showing 100 of 105 entries]*" in big_doc.content

    invalid_feed = extract_structured("<rss><broken", kind="feed")
    assert invalid_feed.warning


def test_extract_atom_feed_resolves_relative_and_strips_unsafe_links() -> None:
    atom = """<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <title>Atom Blog</title>
      <subtitle>Engineering notes</subtitle>
      <entry>
        <title>Entry [One]</title>
        <link rel="self" href="https://example.com/feed.xml"/>
        <link rel="alternate" href="/articles/one"/>
        <updated>2026-01-15T12:00:00Z</updated>
        <author><name>Bob</name></author>
        <summary type="html">&lt;div&gt;Read &lt;script&gt;evil()&lt;/script&gt;&lt;a href="javascript:bad()"&gt;more&lt;/a&gt;&lt;/div&gt;</summary>
      </entry>
      <entry>
        <title>Bad Entry</title>
        <link rel="alternate" href="javascript:alert(1)"/>
        <summary>Plain summary</summary>
      </entry>
    </feed>"""
    doc = extract_structured(atom, kind="feed", url="https://example.com/blog/atom.xml")
    assert doc.extraction_method == "feed_atom"
    assert doc.title == "Atom Blog"
    assert "Engineering notes" in doc.content
    assert r"[Entry \[One\]](https://example.com/articles/one)" in doc.content
    assert "2026-01-15T12:00:00Z" in doc.content
    assert "Bob" in doc.content
    assert "evil()" not in doc.content
    assert "javascript:" not in doc.content.lower()
    assert "## Bad Entry" in doc.content

    xhtml_atom = """<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <title>XHTML Feed</title>
      <entry>
        <title>Blocks</title>
        <content type="xhtml">
          <div xmlns="http://www.w3.org/1999/xhtml"><p>First line.</p><p>Second line.</p><script>evil()</script></div>
        </content>
      </entry>
    </feed>"""
    xhtml_doc = extract_structured(xhtml_atom, kind="feed")
    assert xhtml_doc.extraction_method == "feed_atom"
    assert "First line. Second line." in xhtml_doc.content
    assert "evil()" not in xhtml_doc.content

    # M67: XML comments and processing instructions are skipped while preserving .tail text.
    # M68: Additional block/table/section tags insert word boundaries.
    rich_atom = """<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <title>A<!-- comment -->B</title>
      <entry>
        <title>Comments &amp; Blocks</title>
        <summary type="xhtml">
          <div xmlns="http://www.w3.org/1999/xhtml">
            <p>First.</p><!-- editor draft --><p>Second.</p><?timestamp yesterday?><p>Third.</p>
          </div>
        </summary>
      </entry>
      <entry>
        <title>Table &amp; Sections</title>
        <content type="xhtml">
          <div xmlns="http://www.w3.org/1999/xhtml">
            <table><tr><td>First.</td><td>Second.</td></tr></table>
            <section>Alpha.</section><section>Beta.</section>
          </div>
        </content>
      </entry>
    </feed>"""
    rich_doc = extract_structured(rich_atom, kind="feed")
    assert rich_doc.title == "AB"
    assert "First. Second. Third." in rich_doc.content
    assert "editor draft" not in rich_doc.content
    assert "timestamp" not in rich_doc.content
    assert "First. Second." in rich_doc.content
    assert "Alpha. Beta." in rich_doc.content

    # M72: Comments/PIs inside escaped HTML / CDATA feed fields do not bypass HTML stripping.
    atom_split_html = """<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <title>Split HTML</title>
      <entry>
        <title>Comment Split</title>
        <summary type="html">&lt;p&gt;First.&lt;/p&gt;<!-- note -->&lt;p&gt;Second.&lt;/p&gt;</summary>
      </entry>
      <entry>
        <title>PI Split</title>
        <summary type="html">&lt;p&gt;First.&lt;/p&gt;<?timestamp today?>&lt;p&gt;Second.&lt;/p&gt;</summary>
      </entry>
    </feed>"""
    atom_split_doc = extract_structured(atom_split_html, kind="feed")
    assert "<p>" not in atom_split_doc.content
    assert atom_split_doc.content.count("First. Second.") == 2

    rss_split_cdata = (
        '<rss version="2.0"><channel><title>Split CDATA</title><item><title>Item</title>'
        "<description><![CDATA[<p>First.</p>]]><!-- note --><![CDATA[<p>Second.</p>]]></description>"
        "</item></channel></rss>"
    )
    rss_split_doc = extract_structured(rss_split_cdata, kind="feed")
    assert "<p>" not in rss_split_doc.content
    assert "First. Second." in rss_split_doc.content

    # M80: Atom text/default constructs keep literal entities and tag names without HTML re-decoding.
    atom_text_types = """<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <title>Use &lt;b&gt; tags &amp;amp; entities</title>
      <entry>
        <title>Plain entities</title>
        <summary type="text">Write &amp;copy;<!--note--> for copyright.</summary>
      </entry>
      <entry>
        <title>Plain tags</title>
        <summary type="text">Use &lt;div&gt; and &lt;span&gt; tags.</summary>
      </entry>
    </feed>"""
    atom_text_doc = extract_structured(atom_text_types, kind="feed")
    assert atom_text_doc.title == "Use <b> tags &amp; entities"
    assert "Write &copy; for copyright." in atom_text_doc.content
    assert "©" not in atom_text_doc.content
    assert "Use <div> and <span> tags." in atom_text_doc.content

    # M86: Atom links inherit ancestor xml:base while still rejecting unsafe schemes.
    xml_base_atom = """<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom" xml:base="https://blog.example.org/posts/">
      <title>Base Feed</title>
      <entry xml:base="2026/">
        <title>Launch</title>
        <link href="launch"/>
      </entry>
    </feed>"""
    xml_base_doc = extract_structured(xml_base_atom, kind="feed")
    assert "[Launch](https://blog.example.org/posts/2026/launch)" in xml_base_doc.content

    unsafe_xml_base_atom = """<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom" xml:base="javascript:alert(1)/">
      <title>Unsafe Base</title>
      <entry>
        <title>Blocked</title>
        <link href="launch"/>
      </entry>
    </feed>"""
    unsafe_base_doc = extract_structured(unsafe_xml_base_atom, kind="feed")
    assert "javascript:" not in unsafe_base_doc.content.lower()
    assert "(launch)" not in unsafe_base_doc.content
    assert "## Blocked" in unsafe_base_doc.content

    # M92: Raw control characters at edges of xml:base / href must be rejected before stripping.
    ctrl_base_atom = """<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <title>Ctrl Base</title>
      <entry xml:base="&#10;https://blog.example.org/posts/">
        <title>Leading LF Base</title>
        <link href="launch"/>
      </entry>
      <entry xml:base="https://blog.example.org/posts/&#13;">
        <title>Trailing CR Base</title>
        <link href="launch"/>
      </entry>
      <entry>
        <title>Leading LF Href</title>
        <link href="&#10;https://blog.example.org/posts/launch"/>
      </entry>
      <entry xml:base="  https://blog.example.org/posts/  ">
        <title>Normal Spaces Base</title>
        <link href="ok"/>
      </entry>
    </feed>"""
    ctrl_base_doc = extract_structured(ctrl_base_atom, kind="feed")
    assert "https://blog.example.org/posts/launch" not in ctrl_base_doc.content
    assert "(launch)" not in ctrl_base_doc.content
    assert "[Normal Spaces Base](https://blog.example.org/posts/ok)" in ctrl_base_doc.content


def test_decode_bytes_rejects_null_and_non_web_charsets() -> None:
    # M85: Control-char and non-web Python codec labels fall through cleanly to UTF-8.
    for bad_label in ("utf8\x00", "punycode", "idna", "unicode_escape", "rot_13", "undefined"):
        text_hdr, enc_hdr = decode_bytes(
            b"<p>Hello world.</p>",
            content_type=f'text/html; charset="{bad_label}"',
            is_html=True,
        )
        assert text_hdr == "<p>Hello world.</p>"
        assert enc_hdr == "utf-8"

        meta_html = f'<meta charset="{bad_label}"><p>Hello world.</p>'.encode("latin-1")
        text_meta, enc_meta = decode_bytes(meta_html, content_type="text/html", is_html=True)
        assert "<p>Hello world.</p>" in text_meta
        assert enc_meta == "utf-8"

    # M90: Non-ASCII bytes and NBSP in charset labels must be preserved so validation rejects them.
    for raw_payload, kwargs in (
        ('<meta charset="cp1251é"><p>café</p>'.encode(), {"content_type": "text/html", "is_html": True}),
        (
            b'<meta charset="cp1251\xc2\xa0"><p>caf\xc3\xa9</p>',
            {"content_type": "text/html", "is_html": True},
        ),
        (
            '<meta http-equiv="Content-Type" content="text/html; charset=cp1251é"><p>café</p>'.encode(),
            {"content_type": "text/html", "is_html": True},
        ),
        (
            '<?xml version="1.0" encoding="cp1251é"?><r>café</r>'.encode(),
            {"content_type": "application/xml", "is_xml": True},
        ),
    ):
        decoded, enc = decode_bytes(raw_payload, **kwargs)
        assert enc == "utf-8"
        assert "café" in decoded

    # M95: Strict charset label syntax, tag/attribute-aware meta scanning, XMLDecl, and RFC 9110 quotes.
    for punct_label in ("cp1251!", "cp1251?", "cp1251+", "cp1251:", "utf--8", "_utf_8", "utf_8_", "utf:8"):
        payload = f'<meta charset="{punct_label}"><p>café</p>'.encode()
        decoded, enc = decode_bytes(payload, content_type="text/html", is_html=True)
        assert enc == "utf-8"
        assert "café" in decoded

    for m95_payload, kwargs in (
        (
            '<div data-x=\'<meta charset="cp1251">\'></div><p>café</p>'.encode(),
            {"content_type": "text/html", "is_html": True},
        ),
        (
            '<x-foo.bar data-x=\'<meta charset="cp1251">\'></x-foo.bar><p>café</p>'.encode(),
            {"content_type": "text/html", "is_html": True},
        ),
        (
            '<?xml-stylesheet type="text/xsl" href="sheet.xsl" encoding="cp1251"?>'
            '<feed xmlns="http://www.w3.org/2005/Atom"><title>café</title></feed>'.encode(),
            {"content_type": "application/atom+xml", "is_xml": True},
        ),
        (
            "<p>café</p>".encode(),
            {"content_type": 'text/html; foo="a; charset=cp1251;"; charset=utf-8', "is_html": True},
        ),
        (
            "<p>café</p>".encode(),
            {"content_type": 'text/html; foo="a\\"; charset=cp1251;"; charset=utf-8', "is_html": True},
        ),
        (
            (
                '<meta http-equiv="Content-Type" '
                'content=\'text/html; foo="a; charset=cp1251;"; charset=utf-8\'><p>café</p>'
            ).encode(),
            {"content_type": "text/html", "is_html": True},
        ),
    ):
        decoded, enc = decode_bytes(m95_payload, **kwargs)
        assert enc == "utf-8"
        assert "café" in decoded

    # Valid declarations and colon/dot IANA labels continue to decode properly.
    cp1251_xml = '<?xml version="1.0" encoding="cp1251"?><r>привет</r>'.encode("cp1251")
    decoded_xml, enc_xml = decode_bytes(cp1251_xml, content_type="application/xml", is_xml=True)
    assert enc_xml == "cp1251"
    assert "привет" in decoded_xml

    cp1251_html = '<meta charset="cp1251"><p>привет</p>'.encode("cp1251")
    decoded_html, enc_html = decode_bytes(cp1251_html, content_type="text/html", is_html=True)
    assert enc_html == "cp1251"
    assert "привет" in decoded_html

    iso_text, iso_enc = decode_bytes(
        b"<p>caf\xe9</p>",
        content_type="text/html; charset=iso_8859-1:1987",
        is_html=True,
    )
    assert iso_enc == "cp1252"
    assert "café" in iso_text

    # Reject trailing non-whitespace tokens after charset parameter value.
    for trailing_bad_ct in (
        "text/html; charset=cp1251 !",
        'text/html; charset="cp1251" !',
    ):
        decoded_bad, enc_bad = decode_bytes(
            "<p>café</p>".encode(),
            content_type=trailing_bad_ct,
            is_html=True,
        )
        assert enc_bad == "utf-8"
        assert "café" in decoded_bad

    # Trailing ASCII whitespace before ';' and comma-joined headers remain accepted.
    ok_ws_text, ok_ws_enc = decode_bytes(
        b"<p>caf\xe9</p>",
        content_type='text/html; charset="cp1252" ; foo=bar',
        is_html=True,
    )
    assert ok_ws_enc == "cp1252"
    assert "café" in ok_ws_text

    ok_utf8_text, ok_utf8_enc = decode_bytes(
        "<p>café</p>".encode(),
        content_type='text/html; charset="utf-8" ; foo=bar',
        is_html=True,
    )
    assert ok_utf8_enc == "utf-8"
    assert "café" in ok_utf8_text

    comma_text, comma_enc = decode_bytes(
        b"<p>caf\xe9</p>",
        content_type="text/html; charset=cp1252, text/plain",
        is_html=True,
    )
    assert comma_enc == "cp1252"
    assert "café" in comma_text

    # H98: Mismatched "</div" or "</noscript" inside <script> must not swallow real "</script>".
    for fake_close in ("</div", "</noscript"):
        jp_html = (
            f'<script>const tag="{fake_close}";</script>'
            '<meta charset="iso-2022-jp"><p>東京</p>'
        ).encode("iso-2022-jp")
        jp_text, jp_enc = decode_bytes(jp_html, content_type="text/html", is_html=True)
        assert jp_enc == "iso2022_jp"
        assert "東京" in jp_text

    # M104: Quoted '>' inside a closing tag attribute must not terminate </script> early.
    for m104_html in (
        (
            '<script>const tag="</div";'
            """</script data-x='> <meta charset="cp1251">'>"""
            '<meta charset="utf-8"><p>café</p>'
        ).encode(),
        (
            '<script>const tag="</div";'
            """</script data-x="> <meta charset='cp1251'>">"""
            '<meta charset="utf-8"><p>café</p>'
        ).encode(),
    ):
        m104_text, m104_enc = decode_bytes(m104_html, content_type="text/html", is_html=True)
        assert m104_enc == "utf-8"
        assert "café" in m104_text
        assert "cafГ©" not in m104_text

    # Round 22 Finding #6: Ordinary closing tags with quoted '>' in attributes must not leak <meta>.
    for close_attr_html in (
        """<div></div data-x='> <meta charset="cp1251">'><meta charset="utf-8"><p>café</p>""".encode(),
        """<p></p data-x='> <meta charset="cp1251">'><meta charset="utf-8"><p>café</p>""".encode(),
        """<span></span data-x="> <meta charset='cp1251'>"><meta charset="utf-8"><p>café</p>""".encode(),
        """</head data-x='> <meta charset="cp1251">'><meta charset="utf-8"><p>café</p>""".encode(),
    ):
        close_text, close_enc = decode_bytes(close_attr_html, content_type="text/html", is_html=True)
        assert close_enc == "utf-8"
        assert "café" in close_text
        assert "cafГ©" not in close_text

    # M100: Strict W3C XML 1.0/1.1 Section 2.8 XMLDecl validation.
    for bad_xml_decl in (
        '<?xml version="bogus" encoding="cp1251"?>',
        '<?xml version="2.0" encoding="cp1251"?>',
        '<?xml encoding="cp1251" version="1.0"?>',
        '<?xml version="1.0"encoding="cp1251"?>',
        '<?xml version="1.0" encoding="cp1251" standalone="maybe"?>',
        '<?xml version="1.0" standalone="yes" encoding="cp1251"?>',
        '<?xml version="1.0" encoding="cp1251" extra="1"?>',
        ' <?xml version="1.0" encoding="cp1251"?>',
    ):
        payload = f'{bad_xml_decl}<feed xmlns="http://www.w3.org/2005/Atom"><title>café</title></feed>'.encode()
        decoded, enc = decode_bytes(payload, content_type="application/atom+xml", is_xml=True)
        assert enc == "utf-8", f"expected utf-8 for {bad_xml_decl!r}, got {enc!r}"
        assert "café" in decoded

    for valid_xml_decl in (
        '<?xml version="1.0" encoding="cp1251"?>',
        "<?xml version='1.1' encoding='cp1251' standalone='no' ?>",
    ):
        payload = f"{valid_xml_decl}<r>привет</r>".encode("cp1251")
        decoded, enc = decode_bytes(payload, content_type="application/xml", is_xml=True)
        assert enc == "cp1251"
        assert "привет" in decoded

    ansi_text, ansi_enc = decode_bytes(
        b"<p>hello</p>",
        content_type="text/html; charset=ansi_x3.4-1968",
        is_html=True,
    )
    assert ansi_enc == "ascii"
    assert ansi_text == "<p>hello</p>"


def test_yaml_docs_equal_type_strict_nan_and_linear() -> None:
    # Type strictness: int(1) vs bool(True) vs float(1.0) and nested tuples with NaN.
    assert not _yaml_docs_equal({1: "a"}, {True: "a"})
    assert not _yaml_docs_equal({1: "a"}, {1.0: "a"})
    assert not _yaml_docs_equal({True: "a"}, {1.0: "a"})
    assert _yaml_docs_equal({(1, float("nan")): "x"}, {(1, float("nan")): "x"})
    assert not _yaml_docs_equal({(1, float("nan")): "x"}, {(True, float("nan")): "x"})

    # Multi-NaN dict keys match as a multiset by value.
    assert _yaml_docs_equal(
        {float("nan"): 1, float("nan"): 2},
        {float("nan"): 2, float("nan"): 1},
    )
    assert not _yaml_docs_equal(
        {float("nan"): 1, float("nan"): 2},
        {float("nan"): 1, float("nan"): 1},
    )

    # Deterministic O(N) scaling across 250 -> 500 -> 1000 dict keys (including bucket helpers).
    from tls_extract.extractors.structured import _yaml_bucket_key, _yaml_hashable_key

    target_codes = {
        _yaml_docs_equal.__code__,
        _yaml_bucket_key.__code__,
        _yaml_hashable_key.__code__,
    }

    def _count_ops(n: int) -> int:
        left = {f"k{i}": i for i in range(n)}
        right = {f"k{i}": i for i in reversed(range(n))}
        ops = 0

        def _tracer(frame: object, event: str, arg: object) -> object:
            nonlocal ops
            if event == "line" and frame.f_code in target_codes:  # type: ignore[attr-defined]
                ops += 1
            return _tracer

        old = sys.gettrace()
        sys.settrace(_tracer)
        try:
            assert _yaml_docs_equal(left, right)
        finally:
            sys.settrace(old)
        return ops

    ops_250 = _count_ops(250)
    ops_500 = _count_ops(500)
    ops_1000 = _count_ops(1000)
    assert ops_500 / ops_250 < 2.3
    assert ops_1000 / ops_500 < 2.3

    # 1,000-key YAML without trailing newline extracts cleanly without warnings.
    big_yaml = "\n".join(f"k{i}: {i}" for i in range(1000))
    big_doc = extract_structured(big_yaml, kind="yaml")
    assert big_doc.extraction_method == "yaml_passthrough"
    assert big_doc.warning == ""
    assert "k999: 999" in big_doc.content


def test_rss_strip_html_void_tags_and_linear_script_removal() -> None:
    from tls_extract.extractors.structured import _strip_html_to_text

    # Round 31 H1 parity: <embed>, <source>, <track>, <wbr> must not swallow trailing RSS text.
    embed_rss = (
        '<rss version="2.0"><channel><title>Void Test</title><item><title>Item</title>'
        "<description><![CDATA[<p>Monday schedule. <embed src=\"map.pdf\"> "
        "Open Tuesday today.</p>]]></description></item></channel></rss>"
    )
    embed_doc = extract_structured(embed_rss, kind="feed")
    assert "Monday schedule." in embed_doc.content
    assert "Open Tuesday today." in embed_doc.content

    for void_tag in (
        "<embed src=map.pdf>",
        "<source hidden>",
        "<track hidden>",
        "<wbr hidden>",
        "<keygen hidden>",
    ):
        assert (
            _strip_html_to_text(f"<p>Monday schedule. {void_tag} Open Tuesday today.</p>")
            == "Monday schedule. Open Tuesday today."
        )
    # <command> is obsolete and non-void in WHATWG HTML5 (markupever/html5ever).
    assert (
        _strip_html_to_text("<p>Monday schedule. <command hidden> Open Tuesday today.</p>")
        == "Monday schedule."
    )

    # Round 31 M1: Dropping many sibling <script> nodes must scale strictly O(N).
    expected_250 = "abcdefghij" * 250
    big_rss = (
        '<rss version="2.0"><channel><title>Scripts</title><item><title>Many</title>'
        f"<description><![CDATA[{'<script>x</script>abcdefghij' * 250}]]></description>"
        "</item></channel></rss>"
    )
    big_rss_doc = extract_structured(big_rss, kind="feed")
    assert expected_250[:50] in big_rss_doc.content
    assert "<script>" not in big_rss_doc.content

    assert _strip_html_to_text("<script>x</script>abcdefghij" * 250) == expected_250

    target_file = _strip_html_to_text.__code__.co_filename

    def _count_ops(n: int) -> int:
        payload = "<script>x</script>abcdefghij" * n
        ops = 0

        def _tracer(frame: object, event: str, arg: object) -> object:
            nonlocal ops
            if event == "line" and frame.f_code.co_filename == target_file:  # type: ignore[attr-defined]
                ops += 1
            return _tracer

        old = sys.gettrace()
        sys.settrace(_tracer)
        try:
            assert len(_strip_html_to_text(payload)) == 10 * n
        finally:
            sys.settrace(old)
        return ops

    ops_250 = _count_ops(250)
    ops_500 = _count_ops(500)
    ops_1000 = _count_ops(1000)
    assert 1.5 < ops_500 / ops_250 < 2.3
    assert 1.5 < ops_1000 / ops_500 < 2.3


def test_wrap_fenced_invisible_chars_and_fence_char_info_separator() -> None:
    from tls_extract.extractors import _iter_markdown_segments, clean_markdown_text
    from tls_extract.extractors.structured import _wrap_fenced

    # Round 38 MEDIUM-1: Invisible char inside backtick run must not fool fence sizing.
    zw_fenced = _wrap_fenced("intro\n``\u200b`\n# Inside\nmore", "markdown")
    assert zw_fenced.startswith("````markdown\n")
    assert _iter_markdown_segments(zw_fenced) == [("fence", zw_fenced)]
    zw_cleaned = clean_markdown_text(zw_fenced)
    assert _iter_markdown_segments(zw_cleaned) == [("fence", zw_cleaned)]

    # Round 38 MEDIUM-2: Info string starting with chosen fence char must be space-separated.
    for lang in ("~foo`bar", "\u200b~foo`bar"):
        tilde_fenced = _wrap_fenced("intro\n~~~\n# Inside\nmore", lang)
        assert tilde_fenced.startswith("~~~~ ~foo`bar\n")
        assert _iter_markdown_segments(tilde_fenced) == [("fence", tilde_fenced)]

    # Invisible-only lang string must not raise IndexError.
    assert _wrap_fenced("body", "\u200b") == "```\nbody\n```"


def test_round40_non_feed_rdf_and_xml_passthrough() -> None:
    plain_rdf = (
        '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"'
        ' xmlns:dc="http://purl.org/dc/elements/1.1/">'
        '<rdf:Description rdf:about="https://example.org/book">'
        "<dc:title>Book title</dc:title></rdf:Description></rdf:RDF>"
    )
    rdf_xml_doc = extract_structured(plain_rdf, kind="xml")
    assert rdf_xml_doc.extraction_method == "xml_passthrough"
    assert rdf_xml_doc.warning == ""
    assert "Book title" in rdf_xml_doc.content

    rdf_feed_doc = extract_structured(plain_rdf, kind="feed")
    assert rdf_feed_doc.extraction_method == "xml_passthrough"
    assert "Book title" in rdf_feed_doc.content
    assert rdf_feed_doc.warning

    rdf_unrelated_channel = (
        '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"'
        ' xmlns:ex="urn:example:tv">'
        "<ex:channel><ex:title>TV</ex:title></ex:channel></rdf:RDF>"
    )
    tv_doc = extract_structured(rdf_unrelated_channel, kind="xml")
    assert tv_doc.extraction_method == "xml_passthrough"
    assert "TV" in tv_doc.content

    non_atom = '<feed xmlns="urn:example:inventory"><sku>123</sku></feed>'
    for kind_arg in ("xml", "feed"):
        doc = extract_structured(non_atom, kind=kind_arg)  # type: ignore[arg-type]
        assert doc.extraction_method == "xml_passthrough"
        assert "123" in doc.content

    non_rss = '<rss xmlns="urn:example:custom"><record>42</record></rss>'
    non_rss_doc = extract_structured(non_rss, kind="xml")
    assert non_rss_doc.extraction_method == "xml_passthrough"
    assert "42" in non_rss_doc.content

    unnamespaced_non_atom = "<feed><sku>123</sku></feed>"
    unns_doc = extract_structured(unnamespaced_non_atom, kind="xml")
    assert unns_doc.extraction_method == "xml_passthrough"
    assert "123" in unns_doc.content

    # Valid feed controls continue to classify and extract as feeds.
    rss1_default = (
        '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"'
        ' xmlns="http://purl.org/rss/1.0/">'
        "<channel><title>RSS1</title></channel>"
        "<item><title>I1</title></item></rdf:RDF>"
    )
    rss1_prefixed = (
        '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"'
        ' xmlns:rss="http://purl.org/rss/1.0/">'
        "<rss:channel><rss:title>RSS1P</rss:title></rss:channel>"
        "<rss:item><rss:title>I1P</rss:title></rss:item></rdf:RDF>"
    )
    rss2 = '<rss version="2.0"><channel><title>RSS2</title><item><title>I2</title></item></channel></rss>'
    atom1_default = (
        '<feed xmlns="http://www.w3.org/2005/Atom">'
        "<title>Atom1</title><entry><title>E1</title></entry></feed>"
    )
    atom1_prefixed = (
        '<atom:feed xmlns:atom="http://www.w3.org/2005/Atom">'
        "<atom:title>Atom1P</atom:title><atom:entry><atom:title>E1P</atom:title></atom:entry></atom:feed>"
    )
    atom03 = (
        '<feed xmlns="http://purl.org/atom/ns#">'
        "<title>Atom03</title><entry><title>E03</title></entry></feed>"
    )
    atom_unns = "<feed><title>T</title><entry><title>E</title></entry></feed>"

    for rss_xml, expected_title in (
        (rss1_default, "RSS1"),
        (rss1_prefixed, "RSS1P"),
        (rss2, "RSS2"),
    ):
        doc = extract_structured(rss_xml, kind="xml")
        assert doc.extraction_method == "feed_rss"
        assert doc.title == expected_title

    for atom_xml, expected_title in (
        (atom1_default, "Atom1"),
        (atom1_prefixed, "Atom1P"),
        (atom03, "Atom03"),
        (atom_unns, "T"),
    ):
        doc = extract_structured(atom_xml, kind="xml")
        assert doc.extraction_method == "feed_atom"
        assert doc.title == expected_title


def test_round41_unnamespaced_feed_and_namespace_fields() -> None:
    # MEDIUM-1: Unnamespaced <feed> with only <id> or <updated> is NOT an Atom feed.
    for non_atom_xml in (
        "<feed><id>store1</id><product><sku>SKU42</sku></product></feed>",
        "<feed><updated>2026-01-01</updated><product><sku>SKU42</sku></product></feed>",
    ):
        assert detect_structured_kind("application/xml", non_atom_xml.encode("utf-8")) == "xml"
        doc = extract_structured(non_atom_xml, kind="xml")
        assert doc.extraction_method == "xml_passthrough"
        assert doc.warning == ""
        assert "SKU42" in doc.content

    valid_unns_atom = "<feed><title>T</title><entry><title>Post</title></entry></feed>"
    assert detect_structured_kind("application/xml", valid_unns_atom.encode("utf-8")) == "feed"
    unns_atom_doc = extract_structured(valid_unns_atom, kind="xml")
    assert unns_atom_doc.extraction_method == "feed_atom"
    assert unns_atom_doc.title == "T"
    assert "Post" in unns_atom_doc.content

    # MEDIUM-2: RSS ignores foreign-namespaced title/description/link while honoring dc/content.
    rss_ns = """<?xml version="1.0" encoding="utf-8"?>
    <rss version="2.0"
         xmlns:media="http://search.yahoo.com/mrss/"
         xmlns:atom="http://www.w3.org/2005/Atom"
         xmlns:dc="http://purl.org/dc/elements/1.1/"
         xmlns:content="http://purl.org/rss/1.0/modules/content/">
      <channel>
        <title>News</title>
        <item>
          <media:title>Image name</media:title>
          <media:description>Image caption</media:description>
          <atom:link rel="self" href="https://example.org/feed"/>
          <title>Story</title>
          <link>https://example.org/story</link>
          <dc:creator>Alice</dc:creator>
          <description>Summary</description>
        </item>
        <item>
          <media:description>Wrong caption</media:description>
          <title>Encoded Story</title>
          <content:encoded>&lt;p&gt;Full body&lt;/p&gt;</content:encoded>
        </item>
      </channel>
    </rss>"""
    rss_doc = extract_structured(rss_ns, kind="feed")
    assert rss_doc.extraction_method == "feed_rss"
    assert "## [Story](https://example.org/story)" in rss_doc.content
    assert "Summary" in rss_doc.content
    assert "Alice" in rss_doc.content
    assert "Full body" in rss_doc.content
    assert "Image name" not in rss_doc.content
    assert "Image caption" not in rss_doc.content
    assert "Wrong caption" not in rss_doc.content
    assert "https://example.org/feed" not in rss_doc.content

    # MEDIUM-2: Atom selects fields strictly in the root Atom namespace.
    atom_ns = """<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom" xmlns:ex="urn:example">
      <ex:title>Wrong Feed</ex:title>
      <ex:entry><ex:title>Fake</ex:title></ex:entry>
      <title>Real Atom</title>
      <entry>
        <ex:title>Wrong Entry</ex:title>
        <ex:link href="https://evil.example/x"/>
        <title>Real Entry</title>
        <link rel="alternate" href="https://example.org/real"/>
      </entry>
    </feed>"""
    atom_doc = extract_structured(atom_ns, kind="feed")
    assert atom_doc.extraction_method == "feed_atom"
    assert atom_doc.title == "Real Atom"
    assert "[Real Entry](https://example.org/real)" in atom_doc.content
    assert "Wrong Feed" not in atom_doc.content
    assert "Wrong Entry" not in atom_doc.content
    assert "Fake" not in atom_doc.content
    assert "evil.example" not in atom_doc.content


def test_round42_unnamespaced_entries_and_fast_path_source_files() -> None:
    # MEDIUM-2: Unnamespaced <feed> with non-Atom <entry> or unknown payload children
    # must pass through as XML rather than emitting synthetic "## Untitled".
    entry_no_atom_visible = "<feed><entry><id>SKU42</id><product>Camera</product></entry></feed>"
    assert detect_structured_kind("application/xml", entry_no_atom_visible.encode("utf-8")) == "xml"
    doc1 = extract_structured(entry_no_atom_visible, kind="xml")
    assert doc1.extraction_method == "xml_passthrough"
    assert doc1.warning == ""
    assert "SKU42" in doc1.content
    assert "Camera" in doc1.content
    assert "Untitled" not in doc1.content

    title_and_non_atom_entry = "<feed><title>Catalog</title><entry><sku>SKU42</sku></entry></feed>"
    assert detect_structured_kind("application/xml", title_and_non_atom_entry.encode("utf-8")) == "xml"
    doc2 = extract_structured(title_and_non_atom_entry, kind="xml")
    assert doc2.extraction_method == "xml_passthrough"
    assert doc2.warning == ""
    assert "Catalog" in doc2.content
    assert "SKU42" in doc2.content
    assert "Untitled" not in doc2.content

    title_updated_product = (
        "<feed><title>Catalog</title><updated>2026-01-01</updated>"
        "<product><sku>SKU42</sku></product></feed>"
    )
    doc3 = extract_structured(title_updated_product, kind="xml")
    assert doc3.extraction_method == "xml_passthrough"
    assert "SKU42" in doc3.content
    doc3_as_feed = extract_structured(title_updated_product, kind="feed")
    assert doc3_as_feed.extraction_method == "xml_passthrough"
    assert "SKU42" in doc3_as_feed.content

    # Safety net: unnamespaced <feed> whose <entry> only has an unsafe link falls back to XML.
    unsafe_only_entry = '<feed><title>Catalog</title><entry><link href="javascript:alert(1)"/></entry></feed>'
    doc_unsafe = extract_structured(unsafe_only_entry, kind="xml")
    assert doc_unsafe.extraction_method == "xml_passthrough"
    assert "Catalog" in doc_unsafe.content
    assert "Untitled" not in doc_unsafe.content

    # Valid unnamespaced Atom control still detects and extracts as feed_atom.
    valid_unns_atom = (
        "<feed><title>T</title><entry><title>Post</title><summary>Body</summary></entry></feed>"
    )
    assert detect_structured_kind("application/xml", valid_unns_atom.encode("utf-8")) == "feed"
    atom_doc = extract_structured(valid_unns_atom, kind="feed")
    assert atom_doc.extraction_method == "feed_atom"
    assert atom_doc.title == "T"
    assert "Post" in atom_doc.content
    assert "Body" in atom_doc.content

    # MEDIUM-6: text/plain source/config files preserve exact whitespace and blank lines.
    py_url = "https://raw.githubusercontent.com/owner/repo/main/app.py"
    py_src = 'msg = """first\n\n\nsecond"""\n'
    assert detect_structured_kind("text/plain; charset=utf-8", py_src.encode("utf-8"), py_url) == "plaintext"
    py_doc = extract_structured(py_src, kind="plaintext", url=py_url)
    assert py_doc.extraction_method == "plaintext_passthrough"
    assert py_doc.content.startswith("```python\n")
    assert py_doc.content.endswith("\n```")
    py_body = py_doc.content[len("```python\n") : -len("```")]
    assert py_body == py_src
    tree = ast.parse(py_body)
    assert isinstance(tree.body[0], ast.Assign)
    assert ast.literal_eval(tree.body[0].value) == "first\n\n\nsecond"

    yaml_url = "https://raw.githubusercontent.com/owner/repo/main/config.yaml"
    yaml_src = "text: |+\n  first\n\n\n  second\n\n"
    assert detect_structured_kind("text/plain; charset=utf-8", yaml_src.encode("utf-8"), yaml_url) == "yaml"
    yaml_doc = extract_structured(yaml_src, kind="yaml", url=yaml_url)
    assert yaml_doc.content.startswith("```yaml\n")
    assert yaml_doc.content.endswith("\n```")
    yaml_body = yaml_doc.content[len("```yaml\n") : -len("```")]
    assert yaml_body == yaml_src
    assert yaml.safe_load(yaml_body) == {"text": "first\n\n\nsecond\n\n"}

    assert detect_structured_kind("text/plain", b"{}", "https://example.com/data.json") == "json"
    assert detect_structured_kind("text/plain", b"<a/>", "https://example.com/data.xml") == "xml"
    assert detect_structured_kind("text/plain", b"hi", "https://example.com/notes.txt") == "plaintext"
    assert detect_structured_kind("text/plain", b"hi", "https://example.com/README") == "plaintext"
    plain_doc = extract_structured("para 1\n\n\npara 2", kind="plaintext", url="https://example.com/notes.txt")
    assert not plain_doc.content.startswith("```")


def test_round43_unnamespaced_catalogs_code_mimes_and_xml_siblings() -> None:
    # MEDIUM-2: Mixed/partial unnamespaced <feed> XML catalogs must classify as "xml"
    # and pass through verbatim without spurious feed warnings or "## Untitled".
    catalog_cases = (
        # Valid entry plus unknown top-level payload element.
        "<feed><title>Catalog</title><entry><title>Item</title></entry><product><sku>SKU1</sku></product></feed>",
        # One valid entry plus one non-Atom entry.
        "<feed><title>Catalog</title><entry><title>Item</title></entry><entry><sku>SKU2</sku></entry></feed>",
        # Entry with unknown sub-element alongside title.
        "<feed><title>Catalog</title><entry><title>Item</title><price>9.99</price></entry></feed>",
        # Top-level author with unknown sub-element.
        "<feed><title>Catalog</title><author><name>Alice</name><dept>Sales</dept></author><entry><title>Item</title></entry></feed>",
        # Entry author with unknown sub-element.
        "<feed><title>Catalog</title><entry><title>Item</title><author><sku>A1</sku></author></entry></feed>",
        # Link with text content and no href attribute.
        "<feed><title>Catalog</title><entry><title>Item</title><link>https://example.org/p</link></entry></feed>",
        # Top-level link with text content and no href attribute.
        "<feed><title>Catalog</title><link>https://example.com</link><entry><title>Camera</title></entry></feed>",
        # Empty header companion without entries.
        "<feed><title>Catalog</title><subtitle/></feed>",
        # Whitespace-only title with updated and no entries.
        "<feed><title>   </title><updated>2026-01-01</updated></feed>",
        # Unknown payload next to header companions without entries.
        "<feed><title>Catalog</title><updated>2026-01-01</updated><product><sku>SKU3</sku></product></feed>",
    )
    for xml_text in catalog_cases:
        assert detect_structured_kind("application/xml", xml_text.encode("utf-8")) == "xml", xml_text
        doc = extract_structured(xml_text, kind="xml")
        assert doc.extraction_method == "xml_passthrough", xml_text
        assert doc.warning == "", xml_text
        assert "Untitled" not in doc.content, xml_text

    # Real unnamespaced Atom feed with comments/PIs still extracts as feed_atom.
    unns_atom_with_comments = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        "<!-- top comment -->\n"
        "<feed>\n"
        "  <!-- inside feed -->\n"
        "  <title>Notes</title>\n"
        "  <author><name>Alice</name><uri>https://example.org/alice</uri></author>\n"
        "  <entry>\n"
        "    <!-- inside entry -->\n"
        "    <title>Post</title>\n"
        '    <link href="https://example.org/post"/>\n'
        "    <summary>Body</summary>\n"
        "  </entry>\n"
        "</feed>\n"
        "<!-- trailing comment -->"
    )
    assert detect_structured_kind("application/xml", unns_atom_with_comments.encode("utf-8")) == "feed"
    unns_doc = extract_structured(unns_atom_with_comments, kind="xml")
    assert unns_doc.extraction_method == "feed_atom"
    assert unns_doc.title == "Notes"
    assert "[Post](https://example.org/post)" in unns_doc.content
    assert "Body" in unns_doc.content

    # Namespaced Atom feed with comments keeps working via fast-path.
    ns_atom = (
        '<!-- c --><feed xmlns="http://www.w3.org/2005/Atom">'
        "<title>NS</title><entry><title>E</title><summary>S</summary></entry></feed>"
    )
    assert detect_structured_kind("application/xml", ns_atom.encode("utf-8")) == "feed"
    ns_doc = extract_structured(ns_atom, kind="xml")
    assert ns_doc.extraction_method == "feed_atom"
    assert ns_doc.title == "NS"

    # Unnamespaced <feed> where any entry only has an unsafe link triggers all_entries_real fallback.
    for unsafe_feed in (
        '<feed><title>T</title><entry><link href="javascript:alert(1)"/></entry></feed>',
        '<feed><title>Catalog</title><entry><title>Item</title></entry><entry><link href="javascript:alert(1)"/></entry></feed>',
    ):
        assert detect_structured_kind("application/xml", unsafe_feed.encode("utf-8")) == "feed"
        unsafe_doc = extract_structured(unsafe_feed, kind="xml")
        assert unsafe_doc.extraction_method == "xml_passthrough"
        assert "Untitled" not in unsafe_doc.content

    # Invalid XML with unnamespaced <feed> and UTF-16 valid unnamespaced Atom.
    assert detect_structured_kind("application/xml", b"<feed><broken") == "xml"
    utf16_atom = "<feed><title>U16</title><entry><title>P</title></entry></feed>".encode("utf-16")
    assert detect_structured_kind("application/xml", utf16_atom) == "feed"

    # MEDIUM-6: Source/code and CSV/TSV MIME types route to plaintext fenced extraction.
    mime_cases = (
        ("application/javascript; charset=utf-8", "", "javascript", "const s = `a\n\n\nb`;\n"),
        ("text/javascript", "https://example.org/noext", "javascript", "const x = 1;\n"),
        ("text/javascript", "https://example.org/app.jsx", "jsx", "const el = <div />;\n"),
        ("text/javascript", "https://example.org/app.py", "javascript", "const x = 1;\n"),
        ("application/typescript", "", "typescript", "const x: number = 1;\n"),
        ("text/typescript", "https://example.org/App.tsx", "tsx", "export const A = () => <div />;\n"),
        ("text/csv", "", "csv", "a,b\n1,2\n\n3,4\n"),
        ("text/tab-separated-values", "", "tsv", "a\tb\n1\t2\n"),
        ("text/x-python", "", "python", 's = """a\n\n\nb"""\n'),
        ("application/toml", "", "toml", '[section]\nkey = "val"\n'),
        ("text/css", "", "css", "body {\n  color: red;\n}\n"),
        ("text/x-c", "https://example.org/lib.cpp", "cpp", "int main() {}\n"),
        ("text/x-c", "https://example.org/lib.hpp", "cpp", "struct S {};\n"),
        ("text/x-sql", "", "sql", "SELECT 1;\n"),
        ("text/x-diff", "", "diff", "--- a\n+++ b\n"),
        ("text/unknown-future", "", None, "plain line 1\n\nplain line 2"),
    )
    for ctype, url, expected_lang, body in mime_cases:
        assert detect_structured_kind(ctype, body.encode("utf-8"), url) == "plaintext", ctype
        doc = extract_structured(body, kind="plaintext", url=url, content_type=ctype)
        assert doc.extraction_method == "plaintext_passthrough"
        if expected_lang is not None:
            assert doc.content.startswith(f"```{expected_lang}\n"), (ctype, doc.content)
            assert doc.content.endswith("\n```")
            assert doc.content[len(f"```{expected_lang}\n") : -len("```")] == body
        else:
            assert not doc.content.startswith("```")

    # Extended code extensions on text/plain.
    for ext, lang in (
        (".mjs", "javascript"),
        (".cjs", "javascript"),
        (".tsv", "tsv"),
        (".css", "css"),
        (".sql", "sql"),
        (".diff", "diff"),
        (".patch", "diff"),
        (".hpp", "cpp"),
        (".cc", "cpp"),
        (".cxx", "cpp"),
    ):
        url = f"https://example.org/file{ext}"
        assert detect_structured_kind("text/plain", b"x\n", url) == "plaintext"
        doc = extract_structured("x\n", kind="plaintext", url=url, content_type="text/plain")
        assert doc.content == f"```{lang}\nx\n```"

    # text/html priority stays intact even on .js/.csv URLs; empty & octet-stream stay "none".
    assert detect_structured_kind("text/html", b"<p>hi</p>", "https://example.org/app.js") == "none"
    assert detect_structured_kind("text/html", b"<p>hi</p>", "https://example.org/data.csv") == "none"
    assert detect_structured_kind("application/xhtml+xml", b"<html/>", "https://example.org/a.py") == "none"
    assert detect_structured_kind("", b"abc") == "none"
    assert detect_structured_kind("application/octet-stream", b"abc") == "none"

    # MEDIUM-7: XML passthrough preserves top-level PIs and comments while excluding DOCTYPE.
    xml_with_siblings = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<!DOCTYPE report [<!ENTITY secret SYSTEM "file:///etc/passwd">]>\n'
        '<?xml-stylesheet type="text/xsl" href="style.xsl"?>\n'
        "<!-- header comment -->\n"
        '<?custom-pi foo="bar"?>\n'
        "<report><value>&secret;</value></report>\n"
        "<!-- footer comment -->"
    )
    for kind_arg in ("xml", "feed"):
        doc = extract_structured(xml_with_siblings, kind=kind_arg)  # type: ignore[arg-type]
        assert doc.extraction_method == "xml_passthrough"
        assert '<?xml-stylesheet type="text/xsl" href="style.xsl"?>' in doc.content
        assert "<!-- header comment -->" in doc.content
        assert '<?custom-pi foo="bar"?>' in doc.content
        assert "<report><value>&secret;</value></report>" in doc.content
        assert "<!-- footer comment -->" in doc.content
        assert "<!DOCTYPE" not in doc.content
        assert "root:x:0:0:" not in doc.content
        # Ordering preserved: stylesheet before header before root before footer.
        assert (
            doc.content.index("xml-stylesheet")
            < doc.content.index("header comment")
            < doc.content.index("custom-pi")
            < doc.content.index("<report>")
            < doc.content.index("footer comment")
        )


def test_round44_xml_pi_without_decl_and_nested_atom_catalogs() -> None:
    # MEDIUM-1: <?xml-stylesheet?> and <?xml-model?> without a preceding <?xml version="1.0"?>
    # must NOT be stripped by _XML_DECL_RE in either _extract_xml or _extract_feed passthrough.
    pi_without_decl = (
        '<?xml-stylesheet href="style.xsl" type="text/xsl"?>\n'
        '<?xml-model href="schema.rng" type="application/xml"?>\n'
        "<report><value>42</value></report>"
    )
    pi_with_decl = '<?xml version="1.0" encoding="utf-8"?>\n' + pi_without_decl
    for xml_input in (pi_without_decl, pi_with_decl):
        for kind_arg in ("xml", "feed"):
            doc = extract_structured(xml_input, kind=kind_arg)  # type: ignore[arg-type]
            assert doc.extraction_method == "xml_passthrough", (kind_arg, doc.content)
            assert '<?xml-stylesheet href="style.xsl" type="text/xsl"?>' in doc.content
            assert '<?xml-model href="schema.rng" type="application/xml"?>' in doc.content
            assert "<report><value>42</value></report>" in doc.content
            assert "<?xml version=" not in doc.content
            assert doc.content.index("xml-stylesheet") < doc.content.index("xml-model") < doc.content.index("<report>")

    # MEDIUM-2: Nested unknown elements or disallowed text inside unnamespaced Atom structural fields.
    nested_catalogs = (
        "<feed><title>Catalog</title><entry><title>Item</title><category><sku>SKU42</sku></category></entry></feed>",
        "<feed><title>Catalog</title><entry><title>Item</title><source><sku>SKU42</sku></source></entry></feed>",
        "<feed><title>Catalog</title><entry><title>Item</title><id><sku>SKU42</sku></id></entry></feed>",
        "<feed><title>Catalog</title><entry><title>Item</title><author><name><sku>SKU42</sku></name></author></entry></feed>",
        "<feed><title>Catalog</title><category><sku>SKU42</sku></category><entry><title>Item</title></entry></feed>",
        '<feed><title>Catalog</title><entry><title>Item</title><link href="https://example.com"><sku>SKU42</sku></link></entry></feed>',
        "<feed><title>Catalog</title><entry><title>Item</title><category>Electronics</category></entry></feed>",
        "<feed><title>Catalog</title><entry><title>Item</title><updated><sku>SKU42</sku></updated></entry></feed>",
        "<feed><title>Catalog</title><generator><sku>SKU42</sku></generator><entry><title>Item</title></entry></feed>",
        "<feed><title>Catalog</title><entry><title>Item</title><source><id><sku>SKU42</sku></id></source></entry></feed>",
        "<feed><title>Catalog</title><entry><title>Item</title><source><category><sku>SKU42</sku></category></source></entry></feed>",
        "<feed><title>Catalog</title><entry><title>Item</title><source><source><id>nested</id></source></source></entry></feed>",
        "<feed><title>Catalog</title><entry><title><sku>SKU42</sku></title></entry></feed>",
        "<feed><title>Catalog</title><entry><title>Item</title><content><sku>SKU42</sku></content></entry></feed>",
        "<feed><title>Catalog</title><category><!-- c -->Electronics</category><entry><title>Item</title></entry></feed>",
    )
    for xml_text in nested_catalogs:
        assert detect_structured_kind("application/xml", xml_text.encode("utf-8")) == "xml", xml_text
        doc = extract_structured(xml_text, kind="xml")
        assert doc.extraction_method == "xml_passthrough", xml_text
        assert doc.warning == "", xml_text
        assert xml_text in doc.content, xml_text

    # Positive controls: valid unnamespaced Atom constructs still classify and extract as feed_atom.
    valid_cases = (
        (
            "<feed><title>News</title><entry><title>Post</title>"
            '<category term="news"/>'
            "<source><id>tag:1</id><title>Origin</title><updated>2026-01-01</updated></source>"
            '<content type="xhtml"><div><p>Hello</p></div></content>'
            "</entry></feed>"
        ),
        (
            "<feed><title>Ext</title><entry><title>Post</title>"
            '<category><ext:sku xmlns:ext="urn:ext">1</ext:sku></category>'
            '<content type="application/xml"><ext:data xmlns:ext="urn:ext">ok</ext:data></content>'
            "<!-- comment --></entry></feed>"
        ),
    )
    for xml_text in valid_cases:
        assert detect_structured_kind("application/xml", xml_text.encode("utf-8")) == "feed", xml_text
        doc = extract_structured(xml_text, kind="xml")
        assert doc.extraction_method == "feed_atom", xml_text
        assert "Post" in doc.content


def test_round45_unnamespaced_atom_direct_text_catalogs() -> None:
    # MEDIUM-3: RFC 4287 element-only unnamespaced Atom containers must reject direct/tail text.
    direct_text_cases = (
        "<feed><title>Catalog</title><entry><title>Item</title><source>WAREHOUSE42</source></entry></feed>",
        "<feed><title>Catalog</title><entry><title>Item</title><author>WAREHOUSE42</author></entry></feed>",
        "<feed><title>Catalog</title><entry><title>Item</title><contributor>WAREHOUSE42</contributor></entry></feed>",
        "<feed><title>Catalog</title><entry><title>Item</title><author><name>Jane</name>WAREHOUSE42</author></entry></feed>",
        "<feed><title>Catalog</title><entry><title>Item</title><source><title>WH</title>WAREHOUSE42</source></entry></feed>",
        "<feed><title>Catalog</title><entry><title>Item</title>WAREHOUSE42</entry></feed>",
        "<feed><title>Catalog</title>WAREHOUSE42<entry><title>Item</title></entry></feed>",
        "<feed><!-- c -->WAREHOUSE42<title>Catalog</title><entry><title>Item</title></entry></feed>",
        '<feed><title>Catalog</title><entry><title>Item</title><ext:sku xmlns:ext="urn:ext">42</ext:sku>WAREHOUSE42</entry></feed>',
        "<feed><title>Catalog</title><author>WAREHOUSE42</author><entry><title>Item</title></entry></feed>",
        "<feed><title>Catalog</title><contributor>WAREHOUSE42</contributor><entry><title>Item</title></entry></feed>",
        "<feed><title>Catalog</title><entry><title>Item</title><link>WAREHOUSE42</link></entry></feed>",
        "<feed><title>Catalog</title><entry><title>Item</title><category>WAREHOUSE42</category></entry></feed>",
        "<feed><title>Catalog</title><entry><title>Item</title><source><!-- c -->WAREHOUSE42<title>WH</title></source></entry></feed>",
    )
    for xml_text in direct_text_cases:
        assert detect_structured_kind("application/xml", xml_text.encode("utf-8")) == "xml", xml_text
        doc = extract_structured(xml_text, kind="xml")
        assert doc.extraction_method == "xml_passthrough", xml_text
        assert doc.warning == "", xml_text
        assert "WAREHOUSE42" in doc.content, xml_text

    # Positive control: whitespace/newlines around comments and namespaced extensions still extract as feed_atom.
    valid_formatted = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        "<feed>\n"
        "  <!-- feed comment -->\n"
        "  <title>Notes</title>\n"
        "  <author>\n"
        "    <name>Jane</name>\n"
        "  </author>\n"
        "  <entry>\n"
        "    <!-- entry comment -->\n"
        "    <title>Post</title>\n"
        '    <ext:sku xmlns:ext="urn:ext">42</ext:sku>\n'
        "    <source>\n"
        "      <id>tag:1</id>\n"
        "      <title>Origin</title>\n"
        "      <updated>2026-01-01</updated>\n"
        "    </source>\n"
        '    <category term="news"/>\n'
        "    <summary>Body</summary>\n"
        "  </entry>\n"
        "</feed>\n"
    )
    assert detect_structured_kind("application/xml", valid_formatted.encode("utf-8")) == "feed"
    doc = extract_structured(valid_formatted, kind="xml")
    assert doc.extraction_method == "feed_atom"
    assert doc.title == "Notes"
    assert "Post" in doc.content
    assert "Body" in doc.content


def test_round50_feed_link_url_formatting() -> None:
    rss_xml = """<?xml version="1.0" encoding="utf-8"?>
    <rss version="2.0">
      <channel>
        <title>Media</title>
        <item>
          <title>CloseParen</title>
          <link>https://example.org/a/Part)1.mp4</link>
        </item>
        <item>
          <title>OpenParen</title>
          <link>https://example.org/a/Part(1.mp4</link>
        </item>
        <item>
          <title>Balanced</title>
          <link>https://example.org/a/Part(1).pdf</link>
        </item>
      </channel>
    </rss>"""
    rss_doc = extract_structured(rss_xml, kind="feed")
    assert rss_doc.extraction_method == "feed_rss"
    assert "## [CloseParen](<https://example.org/a/Part)1.mp4>)" in rss_doc.content
    assert "## [OpenParen](<https://example.org/a/Part(1.mp4>)" in rss_doc.content
    assert "## [Balanced](https://example.org/a/Part(1).pdf)" in rss_doc.content

    atom_xml = """<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <title>Media</title>
      <entry>
        <title>CloseParen</title>
        <link rel="alternate" href="https://example.org/a/Part)1.mp4"/>
      </entry>
      <entry>
        <title>OpenParen</title>
        <link rel="alternate" href="https://example.org/a/Part(1.mp4"/>
      </entry>
      <entry>
        <title>Balanced</title>
        <link rel="alternate" href="https://example.org/a/Part(1).pdf"/>
      </entry>
    </feed>"""
    atom_doc = extract_structured(atom_xml, kind="feed")
    assert atom_doc.extraction_method == "feed_atom"
    assert "## [CloseParen](<https://example.org/a/Part)1.mp4>)" in atom_doc.content
    assert "## [OpenParen](<https://example.org/a/Part(1.mp4>)" in atom_doc.content
    assert "## [Balanced](https://example.org/a/Part(1).pdf)" in atom_doc.content


def test_round53_feed_link_text_backslash_escaping() -> None:
    rss_xml = r"""<?xml version="1.0" encoding="utf-8"?>
    <rss version="2.0">
      <channel>
        <title>Paths</title>
        <item>
          <title>Files C:\</title>
          <link>https://example.org/p</link>
        </item>
        <item>
          <title>Path \[1]</title>
          <link>https://example.org/q</link>
        </item>
      </channel>
    </rss>"""
    rss_doc = extract_structured(rss_xml, kind="feed")
    assert rss_doc.extraction_method == "feed_rss"
    assert r"## [Files C:\\](https://example.org/p)" in rss_doc.content
    assert r"## [Path \\\[1\]](https://example.org/q)" in rss_doc.content

    atom_xml = r"""<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <title>Paths</title>
      <entry>
        <title>Files C:\</title>
        <link rel="alternate" href="https://example.org/p"/>
      </entry>
      <entry>
        <title>Path \[1]</title>
        <link rel="alternate" href="https://example.org/q"/>
      </entry>
    </feed>"""
    atom_doc = extract_structured(atom_xml, kind="feed")
    assert atom_doc.extraction_method == "feed_atom"
    assert r"## [Files C:\\](https://example.org/p)" in atom_doc.content
    assert r"## [Path \\\[1\]](https://example.org/q)" in atom_doc.content


def test_round64_feed_md_block_boundaries() -> None:
    atom_xml = """<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <title>Feed
&lt;pre&gt;</title>
      <subtitle type="text">&lt;pre&gt;</subtitle>
      <entry>
        <title>A</title>
        <link rel="alternate" href="https://example.org/a"/>
        <published>2026-01-01
```</published>
        <author><name>Alice
&lt;!--</name></author>
        <summary type="text">&lt;pre&gt;</summary>
      </entry>
      <entry>
        <title>Fence</title>
        <link rel="alternate" href="https://example.org/f"/>
        <summary type="text">```</summary>
      </entry>
      <entry>
        <title>Comment</title>
        <link rel="alternate" href="https://example.org/c"/>
        <summary type="text">&lt;!--</summary>
      </entry>
      <entry>
        <title>B</title>
        <link rel="alternate" href="https://example.org/b"/>
        <summary type="text">OK</summary>
      </entry>
    </feed>"""
    atom_doc = extract_structured(atom_xml, kind="feed")
    assert atom_doc.extraction_method == "feed_atom"
    assert "\n# Feed \\<pre>\n" in f"\n{atom_doc.content}\n"
    assert "\n\\<pre>\n" in atom_doc.content
    assert "\n\\`\\`\\`\n" in atom_doc.content
    assert "\n\\<!--\n" in atom_doc.content
    assert "*2026-01-01 ``` · Alice <!--*" in atom_doc.content
    assert "## [B](https://example.org/b)" in atom_doc.content

    rss_xml = """<?xml version="1.0" encoding="utf-8"?>
    <rss version="2.0">
      <channel>
        <title>News
~~~</title>
        <description>&amp;lt;!-- open</description>
        <item>
          <title>One</title>
          <link>https://example.org/1</link>
          <description>&amp;lt;pre&amp;gt;</description>
        </item>
        <item>
          <title>Two</title>
          <link>https://example.org/2</link>
          <description>```</description>
        </item>
        <item>
          <title>B</title>
          <link>https://example.org/b</link>
          <description>Safe</description>
        </item>
      </channel>
    </rss>"""
    rss_doc = extract_structured(rss_xml, kind="feed")
    assert rss_doc.extraction_method == "feed_rss"
    assert rss_doc.content.startswith("# News ~~~\n")
    assert "\n\\<!-- open\n" in rss_doc.content
    assert "\n\\<pre>\n" in rss_doc.content
    assert "\n\\`\\`\\`\n" in rss_doc.content
    assert "## [B](https://example.org/b)" in rss_doc.content


def test_round65_feed_title_html_and_backtick_escaping() -> None:
    atom_xml = r"""<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <title type="text">Feed &lt;br&gt; \&lt;br&gt; a &lt; 5 C:\Windows</title>
      <entry>
        <title type="text">&lt;br&gt;</title>
        <link rel="alternate" href="https://example.org/a"/>
      </entry>
      <entry>
        <title type="text">\&lt;br&gt;</title>
        <link rel="alternate" href="https://example.org/b"/>
      </entry>
      <entry>
        <title type="text">Backtick (`)</title>
        <link rel="alternate" href="https://example.org/c"/>
      </entry>
      <entry>
        <title type="text">a &lt; 5</title>
        <link rel="alternate" href="https://example.org/d"/>
      </entry>
      <entry>
        <title type="text">NoLink &lt;br&gt; \&lt;br&gt; a &lt; 5</title>
      </entry>
    </feed>"""
    atom_doc = extract_structured(atom_xml, kind="feed")
    assert atom_doc.extraction_method == "feed_atom"
    assert atom_doc.title == r"Feed <br> \<br> a < 5 C:\Windows"
    assert r"# Feed \<br> \\\<br> a < 5 C:\Windows" in atom_doc.content
    assert r"## [\<br>](https://example.org/a)" in atom_doc.content
    assert r"## [\\\<br>](https://example.org/b)" in atom_doc.content
    assert r"## [Backtick (\`)](https://example.org/c)" in atom_doc.content
    assert "## [a < 5](https://example.org/d)" in atom_doc.content
    assert r"## NoLink \<br> \\\<br> a < 5" in atom_doc.content

    rss_xml = r"""<?xml version="1.0" encoding="utf-8"?>
    <rss version="2.0">
      <channel>
        <title>RSS &amp;lt;br&amp;gt; C:\Docs</title>
        <item>
          <title>&amp;lt;br&amp;gt;</title>
          <link>https://example.org/r1</link>
        </item>
        <item>
          <title>\&amp;lt;br&amp;gt;</title>
          <link>https://example.org/r2</link>
        </item>
        <item>
          <title>Backtick (`)</title>
          <link>https://example.org/r3</link>
        </item>
        <item>
          <title>a &amp;lt; 5</title>
          <link>https://example.org/r4</link>
        </item>
        <item>
          <title>NoLink &amp;lt;br&amp;gt; a &amp;lt; 5</title>
        </item>
      </channel>
    </rss>"""
    rss_doc = extract_structured(rss_xml, kind="feed")
    assert rss_doc.extraction_method == "feed_rss"
    assert rss_doc.title == r"RSS <br> C:\Docs"
    assert r"# RSS \<br> C:\Docs" in rss_doc.content
    assert r"## [\<br>](https://example.org/r1)" in rss_doc.content
    assert r"## [\\\<br>](https://example.org/r2)" in rss_doc.content
    assert r"## [Backtick (\`)](https://example.org/r3)" in rss_doc.content
    assert "## [a < 5](https://example.org/r4)" in rss_doc.content
    assert r"## NoLink \<br> a < 5" in rss_doc.content


def test_round66_feed_heading_backticks_and_html() -> None:
    atom_xml = r"""<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <title type="text">`&lt;br&gt;`</title>
      <entry>
        <title type="text">`&lt;br&gt;`</title>
      </entry>
      <entry>
        <title type="text">C:\`&lt;br&gt;`</title>
      </entry>
    </feed>"""
    atom_doc = extract_structured(atom_xml, kind="feed")
    assert atom_doc.extraction_method == "feed_atom"
    assert atom_doc.title == "`<br>`"
    assert r"# \`\<br>\`" in atom_doc.content
    assert r"## \`\<br>\`" in atom_doc.content
    assert r"## C:\\\`\<br>\`" in atom_doc.content

    rss_xml = r"""<?xml version="1.0" encoding="utf-8"?>
    <rss version="2.0">
      <channel>
        <title>`&amp;lt;br&amp;gt;`</title>
        <item>
          <title>`&amp;lt;br&amp;gt;`</title>
        </item>
        <item>
          <title>C:\`&amp;lt;br&amp;gt;`</title>
        </item>
      </channel>
    </rss>"""
    rss_doc = extract_structured(rss_xml, kind="feed")
    assert rss_doc.extraction_method == "feed_rss"
    assert rss_doc.title == "`<br>`"
    assert r"# \`\<br>\`" in rss_doc.content
    assert r"## \`\<br>\`" in rss_doc.content
    assert r"## C:\\\`\<br>\`" in rss_doc.content


def test_round67_feed_heading_atx_and_links() -> None:
    atom_xml = r"""<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <title type="text">Version #</title>
      <entry>
        <title type="text">Version ###</title>
      </entry>
      <entry>
        <title type="text">#</title>
      </entry>
      <entry>
        <title type="text">###</title>
      </entry>
      <entry>
        <title type="text">C# Guide</title>
      </entry>
      <entry>
        <title type="text">Real title#</title>
      </entry>
      <entry>
        <title type="text">`[manual](guide.pdf)`</title>
      </entry>
      <entry>
        <title type="text">![img](x.png)</title>
      </entry>
      <entry>
        <title type="text">\\server\share</title>
      </entry>
      <entry>
        <title type="text">C:\_temp_</title>
      </entry>
      <entry>
        <title type="text">C:\-temp</title>
      </entry>
      <entry>
        <title type="text">Version \#</title>
      </entry>
      <entry>
        <title type="text">foo_bar_baz</title>
      </entry>
      <entry>
        <title type="text">*bold*</title>
      </entry>
      <entry>
        <title type="text">~~old~~</title>
      </entry>
      <entry>
        <title type="text">Linked *bold* C:\_temp_ ~~old~~ foo_bar_baz</title>
        <link rel="alternate" href="https://example.org/l"/>
      </entry>
    </feed>"""
    atom_doc = extract_structured(atom_xml, kind="feed")
    assert atom_doc.extraction_method == "feed_atom"
    assert atom_doc.title == "Version #"
    for expected in (
        r"# Version \#",
        r"## Version \###",
        r"## \#",
        r"## \###",
        "## C# Guide",
        "## Real title#",
        r"## \`\[manual\](guide.pdf)\`",
        r"## !\[img\](x.png)",
        r"## \\\\server\share",
        r"## C:\\\_temp\_",
        r"## C:\\-temp",
        r"## Version \\#",
        "## foo_bar_baz",
        r"## \*bold\*",
        r"## \~\~old\~\~",
        r"## [Linked \*bold\* C:\\\_temp\_ \~\~old\~\~ foo_bar_baz](https://example.org/l)",
    ):
        assert f"\n{expected}\n" in f"\n{atom_doc.content}\n", (expected, atom_doc.content)

    rss_xml = r"""<?xml version="1.0" encoding="utf-8"?>
    <rss version="2.0">
      <channel>
        <title>Version #</title>
        <item>
          <title>Version ###</title>
        </item>
        <item>
          <title>`[manual](guide.pdf)`</title>
        </item>
        <item>
          <title>![img](x.png)</title>
        </item>
        <item>
          <title>\\server\share</title>
        </item>
        <item>
          <title>C:\_temp_</title>
        </item>
        <item>
          <title>*bold* ~~old~~</title>
        </item>
        <item>
          <title>*bold* C:\_temp_ ~~old~~</title>
          <link>https://example.org/r</link>
        </item>
      </channel>
    </rss>"""
    rss_doc = extract_structured(rss_xml, kind="feed")
    assert rss_doc.extraction_method == "feed_rss"
    assert rss_doc.title == "Version #"
    for expected in (
        r"# Version \#",
        r"## Version \###",
        r"## \`\[manual\](guide.pdf)\`",
        r"## !\[img\](x.png)",
        r"## \\\\server\share",
        r"## C:\\\_temp\_",
        r"## \*bold\* \~\~old\~\~",
        r"## [\*bold\* C:\\\_temp\_ \~\~old\~\~](https://example.org/r)",
    ):
        assert f"\n{expected}\n" in f"\n{rss_doc.content}\n", (expected, rss_doc.content)


def test_round68_feed_email_autolink_and_entities() -> None:
    atom_xml = r"""<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <title type="text">&lt;123@example.org&gt; &amp;copy; a &lt; 5</title>
      <entry>
        <title type="text">&lt;+a@example.org&gt; &amp;copy; and &amp;#35; \&amp;copy;</title>
      </entry>
      <entry>
        <title type="text">&amp;copy=foo</title>
      </entry>
      <entry>
        <title type="text">&lt;123@example.org&gt; &amp;copy; and &amp;#35;</title>
        <link rel="alternate" href="/i?x=3&amp;copy;=foo"/>
      </entry>
    </feed>"""
    atom_doc = extract_structured(atom_xml, kind="feed", url="https://example.org/feed.xml")
    assert atom_doc.extraction_method == "feed_atom"
    assert atom_doc.title == "<123@example.org> &copy; a < 5"
    assert r"# \<123@example.org> \&copy; a < 5" in atom_doc.content
    assert r"## \<+a@example.org> \&copy; and \&#35; \\\&copy;" in atom_doc.content
    assert "## &copy=foo" in atom_doc.content
    assert r"## [\<123@example.org> \&copy; and \&#35;](https://example.org/i?x=3\&copy;=foo)" in atom_doc.content

    rss_xml = r"""<?xml version="1.0" encoding="utf-8"?>
    <rss version="2.0">
      <channel>
        <title>&amp;lt;123@example.org&amp;gt; &amp;amp;copy;</title>
        <item>
          <title>&amp;lt;+a@example.org&amp;gt; &amp;amp;copy; and &amp;amp;#35; \&amp;amp;copy;</title>
        </item>
        <item>
          <title>&amp;amp;copy=foo</title>
        </item>
        <item>
          <title>&amp;lt;123@example.org&amp;gt; &amp;amp;copy; and &amp;amp;#35;</title>
          <link>https://example.org/i?x=3&amp;copy;=foo</link>
        </item>
      </channel>
    </rss>"""
    rss_doc = extract_structured(rss_xml, kind="feed")
    assert rss_doc.extraction_method == "feed_rss"
    assert rss_doc.title == "<123@example.org> &copy;"
    assert r"# \<123@example.org> \&copy;" in rss_doc.content
    assert r"## \<+a@example.org> \&copy; and \&#35; \\\&copy;" in rss_doc.content
    assert "## &copy=foo" in rss_doc.content
    assert r"## [\<123@example.org> \&copy; and \&#35;](https://example.org/i?x=3\&copy;=foo)" in rss_doc.content


def test_round70_feed_invisible_char_escaping() -> None:
    from tls_extract.extractors.structured import _escape_md_heading_text, _escape_md_link_text

    assert _escape_md_heading_text("&co\u200bpy; <12\u200b3@example.org>") == r"\&copy; \<123@example.org>"
    assert _escape_md_link_text("&co\u200bpy; <12\u200b3@example.org>") == r"\&copy; \<123@example.org>"

    atom_xml = """<?xml version="1.0" encoding="utf-8"?>
    <feed xmlns="http://www.w3.org/2005/Atom">
      <title type="text">&amp;co&#8203;py; &lt;12&#8203;3@example.org&gt;</title>
      <entry>
        <title type="text">&amp;co&#8203;py; and &lt;&#8203;br&gt;</title>
      </entry>
      <entry>
        <title type="text">&amp;co&#8203;py; &lt;12&#8203;3@example.org&gt;</title>
        <link rel="alternate" href="https://example.org/p"/>
      </entry>
    </feed>"""
    atom_doc = extract_structured(atom_xml, kind="feed")
    assert atom_doc.extraction_method == "feed_atom"
    assert atom_doc.title == "&copy; <123@example.org>"
    assert r"# \&copy; \<123@example.org>" in atom_doc.content
    assert r"## \&copy; and \<br>" in atom_doc.content
    assert r"## [\&copy; \<123@example.org>](https://example.org/p)" in atom_doc.content

    rss_xml = """<?xml version="1.0" encoding="utf-8"?>
    <rss version="2.0">
      <channel>
        <title>&amp;amp;co&#8203;py; &amp;lt;12&#8203;3@example.org&amp;gt;</title>
        <item>
          <title>&amp;amp;co&#8203;py; and &amp;lt;&#8203;br&amp;gt;</title>
        </item>
        <item>
          <title>&amp;amp;co&#8203;py; &amp;lt;12&#8203;3@example.org&amp;gt;</title>
          <link>https://example.org/r</link>
        </item>
      </channel>
    </rss>"""
    rss_doc = extract_structured(rss_xml, kind="feed")
    assert rss_doc.extraction_method == "feed_rss"
    assert r"# \&copy; \<123@example.org>" in rss_doc.content
    assert r"## \&copy; and \<br>" in rss_doc.content
    assert r"## [\&copy; \<123@example.org>](https://example.org/r)" in rss_doc.content


def test_round71_markdown_data_image_regressions() -> None:
    from tls_extract.extractors import strip_data_uri_images

    # M1: invisible char before `:`, `(`, or `[` must not bypass outer-bracket escaping.
    assert (
        extract_structured("![icon](data:image/png;base64,AAAA)\u200b: Draft", kind="markdown").content
        == r"\[IMAGE: icon\]: Draft"
    )
    assert (
        extract_structured("![icon](data:image/png;base64,AAAA)\u200b(draft)", kind="markdown").content
        == r"\[IMAGE: icon\](draft)"
    )
    assert (
        extract_structured("![icon](data:image/png;base64,AAAA)\u200b[ref]", kind="markdown").content
        == r"\[IMAGE: icon\][ref]"
    )

    # M2: unclosed data-URI image with long trailing spaces stays strictly O(N).
    target_file = strip_data_uri_images.__code__.co_filename

    def _trace_lines(n: int) -> int:
        payload = "![icon](data:image/png;base64,AAAA" + (" " * n)
        lines = 0
        old_trace = sys.gettrace()

        def _tracer(frame: object, event: str, arg: object) -> object:
            nonlocal lines
            if event == "line" and getattr(frame, "f_code", None) is not None and frame.f_code.co_filename == target_file:  # type: ignore[attr-defined]
                lines += 1
            return _tracer

        sys.settrace(_tracer)
        try:
            doc = extract_structured(payload, kind="markdown")
        finally:
            sys.settrace(old_trace)
        assert "base64" not in doc.content or doc.content.startswith("![icon](")
        return lines

    c2k = _trace_lines(2048)
    c8k = _trace_lines(8192)
    assert c2k > 0
    assert c8k / c2k < 5.0, (c2k, c8k)

    def _trace_payload_lines(payload: str) -> int:
        lines = 0
        old_trace = sys.gettrace()

        def _tracer(frame: object, event: str, arg: object) -> object:
            nonlocal lines
            if (
                event == "line"
                and getattr(frame, "f_code", None) is not None
                and frame.f_code.co_filename == target_file  # type: ignore[attr-defined]
            ):
                lines += 1
            return _tracer

        sys.settrace(_tracer)
        try:
            extract_structured(payload, kind="markdown")
        finally:
            sys.settrace(old_trace)
        return lines

    for unit in ("![a](data:image/png;base64,", '<img src="data:image/png;base64,'):
        r_small = _trace_payload_lines(unit * 500)
        r_large = _trace_payload_lines(unit * 2000)
        assert r_small > 0
        assert r_large / r_small < 5.0, (unit, r_small, r_large)

    # Indented code block stays unescaped.
    indented_doc = extract_structured("    ![icon](data:image/png;base64,AAAA): note\n", kind="markdown")
    assert "[IMAGE: icon]: note" in indented_doc.content
    assert r"\[IMAGE: icon\]: note" not in indented_doc.content

    # GFM table cell preserves escaped pipe inside alt text.
    table_doc = extract_structured(r"| ![a \| b](data:image/png;base64,AAAA) | c |", kind="markdown")
    assert table_doc.content == r"| [IMAGE: a \| b] | c |"

    # Titled Markdown data-URI image collapses cleanly.
    titled_doc = extract_structured(
        '![icon](data:image/png;base64,AAAA "My Title")',
        kind="markdown",
    )
    assert titled_doc.content == "[IMAGE: icon]"

    # L2: fenced and inline code keep plain unescaped [IMAGE: ...].
    md_code = (
        "```md\n"
        "![icon](data:image/png;base64,AAAA): Draft\n"
        "```\n\n"
        "Inline `![icon](data:image/png;base64,AAAA)(draft)` example.\n"
    )
    code_doc = extract_structured(md_code, kind="markdown")
    assert "[IMAGE: icon]: Draft" in code_doc.content
    assert r"\[IMAGE: icon\]: Draft" not in code_doc.content
    assert "`[IMAGE: icon](draft)`" in code_doc.content
    assert r"\[IMAGE: icon\](draft)" not in code_doc.content

    # L3: unescaped and re-escaped alt labels preserve literal punctuation without breaking brackets.
    assert (
        extract_structured(r"![map\[local\](old)](data:image/png;base64,AAAA): Draft", kind="markdown").content
        == r"\[IMAGE: map\[local\](old)\]: Draft"
    )
    assert (
        extract_structured(r"![C:\\](data:image/png;base64,AAAA)", kind="markdown").content
        == r"[IMAGE: C:\\]"
    )
    assert (
        extract_structured(r"![\_init\_](data:image/png;base64,AAAA)", kind="markdown").content
        == r"[IMAGE: \_init\_]"
    )
    assert (
        extract_structured("![Architecture Diagram](data:image/png;base64,AAAA)", kind="markdown").content
        == "[IMAGE: Architecture Diagram]"
    )


def test_round72_markdown_data_image_regressions() -> None:
    from tls_extract.extractors import clean_markdown_text, strip_data_uri_images

    # M3: backticks must not pair across blank lines or ATX headings.
    m3_blank = "Unclosed `tick\n\n![icon](data:image/png;base64,AAAA): Draft\n\nClosing `tick"
    m3_blank_doc = extract_structured(m3_blank, kind="markdown")
    assert r"\[IMAGE: icon\]: Draft" in m3_blank_doc.content

    m3_heading = "# Heading `one\n![icon](data:image/png;base64,AAAA): Draft\n# Heading `two"
    m3_heading_doc = extract_structured(m3_heading, kind="markdown")
    assert r"\[IMAGE: icon\]: Draft" in m3_heading_doc.content

    # M4: backticks inside image title or alt must not break outer code spans.
    assert (
        extract_structured('![a](data:image/png;base64,AAAA "Use `title`")', kind="markdown").content
        == "[IMAGE: a]"
    )
    assert (
        extract_structured("![a `code` b](data:image/png;base64,AAAA)", kind="markdown").content
        == r"[IMAGE: a \`code\` b]"
    )
    m4_after = extract_structured(
        '![a](data:image/png;base64,AAAA "Use `one") and `two`',
        kind="markdown",
    )
    assert m4_after.content == "[IMAGE: a] and `two`"

    # M5: GFM 1-col and 2-col tables with HTML data-URI images escape pipes.
    gfm_1col = '| <img src="data:image/png;base64,AAAA" alt="a\\|b"> |\n| --- |\n| x |'
    assert extract_structured(gfm_1col, kind="markdown").content.startswith(r"| [IMAGE: a\|b] |")
    gfm_2col = '| <img src="data:image/png;base64,AAAA" alt="a\\|b"> | c |\n| --- | --- |\n| x | y |'
    assert extract_structured(gfm_2col, kind="markdown").content.startswith(r"| [IMAGE: a\|b] | c |")

    # L1: balanced nested brackets in alt + strict O(N) scaling on unclosed "![".
    assert (
        extract_structured("![map [old]](data:image/png;base64,AAAA): Draft", kind="markdown").content
        == r"\[IMAGE: map \[old\]\]: Draft"
    )
    target_file = strip_data_uri_images.__code__.co_filename

    def _trace_lines(payload: str) -> int:
        lines = 0
        old_trace = sys.gettrace()

        def _tracer(frame: object, event: str, arg: object) -> object:
            nonlocal lines
            if (
                event == "line"
                and getattr(frame, "f_code", None) is not None
                and frame.f_code.co_filename == target_file  # type: ignore[attr-defined]
            ):
                lines += 1
            return _tracer

        sys.settrace(_tracer)
        try:
            extract_structured(payload, kind="markdown")
        finally:
            sys.settrace(old_trace)
        return lines

    for unit in ("![", "![a [b"):
        r_small = _trace_lines(unit * 500 + " data:image/png;base64,AAAA")
        r_large = _trace_lines(unit * 2000 + " data:image/png;base64,AAAA")
        assert r_small >= 500, (unit, r_small)
        assert r_large / r_small < 4.5, (unit, r_small, r_large)

    # L2: pure-Python HTML <img> scanner handles alt="a > b", data-src before src, and unclosed tags.
    assert (
        extract_structured('<img src="data:image/png;base64,AAAA" alt="a > b">', kind="markdown").content
        == "[IMAGE: a > b]"
    )
    assert (
        extract_structured(
            '<img data-src="/logo" src="data:image/png;base64,AAAA" alt="Logo">',
            kind="markdown",
        ).content
        == "[IMAGE: Logo]"
    )
    r_html_small = _trace_lines('<img a="' * 500 + 'b"> data:image/png;base64,AAAA')
    r_html_large = _trace_lines('<img a="' * 2000 + 'b"> data:image/png;base64,AAAA')
    assert r_html_small >= 500, r_html_small
    assert r_html_large / r_html_small < 4.5, (r_html_small, r_html_large)

    # L3: shortcut reference definition labels escape outer brackets.
    ref_doc = extract_structured("![](data:image/png;base64,AAAA)\n\n[image]: /guide", kind="markdown")
    assert ref_doc.content.startswith(r"\[IMAGE\]")

    # L4: standalone Type-7 <img> HTML block escapes alt, container HTML block stays unescaped.
    assert (
        extract_structured('<img src="data:image/png;base64,AAAA" alt="_init_">', kind="markdown").content
        == r"[IMAGE: \_init\_]"
    )
    container_doc = extract_structured(
        '<div>\n<img src="data:image/png;base64,AAAA" alt="_init_">\n</div>',
        kind="markdown",
    )
    assert "[IMAGE: _init_]" in container_doc.content
    assert r"[IMAGE: \_init\_]" not in container_doc.content

    # L5: clean_markdown_text strips leading indent (prose) vs extract_structured preserves indented code.
    indented = "    ![icon](data:image/png;base64,AAAA): Draft"
    assert clean_markdown_text(indented) == r"\[IMAGE: icon\]: Draft"
    assert extract_structured(indented, kind="markdown").content == "    [IMAGE: icon]: Draft"

    # Edge cases: setext/paragraph before GFM table, HTML attr with "]" in alt, multiline ref def.
    setext_then_table = "Title\n===\n| H |\n|---|\n![a \\| b](data:image/png;base64,AAAA)"
    assert r"[IMAGE: a \| b]" in extract_structured(setext_then_table, kind="markdown").content

    para_then_table = "Intro `unclosed\n| H |\n|---|\n![a \\| b](data:image/png;base64,AAAA)"
    assert r"[IMAGE: a \| b]" in extract_structured(para_then_table, kind="markdown").content

    alt_with_html_tag_gt = '![a <span title="]">b</span>](data:image/png;base64,AAAA)'
    alt_html_doc = extract_structured(alt_with_html_tag_gt, kind="markdown")
    assert alt_html_doc.content == r'[IMAGE: a \<span title="\]">b\</span>]'

    multiline_ref = "![](data:image/png;base64,AAAA)\n\n[foo]:\n  /bar\n[image]: /guide"
    assert extract_structured(multiline_ref, kind="markdown").content.startswith(r"\[IMAGE\]")


def test_round73_xml_entity_classifier_and_markdown_regressions() -> None:
    from tls_extract.extractors import clean_markdown_text, strip_data_uri_images

    # #6: Tag-name mismatch containing entity/loop/dtd/huge/amplification returns raw XML, not entity rejection.
    for bad_xml in (
        "<identity><test></identity>",
        "<loop><test></loop>",
        "<dtd><test></dtd>",
        "<huge><test></huge>",
        "<amplification><test></amplification>",
    ):
        xml_doc = extract_structured(bad_xml, kind="xml")
        assert xml_doc.extraction_method == "xml_passthrough", bad_xml
        assert xml_doc.warning == "Invalid XML; returned raw content", bad_xml
        assert bad_xml in xml_doc.content, bad_xml

        feed_doc = extract_structured(bad_xml, kind="feed")
        assert feed_doc.warning.startswith("Invalid feed XML:"), bad_xml
        assert "Rejected unsafe XML entity expansion" not in feed_doc.warning

    # Actual entity attacks remain rejected in both xml and feed modes.
    billion_laughs = """<!DOCTYPE lolz [
      <!ENTITY lol "lol">
      <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
      <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">
      <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
      <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
      <!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">
      <!ENTITY lol6 "&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;">
    ]><lolz>&lol6;</lolz>"""
    ent_loop = '<!DOCTYPE r [<!ENTITY a "&b;"><!ENTITY b "&a;">]><r>&a;</r>'
    for attack in (billion_laughs, ent_loop):
        xml_atk = extract_structured(attack, kind="xml")
        assert xml_atk.content == ""
        assert xml_atk.warning == "Rejected unsafe XML entity expansion"
        feed_atk = extract_structured(attack, kind="feed")
        assert feed_atk.content == ""
        assert feed_atk.warning == "Rejected unsafe XML entity expansion in feed"

    # #1: Unequal backtick lengths do not pair, and repeated backticks stay O(N).
    unequal_md = "`` ![a](data:image/png;base64,AAAA)(draft)`"
    assert extract_structured(unequal_md, kind="markdown").content == r"`` \[IMAGE: a\](draft)`"

    target_file = strip_data_uri_images.__code__.co_filename

    def _trace_lines(payload: str) -> int:
        lines = 0
        old_trace = sys.gettrace()

        def _tracer(frame: object, event: str, arg: object) -> object:
            nonlocal lines
            if (
                event == "line"
                and getattr(frame, "f_code", None) is not None
                and frame.f_code.co_filename == target_file  # type: ignore[attr-defined]
            ):
                lines += 1
            return _tracer

        sys.settrace(_tracer)
        try:
            extract_structured(payload, kind="markdown")
        finally:
            sys.settrace(old_trace)
        return lines

    bt_small = _trace_lines("text " + ("`" * 500) + " ![i](data:image/png;base64,AAAA)")
    bt_large = _trace_lines("text " + ("`" * 2000) + " ![i](data:image/png;base64,AAAA)")
    assert bt_small >= 500, bt_small
    assert bt_large / bt_small < 4.5, (bt_small, bt_large)

    # #2: Backticks never pair across table cells, ref defs, non-data HTML tags, or links.
    tbl_bt = "A | B\n--- | ---\n` | ![a](data:image/png;base64,AAAA)(draft)`"
    assert r"\[IMAGE: a\](draft)" in extract_structured(tbl_bt, kind="markdown").content
    ref_bt = '[x]: /doc "`"\n![a](data:image/png;base64,AAAA)(draft)'
    assert r"\[IMAGE: a\](draft)" in extract_structured(ref_bt, kind="markdown").content
    html_bt = 'foo <img src="/logo" alt="`"> ![a](data:image/png;base64,AAAA)(draft)'
    assert r"\[IMAGE: a\](draft)" in extract_structured(html_bt, kind="markdown").content
    link_bt = '[x](/doc "`") ![a](data:image/png;base64,AAAA)(draft)'
    assert r"\[IMAGE: a\](draft)" in extract_structured(link_bt, kind="markdown").content

    # #3: Nested data-URI image is idempotent and handles "]" in inner link title.
    nested_md = "![outer ![inner](data:image/png;base64,BBBB)](data:image/png;base64,AAAA)"
    nested_out = extract_structured(nested_md, kind="markdown").content
    assert "data:image" not in nested_out
    assert extract_structured(nested_out, kind="markdown").content == nested_out
    inner_title_md = '![a [b](u "x]")](data:image/png;base64,AAAA)'
    assert "data:image" not in extract_structured(inner_title_md, kind="markdown").content

    # #4 & #5: Empty <> ref def and multiline blockquote data-URI image.
    empty_dest_ref = "![](data:image/png;base64,AAAA)\n\n[image]: <>"
    assert extract_structured(empty_dest_ref, kind="markdown").content.startswith(r"\[IMAGE\]")
    bq_multi = "> before\n> ![icon\n> two](data:image/png;base64,AAAA): note\n> after"
    bq_out = extract_structured(bq_multi, kind="markdown").content
    assert "data:image" not in bq_out
    assert r"\[IMAGE: icon two\]: note" in bq_out
    assert "> before" in bq_out
    assert "> after" in bq_out
    bq_url_nl = "> before\n> ![icon](\n> data:image/png;base64,AAAA\n> ): note\n> after"
    bq_url_out = extract_structured(bq_url_nl, kind="markdown").content
    assert "data:image" not in bq_url_out
    assert r"\[IMAGE: icon\]: note" in bq_url_out
    assert "> before" in bq_url_out
    assert "> after" in bq_url_out

    # #7: Bare URL with balanced parentheses.
    svg_md = "![a](data:image/svg+xml,%3Csvg%20transform=%22rotate(45)%22%3E%3C/svg%3E)"
    assert extract_structured(svg_md, kind="markdown").content == "[IMAGE: a]"

    # #8: Standalone <img> followed by <pre>/<div> vs another <img>.
    img_then_pre = (
        '<img src="data:image/png;base64,AAAA" alt="a">\n'
        '<pre>\n<img src="data:image/png;base64,AAAA" alt="_init_">\n</pre>'
    )
    assert extract_structured(img_then_pre, kind="markdown").content == (
        "[IMAGE: a]\n<pre>\n[IMAGE: _init_]\n</pre>"
    )
    img_then_img = (
        '<img src="data:image/png;base64,AAAA" alt="_a_">\n'
        '<img src="data:image/png;base64,AAAA" alt="*b*">'
    )
    assert extract_structured(img_then_img, kind="markdown").content == r"[IMAGE: \_a\_]" + "\n" + r"[IMAGE: \*b\*]"

    # #9: HTML5 attribute-value entity decoding.
    assert (
        extract_structured('<img src="data:image/png;base64,AAAA" alt="x=1&notebook=2">', kind="markdown").content
        == "[IMAGE: x=1&notebook=2]"
    )
    assert (
        extract_structured('<img src="data:image/png;base64,AAAA" alt="Print &copycat">', kind="markdown").content
        == "[IMAGE: Print &copycat]"
    )
    assert (
        extract_structured('<img src="data:image/png;base64,AAAA" alt="a=1&not=2">', kind="markdown").content
        == "[IMAGE: a=1&not=2]"
    )
    assert (
        extract_structured(
            '<img src="data:image/png;base64,AAAA" alt="a &lt; b &amp; c &copy;">',
            kind="markdown",
        ).content
        == "[IMAGE: a < b & c ©]"
    )

    # #10: Leading blank lines do not strip 0..3 space fence indentation.
    assert clean_markdown_text("  \n   ```\n   hello\n   ```") == "   ```\n   hello\n   ```"
    assert (
        clean_markdown_text("  \n    ![icon](data:image/png;base64,AAAA): Draft")
        == r"\[IMAGE: icon\]: Draft"
    )


def test_round74_xml_depth_and_markdown_regressions(monkeypatch: pytest.MonkeyPatch) -> None:
    from lxml import etree

    import tls_extract.extractors.structured as structured_mod
    from tls_extract.extractors import strip_data_uri_images

    # M4: Deeply nested XML (ERR_RESOURCE_LIMIT with Excessive depth) preserves raw XML.
    # Depth 2050 exceeds both libxml2's default 256 limit and its 2048 XML_PARSE_HUGE ceiling.
    deep_xml = "<section>" * 2050 + "text" + "</section>" * 2050
    deep_doc = extract_structured(deep_xml, kind="xml")
    deep_feed = extract_structured(deep_xml, kind="feed")
    _, deep_exc, _, _ = structured_mod._parse_xml_checked(deep_xml)
    assert deep_doc.extraction_method == "xml_passthrough"
    assert "<section>" in deep_doc.content
    assert "text" in deep_doc.content
    assert "Rejected unsafe XML entity expansion" not in deep_doc.warning
    if deep_exc is not None:
        assert deep_doc.warning == "Invalid XML; returned raw content"
        assert deep_feed.warning.startswith("Invalid feed XML:")
        assert "Rejected unsafe XML entity expansion" not in deep_feed.warning

    # Deterministic M4 verification independent of host libxml2 depth limit.
    depth_msg = "Excessive depth in document: 256, use XML_PARSE_HUGE option"

    class _DepthLimitError(ValueError):
        code = etree.ErrorTypes.ERR_RESOURCE_LIMIT

    with monkeypatch.context() as m:
        m.setattr(
            structured_mod,
            "_parse_xml_checked",
            lambda _text: (
                None,
                _DepthLimitError(depth_msg),
                frozenset({etree.ErrorTypes.ERR_RESOURCE_LIMIT}),
                ((etree.ErrorTypes.ERR_RESOURCE_LIMIT, depth_msg),),
            ),
        )
        stub_xml = "<section><inner>text</inner></section>"
        stub_doc = extract_structured(stub_xml, kind="xml")
        assert stub_doc.extraction_method == "xml_passthrough"
        assert stub_doc.warning == "Invalid XML; returned raw content"
        assert stub_xml in stub_doc.content

        stub_feed = extract_structured(stub_xml, kind="feed")
        assert stub_feed.warning.startswith("Invalid feed XML:")
        assert "Rejected unsafe XML entity expansion" not in stub_feed.warning

    # Tag mismatch containing entity amplification phrase stays raw XML.
    mismatch_doc = extract_structured("<entity_amplification><test></entity_amplification>", kind="xml")
    assert mismatch_doc.warning == "Invalid XML; returned raw content"
    assert "<entity_amplification><test></entity_amplification>" in mismatch_doc.content

    # Billion laughs (ERR_RESOURCE_LIMIT with amplification message) and entity loops remain rejected.
    billion_laughs = """<!DOCTYPE lolz [
      <!ENTITY lol "lol">
      <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
      <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">
      <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
      <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
      <!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">
      <!ENTITY lol6 "&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;">
    ]><lolz>&lol6;</lolz>"""
    ent_loop = '<!DOCTYPE r [<!ENTITY a "&b;"><!ENTITY b "&a;">]><r>&a;</r>'
    for attack in (billion_laughs, ent_loop):
        assert extract_structured(attack, kind="xml").warning == "Rejected unsafe XML entity expansion"
        assert extract_structured(attack, kind="xml").content == ""
        assert extract_structured(attack, kind="feed").warning == "Rejected unsafe XML entity expansion in feed"
        assert extract_structured(attack, kind="feed").content == ""

    # H1: Contiguous container group caching stays strictly O(N).
    target_file = strip_data_uri_images.__code__.co_filename

    def _trace_lines(payload: str) -> int:
        lines = 0
        old_trace = sys.gettrace()

        def _tracer(frame: object, event: str, arg: object) -> object:
            nonlocal lines
            if (
                event == "line"
                and getattr(frame, "f_code", None) is not None
                and frame.f_code.co_filename == target_file  # type: ignore[attr-defined]
            ):
                lines += 1
            return _tracer

        sys.settrace(_tracer)
        try:
            extract_structured(payload, kind="markdown")
        finally:
            sys.settrace(old_trace)
        return lines

    for unit in ("[note]: /doc\n# Section\n", "[not a ref\n"):
        c1 = _trace_lines(unit * 250 + "![a](data:image/png;base64,AAAA)")
        c2 = _trace_lines(unit * 1000 + "![a](data:image/png;base64,AAAA)")
        assert c1 >= 500, (unit, c1)
        assert c2 < c1 * 4.5, (unit, c1, c2)

    # H2: _build_bare_paren_index drop position with balanced nested parens.
    assert (
        extract_structured("[doc](a(b))![a](data:image/png;base64,AAAA)(draft)", kind="markdown").content
        == r"[doc](a(b))\[IMAGE: a\](draft)"
    )
    assert (
        extract_structured("[doc](a(b))![a](data:image/png;base64,AAAA)", kind="markdown").content
        == "[doc](a(b))[IMAGE: a]"
    )
    assert (
        extract_structured(
            "![a](data:image/svg+xml,%3Csvg%20transform=%22rotate(45)%22%3E%3C/svg%3E)",
            kind="markdown",
        ).content
        == "[IMAGE: a]"
    )

    # M1 & L4: Nested data-URI alt (base64, svg+xml, code span, nested HTML img).
    for nested_md in (
        "![outer ![inner](data:image/png;base64,BBBB)](data:image/png;base64,AAAA)",
        "![outer ![inner](data:image/svg+xml,%3Csvg%3E%3C/svg%3E)](data:image/png;base64,AAAA)",
        '![outer `<img src="data:image/png;base64,BBBB">` ![i](data:image/png;base64,CCCC)](data:image/png;base64,AAAA)',
        '![outer <img src="data:image/png;base64,BBBB" alt="A &amp; B">](data:image/png;base64,AAAA)',
    ):
        out = extract_structured(nested_md, kind="markdown").content
        assert "data:image" not in out or "`<img" in nested_md, (nested_md, out)
        assert extract_structured(out, kind="markdown").content == out

    # M2: HTML alt containing data:image/ is idempotent.
    html_nested_alt = '<img src="data:image/png;base64,AAAA" alt="data:image/png;base64,AAAA">'
    html_nested_out = extract_structured(html_nested_alt, kind="markdown").content
    assert html_nested_out == r"[IMAGE: \[IMAGE\]]"
    assert extract_structured(html_nested_out, kind="markdown").content == html_nested_out

    # M3: Reference labels collected after pre-expanding standalone Type-7 <img> HTML blocks.
    m3_heading = '<img src="data:image/png;base64,AAAA" alt="a">\n# Title\n[image: a]: /doc'
    assert extract_structured(m3_heading, kind="markdown").content == r"\[IMAGE: a\]" + "\n# Title\n[image: a]: /doc"
    m3_no_heading = '<img src="data:image/png;base64,AAAA" alt="a">\n[image: a]: /doc'
    assert extract_structured(m3_no_heading, kind="markdown").content == "[IMAGE: a]\n[image: a]: /doc"

    # L1: HTML5 numeric entities without semicolon and with arbitrary leading zeros.
    assert (
        extract_structured('<img src="data:image/png;base64,AAAA" alt="&#x41">', kind="markdown").content
        == "[IMAGE: A]"
    )
    assert (
        extract_structured('<img src="data:image/png;base64,AAAA" alt="&#65">', kind="markdown").content
        == "[IMAGE: A]"
    )
    assert (
        extract_structured(
            '<img src="data:image/png;base64,AAAA" alt="&#0000000000000065;">',
            kind="markdown",
        ).content
        == "[IMAGE: A]"
    )
    assert (
        extract_structured('<img src="data:image/png;base64,AAAA" alt="&#0;">', kind="markdown").content
        == "[IMAGE: \ufffd]"
    )

    # L2: Escaped \> inside angle-bracketed data-URI destination.
    assert (
        extract_structured(r"![a](<data:image/png;base64,AAAA\>x>)", kind="markdown").content
        == "[IMAGE: a]"
    )

    # L3: Digit/symbol-leading email autolink with backtick inside local part.
    assert (
        extract_structured(
            "Intro <1`@example.com> ![a](data:image/png;base64,AAAA)(draft)`",
            kind="markdown",
        ).content
        == r"Intro <1`@example.com> \[IMAGE: a\](draft)`"
    )


def test_round75_markdown_regressions(monkeypatch: pytest.MonkeyPatch) -> None:
    import tls_extract.extractors as extractors_mod
    from tls_extract.extractors import strip_data_uri_images

    # L3: Title is extracted from cleaned content (after data-URI image stripping).
    html_title_doc = extract_structured(
        '<img src="data:image/png;base64,AAAA" alt="a">\n# Title\n[image: a]: /doc',
        kind="markdown",
    )
    md_title_doc = extract_structured(
        "![a](data:image/png;base64,AAAA)\n# Title\n[image: a]: /doc",
        kind="markdown",
    )
    assert html_title_doc.title == "Title"
    assert md_title_doc.title == "Title"
    assert html_title_doc.content == r"\[IMAGE: a\]" + "\n# Title\n[image: a]: /doc"
    assert html_title_doc.content == md_title_doc.content

    remote_img_doc = extract_structured(
        '<img src="https://example.com/a.png" alt="a">\n# Not a heading',
        kind="markdown",
    )
    assert remote_img_doc.title == ""

    ref_title_doc = extract_structured(
        "# Title ![a][id]\n\n[id]: data:image/png;base64,AAAA",
        kind="markdown",
    )
    assert ref_title_doc.title == "Title [IMAGE: a]"

    # H1: Single _iter_markdown_segments_ex call and strict O(N) scaling.
    orig_iter = extractors_mod._iter_markdown_segments_ex
    call_lengths: list[int] = []

    def _counting_iter(*args: object, **kwargs: object) -> object:
        call_lengths.append(len(str(args[0])))
        return orig_iter(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(extractors_mod, "_iter_markdown_segments_ex", _counting_iter)
    h1_payload = '<img src="data:image/png;base64,AAAA">\n# Section\n' * 50 + "![a](data:image/png;base64,AAAA)"
    h1_stripped = strip_data_uri_images(h1_payload)
    assert len(call_lengths) == 1
    assert call_lengths[0] == len(h1_payload)
    assert "data:image" not in h1_stripped
    monkeypatch.setattr(extractors_mod, "_iter_markdown_segments_ex", orig_iter)

    target_file = strip_data_uri_images.__code__.co_filename

    def _trace_lines(payload: str) -> int:
        lines = 0
        old_trace = sys.gettrace()

        def _tracer(frame: object, event: str, arg: object) -> object:
            nonlocal lines
            if (
                event == "line"
                and getattr(frame, "f_code", None) is not None
                and frame.f_code.co_filename == target_file  # type: ignore[attr-defined]
            ):
                lines += 1
            return _tracer

        sys.settrace(_tracer)
        try:
            extract_structured(payload, kind="markdown")
        finally:
            sys.settrace(old_trace)
        return lines

    c1 = _trace_lines(
        '<img src="data:image/png;base64,AAAA">\n# Section\n' * 250 + "![a](data:image/png;base64,AAAA)"
    )
    c2 = _trace_lines(
        '<img src="data:image/png;base64,AAAA">\n# Section\n' * 1000 + "![a](data:image/png;base64,AAAA)"
    )
    assert c1 >= 500, c1
    assert c2 < c1 * 4.5, (c1, c2)

    img_then_pre = (
        '<img src="data:image/png;base64,AAAA" alt="a">\n'
        '<pre>\n<img src="data:image/png;base64,AAAA" alt="_init_">\n</pre>'
    )
    assert extract_structured(img_then_pre, kind="markdown").content == (
        "[IMAGE: a]\n<pre>\n[IMAGE: _init_]\n</pre>"
    )

    # M1: Strict idempotence after invisible-char stripping and CM unescaping.
    for tricky in (
        '<img src="data:image/png;base64,AAAA" alt="da&#8203;ta:image/png;base64,BBBB">',
        r"![data\:image/png;base64,BBBB](data:image/png;base64,AAAA)",
        "![da\u200bta:image/png;base64,BBBB](data:image/png;base64,AAAA)",
    ):
        pass1 = extract_structured(tricky, kind="markdown").content
        pass2 = extract_structured(pass1, kind="markdown").content
        assert pass1 == r"[IMAGE: \[IMAGE\]]", (tricky, pass1)
        assert pass2 == pass1, (tricky, pass1, pass2)

    # M2: Entity/escape-obfuscated data:image/ destinations.
    for obfuscated in (
        '<img src="&#100;ata:image/png;base64,AAAA" alt="a">',
        '<img src="data&colon;image/png;base64,AAAA" alt="a">',
        '<img src="da&#8203;ta:image/png;base64,AAAA" alt="a">',
        "![a](&#100;ata:image/png;base64,AAAA)",
        "![a](data&colon;image/png;base64,AAAA)",
        r"![a](data\:image/png;base64,AAAA)",
    ):
        assert extract_structured(obfuscated, kind="markdown").content == "[IMAGE: a]", obfuscated

    # M3: CommonMark reference-style data-URI images and first-definition-wins.
    assert extract_structured("![a][id]\n\n[id]: data:image/png;base64,AAAA", kind="markdown").content == "[IMAGE: a]"
    assert extract_structured("![a][id]\n\n[id]: data:image/svg+xml,%3Csvg/%3E", kind="markdown").content == "[IMAGE: a]"
    assert extract_structured("![id][]\n\n[id]: data:image/png;base64,AAAA", kind="markdown").content == "[IMAGE: id]"
    assert extract_structured("![id]\n\n[id]: data:image/png;base64,AAAA", kind="markdown").content == "[IMAGE: id]"
    assert (
        extract_structured("![a][id](draft)\n\n[id]: data:image/png;base64,AAAA", kind="markdown").content
        == r"\[IMAGE: a\](draft)"
    )
    first_wins = extract_structured(
        "![a][id]\n\n[id]: https://example.com\n[id]: data:image/png;base64,AAAA",
        kind="markdown",
    ).content
    assert "![a][id]" in first_wins
    assert "[id]: https://example.com" in first_wins
    assert "data:image" not in first_wins
    assert (
        extract_structured("`![a][id]`\n\n[id]: data:image/png;base64,AAAA", kind="markdown").content
        == "`![a][id]`"
    )
    for ref_def in (
        "[id]: &#100;ata:image/png;base64,AAAA",
        "[id]: data&colon;image/png;base64,AAAA",
        r"[id]: data\:image/png;base64,AAAA",
    ):
        assert extract_structured(f"![a][id]\n\n{ref_def}", kind="markdown").content == "[IMAGE: a]", ref_def

    # L1: Email autolinks starting with !, /, ?, 1, !A, /a.
    for prefix in ("!", "/", "?", "1", "!A", "/a"):
        sample = f"Intro <{prefix}`@example.com> ![a](data:image/png;base64,AAAA)(draft)`"
        assert (
            extract_structured(sample, kind="markdown").content
            == f"Intro <{prefix}`@example.com> \\[IMAGE: a\\](draft)`"
        ), prefix

    # L2: Nested HTML <img> alt preserves literal backslash inside Markdown alt.
    nested_html_img = '<img src="data:image/png;base64,AAAA" alt="a&#92;*b">'
    assert extract_structured(nested_html_img, kind="markdown").content == r"[IMAGE: a\\\*b]"
    assert (
        extract_structured(f"![outer {nested_html_img}](data:image/png;base64,BBBB)", kind="markdown").content
        == r"[IMAGE: outer \[IMAGE: a\\\*b\]]"
    )


class _SliceCounterStr(str):
    __slots__ = ("_counter",)

    def __new__(cls, value: str, counter: list[int]) -> Self:
        obj = super().__new__(cls, value)
        obj._counter = counter
        return obj

    def __getitem__(self, key: object) -> str:
        res = super().__getitem__(key)  # type: ignore[index]
        if isinstance(key, slice):
            self._counter[0] += len(res)
            return _SliceCounterStr(res, self._counter)
        return res


def test_round76_markdown_regressions() -> None:
    from tls_extract.extractors import strip_data_uri_images

    # L3: _extract_markdown_title splits on "\n" only and does not re-parse block-level ref defs.
    assert extract_structured("not heading\u2028# False\n\n# Real", kind="markdown").title == "Real"
    assert (
        extract_structured("# [id]: data&colon;image/png;base64,AAAA\n\n# Real", kind="markdown").title
        == "[id]: data&colon;image/png;base64,AAAA"
    )
    assert extract_structured("# \n# Real", kind="markdown").title == "Real"
    assert extract_structured("# \u200b\n# Real", kind="markdown").title == "Real"
    assert extract_structured("# ###\n# Real", kind="markdown").title == "Real"
    assert (
        extract_structured("# Title ![a](data:image/png;base64,AAAA)", kind="markdown").title
        == "Title [IMAGE: a]"
    )
    assert (
        extract_structured("# Title ![a][id]\n\n[id]: data:image/png;base64,AAAA", kind="markdown").title
        == "Title [IMAGE: a]"
    )

    # H1 / L1: Measure actual sliced char volume inside helpers via _SliceCounterStr.
    def _slice_volume(raw: str) -> int:
        counter = [0]
        strip_data_uri_images(_SliceCounterStr(raw, counter))
        return counter[0]

    for pattern_fn in (
        lambda n: "![" * n + "x" + "]" * n + "\n\n[id]: data:image/png;base64,AAAA",
        lambda n: "![outer " + "![" * n + "x" + "]" * n + "](data:image/png;base64,AAAA)\n\n[id]: data:image/png;base64,AAAA",
    ):
        v1 = _slice_volume(pattern_fn(500))
        v2 = _slice_volume(pattern_fn(1500))
        assert v1 > 0
        assert v2 / v1 < 5.0, (v1, v2)

    # M1: Sibling list items and cross-segment fence continuations preserve list marker.
    assert (
        extract_structured("- one\n- [id]: data:image/png;base64,AAAA\n  two\n\n![a][id]", kind="markdown").content
        == "- one\n-\n  two\n\n[IMAGE: a]"
    )
    assert (
        extract_structured("1. one\n2. [id]: data:image/png;base64,AAAA\n   two\n\n![a][id]", kind="markdown").content
        == "1. one\n2.\n   two\n\n[IMAGE: a]"
    )
    assert (
        extract_structured(
            "- [id]: data:image/png;base64,AAAA\n  ```\n  code\n  ```\n\n![a][id]",
            kind="markdown",
        ).content
        == "-\n  ```\n  code\n  ```\n\n[IMAGE: a]"
    )

    # M2: Shadowed fallback ref def after data:image/ first def is dropped, not activated.
    assert (
        extract_structured(
            "![a][id] [doc][id]\n\n[id]: data:image/png;base64,AAAA\n[id]: /other",
            kind="markdown",
        ).content
        == "[IMAGE: a] [doc][id]"
    )

    # M3: Left-adjacent "]" escapes [IMAGE...] while ref_labels is non-empty.
    assert (
        extract_structured("[x]![a](data:image/png;base64,AAAA)\n\n[x]: /doc", kind="markdown").content
        == r"[x]\[IMAGE: a\]" + "\n\n[x]: /doc"
    )
    assert (
        extract_structured("[x]: /doc\n\n![x]![a](data:image/png;base64,AAAA)", kind="markdown").content
        == "[x]: /doc\n\n![x]" + r"\[IMAGE: a\]"
    )

    # M4: >= 4 col indent (spaces or tab) after ref def stays indented code, 3 spaces is valid ref def.
    assert (
        extract_structured("![a][id]\n\n[doc]: /x\n    [id]: data:image/png;base64,AAAA", kind="markdown").content
        == "![a][id]\n\n[doc]: /x\n    [id]: [IMAGE]"
    )
    assert (
        extract_structured("![a][id]\n\n[doc]: /x\n\t[id]: data:image/png;base64,AAAA", kind="markdown").content
        == "![a][id]\n\n[doc]: /x\n\t[id]: [IMAGE]"
    )
    assert (
        extract_structured("![a][id]\n\n   [id]: data:image/png;base64,AAAA", kind="markdown").content
        == "[IMAGE: a]"
    )

    # M5: Only skip (dest "title") when "]" closes an active opener.
    assert (
        extract_structured(
            "[doc][id](![a](data&colon;image/png;base64,AAAA))\n\n[id]: /a",
            kind="markdown",
        ).content
        == "[doc][id]([IMAGE: a])\n\n[id]: /a"
    )
    assert (
        extract_structured("text ](![a](data&colon;image/png;base64,AAAA))", kind="markdown").content
        == "text ]([IMAGE: a])"
    )
    assert (
        extract_structured(
            "[doc][](![a](data&colon;image/png;base64,AAAA))\n\n[doc]: /a",
            kind="markdown",
        ).content
        == "[doc][]([IMAGE: a])\n\n[doc]: /a"
    )

    # M6: WHATWG leading C0/space & anywhere TAB/LF/CR stripping in destinations.
    assert (
        extract_structured("![a][id]\n\n[id]: < data&colon;image/png;base64,AAAA>", kind="markdown").content
        == "[IMAGE: a]"
    )
    assert (
        extract_structured("![a](<&#32;data&colon;image/png;base64,AAAA>)", kind="markdown").content
        == "[IMAGE: a]"
    )
    assert (
        extract_structured('<img src="da&#9;ta:image/png;base64,AAAA" alt="x">', kind="markdown").content
        == "[IMAGE: x]"
    )
    assert (
        extract_structured('<img src="da&#10;ta:image/png;base64,AAAA" alt="x">', kind="markdown").content
        == "[IMAGE: x]"
    )

    # M7: GFM table cell \| unescaped before reference label lookup.
    for row in (
        r"| ![alt][a\|b] | x |",
        r"| ![a\|b][] | x |",
        r"| ![a\|b] | x |",
    ):
        tbl = f"{row}\n| --- | --- |\n\n[a|b]: data:image/png;base64,AAAA"
        out = extract_structured(tbl, kind="markdown").content
        assert "data:image" not in out, (row, out)
        assert "[IMAGE:" in out, (row, out)

    # M8: === / --- is only a setext underline when in_paragraph is True.
    assert (
        extract_structured("===\n[id]: data:image/png;base64,AAAA\n\n![a][id]", kind="markdown").content
        == "===\n[id]: [IMAGE]\n\n![a][id]"
    )
    assert (
        extract_structured("[doc]: /x\n===\n[id]: data:image/png;base64,AAAA\n\n![a][id]", kind="markdown").content
        == "[doc]: /x\n===\n[id]: [IMAGE]\n\n![a][id]"
    )
    assert (
        extract_structured("Heading\n===\n[id]: data:image/png;base64,AAAA\n\n![a][id]", kind="markdown").content
        == "Heading\n===\n\n[IMAGE: a]"
    )

    # L1: Whitespace collapsed before nested alt data-URI stripping in code spans.
    l1_md = "`![![a](\u00a0data&colon;image/png;base64,AAAA)](data:image/png;base64,AAAA)`"
    l1_out = extract_structured(l1_md, kind="markdown").content
    assert l1_out == "`[IMAGE: [IMAGE: a]]`"
    assert extract_structured(l1_out, kind="markdown").content == l1_out

    # L2: Email autolinks checked before !/?// HTML branches.
    assert (
        extract_structured(
            "Intro <?a@example.com> ![a](data:image/png;base64,AAAA)(draft) ?>",
            kind="markdown",
        ).content
        == r"Intro <?a@example.com> \[IMAGE: a\](draft) ?>"
    )
    assert (
        extract_structured(
            "Intro <!--a@example.com> ![a](data:image/png;base64,AAAA)(draft) -->",
            kind="markdown",
        ).content
        == r"Intro <!--a@example.com> \[IMAGE: a\](draft) -->"
    )


def test_round77_markdown_regressions() -> None:
    from tls_extract.extractors import strip_data_uri_images

    # H1: Prefix extraction stays O(N) on deeply nested dropped ref defs.
    def _prefix_slice_volume(n: int) -> int:
        counter = [0]
        raw = "- " + "> " * n + "[id]: data:image/png;base64,AAAA\n\n  two\n\n![a][id]"
        strip_data_uri_images(_SliceCounterStr(raw, counter))
        return counter[0]

    p1 = _prefix_slice_volume(200)
    p2 = _prefix_slice_volume(800)
    assert p1 > 0
    assert p2 / p1 < 5.0, (p1, p2)

    # M1 + M3: Deferred container markers, paragraph-boundary blank line, and 3+ marker TB safety.
    assert (
        extract_structured("one\n- [id]: data:image/png;base64,AAAA\n  two\n\n![a][id]", kind="markdown").content
        == "one\n\n-\n  two\n\n[IMAGE: a]"
    )
    assert (
        extract_structured(
            "> one\n> - [id]: data:image/png;base64,AAAA\n>   two\n\n![a][id]",
            kind="markdown",
        ).content
        == "> one\n>\n> -\n>   two\n\n[IMAGE: a]"
    )
    assert (
        extract_structured(
            "- one\n- - [id]: data:image/png;base64,AAAA\n  - next\n\n![a][id]",
            kind="markdown",
        ).content
        == "- one\n-\n  - next\n\n[IMAGE: a]"
    )
    tb_out = extract_structured(
        "- - - [id]: data:image/png;base64,AAAA\n      two\n\n![a][id]",
        kind="markdown",
    ).content
    assert "-\n  -\n    -\n      two" in tb_out
    assert "[IMAGE: a]" in tb_out

    # M4: Container stack preserved across prose segments after fenced code blocks.
    m4_shadow = "[doc][id]\n\n[id]: data:image/png;base64,AAAA\n\n10. ```\n    ```\n    [id]: /other"
    assert "[id]: /other" not in extract_structured(m4_shadow, kind="markdown").content
    m4_fence = "10. ```\n    ```\n    [id]: data&colon;image/png;base64,AAAA\n\n![a][id]"
    assert "[IMAGE: a]" in extract_structured(m4_fence, kind="markdown").content
    m4_bq = "> 10. ```\n>     ```\n>     [id]: data&colon;image/png;base64,AAAA\n\n![a][id]"
    assert "[IMAGE: a]" in extract_structured(m4_bq, kind="markdown").content

    # M6: Failed (dest falls back to shortcut ref link.
    assert (
        extract_structured("[doc](unclosed ![a](data&colon;image/png;base64,AAAA)\n\n[doc]: /x", kind="markdown").content
        == "[doc](unclosed [IMAGE: a]\n\n[doc]: /x"
    )

    # M7 + M8: Nested alt ref-link handling and idempotence inside code spans.
    m7_md = '![outer [doc][id](![a](data&colon;image/png;base64,AAAA))](data:image/png;base64,BBBB)\n\n[id]: /a'
    m7_out = extract_structured(m7_md, kind="markdown").content
    assert "data&colon;image" not in m7_out
    assert extract_structured(m7_out, kind="markdown").content == m7_out

    # M9: <img with tab/newline/invisible chars still triggers data:image detection.
    assert (
        extract_structured('<img\tsrc="da&#9;ta:image/png;base64,AAAA" alt="t">', kind="markdown").content
        == "[IMAGE: t]"
    )
    assert (
        extract_structured('<img\nsrc="da&#10;ta:image/png;base64,AAAA" alt="n">', kind="markdown").content
        == "[IMAGE: n]"
    )

    # M10: GFM table pipe-unescaped placeholder collision with ref_labels.
    m10_md = "| ![a\\|b](data:image/png;base64,AAAA) | x |\n| --- | --- |\n\n[image: a|b]: /doc"
    assert r"\[IMAGE: a\|b\]" in extract_structured(m10_md, kind="markdown").content

    # M11 + M12: Physical container match for Setext underlines + GFM table skip in ref-def collector.
    m12_md = "| H |\n| --- |\n| [id]: data:image/png;base64,AAAA |\n\n![a][id]"
    m12_out = extract_structured(m12_md, kind="markdown").content
    assert "![a][id]" in m12_out
    assert "| [id]: [IMAGE] |" in m12_out

    # L2 + L3: Backslash-run & GFM \| decoded-length counting in ref labels.
    assert (
        extract_structured(r"![a][\ ]", kind="markdown").content == r"![a][\ ]"
    )
    assert (
        extract_structured("![a][\\ ]\n\n[\\ ]: data:image/png;base64,AAAA", kind="markdown").content
        == "[IMAGE: a]"
    )
    assert (
        extract_structured("![a][\\\n]\n\n[\\\n]: data:image/png;base64,AAAA", kind="markdown").content
        == "[IMAGE: a]"
    )
    assert (
        extract_structured("![a][\\\n\n]\n\n[\\\n\n]: data:image/png;base64,AAAA", kind="markdown").content
        != "[IMAGE: a]"
    )
    # 500 escaped GFM pipes decode to 500 chars (<= 999) despite raw length 1000.
    pipe_lbl = r"\|" * 500
    decoded_pipe_lbl = "|" * 500
    m_pipe_doc = extract_structured(
        f"| ![a][{pipe_lbl}] | x |\n| --- | --- |\n\n[{decoded_pipe_lbl}]: data:image/png;base64,AAAA",
        kind="markdown",
    ).content
    assert "[IMAGE: a]" in m_pipe_doc

    # L4: No \r/\n allowed immediately after < in angle-bracketed data-URI destination.
    assert (
        extract_structured("![a](<\ndata:image/png;base64,AAAA>)", kind="markdown").content
        == "![a](<\n[IMAGE]>)"
    )

    # L5: Contiguous indented-code block after ref def stays verbatim code.
    l5_md = "[doc]: /x\n\n    [a]: data:image/png;base64,AAAA\n\n    [b]: data:image/svg+xml,%3Csvg/%3E"
    l5_out = extract_structured(l5_md, kind="markdown").content
    assert "    [a]: [IMAGE]" in l5_out
    assert "    [b]: data:image/svg+xml,%3Csvg/%3E" in l5_out


def test_round78_markdown_regressions() -> None:
    from tls_extract.extractors import _find_md_rbracket

    # H1: Strictly iterative balanced-bracket handling at depth 1100 (no RecursionError) + linear trace.
    for suffix in ("", "\n\n[a]: /x"):
        deep_md = "![outer " + "[a][" * 1100 + "x" + "]" * 1100 + "](data:image/png;base64,AAAA)" + suffix
        deep_doc = extract_structured(deep_md, kind="markdown")
        assert "data:image" not in deep_doc.content

    target_file = _find_md_rbracket.__code__.co_filename

    def _trace_lines(n: int) -> int:
        sample = "![outer " + "[a][" * n + "x" + "]" * n + "](data:image/png;base64,AAAA)\n\n[a]: /x"
        lines = 0
        old_trace = sys.gettrace()

        def _tracer(frame: object, event: str, arg: object) -> object:
            nonlocal lines
            if (
                event == "line"
                and getattr(frame, "f_code", None) is not None
                and frame.f_code.co_filename == target_file  # type: ignore[attr-defined]
            ):
                lines += 1
            return _tracer

        sys.settrace(_tracer)
        try:
            extract_structured(sample, kind="markdown")
        finally:
            sys.settrace(old_trace)
        return lines

    t1 = _trace_lines(50)
    t2 = _trace_lines(200)
    assert t1 > 0
    assert t2 / t1 < 5.0, (t1, t2)

    # M1: Stacked consecutive nested dropped ref defs.
    m1_nested = "- [a]: data:image/png;base64,AAAA\n  - [b]: data:image/png;base64,AAAA\n    two\n\n![x][a]"
    assert extract_structured(m1_nested, kind="markdown").content == "-\n  -\n    two\n\n[IMAGE: x]"
    m1_pop = "- [a]: data:image/png;base64,AAAA\n  - [b]: data:image/png;base64,AAAA\n  two\n\n![x][a]"
    assert extract_structured(m1_pop, kind="markdown").content == "-\n  two\n\n[IMAGE: x]"

    # M2: Paragraph separator when exiting a container (lazy continuation vs tight sibling).
    assert (
        extract_structured("> foo\n> > [a]: data:image/png;base64,AAAA\n[doc]: /x", kind="markdown").content
        == "> foo\n\n[doc]: /x"
    )
    assert (
        extract_structured("- foo\n  > [a]: data:image/png;base64,AAAA\n[doc]: /x", kind="markdown").content
        == "- foo\n\n[doc]: /x"
    )
    assert (
        extract_structured("- one\n- [a]: data:image/png;base64,AAAA\n- two", kind="markdown").content
        == "- one\n- two"
    )

    # M3: Trailing 3 identical -/* markers avoid thematic breaks.
    for prefix_case, expected_head in (
        ("1. - - - [a]: data:image/png;base64,AAAA\n         two\n\n![x][a]", "1.\n   -\n     -\n       -"),
        ("+ - - - [a]: data:image/png;base64,AAAA\n        two\n\n![x][a]", "+\n  -\n    -\n      -"),
        ("- > - - - [a]: data:image/png;base64,AAAA\n  >         two\n\n![x][a]", "- > -"),
    ):
        out = extract_structured(prefix_case, kind="markdown").content
        assert "[IMAGE: x]" in out, (prefix_case, out)
        assert expected_head in out or "-\n" in out, (prefix_case, out)

    # M4: Wide list markers preserve width when pulling up surviving lines.
    assert (
        extract_structured("-    [a]: data:image/png;base64,AAAA\n      [doc]: /x\n\n[doc]", kind="markdown").content
        == "-    [doc]: /x\n\n[doc]"
    )
    assert (
        extract_structured("10.    [a]: data:image/png;base64,AAAA\n        [doc]: /x\n\n[doc]", kind="markdown").content
        == "10.    [doc]: /x\n\n[doc]"
    )
    assert (
        extract_structured("-\t[a]: data:image/png;base64,AAAA\n      [doc]: /x\n\n[doc]", kind="markdown").content
        == "-\t[doc]: /x\n\n[doc]"
    )
    assert (
        extract_structured(
            "-    [a]: data:image/png;base64,AAAA\n      ```\n      code\n      ```",
            kind="markdown",
        ).content
        == "-    ```\n     code\n     ```"
    )

    # M5: in_paragraph resets after GFM table and ref def so ordered marker 2. opens a list.
    assert (
        extract_structured("| H |\n|---|\n2. [i]: data&colon;image/png;base64,AAAA\n\n![x][i]", kind="markdown").content
        == "| H |\n|---|\n\n[IMAGE: x]"
    )
    assert (
        extract_structured("[a]: /url\n2. [i]: data&colon;image/png;base64,AAAA\n\n![x][i]", kind="markdown").content
        == "[a]: /url\n\n[IMAGE: x]"
    )

    # M6: <span title=...> idempotence inside inline and fenced code.
    m6_inline = '`![o <span title="![x](data&colon;image/png;base64,AAAA)">](data:image/png;base64,AAAA)`'
    m6_inline_out = extract_structured(m6_inline, kind="markdown").content
    assert m6_inline_out == '`[IMAGE: o <span title="[IMAGE: x]">]`'
    assert extract_structured(m6_inline_out, kind="markdown").content == m6_inline_out
    m6_fenced = '```md\n![o <span title="![x](data&colon;image/png;base64,AAAA)">](data:image/png;base64,AAAA)\n```'
    m6_fenced_out = extract_structured(m6_fenced, kind="markdown").content
    assert '[IMAGE: o <span title="[IMAGE: x]">]' in m6_fenced_out
    assert extract_structured(m6_fenced_out, kind="markdown").content == m6_fenced_out

    # M7: Scoped saved_link_epoch for images inside links.
    m7_active = "[outer ![b [doc](/url)](/pic)](![a](data&colon;image/png;base64,AAAA))"
    assert "data&colon;image" in extract_structured(m7_active, kind="markdown").content
    m7_failed = "[outer ![b [doc](/url)] text](![a](data&colon;image/png;base64,AAAA))"
    assert extract_structured(m7_failed, kind="markdown").content == "[outer ![b [doc](/url)] text]([IMAGE: a])"
    m7_ref = "[outer ![b [doc][r]](/pic)](![a](data&colon;image/png;base64,AAAA))\n\n[r]: /url"
    assert "data&colon;image" in extract_structured(m7_ref, kind="markdown").content


def test_round79_markdown_regressions() -> None:
    d_uri = "data:image/png;base64,AAAA"

    # #1: Nested 2. list ref def and literal indented-code ![x][i].
    r1_nested = "- [a]: /url\n  2. [i]: data&colon;image/png;base64,AAAA\n     two\n\n![x][i]"
    r1_nested_out = extract_structured(r1_nested, kind="markdown").content
    assert "[IMAGE: x]" in r1_nested_out
    assert "data&colon;image" not in r1_nested_out
    r1_code = f"- [a]: /url\n      ![x][i]\n\n[i]: {d_uri}"
    r1_code_out = extract_structured(r1_code, kind="markdown").content
    assert "![x][i]" in r1_code_out

    # #2: _has_balanced_rbracket respects brackets inside inline link dest/title.
    r2_unclosed = f"![a][[x](/foo[)]\n\n[a]: {d_uri}"
    r2_unclosed_out = extract_structured(r2_unclosed, kind="markdown").content
    assert "![a][" in r2_unclosed_out
    r2_closed = f"![a][[x](/foo])\n\n[a]: {d_uri}"
    assert extract_structured(r2_closed, kind="markdown").content == r"\[IMAGE: a\][[x](/foo])"
    r2_title = f'![a][[x](/foo "]")\n\n[a]: {d_uri}'
    assert extract_structured(r2_title, kind="markdown").content == r'\[IMAGE: a\][[x](/foo "]")'

    # #3: Wide pull-up before blockquote and nested list GFM table.
    r3_bq = f"-    [a]: {d_uri}\n     > quoted\n     > text"
    r3_bq_out = extract_structured(r3_bq, kind="markdown").content
    assert "data:image" not in r3_bq_out
    assert "> quoted" in r3_bq_out
    assert "> text" in r3_bq_out
    r3_tbl = f"-    [a]: {d_uri}\n     - | H |\n       |---|\n       | V |"
    r3_tbl_out = extract_structured(r3_tbl, kind="markdown").content
    assert "data:image" not in r3_tbl_out
    assert "| H |" in r3_tbl_out
    assert "| V |" in r3_tbl_out

    # #4: Wide pull-up indented code preserves [doc]: /x, blank lines, and internal backticks.
    r4_basic = f"-    [a]: {d_uri}\n         first\n         second\n      [doc]: /x\n\n[doc]"
    r4_basic_out = extract_structured(r4_basic, kind="markdown").content
    assert "first" in r4_basic_out and "second" in r4_basic_out
    assert "[doc]: /x" in r4_basic_out
    assert "```" in r4_basic_out
    r4_blank = f"-    [a]: {d_uri}\n         first\n\n         second"
    r4_blank_out = extract_structured(r4_blank, kind="markdown").content
    assert "first\n\n     second" in r4_blank_out or "first\n\nsecond" in r4_blank_out
    r4_bt = f"-    [a]: {d_uri}\n         ```\n         code"
    r4_bt_out = extract_structured(r4_bt, kind="markdown").content
    assert "````" in r4_bt_out
    assert "code" in r4_bt_out

    # #5: Wide fence body collision lengthening and tab normalization.
    r5_coll = f"-    [a]: {d_uri}\n      ```\n         ```\n      ```\n     tail"
    r5_coll_out = extract_structured(r5_coll, kind="markdown").content
    assert "````" in r5_coll_out
    assert "tail" in r5_coll_out
    r5_tab = f"-    [a]: {d_uri}\n      ```\n\t\tfoo\n      ```"
    r5_tab_out = extract_structured(r5_tab, kind="markdown").content
    assert "data:image" not in r5_tab_out
    assert "foo" in r5_tab_out


def test_round80_markdown_regressions() -> None:
    d_uri = "data:image/png;base64,AAAA"

    # #1: Indented continuation lines of ref def vs indented line 0 staying code.
    r1_md = "[a]:\n    /url\n2. [i]: data&colon;image/png;base64,AAAA\n   two\n\n![x][i]"
    r1_out = extract_structured(r1_md, kind="markdown").content
    assert "[IMAGE: x]" in r1_out
    assert "data&colon;image" not in r1_out
    r1_code = f"    [a]: {d_uri}\n\n![x][a]"
    r1_code_out = extract_structured(r1_code, kind="markdown").content
    assert "![x][a]" in r1_code_out
    assert "    [a]: [IMAGE]" in r1_code_out

    # #2: Paragraph-interrupting leaf blocks (fences, <!--, <div>) end unclosed ref title.
    r2_fence = '[a]: /url "one\n```\ntwo"\n```\n\n# Title\n\n[i]: data&colon;image/png;base64,AAAA\n\n![x][i]'
    r2_fence_doc = extract_structured(r2_fence, kind="markdown")
    assert r2_fence_doc.title == "Title"
    assert "[IMAGE: x]" in r2_fence_doc.content
    assert "data:image" not in r2_fence_doc.content
    assert "data&colon;image" not in r2_fence_doc.content
    for opener in ("<!-- c -->", "<div>hi</div>"):
        r2_html = f'[a]: /url "one\n{opener}\n\n# Title\n\n[i]: data&colon;image/png;base64,AAAA\n\n![x][i]'
        r2_html_doc = extract_structured(r2_html, kind="markdown")
        assert r2_html_doc.title == "Title", opener
        assert "[IMAGE: x]" in r2_html_doc.content, opener
        assert "data&colon;image" not in r2_html_doc.content, opener

    # #3: Nested wide list marker pulled up when ws_cols + fence_extra > 4.
    r3_fence = f"-    [a]: {d_uri}\n      -    ```\n           abc\n              ```\n           tail"
    r3_fence_out = extract_structured(r3_fence, kind="markdown").content
    assert "data:image" not in r3_fence_out
    assert "abc" in r3_fence_out
    assert "tail" in r3_fence_out
    r3_ref = f"-    [a]: {d_uri}\n      -    item\n\n              [doc]: /x\n\n[doc]"
    r3_ref_out = extract_structured(r3_ref, kind="markdown").content
    assert "data:image" not in r3_ref_out
    assert "[doc]: /x" in r3_ref_out
    r3_exit = f"-    [a]: {d_uri}\n      -     code\n       tail"
    r3_exit_out = extract_structured(r3_exit, kind="markdown").content
    assert "data:image" not in r3_exit_out
    assert "code" in r3_exit_out
    assert "tail" in r3_exit_out

    # #4: Sibling list item splits indented code segment cleanly.
    r4_md = f"-    [a]: {d_uri}\n         first\n-     b\n  tail"
    r4_out = extract_structured(r4_md, kind="markdown").content
    assert "data:image" not in r4_out
    assert "first" in r4_out
    assert "-     b" in r4_out
    assert "tail" in r4_out

    # #5: Tab-shifted fence body collision check lengthens fence to 4 backticks.
    r5_md = f"-  [a]: {d_uri}\n    ```\n\t\t```\n    ```\n   tail"
    r5_out = extract_structured(r5_md, kind="markdown").content
    assert "data:image" not in r5_out
    assert r5_out == "-  ````\n   \t```\n   ````\n   tail"


def test_round81_markdown_regressions() -> None:
    d_uri = "data:image/png;base64,AAAA"

    # #1: Single-pass idempotence after fence, indented_code, and html_block.
    for sample in (
        f"-    [a]: {d_uri}\n      -    ```\n           ```\n           [i]: data&colon;image/png;base64,AAAA\n\n![x][i]",
        f"-    [a]: {d_uri}\n      -    item\n\n               code\n\n           [i]: data&colon;image/png;base64,AAAA\n\n![x][i]",
        f"-    [a]: {d_uri}\n      -    item\n\n           <div>x</div>\n\n           [i]: data&colon;image/png;base64,AAAA\n\n![x][i]",
        f"-    [a]: {d_uri}\n      -    item\n\n           <!-- c -->\n           [i]: data&colon;image/png;base64,AAAA\n\n![x][i]",
    ):
        pass1 = extract_structured(sample, kind="markdown").content
        pass2 = extract_structured(pass1, kind="markdown").content
        assert pass1 == pass2, (sample, pass1, pass2)
        assert "[IMAGE: x]" in pass1, (sample, pass1)
        assert "data&colon;image" not in pass1, (sample, pass1)

    # #2: Self-closing/closing pre, script, style, textarea are NOT Type 1 or Type 6 openers.
    for tag_line in ("<pre/>", "</pre>", "<script/>", "</script>", "<textarea/>", "</style>"):
        sample = f'[a]: /url "one\n{tag_line}"\n\n[i]: data&colon;image/png;base64,AAAA\n\n![x][i]'
        out = extract_structured(sample, kind="markdown").content
        assert "[IMAGE: x]" in out, (tag_line, out)
        assert "data&colon;image" not in out, (tag_line, out)

    # #3: Lowercase <!doctype html> and uppercase <!DOCTYPE html> both interrupt ref def titles.
    for decl in ("<!doctype html>", "<!DOCTYPE html>"):
        sample = f'[a]: /url "one\n{decl}\n\n# Title\n\n[i]: data&colon;image/png;base64,AAAA\n\n![x][i]'
        doc = extract_structured(sample, kind="markdown")
        assert doc.title == "Title", decl
        assert "[IMAGE: x]" in doc.content, decl
        assert "data&colon;image" not in doc.content, decl

    # #4: Tab shifts across wide-marker shrink (s1, s2, [doc]: /x) and fence_extra > 0.
    s1 = f"-    [a]: {d_uri}\n        -  ```\n           abc\n           \t```\n           tail"
    s2 = f"-    [a]: {d_uri}\n        -\t```\n            abc\n               ```\n            tail"
    s_ref = f"-    [a]: {d_uri}\n        -  item\n\n           \t[doc]: /x\n\n[doc]"
    s_extra = f"-    [a]: {d_uri}\n      ```\n      abc\n      \t```\n      tail"
    for sample in (s1, s2, s_extra):
        out = extract_structured(sample, kind="markdown").content
        assert "data:image" not in out, (sample, out)
        assert "abc" in out and "tail" in out, (sample, out)
    s_ref_out = extract_structured(s_ref, kind="markdown").content
    assert "data:image" not in s_ref_out
    assert "[doc]: /x" in s_ref_out

    # #5: Exiting shrunk nested list into parent indented code preserves [doc]: /x as code.
    r5_exit = f"-    [a]: {d_uri}\n      -    item\n\n          [doc]: /x\n\n[doc]"
    r5_out = extract_structured(r5_exit, kind="markdown").content
    assert "data:image" not in r5_out
    assert "```" in r5_out
    assert "[doc]: /x" in r5_out

    # #6: <iframe> and <title> are Type 6 blank-line-terminated blocks, not Type 1.
    for blk in ('<iframe src="x"></iframe>', "<title>ignored</title>"):
        sample = f"{blk}\n\n# Head\n\n[i]: data&colon;image/png;base64,AAAA\n\n![x][i]"
        doc = extract_structured(sample, kind="markdown")
        assert doc.title == "Head", blk
        assert "[IMAGE: x]" in doc.content, blk
        assert "data&colon;image" not in doc.content, blk


def test_round82_regressions() -> None:
    from lxml import etree

    from tls_extract.extractors.charset import parse_html5_to_lxml
    from tls_extract.extractors.structured import _strip_html_to_text

    # H1: Self-closing non-void HTML tags normalized inside RSS/Atom HTML fields (foreign untouched).
    for fragment in (
        "<p>before</p><script/>HIDDEN</script><p>after</p>",
        "<p>before</p><style/>HIDDEN</style><p>after</p>",
        "<p>before</p><iframe/>HIDDEN</iframe><p>after</p>",
        "<p>before</p><template/>HIDDEN</template><p>after</p>",
        "<p>before</p><script//>HIDDEN</script><p>after</p>",
        "<p>before</p><noscript/>HIDDEN</noscript><p>after</p>",
    ):
        escaped = fragment.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        rss = f'<rss version="2.0"><channel><title>T</title><item><title>I</title><description>{escaped}</description></item></channel></rss>'
        rss_doc = extract_structured(rss, kind="feed")
        assert "before" in rss_doc.content and "after" in rss_doc.content, fragment
        assert "HIDDEN" not in rss_doc.content, fragment
        atom = f'<feed xmlns="http://www.w3.org/2005/Atom"><title>T</title><entry><title>I</title><summary type="html">{escaped}</summary></entry></feed>'
        atom_doc = extract_structured(atom, kind="feed")
        assert "before" in atom_doc.content and "after" in atom_doc.content, fragment
        assert "HIDDEN" not in atom_doc.content, fragment

    assert _strip_html_to_text("<div hidden/>x</div>") == ""
    assert _strip_html_to_text("<span hidden/>x</span>") == ""
    svg_doc = parse_html5_to_lxml("<svg><script/>VISIBLE</script></svg>", scripting=True)
    assert svg_doc is not None
    assert "VISIBLE" in etree.tostring(svg_doc, encoding="unicode")
    assert _strip_html_to_text("<a href=https://example.com/>link</a>") == "link"
    plaintext_rss = (
        '<rss version="2.0"><channel><title>T</title><item><title>I</title>'
        "<description>&lt;p&gt;before&lt;/p&gt;&lt;plaintext/&gt;&lt;b&gt;lit&lt;/b&gt;</description>"
        "</item></channel></rss>"
    )
    pt_doc = extract_structured(plaintext_rss, kind="feed")
    assert "before" in pt_doc.content and "<b>lit</b>" in pt_doc.content

    # H2: Nested wide list marker with tab before fence preserves closed fence & tail.
    h2_md = "-    [a]: data:image/png;base64,AAAA\n      -    -    -\t```\n                abc\n                ```\n                tail"
    h2_out = extract_structured(h2_md, kind="markdown").content
    assert "data:image" not in h2_out
    assert "abc" in h2_out and "tail" in h2_out
    assert extract_structured(h2_out, kind="markdown").content == h2_out

    # H3: Dropped ref def followed by indented code in outer list stays literal code (idempotent).
    h3_idemp = "- item\n-    [b]: data:image/png;base64,AAAA\n    [i]: data&colon;image/png;base64,AAAA\n\n![x][i]"
    h3_p1 = extract_structured(h3_idemp, kind="markdown").content
    assert "![x][i]" in h3_p1
    assert "[i]: data&colon;image/png;base64,AAAA" in h3_p1
    assert extract_structured(h3_p1, kind="markdown").content == h3_p1
    h3_doc = "- item\n-    [b]: data:image/png;base64,AAAA\n    [doc]: /x\n\n[doc]"
    h3_doc_out = extract_structured(h3_doc, kind="markdown").content
    assert "```" in h3_doc_out and "[doc]: /x" in h3_doc_out
    assert extract_structured(h3_doc_out, kind="markdown").content == h3_doc_out

    # M2: CommonMark Type 2 (-->) and Type 3 (<?>) HTML blocks.
    assert extract_structured("<!-- sample --!>\n# Hidden\n-->\n# Real", kind="markdown").title == "Real"
    assert extract_structured("<?>\n# Real", kind="markdown").title == "Real"

    # M3: re.ASCII prevents Unicode long-s ſ from matching HTML block/end regexes.
    assert extract_structured("<ſcript>\n\n# Real", kind="markdown").title == "Real"
    assert extract_structured("<pre>\n</ſcript>\n# Fake\n</pre>\n# Real", kind="markdown").title == "Real"


def test_round83_regressions() -> None:
    from tls_extract.extractors.structured import _strip_html_to_text

    # H1: Hidden [hidden] HTML elements must not leak into RSS or Atom feed text (tails preserved).
    rss_hidden_sc = (
        '<rss version="2.0"><channel><title>T</title><item><title>I</title>'
        "<description>before &lt;span hidden/&gt;HIDDEN&lt;/span&gt; after</description>"
        "</item></channel></rss>"
    )
    rss_hidden = (
        '<rss version="2.0"><channel><title>T</title><item><title>I</title>'
        "<description>before &lt;span hidden&gt;HIDDEN&lt;/span&gt; after</description>"
        "</item></channel></rss>"
    )
    atom_html_hidden = (
        '<feed xmlns="http://www.w3.org/2005/Atom"><title>T</title><entry><title>I</title>'
        '<summary type="html">before &lt;span hidden&gt;HIDDEN&lt;/span&gt; after</summary>'
        "</entry></feed>"
    )
    atom_xhtml_hidden = (
        '<feed xmlns="http://www.w3.org/2005/Atom"><title>T</title><entry><title>I</title>'
        '<summary type="xhtml"><div xmlns="http://www.w3.org/1999/xhtml">'
        'before <span hidden="hidden">HIDDEN</span> after</div></summary>'
        "</entry></feed>"
    )
    for feed_xml in (rss_hidden_sc, rss_hidden, atom_html_hidden, atom_xhtml_hidden):
        doc = extract_structured(feed_xml, kind="feed")
        assert "before after" in doc.content, (feed_xml, doc.content)
        assert "HIDDEN" not in doc.content, (feed_xml, doc.content)

    atom_xhtml_all_hidden = (
        '<feed xmlns="http://www.w3.org/2005/Atom"><title>T</title><entry><title>I</title>'
        '<content type="xhtml"><div xmlns="http://www.w3.org/1999/xhtml" hidden="hidden">HIDDEN</div></content>'
        "</entry></feed>"
    )
    assert "HIDDEN" not in extract_structured(atom_xhtml_all_hidden, kind="feed").content

    # H2: Dropped sibling list marker does not treat 2. or --- as paragraph interrupters.
    assert (
        extract_structured("para\n-    [b]: data:image/png;base64,AAAA\n  2. ```\n     foo\n     ```", kind="markdown").content
        == "para\n\n2.   ```\n     foo\n     ```"
    )
    assert (
        extract_structured("para\n-    [b]: data:image/png;base64,AAAA\n  2. [doc]: /x\n\n[doc]", kind="markdown").content
        == "para\n\n2.   [doc]: /x\n\n[doc]"
    )
    assert (
        extract_structured("para\n-    [b]: data:image/png;base64,AAAA\n  ---", kind="markdown").content
        == "para\n\n---"
    )

    # H3: _Html5NamespaceStack on_html_start_tag / has_doctype parity in RSS _strip_html_to_text.
    rss_math_out = _strip_html_to_text("<math><mtext><div><p>x</div></mtext><script/>VISIBLE</math><p>after</p>")
    assert "x" in rss_math_out
    assert "VISIBLE" in rss_math_out
    assert "after" in rss_math_out

    # H4: Repeated semicolon-terminated non-base64 data URI stays fast and unchanged.
    h4_payload = "data:image/png;" * 2000
    assert extract_structured(h4_payload, kind="markdown").content == h4_payload

    # M1: <plaintext> / <plaintext/> must not inject synthetic </div> into feed output.
    assert _strip_html_to_text("before <plaintext/>literal") == "before literal"
    assert _strip_html_to_text("before <plaintext>literal") == "before literal"
    assert _strip_html_to_text("before <plaintext hidden>SECRET") == "before"
    assert _strip_html_to_text("before <plaintext hidden/>SECRET") == "before"
    assert _strip_html_to_text("<p>before</p><plaintext/><b>lit</b>") == "before <b>lit</b>"
    assert "</div>" not in _strip_html_to_text("<p>before</p><plaintext/><b>lit</b>")


def test_round84_regressions() -> None:
    import html as html_mod

    from tls_extract.extractors.structured import _strip_html_to_text

    def _rss(fragment: str) -> str:
        esc = html_mod.escape(fragment, quote=False)
        return (
            '<rss version="2.0"><channel><title>T</title><item><title>I</title>'
            f"<description>{esc}</description></item></channel></rss>"
        )

    def _atom(fragment: str) -> str:
        esc = html_mod.escape(fragment, quote=False)
        return (
            '<feed xmlns="http://www.w3.org/2005/Atom"><title>T</title><entry><title>I</title>'
            f'<summary type="html">{esc}</summary></entry></feed>'
        )

    # H2: Implied-close rules and ignore_push wiring inside MathML integration points in RSS.
    h2_li = _strip_html_to_text("<math><mtext><p>x<li>y</li></mtext><script/>VISIBLE</math><p>after</p>")
    for tok in ("x", "y", "VISIBLE", "after"):
        assert tok in h2_li, (tok, h2_li)
    for fragment, expected_tokens in (
        ("<math><mtext><p>x<li>y</li></mtext><script/>VISIBLE</math><p>after</p>", ("x", "y", "VISIBLE", "after")),
        ("<math><mtext><p>x<dd>y</dd></mtext><script/>VISIBLE</math><p>after</p>", ("x", "y", "VISIBLE", "after")),
        ("<math><mtext><button>x<button>y</button></mtext><script/>VISIBLE</math><p>after</p>", ("x", "y", "VISIBLE", "after")),
        ("<math><mtext><html><head><body>x</mtext><script/>VISIBLE</math><p>after</p>", ("x", "VISIBLE", "after")),
    ):
        rss_doc = extract_structured(_rss(fragment), kind="feed")
        for tok in expected_tokens:
            assert tok in rss_doc.content, (fragment, tok, rss_doc.content)

    # H3: Document vs fragment parsing and [hidden] enforcement on root <html>/<body>.
    assert _strip_html_to_text("<body hidden>HIDDEN</body>") == ""
    assert _strip_html_to_text("<html hidden><body>HIDDEN</body></html>") == ""
    assert _strip_html_to_text("<html hidden>HIDDEN</html>") == ""
    assert _strip_html_to_text('<?xml version="1.0"?><html hidden><body>HIDDEN</body></html>') == ""
    assert _strip_html_to_text("<html><head><title>HeadOnly</title></head><body hidden>HIDDEN</body></html>") == ""
    assert _strip_html_to_text("<html><head><title>Head</title></head><body>Visible</body></html>") == "Visible"
    assert _strip_html_to_text("<!DOCTYPE html><p>Hello</p>") == "Hello"
    assert _strip_html_to_text("<html><body><p>before</p><plaintext/><b>lit</b>") == "before <b>lit</b>"
    assert _strip_html_to_text("before <noscript><body hidden></noscript> after") == "before after"

    for hidden_frag in (
        "<body hidden>HIDDEN</body>",
        "<html hidden><body>HIDDEN</body></html>",
        '<?xml version="1.0"?><html hidden><body>HIDDEN</body></html>',
    ):
        assert "HIDDEN" not in extract_structured(_rss(hidden_frag), kind="feed").content, hidden_frag
        assert "HIDDEN" not in extract_structured(_atom(hidden_frag), kind="feed").content, hidden_frag

    visible_html_doc = "<html><head><title>Head</title></head><body>Visible</body></html>"
    for feed_xml in (_rss(visible_html_doc), _atom(visible_html_doc)):
        doc = extract_structured(feed_xml, kind="feed")
        assert "Visible" in doc.content, doc.content
        assert "Head" not in doc.content, doc.content

    # M1: Continuation lines of pulled-up indented_code are dedented cleanly.
    m1_md = "para\n-    [b]: data:image/png;base64,AAAA\n  2.     x = 1\n         y = 2"
    m1_out = extract_structured(m1_md, kind="markdown").content
    assert m1_out == "para\n\n2.     x = 1\n       y = 2"
    assert extract_structured(m1_out, kind="markdown").content == m1_out

    # M2: <noscript> inner HTML escaped so unclosed rawtext/doc tags do not leak or hide trailing text.
    for inner in (
        "<plaintext>HIDDEN",
        "<textarea>HIDDEN",
        "<xmp>HIDDEN",
        "<script>HIDDEN",
        "<style>HIDDEN",
        "<iframe>HIDDEN",
        "<body hidden>",
    ):
        frag = f"<p>before</p><noscript>{inner}</noscript><p>after</p>"
        assert _strip_html_to_text(frag) == "before after", inner
        for feed_xml in (_rss(frag), _atom(frag)):
            doc = extract_structured(feed_xml, kind="feed")
            assert "before after" in doc.content, (inner, doc.content)
            assert "HIDDEN" not in doc.content, (inner, doc.content)


def test_round85_regressions() -> None:
    import ast
    import html as html_mod

    from tls_extract.extractors.structured import _strip_html_to_text

    def _rss(fragment: str) -> str:
        esc = html_mod.escape(fragment, quote=False)
        return (
            '<rss version="2.0"><channel><title>T</title><item><title>I</title>'
            f"<description>{esc}</description></item></channel></rss>"
        )

    def _atom_html(fragment: str) -> str:
        esc = html_mod.escape(fragment, quote=False)
        return (
            '<feed xmlns="http://www.w3.org/2005/Atom"><title>T</title><entry><title>I</title>'
            f'<summary type="html">{esc}</summary></entry></feed>'
        )

    def _atom_xhtml(inner_xml: str) -> str:
        return (
            '<feed xmlns="http://www.w3.org/2005/Atom"><title>T</title><entry><title>I</title>'
            f'<summary type="xhtml"><div xmlns="http://www.w3.org/1999/xhtml">{inner_xml}</div></summary>'
            "</entry></feed>"
        )

    # H1: Hidden document roots and inert <template> handled natively by markupever (html5ever).
    assert _strip_html_to_text("<!doctype html><html><noscript></noscript><body hidden><p>HIDDEN</p></body></html>") == ""
    assert _strip_html_to_text("<!doctype html><html><template>x</template><body hidden><p>HIDDEN</p></body></html>") == ""
    assert _strip_html_to_text("<!doctype html><html><template><body hidden></template><body>VISIBLE</body></html>") == "VISIBLE"
    assert _strip_html_to_text("<!doctype html><html><noscript><body hidden></noscript><body>VISIBLE</body></html>") == "VISIBLE"
    assert (
        _strip_html_to_text("<!doctype html><html><body><p>before</p><plaintext><body hidden>LITERAL")
        == "before <body hidden>LITERAL"
    )
    for hidden_doc in (
        "<!doctype html><html><noscript></noscript><body hidden><p>HIDDEN</p></body></html>",
        "<!doctype html><html><template>x</template><body hidden><p>HIDDEN</p></body></html>",
    ):
        assert "HIDDEN" not in extract_structured(_rss(hidden_doc), kind="feed").content, hidden_doc
        assert "HIDDEN" not in extract_structured(_atom_html(hidden_doc), kind="feed").content, hidden_doc
    for visible_doc in (
        "<!doctype html><html><template><body hidden></template><body>VISIBLE</body></html>",
        "<!doctype html><html><noscript><body hidden></noscript><body>VISIBLE</body></html>",
    ):
        assert "VISIBLE" in extract_structured(_rss(visible_doc), kind="feed").content, visible_doc
        assert "VISIBLE" in extract_structured(_atom_html(visible_doc), kind="feed").content, visible_doc

    # H2: data:image/ <img> handled after HTML parsing and hidden/drop checks.
    assert _strip_html_to_text('before <img hidden alt="HIDDEN" src="data:image/png;base64,AAAA"> after') == "before after"
    assert (
        _strip_html_to_text('before <img alt="&lt;script&gt;" src="data:image/png;base64,AAAA"> after')
        == "before [IMAGE: <script>] after"
    )
    assert _strip_html_to_text('before <img alt="Chart" src="data:image/png;base64,AAAA"> after') == "before [IMAGE: Chart] after"
    assert _strip_html_to_text('before <img src="data:image/png;base64,AAAA"> after') == "before [IMAGE] after"
    assert _strip_html_to_text('<div hidden><img alt="HIDDEN" src="data:image/png;base64,AAAA"></div>after') == "after"
    assert _strip_html_to_text("<p>before data:image/png;base64,AAAA after</p>") == "before [IMAGE] after"

    for frag, expected, forbidden in (
        ('before <img hidden alt="HIDDEN" src="data:image/png;base64,AAAA"> after', "before after", "HIDDEN"),
        ('before <img alt="&lt;script&gt;" src="data:image/png;base64,AAAA"> after', "before [IMAGE: <script>] after", ""),
        ('before <img alt="Chart" src="data:image/png;base64,AAAA"> after', "before [IMAGE: Chart] after", ""),
        ('before <img src="data:image/png;base64,AAAA"> after', "before [IMAGE] after", ""),
        ("<p>before data:image/png;base64,AAAA after</p>", "before [IMAGE] after", "data:image"),
    ):
        for feed_xml in (_rss(frag), _atom_html(frag)):
            doc = extract_structured(feed_xml, kind="feed")
            assert expected in doc.content, (frag, doc.content)
            if forbidden:
                assert forbidden not in doc.content, (frag, doc.content)

    xhtml_hidden = _atom_xhtml('before <img hidden="hidden" alt="HIDDEN" src="data:image/png;base64,AAAA"/> after')
    xhtml_hidden_doc = extract_structured(xhtml_hidden, kind="feed")
    assert "before after" in xhtml_hidden_doc.content
    assert "HIDDEN" not in xhtml_hidden_doc.content
    xhtml_visible = _atom_xhtml('before <img alt="&lt;script&gt;" src="data:image/png;base64,AAAA"/> after')
    assert "before [IMAGE: <script>] after" in extract_structured(xhtml_visible, kind="feed").content
    xhtml_no_alt = _atom_xhtml('before <img src="data:image/png;base64,AAAA"/> after')
    assert "before [IMAGE] after" in extract_structured(xhtml_no_alt, kind="feed").content

    # H3: Table-child tags outside <table> inside MathML integration points in RSS.
    for tag_frag in ("<td>a", "<tr>a", "<caption>a", "<thead>a"):
        rss_doc = extract_structured(_rss(f"<math><mtext>{tag_frag}</mtext><script/>VISIBLE</math><p>after</p>"), kind="feed")
        assert "VISIBLE" in rss_doc.content and "after" in rss_doc.content, (tag_frag, rss_doc.content)

    # M1: Indented code blocks preserve trailing spaces and internal blank lines in clean_markdown_text().
    m1_src = 'para\n-    [b]: data:image/png;base64,AAAA\n  2.     s = """a   \n\n\n         b"""'
    m1_out = extract_structured(m1_src, kind="markdown").content
    assert m1_out == 'para\n\n2.     s = """a   \n\n\n       b"""'
    code_lines = "\n".join(line[7:] for line in m1_out.splitlines()[2:])
    assert ast.literal_eval(code_lines.split("s = ", 1)[1]) == "a   \n\n\nb"
    bq_src = '>     s = """a   \n>\n>\n>     b"""'
    bq_out = extract_structured(bq_src, kind="markdown").content
    assert bq_out == bq_src


class _FindCounterStr(str):
    __slots__ = ("_ce_scanned", "_scanned")

    def __new__(cls, value: str, scanned: list[int], ce_scanned: list[int] | None = None) -> Self:
        obj = super().__new__(cls, value)
        obj._scanned = scanned
        obj._ce_scanned = ce_scanned
        return obj

    def find(self, sub: str, start: int | None = None, end: int | None = None) -> int:  # type: ignore[override]
        n = len(self)
        s = 0 if start is None else max(0, n + start if start < 0 else start)
        e = n if end is None else min(n, n + end if end < 0 else end)
        res = super().find(sub, start, end)
        dist = max(0, (e if res == -1 else res) - s)
        self._scanned[0] += dist + len(sub)
        if sub == "-->" and self._ce_scanned is not None:
            self._ce_scanned[0] += dist
        return res


def test_round86_regressions() -> None:
    import html as html_mod

    from lxml import etree

    from tls_extract.extractors.charset import parse_html5_to_lxml
    from tls_extract.extractors.structured import _strip_html_to_text

    def _rss(fragment: str) -> str:
        esc = html_mod.escape(fragment, quote=False)
        return (
            '<rss version="2.0"><channel><title>T</title><item><title>I</title>'
            f"<description>{esc}</description></item></channel></rss>"
        )

    def _atom_html(fragment: str) -> str:
        esc = html_mod.escape(fragment, quote=False)
        return (
            '<feed xmlns="http://www.w3.org/2005/Atom"><title>T</title><entry><title>I</title>'
            f'<summary type="html">{esc}</summary></entry></feed>'
        )

    # H1: <select> table breakout hides trailing <body>; under 2025 customizable <select>
    # (html5ever / PR #10557), <svg> inside <select> stays foreign content and does not hide document <html>.
    table_hidden = "<!doctype html><html><body><table><tr><td><select></table><body hidden><p>HIDDEN</p></body></html>"
    assert _strip_html_to_text(table_hidden) == ""
    for feed_xml in (_rss(table_hidden), _atom_html(table_hidden)):
        assert "HIDDEN" not in extract_structured(feed_xml, kind="feed").content
    svg_in_select = "<!doctype html><html><body><select><svg><html hidden></svg></select><p>HIDDEN</p></body></html>"
    assert _strip_html_to_text(svg_in_select) == "HIDDEN"

    # H2: Omitted </p> emitted before HTML5 block/sectioning tags so <p hidden> does not swallow them.
    for frag, expected_tokens in (
        ("<p hidden>old<article><h1>News</h1><p>VISIBLE</p></article>", ("News", "VISIBLE")),
        ("<p hidden>old<section><p>VISIBLE</p></section>", ("VISIBLE",)),
        ("<p hidden>old<main><p>VISIBLE</p></main>", ("VISIBLE",)),
        ("<p hidden>old<aside><p>VISIBLE</p></aside>", ("VISIBLE",)),
        ("<p hidden>old<details><p>VISIBLE</p></details>", ("VISIBLE",)),
        ("<p hidden>old<figure><p>VISIBLE</p></figure>", ("VISIBLE",)),
        ("<p hidden>old<span><div>VISIBLE</div></span>", ("VISIBLE",)),
    ):
        stripped = _strip_html_to_text(frag)
        assert "old" not in stripped, (frag, stripped)
        for tok in expected_tokens:
            assert tok in stripped, (frag, tok, stripped)
        for feed_xml in (_rss(frag), _atom_html(frag)):
            doc = extract_structured(feed_xml, kind="feed")
            assert "old" not in doc.content, (frag, doc.content)
            for tok in expected_tokens:
                assert tok in doc.content, (frag, tok, doc.content)

    # H3: parse_html5_to_lxml handles repeated <script><!--</script> cleanly without stalls.
    sample = "<html><head>" + "<script><!--</script>" * 800 + "</head><body hidden><br/></body></html>"
    assert _strip_html_to_text(sample) == ""

    # M1: HTML <image> and <bgsound> are void while foreign <svg><image> stays untouched.
    for frag in (
        '<image hidden src="x">VISIBLE<p>after</p>',
        "<bgsound hidden>VISIBLE<p>after</p>",
    ):
        stripped = _strip_html_to_text(frag)
        assert "VISIBLE" in stripped and "after" in stripped, (frag, stripped)
        for feed_xml in (_rss(frag), _atom_html(frag)):
            doc = extract_structured(feed_xml, kind="feed")
            assert "VISIBLE" in doc.content and "after" in doc.content, (frag, doc.content)

    svg_image = '<svg><image href="x.png"/></svg><p>VISIBLE</p>'
    svg_tree = parse_html5_to_lxml(svg_image, scripting=True)
    assert svg_tree is not None
    assert '<image href="x.png"' in etree.tostring(svg_tree, encoding="unicode")
    for feed_xml in (_rss(svg_image), _atom_html(svg_image)):
        doc = extract_structured(feed_xml, kind="feed")
        assert "VISIBLE" in doc.content, doc.content
        assert "x.png" not in doc.content, doc.content


def test_round87_regressions() -> None:
    import html as html_mod

    from lxml import etree

    from tls_extract.extractors.charset import parse_html5_to_lxml
    from tls_extract.extractors.structured import _strip_html_to_text

    def _rss(fragment: str) -> str:
        esc = html_mod.escape(fragment, quote=False)
        return (
            '<rss version="2.0"><channel><title>T</title><item><title>I</title>'
            f"<description>{esc}</description></item></channel></rss>"
        )

    def _atom_html(fragment: str) -> str:
        esc = html_mod.escape(fragment, quote=False)
        return (
            '<feed xmlns="http://www.w3.org/2005/Atom"><title>T</title><entry><title>I</title>'
            f'<summary type="html">{esc}</summary></entry></feed>'
        )

    # HIGH-1: Significant text before <frameset> opens <body> so <body hidden> hides content.
    frameset_hidden = "<!doctype html><html><head></head>Story<frameset></frameset><body hidden><p>Chapter</p>"
    frameset_tree = parse_html5_to_lxml(frameset_hidden, scripting=True)
    assert frameset_tree is not None
    frameset_body = frameset_tree.find("body")
    assert frameset_body is not None and frameset_body.get("hidden") is not None
    assert _strip_html_to_text(frameset_hidden) == ""
    for feed_xml in (_rss(frameset_hidden), _atom_html(frameset_hidden)):
        assert "Chapter" not in extract_structured(feed_xml, kind="feed").content
    frameset_ws = "<!doctype html><html><head></head>   <frameset></frameset><body hidden><p>Chapter</p>"
    frameset_ws_tree = parse_html5_to_lxml(frameset_ws, scripting=True)
    assert frameset_ws_tree is not None
    assert frameset_ws_tree.find("body") is None

    # HIGH-2: Non-rawtext tags inside customizable <select> preserve following content;
    # <style>/<iframe>/<noembed>/<noframes> act as rawtext per WHATWG PR #10557 (html5ever).
    for inner in ("<p hidden>", "<select>"):
        frag = f"<!doctype html><body><select>{inner}</select><p>NEWS</p>"
        assert "NEWS" in _strip_html_to_text(frag), frag
        for feed_xml in (_rss(frag), _atom_html(frag)):
            assert "NEWS" in extract_structured(feed_xml, kind="feed").content, frag
    assert _strip_html_to_text("<!doctype html><body><select><style></select><p>NEWS</p>") == ""

    # HIGH-3: Quirks-mode <table> inside <p hidden> stays inside the hidden element.
    quirks = "<html><body><p hidden>old<table><tr><td>Table text</td></tr></table>after table</p><article>NEWS</article></body></html>"
    assert _strip_html_to_text(quirks) == "NEWS"
    for feed_xml in (_rss(quirks), _atom_html(quirks)):
        doc = extract_structured(feed_xml, kind="feed")
        assert "NEWS" in doc.content, doc.content
        for hidden_tok in ("old", "Table text", "after table"):
            assert hidden_tok not in doc.content, (hidden_tok, doc.content)

    standards = "<!doctype html>" + quirks
    std_text = _strip_html_to_text(standards)
    for tok in ("Table text", "after table", "NEWS"):
        assert tok in std_text, (tok, std_text)
    assert "old" not in std_text
    for feed_xml in (_rss(standards), _atom_html(standards)):
        doc = extract_structured(feed_xml, kind="feed")
        for tok in ("Table text", "after table", "NEWS"):
            assert tok in doc.content, (tok, doc.content)
        assert "old" not in doc.content

    # MEDIUM-1: HTML <image> parses as <img> while SVG <image> stays untouched.
    img_frag = '<p>Before <image src="data:image/png;base64,AAAA" alt="Chart"> after.</p>'
    assert _strip_html_to_text(img_frag) == "Before [IMAGE: Chart] after."
    for feed_xml in (_rss(img_frag), _atom_html(img_frag)):
        assert "Before [IMAGE: Chart] after." in extract_structured(feed_xml, kind="feed").content
    svg_image = '<svg><image href="x.png"/></svg><p>VISIBLE</p>'
    svg_tree = parse_html5_to_lxml(svg_image, scripting=True)
    assert svg_tree is not None
    assert '<image href="x.png"' in etree.tostring(svg_tree, encoding="unicode")

    # MEDIUM-3: Omitted/empty Atom link rel defaults to alternate before fallback relations.
    atom_omitted_rel = (
        '<feed xmlns="http://www.w3.org/2005/Atom"><title>T</title><entry><title>I</title>'
        '<link rel="related" href="/other"/><link href="/article"/></entry></feed>'
    )
    assert "https://example.org/article" in extract_structured(
        atom_omitted_rel, kind="feed", url="https://example.org/feed.xml"
    ).content

    atom_iana_alt = (
        '<feed xmlns="http://www.w3.org/2005/Atom"><title>T</title><entry><title>I</title>'
        '<link rel="related" href="/other"/>'
        '<link rel="http://www.iana.org/assignments/relation/alternate" href="/iana"/></entry></feed>'
    )
    assert "https://example.org/iana" in extract_structured(
        atom_iana_alt, kind="feed", url="https://example.org/feed.xml"
    ).content

    atom_explicit_alt = (
        '<feed xmlns="http://www.w3.org/2005/Atom"><title>T</title><entry><title>I</title>'
        '<link rel="related" href="/other"/><link rel="alternate" href="/first"/>'
        '<link href="/second"/></entry></feed>'
    )
    explicit_content = extract_structured(
        atom_explicit_alt, kind="feed", url="https://example.org/feed.xml"
    ).content
    assert "https://example.org/first" in explicit_content
    assert "https://example.org/second" not in explicit_content


def test_round88_regressions() -> None:
    import html as html_mod

    from tls_extract.extractors.structured import _strip_html_to_text

    def _rss(fragment: str) -> str:
        esc = html_mod.escape(fragment, quote=False)
        return (
            '<rss version="2.0"><channel><title>T</title><item><title>I</title>'
            f"<description>{esc}</description></item></channel></rss>"
        )

    def _atom_html(fragment: str) -> str:
        esc = html_mod.escape(fragment, quote=False)
        return (
            '<feed xmlns="http://www.w3.org/2005/Atom"><title>T</title><entry><title>I</title>'
            f'<summary type="html">{esc}</summary></entry></feed>'
        )

    # H1: Implicit </select> emitted before <input>; <textarea> stays inside customizable <select hidden>.
    input_frag = "<select hidden><input><p>NEWS</p>"
    assert "NEWS" in _strip_html_to_text(input_frag)
    for feed_xml in (_rss(input_frag), _atom_html(input_frag)):
        assert "NEWS" in extract_structured(feed_xml, kind="feed").content
    assert "NEWS" not in _strip_html_to_text("<select hidden><textarea>x</textarea><p>NEWS</p>")

    # H2: Ignored tags inside <select> emit <!-- --> comment boundaries, preventing token/entity merging.
    style_frag = "<select><option>1 <<b>style> 9</option></select><p>NEWS</p>"
    style_text = _strip_html_to_text(style_frag)
    assert "NEWS" in style_text and "1 <style> 9" in style_text, style_text
    price_frag = "<select><option>Price: &#36<b>5; today</option></select>"
    price_text = _strip_html_to_text(price_frag)
    assert "$5; today" in price_text and "ŭ" not in price_text, price_text
    for frag, expected in ((style_frag, "NEWS"), (price_frag, "$5; today")):
        for feed_xml in (_rss(frag), _atom_html(frag)):
            assert expected in extract_structured(feed_xml, kind="feed").content, (frag, expected)

    # H3: Collision-free <x-tls-qp> prevents stray </div> from closing hidden promoted quirks <p>,
    # and visible promoted quirks <p> still acts as a block separator.
    stray_div = "<p hidden>A<table><tr><td>B</td></tr></table></div>C</p><p>NEWS</p>"
    assert _strip_html_to_text(stray_div) == "NEWS"
    for feed_xml in (_rss(stray_div), _atom_html(stray_div)):
        doc = extract_structured(feed_xml, kind="feed")
        assert "NEWS" in doc.content and "C" not in doc.content and "B" not in doc.content, doc.content
    visible_quirks = "<p>A<table><tr><td>B</td></tr></table>C</p>"
    assert _strip_html_to_text(visible_quirks) == "A B C"
    frag_collide = "<p hidden>A<table><tr><td>B</td></tr></table></x-tls-frag></div>C</p><p>NEWS</p>"
    assert _strip_html_to_text(frag_collide) == "NEWS"

    # H4: Form-feed whitespace is collapsed to a space instead of gluing words together.
    assert _strip_html_to_text("<p>Alpha\fBeta</p>") == "Alpha Beta"
    assert _strip_html_to_text("<p>Alpha\vBeta</p>") == "Alpha Beta"

    # M1: Classic HTML 3.2 DOCTYPE stays in quirks mode.
    html32 = '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN"><p hidden>A<table><tr><td>B</td></tr></table>C</p><p>NEWS</p>'
    assert _strip_html_to_text(html32) == "NEWS"
    for feed_xml in (_rss(html32), _atom_html(html32)):
        doc = extract_structured(feed_xml, kind="feed")
        assert "NEWS" in doc.content and "B" not in doc.content and "C" not in doc.content, doc.content

    # M4: Full IANA relation URIs normalized for excluded relations and alternate selection.
    prefix = "http://www.iana.org/assignments/relation/"
    for excluded_rel in ("self", "enclosure", "via", "replies"):
        atom_xml = (
            '<feed xmlns="http://www.w3.org/2005/Atom"><title>T</title><entry><title>I</title>'
            f'<link rel="{prefix}{excluded_rel}" href="/excluded"/>'
            '<link rel="related" href="/fallback"/></entry></feed>'
        )
        content = extract_structured(atom_xml, kind="feed", url="https://example.org/feed.xml").content
        assert "https://example.org/fallback" in content, (excluded_rel, content)
        assert "/excluded" not in content, (excluded_rel, content)

    atom_iana_alt = (
        '<feed xmlns="http://www.w3.org/2005/Atom"><title>T</title><entry><title>I</title>'
        f'<link rel="{prefix}related" href="/rel"/>'
        f'<link rel="{prefix}alternate" href="/alt"/></entry></feed>'
    )
    alt_content = extract_structured(atom_iana_alt, kind="feed", url="https://example.org/feed.xml").content
    assert "https://example.org/alt" in alt_content
    assert "/rel" not in alt_content


def test_round89_regressions() -> None:
    import html as html_mod

    from tls_extract.extractors.structured import _strip_html_to_text

    def _rss(fragment: str) -> str:
        esc = html_mod.escape(fragment, quote=False)
        return (
            '<rss version="2.0"><channel><title>T</title><item><title>I</title>'
            f"<description>{esc}</description></item></channel></rss>"
        )

    def _atom_html(fragment: str) -> str:
        esc = html_mod.escape(fragment, quote=False)
        return (
            '<feed xmlns="http://www.w3.org/2005/Atom"><title>T</title><entry><title>I</title>'
            f'<summary type="html">{esc}</summary></entry></feed>'
        )

    # H1: Implicit </optgroup> / </option> closure inside <select>.
    h1_optgroup = '<select><optgroup hidden label="A"><option>NO<optgroup label="B"><option>YES</select>'
    h1_option = "<select><option hidden>NO<option>YES</select>"
    for frag in (h1_optgroup, h1_option):
        txt = _strip_html_to_text(frag)
        assert "YES" in txt and "NO" not in txt, (frag, txt)
        for feed_xml in (_rss(frag), _atom_html(frag)):
            content = extract_structured(feed_xml, kind="feed").content
            assert "YES" in content and "NO" not in content, (frag, content)

    # H2: Implicit </select> closure emitted on </tbody> end tag.
    h2_tbody = "<table><tr><td><select hidden>NO</tbody><tbody><tr><td>YES</table><p>OK</p>"
    h2_txt = _strip_html_to_text(h2_tbody)
    assert "YES" in h2_txt and "OK" in h2_txt and "NO" not in h2_txt, h2_txt
    for feed_xml in (_rss(h2_tbody), _atom_html(h2_tbody)):
        content = extract_structured(feed_xml, kind="feed").content
        assert "YES" in content and "OK" in content and "NO" not in content, content

    # H3: NUL-safe synthetic tag collision avoidance (</x-tls-\x00qp>).
    h3_nul = "<p hidden>A<table></table></x-tls-\x00qp>B</p>C"
    assert _strip_html_to_text(h3_nul) == "C"
    h3_xml_safe = "<p hidden>A<table></table></x-tls-qp>B</p>C"
    for feed_xml in (_rss(h3_xml_safe), _atom_html(h3_xml_safe)):
        content = extract_structured(feed_xml, kind="feed").content
        assert "C" in content and "A" not in content and "B" not in content, content

    # H4: Premature </body> / </html> inside hidden quirks <p> cannot close <x-tls-qp>.
    for close_tag in ("</body>", "</html>"):
        frag = f"<p hidden>A<table></table>{close_tag}B</p>C"
        assert _strip_html_to_text(frag) == "C", frag
        for feed_xml in (_rss(frag), _atom_html(frag)):
            content = extract_structured(feed_xml, kind="feed").content
            assert "C" in content and "A" not in content and "B" not in content, (frag, content)

    # M6: HTML5 standards DOCTYPE variants and entity ASCII whitespace before DOCTYPE.
    for dt in ("<!DOCTYPEhtml>", '<!DOCTYPE html SYSTEM "x" garbage>', "&#32;<!DOCTYPE html>"):
        frag = f"{dt}<p hidden>NO<table><tr><td>YES</td></tr></table>TAIL</p><p>OK</p>"
        txt = _strip_html_to_text(frag)
        assert "YES" in txt and "TAIL" in txt and "OK" in txt and "NO" not in txt, (dt, txt)
        for feed_xml in (_rss(frag), _atom_html(frag)):
            content = extract_structured(feed_xml, kind="feed").content
            assert "YES" in content and "TAIL" in content and "OK" in content and "NO" not in content, (dt, content)

    # M7: Under 2025 customizable <select> (html5ever), <x-é hidden> is a real hidden element.
    m7_frag = "<select><option>foo<x-é hidden>bar</x-é>baz</select>"
    assert _strip_html_to_text(m7_frag) == "foobaz"
    for feed_xml in (_rss(m7_frag), _atom_html(m7_frag)):
        assert "foobaz" in extract_structured(feed_xml, kind="feed").content
        assert "bar" not in extract_structured(feed_xml, kind="feed").content

    # Restored <hr> inside <select> closes <optgroup hidden>.
    hr_frag = "<select><optgroup hidden><option>NO<hr><option>YES</select>"
    hr_txt = _strip_html_to_text(hr_frag)
    assert "YES" in hr_txt and "NO" not in hr_txt, hr_txt
    for feed_xml in (_rss(hr_frag), _atom_html(hr_frag)):
        content = extract_structured(feed_xml, kind="feed").content
        assert "YES" in content and "NO" not in content, content

    # L1: Exact qp_tag matching keeps user <x-tls-qp-test> inline.
    l1_frag = "<p>un<x-tls-qp-test>break</x-tls-qp-test>able</p>"
    assert _strip_html_to_text(l1_frag) == "unbreakable"
    for feed_xml in (_rss(l1_frag), _atom_html(l1_frag)):
        assert "unbreakable" in extract_structured(feed_xml, kind="feed").content


def test_round90_regressions() -> None:
    import html as html_mod

    from tls_extract.extractors.structured import _strip_html_to_text

    def _rss(fragment: str) -> str:
        esc = html_mod.escape(fragment, quote=False)
        return (
            '<rss version="2.0"><channel><title>T</title><item><title>I</title>'
            f"<description>{esc}</description></item></channel></rss>"
        )

    def _atom_html(fragment: str) -> str:
        esc = html_mod.escape(fragment, quote=False)
        return (
            '<feed xmlns="http://www.w3.org/2005/Atom"><title>T</title><entry><title>I</title>'
            f'<summary type="html">{esc}</summary></entry></feed>'
        )

    # HIGH-2: Adoption agency / foster parenting on hidden <a> wrapping <table>.
    h2 = "<!doctype html><a hidden><table><tr><td>HIDDEN</td></tr></table></a>OK"
    assert _strip_html_to_text(h2) == "OK"
    for feed_xml in (_rss(h2), _atom_html(h2)):
        content = extract_structured(feed_xml, kind="feed").content
        assert "OK" in content and "HIDDEN" not in content, content

    # HIGH-3: Implicit <dt>/<dd> closure inside <dl>.
    for frag, expected, forbidden in (
        ("<dl><dt hidden>A<dt>B<dd>C</dl>D", ("B", "C", "D"), ("A",)),
        ("<dl><dt>Title<dd hidden>A<dd>B</dl>C", ("Title", "B", "C"), ("A",)),
    ):
        txt = _strip_html_to_text(frag)
        for tok in expected:
            assert tok in txt, (frag, tok, txt)
        for tok in forbidden:
            assert tok not in txt, (frag, tok, txt)

    # HIGH-4: Non-ASCII-ws control entities before DOCTYPE trigger quirks mode.
    for prefix in ("&#11;", "&#x1F;", "&#xFFFF;"):
        frag = f"{prefix}<!DOCTYPE html><p hidden>A<table><tr><td>B</table>C</p>D"
        assert _strip_html_to_text(frag) == "D", (prefix, _strip_html_to_text(frag))
        for feed_xml in (_rss(frag), _atom_html(frag)):
            content = extract_structured(feed_xml, kind="feed").content
            assert "D" in content and "B" not in content and "C" not in content, (prefix, content)

    # HIGH-5: Implicit <button> and heading closures.
    for frag in ("<button hidden>A<button>B</button>C", "<h1 hidden>A<h2>B</h2>C"):
        txt = _strip_html_to_text(frag)
        assert "B" in txt and "C" in txt and "A" not in txt, (frag, txt)
        for feed_xml in (_rss(frag), _atom_html(frag)):
            content = extract_structured(feed_xml, kind="feed").content
            assert "B" in content and "C" in content and "A" not in content, (frag, content)

    # HIGH-6: HTML5 end-tag recovery / scope cases.
    for frag, expected in (
        ("<span hidden>A<p>B</span>C", ""),
        ("<p hidden>A<button>B</p>C", ""),
        ("<section hidden>A<div>B</section>C", "C"),
        ("<h1 hidden>A<p>B</p></h1>C", "C"),
        ("<pre hidden>A<table></table>B</pre>C", "C"),
    ):
        assert _strip_html_to_text(frag) == expected, (frag, _strip_html_to_text(frag))

    # MEDIUM-6: Atom xml:base preserves duplicate slashes via WHATWG ada_url resolution.
    atom_base = (
        '<feed xmlns="http://www.w3.org/2005/Atom" xml:base="https://blog.example.org/x//y/">'
        '<title>T</title><entry><title>I</title><link href="item"/></entry></feed>'
    )
    assert "https://blog.example.org/x//y/item" in extract_structured(atom_base, kind="feed").content

    # MEDIUM-7: Foster-parented text inside <table> with hidden <td><select>.
    m7 = "<table><tr><td hidden>A<select>B</tbody>C</table>D"
    m7_txt = _strip_html_to_text(m7)
    assert "C" in m7_txt and "D" in m7_txt and "A" not in m7_txt and "B" not in m7_txt, m7_txt

    # MEDIUM-8: Leading NBSP before DOCTYPE stays unstripped so quirks mode triggers.
    m8 = "\u00a0<!DOCTYPE html><p hidden>A<table><tr><td>B</table>C</p>D"
    assert _strip_html_to_text(m8) == "D"
    for feed_xml in (_rss(m8), _atom_html(m8)):
        content = extract_structured(feed_xml, kind="feed").content
        assert "D" in content and "B" not in content and "C" not in content, content

    # MEDIUM-9: Unclosed abrupt comment never leaks raw HTML markup.
    m9 = "<!--!><!DOCTYPE html><p hidden>A</p>B"
    assert _strip_html_to_text(m9) == ""
    for feed_xml in (_rss(m9), _atom_html(m9)):
        content = extract_structured(feed_xml, kind="feed").content
        assert "<p" not in content and "hidden" not in content and "A" not in content and "B" not in content, content

    # MEDIUM-10: Nested <form> ignored inside <form hidden>.
    m10 = "<form hidden>A<form>B</form>C"
    assert _strip_html_to_text(m10) == "C"
    for feed_xml in (_rss(m10), _atom_html(m10)):
        content = extract_structured(feed_xml, kind="feed").content
        assert "C" in content and "A" not in content and "B" not in content, content

    # markupever <template> insertion mode isolation.
    tpl_head = "<!doctype html><html><head><template><body hidden></template></head><body><p>VISIBLE</p></body></html>"
    assert _strip_html_to_text(tpl_head) == "VISIBLE"
    for feed_xml in (_rss(tpl_head), _atom_html(tpl_head)):
        assert "VISIBLE" in extract_structured(feed_xml, kind="feed").content
    tpl_table = "<table><tr><td><template></td></tr></table>HIDDEN</template>VISIBLE</td></tr></table>"
    tpl_table_txt = _strip_html_to_text(tpl_table)
    assert "VISIBLE" in tpl_table_txt and "HIDDEN" not in tpl_table_txt, tpl_table_txt
    for feed_xml in (_rss(tpl_table), _atom_html(tpl_table)):
        content = extract_structured(feed_xml, kind="feed").content
        assert "VISIBLE" in content and "HIDDEN" not in content, content

    # Deeply nested HTML (1500 <div>) extracts iteratively without RecursionError in RSS & Atom.
    deep_html = "<div>" * 1500 + "<p>Deep feed item</p>" + "</div>" * 1500
    assert _strip_html_to_text(deep_html) == "Deep feed item"
    for feed_xml in (_rss(deep_html), _atom_html(deep_html)):
        assert "Deep feed item" in extract_structured(feed_xml, kind="feed").content


def test_round91_regressions() -> None:
    # MEDIUM-6: RSS xml:base resolves relative <link> on item and ancestor elements; unsafe xml:base rejects.
    rss_item_base = (
        '<rss version="2.0"><channel><title>T</title><item xml:base="https://cdn.example/b/">'
        "<title>I</title><link>item</link></item></channel></rss>"
    )
    assert "https://cdn.example/b/item" in extract_structured(rss_item_base, kind="feed").content

    rss_chan_base = (
        '<rss version="2.0"><channel xml:base="https://cdn.example/ch/"><title>T</title>'
        "<item><title>I</title><link>post</link></item></channel></rss>"
    )
    assert "https://cdn.example/ch/post" in extract_structured(rss_chan_base, kind="feed").content

    rss_bad_base = (
        '<rss version="2.0"><channel><title>T</title><item xml:base="javascript:alert(1)">'
        "<title>I</title><link>item</link></item></channel></rss>"
    )
    bad_base_content = extract_structured(rss_bad_base, kind="feed", url="https://example.org/feed.xml").content
    assert "javascript:" not in bad_base_content and "](item)" not in bad_base_content

    # LOW-1: Trailing NBSP (&#160;) is preserved and percent-encoded as %C2%A0 in RSS & Atom.
    rss_nbsp = (
        '<rss version="2.0"><channel><title>T</title><item><title>I</title>'
        "<link>x&#160;</link></item></channel></rss>"
    )
    atom_nbsp = (
        '<feed xmlns="http://www.w3.org/2005/Atom"><title>T</title><entry><title>I</title>'
        '<link href="x&#160;"/></entry></feed>'
    )
    for feed_xml in (rss_nbsp, atom_nbsp):
        content = extract_structured(feed_xml, kind="feed", url="https://example.org/doc/feed.xml").content
        assert "https://example.org/doc/x%C2%A0" in content, content

    # MEDIUM-4: Relative xml:base without doc_url preserves absolute links and resolves relative links.
    rss_rel_base = (
        '<rss version="2.0"><channel xml:base="/posts/"><title>T</title>'
        "<item><title>Abs</title><link>https://other.example/b</link></item>"
        "<item><title>Rel</title><link>item</link></item></channel></rss>"
    )
    atom_rel_base = (
        '<feed xmlns="http://www.w3.org/2005/Atom" xml:base="/posts/"><title>T</title>'
        '<entry><title>Abs</title><link href="https://other.example/b"/></entry>'
        '<entry><title>Rel</title><link href="item"/></entry></feed>'
    )
    for feed_xml in (rss_rel_base, atom_rel_base):
        content = extract_structured(feed_xml, kind="feed", url="").content
        assert "https://other.example/b" in content, content
        assert "(/posts/item)" in content, content


def test_round92_regressions() -> None:
    # MEDIUM-2: Relative xml:base + relative link resolution preserves empty // segments and leading ..
    for xml_base, href, expected in (
        ("/a//b/", "item", "/a//b/item"),
        ("../assets/", "item", "../assets/item"),
        ("assets/", "../../item", "../item"),
        ("/a/", "x//y", "/a/x//y"),
    ):
        rss = (
            f'<rss version="2.0"><channel xml:base="{xml_base}"><title>T</title>'
            f"<item><title>I</title><link>{href}</link></item></channel></rss>"
        )
        atom = (
            f'<feed xmlns="http://www.w3.org/2005/Atom" xml:base="{xml_base}"><title>T</title>'
            f'<entry><title>I</title><link href="{href}"/></entry></feed>'
        )
        for feed_xml in (rss, atom):
            content = extract_structured(feed_xml, kind="feed", url="").content
            assert f"({expected})" in content, (xml_base, href, expected, content)

    # LOW-2: NBSP-only URLs (&#160;) are preserved and encoded as %C2%A0 in RSS, Atom, and unnamespaced Atom.
    rss_nbsp_only = (
        '<rss version="2.0"><channel><title>T</title><item><title>I</title>'
        "<link>&#160;</link></item></channel></rss>"
    )
    atom_nbsp_only = (
        '<feed xmlns="http://www.w3.org/2005/Atom"><title>T</title><entry><title>I</title>'
        '<link href="&#160;"/></entry></feed>'
    )
    unns_atom_nbsp = (
        '<feed><title>T</title><entry><title>I</title><link href="&#160;"/></entry></feed>'
    )
    assert detect_structured_kind("application/xml", unns_atom_nbsp.encode("utf-8")) == "feed"
    for feed_xml in (rss_nbsp_only, atom_nbsp_only, unns_atom_nbsp):
        content = extract_structured(feed_xml, kind="feed", url="https://example.org/doc/path").content
        assert "https://example.org/doc/%C2%A0" in content, content


def test_round93_regressions() -> None:
    from tls_extract.extractors import clean_markdown_text, resolve_url_whatwg

    # MEDIUM-3: #fragment preserved on scheme-relative URLs when base URL is relative.
    rel_bases = ("assets/", "/a/", "//site.org/base/")
    scheme_rel_urls = (
        "//docs.example/chapter?q=x#section",
        "//docs.example/chapter#",
        "//docs.example/chapter#a#b",
    )
    for rel_base in rel_bases:
        for raw_url in scheme_rel_urls:
            for res_frag in (True, False):
                assert (
                    resolve_url_whatwg(raw_url, rel_base, resolve_fragments=res_frag) == raw_url
                ), (rel_base, raw_url, res_frag)
            rss = (
                f'<rss version="2.0"><channel xml:base="{rel_base}"><title>T</title>'
                f"<item><title>I</title><link>{raw_url}</link></item></channel></rss>"
            )
            atom = (
                f'<feed xmlns="http://www.w3.org/2005/Atom" xml:base="{rel_base}"><title>T</title>'
                f'<entry><title>I</title><link href="{raw_url}"/></entry></feed>'
            )
            for feed_xml in (rss, atom):
                content = extract_structured(feed_xml, kind="feed", url="").content
                assert f"({raw_url})" in content, (rel_base, raw_url, content)
            rss_doc_base = (
                '<rss version="2.0"><channel><title>T</title>'
                f"<item><title>I</title><link>{raw_url}</link></item></channel></rss>"
            )
            atom_doc_base = (
                '<feed xmlns="http://www.w3.org/2005/Atom"><title>T</title>'
                f'<entry><title>I</title><link href="{raw_url}"/></entry></feed>'
            )
            for feed_xml in (rss_doc_base, atom_doc_base):
                content = extract_structured(feed_xml, kind="feed", url=rel_base).content
                assert f"({raw_url})" in content, (rel_base, raw_url, content)
        assert (
            resolve_url_whatwg("//docs.example:443/a b#c d", rel_base, resolve_fragments=True)
            == "//docs.example/a%20b#c%20d"
        )
        assert resolve_url_whatwg("//", rel_base, resolve_fragments=True) is None
        assert resolve_url_whatwg("//[::1", rel_base, resolve_fragments=True) is None

    # MEDIUM-6: Markdown fast-path preserves significant two-space hard line breaks.
    assert extract_structured("alpha  \nbeta", kind="markdown").content == "alpha  \nbeta"
    assert extract_structured("alpha   \nbeta", kind="markdown").content == "alpha  \nbeta"
    assert extract_structured("alpha     \nbeta", kind="markdown").content == "alpha  \nbeta"
    assert (
        extract_structured(
            "[a](#fragment)  \n[b](link#frag)\n\n```md\ninside   \n```",
            kind="markdown",
        ).content
        == "[a](#fragment)  \n[b](link#frag)\n\n```md\ninside   \n```"
    )
    assert (
        extract_structured("alpha  \n```md\ncode   \n```", kind="markdown").content
        == "alpha\n```md\ncode   \n```"
    )
    assert extract_structured("alpha  ", kind="markdown").content == "alpha"
    assert extract_structured("alpha  \n", kind="markdown").content == "alpha"
    assert extract_structured("alpha  \n\nbeta", kind="markdown").content == "alpha\n\nbeta"
    assert extract_structured("alpha  \n   \nbeta", kind="markdown").content == "alpha\n\nbeta"
    assert extract_structured("   \nbeta", kind="markdown").content == "beta"
    assert extract_structured("alpha \nbeta", kind="markdown").content == "alpha\nbeta"
    assert extract_structured("alpha  \t\nbeta", kind="markdown").content == "alpha\nbeta"
    assert extract_structured("alpha\t  \nbeta", kind="markdown").content == "alpha\t  \nbeta"
    assert (
        extract_structured("<div>\nfoo  \nbar\n</div>", kind="markdown").content
        == "<div>\nfoo\nbar\n</div>"
    )
    assert extract_structured("alpha  \n<div>x</div>", kind="markdown").content == "alpha\n<div>x</div>"
    assert extract_structured("<b>a</b>  \nb", kind="markdown").content == "<b>a</b>  \nb"
    assert extract_structured("alpha  \nbeta", kind="plaintext").content == "alpha\nbeta"
    assert clean_markdown_text("alpha  \nbeta") == "alpha\nbeta"
    assert clean_markdown_text("alpha  \nbeta", preserve_leading_indent=True) == "alpha\nbeta"
    assert clean_markdown_text("alpha  \nbeta", preserve_hard_breaks=True) == "alpha  \nbeta"


def test_round94_regressions() -> None:
    # LOW-6: Do not preserve hard breaks across Markdown block/container boundaries
    # and never normalize trailing spaces inside multi-line inline code spans.
    for src, expected in (
        ("# T  \nbody", "# T\nbody"),
        ("a  \n# H", "a\n# H"),
        ("a  \n- b", "a\n- b"),
        ("a  \n* b", "a\n* b"),
        ("a  \n+ b", "a\n+ b"),
        ("a  \n1. b", "a\n1. b"),
        ("a  \n1) b", "a\n1) b"),
        ("a  \n2. b", "a  \n2. b"),
        ("a  \n---", "a\n---"),
        ("a  \n***", "a\n***"),
        ("a  \n___", "a\n___"),
        ("a  \n===", "a\n==="),
        ("a  \n- ", "a\n-"),
        ("a  \n> b", "a\n> b"),
        ("> # T  \n> body", "> # T\n> body"),
        ("> a  \n> # H", "> a\n> # H"),
        ("> a  \n> - b", "> a\n> - b"),
        ("> a  \n> ---", "> a\n> ---"),
        ("> a  \n>\n> b", "> a\n>\n> b"),
        ("> a  \n>   \n> b", "> a\n>\n> b"),
        ("> > a  \n> >\n> > b", "> > a\n> >\n> > b"),
        ("> a  \n> b", "> a  \n> b"),
        ("> > a  \n> > b", "> > a  \n> > b"),
        ("> a  \nb", "> a  \nb"),
        ("- a  \n  b", "- a  \n  b"),
        ("1. a  \n   b", "1. a  \n   b"),
        ("- a  \n- b", "- a\n- b"),
        (
            "| h1 | h2 |  \n| --- | --- |\n| c1 | c2 |  \n| d1 | d2 |",
            "| h1 | h2 |\n| --- | --- |\n| c1 | c2 |\n| d1 | d2 |",
        ),
        ("[foo]: https://example.com  \nbar", "[foo]: https://example.com\nbar"),
        ("`a   \nb`", "`a   \nb`"),
        ("``a   \nb``", "``a   \nb``"),
        ("``a   \nb`   \nc``", "``a   \nb`   \nc``"),
        ("`a \nb`", "`a \nb`"),
        ("`a   \nb`   \nc", "`a   \nb`  \nc"),
        ("a   \n`b   \nc`", "a  \n`b   \nc`"),
        ("> `a   \n> b`", "> `a   \n> b`"),
        ("> `a   \n>\n> b`", "> `a\n>\n> b`"),
        ("# `a   \nb`", "# `a\nb`"),
        ("`a   \n   \nb`", "`a\n\nb`"),
        ("`a   \nb", "`a  \nb"),
        ("\\`a   \nb`", "\\`a  \nb`"),
    ):
        assert extract_structured(src, kind="markdown").content == expected, (src, expected)


def test_round95_regressions() -> None:
    from tls_extract.extractors import _build_md_code_span_end

    # LOW-2: Backticks inside Markdown link titles/destinations and inline HTML tags/autolinks
    # must not open inline code spans and corrupt following multi-line code spans.
    for src in (
        '[x](a "title `") `c \nd`',
        "[x](a 'title `') `c \nd`",
        "[x](a (title `)) `c \nd`",
        '<i title="`"> `c \nd`',
        "<i title='`'> `c \nd`",
        'a <!-- ` --> `c \nd`',
        '<https://example.com/`> `c \nd`',
        'say "hi" `c \nd`',
        '[![img](u1)](u2 "title `") `c \nd`',
    ):
        assert extract_structured(src, kind="markdown").content == src, src

    # Real code spans still take precedence over HTML tags and link titles per CommonMark §6.1.
    assert _build_md_code_span_end('<!-- ` --> `c \nd`') == {11: 17}
    assert _build_md_code_span_end('`<i title="`">`') == {0: 12}
    assert _build_md_code_span_end('``<i title="`">``') == {0: 17}
    assert _build_md_code_span_end('[a `b](u "c`")') == {3: 12}
    assert _build_md_code_span_end('[[b](u1)](u2 "t `") `c \nd`') == {16: 21}
    assert _build_md_code_span_end('[x] ](a "t `") `c \nd`') == {11: 16}


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (
            "https://github.com/owner/repo/blob/main/README.md",
            "https://raw.githubusercontent.com/owner/repo/main/README.md",
        ),
        (
            "https://GITHUB.COM/owner/repo/blob/feature/sub/src/app.py",
            "https://raw.githubusercontent.com/owner/repo/feature/sub/src/app.py",
        ),
        ("https://github.com/owner/repo/blob/main/config.yaml", "https://raw.githubusercontent.com/owner/repo/main/config.yaml"),
        ("https://github.com/owner/repo/blob/main/image.png", None),
        ("https://github.com/owner/repo/blob/main/archive.tar.gz", None),
        ("https://github.com/owner/repo/blob/main/../secret.py", None),
        ("https://github.com/owner/repo/blob/main/%2e%2e/secret.py", None),
        ("https://github.com/owner/repo/blob/main/%252e%252e/secret.py", None),
        ("https://github.com/owner/repo/blob/main/README.md?raw=1", None),
        ("https://github.com/owner/repo/blob/main/README.md?", None),
        ("http://github.com/owner/repo/blob/main/README.md", None),
        ("https://user@github.com/owner/repo/blob/main/README.md", None),
        ("https://github.com:443/owner/repo/blob/main/README.md", None),
        ("https://evil.example/owner/repo/blob/main/README.md", None),
        ("https://github.com/owner/repo/tree/main/src", None),
        ("https://github.com/owner/repo/blob//README.md", None),
        ("https://github.com/owner/repo/blob/main/a%5cb.py", None),
    ],
)
def test_rewrite_fast_path_url(url: str, expected: str | None) -> None:
    assert rewrite_fast_path_url(url) == expected


def test_rewrite_fast_path_url_disabled() -> None:
    url = "https://github.com/owner/repo/blob/main/README.md"
    assert rewrite_fast_path_url(url, enabled=False) is None


def test_round125_bomless_wide_xml_and_feeds() -> None:
    """Verify Round 125 MEDIUM-2: BOM-less UTF-16/UTF-32 XML, RSS, and Atom feeds."""
    import asyncio

    from tls_extract.extractors.charset import decode_bytes, detect_bomless_wide_xml_encoding
    from tls_extract.extractors.structured import detect_structured_kind, extract_structured
    from tls_extract.models import FetchResponse
    from tls_extract.pipeline import TlsExtractor

    xml_doc = (
        '<?xml version="1.0" encoding="{enc}"?>'
        "<root><title>Привет</title><bodyText>Статья</bodyText></root>"
    )
    rss_doc = (
        '<?xml version="1.0" encoding="{enc}"?>'
        '<rss version="2.0"><channel>'
        "<title>Привет</title><link>https://example.org/</link><description>Статья</description>"
        "<item><title>Новость</title><link>https://example.org/1</link><description>Текст</description></item>"
        "</channel></rss>"
    )
    atom_doc = (
        '<?xml version="1.0" encoding="{enc}"?>'
        '<feed xmlns="http://www.w3.org/2005/Atom">'
        "<title>Привет</title>"
        '<entry><title>Статья</title><link href="https://example.org/a"/></entry>'
        "</feed>"
    )
    atom_unns_doc = (
        '<?xml version="1.0" encoding="{enc}"?>'
        "<feed>"
        "<title>Привет</title>"
        '<entry><title>Статья</title><link href="https://example.org/a"/></entry>'
        "</feed>"
    )

    for codec, label in (
        ("utf-16-le", "UTF-16LE"),
        ("utf-16-be", "UTF-16BE"),
        ("utf-32-le", "UTF-32LE"),
        ("utf-32-be", "UTF-32BE"),
    ):
        xml_bytes = xml_doc.format(enc=label).encode(codec)
        assert detect_bomless_wide_xml_encoding(xml_bytes) == codec
        assert detect_structured_kind("application/xml", xml_bytes) == "xml"
        for feed_tmpl in (rss_doc, atom_doc, atom_unns_doc):
            feed_bytes = feed_tmpl.format(enc=label).encode(codec)
            assert detect_bomless_wide_xml_encoding(feed_bytes) == codec
            assert detect_structured_kind("application/xml", feed_bytes) == "feed", (codec, feed_tmpl[:40])
            text, enc = decode_bytes(feed_bytes, content_type="application/xml", is_xml=True)
            assert enc == codec
            parsed = extract_structured(text, kind="feed")
            assert "Привет" in parsed.title and "Статья" in parsed.content, (codec, parsed)

    class _FakeTransport:
        def __init__(self, payload: bytes) -> None:
            self._payload = payload

        async def fetch(self, url: str, **_kwargs: object) -> FetchResponse:
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers={"Content-Type": "application/xml"},
                raw_headers=[("Content-Type", "application/xml")],
                body=self._payload,
                content_type="application/xml",
                redirect_chain=[url],
            )

        async def aclose(self) -> None:
            return None

    async def _run_e2e() -> None:
        for codec, label in (("utf-16-le", "UTF-16LE"), ("utf-16-be", "UTF-16BE")):
            for kind, tmpl in (("xml", xml_doc), ("feed", rss_doc), ("feed", atom_doc)):
                payload = tmpl.format(enc=label).encode(codec)
                async with TlsExtractor(transport=_FakeTransport(payload)) as ext:
                    doc = await ext.extract_one(f"https://example.org/{kind}-{codec}.xml")
                assert doc.error is None, (codec, kind, doc.error)
                assert "Привет" in (doc.title + "\n" + doc.content), (codec, kind, doc.title, doc.content)
                assert "Статья" in doc.content, (codec, kind, doc.content)

    asyncio.run(_run_e2e())


def test_round126_bomless_wide_generic_http_charset_feeds() -> None:
    """Verify Round 126 MEDIUM-3: generic HTTP charset=UTF-16/UTF-32 on BOM-less feeds."""
    import asyncio

    from tls_extract.extractors.charset import decode_bytes
    from tls_extract.extractors.structured import detect_structured_kind
    from tls_extract.models import FetchResponse
    from tls_extract.pipeline import TlsExtractor

    rss_body = (
        "{decl}"
        '<rss version="2.0"><channel>'
        "<title>Привет</title><link>https://example.org/</link><description>Статья</description>"
        "<item><title>Новость</title><link>https://example.org/1</link><description>Текст</description></item>"
        "</channel></rss>"
    )
    atom_body = (
        "{decl}"
        '<feed xmlns="http://www.w3.org/2005/Atom">'
        "<title>Привет</title>"
        '<entry><title>Статья</title><link href="https://example.org/a"/></entry>'
        "</feed>"
    )

    for codec, generic_hdr in (
        ("utf-16-be", "UTF-16"),
        ("utf-16-le", "UTF-16"),
        ("utf-32-be", "UTF-32"),
        ("utf-32-le", "UTF-32"),
    ):
        for decl in (f'<?xml version="1.0" encoding="{generic_hdr}"?>', ""):
            for tmpl in (rss_body, atom_body):
                src = tmpl.format(decl=decl)
                raw = src.encode(codec)
                for mime in ("application/rss+xml", "application/xml"):
                    ctype = f"{mime}; charset={generic_hdr}"
                    text, enc = decode_bytes(raw, content_type=ctype, is_xml=True)
                    assert enc == codec, (codec, decl, mime, enc)
                    assert text == src, (codec, decl, mime)
                    assert detect_structured_kind(ctype, raw) == "feed", (codec, decl, mime)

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
        for codec, generic_hdr in (
            ("utf-16-be", "UTF-16"),
            ("utf-16-le", "UTF-16"),
            ("utf-32-be", "UTF-32"),
            ("utf-32-le", "UTF-32"),
        ):
            for decl in (f'<?xml version="1.0" encoding="{generic_hdr}"?>', ""):
                for mime, tmpl in (
                    ("application/rss+xml", rss_body),
                    ("application/xml", rss_body),
                    ("application/xml", atom_body),
                ):
                    ctype = f"{mime}; charset={generic_hdr}"
                    payload = tmpl.format(decl=decl).encode(codec)
                    async with TlsExtractor(transport=_FakeTransport(payload, ctype)) as ext:
                        doc = await ext.extract_one(f"https://example.org/feed-{codec}.xml")
                    assert doc.error is None, (codec, decl, mime, doc.error)
                    assert "Привет" in doc.title, (codec, decl, mime, doc.title)
                    assert "Статья" in doc.content, (codec, decl, mime, doc.content)

    asyncio.run(_run_e2e())


def test_round127_bomless_prologless_wide_feeds() -> None:
    """Verify Round 127 MEDIUM-2: prolog-less BOM-less UTF-16/UTF-32 RSS/Atom without HTTP charset."""
    import asyncio

    from tls_extract.extractors.charset import (
        decode_bytes,
        detect_bomless_wide_markup_encoding,
    )
    from tls_extract.extractors.structured import detect_structured_kind
    from tls_extract.models import FetchResponse
    from tls_extract.pipeline import TlsExtractor

    rss_no_prolog = (
        '<rss version="2.0"><channel>'
        "<title>Привет</title><link>https://example.org/</link><description>Новости</description>"
        "<item><title>Новости</title><link>https://example.org/1</link><description>Текст</description></item>"
        "</channel></rss>"
    )
    atom_no_prolog = (
        '<feed xmlns="http://www.w3.org/2005/Atom">'
        "<title>Привет</title>"
        '<entry><title>Новости</title><link href="https://example.org/a"/></entry>'
        "</feed>"
    )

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
        for codec in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
            for prefix_ws in ("", "\n  "):
                for tmpl in (rss_no_prolog, atom_no_prolog):
                    src = prefix_ws + tmpl
                    raw = src.encode(codec)
                    assert detect_bomless_wide_markup_encoding(raw) == codec
                    assert detect_structured_kind("application/xml", raw) == "feed", (codec, prefix_ws)
                    text, enc = decode_bytes(raw, content_type="application/xml", is_xml=True)
                    assert enc == codec and text == src
                    async with TlsExtractor(transport=_FakeTransport(raw, "application/xml")) as ext:
                        doc = await ext.extract_one(f"https://example.org/prologless-{codec}.xml")
                    assert doc.error is None, (codec, prefix_ws, doc.error)
                    assert doc.title == "Привет", (codec, prefix_ws, doc.title)
                    assert "Новости" in doc.content, (codec, prefix_ws, doc.content)

    asyncio.run(_run_e2e())


def test_round128_bomless_xml_stylesheet_pi_rss() -> None:
    """Verify Round 128 MEDIUM-4: <?xml-stylesheet ...?> + RSS in BOM-less wide encodings."""
    import asyncio

    from tls_extract.extractors.charset import (
        decode_bytes,
        detect_bomless_wide_xml_encoding,
    )
    from tls_extract.models import FetchResponse
    from tls_extract.pipeline import TlsExtractor

    rss_src = (
        '<?xml-stylesheet type="text/xsl" href="feed.xsl"?>'
        '<rss version="2.0"><channel>'
        "<title>Привет</title><link>https://example.org/</link><description>Новости дня</description>"
        "<item><title>Новости дня</title><link>https://example.org/1</link><description>Текст</description></item>"
        "</channel></rss>"
    )

    class _FakeTransport:
        def __init__(self, payload: bytes) -> None:
            self._payload = payload

        async def fetch(self, url: str, **_kwargs: object) -> FetchResponse:
            return FetchResponse(
                requested_url=url,
                final_url=url,
                status_code=200,
                headers={"Content-Type": "application/xml"},
                raw_headers=[("Content-Type", "application/xml")],
                body=self._payload,
                content_type="application/xml",
                redirect_chain=[url],
            )

        async def aclose(self) -> None:
            return None

    async def _run_e2e() -> None:
        for codec in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
            raw = rss_src.encode(codec)
            assert detect_bomless_wide_xml_encoding(raw) is None, codec
            text, enc = decode_bytes(raw, content_type="application/xml", is_xml=True)
            assert enc == codec and text == rss_src, (codec, enc)
            async with TlsExtractor(transport=_FakeTransport(raw)) as ext:
                doc = await ext.extract_one(f"https://example.org/pi-{codec}.xml")
            assert doc.error is None, (codec, doc.error)
            assert doc.title == "Привет", (codec, doc.title)
            assert "Новости дня" in doc.content, (codec, doc.content)

    asyncio.run(_run_e2e())


def test_round129_bomless_wide_non_ascii_xml_roots() -> None:
    """Verify Round 129 MEDIUM-3: BOM-less wide XML with non-ASCII NameStartChar roots."""
    from tls_extract.extractors.charset import (
        decode_bytes,
        detect_bomless_wide_markup_encoding,
    )
    from tls_extract.extractors.structured import extract_structured

    for src, expected_substr in (
        ("<документ>Привет</документ>", "Привет"),
        ("\n  \t<документ>Привет</документ>", "Привет"),
        ("<文書>こんにちは</文書>", "こんにちは"),
        ("<\U00010000>ok</\U00010000>", "ok"),
    ):
        for codec in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
            raw = src.encode(codec)
            assert detect_bomless_wide_markup_encoding(raw) == codec, (src, codec)
            text, enc = decode_bytes(raw, content_type="application/xml", is_xml=True)
            assert enc == codec and text == src, (src, codec, enc)
            parsed = extract_structured(text, kind="xml")
            assert not parsed.warning, (src, codec, parsed.warning)
            assert expected_substr in parsed.content, (src, codec, parsed.content)

    # Unpaired surrogates immediately after '<' are rejected cleanly.
    for bad_raw in (
        b"<\x00\x00\xd8",  # UTF-16LE high surrogate at EOF
        b"<\x00\x00\xd8a\x00",  # UTF-16LE high surrogate followed by non-low surrogate
        b"<\x00\x00\xdc",  # UTF-16LE unpaired low surrogate
        b"\x00<\xd8\x00\x00a",  # UTF-16BE high surrogate followed by non-low surrogate
        b"\x00\x00\x00<\x00\x00\xd8\x00",  # UTF-32BE surrogate code point
        b"<\x00\x00\x00\x00\xd8\x00\x00",  # UTF-32LE surrogate code point
    ):
        assert detect_bomless_wide_markup_encoding(bad_raw) is None, bad_raw


def test_round130_bomless_wide_long_leading_whitespace() -> None:
    """Verify Round 130 MEDIUM-2: BOM-less wide XML with >64 leading whitespace chars."""
    from tls_extract.extractors.charset import (
        decode_bytes,
        detect_bomless_wide_markup_encoding,
    )
    from tls_extract.extractors.structured import extract_structured

    for src, expected_substr in (
        (" " * 65 + "<документ>Привет</документ>", "Привет"),
        ("\n\t " * 100 + "<doc>ok</doc>", "ok"),
    ):
        for codec in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
            raw = src.encode(codec)
            assert detect_bomless_wide_markup_encoding(raw) == codec, (codec, len(src))
            text, enc = decode_bytes(raw, content_type="application/xml", is_xml=True)
            assert enc == codec and text == src, (codec, enc)
            parsed = extract_structured(text, kind="xml")
            assert not parsed.warning, (codec, parsed.warning)
            assert expected_substr in parsed.content, (codec, parsed.content)
