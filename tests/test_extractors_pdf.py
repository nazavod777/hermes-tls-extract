"""Unit tests for PDF detection and extraction."""

from __future__ import annotations

import io
import sys
import threading
import time
import types
from concurrent.futures import ThreadPoolExecutor

import pytest
from pypdf import PdfWriter
from pypdf.generic import (
    DecodedStreamObject,
    DictionaryObject,
    NameObject,
)

from tls_extract.extractors.pdf import (
    PdfExtractionError,
    _extract_with_pypdf,
    extract_pdf,
    is_pdf_response,
)


def _escape_pdf_text(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _build_pdf(
    pages: list[str],
    *,
    title: str | None = None,
    author: str | None = None,
    password: str | None = None,
) -> bytes:
    """Create a valid PDF in memory with optional extractable text, metadata, and encryption."""
    writer = PdfWriter()
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
            NameObject("/Encoding"): NameObject("/WinAnsiEncoding"),
        }
    )
    font_ref = writer._add_object(font)

    for text in pages:
        page = writer.add_blank_page(width=612, height=792)
        if text:
            page[NameObject("/Resources")] = DictionaryObject(
                {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font_ref})}
            )
            stream = DecodedStreamObject()
            stream.set_data(f"BT /F1 12 Tf 72 720 Td ({_escape_pdf_text(text)}) Tj ET".encode("latin-1"))
            page[NameObject("/Contents")] = writer._add_object(stream)

    meta: dict[str, str] = {}
    if title is not None:
        meta["/Title"] = title
    if author is not None:
        meta["/Author"] = author
    if meta:
        writer.add_metadata(meta)

    if password is not None:
        writer.encrypt(password)

    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


def test_is_pdf_response_by_mime_and_magic() -> None:
    assert is_pdf_response("application/pdf", b"not-even-magic")
    assert is_pdf_response("Application/PDF; charset=binary", b"")
    assert is_pdf_response("application/octet-stream", b"%PDF-1.7\n...")
    assert is_pdf_response("", b"\xef\xbb\xbf \r\n%PDF-1.4\n")
    assert not is_pdf_response("text/html", b"<html>hello</html>")
    assert not is_pdf_response("", b"")


def test_extract_pdf_multipage_and_metadata() -> None:
    pdf_bytes = _build_pdf(
        ["First page hello world", "Second page details"],
        title="Sample Report",
        author="Jane Doe",
    )
    doc = _extract_with_pypdf(pdf_bytes)
    assert doc.title == "Sample Report"
    assert doc.author == "Jane Doe"
    assert doc.page_count == 2
    assert doc.extraction_method == "pypdf"
    assert doc.warning == ""
    assert "## Page 1" in doc.content
    assert "First page hello world" in doc.content
    assert "## Page 2" in doc.content
    assert "Second page details" in doc.content

    via_public = extract_pdf(pdf_bytes, url="https://example.com/report.pdf")
    assert via_public.page_count == 2
    assert "First page hello world" in via_public.content


def test_extract_pdf_max_pages_truncation() -> None:
    pdf_bytes = _build_pdf(["Page one", "Page two", "Page three", "Page four"])
    doc = _extract_with_pypdf(pdf_bytes, max_pages=2)
    assert doc.page_count == 4
    assert "## Page 1" in doc.content
    assert "## Page 2" in doc.content
    assert "Page three" not in doc.content
    assert "*[Truncated: extracted 2 of 4 pages]*" in doc.content


def test_extract_pdf_scanned_image_only_warns() -> None:
    pdf_bytes = _build_pdf(["", ""], title="Scanned Invoice")
    doc = _extract_with_pypdf(pdf_bytes)
    assert doc.title == "Scanned Invoice"
    assert doc.content == ""
    assert doc.page_count == 2
    assert doc.extraction_method == "pypdf"
    assert "no extractable text" in doc.warning.lower()


def test_extract_pdf_password_protected_raises() -> None:
    pdf_bytes = _build_pdf(["Secret text"], password="top-secret")
    with pytest.raises(PdfExtractionError, match="password-protected"):
        _extract_with_pypdf(pdf_bytes)


def test_extract_pdf_empty_user_password_decrypts() -> None:
    pdf_bytes = _build_pdf(["Readable restricted page"], password="")
    doc = _extract_with_pypdf(pdf_bytes)
    assert "Readable restricted page" in doc.content


def test_extract_pdf_corrupt_and_empty_bytes_raise() -> None:
    with pytest.raises(PdfExtractionError):
        extract_pdf(b"")
    with pytest.raises(PdfExtractionError):
        _extract_with_pypdf(b"%PDF-1.7\nnot valid pdf garbage")
    with pytest.raises(PdfExtractionError):
        extract_pdf(b"totally corrupt")


def test_extract_pdf_invalid_max_pages_raises() -> None:
    with pytest.raises(ValueError, match="max_pages"):
        extract_pdf(b"%PDF-1.4", max_pages=0)


def test_extract_pdf_skips_pymupdf_when_absent(monkeypatch: pytest.MonkeyPatch) -> None:
    pdf_bytes = _build_pdf(["Fallback check"])
    monkeypatch.setattr("tls_extract.extractors.pdf.importlib.util.find_spec", lambda name: None)
    doc = extract_pdf(pdf_bytes)
    assert doc.extraction_method == "pypdf"
    assert "Fallback check" in doc.content


def test_extract_pdf_partial_max_pages_empty_warning() -> None:
    pdf_bytes = _build_pdf(["", "Actual content on page two"])
    partial = _extract_with_pypdf(pdf_bytes, max_pages=1)
    assert partial.content == ""
    assert partial.page_count == 2
    assert partial.warning == "No extractable text found in the first 1 of 2 pages"

    full = _extract_with_pypdf(pdf_bytes, max_pages=2)
    assert full.warning == ""
    assert "## Page 2" in full.content
    assert "Actual content on page two" in full.content


def test_extract_pdf_pymupdf_fallback_and_password_error(monkeypatch: pytest.MonkeyPatch) -> None:
    pdf_bytes = _build_pdf(["Fallback via pypdf"])
    monkeypatch.setattr("tls_extract.extractors.pdf.importlib.util.find_spec", lambda name: object())

    failing_fitz = types.ModuleType("fitz")

    def _boom_open(*, stream: bytes, filetype: str) -> object:
        raise RuntimeError("synthetic pymupdf crash")

    failing_fitz.open = _boom_open  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "fitz", failing_fitz)

    doc = extract_pdf(pdf_bytes)
    assert doc.extraction_method == "pypdf"
    assert "Fallback via pypdf" in doc.content

    class _LockedDoc:
        needs_pass = True

        def authenticate(self, password: str) -> int:
            return 0

        def close(self) -> None:
            pass

    def _locked_open(*, stream: bytes, filetype: str) -> _LockedDoc:
        return _LockedDoc()

    locked_fitz = types.ModuleType("fitz")
    locked_fitz.open = _locked_open  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "fitz", locked_fitz)

    with pytest.raises(PdfExtractionError, match="password-protected"):
        extract_pdf(pdf_bytes)


def test_extract_pdf_pymupdf_is_serialized_across_threads(monkeypatch: pytest.MonkeyPatch) -> None:
    state_lock = threading.Lock()
    active = 0
    peak_active = 0

    class _MockPage:
        def get_text(self, mode: str) -> str:
            nonlocal active, peak_active
            time.sleep(0.02)
            with state_lock:
                peak_active = max(peak_active, active)
            return "mock page text"

    class _MockDoc:
        needs_pass = False
        page_count = 1

        def __init__(self) -> None:
            self.metadata = {"title": "Mock", "author": "Tester"}

        def load_page(self, idx: int) -> _MockPage:
            return _MockPage()

        def close(self) -> None:
            nonlocal active
            with state_lock:
                active -= 1

    fake_fitz = types.ModuleType("fitz")

    def _open(*, stream: bytes, filetype: str) -> _MockDoc:
        nonlocal active, peak_active
        with state_lock:
            active += 1
            peak_active = max(peak_active, active)
        time.sleep(0.02)
        return _MockDoc()

    fake_fitz.open = _open  # type: ignore[attr-defined]
    monkeypatch.setattr("tls_extract.extractors.pdf.importlib.util.find_spec", lambda name: object())
    monkeypatch.setitem(sys.modules, "fitz", fake_fitz)

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: extract_pdf(b"%PDF-1.4 mock"), range(4)))

    assert all(r.extraction_method == "pymupdf" for r in results)
    assert peak_active == 1


def test_extract_pdf_pymupdf_close_errors_fallback_and_do_not_mask_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pdf_bytes = _build_pdf(["Recovered by pypdf"])
    monkeypatch.setattr("tls_extract.extractors.pdf.importlib.util.find_spec", lambda name: object())

    # 1. Both read and close() fail -> falls back to pypdf.
    class _ReadAndCloseFailDoc:
        needs_pass = False
        page_count = 1

        def __init__(self) -> None:
            self.metadata = {}

        def load_page(self, idx: int) -> object:
            raise RuntimeError("read boom")

        def close(self) -> None:
            raise RuntimeError("close boom")

    def _open_read_close_fail(*, stream: bytes, filetype: str) -> _ReadAndCloseFailDoc:
        return _ReadAndCloseFailDoc()

    fitz_both = types.ModuleType("fitz")
    fitz_both.open = _open_read_close_fail  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "fitz", fitz_both)

    doc_both = extract_pdf(pdf_bytes)
    assert doc_both.extraction_method == "pypdf"
    assert "Recovered by pypdf" in doc_both.content

    # 2. Only close() fails -> normalized to PdfExtractionError and falls back to pypdf.
    class _OkPage:
        def get_text(self, mode: str) -> str:
            return "ok"

    class _CloseOnlyFailDoc:
        needs_pass = False
        page_count = 1

        def __init__(self) -> None:
            self.metadata = {}

        def load_page(self, idx: int) -> _OkPage:
            return _OkPage()

        def close(self) -> None:
            raise RuntimeError("close boom")

    def _open_close_fail(*, stream: bytes, filetype: str) -> _CloseOnlyFailDoc:
        return _CloseOnlyFailDoc()

    fitz_close = types.ModuleType("fitz")
    fitz_close.open = _open_close_fail  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "fitz", fitz_close)

    doc_close = extract_pdf(pdf_bytes)
    assert doc_close.extraction_method == "pypdf"
    assert "Recovered by pypdf" in doc_close.content

    # 3. Password error + close() failure -> password error is NOT masked.
    class _LockedCloseFailDoc:
        needs_pass = True

        def authenticate(self, password: str) -> int:
            return 0

        def close(self) -> None:
            raise RuntimeError("close boom")

    def _open_locked_close_fail(*, stream: bytes, filetype: str) -> _LockedCloseFailDoc:
        return _LockedCloseFailDoc()

    fitz_locked = types.ModuleType("fitz")
    fitz_locked.open = _open_locked_close_fail  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "fitz", fitz_locked)

    with pytest.raises(PdfExtractionError, match="password-protected"):
        extract_pdf(pdf_bytes)


def test_extract_pdf_zero_pages_warns() -> None:
    writer = PdfWriter()
    writer.add_metadata({"/Title": "Empty Doc", "/Author": "Tester"})
    buf = io.BytesIO()
    writer.write(buf)
    pdf_bytes = buf.getvalue()

    doc = _extract_with_pypdf(pdf_bytes)
    assert doc.title == "Empty Doc"
    assert doc.author == "Tester"
    assert doc.page_count == 0
    assert doc.content == ""
    assert doc.extraction_method == "pypdf"
    assert doc.warning == "PDF contains no pages"

    via_public = extract_pdf(pdf_bytes)
    assert via_public.page_count == 0
    assert via_public.content == ""
    assert via_public.warning == "PDF contains no pages"


def test_extract_pdf_escapes_md_block_boundaries() -> None:
    for marker, expected in (
        ("<pre>", r"\<pre>"),
        ("<!--", r"\<!--"),
        ("<?xml", r"\<?xml"),
        ("<![CDATA[", r"\<![CDATA["),
        ("```", r"\`\`\`"),
        ("~~~", r"\~\~\~"),
    ):
        pdf_bytes = _build_pdf([marker, "Second page details", "Third page"])
        doc = _extract_with_pypdf(pdf_bytes, max_pages=2)
        assert doc.page_count == 3
        assert expected in doc.content
        assert "## Page 2\n\nSecond page details" in doc.content
        assert "*[Truncated: extracted 2 of 3 pages]*" in doc.content
        assert "Third page" not in doc.content


def test_round87_partial_page_error_warnings(monkeypatch: pytest.MonkeyPatch) -> None:
    from pypdf import PdfReader
    from pypdf.errors import PdfStreamError

    from tls_extract.extractors.pdf import _SCANNED_WARNING, _extract_with_pymupdf, _format_failed_pages_label

    # 1. Partial read error: 3-page PDF with corrupted page 2 /ASCIIHexDecode filter.
    base_pdf = _build_pdf(["First", "Second", "Third"])
    reader = PdfReader(io.BytesIO(base_pdf))
    writer = PdfWriter()
    writer.clone_document_from_reader(reader)
    bad_stream = writer.pages[1]["/Contents"].get_object()
    bad_stream[NameObject("/Filter")] = NameObject("/ASCIIHexDecode")
    buf = io.BytesIO()
    writer.write(buf)

    partial_doc = _extract_with_pypdf(buf.getvalue())
    assert partial_doc.page_count == 3
    assert "## Page 1" in partial_doc.content and "First" in partial_doc.content
    assert "## Page 3" in partial_doc.content and "Third" in partial_doc.content
    assert "Second" not in partial_doc.content
    assert "page 2" in partial_doc.warning
    assert "Partial PDF extraction: skipped 1 of 3 pages" in partial_doc.warning

    # 2. Blank remaining pages + failing page 2 -> NOT mislabeled as scanned/image-only.
    blank_plus_bad = _build_pdf(["", "Bad", ""])
    orig_extract_text = type(PdfReader(io.BytesIO(blank_plus_bad)).pages[0]).extract_text

    def _fail_page_two(self: object, *args: object, **kwargs: object) -> str:
        text = orig_extract_text(self, *args, **kwargs)  # type: ignore[arg-type]
        if "Bad" in text:
            raise PdfStreamError("corrupt page 2 stream")
        return text

    monkeypatch.setattr(
        type(PdfReader(io.BytesIO(blank_plus_bad)).pages[0]),
        "extract_text",
        _fail_page_two,
    )
    none_doc = _extract_with_pypdf(blank_plus_bad)
    assert none_doc.content == ""
    assert none_doc.page_count == 3
    assert none_doc.warning != _SCANNED_WARNING
    assert "PDF extraction failed on 1 of 3 pages (page 2)" in none_doc.warning

    # 3. PyMuPDF per-page error handling (partial warning + all-failed error).
    class _PartialPage:
        def __init__(self, idx: int) -> None:
            self._idx = idx

        def get_text(self, mode: str) -> str:
            if self._idx == 1:
                raise RuntimeError("page 2 boom")
            return f"PyMuPDF page {self._idx + 1}"

    class _PartialDoc:
        needs_pass = False
        page_count = 3

        def __init__(self) -> None:
            self.metadata = {"title": "Partial", "author": "Tester"}

        def load_page(self, idx: int) -> _PartialPage:
            return _PartialPage(idx)

        def close(self) -> None:
            pass

    fake_partial_fitz = types.ModuleType("fitz")
    fake_partial_fitz.open = lambda *, stream, filetype: _PartialDoc()  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "fitz", fake_partial_fitz)
    fitz_partial = _extract_with_pymupdf(b"%PDF-1.4 mock")
    assert fitz_partial.page_count == 3
    assert "PyMuPDF page 1" in fitz_partial.content
    assert "PyMuPDF page 3" in fitz_partial.content
    assert "page 2" in fitz_partial.warning

    class _AllFailPage:
        def get_text(self, mode: str) -> str:
            raise RuntimeError("all pages boom")

    class _AllFailDoc:
        needs_pass = False
        page_count = 2

        def __init__(self) -> None:
            self.metadata: dict[str, str] = {}

        def load_page(self, idx: int) -> _AllFailPage:
            return _AllFailPage()

        def close(self) -> None:
            pass

    fake_all_fail_fitz = types.ModuleType("fitz")
    fake_all_fail_fitz.open = lambda *, stream, filetype: _AllFailDoc()  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "fitz", fake_all_fail_fitz)
    with pytest.raises(PdfExtractionError, match="all pages boom"):
        _extract_with_pymupdf(b"%PDF-1.4 mock")

    # Helper formatting check for single, few, and >5 failed pages.
    assert _format_failed_pages_label([2]) == "page 2"
    assert _format_failed_pages_label([2, 4]) == "pages 2, 4"
    assert _format_failed_pages_label([1, 2, 3, 4, 5, 6]) == "pages 1, 2, 3, 4, 5, ..."


def test_round88_silent_pypdf_page_warnings(monkeypatch: pytest.MonkeyPatch) -> None:
    import logging

    from pypdf import PdfReader
    from pypdf.generic import NumberObject

    from tls_extract.extractors.pdf import _SCANNED_WARNING

    def _corrupt_resources(pages: list[str], corrupt_indices: list[int]) -> bytes:
        base_pdf = _build_pdf(pages)
        reader = PdfReader(io.BytesIO(base_pdf))
        writer = PdfWriter()
        writer.clone_document_from_reader(reader)
        for idx in corrupt_indices:
            writer.pages[idx][NameObject("/Resources")] = NumberObject(0)
        buf = io.BytesIO()
        writer.write(buf)
        return buf.getvalue()

    # 1. Partial silent pypdf warning (/Resources = 0 on page 2 of 3).
    partial_bytes = _corrupt_resources(["First", "Second", "Third"], [1])
    partial_doc = _extract_with_pypdf(partial_bytes)
    assert partial_doc.page_count == 3
    assert "## Page 1" in partial_doc.content and "First" in partial_doc.content
    assert "## Page 3" in partial_doc.content and "Third" in partial_doc.content
    assert "Second" not in partial_doc.content
    assert "page 2" in partial_doc.warning

    # 2. Blank pages 1 & 3 + /Resources = 0 on page 2 -> NOT mislabeled as scanned.
    blank_plus_bad = _corrupt_resources(["", "Second", ""], [1])
    none_doc = _extract_with_pypdf(blank_plus_bad)
    assert none_doc.content == ""
    assert none_doc.page_count == 3
    assert none_doc.warning != _SCANNED_WARNING
    assert "page 2" in none_doc.warning

    # 3. All pages /Resources = 0 -> raises PdfExtractionError.
    all_bad = _corrupt_resources(["First", "Second"], [0, 1])
    with pytest.raises(PdfExtractionError, match="Failed to extract text from PDF"):
        _extract_with_pypdf(all_bad)

    # 4. Clean blank page 2 control -> zero warnings.
    clean_bytes = _build_pdf(["First", "", "Third"])
    clean_doc = _extract_with_pypdf(clean_bytes)
    assert clean_doc.page_count == 3
    assert clean_doc.warning == ""

    # 5. Concurrent thread isolation: warnings on corrupted PDFs must not leak to clean PDFs.
    def _run(payload: bytes) -> str:
        return _extract_with_pypdf(payload).warning

    payloads = [clean_bytes, partial_bytes] * 6
    with ThreadPoolExecutor(max_workers=4) as pool:
        warnings = list(pool.map(_run, payloads))
    for i, warning in enumerate(warnings):
        if i % 2 == 0:
            assert warning == "", f"warning leaked to clean PDF at {i}: {warning!r}"
        else:
            assert "page 2" in warning, f"missing warning on corrupt PDF at {i}: {warning!r}"

    # 6. Page with extracted text AND pypdf warning records degraded_pages warning.
    degraded_bytes = _build_pdf(["First", "Second"])
    orig_extract_text = type(PdfReader(io.BytesIO(degraded_bytes)).pages[0]).extract_text

    def _warn_on_page_two(self: object, *args: object, **kwargs: object) -> str:
        text = orig_extract_text(self, *args, **kwargs)  # type: ignore[arg-type]
        if "Second" in text:
            logging.getLogger("pypdf").warning("synthetic degraded page warning")
        return text

    monkeypatch.setattr(
        type(PdfReader(io.BytesIO(degraded_bytes)).pages[0]),
        "extract_text",
        _warn_on_page_two,
    )
    degraded_doc = _extract_with_pypdf(degraded_bytes)
    assert "First" in degraded_doc.content and "Second" in degraded_doc.content
    assert degraded_doc.warning == "Partial PDF extraction: read warnings on 1 of 2 pages (page 2)"


def test_round89_pypdf_hardening(caplog: pytest.LogCaptureFixture) -> None:
    import logging

    from pypdf import PdfReader
    from pypdf.generic import ArrayObject, NullObject, NumberObject

    def _clone_pages(pages: list[str]) -> PdfWriter:
        reader = PdfReader(io.BytesIO(_build_pdf(pages)))
        writer = PdfWriter()
        writer.clone_document_from_reader(reader)
        return writer

    def _write(writer: PdfWriter) -> bytes:
        buf = io.BytesIO()
        writer.write(buf)
        return buf.getvalue()

    # H6: Unsupported filter (NotImplementedError) on page 2 preserves pages 1 & 3; all-pages raises.
    w_bad_filter = _clone_pages(["First", "Second", "Third"])
    w_bad_filter.pages[1]["/Contents"][NameObject("/Filter")] = NameObject("/Bad")
    bad_filter_doc = _extract_with_pypdf(_write(w_bad_filter))
    assert bad_filter_doc.page_count == 3
    assert "First" in bad_filter_doc.content and "Third" in bad_filter_doc.content
    assert "Second" not in bad_filter_doc.content
    assert "page 2" in bad_filter_doc.warning

    w_all_bad_filter = _clone_pages(["First", "Second"])
    for p in w_all_bad_filter.pages:
        p["/Contents"][NameObject("/Filter")] = NameObject("/Bad")
    with pytest.raises(PdfExtractionError, match="Unsupported filter"):
        _extract_with_pypdf(_write(w_all_bad_filter))

    # M1: Suppressed pypdf logger (ERROR) and child logger (CRITICAL) still surface warnings
    # without leaking WARNING records to host/root handlers, and restore logger state afterward.
    w_bad_res = _clone_pages(["First", "Second", "Third"])
    w_bad_res.pages[1][NameObject("/Resources")] = NumberObject(0)
    bad_res_bytes = _write(w_bad_res)

    pypdf_logger = logging.getLogger("pypdf")
    page_logger = logging.getLogger("pypdf._page")
    orig_pypdf_level, orig_pypdf_prop, orig_pypdf_dis = (
        pypdf_logger.level,
        pypdf_logger.propagate,
        pypdf_logger.disabled,
    )
    orig_page_level, orig_page_dis = page_logger.level, page_logger.disabled
    pypdf_logger.setLevel(logging.ERROR)
    page_logger.setLevel(logging.CRITICAL)
    try:
        with caplog.at_level(logging.WARNING):
            doc_m1 = _extract_with_pypdf(bad_res_bytes)
        assert "First" in doc_m1.content and "Third" in doc_m1.content
        assert "page 2" in doc_m1.warning
        assert not [r for r in caplog.records if r.name.startswith("pypdf") and r.levelno < logging.ERROR]
        assert pypdf_logger.level == logging.ERROR
        assert pypdf_logger.propagate == orig_pypdf_prop
        assert pypdf_logger.disabled == orig_pypdf_dis
        assert page_logger.level == logging.CRITICAL
        assert page_logger.disabled == orig_page_dis
    finally:
        pypdf_logger.setLevel(orig_pypdf_level)
        pypdf_logger.propagate = orig_pypdf_prop
        pypdf_logger.disabled = orig_pypdf_dis
        page_logger.setLevel(orig_page_level)
        page_logger.disabled = orig_page_dis

    # M2: Structural validation flags corrupt /Contents = 0 and ArrayObject([NumberObject(0)]),
    # while clean blank pages (NullObject or missing /Contents) remain warning-free.
    w_bad_contents = _clone_pages(["First", "Second", "Third"])
    w_bad_contents.pages[1][NameObject("/Contents")] = NumberObject(0)
    doc_m2_num = _extract_with_pypdf(_write(w_bad_contents))
    assert "First" in doc_m2_num.content and "Third" in doc_m2_num.content
    assert "page 2" in doc_m2_num.warning

    w_bad_array = _clone_pages(["First", "Second", "Third"])
    w_bad_array.pages[1][NameObject("/Contents")] = ArrayObject([NumberObject(0)])
    doc_m2_arr = _extract_with_pypdf(_write(w_bad_array))
    assert "First" in doc_m2_arr.content and "Third" in doc_m2_arr.content
    assert "page 2" in doc_m2_arr.warning

    w_null_blank = _clone_pages(["First", "", "Third"])
    w_null_blank.pages[1][NameObject("/Contents")] = NullObject()
    assert _extract_with_pypdf(_write(w_null_blank)).warning == ""

    w_missing_blank = _clone_pages(["First", "", "Third"])
    w_missing_blank.pages[1].pop("/Contents", None)
    assert _extract_with_pypdf(_write(w_missing_blank)).warning == ""

    # Logger state handling: pypdf.disabled = True captures warning, suppresses pypdf's own records
    # (while allowing enabled pypdf._page child records to propagate per standard Python logging),
    # and restores disabled state; pypdf._page.propagate = False captures warning and restores flag.
    caplog.clear()
    host_records: list[logging.LogRecord] = []

    class _ListHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            host_records.append(record)

    host_handler = _ListHandler(level=logging.WARNING)
    pypdf_logger.addHandler(host_handler)
    pypdf_logger.disabled = True
    try:
        with caplog.at_level(logging.WARNING):
            doc_disabled = _extract_with_pypdf(bad_res_bytes)
        assert "First" in doc_disabled.content and "Third" in doc_disabled.content
        assert "page 2" in doc_disabled.warning
        assert not [r for r in host_records if r.name == "pypdf"]
        assert not [r for r in caplog.records if r.name == "pypdf"]
        assert pypdf_logger.disabled is True
        assert pypdf_logger.propagate == orig_pypdf_prop
    finally:
        pypdf_logger.disabled = orig_pypdf_dis
        pypdf_logger.propagate = orig_pypdf_prop
        pypdf_logger.removeHandler(host_handler)

    orig_page_prop = page_logger.propagate
    page_logger.propagate = False
    try:
        doc_no_prop = _extract_with_pypdf(bad_res_bytes)
        assert "First" in doc_no_prop.content and "Third" in doc_no_prop.content
        assert "page 2" in doc_no_prop.warning
        assert page_logger.propagate is False
    finally:
        page_logger.propagate = orig_page_prop

    # StreamObject is a DictionaryObject subclass in pypdf and must be rejected for /Resources.
    w_stream_res = _clone_pages(["First", "Second", "Third"])
    res_stream = DecodedStreamObject()
    res_stream.set_data(b"stream")
    w_stream_res.pages[1][NameObject("/Resources")] = w_stream_res._add_object(res_stream)
    doc_stream_res = _extract_with_pypdf(_write(w_stream_res))
    assert "page 2" in doc_stream_res.warning

    # Inherited corrupt /Resources on /Parent is caught cleanly.
    w_parent_res = _clone_pages(["First", "Second", "Third"])
    w_parent_res.pages[1].pop("/Resources", None)
    parent_ref = w_parent_res.pages[1]["/Parent"]
    parent_obj = parent_ref.get_object()
    parent_obj[NameObject("/Resources")] = NumberObject(0)
    doc_parent_res = _extract_with_pypdf(_write(w_parent_res))
    assert "page 2" in doc_parent_res.warning


def test_round90_pdf_isolation_and_contents_array() -> None:
    import logging

    from pypdf import PdfReader
    from pypdf.generic import ArrayObject, NullObject, NumberObject

    from tls_extract.extractors.pdf import _SCANNED_WARNING, _capture_pypdf_warnings

    def _clone_pages(pages: list[str]) -> PdfWriter:
        reader = PdfReader(io.BytesIO(_build_pdf(pages)))
        writer = PdfWriter()
        writer.clone_document_from_reader(reader)
        return writer

    def _write(writer: PdfWriter) -> bytes:
        buf = io.BytesIO()
        writer.write(buf)
        return buf.getvalue()

    root_logger = logging.getLogger()
    pypdf_logger = logging.getLogger("pypdf")
    page_logger = logging.getLogger("pypdf._page")
    app_logger = logging.getLogger("app_round90_check")

    orig_pypdf = (pypdf_logger.level, pypdf_logger.propagate, pypdf_logger.disabled)
    orig_page = (page_logger.level, page_logger.propagate, page_logger.disabled)

    captured_root: list[logging.LogRecord] = []

    class _CaptureHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            captured_root.append(record)

    root_handler = _CaptureHandler(level=logging.WARNING)
    root_logger.addHandler(root_handler)
    try:
        # MEDIUM-1: Parent pypdf at WARNING, child pypdf._page at ERROR -> child WARNING does not leak to root,
        # while child ERROR and parent WARNING still reach root, and state restores cleanly.
        pypdf_logger.setLevel(logging.WARNING)
        pypdf_logger.propagate = True
        pypdf_logger.disabled = False
        page_logger.setLevel(logging.ERROR)
        page_logger.propagate = True
        page_logger.disabled = False

        bucket: list[str] = []
        with _capture_pypdf_warnings(bucket):
            page_logger.warning("suppressed-child-warning")
            page_logger.error("allowed-child-error")
            pypdf_logger.warning("allowed-parent-warning")
        assert "suppressed-child-warning" in bucket
        msgs = [(r.name, r.levelno, r.getMessage()) for r in captured_root]
        assert not any(m[2] == "suppressed-child-warning" for m in msgs), msgs
        assert ("pypdf._page", logging.ERROR, "allowed-child-error") in msgs, msgs
        assert ("pypdf", logging.WARNING, "allowed-parent-warning") in msgs, msgs
        assert (pypdf_logger.level, pypdf_logger.propagate, pypdf_logger.disabled) == (
            logging.WARNING,
            True,
            False,
        )
        assert (page_logger.level, page_logger.propagate, page_logger.disabled) == (
            logging.ERROR,
            True,
            False,
        )

        # MEDIUM-1 with child disabled = True (concurrent threads too).
        captured_root.clear()
        page_logger.setLevel(logging.NOTSET)
        page_logger.disabled = True
        w_bad_res = _clone_pages(["First", "Second", "Third"])
        w_bad_res.pages[1][NameObject("/Resources")] = NumberObject(0)
        bad_res_bytes = _write(w_bad_res)

        with ThreadPoolExecutor(max_workers=2) as pool:
            docs = list(pool.map(lambda _: _extract_with_pypdf(bad_res_bytes), range(2)))
        assert all("page 2" in d.warning for d in docs)
        assert not [r for r in captured_root if r.name.startswith("pypdf._page")]
        assert page_logger.disabled is True

        # MEDIUM-2: Shared handler on root and pypdf._page (ERROR, propagate=False) never drops app.warning().
        captured_root.clear()
        page_logger.disabled = False
        page_logger.setLevel(logging.ERROR)
        page_logger.propagate = False
        page_logger.addHandler(root_handler)
        try:
            with _capture_pypdf_warnings([]):
                page_logger.warning("suppressed-page-warn")
                app_logger.warning("app-visible-warn")
            assert not any(r.getMessage() == "suppressed-page-warn" for r in captured_root)
            assert any(r.getMessage() == "app-visible-warn" for r in captured_root)
        finally:
            page_logger.removeHandler(root_handler)
    finally:
        root_logger.removeHandler(root_handler)
        pypdf_logger.setLevel(orig_pypdf[0])
        pypdf_logger.propagate = orig_pypdf[1]
        pypdf_logger.disabled = orig_pypdf[2]
        page_logger.setLevel(orig_page[0])
        page_logger.propagate = orig_page[1]
        page_logger.disabled = orig_page[2]

    # MEDIUM-3: NullObject inside /Contents ArrayObject warns (and all-pages raises),
    # while top-level /Contents = NullObject() stays clean.
    w_arr_null = _clone_pages(["First", "", "Third"])
    w_arr_null.pages[1][NameObject("/Contents")] = ArrayObject([NullObject()])
    doc_arr_null = _extract_with_pypdf(_write(w_arr_null))
    assert "First" in doc_arr_null.content and "Third" in doc_arr_null.content
    assert "page 2" in doc_arr_null.warning

    w_all_arr_null = _clone_pages(["", ""])
    for p in w_all_arr_null.pages:
        p[NameObject("/Contents")] = ArrayObject([NullObject()])
    with pytest.raises(PdfExtractionError, match="non-stream object"):
        _extract_with_pypdf(_write(w_all_arr_null))

    w_top_null = _clone_pages(["First", "", "Third"])
    w_top_null.pages[1][NameObject("/Contents")] = NullObject()
    doc_top_null = _extract_with_pypdf(_write(w_top_null))
    assert doc_top_null.warning == ""
    assert doc_top_null.warning != _SCANNED_WARNING

    # Logger level preservation: never swallow INFO/DEBUG on permissive loggers.
    debug_records: list[logging.LogRecord] = []

    class _DebugCaptureHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            debug_records.append(record)

    debug_handler = _DebugCaptureHandler(level=logging.NOTSET)
    root_logger.addHandler(debug_handler)
    try:
        # Case 1: pypdf at ERROR, pypdf._page at INFO -> keep INFO on root, drop parent WARNING, capture PDF warn.
        pypdf_logger.setLevel(logging.ERROR)
        pypdf_logger.propagate = True
        pypdf_logger.disabled = False
        page_logger.setLevel(logging.INFO)
        page_logger.propagate = True
        page_logger.disabled = False

        w_bad_res2 = _clone_pages(["First", "Second", "Third"])
        w_bad_res2.pages[1][NameObject("/Resources")] = NumberObject(0)
        bad_res_bytes2 = _write(w_bad_res2)

        with _capture_pypdf_warnings([]):
            page_logger.info("keep-info")
            pypdf_logger.warning("drop-parent-warn")
        assert any(r.getMessage() == "keep-info" for r in debug_records), debug_records
        assert not any(r.getMessage() == "drop-parent-warn" for r in debug_records), debug_records
        assert "page 2" in _extract_with_pypdf(bad_res_bytes2).warning

        # Case 2: pypdf at DEBUG, pypdf._page at ERROR -> keep DEBUG on root, drop child WARNING.
        debug_records.clear()
        pypdf_logger.setLevel(logging.DEBUG)
        page_logger.setLevel(logging.ERROR)
        with _capture_pypdf_warnings([]):
            pypdf_logger.debug("keep-debug")
            page_logger.warning("drop-child-warn")
        assert any(r.getMessage() == "keep-debug" for r in debug_records), debug_records
        assert not any(r.getMessage() == "drop-child-warn" for r in debug_records), debug_records
    finally:
        root_logger.removeHandler(debug_handler)
        pypdf_logger.setLevel(orig_pypdf[0])
        pypdf_logger.propagate = orig_pypdf[1]
        pypdf_logger.disabled = orig_pypdf[2]
        page_logger.setLevel(orig_page[0])
        page_logger.propagate = orig_page[1]
        page_logger.disabled = orig_page[2]


def test_round91_intermediate_logger_isolation() -> None:
    import logging

    from tls_extract.extractors.pdf import _capture_pypdf_warnings

    parent = logging.getLogger("pypdf")
    middle = logging.getLogger("pypdf.generic")
    leaf = logging.getLogger("pypdf.generic._data_structures")
    app = logging.getLogger("app_round91_shared")

    orig_parent = (parent.level, parent.propagate, parent.disabled)
    orig_middle = (middle.level, middle.propagate, middle.disabled)
    orig_leaf = (leaf.level, leaf.propagate, leaf.disabled)

    recorded: list[tuple[str, int, str]] = []

    class _RecordingHandler(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            recorded.append((record.name, record.levelno, record.getMessage()))

    rec_handler = _RecordingHandler(level=logging.NOTSET)
    middle.addHandler(rec_handler)
    app.addHandler(rec_handler)
    try:
        # 1. Exact 3-level repro: parent=WARNING, middle=WARNING+handler, leaf=ERROR.
        parent.setLevel(logging.WARNING)
        parent.propagate = True
        parent.disabled = False
        middle.setLevel(logging.WARNING)
        middle.propagate = True
        middle.disabled = False
        leaf.setLevel(logging.ERROR)
        leaf.propagate = True
        leaf.disabled = False

        bucket: list[str] = []
        with _capture_pypdf_warnings(bucket):
            leaf.warning("test")
            leaf.error("normal")
            middle.warning("mid")
            app.warning("app")
        assert "test" in bucket
        assert ("pypdf.generic._data_structures", logging.WARNING, "test") not in recorded
        assert ("pypdf.generic._data_structures", logging.ERROR, "normal") in recorded
        assert ("pypdf.generic", logging.WARNING, "mid") in recorded
        assert ("app_round91_shared", logging.WARNING, "app") in recorded
        assert not rec_handler.filters

        # 2. middle.disabled = True with leaf.disabled = False suppresses ONLY middle.
        recorded.clear()
        middle.disabled = True
        leaf.setLevel(logging.NOTSET)
        leaf.disabled = False
        bucket2: list[str] = []
        with _capture_pypdf_warnings(bucket2):
            middle.warning("m-suppressed")
            leaf.warning("l-allowed")
        assert "m-suppressed" in bucket2
        assert ("pypdf.generic", logging.WARNING, "m-suppressed") not in recorded
        assert ("pypdf.generic._data_structures", logging.WARNING, "l-allowed") in recorded
        assert middle.disabled is True
        assert leaf.disabled is False
        assert not rec_handler.filters

        # 3. parent.disabled = True with child.disabled = False suppresses ONLY parent on root
        # while still delivering child warnings to root (matching standard Python logging).
        root_logger = logging.getLogger()
        root_records: list[tuple[str, int, str]] = []

        class _RootRecHandler(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                root_records.append((record.name, record.levelno, record.getMessage()))

        root_rec = _RootRecHandler(level=logging.WARNING)
        root_logger.addHandler(root_rec)
        page_logger = logging.getLogger("pypdf._page")
        orig_page = (page_logger.level, page_logger.propagate, page_logger.disabled)
        try:
            parent.setLevel(logging.WARNING)
            parent.propagate = True
            parent.disabled = True
            page_logger.setLevel(logging.NOTSET)
            page_logger.propagate = True
            page_logger.disabled = False
            bucket3: list[str] = []
            with _capture_pypdf_warnings(bucket3):
                parent.warning("p-suppressed")
                page_logger.warning("c-allowed")
            assert "p-suppressed" in bucket3
            assert ("pypdf", logging.WARNING, "p-suppressed") not in root_records
            assert ("pypdf._page", logging.WARNING, "c-allowed") in root_records
            assert parent.disabled is True
            assert page_logger.disabled is False
        finally:
            root_logger.removeHandler(root_rec)
            page_logger.setLevel(orig_page[0])
            page_logger.propagate = orig_page[1]
            page_logger.disabled = orig_page[2]
    finally:
        middle.removeHandler(rec_handler)
        app.removeHandler(rec_handler)
        parent.setLevel(orig_parent[0])
        parent.propagate = orig_parent[1]
        parent.disabled = orig_parent[2]
        middle.setLevel(orig_middle[0])
        middle.propagate = orig_middle[1]
        middle.disabled = orig_middle[2]
        leaf.setLevel(orig_leaf[0])
        leaf.propagate = orig_leaf[1]
        leaf.disabled = orig_leaf[2]


def test_round92_last_resort_no_duplicate_stderr(monkeypatch: pytest.MonkeyPatch) -> None:
    import logging

    from tls_extract.extractors.pdf import _capture_pypdf_warnings

    root_logger = logging.getLogger()
    parent = logging.getLogger("pypdf")
    middle = logging.getLogger("pypdf.generic")
    leaf = logging.getLogger("pypdf.generic.leaf")

    orig_root_handlers = list(root_logger.handlers)
    orig_parent = (parent.level, parent.propagate, parent.disabled)
    orig_middle = (middle.level, middle.propagate, middle.disabled)
    orig_leaf = (leaf.level, leaf.propagate, leaf.disabled)

    stderr_buf = io.StringIO()
    middle_buf = io.StringIO()
    middle_handler = logging.StreamHandler(middle_buf)
    middle_handler.setLevel(logging.WARNING)
    resort_handler = logging.StreamHandler(stderr_buf)
    resort_handler.setLevel(logging.WARNING)
    monkeypatch.setattr(logging, "lastResort", resort_handler)

    root_logger.handlers[:] = []
    middle.addHandler(middle_handler)
    try:
        parent.setLevel(logging.WARNING)
        parent.propagate = True
        parent.disabled = False
        middle.setLevel(logging.WARNING)
        middle.propagate = True
        middle.disabled = False
        leaf.setLevel(logging.ERROR)
        leaf.propagate = True
        leaf.disabled = False

        bucket: list[str] = []
        with _capture_pypdf_warnings(bucket):
            leaf.warning("suppressed")
            leaf.error("normal")
            middle.warning("expected")

        assert "suppressed" in bucket
        mid_text = middle_buf.getvalue()
        assert "suppressed" not in mid_text
        assert "normal" in mid_text
        assert "expected" in mid_text
        assert stderr_buf.getvalue() == ""

        # When NO user handler exists anywhere on pypdf.* or root, unhandled error reaches lastResort.
        middle.removeHandler(middle_handler)
        stderr_buf.seek(0)
        stderr_buf.truncate(0)
        with _capture_pypdf_warnings([]):
            parent.error("unhandled")
        assert "unhandled" in stderr_buf.getvalue()

        # Round 93 LOW-1: Standard config (empty root handlers, pypdf at WARNING, child at NOTSET)
        # preserves before/during/after ERROR delivery to logging.lastResort while capturing during.
        child = logging.getLogger("pypdf.round93_child")
        orig_child = (child.level, child.propagate, child.disabled)
        try:
            parent.setLevel(logging.WARNING)
            parent.propagate = True
            parent.disabled = False
            middle.setLevel(logging.NOTSET)
            middle.propagate = True
            middle.disabled = False
            leaf.setLevel(logging.NOTSET)
            leaf.propagate = True
            leaf.disabled = False
            child.setLevel(logging.NOTSET)
            child.propagate = True
            child.disabled = False

            stderr_buf.seek(0)
            stderr_buf.truncate(0)
            bucket_std: list[str] = []
            child.error("before")
            with _capture_pypdf_warnings(bucket_std):
                child.error("during")
            child.error("after")
            out_std = stderr_buf.getvalue()
            assert "before" in out_std
            assert "during" in out_std
            assert "after" in out_std
            assert "during" in bucket_std

            # Also when pypdf has propagate=False (even if root has a handler).
            root_buf = io.StringIO()
            root_handler = logging.StreamHandler(root_buf)
            root_handler.setLevel(logging.WARNING)
            root_logger.addHandler(root_handler)
            try:
                parent.propagate = False
                stderr_buf.seek(0)
                stderr_buf.truncate(0)
                bucket_nop: list[str] = []
                child.error("before")
                with _capture_pypdf_warnings(bucket_nop):
                    child.error("during")
                child.error("after")
                out_nop = stderr_buf.getvalue()
                assert "before" in out_nop
                assert "during" in out_nop
                assert "after" in out_nop
                assert "during" in bucket_nop
                assert root_buf.getvalue() == ""

                # Respects logging.lastResort level threshold.
                resort_handler.setLevel(logging.ERROR)
                stderr_buf.seek(0)
                stderr_buf.truncate(0)
                bucket_lvl: list[str] = []
                with _capture_pypdf_warnings(bucket_lvl):
                    child.warning("warn-below-resort")
                assert "warn-below-resort" in bucket_lvl
                assert stderr_buf.getvalue() == ""

                # Also when child itself has propagate=False and no user handlers.
                resort_handler.setLevel(logging.WARNING)
                parent.propagate = True
                child.propagate = False
                stderr_buf.seek(0)
                stderr_buf.truncate(0)
                bucket_child_nop: list[str] = []
                child.error("before-child")
                with _capture_pypdf_warnings(bucket_child_nop):
                    child.error("during-child")
                child.error("after-child")
                out_child_nop = stderr_buf.getvalue()
                assert "before-child" in out_child_nop
                assert "during-child" in out_child_nop
                assert "after-child" in out_child_nop
                assert "during-child" in bucket_child_nop
                assert root_buf.getvalue() == ""
            finally:
                root_logger.removeHandler(root_handler)
        finally:
            child.setLevel(orig_child[0])
            child.propagate = orig_child[1]
            child.disabled = orig_child[2]
    finally:
        if middle_handler in middle.handlers:
            middle.removeHandler(middle_handler)
        root_logger.handlers[:] = orig_root_handlers
        parent.setLevel(orig_parent[0])
        parent.propagate = orig_parent[1]
        parent.disabled = orig_parent[2]
        middle.setLevel(orig_middle[0])
        middle.propagate = orig_middle[1]
        middle.disabled = orig_middle[2]
        leaf.setLevel(orig_leaf[0])
        leaf.propagate = orig_leaf[1]
        leaf.disabled = orig_leaf[2]


def test_round93_pypdf_closes_streams_and_releases_readers(monkeypatch: pytest.MonkeyPatch) -> None:
    import gc
    import weakref

    from pypdf import PageObject, PdfReader

    import tls_extract.extractors.pdf as pdf_mod

    good_pdf = _build_pdf(["Hello page one"], title="Good", author="Author")
    corrupt_pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    encrypted_pdf = _build_pdf(["Secret"], password="pw")
    page_err_pdf = _build_pdf(["Good first", "Bad second"])

    readers: list[weakref.ReferenceType[PdfReader]] = []
    streams: list[weakref.ReferenceType[io.BytesIO]] = []
    created_streams = 0
    closed_flags: list[bool] = []

    orig_init = PdfReader.__init__
    orig_bytes_io = io.BytesIO
    orig_extract_text = PageObject.extract_text

    class _TrackedBytesIO(orig_bytes_io):
        def __init__(self, *args: object, **kwargs: object) -> None:
            nonlocal created_streams
            super().__init__(*args, **kwargs)
            created_streams += 1
            streams.append(weakref.ref(self))

        def close(self) -> None:
            if not self.closed:
                closed_flags.append(True)
            super().close()

    def _tracked_init(self: PdfReader, *args: object, **kwargs: object) -> None:
        readers.append(weakref.ref(self))
        orig_init(self, *args, **kwargs)

    call_idx = 0

    def _flaky_extract_text(self: PageObject, *args: object, **kwargs: object) -> str:
        nonlocal call_idx
        call_idx += 1
        if call_idx == 2:
            raise RuntimeError("boom on page 2")
        return orig_extract_text(self, *args, **kwargs)

    monkeypatch.setattr(PdfReader, "__init__", _tracked_init)
    monkeypatch.setattr(pdf_mod, "_BytesIO", _TrackedBytesIO)

    gc.collect()
    gc.disable()
    try:
        doc_good = _extract_with_pypdf(good_pdf)
        assert "Hello page one" in doc_good.content

        with pytest.raises(PdfExtractionError):
            _extract_with_pypdf(corrupt_pdf)

        with pytest.raises(PdfExtractionError, match="password"):
            _extract_with_pypdf(encrypted_pdf)

        # Partial per-page error
        monkeypatch.setattr(PageObject, "extract_text", _flaky_extract_text)
        doc_partial = _extract_with_pypdf(page_err_pdf)
        assert "Good first" in doc_partial.content
        assert "page 2" in doc_partial.warning

        # All-pages error
        monkeypatch.setattr(
            PageObject,
            "extract_text",
            lambda self, *args, **kwargs: (_ for _ in ()).throw(RuntimeError("all pages boom")),
        )
        with pytest.raises(PdfExtractionError, match="all pages boom"):
            _extract_with_pypdf(page_err_pdf)

        assert created_streams == 5
        assert len(closed_flags) == 5
        alive_readers = [ref() for ref in readers if ref() is not None]
        alive_streams = [ref() for ref in streams if ref() is not None]
        open_streams = [s for s in alive_streams if not s.closed]
        assert alive_readers == []
        assert open_streams == []
        assert alive_streams == []
    finally:
        gc.enable()
        gc.collect()


def test_round93_null_object_metadata_is_empty() -> None:
    from pypdf.generic import NullObject

    from tls_extract.extractors.pdf import _sanitize_metadata_value

    assert _sanitize_metadata_value(NullObject()) == ""

    writer = PdfWriter()
    writer.add_blank_page(width=612, height=792)
    indirect_null = writer._add_object(NullObject())
    writer._info = writer._add_object(
        DictionaryObject(
            {
                NameObject("/Title"): NullObject(),
                NameObject("/Author"): indirect_null,
            }
        )
    )
    buf = io.BytesIO()
    writer.write(buf)
    doc = _extract_with_pypdf(buf.getvalue())
    assert doc.title == ""
    assert doc.author == ""
    assert doc.title != "NullObject"
    assert doc.author != "NullObject"

    # Also reversed: indirect /Title null and direct /Author null.
    writer2 = PdfWriter()
    writer2.add_blank_page(width=612, height=792)
    indirect_null2 = writer2._add_object(NullObject())
    writer2._info = writer2._add_object(
        DictionaryObject(
            {
                NameObject("/Title"): indirect_null2,
                NameObject("/Author"): NullObject(),
            }
        )
    )
    buf2 = io.BytesIO()
    writer2.write(buf2)
    doc2 = _extract_with_pypdf(buf2.getvalue())
    assert doc2.title == ""
    assert doc2.author == ""


def test_round96_pymupdf_failure_fallback_does_not_retain_body(monkeypatch: pytest.MonkeyPatch) -> None:
    import gc
    import importlib.util

    body = _build_pdf(["Fallback page text"], title="R96", author="Tester")

    class _FailingPage:
        def get_text(self, _mode: str) -> str:
            raise RuntimeError("page decode failed")

    class _FailingDoc:
        def __init__(self, mode: str) -> None:
            self._mode = mode
            self.needs_pass = False
            self.metadata = {}
            self.page_count = 1 if mode != "partial_page" else 2
            self.closed = False

        def load_page(self, idx: int) -> object:
            if self._mode == "all_pages":
                raise RuntimeError("load_page failed")
            if self._mode == "partial_page" and idx == 1:
                raise RuntimeError("second page failed")
            if self._mode == "page_get_text":
                return _FailingPage()
            return types.SimpleNamespace(get_text=lambda _m: "PyMuPDF ok")

        def close(self) -> None:
            self.closed = True
            if self._mode == "close_error":
                raise RuntimeError("close failed")

    modes = [
        "open_error",
        "meta_error",
        "all_pages",
        "page_get_text",
        "partial_page",
        "close_error",
        "all_pages",
        "meta_error",
    ]
    current_mode = {"value": "open_error"}

    class _MetaBoomDoc:
        needs_pass = False
        page_count = 1

        @property
        def metadata(self) -> dict[str, str]:
            raise RuntimeError("metadata failed")

        def close(self) -> None:
            pass

    def _fake_open(*, stream: bytes, filetype: str) -> object:
        assert stream is body
        assert filetype == "pdf"
        mode = current_mode["value"]
        if mode == "open_error":
            raise RuntimeError("open failed")
        if mode == "meta_error":
            return _MetaBoomDoc()
        return _FailingDoc(mode)

    fake_fitz = types.SimpleNamespace(open=_fake_open)
    monkeypatch.setitem(sys.modules, "fitz", fake_fitz)
    orig_find_spec = importlib.util.find_spec
    monkeypatch.setattr(
        importlib.util,
        "find_spec",
        lambda name, package=None: object() if name == "fitz" else orig_find_spec(name, package),
    )

    gc.collect()
    gc.disable()
    try:
        before_refs = sys.getrefcount(body)
        for mode in modes:
            current_mode["value"] = mode
            doc = extract_pdf(body)
            if mode == "partial_page":
                assert doc.extraction_method == "pymupdf"
                assert "PyMuPDF ok" in doc.content
            else:
                assert doc.extraction_method == "pypdf"
                assert "Fallback page text" in doc.content
        after_refs = sys.getrefcount(body)
        assert after_refs - before_refs == 0
    finally:
        gc.enable()
        gc.collect()
