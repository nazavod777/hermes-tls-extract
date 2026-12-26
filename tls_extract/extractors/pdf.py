"""PDF extraction with optional PyMuPDF fast path and pure-Python pypdf fallback."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import logging
import re
import struct
import threading
from collections.abc import Iterator, Sequence
from typing import Any

from pypdf import PageObject, PdfReader
from pypdf.errors import FileNotDecryptedError, PyPdfError, WrongPasswordError
from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, NullObject, StreamObject

from tls_extract.extractors import ExtractedDocument, clean_markdown_text, escape_md_block_boundaries
from tls_extract.policy import is_pdf_magic_prefix

_EMPTY_PDF_WARNING = "PDF contains no pages"
_SCANNED_WARNING = "PDF contains no extractable text (likely scanned/image-only)"
_PASSWORD_ERROR = "PDF is password-protected"
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WHITESPACE_RE = re.compile(r"[\r\n\t]+")
_PYMUPDF_LOCK = threading.Lock()
_BytesIO = io.BytesIO
_PDF_PARSE_ERRORS = (
    PyPdfError,
    OSError,
    ValueError,
    TypeError,
    IndexError,
    KeyError,
    RecursionError,
    NotImplementedError,
    ArithmeticError,
    UnicodeError,
    struct.error,
)


class PdfExtractionError(RuntimeError):
    """Raised when a PDF is corrupt, unreadable, or password-protected."""


class _PdfPasswordError(PdfExtractionError):
    """Internal subclass distinguishing password-protected PDFs from parser failures."""


def _orig_min_for(
    record_name: str,
    orig_levels: dict[str, int],
    orig_disabled: set[str],
    default_min: int,
) -> int:
    """Return the original minimum level threshold for a pypdf logger name."""
    if record_name in orig_disabled:
        return logging.CRITICAL + 1
    cur = record_name
    while cur:
        if cur in orig_levels:
            return orig_levels[cur]
        dot = cur.rfind(".")
        if dot == -1:
            break
        cur = cur[:dot]
    return default_min


class _PyPdfMinLevelFilter(logging.Filter):
    """Suppresses only pypdf records below their logger's original threshold."""

    def __init__(
        self,
        prefix: str,
        orig_levels: dict[str, int],
        orig_disabled: set[str],
        default_min: int,
    ) -> None:
        super().__init__()
        self._prefix = prefix
        self._orig_levels = orig_levels
        self._orig_disabled = orig_disabled
        self._default_min = default_min

    def filter(self, record: logging.LogRecord) -> bool:
        if record.name != self._prefix and not record.name.startswith(self._prefix + "."):
            return True
        return record.levelno >= _orig_min_for(
            record.name, self._orig_levels, self._orig_disabled, self._default_min
        )


def _has_user_handler_on_pypdf_chain(record_name: str, *, include_ancestors: bool = False) -> bool:
    """Return True if any non-internal handler sits on record_name's active logger chain."""
    cur: logging.Logger | None = logging.getLogger(record_name)
    while cur is not None:
        if not include_ancestors and cur.parent is None:
            return False
        if any(h not in _INTERNAL_PYPDF_HANDLERS for h in cur.handlers):
            return True
        if (not include_ancestors and cur.name == "pypdf") or not cur.propagate:
            return False
        cur = cur.parent
    return False


class _ThreadLocalPyPdfLogHandler(logging.Handler):
    """Captures pypdf WARNING+ log records strictly for the active thread."""

    def __init__(self, local: threading.local | None = None) -> None:
        super().__init__(level=logging.NOTSET)
        self._local = local if local is not None else threading.local()
        self._forward_parent: logging.Logger | None = None
        self._forward_levels: dict[str, int] = {}
        self._forward_disabled: set[str] = set()
        self._forward_default_min: int = logging.CRITICAL + 1
        self._check_last_resort: bool = False

    def set_bucket(self, bucket: list[str] | None) -> list[str] | None:
        prev = getattr(self._local, "bucket", None)
        self._local.bucket = bucket
        return prev

    def set_forwarding(
        self,
        parent: logging.Logger | None,
        orig_levels: dict[str, int] | None = None,
        orig_disabled: set[str] | None = None,
        default_min: int = logging.CRITICAL + 1,
        *,
        check_last_resort: bool = False,
    ) -> None:
        self._forward_parent = parent
        self._forward_levels = orig_levels if orig_levels is not None else {}
        self._forward_disabled = orig_disabled if orig_disabled is not None else set()
        self._forward_default_min = default_min
        self._check_last_resort = check_last_resort

    def emit(self, record: logging.LogRecord) -> None:
        bucket = getattr(self._local, "bucket", None)
        if bucket is not None and record.levelno >= logging.WARNING:
            try:
                bucket.append(record.getMessage())
            except Exception:  # noqa: BLE001
                bucket.append(str(record.msg))
        if not self._check_last_resort and self._forward_parent is None:
            return
        orig_min = _orig_min_for(
            record.name, self._forward_levels, self._forward_disabled, self._forward_default_min
        )
        if record.levelno < orig_min:
            return
        if self._forward_parent is not None:
            c: logging.Logger | None = self._forward_parent
            found = 0
            while c is not None:
                for hdlr in c.handlers:
                    found += 1
                    if record.levelno >= hdlr.level:
                        hdlr.handle(record)
                c = c.parent if c.propagate else None
            if found == 0 and not _has_user_handler_on_pypdf_chain(record.name):
                last_resort = logging.lastResort
                if last_resort is not None and record.levelno >= last_resort.level:
                    last_resort.handle(record)
        elif not _has_user_handler_on_pypdf_chain(record.name, include_ancestors=True):
            last_resort = logging.lastResort
            if last_resort is not None and record.levelno >= last_resort.level:
                last_resort.handle(record)


_PYPDF_LOG_LOCK = threading.Lock()
_PYPDF_LOG_HANDLER = _ThreadLocalPyPdfLogHandler()
_PYPDF_CHILD_LOG_HANDLER = _ThreadLocalPyPdfLogHandler(local=_PYPDF_LOG_HANDLER._local)
_INTERNAL_PYPDF_HANDLERS = (_PYPDF_LOG_HANDLER, _PYPDF_CHILD_LOG_HANDLER)
_PYPDF_LOG_REFCOUNT = 0
_PYPDF_LOG_STATE: dict[str, Any] = {}


@contextlib.contextmanager
def _capture_pypdf_warnings(bucket: list[str]) -> Iterator[None]:
    """Attach the shared thread-local handler to the pypdf logger while active."""
    global _PYPDF_LOG_REFCOUNT
    logger = logging.getLogger("pypdf")
    with _PYPDF_LOG_LOCK:
        if _PYPDF_LOG_REFCOUNT == 0:
            saved_level = logger.level
            saved_eff = logger.getEffectiveLevel()
            saved_propagate = logger.propagate
            saved_disabled = logger.disabled
            orig_disabled: set[str] = {"pypdf"} if saved_disabled else set()
            orig_levels: dict[str, int] = {"pypdf": saved_eff}
            all_pypdf_loggers: list[logging.Logger] = [logger]
            child_entries: list[tuple[logging.Logger, int, bool, bool]] = []
            for name, entry in list(logging.Logger.manager.loggerDict.items()):
                if name.startswith("pypdf.") and isinstance(entry, logging.Logger):
                    all_pypdf_loggers.append(entry)
                    child_eff = entry.getEffectiveLevel()
                    if entry.disabled:
                        orig_disabled.add(name)
                    if entry.level != logging.NOTSET:
                        orig_levels[name] = child_eff
                    attached_child_handler = not entry.propagate
                    if child_eff > logging.WARNING or entry.disabled or attached_child_handler:
                        child_entries.append((entry, entry.level, entry.disabled, attached_child_handler))

            saved_children: list[tuple[logging.Logger, int, bool, bool]] = []
            handler_filters: list[tuple[logging.Handler, _PyPdfMinLevelFilter]] = []
            needs_isolation = saved_disabled or saved_eff > logging.WARNING or bool(child_entries)
            if needs_isolation:
                seen_handler_ids: set[int] = set()
                for cur_logger in all_pypdf_loggers:
                    for handler in cur_logger.handlers:
                        if handler in _INTERNAL_PYPDF_HANDLERS or id(handler) in seen_handler_ids:
                            continue
                        seen_handler_ids.add(id(handler))
                        flt = _PyPdfMinLevelFilter("pypdf", orig_levels, orig_disabled, saved_eff)
                        handler.addFilter(flt)
                        handler_filters.append((handler, flt))
                for entry, entry_level, entry_disabled, attached_child_handler in child_entries:
                    if attached_child_handler:
                        entry.addHandler(_PYPDF_CHILD_LOG_HANDLER)
                    saved_children.append((entry, entry_level, entry_disabled, attached_child_handler))
                if saved_propagate:
                    logger.propagate = False
                logger.disabled = False
                if saved_eff > logging.WARNING:
                    logger.setLevel(logging.WARNING)
                for child, _, _, _ in saved_children:
                    child.disabled = False
                    if child.getEffectiveLevel() > logging.WARNING:
                        child.setLevel(logging.WARNING)

            forward_parent = logger.parent if (needs_isolation and saved_propagate) else None
            _PYPDF_LOG_HANDLER.set_forwarding(
                forward_parent, orig_levels, orig_disabled, saved_eff, check_last_resort=True
            )
            _PYPDF_CHILD_LOG_HANDLER.set_forwarding(
                None, orig_levels, orig_disabled, saved_eff, check_last_resort=True
            )

            logger.addHandler(_PYPDF_LOG_HANDLER)
            _PYPDF_LOG_STATE.clear()
            _PYPDF_LOG_STATE.update(
                {
                    "level": saved_level,
                    "propagate": saved_propagate,
                    "disabled": saved_disabled,
                    "children": saved_children,
                    "handler_filters": handler_filters,
                }
            )
        _PYPDF_LOG_REFCOUNT += 1
    prev_bucket = _PYPDF_LOG_HANDLER.set_bucket(bucket)
    try:
        yield
    finally:
        _PYPDF_LOG_HANDLER.set_bucket(prev_bucket)
        with _PYPDF_LOG_LOCK:
            _PYPDF_LOG_REFCOUNT -= 1
            if _PYPDF_LOG_REFCOUNT == 0:
                logger.removeHandler(_PYPDF_LOG_HANDLER)
                _PYPDF_LOG_HANDLER.set_forwarding(None)
                _PYPDF_CHILD_LOG_HANDLER.set_forwarding(None)
                for handler, flt in _PYPDF_LOG_STATE.get("handler_filters", ()):
                    handler.removeFilter(flt)
                logger.propagate = _PYPDF_LOG_STATE["propagate"]
                logger.disabled = _PYPDF_LOG_STATE["disabled"]
                logger.setLevel(_PYPDF_LOG_STATE["level"])
                for child, child_level, child_disabled, attached_child_handler in (
                    _PYPDF_LOG_STATE.get("children", ())
                ):
                    if attached_child_handler:
                        child.removeHandler(_PYPDF_CHILD_LOG_HANDLER)
                    child.disabled = child_disabled
                    child.setLevel(child_level)
                _PYPDF_LOG_STATE.clear()


def _resolve_pdf_obj(obj: Any) -> Any:
    get_object = getattr(obj, "get_object", None)
    return get_object() if callable(get_object) else obj


def _validate_pypdf_page_structure(page: Any) -> list[str]:
    """Validate page /Resources and /Contents types to catch silent pypdf corruption."""
    issues: list[str] = []
    try:
        res_node: Any = page
        visited: set[int] = set()
        raw_res: Any = None
        found_res = False
        while res_node is not None and id(res_node) not in visited:
            visited.add(id(res_node))
            if "/Resources" in res_node:
                raw_res = res_node["/Resources"]
                found_res = True
                break
            if "/Parent" not in res_node:
                break
            parent_obj = _resolve_pdf_obj(res_node["/Parent"])
            res_node = (
                parent_obj
                if isinstance(parent_obj, DictionaryObject) and not isinstance(parent_obj, StreamObject)
                else None
            )
        if found_res and raw_res is not None and not isinstance(raw_res, NullObject):
            res_obj = _resolve_pdf_obj(raw_res)
            if (
                res_obj is not None
                and not isinstance(res_obj, NullObject)
                and (not isinstance(res_obj, DictionaryObject) or isinstance(res_obj, StreamObject))
            ):
                issues.append("Page resources are not a dictionary")
    except Exception as exc:  # noqa: BLE001
        issues.append(str(exc))

    try:
        if "/Contents" in page:
            raw_contents = page["/Contents"]
            if raw_contents is not None and not isinstance(raw_contents, NullObject):
                contents_obj = _resolve_pdf_obj(raw_contents)
                if contents_obj is None or isinstance(contents_obj, (NullObject, StreamObject)):
                    pass
                elif isinstance(contents_obj, ArrayObject):
                    for entry in contents_obj:
                        item = _resolve_pdf_obj(entry)
                        if not isinstance(item, StreamObject):
                            issues.append("Page contents array contains non-stream object")
                            break
                else:
                    issues.append("Page contents are not a stream or an array")
    except Exception as exc:  # noqa: BLE001
        issues.append(str(exc))
    return issues


def is_pdf_response(content_type: str, body: bytes) -> bool:
    """Return True if the MIME type or leading magic bytes identify a PDF."""
    mime = content_type.split(";", 1)[0].strip().lower()
    if mime == "application/pdf":
        return True
    if not body:
        return False
    return is_pdf_magic_prefix(body)


def _sanitize_metadata_value(value: Any) -> str:
    """Safely convert PDF metadata entries (including indirect objects) to clean text."""
    if value is None or isinstance(value, NullObject):
        return ""
    get_object = getattr(value, "get_object", None)
    if callable(get_object):
        try:
            value = get_object()
        except (*_PDF_PARSE_ERRORS, AttributeError):
            return ""
        if value is None or isinstance(value, NullObject):
            return ""
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if raw.startswith(b"\xfe\xff"):
            text = raw[2:].decode("utf-16-be", errors="replace")
        elif raw.startswith(b"\xff\xfe"):
            text = raw[2:].decode("utf-16-le", errors="replace")
        elif raw.startswith(b"\xef\xbb\xbf"):
            text = raw[3:].decode("utf-8", errors="replace")
        else:
            text = raw.decode("utf-8", errors="replace")
    else:
        text = str(value)
    text = _WHITESPACE_RE.sub(" ", text)
    text = _CTRL_CHARS_RE.sub("", text)
    return text.strip()


def _format_failed_pages_label(failed_pages: Sequence[int]) -> str:
    label = "page" if len(failed_pages) == 1 else "pages"
    shown = ", ".join(str(p) for p in failed_pages[:5])
    if len(failed_pages) > 5:
        shown += ", ..."
    return f"{label} {shown}"


def _format_pages(
    pages: list[tuple[int, str]],
    *,
    title: str,
    author: str,
    total_pages: int,
    max_pages: int,
    extraction_method: str,
    failed_pages: Sequence[int] = (),
    degraded_pages: Sequence[int] = (),
    pages_read: int | None = None,
) -> ExtractedDocument:
    if total_pages == 0:
        return ExtractedDocument(
            title=title,
            content="",
            author=author,
            extraction_method=extraction_method,
            page_count=0,
            warning=_EMPTY_PDF_WARNING,
        )
    effective_read = total_pages if pages_read is None else pages_read
    if total_pages > 0 and not pages:
        if failed_pages:
            warning = (
                f"PDF extraction failed on {len(failed_pages)} of {effective_read} pages "
                f"({_format_failed_pages_label(failed_pages)}); no text extracted from remaining pages"
            )
        else:
            warning = (
                f"No extractable text found in the first {max_pages} of {total_pages} pages"
                if total_pages > max_pages
                else _SCANNED_WARNING
            )
        return ExtractedDocument(
            title=title,
            content="",
            author=author,
            extraction_method=extraction_method,
            page_count=total_pages,
            warning=warning,
        )

    blocks = [
        f"## Page {page_num}\n\n{escape_md_block_boundaries(page_text)}" for page_num, page_text in pages
    ]
    content = "\n\n".join(blocks)
    if total_pages > max_pages and blocks:
        content += f"\n\n*[Truncated: extracted {max_pages} of {total_pages} pages]*"

    warning = ""
    if failed_pages:
        warning = (
            f"Partial PDF extraction: skipped {len(failed_pages)} of {effective_read} pages "
            f"due to read errors ({_format_failed_pages_label(failed_pages)})"
        )
        if degraded_pages:
            warning += f"; read warnings on {_format_failed_pages_label(degraded_pages)}"
    elif degraded_pages:
        warning = (
            f"Partial PDF extraction: read warnings on {len(degraded_pages)} of {effective_read} pages "
            f"({_format_failed_pages_label(degraded_pages)})"
        )

    return ExtractedDocument(
        title=title,
        content=content,
        author=author,
        extraction_method=extraction_method,
        page_count=total_pages,
        warning=warning,
    )


_PYPDF_READER_CLEAR_ATTRS = (
    "_validated_root",
    "_page_id2num",
    "_named_destinations_cache",
    "_object_recovery_cache",
    "_known_objects",
    "_encryption",
    "stream",
)


def _close_pypdf_reader(reader: PdfReader) -> None:
    """Close a PdfReader and break pypdf's internal back-references immediately."""
    reader_dict = reader.__dict__
    seen: set[int] = set()
    stack: list[Any] = [
        reader_dict.get("resolved_objects"),
        reader_dict.get("_validated_root"),
        reader_dict.get("flattened_pages"),
        reader_dict.get("trailer"),
    ]
    try:
        while stack:
            obj = stack.pop()
            if obj is None:
                continue
            oid = id(obj)
            if oid in seen:
                continue
            seen.add(oid)
            if isinstance(obj, IndirectObject):
                if obj.pdf is reader:
                    obj.pdf = None
                continue
            if isinstance(obj, PageObject) and getattr(obj, "pdf", None) is reader:
                obj.pdf = None
            ref = getattr(obj, "indirect_reference", None)
            if isinstance(ref, IndirectObject) and ref.pdf is reader:
                ref.pdf = None
            if isinstance(obj, dict):
                stack.extend(obj.values())
            elif isinstance(obj, (list, tuple)):
                stack.extend(obj)
    finally:
        try:
            reader.close()
        finally:
            for attr in _PYPDF_READER_CLEAR_ATTRS:
                if attr in reader_dict:
                    reader_dict[attr] = None


def _extract_with_pypdf(body: bytes, *, max_pages: int = 200) -> ExtractedDocument:
    """Extract PDF metadata and per-page text using pypdf."""
    stream: io.BytesIO | None = _BytesIO(body)
    reader: PdfReader | None = None
    page: Any = None
    meta: Any = None
    last_page_error: Exception | None = None
    try:
        with stream:
            try:
                reader = PdfReader(stream, strict=False)
            except (FileNotDecryptedError, WrongPasswordError) as exc:
                raise _PdfPasswordError(_PASSWORD_ERROR) from exc
            except _PDF_PARSE_ERRORS as exc:
                raise PdfExtractionError(f"Failed to read PDF: {exc}") from exc

            try:
                if reader.is_encrypted:
                    try:
                        decrypt_result = reader.decrypt("")
                    except Exception as exc:
                        raise _PdfPasswordError(_PASSWORD_ERROR) from exc
                    if decrypt_result == 0:
                        raise _PdfPasswordError(_PASSWORD_ERROR)

                title = ""
                author = ""
                try:
                    meta = reader.metadata
                except (*_PDF_PARSE_ERRORS, AttributeError):
                    meta = None
                if meta is not None:
                    raw_title = getattr(meta, "title", None)
                    raw_author = getattr(meta, "author", None)
                    if raw_title is None and isinstance(meta, dict):
                        raw_title = meta.get("/Title")
                    if raw_author is None and isinstance(meta, dict):
                        raw_author = meta.get("/Author")
                    title = _sanitize_metadata_value(raw_title)
                    author = _sanitize_metadata_value(raw_author)

                try:
                    total_pages = len(reader.pages)
                except (FileNotDecryptedError, WrongPasswordError) as exc:
                    raise _PdfPasswordError(_PASSWORD_ERROR) from exc
                except _PDF_PARSE_ERRORS as exc:
                    raise PdfExtractionError(f"Failed to read PDF pages: {exc}") from exc

                pages_to_read = min(total_pages, max_pages)
                extracted_pages: list[tuple[int, str]] = []
                failed_pages: list[int] = []
                degraded_pages: list[int] = []

                for idx in range(pages_to_read):
                    page_warnings: list[str] = []
                    try:
                        with _capture_pypdf_warnings(page_warnings):
                            page = reader.pages[idx]
                            page_warnings.extend(_validate_pypdf_page_structure(page))
                            raw_text = page.extract_text() or ""
                    except (FileNotDecryptedError, WrongPasswordError) as exc:
                        raise _PdfPasswordError(_PASSWORD_ERROR) from exc
                    except Exception as exc:  # noqa: BLE001
                        failed_pages.append(idx + 1)
                        last_page_error = exc
                        continue
                    finally:
                        page = None

                    cleaned = clean_markdown_text(raw_text)
                    if cleaned:
                        extracted_pages.append((idx + 1, cleaned))
                        if page_warnings:
                            degraded_pages.append(idx + 1)
                    elif page_warnings:
                        failed_pages.append(idx + 1)
                        if last_page_error is None:
                            last_page_error = RuntimeError(page_warnings[0])

                if pages_to_read > 0 and len(failed_pages) == pages_to_read and last_page_error is not None:
                    raise PdfExtractionError(
                        f"Failed to extract text from PDF: {last_page_error}"
                    ) from last_page_error
            finally:
                _close_pypdf_reader(reader)
    finally:
        page = None
        meta = None
        last_page_error = None
        reader = None
        stream = None

    return _format_pages(
        extracted_pages,
        title=title,
        author=author,
        total_pages=total_pages,
        max_pages=max_pages,
        extraction_method="pypdf",
        failed_pages=failed_pages,
        degraded_pages=degraded_pages,
        pages_read=pages_to_read,
    )


def _extract_with_pymupdf(body: bytes, *, max_pages: int = 200) -> ExtractedDocument:
    """Optional fast-path extractor using PyMuPDF (fitz), serialized for thread safety."""
    with _PYMUPDF_LOCK:
        fitz: Any = None
        doc: Any = None
        meta: Any = None
        last_page_error: Exception | None = None
        had_primary_exc = False
        try:
            import fitz  # type: ignore[import-not-found]

            try:
                doc = fitz.open(stream=body, filetype="pdf")
            except Exception as exc:
                raise PdfExtractionError(f"Failed to read PDF with PyMuPDF: {exc}") from exc

            if getattr(doc, "needs_pass", False):
                try:
                    auth_ok = doc.authenticate("")
                except Exception as exc:
                    raise _PdfPasswordError(_PASSWORD_ERROR) from exc
                if not auth_ok:
                    raise _PdfPasswordError(_PASSWORD_ERROR)

            meta = getattr(doc, "metadata", None) or {}
            title = _sanitize_metadata_value(meta.get("title") if isinstance(meta, dict) else None)
            author = _sanitize_metadata_value(meta.get("author") if isinstance(meta, dict) else None)
            total_pages = int(doc.page_count)
            pages_to_read = min(total_pages, max_pages)

            extracted_pages: list[tuple[int, str]] = []
            failed_pages: list[int] = []
            for idx in range(pages_to_read):
                try:
                    raw_text = doc.load_page(idx).get_text("text") or ""
                except PdfExtractionError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    failed_pages.append(idx + 1)
                    last_page_error = exc
                    continue
                cleaned = clean_markdown_text(raw_text)
                if cleaned:
                    extracted_pages.append((idx + 1, cleaned))
            if pages_to_read > 0 and len(failed_pages) == pages_to_read and last_page_error is not None:
                raise PdfExtractionError(
                    f"Failed to extract text from PDF with PyMuPDF: {last_page_error}"
                ) from last_page_error
        except PdfExtractionError:
            had_primary_exc = True
            raise
        except Exception as exc:
            had_primary_exc = True
            raise PdfExtractionError(f"Failed to extract PDF with PyMuPDF: {exc}") from exc
        except BaseException:
            had_primary_exc = True
            raise
        finally:
            last_page_error = None
            meta = None
            if doc is not None:
                try:
                    doc.close()
                except Exception as close_exc:
                    if not had_primary_exc:
                        raise PdfExtractionError(
                            f"Failed to close PDF with PyMuPDF: {close_exc}"
                        ) from close_exc
                finally:
                    doc = None
            fitz = None

    return _format_pages(
        extracted_pages,
        title=title,
        author=author,
        total_pages=total_pages,
        max_pages=max_pages,
        extraction_method="pymupdf",
        failed_pages=failed_pages,
        pages_read=pages_to_read,
    )


def extract_pdf(body: bytes, *, url: str = "", max_pages: int = 200) -> ExtractedDocument:
    """Extract Markdown content and metadata from PDF bytes."""
    del url  # reserved for callers passing source URL uniformly
    if max_pages < 1:
        raise ValueError("max_pages must be >= 1")
    if not body:
        raise PdfExtractionError("PDF body is empty")

    if importlib.util.find_spec("fitz") is not None:
        try:
            return _extract_with_pymupdf(body, max_pages=max_pages)
        except _PdfPasswordError:
            raise
        except (ImportError, PdfExtractionError):
            pass

    return _extract_with_pypdf(body, max_pages=max_pages)
