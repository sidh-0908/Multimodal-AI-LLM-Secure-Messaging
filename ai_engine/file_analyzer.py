import csv
import json
import logging
import os
import re
import hashlib
import io
import zipfile
import mimetypes
import bz2
import gzip
import html
import codecs
import lzma
import struct
import tarfile
import tempfile
import time
import warnings
from contextvars import ContextVar
from collections.abc import Callable
import xml.etree.ElementTree as ElementTree
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit

from PIL import Image

try:
    from docx import Document
except ImportError:
    Document = None

try:
    from openpyxl import load_workbook
except ImportError:
    load_workbook = None

try:
    from pptx import Presentation
except ImportError:
    Presentation = None

try:
    import pefile
except ImportError:
    pefile = None

try:
    import olefile
except ImportError:
    olefile = None

try:
    import xlrd
    from xlrd.formula import FMLA_TYPE_CELL, decompile_formula
except ImportError:
    xlrd = None
    FMLA_TYPE_CELL = None
    decompile_formula = None

from ai_engine.pdf_processor import extract_pdf_text
from ai_engine.ocr_processor import (
    MAX_OCR_PIXELS,
    extract_image_text,
    extract_image_text_from_image,
)
from ai_engine.url_processor import analyze_url
from ai_engine.analysis_policy import (
    AnalysisBudgetExceeded,
    PRIORITY_BUDGET_SECONDS,
    check_analysis_budget,
    current_analysis_budget,
    use_analysis_budget,
)
from ai_engine.legacy_doc import (
    LegacyDocEncryptedError,
    LegacyDocExtractionError,
    extract_legacy_doc_text,
)
from ai_engine.document_evidence import extract_suspicious_script_activity_evidence
from ai_engine.document_evidence import (
    extract_document_lure_evidence,
    extract_payment_diversion_evidence,
)
from ai_engine.evidence_schema import merge_evidence_records, normalize_evidence_records
from ai_engine.security_log import SecurityLogScanner, looks_like_security_log
from ai_engine.archive_reader import (
    ArchiveExtractionTimeout, ArchiveReadError, find_rar_backend,
    run_archive_worker, unsafe_member_name,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------
# File categories
# ---------------------------------------------------------

IMAGE_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".webp", ".bmp", ".gif",
    ".tif", ".tiff", ".ico", ".jfif", ".tga", ".pcx",
    ".ppm", ".pgm", ".pbm", ".pnm", ".icns", ".dds",
    ".avif", ".heic", ".heif", ".jp2", ".j2k"
}

TEXT_EXTENSIONS = {
    ".txt", ".csv", ".log", ".json", ".xml", ".md",
    ".py", ".js", ".ts", ".tsx", ".java", ".c", ".cpp", ".cs",
    ".php", ".go", ".rs", ".rb", ".sh", ".ps1", ".bat", ".cmd", ".vbs",
    ".rtf",
}

PDF_EXTENSIONS = {
    ".pdf"
}

DOCUMENT_EXTENSIONS = {
    ".doc", ".docx", ".docm", ".dot", ".dotx", ".dotm",
    ".odt", ".ott", ".odg", ".msg", ".svg", ".rtf", ".txt", ".csv", ".log", ".json",
    ".xml", ".md", ".markdown", ".html", ".htm", ".eml",
    ".yaml", ".yml", ".toml", ".ini", ".conf", ".cfg", ".env",
    ".properties", ".rst", ".tex", ".adoc", ".config", ".lock"
}

SPREADSHEET_EXTENSIONS = {
    ".xls", ".xlsx", ".xlsm", ".xlsb", ".xlt", ".xltx",
    ".xltm", ".ods", ".ots", ".csv"
}

PRESENTATION_EXTENSIONS = {
    ".ppt", ".pptx", ".pptm", ".pps", ".ppsx", ".ppsm",
    ".pot", ".potx", ".potm", ".odp", ".otp"
}

ARCHIVE_EXTENSIONS = {
    ".zip", ".jar", ".apk", ".tar", ".tgz", ".gz", ".bz2",
    ".tbz", ".tbz2", ".xz", ".txz", ".7z", ".rar"
}

EXECUTABLE_EXTENSIONS = {
    ".exe", ".msi", ".dll", ".sys", ".scr", ".com", ".elf",
    ".so", ".dylib", ".o", ".obj", ".bin", ".wasm"
}

WINDOWS_PE_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".ocx", ".cpl"
}

SCRIPT_EXTENSIONS = {
    ".bat", ".cmd", ".ps1", ".vbs", ".js", ".py",
    ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".c",
    ".h", ".cc", ".cpp", ".hpp", ".cs", ".php", ".go",
    ".rs", ".rb", ".pl", ".lua", ".sh", ".zsh", ".fish",
    ".psm1", ".psd1", ".vbe", ".wsf", ".sql", ".swift",
    ".kt", ".kts", ".scala", ".groovy", ".gradle", ".dart",
    ".vue", ".svelte", ".m", ".mm", ".hxx", ".r", ".ex",
    ".exs", ".clj", ".cljs", ".pl", ".ps1xml"
}

APK_EXTENSIONS = {
    ".apk"
}


# ---------------------------------------------------------
# Security limits
# ---------------------------------------------------------

def _configured_limit(name: str, default: int, maximum: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(1, min(value, maximum))


MAX_ARCHIVE_MEMBERS = _configured_limit("SECURECHAT_MAX_ARCHIVE_MEMBERS", 1000, 10000)
MAX_ARCHIVE_DEEP_ANALYSIS_MEMBERS = _configured_limit(
    "SECURECHAT_MAX_ARCHIVE_DEEP_MEMBERS", 50, 500
)
MAX_EMBEDDED_FILE_RECORDS = _configured_limit("SECURECHAT_MAX_EMBEDDED_FILE_RECORDS", 1000, 10000)
MAX_ARCHIVE_DEPTH = _configured_limit("SECURECHAT_MAX_ARCHIVE_DEPTH", 3, 8)
MAX_ARCHIVE_MEMBER_BYTES = _configured_limit(
    "SECURECHAT_MAX_ARCHIVE_MEMBER_BYTES", 8 * 1024 * 1024, 128 * 1024 * 1024
)
MAX_ARCHIVE_TOTAL_BYTES = _configured_limit(
    "SECURECHAT_MAX_ARCHIVE_TOTAL_BYTES", 32 * 1024 * 1024, 512 * 1024 * 1024
)
MAX_ARCHIVE_COMPRESSION_RATIO = 1000
MAX_PRIMARY_FILE_BYTES = _configured_limit(
    "SECURECHAT_MAX_UPLOAD_BYTES", 100 * 1024 * 1024, 2 * 1024 * 1024 * 1024
)
MAX_TEXT_FILE_BYTES = _configured_limit(
    "SECURECHAT_MAX_TEXT_FILE_BYTES", 32 * 1024 * 1024, 128 * 1024 * 1024
)
TEXT_INSPECTION_CHUNK_BYTES = _configured_limit(
    "SECURECHAT_TEXT_INSPECTION_CHUNK_BYTES", 64 * 1024, 256 * 1024
)
MAX_TEXT_STREAM_EVIDENCE = _configured_limit(
    "SECURECHAT_MAX_TEXT_STREAM_EVIDENCE", 500, 5000
)
TEXT_SCAN_OVERLAP_CHARS = _configured_limit(
    "SECURECHAT_TEXT_SCAN_OVERLAP_CHARS", 4096, 32768
)
MAX_TEXT_RETAINED_CHARS = _configured_limit(
    "SECURECHAT_MAX_TEXT_RETAINED_CHARS", 250_000, 2_000_000
)
MAX_TEXT_IN_MEMORY_CHARS = _configured_limit(
    "SECURECHAT_MAX_TEXT_IN_MEMORY_CHARS", 250_000, 2_000_000
)
MAX_TEXT_NESTING_DEPTH = _configured_limit(
    "SECURECHAT_MAX_TEXT_NESTING_DEPTH", 128, 512
)
MAX_OPEN_DOCUMENT_IMAGES = _configured_limit(
    "SECURECHAT_MAX_ODF_OCR_IMAGES", 20, 100
)
MAX_OPEN_DOCUMENT_IMAGE_BYTES = _configured_limit(
    "SECURECHAT_MAX_ODF_IMAGE_BYTES", 8 * 1024 * 1024, 64 * 1024 * 1024
)
MAX_OPEN_DOCUMENT_TOTAL_IMAGE_BYTES = _configured_limit(
    "SECURECHAT_MAX_ODF_TOTAL_IMAGE_BYTES", 16 * 1024 * 1024, 128 * 1024 * 1024
)
MAX_RTF_SOURCE_BYTES = _configured_limit(
    "SECURECHAT_MAX_RTF_SOURCE_BYTES", 8 * 1024 * 1024, 128 * 1024 * 1024
)
MAX_EXTRACTED_TEXT_CHARS = _configured_limit(
    "SECURECHAT_MAX_EXTRACTED_TEXT_CHARS", 250_000, 10_000_000
)
MAX_CSV_URL_ROWS = _configured_limit("SECURECHAT_MAX_CSV_URL_ROWS", 500_000, 5_000_000)
MAX_CSV_URL_CHARS = _configured_limit("SECURECHAT_MAX_CSV_URL_CHARS", 16_384, 1_048_576)
MAX_STATIC_STRINGS_BYTES = _configured_limit(
    "SECURECHAT_MAX_STATIC_STRINGS_BYTES", 16 * 1024 * 1024, 256 * 1024 * 1024
)
MAX_STATIC_STRINGS = _configured_limit("SECURECHAT_MAX_STATIC_STRINGS", 500, 10_000)
MAX_FILE_PROCESSING_SECONDS = _configured_limit(
    "SECURECHAT_MAX_FILE_PROCESSING_SECONDS",
    PRIORITY_BUDGET_SECONDS,
    1800,
)
MAX_ARCHIVE_EXTRACTION_SECONDS = _configured_limit(
    "SECURECHAT_MAX_ARCHIVE_EXTRACTION_SECONDS", 30, 120,
)


_ACTIVE_ARCHIVE_SCAN_BUDGET: ContextVar[dict | None] = ContextVar(
    "securechat_archive_scan_budget", default=None
)
_ACTIVE_ARCHIVE_PROGRESS_CALLBACK: ContextVar[Callable[[str], None] | None] = ContextVar(
    "securechat_archive_progress_callback", default=None
)

ZIP_ENCRYPTION_FLAG_MASK = 0x0001 | 0x0040  # traditional and strong encryption


def _archive_remaining_bytes(local_total: int = 0) -> int:
    local_remaining = max(0, MAX_ARCHIVE_TOTAL_BYTES - local_total)
    shared = _ACTIVE_ARCHIVE_SCAN_BUDGET.get()
    if shared is None:
        return local_remaining
    if shared.get("expansion_unknown"):
        # A terminated decoder cannot report its discarded output. Do not
        # start another expansion against an unmeasurable remaining budget.
        return 0
    return min(
        local_remaining,
        max(0, MAX_ARCHIVE_TOTAL_BYTES - max(
            shared["uncompressed_bytes_inspected"], shared.get("uncompressed_bytes_expanded", 0),
        )),
    )


def _archive_member_scan_limit_reached() -> bool:
    shared = _ACTIVE_ARCHIVE_SCAN_BUDGET.get()
    return bool(
        shared is not None
        and shared["members_attempted"] >= MAX_ARCHIVE_DEEP_ANALYSIS_MEMBERS
    )


def _record_archive_member_scan() -> None:
    shared = _ACTIVE_ARCHIVE_SCAN_BUDGET.get()
    if shared is not None:
        shared["members_attempted"] += 1


def _report_archive_progress(message: str) -> None:
    callback = _ACTIVE_ARCHIVE_PROGRESS_CALLBACK.get()
    if callback is None:
        return
    try:
        callback(message)
    except Exception:
        # Progress reporting must never alter archive inspection behavior.
        pass


class FileProcessingTimeLimit(AnalysisBudgetExceeded):
    pass


def check_file_processing_deadline() -> None:
    try:
        check_analysis_budget()
    except AnalysisBudgetExceeded as error:
        raise FileProcessingTimeLimit(str(error)) from error


EXTRACTION_TRUNCATION_MARKER = (
    "\n[Extraction truncated at the configured safe text limit; remaining content was not inspected.]"
)


def _bounded_extracted_text(text: str, limit: int | None = None) -> str:
    limit = MAX_EXTRACTED_TEXT_CHARS if limit is None else limit
    if len(text) <= limit:
        return text
    if limit <= len(EXTRACTION_TRUNCATION_MARKER):
        return text[:limit]
    return text[: limit - len(EXTRACTION_TRUNCATION_MARKER)].rstrip() + EXTRACTION_TRUNCATION_MARKER

OFFICE_EXTENSIONS = {
    ".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm",
    ".xltx", ".xltm", ".pptx", ".pptm", ".ppsx", ".ppsm",
    ".potx", ".potm", ".xlsb", ".odt", ".ott", ".odg",
    ".ods", ".ots", ".odp", ".otp"
}

OFFICE_EMBEDDED_EXECUTABLE_EXTENSIONS = (
    EXECUTABLE_EXTENSIONS
    | SCRIPT_EXTENSIONS
    | {
        ".hta", ".jar", ".vbe", ".wsf", ".lnk", ".url"
    }
)


# ---------------------------------------------------------
# Basic file information
# ---------------------------------------------------------

def _detect_ole_office_type(file_path: str) -> str:
    """Refine the generic OLE signature using the required legacy Office stream names."""
    if olefile is None:
        return "OLE Compound File"
    try:
        if os.path.getsize(file_path) > MAX_PRIMARY_FILE_BYTES:
            return "OLE Compound File"
        if not olefile.isOleFile(file_path):
            return "OLE Compound File"
        ole = olefile.OleFileIO(file_path)
        try:
            names = {
                "/".join(entry).casefold()
                for entry in ole.listdir(streams=True, storages=False)[:2000]
            }
        finally:
            ole.close()
        if "powerpoint document" in names:
            return "Legacy PowerPoint Presentation"
        if "workbook" in names or "book" in names:
            return "Legacy Excel Workbook"
        if "worddocument" in names:
            return "Legacy Word Document"
    except Exception:
        pass
    return "OLE Compound File"


def detect_file_signature(file_path: str) -> dict:
    """Identify common containers and executable/image formats by magic bytes."""
    try:
        with open(file_path, "rb") as file:
            header = file.read(512)
            file.seek(257)
            tar_marker = file.read(5)
    except OSError:
        return {"detected_type": "unreadable", "magic_hex": ""}

    detected = None
    if header.startswith(b"MZ"):
        detected = "Windows PE/DOS executable"
    elif header.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"{\\rtf"):
        detected = "Rich Text Format document"
    elif header.startswith(b"\x7fELF"):
        detected = "ELF binary"
    elif header[:4] in {
        b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
        b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca",
    }:
        detected = "Mach-O/Fat Mach-O binary"
    elif header.startswith(b"%PDF-"):
        detected = "PDF document"
    elif header.startswith(b"PK\x03\x04") or header.startswith(b"PK\x05\x06"):
        detected = _detect_zip_document_type(file_path)
    elif header.startswith(b"\x1f\x8b"):
        detected = "GZIP compressed data"
    elif header.startswith(b"BZh"):
        detected = "BZIP2 compressed data"
    elif header.startswith(b"\xfd7zXZ\x00"):
        detected = "XZ compressed data"
    elif header.startswith(b"7z\xbc\xaf\x27\x1c"):
        detected = "7-Zip archive"
    elif header.startswith(b"Rar!\x1a\x07"):
        detected = "RAR archive"
    elif header.startswith(OLE_COMPOUND_FILE_MAGIC):
        detected = _detect_ole_office_type(file_path)
    elif header.startswith(b"\x89PNG\r\n\x1a\n"):
        detected = "PNG image"
    elif header.startswith(b"\xff\xd8\xff"):
        detected = "JPEG image"
    elif header.startswith((b"GIF87a", b"GIF89a")):
        detected = "GIF image"
    elif header.startswith(b"BM"):
        detected = "BMP image"
    elif header[:4] in {b"II*\x00", b"MM\x00*", b"II+\x00", b"MM\x00+"}:
        detected = "TIFF image"
    elif header.startswith(b"RIFF") and header[8:12] == b"WEBP":
        detected = "WebP image"
    elif len(header) >= 12 and header[4:8] == b"ftyp" and header[8:12] in {b"avif", b"avis"}:
        detected = "AVIF image"
    elif len(header) >= 12 and header[4:8] == b"ftyp" and header[8:12] in {b"heic", b"heix", b"hevc", b"hevx", b"mif1"}:
        detected = "HEIF image"
    elif header.startswith(b"\x00\x00\x00\x0cjP  \r\n\x87\n"):
        detected = "JPEG 2000 image"
    elif header.startswith(b"\x00asm"):
        detected = "WebAssembly binary"
    elif tar_marker == b"ustar":
        detected = "TAR archive"

    return {
        "detected_type": detected or "unknown",
        "magic_hex": header[:16].hex(" ")
    }


def _detect_zip_document_type(file_path: str) -> str:
    """Distinguish OpenDocument packages by their small, uncompressed MIME member."""
    odf_types = {
        "application/vnd.oasis.opendocument.text": "OpenDocument text document",
        "application/vnd.oasis.opendocument.text-template": "OpenDocument text template",
        "application/vnd.oasis.opendocument.spreadsheet": "OpenDocument spreadsheet",
        "application/vnd.oasis.opendocument.spreadsheet-template": "OpenDocument spreadsheet template",
        "application/vnd.oasis.opendocument.presentation": "OpenDocument presentation",
        "application/vnd.oasis.opendocument.presentation-template": "OpenDocument presentation template",
        "application/vnd.oasis.opendocument.graphics": "OpenDocument graphics document",
    }
    try:
        with zipfile.ZipFile(file_path, "r") as archive:
            members = archive.infolist()
            if not members or members[0].filename != "mimetype":
                return "ZIP container"
            info = members[0]
            encryption_metadata = _zip_member_encryption_metadata(archive, info)
            if (
                info.header_offset != 0
                or info.compress_type != zipfile.ZIP_STORED
                or info.file_size > 256
                or encryption_metadata["encrypted"]
                or not encryption_metadata["flags_consistent"]
            ):
                return "ZIP container"
            mime_type = archive.read(info).decode("ascii", errors="strict").strip()
            return odf_types.get(mime_type, "ZIP container")
    except (OSError, ValueError, UnicodeError, zipfile.BadZipFile, RuntimeError):
        return "ZIP container"


def _signature_mime_type(detected_type: str) -> str | None:
    return {
        "Windows PE/DOS executable": "application/vnd.microsoft.portable-executable",
        "ELF binary": "application/x-elf",
        "Mach-O/Fat Mach-O binary": "application/x-mach-binary",
        "WebAssembly binary": "application/wasm",
        "PDF document": "application/pdf",
        "Rich Text Format document": "application/rtf",
        "ZIP container": "application/zip",
        "GZIP compressed data": "application/gzip",
        "BZIP2 compressed data": "application/x-bzip2",
        "XZ compressed data": "application/x-xz",
        "7-Zip archive": "application/x-7z-compressed",
        "RAR archive": "application/vnd.rar",
        "TAR archive": "application/x-tar",
        "OLE Compound File": "application/x-ole-storage",
        "Legacy Excel Workbook": "application/vnd.ms-excel",
        "Legacy PowerPoint Presentation": "application/vnd.ms-powerpoint",
        "Legacy Word Document": "application/msword",
        "OpenDocument text document": "application/vnd.oasis.opendocument.text",
        "OpenDocument text template": "application/vnd.oasis.opendocument.text-template",
        "OpenDocument spreadsheet": "application/vnd.oasis.opendocument.spreadsheet",
        "OpenDocument spreadsheet template": "application/vnd.oasis.opendocument.spreadsheet-template",
        "OpenDocument presentation": "application/vnd.oasis.opendocument.presentation",
        "OpenDocument presentation template": "application/vnd.oasis.opendocument.presentation-template",
        "OpenDocument graphics document": "application/vnd.oasis.opendocument.graphics",
        "PNG image": "image/png",
        "JPEG image": "image/jpeg",
        "GIF image": "image/gif",
        "BMP image": "image/bmp",
        "TIFF image": "image/tiff",
        "WebP image": "image/webp",
        "AVIF image": "image/avif",
        "HEIF image": "image/heif",
        "JPEG 2000 image": "image/jp2",
    }.get(detected_type)


def calculate_sha256(file_path: str) -> str:
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        while True:
            check_file_processing_deadline()
            chunk = file.read(1024 * 1024)

            if not chunk:
                break

            sha256.update(chunk)

    return sha256.hexdigest()


def _validated_docx_mime_type(file_path: str) -> str | None:
    """Recognize a DOCX package without trusting its extension or ZIP magic."""
    document_type = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    part_type = document_type + ".main+xml"
    if not inspect_zip_package_limits(file_path)["safe_for_content_extraction"]:
        return None
    try:
        with zipfile.ZipFile(file_path, "r") as archive:
            names = archive.namelist()
            required = ("[Content_Types].xml", "_rels/.rels", "word/document.xml")
            if any(names.count(name) != 1 for name in required):
                return None
            for name in required:
                info = archive.getinfo(name)
                if info.file_size <= 0 or info.flag_bits & 0x1:
                    return None
            roots = []
            for name in required[:2]:
                check_file_processing_deadline()
                info = archive.getinfo(name)
                if info.file_size > min(MAX_TEXT_FILE_BYTES, 1024 * 1024):
                    return None
                raw = archive.read(info)
                if re.search(rb"<!\s*(?:DOCTYPE|ENTITY)\b", raw.replace(b"\x00", b""), re.IGNORECASE):
                    return None
                roots.append(ElementTree.fromstring(raw))
            content_types, relationships = roots
            types_ns = "http://schemas.openxmlformats.org/package/2006/content-types"
            rels_ns = "http://schemas.openxmlformats.org/package/2006/relationships"
            if content_types.tag != f"{{{types_ns}}}Types" or relationships.tag != f"{{{rels_ns}}}Relationships":
                return None
            if not any(
                item.tag == f"{{{types_ns}}}Override"
                and item.get("PartName") == "/word/document.xml"
                and item.get("ContentType") == part_type
                for item in content_types
            ):
                return None
            if not any(
                item.tag == f"{{{rels_ns}}}Relationship"
                and item.get("Type") in {
                    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument",
                    "http://purl.oclc.org/ooxml/officeDocument/relationships/officeDocument",
                }
                and item.get("Target") in {"word/document.xml", "/word/document.xml"}
                and item.get("TargetMode", "Internal") == "Internal"
                for item in relationships
            ):
                return None
            return document_type
    except AnalysisBudgetExceeded:
        raise
    except (OSError, ValueError, ElementTree.ParseError, zipfile.BadZipFile, RuntimeError):
        return None


def get_basic_file_info(file_path: str) -> dict:
    filename = os.path.basename(file_path)
    extension = os.path.splitext(filename)[1].lower()
    size_bytes = os.path.getsize(file_path)

    mime_type, _ = mimetypes.guess_type(file_path)
    signature = detect_file_signature(file_path)
    hash_allowed = size_bytes <= MAX_PRIMARY_FILE_BYTES
    detected_mime_type = _signature_mime_type(signature["detected_type"])
    declared_mime_type = mime_type or "application/octet-stream"
    legacy_rtf_mime_alias = bool(
        signature["detected_type"] == "Rich Text Format document"
        and extension == ".rtf"
        and declared_mime_type.casefold() == "application/msword"
    )
    package_mime_type = (
        _validated_docx_mime_type(file_path)
        if hash_allowed and extension == ".docx" and signature["detected_type"] == "ZIP container"
        else None
    )
    effective_mime_type = package_mime_type or detected_mime_type or declared_mime_type
    extension_mismatch = (
        bool(extension)
        and signature["detected_type"] != "unknown"
        and not _extension_matches_signature(extension, signature["detected_type"])
    )

    return {
        "filename": filename,
        "extension": extension,
        "size_bytes": size_bytes,
        "mime_type": effective_mime_type,
        "declared_mime_type": declared_mime_type,
        "detected_mime_type": detected_mime_type,
        "package_mime_type": package_mime_type,
        "mime_mismatch": extension_mismatch if detected_mime_type else False,
        "declared_mime_mismatch": bool(
            detected_mime_type
            and declared_mime_type != "application/octet-stream"
            and declared_mime_type != effective_mime_type
            and not legacy_rtf_mime_alias
        ),
        "mime_normalization": (
            "validated DOCX content types and package relationship selected effective MIME type"
            if package_mime_type else
            "legacy application/msword association normalized to application/rtf by file signature"
            if legacy_rtf_mime_alias else
            "file signature selected effective MIME type"
            if detected_mime_type and declared_mime_type != detected_mime_type else
            "declared and detected MIME types agree"
            if detected_mime_type else
            "no recognized file signature; declared MIME type retained"
        ),
        "extension_mismatch": extension_mismatch,
        "sha256": calculate_sha256(file_path) if hash_allowed else None,
        "sha256_status": "calculated" if hash_allowed else "skipped_size_limit",
        **signature
    }


def inspect_zip_package_limits(file_path: str) -> dict:
    """Check ZIP expansion limits before handing Office files to parsers."""
    result = {
        "safe_for_content_extraction": False,
        "member_count": 0,
        "uncompressed_bytes": 0,
        "limitations": [],
    }
    try:
        with zipfile.ZipFile(file_path, "r") as archive:
            members = archive.infolist()
            result["member_count"] = len(members)
            if len(members) > MAX_ARCHIVE_MEMBERS:
                result["limitations"].append("package member-count limit exceeded")

            total = 0
            for member in members[:MAX_ARCHIVE_MEMBERS]:
                check_file_processing_deadline()
                total += max(0, member.file_size)
                if member.file_size > MAX_ARCHIVE_MEMBER_BYTES:
                    result["limitations"].append("package member-size limit exceeded")
                encryption_metadata = _zip_member_encryption_metadata(archive, member)
                if not encryption_metadata["flags_consistent"]:
                    result["limitations"].append(
                        "package member has inconsistent encryption metadata"
                    )
                elif encryption_metadata["encrypted"]:
                    result["limitations"].append("encrypted package member present")
                if (
                    (member.file_size > 0 and member.compress_size == 0)
                    or (
                        member.compress_size > 0
                        and member.file_size / member.compress_size > 1000
                    )
                ):
                    result["limitations"].append("package compression-ratio limit exceeded")
            result["uncompressed_bytes"] = total
            if total > MAX_ARCHIVE_TOTAL_BYTES:
                result["limitations"].append("package total expansion limit exceeded")
            result["safe_for_content_extraction"] = not result["limitations"]
    except Exception as error:
        result["limitations"].append(f"package metadata unavailable: {error}")
    return result


def decode_text_bytes(raw: bytes) -> str:
    """Decode common text encodings while recognizing UTF-16 source files."""
    if b"\x00" in raw or raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        candidates = []
        for encoding in ("utf-16", "utf-16-le", "utf-16-be"):
            try:
                candidate = raw.decode(encoding)
            except UnicodeError:
                continue
            printable = sum(
                character.isprintable() or character in "\r\n\t"
                for character in candidate
            ) / max(1, len(candidate))
            candidates.append((printable, candidate))
        if candidates:
            score, text = max(candidates, key=lambda candidate: candidate[0])
            if score >= 0.75:
                return text
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")


def _detect_stream_text_encoding(sample: bytes) -> str:
    if sample.startswith(b"\xff\xfe\x00\x00") or sample.startswith(b"\x00\x00\xfe\xff"):
        return "utf-32"
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    if sample.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    even_nuls = sum(sample[index] == 0 for index in range(0, len(sample), 2))
    odd_nuls = sum(sample[index] == 0 for index in range(1, len(sample), 2))
    threshold = max(2, len(sample) // 32)
    if odd_nuls >= threshold and odd_nuls > even_nuls * 2:
        return "utf-16-le"
    if even_nuls >= threshold and even_nuls > odd_nuls * 2:
        return "utf-16-be"
    return "utf-8"


def _find_stream_excerpt(source: str, excerpt: object) -> int:
    candidate = str(excerpt or "")
    if not candidate:
        return -1
    offset = source.casefold().find(candidate.casefold())
    if offset >= 0:
        return offset
    for line in candidate.splitlines():
        line = line.strip()
        if len(line) >= 24:
            offset = source.casefold().find(line[:160].casefold())
            if offset >= 0:
                return offset
    return -1


def _add_stream_locations(record: dict, line_number: int, char_offset: int) -> None:
    """Keep bounded early and late source locations for each static indicator."""
    lines = record.setdefault("_line_locations", {"first": [], "last": []})
    offsets = record.setdefault("_char_locations", {"first": [], "last": []})
    for collection, value in ((lines, line_number), (offsets, char_offset)):
        if len(collection["first"]) < 500:
            collection["first"].append(value)
        else:
            collection["last"].append(value)
            if len(collection["last"]) > 500:
                del collection["last"][0]


def _retain_static_match_source(
    record: dict, matched_text: str, line_number: int, char_offset: int,
) -> None:
    """Retain one bounded, actual source match separately from its rule label."""
    if record.get("matched_evidence"):
        return
    excerpt = matched_text[:1000]
    record.update({
        "matched_evidence": excerpt,
        "source_location": f"line {line_number}",
        "source_line_start": line_number,
        "source_line_end": line_number + excerpt.count("\n"),
        "source_char_start": char_offset,
        "source_char_end": char_offset + len(excerpt),
    })


def _annotate_stream_evidence(
    item: dict,
    window: str,
    window_start_char: int,
    window_start_line: int,
) -> dict | None:
    annotated = dict(item)
    excerpt = str(annotated.get("matched_evidence") or annotated.get("text") or "")
    offset = _find_stream_excerpt(window, excerpt)
    if offset >= 0:
        line_number = window_start_line + window.count("\n", 0, offset) + 1
        annotated["source_line_start"] = line_number
        annotated["source_line_end"] = line_number + window.count(
            "\n", offset, offset + len(excerpt)
        )
        annotated["source_char_start"] = window_start_char + offset
        annotated["source_char_end"] = window_start_char + offset + len(excerpt)
        annotated["source_location"] = f"line {line_number}"
    return annotated


def _aggregate_text_stream_window(
    analysis: dict,
    seen_document_evidence: set,
    window: str,
    overlap_chars: int,
    window_start_char: int,
    window_start_line: int,
    extension: str,
) -> bool:
    """Accumulate static matches and correlated document evidence from one window."""
    indicator_counts = analysis.setdefault("_indicator_counts", {})
    for label, pattern in STATIC_CODE_INDICATORS:
        record = indicator_counts.setdefault(
            label,
            {"occurrences": 0, "_line_locations": {"first": [], "last": []},
             "_char_locations": {"first": [], "last": []}},
        )
        for match in re.finditer(pattern, window):
            if match.end() <= overlap_chars:
                continue
            start = window_start_char + match.start()
            end = window_start_char + match.end()
            record["occurrences"] += 1
            line_number = window_start_line + window.count("\n", 0, match.start()) + 1
            _add_stream_locations(record, line_number, start)
            _retain_static_match_source(record, match.group(0), line_number, start)

    evidence_lists = (
        ("document_security_evidence", extract_suspicious_script_activity_evidence(window)),
        ("document_threat_evidence", [
            *extract_document_lure_evidence(window),
            *extract_payment_diversion_evidence(window),
        ]),
    )
    for target_key, items in evidence_lists:
        output = analysis.setdefault(target_key, [])
        for item in items:
            if not isinstance(item, dict):
                continue
            annotated = dict(item)
            children = item.get("structured_findings")
            if isinstance(children, list):
                annotated_children = []
                for child in children:
                    if isinstance(child, dict):
                        child = _annotate_stream_evidence(
                            child,
                            window,
                            window_start_char,
                            window_start_line,
                        )
                        if child is not None:
                            annotated_children.append(child)
                if not annotated_children:
                    continue
                annotated["structured_findings"] = annotated_children
            else:
                annotated = _annotate_stream_evidence(
                    annotated,
                    window,
                    window_start_char,
                    window_start_line,
                )
                if annotated is None:
                    continue
            normalized = " ".join(str(annotated.get("text") or "").casefold().split())
            key = (target_key, str(annotated.get("kind") or ""), normalized[:160])
            if key in seen_document_evidence:
                continue
            if len(analysis.get("document_security_evidence", [])) + len(
                analysis.get("document_threat_evidence", [])
            ) >= MAX_TEXT_STREAM_EVIDENCE:
                analysis["evidence_limit_reached"] = True
                return True
            seen_document_evidence.add(key)
            output.append(annotated)

    # Text that merely describes a report is not independent file behavior.
    # Preserve the existing registry-write condition for non-source documents.
    if extension not in SCRIPT_EXTENSIONS:
        registry_write = re.compile(
            r"(?i)(?:\breg(?:\.exe)?\s+(?:add|delete)\b|"
            r"\b(?:new|set|remove)-itemproperty\b)"
            r".{0,160}\b(?:HKCU|HKLM|HKEY_CURRENT_USER|HKEY_LOCAL_MACHINE)\b"
            r"|\b(?:HKCU|HKLM|HKEY_CURRENT_USER|HKEY_LOCAL_MACHINE)\b"
            r".{0,160}\breg(?:\.exe)?\s+(?:add|delete)\b"
        )
        analysis["registry_write_seen"] = bool(
            analysis.get("registry_write_seen") or registry_write.search(window)
        )
    return False


def _finalize_stream_text_analysis(
    analysis: dict,
    extension: str,
    *,
    total_chars: int,
    bytes_inspected: int,
    chunks_processed: int,
    stream_complete: bool,
    full_text: str | None,
    extraction_reason: str | None,
    retention_limit: int,
) -> tuple[dict, dict]:
    details = {
        "parser": "incremental_text_stream",
        "status": "extracted" if stream_complete else "partial",
        "source_size_bytes": None,
        "bytes_inspected": bytes_inspected,
        "characters_inspected": total_chars,
        "character_limit": retention_limit,
        "chunks_processed": chunks_processed,
        "chunk_size_bytes": TEXT_INSPECTION_CHUNK_BYTES,
        "static_inspection_status": "complete" if stream_complete else "partial",
        "text_stream_scan_performed": True,
        "text_stream_scan_complete": stream_complete,
        "stop_reason": extraction_reason,
        "retention_status": (
            "complete_for_inspected_content"
            if full_text is not None and stream_complete
            else "sampled"
        ),
    }

    if full_text is not None:
        security = analyze_text_content(full_text, extension)
        security["document_threat_evidence"] = [
            *extract_document_lure_evidence(full_text),
            *extract_payment_diversion_evidence(full_text),
        ]
        security["text_stream_scan_performed"] = True
        security["text_stream_scan_complete"] = stream_complete
        if not stream_complete:
            security["analysis_status"] = "partial"
            security["message"] = extraction_reason or (
                "Text analysis stopped before all input bytes were inspected."
            )
    else:
        counts = analysis.pop("_indicator_counts", {})
        indicators = []
        for label, record in counts.items():
            if not record.get("occurrences"):
                continue
            if label == "persistence or autorun modification" and extension not in SCRIPT_EXTENSIONS and not analysis.get("registry_write_seen"):
                continue
            line_locations = record.pop("_line_locations", {"first": [], "last": []})
            char_locations = record.pop("_char_locations", {"first": [], "last": []})
            indicators.append({
                "indicator": label,
                "occurrences": record.get("occurrences", 0),
                "line_numbers": sorted(set(line_locations["first"] + line_locations["last"])),
                "source_char_offsets": sorted(set(char_locations["first"] + char_locations["last"])),
                **{key: record[key] for key in (
                    "matched_evidence", "source_location", "source_line_start", "source_line_end",
                    "source_char_start", "source_char_end",
                ) if key in record},
                "source_locations": [f"line {line}" for line in sorted(set(
                    line_locations["first"][:25] + line_locations["last"][-25:]
                ))],
            })
        structured_findings = [
            child
            for item in analysis.get("document_security_evidence", [])
            for child in item.get("structured_findings", [])
            if isinstance(child, dict)
        ]
        seen = {
            (
                str(item.get("indicator_type") or item.get("indicator") or ""),
                str(item.get("matched_evidence") or ""),
            )
            for item in indicators + structured_findings
            if isinstance(item, dict)
        }
        for finding in structured_findings:
            key = (
                str(finding.get("indicator_type") or ""),
                str(finding.get("matched_evidence") or ""),
            )
            if key not in seen:
                indicators.append(finding)
                seen.add(key)
        evidence_present = bool(analysis.get("document_security_evidence"))
        security = {
            "analysis_type": "incremental_text_static_analysis",
            "execution_performed": False,
            "content_preview": "",
            "suspicious_indicators": indicators,
            "structured_findings": structured_findings,
            "document_security_evidence": analysis.get("document_security_evidence", []),
            "document_threat_evidence": analysis.get("document_threat_evidence", []),
            "suspicious": bool(indicators),
            "observation_scope": (
                "reported_in_document_text" if evidence_present
                else "content_observed_in_uploaded_file"
            ),
            "independent_observation": not evidence_present,
            "text_stream_scan_performed": True,
            "text_stream_scan_complete": stream_complete,
        }
        security["suspicious_indicator_scope"] = security["observation_scope"]

    if analysis.get("evidence_limit_reached"):
        details["evidence_limit_reached"] = True
        details["status"] = "partial"
        details["static_inspection_status"] = "partial"
        details["text_stream_scan_complete"] = False
        details["stop_reason"] = "evidence_retention_limit"
        security["analysis_status"] = "partial"
        security["message"] = (
            "The bounded text-evidence retention limit was reached. Some extracted evidence "
            "was not retained; this file is not fully cleared."
        )
    elif extraction_reason:
        security["analysis_status"] = "partial"
        security["message"] = extraction_reason
    elif not stream_complete:
        security["analysis_status"] = "partial"

    if full_text is None and extension in {".json", ".xml"}:
        parser_name = extension[1:]
        details["structured_parser"] = parser_name
        details["structured_parse_status"] = "not_run_on_sampled_text"
        details["status"] = "partial"
        details["static_inspection_status"] = (
            "complete" if stream_complete else "partial"
        )
        details["structured_validation_complete"] = False
        details["limitation"] = (
            f"{parser_name.upper()} structure was not fully validated because only bounded "
            "text excerpts are retained for structured parsing. Static text indicators were "
            "checked incrementally across the inspected bytes."
        )
        security["analysis_status"] = "partial"
        existing = str(security.get("message") or "").strip()
        security["message"] = " ".join(
            part for part in (existing, details["limitation"]) if part
        )
    elif full_text is not None and stream_complete:
        parser_status = security.get("structured_parse_status")
        if parser_status:
            details["structured_parser"] = security.get("structured_parser")
            details["structured_parse_status"] = parser_status
            details["structured_validation_complete"] = parser_status == "completed"

    security["suspicious"] = bool(security.get("suspicious_indicators")) or bool(
        security.get("document_security_evidence")
    )
    if not stream_complete and not security.get("message"):
        security["message"] = extraction_reason or "Text inspection stopped before the full input was scanned."
    return security, details


def inspect_text_file_stream(file_path: str, extension: str, file_info: dict | None = None) -> dict:
    """Inspect supported text files in bounded chunks and retain model excerpts."""
    try:
        source_size = os.path.getsize(file_path)
        input_limit = min(source_size, MAX_TEXT_FILE_BYTES)
        retention_limit = min(MAX_EXTRACTED_TEXT_CHARS, MAX_TEXT_RETAINED_CHARS)
        in_memory_limit = min(retention_limit, MAX_TEXT_IN_MEMORY_CHARS)
        scan_all_retained = source_size <= in_memory_limit
        sample_three_sections = source_size > (retention_limit * 3)
        segment_budget = max(1, (retention_limit - 128) // 3)
        prefix_parts: list[str] = []
        prefix_chars = 0
        middle_parts: list[str] = []
        middle_chars = 0
        middle_start_char = None
        suffix_text = ""
        full_text_parts: list[str] | None = [] if scan_all_retained else None
        total_chars = 0
        total_lines = 0
        chunks_processed = 0
        bytes_inspected = 0
        analysis = {
            "document_security_evidence": [],
            "document_threat_evidence": [],
        }
        seen_document_evidence: set[tuple[str, str, str]] = set()
        carry = ""
        decode_encoding = "utf-8"
        replacement_characters = 0
        extraction_reason = None

        with open(file_path, "rb") as source:
            sample = source.read(min(8192, input_limit))
            decode_encoding = _detect_stream_text_encoding(sample)
            log_scanner = (
                SecurityLogScanner(file_info)
                if extension not in SCRIPT_EXTENSIONS | {".csv", ".json", ".xml", ".rtf"}
                and looks_like_security_log(sample.decode(decode_encoding, errors="replace"))
                else None
            )
            source.seek(0)
            decoder = codecs.getincrementaldecoder(decode_encoding)(errors="replace")
            while bytes_inspected < input_limit:
                try:
                    check_file_processing_deadline()
                except AnalysisBudgetExceeded as error:
                    extraction_reason = (
                        "Shared analysis deadline reached after inspecting "
                        f"{bytes_inspected:,} of {source_size:,} input bytes."
                    )
                    break
                raw = source.read(min(TEXT_INSPECTION_CHUNK_BYTES, input_limit - bytes_inspected))
                if not raw:
                    break
                chunk_start_byte = bytes_inspected
                bytes_inspected += len(raw)
                chunks_processed += 1
                final_chunk = bytes_inspected >= input_limit
                decoded = decoder.decode(raw, final=final_chunk)
                replacement_characters += decoded.count("\ufffd")
                if log_scanner is not None:
                    log_scanner.feed(decoded)

                if full_text_parts is not None and total_chars + len(decoded) <= in_memory_limit:
                    full_text_parts.append(decoded)
                if prefix_chars < (retention_limit if not sample_three_sections else segment_budget):
                    take = min(
                        len(decoded),
                        (retention_limit if not sample_three_sections else segment_budget) - prefix_chars,
                    )
                    if take > 0:
                        prefix_parts.append(decoded[:take])
                        prefix_chars += take

                if sample_three_sections:
                    middle_target = input_limit // 2
                    if middle_start_char is None and chunk_start_byte >= middle_target:
                        middle_start_char = total_chars
                    if middle_start_char is not None and middle_chars < segment_budget:
                        take = min(len(decoded), segment_budget - middle_chars)
                        if take > 0:
                            middle_parts.append(decoded[:take])
                            middle_chars += take
                    suffix_text = (suffix_text + decoded)[-segment_budget:]

                if not scan_all_retained and log_scanner is None:
                    window = carry + decoded
                    overlap = len(carry)
                    window_start_char = total_chars - overlap
                    window_start_line = total_lines - carry.count("\n")
                    evidence_limit_hit = _aggregate_text_stream_window(
                        analysis,
                        seen_document_evidence,
                        window,
                        overlap,
                        window_start_char,
                        window_start_line,
                        extension,
                    )
                    if evidence_limit_hit:
                        extraction_reason = "The configured text-evidence retention limit was reached."
                    carry = window[-TEXT_SCAN_OVERLAP_CHARS:]

                total_chars += len(decoded)
                total_lines += decoded.count("\n")
                if final_chunk:
                    break
            else:
                decoded = ""

            if bytes_inspected == 0:
                final_text = decoder.decode(b"", final=True)
                total_chars += len(final_text)
                replacement_characters += final_text.count("\ufffd")

        stream_complete = bytes_inspected >= source_size
        if source_size > MAX_TEXT_FILE_BYTES and bytes_inspected >= MAX_TEXT_FILE_BYTES:
            stream_complete = False
            extraction_reason = (
                f"Input byte limit reached: inspected {bytes_inspected:,} of {source_size:,} bytes; "
                f"{source_size - bytes_inspected:,} bytes were not inspected."
            )
        elif not stream_complete and not extraction_reason:
            extraction_reason = (
                f"Text inspection stopped after {bytes_inspected:,} of {source_size:,} input bytes."
            )
        if replacement_characters:
            stream_complete = False
            encoding_note = (
                f"The {decode_encoding} decoder replaced {replacement_characters:,} malformed or "
                "incomplete character sequence(s); text extraction is partial."
            )
            extraction_reason = " ".join(
                part for part in (extraction_reason, encoding_note) if part
            )

        full_text = "".join(full_text_parts) if full_text_parts is not None else None
        retained_sections = []
        if full_text is not None and stream_complete:
            retained_text = full_text
            retained_sections.append({
                "label": "complete",
                "source_char_start": 0,
                "source_char_end": total_chars,
            })
        else:
            prefix_text = "".join(prefix_parts)
            if sample_three_sections and prefix_text:
                middle_text = "".join(middle_parts)
                sections = [("beginning", 0, prefix_text)]
                if middle_text and middle_start_char is not None:
                    sections.append(("middle", middle_start_char, middle_text))
                if suffix_text:
                    suffix_start = max(0, total_chars - len(suffix_text))
                    if not sections or suffix_start > sections[-1][1] + len(sections[-1][2]):
                        sections.append(("end", suffix_start, suffix_text))
                annotation_cost = sum(
                    len(f"\n[{label} excerpt: source characters {start:,}-{start + len(value):,}]\n")
                    for label, start, value in sections
                )
                content_budget = max(0, retention_limit - annotation_cost)
                per_section = max(1, content_budget // max(1, len(sections)))
                rendered = []
                for label, start, value in sections:
                    value = value[:per_section]
                    rendered.append(
                        f"[{label} excerpt: source characters {start:,}-{start + len(value):,}]\n{value}"
                    )
                    retained_sections.append({
                        "label": label,
                        "source_char_start": start,
                        "source_char_end": start + len(value),
                    })
                retained_text = "\n[… omitted excerpt …]\n".join(rendered)
            else:
                retained_text = prefix_text
                if prefix_text:
                    retained_sections.append({
                        "label": "beginning",
                        "source_char_start": 0,
                        "source_char_end": len(prefix_text),
                    })

            if not stream_complete:
                marker = (
                    "\n[Text extraction truncated at the configured input limit; "
                    "uninspected content was omitted.]"
                )
                content_budget = max(0, retention_limit - len(marker))
                retained_text = retained_text[:content_budget] + marker[:retention_limit]
            else:
                retained_text = retained_text[:retention_limit]

        security, details = _finalize_stream_text_analysis(
            analysis,
            extension,
            total_chars=total_chars,
            bytes_inspected=bytes_inspected,
            chunks_processed=chunks_processed,
            stream_complete=stream_complete,
            full_text=None if log_scanner is not None else full_text,
            extraction_reason=extraction_reason,
            retention_limit=retention_limit,
        )
        details.update({
            "source_size_bytes": source_size,
            "input_byte_limit": MAX_TEXT_FILE_BYTES,
            "omitted_bytes": max(0, source_size - bytes_inspected),
            "characters_retained": sum(
                max(0, section["source_char_end"] - section["source_char_start"])
                for section in retained_sections
            ),
            "retained_sections": retained_sections,
            "encoding": decode_encoding,
            "encoding_replacement_characters": replacement_characters,
        })
        details["characters_omitted_from_retention"] = max(
            0,
            total_chars - details["characters_retained"],
        )
        details["uninspected_character_count"] = (
            0 if stream_complete else None
        )
        log_analysis = None
        if log_scanner is not None:
            log_analysis = log_scanner.finish(
                bytes_inspected=bytes_inspected,
                source_size_bytes=source_size,
                scan_complete=bytes_inspected >= source_size,
                decoding_complete=replacement_characters == 0,
            )
            security["analysis_type"] = "security_log_rules_v1"
            security["analysis_status"] = log_analysis["status"]
            security["log_finding_count"] = log_analysis["finding_count"]
            log_scope_limitation = (
                "Generic script and phishing text checks were not run in log mode, "
                "including on unparsed lines; structured event rules do not assess attachment safety."
            )
            security["generic_text_static_analysis_performed"] = False
            security["text_stream_scan_performed"] = False
            security["text_stream_scan_complete"] = False
            security["security_log_scan_performed"] = True
            security["security_log_scan_complete"] = log_analysis["coverage"]["scan_complete"]
            security["message"] = (
                f"Security-log rules evaluated {log_analysis['parsed_event_count']:,} recorded events "
                f"and retained {log_analysis['finding_count']:,} suspicious-activity finding(s). "
                "Recorded alerts do not independently establish compromise or a malicious attachment. "
                + log_scope_limitation
            )
            details.update({
                "structured_parser": log_analysis["parser"],
                "structured_parse_status": log_analysis["status"],
                "structured_validation_complete": log_analysis["coverage"]["parser_complete"],
                "rows_processed": log_analysis["lines_total"],
                "static_inspection_status": "security_log_rules_only",
                "generic_text_static_analysis_performed": False,
                "text_stream_scan_performed": False,
                "text_stream_scan_complete": False,
                "security_log_scan_performed": True,
                "security_log_scan_complete": log_analysis["coverage"]["scan_complete"],
                "limitation": " ".join([log_scope_limitation, *log_analysis["limitations"]]),
            })
            if full_text is not None and stream_complete:
                details["retention_status"] = "complete_for_inspected_content"
            if log_analysis["status"] != "completed":
                details["status"] = "partial"
        if details.get("status") == "extracted" and security.get("analysis_status") == "partial":
            details["status"] = "partial"
        if details.get("status") == "partial" and not details.get("limitation"):
            details["limitation"] = extraction_reason or "Text inspection was incomplete."
        result = {
            "text": retained_text,
            "security_analysis": security,
            "details": details,
            "analysis_status": "analyzed" if details["status"] == "extracted" else "partial",
        }
        if log_analysis is not None:
            result["log_analysis"] = log_analysis
        return result
    except Exception as error:
        message = f"Text extraction failed: {type(error).__name__}: {error}"
        return {
            "text": message,
            "security_analysis": {
                "analysis_type": "incremental_text_static_analysis",
                "analysis_status": "failed",
                "message": message,
                "suspicious_indicators": [],
                "suspicious": False,
                "execution_performed": False,
                "text_stream_scan_performed": True,
                "text_stream_scan_complete": False,
            },
            "details": {
                "parser": "incremental_text_stream",
                "status": "failed",
                "source_size_bytes": os.path.getsize(file_path) if os.path.exists(file_path) else None,
                "bytes_inspected": 0,
                "characters_inspected": 0,
                "characters_retained": 0,
                "chunks_processed": 0,
                "stop_reason": message,
                "limitation": message,
            },
            "analysis_status": "failed",
        }


# ---------------------------------------------------------
# Text extraction
# ---------------------------------------------------------

def extract_text_file(file_path: str) -> str:
    """Return bounded retained text; full static inspection is done by the stream path."""
    extension = os.path.splitext(file_path)[1].lower()
    return inspect_text_file_stream(file_path, extension)["text"]


def analyze_csv_url_dataset(file_path: str) -> dict | None:
    """Stream and statically summarize CSVs with a recognized URL column.

    URL values remain untrusted strings. This function never makes network
    requests and does not retain the individual URLs in its result.
    """
    url_headers = {"url", "urls", "uri", "link", "website", "web_url", "target_url"}
    label_headers = {"label", "class", "classification", "target"}
    try:
        with open(file_path, "r", encoding="utf-8-sig", newline="") as source:
            header = next(csv.reader(source, strict=True), [])
    except (OSError, UnicodeError, csv.Error):
        return None

    normalized_header = [value.strip().lower() for value in header]
    url_index = next(
        (index for index, value in enumerate(normalized_header) if value in url_headers),
        None,
    )
    if url_index is None:
        return None
    label_index = next(
        (index for index, value in enumerate(normalized_header) if value in label_headers),
        None,
    )

    label_counts = {"phishing": 0, "legitimate": 0, "other": 0}
    risk_indicator_counts: dict[str, int] = {}
    rows_processed = 0
    urls_analyzed = 0
    http_urls = 0
    non_http_scheme_urls = 0
    missing_scheme_urls = 0
    urls_with_indicators = 0
    malformed_rows = 0
    invalid_urls = 0
    oversized_urls = 0
    row_limit_reached = False
    parse_failed = False

    try:
        with open(file_path, "r", encoding="utf-8-sig", newline="") as source:
            reader = csv.reader(source, strict=True)
            next(reader, None)
            for row in reader:
                check_file_processing_deadline()
                if rows_processed >= MAX_CSV_URL_ROWS:
                    row_limit_reached = True
                    break
                rows_processed += 1

                if len(row) != len(header) or url_index >= len(row):
                    malformed_rows += 1
                if label_index is not None and label_index < len(row):
                    label = row[label_index].strip().lower()
                    if label in {"phishing", "malicious", "1", "bad"}:
                        label_counts["phishing"] += 1
                    elif label in {"legitimate", "benign", "0", "good"}:
                        label_counts["legitimate"] += 1
                    else:
                        label_counts["other"] += 1

                if url_index >= len(row):
                    continue
                url_value = row[url_index].strip()
                if not url_value or len(url_value) > MAX_CSV_URL_CHARS:
                    invalid_urls += 1
                    if url_value:
                        oversized_urls += 1
                    continue

                was_schemeless = False
                try:
                    parsed = urlsplit(url_value)
                    analysis_value = url_value
                    scheme = parsed.scheme.lower()
                    if not scheme:
                        schemeless = urlsplit(f"//{url_value}")
                        if not schemeless.hostname:
                            invalid_urls += 1
                            continue
                        analysis_value = f"http://{url_value.lstrip('/')}"
                        missing_scheme_urls += 1
                        was_schemeless = True
                    elif not parsed.hostname:
                        invalid_urls += 1
                        continue
                    elif scheme in {"http", "https"}:
                        http_urls += 1
                    else:
                        # Non-HTTP schemes are still parsed locally for their
                        # host/path indicators; no protocol handler is invoked.
                        non_http_scheme_urls += 1
                    url_result = analyze_url(analysis_value)
                except (ValueError, UnicodeError):
                    invalid_urls += 1
                    continue

                urls_analyzed += 1
                indicators = list(url_result.get("risk_indicators", []))
                if was_schemeless:
                    indicators.append("URL is missing an explicit scheme")
                elif scheme not in {"http", "https"}:
                    indicators.append("URL uses a non-HTTP(S) scheme")
                if indicators:
                    urls_with_indicators += 1
                for indicator in indicators:
                    risk_indicator_counts[indicator] = (
                        risk_indicator_counts.get(indicator, 0) + 1
                    )
    except (OSError, UnicodeError, csv.Error):
        parse_failed = True

    partial_reasons = []
    if row_limit_reached:
        partial_reasons.append(f"row limit {MAX_CSV_URL_ROWS} reached")
    if parse_failed:
        partial_reasons.append("CSV parsing stopped on an unreadable record")
    if malformed_rows:
        partial_reasons.append(f"{malformed_rows} malformed row(s)")
    if invalid_urls:
        partial_reasons.append(f"{invalid_urls} unparseable URL value(s)")
    if oversized_urls:
        partial_reasons.append(f"{oversized_urls} URL value(s) exceeded the safe field limit")

    status = "partial" if partial_reasons else "analyzed"
    known_label_counts = (
        ", ".join(
            f"{label}={count}"
            for label, count in label_counts.items()
        )
        if label_index is not None
        else "not provided"
    )
    top_indicators = sorted(
        risk_indicator_counts.items(),
        key=lambda item: (-item[1], item[0]),
    )[:6]
    indicator_summary = "; ".join(
        f"{name}: {count} row(s)" for name, count in top_indicators
    ) or "none detected by the static URL heuristics"
    summary = (
        f"Processed {rows_processed} CSV row(s); statically analyzed "
        f"{urls_analyzed} URL value(s), including {http_urls} HTTP(S) URL(s). "
        f"Labels: {known_label_counts}. "
        f"Rows with static risk indicators: {urls_with_indicators}. "
        f"Non-HTTP(S) schemes: {non_http_scheme_urls}; missing schemes: {missing_scheme_urls}. "
        f"Indicator summary: {indicator_summary}. No URLs were contacted."
    )
    if partial_reasons:
        summary += " Inspection incomplete: " + "; ".join(partial_reasons) + "."
    security_message = (
        f"Static CSV scan processed {rows_processed} row(s) and "
        f"{urls_analyzed} URL value(s); {urls_with_indicators} had static indicators. "
        f"HTTP(S)={http_urls}, other schemes={non_http_scheme_urls}, "
        f"missing schemes={missing_scheme_urls}. Labels: {known_label_counts}. "
        "No URLs were contacted."
    )
    if partial_reasons:
        security_message += " Inspection incomplete."

    return {
        "analysis_status": status,
        "extracted_text": summary[:MAX_EXTRACTED_TEXT_CHARS],
        "security_analysis": {
            "analysis_type": "static_csv_url_dataset",
            "status": "Partial inspection" if status == "partial" else "Completed static URL inspection",
            "message": security_message[:300],
            "suspicious": urls_with_indicators > 0,
            "suspicious_indicators": [
                f"{name}: observed in {count} row(s)"
                for name, count in top_indicators
            ],
            "execution_performed": False,
            "dataset_summary": {
                "rows_processed": rows_processed,
                "url_values_analyzed": urls_analyzed,
                "http_url_values": http_urls,
                "non_http_scheme_urls": non_http_scheme_urls,
                "missing_scheme_urls": missing_scheme_urls,
                "rows_with_static_risk_indicators": urls_with_indicators,
                "label_counts": label_counts if label_index is not None else None,
                "risk_indicator_counts": dict(top_indicators),
                "malformed_rows": malformed_rows,
                "invalid_urls": invalid_urls,
                "oversized_urls": oversized_urls,
                "row_limit_reached": row_limit_reached,
            },
        },
    }


def _docx_paragraph_text(paragraph) -> str:
    """Return visible paragraph text, including text inside hyperlink runs."""
    parts = []
    for element in paragraph._p.iter():
        local_name = element.tag.rsplit("}", 1)[-1]
        if local_name == "t" and element.text:
            parts.append(element.text)
        elif local_name == "tab":
            parts.append("\t")
        elif local_name == "br":
            parts.append("\n")
    return "".join(parts).strip()


def extract_docx_text(file_path: str, details: dict | None = None) -> str:
    try:
        if Document is None:
            if details is not None:
                details.update({
                    "status": "unsupported",
                    "limitation": "DOCX extraction requires the python-docx parser.",
                })
            return "DOCX extraction skipped: the python-docx parser is unavailable."
        limits = inspect_zip_package_limits(file_path)
        if not limits["safe_for_content_extraction"]:
            if details is not None:
                details.update({
                    "status": "partial",
                    "limitation": "DOCX package safety limits prevented content extraction.",
                    "package_limits": limits,
                })
            return "DOCX extraction skipped: package safety limits were reached."
        document = Document(file_path)

        paragraphs = []
        paragraph_count = 0
        table_count = 0
        link_count = 0

        for paragraph in document.paragraphs:
            check_file_processing_deadline()
            paragraph_count += 1
            visible_text = _docx_paragraph_text(paragraph)
            if visible_text:
                paragraphs.append(visible_text)

        for table in document.tables:
            check_file_processing_deadline()
            table_count += 1
            for row in table.rows:
                values = [
                    " ".join(
                        text for text in (_docx_paragraph_text(p) for p in cell.paragraphs)
                        if text
                    )
                    for cell in row.cells
                ]
                if any(values):
                    paragraphs.append(" | ".join(values))

        for relationship in document.part.rels.values():
            if relationship.reltype.endswith("/hyperlink") and relationship.is_external:
                link_count += 1

        # Headers and footers contain common invoice, sender, and payment
        # instructions that are outside the document body paragraphs.
        seen_headers_footers = set()
        for section in document.sections:
            check_file_processing_deadline()
            for label, container in (
                ("HEADER", section.header),
                ("FOOTER", section.footer),
            ):
                for paragraph in container.paragraphs:
                    value = _docx_paragraph_text(paragraph)
                    key = (label, value)
                    if value and key not in seen_headers_footers:
                        seen_headers_footers.add(key)
                        paragraphs.append(f"[{label}] {value}")

        metadata = {}
        properties = document.core_properties
        for field in (
            "title", "subject", "keywords", "comments", "author",
            "last_modified_by", "category",
        ):
            value = str(getattr(properties, field, "") or "").strip()
            if value:
                metadata[field] = value[:500]

        if metadata:
            paragraphs.append(
                "[DOCX metadata] "
                + "; ".join(f"{key}: {value}" for key, value in metadata.items())
            )

        full_text = "\n".join(paragraphs)
        extracted_text = _bounded_extracted_text(full_text)
        truncated = len(extracted_text) < len(full_text)
        if details is not None:
            details.update({
                "status": "partial" if truncated else "extracted",
                "paragraphs_inspected": paragraph_count,
                "tables_inspected": table_count,
                "external_hyperlink_relationships": link_count,
                "headers_and_footers_inspected": len(seen_headers_footers),
                "package_limits": limits,
                "source_characters": len(full_text),
                "inspected_characters": min(len(full_text), MAX_EXTRACTED_TEXT_CHARS),
                "truncated": truncated,
                "character_truncated": truncated,
                "text_extraction_status": "partial" if truncated else "extracted",
                "limitation": (
                    "DOCX text reached the configured extracted-character limit; omitted content was not inspected."
                    if truncated else None
                ),
                "metadata": metadata,
            })

        return extracted_text

    except AnalysisBudgetExceeded:
        raise
    except Exception as error:
        if details is not None:
            details.update({
                "status": "failed",
                "error": f"{type(error).__name__}: {error}",
            })
        return f"DOCX extraction failed: {error}"


def extract_xlsx_text(file_path: str, details: dict | None = None) -> str:
    workbook = None
    try:
        if load_workbook is None:
            return "Spreadsheet extraction skipped: the openpyxl parser is unavailable."
        limits = inspect_zip_package_limits(file_path)
        if not limits["safe_for_content_extraction"]:
            return "Spreadsheet extraction skipped: package safety limits were reached."
        workbook = load_workbook(
            file_path,
            read_only=True,
            data_only=False
        )

        extracted = []
        remaining_cells = 100_000
        worksheets = workbook.worksheets
        sheet_details = []
        for worksheet in worksheets[:100]:
            check_file_processing_deadline()
            if remaining_cells <= 0:
                extracted.append("[Workbook extraction truncated at the safe cell limit.]")
                break
            state = str(getattr(worksheet, "sheet_state", "visible") or "visible")
            visibility = "hidden" if state != "visible" else "visible"
            extracted.append(f"[SHEET: {worksheet.title} ({visibility})]")

            # Some valid streaming workbooks omit or misstate the worksheet
            # dimension. Reset it so openpyxl scans actual row XML instead of
            # silently treating the sheet as empty or stopping too early.
            if not worksheet.max_row or not worksheet.max_column:
                worksheet.reset_dimensions()
            row_limit = min(worksheet.max_row or 1000, 1000)
            column_limit = min(worksheet.max_column or 100, 100)
            inspected_rows = 0
            inspected_cells = 0
            formula_cells = 0
            hyperlink_targets = []
            for row in worksheet.iter_rows(
                min_row=1,
                max_row=row_limit,
                min_col=1,
                max_col=column_limit,
                values_only=False,
            ):
                check_file_processing_deadline()
                if remaining_cells <= 0:
                    extracted.append("[Workbook extraction truncated at the safe cell limit.]")
                    break
                values = []

                inspected_rows += 1
                for cell in row:
                    remaining_cells -= 1
                    inspected_cells += 1
                    value = cell.value
                    if value is not None:
                        values.append(str(value))
                        if isinstance(value, str) and value.startswith("="):
                            formula_cells += 1
                    hyperlink = getattr(cell, "hyperlink", None)
                    target = getattr(hyperlink, "target", None) if hyperlink else None
                    if target:
                        target = str(target)
                        hyperlink_targets.append(target)
                        values.append(f"[HYPERLINK {cell.coordinate}: {target}]")

                if values:
                    extracted.append(" | ".join(values))
            sheet_details.append({
                "name": worksheet.title,
                "visibility": visibility,
                "rows_inspected": inspected_rows,
                "cells_inspected": inspected_cells,
                "formula_cells": formula_cells,
                "hyperlinks": list(dict.fromkeys(hyperlink_targets)),
            })

        if len(worksheets) > 100:
            extracted.append("[Workbook extraction truncated at the safe sheet limit.]")

        if details is not None:
            details.update({
                "sheets_discovered": len(worksheets),
                "sheets_inspected": len(sheet_details),
                "sheets": sheet_details,
                "cells_inspected": sum(sheet["cells_inspected"] for sheet in sheet_details),
                "formula_cells": sum(sheet["formula_cells"] for sheet in sheet_details),
                "hyperlink_count": sum(len(sheet["hyperlinks"]) for sheet in sheet_details),
            })

        return _bounded_extracted_text("\n".join(extracted))

    except Exception as error:
        return f"Spreadsheet extraction failed: {error}"
    finally:
        if workbook is not None:
            workbook.close()


def _spreadsheet_column_name(index: int) -> str:
    """Convert a zero-based column number into its Excel A1 column label."""
    value = index + 1
    label = ""
    while value:
        value, remainder = divmod(value - 1, 26)
        label = chr(65 + remainder) + label
    return label


_MAX_XLS_BIFF_RECORDS = 500_000
_MAX_XLS_FORMULA_RECORDS = 5_000
_MAX_XLS_FORMULA_TEXT_CHARS = 100_000
_MAX_XLS_HYPERLINKS = 5_000
_MAX_XLS_HYPERLINK_TEXT_CHARS = 100_000
_MAX_XLS_NOTES = 1_000
_MAX_XLS_NOTE_TEXT_CHARS = 50_000


def _extract_xls_formula_expressions(
    workbook,
    sheet_index: int,
    *,
    formula_records_previously_seen: int = 0,
    max_formula_records: int = _MAX_XLS_FORMULA_RECORDS,
    max_text_chars: int = _MAX_XLS_FORMULA_TEXT_CHARS,
) -> dict:
    """Decompile bounded BIFF formula tokens as text without evaluating them."""
    result = {
        "expressions": {},
        "formula_records": 0,
        "expressions_extracted": 0,
        "unresolved_formula_records": 0,
        "uninspected_formula_records": 0,
        "complete": True,
        "limitations": [],
    }

    biff_version = int(getattr(workbook, "biff_version", 0) or 0)
    sheet_offsets = getattr(workbook, "_sh_abs_posn", None)
    memory = getattr(workbook, "mem", None)
    base = int(getattr(workbook, "base", 0) or 0)
    stream_len = int(getattr(workbook, "stream_len", 0) or 0)
    if (
        biff_version < 50
        or not isinstance(sheet_offsets, (list, tuple))
        or sheet_index >= len(sheet_offsets)
        or memory is None
        or not callable(decompile_formula)
        or FMLA_TYPE_CELL is None
    ):
        result["complete"] = False
        result["limitations"].append(
            "Formula expressions are not supported for this BIFF version or parser stream."
        )
        return result

    stream_start = max(0, base)
    stream_end = min(len(memory), stream_start + stream_len)
    position = int(sheet_offsets[sheet_index])
    if position < stream_start or position >= stream_end:
        result["complete"] = False
        result["limitations"].append(
            "The worksheet formula-record range could not be validated."
        )
        return result

    record_count = 0
    found_eof = False
    formula_limit_reached = False
    formula_text_chars = 0
    while position < stream_end:
        check_file_processing_deadline()
        if position + 4 > stream_end:
            result["complete"] = False
            result["limitations"].append(
                "A worksheet record header ended before the workbook stream boundary."
            )
            break

        record_type, record_size = struct.unpack_from("<HH", memory, position)
        record_start = position + 4
        record_end = record_start + record_size
        record_count += 1
        if record_count > _MAX_XLS_BIFF_RECORDS:
            result["complete"] = False
            result["limitations"].append(
                "Worksheet formula scanning reached the configured BIFF record limit."
            )
            break
        if record_size > 8224 or record_end > stream_end:
            result["complete"] = False
            result["limitations"].append(
                "A worksheet record exceeded its validated BIFF size or stream boundary."
            )
            break

        if record_type in {0x0006, 0x0206, 0x0406}:  # FORMULA records
            result["formula_records"] += 1
            if formula_records_previously_seen + result["formula_records"] > max_formula_records:
                formula_limit_reached = True
                result["uninspected_formula_records"] += 1
                result["complete"] = False
            else:
                record = memory[record_start:record_end]
                if len(record) < 22:
                    result["unresolved_formula_records"] += 1
                    result["complete"] = False
                else:
                    row_index, column_index = struct.unpack_from("<HH", record, 0)
                    token_length = struct.unpack_from("<H", record, 20)[0]
                    token_end = 22 + token_length
                    if token_length == 0 or token_end > len(record):
                        result["unresolved_formula_records"] += 1
                        result["complete"] = False
                    elif row_index >= 5000 or column_index >= 256:
                        result["uninspected_formula_records"] += 1
                        result["complete"] = False
                    else:
                        tokens = record[22:token_end]
                        # PtgExp and PtgTbl refer to shared/array/data-table formula
                        # records instead of carrying a standalone expression.
                        if tokens[0] in {0x01, 0x02}:
                            result["unresolved_formula_records"] += 1
                            result["complete"] = False
                        else:
                            try:
                                expression = decompile_formula(
                                    workbook,
                                    tokens,
                                    token_length,
                                    FMLA_TYPE_CELL,
                                    browx=row_index,
                                    bcolx=column_index,
                                )
                            except Exception:
                                expression = None
                            if not isinstance(expression, str) or not expression.strip():
                                result["unresolved_formula_records"] += 1
                                result["complete"] = False
                            elif formula_text_chars + len(expression) > max_text_chars:
                                result["uninspected_formula_records"] += 1
                                result["complete"] = False
                            else:
                                result["expressions"][(row_index, column_index)] = expression.strip()
                                result["expressions_extracted"] += 1
                                formula_text_chars += len(expression)

        position = record_end
        if record_type == 0x000A:  # EOF
            found_eof = True
            break

    if not found_eof:
        result["complete"] = False
        result["limitations"].append(
            "The worksheet BIFF stream ended without a validated EOF record."
        )
    if formula_limit_reached:
        result["limitations"].append(
            f"Formula decompilation stopped at the configured {max_formula_records:,}-record workbook limit; remaining records were counted but not decompiled."
        )
    if result["unresolved_formula_records"]:
        result["limitations"].append(
            f"{result['unresolved_formula_records']} formula record(s) use shared, array, data-table, or unsupported tokens."
        )
    if result["uninspected_formula_records"]:
        result["limitations"].append(
            f"{result['uninspected_formula_records']} formula record(s) were outside configured extraction bounds."
        )
    return result


def extract_xls_text(file_path: str, details: dict | None = None) -> str:
    """Read bounded BIFF workbook values and static relationships without executing content."""
    if xlrd is None:
        if details is not None:
            details.update({
                "status": "unsupported",
                "parser": "xlrd",
                "limitation": "Legacy XLS cell extraction requires xlrd>=2.0.1,<3 in the active backend environment.",
            })
        return "Legacy XLS extraction unavailable: the xlrd parser is not installed in the active backend environment."

    workbook = None
    try:
        if os.path.getsize(file_path) == 0:
            raise ValueError("The legacy XLS file is empty.")
        if os.path.getsize(file_path) > 20 * 1024 * 1024:
            raise ValueError("Legacy XLS exceeds the safe 20 MiB cell-extraction limit.")

        workbook = xlrd.open_workbook(file_path, on_demand=True)
        sheets = workbook.sheets()
        if not sheets:
            raise ValueError("The legacy XLS workbook contains no worksheets.")
        biff_version = int(getattr(workbook, "biff_version", 0) or 0)

        extracted = []
        sheet_details = []
        remaining_cells = 300_000
        populated_cells = 0
        formula_cells = 0
        formulas_extracted = 0
        hyperlink_count = 0
        hyperlinks_extracted = 0
        all_hyperlink_targets = []
        hyperlink_relationships_seen = 0
        notes_extracted = 0
        note_records_seen = 0
        notes_truncated = False
        formula_scans_complete = True
        hyperlink_scan_complete = True
        comment_scan_complete = True
        formula_text_chars = 0
        hyperlink_text_chars = 0
        note_text_chars = 0
        workbook_limitations = []
        for sheet_index, sheet in enumerate(sheets[:100]):
            check_file_processing_deadline()
            visibility = "visible"
            visibility_values = getattr(workbook, "sheet_visibility", None)
            if visibility_values and sheet_index < len(visibility_values) and visibility_values[sheet_index] != 0:
                visibility = "hidden"
            extracted.append(f"[SHEET: {sheet.name} ({visibility})]")
            rows_inspected = 0
            cells_inspected = 0
            sheet_formulas = _extract_xls_formula_expressions(
                workbook,
                sheet_index,
                formula_records_previously_seen=formula_cells,
                max_text_chars=max(0, _MAX_XLS_FORMULA_TEXT_CHARS - formula_text_chars),
            )
            formula_scans_complete = formula_scans_complete and sheet_formulas["complete"]
            formula_cells += sheet_formulas["formula_records"]
            formulas_extracted += sheet_formulas["expressions_extracted"]
            formula_text_chars += sum(
                len(expression) for expression in sheet_formulas["expressions"].values()
            )
            for limitation in sheet_formulas["limitations"]:
                if limitation not in workbook_limitations:
                    workbook_limitations.append(limitation)

            for row_index in range(min(sheet.nrows, 5000)):
                check_file_processing_deadline()
                if remaining_cells <= 0:
                    extracted.append("[Workbook extraction truncated at the safe cell limit.]")
                    break
                end_column = min(sheet.ncols, 256, remaining_cells)
                row_values = []
                for column_index in range(end_column):
                    cell = sheet.cell(row_index, column_index)
                    cells_inspected += 1
                    address = f"{_spreadsheet_column_name(column_index)}{row_index + 1}"
                    if cell.ctype not in {xlrd.XL_CELL_EMPTY, xlrd.XL_CELL_BLANK}:
                        value = sheet.cell_value(row_index, column_index)
                        if cell.ctype == xlrd.XL_CELL_DATE:
                            try:
                                value = xlrd.xldate.xldate_as_datetime(value, workbook.datemode).isoformat()
                            except (ValueError, OverflowError):
                                value = str(value)
                        elif cell.ctype == xlrd.XL_CELL_ERROR:
                            value = f"Excel error: {xlrd.biffh.error_text_from_code.get(cell.value, 'unknown error')}"
                        if value is not None and value != "":
                            row_values.append(f"[SHEET: {sheet.name} CELL {address}] {value}")
                            populated_cells += 1
                remaining_cells -= end_column
                rows_inspected += 1
                if row_values:
                    extracted.append(" | ".join(row_values))

            for (row_index, column_index), expression in sheet_formulas["expressions"].items():
                address = f"{_spreadsheet_column_name(column_index)}{row_index + 1}"
                extracted.append(
                    f"[SHEET: {sheet.name} CELL {address} FORMULA] = {expression}"
                )

            formula_cells_for_sheet = sheet_formulas["formula_records"]
            sheet_hyperlinks = []
            raw_hyperlinks = getattr(sheet, "hyperlink_list", None)
            hyperlinks_supported = biff_version >= 80 and raw_hyperlinks is not None
            if biff_version < 80:
                hyperlink_scan_complete = False
                workbook_limitations.append(
                    "Legacy hyperlink relationships require BIFF8 and could not be validated for this workbook version."
                )
            if raw_hyperlinks is None:
                hyperlink_scan_complete = False
                workbook_limitations.append(
                    "The parser did not expose the worksheet hyperlink relationship list."
                )
                raw_hyperlinks = []
            hyperlink_count += len(raw_hyperlinks)
            for hyperlink in raw_hyperlinks:
                check_file_processing_deadline()
                if hyperlink_relationships_seen >= _MAX_XLS_HYPERLINKS:
                    hyperlink_scan_complete = False
                    continue
                hyperlink_relationships_seen += 1
                try:
                    first_row = int(hyperlink.frowx)
                    last_row = int(hyperlink.lrowx)
                    first_column = int(hyperlink.fcolx)
                    last_column = int(hyperlink.lcolx)
                    if min(first_row, last_row, first_column, last_column) < 0:
                        raise ValueError("negative hyperlink cell range")
                    if last_row < first_row or last_column < first_column:
                        raise ValueError("invalid hyperlink cell range")
                    first_address = (
                        f"{_spreadsheet_column_name(first_column)}{first_row + 1}"
                    )
                    last_address = (
                        f"{_spreadsheet_column_name(last_column)}{last_row + 1}"
                    )
                    address = (
                        first_address
                        if first_address == last_address
                        else f"{first_address}:{last_address}"
                    )
                    target = getattr(hyperlink, "url_or_path", None)
                    if isinstance(target, bytes):
                        target = target.decode("utf-8", errors="replace")
                        hyperlink_scan_complete = False
                        workbook_limitations.append(
                            "A legacy hyperlink target used bytes with an unknown original encoding."
                        )
                    target = str(target or "").strip()
                    textmark = str(getattr(hyperlink, "textmark", None) or "").strip()
                    if textmark:
                        target = f"{target}#{textmark}" if target else f"#{textmark}"
                    link_type = str(getattr(hyperlink, "type", None) or "unknown")
                    description = str(getattr(hyperlink, "desc", None) or "").strip()
                    if not target:
                        hyperlink_scan_complete = False
                        workbook_limitations.append(
                            "A legacy hyperlink relationship had no readable destination."
                        )
                    remaining_link_chars = (
                        _MAX_XLS_HYPERLINK_TEXT_CHARS - hyperlink_text_chars
                    )
                    if remaining_link_chars <= 0:
                        hyperlink_scan_complete = False
                        workbook_limitations.append(
                            "Legacy hyperlink text exceeded the configured 100,000-character limit."
                        )
                        continue
                    if len(target) + len(description) > remaining_link_chars:
                        hyperlink_scan_complete = False
                        workbook_limitations.append(
                            "Legacy hyperlink text exceeded the configured 100,000-character limit."
                        )
                        if len(target) > remaining_link_chars:
                            target = target[:remaining_link_chars]
                            description = ""
                        else:
                            description = description[:remaining_link_chars - len(target)]
                    hyperlink_text_chars += len(target) + (len(description) if description else 0)
                    label = f"[SHEET: {sheet.name} CELL {address} HYPERLINK ({link_type})] {target}"
                    if description and description != target:
                        label += f" [description: {description}]"
                    extracted.append(label)
                    sheet_hyperlinks.append(target)
                    all_hyperlink_targets.append(target)
                    hyperlinks_extracted += 1
                except (AttributeError, TypeError, ValueError, OverflowError):
                    hyperlink_scan_complete = False
                    workbook_limitations.append(
                        "A legacy hyperlink relationship could not be mapped to a validated cell range."
                    )

            note_map = getattr(sheet, "cell_note_map", None)
            notes_supported = note_map is not None
            if note_map is None:
                comment_scan_complete = False
                workbook_limitations.append(
                    "The parser did not expose the worksheet comment/note map."
                )
                note_map = {}
            if note_records_seen + len(note_map) > _MAX_XLS_NOTES:
                comment_scan_complete = False
                workbook_limitations.append(
                    f"Workbook notes exceeded the configured {_MAX_XLS_NOTES:,} note limit."
                )
            sheet_notes_extracted = 0
            for (row_index, column_index), note in note_map.items():
                check_file_processing_deadline()
                if note_records_seen >= _MAX_XLS_NOTES:
                    comment_scan_complete = False
                    break
                note_records_seen += 1
                text = str(getattr(note, "text", "") or "").strip()
                if not text:
                    continue
                if row_index < 0 or row_index >= 5000 or column_index < 0 or column_index >= 256:
                    comment_scan_complete = False
                    workbook_limitations.append(
                        "A worksheet note was outside the configured row or column bounds."
                    )
                    continue
                remaining_note_chars = _MAX_XLS_NOTE_TEXT_CHARS - note_text_chars
                if remaining_note_chars <= 0:
                    comment_scan_complete = False
                    notes_truncated = True
                    workbook_limitations.append(
                        f"Worksheet note text exceeded the configured {_MAX_XLS_NOTE_TEXT_CHARS:,}-character limit."
                    )
                    break
                if len(text) > remaining_note_chars:
                    text = text[:remaining_note_chars]
                    comment_scan_complete = False
                    notes_truncated = True
                    workbook_limitations.append(
                        f"Worksheet note text exceeded the configured {_MAX_XLS_NOTE_TEXT_CHARS:,}-character limit."
                    )
                address = f"{_spreadsheet_column_name(column_index)}{row_index + 1}"
                author = str(getattr(note, "author", "") or "").strip()
                author_label = f" by {author}" if author else ""
                extracted.append(
                    f"[SHEET: {sheet.name} CELL {address} NOTE{author_label}] {text}"
                )
                note_text_chars += len(text)
                notes_extracted += 1
                sheet_notes_extracted += 1

            sheet_details.append({
                "name": sheet.name,
                "visibility": visibility,
                "rows_discovered": sheet.nrows,
                "columns_discovered": sheet.ncols,
                "rows_inspected": rows_inspected,
                "cells_inspected": cells_inspected,
                "formula_cells": formula_cells_for_sheet,
                "formula_expressions_extracted": sheet_formulas["expressions_extracted"],
                "unresolved_formula_records": sheet_formulas["unresolved_formula_records"],
                "formula_support": (
                    "bounded_text_decompilation_without_evaluation"
                    if biff_version >= 50
                    else "unavailable_for_biff_version"
                ),
                "hyperlinks": list(dict.fromkeys(sheet_hyperlinks)),
                "hyperlinks_supported": hyperlinks_supported,
                "hyperlinks_extracted": len(sheet_hyperlinks),
                "notes_supported": notes_supported,
                "notes_extracted": sheet_notes_extracted,
            })

        truncated = len(sheets) > 100 or remaining_cells <= 0 or any(
            sheet.nrows > 5000 or sheet.ncols > 256 for sheet in sheets[:100]
        )
        if len(sheets) > 100:
            extracted.append("[Workbook extraction truncated at the safe sheet limit.]")
        assembled_text = "\n".join(extracted)
        if len(assembled_text) > MAX_EXTRACTED_TEXT_CHARS:
            truncated = True
            workbook_limitations.append(
                "Extracted workbook text reached the configured safe character limit; omitted content was not inspected."
            )
        has_other_extracted_content = formulas_extracted or hyperlinks_extracted or notes_extracted
        if not populated_cells and not has_other_extracted_content:
            raise ValueError("The legacy XLS workbook has no readable cell values.")

        if not formula_scans_complete:
            workbook_limitations.append(
                "One or more worksheet formula streams were incomplete or contained expressions outside configured bounds."
            )
        if not hyperlink_scan_complete:
            workbook_limitations.append(
                "One or more legacy hyperlink relationships could not be fully inspected."
            )
        if not comment_scan_complete:
            workbook_limitations.append(
                "One or more legacy worksheet comments/notes could not be fully inspected."
            )
        if truncated:
            workbook_limitations.append(
                "Legacy XLS cell extraction reached a configured worksheet, row, column, or cell limit."
            )
        workbook_limitations = list(dict.fromkeys(workbook_limitations))
        extraction_complete = not (
            truncated
            or not formula_scans_complete
            or not hyperlink_scan_complete
            or not comment_scan_complete
            or notes_truncated
        )

        if details is not None:
            details.update({
                "status": "extracted" if extraction_complete else "partial",
                "parser": f"xlrd {getattr(xlrd, '__version__', 'unknown')} (BIFF .xls)",
                "biff_version": biff_version,
                "sheets_discovered": len(sheets),
                "sheets_inspected": len(sheet_details),
                "sheets": sheet_details,
                "cells_inspected": sum(sheet["cells_inspected"] for sheet in sheet_details),
                "populated_cells_extracted": populated_cells,
                "formula_cells": formula_cells,
                "formula_expressions_extracted": formulas_extracted,
                "formula_expression_mode": "text_only_not_evaluated",
                "hyperlink_count": hyperlink_count,
                "hyperlinks_extracted": hyperlinks_extracted,
                "hyperlinks": list(dict.fromkeys(all_hyperlink_targets)),
                "notes_extracted": notes_extracted,
                "metadata": {
                    "author": str(getattr(workbook, "user_name", "") or ""),
                    "codepage": getattr(workbook, "encoding", None),
                    "date_mode": getattr(workbook, "datemode", None),
                },
                "extraction_limits": {
                    "file_bytes": 20 * 1024 * 1024,
                    "sheets": 100,
                    "rows_per_sheet": 5000,
                    "columns_per_sheet": 256,
                    "cells_per_workbook": 300_000,
                    "formula_records_per_workbook": _MAX_XLS_FORMULA_RECORDS,
                    "formula_text_characters_per_workbook": _MAX_XLS_FORMULA_TEXT_CHARS,
                    "hyperlinks_per_workbook": _MAX_XLS_HYPERLINKS,
                    "hyperlink_text_characters_per_workbook": _MAX_XLS_HYPERLINK_TEXT_CHARS,
                    "notes_per_workbook": _MAX_XLS_NOTES,
                    "note_text_characters_per_workbook": _MAX_XLS_NOTE_TEXT_CHARS,
                },
                "limitations": workbook_limitations,
                "analysis_coverage_complete": extraction_complete,
                "text_extraction_complete": extraction_complete,
            })
            if not extraction_complete:
                details["limitation"] = " ".join(workbook_limitations)
        return _bounded_extracted_text(assembled_text)

    except Exception as error:
        error_text = f"{type(error).__name__}: {error}"
        encrypted = any(word in str(error).casefold() for word in ("encrypt", "password", "protect"))
        status = "encrypted" if encrypted else "failed"
        if details is not None:
            details.update({
                "status": status,
                "parser": "xlrd (BIFF .xls)",
                "encrypted": encrypted,
                "error": error_text,
                "limitation": (
                    "Password-protected XLS files are not supported by xlrd; the workbook content was not extracted."
                    if encrypted else
                    "The legacy XLS workbook could not be parsed; any bounded OLE strings are fallback evidence only."
                ),
            })
        return f"Legacy XLS extraction {'unavailable for encrypted content' if encrypted else 'failed'}: {error_text}"
    finally:
        if workbook is not None:
            workbook.release_resources()


def extract_pptx_text(file_path: str, details: dict | None = None) -> str:
    try:
        if Presentation is None:
            if details is not None:
                details.update({"status": "unsupported", "parser": "python-pptx", "limitation": "The python-pptx parser is not installed."})
            return "PowerPoint extraction skipped: the python-pptx parser is unavailable."
        limits = inspect_zip_package_limits(file_path)
        if not limits["safe_for_content_extraction"]:
            return "PowerPoint extraction skipped: package safety limits were reached."
        encryption_info = detect_office_encryption_container(file_path)
        if encryption_info.get("is_encrypted_office"):
            return (
                "PowerPoint content extraction unavailable: "
                "the presentation is an encrypted/protected Office file."
            )

        presentation = Presentation(file_path)

        extracted = []
        slide_details = []
        image_count = 0
        unsupported_objects = 0
        hyperlinks = []
        paragraphs_extracted = 0

        slides = list(presentation.slides)
        for slide_number, slide in enumerate(slides[:500], start=1):
            check_file_processing_deadline()
            extracted.append(
                f"[SLIDE {slide_number}]"
            )

            shapes = list(slide.shapes)
            for shape_index, shape in enumerate(shapes[:200], start=1):
                check_file_processing_deadline()
                if hasattr(shape, "text"):
                    text = shape.text.strip()

                    if text:
                        extracted.append(f"[SLIDE {slide_number} SHAPE {shape_index}] {text}")
                        paragraphs_extracted += len([line for line in text.splitlines() if line.strip()])
                for paragraph in getattr(getattr(shape, "text_frame", None), "paragraphs", []):
                    for run in getattr(paragraph, "runs", []):
                        try:
                            target = run.hyperlink.address
                        except Exception:
                            target = None
                        if target and target not in hyperlinks:
                            hyperlinks.append(str(target))
                            extracted.append(f"[SLIDE {slide_number} SHAPE {shape_index} HYPERLINK] {target}")
                try:
                    target = shape.click_action.hyperlink.address
                except Exception:
                    target = None
                if target and target not in hyperlinks:
                    hyperlinks.append(str(target))
                    extracted.append(f"[SLIDE {slide_number} SHAPE {shape_index} HYPERLINK] {target}")

                if int(getattr(shape, "shape_type", -1)) == 13:  # picture
                    image_count += 1
                    try:
                        from PIL import Image
                        from ai_engine.ocr_processor import extract_image_text_from_image

                        with Image.open(io.BytesIO(shape.image.blob)) as image:
                            image_text = extract_image_text_from_image(image.copy())
                        if image_text:
                            extracted.append(
                                f"[SLIDE {slide_number} IMAGE OCR: {shape.name}]\n{image_text}"
                            )
                        if image_text.startswith(("[OCR skipped:", "[OCR unavailable:", "[OCR incomplete:")):
                            unsupported_objects += 1
                    except Exception:
                        extracted.append(
                            f"[SLIDE {slide_number} IMAGE OCR unavailable: {shape.name}]"
                        )
                        unsupported_objects += 1
                elif "EMBEDDED_OLE_OBJECT" in str(getattr(shape, "shape_type", "")):
                    unsupported_objects += 1

            if len(shapes) > 200:
                extracted.append(
                    f"[Slide {slide_number} extraction truncated at the safe 200-shape limit.]"
                )
                unsupported_objects += len(shapes) - 200

            # python-pptx exposes the speaker-notes text frame without running
            # PowerPoint or executing any active content.
            try:
                notes_text = slide.notes_slide.notes_text_frame.text.strip()
            except Exception:
                notes_text = ""
                unsupported_objects += 1
            if notes_text and notes_text != f"Slide {slide_number}":
                extracted.append(f"[SLIDE {slide_number} SPEAKER NOTES]\n{notes_text}")
                paragraphs_extracted += len([line for line in notes_text.splitlines() if line.strip()])
            slide_details.append({
                "slide": slide_number,
                "shapes_discovered": len(shapes),
                "shapes_inspected": min(len(shapes), 200),
                "speaker_notes_extracted": bool(notes_text),
            })

        if len(slides) > 500:
            extracted.append("[Presentation extraction truncated at the safe slide limit.]")
        if details is not None:
            properties = presentation.core_properties
            details.update({
                "status": "partial" if unsupported_objects else "extracted" if paragraphs_extracted else "partial",
                "parser": "python-pptx",
                "slides_discovered": len(slides),
                "slides_inspected": min(len(slides), 500),
                "slides": slide_details,
                "paragraphs_extracted": paragraphs_extracted,
                "embedded_images_discovered": image_count,
                "uninspected_embedded_objects": unsupported_objects,
                "external_hyperlinks": hyperlinks,
                "hyperlink_count": len(hyperlinks),
                "metadata": {
                    key: str(getattr(properties, key, "") or "")
                    for key in ("title", "subject", "author", "keywords", "comments", "last_modified_by")
                    if getattr(properties, key, None)
                },
                "limitation": (
                    f"{unsupported_objects} slide image or embedded object item(s) were not fully inspected."
                    if unsupported_objects else
                    "No readable slide or notes text was extracted; visual slide content is not cleared."
                    if not paragraphs_extracted else None
                ),
            })
        return _bounded_extracted_text("\n".join(extracted))

    except Exception as error:
        if details is not None:
            details.update({"status": "failed", "parser": "python-pptx", "error": f"{type(error).__name__}: {error}"})
        return f"PowerPoint extraction failed: {error}"


_PPT_RECORD_DOCUMENT = 0x03E8
_PPT_RECORD_SLIDE = 0x03EE
_PPT_RECORD_NOTES = 0x03F0
_PPT_RECORD_TEXT_CHARS = 0x0FA0
_PPT_RECORD_TEXT_BYTES = 0x0FA8
_PPT_RECORD_CSTRING = 0x0FBA
_PPT_RECORD_EXTERNAL_HYPERLINK = 0x0FD7
_PPT_RECORD_EXTERNAL_HYPERLINK_ATOM = 0x0FD3
_PPT_RECORD_INTERACTIVE_INFO = 0x0FF2
_PPT_RECORD_INTERACTIVE_INFO_ATOM = 0x0FF3
_PPT_RECORD_CURRENT_USER = 0x0FF6
_PPT_RECORD_USER_EDIT = 0x0FF5
_PPT_RECORD_PERSIST_DIRECTORY = 0x1772
_PPT_RECORD_SLIDE_LIST_WITH_TEXT = 0x0FF0
_PPT_RECORD_SLIDE_PERSIST = 0x03F3
_PPT_RECORD_NOTES_ATOM = 0x03F1
_PPT_RECORD_OFFICEART_SHAPE_CONTAINER = 0xF004
_PPT_RECORD_OFFICEART_SHAPE = 0xF00A
_PPT_RECORD_OFFICEART_BLIP_STORE_ENTRY = 0xF007
_PPT_RECORD_OLE_OBJECT = 0x0FC3
_PPT_RECORD_OLE_OBJECT_STORAGE = 0x1011
_PPT_RECORD_CONTROL = 0x0FEE
_PPT_RECORD_CONTROL_STORAGE = 0x0FFB
_MAX_PPT_RECORDS = 100_000
_MAX_PPT_STREAM_BYTES = 32 * 1024 * 1024
_MAX_PPT_EDIT_CHAIN = 256
_MAX_PPT_IMAGES = 100
_MAX_PPT_IMAGE_BYTES = 16 * 1024 * 1024


def _parse_legacy_ppt_records(data: bytes, base_offset: int = 0) -> list[dict]:
    """Parse bounded MS-PPT RecordHeader trees, rejecting malformed lengths/depth."""
    total_records = 0

    def parse_range(start: int, end: int, depth: int) -> list[dict]:
        nonlocal total_records
        if depth > 32:
            raise ValueError("PowerPoint record nesting exceeds the safe depth limit.")
        records = []
        cursor = start
        while cursor < end:
            check_file_processing_deadline()
            remaining = end - cursor
            if remaining < 8:
                if any(data[cursor:end]):
                    raise ValueError("PowerPoint record stream ends with an incomplete RecordHeader.")
                break
            version_instance, record_type, record_length = struct.unpack_from("<HHI", data, cursor)
            if version_instance == 0 and record_type == 0 and record_length == 0:
                if any(data[cursor:end]):
                    raise ValueError("PowerPoint record stream contains non-zero bytes after its padding.")
                break
            record_start = cursor + 8
            record_end = record_start + record_length
            if record_end > end:
                raise ValueError(
                    f"PowerPoint record 0x{record_type:04x} declares {record_length} bytes beyond its container."
                )
            total_records += 1
            if total_records > _MAX_PPT_RECORDS:
                raise ValueError("PowerPoint record count exceeds the configured safe limit.")
            version = version_instance & 0x000F
            node = {
                "type": record_type,
                "version": version,
                "instance": version_instance >> 4,
                "payload": data[record_start:record_end],
                "offset": base_offset + cursor,
                "children": [],
            }
            if version == 0x000F:
                node["children"] = parse_range(
                    record_start, record_end, depth + 1
                )
            records.append(node)
            cursor = record_end
        return records

    return parse_range(0, len(data), 0)


def _count_ppt_records(records: list[dict]) -> int:
    return sum(1 + _count_ppt_records(record.get("children", [])) for record in records)


def _iter_ppt_records(records: list[dict]):
    for record in records:
        yield record
        yield from _iter_ppt_records(record.get("children", []))


def _ppt_records_by_offset(records: list[dict]) -> dict[int, dict]:
    return {int(record["offset"]): record for record in records}


def _ppt_parse_persist_directory(record: dict) -> dict[int, int]:
    payload = record.get("payload", b"")
    directory = {}
    cursor = 0
    while cursor < len(payload):
        if cursor + 4 > len(payload):
            raise ValueError("PersistDirectoryAtom ends with an incomplete entry header.")
        entry = struct.unpack_from("<I", payload, cursor)[0]
        cursor += 4
        persist_id = entry & 0x000FFFFF
        persist_count = entry >> 20
        if persist_id == 0 or persist_count == 0:
            raise ValueError("PersistDirectoryAtom contains an invalid persist ID range.")
        range_bytes = persist_count * 4
        if range_bytes > len(payload) - cursor:
            raise ValueError("PersistDirectoryAtom declares offsets beyond its record length.")
        for index in range(persist_count):
            offset = struct.unpack_from("<I", payload, cursor + index * 4)[0]
            current_id = persist_id + index
            if current_id in directory:
                raise ValueError("PersistDirectoryAtom contains duplicate persist IDs.")
            directory[current_id] = offset
        cursor += range_bytes
    return directory


def _ppt_read_current_edit(ole, document_records: list[dict]) -> tuple[dict, dict[int, int]]:
    if not ole.exists("Current User"):
        raise ValueError("The OLE container has no required 'Current User' stream.")
    size = ole.get_size("Current User")
    if size < 28 or size > 4096:
        raise ValueError(f"Current User stream size is unsupported ({size} bytes).")
    data = ole.openstream("Current User").read(size)
    if len(data) != size:
        raise ValueError("Current User stream was not read completely.")
    current_records = _parse_legacy_ppt_records(data)
    current_atoms = [
        record for record in current_records
        if record["type"] == _PPT_RECORD_CURRENT_USER
    ]
    if len(current_atoms) != 1 or len(current_atoms[0]["payload"]) < 20:
        raise ValueError("Current User stream does not contain one complete CurrentUserAtom.")
    current_user_payload = current_atoms[0]["payload"]
    if struct.unpack_from("<I", current_user_payload, 0)[0] != 20:
        raise ValueError("CurrentUserAtom has an unsupported fixed-field size.")
    current_edit_offset = struct.unpack_from("<I", current_user_payload, 8)[0]

    records_by_offset = _ppt_records_by_offset(document_records)
    edits = []
    seen_offsets = set()
    offset = current_edit_offset
    while offset:
        check_file_processing_deadline()
        if offset in seen_offsets or len(edits) >= _MAX_PPT_EDIT_CHAIN:
            raise ValueError("PowerPoint user-edit history is cyclic or exceeds its safe limit.")
        seen_offsets.add(offset)
        edit = records_by_offset.get(offset)
        if edit is None or edit["type"] != _PPT_RECORD_USER_EDIT or len(edit["payload"]) < 28:
            raise ValueError("CurrentUserAtom points to an invalid UserEditAtom offset.")
        payload = edit["payload"]
        persist_offset = struct.unpack_from("<I", payload, 12)[0]
        persist_record = records_by_offset.get(persist_offset)
        if persist_record is None or persist_record["type"] != _PPT_RECORD_PERSIST_DIRECTORY:
            raise ValueError("UserEditAtom points to an invalid PersistDirectoryAtom offset.")
        edits.append((edit, _ppt_parse_persist_directory(persist_record)))
        offset = struct.unpack_from("<I", payload, 8)[0]

    if not edits:
        raise ValueError("CurrentUserAtom does not point to a live UserEditAtom.")
    persist_directory = {}
    for _, entries in reversed(edits):
        persist_directory.update(entries)
    current_edit = edits[0][0]
    document_persist_id = struct.unpack_from("<I", current_edit["payload"], 16)[0]
    document_offset = persist_directory.get(document_persist_id)
    document = records_by_offset.get(document_offset)
    if document is None or document["type"] != _PPT_RECORD_DOCUMENT:
        raise ValueError("The live persist directory does not resolve to a DocumentContainer.")
    return document, persist_directory


def _ppt_resolve_live_lists(document: dict, persist_directory: dict[int, int], records: list[dict]):
    records_by_offset = _ppt_records_by_offset(records)
    child_lists = [
        record for record in document.get("children", [])
        if record["type"] == _PPT_RECORD_SLIDE_LIST_WITH_TEXT
    ]
    # MS-PPT assigns instance 0 to presentation slides, 1 to masters, and 2
    # to notes. MasterListWithTextContainer is not the slide list.
    slide_list = next((record for record in child_lists if record["instance"] == 0), None)
    notes_list = next((record for record in child_lists if record["instance"] == 2), None)
    if slide_list is None:
        raise ValueError("The live DocumentContainer has no SlideListWithTextContainer.")

    def resolve(container: dict | None, expected_type: int, list_name: str) -> list[dict]:
        if container is None:
            return []
        resolved = []
        for entry in container.get("children", []):
            if entry["type"] != _PPT_RECORD_SLIDE_PERSIST:
                continue
            payload = entry.get("payload", b"")
            if len(payload) < 20:
                raise ValueError(f"{list_name} contains an incomplete persist reference.")
            persist_id = struct.unpack_from("<I", payload, 0)[0]
            offset = persist_directory.get(persist_id)
            target = records_by_offset.get(offset)
            if target is None or target["type"] != expected_type:
                raise ValueError(f"{list_name} contains a dangling persist reference.")
            resolved.append((entry, target))
        return resolved

    slides = resolve(slide_list, _PPT_RECORD_SLIDE, "SlideListWithTextContainer")
    notes = resolve(notes_list, _PPT_RECORD_NOTES, "NotesListWithTextContainer")
    if not slides:
        raise ValueError("The live presentation contains no resolved SlideContainer records.")
    return slides, notes


def _ppt_extract_raster_images(pictures_data: bytes) -> tuple[list[tuple[str, bytes]], list[str]]:
    images = []
    limitations = []
    supported = ((b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpeg"))
    position = 0
    while position < len(pictures_data):
        matches = [
            (pictures_data.find(signature, position), kind, signature)
            for signature, kind in supported
        ]
        matches = [match for match in matches if match[0] >= 0]
        if not matches:
            break
        start, image_type, signature = min(matches, key=lambda item: item[0])
        if len(images) >= _MAX_PPT_IMAGES:
            limitations.append(
                f"The Pictures stream contains more than {_MAX_PPT_IMAGES} raster images."
            )
            break
        if image_type == "png":
            cursor = start + len(signature)
            found_end = False
            while cursor + 12 <= len(pictures_data):
                chunk_length = struct.unpack_from(">I", pictures_data, cursor)[0]
                chunk_type = pictures_data[cursor + 4:cursor + 8]
                chunk_end = cursor + 12 + chunk_length
                if chunk_end > len(pictures_data) or chunk_length > _MAX_PPT_IMAGE_BYTES:
                    break
                cursor = chunk_end
                if cursor - start > _MAX_PPT_IMAGE_BYTES:
                    break
                if chunk_type == b"IEND":
                    found_end = True
                    break
            if not found_end:
                limitations.append("A PNG blip in the Pictures stream is truncated or malformed.")
                position = start + len(signature)
                continue
            end = cursor
        else:
            terminator = pictures_data.find(b"\xff\xd9", start + len(signature))
            if terminator < 0 or terminator + 2 - start > _MAX_PPT_IMAGE_BYTES:
                limitations.append("A JPEG blip in the Pictures stream is truncated or exceeds its size limit.")
                position = start + len(signature)
                continue
            end = terminator + 2
        images.append((image_type, pictures_data[start:end]))
        position = end
    return images, limitations


def _ppt_record_text(node: dict) -> str:
    payload = node.get("payload", b"")
    if node.get("type") == _PPT_RECORD_TEXT_CHARS:
        if len(payload) % 2:
            raise ValueError("PowerPoint TextCharsAtom has an odd byte length.")
        value = payload.decode("utf-16le", errors="replace")
    elif node.get("type") == _PPT_RECORD_TEXT_BYTES:
        # MS-PPT TextBytesAtom carries the low byte of each UTF-16 character.
        value = payload.decode("cp1252", errors="replace")
    elif node.get("type") == _PPT_RECORD_CSTRING:
        if len(payload) % 2:
            value = payload.decode("cp1252", errors="replace")
        else:
            value = payload.decode("utf-16le", errors="replace")
    else:
        return ""
    value = value.replace("\x00", "").replace("\r", "\n")
    return "\n".join(part.strip() for part in value.splitlines() if part.strip())


def extract_legacy_ppt_text(file_path: str, details: dict | None = None) -> str:
    """Extract MS-PPT slide/notes text and hyperlink targets without opening PowerPoint."""
    if olefile is None:
        limitation = "Legacy PPT parsing requires the olefile package in the active backend environment."
        if details is not None:
            details.update({"status": "unsupported", "parser": "olefile + bounded MS-PPT record parser", "limitation": limitation})
        return ""

    if os.path.getsize(file_path) > _MAX_PPT_STREAM_BYTES:
        limitation = f"The legacy PowerPoint file is limited to {_MAX_PPT_STREAM_BYTES // (1024 * 1024)} MiB."
        if details is not None:
            details.update({"status": "partial", "parser": "olefile + bounded MS-PPT record parser", "limitation": limitation})
        return ""

    encryption = detect_office_encryption_container(file_path)
    if encryption.get("is_encrypted_office"):
        limitation = "The legacy PowerPoint file is password-encrypted; its presentation stream was not decrypted."
        if details is not None:
            details.update({"status": "encrypted", "parser": "olefile + bounded MS-PPT record parser", "encrypted": True, "limitation": limitation})
        return ""

    failure_phase = "opening the OLE compound file"
    try:
        ole = olefile.OleFileIO(file_path)
        try:
            failure_phase = "validating the PowerPoint OLE streams"
            if not ole.exists("PowerPoint Document"):
                raise ValueError("The OLE container has no required 'PowerPoint Document' stream.")
            stream_size = ole.get_size("PowerPoint Document")
            if stream_size <= 0 or stream_size > _MAX_PPT_STREAM_BYTES:
                raise ValueError(f"PowerPoint Document stream size is unsupported ({stream_size} bytes).")
            stream = ole.openstream("PowerPoint Document").read(stream_size)
            if len(stream) != stream_size:
                raise ValueError("PowerPoint Document stream was not read completely.")
            failure_phase = "parsing the PowerPoint Document record stream"
            records = _parse_legacy_ppt_records(stream)
            failure_phase = "resolving the Current User edit and live persist directory"
            document, persist_directory = _ppt_read_current_edit(ole, records)
            failure_phase = "resolving slide, master, and notes lists"
            slides, notes = _ppt_resolve_live_lists(document, persist_directory, records)
            live_objects = [
                _ppt_records_by_offset(records).get(offset)
                for offset in sorted(set(persist_directory.values()))
            ]
            live_objects = [record for record in live_objects if record is not None]

            metadata = {}
            if hasattr(ole, "get_metadata"):
                properties = ole.get_metadata()
                for key in ("title", "subject", "author", "keywords", "comments", "last_saved_by", "create_time", "last_saved_time"):
                    value = getattr(properties, key, None) if properties else None
                    if value:
                        metadata[key] = str(value)

            failure_phase = "extracting slide, note, hyperlink, and embedded image content"
            sections = []
            slide_details = []
            hyperlinks = []
            hyperlink_targets = {}
            uninspected = []
            live_roots_by_offset = {
                record["offset"]: record
                for record in [document] + live_objects
            }
            live_roots = list(live_roots_by_offset.values())
            live_tree_records = [
                record for root in live_roots for record in _iter_ppt_records([root])
            ]

            def add_uninspected(component: str, reason: str, item: str | None = None) -> None:
                entry = {"component": component, "reason": reason}
                if item:
                    entry["item"] = item
                if entry not in uninspected:
                    uninspected.append(entry)

            # External hyperlinks live in the document's ExObjList. Their ID is
            # joined later to each shape's InteractiveInfoAtom.
            for node in live_tree_records:
                if node.get("type") != _PPT_RECORD_EXTERNAL_HYPERLINK:
                    continue
                atoms = [
                    child for child in _iter_ppt_records([node])
                    if child.get("type") == _PPT_RECORD_EXTERNAL_HYPERLINK_ATOM
                ]
                atom_payload = atoms[0].get("payload", b"") if atoms else b""
                if len(atom_payload) < 4:
                    add_uninspected("hyperlink", "The external hyperlink has no readable ID.")
                    continue
                hyperlink_id = struct.unpack_from("<I", atom_payload, 0)[0]
                strings = [
                    _ppt_record_text(child)
                    for child in _iter_ppt_records([node])
                    if child.get("type") == _PPT_RECORD_CSTRING
                ]
                strings = [value for value in strings if value]
                candidates = []
                for value in strings:
                    candidates.extend(re.findall(
                        r"(?:https?|ftp|file)://[^\s\x00<>\"']+", value, re.IGNORECASE
                    ))
                target = next((value for value in candidates if value), None)
                if target:
                    target = target.rstrip(".,;:!?)]")
                    hyperlink_targets[hyperlink_id] = target
                    if target not in hyperlinks:
                        hyperlinks.append(target)
                elif strings:
                    hyperlink_targets[hyperlink_id] = strings[-1]
                    if strings[-1] not in hyperlinks:
                        hyperlinks.append(strings[-1])
                else:
                    add_uninspected("hyperlink", "The external target string could not be decoded.", str(hyperlink_id))

            slide_ids = {}
            for slide_number, (slide_entry, slide_record) in enumerate(slides[:500], start=1):
                slide_id = struct.unpack_from("<I", slide_entry["payload"], 12)[0]
                slide_ids[slide_id] = slide_number

            linked_shapes = []
            interactive_actions = []
            raw_urls = []

            def collect_content(root: dict, slide_number: int | None, kind: str) -> tuple[list[str], int]:
                text_parts = []
                shape_count = 0

                def visit(node: dict, shape_id: int | None = None) -> None:
                    nonlocal shape_count
                    record_type = node.get("type")
                    if record_type == _PPT_RECORD_OFFICEART_SHAPE_CONTAINER:
                        shape_count += 1
                        shape_atoms = [
                            child for child in node.get("children", [])
                            if child.get("type") == _PPT_RECORD_OFFICEART_SHAPE
                        ]
                        if shape_atoms and len(shape_atoms[0].get("payload", b"")) >= 4:
                            shape_id = struct.unpack_from("<I", shape_atoms[0]["payload"], 0)[0]
                        else:
                            shape_id = None
                    value = _ppt_record_text(node)
                    if record_type in {_PPT_RECORD_TEXT_CHARS, _PPT_RECORD_TEXT_BYTES} and value:
                        text_parts.append(value)
                    elif record_type == _PPT_RECORD_CSTRING and value:
                        for target in re.findall(
                            r"(?:https?|ftp|file)://[^\s\x00<>\"']+", value, re.IGNORECASE
                        ):
                            target = target.rstrip(".,;:!?)]")
                            raw_urls.append((slide_number, kind, target))
                            if target not in hyperlinks:
                                hyperlinks.append(target)
                    elif record_type == _PPT_RECORD_INTERACTIVE_INFO:
                        info_atoms = [
                            child for child in _iter_ppt_records([node])
                            if child.get("type") == _PPT_RECORD_INTERACTIVE_INFO_ATOM
                        ]
                        if info_atoms:
                            payload = info_atoms[0].get("payload", b"")
                            if len(payload) >= 9:
                                hyperlink_id = struct.unpack_from("<I", payload, 4)[0]
                                action = payload[8]
                                action_names = {
                                    0: "no action",
                                    1: "macro action",
                                    2: "run program action",
                                    3: "slide jump action",
                                    4: "hyperlink action",
                                    5: "OLE action",
                                    6: "media action",
                                    7: "custom show action",
                                }
                                action_name = action_names.get(action, f"unknown action 0x{action:02x}")
                                if action != 0:
                                    interactive_actions.append({
                                        "slide": slide_number,
                                        "shape_id": shape_id,
                                        "action": action,
                                        "action_name": action_name,
                                    })
                                if action in {1, 2, 5, 6} or action not in action_names:
                                    cstring_references = [
                                        _ppt_record_text(child)
                                        for child in _iter_ppt_records([node])
                                        if child.get("type") == _PPT_RECORD_CSTRING
                                    ]
                                    reference_text = "; ".join(
                                        value for value in cstring_references if value
                                    )
                                    location = (
                                        f"slide {slide_number}, shape {shape_id}"
                                        if slide_number is not None and shape_id is not None
                                        else f"slide {slide_number}"
                                        if slide_number is not None
                                        else "a presentation shape"
                                    )
                                    reason = (
                                        f"A {action_name} is present on {location}; the referenced action was not resolved or executed."
                                    )
                                    add_uninspected(
                                        "interactive_action",
                                        reason,
                                        reference_text[:240] if reference_text else None,
                                    )
                                    text_parts.append(
                                        f"[{location.upper()} INTERACTIVE ACTION] {action_name.title()} recorded; it was not executed."
                                        + (f" Reference: {reference_text}" if reference_text else "")
                                    )
                                target = hyperlink_targets.get(hyperlink_id)
                                if hyperlink_id and target:
                                    linked_shapes.append({
                                        "slide": slide_number,
                                        "shape_id": shape_id,
                                        "hyperlink_id": hyperlink_id,
                                        "target": target,
                                        "action": action,
                                    })
                                    if shape_id is None:
                                        add_uninspected(
                                            "hyperlink_shape_relationship",
                                            "The hyperlink target was resolved, but its containing shape ID was unavailable.",
                                            str(hyperlink_id),
                                        )
                                elif hyperlink_id:
                                    add_uninspected(
                                        "hyperlink_shape_relationship",
                                        "An interactive shape references an external hyperlink ID with no resolved target.",
                                        str(hyperlink_id),
                                    )
                    for child in node.get("children", []):
                        visit(child, shape_id)

                visit(root)
                return text_parts, shape_count

            notes_by_slide = {}
            notes_without_slide = []
            for _, notes_record in notes:
                notes_atoms = [
                    node for node in _iter_ppt_records([notes_record])
                    if node.get("type") == _PPT_RECORD_NOTES_ATOM
                ]
                if not notes_atoms or len(notes_atoms[0].get("payload", b"")) < 4:
                    add_uninspected("notes_relationship", "A notes slide has no readable NotesAtom.slideIdRef.")
                    notes_without_slide.append(notes_record)
                    continue
                slide_id = struct.unpack_from("<I", notes_atoms[0]["payload"], 0)[0]
                if slide_id not in slide_ids:
                    add_uninspected("notes_relationship", "A notes slide references no live presentation slide.", str(slide_id))
                    notes_without_slide.append(notes_record)
                    continue
                notes_by_slide[slide_id] = notes_record

            notes_text_found = False
            for slide_number, (slide_entry, slide_record) in enumerate(slides[:500], start=1):
                slide_text, shape_count = collect_content(slide_record, slide_number, "slide")
                slide_text = list(dict.fromkeys(slide_text))
                if slide_text:
                    sections.append(f"[SLIDE {slide_number}] " + " ".join(slide_text))
                slide_details.append({
                    "slide": slide_number,
                    "slide_id": struct.unpack_from("<I", slide_entry["payload"], 12)[0],
                    "shapes_discovered": shape_count,
                    "text_records": len(slide_text),
                    "text_extracted": bool(slide_text),
                })
                slide_id = slide_details[-1]["slide_id"]
                notes_record = notes_by_slide.get(slide_id)
                if notes_record is not None:
                    notes_text, _ = collect_content(notes_record, slide_number, "notes")
                    notes_text = list(dict.fromkeys(notes_text))
                    if notes_text:
                        sections.append(f"[SLIDE {slide_number} NOTES] " + " ".join(notes_text))
                        notes_text_found = True

            # Masters and other live document objects are also scanned for
            # text and links, while slide order comes from the persisted list.
            slide_offsets = {record["offset"] for _, record in slides + notes}
            master_roots = [
                record for record in live_objects
                if record["offset"] not in slide_offsets
                and record["type"] in {_PPT_RECORD_SLIDE, 0x03F8}
            ]
            for master_index, master in enumerate(master_roots[:100], start=1):
                master_text, _ = collect_content(master, None, "master")
                master_text = list(dict.fromkeys(master_text))
                if master_text:
                    sections.append(f"[PRESENTATION MASTER {master_index}] " + " ".join(master_text))
            if len(master_roots) > 100:
                add_uninspected("presentation_masters", "The live master count exceeds the 100-master inspection limit.")

            for slide_number, kind, target in raw_urls:
                if target not in [url for url in hyperlinks]:
                    hyperlinks.append(target)
                location = f"SLIDE {slide_number}" if kind == "slide" else f"SLIDE {slide_number} NOTES" if kind == "notes" else "PRESENTATION"
                sections.append(f"[{location} HYPERLINK] {target}")

            for relation in linked_shapes:
                location = (
                    f"SLIDE {relation['slide']} SHAPE {relation['shape_id']} HYPERLINK"
                    if relation["shape_id"] is not None
                    else f"SLIDE {relation['slide']} HYPERLINK"
                )
                link_line = f"[{location}] {relation['target']}"
                if link_line not in sections:
                    sections.append(link_line)

            for target in hyperlink_targets.values():
                link_line = f"[PRESENTATION HYPERLINK] {target}"
                if link_line not in sections:
                    sections.append(link_line)

            notes_records = [record for _, record in notes]

            for key, value in metadata.items():
                sections.append(f"[DOCUMENT METADATA: {key}] {value}")

            image_details = []
            image_text_found = False
            blip_types = [
                node.get("payload", b"")[0]
                for node in _iter_ppt_records(records)
                if node.get("type") == _PPT_RECORD_OFFICEART_BLIP_STORE_ENTRY
                and len(node.get("payload", b"")) >= 1
            ]
            supported_blip_types = {0x05, 0x06, 0x46, 0x47, 0x6E}
            unsupported_blips = [value for value in blip_types if value not in supported_blip_types]
            if unsupported_blips:
                add_uninspected(
                    "embedded_images",
                    "One or more embedded image types are not supported for safe decoding and OCR.",
                    ", ".join(f"blip type 0x{value:02x}" for value in sorted(set(unsupported_blips))[:20]),
                )
            image_sources = []
            pictures_size = ole.get_size("Pictures") if ole.exists("Pictures") else 0
            if pictures_size:
                if pictures_size > _MAX_PPT_STREAM_BYTES:
                    add_uninspected("embedded_images", "The Pictures stream exceeds the safe size limit.", "Pictures")
                else:
                    pictures_data = ole.openstream("Pictures").read(pictures_size)
                    if len(pictures_data) != pictures_size:
                        add_uninspected("embedded_images", "The Pictures stream was not read completely.", "Pictures")
                    else:
                        image_sources.append(("Pictures", pictures_data))
            for blip_index, node in enumerate(
                [item for item in _iter_ppt_records(live_roots) if item.get("type") == _PPT_RECORD_OFFICEART_BLIP_STORE_ENTRY],
                start=1,
            ):
                payload = node.get("payload", b"")
                if payload:
                    image_sources.append((f"PowerPoint Document blip entry {blip_index}", payload))

            image_blobs = []
            seen_image_hashes = set()
            for source_name, source_data in image_sources:
                source_images, image_limitations = _ppt_extract_raster_images(source_data)
                for limitation in image_limitations:
                    add_uninspected("embedded_images", limitation, source_name)
                for image_type, image_bytes in source_images:
                    image_hash = hashlib.sha256(image_bytes).digest()
                    if image_hash in seen_image_hashes:
                        continue
                    seen_image_hashes.add(image_hash)
                    image_blobs.append((image_type, image_bytes))
            if image_sources and not image_blobs:
                add_uninspected(
                    "embedded_images",
                    "Image data was present but no supported JPEG or PNG payload could be decoded.",
                    ", ".join(source_name for source_name, _ in image_sources[:10]),
                )
            for image_index, (image_type, image_bytes) in enumerate(image_blobs, start=1):
                check_file_processing_deadline()
                image_status = "inspected"
                ocr_text = ""
                try:
                    from PIL import Image
                    from ai_engine.ocr_processor import extract_image_text_from_image

                    with Image.open(io.BytesIO(image_bytes)) as image:
                        if image.width * image.height > 16_000_000:
                            raise ValueError("image exceeds the configured OCR pixel limit")
                        image_frames = int(getattr(image, "n_frames", 1) or 1)
                        image.verify()
                    with Image.open(io.BytesIO(image_bytes)) as image:
                        ocr_text = extract_image_text_from_image(image.copy())
                    if ocr_text.startswith(("[OCR skipped:", "[OCR unavailable:", "[OCR incomplete:")):
                        image_status = "partial"
                        add_uninspected("embedded_image_ocr", ocr_text, f"Presentation image {image_index}")
                    elif image_frames > 1:
                        image_status = "partial"
                        add_uninspected(
                            "embedded_image_ocr",
                            f"The image contains {image_frames} frames; only the first frame was OCR-inspected.",
                            f"Presentation image {image_index}",
                        )
                        if ocr_text:
                            image_text_found = True
                            sections.append(f"[PRESENTATION IMAGE {image_index} OCR]\n{ocr_text}")
                    elif ocr_text:
                        image_text_found = True
                        sections.append(f"[PRESENTATION IMAGE {image_index} OCR]\n{ocr_text}")
                except Exception as error:
                    image_status = "partial"
                    reason = f"Image decoding or OCR failed: {type(error).__name__}: {error}"
                    add_uninspected("embedded_image_ocr", reason, f"Presentation image {image_index}")
                image_details.append({
                    "index": image_index,
                    "format": image_type,
                    "size_bytes": len(image_bytes),
                    "ocr_status": image_status,
                    "text_extracted": bool(ocr_text) and not ocr_text.startswith((
                        "[OCR skipped:", "[OCR unavailable:", "[OCR incomplete:"
                    )),
                    "association_scope": "presentation",
                })

            unsupported_ppt_objects = [
                node for node in _iter_ppt_records(live_roots)
                if node.get("type") in {
                    _PPT_RECORD_OLE_OBJECT,
                    _PPT_RECORD_OLE_OBJECT_STORAGE,
                    _PPT_RECORD_CONTROL,
                    _PPT_RECORD_CONTROL_STORAGE,
                }
            ]
            for object_index, node in enumerate(unsupported_ppt_objects, start=1):
                object_type = f"0x{node['type']:04x}"
                add_uninspected(
                    "embedded_active_object",
                    "Embedded OLE, VBA, or ActiveX payloads are inventoried but are not decompressed or interpreted.",
                    f"PowerPoint Document record {object_type} #{object_index}",
                )
            ole_entries = ole.listdir(streams=True, storages=True)
            object_stream_names = [
                "/".join(entry) for entry in ole_entries
                if any(
                    part.casefold() == "objectpool"
                    or part.casefold().startswith("mbd")
                    or part.casefold() in {"ole10native", "package"}
                    or (part.casefold() == "contents" and len(entry) > 1)
                    for part in entry
                )
            ]
            for object_name in object_stream_names[:100]:
                add_uninspected(
                    "embedded_ole_object",
                    "Embedded OLE object metadata is available, but the embedded payload was not fully inspected.",
                    object_name,
                )
            if len(object_stream_names) > 100:
                add_uninspected("embedded_ole_objects", "The OLE object inventory exceeds the 100-object inspection limit.")

            macro_streams = [
                "/".join(entry) for entry in ole_entries
                if any(term in "/".join(entry).casefold() for term in (
                    "vbaproject", "vba/", "wordbasic", "macros/"
                ))
            ]
            for macro_stream in macro_streams[:100]:
                add_uninspected(
                    "macro_stream",
                    "Macro-bearing stream was inventoried but macro code was not analyzed or executed.",
                    macro_stream,
                )

            extracted = _bounded_extracted_text("\n\n".join(sections))
            text_truncated = EXTRACTION_TRUNCATION_MARKER in extracted
            if text_truncated:
                add_uninspected(
                    "extracted_text",
                    "Extracted presentation text exceeded the safe output limit; remaining content was not passed to evidence analysis.",
                )
            no_text = (
                not any(item["text_extracted"] for item in slide_details)
                and not notes_text_found
                and not image_text_found
            )
            if no_text:
                add_uninspected("slide_text", "No readable slide or notes text was extracted.")
            if len(slides) > 500:
                add_uninspected("slides", "The presentation contains slides beyond the 500-slide safe limit.")
            if len(notes_records) > 500:
                add_uninspected("notes", "The presentation contains notes slides beyond the 500-slide safe limit.")
            if len(hyperlink_targets) > 1000:
                add_uninspected("hyperlinks", "The external hyperlink count exceeds the 1000-link safe limit.")

            limitations = [
                f"{item['component']}: {item['reason']}"
                + (f" [{item['item']}]" if item.get("item") else "")
                for item in uninspected
            ]
            status = "partial" if limitations else "extracted"
            if details is not None:
                details.update({
                    "status": status,
                    "parser": "olefile + bounded MS-PPT persist-directory and record parser",
                    "source_format": "PowerPoint 97-2003 OLE compound file (.ppt)",
                    "live_persist_objects": len(persist_directory),
                    "slides_discovered": len(slides),
                    "slides_inspected": min(len(slides), 500),
                    "slides": slide_details[:500],
                    "notes_discovered": len(notes_records),
                    "notes_inspected": min(len(notes_records) - len(notes_without_slide), 500),
                    "notes_slide_mapping": "NotesAtom.slideIdRef is resolved against the live SlidePersistAtom slide IDs.",
                    "hyperlinks": hyperlinks,
                    "hyperlink_count": len(hyperlinks),
                    "hyperlink_shape_relationships": linked_shapes,
                    "interactive_actions": interactive_actions,
                    "hyperlink_source_limit": "External hyperlink IDs are joined to shape InteractiveInfoAtom records; unassociated literal URL strings are reported at their slide or presentation scope.",
                    "embedded_images_discovered": len(image_details),
                    "embedded_images_inspected": sum(item["ocr_status"] == "inspected" for item in image_details),
                    "embedded_images": image_details,
                    "uninspected_components": uninspected,
                    "analysis_coverage_complete": not uninspected,
                    "execution_performed": False,
                    "metadata": metadata,
                    "records_inspected": _count_ppt_records(records),
                    "stream_size_bytes": stream_size,
                    "limitation": " ".join(limitations) if limitations else None,
                    "text_extraction_complete": not no_text and not text_truncated and len(slides) <= 500 and len(notes_records) <= 500,
                    "text_extraction_truncated": text_truncated,
                    "non_text_rendering_inspected": False,
                })
            return extracted
        finally:
            ole.close()
    except AnalysisBudgetExceeded:
        raise
    except Exception as error:
        logger.exception("Legacy .ppt parsing failed during %s", failure_phase)
        if details is not None:
            details.update({
                "status": "failed",
                "parser": "olefile + bounded MS-PPT RecordHeader parser",
                "failure_phase": failure_phase,
                "error": f"{type(error).__name__}: {error}",
                "limitation": "The legacy PowerPoint OLE streams or binary records could not be parsed.",
            })
        return ""


def extract_rtf_text(file_path: str, details: dict | None = None) -> str:
    """Extract readable RTF text without launching a document processor."""
    try:
        with open(file_path, "rb") as source:
            raw_bytes = source.read(MAX_RTF_SOURCE_BYTES + 1)
    except Exception as error:
        if details is not None:
            details.update({"status": "failed", "error": str(error)})
        return f"Text extraction failed: {error}"

    source_truncated = len(raw_bytes) > MAX_RTF_SOURCE_BYTES
    raw_bytes = raw_bytes[:MAX_RTF_SOURCE_BYTES]
    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        raw = decode_text_bytes(raw_bytes)
        source_encoding = "unicode_bom"
    elif raw_bytes.startswith(b"\xef\xbb\xbf"):
        raw = raw_bytes.decode("utf-8-sig", errors="replace")
        source_encoding = "utf-8"
    else:
        # Retain each ANSI byte until the RTF ansicpg control word identifies
        # the decoding table. The control syntax itself is ASCII.
        raw = raw_bytes.decode("latin-1")
        source_encoding = "rtf_ansi_bytes"

    if not raw.lstrip("\ufeff \t\r\n").startswith("{\\rtf"):
        if details is not None:
            details.update({
                "status": "partial",
                "source_encoding": source_encoding,
                "source_bytes_inspected": len(raw_bytes),
                "source_truncated": source_truncated,
                "limitation": (
                    "The .rtf file did not contain a valid RTF header; "
                    "readable bytes were retained as plain text."
                ),
            })
        return _bounded_extracted_text(raw.strip())

    skipped_content_destinations = set()
    skipped_content_counts = {}
    skipped_destinations = {
        "fonttbl", "colortbl", "stylesheet", "info", "generator",
        "listtable", "listoverridetable", "revtbl", "xmlnstbl",
        "colorschememapping", "latentstyles",
    }
    content_destinations = {"object", "objdata", "pict", "shppict", "nonshppict"}
    stack = [{
        "skip": False,
        "uc": 1,
        "ignorable": False,
        "group_start": True,
        "codepage": 1252,
    }]
    output = []
    pending_high_surrogate = None
    i = 0
    malformed = False
    unsupported_codepage = None
    document_codepage = 1252

    def append_unicode(value: int) -> None:
        nonlocal pending_high_surrogate
        value &= 0xFFFF
        if 0xD800 <= value <= 0xDBFF:
            pending_high_surrogate = value
            return
        if 0xDC00 <= value <= 0xDFFF and pending_high_surrogate is not None:
            codepoint = 0x10000 + ((pending_high_surrogate - 0xD800) << 10) + (value - 0xDC00)
            output.append(chr(codepoint))
            pending_high_surrogate = None
            return
        pending_high_surrogate = None
        output.append(chr(value))

    def append_ansi_byte(value: int, codepage: int) -> None:
        nonlocal unsupported_codepage
        codec = f"cp{codepage}"
        try:
            codecs.lookup(codec)
            if codepage == 65001:
                # RTF UTF-8 literal runs require byte-run decoding, which this
                # bounded tokenizer does not claim to support.
                raise LookupError
        except LookupError:
            unsupported_codepage = codepage
            codec = "cp1252"
        output.append(bytes((value,)).decode(codec, errors="replace"))

    def skip_fallback(position: int, count: int) -> int:
        while position < len(raw) and count > 0:
            if raw[position] in "\r\n":
                position += 1
                continue
            if raw[position] == "\\" and position + 1 < len(raw):
                if raw[position + 1] == "'" and position + 3 < len(raw):
                    position += 4
                else:
                    position += 2
            else:
                position += 1
            count -= 1
        return position

    while i < len(raw):
        check_file_processing_deadline()
        character = raw[i]
        state = stack[-1]

        if character == "{":
            if len(stack) >= 1024:
                malformed = True
                break
            stack.append(dict(state, ignorable=False, group_start=True))
            i += 1
            continue
        if character == "}":
            if len(stack) > 1:
                stack.pop()
            else:
                malformed = True
            i += 1
            continue
        if character in "\r\n":
            i += 1
            continue
        if character != "\\":
            state["group_start"] = False
            if not state["skip"]:
                if source_encoding == "rtf_ansi_bytes" and ord(character) > 0x7F:
                    append_ansi_byte(ord(character), state["codepage"])
                else:
                    output.append(character)
            i += 1
            continue

        i += 1
        if i >= len(raw):
            break
        symbol = raw[i]
        if symbol in "\\{}":
            state["group_start"] = False
            if not state["skip"]:
                output.append(symbol)
            i += 1
            continue
        if symbol == "'" and i + 2 < len(raw):
            state["group_start"] = False
            try:
                value = int(raw[i + 1:i + 3], 16)
            except ValueError:
                value = None
            if not state["skip"]:
                if value is not None:
                    append_ansi_byte(value, state["codepage"])
            i += 3
            continue
        if symbol == "*":
            state["ignorable"] = True
            i += 1
            continue
        if symbol in "~_-":
            state["group_start"] = False
            if not state["skip"]:
                mapped = {"~": "\u00a0", "_": "\u2011", "-": ""}[symbol]
                output.append(mapped)
            i += 1
            continue
        if not symbol.isalpha():
            state["group_start"] = False
            if not state["skip"] and symbol == "\t":
                output.append("\t")
            i += 1
            continue

        word_start = i
        while i < len(raw) and raw[i].isalpha():
            i += 1
        word = raw[word_start:i].lower()
        number = None
        if i < len(raw) and raw[i] == "-":
            number_start = i
            i += 1
            while i < len(raw) and raw[i].isdigit():
                i += 1
            if i > number_start + 1:
                number = int(raw[number_start:i])
        elif i < len(raw) and raw[i].isdigit():
            number_start = i
            while i < len(raw) and raw[i].isdigit():
                i += 1
            number = int(raw[number_start:i])
        if i < len(raw) and raw[i] == " ":
            i += 1

        if state["group_start"]:
            if word in skipped_destinations or (state["ignorable"] and word not in content_destinations):
                state["skip"] = True
            elif word in content_destinations:
                state["skip"] = True
                skipped_content_destinations.add(word)
                skipped_content_counts[word] = skipped_content_counts.get(word, 0) + 1
        state["ignorable"] = False
        state["group_start"] = False

        if state["skip"]:
            if word == "bin" and number is not None:
                i = min(len(raw), i + max(0, number))
            continue
        if word == "uc" and number is not None:
            state["uc"] = max(0, min(number, 16))
        elif word == "ansicpg" and number is not None:
            state["codepage"] = max(1, min(number, 65535))
            if len(stack) <= 2:
                document_codepage = state["codepage"]
        elif word == "u" and number is not None:
            append_unicode(number)
            i = skip_fallback(i, state["uc"])
        elif word in {"par", "line", "page", "sect", "row"}:
            output.append("\n")
        elif word in {"tab", "cell"}:
            output.append("\t")
        elif word in {"emdash", "endash", "bullet", "lquote", "rquote", "ldblquote", "rdblquote"}:
            output.append({
                "emdash": "\u2014", "endash": "\u2013", "bullet": "\u2022",
                "lquote": "\u2018", "rquote": "\u2019", "ldblquote": "\u201c",
                "rdblquote": "\u201d",
            }[word])
        elif word == "bin" and number is not None:
            i = min(len(raw), i + max(0, number))

    text = "".join(output)
    text = re.sub(r"[ \t]+\n", "\n", text)
    text = re.sub(r"\n[ \t]+", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    if len(stack) != 1:
        malformed = True
    partial = bool(
        malformed
        or source_truncated
        or skipped_content_destinations
        or unsupported_codepage is not None
    )
    character_truncated = len(text) > MAX_EXTRACTED_TEXT_CHARS
    partial = partial or character_truncated
    partial_reasons = []
    if skipped_content_destinations:
        partial_reasons.append("embedded RTF picture/object groups were skipped")
    if malformed:
        partial_reasons.append("malformed RTF group structure was encountered")
    if unsupported_codepage is not None:
        partial_reasons.append(
            f"unsupported RTF code page {unsupported_codepage} was decoded with a fallback"
        )
    if source_truncated:
        partial_reasons.append("the RTF source exceeded the configured byte limit")
    if character_truncated:
        partial_reasons.append("extracted text exceeded the configured character limit")
    if details is not None:
        details.update({
            "status": "partial" if partial else "extracted",
            "rtf_control_groups_skipped": sorted(skipped_content_destinations),
            "rtf_control_group_skip_counts": dict(sorted(skipped_content_counts.items())),
            "embedded_rtf_content_skipped": bool(skipped_content_destinations),
            "inspected_content": "readable RTF text and supported control sequences",
            "skipped_content": [
                {"rtf_group": destination, "group_count": count}
                for destination, count in sorted(skipped_content_counts.items())
            ],
            "source_encoding": source_encoding,
            "codepage": document_codepage,
            "source_bytes_inspected": len(raw_bytes),
            "source_truncated": source_truncated,
            "malformed_group_structure": malformed,
            "unsupported_codepage": unsupported_codepage,
            "extracted_characters": len(text),
            "character_truncated": character_truncated,
            "partial_reasons": partial_reasons,
            "limitation": "; ".join(partial_reasons) if partial_reasons else None,
        })
    if source_truncated:
        marker = "\n[RTF extraction truncated at the configured RTF source byte limit.]"
        text = text[:max(0, MAX_EXTRACTED_TEXT_CHARS - len(marker))].rstrip() + marker
    return _bounded_extracted_text(text)


def _xml_local_name(name: str) -> str:
    return name.rsplit("}", 1)[-1].split(":")[-1]


def extract_open_document_text(file_path: str, details: dict | None = None) -> str:
    """Extract bounded, source-labeled text from a validated OpenDocument package."""
    extension = os.path.splitext(file_path)[1].lower()
    expected_mime = {
        ".odt": "application/vnd.oasis.opendocument.text",
        ".ott": "application/vnd.oasis.opendocument.text-template",
        ".ods": "application/vnd.oasis.opendocument.spreadsheet",
        ".ots": "application/vnd.oasis.opendocument.spreadsheet-template",
        ".odp": "application/vnd.oasis.opendocument.presentation",
        ".otp": "application/vnd.oasis.opendocument.presentation-template",
        ".odg": "application/vnd.oasis.opendocument.graphics",
    }.get(extension)
    sections: list[str] = []
    text_blocks: list[str] = []
    formulas: list[str] = []
    external_references: list[str] = []
    worksheet_names: list[str] = []
    slide_names: list[str] = []
    inspected_xml_members: list[str] = []
    metadata: dict[str, str] = {}
    embedded_members: list[dict] = []
    embedded_image_references: list[dict] = []
    embedded_object_references: list[str] = []
    image_ocr_details: list[dict] = []
    image_ocr_text: list[str] = []
    encrypted_members: list[str] = []
    xml_extraction_limitations: list[str] = []
    paragraph_count = 0
    paragraph_locations = 0
    ocr_attempted_names: set[str] = set()

    def safe_package_member_name(target: str) -> str | None:
        """Resolve an internal ODF reference without allowing ZIP path traversal."""
        value = unquote(html.unescape(str(target or "")).strip())
        parsed = urlsplit(value)
        if (
            not value
            or parsed.scheme
            or parsed.netloc
            or "\\" in value
            or value.startswith("/")
            or (len(value) > 1 and value[1] == ":")
        ):
            return None
        path = PurePosixPath(parsed.path.split("#", 1)[0])
        if path.is_absolute() or any(part in {"..", ""} for part in path.parts):
            return None
        normalized = path.as_posix()
        return normalized if normalized not in {"", "."} else None

    def fail(status: str, message: str, error: str | None = None) -> str:
        if details is not None:
            details.update({
                "status": status,
                "parser": "OpenDocument ZIP/XML",
                "error": error,
                "limitation": message,
                "mime_type_expected": expected_mime,
            })
        # Keep parser diagnostics in structured details, never in content sent
        # to the evidence or language-model stages.
        return ""

    def parse_package_xml(archive, info, member_name: str):
        """Parse a bounded ODF XML member without DTD or entity expansion."""
        if info.file_size > MAX_TEXT_FILE_BYTES:
            raise ValueError(
                f"{member_name} exceeded the configured XML size limit."
            )
        raw = archive.read(info)
        if len(raw) > MAX_TEXT_FILE_BYTES:
            raise ValueError(
                f"{member_name} exceeded the configured XML size limit when decompressed."
            )
        # ElementTree does not resolve external entities, but internal DTD
        # entities are unnecessary for ODF and can amplify a small XML member.
        # Removing NUL bytes also catches the ASCII declaration tokens in
        # UTF-16 and UTF-32 encoded XML.
        declaration_text = raw.replace(b"\x00", b"")
        if re.search(rb"<!\s*(?:DOCTYPE|ENTITY)\b", declaration_text, re.IGNORECASE):
            raise ValueError(
                f"{member_name} contains a disallowed DTD or entity declaration."
            )
        return ElementTree.fromstring(raw)

    def add_link(target: str, source: str) -> None:
        target = html.unescape(str(target or "")).strip()
        if not re.match(r"(?:https?|ftp|file):", target, re.IGNORECASE):
            return
        if target not in external_references:
            external_references.append(target)
            sections.append(f"[{source} HYPERLINK] {target}")

    def add_embedded_reference(
        local_name: str, attributes: dict, source: str,
        slide_number: int, slide_label: str, paragraph_number: int | None = None,
    ) -> None:
        href = attributes.get("href")
        if not href:
            return
        if local_name == "image":
            reference_index = len(embedded_image_references)
            token = f"[[ODF_IMAGE_{reference_index}]]"
            embedded_image_references.append({
                "target": href,
                "slide_number": slide_number,
                "slide_label": slide_label,
                "paragraph_number": paragraph_number,
                "source_location": source,
                "token": token,
            })
            sections.append(token)
        elif local_name in {"object", "object-ole", "plugin", "applet"}:
            safe_reference = safe_package_member_name(href)
            if safe_reference and safe_reference not in embedded_object_references:
                embedded_object_references.append(safe_reference)

    def visit_content(element, slide_number: int = 0, slide_label: str = "", in_notes: bool = False) -> None:
        nonlocal paragraph_count, paragraph_locations
        check_file_processing_deadline()
        local_name = _xml_local_name(element.tag)
        attributes = {_xml_local_name(key): value for key, value in element.attrib.items()}

        if extension in {".ods", ".ots"} and local_name == "table":
            sheet_name = attributes.get("name") or f"Sheet {len(worksheet_names) + 1}"
            hidden = attributes.get("display", "true").lower() == "false"
            worksheet_names.append(sheet_name)
            slide_label = f"SHEET {sheet_name}{' (hidden)' if hidden else ''}"
            sections.append(f"[{slide_label}]")
        elif extension in {".odp", ".otp"} and local_name == "page":
            slide_number = len(slide_names) + 1
            slide_label = attributes.get("name") or f"Slide {slide_number}"
            slide_names.append(slide_label)
            sections.append(f"[SLIDE {slide_number}: {slide_label}]")
        elif extension in {".odp", ".otp"} and local_name == "notes":
            in_notes = True

        if local_name == "table-cell" and attributes.get("formula"):
            formula = attributes["formula"]
            formulas.append(formula)
            sections.append(f"[{slide_label or 'SHEET'} FORMULA] {formula}")

        source = (
            f"SLIDE {slide_number}: {slide_label}{' NOTES' if in_notes else ''}"
            if extension in {".odp", ".otp"} and slide_number
            else f"SHEET {slide_label}"
            if extension in {".ods", ".ots"} and slide_label
            else "DOCUMENT"
        )
        href = attributes.get("href")
        if href:
            add_link(href, source)

        add_embedded_reference(local_name, attributes, source, slide_number, slide_label)

        if local_name in {"p", "h"}:
            paragraph_locations += 1
            paragraph_number = paragraph_locations
            value = " ".join("".join(element.itertext()).split())
            if value:
                paragraph_count += 1
                text_blocks.append(value)
                sections.append(f"[{source}] {value}")
            for nested_element in element.iter():
                check_file_processing_deadline()
                for key, target in nested_element.attrib.items():
                    if _xml_local_name(key) == "href":
                        add_link(target, source)
                if nested_element is not element:
                    nested_attributes = {
                        _xml_local_name(key): target
                        for key, target in nested_element.attrib.items()
                    }
                    image_source = (
                        f"{source} PARAGRAPH {paragraph_number}"
                        if extension in {".odt", ".ott"} else source
                    )
                    add_embedded_reference(
                        _xml_local_name(nested_element.tag), nested_attributes,
                        image_source, slide_number, slide_label, paragraph_number,
                    )
            return

        for child in list(element):
            visit_content(child, slide_number, slide_label, in_notes)

    limits = inspect_zip_package_limits(file_path)
    if not limits["safe_for_content_extraction"]:
        if details is not None:
            details.update({
                "status": "partial",
                "parser": "OpenDocument ZIP/XML",
                "package_limits": limits,
                "limitation": "OpenDocument content extraction was skipped because package safety limits were reached.",
            })
        return ""

    try:
        with zipfile.ZipFile(file_path, "r") as archive:
            package_members = archive.infolist()
            member_map = {}
            duplicate_member_names = set()
            for info in package_members:
                if info.filename in member_map:
                    duplicate_member_names.add(info.filename)
                else:
                    member_map[info.filename] = info
            if duplicate_member_names.intersection({"mimetype", "content.xml", "meta.xml"}):
                return fail(
                    "failed",
                    "The OpenDocument package contains duplicate critical XML or MIME entries.",
                )
            mimetype_info = member_map.get("mimetype")
            if (
                mimetype_info is None
                or not package_members
                or package_members[0].filename != "mimetype"
            ):
                return fail("failed", "The package has no first-entry OpenDocument mimetype member.")
            mimetype_encryption = _zip_member_encryption_metadata(archive, mimetype_info)
            if (
                mimetype_info.header_offset != 0
                or mimetype_info.compress_type != zipfile.ZIP_STORED
                or mimetype_info.file_size > 256
                or mimetype_encryption["encrypted"]
                or not mimetype_encryption["flags_consistent"]
            ):
                return fail("failed", "The first OpenDocument mimetype member is compressed, oversized, encrypted, or has inconsistent encryption metadata.")
            actual_mime = archive.read(mimetype_info).decode("ascii", errors="strict").strip()
            if expected_mime and actual_mime != expected_mime:
                return fail(
                    "failed",
                    f"The file extension expects {expected_mime}, but the package declares {actual_mime or '[empty MIME type]'}.",
                )

            content_info = member_map.get("content.xml")
            if content_info is None:
                return fail("failed", "The OpenDocument package has no content.xml member.")
            if content_info.file_size > MAX_TEXT_FILE_BYTES:
                return fail("partial", "OpenDocument content.xml exceeded the configured XML size limit.")

            manifest_info = member_map.get("META-INF/manifest.xml")
            if manifest_info and manifest_info.file_size <= MAX_TEXT_FILE_BYTES:
                manifest_root = parse_package_xml(
                    archive, manifest_info, "META-INF/manifest.xml"
                )
                for file_entry in manifest_root.iter():
                    if _xml_local_name(file_entry.tag) != "file-entry":
                        continue
                    encrypted = any(
                        _xml_local_name(child.tag) == "encryption-data"
                        for child in list(file_entry)
                    )
                    if encrypted:
                        encrypted_path = next((
                            value for key, value in file_entry.attrib.items()
                            if _xml_local_name(key) == "full-path"
                        ), "[unnamed member]")
                        encrypted_members.append(str(encrypted_path))
                if "content.xml" in encrypted_members:
                    return fail(
                        "encrypted",
                        "OpenDocument content.xml is encrypted; no slide or document text was extracted.",
                    )
            elif manifest_info:
                encrypted_members.append("META-INF/manifest.xml (size limit exceeded)")

            content_root = parse_package_xml(archive, content_info, "content.xml")
            office_namespace = "urn:oasis:names:tc:opendocument:xmlns:office:1.0"
            is_presentation = extension in {".odp", ".otp"}
            if (
                is_presentation
                and content_root.tag != f"{{{office_namespace}}}document-content"
            ):
                return fail(
                    "failed",
                    "OpenDocument content.xml does not have an office:document-content root.",
                )
            if is_presentation and not any(
                element.tag == f"{{{office_namespace}}}presentation"
                for element in content_root.iter()
            ):
                return fail(
                    "failed",
                    "OpenDocument presentation content has no office:presentation body.",
                )
            inspected_xml_members.append("content.xml")
            visit_content(content_root)

            meta_info = member_map.get("meta.xml")
            if meta_info:
                if meta_info.file_size > MAX_TEXT_FILE_BYTES:
                    xml_extraction_limitations.append(
                        "OpenDocument meta.xml exceeded the configured XML size limit; metadata text was not extracted."
                    )
                else:
                    meta_root = parse_package_xml(archive, meta_info, "meta.xml")
                    inspected_xml_members.append("meta.xml")
                    metadata_tags = {
                        "title", "creator", "initial-creator", "subject", "description",
                        "keyword", "creation-date", "date", "generator", "language",
                    }
                    for element in meta_root.iter():
                        name = _xml_local_name(element.tag)
                        value = " ".join("".join(element.itertext()).split())
                        if name in metadata_tags and value:
                            metadata.setdefault(name.replace("-", "_"), value[:4096])
                    for name, value in metadata.items():
                        sections.append(f"[DOCUMENT METADATA: {name}] {value}")

            for member in package_members:
                normalized_name = member.filename.replace("\\", "/")
                low_name = normalized_name.casefold()
                if (
                    low_name.startswith(("objects/", "basic/", "scripts/", "pictures/"))
                    or "/objects/" in low_name
                ):
                    embedded_members.append({
                        "name": member.filename,
                        "size_bytes": member.file_size,
                        "encrypted": member.filename in encrypted_members,
                    })

            image_ocr_cache = {}
            total_image_bytes = 0
            image_text_names = set()
            for reference in embedded_image_references:
                check_file_processing_deadline()
                token = reference["token"]
                resolved_name = safe_package_member_name(reference.get("target"))
                result_status = "failed"
                extracted_image_text = ""
                if not resolved_name:
                    result_status = "unsafe_reference"
                    extracted_image_text = "[Embedded image OCR skipped: unsafe package reference.]"
                elif resolved_name in duplicate_member_names:
                    result_status = "ambiguous_member"
                    extracted_image_text = "[Embedded image OCR skipped: duplicate package member name.]"
                elif resolved_name not in member_map:
                    result_status = "missing_member"
                    extracted_image_text = "[Embedded image OCR skipped: referenced image is missing.]"
                elif resolved_name in image_ocr_cache:
                    result_status, extracted_image_text = image_ocr_cache[resolved_name]
                elif len(image_ocr_cache) >= MAX_OPEN_DOCUMENT_IMAGES:
                    result_status = "image_count_limit"
                    extracted_image_text = "[Embedded image OCR skipped: configured image-count limit reached.]"
                elif resolved_name in encrypted_members or member_map[resolved_name].flag_bits & 0x1:
                    result_status = "encrypted"
                    extracted_image_text = "[Embedded image OCR skipped: image member is encrypted.]"
                elif member_map[resolved_name].file_size > MAX_OPEN_DOCUMENT_IMAGE_BYTES:
                    result_status = "image_size_limit"
                    extracted_image_text = "[Embedded image OCR skipped: image exceeds the configured size limit.]"
                elif (
                    total_image_bytes + member_map[resolved_name].file_size
                    > MAX_OPEN_DOCUMENT_TOTAL_IMAGE_BYTES
                ):
                    result_status = "total_image_size_limit"
                    extracted_image_text = "[Embedded image OCR skipped: total image-size limit reached.]"
                else:
                    try:
                        raw_image = archive.read(member_map[resolved_name])
                        total_image_bytes += len(raw_image)
                        with warnings.catch_warnings():
                            warnings.simplefilter("error", Image.DecompressionBombWarning)
                            with Image.open(io.BytesIO(raw_image)) as image:
                                if image.format not in {"PNG", "JPEG"}:
                                    result_status = "unsupported_image_format"
                                    extracted_image_text = (
                                        "[Embedded image OCR skipped: only PNG and JPEG images are supported.]"
                                    )
                                elif image.width * image.height > MAX_OCR_PIXELS:
                                    result_status = "pixel_limit"
                                    extracted_image_text = (
                                        "[OCR skipped: embedded image exceeds the safe pixel limit.]"
                                    )
                                else:
                                    image_copy = image.copy()
                                    ocr_attempted_names.add(resolved_name)
                                    extracted_image_text = extract_image_text_from_image(image_copy)
                                    check_file_processing_deadline()
                                    if extracted_image_text.startswith((
                                        "[OCR unavailable:", "[OCR incomplete:", "[OCR skipped:",
                                    )):
                                        result_status = "partial"
                                    elif extracted_image_text.strip():
                                        result_status = "text_extracted"
                                    else:
                                        result_status = "no_text"
                        image_ocr_cache[resolved_name] = (
                            result_status, extracted_image_text,
                        )
                    except AnalysisBudgetExceeded:
                        raise
                    except Exception:
                        result_status = "invalid_image"
                        extracted_image_text = (
                            "[Embedded image OCR incomplete: image data could not be decoded.]"
                        )
                        image_ocr_cache[resolved_name] = (
                            result_status, extracted_image_text,
                        )

                image_name = resolved_name or "unresolved embedded image"
                slide_number = reference.get("slide_number") or 0
                source_location = reference["source_location"]
                successful_ocr = result_status in {"text_extracted", "no_text"}
                limitation = None if successful_ocr else extracted_image_text
                image_ocr_details.append({
                    "name": image_name,
                    "source_member": resolved_name,
                    "source_location": f"content.xml: {source_location}",
                    "source_modality": "image_ocr",
                    "size_bytes": (
                        member_map[resolved_name].file_size
                        if resolved_name in member_map else None
                    ),
                    "slide_number": slide_number or None,
                    "paragraph_number": reference.get("paragraph_number"),
                    "ocr_status": result_status,
                    "extracted_characters": len(extracted_image_text.strip()) if successful_ocr else 0,
                    "limitation": limitation,
                })
                if result_status == "text_extracted":
                    if image_name not in image_text_names:
                        image_ocr_text.append(extracted_image_text.strip())
                        image_text_names.add(image_name)
                    marker = (
                        f"{source_location} IMAGE OCR: {image_name}"
                        if extension in {".odt", ".ott"}
                        else f"{source_location} IMAGE OCR"
                    )
                    image_section = (
                        f"[{marker}] "
                        f"{extracted_image_text.strip()}"
                    )
                else:
                    # Empty OCR and diagnostics are inspection metadata, not
                    # document source text or deterministic threat evidence.
                    image_section = ""
                sections = [
                    image_section if section == token else section
                    for section in sections
                ]

            for raw_reference in embedded_object_references:
                if raw_reference not in member_map:
                    continue
                if not any(item.get("name") == raw_reference for item in embedded_members):
                    object_info = member_map[raw_reference]
                    embedded_members.append({
                        "name": raw_reference,
                        "size_bytes": object_info.file_size,
                        "encrypted": raw_reference in encrypted_members,
                    })
    except AnalysisBudgetExceeded:
        raise
    except (ElementTree.ParseError, zipfile.BadZipFile, RuntimeError, OSError, UnicodeError, ValueError) as error:
        return fail("failed", "OpenDocument package or XML parsing failed.", f"{type(error).__name__}: {error}")
    except Exception as error:
        return fail("failed", "OpenDocument package inspection failed.", f"{type(error).__name__}: {error}")

    extracted_image_characters = sum(len(value) for value in image_ocr_text)
    no_readable_text = not text_blocks and extracted_image_characters == 0
    limitations = list(xml_extraction_limitations)
    coverage_notes = []
    if encrypted_members:
        limitations.append(f"{len(encrypted_members)} encrypted or unreadable package member(s) were not inspected.")
    ocr_completed_names = {
        item.get("name")
        for item in image_ocr_details
        if item.get("ocr_status") in {"text_extracted", "no_text"}
    }
    image_member_names = {
        str(item.get("name") or "")
        for item in embedded_members
        if str(item.get("name") or "").casefold().endswith((".png", ".jpg", ".jpeg"))
    }
    images_not_ocr_inspected = image_member_names - ocr_completed_names
    if image_ocr_details or image_member_names:
        coverage_notes.append(
            "The configured document-text and embedded-image OCR inspection does not interpret "
            "non-text visual content or decode QR codes."
        )
        if images_not_ocr_inspected:
            limitations.append(
                f"{len(images_not_ocr_inspected)} embedded PNG/JPEG image(s) were not fully inspected by OCR."
            )
        for item in image_ocr_details:
            if item.get("limitation"):
                message = f"{item['source_location']} ({item['name']}): {item['limitation']}"
                if message not in limitations:
                    limitations.append(message)
    image_member_name_set = image_member_names
    non_image_embedded_count = sum(
        1
        for item in embedded_members
        if str(item.get("name") or "")
        and str(item.get("name") or "") not in image_member_name_set
        and not str(item.get("name") or "").endswith("/")
    )
    if non_image_embedded_count or embedded_object_references:
        limitations.append(
            f"{max(non_image_embedded_count, len(embedded_object_references))} embedded object or script member(s) were identified but not fully inspected."
        )
    if any(item["ocr_status"] == "image_count_limit" for item in image_ocr_details):
        limitations.append(
            "The configured embedded-image OCR count limit was reached."
        )
    if no_readable_text:
        limitations.append("No readable paragraph text was extracted; visual or non-text content is not covered.")
        sections.append("[No readable OpenDocument text was extracted; visual content was not cleared.] ")

    assembled_text = "\n\n".join(section for section in sections if section)
    character_truncated = len(assembled_text) > MAX_EXTRACTED_TEXT_CHARS
    if character_truncated:
        limitations.append("Extracted document text exceeded the configured character limit.")
    # A successful image OCR inspection is completed work within the configured
    # static-text scope, even though visual semantics and QR decoding are not
    # supported. Only an actual omitted/failed step makes this inspection partial.
    incomplete_ocr = bool(images_not_ocr_inspected) or any(
        item.get("ocr_status") not in {"text_extracted", "no_text"}
        for item in image_ocr_details
    )
    inspection_incomplete = bool(
        encrypted_members or non_image_embedded_count or embedded_object_references
        or incomplete_ocr or xml_extraction_limitations or no_readable_text or character_truncated
    )
    status = "partial" if inspection_incomplete else "extracted"
    text_extraction_status = (
        "partial" if xml_extraction_limitations or no_readable_text or character_truncated else "extracted"
    )
    has_images = bool(image_ocr_details or image_member_names)
    ocr_status = "partial" if incomplete_ocr else "completed" if has_images else "not_applicable"
    if details is not None:
        details.update({
            "status": status,
            "text_extraction_status": text_extraction_status,
            "ocr_status": ocr_status,
            "configured_inspection_complete": not inspection_incomplete,
            "inspection_scope": (
                "document_text_and_embedded_image_ocr"
                if has_images else "document_text_and_package_metadata"
            ),
            "parser": "OpenDocument ZIP/XML",
            "mime_type_expected": expected_mime,
            "mime_type_detected": actual_mime,
            "xml_members_inspected": inspected_xml_members,
            "paragraphs_extracted": paragraph_count,
            "sheets_discovered": len(worksheet_names),
            "sheets_inspected": len(worksheet_names),
            "sheets": worksheet_names,
            "slides_discovered": len(slide_names),
            "slides_inspected": len(slide_names),
            "slides": slide_names,
            "formula_count": len(formulas),
            "external_hyperlinks": external_references,
            "hyperlink_count": len(external_references),
            "metadata": metadata,
            "embedded_members": embedded_members,
            "embedded_image_references": len(embedded_image_references),
            "embedded_images_ocr_attempted": len(ocr_attempted_names),
            "embedded_images_ocr_inspected": len(ocr_completed_names),
            "image_ocr_characters_extracted": extracted_image_characters,
            "embedded_image_ocr": image_ocr_details,
            "embedded_object_references": embedded_object_references,
            "encrypted_members": encrypted_members,
            "limitations": limitations,
            "coverage_notes": coverage_notes,
            "package_limits": limits,
            "source_characters": len(assembled_text),
            "character_truncated": character_truncated,
        })
        details["limitation"] = " ".join(limitations) if limitations else None
    return _bounded_extracted_text(assembled_text)


# ---------------------------------------------------------
# OLE embedded-object identification
# ---------------------------------------------------------

OLE_COMPOUND_FILE_MAGIC = bytes.fromhex(
    "D0CF11E0A1B11AE1"
)


def identify_ole_embedded_object_bytes(
    ole_bytes: bytes,
    source_name: str = "embedded_ole.bin",
    max_preview_bytes: int = 16384
) -> dict:
    """Safely inspect an OLE Compound File supplied as bytes.

    The function never executes or extracts the embedded payload to disk.
    It inspects OLE metadata and bounded stream data only.
    """
    from io import BytesIO

    result = {
        "analysis_type": "ole_embedded_object_analysis",
        "source": source_name,
        "is_ole": False,
        "ole_streams": [],
        "macro_streams": [],
        "embedded_objects": [],
        "suspicious_indicators": [],
        "suspicious": False,
        "execution_performed": False,
    }

    if not ole_bytes or ole_bytes[:8] != OLE_COMPOUND_FILE_MAGIC:
        return result

    result["is_ole"] = True

    if olefile is None:
        result["suspicious_indicators"].append(
            "OLE Compound File detected, but detailed OLE inspection requires the 'olefile' package."
        )
        return result

    try:
        ole = olefile.OleFileIO(BytesIO(ole_bytes))
        try:
            entries = ole.listdir(streams=True, storages=True)
            result["ole_streams"] = ["/".join(e) for e in entries][:1000]
            result["macro_streams"] = [
                "/".join(entry) for entry in entries
                if any(term in "/".join(entry).lower() for term in (
                    "vbaproject", "vba/", "wordbasic", "macros/"
                ))
            ][:100]
            if result["macro_streams"]:
                result["suspicious_indicators"].append(
                    "OLE file contains macro-related streams; they were not executed."
                )

            # OLE Package objects usually expose an Ole10Native stream.
            # Some producers use Package or Contents instead.
            candidates = []
            for entry in entries:
                path = "/".join(entry)
                low = path.lower()
                if (
                    "ole10native" in low
                    or "package" in low
                    or "contents" in low
                ):
                    candidates.append(entry)

            for entry in candidates[:100]:
                stream_name = "/".join(entry)
                try:
                    data = ole.openstream(entry).read(max_preview_bytes)
                except Exception as error:
                    result["embedded_objects"].append({
                        "stream": stream_name,
                        "error": str(error)
                    })
                    continue

                ascii_text = data.decode("latin-1", errors="ignore")
                utf16_text = data.decode("utf-16le", errors="ignore")
                combined = ascii_text + "\n" + utf16_text
                lower_combined = combined.lower()

                extensions = []
                for ext in (
                    ".bat", ".cmd", ".ps1", ".vbs", ".js", ".exe",
                    ".dll", ".msi", ".scr", ".com", ".hta", ".jar",
                    ".lnk", ".url", ".py", ".sh"
                ):
                    if ext in lower_combined:
                        extensions.append(ext)

                # Try to recover a readable embedded filename.
                filename = None
                filename_matches = re.findall(
                    r"[A-Za-z0-9 _.-]{1,180}\.(?:bat|cmd|ps1|vbs|js|exe|dll|msi|scr|com|hta|jar|lnk|url|py|sh)",
                    combined,
                    re.IGNORECASE
                )
                if filename_matches:
                    filename = filename_matches[0].strip(" \x00\t\r\n")

                object_info = {
                    "stream": stream_name,
                    "detected_filename": filename,
                    "detected_extensions": sorted(set(extensions)),
                    "preview_bytes": len(data)
                }
                result["embedded_objects"].append(object_info)

                for ext in sorted(set(extensions)):
                    if ext in SCRIPT_EXTENSIONS:
                        result["suspicious_indicators"].append(
                            f"OLE embedded object references script type: {ext}"
                        )
                    elif ext in EXECUTABLE_EXTENSIONS:
                        result["suspicious_indicators"].append(
                            f"OLE embedded object references executable type: {ext}"
                        )
                    else:
                        result["suspicious_indicators"].append(
                            f"OLE embedded object references potentially active content type: {ext}"
                        )

                if filename:
                    result["suspicious_indicators"].append(
                        f"OLE embedded object filename identified: {filename}"
                    )

                # Inspect recognizable script-like command text without executing it.
                command_patterns = [
                    (r"@echo\s+off", "BAT script header"),
                    (r"\bcmd(?:\.exe)?\b", "CMD command"),
                    (r"\bpowershell(?:\.exe)?\b", "PowerShell command"),
                    (r"\bwscript(?:\.exe)?\b", "Windows Script Host command"),
                    (r"\bcscript(?:\.exe)?\b", "Windows Script Host command"),
                    (r"\bcertutil(?:\.exe)?\b", "Certutil command"),
                    (r"\brundll32(?:\.exe)?\b", "Rundll32 command"),
                    (r"\bmshta(?:\.exe)?\b", "Mshta command"),
                ]
                for pattern, label in command_patterns:
                    if re.search(pattern, combined, re.IGNORECASE):
                        result["suspicious_indicators"].append(
                            f"OLE embedded object contains {label} text."
                        )

        finally:
            ole.close()

        result["suspicious_indicators"] = list(dict.fromkeys(
            result["suspicious_indicators"]
        ))
        result["suspicious"] = bool(result["suspicious_indicators"])

    except Exception as error:
        result["error"] = str(error)

    return result


def identify_ole_embedded_object(
    file_path: str,
    max_preview_bytes: int = 16384
) -> dict:
    """Safely inspect an OLE Compound File on disk without executing it."""
    try:
        with open(file_path, "rb") as file:
            data = file.read(20 * 1024 * 1024)
        return identify_ole_embedded_object_bytes(
            data,
            source_name=os.path.basename(file_path),
            max_preview_bytes=max_preview_bytes
        )
    except Exception as error:
        return {
            "analysis_type": "ole_embedded_object_analysis",
            "source": os.path.basename(file_path),
            "is_ole": False,
            "ole_streams": [],
            "embedded_objects": [],
            "suspicious_indicators": [],
            "suspicious": False,
            "error": str(error)
        }


def analyze_embedded_ole_file(extracted_ole_bytes: bytes) -> dict:
    """Identify the format of bounded embedded bytes without executing them."""
    result = {
        "analysis_type": "embedded_ole_format_detection",
        "detected_format": "unknown",
        "suspicious_indicators": [],
        "suspicious": False
    }
    if not extracted_ole_bytes:
        return result
    if extracted_ole_bytes.startswith(OLE_COMPOUND_FILE_MAGIC):
        result["detected_format"] = "OLE Compound File"
        return result
    upper_bytes = extracted_ole_bytes[:4096].upper()
    if (
        b"@ECHO" in upper_bytes
        or b"POWERSHELL" in upper_bytes
        or b"CMD.EXE" in upper_bytes
    ):
        result["detected_format"] = "script-like content"
        result["suspicious_indicators"].append(
            "Embedded object contains script-like command content."
        )
        result["suspicious"] = True
    elif upper_bytes.startswith(b"MZ"):
        result["detected_format"] = "Windows PE"
        result["suspicious_indicators"].append(
            "Embedded object begins with a Windows PE header."
        )
        result["suspicious"] = True
    return result


# ---------------------------------------------------------
# Office embedded-object inspection
# ---------------------------------------------------------

def detect_office_encryption_container(file_path: str) -> dict:
    """Detect an encrypted/protected Office compound container without decrypting it."""
    result = {
        "is_encrypted_office": False,
        "container_type": None,
        "encryption_streams": [],
        "suspicious": False,
        "error": None,
    }

    try:
        if not olefile or not olefile.isOleFile(file_path):
            return result

        ole = olefile.OleFileIO(file_path)
        try:
            streams = ["/".join(entry) for entry in ole.listdir(streams=True, storages=True)]
        finally:
            ole.close()

        lower_streams = {stream.lower() for stream in streams}
        encryption_streams = [
            stream for stream in streams
            if stream.lower() in {
                "encryptioninfo",
                "encryptedpackage",
                "dataspaces/dataspacemap",
                "dataspaces/version",
                "dataspaces/dataspaceinfo/strongencryptiondataspace",
                "dataspaces/transforminfo/strongencryptiontransform/primary",
            }
        ]

        has_encryption_info = "encryptioninfo" in lower_streams
        has_encrypted_package = "encryptedpackage" in lower_streams
        has_strong_encryption = any(
            "strongencryption" in stream.lower()
            for stream in streams
        )

        if (has_encryption_info and has_encrypted_package) or has_strong_encryption:
            result["is_encrypted_office"] = True
            result["container_type"] = "OLE Compound File"
            result["encryption_streams"] = encryption_streams

    except Exception as error:
        result["error"] = str(error)

    return result


def inspect_office_package(file_path: str) -> dict:
    """
    Safely inspect an Office Open XML package such as PPTX, DOCX,
    XLSX or XLSM.

    Office Open XML files are ZIP-based containers. This function
    reads ZIP metadata and, for OLE embedded .bin objects, performs
    limited in-memory OLE inspection. It never launches or executes
    embedded files.
    """

    result = {
        "analysis_type": "office_embedded_object_analysis",
        "package_type": os.path.splitext(file_path)[1].lower(),
        "member_count": 0,
        "embedded_files": [],
        "ole_analysis": [],
        "external_references": [],
        "macro_files": [],
        "package_limits": {},
        "suspicious_indicators": [],
        "suspicious": False,
        "execution_performed": False,
    }

    try:
        # Encrypted Office files can use an OLE Compound File container
        # containing EncryptionInfo/EncryptedPackage instead of ZIP/OOXML.
        # Encryption alone is not evidence of malware.
        encryption_info = detect_office_encryption_container(file_path)
        if encryption_info.get("is_encrypted_office"):
            result["container_type"] = encryption_info.get("container_type", "OLE Compound File")
            result["encrypted"] = True
            result["content_extraction_available"] = False
            result["encryption_streams"] = encryption_info.get("encryption_streams", [])
            result["suspicious_indicators"].append(
                "Office file is an encrypted/protected Office container; content cannot be statically inspected without decryption."
            )
            result["suspicious"] = False
            return result

        if not zipfile.is_zipfile(file_path):
            result["suspicious_indicators"].append(
                "Office file does not have a valid ZIP package structure."
            )
            result["suspicious"] = True
            return result

        package_signature = _detect_zip_document_type(file_path)
        result["container_type"] = (
            "ZIP/OpenDocument"
            if package_signature.startswith("OpenDocument ")
            else "ZIP/OOXML"
        )
        result["document_format"] = package_signature
        result["encrypted"] = False
        result["content_extraction_available"] = True

        package_limits = inspect_zip_package_limits(file_path)
        result["package_limits"] = package_limits
        safe_to_read_content = package_limits["safe_for_content_extraction"]
        if not safe_to_read_content:
            result["analysis_status"] = "partial"
            result["message"] = (
                "Package metadata was inspected, but content extraction was skipped "
                "because package safety limits were reached."
            )
            result["suspicious_indicators"].append(
                "Office package content was only partially inspected due to safe extraction limits."
            )

        with zipfile.ZipFile(file_path, "r") as archive:
            members = archive.infolist()
            result["member_count"] = len(members)

            if len(members) > MAX_ARCHIVE_MEMBERS:
                result["suspicious_indicators"].append(
                    f"Office package contains an unusually large number "
                    f"of ZIP members: {len(members)}"
                )

            embedded_count = 0

            for member in members[:MAX_ARCHIVE_MEMBERS]:
                filename = member.filename
                extension = os.path.splitext(filename)[1].lower()
                lower_name = filename.lower()
                normalized_name = lower_name.replace("\\", "/")
                is_standard_printer_settings_binary = bool(
                    re.fullmatch(
                        r"(?:ppt|word|xl)/printersettings/printersettings\d+\.bin",
                        normalized_name,
                    )
                )

                if (
                    "vbaproject.bin" in lower_name
                    or "/basic/" in lower_name
                    or lower_name.startswith("basic/")
                    or "/scripts/" in lower_name
                    or lower_name.startswith("scripts/")
                ):
                    result["macro_files"].append(filename)

                if safe_to_read_content and lower_name.endswith(".rels") and member.file_size <= MAX_TEXT_FILE_BYTES:
                    try:
                        relationships = archive.read(member).decode(
                            "utf-8", errors="replace"
                        )
                        for relationship in re.finditer(
                            r"<Relationship\b([^>]*)/?>",
                            relationships,
                            re.IGNORECASE,
                        ):
                            attributes = dict(re.findall(
                                r"([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=\s*['\"]([^'\"]*)['\"]",
                                relationship.group(1),
                            ))
                            if attributes.get("TargetMode", "").lower() == "external":
                                target = html.unescape(attributes.get("Target", ""))
                                if target and target not in result["external_references"]:
                                    result["external_references"].append(target)
                    except Exception as error:
                        result["suspicious_indicators"].append(
                            f"Could not inspect relationships in {filename}: {error}"
                        )

                if safe_to_read_content and lower_name.endswith(".xml") and member.file_size <= MAX_TEXT_FILE_BYTES:
                    try:
                        xml_text = archive.read(member).decode("utf-8", errors="replace")
                        for target in re.findall(
                            r"(?:xlink:href|href)\s*=\s*['\"]([^'\"]+)['\"]",
                            xml_text,
                            re.IGNORECASE,
                        ):
                            target = html.unescape(target)
                            if re.match(r"(?:https?|ftp|file):", target, re.IGNORECASE):
                                if target not in result["external_references"]:
                                    result["external_references"].append(target)
                    except Exception:
                        pass

                is_embedding_path = (
                    "/embeddings/" in lower_name
                    or lower_name.startswith("embeddings/")
                )

                is_suspicious_extension = (
                    extension in OFFICE_EMBEDDED_EXECUTABLE_EXTENSIONS
                    and not is_standard_printer_settings_binary
                )

                if is_embedding_path or is_suspicious_extension:
                    embedded_count += 1

                    if embedded_count <= MAX_EMBEDDED_FILE_RECORDS:
                        embedded_record = {
                            "filename": filename,
                            "extension": extension,
                            "size_bytes": member.file_size,
                            "compressed_size_bytes": member.compress_size,
                            "is_embedded_path": is_embedding_path,
                            "suspicious_extension": is_suspicious_extension
                        }

                        # OLE embedded objects in Office Open XML commonly
                        # appear as oleObject*.bin. Read only a bounded amount
                        # into memory for format identification.
                        if (
                            is_embedding_path
                            and extension == ".bin"
                            and safe_to_read_content
                            and member.file_size <= MAX_ARCHIVE_MEMBER_BYTES
                        ):
                            try:
                                raw_object = archive.read(member)

                                ole_result = {
                                    "filename": filename,
                                    "is_ole": (
                                        raw_object[:8]
                                        == OLE_COMPOUND_FILE_MAGIC
                                    ),
                                    "detected_format": (
                                        "OLE Compound File"
                                        if raw_object[:8]
                                        == OLE_COMPOUND_FILE_MAGIC
                                        else "unknown"
                                    ),
                                    "size_bytes": len(raw_object)
                                }

                                embedded_record["format_detection"] = ole_result

                                if ole_result["is_ole"]:
                                    detailed_ole = identify_ole_embedded_object_bytes(
                                        raw_object,
                                        source_name=filename,
                                        max_preview_bytes=16384
                                    )
                                    embedded_record["ole_analysis"] = detailed_ole
                                    result["ole_analysis"].append(detailed_ole)

                                    result["suspicious_indicators"].append(
                                        f"Office package contains an OLE embedded object: {filename}"
                                    )
                                    result["suspicious_indicators"].extend(
                                        detailed_ole.get("suspicious_indicators", [])
                                    )

                            except Exception as error:
                                embedded_record["format_detection"] = {
                                    "error": str(error)
                                }

                        result["embedded_files"].append(
                            embedded_record
                        )

                if (
                    extension in EXECUTABLE_EXTENSIONS
                    and not is_standard_printer_settings_binary
                ):
                    result["suspicious_indicators"].append(
                        f"Office package contains executable-type content: {filename}"
                    )

                if extension in SCRIPT_EXTENSIONS:
                    result["suspicious_indicators"].append(
                        f"Office package contains script content: {filename}"
                    )

                if extension in {
                    ".hta", ".jar", ".vbe", ".wsf", ".lnk", ".url"
                }:
                    result["suspicious_indicators"].append(
                        f"Office package contains potentially active content: {filename}"
                    )

                if _archive_path_is_unsafe(filename):
                    result["suspicious_indicators"].append(
                        f"Potential path traversal entry in Office package: {filename}"
                    )

            result["suspicious_indicators"] = list(
                dict.fromkeys(
                    result["suspicious_indicators"]
                )
            )

            if result["macro_files"]:
                result["suspicious_indicators"].append(
                    "Office package contains macro-related content; it was not executed."
                )

            # External references are preserved and scanned by the shared URL
            # analysis pipeline. Their presence alone is not evidence that an
            # otherwise ordinary Office document is a suspicious file.
            result["suspicious_indicators"] = list(dict.fromkeys(
                result["suspicious_indicators"]
            ))

            result["suspicious"] = (
                len(result["suspicious_indicators"]) > 0
            )

    except Exception as error:
        result["error"] = str(error)

    return result


# ---------------------------------------------------------
# Script/code static analysis
# ---------------------------------------------------------

STATIC_CODE_INDICATORS = [
    ("credential harvesting/access", r"(?i)(password|passwd|credential|\botp\b|mfa|cookie|browser.{0,20}login|login.{0,20}data).{0,100}(read|collect|send|post|upload|dump|steal|exfil|open|query)\b"),
    ("suspicious network request", r"(?i)(requests\.(get|post)|urllib\.request|httpclient|webclient|fetch\s*\(|xmlhttprequest|socket\.|connect\s*\(|invoke-webrequest|downloadstring|curl\s|wget\s)"),
    ("download followed by execution", r"(?i)(download(file|string|data)?|invoke-webrequest|curl\s|wget\s).{0,240}(start-process|exec\s*\(|subprocess|shell|invoke-expression|iex\b|powershell)"),
    ("dynamic or shell execution", r"(?i)(\bos\.system\s*\(|subprocess\.(run|popen|call|check_output)\s*\(|child_process\.(exec|spawn)|shell\s*=\s*true|invoke-expression|\biex\b|\bexec\s*\(|\beval\s*\(|createobject\s*\(\s*['\"]wscript\.shell)"),
    ("encoded or obfuscated payload handling", r"(?i)(base64\.(b64decode|decodebytes)|frombase64string|atob\s*\(|fromcharcode|\beval\s*\(|\bexec\s*\(|\bxor\b.{0,40}(decode|decrypt)|chr\s*\(\s*\d+\s*\))"),
    ("persistence or autorun modification", r"(?i)(currentversion\\run|runonce|\\startup\\|schtasks\s+/create|new-scheduledtask|crontab|systemctl\s+enable|launchagents|launchdaemons|reg\s+add|autorun|service\s+create)"),
    ("sensitive file or system access", r"(?i)(/etc/shadow|sam.{0,20}database|lsass|\.ssh/id_|login data|cookies\.sqlite|keychain|credential manager|os\.walk\s*\(|glob\s*\(|read_bytes\s*\(|open\s*\()"),
    ("dangerous script or administrative command", r"(?i)(powershell(?:\.exe)?|cmd(?:\.exe)?\s+/c|wscript(?:\.exe)?|cscript(?:\.exe)?|mshta(?:\.exe)?|rundll32|regsvr32|certutil(?:\.exe)?|bitsadmin|chmod\s+\+x|bash\s+-c)"),
]


def analyze_script_text(content: str) -> dict:
    indicators = []
    for label, pattern in STATIC_CODE_INDICATORS:
        matches = []
        occurrences = 0
        for match in re.finditer(pattern, content):
            occurrences += 1
            if len(matches) < 25:
                matches.append(match)
        if matches:
            line_numbers = sorted({content.count("\n", 0, match.start()) + 1 for match in matches})
            record = {
                "indicator": label,
                "occurrences": occurrences,
                "line_numbers": line_numbers,
                "source_char_offsets": [match.start() for match in matches],
                "source_locations": [f"line {line}" for line in line_numbers],
            }
            _retain_static_match_source(
                record, matches[0].group(0), content.count("\n", 0, matches[0].start()) + 1,
                matches[0].start(),
            )
            indicators.append(record)

    return {
        "analysis_type": "static_source_and_script_analysis",
        "execution_performed": False,
        "content_preview": content[:10000],
        "suspicious_indicators": indicators,
        "suspicious": bool(indicators),
    }


def _validate_json_nesting(content: str) -> None:
    depth = 0
    in_string = False
    escaped = False
    for character in content:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > MAX_TEXT_NESTING_DEPTH:
                raise ValueError(
                    f"JSON nesting exceeded the configured {MAX_TEXT_NESTING_DEPTH}-level limit"
                )
        elif character in "]}":
            depth = max(0, depth - 1)


def _parse_xml_with_nesting_limit(content: str) -> None:
    parser = ElementTree.XMLPullParser(events=("start", "end"))
    depth = 0
    for start in range(0, len(content), 16 * 1024):
        check_file_processing_deadline()
        parser.feed(content[start:start + 16 * 1024])
        for event, element in parser.read_events():
            if event == "start":
                depth += 1
                if depth > MAX_TEXT_NESTING_DEPTH:
                    raise ValueError(
                        f"XML nesting exceeded the configured {MAX_TEXT_NESTING_DEPTH}-level limit"
                    )
            else:
                depth = max(0, depth - 1)
                element.clear()
    parser.close()
    for _event, _element in parser.read_events():
        pass


def validate_csv_structure_stream(file_path: str) -> dict:
    """Validate CSV syntax in rows without assembling the complete text file."""
    try:
        source_size = os.path.getsize(file_path)
        if source_size > MAX_TEXT_FILE_BYTES:
            return {
                "status": "partial",
                "rows_processed": 0,
                "limitation": (
                    f"CSV parser stopped at the {MAX_TEXT_FILE_BYTES:,}-byte input limit."
                ),
            }
        rows_processed = 0
        with open(file_path, "r", encoding="utf-8-sig", newline="") as source:
            reader = csv.reader(source, strict=True)
            for _row in reader:
                check_file_processing_deadline()
                if rows_processed >= MAX_CSV_URL_ROWS:
                    return {
                        "status": "partial",
                        "rows_processed": rows_processed,
                        "limitation": (
                            f"CSV validation reached the {MAX_CSV_URL_ROWS:,}-row limit."
                        ),
                    }
                rows_processed += 1
        return {
            "status": "completed",
            "rows_processed": rows_processed,
            "limitation": None,
        }
    except AnalysisBudgetExceeded:
        return {
            "status": "partial",
            "rows_processed": locals().get("rows_processed", 0),
            "limitation": "CSV validation stopped at the shared analysis deadline.",
        }
    except (OSError, UnicodeError, csv.Error) as error:
        return {
            "status": "failed",
            "rows_processed": locals().get("rows_processed", 0),
            "limitation": f"CSV extraction failed: {type(error).__name__}.",
        }


def analyze_text_content(content: str, extension: str) -> dict:
    """Apply bounded structured-data validation and static checks to text files."""
    result = analyze_script_text(content)
    if extension not in SCRIPT_EXTENSIONS:
        registry_write = re.compile(
            r"(?i)(?:\breg(?:\.exe)?\s+(?:add|delete)\b|"
            r"\b(?:new|set|remove)-itemproperty\b)"
            r".{0,160}\b(?:HKCU|HKLM|HKEY_CURRENT_USER|HKEY_LOCAL_MACHINE)\b"
            r"|\b(?:HKCU|HKLM|HKEY_CURRENT_USER|HKEY_LOCAL_MACHINE)\b"
            r".{0,160}\breg(?:\.exe)?\s+(?:add|delete)\b"
        )
        result["suspicious_indicators"] = [
            item for item in result.get("suspicious_indicators", [])
            if item.get("indicator") != "persistence or autorun modification"
            or registry_write.search(content)
        ]
        result["suspicious"] = bool(result["suspicious_indicators"])
    document_security_evidence = extract_suspicious_script_activity_evidence(content)
    if document_security_evidence:
        structured_findings = [
            finding
            for evidence_item in document_security_evidence
            for finding in evidence_item.get("structured_findings", [])
            if isinstance(finding, dict)
        ]
        result["document_security_evidence"] = document_security_evidence
        result["structured_findings"] = structured_findings
        existing_findings = list(result.get("suspicious_indicators", []))
        existing_keys = {
            (
                str(item.get("indicator_type") or item.get("indicator") or ""),
                str(item.get("matched_evidence") or ""),
            )
            for item in existing_findings
            if isinstance(item, dict)
        }
        for finding in structured_findings:
            key = (
                str(finding.get("indicator_type") or ""),
                str(finding.get("matched_evidence") or ""),
            )
            if key not in existing_keys:
                existing_findings.append(finding)
                existing_keys.add(key)
        result["suspicious_indicators"] = existing_findings
        result["suspicious"] = bool(result["suspicious_indicators"])
        result["observation_scope"] = "reported_in_document_text"
        result["independent_observation"] = False
    else:
        result["observation_scope"] = "content_observed_in_uploaded_file"
    result["suspicious_indicator_scope"] = result["observation_scope"]
    parser = None
    parse_error = False

    try:
        check_file_processing_deadline()
        if extension == ".json":
            parser = "json"
            _validate_json_nesting(content)
            json.loads(content)
        elif extension == ".xml":
            parser = "xml"
            # Avoid DTD and entity expansion rather than resolving active XML
            # declarations from untrusted input.
            if re.search(r"<!\s*(DOCTYPE|ENTITY)\b", content, re.IGNORECASE):
                raise ValueError("DTD and entity declarations are not accepted")
            _parse_xml_with_nesting_limit(content)
        elif extension == ".csv":
            parser = "csv"
            reader = csv.reader(io.StringIO(content), strict=True)
            for row_number, _ in enumerate(reader, start=1):
                check_file_processing_deadline()
                if row_number >= MAX_CSV_URL_ROWS:
                    result["parse_limit_reached"] = True
                    break
    except FileProcessingTimeLimit:
        result["parse_error"] = "Structured text validation exceeded the processing-time limit."
        parse_error = True
    except (json.JSONDecodeError, ElementTree.ParseError, csv.Error, ValueError):
        result["parse_error"] = f"The {parser or 'text'} structure is malformed or unsupported."
        parse_error = True

    if parser:
        result["structured_parser"] = parser
        result["structured_parse_status"] = "partial" if parse_error else "completed"
    if parse_error or result.get("parse_limit_reached"):
        result["analysis_status"] = "partial"
        result["suspicious_indicators"].append(
            f"{parser.upper()} structure was not completely validated."
            if parser
            else "Text processing did not complete within the configured time limit."
        )
        result["suspicious"] = True

    return result


def analyze_script(file_path: str) -> dict:
    extension = os.path.splitext(file_path)[1].lower()
    return inspect_text_file_stream(file_path, extension)["security_analysis"]


def extract_static_strings(file_path: str) -> list:
    """Extract bounded printable ASCII and UTF-16LE strings from a binary."""
    try:
        with open(file_path, "rb") as file:
            data = file.read(MAX_STATIC_STRINGS_BYTES)
    except OSError:
        return []

    candidates = re.findall(rb"[\x20-\x7e]{5,}", data)
    candidates.extend(
        match.replace(b"\x00", b"")
        for match in re.findall(rb"(?:[\x20-\x7e]\x00){5,}", data)
    )
    strings = []
    for candidate in candidates:
        check_file_processing_deadline()
        value = candidate.decode("ascii", errors="ignore").strip()
        if value and value not in strings:
            strings.append(value[:500])
        if len(strings) >= MAX_STATIC_STRINGS:
            break
    return strings


def _retain_binary_strings_after_parse_failure(file_path: str, result: dict) -> None:
    """Keep available evidence when a binary header/parser rejects the file."""
    strings = extract_static_strings(file_path)
    result["strings"] = strings[:100]
    result["urls_in_strings"] = [
        value for value in strings if re.search(r"https?://", value, re.IGNORECASE)
    ][:50]
    result["analysis_status"] = "partial"
    result["strings_fallback_performed"] = True
    result["message"] = (
        "The declared executable format could not be parsed. Bounded printable strings "
        "were retained as fallback evidence; header validation and executable inspection "
        "remain incomplete, and the file has not been determined safe."
    )


# ---------------------------------------------------------
# Executable static analysis
# ---------------------------------------------------------

def analyze_pe_file(file_path: str) -> dict:
    indicators = []

    result = {
        "analysis_type": "static_executable_analysis",
        "file_type": "unknown",
        "machine": None,
        "number_of_sections": None,
        "compile_timestamp": None,
        "imports": [],
        "sections": [],
        "suspicious_imports": [],
        "suspicious_indicators": indicators,
        "suspicious": False,
        "execution_performed": False,
    }

    suspicious_imports = {
        "virtualalloc",
        "virtualprotect",
        "writeprocessmemory",
        "createremotethread",
        "winexec",
        "shellexecutea",
        "shellexecutew",
        "urldownloadtofilea",
        "urldownloadtofilew",
        "internetopenurl",
        "internetreadfile",
        "createprocessa",
        "createprocessw"
    }

    if pefile is None:
        result["analysis_status"] = "partial"
        result["message"] = (
            "PE signature and bounded printable strings can be inspected, but PE headers and imports "
            "require the optional pefile package."
        )
        result["strings"] = extract_static_strings(file_path)[:100]
        result["suspicious"] = False
        return result

    pe = None
    try:
        pe = pefile.PE(file_path)

        result["file_type"] = "Windows PE"

        if pe.FILE_HEADER:
            result["machine"] = hex(
                pe.FILE_HEADER.Machine
            )

            result["number_of_sections"] = (
                pe.FILE_HEADER.NumberOfSections
            )
            result["compile_timestamp"] = (
                pe.FILE_HEADER.TimeDateStamp
            )

        # Import information.
        # Store DLL + function names so suspicious API detection
        # checks actual imported functions rather than DLL names.
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            import_entries = pe.DIRECTORY_ENTRY_IMPORT
            if len(import_entries) > 100:
                result["analysis_status"] = "partial"
            for entry in import_entries[:100]:
                dll_name = ""

                if entry.dll:
                    dll_name = entry.dll.decode(
                        errors="ignore"
                    )

                functions = []

                if len(entry.imports) > 500:
                    result["analysis_status"] = "partial"
                for imported in entry.imports[:500]:
                    function_name = None

                    if imported.name:
                        function_name = imported.name.decode(
                            errors="ignore"
                        )

                    functions.append(function_name)

                    if (
                        function_name
                        and function_name.lower()
                        in suspicious_imports
                    ):
                        result["suspicious_imports"].append(
                            f"{dll_name}!{function_name}"
                        )

                        indicators.append(
                            f"Potentially suspicious import: "
                            f"{dll_name}!{function_name}"
                        )

                result["imports"].append({
                    "dll": dll_name,
                    "functions": functions
                })

        # High entropy sections can sometimes indicate packing
        # or obfuscation. This is only a risk indicator.
        if len(pe.sections) > 200:
            result["analysis_status"] = "partial"
        for section in pe.sections[:200]:
            try:
                entropy = section.get_entropy()
                section_name = section.Name.decode(
                    errors="ignore"
                ).strip(chr(0))
                result["sections"].append({
                    "name": section_name,
                    "virtual_size": section.Misc_VirtualSize,
                    "raw_size": section.SizeOfRawData,
                    "entropy": round(entropy, 3),
                })

                if entropy > 7.2:
                    indicators.append(
                        f"High entropy section detected: "
                        f"{section_name}"
                    )

            except Exception:
                pass

        if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            result["resource_directory_present"] = True
            result["resource_entry_count"] = len(
                pe.DIRECTORY_ENTRY_RESOURCE.entries
            )

        strings = extract_static_strings(file_path)
        result["strings"] = strings[:100]
        result["urls_in_strings"] = [
            value for value in strings
            if re.search(r"https?://", value, re.IGNORECASE)
        ][:50]

        result["suspicious_imports"] = list(
            dict.fromkeys(result["suspicious_imports"])
        )

        result["suspicious"] = len(indicators) > 0

    except Exception as error:
        result["error"] = str(error)
        _retain_binary_strings_after_parse_failure(file_path, result)
    finally:
        if pe is not None:
            try:
                pe.close()
            except Exception:
                pass

    return result


def analyze_elf_file(file_path: str) -> dict:
    result = {
        "analysis_type": "static_elf_analysis",
        "file_type": "ELF",
        "bits": None,
        "endianness": None,
        "machine": None,
        "object_type": None,
        "entry_point": None,
        "sections": [],
        "imports": [],
        "suspicious_imports": [],
        "suspicious_indicators": [],
        "strings": [],
        "execution_performed": False,
        "suspicious": False,
    }
    try:
        with open(file_path, "rb") as file:
            header = file.read(64)
        if len(header) < 52 or header[:4] != b"\x7fELF":
            raise ValueError("Invalid or truncated ELF header")

        elf_class = header[4]
        data_encoding = header[5]
        if elf_class not in (1, 2) or data_encoding not in (1, 2):
            raise ValueError("Unsupported ELF class or byte order")

        endian = "<" if data_encoding == 1 else ">"
        result["bits"] = 32 if elf_class == 1 else 64
        result["endianness"] = "little" if endian == "<" else "big"
        result["object_type"], result["machine"] = struct.unpack(
            endian + "HH", header[16:20]
        )
        if elf_class == 1:
            result["entry_point"] = struct.unpack(endian + "I", header[24:28])[0]
        else:
            if len(header) < 64:
                raise ValueError("Truncated 64-bit ELF header")
            result["entry_point"] = struct.unpack(endian + "Q", header[24:32])[0]

        try:
            from elftools.elf.elffile import ELFFile

            with open(file_path, "rb") as file:
                elf = ELFFile(file)
                result["object_type"] = elf.header.get("e_type", result["object_type"])
                result["machine"] = elf.header.get("e_machine", result["machine"])
                result["entry_point"] = elf.header.get("e_entry", result["entry_point"])
                for section_index, section in enumerate(elf.iter_sections()):
                    if section_index >= 200:
                        result["analysis_status"] = "partial"
                        break
                    result["sections"].append({
                        "name": section.name,
                        "type": str(section.header.get("sh_type", "unknown")),
                        "size_bytes": section.header.get("sh_size", 0),
                        "flags": section.header.get("sh_flags", 0),
                    })
                    if section.name != ".dynsym" or not hasattr(section, "iter_symbols"):
                        continue
                    suspicious_import_names = {
                        "system", "execve", "popen", "ptrace", "mprotect",
                        "dlopen", "socket", "connect", "setuid", "seteuid"
                    }
                    for symbol_index, symbol in enumerate(section.iter_symbols()):
                        if symbol_index >= 2000:
                            result["analysis_status"] = "partial"
                            break
                        name = symbol.name
                        if symbol.entry.get("st_shndx") != "SHN_UNDEF" or not name:
                            continue
                        result["imports"].append(name)
                        if name.lower() in suspicious_import_names:
                            result["suspicious_imports"].append(name)
                            result["suspicious_indicators"].append(
                                f"Potentially sensitive ELF import: {name}"
                            )
        except ImportError:
            result["analysis_status"] = "partial"
            result["message"] = (
                "ELF header and strings were inspected; section and import details "
                "require the optional pyelftools package."
            )

        strings = extract_static_strings(file_path)
        result["strings"] = strings[:100]
        suspicious_terms = re.compile(
            r"(?i)(/bin/(?:sh|bash)|curl\s|wget\s|/etc/shadow|password|credential|base64|https?://)"
        )
        result["suspicious_indicators"].extend([
            f"Suspicious-looking static string: {value[:180]}"
            for value in strings
            if suspicious_terms.search(value)
        ][:50])
        result["suspicious_imports"] = list(dict.fromkeys(result["suspicious_imports"]))
        result["imports"] = list(dict.fromkeys(result["imports"]))[:1000]
        result["suspicious"] = bool(result["suspicious_indicators"])
    except Exception as error:
        result["error"] = str(error)
        _retain_binary_strings_after_parse_failure(file_path, result)
    return result


def analyze_macho_file(file_path: str) -> dict:
    result = {
        "analysis_type": "static_macho_analysis",
        "file_type": "Mach-O",
        "bits": None,
        "machine": None,
        "object_type": None,
        "load_command_count": None,
        "suspicious_indicators": [],
        "strings": [],
        "execution_performed": False,
        "suspicious": False,
    }
    try:
        with open(file_path, "rb") as file:
            header = file.read(32)
        magic = header[:4]
        formats = {
            b"\xfe\xed\xfa\xce": (">", 32),
            b"\xce\xfa\xed\xfe": ("<", 32),
            b"\xfe\xed\xfa\xcf": (">", 64),
            b"\xcf\xfa\xed\xfe": ("<", 64),
        }
        if magic in formats:
            endian, bits = formats[magic]
            result["bits"] = bits
            result["machine"] = struct.unpack(endian + "I", header[4:8])[0]
            result["object_type"] = struct.unpack(endian + "I", header[12:16])[0]
            result["load_command_count"] = struct.unpack(endian + "I", header[16:20])[0]
        elif magic in {b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"}:
            endian = ">" if magic in {b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"} else "<"
            result["file_type"] = "Fat Mach-O"
            result["architecture_count"] = struct.unpack(endian + "I", header[4:8])[0]
        else:
            raise ValueError("Invalid Mach-O header")

        strings = extract_static_strings(file_path)
        result["strings"] = strings[:100]
        suspicious_terms = re.compile(
            r"(?i)(/bin/(?:sh|bash)|curl\s|wget\s|/etc/shadow|password|credential|base64|https?://)"
        )
        result["suspicious_indicators"] = [
            f"Suspicious-looking static string: {value[:180]}"
            for value in strings
            if suspicious_terms.search(value)
        ][:50]
        result["suspicious"] = bool(result["suspicious_indicators"])
    except Exception as error:
        result["error"] = str(error)
        _retain_binary_strings_after_parse_failure(file_path, result)
    return result


def analyze_wasm_file(file_path: str) -> dict:
    result = {
        "analysis_type": "static_wasm_analysis",
        "file_type": "WebAssembly",
        "version": None,
        "strings": [],
        "urls_in_strings": [],
        "suspicious_indicators": [],
        "execution_performed": False,
        "suspicious": False,
    }
    try:
        with open(file_path, "rb") as file:
            header = file.read(8)
        if len(header) != 8 or header[:4] != b"\x00asm":
            raise ValueError("Invalid or truncated WebAssembly header")
        result["version"] = struct.unpack("<I", header[4:8])[0]
        strings = extract_static_strings(file_path)
        result["strings"] = strings[:100]
        result["urls_in_strings"] = [
            value for value in strings
            if re.search(r"https?://", value, re.IGNORECASE)
        ][:50]
        suspicious_terms = re.compile(
            r"(?i)(credential|password|cookie|/etc/shadow|powershell|cmd\.exe|download|https?://)"
        )
        result["suspicious_indicators"] = [
            f"Suspicious-looking static string: {value[:180]}"
            for value in strings if suspicious_terms.search(value)
        ][:50]
        result["suspicious"] = bool(result["suspicious_indicators"])
    except Exception as error:
        result["error"] = str(error)
        _retain_binary_strings_after_parse_failure(file_path, result)
    return result


# ---------------------------------------------------------
# Archive inspection
# ---------------------------------------------------------

def _archive_path_is_unsafe(member_name: str) -> bool:
    return unsafe_member_name(member_name)


def _zip_member_encryption_metadata(archive: zipfile.ZipFile, member: zipfile.ZipInfo) -> dict:
    """Read central and local ZIP flags and reject contradictory encryption metadata."""
    central_flags = int(member.flag_bits)
    archive_stream = archive.fp
    if archive_stream is None:
        raise zipfile.BadZipFile("ZIP archive stream is unavailable.")

    previous_position = archive_stream.tell()
    try:
        archive_stream.seek(member.header_offset)
        local_header = archive_stream.read(zipfile.sizeFileHeader)
    finally:
        archive_stream.seek(previous_position)

    if (
        len(local_header) != zipfile.sizeFileHeader
        or local_header[:4] != zipfile.stringFileHeader
    ):
        raise zipfile.BadZipFile("ZIP member local file header is missing or invalid.")

    local_flags = struct.unpack_from("<H", local_header, 6)[0]
    central_encryption_flags = central_flags & ZIP_ENCRYPTION_FLAG_MASK
    local_encryption_flags = local_flags & ZIP_ENCRYPTION_FLAG_MASK
    flags_consistent = central_encryption_flags == local_encryption_flags
    return {
        "central_directory_flag_bits": central_flags,
        "local_header_flag_bits": local_flags,
        "central_directory_encryption_flags": central_encryption_flags,
        "local_header_encryption_flags": local_encryption_flags,
        "flags_consistent": flags_consistent,
        "encrypted": bool(central_encryption_flags) and flags_consistent,
    }


def _analyze_archive_member(
    member_name: str,
    stream,
    depth: int,
    byte_limit: int = MAX_ARCHIVE_MEMBER_BYTES,
    declared_size_bytes: int | None = None,
    expansion_accounted: bool = False,
) -> tuple[dict, str]:
    """Copy one bounded member to a random temp file and inspect it statically."""
    extension = os.path.splitext(PurePosixPath(member_name).name)[1].lower()
    if not re.fullmatch(r"\.[a-z0-9]{1,12}", extension):
        extension = ""

    temp_path = None
    copied = 0
    scan_bytes_accounted = False
    safe_limit = max(0, min(MAX_ARCHIVE_MEMBER_BYTES, byte_limit))
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", suffix=extension, delete=False
        ) as temporary:
            temp_path = temporary.name
            while copied < safe_limit:
                check_file_processing_deadline()
                chunk = stream.read(min(64 * 1024, safe_limit - copied))
                if not chunk:
                    break
                copied += len(chunk)
                temporary.write(chunk)

        scan_budget = _ACTIVE_ARCHIVE_SCAN_BUDGET.get()
        if scan_budget is not None:
            scan_budget["uncompressed_bytes_inspected"] += copied
            if not expansion_accounted:
                scan_budget["uncompressed_bytes_expanded"] = scan_budget.get("uncompressed_bytes_expanded", 0) + copied
            scan_bytes_accounted = True
        nested = _analyze_file(temp_path, depth + 1, display_filename=member_name)
        nested_info = nested.get("file_info", {})
        nested_security = nested.get("security_analysis") or {}
        member_truncated = (
            declared_size_bytes is not None
            and copied < declared_size_bytes
        )
        member_size_mismatch = (
            declared_size_bytes is not None
            and copied != declared_size_bytes
        )
        if declared_size_bytes is None and safe_limit > 0 and copied >= safe_limit:
            # Do not decompress a probe byte past the shared expanded-byte
            # limit. Without declared size metadata, a full prefix at the cap
            # must be treated conservatively as potentially truncated.
            member_truncated = True
        reported_size = (
            declared_size_bytes
            if declared_size_bytes is not None
            else None if member_truncated else copied
        )
        nested_status = nested.get("analysis_status", "analyzed")
        record = {
            "filename": member_name,
            "inspected_bytes": copied,
            "size_bytes": reported_size,
            "analysis_status": "partial" if member_truncated or member_size_mismatch else nested_status,
            "category": nested.get("category", "unknown"),
            "content_extraction": nested.get("content_extraction", {}),
            "file_info": {
                key: nested_info.get(key)
                for key in ("extension", "size_bytes", "mime_type", "detected_type", "sha256")
            },
            "security_analysis": nested_security,
            "normalized_findings": nested.get("normalized_findings", []),
            "extracted_text": nested.get("extracted_text", ""),
            "content_extraction_details": nested.get("content_extraction_details", {}),
            "urls": nested.get("urls", []),
            "extraction_status": "partial" if member_truncated or member_size_mismatch else "extracted",
            "extracted_bytes": copied,
        }
        if isinstance(nested.get("log_analysis"), dict):
            # Preserve scanner identities, source events and the child hash.
            # A historical log must not become a flattened document request.
            record["log_analysis"] = nested["log_analysis"]
        record["file_info"]["size_bytes"] = reported_size
        member_limit_message = None
        if member_truncated:
            member_limit_message = (
                (
                    f"Inspected {copied:,} of {declared_size_bytes:,} uncompressed bytes "
                    "from this archive member; the remaining bytes were not inspected."
                )
                if declared_size_bytes is not None
                else (
                    f"Inspected a bounded prefix of {copied:,} decompressed bytes from this "
                    "archive member; additional content could not be checked within the configured limit."
                )
            )
            record["message"] = member_limit_message
            record["analysis_status"] = "partial"
        elif member_size_mismatch:
            record["message"] = (
                f"Read {copied:,} uncompressed bytes, but archive metadata declared "
                f"{declared_size_bytes:,}; this member may be corrupted."
            )
            record["analysis_status"] = "partial"
        if nested_security.get("message"):
            record["message"] = (
                f"{record.get('message', '')} {nested_security['message']}"
            ).strip()
        if nested.get("error"):
            record["error"] = nested["error"]
        member_text = nested.get("extracted_text", "")
        if isinstance(nested.get("log_analysis"), dict):
            member_text = ""
        if member_truncated:
            marker = (
                f"\n[Archive member extraction truncated after {copied:,} "
                f"of {declared_size_bytes:,} uncompressed bytes.]"
                if declared_size_bytes is not None
                else (
                    f"\n[Archive member extraction stopped after a bounded "
                    f"{copied:,}-byte prefix; additional content was not checked.]"
                )
            )
            member_text = f"{member_text.rstrip()}{marker}"
        return record, member_text
    except FileProcessingTimeLimit as error:
        return {
            "filename": member_name,
            "analysis_status": "skipped_deadline",
            "failure_reason": "processing_deadline",
            "error": str(error),
            "message": "The analysis time limit expired before this archive member could be fully inspected.",
            "inspected_bytes": copied,
            "size_bytes": declared_size_bytes,
        }, ""
    except NotImplementedError as error:
        return {
            "filename": member_name,
            "analysis_status": "unsupported",
            "error": str(error),
            "message": (
                "This archive member uses a compression or extraction method that "
                "is not supported by the analyzer."
            ),
            "inspected_bytes": copied,
            "size_bytes": declared_size_bytes,
        }, ""
    except Exception as error:
        return {
            "filename": member_name,
            "analysis_status": "failed",
            "error": str(error),
            "message": "Archive member extraction or static analysis failed; its contents were not fully inspected.",
            "inspected_bytes": copied,
            "size_bytes": declared_size_bytes,
        }, ""
    finally:
        scan_budget = _ACTIVE_ARCHIVE_SCAN_BUDGET.get()
        if scan_budget is not None and not scan_bytes_accounted:
            scan_budget["uncompressed_bytes_inspected"] += copied
            if not expansion_accounted:
                scan_budget["uncompressed_bytes_expanded"] = scan_budget.get("uncompressed_bytes_expanded", 0) + copied
        if temp_path and os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass


def _new_archive_result(archive_format: str) -> dict:
    return {
        "analysis_type": "recursive_static_archive_analysis",
        "archive_format": archive_format,
        "member_count": 0,
        "member_count_known": False,
        "members_analyzed": [],
        "limitations": [],
        "suspicious_indicators": [],
        "suspicious": False,
        "execution_performed": False,
    }


def _finish_archive_result(result: dict) -> dict:
    result["suspicious_indicators"] = list(dict.fromkeys(result["suspicious_indicators"]))
    result["suspicious"] = bool(result["suspicious_indicators"])
    records = result.get("members_analyzed", [])
    file_records = [
        record
        for record in records
        if isinstance(record, dict) and record.get("analysis_status") != "directory"
    ]
    measured_total_available = sum(
        max(0, int(record.get("size_bytes") or 0))
        for record in file_records
        if record.get("size_bytes") is not None
    )
    unknown_size_count = sum(
        record.get("size_bytes") is None
        for record in file_records
    )
    total_inspected = sum(
        max(0, int(record.get("inspected_bytes") or 0))
        for record in file_records
    )
    complete_member_statuses = {"analyzed", "complete"}
    processed_incomplete_count = sum(
        record.get("analysis_status") not in complete_member_statuses
        or bool(record.get("error"))
        for record in file_records
    )
    processed_inspected_count = sum(
        record.get("analysis_status") in complete_member_statuses
        and not record.get("error")
        for record in file_records
    )
    processed_encrypted_count = sum(
        record.get("analysis_status") in {
            "encrypted", "encrypted_metadata_only", "encrypted_not_inspected"
        }
        for record in file_records
    )
    unsupported_statuses = {"unsupported", "unsupported_compression", "metadata_only"}
    skipped_count = sum(
        str(record.get("analysis_status") or "").startswith("skipped_")
        or record.get("analysis_status") in {"not_followed", "symlink_not_followed"}
        for record in file_records
    )
    failed_count = sum(
        record.get("analysis_status") in {"failed", "unsupported_or_corrupt"}
        or (
            bool(record.get("error"))
            and record.get("analysis_status") not in unsupported_statuses
        )
        for record in file_records
    )
    measured_directory_count = sum(
        record.get("analysis_status") == "directory"
        for record in records
        if isinstance(record, dict)
    )
    directory_count = result.get("directory_count", measured_directory_count)
    discovered_lower_bound = max(
        0,
        result.get("member_count", len(records)) - directory_count,
    )
    discovered_count = discovered_lower_bound if result.get("member_count_known") else None
    regular_file_count = result.get("regular_file_members_count", discovered_lower_bound)
    omitted_file_count = max(
        0,
        discovered_lower_bound - len(file_records),
    )
    result["archive_entry_count"] = result.get("member_count", len(records))
    result["directory_count"] = directory_count
    result["regular_file_members_count"] = regular_file_count
    result["members_inspected_count"] = processed_inspected_count
    result["members_incomplete_count"] = processed_incomplete_count + omitted_file_count
    if result.get("archive_format") == "zip":
        # ZIP encryption is counted only after both per-entry headers have been
        # checked. Entries beyond the ZIP entry limit have no verified outcome.
        result["members_encrypted_count"] = processed_encrypted_count
        result["members_skipped_count"] = skipped_count + omitted_file_count
    else:
        # Preserve parser-reported encryption metadata when member content
        # cannot be inspected, including password-protected RAR and 7z.
        result["members_encrypted_count"] = max(
            processed_encrypted_count,
            int(result.get("members_encrypted_count", 0) or 0),
        )
        result["members_skipped_count"] = skipped_count + max(
            0,
            omitted_file_count - int(result.get("unprocessed_encrypted_count", 0) or 0),
        )
    result["members_failed_count"] = failed_count
    result["members_supported_count"] = sum(
        record.get("category") not in {None, "unknown", "unsupported"}
        and record.get("analysis_status") not in unsupported_statuses
        for record in file_records
    )
    result["members_extracted_count"] = sum(
        record.get("extraction_status") == "extracted" for record in file_records
    )
    result.setdefault("total_expanded_bytes", sum(
        max(0, int(record.get("expanded_bytes", record.get("extracted_bytes", 0)) or 0))
        for record in file_records
    ))
    accounting = {
        "discovered_members": discovered_count,
        "discovered_members_lower_bound": discovered_lower_bound,
        "count_known": bool(result.get("member_count_known")),
        "fully_inspected": 0,
        "partially_inspected": 0,
        "encrypted": 0,
        "unsupported": 0,
        "skipped": 0,
        "failed": 0,
        "not_inspected_due_to_deadline_or_limit": 0,
    }
    complete_statuses = {"analyzed", "complete"}
    for record in file_records:
        status = str(record.get("analysis_status") or "").lower()
        detail = str(record.get("error") or record.get("message") or "").lower()
        if "deadline" in status or "deadline" in detail or status.startswith("skipped_"):
            accounting["not_inspected_due_to_deadline_or_limit"] += 1
        if status in {
            "encrypted", "encrypted_metadata_only", "encrypted_not_inspected"
        }:
            accounting["encrypted"] += 1
        elif status in complete_statuses and not record.get("error"):
            accounting["fully_inspected"] += 1
        elif status in unsupported_statuses:
            accounting["unsupported"] += 1
        elif status.startswith("skipped_") or status in {"not_followed", "symlink_not_followed"}:
            accounting["skipped"] += 1
        elif (
            status in {"failed", "unsupported_or_corrupt"}
            or (
                record.get("error")
                and status not in unsupported_statuses
            )
        ):
            accounting["failed"] += 1
        elif status in {"partial", "incomplete", "truncated", "unreadable"}:
            accounting["partially_inspected"] += 1
        else:
            accounting["partially_inspected"] += 1

    if result.get("member_count_known") and omitted_file_count:
        omitted_not_inspected = omitted_file_count
        if result.get("archive_format") != "zip":
            omitted_encrypted = min(
                omitted_not_inspected,
                int(result.get("unprocessed_encrypted_count", 0) or 0),
            )
            accounting["encrypted"] += omitted_encrypted
            omitted_not_inspected -= omitted_encrypted
        accounting["not_inspected_due_to_deadline_or_limit"] += omitted_not_inspected
        if not result.get("deadline_reached"):
            accounting["skipped"] += omitted_not_inspected
    if not result.get("member_count_known"):
        accounting["not_inspected_due_to_deadline_or_limit"] = None
    if result.get("member_encryption_status_known") is False:
        # A 7z container can require a password without its public metadata
        # identifying which members are encrypted. Preserve that uncertainty.
        result["members_encrypted_count"] = None
        accounting["encrypted"] = None
    result["members_discovered_count"] = accounting["discovered_members"]
    result["members_partial_count"] = accounting["partially_inspected"]
    result["members_unsupported_count"] = accounting["unsupported"]
    result["members_not_inspected_due_to_deadline_or_limit_count"] = accounting[
        "not_inspected_due_to_deadline_or_limit"
    ]
    result["archive_accounting"] = accounting
    result["total_uncompressed_bytes_available"] = result.get(
        "total_uncompressed_bytes_available",
        measured_total_available,
    )
    total_available = result["total_uncompressed_bytes_available"]
    result["total_uncompressed_bytes_inspected"] = total_inspected
    if (
        result.get("analysis_status") in {None, "analyzed", "complete"}
        and result.get("member_count_known")
        and regular_file_count == 0
    ):
        result["content_inspection"] = "structure_only_no_regular_files"
        if result["archive_entry_count"] == 0:
            result["message"] = (
                "Archive structure was fully enumerated. The archive is empty and contains no file contents to inspect."
            )
        else:
            result["message"] = (
                f"Archive structure was fully enumerated across {result['archive_entry_count']} entries, "
                f"including {directory_count} directories; it contains no regular files to inspect."
            )
    if (
        result.get("analysis_status") in {"partial", "unsupported_or_corrupt"}
        and result.get("member_count_known")
    ):
        coverage = (
            f"covering {total_inspected:,} of {total_available:,} declared uncompressed bytes"
            if not unknown_size_count
            else (
                f"inspecting {total_inspected:,} uncompressed bytes; the total is unknown "
                f"for {unknown_size_count} member(s)"
            )
        )
        result["message"] = (
            f"Inspected {processed_inspected_count} of {discovered_lower_bound} non-directory archive member(s) "
            f"across {result['archive_entry_count']} entries, including {directory_count} directories; "
            f"{coverage}. "
            + (
                "Encrypted-member count unknown, "
                if result["members_encrypted_count"] is None
                else f"{result['members_encrypted_count']} encrypted, "
            )
            + f"{result['members_unsupported_count']} unsupported, "
            f"{result['members_skipped_count']} skipped, {failed_count} failed, and "
            f"{result['members_incomplete_count']} incomplete. "
            "The archive is not fully inspected; do not treat it as safe."
        )
    return result


def _merge_archive_member_findings(result: dict, record: dict) -> None:
    nested_security = record.get("security_analysis") or {}
    nested_indicators = nested_security.get("suspicious_indicators", [])
    for indicator in nested_indicators:
        if isinstance(indicator, dict):
            indicator = indicator.get("indicator") or str(indicator)
        result["suspicious_indicators"].append(
            f"{record.get('filename', 'Archive member')}: {indicator}"
        )
    if nested_security.get("suspicious") and not nested_indicators:
        result["suspicious_indicators"].append(
            f"Archive member has suspicious static findings: {record.get('filename', 'unknown')}"
        )
    if (
        record.get("analysis_status") not in {"analyzed", "complete", "directory"}
        or record.get("error")
    ):
        result["analysis_status"] = "partial"


def analyze_zip_archive(file_path: str, depth: int = 0) -> dict:
    result = _new_archive_result("zip")
    extracted_text = []
    extracted_text_chars = 0
    total_uncompressed = 0
    deep_analysis_count = 0

    if depth >= MAX_ARCHIVE_DEPTH:
        result["analysis_status"] = "partial"
        result["limitations"].append(
            "Nested archive depth limit reached; deeper content was not inspected."
        )
        return _finish_archive_result(result)

    try:
        with zipfile.ZipFile(file_path, "r") as archive:
            members = archive.infolist()
            result["member_count"] = len(members)
            result["member_count_known"] = True
            result["directory_count"] = sum(member.is_dir() for member in members)
            result["regular_file_members_count"] = len(members) - result["directory_count"]
            result["total_uncompressed_bytes_available"] = sum(
                max(0, member.file_size)
                for member in members
                if not member.is_dir()
            )
            file_member_count = result["regular_file_members_count"]
            completed_member_outcomes = 0
            fully_inspected_members = 0

            def report_member_outcome(record: dict) -> None:
                nonlocal completed_member_outcomes, fully_inspected_members
                completed_member_outcomes += 1
                if record.get("analysis_status") in {"analyzed", "complete"} and not record.get("error"):
                    fully_inspected_members += 1
                _report_archive_progress(
                    f"ZIP depth {depth + 1}: processed {completed_member_outcomes} of "
                    f"{file_member_count} file members; {fully_inspected_members} fully inspected."
                )

            _report_archive_progress(
                f"ZIP depth {depth + 1}: enumerated {len(members)} entries, including "
                f"{result['directory_count']} directories and {file_member_count} files."
            )
            if len(members) > MAX_ARCHIVE_MEMBERS:
                result["analysis_status"] = "partial"
                result["limitations"].append(
                    f"Archive has {len(members)} members; only the first {MAX_ARCHIVE_MEMBERS} were considered."
                )

            file_number = 0
            for member in members[:MAX_ARCHIVE_MEMBERS]:
                check_file_processing_deadline()
                name = member.filename
                record = {
                    "filename": name,
                    "size_bytes": member.file_size,
                    "compressed_size_bytes": member.compress_size,
                }
                result["members_analyzed"].append(record)

                if _archive_path_is_unsafe(name):
                    result["suspicious_indicators"].append(
                        f"Archive contains a path traversal or absolute path entry: {name}"
                    )
                    record["analysis_status"] = "skipped_unsafe_path"
                    record["message"] = "Unsafe archive path rejected; member was not extracted."
                    result["analysis_status"] = "partial"
                    continue
                if member.is_dir():
                    record["analysis_status"] = "directory"
                    continue
                mode = (member.external_attr >> 16) & 0o170000
                is_symlink = mode == 0o120000
                if is_symlink:
                    result["suspicious_indicators"].append(
                        f"Archive contains a symbolic-link entry: {name}"
                    )
                file_number += 1
                _report_archive_progress(
                    f"ZIP depth {depth + 1}: processing file member {file_number} of "
                    f"{file_member_count}: {name[:140]}"
                )
                try:
                    encryption_metadata = _zip_member_encryption_metadata(archive, member)
                    record["encryption_metadata"] = encryption_metadata
                except Exception as error:
                    record["analysis_status"] = "failed"
                    record["failure_reason"] = "invalid_member_metadata"
                    record["error"] = str(error)
                    record["message"] = (
                        "The member local header could not be validated, so encryption and "
                        "content readability could not be determined."
                    )
                    result["analysis_status"] = "partial"
                    result["limitations"].append(
                        f"ZIP member metadata could not be validated: {name}"
                    )
                    report_member_outcome(record)
                    continue
                if not encryption_metadata["flags_consistent"]:
                    record["analysis_status"] = "failed"
                    record["failure_reason"] = "inconsistent_encryption_flags"
                    record["error"] = (
                        "Central-directory and local-header encryption flags disagree."
                    )
                    record["message"] = (
                        "The ZIP member has inconsistent encryption metadata and was not opened."
                    )
                    result["analysis_status"] = "partial"
                    result["limitations"].append(
                        f"Inconsistent ZIP encryption flags; member was not inspected: {name}"
                    )
                    report_member_outcome(record)
                    continue
                if encryption_metadata["encrypted"]:
                    record["analysis_status"] = "encrypted_not_inspected"
                    record["message"] = (
                        "This member is marked encrypted in both ZIP headers; no authorized "
                        "password was available, so its content was not inspected."
                    )
                    result["analysis_status"] = "partial"
                    result["limitations"].append(
                        f"Encrypted archive member could not be inspected: {name}"
                    )
                    report_member_outcome(record)
                    continue
                if is_symlink:
                    record["analysis_status"] = "not_followed"
                    result["analysis_status"] = "partial"
                    report_member_outcome(record)
                    continue
                supported_compression_methods = {
                    zipfile.ZIP_STORED,
                    zipfile.ZIP_DEFLATED,
                    zipfile.ZIP_BZIP2,
                    zipfile.ZIP_LZMA,
                }
                if member.compress_type not in supported_compression_methods:
                    record["analysis_status"] = "unsupported_compression"
                    record["message"] = (
                        f"ZIP compression method {member.compress_type} is not supported; "
                        "this member's contents were not inspected."
                    )
                    result["limitations"].append(
                        f"Unsupported ZIP compression method {member.compress_type}: {name}"
                    )
                    result["analysis_status"] = "partial"
                    report_member_outcome(record)
                    continue
                if (
                    (member.file_size > 0 and member.compress_size == 0)
                    or (
                        member.compress_size > 0
                        and member.file_size / member.compress_size > 1000
                    )
                ):
                    record["analysis_status"] = "skipped_compression_ratio"
                    result["analysis_status"] = "partial"
                    result["suspicious_indicators"].append(
                        f"Archive member has an extreme compression ratio: {name}"
                    )
                    report_member_outcome(record)
                    continue
                remaining_budget = _archive_remaining_bytes(total_uncompressed)
                if remaining_budget <= 0:
                    record["analysis_status"] = "skipped_total_size_limit"
                    result["analysis_status"] = "partial"
                    report_member_outcome(record)
                    continue
                if (
                    deep_analysis_count >= MAX_ARCHIVE_DEEP_ANALYSIS_MEMBERS
                    or _archive_member_scan_limit_reached()
                ):
                    record["analysis_status"] = "skipped_member_analysis_limit"
                    result["analysis_status"] = "partial"
                    report_member_outcome(record)
                    continue
                deep_analysis_count += 1
                _record_archive_member_scan()

                try:
                    with archive.open(member, "r") as member_stream:
                        nested_record, member_text = _analyze_archive_member(
                            name,
                            member_stream,
                            depth,
                            min(MAX_ARCHIVE_MEMBER_BYTES, remaining_budget),
                            declared_size_bytes=member.file_size,
                        )
                    record.update(nested_record)
                    _merge_archive_member_findings(result, record)
                    total_uncompressed += nested_record.get("inspected_bytes", 0)
                    if member_text and extracted_text_chars < MAX_EXTRACTED_TEXT_CHARS:
                        section = f"[ARCHIVE MEMBER: {name}]\n{member_text}"
                        remaining_text = MAX_EXTRACTED_TEXT_CHARS - extracted_text_chars
                        extracted_text.append(section[:remaining_text])
                        extracted_text_chars += min(len(section), remaining_text)
                except NotImplementedError as error:
                    record["analysis_status"] = "unsupported_compression"
                    record["error"] = str(error)
                    record["message"] = (
                        f"ZIP compression method {member.compress_type} is not supported; "
                        "this member's contents were not inspected."
                    )
                    result["limitations"].append(
                        f"Unsupported ZIP compression method {member.compress_type}: {name}"
                    )
                    result["analysis_status"] = "partial"
                except Exception as error:
                    record["analysis_status"] = "failed"
                    record["failure_reason"] = "member_extraction_failed"
                    record["error"] = str(error)
                    record["message"] = "Archive member extraction failed; this member was not fully inspected."
                    result["analysis_status"] = "partial"
                report_member_outcome(record)

        result["total_uncompressed_bytes_inspected"] = total_uncompressed
        if extracted_text:
            result["extracted_text"] = "\n\n".join(extracted_text)[:MAX_EXTRACTED_TEXT_CHARS]
    except Exception as error:
        if isinstance(error, AnalysisBudgetExceeded) or "deadline" in str(error).lower():
            result["analysis_status"] = "partial"
            result["deadline_reached"] = True
        else:
            result["analysis_status"] = "unsupported_or_corrupt"
        result["error"] = str(error)
        result["limitations"].append(
            "Archive structure could not be safely inspected."
        )
        if result.get("member_count_known"):
            _report_archive_progress(
                f"ZIP depth {depth + 1}: inspection stopped before all members were processed."
            )

    return _finish_archive_result(result)


def analyze_tar_archive(file_path: str, depth: int = 0) -> tuple[dict, str]:
    result = _new_archive_result("tar")
    extracted_text = []
    extracted_text_chars = 0
    total_uncompressed = 0
    deep_analysis_count = 0

    if depth >= MAX_ARCHIVE_DEPTH:
        result["analysis_status"] = "partial"
        result["limitations"].append(
            "Nested archive depth limit reached; deeper content was not inspected."
        )
        return _finish_archive_result(result), ""

    try:
        with tarfile.open(file_path, mode="r:*") as archive:
            members = []
            truncated_member_list = False
            for member in archive:
                if len(members) >= MAX_ARCHIVE_MEMBERS:
                    truncated_member_list = True
                    break
                members.append(member)
            result["member_count"] = len(members)
            result["member_count_known"] = not truncated_member_list
            result["directory_count"] = sum(member.isdir() for member in members)
            result["regular_file_members_count"] = sum(member.isfile() for member in members)
            result["total_uncompressed_bytes_available"] = sum(
                max(0, member.size) for member in members if member.isfile()
            )
            if truncated_member_list:
                result["analysis_status"] = "partial"
                result["limitations"].append(
                    f"Archive enumeration reached the {MAX_ARCHIVE_MEMBERS}-entry limit; additional entries were not counted or inspected."
                )
                result["message"] = result["limitations"][-1]

            for member in members[:MAX_ARCHIVE_MEMBERS]:
                check_file_processing_deadline()
                name = member.name
                extension = os.path.splitext(name)[1].lower()
                record = {
                    "filename": name,
                    "size_bytes": member.size,
                    "member_type": "regular_file" if member.isfile() else "non_regular",
                }
                result["members_analyzed"].append(record)

                if _archive_path_is_unsafe(name):
                    result["suspicious_indicators"].append(
                        f"Archive contains a path traversal or absolute path entry: {name}"
                    )
                    record["analysis_status"] = "skipped_unsafe_path"
                    result["analysis_status"] = "partial"
                    continue
                if extension in EXECUTABLE_EXTENSIONS:
                    record["member_type_hint"] = "executable_or_binary"
                if extension in SCRIPT_EXTENSIONS:
                    record["member_type_hint"] = "source_or_script"
                if member.isdir():
                    record["analysis_status"] = "directory"
                    continue
                if not member.isfile():
                    if member.issym() or member.islnk() or member.isdev():
                        result["suspicious_indicators"].append(
                            f"Archive contains a link or device entry that was not followed: {name}"
                        )
                    record["analysis_status"] = "not_followed"
                    continue
                remaining_budget = _archive_remaining_bytes(total_uncompressed)
                if remaining_budget <= 0:
                    record["analysis_status"] = "skipped_total_size_limit"
                    result["analysis_status"] = "partial"
                    continue
                if (
                    deep_analysis_count >= MAX_ARCHIVE_DEEP_ANALYSIS_MEMBERS
                    or _archive_member_scan_limit_reached()
                ):
                    record["analysis_status"] = "skipped_member_analysis_limit"
                    result["analysis_status"] = "partial"
                    continue
                deep_analysis_count += 1
                _record_archive_member_scan()

                member_stream = archive.extractfile(member)
                if member_stream is None:
                    record["analysis_status"] = "unreadable"
                    record["error"] = "TAR member content could not be read."
                    continue
                with member_stream:
                    nested_record, member_text = _analyze_archive_member(
                        name,
                        member_stream,
                        depth,
                        min(MAX_ARCHIVE_MEMBER_BYTES, remaining_budget),
                        declared_size_bytes=member.size,
                    )
                record.update(nested_record)
                _merge_archive_member_findings(result, record)
                total_uncompressed += nested_record.get("inspected_bytes", 0)
                if member_text and extracted_text_chars < MAX_EXTRACTED_TEXT_CHARS:
                    section = f"[ARCHIVE MEMBER: {name}]\n{member_text}"
                    remaining_text = MAX_EXTRACTED_TEXT_CHARS - extracted_text_chars
                    extracted_text.append(section[:remaining_text])
                    extracted_text_chars += min(len(section), remaining_text)

        result["total_uncompressed_bytes_inspected"] = total_uncompressed
        if extracted_text:
            result["extracted_text"] = "\n\n".join(extracted_text)[:MAX_EXTRACTED_TEXT_CHARS]
    except Exception as error:
        if isinstance(error, AnalysisBudgetExceeded) or "deadline" in str(error).lower():
            result["analysis_status"] = "partial"
            result["deadline_reached"] = True
        else:
            result["analysis_status"] = "unsupported_or_corrupt"
        result["error"] = str(error)
        result["limitations"].append(
            "TAR archive structure could not be safely inspected."
        )
    return _finish_archive_result(result), result.get("extracted_text", "")


def analyze_compressed_stream(file_path: str, depth: int = 0) -> tuple[dict, str]:
    extension = os.path.splitext(file_path)[1].lower()
    result = _new_archive_result(extension.lstrip(".") or "compressed")
    if depth >= MAX_ARCHIVE_DEPTH:
        result["analysis_status"] = "partial"
        result["limitations"].append(
            "Nested archive depth limit reached; decompressed content was not inspected."
        )
        return _finish_archive_result(result), ""

    opener = gzip.open if extension in {".gz", ".tgz"} else bz2.open if extension in {".bz2", ".tbz", ".tbz2"} else lzma.open
    inner_name = os.path.basename(file_path)
    for suffix in (".gz", ".bz2", ".tbz", ".tbz2", ".xz", ".txz"):
        if inner_name.lower().endswith(suffix):
            inner_name = inner_name[:-len(suffix)]
            break
    remaining_budget = _archive_remaining_bytes()
    if remaining_budget <= 0 or _archive_member_scan_limit_reached():
        status = (
            "skipped_total_size_limit"
            if remaining_budget <= 0
            else "skipped_member_analysis_limit"
        )
        result["analysis_status"] = "partial"
        result["members_analyzed"].append({
            "filename": inner_name or "decompressed_payload",
            "analysis_status": status,
        })
        result["member_count"] = 1
        result["member_count_known"] = True
        result["regular_file_members_count"] = 1
        result["limitations"].append(
            "The shared recursive archive limit was reached before this compressed payload could be inspected."
        )
        return _finish_archive_result(result), ""
    _record_archive_member_scan()
    try:
        with opener(file_path, "rb") as stream:
            nested_record, extracted_text = _analyze_archive_member(
                inner_name or "decompressed_payload",
                stream,
                depth,
                min(MAX_ARCHIVE_MEMBER_BYTES, remaining_budget),
            )
        result["member_count"] = 1
        result["member_count_known"] = True
        result["regular_file_members_count"] = 1
        result["members_analyzed"].append(nested_record)
        _merge_archive_member_findings(result, nested_record)
        if extracted_text:
            result["extracted_text"] = extracted_text[:MAX_EXTRACTED_TEXT_CHARS]
    except Exception as error:
        result["analysis_status"] = "unsupported_or_corrupt"
        result["error"] = str(error)
        result["limitations"].append(
            "Compressed stream could not be safely decompressed."
        )
        result["message"] = result["limitations"][-1]
    return _finish_archive_result(result), result.get("extracted_text", "")


def analyze_unsupported_archive(file_path: str, detected_type: str) -> dict:
    result = _new_archive_result(detected_type)
    result["analysis_status"] = "partial"
    result["message"] = (
        f"{detected_type} was identified. Member extraction is unavailable; "
        "the archive was not unpacked or executed."
    )
    result["limitations"].append(
        "Archive contents could not be inspected by the installed safe analyzers."
    )
    return _finish_archive_result(result)


def _archive_info_flag(info, name: str) -> bool:
    value = getattr(info, name, False)
    try:
        return bool(value() if callable(value) else value)
    except Exception:
        return False


def _archive_info_is_directory(info, detected_type: str) -> bool:
    if detected_type == "7-Zip archive":
        return bool(getattr(info, "is_directory", False))
    return _archive_info_flag(info, "is_dir")


def analyze_content_archive(file_path: str, detected_type: str, depth: int = 0) -> dict:
    """Feed bounded RAR/7z member bytes into the existing recursive analyzers."""
    result = _new_archive_result(detected_type)
    result["content_inspection"] = "recursive_static"
    if depth >= MAX_ARCHIVE_DEPTH:
        result["analysis_status"] = "partial"
        result["limitations"].append("Nested archive depth limit reached; deeper content was not inspected.")
        return _finish_archive_result(result)

    def timeout():
        check_file_processing_deadline()
        budget = current_analysis_budget()
        return min(MAX_ARCHIVE_EXTRACTION_SECONDS, budget.remaining_seconds if budget else MAX_ARCHIVE_EXTRACTION_SECONDS)

    backend = find_rar_backend() if detected_type == "RAR archive" else None
    result["extraction_backend"] = os.path.basename(backend) if backend else (
        "rarfile stored-member reader" if detected_type == "RAR archive" else "py7zr bounded writer"
    )
    texts = []
    retained_chars = 0
    with tempfile.TemporaryDirectory(prefix="securechat-archive-") as temporary:
        base = {"path": os.path.abspath(file_path), "format": detected_type,
                "backend": backend, "entry_limit": MAX_ARCHIVE_MEMBERS}
        try:
            metadata = run_archive_worker({**base, "action": "metadata"},
                                          os.path.join(temporary, "metadata.json"), timeout())
        except (ArchiveReadError, FileProcessingTimeLimit) as error:
            result["analysis_status"] = "partial"
            if isinstance(error, (ArchiveExtractionTimeout, FileProcessingTimeLimit)):
                result["deadline_reached"] = True
            result["limitations"].append(str(error))
            result["message"] = str(error)
            return _finish_archive_result(result)
        result.update(member_count=metadata.get("member_count", 0),
                      member_count_known=metadata.get("count_known", False),
                      directory_count=metadata.get("directories", 0),
                      total_uncompressed_bytes_available=metadata.get("total_bytes", 0),
                      container_password_required=metadata.get("password_required", False),
                      member_encryption_status_known=metadata.get("encryption_known", True))
        if metadata.get("error") or metadata.get("unavailable"):
            result["analysis_status"] = "partial" if metadata.get("unavailable") or metadata.get("password_required") else "unsupported_or_corrupt"
            result["message"] = metadata["error"]
            result["limitations"].append(metadata["error"])
        entries = metadata.get("records", [])
        if metadata.get("solid"):
            result["limitations"].append(
                "Solid RAR content was not extracted: the external decoder's discarded output "
                "cannot be bounded by the shared expanded-byte limit."
            )
        selected = []
        seen = set()
        remaining = _archive_remaining_bytes()
        reserved = 0
        if result["member_count"] > MAX_ARCHIVE_MEMBERS:
            result["analysis_status"] = "partial"
            result["limitations"].append(f"Archive entry limit {MAX_ARCHIVE_MEMBERS} reached; remaining members were not inspected.")
        compressed_size = max(1, os.path.getsize(file_path))
        bomb = metadata.get("total_bytes", 0) / compressed_size > MAX_ARCHIVE_COMPRESSION_RATIO
        if bomb:
            result["limitations"].append("Archive compression ratio exceeds the configured decompression safety limit.")
            result["suspicious_indicators"].append("Archive has a suspiciously high compression ratio.")
        for entry in entries:
            name = entry["filename"]
            record = dict(filename=name, size_bytes=entry.get("size_bytes"),
                          compressed_size_bytes=entry.get("compressed_size_bytes"),
                          extraction_status="not_extracted", inspected_bytes=0)
            result["members_analyzed"].append(record)
            if _archive_path_is_unsafe(name) or name in seen:
                record.update(analysis_status="skipped_unsafe_path", message="Unsafe or duplicate archive path rejected; member was not extracted.")
                result["suspicious_indicators"].append(f"Archive contains an unsafe or duplicate path: {name}")
            elif entry.get("directory"):
                record["analysis_status"] = "directory"
            elif entry.get("symlink") or entry.get("special"):
                record.update(analysis_status="symlink_not_followed", message="Archive links and special files are not followed or extracted.")
            elif entry.get("encrypted") or metadata.get("password_required"):
                record.update(analysis_status="encrypted_not_inspected" if entry.get("encrypted") else "encrypted_metadata_only",
                              message="Archive requires a password; member content was not inspected.",
                              encryption_status="encrypted" if entry.get("encrypted") else "unknown")
                result["limitations"].append("The archive requires a password; encrypted content was not inspected.")
            elif detected_type == "RAR archive" and not backend and entry.get("compression_method") != 0x30:
                record.update(analysis_status="unsupported", message="RAR extraction backend is unavailable. Install UnRAR or 7-Zip, or set SECURECHAT_RAR_BACKEND to its executable path.")
                result["limitations"].append(record["message"])
            elif metadata.get("solid"):
                record.update(analysis_status="unsupported", message=result["limitations"][-1])
            elif bomb:
                record.update(analysis_status="skipped_compression_ratio", message="Compression-ratio safety limit reached.")
            elif remaining - reserved <= 0 or _archive_member_scan_limit_reached():
                record.update(analysis_status="skipped_size_limit", message="Shared recursive expanded-byte or member limit reached.")
            elif len(selected) >= MAX_ARCHIVE_DEEP_ANALYSIS_MEMBERS:
                record.update(analysis_status="skipped_member_analysis_limit", message="Archive member analysis limit reached.")
            else:
                cap = min(MAX_ARCHIVE_MEMBER_BYTES, remaining - reserved)
                selected.append({"index": entry["index"], "filename": name, "byte_limit": cap,
                                 "record_index": len(result["members_analyzed"]) - 1})
                reserved += min(cap, int(entry.get("size_bytes") or 0))
            seen.add(name)

        if selected:
            _report_archive_progress(f"{detected_type}: extracting {len(selected)} bounded member(s).")
            try:
                decoded = run_archive_worker({**base, "action": "extract", "members": selected,
                                              "expanded_limit": remaining},
                                             os.path.join(temporary, "extraction.json"), timeout())
            except (ArchiveReadError, FileProcessingTimeLimit) as error:
                decoded = {"error": str(error), "members": {}}
                if isinstance(error, (ArchiveExtractionTimeout, FileProcessingTimeLimit)):
                    result["deadline_reached"] = True
                    decoded["expansion_unknown"] = True
            expanded = int(decoded.get("expanded_bytes") or 0)
            result["total_expanded_bytes"] = None if decoded.get("expansion_unknown") else expanded
            shared = _ACTIVE_ARCHIVE_SCAN_BUDGET.get()
            if shared is not None:
                shared["uncompressed_bytes_expanded"] = shared.get("uncompressed_bytes_expanded", 0) + expanded
                if decoded.get("expansion_unknown"):
                    shared["expansion_unknown"] = True
            if decoded.get("error"):
                result["limitations"].append(decoded["error"])
                result["analysis_status"] = "partial"
            for item in selected:
                record = result["members_analyzed"][item["record_index"]]
                details = decoded.get("members", {}).get(str(item["index"]), {})
                member_path = os.path.join(temporary, f"member-{item['index']}")
                if details.get("error") or not os.path.isfile(member_path):
                    record.update(analysis_status="failed", error=details.get("error") or decoded.get("error") or "Archive member was not returned by the decoder.")
                    if "time limit" in record["error"].lower():
                        record["analysis_status"] = "skipped_deadline"
                elif _archive_member_scan_limit_reached():
                    record.update(analysis_status="skipped_member_analysis_limit", message="Shared recursive member limit reached before inspection.",
                                  extraction_status="extracted" if details.get("decoded") else "partial")
                else:
                    _record_archive_member_scan()
                    try:
                        with open(member_path, "rb") as stream:
                            nested, text = _analyze_archive_member(item["filename"], stream, depth,
                                item["byte_limit"], record.get("size_bytes"), expansion_accounted=True)
                        record.update(nested)
                        record["expanded_bytes"] = details.get("expanded", 0)
                        if not details.get("decoded") and record.get("analysis_status") in {"analyzed", "complete"}:
                            record.update(analysis_status="partial", message="Archive decoder did not verify a complete member; content remains unverified.")
                        if not details.get("decoded"):
                            record["extraction_status"] = "partial"
                        _merge_archive_member_findings(result, record)
                        if text and retained_chars < MAX_EXTRACTED_TEXT_CHARS:
                            piece = f"[Archive member: {item['filename']}]\n{text}"[:MAX_EXTRACTED_TEXT_CHARS - retained_chars]
                            texts.append(piece)
                            retained_chars += len(piece)
                    except FileProcessingTimeLimit as error:
                        record.update(analysis_status="skipped_deadline", error=str(error))
                _report_archive_progress(f"{detected_type}: {item['filename'][:140]} — {record.get('analysis_status')}.")
        if any(r.get("analysis_status") not in {"analyzed", "complete", "directory"} or r.get("error")
               for r in result["members_analyzed"]):
            result["analysis_status"] = "partial"
        result["extracted_text"] = "\n\n".join(texts)[:MAX_EXTRACTED_TEXT_CHARS]
    result["limitations"] = list(dict.fromkeys(result["limitations"]))
    return _finish_archive_result(result)


def analyze_metadata_only_archive(file_path: str, detected_type: str) -> dict:
    """Read 7z/RAR member metadata without extracting or executing content."""
    result = _new_archive_result(detected_type)
    result["analysis_status"] = "partial"
    result["content_inspection"] = "metadata_only"
    result["message"] = (
        f"{detected_type} member metadata was inspected where the optional parser is available. "
        "Member content was not extracted."
    )
    infos = None
    parser_error = None
    result["limitations"].append(
        "Archive member contents were not extracted; deep static analysis is unavailable for this archive format."
    )

    try:
        if detected_type == "7-Zip archive":
            import py7zr

            try:
                with py7zr.SevenZipFile(file_path, mode="r", mp=False) as archive:
                    password_required = archive.needs_password()
                    result["container_password_required"] = password_required
                    result["member_encryption_status_known"] = not password_required
                    infos = archive.list()
            except py7zr.exceptions.PasswordRequired:
                result["container_password_required"] = True
                result["member_encryption_status_known"] = False
                parser_error = (
                    "Archive metadata is encrypted and requires a password; "
                    "member names and per-member encryption could not be inspected."
                )
        elif detected_type == "RAR archive":
            import rarfile

            with rarfile.RarFile(file_path, mode="r") as archive:
                infos = archive.infolist()
    except ImportError:
        parser_error = "Optional archive metadata parser is not installed."
    except Exception as error:
        parser_error = f"Archive metadata parser could not read the container: {error}"

    if result.get("container_password_required"):
        result["limitations"].append(
            "The archive container requires a password. The metadata parser does "
            "not identify which individual members are encrypted; their encryption "
            "status and the encrypted-member count remain unknown."
        )

    if infos is None:
        result["message"] = parser_error or result["message"]
        result["limitations"].append(
            "Archive contents were not inspected; the file is not classified as safe."
        )
        return _finish_archive_result(result)

    result["member_count"] = len(infos)
    result["member_count_known"] = True
    result["directory_count"] = sum(
        _archive_info_is_directory(info, detected_type)
        for info in infos
    )
    result["regular_file_members_count"] = len(infos) - result["directory_count"]
    result["members_encrypted_count"] = sum(
        _archive_info_flag(info, "needs_password")
        for info in infos
        if not _archive_info_is_directory(info, detected_type)
    )
    result["unprocessed_encrypted_count"] = sum(
        _archive_info_flag(info, "needs_password")
        for info in infos[MAX_ARCHIVE_MEMBERS:]
        if not _archive_info_is_directory(info, detected_type)
    )
    result["total_uncompressed_bytes_available"] = sum(
        max(0, int((
            getattr(info, "uncompressed", 0)
            if detected_type == "7-Zip archive"
            else getattr(info, "file_size", 0)
        ) or 0))
        for info in infos
        if not _archive_info_is_directory(info, detected_type)
    )
    if len(infos) > MAX_ARCHIVE_MEMBERS:
        result["limitations"].append(
            f"Archive has {len(infos)} members; only the first {MAX_ARCHIVE_MEMBERS} metadata records were considered."
        )

    for info in infos[:MAX_ARCHIVE_MEMBERS]:
        check_file_processing_deadline()
        name = str(getattr(info, "filename", "") or getattr(info, "name", "unknown"))
        extension = os.path.splitext(name)[1].lower()
        is_directory = _archive_info_is_directory(info, detected_type)
        record = {
            "filename": name,
            "size_bytes": getattr(info, "uncompressed", None)
                if detected_type == "7-Zip archive" else getattr(info, "file_size", None),
            "compressed_size_bytes": getattr(info, "compressed", None)
                if detected_type == "7-Zip archive" else getattr(info, "compress_size", None),
            "analysis_status": "metadata_only",
        }
        if detected_type == "7-Zip archive":
            record["encryption_status"] = (
                "unknown" if result.get("container_password_required") else "not_encrypted"
            )
        if is_directory:
            record["analysis_status"] = "directory"
            result["members_analyzed"].append(record)
            continue
        if extension in EXECUTABLE_EXTENSIONS:
            record["member_type_hint"] = "executable_or_binary"
        elif extension in SCRIPT_EXTENSIONS:
            record["member_type_hint"] = "source_or_script"
        if _archive_path_is_unsafe(name):
            result["suspicious_indicators"].append(
                f"Archive contains a path traversal or absolute path entry: {name}"
            )
        if _archive_info_flag(info, "is_symlink"):
            record["analysis_status"] = "symlink_not_followed"
            result["suspicious_indicators"].append(
                f"Archive contains a symbolic-link entry: {name}"
            )
        if _archive_info_flag(info, "needs_password"):
            record["analysis_status"] = "encrypted_metadata_only"
            result["limitations"].append(
                f"Encrypted archive member could not be inspected: {name}"
            )
        result["members_analyzed"].append(record)

    if len(infos) > MAX_ARCHIVE_MEMBERS:
        result["analysis_status"] = "partial"
    return _finish_archive_result(result)


# ---------------------------------------------------------
# Office document security helper
# ---------------------------------------------------------

def analyze_office_file(file_path: str) -> dict:
    """
    Run static Office package inspection.

    This does not execute macros, embedded files, OLE objects,
    scripts, or external links.
    """
    return inspect_office_package(file_path)


# ---------------------------------------------------------
# Universal analyzer
# ---------------------------------------------------------

def _looks_like_text(file_path: str) -> bool:
    try:
        with open(file_path, "rb") as file:
            sample = file.read(8192)
        if not sample:
            return False
        decoded = decode_text_bytes(sample)
        if not decoded or not decoded.strip():
            return False

        printable = sum(
            character.isprintable() or character in "\r\n\t"
            for character in decoded
        )
        if printable / max(1, len(decoded)) < 0.85:
            return False

        control_bytes = sum(
            ord(character) < 32 and character not in "\r\n\t"
            for character in decoded
        )
        if control_bytes > max(1, len(decoded) // 16):
            return False

        # Accept ordinary text, JSON, XML, and short structured snippets even
        # when they are malformed. This avoids mislabeling broken text payloads
        # as unstructured binaries while still rejecting null-heavy blobs.
        if any(ch.isalpha() or ch.isdigit() for ch in decoded):
            return True
        return decoded.strip()[:32].isalnum() or bool(re.search(r"[\[\]{}<>/=:]", decoded[:64]))
    except OSError:
        return False


def _append_analysis_text(*parts: str, details: dict | None = None) -> str:
    text = "\n\n".join(part.strip() for part in parts if part and part.strip())
    if details is not None and len(text) > MAX_EXTRACTED_TEXT_CHARS:
        details["status"] = "partial"
        details["text_extraction_status"] = "partial"
        details["character_truncated"] = True
        details["configured_inspection_complete"] = False
        details["source_characters"] = max(
            len(text), int(details.get("source_characters") or 0),
        )
        details["limitation"] = (
            "Extracted text and external references exceeded the configured character limit; "
            "omitted content was not inspected."
        )
    return _bounded_extracted_text(text)


def _extract_ole_text(file_path: str) -> str:
    """Best-effort string extraction from legacy OLE Office streams."""
    if olefile is None:
        return ""
    sections = []
    total = 0
    try:
        ole = olefile.OleFileIO(file_path)
        try:
            for entry in ole.listdir(streams=True, storages=False)[:100]:
                stream_name = "/".join(entry)
                try:
                    stream = ole.openstream(entry)
                    data = stream.read(min(ole.get_size(entry), MAX_TEXT_FILE_BYTES))
                except Exception:
                    continue
                total += len(data)
                if total > MAX_TEXT_FILE_BYTES:
                    break
                ascii_strings = re.findall(rb"[\x20-\x7e]{5,}", data)
                wide_strings = re.findall(rb"(?:[\x20-\x7e]\x00){5,}", data)
                readable = [item.decode("ascii", errors="ignore") for item in ascii_strings]
                readable.extend(item.replace(b"\x00", b"").decode("ascii", errors="ignore") for item in wide_strings)
                if readable:
                    sections.append(f"[OLE STREAM: {stream_name}]\n" + "\n".join(readable[:100]))
        finally:
            ole.close()
    except Exception:
        return ""
    return "\n\n".join(sections)[:MAX_EXTRACTED_TEXT_CHARS]


def analyze_pdf_metadata(file_path: str) -> dict:
    result = {
        "analysis_type": "static_pdf_metadata_analysis",
        "page_count": None,
        "metadata": {},
        "embedded_file_count": 0,
        "external_links": [],
        "suspicious_indicators": [],
        "suspicious": False,
        "execution_performed": False,
    }
    try:
        import pymupdf

        with pymupdf.open(file_path) as document:
            result["page_count"] = document.page_count
            result["metadata"] = {
                key: value for key, value in (document.metadata or {}).items()
                if value and key in {"title", "author", "subject", "creator", "producer", "creationDate", "modDate"}
            }
            if hasattr(document, "embfile_count"):
                result["embedded_file_count"] = document.embfile_count()
            inspected_pages = min(document.page_count, 100)
            inspected_links = 0
            if document.page_count > inspected_pages:
                result["analysis_status"] = "partial"
            for page_number in range(1, inspected_pages + 1):
                page = document.load_page(page_number - 1)
                page_links = page.get_links()
                remaining_links = max(0, 1000 - inspected_links)
                if len(page_links) > remaining_links:
                    result["analysis_status"] = "partial"
                for link in page_links[:remaining_links]:
                    inspected_links += 1
                    uri = link.get("uri")
                    if uri and uri not in result["external_links"]:
                        result["external_links"].append(uri)
                    if link.get("kind") == getattr(pymupdf, "LINK_LAUNCH", -99):
                        result["suspicious_indicators"].append(
                            f"PDF page {page_number} contains a launch action; it was not followed."
                        )
                if inspected_links >= 1000:
                    break
    except Exception as error:
        result["error"] = str(error)
        result["suspicious_indicators"].append(
            "PDF metadata could not be completely inspected."
        )
    result["suspicious"] = bool(result["suspicious_indicators"])
    return result


def _analyze_unknown_binary(file_path: str, detected_type: str) -> dict:
    strings = extract_static_strings(file_path)
    suspicious_patterns = re.compile(
        r"(?i)(https?://|password|credential|/etc/shadow|powershell|cmd\.exe|base64|downloadstring|createprocess|autorun)"
    )
    indicators = [
        f"Suspicious-looking static string: {value[:180]}"
        for value in strings
        if suspicious_patterns.search(value)
    ][:50]
    return {
        "analysis_type": "unsupported_binary_static_metadata",
        "status": "Unsupported/Unknown File Type",
        "detected_type": detected_type,
        "strings": strings[:100],
        "suspicious_indicators": indicators,
        "suspicious": bool(indicators),
        "execution_performed": False,
        "message": (
            "Unsupported/Unknown File Type. Only safe metadata and bounded printable strings were inspected; "
            "this file has not been determined safe."
        ),
    }


def _unsupported_archive(file_path: str, detected_type: str) -> dict:
    analysis = analyze_unsupported_archive(file_path, detected_type)
    analysis["status"] = "Archive contents not inspected"
    return analysis


def _extension_matches_signature(extension: str, detected_type: str) -> bool:
    if not extension:
        return True
    if detected_type == "unknown":
        return True
    if detected_type == "Windows PE/DOS executable":
        return extension in WINDOWS_PE_EXTENSIONS | {".msi"}
    if detected_type == "ELF binary":
        return extension in {".elf", ".so", ".o", ".obj", ".bin"}
    if detected_type == "Mach-O/Fat Mach-O binary":
        return extension in {".dylib", ".so", ".o", ".bin"}
    if detected_type == "WebAssembly binary":
        return extension == ".wasm"
    if detected_type == "PDF document":
        return extension == ".pdf"
    if detected_type == "Rich Text Format document":
        return extension == ".rtf"
    open_document_extensions = {
        "OpenDocument text document": {".odt"},
        "OpenDocument text template": {".ott"},
        "OpenDocument spreadsheet": {".ods"},
        "OpenDocument spreadsheet template": {".ots"},
        "OpenDocument presentation": {".odp"},
        "OpenDocument presentation template": {".otp"},
        "OpenDocument graphics document": {".odg"},
    }
    if detected_type in open_document_extensions:
        return extension in open_document_extensions[detected_type]
    if detected_type == "ZIP container":
        return extension in ARCHIVE_EXTENSIONS | OFFICE_EXTENSIONS
    if detected_type in {
        "7-Zip archive", "RAR archive", "GZIP compressed data",
        "BZIP2 compressed data", "XZ compressed data", "TAR archive"
    }:
        return extension in ARCHIVE_EXTENSIONS
    if detected_type == "OLE Compound File":
        return extension in (
            {
                ".doc", ".docx", ".docm", ".dot", ".dotx", ".dotm",
                ".xls", ".xlsx", ".xlsm", ".xlsb", ".xlt", ".xltx", ".xltm",
                ".ppt", ".pptx", ".pptm", ".pps", ".ppsx", ".ppsm",
                ".pot", ".potx", ".potm", ".msi",
            }
        )
    if detected_type == "Legacy Excel Workbook":
        return extension in {".xls", ".xlt"}
    if detected_type == "Legacy PowerPoint Presentation":
        return extension in {".ppt", ".pps", ".pot"}
    if detected_type == "Legacy Word Document":
        return extension in {".doc", ".dot"}
    image_extension_map = {
        "PNG image": {".png"},
        "JPEG image": {".jpg", ".jpeg", ".jfif"},
        "GIF image": {".gif"},
        "BMP image": {".bmp"},
        "TIFF image": {".tif", ".tiff"},
        "WebP image": {".webp"},
        "AVIF image": {".avif"},
        "HEIF image": {".heic", ".heif"},
        "JPEG 2000 image": {".jp2", ".j2k"},
    }
    if detected_type in image_extension_map:
        return extension in image_extension_map[detected_type]
    if detected_type.endswith(" image"):
        return extension in IMAGE_EXTENSIONS
    return True


def analyze_file(
    file_path: str,
    display_filename: str | None = None,
    progress_callback: Callable[[str], None] | None = None,
) -> dict:
    had_active_budget = current_analysis_budget() is not None
    archive_budget = _ACTIVE_ARCHIVE_SCAN_BUDGET.get()
    archive_token = None
    progress_token = _ACTIVE_ARCHIVE_PROGRESS_CALLBACK.set(progress_callback)
    if archive_budget is None:
        archive_budget = {
            "members_attempted": 0,
            "uncompressed_bytes_inspected": 0,
            "uncompressed_bytes_expanded": 0,
        }
        archive_token = _ACTIVE_ARCHIVE_SCAN_BUDGET.set(archive_budget)
    try:
        with use_analysis_budget(display_filename or file_path):
            budget = current_analysis_budget()
            if not had_active_budget and budget is not None:
                file_deadline = budget.started_at + MAX_FILE_PROCESSING_SECONDS
                if file_deadline < budget.deadline:
                    budget.deadline = file_deadline
                    budget.budget_seconds = max(
                        1,
                        int(file_deadline - budget.started_at),
                    )
            try:
                result = _analyze_file(file_path, depth=0, display_filename=display_filename)
            except AnalysisBudgetExceeded as error:
                result = {
                    "success": False,
                    "analysis_status": "partial",
                    "error": str(error),
                    "execution_performed": False,
                    "security_analysis": {
                        "analysis_type": "deadline_limited_static_analysis",
                        "message": "The shared analysis deadline expired before file inspection completed.",
                        "suspicious_indicators": [],
                        "suspicious": False,
                        "execution_performed": False,
                        "deadline_reached": True,
                    },
                }
        if archive_token is not None and result.get("category") == "archive":
            security = result.setdefault("security_analysis", {})
            security["recursive_archive_accounting"] = {
                "members_attempted": archive_budget["members_attempted"],
                "uncompressed_bytes_inspected_including_nested_containers": archive_budget[
                    "uncompressed_bytes_inspected"
                ],
                "member_limit": MAX_ARCHIVE_DEEP_ANALYSIS_MEMBERS,
                "expanded_byte_limit": MAX_ARCHIVE_TOTAL_BYTES,
                "expanded_bytes_including_discarded_solid_data": (
                    None if archive_budget.get("expansion_unknown")
                    else archive_budget.get("uncompressed_bytes_expanded", 0)
                ),
            }
        return result
    finally:
        if archive_token is not None:
            _ACTIVE_ARCHIVE_SCAN_BUDGET.reset(archive_token)
        _ACTIVE_ARCHIVE_PROGRESS_CALLBACK.reset(progress_token)


def _analyze_file(file_path: str, depth: int, display_filename: str = None) -> dict:
    check_file_processing_deadline()
    if not os.path.isfile(file_path):
        return {
            "success": False,
            "analysis_status": "unsupported",
            "error": "File does not exist or is not a regular file.",
            "execution_performed": False,
            "security_analysis": {
                "status": "Unsupported/Unknown File Type",
                "message": "File metadata and content are unavailable.",
                "suspicious_indicators": [],
                "suspicious": False,
            },
        }

    try:
        basic_info = get_basic_file_info(file_path)
    except Exception as error:
        return {
            "success": False,
            "analysis_status": "partial",
            "error": f"Unable to read file metadata: {error}",
            "execution_performed": False,
            "security_analysis": {
                "status": "Metadata analysis incomplete",
                "suspicious_indicators": [],
                "suspicious": False,
            },
        }

    budget = current_analysis_budget()
    if budget is not None:
        budget.consider_detected_type(
            basic_info.get("detected_type", ""),
            root_item=depth == 0,
        )

    if display_filename:
        basic_info["filename"] = display_filename

    extension = basic_info["extension"]
    detected_type = basic_info.get("detected_type", "unknown")
    size_bytes = basic_info.get("size_bytes", 0)
    result = {
        "success": True,
        "analysis_status": "analyzed",
        "file_info": basic_info,
        "category": "unknown",
        "extracted_text": "",
        "security_analysis": {},
        "content_extraction_details": {},
        "execution_performed": False,
    }

    if depth > MAX_ARCHIVE_DEPTH:
        result["analysis_status"] = "partial"
        result["security_analysis"] = {
            "analysis_type": "recursion_limit",
            "message": "Nested file depth limit reached; metadata only.",
            "suspicious_indicators": [],
            "suspicious": False,
            "execution_performed": False,
        }
        return result

    if size_bytes > MAX_PRIMARY_FILE_BYTES:
        result["analysis_status"] = "partial"
        result["security_analysis"] = _analyze_unknown_binary(file_path, detected_type)
        result["extracted_text"] = "\n".join(result["security_analysis"].get("strings", []))
        result["security_analysis"]["message"] = (
            "File exceeds the safe deep-analysis size limit. "
            "Metadata and bounded static strings were inspected; it is not classified as safe."
        )
        return result

    has_signature = detected_type != "unknown"
    is_image = detected_type.endswith(" image") or (not has_signature and extension in IMAGE_EXTENSIONS)
    is_pdf = detected_type == "PDF document" or (not has_signature and extension in PDF_EXTENSIONS)
    is_zip = detected_type == "ZIP container" or (not has_signature and extension in {".zip", ".jar", ".apk"})
    is_pe = detected_type == "Windows PE/DOS executable" or (not has_signature and extension in WINDOWS_PE_EXTENSIONS)
    is_elf = detected_type == "ELF binary" or (not has_signature and extension in {".elf", ".so"})
    is_macho = detected_type == "Mach-O/Fat Mach-O binary" or (not has_signature and extension == ".dylib")
    is_wasm = detected_type == "WebAssembly binary" or (not has_signature and extension == ".wasm")
    is_ole = detected_type in {
        "OLE Compound File", "Legacy Excel Workbook", "Legacy PowerPoint Presentation", "Legacy Word Document"
    } or (not has_signature and extension in {".doc", ".xls", ".ppt", ".dot", ".xlt", ".pps", ".pot"})
    office_zip = extension in OFFICE_EXTENSIONS

    if extension == ".ppt" and not is_ole:
        result["category"] = "presentation"
        result["analysis_status"] = "failed"
        result["error"] = "The .ppt extension does not match an OLE Compound File signature."
        result["content_extraction_details"] = {
            "status": "failed",
            "parser": "legacy PowerPoint signature validation",
            "detected_type": detected_type,
            "limitation": result["error"],
            "execution_performed": False,
        }
        result["content_extraction_status"] = "failed"
        result["security_analysis"] = {
            "analysis_type": "legacy_powerpoint_signature_validation",
            "analysis_status": "failed",
            "suspicious_indicators": [],
            "suspicious": False,
            "message": result["error"],
            "execution_performed": False,
        }
        return result

    try:
        if is_image:
            result["category"] = "image"
            result["extracted_text"] = extract_image_text(file_path)
            result["security_analysis"] = {
                "analysis_type": "static_image_ocr",
                "ocr_performed": True,
                "suspicious_indicators": [],
                "suspicious": False,
                "execution_performed": False,
            }
            if not result["extracted_text"].strip():
                result["analysis_status"] = "partial"
                result["security_analysis"]["message"] = (
                    "OCR returned no text. Visual content such as QR codes or non-text symbols "
                    "was not semantically verified."
                )

        elif is_pdf:
            result["category"] = "pdf"
            result["extracted_text"] = extract_pdf_text(file_path, result["content_extraction_details"])
            pdf_analysis = analyze_pdf_metadata(file_path)
            result["security_analysis"] = pdf_analysis
            result["extracted_text"] = _append_analysis_text(
                result["extracted_text"],
                *[f"[PDF external link] {url}" for url in pdf_analysis.get("external_links", [])],
            )

        elif extension in {".odt", ".ott", ".odg", ".ods", ".ots", ".odp", ".otp"}:
            result["category"] = (
                "spreadsheet" if extension in {".ods", ".ots"}
                else "presentation" if extension in {".odp", ".otp"}
                else "document"
            )
            result["extracted_text"] = extract_open_document_text(
                file_path, result["content_extraction_details"]
            )
            result["security_analysis"] = analyze_office_file(file_path)
            references = result["security_analysis"].get("external_references", [])
            result["content_extraction_details"]["external_hyperlinks"] = list(dict.fromkeys(
                result["content_extraction_details"].get("external_hyperlinks", []) + references
            ))
            result["extracted_text"] = _append_analysis_text(
                result["extracted_text"],
                *[f"[OpenDocument external reference] {target}" for target in references],
                details=result["content_extraction_details"],
            )

        elif extension in {".docx", ".docm", ".dotx", ".dotm"} and detected_type in {"unknown", "ZIP container", "OLE Compound File"}:
            result["category"] = "document"
            result["extracted_text"] = extract_docx_text(
                file_path, result["content_extraction_details"]
            )
            result["security_analysis"] = analyze_office_file(file_path)
            references = result["security_analysis"].get("external_references", [])
            result["content_extraction_details"]["external_hyperlinks"] = references
            result["extracted_text"] = _append_analysis_text(
                result["extracted_text"],
                *[f"[Office external reference] {target}" for target in references],
                details=result["content_extraction_details"],
            )

        elif extension in {".xlsx", ".xlsm", ".xltx", ".xltm"} and detected_type in {"unknown", "ZIP container", "OLE Compound File"}:
            result["category"] = "spreadsheet"
            result["extracted_text"] = extract_xlsx_text(
                file_path, result["content_extraction_details"]
            )
            result["security_analysis"] = analyze_office_file(file_path)
            references = result["security_analysis"].get("external_references", [])
            result["content_extraction_details"]["external_hyperlinks"] = references
            cell_links = {
                link
                for sheet in result["content_extraction_details"].get("sheets", [])
                for link in sheet.get("hyperlinks", [])
            }
            result["content_extraction_details"]["hyperlink_count"] = len(
                cell_links | {str(link) for link in references}
            )
            result["extracted_text"] = _append_analysis_text(
                result["extracted_text"],
                *[f"[Office external reference] {target}" for target in references],
            )

        elif extension in {".pptx", ".pptm", ".ppsx", ".ppsm", ".potx", ".potm"} and detected_type in {"unknown", "ZIP container", "OLE Compound File"}:
            result["category"] = "presentation"
            result["extracted_text"] = extract_pptx_text(
                file_path, result["content_extraction_details"]
            )
            result["security_analysis"] = analyze_office_file(file_path)
            references = result["security_analysis"].get("external_references", [])
            result["content_extraction_details"]["external_hyperlinks"] = references
            result["extracted_text"] = _append_analysis_text(
                result["extracted_text"],
                *[f"[Office external reference] {target}" for target in references],
            )

        elif detected_type == "Legacy Excel Workbook" or (extension == ".xls" and is_ole):
            result["category"] = "spreadsheet"
            result["security_analysis"] = identify_ole_embedded_object(file_path)
            ole_strings = _extract_ole_text(file_path)
            cell_text = extract_xls_text(file_path, result["content_extraction_details"])
            extraction_status = result["content_extraction_details"].get("status")
            result["extracted_text"] = (
                _append_analysis_text(ole_strings, cell_text)
                if extraction_status in {"extracted", "partial"}
                else ole_strings
            )
            if extraction_status in {"partial", "failed", "encrypted", "unsupported"}:
                result["analysis_status"] = (
                    "unsupported" if extraction_status == "unsupported"
                    else "failed" if extraction_status == "failed"
                    else "partial"
                )
                result["security_analysis"]["message"] = result["content_extraction_details"].get(
                    "limitation", "Legacy XLS cell extraction was incomplete."
                )
            ole_macro_streams = result["security_analysis"].get("macro_streams") or []
            ole_embedded_objects = result["security_analysis"].get("embedded_objects") or []
            ole_streams = result["security_analysis"].get("ole_streams") or []
            ole_object_streams = [
                stream_name
                for stream_name in ole_streams
                if any(
                    part.casefold() == "objectpool"
                    or part.casefold().startswith("mbd")
                    or part.casefold() in {"ole10native", "package"}
                    or (part.casefold() == "contents" and "/" in str(stream_name))
                    for part in str(stream_name).split("/")
                )
            ]
            object_stream_names = list(dict.fromkeys(
                [
                    str(item.get("stream"))
                    for item in ole_embedded_objects
                    if isinstance(item, dict) and item.get("stream")
                ]
                + [str(name) for name in ole_object_streams]
            ))
            ole_inspection_unavailable = bool(
                not result["security_analysis"].get("is_ole")
                or result["security_analysis"].get("error")
                or olefile is None
            )
            ole_inspection_limit_reached = bool(
                len(ole_streams) >= 1000
                or len(ole_macro_streams) >= 100
                or len(ole_embedded_objects) >= 100
            )
            if extraction_status not in {"failed", "unsupported"} and (
                ole_macro_streams
                or ole_embedded_objects
                or ole_object_streams
                or ole_inspection_unavailable
                or ole_inspection_limit_reached
            ):
                result["analysis_status"] = "partial"
                result["security_analysis"]["analysis_status"] = "partial"
                ole_limitations = []
                if ole_macro_streams:
                    ole_limitations.append(
                        "OLE macro streams were identified but were not executed or analyzed"
                    )
                if object_stream_names or ole_embedded_objects:
                    object_count = len(object_stream_names) or len(ole_embedded_objects)
                    ole_limitations.append(
                        f"{object_count} embedded OLE object stream(s) were identified; metadata and a bounded printable-text preview were inspected, but binary/image payloads were not fully content-inspected"
                    )
                if ole_inspection_unavailable:
                    ole_limitations.append(
                        "The OLE stream inventory could not be fully validated"
                    )
                if ole_inspection_limit_reached:
                    ole_limitations.append(
                        "The OLE stream or embedded-object inventory reached its configured inspection bound"
                    )
                ole_limitation = "; ".join(ole_limitations) + "."
                details = result["content_extraction_details"]
                details["status"] = "partial"
                details["analysis_coverage_complete"] = False
                details["legacy_xls_uninspected_ole_objects"] = {
                    "count": len(object_stream_names),
                    "streams": object_stream_names[:100],
                    "inspection": "OLE metadata and up to 16 KiB of printable content were inspected; embedded payloads were not extracted or executed.",
                }
                limitations = details.setdefault("limitations", [])
                if ole_limitation not in limitations:
                    limitations.append(ole_limitation)
                details["limitation"] = " ".join(limitations)
                result["security_analysis"]["message"] = details["limitation"]

        elif extension == ".ppt" and is_ole:
            result["category"] = "presentation"
            result["security_analysis"] = identify_ole_embedded_object(file_path)
            result["extracted_text"] = extract_legacy_ppt_text(
                file_path, result["content_extraction_details"]
            )
            conversion_status = result["content_extraction_details"].get("status")
            if conversion_status in {"partial", "failed", "unsupported", "encrypted"}:
                result["analysis_status"] = (
                    "unsupported" if conversion_status == "unsupported"
                    else "failed" if conversion_status == "failed"
                    else "partial"
                )
                result["security_analysis"]["message"] = result["content_extraction_details"].get(
                    "limitation", "Legacy PPT conversion did not complete all supported extraction checks."
                )
            uninspected_ole = bool(
                result["security_analysis"].get("macro_streams")
                or result["security_analysis"].get("embedded_objects")
            )
            if uninspected_ole:
                result["analysis_status"] = "partial"
                result["security_analysis"]["analysis_status"] = "partial"
                details = result["content_extraction_details"]
                limitations = details.setdefault("limitations", [])
                if result["security_analysis"].get("macro_streams"):
                    limitations.append(
                        "Macro-bearing OLE streams were inventoried but macro code was not analyzed or executed."
                    )
                if result["security_analysis"].get("embedded_objects"):
                    limitations.append(
                        f"{len(result['security_analysis']['embedded_objects'])} embedded OLE object payload(s) were inventoried but not fully content-inspected."
                    )
                details["limitations"] = list(dict.fromkeys(limitations))
                details["analysis_coverage_complete"] = False
                details["status"] = "partial"
                details["limitation"] = " ".join(details["limitations"])
                result["security_analysis"]["message"] = details["limitation"]

        elif extension == ".msi" and (is_ole or not has_signature):
            result["category"] = "executable"
            result["analysis_status"] = "partial"
            result["security_analysis"] = {
                "analysis_type": "static_msi_metadata_analysis",
                "suspicious_indicators": [],
                "execution_performed": False,
                "suspicious": False,
                "analysis_status": "partial",
                "installer_tables_inspected": False,
                "message": (
                    "The file declares an MSI extension. Available container metadata and "
                    "bounded printable strings were inspected; MSI tables were not parsed "
                    "and no installer was executed. The extension alone does not establish "
                    "a valid installer or a threat."
                ),
            }
            strings = extract_static_strings(file_path)
            result["security_analysis"]["strings"] = strings[:100]
            result["extracted_text"] = _extract_ole_text(file_path) or "\n".join(strings[:100])

        elif extension in {".doc", ".dot"} and is_ole:
            result["category"] = "document"
            security = identify_ole_embedded_object(file_path)
            result["security_analysis"] = security
            try:
                legacy_text = extract_legacy_doc_text(
                    file_path,
                    max_chars=MAX_EXTRACTED_TEXT_CHARS,
                    check_deadline=check_file_processing_deadline,
                )
                result["extracted_text"] = legacy_text.pop("text", "")
                result["content_extraction_details"].update(legacy_text)
                if legacy_text.get("status") == "partial":
                    result["analysis_status"] = "partial"
                    security["analysis_status"] = "partial"
                    security["message"] = legacy_text.get("limitation")
                else:
                    security["analysis_type"] = "legacy_word_binary_static_analysis"
                    security["analysis_status"] = "analyzed"
                    security["message"] = (
                        "The Word 97-2003 FIB/CLX text pieces and bounded OLE metadata "
                        "were inspected without executing document content."
                    )
            except LegacyDocEncryptedError as error:
                result["analysis_status"] = "partial"
                result["content_extraction_details"].update({
                    "status": "encrypted",
                    "parser": "bounded_fib_clx_piece_table",
                    "encrypted": True,
                    "limitation": str(error),
                })
                security["analysis_status"] = "partial"
                security["encrypted"] = True
                security["message"] = str(error)
            except AnalysisBudgetExceeded:
                raise
            except Exception as error:
                # Retain only bounded printable strings as partial evidence if
                # the supported Word piece-table path cannot be used.
                fallback_text = _extract_ole_text(file_path)
                result["extracted_text"] = fallback_text
                result["analysis_status"] = "partial"
                result["content_extraction_details"].update({
                    "status": "partial",
                    "parser": "bounded_ole_printable_string_fallback",
                    "extracted_characters": len(fallback_text),
                    "limitation": (
                        "The Word piece table could not be parsed; only bounded printable "
                        f"OLE stream strings were retained ({type(error).__name__}: {error})."
                    ),
                })
                security["analysis_status"] = "partial"
                security["message"] = result["content_extraction_details"]["limitation"]

            macro_streams = security.get("macro_streams") or []
            embedded_objects = security.get("embedded_objects") or []
            if macro_streams or embedded_objects:
                result["analysis_status"] = "partial"
                security["analysis_status"] = "partial"
                limitations = []
                if macro_streams:
                    limitations.append(
                        f"{len(macro_streams)} macro-related stream(s) were identified but not analyzed or executed"
                    )
                if embedded_objects:
                    limitations.append(
                        f"{len(embedded_objects)} embedded OLE object(s) were not fully content-inspected"
                    )
                existing = str(security.get("message") or "").strip()
                security["message"] = " ".join(
                    part for part in (existing, "; ".join(limitations) + ".") if part
                )
                result["content_extraction_details"]["uninspected_ole_objects"] = len(
                    embedded_objects
                )
            if size_bytes > 20 * 1024 * 1024:
                result["analysis_status"] = "partial"
                security["analysis_status"] = "partial"
                security["message"] = (
                    str(security.get("message") or "").strip()
                    + " OLE metadata inspection is bounded to the first 20 MiB."
                ).strip()

        elif (
            extension in {".ppt", ".pps", ".pot", ".xlt", ".xlsb"}
            and is_ole
        ) or (is_ole and not office_zip and extension != ".msi"):
            result["category"] = (
                "spreadsheet" if extension in {".xlt", ".xlsb"}
                else "presentation" if extension in {".ppt", ".pps", ".pot"}
                else "document"
            )
            result["security_analysis"] = identify_ole_embedded_object(file_path)
            result["extracted_text"] = _extract_ole_text(file_path)
            result["analysis_status"] = "partial"
            result["security_analysis"]["analysis_status"] = "partial"
            result["security_analysis"]["message"] = (
                "Legacy OLE Office file received bounded metadata and printable-string inspection; "
                "full document and macro analysis is unavailable."
            )

        elif extension == ".xlsb" and detected_type in {"unknown", "ZIP container"}:
            result["category"] = "spreadsheet"
            result["security_analysis"] = analyze_office_file(file_path)
            result["analysis_status"] = "partial"
            result["security_analysis"]["message"] = (
                "XLSB package metadata, external references and embedded objects were checked; "
                "cell extraction for this binary workbook format is unavailable."
            )
            references = result["security_analysis"].get("external_references", [])
            result["extracted_text"] = _append_analysis_text(
                *[f"[Office external reference] {target}" for target in references]
            )

        elif is_zip and office_zip:
            result["category"] = "document"
            result["security_analysis"] = analyze_office_file(file_path)
            result["analysis_status"] = "partial"
            result["security_analysis"]["message"] = (
                "Office package metadata was inspected, but this specific Office subtype "
                "does not have a configured content extractor."
            )

        elif is_zip:
            result["category"] = "mobile_application" if extension == ".apk" else "archive"
            result["security_analysis"] = analyze_zip_archive(file_path, depth)
            result["extracted_text"] = result["security_analysis"].get("extracted_text", "")
            if extension == ".apk":
                security = result["security_analysis"]
                scope_note = (
                    "APK ZIP members were inspected within configured archive limits. "
                    "Android bytecode, package signatures and runtime behavior were not "
                    "verified; the package was not installed or executed."
                )
                security["coverage_notes"] = [*security.get("coverage_notes", []), scope_note]
                security["message"] = " ".join(
                    part for part in (str(security.get("message") or "").strip(), scope_note) if part
                )
                security["analysis_status"] = "partial"
                result["analysis_status"] = "partial"

        elif detected_type == "TAR archive" or (
            detected_type in {"unknown", "GZIP compressed data", "BZIP2 compressed data", "XZ compressed data"}
            and extension in {".tar", ".tgz", ".tbz", ".tbz2", ".txz"}
        ):
            result["category"] = "archive"
            archive_analysis, extracted_text = analyze_tar_archive(file_path, depth)
            if archive_analysis.get("analysis_status") == "unsupported_or_corrupt" and extension in {".tgz", ".tbz", ".tbz2", ".txz"}:
                archive_analysis, extracted_text = analyze_compressed_stream(file_path, depth)
            result["security_analysis"] = archive_analysis
            result["extracted_text"] = extracted_text

        elif extension in {".gz", ".bz2", ".xz"} and detected_type in {
            "unknown", "GZIP compressed data", "BZIP2 compressed data", "XZ compressed data"
        }:
            result["category"] = "archive"
            archive_analysis, extracted_text = analyze_tar_archive(file_path, depth)
            if archive_analysis.get("analysis_status") == "unsupported_or_corrupt":
                archive_analysis, extracted_text = analyze_compressed_stream(file_path, depth)
            result["security_analysis"] = archive_analysis
            result["extracted_text"] = extracted_text

        elif detected_type in {"7-Zip archive", "RAR archive"} or (
            detected_type == "unknown" and extension in {".7z", ".rar"}
        ):
            result["category"] = "archive"
            archive_type = detected_type
            if archive_type == "unknown":
                archive_type = "7-Zip archive" if extension == ".7z" else "RAR archive"
            result["security_analysis"] = analyze_content_archive(file_path, archive_type, depth)
            result["extracted_text"] = result["security_analysis"].get("extracted_text", "")

        elif extension in SCRIPT_EXTENSIONS and (
            _looks_like_text(file_path) or size_bytes == 0
        ):
            result["category"] = "script"
            text_inspection = inspect_text_file_stream(file_path, extension)
            result["extracted_text"] = text_inspection["text"]
            result["security_analysis"] = text_inspection["security_analysis"]
            result["content_extraction_details"] = text_inspection["details"]
            result["analysis_status"] = text_inspection["analysis_status"]
            if size_bytes == 0:
                result["analysis_status"] = "partial"
                result["security_analysis"]["message"] = (
                    "The script is empty; no executable content was available for static inspection."
                )

        elif is_pe:
            result["category"] = "executable"
            result["security_analysis"] = analyze_pe_file(file_path)
            result["extracted_text"] = "\n".join(result["security_analysis"].get("strings", []))

        elif is_elf:
            result["category"] = "executable"
            result["security_analysis"] = analyze_elf_file(file_path)
            result["extracted_text"] = "\n".join(result["security_analysis"].get("strings", []))

        elif is_macho:
            result["category"] = "executable"
            result["security_analysis"] = analyze_macho_file(file_path)
            result["extracted_text"] = "\n".join(result["security_analysis"].get("strings", []))

        elif is_wasm:
            result["category"] = "executable"
            result["security_analysis"] = analyze_wasm_file(file_path)
            result["extracted_text"] = "\n".join(result["security_analysis"].get("strings", []))

        elif extension in {".xlsb", ".xlt", ".pps", ".pot"}:
            result["category"] = "spreadsheet" if extension in {".xlsb", ".xlt"} else "presentation"
            result["security_analysis"] = analyze_office_file(file_path) if zipfile.is_zipfile(file_path) else identify_ole_embedded_object(file_path)
            result["analysis_status"] = "partial"
            result["security_analysis"]["message"] = (
                "Container metadata, links, macros and embedded objects were checked where available; "
                "full content extraction is unavailable for this legacy/binary Office format."
            )
            result["extracted_text"] = _extract_ole_text(file_path)

        elif extension == ".csv":
            result["category"] = "spreadsheet"
            text_inspection = inspect_text_file_stream(file_path, extension)
            result["content_extraction_details"] = text_inspection["details"]
            result["analysis_status"] = text_inspection["analysis_status"]
            csv_analysis = (
                analyze_csv_url_dataset(file_path)
                if size_bytes <= MAX_TEXT_FILE_BYTES
                else None
            )
            if csv_analysis is None:
                result["extracted_text"] = text_inspection["text"]
                result["security_analysis"] = text_inspection["security_analysis"]
                csv_validation = (
                    validate_csv_structure_stream(file_path)
                    if size_bytes > min(MAX_TEXT_IN_MEMORY_CHARS, MAX_EXTRACTED_TEXT_CHARS)
                    else None
                )
                if csv_validation is not None:
                    csv_details = result["content_extraction_details"]
                    csv_details.update({
                        "structured_parser": "csv",
                        "structured_parse_status": csv_validation["status"],
                        "structured_validation_complete": csv_validation["status"] == "completed",
                        "rows_processed": csv_validation["rows_processed"],
                    })
                    if csv_validation["status"] != "completed":
                        csv_details["status"] = "partial"
                        csv_details["limitation"] = csv_validation["limitation"]
                        result["analysis_status"] = "partial"
                        result["security_analysis"]["analysis_status"] = "partial"
                        result["security_analysis"]["message"] = csv_validation["limitation"]
                        result["security_analysis"].setdefault(
                            "suspicious_indicators", []
                        ).append("CSV structure was not completely validated.")
                        result["security_analysis"]["suspicious"] = True
                    else:
                        csv_details["status"] = "extracted"
                        csv_details["limitation"] = None
                        result["analysis_status"] = (
                            "analyzed"
                            if result["security_analysis"].get("text_stream_scan_complete")
                            else "partial"
                        )
            else:
                result["extracted_text"] = csv_analysis["extracted_text"]
                csv_security = csv_analysis["security_analysis"]
                stream_security = text_inspection["security_analysis"]
                # Stream rules retain structured records with occurrence counts
                # and source locations; those dictionaries are not hashable.
                # Compare whole records so deduplication preserves their details.
                merged_indicators = list(csv_security.get("suspicious_indicators", []))
                for indicator in stream_security.get("suspicious_indicators", []):
                    if indicator not in merged_indicators:
                        merged_indicators.append(indicator)
                csv_security["suspicious_indicators"] = merged_indicators
                csv_security["suspicious"] = bool(csv_security["suspicious_indicators"])
                for key in (
                    "text_stream_scan_performed",
                    "text_stream_scan_complete",
                ):
                    if key in stream_security:
                        csv_security[key] = stream_security[key]
                result["security_analysis"] = csv_security
                csv_details = csv_analysis.get("security_analysis", {}).get("dataset_summary", {})
                result["content_extraction_details"].update({
                    "structured_parser": "csv_url_dataset",
                    "structured_parse_status": (
                        "completed" if csv_analysis["analysis_status"] == "analyzed" else "partial"
                    ),
                    "structured_validation_complete": csv_analysis["analysis_status"] == "analyzed",
                    "rows_processed": csv_details.get("rows_processed"),
                    "characters_retained": 0,
                    "characters_omitted_from_retention": text_inspection["details"].get("characters_inspected", 0),
                    "retained_sections": [],
                    "retention_status": "aggregated_dataset_summary",
                })
                if (
                    csv_analysis["analysis_status"] != "analyzed"
                    or not stream_security.get("text_stream_scan_complete", False)
                ):
                    result["analysis_status"] = "partial"
                else:
                    result["analysis_status"] = "analyzed"
                    result["content_extraction_details"]["status"] = "extracted"
                    result["content_extraction_details"]["limitation"] = None
            if size_bytes == 0:
                result["analysis_status"] = "partial"
                result["security_analysis"]["message"] = (
                    "The CSV file is empty; no rows were available for inspection."
                )

        elif detected_type == "Rich Text Format document" or (
            extension in DOCUMENT_EXTENSIONS | SPREADSHEET_EXTENSIONS | PRESENTATION_EXTENSIONS
            and _looks_like_text(file_path)
        ) or _looks_like_text(file_path) or (
            extension in TEXT_EXTENSIONS and size_bytes == 0
        ):
            result["category"] = "spreadsheet" if extension in SPREADSHEET_EXTENSIONS else "presentation" if extension in PRESENTATION_EXTENSIONS else "document"
            if detected_type == "Rich Text Format document" or extension == ".rtf":
                result["extracted_text"] = extract_rtf_text(
                    file_path, result["content_extraction_details"]
                )
            else:
                text_inspection = inspect_text_file_stream(file_path, extension, basic_info)
                result["extracted_text"] = text_inspection["text"]
                result["security_analysis"] = text_inspection["security_analysis"]
                result["content_extraction_details"] = text_inspection["details"]
                result["analysis_status"] = text_inspection["analysis_status"]
                if text_inspection.get("log_analysis") is not None:
                    result["log_analysis"] = text_inspection["log_analysis"]
            if detected_type == "Rich Text Format document" or extension == ".rtf":
                result["security_analysis"] = analyze_text_content(
                    result["extracted_text"], extension
                )
            if size_bytes == 0:
                result["analysis_status"] = "partial"
                result["security_analysis"]["message"] = (
                    "The text file is empty; no content was available for security inspection."
                )

        else:
            result["category"] = "unknown"
            result["analysis_status"] = "unsupported"
            result["security_analysis"] = _analyze_unknown_binary(file_path, detected_type)
            result["extracted_text"] = "\n".join(result["security_analysis"].get("strings", []))

    except Exception as error:
        result["analysis_status"] = "partial"
        result["error"] = str(error)
        result.setdefault("content_extraction_details", {}).update({
            "status": "failed",
            "error": f"{type(error).__name__}: {error}",
        })
        result["security_analysis"] = {
            "analysis_type": "safe_static_analysis_error",
            "status": "Analysis incomplete; file is not classified as safe.",
            "error": str(error),
            "suspicious_indicators": [],
            "suspicious": False,
            "execution_performed": False,
        }

    security_analysis = result.get("security_analysis")
    if isinstance(security_analysis, dict):
        extraction_status = (result.get("content_extraction_details") or {}).get("status")
        if extraction_status == "failed":
            result["analysis_status"] = "failed"
        elif extraction_status == "unsupported":
            result["analysis_status"] = "unsupported"
        elif extraction_status in {"partial", "encrypted"}:
            result["analysis_status"] = "partial"
        if (
            result.get("analysis_status") not in {"failed", "unsupported"}
            and security_analysis.get("analysis_status") in {"partial", "unsupported_or_corrupt"}
        ):
            result["analysis_status"] = "partial"

        if result.get("category") in {"document", "spreadsheet", "presentation"}:
            if (
                not result.get("extracted_text", "").strip()
                and result.get("analysis_status") not in {"failed", "unsupported"}
            ):
                result["analysis_status"] = "partial"
                security_analysis.setdefault(
                    "message",
                    "No readable document content was extracted; the file is not classified as safe.",
                )
            macro_files = security_analysis.get("macro_files") or []
            embedded_files = security_analysis.get("embedded_files") or []
            content_details = result.get("content_extraction_details", {})
            presentation_objects = "uninspected_embedded_objects" in content_details
            unsupported_objects = int(
                content_details.get(
                    "uninspected_embedded_objects"
                    if presentation_objects
                    else "uninspected_ole_objects",
                    0,
                ) or 0
            )
            skipped_rtf_content = bool(
                result.get("content_extraction_details", {}).get(
                    "embedded_rtf_content_skipped"
                )
            )
            if macro_files or embedded_files or unsupported_objects or skipped_rtf_content:
                result["analysis_status"] = "partial"
                details = []
                if macro_files:
                    details.append(
                        f"{len(macro_files)} macro-bearing package member(s) were identified but their code was not analyzed"
                    )
                if embedded_files:
                    details.append(
                        f"{len(embedded_files)} embedded object(s) were identified but not fully content-inspected"
                    )
                if unsupported_objects:
                    details.append(
                        (
                            f"{unsupported_objects} presentation image/object item(s) could not be fully inspected"
                            if presentation_objects
                            else f"{unsupported_objects} embedded OLE object(s) could not be fully inspected"
                        )
                    )
                if skipped_rtf_content:
                    details.append(
                        "embedded picture/object content in the RTF was not inspected"
                    )
                existing_message = str(security_analysis.get("message") or "").strip()
                limitation = "; ".join(details) + "."
                security_analysis["message"] = (
                    f"{existing_message} {limitation}".strip()
                )

        if (
            result.get("category") == "executable"
            and size_bytes > MAX_STATIC_STRINGS_BYTES
        ):
            result["analysis_status"] = "partial"
            security_analysis.setdefault("suspicious_indicators", []).append(
                "Printable-string inspection was limited to the first configured byte range."
            )
            security_analysis["message"] = (
                "Static metadata and bounded strings were inspected; the file exceeded the "
                "configured printable-string inspection range and is not fully scanned."
            )
        if (
            result["analysis_status"] == "analyzed"
            and (
                security_analysis.get("error")
                or (extraction_status != "extracted" and (
                    any(marker in str(result.get("extracted_text", "")).lower() for marker in (
                    "extraction skipped:",
                    "truncated at the safe",
                    "text extraction truncated",
                    "[ocr skipped:",
                    "[ocr truncated:",
                    "[ocr incomplete:",
                    "scanned-page ocr limit reached",
                    "[pdf analysis truncated:",
                    "[pdf contains no pages",
                    "[pdf contains no extractable",
                    "[extraction truncated",
                    "extraction skipped:",
                    "extraction failed:",
                    "ocr unavailable:",
                    "[pdf text extraction reached",
                    "embedded-image ocr limit reached",
                ))
                or str(result.get("extracted_text", "")).startswith((
                    "Text extraction failed:",
                    "DOCX extraction failed:",
                    "Spreadsheet extraction failed:",
                    "PowerPoint extraction failed:",
                    "OpenDocument extraction failed:",
                ))
                ))
            )
        ):
            result["analysis_status"] = "partial"

        if not _extension_matches_signature(extension, detected_type):
            security_analysis.setdefault("suspicious_indicators", []).append(
                f"Filename extension {extension or '[none]'} does not match detected content type {detected_type}."
            )
            security_analysis["suspicious"] = True
            result["file_info"]["extension_mismatch"] = True
            result["file_info"]["mime_mismatch"] = bool(
                result["file_info"].get("detected_mime_type")
            )
            mismatch_message = (
                f"The declared extension does not match the detected {detected_type} signature. "
                "The detected content was inspected statically; treat the mismatch as suspicious."
            )
            if result["analysis_status"] in {"failed", "unsupported"}:
                existing_message = str(security_analysis.get("message") or "").strip()
                if mismatch_message not in existing_message:
                    security_analysis["message"] = " ".join(
                        part for part in (existing_message, mismatch_message) if part
                    )
            else:
                result["analysis_status"] = "partial"
                security_analysis["message"] = mismatch_message

    extraction_details = result.get("content_extraction_details") or {}
    extraction_status = extraction_details.get("status")
    if result.get("analysis_status") == "analyzed":
        if extraction_status == "unsupported":
            result["analysis_status"] = "unsupported"
        elif extraction_status == "failed":
            result["analysis_status"] = "failed"
        elif extraction_status in {"partial", "encrypted"}:
            result["analysis_status"] = "partial"

    if result.get("category") == "archive" and isinstance(security_analysis, dict):
        coverage_notes = []

        def collect_member_scope(parent, ancestry=()):
            for member in parent.get("members_analyzed") or []:
                if not isinstance(member, dict):
                    continue
                path = (*ancestry, str(member.get("filename") or "unknown"))
                nested = member.get("security_analysis")
                details = (member.get("content_extraction_details") or {}) if not (
                    isinstance(nested, dict) and isinstance(nested.get("members_analyzed"), list)
                ) else {}
                for note in details.get("coverage_notes") or []:
                    if isinstance(note, str) and note.strip():
                        coverage_notes.append(f"Archive member {'!/'.join(path)}: {note.strip()}")
                if isinstance(nested, dict):
                    collect_member_scope(nested, path)

        collect_member_scope(security_analysis)
        complete = (result.get("analysis_status") == "analyzed"
                    and security_analysis.get("member_count_known") is True
                    and security_analysis.get("members_inspected_count")
                    == security_analysis.get("regular_file_members_count"))
        result.setdefault("content_extraction_details", {}).update({
            "status": "extracted" if complete else result.get("analysis_status", "partial"),
            "configured_inspection_complete": complete,
            "inspection_scope": "archive_members_and_configured_static_checks",
            "coverage_notes": list(dict.fromkeys(coverage_notes)),
        })

    unbounded_final_text = result.get("extracted_text") or ""
    final_text_was_truncated = len(unbounded_final_text) > MAX_EXTRACTED_TEXT_CHARS
    result["extracted_text"] = unbounded_final_text[:MAX_EXTRACTED_TEXT_CHARS]
    if final_text_was_truncated or (
        "[extraction truncated" in result["extracted_text"].lower()
        and (result.get("content_extraction_details") or {}).get("character_truncated") is not False
    ):
        details = result.setdefault("content_extraction_details", {})
        if final_text_was_truncated:
            details["character_truncated"] = True
            details["source_characters"] = max(
                len(unbounded_final_text), int(details.get("source_characters") or 0),
            )
        if details.get("status") not in {"encrypted", "unsupported", "failed"}:
            details["status"] = "partial"
        details.setdefault(
            "limitation",
            "Extracted text reached the configured character limit; omitted content was not inspected.",
        )
        result["analysis_status"] = "partial"
    declared_extraction_status = (
        result.get("content_extraction_details") or {}
    ).get("status")
    if declared_extraction_status in {"extracted", "no_text_extracted", "partial", "unsupported", "encrypted", "failed"}:
        result["content_extraction_status"] = declared_extraction_status
    else:
        result["content_extraction_status"] = (
            "partial"
            if any(
            marker in result["extracted_text"].lower()
            for marker in (
                "truncated at the safe",
                "extraction truncated",
                "extraction skipped:",
                "extraction failed:",
                "ocr skipped:",
                "ocr unavailable:",
                "ocr incomplete:",
                "ocr truncated:",
                "scanned-page ocr limit reached",
                "[pdf analysis truncated:",
                "[pdf text extraction reached",
                "embedded-image ocr limit reached",
                "[pdf contains no pages",
                "[pdf contains no extractable",
            )
            )
            else "extracted" if result["extracted_text"].strip() else "no_text_extracted"
        )
    extracted_text_length = len(result["extracted_text"])
    extraction_details = result.get("content_extraction_details") or {}
    content_extraction = {
        "status": result["content_extraction_status"],
        "source_size_bytes": size_bytes,
        "extracted_characters": extracted_text_length,
        "character_limit": extraction_details.get(
            "character_limit", MAX_EXTRACTED_TEXT_CHARS
        ),
    }
    for detail_key, output_key in (
        ("bytes_inspected", "bytes_inspected"),
        ("omitted_bytes", "omitted_bytes"),
        ("characters_inspected", "characters_inspected"),
        ("characters_retained", "characters_retained"),
        ("character_limit", "character_limit"),
        ("characters_omitted_from_retention", "characters_omitted_from_retention"),
        ("uninspected_character_count", "uninspected_character_count"),
        ("chunks_processed", "chunks_processed"),
        ("chunk_size_bytes", "chunk_size_bytes"),
        ("stop_reason", "stop_reason"),
        ("limitation", "limitation"),
        ("retention_status", "retention_status"),
        ("static_inspection_status", "static_inspection_status"),
        ("structured_parser", "structured_parser"),
        ("structured_parse_status", "structured_parse_status"),
        ("structured_validation_complete", "structured_validation_complete"),
        ("rows_processed", "rows_processed"),
        ("character_truncated", "character_truncated"),
        ("text_extraction_status", "text_extraction_status"),
        ("ocr_status", "ocr_status"),
        ("configured_inspection_complete", "configured_inspection_complete"),
        ("inspection_scope", "inspection_scope"),
        ("coverage_notes", "coverage_notes"),
    ):
        if detail_key in extraction_details:
            content_extraction[output_key] = extraction_details[detail_key]
    if result.get("content_extraction_details"):
        content_extraction["details"] = result["content_extraction_details"]
    file_security = result.get("security_analysis") or {}
    if isinstance(file_security, dict):
        static_indicators = file_security.get("suspicious_indicators", [])
        if isinstance(static_indicators, list):
            result["normalized_findings"] = normalize_evidence_records(
                static_indicators,
                source="file",
                extraction_method=(
                    str(file_security.get("analysis_type") or "static_file_analysis")
                ),
                file_info=result.get("file_info"),
            )
            if isinstance(result.get("log_analysis"), dict):
                result["normalized_findings"].extend(result["log_analysis"].get("findings", []))
        if result.get("category") == "document":
            extracted_document_evidence = [
                *extract_document_lure_evidence(result["extracted_text"]),
                *extract_payment_diversion_evidence(result["extracted_text"]),
            ]
            existing_document_evidence = file_security.get("document_threat_evidence", [])
            document_evidence = []
            seen_document_evidence = set()
            for item in (
                (existing_document_evidence if isinstance(existing_document_evidence, list) else [])
                + extracted_document_evidence
            ):
                if not isinstance(item, dict):
                    continue
                identity = (
                    str(item.get("kind") or ""),
                    " ".join(str(item.get("text") or item.get("matched_evidence") or "").casefold().split()),
                )
                if identity not in seen_document_evidence:
                    seen_document_evidence.add(identity)
                    document_evidence.append(item)
            file_security["document_threat_evidence"] = document_evidence
            result["normalized_findings"] = merge_evidence_records(
                result.get("normalized_findings", []),
                normalize_evidence_records(
                    document_evidence,
                    source="document",
                    file_info=result.get("file_info"),
                ),
            )
    if (
        extension in TEXT_EXTENSIONS | SCRIPT_EXTENSIONS
        and file_security.get("analysis_type") != "static_csv_url_dataset"
    ):
        text_input_limit = (
            MAX_RTF_SOURCE_BYTES if extension == ".rtf" else MAX_TEXT_FILE_BYTES
        )
        content_extraction.setdefault(
            "input_bytes_read_for_text",
            min(size_bytes, text_input_limit),
        )
        content_extraction.setdefault("input_byte_limit", text_input_limit)
    elif file_security.get("analysis_type") == "static_csv_url_dataset":
        dataset_summary = file_security.get("dataset_summary") or {}
        content_extraction["rows_processed"] = dataset_summary.get("rows_processed")
        content_extraction["url_values_analyzed"] = dataset_summary.get("url_values_analyzed")
    result["content_extraction"] = content_extraction
    if (
        result["content_extraction_status"] == "partial"
        and isinstance(result.get("security_analysis"), dict)
    ):
        if (
            extension in TEXT_EXTENSIONS | SCRIPT_EXTENSIONS
            and "input_bytes_read_for_text" in content_extraction
            and isinstance(content_extraction.get("chunks_processed"), int)
        ):
            bytes_read = content_extraction["input_bytes_read_for_text"]
            chars_inspected = content_extraction.get("characters_inspected")
            chars_retained = content_extraction.get(
                "characters_retained", extracted_text_length
            )
            chunks = content_extraction.get("chunks_processed")
            omitted_bytes = content_extraction.get(
                "omitted_bytes", max(0, size_bytes - bytes_read)
            )
            coverage_message = (
                f"Incrementally inspected {bytes_read:,} of {size_bytes:,} input bytes"
                + (f" across {chunks:,} chunks" if isinstance(chunks, int) else "")
                + (f" and {chars_inspected:,} decoded characters" if isinstance(chars_inspected, int) else "")
                + f"; retained {chars_retained:,} characters for downstream analysis."
            )
            if omitted_bytes:
                coverage_message += f" {omitted_bytes:,} bytes were not inspected."
            limitation = str(
                extraction_details.get("limitation")
                or extraction_details.get("stop_reason")
                or ""
            ).strip()
            if limitation and limitation not in coverage_message:
                coverage_message += f" {limitation}"
            existing_message = str(
                result["security_analysis"].get("message") or ""
            ).strip()
            if existing_message and existing_message not in coverage_message:
                coverage_message += f" {existing_message}"
            result["security_analysis"]["message"] = coverage_message
        elif not result["security_analysis"].get("message"):
            limitation = str(extraction_details.get("limitation") or "").strip()
            if limitation:
                result["security_analysis"]["message"] = limitation
            elif extraction_details.get("character_truncated") or extraction_details.get("source_truncated"):
                result["security_analysis"]["message"] = (
                    f"Text extraction retained {extracted_text_length:,} characters before reaching "
                    "a configured safety limit; omitted content was not inspected."
                )
            else:
                result["security_analysis"]["message"] = (
                    f"Text extraction retained {extracted_text_length:,} characters; "
                    "a document inspection step was incomplete. See the extraction details for its status."
                )
    result["execution_performed"] = False
    result["completion_status"] = {
        "analyzed": "completed",
        "partial": "partial",
        "unsupported": "unsupported",
    }.get(result["analysis_status"], "failed")
    return result
