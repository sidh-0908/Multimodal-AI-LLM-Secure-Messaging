"""Inventory an explicitly supplied dataset without executing its contents.

The archive is extracted into an isolated directory after complete path, link,
duplicate, size and compression-ratio preflight. All content stays on disk.
Console output contains counts only. Run with the project's Python environment.
"""

from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
import mimetypes
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
import time
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

MAX_DATASET_BYTES = 2 * 1024**3
MAX_FILE_BYTES = 256 * 1024**2
MAX_RATIO = 1000
EXPECTED_COUNT = 115


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024**2), b""):
            digest.update(chunk)
    return digest.hexdigest()


def save_json(path: Path, value) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False), encoding="utf-8")


def preflight(infos: list[zipfile.ZipInfo], destination: Path) -> list[zipfile.ZipInfo]:
    files, seen, total = [], set(), 0
    for info in infos:
        name = info.filename
        path = PurePosixPath(name)
        if (not name or "\\" in name or path.is_absolute() or
                any(part in {".", ".."} or ":" in part for part in path.parts) or
                any(ord(character) < 32 for character in name)):
            raise ValueError("Unsafe archive path rejected")
        target = (destination / Path(*path.parts)).resolve()
        if not target.is_relative_to(destination.resolve()):
            raise ValueError("Archive path escapes isolated dataset directory")
        mode = info.external_attr >> 16
        if stat.S_ISLNK(mode):
            raise ValueError("Dataset symlink rejected")
        normalized = str(target).casefold()
        if normalized in seen:
            raise ValueError("Duplicate or case-colliding archive path rejected")
        seen.add(normalized)
        if info.flag_bits & 1:
            raise ValueError("Encrypted dataset container requires a password")
        if not info.is_dir():
            total += info.file_size
            if info.file_size > MAX_FILE_BYTES or total > MAX_DATASET_BYTES:
                raise ValueError("Dataset expansion limit exceeded")
            if info.file_size / max(1, info.compress_size) > MAX_RATIO:
                raise ValueError("Dataset compression ratio limit exceeded")
            files.append(info)
    return files


def content_format(path: Path) -> tuple[str, str | None]:
    """Identify signatures independently of filename and of application verdicts."""
    with path.open("rb") as stream:
        head = stream.read(65536)
    signatures = [
        (b"MZ", "Windows PE/DOS executable", "application/vnd.microsoft.portable-executable"),
        (b"\x7fELF", "ELF binary", "application/x-elf"),
        (b"%PDF-", "PDF document", "application/pdf"),
        (b"\x89PNG\r\n\x1a\n", "PNG image", "image/png"),
        (b"Rar!\x1a\x07", "RAR archive", "application/vnd.rar"),
        (b"7z\xbc\xaf\x27\x1c", "7-Zip archive", "application/x-7z-compressed"),
        (b"{\\rtf", "Rich Text Format document", "application/rtf"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE compound document", "application/x-ole-storage"),
        (b"!<arch>\n", "Unix ar archive", "application/x-archive"),
        (b"\x00asm", "WebAssembly binary", "application/wasm"),
        (b"dex\n", "Android DEX binary", "application/vnd.android.dex"),
        (b"\xed\xab\xee\xdb", "RPM package", "application/x-rpm"),
        (b"Microsoft C/C++ MSF", "Microsoft PDB database", "application/octet-stream"),
    ]
    if head.startswith(b"\xca\xfe\xba\xbe"):
        return "Java class or Mach-O fat header (structure requires validation)", "application/octet-stream"
    if head[:4] in {b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"}:
        return "Mach-O binary", "application/x-mach-binary"
    for prefix, kind, mime in signatures:
        if head.startswith(prefix):
            return kind, mime
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        try:
            with zipfile.ZipFile(path) as package:
                names = set(package.namelist())
                if "word/document.xml" in names:
                    return "Office Open XML Word package", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                if "xl/workbook.xml" in names:
                    return "Office Open XML Excel package", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                if "ppt/presentation.xml" in names:
                    return "Office Open XML PowerPoint package", "application/vnd.openxmlformats-officedocument.presentationml.presentation"
                if "mimetype" in names and package.getinfo("mimetype").file_size < 256:
                    mime = package.read("mimetype").decode("ascii", errors="replace")
                    if mime.startswith("application/vnd.oasis.opendocument."):
                        return "OpenDocument " + mime.rsplit(".", 1)[-1] + " package", mime
                if "AndroidManifest.xml" in names:
                    return "Android APK ZIP package", "application/vnd.android.package-archive"
                if "META-INF/MANIFEST.MF" in names:
                    return "Java JAR ZIP package", "application/java-archive"
        except (zipfile.BadZipFile, OSError):
            return "Corrupt ZIP-signature container", "application/zip"
        return "ZIP container", "application/zip"
    if len(head) >= 32774 and head[32769:32774] == b"CD001":
        return "ISO 9660 image", "application/x-iso9660-image"
    if not head:
        return "Empty file", "application/octet-stream"
    sample = head.decode("utf-8", errors="replace")
    printable = sum(character.isprintable() or character in "\r\n\t" for character in sample) / max(1, len(sample))
    if b"\x00" not in head and printable > 0.96 and sample.count("\ufffd") / max(1, len(sample)) < 0.01:
        if sample.lstrip().startswith(("{", "[")):
            try:
                json.loads(path.read_text(encoding="utf-8-sig"))
                return "JSON text", "application/json"
            except (ValueError, UnicodeError):
                pass
        return "Plain UTF-8/ASCII text", "text/plain"
    return "Unrecognized binary data", "application/octet-stream"


def write_manifest_csv(path: Path, files: list[dict]) -> None:
    keys = ["file_number", "original_filename", "relative_directory", "relative_path", "extension",
            "mime_type", "detected_mime_type", "detected_format", "size_bytes", "sha256",
            "expected_category", "expected_basis", "analysis_status", "extraction_status",
            "threat_classification", "confidence_score", "processing_time_seconds", "error_details"]
    with path.open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.DictWriter(stream, fieldnames=keys, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(files)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zip", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, default=ROOT / ".validation-dataset-115")
    arguments = parser.parse_args()
    output = arguments.output_dir.resolve()
    if not output.is_relative_to(ROOT):
        raise SystemExit("Dataset outputs must stay inside the project workspace")
    output.mkdir(parents=True, exist_ok=True)
    (output / ".gitignore").write_text("*\n!.gitignore\n", encoding="utf-8")
    extracted = output / "extracted"
    extracted.mkdir(exist_ok=True)
    source = arguments.zip.resolve()
    started = time.perf_counter()
    records = []
    with zipfile.ZipFile(source) as archive:
        infos = preflight(archive.infolist(), extracted)
        if len(infos) != EXPECTED_COUNT:
            raise SystemExit(f"Expected {EXPECTED_COUNT} files; ZIP contains {len(infos)}")
        for number, info in enumerate(infos, 1):
            relative = PurePosixPath(info.filename)
            destination = extracted / Path(*relative.parts)
            destination.parent.mkdir(parents=True, exist_ok=True)
            # A short sibling temporary name preserves long supplied filenames
            # without exceeding the legacy Windows path limit during extraction.
            temporary = destination.with_name(f".inventory-{number}.part")
            written = 0
            with archive.open(info) as origin, temporary.open("wb") as target:
                for chunk in iter(lambda: origin.read(1024**2), b""):
                    written += len(chunk)
                    if written > info.file_size or written > MAX_FILE_BYTES:
                        raise ValueError("Archive output exceeded declared safe size")
                    target.write(chunk)
            if written != info.file_size:
                raise ValueError("Archive output size does not match its metadata")
            os.replace(temporary, destination)
            detected, detected_mime = content_format(destination)
            declared = mimetypes.guess_type(destination.name)[0] or "application/octet-stream"
            records.append({
                "file_number": number, "original_filename": relative.name,
                "relative_directory": str(relative.parent), "relative_path": str(relative),
                "extension": destination.suffix.lower(), "mime_type": declared,
                "detected_mime_type": detected_mime, "detected_format": detected,
                "size_bytes": written, "sha256": sha256(destination),
                "zip_crc32": f"{info.CRC:08x}", "expected_category": "not_yet_established",
                "expected_basis": "Content inspection pending; filenames are not classification evidence.",
                "analysis_status": "not_attempted", "extraction_status": "not_attempted",
                "threat_classification": None, "confidence_score": None,
                "processing_time_seconds": None, "error_details": None,
            })
    actual = [path for path in extracted.rglob("*") if path.is_file()]
    if len(actual) != len(records):
        raise ValueError("Extracted directory has unexpected extra or missing files")
    manifest = {
        "schema_version": 1, "source_archive": str(source), "source_archive_sha256": sha256(source),
        "extracted_root": str(extracted), "file_count": len(records),
        "expanded_bytes": sum(record["size_bytes"] for record in records),
        "files": records,
    }
    save_json(output / "manifest.json", manifest)
    write_manifest_csv(output / "manifest.csv", records)
    summary = {"file_count": len(records), "expanded_bytes": manifest["expanded_bytes"],
               "extensions": dict(collections.Counter(record["extension"] for record in records)),
               "detected_formats": dict(collections.Counter(record["detected_format"] for record in records)),
               "inventory_seconds": round(time.perf_counter() - started, 3),
               "source_archive_sha256": manifest["source_archive_sha256"],
               "all_filenames_preserved": True, "files_executed": 0}
    save_json(output / "inventory-summary.json", summary)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
