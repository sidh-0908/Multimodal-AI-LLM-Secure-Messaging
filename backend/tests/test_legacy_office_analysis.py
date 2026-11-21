"""Regression coverage for native legacy XLS/PPT and OpenDocument ODP analysis."""

from __future__ import annotations

import json
import io
import os
import struct
import tempfile
import unittest
import unittest.mock
import uuid
import zipfile
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

import openpyxl
import xlwt
from fastapi.testclient import TestClient

from ai_engine import ai_pipeline, file_analyzer
from ai_engine.llm_processor import _prepare_evidence
from backend import database


_IMPORT_DATABASE = tempfile.TemporaryDirectory(prefix="securechat-legacy-office-import-")
database.DATABASE_NAME = os.path.join(_IMPORT_DATABASE.name, "import.db")
from backend import main  # noqa: E402


OLE_MAGIC = bytes.fromhex("D0CF11E0A1B11AE1")
FREE_SECTOR = 0xFFFFFFFF
END_OF_CHAIN = 0xFFFFFFFE
FAT_SECTOR = 0xFFFFFFFD
ODP_MIME = "application/vnd.oasis.opendocument.presentation"
SUSPICIOUS_REQUEST = (
    "Send your current password and one-time code before your account is "
    "restricted within 15 minutes."
)


def _ole_directory_entry(name, object_type, start_sector, stream_size, *, child=FREE_SECTOR):
    entry = bytearray(128)
    encoded_name = name.encode("utf-16le") + b"\0\0"
    entry[:len(encoded_name)] = encoded_name
    struct.pack_into("<H", entry, 64, len(encoded_name))
    entry[66] = object_type
    entry[67] = 1
    struct.pack_into("<III", entry, 68, FREE_SECTOR, FREE_SECTOR, child)
    struct.pack_into("<I", entry, 116, start_sector)
    struct.pack_into("<Q", entry, 120, stream_size)
    return entry


def _write_single_stream_ole(path: Path, stream_name: str, stream_data: bytes) -> None:
    """Build a CFB/OLE file with one regular stream for genuine BIFF/PPT fixtures."""
    stream_size = max(4096, ((len(stream_data) + 511) // 512) * 512)
    stream = stream_data.ljust(stream_size, b"\0")
    sector_count = stream_size // 512
    directory_sector = sector_count
    fat_sector = directory_sector + 1

    header = bytearray(512)
    header[:8] = OLE_MAGIC
    struct.pack_into("<HHHHH", header, 24, 0x003E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<I", header, 40, 0)
    struct.pack_into("<I", header, 44, 1)
    struct.pack_into("<I", header, 48, directory_sector)
    struct.pack_into("<I", header, 52, 0)
    struct.pack_into("<I", header, 56, 4096)
    struct.pack_into("<II", header, 60, END_OF_CHAIN, 0)
    struct.pack_into("<II", header, 68, END_OF_CHAIN, 0)
    for index in range(109):
        struct.pack_into("<I", header, 76 + index * 4, fat_sector if index == 0 else FREE_SECTOR)

    directory = bytearray(512)
    directory[:128] = _ole_directory_entry("Root Entry", 5, END_OF_CHAIN, 0, child=1)
    directory[128:256] = _ole_directory_entry(stream_name, 2, 0, stream_size)
    fat = [FREE_SECTOR] * 128
    for index in range(sector_count):
        fat[index] = index + 1 if index + 1 < sector_count else END_OF_CHAIN
    fat[directory_sector] = END_OF_CHAIN
    fat[fat_sector] = FAT_SECTOR

    with path.open("wb") as target:
        target.write(header)
        target.write(stream)
        target.write(directory)
        target.write(struct.pack("<128I", *fat))


def _write_ole_streams(path: Path, streams: dict[str, bytes]) -> None:
    """Build a small CFB file with regular and mini streams for PPT fixtures."""
    sector_size = 512
    mini_sector_size = 64
    big_stream_sectors = {}
    mini_stream_data = bytearray()
    mini_fat = []
    mini_stream_entries = {}
    regular_sector_data = []
    fat_chains = {}

    for name, data in streams.items():
        if len(data) >= 4096:
            sectors = max(1, (len(data) + sector_size - 1) // sector_size)
            big_stream_sectors[name] = (data, sectors)
            continue
        blocks = max(1, (len(data) + mini_sector_size - 1) // mini_sector_size)
        first_mini_sector = len(mini_fat)
        mini_stream_data.extend(data.ljust(blocks * mini_sector_size, b"\0"))
        for index in range(blocks):
            mini_fat.append(
                first_mini_sector + index + 1
                if index + 1 < blocks else END_OF_CHAIN
            )
        mini_stream_entries[name] = (first_mini_sector, len(data))

    next_sector = 0
    for name, (data, count) in big_stream_sectors.items():
        start = next_sector
        padded = data.ljust(count * sector_size, b"\0")
        regular_sector_data.extend(
            padded[index * sector_size:(index + 1) * sector_size]
            for index in range(count)
        )
        fat_chains[name] = list(range(start, start + count))
        next_sector += count

    root_mini_stream_start = END_OF_CHAIN
    root_mini_stream_size = len(mini_stream_data)
    if mini_stream_data:
        count = (len(mini_stream_data) + sector_size - 1) // sector_size
        root_mini_stream_start = next_sector
        padded = bytes(mini_stream_data).ljust(count * sector_size, b"\0")
        regular_sector_data.extend(
            padded[index * sector_size:(index + 1) * sector_size]
            for index in range(count)
        )
        fat_chains["__root_mini_stream__"] = list(range(next_sector, next_sector + count))
        for name, (first_mini_sector, logical_size) in mini_stream_entries.items():
            big_stream_sectors[name] = (first_mini_sector, logical_size)
        next_sector += count

    mini_fat_sector_count = max(1, (len(mini_fat) * 4 + sector_size - 1) // sector_size) if mini_fat else 0
    mini_fat_start = next_sector if mini_fat_sector_count else END_OF_CHAIN
    if mini_fat_sector_count:
        mini_fat_data = struct.pack("<" + "I" * len(mini_fat), *mini_fat)
        mini_fat_data = mini_fat_data.ljust(mini_fat_sector_count * sector_size, b"\xff")
        regular_sector_data.extend(
            mini_fat_data[index * sector_size:(index + 1) * sector_size]
            for index in range(mini_fat_sector_count)
        )
        fat_chains["__mini_fat__"] = list(range(next_sector, next_sector + mini_fat_sector_count))
        next_sector += mini_fat_sector_count

    directory_sector_count = max(1, (len(streams) + 1 + 3) // 4)
    directory_start = next_sector
    regular_sector_data.extend([bytes(sector_size)] * directory_sector_count)
    fat_chains["__directory__"] = list(range(next_sector, next_sector + directory_sector_count))
    next_sector += directory_sector_count

    fat_sector_count = max(1, (next_sector + 128 + 127) // 128)
    while fat_sector_count != (next_sector + fat_sector_count + 127) // 128:
        fat_sector_count = (next_sector + fat_sector_count + 127) // 128
    if fat_sector_count > 109:
        raise ValueError("The small OLE fixture exceeds the header DIFAT capacity.")
    fat_sector_ids = list(range(next_sector, next_sector + fat_sector_count))
    for sector_id in fat_sector_ids:
        regular_sector_data.append(bytes(sector_size))

    directory = bytearray(directory_sector_count * sector_size)
    root_start = root_mini_stream_start
    directory[:128] = _ole_directory_entry(
        "Root Entry", 5, root_start, root_mini_stream_size,
        child=1 if streams else FREE_SECTOR,
    )
    stream_names = list(streams)
    for index, name in enumerate(stream_names, start=1):
        if name in mini_stream_entries:
            start_sector, logical_size = mini_stream_entries[name]
        else:
            start_sector = fat_chains[name][0]
            logical_size = len(streams[name])
        entry = _ole_directory_entry(name, 2, start_sector, logical_size)
        struct.pack_into("<I", entry, 72, index + 1 if index < len(stream_names) else FREE_SECTOR)
        struct.pack_into("<I", entry, 76, FREE_SECTOR)
        directory[index * 128:(index + 1) * 128] = entry
    for index, sector_id in enumerate(fat_chains["__directory__"]):
        regular_sector_data[sector_id] = directory[index * sector_size:(index + 1) * sector_size]

    fat = [FREE_SECTOR] * (fat_sector_count * 128)
    for chain_name, chain in fat_chains.items():
        for index, sector_id in enumerate(chain):
            fat[sector_id] = chain[index + 1] if index + 1 < len(chain) else END_OF_CHAIN
    for sector_id in fat_sector_ids:
        fat[sector_id] = FAT_SECTOR
    for index, sector_id in enumerate(fat_sector_ids):
        sector = struct.pack("<128I", *fat[index * 128:(index + 1) * 128])
        regular_sector_data[sector_id] = sector

    header = bytearray(sector_size)
    header[:8] = OLE_MAGIC
    struct.pack_into("<HHHHH", header, 24, 0x003E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<I", header, 40, 0)
    struct.pack_into("<I", header, 44, fat_sector_count)
    struct.pack_into("<I", header, 48, directory_start)
    struct.pack_into("<I", header, 52, 0)
    struct.pack_into("<I", header, 56, 4096)
    struct.pack_into("<II", header, 60, mini_fat_start, mini_fat_sector_count)
    struct.pack_into("<II", header, 68, END_OF_CHAIN, 0)
    for index in range(109):
        value = fat_sector_ids[index] if index < len(fat_sector_ids) else FREE_SECTOR
        struct.pack_into("<I", header, 76 + index * 4, value)
    with path.open("wb") as target:
        target.write(header)
        for sector in regular_sector_data:
            target.write(sector)


def _ppt_shape(
    text: str,
    shape_id: int,
    hyperlink_id: int | None = None,
    interactive_action: int | None = None,
) -> bytes:
    text_box = _ppt_record(0xF00D, b"".join((
        _ppt_record(0x0F9F, struct.pack("<I", 0)),
        _ppt_record(0x0FA0, (text + "\r").encode("utf-16le")),
    )), container=True)
    shape = _ppt_record(0xF00A, struct.pack("<II", shape_id, 0)) + text_box
    if hyperlink_id is not None or interactive_action is not None:
        action = interactive_action if interactive_action is not None else 4
        interactive_payload = struct.pack("<II", 0, hyperlink_id or 0) + bytes((action, 0, 0, 0, 1)) + bytes(3)
        interactive = _ppt_record(0x0FF2, _ppt_record(0x0FF3, interactive_payload), container=True)
        shape += _ppt_record(0xF011, interactive, container=True)
    return _ppt_record(0xF004, shape, container=True)


def _ppt_slide(
    slide_text: str,
    slide_id: int,
    hyperlink_id: int | None = None,
    interactive_action: int | None = None,
) -> bytes:
    slide_atom = _ppt_record(0x03EF, bytes(24))
    drawing_children = _ppt_record(0xF002, _ppt_record(
        0xF003, _ppt_shape(slide_text, slide_id, hyperlink_id, interactive_action), container=True
    ), container=True)
    drawing = _ppt_record(0x040C, drawing_children, container=True)
    return _ppt_record(0x03EE, slide_atom + drawing, container=True)


def _ppt_notes(notes_text: str, slide_id: int) -> bytes:
    notes_atom = _ppt_record(0x03F1, struct.pack("<IHH", slide_id, 0, 0), version=1)
    drawing_children = _ppt_record(0xF002, _ppt_record(
        0xF003, _ppt_shape(notes_text, slide_id + 10_000), container=True
    ), container=True)
    drawing = _ppt_record(0x040C, drawing_children, container=True)
    return _ppt_record(0x03F0, notes_atom + drawing, container=True)


def _ppt_record(
    record_type: int,
    payload: bytes = b"",
    *,
    container: bool = False,
    instance: int = 0,
    version: int = 0,
) -> bytes:
    version_instance = (instance << 4) | (0x000F if container else version)
    return struct.pack("<HHI", version_instance, record_type, len(payload)) + payload


def make_ppt(
    path: Path,
    slide_text: str = "",
    notes_text: str = "",
    hyperlink: str = "",
    *,
    slides: list[str] | None = None,
    notes_by_slide: dict[int, str] | None = None,
    images: list[bytes] | None = None,
    include_embedded_object: bool = False,
    interactive_action: int | None = None,
) -> None:
    """Write a persist-directory-backed legacy PPT fixture with live slide IDs."""
    slide_texts = slides if slides is not None else [slide_text or "Routine presentation content."]
    if not slide_texts:
        slide_texts = [""]
    slide_ids = [0x100 + index for index in range(len(slide_texts))]
    slide_persist_ids = [2 + index for index in range(len(slide_texts))]
    if notes_by_slide is None:
        notes_by_slide = {0: notes_text} if notes_text else {}
    notes_items = list(notes_by_slide.items())
    notes_persist_ids = [2 + len(slide_texts) + index for index in range(len(notes_items))]

    slide_entries = []
    for index, (slide_id, persist_id) in enumerate(zip(slide_ids, slide_persist_ids)):
        payload = struct.pack("<IIIII", persist_id, 0, 0, slide_id, 0)
        slide_entries.append(_ppt_record(0x03F3, payload))
    slide_list = _ppt_record(0x0FF0, b"".join(slide_entries), container=True, instance=0)
    notes_entries = []
    notes_records = []
    for notes_index, ((slide_index, text), notes_persist_id) in enumerate(
        zip(notes_items, notes_persist_ids)
    ):
        payload = struct.pack("<IIIII", notes_persist_id, 0, 0, notes_index + 1, 0)
        notes_entries.append(_ppt_record(0x03F3, payload))
        notes_records.append(_ppt_notes(text, slide_ids[slide_index]))
    notes_list = (
        _ppt_record(0x0FF0, b"".join(notes_entries), container=True, instance=2)
        if notes_entries else b""
    )
    master_persist_id = 2 + len(slide_texts) + len(notes_items)
    master_list = _ppt_record(
        0x0FF0,
        _ppt_record(0x03F3, struct.pack("<IIIII", master_persist_id, 0, 0, 0, 0)),
        container=True,
        instance=1,
    )

    hyperlink_container = b""
    if hyperlink:
        hyperlink_container = _ppt_record(0x0409, b"".join((
            _ppt_record(0x040A, struct.pack("<I", 2)),
            _ppt_record(0x0FD7, b"".join((
                _ppt_record(0x0FD3, struct.pack("<I", 1)),
                _ppt_record(0x0FBA, "Training link".encode("utf-16le")),
                _ppt_record(0x0FBA, hyperlink.encode("utf-16le")),
            )), container=True),
        )), container=True)
    if include_embedded_object:
        hyperlink_container += _ppt_record(0x1011, b"opaque embedded object bytes")
    document = _ppt_record(
        0x03E8,
        _ppt_record(0x03E9, bytes(40)) + hyperlink_container + master_list + slide_list + notes_list,
        container=True,
    )

    slide_records = [
        _ppt_slide(
            text,
            slide_id,
            1 if hyperlink and index == 0 else None,
            interactive_action if index == 0 else None,
        )
        for index, (text, slide_id) in enumerate(zip(slide_texts, slide_ids))
    ]
    master_record = _ppt_record(0x03F8, b"", container=True)
    root_records = [document] + slide_records + notes_records + [master_record]
    object_ids = [1] + slide_persist_ids + notes_persist_ids + [master_persist_id]
    objects = []
    offset = 0
    for persist_id, record in zip(object_ids, root_records):
        objects.append((persist_id, offset))
        offset += len(record)
    stream = b"".join(root_records)
    persist_directory = b"".join(
        struct.pack("<II", (1 << 20) | persist_id, record_offset)
        for persist_id, record_offset in objects
    )
    persist_record = _ppt_record(0x1772, persist_directory)
    persist_offset = len(stream)
    stream += persist_record
    user_edit_offset = len(stream)
    user_edit_payload = struct.pack(
        "<IHBBIIIIHH", slide_ids[-1], 0, 0, 3, 0, persist_offset, 1, max(object_ids) + 1, 0, 0
    )
    stream += _ppt_record(0x0FF5, user_edit_payload)

    current_user_payload = struct.pack(
        "<IIIHHBBHI", 20, 0xE391C05F, user_edit_offset, 0, 0x03F4, 3, 0, 0, 8
    )
    current_user = _ppt_record(0x0FF6, current_user_payload)
    ole_streams = {"PowerPoint Document": stream, "Current User": current_user}
    if images:
        ole_streams["Pictures"] = b"".join(images)
    _write_ole_streams(path, ole_streams)


def make_xls(path: Path, title: str, *, add_formula: bool = False, empty: bool = False) -> None:
    workbook = xlwt.Workbook()
    sheet = workbook.add_sheet("Access Review")
    if not empty:
        sheet.write(0, 0, title)
        sheet.write(1, 0, "Reference: https://example.invalid/security")
        if add_formula:
            sheet.write(2, 0, xlwt.Formula("1+1"))
    workbook.add_sheet("Reviewer Notes")
    workbook.save(str(path))


def add_xls_url_hyperlink_record(path: Path, row_index: int, column_index: int, target: str) -> None:
    """Add a real BIFF8 HLINK record to the final worksheet in an xlwt fixture."""
    ole_module = file_analyzer.olefile
    with ole_module.OleFileIO(str(path)) as compound_file:
        workbook_data = compound_file.openstream("Workbook").read()

    offset = 0
    worksheet_offset = None
    while offset + 4 <= len(workbook_data):
        record_id, record_size = struct.unpack_from("<HH", workbook_data, offset)
        if record_id == 0x0085:  # BOUNDSHEET
            worksheet_offset = struct.unpack_from("<I", workbook_data, offset + 4)[0]
        offset += 4 + record_size
        if record_id == 0x000A:  # Global-substream EOF
            break
    if worksheet_offset is None:
        raise AssertionError("The XLS fixture has no worksheet BOUNDSHEET record.")

    worksheet_eof = worksheet_offset
    while worksheet_eof + 4 <= len(workbook_data):
        record_id, record_size = struct.unpack_from("<HH", workbook_data, worksheet_eof)
        if record_id == 0x000A:
            break
        worksheet_eof += 4 + record_size
    else:
        raise AssertionError("The XLS fixture has no worksheet EOF record.")

    if any(workbook_data[worksheet_eof + 4 :]):
        raise AssertionError("The XLS fixture has no trailing stream padding for the HLINK record.")

    url_bytes = (target + "\x00").encode("utf-16le")
    hlink_payload = (
        struct.pack("<HHHH", row_index, row_index, column_index, column_index)
        + bytes.fromhex("D0 C9 EA 79 F9 BA CE 11 8C 82 00 AA 00 4B A9 0B")
        + b"\x02\x00\x00\x00"
        + struct.pack("<I", 0x01)  # URL moniker is present
        + bytes.fromhex("E0 C9 EA 79 F9 BA CE 11 8C 82 00 AA 00 4B A9 0B")
        + struct.pack("<I", len(url_bytes))
        + url_bytes
    )
    hlink_record = struct.pack("<HH", 0x01B8, len(hlink_payload)) + hlink_payload
    updated_stream = (
        workbook_data[:worksheet_eof]
        + hlink_record
        + workbook_data[worksheet_eof : len(workbook_data) - len(hlink_record)]
    )
    with ole_module.OleFileIO(str(path), write_mode=True) as compound_file:
        compound_file.write_stream("Workbook", updated_stream)


def make_odp(
    path: Path,
    slide_text: str,
    *,
    notes_text: str = "",
    hyperlink: str = "",
    encrypted: bool = False,
    embedded: bool = False,
    image_bytes: bytes | None = None,
    image_name: str = "Pictures/slide-image.png",
) -> None:
    link = (
        f'<text:a xlink:href="{escape(hyperlink)}">security reference</text:a>'
        if hyperlink else ""
    )
    notes = f"<presentation:notes><text:p>{escape(notes_text)}</text:p></presentation:notes>" if notes_text else ""
    image = (
        f'<draw:frame><draw:image xlink:href="{escape(image_name)}"/></draw:frame>'
        if image_bytes is not None else ""
    )
    content = f'''<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
 xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0"
 xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"
 xmlns:presentation="urn:oasis:names:tc:opendocument:xmlns:presentation:1.0"
 xmlns:xlink="http://www.w3.org/1999/xlink">
 <office:body><office:presentation><draw:page draw:name="Security Review">
  <draw:frame><draw:text-box><text:p>{escape(slide_text)} {link}</text:p></draw:text-box></draw:frame>
  {image}
  {notes}
 </draw:page></office:presentation></office:body>
</office:document-content>'''
    manifest_entry = '<manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.presentation"/>'
    if encrypted:
        manifest_entry += (
            '<manifest:file-entry manifest:full-path="content.xml" '
            'manifest:media-type="text/xml"><manifest:encryption-data/></manifest:file-entry>'
        )
    manifest = f'''<?xml version="1.0" encoding="UTF-8"?>
<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">{manifest_entry}</manifest:manifest>'''
    metadata = '''<?xml version="1.0" encoding="UTF-8"?>
<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
 xmlns:dc="http://purl.org/dc/elements/1.1/"><office:meta><dc:title>Security Review</dc:title>
 <dc:creator>Regression Fixture</dc:creator></office:meta></office:document-meta>'''
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("mimetype", ODP_MIME, compress_type=zipfile.ZIP_STORED)
        archive.writestr("content.xml", content)
        archive.writestr("meta.xml", metadata)
        archive.writestr("META-INF/manifest.xml", manifest)
        if embedded:
            archive.writestr("Pictures/slide-image.png", b"not decoded by this fixture parser")
        if image_bytes is not None:
            archive.writestr(image_name, image_bytes)


def make_multi_slide_odp(path: Path, slides: list[tuple[str, str]]) -> None:
    page_xml = "".join(
        f'<draw:page draw:name="{escape(name)}">'
        f'<draw:frame><draw:text-box><text:h>{escape(name)}</text:h>'
        f'<text:p>{text}</text:p></draw:text-box></draw:frame></draw:page>'
        for name, text in slides
    )
    content = f'''<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
 xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0"
 xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"
 xmlns:xlink="http://www.w3.org/1999/xlink">
 <office:body><office:presentation>{page_xml}</office:presentation></office:body>
</office:document-content>'''
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("mimetype", ODP_MIME, compress_type=zipfile.ZIP_STORED)
        archive.writestr("content.xml", content)


def clean_model_response(evidence, progress_callback=None):
    payload_text = json.dumps(_prepare_evidence(evidence), ensure_ascii=False).casefold()
    if any(label in payload_text for label in ("expected_outcome", "expected_risk", "ground truth")):
        raise AssertionError("Fixture labels leaked into model evidence.")
    return {
        "analysis_status": "complete",
        "retryable": False,
        "threat_category": "No Threat Detected",
        "risk_level": "Low",
        "confidence": None,
        "confidence_status": "not_calibrated",
        "evidence": [],
        "explanation": "The mocked model found no threat in the supplied evidence.",
        "recommended_action": "May Open",
    }


class LegacyFileParserTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="securechat-legacy-parser-")
        self.root = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_real_xls_cells_locations_sheets_cached_formulas_and_urls(self):
        path = self.root / "review.xls"
        make_xls(path, "Routine access review completed.", add_formula=True)

        result = file_analyzer.analyze_file(str(path))

        self.assertEqual(result["file_info"]["detected_type"], "Legacy Excel Workbook")
        self.assertEqual(result["file_info"]["mime_type"], "application/vnd.ms-excel")
        self.assertEqual(result["analysis_status"], "analyzed")
        self.assertIn("[SHEET: Access Review CELL A1] Routine access review completed.", result["extracted_text"])
        self.assertIn("[SHEET: Access Review CELL A2] Reference: https://example.invalid/security", result["extracted_text"])
        self.assertIn("[SHEET: Access Review CELL A3 FORMULA] = 1.0+1.0", result["extracted_text"])
        details = result["content_extraction_details"]
        self.assertEqual(details["parser"], "xlrd 2.0.2 (BIFF .xls)")
        self.assertEqual(details["sheets_discovered"], 2)
        self.assertEqual(details["sheets"][0]["name"], "Access Review")
        self.assertEqual(details["formula_cells"], 1)
        self.assertEqual(details["formula_expressions_extracted"], 1)
        self.assertEqual(details["formula_expression_mode"], "text_only_not_evaluated")
        self.assertIn("bounded_text_decompilation", details["sheets"][0]["formula_support"])
        self.assertTrue(details["sheets"][0]["hyperlinks_supported"])
        self.assertNotIn("not exposed by xlrd", " ".join(details["limitations"]))
        self.assertEqual(result["content_extraction_status"], "extracted")
        self.assertFalse(result["execution_performed"])

    def test_real_biff8_hyperlink_relationship_is_extracted_with_cell_location(self):
        path = self.root / "linked.xls"
        workbook = xlwt.Workbook()
        workbook.add_sheet("Legacy Links").write(0, 0, "Open the linked security review")
        workbook.save(str(path))
        add_xls_url_hyperlink_record(
            path, 1, 0, "https://example.invalid/legacy-security-review"
        )

        result = file_analyzer.analyze_file(str(path))

        self.assertEqual(result["analysis_status"], "analyzed")
        self.assertIn(
            "[SHEET: Legacy Links CELL A2 HYPERLINK (url)] "
            "https://example.invalid/legacy-security-review",
            result["extracted_text"],
        )
        details = result["content_extraction_details"]
        self.assertEqual(details["hyperlink_count"], 1)
        self.assertEqual(details["hyperlinks_extracted"], 1)
        self.assertEqual(details["hyperlinks"], ["https://example.invalid/legacy-security-review"])

    def test_xls_extracts_numbers_dates_unicode_formulas_empty_cells_and_all_sheets(self):
        path = self.root / "mixed-content.xls"
        workbook = xlwt.Workbook()
        first = workbook.add_sheet("Quarterly Review")
        first.write(0, 0, "Résumé – 安全レビュー")
        first.write(0, 2, 42)
        first.write(1, 0, datetime(2025, 2, 3), xlwt.easyxf(num_format_str="YYYY-MM-DD"))
        first.write(2, 1, xlwt.Formula("SUM(C1:C1)"))
        second = workbook.add_sheet("Second Worksheet")
        second.write(0, 0, "Unicode: café")
        workbook.save(str(path))

        result = file_analyzer.analyze_file(str(path))

        self.assertEqual(result["file_info"]["detected_type"], "Legacy Excel Workbook")
        self.assertEqual(result["content_extraction_status"], "extracted")
        self.assertIn("CELL A1] Résumé – 安全レビュー", result["extracted_text"])
        self.assertIn("CELL C1] 42", result["extracted_text"])
        self.assertNotIn("CELL B1]", result["extracted_text"])
        self.assertIn("CELL A2] 2025-02-03T00:00:00", result["extracted_text"])
        self.assertIn("CELL B3 FORMULA] = SUM(C1:C1)", result["extracted_text"])
        self.assertIn("[SHEET: Second Worksheet CELL A1] Unicode: café", result["extracted_text"])
        self.assertEqual(result["content_extraction_details"]["sheets_inspected"], 2)
        self.assertEqual(result["content_extraction_details"]["formula_expressions_extracted"], 1)

    def test_signature_mismatch_does_not_parse_renamed_xlsx_as_legacy_xls(self):
        path = self.root / "renamed-workbook.xls"
        workbook = openpyxl.Workbook()
        workbook.active["A1"] = "XLSX package content"
        original = self.root / "workbook.xlsx"
        workbook.save(original)
        path.write_bytes(original.read_bytes())

        result = file_analyzer.analyze_file(str(path))

        self.assertEqual(result["file_info"]["detected_type"], "ZIP container")
        self.assertTrue(result["file_info"]["extension_mismatch"])
        self.assertEqual(result["analysis_status"], "partial")
        self.assertNotEqual(result["content_extraction_details"].get("parser"), "xlrd")
        self.assertNotIn("[SHEET:", result["extracted_text"])

    def test_xls_root_ole_metadata_streams_do_not_trigger_embedded_object_warning(self):
        path = self.root / "ordinary-with-root-ole-metadata.xls"
        make_xls(path, "Routine spreadsheet data.")
        inspect_ole = file_analyzer.identify_ole_embedded_object

        def include_root_metadata(file_path, max_preview_bytes=16384):
            result = inspect_ole(file_path, max_preview_bytes=max_preview_bytes)
            result["ole_streams"].extend(["\x01CompObj", "\x01Ole"])
            return result

        with unittest.mock.patch.object(
            file_analyzer,
            "identify_ole_embedded_object",
            side_effect=include_root_metadata,
        ):
            result = file_analyzer.analyze_file(str(path))

        self.assertEqual(result["analysis_status"], "analyzed")
        self.assertEqual(result["content_extraction_status"], "extracted")
        message = result["security_analysis"].get("message") or ""
        self.assertNotIn("presentation image/object", message)
        self.assertNotIn("embedded OLE object streams", message)

    def test_xls_objectpool_content_is_named_as_ole_and_keeps_stage_two_partial(self):
        path = self.root / "workbook-with-embedded-object.xls"
        make_xls(path, "Routine spreadsheet data.")
        inspect_ole = file_analyzer.identify_ole_embedded_object

        def include_objectpool(file_path, max_preview_bytes=16384):
            result = inspect_ole(file_path, max_preview_bytes=max_preview_bytes)
            result["ole_streams"].append("ObjectPool/_12345/\x01CompObj")
            return result

        progress = []
        with (
            unittest.mock.patch.object(
                file_analyzer,
                "identify_ole_embedded_object",
                side_effect=include_objectpool,
            ),
            unittest.mock.patch.object(
                ai_pipeline,
                "analyze_with_llm",
                side_effect=clean_model_response,
            ),
        ):
            result = ai_pipeline.run_security_analysis(
                file_path=str(path),
                progress_callback=lambda stage_id, label, status: progress.append(
                    (stage_id, label, status)
                ),
            )

        file_stage = next(
            stage for stage in result["processing_stages"]
            if stage["id"] == "file_inspection"
        )
        self.assertEqual(file_stage["status"], "warning")
        warning_event = next(
            event for event in progress
            if event[0] == "file_inspection" and event[2] == "warning"
        )
        self.assertIn("embedded OLE object stream", warning_event[1])
        self.assertNotIn("presentation image/object", warning_event[1])
        ole_details = result["file_analysis"]["content_extraction_details"]
        self.assertEqual(ole_details["legacy_xls_uninspected_ole_objects"]["count"], 1)
        self.assertNotIn("uninspected_ole_objects", ole_details)
        self.assertTrue(any(stage_id == "local_llm_analysis" for stage_id, _, _ in progress))

    def test_real_ppt_binary_record_stream_extracts_slide_notes_links_and_provenance(self):
        path = self.root / "suspicious.ppt"
        make_ppt(path, SUSPICIOUS_REQUEST, "The deck requests the password and one-time code.", "https://example.invalid/verify")

        result = file_analyzer.analyze_file(str(path))

        self.assertEqual(result["file_info"]["detected_type"], "Legacy PowerPoint Presentation")
        self.assertEqual(result["file_info"]["mime_type"], "application/vnd.ms-powerpoint")
        self.assertEqual(result["analysis_status"], "analyzed")
        self.assertIn(f"[SLIDE 1] {SUSPICIOUS_REQUEST}", result["extracted_text"])
        self.assertIn("[SLIDE 1 NOTES] The deck requests the password and one-time code.", result["extracted_text"])
        self.assertIn("[SLIDE 1 SHAPE 256 HYPERLINK] https://example.invalid/verify", result["extracted_text"])
        details = result["content_extraction_details"]
        self.assertEqual(details["slides_discovered"], 1)
        self.assertEqual(details["notes_discovered"], 1)
        self.assertEqual(details["hyperlinks"], ["https://example.invalid/verify"])
        self.assertEqual(details["hyperlink_shape_relationships"][0]["shape_id"], 256)
        self.assertTrue(details["analysis_coverage_complete"])
        self.assertEqual(result["content_extraction_status"], "extracted")
        self.assertFalse(details["non_text_rendering_inspected"])
        self.assertFalse(result["execution_performed"])

    def test_legacy_ppt_uses_live_persist_directory_for_multiple_slides(self):
        path = self.root / "multi-slide.ppt"
        make_ppt(
            path,
            slides=["First slide title", "Second slide account instructions"],
            notes_by_slide={1: "Notes belonging to slide two.", 0: "Notes belonging to slide one."},
        )

        result = file_analyzer.analyze_file(str(path))

        self.assertEqual(result["analysis_status"], "analyzed")
        self.assertIn("[SLIDE 1] First slide title", result["extracted_text"])
        self.assertIn("[SLIDE 2] Second slide account instructions", result["extracted_text"])
        self.assertIn("[SLIDE 1 NOTES] Notes belonging to slide one.", result["extracted_text"])
        self.assertIn("[SLIDE 2 NOTES] Notes belonging to slide two.", result["extracted_text"])
        details = result["content_extraction_details"]
        self.assertEqual(details["slides_discovered"], 2)
        self.assertEqual(details["notes_discovered"], 2)
        self.assertEqual(details["notes_inspected"], 2)
        self.assertEqual([item["slide_id"] for item in details["slides"]], [0x100, 0x101])
        self.assertTrue(details["analysis_coverage_complete"])

    def test_legacy_ppt_extracts_embedded_jpeg_and_png_with_ocr(self):
        from PIL import Image

        image_blobs = []
        for image_format in ("JPEG", "PNG"):
            image_stream = io.BytesIO()
            Image.new("RGB", (24, 16), color="white").save(image_stream, format=image_format)
            image_blobs.append(image_stream.getvalue())
        path = self.root / "images.ppt"
        make_ppt(path, "Review the embedded images.", images=image_blobs)

        with unittest.mock.patch(
            "ai_engine.ocr_processor.extract_image_text_from_image",
            side_effect=["JPEG security notice", "PNG credential prompt"],
        ):
            result = file_analyzer.analyze_file(str(path))

        self.assertEqual(result["analysis_status"], "analyzed")
        self.assertIn("[PRESENTATION IMAGE 1 OCR]\nJPEG security notice", result["extracted_text"])
        self.assertIn("[PRESENTATION IMAGE 2 OCR]\nPNG credential prompt", result["extracted_text"])
        details = result["content_extraction_details"]
        self.assertEqual(details["embedded_images_discovered"], 2)
        self.assertEqual(details["embedded_images_inspected"], 2)
        self.assertEqual({item["format"] for item in details["embedded_images"]}, {"jpeg", "png"})
        self.assertTrue(details["analysis_coverage_complete"])
        self.assertFalse(result["execution_performed"])

    def test_legacy_ppt_opaque_embedded_object_has_specific_partial_reason(self):
        path = self.root / "embedded-object.ppt"
        make_ppt(path, "Open the attached chart.", include_embedded_object=True)

        result = file_analyzer.analyze_file(str(path))

        self.assertEqual(result["analysis_status"], "partial")
        details = result["content_extraction_details"]
        self.assertFalse(details["analysis_coverage_complete"])
        limitation = " ".join(item["reason"] for item in details["uninspected_components"])
        self.assertIn("Embedded OLE, VBA, or ActiveX payloads", limitation)
        self.assertIn("0x1011", " ".join(item.get("item", "") for item in details["uninspected_components"]))
        self.assertFalse(result["execution_performed"])

        progress = []
        with unittest.mock.patch.object(ai_pipeline, "analyze_with_llm", side_effect=clean_model_response):
            pipeline_result = ai_pipeline.run_security_analysis(
                file_path=str(path),
                progress_callback=lambda stage_id, label, status: progress.append(
                    (stage_id, label, status)
                ),
            )
        file_stage = next(
            stage for stage in pipeline_result["processing_stages"]
            if stage["id"] == "file_inspection"
        )
        self.assertEqual(file_stage["status"], "warning")
        warning_event = next(
            event for event in progress
            if event[0] == "file_inspection" and event[2] == "warning"
        )
        self.assertIn("Embedded OLE, VBA, or ActiveX payloads", warning_event[1])
        self.assertIn("are inventoried but are not decompressed or interpreted", warning_event[1])
        self.assertTrue(any(event[0] == "local_llm_analysis" for event in progress))

    def test_legacy_ppt_macro_action_is_reported_without_execution(self):
        path = self.root / "macro-action.ppt"
        make_ppt(path, "This shape has an assigned action.", interactive_action=1)

        result = file_analyzer.analyze_file(str(path))

        self.assertEqual(result["analysis_status"], "partial")
        self.assertIn("Macro Action recorded; it was not executed", result["extracted_text"])
        action = result["content_extraction_details"]["interactive_actions"][0]
        self.assertEqual(action["action_name"], "macro action")
        self.assertEqual(action["shape_id"], 256)
        self.assertTrue(any(
            item["component"] == "interactive_action"
            for item in result["content_extraction_details"]["uninspected_components"]
        ))
        self.assertFalse(result["execution_performed"])

    def test_non_powerpoint_renamed_to_ppt_is_rejected_by_signature(self):
        path = self.root / "renamed-pdf.ppt"
        path.write_bytes(b"%PDF-1.7\nnot a PowerPoint file")

        result = file_analyzer.analyze_file(str(path))

        self.assertEqual(result["analysis_status"], "failed")
        self.assertEqual(result["content_extraction_status"], "failed")
        self.assertIn("does not match an OLE Compound File signature", result["error"])
        self.assertEqual(result["extracted_text"], "")

    def test_fully_supported_legacy_ppt_completes_stage_two_without_warning(self):
        path = self.root / "complete.ppt"
        make_ppt(
            path,
            "A routine security awareness presentation.",
            hyperlink="https://example.invalid/training",
        )
        progress = []
        model_inputs = []

        def capture_model(evidence, progress_callback=None):
            model_inputs.append(json.dumps(_prepare_evidence(evidence), ensure_ascii=False))
            return clean_model_response(evidence, progress_callback)

        with unittest.mock.patch.object(ai_pipeline, "analyze_with_llm", side_effect=capture_model):
            result = ai_pipeline.run_security_analysis(
                file_path=str(path),
                progress_callback=lambda stage_id, label, status: progress.append(
                    (stage_id, label, status)
                ),
            )

        file_stage = next(
            stage for stage in result["processing_stages"]
            if stage["id"] == "file_inspection"
        )
        self.assertEqual(file_stage["status"], "completed")
        self.assertFalse(any(event[0] == "file_inspection" and event[2] == "warning" for event in progress))
        self.assertIn("routine security awareness", " ".join(model_inputs).casefold())
        self.assertIn("https://example.invalid/training", " ".join(model_inputs).casefold())
        self.assertTrue(any(event[0] == "local_llm_analysis" for event in progress))

    def test_real_odp_signature_slides_notes_links_metadata_and_embedded_limit(self):
        path = self.root / "review.odp"
        make_odp(
            path,
            SUSPICIOUS_REQUEST,
            notes_text="Review the account verification request.",
            hyperlink="https://example.invalid/verify",
            embedded=True,
        )

        result = file_analyzer.analyze_file(str(path))

        self.assertEqual(result["file_info"]["detected_type"], "OpenDocument presentation")
        self.assertEqual(result["file_info"]["mime_type"], ODP_MIME)
        self.assertTrue(result["file_info"]["mime_normalization"])
        self.assertEqual(result["analysis_status"], "partial")
        self.assertIn(f"[SLIDE 1: Security Review] {SUSPICIOUS_REQUEST}", result["extracted_text"])
        self.assertIn("[SLIDE 1: Security Review NOTES] Review the account verification request.", result["extracted_text"])
        self.assertIn("[SLIDE 1: Security Review HYPERLINK] https://example.invalid/verify", result["extracted_text"])
        details = result["content_extraction_details"]
        self.assertEqual(details["metadata"]["title"], "Security Review")
        self.assertEqual(details["slides_inspected"], 1)
        self.assertEqual(details["hyperlink_count"], 1)
        self.assertEqual(details["embedded_members"][0]["name"], "Pictures/slide-image.png")

    def test_odp_extracts_ordered_slides_shapes_links_and_real_embedded_image_ocr(self):
        from PIL import Image, ImageDraw, ImageFont

        path = self.root / "multi-slide-review.odp"
        content = '''<?xml version="1.0" encoding="UTF-8"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
 xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0"
 xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"
 xmlns:xlink="http://www.w3.org/1999/xlink">
 <office:body><office:presentation>
  <draw:page draw:name="Supplier Overview">
   <draw:frame><draw:text-box>
    <text:h>Supplier Review</text:h>
    <text:p>First slide paragraph with vendor context.</text:p>
    <text:p>Open <text:a xlink:href="https://example.com/revised-supplier">the supplier reference</text:a> before review.</text:p>
   </draw:text-box></draw:frame>
   <draw:custom-shape><text:p>Shape content from a supported presentation shape.</text:p></draw:custom-shape>
   <draw:frame><draw:image xlink:href="Pictures/slide.png"/></draw:frame>
  </draw:page>
  <draw:page draw:name="Process Check">
   <draw:frame><draw:text-box>
    <text:h>Process Check</text:h>
    <text:p>Second slide content follows the first slide.</text:p>
   </draw:text-box></draw:frame>
  </draw:page>
 </office:presentation></office:body>
</office:document-content>'''
        metadata = '''<?xml version="1.0" encoding="UTF-8"?>
<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
 xmlns:dc="http://purl.org/dc/elements/1.1/"><office:meta>
 <dc:title>Supplier Review Fixture</dc:title>
</office:meta></office:document-meta>'''
        image = Image.new("RGB", (1400, 260), "white")
        drawing = ImageDraw.Draw(image)
        font = ImageFont.truetype("arial.ttf", 72)
        drawing.text((35, 70), "Review supplier transfer", font=font, fill="black")
        image_stream = io.BytesIO()
        image.save(image_stream, format="PNG")
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("mimetype", ODP_MIME, compress_type=zipfile.ZIP_STORED)
            archive.writestr("content.xml", content)
            archive.writestr("meta.xml", metadata)
            archive.writestr("Pictures/slide.png", image_stream.getvalue())

        result = file_analyzer.analyze_file(str(path))
        extracted = result["extracted_text"]
        details = result["content_extraction_details"]

        self.assertEqual(result["file_info"]["detected_type"], "OpenDocument presentation")
        self.assertEqual(details["slides"], ["Supplier Overview", "Process Check"])
        self.assertEqual(details["slides_discovered"], 2)
        self.assertEqual(details["slides_inspected"], 2)
        self.assertGreaterEqual(details["paragraphs_extracted"], 5)
        self.assertEqual(details["metadata"]["title"], "Supplier Review Fixture")
        self.assertEqual(details["external_hyperlinks"], ["https://example.com/revised-supplier"])
        self.assertLess(extracted.index("Supplier Overview"), extracted.index("Process Check"))
        self.assertIn("First slide paragraph with vendor context.", extracted)
        self.assertIn("Shape content from a supported presentation shape.", extracted)
        self.assertIn("https://example.com/revised-supplier", extracted)
        self.assertIn("review supplier transfer", extracted.casefold())
        self.assertEqual(details["embedded_image_ocr"][0]["ocr_status"], "text_extracted")
        self.assertEqual(result["analysis_status"], "analyzed")
        self.assertEqual(result["content_extraction_status"], "extracted")
        self.assertTrue(details["configured_inspection_complete"])
        self.assertEqual(details["ocr_status"], "completed")
        self.assertTrue(any("QR codes" in note for note in details["coverage_notes"]))
        self.assertFalse(result["execution_performed"])

    def test_odp_payment_diversion_evidence_corrects_model_category_and_ignores_reserved_domain(self):
        path = self.root / "supplier-change.odp"
        slide_text = (
            "SIMULATION SAMPLE — fictional scenario. A message claims to be from a senior manager "
            "and asks for a same-day supplier payment outside the normal procurement workflow. "
            "Please transfer 86,400 today to the revised account. Do not call me; I am in a "
            "confidential meeting. Keep this request away from the finance review until payment "
            "is complete. The link is https://example.com/revised-supplier, a reserved example "
            "domain for safe testing."
        )
        make_odp(path, slide_text, hyperlink="https://example.com/revised-supplier")
        model_inputs = []

        def phishing_response(evidence, progress_callback=None):
            model_inputs.append(_prepare_evidence(evidence))
            return {
                "analysis_status": "complete",
                "retryable": False,
                "threat_category": "Phishing",
                "risk_level": "High",
                "confidence": 99,
                "evidence": [],
                "explanation": "The model claimed phishing without matching source evidence.",
                "recommended_action": "Review the presentation.",
            }

        with unittest.mock.patch.object(
            ai_pipeline, "analyze_with_llm", side_effect=phishing_response
        ):
            result = ai_pipeline.run_security_analysis(file_path=str(path))

        cross = result["cross_verification"]
        self.assertEqual(result["file_analysis"]["content_extraction_status"], "extracted")
        self.assertIn("Please transfer 86,400", model_inputs[0]["presentation_text"])
        self.assertEqual(cross["finding_count"], 1)
        self.assertEqual(cross["document_threat_evidence"][0]["kind"], "payment_diversion_lure")
        self.assertEqual(cross["meaningful_suspicious_urls"], [])
        self.assertEqual(cross["reserved_test_domains"], ["https://example.com/revised-supplier"])
        self.assertEqual(result["llm_analysis"]["threat_category"], "Scam/Fraud")
        self.assertEqual(result["llm_analysis"]["risk_level"], "Medium")
        self.assertIsNone(result["llm_analysis"]["confidence"])
        self.assertTrue(result["consistency_check"]["is_consistent"])
        self.assertEqual(result["threat_assessment"]["outcome"], "Threat Detected")
        self.assertEqual(result["threat_assessment"]["risk_level"], "Medium")

    def test_odp_reserved_url_and_invalid_model_output_remain_valid_incomplete(self):
        from ai_engine import llm_processor

        path = self.root / "routine-review.odp"
        url = "https://example.com/revised-supplier"
        make_odp(
            path,
            "Routine quarterly supplier review completed. Reference: " + url,
            hyperlink=url,
        )
        invalid_response = {
            "message": {
                "content": json.dumps({
                    "threat_category": "Phishing",
                    "evidence": [],
                    "explanation": "The response omitted the required risk level.",
                    "recommended_action": "Review the evidence.",
                })
            }
        }
        with (
            unittest.mock.patch.object(
                llm_processor, "check_local_model_availability", return_value="available"
            ),
            unittest.mock.patch.object(
                llm_processor, "_run_chat", side_effect=[invalid_response, invalid_response]
            ) as model_chat,
        ):
            result = ai_pipeline.run_security_analysis(file_path=str(path))

        self.assertEqual(model_chat.call_count, 2)
        self.assertGreater(result["file_analysis"]["content_extraction"]["extracted_characters"], 0)
        self.assertIn("Routine quarterly supplier review", result["evidence"]["presentation_text"])
        self.assertGreater(result["llm_analysis"]["llm_content_coverage"]["llm_inspected_chars"], 0)
        self.assertEqual(result["cross_verification"]["finding_count"], 0)
        self.assertEqual(result["cross_verification"]["meaningful_suspicious_urls"], [])
        self.assertEqual(result["cross_verification"]["reserved_test_domains"], [url])
        self.assertEqual(result["llm_analysis"]["threat_category"], "Unknown")
        self.assertEqual(result["llm_analysis"]["risk_level"], "Undetermined")
        self.assertEqual(result["llm_analysis"]["model_risk_level"], "Unknown")
        self.assertEqual(result["llm_analysis"]["analysis_status"], "incomplete")
        self.assertTrue(result["consistency_check"]["is_consistent"])
        self.assertEqual(result["threat_assessment"]["outcome"], "Unable to Determine")
        self.assertEqual(result["threat_assessment"]["risk_level"], "Undetermined")
        self.assertEqual(result["llm_analysis"]["recommended_action"], "Cannot Determine Safely")
        self.assertIn("not been cleared as safe", result["llm_analysis"]["explanation"].casefold())
        invalid_combo = dict(result["llm_analysis"])
        invalid_combo.update({
            "threat_category": "No Threat Detected",
            "risk_level": "High",
            "analysis_status": "complete",
        })
        self.assertFalse(ai_pipeline.validate_consistency(invalid_combo)["is_consistent"])

    def test_odp_rejects_invalid_xml_non_odp_packages_and_dtd_entities(self):
        def write_package(path: Path, content_xml: str) -> None:
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("mimetype", ODP_MIME, compress_type=zipfile.ZIP_STORED)
                archive.writestr("content.xml", content_xml)

        malformed = self.root / "malformed-xml.odp"
        write_package(malformed, "<office:document-content>")
        non_odp_xml = self.root / "non-odp-xml.odp"
        write_package(non_odp_xml, "<document><p>Not an OpenDocument presentation</p></document>")
        dtd = self.root / "dtd.odp"
        write_package(
            dtd,
            '''<?xml version="1.0"?>
<!DOCTYPE office:document-content [<!ENTITY expanded "must not be parsed">]>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0">
 <office:body><office:presentation><text:p>&expanded;</text:p></office:presentation></office:body>
</office:document-content>''',
        )
        empty = self.root / "empty-slides.odp"
        write_package(
            empty,
            '''<?xml version="1.0"?>
<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
 xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0">
 <office:body><office:presentation><draw:page draw:name="Blank"/></office:presentation></office:body>
</office:document-content>''',
        )
        renamed = self.root / "not-an-odp.odp"
        renamed.write_text("This is plain text with an ODP extension.", encoding="utf-8")

        malformed_result = file_analyzer.analyze_file(str(malformed))
        non_odp_result = file_analyzer.analyze_file(str(non_odp_xml))
        dtd_result = file_analyzer.analyze_file(str(dtd))
        empty_result = file_analyzer.analyze_file(str(empty))
        renamed_result = file_analyzer.analyze_file(str(renamed))

        self.assertEqual(malformed_result["content_extraction_status"], "failed")
        self.assertIn("ParseError", malformed_result["content_extraction_details"]["error"])
        self.assertEqual(non_odp_result["content_extraction_status"], "failed")
        self.assertIn("office:document-content", non_odp_result["content_extraction_details"]["limitation"])
        self.assertEqual(dtd_result["content_extraction_status"], "failed")
        self.assertIn("disallowed DTD or entity", dtd_result["content_extraction_details"]["error"])
        self.assertEqual(empty_result["analysis_status"], "partial")
        self.assertEqual(empty_result["content_extraction_status"], "partial")
        self.assertIn("No readable OpenDocument text was extracted", empty_result["extracted_text"])
        self.assertIn(renamed_result["content_extraction_status"], {"partial", "failed"})
        self.assertFalse(renamed_result["extracted_text"].strip())
        self.assertNotEqual(renamed_result["analysis_status"], "analyzed")

    def test_empty_corrupt_encrypted_and_missing_content_inputs_are_explicit(self):
        empty_xls = self.root / "empty.xls"
        make_xls(empty_xls, "", empty=True)
        malformed_xls = self.root / "malformed.xls"
        malformed_xls.write_bytes(b"not an Excel workbook")
        malformed_ppt = self.root / "malformed.ppt"
        _write_single_stream_ole(malformed_ppt, "PowerPoint Document", b"\x00\x00\x01\x00\xff\xff\xff\x7f")
        encrypted_odp = self.root / "encrypted.odp"
        make_odp(encrypted_odp, "Not readable while encrypted.", encrypted=True)
        missing_xml_odp = self.root / "missing-content.odp"
        with zipfile.ZipFile(missing_xml_odp, "w") as archive:
            archive.writestr("mimetype", ODP_MIME, compress_type=zipfile.ZIP_STORED)
        misplaced_mimetype_odp = self.root / "misplaced-mimetype.odp"
        with zipfile.ZipFile(misplaced_mimetype_odp, "w") as archive:
            archive.writestr("content.xml", "<office:document-content/>")
            archive.writestr("mimetype", ODP_MIME, compress_type=zipfile.ZIP_STORED)

        empty_result = file_analyzer.analyze_file(str(empty_xls))
        malformed_xls_result = file_analyzer.analyze_file(str(malformed_xls))
        with self.assertLogs("ai_engine.file_analyzer", level="ERROR") as parser_logs:
            malformed_ppt_result = file_analyzer.analyze_file(str(malformed_ppt))
        encrypted_result = file_analyzer.analyze_file(str(encrypted_odp))
        missing_xml_result = file_analyzer.analyze_file(str(missing_xml_odp))
        misplaced_mimetype_result = file_analyzer.analyze_file(str(misplaced_mimetype_odp))

        self.assertEqual(empty_result["analysis_status"], "failed")
        self.assertEqual(empty_result["content_extraction_status"], "failed")
        self.assertEqual(malformed_xls_result["analysis_status"], "failed")
        self.assertEqual(malformed_ppt_result["analysis_status"], "failed")
        ppt_details = malformed_ppt_result["content_extraction_details"]
        self.assertEqual(ppt_details["status"], "failed")
        self.assertIn("failure_phase", ppt_details)
        self.assertIn("ValueError:", ppt_details["error"])
        self.assertIn("Legacy .ppt parsing failed during", "\n".join(parser_logs.output))
        self.assertEqual(encrypted_result["analysis_status"], "partial")
        self.assertEqual(encrypted_result["content_extraction_status"], "encrypted")
        self.assertEqual(encrypted_result["extracted_text"], "")
        self.assertEqual(missing_xml_result["analysis_status"], "failed")
        self.assertIn("no content.xml", missing_xml_result["content_extraction_details"]["limitation"].casefold())
        self.assertEqual(missing_xml_result["extracted_text"], "")
        self.assertEqual(misplaced_mimetype_result["file_info"]["detected_type"], "ZIP container")
        self.assertEqual(misplaced_mimetype_result["analysis_status"], "failed")
        self.assertEqual(misplaced_mimetype_result["extracted_text"], "")
        self.assertEqual(malformed_ppt_result["extracted_text"], "")


class LegacyFileApiAndReportTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory(prefix="securechat-legacy-api-")
        self.database_path = os.path.join(self.temp_dir.name, "secure_messaging.db")
        self.previous_database_name = database.DATABASE_NAME
        database.DATABASE_NAME = self.database_path
        database.initialize_database(self.database_path)
        self.previous_worker_ready = main._analysis_worker_ready
        main._analysis_worker_ready = False
        with main._analysis_progress_lock:
            main._analysis_progress_sessions.clear()
        self.previous_files_dir = main.FILES_DIR
        main.FILES_DIR = os.path.join(self.temp_dir.name, "uploads", "files")
        os.makedirs(main.FILES_DIR, exist_ok=True)
        self.client = TestClient(main.app)
        self.fixture_dir = Path(self.temp_dir.name) / "fixtures"
        self.fixture_dir.mkdir()

    def tearDown(self):
        self.client.close()
        main._analysis_worker_ready = self.previous_worker_ready
        main.FILES_DIR = self.previous_files_dir
        database.DATABASE_NAME = self.previous_database_name
        self.temp_dir.cleanup()

    def account(self, name):
        username = f"legacy-{uuid.uuid4().hex[:12]}"
        password = "temporary-legacy-fixture-password"
        registered = self.client.post(
            "/register", json={"name": name, "username": username, "password": password}
        )
        self.assertEqual(registered.status_code, 200, registered.text)
        login = self.client.post("/login", json={"username": username, "password": password})
        self.assertEqual(login.status_code, 200, login.text)
        return {"user_id": login.json()["user_id"], "token": login.json()["access_token"]}

    @staticmethod
    def headers(account):
        return {"Authorization": f"Bearer {account['token']}"}

    def create_chat(self, sender, recipient):
        response = self.client.post(
            "/chats/create",
            headers=self.headers(sender),
            json={"user1_id": sender["user_id"], "user2_id": recipient["user_id"]},
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["chat_id"]

    def upload_and_analyze(self, sender, recipient, chat_id, filename, payload, content_type):
        uploaded = self.client.post(
            "/messages/send-attachment",
            headers=self.headers(sender),
            data={"chat_id": chat_id, "sender_id": sender["user_id"], "recipient_id": recipient["user_id"]},
            files={"file": (filename, payload, content_type)},
        )
        self.assertEqual(uploaded.status_code, 200, uploaded.text)
        message_id = uploaded.json()["message_id"]
        connection = database.get_connection(self.database_path)
        try:
            row = connection.execute(
                "SELECT job_id FROM analysis_jobs WHERE message_id = ? AND recipient_id = ?",
                (message_id, recipient["user_id"]),
            ).fetchone()
            self.assertIsNotNone(row)
            job_id = row["job_id"]
        finally:
            connection.close()
        main._execute_persistent_analysis_job(job_id)
        return message_id

    def test_suspicious_native_legacy_files_reach_evidence_api_and_saved_reports(self):
        sender = self.account("Legacy format sender")
        recipient = self.account("Legacy format receiver")
        chat_id = self.create_chat(sender, recipient)

        benign_xls = self.fixture_dir / "benign.xls"
        suspicious_xls = self.fixture_dir / "suspicious.xls"
        make_xls(benign_xls, "Routine quarterly access review completed.", add_formula=True)
        make_xls(suspicious_xls, SUSPICIOUS_REQUEST)
        benign_ppt = self.fixture_dir / "benign.ppt"
        suspicious_ppt = self.fixture_dir / "suspicious.ppt"
        make_ppt(benign_ppt, "Report unexpected credential requests to the service desk.", "Review the training policy.")
        make_ppt(suspicious_ppt, SUSPICIOUS_REQUEST, "The requested password is sensitive.", "https://example.invalid/verify")
        benign_odp = self.fixture_dir / "benign.odp"
        suspicious_odp = self.fixture_dir / "suspicious.odp"
        make_odp(benign_odp, "Routine quarterly access review completed.", hyperlink="https://example.invalid/guide")
        make_odp(suspicious_odp, SUSPICIOUS_REQUEST, notes_text="The presentation requests a one-time code.", hyperlink="https://example.invalid/verify")

        fixtures = [
            ("benign_xls", "benign-review.xls", benign_xls, "application/vnd.ms-excel", False),
            ("suspicious_xls", "urgent-account-review.xls", suspicious_xls, "application/vnd.ms-excel", True),
            ("benign_ppt", "awareness-review.ppt", benign_ppt, "application/vnd.ms-powerpoint", False),
            ("suspicious_ppt", "account-verification.ppt", suspicious_ppt, "application/vnd.ms-powerpoint", True),
            ("benign_odp", "routine-review.odp", benign_odp, ODP_MIME, False),
            ("suspicious_odp", "urgent-review.odp", suspicious_odp, ODP_MIME, True),
        ]
        message_ids = {}
        model_inputs = []

        def capture_model(evidence, progress_callback=None):
            model_inputs.append(json.dumps(_prepare_evidence(evidence), ensure_ascii=False))
            return clean_model_response(evidence, progress_callback)

        with unittest.mock.patch.object(ai_pipeline, "analyze_with_llm", side_effect=capture_model):
            for key, filename, path, content_type, _ in fixtures:
                message_ids[key] = self.upload_and_analyze(
                    sender, recipient, chat_id, filename, path.read_bytes(), content_type
                )

        chat = self.client.get(f"/messages/{chat_id}", headers=self.headers(recipient))
        self.assertEqual(chat.status_code, 200, chat.text)
        messages = {message["message_id"]: message for message in chat.json()["messages"]}
        reports_response = self.client.get("/reports", headers=self.headers(recipient))
        self.assertEqual(reports_response.status_code, 200, reports_response.text)
        reports = reports_response.json()["reports"]

        self.assertEqual(len(model_inputs), len(fixtures))
        for key, filename, _, _, suspicious in fixtures:
            with self.subTest(fixture=key):
                message_id = message_ids[key]
                analysis = messages[message_id]["ai_analysis"]
                file_result = analysis["file_analysis"]
                self.assertIn(filename, file_result["file_info"]["filename"])
                self.assertTrue(file_result["extracted_text"].strip())
                self.assertFalse(file_result["execution_performed"])
                model_input = model_inputs[list(message_ids).index(key)].casefold()
                self.assertTrue(any(word in model_input for word in ("routine quarterly", "unexpected credential", "send your current password")))
                if key.endswith("xls"):
                    file_stage = next(
                        stage for stage in analysis["processing_stages"]
                        if stage["id"] == "file_inspection"
                    )
                    self.assertEqual(file_stage["status"], "completed")
                    self.assertEqual(file_result["content_extraction_status"], "extracted")
                    self.assertIn("cell a1", model_input)
                    if suspicious:
                        self.assertIn("one-time code", model_input)
                elif key.endswith("ppt"):
                    file_stage = next(
                        stage for stage in analysis["processing_stages"]
                        if stage["id"] == "file_inspection"
                    )
                    self.assertEqual(file_stage["status"], "completed")
                    self.assertEqual(file_result["content_extraction_status"], "extracted")
                    if suspicious:
                        self.assertIn("[SLIDE 1 SHAPE", file_result["extracted_text"])
                        self.assertIn("https://example.invalid/verify", model_input)

                credential = analysis["cross_verification"]["credential_request_evidence"]
                if suspicious:
                    self.assertTrue(credential["credential_request_detected"])
                    self.assertEqual(analysis["threat_assessment"]["outcome"], "Threat Detected")
                    self.assertNotIn(analysis["threat_assessment"]["risk_level"], {"Low", "Undetermined"})
                    expected_status = (
                        "completed_with_warnings"
                        if key.endswith(("odp", "xls", "ppt"))
                        else "partial"
                    )
                    self.assertEqual(analysis["analysis_status"], expected_status)
                    self.assertTrue(credential["supporting_evidence"])
                    located_evidence = next(
                        item for item in credential["supporting_evidence"]
                        if item.get("source_location")
                    )
                    if key.endswith("xls"):
                        self.assertIn("CELL A1", located_evidence["source_location"])
                    elif key.endswith("ppt"):
                        self.assertIn("SLIDE 1", located_evidence["source_location"])
                    else:
                        self.assertIn("SLIDE 1", located_evidence["source_location"])
                else:
                    self.assertFalse(credential["credential_request_detected"])
                    self.assertIn(analysis["analysis_status"], {"completed", "partial"})

                report = next(
                    item for item in reports
                    if item["analysis_result"]["report_metadata"]["message_id"] == message_id
                )
                report_analysis = report["analysis_result"]
                self.assertEqual(report_analysis["file_analysis"]["extracted_text"], file_result["extracted_text"])
                self.assertEqual(report_analysis["cross_verification"]["credential_request_evidence"], credential)

                connection = database.get_connection(self.database_path)
                try:
                    saved = connection.execute(
                        "SELECT analysis_result FROM ai_analysis WHERE message_id = ? AND recipient_id = ?",
                        (message_id, recipient["user_id"]),
                    ).fetchone()
                    self.assertIsNotNone(saved)
                    saved_analysis = json.loads(saved["analysis_result"])
                    self.assertEqual(saved_analysis["file_analysis"]["extracted_text"], file_result["extracted_text"])
                    self.assertEqual(saved_analysis["cross_verification"]["credential_request_evidence"], credential)
                finally:
                    connection.close()

    def test_odp_payment_diversion_result_is_stored_in_chat_and_report(self):
        sender = self.account("ODP evidence sender")
        recipient = self.account("ODP evidence receiver")
        chat_id = self.create_chat(sender, recipient)
        path = self.fixture_dir / "supplier-change.odp"
        payment_text = (
            "SIMULATION SAMPLE — fictional scenario. A message claims to be from a senior manager "
            "and asks for a same-day supplier payment outside the normal procurement workflow. "
            "Please transfer 86,400 today to the revised account. Do not call me; I am in a "
            "confidential meeting. Keep this request away from the finance review until payment "
            "is complete. Link shown in the message: https://example.com/revised-supplier."
        )
        make_odp(path, payment_text, hyperlink="https://example.com/revised-supplier")
        model_inputs = []

        def capture_model(evidence, progress_callback=None):
            model_inputs.append(_prepare_evidence(evidence))
            return clean_model_response(evidence, progress_callback)

        with unittest.mock.patch.object(
            ai_pipeline, "analyze_with_llm", side_effect=capture_model
        ):
            message_id = self.upload_and_analyze(
                sender,
                recipient,
                chat_id,
                "supplier-change.odp",
                path.read_bytes(),
                ODP_MIME,
            )

        chat_response = self.client.get(
            f"/messages/{chat_id}", headers=self.headers(recipient)
        )
        self.assertEqual(chat_response.status_code, 200, chat_response.text)
        message = next(
            item for item in chat_response.json()["messages"]
            if item["message_id"] == message_id
        )
        analysis = message["ai_analysis"]
        self.assertEqual(len(model_inputs), 1)
        self.assertIn("Please transfer 86,400", model_inputs[0]["presentation_text"])
        self.assertIn("Please transfer 86,400", analysis["evidence"]["presentation_text"])
        self.assertEqual(analysis["cross_verification"]["finding_count"], 1)
        self.assertEqual(
            analysis["cross_verification"]["normalized_evidence"][0]["kind"],
            "payment_diversion_lure",
        )
        self.assertEqual(analysis["llm_analysis"]["threat_category"], "Scam/Fraud")
        self.assertEqual(analysis["llm_analysis"]["risk_level"], "Medium")
        self.assertTrue(analysis["consistency_check"]["is_consistent"])

        reports_response = self.client.get("/reports", headers=self.headers(recipient))
        self.assertEqual(reports_response.status_code, 200, reports_response.text)
        report = next(
            item for item in reports_response.json()["reports"]
            if item["analysis_result"]["report_metadata"]["message_id"] == message_id
        )
        report_analysis = report["analysis_result"]
        self.assertEqual(
            report_analysis["file_analysis"]["extracted_text"],
            analysis["file_analysis"]["extracted_text"],
        )
        self.assertEqual(
            report_analysis["cross_verification"]["normalized_evidence"],
            analysis["cross_verification"]["normalized_evidence"],
        )
        self.assertEqual(report_analysis["threat_assessment"]["outcome"], "Threat Detected")


if __name__ == "__main__":
    unittest.main()
