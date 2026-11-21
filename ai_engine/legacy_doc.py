"""Bounded, non-executing extraction of Word 97-2003 binary document text.

This implements the FIB/CLX piece-table path in the MS-DOC format. It reads
the WordDocument and selected Table stream through olefile; it does not start
Word, evaluate macros, or extract embedded objects to disk.
"""

from __future__ import annotations

import struct

try:
    import olefile
except Exception:  # pragma: no cover - dependency absence is handled by caller
    olefile = None


MAX_LEGACY_DOC_STREAM_BYTES = 32 * 1024 * 1024
MAX_LEGACY_DOC_PIECES = 100_000
MAX_LEGACY_DOC_CLX_BYTES = 4 * 1024 * 1024
FC_CLX_PAIR_INDEX = 33

_SPECIAL_CP1252 = {
    0x82: "\u201a", 0x83: "\u0192", 0x84: "\u201e", 0x85: "\u2026",
    0x86: "\u2020", 0x87: "\u2021", 0x88: "\u02c6", 0x89: "\u2030",
    0x8A: "\u0160", 0x8B: "\u2039", 0x8C: "\u0152", 0x91: "\u2018",
    0x92: "\u2019", 0x93: "\u201c", 0x94: "\u201d", 0x95: "\u2022",
    0x96: "\u2013", 0x97: "\u2014", 0x98: "\u02dc", 0x99: "\u2122",
    0x9A: "\u0161", 0x9B: "\u203a", 0x9C: "\u0153", 0x9F: "\u0178",
}


class LegacyDocExtractionError(ValueError):
    """The legacy document could not be fully parsed from supported streams."""


class LegacyDocEncryptedError(LegacyDocExtractionError):
    """The Word binary file declares encryption or obfuscation."""


def _ansi_codec(language_id: int) -> str:
    """Choose a conservative Windows ANSI codec from the FIB language id."""
    if language_id in {0x0404, 0x0C04, 0x1404}:
        return "cp950"
    if language_id in {0x0804, 0x1004}:
        return "cp936"
    primary = language_id & 0x03FF
    return {
        0x01: "cp1256", 0x02: "cp1251", 0x05: "cp1250", 0x08: "cp1253",
        0x0D: "cp1255", 0x0E: "cp1250", 0x11: "cp932", 0x12: "cp949",
        0x15: "cp1250", 0x18: "cp1250", 0x19: "cp1251", 0x1A: "cp1250",
        0x1B: "cp1250", 0x1E: "cp874", 0x1F: "cp1254", 0x22: "cp1251",
        0x24: "cp1250", 0x25: "cp1257", 0x26: "cp1257", 0x27: "cp1257",
        0x2A: "cp1258",
    }.get(primary, "cp1252")


def _read_stream(ole, name: str, max_bytes: int) -> bytes:
    if not ole.exists(name):
        raise LegacyDocExtractionError(f"Required OLE stream {name!r} is missing.")
    stream = ole.openstream(name)
    size = ole.get_size(name)
    if size <= 0 or size > max_bytes:
        raise LegacyDocExtractionError(
            f"OLE stream {name!r} has unsupported size ({size} bytes)."
        )
    data = stream.read(size)
    if len(data) != size:
        raise LegacyDocExtractionError(
            f"OLE stream {name!r} was not read completely."
        )
    return data


def _parse_fib(word_stream: bytes) -> dict:
    if len(word_stream) < 68:
        raise LegacyDocExtractionError("The WordDocument stream is too short for a FIB.")
    w_ident, n_fib = struct.unpack_from("<HH", word_stream, 0)
    if w_ident != 0xA5EC:
        raise LegacyDocExtractionError("The WordDocument stream has an invalid FIB signature.")

    flags = struct.unpack_from("<H", word_stream, 0x0A)[0]
    if flags & 0x8100:
        raise LegacyDocEncryptedError(
            "The legacy Word document is encrypted or obfuscated; its text was not decrypted."
        )
    if not 0x00C1 <= n_fib <= 0x010C:
        raise LegacyDocExtractionError(
            f"Word binary version 0x{n_fib:04x} is outside the supported Word 97-2003 range."
        )

    cursor = 0x20
    csw = struct.unpack_from("<H", word_stream, cursor)[0]
    cursor += 2
    if csw > 256 or cursor + csw * 2 + 2 > len(word_stream):
        raise LegacyDocExtractionError("The FIB short-word array is malformed.")
    cursor += csw * 2

    cslw = struct.unpack_from("<H", word_stream, cursor)[0]
    cursor += 2
    if cslw > 256 or cursor + cslw * 4 + 2 > len(word_stream):
        raise LegacyDocExtractionError("The FIB long-word array is malformed.")
    cursor += cslw * 4

    pair_count = struct.unpack_from("<H", word_stream, cursor)[0]
    cursor += 2
    pair_bytes = pair_count * 8
    if pair_count <= FC_CLX_PAIR_INDEX or pair_bytes > len(word_stream) - cursor:
        raise LegacyDocExtractionError("The FIB has no complete CLX offset pair.")
    fc_clx, lcb_clx = struct.unpack_from(
        "<II", word_stream, cursor + FC_CLX_PAIR_INDEX * 8
    )
    if not lcb_clx or lcb_clx > MAX_LEGACY_DOC_CLX_BYTES:
        raise LegacyDocExtractionError("The FIB CLX size is empty or exceeds its safe limit.")

    return {
        "n_fib": n_fib,
        "flags": flags,
        "table_stream": "1Table" if flags & 0x0200 else "0Table",
        "fc_clx": fc_clx,
        "lcb_clx": lcb_clx,
        "language_id": struct.unpack_from("<H", word_stream, 0x06)[0],
    }


def _find_plcpcd(clx: bytes) -> bytes:
    cursor = 0
    while cursor < len(clx):
        record_type = clx[cursor]
        cursor += 1
        if record_type == 0x01:
            if cursor + 2 > len(clx):
                raise LegacyDocExtractionError("The CLX property record is truncated.")
            size = struct.unpack_from("<H", clx, cursor)[0]
            cursor += 2
            if size > len(clx) - cursor:
                raise LegacyDocExtractionError("The CLX property record exceeds its bounds.")
            cursor += size
            continue
        if record_type != 0x02:
            raise LegacyDocExtractionError("The CLX contains an unsupported record type.")
        if cursor + 4 > len(clx):
            raise LegacyDocExtractionError("The CLX piece-table header is truncated.")
        size = struct.unpack_from("<I", clx, cursor)[0]
        cursor += 4
        if not size or size > len(clx) - cursor:
            raise LegacyDocExtractionError("The CLX piece table is empty or truncated.")
        if cursor + size != len(clx):
            raise LegacyDocExtractionError("The CLX has unexpected trailing data.")
        return clx[cursor:cursor + size]
    raise LegacyDocExtractionError("The CLX does not contain a piece table.")


def _decode_compressed_text(data: bytes, encoding: str) -> str:
    if encoding == "cp1252":
        return "".join(_SPECIAL_CP1252.get(value, bytes((value,)).decode("cp1252", errors="replace")) for value in data)
    return data.decode(encoding, errors="replace")


def _normalize_word_controls(text: str) -> str:
    text = text.translate({
        0x07: "\t", 0x0B: "\n", 0x0C: "\n", 0x0D: "\n",
        0x01: " ", 0x02: " ", 0x13: " ", 0x14: " ", 0x15: " ",
    })
    return "".join(
        character for character in text
        if character in "\n\t" or ord(character) >= 0x20
    )


def _extract_piece_table_text(
    word_stream: bytes,
    table_stream: bytes,
    fib: dict,
    max_chars: int,
    check_deadline=None,
) -> dict:
    fc_clx = fib["fc_clx"]
    lcb_clx = fib["lcb_clx"]
    if fc_clx > len(table_stream) or lcb_clx > len(table_stream) - fc_clx:
        raise LegacyDocExtractionError("The FIB CLX range is outside the selected Table stream.")
    plcpcd = _find_plcpcd(table_stream[fc_clx:fc_clx + lcb_clx])
    if len(plcpcd) < 16 or (len(plcpcd) - 4) % 12:
        raise LegacyDocExtractionError("The CLX piece table has an invalid PlcPcd size.")

    piece_count = (len(plcpcd) - 4) // 12
    if piece_count <= 0 or piece_count > MAX_LEGACY_DOC_PIECES:
        raise LegacyDocExtractionError("The CLX piece count is outside its safe limit.")

    cp_array_bytes = (piece_count + 1) * 4
    piece_records_start = cp_array_bytes
    cp_values = [
        struct.unpack_from("<I", plcpcd, index * 4)[0]
        for index in range(piece_count + 1)
    ]
    if cp_values[0] != 0 or any(right < left for left, right in zip(cp_values, cp_values[1:])):
        raise LegacyDocExtractionError("The CLX character-position array is invalid.")

    encoding = _ansi_codec(fib["language_id"])
    parts = []
    locations = []
    inspected_chars = 0
    truncated = False

    for index in range(piece_count):
        if check_deadline is not None:
            check_deadline()
        cp_start, cp_end = cp_values[index:index + 2]
        cp_length = cp_end - cp_start
        if not cp_length:
            raise LegacyDocExtractionError("The CLX contains an empty text piece.")

        pcd_offset = piece_records_start + index * 8
        fc_raw = struct.unpack_from("<I", plcpcd, pcd_offset + 2)[0]
        compressed = bool(fc_raw & 0x40000000)
        fc = fc_raw & 0x3FFFFFFF
        data_offset = fc // 2 if compressed else fc
        bytes_per_char = 1 if compressed else 2
        remaining_chars = max(0, max_chars - inspected_chars)
        if remaining_chars <= 0:
            truncated = True
            break
        chars_to_read = min(cp_length, remaining_chars)
        byte_count = chars_to_read * bytes_per_char
        if data_offset > len(word_stream) or byte_count > len(word_stream) - data_offset:
            raise LegacyDocExtractionError("A CLX text piece points outside the WordDocument stream.")
        raw_text = word_stream[data_offset:data_offset + byte_count]
        piece_text = (
            _decode_compressed_text(raw_text, encoding)
            if compressed
            else raw_text.decode("utf-16le", errors="replace")
        )
        if "\ufffd" in piece_text:
            truncated = True
        parts.append(piece_text)
        locations.append({
            "source_stream": "WordDocument",
            "cp_start": cp_start,
            "cp_end": cp_start + chars_to_read,
            "word_document_offset": data_offset,
            "compressed": compressed,
        })
        inspected_chars += chars_to_read
        if chars_to_read < cp_length:
            truncated = True
            break

    text = _normalize_word_controls("".join(parts))
    status = "partial" if truncated or inspected_chars < cp_values[-1] else "extracted"
    limitation = None
    if status == "partial":
        limitation = (
            "Legacy Word text was bounded or contained undecodable characters; "
            "not all source text was confirmed."
        )
        marker = "\n[Legacy Word text extraction was truncated or contained undecodable text.]"
        if marker not in text:
            text = text[:max(0, max_chars - len(marker))].rstrip() + marker

    return {
        "text": text,
        "status": status,
        "character_positions": {"start": cp_values[0], "end": cp_values[-1]},
        "source_character_count": cp_values[-1],
        "inspected_character_count": inspected_chars,
        "piece_count": piece_count,
        "pieces": locations[:100],
        "compressed_text_encoding": encoding,
        "source_language_id": fib["language_id"],
        "limitation": limitation,
    }


def extract_legacy_doc_text(
    file_path: str,
    *,
    max_chars: int = 250_000,
    check_deadline=None,
) -> dict:
    """Extract bounded Word 97-2003 document text from an OLE container.

    The result includes text coverage and source offsets. Unsupported or
    encrypted formats raise a typed error so callers can keep a truthful
    partial/unsupported state instead of passing parser errors as document text.
    """
    if olefile is None:
        raise LegacyDocExtractionError("The olefile parser dependency is unavailable.")
    if not olefile.isOleFile(file_path):
        raise LegacyDocExtractionError("The file is not a valid OLE compound document.")

    ole = olefile.OleFileIO(file_path)
    try:
        word_stream = _read_stream(ole, "WordDocument", MAX_LEGACY_DOC_STREAM_BYTES)
        fib = _parse_fib(word_stream)
        table_stream = _read_stream(
            ole,
            fib["table_stream"],
            MAX_LEGACY_DOC_STREAM_BYTES,
        )
        extracted = _extract_piece_table_text(
            word_stream,
            table_stream,
            fib,
            max_chars=max_chars,
            check_deadline=check_deadline,
        )
        extracted.update({
            "format": "Word 97-2003 binary document",
            "version": fib["n_fib"],
            "table_stream": fib["table_stream"],
            "encrypted": False,
            "parser": "bounded_fib_clx_piece_table",
        })
        if not extracted["text"].strip():
            extracted["status"] = "partial"
            extracted["limitation"] = "The supported Word streams contained no readable document text."
        return extracted
    finally:
        ole.close()
