"""Genuine, harmless RAR4/RAR5 acceptance fixtures generated locally.

RAR4 password fixtures use real AES-CBC encryption and valid header/data CRCs.
Stored RAR4 and RAR5 files are independently readable by rarfile and 7-Zip.
No fixture contains executable payloads or uses a renamed ZIP as a RAR.
"""

import io
from pathlib import Path
import stat
import struct
import zipfile
import zlib

from backend.tests.test_archive_extraction import make_docx, write_stored_rar

PASSWORD = "synthetic-archive-fixture-only"
ROUTINE = "Routine archive acceptance meeting minutes. The team reviewed the maintenance schedule."
REQUEST = ("Send your current password and one-time code within 15 minutes "
           "to prevent account restriction.")


def pdf_bytes(text):
    import pymupdf
    document = pymupdf.open()
    try:
        page = document.new_page()
        remaining = page.insert_textbox(pymupdf.Rect(60, 60, 550, 720), text, fontsize=12)
        if remaining < 0:
            raise ValueError("Fixture text did not fit its PDF page")
        return document.tobytes()
    finally:
        document.close()


def png_bytes():
    from PIL import Image, ImageDraw, ImageFont
    image = Image.new("RGB", (1100, 160), "white")
    font_path = Path("C:/Windows/Fonts/arial.ttf")
    font = ImageFont.truetype(str(font_path), 36) if font_path.is_file() else ImageFont.load_default(size=36)
    ImageDraw.Draw(image).text((30, 40), "Routine meeting minutes. Maintenance complete.", fill="black", font=font)
    output = io.BytesIO()
    image.save(output, "PNG")
    return output.getvalue()


def zip_bytes(members):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, payload in members:
            archive.writestr(name, payload)
    return output.getvalue()


def _rar4_header(kind, flags, body=b""):
    raw = struct.pack("<BHH", kind, flags, 7 + len(body)) + body
    return struct.pack("<H", zlib.crc32(raw) & 0xFFFF) + raw


def write_password_rar4(path):
    """Write one real RAR3/AES-128 protected stored member with public headers."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from rarfile import rar3_s2k
    name = b"private.txt"
    plaintext = b"Harmless protected acceptance fixture."
    salt = b"testSalt"
    key, iv = rar3_s2k(PASSWORD, salt)
    padded = plaintext + b"\0" * (-len(plaintext) % 16)
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    encrypted = encryptor.update(padded) + encryptor.finalize()
    body = struct.pack("<IIBIIBBHI", len(encrypted), len(plaintext), 3,
                       zlib.crc32(plaintext) & 0xFFFFFFFF, 0x58210000, 29, 0x30,
                       len(name), stat.S_IFREG | 0o644) + name + salt
    data = (b"Rar!\x1a\x07\x00" + _rar4_header(0x73, 0, b"\0" * 6)
            + _rar4_header(0x74, 0x8000 | 0x0200 | 0x0400 | 0x0004, body) + encrypted
            + _rar4_header(0x7B, 0))
    Path(path).write_bytes(data)
    return Path(path)


def _vint(value):
    output = bytearray()
    while value >= 128:
        output.append((value & 127) | 128)
        value >>= 7
    output.append(value)
    return bytes(output)


def _rar5_header(kind, flags, body=b"", data_size=None):
    content = _vint(kind) + _vint(flags)
    if data_size is not None:
        content += _vint(data_size)
    content += body
    sized = _vint(len(content)) + content
    return struct.pack("<I", zlib.crc32(sized) & 0xFFFFFFFF) + sized


def write_stored_rar5(path, members):
    chunks = [b"Rar!\x1a\x07\x01\x00", _rar5_header(1, 0, _vint(0))]
    for name, payload in members:
        encoded = name.encode("utf-8")
        body = (_vint(4) + _vint(len(payload)) + _vint(stat.S_IFREG | 0o644)
                + struct.pack("<I", zlib.crc32(payload) & 0xFFFFFFFF)
                + _vint(0) + _vint(1) + _vint(len(encoded)) + encoded)
        chunks += [_rar5_header(2, 2, body, data_size=len(payload)), payload]
    chunks.append(_rar5_header(5, 0, _vint(0)))
    Path(path).write_bytes(b"".join(chunks))
    return Path(path)


def build_rar_acceptance_scenarios(root):
    """Create twelve actual RAR files and measurable acceptance expectations."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    nested_rar = write_stored_rar5(root / "nested-payload.rar", [("docs/nested.txt", ROUTINE.encode())]).read_bytes()
    cases = [
        ("normal_pdf", [("docs/normal.pdf", pdf_bytes(ROUTINE))], 1, 1, 1, False, False),
        ("suspicious_pdf", [("docs/request.pdf", pdf_bytes(REQUEST))], 1, 1, 1, False, True),
        ("normal_docx", [("docs/meeting.docx", make_docx(ROUTINE))], 1, 1, 1, False, False),
        ("mixed_types", [("normal.pdf", pdf_bytes(ROUTINE)), ("meeting.docx", make_docx(ROUTINE)),
                         ("notes.txt", ROUTINE.encode()), ("notice.png", png_bytes())], 4, 4, 4, False, False),
        ("nested_zip", [("nested/content.zip", zip_bytes([("docs/nested.txt", ROUTINE.encode())]))], 1, 1, 1, False, False),
        ("nested_rar", [("nested/content.rar", nested_rar)], 1, 1, 1, False, False),
        ("password_protected", None, 1, 0, 0, True, False),
        ("corrupt", None, 0, 0, 0, True, False),
        ("empty", [], 0, 0, 0, False, False),
        ("unsupported_member", [("notes.txt", ROUTINE.encode()), ("opaque.unknownext", b"\0\x01\xff\x02\0")], 2, 1, 2, True, False),
        ("unsafe_paths", [("../outside.txt", b"UNSAFE TRAVERSAL MARKER"), ("/absolute.txt", b"UNSAFE ABSOLUTE MARKER"),
                          ("C:/drive.txt", b"UNSAFE DRIVE MARKER"), ("good.txt", ROUTINE.encode())], 4, 1, 1, True, False),
        ("extraction_limit", [(f"notes/member-{i:03d}.txt", ROUTINE.encode()) for i in range(51)], 51, 50, 50, True, False),
    ]
    scenarios = []
    for name, members, discovered, inspected, extracted, partial, threat in cases:
        path = root / f"{name}.rar"
        if name == "password_protected":
            write_password_rar4(path)
        elif name == "corrupt":
            path.write_bytes(b"Rar!\x1a\x07\x00truncated invalid header")
        else:
            write_stored_rar(path, members)
        scenarios.append({"id": name, "path": str(path), "filename": path.name,
                          "expected_discovered": discovered, "expected_inspected": inspected,
                          "expected_extracted": extracted, "expected_partial": partial,
                          "expected_count_known": name != "corrupt",
                          "expected_threat": threat, "minimum_findings": 1 if threat else 3 if name == "unsafe_paths" else 0,
                          "expected_text_marker": None if name in {"password_protected", "corrupt", "empty"} else
                              "current password" if name == "suspicious_pdf" else "Routine",
                          "model_boundary": "controlled_clean_opinion_for_unit_tests"})
    return scenarios
