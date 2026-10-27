"""Bounded, dependency-free inspection of files used in steganography CTFs.

This module inspects containers and visible bytes. It does not decode image
planes, guess passwords, extract archives, or prove that steganography is absent.
"""

from __future__ import annotations

from collections import Counter
import codecs
import hashlib
import math
import os
from pathlib import Path
import re
import stat
import struct
from typing import Any
import zlib


DEFAULT_MAX_BYTES = 32 * 1024 * 1024
MAX_STRINGS = 200
MAX_STRING_LENGTH = 256
MAX_SIGNATURES = 64
MAX_FLAG_CANDIDATES = 20
MAX_FORMAT_RECORDS = 200
MAX_ZIP_DIRECTORY_BYTES = 8 * 1024 * 1024
MAX_ZIP_ENTRIES = 5_000

_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_SIGNATURES = (
    ("png", _PNG_MAGIC),
    ("jpeg", b"\xff\xd8\xff"),
    ("gif", b"GIF87a"),
    ("gif", b"GIF89a"),
    ("zip", b"PK\x03\x04"),
    ("zip", b"PK\x05\x06"),
    ("pdf", b"%PDF-"),
    ("elf", b"\x7fELF"),
    ("gzip", b"\x1f\x8b"),
    ("bmp", b"BM"),
    ("au", b".snd"),
)
_EXTENSION_TYPES = {
    ".png": {"png"}, ".jpg": {"jpeg"}, ".jpeg": {"jpeg"},
    ".jpe": {"jpeg"}, ".bmp": {"bmp"}, ".gif": {"gif"},
    ".zip": {"zip"}, ".pdf": {"pdf"}, ".wav": {"wav"},
    ".wave": {"wav"}, ".au": {"au"}, ".snd": {"au"},
    ".elf": {"elf"}, ".gz": {"gzip"}, ".gzip": {"gzip"},
    ".txt": {"text"}, ".md": {"text"}, ".csv": {"text"},
    ".json": {"text"}, ".xml": {"text"}, ".html": {"text"},
    ".htm": {"text"}, ".log": {"text"}, ".yaml": {"text"},
    ".yml": {"text"},
}
_FLAG_RE = re.compile(
    rb"[a-z][a-z0-9_-]{1,31}\{[\x20-\x7a\x7c\x7e]{1,200}\}",
    re.IGNORECASE,
)
_COMMON_FLAG_RE = re.compile(
    rb"(?:picoctf|flag|ctf|htb|thm)\{[\x20-\x7a\x7c\x7e]{1,200}\}",
    re.IGNORECASE,
)


def _finding(identifier: str, severity: str, title: str, detail: str,
             offset: int | None = None) -> dict[str, Any]:
    item: dict[str, Any] = {
        "id": identifier, "severity": severity, "title": title, "detail": detail,
    }
    if offset is not None:
        item["offset"] = offset
    return item


def _looks_like_text(data: bytes, complete: bool) -> bool:
    if not data or b"\x00" in data:
        return False
    # A sample may end in the middle of a UTF-8 character.
    try:
        decoder = codecs.getincrementaldecoder("utf-8")("strict")
        decoded = decoder.decode(data, final=complete)
    except UnicodeDecodeError:
        return False
    if not decoded:
        return False
    return sum(char.isprintable() or char in "\t\r\n\f" for char in decoded) / len(decoded) >= .98


def _detect_type(data: bytes, complete: bool) -> str:
    if data.startswith(_PNG_MAGIC):
        return "png"
    if data.startswith(b"\xff\xd8"):
        return "jpeg"
    if data.startswith(b"BM"):
        return "bmp"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if data.startswith(b"%PDF-"):
        return "pdf"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "wav"
    if data.startswith(b".snd"):
        return "au"
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if _looks_like_text(data, complete):
        return "text"
    return "unknown"


def _hex_preview(data: bytes) -> str:
    lines = []
    for offset in range(0, min(len(data), 256), 16):
        row = data[offset:offset + 16]
        hex_bytes = " ".join(f"{byte:02x}" for byte in row)
        printable = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in row)
        lines.append(f"{offset:08x}  {hex_bytes:<47}  |{printable}|")
    return "\n".join(lines)


def _strings(data: bytes) -> tuple[list[dict[str, Any]], bool]:
    strings = []
    capped = False
    for match in re.finditer(rb"[\x20-\x7e]{4,}", data):
        if len(strings) == MAX_STRINGS:
            capped = True
            break
        value = match.group()
        item: dict[str, Any] = {
            "offset": match.start(),
            "text": value[:MAX_STRING_LENGTH].decode("ascii"),
        }
        if len(value) > MAX_STRING_LENGTH:
            item["truncated"] = True
        strings.append(item)
    return strings, capped


def _embedded_signatures(data: bytes) -> tuple[list[dict[str, Any]], bool]:
    candidates: set[tuple[int, str]] = set()
    capped = False
    for kind, signature in _SIGNATURES:
        start = 1  # The outer container's header is not an embedded candidate.
        count = 0
        while (offset := data.find(signature, start)) >= 0:
            candidates.add((offset, kind))
            count += 1
            if count > MAX_SIGNATURES:
                capped = True
                break
            start = offset + 1
    start = 1
    count = 0
    while (offset := data.find(b"RIFF", start)) >= 0:
        if data[offset + 8:offset + 12] == b"WAVE":
            candidates.add((offset, "wav"))
            count += 1
            if count > MAX_SIGNATURES:
                capped = True
                break
        start = offset + 1
    ordered = sorted(candidates)
    capped = capped or len(ordered) > MAX_SIGNATURES
    return [{"type": kind, "offset": offset} for offset, kind in ordered[:MAX_SIGNATURES]], capped


def _inspect_png(data: bytes, file_size: int) -> tuple[dict[str, Any], bool | None, list[dict[str, Any]]]:
    result: dict[str, Any] = {
        "chunks": [], "chunk_count": 0, "crc_checked": 0,
        "crc_errors": [], "parse_complete": False,
        "validation_scope": "Chunk framing, ordering, IHDR fields, and CRCs; pixel data is not decoded.",
    }
    errors: list[str] = []
    error_count = 0

    def record_error(detail: str) -> None:
        nonlocal error_count
        error_count += 1
        if len(errors) < MAX_FORMAT_RECORDS:
            errors.append(detail)

    findings = []
    pos = 8
    saw_ihdr = saw_idat = saw_plte = False
    idat_finished = False
    color_type: int | None = None
    end_offset: int | None = None
    limited = False
    while True:
        if pos + 8 > len(data):
            if len(data) < file_size:
                limited = True
            else:
                record_error("The file ends before a complete IEND chunk.")
            break
        length = int.from_bytes(data[pos:pos + 4], "big")
        chunk_type = data[pos + 4:pos + 8]
        if not all(65 <= char <= 90 or 97 <= char <= 122 for char in chunk_type):
            record_error(f"Invalid chunk type at offset {pos}.")
            break
        if length > 0x7fffffff:
            record_error(f"Chunk length exceeds PNG's limit at offset {pos}.")
            break
        chunk_end = pos + 12 + length
        if chunk_end > file_size:
            record_error(f"Chunk at offset {pos} extends beyond the file.")
            break
        if chunk_end > len(data):
            limited = True
            break
        payload = data[pos + 8:pos + 8 + length]
        name = chunk_type.decode("ascii")
        expected_crc = int.from_bytes(data[pos + 8 + length:chunk_end], "big")
        actual_crc = zlib.crc32(chunk_type + payload) & 0xffffffff
        crc_ok = expected_crc == actual_crc
        result["chunk_count"] += 1
        result["crc_checked"] += 1
        if len(result["chunks"]) < MAX_FORMAT_RECORDS:
            result["chunks"].append({"type": name, "offset": pos, "length": length, "crc_valid": crc_ok})
        if not crc_ok:
            if len(result["crc_errors"]) < MAX_FORMAT_RECORDS:
                result["crc_errors"].append({"type": name, "offset": pos})
            record_error(f"CRC mismatch for {name} at offset {pos}.")
        if result["chunk_count"] == 1 and name != "IHDR":
            record_error("IHDR is not the first chunk.")
        if name == "IHDR":
            if saw_ihdr or length != 13:
                record_error("IHDR must occur once and contain exactly 13 bytes.")
            else:
                width, height, depth, color_type, compression, filtering, interlace = struct.unpack(">IIBBBBB", payload)
                result.update({"width": width, "height": height, "bit_depth": depth, "color_type": color_type})
                valid_depths = {0: (1, 2, 4, 8, 16), 2: (8, 16), 3: (1, 2, 4, 8), 4: (8, 16), 6: (8, 16)}
                if not 0 < width <= 0x7fffffff or not 0 < height <= 0x7fffffff or depth not in valid_depths.get(color_type, ()):
                    record_error("IHDR has invalid dimensions or a bit-depth/color-type combination.")
                if compression != 0 or filtering != 0 or interlace not in (0, 1):
                    record_error("IHDR has invalid compression, filter, or interlace fields.")
            saw_ihdr = True
        elif name == "PLTE":
            if saw_plte or saw_idat or length == 0 or length > 768 or length % 3:
                record_error("PLTE has an invalid length, duplication, or position.")
            if color_type in (0, 4):
                record_error("PLTE is not permitted for this grayscale color type.")
            saw_plte = True
        elif name == "IDAT":
            if idat_finished:
                record_error("IDAT chunks are not consecutive.")
            if color_type == 3 and not saw_plte:
                record_error("An indexed image has no PLTE before IDAT.")
            saw_idat = True
        elif name == "IEND":
            if length:
                record_error("IEND must have an empty payload.")
            if not saw_ihdr or not saw_idat:
                record_error("Required IHDR or IDAT chunks are missing.")
            end_offset = chunk_end
            result["parse_complete"] = True
            break
        if saw_idat and name != "IDAT":
            idat_finished = True
        pos = chunk_end
    if errors:
        result["errors"] = errors[:MAX_FORMAT_RECORDS]
        result["error_count"] = error_count
        result["errors_truncated"] = error_count > len(errors)
        findings.append(_finding("png_invalid_structure", "warning", "PNG container checks failed", " ".join(errors[:5])))
    if result["crc_errors"]:
        findings.append(_finding("png_crc_mismatch", "warning", "PNG chunk CRC mismatch", "At least one chunk's stored CRC does not match its bytes. Corruption and deliberate modification are both possible.", result["crc_errors"][0]["offset"]))
    if limited:
        result["scan_limited"] = True
    valid = False if errors else (True if end_offset is not None else None)
    # A corrupt IEND length or CRC is not a reliable payload boundary.
    if end_offset is not None and valid:
        result["end_offset"] = end_offset
        result["trailing_bytes"] = file_size - end_offset
        if file_size > end_offset:
            result["trailing_preview_hex"] = data[end_offset:end_offset + 32].hex()
            findings.append(_finding("png_trailing_data", "warning", "Bytes follow PNG IEND", f"{file_size - end_offset} bytes follow the validated PNG boundary. They may be an appended payload; inspect them independently.", end_offset))
    return result, valid, findings


def _inspect_jpeg(data: bytes, file_size: int) -> tuple[dict[str, Any], bool | None, list[dict[str, Any]]]:
    result: dict[str, Any] = {
        "segments": [], "segment_count": 0, "parse_complete": False,
        "validation_scope": "Marker/segment framing, frame and scan headers, and an unescaped EOI; pixels are not decoded.",
    }
    errors = []
    pos = 2
    in_scan = saw_frame = saw_scan = limited = False
    end_offset: int | None = None
    frame_markers = {0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf}
    while True:
        from_scan = False
        if in_scan:
            marker_start = data.find(b"\xff", pos)
            if marker_start < 0:
                limited = len(data) < file_size
                if not limited:
                    errors.append("The compressed scan ends without an EOI marker.")
                break
            code_pos = marker_start + 1
            while code_pos < len(data) and data[code_pos] == 0xff:
                code_pos += 1
            if code_pos == len(data):
                limited = len(data) < file_size
                if not limited:
                    errors.append("The file ends inside a marker.")
                break
            marker = data[code_pos]
            if marker in (0x00, 0x01) or 0xd0 <= marker <= 0xd7:
                pos = code_pos + 1
                continue
            pos = marker_start
            in_scan = False
            from_scan = True
        if pos >= len(data) or pos + 1 >= len(data):
            limited = len(data) < file_size
            if not limited:
                errors.append("The file ends before an EOI marker.")
            break
        if data[pos] != 0xff:
            errors.append(f"Expected a JPEG marker at offset {pos}.")
            break
        marker_start = pos
        code_pos = pos + 1
        while code_pos < len(data) and data[code_pos] == 0xff:
            code_pos += 1
        if code_pos == len(data):
            limited = len(data) < file_size
            if not limited:
                errors.append("The file ends inside a marker.")
            break
        marker = data[code_pos]
        pos = code_pos + 1
        if marker == 0xd9:
            if not saw_frame or not saw_scan:
                errors.append("EOI appears before a frame and compressed scan.")
            end_offset = pos
            result["parse_complete"] = True
            break
        if marker == 0x00 or marker == 0xd8 or 0xd0 <= marker <= 0xd7:
            errors.append(f"Unexpected marker FF{marker:02X} outside compressed scan data.")
            break
        if marker == 0x01:  # TEM is the other standalone marker.
            continue
        if pos + 2 > len(data):
            limited = len(data) < file_size
            if not limited:
                errors.append("The file ends inside a segment length.")
            break
        length = int.from_bytes(data[pos:pos + 2], "big")
        if length < 2:
            errors.append(f"Invalid segment length at offset {marker_start}.")
            break
        segment_end = pos + length
        if segment_end > file_size:
            errors.append(f"Segment at offset {marker_start} extends beyond the file.")
            break
        if segment_end > len(data):
            limited = True
            break
        payload = data[pos + 2:segment_end]
        result["segment_count"] += 1
        if len(result["segments"]) < MAX_FORMAT_RECORDS:
            result["segments"].append({"marker": f"FF{marker:02X}", "offset": marker_start, "length": length})
        if marker in frame_markers:
            if len(payload) < 6 or length != 8 + 3 * payload[5] or not payload[5]:
                errors.append("A frame header has invalid component fields or length.")
                break
            height, width = struct.unpack(">HH", payload[1:5])
            if not width:
                errors.append("A frame header declares zero width.")
                break
            result.update({"width": width, "height": height, "components": payload[5], "precision": payload[0]})
            saw_frame = True
        elif marker == 0xda:
            if not payload or length != 6 + 2 * payload[0] or not payload[0]:
                errors.append("A scan header has invalid component fields or length.")
                break
            if not saw_frame:
                errors.append("A scan header appears before a frame header.")
                break
            saw_scan = True
            in_scan = True
        elif marker == 0xdc and len(payload) == 2 and result.get("height") == 0:
            result["height"] = int.from_bytes(payload, "big")
            in_scan = from_scan
        pos = segment_end
    if end_offset is not None and result.get("height") == 0:
        errors.append("No nonzero image height was supplied by the frame or DNL marker.")
    if errors:
        result["errors"] = errors[:MAX_FORMAT_RECORDS]
    if limited:
        result["scan_limited"] = True
    valid = False if errors else (True if end_offset is not None else None)
    findings = []
    if errors:
        findings.append(_finding("jpeg_invalid_structure", "warning", "JPEG container checks failed", " ".join(errors[:5])))
    if valid and end_offset is not None:
        result["end_offset"] = end_offset
        result["trailing_bytes"] = file_size - end_offset
        if file_size > end_offset:
            result["trailing_preview_hex"] = data[end_offset:end_offset + 32].hex()
            findings.append(_finding("jpeg_trailing_data", "warning", "Bytes follow JPEG EOI", f"{file_size - end_offset} bytes follow the structurally verified JPEG EOI. Marker-looking bytes inside metadata and escaped scan bytes were skipped.", end_offset))
    return result, valid, findings


def _visible_name(name: str) -> str:
    return "".join(f"\\x{ord(char):02x}" if ord(char) < 32 or ord(char) == 127 else char for char in name)


def _inspect_zip(path: Path, file_size: int, minimum_offset: int = 0) -> tuple[dict[str, Any], bool | None, list[dict[str, Any]]]:
    """Read a bounded central directory and fixed local headers, never contents."""
    result: dict[str, Any] = {
        "entries": [], "metadata_complete": False, "metadata_bytes_read": 0,
        "validation_scope": "Bounded central-directory and local-header framing; member data and CRCs are not decompressed or verified.",
    }
    findings = []

    def invalid(detail: str) -> tuple[dict[str, Any], bool, list[dict[str, Any]]]:
        result["error"] = detail
        findings.append(_finding("zip_invalid_structure", "warning", "ZIP container checks failed", detail))
        return result, False, findings

    with path.open("rb") as handle:
        tail_size = min(file_size, 65_557)
        handle.seek(file_size - tail_size)
        tail = handle.read(tail_size)
        result["metadata_bytes_read"] += len(tail)
        candidate = tail.rfind(b"PK\x05\x06")
        eocd = None
        while candidate >= 0:
            if candidate + 22 <= len(tail):
                values = struct.unpack_from("<4s4H2IH", tail, candidate)
                if candidate + 22 + values[7] <= len(tail):
                    eocd = values
                    break
            candidate = tail.rfind(b"PK\x05\x06", 0, candidate)
        if eocd is None:
            if file_size > tail_size:
                result["limitation"] = "No ZIP end record was found in the bounded tail search. A damaged archive or an end record before a long appended trailer is possible."
                findings.append(_finding("zip_tail_search_limit", "info", "ZIP end record not found in bounded search", result["limitation"]))
                return result, None, findings
            return invalid("No complete ZIP end-of-central-directory record was found within the bounded 65,557-byte tail search.")
        _, disk, directory_disk, disk_entries, entry_count, directory_size, directory_offset, comment_length = eocd
        eocd_offset = file_size - tail_size + candidate
        result.update({"entry_count": entry_count, "central_directory_size": directory_size,
                       "eocd_offset": eocd_offset, "comment_length": comment_length,
                       "trailing_bytes": file_size - (eocd_offset + 22 + comment_length)})
        if disk or directory_disk or disk_entries != entry_count:
            result["limitation"] = "Multi-volume ZIP metadata is not inspected by the native parser."
            findings.append(_finding("zip_unsupported_layout", "info", "ZIP layout needs an external parser", result["limitation"]))
            return result, None, findings
        if entry_count == 0xffff or directory_size == 0xffffffff or directory_offset == 0xffffffff:
            result["limitation"] = "ZIP64 metadata is not inspected by the native parser."
            findings.append(_finding("zip_unsupported_layout", "info", "ZIP64 metadata needs an external parser", result["limitation"]))
            return result, None, findings
        if directory_size > MAX_ZIP_DIRECTORY_BYTES or entry_count > MAX_ZIP_ENTRIES:
            result["limitation"] = f"ZIP metadata exceeds the native bounds of {MAX_ZIP_DIRECTORY_BYTES} directory bytes or {MAX_ZIP_ENTRIES} entries."
            findings.append(_finding("zip_metadata_limit", "info", "ZIP metadata inspection capped", result["limitation"]))
            return result, None, findings
        actual_directory_offset = eocd_offset - directory_size
        prefix_size = actual_directory_offset - directory_offset
        if actual_directory_offset < 0 or prefix_size < 0:
            return invalid("The central-directory offset or size is outside the archive.")
        if actual_directory_offset < minimum_offset or (prefix_size != 0 and prefix_size < minimum_offset):
            return invalid("ZIP directory offsets do not agree with the candidate's location after the image boundary.")
        result["central_directory_offset"] = actual_directory_offset
        result["prefix_bytes"] = prefix_size
        handle.seek(actual_directory_offset)
        directory = handle.read(directory_size)
        result["metadata_bytes_read"] += len(directory)
        if len(directory) != directory_size:
            return invalid("The central directory is truncated.")
        pos = 0
        total_compressed = total_uncompressed = encrypted = unsafe_paths = high_ratios = 0
        for _ in range(entry_count):
            if pos + 46 > len(directory) or directory[pos:pos + 4] != b"PK\x01\x02":
                return invalid("A central-directory entry is missing or truncated.")
            values = struct.unpack_from("<4s6H3I5H2I", directory, pos)
            flags, method, crc, compressed, uncompressed = values[3], values[4], values[7], values[8], values[9]
            name_size, extra_size, entry_comment_size, start_disk = values[10:14]
            external_attrs, local_offset = values[15:17]
            record_end = pos + 46 + name_size + extra_size + entry_comment_size
            if record_end > len(directory):
                return invalid("A variable-length central-directory entry extends past the directory.")
            if start_disk or local_offset == 0xffffffff or compressed == 0xffffffff or uncompressed == 0xffffffff:
                result["limitation"] = "A member uses ZIP64 or multi-volume fields, which need an external parser."
                findings.append(_finding("zip_unsupported_layout", "info", "ZIP member needs an external parser", result["limitation"]))
                return result, None, findings
            raw_name = directory[pos + 46:pos + 46 + name_size]
            name = raw_name.decode("utf-8" if flags & 0x800 else "cp437", errors="replace")
            normalized_name = name.replace("\\", "/")
            unsafe = normalized_name.startswith("/") or bool(re.match(r"^[a-zA-Z]:", normalized_name)) or ".." in normalized_name.split("/")
            is_encrypted = bool(flags & 1)
            ratio = uncompressed / compressed if compressed else (None if not uncompressed else "infinite")
            unsafe_paths += int(unsafe)
            encrypted += int(is_encrypted)
            high_ratios += int(uncompressed >= 1024 * 1024 and (compressed == 0 or uncompressed / compressed > 100))
            total_compressed += compressed
            total_uncompressed += uncompressed
            real_local_offset = local_offset + prefix_size
            if real_local_offset < minimum_offset or real_local_offset + 30 > actual_directory_offset:
                return invalid("A local header offset lies outside the member-data area.")
            handle.seek(real_local_offset)
            local = handle.read(30)
            result["metadata_bytes_read"] += len(local)
            if len(local) != 30 or local[:4] != b"PK\x03\x04":
                return invalid("A directory entry does not point to a complete local header.")
            local_values = struct.unpack("<4s5H3I2H", local)
            data_offset = real_local_offset + 30 + local_values[9] + local_values[10]
            if local_values[3] != method or data_offset + compressed > actual_directory_offset:
                return invalid("A local header has inconsistent compression or a member extends beyond the member-data area.")
            if len(result["entries"]) < MAX_FORMAT_RECORDS:
                item = {"name": _visible_name(name[:512]), "compressed_size": compressed,
                        "uncompressed_size": uncompressed, "compression_method": method,
                        "encrypted": is_encrypted, "crc32": f"{crc:08x}",
                        "local_header_offset": real_local_offset, "data_offset": data_offset,
                        "is_directory": normalized_name.endswith("/"),
                        "is_symlink": ((external_attrs >> 16) & 0o170000) == 0o120000,
                        "unsafe_extraction_path": unsafe, "compression_ratio": ratio}
                if len(name) > 512:
                    item["name_truncated"] = True
                result["entries"].append(item)
            pos = record_end
        # A directory may end with the optional digital-signature record.
        if pos != len(directory):
            if pos + 6 > len(directory) or directory[pos:pos + 4] != b"PK\x05\x05" or pos + 6 + int.from_bytes(directory[pos + 4:pos + 6], "little") != len(directory):
                return invalid("Unexpected bytes remain in the central directory after its declared entries.")
        result.update({"metadata_complete": True, "entries_truncated": entry_count > MAX_FORMAT_RECORDS,
                       "total_compressed_size": total_compressed, "total_uncompressed_size": total_uncompressed,
                       "encrypted_entries": encrypted, "unsafe_path_entries": unsafe_paths})
        if encrypted:
            findings.append(_finding("zip_encrypted_members", "info", "ZIP contains encrypted members", f"{encrypted} member(s) have the encryption flag set. Native inspection does not guess passwords."))
        if unsafe_paths:
            findings.append(_finding("zip_unsafe_paths", "warning", "ZIP contains unsafe extraction paths", f"{unsafe_paths} member name(s) contain parent traversal, an absolute path, or a drive prefix. No files were extracted."))
        if high_ratios:
            findings.append(_finding("zip_expansion_ratio", "warning", "ZIP declares a large expansion ratio", f"{high_ratios} member(s) declare at least 1 MiB of data and over 100 times their compressed size. Sizes are metadata claims; extraction was not attempted."))
        if result["trailing_bytes"]:
            findings.append(_finding("zip_trailing_data", "info", "Bytes follow the ZIP end record", f"{result['trailing_bytes']} bytes follow the ZIP end record and its comment.", eocd_offset + 22 + comment_length))
    return result, True, findings


def _inspect_text(data: bytes, complete: bool) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    result: dict[str, Any] = {"encoding_hint": "utf-8", "lines_scanned": 0,
                              "trailing_whitespace_lines": 0, "trailing_whitespace_bytes": 0,
                              "trailing_tabs": 0, "longest_trailing_whitespace": 0, "examples": []}

    def inspect_line(line_start: int, line_end: int) -> None:
        result["lines_scanned"] += 1
        line = data[line_start:line_end]
        content = line.rstrip(b" \t")
        if len(content) == len(line) or not content.strip():
            return  # Blank lines and ordinary indentation are weak clues.
        value = line[len(content):]
        result["trailing_whitespace_lines"] += 1
        result["trailing_whitespace_bytes"] += len(value)
        result["trailing_tabs"] += value.count(b"\t")
        result["longest_trailing_whitespace"] = max(result["longest_trailing_whitespace"], len(value))
        if len(result["examples"]) < 10:
            result["examples"].append({"offset": line_start + len(content), "spaces": value.count(b" "), "tabs": value.count(b"\t")})

    # Walk line boundaries once: searching every prefix for both CR and LF is
    # quadratic when one kind of line ending is absent.
    line_start = 0
    for boundary in re.finditer(rb"\r\n|\r|\n", data):
        inspect_line(line_start, boundary.start())
        line_start = boundary.end()
    if complete and line_start < len(data):
        inspect_line(line_start, len(data))
    findings = []
    if (result["trailing_whitespace_lines"] >= 2 and result["trailing_whitespace_bytes"] >= 16) or result["longest_trailing_whitespace"] >= 32:
        findings.append(_finding("text_trailing_whitespace", "info", "Text has substantial trailing whitespace", f"{result['trailing_whitespace_bytes']} spaces/tabs trail {result['trailing_whitespace_lines']} nonblank sampled lines. This can justify a whitespace-steganography check, but ordinary formatting can produce the same pattern.", result["examples"][0]["offset"]))
    return result, findings


def analyze_file(path: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> dict[str, Any]:
    """Hash the complete file and inspect at most ``max_bytes`` of its prefix.

    ZIP directory inspection makes additional bounded metadata reads (reported
    separately). Files must be regular files. Invalid limits raise ValueError;
    filesystem errors retain their normal OSError subclasses.
    """
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    file_path = Path(path).expanduser().resolve()
    if not stat.S_ISREG(file_path.stat().st_mode):
        raise ValueError("The input must be a regular file")
    digest = hashlib.sha256()
    sample = bytearray()
    size = 0
    with file_path.open("rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("The input must be a regular file")
        while block := handle.read(1024 * 1024):
            digest.update(block)
            size += len(block)
            if len(sample) < max_bytes:
                sample.extend(block[:max_bytes - len(sample)])
    data = bytes(sample)
    del sample
    complete = len(data) == size
    kind = _detect_type(data, complete)
    counts = Counter(data)
    entropy = -sum((count / len(data)) * math.log2(count / len(data)) for count in counts.values()) if data else 0.0
    strings, strings_capped = _strings(data)
    signatures, signatures_capped = _embedded_signatures(data)
    flags = []
    flag_cap = False
    for match in _FLAG_RE.finditer(data):
        if len(flags) == MAX_FLAG_CANDIDATES:
            flag_cap = True
            break
        value = match.group()
        offset = match.start()
        # ZIP filenames and stored contents can be adjacent printable bytes.
        # Prefer a common flag prefix within that bounded candidate.
        if known := _COMMON_FLAG_RE.search(value):
            offset += known.start()
            value = known.group()
        flags.append({"offset": offset, "text": value.decode("ascii")})
    analysis: dict[str, Any] = {
        "bytes_scanned": len(data), "scan_complete": complete,
        "scan_scope": "Prefix bytes for strings, entropy, signatures, and image structure; full file for SHA-256. ZIP metadata uses additional bounded reads when applicable.",
        "entropy": round(entropy, 6), "entropy_unit": "bits per byte",
        "hex_preview": _hex_preview(data), "strings": strings,
        "strings_truncated": strings_capped or any(item.get("truncated") for item in strings),
        "embedded_signatures": signatures, "embedded_signatures_truncated": signatures_capped,
        "flag_candidates": flags, "flag_candidates_truncated": flag_cap,
    }
    findings = []
    if not complete:
        findings.append(_finding("scan_limit", "info", "Byte analysis is capped", f"Only the first {len(data)} of {size} bytes were scanned for content and image structure. SHA-256 covers the complete file; unseen bytes can contain additional clues."))
    extension = file_path.suffix.lower()
    if extension in _EXTENSION_TYPES and kind not in _EXTENSION_TYPES[extension]:
        findings.append(_finding("extension_mismatch", "warning", "Extension and detected content differ", f"The extension {extension} suggests {', '.join(sorted(_EXTENSION_TYPES[extension]))}, but sampled content was detected as {kind}. Detection uses file signatures or a UTF-8 text heuristic, not the filename."))
    if entropy >= 7.5 and len(data) >= 4096:
        findings.append(_finding("high_entropy", "info", "Sample has high byte entropy", f"Sample entropy is {entropy:.3f} bits per byte. Compression, encryption, and ordinary media can all explain this; it is not proof of a hidden payload."))
    if signatures:
        findings.append(_finding("embedded_signatures", "info", "Embedded file-signature candidates", f"Found {len(signatures)} displayed candidate(s) in sampled bytes. Magic bytes can occur by chance or within ordinary compressed/archived content; these are not verified embedded files.", signatures[0]["offset"]))
    if flags:
        findings.append(_finding("flag_candidates", "info", "Readable flag-shaped candidates", f"Found {len(flags)} displayed ASCII prefix{{value}} candidate(s) in sampled bytes. This heuristic accepts custom prefixes, can include decoys, and cannot find encoded, encrypted, or bit-plane-only flags.", flags[0]["offset"]))
    structure_valid: bool | None = None
    if kind == "png":
        analysis["png"], structure_valid, extra = _inspect_png(data, size)
        findings.extend(extra)
    elif kind == "jpeg":
        analysis["jpeg"], structure_valid, extra = _inspect_jpeg(data, size)
        findings.extend(extra)
    elif kind == "zip":
        analysis["zip"], structure_valid, extra = _inspect_zip(file_path, size)
        findings.extend(extra)
    elif kind == "text":
        analysis["text"], extra = _inspect_text(data, complete)
        findings.extend(extra)
    if kind in ("png", "jpeg") and structure_valid is True:
        image_end = analysis[kind]["end_offset"]
        if size - image_end >= 4:
            probe_bytes = 0
            if image_end + 4 <= len(data):
                candidate_magic = data[image_end:image_end + 4]
            else:
                with file_path.open("rb") as handle:
                    handle.seek(image_end)
                    candidate_magic = handle.read(4)
                    probe_bytes = len(candidate_magic)
            if candidate_magic in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
                metadata, zip_valid, extra = _inspect_zip(file_path, size, minimum_offset=image_end)
                metadata.update({"candidate_offset": image_end, "structure_valid": zip_valid})
                metadata["metadata_bytes_read"] += probe_bytes
                analysis["zip"] = metadata
                findings.extend(extra)
                if zip_valid:
                    findings.append(_finding("appended_zip_metadata", "info", "Appended ZIP metadata verified", "ZIP bytes begin at the validated image boundary, and bounded central-directory/local-header checks agree with that location. Member contents and CRCs were not decompressed or verified.", image_end))
    next_steps = {
        "png": ["Review PNG metadata and relevant zsteg bit-plane checks; validate promising candidates independently."],
        "jpeg": ["Review JPEG metadata and a supported steghide information check; passphrase-protected content is not ruled out by native inspection."],
        "bmp": ["Review BMP metadata, zsteg bit-plane checks, and supported steghide checks."],
        "gif": ["Review frame changes and color planes with an image viewer or StegSolve."],
        "wav": ["Review audio metadata and a spectrogram; consider a supported steghide information check."],
        "au": ["Review audio metadata and supported steghide checks."],
        "zip": ["Review archive member names, declared sizes, and encryption before attempting any bounded extraction."],
        "text": ["Review trailing spaces and tabs; use stegsnow when whitespace patterns justify it."],
        "pdf": ["Review document metadata, attachments, and stream objects with a PDF-aware tool."],
        "elf": ["Review executable sections and readable strings with binary-analysis tools."],
        "gzip": ["Inspect compression metadata and apply output-size limits before decompression."],
        "unknown": ["Review the header preview and file-type tool results to identify the container before choosing format-specific checks."],
    }[kind]
    if structure_valid is False:
        next_steps.insert(0, "Review reported container errors before trusting format-specific results.")
    if signatures:
        next_steps.append("Validate candidate embedded-file offsets against real container structure before carving bytes.")
    if not complete:
        next_steps.append("Increase the byte-analysis limit if broader coverage is needed; the current report covers only the stated prefix.")
    return {
        "file": {"path": str(file_path), "size": size, "sha256": digest.hexdigest(),
                 "detected_type": kind, "extension": extension, "structure_valid": structure_valid},
        "analysis": analysis, "findings": findings, "next_steps": next_steps,
    }
