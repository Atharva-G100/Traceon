"""Generated-fixture tests for native triage; no tools or network are needed."""

from __future__ import annotations

import hashlib
import io
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile
import zlib

from traceon.stego.native import MAX_STRINGS, analyze_file


def png_chunk(kind: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind + payload) & 0xffffffff)


def tiny_png() -> bytes:
    return b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)) + png_chunk(b"IDAT", zlib.compress(b"\x00\xff\x00\x00")) + png_chunk(b"IEND", b"")


def make_zip(entries: dict[str, bytes] | None = None, compression: int = zipfile.ZIP_STORED) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=compression) as archive:
        for name, content in (entries or {}).items():
            archive.writestr(name, content)
    return output.getvalue()


def jpeg_segment(marker: int, payload: bytes) -> bytes:
    return b"\xff" + bytes([marker]) + struct.pack(">H", len(payload) + 2) + payload


def tiny_jpeg(comment: bytes = b"") -> bytes:
    # Sufficient marker structure for native framing checks; pixels are not decoded.
    frame = jpeg_segment(0xc0, b"\x08\x00\x01\x00\x01\x01\x01\x11\x00")
    scan = jpeg_segment(0xda, b"\x01\x01\x00\x00\x3f\x00")
    entropy = b"\x01\xff\x00\xd9\x02\xff\xd0\x03"
    return b"\xff\xd8" + jpeg_segment(0xfe, comment) + frame + scan + entropy + b"\xff\xd9"


class NativeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)

    def tearDown(self) -> None:
        self.directory.cleanup()

    def inspect(self, data: bytes, name: str = "challenge.bin", **kwargs):
        path = self.root / name
        path.write_bytes(data)
        return analyze_file(path, **kwargs)

    @staticmethod
    def finding_ids(report):
        return {finding["id"] for finding in report["findings"]}

    def test_png_appended_zip_has_verified_boundary_and_heuristic_signature(self):
        png = tiny_png()
        archive = make_zip({"flag.txt": b"flag{appended_fixture}"})
        data = png + archive
        report = self.inspect(data, "misnamed.jpg")
        self.assertEqual(report["file"]["detected_type"], "png")
        self.assertTrue(report["file"]["structure_valid"])
        self.assertEqual(report["file"]["sha256"], hashlib.sha256(data).hexdigest())
        self.assertTrue(Path(report["file"]["path"]).is_absolute())
        self.assertEqual(report["file"]["extension"], ".jpg")
        self.assertEqual(report["analysis"]["png"]["end_offset"], len(png))
        self.assertEqual(report["analysis"]["png"]["trailing_bytes"], len(archive))
        self.assertIn({"type": "zip", "offset": len(png)}, report["analysis"]["embedded_signatures"])
        self.assertIn("extension_mismatch", self.finding_ids(report))
        self.assertIn("png_trailing_data", self.finding_ids(report))
        self.assertIn("appended_zip_metadata", self.finding_ids(report))
        self.assertTrue(report["analysis"]["zip"]["structure_valid"])
        self.assertEqual(report["analysis"]["zip"]["candidate_offset"], len(png))
        self.assertEqual(report["analysis"]["zip"]["entry_count"], 1)
        self.assertIn("flag{appended_fixture}", [flag["text"] for flag in report["analysis"]["flag_candidates"]])

    def test_bad_png_crc_is_corruption_not_verified_trailer(self):
        data = bytearray(tiny_png())
        data[-1] ^= 1
        report = self.inspect(bytes(data) + b"trailing")
        self.assertFalse(report["file"]["structure_valid"])
        self.assertIn("png_crc_mismatch", self.finding_ids(report))
        self.assertNotIn("png_trailing_data", self.finding_ids(report))

    def test_png_truncated_chunk_and_missing_iend_are_invalid(self):
        for data in (tiny_png()[:-3], tiny_png()[:-12]):
            with self.subTest(length=len(data)):
                report = self.inspect(data)
                self.assertFalse(report["file"]["structure_valid"])
                self.assertIn("png_invalid_structure", self.finding_ids(report))

    def test_sampled_png_does_not_misreport_unscanned_chunk_as_corrupt(self):
        data = tiny_png()
        report = self.inspect(data, max_bytes=20)
        self.assertIsNone(report["file"]["structure_valid"])
        self.assertFalse(report["analysis"]["scan_complete"])
        self.assertEqual(report["analysis"]["bytes_scanned"], 20)
        self.assertNotIn("png_invalid_structure", self.finding_ids(report))
        self.assertEqual(report["file"]["sha256"], hashlib.sha256(data).hexdigest())

    def test_jpeg_ignores_eoi_in_comment_and_escaped_scan(self):
        jpeg = tiny_jpeg(b"metadata\xff\xd9flag{comment_decoy}")
        trailer = make_zip({"hidden.txt": b"hello"})
        report = self.inspect(jpeg + trailer, "photo.jpeg")
        self.assertTrue(report["file"]["structure_valid"])
        self.assertEqual(report["analysis"]["jpeg"]["end_offset"], len(jpeg))
        self.assertEqual(report["analysis"]["jpeg"]["trailing_bytes"], len(trailer))
        self.assertIn("jpeg_trailing_data", self.finding_ids(report))
        self.assertIn("appended_zip_metadata", self.finding_ids(report))
        self.assertTrue(report["analysis"]["zip"]["structure_valid"])

    def test_sample_can_end_at_image_boundary_and_zip_metadata_remains_bounded(self):
        png = tiny_png()
        report = self.inspect(png + make_zip({"a.txt": b"a"}), max_bytes=len(png))
        self.assertFalse(report["analysis"]["scan_complete"])
        self.assertTrue(report["file"]["structure_valid"])
        self.assertTrue(report["analysis"]["zip"]["structure_valid"])
        self.assertEqual(report["analysis"]["zip"]["candidate_offset"], len(png))

    def test_broken_appended_zip_does_not_invalidate_outer_png(self):
        report = self.inspect(tiny_png() + b"PK\x03\x04truncated")
        self.assertTrue(report["file"]["structure_valid"])
        self.assertFalse(report["analysis"]["zip"]["structure_valid"])
        self.assertNotIn("appended_zip_metadata", self.finding_ids(report))

    def test_jpeg_truncation_and_decoy_eoi_are_invalid(self):
        for data in (tiny_jpeg()[:-2], b"\xff\xd8" + jpeg_segment(0xfe, b"\xff\xd9")):
            with self.subTest(data=data):
                report = self.inspect(data)
                self.assertFalse(report["file"]["structure_valid"])
                self.assertIn("jpeg_invalid_structure", self.finding_ids(report))
                self.assertNotIn("jpeg_trailing_data", self.finding_ids(report))

    def test_jpeg_sample_limit_and_invalid_length_are_distinct(self):
        report = self.inspect(tiny_jpeg(b"long metadata comment"), max_bytes=9)
        self.assertIsNone(report["file"]["structure_valid"])
        self.assertNotIn("jpeg_invalid_structure", self.finding_ids(report))
        corrupt = self.inspect(b"\xff\xd8\xff\xfe\x00\x01")
        self.assertFalse(corrupt["file"]["structure_valid"])

    def test_zip_lists_metadata_and_reports_unsafe_paths_without_extracting(self):
        report = self.inspect(make_zip({"normal.txt": b"hello", "../escape.txt": b"flag{archive}"}), "archive.zip")
        self.assertEqual(report["file"]["detected_type"], "zip")
        self.assertTrue(report["file"]["structure_valid"])
        metadata = report["analysis"]["zip"]
        self.assertTrue(metadata["metadata_complete"])
        self.assertEqual(metadata["entry_count"], 2)
        self.assertEqual(metadata["total_uncompressed_size"], 18)
        self.assertEqual(metadata["unsafe_path_entries"], 1)
        self.assertIn("zip_unsafe_paths", self.finding_ids(report))
        self.assertFalse((self.root / "escape.txt").exists())
        self.assertEqual(len(list(self.root.iterdir())), 1)

    def test_empty_zip_and_deflated_zip(self):
        for data in (make_zip(), make_zip({"data.txt": b"a" * 4096}, zipfile.ZIP_DEFLATED)):
            with self.subTest(size=len(data)):
                report = self.inspect(data)
                self.assertTrue(report["file"]["structure_valid"])
                self.assertTrue(report["analysis"]["zip"]["metadata_complete"])

    def test_zip_directory_limit_is_a_limit_not_a_failed_decompression(self):
        data = bytearray(make_zip({"a.txt": b"a"}))
        eocd = data.rfind(b"PK\x05\x06")
        struct.pack_into("<I", data, eocd + 12, 16 * 1024 * 1024)
        report = self.inspect(bytes(data))
        self.assertIsNone(report["file"]["structure_valid"])
        self.assertIn("zip_metadata_limit", self.finding_ids(report))
        self.assertLess(report["analysis"]["zip"]["metadata_bytes_read"], 65_558)

    def test_malformed_zip_local_header_is_reported(self):
        data = bytearray(make_zip({"a.txt": b"a"}))
        # Preserve the initial ZIP signature and corrupt the central entry pointer instead.
        central = data.find(b"PK\x01\x02")
        struct.pack_into("<I", data, central + 42, 1)
        report = self.inspect(bytes(data))
        self.assertFalse(report["file"]["structure_valid"])
        self.assertIn("zip_invalid_structure", self.finding_ids(report))

    def test_zip_tail_metadata_has_separate_read_scope_when_sampled(self):
        data = make_zip({"large.bin": b"x" * 100_000})
        report = self.inspect(data, max_bytes=32)
        self.assertFalse(report["analysis"]["scan_complete"])
        self.assertTrue(report["file"]["structure_valid"])
        self.assertEqual(report["analysis"]["bytes_scanned"], 32)
        self.assertGreater(report["analysis"]["zip"]["metadata_bytes_read"], 32)

    def test_zip_with_long_trailer_has_an_honest_tail_search_limit(self):
        report = self.inspect(make_zip({"a.txt": b"a"}) + b"x" * 70_000)
        self.assertIsNone(report["file"]["structure_valid"])
        self.assertIn("zip_tail_search_limit", self.finding_ids(report))
        self.assertNotIn("zip_invalid_structure", self.finding_ids(report))

    def test_text_whitespace_and_flag_scan_beyond_string_display_cap(self):
        lines = [f"line_{index}\t \t \t \t \t \n".encode() for index in range(MAX_STRINGS + 10)]
        data = b"".join(lines) + b"picoCTF{later_than_strings_cap}\n"
        report = self.inspect(data, "notes.txt")
        self.assertEqual(report["file"]["detected_type"], "text")
        self.assertEqual(len(report["analysis"]["strings"]), MAX_STRINGS)
        self.assertTrue(report["analysis"]["strings_truncated"])
        self.assertIn("text_trailing_whitespace", self.finding_ids(report))
        self.assertIn("picoCTF{later_than_strings_cap}", [candidate["text"] for candidate in report["analysis"]["flag_candidates"]])

    def test_capped_partial_text_line_is_not_a_whitespace_clue(self):
        report = self.inspect(b"normal text" + b" " * 100 + b"actual content\n", max_bytes=60)
        self.assertEqual(report["analysis"]["text"]["trailing_whitespace_bytes"], 0)
        self.assertNotIn("text_trailing_whitespace", self.finding_ids(report))

    def test_many_lf_only_lines_preserve_whitespace_offsets(self):
        # Regression: prefix rfind(CR) on each LF-only line caused quadratic work.
        report = self.inspect(b"a \n" * 80_000)
        text = report["analysis"]["text"]
        self.assertEqual(text["lines_scanned"], 80_000)
        self.assertEqual(text["trailing_whitespace_bytes"], 80_000)
        self.assertEqual([entry["offset"] for entry in text["examples"]], list(range(1, 30, 3)))

    def test_png_error_display_is_capped_while_count_is_preserved(self):
        png = tiny_png()
        bad = png_chunk(b"tEXt", b"x")[:-4] + b"\x00\x00\x00\x00"
        report = self.inspect(png[:-12] + bad * 1_000 + png[-12:])
        self.assertFalse(report["file"]["structure_valid"])
        self.assertEqual(len(report["analysis"]["png"]["errors"]), 200)
        self.assertEqual(report["analysis"]["png"]["error_count"], 1_000)
        self.assertTrue(report["analysis"]["png"]["errors_truncated"])

    def test_flag_candidates_are_capped_without_collecting_all_matches(self):
        report = self.inspect(b"flag{fixture}\n" * 10_000)
        self.assertEqual(len(report["analysis"]["flag_candidates"]), 20)
        self.assertTrue(report["analysis"]["flag_candidates_truncated"])

    def test_magic_types_override_extensions(self):
        fixtures = {"bmp": b"BM\x00\x00", "gif": b"GIF89a\x00", "pdf": b"%PDF-1.7\n",
                    "wav": b"RIFF\x00\x00\x00\x00WAVE", "au": b".snd\x00",
                    "elf": b"\x7fELF\x02", "gzip": b"\x1f\x8b\x08\x00"}
        for kind, data in fixtures.items():
            with self.subTest(kind=kind):
                report = self.inspect(data, "challenge.png")
                self.assertEqual(report["file"]["detected_type"], kind)
                self.assertIn("extension_mismatch", self.finding_ids(report))

    def test_hash_and_hex_cover_their_documented_scopes(self):
        data = bytes(range(256)) * 4097
        report = self.inspect(data, max_bytes=4096)
        self.assertEqual(report["file"]["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(report["file"]["size"], len(data))
        self.assertEqual(report["analysis"]["entropy"], 8.0)
        self.assertEqual(len(report["analysis"]["hex_preview"].splitlines()), 16)
        self.assertIn("high_entropy", self.finding_ids(report))

    def test_empty_input_and_invalid_limits(self):
        report = self.inspect(b"")
        self.assertEqual(report["file"]["detected_type"], "unknown")
        self.assertEqual(report["analysis"]["entropy"], 0.0)
        self.assertTrue(report["analysis"]["scan_complete"])
        for limit in (0, -1, True, "1024", None):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                analyze_file(self.root / "challenge.bin", max_bytes=limit)
        with self.assertRaises(OSError):
            analyze_file(self.root / "missing.bin")
        with self.assertRaises((OSError, ValueError)):
            analyze_file(self.root)


if __name__ == "__main__":
    unittest.main()
