from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from traceon.cli import main
from traceon.reports import terminal_text, to_markdown


PROJECT = Path(__file__).resolve().parents[1]


class CliTests(unittest.TestCase):
    def invoke(self, *arguments: str) -> tuple[int, str, str]:
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            code = main(list(arguments))
        return code, output.getvalue(), errors.getvalue()

    def test_plan_uses_contents_and_never_launches_external_commands(self):
        with patch("traceon.cli.run_plan", side_effect=AssertionError("must not run")):
            code, output, _ = self.invoke("stego", str(PROJECT / "examples/misleading.jpg"), "--plan", "--json")
        report = json.loads(output)
        self.assertEqual(code, 0)
        self.assertEqual(report["file"]["detected_type"], "png")
        self.assertEqual(report["mode"], "plan")
        self.assertFalse(report["tools"])
        selections = {item["tool"]: item for item in report["plan"]}
        self.assertNotEqual(selections["zsteg"]["status"], "not_applicable")
        self.assertEqual(selections["steghide"]["status"], "not_applicable")

    def test_native_scan_exports_both_reports_preserving_input(self):
        source = PROJECT / "examples/demo.png"
        before = source.read_bytes()
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "results"
            code, output, errors = self.invoke("stego", str(source), "--native-only", "--json", "--report", str(destination))
            report = json.loads(output)
            saved = json.loads((destination / "report.json").read_text(encoding="utf-8"))
            markdown = (destination / "report.md").read_text(encoding="utf-8")
            self.assertEqual(code, 0)
            self.assertEqual(saved, report)
            self.assertIn("Tool selection", markdown)
            self.assertIn("Reports:", errors)
            self.assertTrue(report["findings"])
        self.assertEqual(before, source.read_bytes())

    def test_existing_reports_are_preserved(self):
        with tempfile.TemporaryDirectory() as temporary:
            existing = Path(temporary) / "report.json"
            existing.write_text("keep this", encoding="utf-8")
            code, _, errors = self.invoke("stego", str(PROJECT / "examples/clean.png"), "--native-only", "--report", temporary)
            self.assertEqual(code, 2)
            self.assertIn("already exist", errors)
            self.assertEqual(existing.read_text(encoding="utf-8"), "keep this")

    def test_missing_file_returns_actionable_error(self):
        code, output, errors = self.invoke("stego", str(PROJECT / "examples/does-not-exist.png"))
        self.assertEqual(code, 2)
        self.assertFalse(output)
        self.assertIn("traceon:", errors)

    def test_partial_status_and_strict_exit_are_distinct_from_native_only(self):
        with patch("traceon.stego.tools.shutil.which", return_value=None):
            code, output, _ = self.invoke("stego", str(PROJECT / "examples/clean.png"), "--strict", "--json")
            native_code, native_output, _ = self.invoke("stego", str(PROJECT / "examples/clean.png"), "--strict", "--native-only", "--json")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(output)["status"], "partial")
        self.assertEqual(native_code, 0)
        self.assertEqual(json.loads(native_output)["status"], "native-only")

    def test_doctor_json_is_parseable(self):
        code, output, _ = self.invoke("doctor", "--json")
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(output))

    def test_markdown_embedded_output_cannot_close_code_fence(self):
        code, output, _ = self.invoke("stego", str(PROJECT / "examples/clean.png"), "--native-only", "--json")
        self.assertEqual(code, 0)
        report = json.loads(output)
        report["tools"] = [{"tool": "mock", "status": "ok", "stdout": "```\n# injected heading\n```\n\x1b[31m"}]
        markdown = to_markdown(report)
        self.assertIn("````text\n```", markdown)
        self.assertNotIn("\x1b", markdown)

    def test_terminal_controls_are_visible_without_escape_execution(self):
        self.assertEqual(terminal_text("ok\x1b[2J\x00"), "ok\\x1b[2J\\x00")


if __name__ == "__main__":
    unittest.main()
