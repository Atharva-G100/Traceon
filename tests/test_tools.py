"""Deterministic routing checks and real, harmless subprocess runner probes."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from traceon.stego import tools as tools_module
from traceon.stego.tools import build_plan, doctor, run_plan


def _available(name: str) -> str:
    return str(Path("/fixture/bin") / name)


def _ready(code: str, *arguments: str, tool: str = "fixture") -> dict:
    return {"tool": tool, "mode": "cli", "status": "ready", "reason": "Test harness.",
            "command": [sys.executable, "-c", code, *arguments]}


class ToolPlanTests(unittest.TestCase):
    @patch("traceon.stego.tools.shutil.which", side_effect=_available)
    def test_magic_type_overrides_misleading_extension_and_registry_is_complete(self, _which):
        plan = build_plan(Path("disguised.jpg"), "png")
        self.assertEqual([entry["tool"] for entry in plan], [
            "file", "xxd", "strings", "exiftool", "binwalk", "zsteg", "pngcheck",
            "jpeginfo", "steghide", "stegsnow", "stegsolve",
        ])
        entries = {entry["tool"]: entry for entry in plan}
        self.assertEqual(entries["zsteg"]["status"], "ready")
        self.assertEqual(entries["jpeginfo"]["status"], "not_applicable")
        self.assertEqual(entries["steghide"]["status"], "not_applicable")
        self.assertEqual(entries["stegsolve"]["status"], "manual")
        self.assertIsNone(entries["stegsolve"]["command"])
        self.assertEqual(entries["xxd"]["command"][1:3], ["-l", "256"])
        self.assertNotIn("-a", entries["zsteg"]["command"])
        for entry in plan:
            self.assertTrue(entry["reason"])
            if entry["command"]:
                self.assertEqual(entry["command"][-1], str(Path("disguised.jpg").resolve()))
        self.assertEqual(entries["exiftool"]["command"][1:-1], ["-json", "-a", "-u", "-G1"])
        self.assertEqual(len(entries["binwalk"]["command"]), 2)

    @patch("traceon.stego.tools.shutil.which", side_effect=_available)
    def test_full_and_text_routes_are_explicit(self, _which):
        png = {entry["tool"]: entry for entry in build_plan(Path("image"), "image/png", "full")}
        self.assertIn("-a", png["zsteg"]["command"])
        quick_text = {entry["tool"]: entry for entry in build_plan(Path("note"), "text")}
        self.assertIn("-S", quick_text["stegsnow"]["command"])
        full_text = {entry["tool"]: entry for entry in build_plan(Path("note"), "text", "full")}
        self.assertEqual(len(full_text["stegsnow"]["variants"]), 2)
        self.assertEqual(full_text["stegsnow"]["variants"][1]["command"][1], "-C")
        self.assertIn("No passwords", full_text["stegsnow"]["reason"])
        guessed = {entry["tool"]: entry for entry in build_plan(Path("note"), "unknown", analysis={"is_text": True})}
        self.assertEqual(guessed["stegsnow"]["status"], "ready")

    @patch("traceon.stego.tools.shutil.which", side_effect=_available)
    def test_steghide_supported_types_and_corrupt_best_effort(self, _which):
        for detected in ("jpeg", "bmp", "wav", "au"):
            entries = {entry["tool"]: entry for entry in build_plan(
                Path("carrier"), detected, analysis={"structure_valid": False})}
            self.assertEqual(entries["steghide"]["status"], "ready")
            self.assertIn("cannot prove", entries["steghide"]["reason"])
            self.assertIn("best-effort", entries["steghide"]["reason"])
        self.assertEqual(entries["zsteg"]["status"], "not_applicable")

    @patch("traceon.stego.tools.shutil.which", return_value=None)
    def test_missing_and_inapplicable_are_distinct(self, _which):
        entries = {entry["tool"]: entry for entry in build_plan(Path("archive"), "zip")}
        self.assertEqual(entries["file"]["status"], "missing")
        self.assertEqual(entries["zsteg"]["status"], "not_applicable")
        results = run_plan(list(entries.values()))
        self.assertTrue(all(result["status"] == "skipped" for result in results))
        self.assertTrue(all(not result["findings"] for result in results))

    @patch("traceon.stego.tools.shutil.which", side_effect=lambda name: "/usr/bin/binwalk3" if name == "binwalk3" else None)
    def test_binwalk3_only_is_discovered_and_planned(self, _which):
        diagnostic = {entry["tool"]: entry for entry in doctor()}
        self.assertTrue(diagnostic["binwalk"]["installed"])
        self.assertEqual(diagnostic["binwalk"]["path"], "/usr/bin/binwalk3")
        entries = {entry["tool"]: entry for entry in build_plan(Path("image"), "png")}
        self.assertEqual(entries["binwalk"]["status"], "ready")
        self.assertEqual(entries["binwalk"]["command"][0], "/usr/bin/binwalk3")

    @patch("traceon.stego.tools.shutil.which", side_effect=lambda name: "/usr/bin/binwalk" if name == "binwalk" else None)
    def test_legacy_binwalk_is_supported_without_extra_flags(self, _which):
        entries = {entry["tool"]: entry for entry in build_plan(Path("image"), "png")}
        self.assertEqual(entries["binwalk"]["command"], ["/usr/bin/binwalk", str(Path("image").resolve())])

    def test_rejects_unknown_profile(self):
        with self.assertRaises(ValueError):
            build_plan(Path("image"), "png", "unbounded")


class ToolRunnerTests(unittest.TestCase):
    def test_captures_both_streams_and_reports_nonzero_exit(self):
        entry = _ready("import sys; print('partial clue'); print('diagnostic', file=sys.stderr); sys.exit(7)")
        result = run_plan([entry])[0]
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["exit_code"], 7)
        self.assertIn("partial clue", result["stdout"])
        self.assertIn("diagnostic", result["stderr"])
        self.assertIn("not a clean result", result["reason"])

    def test_subprocess_output_is_bounded_while_running(self):
        entry = _ready("import os; chunk=b'x'*65536\nwhile True: os.write(1, chunk)")
        started = time.monotonic()
        result = run_plan([entry], timeout=3, max_output=1024)[0]
        self.assertEqual(result["status"], "output_limit")
        self.assertTrue(result["truncated"])
        self.assertLessEqual(len(result["stdout"]) + len(result["stderr"]), 1024)
        self.assertLess(time.monotonic() - started, 3)

    def test_output_budget_is_shared_between_streams(self):
        entry = _ready("import os; os.write(1,b'o'*4096); os.write(2,b'e'*4096)")
        result = run_plan([entry], max_output=5000)[0]
        self.assertEqual(result["status"], "output_limit")
        self.assertEqual(len(result["stdout"]) + len(result["stderr"]), 5000)

    def test_exact_budget_is_not_truncated(self):
        result = run_plan([_ready("import os; os.write(1, b'x'*1024)")], max_output=1024)[0]
        self.assertEqual(result["status"], "ok")
        self.assertFalse(result["truncated"])

    def test_timeout_stops_process_and_keeps_prefix(self):
        entry = _ready("import time; print('started', flush=True); time.sleep(10)")
        started = time.monotonic()
        result = run_plan([entry], timeout=0.35)[0]
        self.assertEqual(result["status"], "timeout")
        self.assertIn("started", result["stdout"])
        self.assertLess(time.monotonic() - started, 3)

    def test_keyboard_interrupt_cleans_up_active_subprocess(self):
        capture = tools_module._OutputCapture(1024)
        with patch.object(capture.exceeded, "is_set", side_effect=[False, KeyboardInterrupt]), \
                patch("traceon.stego.tools._stop", wraps=tools_module._stop) as stop:
            with self.assertRaises(KeyboardInterrupt):
                tools_module._execute([sys.executable, "-c", "import time; time.sleep(10)"], 5, capture)
        stop.assert_called()
        process = stop.call_args.args[0]
        self.assertIsNotNone(process.poll())
        self.assertTrue(process.stdout.closed)
        self.assertTrue(process.stderr.closed)

    def test_steghide_prompt_is_declined_without_interaction(self):
        result = run_plan([_ready("import sys; print(sys.stdin.readline().strip())", tool="steghide")])[0]
        self.assertEqual(result["stdout"].strip(), "n")
        self.assertEqual(result["status"], "ok")

    def test_shell_metacharacters_are_literal_arguments(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as temporary:
            sentinel = Path(temporary) / "not-created"
            argument = f"carrier ; echo injected > {sentinel} $(whoami) &"
            result = run_plan([_ready("import sys; print(sys.argv[1])", argument)])[0]
            self.assertEqual(result["status"], "ok")
            self.assertEqual(result["stdout"].strip(), argument)
            self.assertFalse(sentinel.exists())

    def test_missing_executable_is_an_error(self):
        entry = {"tool": "absent", "status": "ready", "reason": "Missing.",
                 "command": [str(Path(tempfile.gettempdir()) / "traceon-not-an-executable-9283")]}
        result = run_plan([entry])[0]
        self.assertEqual(result["status"], "error")
        self.assertIsNone(result["exit_code"])

    def test_limits_and_commands_are_validated(self):
        for timeout in (0, -1, float("inf"), float("nan"), True, "1"):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                run_plan([], timeout=timeout)
        for max_output in (0, -1, True, 1.5, "1"):
            with self.subTest(max_output=max_output), self.assertRaises(ValueError):
                run_plan([], max_output=max_output)
        for command in ("echo hi", [], [""], [sys.executable, "nul\x00"]):
            with self.subTest(command=command), self.assertRaises(ValueError):
                run_plan([{"tool": "fixture", "status": "ready", "command": command}])

    def test_manual_entries_are_not_spawned(self):
        with patch("traceon.stego.tools.subprocess.Popen") as popen:
            result = run_plan([{"tool": "stegsolve", "status": "manual", "reason": "GUI", "command": None}])[0]
        self.assertEqual(result["status"], "manual")
        popen.assert_not_called()

    def test_decode_variants_share_budget_and_expose_individual_statuses(self):
        entry = _ready("print('unused')", tool="stegsnow")
        entry["variants"] = [
            {"label": "uncompressed", "command": [sys.executable, "-c", "print('clue')"]},
            {"label": "compressed (-C)", "command": [sys.executable, "-c", "print('different clue')"]},
        ]
        result = run_plan([entry], max_output=512)[0]
        self.assertEqual(result["status"], "ok")
        self.assertEqual(len(result["variants"]), 2)
        self.assertIn("[uncompressed]", result["stdout"])
        self.assertIn("[compressed (-C)]", result["stdout"])
        self.assertEqual(result["findings"][0]["id"], "stegsnow.decode_candidate")
        small = run_plan([entry], max_output=20)[0]
        self.assertEqual(small["status"], "output_limit")
        self.assertLessEqual(len(small["stdout"]) + len(small["stderr"]), 20)

    @unittest.skipUnless(os.name == "posix", "POSIX process group cleanup")
    def test_timeout_kills_descendants_in_process_group(self):
        code = (
            "import subprocess,sys,time; "
            "child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(10)']); "
            "print(child.pid,flush=True); time.sleep(10)"
        )
        result = run_plan([_ready(code)], timeout=0.5)[0]
        self.assertEqual(result["status"], "timeout")
        child_pid = int(result["stdout"].strip())
        # A killed child can remain briefly as a zombie until its reaper runs.
        proc_status = Path(f"/proc/{child_pid}/status")
        if proc_status.exists():
            self.assertIn("Z", proc_status.read_text().split("State:", 1)[1].splitlines()[0])
        else:
            with self.assertRaises(ProcessLookupError):
                os.kill(child_pid, 0)


class ToolParserTests(unittest.TestCase):
    def test_exiftool_text_metadata_and_parse_error(self):
        metadata = [{"SourceFile": "carrier", "EXIF:UserComment": "ctf clue", "EXIF:Make": "camera"}]
        result = run_plan([_ready(f"print({json.dumps(json.dumps(metadata))})", tool="exiftool")])[0]
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["findings"][0]["evidence"], {"EXIF:UserComment": "ctf clue"})
        malformed = run_plan([_ready("print('not JSON')", tool="exiftool")])[0]
        self.assertEqual(malformed["status"], "error")
        self.assertEqual(malformed["findings"][0]["id"], "exiftool.parse_error")

    def test_exiftool_embedded_error_does_not_report_success(self):
        output = json.dumps([{"ExifTool:Error": "invalid format"}])
        result = run_plan([_ready(f"print({output!r})", tool="exiftool")])[0]
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["findings"][0]["severity"], "warning")

    def test_extremely_nested_exiftool_json_is_an_error_with_raw_output(self):
        result = run_plan([_ready("print('['*5000 + '0' + ']'*5000)", tool="exiftool")])[0]
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["findings"][0]["id"], "exiftool.parse_error")
        self.assertEqual(result["stdout"].strip(), "["*5000 + "0" + "]"*5000)
        self.assertFalse(result["truncated"])

    def test_zsteg_matches_are_labeled_as_candidates(self):
        output = 'b1,rgb,lsb,xy .. text: "hello"\nb2,rgb,lsb,xy .. file: gzip compressed data\n'
        result = run_plan([_ready(f"print({output!r})", tool="zsteg")])[0]
        self.assertEqual(len(result["findings"]), 2)
        self.assertTrue(all("Candidate" in item["title"] for item in result["findings"]))
        self.assertTrue(all("false positives" in item["detail"] for item in result["findings"]))

    def test_binwalk_only_reports_nonzero_archive_offsets(self):
        output = (
            "DECIMAL HEXADECIMAL DESCRIPTION\n"
            "0 0x0 gzip compressed data\n"
            "50 0x32 Zlib compressed data\n"
            "900 0x384 Zip archive data, at least v2.0\n"
        )
        result = run_plan([_ready(f"print({output!r})", tool="binwalk")])[0]
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["offset"], 900)
        self.assertIn("Candidate", result["findings"][0]["title"])

    def test_colored_binwalk_column_output_is_parsed_without_changing_raw_output(self):
        output = "\x1b[32m1024\x1b[0m    0x400    \x1b[33m7-zip archive data\x1b[0m"
        result = run_plan([_ready(f"print({output!r})", tool="binwalk")])[0]
        self.assertIn("\x1b[32m", result["stdout"])
        self.assertEqual(result["findings"][0]["offset"], 1024)
        self.assertEqual(result["findings"][0]["evidence"], "7-zip archive data")

    def test_oversized_binwalk_offset_is_an_error_with_raw_output(self):
        result = run_plan([_ready("print('9'*5000 + ' 0x1 Zip archive data')", tool="binwalk")])[0]
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["findings"][0]["id"], "binwalk.parse_error")
        self.assertIn("64-bit", result["findings"][0]["detail"])
        self.assertEqual(result["stdout"].strip(), "9"*5000 + " 0x1 Zip archive data")

    def test_inconsistent_binwalk_offsets_report_partial_evidence(self):
        output = "900 0x384 Zip archive data\n1024 0x500 Zip archive data\n"
        result = run_plan([_ready(f"print({output!r})", tool="binwalk")])[0]
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["findings"][0]["offset"], 900)
        self.assertEqual(result["findings"][1]["id"], "binwalk.parse_error")
        self.assertIn("disagree", result["findings"][1]["detail"])
        self.assertIn("partial", result["reason"])


if __name__ == "__main__":
    unittest.main()
