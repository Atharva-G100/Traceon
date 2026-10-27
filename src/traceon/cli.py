"""Small portable CLI; optional forensic binaries are detected at runtime."""

from __future__ import annotations

import argparse
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .banner import print_banner, render_banner
from .reports import terminal_text, write_reports
from .stego.native import analyze_file
from .stego.tools import build_plan, doctor, run_plan


def _positive_integer(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def _positive_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be a finite positive number")
    return number


def parser(*, show_banner: bool = True) -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="traceon",
        description="Security Investigation Toolkit: format-aware file and steganography analysis.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=render_banner(__version__, unicode=False) if show_banner else None,
    )
    root.add_argument("--version", action="version", version=f"traceon {__version__}")
    root.add_argument("--no-banner", action="store_true", help="Hide the terminal banner.")
    commands = root.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("stego", help="Inspect a file and automatically select applicable tools.")
    scan.add_argument("--no-banner", action="store_true", default=argparse.SUPPRESS, help="Hide the terminal banner.")
    scan.add_argument("file", type=Path, help="Input file; its contents determine routing.")
    scan.add_argument("--profile", choices=("quick", "full"), default="quick", help="full adds broader zsteg and text decoding checks.")
    mode = scan.add_mutually_exclusive_group()
    mode.add_argument("--plan", action="store_true", help="Perform native inspection and show selection without launching external tools.")
    mode.add_argument("--native-only", action="store_true", help="Run built-in checks only, preserving the external tool plan.")
    scan.add_argument("--report", type=Path, metavar="DIRECTORY", help="Save report.json and report.md; existing reports are preserved.")
    scan.add_argument("--json", action="store_true", help="Print the entire report as JSON.")
    scan.add_argument("--timeout", type=_positive_float, default=30.0, metavar="SECONDS", help="Time limit per external command (default: 30).")
    scan.add_argument("--max-scan-mib", type=_positive_integer, default=32, help="Native byte-analysis limit; hashing still covers the whole file.")
    scan.add_argument("--max-output-kib", type=_positive_integer, default=128, help="Captured output limit per external command.")
    scan.add_argument("--strict", action="store_true", help="Return exit code 1 for missing applicable tools or incomplete external checks.")
    check = commands.add_parser("doctor", help="Show optional tool availability.")
    check.add_argument("--no-banner", action="store_true", default=argparse.SUPPRESS, help="Hide the terminal banner.")
    check.add_argument("--json", action="store_true", help="Print structured availability data.")
    return root


def _report(native: dict, plan: list[dict], tools: list[dict], args: argparse.Namespace) -> dict:
    findings = list(native["findings"])
    for result in tools:
        findings.extend(result.get("findings", []))
    limitations = [
        "Heuristic clues and candidate flag strings need verification; no finding does not establish that a file has no hidden data.",
        "A supported format does not reveal the embedding algorithm; password-protected data may require a supplied password.",
        "Original files are inspected without modification. Archive extraction, password guessing and GUI automation are outside this version.",
    ]
    if not native["analysis"]["scan_complete"]:
        limitations.append("Native byte analysis was limited to the beginning of the file; SHA-256 still covers the complete file.")
    missing = [entry["tool"] for entry in plan if entry["status"] == "missing"]
    if missing:
        limitations.append("Applicable external tools unavailable: " + ", ".join(missing) + ".")
    incomplete = [result for result in tools if result["status"] in {"error", "timeout", "output_limit"}]
    if incomplete:
        limitations.append("External checks failed or reached a limit: " + ", ".join(result["tool"] for result in incomplete) + ".")
    steps = list(native.get("next_steps", []))
    if any(finding.get("tool") == "zsteg" for finding in findings):
        steps.append("Review the reported zsteg channel/bit-order evidence and verify promising streams independently.")
    if any(finding.get("id", "").startswith("binwalk.archive") for finding in findings):
        steps.append("Validate the reported archive offsets and directory structure before extracting candidate payloads.")
    if any(finding.get("id") == "exiftool.text_metadata" for finding in findings):
        steps.append("Inspect the reported text metadata values for challenge hints or encoding clues.")
    if missing:
        steps.append("Use traceon doctor and the installation guide to enable missing applicable tools.")
    if native["file"]["detected_type"] in {"png", "bmp", "jpeg", "gif"}:
        steps.append("Inspect colour channels and bit planes manually with StegSolve if initial checks leave the challenge unresolved.")
    if not steps:
        steps.append("Review strings, metadata and the challenge description; use the full profile for broader compatible checks.")
    mode = "plan" if args.plan else "native-only" if args.native_only else "scan"
    return {
        "schema_version": 1,
        "program": {"name": "traceon", "version": __version__},
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "profile": args.profile,
        "status": "planned" if args.plan else "native-only" if args.native_only else "partial" if missing or incomplete else "complete",
        "file": native["file"],
        "analysis": native["analysis"],
        "plan": plan,
        "tools": tools,
        "findings": findings,
        "next_steps": list(dict.fromkeys(steps)),
        "limitations": limitations,
    }


def _print_report(report: dict) -> None:
    file = report["file"]
    print(f"File: {terminal_text(file['path'])}")
    print(f"Detected: {file['detected_type']} | {file['size']} bytes | {report['status']}")
    print(f"SHA-256: {file['sha256']}")
    print(f"Native coverage: {report['analysis']['bytes_scanned']} / {file['size']} bytes")
    print("\nHeader preview (first 64 bytes):")
    for line in report["analysis"]["hex_preview"].splitlines()[:4]:
        print("  " + terminal_text(line))
    print("\nTool selection:")
    for entry in report["plan"]:
        print(f"  {entry['tool']:12} [{entry['status']}] {terminal_text(entry['reason'])}")
    if report["tools"]:
        print("\nExternal results:")
        for result in report["tools"]:
            print(f"  {result['tool']:12} [{result['status']}] {terminal_text(result.get('reason', ''))}")
            for stream in ("stdout", "stderr"):
                content = result.get(stream, "")
                if content:
                    preview = "\n".join(content.splitlines()[:8])
                    if len(preview) > 1200:
                        preview = preview[:1200] + "\n[preview shortened]"
                    print("    " + terminal_text(preview).replace("\n", "\n    "))
    print("\nFindings:")
    if not report["findings"]:
        print("  No clues reported by the checks that completed.")
    for finding in report["findings"]:
        offset = f" at byte {finding['offset']}" if "offset" in finding else ""
        print(f"  [{finding['severity']}] {terminal_text(finding['title'])}{offset}")
        print("    " + terminal_text(finding["detail"]))
        if finding.get("evidence"):
            evidence = finding["evidence"]
            if not isinstance(evidence, str):
                evidence = json.dumps(evidence, ensure_ascii=False)
            print("    Evidence: " + terminal_text(evidence[:600]).replace("\n", "\n    "))
    if report["analysis"].get("flag_candidates"):
        print("\nPossible flag strings (verify against the challenge):")
        for candidate in report["analysis"]["flag_candidates"]:
            print(f"  Byte {candidate['offset']}: {terminal_text(candidate['text'])}")
    print("\nNext steps:")
    for step in report["next_steps"]:
        print("  - " + terminal_text(step))
    print("\nLimits:")
    for note in report["limitations"]:
        print("  - " + terminal_text(note))


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    args = parser(show_banner="--no-banner" not in arguments).parse_args(arguments)
    try:
        if args.command == "doctor":
            entries = doctor()
            if args.json:
                print(json.dumps(entries, indent=2, ensure_ascii=False))
            else:
                if not args.no_banner:
                    print_banner(__version__)
                print("Optional forensic tools:")
                for entry in entries:
                    status = entry.get("status", "installed" if entry.get("available") else "missing")
                    location = entry.get("path") or entry.get("reason") or "Not found on PATH"
                    print(f"  {entry['tool']:12} [{status}] {terminal_text(location)}")
                print("\nThe built-in Python checks work without these tools. See docs/INSTALL.md for WSL/Kali setup.")
            return 0
        native = analyze_file(args.file, max_bytes=args.max_scan_mib * 1024 * 1024)
        routing = {**native["analysis"], "structure_valid": native["file"].get("structure_valid")}
        plan = build_plan(Path(native["file"]["path"]), native["file"]["detected_type"], args.profile, analysis=routing)
        tools = [] if args.plan or args.native_only else run_plan(plan, timeout=args.timeout, max_output=args.max_output_kib * 1024)
        report = _report(native, plan, tools, args)
        destinations = write_reports(report, args.report) if args.report else None
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            if not args.no_banner:
                print_banner(__version__)
            _print_report(report)
        if destinations:
            print("Reports: " + ", ".join(terminal_text(path) for path in destinations), file=sys.stderr)
        if args.strict and not (args.plan or args.native_only) and report["status"] == "partial":
            return 1
        return 0
    except (OSError, ValueError) as error:
        print("traceon: " + terminal_text(error), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("traceon: interrupted", file=sys.stderr)
        return 130
