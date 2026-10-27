"""Explainable, read-only adapters for optional CTF steganography tools.

Every plan includes the complete registry, including unavailable or inapplicable
tools. Commands use argument lists and absolute paths, never a shell. External
tool output is evidence to review, not a claim that a file is clean or a payload
has been recovered.
"""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import threading
import time
from typing import Any


_REGISTRY = (
    ("file", "cli", "Identify the file using magic signatures."),
    ("xxd", "cli", "Read a bounded 256-byte header hex dump."),
    ("strings", "cli", "List printable strings as clues to inspect."),
    ("exiftool", "cli", "Read metadata, including duplicate and unknown tags."),
    ("binwalk", "cli", "Scan signatures without extracting or executing content."),
    ("zsteg", "cli", "Inspect PNG/BMP bit streams for candidate hidden content."),
    ("pngcheck", "cli", "Check PNG structure and chunks."),
    ("jpeginfo", "cli", "Check JPEG structure."),
    ("steghide", "cli", "Read carrier information without password guessing."),
    ("stegsnow", "cli", "Inspect whitespace steganography in plausible text."),
    ("stegsolve", "manual", "Use the Java StegSolve GUI for visual inspection."),
)

_ARCHIVE_SIGNATURE = re.compile(
    r"\b(?:zip archive|gzip compressed|7-zip archive|rar archive|tar archive|"
    r"bzip2 compressed|xz compressed)\b", re.IGNORECASE
)


def _executable(tool: str) -> str | None:
    # Kali packages the current Rust implementation as binwalk3. The older
    # executable name is retained as a fallback on other distributions.
    if tool == "binwalk":
        return shutil.which("binwalk3") or shutil.which("binwalk")
    return shutil.which(tool)


def _positive_number(value: float, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (float, int)):
        raise ValueError(f"{name} must be a finite positive number")
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be a finite positive number")
    return float(value)


def _positive_integer(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


def _format_name(detected_type: str) -> str:
    """Accept detector keys and common MIME descriptions, never extensions."""
    value = str(detected_type).strip().lower()
    aliases = {
        "image/png": "png", "image/jpeg": "jpeg", "jpg": "jpeg",
        "image/bmp": "bmp", "image/x-ms-bmp": "bmp", "image/gif": "gif",
        "audio/wav": "wav", "audio/x-wav": "wav", "audio/wave": "wav",
        "audio/basic": "au", "text/plain": "text",
    }
    if value in aliases:
        return aliases[value]
    for prefix, name in (("png image", "png"), ("jpeg image", "jpeg"),
                         ("pc bitmap", "bmp"), ("gif image", "gif")):
        if value.startswith(prefix):
            return name
    return value


def doctor() -> list[dict[str, Any]]:
    """Return deterministic optional-tool availability without executing tools."""
    result = []
    for tool, mode, purpose in _REGISTRY:
        executable = _executable(tool)
        if mode == "manual":
            reason = (
                "StegSolve is a separate Java GUI and is never launched by scans. "
                "Native bit-plane visualizations are planned for v2."
            )
            status = "manual"
        else:
            status = "ready" if executable else "missing"
            reason = purpose if executable else f"{tool} was not found on PATH. {purpose}"
        result.append({
            "tool": tool, "mode": mode, "status": status,
            "installed": executable is not None, "path": executable,
            "reason": reason,
        })
    return result


def build_plan(
    path: Path, detected_type: str, profile: str = "quick", *,
    analysis: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Plan format-appropriate, read-only commands with explicit skip reasons."""
    if profile not in {"quick", "full"}:
        raise ValueError("profile must be 'quick' or 'full'")
    filename = str(Path(path).expanduser().resolve())
    detected = _format_name(detected_type)
    details = analysis or {}
    text_like = detected == "text" or details.get("is_text") is True or details.get("text_like") is True
    corrupt = details.get("structure_valid") is False
    commands: dict[str, list[str]] = {
        "file": ["file", "--", filename],
        "xxd": ["xxd", "-l", "256", filename],
        "strings": ["strings", "-a", "-n", "6", "--", filename],
        "exiftool": ["exiftool", "-json", "-a", "-u", "-G1", filename],
        "binwalk": ["binwalk", filename],
        "zsteg": ["zsteg", *(["-a"] if profile == "full" else []), filename],
        "pngcheck": ["pngcheck", "-v", filename],
        "jpeginfo": ["jpeginfo", "-c", filename],
        "steghide": ["steghide", "info", filename],
        "stegsnow": ["stegsnow", *(["-S"] if profile == "quick" else []), filename],
    }
    requirements = {
        "zsteg": ({"png", "bmp"}, "zsteg supports confirmed PNG or BMP carriers."),
        "pngcheck": ({"png"}, "pngcheck requires a confirmed PNG file."),
        "jpeginfo": ({"jpeg"}, "jpeginfo requires a confirmed JPEG file."),
        "steghide": ({"jpeg", "bmp", "wav", "au"}, "steghide supports JPEG, BMP, WAV and AU carriers."),
        "stegsolve": ({"png", "jpeg", "bmp", "gif"}, "StegSolve visual inspection requires a confirmed raster image."),
    }
    plan = []
    for tool, mode, purpose in _REGISTRY:
        entry: dict[str, Any] = {
            "tool": tool, "mode": mode, "status": "ready", "reason": purpose,
            "command": None,
        }
        if tool in requirements and detected not in requirements[tool][0]:
            entry.update(status="not_applicable", reason=f"{requirements[tool][1]} Detected type: {detected}.")
        elif tool == "stegsnow" and not text_like:
            entry.update(status="not_applicable", reason=f"Whitespace steganography needs plausible text; detected type: {detected}.")
        elif mode == "manual":
            entry.update(status="manual", reason=(
                "Open this image in the separate Java StegSolve GUI to inspect channels and bit planes. "
                "The scan does not launch GUIs. Native bit-plane visualizations are planned for v2."
            ))
        else:
            executable = _executable(tool)
            if executable is None:
                entry.update(status="missing", reason=f"{tool} was not found on PATH. {purpose}")
            else:
                entry["command"] = [executable, *commands[tool][1:]]
                if tool == "zsteg":
                    entry["reason"] += (
                        " Full profile requests all zsteg methods (-a)." if profile == "full"
                        else " Quick profile uses zsteg's default checks."
                    )
                elif tool == "steghide":
                    entry["reason"] += (
                        " The embedded-data prompt is declined via stdin. "
                        "Carrier info cannot prove that no password-protected payload exists."
                    )
                elif tool == "stegsnow":
                    if profile == "quick":
                        entry["reason"] += " Quick profile reports whitespace capacity (-S), not recovered content."
                    else:
                        entry["reason"] += (
                            " Full profile tries read-only decode without and with compression (-C). "
                            "No passwords are guessed; output is only a best-effort clue."
                        )
                        entry["variants"] = [
                            {"label": "uncompressed", "command": [executable, filename]},
                            {"label": "compressed (-C)", "command": [executable, "-C", filename]},
                        ]
        if corrupt and entry["status"] in {"ready", "manual"}:
            entry["reason"] += " Native analysis found structural problems; this is a best-effort check."
        plan.append(entry)
    return plan


class _OutputCapture:
    """Share one byte budget across both streams, including decode variants."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.stdout = bytearray()
        self.stderr = bytearray()
        self.lock = threading.Lock()
        self.exceeded = threading.Event()

    def add(self, stream: str, chunk: bytes) -> None:
        with self.lock:
            remaining = self.limit - len(self.stdout) - len(self.stderr)
            getattr(self, stream).extend(chunk[:remaining])
            if len(chunk) > remaining:
                self.exceeded.set()


def _drain(pipe: Any, stream: str, capture: _OutputCapture) -> None:
    try:
        while True:
            chunk = os.read(pipe.fileno(), 4096)
            if not chunk:
                break
            capture.add(stream, chunk)
    except (OSError, ValueError):
        # Cleanup can close pipes after the process is terminated.
        pass


def _signal_group(process: subprocess.Popen[bytes], sig: int) -> None:
    if os.name == "posix":
        try:
            os.killpg(process.pid, sig)
        except ProcessLookupError:
            pass
    elif process.poll() is None:
        try:
            process.kill()
        except OSError:
            pass


def _stop(process: subprocess.Popen[bytes]) -> None:
    _signal_group(process, signal.SIGTERM)
    try:
        process.wait(timeout=0.25)
    except subprocess.TimeoutExpired:
        pass
    # Always kill the POSIX group: a child may outlive an exited group leader.
    _signal_group(process, getattr(signal, "SIGKILL", signal.SIGTERM))
    try:
        process.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        pass


def _execute(
    command: list[str], timeout: float, capture: _OutputCapture, *,
    decline_prompt: bool = False,
) -> dict[str, Any]:
    started = time.monotonic()
    if capture.exceeded.is_set():
        return {"status": "output_limit", "exit_code": None, "duration_seconds": 0.0,
                "reason": "The shared output limit was reached before this variant ran."}
    try:
        process = subprocess.Popen(
            command, shell=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            stdin=subprocess.PIPE if decline_prompt else subprocess.DEVNULL,
            start_new_session=os.name == "posix",
        )
    except (OSError, ValueError) as error:
        return {"status": "error", "exit_code": None,
                "duration_seconds": round(time.monotonic() - started, 4),
                "reason": f"Could not start the command: {error}"}

    assert process.stdout is not None and process.stderr is not None
    readers = [
        threading.Thread(target=_drain, args=(process.stdout, "stdout", capture), daemon=True),
        threading.Thread(target=_drain, args=(process.stderr, "stderr", capture), daemon=True),
    ]
    status = "ok"
    try:
        for reader in readers:
            reader.start()
        if decline_prompt and process.stdin is not None:
            try:
                process.stdin.write(b"n\n")
                process.stdin.flush()
            except (OSError, BrokenPipeError):
                pass
            finally:
                process.stdin.close()

        deadline = started + timeout
        while process.poll() is None:
            if capture.exceeded.is_set():
                status = "output_limit"
                break
            if time.monotonic() >= deadline:
                status = "timeout"
                break
            time.sleep(min(0.01, max(0, deadline - time.monotonic())))
        if status != "ok":
            _stop(process)
        for reader in readers:
            reader.join(timeout=0.25)
    finally:
        # This also runs when Ctrl-C interrupts polling, stdin, or a join.
        # Re-raising KeyboardInterrupt lets the CLI report exit code 130.
        if process.poll() is None or any(reader.is_alive() for reader in readers):
            _stop(process)
        for reader in readers:
            if reader.ident is not None:
                reader.join(timeout=0.5)
        process.stdout.close()
        process.stderr.close()
        if process.stdin is not None and not process.stdin.closed:
            process.stdin.close()
    if capture.exceeded.is_set() and status != "timeout":
        status = "output_limit"
    elif status == "ok" and process.returncode != 0:
        status = "error"
    reasons = {
        "ok": "Command completed; its output remains evidence to review.",
        "error": f"Command exited with code {process.returncode}; this is not a clean result.",
        "timeout": f"Command exceeded the {timeout:g}-second timeout and was stopped.",
        "output_limit": f"Command exceeded the combined {capture.limit}-byte output limit and was stopped; retained output is a prefix.",
    }
    return {
        "status": status, "reason": reasons[status], "exit_code": process.returncode,
        "duration_seconds": round(time.monotonic() - started, 4),
    }


def _finding(identifier: str, tool: str, title: str, detail: str, **extra: Any) -> dict[str, Any]:
    return {"id": identifier, "severity": "info", "tool": tool,
            "title": title, "detail": detail, **extra}


def _parse_findings(tool: str, stdout: str) -> list[dict[str, Any]]:
    findings = []
    if tool == "exiftool":
        try:
            metadata = json.loads(stdout)
            if not isinstance(metadata, list) or not all(isinstance(item, dict) for item in metadata):
                raise ValueError("expected an array of metadata objects")
        except (ValueError, RecursionError) as error:
            return [{"id": "exiftool.parse_error", "severity": "warning", "tool": tool,
                     "title": "Metadata output could not be parsed", "detail": str(error)}]
        text_tags = {}
        for record in metadata:
            for key, value in record.items():
                tag = key.rsplit(":", 1)[-1].lower()
                if tag in {"error", "warning"}:
                    findings.append({"id": f"exiftool.{tag}", "severity": "warning", "tool": tool,
                                     "title": f"ExifTool reported a {tag}", "detail": str(value)[:2048]})
                elif any(word in tag for word in ("comment", "description", "title", "subject", "author", "artist", "documentname", "imagehistory")):
                    text_tags[key] = str(value)[:2048]
        if text_tags:
            findings.append(_finding(
                "exiftool.text_metadata", tool, "Text metadata fields found",
                "Review these values for challenge clues. Ordinary metadata alone does not establish hidden content.",
                evidence=text_tags,
            ))
    elif tool == "zsteg":
        # Optional tools sometimes keep color escapes when stdout is piped.
        plain = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", stdout)
        for line in plain.splitlines():
            if re.search(r"\b(?:text|file):", line):
                is_text = re.search(r"\btext:", line) is not None
                findings.append(_finding(
                    f"zsteg.candidate.{len(findings) + 1}", tool,
                    "Candidate hidden text" if is_text else "Candidate embedded file signature",
                    "zsteg reported a possible bit-stream match. Validate its content and encoding; matches can be false positives.",
                    evidence=line[:2048],
                ))
                if len(findings) >= 30:
                    break
    elif tool == "binwalk":
        plain = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", stdout)
        for line in plain.splitlines():
            match = re.match(r"\s*(\d+)\s+(0x[0-9a-fA-F]+)\s+(.+)", line)
            if not match or not _ARCHIVE_SIGNATURE.search(match.group(3)):
                continue
            try:
                # Bounded offsets avoid Python's giant-integer conversion limit
                # and reject unusable rows before they enter a report.
                if len(match.group(1)) > 20 or len(match.group(2)[2:]) > 16:
                    raise ValueError("offset exceeds a 64-bit decimal/hex representation")
                offset = int(match.group(1))
                hex_offset = int(match.group(2), 16)
                if offset > (1 << 64) - 1:
                    raise ValueError("offset exceeds the unsigned 64-bit range")
                if offset != hex_offset:
                    raise ValueError("decimal and hexadecimal offsets disagree")
            except ValueError as error:
                findings.append({
                    "id": "binwalk.parse_error", "severity": "warning", "tool": tool,
                    "title": "Archive signature offset could not be parsed",
                    "detail": f"This signature row is unusable: {error}. Raw output is retained.",
                    "evidence": line[:2048],
                })
            else:
                if offset == 0:
                    continue
                findings.append(_finding(
                    f"binwalk.archive.{len(findings) + 1}", tool, "Candidate embedded archive signature",
                    "An archive signature appears after the file header. Validate the offset and structure before treating it as a payload.",
                    offset=offset, evidence=match.group(3)[:2048],
                ))
            if len(findings) >= 30:
                break
    return findings


def _validated_command(command: Any) -> list[str]:
    if not isinstance(command, list) or not command or not all(isinstance(arg, str) and "\x00" not in arg for arg in command):
        raise ValueError("a ready tool command must be a nonempty list of strings without NUL bytes")
    if not command[0]:
        raise ValueError("a ready tool command needs an executable")
    return command


def run_plan(
    plan: list[dict[str, Any]], timeout: float = 30, max_output: int = 128 * 1024,
) -> list[dict[str, Any]]:
    """Run ready commands with per-command time and combined-output limits.

    Full stegsnow variants share one output budget and expose their individual
    statuses. POSIX sessions allow timeout/overflow cleanup of descendants. On
    Windows the direct child is terminated; scans are primarily for Linux/WSL.
    """
    timeout = _positive_number(timeout, "timeout")
    max_output = _positive_integer(max_output, "max_output")
    results = []
    for entry in plan:
        tool = entry["tool"]
        result: dict[str, Any] = {
            "tool": tool, "status": "skipped", "reason": entry.get("reason", ""),
            "command": entry.get("command"), "exit_code": None, "stdout": "", "stderr": "",
            "duration_seconds": 0.0, "truncated": False, "findings": [],
        }
        if entry.get("status") != "ready":
            result["status"] = "manual" if entry.get("status") == "manual" else "skipped"
            result["plan_status"] = entry.get("status", "unknown")
            results.append(result)
            continue
        capture = _OutputCapture(max_output)
        variants = entry.get("variants")
        if variants:
            outcomes = []
            has_decode_output = False
            for variant in variants:
                command = _validated_command(variant["command"])
                capture.add("stdout", f"[{variant['label']}]\n".encode())
                previous_size = len(capture.stdout)
                outcome = _execute(command, timeout, capture)
                has_decode_output |= len(capture.stdout) > previous_size
                outcomes.append({"label": variant["label"], "command": command, **outcome})
                if capture.exceeded.is_set():
                    break
            # A failed variant prevents a falsely successful overall result.
            status = next((name for name in ("output_limit", "timeout", "error")
                           if any(outcome["status"] == name for outcome in outcomes)), "ok")
            result.update(
                status=status, variants=outcomes,
                duration_seconds=round(sum(outcome["duration_seconds"] for outcome in outcomes), 4),
                exit_code=outcomes[-1]["exit_code"],
                reason=entry["reason"] + " " + next(
                    (outcome["reason"] for outcome in outcomes if outcome["status"] == status),
                    "Read-only decode variants completed.",
                ),
            )
            if has_decode_output and status == "ok":
                result["findings"].append(_finding(
                    "stegsnow.decode_candidate", tool, "Best-effort whitespace decode output",
                    "Read-only decode variants produced output. Validate it manually; this is a clue, and unsuccessful decoding cannot rule out password-protected data.",
                ))
        else:
            command = _validated_command(entry["command"])
            outcome = _execute(command, timeout, capture, decline_prompt=tool == "steghide")
            result.update(outcome)
            result["reason"] = entry["reason"] + " " + outcome["reason"]
        result["stdout"] = capture.stdout.decode("utf-8", errors="replace")
        result["stderr"] = capture.stderr.decode("utf-8", errors="replace")
        result["truncated"] = capture.exceeded.is_set()
        if result["status"] == "ok":
            parsed = _parse_findings(tool, result["stdout"])
            result["findings"].extend(parsed)
            if any(finding["id"] in {"exiftool.parse_error", "exiftool.error", "binwalk.parse_error"} for finding in parsed):
                result["status"] = "error"
                result["reason"] += " Output parsing or metadata reported an error; raw output is retained and findings may be partial."
        results.append(result)
    return results
