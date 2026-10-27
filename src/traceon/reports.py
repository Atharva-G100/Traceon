"""Report rendering. All collected content is treated as untrusted text."""

from __future__ import annotations

import json
import re
from pathlib import Path


def terminal_text(value: object) -> str:
    """Keep printable text, replacing terminal controls with visible escapes."""
    return "".join(
        char if char.isprintable() or char in "\n\t" else f"\\x{ord(char):02x}"
        for char in str(value)
    )


def _label(value: object) -> str:
    text = terminal_text(value).replace("\n", " ").replace("\r", " ")
    return re.sub(r"([\\`*_{}\[\]<>#|])", r"\\\1", text)


def _fence(value: object, language: str = "text") -> str:
    text = terminal_text(value)
    width = max([2, *(len(run) for run in re.findall(r"`+", text))]) + 1
    fence = "`" * width
    return f"{fence}{language}\n{text}\n{fence}"


def to_markdown(report: dict) -> str:
    file = report["file"]
    analysis = report["analysis"]
    lines = [
        "# TRACEON report", "",
        f"- File: {_label(file['path'])}",
        f"- Size: {file['size']} bytes",
        f"- SHA-256: {_label(file['sha256'])}",
        f"- Detected format: {_label(file['detected_type'])}",
        f"- Mode: {_label(report['mode'])}; profile: {_label(report['profile'])}",
        f"- Status: {_label(report['status'])}",
        f"- Generated: {_label(report['generated_at'])}",
        f"- Native byte coverage: {analysis['bytes_scanned']} / {file['size']}",
        "", "## Findings", "",
    ]
    findings = report["findings"]
    if not findings:
        lines.append("No clues were reported by the checks that completed.")
    for finding in findings:
        lines.extend([
            f"### {_label(finding.get('severity', 'info'))}: {_label(finding['title'])}", "",
            _label(finding["detail"]), "",
        ])
        if "offset" in finding:
            lines.extend([f"Byte offset: {finding['offset']}", ""])
        if finding.get("evidence"):
            evidence = finding["evidence"]
            if not isinstance(evidence, str):
                evidence = json.dumps(evidence, indent=2, ensure_ascii=False)
            lines.extend(["Evidence:", "", _fence(evidence), ""])
    lines.extend(["", "## Tool selection", "", "| Tool | Selection | Reason |", "| --- | --- | --- |"])
    for entry in report["plan"]:
        lines.append(f"| {_label(entry['tool'])} | {_label(entry['status'])} | {_label(entry['reason'])} |")
    lines.extend(["", "## External results", ""])
    if not report["tools"]:
        lines.append("External commands were not launched.")
    for result in report["tools"]:
        lines.extend([f"### {_label(result['tool'])}: {_label(result['status'])}", "", _label(result.get("reason", "")), ""])
        if result.get("command"):
            lines.extend(["Command arguments:", "", _fence(json.dumps(result["command"], ensure_ascii=False), "json"), ""])
        for stream in ("stdout", "stderr"):
            if result.get(stream):
                lines.extend([stream + ":", "", _fence(result[stream]), ""])
    lines.extend(["", "## Next steps", ""])
    lines.extend(f"- {_label(step)}" for step in report["next_steps"])
    lines.extend(["", "## Limits", ""])
    lines.extend(f"- {_label(note)}" for note in report["limitations"])
    lines.extend(["", "## Native analysis data", "", _fence(json.dumps(analysis, indent=2, ensure_ascii=False), "json"), ""])
    return "\n".join(lines)


def write_reports(report: dict, directory: Path) -> tuple[Path, Path]:
    """Write both formats into a new report location, preserving existing files."""
    directory = directory.expanduser().resolve()
    destinations = (directory / "report.json", directory / "report.md")
    if any(path.exists() for path in destinations):
        raise ValueError("Report files already exist; choose a new --report directory.")
    if any(path == Path(report["file"]["path"]).resolve() for path in destinations):
        raise ValueError("Report destination would replace the input file.")
    directory.mkdir(parents=True, exist_ok=True)
    contents = (json.dumps(report, indent=2, ensure_ascii=False) + "\n", to_markdown(report))
    for path, content in zip(destinations, contents):
        with path.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
    return destinations
