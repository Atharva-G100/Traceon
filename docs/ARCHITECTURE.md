# TRACEON architecture

TRACEON is a Security Investigation Toolkit. The current implementation is its
first file-analysis and steganography module; broader investigation modules are
future work. CTF fixtures exercise this workflow without defining the scope of
the overall toolkit.

```text
input file
  -> streaming hash and bounded native inspection
  -> detected format, structure status and observed clues
  -> tool registry / format-aware plan
  -> bounded external command execution
  -> native + external evidence / next steps
  -> terminal, JSON and Markdown reports
```

## Responsibilities

- `src/traceon/stego/native.py`: bytes, signatures, format boundaries and native findings.
- `src/traceon/stego/tools.py`: registry, applicability rules, availability, subprocesses and
  tool-specific evidence parsing.
- `src/traceon/cli.py`: user options, orchestration and report status.
- `src/traceon/reports.py`: export and safe rendering of untrusted collected text.

Format identification is based on content. A familiar header with corrupt
structure remains a best-effort candidate, and the report preserves the parser
warning. An appended ZIP is assessed separately from its outer image.
The external-tool plan is built once per scan. Results can contribute evidence
and next-step suggestions; they do not trigger recursive tool selection.

## Tool adapter contract

A plan entry describes `tool`, `mode`, `status`, `reason`, and the exact `command`
argument list. Selection statuses include ready, missing, not_applicable, manual
and deferred. The plan includes skipped tools to make routing explainable.

Results retain the command, status, captured stdout/stderr, exit code, elapsed
time, truncation state and parsed findings. Status distinguishes successful
execution from skipped, manual, failed, timed-out and output-limited checks.
Stegsnow's full-profile variants are labelled separately.

To add a tool, declare its supported types and command builder in the registry,
add applicability rules and an optional output parser, and test a positive and
negative route plus failure behaviour. Registry commands are read-only in this
release. A GUI tool belongs in a manual step unless it has a supported CLI API.

## Findings and report semantics

Each finding records an ID, severity, title and detail, with an optional byte
offset or originating tool. Suspicious strings, metadata and signatures are
candidate clues. Structural observations such as a PNG's trailing byte count
are reported as observations rather than proof of a particular stego algorithm.

Reports use `schema_version: 1`, a UTC generation timestamp, input identity,
coverage, routing, results, findings, next steps and limitations. All report
paths are local. JSON on stdout stays machine-readable; output paths go to stderr.

Exit codes:

- `0`: native inspection/reporting completed, including plan/native-only modes.
  Optional external failures are recorded; a regular scan may be partial.
- `1`: `--strict` scan had missing applicable tools or incomplete external checks.
- `2`: invalid input, options or report destination.
- `130`: user interruption.

`doctor` is informational and returns zero when optional tools are missing. It
checks executable locations on PATH, without probing versions or compatibility.

Human-readable CLI output uses the TRACEON banner, with `--no-banner` and
`NO_COLOR` controls. JSON and version output contain no banner. Artwork has a
Unicode-capable terminal variant and an ASCII fallback.

## Resource bounds and current limits

The complete input is hashed in chunks; format and byte analysis use the bounded
prefix. External checks have independent time/output bounds and receive no shell
command string. Text shown in the terminal has control characters escaped;
Markdown fences adapt to captured content. No archive content is executed or
extracted, and original files are not modified.

Native signature matching is intentionally limited and cannot cover all file
formats or steganography methods. Native bit-plane exports, audio visualisation,
scraping, password input and recursive extraction are future work. Tool-specific
parsers preserve raw evidence because external output formats may vary.
