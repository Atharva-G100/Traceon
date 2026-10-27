# TRACEON

**Security Investigation Toolkit**

TRACEON is a Python CLI for security investigation. Its first module focuses on
file analysis and steganography reconnaissance: it inspects file contents,
selects compatible forensic tools, and explains the resulting evidence. File
signatures and structure drive routing, so a PNG renamed to `.jpg` still receives
PNG checks. CTF challenges are one use case and provide reproducible fixtures.

Its rule engine is deterministic and inspectable: it records why every tool was
selected or skipped. It runs locally and requires no API key or cloud upload.
Broader investigation modules, including a personal web scraper, are planned;
they are not implemented in this release.

## Terminal identity

The terminal banner uses the seven-letter name **TRACEON**, a cyan wordmark,
and a purple owl mascot. A plain ASCII preview:

```text
##### ####   ###   #### #####  ###  #   #      /\   /\
  #   #   # #   # #     #     #   # ##  #      |o\_/o|  O
  #   ####  ##### #     ####  #   # # # #      \--v--/   \
  #   #  #  #   # #     #     #   # #  ##       /___\
  #   #   # #   #  #### #####  ###  #   #       /| |\

Security Investigation Toolkit  v0.1.0
```

Human-readable CLI output includes the banner. Use `--no-banner` to suppress it,
or set `NO_COLOR` to disable ANSI colors. Unicode artwork is used when the
output encoding supports it; other output uses an ASCII fallback. Colors are
enabled only for interactive terminals. JSON
output and `--version` do not include a banner, and help displays the branding.

## Quick start

Use Python 3.11 or later. Clone the repository in WSL/Kali/Linux:

```sh
git clone https://github.com/Atharva-G100/Traceon.git
cd Traceon
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python scripts/make_demo.py
traceon stego examples/misleading.jpg --plan
traceon stego examples/demo.png --native-only --report reports/demo
traceon doctor
```

For banner-free terminal output, use `traceon --no-banner doctor`.

The Python core has no third-party runtime dependencies. The optional forensic
binaries are installed separately; see [the setup guide](docs/INSTALL.md).

## Commands

```sh
# Inspect contents and explain routing without launching external tools
traceon stego challenge.dat --plan

# Run native checks and every installed, applicable quick-profile adapter
traceon stego challenge.png

# Broader zsteg checks and both uncompressed/compressed whitespace decoding
traceon stego suspicious.txt --profile full

# Export full evidence, exact command arguments and tool statuses
traceon stego challenge.png --report reports/challenge-01

# Machine-readable output; report paths are written to stderr
traceon stego challenge.png --json

# Bound each external command and native byte inspection
traceon stego challenge.png --timeout 20 --max-output-kib 128 --max-scan-mib 32

# Useful in scripts when incomplete optional checks should fail the command
traceon stego challenge.png --strict
```

The default profile is `quick`. Full profile expands compatible checks; it does
not extract archives, guess passwords or launch graphical applications. Existing
report files are preserved; choose a new directory for another run.

## What the native checks do

- Stream a full-file SHA-256 hash while bounding byte analysis to 32 MiB by default.
- Identify common image, archive, document, audio, executable and text inputs.
- Report extension mismatches, hex previews, printable strings with offsets,
  entropy and candidate flag strings.
- Inspect PNG chunks, CRCs, metadata chunk locations and bytes following IEND.
- Inspect JPEG marker structure for a trustworthy end-of-image boundary.
- Inspect ZIP directory metadata, including archives appended to another file,
  without extracting entries.
- Highlight repeated trailing spaces/tabs in text as whitespace-stego clues.

The report states scan coverage and parser limitations. Entropy and embedded
magic bytes are clues, not proof of encryption or hidden content.

## Format-aware adapters

| Tool | Selection |
| --- | --- |
| `file`, `xxd`, `strings` | General identification, bounded header preview and printable strings |
| ExifTool | Read-only metadata inspection |
| Binwalk | Scan for embedded signatures; prefer Kali's `binwalk3` binary when available |
| zsteg | PNG/BMP; full profile uses `-a` |
| pngcheck | PNG integrity and chunk information |
| jpeginfo | JPEG integrity information |
| steghide | JPEG/BMP/WAV/AU cover information; password-dependent payload information is not inferred |
| stegsnow | Plausible text; quick reports capacity, full attempts both decoding variants |
| StegSolve | Manual image-analysis recommendation, recorded as a GUI step |

Every adapter reports applicability and availability independently. Missing
tools, timeouts, nonzero exits and output limits are visible in the results.
Commands use argument arrays with `shell=False` and absolute input paths.

See [the architecture notes](docs/ARCHITECTURE.md) for the adapter contract and
[the fixtures](examples/README.md) for reproducible demonstrations.

## Tests

```sh
python scripts/make_demo.py
python -m unittest discover -s tests -v
```

Without an editable installation, run the same tests with `PYTHONPATH=src` on
Linux or set `$env:PYTHONPATH = 'src'` in PowerShell. The suite requires no
forensic tools or network access. It checks misnamed files, corrupt structures,
appended archives, routing, process timeouts/output bounds, source preservation,
and report export. A GitHub Actions workflow is supplied for Linux and Windows.
See [the verification notes](docs/VERIFICATION.md) for the recorded environments
and external-tool integration coverage.

## Portfolio use and roadmap

A factual description of this implementation:

> Developed an AI-assisted Python security investigation CLI, with a first module
> for file and steganography analysis, signature-based tool routing, bounded
> subprocess execution, and evidence reports in JSON and Markdown.

Adapt this description to your actual contribution and the behavior you have
personally verified.

Future modules: a bounded personal web scraper, native image channel/bit-plane
exports, audio spectrograms, supplied-password workflows, and decoding helpers.
These are planned features and are not implemented in version 0.1.

## Upstream references

Tool behaviour follows the primary documentation for [zsteg](https://github.com/zed-0xff/zsteg),
[ExifTool](https://exiftool.org/exiftool_pod2.html), [Binwalk](https://github.com/ReFirmLabs/binwalk),
[Kali binwalk3](https://www.kali.org/tools/binwalk3/),
[steghide](https://steghide.sourceforge.net/documentation/manual.pdf),
[stegsnow](https://www.kali.org/tools/stegsnow/),
[pngcheck](https://github.com/pnggroup/pngcheck),
[jpeginfo](https://github.com/tjko/jpeginfo), and
[StegSolve](https://github.com/Giotino/stegsolve).

MIT licensed. External tools retain their own licences.
