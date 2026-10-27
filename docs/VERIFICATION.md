# TRACEON verification history

## TRACEON package and banner: 28 October 2026

- Ubuntu WSL: all 59 tests passed after the package and command rename.
- Windows, Python 3.13: 58 tests passed; one POSIX-only test skipped.
- The renamed package installed successfully into the local test environment
  using an offline editable installation.
- The installed `traceon` command passed checks for version, help, terminal
  artwork, and `--no-banner` before and after the subcommand.
- JSON from the installed scan and doctor commands remained parseable and
  contained no banner. The renamed-image plan identified PNG and launched no
  external tools.
- The native demo still reported the verified PNG boundary, appended ZIP
  metadata, and readable flag candidates.

These checks cover the renamed Python core and command interface. The optional
external-tool integration limitations in the historical record below still
apply. Remote workflow results are available on the repository's
[Actions page](https://github.com/Atharva-G100/Traceon/actions).

## Historical version 0.1 run: 11 October 2026

This run predates the TRACEON branding and Python package/command rename. The
recorded results below are preserved as historical evidence; they do not claim
that the renamed package or its terminal banner was tested in this older run.

Local verification recorded on 11 October 2026:

- Ubuntu WSL: 59 tests passed, including POSIX descendant-process cleanup.
- Windows, Python 3.13: 58 tests passed; one POSIX-only test skipped.
- Offline editable package installation succeeded in `.venv-test`.
- The installed CLI identified `misleading.jpg` as PNG and selected PNG tools.
- A live Ubuntu demo successfully ran the installed `file`, `xxd` and `strings`
  binaries. The native parser located the PNG end at byte 220 and validated the
  appended ZIP directory/local-header metadata without extracting entries.
- The whitespace fixture selected stegsnow and skipped incompatible image tools.
- JSON and Markdown exports were written to `reports/linux-demo/`.

ExifTool, Binwalk, zsteg, pngcheck, jpeginfo, steghide and stegsnow were not
installed in the local Ubuntu distribution. Their routing and result parsing
were tested with fixtures, and process behaviour used real harmless Python
subprocesses. A complete live integration test of those binaries still requires
the optional setup described in [INSTALL.md](INSTALL.md).

The Windows environment contains an older MinGW strings binary that failed to
launch in the sandbox; the report recorded that failure instead of treating it
as a successful check. The Ubuntu strings integration completed successfully.

The generated demo reports are local evidence, ignored by Git. At the time of
this historical run, the supplied GitHub Actions matrix had not run remotely
because the project had not been published to a GitHub repository. New package,
banner, installation, or CI checks require their own verification record.
