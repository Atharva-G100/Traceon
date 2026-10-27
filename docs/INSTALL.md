# TRACEON setup in WSL / Kali / Linux

Run the CLI inside your Linux terminal so it can discover Linux forensic tools
on PATH. A Python process started in Windows does not automatically discover
binaries installed inside WSL.

Clone TRACEON and open its repository root:

```sh
git clone https://github.com/Atharva-G100/Traceon.git
cd Traceon
```

If you already cloned the repository, use that checkout instead. The examples
below start in the directory containing `pyproject.toml`; its folder name can
vary. The installed command and Python module are both `traceon`.

## Python environment

Python 3.11+ is required. On Debian-family distributions install the Python
environment packages if needed:

```sh
sudo apt update
sudo apt install python3 python3-venv python3-pip
python3 -m venv .venv-linux
source .venv-linux/bin/activate
python -m pip install -e .
traceon --version
```

Use a separate environment for Linux and Windows. If installation asks to fetch
the setuptools build dependency, allow pip's normal build setup; it is not a
runtime dependency of the CLI.

## Optional command-line tools

On Kali, install the common adapters and the current Binwalk package:

```sh
sudo apt install file xxd binutils libimage-exiftool-perl pngcheck jpeginfo steghide stegsnow ruby
sudo apt install binwalk3
gem install --user-install zsteg
export PATH="$(ruby -r rubygems -e 'puts Gem.user_dir')/bin:$PATH"
traceon doctor
```

Add the Ruby user gem bin directory to your shell configuration to preserve PATH
across sessions. The CLI prefers `binwalk3`, then falls back to `binwalk`.

Package availability differs by distribution. Outside Kali, install Binwalk v3
using its [upstream installation instructions](https://github.com/ReFirmLabs/binwalk).
Do not install Binwalk as a Python runtime dependency; its current implementation
is a separate Rust tool. A distro-provided legacy binary can still perform the
basic signature scan, but this project does not rely on legacy extraction flags.

Sources: [Kali binwalk3](https://www.kali.org/tools/binwalk3/),
[Kali steghide](https://www.kali.org/tools/steghide/),
[Kali stegsnow](https://www.kali.org/tools/stegsnow/),
[zsteg installation](https://github.com/zed-0xff/zsteg).

## StegSolve

StegSolve is recorded as a manual analysis step. Obtain it from a source you
trust and run its Java GUI when you want to inspect image channels and bit planes.
The CLI does not download a JAR or attempt GUI automation.

## Windows core

Native Python analysis and reports also run directly in PowerShell:

```powershell
python -m venv .venv-windows
.\.venv-windows\Scripts\python.exe -m pip install -e .
.\.venv-windows\Scripts\traceon.exe stego examples\demo.png --native-only
```

Optional binaries must be on that process's Windows PATH. WSL/Kali is the target
for the complete external-tool workflow.

## Banner and machine-readable output

Human-readable output uses TRACEON's terminal banner. Add `--no-banner` to omit
it, for example `traceon --no-banner doctor` or `traceon doctor --no-banner`.
Set `NO_COLOR` to disable ANSI colors. Unicode artwork is selected when the
output encoding supports it; otherwise an ASCII fallback is used. Colors are
enabled only for interactive terminals. `--json`
and `--version` output stay banner-free.

Without an editable installation, run the Python module from the repository
root with `PYTHONPATH=src python3 -m traceon doctor` on Linux. In PowerShell,
set `$env:PYTHONPATH = 'src'` and run `python -m traceon doctor`.
