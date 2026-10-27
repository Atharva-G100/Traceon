"""Dependency-free terminal artwork and capability checks for TRACEON."""

from __future__ import annotations

import os
import sys
from typing import TextIO


# Each hand-drawn letter has five rows and five columns. Seven letters plus
# six spaces occupy 41 columns; the original investigator owl fits beside it.
_GLYPHS = {
    "T": ("#####", "  #  ", "  #  ", "  #  ", "  #  "),
    "R": ("#### ", "#   #", "#### ", "#  # ", "#   #"),
    "A": (" ### ", "#   #", "#####", "#   #", "#   #"),
    "C": (" ####", "#    ", "#    ", "#    ", " ####"),
    "E": ("#####", "#    ", "#### ", "#    ", "#####"),
    "O": (" ### ", "#   #", "#   #", "#   #", " ### "),
    "N": ("#   #", "##  #", "# # #", "#  ##", "#   #"),
}

_OWL = (
    "  ╭╮   ╭╮",
    "  │◉╰─╯◉│  ◯",
    "  ╰─╮∨╭─╯   ╲",
    "   ╱╰─╯╲",
    "   ╰┬─┬╯",
)

_ASCII_OWL = (
    "  /\\   /\\",
    "  |o\\_/o|  O",
    "  \\--v--/   \\",
    "   /___\\",
    "   /| |\\",
)

_CYAN = "\x1b[96m"
_PURPLE = "\x1b[95m"
_RESET = "\x1b[0m"


def render_banner(version: str, *, color: bool = False, unicode: bool = True) -> str:
    """Return five rows of TRACEON art and a tagline, without a final newline."""
    mascot = _OWL if unicode else _ASCII_OWL
    rows = []
    for row in range(5):
        word = " ".join(_GLYPHS[letter][row] for letter in "TRACEON")
        if unicode:
            word = word.replace("#", "█")
        if color:
            rows.append(f"{_CYAN}{word}{_RESET}    {_PURPLE}{mascot[row]}{_RESET}")
        else:
            rows.append(f"{word}    {mascot[row]}")
    displayed_version = str(version)
    if not unicode:
        displayed_version = displayed_version.encode("ascii", errors="backslashreplace").decode("ascii")
    rows.extend(("", f"Security Investigation Toolkit  v{displayed_version}"))
    return "\n".join(rows)


def _supports_unicode(stream: TextIO, version: str) -> bool:
    encoding = getattr(stream, "encoding", None)
    if encoding is None:
        # In-memory text streams such as StringIO accept Unicode directly.
        return True
    try:
        render_banner(version).encode(encoding, errors="strict")
    except (LookupError, UnicodeError):
        return False
    return True


def print_banner(version: str, *, stream: TextIO | None = None) -> None:
    """Print artwork appropriate for the stream's encoding and color settings."""
    target = sys.stdout if stream is None else stream
    try:
        is_terminal = target.isatty()
    except (AttributeError, OSError):
        is_terminal = False
    use_color = (
        is_terminal
        and "NO_COLOR" not in os.environ
        and os.environ.get("TERM", "").lower() != "dumb"
    )
    print(
        render_banner(version, color=use_color, unicode=_supports_unicode(target, version)),
        file=target,
    )
