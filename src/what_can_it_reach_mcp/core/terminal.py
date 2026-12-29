"""The markdown report, easier to read for a person in a terminal: colors and short lines.

Only for terminals. A pipe, a file or the agent gets the markdown as it is. The report has no
control characters of its own (see one_line), so the only color codes are the ones added here.
"""

import re
import textwrap

_COLORS = {"CRITICAL": "1;31", "HIGH": "31", "MEDIUM": "33", "LOW": "36"}
_GRADES = {"A": "1;32", "B": "1;32", "C": "1;33", "D": "1;31", "F": "1;31"}


def _paint(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m"


def _severity(match: re.Match[str]) -> str:
    return match[1] + _paint(match[2], _COLORS[match[2]])


def for_terminal(markdown: str, width: int, color: bool = True) -> str:
    out = []
    for line in markdown.splitlines():
        title = re.match(r"#+ ", line)
        name = re.search(r"\*\*(.+?)\*\*", line)
        line = line[title.end() :] if title else line.replace("**", "")
        # The cause or the fix goes in its own line, below what it explains
        parts = re.split(r" (?=→ |Caused by: )", line, maxsplit=1) if line.startswith("- [") else [line]
        indent = "  " if line.startswith("- ") else ""
        # Wrapped before it is painted: color codes would count as width
        wrapped = [
            textwrap.fill(
                p, width, initial_indent=indent if i else "", subsequent_indent=indent, break_on_hyphens=False
            )
            for i, p in enumerate(parts)
        ]
        text = "\n".join(wrapped)
        if color and title:
            text = re.sub(r"(?<=^Blast radius: )[A-F]", lambda m: _paint(m[0], _GRADES[m[0]]), text)
            text = re.sub(r"(exposure: )(CRITICAL|HIGH|MEDIUM|LOW)$", _severity, text)
            # Bold starts again after each color, which ends every style
            text = _paint(text.replace("\033[0m", "\033[0;1m"), "1")
        elif color:
            text = re.sub(r"^(- \[)(CRITICAL|HIGH|MEDIUM|LOW)(?=\])", _severity, text)
            text = re.sub(r"\(id\s+[0-9a-f]{12}\)", lambda m: _paint(m[0], "2"), text)
            if name:
                text = text.replace(name[1], _paint(name[1], "1"), 1)
        out.append(text)
    return "\n".join(out)
