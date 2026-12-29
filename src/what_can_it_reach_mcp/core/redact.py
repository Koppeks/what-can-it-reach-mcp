"""Secret redaction, untrusted text and stable ids.

Security rule 1 (see README): no secret value ever leaves the scanner. Recognized tokens are shown
through redact(), anything else through mask(), and ids are computed with a hash so the
value is never stored.

Security rule 4: the agent reads the report, and a repo chooses the names of its MCP servers, remotes
and files. safe_name() keeps a sentence from getting in as a name; one_line() keeps any text from
faking the structure of the report.
"""

import hashlib
import re
import unicodedata

_PREFIX = re.compile(r"^([a-z]{2,6}[_-](?:[a-z]{2,8}[_-])?)", re.IGNORECASE)


def redact(secret: str) -> str:
    """'ghp_ABCD...WXYZ' -> 'ghp_...WXYZ (40 chars)'. Only for tokens with a known format.

    Shows the public prefix and at most the last 4 characters.
    """
    m = _PREFIX.match(secret)
    prefix = m.group(1) if m else ""
    tail = secret[-4:] if len(secret) >= 16 else ""
    return f"{prefix}...{tail} ({len(secret)} chars)"


def mask(secret: str) -> str:
    """For secrets of unknown format, such as passwords: shows the length and nothing else.

    redact() would treat the first words of "super-secret-pass1234" as a public prefix.
    """
    return f"... ({len(secret)} chars)"


_WORD = r"[\w.@:/+~-]+"
_NAME = re.compile(rf"{_WORD}(?: {_WORD}){{0,2}}")


def safe_name(name: str) -> str:
    """A name written by a stranger, if it looks like a name: up to three words and 100 characters."""
    return name if len(name) <= 100 and _NAME.fullmatch(name) else f"<unusual name, {len(name)} characters>"


def one_line(text: str, limit: int = 500) -> str:
    """Replaces line breaks and invisible characters, and cuts very long text."""
    clean = "".join("?" if unicodedata.category(c)[0] == "C" or c in "\u2028\u2029" else c for c in text)
    return clean if len(clean) <= limit else clean[:limit] + "..."


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:12]


def finding_id(*parts: str) -> str:
    return fingerprint("|".join(parts))
