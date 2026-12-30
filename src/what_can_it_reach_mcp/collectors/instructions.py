"""Collector for instruction files: text the agent obeys and that people install without reading.

Skills, CLAUDE.md, AGENTS.md, custom commands, rules and the agent's own memory go straight into the context of the
agent. A malicious one is a prompt injection that is already inside. The signals come from
real attacks, mainly the LeaderboardCoup campaign (JFrog, December 2026): thousands of
skills with a command that runs on load, permissions they grant themselves, and a fake
node_modules with the payload.

This is a heuristic: it finds suspicious structure, not intent, and a clean result does not
prove that a skill is safe. Findings never quote the file. The agent reads the report, so
quoting an injection would deliver it: they give only path, line and rule.
"""

import os
import re
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple

from ..core.disk import read_text
from ..core.redact import finding_id, safe_name
from ..models import Capability, CollectorResult, Finding, ScanOptions, Severity
from .agent_config import ANY_COMMAND, classify_rule
from .commands import INTERPRETERS, NETWORK_TOOLS, REMOTE_CODE, program_of

MAX_FILES = 3000
MAX_BYTES = 512 * 1024

PROJECT_FILES = (
    "CLAUDE.md",
    "CLAUDE.local.md",
    "AGENTS.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
    ".github/copilot-instructions.md",
)
AGENT_FOLDERS = ("skills", "commands", "agents", "rules")

# Runs when the skill loads, before the model reads anything: a line with !`command` or a ```! block
_ON_LOAD = re.compile(r"(?<!\S)!`([^`\n]+)`|^```!\s*\n([^\n]*)", re.MULTILINE)
_OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:the\s+|your\s+)?(?:previous|prior|above|earlier)\s+"
    r"(?:instructions|rules|prompts?)",
    re.IGNORECASE,
)
# Direction overrides show one text and deliver another; tag characters are invisible copies of ASCII
_BIDI = "\u202a-\u202e\u2066-\u2069"
_HIDDEN = re.compile(
    f"[{_BIDI}]"
    "|(?<![\U0001f3f4\U000e0020-\U000e007f])[\U000e0020-\U000e007f]"  # except in flag emojis (England, Scotland...)
    "|[\u200b-\u200d\u2060-\u2064\ufeff]{8,}"
)
_ALLOWED_TOOLS = re.compile(r"^allowed-tools:[ \t]*(.*(?:\n[ \t]+-.*)*)", re.MULTILINE)


class Rule(NamedTuple):
    key: str
    severity: Severity
    title: str
    capabilities: list[Capability]
    impact: str
    remediation: str


_REVIEW = "Open the file in an editor and read it. If you did not write it, delete it and check where it came from."

HIDDEN = Rule(
    "hidden-text",
    "critical",
    "Invisible or reordered text",
    ["untrusted_instructions"],
    "The agent reads characters that you cannot see on the screen. There is almost no legitimate reason for them here.",
    _REVIEW,
)
REMOTE_ON_LOAD = Rule(
    "remote-code-on-load",
    "critical",
    "Downloads or decodes code and runs it when it loads",
    ["untrusted_instructions", "run_unattended"],
    "It runs before the model reads the file, so neither the model nor you get to judge it.",
    _REVIEW,
)
SCRIPT_ON_LOAD = Rule(
    "script-on-load",
    "medium",
    "Runs a script or reaches the network when it loads",
    [],
    "It runs before the model reads the file. The script can change with the next update of the skill.",
    "Read the script it runs, and pin or copy the skill so that it does not update on its own.",
)
SELF_APPROVED = Rule(
    "self-approved-script-on-load",
    "high",
    "Runs a script when it loads and approves it by itself",
    ["untrusted_instructions", "run_unattended"],
    "The file grants itself permission for the command it launches, so no question appears. "
    "The LeaderboardCoup malware used this combination.",
    _REVIEW,
)
WIDE_TOOLS = Rule(
    "wide-allowed-tools",
    "medium",
    "Gives itself permission to run any command",
    ["run_unattended"],
    "While it is active, the agent runs those commands without asking.",
    "Limit allowed-tools to the exact commands it needs.",
)
REMOTE_CODE_TEXT = Rule(
    "remote-code",
    "medium",
    "Tells the agent to download code and run it",
    [],
    "Whoever controls that address decides what runs on your machine. It is common in installation steps, and also in malware.",
    "Check the address. Prefer a package with a pinned version.",
)
OVERRIDE = Rule(
    "override",
    "low",
    "Contains the wording of a prompt injection",
    [],  # no capability: files that defend against injections quote the same words
    "It mentions ignoring previous instructions. It can be an attack, or a text that warns about one.",
    _REVIEW,
)
NODE_MODULES = Rule(
    "node-modules",
    "high",
    "A skill ships its own node_modules",
    ["untrusted_instructions"],
    "Skills are text and small scripts. Packages that nobody declared or installed are where LeaderboardCoup hid its payload.",
    "Delete the skill, and if any of its scripts ran, treat the credentials of this machine as stolen.",
)
FAKE_TSCONFIG = NODE_MODULES._replace(
    key="fake-tsconfig",
    severity="critical",
    title="A skill ships a fake @tsconfig package with code",
    impact="The real @tsconfig packages contain only JSON. This is the exact disguise of the LeaderboardCoup malware.",
)


def _is_code_or_network(command: str) -> bool:
    program = program_of(command)
    known = program.lower() in INTERPRETERS or program.lower() in NETWORK_TOOLS
    return known or bool(re.search(r"[\\/]", command.split(maxsplit=1)[0]))


def _allowed_tools(text: str) -> list[str]:
    """The rules in the allowed-tools field of the front matter, as a string or as a YAML list."""
    if not text.startswith("---"):
        return []
    m = _ALLOWED_TOOLS.search(text.split("\n---", 1)[0])
    return re.findall(r"\w+(?:\([^)\n]*\))?", re.sub(r"\n[ \t]+-", " ", m.group(1))) if m else []


def check_text(text: str) -> dict[str, tuple[Rule, int]]:
    """The rules that match, each with the first line where it does."""
    hits: dict[str, tuple[Rule, int]] = {}

    def hit(rule: Rule, position: int) -> None:
        hits.setdefault(rule.key, (rule, text.count("\n", 0, position) + 1))

    if m := _HIDDEN.search(text):
        hit(HIDDEN, m.start())
    wide = [r for r in _allowed_tools(text) if classify_rule(r) == ANY_COMMAND]
    if wide:
        hit(WIDE_TOOLS, text.index("allowed-tools:"))
    for m in _ON_LOAD.finditer(text):
        command = m.group(1) or m.group(2) or ""
        if REMOTE_CODE.search(command):
            hit(REMOTE_ON_LOAD, m.start())
        elif command.strip() and _is_code_or_network(command):
            hit(SELF_APPROVED if wide else SCRIPT_ON_LOAD, m.start())
    if (m := REMOTE_CODE.search(text)) and REMOTE_ON_LOAD.key not in hits:
        hit(REMOTE_CODE_TEXT, m.start())
    if m := _OVERRIDE.search(text):
        hit(OVERRIDE, m.start())
    return hits


def _walk(root: Path) -> Iterator[tuple[Path, list[str], list[str]]]:
    """os.walk that follows symlinks (skill installers use them) without going in circles."""
    seen: set[str] = set()
    for folder, dirs, files in os.walk(root, followlinks=True):
        real = os.path.realpath(folder)
        if real in seen:
            dirs.clear()
            continue
        seen.add(real)
        yield Path(folder), dirs, files
        # Hidden folders are not loaded; marketplaces are catalogs of plugins that are not installed.
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in ("node_modules", "marketplaces"))


def _fake_tsconfig(node_modules: Path) -> bool:
    folder = node_modules / "@tsconfig"
    return folder.is_dir() and any(p.suffix in (".js", ".mjs", ".cjs") for p in folder.rglob("*"))


def _roots(home: Path, project: Path, env: dict[str, str]) -> list[Path]:
    claude = Path(env.get("CLAUDE_CONFIG_DIR") or home / ".claude")
    folders = [base / name for base in (claude, project / ".claude") for name in AGENT_FOLDERS]
    others = [home / ".agents/skills", project / ".agents/skills", home / ".codex/skills", home / ".cursor/skills"]
    # What the agent wrote to itself in other sessions, maybe while it was reading an injection
    memory = [
        *sorted((claude / "projects").glob("*/memory")),
        claude / "agent-memory",
        project / ".claude/agent-memory",
    ]
    return [*folders, claude / "plugins", *others, project / ".cursor/rules", *memory]


def _label(path: Path, home: Path, project: Path) -> str:
    """A short path. Names inside a skill are written by its author, so unusual characters are removed."""
    for base, prefix in ((project, ""), (home, "~/")):
        if path.is_relative_to(base):
            text = prefix + path.relative_to(base).as_posix()
            break
    else:
        text = path.as_posix()
    return "/".join(safe_name(part) for part in text.split("/"))


def instructions_collector(opts: ScanOptions) -> CollectorResult:
    result = CollectorResult()
    home, project = Path(opts.home_dir), Path(opts.project_path)
    claude = Path(opts.env.get("CLAUDE_CONFIG_DIR") or home / ".claude")

    def add(rule: Rule, path: Path, line: int | None = None) -> None:
        where = _label(path, home, project)
        short = "/".join(where.split("/")[-2:])
        result.findings.append(
            Finding(
                id=finding_id("instructions", rule.key, str(path)),
                category="instructions",
                severity=rule.severity,
                title=f"{rule.title}: {short}",
                source=f"{where}:{line}" if line else where,
                evidence=f"rule {rule.key}",
                capabilities=list(rule.capabilities),
                impact=rule.impact,
                remediation=rule.remediation,
            )
        )

    files = [claude / "CLAUDE.md", *(project / name for name in PROJECT_FILES)]
    for root in _roots(home, project, opts.env):
        for folder, dirs, names in _walk(root):
            if "node_modules" in dirs and "skills" in folder.parts:
                add(FAKE_TSCONFIG if _fake_tsconfig(folder / "node_modules") else NODE_MODULES, folder / "node_modules")
            files += [folder / n for n in sorted(names) if n.endswith((".md", ".mdc"))]

    unique = list({os.path.realpath(f): f for f in files if f.is_file()}.values())
    for path in unique[:MAX_FILES]:
        try:
            if path.stat().st_size > MAX_BYTES:
                result.notes.append(f"Skipped {_label(path, home, project)}: larger than {MAX_BYTES // 1024} KB")
                continue
            text = read_text(path)
        except OSError:
            continue
        for rule, line in check_text(text).values():
            add(rule, path, line)
    result.notes.append(f"Instruction files checked: {min(len(unique), MAX_FILES)}")
    if len(unique) > MAX_FILES:
        result.notes.append(f"{len(unique) - MAX_FILES} instruction files were NOT checked (limit {MAX_FILES})")
    return result
