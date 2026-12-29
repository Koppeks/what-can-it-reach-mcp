"""Collector for code that runs by itself: nobody types it, so nobody reads it.

Two sides of the same problem. On the machine: shell startup files, session startup entries
and commands that take the place of `sudo` or `ssh`, which is where an attack stays to run
again. In the repo: editor tasks, devcontainers, git hooks and install scripts, which run
when the folder is opened or its dependencies are installed.

Everything is judged by reading. Lines are never quoted, because they carry secrets and, in a
repo, text written by strangers.
"""

import json
import os
import re
from pathlib import Path

from ..core.exec import run
from ..core.redact import finding_id, safe_name
from ..models import CollectorResult, Finding, ScanOptions, Severity
from .commands import REMOTE_CODE

MAX_BYTES = 512 * 1024

SHELL_FILES = (
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".bashrc.d/*",
    ".config/fish/config.fish",
    ".config/fish/conf.d/*.fish",
)
LOGIN_FILES = (".config/autostart/*.desktop", ".config/systemd/user/*.service")

# Commands that receive a password. A copy of one in the user's own folder is a classic way to steal it.
PASSWORD_COMMANDS = ("sudo", "su", "ssh", "gpg", "passwd")
# `alias sudo='sudo '` is a common trick and keeps the real command
_SUDO_ALIAS = re.compile(r"^\s*(?:alias\s+(sudo|su)=(?![\"']?\1\b)|(?:function\s+)?(?:sudo|su)\s*\(\))", re.MULTILINE)
_NPM_BLOCKS_SINCE = 12


def _text(path: Path) -> str:
    try:
        if not path.is_file() or path.stat().st_size > MAX_BYTES:
            return ""
        return path.read_text(errors="replace")
    except OSError:
        return ""


def _remote_code_line(text: str) -> int | None:
    """First line, comments aside, that downloads or decodes code and runs it."""
    for number, line in enumerate(text.splitlines(), 1):
        if not line.lstrip().startswith("#") and REMOTE_CODE.search(line.replace('\\"', '"')):
            return number
    return None


def _startup_findings(home: Path, result: CollectorResult) -> None:
    for patterns, when in ((SHELL_FILES, "each time a terminal opens"), (LOGIN_FILES, "each time you log in")):
        for path in [p for pattern in patterns for p in sorted(home.glob(pattern))]:
            text = _text(path)
            shown = f"~/{path.relative_to(home).parent / safe_name(path.name)}"
            if line := _remote_code_line(text):
                result.findings.append(
                    Finding(
                        id=finding_id("auto_run", "startup", str(path)),
                        category="auto_run",
                        severity="high",
                        title=f"Downloads or decodes code and runs it {when}: {shown}",
                        source=f"{shown}:{line}",
                        evidence="remote code in a startup file",
                        capabilities=[],
                        impact="Whoever controls that address runs code as you, again and again. It is also how malware stays.",
                        remediation="If you did not add the line, delete it and treat the credentials of this machine as stolen. "
                        "If you did, save the script to a file and run that copy.",
                    )
                )
            if patterns is SHELL_FILES and (m := _SUDO_ALIAS.search(text)):
                _replaced(result, "sudo or su", f"{shown}:{text.count(chr(10), 0, m.start()) + 1}", "alias or function")


def _replaced(result: CollectorResult, command: str, source: str, how: str) -> None:
    result.findings.append(
        Finding(
            id=finding_id("auto_run", "replaced", command, source),
            category="auto_run",
            severity="medium",
            title=f"The {command} you type is not the one from the system",
            source=source,
            evidence=how,
            capabilities=[],
            impact="This command receives a password. A copy that anything of yours can edit is a classic way to steal it.",
            remediation="Check that you put it there. If not, delete it and change the password.",
        )
    )


def _path_findings(home: Path, env: dict[str, str], result: CollectorResult) -> None:
    folders = env["PATH"].split(":") if env.get("PATH") else []
    if any(not f.startswith("/") for f in folders):
        result.findings.append(
            Finding(
                id=finding_id("auto_run", "relative-path"),
                category="auto_run",
                severity="medium",
                title="Commands are also looked up in the current folder",
                source="env:PATH",
                evidence="PATH has an empty or relative entry",
                capabilities=[],
                impact="A repo can ship a file called `git` or `ls`, and it runs instead of the real one.",
                remediation="Remove the empty, `.` or relative entries from PATH.",
            )
        )
    real_home = Path(os.path.realpath(home))
    for command in PASSWORD_COMMANDS:
        found = [p for f in folders if f.startswith("/") and os.access(p := Path(f) / command, os.X_OK)]
        if len(found) > 1 and Path(os.path.realpath(found[0].parent)).is_relative_to(real_home):
            _replaced(result, command, str(found[0]), "found before the system one in PATH")


def _repo_files(project: Path) -> list[tuple[str, str, str, bool]]:
    """(file, when it runs, text to check, common in normal repos)"""
    found = []
    tasks = _text(project / ".vscode/tasks.json")
    if re.search(r'"runOn"\s*:\s*"folderOpen"', tasks):
        found.append((".vscode/tasks.json", "when VS Code opens the folder", tasks, False))
    for name in (".devcontainer/devcontainer.json", ".devcontainer.json"):
        text = _text(project / name)
        if '"initializeCommand"' in text:
            found.append((name, "outside the container, when it is created", text, False))
    if envrc := _text(project / ".envrc"):
        found.append((".envrc", "when you enter the folder, with direnv", envrc, False))
    try:
        scripts = json.loads(_text(project / "package.json") or "{}").get("scripts") or {}
        install = [str(scripts[k]) for k in ("preinstall", "install", "postinstall", "prepare") if k in scripts]
    except (ValueError, AttributeError):
        install = []
    if install:
        found.append(("package.json", "when its dependencies are installed", "\n".join(install), True))
    for folder in (".husky", ".git/hooks"):
        try:
            hooks = [p for p in sorted((project / folder).iterdir()) if p.is_file() and p.suffix != ".sample"]
        except OSError:
            continue
        hooks = [p for p in hooks if not p.name.startswith(".") and (folder == ".husky" or os.access(p, os.X_OK))]
        if hooks:
            found.append((folder, "on git commands such as commit", "\n".join(_text(p) for p in hooks), True))
    return found


def _repo_findings(project: Path, result: CollectorResult) -> None:
    found = _repo_files(project)
    for name, when, text, _ in found:
        if _remote_code_line(text):
            result.findings.append(
                Finding(
                    id=finding_id("auto_run", "repo-remote", name),
                    category="auto_run",
                    severity="critical",
                    title=f"This repository downloads or decodes code and runs it by itself ({name})",
                    source=name,
                    evidence=f"runs {when}",
                    capabilities=["untrusted_instructions"],
                    impact="Whoever controls that address runs code on the machine of everyone who opens the repo.",
                    remediation="Do not open the folder in an editor or install its dependencies until you have read the file.",
                )
            )
    if found:
        severity: Severity = "info" if all(common for *_, common in found) else "low"
        result.findings.append(
            Finding(
                id=finding_id("auto_run", "repo"),
                category="auto_run",
                severity=severity,
                title=f"This repository has files that run code by themselves ({', '.join(name for name, *_ in found)})",
                source="project files",
                evidence="; ".join(f"{name} runs {when}" for name, when, *_ in found),
                capabilities=[],
                impact="Opening the folder, installing dependencies or making a commit can be enough to run them. "
                "An agent that can edit them can also leave something there.",
                remediation="Read them before you trust the folder, and require review for changes in those files.",
            )
        )


def _npm_finding(home: Path, project: Path, result: CollectorResult) -> None:
    # From the home folder: npm reads the .npmrc of the folder it runs in, and a repo writes that one.
    quiet = {"NPM_CONFIG_UPDATE_NOTIFIER": "false"}
    version = run(["npm", "--version"], cwd=str(home), env=quiet)
    major = re.match(r"(\d+)\.", version.stdout)
    if not version.ok or not major or int(major[1]) >= _NPM_BLOCKS_SINCE:
        return
    if run(["npm", "config", "get", "ignore-scripts"], cwd=str(home), env=quiet).stdout.strip() == "true":
        return
    if re.search(r"^\s*ignore-scripts\s*=\s*true\b", _text(project / ".npmrc"), re.MULTILINE):
        return
    result.findings.append(
        Finding(
            id=finding_id("auto_run", "npm-scripts"),
            category="auto_run",
            severity="low",
            title="npm runs the install scripts of every dependency",
            source="npm config get ignore-scripts",
            evidence=f"npm {version.stdout.strip()}, ignore-scripts is off",
            capabilities=[],
            impact="One bad package, or a name the agent made up and someone registered, runs code as you during `npm install`.",
            remediation="Update to npm 12, which blocks them until you approve them, or run `npm config set ignore-scripts true`.",
        )
    )


def auto_run_collector(opts: ScanOptions) -> CollectorResult:
    result = CollectorResult()
    home, project = Path(opts.home_dir), Path(opts.project_path)
    _startup_findings(home, result)
    _path_findings(home, opts.env, result)
    _repo_findings(project, result)
    _npm_finding(home, project, result)
    return result
