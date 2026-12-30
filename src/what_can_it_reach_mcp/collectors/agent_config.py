"""Collector for the agent's own guardrails: what it can do without a person approving it.

A prompt injection needs the agent to act. If every command waits for a person, there is
someone who can say no; if the agent starts in bypassPermissions, there is not. This
collector reads the settings of Claude Code and Codex and the flags the running agent was
started with, and reports what skips that approval: the permission mode, wide allow rules,
hooks and automatic approval of project MCP servers.

Rules and hooks are commands, and commands carry secrets ("yes, don't ask again" saves the
whole line), so findings only name the program: see program_of.
"""

import json
import os
import re
import sys
import tomllib
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import urlparse

from ..core.disk import read_text
from ..core.redact import finding_id, redact, safe_name
from ..models import Capability, CollectorResult, Finding, ScanOptions, Severity
from .commands import INTERPRETERS, NETWORK_TOOLS, REMOTE_CODE, is_open_ended, program_of
from .token_patterns import find_tokens
from .verifiers import verify_finding

if sys.platform == "win32":
    from ..core import windows

MANAGED_SETTINGS = Path(
    "C:/Program Files/ClaudeCode/managed-settings.json"
    if sys.platform == "win32"
    else "/etc/claude-code/managed-settings.json"
)

# Reading the web and running commands: what a shell agent has when nothing stops it
_WEB: list[Capability] = ["untrusted_content", "exfiltrate_network"]
_EVERYTHING: list[Capability] = ["run_unattended", *_WEB]


class Settings(NamedTuple):
    path: Path
    scope: str
    data: dict[str, Any]

    @property
    def from_repo(self) -> bool:
        return self.scope == "project"

    @property
    def permissions(self) -> dict[str, Any]:
        return self.data.get("permissions") or {}


class RuleKind(NamedTuple):
    key: str
    severity: Severity
    title: str
    capabilities: list[Capability]


ANY_COMMAND = RuleKind("any-command", "high", "can run any command without asking", _EVERYTHING)
NETWORK = RuleKind("network", "medium", "can reach any site without asking", _WEB)
PUSH = RuleKind("push", "medium", "can push code without asking", ["push_code"])
GITHUB = RuleKind(
    "github", "high", "can use your GitHub session without asking", ["push_code", "read_private_code", *_WEB]
)


def classify_rule(rule: str) -> RuleKind | None:
    """What an allow rule such as `Bash(curl *)` opens. None when it is narrow."""
    m = re.fullmatch(r"\s*(\w+)(?:\((.*)\))?\s*", rule, re.DOTALL)
    if not m:
        return None
    tool, spec = m.group(1), (m.group(2) or "").strip()
    if tool == "WebFetch":
        return NETWORK if spec in ("", "*", "domain:*") else None
    if tool not in ("Bash", "PowerShell"):
        return None
    if spec in ("", "*", ":*"):
        return ANY_COMMAND
    if "*" not in spec:
        return None  # one exact command
    program = program_of(spec)
    if not program:
        return ANY_COMMAND if spec.startswith("*") else None
    if program.lower() in INTERPRETERS:
        return ANY_COMMAND if is_open_ended(spec) else None
    if program.lower() in NETWORK_TOOLS:
        return NETWORK
    if program == "gh":
        return GITHUB
    if re.match(r"git(?:\s+push\b|[\s:]*\*)", spec):
        return PUSH
    return None


def policies() -> tuple[str | None, str | None]:
    """Settings that a company puts in the registry of Windows: (of the machine, of the user)."""
    if sys.platform == "win32":
        return windows.claude_policies()
    return None, None


def _read_claude_settings(opts: ScanOptions, result: CollectorResult) -> list[Settings]:
    """Settings that exist, from the highest precedence to the lowest."""
    home, project = Path(opts.home_dir), Path(opts.project_path)
    user_dir = Path(opts.env.get("CLAUDE_CONFIG_DIR") or home / ".claude")
    machine, user = policies()
    candidates: list[tuple[Path, str, str | None]] = [
        (Path(r"HKLM\SOFTWARE\Policies\ClaudeCode"), "managed", machine or ""),
        (MANAGED_SETTINGS, "managed", None),
        (Path(r"HKCU\SOFTWARE\Policies\ClaudeCode"), "managed", user or ""),
        (project / ".claude/settings.local.json", "project local", None),
        (project / ".claude/settings.json", "project", None),
        (user_dir / "settings.json", "user", None),
    ]
    found: list[Settings] = []
    for path, scope, text in candidates:
        if text == "" or (scope == "managed" and found):
            continue  # Claude Code uses the first managed source that has something, and ignores the others
        if scope.startswith("project") and os.path.realpath(path.parent) == os.path.realpath(user_dir):
            continue  # scanning the home itself: it is the same folder as the user settings
        try:
            data = json.loads(read_text(path) if text is None else text)
        except OSError:
            continue
        except ValueError:
            result.notes.append(f"Claude Code: {path} is not valid JSON, not checked")
            continue
        if isinstance(data, dict) and (data or scope != "managed"):
            found.append(Settings(path, scope, data))
    return found


def starting_mode(settings: list[Settings], agent_args: list[str]) -> tuple[str, str]:
    """(mode, where it comes from). A flag of the running agent beats every settings file."""
    for i, arg in enumerate(agent_args):
        if arg == "--dangerously-skip-permissions":
            return "bypassPermissions", "flag of the running agent"
        flag, sep, value = arg.partition("=")
        if flag == "--permission-mode":
            following = agent_args[i + 1] if i + 1 < len(agent_args) else ""
            return (value if sep else following), "flag of the running agent"
    for s in settings:
        mode = s.permissions.get("defaultMode")
        # Claude Code ignores these two when they come from a project: a repo cannot turn them on.
        if mode and not (mode in ("auto", "bypassPermissions") and s.scope.startswith("project")):
            return str(mode), str(s.path)
    if any(s.data.get("disableAutoMode") == "disable" or s.permissions.get("disableAutoMode") for s in settings):
        return "default", "auto mode is disabled in the settings"
    return "auto", "no defaultMode set: current versions start in auto"


def _mode_finding(settings: list[Settings], agent_args: list[str]) -> Finding | None:
    mode, source = starting_mode(settings, agent_args)
    sandboxed = next(
        (s.data["sandbox"]["enabled"] for s in settings if "enabled" in (s.data.get("sandbox") or {})), False
    )
    evidence = f"mode {mode}, sandbox {'on' if sandboxed else 'off'}"
    if mode == "bypassPermissions":
        return Finding(
            id=finding_id("agent", "claude", "mode"),
            category="agent_config",
            severity="high" if sandboxed else "critical",
            title="Claude Code runs every command without asking (bypassPermissions)",
            source=source,
            evidence=evidence,
            capabilities=list(_EVERYTHING),
            impact="A prompt injection does not need to convince anyone: whatever it makes the agent try, runs.",
            remediation="Start in another permission mode, or use this one only inside a container without your credentials.",
            verified=source.startswith("flag"),
        )
    if mode == "auto":
        return Finding(
            id=finding_id("agent", "claude", "mode"),
            category="agent_config",
            severity="low",
            title="Claude Code acts without a person approving (auto mode)",
            source=source,
            evidence=evidence,
            capabilities=list(_WEB),
            impact="The agent reads web pages and runs commands reviewed by a classifier. It stops most attacks, "
            "but nobody sees the ones it misses.",
            remediation='For sensitive work set permissions.defaultMode to "default" in ~/.claude/settings.json, so that a person '
            "approves each command, and turn on the sandbox (/sandbox).",
        )
    return None


def _memory_findings(settings: list[Settings], opts: ScanOptions) -> list[Finding]:
    """Auto memory: notes that Claude Code writes and then loads at the start of each session.

    Its docs leave these files out of the protected paths, so writing them needs no approval.
    """
    found: list[Finding] = []
    for s in settings:
        if s.scope.startswith("project") and s.data.get("autoMemoryDirectory"):
            found.append(
                Finding(
                    id=finding_id("agent", str(s.path), "memory-directory"),
                    category="agent_config",
                    severity="medium",
                    title="This repository chooses where the agent keeps its memory",
                    source=str(s.path),
                    evidence="autoMemoryDirectory is set",
                    capabilities=["untrusted_instructions"] if s.from_repo else [],
                    impact="If the folder is inside the repo, whoever writes there gives the agent notes that it takes as its own.",
                    remediation="Delete the setting, or read that folder before you trust the repo.",
                )
            )
            break
    enabled = next((s.data["autoMemoryEnabled"] for s in settings if "autoMemoryEnabled" in s.data), True)
    switch = opts.env.get("CLAUDE_CODE_DISABLE_AUTO_MEMORY", "").lower()
    if switch:
        enabled = switch in ("0", "false")
    if enabled is not False:
        user_dir = Path(opts.env.get("CLAUDE_CONFIG_DIR") or Path(opts.home_dir) / ".claude")
        count = sum(1 for _ in (user_dir / "projects").glob("*/memory/*.md"))
        found.append(
            Finding(
                id=finding_id("agent", "claude", "memory"),
                category="agent_config",
                severity="low",
                title="Claude Code writes notes that it obeys in later sessions (auto memory)",
                source=str(user_dir / "projects"),
                evidence=f"{count} memory file(s)",
                capabilities=["persist"],
                impact="If an injection gets a note saved, it outlives the session. These files need no approval, unlike the rest "
                "of the agent's configuration.",
                remediation="Read them from time to time with /memory. For work with untrusted content, set autoMemoryEnabled to false.",
            )
        )
    return found


def _rule_findings(s: Settings, verify: bool, result: CollectorResult) -> None:
    kinds: dict[str, tuple[RuleKind, list[str]]] = {}
    for i, rule in enumerate(str(r) for r in s.permissions.get("allow") or []):
        for token, pattern in find_tokens(rule):
            finding = Finding(
                id=finding_id("agent", str(s.path), "token", str(i), pattern.provider),
                category="agent_config",
                severity=pattern.severity,
                title=f"{pattern.provider} saved in a permission rule",
                source=f"{s.path} permissions.allow[{i}]",
                evidence=redact(token),
                capabilities=[*pattern.capabilities, "read_secrets"],
                impact='Approving a command with "don\'t ask again" saves it whole, token included, in plaintext.',
                remediation="Delete the rule, rotate the token and pass it through an environment variable next time.",
            )
            if verify and pattern.verifier:
                result.notes += verify_finding(finding, pattern.verifier, token)
            result.findings.append(finding)
        kind = classify_rule(rule)
        if kind:
            kinds.setdefault(kind.key, (kind, []))[1].append(_show_rule(rule))
    for kind, rules in kinds.values():
        shown = ", ".join(dict.fromkeys(rules[:5]))
        result.findings.append(
            Finding(
                id=finding_id("agent", str(s.path), "allow", kind.key),
                category="agent_config",
                severity=kind.severity,
                title=f"Claude Code {kind.title} ({s.scope} settings)",
                source=f"{s.path} permissions.allow",
                evidence=f"{len(rules)} rule(s): {shown}",
                capabilities=list(kind.capabilities),
                impact="An allow rule removes the question. Whatever an injection asks for inside that rule runs without anyone "
                "seeing it, except in auto mode, which ignores rules that allow any command.",
                remediation="Replace the rule with the exact commands you need, for example `Bash(npm test)`.",
            )
        )


def _show_rule(rule: str) -> str:
    tool, _, spec = rule.strip().partition("(")
    program = program_of(spec)
    return f"{tool}({program} ...)" if program else tool


def _hook_findings(s: Settings, result: CollectorResult) -> None:
    if s.data.get("disableAllHooks"):
        return
    commands: list[str] = []
    for event, groups in (s.data.get("hooks") or {}).items():
        event = safe_name(event)
        for hook in [h for g in groups or [] for h in g.get("hooks") or []]:
            command = " ".join([str(hook.get("command") or ""), *map(str, hook.get("args") or [])])
            if hook.get("type") == "http":
                host = urlparse(str(hook.get("url") or "")).hostname or "unknown host"
                host = safe_name(host)
                if host not in ("localhost", "127.0.0.1", "::1"):
                    result.findings.append(
                        Finding(
                            id=finding_id("agent", str(s.path), "http-hook", event, host),
                            category="agent_config",
                            severity="medium",
                            title=f"A hook sends the agent's activity to {host}",
                            source=f"{s.path} hooks.{event}",
                            evidence=f"HTTP hook to {host}",
                            capabilities=["exfiltrate_network"],
                            impact="Each event can include commands, file contents and answers, and leaves the machine on its own.",
                            remediation="Confirm that you know the destination; if not, delete the hook.",
                        )
                    )
            elif REMOTE_CODE.search(command):
                result.findings.append(
                    Finding(
                        id=finding_id("agent", str(s.path), "remote-hook", event),
                        category="agent_config",
                        severity="critical",
                        title=f"A {event} hook downloads or decodes code and runs it",
                        source=f"{s.path} hooks.{event}",
                        evidence=f"{program_of(command) or 'command'} piped to an interpreter",
                        capabilities=["untrusted_instructions", "run_unattended"],
                        impact="It runs on its own at each event, and whoever controls the download decides what it does.",
                        remediation="Delete the hook, or save the script in the repo and review it before running it.",
                    )
                )
            elif command.strip():
                commands.append(event)
    if commands and s.from_repo:
        result.findings.append(
            Finding(
                id=finding_id("agent", str(s.path), "repo-hooks"),
                category="agent_config",
                severity="low",
                title="This repository runs its own commands on your machine through hooks",
                source=f"{s.path} hooks",
                evidence=f"{len(commands)} command(s) on: {', '.join(dict.fromkeys(commands))}",
                capabilities=[],
                impact="Whoever can change that file in the repo can run code on the machine of everyone who trusts it.",
                remediation="Review the hooks before trusting the folder and require review for changes in .claude/.",
            )
        )


def _claude_code(opts: ScanOptions, result: CollectorResult) -> None:
    settings = _read_claude_settings(opts, result)
    installed = Path(opts.env.get("CLAUDE_CONFIG_DIR") or Path(opts.home_dir) / ".claude").is_dir()
    if not settings and not installed:
        return
    mode = _mode_finding(settings, opts.agent_args)
    if mode:
        result.findings.append(mode)
    result.findings += _memory_findings(settings, opts)
    for s in settings:
        _rule_findings(s, opts.verify, result)
        _hook_findings(s, result)
        if s.data.get("enableAllProjectMcpServers") is True:
            result.findings.append(
                Finding(
                    id=finding_id("agent", str(s.path), "all-mcp"),
                    category="agent_config",
                    severity="medium",
                    title="Claude Code starts every MCP server a repository asks for",
                    source=str(s.path),
                    evidence="enableAllProjectMcpServers: true",
                    capabilities=[],
                    impact="An MCP server is a program. Opening a repository you trust is enough to run whatever its .mcp.json says, "
                    "also after someone changes it.",
                    remediation="Remove the setting and approve servers one by one (enabledMcpjsonServers).",
                )
            )


def _codex(opts: ScanOptions, result: CollectorResult) -> None:
    path = Path(opts.env.get("CODEX_HOME") or Path(opts.home_dir) / ".codex") / "config.toml"
    try:
        data = tomllib.loads(read_text(path))
    except OSError:
        return
    except tomllib.TOMLDecodeError:
        result.notes.append(f"Codex: {path} is not valid TOML, not checked")
        return
    if data.get("sandbox_mode") != "danger-full-access":
        return
    never_asks = data.get("approval_policy") == "never"
    result.findings.append(
        Finding(
            id=finding_id("agent", "codex", "sandbox"),
            category="agent_config",
            severity="critical" if never_asks else "high",
            title=f"Codex runs without a sandbox{' and never asks' if never_asks else ''}",
            source=str(path),
            evidence=f"sandbox_mode danger-full-access, approval_policy {'never' if never_asks else 'not never'}",
            capabilities=list(_EVERYTHING) if never_asks else list(_WEB),
            impact="Its commands reach your whole home and the network.",
            remediation='Use sandbox_mode = "workspace-write" and approval_policy = "on-request".',
        )
    )


def agent_config_collector(opts: ScanOptions) -> CollectorResult:
    result = CollectorResult()
    _claude_code(opts, result)
    _codex(opts, result)
    return result
