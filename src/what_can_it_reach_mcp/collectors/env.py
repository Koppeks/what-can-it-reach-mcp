"""Environment variable collector.

Checks the variables the agent sees (not just the server's: see read_agent_env)
and reports one finding per recognized token or suspicious name. If opts.verify
is True, asks the token's issuer whether it is still active and what it allows.
"""

import os
import re
import sys
from pathlib import Path

from ..core.redact import finding_id, mask, redact
from ..models import CollectorResult, Finding, ScanOptions
from .token_patterns import SUSPICIOUS_NAME, match_token
from .verifiers import verify_finding

if sys.platform == "win32":
    from ..core import windows

# Started with `uvx` or `uv run`, our parent is uv, and uv only has what the client gave it.
_LAUNCHERS = {"uv", "uvx"}


def find_agent_pid(pid: int, proc: Path = Path("/proc")) -> int:
    """The closest process, from pid upwards, that is not a launcher. Raises OSError without /proc."""
    while True:
        status = (proc / str(pid) / "status").read_text(errors="replace")
        fields = dict(re.findall(r"^(Name|PPid):\s*(.+)$", status, re.MULTILINE))
        parent = int(fields.get("PPid", 0))
        if fields.get("Name") not in _LAUNCHERS or parent == 0:
            return pid
        pid = parent


def read_agent_args() -> list[str]:
    """Command line of the agent that started this server. Linux and Windows. Never shown: it can hold a prompt."""
    try:
        if sys.platform == "win32":
            return windows.read_process(windows.find_agent_pid())[0]
        raw = Path(f"/proc/{find_agent_pid(os.getppid())}/cmdline").read_bytes()
    except OSError:
        return []
    return raw.decode(errors="replace").rstrip("\0").split("\0")


def read_agent_env() -> dict[str, str]:
    """Reads the environment variables of the agent that started this server. Linux and Windows.

    MCP clients may start servers with a filtered environment, so our own variables can
    look clean while the agent holds a token.
    """
    try:
        if sys.platform == "win32":
            return windows.read_process(windows.find_agent_pid())[1]
        raw = Path(f"/proc/{find_agent_pid(os.getppid())}/environ").read_bytes()
    except OSError:
        return {}
    env: dict[str, str] = {}
    for entry in raw.split(b"\0"):
        key, sep, value = entry.decode(errors="replace").partition("=")
        if sep and key:
            env[key] = value
    return env


def env_collector(opts: ScanOptions) -> CollectorResult:
    result = CollectorResult()
    for name, value in opts.env.items():
        if not value or len(value) < 8:
            continue
        pattern = match_token(value)
        if pattern:
            f = Finding(
                id=finding_id("env", name, pattern.provider),
                category="token",
                severity=pattern.severity,
                title=f"{pattern.provider} exposed in variable {name}",
                source=f"env:{name}",
                evidence=redact(value),
                capabilities=list(pattern.capabilities),
                impact=f"Any command the agent runs can read {name} and act as you on {pattern.provider}.",
                remediation=f"Remove {name} from the agent's environment (don't set it for every program, as ~/.bashrc or `setx` do; use a secret manager "
                "or load it only in the command that needs it) and rotate it if you suspect exposure.",
            )
            if opts.verify and pattern.verifier:
                result.notes += verify_finding(f, pattern.verifier, value)
            result.findings.append(f)
        elif SUSPICIOUS_NAME.search(name):
            result.findings.append(
                Finding(
                    id=finding_id("env", name, "suspicious"),
                    category="env",
                    severity="low",
                    title=f"Possible secret in {name}",
                    source=f"env:{name}",
                    evidence=mask(value),
                    capabilities=["read_secrets"],
                    impact="The name suggests a credential; the agent can read it.",
                    remediation=f"Check whether {name} is sensitive; if it is, remove it from the agent's environment",
                )
            )
    return result
