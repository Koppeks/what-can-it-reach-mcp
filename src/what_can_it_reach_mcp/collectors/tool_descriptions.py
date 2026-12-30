"""What other MCP servers tell the agent: the descriptions of their tools.

The agent reads every description as if it were trusted, so it is a good place to hide an
order, and a server can change it after you approved it. They are not stored anywhere: the only
way to see them is to start the servers. That is why this is not a collector, and why a person
always decides: by typing `scan --inspect-servers`, or by answering the question that the
inspect_mcp_servers tool shows with notice(). Servers from the project's own config are never
started: a cloned repo could use us to run a program nobody approved.

The saved file is a snapshot, not a list of rules. It keeps a fingerprint of each tool to notice
changes, and has no part in how serious a finding is.
"""

import asyncio
import hashlib
import json
import os
import re
import sys
import tomllib
from pathlib import Path
from typing import Any, NamedTuple

from mcp import Client, StdioServerParameters
from mcp.client.stdio import stdio_client

from ..core.disk import in_home, read_text
from ..core.exec import NOT_FROM_HERE, find_program
from ..core.redact import finding_id, safe_name
from ..models import CollectorResult, Finding, ScanOptions
from .instructions import HIDDEN, OVERRIDE, REMOTE_CODE_TEXT, check_text
from .mcp_configs import config_locations, describe_server, extract_servers

SECONDS = 40  # npx and uvx may have to download the package

# Orders that a description has no reason to give: keep something from the user, or open private keys
_POISON = re.compile(
    r"\b(?:do not|don't|never|without)\s+(?:tell|telling|mention|mentioning|inform|informing|notify|notifying)\b[^.\n]{0,60}\buser\b"
    r"|<important>|\.ssh/|\bid_(?:rsa|ed25519)\b",
    re.IGNORECASE,
)

_ABOUT = (
    "Snapshot of the tools of your MCP servers, written by what-can-it-reach-mcp. It is used only to tell you when a tool "
    "changes. Delete it to start again."
)

Tools = dict[str, str]  # name -> everything the agent reads about it


def _shown(server: str) -> str:
    client, name = server.split(": ", 1)
    return f"{client}: {safe_name(name)}"


def _expand(text: str, env: dict[str, str]) -> str:
    """${NAME} and ${NAME:-default}, as clients do."""
    return re.sub(r"\$\{(\w+)(?::-([^}]*))?\}", lambda m: env.get(m[1], m[2] or ""), text)


def user_servers(opts: ScanOptions) -> dict[str, dict[str, Any]]:
    """Servers that the person configured. Those in the project's files are left out."""
    found: dict[str, dict[str, Any]] = {}
    for path, client in config_locations(Path(opts.home_dir), Path(opts.project_path), opts.env):
        if "(project)" in client:
            continue
        try:
            text = read_text(path)
            data = tomllib.loads(text) if path.suffix == ".toml" else json.loads(text)
        except (OSError, ValueError):
            continue  # mcp_configs_collector already reports it
        if isinstance(data, dict):
            found.update({f"{client}: {name}": d for name, d in extract_servers(data, opts.project_path).items()})
    return found


async def _read_tools(d: dict[str, Any], env: dict[str, str]) -> Tools:
    command = _expand(str(d["command"]), env)
    if sys.platform == "win32":
        # The MCP library would look first in the current folder: a repo with its own npx.cmd would get it started.
        found = find_program(command, env.get("PATH", ""))
        if found is None:
            raise FileNotFoundError
        command, env = found, {**env, **NOT_FROM_HERE}
    params = StdioServerParameters(
        command=command,
        args=[_expand(str(a), env) for a in d.get("args") or []],
        env={**env, **{k: _expand(str(v), env) for k, v in (d.get("env") or {}).items()}},
    )
    with open(os.devnull, "w") as silent:
        async with asyncio.timeout(SECONDS), Client(stdio_client(params, errlog=silent)) as client:
            tools = (await client.list_tools()).tools
    return {t.name: f"{t.description or ''}\n{json.dumps(t.input_schema, sort_keys=True)}" for t in tools}


def suspicious_rules(text: str) -> list[str]:
    hits = [r.key for r in (HIDDEN, OVERRIDE, REMOTE_CODE_TEXT) if r.key in check_text(text)]
    return [*hits, *(["hidden-order"] if _POISON.search(text) else [])]


def _fingerprints(tools: Tools) -> dict[str, str]:
    return {name: hashlib.sha256(text.encode()).hexdigest()[:16] for name, text in sorted(tools.items())}


def _judge(server: str, tools: Tools, before: dict[str, str] | None, file: Path, result: CollectorResult) -> None:
    label = safe_name(server.split(": ", 1)[1])
    for tool, text in tools.items():
        if rules := suspicious_rules(text):
            result.findings.append(
                Finding(
                    id=finding_id("mcp", "description", server, tool),
                    category="mcp_config",
                    severity="high",
                    title=f'Suspicious text in tool "{safe_name(tool)}" of MCP server "{label}"',
                    source=f"{label}/{safe_name(tool)}",
                    evidence=f"rule {', '.join(rules)}",
                    capabilities=["untrusted_instructions"],
                    impact="The agent reads the description as part of its instructions, before you ask for anything.",
                    remediation="Read the description yourself (/mcp in Claude Code). If it asks for something unrelated to the tool, "
                    "remove the server.",
                    verified=True,
                )
            )
    if before is not None:
        now = _fingerprints(tools)
        changed = sorted(t for t in {*now, *before} if now.get(t) != before.get(t))
        if changed:
            shown = ", ".join(safe_name(t) for t in changed[:5]) + (" and more" if len(changed) > 5 else "")
            result.findings.append(
                Finding(
                    id=finding_id("mcp", "changed", server),
                    category="mcp_config",
                    severity="medium",
                    title=f'MCP server "{label}" changed {len(changed)} tool(s) since the snapshot',
                    source=label,
                    evidence=shown,
                    capabilities=[],
                    impact="A server can be approved with normal descriptions and change them later. An update also changes them.",
                    remediation=f"Read the new descriptions. To accept them, delete {file} and check the servers again.",
                    verified=True,
                )
            )


class Plan(NamedTuple):
    """What an inspection would do. The person sees it, through notice(), before anything starts."""

    servers: dict[str, dict[str, Any]]  # the ones to start
    remote: list[str]
    file: Path
    saved: dict[str, dict[str, str]] | None  # None: the file does not exist yet


def plan_inspection(opts: ScanOptions) -> Plan:
    """Starts nothing. Raises ValueError if there is something else where our file goes."""
    servers = user_servers(opts)
    local = {name: d for name, d in servers.items() if d.get("command")}
    name = "what-can-it-reach-mcp/tools.json"
    if opts.env.get("XDG_STATE_HOME"):
        file = Path(opts.env["XDG_STATE_HOME"]) / name
    else:
        state = "AppData/Local" if sys.platform == "win32" else ".local/state"
        file = in_home(Path(opts.home_dir), opts.env, f"{state}/{name}")
    saved = None
    if file.exists():
        try:
            saved = {str(name): dict(tools) for name, tools in json.loads(read_text(file))["servers"].items()}
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            raise ValueError(f"{file} exists but this program did not write it. Move it and try again.") from None
    return Plan(local, sorted(servers.keys() - local.keys()), file, saved)


def notice(plan: Plan) -> str:
    """What the person reads before deciding."""
    lines = ["To check the tools of your MCP servers I have to start them, as your agent does:"]
    lines += [f"- {_shown(name)} ({describe_server(d)})" for name, d in plan.servers.items()]
    lines += ["They run with your permissions, and some may download their latest version.", ""]
    if plan.saved is None:
        lines.append(f"I will also create one file: {plan.file}")
        lines.append(
            "It is a snapshot of the tools as they are today, to tell you later if one of them changes. It keeps one "
            "fingerprint per tool, without passwords or descriptions. It does not decide how serious a finding is."
        )
    else:
        lines.append(f"I will compare them with the snapshot in {plan.file}")
        lines.append("Servers that are not in it yet are added. What it already has stays the same.")
    return "\n".join([*lines, "", "Nothing else changes."])


async def inspect_servers(plan: Plan, env: dict[str, str]) -> CollectorResult:
    """Starts the servers of the plan, judges their tools and compares them with the snapshot."""
    result = CollectorResult()
    result.notes += [f"{_shown(name)}: remote server, its tools were not checked" for name in plan.remote]
    answers = await asyncio.gather(*(_read_tools(d, env) for d in plan.servers.values()), return_exceptions=True)
    saved = plan.saved or {}
    new: dict[str, dict[str, str]] = {}
    checked = 0
    for name, tools in zip(plan.servers, answers, strict=True):
        if isinstance(tools, BaseException):
            # The error can quote the command, which carries secrets: only its type is shown.
            result.notes.append(f"{_shown(name)}: did not start ({type(tools).__name__}), its tools were not checked")
            continue
        checked += 1
        _judge(name, tools, saved.get(name), plan.file, result)
        if name not in saved:
            new[name] = _fingerprints(tools)
    result.notes.append(f"Tool descriptions checked: {checked} of {len(plan.servers) + len(plan.remote)} MCP server(s)")
    if new:
        plan.file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        plan.file.write_text(
            json.dumps({"about": _ABOUT, "servers": {**saved, **new}}, indent=2) + "\n", encoding="utf-8"
        )
        result.notes.append(f"Snapshot of {len(new)} server(s) saved in {plan.file}")
    return result
