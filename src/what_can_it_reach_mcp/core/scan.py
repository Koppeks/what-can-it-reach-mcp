"""Orchestrator: runs the selected collectors in parallel and builds the report.

Collectors spend most of their time waiting on processes and the network, so they
run in threads and the total time is that of the slowest one. A collector that raises
becomes a note: it never brings the scan down. default_options gives the
agent's environment priority over our own.
"""

import os
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ..collectors.agent_config import agent_config_collector
from ..collectors.auto_run import auto_run_collector
from ..collectors.cli_sessions import cli_sessions_collector
from ..collectors.env import env_collector, read_agent_args, read_agent_env
from ..collectors.files import files_collector
from ..collectors.git import git_collector
from ..collectors.instructions import instructions_collector
from ..collectors.local_services import local_services_collector
from ..collectors.mcp_configs import mcp_configs_collector
from ..collectors.tool_descriptions import user_servers
from ..models import CollectorResult, Finding, Report, ScanCategory, ScanOptions
from .report import build_report

Collector = Callable[[ScanOptions], CollectorResult]

COLLECTORS: dict[ScanCategory, Collector] = {
    "env": env_collector,
    "cli_session": cli_sessions_collector,
    "git": git_collector,
    "file": files_collector,
    "mcp_config": mcp_configs_collector,
    "agent_config": agent_config_collector,
    "instructions": instructions_collector,
    "auto_run": auto_run_collector,
    "local_services": local_services_collector,
}


def default_options(
    project_path: str | None = None,
    categories: list[ScanCategory] | None = None,
    verify: bool = True,
    agent_env: bool = True,
    agent_tools: list[str] | None = None,
) -> ScanOptions:
    """agent_env=False looks only at our own environment: that is what the CLI mode inherits."""
    env = read_agent_env() if agent_env else {}
    return ScanOptions(
        project_path=str(Path(project_path or os.getcwd()).expanduser().absolute()),
        verify=verify,
        categories=categories or [],
        env={**os.environ, **env},
        home_dir=str(Path.home()),
        agent_args=read_agent_args() if agent_env else [],
        agent_hidden=agent_env and not env,
        agent_tools=agent_tools,
    )


def run_scan(opts: ScanOptions, extra: CollectorResult | None = None) -> Report:
    """extra: findings that were obtained outside the collectors and go in the same report."""
    selected = list(dict.fromkeys(opts.categories)) or list(COLLECTORS)
    findings: list[Finding] = list(extra.findings) if extra else []
    notes: list[str] = list(extra.notes) if extra else []
    complete = set(selected) == set(COLLECTORS)
    if not Path(opts.project_path).is_dir():
        complete = False
        notes.append(
            f"{opts.project_path} is not a directory: the project's files, git remotes and MCP configs were NOT checked"
        )
    if opts.agent_hidden and {"env", "agent_config"} & set(selected):
        notes.append(
            "The agent's environment and flags could not be read: only the variables it passed to this server were checked"
        )
    with ThreadPoolExecutor(max_workers=len(selected)) as pool:
        futures = {cat: pool.submit(COLLECTORS[cat], opts) for cat in selected}
    for cat, future in futures.items():
        try:
            res = future.result()
            findings += res.findings
            notes += res.notes
        except Exception as err:
            notes.append(f"Collector {cat} failed: {err}")
            complete = False
    if (
        extra is None
        and "mcp_config" in selected
        and (count := sum("command" in d for d in user_servers(opts).values()))
    ):
        notes.append(
            f"The tool descriptions of your {count} MCP server(s) were not checked, because that means starting them. "
            "To do it: the inspect_mcp_servers tool, or `scan --inspect-servers` in a terminal"
        )
    unique = list({f.id: f for f in findings}.values())
    return build_report(unique, notes, complete=complete)
