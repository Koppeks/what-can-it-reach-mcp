"""Entry point of the what-can-it-reach-mcp command (defined in [project.scripts]).

Without arguments it starts the MCP server over stdio, where stdout belongs to the
protocol. `scan` runs the same scan once and prints the report, for terminals and CI.
"""

import argparse
import asyncio
import io
import os
import shutil
import sys

from .collectors.tool_descriptions import inspect_servers, notice, plan_inspection
from .core.report import SEVERITY_ORDER, render_markdown
from .core.scan import default_options, run_scan
from .core.terminal import for_terminal
from .server import VERSION, mcp

if sys.platform == "win32":
    from .core import windows


def _colors() -> bool:
    return not os.environ.get("NO_COLOR") and (sys.platform != "win32" or windows.use_colors())


def _scan(args: argparse.Namespace) -> int:
    for stream in (sys.stdout, sys.stderr):
        # In a file or a pipe, Windows uses an old encoding that does not have the arrows of the report.
        if isinstance(stream, io.TextIOWrapper) and not stream.isatty():
            stream.reconfigure(encoding="utf-8")
    opts = default_options(args.project_path, verify=not args.no_verify, agent_env=False)
    extra = None
    if args.inspect_servers:
        try:
            plan = plan_inspection(opts)
            if plan.servers:
                print(notice(plan), end="\n\n", file=sys.stderr)
            extra = asyncio.run(inspect_servers(plan, opts.env))
        except (OSError, ValueError) as err:
            print(f"Could not check the MCP servers: {err}", file=sys.stderr)
            return 2
    report = run_scan(opts, extra)
    text = report.model_dump_json(indent=2) if args.json else render_markdown(report)
    if sys.stdout.isatty() and not args.json:
        width = min(shutil.get_terminal_size().columns, 100)
        text = for_terminal(text, width, color=_colors())
    print(text)
    if args.fail_on:
        limit = SEVERITY_ORDER.index(args.fail_on)
        if any(SEVERITY_ORDER.index(f.severity) <= limit for f in report.findings):
            return 1
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="what-can-it-reach-mcp",
        description="Audits what your AI agent can actually reach. Without a command, starts the MCP server over stdio.",
    )
    parser.add_argument("--version", action="version", version=VERSION)
    commands = parser.add_subparsers(dest="command")
    scan = commands.add_parser("scan", help="scan once, print the report and exit")
    scan.add_argument("project_path", nargs="?", help="project to scan (default: current directory)")
    scan.add_argument("--json", action="store_true", help="print the full report as JSON")
    scan.add_argument(
        "--no-verify", action="store_true", help="do not send tokens to their issuers or contact git remotes"
    )
    scan.add_argument(
        "--inspect-servers",
        action="store_true",
        help="also start your own MCP servers (never the project's) to check the descriptions of their tools, "
        "and tell which ones changed since the last time",
    )
    scan.add_argument(
        "--fail-on",
        choices=[s for s in SEVERITY_ORDER if s != "info"],
        metavar="SEVERITY",
        help="exit with code 1 if there is a finding of this severity or worse (critical, high, medium, low)",
    )
    args = parser.parse_args()

    if args.command == "scan":
        sys.exit(_scan(args))
    print(f"what-can-it-reach-mcp {VERSION} listening on stdio", file=sys.stderr)
    mcp.run()
