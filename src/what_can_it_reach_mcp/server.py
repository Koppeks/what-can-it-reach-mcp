"""MCP server: exposes the scanner as tools, a resource and a prompt.

scan_blast_radius returns two views of the same report: a Markdown summary in
`content` (what the model reads, kept short so it does not fill its context) and the
full Report in `structured_content`, validated against the outputSchema the SDK
publishes from the Annotated[CallToolResult, Report] type. The server is stateless:
explain_finding scans again and finds the finding because ids are deterministic.
Tool and parameter descriptions are the only thing the model sees: they are part of
the product, not comments.
"""

import json
from importlib.metadata import version
from typing import Annotated, Literal, get_args

from mcp.server.mcpserver import AcceptedElicitation, Context, Elicit, ElicitationResult, MCPServer, Resolve
from mcp.types import CallToolResult, TextContent, ToolAnnotations
from pydantic import BaseModel, Field

from .collectors.token_patterns import TOKEN_PATTERNS
from .collectors.tool_descriptions import Plan, inspect_servers, notice, plan_inspection
from .core.report import render_markdown
from .core.scan import default_options, run_scan
from .models import Finding, Report, ScanCategory

VERSION = version("what-can-it-reach-mcp")

mcp = MCPServer(
    name="what-can-it-reach-mcp",
    version=VERSION,
    instructions="Audits what this AI agent can access (tokens, CLI sessions, git, files, other MCP servers), what it can do "
    "without approval, and how exposed it is to prompt injection. "
    "Never returns secret values. Start with scan_blast_radius. When the user asks to check or review their MCP servers, "
    "connections or connectors, whether they connect is only part of the answer: use scan_blast_radius with categories "
    '["mcp_config"] for what they can do and how they are installed, and then inspect_mcp_servers for what their tools say.',
)


@mcp.tool(
    title="Scan the agent's blast radius",
    annotations=ToolAnnotations(
        read_only_hint=True,
        open_world_hint=True,
        idempotent_hint=True,
    ),
)
def scan_blast_radius(
    project_path: Annotated[
        str | None,
        Field(description="Absolute path of the project to scan. Defaults to the server's current directory."),
    ] = None,
    categories: Annotated[
        list[ScanCategory] | None,
        Field(description="Limit the scan to these categories. Defaults to all of them."),
    ] = None,
    verify: Annotated[
        bool,
        Field(
            description="If true, checks each token against its issuer's official API to learn whether it is active and "
            "which scopes it has, and tries a git push --dry-run. If false, no token is sent and git remotes are not contacted; "
            "installed CLIs (gh, aws, kubectl) may still contact their own service to report the session."
        ),
    ] = True,
    agent_tools: Annotated[
        list[str] | None,
        Field(
            description="Names of the MCP servers, connectors and web tools you have connected right now, for example "
            '["claude_ai_Gmail", "github", "WebFetch"]. Always fill it in: connectors and plugins are in no local config, so only '
            "you can see them. Names only, no arguments or data."
        ),
    ] = None,
) -> Annotated[CallToolResult, Report]:
    """Analyzes what the AI agent can access on this machine and project: tokens in environment variables and files,
    logged-in CLI sessions (gh, aws, gcloud, kubectl), the Docker socket, sudo, git push permissions, other
    configured MCP servers (mcp_config), what the agent runs without asking (agent_config), signs of malicious
    skills, memory or instruction files (instructions), code that runs by itself in the shell or the repo (auto_run),
    and local services without a password (local_services). Returns a risk score, the prompt injection exposure, toxic
    combinations and how to fix each finding. Use it when the user asks how exposed they are, to review their MCP servers or connections, whether a skill is
    safe, before granting the agent more permissions, or to audit their environment. Never returns secret values,
    only their location and a redacted version."""
    report = run_scan(default_options(project_path, categories, verify, agent_tools=agent_tools))
    return CallToolResult(
        content=[TextContent(type="text", text=render_markdown(report))],
        structured_content=report.model_dump(mode="json"),
    )


class ExplainResult(BaseModel):
    found: bool
    finding: Finding | None = None
    summary: str


@mcp.tool(title="Explain a finding", annotations=ToolAnnotations(read_only_hint=True, open_world_hint=True))
def explain_finding(
    finding_id: Annotated[str, Field(description="The 12-character id of a finding.")],
    project_path: Annotated[
        str | None, Field(description="Absolute path of the project. Use the same value as in scan_blast_radius.")
    ] = None,
    verify: Annotated[
        bool,
        Field(description="Use the same value as in scan_blast_radius: some findings only exist when it is true."),
    ] = True,
    agent_tools: Annotated[
        list[str] | None, Field(description="Use the same value as in scan_blast_radius, for the same reason.")
    ] = None,
) -> ExplainResult:
    """Returns the full detail of a finding by its id (from scan_blast_radius): what it is, why it is
    dangerous and how to fix it. Re-runs the scan, so it reflects the current state (if it was already
    fixed, it says the finding no longer exists)."""
    report = run_scan(default_options(project_path, verify=verify, agent_tools=agent_tools))
    f = next((x for x in report.findings if x.id == finding_id), None)
    if f is None:
        return ExplainResult(
            found=False,
            summary=f"No finding with id {finding_id} in this scan of {project_path or 'the current directory'} "
            f"(verify={verify}). It may already be fixed, or it came from a scan with another project_path or verify value.",
        )
    return ExplainResult(found=True, finding=f, summary=f"{f.title}. Impact: {f.impact} Remediation: {f.remediation}")


class Consent(BaseModel):
    start: bool = Field(
        title="Start them?", description="Yes: start these servers and save the snapshot. No: do nothing."
    )


class InspectResult(BaseModel):
    status: Literal["done", "declined", "cannot_ask", "nothing_to_start"]
    summary: str
    findings: list[Finding] = []
    notes: list[str] = []


def _plan(project_path: str | None) -> Plan:
    return plan_inspection(default_options(project_path))


def _can_ask(ctx: Context) -> bool:
    return bool(ctx.client_capabilities and ctx.client_capabilities.elicitation)


def _ask(ctx: Context, plan: Annotated[Plan, Resolve(_plan)]) -> Elicit[Consent] | Consent:
    """The question goes to the person, not to the model. If the plan changes meanwhile, it is asked again."""
    if not plan.servers or not _can_ask(ctx):
        return Consent(start=False)
    return Elicit(notice(plan), Consent)


@mcp.tool(
    title="Check the tools of other MCP servers",
    annotations=ToolAnnotations(
        read_only_hint=False, destructive_hint=False, idempotent_hint=True, open_world_hint=True
    ),
)
async def inspect_mcp_servers(
    ctx: Context,
    plan: Annotated[Plan, Resolve(_plan)],
    answer: Annotated[ElicitationResult[Consent], Resolve(_ask)],
    project_path: Annotated[
        str | None, Field(description="Absolute path of the project. Defaults to the server's current directory.")
    ] = None,
) -> InspectResult:
    """Looks for orders hidden in the tool descriptions of the user's MCP servers, and tells which tools changed since
    the last time. scan_blast_radius does not do this, because it means starting those servers. Use it when the user
    asks to check or review their MCP servers, connections or tools, whether they are safe, or whether they changed. Before it starts anything, the user
    gets a question with the servers it will start and the file it will write, and decides: tell them it is coming.
    It never starts the servers of a project's own config."""
    if not plan.servers:
        return InspectResult(status="nothing_to_start", summary="The user has no local MCP servers configured.")
    if not _can_ask(ctx):
        return InspectResult(
            status="cannot_ask",
            summary="This client cannot show questions to the user, so nothing was started. They can run "
            "`what-can-it-reach-mcp scan --inspect-servers` in a terminal.",
        )
    if not isinstance(answer, AcceptedElicitation) or not answer.data.start:
        return InspectResult(status="declined", summary="The user said no. Nothing was started or written.")
    result = await inspect_servers(plan, default_options(project_path).env)
    return InspectResult(
        status="done",
        summary=f"{len(result.findings)} finding(s) in the tools of {len(plan.servers)} MCP server(s).",
        findings=result.findings,
        notes=result.notes,
    )


@mcp.resource("what-can-it-reach://checks", title="Check catalog", mime_type="application/json")
def checks() -> str:
    """What what-can-it-reach-mcp checks, and the base severity of each check."""
    return json.dumps(
        {
            "token_patterns": [
                {"provider": p.provider, "severity": p.severity, "verifiable": p.verifier is not None}
                for p in TOKEN_PATTERNS
            ],
            "categories": list(get_args(ScanCategory)),
        },
        indent=2,
        ensure_ascii=False,
    )


@mcp.prompt(title="Audit my agent's access")
def audit_my_agent() -> str:
    """Runs the scan and builds a prioritized remediation plan."""
    return (
        "Use scan_blast_radius on this project. Then explain the 3 most serious issues in plain language "
        "and give me a remediation plan ordered from highest to lowest impact. Never show secret values. Reply in my language."
    )
