import json

import pytest
from mcp import Client

from what_can_it_reach_mcp import server
from what_can_it_reach_mcp.core.report import build_report
from what_can_it_reach_mcp.core.scan import COLLECTORS
from what_can_it_reach_mcp.server import mcp

from .test_report import make


@pytest.mark.anyio
async def test_tools_and_structured_content():
    async with Client(mcp) as client:
        tools = await client.list_tools()
        assert sorted(t.name for t in tools.tools) == ["explain_finding", "inspect_mcp_servers", "scan_blast_radius"]
        # What the server fills in by itself must not be offered to the model
        inspect = next(t for t in tools.tools if t.name == "inspect_mcp_servers")
        assert list(inspect.input_schema["properties"]) == ["project_path"]
        assert inspect.annotations.read_only_hint is False
        result = await client.call_tool("scan_blast_radius", {"verify": False, "categories": ["env"]})
        assert not result.is_error
        assert "risk_score" in result.structured_content


@pytest.mark.anyio
async def test_rejects_unknown_categories():
    async with Client(mcp) as client:
        result = await client.call_tool("scan_blast_radius", {"verify": False, "categories": ["package"]})
        assert result.is_error


@pytest.mark.anyio
async def test_explain_finds_what_the_scan_reported(monkeypatch):
    """git push findings only exist with verify=True: explain has to scan with the same value."""
    seen = []

    def fake_scan(opts):
        seen.append(opts.verify)
        return build_report([make(id="push00000000")] if opts.verify else [], [])

    monkeypatch.setattr(server, "run_scan", fake_scan)
    async with Client(mcp) as client:
        found = await client.call_tool("explain_finding", {"finding_id": "push00000000"})
        missing = await client.call_tool("explain_finding", {"finding_id": "push00000000", "verify": False})
    assert seen == [True, False]
    assert found.structured_content["found"] is True
    assert missing.structured_content["found"] is False


@pytest.mark.anyio
async def test_catalog_and_prompt():
    async with Client(mcp) as client:
        assert [str(r.uri) for r in (await client.list_resources()).resources] == ["what-can-it-reach://checks"]
        assert [p.name for p in (await client.list_prompts()).prompts] == ["audit_my_agent"]
    catalog = json.loads(server.checks())
    assert catalog["categories"] == list(COLLECTORS)


@pytest.mark.anyio
async def test_the_agent_reports_its_connectors():
    """The same ids have to exist when explain_finding scans again."""
    tools = {"verify": False, "agent_tools": ["claude_ai_Gmail"]}
    async with Client(mcp) as client:
        report = await client.call_tool("scan_blast_radius", {**tools, "categories": ["mcp_config"]})
        (gmail,) = [f for f in report.structured_content["findings"] if "claude_ai_Gmail" in f["title"]]
        found = await client.call_tool("explain_finding", {**tools, "finding_id": gmail["id"]})
    assert {"untrusted_content", "send_messages"} <= set(gmail["capabilities"])
    assert found.structured_content["found"] is True
