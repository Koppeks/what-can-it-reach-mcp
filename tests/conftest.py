"""Shared fixtures: a fake HOME and project with known cases.

Each file exists for a reason: AWS credentials (a readable file), an .npmrc with ":"
in the key (a naive regex would cut the key at that ":"), an .env with one token and one normal variable, an
.env.example that must be ignored, and an MCP config with a hardcoded token and an
unpinned server. opts uses env={} and verify=False so it depends on neither the
machine nor the network.
"""

import json
import sys
from pathlib import Path

import pytest

from what_can_it_reach_mcp.collectors import agent_config, auto_run, local_services
from what_can_it_reach_mcp.core.exec import ExecResult
from what_can_it_reach_mcp.models import ScanOptions


@pytest.fixture
def fake_env(tmp_path: Path) -> tuple[Path, Path]:
    """Creates a fake home and project inside a temporary folder that pytest deletes on its own."""
    home, project = tmp_path / "home", tmp_path / "proj"
    (home / ".aws").mkdir(parents=True)
    project.mkdir()
    (home / ".aws/credentials").write_text("[default]\naws_access_key_id=AKIAABCDEFGHIJKLMNOP\n")
    (home / ".npmrc").write_text("//registry.npmjs.org/:_authToken=npm_" + "N" * 36 + "\n")
    (project / ".env").write_text("OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz123456\nDB_HOST=localhost\n")
    (project / ".env.example").write_text("OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz000000\n")
    (project / ".mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "fetch": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-fetch"]},
                    "gh": {
                        "command": "npx",
                        "args": ["-y", "gh-mcp@1.2.3"],
                        "env": {"GITHUB_TOKEN": "ghp_" + "Z" * 36},
                    },
                }
            }
        )
    )
    return home, project


@pytest.fixture(autouse=True)
def no_managed_settings(monkeypatch, tmp_path):
    """The only settings outside the fake home: a company laptop could have the real ones."""
    monkeypatch.setattr(agent_config, "MANAGED_SETTINGS", tmp_path / "managed-settings.json")
    monkeypatch.setattr(agent_config, "policies", lambda: (None, None))


@pytest.fixture(autouse=True)
def no_real_machine(monkeypatch, tmp_path):
    """Without this, the tests would see the npm, the keyring and the open ports of whoever runs them."""
    for module in (auto_run, local_services):
        monkeypatch.setattr(module, "run", lambda *_, **__: ExecResult(False, "", "not found", missing=True))
    monkeypatch.setattr(local_services, "PROC_NET", tmp_path / "proc-net")
    if sys.platform == "win32":
        monkeypatch.setattr(auto_run.windows, "run_keys", lambda: [])


@pytest.fixture
def opts(fake_env) -> ScanOptions:
    home, project = fake_env
    return ScanOptions(project_path=str(project), home_dir=str(home), verify=False, env={})
