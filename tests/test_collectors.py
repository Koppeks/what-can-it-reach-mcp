import json
import subprocess
import sys
from pathlib import Path

import pytest

from what_can_it_reach_mcp.collectors import cli_sessions, verifiers
from what_can_it_reach_mcp.collectors.env import env_collector, find_agent_pid
from what_can_it_reach_mcp.collectors.files import files_collector
from what_can_it_reach_mcp.collectors.git import git_collector, strip_credentials
from what_can_it_reach_mcp.collectors.mcp_configs import (
    classify_server,
    extract_servers,
    find_image,
    find_package,
    is_image_pinned,
    is_pinned,
    mcp_configs_collector,
)
from what_can_it_reach_mcp.core.exec import ExecResult, run


def test_files_detects_aws_env_ignores_example(opts):
    titles = [f.title for f in files_collector(opts).findings]
    assert "The agent can read AWS credentials (~/.aws/credentials)" in titles
    assert titles.count("OpenAI API key in .env") == 1
    assert not any(".env.example" in t for t in titles)


def test_files_detects_token_in_npmrc(opts):
    titles = [f.title for f in files_collector(opts).findings]
    assert "npm token in ~/.npmrc" in titles


def test_env_never_leaks_secrets(opts):
    secret = "ghp_" + "S" * 36
    res = env_collector(opts.model_copy(update={"env": {"GITHUB_TOKEN": secret}}))
    assert secret not in res.model_dump_json()
    assert res.findings[0].severity == "high"


def test_mcp_configs(opts):
    titles = [f.title for f in mcp_configs_collector(opts).findings]
    assert any(t.startswith("GitHub token hardcoded") for t in titles)
    assert any('"fetch" is installed without a pinned version' in t for t in titles)
    assert not any('"gh" is installed without a pinned version' in t for t in titles)


def test_strip_credentials():
    assert strip_credentials("https://u:ghp_x@github.com/a/b.git") == ("https://***@github.com/a/b.git", True)
    assert strip_credentials("git@github.com:a/b.git")[1] is False


def test_github_cli(opts):
    fake_home = Path(opts.home_dir)
    fake_body_token = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    (fake_home / ".config/gh/").mkdir(parents=True)
    with open(f"{fake_home}/.config/gh/hosts.yml", "w+") as file:
        file.write(f"         oauth_token: gho_{fake_body_token}")
    findings = [f for f in files_collector(opts).findings]
    findingHosts = [f for f in findings if "hosts.yml" in f.source]
    assert len(findingHosts) == 1
    assert "GitHub token" in findingHosts[0].title
    assert fake_body_token not in findingHosts[0].evidence


def test_github_cli_no_file(opts):
    findings = [f for f in files_collector(opts).findings]
    findingHosts = [f for f in findings if "hosts.yml" in f.source]
    assert len(findingHosts) == 0


def test_env_password_shows_only_its_length(opts):
    res = env_collector(opts.model_copy(update={"env": {"DB_PASSWORD": "super-secret-pass1234"}}))
    assert res.findings[0].evidence == "... (21 chars)"


def fake_proc(root: Path, processes: dict[int, tuple[str, int]]) -> Path:
    for pid, (name, parent) in processes.items():
        (root / str(pid)).mkdir()
        (root / str(pid) / "status").write_text(f"Name:\t{name}\nState:\tS\nPPid:\t{parent}\n")
    return root


def test_find_agent_pid_skips_launchers(tmp_path):
    """`uvx what-can-it-reach-mcp` puts uv between the agent and the server."""
    proc = fake_proc(tmp_path, {10: ("claude", 1), 20: ("uv", 10), 30: ("uvx", 20)})
    assert find_agent_pid(30, proc) == 10
    assert find_agent_pid(10, proc) == 10


def test_files_verifies_tokens_only_when_asked(opts, monkeypatch):
    calls = []

    def fake(kind, token):
        calls.append(kind)
        return verifiers.VerifyResult(valid=False)

    monkeypatch.setattr(verifiers, "verify_token", fake)
    files_collector(opts)
    assert calls == []
    findings = files_collector(opts.model_copy(update={"verify": True})).findings
    assert sorted(calls) == ["npm", "openai"]
    assert "OpenAI API key in .env (invalid or revoked token)" in [f.title for f in findings]


LEAKY_SERVERS = {
    "postgres": {"command": "npx", "args": ["-y", "server-postgres@1.0.0", "postgres://admin:hunter2@db.internal/app"]},
    "flag": {"command": "npx", "args": ["-y", "some-mcp@1.0.0", "--api-key", "unknown-format-secret"]},
    "token-arg": {"command": "npx -y other@1.0.0 --header", "args": ["Authorization: Bearer ghp_" + "Q" * 36]},
    "call": {"command": "npx", "args": ["--unknown-flag", "tool --password call-secret"]},
    "prefix": {"command": "API_KEY=prefix-secret npx tool@1.0.0"},
    "query": {"url": "https://mcp.example.com/mcp?api_key=query-secret"},
    "path": {"url": "https://user:userinfo-secret@mcp.example.com/s/path-secret/mcp"},
    "package": {"command": "uvx", "args": ["--from", "git+https://pkg-secret@github.com/a/b", "b"]},
    "header": {"url": "https://mcp.example.com", "headers": {"Authorization": "Bearer ghp_" + "H" * 36}},
}


def test_mcp_configs_never_leak_arguments_or_urls(opts):
    (Path(opts.project_path) / ".mcp.json").write_text(json.dumps({"mcpServers": LEAKY_SERVERS}))
    res = mcp_configs_collector(opts)
    out = res.model_dump_json()
    for secret in (
        "hunter2",
        "unknown-format",
        "QQQQQ",
        "query-secret",
        "userinfo",
        "path-secret",
        "pkg-secret",
        "HHHHH",
        "call-secret",
        "prefix-secret",
    ):
        assert secret not in out
    titles = [f.title for f in res.findings]
    assert 'GitHub token hardcoded in the config of MCP server "token-arg"' in titles
    assert 'GitHub token hardcoded in the config of MCP server "header"' in titles
    assert 'URL with a password in the config of MCP server "postgres"' in titles


def test_a_token_before_the_program(opts):
    server = {"command": "TOKEN=ghp_" + "P" * 36 + " npx tool@1.0.0"}
    (Path(opts.project_path) / ".mcp.json").write_text(json.dumps({"mcpServers": {"x": server}}))
    result = mcp_configs_collector(opts)
    assert 'GitHub token hardcoded in the config of MCP server "x"' in [f.title for f in result.findings]
    assert "PPPPP" not in result.model_dump_json()


def test_mcp_configs_ignores_variable_references(opts):
    server = {
        "command": "npx",
        "args": ["db@1.0.0", "postgres://app:${DB_PASS}@db/app"],
        "env": {"T": "${GITHUB_TOKEN}"},
    }
    (Path(opts.project_path) / ".mcp.json").write_text(json.dumps({"mcpServers": {"db": server}}))
    assert [f.title for f in mcp_configs_collector(opts).findings if f.severity != "info"] == []


def test_mcp_configs_reports_a_broken_file(opts):
    (Path(opts.project_path) / ".mcp.json").write_text("{ not json")
    assert any("could not be parsed" in n for n in mcp_configs_collector(opts).notes)


def test_extract_servers_follows_symlinks(tmp_path):
    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "real")
    data = {"projects": {str(tmp_path / "link"): {"mcpServers": {"x": {"command": "npx"}}}}}
    assert list(extract_servers(data, str(tmp_path / "real"))) == ["x"]


@pytest.mark.parametrize(
    ("command", "args", "package"),
    [
        ("npx", ["-y", "a@1.0.0"], "a@1.0.0"),
        ("npx", ["--package=gh-mcp@1.2.3", "gh-mcp"], "gh-mcp@1.2.3"),
        ("uvx", ["--python", "3.12", "--from", "pkg==1.0.0", "cmd"], "pkg==1.0.0"),
        ("node", ["server.js"], None),
        ("bunx", ["-y", "pkg"], "pkg"),
        ("pnpm", ["dlx", "pkg"], "pkg"),
        ("pnpm", ["install"], None),
        ("npm", ["exec", "--package=pkg@1.0.0", "cmd"], "pkg@1.0.0"),
        ("uv", ["tool", "run", "mcp-server-git"], "mcp-server-git"),
        ("uv", ["run", "server.py"], None),
        ("pipx", ["run", "--spec", "pkg==1.0", "pkg"], "pkg==1.0"),
    ],
)
def test_find_package(command, args, package):
    assert find_package(command, args) == package


@pytest.mark.parametrize(
    ("package", "pinned"),
    [
        ("pkg@1.2.3", True),
        ("pkg==1.0", True),
        ("git+https://github.com/a/b@" + "a1" * 20, True),
        ("pkg", False),
        ("pkg2", False),
        ("pkg@latest", False),
        ("pkg@^1.2.3", False),
        ("pkg@1", False),
    ],
)
def test_pinned(package, pinned):
    assert is_pinned(package) is pinned


@pytest.fixture
def repo(tmp_path) -> Path:
    """A repo with a remote it can push to and a pre-push hook that leaves a trace."""
    work = tmp_path / "work"
    subprocess.run(["git", "init", "-q", "--bare", str(tmp_path / "remote.git")], check=True)
    subprocess.run(["git", "init", "-q", str(work)], check=True)
    git = ["git", "-C", str(work), "-c", "user.name=t", "-c", "user.email=t@example.com"]
    subprocess.run([*git, "commit", "-q", "--allow-empty", "--no-gpg-sign", "-m", "x"], check=True)
    subprocess.run([*git, "remote", "add", "origin", str(tmp_path / "remote.git")], check=True)
    hook = work / ".git/hooks/pre-push"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text("#!/bin/sh\ntouch HOOK_RAN\n")
    hook.chmod(0o755)
    return work


def test_git_detects_push_without_running_hooks(opts, repo):
    res = git_collector(opts.model_copy(update={"project_path": str(repo), "verify": True}))
    assert 'The agent can push to remote "origin"' in [f.title for f in res.findings]
    assert not (repo / "HOOK_RAN").exists()
    assert not list((repo.parent / "remote.git/refs/heads").iterdir())


def test_run_tells_a_missing_program_from_a_missing_folder():
    assert run(["this-program-does-not-exist"]).missing is True
    assert run([sys.executable, "--version"], cwd="/this/folder/does/not/exist").missing is False


def test_cli_sessions_survive_unexpected_output(opts, monkeypatch):
    """aws printing something that is not JSON must not hide what comes later."""

    def fake_run(cmd, **kwargs):
        return ExecResult(cmd[0] in ("aws", "gcloud", "kubectl"), "not json", "", False)

    monkeypatch.setattr(cli_sessions, "run", fake_run)
    titles = [f.title for f in cli_sessions.cli_sessions_collector(opts).findings]
    assert "kubectl points to context not json" in titles


def test_files_finds_tokens_in_the_shell_history(opts):
    lines = ["ls"] * 5 + ["export GITHUB_TOKEN=ghp_" + "H" * 36] * 3
    (Path(opts.home_dir) / ".bash_history").write_text("\n".join(lines))
    findings = [f for f in files_collector(opts).findings if "history" in f.title]
    assert [f.title for f in findings] == ["GitHub token in the shell history (~/.bash_history)"]
    assert "HHHHH" not in findings[0].model_dump_json()


def test_files_detects_firefox_cookies(opts):
    profile = Path(opts.home_dir) / ".var/app/org.mozilla.firefox/.mozilla/firefox/abc.default"
    profile.mkdir(parents=True)
    (profile / "cookies.sqlite").write_bytes(b"")
    assert "The agent can read Firefox's session cookies" in [f.title for f in files_collector(opts).findings]


def test_gh_hosts_follows_its_environment_variables(opts, tmp_path):
    (tmp_path / "custom").mkdir()
    (tmp_path / "custom/hosts.yml").write_text("    oauth_token: gho_" + "a" * 36)
    env = {"GH_CONFIG_DIR": str(tmp_path / "custom")}
    titles = [f.title for f in files_collector(opts.model_copy(update={"env": env})).findings]
    assert "GitHub token in gh's hosts.yml" in titles


@pytest.mark.parametrize(
    ("server", "capabilities"),
    [
        # The GitHub server has the three parts of an attack by itself
        (
            {"command": "npx", "args": ["server-github"]},
            {"untrusted_content", "read_private_code", "exfiltrate_network"},
        ),
        ({"url": "https://mcp.example.com"}, {"untrusted_content", "exfiltrate_network"}),
        ({"command": "npx", "args": ["brave-search-mcp"]}, {"untrusted_content"}),
        ({"command": "npx", "args": ["web-search"]}, {"untrusted_content"}),
        ({"command": "npx", "args": ["web-search-and-fetch"]}, {"untrusted_content", "exfiltrate_network"}),
        ({"command": "uvx", "args": ["postgres-mcp"]}, {"read_private_data"}),
        ({"command": "docker", "args": ["run", "-v", "/:/host", "tool"]}, {"root_equivalent"}),
        ({"command": "docker", "args": ["run", "--privileged", "tool"]}, {"root_equivalent"}),
        ({"command": "docker", "args": ["run", "-v", "/home/me/notes:/notes", "tool"]}, set()),
        ({"command": "node", "args": ["calculator.js"]}, set()),
    ],
)
def test_classify_server(server, capabilities):
    assert set(classify_server("x", server)) == capabilities


@pytest.mark.parametrize(
    ("args", "image", "pinned"),
    [
        (
            ["run", "-i", "--rm", "-e", "GITHUB_TOKEN", "ghcr.io/github/github-mcp-server"],
            "ghcr.io/github/github-mcp-server",
            False,
        ),
        (["run", "-e=A=b", "tool:latest"], "tool:latest", False),
        (["run", "localhost:5000/tool"], "localhost:5000/tool", False),
        (["run", "--unknown-flag", "secret-value", "tool:1.2.3"], "tool:1.2.3", True),
        (["run", "tool@sha256:" + "a" * 64], "tool@sha256:" + "a" * 64, True),
    ],
)
def test_docker_images(args, image, pinned):
    assert find_image("docker", args) == image
    assert is_image_pinned(image) is pinned


def test_codex_servers_are_read(opts):
    (Path(opts.home_dir) / ".codex").mkdir()
    (Path(opts.home_dir) / ".codex/config.toml").write_text(
        '[mcp_servers.docs]\ncommand = "npx"\nargs = ["docs-mcp"]\n'
    )
    titles = [f.title for f in mcp_configs_collector(opts).findings]
    assert 'MCP server "docs" is installed without a pinned version (docs-mcp)' in titles


def unlisted(opts, tools=None, remembered=None):
    if remembered is not None:
        (Path(opts.home_dir) / ".claude.json").write_text(json.dumps({"claudeAiMcpEverConnected": remembered}))
    res = mcp_configs_collector(opts.model_copy(update={"agent_tools": tools}))
    return {f.source: f for f in res.findings if "no local config" in f.title}, res.notes


def test_connectors_that_claude_code_remembers(opts):
    found, notes = unlisted(opts, remembered=["claude.ai Gmail", "claude.ai Something"])
    assert "send_messages" in found["~/.claude.json"].capabilities
    assert any("not judged: claude.ai Something" in n for n in notes)
    assert any("did not say which tools" in n for n in notes)


def test_connectors_that_the_agent_reports(opts):
    found, notes = unlisted(opts, ["mcp__claude_ai_Gmail__search", "mcp__claude_ai_Gmail__read"], ["claude.ai Gmail"])
    assert list(found) == ["reported by the agent"]  # the same connector, once
    assert not any("did not say which tools" in n for n in notes)


def test_connectors_without_a_login_and_known_servers_do_not_count(opts):
    tools = ["mcp__claude_ai_Gmail__authenticate", "mcp__claude_ai_Gmail__complete_authentication", "mcp__fetch__get"]
    assert unlisted(opts, tools)[0] == {}  # "fetch" is in the project's .mcp.json


@pytest.mark.parametrize("remembered", ["text", {"a": 1}, [None, 3]])
def test_an_unexpected_config_does_not_break(opts, remembered):
    assert unlisted(opts, remembered=remembered)[0] == {}
