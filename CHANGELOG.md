# Changelog

## 1.0.0

First public release.

- MCP server with three tools (`scan_blast_radius`, `explain_finding`, `inspect_mcp_servers`), a check catalog resource and an audit prompt.
- Nine collectors: environment variables, CLI sessions, git, files, the configs of other MCP servers, the agent's own
  permissions and its instruction files (skills, `CLAUDE.md`, `AGENTS.md`...), code that runs by itself, and local services.
- Live token verification for GitHub, GitLab, npm, Slack, Stripe, OpenAI and Anthropic.
- `inspect_mcp_servers` tool and `scan --inspect-servers`: check the tool descriptions of your MCP servers and tell which ones
  changed. The tool asks the person before it starts anything.
- Prompt injection eval (`evals/injection.py`): how often a model obeys an order hidden in what it reads.
- Risk score, grade, nine toxic combinations and a prompt injection exposure level.
- `scan` command for terminals and CI, with `--json` and `--fail-on`. In a terminal the report has colors (`NO_COLOR` turns them off).
