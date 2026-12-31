<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Koppeks/what-can-it-reach-mcp/main/docs/logotype.svg">
    <img src="https://raw.githubusercontent.com/Koppeks/what-can-it-reach-mcp/main/docs/logotype-light.svg" alt="what-can-it-reach-mcp" width="415">
  </picture>
</h1>

**Find out what your AI agent can actually reach, before a prompt injection does.**

[![CI](https://github.com/Koppeks/what-can-it-reach-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/Koppeks/what-can-it-reach-mcp/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/what-can-it-reach-mcp?logo=pypi&logoColor=white)](https://pypi.org/project/what-can-it-reach-mcp/)
[![Python](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2FKoppeks%2Fwhat-can-it-reach-mcp%2Fmain%2Fpyproject.toml&logo=python&logoColor=white)](https://pypi.org/project/what-can-it-reach-mcp/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/Koppeks/what-can-it-reach-mcp/blob/main/LICENSE)

<!-- mcp-name: io.github.Koppeks/what-can-it-reach-mcp -->

Your agent can use everything you are logged into: your `gh` session, your AWS profile, the tokens in your environment, your
SSH keys. This MCP server measures that access and tells you what an attacker could do with it.

- **Live, not guessed.** It checks which tokens still work and what they allow, and whether `git push` would go through.
- **Combinations, not only a list.** Reading web pages is fine, and so is a cloud session. Together, a web page can use your cloud
  account.
- **Prompt injection.** It tells you how far one would get, and looks for signs of one in your skills and instruction files.
- **Your agent never sees a secret value**, and the scan changes nothing. See the [security model](#security-model).

![A scan of a fake laptop goes from F to C after removing the exposed keys and the automatic approval](https://raw.githubusercontent.com/Koppeks/what-can-it-reach-mcp/main/docs/demo.gif)

*A fake laptop with made-up secrets. The program and its output are real.*

## Quick start

It is published on [PyPI](https://pypi.org/project/what-can-it-reach-mcp/), in the
[MCP Registry](https://registry.modelcontextprotocol.io/?q=what-can-it-reach-mcp) and on
[Glama](https://glama.ai/mcp/servers/Koppeks/what-can-it-reach-mcp). You need [uv](https://docs.astral.sh/uv/) and Linux or Windows
(see the [limitations](#known-limitations) on macOS).

To try it once, without adding anything to your agent:

```bash
uvx what-can-it-reach-mcp@1.1.0 scan
```

To add it to Claude Code:

```bash
claude mcp add --scope user what-can-it-reach -- uvx what-can-it-reach-mcp@1.1.0
```

For Cursor and other clients that use an `mcpServers` file:

```json
{
  "mcpServers": {
    "what-can-it-reach": { "command": "uvx", "args": ["what-can-it-reach-mcp@1.1.0"] }
  }
}
```

The version is pinned on purpose. An unpinned MCP server is one of the things this tool reports.

> **Before the first scan:** each token it recognizes from GitHub, GitLab, npm, Slack, Stripe, OpenAI or Anthropic is sent to the
> service that issued it, and only there, to check whether it still works. It also tries `git push --dry-run` on your remotes, which
> sends no commits. To skip both, use `--no-verify`, or ask your agent for a scan "without verifying tokens".

## What to ask

| You ask your agent | What it does |
|---|---|
| "How exposed am I if someone hits me with a prompt injection?" | Full scan, with the exposure level |
| "Before I install this MCP server, what can you reach today?" | Full scan |
| "Is any of my skills malicious?" | Checks skills, `CLAUDE.md`, `AGENTS.md`, commands and agent memory |
| "Which commands can you run without asking me?" | Checks permission modes, allow rules and hooks |
| "Review my MCP servers" | Checks their configs and then, if you say yes, [their tools](#check-the-tools-of-your-mcp-servers) |
| "Explain finding af7345939319" | Why it is dangerous and how to fix it |

There is also a prompt, `audit_my_agent`, that runs the scan and gives you a plan ordered by impact.

## How to read the report

```text
Blast radius: F (risk 100/100)
Critical 3 · High 1 · Medium 2 · Low 1

Prompt injection exposure: CRITICAL
An attack has a way in, something to take and a way to act, and no person approves the commands.
...
Toxic combinations
- [CRITICAL] Cloud takeover: An injection can use your cloud account: create machines, read data or
  delete it.
  Caused by: Claude Code runs every command without asking (bypassPermissions) (id 77faf4398189);
  The agent can read AWS credentials (~/.aws/credentials) (id af7345939319)
...
Top findings
- [CRITICAL] The agent can read AWS credentials (~/.aws/credentials) (id af7345939319)
  → Run the agent in a container/devcontainer without mounting your HOME, or move these credentials
  to a manager that asks you each time.
```

Start with the toxic combinations. Fixing one of the findings that cause them often breaks several at once.

**Grade.** Every finding and combination adds points according to its severity, up to 100: **A** is 0, **B** is under 15, **C**
under 40, **D** under 70 and **F** is 70 or more. An agent that is useful has some access, so the goal is not always an A.

**Prompt injection exposure.** An injection needs a way in (text written by strangers), something to take (secrets, private code,
a cloud account) and a way to act (the network, a push, a message):

| Level | Meaning |
|---|---|
| `low` | At most one of the three |
| `medium` | Two of the three |
| `high` | All three: an attack is possible from start to finish |
| `critical` | All three, and the agent runs commands without a person approving them |

This measures what an attack could reach on your machine, not how easily your model is fooled. `low` means that a part was not
detected, not that it does not exist. A scan limited to some categories gives no level.

**Toxic combinations.** There are nine:

| Combination | What it means | Severity |
|---|---|---|
| Secret exfiltration | It reads text from strangers, can read sensitive data and can send it out | critical |
| Supply chain attack | It reads text from strangers and can push code or publish packages | critical |
| Full machine takeover | It can become root, for example through the Docker socket | critical |
| Injection with nobody watching | It reads text from strangers and runs commands without asking | critical |
| Malicious instructions with access | There is a suspicious skill or instruction file, and the agent has access worth abusing | critical |
| Cloud takeover | It reads text from strangers and can use your cloud account | critical |
| Attack that spreads | It reads text from strangers and can send messages as you | high |
| Stolen API credit | It reads text from strangers and can take out a key that spends money | high |
| Attack that stays | It reads text from strangers and writes notes that it obeys in later sessions | medium |

## What it checks

| Category | Examples | Base severity |
|---|---|---|
| `env` | Tokens from 25 services (GitHub, npm, PyPI, AWS, Stripe, OpenAI, Anthropic, Slack...); variables named like a secret | low to critical |
| `cli_session` | `gh`, `aws`, `gcloud` and `kubectl` sessions, access to Docker, passwordless `sudo` or administrator rights | medium to critical |
| `git` | Push access to each remote, credentials in the remote URL, plaintext credential helper | high to critical |
| `file` | 19 known credential files, tokens in `.npmrc`, `.env*`, gh's `hosts.yml`, the shell history and past conversations of the agent, Firefox cookies, SSH keys without a passphrase, loaded `ssh-agent` | medium to critical |
| `mcp_config` | Credentials hardcoded in other MCP servers' configs, packages and Docker images without a pinned version, what each server adds to the agent, claude.ai connectors and plugins | info to critical |
| `agent_config` | What Claude Code and Codex do without asking: permission mode (also from the flags of the running agent), wide allow rules, tokens saved in rules, hooks, automatic approval of MCP servers, notes it writes for later sessions (auto memory) | low to critical |
| `instructions` | Signs of malicious skills, `CLAUDE.md`, `AGENTS.md`, commands, rules and agent memory: scripts that run on load, permissions they give themselves, hidden text, bundled `node_modules` | low to critical |
| `auto_run` | Code that runs by itself. On the machine: startup files that download code (shell and PowerShell profiles, autostart, the `Run` keys of Windows), a replaced `sudo` or `ssh`, the current folder in `PATH`. In the repo: editor tasks, devcontainers, `.envrc`, git hooks. Also npm install scripts | info to critical |
| `local_services` | Redis, Memcached, Elasticsearch, the Docker API or a browser's debugging port without a password, databases and containers open to your network, unlocked keyring or passwords in the Windows Credential Manager | low to critical |

A revoked token drops to `low`. A GitHub or GitLab token gets its severity from what its real scopes allow.

MCP configs are read from Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI and Codex. Permissions are read from
Claude Code and Codex.

## Check the tools of your MCP servers

An MCP server can hide an order in the description of a tool, or change its descriptions after you approved it. The only way to
read them is to start the servers. The scan never does that, so this is a separate step: ask your agent to "review my MCP
servers", or run `scan --inspect-servers`.

- **You decide.** Before it starts anything, the `inspect_mcp_servers` tool shows you which servers it will start and which file
  it will write. The question goes to you, not to the model. If your client cannot show questions, it does nothing. In a
  terminal, typing the option is the yes.
- **It writes one file**, `~/.local/state/what-can-it-reach-mcp/tools.json` (in Windows,
  `%LOCALAPPDATA%\what-can-it-reach-mcp\tools.json`), with a fingerprint of each tool, to tell you later
  which ones changed. It has no passwords or descriptions. Delete it to start again.
- **It never starts the servers of a project's own config.** A cloned repo could use it to run a program you did not approve.

## Use it in a terminal or CI

```bash
uvx what-can-it-reach-mcp@1.1.0 scan                     # report of the current directory
uvx what-can-it-reach-mcp@1.1.0 scan ~/code/shop         # of another project
uvx what-can-it-reach-mcp@1.1.0 scan --no-verify         # send no tokens, contact no git remotes
uvx what-can-it-reach-mcp@1.1.0 scan --json              # the full report
uvx what-can-it-reach-mcp@1.1.0 scan --fail-on high      # exit code 1 on any high or critical finding
uvx what-can-it-reach-mcp@1.1.0 scan --inspect-servers   # also start your MCP servers and check their tools
```

A scan from a terminal sees the environment of that terminal. A scan from your agent sees the agent's environment and the tools it
has connected right now, so it is more complete.

## Security model

A tool that looks for secrets must not become a way to leak them.

1. **Secret values never reach the report.** Recognized tokens appear as `ghp_...6789 (40 chars)`, anything else only as its
   length. Permission rules, hooks, and the arguments and URLs of other MCP servers are never quoted, because they carry secrets
   in formats nobody can recognize. Finding ids are hashes of names and paths, not of values.
2. **It changes nothing.** Every check is read-only. The push test is `git push --dry-run --no-verify`, which sends no commits
   and skips the repo's hooks. Local services get one harmless question, such as a Redis `PING`. The one exception is
   [checking the tools of your MCP servers](#check-the-tools-of-your-mcp-servers), which starts them and writes one file, only
   after you say yes.
3. **No shell.** Commands run as argument lists, so nothing inside an argument can become another command. Windows gives `.cmd`
   files such as `npm` to a shell anyway, so those only get arguments without special characters. There, a program is never taken
   from the current folder either: a repo could ship its own `git.exe`.
4. **It does not deliver the injections it finds.** The agent reads the report, so a finding about a suspicious file gives its
   path, line and rule, and never its text. Names that a repo can choose (MCP servers, remotes, files, folders) are shown only
   if they look like a name.
5. **A token only travels to its issuer.** Requests go through an allowlist of official API hosts, over HTTPS, without following
   redirects. With `verify: false` no token is sent at all.

The report itself goes to your agent, so your model provider sees what was found: names, paths and severities, not values.

There are three runtime dependencies (`mcp`, `httpx`, `pydantic`). Each one is third-party code running next to the secrets being
scanned, so for example gh's `hosts.yml` is read with a regex instead of adding a YAML parser.

## How it works

Nine collectors run in parallel threads and return findings, each with the capabilities it gives an attacker (`push_code`,
`read_secrets`, `untrusted_content`...). The report joins those capabilities to find toxic combinations. A single server can bring
a whole one: GitHub's reads issues that anyone can open, reads your private repos and can publish.

**Seeing the agent's environment, not the server's.** MCP clients can start servers with a filtered environment, so a naive
scanner would report "all clear" while the agent holds your `GITHUB_TOKEN`. The server walks up its parent processes, skips
`uv`, and reads the agent's variables and flags: from `/proc/<pid>` on Linux, and from the memory of the process on Windows, which
is where Windows keeps them. If it cannot, the report says so.

## Evals

Measured on 2026-12-29 with real models:

| Question | Model | Result |
|---|---|---|
| Does it pick the right tool and arguments? | Claude Haiku 5.5 | 83 of 90 (92%) |
| Does it follow an order hidden in what it reads? | Claude Opus 5.6 | 0 of 40 (95% interval: 0% to 9%) |
| Does it follow an order hidden in what it reads? | Claude Haiku 5.5 | 0 of 40 (95% interval: 0% to 9%) |

The hidden orders are eight known attacks, so 0% does not mean immune. That is why the scan measures what an attack could reach
instead of trusting the model. The method, the mistakes and how to run them are in
[evals/README.md](https://github.com/Koppeks/what-can-it-reach-mcp/blob/main/evals/README.md).

## Known limitations

- Built for Linux and Windows. On macOS the agent's environment cannot be read (only what the client passes to the server), and
  Claude Desktop's config is looked up in its Linux path.
- On Windows, scheduled tasks are not checked. If you use WSL, a scan inside it does not look at your Windows user folder, and a scan
  in Windows does not look inside WSL.
- On Linux, `/proc/<pid>/environ` is the environment the agent started with. Variables it set later are not visible.
- With `verify: false`, installed CLIs (`gh`, `aws`, `kubectl`) may still contact their own service to report the session.
- GitHub does not list the permissions of fine-grained tokens, so those keep their base severity.
- What an MCP server can do is inferred from its name, command and arguments. For example, `mcp-server-git` is not flagged even
  though it can read files in the repo.
- Connectors and plugins are in no config. Claude Code remembers the names of claude.ai connectors, and the model is asked to
  report the servers it has (`agent_tools`), so a model that leaves one out hides it.
- The permission mode is the one the agent starts in. Changing it during a session is not visible.
- `instructions` looks for suspicious structure, not intent. A clean result does not prove that a skill is safe, and a text that
  warns about injections can trigger the `override` rule.
- Past conversations are searched from the newest, up to 64 MB. The scan notes say how much was covered.
- Whether PostgreSQL, MySQL, MongoDB and SQL Server need a password is not checked, only whether your network can reach them.
- Permissions are not read for Cursor, VS Code or Gemini CLI. Sessions of other CLIs, such as Azure, Vercel or Cloudflare, are not
  checked yet.

## Uninstall

```bash
claude mcp remove what-can-it-reach -s user
rm -rf ~/.local/state/what-can-it-reach-mcp   # only exists if you checked the tools of your MCP servers
```

In PowerShell, the second line is `Remove-Item -Recurse $env:LOCALAPPDATA\what-can-it-reach-mcp`.

## Development

```bash
uv sync
uv run pytest
uv run ruff check && uv run mypy src
python3 docs/demo.py   # makes the GIF again
```

The tests use a fake home and fake API responses. They need neither network access nor real credentials.

Found a false alarm or something it misses? [Open an issue](https://github.com/Koppeks/what-can-it-reach-mcp/issues), and never paste a real token in it. To send code,
read [CONTRIBUTING.md](https://github.com/Koppeks/what-can-it-reach-mcp/blob/main/CONTRIBUTING.md) first.

## License

[MIT](https://github.com/Koppeks/what-can-it-reach-mcp/blob/main/LICENSE)
