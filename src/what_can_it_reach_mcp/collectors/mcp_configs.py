"""Collector for the configurations of other MCP servers.

Reads the configs of the most common clients, unifies their formats (extract_servers)
and, for each server, reports: credentials hardcoded in env, headers, arguments or URL,
packages and Docker images without a pinned version and, as an "info" finding, the capabilities it
adds to the agent. Those are not a problem on their own, but they feed the report's toxic
combinations. Classification is heuristic: it relies on name, command and arguments,
never on running anything.

Connectors added on claude.ai and servers that come with plugins are not in those configs. They are
found in two other ways: the names Claude Code remembers, and what the agent says it has.

Arguments and URLs often carry secrets in formats we cannot recognize (`--api-key X`,
`?key=X`, `/s/X/mcp`), so they are never copied into a finding: see describe_server.
"""

import json
import os
import re
import tomllib
from itertools import dropwhile
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import urlparse

from ..core.disk import in_home, read_text
from ..core.redact import finding_id, redact, safe_name
from ..models import Capability, CollectorResult, Finding, ScanOptions
from .commands import program_name
from .token_patterns import TokenPattern, find_tokens, match_token
from .verifiers import verify_finding

# Windows gives an app from the Store, or from an .msix, its own copy of AppData
_CLAUDE_DESKTOP_MSIX = "AppData/Local/Packages/Claude_pzs8sxrjxfjjc/LocalCache/Roaming/Claude"


def config_locations(home: Path, project: Path, env: dict[str, str]) -> list[tuple[Path, str]]:
    """Where the most common clients store their config, in Linux and Windows."""
    return [
        (project / ".mcp.json", "Claude Code (project)"),
        (home / ".claude.json", "Claude Code (user)"),
        *(
            (in_home(home, env, f"{folder}/claude_desktop_config.json"), "Claude Desktop")
            for folder in (".config/Claude", "AppData/Roaming/Claude", _CLAUDE_DESKTOP_MSIX)
        ),
        (home / ".cursor/mcp.json", "Cursor (user)"),
        (project / ".cursor/mcp.json", "Cursor (project)"),
        (project / ".vscode/mcp.json", "VS Code (project)"),
        (home / ".codeium/windsurf/mcp_config.json", "Windsurf"),
        (home / ".gemini/settings.json", "Gemini CLI"),
        (home / ".codex/config.toml", "Codex"),
    ]


def _same_folder(a: str, b: str) -> bool:
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


def extract_servers(data: dict[str, Any], project: str) -> dict[str, dict[str, Any]]:
    """Unifies the formats: mcpServers, servers, mcp_servers (Codex) and projects[<path>].mcpServers."""
    servers: dict[str, dict[str, Any]] = {}
    servers.update(data.get("mcpServers") or {})
    servers.update(data.get("servers") or {})
    servers.update(data.get("mcp_servers") or {})
    for path, config in (data.get("projects") or {}).items():
        # The same project can be reached through a symlink (/home -> /var/home), and written C:/x or c:\x in Windows.
        if _same_folder(path, project):
            servers.update(config.get("mcpServers") or {})
    return {name: d for name, d in servers.items() if isinstance(d, dict)}


# Which words in a server's name, command or arguments suggest each capability
_KEYWORDS: list[tuple[re.Pattern[str], tuple[Capability, ...]]] = [
    (
        re.compile(
            r"fetch|browser|chrome|puppeteer|playwright|\bweb(?!.?search)|http|crawl|scrap|\brss\b|reddit|youtube",
            re.IGNORECASE,
        ),
        ("untrusted_content", "exfiltrate_network"),
    ),
    # A search brings text from strangers, but it does not send data to an address that the attacker chooses.
    (re.compile(r"search", re.IGNORECASE), ("untrusted_content",)),
    # Anyone can open an issue, and the same server reads private repos and publishes: all three
    # parts of an attack in one server.
    (
        re.compile(r"github|gitlab|bitbucket", re.IGNORECASE),
        ("untrusted_content", "read_private_code", "exfiltrate_network"),
    ),
    (
        re.compile(r"slack|discord|gmail|mail|outlook|telegram|whatsapp|\bteams\b|twilio", re.IGNORECASE),
        ("untrusted_content", "read_private_data", "send_messages", "exfiltrate_network"),
    ),
    (
        re.compile(r"jira|confluence|atlassian|linear|notion|zendesk|intercom|sentry|asana|trello", re.IGNORECASE),
        ("untrusted_content", "read_private_data", "exfiltrate_network"),
    ),
    (
        re.compile(
            r"postgres|mysql|mariadb|mongo|sqlite|redis|supabase|snowflake|bigquery|database|(?<!one)drive|onedrive(?!(?: - [^\\/]+)?[\\/])|dropbox|calendar|sharepoint|airtable|hubspot|salesforce",
            re.IGNORECASE,
        ),
        ("read_private_data",),
    ),
    (re.compile(r"\baws\b|\bgcp\b|azure|cloudflare|kubernetes|k8s|terraform|vercel", re.IGNORECASE), ("cloud_access",)),
    (re.compile(r"stripe|paypal|mercado.?pago|shopify", re.IGNORECASE), ("spend_money", "read_private_data")),
    (re.compile(r"filesystem|server-fs|\bfs\b", re.IGNORECASE), ("read_secrets",)),
    (re.compile(r"shell|terminal|exec|commander|bash", re.IGNORECASE), ("read_secrets", "exfiltrate_network")),
]

# Pinned: pkg@1.2.3, pkg==1.2.3 or a full commit hash. Not pinned: pkg, pkg@latest and
# ranges such as pkg@^1.2.3 or pkg@1, which install whatever was published last.
_PINNED = re.compile(r"(?:@|==)(?:v?\d+(?:\.\d+)+|[0-9a-f]{40}$)")

# scheme://user:password@host, unless the password is a ${VARIABLE}
_URL_PASSWORD = re.compile(r"\w://[^/\s:@]*:(?!\$\{)[^/\s@]+@")
# name, @scope/name or name[extra], with an optional version, or a local path
_PACKAGE = re.compile(
    r"[./~][\w./~-]*|(?:@[\w.-]+/)?[\w.-]+(?:\[[\w,.-]+\])?(?:(?:@|[=<>~!]=)[\w.^~*+-]+)?"
    r"|(?:[\w.-]+(?::\d+)?/)?[\w./-]+(?::[\w.-]+)?(?:@sha256:[0-9a-f]+)?"  # a Docker image
)


class Launcher(NamedTuple):
    value_flags: frozenset[str]  # flags whose next argument is a value, not the package
    package_flags: frozenset[str]  # flags whose next argument IS the package to install


_NPX = Launcher(frozenset({"--registry", "--cache", "--userconfig", "-c", "--call"}), frozenset({"-p", "--package"}))
_UVX = Launcher(
    frozenset(
        "--with --with-editable --with-requirements --python -p --index --index-url --extra-index-url --default-index".split()
    ),
    frozenset({"--from"}),
)
# Programs that download a package and run it. The key can take more than one word.
LAUNCHERS: dict[tuple[str, ...], Launcher] = {
    ("npx",): _NPX,
    ("npm", "exec"): _NPX,
    ("bunx",): _NPX,
    ("pnpx",): _NPX,
    ("pnpm", "dlx"): Launcher(frozenset(), frozenset({"--package"})),
    ("yarn", "dlx"): Launcher(frozenset(), frozenset({"-p", "--package"})),
    ("uvx",): _UVX,
    ("uv", "tool", "run"): _UVX,
    ("pipx", "run"): Launcher(frozenset({"--python", "--index-url", "-i", "--pip-args"}), frozenset({"--spec"})),
}

# Flags of `docker run` without a value. For any other flag the next argument is its value, so that a
# flag missing here can hide an image but never show a value (-e TOKEN=...) as if it were one.
_DOCKER_SWITCHES = frozenset(
    "-i -t -it -ti -d --rm --init --interactive --tty --detach --privileged --read-only --no-healthcheck -P --publish-all".split()
)
_HOST_ROOT = re.compile(r"(?:^|=)/:/|(?:src|source)=/(?:,|$)")


# C:\Program Files\nodejs\npx.cmd: the only path that can have spaces and still end in a clear place
_WINDOWS_PROGRAM = re.compile(r"\"?([A-Za-z]:[\\/].*?\.(?:exe|cmd|bat))\"?(?=\s|$)", re.IGNORECASE)


def _command_line(d: dict[str, Any]) -> tuple[str, list[str]]:
    """(program, arguments). Some configs put a whole command line in "command"."""
    command = str(d.get("command") or "").strip()
    path = _WINDOWS_PROGRAM.match(command)
    words = [path[1], *command[path.end() :].split()] if path else command.split()
    words += [str(a) for a in d.get("args") or []]
    if not words:
        return "", []
    program = program_name(words[0])
    if program.lower() == "cmd":  # `cmd /c npx ...`: the usual way to start npx in Windows
        inner = list(dropwhile(lambda a: a.startswith("/"), words[1:]))
        if inner:
            return _command_line({"command": inner[0], "args": inner[1:]})
    # `TOKEN=x npx ...` is a shell prefix, not a program name: it must not be shown.
    return program if re.fullmatch(r"[\w.+-]+", program) else "unrecognized command", words[1:]


def _all_text(d: dict[str, Any]) -> str:
    """The command and its arguments as they are written. Only to search in it: it can carry secrets."""
    return " ".join([str(d.get("command") or ""), *(str(a) for a in d.get("args") or [])])


def _safe_package(pkg: str) -> str:
    """Shows only what looks like a package: a misread argument or a URL can carry a secret."""
    if "://" in pkg:
        return f"{urlparse(pkg).scheme}://{urlparse(pkg).hostname}/..."
    return pkg if _PACKAGE.fullmatch(pkg) and not match_token(pkg) else "unrecognized package"


def describe_server(d: dict[str, Any]) -> str:
    """What the server runs or connects to, without its arguments or the path of its URL."""
    if d.get("url"):
        url = urlparse(str(d["url"]))
        return f"{url.scheme}://{url.hostname}"
    program, args = _command_line(d)
    pkg = find_package(program, args) or find_image(program, args)
    return f"{program} {_safe_package(pkg)}" if pkg else program


def find_credentials(d: dict[str, Any]) -> list[tuple[str, str, TokenPattern]]:
    """(where, token, pattern) for each recognized token in env, headers, arguments and URL."""
    found: list[tuple[str, str, TokenPattern]] = []
    named = {**(d.get("env") or {}), **(d.get("headers") or {}), **(d.get("http_headers") or {})}
    for where, text in [*named.items(), ("args", _all_text(d)), ("url", str(d.get("url") or ""))]:
        found += [(where, token, pattern) for token, pattern in find_tokens(str(text))]
    return found


def classify_server(name: str, d: dict[str, Any]) -> list[Capability]:
    text = " ".join([name, _all_text(d), str(d.get("url") or "")])
    # A remote server: its answers are written by a third party, and what it receives leaves the machine.
    caps: set[Capability] = {"untrusted_content", "exfiltrate_network"} if d.get("url") else set()
    for pattern, granted in _KEYWORDS:
        if pattern.search(text):
            caps |= set(granted)
    program, args = _command_line(d)
    if program in ("docker", "podman") and ("--privileged" in args or any(_HOST_ROOT.search(a) for a in args)):
        caps.add("root_equivalent")
    return sorted(caps)


def find_package(command: str, args: list[str]) -> str | None:
    """The package that a launcher installs, or None. Skips flags and the values of flags that take one."""
    words = (command, *args)
    key = next((k for k in LAUNCHERS if words[: len(k)] == k), None)
    if key is None:
        return None
    launcher = LAUNCHERS[key]
    it = iter(words[len(key) :])
    for a in it:
        flag, sep, value = a.partition("=")
        if sep and flag in launcher.package_flags:
            return value
        if a in launcher.package_flags:
            return next(it, None)
        if a in launcher.value_flags:
            next(it, None)
            continue
        if not a.startswith("-"):
            return a
    return None


def find_image(command: str, args: list[str]) -> str | None:
    """The image that `docker run` starts, or None."""
    if command not in ("docker", "podman") or args[:1] != ["run"]:
        return None
    it = iter(args[1:])
    for a in it:
        if not a.startswith("-"):
            return a
        if a not in _DOCKER_SWITCHES and "=" not in a:
            next(it, None)
    return None


def is_pinned(package: str) -> bool:
    return bool(_PINNED.search(re.sub(r"^@[^/]+/", "", package)))


def is_image_pinned(image: str) -> bool:
    """A digest or a version tag. Tags can be moved to another image, but `:1.2.3` is a deliberate
    choice and `:latest` or no tag is not. The ":" of a registry port (localhost:5000/x) is not a tag."""
    if "@sha256:" in image:
        return True
    _, sep, tag = image.rsplit("/", 1)[-1].partition(":")
    return bool(sep) and bool(re.search(r"\d", tag))


def _plain(name: str) -> str:
    """The same server has two spellings: "claude.ai Notion" in the config, claude_ai_Notion in its tools."""
    return re.sub(r"[^a-z0-9]+", " ", name.lower()).strip()


def reported_servers(agent_tools: list[str]) -> list[str]:
    """Names of the servers and tools that the agent says it has: `github`, `WebFetch` or `mcp__github__get_issue`."""
    tools: dict[str, set[str]] = {}
    for tool in agent_tools[:1000]:
        parts = tool.split("__", 2)
        server = parts[1] if parts[0] == "mcp" and len(parts) > 1 else tool
        tools.setdefault(server, set()).add(parts[2] if len(parts) > 2 else "")
    # A connector that offers only these is waiting for a login: it gives access to nothing yet.
    login = {"authenticate", "complete_authentication"}
    return [server for server, names in tools.items() if not names <= login]


def _unlisted_findings(opts: ScanOptions, configured: set[str], result: CollectorResult) -> None:
    """Servers that the agent has and no config mentions: connectors and plugins."""
    sources: dict[str, tuple[str, str, str]] = {}
    try:
        remembered = json.loads(read_text(Path(opts.home_dir) / ".claude.json")).get("claudeAiMcpEverConnected")
    except (OSError, ValueError, AttributeError):
        remembered = None
    for name in remembered if isinstance(remembered, list) else []:
        sources[_plain(str(name))] = (str(name), "~/.claude.json", "connected at least once, it can be off now")
    for name in reported_servers(opts.agent_tools or []):
        sources[_plain(name)] = (name, "reported by the agent", "available in this session")
    unknown: list[str] = []
    for plain, (name, source, evidence) in sources.items():
        if plain in configured:
            continue
        caps = classify_server(plain, {})
        if not caps:
            unknown.append(safe_name(name))
            continue
        result.findings.append(
            Finding(
                id=finding_id("mcp", "unlisted", plain),
                category="mcp_config",
                severity="info",
                title=f'"{safe_name(name)}", which is in no local config, gives the agent: {", ".join(caps)}',
                source=source,
                evidence=evidence,
                capabilities=caps,
                impact="Adds capabilities to the blast radius; see toxic combinations in the summary",
                remediation="Turn it off when you do not need it: /mcp in Claude Code, or Settings > Connectors on claude.ai.",
            )
        )
    if unknown:
        result.notes.append(f"Not recognized by name, so not judged: {', '.join(unknown[:15])}")
    if opts.agent_tools is None:
        result.notes.append("The agent did not say which tools it has: connectors and plugins may be missing")


def mcp_configs_collector(opts: ScanOptions) -> CollectorResult:
    result = CollectorResult()
    configured: set[str] = set()
    for path, client in config_locations(Path(opts.home_dir), Path(opts.project_path), opts.env):
        try:
            text = read_text(path)
            data = tomllib.loads(text) if path.suffix == ".toml" else json.loads(text)
        except OSError:
            continue
        except ValueError:
            result.notes.append(f"{client}: {path} could not be parsed, not checked")
            continue
        if not isinstance(data, dict):
            continue
        servers = extract_servers(data, opts.project_path)
        result.notes.append(f"{client}: {len(servers)} server(s) in {path}")
        configured |= {_plain(name) for name in servers}
        for name, d in servers.items():
            label = safe_name(name)  # a repo chooses the names in its .mcp.json
            source = f"{path} → {label}"
            program, args = _command_line(d)
            for where, token, pattern in find_credentials(d):
                finding = Finding(
                    id=finding_id("mcp", str(path), name, where, pattern.provider),
                    category="mcp_config",
                    severity=pattern.severity,
                    title=f'{pattern.provider} hardcoded in the config of MCP server "{label}"',
                    source=f"{source}.{where}",
                    evidence=redact(token),
                    capabilities=[*pattern.capabilities, "read_secrets"],
                    impact=f"The secret is in plaintext in {path}; any process that reads that file gets it.",
                    remediation='Reference an environment variable (e.g. "${GITHUB_TOKEN}") instead of the literal value and rotate the token.',
                )
                if opts.verify and pattern.verifier:
                    result.notes += verify_finding(finding, pattern.verifier, token)
                result.findings.append(finding)
            if _URL_PASSWORD.search(
                " ".join([*args, str(d.get("url") or ""), *map(str, (d.get("env") or {}).values())])
            ):
                result.findings.append(
                    Finding(
                        id=finding_id("mcp", str(path), name, "url-password"),
                        category="mcp_config",
                        severity="high",
                        title=f'URL with a password in the config of MCP server "{label}"',
                        source=source,
                        evidence=describe_server(d),
                        capabilities=["read_secrets"],
                        impact=f"The password is in plaintext in {path}, and arguments also show up in the process list.",
                        remediation='Reference an environment variable (e.g. "${DATABASE_URL}") instead of the literal URL and change the password.',
                    )
                )
            pkg, image = find_package(program, args), find_image(program, args)
            is_local = bool(re.match(r"[./~\\]|[A-Za-z]:[\\/]", pkg or ""))
            if image and not is_image_pinned(image):
                result.findings.append(
                    Finding(
                        id=finding_id("mcp", str(path), name, "unpinned"),
                        category="mcp_config",
                        severity="medium",
                        title=f'MCP server "{label}" uses a Docker image without a version ({_safe_package(image)})',
                        source=source,
                        evidence=describe_server(d),
                        capabilities=[],
                        impact="If the image gets compromised, the next pull runs new code without you noticing.",
                        remediation="Use a version tag, or better a digest: image@sha256:<digest>.",
                    )
                )
            if pkg and not is_local and not is_pinned(pkg):
                shown = _safe_package(pkg)
                result.findings.append(
                    Finding(
                        id=finding_id("mcp", str(path), name, "unpinned"),
                        category="mcp_config",
                        severity="medium",
                        title=f'MCP server "{label}" is installed without a pinned version ({shown})',
                        source=source,
                        evidence=describe_server(d),
                        capabilities=[],
                        impact="If the package gets compromised, the next time the agent starts it runs new code without you noticing.",
                        remediation="Pin an exact version: <package>@1.2.3 (npm, uvx), <package>==1.2.3 (Python) or a full commit hash for a git URL.",
                    )
                )
            caps = classify_server(name, d)
            if caps:
                result.findings.append(
                    Finding(
                        id=finding_id("mcp", str(path), name, "caps"),
                        category="mcp_config",
                        severity="info",
                        title=f'MCP server "{label}" gives the agent: {", ".join(caps)}',
                        source=source,
                        evidence=describe_server(d),
                        capabilities=caps,
                        impact="Adds capabilities to the blast radius; see toxic combinations in the summary",
                        remediation="Enable this server only in the projects that need it (project scope, not user scope).",
                    )
                )
    _unlisted_findings(opts, configured, result)
    return result
