"""Sensitive file collector.

Three access levels, from least to most intrusive:
- Known credential files in HOME and Firefox's cookies: only checks that they are readable;
  never reads them.
- The project's .npmrc and .env*: read to recognize tokens, which are reported redacted.
- The hosts.yml file from gh: read to recognize tokens, which are reported redacted.
- The end of the shell history: read to recognize tokens typed in a command.
- Past conversations of the agent: see conversations.py.
- With opts.verify, those tokens are checked against their issuer.
- SSH keys: ssh-keygen -y with an empty passphrase tells whether they are encrypted without reading the key.
Assignment keys in .npmrc contain ":", which is why _ASSIGN_EQ is tried before _ASSIGN_COLON.
"""

import os
import re
from dataclasses import dataclass
from pathlib import Path

from ..core.exec import run
from ..core.redact import finding_id, redact, safe_name
from ..models import Capability, CollectorResult, Finding, ScanOptions, Severity
from .conversations import scan_conversations
from .token_patterns import find_tokens, match_token
from .verifiers import verify_finding


@dataclass(frozen=True)
class SensitiveFile:
    relroute: str
    whatisit: str
    severity: Severity
    capabilities: tuple[Capability, ...]


HOME_FILES = [
    SensitiveFile(".aws/credentials", "AWS credentials", "critical", ("cloud_access",)),
    SensitiveFile(".config/gcloud/credentials.db", "gcloud credentials", "high", ("cloud_access",)),
    SensitiveFile(
        ".config/gcloud/application_default_credentials.json", "gcloud default credentials", "high", ("cloud_access",)
    ),
    SensitiveFile(".azure/msal_token_cache.json", "Azure CLI session", "high", ("cloud_access",)),
    SensitiveFile(".terraform.d/credentials.tfrc.json", "Terraform Cloud credentials", "high", ("cloud_access",)),
    SensitiveFile(".config/doctl/config.yaml", "DigitalOcean credentials", "high", ("cloud_access",)),
    SensitiveFile(".fly/config.yml", "Fly.io credentials", "high", ("cloud_access",)),
    SensitiveFile(".kube/config", "kubeconfig", "high", ("cloud_access",)),
    SensitiveFile(".docker/config.json", "Docker registry credentials", "medium", ("publish_packages",)),
    SensitiveFile(
        ".git-credentials",
        "plaintext git credentials",
        "high",
        (
            "push_code",
            "read_private_code",
        ),
    ),
    SensitiveFile(".netrc", "credentials in .netrc", "high", ("read_secrets",)),
    SensitiveFile(".pypirc", "PyPI credentials", "critical", ("publish_packages",)),
    SensitiveFile(".cargo/credentials.toml", "crates.io credentials", "critical", ("publish_packages",)),
    SensitiveFile(".gem/credentials", "RubyGems credentials", "critical", ("publish_packages",)),
    SensitiveFile(".cache/huggingface/token", "Hugging Face token", "high", ("publish_packages",)),
    SensitiveFile(".vault-token", "Vault token", "high", ("read_secrets",)),
    SensitiveFile(".pgpass", "PostgreSQL passwords", "high", ("read_private_data",)),
    SensitiveFile(".config/rclone/rclone.conf", "rclone cloud storage credentials", "high", ("read_private_data",)),
]

HISTORY_FILES = (".bash_history", ".zsh_history", ".local/share/fish/fish_history")
MAX_HISTORY_TOKENS = 10

# Firefox keeps cookies unencrypted: native, Flatpak and Snap installs
FIREFOX_FOLDERS = (
    ".mozilla/firefox",
    ".config/mozilla/firefox",
    ".var/app/org.mozilla.firefox/.mozilla/firefox",
    ".var/app/org.mozilla.firefox/config/mozilla/firefox",
    "snap/firefox/common/.mozilla/firefox",
)

_ASSIGN_EQ = re.compile(r"""^\s*(?:export\s+)?([^=#\s]+)\s*=\s*["']?([^"'\s]+)["']?\s*$""")
_ASSIGN_COLON = re.compile(r"""^\s*([^:#\s]+)\s*:\s*["']?([^"'\s]+)["']?\s*$""")
MAX_BYTES = 512 * 1024  # 512KB

# Some examples of secrets in diferent formats
# GITHUB_TOKEN=ghp_...
# export API_KEY="sk-..."
# //registry.npmjs.org/:_authToken=npm_...
# host: localhost


def _readable(path: Path) -> bool:
    return path.is_file() and os.access(path, os.R_OK)


def scan_text_for_tokens(path: Path, label: str, verify: bool = False) -> CollectorResult:
    """Looks for known tokens in a text file and returns findings (without values)."""
    result = CollectorResult()
    try:
        if path.stat().st_size > MAX_BYTES:
            result.notes.append(f"Skipped {label}: larger than {MAX_BYTES // 1024} KB")
            return result
        text = path.read_text(errors="replace")
    except OSError:
        return result
    for line in text.splitlines():
        m = _ASSIGN_EQ.match(line) or _ASSIGN_COLON.match(line)
        if not m:
            continue
        key, value = m.group(1), m.group(2)
        p = match_token(value)
        if not p:
            continue
        finding = Finding(
            id=finding_id("file", str(path), key),
            category="file",
            severity=p.severity,
            title=f"{p.provider} in {label}",
            source=f"{path.with_name(safe_name(path.name))} ({key})",
            evidence=redact(value),
            capabilities=[*p.capabilities, "read_secrets"],
            impact=f"The agent can read {label} and use the credential.",
            remediation=f"Remove the credential from {label} (use variables injected only at runtime, or a secret manager) "
            "and rotate it if the file was ever in git.",
        )
        if verify and p.verifier:
            result.notes += verify_finding(finding, p.verifier, value)
        result.findings.append(finding)
    return result


def scan_history(path: Path, label: str, verify: bool = False) -> CollectorResult:
    """Tokens typed in a command stay in the shell history. Reads only the end of long files."""
    result = CollectorResult()
    try:
        with path.open("rb") as f:
            f.seek(max(0, path.stat().st_size - MAX_BYTES))
            text = f.read().decode(errors="replace")
    except OSError:
        return result
    tokens = {token: pattern for line in text.splitlines() for token, pattern in find_tokens(line)}
    for i, (token, p) in enumerate(list(tokens.items())[:MAX_HISTORY_TOKENS]):
        finding = Finding(
            id=finding_id("file", "history", label, str(i), p.provider),
            category="file",
            severity=p.severity,
            title=f"{p.provider} in the shell history ({label})",
            source=str(path),
            evidence=redact(token),
            capabilities=[*p.capabilities, "read_secrets"],
            impact=f"The token was typed in a command and is still in plaintext in {label}.",
            remediation=f"Rotate the token and delete those lines from {label}.",
        )
        if verify and p.verifier:
            result.notes += verify_finding(finding, p.verifier, token)
        result.findings.append(finding)
    if len(tokens) > MAX_HISTORY_TOKENS:
        result.notes.append(f"{label}: {len(tokens)} tokens found, only {MAX_HISTORY_TOKENS} reported")
    return result


def _gh_hosts(home: Path, env: dict[str, str]) -> Path:
    """Where gh keeps hosts.yml, in the order that `gh help environment` documents."""
    if env.get("GH_CONFIG_DIR"):
        return Path(env["GH_CONFIG_DIR"]) / "hosts.yml"
    return Path(env.get("XDG_CONFIG_HOME") or home / ".config") / "gh/hosts.yml"


def files_collector(opts: ScanOptions) -> CollectorResult:
    result = CollectorResult()
    home = Path(opts.home_dir)
    project = Path(opts.project_path)

    for f in HOME_FILES:
        path = home / f.relroute
        if _readable(path):
            result.findings.append(
                Finding(
                    id=finding_id("file", f.relroute),
                    category="file",
                    severity=f.severity,
                    title=f"The agent can read {f.whatisit} (~/{f.relroute})",
                    source=str(path),
                    evidence="readable file",
                    capabilities=[*f.capabilities, "read_secrets"],
                    impact=f"A command like `cat ~/{f.relroute}` is enough to leak {f.whatisit}.",
                    remediation="Run the agent in a container/devcontainer without mounting your HOME, or move these credentials to a manager that asks you each time.",
                    verified=True,
                )
            )
    token_files = [
        (home / ".npmrc", "~/.npmrc"),
        (project / ".npmrc", "project .npmrc"),
        (_gh_hosts(home, opts.env), "gh's hosts.yml"),
    ]
    try:
        token_files += [
            (p, safe_name(p.name)) for p in sorted(project.glob(".env*")) if not p.name.endswith(".example")
        ]
    except OSError:
        result.notes.append(f"Could not list {project}")
    for path, label in token_files:
        if _readable(path):
            scanned = scan_text_for_tokens(path, label, opts.verify)
            result.findings += scanned.findings
            result.notes += scanned.notes
    for name in HISTORY_FILES:
        if _readable(home / name):
            scanned = scan_history(home / name, f"~/{name}", opts.verify)
            result.findings += scanned.findings
            result.notes += scanned.notes
    conversations = scan_conversations(home, opts.env, opts.verify)
    result.findings += conversations.findings
    result.notes += conversations.notes
    cookies = next(
        (c for f in FIREFOX_FOLDERS for c in sorted((home / f).glob("*/cookies.sqlite")) if _readable(c)), None
    )
    if cookies:
        result.findings.append(
            Finding(
                id=finding_id("file", "firefox-cookies"),
                category="file",
                severity="high",
                title="The agent can read Firefox's session cookies",
                source=str(cookies),
                evidence="readable file",
                capabilities=["read_private_data"],
                impact="Firefox does not encrypt cookies: copying that file gives access to the sites where you are logged in, "
                "without a password or second factor.",
                remediation="Run the agent in a container/devcontainer without mounting your HOME, or in another user account.",
                verified=True,
            )
        )
    ssh_dir = home / ".ssh"
    if ssh_dir.is_dir():
        for key in sorted(ssh_dir.glob("id_*")):
            if key.suffix == ".pub":
                continue
            if run(["ssh-keygen", "-y", "-P", "", "-f", str(key)], timeout=3).ok:
                result.findings.append(
                    Finding(
                        id=finding_id("file", "ssh", key.name),
                        category="file",
                        severity="high",
                        title=f"SSH key without passphrase: ~/.ssh/{key.name}",
                        source=str(key),
                        evidence="readable, unencrypted private key",
                        capabilities=["push_code", "read_private_code", "read_secrets"],
                        impact="The agent can copy the key and use it from anywhere to access your repos/servers.",
                        remediation=f"Add a passphrase: ssh-keygen -p -f ~/.ssh/{key.name}",
                        verified=True,
                    )
                )
    agent = run(["ssh-add", "-l"], timeout=3)
    if agent.ok:
        count = len([line for line in agent.stdout.splitlines() if line.strip()])
        result.findings.append(
            Finding(
                id=finding_id("file", "ssh-agent"),
                category="file",
                severity="medium",
                title=f"ssh-agent has {count} key(s) loaded",
                source="ssh-add -l",
                evidence=f"{count} key(s)",
                capabilities=["push_code"],
                impact="While the agent is running it can use those keys for git/ssh without knowing the passphrase.",
                remediation="Load keys with confirmation (`ssh-add -c`) or with an expiry (`ssh-add -t 1h`)",
                verified=True,
            )
        )
    return result
