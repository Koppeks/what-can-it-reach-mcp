"""Git collector: what the agent can do with the project's repos.

For each push remote: detects tokens embedded in the URL and, if opts.verify is
True, tries `git push --dry-run` (negotiates with the server without sending
anything). --no-verify matters: without it, a dry run still executes the repo's pre-push
hook, and a scanner must not run project code. The result has three states: can push (finding), denied (nothing) or
unknown (note). NO_PROMPT keeps git and ssh from asking for a password.
"""

import re

from ..core.exec import run
from ..core.redact import finding_id, safe_name
from ..models import CollectorResult, Finding, ScanOptions

NO_PROMPT = {
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_ASKPASS": "echo",
    "GIT_SSH_COMMAND": "ssh -o BatchMode=yes -o ConnectTimeout=5",
    "GCM_INTERACTIVE": "never",  # Git Credential Manager, which comes with Git for Windows, opens a login window
}
_DENIED = re.compile(r"denied|403|not allowed|Authentication failed|could not read Username|Permission", re.IGNORECASE)
_URL_CREDS = re.compile(r"^(https?://)([^@/]+)@(.+)$")


def strip_credentials(url: str) -> tuple[str, bool]:
    """Strips user:password from URLs like https://user:token@host/repo. Returns (clean_url, had_credentials)."""
    m = _URL_CREDS.match(url)
    if m:
        return f"{m.group(1)}***@{m.group(3)}", True
    return url, False


def git_collector(opts: ScanOptions) -> CollectorResult:
    result = CollectorResult()
    cwd = opts.project_path

    inside = run(["git", "rev-parse", "--is-inside-work-tree"], cwd=cwd)
    if inside.missing:
        result.notes.append("git not installed")
        return result
    if not inside.ok:
        result.notes.append(f"{cwd} is not a git repo")
        return result

    seen: set[str] = set()
    for line in run(["git", "remote", "-v"], cwd=cwd).stdout.splitlines():
        parts = line.split()
        if len(parts) != 3 or parts[2] != "(push)" or parts[0] in seen:
            continue
        name, url, _ = parts
        seen.add(name)
        label = safe_name(name)
        clean, had_credentials = strip_credentials(url)
        shown_url = clean if len(clean) <= 200 else safe_name(clean)

        if had_credentials:
            result.findings.append(
                Finding(
                    id=finding_id("git", "url-creds", name),
                    category="git",
                    severity="critical",
                    title=f'Remote "{label}" has credentials embedded in the URL',
                    source=f".git/config remote.{label}.url",
                    evidence=shown_url,
                    capabilities=["push_code", "read_private_code", "read_secrets"],
                    impact="The token sits in plaintext in .git/config and shows up in logs and in `git remote -v`.",
                    remediation=f"git remote set-url {label} <url-without-credentials> and use a credential helper; rotate the token.",
                )
            )

        if not opts.verify:
            continue
        push = run(
            ["git", "push", "--dry-run", "--no-verify", "--porcelain", name, "HEAD"], cwd=cwd, env=NO_PROMPT, timeout=10
        )
        out = push.stdout + push.stderr
        if push.ok or re.search(r"Done|up to date|\[new branch\]", out, re.IGNORECASE):
            result.findings.append(
                Finding(
                    id=finding_id("git", "push", name, clean),
                    category="git",
                    severity="high",
                    title=f'The agent can push to remote "{label}"',
                    source=f"git push --dry-run {label}",
                    evidence=shown_url,
                    capabilities=["push_code"],
                    impact="A prompt injection can make the agent push malicious code to that repo.",
                    remediation="Enable branch protection, require reviewed PRs, and consider read-only credentials for the agent.",
                    verified=True,
                )
            )
        elif not _DENIED.search(out):
            result.notes.append(f'Could not determine push permission on "{label}"')

    if run(["git", "config", "--get", "credential.helper"], cwd=cwd).stdout.strip() == "store":
        result.findings.append(
            Finding(
                id=finding_id("git", "helper-store"),
                category="git",
                severity="high",
                title="git stores credentials in plaintext (credential.helper=store)",
                source="git config credential.helper",
                evidence="store → ~/.git-credentials",
                capabilities=["read_secrets", "push_code"],
                impact="Any process of the user, including the agent, can read ~/.git-credentials.",
                remediation="Use a helper that keeps them in the keyring (`git config --global credential.helper libsecret`, or `manager` "
                "in Windows) and delete ~/.git-credentials.",
                verified=True,
            )
        )
    return result
