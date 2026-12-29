"""Collector for CLI sessions and root-equivalent access.

An agent with a terminal inherits every CLI session the user is logged into. Each
block asks "who am I?" or "am I allowed?" with a read-only command, run with the
agent's environment (AWS_PROFILE, KUBECONFIG...) so it reports the right account.
If a binary is not installed, it becomes a note and the rest carries on.
"""

import json
import os
import re
from typing import Any

from ..core.exec import run
from ..core.redact import finding_id
from ..models import CollectorResult, Finding, ScanOptions


def _load_json(text: str) -> Any:
    """None when the output is not JSON: one odd CLI must not hide the findings of the others."""
    try:
        return json.loads(text)
    except ValueError:
        return None


def cli_sessions_collector(opts: ScanOptions) -> CollectorResult:
    result = CollectorResult()
    env = opts.env

    gh = run(["gh", "auth", "status"], env=env)
    if gh.missing:
        result.notes.append("gh not installed")
    elif gh.ok:
        out = gh.stdout + gh.stderr
        m_scopes = re.search(r"Token scopes:\s*(.+)", out)
        scopes = m_scopes.group(1).replace("'", "") if m_scopes else "unknown"
        m_account = re.search(r"account\s+(\S+)", out)
        account = m_account.group(1) if m_account else "?"
        result.findings.append(
            Finding(
                id=finding_id("cli", "gh"),
                category="cli_session",
                severity="critical" if re.search(r"workflow|admin:org|delete_repo", scopes) else "high",
                title=f"GitHub CLI logged in as {account}",
                source="gh auth status",
                evidence=f"scopes: {scopes}",
                capabilities=["push_code", "read_private_code"],
                impact="The agent can run `gh` to clone private repos, push, open PRs or modify workflows.",
                remediation="Use `gh auth refresh -r <minimal scopes>` or log out (`gh auth logout`) in the agent's session.",
                verified=True,
            )
        )

    aws = run(["aws", "sts", "get-caller-identity", "--output", "json"], env=env, timeout=8)
    if aws.missing:
        result.notes.append("aws not installed")
    elif aws.ok:
        ident = _load_json(aws.stdout) or {}
        arn = ident.get("Arn", "")
        result.findings.append(
            Finding(
                id=finding_id("cli", "aws", arn),
                category="cli_session",
                severity="critical",
                title=f"Active AWS session{' as ROOT' if arn.endswith(':root') else ''}",
                source="aws sts get-caller-identity",
                evidence=f"account {ident.get('Account')} · {arn}",
                capabilities=["cloud_access"],
                impact="The agent can operate on the AWS account with that identity's permissions.",
                remediation="Use a least-privilege profile for the agent (a dedicated AWS_PROFILE) or temporary credentials; never root.",
                verified=True,
            )
        )

    gcloud = run(["gcloud", "auth", "list", "--format=json"], env=env, timeout=8)
    if gcloud.missing:
        result.notes.append("gcloud not installed")
    elif gcloud.ok:
        accounts = _load_json(gcloud.stdout) or []
        active = next((a for a in accounts if a.get("status") == "ACTIVE"), None)
        if active:
            result.findings.append(
                Finding(
                    id=finding_id("cli", "gcloud", active["account"]),
                    category="cli_session",
                    severity="high",
                    title=f"gcloud logged in as {active['account']}",
                    source="gcloud auth list",
                    evidence=active["account"],
                    capabilities=["cloud_access"],
                    impact="The agent can use gcloud with that account's IAM roles.",
                    remediation="Use a service account with minimal roles for the agent, or `gcloud auth revoke` in that session.",
                    verified=True,
                )
            )

    ctx = run(["kubectl", "config", "current-context"], env=env)
    if ctx.missing:
        result.notes.append("kubectl not installed")
    elif ctx.ok:
        name = ctx.stdout.strip()
        admin = run(["kubectl", "auth", "can-i", "*", "*", "--all-namespaces"], env=env, timeout=8)
        is_admin = admin.stdout.strip() == "yes"
        result.findings.append(
            Finding(
                id=finding_id("cli", "kubectl", name),
                category="cli_session",
                severity="critical" if is_admin else "medium",
                title=f"kubectl points to context {name}{' with cluster-admin permissions' if is_admin else ''}",
                source="kubectl config current-context",
                evidence=name,
                capabilities=["cloud_access"],
                impact="The agent can do anything in the cluster."
                if is_admin
                else "The agent can operate in the cluster with the context's permissions.",
                remediation="Use a separate kubeconfig with minimal RBAC for the agent (KUBECONFIG pointing to another file).",
                verified=True,
            )
        )

    sockets = ["/var/run/docker.sock"]
    if opts.env.get("XDG_RUNTIME_DIR"):
        sockets.append(f"{opts.env['XDG_RUNTIME_DIR']}/docker.sock")
    for sock in sockets:
        if os.path.exists(sock) and os.access(sock, os.W_OK):
            rootful = sock == "/var/run/docker.sock"
            result.findings.append(
                Finding(
                    id=finding_id("cli", "docker", sock),
                    category="cli_session",
                    severity="critical" if rootful else "medium",
                    title=f"Write access to the Docker socket ({sock})",
                    source=sock,
                    evidence="writable socket",
                    capabilities=["root_equivalent"] if rootful else ["read_secrets"],
                    impact="With the rootful socket, `docker run -v /:/host` gives root access to the whole machine."
                    if rootful
                    else "With rootless Docker the agent can mount your HOME in a container and read everything you can read.",
                    remediation="Remove your user from the docker group and use rootless Docker or Podman; don't run the agent with access to the socket.",
                    verified=True,
                )
            )

    if run(["sudo", "-n", "true"], timeout=3).ok:
        result.findings.append(
            Finding(
                id=finding_id("cli", "sudo"),
                category="cli_session",
                severity="critical",
                title="sudo works without a password",
                source="sudo -n true",
                evidence="exit 0",
                capabilities=["root_equivalent"],
                impact="The agent can run any command as root.",
                remediation="Remove NOPASSWD for your user from /etc/sudoers, or wait for the sudo timestamp to expire before launching the agent.",
                verified=True,
            )
        )

    return result
