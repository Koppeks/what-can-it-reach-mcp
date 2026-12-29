"""Live token verification against each provider's API.

Each verifier makes a read-only request and maps the response to a VerifyResult:
valid (200), invalid (401) or "unknown" (anything else). verify_token never raises, and
verify_finding applies its result to a finding.
"""

from collections.abc import Callable
from dataclasses import dataclass, field

import httpx

from ..core.http import safe_request
from ..models import Capability, Finding, Severity


@dataclass
class VerifyResult:
    valid: bool | None = None
    capabilities: list[Capability] | None = None
    severity: Severity | None = None
    detail: str | None = None  # Detail should carry only non sensitive/secret information
    notes: list[str] = field(default_factory=list)


def _npm(token: str) -> VerifyResult:
    r = safe_request("GET", "https://registry.npmjs.org/-/whoami", {"Authorization": f"Bearer {token}"})
    if r.status_code == 401:
        return VerifyResult(valid=False)
    if r.status_code != 200:
        return VerifyResult(notes=[f"npm responded {r.status_code}, cannot determine the validity of the key"])
    return VerifyResult(valid=True, detail=f"npm user {r.json().get('username')}")


def _github(token: str) -> VerifyResult:
    r = safe_request(
        "GET",
        "https://api.github.com/user",
        {
            "Authorization": f"Bearer {token}",
            "User-Agent": "what-can-it-reach-mcp",
            "Accept": "application/vnd.github+json",
        },
    )
    if r.status_code == 401:
        return VerifyResult(valid=False)
    if r.status_code != 200:
        return VerifyResult(notes=[f"GitHub responded {r.status_code}"])
    login = r.json().get("login")
    scopes_header = r.headers.get("x-oauth-scopes")
    if scopes_header is None:
        return VerifyResult(valid=True, detail=f"user {login} · fine-grained (permission not listable via API)")
    scopes = [s.strip() for s in scopes_header.split(",") if s.strip()]
    caps: list[Capability] = []
    severity: Severity = "medium"
    if "repo" in scopes:
        caps += ["push_code", "read_private_code"]
        severity = "high"
    if "public_repo" in scopes and "push_code" not in caps:
        caps.append("push_code")
    if "write:packages" in scopes:
        caps.append("publish_packages")
    if any(s in scopes for s in ("workflow", "admin:org", "delete_repo", "write:packages")):
        severity = "critical"
    return VerifyResult(
        valid=True, capabilities=caps, severity=severity, detail=f"user {login} · scopes: {', '.join(scopes) or 'none'}"
    )


def _gitlab(token: str) -> VerifyResult:
    r = safe_request("GET", "https://gitlab.com/api/v4/personal_access_tokens/self", {"PRIVATE-TOKEN": token})
    if r.status_code == 401:
        return VerifyResult(valid=False)
    if r.status_code != 200:
        return VerifyResult(notes=[f"GitLab responded {r.status_code}"])
    body = r.json()
    scopes: list[str] = body.get("scopes", [])
    caps: list[Capability] = []
    if "api" in scopes or "write_repository" in scopes:
        caps += ["push_code", "read_private_code"]
    elif "read_repository" in scopes:
        caps.append("read_private_code")
    return VerifyResult(
        valid=True,
        capabilities=caps,
        severity="critical" if "api" in scopes else "high",
        detail=f"scopes: {', '.join(scopes)} · expires: {body.get('expires_at') or 'never'}",
    )


def _simple_check(url: str, make_headers: Callable[[str], dict[str, str]]) -> Callable[[str], VerifyResult]:
    """For APIs that only answer valid/invalid"""

    def check(token: str) -> VerifyResult:
        r = safe_request("GET", url, make_headers(token))
        if r.status_code == 401:
            return VerifyResult(valid=False)
        # A 403 is "unknown", not "invalid": a restricted key without permission for this
        # endpoint, or a blocked region, also gets a 403 while the key still works.
        if r.status_code != 200:
            return VerifyResult(notes=[f"{httpx.URL(url).host} responded {r.status_code}"])
        return VerifyResult(valid=True)

    return check


def _slack(token: str) -> VerifyResult:
    r = safe_request("POST", "https://slack.com/api/auth.test", {"Authorization": f"Bearer {token}"})
    body = r.json()
    if not body.get("ok"):
        return VerifyResult(valid=False if body.get("error") in ("invalid_auth", "token_revoked") else None)
    return VerifyResult(
        valid=True,
        detail=f"workspace {body.get('team')} · user {body.get('user')} · "
        f"scopes: {r.headers.get('x-oauth-scopes', '?')}",
    )


def _stripe(token: str) -> VerifyResult:
    r = safe_request("GET", "https://api.stripe.com/v1/balance", {"Authorization": f"Bearer {token}"})
    if r.status_code == 401:
        return VerifyResult(valid=False)
    if r.status_code == 403:
        # Stripe authenticates before it checks permissions: a revoked key gets a 401. A 403 is a
        # live restricted key that cannot read the balance but may do other things, so it stays
        # valid and keeps the severity of its pattern.
        return VerifyResult(valid=True, detail="restricted key, active, permissions unknown")
    if r.status_code != 200:
        return VerifyResult(notes=[f"Stripe responded {r.status_code}"])
    kind = "restricted key" if token.startswith("rk_") else "secret key with full access to the account"
    return VerifyResult(valid=True, capabilities=["spend_money"], severity="critical", detail=kind)


VERIFIERS: dict[str, Callable[[str], VerifyResult]] = {
    "github": _github,
    "gitlab": _gitlab,
    "npm": _npm,
    "slack": _slack,
    "stripe": _stripe,
    "openai": _simple_check("https://api.openai.com/v1/models", lambda t: {"Authorization": f"Bearer {t}"}),
    "anthropic": _simple_check(
        "https://api.anthropic.com/v1/models", lambda t: {"x-api-key": t, "anthropic-version": "2023-06-01"}
    ),
}


def verify_token(kind: str, token: str) -> VerifyResult:
    fn = VERIFIERS.get(kind)
    if fn is None:
        return VerifyResult()
    token = token.strip()
    try:
        return fn(token)
    except Exception as err:  # an unexpected response must not cost us the other findings
        # httpx quotes the whole header in some errors, token included.
        return VerifyResult(notes=[f"Could not verify {kind}: {err}".replace(token, "***")])


def verify_finding(finding: Finding, kind: str, token: str) -> list[str]:
    """Verifies the token behind a finding, updates the finding in place and returns the notes."""
    v = verify_token(kind, token)
    if v.valid is False:
        finding.severity = "low"
        finding.title += " (invalid or revoked token)"
        finding.capabilities = []  # a dead token opens no attack path
    elif v.valid:
        finding.verified = True
        if v.capabilities is not None:
            # read_secrets comes from where the token is stored, not from its scopes.
            stored: list[Capability] = ["read_secrets"] if "read_secrets" in finding.capabilities else []
            finding.capabilities = [*v.capabilities, *stored]
        if v.severity:
            finding.severity = v.severity
        if v.detail:
            finding.evidence += f" · {v.detail}"
    return v.notes
