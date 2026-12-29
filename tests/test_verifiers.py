import httpx
import pytest

from what_can_it_reach_mcp.collectors import verifiers
from what_can_it_reach_mcp.collectors.env import env_collector
from what_can_it_reach_mcp.collectors.token_patterns import TOKEN_PATTERNS
from what_can_it_reach_mcp.core.http import safe_request
from what_can_it_reach_mcp.models import ScanOptions


def fake_severity(method: str, url: str, headers: dict[str, str], timeout: float = 5) -> httpx.Response:
    return httpx.Response(status_code=200, json={"login": "username"}, headers={"x-oauth-scopes": "repo, workflow"})


def fake_401(method: str, url: str, headers: dict[str, str], timeout: float = 5) -> httpx.Response:
    return httpx.Response(status_code=401)


def fake_200_fine_grained(method: str, url: str, headers: dict[str, str], timeout: float = 5) -> httpx.Response:
    return httpx.Response(status_code=200, json={"login": "username"})


def fake_connection_error(method: str, url: str, headers: dict[str, str], timeout: float = 5) -> httpx.Response:
    raise httpx.ConnectError(message="Connection failed test")


def fake_status(status: int, body: dict | None = None):
    """Builds a fake safe_request that always answers with this status."""
    return lambda *args, **kwargs: httpx.Response(status, json=body or {})


def test_github_severity(monkeypatch):
    monkeypatch.setattr(verifiers, "safe_request", fake_severity)
    fr = verifiers.verify_token("github", "X")
    assert fr.severity == "critical"
    assert fr.capabilities is not None
    assert "push_code" in fr.capabilities


def test_github_401(monkeypatch):
    monkeypatch.setattr(verifiers, "safe_request", fake_401)
    fr = verifiers.verify_token("github", "X")
    assert fr.valid is False


def test_github_200_fine_grained(monkeypatch):
    monkeypatch.setattr(verifiers, "safe_request", fake_200_fine_grained)
    fr = verifiers.verify_token("github", "X")
    assert fr.valid is True
    assert "fine-grained" in fr.detail


def test_github_connection_error(monkeypatch):
    monkeypatch.setattr(verifiers, "safe_request", fake_connection_error)
    fr = verifiers.verify_token("github", "X")
    assert fr.valid is None
    assert fr.notes
    assert "Connection failed test" in fr.notes[0]


def test_error_never_contains_the_token(monkeypatch):
    """httpx quotes the whole header when it is malformed, for example with a line break inside."""

    def fake(method, url, headers, timeout=5):
        raise httpx.LocalProtocolError(f"Illegal header value {headers['Authorization'].encode()!r}")

    token = "ghp_" + "Z" * 36
    monkeypatch.setattr(verifiers, "safe_request", fake)
    fr = verifiers.verify_token("github", token + "\n")
    assert fr.notes
    assert token not in fr.notes[0]


def test_unexpected_response_does_not_raise(monkeypatch):
    monkeypatch.setattr(verifiers, "safe_request", lambda *a, **k: httpx.Response(200, json=["not", "a", "dict"]))
    fr = verifiers.verify_token("slack", "xoxb-1234567890")
    assert fr.valid is None
    assert fr.notes


@pytest.mark.parametrize("prefix", ["sk_live_", "rk_live_"])
def test_stripe_valid(monkeypatch, prefix):
    monkeypatch.setattr(verifiers, "safe_request", fake_status(200, {"available": []}))
    fr = verifiers.verify_token("stripe", prefix + "a" * 24)
    assert fr.valid is True
    assert fr.severity == "critical"
    assert fr.capabilities == ["spend_money"]
    assert ("restricted" in fr.detail) == (prefix == "rk_live_")


def test_stripe_invalid(monkeypatch):
    monkeypatch.setattr(verifiers, "safe_request", fake_status(401))
    assert verifiers.verify_token("stripe", "sk_live_x").valid is False


def test_stripe_403_is_an_active_restricted_key(monkeypatch):
    monkeypatch.setattr(verifiers, "safe_request", fake_status(403))
    fr = verifiers.verify_token("stripe", "rk_live_x")
    assert fr.valid is True
    assert "restricted" in fr.detail


def test_stripe_server_error_is_unknown(monkeypatch):
    monkeypatch.setattr(verifiers, "safe_request", fake_status(500))
    fr = verifiers.verify_token("stripe", "sk_live_x")
    assert fr.valid is None
    assert fr.notes == ["Stripe responded 500"]


@pytest.mark.parametrize("kind", ["openai", "anthropic"])
def test_simple_check_403_is_unknown_not_invalid(monkeypatch, kind):
    monkeypatch.setattr(verifiers, "safe_request", fake_status(403))
    assert verifiers.verify_token(kind, "x").valid is None


def test_anthropic_sends_the_version_header(monkeypatch):
    """The API rejects every request without anthropic-version."""
    sent = {}

    def fake(method, url, headers, timeout=5):
        sent.update(headers)
        return httpx.Response(200, json={})

    monkeypatch.setattr(verifiers, "safe_request", fake)
    assert verifiers.verify_token("anthropic", "x").valid is True
    assert sent["anthropic-version"] == "2023-06-01"


def test_every_pattern_verifier_exists():
    assert {p.verifier for p in TOKEN_PATTERNS if p.verifier} == set(verifiers.VERIFIERS)


def scan_env(env: dict[str, str]):
    return env_collector(ScanOptions(project_path="", home_dir="", verify=True, env=env))


def test_env_collector_applies_the_verification(monkeypatch):
    result = verifiers.VerifyResult(valid=True, severity="critical", detail="Test detail for token", notes=["a note"])
    monkeypatch.setattr(verifiers, "verify_token", lambda kind, token: result)
    fr = scan_env({"GITHUB_TOKEN": "ghp_" + "a" * 36})
    assert fr.notes == ["a note"]
    assert fr.findings[0].verified is True
    assert fr.findings[0].severity == "critical"
    assert "Test detail for token" in fr.findings[0].evidence


def test_env_collector_revoked_token_grants_nothing(monkeypatch):
    monkeypatch.setattr(verifiers, "verify_token", lambda kind, token: verifiers.VerifyResult(valid=False))
    finding = scan_env({"GITHUB_TOKEN": "ghp_" + "a" * 36}).findings[0]
    assert finding.severity == "low"
    assert finding.capabilities == []
    assert "revoked" in finding.title


@pytest.mark.parametrize("url", ["https://evil.example/user", "http://api.github.com/user"])
def test_safe_request_blocks_other_destinations(url):
    with pytest.raises(ValueError, match="not allowed"):
        safe_request("GET", url, {})
