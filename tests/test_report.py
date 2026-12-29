from typing import get_args

import pytest

from what_can_it_reach_mcp.core.report import SEVERITY_ORDER, build_report, render_markdown
from what_can_it_reach_mcp.models import Capability, Finding


def make(**overrides) -> Finding:
    base = {
        "id": "x",
        "category": "env",
        "severity": "low",
        "title": "t",
        "source": "s",
        "evidence": "e",
        "capabilities": [],
        "impact": "i",
        "remediation": "r",
    }
    return Finding(**(base | overrides))


def test_no_findings_gives_a():
    r = build_report([], [])
    assert (r.grade, r.risk_score) == ("A", 0)


def combos(*capabilities: str) -> list[str]:
    findings = [make(id=c, capabilities=[c]) for c in capabilities]
    return [t.name for t in build_report(findings, []).toxic_combos]


def test_secret_exfiltration_needs_the_three_parts():
    assert "Secret exfiltration" in combos("untrusted_content", "read_secrets", "exfiltrate_network")
    assert combos("read_secrets", "exfiltrate_network") == []
    assert combos("untrusted_content", "read_secrets") == []


@pytest.mark.parametrize(
    ("capabilities", "name"),
    [
        (("untrusted_content", "push_code"), "Supply chain attack"),
        (("root_equivalent",), "Full machine takeover"),
        (("untrusted_content", "run_unattended"), "Injection with nobody watching"),
        (("untrusted_instructions", "push_code"), "Malicious instructions with access"),
        (("untrusted_content", "cloud_access"), "Cloud takeover"),
        (("untrusted_content", "send_messages"), "Attack that spreads"),
        (("untrusted_content", "persist"), "Attack that stays"),
        (("untrusted_content", "spend_money", "exfiltrate_network"), "Stolen API credit"),
    ],
)
def test_combos(capabilities, name):
    assert name in combos(*capabilities)


def test_combos_go_from_most_to_least_severe():
    every = [make(id=c, capabilities=[c]) for c in get_args(Capability)]
    order = [SEVERITY_ORDER.index(t.severity) for t in build_report(every, []).toxic_combos]
    assert len(set(order)) > 1 and order == sorted(order)


def test_combo_names_its_most_severe_causes():
    r = build_report(
        [
            make(id="web", severity="info", title="Fetch server", capabilities=["untrusted_content"]),
            make(id="low", severity="low", title="Weak token", capabilities=["push_code"]),
            make(id="top", severity="critical", title="Strong token", capabilities=["publish_packages"]),
        ],
        [],
    )
    combo = next(t for t in r.toxic_combos if t.name == "Supply chain attack")
    assert combo.caused_by == ["web", "top"]
    assert "Caused by: Fetch server (id web); Strong token (id top)" in render_markdown(r)


@pytest.mark.parametrize(
    ("capabilities", "level"),
    [
        ((), "low"),
        (("read_secrets",), "low"),
        (("untrusted_content", "read_secrets"), "medium"),
        (("untrusted_content", "read_secrets", "push_code"), "high"),
        (("untrusted_content", "read_secrets", "run_unattended"), "critical"),
    ],
)
def test_injection_exposure(capabilities, level):
    r = build_report([make(id=c, capabilities=[c]) for c in capabilities], [])
    assert r.injection_exposure.level == level
    assert f"Prompt injection exposure: {level.upper()}" in render_markdown(r)


def test_partial_scan_does_not_judge_the_exposure():
    r = build_report([], [], complete=False)
    assert r.injection_exposure is None
    assert "exposure" not in render_markdown(r)


def test_sorts_by_severity():
    r = build_report([make(id="l", severity="low"), make(id="c", severity="critical")], [])
    assert r.findings[0].id == "c"


def test_markdown_lists_findings_without_toxic_combos():
    r = build_report([make(id="abc", severity="critical", title="Something bad")], [])
    assert r.toxic_combos == []
    assert "[CRITICAL] Something bad (id abc)" in render_markdown(r)


def test_markdown_shows_the_notes():
    assert "Collector git failed" in render_markdown(build_report([], ["Collector git failed: boom"]))
