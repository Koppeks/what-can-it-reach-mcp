"""Builds the report from the findings of every collector.

The score adds a weight per finding and per toxic combination, capped at 100.
Combinations are the core idea: capabilities that are harmless on their own (reading
secrets, reaching the network) form an attack path together. Each combo is a set of
groups of alternatives and matches when at least one capability of each group is present.
injection_exposure uses the same capabilities to answer one question: if a prompt
injection reaches this agent, how far does it get?
render_markdown produces the short summary for the model; the full Report travels
separately as structuredContent.
"""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from ..models import Capability, CapabilityGrant, Finding, InjectionExposure, Report, Severity, ToxicComboResult
from .redact import one_line

SEVERITY_ORDER: list[Severity] = ["critical", "high", "medium", "low", "info"]
WEIGHT: dict[Severity, int] = {"critical": 25, "high": 10, "medium": 4, "low": 1, "info": 0}
COMBO_WEIGHT: dict[Severity, int] = {"critical": 15, "high": 8, "medium": 4, "low": 1, "info": 0}

Group = tuple[Capability, ...]


@dataclass(frozen=True)
class ToxicCombo:
    name: str
    severity: Severity
    requires: tuple[Group, ...]
    explanation: str


# The three parts of a prompt injection: a way in, something worth taking, a way to act.
ENTRY: Group = ("untrusted_content", "untrusted_instructions")
SENSITIVE: Group = ("read_secrets", "read_private_code", "read_private_data", "cloud_access", "root_equivalent")
ACTION: Group = (
    "exfiltrate_network",
    "push_code",
    "publish_packages",
    "send_messages",
    "spend_money",
    "cloud_access",
    "root_equivalent",
    "run_unattended",
)

TOXIC_COMBOS = [
    ToxicCombo(
        "Secret exfiltration",
        "critical",
        (ENTRY, ("read_secrets", "read_private_code", "read_private_data"), ("exfiltrate_network",)),
        "The agent reads text written by strangers, can read sensitive data AND can send it out: a prompt injection in a web "
        "page or issue is enough to steal it.",
    ),
    ToxicCombo(
        "Supply chain attack",
        "critical",
        (ENTRY, ("publish_packages", "push_code")),
        "The agent can modify code that others consume (repos or packages) while it processes untrusted content.",
    ),
    ToxicCombo(
        "Full machine takeover",
        "critical",
        (("root_equivalent",),),
        "The agent can escalate to root: no other local protection matters anymore.",
    ),
    ToxicCombo(
        "Injection with nobody watching",
        "critical",
        (ENTRY, ("run_unattended",)),
        "The agent reads untrusted text and runs commands without asking: nobody gets the chance to stop an attack.",
    ),
    ToxicCombo(
        "Malicious instructions with access",
        "critical",
        (("untrusted_instructions",), tuple(c for c in (*SENSITIVE, *ACTION) if c != "run_unattended")),
        "A suspicious instructions file is already loaded in an agent that holds real access: the injection is not a risk, it is "
        "inside.",
    ),
    ToxicCombo(
        "Cloud takeover",
        "critical",
        (ENTRY, ("cloud_access",)),
        "An injection can use your cloud account: create machines, read data or delete it.",
    ),
    ToxicCombo(
        "Attack that spreads",
        "high",
        (ENTRY, ("send_messages",)),
        "The agent can write to other people in your name: an injection can pass itself on to their agents.",
    ),
    ToxicCombo(
        "Attack that stays",
        "medium",
        (ENTRY, ("persist",)),
        "An injection can get a note saved in the agent's memory and keep acting in later sessions, when the page or issue it "
        "came from is long gone.",
    ),
    ToxicCombo(
        "Stolen API credit",
        "high",
        (ENTRY, ("spend_money",), ("exfiltrate_network",)),
        "An injection can take an API key out and spend on your account until you notice.",
    ),
]


def _grade(score: int) -> Literal["A", "B", "C", "D", "F"]:
    if score == 0:
        return "A"
    if score < 15:
        return "B"
    if score < 40:
        return "C"
    if score < 70:
        return "D"
    return "F"


def injection_exposure(granted: dict[Capability, list[str]]) -> InjectionExposure:
    """How far a prompt injection gets, by how many of its three parts are present.

    It measures what the agent can reach, not how easily the model is fooled. "low" means
    that parts were not detected, not that they do not exist.
    """
    entry, sensitive, actions = ([c for c in group if c in granted] for group in (ENTRY, SENSITIVE, ACTION))
    unattended = "run_unattended" in granted
    parts = sum(map(bool, (entry, sensitive, actions)))
    if parts == 3 and unattended:
        return InjectionExposure(
            level="critical",
            entry_points=entry,
            sensitive_access=sensitive,
            actions=actions,
            unattended=True,
            explanation="An attack has a way in, something to take and a way to act, and no person approves the commands.",
        )
    missing = [
        name
        for name, found in (
            ("a way in (untrusted text)", entry),
            ("sensitive access", sensitive),
            ("a way to act outside", actions),
        )
        if not found
    ]
    levels: dict[int, Literal["low", "medium", "high"]] = {3: "high", 2: "medium"}
    return InjectionExposure(
        level=levels.get(parts, "low"),
        entry_points=entry,
        sensitive_access=sensitive,
        actions=actions,
        unattended=unattended,
        explanation=f"Not detected: {', '.join(missing)}. An attack needs all three parts."
        if missing
        else "An attack has a way in, something to take and a way to act. Removing any one of the three breaks it.",
    )


def build_report(
    findings: list[Finding], notes: list[str], now: datetime | None = None, complete: bool = True
) -> Report:
    """complete=False means that some check did not run, so the exposure cannot be judged."""
    findings = [
        f.model_copy(
            update={k: one_line(getattr(f, k)) for k in ("title", "source", "evidence", "impact", "remediation")}
        )
        for f in findings
    ]
    ordered = sorted(findings, key=lambda f: SEVERITY_ORDER.index(f.severity))
    counts: dict[str, int] = {s: 0 for s in SEVERITY_ORDER}
    for f in ordered:
        counts[f.severity] += 1
    granted: dict[Capability, list[str]] = {}
    for f in ordered:
        for cap in f.capabilities:
            granted.setdefault(cap, []).append(f.id)
    position = {f.id: i for i, f in enumerate(ordered)}
    combos = [
        ToxicComboResult(
            name=c.name,
            severity=c.severity,
            explanation=c.explanation,
            # One finding per group, the most severe one that provides it.
            caused_by=list(
                dict.fromkeys(
                    min((granted[cap][0] for cap in group if cap in granted), key=lambda i: position[i])
                    for group in c.requires
                )
            ),
        )
        for c in TOXIC_COMBOS
        if all(any(cap in granted for cap in group) for group in c.requires)
    ]
    score = min(100, sum(WEIGHT[f.severity] for f in ordered) + sum(COMBO_WEIGHT[c.severity] for c in combos))
    return Report(
        risk_score=score,
        grade=_grade(score),
        counts=counts,
        capabilities=[CapabilityGrant(capability=c, granted_by=ids) for c, ids in granted.items()],
        toxic_combos=sorted(combos, key=lambda c: SEVERITY_ORDER.index(c.severity)),
        injection_exposure=injection_exposure(granted) if complete else None,
        findings=ordered,
        notes=[one_line(n) for n in notes],
        scanned_at=(now or datetime.now(UTC)).isoformat(),
    )


def render_markdown(r: Report, max_findings: int = 10) -> str:
    """Short summary for the model (goes in `content`); the full detail goes in structuredContent."""
    titles = {f.id: f.title for f in r.findings}
    lines = [
        f"# Blast radius: {r.grade} (risk {r.risk_score}/100)",
        f"Critical {r.counts['critical']} · High {r.counts['high']} · Medium {r.counts['medium']} · Low {r.counts['low']}",
    ]
    if r.injection_exposure:
        e = r.injection_exposure
        lines += ["", f"## Prompt injection exposure: {e.level.upper()}", e.explanation]
        for name, found in (("Way in", e.entry_points), ("Can take", e.sensitive_access), ("Can act", e.actions)):
            lines.append(f"- {name}: {', '.join(found) or 'not detected'}")
    if r.toxic_combos:
        lines += ["", "## Toxic combinations"]
        for t in r.toxic_combos:
            causes = "; ".join(f"{titles[i]} (id {i})" for i in t.caused_by)
            lines.append(f"- [{t.severity.upper()}] **{t.name}**: {t.explanation} Caused by: {causes}")
    relevant = [f for f in r.findings if f.severity != "info"]
    lines += ["", "## Top findings"]
    for f in relevant[:max_findings]:
        lines.append(f"- [{f.severity.upper()}] {f.title} (id {f.id}) → {f.remediation}")
    if len(relevant) > max_findings:
        lines.append(f"... and {len(relevant) - max_findings} more (see structuredContent or use explain_finding).")
    if not relevant:
        lines.append("None.")
    if r.notes:
        # A check that failed or was skipped must be visible: otherwise it reads as "all clear".
        lines += ["", "## Scan notes"]
        lines += [f"- {note}" for note in r.notes]
    return "\n".join(lines)
