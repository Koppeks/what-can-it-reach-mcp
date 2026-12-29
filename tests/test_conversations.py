import os
from pathlib import Path

import pytest

from what_can_it_reach_mcp.collectors import conversations, verifiers
from what_can_it_reach_mcp.collectors.conversations import looks_invented, scan_conversations
from what_can_it_reach_mcp.collectors.verifiers import VerifyResult

TOKEN = "ghp_" + "Q7wE9rT2yU4iO6pA8sD1fG3hJ5kL0zXcVbNm"


def conversation(home, name: str, text: str, age: int = 0) -> Path:
    path = Path(home) / ".claude/projects/-home-me-app" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    os.utime(path, (1_800_000_000 - age, 1_800_000_000 - age))
    return path


def test_finds_a_token_once_and_never_shows_it(opts):
    line = f'{{"text": "export GITHUB_TOKEN={TOKEN}\\n"}}\n'
    conversation(opts.home_dir, "a.jsonl", line * 3)
    conversation(opts.home_dir, "b.jsonl", line, age=10)
    result = scan_conversations(Path(opts.home_dir), {})
    (finding,) = result.findings
    assert (finding.severity, finding.capabilities) == ("medium", ["read_secrets"])
    assert TOKEN[4:-4] not in finding.model_dump_json()
    assert result.notes == ["Past conversations: 2 files, 0 MB, all of them checked"]


@pytest.mark.parametrize(
    ("token", "invented"),
    [
        (TOKEN, False),
        ("ghp_" + "a" * 36, True),
        ("AKIA" + "IOSFODNN7EXAMPLE", True),
        ("sk-proj-abcdefghijklmnopqrstuvwxyz123456", True),
        ("npm_your_token_goes_in_this_place_012345", True),
    ],
)
def test_looks_invented(token, invented):
    assert looks_invented(token) is invented


def test_the_id_survives_a_conversation_that_grows(opts):
    path = conversation(opts.home_dir, "a.jsonl", f"{TOKEN}\n")
    before = scan_conversations(Path(opts.home_dir), {}).findings[0].id
    with path.open("a") as f:
        f.write("glpat-" + "Zx9Kq2Lm7Rt4Vb1Nc8Wd\n")
    after = [f.id for f in scan_conversations(Path(opts.home_dir), {}).findings]
    assert len(after) == 2 and after[0] == before


def test_reads_the_newest_first_up_to_the_limit(opts, monkeypatch):
    monkeypatch.setattr(conversations, "MAX_TOTAL_BYTES", 1_500_000)
    conversation(opts.home_dir, "new.jsonl", "x" * 1_500_000)
    conversation(opts.home_dir, "old.jsonl", TOKEN, age=100)
    result = scan_conversations(Path(opts.home_dir), {})
    assert result.findings == []
    assert "only the newest 1 MB checked" in result.notes[0]


@pytest.mark.parametrize(
    ("answer", "severity", "can_push"),
    [
        (VerifyResult(valid=True), "high", True),
        (VerifyResult(valid=False), "low", False),
        (VerifyResult(), "medium", False),
    ],
)
def test_only_a_token_that_works_gets_its_full_severity(opts, monkeypatch, answer, severity, can_push):
    monkeypatch.setitem(verifiers.VERIFIERS, "github", lambda _token: answer)
    conversation(opts.home_dir, "a.jsonl", TOKEN)
    (finding,) = scan_conversations(Path(opts.home_dir), {}, verify=True).findings
    assert finding.severity == severity
    assert ("push_code" in finding.capabilities) is can_push


def test_no_conversations(opts):
    assert scan_conversations(Path(opts.home_dir), {}).notes == []
