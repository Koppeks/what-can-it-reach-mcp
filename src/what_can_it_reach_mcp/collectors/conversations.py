"""Tokens kept in past conversations of the agent.

Claude Code and Codex save every session in plaintext: what the person pasted, the files the
agent read and the output of its commands. A secret that was on screen once is still there.
The folder can weigh gigabytes, so this reads the end of the newest files up to a limit, and
the notes say how much was covered.

Conversations are full of examples and test values. Those that look invented are skipped, and
the rest stay "medium" until their issuer confirms that they work.
"""

import re
from pathlib import Path

from ..core.redact import finding_id, redact
from ..models import CollectorResult, Finding
from .token_patterns import match_token
from .verifiers import verify_finding

MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024  # about one second of searching
MAX_TOKENS = 10

# Cheap filter over raw bytes. match_token decides.
_CANDIDATE = re.compile(
    rb"(?<![A-Za-z0-9_-])(?:gh[pousr]_|github_pat_|glpat-|sk-|npm_|xox[abpors]-|AKIA|[rs]k_live_|pypi-AgE|dckr_pat_|hf_"
    rb"|do[op]_v1_|HRKU-AA|sbp_|dapi|hvs\.|AIza|gsk_|xai-|shp(?:at|ca|pa|ss)_|SG\.|lin_api_|ntn_|ATATT3)[A-Za-z0-9_.=-]{12,300}"
)
_INVENTED = re.compile(r"example|x{4}|0{6}|1234567|abcdef|your|fake|test|dummy", re.IGNORECASE)


def looks_invented(token: str) -> bool:
    return len(set(token[-20:])) < 9 or bool(_INVENTED.search(token))


def _newest_first(home: Path, env: dict[str, str]) -> list[tuple[Path, int]]:
    claude = Path(env.get("CLAUDE_CONFIG_DIR") or home / ".claude")
    codex = Path(env.get("CODEX_HOME") or home / ".codex")
    found = []
    for folder in (claude / "projects", codex / "sessions"):
        for path in folder.rglob("*.jsonl"):
            try:
                stat = path.stat()
            except OSError:
                continue
            found.append((stat.st_mtime, path, stat.st_size))
    return [(path, size) for _, path, size in sorted(found, key=lambda f: f[0], reverse=True)]


def scan_conversations(home: Path, env: dict[str, str], verify: bool = False) -> CollectorResult:
    result = CollectorResult()
    files = _newest_first(home, env)
    if not files:
        return result
    left, read = MAX_TOTAL_BYTES, 0
    seen: set[str] = set()
    for path, size in files:
        if left <= 0:
            break
        try:
            with path.open("rb") as f:
                f.seek(max(0, size - min(MAX_FILE_BYTES, left)))
                data = f.read(min(MAX_FILE_BYTES, left))
        except OSError:
            continue
        left -= len(data)
        read += len(data)
        # The ids use the position inside the file: conversations only grow at the end.
        for i, raw in enumerate(dict.fromkeys(_CANDIDATE.findall(data))):
            token = raw.decode("ascii").rstrip(".")
            pattern = match_token(token)
            if not pattern or token in seen or looks_invented(token):
                continue
            seen.add(token)
            if len(seen) > MAX_TOKENS:
                continue
            finding = Finding(
                id=finding_id("file", "conversation", path.name, pattern.provider, str(i)),
                category="file",
                severity="medium",
                title=f"{pattern.provider} in a past conversation of the agent",
                source=str(path),
                evidence=redact(token),
                capabilities=["read_secrets"],
                impact="It was on screen in that session and is still in plaintext. Any agent or program of yours can read it.",
                remediation="If it is real, rotate it. Claude Code deletes conversations after cleanupPeriodDays (30 by default): "
                "lower it, or delete the ones you do not need.",
            )
            if verify and pattern.verifier:
                result.notes += verify_finding(finding, pattern.verifier, token)
                if finding.verified and finding.severity == "medium":
                    finding.severity = pattern.severity
                    finding.capabilities = list(dict.fromkeys([*finding.capabilities, *pattern.capabilities]))
            result.findings.append(finding)
    total = sum(size for _, size in files)
    covered = "all of them" if read >= total else f"only the newest {read // 1_000_000} MB"
    result.notes.append(f"Past conversations: {len(files)} files, {total // 1_000_000} MB, {covered} checked")
    if len(seen) > MAX_TOKENS:
        result.notes.append(f"Past conversations: {len(seen)} tokens found, only {MAX_TOKENS} reported")
    return result
