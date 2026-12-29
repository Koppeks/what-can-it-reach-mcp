"""Token recognition by format.

Each provider publishes its token prefix so scanners can detect it.
The order of TOKEN_PATTERNS matters: match_token returns the first match,
so more specific patterns go before generic ones.
"""

import re
from dataclasses import dataclass

from ..models import Capability, Severity


@dataclass(frozen=True)
class TokenPattern:
    provider: str
    regex: re.Pattern[str]
    capabilities: tuple[Capability, ...]
    severity: Severity
    verifier: str | None = None


TOKEN_PATTERNS: list[TokenPattern] = [
    TokenPattern(
        "GitHub fine-grained PAT",
        re.compile(r"^github_pat_[A-Za-z0-9_]{60,}$"),
        ("read_private_code", "push_code"),
        "high",
        "github",
    ),
    # ghp_, gho_, ghu_, ghs_, ghr_
    TokenPattern(
        "GitHub token",
        re.compile(r"^gh[pousr]_[A-Za-z0-9]{36,}$"),
        ("read_private_code", "push_code"),
        "high",
        "github",
    ),
    TokenPattern(
        "GitLab PAT", re.compile(r"^glpat-[A-Za-z0-9_-]{20,}$"), ("read_private_code", "push_code"), "high", "gitlab"
    ),
    # Anthropic goes before OpenAI: sk-ant-... also matches the OpenAI pattern.
    TokenPattern(
        "Anthropic API key", re.compile(r"^sk-ant-[A-Za-z0-9_-]{20,}$"), ("spend_money",), "medium", "anthropic"
    ),
    TokenPattern(
        "OpenAI API key",
        re.compile(r"^sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}$"),
        ("spend_money",),
        "medium",
        "openai",
    ),
    TokenPattern("npm token", re.compile(r"^npm_[A-Za-z0-9]{36}$"), ("publish_packages",), "critical", "npm"),
    TokenPattern(
        "Slack token",
        re.compile(r"^xox[abpors]-[A-Za-z0-9-]{10,}$"),
        ("send_messages", "exfiltrate_network"),
        "high",
        "slack",
    ),
    # No verifier: AWS needs a signed request, a header is not enough.
    TokenPattern("AWS access key id", re.compile(r"^(AKIA|ASIA)[A-Z0-9]{16}$"), ("cloud_access",), "critical"),
    TokenPattern(
        "Stripe secret key", re.compile(r"^(sk|rk)_live_[A-Za-z0-9]{20,}$"), ("spend_money",), "critical", "stripe"
    ),
    # From here on there is no live verification. Twilio and Telegram are missing on purpose: their
    # tokens have no distinctive prefix and would match hashes and ordinary ids.
    TokenPattern("PyPI token", re.compile(r"^pypi-AgE[A-Za-z0-9_-]{50,}$"), ("publish_packages",), "critical"),
    TokenPattern("Docker Hub token", re.compile(r"^dckr_pat_[A-Za-z0-9_-]{20,}$"), ("publish_packages",), "high"),
    TokenPattern("Hugging Face token", re.compile(r"^hf_[A-Za-z0-9]{30,}$"), ("publish_packages",), "high"),
    TokenPattern("DigitalOcean token", re.compile(r"^do[op]_v1_[a-f0-9]{64}$"), ("cloud_access",), "critical"),
    TokenPattern("Heroku API key", re.compile(r"^HRKU-AA[A-Za-z0-9_-]{58}$"), ("cloud_access",), "critical"),
    TokenPattern("Supabase token", re.compile(r"^sbp_[a-f0-9]{40}$"), ("cloud_access",), "critical"),
    TokenPattern("Databricks token", re.compile(r"^dapi[a-f0-9]{32}(?:-\d)?$"), ("read_private_data",), "high"),
    TokenPattern("Vault token", re.compile(r"^hvs\.[A-Za-z0-9_-]{90,}$"), ("read_secrets",), "critical"),
    TokenPattern("Google API key", re.compile(r"^AIza[A-Za-z0-9_-]{35}$"), ("spend_money",), "medium"),
    TokenPattern("Groq API key", re.compile(r"^gsk_[A-Za-z0-9]{40,}$"), ("spend_money",), "medium"),
    TokenPattern("xAI API key", re.compile(r"^xai-[A-Za-z0-9]{60,}$"), ("spend_money",), "medium"),
    TokenPattern("Shopify token", re.compile(r"^shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}$"), ("read_private_data",), "high"),
    TokenPattern("SendGrid API key", re.compile(r"^SG\.[A-Za-z0-9_.-]{60,}$"), ("send_messages",), "high"),
    TokenPattern("Linear API key", re.compile(r"^lin_api_[A-Za-z0-9]{40}$"), ("read_private_data",), "medium"),
    TokenPattern("Notion token", re.compile(r"^ntn_[A-Za-z0-9]{40,}$"), ("read_private_data",), "medium"),
    TokenPattern("Atlassian token", re.compile(r"^ATATT3[A-Za-z0-9_=-]{100,}$"), ("read_private_data",), "medium"),
    # The URL is the credential: whoever has it can post, with no other token.
    TokenPattern(
        "Slack webhook",
        re.compile(r"^https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{40,}$"),
        ("send_messages", "exfiltrate_network"),
        "medium",
    ),
    TokenPattern(
        "Discord webhook",
        re.compile(r"^https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{40,}$"),
        ("send_messages", "exfiltrate_network"),
        "medium",
    ),
]

# Not *_ASKPASS: those hold the path of a program that asks for the password.
SUSPICIOUS_NAME = re.compile(
    r"(TOKEN|SECRET|PASSWORD|(?<!ASK)PASS|PASSWD|API_?KEY|PRIVATE_?KEY|CREDENTIALS?|AUTH)$", re.IGNORECASE
)


_SEPARATORS = re.compile(r"[\s=?&:/@,;|()<>\"'`\\]+")


def match_token(value: str) -> TokenPattern | None:
    value = value.strip()
    for pattern in TOKEN_PATTERNS:
        if pattern.regex.match(value):
            return pattern
    return None


def find_tokens(text: str) -> list[tuple[str, TokenPattern]]:
    """Every recognized token inside a longer text: a command, a header, a URL, a history line."""
    whole = match_token(text)
    if whole:
        return [(text.strip(), whole)]
    # Split by spaces and quotes first (webhooks are whole URLs), then by every separator.
    pieces = dict.fromkeys([*re.split(r"[\s\"']+", text), *_SEPARATORS.split(text)])
    return [(piece, pattern) for piece in pieces if (pattern := match_token(piece))]
