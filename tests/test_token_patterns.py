import pytest

from what_can_it_reach_mcp.collectors.token_patterns import SUSPICIOUS_NAME, find_tokens, match_token


@pytest.mark.parametrize(
    ("value", "provider"),
    [
        ("ghp_" + "a" * 36, "GitHub token"),
        ("github_pat_" + "a" * 70, "GitHub fine-grained PAT"),
        ("sk-ant-api03" + "a" * 40, "Anthropic API key"),
        ("sk-proj-" + "a" * 40, "OpenAI API key"),
        ("AKIA" + "A" * 16, "AWS access key id"),
        ("npm_" + "a" * 36, "npm token"),
        ("pypi-AgEIcHlwaS5vcmc" + "a" * 60, "PyPI token"),
        ("dckr_pat_" + "a" * 27, "Docker Hub token"),
        ("hf_" + "a" * 34, "Hugging Face token"),
        ("dop_v1_" + "a" * 64, "DigitalOcean token"),
        ("HRKU-AA" + "a" * 58, "Heroku API key"),
        ("sbp_" + "a" * 40, "Supabase token"),
        ("dapi" + "a" * 32, "Databricks token"),
        ("hvs." + "a" * 95, "Vault token"),
        ("AIza" + "a" * 35, "Google API key"),
        ("gsk_" + "a" * 52, "Groq API key"),
        ("xai-" + "a" * 80, "xAI API key"),
        ("shpat_" + "a" * 32, "Shopify token"),
        ("SG." + "a" * 22 + "." + "a" * 43, "SendGrid API key"),
        ("lin_api_" + "a" * 40, "Linear API key"),
        ("ntn_" + "1" * 11 + "a" * 35, "Notion token"),
        ("ATATT3" + "a" * 180, "Atlassian token"),
        ("https://hooks.slack.com/services/" + "T00000000/B00000000/" + "a" * 24, "Slack webhook"),
        ("https://discord.com/api/webhooks/123456789/" + "a" * 68, "Discord webhook"),
    ],
)
def test_detects_provider(value, provider):
    pattern = match_token(value)
    assert pattern is not None
    assert pattern.provider == provider


@pytest.mark.parametrize(
    "value", ["localhost", "/usr/bin:/bin", "hello world", "https://hooks.slack.com/", "xai-project", "SK" + "a" * 32]
)
def test_ignores_normal_values(value):
    assert match_token(value) is None


@pytest.mark.parametrize(
    ("name", "suspicious"),
    [("DB_PASSWORD", True), ("DB_PASS", True), ("MY_API_KEY", True), ("SSH_ASKPASS", False), ("SSH_AUTH_SOCK", False)],
)
def test_suspicious_names(name, suspicious):
    assert bool(SUSPICIOUS_NAME.search(name)) is suspicious


@pytest.mark.parametrize(
    "text",
    [
        'curl -H "Authorization: Bearer {}" https://api.github.com',
        "export GITHUB_TOKEN={}",
        "https://user:{}@github.com/a/b",
        ": 1700000000:0;gh auth login --with-token <<< '{}'",
    ],
)
def test_find_tokens_inside_a_text(text):
    token = "ghp_" + "a" * 36
    assert [t for t, _ in find_tokens(text.format(token))] == [token]
