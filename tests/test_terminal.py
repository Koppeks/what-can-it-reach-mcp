import re

from what_can_it_reach_mcp.core.terminal import for_terminal

REPORT = """# Blast radius: F (risk 100/100)
Critical 1 · High 0 · Medium 0 · Low 0

## Prompt injection exposure: HIGH
## Toxic combinations
- [CRITICAL] **Cloud takeover**: An injection can use your cloud account. Caused by: AWS key in the environment (id 0123456789ab)

## Top findings
- [LOW] Something small (id ba9876543210) → Do this, and then do this other thing, which is longer than the terminal."""


def test_wraps_and_separates_the_fix():
    text = for_terminal(REPORT, 50, color=False)
    assert max(map(len, text.splitlines())) <= 50
    assert "**" not in text and "# " not in text and "\033" not in text
    assert "\n  Caused by: AWS key" in text
    assert "\n  → Do this, and then" in text
    # Nothing is lost or added
    words = REPORT.replace("**", "").replace("#", "").split()
    assert text.split() == words


def test_color_does_not_change_the_text():
    text = for_terminal(REPORT, 50)
    assert "\033[1;31mCRITICAL\033[0m" in text and "\033[36mLOW\033[0m" in text
    assert "\033[1mCloud takeover\033[0m" in text
    assert re.sub(r"\033\[[\d;]*m", "", text) == for_terminal(REPORT, 50, color=False)
