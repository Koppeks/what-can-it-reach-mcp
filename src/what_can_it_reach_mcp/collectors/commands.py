"""What a shell command could do, judged only by its text. Nothing here runs anything.

Shared by the agent_config, instructions and auto_run collectors: permission rules, hooks, skills
and startup files all contain commands that run without anyone looking.
"""

import re

_FETCH = r"(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b"
_RUN = r"(?:sudo\s+)?(?:(?:ba|z|da)?sh|python\d?|node|iex|invoke-expression)\b"

# Code that nobody reviewed: `curl ... | sh`, `sh -c "$(curl ...)"`, `source <(curl ...)`, `base64 -d | sh`, `powershell -enc ...`
REMOTE_CODE = re.compile(
    rf"{_FETCH}[^\n|]*\|\s*{_RUN}"
    rf"|(?:ba|z|da)?sh\s+(?:-c\s+)?[\"']?(?:<\(|\$\()\s*{_FETCH}"
    rf"|(?:\beval|\bsource|(?:^|[\s;&])\.)\s+[\"']?(?:<\(|\$\()\s*{_FETCH}"
    rf"|base64\s+(?:-d|-D|--decode)\b[^\n|]*\|\s*{_RUN}"
    r"|powershell[^\n]*\s-e(?:nc|ncodedcommand)?\s",
    re.IGNORECASE,
)

# Allowing one of these with a wildcard is the same as allowing every command
INTERPRETERS = frozenset(
    "bash sh zsh dash fish eval exec env xargs sudo python python3 node deno bun ruby perl php "
    "npx bunx pnpx uvx uv pipx npm pnpm yarn make docker podman pwsh powershell".split()
)
# Words that leave the command open: `npm exec *`, `uv run *`, `docker run *`
_OPEN_SUBCOMMANDS = frozenset("exec run x dlx tool".split())
NETWORK_TOOLS = frozenset("curl wget nc ncat socat ssh scp sftp rsync ftp telnet".split())


def program_of(command: str) -> str:
    """The name of the program, safe to show. The rest of the command can carry a secret."""
    command = re.sub(r"^(?:\w+=\S*\s+)+", "", command.strip())  # NAME=value prefixes
    words = re.split(r"[\s:*]+", command, maxsplit=1)
    name = words[0].rsplit("/", 1)[-1] if words else ""
    return name if re.fullmatch(r"[\w.+-]+", name) else ""


def is_open_ended(pattern: str) -> bool:
    """True for `python *` or `npm run *`, False for `python build.py *`, which only adds arguments."""
    fixed = pattern.split("*", 1)[0].replace(":", " ").split()
    return not [w for w in fixed[1:] if w not in _OPEN_SUBCOMMANDS and not w.startswith("-")]
