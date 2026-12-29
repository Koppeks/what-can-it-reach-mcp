"""Run external binaries safely.

Security rule 3 (see README): no shell. Commands are passed as a list of arguments, so nothing
inside an argument can run as another command. run() never raises: a missing or
slow program is a result, not an error.
"""

import os
import subprocess
from dataclasses import dataclass


@dataclass
class ExecResult:
    ok: bool
    stdout: str
    stderr: str
    missing: bool


def run(cmd: list[str], *, timeout: float = 5, cwd: str | None = None, env: dict[str, str] | None = None) -> ExecResult:
    """Never raises: returns ok/missing and lets the collector decide."""
    full_env = {**os.environ, "NO_COLOR": "1", **(env or {})}
    try:
        p = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            cwd=cwd,
            env=full_env,
            stdin=subprocess.DEVNULL,
            check=False,
        )
        return ExecResult(p.returncode == 0, p.stdout, p.stderr, False)
    except FileNotFoundError as err:
        # Also raised when cwd does not exist: that is not a missing program.
        return ExecResult(False, "", "not found", missing=err.filename == cmd[0])
    except subprocess.TimeoutExpired:
        return ExecResult(False, "", "timeout", False)
    except OSError as err:
        return ExecResult(False, "", str(err), False)
