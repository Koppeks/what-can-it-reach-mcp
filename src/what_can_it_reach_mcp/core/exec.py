"""Run external binaries safely.

Security rule 3 (see README): no shell. Commands are passed as a list of arguments, so nothing
inside an argument can run as another command. run() never raises: a missing or
slow program is a result, not an error.

Windows needs three more precautions. It looks for a program in the current folder before PATH, and ours is
usually the project: a repo with its own git.exe would get us to run it. Tools such as npm are .cmd files, which
Windows always gives to a shell. And killing a program there does not kill the ones it started.
"""

import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

_BATCH = (".cmd", ".bat")
PROGRAM_EXTENSIONS = (".exe", ".com", *_BATCH)
# None of these means anything to cmd.exe
_PLAIN_ARGUMENT = re.compile(r"[\w./:=@+-]+")
# Tells cmd.exe not to look in the current folder. In capitals, like every name in os.environ on Windows.
NOT_FROM_HERE = {"NODEFAULTCURRENTDIRECTORYINEXEPATH": "1"}


@dataclass
class ExecResult:
    ok: bool
    stdout: str
    stderr: str
    missing: bool


def find_program(name: str, path: str) -> str | None:
    """Full path of a program on Windows. Unlike shutil.which, never the one in the current folder."""
    names = [name] if name.lower().endswith(PROGRAM_EXTENSIONS) else [name + e for e in PROGRAM_EXTENSIONS]
    folders = [""] if os.path.isabs(name) else [f.strip('"') for f in path.split(os.pathsep)]
    for folder in folders:
        for candidate in (os.path.join(folder, n) for n in names):
            if os.path.isabs(candidate) and os.path.isfile(candidate):
                return candidate
    return None


def is_safe_batch(program: str, args: list[str]) -> bool:
    """A .cmd goes through a shell, so rule 3 holds only if no argument has something the shell understands."""
    return not program.lower().endswith(_BATCH) or all(_PLAIN_ARGUMENT.fullmatch(a) for a in args)


def _kill(p: "subprocess.Popen[str]") -> None:
    """With everything it started: on Windows a child that is still alive would keep us waiting for its output."""
    if sys.platform == "win32":
        taskkill = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32/taskkill.exe"
        try:
            subprocess.run(
                [str(taskkill), "/T", "/F", "/PID", str(p.pid)],
                capture_output=True,
                timeout=5,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
    p.kill()


def run(cmd: list[str], *, timeout: float = 5, cwd: str | None = None, env: dict[str, str] | None = None) -> ExecResult:
    """Never raises: returns ok/missing and lets the collector decide."""
    full_env = {**os.environ, "NO_COLOR": "1", **(env or {})}
    flags = 0
    if sys.platform == "win32":
        program = find_program(cmd[0], full_env.get("PATH", ""))
        if program is None:
            return ExecResult(False, "", "not found", missing=True)
        if not is_safe_batch(program, cmd[1:]):
            return ExecResult(False, "", "arguments not allowed in a batch file", False)
        cmd = [program, *cmd[1:]]
        full_env |= NOT_FROM_HERE
        flags = subprocess.CREATE_NO_WINDOW  # an agent without a terminal would open one for each command
    try:
        with subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
            cwd=cwd,
            env=full_env,
            creationflags=flags,
        ) as p:
            try:
                stdout, stderr = p.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                _kill(p)
                return ExecResult(False, "", "timeout", False)
            except BaseException:
                _kill(p)
                raise
        return ExecResult(p.returncode == 0, stdout, stderr, False)
    except FileNotFoundError as err:
        # Also raised when cwd does not exist: that is not a missing program.
        return ExecResult(False, "", "not found", missing=err.filename == cmd[0])
    except OSError as err:
        return ExecResult(False, "", str(err), False)
