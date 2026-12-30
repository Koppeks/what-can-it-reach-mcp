"""Reading the files of a person, on any system."""

import codecs
from pathlib import Path


def read_text(path: Path) -> str:
    """The text of a file, whatever wrote it. Raises OSError.

    Without an encoding, Python on Windows reads in the old one of the country, and hidden characters are lost. The
    Windows tools also add a mark at the start (which breaks JSON), and `>` in PowerShell 5 writes UTF-16.
    """
    with path.open("rb") as f:
        start = f.read(2)
    utf16 = start in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
    return path.read_text(encoding="utf-16" if utf16 else "utf-8-sig", errors="replace")


def readable(path: Path) -> bool:
    """Opens it and reads nothing: os.access says yes to everything on Windows."""
    try:
        with path.open("rb"):
            return path.is_file()
    except OSError:
        return False


_WINDOWS_FOLDERS = (("AppData/Roaming/", "APPDATA"), ("AppData/Local/", "LOCALAPPDATA"))


def in_home(home: Path, env: dict[str, str], relative: str) -> Path:
    """Where a file of the home really is: Windows can keep AppData on another disk or on the network of a company.

    The Windows locations are looked up on every system. Elsewhere they do not exist, and that is all.
    """
    for folder, variable in _WINDOWS_FOLDERS:
        if relative.startswith(folder) and env.get(variable):
            return Path(env[variable]) / relative.removeprefix(folder)
    return home / relative
