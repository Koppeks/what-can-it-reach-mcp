"""What Windows does not keep in files: the variables of another process, the registry and who is administrator.

Import it only behind `if sys.platform == "win32"`. Everything here only reads, except use_colors, which changes how
our own console shows text. Any function can raise OSError.

The variables come from the memory of the process, which is where Windows keeps them. It needs no special
permission between programs of the same user: that is also why an agent can do it.
"""

import ctypes
import os
import struct
import sys
import winreg
from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import wintypes
from pathlib import Path

assert sys.platform == "win32"

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_ntdll = ctypes.WinDLL("ntdll")
_shell32 = ctypes.WinDLL("shell32", use_last_error=True)

_kernel32.OpenProcess.restype = wintypes.HANDLE
_kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
_kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
_kernel32.QueryFullProcessImageNameW.argtypes = (
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
)
_kernel32.ReadProcessMemory.argtypes = (
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
)
_kernel32.LocalFree.argtypes = (ctypes.c_void_p,)
_kernel32.GetStdHandle.restype = wintypes.HANDLE
_kernel32.GetStdHandle.argtypes = (wintypes.DWORD,)
_kernel32.GetConsoleMode.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
_kernel32.SetConsoleMode.argtypes = (wintypes.HANDLE, wintypes.DWORD)
_ntdll.NtQueryInformationProcess.restype = ctypes.c_long
_ntdll.NtQueryInformationProcess.argtypes = (
    wintypes.HANDLE,
    ctypes.c_int,
    ctypes.c_void_p,
    wintypes.ULONG,
    ctypes.c_void_p,
)
_shell32.CommandLineToArgvW.restype = ctypes.POINTER(wintypes.LPWSTR)
_shell32.CommandLineToArgvW.argtypes = (wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int))

_ONLY_QUERY, _QUERY_AND_READ = 0x1000, 0x0400 | 0x0010
_MAX_ENVIRONMENT = 1024 * 1024

# Offsets in 64-bit Windows, the same since Vista: PEB, and the RTL_USER_PROCESS_PARAMETERS it points to
_PARAMETERS, _COMMAND_LINE, _ENVIRONMENT, _ENVIRONMENT_SIZE = 0x20, 0x70, 0x80, 0x3F0

# Between the agent and this server. cmd.exe is there when the config says `cmd /c uvx ...`
_LAUNCHERS = {"uv.exe", "uvx.exe", "cmd.exe", "what-can-it-reach-mcp.exe"}


class _BasicInformation(ctypes.Structure):
    _fields_ = [
        ("exit_status", ctypes.c_void_p),
        ("peb", ctypes.c_void_p),
        ("affinity", ctypes.c_void_p),
        ("priority", ctypes.c_void_p),
        ("pid", ctypes.c_void_p),
        ("parent", ctypes.c_void_p),
    ]


@contextmanager
def _process(pid: int, access: int) -> Iterator[int]:
    handle = _kernel32.OpenProcess(access, False, pid)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        yield handle
    finally:
        _kernel32.CloseHandle(handle)


def _information(handle: int) -> _BasicInformation:
    info = _BasicInformation()
    status = _ntdll.NtQueryInformationProcess(handle, 0, ctypes.byref(info), ctypes.sizeof(info), None)
    if status != 0:
        raise OSError(f"NtQueryInformationProcess failed ({status & 0xFFFFFFFF:#x})")
    return info


def _read(handle: int, address: int, size: int) -> bytes:
    buffer = ctypes.create_string_buffer(size)
    done = ctypes.c_size_t()
    if not _kernel32.ReadProcessMemory(handle, address, buffer, size, ctypes.byref(done)):
        raise ctypes.WinError(ctypes.get_last_error())
    return buffer.raw[: done.value]


def parent_of(pid: int) -> int:
    with _process(pid, _ONLY_QUERY) as handle:
        return _information(handle).parent or 0


def image_of(pid: int) -> str:
    """The .exe that a process runs."""
    with _process(pid, _ONLY_QUERY) as handle:
        name, size = ctypes.create_unicode_buffer(32768), wintypes.DWORD(32768)
        if not _kernel32.QueryFullProcessImageNameW(handle, 0, name, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        return name.value


def read_process(pid: int) -> tuple[list[str], dict[str, str]]:
    """(command line, variables) of another process of this user. Names in capitals, as in os.environ."""
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        raise OSError("only 64-bit Python can read other processes")
    with _process(pid, _QUERY_AND_READ) as handle:
        (parameters,) = struct.unpack("<Q", _read(handle, (_information(handle).peb or 0) + _PARAMETERS, 8))
        block = _read(handle, parameters, _ENVIRONMENT_SIZE + 8)
        length, text = struct.unpack_from("<H6xQ", block, _COMMAND_LINE)
        (variables,) = struct.unpack_from("<Q", block, _ENVIRONMENT)
        (size,) = struct.unpack_from("<Q", block, _ENVIRONMENT_SIZE)
        command = _read(handle, text, length).decode("utf-16-le", errors="replace") if length else ""
        raw = _read(handle, variables, min(size, _MAX_ENVIRONMENT)).decode("utf-16-le", errors="replace")
    env: dict[str, str] = {}
    for entry in raw.split("\0\0", 1)[0].split("\0"):
        name, _, value = entry.partition("=")
        if name:  # "=C:=C:\folder" is how cmd.exe remembers folders
            env[name.upper()] = value
    return _split(command), env


def _split(command: str) -> list[str]:
    if not command:
        return []
    count = ctypes.c_int()
    words = _shell32.CommandLineToArgvW(command, ctypes.byref(count))
    if not words:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return [words[i] or "" for i in range(count.value)]
    finally:
        _kernel32.LocalFree(words)


def find_agent_pid() -> int:
    """The closest process, from our parent upwards, that is not a launcher."""
    pid = parent_of(os.getpid())
    # In a virtual environment python.exe is one more launcher: it starts the real Python and waits.
    if sys.prefix != sys.base_prefix and os.path.samefile(image_of(pid), sys.executable):
        pid = parent_of(pid)
    while Path(image_of(pid)).name.lower() in _LAUNCHERS:
        pid = parent_of(pid)
    return pid


def is_elevated() -> bool:
    return bool(_shell32.IsUserAnAdmin())


def _value(root: int, key: str, name: str) -> object:
    """None if it does not exist or we cannot read it."""
    try:
        with winreg.OpenKey(root, key) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None


def elevates_without_asking() -> bool:
    """True if Windows gives administrator rights to any program of an administrator, with no question."""
    key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    return _value(winreg.HKEY_LOCAL_MACHINE, key, "ConsentPromptBehaviorAdmin") == 0


def claude_policies() -> tuple[str | None, str | None]:
    """The settings of Claude Code that a company puts in the registry: (of the machine, of the user)."""
    key = r"SOFTWARE\Policies\ClaudeCode"
    machine, user = (_value(root, key, "Settings") for root in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER))
    return machine if isinstance(machine, str) else None, user if isinstance(user, str) else None


def run_keys() -> list[tuple[str, str, str]]:
    """(key, name, command) of what the registry starts when the user logs in."""
    found = []
    for root, label in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
        for software in ("SOFTWARE", r"SOFTWARE\WOW6432Node"):
            for last in ("Run", "RunOnce"):
                key = rf"{software}\Microsoft\Windows\CurrentVersion\{last}"
                try:
                    with winreg.OpenKey(root, key) as k:
                        values = [winreg.EnumValue(k, i) for i in range(winreg.QueryInfoKey(k)[1])]
                except OSError:
                    continue
                found += [(f"{label}\\...\\{last}", name, str(command)) for name, command, _ in values]
    return found


def use_colors() -> bool:
    """Old consoles show color codes as text until they are told what they are. False if this one cannot."""
    handle, mode = _kernel32.GetStdHandle(wintypes.DWORD(-11)), wintypes.DWORD()
    if not _kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
        return False
    return bool(_kernel32.SetConsoleMode(handle, mode.value | 0x0004))
