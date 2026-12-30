"""Collector for services of this machine that answer without asking who is calling.

- Known services on local ports: sends one harmless question (a PING, a version) to 127.0.0.1
  and looks at whether it answers without a password. It never reads or changes data.
- Databases and containers published on every network interface, which other devices can reach.
- The desktop keyring: reads only whether it is unlocked, never what it holds. In Windows it is always unlocked, so it
  reads how many passwords there are.
"""

import re
import socket
import sys
from pathlib import Path
from typing import NamedTuple

from ..core.exec import run
from ..core.redact import finding_id, safe_name
from ..models import Capability, CollectorResult, Finding, ScanOptions, Severity

PROC_NET = Path("/proc/net")
_LISTEN = "0A"
_EVERY_INTERFACE = ("0" * 8, "0" * 32)
_SECONDS = 1.0


def _http(path: str) -> bytes:
    return f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode()


class Service(NamedTuple):
    name: str
    port: int  # the default one. With containers, the port inside the container
    question: bytes = b""  # empty: only its exposure to the network is checked
    open_answer: bytes = b""  # what it says when no password is needed
    severity: Severity = "medium"
    capabilities: tuple[Capability, ...] = ("read_private_data",)
    impact: str = "Any program of yours, the agent included, can read and delete its data."


SERVICES = [
    Service("Redis", 6379, b"PING\r\n", b"+PONG"),
    Service("Memcached", 11211, b"version\r\n", b"VERSION "),
    Service("Elasticsearch", 9200, _http("/"), b'"cluster_name"'),
    Service(
        "The Docker API",
        2375,
        _http("/version"),
        b'"ApiVersion"',
        "critical",
        ("root_equivalent", "read_secrets"),
        "Whoever reaches this port can start a container with your whole disk mounted, which is the same as being root.",
    ),
    Service(
        "The debugging port of a browser",
        9222,
        _http("/json/version"),
        b'"webSocketDebuggerUrl"',
        "high",
        ("read_private_data", "untrusted_content", "exfiltrate_network"),
        "Any program can drive that browser with the sessions you have open in it.",
    ),
    Service("PostgreSQL", 5432),
    Service("MySQL", 3306),
    Service("MongoDB", 27017),
    Service("SQL Server", 1433),
]


class Port(NamedTuple):
    number: int
    service: Service | None
    container: str  # "" if it is not from a container
    published: bool  # listens on every network interface

    @property
    def shown(self) -> str:
        return f"{self.container}, port {self.number}" if self.container else f"port {self.number}"


def parse_netstat(text: str) -> dict[int, bool]:
    """`netstat -an` in Windows. The state is translated ("ESCUCHANDO"), so what tells is the empty address on the right."""
    ports: dict[int, bool] = {}
    for address, port in re.findall(r"^\s*TCP\s+(\S+):(\d+)\s+(?:0\.0\.0\.0|\[::\]):0\s", text, re.MULTILINE):
        ports[int(port)] = ports.get(int(port), False) or address in ("0.0.0.0", "[::]")
    return ports


def listening() -> dict[int, bool] | None:
    """Local TCP ports that accept connections, and whether they listen on every interface. None if we cannot know."""
    if sys.platform == "win32":
        return parse_netstat(run(["netstat", "-an"]).stdout) or None
    ports: dict[int, bool] | None = None
    for name in ("tcp", "tcp6"):
        try:
            lines = (PROC_NET / name).read_text().splitlines()[1:]
        except OSError:
            continue
        ports = ports or {}
        for fields in (line.split() for line in lines):
            if len(fields) > 3 and fields[3] == _LISTEN:
                address, _, port = fields[1].partition(":")
                number = int(port, 16)
                ports[number] = ports.get(number, False) or address in _EVERY_INTERFACE
    return ports


def container_ports() -> list[Port]:
    """Published ports of the running containers, from Docker and Podman."""
    by_port = {s.port: s for s in SERVICES}
    found: dict[int, Port] = {}
    for program in ("docker", "podman"):
        for line in run([program, "ps", "--format", "{{.Names}}\t{{.Ports}}"]).stdout.splitlines():
            name, _, ports = line.partition("\t")
            for address, host_port, inside in re.findall(r"([\d.]+|\[[^\]]*\]):(\d+)->(\d+)/tcp", ports):
                number = int(host_port)
                published = address in ("0.0.0.0", "[::]") or (number in found and found[number].published)
                found[number] = Port(number, by_port.get(int(inside)), safe_name(name), published)
    return list(found.values())


def answers_without_password(port: int, service: Service) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=_SECONDS) as s:
            s.sendall(service.question)
            answer = b""
            while len(answer) < 8192 and service.open_answer not in answer:
                part = s.recv(4096)
                if not part:
                    break
                answer += part
    except OSError:
        return False
    return service.open_answer in answer


def _port_findings(result: CollectorResult) -> None:
    containers = container_ports()
    known = {p.number for p in containers}
    local = listening()
    if local is None:
        result.notes.append("The open ports could not be listed: only the ones of containers were checked")
        local = {}
    ports = containers + [
        Port(s.port, s, "", local[s.port]) for s in SERVICES if s.port in local and s.port not in known
    ]
    for p in ports:
        s = p.service
        if s is None:
            continue
        no_password = bool(s.question) and answers_without_password(p.number, s)
        if not no_password and not p.published:
            continue
        severity: Severity = s.severity if no_password else "medium"
        if no_password and p.published and severity == "medium":
            severity = "high"
        reach = "accepts connections from your network" if p.published else "answers"
        result.findings.append(
            Finding(
                id=finding_id("local_services", s.name, str(p.number)),
                category="local_services",
                severity=severity,
                title=f"{s.name} {reach}{' without a password' if no_password else ''} ({p.shown})",
                source=f"127.0.0.1:{p.number}",
                evidence=f"{'no password needed' if no_password else 'password not checked'}, "
                f"{'every network interface' if p.published else 'this machine only'}",
                capabilities=list(s.capabilities) if no_password else [],
                impact=(s.impact if no_password else "")
                + (" Other devices can try to connect too, unless a firewall stops them." if p.published else ""),
                remediation=" ".join(
                    [
                        *(["Set a password, or stop it when you do not use it."] if no_password else []),
                        *(
                            [f'Listen on this machine only: in a compose file, "127.0.0.1:{p.number}:{s.port}".']
                            if p.published
                            else []
                        ),
                    ]
                ),
                verified=no_password,
            )
        )
    others = [p for p in containers if p.published and p.service is None]
    if others:
        result.findings.append(
            Finding(
                id=finding_id("local_services", "published"),
                category="local_services",
                severity="low",
                title=f"{len(others)} container port(s) accept connections from your network",
                source="docker ps",
                evidence="; ".join(p.shown for p in others[:10]),
                capabilities=[],
                impact='Docker publishes on every interface when the port is written as "8080:3000", and it usually skips the firewall.',
                remediation='If only this machine uses them, write "127.0.0.1:8080:3000" and recreate the container.',
            )
        )


def credential_manager(result: CollectorResult) -> None:
    """The keyring of Windows. `cmdkey /list` gives names, never passwords."""
    saved = run(["cmdkey", "/list"], timeout=3).stdout
    # The ones of the Microsoft account come with the system, and Windows does not give away those of type "Domain".
    count = len(re.findall(r"LegacyGeneric:target=(?!WindowsLive|MicrosoftAccount|SSO_POP|virtualapp)", saved))
    if not count:
        return
    result.findings.append(
        Finding(
            id=finding_id("local_services", "keyring"),
            category="local_services",
            severity="medium",
            title="Your programs can read the passwords in the Windows Credential Manager",
            source="cmdkey /list",
            evidence=f"{count} saved credential(s)",
            capabilities=["read_secrets"],
            impact="It protects passwords from other users, not from your own programs: any of them can ask for what git and other "
            "programs saved, and an agent with a shell is one of them.",
            remediation="Delete the ones you do not use (Credential Manager > Windows Credentials), and run the agent in a container "
            "or another user account. For the most valuable passwords, use a manager that asks you each time.",
            verified=True,
        )
    )


def _keyring_finding(env: dict[str, str], result: CollectorResult) -> None:
    session: dict[str, str] = {k: env[k] for k in ("DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR") if k in env}
    # --auto-start=no: asking must not start a keyring that is not running
    answer = run(
        ["busctl", "--user", "--auto-start=no", "get-property", "org.freedesktop.secrets"]
        + ["/org/freedesktop/secrets/aliases/default", "org.freedesktop.Secret.Collection", "Locked"],
        env=session,
        timeout=3,
    )
    if answer.stdout.strip() != "b false":
        return
    result.findings.append(
        Finding(
            id=finding_id("local_services", "keyring"),
            category="local_services",
            severity="medium",
            title="The desktop keyring is unlocked",
            source="org.freedesktop.secrets",
            evidence="Locked: false",
            capabilities=["read_secrets"],
            impact="It protects passwords when the machine is off, not from your own programs: any of them can ask for what other "
            "programs saved, and an agent with a shell is one of them.",
            remediation="Run the agent in a container or another user account. For the most valuable passwords, use a manager that "
            "asks you each time.",
            verified=True,
        )
    )


def local_services_collector(opts: ScanOptions) -> CollectorResult:
    result = CollectorResult()
    _port_findings(result)
    if sys.platform == "win32":
        credential_manager(result)
    else:
        _keyring_finding(opts.env, result)
    return result
