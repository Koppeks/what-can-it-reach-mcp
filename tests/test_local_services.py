import socket
import sys
import threading

import pytest

from what_can_it_reach_mcp.collectors import local_services
from what_can_it_reach_mcp.collectors.local_services import SERVICES, local_services_collector
from what_can_it_reach_mcp.core.exec import ExecResult

REDIS = next(s for s in SERVICES if s.name == "Redis")


@pytest.fixture
def server():
    """Starts a local service that gives the same answer to everyone. Returns its port."""
    sockets = []

    def start(answer: bytes) -> int:
        s = socket.create_server(("127.0.0.1", 0))
        sockets.append(s)

        def serve():
            while True:
                try:
                    client, _ = s.accept()
                except OSError:
                    return
                with client:
                    client.recv(1024)
                    client.sendall(answer)

        threading.Thread(target=serve, daemon=True).start()
        return s.getsockname()[1]

    yield start
    for s in sockets:
        s.close()


@pytest.fixture
def machine(monkeypatch, tmp_path, opts):
    """A machine with the given open ports, containers and keyring."""

    def scan(tcp=(), docker="", keyring=""):
        folder = tmp_path / "proc-net"
        folder.mkdir()
        rows = [f"  {i}: {address}:{port:04X} 00000000:0000 {state} 0" for i, (address, port, state) in enumerate(tcp)]
        (folder / "tcp").write_text("\n".join(["  sl  local_address rem_address st", *rows]))
        ips = {"00000000": "0.0.0.0", "0100007F": "127.0.0.1"}
        netstat = "\n".join(
            f"  TCP    {ips[address]}:{port}    {'0.0.0.0:0' if state == '0A' else '10.0.0.1:443'}    STATE"
            for address, port, state in tcp
        )

        def fake_run(cmd, **_):
            out = {"docker": docker, "busctl": keyring, "netstat": netstat}.get(cmd[0], "")
            return ExecResult(bool(out), out, "", not out)

        monkeypatch.setattr(local_services, "run", fake_run)
        return local_services_collector(opts).findings

    return scan


def test_nothing_open(machine):
    assert machine() == []


def test_redis_without_a_password(machine, server):
    port = server(b"+PONG\r\n")
    (finding,) = machine(docker=f"cache\t127.0.0.1:{port}->6379/tcp")
    assert (finding.severity, finding.capabilities) == ("medium", ["read_private_data"])
    assert finding.title == f"Redis answers without a password (cache, port {port})"


def test_redis_without_a_password_and_open_to_the_network(machine, server):
    port = server(b"+PONG\r\n")
    (finding,) = machine(docker=f"cache\t0.0.0.0:{port}->6379/tcp, [::]:{port}->6379/tcp")
    assert finding.severity == "high"
    assert f"127.0.0.1:{port}:6379" in finding.remediation


def test_redis_with_a_password(machine, server):
    port = server(b"-NOAUTH Authentication required.\r\n")
    assert machine(docker=f"cache\t127.0.0.1:{port}->6379/tcp") == []
    assert not local_services.answers_without_password(port, REDIS)


def test_docker_api_is_root(machine, server, monkeypatch):
    port = server(b'HTTP/1.1 200 OK\r\n\r\n{"ApiVersion":"1.51"}')
    docker = next(s for s in SERVICES if s.port == 2375)
    monkeypatch.setattr(local_services, "SERVICES", [docker._replace(port=port)])
    (finding,) = machine(tcp=[("0100007F", port, "0A")])
    assert finding.severity == "critical"
    assert "root_equivalent" in finding.capabilities


def test_database_open_to_the_network(machine):
    (finding,) = machine(tcp=[("00000000", 5432, "0A")])
    assert (finding.severity, finding.capabilities) == ("medium", [])
    assert "PostgreSQL accepts connections from your network (port 5432)" == finding.title


def test_what_is_local_or_not_listening_is_not_exposed(machine):
    assert machine(tcp=[("0100007F", 5432, "0A"), ("00000000", 3306, "01")]) == []


def test_other_containers_are_grouped(machine):
    (finding,) = machine(
        docker="web\t0.0.0.0:8080->3000/tcp\napi\t0.0.0.0:4000->4000/tcp\nlocal\t127.0.0.1:9000->9000/tcp"
    )
    assert (finding.severity, finding.evidence) == ("low", "web, port 8080; api, port 4000")


def test_says_when_the_ports_cannot_be_listed(opts):
    assert any("could not be listed" in n for n in local_services_collector(opts).notes)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has another keyring, see test_windows.py")
@pytest.mark.parametrize(("answer", "found"), [("b false\n", 1), ("b true\n", 0), ("", 0)])
def test_keyring(machine, answer, found):
    assert len(machine(keyring=answer)) == found
