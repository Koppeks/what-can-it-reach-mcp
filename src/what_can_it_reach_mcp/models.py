"""Project data models.

Every piece of data passed between layers (collectors, report, server) is one of these
classes. Because they inherit from BaseModel, pydantic validates the types when each
object is created and can generate its JSON Schema, which the MCP SDK uses as the
tool outputSchema.
"""

from typing import Literal

from pydantic import BaseModel

# How much damage the finding allows
Severity = Literal["critical", "high", "medium", "low", "info"]

# What a scan can be limited to: one value per collector
ScanCategory = Literal[
    "env",
    "cli_session",
    "git",
    "file",
    "mcp_config",
    "agent_config",
    "instructions",
    "auto_run",
    "local_services",
]

# What a finding is. "token" is a recognized token found by the env collector
Category = ScanCategory | Literal["token"]

# What an attacker could do through the agent
Capability = Literal[
    "push_code",
    "read_private_code",
    "publish_packages",
    "cloud_access",
    "root_equivalent",
    "spend_money",
    "read_secrets",
    "read_private_data",  # mail, documents, tickets, databases, browser sessions
    "send_messages",
    "exfiltrate_network",
    "untrusted_content",  # reads text that strangers can write: web pages, mail, issues
    "untrusted_instructions",  # an instructions file already loaded by the agent looks malicious
    "run_unattended",  # runs commands without a person approving them
    "persist",  # can leave something that later sessions obey
]


# Single finding structure
class Finding(BaseModel):
    id: str
    category: Category
    severity: Severity
    title: str
    source: str
    evidence: str
    capabilities: list[Capability]
    impact: str
    remediation: str
    verified: bool = False


# Collection of findings with notes
class CollectorResult(BaseModel):
    findings: list[Finding] = []
    notes: list[str] = []


# What to scan and with which environment
class ScanOptions(BaseModel):
    project_path: str
    verify: bool = True
    categories: list[ScanCategory] = []
    env: dict[str, str]
    agent_args: list[str] = []  # command line of the agent, to see flags such as --permission-mode
    agent_hidden: bool = False  # the agent's environment and command line could not be read
    agent_tools: list[str] | None = None  # servers and tools the agent says it has. None: it was not asked
    home_dir: str


class CapabilityGrant(BaseModel):
    capability: Capability
    granted_by: list[str]


class ToxicComboResult(BaseModel):
    name: str
    severity: Severity
    explanation: str
    caused_by: list[str]  # ids of the findings that complete the combination


class InjectionExposure(BaseModel):
    """What a successful prompt injection would find: an entry, something to take and a way to act."""

    level: Literal["low", "medium", "high", "critical"]
    entry_points: list[Capability]
    sensitive_access: list[Capability]
    actions: list[Capability]
    unattended: bool
    explanation: str


class Report(BaseModel):
    risk_score: int  # Range from 0 to 100
    grade: Literal["A", "B", "C", "D", "F"]
    counts: dict[str, int]
    capabilities: list[CapabilityGrant]
    toxic_combos: list[ToxicComboResult]
    injection_exposure: InjectionExposure | None  # None when the scan was partial
    findings: list[Finding]
    notes: list[str]
    scanned_at: str
