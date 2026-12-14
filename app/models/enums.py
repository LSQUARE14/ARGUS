"""Canonical enumerated values shared by ORM, DTO, and analytics modules."""

from enum import Enum, StrEnum


class TaskStatus(StrEnum):
    """Shared task and step lifecycle states."""

    PENDING = "Pending"
    RUNNING = "Running"
    PAUSING = "Pausing"
    PAUSED = "Paused"
    STOPPED = "Stopped"
    COMPLETED = "Completed"
    FAILED = "Failed"


class ExecutionMode(StrEnum):
    """Task step scheduling modes."""

    SEQUENTIAL = "sequential"
    PARALLEL = "parallel"


class ToolName(StrEnum):
    """Supported reconnaissance tools."""

    SUBFINDER = "subfinder"
    NMAP = "nmap"
    DIRSEARCH = "dirsearch"
    NUCLEI = "nuclei"


class FindingType(StrEnum):
    """Kinds of discovered attack-surface data."""

    SUBDOMAIN = "subdomain"
    PORT = "port"
    ENDPOINT = "endpoint"
    VULNERABILITY = "vulnerability"


class Severity(StrEnum):
    """Finding severity, ordered by ``SEVERITY_RANK``."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class ChartName(StrEnum):
    """Stable chart identifiers used by URLs and generated files."""

    PORT_DISTRIBUTION = "port_distribution"
    SEVERITY_BREAKDOWN = "severity_breakdown"
    DISCOVERIES_BY_TOOL = "discoveries_by_tool"
    DISCOVERY_TIMELINE = "discovery_timeline"


def enum_values(enum_class: type[Enum]) -> list[str]:
    """Make SQLAlchemy persist canonical ``.value`` strings, not member names."""
    return [str(member.value) for member in enum_class]
