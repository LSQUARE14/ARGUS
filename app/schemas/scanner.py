"""Per-tool execution options and the approved scan preset matrix."""

from typing import Literal, Self

from pydantic import BaseModel, Field, model_validator

from app.models.enums import Severity, ToolName


class ToolConfigItem(BaseModel):
    """Complete configuration for one scanner, including irrelevant shared options."""

    enabled: bool = True
    threads: int = Field(default=10, ge=1, le=200)
    rate_limit: int = Field(default=50, ge=1, le=10000)
    nmap_timing: Literal["T2", "T3", "T4"] = "T3"
    nmap_scan_type: Literal["sS", "sT", "O"] = "sT"
    nmap_scripts: bool = True
    nmap_service_version: bool = True
    nmap_top_ports: int | None = Field(default=None, ge=1, le=65535)
    port_range: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    wordlist: str = "common.txt"
    severity_filters: list[Severity] = Field(default_factory=lambda: list(Severity))
    nuclei_templates: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_port_selection(self) -> Self:
        """Reject ambiguous simultaneous Nmap port-selection options."""
        if self.nmap_top_ports is not None and self.port_range is not None:
            raise ValueError("nmap_top_ports and port_range are mutually exclusive")
        return self


class ToolExecutionConfig(BaseModel):
    """The four tool configurations frozen into a template or task."""

    subfinder: ToolConfigItem
    nmap: ToolConfigItem
    dirsearch: ToolConfigItem
    nuclei: ToolConfigItem

    def for_tool(self, tool_name: ToolName) -> ToolConfigItem:
        """Select a tool configuration using the canonical tool enum."""
        configs = {
            ToolName.SUBFINDER: self.subfinder,
            ToolName.NMAP: self.nmap,
            ToolName.DIRSEARCH: self.dirsearch,
            ToolName.NUCLEI: self.nuclei,
        }
        return configs[tool_name]


PRESET_CONFIGS: dict[str, ToolExecutionConfig] = {
    "Quick": ToolExecutionConfig(
        subfinder=ToolConfigItem(threads=10, rate_limit=50),
        nmap=ToolConfigItem(
            nmap_scan_type="sT",
            nmap_scripts=True,
            nmap_service_version=True,
            nmap_top_ports=1000,
            nmap_timing="T3",
        ),
        dirsearch=ToolConfigItem(threads=10, rate_limit=50, wordlist="common.txt"),
        nuclei=ToolConfigItem(
            threads=10,
            rate_limit=50,
            severity_filters=[Severity.HIGH, Severity.CRITICAL],
        ),
    ),
    "Standard": ToolExecutionConfig(
        subfinder=ToolConfigItem(threads=25, rate_limit=100),
        nmap=ToolConfigItem(
            nmap_scan_type="sT",
            nmap_scripts=True,
            nmap_service_version=True,
            port_range="1-65535",
            nmap_timing="T3",
        ),
        dirsearch=ToolConfigItem(threads=20, rate_limit=60, wordlist="common.txt"),
        nuclei=ToolConfigItem(
            threads=25,
            rate_limit=100,
            severity_filters=[Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL],
        ),
    ),
    "Deep": ToolExecutionConfig(
        subfinder=ToolConfigItem(threads=25, rate_limit=100),
        nmap=ToolConfigItem(
            nmap_scan_type="sS",
            nmap_scripts=True,
            nmap_service_version=True,
            port_range="1-65535",
            nmap_timing="T4",
        ),
        dirsearch=ToolConfigItem(threads=40, rate_limit=100, wordlist="common.txt"),
        nuclei=ToolConfigItem(
            threads=50,
            rate_limit=150,
            severity_filters=list(Severity),
        ),
    ),
}
