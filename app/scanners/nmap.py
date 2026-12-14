"""Active port discovery via Nmap's interleaved verbose and grepable output."""

import ipaddress
import re
from pathlib import Path
from typing import Any
from uuid import UUID

from app.models.enums import FindingType, Severity, ToolName
from app.scanners.base import BaseScanner
from app.schemas.finding import FindingCreate
from app.schemas.scanner import ToolExecutionConfig

_MAX_HOST_LENGTH = 512
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*$")
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_OUTPUT_HOST_RE = re.compile(r"^[A-Za-z0-9._:-]+$")
_PROTOCOL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,15}$")
_UNSAFE_TARGET_RE = re.compile(r"[;&|`$<>\\\s\"'*(){}\x00]")
_VERBOSE_RE = re.compile(
    r"Discovered open port (\d+)/(tcp|udp) on ([A-Za-z0-9._:-]+)"
)
_GREPABLE_RE = re.compile(r"Host:\s+(\S+)\s+\([^)]*\)\tPorts:\s+(.+)")
_PORT_ENTRY_RE = re.compile(
    r"(\d+)/([^/]+)/([^/]+)/([^/]*)/([^/]*)/([^/]*)/([^/]*)/"
)
_PORT_SEPARATOR_RE = re.compile(r",\s*(?=\d+/)")
_BRACKETED_AUTHORITY_RE = re.compile(r"^\[([0-9A-Fa-f:.]+)\](?::(\d+))?$")
_PRODUCT_VERSION_RE = re.compile(r"^(?P<product>.*?)\s+(?P<version>\d.*)$")
_ALLOWED_TIMINGS = frozenset({"T2", "T3", "T4"})
_ALLOWED_SCAN_TYPES = frozenset({"sS", "sT", "O"})


class NmapScanner(BaseScanner):
    """Normalize Nmap targets and fan out every open port observation."""

    tool_name = "nmap"

    def validate_options(self, config: ToolExecutionConfig) -> None:
        """Validate mutable option values immediately before constructing argv."""
        options = config.nmap
        if (
            not isinstance(options.nmap_timing, str)
            or options.nmap_timing not in _ALLOWED_TIMINGS
        ):
            raise ValueError(f"Invalid nmap timing: {options.nmap_timing!r}")
        if (
            not isinstance(options.nmap_scan_type, str)
            or options.nmap_scan_type not in _ALLOWED_SCAN_TYPES
        ):
            raise ValueError(f"Invalid nmap scan type: {options.nmap_scan_type!r}")
        if not isinstance(options.nmap_scripts, bool):
            raise ValueError("nmap_scripts must be a boolean")
        if not isinstance(options.nmap_service_version, bool):
            raise ValueError("nmap_service_version must be a boolean")
        if options.nmap_top_ports is not None and options.port_range is not None:
            raise ValueError("nmap_top_ports and port_range are mutually exclusive")
        if options.nmap_top_ports is not None and (
            isinstance(options.nmap_top_ports, bool)
            or not isinstance(options.nmap_top_ports, int)
            or not 1 <= options.nmap_top_ports <= 65535
        ):
            raise ValueError(f"Invalid nmap top-ports value: {options.nmap_top_ports!r}")
        if options.port_range is not None and not isinstance(options.port_range, str):
            raise ValueError(f"Invalid nmap port range: {options.port_range!r}")
        self.validate_ports(options.port_range)

    @staticmethod
    def _validate_port(port: str | None, original: str) -> None:
        if port is None:
            return
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            raise ValueError(f"Invalid target format for nmap: {original!r}")

    def _validate_host(self, host: str, original: str) -> str:
        """Validate one literal IP address or hostname without changing its identity."""
        cleaned = host.rstrip(".")
        if not cleaned or len(cleaned) > _MAX_HOST_LENGTH:
            raise ValueError(f"Invalid target format for nmap: {original!r}")
        try:
            ipaddress.ip_address(cleaned)
        except ValueError:
            if not _HOSTNAME_RE.fullmatch(cleaned):
                raise ValueError(f"Invalid target format for nmap: {original!r}") from None
            # A dotted-quad that only resembles IPv4 must not pass as a hostname.
            if re.fullmatch(r"[0-9.]+", cleaned):
                raise ValueError(f"Invalid target format for nmap: {original!r}") from None
        return cleaned

    def _authority_host(self, authority: str, original: str) -> str:
        """Remove user information and an optional TCP port from an authority."""
        if "@" in authority:
            authority = authority.rsplit("@", 1)[1]
        if authority.startswith("["):
            match = _BRACKETED_AUTHORITY_RE.fullmatch(authority)
            if match is None:
                raise ValueError(f"Invalid target format for nmap: {original!r}")
            self._validate_port(match.group(2), original)
            host = self._validate_host(match.group(1), original)
            if ipaddress.ip_address(host).version != 6:
                raise ValueError(f"Invalid target format for nmap: {original!r}")
            return host
        if authority.count(":") > 1:
            # An unbracketed IPv6 literal is already a host; a port would be ambiguous.
            return self._validate_host(authority, original)
        if ":" in authority:
            host, _, port = authority.rpartition(":")
            self._validate_port(port, original)
            return self._validate_host(host, original)
        return self._validate_host(authority, original)

    def _bare_host(self, target: str) -> str:
        """Reduce a URL/authority to a host, while preserving literal IP CIDRs."""
        if not isinstance(target, str):
            raise ValueError(f"Invalid target format for nmap: {target!r}")
        cleaned = target.strip()
        if not cleaned or _UNSAFE_TARGET_RE.search(cleaned):
            raise ValueError(f"Invalid target format for nmap: {target!r}")

        has_scheme = "://" in cleaned
        if has_scheme:
            scheme, _, cleaned = cleaned.partition("://")
            if not _SCHEME_RE.fullmatch(scheme):
                raise ValueError(f"Invalid target format for nmap: {target!r}")
        elif "/" in cleaned:
            cidr = cleaned.split("?", 1)[0].split("#", 1)[0]
            address, separator, prefix = cidr.rpartition("/")
            if separator and prefix.isdigit():
                literal = address
                if literal.startswith("[") and literal.endswith("]"):
                    literal = literal[1:-1]
                try:
                    ipaddress.ip_address(literal)
                except ValueError:
                    # A non-IP path such as example.com/24 is not a CIDR.
                    pass
                else:
                    try:
                        ipaddress.ip_interface(f"{literal}/{prefix}")
                    except ValueError:
                        raise ValueError(
                            f"Invalid target format for nmap: {target!r}"
                        ) from None
                    return f"{self._validate_host(literal, target)}/{prefix}"

        authority = cleaned
        for separator in ("/", "?", "#"):
            authority = authority.split(separator, 1)[0]
        if not authority:
            raise ValueError(f"Invalid target format for nmap: {target!r}")
        url_host = authority.rsplit("@", 1)[-1]
        if has_scheme and url_host.count(":") > 1 and not url_host.startswith("["):
            raise ValueError(f"Invalid target format for nmap: {target!r}")
        return self._authority_host(authority, target)

    def normalize_targets(self, targets: list[str]) -> list[str]:
        """Return strict bare hosts/networks before BaseScanner writes ``-iL``."""
        return [self._bare_host(target) for target in targets]

    def build_command(
        self,
        targets: list[str],
        config: ToolExecutionConfig,
        target_file: Path | None = None,
    ) -> list[str]:
        """Build explicit Nmap argv with the approved dual-channel output flags."""
        self.validate_options(config)
        options = config.nmap
        command = ["nmap", f"-{options.nmap_scan_type}"]
        if options.nmap_top_ports is not None:
            command.extend(["--top-ports", str(options.nmap_top_ports)])
        elif options.port_range is not None:
            if options.port_range in {"-", "1-65535"}:
                command.append("-p-")
            else:
                command.extend(["-p", options.port_range])
        if options.nmap_scripts:
            command.append("-sC")
        if options.nmap_service_version:
            command.append("-sV")
        command.extend(
            [
                f"-{options.nmap_timing}",
                "--stats-every",
                "3s",
                "-v",
                "-oG",
                "/dev/stdout",
            ]
        )
        if target_file is not None:
            command.extend(["-iL", str(target_file)])
        else:
            normalized = self.normalize_targets(targets)
            if len(normalized) != 1:
                raise ValueError("nmap requires exactly one target without an -iL file")
            command.append(normalized[0])
        return command

    @staticmethod
    def _output_host(host: str) -> str | None:
        cleaned = host.strip().rstrip(".")
        if (
            not cleaned
            or len(cleaned) > _MAX_HOST_LENGTH
            or not _OUTPUT_HOST_RE.fullmatch(cleaned)
        ):
            return None
        return cleaned

    @staticmethod
    def _product_version(version_text: str) -> tuple[str, str]:
        """Split Nmap's combined version field at its first numeric version token."""
        cleaned = version_text.strip()
        if not cleaned:
            return "", ""
        if cleaned[0].isdigit():
            return "", cleaned
        match = _PRODUCT_VERSION_RE.fullmatch(cleaned)
        if match is None:
            return cleaned, ""
        return match.group("product").strip(), match.group("version").strip()

    def _finding(
        self,
        *,
        step_id: UUID,
        host: str,
        port_text: str,
        protocol: str,
        source: str,
        raw_line: str,
        service: str = "",
        version_text: str = "",
    ) -> FindingCreate | None:
        """Construct one observation, rejecting malformed or schema-overflow fields."""
        if not port_text.isdigit() or not _PROTOCOL_RE.fullmatch(protocol):
            return None
        port = int(port_text)
        if not 1 <= port <= 65535:
            return None
        normalized_host = self._output_host(host)
        if normalized_host is None:
            return None
        service = service.strip()
        title = f"Port {port}/{protocol}"
        if service:
            title = f"{title} ({service})"
        if len(title) > 512 or any(character in service for character in "\r\n\x00"):
            return None

        details: dict[str, Any] = {"source": source}
        if source == "nmap_grepable":
            if service:
                details["service"] = service
            product, version = self._product_version(version_text)
            if product:
                details["product"] = product
            if version:
                details["version"] = version

        return FindingCreate(
            step_id=step_id,
            tool_name=ToolName.NMAP,
            finding_type=FindingType.PORT,
            target=normalized_host,
            title=title,
            severity=Severity.INFO,
            port=port,
            protocol=protocol,
            details=details,
            raw_line=raw_line,
            dedup_key=self.compute_dedup_key(
                "nmap",
                "port",
                normalized_host,
                f"{port}/{protocol}",
            ),
        )

    def parse_line(self, line: str, step_id: str) -> list[FindingCreate]:
        """Extract verbose discoveries and strict seven-slash grepable port entries."""
        try:
            identifier = UUID(step_id)
        except (ValueError, TypeError, AttributeError):
            return []

        findings: list[FindingCreate] = []
        for match in _VERBOSE_RE.finditer(line):
            finding = self._finding(
                step_id=identifier,
                host=match.group(3),
                port_text=match.group(1),
                protocol=match.group(2),
                source="nmap_verbose",
                raw_line=line,
            )
            if finding is not None:
                findings.append(finding)

        grepable = _GREPABLE_RE.search(line)
        if grepable is not None:
            host = grepable.group(1)
            for entry in _PORT_SEPARATOR_RE.split(grepable.group(2)):
                entry_match = _PORT_ENTRY_RE.match(entry)
                if entry_match is None or entry_match.group(2) != "open":
                    continue
                # An eighth slash is another field, not fused normal prose.
                if entry_match.end() < len(entry) and entry[entry_match.end()] == "/":
                    continue
                finding = self._finding(
                    step_id=identifier,
                    host=host,
                    port_text=entry_match.group(1),
                    protocol=entry_match.group(3),
                    source="nmap_grepable",
                    raw_line=line,
                    service=entry_match.group(5),
                    version_text=entry_match.group(7),
                )
                if finding is not None:
                    findings.append(finding)
        return findings


__all__ = ["NmapScanner"]
