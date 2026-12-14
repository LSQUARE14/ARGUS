"""Passive subdomain discovery via the real ``subfinder`` CLI (JSONL streaming)."""

import json
import re
from pathlib import Path
from typing import Any
from uuid import UUID

from app.models.enums import FindingType, Severity, ToolName
from app.scanners.base import BaseScanner
from app.schemas.finding import FindingCreate
from app.schemas.scanner import ToolExecutionConfig

_MAX_THREADS = 200
_MAX_RATE_LIMIT = 10000
_MAX_HOST_LENGTH = 512
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*$")
_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_UNSAFE_TARGET_RE = re.compile(r"[;&|`$<>\\\s\"'*()\[\]{}!\x00]")


class SubfinderScanner(BaseScanner):
    """Stream ``subfinder -silent -oJ`` JSONL discoveries as subdomain findings."""

    tool_name = "subfinder"

    @staticmethod
    def _check_bound(label: str, value: Any, upper: int) -> None:
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= upper:
            raise ValueError(f"Invalid subfinder {label}: {value!r} (expected 1..{upper})")

    def validate_options(self, config: ToolExecutionConfig) -> None:
        """Enforce the DTO's ``-t`` and ``-rl`` bounds before constructing argv."""
        options = config.subfinder
        self._check_bound("threads", options.threads, _MAX_THREADS)
        self._check_bound("rate_limit", options.rate_limit, _MAX_RATE_LIMIT)

    @staticmethod
    def _extract_host(payload: dict[str, Any]) -> str | None:
        """Return a bare host from a Subfinder JSONL object, or ``None`` if unsafe."""
        host = payload.get("host")
        if not isinstance(host, str):
            return None
        cleaned = host.strip()
        if not cleaned or len(cleaned) > _MAX_HOST_LENGTH or not _HOST_RE.fullmatch(cleaned):
            return None
        return cleaned

    def _bare_host(self, target: str) -> str:
        """Reduce a URL/domain target to a bare host before it reaches ``-dL``."""
        if not isinstance(target, str):
            raise ValueError(f"Invalid target format for {self.tool_name}: {target!r}")
        cleaned = target.strip()
        if not cleaned or _UNSAFE_TARGET_RE.search(cleaned):
            raise ValueError(f"Invalid target format for {self.tool_name}: {target!r}")
        if "://" in cleaned:
            scheme, _, remainder = cleaned.partition("://")
            if not _SCHEME_RE.fullmatch(scheme):
                raise ValueError(f"Invalid target format for {self.tool_name}: {target!r}")
            cleaned = remainder
        authority = cleaned
        for separator in ("/", "?", "#"):
            authority = authority.split(separator, 1)[0]
        if "@" in authority:
            authority = authority.rsplit("@", 1)[1]
        # BaseScanner's target validator rejects leading '-' flags and injection characters.
        authority = self.validate_target(authority)
        if ":" in authority:
            host, _, port = authority.rpartition(":")
            if (
                authority.count(":") != 1
                or not port.isdigit()
                or not 1 <= int(port) <= 65535
            ):
                raise ValueError(f"Invalid target format for {self.tool_name}: {target!r}")
            authority = host
        host = authority.rstrip(".")
        if len(host) > _MAX_HOST_LENGTH or not _HOST_RE.fullmatch(host):
            raise ValueError(f"Invalid target format for {self.tool_name}: {target!r}")
        return host

    def normalize_targets(self, targets: list[str]) -> list[str]:
        """Return validated bare hosts/domains for the ``-dL`` target file."""
        return [self._bare_host(target) for target in targets]

    def build_command(
        self,
        targets: list[str],
        config: ToolExecutionConfig,
        target_file: Path | None = None,
    ) -> list[str]:
        """Build an explicit argv list; no shell interpolation and no extra flags."""
        self.validate_options(config)
        options = config.subfinder
        command = ["subfinder"]
        if target_file is not None:
            command.extend(["-dL", str(target_file)])
        else:
            normalized = self.normalize_targets(targets)
            if len(normalized) != 1:
                raise ValueError("subfinder requires exactly one -d domain without a -dL file")
            command.extend(["-d", normalized[0]])
        command.extend(
            ["-silent", "-oJ", "-t", str(options.threads), "-rl", str(options.rate_limit)]
        )
        return command

    def parse_line(self, line: str, step_id: str) -> list[FindingCreate]:
        """Parse one JSONL discovery into exactly one subdomain finding."""
        try:
            payload = json.loads(line)
        except (json.JSONDecodeError, TypeError, ValueError):
            return []
        if not isinstance(payload, dict):
            return []
        host = self._extract_host(payload)
        if host is None:
            return []
        try:
            identifier = UUID(step_id)
        except (ValueError, TypeError, AttributeError):
            return []

        details: dict[str, Any] = {}
        input_domain = payload.get("input")
        if isinstance(input_domain, str) and input_domain:
            details["input"] = input_domain
        source = payload.get("source")
        if isinstance(source, str) and source:
            details["source"] = source
        sources = payload.get("sources")
        if isinstance(sources, list) and all(isinstance(item, str) for item in sources):
            details["sources"] = list(sources)

        return [
            FindingCreate(
                step_id=identifier,
                tool_name=ToolName.SUBFINDER,
                finding_type=FindingType.SUBDOMAIN,
                target=host,
                title=host,
                severity=Severity.INFO,
                details=details,
                raw_line=line,
                dedup_key=self.compute_dedup_key("subfinder", "subdomain", host, host),
            )
        ]


__all__ = ["SubfinderScanner"]
