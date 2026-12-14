"""Template-based vulnerability discovery through Nuclei's JSONL stream."""

import json
import unicodedata
from pathlib import Path
from typing import Any
from uuid import UUID

from app.models.enums import FindingType, Severity, ToolName
from app.scanners.base import BaseScanner
from app.schemas.finding import FindingCreate
from app.schemas.scanner import ToolExecutionConfig

_MAX_CONCURRENCY = 200
_MAX_RATE_LIMIT = 10000


class NucleiScanner(BaseScanner):
    """Validate confined Nuclei options and parse vulnerability JSONL observations."""

    tool_name = "nuclei"

    @staticmethod
    def _check_bound(label: str, value: Any, upper: int) -> None:
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= upper:
            raise ValueError(f"Invalid nuclei {label}: {value!r} (expected 1..{upper})")

    @staticmethod
    def _validate_option_types(config: ToolExecutionConfig) -> None:
        options = config.nuclei
        if not isinstance(options.headers, dict) or any(
            not isinstance(name, str) or not isinstance(value, str)
            for name, value in options.headers.items()
        ):
            raise ValueError("Invalid nuclei headers: expected string names and values")
        if not isinstance(options.nuclei_templates, list) or any(
            not isinstance(template, str) for template in options.nuclei_templates
        ):
            raise ValueError("Invalid nuclei templates: expected a list of path strings")
        if not isinstance(options.severity_filters, list) or any(
            not isinstance(severity, Severity) for severity in options.severity_filters
        ):
            raise ValueError("Invalid nuclei severity filters: expected Severity values")

    def validate_options(self, config: ToolExecutionConfig) -> None:
        """Enforce option bounds, header safety, template containment, and severities."""
        options = config.nuclei
        self._check_bound("rate_limit", options.rate_limit, _MAX_RATE_LIMIT)
        self._check_bound("concurrency", options.threads, _MAX_CONCURRENCY)
        self._validate_option_types(config)
        self.validate_headers(options.headers)
        for template in options.nuclei_templates:
            self.resolve_template_path(template)

    def build_command(
        self,
        targets: list[str],
        config: ToolExecutionConfig,
        target_file: Path | None = None,
    ) -> list[str]:
        """Build explicit argv with JSONL output and exact forwarded scan options."""
        self.validate_options(config)
        options = config.nuclei
        command = ["nuclei"]
        if target_file is not None:
            command.extend(["-l", str(target_file)])
        else:
            normalized = self.normalize_targets(targets)
            if len(normalized) != 1:
                raise ValueError("nuclei requires exactly one -u target without a -l file")
            command.extend(["-u", normalized[0]])
        command.extend(["-jsonl", "-silent"])
        for template in options.nuclei_templates:
            command.extend(["-t", str(self.resolve_template_path(template))])
        command.extend(["-rl", str(options.rate_limit), "-c", str(options.threads)])
        for name, value in self.validate_headers(options.headers).items():
            command.extend(["-H", f"{name}: {value}"])
        if options.severity_filters:
            command.extend(
                [
                    "-severity",
                    ",".join(severity.value for severity in options.severity_filters),
                ]
            )
        return command

    @staticmethod
    def _safe_text(value: Any, *, max_length: int | None = None) -> str | None:
        if (
            not isinstance(value, str)
            or not value
            or value != value.strip()
            or (max_length is not None and len(value) > max_length)
            or any(unicodedata.category(character) in {"Cc", "Cs"} for character in value)
        ):
            return None
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return None
        return value

    def parse_line(self, line: str, step_id: str) -> list[FindingCreate]:
        """Parse one Nuclei JSONL hit into one vulnerability finding, or ignore it."""
        try:
            line.encode("utf-8")
        except (AttributeError, UnicodeEncodeError):
            return []
        try:
            payload = json.loads(line)
        except (json.JSONDecodeError, TypeError, ValueError, RecursionError):
            return []
        if not isinstance(payload, dict):
            return []
        try:
            identifier = UUID(step_id)
        except (ValueError, TypeError, AttributeError):
            return []

        template_id = self._safe_text(payload.get("template-id"), max_length=512)
        matched_at = self._safe_text(payload.get("matched-at"))
        target = self._safe_text(payload.get("host"), max_length=512)
        info = payload.get("info")
        if (
            template_id is None
            or matched_at is None
            or target is None
            or not isinstance(info, dict)
        ):
            return []

        if "name" in info:
            title = self._safe_text(info["name"], max_length=512)
            if title is None:
                return []
        else:
            title = template_id
        severity_value = info.get("severity")
        if not isinstance(severity_value, str):
            return []
        try:
            severity = Severity(severity_value)
        except ValueError:
            return []

        return [
            FindingCreate(
                step_id=identifier,
                tool_name=ToolName.NUCLEI,
                finding_type=FindingType.VULNERABILITY,
                target=target,
                title=title,
                severity=severity,
                url=matched_at,
                details={"template_id": template_id, "matched_at": matched_at},
                raw_line=line,
                dedup_key=self.compute_dedup_key(
                    "nuclei",
                    "vulnerability",
                    target,
                    f"{template_id}|{matched_at}",
                ),
            )
        ]


__all__ = ["NucleiScanner"]
