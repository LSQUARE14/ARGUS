"""Active HTTP endpoint discovery through Dirsearch's quiet streaming output."""

import re
import unicodedata
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID

from app.models.enums import FindingType, Severity, ToolName
from app.scanners.base import BaseScanner
from app.schemas.finding import FindingCreate
from app.schemas.scanner import ToolExecutionConfig

_MAX_THREADS = 200
_MAX_RATE_LIMIT = 10000
_MAX_HOST_LENGTH = 512
_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_OUTPUT_RE = re.compile(
    r"^\[\d{2}:\d{2}:\d{2}\]\s+"
    r"(?P<status>[1-5]\d{2})\s+-\s+"
    r"\d+(?:\.\d+)?(?:[KMGT]?B)\s+-\s+"
    r"(?P<url>https?://\S+?)"
    r"(?:\s+->\s+(?P<redirect>\S+))?\s*$",
    re.IGNORECASE,
)


class DirsearchScanner(BaseScanner):
    """Validate Dirsearch argv and canonicalize each discovered endpoint URL."""

    tool_name = "dirsearch"

    @staticmethod
    def _check_bound(label: str, value: Any, upper: int) -> None:
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= upper:
            raise ValueError(f"Invalid dirsearch {label}: {value!r} (expected 1..{upper})")

    def validate_options(self, config: ToolExecutionConfig) -> None:
        """Enforce numeric bounds, header safety, and wordlist containment."""
        options = config.dirsearch
        self._check_bound("threads", options.threads, _MAX_THREADS)
        self._check_bound("max-rate", options.rate_limit, _MAX_RATE_LIMIT)
        if not isinstance(options.wordlist, str):
            raise ValueError("Invalid dirsearch wordlist: expected a path string")
        if not isinstance(options.headers, dict) or any(
            not isinstance(name, str) or not isinstance(value, str)
            for name, value in options.headers.items()
        ):
            raise ValueError("Invalid dirsearch headers: expected string names and values")
        self.validate_headers(options.headers)
        self.resolve_wordlist(options.wordlist)

    def _canonical_url(self, value: str) -> tuple[str, str]:
        """Return ``(canonical_url, canonical_authority)`` for an HTTP(S) URL."""
        if (
            not isinstance(value, str)
            or not value
            or any(character.isspace() or ord(character) < 32 for character in value)
            or "\\" in value
        ):
            raise ValueError("unsafe or empty URL")
        try:
            parts = urlsplit(value)
            port = parts.port
        except ValueError:
            raise ValueError("malformed URL") from None

        scheme = parts.scheme.lower()
        host = parts.hostname
        if (
            scheme not in {"http", "https"}
            or not parts.netloc
            or host is None
            or parts.username is not None
            or parts.password is not None
        ):
            raise ValueError("only HTTP(S) URLs without user information are allowed")
        host = host.rstrip(".").lower()
        if not host or len(host) > _MAX_HOST_LENGTH or not _HOST_RE.fullmatch(host):
            raise ValueError("invalid URL host")
        if port is not None and not 1 <= port <= 65535:
            raise ValueError("invalid URL port")

        default_port = 80 if scheme == "http" else 443
        authority = host if port is None or port == default_port else f"{host}:{port}"
        path = parts.path or "/"
        if not path.startswith("/"):
            raise ValueError("invalid URL path")
        canonical = urlunsplit((scheme, authority, path, parts.query, ""))
        return canonical, authority

    def normalize_targets(self, targets: list[str]) -> list[str]:
        """Canonicalize safe HTTP(S) URLs before BaseScanner writes ``-l``."""
        normalized: list[str] = []
        for target in targets:
            cleaned = self.validate_target(target)
            try:
                canonical, _ = self._canonical_url(cleaned)
            except ValueError:
                raise ValueError(
                    f"Invalid target format for {self.tool_name}: {target!r}"
                ) from None
            normalized.append(canonical)
        return normalized

    def build_command(
        self,
        targets: list[str],
        config: ToolExecutionConfig,
        target_file: Path | None = None,
    ) -> list[str]:
        """Build explicit argv with quiet output and exact forwarded options."""
        self.validate_options(config)
        options = config.dirsearch
        wordlist = self.resolve_wordlist(options.wordlist)
        headers = self.validate_headers(options.headers)

        command = ["dirsearch"]
        if target_file is not None:
            command.extend(["-l", str(target_file)])
        else:
            normalized = self.normalize_targets(targets)
            if len(normalized) != 1:
                raise ValueError("dirsearch requires exactly one -u URL without a -l file")
            command.extend(["-u", normalized[0]])
        command.extend(
            [
                "--no-color",
                "-q",
                "-w",
                str(wordlist),
                "-t",
                str(options.threads),
                "--max-rate",
                str(options.rate_limit),
            ]
        )
        for name, value in headers.items():
            command.extend(["-H", f"{name}: {value}"])
        return command

    def parse_line(self, line: str, step_id: str) -> list[FindingCreate]:
        """Parse one quiet Dirsearch result into a canonical endpoint finding."""
        if any(unicodedata.category(character) == "Cc" for character in line):
            return []
        try:
            identifier = UUID(step_id)
        except (ValueError, TypeError, AttributeError):
            return []
        match = _OUTPUT_RE.fullmatch(line)
        if match is None:
            return []
        try:
            canonical_url, target = self._canonical_url(match.group("url"))
        except ValueError:
            return []
        if len(target) > 512 or len(canonical_url) > 512:
            return []

        details: dict[str, Any] = {}
        redirect = match.group("redirect")
        if redirect:
            details["redirect"] = redirect
        return [
            FindingCreate(
                step_id=identifier,
                tool_name=ToolName.DIRSEARCH,
                finding_type=FindingType.ENDPOINT,
                target=target,
                title=canonical_url,
                severity=Severity.INFO,
                url=canonical_url,
                status_code=int(match.group("status")),
                details=details,
                raw_line=line,
                dedup_key=self.compute_dedup_key(
                    "dirsearch", "endpoint", target, canonical_url
                ),
            )
        ]


__all__ = ["DirsearchScanner"]
