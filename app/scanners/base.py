"""Shared validation and exception-safe streaming for CLI reconnaissance scanners."""

import asyncio
import hashlib
import os
import re
import signal
import tempfile
from abc import ABC, abstractmethod
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import suppress
from pathlib import Path
from typing import Any

from app.config import get_settings
from app.schemas.finding import FindingCreate
from app.schemas.scanner import ToolExecutionConfig

_SAFE_TARGET_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/-]*$")
_SAFE_PORTS_RE = re.compile(
    r"^(?:[1-9]\d{0,4})(?:-(?:[1-9]\d{0,4}))?"
    r"(?:,(?:[1-9]\d{0,4})(?:-(?:[1-9]\d{0,4}))?)*$"
)
_PROCESS_REAP_TIMEOUT_SECONDS = 1.0


class BaseScanner(ABC):
    """Abstract base class for streaming CLI reconnaissance scanners."""

    tool_name: str

    def __init__(self, stream_limit: int | None = None) -> None:
        self.stream_limit = (
            stream_limit if stream_limit is not None else get_settings().STREAM_READER_LIMIT
        )

    def validate_target(self, target: str) -> str:
        cleaned = target.strip()
        if not cleaned or not _SAFE_TARGET_RE.fullmatch(cleaned):
            raise ValueError(f"Invalid target format for {self.tool_name}: {target!r}")
        return cleaned

    @staticmethod
    def validate_headers(headers: dict[str, str]) -> dict[str, str]:
        """Return a copy of headers after rejecting response-splitting characters."""
        for name, value in headers.items():
            if any(character in name or character in value for character in ("\r", "\n", "\x00")):
                raise ValueError(f"Invalid HTTP header {name!r}: CR, LF, and NUL are forbidden")
        return dict(headers)

    @staticmethod
    def validate_ports(ports: str | None) -> str | None:
        """Validate Nmap's comma-separated port/range grammar and numeric bounds."""
        if ports is None:
            return None
        if ports == "-":
            return ports
        if not ports or not _SAFE_PORTS_RE.fullmatch(ports):
            raise ValueError(f"Invalid port specification: {ports!r}")
        for item in ports.split(","):
            start_text, separator, end_text = item.partition("-")
            start = int(start_text)
            end = int(end_text) if separator else start
            if not 1 <= start <= end <= 65535:
                raise ValueError(f"Invalid port range or bound: {ports!r}")
        return ports

    @staticmethod
    def _resolve_confined_file(base_directory: Path, supplied_path: str, label: str) -> Path:
        root = base_directory.resolve()
        supplied = Path(supplied_path)
        resolved = (supplied if supplied.is_absolute() else root / supplied).resolve()
        if not resolved.is_relative_to(root):
            raise ValueError(f"{label} path must remain confined to {root}: {supplied_path!r}")
        if not resolved.is_file():
            raise ValueError(f"{label} is not a regular file: {supplied_path!r}")
        return resolved

    def resolve_wordlist(self, wordlist: str) -> Path:
        """Resolve a regular wordlist file without allowing escape from WORDLISTS_DIR."""
        return self._resolve_confined_file(get_settings().WORDLISTS_DIR, wordlist, "Wordlist")

    def resolve_template_path(self, template_path: str) -> Path:
        """Resolve a Nuclei template without allowing escape from NUCLEI_TEMPLATES_DIR."""
        return self._resolve_confined_file(
            get_settings().NUCLEI_TEMPLATES_DIR,
            template_path,
            "Nuclei template",
        )

    def build_env(self) -> dict[str, str]:
        return {**os.environ, "PYTHONUNBUFFERED": "1"}

    @staticmethod
    def compute_dedup_key(tool_name: str, finding_type: str, target: str, identity: str) -> str:
        payload = f"{tool_name}|{finding_type}|{target}|{identity}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def normalize_targets(self, targets: list[str]) -> list[str]:
        return [self.validate_target(target) for target in targets]

    @abstractmethod
    def validate_options(self, config: ToolExecutionConfig) -> None:
        """Validate tool-specific execution options against allowlists."""

    @abstractmethod
    def build_command(
        self,
        targets: list[str],
        config: ToolExecutionConfig,
        target_file: Path | None = None,
    ) -> list[str]:
        """Build an explicit argv list without shell interpolation."""

    @abstractmethod
    def parse_line(self, line: str, step_id: str) -> list[FindingCreate]:
        """Parse one streamed stdout line into zero or more structured findings."""

    async def stream_execute(
        self,
        targets: list[str],
        config: ToolExecutionConfig,
        on_process_started: Callable[[asyncio.subprocess.Process, int], Awaitable[None]],
        on_process_exited: Callable[[int, str], Awaitable[None]],
    ) -> AsyncIterator[str]:
        """Execute a real argv command and yield stdout lines while supervising stderr."""
        self.validate_options(config)
        normalized = self.normalize_targets(targets)
        target_file: Path | None = None
        proc: asyncio.subprocess.Process | None = None
        pgid: int | None = None
        read_task: asyncio.Task[bytes] | None = None
        stderr_task: asyncio.Task[None] | None = None
        stderr_tail: deque[str] = deque(maxlen=50)
        exited_reported = False
        completed_normally = False
        try:
            try:
                if len(normalized) > 1:
                    fd, temporary_name = tempfile.mkstemp(
                        prefix=f"{self.tool_name}_",
                        suffix=".txt",
                    )
                    target_file = Path(temporary_name)
                    with os.fdopen(fd, "w", encoding="utf-8") as handle:
                        handle.write("\n".join(normalized) + "\n")

                command = self.build_command(normalized, config, target_file=target_file)
                proc = await asyncio.create_subprocess_exec(
                    *command,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env=self.build_env(),
                    limit=self.stream_limit,
                    start_new_session=True,
                )
                try:
                    pgid = os.getpgid(proc.pid)
                except ProcessLookupError:
                    # start_new_session makes the child the process-group leader.
                    pgid = proc.pid
                if proc.stdout is None or proc.stderr is None:
                    raise RuntimeError(f"{self.tool_name} started without stdout/stderr pipes")

                async def _drain_stderr() -> None:
                    assert proc is not None and proc.stderr is not None
                    while True:
                        try:
                            chunk = await proc.stderr.readline()
                        except ValueError as exc:
                            raise RuntimeError(
                                f"{self.tool_name} stderr exceeded "
                                f"{self.stream_limit}-byte limit"
                            ) from exc
                        if not chunk:
                            break
                        stderr_tail.append(chunk.decode("utf-8", errors="replace").rstrip("\r\n"))

                stderr_task = asyncio.create_task(_drain_stderr())
                await on_process_started(proc, pgid)
                read_task = asyncio.create_task(proc.stdout.readline())

                while True:
                    wait_tasks: set[asyncio.Task[Any]] = {read_task}
                    if stderr_task is not None:
                        wait_tasks.add(stderr_task)
                    done, _ = await asyncio.wait(
                        wait_tasks,
                        return_when=asyncio.FIRST_COMPLETED,
                    )

                    if stderr_task is not None and stderr_task in done:
                        try:
                            stderr_task.result()
                        except Exception as exc:
                            if not read_task.done():
                                read_task.cancel()
                                await asyncio.gather(read_task, return_exceptions=True)
                            raise RuntimeError(f"{self.tool_name} stderr reader failed") from exc
                        # Clean stderr EOF retires only stderr. The same pending stdout
                        # read remains supervised until it produces a line or EOF.
                        stderr_task = None

                    if read_task in done:
                        try:
                            raw_line = read_task.result()
                        except ValueError as exc:
                            raise RuntimeError(
                                f"{self.tool_name} stdout exceeded "
                                f"{self.stream_limit}-byte limit"
                            ) from exc
                        if not raw_line:
                            break
                        yield raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                        read_task = asyncio.create_task(proc.stdout.readline())

                if stderr_task is not None:
                    try:
                        await stderr_task
                    except Exception as exc:
                        raise RuntimeError(f"{self.tool_name} stderr reader failed") from exc
                exit_code = await proc.wait()
                exited_reported = True
                await on_process_exited(exit_code, "\n".join(stderr_tail))
                if exit_code not in (0, 130, 143, -signal.SIGTERM, -signal.SIGKILL):
                    raise RuntimeError(
                        f"{self.tool_name} failed ({exit_code}): {' | '.join(stderr_tail)}"
                    )
                completed_normally = True
            finally:
                if not completed_normally and pgid is not None:
                    # The leader may already be reaped while descendants retain its PGID.
                    with suppress(ProcessLookupError):
                        os.killpg(pgid, signal.SIGKILL)

                if proc is not None:
                    for pipe in (proc.stdout, proc.stderr):
                        if pipe is None:
                            continue
                        with suppress(AssertionError, RuntimeError):
                            pipe.feed_eof()
                        transport = getattr(pipe, "_transport", None)
                        if transport is not None:
                            transport.close()

                for task in (read_task, stderr_task):
                    if task is not None:
                        if not task.done():
                            task.cancel()
                        await asyncio.gather(task, return_exceptions=True)

                if proc is not None:
                    try:
                        await asyncio.wait_for(
                            proc.wait(),
                            timeout=_PROCESS_REAP_TIMEOUT_SECONDS,
                        )
                    except TimeoutError:
                        if not completed_normally and pgid is not None:
                            with suppress(ProcessLookupError):
                                os.killpg(pgid, signal.SIGKILL)
                        with suppress(TimeoutError, ProcessLookupError):
                            await asyncio.wait_for(
                                proc.wait(),
                                timeout=_PROCESS_REAP_TIMEOUT_SECONDS,
                            )

                if proc is not None and proc.returncode is not None and not exited_reported:
                    await on_process_exited(proc.returncode, "\n".join(stderr_tail))
        finally:
            if target_file is not None:
                target_file.unlink(missing_ok=True)
