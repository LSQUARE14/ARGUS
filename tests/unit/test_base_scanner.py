"""Contracts for scanner validation, registration, streaming, and cleanup."""

import asyncio
import hashlib
import inspect
import os
import signal
import sys
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import suppress
from pathlib import Path
from typing import Any

import pytest

import app.scanners.base as base_module
from app.config import Settings
from app.scanners import BaseScanner, ScannerRegistry
from app.scanners.registry import ScannerRegistry as RegistryModuleExport
from app.schemas.finding import FindingCreate
from app.schemas.scanner import PRESET_CONFIGS, ToolExecutionConfig

StartedCallback = Callable[[asyncio.subprocess.Process, int], Awaitable[None]]
ExitedCallback = Callable[[int, str], Awaitable[None]]


def _python(script: str) -> list[str]:
    return [sys.executable, "-c", script]


class DummyScanner(BaseScanner):
    """Test-only scanner whose real subprocess command is supplied by each test."""

    tool_name = "dummy"

    def __init__(
        self,
        stream_limit: int | None = None,
        command: list[str] | None = None,
    ) -> None:
        super().__init__(stream_limit=stream_limit)
        self.command = command
        self.options_validated = False
        self.command_targets: list[str] = []
        self.command_config: ToolExecutionConfig | None = None
        self.command_target_file: Path | None = None
        self.target_file_contents: str | None = None

    def validate_options(self, config: ToolExecutionConfig) -> None:
        self.options_validated = True
        self.options_config = config

    def build_command(
        self,
        targets: list[str],
        config: ToolExecutionConfig,
        target_file: Path | None = None,
    ) -> list[str]:
        self.command_targets = list(targets)
        self.command_config = config
        self.command_target_file = target_file
        if target_file is not None:
            self.target_file_contents = target_file.read_text(encoding="utf-8")
        return self.command if self.command is not None else _python("pass")

    def parse_line(self, line: str, step_id: str) -> list[FindingCreate]:
        return []


class BareHostScanner(DummyScanner):
    """Exercise subclass normalization before the base class writes a target file."""

    def normalize_targets(self, targets: list[str]) -> list[str]:
        return [self.validate_target(target.strip().split("://", 1)[-1]) for target in targets]


async def _noop_started(process: asyncio.subprocess.Process, pgid: int) -> None:
    return None


async def _noop_exited(exit_code: int, stderr_tail: str) -> None:
    return None


async def _run(
    scanner: DummyScanner,
    config: ToolExecutionConfig,
    targets: list[str] | None = None,
    on_started: StartedCallback = _noop_started,
    on_exited: ExitedCallback = _noop_exited,
) -> list[str]:
    return [
        line
        async for line in scanner.stream_execute(
            targets if targets is not None else ["127.0.0.1"],
            config,
            on_started,
            on_exited,
        )
    ]


def _assert_reaped(process: asyncio.subprocess.Process) -> None:
    assert process.returncode is not None
    with pytest.raises(ProcessLookupError):
        os.kill(process.pid, 0)


@pytest.fixture
def config() -> ToolExecutionConfig:
    return PRESET_CONFIGS["Quick"].model_copy(deep=True)


def test_base_scanner_is_abstract_and_exports_registry() -> None:
    assert inspect.isabstract(BaseScanner)
    assert ScannerRegistry is RegistryModuleExport
    for method_name in ("validate_options", "build_command", "parse_line"):
        assert getattr(BaseScanner, method_name).__isabstractmethod__ is True
    with pytest.raises(TypeError):
        BaseScanner()  # type: ignore[abstract]


def test_stream_execute_exact_signature() -> None:
    signature = inspect.signature(BaseScanner.stream_execute)
    assert list(signature.parameters) == [
        "self",
        "targets",
        "config",
        "on_process_started",
        "on_process_exited",
    ]
    assert signature.parameters["targets"].annotation == list[str]
    assert signature.parameters["config"].annotation == ToolExecutionConfig
    assert signature.parameters["on_process_started"].annotation == Callable[
        [asyncio.subprocess.Process, int], Awaitable[None]
    ]
    assert signature.parameters["on_process_exited"].annotation == Callable[
        [int, str], Awaitable[None]
    ]
    assert signature.return_annotation == AsyncIterator[str]


def test_build_command_and_parse_line_signatures() -> None:
    build_signature = inspect.signature(BaseScanner.build_command)
    assert list(build_signature.parameters) == ["self", "targets", "config", "target_file"]
    assert build_signature.parameters["targets"].annotation == list[str]
    assert build_signature.parameters["config"].annotation == ToolExecutionConfig
    assert build_signature.parameters["target_file"].annotation == Path | None
    assert build_signature.parameters["target_file"].default is None
    assert build_signature.return_annotation == list[str]

    parse_signature = inspect.signature(BaseScanner.parse_line)
    assert list(parse_signature.parameters) == ["self", "line", "step_id"]
    assert parse_signature.parameters["line"].annotation is str
    assert parse_signature.parameters["step_id"].annotation is str
    assert parse_signature.return_annotation == list[FindingCreate]


def test_stream_limit_uses_non_default_settings_and_explicit_override(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert Settings().STREAM_READER_LIMIT == 1_048_576
    monkeypatch.setattr(
        base_module,
        "get_settings",
        lambda: Settings(STREAM_READER_LIMIT=32_768),
    )
    assert DummyScanner().stream_limit == 32_768
    assert DummyScanner(stream_limit=65_536).stream_limit == 65_536


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "example.com"),
        ("  127.0.0.1  ", "127.0.0.1"),
        ("https://example.com:8443/a_b-c", "https://example.com:8443/a_b-c"),
        ("2001:db8::1", "2001:db8::1"),
    ],
)
def test_validate_target_accepts_and_strips_safe_targets(raw: str, expected: str) -> None:
    assert DummyScanner().validate_target(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "-d",
        "--help",
        " -oX",
        "example.com;id",
        "example.com$(id)",
        "example.com`id`",
        "example.com|id",
        "example.com&id",
        "example.com\nid",
        "exam ple.com",
        "example.com\x00id",
    ],
)
def test_validate_target_rejects_empty_flag_and_shell_injection(raw: str) -> None:
    with pytest.raises(ValueError, match="Invalid target format"):
        DummyScanner().validate_target(raw)


def test_normalize_targets_validates_every_target_before_returning() -> None:
    scanner = DummyScanner()
    with pytest.raises(ValueError, match="Invalid target format"):
        scanner.normalize_targets(["example.com", "--help", "other.example"])


def test_validate_headers_returns_exact_safe_mapping() -> None:
    headers = {"Authorization": "Bearer token", "X-Custom": "a:b;c=d"}
    scanner = DummyScanner()
    validated = scanner.validate_headers(headers)
    assert validated == headers
    assert validated is not headers


@pytest.mark.parametrize(
    "headers",
    [
        {"X-Bad\r": "value"},
        {"X-Bad\n": "value"},
        {"X-Bad\x00": "value"},
        {"X-Test": "bad\rvalue"},
        {"X-Test": "bad\nvalue"},
        {"X-Test": "bad\x00value"},
        {"X-Test": "safe", "X-Second": "bad\nInjected: yes"},
    ],
)
def test_validate_headers_rejects_cr_lf_and_nul(headers: dict[str, str]) -> None:
    with pytest.raises(ValueError, match="Invalid HTTP header"):
        DummyScanner().validate_headers(headers)


@pytest.mark.parametrize(
    "ports",
    [None, "-", "1", "80", "65535", "1-65535", "80,443", "80-90,443,8000-8010"],
)
def test_validate_ports_accepts_strict_grammar(ports: str | None) -> None:
    assert DummyScanner().validate_ports(ports) == ports


@pytest.mark.parametrize(
    "ports",
    [
        "",
        " ",
        "0",
        "00",
        "01",
        "65536",
        "99999",
        "-1",
        "1-",
        "1--2",
        "1-2-3",
        "443-80",
        "65535-1",
        "0-80",
        "80-0",
        "1-65536",
        "1,",
        ",1",
        "1,,2",
        "1, 2",
        "1 ,2",
        "1 2",
        " 80",
        "80 ",
        " 1-2 ",
        "1;2",
        "all",
    ],
)
def test_validate_ports_rejects_bad_grammar_order_and_bounds(ports: str) -> None:
    with pytest.raises(ValueError, match="Invalid port"):
        DummyScanner().validate_ports(ports)


def _confined_scanner(
    monkeypatch: pytest.MonkeyPatch,
    wordlists: Path,
    templates: Path,
) -> DummyScanner:
    settings = Settings(WORDLISTS_DIR=wordlists, NUCLEI_TEMPLATES_DIR=templates)
    monkeypatch.setattr(base_module, "get_settings", lambda: settings)
    return DummyScanner()


@pytest.mark.parametrize("resolver_name", ["resolve_wordlist", "resolve_template_path"])
def test_confined_paths_resolve_real_files(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    resolver_name: str,
) -> None:
    wordlists = tmp_path / "wordlists"
    templates = tmp_path / "templates"
    root = wordlists if resolver_name == "resolve_wordlist" else templates
    nested = root / "nested"
    nested.mkdir(parents=True)
    expected = nested / "input.txt"
    expected.write_text("controlled", encoding="utf-8")
    scanner = _confined_scanner(monkeypatch, wordlists, templates)

    resolved = getattr(scanner, resolver_name)("nested/input.txt")
    assert resolved == expected.resolve()
    assert resolved.is_relative_to(root.resolve())


@pytest.mark.parametrize("resolver_name", ["resolve_wordlist", "resolve_template_path"])
@pytest.mark.parametrize("entry_name", ["../outside.txt", "absolute", "missing.txt", "directory"])
def test_confined_paths_reject_traversal_absolute_unknown_and_directories(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    resolver_name: str,
    entry_name: str,
) -> None:
    wordlists = tmp_path / "wordlists"
    templates = tmp_path / "templates"
    root = wordlists if resolver_name == "resolve_wordlist" else templates
    root.mkdir(parents=True)
    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")
    (root / "directory").mkdir()
    scanner = _confined_scanner(monkeypatch, wordlists, templates)
    entry = str(outside) if entry_name == "absolute" else entry_name

    with pytest.raises(ValueError, match=r"confined|not a regular file"):
        getattr(scanner, resolver_name)(entry)


@pytest.mark.parametrize("resolver_name", ["resolve_wordlist", "resolve_template_path"])
def test_confined_paths_reject_escaping_symlinks(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    resolver_name: str,
) -> None:
    wordlists = tmp_path / "wordlists"
    templates = tmp_path / "templates"
    root = wordlists if resolver_name == "resolve_wordlist" else templates
    root.mkdir(parents=True)
    outside = tmp_path / "outside.txt"
    outside.write_text("outside", encoding="utf-8")
    (root / "escape.txt").symlink_to(outside)
    scanner = _confined_scanner(monkeypatch, wordlists, templates)

    with pytest.raises(ValueError, match="confined"):
        getattr(scanner, resolver_name)("escape.txt")


def test_compute_dedup_key_is_sha256_of_exact_identity_payload() -> None:
    expected = hashlib.sha256(b"nmap|port|example.com|443/tcp").hexdigest()
    assert BaseScanner.compute_dedup_key("nmap", "port", "example.com", "443/tcp") == expected
    assert BaseScanner.compute_dedup_key("nmap", "port", "example.com", "443/tcp") != (
        BaseScanner.compute_dedup_key("nmap", "port", "example.com", "443/udp")
    )


def test_build_env_forces_unbuffered_python_without_mutating_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PYTHONUNBUFFERED", "0")
    monkeypatch.setenv("DUMMY_SCANNER_ENV", "preserved")
    env = DummyScanner().build_env()
    assert env["PYTHONUNBUFFERED"] == "1"
    assert env["DUMMY_SCANNER_ENV"] == "preserved"
    assert os.environ["PYTHONUNBUFFERED"] == "0"


def test_registry_maps_tool_ids_to_scanner_classes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ScannerRegistry, "_scanners", {})
    ScannerRegistry.register("dummy", DummyScanner)
    assert ScannerRegistry.get("dummy") is DummyScanner
    assert isinstance(ScannerRegistry.get("dummy")(), DummyScanner)
    with pytest.raises(KeyError, match="unknown"):
        ScannerRegistry.get("unknown")


async def test_subprocess_argv_options_limit_environment_and_new_session(
    monkeypatch: pytest.MonkeyPatch,
    config: ToolExecutionConfig,
) -> None:
    command = _python("import time; print('ok', flush=True); time.sleep(0.05)")
    scanner = DummyScanner(stream_limit=65_536, command=command)
    captured: dict[str, Any] = {}
    real_create = asyncio.create_subprocess_exec

    async def spy_create(*args: str, **kwargs: Any) -> asyncio.subprocess.Process:
        captured["args"] = args
        captured["kwargs"] = kwargs
        return await real_create(*args, **kwargs)

    process_groups: list[tuple[int, int, int]] = []

    async def started(process: asyncio.subprocess.Process, pgid: int) -> None:
        process_groups.append((process.pid, pgid, os.getpgid(process.pid)))

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spy_create)
    lines = await asyncio.wait_for(_run(scanner, config, on_started=started), timeout=5)

    assert lines == ["ok"]
    assert scanner.options_validated is True
    assert scanner.options_config is config
    assert scanner.command_config is config
    assert captured["args"] == tuple(command)
    kwargs = captured["kwargs"]
    assert kwargs["stdout"] == asyncio.subprocess.PIPE
    assert kwargs["stderr"] == asyncio.subprocess.PIPE
    assert kwargs["start_new_session"] is True
    assert kwargs["limit"] == 65_536
    assert kwargs["env"]["PYTHONUNBUFFERED"] == "1"
    assert "shell" not in kwargs
    assert process_groups and all(pid == pgid == actual for pid, pgid, actual in process_groups)


async def test_pre_file_normalization_and_multi_target_file_cleanup(
    config: ToolExecutionConfig,
) -> None:
    scanner = BareHostScanner(command=_python("pass"))
    lines = await asyncio.wait_for(
        _run(scanner, config, targets=["https://one.example", "http://two.example"]),
        timeout=5,
    )
    assert lines == []
    assert scanner.command_targets == ["one.example", "two.example"]
    assert scanner.target_file_contents == "one.example\ntwo.example\n"
    assert scanner.command_target_file is not None
    assert not scanner.command_target_file.exists()


async def test_single_target_does_not_create_target_file(config: ToolExecutionConfig) -> None:
    scanner = DummyScanner(command=_python("pass"))
    await asyncio.wait_for(_run(scanner, config), timeout=5)
    assert scanner.command_targets == ["127.0.0.1"]
    assert scanner.command_target_file is None
    assert scanner.target_file_contents is None


async def test_validation_value_error_is_preserved_before_file_or_process_creation(
    monkeypatch: pytest.MonkeyPatch,
    config: ToolExecutionConfig,
) -> None:
    scanner = DummyScanner()
    marker = ValueError("validation sentinel")

    def reject_options(config: ToolExecutionConfig) -> None:
        raise marker

    monkeypatch.setattr(scanner, "validate_options", reject_options)
    with pytest.raises(ValueError) as caught:
        await _run(scanner, config, targets=["one.example", "two.example"])
    assert caught.value is marker
    assert scanner.command_target_file is None


async def test_invalid_target_value_error_is_not_wrapped(config: ToolExecutionConfig) -> None:
    scanner = DummyScanner()
    with pytest.raises(ValueError, match="Invalid target format") as caught:
        await _run(scanner, config, targets=["--help"])
    assert "exceeded" not in str(caught.value)
    assert scanner.command_target_file is None


async def test_started_callback_failure_kills_reaps_and_unlinks_target_file(
    config: ToolExecutionConfig,
) -> None:
    scanner = DummyScanner(command=_python("import time; time.sleep(30)"))
    marker = ValueError("started callback sentinel")
    processes: list[asyncio.subprocess.Process] = []
    exits: list[tuple[int, str]] = []

    async def started(process: asyncio.subprocess.Process, pgid: int) -> None:
        processes.append(process)
        raise marker

    async def exited(exit_code: int, stderr_tail: str) -> None:
        exits.append((exit_code, stderr_tail))

    with pytest.raises(ValueError) as caught:
        await asyncio.wait_for(
            _run(
                scanner,
                config,
                targets=["one.example", "two.example"],
                on_started=started,
                on_exited=exited,
            ),
            timeout=5,
        )
    assert caught.value is marker
    assert scanner.command_target_file is not None
    assert not scanner.command_target_file.exists()
    assert len(processes) == 1
    _assert_reaped(processes[0])
    assert len(exits) == 1
    assert exits[0][0] in (-signal.SIGKILL, 128 + signal.SIGKILL)


async def test_exited_callback_value_error_is_preserved_and_target_file_unlinked(
    config: ToolExecutionConfig,
) -> None:
    scanner = DummyScanner(command=_python("pass"))
    marker = ValueError("exited callback sentinel")
    calls = 0

    async def exited(exit_code: int, stderr_tail: str) -> None:
        nonlocal calls
        calls += 1
        raise marker

    with pytest.raises(ValueError) as caught:
        await asyncio.wait_for(
            _run(
                scanner,
                config,
                targets=["one.example", "two.example"],
                on_exited=exited,
            ),
            timeout=5,
        )
    assert caught.value is marker
    assert calls == 1
    assert scanner.command_target_file is not None
    assert not scanner.command_target_file.exists()


async def test_stdout_over_one_mib_raises_value_error_derived_runtime_error(
    config: ToolExecutionConfig,
) -> None:
    script = "import os; os.write(1, b'x' * 1048577 + b'\\n')"
    scanner = DummyScanner(command=_python(script))
    processes: list[asyncio.subprocess.Process] = []

    async def started(process: asyncio.subprocess.Process, pgid: int) -> None:
        processes.append(process)

    with pytest.raises(RuntimeError, match="stdout exceeded 1048576-byte limit") as caught:
        await asyncio.wait_for(_run(scanner, config, on_started=started), timeout=5)
    assert isinstance(caught.value.__cause__, ValueError)
    assert len(processes) == 1
    _assert_reaped(processes[0])


async def test_failing_stderr_interrupts_idle_stdout_and_reaps(
    config: ToolExecutionConfig,
) -> None:
    script = "import os, time; os.write(2, b'e' * 1048577); time.sleep(30)"
    scanner = DummyScanner(command=_python(script))
    processes: list[asyncio.subprocess.Process] = []

    async def started(process: asyncio.subprocess.Process, pgid: int) -> None:
        processes.append(process)

    started_at = time.monotonic()
    with pytest.raises(RuntimeError, match="stderr reader failed") as caught:
        await asyncio.wait_for(_run(scanner, config, on_started=started), timeout=5)
    elapsed = time.monotonic() - started_at
    assert elapsed < 5
    assert any(isinstance(cause, ValueError) for cause in _exception_chain(caught.value))
    assert len(processes) == 1
    _assert_reaped(processes[0])


def _exception_chain(error: BaseException) -> list[BaseException]:
    chain: list[BaseException] = []
    current: BaseException | None = error
    while current is not None:
        chain.append(current)
        current = current.__cause__
    return chain


async def test_clean_early_stderr_eof_preserves_one_pending_stdout_read(
    monkeypatch: pytest.MonkeyPatch,
    config: ToolExecutionConfig,
) -> None:
    script = (
        "import os, time; os.close(2); time.sleep(0.10); "
        "os.write(1, b'late-one\\n'); time.sleep(0.10); "
        "os.write(1, b'late-two\\n'); os.close(1)"
    )
    scanner = DummyScanner(command=_python(script))
    processes: list[asyncio.subprocess.Process] = []
    original_readline = asyncio.StreamReader.readline
    stdout_reads = 0
    stdout_cancellations = 0

    async def observed_readline(reader: asyncio.StreamReader) -> bytes:
        nonlocal stdout_reads, stdout_cancellations
        is_stdout = bool(processes and reader is processes[0].stdout)
        if is_stdout:
            stdout_reads += 1
        try:
            return await original_readline(reader)
        except asyncio.CancelledError:
            if is_stdout:
                stdout_cancellations += 1
            raise

    async def started(process: asyncio.subprocess.Process, pgid: int) -> None:
        processes.append(process)

    monkeypatch.setattr(asyncio.StreamReader, "readline", observed_readline)
    started_at = time.monotonic()
    lines = await asyncio.wait_for(_run(scanner, config, on_started=started), timeout=5)
    elapsed = time.monotonic() - started_at

    assert lines == ["late-one", "late-two"]
    assert elapsed < 5
    assert stdout_reads == 3
    assert stdout_cancellations == 0
    assert len(processes) == 1
    _assert_reaped(processes[0])


async def test_nonzero_exit_includes_stderr_tail_and_reports_callback(
    config: ToolExecutionConfig,
) -> None:
    scanner = DummyScanner(
        command=_python("import os; os.write(2, b'bad input\\n'); raise SystemExit(2)")
    )
    exits: list[tuple[int, str]] = []

    async def exited(exit_code: int, stderr_tail: str) -> None:
        exits.append((exit_code, stderr_tail))

    with pytest.raises(RuntimeError, match=r"dummy failed \(2\): bad input"):
        await asyncio.wait_for(_run(scanner, config, on_exited=exited), timeout=5)
    assert exits == [(2, "bad input")]


async def test_cancellation_after_over_two_mib_kills_and_reaps_within_bound(
    config: ToolExecutionConfig,
) -> None:
    chunk_count = 2050
    script = (
        "import os, time; chunk = b'x' * 1024 + b'\\n'; "
        f"[os.write(1, chunk) for _ in range({chunk_count})]; time.sleep(30)"
    )
    scanner = DummyScanner(command=_python(script))
    processes: list[asyncio.subprocess.Process] = []
    exits: list[int] = []

    async def started(process: asyncio.subprocess.Process, pgid: int) -> None:
        processes.append(process)

    async def exited(exit_code: int, stderr_tail: str) -> None:
        exits.append(exit_code)

    async def consume_and_cancel() -> int:
        generator = scanner.stream_execute(
            ["127.0.0.1"], config, started, exited
        )
        pending: asyncio.Task[str] | None = None
        total = 0
        try:
            for _ in range(chunk_count):
                line = await generator.__anext__()
                total += len(line.encode()) + 1
            assert total > 2 * 1024 * 1024
            pending = asyncio.create_task(generator.__anext__())
            await asyncio.sleep(0)
            pending.cancel()
            with pytest.raises(asyncio.CancelledError):
                await pending
            return total
        finally:
            if pending is not None and not pending.done():
                pending.cancel()
                await asyncio.gather(pending, return_exceptions=True)
            await generator.aclose()

    started_at = time.monotonic()
    total = await asyncio.wait_for(consume_and_cancel(), timeout=5)
    elapsed = time.monotonic() - started_at

    assert total > 2 * 1024 * 1024
    assert elapsed < 5
    assert len(processes) == 1
    _assert_reaped(processes[0])
    assert len(exits) == 1
    assert exits[0] in (-signal.SIGKILL, 128 + signal.SIGKILL)


def _process_state(pid: int) -> str | None:
    """Return a Linux process state, or None once /proc no longer exposes it."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    return stat.rsplit(") ", 1)[1].split(maxsplit=1)[0]


async def _wait_until_not_running(pid: int, deadline_seconds: float = 2.0) -> str | None:
    """Wait for death or zombie reaping; a zombie is no longer a running process."""
    deadline = time.monotonic() + deadline_seconds
    while True:
        state = _process_state(pid)
        if state is None or state == "Z" or time.monotonic() >= deadline:
            return state
        await asyncio.sleep(0.01)


@pytest.mark.parametrize("leader_exits", [True, False], ids=["leader-exited", "leader-alive"])
async def test_cancellation_kills_same_pgid_descendant_after_any_leader_state(
    config: ToolExecutionConfig,
    leader_exits: bool,
) -> None:
    """A sleeping descendant holds stdout open after forking from the direct child."""
    script = """
import os
import time
descendant = os.fork()
if descendant == 0:
    time.sleep(30)
    os._exit(0)
os.write(1, f"{descendant}\\n".encode())
"""
    if not leader_exits:
        script += "time.sleep(30)\n"
    script += "os._exit(0)\n"
    scanner = DummyScanner(command=_python(script))
    leader: asyncio.subprocess.Process | None = None
    captured_pgid: int | None = None
    descendant_pid: int | None = None

    async def started(process: asyncio.subprocess.Process, pgid: int) -> None:
        nonlocal leader, captured_pgid
        leader = process
        captured_pgid = pgid

    generator = scanner.stream_execute(
        ["127.0.0.1"], config, started, _noop_exited
    )
    pending: asyncio.Task[str] | None = None
    started_at = time.monotonic()
    try:
        descendant_pid = int(await asyncio.wait_for(generator.__anext__(), timeout=2))
        assert leader is not None
        assert captured_pgid == leader.pid
        assert os.getpgid(descendant_pid) == captured_pgid
        assert _process_state(descendant_pid) in {"R", "S"}

        pending = asyncio.create_task(generator.__anext__())
        await asyncio.sleep(0)
        if leader_exits:
            exit_deadline = time.monotonic() + 2
            while leader.returncode is None:
                if time.monotonic() >= exit_deadline:
                    break
                await asyncio.sleep(0.01)
            assert leader.returncode == 0
        else:
            assert leader.returncode is None
            assert _process_state(leader.pid) in {"R", "S"}
        assert not pending.done()

        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(pending, timeout=5)
        await asyncio.wait_for(generator.aclose(), timeout=2)

        _assert_reaped(leader)
        descendant_state = await _wait_until_not_running(descendant_pid)
        assert descendant_state in {None, "Z"}
        assert time.monotonic() - started_at < 5
    finally:
        if pending is not None:
            if not pending.done():
                pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)
        await generator.aclose()
        if captured_pgid is not None and captured_pgid != os.getpgrp():
            with suppress(ProcessLookupError):
                os.killpg(captured_pgid, signal.SIGKILL)
        if leader is not None:
            with suppress(TimeoutError, ProcessLookupError):
                await asyncio.wait_for(leader.wait(), timeout=1)
        if descendant_pid is not None:
            await _wait_until_not_running(descendant_pid)


async def test_normal_success_never_kills_process_group(
    monkeypatch: pytest.MonkeyPatch,
    config: ToolExecutionConfig,
) -> None:
    kill_calls: list[tuple[int, int]] = []
    monkeypatch.setattr(
        base_module.os,
        "killpg",
        lambda pgid, sig: kill_calls.append((pgid, sig)),
    )
    scanner = DummyScanner(command=_python("pass"))

    assert await asyncio.wait_for(_run(scanner, config), timeout=5) == []
    assert kill_calls == []
