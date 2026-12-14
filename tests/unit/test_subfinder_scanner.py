"""Unit contracts for SubfinderScanner: registry, argv, normalization, and JSONL parsing.

No test opens a network socket or launches the real ``subfinder`` binary; the installed
CLI's JSONL schema was verified locally against the v2.17.0 image binary (see the
schema constants below and the row-1.7 evidence report).
"""

import asyncio
import hashlib
import json
import re
import socket
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from app.config import Settings
from app.models.enums import FindingType, Severity, ToolName
from app.scanners import BaseScanner, ScannerRegistry
from app.scanners import subfinder as subfinder_module
from app.scanners.subfinder import SubfinderScanner
from app.schemas.finding import FindingCreate
from app.schemas.scanner import PRESET_CONFIGS, ToolConfigItem, ToolExecutionConfig

_REAL_CREATE_SUBPROCESS_EXEC = asyncio.create_subprocess_exec
_FIXTURE = Path(__file__).parents[1] / "fixtures" / "tool_outputs" / "subfinder.jsonl"

# Installed Subfinder v2.17.0 (`subfinder -version`; `subfinder -h` shows
# `-oJ, -json  write output in JSONL format` and `-cs, -collect-sources ... (-json only)`).
# The binary's Go type descriptor `runner.jsonSourceResult` (used by `-oJ`, without -cs/-oI)
# carries: Host `json:"host"`, Input `json:"input"`, Source `json:"source"`,
# WildcardCertificate `json:"wildcard_certificate,omitempty"`. `-cs` instead emits
# `runner.jsonSourcesResult` with a `sources` array. Field types are string/bool.
_JSONL_REQUIRED_KEYS = frozenset({"host", "input", "source"})
_JSONL_OPTIONAL_KEYS = frozenset({"wildcard_certificate"})
_HOST_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]")
_DEDUP_KEY_RE = re.compile(r"[0-9a-f]{64}")


@pytest.fixture(autouse=True)
def _block_external_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Refuse every non-loopback socket and every subprocess launch during these tests."""
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex
    real_create_connection = socket.create_connection

    def _loopback(address: Any) -> bool:
        if not isinstance(address, tuple) or not address:
            return False
        host = address[0]
        return isinstance(host, str) and (
            host in {"127.0.0.1", "::1", "localhost"} or host.startswith("127.")
        )

    def guarded_connect(self: Any, address: Any) -> Any:
        if not _loopback(address):
            raise AssertionError(f"external socket blocked: {address!r}")
        return real_connect(self, address)

    def guarded_connect_ex(self: Any, address: Any) -> Any:
        if not _loopback(address):
            raise AssertionError(f"external socket blocked: {address!r}")
        return real_connect_ex(self, address)

    def guarded_create_connection(address: Any, *args: Any, **kwargs: Any) -> Any:
        if not _loopback(address):
            raise AssertionError(f"external socket blocked: {address!r}")
        return real_create_connection(address, *args, **kwargs)

    def blocked_subprocess(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("subprocess execution is blocked in subfinder unit tests")

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", guarded_connect_ex)
    monkeypatch.setattr(socket, "create_connection", guarded_create_connection)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", blocked_subprocess)
    yield


@pytest.fixture
def config() -> ToolExecutionConfig:
    return PRESET_CONFIGS["Quick"].model_copy(deep=True)


def _fixture_lines() -> list[str]:
    return _FIXTURE.read_text(encoding="utf-8").splitlines()


def test_external_sockets_and_subprocesses_are_blocked() -> None:
    """Positive control: the autouse guard really rejects external calls and processes."""
    with pytest.raises(AssertionError, match="external socket blocked"):
        socket.create_connection(("example.com", 443))
    with pytest.raises(AssertionError, match="external socket blocked"):
        socket.socket().connect(("8.8.8.8", 53))
    with pytest.raises(AssertionError, match="external socket blocked"):
        socket.socket().connect_ex(("1.1.1.1", 53))
    with pytest.raises(AssertionError, match="subprocess execution is blocked"):
        asyncio.create_subprocess_exec("subfinder", "-h")


def test_registry_registers_subfinder_scanner_class() -> None:
    assert ScannerRegistry.get("subfinder") is SubfinderScanner
    assert issubclass(SubfinderScanner, BaseScanner)
    assert SubfinderScanner.tool_name == "subfinder"
    assert SubfinderScanner.tool_name == ToolName.SUBFINDER.value
    scanner = SubfinderScanner()
    assert isinstance(scanner, BaseScanner)
    assert scanner.stream_limit == Settings().STREAM_READER_LIMIT
    assert scanner.build_env()["PYTHONUNBUFFERED"] == "1"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "example.com"),
        ("  example.com  ", "example.com"),
        ("https://example.com", "example.com"),
        ("http://example.com/", "example.com"),
        ("https://example.com:8443/admin/login", "example.com"),
        ("https://example.com:8080/path?query=1#frag", "example.com"),
        ("https://user@example.com:8080/path", "example.com"),
        ("example.com:443", "example.com"),
        ("HTTPS://Sub.Example.COM:443/path", "Sub.Example.COM"),
        ("example.invalid.", "example.invalid"),
        ("127.0.0.1", "127.0.0.1"),
        ("test-target.invalid", "test-target.invalid"),
    ],
)
def test_normalize_targets_extracts_bare_host(raw: str, expected: str) -> None:
    assert SubfinderScanner().normalize_targets([raw]) == [expected]


def test_normalize_targets_returns_one_bare_domain_per_input() -> None:
    targets = [
        "https://example.com:8443/admin",
        "example.org:443",
        "  test-target.invalid  ",
    ]
    assert SubfinderScanner().normalize_targets(targets) == [
        "example.com",
        "example.org",
        "test-target.invalid",
    ]


@pytest.mark.parametrize(
    "target",
    [
        "",
        "   ",
        "-example.com",
        "--all",
        "-dL /tmp/evil",
        "example.com;id",
        "example.com|id",
        "example.com$(id)",
        "example.com`id`",
        "example.com\nid",
        "https://",
        "https://example.com:notaport",
        "https://example.com:0/path",
        "https://example.com:70000",
        "2001:db8::1",
    ],
)
def test_normalize_targets_preserves_injection_validation(target: str) -> None:
    with pytest.raises(ValueError, match="Invalid target format"):
        SubfinderScanner().normalize_targets([target])


def test_thread_and_rate_bounds_match_tool_config_item() -> None:
    assert subfinder_module._MAX_THREADS == 200
    assert subfinder_module._MAX_RATE_LIMIT == 10000
    assert ToolConfigItem(threads=200, rate_limit=10000).threads == 200
    with pytest.raises(ValidationError):
        ToolConfigItem(threads=201)
    with pytest.raises(ValidationError):
        ToolConfigItem(rate_limit=10001)


def test_validate_options_accepts_presets_and_inclusive_bounds() -> None:
    scanner = SubfinderScanner()
    for preset in PRESET_CONFIGS.values():
        scanner.validate_options(preset)
    config = PRESET_CONFIGS["Quick"].model_copy(deep=True)
    config.subfinder.threads = 1
    config.subfinder.rate_limit = 1
    scanner.validate_options(config)
    config.subfinder.threads = subfinder_module._MAX_THREADS
    config.subfinder.rate_limit = subfinder_module._MAX_RATE_LIMIT
    scanner.validate_options(config)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("threads", 0),
        ("threads", 201),
        ("threads", -1),
        ("threads", True),
        ("threads", "10"),
        ("rate_limit", 0),
        ("rate_limit", 10001),
        ("rate_limit", False),
        ("rate_limit", "50"),
    ],
)
def test_validate_options_rejects_out_of_bounds(field: str, value: Any) -> None:
    config = PRESET_CONFIGS["Quick"].model_copy(deep=True)
    setattr(config.subfinder, field, value)
    with pytest.raises(ValueError, match="Invalid subfinder"):
        SubfinderScanner().validate_options(config)
    with pytest.raises(ValueError, match="Invalid subfinder"):
        SubfinderScanner().build_command(["example.com"], config)


def test_build_command_single_target_uses_exact_silent_json_flags(
    config: ToolExecutionConfig,
) -> None:
    command = SubfinderScanner().build_command(["example.com"], config)
    assert command == [
        "subfinder",
        "-d",
        "example.com",
        "-silent",
        "-oJ",
        "-t",
        "10",
        "-rl",
        "50",
    ]


def test_build_command_with_target_file_uses_domain_list_and_exact_flags(
    config: ToolExecutionConfig,
    tmp_path: Path,
) -> None:
    config.subfinder.threads = 25
    config.subfinder.rate_limit = 100
    target_file = tmp_path / "subfinder_targets.txt"
    command = SubfinderScanner().build_command(
        ["example.com", "example.org"], config, target_file=target_file
    )
    assert command == [
        "subfinder",
        "-dL",
        str(target_file),
        "-silent",
        "-oJ",
        "-t",
        "25",
        "-rl",
        "100",
    ]
    assert "-d" not in command
    assert "-json" not in command
    assert "-cs" not in command
    assert all(isinstance(argument, str) for argument in command)
    assert not any(character in argument for argument in command for character in ";&|`$<>\"'")


@pytest.mark.parametrize(
    ("threads", "rate_limit"),
    [(1, 1), (25, 100), (200, 10000)],
)
def test_build_command_threads_and_rate_are_bounded(threads: int, rate_limit: int) -> None:
    config = PRESET_CONFIGS["Quick"].model_copy(deep=True)
    config.subfinder.threads = threads
    config.subfinder.rate_limit = rate_limit
    command = SubfinderScanner().build_command(["example.com"], config)
    assert "-silent" in command and "-oJ" in command
    supplied_threads = int(command[command.index("-t") + 1])
    supplied_rate = int(command[command.index("-rl") + 1])
    assert supplied_threads == threads
    assert 1 <= supplied_threads <= subfinder_module._MAX_THREADS
    assert supplied_rate == rate_limit
    assert 1 <= supplied_rate <= subfinder_module._MAX_RATE_LIMIT


def test_build_command_rejects_invalid_target_lists(config: ToolExecutionConfig) -> None:
    scanner = SubfinderScanner()
    with pytest.raises(ValueError, match="exactly one -d domain"):
        scanner.build_command([], config)
    with pytest.raises(ValueError, match="exactly one -d domain"):
        scanner.build_command(["example.com", "example.org"], config)
    with pytest.raises(ValueError, match="Invalid target format"):
        scanner.build_command(["-example.com"], config)


async def test_stream_execute_writes_bare_domains_to_domain_list_file_and_uses_explicit_argv(
    monkeypatch: pytest.MonkeyPatch,
    config: ToolExecutionConfig,
) -> None:
    """A real local argv subprocess proves the -dL file contents without any network."""
    config.subfinder.threads = 12
    config.subfinder.rate_limit = 75
    captured: dict[str, Any] = {}

    async def spy(*args: str, **kwargs: Any) -> asyncio.subprocess.Process:
        argv = list(args)
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        target_file = argv[argv.index("-dL") + 1]
        script = "import pathlib,sys;print(pathlib.Path(sys.argv[1]).read_text(),end='')"
        return await _REAL_CREATE_SUBPROCESS_EXEC(
            sys.executable, "-c", script, target_file, **kwargs
        )

    async def started(process: asyncio.subprocess.Process, pgid: int) -> None:
        captured["pgid"] = pgid

    async def exited(exit_code: int, stderr_tail: str) -> None:
        captured["exit"] = (exit_code, stderr_tail)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spy)
    lines = [
        line
        async for line in SubfinderScanner().stream_execute(
            ["https://example.com:8443/admin", "example.org:443", "  test-target.invalid  "],
            config,
            started,
            exited,
        )
    ]
    assert lines == ["example.com", "example.org", "test-target.invalid"]
    assert captured["argv"] == [
        "subfinder",
        "-dL",
        captured["argv"][2],
        "-silent",
        "-oJ",
        "-t",
        "12",
        "-rl",
        "75",
    ]
    assert "-d" not in captured["argv"]
    assert captured["kwargs"]["start_new_session"] is True
    assert captured["kwargs"]["limit"] == Settings().STREAM_READER_LIMIT
    assert captured["kwargs"]["env"]["PYTHONUNBUFFERED"] == "1"
    assert "shell" not in captured["kwargs"]
    assert captured["exit"] == (0, "")
    assert isinstance(captured["pgid"], int)
    assert not await asyncio.to_thread(Path(captured["argv"][2]).exists)


def test_fixture_is_cli_schema_valid_subfinder_jsonl() -> None:
    lines = _fixture_lines()
    assert len(lines) >= 3
    assert all(line.strip() for line in lines)
    for line in lines:
        payload = json.loads(line)
        assert isinstance(payload, dict)
        assert set(payload) >= _JSONL_REQUIRED_KEYS
        assert set(payload) <= _JSONL_REQUIRED_KEYS | _JSONL_OPTIONAL_KEYS
        for key in _JSONL_REQUIRED_KEYS:
            assert isinstance(payload[key], str) and payload[key]
        if "wildcard_certificate" in payload:
            assert isinstance(payload["wildcard_certificate"], bool)
        assert _HOST_RE.fullmatch(payload["host"])
        assert ":" not in payload["host"] and "/" not in payload["host"]
        assert _HOST_RE.fullmatch(payload["input"])
        # Reserved, non-external domains only.
        assert payload["input"] in {"example.com", "example.org", "example.invalid"}


def test_parse_line_yields_one_subdomain_finding_per_jsonl_line() -> None:
    scanner = SubfinderScanner()
    step_id = str(uuid4())
    lines = _fixture_lines()
    dedup_keys: list[str] = []
    for line in lines:
        findings = scanner.parse_line(line, step_id)
        assert len(findings) == 1
        finding = findings[0]
        assert isinstance(finding, FindingCreate)
        payload = json.loads(line)
        host = payload["host"]
        expected_key = hashlib.sha256(
            f"subfinder|subdomain|{host}|{host}".encode()
        ).hexdigest()
        assert finding.finding_type is FindingType.SUBDOMAIN
        assert finding.finding_type.value == "subdomain"
        assert finding.tool_name is ToolName.SUBFINDER
        assert finding.tool_name.value == "subfinder"
        assert finding.target == host
        assert finding.title == host
        assert finding.severity is Severity.INFO
        assert finding.raw_line == line
        assert finding.step_id == UUID(step_id)
        assert finding.details["source"] == payload["source"]
        assert finding.details["input"] == payload["input"]
        assert finding.dedup_key == expected_key
        assert finding.dedup_key == scanner.compute_dedup_key("subfinder", "subdomain", host, host)
        assert _DEDUP_KEY_RE.fullmatch(finding.dedup_key)
        dedup_keys.append(finding.dedup_key)
    assert len(dedup_keys) == len(lines)
    assert len(set(dedup_keys)) == len({json.loads(line)["host"] for line in lines})


def test_dedup_key_is_stable_across_calls_instances_and_step_ids() -> None:
    line = _fixture_lines()[0]
    host = json.loads(line)["host"]
    keys = {
        SubfinderScanner().parse_line(line, str(uuid4()))[0].dedup_key,
        SubfinderScanner().parse_line(line, str(uuid4()))[0].dedup_key,
        SubfinderScanner(stream_limit=4096).parse_line(line, str(uuid4()))[0].dedup_key,
        SubfinderScanner().parse_line(line, str(uuid4()))[0].dedup_key,
    }
    assert keys == {
        hashlib.sha256(f"subfinder|subdomain|{host}|{host}".encode()).hexdigest()
    }
    assert all(_DEDUP_KEY_RE.fullmatch(key) for key in keys)


@pytest.mark.parametrize(
    "line",
    [
        "",
        "   ",
        "[INF] Current Version: v2.17.0",
        "{not json",
        "[]",
        "null",
        "{}",
        '{"host": 42}',
        '{"host": ""}',
        '{"host": null, "source": "crtsh"}',
        '{"host": "-flag.example.com"}',
        '{"host": "example.com;rm -rf /"}',
        '{"host": "https://example.com"}',
        '{"host": "example.com:443"}',
        '{"host": "' + "a" * 513 + '"}',
    ],
)
def test_parse_line_ignores_invalid_or_unsafe_lines(line: str) -> None:
    assert SubfinderScanner().parse_line(line, str(uuid4())) == []


def test_parse_line_ignores_invalid_step_id() -> None:
    assert SubfinderScanner().parse_line(_fixture_lines()[0], "not-a-uuid") == []


def test_parse_line_accepts_collect_sources_jsonl_variant() -> None:
    line = json.dumps(
        {
            "host": "cs.example.com",
            "input": "example.com",
            "sources": ["crtsh", "alienvault"],
        }
    )
    findings = SubfinderScanner().parse_line(line, str(uuid4()))
    assert len(findings) == 1
    assert findings[0].target == "cs.example.com"
    assert findings[0].finding_type is FindingType.SUBDOMAIN
    assert findings[0].details["sources"] == ["crtsh", "alienvault"]
    assert findings[0].dedup_key == hashlib.sha256(
        b"subfinder|subdomain|cs.example.com|cs.example.com"
    ).hexdigest()
