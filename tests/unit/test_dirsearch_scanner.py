"""Unit contracts for Dirsearch URLs, confined argv, and endpoint parsing."""

import asyncio
import hashlib
import re
import socket
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest

from app.config import Settings
from app.models.enums import FindingType, Severity, ToolName
from app.scanners import BaseScanner, ScannerRegistry
from app.scanners.dirsearch import DirsearchScanner
from app.scanners.nmap import NmapScanner
from app.scanners.subfinder import SubfinderScanner
from app.schemas.finding import FindingCreate
from app.schemas.scanner import PRESET_CONFIGS, ToolExecutionConfig

_REAL_CREATE_SUBPROCESS_EXEC = asyncio.create_subprocess_exec
_FIXTURE = Path(__file__).parents[1] / "fixtures" / "tool_outputs" / "dirsearch.txt"
_DEDUP_KEY_RE = re.compile(r"[0-9a-f]{64}")
_OUTPUT_RE = re.compile(
    r"^\[\d{2}:\d{2}:\d{2}\] (?P<status>[1-5]\d{2}) -\s+\d+B - "
    r"(?P<url>http://127\.0\.0\.1:\d+/(?:known|redirect))(?:  ->  /known)?$"
)


@pytest.fixture(autouse=True)
def _block_external_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Reject external sockets and all unspied subprocesses in this unit module."""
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
        raise AssertionError("subprocess execution is blocked in dirsearch unit tests")

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", guarded_connect_ex)
    monkeypatch.setattr(socket, "create_connection", guarded_create_connection)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", blocked_subprocess)
    yield


@pytest.fixture(autouse=True)
def _confined_wordlists(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Give every argv test a real regular wordlist under an isolated root."""
    root = tmp_path / "wordlists"
    root.mkdir()
    (root / "common.txt").write_text("known\nredirect\nmissing\n", encoding="utf-8")
    (root / "other.txt").write_text("other\n", encoding="utf-8")
    monkeypatch.setattr(
        "app.scanners.base.get_settings",
        lambda: Settings(WORDLISTS_DIR=root),
    )
    return root


@pytest.fixture
def config() -> ToolExecutionConfig:
    return PRESET_CONFIGS["Quick"].model_copy(deep=True)


def _lines() -> list[str]:
    return _FIXTURE.read_text(encoding="utf-8").splitlines()


def _expected_key(target: str, canonical_url: str) -> str:
    return hashlib.sha256(
        f"dirsearch|endpoint|{target}|{canonical_url}".encode()
    ).hexdigest()


def test_external_sockets_and_unspied_subprocesses_are_blocked() -> None:
    with pytest.raises(AssertionError, match="external socket blocked"):
        socket.create_connection(("example.com", 443))
    with pytest.raises(AssertionError, match="external socket blocked"):
        socket.socket().connect(("8.8.8.8", 53))
    with pytest.raises(AssertionError, match="external socket blocked"):
        socket.socket().connect_ex(("1.1.1.1", 53))
    with pytest.raises(AssertionError, match="subprocess execution is blocked"):
        asyncio.create_subprocess_exec("dirsearch", "--version")


def test_registry_preserves_subfinder_nmap_and_appends_dirsearch() -> None:
    assert ScannerRegistry.get("subfinder") is SubfinderScanner
    assert ScannerRegistry.get("nmap") is NmapScanner
    assert ScannerRegistry.get("dirsearch") is DirsearchScanner
    assert list(ScannerRegistry._scanners)[:3] == ["subfinder", "nmap", "dirsearch"]
    assert issubclass(DirsearchScanner, BaseScanner)
    assert DirsearchScanner.tool_name == ToolName.DIRSEARCH.value


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("http://example.com", "http://example.com/"),
        ("  http://example.com/  ", "http://example.com/"),
        ("HTTP://Example.COM:80", "http://example.com/"),
        ("https://Example.COM:443/base", "https://example.com/base"),
        ("https://example.com:8443/base/", "https://example.com:8443/base/"),
        ("http://127.0.0.1:8080", "http://127.0.0.1:8080/"),
        ("http://example.invalid./base", "http://example.invalid/base"),
    ],
)
def test_normalize_targets_accepts_only_canonical_http_urls(raw: str, expected: str) -> None:
    assert DirsearchScanner().normalize_targets([raw]) == [expected]


def test_normalize_targets_processes_every_input_in_order() -> None:
    assert DirsearchScanner().normalize_targets(
        ["HTTP://Example.COM:80", "https://example.org:8443/base", "  http://127.0.0.1:9000  "]
    ) == [
        "http://example.com/",
        "https://example.org:8443/base",
        "http://127.0.0.1:9000/",
    ]


@pytest.mark.parametrize(
    "target",
    [
        "",
        "   ",
        "example.com",
        "www.example.com/base",
        "//example.com/base",
        "ftp://example.com",
        "file:///etc/passwd",
        "javascript://example.com/alert",
        "http://",
        "https:///path",
        "-http://example.com",
        "--url=http://example.com",
        "http://example.com;id",
        "http://example.com|id",
        "http://example.com$(id)",
        "http://example.com`id`",
        "http://example.com/path with space",
        "http://example.com\nid",
        "http://example.com\rid",
        "http://example.com\x00id",
        "http://user@example.com/",
        "http://example.com:notaport/",
        "http://example.com:0/",
        "http://example.com:65536/",
        "http://example.com/path?query=1",
        "http://example.com/path#fragment",
        "http://[::1]/",
    ],
)
def test_normalize_targets_rejects_non_http_injection_and_malformed_urls(target: str) -> None:
    with pytest.raises(ValueError, match="Invalid target format for dirsearch"):
        DirsearchScanner().normalize_targets([target])


def test_validate_options_accepts_presets_and_inclusive_bounds(config: ToolExecutionConfig) -> None:
    scanner = DirsearchScanner()
    for preset in PRESET_CONFIGS.values():
        scanner.validate_options(preset)
    config.dirsearch.threads = 1
    config.dirsearch.rate_limit = 1
    scanner.validate_options(config)
    config.dirsearch.threads = 200
    config.dirsearch.rate_limit = 10000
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
        ("rate_limit", -1),
        ("rate_limit", False),
        ("rate_limit", "50"),
    ],
)
def test_validate_options_rejects_mutated_out_of_bounds_values(
    field: str, value: Any, config: ToolExecutionConfig
) -> None:
    setattr(config.dirsearch, field, value)
    with pytest.raises(ValueError, match="Invalid dirsearch"):
        DirsearchScanner().validate_options(config)
    with pytest.raises(ValueError, match="Invalid dirsearch"):
        DirsearchScanner().build_command(["http://example.com"], config)


def test_build_command_single_target_has_exact_flags_and_confined_wordlist(
    config: ToolExecutionConfig, _confined_wordlists: Path
) -> None:
    command = DirsearchScanner().build_command(["HTTP://Example.COM:80"], config)
    assert command == [
        "dirsearch",
        "-u",
        "http://example.com/",
        "--no-color",
        "-q",
        "-w",
        str(_confined_wordlists / "common.txt"),
        "-t",
        "10",
        "--max-rate",
        "50",
    ]
    assert "--quiet-mode" not in command
    assert "-l" not in command
    assert all(isinstance(argument, str) for argument in command)


def test_build_command_forwards_each_header_exactly_in_insertion_order(
    config: ToolExecutionConfig,
) -> None:
    config.dirsearch.headers = {
        "X-Authorization": "Bearer local-token",
        "X-Empty": "",
        "Cookie": "session=loopback",
    }
    command = DirsearchScanner().build_command(["https://example.com/base"], config)
    header_arguments = command[command.index("--max-rate") + 2 :]
    assert header_arguments == [
        "-H",
        "X-Authorization: Bearer local-token",
        "-H",
        "X-Empty: ",
        "-H",
        "Cookie: session=loopback",
    ]
    assert command.count("-H") == 3


@pytest.mark.parametrize("character", ["\r", "\n", "\x00"])
@pytest.mark.parametrize("location", ["name", "value"])
def test_headers_reject_cr_lf_and_nul_before_argv_construction(
    character: str, location: str, config: ToolExecutionConfig
) -> None:
    name = "X-Test"
    value = "safe"
    if location == "name":
        name = f"X-Test{character}Injected"
    else:
        value = f"safe{character}Injected: yes"
    config.dirsearch.headers = {name: value}
    with pytest.raises(ValueError, match="CR, LF, and NUL are forbidden"):
        DirsearchScanner().build_command(["http://example.com"], config)


def test_build_command_uses_l_file_and_bounded_options(
    config: ToolExecutionConfig, tmp_path: Path, _confined_wordlists: Path
) -> None:
    config.dirsearch.threads = 200
    config.dirsearch.rate_limit = 10000
    config.dirsearch.wordlist = "other.txt"
    target_file = tmp_path / "targets.txt"
    command = DirsearchScanner().build_command(
        ["http://example.com", "https://example.org"], config, target_file=target_file
    )
    assert command == [
        "dirsearch",
        "-l",
        str(target_file),
        "--no-color",
        "-q",
        "-w",
        str(_confined_wordlists / "other.txt"),
        "-t",
        "200",
        "--max-rate",
        "10000",
    ]
    assert "-u" not in command


def test_build_command_rejects_invalid_positional_target_lists(config: ToolExecutionConfig) -> None:
    scanner = DirsearchScanner()
    for targets in ([], ["http://example.com", "https://example.org"]):
        with pytest.raises(ValueError, match="exactly one -u URL"):
            scanner.build_command(targets, config)
    with pytest.raises(ValueError, match="Invalid target format for dirsearch"):
        scanner.build_command(["-u"], config)


@pytest.mark.parametrize("wordlist", ["../outside.txt", "/etc/passwd", "missing.txt", "."])
def test_wordlist_rejects_traversal_absolute_escape_missing_and_directory(
    wordlist: str, config: ToolExecutionConfig
) -> None:
    config.dirsearch.wordlist = wordlist
    with pytest.raises(ValueError, match="Wordlist"):
        DirsearchScanner().build_command(["http://example.com"], config)


def test_wordlist_rejects_symlink_escape(
    config: ToolExecutionConfig, tmp_path: Path, _confined_wordlists: Path
) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("secret\n", encoding="utf-8")
    link = _confined_wordlists / "escape.txt"
    link.symlink_to(outside)
    config.dirsearch.wordlist = link.name
    with pytest.raises(ValueError, match="confined"):
        DirsearchScanner().build_command(["http://example.com"], config)


def test_wordlist_accepts_absolute_path_only_when_confined(
    config: ToolExecutionConfig, _confined_wordlists: Path
) -> None:
    config.dirsearch.wordlist = str(_confined_wordlists / "common.txt")
    command = DirsearchScanner().build_command(["http://example.com"], config)
    assert command[command.index("-w") + 1] == str(_confined_wordlists / "common.txt")


async def test_stream_execute_writes_canonical_urls_to_l_file_and_cleans_it_up(
    monkeypatch: pytest.MonkeyPatch, config: ToolExecutionConfig, _confined_wordlists: Path
) -> None:
    captured: dict[str, Any] = {}

    async def spy(*args: str, **kwargs: Any) -> asyncio.subprocess.Process:
        argv = list(args)
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        target_file = argv[argv.index("-l") + 1]
        script = "import pathlib,sys;print(pathlib.Path(sys.argv[1]).read_text(),end='')"
        return await _REAL_CREATE_SUBPROCESS_EXEC(
            sys.executable, "-c", script, target_file, **kwargs
        )

    async def started(process: asyncio.subprocess.Process, pgid: int) -> None:
        captured["started"] = (process.pid, pgid)

    async def exited(exit_code: int, stderr_tail: str) -> None:
        captured["exited"] = (exit_code, stderr_tail)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spy)
    lines = [
        line
        async for line in DirsearchScanner().stream_execute(
            ["HTTP://Example.COM:80", "https://example.org:8443/base", "http://127.0.0.1:9000"],
            config,
            started,
            exited,
        )
    ]
    assert lines == [
        "http://example.com/",
        "https://example.org:8443/base",
        "http://127.0.0.1:9000/",
    ]
    argv = captured["argv"]
    assert argv == [
        "dirsearch",
        "-l",
        argv[2],
        "--no-color",
        "-q",
        "-w",
        str(_confined_wordlists / "common.txt"),
        "-t",
        "10",
        "--max-rate",
        "50",
    ]
    assert captured["kwargs"]["start_new_session"] is True
    assert captured["kwargs"]["stdout"] is asyncio.subprocess.PIPE
    assert captured["kwargs"]["stderr"] is asyncio.subprocess.PIPE
    assert captured["kwargs"]["limit"] == Settings().STREAM_READER_LIMIT
    assert captured["kwargs"]["env"]["PYTHONUNBUFFERED"] == "1"
    assert "shell" not in captured["kwargs"]
    assert captured["exited"] == (0, "")
    assert captured["started"][0] == captured["started"][1]
    assert not await asyncio.to_thread(Path(argv[2]).exists)


def test_fixture_is_real_loopback_dirsearch_quiet_output() -> None:
    lines = _lines()
    assert len(lines) == 2
    assert all(_OUTPUT_RE.fullmatch(line) for line in lines)
    assert lines[0].startswith("[04:14:46] 301 -     0B - http://127.0.0.1:36429/redirect")
    assert lines[0].endswith("  ->  /known")
    assert lines[1] == "[04:14:46] 200 -    15B - http://127.0.0.1:36429/known"
    assert all("\x1b" not in line and "example.com" not in line for line in lines)


def test_real_fixture_parses_exact_endpoint_mapping_and_dedup() -> None:
    scanner = DirsearchScanner()
    step_id = str(uuid4())
    expected = [(301, "redirect"), (200, "known")]
    for line, (status_code, path) in zip(_lines(), expected, strict=True):
        findings = scanner.parse_line(line, step_id)
        assert len(findings) == 1
        finding = findings[0]
        canonical_url = f"http://127.0.0.1:36429/{path}"
        assert isinstance(finding, FindingCreate)
        assert finding.step_id == UUID(step_id)
        assert finding.tool_name is ToolName.DIRSEARCH
        assert finding.finding_type is FindingType.ENDPOINT
        assert finding.finding_type.value == "endpoint"
        assert finding.target == "127.0.0.1:36429"
        assert finding.title == canonical_url
        assert finding.severity is Severity.INFO
        assert finding.url == canonical_url
        assert finding.status_code == status_code
        assert finding.port is None and finding.protocol is None
        assert finding.raw_line == line
        assert finding.dedup_key == _expected_key(finding.target, canonical_url)
        assert finding.dedup_key == scanner.compute_dedup_key(
            "dirsearch", "endpoint", finding.target, canonical_url
        )
        assert _DEDUP_KEY_RE.fullmatch(finding.dedup_key)
        if status_code == 301:
            assert finding.details == {"redirect": "/known"}
        else:
            assert finding.details == {}


@pytest.mark.parametrize(
    ("url", "canonical", "target"),
    [
        ("HTTP://Example.COM:80", "http://example.com/", "example.com"),
        ("https://Example.COM:443", "https://example.com/", "example.com"),
        ("https://example.com:8443/admin", "https://example.com:8443/admin", "example.com:8443"),
        ("http://example.com./a", "http://example.com/a", "example.com"),
        ("http://example.com/search?q=one", "http://example.com/search?q=one", "example.com"),
    ],
)
def test_parse_line_canonicalizes_scheme_host_default_port_and_root_path(
    url: str, canonical: str, target: str
) -> None:
    finding = DirsearchScanner().parse_line(f"[00:00:00] 200 - 1KB - {url}", str(uuid4()))[0]
    assert finding.url == canonical
    assert finding.title == canonical
    assert finding.target == target
    assert finding.dedup_key == _expected_key(target, canonical)


def test_redirect_destination_is_metadata_not_endpoint_identity() -> None:
    line = "[01:02:03] 302 - 0B - HTTPS://Example.COM:443/start  ->  https://other.example/end"
    finding = DirsearchScanner().parse_line(line, str(uuid4()))[0]
    assert finding.url == "https://example.com/start"
    assert finding.details == {"redirect": "https://other.example/end"}
    assert finding.dedup_key == _expected_key("example.com", "https://example.com/start")


def test_reproduced_600_character_path_returns_empty_instead_of_dto_error() -> None:
    line = f"[00:00:00] 200 - 0B - http://example.com/{'a' * 600}"
    assert DirsearchScanner().parse_line(line, str(uuid4())) == []


def test_reproduced_512_character_host_with_port_returns_empty_instead_of_dto_error() -> None:
    host = "a" * 512
    line = f"[00:00:00] 200 - 0B - http://{host}:65535/known"
    assert DirsearchScanner().parse_line(line, str(uuid4())) == []


def test_canonical_title_exactly_512_characters_is_accepted() -> None:
    prefix = "http://example.com/"
    url = prefix + "a" * (512 - len(prefix))
    line = f"[00:00:00] 200 - 0B - {url}"
    findings = DirsearchScanner().parse_line(line, str(uuid4()))
    assert len(findings) == 1
    assert len(findings[0].target) <= 512
    assert len(findings[0].title) == 512
    assert findings[0].raw_line == line


def test_canonical_title_513_characters_is_rejected() -> None:
    prefix = "http://example.com/"
    url = prefix + "a" * (513 - len(prefix))
    line = f"[00:00:00] 200 - 0B - {url}"
    assert DirsearchScanner().parse_line(line, str(uuid4())) == []


def test_reproduced_nul_redirect_is_rejected_before_metadata_or_raw_line_dto() -> None:
    line = "[00:00:00] 301 - 0B - http://example.com/start  ->  /bad\x00destination"
    assert DirsearchScanner().parse_line(line, str(uuid4())) == []


@pytest.mark.parametrize("control", ["\x1b", "\r", "\n", "\t", "\x7f", "\x85"])
@pytest.mark.parametrize("location", ["redirect", "raw_suffix"])
def test_unicode_cc_controls_anywhere_in_complete_result_line_are_rejected(
    control: str, location: str
) -> None:
    line = "[00:00:00] 301 - 0B - http://example.com/start  ->  /destination"
    if location == "redirect":
        line = line.replace("/destination", f"/bad{control}destination")
    else:
        line += control
    assert DirsearchScanner().parse_line(line, str(uuid4())) == []


@pytest.mark.parametrize(
    "line",
    [
        "",
        "   ",
        "Starting dirsearch v0.4.4",
        "[04:14:46] Starting: http://127.0.0.1/",
        "[04:14:46] 200 - 15B - /known",
        "[04:14:46] 200 - 15B - ftp://example.com/known",
        "[04:14:46] 99 - 15B - http://example.com/known",
        "[04:14:46] 600 - 15B - http://example.com/known",
        "[04:14:46] 200 15B http://example.com/known",
        "[04:14:46] 200 - - http://example.com/known",
        "[04:14:46] 200 - 15B - http://",
        "[04:14:46] 200 - 15B - http://user@example.com/known",
        "[04:14:46] 200 - 15B - http://example.com:99999/known",
        "[04:14:46] 200 - 15B - http://example.com/bad path",
        "\x1b[31m[04:14:46] 200 - 15B - http://example.com/known\x1b[0m",
    ],
)
def test_nonfinding_malformed_and_unsafe_output_returns_empty(line: str) -> None:
    assert DirsearchScanner().parse_line(line, str(uuid4())) == []


def test_invalid_step_id_returns_empty_even_for_real_output() -> None:
    assert DirsearchScanner().parse_line(_lines()[0], "not-a-uuid") == []


def test_dedup_identity_is_stable_across_calls_instances_and_step_ids() -> None:
    line = _lines()[1]
    keys = {
        DirsearchScanner().parse_line(line, str(uuid4()))[0].dedup_key,
        DirsearchScanner().parse_line(line, str(uuid4()))[0].dedup_key,
        DirsearchScanner(stream_limit=4096).parse_line(line, str(uuid4()))[0].dedup_key,
    }
    assert keys == {_expected_key("127.0.0.1:36429", "http://127.0.0.1:36429/known")}
