"""Unit contracts for Nmap argv, normalization, dual-channel parsing, and dedup."""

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

from app.models.enums import FindingType, Severity, ToolName
from app.scanners import BaseScanner, ScannerRegistry
from app.scanners.nmap import NmapScanner
from app.scanners.subfinder import SubfinderScanner
from app.schemas.finding import FindingCreate
from app.schemas.scanner import PRESET_CONFIGS, ToolExecutionConfig

_REAL_CREATE_SUBPROCESS_EXEC = asyncio.create_subprocess_exec
_FIXTURE = Path(__file__).parents[1] / "fixtures" / "tool_outputs" / "nmap.grep"
_VERBOSE_RE = re.compile(r"Discovered open port (\d+)/(tcp|udp) on ([A-Za-z0-9._:-]+)")
_GREPABLE_RE = re.compile(r"Host:\s+(\S+)\s+\([^)]*\)\tPorts:\s+(.+)")
_DEDUP_KEY_RE = re.compile(r"[0-9a-f]{64}")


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
        raise AssertionError("subprocess execution is blocked in nmap unit tests")

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", guarded_connect_ex)
    monkeypatch.setattr(socket, "create_connection", guarded_create_connection)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", blocked_subprocess)
    yield


@pytest.fixture
def config() -> ToolExecutionConfig:
    return PRESET_CONFIGS["Quick"].model_copy(deep=True)


def _lines() -> list[str]:
    return _FIXTURE.read_text(encoding="utf-8").splitlines()


def _verbose_lines() -> list[str]:
    return [line for line in _lines() if _VERBOSE_RE.fullmatch(line)]


def _grepable_lines() -> list[str]:
    return [line for line in _lines() if _GREPABLE_RE.fullmatch(line)]


def _grep_line(entries: str, host: str = "127.0.0.1") -> str:
    return f"Host: {host} (localhost)\tPorts: {entries}"


def _expected_key(host: str, port: int, protocol: str) -> str:
    return hashlib.sha256(
        f"nmap|port|{host}|{port}/{protocol}".encode()
    ).hexdigest()


def test_external_sockets_and_unspied_subprocesses_are_blocked() -> None:
    with pytest.raises(AssertionError, match="external socket blocked"):
        socket.create_connection(("example.com", 443))
    with pytest.raises(AssertionError, match="external socket blocked"):
        socket.socket().connect(("8.8.8.8", 53))
    with pytest.raises(AssertionError, match="external socket blocked"):
        socket.socket().connect_ex(("1.1.1.1", 53))
    with pytest.raises(AssertionError, match="subprocess execution is blocked"):
        asyncio.create_subprocess_exec("nmap", "--version")


def test_registry_preserves_subfinder_and_appends_nmap() -> None:
    assert ScannerRegistry.get("subfinder") is SubfinderScanner
    assert ScannerRegistry.get("nmap") is NmapScanner
    assert list(ScannerRegistry._scanners)[:2] == ["subfinder", "nmap"]
    assert issubclass(NmapScanner, BaseScanner)
    assert NmapScanner.tool_name == ToolName.NMAP.value


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("example.com", "example.com"),
        ("  example.com  ", "example.com"),
        ("https://example.com", "example.com"),
        ("http://example.com/", "example.com"),
        ("https://example.com:8443/admin/login", "example.com"),
        ("https://example.com:8080/path?query=1#fragment", "example.com"),
        ("https://user@example.com:8080/path", "example.com"),
        ("example.com:443", "example.com"),
        ("HTTPS://Sub.Example.COM:443/path", "Sub.Example.COM"),
        ("example.invalid.", "example.invalid"),
        ("127.0.0.1", "127.0.0.1"),
        ("127.0.0.1:8000", "127.0.0.1"),
        ("https://127.0.0.1:8000/a/b", "127.0.0.1"),
        ("192.168.1.17/24", "192.168.1.17/24"),
        ("2001:db8::17/64", "2001:db8::17/64"),
        ("2001:db8::1", "2001:db8::1"),
        ("[2001:db8::1]", "2001:db8::1"),
        ("[2001:db8::1]/64", "2001:db8::1/64"),
        ("https://[2001:db8::1]:8443/path", "2001:db8::1"),
    ],
)
def test_normalize_targets_extracts_strict_bare_hosts(raw: str, expected: str) -> None:
    assert NmapScanner().normalize_targets([raw]) == [expected]


def test_normalize_targets_processes_every_input_in_order() -> None:
    assert NmapScanner().normalize_targets(
        [
            "https://example.com:8443/admin",
            "example.org:443",
            "  127.0.0.1:9000  ",
            "192.0.2.0/24",
        ]
    ) == ["example.com", "example.org", "127.0.0.1", "192.0.2.0/24"]


@pytest.mark.parametrize(
    "target",
    [
        "",
        "   ",
        "-example.com",
        "--all",
        "-iL /tmp/evil",
        "example.com;id",
        "example.com|id",
        "example.com$(id)",
        "example.com`id`",
        "example.com\nid",
        "example.com\x00id",
        "https://",
        "1https://example.com",
        "https://example.com:notaport",
        "https://example.com:0/path",
        "https://example.com:65536",
        "https://2001:db8::1/path",
        "999.1.1.1",
        "192.0.2.1/33",
        "2001:db8::1/129",
        "[2001:db8::1/64",
        "[2001:db8::1]:http",
    ],
)
def test_normalize_targets_rejects_injection_and_malformed_targets(target: str) -> None:
    with pytest.raises(ValueError, match="Invalid target format for nmap"):
        NmapScanner().normalize_targets([target])


def test_validate_options_accepts_every_approved_preset() -> None:
    scanner = NmapScanner()
    for preset in PRESET_CONFIGS.values():
        scanner.validate_options(preset)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("nmap_timing", "T1"),
        ("nmap_timing", "T5"),
        ("nmap_timing", "3"),
        ("nmap_timing", None),
        ("nmap_timing", []),
        ("nmap_scan_type", "sV"),
        ("nmap_scan_type", "sO"),
        ("nmap_scan_type", "T"),
        ("nmap_scan_type", None),
        ("nmap_scan_type", []),
        ("nmap_scripts", 1),
        ("nmap_scripts", "true"),
        ("nmap_service_version", 0),
        ("nmap_service_version", "false"),
        ("nmap_top_ports", 0),
        ("nmap_top_ports", 65536),
        ("nmap_top_ports", True),
        ("nmap_top_ports", "100"),
    ],
)
def test_validate_options_rejects_mutated_invalid_values(field: str, value: Any) -> None:
    config = PRESET_CONFIGS["Quick"].model_copy(deep=True)
    setattr(config.nmap, field, value)
    with pytest.raises(ValueError, match="nmap"):
        NmapScanner().validate_options(config)
    with pytest.raises(ValueError, match="nmap"):
        NmapScanner().build_command(["127.0.0.1"], config)


@pytest.mark.parametrize("ports", ["-", "1-65535", "80", "80,443", "1,443,8000-8010"])
def test_validate_options_accepts_strict_port_grammar(ports: str) -> None:
    config = PRESET_CONFIGS["Quick"].model_copy(deep=True)
    config.nmap.nmap_top_ports = None
    config.nmap.port_range = ports
    NmapScanner().validate_options(config)


@pytest.mark.parametrize(
    "ports",
    [
        "",
        "0",
        "65536",
        "80-",
        "-80",
        "80-79",
        "1-65536",
        "80,,443",
        "80, 443",
        "80 443",
        "T:80",
        "80;id",
        "-1",
    ],
)
def test_validate_options_rejects_invalid_port_grammar(ports: str) -> None:
    config = PRESET_CONFIGS["Quick"].model_copy(deep=True)
    config.nmap.nmap_top_ports = None
    config.nmap.port_range = ports
    with pytest.raises(ValueError, match="port"):
        NmapScanner().validate_options(config)


def test_validate_options_rejects_simultaneous_port_selectors() -> None:
    config = PRESET_CONFIGS["Quick"].model_copy(deep=True)
    config.nmap.nmap_top_ports = 100
    config.nmap.port_range = "80,443"
    with pytest.raises(ValueError, match="mutually exclusive"):
        NmapScanner().validate_options(config)


@pytest.mark.parametrize("ports", [80, True, ["80"]])
def test_validate_options_rejects_non_string_port_ranges(ports: Any) -> None:
    config = PRESET_CONFIGS["Quick"].model_copy(deep=True)
    config.nmap.nmap_top_ports = None
    config.nmap.port_range = ports
    with pytest.raises(ValueError, match="Invalid nmap port range"):
        NmapScanner().validate_options(config)


def test_build_command_quick_preset_has_exact_dual_channel_flags() -> None:
    command = NmapScanner().build_command(
        ["https://example.com:8443/path"], PRESET_CONFIGS["Quick"].model_copy(deep=True)
    )
    assert command == [
        "nmap",
        "-sT",
        "--top-ports",
        "1000",
        "-sC",
        "-sV",
        "-T3",
        "--stats-every",
        "3s",
        "-v",
        "-oG",
        "/dev/stdout",
        "example.com",
    ]
    assert "-oX" not in command
    assert command[-6:] == [
        "--stats-every",
        "3s",
        "-v",
        "-oG",
        "/dev/stdout",
        "example.com",
    ]


@pytest.mark.parametrize(
    ("ports", "expected"),
    [
        ("-", ["-p-"]),
        ("1-65535", ["-p-"]),
        ("80,443", ["-p", "80,443"]),
        ("8000-8010", ["-p", "8000-8010"]),
    ],
)
def test_build_command_maps_port_ranges_exactly(ports: str, expected: list[str]) -> None:
    config = PRESET_CONFIGS["Quick"].model_copy(deep=True)
    config.nmap.nmap_top_ports = None
    config.nmap.port_range = ports
    command = NmapScanner().build_command(["127.0.0.1"], config)
    assert command[2 : 2 + len(expected)] == expected
    assert "--top-ports" not in command


@pytest.mark.parametrize("top_ports", [1, 1000, 65535])
def test_build_command_supports_top_ports_inclusive_bounds(top_ports: int) -> None:
    config = PRESET_CONFIGS["Quick"].model_copy(deep=True)
    config.nmap.nmap_top_ports = top_ports
    config.nmap.port_range = None
    command = NmapScanner().build_command(["127.0.0.1"], config)
    index = command.index("--top-ports")
    assert command[index + 1] == str(top_ports)
    assert "-p" not in command and "-p-" not in command


@pytest.mark.parametrize(
    ("scan_type", "timing", "expected"),
    [("sS", "T2", ["-sS", "-T2"]), ("sT", "T3", ["-sT", "-T3"]), ("O", "T4", ["-O", "-T4"])],
)
def test_build_command_supports_every_scan_type_and_timing(
    scan_type: str, timing: str, expected: list[str]
) -> None:
    config = PRESET_CONFIGS["Quick"].model_copy(deep=True)
    config.nmap.nmap_scan_type = scan_type  # type: ignore[assignment]
    config.nmap.nmap_timing = timing  # type: ignore[assignment]
    command = NmapScanner().build_command(["127.0.0.1"], config)
    assert command[1] == expected[0]
    assert expected[1] in command


def test_build_command_can_disable_scripts_service_detection_and_port_selection() -> None:
    config = PRESET_CONFIGS["Quick"].model_copy(deep=True)
    config.nmap.nmap_top_ports = None
    config.nmap.nmap_scripts = False
    config.nmap.nmap_service_version = False
    command = NmapScanner().build_command(["127.0.0.1"], config)
    assert "-sC" not in command and "-sV" not in command
    assert "--top-ports" not in command and "-p" not in command and "-p-" not in command
    assert command[-6:-1] == ["--stats-every", "3s", "-v", "-oG", "/dev/stdout"]


def test_build_command_with_target_file_uses_input_list_after_exact_flags(tmp_path: Path) -> None:
    target_file = tmp_path / "nmap_targets.txt"
    command = NmapScanner().build_command(
        ["example.com", "example.org"],
        PRESET_CONFIGS["Standard"].model_copy(deep=True),
        target_file=target_file,
    )
    assert command[-2:] == ["-iL", str(target_file)]
    assert "-p-" in command and "--top-ports" not in command
    assert command[-7:-2] == ["--stats-every", "3s", "-v", "-oG", "/dev/stdout"]


def test_build_command_rejects_invalid_positional_target_lists() -> None:
    scanner = NmapScanner()
    config = PRESET_CONFIGS["Quick"].model_copy(deep=True)
    for targets in ([], ["example.com", "example.org"]):
        with pytest.raises(ValueError, match="exactly one target"):
            scanner.build_command(targets, config)
    with pytest.raises(ValueError, match="Invalid target format"):
        scanner.build_command(["-iL"], config)


async def test_stream_execute_writes_normalized_hosts_before_input_list_and_uses_real_argv(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = PRESET_CONFIGS["Quick"].model_copy(deep=True)
    config.nmap.nmap_top_ports = None
    config.nmap.port_range = "80,443"
    config.nmap.nmap_scripts = False
    config.nmap.nmap_service_version = False
    config.nmap.nmap_timing = "T2"
    captured: dict[str, Any] = {}

    async def spy(*args: str, **kwargs: Any) -> asyncio.subprocess.Process:
        argv = list(args)
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        target_file = argv[argv.index("-iL") + 1]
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
        async for line in NmapScanner().stream_execute(
            ["https://example.com:8443/admin", "127.0.0.1:9000", "192.0.2.0/24"],
            config,
            started,
            exited,
        )
    ]
    assert lines == ["example.com", "127.0.0.1", "192.0.2.0/24"]
    argv = captured["argv"]
    assert argv[0] == "nmap"
    assert argv[-2:] == ["-iL", argv[-1]]
    assert argv[argv.index("-oG") + 1] == "/dev/stdout"
    assert "-oX" not in argv and "-sC" not in argv and "-sV" not in argv
    assert captured["kwargs"]["start_new_session"] is True
    assert "shell" not in captured["kwargs"]
    assert captured["kwargs"]["env"]["PYTHONUNBUFFERED"] == "1"
    assert captured["exited"] == (0, "")
    assert isinstance(captured["started"][0], int)
    assert captured["started"][0] == captured["started"][1]
    assert not await asyncio.to_thread(Path(argv[-1]).exists)


def test_fixture_is_real_loopback_dual_channel_output_with_fused_prose() -> None:
    lines = _lines()
    assert any(line.startswith("# Nmap 7.991 scan initiated") for line in lines)
    assert any("-oG /dev/stdout" in line and line.endswith("127.0.0.1") for line in lines)
    assert all("example.com" not in line for line in lines)
    assert not any("-oX" in line for line in lines)
    verbose = _verbose_lines()
    grepable = _grepable_lines()
    assert len(verbose) == 2
    assert len(grepable) == 1
    assert grepable[0].count("/open/tcp/") == 2
    assert "/Host is up (" in grepable[0]
    assert "BaseHTTPServer 0.6 (Python 3.12.16)" in grepable[0]


def test_real_fixture_nonfinding_prose_returns_empty_lists() -> None:
    scanner = NmapScanner()
    step_id = str(uuid4())
    finding_lines = {*_verbose_lines(), *_grepable_lines()}
    for line in _lines():
        if line not in finding_lines:
            assert scanner.parse_line(line, step_id) == [], line


def test_real_fixture_verbose_channel_has_exact_mapping_and_raw_line() -> None:
    scanner = NmapScanner()
    step_id = str(uuid4())
    for line in _verbose_lines():
        match = _VERBOSE_RE.fullmatch(line)
        assert match is not None
        port, protocol, host = int(match.group(1)), match.group(2), match.group(3)
        findings = scanner.parse_line(line, step_id)
        assert len(findings) == 1
        finding = findings[0]
        assert isinstance(finding, FindingCreate)
        assert finding.step_id == UUID(step_id)
        assert finding.tool_name is ToolName.NMAP
        assert finding.finding_type is FindingType.PORT
        assert finding.target == host
        assert finding.port == port and finding.protocol == protocol
        assert finding.title == f"Port {port}/{protocol}"
        assert finding.severity is Severity.INFO
        assert finding.details == {"source": "nmap_verbose"}
        assert finding.raw_line == line
        assert finding.dedup_key == _expected_key(host, port, protocol)
        assert _DEDUP_KEY_RE.fullmatch(finding.dedup_key)


def test_real_fixture_grepable_channel_fans_out_and_ignores_fused_prose() -> None:
    scanner = NmapScanner()
    step_id = str(uuid4())
    line = _grepable_lines()[0]
    findings = scanner.parse_line(line, step_id)
    assert len(findings) == 2
    assert len({id(finding) for finding in findings}) == 2
    expected_ports = [int(value) for value in re.findall(r"(\d+)/open/tcp/", line)]
    assert [finding.port for finding in findings] == expected_ports
    for finding in findings:
        assert finding.target == "127.0.0.1"
        assert finding.protocol == "tcp"
        assert finding.title == f"Port {finding.port}/tcp (http)"
        assert finding.details == {
            "source": "nmap_grepable",
            "service": "http",
            "product": "BaseHTTPServer",
            "version": "0.6 (Python 3.12.16)",
        }
        assert "Host is up" not in finding.details["version"]
        assert finding.raw_line == line
        assert finding.dedup_key == _expected_key("127.0.0.1", finding.port, "tcp")


def test_real_fixture_cross_channel_dedup_identity_matches_per_port() -> None:
    scanner = NmapScanner()
    step_id = str(uuid4())
    verbose = {
        (finding.target, finding.port, finding.protocol): finding
        for line in _verbose_lines()
        for finding in scanner.parse_line(line, step_id)
    }
    grepable = {
        (finding.target, finding.port, finding.protocol): finding
        for finding in scanner.parse_line(_grepable_lines()[0], step_id)
    }
    assert set(verbose) == set(grepable)
    assert len(verbose) == 2
    for identity, verbose_finding in verbose.items():
        grepable_finding = grepable[identity]
        assert verbose_finding.dedup_key == grepable_finding.dedup_key
        assert verbose_finding.details["source"] == "nmap_verbose"
        assert grepable_finding.details["source"] == "nmap_grepable"
        assert verbose_finding.raw_line != grepable_finding.raw_line


def test_grepable_empty_service_uses_bare_title_and_omits_empty_metadata() -> None:
    line = _grep_line("80/open/tcp/////, 443/open/tcp//https///")
    findings = NmapScanner().parse_line(line, str(uuid4()))
    assert [finding.title for finding in findings] == [
        "Port 80/tcp",
        "Port 443/tcp (https)",
    ]
    assert findings[0].details == {"source": "nmap_grepable"}
    assert findings[1].details == {"source": "nmap_grepable", "service": "https"}
    assert all(finding.raw_line == line for finding in findings)


def test_grepable_product_without_numeric_version_omits_only_version() -> None:
    line = _grep_line("80/open/tcp//unknown//nginx/")
    finding = NmapScanner().parse_line(line, str(uuid4()))[0]
    assert finding.details == {
        "source": "nmap_grepable",
        "service": "unknown",
        "product": "nginx",
    }


def test_grepable_product_version_split_preserves_multiword_product() -> None:
    line = _grep_line("443/open/tcp//https//Apache httpd 2.4.41 ((Ubuntu))/")
    finding = NmapScanner().parse_line(line, str(uuid4()))[0]
    assert finding.details["product"] == "Apache httpd"
    assert finding.details["version"] == "2.4.41 ((Ubuntu))"


def test_real_version_only_chorus_metadata_is_not_misclassified_as_product() -> None:
    line = (
        "Host: 127.0.0.1 ()\tPorts: "
        "39055/open/tcp//http//2 (Chorus Web UI for XBMC|Kodi)/"
        "Host is up (0.0000050s latency)."
    )
    findings = NmapScanner().parse_line(line, str(uuid4()))
    assert len(findings) == 1
    finding = findings[0]
    assert finding.title == "Port 39055/tcp (http)"
    assert finding.details == {
        "source": "nmap_grepable",
        "service": "http",
        "version": "2 (Chorus Web UI for XBMC|Kodi)",
    }
    assert "product" not in finding.details
    assert finding.raw_line == line
    assert "Host is up" not in finding.details["version"]


def test_fused_prose_is_ignored_but_comma_separated_ports_still_fan_out() -> None:
    line = _grep_line(
        "80/open/tcp//http//Apache httpd 2.4.41/, "
        "443/open/tcp//https//OpenSSL 3.0.0/Host is up (0.001s latency)."
    )
    findings = NmapScanner().parse_line(line, str(uuid4()))
    assert len(findings) == 2
    assert findings[0].details["product"] == "Apache httpd"
    assert findings[1].details["version"] == "3.0.0"
    assert all("Host is up" not in str(finding.details) for finding in findings)


@pytest.mark.parametrize("state", ["closed", "filtered", "open|filtered"])
def test_grepable_only_open_state_emits_findings(state: str) -> None:
    line = _grep_line(f"80/{state}/tcp//http//Apache 2.4/")
    assert NmapScanner().parse_line(line, str(uuid4())) == []


@pytest.mark.parametrize(
    "entries",
    [
        "80/open/tcp//http//Apache 2.4",
        "80/open/tcp//http//Apache 2.4//",
        "80//tcp//http//Apache 2.4/",
        "80/open///http//Apache 2.4/",
        "0/open/tcp//http//Apache 2.4/",
        "65536/open/tcp//http//Apache 2.4/",
        "80/open/toolongprotocolname//http//Apache 2.4/",
    ],
)
def test_grepable_rejects_malformed_or_out_of_bounds_entries(entries: str) -> None:
    assert NmapScanner().parse_line(_grep_line(entries), str(uuid4())) == []


@pytest.mark.parametrize(
    "line",
    [
        "",
        "   ",
        "Starting Nmap 7.991",
        "Nmap scan report for localhost (127.0.0.1)",
        "Host: 127.0.0.1 (localhost)\tStatus: Up",
        "PORT      STATE SERVICE VERSION",
        "80/tcp open http Apache",
        "Discovered open port 80/sctp on 127.0.0.1",
        "Discovered open port 0/tcp on 127.0.0.1",
        "Discovered open port 65536/tcp on 127.0.0.1",
        "Host: bad;host ()\tPorts: 80/open/tcp//http//Apache 2.4/",
    ],
)
def test_nonfinding_and_malformed_prose_returns_empty(line: str) -> None:
    assert NmapScanner().parse_line(line, str(uuid4())) == []


def test_invalid_step_id_returns_empty_for_both_channels() -> None:
    scanner = NmapScanner()
    for line in [*_verbose_lines(), *_grepable_lines()]:
        assert scanner.parse_line(line, "not-a-uuid") == []


def test_dedup_identity_is_stable_across_instances_and_step_ids() -> None:
    line = _verbose_lines()[0]
    match = _VERBOSE_RE.fullmatch(line)
    assert match is not None
    keys = {
        NmapScanner().parse_line(line, str(uuid4()))[0].dedup_key,
        NmapScanner(stream_limit=4096).parse_line(line, str(uuid4()))[0].dedup_key,
    }
    assert keys == {_expected_key(match.group(3), int(match.group(1)), match.group(2))}
