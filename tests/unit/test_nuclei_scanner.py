"""Unit contracts for Nuclei argv containment and JSONL vulnerability parsing."""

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

from app.config import Settings
from app.models.enums import FindingType, Severity, ToolName
from app.scanners import BaseScanner, ScannerRegistry
from app.scanners.dirsearch import DirsearchScanner
from app.scanners.nmap import NmapScanner
from app.scanners.nuclei import NucleiScanner
from app.scanners.subfinder import SubfinderScanner
from app.schemas.finding import FindingCreate
from app.schemas.scanner import PRESET_CONFIGS, ToolExecutionConfig

_REAL_CREATE_SUBPROCESS_EXEC = asyncio.create_subprocess_exec
_FIXTURE = Path(__file__).parents[1] / "fixtures" / "tool_outputs" / "nuclei.jsonl"
_DEDUP_KEY_RE = re.compile(r"[0-9a-f]{64}")
_LOOPBACK_MATCH_RE = re.compile(r"http://127\.0\.0\.1:\d+/")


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
        raise AssertionError("subprocess execution is blocked in nuclei unit tests")

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", guarded_connect_ex)
    monkeypatch.setattr(socket, "create_connection", guarded_create_connection)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", blocked_subprocess)
    yield


@pytest.fixture(autouse=True)
def _confined_templates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Provide real marker and secondary templates beneath an isolated root."""
    root = tmp_path / "nuclei-templates"
    (root / "local").mkdir(parents=True)
    (root / "official").mkdir()
    (root / "local" / "e2e-marker.yaml").write_text("id: e2e-marker\n", encoding="utf-8")
    (root / "local" / "other.yaml").write_text("id: other\n", encoding="utf-8")
    (root / "official" / "sample.yml").write_text("id: sample\n", encoding="utf-8")
    monkeypatch.setattr(
        "app.scanners.base.get_settings",
        lambda: Settings(NUCLEI_TEMPLATES_DIR=root),
    )
    return root


@pytest.fixture
def config() -> ToolExecutionConfig:
    configured = PRESET_CONFIGS["Quick"].model_copy(deep=True)
    configured.nuclei.nuclei_templates = ["local/e2e-marker.yaml"]
    return configured


def _lines() -> list[str]:
    return _FIXTURE.read_text(encoding="utf-8").splitlines()


def _payload() -> dict[str, Any]:
    payload = json.loads(_lines()[0])
    assert isinstance(payload, dict)
    return payload


def _expected_key(target: str, template_id: str, matched_at: str) -> str:
    identity = f"{template_id}|{matched_at}"
    return hashlib.sha256(
        f"nuclei|vulnerability|{target}|{identity}".encode()
    ).hexdigest()


def test_external_sockets_and_unspied_subprocesses_are_blocked() -> None:
    with pytest.raises(AssertionError, match="external socket blocked"):
        socket.create_connection(("example.com", 443))
    with pytest.raises(AssertionError, match="external socket blocked"):
        socket.socket().connect(("8.8.8.8", 53))
    with pytest.raises(AssertionError, match="external socket blocked"):
        socket.socket().connect_ex(("1.1.1.1", 53))
    with pytest.raises(AssertionError, match="subprocess execution is blocked"):
        asyncio.create_subprocess_exec("nuclei", "-version")


def test_registry_preserves_prior_scanners_and_appends_nuclei() -> None:
    assert ScannerRegistry.get("subfinder") is SubfinderScanner
    assert ScannerRegistry.get("nmap") is NmapScanner
    assert ScannerRegistry.get("dirsearch") is DirsearchScanner
    assert ScannerRegistry.get("nuclei") is NucleiScanner
    assert list(ScannerRegistry._scanners) == ["subfinder", "nmap", "dirsearch", "nuclei"]
    assert issubclass(NucleiScanner, BaseScanner)
    assert NucleiScanner.tool_name == ToolName.NUCLEI.value


@pytest.mark.parametrize(
    "target",
    [
        "example.com",
        "example.com:8443",
        "127.0.0.1",
        "http://127.0.0.1:8080",
        "https://example.com/base",
        "  https://example.com/base  ",
    ],
)
def test_normalize_targets_preserves_safe_nuclei_urls_hosts_and_order(target: str) -> None:
    assert NucleiScanner().normalize_targets([target]) == [target.strip()]


@pytest.mark.parametrize(
    "target",
    [
        "",
        "   ",
        "-u",
        "--target=example.com",
        "http://example.com/path with space",
        "https://example.com/base?q=one",
        "http://example.com;id",
        "http://example.com|id",
        "http://example.com$(id)",
        "http://example.com`id`",
        "http://example.com\nid",
        "http://example.com\rid",
        "http://example.com\x00id",
        "http://user@example.com/",
    ],
)
def test_normalize_targets_rejects_flag_shell_and_control_injection(target: str) -> None:
    with pytest.raises(ValueError, match="Invalid target format for nuclei"):
        NucleiScanner().normalize_targets([target])


def test_validate_options_accepts_presets_and_inclusive_numeric_bounds(
    config: ToolExecutionConfig,
) -> None:
    scanner = NucleiScanner()
    for preset in PRESET_CONFIGS.values():
        scanner.validate_options(preset)
    config.nuclei.threads = 1
    config.nuclei.rate_limit = 1
    scanner.validate_options(config)
    config.nuclei.threads = 200
    config.nuclei.rate_limit = 10000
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
def test_validate_options_rejects_mutated_rate_and_concurrency_values(
    field: str, value: Any, config: ToolExecutionConfig
) -> None:
    setattr(config.nuclei, field, value)
    with pytest.raises(ValueError, match="Invalid nuclei"):
        NucleiScanner().validate_options(config)
    with pytest.raises(ValueError, match="Invalid nuclei"):
        NucleiScanner().build_command(["example.com"], config)


def test_build_command_single_target_has_exact_jsonl_template_rate_and_severity_flags(
    config: ToolExecutionConfig, _confined_templates: Path
) -> None:
    command = NucleiScanner().build_command([" http://127.0.0.1:8080 "], config)
    assert command == [
        "nuclei",
        "-u",
        "http://127.0.0.1:8080",
        "-jsonl",
        "-silent",
        "-t",
        str(_confined_templates / "local" / "e2e-marker.yaml"),
        "-rl",
        "50",
        "-c",
        "10",
        "-severity",
        "high,critical",
    ]
    assert "-l" not in command
    assert "-s" not in command
    assert "-json" not in command
    assert all(isinstance(argument, str) for argument in command)


def test_build_command_uses_l_file_and_inclusive_bounded_options(
    config: ToolExecutionConfig, tmp_path: Path, _confined_templates: Path
) -> None:
    config.nuclei.threads = 200
    config.nuclei.rate_limit = 10000
    config.nuclei.nuclei_templates = ["local/other.yaml", "official/sample.yml"]
    target_file = tmp_path / "targets.txt"
    command = NucleiScanner().build_command(
        ["example.com", "https://example.org/base"], config, target_file=target_file
    )
    assert command == [
        "nuclei",
        "-l",
        str(target_file),
        "-jsonl",
        "-silent",
        "-t",
        str(_confined_templates / "local" / "other.yaml"),
        "-t",
        str(_confined_templates / "official" / "sample.yml"),
        "-rl",
        "10000",
        "-c",
        "200",
        "-severity",
        "high,critical",
    ]
    assert "-u" not in command


def test_build_command_rejects_missing_or_multiple_positional_targets(
    config: ToolExecutionConfig,
) -> None:
    scanner = NucleiScanner()
    for targets in ([], ["example.com", "example.org"]):
        with pytest.raises(ValueError, match="exactly one -u target"):
            scanner.build_command(targets, config)
    with pytest.raises(ValueError, match="Invalid target format for nuclei"):
        scanner.build_command(["-u"], config)


def test_build_command_omits_template_and_severity_flags_for_empty_filters(
    config: ToolExecutionConfig,
) -> None:
    config.nuclei.nuclei_templates = []
    config.nuclei.severity_filters = []
    command = NucleiScanner().build_command(["example.com"], config)
    assert "-t" not in command
    assert "-severity" not in command
    assert command[:5] == ["nuclei", "-u", "example.com", "-jsonl", "-silent"]


@pytest.mark.parametrize(
    ("filters", "expected"),
    [
        ([Severity.INFO], "info"),
        ([Severity.LOW, Severity.MEDIUM], "low,medium"),
        ([Severity.HIGH, Severity.CRITICAL], "high,critical"),
        (list(Severity), "info,low,medium,high,critical"),
    ],
)
def test_severity_filters_forward_in_configured_order(
    filters: list[Severity], expected: str, config: ToolExecutionConfig
) -> None:
    config.nuclei.severity_filters = filters
    command = NucleiScanner().build_command(["example.com"], config)
    assert command[-2:] == ["-severity", expected]


@pytest.mark.parametrize(
    "filters",
    [["high"], [Severity.INFO, "critical"], "info,low", [None], [1]],
)
def test_validate_options_rejects_invalid_mutated_severity_filters(
    filters: Any, config: ToolExecutionConfig
) -> None:
    config.nuclei.severity_filters = filters
    with pytest.raises(ValueError, match="severity"):
        NucleiScanner().build_command(["example.com"], config)


def test_build_command_forwards_each_header_exactly_in_insertion_order(
    config: ToolExecutionConfig,
) -> None:
    config.nuclei.headers = {
        "X-Authorization": "Bearer local-token",
        "X-Empty": "",
        "Cookie": "session=loopback",
    }
    command = NucleiScanner().build_command(["https://example.com/base"], config)
    severity_index = command.index("-severity")
    assert command[severity_index - 6 : severity_index] == [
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
    config.nuclei.headers = {name: value}
    with pytest.raises(ValueError, match="CR, LF, and NUL are forbidden"):
        NucleiScanner().build_command(["http://example.com"], config)


@pytest.mark.parametrize("headers", [[], {"X-Test": 1}, {1: "value"}, "X-Test: value"])
def test_validate_options_rejects_non_string_header_mappings(
    headers: Any, config: ToolExecutionConfig
) -> None:
    config.nuclei.headers = headers
    with pytest.raises(ValueError, match="headers"):
        NucleiScanner().build_command(["example.com"], config)


@pytest.mark.parametrize("template", ["../outside.yaml", "/etc/passwd", "missing.yaml", "."])
def test_templates_reject_traversal_absolute_escape_unknown_and_directory(
    template: str, config: ToolExecutionConfig
) -> None:
    config.nuclei.nuclei_templates = [template]
    with pytest.raises(ValueError, match="Nuclei template"):
        NucleiScanner().build_command(["example.com"], config)


def test_templates_reject_symlink_escape(
    config: ToolExecutionConfig, tmp_path: Path, _confined_templates: Path
) -> None:
    outside = tmp_path / "outside.yaml"
    outside.write_text("id: outside\n", encoding="utf-8")
    link = _confined_templates / "local" / "escape.yaml"
    link.symlink_to(outside)
    config.nuclei.nuclei_templates = ["local/escape.yaml"]
    with pytest.raises(ValueError, match="confined"):
        NucleiScanner().build_command(["example.com"], config)


def test_templates_accept_absolute_path_only_when_confined(
    config: ToolExecutionConfig, _confined_templates: Path
) -> None:
    marker = _confined_templates / "local" / "e2e-marker.yaml"
    config.nuclei.nuclei_templates = [str(marker)]
    command = NucleiScanner().build_command(["example.com"], config)
    assert command[command.index("-t") + 1] == str(marker)


@pytest.mark.parametrize("templates", ["local/e2e-marker.yaml", [1], [None], {}])
def test_validate_options_rejects_invalid_template_collections(
    templates: Any, config: ToolExecutionConfig
) -> None:
    config.nuclei.nuclei_templates = templates
    with pytest.raises(ValueError, match="template"):
        NucleiScanner().build_command(["example.com"], config)


async def test_stream_execute_writes_targets_to_l_file_and_cleans_it_up(
    monkeypatch: pytest.MonkeyPatch, config: ToolExecutionConfig, _confined_templates: Path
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
        async for line in NucleiScanner().stream_execute(
            [" example.com ", "https://example.org/base", "http://127.0.0.1:9000"],
            config,
            started,
            exited,
        )
    ]
    assert lines == ["example.com", "https://example.org/base", "http://127.0.0.1:9000"]
    argv = captured["argv"]
    assert argv == [
        "nuclei",
        "-l",
        argv[2],
        "-jsonl",
        "-silent",
        "-t",
        str(_confined_templates / "local" / "e2e-marker.yaml"),
        "-rl",
        "50",
        "-c",
        "10",
        "-severity",
        "high,critical",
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


def test_fixture_is_real_loopback_nuclei_marker_jsonl() -> None:
    lines = _lines()
    assert len(lines) == 1
    payload = _payload()
    assert payload["template-id"] == "e2e-marker"
    assert payload["template-path"] == "/opt/nuclei-templates/local/e2e-marker.yaml"
    assert payload["host"] == "127.0.0.1"
    assert _LOOPBACK_MATCH_RE.fullmatch(payload["matched-at"])
    assert payload["type"] == "http"
    assert payload["info"]["name"] == "E2E Marker"
    assert payload["info"]["severity"] == "info"
    assert "e2e-marker" in payload["response"]
    assert "X-Fixture: provenance" in payload["request"]
    assert "example.com" not in lines[0]


def test_real_fixture_parses_exact_vulnerability_mapping_and_dedup() -> None:
    scanner = NucleiScanner()
    line = _lines()[0]
    payload = _payload()
    step_id = str(uuid4())
    findings = scanner.parse_line(line, step_id)
    assert len(findings) == 1
    finding = findings[0]
    assert isinstance(finding, FindingCreate)
    assert finding.step_id == UUID(step_id)
    assert finding.tool_name is ToolName.NUCLEI
    assert finding.finding_type is FindingType.VULNERABILITY
    assert finding.finding_type.value == "vulnerability"
    assert finding.target == payload["host"]
    assert finding.title == payload["info"]["name"]
    assert finding.severity is Severity.INFO
    assert finding.url == payload["matched-at"]
    assert finding.details == {
        "template_id": "e2e-marker",
        "matched_at": payload["matched-at"],
    }
    assert finding.port is None
    assert finding.protocol is None
    assert finding.status_code is None
    assert finding.raw_line == line
    assert finding.dedup_key == _expected_key(
        payload["host"], "e2e-marker", payload["matched-at"]
    )
    assert finding.dedup_key == scanner.compute_dedup_key(
        "nuclei",
        "vulnerability",
        payload["host"],
        f"e2e-marker|{payload['matched-at']}",
    )
    assert _DEDUP_KEY_RE.fullmatch(finding.dedup_key)


@pytest.mark.parametrize("severity", list(Severity))
def test_parse_line_maps_every_supported_nuclei_severity(severity: Severity) -> None:
    payload = _payload()
    payload["info"]["severity"] = severity.value
    finding = NucleiScanner().parse_line(json.dumps(payload), str(uuid4()))[0]
    assert finding.severity is severity


def test_parse_line_uses_template_id_as_title_when_name_is_absent() -> None:
    payload = _payload()
    del payload["info"]["name"]
    finding = NucleiScanner().parse_line(json.dumps(payload), str(uuid4()))[0]
    assert finding.title == "e2e-marker"


def test_parse_line_identity_changes_with_template_and_matched_at() -> None:
    scanner = NucleiScanner()
    original = scanner.parse_line(_lines()[0], str(uuid4()))[0]
    changed_template = _payload()
    changed_template["template-id"] = "other-template"
    changed_match = _payload()
    changed_match["matched-at"] = "http://127.0.0.1:8000/other"
    other_template = scanner.parse_line(json.dumps(changed_template), str(uuid4()))[0]
    other_match = scanner.parse_line(json.dumps(changed_match), str(uuid4()))[0]
    assert len({original.dedup_key, other_template.dedup_key, other_match.dedup_key}) == 3
    assert other_template.details["template_id"] == "other-template"
    assert other_match.url == "http://127.0.0.1:8000/other"


@pytest.mark.parametrize(
    "line",
    [
        "",
        "   ",
        "not json",
        "[]",
        "null",
        '"string"',
        "{}",
        '{"template-id":"e2e-marker"}',
    ],
)
def test_nonfinding_malformed_and_nonobject_json_returns_empty(line: str) -> None:
    assert NucleiScanner().parse_line(line, str(uuid4())) == []


@pytest.mark.parametrize("field", ["template-id", "matched-at", "host", "info"])
def test_missing_required_json_fields_return_empty(field: str) -> None:
    payload = _payload()
    del payload[field]
    assert NucleiScanner().parse_line(json.dumps(payload), str(uuid4())) == []


@pytest.mark.parametrize("field", ["template-id", "matched-at", "host"])
@pytest.mark.parametrize("value", ["", "   ", 1, None, True, ["value"]])
def test_invalid_required_string_fields_return_empty(field: str, value: Any) -> None:
    payload = _payload()
    payload[field] = value
    assert NucleiScanner().parse_line(json.dumps(payload), str(uuid4())) == []


@pytest.mark.parametrize("info", [None, "info", [], 1])
def test_nonobject_info_returns_empty(info: Any) -> None:
    payload = _payload()
    payload["info"] = info
    assert NucleiScanner().parse_line(json.dumps(payload), str(uuid4())) == []


@pytest.mark.parametrize("severity", [None, "", "unknown", "WARNING", 1, True])
def test_missing_or_unsupported_severity_returns_empty(severity: Any) -> None:
    payload = _payload()
    payload["info"]["severity"] = severity
    assert NucleiScanner().parse_line(json.dumps(payload), str(uuid4())) == []


@pytest.mark.parametrize("field", ["template-id", "matched-at", "host"])
@pytest.mark.parametrize("control", ["\r", "\n", "\x00", "\x1b"])
def test_control_characters_in_identity_fields_return_empty(field: str, control: str) -> None:
    payload = _payload()
    payload[field] = f"bad{control}value"
    assert NucleiScanner().parse_line(json.dumps(payload), str(uuid4())) == []


def test_oversized_target_returns_empty_instead_of_dto_error() -> None:
    payload = _payload()
    payload["host"] = "a" * 513
    assert NucleiScanner().parse_line(json.dumps(payload), str(uuid4())) == []


def test_oversized_title_returns_empty_instead_of_dto_error() -> None:
    payload = _payload()
    payload["info"]["name"] = "a" * 513
    assert NucleiScanner().parse_line(json.dumps(payload), str(uuid4())) == []


def test_nonstring_or_control_title_returns_empty() -> None:
    for name in (1, None, True, "bad\x00title"):
        payload = _payload()
        payload["info"]["name"] = name
        assert NucleiScanner().parse_line(json.dumps(payload), str(uuid4())) == []


@pytest.mark.parametrize("step_id", ["not-a-uuid", "", None, 123])
def test_invalid_step_id_returns_empty_even_for_real_output(step_id: Any) -> None:
    assert NucleiScanner().parse_line(_lines()[0], step_id) == []


def test_dedup_identity_is_stable_across_calls_instances_and_step_ids() -> None:
    payload = _payload()
    keys = {
        NucleiScanner().parse_line(_lines()[0], str(uuid4()))[0].dedup_key,
        NucleiScanner().parse_line(_lines()[0], str(uuid4()))[0].dedup_key,
        NucleiScanner(stream_limit=4096).parse_line(_lines()[0], str(uuid4()))[0].dedup_key,
    }
    assert keys == {
        _expected_key(payload["host"], payload["template-id"], payload["matched-at"])
    }


@pytest.mark.parametrize(
    "line",
    [
        "[" * 10000 + "]" * 10000,
        '{"nested":' * 10000 + "null" + "}" * 10000,
    ],
    ids=["deep-array", "deep-object"],
)
def test_deeply_nested_json_returns_empty_instead_of_recursion_error(line: str) -> None:
    assert NucleiScanner().parse_line(line, str(uuid4())) == []


@pytest.mark.parametrize("field", ["template-id", "matched-at", "host"])
@pytest.mark.parametrize("surrogate", ["\ud800", "\udfff"])
def test_escaped_unpaired_surrogates_in_identity_fields_return_empty(
    field: str, surrogate: str
) -> None:
    payload = _payload()
    payload[field] = f"unsafe{surrogate}"
    line = json.dumps(payload)
    assert "\\ud" in line
    assert NucleiScanner().parse_line(line, str(uuid4())) == []


@pytest.mark.parametrize("surrogate", ["\ud800", "\udfff"])
def test_escaped_unpaired_surrogates_in_info_name_return_empty(surrogate: str) -> None:
    payload = _payload()
    payload["info"]["name"] = f"unsafe{surrogate}"
    line = json.dumps(payload)
    assert "\\ud" in line
    assert NucleiScanner().parse_line(line, str(uuid4())) == []


def test_escaped_paired_surrogate_emoji_remains_accepted() -> None:
    payload = _payload()
    payload["template-id"] = "e2e-marker-😀"
    payload["matched-at"] = "http://127.0.0.1:8080/😀"
    payload["info"]["name"] = "E2E Marker 😀"
    line = json.dumps(payload)
    assert "\\ud83d\\ude00" in line

    findings = NucleiScanner().parse_line(line, str(uuid4()))

    assert len(findings) == 1
    finding = findings[0]
    assert finding.title == "E2E Marker 😀"
    assert finding.url == "http://127.0.0.1:8080/😀"
    assert finding.details["template_id"] == "e2e-marker-😀"
    assert finding.dedup_key == _expected_key(
        "127.0.0.1", "e2e-marker-😀", "http://127.0.0.1:8080/😀"
    )


def test_raw_unescaped_surrogate_in_unused_field_returns_empty() -> None:
    line = _lines()[0][:-1] + ',"unused":"\ud800"}'
    with pytest.raises(UnicodeEncodeError):
        line.encode("utf-8")
    assert NucleiScanner().parse_line(line, str(uuid4())) == []


def test_raw_unicode_in_unused_field_and_raw_line_remains_accepted() -> None:
    line = _lines()[0][:-1] + ',"unused":"😀"}'
    findings = NucleiScanner().parse_line(line, str(uuid4()))
    assert len(findings) == 1
    assert findings[0].raw_line == line
    assert findings[0].raw_line.encode("utf-8").decode("utf-8") == line
