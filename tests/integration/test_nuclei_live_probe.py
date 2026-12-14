"""Real Nuclei loopback marker probe and checked-in JSONL provenance test."""

import asyncio
import http.server
import json
import os
import signal
import tempfile
import threading
from contextlib import suppress
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urlsplit
from uuid import uuid4

from app.config import get_settings
from app.models.enums import Severity
from app.scanners.nuclei import NucleiScanner
from app.schemas.finding import FindingCreate
from app.schemas.scanner import PRESET_CONFIGS

_FIXTURE = Path(__file__).parents[1] / "fixtures" / "tool_outputs" / "nuclei.jsonl"
_MARKER = "/opt/nuclei-templates/local/e2e-marker.yaml"


def _assert_local_marker() -> None:
    settings = get_settings()
    marker = Path(_MARKER)
    assert marker.is_file()
    assert marker.resolve().is_relative_to(settings.NUCLEI_TEMPLATES_DIR.resolve())


class _LoopbackHTTPServer(http.server.ThreadingHTTPServer):
    """Loopback server whose worker threads cannot block shutdown."""

    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        return None


class _Handler(http.server.BaseHTTPRequestHandler):
    """Return the exact body expected by the installed local marker template."""

    observed_requests: ClassVar[list[tuple[str, str | None]]] = []

    def do_GET(self) -> None:
        type(self).observed_requests.append((self.path, self.headers.get("X-Fixture")))
        body = b"e2e-marker\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        return None


def _normalized(findings: list[FindingCreate]) -> set[tuple[str, str, str]]:
    """Strip ephemeral authorities while retaining template and matched-path identity."""
    return {
        (
            str(finding.details["template_id"]),
            urlsplit(finding.url or "").path,
            finding.finding_type.value,
        )
        for finding in findings
    }


async def test_real_loopback_nuclei_marker_output_proves_fixture_provenance() -> None:
    """Run only the local marker with updates/OAST disabled and compare stable identities."""
    await asyncio.to_thread(_assert_local_marker)

    server = _LoopbackHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    temporary_home = tempfile.TemporaryDirectory(prefix="nuclei-live-")
    process: asyncio.subprocess.Process | None = None
    _Handler.observed_requests = []

    try:
        thread.start()
        port = server.server_address[1]
        assert 1 <= port <= 65535
        target = f"http://127.0.0.1:{port}"
        assert urlsplit(target).hostname == "127.0.0.1"

        config = PRESET_CONFIGS["Quick"].model_copy(deep=True)
        config.nuclei.threads = 1
        config.nuclei.rate_limit = 5
        config.nuclei.headers = {"X-Fixture": "provenance"}
        config.nuclei.severity_filters = [Severity.INFO]
        config.nuclei.nuclei_templates = [_MARKER]
        scanner = NucleiScanner()
        command = scanner.build_command([target], config)
        # Nuclei's default .nuclei-ignore excludes e2e-tagged templates. Include only
        # this same local marker explicitly; do not broaden production -t behavior.
        command.extend(["-it", _MARKER, "-duc", "-ni"])
        assert command == [
            "nuclei",
            "-u",
            target,
            "-jsonl",
            "-silent",
            "-t",
            _MARKER,
            "-rl",
            "5",
            "-c",
            "1",
            "-H",
            "X-Fixture: provenance",
            "-severity",
            "info",
            "-it",
            _MARKER,
            "-duc",
            "-ni",
        ]
        assert "-l" not in command
        assert "-ut" not in command
        assert "-ud" not in command
        assert "-turl" not in command
        assert command.count("-t") == 1
        assert command.count("-it") == 1
        assert all(
            urlsplit(argument).hostname in {None, "127.0.0.1"}
            for argument in command
            if argument.startswith(("http://", "https://"))
        )

        home = Path(temporary_home.name)
        environment = scanner.build_env()
        environment.update(
            {
                "HOME": str(home),
                "XDG_CONFIG_HOME": str(home / ".config"),
                "XDG_CACHE_HOME": str(home / ".cache"),
                "HTTP_PROXY": "http://127.0.0.1:9",
                "HTTPS_PROXY": "http://127.0.0.1:9",
                "ALL_PROXY": "http://127.0.0.1:9",
                "NO_PROXY": "127.0.0.1,localhost,::1",
                "http_proxy": "http://127.0.0.1:9",
                "https_proxy": "http://127.0.0.1:9",
                "all_proxy": "http://127.0.0.1:9",
                "no_proxy": "127.0.0.1,localhost,::1",
            }
        )
        process = await asyncio.create_subprocess_exec(
            *command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=environment,
            start_new_session=True,
        )
        async with asyncio.timeout(45):
            stdout, stderr = await process.communicate()

        assert process.returncode == 0, stderr.decode("utf-8", errors="replace")
        assert stderr == b""
        stdout_lines = stdout.decode("utf-8").splitlines()
        assert stdout_lines
        assert all(isinstance(json.loads(line), dict) for line in stdout_lines)
        assert ("/", "provenance") in _Handler.observed_requests

        step_id = str(uuid4())
        live_findings = [
            finding for line in stdout_lines for finding in scanner.parse_line(line, step_id)
        ]
        assert len(live_findings) == 1
        assert live_findings[0].details["template_id"] == "e2e-marker"
        assert live_findings[0].target == "127.0.0.1"
        assert live_findings[0].raw_line in stdout_lines
        assert live_findings[0].severity is Severity.INFO

        fixture_findings = [
            finding
            for line in _FIXTURE.read_text(encoding="utf-8").splitlines()
            for finding in scanner.parse_line(line, step_id)
        ]
        live_normalized = _normalized(live_findings)
        fixture_normalized = _normalized(fixture_findings)
        assert live_normalized == fixture_normalized
        assert live_normalized == {("e2e-marker", "/", "vulnerability")}
    finally:
        if process is not None and process.returncode is None:
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            with suppress(TimeoutError):
                await asyncio.wait_for(process.communicate(), timeout=5)
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        temporary_home.cleanup()

    assert not thread.is_alive()
    assert process is not None and process.returncode == 0
