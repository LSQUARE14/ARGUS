"""Real Dirsearch loopback probe and checked-in fixture provenance comparison."""

import asyncio
import http.server
import os
import tempfile
import threading
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import urlsplit
from uuid import uuid4

import pytest

from app.config import get_settings
from app.scanners.dirsearch import DirsearchScanner
from app.schemas.finding import FindingCreate
from app.schemas.scanner import PRESET_CONFIGS

_FIXTURE = Path(__file__).parents[1] / "fixtures" / "tool_outputs" / "dirsearch.txt"


class _LoopbackHTTPServer(http.server.ThreadingHTTPServer):
    """Bounded loopback server whose worker threads cannot block shutdown."""

    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        return None


class _Handler(http.server.BaseHTTPRequestHandler):
    """Serve deterministic statuses for the same three-entry fixture wordlist."""

    observed_headers: ClassVar[list[tuple[str, str | None]]] = []

    def do_GET(self) -> None:
        type(self).observed_headers.append((self.path, self.headers.get("X-Fixture")))
        if self.path == "/known":
            body = b"known endpoint\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/redirect":
            self.send_response(301)
            self.send_header("Location", "/known")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            body = b"not found\n"
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        return None


def _normalized(findings: list[FindingCreate]) -> set[tuple[int, str, str]]:
    return {
        (finding.status_code, urlsplit(finding.url).path, finding.finding_type.value)
        for finding in findings
        if finding.status_code is not None and finding.url is not None
    }


async def test_real_loopback_dirsearch_output_proves_fixture_provenance(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Execute the installed binary and compare only stable endpoint identities."""
    settings = get_settings()
    wordlist_path: Path | None = None
    server: _LoopbackHTTPServer | None = None
    thread: threading.Thread | None = None
    real_create_subprocess_exec = asyncio.create_subprocess_exec
    captured: dict[str, Any] = {"spawn_calls": 0}
    _Handler.observed_headers = []

    async def spy(*args: str, **kwargs: Any) -> asyncio.subprocess.Process:
        captured["spawn_calls"] += 1
        captured["argv"] = list(args)
        captured["kwargs"] = kwargs
        return await real_create_subprocess_exec(*args, **kwargs)

    async def started(process: asyncio.subprocess.Process, pgid: int) -> None:
        captured["process"] = process
        captured["pgid"] = pgid

    async def exited(exit_code: int, stderr_tail: str) -> None:
        captured["exit_code"] = exit_code
        captured["stderr"] = stderr_tail

    try:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix="dirsearch-live-",
            suffix=".txt",
            dir=settings.WORDLISTS_DIR,
        )
        wordlist_path = Path(temporary_name)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write("known\nredirect\nmissing\n")

        server = _LoopbackHTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.server_address[1]
        assert 1 <= port <= 65535

        config = PRESET_CONFIGS["Quick"].model_copy(deep=True)
        config.dirsearch.threads = 2
        config.dirsearch.rate_limit = 50
        config.dirsearch.wordlist = wordlist_path.name
        config.dirsearch.headers = {"X-Fixture": "provenance"}
        scanner = DirsearchScanner()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", spy)
        async with asyncio.timeout(45):
            stdout_lines = [
                line
                async for line in scanner.stream_execute(
                    [f"http://127.0.0.1:{port}"], config, started, exited
                )
            ]

        target = f"http://127.0.0.1:{port}/"
        assert captured["spawn_calls"] == 1
        assert captured["argv"] == [
            "dirsearch",
            "-u",
            target,
            "--no-color",
            "-q",
            "-w",
            str(wordlist_path),
            "-t",
            "2",
            "--max-rate",
            "50",
            "-H",
            "X-Fixture: provenance",
        ]
        assert captured["kwargs"]["start_new_session"] is True
        assert captured["kwargs"]["stdout"] is asyncio.subprocess.PIPE
        assert captured["kwargs"]["stderr"] is asyncio.subprocess.PIPE
        assert "shell" not in captured["kwargs"]
        assert captured["process"].returncode == 0
        assert captured["pgid"] == captured["process"].pid
        assert captured["exit_code"] == 0
        assert captured["stderr"] == ""
        assert stdout_lines
        assert "200 -" not in captured["stderr"]
        assert "301 -" not in captured["stderr"]
        assert ("/known", "provenance") in _Handler.observed_headers
        assert ("/redirect", "provenance") in _Handler.observed_headers

        step_id = str(uuid4())
        live_findings = [
            finding for line in stdout_lines for finding in scanner.parse_line(line, step_id)
        ]
        assert any(
            finding.status_code == 200 and urlsplit(finding.url or "").path == "/known"
            for finding in live_findings
        )
        assert all(finding.raw_line in stdout_lines for finding in live_findings)
        assert all(finding.target == f"127.0.0.1:{port}" for finding in live_findings)

        fixture_findings = [
            finding
            for line in _FIXTURE.read_text(encoding="utf-8").splitlines()
            for finding in scanner.parse_line(line, step_id)
        ]
        live_normalized = _normalized(live_findings)
        fixture_normalized = _normalized(fixture_findings)
        assert live_normalized == fixture_normalized
        assert live_normalized == {
            (200, "/known", "endpoint"),
            (301, "/redirect", "endpoint"),
        }
    finally:
        if wordlist_path is not None:
            wordlist_path.unlink(missing_ok=True)
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=2.0)

    assert wordlist_path is not None and not wordlist_path.exists()
    assert thread is not None and not thread.is_alive()
