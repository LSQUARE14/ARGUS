"""One real Nmap process against two controlled loopback TCP listeners."""

import asyncio
import http.server
import re
import threading
from typing import Any
from uuid import uuid4

import pytest

from app.scanners.nmap import NmapScanner
from app.schemas.scanner import PRESET_CONFIGS

_VERBOSE_RE = re.compile(r"Discovered open port (\d+)/(tcp|udp) on ([A-Za-z0-9._:-]+)")


class _LoopbackHTTPServer(http.server.ThreadingHTTPServer):
    """Bounded test server that does not print probe resets to process stderr."""

    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        return None


class _Handler(http.server.BaseHTTPRequestHandler):
    """Minimal real HTTP service for Nmap's service/version probe."""

    def do_GET(self) -> None:
        body = b"nmap live probe\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        return None


async def test_one_real_nmap_scan_emits_and_correlates_both_channels(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Prove dual-channel output and identical dedup keys without external targets."""
    servers: list[_LoopbackHTTPServer] = []
    threads: list[threading.Thread] = []
    real_create_subprocess_exec = asyncio.create_subprocess_exec
    captured: dict[str, Any] = {"spawn_calls": 0}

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
        for _ in range(2):
            server = _LoopbackHTTPServer(("127.0.0.1", 0), _Handler)
            servers.append(server)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            threads.append(thread)

        ports = [server.server_address[1] for server in servers]
        assert len(ports) == 2 and len(set(ports)) == 2
        assert all(1 <= port <= 65535 for port in ports)
        port_spec = ",".join(str(port) for port in ports)

        config = PRESET_CONFIGS["Quick"].model_copy(deep=True)
        config.nmap.nmap_scan_type = "sT"
        config.nmap.nmap_top_ports = None
        config.nmap.port_range = port_spec
        config.nmap.nmap_scripts = False
        config.nmap.nmap_service_version = True
        config.nmap.nmap_timing = "T4"

        monkeypatch.setattr(asyncio, "create_subprocess_exec", spy)
        scanner = NmapScanner()
        async with asyncio.timeout(60):
            stdout_lines = [
                line
                async for line in scanner.stream_execute(
                    [f"http://127.0.0.1:{ports[0]}/controlled-probe"],
                    config,
                    started,
                    exited,
                )
            ]

        assert captured["spawn_calls"] == 1
        assert captured["argv"] == [
            "nmap",
            "-sT",
            "-p",
            port_spec,
            "-sV",
            "-T4",
            "--stats-every",
            "3s",
            "-v",
            "-oG",
            "/dev/stdout",
            "127.0.0.1",
        ]
        assert captured["kwargs"]["start_new_session"] is True
        assert captured["kwargs"]["stdout"] is asyncio.subprocess.PIPE
        assert captured["kwargs"]["stderr"] is asyncio.subprocess.PIPE
        assert "shell" not in captured["kwargs"]
        assert captured["process"].returncode == 0
        assert captured["pgid"] == captured["process"].pid
        assert captured["exit_code"] == 0
        assert captured["stderr"] == ""

        verbose_lines = [line for line in stdout_lines if _VERBOSE_RE.fullmatch(line)]
        grepable_lines = [
            line for line in stdout_lines if "Host: 127.0.0.1" in line and "Ports:" in line
        ]
        assert len(verbose_lines) == 2
        assert len(grepable_lines) == 1
        assert grepable_lines[0].count("/open/tcp/") == 2
        assert "/Host is up (" in grepable_lines[0]
        assert "Discovered open port" not in captured["stderr"]
        assert "Ports:" not in captured["stderr"]

        step_id = str(uuid4())
        observations = [
            (line, finding)
            for line in stdout_lines
            for finding in scanner.parse_line(line, step_id)
        ]
        assert all(finding.raw_line == line for line, finding in observations)
        verbose = {
            (finding.target, finding.port, finding.protocol): finding
            for _, finding in observations
            if finding.details["source"] == "nmap_verbose"
        }
        grepable = {
            (finding.target, finding.port, finding.protocol): finding
            for _, finding in observations
            if finding.details["source"] == "nmap_grepable"
        }
        expected_identities = {("127.0.0.1", port, "tcp") for port in ports}
        assert set(verbose) == expected_identities
        assert set(grepable) == expected_identities

        for identity in expected_identities:
            verbose_finding = verbose[identity]
            grepable_finding = grepable[identity]
            assert verbose_finding.dedup_key == grepable_finding.dedup_key
            assert verbose_finding.dedup_key == scanner.compute_dedup_key(
                "nmap", "port", identity[0], f"{identity[1]}/{identity[2]}"
            )
            assert verbose_finding.title == f"Port {identity[1]}/tcp"
            assert verbose_finding.details == {"source": "nmap_verbose"}
            assert grepable_finding.title == f"Port {identity[1]}/tcp (http)"
            assert grepable_finding.details["source"] == "nmap_grepable"
            assert grepable_finding.details["service"] == "http"
            assert grepable_finding.details["product"] == "BaseHTTPServer"
            assert grepable_finding.details["version"].startswith("0.6 (Python ")
            assert "Host is up" not in grepable_finding.details["version"]
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=2.0)
