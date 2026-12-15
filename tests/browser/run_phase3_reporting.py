"""Host entry for Phase 3 isolated real reporting and project record browser checks.

Uses existing images, own containers/network/tmpfs/chart directory, real create_app/router
lifespan and stored rows. Missing handoff fails nonzero before migration/seeding/browser work.
"""

import argparse
import asyncio
import importlib
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, cast

ROOT = Path(__file__).resolve().parents[2]
LABEL = "argus.reporting.fixture"


class PreparationBlockedError(RuntimeError):
    def __init__(self, message: str, code: int = 20) -> None:
        super().__init__(message)
        self.code = code


class OwnedStack:
    def __init__(self, evidence: Path, image: str = "project-app:latest") -> None:
        self.evidence = evidence
        self.image = image
        self.identity = uuid.uuid4().hex[:12]
        self.prefix = "argus-reporting-" + self.identity
        self.network: str | None = None
        self.containers: list[str] = []
        self.chart_temp = tempfile.TemporaryDirectory(prefix=self.prefix + "-charts-")
        self.password = secrets.token_urlsafe(24)
        self.db_name = self.prefix + "-db"
        self.app_id: str | None = None
        self.closed = False
        self.audit: dict[str, Any] = {
            "prefix": self.prefix,
            "containers": self.containers,
            "chart_directory": self.chart_temp.name,
            "browser_cases_executed": 0,
        }
        self.environment = {
            "DATABASE_URL": f"postgresql+asyncpg://reporting:{self.password}@{self.db_name}:5432/recon",
            "TEST_DATABASE_URL": f"postgresql+asyncpg://reporting:{self.password}@{self.db_name}:5432/recon_test",
            "CHARTS_DIR": "/var/lib/recon/charts",
            "PYTHONDONTWRITEBYTECODE": "1",
            "MPLCONFIGDIR": "/tmp/argus-matplotlib",
        }

    def docker(
        self, *args: str, check: bool = True, timeout: float = 60
    ) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            ["docker", *args], text=True, capture_output=True, timeout=timeout, check=False
        )
        if check and result.returncode:
            message = (result.stderr or result.stdout).replace(self.password, "<fixture-password>")
            raise RuntimeError("Docker " + args[0] + " failed: " + message[-2000:])
        return result

    def setup(self) -> None:
        self.evidence.mkdir(parents=True, exist_ok=True)
        resolved = self.docker("image", "inspect", "--format", "{{.Id}}", self.image).stdout.strip()
        if not resolved.startswith("sha256:") or (
            self.image.startswith("sha256:") and resolved != self.image
        ):
            raise RuntimeError("Could not verify the requested runtime image ID")
        self.image = resolved
        self.audit["image_id"] = resolved
        self.docker("image", "inspect", "postgres:16-alpine")
        self.network = self.docker(
            "network", "create", "--label", LABEL + "=" + self.identity, self.prefix
        ).stdout.strip()
        self.audit["network"] = self.network
        self.create(
            "db",
            "postgres:16-alpine",
            [
                "--tmpfs",
                "/var/lib/postgresql/data",
                "--env",
                "POSTGRES_USER=reporting",
                "--env",
                "POSTGRES_PASSWORD=" + self.password,
                "--env",
                "POSTGRES_DB=recon_test",
            ],
            [],
            app_mounts=False,
        )
        self.docker("start", self.containers[-1])

    def create(
        self,
        suffix: str,
        image: str,
        extra: list[str],
        command: list[str],
        *,
        app_mounts: bool = True,
    ) -> str:
        if self.network is None:
            raise RuntimeError("Owned network has not been created")
        args = [
            "create",
            "--name",
            self.prefix + "-" + suffix,
            "--label",
            LABEL + "=" + self.identity,
            "--network",
            self.network,
        ]
        if app_mounts:
            args.extend(
                [
                    "--user",
                    f"{os.getuid()}:{os.getgid()}",
                    "--workdir",
                    "/workspace",
                    "--mount",
                    f"type=bind,source={ROOT},target=/workspace,readonly",
                    "--mount",
                    f"type=bind,source={self.chart_temp.name},target=/var/lib/recon/charts",
                ]
            )
            for name, value in self.environment.items():
                args.extend(["--env", name + "=" + value])
        result = self.docker(*args, *extra, image, *command)
        identity = result.stdout.strip()
        self.containers.append(identity)
        return identity

    def helper(
        self, action: str, *arguments: str, environment: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        old = self.environment.copy()
        try:
            if environment:
                self.environment.update(environment)
            identity = self.create(
                "helper-" + uuid.uuid4().hex[:6],
                self.image,
                [],
                [
                    "/opt/venv/bin/python",
                    "-m",
                    "tests.browser.reporting_real_app",
                    action,
                    *arguments,
                ],
            )
            return self.docker("start", "--attach", identity, check=False, timeout=90)
        finally:
            self.environment = old

    def start_app(self, command: list[str] | None = None, *, suffix: str = "app") -> str:
        identity = self.create(
            suffix,
            self.image,
            ["--publish", "127.0.0.1::8000"],
            command
            or [
                "/opt/venv/bin/python",
                "-m",
                "uvicorn",
                "tests.browser.reporting_real_app:create_reporting_app",
                "--factory",
                "--host",
                "0.0.0.0",
                "--port",
                "8000",
                "--workers",
                "1",
            ],
        )
        self.app_id = identity
        self.docker("start", identity)
        binding = json.loads(
            self.docker("inspect", "--format", "{{json .NetworkSettings.Ports}}", identity).stdout
        )
        entries = binding.get("8000/tcp") or []
        if len(entries) != 1 or entries[0]["HostIp"] != "127.0.0.1":
            state = json.loads(
                self.docker("inspect", "--format", "{{json .State}}", identity).stdout
            )
            if not state["Running"]:
                raise RuntimeError("Owned real-app process exited before HTTP readiness")
            raise RuntimeError("Fixture app must publish only one loopback port")
        self.audit["host_binding"] = entries[0]
        return "http://127.0.0.1:" + cast(str, entries[0]["HostPort"])

    def wait_ready(self, base_url: str, timeout: float = 25) -> None:
        if self.app_id is None:
            raise RuntimeError("No owned application container")
        port = int(base_url.rsplit(":", 1)[1])
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            state = json.loads(
                self.docker("inspect", "--format", "{{json .State}}", self.app_id).stdout
            )
            if not state["Running"]:
                raise RuntimeError("Owned real-app process exited before HTTP readiness")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1) as connection:
                    connection.sendall(
                        b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                    )
                    if connection.recv(4096).startswith(b"HTTP/1.1 200"):
                        return
            except OSError:
                pass
            time.sleep(0.1)  # Bounded readiness polling of the owned HTTP process.
        raise RuntimeError("Owned real-app HTTP readiness timed out")

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        failures = []
        for identity in reversed(self.containers):
            label = self.docker(
                "inspect",
                "--format",
                '{{index .Config.Labels "' + LABEL + '"}}',
                identity,
                check=False,
            )
            if label.returncode or label.stdout.strip() != self.identity:
                failures.append("Ownership verification failed for tracked container " + identity)
                continue
            logs = self.docker("logs", identity, check=False)
            (self.evidence / ("container-" + identity[:12] + ".log")).write_text(
                (logs.stdout + logs.stderr).replace(self.password, "<fixture-password>")
            )
            result = self.docker("rm", "--force", identity, check=False)
            if result.returncode:
                failures.append("Could not remove owned container " + identity)
        if self.network:
            label = self.docker(
                "network",
                "inspect",
                "--format",
                '{{index .Labels "' + LABEL + '"}}',
                self.network,
                check=False,
            )
            if label.returncode or label.stdout.strip() != self.identity:
                failures.append("Ownership verification failed for tracked network")
            elif self.docker("network", "rm", self.network, check=False).returncode:
                failures.append("Could not remove owned network")
        self.chart_temp.cleanup()
        self.audit["cleanup_errors"] = failures
        self.audit["chart_directory_removed"] = not Path(self.chart_temp.name).exists()
        self.evidence.mkdir(parents=True, exist_ok=True)
        (self.evidence / "resources.json").write_text(json.dumps(self.audit, indent=2) + "\n")
        if failures:
            raise RuntimeError("; ".join(failures))


def execute(stack: OwnedStack) -> None:
    stack.setup()
    identity = stack.helper("identity")
    if identity.returncode:
        raise RuntimeError("Disposable DB identity/URL guard failed: " + identity.stderr[-1500:])
    stack.audit["database_identity"] = json.loads(identity.stdout)
    readiness = stack.helper("inspect-contract")
    payload = (
        json.loads(readiness.stdout)
        if readiness.stdout.strip().startswith("{")
        else {"error": readiness.stderr[-2000:]}
    )
    (stack.evidence / "readiness.json").write_text(json.dumps(payload, indent=2) + "\n")
    if readiness.returncode or payload.get("missing") or payload.get("error"):
        raise PreparationBlockedError(
            "Reporting backend handoff unavailable; see readiness.json", 20
        )
    migrated = stack.helper("migrate")
    if migrated.returncode:
        raise RuntimeError("Guarded migration failed: " + migrated.stderr[-1500:])
    base_url = stack.start_app()
    stack.wait_ready(base_url)

    def fixture_action(action: str, *arguments: str) -> dict[str, Any]:
        result = stack.helper(action, *arguments)
        if result.returncode:
            error = result.stderr[-1500:].replace(stack.password, "<fixture-password>")
            raise RuntimeError(f"Guarded {action} fixture action failed: {error}")
        payload = cast(dict[str, Any], json.loads(result.stdout))
        if action == "seed":
            (stack.evidence / "fixtures.json").write_text(json.dumps(payload, indent=2) + "\n")
        return payload

    # Browser dependencies are host-only and loaded only at this explicitly invoked boundary.
    try:
        importlib.import_module("playwright.async_api")
    except ImportError as error:
        raise PreparationBlockedError(
            "Host Playwright is unavailable; install it in the separate browser environment", 21
        ) from error
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from tests.browser.reporting_cases import CASES, run_real_matrix

    (stack.evidence / "pending-cases.json").write_text(json.dumps(CASES, indent=2) + "\n")
    try:
        executed = asyncio.run(
            run_real_matrix(
                base_url,
                str(stack.evidence),
                chart_directory=stack.chart_temp.name,
                fixture_action=fixture_action,
            )
        )
    except RuntimeError as error:
        raise PreparationBlockedError(str(error), 22) from error
    stack.audit["browser_cases_executed"] = executed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="project-app:latest")
    parser.add_argument(
        "--evidence",
        type=Path,
        default=Path(tempfile.gettempdir()) / ("argus-reporting-" + uuid.uuid4().hex[:12]),
    )
    options = parser.parse_args()
    stack = OwnedStack(options.evidence, options.image)
    code = 0
    try:
        execute(stack)
    except PreparationBlockedError as error:
        code = error.code
        sys.stderr.write(str(error) + "\n")
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as error:
        code = 1
        sys.stderr.write(str(error).replace(stack.password, "<fixture-password>") + "\n")
    finally:
        try:
            stack.close()
        except (RuntimeError, OSError, subprocess.SubprocessError) as error:
            code = 1
            sys.stderr.write("Owned fixture cleanup failed: " + str(error) + "\n")
    sys.stderr.write(
        "Evidence: " + str(options.evidence) + "; independent review is still required.\n"
    )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
