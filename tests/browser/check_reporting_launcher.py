"""Standalone real-Docker preparation checks. Does not run/accept reporting browser matrix."""

import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from tests.browser.run_phase3_reporting import OwnedStack


def assert_removed(stack: "OwnedStack") -> None:
    resources = json.loads((stack.evidence / "resources.json").read_text())
    assert resources["cleanup_errors"] == []
    assert resources["chart_directory_removed"]
    assert not stack.docker(
        "ps", "--all", "--quiet", "--filter", "label=argus.reporting.fixture=" + stack.identity
    ).stdout.strip()
    assert stack.docker("network", "inspect", stack.prefix, check=False).returncode != 0


def run(evidence: Path) -> None:
    from tests.browser.run_phase3_reporting import OwnedStack, PreparationBlockedError, execute

    evidence.mkdir(parents=True, exist_ok=True)
    checks = []
    blocked = OwnedStack(evidence / "missing-backend")
    try:
        try:
            execute(blocked)
        except PreparationBlockedError as error:
            assert error.code == 20
        else:
            raise AssertionError("Pending backend must block the default real-app launcher")
    finally:
        blocked.close()
    assert_removed(blocked)
    readiness = json.loads((blocked.evidence / "readiness.json").read_text())
    assert "GET /" in readiness["missing"]
    assert "DashboardViewModel.findings_page" in readiness["missing"]
    assert blocked.audit["browser_cases_executed"] == 0
    checks.append("default launcher blocks missing backend before writes/browser; cleanup verified")

    stack = OwnedStack(evidence / "guard-seed-readiness")
    try:
        stack.setup()
        identity = stack.helper("identity")
        assert identity.returncode == 0, identity.stderr
        assert json.loads(identity.stdout) == {"database": "recon_test"}
        same = stack.helper(
            "identity", environment={"DATABASE_URL": stack.environment["TEST_DATABASE_URL"]}
        )
        assert same.returncode != 0 and "must differ" in same.stderr
        normalized = stack.helper(
            "identity",
            environment={
                "DATABASE_URL": stack.environment["TEST_DATABASE_URL"].replace(
                    "//reporting:", "//other:"
                )
            },
        )
        assert (
            normalized.returncode != 0
            and "normalized host/port/database identity" in normalized.stderr
        )
        checks.append(
            "existing guard rejects equal URLs and same normalized DB with different credentials"
        )
        stack.docker(
            "exec",
            stack.db_name,
            "psql",
            "-U",
            "reporting",
            "-d",
            "recon_test",
            "-c",
            "CREATE DATABASE alternative_test",
        )
        wrong = stack.helper(
            "identity",
            environment={
                "TEST_DATABASE_URL": stack.environment["TEST_DATABASE_URL"].replace(
                    "/recon_test", "/alternative_test"
                )
            },
        )
        assert wrong.returncode != 0 and "not the isolated 'recon_test'" in wrong.stderr
        checks.append(
            "live identity check rejects an existing alternative_test database before seed"
        )
        migrated = stack.helper("migrate")
        assert migrated.returncode == 0, migrated.stderr
        base = stack.start_app()
        stack.wait_ready(base)
        assert stack.audit["host_binding"]["HostIp"] == "127.0.0.1"
        checks.append(
            "actual create_app/lifespan starts on guarded DB and own loopback ephemeral port"
        )
        seeded = stack.helper("seed")
        assert seeded.returncode == 0, seeded.stderr
        manifest = json.loads(seeded.stdout)
        assert (manifest["projects"], manifest["tasks"], manifest["findings"]) == (3, 3, 5)
        counts = stack.docker(
            "exec",
            stack.db_name,
            "psql",
            "-U",
            "reporting",
            "-d",
            "recon_test",
            "-Atc",
            "SELECT (SELECT count(*) FROM projects),(SELECT count(*) FROM scan_tasks),"
            "(SELECT count(*) FROM task_steps),(SELECT count(*) FROM findings)",
        )
        assert counts.stdout.strip() == "3|3|12|5"
        repeated = stack.helper("seed")
        assert repeated.returncode != 0 and "nonempty fixture domain" in repeated.stderr
        checks.append("guarded ORM seed persists3projects/3tasks/12steps/5findings; repeat refused")
        try:
            dead = stack.start_app(
                ["/opt/venv/bin/python", "-c", "raise SystemExit(7)"], suffix="dead-app"
            )
            stack.wait_ready(dead)
        except RuntimeError as error:
            assert "exited before HTTP readiness" in str(error)
        else:
            raise AssertionError("Exited app must fail readiness")
        checks.append("app exit before HTTP readiness fails clearly")
    finally:
        stack.close()
    assert_removed(stack)
    checks.append(
        "success and failure paths remove only labeled owned containers/network/chart directory"
    )
    assert "playwright" not in sys.modules
    (evidence / "checks.json").write_text(json.dumps(checks, indent=2) + "\n")
    sys.stdout.write(
        f"PASS {len(checks)} launcher preparation checks; reporting matrix NOT run/accepted\n"
    )


if __name__ == "__main__":
    if not __package__:
        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    run(Path(sys.argv[1]))
