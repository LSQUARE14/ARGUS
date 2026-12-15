"""Tests for the identity-safe POSIX process registry and signal adapter."""

from __future__ import annotations

import asyncio
import logging
import os
import signal
import sys
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import cast

import pytest

import app.orchestrator.process_manager as process_manager_module
from app.orchestrator.process_manager import (
    ActiveProcess,
    ProcessManager,
    ProcessOutcome,
    RecoveryReason,
    StopFailureReason,
)

LOGGER_NAME = "app.orchestrator.process_manager"

_CHILD_SCRIPT = r"""
import os
import signal
import subprocess
import sys
import time

_DESCENDANT = r'''
import signal
import sys
import time

# Same process group as the leader, but refuses the graceful signal.
signal.signal(signal.SIGTERM, signal.SIG_IGN)
heartbeat = sys.argv[1]
while True:
    with open(heartbeat, "a", encoding="ascii") as handle:
        handle.write("tick\n")
    time.sleep(0.02)
'''

mode = sys.argv[1]
heartbeat = sys.argv[2]


def heartbeat_loop():
    while True:
        with open(heartbeat, "a", encoding="ascii") as handle:
            handle.write("tick\n")
        time.sleep(0.02)


if mode == "ignore-term":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
if mode == "escape-descendant":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
if mode == "delayed-exit":
    time.sleep(0.1)
    raise SystemExit(0)

if mode == "backpressure":
    # The runner gates its reader; writing far more than the pipe and asyncio
    # stream buffers hold then blocks the child on transport backpressure.
    os.write(1, b"ready\n")
    with open(heartbeat, "a", encoding="ascii") as handle:
        handle.write("started\n")
    chunk = b"x" * 65536
    for _ in range(64):
        sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
        with open(heartbeat, "a", encoding="ascii") as handle:
            handle.write("chunk\n")

if mode in {"group-leader-inherit", "group-leader-detached", "escape-descendant"}:
    descendant_heartbeat = sys.argv[3]
    pidfile = sys.argv[4]
    inherited = (
        subprocess.DEVNULL if mode == "group-leader-detached" else None
    )
    child = subprocess.Popen(
        [sys.executable, "-c", _DESCENDANT, descendant_heartbeat],
        stdin=subprocess.DEVNULL,
        stdout=inherited,
        stderr=inherited,
        start_new_session=(mode == "escape-descendant"),
    )
    with open(pidfile, "w", encoding="ascii") as handle:
        handle.write(str(child.pid))

heartbeat_loop()
"""


def _heartbeat_size(path: Path) -> int:
    return path.stat().st_size if path.exists() else 0


async def _wait_until(
    predicate: Callable[[], bool], *, limit: float = 2.0
) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + limit
    while loop.time() < deadline:
        if predicate():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("condition was not met before timeout")


async def _wait_for_growth(heartbeat: Path, baseline: int) -> None:
    await _wait_until(lambda: _heartbeat_size(heartbeat) > baseline)


async def _assert_heartbeat_stopped(heartbeat: Path) -> None:
    await asyncio.sleep(0.15)
    settled = _heartbeat_size(heartbeat)
    await asyncio.sleep(0.25)
    assert _heartbeat_size(heartbeat) == settled


async def _spawn(
    mode: str, heartbeat: Path
) -> asyncio.subprocess.Process:
    return await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        _CHILD_SCRIPT,
        mode,
        str(heartbeat),
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
        start_new_session=True,
    )


async def _kill_and_reap(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is None:
        with suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        try:
            await asyncio.wait_for(proc.wait(), timeout=2.0)
        except TimeoutError:
            pytest.fail("child process did not exit during cleanup")
    await asyncio.sleep(0)
    await asyncio.sleep(0)


async def _kill_group_and_reap(proc: asyncio.subprocess.Process) -> None:
    """Kill the whole group even when the leader was already reaped."""
    with suppress(ProcessLookupError):
        os.killpg(proc.pid, signal.SIGKILL)
    if proc.returncode is None:
        try:
            await asyncio.wait_for(proc.wait(), timeout=2.0)
        except TimeoutError:
            pytest.fail("child process did not exit during cleanup")
    await asyncio.sleep(0)


def _pid_state(pid: int) -> str | None:
    """Return the /proc state for ``pid``, or ``None`` when it is gone."""
    try:
        data = Path(f"/proc/{pid}/stat").read_bytes()
    except OSError:
        return None
    marker = data.rfind(b")")
    if marker < 0:
        return None
    fields = data[marker + 2 :].split()
    if not fields:
        return None
    return fields[0].decode("ascii", "replace")


async def _assert_pid_terminated(pid: int) -> None:
    # An unreaped zombie is terminated: it has closed its pipe descriptors.
    await _wait_until(lambda: _pid_state(pid) in (None, "Z"), limit=2.0)


async def _read_pidfile(path: Path) -> int:
    def read_pid() -> int | None:
        try:
            value = path.read_text(encoding="ascii").strip()
        except OSError:
            return None
        return int(value) if value.isdigit() else None

    await _wait_until(lambda: read_pid() is not None)
    pid = read_pid()
    assert pid is not None
    return pid


async def _read_to_eof(stream: asyncio.StreamReader | None) -> bytes:
    assert stream is not None
    chunks: list[bytes] = []
    while True:
        chunk = await stream.readline()
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)


async def _drain_to_eof(stream: asyncio.StreamReader | None) -> None:
    """Reader task shaped like the runner's ``Task[None]`` drain."""
    await _read_to_eof(stream)


async def _wait_for_read_backpressure(heartbeat: Path) -> None:
    """Wait until the child is blocked writing to a gated, paused transport."""
    await _wait_until(
        lambda: _heartbeat_size(heartbeat) > len("started\n"), limit=2.0
    )
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 2.0
    last = _heartbeat_size(heartbeat)
    stable_since = loop.time()
    while loop.time() < deadline:
        await asyncio.sleep(0.02)
        current = _heartbeat_size(heartbeat)
        if current != last:
            last = current
            stable_since = loop.time()
        elif loop.time() - stable_since >= 0.15:
            return
    raise AssertionError("child did not block on pipe backpressure")


async def _spawn_group_leader(
    mode: str,
    heartbeat: Path,
    descendant_heartbeat: Path,
    pidfile: Path,
) -> asyncio.subprocess.Process:
    return await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        _CHILD_SCRIPT,
        mode,
        str(heartbeat),
        str(descendant_heartbeat),
        str(pidfile),
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )


async def _spawn_pipe_child(
    mode: str, heartbeat: Path
) -> asyncio.subprocess.Process:
    """Spawn a TERM-sensitive child whose read pipes belong to the runner."""
    return await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        _CHILD_SCRIPT,
        mode,
        str(heartbeat),
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )


@asynccontextmanager
async def _managed_child(
    mode: str, heartbeat: Path
) -> AsyncIterator[asyncio.subprocess.Process]:
    proc = await _spawn(mode, heartbeat)
    try:
        yield proc
    finally:
        await _kill_and_reap(proc)


async def _register_live_child(
    manager: ProcessManager,
    step_id: str,
    proc: asyncio.subprocess.Process,
    heartbeat: Path,
    *,
    reader_task: asyncio.Task[None] | None = None,
) -> None:
    await _wait_until(lambda: _heartbeat_size(heartbeat) > 0)
    await manager.register_process(
        step_id, proc, proc.pid, reader_task=reader_task
    )


def _capture_process_logs(caplog: pytest.LogCaptureFixture) -> None:
    # Alembic's fileConfig disables pre-existing loggers during session setup;
    # restore this module's logger for caplog assertions.
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)
    logging.getLogger(LOGGER_NAME).disabled = False


def _signal_records(
    caplog: pytest.LogCaptureFixture, signal_name: str | None = None
) -> list[logging.LogRecord]:
    records = [
        record
        for record in caplog.records
        if getattr(record, "event", None) == "process.signal"
    ]
    if signal_name is not None:
        records = [
            record
            for record in records
            if _record_signal(record) == signal_name
        ]
    return records


def _skip_records(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [
        record
        for record in caplog.records
        if getattr(record, "event", None) == "process.signal_skipped"
    ]


def _record_signal(record: logging.LogRecord) -> str | None:
    value = record.__dict__.get("signal")
    return value if isinstance(value, str) else None


def _assert_log_keys(
    record: logging.LogRecord,
    *,
    event: str,
    step_id: str,
    pid: int,
    pgid: int,
    signal_name: str | None,
) -> None:
    assert getattr(record, "event", None) == event
    assert getattr(record, "step_id", None) == step_id
    assert getattr(record, "pid", None) == pid
    assert getattr(record, "pgid", None) == pgid
    assert _record_signal(record) == signal_name


def _inject_stale_entry(
    manager: ProcessManager, step_id: str, proc: asyncio.subprocess.Process
) -> None:
    # Public registration rejects exited processes; inject the exact stale
    # shape the manager must defend against when a race leaves one behind.
    manager._registry[step_id] = ActiveProcess(
        proc=proc,
        pid=proc.pid,
        pgid=proc.pid,
        reader_task=None,
        lock=asyncio.Lock(),
    )


async def test_pause_and_resume_signal_live_child(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _capture_process_logs(caplog)
    heartbeat = tmp_path / "heartbeat.txt"
    manager = ProcessManager(stop_grace_seconds=1.0)

    async with _managed_child("heartbeat", heartbeat) as proc:
        await _register_live_child(manager, "step-1", proc, heartbeat)
        active = manager.get_active_process("step-1")
        assert active is not None
        assert active.pid == proc.pid
        assert active.pgid == proc.pid

        paused = await manager.pause_step("step-1")
        assert paused.outcome is ProcessOutcome.PAUSED
        assert paused.signal is signal.SIGSTOP
        assert paused.signaled
        assert not paused.recovery_required
        await _assert_heartbeat_stopped(heartbeat)

        baseline = _heartbeat_size(heartbeat)
        resumed = await manager.resume_step("step-1", expected_pgid=proc.pid)
        assert resumed.outcome is ProcessOutcome.RESUMED
        assert resumed.signal is signal.SIGCONT
        assert resumed.signaled
        await _wait_for_growth(heartbeat, baseline)

        stopped = await manager.stop_step("step-1")
        assert stopped.outcome is ProcessOutcome.STOPPED
        assert stopped.signal is signal.SIGTERM
        assert stopped.signaled
        assert proc.returncode is not None
        assert manager.get_active_process("step-1") is None

    records = _signal_records(caplog)
    assert [_record_signal(record) for record in records] == [
        "SIGSTOP",
        "SIGCONT",
        "SIGTERM",
    ]
    for record in records:
        _assert_log_keys(
            record,
            event="process.signal",
            step_id="step-1",
            pid=proc.pid,
            pgid=proc.pid,
            signal_name=_record_signal(record),
        )


async def test_pause_awaits_flush_before_sigstop(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _capture_process_logs(caplog)
    heartbeat = tmp_path / "heartbeat.txt"
    manager = ProcessManager(stop_grace_seconds=1.0)
    flush_called = False

    async with _managed_child("heartbeat", heartbeat) as proc:
        await _register_live_child(manager, "step-flush", proc, heartbeat)

        async def flush() -> None:
            nonlocal flush_called
            flush_called = True
            before = _heartbeat_size(heartbeat)
            await asyncio.sleep(0.12)
            # A SIGSTOP before the flush would freeze the heartbeat here.
            assert _heartbeat_size(heartbeat) > before

        paused = await manager.pause_step("step-flush", flush=flush)
        assert flush_called
        assert paused.outcome is ProcessOutcome.PAUSED
        await _assert_heartbeat_stopped(heartbeat)

        resumed = await manager.resume_step("step-flush", expected_pgid=proc.pid)
        assert resumed.outcome is ProcessOutcome.RESUMED
        await manager.stop_step("step-flush")


async def test_pause_flush_failure_propagates_without_signal(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _capture_process_logs(caplog)
    heartbeat = tmp_path / "heartbeat.txt"
    manager = ProcessManager(stop_grace_seconds=1.0)

    async with _managed_child("heartbeat", heartbeat) as proc:
        await _register_live_child(manager, "step-flush-fail", proc, heartbeat)

        async def failing_flush() -> None:
            raise RuntimeError("flush failed")

        with pytest.raises(RuntimeError, match="flush failed"):
            await manager.pause_step("step-flush-fail", flush=failing_flush)

        baseline = _heartbeat_size(heartbeat)
        await asyncio.sleep(0.1)
        assert _heartbeat_size(heartbeat) > baseline
        assert not _signal_records(caplog, "SIGSTOP")
        assert manager.get_active_process("step-flush-fail") is not None

        await manager.stop_step("step-flush-fail")


async def test_pause_natural_exit_during_flush_returns_already_exited(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _capture_process_logs(caplog)
    heartbeat = tmp_path / "heartbeat.txt"
    manager = ProcessManager(stop_grace_seconds=1.0)

    async with _managed_child("delayed-exit", heartbeat) as proc:
        await manager.register_process("step-exit", proc, proc.pid)

        async def flush() -> None:
            await _wait_until(lambda: proc.returncode is not None)
            await asyncio.sleep(0.05)

        result = await manager.pause_step("step-exit", flush=flush)
        assert result.outcome is ProcessOutcome.ALREADY_EXITED
        assert result.signal is None
        assert not result.signaled
        assert not _signal_records(caplog, "SIGSTOP")
        await _wait_until(lambda: manager.registered_step_ids() == ())


async def test_resume_db_only_entry_is_recovery_without_signal(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _capture_process_logs(caplog)
    heartbeat = tmp_path / "heartbeat.txt"
    manager = ProcessManager(stop_grace_seconds=1.0)

    async with _managed_child("heartbeat", heartbeat) as proc:
        await _wait_until(lambda: _heartbeat_size(heartbeat) > 0)

        resumed = await manager.resume_step("db-only", expected_pgid=proc.pid)
        assert resumed.outcome is ProcessOutcome.RECOVERY_REQUIRED
        assert resumed.recovery_required
        assert resumed.recovery_reason is RecoveryReason.NOT_REGISTERED
        assert resumed.signal is None
        assert not resumed.signaled

        paused = await manager.pause_step("db-only")
        assert paused.outcome is ProcessOutcome.RECOVERY_REQUIRED
        assert paused.recovery_reason is RecoveryReason.NOT_REGISTERED

        stopped = await manager.stop_step("db-only")
        assert stopped.outcome is ProcessOutcome.RECOVERY_REQUIRED
        assert stopped.recovery_reason is RecoveryReason.NOT_REGISTERED

        baseline = _heartbeat_size(heartbeat)
        await asyncio.sleep(0.1)
        assert _heartbeat_size(heartbeat) > baseline
        assert not _signal_records(caplog)


async def test_resume_expected_pgid_mismatch_does_not_signal(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _capture_process_logs(caplog)
    heartbeat = tmp_path / "heartbeat.txt"
    manager = ProcessManager(stop_grace_seconds=1.0)

    async with _managed_child("heartbeat", heartbeat) as proc:
        await _register_live_child(manager, "step-pgid", proc, heartbeat)
        paused = await manager.pause_step("step-pgid")
        assert paused.outcome is ProcessOutcome.PAUSED
        await _assert_heartbeat_stopped(heartbeat)

        frozen = _heartbeat_size(heartbeat)
        mismatch = await manager.resume_step(
            "step-pgid", expected_pgid=proc.pid + 1
        )
        assert mismatch.outcome is ProcessOutcome.RECOVERY_REQUIRED
        assert mismatch.recovery_required
        assert mismatch.recovery_reason is RecoveryReason.EXPECTED_PGID_MISMATCH
        await asyncio.sleep(0.15)
        assert _heartbeat_size(heartbeat) == frozen
        assert not _signal_records(caplog, "SIGCONT")

        skips = _skip_records(caplog)
        assert len(skips) == 1
        _assert_log_keys(
            skips[0],
            event="process.signal_skipped",
            step_id="step-pgid",
            pid=proc.pid,
            pgid=proc.pid,
            signal_name="SIGCONT",
        )

        resumed = await manager.resume_step("step-pgid", expected_pgid=proc.pid)
        assert resumed.outcome is ProcessOutcome.RESUMED
        await _wait_for_growth(heartbeat, frozen)
        await manager.stop_step("step-pgid")


async def test_pause_and_resume_actual_pgid_mismatch_never_signal(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _capture_process_logs(caplog)
    heartbeat = tmp_path / "heartbeat.txt"
    manager = ProcessManager(stop_grace_seconds=1.0)

    async with _managed_child("heartbeat", heartbeat) as proc:
        await _wait_until(lambda: _heartbeat_size(heartbeat) > 0)
        wrong_pgid = proc.pid + 1
        await manager.register_process("step-wrong", proc, wrong_pgid)

        paused = await manager.pause_step("step-wrong")
        assert paused.outcome is ProcessOutcome.RECOVERY_REQUIRED
        assert paused.recovery_reason is RecoveryReason.ACTUAL_PGID_MISMATCH
        assert paused.pgid == wrong_pgid

        resumed = await manager.resume_step(
            "step-wrong", expected_pgid=wrong_pgid
        )
        assert resumed.outcome is ProcessOutcome.RECOVERY_REQUIRED
        assert resumed.recovery_reason is RecoveryReason.ACTUAL_PGID_MISMATCH

        baseline = _heartbeat_size(heartbeat)
        await asyncio.sleep(0.1)
        assert _heartbeat_size(heartbeat) > baseline
        assert not _signal_records(caplog)
        assert len(_skip_records(caplog)) == 2

        assert await manager.unregister_process("step-wrong", proc)


async def test_stale_registered_entry_recovers_without_signal(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _capture_process_logs(caplog)
    heartbeat = tmp_path / "heartbeat.txt"
    manager = ProcessManager(stop_grace_seconds=1.0)

    async with _managed_child("delayed-exit", heartbeat) as proc:
        await asyncio.wait_for(proc.wait(), timeout=2.0)
        assert proc.returncode is not None

        _inject_stale_entry(manager, "stale-resume", proc)
        resumed = await manager.resume_step("stale-resume", expected_pgid=proc.pid)
        assert resumed.outcome is ProcessOutcome.RECOVERY_REQUIRED
        assert resumed.recovery_reason is RecoveryReason.PROCESS_NOT_LIVE
        assert not resumed.signaled
        assert manager.get_active_process("stale-resume") is None

        _inject_stale_entry(manager, "stale-pause", proc)
        paused = await manager.pause_step("stale-pause")
        assert paused.outcome is ProcessOutcome.ALREADY_EXITED
        assert not paused.signaled
        assert manager.get_active_process("stale-pause") is None

        _inject_stale_entry(manager, "stale-stop", proc)
        stopped = await manager.stop_step("stale-stop")
        assert stopped.outcome is ProcessOutcome.ALREADY_EXITED
        assert not stopped.signaled
        assert manager.get_active_process("stale-stop") is None

        assert not _signal_records(caplog)


async def test_stop_sends_term_reaps_and_leaves_reader_alone(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _capture_process_logs(caplog)
    heartbeat = tmp_path / "heartbeat.txt"
    manager = ProcessManager(stop_grace_seconds=1.0)
    reader = asyncio.create_task(asyncio.sleep(10))

    try:
        async with _managed_child("heartbeat", heartbeat) as proc:
            await _register_live_child(
                manager, "step-stop", proc, heartbeat, reader_task=reader
            )
            started = asyncio.get_running_loop().time()
            stopped = await asyncio.wait_for(
                manager.stop_step("step-stop"), timeout=5.0
            )
            elapsed = asyncio.get_running_loop().time() - started

            assert stopped.outcome is ProcessOutcome.STOPPED
            assert stopped.signal is signal.SIGTERM
            assert elapsed < 1.0
            assert proc.returncode is not None
            assert manager.get_active_process("step-stop") is None
            assert not reader.done()
            assert not reader.cancelled()

        records = _signal_records(caplog)
        assert [_record_signal(record) for record in records] == [
            "SIGTERM"
        ]
        _assert_log_keys(
            records[0],
            event="process.signal",
            step_id="step-stop",
            pid=proc.pid,
            pgid=proc.pid,
            signal_name="SIGTERM",
        )
    finally:
        reader.cancel()
        await asyncio.gather(reader, return_exceptions=True)


async def _exercise_stop_with_reader_finalizing_after_eof(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    *,
    hold_finalization: bool,
) -> None:
    """Stop must not depend on the runner's post-EOF application finalization."""
    _capture_process_logs(caplog)
    heartbeat = tmp_path / f"reader-eof-{hold_finalization}-heartbeat.txt"
    manager = ProcessManager(stop_grace_seconds=1.0)
    step_id = "step-reader-eof"
    finalize_gate = asyncio.Event()
    eof_observed = asyncio.Event()
    reader_finished = asyncio.Event()
    unregister_result: bool | None = None

    proc = await _spawn_pipe_child("heartbeat", heartbeat)

    async def reader() -> None:
        nonlocal unregister_result
        try:
            await _read_to_eof(proc.stdout)
            await _read_to_eof(proc.stderr)
            eof_observed.set()
            if hold_finalization:
                await finalize_gate.wait()
            unregister_result = await manager.unregister_process(step_id, proc)
        finally:
            reader_finished.set()

    reader_task = asyncio.create_task(reader())
    try:
        await _register_live_child(
            manager, step_id, proc, heartbeat, reader_task=reader_task
        )

        stopped = await asyncio.wait_for(
            manager.stop_step(step_id), timeout=5.0
        )

        assert stopped.outcome is ProcessOutcome.STOPPED
        assert stopped.signal is signal.SIGTERM
        assert stopped.clean_stop
        assert stopped.failure_reason is None
        assert proc.returncode == -signal.SIGTERM
        assert manager.registered_step_ids() == ()
        if hold_finalization:
            # Stop returned while the reader was still finalizing application
            # work after EOF; it neither awaited nor cancelled that task.
            assert not reader_finished.is_set()

        await asyncio.wait_for(eof_observed.wait(), timeout=2.0)
        finalize_gate.set()
        await asyncio.wait_for(reader_finished.wait(), timeout=2.0)
        await asyncio.wait_for(reader_task, timeout=1.0)

        # Stop removed the entry, so the reader's own unregister is a no-op.
        assert unregister_result is False
        assert not reader_task.cancelled()
        assert manager.registered_step_ids() == ()
        assert [
            _record_signal(record) for record in _signal_records(caplog)
        ] == ["SIGTERM"]
        assert not [
            record
            for record in caplog.records
            if getattr(record, "event", None) == "process.stop_incomplete"
        ]
    finally:
        finalize_gate.set()
        if not reader_task.done():
            reader_task.cancel()
        await asyncio.gather(reader_task, return_exceptions=True)
        await _kill_group_and_reap(proc)


async def test_stop_is_clean_while_reader_awaits_unregister_after_pipe_eof(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    await _exercise_stop_with_reader_finalizing_after_eof(
        tmp_path, caplog, hold_finalization=False
    )


async def test_stop_is_clean_while_reader_finalizes_after_pipe_eof(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    await _exercise_stop_with_reader_finalizing_after_eof(
        tmp_path, caplog, hold_finalization=True
    )


async def test_stop_succeeds_under_reader_backpressure_and_reader_finalizes(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Manager success is leader/group teardown; gated reader drain is runner-owned."""
    _capture_process_logs(caplog)
    heartbeat = tmp_path / "backpressure-heartbeat.txt"
    manager = ProcessManager(stop_grace_seconds=0.1)
    step_id = "step-backpressure"
    gate = asyncio.Event()
    reader_started = asyncio.Event()
    reader_finished = asyncio.Event()
    consumed = 0
    unregister_result: bool | None = None

    proc = await _spawn_pipe_child("backpressure", heartbeat)
    reader_task: asyncio.Task[None] | None = None
    try:
        async def reader() -> None:
            nonlocal consumed, unregister_result
            try:
                reader_started.set()
                await gate.wait()
                assert proc.stdout is not None
                assert proc.stderr is not None
                stdout_data = await proc.stdout.read()
                await proc.stderr.read()
                consumed = len(stdout_data)
                unregister_result = await manager.unregister_process(
                    step_id, proc
                )
            finally:
                reader_finished.set()

        reader_task = asyncio.create_task(reader())
        await _register_live_child(
            manager, step_id, proc, heartbeat, reader_task=reader_task
        )
        await asyncio.wait_for(reader_started.wait(), timeout=2.0)
        await _wait_for_read_backpressure(heartbeat)
        assert _pid_state(proc.pid) not in (None, "Z")

        loop = asyncio.get_running_loop()
        started = loop.time()
        stopped = await asyncio.wait_for(
            manager.stop_step(step_id), timeout=3.0
        )
        elapsed = loop.time() - started

        assert stopped.outcome is ProcessOutcome.STOPPED
        assert stopped.signal is signal.SIGTERM
        assert stopped.clean_stop
        assert stopped.failure_reason is None
        assert stopped.registry_retained is False
        assert stopped.transport_pending is True
        assert elapsed < 1.0
        assert proc.returncode == -signal.SIGTERM
        assert manager.get_active_process(step_id) is None
        assert manager.registered_step_ids() == ()

        # The manager neither waited for nor cancelled the gated reader.
        assert not reader_finished.is_set()
        assert not reader_task.done()
        assert not reader_task.cancelled()
        assert unregister_result is None
        assert not [
            record
            for record in caplog.records
            if getattr(record, "event", None) == "process.stop_incomplete"
        ]

        # Runner-owned finalization after the manager returns: consume the
        # buffered output to EOF, then its unregister is a safe no-op.
        gate.set()
        await asyncio.wait_for(reader_finished.wait(), timeout=5.0)
        await asyncio.wait_for(reader_task, timeout=1.0)
        assert not reader_task.cancelled()
        assert consumed >= 65536
        assert cast(bool, unregister_result) is False
        assert manager.registered_step_ids() == ()
        await asyncio.wait_for(proc.wait(), timeout=5.0)
        await asyncio.sleep(0)
        await asyncio.sleep(0)

        records = _signal_records(caplog)
        assert [_record_signal(record) for record in records] == [
            "SIGTERM"
        ]
        _assert_log_keys(
            records[0],
            event="process.signal",
            step_id=step_id,
            pid=proc.pid,
            pgid=proc.pid,
            signal_name="SIGTERM",
        )
        assert not [
            record
            for record in caplog.records
            if getattr(record, "event", None) == "process.stop_incomplete"
        ]
        assert not [
            record
            for record in caplog.records
            if getattr(record, "event", None) == "process.exit"
        ]
    finally:
        gate.set()
        await _kill_group_and_reap(proc)
        if reader_task is not None:
            with suppress(Exception):
                await asyncio.wait_for(reader_task, timeout=5.0)


async def test_stop_escalates_to_kill_for_term_resistant_child(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _capture_process_logs(caplog)
    heartbeat = tmp_path / "heartbeat.txt"
    manager = ProcessManager(stop_grace_seconds=0.2)

    async with _managed_child("ignore-term", heartbeat) as proc:
        await _register_live_child(manager, "step-kill", proc, heartbeat)
        started = asyncio.get_running_loop().time()
        stopped = await asyncio.wait_for(
            manager.stop_step("step-kill"), timeout=5.0
        )
        elapsed = asyncio.get_running_loop().time() - started

        assert stopped.outcome is ProcessOutcome.KILLED
        assert stopped.signal is signal.SIGKILL
        assert elapsed >= 0.15
        assert proc.returncode is not None
        assert manager.registered_step_ids() == ()

    records = _signal_records(caplog)
    assert [_record_signal(record) for record in records] == [
        "SIGTERM",
        "SIGKILL",
    ]
    for record in records:
        _assert_log_keys(
            record,
            event="process.signal",
            step_id="step-kill",
            pid=proc.pid,
            pgid=proc.pid,
            signal_name=_record_signal(record),
        )


async def test_natural_exit_removes_registry_without_cancelling_reader(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _capture_process_logs(caplog)
    heartbeat = tmp_path / "heartbeat.txt"
    manager = ProcessManager(stop_grace_seconds=1.0)
    reader = asyncio.create_task(asyncio.sleep(10))

    try:
        async with _managed_child("delayed-exit", heartbeat) as proc:
            await manager.register_process(
                "step-natural", proc, proc.pid, reader_task=reader
            )
            assert manager.get_active_process("step-natural") is not None

            await asyncio.wait_for(proc.wait(), timeout=2.0)
            await _wait_until(lambda: manager.registered_step_ids() == ())
            assert not reader.done()
            assert not reader.cancelled()

        exit_records = [
            record
            for record in caplog.records
            if getattr(record, "event", None) == "process.exit"
        ]
        assert len(exit_records) == 1
        _assert_log_keys(
            exit_records[0],
            event="process.exit",
            step_id="step-natural",
            pid=proc.pid,
            pgid=proc.pid,
            signal_name=None,
        )
    finally:
        reader.cancel()
        await asyncio.gather(reader, return_exceptions=True)


async def test_unregister_is_identity_safe_and_does_not_signal(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _capture_process_logs(caplog)
    heartbeat_a = tmp_path / "heartbeat-a.txt"
    heartbeat_b = tmp_path / "heartbeat-b.txt"
    manager = ProcessManager(stop_grace_seconds=1.0)

    async with _managed_child(
        "heartbeat", heartbeat_a
    ) as proc_a, _managed_child("heartbeat", heartbeat_b) as proc_b:
        await _register_live_child(manager, "step-a", proc_a, heartbeat_a)
        await _register_live_child(manager, "step-b", proc_b, heartbeat_b)

        assert await manager.unregister_process("step-a", proc_b) is False
        assert manager.get_active_process("step-a") is not None
        assert manager.get_active_process("step-b") is not None

        baseline = _heartbeat_size(heartbeat_a)
        await asyncio.sleep(0.1)
        assert _heartbeat_size(heartbeat_a) > baseline

        assert await manager.unregister_process("step-a", proc_a) is True
        assert manager.get_active_process("step-a") is None
        assert manager.get_active_process("step-b") is not None
        assert await manager.unregister_process("step-b", proc_b) is True
        assert manager.registered_step_ids() == ()
        assert not _signal_records(caplog)


async def test_duplicate_registration_is_rejected(
    tmp_path: Path,
) -> None:
    heartbeat = tmp_path / "heartbeat.txt"
    manager = ProcessManager(stop_grace_seconds=1.0)

    async with _managed_child("heartbeat", heartbeat) as proc:
        await _register_live_child(manager, "step-dupe", proc, heartbeat)
        with pytest.raises(ValueError, match="already has a registered process"):
            await manager.register_process("step-dupe", proc, proc.pid)

        active = manager.get_active_process("step-dupe")
        assert active is not None
        assert active.proc is proc
        assert manager.registered_step_ids() == ("step-dupe",)
        await manager.stop_step("step-dupe")


async def test_step_lock_persists_across_unregister_and_reregister(
    tmp_path: Path,
) -> None:
    heartbeat = tmp_path / "heartbeat.txt"
    manager = ProcessManager(stop_grace_seconds=1.0)

    async with _managed_child("heartbeat", heartbeat) as proc:
        await _register_live_child(manager, "step-lock", proc, heartbeat)
        first = manager.get_active_process("step-lock")
        assert first is not None
        original_lock = first.lock

        assert await manager.unregister_process("step-lock", proc) is True
        second = await manager.register_process("step-lock", proc, proc.pid)
        assert second.lock is original_lock
        await manager.stop_step("step-lock")


async def _exercise_group_stop(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    mode: str,
) -> None:
    """Stop a leader/descendant pair that ignores TERM and keeps pipes open."""
    _capture_process_logs(caplog)
    heartbeat = tmp_path / f"{mode}-leader.txt"
    descendant_heartbeat = tmp_path / f"{mode}-descendant.txt"
    pidfile = tmp_path / f"{mode}-descendant.pid"
    control_heartbeat = tmp_path / f"{mode}-control.txt"
    manager = ProcessManager(stop_grace_seconds=0.3)

    proc = await _spawn_group_leader(
        mode, heartbeat, descendant_heartbeat, pidfile
    )
    stdout_task = asyncio.create_task(_drain_to_eof(proc.stdout))
    stderr_task = asyncio.create_task(_read_to_eof(proc.stderr))
    descendant_pid: int | None = None
    try:
        async with _managed_child(
            "heartbeat", control_heartbeat
        ) as control:
            descendant_pid = await _read_pidfile(pidfile)
            await _wait_for_growth(heartbeat, 0)
            await _wait_for_growth(descendant_heartbeat, 0)
            assert _pid_state(descendant_pid) not in (None, "Z")

            await manager.register_process(
                "step-group", proc, proc.pid, reader_task=stdout_task
            )
            # The live leader still holds both pipe write ends open.
            assert not stdout_task.done()
            assert not stderr_task.done()
            control_baseline = _heartbeat_size(control_heartbeat)

            loop = asyncio.get_running_loop()
            started = loop.time()
            stopped = await asyncio.wait_for(
                manager.stop_step("step-group"), timeout=5.0
            )
            elapsed = loop.time() - started

            assert stopped.outcome is ProcessOutcome.KILLED
            assert stopped.signal is signal.SIGKILL
            assert stopped.signaled
            # The leader honoured SIGTERM; only the descendant needed SIGKILL.
            assert proc.returncode == -signal.SIGTERM
            assert manager.registered_step_ids() == ()
            assert elapsed < 2.0

            await _assert_pid_terminated(descendant_pid)
            await asyncio.wait_for(stdout_task, timeout=2.0)
            await asyncio.wait_for(stderr_task, timeout=2.0)
            assert not stdout_task.cancelled()
            assert not stderr_task.cancelled()

            # The unrelated control group was never signalled.
            await _wait_for_growth(control_heartbeat, control_baseline)
            assert _pid_state(control.pid) not in (None, "Z")

        records = _signal_records(caplog)
        assert [_record_signal(record) for record in records] == [
            "SIGTERM",
            "SIGKILL",
        ]
        for record in records:
            _assert_log_keys(
                record,
                event="process.signal",
                step_id="step-group",
                pid=proc.pid,
                pgid=proc.pid,
                signal_name=_record_signal(record),
            )
        assert not _skip_records(caplog)
        # The natural-exit watcher woke when the leader died; it must not have
        # discarded the ownership Stop still needed for the descendant.
        assert not [
            record
            for record in caplog.records
            if getattr(record, "event", None) == "process.exit"
        ]
    finally:
        # The descendant shares the leader's group, so the group kill cleans
        # both processes without ever targeting a recycled bare PID.
        await _kill_group_and_reap(proc)
        for task in (stdout_task, stderr_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(
            stdout_task, stderr_task, return_exceptions=True
        )


async def test_stop_kills_surviving_group_descendant_after_leader_exit(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    await _exercise_group_stop(tmp_path, caplog, "group-leader-inherit")


async def test_stop_kills_surviving_descendant_with_detached_pipes(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    await _exercise_group_stop(tmp_path, caplog, "group-leader-detached")


async def test_stop_retry_keeps_unverified_group_until_observation_restored(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """An unverifiable group is retained and never signalled, then cleaned on retry.

    The leader exits from the first ``SIGTERM`` while a TERM-resistant child in
    the same PGID survives with the inherited pipes. Membership observation
    fails, so the first and second Stop must keep the registry entry and leave
    the child untouched. Once observation works again, a retry escalates on the
    owned group and retires it.
    """
    _capture_process_logs(caplog)
    heartbeat = tmp_path / "retry-leader.txt"
    descendant_heartbeat = tmp_path / "retry-descendant.txt"
    pidfile = tmp_path / "retry-descendant.pid"
    manager = ProcessManager(stop_grace_seconds=0.2)
    step_id = "step-unverified-retry"

    proc = await _spawn_group_leader(
        "group-leader-inherit", heartbeat, descendant_heartbeat, pidfile
    )
    stdout_task = asyncio.create_task(_drain_to_eof(proc.stdout))
    stderr_task = asyncio.create_task(_read_to_eof(proc.stderr))
    descendant_pid: int | None = None
    original_proc_root = process_manager_module._PROC_ROOT
    try:
        descendant_pid = await _read_pidfile(pidfile)
        await _wait_for_growth(heartbeat, 0)
        await _wait_for_growth(descendant_heartbeat, 0)
        await manager.register_process(
            step_id, proc, proc.pid, reader_task=stdout_task
        )

        # Only membership observation of the owned group fails. The child,
        # signal delivery and registry are real.
        process_manager_module._PROC_ROOT = tmp_path / "missing-proc-root"

        first = await asyncio.wait_for(
            manager.stop_step(step_id), timeout=5.0
        )
        assert first.outcome is ProcessOutcome.STOP_INCOMPLETE
        assert first.failure_reason is StopFailureReason.OWNED_GROUP_UNVERIFIED
        assert first.registry_retained
        assert not first.clean_stop
        assert first.signal is signal.SIGTERM
        assert proc.returncode == -signal.SIGTERM
        assert manager.get_active_process(step_id) is not None
        assert manager.registered_step_ids() == (step_id,)
        assert descendant_pid is not None
        assert _pid_state(descendant_pid) not in (None, "Z")
        assert not stdout_task.done()
        assert [_record_signal(record) for record in _signal_records(caplog)] == [
            "SIGTERM"
        ]

        second = await asyncio.wait_for(
            manager.stop_step(step_id), timeout=5.0
        )
        assert second.outcome is ProcessOutcome.STOP_INCOMPLETE
        assert second.failure_reason is StopFailureReason.OWNED_GROUP_UNVERIFIED
        assert second.registry_retained
        assert not second.clean_stop
        # No signal was sent on the retry, and a failed observation was not
        # treated as proof that the owned child was gone.
        assert second.signal is None
        assert manager.get_active_process(step_id) is not None
        assert manager.registered_step_ids() == (step_id,)
        assert _pid_state(descendant_pid) not in (None, "Z")
        assert not stdout_task.done()
        assert [_record_signal(record) for record in _signal_records(caplog)] == [
            "SIGTERM"
        ]

        baseline = _heartbeat_size(descendant_heartbeat)
        process_manager_module._PROC_ROOT = original_proc_root
        await _wait_for_growth(descendant_heartbeat, baseline)
        assert _pid_state(descendant_pid) not in (None, "Z")

        stopped = await asyncio.wait_for(
            manager.stop_step(step_id), timeout=5.0
        )
        assert stopped.outcome is ProcessOutcome.KILLED
        assert stopped.signal is signal.SIGKILL
        assert stopped.clean_stop
        assert stopped.failure_reason is None
        assert stopped.registry_retained is False
        assert manager.get_active_process(step_id) is None
        assert manager.registered_step_ids() == ()

        await _assert_pid_terminated(descendant_pid)
        await asyncio.wait_for(stdout_task, timeout=2.0)
        await asyncio.wait_for(stderr_task, timeout=2.0)
        assert not stdout_task.cancelled()
        assert not stderr_task.cancelled()
        assert [_record_signal(record) for record in _signal_records(caplog)] == [
            "SIGTERM",
            "SIGKILL",
        ]
    finally:
        process_manager_module._PROC_ROOT = original_proc_root
        await _kill_group_and_reap(proc)
        for task in (stdout_task, stderr_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)


async def _exercise_cancelled_stop(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    mode: str,
    *,
    repeated: bool,
) -> None:
    """Cancel Stop inside the grace window; the owned group must still be torn down."""
    _capture_process_logs(caplog)
    heartbeat = tmp_path / f"{mode}-{repeated}-leader.txt"
    descendant_heartbeat = tmp_path / f"{mode}-{repeated}-descendant.txt"
    pidfile = tmp_path / f"{mode}-{repeated}-descendant.pid"
    control_heartbeat = tmp_path / f"{mode}-{repeated}-control.txt"
    manager = ProcessManager(stop_grace_seconds=0.6)

    proc = await _spawn_group_leader(
        mode, heartbeat, descendant_heartbeat, pidfile
    )
    stdout_task = asyncio.create_task(_drain_to_eof(proc.stdout))
    stderr_task = asyncio.create_task(_read_to_eof(proc.stderr))
    descendant_pid: int | None = None
    stop_task: asyncio.Task[object] | None = None
    try:
        async with _managed_child("heartbeat", control_heartbeat) as control:
            descendant_pid = await _read_pidfile(pidfile)
            await _wait_for_growth(heartbeat, 0)
            await _wait_for_growth(descendant_heartbeat, 0)
            assert _pid_state(descendant_pid) not in (None, "Z")

            await manager.register_process(
                "step-cancelled", proc, proc.pid, reader_task=stdout_task
            )
            control_baseline = _heartbeat_size(control_heartbeat)

            stop_task = asyncio.create_task(
                manager.stop_step("step-cancelled")
            )
            # The leader exits from SIGTERM; Stop is then inside the remaining
            # grace while the TERM-resistant same-group descendant survives.
            await _wait_until(lambda: proc.returncode is not None)
            assert manager.get_active_process("step-cancelled") is not None
            assert _pid_state(descendant_pid) not in (None, "Z")

            stop_task.cancel()
            if repeated:
                for _ in range(100):
                    if stop_task.done():
                        break
                    await asyncio.sleep(0.01)
                    stop_task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await stop_task

            # Cancellation propagated only after the bounded teardown finished.
            assert manager.get_active_process("step-cancelled") is None
            assert manager.registered_step_ids() == ()
            assert not manager._lock_for("step-cancelled").locked()
            await _assert_pid_terminated(descendant_pid)
            assert proc.returncode == -signal.SIGTERM
            await _wait_until(
                lambda: stdout_task.done() and stderr_task.done(), limit=2.0
            )
            assert not stdout_task.cancelled()
            assert not stderr_task.cancelled()

            # The unrelated control group was never signalled.
            await _wait_for_growth(control_heartbeat, control_baseline)
            assert _pid_state(control.pid) not in (None, "Z")

        records = _signal_records(caplog)
        assert [_record_signal(record) for record in records] == [
            "SIGTERM",
            "SIGKILL",
        ]
        for record in records:
            _assert_log_keys(
                record,
                event="process.signal",
                step_id="step-cancelled",
                pid=proc.pid,
                pgid=proc.pid,
                signal_name=_record_signal(record),
            )
        assert not _skip_records(caplog)
        assert not [
            record
            for record in caplog.records
            if getattr(record, "event", None)
            in {"process.exit", "process.stop_incomplete"}
        ]
    finally:
        if stop_task is not None and not stop_task.done():
            stop_task.cancel()
        if stop_task is not None:
            await asyncio.gather(stop_task, return_exceptions=True)
        await _kill_group_and_reap(proc)
        for task in (stdout_task, stderr_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)


async def test_stop_cancelled_during_grace_finishes_inherited_teardown(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    await _exercise_cancelled_stop(
        tmp_path, caplog, "group-leader-inherit", repeated=False
    )


async def test_stop_cancelled_during_grace_finishes_detached_teardown(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    await _exercise_cancelled_stop(
        tmp_path, caplog, "group-leader-detached", repeated=False
    )


async def test_stop_repeated_cancellation_finishes_owned_teardown(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    await _exercise_cancelled_stop(
        tmp_path, caplog, "group-leader-inherit", repeated=True
    )


async def test_stop_survives_anyio_cancel_scope_and_finishes_group_teardown(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    import anyio

    _capture_process_logs(caplog)
    heartbeat = tmp_path / "anyio-leader.txt"
    descendant_heartbeat = tmp_path / "anyio-descendant.txt"
    pidfile = tmp_path / "anyio-descendant.pid"
    manager = ProcessManager(stop_grace_seconds=0.6)

    proc = await _spawn_group_leader(
        "group-leader-inherit", heartbeat, descendant_heartbeat, pidfile
    )
    stdout_task = asyncio.create_task(_drain_to_eof(proc.stdout))
    stderr_task = asyncio.create_task(_read_to_eof(proc.stderr))
    descendant_pid: int | None = None
    scope: anyio.CancelScope | None = None
    stop_task: asyncio.Task[None] | None = None
    try:
        descendant_pid = await _read_pidfile(pidfile)
        await _wait_for_growth(heartbeat, 0)
        await _wait_for_growth(descendant_heartbeat, 0)
        await manager.register_process(
            "step-anyio", proc, proc.pid, reader_task=stdout_task
        )
        scope_ready = asyncio.Event()

        async def run_stop() -> None:
            nonlocal scope
            current = anyio.CancelScope()
            scope = current
            with current:
                scope_ready.set()
                await manager.stop_step("step-anyio")

        stop_task = asyncio.create_task(run_stop())
        await scope_ready.wait()
        # A leader exit proves SIGTERM was delivered before the scope cancel,
        # so AnyIO cancellation lands inside the grace/escalation teardown.
        await _wait_until(lambda: proc.returncode is not None)
        assert scope is not None
        scope.cancel()
        await asyncio.wait_for(stop_task, timeout=5.0)

        assert manager.get_active_process("step-anyio") is None
        assert manager.registered_step_ids() == ()
        await _assert_pid_terminated(descendant_pid)
        assert proc.returncode == -signal.SIGTERM
        await _wait_until(
            lambda: stdout_task.done() and stderr_task.done(), limit=2.0
        )
        assert not stdout_task.cancelled()
        assert not stderr_task.cancelled()
    finally:
        if scope is not None:
            scope.cancel()
        if stop_task is not None and not stop_task.done():
            stop_task.cancel()
        if stop_task is not None:
            await asyncio.gather(stop_task, return_exceptions=True)
        await _kill_group_and_reap(proc)
        for task in (stdout_task, stderr_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)

    records = _signal_records(caplog)
    assert [_record_signal(record) for record in records] == [
        "SIGTERM",
        "SIGKILL",
    ]
    for record in records:
        _assert_log_keys(
            record,
            event="process.signal",
            step_id="step-anyio",
            pid=proc.pid,
            pgid=proc.pid,
            signal_name=_record_signal(record),
        )
    assert not _skip_records(caplog)


async def test_stop_clean_when_escaped_descendant_retains_pipes(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    _capture_process_logs(caplog)
    heartbeat = tmp_path / "escape-leader.txt"
    descendant_heartbeat = tmp_path / "escape-descendant.txt"
    pidfile = tmp_path / "escape-descendant.pid"
    manager = ProcessManager(stop_grace_seconds=0.3)

    proc = await _spawn_group_leader(
        "escape-descendant", heartbeat, descendant_heartbeat, pidfile
    )
    stdout_task = asyncio.create_task(_drain_to_eof(proc.stdout))
    stderr_task = asyncio.create_task(_read_to_eof(proc.stderr))
    escaped_pid: int | None = None
    try:
        escaped_pid = await _read_pidfile(pidfile)
        await _wait_for_growth(heartbeat, 0)
        await _wait_for_growth(descendant_heartbeat, 0)
        await manager.register_process(
            "step-escape", proc, proc.pid, reader_task=stdout_task
        )

        loop = asyncio.get_running_loop()
        started = loop.time()
        stopped = await asyncio.wait_for(
            manager.stop_step("step-escape"), timeout=2.0
        )
        elapsed = loop.time() - started

        # The owned group is gone. Pending pipe consumption by an escaped,
        # non-owned session is the runner's post-return concern, not a Stop
        # failure; the manager reports the advisory pending transport.
        assert stopped.outcome is ProcessOutcome.KILLED
        assert stopped.signal is signal.SIGKILL
        assert stopped.clean_stop
        assert stopped.failure_reason is None
        assert stopped.registry_retained is False
        assert stopped.transport_pending is True
        assert proc.returncode == -signal.SIGKILL
        assert elapsed < 1.5
        assert manager.get_active_process("step-escape") is None
        assert manager.registered_step_ids() == ()

        # The escaped session is unrelated and must never be signalled.
        assert escaped_pid is not None
        assert _pid_state(escaped_pid) not in (None, "Z")
        # The runner-owned reader stays untouched and blocked on the inherited
        # descriptors retained by the escaped descendant.
        assert not stdout_task.done()
        assert not stdout_task.cancelled()
        assert not stderr_task.done()
        assert not stderr_task.cancelled()

        records = _signal_records(caplog)
        assert [_record_signal(record) for record in records] == [
            "SIGTERM",
            "SIGKILL",
        ]
        for record in records:
            _assert_log_keys(
                record,
                event="process.signal",
                step_id="step-escape",
                pid=proc.pid,
                pgid=proc.pid,
                signal_name=_record_signal(record),
            )
        assert not [
            record
            for record in caplog.records
            if getattr(record, "event", None) == "process.stop_incomplete"
        ]
    finally:
        # The escaped descendant owns its own session/pgid; kill only that
        # test-captured group so its inherited descriptors reach EOF.
        if escaped_pid is not None:
            with suppress(ProcessLookupError):
                os.killpg(escaped_pid, signal.SIGKILL)
        await _kill_group_and_reap(proc)
        for task in (stdout_task, stderr_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
