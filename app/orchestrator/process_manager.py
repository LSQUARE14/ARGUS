"""Identity-safe POSIX process registry and signal adapter for orchestrator steps.

``ProcessManager`` owns only the in-memory mapping from a step to the live
``asyncio`` process that executes it. It never changes task/step lifecycle
state, writes checkpoint data, or cancels/awaits/drains the runner-owned reader
task. ``TaskRunner`` records operator intent, drives the state machine and
performs the terminal reader drain and finding commit around the results
returned here.

Recovery semantics
------------------
A signal is sent only when the registry still holds the exact same live
``Process`` object for the step and the process group observed from the kernel
matches the registered (or caller-expected) PGID. ``resume_step`` never signals
a PGID taken from database state: when no registry entry exists, or the
registered process has exited, changed identity, or has a different PGID, the
result is ``RECOVERY_REQUIRED`` and the caller must resume from the persisted
checkpoint instead of sending a signal. Exited entries are removed
identity-safely; live entries whose observed PGID does not match are retained
but never signalled, so an unrelated recycled process group cannot be hit.

Group ownership
---------------
Registration also records the process session observed from the kernel. A
process group belongs to exactly one session, so the recorded session lets
``stop_step`` keep ownership of the launched group after its leader exits: a
surviving descendant that ignored ``SIGTERM`` and inherited the step's
stdout/stderr pipes is still killed with ``SIGKILL`` instead of leaving the
runner's final reader drain without EOF. Escalation never targets a PGID that
is no longer backed by a live member of the recorded session, and an entry
whose session is unknown (for example a stale injected entry) is never
signalled after its leader has exited.

Cancellation and bounded cleanup
--------------------------------
Once Stop has signalled an owned group, the grace/escalation teardown runs as
one operation while the step lock and registry entry are retained. Caller
cancellation -- including repeated native cancellation and an AnyIO cancel
scope that re-delivers cancellation -- is propagated only after that bounded
teardown finishes, so the natural-exit watcher cannot discard ownership that a
surviving descendant still needs. The runner-owned reader is never cancelled,
awaited for its drain or drained here, and its application finalization (for
example a post-EOF finding commit or ``unregister_process`` call) is not
process teardown.

Clean Stop describes leader exit plus teardown of the owned process group.
Pending pipe consumption or application reader finalization is owned by the
runner and never turns a proven group teardown into a Stop failure. On a clean
stop, ``transport_pending`` optionally reports whether the subprocess/pipe
transport had not completed yet so the runner can include it in its bounded
reader finalization.

Post-KILL leader exit is bounded. ``stop_step`` returns ``STOP_INCOMPLETE``
with a ``StopFailureReason`` when the leader cannot be observed exiting, an
owned group member survives, or ownership cannot be verified. It never reports
``STOPPED``/``KILLED`` while an owned live member remains. The registry entry
is retained on those ownership failures so the runner can retry Stop or
unregister explicitly; the natural-exit watcher leaves retained entries
untouched. Entries are removed once the leader exited and the owned group is
proven absent; a still-pending pipe transport or runner reader does not retain
them.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from signal import SIGCONT, SIGKILL, SIGSTOP, SIGTERM, Signals
from uuid import UUID

from app.config import get_settings

logger = logging.getLogger(__name__)

type StepId = UUID | str
type FlushCallback = Callable[[], Awaitable[None]]

_PROC_ROOT = Path("/proc")
_TERMINAL_STATES = frozenset({b"X", b"Z"})
_GROUP_POLL_SECONDS = 0.02
_KILL_SETTLE_SECONDS = 1.0
_POST_KILL_WAIT_SECONDS = 1.0


def _group_exists(pgid: int) -> bool:
    """Return whether a positive PGID still has at least one member."""
    if pgid <= 0:
        return False
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _live_group_members(pgid: int) -> list[tuple[int, int]] | None:
    """Return ``(pid, session_id)`` for each non-zombie member of ``pgid``.

    ``None`` means membership could not be observed, so callers must not treat
    the group as safely owned.
    """
    try:
        entries = list(_PROC_ROOT.iterdir())
    except OSError:
        return None

    members: list[tuple[int, int]] = []
    for entry in entries:
        name = entry.name
        if not name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_bytes()
        except OSError:
            continue
        marker = stat.rfind(b")")
        if marker < 0:
            continue
        fields = stat[marker + 2 :].split()
        if len(fields) < 4 or fields[0] in _TERMINAL_STATES:
            continue
        try:
            member_pgid = int(fields[2])
            session_id = int(fields[3])
        except ValueError:
            continue
        if member_pgid == pgid:
            members.append((int(name), session_id))
    return members


@dataclass(slots=True)
class ActiveProcess:
    """The in-memory identity of a live step process.

    ``reader_task`` is the runner-owned stdout reader. ``ProcessManager`` only
    stores it for its owner's finalization and never cancels, awaits or drains
    it.
    """

    proc: asyncio.subprocess.Process
    pid: int
    pgid: int
    reader_task: asyncio.Task[None] | None
    lock: asyncio.Lock


class ProcessOutcome(StrEnum):
    """Typed result of a process-registry operation."""

    PAUSED = "paused"
    RESUMED = "resumed"
    STOPPED = "stopped"
    KILLED = "killed"
    ALREADY_EXITED = "already_exited"
    RECOVERY_REQUIRED = "recovery_required"
    STOP_INCOMPLETE = "stop_incomplete"


class RecoveryReason(StrEnum):
    """Why an operation could not safely signal a registered process."""

    NOT_REGISTERED = "not_registered"
    PROCESS_NOT_LIVE = "process_not_live"
    REGISTRY_IDENTITY_CHANGED = "registry_identity_changed"
    EXPECTED_PGID_MISMATCH = "expected_pgid_mismatch"
    ACTUAL_PGID_MISMATCH = "actual_pgid_mismatch"


class StopFailureReason(StrEnum):
    """Why ``stop_step`` could not prove that bounded teardown finished.

    ``LEADER_EXIT_UNCONFIRMED``: ``SIGKILL`` was sent but the leader's exit was
    not observed within the post-KILL bound.
    ``OWNED_GROUP_SURVIVED``: live members of the registered PGID remained
    after escalation and the group settle bound.
    ``OWNED_GROUP_UNVERIFIED``: membership of the registered PGID could not be
    proven safe to attribute to this step (for example an unobservable or
    mixed-session group); it was not signalled again.

    Pending pipe consumption, a blocked runner reader or post-EOF application
    finalization is never a Stop failure: those belong to the runner's bounded
    finalization after the manager retires a proven-gone owned group.

    ``STOP_INCOMPLETE`` is never a clean stop. The runner must not publish a
    clean ``Stopped`` state for the owned group; it should finalize its reader
    with bounded cleanup and surface the failure. ``registry_retained`` reports
    whether ownership of a possibly live owned group is still registered; a
    retained entry survives the natural-exit watcher until a later Stop or an
    explicit ``unregister_process`` retires it.
    """

    LEADER_EXIT_UNCONFIRMED = "leader_exit_unconfirmed"
    OWNED_GROUP_SURVIVED = "owned_group_survived"
    OWNED_GROUP_UNVERIFIED = "owned_group_unverified"


@dataclass(frozen=True, slots=True)
class ProcessActionResult:
    """Outcome of ``pause_step``, ``resume_step`` or ``stop_step``.

    ``recovery_required`` tells the runner to resume from the persisted
    checkpoint rather than assume the warm in-memory process is usable. No
    signal was sent in that case.

    ``failure_reason`` and ``registry_retained`` are populated for
    ``STOP_INCOMPLETE``; see ``StopFailureReason`` for the runner contract.

    ``transport_pending`` is advisory information for a clean Stop: the
    subprocess/pipe transport had not completed when the owned group was
    retired. It can simply mean buffered pipe data is awaiting consumption by
    the runner's reader. It never changes the outcome; the runner owns bounded
    reader finalization and final finding commits after the manager returns.
    """

    step_id: StepId
    outcome: ProcessOutcome
    pid: int | None = None
    pgid: int | None = None
    signal: Signals | None = None
    recovery_reason: RecoveryReason | None = None
    failure_reason: StopFailureReason | None = None
    registry_retained: bool = False
    transport_pending: bool = False

    @property
    def signaled(self) -> bool:
        """Return whether this operation completed a successful signal action."""
        return self.outcome in {
            ProcessOutcome.PAUSED,
            ProcessOutcome.RESUMED,
            ProcessOutcome.STOPPED,
            ProcessOutcome.KILLED,
        }

    @property
    def recovery_required(self) -> bool:
        """Return whether the caller must fall back to checkpoint recovery."""
        return self.outcome is ProcessOutcome.RECOVERY_REQUIRED

    @property
    def clean_stop(self) -> bool:
        """Return whether Stop proved the leader exited and owned group absent.

        Only ``STOPPED`` and ``KILLED`` qualify. Pending pipe consumption or
        runner reader finalization does not affect this; ``transport_pending``
        reports that advisory transport state. ``ALREADY_EXITED`` and
        ``STOP_INCOMPLETE`` never assert owned-group teardown.
        """
        return self.outcome in {ProcessOutcome.STOPPED, ProcessOutcome.KILLED}


class ProcessManager:
    """Track live step processes and send PGID signals only to owned processes.

    The manager is an in-memory acceleration/safety layer: PostgreSQL remains
    the source of truth for task and step lifecycle. Locks are retained for the
    manager's lifetime so a pause/stop in flight cannot race a concurrent
    unregister and a later re-registration of the same step.
    """

    def __init__(self, stop_grace_seconds: float | None = None) -> None:
        """Create a manager, defaulting the stop grace period to settings."""
        grace = (
            get_settings().STOP_GRACE_SECONDS
            if stop_grace_seconds is None
            else stop_grace_seconds
        )
        if grace < 0:
            raise ValueError("stop_grace_seconds must be non-negative")
        self._stop_grace_seconds = grace
        self._registry: dict[StepId, ActiveProcess] = {}
        # Session observed at registration. Kept beside the registry entry so
        # group ownership survives a leader exit without changing ActiveProcess.
        self._sessions: dict[StepId, int] = {}
        # Stop failures that intentionally keep ownership after the bounded
        # teardown. The natural-exit watcher must not discard these entries.
        self._retained_stops: set[StepId] = set()
        # Subprocess/transport completion observed by the exit watcher. This is
        # deliberately independent of the runner-owned reader coroutine, which
        # may still be finalizing application work after pipe EOF.
        self._transport_complete: dict[StepId, asyncio.Event] = {}
        self._locks: dict[StepId, asyncio.Lock] = {}
        self._exit_watchers: set[asyncio.Task[None]] = set()

    async def register_process(
        self,
        step_id: StepId,
        proc: asyncio.subprocess.Process,
        pgid: int,
        *,
        reader_task: asyncio.Task[None] | None = None,
    ) -> ActiveProcess:
        """Register a freshly spawned, live process for ``step_id``.

        Raises ``ValueError`` if the step already has an entry, the process has
        already exited, or ``pgid`` is not a positive process-group ID. A
        per-step exit watcher removes the entry when the process exits
        naturally.
        """
        if pgid <= 0:
            raise ValueError("pgid must be a positive process-group ID")

        lock = self._lock_for(step_id)
        async with lock:
            if step_id in self._registry:
                raise ValueError(f"step {step_id!r} already has a registered process")
            self._retained_stops.discard(step_id)
            if proc.returncode is not None:
                raise ValueError(f"process for step {step_id!r} has already exited")
            try:
                session_id = os.getsid(proc.pid)
            except ProcessLookupError:
                raise ValueError(
                    f"process for step {step_id!r} has already exited"
                ) from None

            active = ActiveProcess(
                proc=proc,
                pid=proc.pid,
                pgid=pgid,
                reader_task=reader_task,
                lock=lock,
            )
            completion = asyncio.Event()
            self._transport_complete[step_id] = completion
            self._registry[step_id] = active
            self._sessions[step_id] = session_id
            self._log(
                "process.registered",
                step_id=step_id,
                pid=active.pid,
                pgid=active.pgid,
                signal_name=None,
            )
            watcher = asyncio.create_task(
                self._watch_exit(step_id, proc, completion),
                name=f"process-exit-{step_id}",
            )
            self._exit_watchers.add(watcher)
            watcher.add_done_callback(self._exit_watchers.discard)
            return active

    async def unregister_process(
        self,
        step_id: StepId,
        proc: asyncio.subprocess.Process | None = None,
    ) -> bool:
        """Remove a registry entry without signalling it.

        When ``proc`` is supplied, the entry is removed only if it still holds
        that exact ``Process`` object. This lets a runner exit callback clean up
        its own process without deleting a newer registration for the same
        step. Returns whether an entry was removed. The reader task is never
        cancelled or drained.
        """
        lock = self._lock_for(step_id)
        async with lock:
            return self._remove_locked(step_id, proc, event="process.unregistered")

    def get_active_process(self, step_id: StepId) -> ActiveProcess | None:
        """Return the registered live entry for ``step_id``, if any."""
        return self._registry.get(step_id)

    def registered_step_ids(self) -> tuple[StepId, ...]:
        """Return a stable snapshot of currently registered step IDs."""
        return tuple(self._registry)

    async def pause_step(
        self,
        step_id: StepId,
        flush: FlushCallback | None = None,
    ) -> ProcessActionResult:
        """Flush runner buffers and send ``SIGSTOP`` to a live owned process.

        The step lock is held across the ownership check, the awaited runner
        flush and the post-flush identity/return-code/PGID recheck. A flush
        failure propagates without sending a signal. If the process exits or
        its registry identity/PGID changes during the flush, no signal is sent
        and the natural-exit entry is removed.
        """
        lock = self._lock_for(step_id)
        async with lock:
            active = self._registry.get(step_id)
            if active is None:
                return self._recovery(step_id, RecoveryReason.NOT_REGISTERED)

            proc = active.proc
            if self._process_exited(proc):
                self._remove_locked(step_id, proc, event="process.exit")
                return self._already_exited(step_id, active)

            if flush is not None:
                await flush()

            current = self._registry.get(step_id)
            if current is None or current is not active or current.proc is not proc:
                self._log_skip(
                    step_id, active, SIGSTOP, RecoveryReason.REGISTRY_IDENTITY_CHANGED
                )
                return self._recovery(
                    step_id, RecoveryReason.REGISTRY_IDENTITY_CHANGED, active
                )
            if self._process_exited(proc):
                self._remove_locked(step_id, proc, event="process.exit")
                return self._already_exited(step_id, active)

            observed_pgid = self._observed_pgid(proc.pid)
            if observed_pgid is None:
                self._remove_locked(step_id, proc, event="process.exit")
                return self._already_exited(step_id, active)
            if observed_pgid != active.pgid:
                self._log_skip(
                    step_id, active, SIGSTOP, RecoveryReason.ACTUAL_PGID_MISMATCH
                )
                return self._recovery(
                    step_id, RecoveryReason.ACTUAL_PGID_MISMATCH, active
                )

            try:
                os.killpg(active.pgid, SIGSTOP)
            except ProcessLookupError:
                self._remove_locked(step_id, proc, event="process.exit")
                return self._already_exited(step_id, active)

            self._log_signal(step_id, active, SIGSTOP)
            return ProcessActionResult(
                step_id=step_id,
                outcome=ProcessOutcome.PAUSED,
                pid=active.pid,
                pgid=active.pgid,
                signal=SIGSTOP,
            )

    async def resume_step(
        self,
        step_id: StepId,
        expected_pgid: int,
    ) -> ProcessActionResult:
        """Send ``SIGCONT`` only to the same live process with matching PGIDs.

        A database-only step (no registry entry), an exited/stale entry, a
        caller-expected PGID that differs from the registered PGID, or a kernel
        PGID that differs from the expectation all return
        ``RECOVERY_REQUIRED`` without sending a signal.
        """
        if expected_pgid <= 0:
            return self._recovery(step_id, RecoveryReason.EXPECTED_PGID_MISMATCH)

        lock = self._lock_for(step_id)
        async with lock:
            active = self._registry.get(step_id)
            if active is None:
                return self._recovery(step_id, RecoveryReason.NOT_REGISTERED)

            proc = active.proc
            if proc.returncode is not None:
                self._remove_locked(step_id, proc, event="process.exit")
                return self._recovery(
                    step_id, RecoveryReason.PROCESS_NOT_LIVE, active
                )
            if expected_pgid != active.pgid:
                self._log_skip(
                    step_id, active, SIGCONT, RecoveryReason.EXPECTED_PGID_MISMATCH
                )
                return self._recovery(
                    step_id, RecoveryReason.EXPECTED_PGID_MISMATCH, active
                )

            observed_pgid = self._observed_pgid(proc.pid)
            if observed_pgid is None:
                self._remove_locked(step_id, proc, event="process.exit")
                return self._recovery(
                    step_id, RecoveryReason.PROCESS_NOT_LIVE, active
                )
            if observed_pgid != expected_pgid:
                self._log_skip(
                    step_id, active, SIGCONT, RecoveryReason.ACTUAL_PGID_MISMATCH
                )
                return self._recovery(
                    step_id, RecoveryReason.ACTUAL_PGID_MISMATCH, active
                )

            try:
                os.killpg(active.pgid, SIGCONT)
            except ProcessLookupError:
                self._remove_locked(step_id, proc, event="process.exit")
                return self._recovery(
                    step_id, RecoveryReason.PROCESS_NOT_LIVE, active
                )

            self._log_signal(step_id, active, SIGCONT)
            return ProcessActionResult(
                step_id=step_id,
                outcome=ProcessOutcome.RESUMED,
                pid=active.pid,
                pgid=active.pgid,
                signal=SIGCONT,
            )

    async def stop_step(self, step_id: StepId) -> ProcessActionResult:
        """Terminate the owned process group with bounded, cancellation-safe teardown.

        ``SIGTERM`` is sent to the registered process group. The grace wait,
        survival escalation, post-KILL bound, owned-group settle and registry
        update then run as one task while the step lock is held. If this
        coroutine is cancelled -- once or repeatedly, including by an AnyIO
        cancel scope -- the manager waits for that bounded teardown before
        propagating ``CancelledError``; the natural-exit watcher cannot remove
        the entry while ownership is still needed.

        A leader that exits early does not end ownership: members of the
        recorded session in the registered PGID keep the entry alive until the
        remaining grace expires and ``SIGKILL`` escalation settles. A process
        group is never signalled when its live membership cannot be attributed
        to the recorded session. The runner-owned reader is never cancelled,
        awaited for drain or drained; pending pipe consumption and post-EOF
        application finalization do not delay or fail Stop, and
        ``transport_pending`` optionally reports whether the pipe transport had
        not completed when the owned group was retired.

        ``STOP_INCOMPLETE`` (see ``StopFailureReason``) is returned instead of a
        clean outcome whenever owned live members survive, leader exit is not
        observed within the post-KILL bound, or ownership is unverifiable. The
        entry is retained whenever a possibly live owned group remains
        registered, so the runner can retry or unregister explicitly.
        """
        lock = self._lock_for(step_id)
        async with lock:
            active = self._registry.get(step_id)
            if active is None:
                return self._recovery(step_id, RecoveryReason.NOT_REGISTERED)

            proc = active.proc
            session_id = self._sessions.get(step_id)
            sent_term = False

            if proc.returncode is None:
                observed_pgid = self._observed_pgid(proc.pid)
                if observed_pgid is not None and observed_pgid != active.pgid:
                    self._log_skip(
                        step_id, active, SIGTERM, RecoveryReason.ACTUAL_PGID_MISMATCH
                    )
                    return self._recovery(
                        step_id, RecoveryReason.ACTUAL_PGID_MISMATCH, active
                    )

                if observed_pgid == active.pgid:
                    if session_id is None:
                        session_id = self._capture_session(proc)
                        if session_id is not None:
                            self._sessions[step_id] = session_id

                    try:
                        os.killpg(active.pgid, SIGTERM)
                    except ProcessLookupError:
                        self._remove_locked(
                            step_id, proc, event="process.exit"
                        )
                        return self._already_exited(step_id, active)
                    self._log_signal(step_id, active, SIGTERM)
                    sent_term = True
                # ``observed_pgid is None`` means only that the leader is no
                # longer observable, not that the owned group is gone. Fall
                # through to group teardown so surviving owned members keep
                # their registry owner.

            teardown = asyncio.create_task(
                self._finish_stop_locked(
                    step_id, active, session_id, sent_term=sent_term
                ),
                name=f"process-stop-{step_id}",
            )
            return await self._await_teardown(teardown)

    async def _finish_stop_locked(
        self,
        step_id: StepId,
        active: ActiveProcess,
        session_id: int | None,
        *,
        sent_term: bool,
    ) -> ProcessActionResult:
        """Finish Stop while the caller still holds the step lock."""
        proc = active.proc

        if not sent_term:
            members = self._owned_live_members(active, session_id)
            if members is None:
                # An unavailable, stale-session or mixed-session observation
                # cannot prove the group absent, and an unverifiable group is
                # never signalled. Retain ownership for a later retry.
                return self._incomplete_stop(
                    step_id,
                    active,
                    None,
                    StopFailureReason.OWNED_GROUP_UNVERIFIED,
                    registry_retained=True,
                )
            if not members:
                self._remove_locked(step_id, proc, event="process.exit")
                return self._already_exited(step_id, active)

            kill_sent = self._kill_owned_group_locked(
                step_id, active, session_id
            )
            if kill_sent:
                members = await self._settle_owned_group(
                    active, session_id, wait_seconds=_KILL_SETTLE_SECONDS
                )
            else:
                # A failed or unsent SIGKILL is not proof of absence: observe
                # again instead of retiring a possibly live owned group.
                members = self._owned_live_members(active, session_id)
            reason = self._group_failure_reason(members)
            if reason is not None:
                return self._incomplete_stop(
                    step_id,
                    active,
                    SIGKILL if kill_sent else None,
                    reason,
                    registry_retained=True,
                )
            transport_pending = self._transport_pending(step_id, active)
            self._remove_locked(step_id, proc, event="process.exit")
            if kill_sent:
                return self._killed(
                    step_id, active, transport_pending=transport_pending
                )
            return self._already_exited(step_id, active)

        loop = asyncio.get_running_loop()
        grace_deadline = loop.time() + self._stop_grace_seconds
        leader_exited = await self._wait_for_leader_exit(
            proc, self._stop_grace_seconds
        )
        kill_sent = False

        if not leader_exited:
            kill_sent = self._escalate_group_locked(
                step_id, active, session_id
            )
            leader_exited = await self._wait_for_leader_exit(
                proc, _POST_KILL_WAIT_SECONDS
            )
            if not leader_exited:
                return self._incomplete_stop(
                    step_id,
                    active,
                    SIGKILL if kill_sent else SIGTERM,
                    StopFailureReason.LEADER_EXIT_UNCONFIRMED,
                    registry_retained=True,
                )
            members = await self._settle_owned_group(
                active, session_id, wait_seconds=_KILL_SETTLE_SECONDS
            )
            reason = self._group_failure_reason(members)
            if reason is not None:
                return self._incomplete_stop(
                    step_id,
                    active,
                    SIGKILL if kill_sent else SIGTERM,
                    reason,
                    registry_retained=True,
                )
            return await self._complete_stop(step_id, active, kill_sent=kill_sent)

        # The leader honoured SIGTERM. Give the rest of the owned group the
        # remaining grace before escalating for surviving descendants.
        members = await self._settle_owned_group(
            active,
            session_id,
            wait_seconds=max(grace_deadline - loop.time(), 0.0),
        )
        reason = self._group_failure_reason(members)
        if reason is None:
            return await self._complete_stop(step_id, active, kill_sent=False)

        kill_sent = self._kill_owned_group_locked(
            step_id, active, session_id
        )
        if kill_sent:
            members = await self._settle_owned_group(
                active, session_id, wait_seconds=_KILL_SETTLE_SECONDS
            )
        else:
            # Failure to send SIGKILL is not proof of absence: re-observe so a
            # group that vanished meanwhile can still be retired safely.
            members = self._owned_live_members(active, session_id)
        reason = self._group_failure_reason(members)
        if reason is not None:
            return self._incomplete_stop(
                step_id,
                active,
                SIGKILL if kill_sent else SIGTERM,
                reason,
                registry_retained=True,
            )
        return await self._complete_stop(step_id, active, kill_sent=kill_sent)

    async def _complete_stop(
        self,
        step_id: StepId,
        active: ActiveProcess,
        *,
        kill_sent: bool,
    ) -> ProcessActionResult:
        """Retire a proven-absent owned group and report its clean outcome.

        The leader has exited and the owned group has no live member left, so
        teardown is complete. Pending pipe consumption or application reader
        finalization belongs to the runner after this return and therefore does
        not change the outcome or retain the registry entry.
        """
        transport_pending = self._transport_pending(step_id, active)
        self._remove_locked(step_id, active.proc, event="process.stopped")
        if kill_sent:
            return self._killed(
                step_id, active, transport_pending=transport_pending
            )
        return self._stopped(step_id, active, transport_pending=transport_pending)

    def _escalate_group_locked(
        self,
        step_id: StepId,
        active: ActiveProcess,
        session_id: int | None,
    ) -> bool:
        """Escalate a just-expired grace to ``SIGKILL`` for the owned group.

        The leader is revalidated live in the registered PGID when possible;
        if it exited between the timeout and this recheck, ownership falls back
        to the recorded session so surviving descendants are still terminated.
        """
        proc = active.proc
        if proc.returncode is None:
            observed_pgid = self._observed_pgid(proc.pid)
            if observed_pgid == active.pgid:
                try:
                    os.killpg(active.pgid, SIGKILL)
                except ProcessLookupError:
                    return False
                self._log_signal(step_id, active, SIGKILL)
                return True
        return self._kill_owned_group_locked(step_id, active, session_id)

    def _kill_owned_group_locked(
        self,
        step_id: StepId,
        active: ActiveProcess,
        session_id: int | None,
    ) -> bool:
        """``SIGKILL`` the registered group only while owned members remain.

        Ownership is proven from in-memory state: the registry must still hold
        this exact entry and every live member of the PGID must belong to the
        session recorded at registration. A database-only, stale or recycled
        PGID is therefore never signalled.
        """
        if self._registry.get(step_id) is not active:
            return False
        members = self._owned_live_members(active, session_id)
        if not members:
            return False
        try:
            os.killpg(active.pgid, SIGKILL)
        except ProcessLookupError:
            return False
        self._log_signal(step_id, active, SIGKILL)
        return True

    def _owned_live_members(
        self,
        active: ActiveProcess,
        session_id: int | None,
    ) -> list[int] | None:
        """Return live PIDs in the owned group, or ``None`` if unverifiable."""
        if not _group_exists(active.pgid):
            return []
        members = _live_group_members(active.pgid)
        if members is None:
            return None
        if session_id is None:
            # No recorded session can prove a surviving member is ours. Never
            # signal such a group; only its proven absence is safe to retire.
            return [] if not members else None
        if any(session != session_id for _, session in members):
            # A member outside the recorded session means the PGID is no
            # longer provably ours; never signal it.
            return None
        return [pid for pid, _ in members]

    async def _settle_owned_group(
        self,
        active: ActiveProcess,
        session_id: int | None,
        *,
        wait_seconds: float,
    ) -> list[int] | None:
        """Wait, bounded, for the owned group to become provably absent.

        Returns ``[]`` once no live member remains, the surviving member PIDs
        when the bound expires with owned members alive, or ``None`` when safe
        membership could not be proven.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + max(wait_seconds, 0.0)
        while True:
            members = self._owned_live_members(active, session_id)
            if members == []:
                return members
            remaining = deadline - loop.time()
            if remaining <= 0:
                return members
            await asyncio.sleep(min(_GROUP_POLL_SECONDS, remaining))

    @staticmethod
    def _group_failure_reason(
        members: list[int] | None,
    ) -> StopFailureReason | None:
        """Map an owned-group observation to the failure it represents."""
        if members is None:
            return StopFailureReason.OWNED_GROUP_UNVERIFIED
        if members:
            return StopFailureReason.OWNED_GROUP_SURVIVED
        return None

    @staticmethod
    async def _wait_for_leader_exit(
        proc: asyncio.subprocess.Process, wait_seconds: float
    ) -> bool:
        """Wait, bounded, for the child watcher to report the leader's exit.

        ``Process.wait()`` also waits for pipe-transport completion in this
        Python runtime, so polling ``returncode`` is the only way to distinguish
        a reaped leader from a descendant that merely retains inherited pipes.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + max(wait_seconds, 0.0)
        while proc.returncode is None:
            remaining = deadline - loop.time()
            if remaining <= 0:
                return False
            await asyncio.sleep(min(_GROUP_POLL_SECONDS, remaining))
        return True

    def _transport_pending(self, step_id: StepId, active: ActiveProcess) -> bool:
        """Return advisory subprocess/pipe-transport pending state for a stop.

        The exit watcher sets ``_transport_complete`` once ``Process.wait()``
        returns, which in this runtime also requires the process pipes to
        disconnect. That can lag behind leader exit when the runner's reader is
        still consuming buffered pipe data or finalizing application work, so
        this is never a Stop failure. The runner owns bounded reader
        finalization and final finding commits after Stop returns.

        Returns ``False`` when there is no registered reader or no read pipes
        (nothing for the manager to report), or once the transport completed.
        """
        if active.reader_task is None:
            return False
        if active.proc.stdout is None and active.proc.stderr is None:
            return False
        completion = self._transport_complete.get(step_id)
        if completion is None:
            # Registration always installs the watcher/event pair. An injected
            # entry without one has no observable transport state.
            return False
        return not completion.is_set()

    @staticmethod
    async def _await_teardown(
        teardown: asyncio.Task[ProcessActionResult],
    ) -> ProcessActionResult:
        """Wait for teardown to finish before propagating repeated cancellation.

        ``teardown`` is a separate task, so both native ``Task.cancel()`` and an
        AnyIO cancel scope re-delivering cancellation only interrupt this wait.
        The bounded teardown itself keeps running under the caller's step lock;
        once it completes, the pending cancellation is re-raised.
        """
        try:
            return await asyncio.shield(teardown)
        except asyncio.CancelledError:
            while not teardown.done():
                try:
                    await asyncio.shield(teardown)
                except asyncio.CancelledError:
                    continue
            # Retrieve a detached failure so asyncio does not report it as
            # never retrieved; cancellation still takes precedence.
            with contextlib.suppress(BaseException):
                teardown.result()
            raise

    @staticmethod
    def _capture_session(proc: asyncio.subprocess.Process) -> int | None:
        """Return the kernel session for a live process, or ``None`` if gone."""
        try:
            return os.getsid(proc.pid)
        except ProcessLookupError:
            return None

    def _lock_for(self, step_id: StepId) -> asyncio.Lock:
        """Return the persistent per-step lock, creating it once."""
        lock = self._locks.get(step_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[step_id] = lock
        return lock

    async def _watch_exit(
        self,
        step_id: StepId,
        proc: asyncio.subprocess.Process,
        completion: asyncio.Event,
    ) -> None:
        """Remove the registry entry when its process exits naturally."""
        try:
            await proc.wait()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception(
                "process exit watcher failed",
                extra={
                    "event": "process.exit_watcher_failed",
                    "step_id": step_id,
                    "pid": getattr(proc, "pid", None),
                    "pgid": None,
                    "signal": None,
                },
            )
            return

        # ``Process.wait()`` includes pipe-transport completion in this
        # runtime. Publish that independently of the runner-owned reader for
        # the advisory ``transport_pending`` field, then take the lock to
        # retire the entry as before.
        completion.set()
        lock = self._lock_for(step_id)
        async with lock:
            if step_id in self._retained_stops:
                # Stop already returned STOP_INCOMPLETE and retained this entry
                # so surviving owned members cannot lose their owner.
                return
            self._remove_locked(step_id, proc, event="process.exit")

    def _remove_locked(
        self,
        step_id: StepId,
        proc: asyncio.subprocess.Process | None,
        *,
        event: str,
    ) -> bool:
        """Remove an entry while the caller holds the step lock."""
        active = self._registry.get(step_id)
        if active is None:
            return False
        if proc is not None and active.proc is not proc:
            return False

        del self._registry[step_id]
        self._sessions.pop(step_id, None)
        self._retained_stops.discard(step_id)
        self._transport_complete.pop(step_id, None)
        self._log(
            event,
            step_id=step_id,
            pid=active.pid,
            pgid=active.pgid,
            signal_name=None,
            returncode=active.proc.returncode,
        )
        return True

    @staticmethod
    def _process_exited(proc: asyncio.subprocess.Process) -> bool:
        """Return whether the process has exited.

        Kept as a method so type checkers do not assume ``returncode`` is still
        ``None`` after an awaited flush.
        """
        return proc.returncode is not None

    @staticmethod
    def _observed_pgid(pid: int) -> int | None:
        """Return the kernel PGID for a live PID, or ``None`` once it is gone."""
        try:
            return os.getpgid(pid)
        except ProcessLookupError:
            return None

    def _recovery(
        self,
        step_id: StepId,
        reason: RecoveryReason,
        active: ActiveProcess | None = None,
    ) -> ProcessActionResult:
        """Build a no-signal result that requests checkpoint recovery."""
        return ProcessActionResult(
            step_id=step_id,
            outcome=ProcessOutcome.RECOVERY_REQUIRED,
            pid=active.pid if active is not None else None,
            pgid=active.pgid if active is not None else None,
            recovery_reason=reason,
        )

    @staticmethod
    def _already_exited(
        step_id: StepId, active: ActiveProcess
    ) -> ProcessActionResult:
        """Build a no-signal result for a process that has already exited."""
        return ProcessActionResult(
            step_id=step_id,
            outcome=ProcessOutcome.ALREADY_EXITED,
            pid=active.pid,
            pgid=active.pgid,
        )

    @staticmethod
    def _killed(
        step_id: StepId,
        active: ActiveProcess,
        *,
        transport_pending: bool = False,
    ) -> ProcessActionResult:
        """Build a result for a group terminated by ``SIGKILL`` escalation."""
        return ProcessActionResult(
            step_id=step_id,
            outcome=ProcessOutcome.KILLED,
            pid=active.pid,
            pgid=active.pgid,
            signal=SIGKILL,
            transport_pending=transport_pending,
        )

    @staticmethod
    def _stopped(
        step_id: StepId,
        active: ActiveProcess,
        *,
        transport_pending: bool = False,
    ) -> ProcessActionResult:
        """Build a result for a group that exited from the initial ``SIGTERM``."""
        return ProcessActionResult(
            step_id=step_id,
            outcome=ProcessOutcome.STOPPED,
            pid=active.pid,
            pgid=active.pgid,
            signal=SIGTERM,
            transport_pending=transport_pending,
        )

    def _incomplete_stop(
        self,
        step_id: StepId,
        active: ActiveProcess,
        sent: Signals | None,
        reason: StopFailureReason,
        *,
        registry_retained: bool,
    ) -> ProcessActionResult:
        """Build and log a bounded-teardown failure the runner must not treat as clean."""
        if registry_retained and self._registry.get(step_id) is active:
            self._retained_stops.add(step_id)
        self._log(
            "process.stop_incomplete",
            step_id=step_id,
            pid=active.pid,
            pgid=active.pgid,
            signal_name=sent.name if sent is not None else None,
            reason=reason.value,
            registry_retained=registry_retained,
        )
        return ProcessActionResult(
            step_id=step_id,
            outcome=ProcessOutcome.STOP_INCOMPLETE,
            pid=active.pid,
            pgid=active.pgid,
            signal=sent,
            failure_reason=reason,
            registry_retained=registry_retained,
        )

    def _log_signal(
        self, step_id: StepId, active: ActiveProcess, sent: Signals
    ) -> None:
        self._log(
            "process.signal",
            step_id=step_id,
            pid=active.pid,
            pgid=active.pgid,
            signal_name=sent.name,
        )

    def _log_skip(
        self,
        step_id: StepId,
        active: ActiveProcess,
        skipped: Signals,
        reason: RecoveryReason,
    ) -> None:
        self._log(
            "process.signal_skipped",
            step_id=step_id,
            pid=active.pid,
            pgid=active.pgid,
            signal_name=skipped.name,
            reason=reason.value,
        )

    def _log(
        self,
        event: str,
        *,
        step_id: StepId,
        pid: int | None,
        pgid: int | None,
        signal_name: str | None,
        **extra: object,
    ) -> None:
        logger.info(
            "%s step_id=%s pid=%s pgid=%s signal=%s",
            event,
            step_id,
            pid,
            pgid,
            signal_name,
            extra={
                "event": event,
                "step_id": step_id,
                "pid": pid,
                "pgid": pgid,
                "signal": signal_name,
                **extra,
            },
        )
