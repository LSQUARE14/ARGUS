"""Bounded cleanup for a directly owned asyncio child and its reader task."""

import asyncio
import math
from asyncio.subprocess import Process
from collections.abc import Callable


async def _wait_for_exit(child: Process, grace: float) -> bool:
    # asyncio sets returncode after collecting child status. Process.wait() may
    # also wait for pipe closure, which has its own deadline below.
    loop = asyncio.get_running_loop()
    deadline = loop.time() + grace
    while child.returncode is None:
        remaining = deadline - loop.time()
        if remaining <= 0:
            return False
        await asyncio.sleep(min(remaining, 0.01))
    return True


def _signal(send: Callable[[], None], errors: list[BaseException]) -> None:
    try:
        send()
    except ProcessLookupError:
        # Exit may race delivery. Its status is checked separately.
        pass
    except OSError as error:
        errors.append(error)


async def _cleanup(
    child: Process,
    reader: asyncio.Task[None],
    terminate_grace: float,
    kill_grace: float,
    drain_grace: float,
    reader_cancel_grace: float,
) -> int:
    errors: list[BaseException] = []
    if child.returncode is None:
        _signal(child.terminate, errors)
        if not await _wait_for_exit(child, terminate_grace):
            _signal(child.kill, errors)
            if not await _wait_for_exit(child, kill_grace):
                errors.append(TimeoutError("Child status unavailable after kill deadline"))

    if not reader.done():
        await asyncio.wait({reader}, timeout=drain_grace)
    if not reader.done():
        errors.append(TimeoutError("Reader did not finish by the drain deadline"))
        reader.cancel()
        await asyncio.wait({reader}, timeout=reader_cancel_grace)
        if not reader.done():
            errors.append(TimeoutError("Reader is still running after cancellation"))
    elif reader.cancelled():
        errors.append(RuntimeError("Reader was cancelled before completing the drain"))

    if reader.done() and not reader.cancelled():
        reader_error = reader.exception()
        if reader_error is not None:
            errors.append(reader_error)

    if errors:
        raise BaseExceptionGroup("Child cleanup failed", errors)
    assert child.returncode is not None
    return child.returncode


async def cleanup_child(
    child: Process,
    reader: asyncio.Task[None],
    *,
    terminate_grace: float,
    kill_grace: float,
    drain_grace: float,
    reader_cancel_grace: float,
) -> int:
    """Return the child's collected status after the reader finishes successfully.

    Call once from the owner of both objects. The reader must cover all piped
    output and return after EOF. Failures are grouped. A reader that outlasts
    cancellation or a child whose status remains unavailable needs follow-up
    from the owner. Deadlines assume a responsive event loop.

    Caller cancellation during cleanup is propagated after the bounded attempts.
    If cleanup also fails, the failure is attached as the cancellation's cause.
    """
    deadlines = (terminate_grace, kill_grace, drain_grace, reader_cancel_grace)
    if any(not math.isfinite(timeout) or timeout <= 0 for timeout in deadlines):
        raise ValueError("Cleanup timeouts must be finite and positive")

    cleanup = asyncio.create_task(_cleanup(child, reader, *deadlines))
    cancellation: asyncio.CancelledError | None = None
    while True:
        try:
            result = await asyncio.shield(cleanup)
        except asyncio.CancelledError as error:
            if cleanup.cancelled():
                raise
            if cancellation is None:
                cancellation = error
        except BaseExceptionGroup as error:
            if cancellation is not None:
                raise cancellation from error
            raise
        else:
            if cancellation is not None:
                raise cancellation
            return result
