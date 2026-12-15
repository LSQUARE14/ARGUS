"""In-memory ownership of records until an asynchronous commit is confirmed."""

import asyncio
from collections.abc import Awaitable, Callable


class PendingBatch[Record]:
    """Own pending records on a single event loop.

    The commit callback returns only after confirming the entire tuple committed.
    An exception or cancellation retains the tuple. If the commit outcome is
    ambiguous (for example, a connection loss during COMMIT), reconcile it before
    retrying or use a commit operation that is idempotent for those records.
    """

    def __init__(self) -> None:
        self._pending: list[Record] = []
        self._commit_lock = asyncio.Lock()

    def append(self, record: Record) -> None:
        self._pending.append(record)

    @property
    def pending(self) -> tuple[Record, ...]:
        return tuple(self._pending)

    async def flush(
        self,
        commit: Callable[[tuple[Record, ...]], Awaitable[None]],
        publish: Callable[[tuple[Record, ...]], Awaitable[None]] | None = None,
    ) -> int:
        """Commit a snapshot and acknowledge it before optional publication.

        Flushes serialize commits. Publication runs outside the commit lock and
        can overlap later flushes. Publication errors and cancellation propagate
        after acknowledgment. Publication delivery and retry belong to the caller.
        """
        async with self._commit_lock:
            batch = self.pending
            if not batch:
                return 0
            await commit(batch)
            del self._pending[: len(batch)]

        if publish is not None:
            await publish(batch)
        return len(batch)
