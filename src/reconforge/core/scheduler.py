"""Bounded-concurrency task runner for scan phases.

The scheduler owns timeouts, retries, and cooperative cancellation. It retries
only transient network failures; scope denials and programming errors are final.
Outcomes are returned in input order so scan reports stay deterministic.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from reconforge.core.cancellation import CancellationToken
from reconforge.core.errors import NetworkError, RequestTimeout, ScanCancelled
from reconforge.core.time import utc_now


@dataclass(frozen=True, slots=True)
class ScheduledTask[T]:
    name: str
    run: Callable[[], Awaitable[T]]
    timeout_s: float | None = None
    retries: int = 0

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("task name must not be empty")
        if self.timeout_s is not None and self.timeout_s <= 0:
            raise ValueError("task timeout must be positive")
        if self.retries < 0:
            raise ValueError("task retries must not be negative")


@dataclass(frozen=True, slots=True)
class TaskOutcome[T]:
    name: str
    value: T | None
    error: BaseException | None
    attempts: int
    started_at: datetime
    finished_at: datetime
    cancelled: bool = False

    @property
    def ok(self) -> bool:
        return self.error is None and not self.cancelled

    @property
    def duration_s(self) -> float:
        return (self.finished_at - self.started_at).total_seconds()


@dataclass(frozen=True, slots=True)
class SchedulerReport[T]:
    outcomes: tuple[TaskOutcome[T], ...]
    cancelled: bool = False


class Scheduler:
    """Run tasks with a concurrency cap and an explicit retry policy."""

    def __init__(
        self,
        *,
        max_concurrency: int = 8,
        backoff_s: float = 0.25,
        cancel: CancellationToken | None = None,
    ) -> None:
        if max_concurrency < 1:
            raise ValueError("max_concurrency must be at least 1")
        if backoff_s < 0:
            raise ValueError("backoff_s must not be negative")
        self._max_concurrency = max_concurrency
        self._backoff_s = backoff_s
        self._cancel = cancel

    async def run[T](self, tasks: Iterable[ScheduledTask[T]]) -> SchedulerReport[T]:
        queued = tuple(tasks)
        if not queued:
            return SchedulerReport(
                outcomes=(), cancelled=bool(self._cancel and self._cancel.cancelled)
            )

        semaphore = asyncio.Semaphore(self._max_concurrency)
        outcomes = await asyncio.gather(*(self._run_one(task, semaphore) for task in queued))
        return SchedulerReport(
            outcomes=tuple(outcomes),
            cancelled=any(outcome.cancelled for outcome in outcomes),
        )

    async def _run_one[T](
        self, task: ScheduledTask[T], semaphore: asyncio.Semaphore
    ) -> TaskOutcome[T]:
        async with semaphore:
            started_at = utc_now()
            attempts = 0

            while True:
                if self._cancel is not None and self._cancel.cancelled:
                    return self._cancelled(task, attempts, started_at)

                attempts += 1
                try:
                    value = await self._invoke(task)
                except ScanCancelled:
                    return self._cancelled(task, attempts, started_at)
                except Exception as exc:
                    if attempts <= task.retries and isinstance(exc, NetworkError):
                        if not await self._wait_backoff(attempts):
                            return self._cancelled(task, attempts, started_at)
                        continue
                    return TaskOutcome(
                        name=task.name,
                        value=None,
                        error=exc,
                        attempts=attempts,
                        started_at=started_at,
                        finished_at=utc_now(),
                    )

                return TaskOutcome(
                    name=task.name,
                    value=value,
                    error=None,
                    attempts=attempts,
                    started_at=started_at,
                    finished_at=utc_now(),
                )

    async def _invoke[T](self, task: ScheduledTask[T]) -> T:
        work: asyncio.Future[T] = asyncio.ensure_future(task.run())
        cancel_waiter: asyncio.Task[None] | None = None

        try:
            if self._cancel is None:
                try:
                    return await asyncio.wait_for(work, timeout=task.timeout_s)
                except TimeoutError as exc:
                    raise _timeout_error(task) from exc

            cancel_waiter = asyncio.create_task(self._cancel.wait())
            waiters: set[asyncio.Future[Any]] = {work}
            waiters.add(cancel_waiter)
            done, _ = await asyncio.wait(
                waiters,
                timeout=task.timeout_s,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if not done:
                raise _timeout_error(task)
            if cancel_waiter in done:
                raise ScanCancelled(self._cancel.reason)
            return work.result()
        finally:
            for pending in (work, cancel_waiter):
                if pending is not None and not pending.done():
                    pending.cancel()
            await asyncio.gather(
                *(pending for pending in (work, cancel_waiter) if pending is not None),
                return_exceptions=True,
            )

    async def _wait_backoff(self, attempts: int) -> bool:
        delay = min(self._backoff_s * (2 ** (attempts - 1)), 30.0)
        if delay <= 0:
            return True
        if self._cancel is None:
            await asyncio.sleep(delay)
            return True
        try:
            await asyncio.wait_for(self._cancel.wait(), timeout=delay)
        except TimeoutError:
            return True
        except ScanCancelled:
            return False
        return False

    def _cancelled[T](
        self, task: ScheduledTask[T], attempts: int, started_at: datetime
    ) -> TaskOutcome[T]:
        reason = self._cancel.reason if self._cancel is not None else "cancelled"
        return TaskOutcome(
            name=task.name,
            value=None,
            error=ScanCancelled(reason),
            attempts=attempts,
            started_at=started_at,
            finished_at=utc_now(),
            cancelled=True,
        )


def _timeout_error[T](task: ScheduledTask[T]) -> RequestTimeout:
    return RequestTimeout(
        f"task {task.name} timed out",
        detail=f"limit was {task.timeout_s}s" if task.timeout_s is not None else None,
    )
