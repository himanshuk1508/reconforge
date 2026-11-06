"""Scheduler concurrency, retry, timeout, and cancellation tests."""

from __future__ import annotations

import asyncio

import pytest

from reconforge.core.cancellation import CancellationToken
from reconforge.core.errors import RequestTimeout, ScopeViolation
from reconforge.core.scheduler import ScheduledTask, Scheduler


async def test_tasks_return_in_input_order() -> None:
    async def slow() -> str:
        await asyncio.sleep(0.02)
        return "slow"

    async def fast() -> str:
        await asyncio.sleep(0.001)
        return "fast"

    scheduler = Scheduler(max_concurrency=2)
    report = await scheduler.run(
        [
            ScheduledTask("first", slow),
            ScheduledTask("second", fast),
        ]
    )

    assert [outcome.name for outcome in report.outcomes] == ["first", "second"]
    assert [outcome.value for outcome in report.outcomes] == ["slow", "fast"]
    assert all(outcome.ok for outcome in report.outcomes)
    assert not report.cancelled


async def test_concurrency_is_bounded() -> None:
    active = 0
    peak = 0

    async def work() -> None:
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0.02)
        active -= 1

    scheduler = Scheduler(max_concurrency=2)
    report = await scheduler.run([ScheduledTask(f"task-{i}", work) for i in range(6)])

    assert len(report.outcomes) == 6
    assert peak == 2


async def test_transient_network_errors_are_retried() -> None:
    calls = 0

    async def flaky() -> str:
        nonlocal calls
        calls += 1
        if calls < 3:
            raise RequestTimeout("temporary")
        return "ok"

    scheduler = Scheduler(backoff_s=0)
    report = await scheduler.run([ScheduledTask("flaky", flaky, retries=3)])

    outcome = report.outcomes[0]
    assert outcome.ok
    assert outcome.value == "ok"
    assert outcome.attempts == 3
    assert calls == 3


async def test_scope_errors_are_never_retried() -> None:
    calls = 0

    async def denied() -> None:
        nonlocal calls
        calls += 1
        raise ScopeViolation("outside scope", reason="not_in_allowlist")

    scheduler = Scheduler(backoff_s=0)
    report = await scheduler.run([ScheduledTask("denied", denied, retries=5)])

    outcome = report.outcomes[0]
    assert not outcome.ok
    assert isinstance(outcome.error, ScopeViolation)
    assert outcome.attempts == 1
    assert calls == 1


async def test_timeout_is_reported_as_request_timeout() -> None:
    async def hang() -> None:
        await asyncio.sleep(1)

    scheduler = Scheduler(backoff_s=0)
    report = await scheduler.run([ScheduledTask("hang", hang, timeout_s=0.01)])

    outcome = report.outcomes[0]
    assert isinstance(outcome.error, RequestTimeout)
    assert outcome.attempts == 1
    assert not outcome.cancelled


async def test_cancellation_stops_waiting_tasks() -> None:
    token = CancellationToken()
    started = False

    async def hang() -> None:
        nonlocal started
        started = True
        await asyncio.sleep(5)

    scheduler = Scheduler(cancel=token, max_concurrency=1)
    runner = asyncio.create_task(
        scheduler.run([ScheduledTask("one", hang), ScheduledTask("two", hang)])
    )
    await asyncio.sleep(0.02)
    token.cancel("operator interrupt")

    report = await runner

    assert started is True
    assert report.cancelled
    assert all(outcome.cancelled for outcome in report.outcomes)
    assert all(isinstance(outcome.error, Exception) for outcome in report.outcomes)


async def test_pre_cancelled_token_runs_nothing() -> None:
    token = CancellationToken()
    token.cancel("already cancelled")
    calls = 0

    async def work() -> None:
        nonlocal calls
        calls += 1

    report = await Scheduler(cancel=token).run([ScheduledTask("one", work)])

    assert calls == 0
    assert report.cancelled
    assert report.outcomes[0].cancelled


async def test_empty_task_list() -> None:
    report = await Scheduler().run([])
    assert report.outcomes == ()
    assert not report.cancelled


def test_invalid_scheduler_and_task_arguments() -> None:
    with pytest.raises(ValueError, match="max_concurrency"):
        Scheduler(max_concurrency=0)
    with pytest.raises(ValueError, match="backoff_s"):
        Scheduler(backoff_s=-1)
    with pytest.raises(ValueError, match="name"):
        ScheduledTask("", lambda: asyncio.sleep(0))
    with pytest.raises(ValueError, match="timeout"):
        ScheduledTask("bad", lambda: asyncio.sleep(0), timeout_s=0)
    with pytest.raises(ValueError, match="retries"):
        ScheduledTask("bad", lambda: asyncio.sleep(0), retries=-1)


async def test_unexpected_errors_are_returned_not_raised() -> None:
    async def explode() -> None:
        raise RuntimeError("boom")

    report = await Scheduler().run([ScheduledTask("explode", explode)])

    assert isinstance(report.outcomes[0].error, RuntimeError)
    assert report.outcomes[0].attempts == 1
