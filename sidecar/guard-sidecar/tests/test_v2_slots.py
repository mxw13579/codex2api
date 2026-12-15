import asyncio
import unittest
from unittest.mock import AsyncMock

from app.moderation import (
    ModerationInput, ModerationProvider, ProjectLimits, ProjectPool, ProviderReply,
)
from app.moderation.slots import SlotTransport


class SlotTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.now = 0.0
        self.pool = ProjectPool({"fixture": ProjectLimits(2, 4, 5)}, clock=lambda: self.now)
        self.item = ModerationInput("synthetic meadow")
        self.ok = ProviderReply(200, False)

    def bind(self, *handles, timeout=1):
        self.transport = SlotTransport(handles)
        return ModerationProvider(self.pool, "fixture", self.transport, timeout_s=timeout)

    def test_invalid_handles(self):
        for slots in ([], [AsyncMock(), None], ["synthetic-marker"]):
            with self.assertRaises(ValueError) as error:
                SlotTransport(slots)
            self.assertNotIn("synthetic-marker", str(error.exception))

    async def test_round_robin_rpm_and_window_reset(self):
        turns = []

        def handle(index):
            async def send(item):
                turns.append(index)
                return self.ok
            return send

        provider = self.bind(*(handle(i) for i in range(3)))
        for _ in range(4):
            self.assertEqual((await provider.check(self.item)).verdict, "pass")
        self.assertEqual((await provider.check(self.item)).reason, "quota")
        self.assertEqual(turns, [0, 1, 2, 0])
        self.now = 60
        for _ in range(2):
            await provider.check(self.item)
        self.assertEqual(turns, [0, 1, 2] * 2)
        self.assertEqual(self.transport.health()["http_ok"], 6)

    async def test_concurrent_reservation_cancellation_and_no_extra_capacity(self):
        started = [asyncio.Event(), asyncio.Event()]
        release = asyncio.Event()

        def blocking(index):
            async def send(item):
                started[index].set()
                await release.wait()
                return self.ok
            return send

        third = AsyncMock(return_value=self.ok)
        provider = self.bind(blocking(0), blocking(1), third)
        first = asyncio.create_task(provider.check(self.item))
        await asyncio.wait_for(started[0].wait(), 1)
        second = asyncio.create_task(provider.check(self.item))
        await asyncio.wait_for(started[1].wait(), 1)
        self.assertEqual(self.transport.health()["in_flight"], 2)
        self.assertEqual((await provider.check(self.item)).reason, "overloaded")
        third.assert_not_awaited()
        first.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await first
        self.assertEqual(self.pool.status("fixture").in_flight, 1)
        self.assertEqual((await provider.check(self.item)).verdict, "pass")
        third.assert_awaited_once_with(self.item)
        release.set()
        await second
        self.assertEqual(self.pool.status("fixture").remaining_rpm, 1)
        self.assertEqual(self.pool.status("fixture").in_flight, 0)
        self.assertEqual(self.transport.health(), {
            "slots": 3, "calls": 3, "in_flight": 0, "http_ok": 2, "failed": 0, "cancelled": 1,
        })

    async def test_429_cools_all_handles_and_other_provider_on_same_project(self):
        limited = AsyncMock(return_value=ProviderReply(429, retry_after_s=12))
        next_slot = AsyncMock(return_value=self.ok)
        provider = self.bind(limited, next_slot)
        peer = ModerationProvider(self.pool, "fixture", SlotTransport([next_slot]), timeout_s=1)
        self.assertEqual((await provider.check(self.item)).reason, "rate_limited")
        limited.assert_awaited_once_with(self.item)
        self.now = 11
        for caller in (provider, peer):
            self.assertEqual((await caller.check(self.item)).reason, "cooldown")
        next_slot.assert_not_awaited()
        self.assertEqual(self.transport.health()["failed"], 1)
        self.now = 12
        self.assertEqual((await provider.check(self.item)).verdict, "pass")
        next_slot.assert_awaited_once_with(self.item)

    async def test_failure_is_single_attempt_and_health_is_counts_only(self):
        broken = AsyncMock(name="fixture-handle", side_effect=RuntimeError("fixture-detail"))
        other = AsyncMock(return_value=self.ok)
        provider = self.bind(broken, other)
        with self.assertNoLogs(level="DEBUG"):
            result = await provider.check(self.item)
        self.assertEqual((result.verdict, result.reason), ("incomplete", "transport_error"))
        self.assertEqual((await provider.check(self.item)).reason, "cooldown")
        broken.assert_awaited_once_with(self.item)
        other.assert_not_awaited()
        self.assertEqual(self.transport.health(), {
            "slots": 2, "calls": 1, "in_flight": 0, "http_ok": 0, "failed": 1, "cancelled": 0,
        })
        for marker in ("fixture-detail", "fixture-handle", self.item.text):
            self.assertNotIn(marker, repr((result, self.transport, self.transport.health())))

    async def test_deadline_releases_both_reservations_without_retry(self):
        async def slow(item):
            await asyncio.Event().wait()

        other = AsyncMock(return_value=self.ok)
        provider = self.bind(slow, other, timeout=0.01)
        self.assertEqual((await provider.check(self.item)).reason, "timeout")
        self.assertEqual(self.pool.status("fixture").in_flight, 0)
        self.assertEqual(self.transport.health()["in_flight"], 0)
        self.assertEqual((await provider.check(self.item)).reason, "cooldown")
        other.assert_not_awaited()
