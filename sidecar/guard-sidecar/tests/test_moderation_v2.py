import asyncio
import unittest
from unittest.mock import AsyncMock

from app.moderation import (
    ModerationInput, ModerationProvider, ModerationResult, ProjectLimits,
    ProjectPool, ProjectStatus, ProviderReply,
)


class ModerationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.now = 0.0
        self.pool = ProjectPool({
            "shared": ProjectLimits(1, 20, 5),
            "small": ProjectLimits(2, 2, 5),
        }, clock=lambda: self.now)
        self.item = ModerationInput("synthetic orchid")
        self.send = AsyncMock(return_value=ProviderReply(200, False))
        self.provider = ModerationProvider(self.pool, "shared", self.send, timeout_s=1)

    async def test_explicit_coverage(self):
        mixed = ModerationInput("garden", (b"one", b"two"))
        image = ModerationInput(images=(b"one",))
        cases = [
            (self.item, ProviderReply(200, False), "pass", True, 0),
            (image, ProviderReply(200, None, (False,)), "pass", False, 1),
            (mixed, ProviderReply(200, False, (False, False)), "pass", True, 2),
            (mixed, ProviderReply(200, False), "incomplete", True, 0),
            (mixed, ProviderReply(200, None, (False, False)), "incomplete", False, 2),
            (mixed, ProviderReply(200, False, (None, False)), "incomplete", True, 1),
            (mixed, ProviderReply(200, True), "violation", True, 0),
            (mixed, ProviderReply(200, None, (True, None)), "violation", False, 1),
            (image, ProviderReply(200, False), "incomplete", False, 0),
            (self.item, ProviderReply(200, 0), "incomplete", False, 0),
            (image, ProviderReply(200, None, (False, False)), "incomplete", False, 0),
            (self.item, None, "incomplete", False, 0),
            (self.item, ProviderReply(400, True), "incomplete", False, 0),
        ]
        for item, reply, verdict, text, images in cases:
            with self.subTest(reply=reply):
                self.send.return_value = reply
                result = await self.provider.check(item)
                self.assertEqual((result.verdict, result.text_covered, result.images_covered),
                                 (verdict, text, images))

    async def test_independent_modality_verdicts(self):
        mixed = ModerationInput("garden", (b"one", b"two"))
        image = ModerationInput(images=(b"one",))
        cases = [
            (self.item, ProviderReply(200, False), "pass", "missing"),
            (image, ProviderReply(200, None, (False,)), "missing", "pass"),
            (mixed, ProviderReply(200, False, (False, False)), "pass", "pass"),
            (mixed, ProviderReply(200, True, (False, False)), "violation", "pass"),
            (mixed, ProviderReply(200, False, (True, False)), "pass", "violation"),
            (mixed, ProviderReply(200, True, (None, True)), "violation", "violation"),
            (mixed, ProviderReply(200, True, (False,)), "violation", "missing"),
            (mixed, ProviderReply(200, None, (True,)), "missing", "violation"),
            (mixed, ProviderReply(200, False, (None, False)), "pass", "missing"),
            (mixed, ProviderReply(200, 1, (False, False)), "missing", "pass"),
            (mixed, ProviderReply(200, False, (0, False)), "pass", "missing"),
            (mixed, ProviderReply(200, 0, (1, None)), "missing", "missing"),
            (mixed, ProviderReply(200, False, [False, False]), "missing", "missing"),
            (mixed, ProviderReply(200, False, (False, False, True)), "missing", "missing"),
            (image, ProviderReply(200, True, (False,)), "missing", "missing"),
            (mixed, ProviderReply(400, True, (False, False)), "missing", "missing"),
            (mixed, None, "missing", "missing"),
        ]
        for index, (item, reply, text, images) in enumerate(cases):
            with self.subTest(case=index):
                self.send.return_value = reply
                result = await self.provider.check(item)
                self.assertEqual((result.text_verdict, result.images_verdict), (text, images))
                self.assertEqual(result.verdict == "violation", "violation" in (text, images))

    async def test_only_typed_content_reaches_transport(self):
        with self.assertRaises(TypeError):
            ModerationInput(text="flower", api_key="dummy")
        with self.assertRaises(TypeError):
            await self.provider.check({"text": "flower", "project": "small"})
        with self.assertRaises(ValueError):
            ModerationInput()
        with self.assertRaises(ValueError):
            ModerationProvider(self.pool, "unknown", self.send, timeout_s=1)
        self.send.assert_not_awaited()
        await self.provider.check(self.item)
        self.send.assert_awaited_once_with(self.item)

    async def test_rolling_quota_shared_across_adapters(self):
        other = AsyncMock(return_value=ProviderReply(200, False))
        first = ModerationProvider(self.pool, "small", self.send, timeout_s=1)
        second = ModerationProvider(self.pool, "small", other, timeout_s=1)
        await first.check(self.item)
        self.now = 20
        await second.check(self.item)
        self.now = 59.9
        self.assertEqual((await first.check(self.item)).reason, "quota")
        self.assertEqual((await second.check(self.item)).reason, "quota")
        self.assertEqual(self.send.await_count, 1)
        self.assertEqual(other.await_count, 1)
        self.now = 60
        self.assertEqual((await first.check(self.item)).verdict, "pass")
        self.assertEqual(self.pool.status("small").remaining_rpm, 0)

    async def test_rate_limit_no_retry_or_rotation(self):
        self.send.return_value = ProviderReply(429, retry_after_s=15)
        other = AsyncMock(return_value=ProviderReply(200, False))
        peer = ModerationProvider(self.pool, "shared", other, timeout_s=1)
        result = await self.provider.check(self.item)
        self.assertEqual(result, ModerationResult("incomplete", "rate_limited"))
        self.send.assert_awaited_once()
        self.now = 10
        self.assertEqual((await peer.check(self.item)).reason, "cooldown")
        other.assert_not_awaited()
        self.assertEqual(self.pool.status("shared"), ProjectStatus(0, 19, 5))
        self.assertEqual(self.pool.status("small"), ProjectStatus(0, 2, 0))
        self.now = 15
        self.assertEqual((await peer.check(self.item)).verdict, "pass")

    async def test_shared_capacity_and_cancellation(self):
        started = asyncio.Event()

        async def wait(item):
            started.set()
            await asyncio.Event().wait()

        peer = ModerationProvider(self.pool, "shared", wait, timeout_s=1)
        task = asyncio.create_task(peer.check(self.item))
        await asyncio.wait_for(started.wait(), 1)
        self.assertEqual((await self.provider.check(self.item)).reason, "overloaded")
        self.send.assert_not_awaited()
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(self.pool.status("shared"), ProjectStatus(0, 19, 0))
        self.assertEqual((await self.provider.check(self.item)).verdict, "pass")

    async def test_timeout_releases_capacity(self):
        async def wait(item):
            await asyncio.Event().wait()

        provider = ModerationProvider(self.pool, "shared", wait, timeout_s=0.01)
        result = await provider.check(self.item)
        self.assertEqual(result, ModerationResult("incomplete", "timeout"))
        self.assertEqual(self.pool.status("shared"), ProjectStatus(0, 19, 5))

    async def test_late_reply_before_timeout_callback_is_not_a_pass(self):
        # An immediate mock can finish without yielding to the event loop.
        provider = ModerationProvider(self.pool, "shared", self.send, timeout_s=1e-12)
        self.assertEqual(await provider.check(self.item), ModerationResult("incomplete", "timeout"))
        self.assertEqual(self.pool.status("shared"), ProjectStatus(0, 19, 5))

    async def test_failure_redaction(self):
        self.send.side_effect = RuntimeError("synthetic orchid")
        result = await self.provider.check(self.item)
        self.assertEqual(result, ModerationResult("incomplete", "transport_error"))
        state = self.pool.status("shared")
        self.assertEqual(state, ProjectStatus(0, 19, 5))
        self.assertNotIn("orchid", repr((self.item, self.provider, state, result)))
        self.assertNotIn("shared", repr(state))
