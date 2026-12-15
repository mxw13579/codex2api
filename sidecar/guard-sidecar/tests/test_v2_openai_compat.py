import asyncio
from base64 import b64encode
import unittest
from unittest.mock import AsyncMock

from app.moderation import (
    ModerationInput, ModerationProvider, ProjectLimits, ProjectPool, ProviderReply,
)
from app.moderation.openai_compat import OpenAIModerationTransport


PNG = b"\x89PNG\r\n\x1a\nfixture"
JPEG = b"\xff\xd8\xff\xe0fixture"
WEBP = b"RIFF\x0c\x00\x00\x00WEBPVP8 fixture"


def response(*flags):
    return 200, {"results": [{"flagged": flag} for flag in flags]}


class OpenAICompatTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.send = AsyncMock()
        self.transport = OpenAIModerationTransport(self.send, model="fixture-model")
        self.provider = self.new_provider()
        self.text = ModerationInput("日历")
        self.mixed = ModerationInput("日历", (PNG, JPEG))

    def new_provider(self):
        pool = ProjectPool({"shared": ProjectLimits(1, 20, 5)}, clock=lambda: 0.0)
        return ModerationProvider(pool, "shared", self.transport, timeout_s=1)

    async def test_text(self):
        self.send.return_value = response(False)
        result = await self.provider.check(self.text)
        self.assertEqual((result.verdict, result.images_verdict), ("pass", "missing"))
        self.send.assert_awaited_once_with({
            "model": "fixture-model", "input": [{"type": "text", "text": "日历"}],
        })
        self.send.return_value = response(True)
        result = await self.provider.check(self.text)
        self.assertEqual((result.text_verdict, result.images_covered), ("violation", 0))

    async def test_mixed_order_and_encoding(self):
        self.send.return_value = response(False, True, False)
        reply = await self.transport(self.mixed)
        self.assertEqual(reply, ProviderReply(200, False, (True, False)))
        inputs = [{"type": "text", "text": "日历"}]
        for kind, data in (("png", PNG), ("jpeg", JPEG)):
            url = "data:image/" + kind + ";base64," + b64encode(data).decode("ascii")
            inputs.append({"type": "image_url", "image_url": {"url": url}})
        self.send.assert_awaited_once_with({"model": "fixture-model", "input": inputs})
        for flags, expected in [
            ((False, False, False), ("pass", "pass")),
            ((True, False, False), ("violation", "pass")),
            ((False, False, True), ("pass", "violation")),
        ]:
            self.send.return_value = response(*flags)
            result = await self.provider.check(self.mixed)
            self.assertEqual((result.text_verdict, result.images_verdict), expected)
            self.assertEqual(result.images_covered, 2)

    async def test_images_only_and_aggregate(self):
        item = ModerationInput(images=(WEBP, PNG))
        self.send.return_value = response(False, True)
        self.assertEqual(await self.transport(item), ProviderReply(200, None, (False, True)))
        inputs = self.send.await_args.args[0]["input"]
        self.assertEqual(len(inputs), 2)
        self.assertTrue(inputs[0]["image_url"]["url"].startswith("data:image/webp;base64,"))
        for aggregate in (True, False):
            self.send.return_value = response(aggregate)
            result = await self.provider.check(item)
            self.assertEqual((result.verdict, result.images_covered), ("incomplete", 0))

    async def test_unsupported_image_prevents_partial_send(self):
        for data in (b"unknown", b"RIFFxxxxWAVE", b"\x89PNG", b"data:image/png;base64,AAAA"):
            result = await self.provider.check(ModerationInput("fixture", (PNG, data)))
            self.assertEqual(result.verdict, "incomplete")
        self.send.assert_not_awaited()

    async def test_invalid_responses_never_claim_coverage(self):
        for wire in (
            None, (), (True, {}), (200, None), (200, {}), (200, {"results": {}}),
            (200, {"error": "fixture", "results": [{"flagged": False}] * 3}),
            response(), response(True), response(False, True), response(False, False, False, True),
            response(False, 1, True), response(False, None, False), response("false", True, True),
            (200, {"results": [{}, {}, {}]}), (200, {"results": [False] * 3}),
            (201, response(False, False, False)[1]),
        ):
            with self.subTest(wire=wire):
                self.send.reset_mock()
                self.send.return_value = wire
                result = await self.new_provider().check(self.mixed)
                self.assertEqual(result.verdict, "incomplete")
                self.assertFalse(result.text_covered)
                self.assertEqual(result.images_covered, 0)
                self.send.assert_awaited_once()

    async def test_rate_limit_is_shared_no_retry(self):
        self.send.return_value = 429, {"error": "private fixture"}
        result = await self.provider.check(self.text)
        self.assertEqual((result.verdict, result.reason), ("incomplete", "rate_limited"))
        self.assertNotIn("private fixture", repr(result))
        self.assertEqual((await self.provider.check(self.text)).verdict, "incomplete")
        self.send.assert_awaited_once()

    async def test_sender_failure_is_sanitized(self):
        self.send.side_effect = RuntimeError("private fixture")
        with self.assertNoLogs():
            reply = await self.transport(self.text)
        self.assertEqual(reply, ProviderReply(503))
        self.send.assert_awaited_once()

    async def test_cancellation_propagates(self):
        started = asyncio.Event()

        async def pending(payload):
            started.set()
            await asyncio.Event().wait()

        self.send.side_effect = pending
        task = asyncio.create_task(self.provider.check(self.text))
        await asyncio.wait_for(started.wait(), 1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.send.assert_awaited_once()
        self.send.side_effect = None
        self.send.return_value = response(False)
        self.assertEqual((await self.provider.check(self.text)).verdict, "pass")
