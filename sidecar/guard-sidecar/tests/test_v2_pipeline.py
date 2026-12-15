import asyncio
import base64
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from app.moderation import ModerationInput, ModerationProvider, ProjectLimits, ProjectPool, ProviderReply
from app.v2_pipeline import evaluate_v2


def request(**changes):
    return {"protocol": "guard-v2", "policy_version": "local-v2-1", "request_id": "fixture-1",
            "rules": "off", "business": "observe",
            "segments": [{"source": "current_user", "text": "日历示例"}], "images": [], **changes}


class PipelineTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.send = AsyncMock()
        pool = ProjectPool({"fixture": ProjectLimits(1, 20, 5)})
        self.provider = ModerationProvider(pool, "fixture", self.send, timeout_s=1)

    async def test_without_provider_or_business_model(self):
        for mode in ("off", "observe", "required"):
            result = await evaluate_v2(request(business=mode), None)
            self.assertEqual(result, {"protocol": "guard-v2", "policy_version": "local-v2-1",
                                      "request_id": "fixture-1", "unavailable": "provider", "coverage": {
                                          "rules": "missing", "business": "missing", "text": "missing",
                                          "images": "missing", "images_covered": 0}})

    async def test_rules_only_explicit_results_off_loop(self):
        loop_thread = threading.get_ident()
        seen = []

        def scan(text, *, structure):
            seen.append((threading.get_ident(), text, structure["current_has_image"]))
            return SimpleNamespace(verdict=SimpleNamespace(action=action) if action else None)

        with patch("app.v2_pipeline.scan_l0", side_effect=scan) as scanner:
            await evaluate_v2(request(), None)
            await evaluate_v2(request(rules="required", segments=[], images=["YQ=="]), None)
            scanner.assert_not_called()
            for action, expected in [(None, "missing"), ("warn", "missing"), ("shadow", "missing"),
                                     ("allow", "pass"), ("block", "violation")]:
                result = await evaluate_v2(request(rules="required", images=["YQ=="]), None)
                self.assertEqual(result["coverage"]["rules"], expected)
                self.assertEqual(result["unavailable"], "provider")
                self.assertNotEqual(seen[-1][0], loop_thread)
                self.assertEqual(seen[-1][1:], ("日历示例", True))
            scanner.side_effect = RuntimeError("private")
            result = await evaluate_v2(request(rules="observe"), None)
            self.assertEqual(result["coverage"]["rules"], "missing")
            self.assertEqual(result["unavailable"], "both")

    async def test_real_l0_allow_is_not_moderation(self):
        payload = request(rules="observe", segments=[{"source": "current_user", "text": "继续"}])
        coverage = (await evaluate_v2(payload, None))["coverage"]
        self.assertEqual((coverage["rules"], coverage["text"]), ("pass", "missing"))

    async def test_one_charge_full_input_independent_coverage(self):
        payload = request(images=["YQ==", "Yg=="])
        payload["segments"].insert(0, {"source": "system", "text": "synthetic"})
        for text, flags, expected in [
            (False, (False, False), ("pass", "pass", 2)),
            (True, (False, False), ("violation", "pass", 2)),
            (None, (False, False), ("missing", "pass", 2)),
            (False, (False,), ("pass", "missing", 1)),
            (False, (None, True), ("pass", "violation", 1)),
            (True, (), ("violation", "missing", 0)),
        ]:
            self.send.reset_mock()
            self.send.return_value = ProviderReply(200, text, flags)
            result = await evaluate_v2(payload, self.provider)
            self.send.assert_awaited_once_with(ModerationInput("synthetic\n日历示例", (b"a", b"b")))
            c = result["coverage"]
            self.assertEqual((c["text"], c["images"], c["images_covered"]), expected)
            self.assertNotIn("synthetic", str(result))
            self.assertNotIn("unavailable", result)

    async def test_single_modalities_and_bad_count(self):
        self.send.return_value = ProviderReply(200, False)
        c = (await evaluate_v2(request(), self.provider))["coverage"]
        self.assertEqual((c["text"], c["images"]), ("pass", "missing"))
        payload = request(segments=[], images=["YQ=="])
        self.send.return_value = ProviderReply(200, None, (False,))
        c = (await evaluate_v2(payload, self.provider))["coverage"]
        self.assertEqual((c["text"], c["images"]), ("missing", "pass"))
        provider = AsyncMock()
        for count in (True, -1, 0, 2):
            provider.check.return_value = SimpleNamespace(text_verdict="pass", images_verdict="pass",
                                                         images_covered=count)
            c = (await evaluate_v2(payload, provider))["coverage"]
            self.assertEqual((c["text"], c["images"], c["images_covered"]), ("missing", "missing", 0))

    async def test_no_retry_or_error_echo_and_cancellation(self):
        provider = AsyncMock()
        provider.check.side_effect = TimeoutError("private")
        result = await evaluate_v2(request(), provider)
        self.assertNotIn("private", str(result))
        self.assertEqual(result["unavailable"], "provider")
        self.assertEqual(result["coverage"]["text"], "missing")
        provider.check.assert_awaited_once()
        provider.check.side_effect = asyncio.CancelledError()
        with self.assertRaises(asyncio.CancelledError):
            await evaluate_v2(request(), provider)

    async def test_invalid_before_review(self):
        segment = request()["segments"][0]
        invalid = [None, [], {}, *[{k: v for k, v in request().items() if k != key} for key in request()],
                   request(extra=True), request(protocol="other"), request(policy_version="local-v2-2"),
                   request(rules=[]), request(business=True), request(segments=[]), request(segments=None),
                   request(segments=[segment] * 257), request(images=["YQ=="] * 9), request(images="YQ=="),
                   request(segments=[dict(segment, role="test")]), request(segments=[dict(segment, source="other")])]
        invalid.extend(request(request_id=x) for x in (None, "", "a" * 129, "a b", "字", "a\n"))
        invalid.extend(request(images=[x]) for x in (None, 0, "", "https://invalid", "YQ=", "YR==", "YQ==\n"))
        invalid.extend(request(segments=[dict(segment, text=x)]) for x in (None, False, " ", "\ud800"))
        for payload in invalid:
            with self.assertRaisesRegex(ValueError, "^invalid V2 request$"):
                await evaluate_v2(payload, self.provider)
        self.send.assert_not_awaited()

    async def test_byte_limits_no_clipping(self):
        text = "日" * (2**20 // 3) + "!"
        segment = {"source": "prompt", "text": text}
        encoded = base64.b64encode(b"a" * (4 << 20)).decode()
        self.send.return_value = ProviderReply(200, False, (False,))
        await evaluate_v2(request(segments=[segment], images=[encoded]), self.provider)
        item = self.send.await_args.args[0]
        self.assertEqual(item.text, text)
        self.assertEqual(len(item.images[0]), 4 << 20)
        for payload in (request(segments=[segment, segment]), request(images=[encoded, "YQ=="]),
                        request(segments=[dict(segment, text="\x01" * (1 << 20))], images=[encoded])):
            with self.assertRaises(ValueError):
                await evaluate_v2(payload, self.provider)
        self.send.assert_awaited_once()
