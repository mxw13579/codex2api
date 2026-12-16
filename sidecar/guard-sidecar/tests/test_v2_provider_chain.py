"""In-process V2 acceptance: only the final send and project clock are synthetic."""

from base64 import b64encode
import unittest
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from app import main
from app.moderation import ModerationProvider, ProjectLimits, ProjectPool
from app.moderation.openai_compat import OpenAIModerationTransport
from app.moderation.slots import SlotTransport


VERSION = {"protocol": "guard-v2", "policy_version": "local-v2-1"}
PNG = b64encode(b"\x89PNG\r\n\x1a\nfixture-one").decode("ascii")
JPEG = b64encode(b"\xff\xd8\xfffixture-two").decode("ascii")


def reply(*flags):
    return 200, {"results": [{"flagged": flag} for flag in flags], "id": "private-reply"}


class ProviderChainTest(unittest.TestCase):
    def setUp(self):
        env = {"GUARD_RUNTIME_MODE": "v2", "PROMPT_FILTER_SIDECAR_API_KEY": "fixture-chain"}
        self.enterContext(patch("os.getenv", side_effect=env.get))
        self.client = self.enterContext(TestClient(main.app, headers={
            "Authorization": "Bearer fixture-chain"}, follow_redirects=False))
        self.state = main._require_state()
        self.now = 100.0
        pool = ProjectPool({"fixture-project": ProjectLimits(1, 10, 2.25)}, clock=lambda: self.now)
        self.first = AsyncMock(return_value=reply(False, False, False))
        self.second = AsyncMock(return_value=reply(False, False, True))
        slots = SlotTransport([OpenAIModerationTransport(send, model="fixture-codec")
                               for send in (self.first, self.second)])
        self.state.v2_provider = ModerationProvider(pool, "fixture-project", slots, timeout_s=1)

    def tearDown(self):
        self.assertFalse(self.state.models_loaded)
        self.assertIsNone(self.state.l1a)
        self.assertIsNone(self.state.l1b)

    def check(self, number, text, images, covered, *, down=False):
        request_id = f"chain-{number}"
        response = self.client.post("/v1/guard/v2/check", json={
            **VERSION, "request_id": request_id, "rules": "off", "business": "observe",
            "segments": [{"source": "developer", "text": "fixture-context"},
                         {"source": "current_user", "text": f"private-text-{number}"}],
            "images": [PNG, JPEG],
        })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {
            **VERSION, "request_id": request_id,
            **({"unavailable": "provider"} if down else {}),
            "coverage": {"rules": "missing", "business": "missing", "text": text,
                         "images": images, "images_covered": covered},
        })

    def status(self, *, requests, calls, incomplete, violations, cooldown):
        response = self.client.get("/v1/guard/v2/status")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {
            **VERSION, "mode": "v2", "provider_ready": True, "requests": requests,
            "provider_calls": calls, "incomplete": incomplete, "violations": violations,
            "quota": {"configured": True, "in_flight": 0, "max_concurrent": 1,
                      "rpm_limit": 10, "rpm_used": calls, "cooldown_seconds": cooldown},
        })
        self.assertEqual(self.first.await_count + self.second.await_count, calls)

    def test_one_full_send_per_mixed_check(self):
        self.check(1, "pass", "pass", 2)
        self.first.assert_awaited_once_with({"model": "fixture-codec", "input": [
            {"type": "text", "text": "fixture-context\nprivate-text-1"},
            {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{PNG}"}},
            {"type": "image_url", "image_url": {"url": f"data:image/jpeg;base64,{JPEG}"}},
        ]})
        self.second.assert_not_awaited()
        self.check(2, "pass", "violation", 2)
        self.second.assert_awaited_once()
        self.status(requests=2, calls=2, incomplete=0, violations=1, cooldown=0)

    def test_429_blocks_both_slots_until_project_cooldown_expires(self):
        self.first.return_value = (429, {"error": "private-upstream-diagnostic"})
        self.check(1, "missing", "missing", 0, down=True)
        self.status(requests=1, calls=1, incomplete=1, violations=0, cooldown=3)
        self.now += 2
        for number in (2, 3):
            self.check(number, "missing", "missing", 0, down=True)
        self.status(requests=3, calls=1, incomplete=3, violations=0, cooldown=1)
        self.first.assert_awaited_once()
        self.second.assert_not_awaited()
        self.now += 0.25
        self.check(4, "pass", "violation", 2)
        self.second.assert_awaited_once()
        self.status(requests=4, calls=2, incomplete=3, violations=1, cooldown=0)
