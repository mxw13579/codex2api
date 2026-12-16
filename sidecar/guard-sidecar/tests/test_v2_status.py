import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from app import main
from app.moderation import ModerationProvider, ProjectLimits, ProjectPool, ProviderReply
from app.v2_pipeline import evaluate_v2
from app.v2_status import V2Status


STATUS = "/v1/guard/v2/status"
CHECK = "/v1/guard/v2/check"
AUTH = {"Authorization": "Bearer fixture-only"}
PAYLOAD = {
    "protocol": "guard-v2", "policy_version": "local-v2-1", "request_id": "hidden-id",
    "rules": "off", "business": "observe", "images": [],
    "segments": [{"source": "current_user", "text": "hidden-text"}],
}
EMPTY = {
    "protocol": "guard-v2", "policy_version": "local-v2-1", "mode": "v2",
    "provider_ready": False, "requests": 0, "provider_calls": 0, "incomplete": 0, "violations": 0,
    "quota": {"configured": False, "in_flight": 0, "max_concurrent": 0,
              "rpm_limit": 0, "rpm_used": 0, "cooldown_seconds": 0},
}


def provider(send, *, timeout=1, clock=lambda: 100.0, rpm=20):
    pool = ProjectPool({"hidden-project": ProjectLimits(1, rpm, 0.25)}, clock=clock)
    return ModerationProvider(pool, "hidden-project", send, timeout_s=timeout)


class StatusHTTPTest(unittest.TestCase):
    def start(self, mode="v2", key="fixture-only"):
        env = {"GUARD_RUNTIME_MODE": mode, "PROMPT_FILTER_SIDECAR_API_KEY": key}
        self.enterContext(patch("os.getenv", side_effect=env.get))
        return self.enterContext(TestClient(main.app))

    def test_wrong_mode(self):
        self.assertEqual(self.start(mode="rules_only").get(STATUS, headers=AUTH).status_code, 503)

    def test_no_token_configured(self):
        self.assertEqual(self.start(key="").get(STATUS, headers=AUTH).status_code, 503)

    def test_auth_validation_and_unconfigured(self):
        client = self.start()
        for headers in ({}, {"Authorization": "Bearer other"}, list(AUTH.items()) * 2):
            self.assertEqual(client.get(STATUS, headers=headers).status_code, 401)
        self.assertEqual(client.post(CHECK, json=PAYLOAD).status_code, 401)
        self.assertEqual(client.post(CHECK, headers=AUTH, json={}).status_code, 422)
        self.assertEqual(client.get(STATUS, headers=AUTH).json(), EMPTY)
        self.assertEqual(client.post(CHECK, headers=AUTH, json=PAYLOAD).status_code, 200)
        self.assertEqual(client.get(STATUS, headers=AUTH).json(), dict(EMPTY, requests=1, incomplete=1))

    def test_redaction_and_cooldown(self):
        client = self.start()
        send = AsyncMock(side_effect=RuntimeError("hidden-error https://fixture.invalid"))
        state = main._require_state()
        state.v2_provider = provider(send)
        for _ in range(2):
            response = client.post(CHECK, headers=AUTH, json=PAYLOAD)
            self.assertEqual(response.json()["coverage"]["text"], "missing")
            self.assertNotIn("hidden-error", response.text)
        send.assert_awaited_once()
        self.assertEqual(client.get(STATUS, headers=AUTH).json(), dict(
            EMPTY, provider_ready=True, requests=2, provider_calls=1, incomplete=2,
            quota={"configured": True, "max_concurrent": 1, "in_flight": 0,
                   "rpm_limit": 20, "rpm_used": 1, "cooldown_seconds": 1}))
        extra = dict(state.v2_provider.quota(), project="hidden-project", token="hidden-key")
        with patch.object(state.v2_provider, "quota", return_value=extra):
            self.assertNotIn("hidden", client.get(STATUS, headers=AUTH).text)
        with patch.object(state.v2_provider, "quota", return_value=dict(extra, rpm_used=True)):
            self.assertEqual(client.get(STATUS, headers=AUTH).status_code, 503)
        with patch.object(state.v2_provider, "quota", side_effect=RuntimeError("hidden-project")):
            failed = client.get(STATUS, headers=AUTH)
            self.assertEqual(failed.status_code, 503)
            self.assertNotIn("hidden", failed.text)


class StatusCountsTest(unittest.IsolatedAsyncioTestCase):
    async def test_required_layers_and_partial_images(self):
        stats = V2Status()
        send = AsyncMock(side_effect=[ProviderReply(200, False)] * 3 + [
            ProviderReply(200, False, (False,)), ProviderReply(200, True, (True, False)),
            ProviderReply(200, None, (True,))])
        bound = provider(send)
        block = SimpleNamespace(verdict=SimpleNamespace(action="block"))
        with patch("app.v2_pipeline.scan_l0", return_value=block):
            for rules in ("observe", "required"):
                await evaluate_v2(dict(PAYLOAD, rules=rules), bound, status=stats)
            self.assertEqual((stats.violations, stats.incomplete), (1, 0))
        await evaluate_v2(dict(PAYLOAD, business="required"), bound, status=stats)
        mixed = dict(PAYLOAD, images=["YQ==", "Yg=="])
        for payload in (mixed, mixed, dict(mixed, segments=[])):
            await evaluate_v2(payload, bound, status=stats)
        self.assertEqual(stats, V2Status(requests=6, provider_calls=6, incomplete=3, violations=3))

    async def test_violation_survives_other_layer_outage(self):
        stats = V2Status()
        payload = dict(PAYLOAD, rules='required')
        block = SimpleNamespace(verdict=SimpleNamespace(action='block'))
        with patch('app.v2_pipeline.scan_l0', return_value=block):
            reply = await evaluate_v2(payload, None, status=stats)
            self.assertEqual(reply['unavailable'], 'provider')
            self.assertEqual(reply['coverage']['rules'], 'violation')
        with patch('app.v2_pipeline.scan_l0', side_effect=RuntimeError('private')):
            for flag in (True, False, None):
                send = AsyncMock(return_value=ProviderReply(200, flag))
                reply = await evaluate_v2(payload, provider(send), status=stats)
                self.assertEqual(reply['unavailable'], 'rules')
                self.assertEqual(reply['coverage']['rules'], 'missing')
                self.assertEqual(reply['coverage']['text'], {True: 'violation', False: 'pass', None: 'missing'}[flag])
                self.assertNotIn('private', str(reply))
                send.assert_awaited_once()
            reply = await evaluate_v2(payload, None, status=stats)
            self.assertEqual(reply['unavailable'], 'both')
        self.assertEqual(stats, V2Status(requests=5, provider_calls=3, incomplete=5, violations=2))

    async def test_concurrent_admission_cancellation_and_rpm(self):
        started = asyncio.Event()

        async def wait(item):
            started.set()
            await asyncio.Event().wait()

        stats = V2Status()
        now = 100.0
        bound = provider(wait, clock=lambda: now, rpm=2, timeout=10)
        first = asyncio.create_task(evaluate_v2(PAYLOAD, bound, status=stats))
        await asyncio.wait_for(started.wait(), 2)
        replies = await asyncio.gather(*(evaluate_v2(PAYLOAD, bound, status=stats) for _ in range(12)))
        self.assertEqual([r['unavailable'] for r in replies], ['provider'] * 12)
        self.assertEqual(stats.snapshot(bound)["quota"]["in_flight"], 1)
        self.assertEqual(stats, V2Status(requests=13, provider_calls=1, incomplete=12))
        first.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await first
        self.assertEqual(bound.quota()["in_flight"], 0)
        self.assertEqual(stats.incomplete, 13)
        now += 60
        self.assertEqual(bound.quota()["rpm_used"], 0)

    async def test_rate_limit_and_timeout(self):
        stats = V2Status()
        now = 100.0
        send = AsyncMock(return_value=ProviderReply(429, retry_after_s=1.1))
        bound = provider(send, clock=lambda: now, rpm=1)
        limited = await evaluate_v2(PAYLOAD, bound, status=stats)
        self.assertEqual(limited['unavailable'], 'provider')
        self.assertEqual(bound.quota()["cooldown_seconds"], 2)
        now += 2
        exhausted = await evaluate_v2(PAYLOAD, bound, status=stats)
        self.assertEqual(exhausted['unavailable'], 'provider')
        send.assert_awaited_once()
        slow = provider(lambda item: asyncio.sleep(10), timeout=0.01)
        timed_out = await evaluate_v2(PAYLOAD, slow, status=stats)
        self.assertEqual(timed_out['unavailable'], 'provider')
        self.assertEqual(stats, V2Status(requests=3, provider_calls=2, incomplete=3))
        self.assertEqual(slow.quota()["in_flight"], 0)
