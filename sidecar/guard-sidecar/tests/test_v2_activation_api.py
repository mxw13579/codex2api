import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
from fastapi.testclient import TestClient

from app import main
from app.moderation.openai_http import OpenAIHTTPPool
from app.v2_profile import ProfileStorageError


AUTH = {"Authorization": "Bearer fixture-internal"}
PROFILE = "/v1/guard/v2/profile"
ACTIVATE = "/v1/guard/v2/activate"
READY = {"protocol": "guard-v2", "policy_version": "local-v2-1", "revision": 1, "ready": True}


class ActivationAPI(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = folder / "fixture-keys"
        self.path.write_text("fixture-external\n", encoding="utf-8")
        self.path.chmod(0o600)
        self.env = {
            "GUARD_RUNTIME_MODE": "v2", "PROMPT_FILTER_SIDECAR_API_KEY": "fixture-internal",
            "GUARD_V2_EXTERNAL_ENABLED": "true", "GUARD_V2_KEYS_FILE": str(self.path),
            "GUARD_V2_PROFILE_DB": str(folder / "fixture.db"),
        }
        self.enterContext(patch("os.getenv", side_effect=self.env.get))
        self.requests = []
        self.response_code = 200
        factory = OpenAIHTTPPool.from_file

        def open_pool(path):
            pool = factory(path, transport=httpx.MockTransport(self.reply))
            self.close = self.enterContext(patch.object(pool, "aclose", wraps=pool.aclose))
            return pool

        self.open = self.enterContext(patch.object(OpenAIHTTPPool, "from_file", side_effect=open_pool))

    def reply(self, request):
        self.requests.append(request)
        return httpx.Response(self.response_code, json={"results": [{"flagged": False}]})

    def check(self, response, status):
        self.assertEqual(response.status_code, status, response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        for private in (str(self.path), "fixture-internal", "fixture-external", "fixture-body"):
            self.assertNotIn(private, response.text)
        if status == 200:
            self.assertEqual(response.json(), READY)

    def save(self, client):
        data = client.get(PROFILE).json()
        self.assertEqual(data["available_slots"], 1)
        update = {"revision": data["revision"], "draft": data["draft"]}
        self.assertEqual(client.put(PROFILE, json=update).status_code, 200)

    def test_lifespan_probe_idempotence_and_shutdown(self):
        with TestClient(main.app, headers=AUTH) as client:
            state = main._require_state()
            self.assertIsNone(state.l1a)
            self.assertIsNone(state.l1b)
            self.save(client)
            self.assertIsNone(state.v2_provider)
            self.assertEqual(state.v2_active_revision, 0)
            self.assertFalse(self.requests)
            self.check(client.post(ACTIVATE, json={"revision": 1}), 200)
            provider = state.v2_provider
            self.assertIsNotNone(provider)
            self.assertEqual(state.v2_active_revision, 1)
            self.check(client.post(ACTIVATE, json={"revision": 1}), 200)
            self.check(client.post(ACTIVATE, json={"revision": 2}), 409)
            self.assertIs(state.v2_provider, provider)
            self.assertEqual(len(self.requests), 1)
            self.assertEqual(self.requests[0].headers["authorization"], "Bearer fixture-external")
            check = client.post("/v1/guard/v2/check", json={
                "protocol": "guard-v2", "policy_version": "local-v2-1", "request_id": "fixture-1",
                "rules": "observe", "business": "off", "images": [],
                "segments": [{"source": "current_user", "text": "fixture-calendar"}],
            })
            self.assertEqual(check.json()["coverage"]["text"], "pass")
            self.assertEqual(len(self.requests), 2)
            self.assertIn(b"fixture-calendar", self.requests[1].content)
            self.open.assert_called_once_with(str(self.path))
        self.close.assert_awaited_once_with()
        self.assertIsNone(main._state)

    def test_draft_conflicts_and_reprobe_preserve_active_project_cooldown(self):
        with TestClient(main.app, headers=AUTH) as client:
            state = main._require_state()
            self.check(client.post(ACTIVATE, json={"revision": 1}), 409)
            self.assertFalse(self.requests)
            self.save(client)
            self.check(client.post(ACTIVATE, json={"revision": 1}), 200)
            provider = state.v2_provider
            self.save(client)
            for revision in (1, 3):
                self.check(client.post(ACTIVATE, json={"revision": revision}), 409)
            self.assertEqual(len(self.requests), 1)
            self.response_code = 429
            self.check(client.post(ACTIVATE, json={"revision": 2}), 503)
            self.response_code = 200
            self.save(client)
            self.check(client.post(ACTIVATE, json={"revision": 3}), 503)
            self.assertEqual(len(self.requests), 2)
            self.assertGreater(provider.quota()["cooldown_seconds"], 0)
            self.assertIs(state.v2_provider, provider)
            self.assertEqual(state.v2_active_revision, 1)

    def test_disabled_or_missing_config(self):
        for mode, enabled, path in (("rules_only", "true", str(self.path)), ("v2", "1", str(self.path)),
                                    ("v2", "false", str(self.path)), ("v2", "true", "")):
            self.env.update(GUARD_RUNTIME_MODE=mode, GUARD_V2_EXTERNAL_ENABLED=enabled, GUARD_V2_KEYS_FILE=path)
            with TestClient(main.app, headers=AUTH) as client:
                state = main._require_state()
                if mode != "v2":
                    self.assertFalse(state.settings.v2_external_enabled)
                    self.assertEqual(state.settings.v2_keys_file, "")
                self.check(client.post(ACTIVATE, json={"revision": 1}), 503)
                self.assertIsNone(state.v2_provider)
        self.open.assert_not_called()

    def test_pool_failure_is_sanitized(self):
        self.open.side_effect = OSError(str(self.path) + " fixture-external")
        with self.assertLogs(main.logger, level="WARNING") as logs, TestClient(main.app, headers=AUTH) as client:
            self.assertEqual(client.get(PROFILE).json()["available_slots"], 0)
            self.check(client.post(ACTIVATE, json={"revision": 1}), 503)
            self.assertIsNone(main._require_state().v2_provider)
        self.assertNotIn(str(self.path), str(logs.output))
        self.assertNotIn("fixture-external", str(logs.output))

    def test_auth_and_strict_body(self):
        with TestClient(main.app) as client:
            for headers in ({}, {"Authorization": "Bearer wrong"}, {"Authorization": "Bearer  fixture-internal"},
                            list(AUTH.items()) * 2):
                self.check(client.post(ACTIVATE, headers=headers, json={"revision": 1}), 401)
            headers = {**AUTH, "Content-Type": "application/json"}
            for body in (b'{}', b'[]', b'{"revision":true}', b'{"revision":0}', b'{"revision":-1}',
                         b'{"revision":1.0}', b'{"revision":"1"}', b'{"revision":1,"revision":1}',
                         b'{"revision":1,"text":"fixture-body"}', b'\xff', b' ' * 8193):
                self.check(client.post(ACTIVATE, headers=headers, content=body), 400)
            self.check(client.post(ACTIVATE + "?x=1", headers=headers, json={"revision": 1}), 400)
            self.check(client.post(ACTIVATE, headers=AUTH, content=b'{"revision":1}'), 400)
            self.assertFalse(self.requests)
        self.env["PROMPT_FILTER_SIDECAR_API_KEY"] = ""
        with TestClient(main.app) as client:
            self.check(client.post(ACTIVATE, json={"revision": 1}), 503)

    def test_probe_failure_and_internal_errors(self):
        self.response_code = 503
        with TestClient(main.app, headers=AUTH) as client:
            self.save(client)
            self.check(client.post(ACTIVATE, json={"revision": 1}), 503)
            self.assertEqual(len(self.requests), 1)
            for error, code in ((ProfileStorageError, 503), (ValueError, 503), (RuntimeError, 409)):
                failure = AsyncMock(side_effect=error("fixture-external fixture-body"))
                with patch("app.v2_activation.activate_provider", failure):
                    self.check(client.post(ACTIVATE, json={"revision": 1}), code)
            self.assertIsNone(main._require_state().v2_provider)
            self.assertEqual(main._require_state().v2_active_revision, 0)
