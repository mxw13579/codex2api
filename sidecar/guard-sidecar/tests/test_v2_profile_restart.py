import tempfile
import unittest
from functools import partial
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from app import main
from app.moderation.bindings import V2SendBindings
from app.v2_profile import V2ProfileStore


URL = "/v1/guard/v2/profile"
AUTH = {"Authorization": "Bearer fixture-internal"}
CHECK = {
    "protocol": "guard-v2", "policy_version": "local-v2-1", "request_id": "restart-1",
    "rules": "observe", "business": "observe", "images": [],
    "segments": [{"source": "current_user", "text": "日历示例"}],
}


class ProfileRestartTest(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "fixture.db"
        self.env = {
            "GUARD_RUNTIME_MODE": "v2", "PROMPT_FILTER_SIDECAR_API_KEY": "fixture-internal",
            "GUARD_V2_PROFILE_DB": str(self.path),
        }
        self.enterContext(patch("os.getenv", side_effect=self.env.get))
        self.enterContext(patch.dict("sys.modules", {"app.l1a_bge": None, "app.l1b_qwen_guard": None}))
        self.build = self.enterContext(patch.object(V2ProfileStore, "build_provider"))

    def tearDown(self):
        self.assertFalse(hasattr(main, "_load_and_warmup_sync"))
        self.build.assert_not_called()
        self.assertIsNone(main._state)

    def assert_inactive(self, client):
        state = main._require_state()
        self.assertIsNone(state.v2_provider)
        self.assertIsNone(state.l1a)
        self.assertIsNone(state.l1b)
        self.assertFalse(client.get("/health").json()["models_loaded"])
        caps = client.get("/v1/guard/capabilities").json()
        self.assertFalse(caps["provider_ready"])
        reply = client.post("/v1/guard/v2/check", json=CHECK).json()
        self.assertEqual(reply["coverage"]["text"], "missing")
        self.assertEqual(reply["unavailable"], "provider")

    def test_restart_restores_only_draft_and_revision(self):
        send = AsyncMock()
        bindings = V2SendBindings(handles=(send,))
        factory = partial(main.SidecarState, v2_bindings=bindings)
        with patch.object(main, "SidecarState", factory), TestClient(main.app, headers=AUTH) as client:
            initial = client.get(URL).json()
            self.assertEqual(initial, {"revision": 0, "draft": initial["draft"], "configured": False,
                                       "available_slots": 1, "storage": "sqlite"})
            update = {"revision": 0, "draft": {**initial["draft"], "rpm_limit": 37}}
            for extra in ({"storage": "sqlite"}, {"database_path": str(self.path)}):
                self.assertEqual(client.put(URL, json={**update, **extra}).status_code, 400)
            saved = {**initial, **update, "revision": 1, "configured": True}
            self.assertEqual(client.put(URL, json=update).json(), saved)
            self.assert_inactive(client)
        send.assert_not_called()
        with TestClient(main.app, headers=AUTH) as client:
            restored = {**saved, "available_slots": 0}
            self.assertEqual(client.get(URL).json(), restored)
            stale = {"revision": 0, "draft": initial["draft"]}
            self.assertEqual(client.put(URL, json=stale).status_code, 409)
            self.assertEqual(client.get(URL).json(), restored)
            active = main._require_state()
            self.assert_inactive(client)
            active.v2_provider = provider = object()
            response = client.put(URL, json={**stale, "revision": 1})
            self.assertEqual(response.json(), {**restored, "revision": 2, "draft": initial["draft"]})
            self.assertIs(active.v2_provider, provider)

    def test_corruption_during_runtime_and_on_restart(self):
        for first in (True, False):
            with TestClient(main.app, headers=AUTH) as client:
                if first:
                    update = {"revision": 0, "draft": client.get(URL).json()["draft"]}
                    self.path.write_bytes(b"invalid fixture")
                for response in (client.get(URL), client.put(URL, json=update), client.get(URL)):
                    self.assertEqual(response.status_code, 503)
                    self.assertEqual(response.json(), {"detail": "v2 profile unavailable"})
                    self.assertEqual(response.headers["cache-control"], "no-store")
                self.assertEqual(self.path.read_bytes(), b"invalid fixture")
                self.assertEqual(client.get(URL, headers={"Authorization": "Bearer other"}).status_code, 401)
                template = client.post("/v1/guard/templates/check", json={"digests": ["0" * 64]})
                self.assertEqual(template.status_code, 200)
                self.assert_inactive(client)

    def test_other_modes_ignore_database(self):
        for mode in ("rules_only", "template_only"):
            self.env["GUARD_RUNTIME_MODE"] = mode
            with TestClient(main.app, headers=AUTH) as client:
                self.assertEqual(main._require_state().settings.v2_profile_db, "")
                self.assertEqual(client.get(URL).status_code, 503)
                self.assertFalse(self.path.exists())
