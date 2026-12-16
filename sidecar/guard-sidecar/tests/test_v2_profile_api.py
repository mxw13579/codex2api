import json
import unittest
from contextlib import contextmanager
from unittest.mock import patch

from fastapi.testclient import TestClient
from starlette.requests import Request

from app import main


URL = "/v1/guard/v2/profile"
AUTH = {"Authorization": "Bearer fixture-internal"}
JSON = {**AUTH, "Content-Type": "application/json"}
DRAFT = {
    "provider": "openai_compatible", "model": "omni-moderation-latest",
    "slot_count": 1, "max_concurrent": 4, "rpm_limit": 60, "timeout_ms": 5000,
}
INITIAL = {"revision": 0, "configured": False, "available_slots": 0, "draft": DRAFT}
UPDATE = {"revision": 0, "draft": {**DRAFT, "slot_count": 3}}
RAW = json.dumps(UPDATE).encode()


@contextmanager
def runtime(mode="v2", key="fixture-internal"):
    env = {"GUARD_RUNTIME_MODE": mode, "PROMPT_FILTER_SIDECAR_API_KEY": key}
    with patch("os.getenv", side_effect=env.get), TestClient(main.app) as client:
        yield client


class ProfileAPITest(unittest.TestCase):
    def check(self, response, status, expected):
        self.assertEqual(response.status_code, status)
        self.assertEqual(response.headers.get("cache-control"), "no-store")
        self.assertEqual(response.json(), expected if status == 200 else {"detail": expected})

    def test_lifespan_conflict_and_no_activation(self):
        saved = {**UPDATE, "revision": 1, "configured": True, "available_slots": 0}
        with runtime() as client:
            self.check(client.get(URL, headers=AUTH), 200, INITIAL)
            state = main._require_state()
            with patch.object(state.v2_profiles, "build_provider") as build:
                self.check(client.put(URL, headers=AUTH, json=UPDATE), 200, saved)
                self.assertIsNone(state.v2_provider)
                self.assertFalse(client.get("/v1/guard/capabilities", headers=AUTH).json()["provider_ready"])
                self.check(client.put(URL, headers=AUTH, json={"revision": 0, "draft": DRAFT}),
                           409, "v2 profile revision conflict")
                self.check(client.get(URL, headers=AUTH), 200, saved)
                state.v2_provider = provider = object()
                update = {"revision": 1, "draft": DRAFT}
                self.check(client.put(URL, headers=AUTH, json=update), 200, {**saved, "revision": 2, "draft": DRAFT})
                self.assertIs(state.v2_provider, provider)
                build.assert_not_called()
        self.assertIsNone(main._state)
        with runtime() as client:
            self.check(client.get(URL, headers=AUTH), 200, INITIAL)

    def test_auth_before_read(self):
        with runtime() as client, patch.object(Request, "stream") as stream:
            for headers in ({}, {"Authorization": "Bearer other"}, list(AUTH.items()) * 2):
                self.check(client.get(URL, headers=headers), 401, "unauthorized")
                self.check(client.put(URL, headers=headers, json=UPDATE), 401, "unauthorized")
            stream.assert_not_called()
        with runtime(key=" ") as client:
            self.check(client.get(URL, headers=AUTH), 503, "v2 profile unavailable")
            self.check(client.put(URL, headers=AUTH, json=UPDATE), 503, "v2 profile unavailable")

    def test_other_modes_keep_templates(self):
        for mode in ("rules_only", "template_only"):
            with runtime(mode) as client:
                self.assertFalse(hasattr(main._require_state(), "v2_profiles"))
                self.check(client.get(URL, headers=AUTH), 503, "v2 profile unavailable")
                self.check(client.put(URL, headers=AUTH, json=UPDATE), 503, "v2 profile unavailable")
                response = client.post("/v1/guard/templates/check", headers=AUTH, json={"digests": ["0" * 64]})
                self.assertEqual(response.json(), {"action": "allow", "tier": "TEMPLATE"})

    def test_strict_redacted_requests(self):
        with runtime() as client:
            for headers in (AUTH, {**AUTH, "Content-Type": "text/plain"},
                            {**AUTH, "Content-Type": "application/json; charset=utf-16"},
                            list(JSON.items()) + [("Content-Type", "application/json")],
                            {**JSON, "Content-Encoding": "gzip"}):
                self.check(client.put(URL, headers=headers, content=RAW), 400, "invalid v2 profile request")
            for body in (b"", b"[]", b"\xff", b"[" * 2000, RAW + b"{}",
                         b'{"revision":0,' + RAW[1:],
                         RAW.replace(b'"model":', b'"mo\\u0064el":"private","model":'),
                         json.dumps({**UPDATE, "extra": "private"}).encode(),
                         json.dumps({**UPDATE, "revision": False}).encode(),
                         json.dumps({**UPDATE, "draft": {**DRAFT, "extra": "private"}}).encode(),
                         json.dumps({**UPDATE, "draft": {**DRAFT, "rpm_limit": 1.0}}).encode()):
                self.check(client.put(URL, headers=JSON, content=body), 400, "invalid v2 profile request")
            self.check(client.request("GET", URL, headers=JSON, content=RAW), 400, "invalid v2 profile request")
            self.check(client.get(URL, headers=AUTH), 200, INITIAL)

    def test_stream_limit(self):
        full = RAW.ljust(8192)

        async def chunks(_request):
            yield full
            yield b" "
            self.fail("read beyond limit")

        with runtime() as client:
            self.check(client.put(URL, headers=JSON, content=full + b" "), 400, "invalid v2 profile request")
            with patch.object(Request, "stream", chunks):
                self.check(client.put(URL, headers=JSON, content=iter([RAW])), 400, "invalid v2 profile request")
            self.assertEqual(client.put(URL, headers=JSON, content=full).status_code, 200)

    def test_store_errors_are_redacted(self):
        with runtime() as client:
            store = main._require_state().v2_profiles
            with patch.object(store, "snapshot", side_effect=RuntimeError("private")):
                self.check(client.get(URL, headers=AUTH), 503, "v2 profile unavailable")
            with patch.object(store, "save", side_effect=OSError("private")):
                self.check(client.put(URL, headers=AUTH, json=UPDATE), 503, "v2 profile unavailable")
