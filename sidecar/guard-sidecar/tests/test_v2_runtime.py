import json
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from starlette.requests import Request

from app import main


URL = "/v1/guard/v2/check"
AUTH = {"Authorization": "Bearer fixture-internal"}
PAYLOAD = {
    "protocol": "guard-v2", "policy_version": "local-v2-1", "request_id": "fixture-1",
    "rules": "observe", "business": "observe",
    "segments": [{"source": "current_user", "text": "日历示例"}], "images": ["YQ=="],
}


class V2RuntimeTest(unittest.TestCase):
    def start(self, mode="v2", key="fixture-internal"):
        env = {"GUARD_RUNTIME_MODE": mode, "PROMPT_FILTER_SIDECAR_API_KEY": key}
        self.enterContext(patch("os.getenv", side_effect=env.get))
        return self.enterContext(TestClient(main.app))

    def test_auth_before_body(self):
        client = self.start()
        with patch.object(Request, "stream", side_effect=AssertionError):
            for headers in ({}, {"Authorization": "Bearer other"}, list(AUTH.items()) * 2):
                self.assertEqual(client.post(URL, headers=headers, content=b"{").status_code, 401)

    def test_no_key(self):
        client = self.start(key="  ")
        self.assertEqual(client.post(URL, headers=AUTH, json=PAYLOAD).status_code, 503)
        self.assertEqual(client.get("/v1/guard/capabilities", headers=AUTH).status_code, 503)

    def test_non_v2(self):
        client = self.start(mode="rules_only")
        self.assertEqual(client.post(URL, headers=AUTH, json=PAYLOAD).status_code, 503)

    def test_no_models_templates_and_missing_coverage(self):
        client = self.start()
        self.assertIsNone(main._require_state().v2_provider)
        self.assertFalse(client.get("/health").json()["models_loaded"])
        caps = client.get("/v1/guard/capabilities", headers=AUTH).json()
        self.assertEqual(caps["mode"], "v2")
        self.assertTrue(caps["templates_ready"] and caps["rules_ready"])
        for key in ("bge_ready", "qwen_ready", "legacy_check_ready", "provider_ready", "image_input_ready"):
            self.assertFalse(caps[key])
        for path in ("/v1/guard/check", "/v1/guard/cache/clear"):
            self.assertEqual(client.post(path, headers=AUTH, json={}).status_code, 404)
        template = client.post("/v1/guard/templates/check", headers=AUTH, json={"digests": ["0" * 64]})
        self.assertEqual(template.json(), {"action": "allow", "tier": "TEMPLATE"})
        response = client.post(URL, headers=AUTH, json=PAYLOAD)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["unavailable"], "provider")
        coverage = response.json()["coverage"]
        for key in ("business", "text", "images"):
            self.assertEqual(coverage[key], "missing")
        self.assertEqual(coverage["images_covered"], 0)

    def test_injected_provider(self):
        client = self.start()
        provider = AsyncMock()
        provider.check.return_value = SimpleNamespace(text_verdict="pass", images_verdict="violation", images_covered=1)
        main._require_state().v2_provider = provider
        caps = client.get("/v1/guard/capabilities", headers=AUTH).json()
        self.assertTrue(caps["provider_ready"] and caps["image_input_ready"])
        coverage = client.post(URL, headers=AUTH, json=PAYLOAD).json()["coverage"]
        self.assertEqual((coverage["text"], coverage["images"]), ("pass", "violation"))
        provider.check.assert_awaited_once()

    def test_invalid_input_is_redacted(self):
        client = self.start()
        raw = json.dumps(PAYLOAD).encode()
        for body in (b"\xff", b"[]", b"[" * 2000, raw.replace(b"local-v2-1", b"other"),
                     b'{"protocol":"private",' + raw[1:],
                     raw.replace(b'"text":', b'"te\\u0078t":"private","text":')):
            response = client.post(URL, headers=AUTH, content=body)
            self.assertEqual(response.status_code, 422)
            self.assertEqual(response.json(), {"detail": "invalid v2 request"})

    def test_wire_limit(self):
        client = self.start()
        body = json.dumps(PAYLOAD).encode().ljust(8 * 1024 * 1024)
        self.assertEqual(client.post(URL, headers=AUTH, content=body).status_code, 200)
        self.assertEqual(client.post(URL, headers=AUTH, content=body + b" ").status_code, 413)

        async def chunks(_request):
            yield body
            yield b" "
            self.fail("read past the body limit")

        with patch.object(Request, "stream", chunks):
            self.assertEqual(client.post(URL, headers=AUTH, content=b"{}").status_code, 413)

    def test_internal_failure_is_redacted(self):
        client = self.start()
        with patch("app.v2_pipeline.evaluate_v2", side_effect=RuntimeError("private")):
            response = client.post(URL, headers=AUTH, json=PAYLOAD)
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {"detail": "v2 check unavailable"})
