import sys
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import main
from app.config import Settings
from app.l0_scanner import GuardVerdict, L0ScanResult


CAPS = "/v1/guard/capabilities"
RULES = "/v1/guard/rules/check"
LEGACY = "/v1/guard/check"


class TestCapabilities(unittest.TestCase):
    def start(self, settings):
        self.enterContext(patch.object(main, "load_settings", return_value=settings))
        return self.enterContext(TestClient(main.app))

    def test_rules_without_model_modules(self):
        self.enterContext(patch.dict(sys.modules, {"app.l1a_bge": None, "app.l1b_qwen_guard": None}))
        client = self.start(Settings(runtime_mode="rules_only"))
        health = client.get("/health")
        self.assertEqual(health.status_code, 200)
        self.assertFalse(health.json()["models_loaded"])
        caps = client.get(CAPS).json()
        self.assertEqual(caps["mode"], "rules_only")
        self.assertTrue(caps["rules_ready"] and caps["templates_ready"])
        for key in ("legacy_check_ready", "bge_ready", "qwen_ready", "provider_ready", "image_input_ready"):
            self.assertFalse(caps[key])
        self.assertEqual(client.post(LEGACY, json={"text": "hello"}).status_code, 404)
        for text in ("继续", "Describe a green garden in spring."):
            result = client.post(RULES, json={"text": text, "structure": {"has_image": True}}).json()
            self.assertNotIn("action", result)
            self.assertFalse(result["complete"])
            self.assertEqual(result["rules"], "executed")
            self.assertEqual(result["rule_signal"], "none")
            for key in ("business_model", "safety_model", "provider"):
                self.assertEqual(result[key], "not_executed")
            for key in ("text_safety", "image_safety"):
                self.assertEqual(result[key], "not_covered")
        metrics = client.get("/metrics").json()
        self.assertEqual(metrics["tiers"]["l0"]["calls"], 2)
        self.assertEqual(metrics["l0_allows"], 0)
        self.assertEqual(metrics["cache_size"], 0)

    def test_rule_signal_is_not_an_overall_decision(self):
        client = self.start(Settings(runtime_mode="rules_only"))
        verdict = GuardVerdict("block", 90, 1.0, ["synthetic"])
        with patch.object(main, "scan_l0", return_value=L0ScanResult(verdict, False, False)):
            result = client.post(RULES, json={"text": "garden"}).json()
        self.assertEqual(result["rule_signal"], "block")
        self.assertEqual(result["categories"], ["synthetic"])
        self.assertFalse(result["complete"])
        self.assertEqual(client.get("/metrics").json()["l0_blocks"], 1)

    def test_validation_and_auth(self):
        client = self.start(Settings(runtime_mode="rules_only", api_key="synthetic", max_text_chars=10))
        self.assertEqual(client.get(CAPS).status_code, 401)
        self.assertEqual(client.post(RULES, json={}).status_code, 401)
        client.headers["Authorization"] = "Bearer synthetic"
        self.assertEqual(client.get(CAPS).status_code, 200)
        invalid = client.post(RULES, json={"text": "garden", "extra": "synthetic"})
        self.assertEqual(invalid.status_code, 422)
        self.assertNotIn("synthetic", invalid.text)
        self.assertEqual(client.post(RULES, json={"text": "a" * 11}).status_code, 413)
        self.assertEqual(client.get("/metrics").json()["tiers"]["l0"]["calls"], 0)

    def test_removed_route_does_not_echo_input(self):
        client = self.start(Settings(runtime_mode="rules_only"))
        response = client.post(LEGACY, json={"text": ["synthetic orchid"]})
        self.assertEqual(response.status_code, 404)
        self.assertNotIn("orchid", response.text)

    def test_template_only(self):
        client = self.start(Settings(runtime_mode="template_only"))
        caps = client.get(CAPS).json()
        self.assertTrue(caps["templates_ready"])
        self.assertFalse(caps["rules_ready"] or caps["legacy_check_ready"])
        self.assertEqual(client.post(RULES, json={"text": "garden"}).status_code, 503)
        self.assertEqual(client.post(LEGACY, json={"text": "garden"}).status_code, 404)

    def test_default_never_loads_models_or_cache(self):
        client = self.start(Settings())
        caps = client.get(CAPS).json()
        self.assertEqual(caps["mode"], "template_only")
        self.assertFalse(caps["legacy_check_ready"] or caps["bge_ready"] or caps["qwen_ready"])
        self.assertFalse(hasattr(main._require_state(), "cache"))
        for path in (LEGACY, "/v1/guard/cache/clear"):
            self.assertEqual(client.post(path, json={}).status_code, 404)
            self.assertNotIn(path, main.app.openapi()["paths"])

    def test_legacy_mode_rejected(self):
        with self.assertRaises(ValueError):
            self.start(Settings(runtime_mode="legacy"))
        self.assertIsNone(main._state)

    def test_unknown_mode_rejected(self):
        with self.assertRaises(ValueError):
            main.SidecarState(Settings(runtime_mode="unknown"))
