"""In-process template checks using synthetic digests and no model startup."""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from fastapi.testclient import TestClient

_SIDECAR_ROOT = Path(__file__).resolve().parent.parent
if str(_SIDECAR_ROOT) not in sys.path:
    sys.path.insert(0, str(_SIDECAR_ROOT))

from app import main
from app.blocked_templates import TEMPLATE_GROUPS


ROUTE = "/v1/guard/templates/check"
DIGEST = "0123456789abcdef" * 4
OTHER = "b" * 64


class TestSidecarStartup(unittest.TestCase):
    def setUp(self) -> None:
        settings = SimpleNamespace(
            api_key="", lru_max_entries=10, lru_ttl_seconds=60, stats_log_interval_seconds=60,
            l1b_workers=1, l1b_omp_threads=1, bge_model_dir="synthetic", qwen_model_dir="synthetic",
        )
        self.bge = Mock()
        self.qwen = Mock()
        modules = {"app.l1a_bge": self.bge, "app.l1b_qwen_guard": self.qwen}
        self.enterContext(patch.dict(sys.modules, modules))
        self.enterContext(patch.dict(os.environ))
        self.enterContext(patch.object(main, "load_settings", return_value=settings))

    def test_template_only(self) -> None:
        os.environ["GUARD_TEMPLATE_ONLY"] = "true"
        with patch.object(main, "_load_and_warmup_sync") as warmup, TestClient(main.app) as client:
            health = client.get("/health")
            self.assertEqual(health.status_code, 200)
            self.assertEqual(health.json(), {
                "status": "ok", "templates_ready": True, "models_loaded": False, "version": "1.2.1",
            })
            self.assertEqual(client.post(ROUTE, json={"digests": [DIGEST]}).status_code, 200)
            self.assertEqual(client.get("/metrics").json()["in_flight_l1b"], 0)
            response = client.post("/v1/guard/check", json={})
            self.assertEqual(response.status_code, 503)
            self.assertIn("template-only", response.json()["detail"])
        warmup.assert_not_called()
        self.bge.L1ABgeClassifier.assert_not_called()
        self.qwen.L1BQwenGuard.assert_not_called()

    def test_default_loads_and_warms_models(self) -> None:
        os.environ.pop("GUARD_TEMPLATE_ONLY", None)
        with TestClient(main.app) as client:
            health = client.get("/health")
            self.assertEqual(health.status_code, 200)
            self.assertTrue(health.json()["models_loaded"])
            self.assertTrue(health.json()["templates_ready"])
        for model in (self.bge.L1ABgeClassifier.return_value, self.qwen.L1BQwenGuard.return_value):
            model.load.assert_called_once()
            model.warmup.assert_called_once()
        self.qwen.L1BQwenGuard.return_value.shutdown.assert_called_once()


class TestTemplateCheck(unittest.TestCase):
    def setUp(self) -> None:
        # Only /metrics needs cache size and in-flight counts. Model and cache operations are absent.
        self.state = SimpleNamespace(
            settings=SimpleNamespace(api_key="synthetic", lru_max_entries=10, l1b_workers=1, l1b_omp_threads=1),
            metrics=main.SidecarMetrics(),
            models_loaded=False,
            cache=SimpleNamespace(size=Mock(return_value=0)),
            l1b=SimpleNamespace(in_flight=0),
        )
        self.match = Mock(return_value=False)
        self.scan = Mock(side_effect=AssertionError("unexpected L0 call"))
        mocks = patch.multiple(main, _state=self.state, match_template=self.match, scan_l0=self.scan)
        mocks.start()
        self.addCleanup(mocks.stop)
        # TestClient only runs the model-loading lifespan when used as a context manager.
        self.client = TestClient(main.app)
        self.addCleanup(self.client.close)
        self.client.headers["Authorization"] = "Bearer synthetic"

    def test_decisions_bypass_pipeline_and_have_independent_metrics(self) -> None:
        self.match.side_effect = [True, False]
        digests = [DIGEST, OTHER]
        for action in ("block", "allow"):
            response = self.client.post(ROUTE, json={"digests": digests})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json(), {"action": action, "tier": "TEMPLATE"})

        self.assertEqual(self.match.call_args_list, [call(digests), call(digests)])
        self.scan.assert_not_called()
        self.state.cache.size.assert_not_called()
        metrics = self.client.get("/metrics").json()
        self.assertEqual(metrics["template_checks"], 2)
        self.assertEqual(metrics["template_blocks"], 1)
        self.assertEqual(metrics["template_groups"], TEMPLATE_GROUPS)
        self.assertEqual(metrics["total_requests"], 0)
        self.assertEqual(metrics["cache_hits"], 0)
        for tier in ("l0", "l1a", "l1b"):
            self.assertEqual(metrics["tiers"][tier]["calls"], 0)

    def test_bearer_auth(self) -> None:
        del self.client.headers["Authorization"]
        for headers in ({}, {"Authorization": "Bearer incorrect"}):
            response = self.client.post(ROUTE, headers=headers, json={"digests": [DIGEST]})
            self.assertEqual(response.status_code, 401)
        self.match.assert_not_called()
        self.assertEqual(self.state.metrics.template_checks, 0)

        self.state.settings.api_key = ""
        response = self.client.post(ROUTE, json={"digests": [DIGEST]})
        self.assertEqual(response.status_code, 200)
        self.match.assert_called_once_with([DIGEST])

    def test_invalid_input_is_rejected_without_echo(self) -> None:
        invalid = [DIGEST.upper(), DIGEST[:-1], DIGEST + "0", DIGEST + "\n", "g" * 64, 1, None, "synthetic text"]
        bodies = [{}, {"digests": []}, {"digests": DIGEST}, {"digests": [DIGEST], "text": "synthetic text"}]
        bodies.extend({"digests": [DIGEST, value]} for value in invalid)
        for body in bodies:
            with self.subTest(body=body):
                response = self.client.post(ROUTE, json=body)
                self.assertEqual(response.status_code, 422)
                self.assertEqual(response.json(), {"detail": "invalid template digests"})
        response = self.client.post(ROUTE, content=b'{"digests":["synthetic text"')
        self.assertEqual(response.status_code, 422)
        self.assertNotIn("synthetic text", response.text)
        self.match.assert_not_called()
        self.assertEqual(self.state.metrics.template_checks, 0)
        self.assertEqual(self.state.metrics.template_blocks, 0)


if __name__ == "__main__":
    unittest.main()
