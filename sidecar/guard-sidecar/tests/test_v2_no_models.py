"""Exercise the real V2 ASGI lifespan in a clean interpreter, without sockets."""

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


BLOCKED = {
    "app.template_cache", "app.l1a_bge", "app.l1b_qwen_guard", "transformers", "huggingface_hub",
    "tokenizers", "safetensors", "onnx", "onnxruntime", "torch", "tensorflow",
    "sentence_transformers", "numpy", "modelscope", "qwen_vl_utils", "vllm",
}


def probe():
    attempts = []

    class ImportGuard:
        def find_spec(self, fullname, path=None, target=None):
            if fullname in BLOCKED:
                attempts.append(fullname)
                raise ImportError(fullname)

    def prevent_download(event, args):
        if event in {"socket.connect", "socket.getaddrinfo", "socket.sendto",
                     "urllib.Request", "subprocess.Popen", "os.system", "os.posix_spawn"}:
            attempts.append(event)
            raise PermissionError(event)

    sys.meta_path.insert(0, ImportGuard())
    sys.addaudithook(prevent_download)
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from fastapi.testclient import TestClient
    from app import main

    payload = {
        "protocol": "guard-v2", "policy_version": "local-v2-1", "request_id": "fixture-1",
        "rules": "observe", "business": "observe",
        "segments": [{"source": "current_user", "text": "日历示例"}],
        "images": ["R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw=="],
    }
    with TestClient(main.app, follow_redirects=False) as client:
        response = client.post("/v1/guard/v2/check", json=payload,
                               headers={"Authorization": "Bearer fixture-internal"})
        assert response.status_code == 200, response.status_code
        result = response.json()
        assert not hasattr(main._require_state(), 'cache')
        for key in ("protocol", "policy_version", "request_id"):
            assert result[key] == payload[key], key
        coverage = result["coverage"]
        for key in ("text", "images", "business"):
            assert coverage[key] == "missing", key
        assert type(coverage["images_covered"]) is int and coverage["images_covered"] == 0
    # Check after shutdown, including attempts swallowed by optional imports or fallbacks.
    assert not attempts, attempts
    assert not BLOCKED.intersection(sys.modules)


class V2NoModelsTest(unittest.TestCase):
    def test_lifespan_without_provider(self):
        with tempfile.TemporaryDirectory() as home:
            child = subprocess.run(
                [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--probe"],
                cwd=home, env={"HOME": home, "TMPDIR": home, "GUARD_RUNTIME_MODE": "v2",
                               "PROMPT_FILTER_SIDECAR_API_KEY": "fixture-internal"},
                capture_output=True, text=True, timeout=20,
            )
        self.assertEqual(child.returncode, 0, child.stderr)
        self.assertIn("probe complete", child.stdout.splitlines())


if __name__ == "__main__":
    if sys.argv[1:] == ["--probe"]:
        probe()
        print("probe complete")
    else:
        unittest.main()
