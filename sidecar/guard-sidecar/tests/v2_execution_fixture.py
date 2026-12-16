"""Offline lifespan bridge for TestGuardV2ExecutionLoopback; only supplier I/O is mocked."""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import TCPServer
from unittest.mock import patch


def main():
    os.environ.clear()
    token = input()
    keys = Path(sys.argv[1])
    disabled_key, active_key = keys.read_text(encoding="utf-8").splitlines()
    assert disabled_key != active_key
    os.environ.update(GUARD_RUNTIME_MODE="v2", GUARD_V2_EXTERNAL_ENABLED="true",
                      GUARD_V2_KEYS_FILE=str(keys), PROMPT_FILTER_SIDECAR_API_KEY=token)
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

    # The bridge only accepts connections. Even a lost transport injection must
    # not resolve a hostname or establish any outbound connection.
    def offline(event, args):
        if event in ("socket.connect", "socket.getaddrinfo", "socket.gethostbyname"):
            raise SystemExit("outbound network disabled")
        if event == "import" and args[0] == "app.l1b_qwen_guard":
            raise SystemExit("unexpected model import")

    sys.addaudithook(offline)
    import httpx
    from fastapi.testclient import TestClient
    from app import main as sidecar
    from app.moderation.openai_http import OpenAIHTTPPool

    texts = ["The sky is blue today.", "calendar fixture", "marigold fixture", "iris fixture", "violet fixture"]
    calls = []

    def supplier(request):
        calls.append(None)  # Count even malformed attempts swallowed by the sender.
        assert request.method == "POST" and str(request.url) == "https://api.openai.com/v1/moderations"
        assert request.headers["authorization"] == "Bearer " + active_key
        text = texts[len(calls) - 1]
        assert json.loads(request.content) == {"model": "omni-moderation-latest",
                                               "input": [{"type": "text", "text": text}]}
        calls[-1] = text
        if text == texts[3]:
            return httpx.Response(200, json={"results": [], "private": active_key + text})
        if text == texts[4]:
            return httpx.Response(503, json={"error": active_key + text})
        return httpx.Response(200, json={"results": [{"flagged": text == texts[2]}]})

    transport = httpx.MockTransport(supplier)
    construct = OpenAIHTTPPool.from_file

    def injected(path):
        assert path == str(keys)
        return construct(path, transport=transport)

    class StrictServer(TCPServer):
        def handle_error(self, request, client_address):
            raise SystemExit("unexpected execution exchange")

        def handle_timeout(self):
            raise SystemExit("missing execution exchange")

    class Bridge(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def forward(self):
            assert (self.command, self.path) == (method, "/v1/guard/v2/" + route)
            assert self.headers["authorization"] == "Bearer " + token
            assert "X-Admin-Key" not in self.headers
            size = int(self.headers.get("Content-Length", "0"))
            assert 0 <= size <= 8192
            body = self.rfile.read(size)
            if route == "check":
                payload = json.loads(body)
                assert payload["rules"] == "observe" and payload["business"] == "off"
            response = client.request(method, self.path, headers=dict(self.headers), content=body)
            assert response.status_code == expected_status and calls == texts[:count]
            if route == "check":
                reply = response.json()
                assert reply["request_id"] == payload["request_id"]
                assert reply["coverage"]["text"] == {2: "pass", 3: "violation", 4: "missing", 5: "missing"}[count]
                if count == 5:
                    assert reply["unavailable"] == "provider"
                else:
                    assert "unavailable" not in reply
            if route == "slots":
                assert response.headers["cache-control"] == "no-store"
            assert (state.v2_provider is not None) == (count > 0)
            assert all(s.encode() not in response.content for s in [disabled_key, active_key, token, str(keys), *texts])
            self.send_response(response.status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response.content)))
            self.end_headers()
            self.wfile.write(response.content)

        do_GET = do_PUT = do_POST = forward

    # Unexpected legacy calls, retries, or extra probes break the sequence.
    steps = [
        ("PUT", "profile", 0, 200),
        ("GET", "slots", 0, 200), ("POST", "slots", 0, 200),
        ("POST", "slots", 0, 409), ("GET", "slots", 0, 200),
        ("GET", "profile", 0, 200), ("POST", "activate", 1, 200),
        ("POST", "check", 2, 200), ("POST", "check", 3, 200), ("POST", "check", 4, 200),
        ("POST", "check", 5, 200),
        ("GET", "slots", 5, 200), ("POST", "slots", 5, 200),
        ("GET", "slots", 5, 200), ("GET", "status", 5, 200),
    ]
    with patch.object(OpenAIHTTPPool, "from_file", side_effect=injected) as factory, \
            patch.object(transport, "aclose", wraps=transport.aclose) as close:
        with TestClient(sidecar.app, client=("127.0.0.1", 50000), follow_redirects=False) as client:
            state = sidecar._require_state()
            assert state.mode == "v2" and state.v2_provider is None and not calls
            with StrictServer(("127.0.0.1", 0), Bridge) as server:
                server.timeout = 8
                print(server.server_address[1], flush=True)
                for method, route, count, expected_status in steps:
                    server.handle_request()
            assert state.l1b is None and not state.models_loaded
        factory.assert_called_once_with(str(keys))
        close.assert_awaited_once()
        assert calls == texts


if __name__ == "__main__":
    main()
