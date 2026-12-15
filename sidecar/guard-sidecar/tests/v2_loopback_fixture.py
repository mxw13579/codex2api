"""Single-run loopback bridge for TestGuardV2Loopback (no ASGI server dependency)."""

import json
import os
from pathlib import Path
import sys
from http.server import BaseHTTPRequestHandler
from socketserver import TCPServer


def main():
    os.environ.clear()
    token = input()
    pngs = (input(), input())
    assert pngs[0] != pngs[1]
    os.environ.update(GUARD_RUNTIME_MODE="v2", PROMPT_FILTER_SIDECAR_API_KEY=token)
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    forbidden = "app.l1b_qwen_guard"
    attempts = []

    class NoQwen:
        def find_spec(self, fullname, path, target=None):
            if fullname == forbidden:
                attempts.append(fullname)
                raise ImportError("unexpected model import")

    sys.meta_path.insert(0, NoQwen())
    from fastapi.testclient import TestClient
    from app import main as sidecar
    from app.moderation import ModerationProvider, ProjectLimits, ProjectPool, ProviderReply

    from app.moderation.openai_compat import OpenAIModerationTransport
    from app.moderation.slots import SlotTransport
    from app.v2_profile import V2ProfileStore

    images = (b"\x00\xff", b"\x80\x01")
    cases = {
        "absent": None,
        "pass": ProviderReply(200, False),
        "flag": ProviderReply(200, True),
        "mixed": ProviderReply(200, False, (False, False)),
        "partial": ProviderReply(200, False, (False, None)),
        "image-flag": ProviderReply(200, False, (None, True)),
    }
    calls = 0

    async def send(item):
        nonlocal calls
        calls += 1
        assert case in item.text
        assert item.images == (images if cases[case].image_flags else ())
        return cases[case]

    pool = ProjectPool({"fixture": ProjectLimits(1, 20, 5)})
    provider = ModerationProvider(pool, "fixture", send, timeout_s=1)
    requests = 0
    chain_requests = 0
    sent = []
    media_cases = ("png-responses", "png-chat", "png-messages", "png-short")
    media_requests = 0
    media_sent = []

    async def mock_send(payload):
        if case in media_cases:
            media_sent.append(payload)
            # Omit the last image verdict despite a successful HTTP response.
            count = 2 if case == "png-short" else 3
            return 200, {"results": [{"flagged": False} for _ in range(count)]}
        sent.append(payload)
        if case == "slot-pass":
            return 200, {"results": [{"flagged": False}]}
        return 429, {"error": "fixture-private-error"}

    slots = SlotTransport([OpenAIModerationTransport(mock_send, model=name)
                           for name in ("fixture-a", "fixture-b")])
    shared = ProjectPool({"fixture-private": ProjectLimits(1, 20, 4.5)}, clock=lambda: 100.0)
    chain = ModerationProvider(shared, "fixture-private", slots, timeout_s=1)

    def check_status(checked, dispatched, missing, cooldown):
        response = client.get("/v1/guard/v2/status", headers={"Authorization": "Bearer " + token})
        assert response.status_code == 200
        # Exact allowlist, including values: no input, project, slot or error details.
        expected = {
            "protocol": "guard-v2", "policy_version": "local-v2-1", "mode": "v2",
            "provider_ready": True, "requests": 6 + checked, "provider_calls": 5 + dispatched,
            "incomplete": 3 + missing, "violations": 2,
            "quota": {"configured": True, "in_flight": 0, "max_concurrent": 1,
                      "rpm_limit": 20, "rpm_used": dispatched, "cooldown_seconds": cooldown},
        }
        assert json.dumps(response.json(), sort_keys=True) == json.dumps(expected, sort_keys=True)

    class Bridge(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            nonlocal requests, chain_requests, media_requests
            if case in media_cases:
                media_requests += 1
            elif case in cases:
                requests += 1
            else:
                chain_requests += 1
            size = int(self.headers["Content-Length"])
            assert 0 < size <= 8192
            body = self.rfile.read(size)
            assert json.loads(body)["request_id"] == "fixture-" + case
            before = calls
            response = client.post(self.path, content=body, headers=dict(self.headers))
            if case in cases:
                assert calls - before == int(cases[case] is not None)
            result = response.json()
            if case in ("absent", "slot-429", "slot-cooldown"):
                assert result["unavailable"] == "provider"
                assert result["coverage"]["text"] == "missing"
            else:
                assert "unavailable" not in result
            self.send_response(response.status_code)
            self.send_header("Content-Type", response.headers["content-type"])
            self.send_header("Content-Length", str(len(response.content)))
            self.end_headers()
            self.wfile.write(response.content)

    with TestClient(sidecar.app, follow_redirects=False) as client:
        state = sidecar._require_state()
        assert state.mode == "v2" and state.v2_provider is None
        # TCPServer avoids HTTPServer's reverse hostname lookup on bind.
        with TCPServer(("127.0.0.1", 0), Bridge) as server:
            server.timeout = 8
            print(server.server_address[1], flush=True)
            for case, reply in cases.items():
                state.v2_provider = provider if reply else None
                server.handle_request()
            state.v2_provider = chain
            assert client.get("/v1/guard/v2/status").status_code == 401
            check_status(0, 0, 0, 0)
            for case, model, dispatched, missing, cooldown in (
                ("slot-pass", "fixture-a", 1, 0, 0),
                ("slot-429", "fixture-b", 2, 1, 5),
                ("slot-cooldown", None, 2, 2, 5),
            ):
                server.handle_request()
                assert len(sent) == dispatched
                if model:
                    assert sent[-1] == {"model": model, "input": [{"type": "text", "text": "日历示例 " + case}]}
                check_status(chain_requests, dispatched, missing, cooldown)

            state.v2_provider = None
            state.v2_profiles = V2ProfileStore(senders=(mock_send,))
            path = "/v1/guard/v2/profile"
            headers = {"Authorization": "Bearer " + token}
            initial = client.get(path, headers=headers)
            assert initial.status_code == 200
            draft = initial.json()["draft"]
            assert initial.json() == {"revision": 0, "configured": False, "available_slots": 1, "draft": draft}
            draft["rpm_limit"] = 10
            saved = client.put(path, headers=headers, json={"revision": 0, "draft": draft})
            assert saved.status_code == 200
            assert saved.json() == {"revision": 1, "configured": True, "available_slots": 1, "draft": draft}
            assert state.v2_provider is None
            state.v2_provider = state.v2_profiles.build_provider()
            for index, case in enumerate(media_cases, 1):
                server.handle_request()
                # Outside the transport: a swallowed assertion must not satisfy png-short.
                assert len(media_sent) == index
                inputs = [{"type": "text", "text": "图文 " + case}]
                inputs.extend({"type": "image_url", "image_url": {"url": "data:image/png;base64," + data}}
                              for data in pngs)
                assert media_sent[-1] == {"model": "omni-moderation-latest", "input": inputs}
        assert state.l1b is None and not state.models_loaded
    assert not attempts and forbidden not in sys.modules
    print(requests, calls, chain_requests, len(sent), media_requests, len(media_sent), flush=True)


if __name__ == "__main__":
    main()
