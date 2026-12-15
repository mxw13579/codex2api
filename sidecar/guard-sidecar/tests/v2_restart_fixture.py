"""One FastAPI lifespan per process for TestGuardV2RestartLoopback."""

import os
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import TCPServer
import sys


def main():
    os.environ.clear()
    token = input()
    database = Path(sys.argv[1])
    assert database.is_absolute()
    os.environ.update(GUARD_RUNTIME_MODE="v2", GUARD_V2_PROFILE_DB=str(database),
                      PROMPT_FILTER_SIDECAR_API_KEY=token)
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

    class NoModel:
        def find_spec(self, fullname, path, target=None):
            if fullname == "app.l1b_qwen_guard":
                raise RuntimeError("unexpected model import")

    sys.meta_path.insert(0, NoModel())
    from fastapi.testclient import TestClient
    from app import main as sidecar

    class Bridge(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def forward(self):
            assert self.command == expected and self.path == "/v1/guard/v2/profile"
            size = int(self.headers.get("Content-Length", "0"))
            assert 0 <= size <= 4096
            response = client.request(self.command, self.path, headers=dict(self.headers),
                                      content=self.rfile.read(size))
            assert database.name.encode() not in response.content
            assert str(database.parent).encode() not in response.content
            assert state.v2_provider is None
            self.send_response(response.status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response.content)))
            self.end_headers()
            self.wfile.write(response.content)

        do_GET = do_PUT = forward

    methods = {"save": ("GET", "PUT"), "restore": ("GET", "PUT", "GET")}[sys.argv[2]]
    with TestClient(sidecar.app, follow_redirects=False) as client:
        state = sidecar._require_state()
        assert state.mode == "v2" and state.v2_provider is None
        with TCPServer(("127.0.0.1", 0), Bridge) as server:
            server.timeout = 5
            print(server.server_address[1], flush=True)
            for expected in methods:
                server.handle_request()
        status = client.get("/v1/guard/v2/status", headers={"Authorization": "Bearer " + token})
        assert status.status_code == 200 and status.json()["provider_ready"] is False
        assert state.l1b is None and not state.models_loaded and database.is_file()


if __name__ == "__main__":
    main()
