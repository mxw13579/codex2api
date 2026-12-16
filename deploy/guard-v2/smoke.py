"""Optional external-review compatibility only; use local_smoke.py for the gateway-only release."""

import argparse
from contextlib import closing, ExitStack
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

HOST = "127.0.0.1"
SANDBOX = "/usr/bin/sandbox-exec"
SIDECAR = Path(__file__).resolve().parents[2] / "sidecar/guard-sidecar"

# Run the actual ASGI import/lifespan. Only the last HTTPX transport method is
# replaced, in this interpreter only. A bad mock exchange must not pass as a 503.
ASGI = '''
import json, os, sys
from pathlib import Path
from unittest.mock import patch
import httpx, uvicorn

sys.path.insert(0, sys.argv[1])
active = Path("fixture.keys").read_text().splitlines()[1]
texts = iter(["The sky is blue today.", "marigold fixture", "violet fixture"])

async def supplier(self, request):
    text = next(texts, None)
    try:
        if (not text or request.method != "POST"
                or str(request.url) != "https://api.openai.com/v1/moderations"
                or request.headers["authorization"] != "Bearer " + active
                or json.loads(request.content) != {"model": "omni-moderation-latest",
                    "input": [{"type": "text", "text": text}]}):
            raise ValueError
    except Exception:
        os._exit(71)
    if text == "violet fixture":
        return httpx.Response(503, json={"error": "synthetic outage"})
    return httpx.Response(200, json={"results": [{"flagged": text == "marigold fixture"}]})

with patch.object(httpx.AsyncHTTPTransport, "handle_async_request", supplier):
    uvicorn.run("app.main:app", host="127.0.0.1", port=int(sys.argv[2]), workers=1,
                proxy_headers=False, access_log=False)
'''


def check(ok, label):
    if not ok:
        raise RuntimeError(label)


def exchange(port, path, headers=None, method="GET", data=None, expected=200):
    with closing(HTTPConnection(HOST, port, timeout=10)) as conn:
        conn.request(method, path, None if data is None else json.dumps(data),
                     {"Content-Type": "application/json", **(headers or {})})
        response = conn.getresponse()
        check(response.status == expected, f"{method} {path}: HTTP {response.status}, expected {expected}")
        if expected == 503:
            check(response.getheader("Retry-After") == "1", "missing retry hint")
        return json.loads(response.read())


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=12)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise RuntimeError("service shutdown timed out") from None


def start(stack, directory, name, port, command, env, peer=None):
    # Restrict even automatic gateway startup syncs, not just supplier calls.
    # No outbound permission at all for uvicorn. Never retry without Seatbelt.
    policy = f'''(version 1)
(allow default)
(deny network*)
(allow network-bind network-inbound (local tcp "localhost:{port}"))'''
    if peer is not None:
        policy += f'\n(allow network-outbound (remote tcp "localhost:{peer}"))'
    proc = subprocess.Popen([SANDBOX, "-p", policy, *command], env=env, cwd=directory,
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    stack.callback(stop, proc)
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        check(proc.poll() is None, f"{name} exited ({proc.returncode}); check sandbox and dependencies")
        try:
            health = exchange(port, "/health")
        except ConnectionRefusedError:
            time.sleep(0.1)
            continue
        if name == "uvicorn":
            check(health["models_loaded"] is False, "unexpected local model")
        else:
            check(health["total"] == 0, "gateway must have no upstream accounts")
        return proc
    raise RuntimeError(f"{name} readiness timeout")


def smoke(binary, directory, stack):
    with socket.socket() as gw, socket.socket() as sc:
        gw.bind((HOST, 0))
        sc.bind((HOST, 0))
        port, side = gw.getsockname()[1], sc.getsockname()[1]

    keys = directory / "fixture.keys"
    keys.write_text(secrets.token_hex(24) + "\n" + secrets.token_hex(24) + "\n")
    keys.chmod(0o400)
    common = dict(HOME=str(directory), TMPDIR=str(directory), PATH="/usr/bin:/bin",
                  PROMPT_FILTER_SIDECAR_API_KEY=secrets.token_hex(24))
    admin = secrets.token_hex(24)

    def gateway():
        env = dict(common, GODEBUG="netdns=go", CODEX_BIND=HOST, CODEX_PORT=str(port), ADMIN_SECRET=admin,
                   DATABASE_DRIVER="sqlite", DATABASE_PATH=str(directory / "gateway.sqlite"),
                   CACHE_DRIVER="memory", PROMPT_GUARD_V2_ENABLED="true",
                   PROMPT_GUARD_V2_SIDECAR_URL=f"http://{HOST}:{side}")
        return start(stack, directory, "gateway", port, [binary], env, peer=side)

    def sidecar():
        mode = keys.lstat().st_mode
        check(stat.S_ISREG(mode) and stat.S_IMODE(mode) == 0o400, "expected regular 0400 fixture file")
        env = dict(common, GUARD_RUNTIME_MODE="v2", GUARD_V2_EXTERNAL_ENABLED="true",
                   GUARD_V2_KEYS_FILE=str(keys), GUARD_V2_PROFILE_DB=str(directory / "profile.sqlite"))
        return start(stack, directory, "uvicorn", side,
                     [sys.executable, "-I", "-B", "-c", ASGI, SIDECAR, str(side)], env)

    def manage(route, method="GET", data=None):
        return exchange(port, "/api/admin/" + route, {"X-Admin-Key": admin}, method, data)

    def guard(route, method="GET", data=None):
        return manage("prompt-filter/guard-v2/" + route, method, data)

    def execution(active, action=None, degraded=0):
        want = dict(enabled=True, active=active, revision=int(active), rules="observe" if active else "off",
                    l1a=False, l1b="third_party", degraded=degraded)

        def verify(state):
            check(state == want and type(state["degraded"]) is int, "unexpected gateway execution state")

        if action:
            body = {"action": action}
            if active:
                body.update(revision=1, rules="observe", l1a=False, l1b="third_party")
            verify(guard("execution", "POST", body))
        verify(guard("execution"))

    server = sidecar()
    proxy = gateway()
    execution(False)
    business = manage("keys", "POST", {"name": "synthetic"})["key"]
    keyword = "orchid poster demo"
    advanced = dict(sidecar=dict(base_url=f"http://{HOST}:{side}"), template_block_enabled=True,
                    keyword_preblock=dict(mode="block", phrases=[keyword]))
    manage("settings", "PUT", dict(prompt_filter_enabled=True, prompt_filter_advanced_config=json.dumps(advanced)))

    def review(content, code):
        body = {"model": "gpt-5.5", "input": content}
        if code == "invalid_parameter":
            # Responses runs ValidateResponsesFunctionNames immediately AFTER
            # prompt inspection. Prove we got there without waiting for an account.
            body["tools"] = [{"type": "function", "name": ""}]
        status = 503 if code == "service_unavailable" else 400
        error = exchange(port, "/v1/responses", {"Authorization": "Bearer " + business},
                         "POST", body, status)["error"]
        check(error["code"] == code, f"expected {code} from /v1/responses")
        if code == "invalid_parameter":
            check(error["message"].startswith("Invalid 'tools[0].name': empty string."),
                  "did not reach post-review tool validation")
        elif code == "service_unavailable":
            check(error["message"] == "Prompt review temporarily unavailable. Please retry later.",
                  "expected incomplete review, not downstream unavailability")

    def local_misses(count):
        state = manage("prompt-filter/sidecar/status")
        check(state["source"] == "local" and state["enabled"] and state["healthy"]
              and state["sidecar"]["template_checks"] == count and state["sidecar"]["template_blocks"] == 0,
              "unexpected local template statistics")

    review("t" * 4096, "invalid_parameter")
    local_misses(1)
    metrics = exchange(side, "/metrics", {"Authorization": "Bearer " + common["PROMPT_FILTER_SIDECAR_API_KEY"]})
    check(metrics["template_checks"] == metrics["template_blocks"] == 0, "unexpected remote template call")
    review(keyword, "prompt_blocked")
    review("startup fixture", "invalid_parameter")

    initial = guard("profile")
    check(initial["revision"] == 0 and not initial["configured"], "expected empty profile")
    draft = dict(initial["draft"], slot_count=2, rpm_limit=37)
    saved = guard("profile", "PUT", dict(revision=0, draft=draft))
    check(saved == dict(revision=1, configured=True, available_slots=2, storage="sqlite", draft=draft),
          "profile or key mount mismatch")
    execution(False)
    check(not guard("status")["provider_ready"] and not any(s["calls"] for s in guard("slots")["slots"]),
          "save activated or probed provider")
    stop(server)
    server = sidecar()
    check(guard("profile") == saved and not guard("status")["provider_ready"], "profile restore")
    execution(False)
    print("PASS local template miss without RPC, keyword block, SQLite restore without activation, 0400 slots")

    pool = guard("slots")
    check(pool["revision"] == 0 and len(pool["slots"]) == 2
          and all(s["enabled"] and not s["calls"] for s in pool["slots"]), "initial slots")
    updated = guard("slots", "POST", dict(generation=pool["generation"], revision=0, slot=1, enabled=False))
    check(updated["revision"] == 1 and not updated["slots"][0]["enabled"], "disable slot 1")
    execution(True, "activate")
    check(guard("slots")["slots"][1]["http_ok"] == 1, "slot 2 activation probe")
    stop(proxy)
    gateway()
    execution(False)
    check(guard("profile") == saved, "gateway settings restore")
    review(keyword, "prompt_blocked")
    review("restart fixture", "invalid_parameter")
    execution(False)
    check(guard("slots")["slots"][1]["calls"] == 1 and guard("status")["requests"] == 0,
          "gateway restart must not probe or moderate")
    print("PASS explicit activation, slot 2 probe, gateway restart to prechecks only")

    execution(True, "activate")
    review(keyword, "prompt_blocked")
    review([{"type": "input_file", "file_id": "fixture"}], "service_unavailable")
    execution(True)
    check(guard("slots")["slots"][1]["calls"] == 1 and guard("status")["requests"] == 0,
          "unexpected extra probe or review")
    review("marigold fixture", "prompt_blocked")
    execution(True)
    review("violet fixture", "invalid_parameter")
    execution(True, degraded=1)
    status = guard("status")
    check(status["provider_ready"] and status["requests"] == status["provider_calls"] == 2
          and status["violations"] == status["incomplete"] == 1 and status["quota"]["rpm_used"] == 3,
          "unexpected moderation statistics")
    first, second = guard("slots")["slots"]
    check(first["calls"] == 0 and second["calls"] == 3 and second["http_ok"] == 2 and second["failed"] == 1,
          "unexpected slot counters")
    print("PASS uncovered input 503, violation blocked, supplier outage reached tool validation, counters")
    stop(server)
    review("offline fixture", "invalid_parameter")
    execution(True, degraded=2)
    # The local check succeeds; only active external review degrades.
    review("u" * 4096, "invalid_parameter")
    local_misses(1)
    execution(True, degraded=3)
    review(keyword, "prompt_blocked")
    exchange(port, "/api/admin/prompt-filter/guard-v2/execution", {"X-Admin-Key": admin},
             "POST", {"action": "rollback"}, 400)
    execution(True, degraded=3)
    execution(False, "deactivate", degraded=3)
    review(keyword, "prompt_blocked")
    review("deactivated fixture", "invalid_parameter")
    execution(False, degraded=3)
    review("u" * 4096 + " " + keyword, "prompt_blocked")
    review("u" * 4096, "invalid_parameter")
    local_misses(3)
    execution(False, degraded=3)
    print("PASS external outage reached tool validation, offline deactivation, no local degradation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway", type=Path, required=True)
    binary = parser.parse_args().gateway
    if sys.platform != "darwin" or not os.access(SANDBOX, os.X_OK):
        parser.error("macOS sandbox-exec required; refusing unsandboxed run")
    if not binary.is_absolute() or not binary.is_file() or not os.access(binary, os.X_OK):
        parser.error("--gateway must be an absolute executable path")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp, ExitStack() as stack:
        smoke(binary, Path(tmp), stack)


if __name__ == "__main__":
    main()
