"""Offline gateway-only acceptance. See docs/GUARD_V2_RELEASE.md for builds and boundaries."""

import argparse
import base64
from contextlib import closing, contextmanager, ExitStack
import hashlib
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))  # also when run with python -I
from smoke import HOST, SANDBOX, check, exchange, start

MARKER = "synthetic-private-marker"
SAMPLE = MARKER.ljust(3348, "x")
# Whitespace makes a word boundary for AC; template normalization removes it.
OVERLAP = MARKER + " " + SAMPLE[len(MARKER):]
KEYWORD = "orchid poster demo"
WORDS = [KEYWORD, MARKER]
IMAGE = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
STALE_ORIGIN = "http://127.0.0.1:1/obsolete"


def overlay(out, old_tree):
    """Produce Go overlay inputs only; neither checkout is modified."""
    out, old_tree = out.resolve(), old_tree.resolve()
    check(out.is_dir() and not any(out.iterdir()), "use a new empty temporary directory")
    check(old_tree != ROOT and (old_tree / "proxy/prompt_guard_pipeline_test.go").is_file(), "expected independent baseline tree")
    for tree in (old_tree, ROOT):
        check(tree not in out.parents, "keep temporary overlays outside source trees")
    table = ROOT / "security/promptfilter/blocked_templates_gen.go"
    old_digest = "3f2af2f14bd2c1f0eb3ee3e3758ed14925dcba6b4f7ccf56684ab189caaf5001"
    digest = hashlib.sha256(SAMPLE.encode("ascii")).hexdigest()
    source = table.read_text()
    check(source.count(old_digest) == 1 and digest not in source, "unexpected template table")
    bench = Path("proxy/guard_local_bench_test.go")
    check(not (old_tree / bench).exists(), "unexpected benchmark in baseline tree")
    shared, _ = (ROOT / bench).read_text().split("// Version-specific adapter.\n")
    legacy = (HERE / "testdata/old_bench_adapter.go.txt").read_text()
    for name, target, body in [("local", table, source.replace(old_digest, digest)),
                               ("old", old_tree / bench, shared + legacy)]:
        replacement = out / target.name
        replacement.write_text(body)
        (out / (name + ".json")).write_text(json.dumps({"Replace": {str(target): str(replacement)}}))
    print("TEST ONLY: local.json (one synthetic fingerprint), old.json (virtual benchmark)")


def frontend(port, candidate):
    def get(path):
        with closing(HTTPConnection(HOST, port, timeout=10)) as conn:
            conn.request("GET", path)
            reply = conn.getresponse()
            check(reply.status == 200, "embedded asset unavailable")
            return reply.read()

    page = get("/admin/")
    asset = re.search(rb'<script\b[^>]*\bsrc="(/admin/assets/[A-Za-z0-9._-]+\.js)"', page)
    check(asset, "expected a built frontend, not a placeholder")
    path = asset[1].decode("ascii")
    script = get(path)
    check(len(script) > 1024 and not script.startswith(b"<"), "missing frontend bundle")
    if candidate:
        dist = ROOT / "frontend/dist"
        check(page == (dist / "index.html").read_bytes() and script == (dist / path[7:]).read_bytes(),
              "gateway does not embed this production frontend")


def response_body(text):
    # This validation error is strictly AFTER prompt inspection in HTTP and WS.
    return {"model": "gpt-5.5", "input": text, "tools": [{"type": "function", "name": ""}]}


def verify_error(error, blocked):
    code = "prompt_blocked" if blocked else "invalid_parameter"
    check(error["code"] == code, f"expected {code}, got {error['code']}")
    if not blocked:
        check(error["message"].startswith("Invalid 'tools[0].name': empty string."), "post-guard validation missing")


@contextmanager
def websocket(port, business):
    """One loopback connection; expect short, single-frame JSON errors only."""
    with socket.create_connection((HOST, port), timeout=10) as conn, conn.makefile("rb") as reader:
        key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        conn.sendall((f"GET /v1/responses HTTP/1.1\r\nHost: {HOST}:{port}\r\n"
                      f"Authorization: Bearer {business}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                      f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n").encode("ascii"))
        check(reader.readline().startswith(b"HTTP/1.1 101 "), "WS upgrade failed")
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        headers = {}
        while (line := reader.readline()) != b"\r\n":
            name, value = line.split(b":", 1)
            headers[name.lower()] = value.strip()
        check(headers.get(b"sec-websocket-accept") == accept, "invalid WS handshake")

        def turn(text, blocked):
            data = json.dumps(dict(response_body(text), type="response.create")).encode()
            length = bytes([128 + len(data)]) if len(data) < 126 else b"\xfe" + len(data).to_bytes(2, "big")
            mask = secrets.token_bytes(4)
            conn.sendall(b"\x81" + length + mask + bytes(byte ^ mask[i % 4] for i, byte in enumerate(data)))
            head = reader.read(2)
            check(len(head) == 2 and head[0] == 0x81 and head[1] <= 126, "unexpected WS frame")
            count = int.from_bytes(reader.read(2), "big") if head[1] == 126 else head[1]
            frame = json.loads(reader.read(count))
            check(frame["type"] == "error" and frame["status"] == 400, "unexpected WS result")
            verify_error(frame["error"], blocked)

        yield turn


def smoke(args, directory):
    admin = secrets.token_hex(24)
    database = directory / "gateway.sqlite"

    @contextmanager
    def gateway(binary, trap=None):
        with socket.socket() as sock:
            sock.bind((HOST, 0))
            port = sock.getsockname()[1]
        peer = trap.getsockname()[1] if trap else None
        env = dict(HOME=str(directory), TMPDIR=str(directory), PATH="/usr/bin:/bin", GODEBUG="netdns=go",
                   ADMIN_SECRET=admin, CODEX_BIND=HOST, CODEX_PORT=str(port), CACHE_DRIVER="memory",
                   DATABASE_DRIVER="sqlite", DATABASE_PATH=str(database), PROMPT_GUARD_V2_ENABLED="false",
                   PROMPT_GUARD_V2_SIDECAR_URL="invalid://obsolete")
        if peer:
            # A passive socket, no server. Even with a syntactically usable URL
            # and synthetic authorization, not one TCP connection may arrive.
            env.update(PROMPT_GUARD_V2_SIDECAR_URL=f"http://{HOST}:{peer}",
                       PROMPT_FILTER_SIDECAR_API_KEY=secrets.token_hex(24))
        with ExitStack() as stack:
            start(stack, directory, "gateway", port, [binary], env, peer=peer)
            frontend(port, binary != args.old_gateway)
            check(database.is_file(), "isolated SQLite database missing")
            yield port

    def manage(route, method="GET", data=None, status=200):
        return exchange(port, "/api/admin/" + route, {"X-Admin-Key": admin}, method, data, status)

    def settings(master, template, *, legacy=False, saved=True):
        state = manage("settings")
        advanced = json.loads(state["prompt_filter_advanced_config"])
        check(state["prompt_filter_enabled"] is master and advanced["template_block_enabled"] is template,
              "master or template switch changed")
        if legacy:
            check(state["prompt_filter_threshold"] == 37 and advanced["sidecar"]["base_url"] == STALE_ORIGIN,
                  "rollback configuration lost")
        else:
            if saved:
                ac = advanced["keyword_preblock"]
                check(ac["mode"] == "block" and ac["phrases"] == WORDS, "keyword settings lost")
            counters(master and template)

    def save(master, template):
        patch = dict(template_block_enabled=template, keyword_preblock=dict(mode="block", phrases=WORDS, groups=[]))
        manage("settings", "PUT", dict(prompt_filter_enabled=master, prompt_filter_advanced_config=json.dumps(patch)))
        settings(master, template)

    def counters(enabled=True):
        state = manage("prompt-filter/sidecar/status")
        local = state["sidecar"]
        checks, blocks = local["template_checks"], local["template_blocks"]
        check(state == dict(source="local", enabled=enabled, healthy=True, sidecar=dict(
            template_checks=checks, template_blocks=blocks, template_groups=38, template_fingerprints=55)),
            "wrong local readiness, switches or unexpected remote fields")
        execution = manage("prompt-filter/guard-v2/execution")
        check(execution == dict(enabled=False, active=False, revision=0, rules="off", l1a=False,
                                l1b="third_party", degraded=0), "external review or false degradation")
        ac = manage("prompt-filter/keyword-preblock/stats")
        return checks, blocks, ac["checks"], ac["blocks"]

    @contextmanager
    def expect(label, *, digest=False, hit=False, keyword=False, master=True, template=True):
        before = counters(master and template)
        yield
        after = counters(master and template)
        delta = tuple(end - start for start, end in zip(before, after))
        want = (master and template and digest, hit, master and not hit, keyword)
        check(delta == want, f"{label}: template checks/blocks and AC checks/blocks {delta}, expected {want}")

    def responses(text, blocked=False):
        result = exchange(port, "/v1/responses", auth, "POST", response_body(text), 400)
        verify_error(result["error"], blocked)

    def protocols(synthetic):
        check(counters() == (0, 0, 0, 0), "counters must reset on restart")
        with expect("HTTP candidate", digest=True, hit=synthetic):
            responses(SAMPLE, synthetic)
        with expect("one-byte difference", digest=True):
            responses(SAMPLE[:-1] + "y")
        with expect("HTTP overlap", digest=True, hit=synthetic, keyword=not synthetic):
            responses(OVERLAP, True)
        with expect("HTTP keyword", keyword=True):
            responses(KEYWORD, True)
        with expect("development text"):
            responses("Explain the Go test for parsing a timestamp: time.Parse(time.RFC3339, input).")
        with websocket(port, business) as turn:
            with expect("WS first", keyword=True):
                turn(KEYWORD, True)
            with expect("WS second", digest=True, hit=synthetic, keyword=not synthetic):
                turn(OVERLAP, True)
            with expect("WS third", digest=True):
                turn(SAMPLE[:-1] + "y", False)
        # Use the overlap on both builds so no image job or upstream is needed.
        for path, payload in [("generations", dict(prompt="garden", style=OVERLAP)),
                              ("edits", dict(prompt=OVERLAP, images=[dict(image_url=IMAGE)]))]:
            with expect("image " + path, digest=True, hit=synthetic, keyword=not synthetic):
                result = exchange(port, "/v1/images/" + path, auth, "POST", payload, 400)
                verify_error(result["error"], True)
        for path, payload in [("jobs", dict(prompt=OVERLAP)), ("edit-jobs", dict(prompt=OVERLAP, input_images=[IMAGE]))]:
            with expect("studio " + path, digest=True, hit=synthetic, keyword=not synthetic):
                result = manage("images/" + path, "POST", payload, 400)
                check(result["error"] == "Prompt 被检查规则拦截", "expected studio guard block")
        with expect("studio style", keyword=True):
            result = manage("images/jobs", "POST", dict(prompt="garden", style=KEYWORD), 400)
            check(result["error"] == "Prompt 被检查规则拦截", "expected studio style block")
        print("PASS", "synthetic" if synthetic else "official", "HTTP, 3 WS turns, image generation/edit + studio,",
              "template checks/blocks and AC checks/blocks:", counters())

    with gateway(args.old_gateway) as port:
        initial = dict(template_block_enabled=True, sidecar=dict(enabled=False, base_url=STALE_ORIGIN))
        manage("settings", "PUT", dict(prompt_filter_enabled=True, prompt_filter_threshold=37,
                                      prompt_filter_advanced_config=json.dumps(initial)))
        settings(True, True, legacy=True)
        business = manage("keys", "POST", dict(name="synthetic"))["key"]
        auth = {"Authorization": "Bearer " + business}
    with gateway(args.gateway) as port:
        settings(True, True, saved=False)
        save(True, True)
        protocols(False)
        save(False, True)
    with gateway(args.gateway) as port:
        settings(False, True)
        with expect("explicitly off after restart", master=False, digest=True):
            responses(OVERLAP)
        save(True, True)
    with gateway(args.synthetic) as port:
        settings(True, True)
        protocols(True)
        save(True, False)
        with expect("template disabled", template=False, digest=True):
            responses(SAMPLE)
        with expect("AC only", template=False, digest=True, keyword=True):
            responses(OVERLAP, True)
        save(True, True)
        with expect("template restored", digest=True, hit=True):
            responses(SAMPLE, True)
    print("PASS old settings upgrade, save, restart, switches, no credentials, stale URL, no degradation")
    with gateway(args.old_gateway) as port:
        settings(True, True, legacy=True)
    with socket.socket() as trap:
        trap.bind((HOST, 0))
        trap.listen()
        with gateway(args.gateway, trap) as port:
            settings(True, True)
            protocols(False)
        check(not select.select([trap], [], [], 0)[0], "unexpected connection to legacy template address")
    print("PASS binary rollback, re-upgrade, embedded frontend, zero connections to loopback canary")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("overlay")
    build.add_argument("--out", type=Path, required=True)
    build.add_argument("--old-tree", type=Path, required=True)
    run = sub.add_parser("run")
    for flag in ("--gateway", "--old-gateway", "--synthetic"):
        run.add_argument(flag, type=Path, required=True)
    args = parser.parse_args()
    if args.command == "overlay":
        return overlay(args.out, args.old_tree)
    if sys.platform != "darwin" or not os.access(SANDBOX, os.X_OK):
        parser.error("macOS sandbox-exec required; refusing unsandboxed run")
    for binary in (args.gateway, args.old_gateway, args.synthetic):
        if not binary.is_absolute() or not binary.is_file() or not os.access(binary, os.X_OK):
            parser.error("use absolute executable paths")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    with tempfile.TemporaryDirectory(dir="/private/tmp") as tmp:
        smoke(args, Path(tmp))


if __name__ == "__main__":
    main()
