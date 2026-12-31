#!/usr/bin/env python3
"""Blue/green application releases behind a stable HAProxy listener (Linux).

Only Docker CLI and Python's standard library are required. PostgreSQL/Redis
remain in their original Compose project. Generated files contain credentials;
keep the state directory private and outside the source checkout.
"""
import argparse
import copy
import csv
import hashlib
import http.client
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager

SLOTS = ("blue", "green")
BACKEND = "app"
MAX_ADMIN_REPLY = 2 * 1024 * 1024
MEMINFO = Path("/proc/meminfo")
GIB = 1024 ** 3
MEMORY_SAMPLES = 3  # One docker stats reading plus at most two retries.
MEMORY_SAMPLE_INTERVAL = 2


class ReleaseError(Exception):
    pass


def json_object(raw):
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError
        return result

    try:
        value = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise ReleaseError("Invalid Guard JSON response.") from None
    if not isinstance(value, dict):
        raise ReleaseError("Expected a Guard JSON object.")
    return value


def validate_local_guard(settings, status, execution):
    """Check the single-gateway profile. Never print settings, rules or replies."""
    def count_is(obj, field, expected):
        return type(obj.get(field)) is int and obj[field] == expected

    raw = settings.get("prompt_filter_advanced_config")
    if settings.get("prompt_filter_enabled") is not True or not isinstance(raw, str):
        raise ReleaseError("Guard master switch disabled or configuration unavailable.")
    advanced = json_object(raw)
    stats = status.get("sidecar")
    if (advanced.get("template_block_enabled") is not True or status.get("source") != "local"
            or status.get("enabled") is not True or status.get("healthy") is not True
            or not isinstance(stats, dict) or not count_is(stats, "template_groups", 38)
            or not count_is(stats, "template_fingerprints", 55)):
        raise ReleaseError("Local template blocking requires an enabled, ready library of 38 groups and 55 fingerprints.")
    if (execution.get("enabled") is not False or execution.get("active") is not False
            or execution.get("rules") != "off" or execution.get("l1a") is not False
            or not count_is(execution, "revision", 0) or not count_is(execution, "degraded", 0)):
        raise ReleaseError("External Guard controls must be disabled, inactive and undegraded.")

    def words(items):
        return isinstance(items, list) and all(isinstance(s, str) and s.strip() for s in items)

    ac = advanced.get("keyword_preblock")
    if not isinstance(ac, dict) or ac.get("mode") not in ("shadow", "block"):
        raise ReleaseError("AC keyword mode must be shadow or block.")
    phrases, groups = ac.get("phrases"), ac.get("groups")
    if not words(phrases) or not isinstance(groups, list) or not (phrases or groups):
        raise ReleaseError("AC keyword rules are empty or malformed.")
    for group in groups:
        if (not isinstance(group, dict) or not isinstance(group.get("id"), str) or not group["id"].strip()
                or not words(group.get("all")) or not 2 <= len(set(group["all"])) <= 8):
            raise ReleaseError("Invalid AC keyword group.")
    return hashlib.sha256(json.dumps(ac, sort_keys=True).encode()).hexdigest()


def atomic_write(path, content):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=".write-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def save_json(path, value):
    atomic_write(path, json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def compose_literals(value):
    """Compose interpolates even JSON environment values; protect literal '$'."""
    if isinstance(value, str):
        return value.replace("$", "$$")
    if isinstance(value, dict):
        return {key: compose_literals(item) for key, item in value.items()}
    if isinstance(value, list):
        return [compose_literals(item) for item in value]
    return value


def run(arguments, timeout=60):
    try:
        result = subprocess.run(arguments, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        raise ReleaseError("Docker command unavailable or timed out; containers have been retained.") from None
    if result.returncode:
        # Docker/Compose diagnostics can include interpolated credentials. Never
        # echo arbitrary stderr, argv or the rendered application environment.
        raise ReleaseError("Docker command failed; inspect Docker locally. No database service was stopped.")
    return result.stdout


def inspect_container(name):
    return json.loads(run(["docker", "inspect", "--type", "container", name]))[0]


def snapshot(source, project, bind, port, proxy_image):
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", project):
        raise ReleaseError("Project must match [a-z][a-z0-9-]{0,39}.")
    try:
        ipaddress.IPv4Address(bind)
    except ValueError:
        raise ReleaseError("Bind must be an IPv4 address.") from None
    if not 1 <= port <= 65535:
        raise ReleaseError("Listener port must be 1..65535.")
    config, host = source["Config"], source["HostConfig"]
    env = dict(item.split("=", 1) for item in config.get("Env", []) if "=" in item)
    if env.get("DATABASE_DRIVER", "postgres").lower() not in ("", "postgres"):
        raise ReleaseError("Rolling deployment requires PostgreSQL, not a shared SQLite file.")
    if env.get("CACHE_DRIVER", "redis").lower() not in ("", "redis"):
        raise ReleaseError("Rolling deployment requires shared Redis.")
    if not env.get("DATABASE_HOST") or not env.get("REDIS_ADDR"):
        raise ReleaseError("DATABASE_HOST and REDIS_ADDR must be present in the source container environment.")
    if env.get("IMAGE_JOB_WORKERS", "0").strip() not in ("", "0"):
        raise ReleaseError("This text/WS release workflow does not drain background image workers.")
    if host.get("NetworkMode") in ("host", "none") or str(host.get("NetworkMode", "")).startswith("container:"):
        raise ReleaseError("Source must use ordinary Docker bridge networks.")
    if host.get("Privileged") or host.get("Devices") or host.get("DeviceRequests"):
        raise ReleaseError("Privileged/device container configuration needs a dedicated deployment definition.")
    if host.get("Tmpfs") or config.get("Volumes"):
        # Named/bind volumes are reconstructed below. Reject unmounted image
        # volumes rather than silently create independent storage per version.
        mounted = {item["Destination"] for item in source.get("Mounts", [])}
        if host.get("Tmpfs") or any(path not in mounted for path in (config.get("Volumes") or {})):
            raise ReleaseError("Unmanaged temporary/anonymous storage needs an explicit deployment definition.")
    app_port = int(env.get("CODEX_PORT") or env.get("PORT") or "8080")
    if not 1 <= app_port <= 65535:
        raise ReleaseError("Invalid CODEX_PORT in source.")
    if env.get("CODEX_BIND", "0.0.0.0") not in ("", "0.0.0.0", "::"):
        raise ReleaseError("Application must listen on its container network, not loopback.")
    env["CODEX_BIND"] = "0.0.0.0"
    external = {}
    networks = {"ingress": {"name": project + "-ingress"}}
    for index, name in enumerate(source["NetworkSettings"]["Networks"]):
        key = "data" + str(index)
        external[key] = None
        networks[key] = {"external": True, "name": name}
    if not external:
        raise ReleaseError("Source has no shared Docker network.")
    mounts, volumes = [], {}
    for index, mount in enumerate(source.get("Mounts", [])):
        item = {"type": mount["Type"], "target": mount["Destination"], "read_only": not mount["RW"]}
        if mount["Type"] == "bind":
            item["source"] = mount["Source"]
            item["bind"] = {"create_host_path": False}
            if mount.get("Propagation") not in (None, "", "rprivate"):
                item["bind"]["propagation"] = mount["Propagation"]
        elif mount["Type"] == "volume":
            key = "shared" + str(index)
            volumes[key] = {"external": True, "name": mount["Name"]}
            item["source"] = key
        else:
            raise ReleaseError("Unsupported source mount type; no deployment files were generated.")
        mounts.append(item)
    base = {
        "environment": env, "volumes": mounts,
        "networks": list(external) + ["ingress"], "restart": "unless-stopped",
        "stop_grace_period": "120s",
        "healthcheck": {"test": ["CMD", "wget", "-q", "-O", "/dev/null", f"http://127.0.0.1:{app_port}/health"],
                        "interval": "5s", "timeout": "3s", "retries": 6, "start_period": "60s"},
        "logging": {"driver": "json-file", "options": {"max-size": "100m", "max-file": "3"}},
    }
    for source_key, target in (("User", "user"), ("WorkingDir", "working_dir"), ("Entrypoint", "entrypoint"), ("Cmd", "command")):
        if config.get(source_key):
            base[target] = config[source_key]
    for source_key, target in (("Memory", "mem_limit"), ("MemorySwap", "memswap_limit"), ("ShmSize", "shm_size"),
                               ("PidsLimit", "pids_limit"), ("ReadonlyRootfs", "read_only"), ("Init", "init"),
                               ("Dns", "dns"), ("DnsSearch", "dns_search"), ("ExtraHosts", "extra_hosts"),
                               ("CapAdd", "cap_add"), ("CapDrop", "cap_drop"), ("SecurityOpt", "security_opt")):
        if host.get(source_key):
            base[target] = host[source_key]
    if host.get("NanoCpus"):
        base["cpus"] = host["NanoCpus"] / 1_000_000_000
    if host.get("Ulimits"):
        base["ulimits"] = {u["Name"]: {"soft": u["Soft"], "hard": u["Hard"]} for u in host["Ulimits"]}
    return {"version": 1, "project": project, "source_container": source["Name"].lstrip("/"),
            "bind": bind, "port": port, "app_port": app_port, "proxy_image": proxy_image,
            "base": base, "networks": networks, "volumes": volumes, "active": "blue",
            "slots": {slot: {"image": source["Image"], "reference": config["Image"]} for slot in SLOTS},
            "previous_release": {"slot": "green", "release": {"image": source["Image"], "reference": config["Image"]}},
            "bootstrapped": False, "pending": None}


def compose_config(state, root):
    services = {}
    for slot in SLOTS:
        service = copy.deepcopy(state["base"])
        service.update(image=state["slots"][slot]["image"], container_name=state["project"] + "-" + slot)
        # No host ports on applications: every client must pass the drain counter.
        services[slot] = service
    services["edge"] = {
        "image": state["proxy_image"], "container_name": state["project"] + "-edge",
        "user": "0:0", "restart": "unless-stopped", "networks": ["ingress"],
        "ports": [{"target": 8080, "published": str(state["port"]), "host_ip": state["bind"], "protocol": "tcp"}],
        "volumes": [{"type": "bind", "source": str(root / "proxy"), "target": "/usr/local/etc/haproxy", "read_only": True},
                    {"type": "bind", "source": str(root / "run"), "target": "/run/haproxy"}],
        "logging": {"driver": "json-file", "options": {"max-size": "20m", "max-file": "3"}},
    }
    return compose_literals({"name": state["project"], "services": services,
                             "networks": state["networks"], "volumes": state["volumes"]})


# 入口连接上限显式写入前端与后端：fullconn 默认只取前端 maxconn 的 10%，
# 不写明时统计页显示 2000，容易被误判为后端只能承载 2000 条连接。
PROXY_MAXCONN = 20000


def haproxy_config(state, active=None):
    active = active or state["active"]
    lines = ["global", f"    maxconn {PROXY_MAXCONN}", "    stats socket /run/haproxy/admin.sock mode 600 level admin",
             "defaults", "    mode http", "    timeout connect 5s", "    timeout client 1h",
             "    timeout server 1h", "    timeout tunnel 24h", "    timeout http-request 60s",
             "    timeout http-keep-alive 60s", "    retries 0", "    option http-server-close",
             "resolvers docker", "    nameserver dns 127.0.0.11:53", "    resolve_retries 3",
             "    timeout resolve 1s", "    timeout retry 1s", "    hold valid 5s", "    hold nx 1s",
             "frontend public", "    bind :8080", f"    maxconn {PROXY_MAXCONN}", "    default_backend app",
             "    option forwardfor", "backend app", f"    fullconn {PROXY_MAXCONN}", "    option httpchk GET /health",
             "    http-check expect status 200"]
    for slot in SLOTS:
        disabled = "" if slot == active else " disabled"
        lines.append(f"    server {slot} {state['project']}-{slot}:{state['app_port']} check inter 2s rise 2 fall 3 resolvers docker init-addr libc,none{disabled}")
    return "\n".join(lines) + "\n"


def parse_stats(text):
    if not text.startswith("# "):
        raise ReleaseError("Invalid HAProxy statistics; refusing to stop any application.")
    result = {}
    for row in csv.DictReader(io.StringIO(text[2:])):
        if row.get("pxname") == BACKEND and row.get("svname") in SLOTS:
            if row["svname"] in result:
                raise ReleaseError("Duplicate HAProxy server counters; refusing to stop any application.")
            try:
                status, sessions, queued = row["status"], int(row["scur"]), int(row["qcur"])
                if not status or sessions < 0 or queued < 0:
                    raise ValueError("invalid server counters")
                result[row["svname"]] = {"status": status, "sessions": sessions, "queued": queued}
            except (KeyError, ValueError, TypeError):
                raise ReleaseError("Incomplete HAProxy counters; refusing to stop any application.") from None
    if set(result) != set(SLOTS):
        raise ReleaseError("Missing HAProxy servers; refusing to stop any application.")
    return result


class Release:
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.path = self.root / "state.json"
        self.state = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else None
        self.admin_key = None
        self.skip_memory_check = False

    def persist(self):
        save_json(self.path, self.state)

    def render(self):
        for folder in (self.root / "proxy", self.root / "run"):
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        save_json(self.root / "compose.json", compose_config(self.state, self.root))
        atomic_write(self.root / "proxy" / "haproxy.cfg", haproxy_config(self.state))

    def compose(self, *args, timeout=180):
        return run(["docker", "compose", "--project-name", self.state["project"], "-f", str(self.root / "compose.json"), *args], timeout)

    def socket_command(self, command):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(5)
                client.connect(str(self.root / "run" / "admin.sock"))
                client.sendall((command + "\n").encode())
                client.shutdown(socket.SHUT_WR)
                chunks = []
                size = 0
                while True:
                    block = client.recv(65536)
                    if not block:
                        break
                    size += len(block)
                    if size > 2_000_000:
                        raise ReleaseError("HAProxy reply exceeded its bound.")
                    chunks.append(block)
            return b"".join(chunks).decode("utf-8", "replace")
        except OSError:
            raise ReleaseError("HAProxy control socket unavailable; applications have been retained.") from None

    def stats(self):
        return parse_stats(self.socket_command("show stat"))

    def set_server(self, slot, mode):
        reply = self.socket_command(f"set server {BACKEND}/{slot} state {mode}")
        if reply.strip():
            raise ReleaseError("HAProxy rejected the switch; applications have been retained.")

    def require_initialized(self):
        if not self.state:
            raise ReleaseError("Run prepare first.")

    def require_idle_transaction(self):
        self.require_initialized()
        if self.state.get("pending"):
            raise ReleaseError("An interrupted switch exists. Run recover before another release.")

    def resolve_image(self, reference, pull):
        if not reference or reference.startswith("-") or any(ch.isspace() for ch in reference):
            raise ReleaseError("Invalid image reference.")
        if pull:
            run(["docker", "pull", reference], timeout=600)
        data = json.loads(run(["docker", "image", "inspect", reference]))[0]
        return {"reference": reference, "image": data["Id"]}

    def healthy_container(self, slot):
        name = self.state["project"] + "-" + slot
        try:
            item = inspect_container(name)
        except ReleaseError:
            return None
        if (item.get("Image") == self.state["slots"][slot]["image"]
                and item["State"].get("Running") is True
                and item["State"].get("Health", {}).get("Status") == "healthy"):
            return item
        return None

    def healthy(self, slot):
        return self.healthy_container(slot) is not None

    def guard_key(self):
        key = self.admin_key
        if key is None:
            key = self.state["base"]["environment"].get("ADMIN_SECRET", "")
        key = key.strip()
        if not key or len(key) > 4096 or any(ord(ch) < 32 or ord(ch) == 127 for ch in key):
            raise ReleaseError("Guard requires an admin key. Use --admin-key-stdin for a database-managed key.")
        return key.encode("utf-8")

    def guard_target(self, slot):
        item = self.healthy_container(slot)
        if not item:
            raise ReleaseError("Guard candidate is no longer healthy or has the wrong image.")
        try:
            network = item["NetworkSettings"]["Networks"][self.state["project"] + "-ingress"]
            ip = ipaddress.IPv4Address(network["IPAddress"])
            started = item["State"]["StartedAt"]
            if (not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified
                    or not item["Id"] or not started):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            raise ReleaseError("Cannot identify the candidate on its private Docker ingress network.") from None
        return {"slot": slot, "image": item["Image"], "id": item["Id"], "started": started, "ip": str(ip)}

    def guard_get(self, target, path):
        # Connect only to the inspected slot, never to the public listener.
        # Recheck after connect before sending the key in case Docker reused an IP.
        connection = http.client.HTTPConnection(target["ip"], self.state["app_port"], timeout=5)
        try:
            connection.connect()
            if self.guard_target(target["slot"]) != target:
                raise ReleaseError("Guard candidate changed during verification.")
            connection.request("GET", "/api/admin/" + path, headers={
                "X-Admin-Key": self.guard_key(), "Connection": "close",
            })
            response = connection.getresponse()
            if response.status != 200:
                raise ReleaseError(f"Guard check {path} returned HTTP {response.status}.")
            data = response.read(MAX_ADMIN_REPLY + 1)
            if len(data) > MAX_ADMIN_REPLY or response.length:
                raise ReleaseError("Oversized or incomplete Guard response.")
            return json_object(data)
        except (OSError, ValueError, http.client.HTTPException):
            raise ReleaseError(f"Guard check {path} failed. Check candidate reachability and credentials.") from None
        finally:
            connection.close()

    def verify_guard(self, slot):
        target = self.guard_target(slot)
        digest = validate_local_guard(
            self.guard_get(target, "settings"),
            self.guard_get(target, "prompt-filter/sidecar/status"),
            self.guard_get(target, "prompt-filter/guard-v2/execution"),
        )
        if self.guard_target(slot) != target:
            raise ReleaseError("Guard candidate changed during verification.")
        return dict(target, ac_digest=digest)

    def wait_healthy(self, slot, timeout):
        deadline = time.monotonic() + timeout
        while not self.healthy(slot):
            if time.monotonic() >= deadline:
                raise ReleaseError(f"{slot} did not become healthy; existing traffic has not been switched.")
            time.sleep(2)

    def wait_proxy(self, slot, timeout):
        deadline = time.monotonic() + timeout
        while True:
            try:
                if self.stats()[slot]["status"] == "UP":
                    return
            except ReleaseError:
                pass
            if time.monotonic() >= deadline:
                raise ReleaseError("Proxy readiness timed out; run status/recover before retrying.")
            time.sleep(1)

    def prepare(self, source, project, bind, port, proxy_image):
        if self.state:
            raise ReleaseError("State already exists; prepare will not overwrite credentials or release history.")
        self.state = snapshot(inspect_container(source), project, bind, port, proxy_image)
        self.persist()
        self.render()
        self.compose("config", "--quiet")
        print("Prepared private Compose files. No containers or database services were changed.")

    def bootstrap(self, image, pull, timeout):
        self.require_idle_transaction()
        if self.state["bootstrapped"]:
            raise ReleaseError("Already bootstrapped; use deploy.")
        edge_started = self.state.get("bootstrap_edge_started", False)
        if not edge_started:
            # Include created/stopped containers. Only a successful empty query
            # proves absence; an inspect/daemon error must never authorize replacement.
            edge_started = bool(run([
                "docker", "container", "ls", "--all", "--quiet", "--filter",
                f"name=^/{self.state['project']}-edge$",
            ]).strip())
        pinned = self.state.get("bootstrap_image")
        if not pinned or image not in (pinned["reference"], pinned["image"]):
            if pinned and edge_started:
                raise ReleaseError("Bootstrap already started. Resume its saved image first, then use deploy for another version.")
            pinned = self.resolve_image(image, pull)
            self.state["bootstrap_image"] = copy.deepcopy(pinned)
        # The unchanged source may predate the local Guard APIs. A new
        # bootstrap image must be checked before the first edge startup.
        check_guard = pinned["image"] != self.state["previous_release"]["release"]["image"]
        if check_guard:
            self.guard_key()
        self.state["slots"]["blue"] = copy.deepcopy(pinned)
        if check_guard:
            self.state["slots"]["blue"]["local_guard"] = True
        self.state["bootstrap_edge_started"] = edge_started
        self.persist()
        self.render()
        # Only the unserved candidate may be replaced. Once edge may have
        # accepted traffic, keep both containers and the saved immutable image.
        options = ("--no-recreate",) if edge_started else ()
        self.compose("up", "-d", "--no-deps", *options, "blue")
        self.wait_healthy("blue", timeout)
        if check_guard:
            self.verify_guard("blue")
        # Record entry into the edge phase before Compose: a failed command or
        # later removal of edge does not prove that it never served traffic.
        self.state["bootstrap_edge_started"] = True
        self.persist()
        self.compose("up", "-d", "--no-deps", "--no-recreate", "edge")
        self.wait_proxy("blue", timeout)
        self.state["bootstrapped"] = True
        self.persist()
        print(f"Listener ready at {self.state['bind']}:{self.state['port']}. The original container is still running.")

    def inactive(self):
        return "green" if self.state["active"] == "blue" else "blue"

    def safe_to_replace(self, slot):
        row = self.stats()[slot]
        if row["sessions"] or row["queued"] or not row["status"].startswith(("DRAIN", "MAINT")):
            raise ReleaseError(f"{slot} still has connections or accepts traffic; run drain first.")

    def working_set(self, slot):
        """Working set in bytes, or None when no sample is valid."""
        name = self.state["project"] + "-" + slot
        units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
        for attempt in range(MEMORY_SAMPLES):
            if attempt:
                time.sleep(MEMORY_SAMPLE_INTERVAL)
            # On Linux the Docker CLI discounts inactive file cache. Use usage, not the limit.
            try:
                usage = run(["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", name], timeout=10)
            except ReleaseError:
                continue
            match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]+) / .+", usage.strip())
            if match and match[2] in units and float(match[1]) > 0:
                return float(match[1]) * 1024 ** units.index(match[2])
        return None

    def stopped_state(self, slot):
        """Return (confirmed stopped, state). An unreadable state is never stopped.

        Docker reports Running=true for paused containers (memory still held)
        and restarting ones (about to use memory again), so neither is stopped.
        """
        try:
            state = inspect_container(self.state["project"] + "-" + slot)["State"]
        except (ReleaseError, ValueError, LookupError, TypeError):
            return False, "unreadable by docker inspect"
        status = state.get("Status") if isinstance(state, dict) else None
        if not isinstance(status, str) or not status:
            return False, "unknown"
        stopped = (status in ("exited", "dead", "created")
                   and all(state.get(flag) is False for flag in ("Running", "Restarting", "Paused")))
        return stopped, status

    def require_memory(self, candidate=None):
        """Check host memory before starting a candidate, or, when it is already
        running, before switching traffic to it."""
        if self.skip_memory_check:
            stage = f"switching traffic to {candidate}" if candidate else "starting the candidate"
            print(f"WARNING: --skip-memory-check: host memory was NOT checked before {stage}. "
                  "The host may run out of memory. All other safety checks still apply.")
            return
        active = self.state["active"]
        working_set = self.working_set(active)
        if working_set is None:
            stopped, state = self.stopped_state(active)
            if not stopped:
                raise ReleaseError(
                    f"Memory preflight: no valid docker stats working set for active {active} after {MEMORY_SAMPLES} "
                    f"attempts, and it is not confirmed stopped (state: {state}). Fix the reading and retry, or use "
                    "--skip-memory-check only after checking host memory yourself.")
            print(f"WARNING: active {active} is not running (state: {state}). Its working set is counted as 0 and only "
                  "the memory reserve is checked; nothing is set aside for it starting again.")
            working_set = 0

        # MemAvailable already reflects a running candidate. Counting the full
        # active working set again would charge for it twice. Unreadable: 0.
        candidate_set, credit = 0, ""
        if candidate and working_set:
            sample = self.working_set(candidate)
            candidate_set = sample or 0
            credit = (f" - candidate {candidate} working set " +
                      ("unreadable, counted as 0" if sample is None else f"{sample / GIB:.2f} GiB"))

        try:
            info = MEMINFO.read_text(encoding="ascii")
            fields = dict(re.findall(r"^(MemTotal|MemAvailable):[ \t]+([0-9]+) kB$", info, re.M))
            total = int(fields["MemTotal"]) * 1024
            available = int(fields["MemAvailable"]) * 1024
            if not total or available > total:
                raise ValueError
        except (OSError, KeyError, ValueError):
            raise ReleaseError("Memory preflight: cannot read valid MemTotal and MemAvailable from /proc/meminfo.") from None

        # Budget a full traffic-bearing slot without assuming the old one shrinks during drain.
        reserve = total / 10
        required = max(working_set - candidate_set, 0) + reserve
        if available < required:
            raise ReleaseError(
                f"Insufficient host memory: MemAvailable={available / GIB:.2f} GiB, need {required / GIB:.2f} GiB "
                f"(active {active} working set {working_set / GIB:.2f} GiB{credit} + reserve {reserve / GIB:.2f} GiB). "
                "Free memory or add capacity before retrying.")

    def unswitched_advice(self, target):
        # drain refuses a staged slot and discard refuses an unstaged one.
        if self.state.get("staged"):
            steps = "Free memory and rerun promote, or run 'discard' to stop the candidate and repeat stage later."
        else:
            steps = "Run 'drain --no-force-stop' to stop the candidate, free memory, then rerun deploy."
        return (f"Candidate {target} is still running and traffic has NOT been switched. {steps} Both drain and discard "
                "need the active slot to be UP; if it is down, free memory elsewhere and rerun. Do not use rollback to "
                "clean up: it would switch traffic to the older saved release.")

    def start_candidate(self, image, pull, timeout):
        self.require_idle_transaction()
        if not self.state["bootstrapped"]:
            raise ReleaseError("Run bootstrap first.")
        target = self.inactive()
        self.safe_to_replace(target)
        self.guard_key()
        pinned = self.resolve_image(image, pull)
        self.require_memory()
        self.state["slots"][target] = pinned
        self.state["slots"][target]["local_guard"] = True
        self.state.pop("staged", None)
        self.persist()
        self.render()
        self.compose("up", "-d", "--no-deps", target)
        self.wait_healthy(target, timeout)
        return target

    def stage(self, image, pull, timeout):
        target = self.start_candidate(image, pull, timeout)
        self.state["staged"] = self.verify_guard(target)
        self.persist()
        print(f"{target} passed local Guard checks and was staged without switching traffic. "
              "Run promote after independent checks.")

    def promote(self, timeout, drain_timeout):
        self.require_idle_transaction()
        target = self.inactive()
        staged = self.state.get("staged")
        if not self.state["bootstrapped"] or not staged or staged["slot"] != target:
            raise ReleaseError("No verified candidate. Run stage first.")
        self.safe_to_replace(target)
        self.wait_healthy(target, timeout)
        self.switch(target, timeout)
        return self.drain(drain_timeout, force_stop=False)

    def discard(self):
        """Cancel a stage without promoting anything or invoking rollback."""
        self.require_idle_transaction()
        target = self.inactive()
        if (self.state.get("staged") or {}).get("slot") != target:
            raise ReleaseError("No staged candidate to discard.")
        if self.stats()[self.state["active"]]["status"] != "UP":
            raise ReleaseError("Active application is not UP. Retaining both slots.")
        self.safe_to_replace(target)
        self.compose("stop", "--timeout", "120", target)
        self.state.pop("staged")
        self.persist()
        print(f"Stopped staged {target}. Active routing unchanged.")

    def deploy(self, image, pull, timeout, drain_timeout, force_stop=True):
        if self.state and self.state.get("staged"):
            raise ReleaseError("A candidate is already staged. Use promote or repeat stage.")
        target = self.start_candidate(image, pull, timeout)
        self.switch(target, timeout)
        return self.drain(drain_timeout, force_stop)

    def switch(self, target, timeout, *, rollback=False):
        previous = self.state["active"]
        # The switch journal and on-disk HAProxy configuration must remain
        # untouched until the candidate passes. Revalidate on forward recovery.
        if not rollback or self.state["slots"][target].get("local_guard"):
            verified = self.verify_guard(target)
            staged = self.state.get("staged")
            if not rollback and staged is not None and staged != verified:
                raise ReleaseError("Candidate or AC rules changed since stage. Repeat stage and verification.")
            print(f"{target} passed local Guard checks (38 groups, 55 fingerprints, AC mode and rules verified, external review off).")
        # Recheck after warm-up on deploy/promote, never block rollback or journal recovery.
        if not rollback and not self.state.get("pending"):
            try:
                self.require_memory(candidate=target)
            except ReleaseError as error:
                raise ReleaseError(f"{error} {self.unswitched_advice(target)}") from None
        self.state["pending"] = {"target": target, "previous": previous}
        if rollback:
            self.state["pending"]["rollback"] = True
            self.state.pop("staged", None)
        self.persist()
        # Persist the desired startup routing before changing live routing. A
        # crash is journaled; recover verifies health and completes this switch.
        atomic_write(self.root / "proxy" / "haproxy.cfg", haproxy_config(self.state, target))
        # Before it receives traffic, make sure the target is not in drain mode
        # (rolling back to a slot drained earlier). Best effort; the SIGUSR2
        # after the confirmed switch is sent again below.
        self.signal_drain_mode(target, enter=False)
        self.set_server(target, "ready")
        self.wait_proxy(target, timeout)
        self.set_server(previous, "drain")
        stats = self.stats()
        if stats[target]["status"] != "UP" or not stats[previous]["status"].startswith(("DRAIN", "MAINT")):
            raise ReleaseError("Switch not confirmed. Both applications retained; run recover.")
        self.state["previous_release"] = {"slot": previous, "release": copy.deepcopy(self.state["slots"][previous])}
        self.state["active"] = target
        self.state["pending"] = None
        self.state.pop("staged", None)
        self.persist()
        print(f"New requests now use {target}; existing connections stay on {previous}.")
        self.apply_drain_modes(active=target, draining=previous)

    def recover(self, timeout, abort=False):
        self.require_initialized()
        pending = self.state.get("pending")
        if not pending:
            raise ReleaseError("No interrupted switch to recover.")
        target = pending["target"]
        if abort:
            previous = pending["previous"]
            self.wait_healthy(previous, timeout)
            atomic_write(self.root / "proxy" / "haproxy.cfg", haproxy_config(self.state, previous))
            self.set_server(previous, "ready")
            self.wait_proxy(previous, timeout)
            self.set_server(target, "drain")
            self.state["active"] = previous
            self.state["pending"] = None
            self.state.pop("staged", None)
            self.persist()
            print("Previous routing restored. Candidate connections are retained; run drain later.")
            self.apply_drain_modes(active=previous, draining=target)
        else:
            self.wait_healthy(target, timeout)
            self.switch(target, timeout, rollback=pending.get("rollback") is True)

    def rollback(self, timeout, drain_timeout, force_stop=True):
        self.require_idle_transaction()
        if not self.state["bootstrapped"]:
            raise ReleaseError("Run bootstrap first.")
        target = self.inactive()
        previous = self.state.get("previous_release", {})
        if previous.get("slot") != target or not previous.get("release"):
            raise ReleaseError("No saved previous release for the inactive slot.")
        restore_image = previous["release"] != self.state["slots"][target]
        if self.state.pop("staged", None) is not None:
            self.persist()
        # A failed candidate may already have replaced the inactive slot. Keep
        # the last successful image separately, so rollback never activates an
        # unverified candidate just because it eventually becomes healthy.
        if restore_image or not self.healthy(target):
            self.safe_to_replace(target)
            if restore_image:
                self.state["slots"][target] = copy.deepcopy(previous["release"])
                self.persist()
            # Also render when recovering after a crash between metadata
            # persistence and compose generation. healthy() verifies image ID.
            self.render()
            self.compose("up", "-d", "--no-deps", target)
            self.wait_healthy(target, timeout)
        self.switch(target, timeout, rollback=True)
        return self.drain(drain_timeout, force_stop)

    def drain(self, timeout, force_stop=True):
        self.require_idle_transaction()
        if not self.state["bootstrapped"]:
            raise ReleaseError("Run bootstrap first.")
        if self.state.get("staged"):
            raise ReleaseError("Inactive slot is staged, not draining.")
        old = self.inactive()
        deadline = time.monotonic() + timeout
        signalled = False
        while True:
            # Safety gates are re-checked on every poll, including the one that
            # forces a stop: only an inactive, draining slot is ever stopped.
            stats = self.stats()
            row = stats[old]
            if stats[self.state["active"]]["status"] != "UP":
                raise ReleaseError("Active application is not UP; retaining the previous application for rollback.")
            if not row["status"].startswith(("DRAIN", "MAINT")):
                raise ReleaseError("Old application is not draining; refusing to stop it.")
            if not signalled:
                # Idempotent and best effort. The active slot must not stay in
                # drain mode (a SIGUSR2 skipped or lost after an earlier switch);
                # the old slot releases its idle upstreams while it still has
                # connections. Signalling may take tens of seconds, so these
                # counters are stale afterwards: poll again (no sleep) and
                # re-check every safety gate before anything is stopped.
                self.signal_drain_mode(self.state["active"], enter=False)
                if row["sessions"] or row["queued"]:
                    self.signal_drain_mode(old, enter=True)
                signalled = True
                continue
            if row["sessions"] == 0 and row["queued"] == 0:
                self.compose("stop", "--timeout", "120", old)
                print(f"{old} drained and stopped. Its image remains available for rollback.")
                return True
            if time.monotonic() >= deadline:
                if force_stop:
                    print(f"Drain timeout: force stopping {old} with {row['sessions']} connections and {row['queued']} queued "
                          "(SIGTERM, then SIGKILL after 120s). Its image remains available for rollback.")
                    self.compose("stop", "--timeout", "120", old)
                    print(f"{old} force stopped after drain timeout.")
                    return True
                print(f"Drain pending: {old} has {row['sessions']} connections and {row['queued']} queued. It remains running. Run drain later.")
                return False
            time.sleep(min(2, max(0, deadline - time.monotonic())))

    def probe_drain_mode(self, slot):
        """Read the slot's /health the way its container health check does
        (inside the container, no credentials). Returns (health, None) only when
        the application explicitly reports drain_mode_supported: true, otherwise
        (health or None, reason). Older releases register no SIGUSR1/SIGUSR2
        handler, and Go terminates a process on an unhandled SIGUSR1."""
        url = f"http://127.0.0.1:{self.state['app_port']}/health"
        try:
            text = self.compose("exec", "-T", slot, "wget", "-q", "-O", "-", url, timeout=20)
        except ReleaseError:
            return None, "health endpoint not readable"
        try:
            health = json.loads(text)
        except ValueError:
            return None, "health response is not JSON"
        if not isinstance(health, dict):
            return None, "health response is not an object"
        if health.get("drain_mode_supported") is not True:
            return health, "drain_mode_supported not reported (older release)"
        return health, None

    def signal_drain_mode(self, slot, enter):
        """Best effort: a skipped or failed signal never fails the release."""
        name = "SIGUSR1" if enter else "SIGUSR2"
        _, reason = self.probe_drain_mode(slot)
        if reason:
            print(f"Drain mode {name} to {slot} skipped: {reason}.")
            return False
        try:
            self.compose("kill", "-s", name, slot, timeout=30)
        except ReleaseError:
            print(f"Warning: sending {name} to {slot} failed; continuing.")
            return False
        print(f"Sent {name} to {slot} ({'enter' if enter else 'exit'} drain mode).")
        return True

    def apply_drain_modes(self, active, draining):
        # The active slot must never stay in drain mode (e.g. rolling back to a
        # slot drained earlier); the other slot releases its idle upstreams.
        self.signal_drain_mode(active, enter=False)
        self.signal_drain_mode(draining, enter=True)

    def status(self):
        self.require_initialized()
        result = {key: self.state.get(key) for key in ("project", "bind", "port", "active", "bootstrapped", "bootstrap_image", "pending", "slots", "previous_release")}
        result["staged"] = (self.state.get("staged") or {}).get("slot")
        if self.state["bootstrapped"]:
            result["proxy"] = self.stats()
            # None: slot stopped/unreachable, or an older release without drain mode.
            result["draining"] = {}
            for slot in SLOTS:
                health, reason = self.probe_drain_mode(slot)
                result["draining"][slot] = None if reason else health.get("draining")
        print(json.dumps(result, ensure_ascii=False, indent=2))


@contextmanager
def locked(root):
    if sys.platform != "linux":
        raise ReleaseError("Deployment commands require a Linux Docker host.")
    import fcntl
    root = Path(root).resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.stat().st_mode & 0o077:
        raise ReleaseError("State directory must have permissions 700 (contains credentials).")
    with open(root / ".lock", "a", encoding="utf-8") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ReleaseError("Another release command is running.") from None
        yield


DRAIN_TIMEOUT = 180


def add_drain_options(command):
    command.add_argument("--drain-timeout", type=int, default=DRAIN_TIMEOUT,
                         help="Seconds to wait for the old slot to reach zero connections and queue")
    command.add_argument("--no-force-stop", dest="force_stop", action="store_false",
                         help="After the drain timeout keep the old slot running (exit 2) instead of stopping it")


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--state-dir", default="/var/lib/codex2api-rollout")
    sub = result.add_subparsers(dest="action", required=True)
    prepare = sub.add_parser("prepare", help="Snapshot application configuration; does not start or stop containers")
    prepare.add_argument("--source", default="codex2api")
    prepare.add_argument("--project", default="codex2api-rollout")
    prepare.add_argument("--bind", default="127.0.0.1")
    prepare.add_argument("--port", type=int, default=18910)
    prepare.add_argument("--proxy-image", default="haproxy:3.2-alpine")
    for action, help_text in (("bootstrap", "Initialize the first listener"),
                              ("stage", "Start and verify an inactive candidate without switching traffic"),
                              ("deploy", "Verify and immediately switch traffic in one step")):
        command = sub.add_parser(action, help=help_text)
        command.add_argument("image")
        command.add_argument("--pull", action="store_true", help="Pull image before pinning its local immutable ID")
        command.add_argument("--ready-timeout", type=int, default=180)
        if action == "deploy":
            add_drain_options(command)
    for action, help_text in (("promote", "Recheck the staged candidate and switch, retaining busy old connections"),
                              ("rollback", "Restore the last successful image"),
                              ("recover", "Resume or abort an interrupted switch")):
        command = sub.add_parser(action, help=help_text)
        command.add_argument("--ready-timeout", type=int, default=180)
        if action == "rollback":
            add_drain_options(command)
        elif action == "promote":
            command.add_argument("--drain-timeout", type=int, default=DRAIN_TIMEOUT,
                                 help="Seconds to wait for old connections. Never force stop on promote.")
        else:
            command.add_argument("--abort", action="store_true", help="Restore previous routing instead of completing the switch")
    for action in ("bootstrap", "stage", "promote", "deploy", "rollback", "recover"):
        sub.choices[action].add_argument("--admin-key-stdin", action="store_true",
                                         help="Read the admin key from stdin instead of the prepared ADMIN_SECRET.")
    for action in ("stage", "promote", "deploy"):
        sub.choices[action].add_argument("--skip-memory-check", action="store_true",
                                         help="Do not check host memory. All other safety checks still apply. "
                                              "Only for unreadable metrics after checking capacity yourself.")
    sub.add_parser("status")
    sub.add_parser("discard", help="Stop an idle staged candidate without switching traffic")
    drain = sub.add_parser("drain")
    add_drain_options(drain)
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    for key in ("ready_timeout", "drain_timeout"):
        if getattr(args, key, 0) < 0:
            raise ReleaseError("Timeouts cannot be negative.")
    with locked(args.state_dir):
        release = Release(args.state_dir)
        release.skip_memory_check = getattr(args, "skip_memory_check", False)
        if getattr(args, "admin_key_stdin", False):
            if sys.stdin.isatty():
                raise ReleaseError("Redirect the admin key from a private file or secret manager.")
            release.admin_key = sys.stdin.readline(4098).rstrip("\r\n")
        if args.action == "prepare":
            release.prepare(args.source, args.project, args.bind, args.port, args.proxy_image)
        elif args.action == "bootstrap":
            release.bootstrap(args.image, args.pull, args.ready_timeout)
        elif args.action == "stage":
            release.stage(args.image, args.pull, args.ready_timeout)
        elif args.action == "promote":
            return 0 if release.promote(args.ready_timeout, args.drain_timeout) else 2
        elif args.action == "discard":
            release.discard()
        elif args.action == "deploy":
            return 0 if release.deploy(args.image, args.pull, args.ready_timeout, args.drain_timeout, args.force_stop) else 2
        elif args.action == "rollback":
            return 0 if release.rollback(args.ready_timeout, args.drain_timeout, args.force_stop) else 2
        elif args.action == "recover":
            release.recover(args.ready_timeout, args.abort)
        elif args.action == "drain":
            return 0 if release.drain(args.drain_timeout, args.force_stop) else 2
        else:
            release.status()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ReleaseError as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, KeyError, TypeError):
        print("Error: invalid state, container metadata or local file access. No credentials are printed; inspect locally.", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("Interrupted; containers retained. Check status/recover before the next release.", file=sys.stderr)
        sys.exit(130)
