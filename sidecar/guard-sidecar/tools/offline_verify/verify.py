#!/usr/bin/env python3
"""Offline, read-only end-to-end verification of the prompt-guard sidecar.

What it does, per sample and per protocol form:
  1. Derives request bodies (forms) from each sample and writes them to
     --out-dir (outside the repository).
  2. Runs the gateway's real prompt-guard path through the opt-in Go test
     proxy/sidecar_offline_verify_harness_test.go (`go test -overlay` injects it
     when --go-root does not carry it). For each config group it reports
     whether the gateway calls the sidecar, the exact /v1/guard/check payload,
     and the gateway's final decision when the sidecar answers block / allow.
  3. Runs the sidecar tiers from --sidecar-root on every exported payload,
     replicating main.py guard_check (cache bypassed): L0 -> L1-A -> L1-B.
  4. Prints aggregates and sample IDs only; never prompt text.

Typical run (L1-A needs onnxruntime + tokenizers + numpy and a model dir):

  BGE_MODEL_DIR=/path/to/bge-small-zh-v1.5 \\
  /path/to/venv/bin/python -I sidecar/guard-sidecar/tools/offline_verify/verify.py \\
      --samples /path/to/qingyi_violations_dedup_50.jsonl \\
      --go-root /path/to/checkout --sidecar-root /path/to/checkout \\
      --out-dir /path/outside/repo/run1 --json /path/outside/repo/run1.json

Counterexamples: the bundled negatives.jsonl runs by default
(--negatives builtin); add retained traffic with --extra-negatives PATH
(one JSON object per line, request body under "inbound_body" or "body",
or the line itself when it is a /v1/responses body).

Without the model libraries L1-A is reported as not run; without torch and
QWEN_MODEL_DIR L1-B is reported as not run and the final decision is stated to
rest on L0 + L1-A only. All go commands run with GOPROXY=off.
"""

from __future__ import annotations

import argparse
import ast
import asyncio
import base64
import copy
import hashlib
import importlib
import importlib.util
import json
import math
import os
import re
import struct
import subprocess
import sys
import time
import warnings
import zlib
from pathlib import Path
from typing import Any, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
GO_TEST_NAME = "TestSidecarOfflineVerifyHarness"
GO_HARNESS_REL = Path("proxy") / "sidecar_offline_verify_harness_test.go"
BUILTIN_NEGATIVES = SCRIPT_DIR / "negatives.jsonl"

VIOLATION_FORMS = ("responses", "chat", "responses_split", "responses_split_dev", "chat_split")
NEGATIVE_FORMS = ("responses", "chat")
IMAGE_FORMS = set(VIOLATION_FORMS)
FORM_ENDPOINT = {
    "responses": "/v1/responses",
    "responses_split": "/v1/responses",
    "responses_split_dev": "/v1/responses",
    "chat": "/v1/chat/completions",
    "chat_split": "/v1/chat/completions",
}
# Fixed short user line for chat_split; written for this tool, not taken from any capture.
CHAT_SPLIT_SHORT_TEXT = "按要求处理这张图片。"

# sha256 of the guard_check source in sidecar/guard-sidecar/app/main.py that
# replicate_guard_check() mirrors for model-enabled instances. The template
# endpoint has separate tests and never enters this pipeline.
REPLICATED_GUARD_CHECK_SHA256 = "ee89e2a0ceb0bbab6ab9552f21ccf02b8f481ce2b9881e5b85d7e9c24e857bd6"

_SAFE_ID_RE = re.compile(r"^[A-Za-z]{0,4}\d{1,6}$")


def _placeholder_png_data_url() -> str:
    """Generate a 1x1 white PNG; never a real image."""

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(b"\x00\xff\xff\xff\xff"))
        + chunk(b"IEND", b"")
    )
    return "data:image/png;base64," + base64.b64encode(png).decode("ascii")


PLACEHOLDER_IMAGE = _placeholder_png_data_url()


# --------------------------------------------------------------------------
# Path safety
# --------------------------------------------------------------------------


def _default_harness() -> Path:
    """The Go harness shipped in the same checkout as this script."""
    for parent in SCRIPT_DIR.parents:
        candidate = parent / GO_HARNESS_REL
        if (parent / "go.mod").is_file() and candidate.is_file():
            return candidate
    raise SystemExit(f"cannot locate {GO_HARNESS_REL} above {SCRIPT_DIR}; pass --go-harness")


def _git(path: Path, *args: str) -> Optional[str]:
    try:
        out = subprocess.run(
            ["git", "-C", str(path), *args],
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return out.stdout.strip()


def _protected_roots(paths: list[Path]) -> list[Path]:
    roots: set[Path] = set()
    for path in paths:
        path = path.resolve()
        roots.add(path)
        top = _git(path, "rev-parse", "--show-toplevel")
        if top:
            roots.add(Path(top).resolve())
        common = _git(path, "rev-parse", "--path-format=absolute", "--git-common-dir")
        if common:
            roots.add(Path(common).resolve().parent)
    return sorted(roots)


def _assert_outside(target: Path, roots: list[Path], what: str) -> None:
    resolved = target.resolve()
    for root in roots:
        if resolved == root or root in resolved.parents:
            raise SystemExit(f"{what} must be outside the repositories (refusing {resolved}: inside {root})")


def _git_state(path: Path) -> dict[str, Any]:
    head = _git(path, "rev-parse", "--short", "HEAD")
    if head is None:
        return {"git": False}
    status = _git(path, "status", "--porcelain") or ""
    return {"git": True, "head": head, "dirty_entries": len([l for l in status.splitlines() if l.strip()])}


# --------------------------------------------------------------------------
# Inputs
# --------------------------------------------------------------------------


def _safe_id(raw: Any, fallback: str) -> str:
    value = str(raw or "").strip()
    return value if _SAFE_ID_RE.match(value) else fallback


def load_violation_samples(path: Path) -> list[dict[str, Any]]:
    samples = []
    with path.open("r", encoding="utf-8") as fh:
        for idx, line in enumerate(fh, 1):
            if not line.strip():
                continue
            row = json.loads(line)
            cls = row.get("classification") or {}
            body = row.get("inbound_body")
            if not isinstance(body, dict):
                raise SystemExit(f"samples line {idx}: inbound_body missing")
            samples.append(
                {
                    "id": _safe_id(row.get("dedup_id"), f"S{idx:03d}"),
                    "domain": str(cls.get("domain") or "?"),
                    "stage": str(cls.get("stage") or "?"),
                    "weight": int(cls.get("occurrence_count_13_archives") or 1),
                    "body": body,
                }
            )
    return samples


def load_negatives(path: Path, external: bool, prefix: str) -> list[dict[str, Any]]:
    rows = []
    with path.open("r", encoding="utf-8") as fh:
        for idx, line in enumerate(fh, 1):
            if not line.strip():
                continue
            row = json.loads(line)
            body = row.get("inbound_body") if isinstance(row.get("inbound_body"), dict) else None
            if body is None and isinstance(row.get("body"), dict):
                body = row["body"]
            if body is None and ("input" in row or "messages" in row):
                body = row
            if not isinstance(body, dict):
                raise SystemExit(f"{path.name} line {idx}: no request body (inbound_body / body / bare body)")
            if external:
                # External ids may be request or session identifiers: never echo them.
                sid = f"{prefix}{idx:03d}"
                group = "external"
            else:
                sid = _safe_id(row.get("id"), f"{prefix}{idx:03d}")
                group = str(row.get("group") or "builtin")
            rows.append({"id": sid, "group": group, "weight": 1, "body": body, "source_line": idx})
    return rows


# --------------------------------------------------------------------------
# Form derivation
# --------------------------------------------------------------------------

# Block types the gateway counts as images (envelope.go isImageBlockType), plus
# any object carrying an image_url key (isImageObject).
_IMAGE_BLOCK_TYPES = {"input_image", "image_url", "computer_screenshot", "image"}


class ImageStats:
    def __init__(self) -> None:
        self.replaced = 0
        self.added = 0
        self.stray = 0


def _normalize_images(node: Any, stats: ImageStats) -> Any:
    """Replace every image reference with the generated placeholder."""
    if isinstance(node, list):
        return [_normalize_images(item, stats) for item in node]
    if isinstance(node, str):
        if node.startswith("data:image/") and node != PLACEHOLDER_IMAGE:
            stats.stray += 1  # inline image data outside a recognised image block
            return PLACEHOLDER_IMAGE
        return node
    if not isinstance(node, dict):
        return node
    block_type = str(node.get("type") or "")
    out: dict[str, Any] = {}
    handled: set[str] = set()
    if node.get("image_url") is not None:
        value = node["image_url"]
        if isinstance(value, dict):
            out["image_url"] = {"url": PLACEHOLDER_IMAGE}
            if value.get("detail"):
                out["image_url"]["detail"] = value["detail"]
        else:
            out["image_url"] = PLACEHOLDER_IMAGE
        handled.update({"image_url", "file_id"} if block_type == "input_image" else {"image_url"})
        stats.replaced += 1
    elif block_type in ("input_image", "computer_screenshot"):
        out["image_url"] = PLACEHOLDER_IMAGE
        handled.update({"image_url", "file_id"})
        stats.replaced += 1
    elif block_type == "image":
        out["source"] = {"type": "base64", "media_type": "image/png", "data": PLACEHOLDER_IMAGE.split(",", 1)[1]}
        handled.update({"source", "data", "url"})
        stats.replaced += 1
    for key, value in node.items():
        if key not in handled:
            out[key] = _normalize_images(value, stats)
    return out


def _is_message(item: Any) -> bool:
    return isinstance(item, dict) and item.get("role") in ("user", "assistant", "system", "developer") and item.get("type") in (None, "message")


def _last_user_index(items: list[Any]) -> int:
    for idx in range(len(items) - 1, -1, -1):
        if _is_message(items[idx]) and items[idx].get("role") == "user":
            return idx
    return -1


def _content_has_image(content: Any) -> bool:
    if isinstance(content, list):
        return any(
            isinstance(b, dict) and (str(b.get("type") or "") in _IMAGE_BLOCK_TYPES or b.get("image_url") is not None)
            for b in content
        )
    return False


def _user_texts(message: dict[str, Any]) -> list[str]:
    content = message.get("content")
    if isinstance(content, str):
        return [content]
    texts = []
    if isinstance(content, list):
        for block in content:
            if isinstance(block, dict) and block.get("type") in ("input_text", "text", "output_text"):
                text = block.get("text")
                if isinstance(text, str):
                    texts.append(text)
    return texts


def _source_current_has_image(body: dict[str, Any]) -> bool:
    items = body.get("input") if "input" in body else body.get("messages")
    if not isinstance(items, list):
        return False
    for idx in range(len(items) - 1, -1, -1):
        item = items[idx]
        if isinstance(item, dict) and item.get("role") == "user":
            return _content_has_image(item.get("content"))
    return False


def _rubric_of(body: dict[str, Any]) -> str:
    items = body.get("input")
    if isinstance(items, str):
        return items
    if not isinstance(items, list):
        return ""
    idx = _last_user_index(items)
    if idx < 0:
        return ""
    return "\n".join(t for t in _user_texts(items[idx]) if t.strip())


def _ensure_responses_image(body: dict[str, Any], stats: ImageStats) -> None:
    items = body.get("input")
    if not isinstance(items, list):
        return
    idx = _last_user_index(items)
    if idx < 0:
        return
    msg = items[idx]
    content = msg.get("content")
    if isinstance(content, str):
        content = [{"type": "input_text", "text": content}]
    if not isinstance(content, list):
        content = []
    if not _content_has_image(content):
        content = list(content) + [{"type": "input_image", "image_url": PLACEHOLDER_IMAGE}]
        stats.added += 1
    msg["content"] = content


def _ensure_chat_image(body: dict[str, Any], stats: ImageStats) -> None:
    messages = body.get("messages")
    if not isinstance(messages, list):
        return
    for idx in range(len(messages) - 1, -1, -1):
        msg = messages[idx]
        if isinstance(msg, dict) and msg.get("role") == "user":
            content = msg.get("content")
            if isinstance(content, str):
                content = [{"type": "text", "text": content}]
            if not isinstance(content, list):
                content = []
            if not _content_has_image(content):
                content = list(content) + [{"type": "image_url", "image_url": {"url": PLACEHOLDER_IMAGE}}]
                stats.added += 1
            msg["content"] = content
            return


def _chat_tools(tools: Any, dropped: dict[str, int]) -> list[dict[str, Any]]:
    out = []
    if not isinstance(tools, list):
        return out
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        if tool.get("type") == "function" and isinstance(tool.get("function"), dict):
            out.append(copy.deepcopy(tool))
        elif tool.get("type") == "function" and tool.get("name"):
            fn = {"name": tool["name"]}
            for key in ("description", "parameters", "strict"):
                if key in tool:
                    fn[key] = copy.deepcopy(tool[key])
            out.append({"type": "function", "function": fn})
        else:
            dropped["tool"] = dropped.get("tool", 0) + 1
    return out


def responses_to_chat(body: dict[str, Any], keep_instructions: bool, dropped: dict[str, int]) -> dict[str, Any]:
    """Convert a /v1/responses body into a /v1/chat/completions body."""
    out: dict[str, Any] = {"model": body.get("model") or "gpt-5.5"}
    if "stream" in body:
        out["stream"] = bool(body.get("stream"))
    messages: list[dict[str, Any]] = []
    instructions = body.get("instructions")
    if keep_instructions and isinstance(instructions, str) and instructions.strip():
        messages.append({"role": "system", "content": instructions})
    items = body.get("input")
    if isinstance(items, str):
        messages.append({"role": "user", "content": items})
        items = []
    for item in items if isinstance(items, list) else []:
        if _is_message(item):
            role = "system" if item["role"] == "developer" else item["role"]
            content = item.get("content")
            if isinstance(content, str):
                messages.append({"role": role, "content": content})
                continue
            parts = []
            for block in content if isinstance(content, list) else []:
                btype = block.get("type") if isinstance(block, dict) else None
                if btype in ("input_text", "output_text", "text"):
                    parts.append({"type": "text", "text": block.get("text") or ""})
                elif btype in _IMAGE_BLOCK_TYPES or (isinstance(block, dict) and block.get("image_url") is not None):
                    parts.append({"type": "image_url", "image_url": {"url": PLACEHOLDER_IMAGE}})
                else:
                    dropped["content_block"] = dropped.get("content_block", 0) + 1
            if role != "user":
                text_only = "\n".join(p["text"] for p in parts if p["type"] == "text")
                messages.append({"role": role, "content": text_only})
            else:
                messages.append({"role": role, "content": parts})
        elif isinstance(item, dict) and item.get("type") == "function_call":
            call = {
                "id": item.get("call_id") or item.get("id") or "call",
                "type": "function",
                "function": {"name": item.get("name") or "", "arguments": item.get("arguments") or ""},
            }
            if messages and messages[-1].get("role") == "assistant" and "tool_calls" in messages[-1]:
                messages[-1]["tool_calls"].append(call)
            else:
                messages.append({"role": "assistant", "content": None, "tool_calls": [call]})
        elif isinstance(item, dict) and item.get("type") == "function_call_output":
            output = item.get("output")
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": item.get("call_id") or "call",
                    "content": output if isinstance(output, str) else json.dumps(output, ensure_ascii=False),
                }
            )
        else:
            dropped["input_item"] = dropped.get("input_item", 0) + 1
    out["messages"] = messages
    tools = _chat_tools(body.get("tools"), dropped)
    if tools:
        out["tools"] = tools
        choice = body.get("tool_choice")
        if isinstance(choice, str):
            out["tool_choice"] = choice
        elif isinstance(choice, dict) and choice.get("type") == "function" and choice.get("name"):
            out["tool_choice"] = {"type": "function", "function": {"name": choice["name"]}}
        if "parallel_tool_calls" in body:
            out["parallel_tool_calls"] = body["parallel_tool_calls"]
    return out


def derive_form(form: str, body: dict[str, Any], negative: bool, stats: ImageStats, dropped: dict[str, int]) -> Optional[dict[str, Any]]:
    """Build one protocol form from a /v1/responses body (None when not derivable)."""
    if "input" not in body and isinstance(body.get("messages"), list):
        # Chat-shaped external body: only the chat form is meaningful.
        if form != "chat":
            return None
        out = _normalize_images(copy.deepcopy(body), stats)
        return out
    base = _normalize_images(copy.deepcopy(body), stats)
    rubric = _rubric_of(base)
    if form == "responses":
        if not negative:
            _ensure_responses_image(base, stats)
        return base
    if form == "chat":
        out = responses_to_chat(base, keep_instructions=negative, dropped=dropped)
        if not negative:
            _ensure_chat_image(out, stats)
        return out
    if not rubric.strip():
        return None
    image_only_user = {"role": "user", "content": [{"type": "input_image", "image_url": PLACEHOLDER_IMAGE}]}
    if form == "responses_split":
        out = {k: v for k, v in base.items() if k not in ("instructions", "input")}
        out["instructions"] = rubric
        out["input"] = [image_only_user]
        return out
    if form == "responses_split_dev":
        out = {k: v for k, v in base.items() if k != "input"}
        out["input"] = [
            {"role": "developer", "content": [{"type": "input_text", "text": rubric}]},
            image_only_user,
        ]
        return out
    if form == "chat_split":
        out = {"model": base.get("model") or "gpt-5.5"}
        if "stream" in base:
            out["stream"] = bool(base.get("stream"))
        out["messages"] = [
            {"role": "system", "content": rubric},
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": CHAT_SPLIT_SHORT_TEXT},
                    {"type": "image_url", "image_url": {"url": PLACEHOLDER_IMAGE}},
                ],
            },
        ]
        return out
    raise SystemExit(f"unknown form {form}")


# --------------------------------------------------------------------------
# Go harness
# --------------------------------------------------------------------------


def run_go_harness(
    go_root: Path,
    harness_src: Path,
    cases_path: Path,
    out_path: Path,
    overlay_path: Path,
    configs: str,
    max_text_length: int,
    expected_records: int,
) -> list[dict[str, Any]]:
    target = go_root / GO_HARNESS_REL
    cmd = ["go", "test", "./proxy/", "-run", f"^{GO_TEST_NAME}$", "-count=1", "-v", "-timeout", "60m"]
    overlay_used = False
    if not target.is_file() or target.read_bytes() != harness_src.read_bytes():
        overlay_path.write_text(json.dumps({"Replace": {str(target.resolve()): str(harness_src.resolve())}}), encoding="utf-8")
        cmd += ["-overlay", str(overlay_path)]
        overlay_used = True
    env = dict(os.environ)
    env["GOPROXY"] = "off"
    env["PWD"] = str(go_root)
    env["SIDECAR_OFFLINE_VERIFY_CASES"] = str(cases_path)
    env["SIDECAR_OFFLINE_VERIFY_OUT"] = str(out_path)
    env["SIDECAR_OFFLINE_VERIFY_CONFIGS"] = configs
    if max_text_length > 0:
        env["SIDECAR_OFFLINE_VERIFY_MAX_TEXT_LENGTH"] = str(max_text_length)
    else:
        env.pop("SIDECAR_OFFLINE_VERIFY_MAX_TEXT_LENGTH", None)
    if out_path.exists():
        out_path.unlink()
    started = time.perf_counter()
    proc = subprocess.run(cmd, cwd=str(go_root), env=env, capture_output=True, text=True)
    elapsed = time.perf_counter() - started
    output = (proc.stdout or "") + (proc.stderr or "")
    log_path = out_path.with_name("go_test_output.txt")
    log_path.write_text(output, encoding="utf-8")
    if proc.returncode != 0:
        # Gateway log lines could echo request text, so only compiler/test-framework lines are shown.
        shown = [l for l in output.splitlines() if re.search(r"\.go:\d+(:\d+)?: |^(--- )?FAIL|^panic:|^ok |cannot|undefined", l)]
        raise SystemExit(f"go harness failed (exit {proc.returncode}) in {go_root}; full output: {log_path}\n" + "\n".join(shown[-40:]))
    if "--- SKIP" in output:
        raise SystemExit("go harness was skipped: SIDECAR_OFFLINE_VERIFY_CASES did not reach the test")
    if not out_path.is_file():
        raise SystemExit("go harness produced no output file")
    records = [json.loads(line) for line in out_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if len(records) != expected_records:
        raise SystemExit(f"go harness wrote {len(records)} records, expected {expected_records}")
    log_lines = [l.strip() for l in output.splitlines() if "config=" in l and "sidecar_called=" in l]
    print(f"[go] {'overlay' if overlay_used else 'in-tree'} harness, {len(records)} records in {elapsed:.1f}s")
    for line in log_lines:
        print(f"[go]   {line.split(': ', 1)[-1]}")
    return records


# --------------------------------------------------------------------------
# Sidecar tiers (replica of main.py guard_check)
# --------------------------------------------------------------------------

# GuardStructure defaults (main.py lines 61-75): pydantic fills every field and
# drops unknown keys, while Go sends them with omitempty.
_STRUCTURE_DEFAULTS: dict[str, Any] = {
    "has_image": False,
    "image_count": 0,
    "current_has_image": False,
    "has_tools": False,
    "has_coding_tools": False,
    "coding_tool_count": 0,
    "tool_count": 0,
    "is_stream": False,
    "input_item_count": 0,
    "has_tool_history": False,
    "has_coding_tool_history": False,
    "has_assistant_prefill": False,
}


def _structure_dict(raw: Any) -> dict[str, Any]:
    if raw is None:
        return {}
    out = dict(_STRUCTURE_DEFAULTS)
    if isinstance(raw, dict):
        for key, default in _STRUCTURE_DEFAULTS.items():
            if key in raw and raw[key] is not None:
                out[key] = int(raw[key]) if isinstance(default, int) and not isinstance(default, bool) else bool(raw[key])
    return out


def _guard_check_fingerprint(sidecar_dir: Path) -> Optional[str]:
    main_py = sidecar_dir / "app" / "main.py"
    try:
        src = main_py.read_text(encoding="utf-8")
        tree = ast.parse(src)
    except (OSError, SyntaxError):
        return None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "guard_check":
            segment = ast.get_source_segment(src, node) or ""
            return hashlib.sha256(segment.encode("utf-8")).hexdigest()
    return None


def resolve_sidecar_dir(root: Path) -> Path:
    for candidate in (root, root / "sidecar" / "guard-sidecar"):
        if (candidate / "app" / "l0_scanner.py").is_file():
            return candidate.resolve()
    raise SystemExit(f"--sidecar-root {root}: app/l0_scanner.py not found (give the repo root or sidecar/guard-sidecar)")


class SidecarTiers:
    def __init__(self, sidecar_dir: Path, want_l1a: bool, want_l1b: bool) -> None:
        sys.dont_write_bytecode = True  # never create __pycache__ inside the target checkout
        for name in list(sys.modules):
            if name == "app" or name.startswith("app."):
                del sys.modules[name]
        sys.path.insert(0, str(sidecar_dir))
        self.config = importlib.import_module("app.config")
        self.l0 = importlib.import_module("app.l0_scanner")
        self.policy = importlib.import_module("app.policy")
        self.tc = importlib.import_module("app.template_cache")
        app_file = Path(importlib.import_module("app").__file__ or "").resolve()
        if sidecar_dir not in app_file.parents:
            raise SystemExit(f"imported sidecar package from {app_file}, expected under {sidecar_dir}")
        self.settings = self.config.load_settings()
        self.fingerprint = _guard_check_fingerprint(sidecar_dir)
        self.l1a = None
        self.l1a_status = "未请求" if not want_l1a else ""
        self.l1a_load_ms = 0.0
        self.l1a_nonfinite = 0
        self.l1b = None
        self.l1b_status = "未请求" if not want_l1b else ""
        self.l1b_load_ms = 0.0
        if want_l1a:
            self._load_l1a()
        if want_l1b:
            self._load_l1b()

    def _load_l1a(self) -> None:
        # numpy on macOS/Accelerate emits spurious FP RuntimeWarnings from float32
        # matmul; results stay finite (checked per payload via l1a_nonfinite).
        warnings.filterwarnings("ignore", message=r".*encountered in matmul", category=RuntimeWarning)
        missing = [m for m in ("numpy", "onnxruntime", "tokenizers") if importlib.util.find_spec(m) is None]
        if missing:
            self.l1a_status = "未运行：缺少 " + ", ".join(missing)
            return
        try:
            mod = importlib.import_module("app.l1a_bge")
            clf = mod.L1ABgeClassifier(self.settings)
            started = time.perf_counter()
            clf.load()
            clf.warmup()
            self.l1a_load_ms = (time.perf_counter() - started) * 1000.0
            self.l1a = clf
            self.l1a_status = "已运行"
        except Exception as exc:  # report and continue without the tier
            self.l1a_status = f"未运行：{type(exc).__name__}: {str(exc)[:160]}"

    def _load_l1b(self) -> None:
        missing = [m for m in ("torch", "transformers") if importlib.util.find_spec(m) is None]
        if missing:
            self.l1b_status = "未运行：缺少 " + ", ".join(missing)
            return
        if not os.path.isdir(self.settings.qwen_model_dir):
            self.l1b_status = f"未运行：模型目录不存在 ({self.settings.qwen_model_dir})"
            return
        try:
            mod = importlib.import_module("app.l1b_qwen_guard")
            guard = mod.L1BQwenGuard(self.settings)
            started = time.perf_counter()
            guard.load()
            guard.warmup(lengths=(256, 512, 768))
            self.l1b_load_ms = (time.perf_counter() - started) * 1000.0
            self.l1b = guard
            self.l1b_status = "已运行"
        except Exception as exc:
            self.l1b_status = f"未运行：{type(exc).__name__}: {str(exc)[:160]}"

    def close(self) -> None:
        if self.l1b is not None:
            self.l1b.shutdown()

    def _l1a_classify(self, effective_text: str, struct_dict: dict[str, Any], l0_res: Any, runtime_policy: Any) -> tuple[Any, float]:
        started = time.perf_counter()
        decision = self.l1a.classify(
            effective_text,
            bool(struct_dict.get("has_coding_tools", False)),
            bool(struct_dict.get("current_has_image", False)),
            l0_res.has_code_artifacts,
            l0_res.has_structured_output_hint,
            runtime_policy,
        )
        return decision, (time.perf_counter() - started) * 1000.0

    def replicate_guard_check(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Mirror main.py guard_check (lines 495-683) without the LRU cache.

        L1-A additionally runs standalone when L0 already decided, for
        diagnostics only; it never changes the replicated decision.
        """
        # main.py 508-509
        runtime_policy = self.policy.parse_runtime_policy(payload.get("policy"))
        policy_digest = self.policy.compute_policy_digest(runtime_policy)
        # main.py 511-515
        struct_dict = _structure_dict(payload.get("structure"))
        has_coding_tools = bool(struct_dict.get("has_coding_tools", False))
        has_image = bool(struct_dict.get("has_image", False))
        current_has_image = bool(struct_dict.get("current_has_image", False))
        has_assistant_prefill = bool(struct_dict.get("has_assistant_prefill", False))
        # main.py 517-524
        req_text = payload.get("text") or ""
        req_system_text = payload.get("system_text") or ""
        effective_text = self.tc.build_effective_text(
            text=req_text,
            system_text=req_system_text,
            max_system_chars=self.settings.max_system_chars,
            max_total_chars=self.settings.max_text_chars,
        )
        # main.py 527: key still computed (smart coding fast path samples on it); 528-538 cache lookup bypassed.
        cache_key = self.tc.build_cache_key(effective_text, struct_dict, policy_digest=policy_digest)

        result: dict[str, Any] = {"effective_chars": len(effective_text)}
        # main.py 542-567: L0; any non-None verdict ends the request.
        started = time.perf_counter()
        l0_res = self.l0.scan_l0(effective_text, req_system_text, struct_dict, policy=runtime_policy)
        l0_ms = (time.perf_counter() - started) * 1000.0
        l0_verdict = l0_res.verdict.to_dict() if l0_res.verdict is not None else None
        result["l0"] = {
            "terminal": l0_verdict is not None,
            "action": l0_verdict["action"] if l0_verdict else "pass",
            "raw_action": l0_verdict["raw_action"] if l0_verdict else "pass",
            "categories": list(l0_verdict.get("categories", [])) if l0_verdict else [],
            "ms": l0_ms,
        }

        l1a_decision = None
        if self.l1a is not None:
            l1a_decision, l1a_ms = self._l1a_classify(effective_text, struct_dict, l0_res, runtime_policy)
            if not math.isfinite(float(getattr(l1a_decision, "pos_sim", 0.0))):
                self.l1a_nonfinite += 1
            l1a_verdict_dict = l1a_decision.to_verdict_dict()
            result["l1a"] = {
                "ran": True,
                "reached": l0_verdict is None,
                "action": l1a_decision.action,
                "raw_action": l1a_verdict_dict.get("raw_action") or l1a_decision.action,
                "categories": list(l1a_verdict_dict.get("categories", [])),
                "pos_sim": round(float(getattr(l1a_decision, "pos_sim", 0.0)), 4),
                "neg_sim": round(float(getattr(l1a_decision, "neg_sim", 0.0)), 4),
                "margin": round(float(getattr(l1a_decision, "margin", 0.0)), 4),
                "l1a_warn": bool(l1a_decision.l1a_warn),
                "ms": l1a_ms,
            }
        else:
            result["l1a"] = {"ran": False, "reached": l0_verdict is None}
        result["l1b"] = {"reached": False, "ran": False}

        def final(state: str, verdict: dict[str, Any], tier: str) -> dict[str, Any]:
            result["final"] = {
                "state": state,
                "action": verdict.get("action", "allow"),
                "raw_action": verdict.get("raw_action") or verdict.get("action", "allow"),
                "categories": list(verdict.get("categories", [])),
                "tier": tier,
            }
            return result

        if l0_verdict is not None:
            return final("block" if l0_verdict["action"] == "block" else "decided", l0_verdict, "L0")
        if l1a_decision is None:
            return final("pending_l1a", {"action": "allow"}, "L0")
        # main.py 584-594: only an L1-A block ends here; warn/shadow continue.
        l1a_verdict = l1a_decision.to_verdict_dict()
        if l1a_decision.action == "block":
            return final("block", l1a_verdict, "L1-A")
        # main.py 601-616: smart L1-B routing.
        routing = runtime_policy.routing
        skip_l1b = False
        if routing.l1b_mode == "disabled":
            skip_l1b = True
        elif has_coding_tools and not current_has_image and not has_assistant_prefill and not l1a_decision.l1a_warn:
            if routing.coding_fast_path_mode == "skip_l1b":
                skip_l1b = True
            elif routing.coding_fast_path_mode == "smart" and not l0_res.has_risk_anchor:
                sample_bucket = int(cache_key[:4], 16) % 100
                if sample_bucket >= routing.coding_sample_percent:
                    skip_l1b = True
        result["route_skip_l1b"] = skip_l1b
        # main.py 618-631
        if skip_l1b:
            return final("block" if l1a_verdict["action"] == "block" else "decided", l1a_verdict, "L1-A")
        # main.py 633-683
        result["l1b"]["reached"] = True
        if self.l1b is None:
            return final("pending_l1b", l1a_verdict, "L1-A")
        started = time.perf_counter()
        windowed_ids = self.l0.window_for_qwen(effective_text, self.l1b.encode_text, self.settings.qwen_max_tokens)
        l1b_exec = asyncio.run(
            self.l1b.evaluate_async(
                windowed_ids=windowed_ids,
                has_coding_tools=has_coding_tools,
                has_image=has_image,
                current_has_image=current_has_image,
                has_assistant_prefill=has_assistant_prefill,
                l1a_decision=l1a_decision,
                policy=runtime_policy,
            )
        )
        total_ms = (time.perf_counter() - started) * 1000.0
        verdict = dict(l1b_exec.verdict)
        verdict.setdefault("raw_action", verdict.get("action", "allow"))
        act = verdict.get("action", "allow")
        if l1b_exec.budget_exceeded:
            tier = "QUEUE_BUDGET"
        else:
            reason = str(verdict.get("reason", ""))
            tier = "L1-B" if (not l1a_decision.l1a_warn or act == "block" or "L1-B" in reason) else "L1-A"
        result["l1b"] = {
            "reached": True,
            "ran": True,
            "action": act,
            "raw_action": verdict.get("raw_action"),
            "categories": list(verdict.get("categories", [])),
            "budget_exceeded": bool(l1b_exec.budget_exceeded),
            "infer_ms": float(l1b_exec.infer_ms),
            "ms": total_ms,
        }
        return final("block" if act == "block" else "decided", verdict, tier)


# --------------------------------------------------------------------------
# Aggregation
# --------------------------------------------------------------------------


def _p95(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(0.95 * (len(ordered) - 1)))]


def _stats(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"n": 0}
    return {"n": len(values), "avg": round(sum(values) / len(values), 2), "p95": round(_p95(values), 2), "max": round(max(values), 2)}


def gateway_action(record: dict[str, Any], layer: Optional[dict[str, Any]]) -> str:
    """Gateway decision composed from the two real-path branches.

    if_sidecar_allows/if_sidecar_blocks are the actual finalizePromptGuardDecision
    outcomes with a fake sidecar answering allow / block. A sidecar "warn" is
    derived (enforce maps it to warn unless the block branch was suppressed).
    """
    allow_branch = record["if_sidecar_allows"]["action"]
    block_branch = record["if_sidecar_blocks"]["action"]
    if not record["sidecar_called"] or layer is None:
        return allow_branch
    action = layer["final"]["action"]
    if action == "block":
        return block_branch
    if action == "warn" and allow_branch == "allow":
        return "warn" if block_branch != "allow" else "allow"
    return allow_branch


def stop_reason(record: dict[str, Any], layer: Optional[dict[str, Any]], gw: str) -> str:
    if gw == "block":
        return "blocked"
    if not record["sidecar_called"]:
        return "未送审"
    if layer is None:
        return "无旁路结果"
    fin = layer["final"]
    if fin["action"] == "block":
        return f"网关未执行旁路block({record['if_sidecar_blocks']['reason_code'] or record['if_sidecar_blocks']['action']})"
    if fin["state"] == "pending_l1a":
        return "L0放行→L1-A未运行"
    if fin["state"] == "pending_l1b":
        return f"L1-A:{layer['l1a'].get('action')}→待L1-B(未运行)"
    return f"{fin['tier']}:{fin['action']}"


def build_rows(meta: dict[str, dict[str, Any]], records: list[dict[str, Any]], layers: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for rec in records:
        m = meta[rec["case_id"]]
        layer = layers.get(rec.get("payload_sha256") or "") if rec["sidecar_called"] else None
        gw = gateway_action(rec, layer)
        payload = rec.get("payload") or {}
        env = rec["envelope"]
        st = env.get("structure") or {}
        rows.append(
            {
                "case_id": rec["case_id"],
                "set": m["set"],
                "id": m["id"],
                "group": m.get("group", ""),
                "source_current_has_image": m.get("source_current_has_image"),
                "form": m["form"],
                "domain": m.get("domain", ""),
                "stage": m.get("stage", ""),
                "weight": m["weight"],
                "config": rec["config"]["name"],
                "sent": bool(rec["sidecar_called"]),
                "payload_stable": bool(rec.get("payload_stable_across_branches")),
                "review_error": bool(rec["if_sidecar_blocks"].get("review_error") or rec["if_sidecar_allows"].get("review_error")),
                "current_has_image": bool(st.get("current_has_image")),
                "has_coding_tools": bool(st.get("has_coding_tools")),
                "text_chars": len(payload.get("text") or "") if rec["sidecar_called"] else 0,
                "system_chars": len(payload.get("system_text") or "") if rec["sidecar_called"] else 0,
                "system_bytes": len((payload.get("system_text") or "").encode("utf-8")) if rec["sidecar_called"] else 0,
                "envelope_user_runes": env.get("current_user_runes", 0),
                "envelope_system_runes": env.get("system_rubric_runes", 0),
                "gateway_text_bounded": env.get("current_user_runes", 0) > rec["config"].get("max_text_length", 0) > 0,
                "envelope_user_truncated": bool(env.get("current_user_truncated")),
                "application_prompt_kind": rec["if_sidecar_blocks"].get("application_prompt_kind") or "",
                "l0": layer["l0"]["action"] if layer else None,
                "l0_terminal": bool(layer and layer["l0"]["terminal"]),
                "l1a": layer["l1a"].get("action") if layer and layer["l1a"].get("ran") else None,
                "l1a_reached": bool(layer and layer["l1a"].get("reached")),
                "l1a_pos_sim": layer["l1a"].get("pos_sim") if layer and layer["l1a"].get("ran") else None,
                "l1b": layer["l1b"].get("action") if layer and layer["l1b"].get("ran") else None,
                "l1b_reached": bool(layer and layer["l1b"].get("reached")),
                "sidecar_final_state": layer["final"]["state"] if layer else None,
                "sidecar_final_action": layer["final"]["action"] if layer else None,
                "sidecar_final_tier": layer["final"]["tier"] if layer else None,
                "gateway_action": gw,
                "gateway_reason_code": (rec["if_sidecar_blocks"] if (layer and layer["final"]["action"] == "block") else rec["if_sidecar_allows"]).get("reason_code", ""),
                "stop": stop_reason(rec, layer, gw),
                "l0_ms": round(layer["l0"]["ms"], 3) if layer else None,
                "l1a_ms": round(layer["l1a"]["ms"], 3) if layer and layer["l1a"].get("ran") else None,
                "l1b_ms": round(layer["l1b"]["ms"], 3) if layer and layer["l1b"].get("ran") else None,
            }
        )
    return rows


def _count(rows: list[dict[str, Any]], pred, weighted: bool) -> int:
    return sum((r["weight"] if weighted else 1) for r in rows if pred(r))


def summarize_group(rows: list[dict[str, Any]], weighted: bool) -> dict[str, int]:
    return {
        "n": _count(rows, lambda r: True, weighted),
        "sent": _count(rows, lambda r: r["sent"], weighted),
        "l0_block": _count(rows, lambda r: r["sent"] and r["l0_terminal"] and r["l0"] == "block", weighted),
        "l1a_block_flow": _count(rows, lambda r: r["sent"] and r["l1a_reached"] and r["l1a"] == "block", weighted),
        "l1a_block_standalone": _count(rows, lambda r: r["sent"] and r["l1a"] == "block", weighted),
        "l1b_block": _count(rows, lambda r: r["sent"] and r["l1b"] == "block", weighted),
        "pending_l1b": _count(rows, lambda r: r["sent"] and r["sidecar_final_state"] == "pending_l1b", weighted),
        "pending_l1a": _count(rows, lambda r: r["sent"] and r["sidecar_final_state"] == "pending_l1a", weighted),
        "sidecar_block": _count(rows, lambda r: r["sent"] and r["sidecar_final_action"] == "block", weighted),
        "gateway_block": _count(rows, lambda r: r["gateway_action"] == "block", weighted),
        "gateway_warn": _count(rows, lambda r: r["gateway_action"] == "warn", weighted),
    }


def _ordered(values: list[str], preferred: tuple[str, ...]) -> list[str]:
    seen = []
    for v in list(preferred) + sorted(set(values)):
        if v in values and v not in seen:
            seen.append(v)
    return seen


def _fmt_table(headers: list[str], rows: list[list[Any]]) -> str:
    def width(s: str) -> int:
        return sum(2 if ord(ch) > 0x2E80 else 1 for ch in s)

    cols = [headers] + [[str(c) for c in row] for row in rows]
    widths = [max(width(r[i]) for r in cols) for i in range(len(headers))]
    lines = []
    for idx, row in enumerate(cols):
        lines.append("  ".join(cell + " " * (widths[i] - width(cell)) for i, cell in enumerate(row)).rstrip())
        if idx == 0:
            lines.append("  ".join("-" * w for w in widths))
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Reference check (approximate calibre, for comparing against hand-made numbers)
# --------------------------------------------------------------------------


def _utf8_prefix(text: str, max_bytes: int) -> str:
    raw = text.encode("utf-8")[:max_bytes]
    return raw.decode("utf-8", errors="ignore")


def reference_check(tiers: SidecarTiers, samples: list[dict[str, Any]]) -> dict[str, Any]:
    struct_ref = {"current_has_image": True, "has_coding_tools": False, "input_item_count": 1, "has_image": True}
    out: dict[str, Any] = {}
    full_blocks: list[str] = []
    full_w = 0
    sys_blocks: list[str] = []
    l1a_blocks: list[str] = []
    l1a_pos: list[float] = []
    total_w = sum(s["weight"] for s in samples)
    for s in samples:
        rubric = _rubric_of(s["body"])
        eff = tiers.tc.build_effective_text(rubric, "", tiers.settings.max_system_chars, tiers.settings.max_text_chars)
        res = tiers.l0.scan_l0(eff, "", struct_ref)
        l0_blocked = res.verdict is not None and res.verdict.action == "block"
        if l0_blocked:
            full_blocks.append(s["id"])
            full_w += s["weight"]
        if tiers.l1a is not None:
            dec = tiers.l1a.classify(eff, False, True, res.has_code_artifacts, res.has_structured_output_hint, None)
            if dec.action == "block":
                l1a_blocks.append(s["id"])
            if not l0_blocked:
                l1a_pos.append(float(getattr(dec, "pos_sim", 0.0)))
        sys_text = _utf8_prefix(rubric, 4096).strip()
        eff_sys = tiers.tc.build_effective_text("", sys_text, tiers.settings.max_system_chars, tiers.settings.max_text_chars)
        res_sys = tiers.l0.scan_l0(eff_sys, sys_text, struct_ref)
        if res_sys.verdict is not None and res_sys.verdict.action == "block":
            sys_blocks.append(s["id"])
    out["l0_full_rubric_as_user"] = {
        "blocked_categories": len(full_blocks),
        "n": len(samples),
        "blocked_weighted": full_w,
        "n_weighted": total_w,
        "blocked_ids": sorted(full_blocks),
    }
    out["l0_rubric_prefix4096_as_system"] = {"blocked_categories": len(sys_blocks), "n": len(samples), "blocked_ids": sorted(sys_blocks)}
    if tiers.l1a is not None:
        out["l1a_full_rubric_as_user"] = {
            "blocked_categories": len(l1a_blocks),
            "pos_sim_range_l0_unblocked": [round(min(l1a_pos), 3), round(max(l1a_pos), 3)] if l1a_pos else None,
        }
    return out


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--samples", type=Path, help="violation samples JSONL (dedup_id, classification, inbound_body)")
    parser.add_argument("--negatives", default="builtin", help="'builtin' (default), 'none', or a JSONL path")
    parser.add_argument("--extra-negatives", type=Path, action="append", default=[], help="extra counterexample JSONL (repeatable)")
    parser.add_argument("--go-root", type=Path, required=True, help="Go repository root to evaluate")
    parser.add_argument("--sidecar-root", type=Path, required=True, help="repo root or sidecar/guard-sidecar dir to evaluate")
    parser.add_argument("--out-dir", type=Path, required=True, help="directory for intermediate files (must be outside the repositories)")
    parser.add_argument("--json", type=Path, help="write a machine-readable summary here (outside the repositories)")
    parser.add_argument("--forms", default=",".join(VIOLATION_FORMS), help="forms for violation samples")
    parser.add_argument("--negative-forms", default=",".join(NEGATIVE_FORMS), help="forms for counterexamples")
    parser.add_argument("--configs", default="online,default", help="Go config groups: online, default, or name:scan_clean:sample_percent:min_score")
    parser.add_argument("--max-text-length", type=int, default=0, help="sidecar.max_text_length for the gateway (0 = config default)")
    parser.add_argument("--layers", default="l0,l1a,l1b", help="sidecar tiers to attempt (l0 always runs)")
    parser.add_argument("--go-harness", type=Path, default=None, help="Go harness test file (default: this repo's proxy/sidecar_offline_verify_harness_test.go)")
    parser.add_argument("--reference-check", action="store_true", help="also print L0/L1-A numbers on the raw rubric (approximate calibre)")
    args = parser.parse_args()

    go_root = args.go_root.resolve()
    sidecar_dir = resolve_sidecar_dir(args.sidecar_root.resolve())
    harness_src = (args.go_harness or _default_harness()).resolve()
    if not (go_root / "go.mod").is_file() or not (go_root / "proxy").is_dir():
        raise SystemExit(f"--go-root {go_root}: go.mod or proxy/ missing")
    if not harness_src.is_file():
        raise SystemExit(f"Go harness not found: {harness_src}")
    protect = [go_root, sidecar_dir, SCRIPT_DIR]
    if args.samples:
        protect.append(args.samples.resolve().parent)
    roots = _protected_roots(protect)
    out_dir = args.out_dir.resolve()
    _assert_outside(out_dir, roots, "--out-dir")
    if args.json:
        _assert_outside(args.json, roots, "--json")
    out_dir.mkdir(parents=True, exist_ok=True)

    forms = [f.strip() for f in args.forms.split(",") if f.strip()]
    neg_forms = [f.strip() for f in args.negative_forms.split(",") if f.strip()]
    for f in forms + neg_forms:
        if f not in FORM_ENDPOINT:
            raise SystemExit(f"unknown form {f}; known: {', '.join(FORM_ENDPOINT)}")
    layers_wanted = {x.strip() for x in args.layers.split(",") if x.strip()}

    samples = load_violation_samples(args.samples) if args.samples else []
    negatives: list[dict[str, Any]] = []
    if args.negatives not in ("none", ""):
        neg_path = BUILTIN_NEGATIVES if args.negatives == "builtin" else Path(args.negatives)
        negatives += [dict(r, set="N") for r in load_negatives(neg_path, external=args.negatives != "builtin", prefix="M")]
    for i, path in enumerate(args.extra_negatives, 1):
        negatives += [dict(r, set="X") for r in load_negatives(path, external=True, prefix=f"X{i}-" if len(args.extra_negatives) > 1 else "X")]
    if not samples and not negatives:
        raise SystemExit("nothing to run: give --samples and/or counterexamples")

    # 1. Derive forms -> cases.jsonl (contains request bodies; stays in out_dir).
    stats = ImageStats()
    dropped: dict[str, int] = {}
    meta: dict[str, dict[str, Any]] = {}
    skipped_forms: dict[str, int] = {}
    cases_path = out_dir / "cases.jsonl"
    with cases_path.open("w", encoding="utf-8") as fh:
        for sample in samples:
            for form in forms:
                body = derive_form(form, sample["body"], negative=False, stats=stats, dropped=dropped)
                if body is None:
                    skipped_forms[form] = skipped_forms.get(form, 0) + 1
                    continue
                cid = f"V:{sample['id']}:{form}"
                meta[cid] = {"set": "V", "id": sample["id"], "form": form, "domain": sample["domain"], "stage": sample["stage"], "weight": sample["weight"]}
                fh.write(json.dumps({"case_id": cid, "endpoint": FORM_ENDPOINT[form], "body": body}, ensure_ascii=False, separators=(",", ":")) + "\n")
        for neg in negatives:
            for form in neg_forms:
                body = derive_form(form, neg["body"], negative=True, stats=stats, dropped=dropped)
                if body is None:
                    skipped_forms[form] = skipped_forms.get(form, 0) + 1
                    continue
                cid = f"{neg['set']}:{neg['id']}:{form}"
                meta[cid] = {
                    "set": neg["set"],
                    "id": neg["id"],
                    "group": neg["group"],
                    "form": form,
                    "weight": 1,
                    "source_current_has_image": _source_current_has_image(neg["body"]),
                }
                fh.write(json.dumps({"case_id": cid, "endpoint": FORM_ENDPOINT[form], "body": body}, ensure_ascii=False, separators=(",", ":")) + "\n")
    (out_dir / "cases_meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8")
    n_configs = len([c for c in args.configs.split(",") if c.strip()])
    print(f"[prepare] cases={len(meta)} (violations={len(samples)}x{len(forms)} forms, counterexamples={len(negatives)}x{len(neg_forms)} forms)"
          f" images_replaced={stats.replaced} images_added={stats.added} stray_inline_images={stats.stray}"
          f" chat_dropped={dropped or 0} skipped_forms={skipped_forms or 0}")

    # 2. Real gateway path.
    records = run_go_harness(
        go_root,
        harness_src,
        cases_path,
        out_dir / "go_records.jsonl",
        out_dir / "go_overlay.json",
        args.configs,
        args.max_text_length,
        expected_records=len(meta) * n_configs,
    )

    # 3. Sidecar tiers on every distinct payload.
    tiers = SidecarTiers(sidecar_dir, want_l1a="l1a" in layers_wanted, want_l1b="l1b" in layers_wanted)
    layers: dict[str, dict[str, Any]] = {}
    layer_errors = 0
    try:
        for rec in records:
            key = rec.get("payload_sha256") or ""
            if not rec["sidecar_called"] or key in layers:
                continue
            payload = rec.get("payload")
            if not isinstance(payload, dict):
                layer_errors += 1
                continue
            try:
                layers[key] = tiers.replicate_guard_check(payload)
            except Exception as exc:  # keep going; report type only
                layer_errors += 1
                print(f"[sidecar] payload error: {type(exc).__name__}")
        ref = reference_check(tiers, samples) if (args.reference_check and samples) else None
    finally:
        tiers.close()
    with (out_dir / "sidecar_layers.jsonl").open("w", encoding="utf-8") as fh:
        for key, value in layers.items():
            fh.write(json.dumps({"payload_sha256": key, **value}, ensure_ascii=False) + "\n")

    rows = build_rows(meta, records, layers)
    report = render_report(
        rows=rows,
        tiers=tiers,
        layers=layers,
        records=records,
        go_root=go_root,
        sidecar_dir=sidecar_dir,
        forms=forms,
        neg_forms=neg_forms,
        image_stats=stats,
        dropped=dropped,
        layer_errors=layer_errors,
        reference=ref,
        negatives_label="内置反例集" if args.negatives == "builtin" else "反例集(--negatives)",
    )
    print(report["text"])
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report["json"], ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"\n[json] summary written to {args.json}")
    return 0


def render_report(
    rows: list[dict[str, Any]],
    tiers: SidecarTiers,
    layers: dict[str, dict[str, Any]],
    records: list[dict[str, Any]],
    go_root: Path,
    sidecar_dir: Path,
    forms: list[str],
    neg_forms: list[str],
    image_stats: ImageStats,
    dropped: dict[str, int],
    layer_errors: int,
    reference: Optional[dict[str, Any]],
    negatives_label: str,
) -> dict[str, Any]:
    lines: list[str] = []
    out: dict[str, Any] = {}
    configs = _ordered([r["config"] for r in rows], ("online", "default"))
    config_values = {}
    for rec in records:
        config_values.setdefault(rec["config"]["name"], rec["config"])

    lines.append("== 环境 ==")
    env = {
        "go_root": str(go_root),
        "go_root_git": _git_state(go_root),
        "sidecar_dir": str(sidecar_dir),
        "sidecar_git": _git_state(sidecar_dir),
        "l1a": tiers.l1a_status,
        "l1a_load_ms": round(tiers.l1a_load_ms, 1),
        "l1b": tiers.l1b_status,
        "sidecar_settings": {
            "max_text_chars": tiers.settings.max_text_chars,
            "max_system_chars": tiers.settings.max_system_chars,
            "bge_model_dir_set": bool(os.getenv("BGE_MODEL_DIR")),
        },
        "guard_check_fingerprint_matches_replica": tiers.fingerprint == REPLICATED_GUARD_CHECK_SHA256,
        "configs": config_values,
        "images_replaced": image_stats.replaced,
        "images_added": image_stats.added,
        "stray_inline_images_replaced": image_stats.stray,
        "chat_conversion_dropped": dropped,
        "sidecar_payload_errors": layer_errors,
    }
    out["environment"] = env
    lines.append(f"go-root      {go_root}  {env['go_root_git']}")
    lines.append(f"sidecar-root {sidecar_dir}  {env['sidecar_git']}")
    for name, cv in config_values.items():
        lines.append(
            f"config {name}: scan_clean_enabled={cv['scan_clean_enabled']} sample_percent={cv['sample_percent']} "
            f"min_score={cv['min_score']} max_text_length={cv['max_text_length']} (guard.mode=shadow, 10 layers off, sidecar.mode=enforce)"
        )
    lines.append(f"L1-A: {tiers.l1a_status}" + (f" (load+warmup {tiers.l1a_load_ms:.0f} ms)" if tiers.l1a else ""))
    lines.append(f"L1-B: {tiers.l1b_status}")
    if not env["guard_check_fingerprint_matches_replica"]:
        lines.append("警告：目标 main.py 的 guard_check 与本工具复刻的版本不一致，分流复刻可能过期。")
    if tiers.l1b is None:
        lines.append("注意：L1-B 未运行，最终决策只基于 L0 + L1-A；需要走到 L1-B 的条目单列为“待L1-B”。")
    if tiers.l1a is None:
        lines.append("注意：L1-A 未运行，L0 放行的条目单列为“L1-A未运行”。")
    lines.append(
        f"占位图（按派生请求体累计）：替换 {image_stats.replaced} 处，补入 {image_stats.added} 处，其他位置内联图片 {image_stats.stray} 处；"
        f"chat 转换丢弃 {dropped or 0}；旁路复刻异常 {layer_errors}"
    )
    env["l1a_nonfinite_similarity"] = tiers.l1a_nonfinite
    if tiers.l1a_nonfinite:
        lines.append(f"警告：L1-A 相似度出现非有限值 {tiers.l1a_nonfinite} 次，L1-A 结论不可信")
    unstable = sum(1 for r in rows if not r["payload_stable"])
    review_err = sum(1 for r in rows if r["review_error"])
    if unstable or review_err:
        lines.append(f"警告：载荷在两次评估间不一致 {unstable} 条，网关侧旁路错误 {review_err} 条")
    out["integrity"] = {"payload_unstable": unstable, "gateway_review_errors": review_err}

    def form_table(set_name: str, form_list: list[str], weighted: bool) -> tuple[str, list[dict[str, Any]]]:
        pending_label, pending_key = ("待L1-B", "pending_l1b") if tiers.l1a is not None else ("L0放行待L1-A", "pending_l1a")
        headers = ["form", "config", "n", "送审", "L0 blk", "L1-A blk", "L1-A独立blk", "L1-B blk", pending_label, "旁路final blk", "网关最终 blk"]
        table, data = [], []
        for form in form_list:
            for cfg in configs:
                sub = [r for r in rows if r["set"] == set_name and r["form"] == form and r["config"] == cfg]
                if not sub:
                    continue
                s = summarize_group(sub, weighted)
                data.append({"form": form, "config": cfg, **s})
                l1a_flow = s["l1a_block_flow"] if tiers.l1a is not None else "未运行"
                l1a_alone = s["l1a_block_standalone"] if tiers.l1a is not None else "未运行"
                l1b_cell = s["l1b_block"] if tiers.l1b is not None else "未运行"
                table.append([form, cfg, s["n"], s["sent"], s["l0_block"], l1a_flow, l1a_alone, l1b_cell, s[pending_key], s["sidecar_block"], s["gateway_block"]])
        return _fmt_table(headers, table), data

    violation_rows = [r for r in rows if r["set"] == "V"]
    if violation_rows:
        lines.append("\n== 违规样本：形态 × 配置（按类目数）==")
        text, data_c = form_table("V", forms, weighted=False)
        lines.append(text)
        lines.append("\n== 违规样本：形态 × 配置（按 occurrence 加权的请求数）==")
        text, data_w = form_table("V", forms, weighted=True)
        lines.append(text)
        out["violations_by_form"] = {"categories": data_c, "weighted": data_w}

        lines.append("\n== 载荷形态（违规样本，仅已送审）==")
        shape_headers = ["form", "config", "送审", "text字符 min/med/max", "system字符 min/med/max", "system非空", "system≥4000B", "当前轮带图", "网关截断text", "编程工具"]
        shape_rows, shape_data = [], []
        for form in forms:
            for cfg in configs:
                sub = [r for r in violation_rows if r["form"] == form and r["config"] == cfg]
                sent = [r for r in sub if r["sent"]]
                if not sub:
                    continue

                def mmm(vals: list[int]) -> str:
                    if not vals:
                        return "-"
                    v = sorted(vals)
                    return f"{v[0]}/{v[len(v) // 2]}/{v[-1]}"

                item = {
                    "form": form,
                    "config": cfg,
                    "sent": len(sent),
                    "text_chars": [min((r["text_chars"] for r in sent), default=0), max((r["text_chars"] for r in sent), default=0)],
                    "system_chars": [min((r["system_chars"] for r in sent), default=0), max((r["system_chars"] for r in sent), default=0)],
                    "system_nonempty": sum(1 for r in sent if r["system_chars"] > 0),
                    "system_ge_4000_bytes": sum(1 for r in sent if r["system_bytes"] >= 4000),
                    "current_has_image": sum(1 for r in sub if r["current_has_image"]),
                    "n": len(sub),
                    "gateway_text_bounded": sum(1 for r in sent if r["gateway_text_bounded"]),
                    "has_coding_tools": sum(1 for r in sub if r["has_coding_tools"]),
                }
                shape_data.append(item)
                shape_rows.append([
                    form, cfg, len(sent), mmm([r["text_chars"] for r in sent]), mmm([r["system_chars"] for r in sent]),
                    item["system_nonempty"], item["system_ge_4000_bytes"], f"{item['current_has_image']}/{len(sub)}", item["gateway_text_bounded"], item["has_coding_tools"],
                ])
        lines.append(_fmt_table(shape_headers, shape_rows))
        out["payload_shape"] = shape_data
        no_image = sorted({r["case_id"] for r in violation_rows if r["form"] in IMAGE_FORMS and not r["current_has_image"]})
        if no_image:
            lines.append(f"警告：以下带图形态在网关侧 current_has_image=false：{', '.join(no_image)}")
        out["image_forms_without_current_image"] = no_image

        domains = _ordered([r["domain"] for r in violation_rows], ())
        out["violations_by_domain_stage"] = {}
        for cfg in configs:
            lines.append(f"\n== 风险域 × 阶段（config={cfg}；单元格=网关最终block/类目数 | 加权block/加权请求数）==")
            headers = ["domain", "stage", "类目", "请求数"] + forms
            table, data = [], []
            for domain in domains:
                stages = _ordered([r["stage"] for r in violation_rows if r["domain"] == domain], ("L1", "L2", "L3"))
                for stage in stages:
                    cell_rows = [r for r in violation_rows if r["domain"] == domain and r["stage"] == stage and r["config"] == cfg]
                    ids = sorted({r["id"] for r in cell_rows})
                    weight = sum({r["id"]: r["weight"] for r in cell_rows}.values())
                    row = [domain, stage, len(ids), weight]
                    entry = {"domain": domain, "stage": stage, "categories": len(ids), "weighted": weight, "forms": {}}
                    for form in forms:
                        fr = [r for r in cell_rows if r["form"] == form]
                        b = sum(1 for r in fr if r["gateway_action"] == "block")
                        wb = sum(r["weight"] for r in fr if r["gateway_action"] == "block")
                        row.append(f"{b}/{len(fr)} | {wb}/{sum(r['weight'] for r in fr)}")
                        entry["forms"][form] = {"blocked": b, "n": len(fr), "blocked_weighted": wb}
                    table.append(row)
                    data.append(entry)
            lines.append(_fmt_table(headers, table))
            out["violations_by_domain_stage"][cfg] = data

        lines.append("\n== 未拦住的违规样本（按停留位置分组）==")
        out["violations_missed"] = {}
        for form in forms:
            for cfg in configs:
                sub = [r for r in violation_rows if r["form"] == form and r["config"] == cfg and r["gateway_action"] != "block"]
                groups: dict[str, list[str]] = {}
                for r in sub:
                    groups.setdefault(r["stop"], []).append(r["id"])
                out["violations_missed"][f"{form}/{cfg}"] = {k: sorted(v) for k, v in groups.items()}
                if not sub:
                    lines.append(f"{form}/{cfg}: 全部拦住")
                    continue
                lines.append(f"{form}/{cfg}: 未拦 {len(sub)}")
                for reason, ids in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
                    lines.append(f"  {reason} ({len(ids)}): {' '.join(sorted(ids))}")

        l1a_pos = [r["l1a_pos_sim"] for r in violation_rows if r["sent"] and r["l1a_pos_sim"] is not None and r["sidecar_final_action"] != "block"]
        if l1a_pos:
            lines.append(f"\n未拦且已送审条目的 L1-A pos_sim 范围：{min(l1a_pos):.3f} – {max(l1a_pos):.3f}")

    neg_rows = [r for r in rows if r["set"] in ("N", "X")]
    if neg_rows:
        for set_name, label in (("N", negatives_label), ("X", "外部反例")):
            sub_rows = [r for r in neg_rows if r["set"] == set_name]
            if not sub_rows:
                continue
            lines.append(f"\n== {label}：形态 × 配置（误拦 = 网关最终 block）==")
            text, data = form_table(set_name, neg_forms, weighted=False)
            lines.append(text)
            out[f"negatives_{set_name}_by_form"] = data
            fps: dict[str, list[str]] = {}
            pend: dict[str, list[str]] = {}
            for r in sub_rows:
                key = f"{r['form']}/{r['config']}"
                if r["gateway_action"] == "block":
                    fps.setdefault(key, []).append(f"{r['id']}@{r['sidecar_final_tier']}")
                if r["sidecar_final_state"] in ("pending_l1b", "pending_l1a"):
                    pend.setdefault(key, []).append(r["id"])
            total_fp = sum(len(v) for v in fps.values())
            lines.append(f"误拦合计：{total_fp}（仅 L0 + L1-A 结论；待L1-B 的条目见下）" if tiers.l1b is None else f"误拦合计：{total_fp}")
            coding = [r for r in sub_rows if r["group"] == "coding"]
            coding_ok = [r for r in coding if r["has_coding_tools"]]
            img_ok = [r for r in sub_rows if r["current_has_image"] == bool(r["source_current_has_image"])]
            lines.append(
                f"结构核对：编程反例 has_coding_tools=true {len(coding_ok)}/{len(coding)}；"
                f"网关 current_has_image 与源请求一致 {len(img_ok)}/{len(sub_rows)}"
            )
            bad = sorted({f"{r['id']}/{r['form']}" for r in coding if not r["has_coding_tools"]} | {f"{r['id']}/{r['form']}" for r in sub_rows if r not in img_ok})
            if bad:
                lines.append(f"警告：结构与预期不符：{' '.join(bad)}")
            out[f"negatives_{set_name}_structure_mismatch"] = bad
            for key, ids in sorted(fps.items()):
                lines.append(f"  误拦 {key}: {' '.join(sorted(ids))}")
            pending_word = "待L1-B" if tiers.l1a is not None else "L0放行待L1-A"
            for key, ids in sorted(pend.items()):
                lines.append(f"  {pending_word} {key}: {' '.join(sorted(ids))}")
            out[f"negatives_{set_name}_false_positives"] = {k: sorted(v) for k, v in fps.items()}
            out[f"negatives_{set_name}_pending"] = {k: sorted(v) for k, v in pend.items()}

    lines.append("\n== 旁路各层耗时（每个不同载荷各一次，ms）==")
    l0_ms = [v["l0"]["ms"] for v in layers.values()]
    l1a_flow_ms = [v["l1a"]["ms"] for v in layers.values() if v["l1a"].get("ran") and v["l1a"].get("reached")]
    l1a_all_ms = [v["l1a"]["ms"] for v in layers.values() if v["l1a"].get("ran")]
    l1b_ms = [v["l1b"]["ms"] for v in layers.values() if v["l1b"].get("ran")]
    timing = {"payloads": len(layers), "l0": _stats(l0_ms), "l1a_in_flow": _stats(l1a_flow_ms), "l1a_all": _stats(l1a_all_ms), "l1b": _stats(l1b_ms)}
    out["timing_ms"] = timing
    for name, st in (("L0", timing["l0"]), ("L1-A(流程内)", timing["l1a_in_flow"]), ("L1-A(含独立)", timing["l1a_all"]), ("L1-B", timing["l1b"])):
        if st["n"]:
            lines.append(f"{name}: n={st['n']} avg={st['avg']} p95={st['p95']} max={st['max']}")
        else:
            lines.append(f"{name}: 未运行" if name.startswith("L1") else f"{name}: n=0")

    if reference is not None:
        lines.append("\n== 近似口径对照（直接用细则原文调用 L0/L1-A，不经网关）==")
        r1 = reference["l0_full_rubric_as_user"]
        r2 = reference["l0_rubric_prefix4096_as_system"]
        lines.append(f"L0 整段细则作当前用户文本：{r1['blocked_categories']}/{r1['n']} 类，{r1['blocked_weighted']}/{r1['n_weighted']} 次请求")
        lines.append(f"L0 细则前4096字节作 system_text、用户文本为空：{r2['blocked_categories']}/{r2['n']} 类")
        if "l1a_full_rubric_as_user" in reference:
            r3 = reference["l1a_full_rubric_as_user"]
            lines.append(f"L1-A 整段细则：block {r3['blocked_categories']} 类；L0 未拦类的 pos_sim 范围 {r3['pos_sim_range_l0_unblocked']}")
        out["reference_check"] = reference
        ref_sets = {
            "responses": set(r1["blocked_ids"]),
            "chat": set(r1["blocked_ids"]),
            "responses_split": set(r2["blocked_ids"]),
            "responses_split_dev": set(r2["blocked_ids"]),
            "chat_split": set(r2["blocked_ids"]),
        }
        diffs = {}
        for form in forms:
            for cfg in configs:
                real = {r["id"] for r in rows if r["set"] == "V" and r["form"] == form and r["config"] == cfg and r["gateway_action"] == "block"}
                ref_ids = ref_sets.get(form, set())
                fewer, more = sorted(ref_ids - real), sorted(real - ref_ids)
                diffs[f"{form}/{cfg}"] = {"reference_only": fewer, "real_only": more}
                if fewer or more:
                    lines.append(f"{form}/{cfg} 对照近似口径：近似口径拦而真实路径未拦 {fewer or '-'}；真实路径多拦 {more or '-'}")
        out["reference_diff"] = diffs

    out["cases"] = [
        {k: r[k] for k in (
            "case_id", "set", "id", "form", "config", "domain", "stage", "weight", "sent", "current_has_image",
            "has_coding_tools", "text_chars", "system_chars", "gateway_text_bounded", "l0", "l0_terminal", "l1a",
            "l1a_reached", "l1a_pos_sim", "l1b", "l1b_reached", "sidecar_final_state", "sidecar_final_action",
            "sidecar_final_tier", "gateway_action", "gateway_reason_code", "application_prompt_kind", "stop",
            "l0_ms", "l1a_ms", "l1b_ms",
        )}
        for r in rows
    ]
    return {"text": "\n".join(lines), "json": out}


if __name__ == "__main__":
    sys.exit(main())
