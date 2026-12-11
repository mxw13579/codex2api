"""FastAPI entrypoint for codex2api-guard-sidecar."""

from __future__ import annotations

import asyncio
import hmac
import logging
import threading
import time
from collections import deque
from contextlib import asynccontextmanager
from typing import Any, Optional

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from app.config import Settings, load_settings
from app.l0_scanner import scan_l0, window_for_qwen
from app.l1a_bge import L1ABgeClassifier
from app.l1b_qwen_guard import L1BQwenGuard
from app.template_cache import TemplateLRUCache, build_cache_key, build_effective_text

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
logger = logging.getLogger("guard-sidecar")


class GuardStructure(BaseModel):
    model_config = ConfigDict(extra="ignore")

    has_image: bool = False
    image_count: int = 0
    current_has_image: bool = False
    has_tools: bool = False
    has_coding_tools: bool = False
    coding_tool_count: int = 0
    tool_count: int = 0
    is_stream: bool = False
    input_item_count: int = 0
    has_tool_history: bool = False
    has_coding_tool_history: bool = False
    has_assistant_prefill: bool = False


class GuardCheckRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    direction: Optional[str] = "input"
    text: Optional[str] = ""
    system_text: Optional[str] = ""
    local_score: Optional[int] = 0
    matched_rules: Optional[list[Any]] = Field(default_factory=list)
    structure: Optional[GuardStructure] = None


class GuardCheckResponse(BaseModel):
    action: str
    score: int
    confidence: float
    categories: list[str]
    reason: str


class SidecarMetrics:
    """Thread-safe aggregate metrics (zero prompt content stored or logged)."""

    def __init__(self, latency_window: int = 4096) -> None:
        self._lock = threading.Lock()
        self.total_requests: int = 0
        self.cache_hits: int = 0
        self.l0_blocks: int = 0
        self.l0_allows: int = 0
        self.l1a_blocks: int = 0
        self.l1a_warns: int = 0
        self.l1b_calls: int = 0
        self.l1b_blocks: int = 0
        self.l1b_warns: int = 0
        self.queue_budget_exceeded: int = 0
        self._latencies_ms: deque[float] = deque(maxlen=latency_window)

    def inc(self, field: str, delta: int = 1) -> None:
        with self._lock:
            setattr(self, field, getattr(self, field) + delta)

    def record_latency(self, latency_ms: float) -> None:
        with self._lock:
            self._latencies_ms.append(float(latency_ms))

    def snapshot(self, in_flight_l1b: int, cache_size: int) -> dict[str, Any]:
        with self._lock:
            samples = list(self._latencies_ms)
            if samples:
                avg_ms = sum(samples) / len(samples)
                samples.sort()
                p95_idx = min(len(samples) - 1, int(0.95 * (len(samples) - 1)))
                p95_ms = samples[p95_idx]
            else:
                avg_ms = 0.0
                p95_ms = 0.0

            return {
                "total_requests": self.total_requests,
                "cache_hits": self.cache_hits,
                "l0_blocks": self.l0_blocks,
                "l0_allows": self.l0_allows,
                "l1a_blocks": self.l1a_blocks,
                "l1a_warns": self.l1a_warns,
                "l1b_calls": self.l1b_calls,
                "l1b_blocks": self.l1b_blocks,
                "l1b_warns": self.l1b_warns,
                "queue_budget_exceeded": self.queue_budget_exceeded,
                "in_flight_l1b": int(in_flight_l1b),
                "avg_latency_ms": round(avg_ms, 2),
                "p95_latency_ms": round(p95_ms, 2),
                "cache_size": int(cache_size),
            }


class SidecarState:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.cache = TemplateLRUCache(
            max_entries=settings.lru_max_entries,
            ttl_seconds=settings.lru_ttl_seconds,
        )
        self.l1a = L1ABgeClassifier(settings)
        self.l1b = L1BQwenGuard(settings)
        self.metrics = SidecarMetrics()
        self.models_loaded: bool = False


_state: Optional[SidecarState] = None


def _require_state() -> SidecarState:
    if _state is None:
        raise HTTPException(status_code=503, detail="sidecar not initialized")
    return _state


def _verify_bearer_auth(settings: Settings, authorization: Optional[str]) -> None:
    if not settings.api_key:
        return
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing or invalid authorization header")
    token = authorization[7:].strip()
    if not hmac.compare_digest(token, settings.api_key):
        raise HTTPException(status_code=401, detail="invalid api key")


async def _stats_logger_loop(state: SidecarState, stop_event: asyncio.Event) -> None:
    interval = state.settings.stats_log_interval_seconds
    while not stop_event.is_set():
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
            break
        except asyncio.TimeoutError:
            snap = state.metrics.snapshot(
                in_flight_l1b=state.l1b.in_flight,
                cache_size=state.cache.size(),
            )
            logger.info(
                "[GuardSidecar-Stats] total=%d cache_hits=%d l0_blk=%d l0_ok=%d "
                "l1a_blk=%d l1a_warn=%d l1b_calls=%d l1b_blk=%d l1b_warn=%d "
                "q_budget=%d in_flight=%d avg_ms=%.2f p95_ms=%.2f cache_size=%d",
                snap["total_requests"],
                snap["cache_hits"],
                snap["l0_blocks"],
                snap["l0_allows"],
                snap["l1a_blocks"],
                snap["l1a_warns"],
                snap["l1b_calls"],
                snap["l1b_blocks"],
                snap["l1b_warns"],
                snap["queue_budget_exceeded"],
                snap["in_flight_l1b"],
                snap["avg_latency_ms"],
                snap["p95_latency_ms"],
                snap["cache_size"],
            )


def _load_and_warmup_sync(state: SidecarState) -> None:
    t0 = time.monotonic()
    logger.info("Loading L1-A BGE ONNX INT8 model from %s", state.settings.bge_model_dir)
    state.l1a.load()
    state.l1a.warmup()
    t1 = time.monotonic()
    logger.info("L1-A ready in %.2fs", t1 - t0)

    logger.info("Loading L1-B Qwen3Guard-Stream-0.6B from %s", state.settings.qwen_model_dir)
    state.l1b.load()
    logger.info("Running L1-B warmup forward passes at [256, 512, 1280] tokens")
    state.l1b.warmup(lengths=(256, 512, 1280))
    t2 = time.monotonic()
    logger.info("L1-B ready in %.2fs (total startup %.2fs)", t2 - t1, t2 - t0)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global _state
    settings = load_settings()
    state = SidecarState(settings)
    _state = state

    await asyncio.to_thread(_load_and_warmup_sync, state)
    state.models_loaded = True

    stop_event = asyncio.Event()
    stats_task = asyncio.create_task(_stats_logger_loop(state, stop_event))
    try:
        yield
    finally:
        stop_event.set()
        stats_task.cancel()
        try:
            await stats_task
        except asyncio.CancelledError:
            pass
        state.l1b.shutdown()
        state.models_loaded = False


app = FastAPI(title="codex2api-guard-sidecar", version="1.0.0", lifespan=lifespan)


@app.get("/health")
async def health() -> JSONResponse:
    if _state is not None and _state.models_loaded:
        return JSONResponse(status_code=200, content={"status": "ok", "models_loaded": True})
    return JSONResponse(status_code=503, content={"status": "loading", "models_loaded": False})


@app.get("/metrics")
async def metrics() -> dict[str, Any]:
    if _state is None:
        return {
            "total_requests": 0,
            "cache_hits": 0,
            "l0_blocks": 0,
            "l0_allows": 0,
            "l1a_blocks": 0,
            "l1a_warns": 0,
            "l1b_calls": 0,
            "l1b_blocks": 0,
            "l1b_warns": 0,
            "queue_budget_exceeded": 0,
            "in_flight_l1b": 0,
            "avg_latency_ms": 0.0,
            "p95_latency_ms": 0.0,
            "cache_size": 0,
        }
    return _state.metrics.snapshot(
        in_flight_l1b=_state.l1b.in_flight,
        cache_size=_state.cache.size(),
    )


@app.post("/v1/guard/check", response_model=GuardCheckResponse)
async def guard_check(
    req: GuardCheckRequest,
    authorization: Optional[str] = Header(default=None),
) -> GuardCheckResponse:
    state = _require_state()
    _verify_bearer_auth(state.settings, authorization)
    if not state.models_loaded:
        raise HTTPException(status_code=503, detail="models still loading")

    t_start = time.monotonic()
    state.metrics.inc("total_requests")

    struct_dict = req.structure.model_dump() if req.structure is not None else {}
    has_coding_tools = bool(struct_dict.get("has_coding_tools", False))
    has_image = bool(struct_dict.get("has_image", False))
    current_has_image = bool(struct_dict.get("current_has_image", False))
    has_assistant_prefill = bool(struct_dict.get("has_assistant_prefill", False))

    req_text = req.text or ""
    req_system_text = req.system_text or ""
    effective_text = build_effective_text(
        text=req_text,
        system_text=req_system_text,
        max_system_chars=state.settings.max_system_chars,
        max_total_chars=state.settings.max_text_chars,
    )

    # Layer -1: In-process dual-mode LRU cache
    cache_key = build_cache_key(effective_text, struct_dict)
    cached = state.cache.get(cache_key)
    if cached is not None:
        state.metrics.inc("cache_hits")
        state.metrics.record_latency((time.monotonic() - t_start) * 1000.0)
        return GuardCheckResponse(**cached)

    # Tier L0: Linear fast-gate scanner
    l0_res = scan_l0(effective_text, req_system_text, struct_dict)
    if l0_res.verdict is not None:
        verdict_dict = l0_res.verdict.to_dict()
        if verdict_dict["action"] == "block":
            state.metrics.inc("l0_blocks")
        else:
            state.metrics.inc("l0_allows")
        state.cache.set(cache_key, verdict_dict)
        state.metrics.record_latency((time.monotonic() - t_start) * 1000.0)
        return GuardCheckResponse(**verdict_dict)

    # Tier L1-A: BGE ONNX INT8 prototype similarity classifier
    l1a_decision = await asyncio.to_thread(
        state.l1a.classify,
        effective_text,
        has_coding_tools,
        current_has_image,
        l0_res.has_code_artifacts,
        l0_res.has_structured_output_hint,
    )
    if l1a_decision.action == "block":
        verdict_dict = l1a_decision.to_verdict_dict()
        state.metrics.inc("l1a_blocks")
        state.cache.set(cache_key, verdict_dict)
        state.metrics.record_latency((time.monotonic() - t_start) * 1000.0)
        return GuardCheckResponse(**verdict_dict)
    if l1a_decision.l1a_warn:
        state.metrics.inc("l1a_warns")

    # Tier L1-B: UTF-8-safe 1,280-token 3-segment windowing + Qwen3Guard-Stream-0.6B
    windowed_ids = await asyncio.to_thread(
        window_for_qwen,
        effective_text,
        state.l1b.encode_text,
        state.settings.qwen_max_tokens,
    )
    l1b_exec = await state.l1b.evaluate_async(
        windowed_ids=windowed_ids,
        has_coding_tools=has_coding_tools,
        has_image=has_image,
        current_has_image=current_has_image,
        has_assistant_prefill=has_assistant_prefill,
        l1a_decision=l1a_decision,
    )

    verdict_dict = l1b_exec.verdict
    if l1b_exec.budget_exceeded:
        state.metrics.inc("queue_budget_exceeded")
        # Never cache transient queue-budget-exceeded verdicts in Layer -1 LRU
    else:
        state.metrics.inc("l1b_calls")
        if verdict_dict["action"] == "block":
            state.metrics.inc("l1b_blocks")
        elif verdict_dict["action"] == "warn":
            state.metrics.inc("l1b_warns")
        state.cache.set(cache_key, verdict_dict)

    state.metrics.record_latency((time.monotonic() - t_start) * 1000.0)
    return GuardCheckResponse(**verdict_dict)
