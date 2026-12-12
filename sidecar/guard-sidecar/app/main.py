"""FastAPI entrypoint for codex2api-guard-sidecar."""

from __future__ import annotations

import asyncio
import hmac
import logging
import os
import threading
import time
from collections import deque
from contextlib import asynccontextmanager
from typing import Annotated, Any, Literal, Optional

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.blocked_templates import TEMPLATE_GROUPS, match_template
from app.config import Settings, load_settings
from app.l0_scanner import scan_l0, window_for_qwen
from app.policy import compute_policy_digest, parse_runtime_policy
from app.template_cache import TemplateLRUCache, build_cache_key, build_effective_text

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
logger = logging.getLogger("guard-sidecar")


def _read_proc_status_metrics() -> tuple[float, float, int]:
    """Read Linux /proc/self/status for (rss_mb, peak_rss_mb, threads); fallback cleanly on non-Linux."""
    rss_mb = 0.0
    peak_mb = 0.0
    threads = 1
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    rss_mb = int(line.split()[1]) / 1024.0
                elif line.startswith("VmHWM:") or line.startswith("VmPeak:"):
                    if line.startswith("VmHWM:") or peak_mb == 0.0:
                        peak_mb = int(line.split()[1]) / 1024.0
                elif line.startswith("Threads:"):
                    threads = int(line.split()[1])
    except OSError:
        try:
            import resource

            ru = resource.getrusage(resource.RUSAGE_SELF)
            # macOS ru_maxrss is bytes; Linux is KiB
            rss_mb = (ru.ru_maxrss / (1024.0 * 1024.0)) if os.uname().sysname == "Darwin" else (ru.ru_maxrss / 1024.0)
            peak_mb = rss_mb
        except Exception:
            pass
    return round(rss_mb, 1), round(peak_mb, 1), threads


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
    policy: Optional[dict[str, Any]] = None


class TemplateCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    digests: list[Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]] = Field(min_length=1)


class TemplateCheckResponse(BaseModel):
    action: Literal["allow", "block"]
    tier: Literal["TEMPLATE"] = "TEMPLATE"


class GuardCheckResponse(BaseModel):
    action: str
    raw_action: str = "allow"
    score: int
    confidence: float
    categories: list[str]
    reason: str
    tier: str = "L0"
    latency_ms: float = 0.0
    tier_latencies_ms: dict[str, float] = Field(default_factory=dict)


def _calc_avg_p95(samples: list[float]) -> tuple[float, float]:
    if not samples:
        return 0.0, 0.0
    avg_ms = sum(samples) / len(samples)
    ordered = sorted(samples)
    p95_idx = min(len(ordered) - 1, int(0.95 * (len(ordered) - 1)))
    return round(avg_ms, 2), round(ordered[p95_idx], 2)


class SidecarMetrics:
    """Thread-safe aggregate + per-tier + per-category + live resource metrics (zero prompt content stored)."""

    def __init__(self, latency_window: int = 4096) -> None:
        self._lock = threading.Lock()
        self.started_at: float = time.monotonic()

        # Legacy & top-level counters
        self.total_requests: int = 0
        self.cache_hits: int = 0
        self.template_checks: int = 0
        self.template_blocks: int = 0
        self.l0_calls: int = 0
        self.l0_blocks: int = 0
        self.l0_warns: int = 0
        self.l0_shadows: int = 0
        self.l0_allows: int = 0

        self.l1a_calls: int = 0
        self.l1a_blocks: int = 0
        self.l1a_warns: int = 0
        self.l1a_shadows: int = 0
        self.l1a_fast_path_allows: int = 0

        self.l1b_calls: int = 0
        self.l1b_blocks: int = 0
        self.l1b_warns: int = 0
        self.l1b_shadows: int = 0
        self.l1b_allows: int = 0
        self.queue_budget_exceeded: int = 0

        # Cumulative wall compute time per tier (ms)
        self.l0_total_ms: float = 0.0
        self.l1a_total_ms: float = 0.0
        self.l1b_total_ms: float = 0.0

        self._latencies_ms: deque[float] = deque(maxlen=latency_window)
        self._l0_latencies_ms: deque[float] = deque(maxlen=latency_window)
        self._l1a_latencies_ms: deque[float] = deque(maxlen=latency_window)
        self._l1b_latencies_ms: deque[float] = deque(maxlen=latency_window)
        self._l1b_queue_ms: deque[float] = deque(maxlen=latency_window)

        self.category_hits: dict[str, dict[str, int]] = {}

        # Resource tracking (measured model RSS deltas + rolling CPU%)
        self.base_rss_mb: float = 0.0
        self.l1a_model_mb: float = 0.0
        self.l1b_model_mb: float = 0.0
        self.cpu_percent: float = 0.0

    def inc(self, field: str, delta: int = 1) -> None:
        with self._lock:
            setattr(self, field, getattr(self, field) + delta)

    def record_template_check(self, blocked: bool) -> None:
        with self._lock:
            self.template_checks += 1
            if blocked:
                self.template_blocks += 1

    def record_latency(self, latency_ms: float) -> None:
        with self._lock:
            self._latencies_ms.append(float(latency_ms))

    def record_tier_latency(self, tier: str, ms: float, queue_ms: Optional[float] = None) -> None:
        with self._lock:
            val = max(0.0, float(ms))
            if tier == "l0":
                self.l0_calls += 1
                self.l0_total_ms += val
                self._l0_latencies_ms.append(val)
            elif tier == "l1a":
                self.l1a_calls += 1
                self.l1a_total_ms += val
                self._l1a_latencies_ms.append(val)
            elif tier == "l1b":
                self.l1b_total_ms += val
                self._l1b_latencies_ms.append(val)
                if queue_ms is not None:
                    self._l1b_queue_ms.append(max(0.0, float(queue_ms)))

    def record_category_verdict(self, action: str, categories: list[str]) -> None:
        if action not in ("block", "warn", "shadow") or not categories:
            return
        with self._lock:
            for slug in categories:
                key = str(slug).strip()
                if not key:
                    continue
                bucket = self.category_hits.setdefault(key, {"block": 0, "warn": 0, "shadow": 0})
                bucket[action] = bucket.get(action, 0) + 1

    def set_model_memory_breakdown(self, base_mb: float, l1a_mb: float, l1b_mb: float) -> None:
        with self._lock:
            self.base_rss_mb = round(max(0.0, base_mb), 1)
            self.l1a_model_mb = round(max(0.0, l1a_mb), 1)
            self.l1b_model_mb = round(max(0.0, l1b_mb), 1)

    def set_cpu_percent(self, pct: float) -> None:
        with self._lock:
            self.cpu_percent = round(max(0.0, pct), 1)

    def snapshot(
        self,
        in_flight_l1b: int,
        cache_size: int,
        cache_max_entries: int = 32768,
        l1b_workers: int = 4,
        l1b_omp_threads: int = 4,
    ) -> dict[str, Any]:
        rss_mb, peak_rss_mb, threads = _read_proc_status_metrics()
        with self._lock:
            avg_ms, p95_ms = _calc_avg_p95(list(self._latencies_ms))
            l0_avg, l0_p95 = _calc_avg_p95(list(self._l0_latencies_ms))
            l1a_avg, l1a_p95 = _calc_avg_p95(list(self._l1a_latencies_ms))
            l1b_avg, l1b_p95 = _calc_avg_p95(list(self._l1b_latencies_ms))
            l1b_q_avg, _ = _calc_avg_p95(list(self._l1b_queue_ms))

            total_compute_ms = self.l0_total_ms + self.l1a_total_ms + self.l1b_total_ms
            if total_compute_ms > 0:
                share_l0 = round(self.l0_total_ms * 100.0 / total_compute_ms, 2)
                share_l1a = round(self.l1a_total_ms * 100.0 / total_compute_ms, 2)
                share_l1b = round(max(0.0, 100.0 - share_l0 - share_l1a), 2)
            else:
                share_l0, share_l1a, share_l1b = 0.0, 0.0, 0.0

            cache_hit_rate = round(
                (self.cache_hits * 100.0 / self.total_requests) if self.total_requests > 0 else 0.0,
                2,
            )
            cat_hits_copy = {k: dict(v) for k, v in self.category_hits.items()}
            uptime_s = round(max(0.0, time.monotonic() - self.started_at), 1)

            return {
                # Legacy flat fields preserved for full backward compatibility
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
                "avg_latency_ms": avg_ms,
                "p95_latency_ms": p95_ms,
                "cache_size": int(cache_size),
                "template_checks": self.template_checks,
                "template_blocks": self.template_blocks,
                "template_groups": TEMPLATE_GROUPS,
                # Rich v1.1.0 telemetry
                "uptime_seconds": uptime_s,
                "resources": {
                    "rss_mb": rss_mb,
                    "peak_rss_mb": peak_rss_mb,
                    "base_mb": self.base_rss_mb,
                    "l1a_model_mb": self.l1a_model_mb,
                    "l1b_model_mb": self.l1b_model_mb,
                    "cpu_percent": self.cpu_percent,
                    "cpu_cores_used": round(self.cpu_percent / 100.0, 2),
                    "threads": threads,
                    "l1b_workers": int(l1b_workers),
                    "l1b_omp_threads": int(l1b_omp_threads),
                },
                "compute_share_pct": {
                    "l0": share_l0,
                    "l1a": share_l1a,
                    "l1b": share_l1b,
                },
                "tiers": {
                    "cache": {
                        "hits": self.cache_hits,
                        "hit_rate_pct": cache_hit_rate,
                        "size": int(cache_size),
                        "max_entries": int(cache_max_entries),
                    },
                    "l0": {
                        "calls": self.l0_calls,
                        "allows": self.l0_allows,
                        "warns": self.l0_warns,
                        "shadows": self.l0_shadows,
                        "blocks": self.l0_blocks,
                        "avg_ms": l0_avg,
                        "p95_ms": l0_p95,
                        "total_time_ms": round(self.l0_total_ms, 1),
                    },
                    "l1a": {
                        "calls": self.l1a_calls,
                        "fast_path_allows": self.l1a_fast_path_allows,
                        "warns": self.l1a_warns,
                        "shadows": self.l1a_shadows,
                        "blocks": self.l1a_blocks,
                        "avg_ms": l1a_avg,
                        "p95_ms": l1a_p95,
                        "total_time_ms": round(self.l1a_total_ms, 1),
                    },
                    "l1b": {
                        "calls": self.l1b_calls,
                        "allows": self.l1b_allows,
                        "warns": self.l1b_warns,
                        "shadows": self.l1b_shadows,
                        "blocks": self.l1b_blocks,
                        "queue_budget_exceeded": self.queue_budget_exceeded,
                        "in_flight": int(in_flight_l1b),
                        "workers": int(l1b_workers),
                        "avg_ms": l1b_avg,
                        "p95_ms": l1b_p95,
                        "avg_queue_ms": l1b_q_avg,
                        "total_time_ms": round(self.l1b_total_ms, 1),
                    },
                },
                "category_hits": cat_hits_copy,
            }


class SidecarState:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.cache = TemplateLRUCache(
            max_entries=settings.lru_max_entries,
            ttl_seconds=settings.lru_ttl_seconds,
        )
        self.template_only = os.getenv("GUARD_TEMPLATE_ONLY", "").strip().lower() == "true"
        self.l1a = None
        self.l1b = None
        if not self.template_only:
            from app.l1a_bge import L1ABgeClassifier
            from app.l1b_qwen_guard import L1BQwenGuard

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


async def _cpu_sampler_loop(state: SidecarState, stop_event: asyncio.Event) -> None:
    prev_cpu = time.process_time()
    prev_wall = time.monotonic()
    while not stop_event.is_set():
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=5.0)
            break
        except asyncio.TimeoutError:
            now_cpu = time.process_time()
            now_wall = time.monotonic()
            d_wall = max(0.05, now_wall - prev_wall)
            d_cpu = max(0.0, now_cpu - prev_cpu)
            state.metrics.set_cpu_percent((d_cpu / d_wall) * 100.0)
            prev_cpu, prev_wall = now_cpu, now_wall


async def _stats_logger_loop(state: SidecarState, stop_event: asyncio.Event) -> None:
    interval = state.settings.stats_log_interval_seconds
    while not stop_event.is_set():
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
            break
        except asyncio.TimeoutError:
            snap = state.metrics.snapshot(
                in_flight_l1b=state.l1b.in_flight if state.l1b is not None else 0,
                cache_size=state.cache.size(),
                cache_max_entries=state.settings.lru_max_entries,
                l1b_workers=state.settings.l1b_workers,
                l1b_omp_threads=state.settings.l1b_omp_threads,
            )
            res = snap["resources"]
            l1a_t = snap["tiers"]["l1a"]
            logger.info(
                "[GuardSidecar-Stats] total=%d cache_hits=%d l0_blk=%d l0_ok=%d "
                "l1a_blk=%d l1a_warn=%d l1a_fast=%d l1b_calls=%d l1b_blk=%d l1b_warn=%d "
                "q_budget=%d in_flight=%d avg_ms=%.2f p95_ms=%.2f cpu=%.1f%% rss=%.1fMB cache=%d",
                snap["total_requests"],
                snap["cache_hits"],
                snap["l0_blocks"],
                snap["l0_allows"],
                snap["l1a_blocks"],
                snap["l1a_warns"],
                l1a_t["fast_path_allows"],
                snap["l1b_calls"],
                snap["l1b_blocks"],
                snap["l1b_warns"],
                snap["queue_budget_exceeded"],
                snap["in_flight_l1b"],
                snap["avg_latency_ms"],
                snap["p95_latency_ms"],
                res["cpu_percent"],
                res["rss_mb"],
                snap["cache_size"],
            )


def _load_and_warmup_sync(state: SidecarState) -> None:
    t0 = time.monotonic()
    rss_before, _, _ = _read_proc_status_metrics()

    logger.info("Loading L1-A BGE ONNX INT8 model from %s", state.settings.bge_model_dir)
    state.l1a.load()
    state.l1a.warmup()
    t1 = time.monotonic()
    rss_after_l1a, _, _ = _read_proc_status_metrics()
    logger.info("L1-A ready in %.2fs (rss=%.1fMB)", t1 - t0, rss_after_l1a)

    logger.info("Loading L1-B Qwen3Guard-Stream-0.6B from %s", state.settings.qwen_model_dir)
    state.l1b.load()
    logger.info("Running L1-B warmup forward passes at [256, 512, 768] tokens")
    state.l1b.warmup(lengths=(256, 512, 768))
    t2 = time.monotonic()
    rss_after_l1b, _, _ = _read_proc_status_metrics()

    l1a_delta = max(0.0, rss_after_l1a - rss_before)
    l1b_delta = max(0.0, rss_after_l1b - rss_after_l1a)
    state.metrics.set_model_memory_breakdown(rss_before, l1a_delta, l1b_delta)
    logger.info(
        "L1-B ready in %.2fs (total startup %.2fs, rss_base=%.1fMB l1a=+%.1fMB l1b=+%.1fMB total=%.1fMB)",
        t2 - t1,
        t2 - t0,
        rss_before,
        l1a_delta,
        l1b_delta,
        rss_after_l1b,
    )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global _state
    settings = load_settings()
    state = SidecarState(settings)
    _state = state

    if not state.template_only:
        await asyncio.to_thread(_load_and_warmup_sync, state)
        state.models_loaded = True

    stop_event = asyncio.Event()
    stats_task = asyncio.create_task(_stats_logger_loop(state, stop_event))
    cpu_task = asyncio.create_task(_cpu_sampler_loop(state, stop_event))
    try:
        yield
    finally:
        stop_event.set()
        for task in (stats_task, cpu_task):
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        _state = None
        if state.l1b is not None:
            state.l1b.shutdown()
        state.models_loaded = False


app = FastAPI(title="codex2api-guard-sidecar", version="1.2.1", lifespan=lifespan)


@app.get("/health")
async def health() -> JSONResponse:
    models_loaded = _state is not None and _state.models_loaded
    ready = models_loaded or (_state is not None and _state.template_only)
    return JSONResponse(
        status_code=200 if ready else 503,
        content={
            "status": "ok" if ready else "loading",
            "templates_ready": ready,
            "models_loaded": models_loaded,
            "version": app.version,
        },
    )


@app.get("/metrics")
async def metrics() -> dict[str, Any]:
    if _state is None:
        return SidecarMetrics().snapshot(in_flight_l1b=0, cache_size=0)
    return _state.metrics.snapshot(
        in_flight_l1b=_state.l1b.in_flight if _state.l1b is not None else 0,
        cache_size=_state.cache.size(),
        cache_max_entries=_state.settings.lru_max_entries,
        l1b_workers=_state.settings.l1b_workers,
        l1b_omp_threads=_state.settings.l1b_omp_threads,
    )


@app.post("/v1/guard/cache/clear")
async def clear_cache(authorization: Optional[str] = Header(default=None)) -> dict[str, Any]:
    state = _require_state()
    _verify_bearer_auth(state.settings, authorization)
    cleared = state.cache.clear()
    return {"ok": True, "cleared_entries": cleared}


@app.post(
    "/v1/guard/templates/check",
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": TemplateCheckRequest.model_json_schema()}},
        },
    },
)
async def template_check(
    request: Request,
    authorization: Optional[str] = Header(default=None),
) -> TemplateCheckResponse:
    state = _require_state()
    _verify_bearer_auth(state.settings, authorization)
    # FastAPI's default validation errors can echo rejected input, including extra fields.
    try:
        req = TemplateCheckRequest.model_validate_json(await request.body())
    except ValidationError:
        raise HTTPException(status_code=422, detail="invalid template digests") from None

    blocked = match_template(req.digests)
    state.metrics.record_template_check(blocked)
    return TemplateCheckResponse(action="block" if blocked else "allow")


@app.post("/v1/guard/check", response_model=GuardCheckResponse)
async def guard_check(
    req: GuardCheckRequest,
    authorization: Optional[str] = Header(default=None),
) -> GuardCheckResponse:
    state = _require_state()
    _verify_bearer_auth(state.settings, authorization)
    if state.template_only:
        raise HTTPException(status_code=503, detail="models disabled in template-only mode")
    if not state.models_loaded:
        raise HTTPException(status_code=503, detail="models still loading")

    t_start = time.monotonic()
    state.metrics.inc("total_requests")

    runtime_policy = parse_runtime_policy(req.policy)
    policy_digest = compute_policy_digest(runtime_policy)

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

    # Layer -1: In-process dual-mode LRU cache (keyed by policy_digest)
    cache_key = build_cache_key(effective_text, struct_dict, policy_digest=policy_digest)
    cached = state.cache.get(cache_key)
    if cached is not None:
        state.metrics.inc("cache_hits")
        total_ms = round((time.monotonic() - t_start) * 1000.0, 2)
        state.metrics.record_latency(total_ms)
        out = dict(cached)
        out["latency_ms"] = total_ms
        out.setdefault("tier", "CACHE")
        out.setdefault("raw_action", out.get("action", "allow"))
        out.setdefault("tier_latencies_ms", {})
        return GuardCheckResponse(**out)

    tier_latencies: dict[str, float] = {}

    # Tier L0: Linear fast-gate scanner
    t_l0 = time.monotonic()
    l0_res = scan_l0(effective_text, req_system_text, struct_dict, policy=runtime_policy)
    l0_ms = round((time.monotonic() - t_l0) * 1000.0, 2)
    tier_latencies["l0"] = l0_ms
    state.metrics.record_tier_latency("l0", l0_ms)

    if l0_res.verdict is not None:
        verdict_dict = l0_res.verdict.to_dict()
        act = verdict_dict["action"]
        if act == "block":
            state.metrics.inc("l0_blocks")
        elif act == "warn":
            state.metrics.inc("l0_warns")
        elif act == "shadow":
            state.metrics.inc("l0_shadows")
        else:
            state.metrics.inc("l0_allows")
        state.metrics.record_category_verdict(act, verdict_dict.get("categories", []))
        total_ms = round((time.monotonic() - t_start) * 1000.0, 2)
        verdict_dict["tier"] = "L0"
        verdict_dict["latency_ms"] = total_ms
        verdict_dict["tier_latencies_ms"] = dict(tier_latencies)
        state.cache.set(cache_key, verdict_dict)
        state.metrics.record_latency(total_ms)
        return GuardCheckResponse(**verdict_dict)

    # Tier L1-A: BGE ONNX INT8 prototype similarity classifier
    t_l1a = time.monotonic()
    l1a_decision = await asyncio.to_thread(
        state.l1a.classify,
        effective_text,
        has_coding_tools,
        current_has_image,
        l0_res.has_code_artifacts,
        l0_res.has_structured_output_hint,
        runtime_policy,
    )
    l1a_ms = round((time.monotonic() - t_l1a) * 1000.0, 2)
    tier_latencies["l1a"] = l1a_ms
    state.metrics.record_tier_latency("l1a", l1a_ms)

    if l1a_decision.action == "block":
        verdict_dict = l1a_decision.to_verdict_dict()
        state.metrics.inc("l1a_blocks")
        state.metrics.record_category_verdict("block", verdict_dict.get("categories", []))
        total_ms = round((time.monotonic() - t_start) * 1000.0, 2)
        verdict_dict["tier"] = "L1-A"
        verdict_dict["latency_ms"] = total_ms
        verdict_dict["tier_latencies_ms"] = dict(tier_latencies)
        state.cache.set(cache_key, verdict_dict)
        state.metrics.record_latency(total_ms)
        return GuardCheckResponse(**verdict_dict)

    if l1a_decision.action == "warn":
        state.metrics.inc("l1a_warns")
    elif l1a_decision.action == "shadow":
        state.metrics.inc("l1a_shadows")

    # Smart L1-B Routing / Fast-Path Short-Circuit
    routing = runtime_policy.routing
    skip_l1b = False
    skip_reason = ""
    if routing.l1b_mode == "disabled":
        skip_l1b = True
        skip_reason = "L1-A allow (L1-B disabled)"
    elif has_coding_tools and not current_has_image and not has_assistant_prefill and not l1a_decision.l1a_warn:
        if routing.coding_fast_path_mode == "skip_l1b":
            skip_l1b = True
            skip_reason = "L1-A coding lane fast-path allow (skip_l1b)"
        elif routing.coding_fast_path_mode == "smart" and not l0_res.has_risk_anchor:
            sample_bucket = int(cache_key[:4], 16) % 100
            if sample_bucket >= routing.coding_sample_percent:
                skip_l1b = True
                skip_reason = "L1-A smart coding fast-path allow"

    if skip_l1b:
        verdict_dict = l1a_decision.to_verdict_dict()
        if verdict_dict["action"] == "allow":
            verdict_dict["reason"] = skip_reason
            state.metrics.inc("l1a_fast_path_allows")
        else:
            state.metrics.record_category_verdict(verdict_dict["action"], verdict_dict.get("categories", []))
        total_ms = round((time.monotonic() - t_start) * 1000.0, 2)
        verdict_dict["tier"] = "L1-A"
        verdict_dict["latency_ms"] = total_ms
        verdict_dict["tier_latencies_ms"] = dict(tier_latencies)
        state.cache.set(cache_key, verdict_dict)
        state.metrics.record_latency(total_ms)
        return GuardCheckResponse(**verdict_dict)

    # Tier L1-B: UTF-8-safe 3-segment windowing + Qwen3Guard-Stream-0.6B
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
        policy=runtime_policy,
    )

    verdict_dict = dict(l1b_exec.verdict)
    verdict_dict.setdefault("raw_action", verdict_dict.get("action", "allow"))
    if l1b_exec.budget_exceeded:
        state.metrics.inc("queue_budget_exceeded")
        verdict_dict["tier"] = "QUEUE_BUDGET"
        state.metrics.record_category_verdict(verdict_dict["action"], verdict_dict.get("categories", []))
        # Never cache transient queue-budget-exceeded verdicts in Layer -1 LRU
    else:
        tier_latencies["l1b"] = round(l1b_exec.infer_ms, 2)
        state.metrics.record_tier_latency("l1b", l1b_exec.infer_ms, queue_ms=l1b_exec.queue_wait_ms)
        state.metrics.inc("l1b_calls")
        act = verdict_dict["action"]
        if act == "block":
            state.metrics.inc("l1b_blocks")
        elif act == "warn":
            state.metrics.inc("l1b_warns")
        elif act == "shadow":
            state.metrics.inc("l1b_shadows")
        else:
            state.metrics.inc("l1b_allows")
        state.metrics.record_category_verdict(act, verdict_dict.get("categories", []))
        verdict_dict["tier"] = "L1-B" if (not l1a_decision.l1a_warn or act == "block" or "L1-B" in verdict_dict.get("reason", "")) else "L1-A"
        total_ms = round((time.monotonic() - t_start) * 1000.0, 2)
        verdict_dict["latency_ms"] = total_ms
        verdict_dict["tier_latencies_ms"] = dict(tier_latencies)
        state.cache.set(cache_key, verdict_dict)
        state.metrics.record_latency(total_ms)
        return GuardCheckResponse(**verdict_dict)

    total_ms = round((time.monotonic() - t_start) * 1000.0, 2)
    verdict_dict["latency_ms"] = total_ms
    verdict_dict["tier_latencies_ms"] = dict(tier_latencies)
    state.metrics.record_latency(total_ms)
    return GuardCheckResponse(**verdict_dict)
