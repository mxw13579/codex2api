"""FastAPI entrypoint for codex2api-guard-sidecar."""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import threading
import time
from collections import deque
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Annotated, Any, Literal, Optional

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.blocked_templates import TEMPLATE_GROUPS, match_template
from app.capabilities import Capabilities, RulesResult
from app.config import Settings, load_settings
from app.l0_scanner import scan_l0

if TYPE_CHECKING:
    from app.moderation import ModerationProvider
    from app.moderation.bindings import V2SendBindings
    from app.moderation.openai_http import OpenAIHTTPPool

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


class RulesRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    text: str
    system_text: str = ""
    structure: GuardStructure = Field(default_factory=GuardStructure)


class TemplateCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)

    digests: list[Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]] = Field(min_length=1)


class TemplateCheckResponse(BaseModel):
    action: Literal["allow", "block"]
    tier: Literal["TEMPLATE"] = "TEMPLATE"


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
    def __init__(self, settings: Settings, *, v2_bindings: V2SendBindings | None = None) -> None:
        self.settings = settings
        self.mode = settings.runtime_mode
        if self.mode not in ("template_only", "rules_only", "v2"):
            raise ValueError("invalid GUARD_RUNTIME_MODE")
        if self.mode != "v2" and os.getenv("GUARD_TEMPLATE_ONLY", "").strip().lower() == "true":
            self.mode = "template_only"
        self.v2_provider: ModerationProvider | None = None
        self.v2_http_pool: OpenAIHTTPPool | None = None
        self.v2_active_revision = 0
        self.v2_activation_lock = asyncio.Lock()
        if self.mode == "v2":
            from app.v2_profile import ProfileStorageError, V2ProfileStore
            from app.v2_status import V2Status

            senders = () if v2_bindings is None else v2_bindings.senders()
            self.v2_has_bindings = bool(senders)
            try:
                self.v2_profiles = V2ProfileStore(senders, database_path=settings.v2_profile_db)
            except ProfileStorageError:
                # Keep independent checks available, never replace a failed DB with memory.
                self.v2_profiles = None
            self.v2_status = V2Status()
        self.l1a = None
        self.l1b = None
        self.metrics = SidecarMetrics()
        self.models_loaded: bool = False


_state: Optional[SidecarState] = None


def _require_state() -> SidecarState:
    if _state is None:
        raise HTTPException(status_code=503, detail="sidecar not initialized")
    return _state


def _verify_bearer_auth(settings: Settings, authorization: Optional[str]) -> None:
    if settings.runtime_mode == "v2":
        if not settings.api_key.strip() or not settings.api_key.isascii():
            raise HTTPException(status_code=503, detail="internal authentication unavailable")
        if authorization and not authorization.isascii():
            raise HTTPException(status_code=401, detail="invalid authorization header")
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
            snap = state.metrics.snapshot(in_flight_l1b=0, cache_size=0, cache_max_entries=0)
            res = snap["resources"]
            logger.info(
                "[GuardSidecar-Stats] templates=%d template_blocks=%d cpu=%.1f%% rss=%.1fMB",
                snap["template_checks"], snap["template_blocks"], res["cpu_percent"], res["rss_mb"],
            )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = load_settings()
    is_v2 = settings.runtime_mode == "v2"
    pool = None
    try:
        if is_v2 and settings.v2_external_enabled and settings.v2_keys_file:
            try:
                from app.moderation.openai_http import OpenAIHTTPPool

                pool = OpenAIHTTPPool.from_file(settings.v2_keys_file)
            except Exception:
                logger.warning("V2 external moderation pool unavailable")
        kwargs = {} if pool is None else {"v2_bindings": pool.bindings}
        if is_v2 and settings.v2_profile_db:
            state = await asyncio.to_thread(SidecarState, settings, **kwargs)
        else:
            state = SidecarState(settings, **kwargs)
        state.v2_http_pool = pool
        try:
            async with _running_state(state):
                yield
        finally:
            state.v2_http_pool = None
    finally:
        if pool is not None:
            try:
                await pool.aclose()
            except Exception:
                logger.warning("V2 external moderation pool shutdown failed")


@asynccontextmanager
async def _running_state(state: SidecarState):
    global _state
    _state = state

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


app = FastAPI(title="codex2api-guard-sidecar", version="1.2.1", lifespan=lifespan)


@app.exception_handler(RequestValidationError)
async def invalid_request(_request: Request, _exc: RequestValidationError) -> JSONResponse:
    # FastAPI's default 422 includes rejected input, even before route dispatch.
    return JSONResponse(status_code=422, content={"detail": "invalid guard request"})


@app.get("/health")
async def health() -> JSONResponse:
    models_loaded = _state is not None and _state.models_loaded
    ready = _state is not None
    return JSONResponse(
        status_code=200 if ready else 503,
        content={
            "status": "ok" if ready else "loading",
            "templates_ready": ready,
            "models_loaded": models_loaded,
            "version": app.version,
        },
    )


@app.get("/v1/guard/capabilities")
async def capabilities(authorization: Optional[str] = Header(default=None)) -> Capabilities:
    state = _require_state()
    _verify_bearer_auth(state.settings, authorization)
    return Capabilities.for_runtime(state.mode, provider_ready=state.v2_provider is not None)


@app.get("/metrics")
async def metrics() -> dict[str, Any]:
    counters = _state.metrics if _state is not None else SidecarMetrics()
    return counters.snapshot(in_flight_l1b=0, cache_size=0, cache_max_entries=0,
                             l1b_workers=0, l1b_omp_threads=0)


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


def _rules_request_schema() -> dict[str, Any]:
    # This manually validated body is embedded in OpenAPI, not a schema root.
    schema = RulesRequest.model_json_schema()
    schema["properties"]["structure"] = schema.pop("$defs")["GuardStructure"]
    return schema


@app.post("/v1/guard/rules/check", openapi_extra={
    "requestBody": {"required": True, "content": {"application/json": {"schema": _rules_request_schema()}}},
})
async def rules_check(request: Request, authorization: Optional[str] = Header(default=None)) -> RulesResult:
    state = _require_state()
    _verify_bearer_auth(state.settings, authorization)
    if state.mode != "rules_only":
        raise HTTPException(status_code=503, detail="standalone rules disabled")
    try:
        req = RulesRequest.model_validate_json(await request.body())
    except ValidationError:
        raise HTTPException(status_code=422, detail="invalid rules request") from None

    settings = state.settings
    total_chars = len(req.text) + len(req.system_text) + int(bool(req.text and req.system_text))
    if len(req.system_text) > settings.max_system_chars or total_chars > settings.max_text_chars:
        raise HTTPException(status_code=413, detail="rules input too long")
    from app.template_cache import build_effective_text

    text = build_effective_text(req.text, req.system_text, settings.max_system_chars, settings.max_text_chars)
    start = time.monotonic()
    result = await asyncio.to_thread(scan_l0, text, req.system_text, req.structure.model_dump())
    state.metrics.record_tier_latency("l0", (time.monotonic() - start) * 1000)
    verdict = result.verdict
    if verdict is None or verdict.action == "allow":
        return RulesResult(rule_signal="none", categories=[])
    response = RulesResult(rule_signal=verdict.action, categories=verdict.categories)
    state.metrics.inc(f"l0_{verdict.action}s")
    state.metrics.record_category_verdict(verdict.action, verdict.categories)
    return response


_V2_MAX_BODY = 8 * 1024 * 1024


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def _authenticated_v2(request: Request) -> SidecarState:
    state = _require_state()
    if state.mode != "v2":
        raise HTTPException(status_code=503, detail="v2 check unavailable")
    headers = request.headers.getlist("authorization")
    _verify_bearer_auth(state.settings, headers[0] if len(headers) == 1 else None)
    return state


@app.get("/v1/guard/v2/status")
async def v2_status(request: Request) -> JSONResponse:
    state = _authenticated_v2(request)
    try:
        return JSONResponse(state.v2_status.snapshot(state.v2_provider), headers={"Cache-Control": "no-store"})
    except Exception:
        raise HTTPException(status_code=503, detail="v2 status unavailable") from None


_PROFILE_MAX_BODY = 8 * 1024
_PROFILE_HEADERS = {"Cache-Control": "no-store"}


def _profile_error(status: int) -> JSONResponse:
    detail = {
        400: "invalid v2 profile request",
        401: "unauthorized",
        409: "v2 profile revision conflict",
        503: "v2 profile unavailable",
    }[status]
    return JSONResponse({"detail": detail}, status_code=status, headers=_PROFILE_HEADERS)


async def _profile_body(request: Request) -> dict[str, Any] | None:
    limit = _PROFILE_MAX_BODY if request.method in ("PUT", "POST") else 0
    if request.scope.get("query_string") or "content-encoding" in request.headers:
        raise ValueError
    if limit:
        types = request.headers.getlist("content-type")
        if len(types) != 1:
            raise ValueError
        parts = [part.strip().lower() for part in types[0].split(";")]
        if parts[0] != "application/json" or parts[1:] not in ([], ["charset=utf-8"], ['charset="utf-8"']):
            raise ValueError
    lengths = request.headers.getlist("content-length")
    if lengths and (len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit()
                    or int(lengths[0]) > limit):
        raise ValueError
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise ValueError
        body.extend(chunk)
    if lengths and len(body) != int(lengths[0]):
        raise ValueError
    if not limit:
        return None
    payload = json.loads(body.decode("utf-8"), object_pairs_hook=_unique_object)
    if not isinstance(payload, dict):
        raise ValueError
    return payload


@app.get("/v1/guard/v2/profile")
@app.put("/v1/guard/v2/profile")
async def v2_profile(request: Request) -> JSONResponse:
    try:
        state = _authenticated_v2(request)
    except HTTPException as exc:
        return _profile_error(401 if exc.status_code == 401 else 503)
    if state.v2_profiles is None:
        return _profile_error(503)

    from app.v2_profile import ProfileStorageError

    try:
        try:
            payload = await _profile_body(request)
        except (ValueError, RecursionError):
            return _profile_error(400)
        if payload is None:
            result = await asyncio.to_thread(state.v2_profiles.snapshot)
        else:
            # The store validates the complete draft; saving never activates it.
            try:
                result = await asyncio.to_thread(state.v2_profiles.save, payload)
            except ValueError:
                return _profile_error(400)
            except RuntimeError:
                return _profile_error(409)
        return JSONResponse(result, headers=_PROFILE_HEADERS)
    except ProfileStorageError:
        return _profile_error(503)
    except Exception:
        return _profile_error(503)


class _SlotVersion(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    generation: str = Field(pattern=r"^[0-9a-f]{32}$")
    revision: int = Field(ge=0, le=2147483647)


class _SlotUpdate(_SlotVersion):
    slot: int = Field(ge=1, le=64)
    enabled: bool


_SlotCounter = Annotated[int, Field(ge=0, le=2**53 - 1)]


class _SlotStats(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    slot: int
    enabled: bool
    calls: _SlotCounter
    in_flight: _SlotCounter
    http_ok: _SlotCounter
    failed: _SlotCounter
    cancelled: _SlotCounter


class _SlotSnapshot(_SlotVersion):
    slots: list[_SlotStats] = Field(min_length=1, max_length=64)


def _slots_error(status: int) -> JSONResponse:
    detail = {400: "invalid v2 slots request", 401: "unauthorized",
              409: "v2 slots conflict", 503: "v2 slots unavailable"}[status]
    return JSONResponse({"detail": detail}, status_code=status, headers=_PROFILE_HEADERS)


@app.get("/v1/guard/v2/slots")
@app.post("/v1/guard/v2/slots")
async def v2_slots(request: Request) -> JSONResponse:
    try:
        state = _authenticated_v2(request)
    except HTTPException as exc:
        return _slots_error(401 if exc.status_code == 401 else 503)
    if (not request.client or request.client.host not in ("127.0.0.1", "::1")
            or not hmac.compare_digest(request.headers["authorization"], "Bearer " + state.settings.api_key)):
        return _slots_error(401)
    try:
        payload = await _profile_body(request)
        if payload is not None:
            _SlotUpdate.model_validate(payload)
    except (ValueError, RecursionError):
        return _slots_error(400)
    except Exception:
        return _slots_error(503)

    pool = state.v2_http_pool
    if pool is None:
        return _slots_error(503)
    try:
        if payload is None:
            result = pool.slot_snapshot()
        else:
            async with state.v2_activation_lock:
                try:
                    result = pool.set_slot(payload)
                except ValueError:
                    return _slots_error(400)
                except RuntimeError:
                    return _slots_error(409)
        snapshot = _SlotSnapshot.model_validate(result)
        for index, row in enumerate(snapshot.slots, 1):
            if row.slot != index or row.calls != row.in_flight + row.http_ok + row.failed + row.cancelled:
                return _slots_error(503)
        return JSONResponse(snapshot.model_dump(), headers=_PROFILE_HEADERS)
    except Exception:
        return _slots_error(503)


@app.post("/v1/guard/v2/activate")
async def v2_activate(request: Request) -> JSONResponse:
    try:
        state = _authenticated_v2(request)
    except HTTPException as exc:
        return _profile_error(401 if exc.status_code == 401 else 503)
    if not hmac.compare_digest(request.headers["authorization"], "Bearer " + state.settings.api_key):
        return _profile_error(401)
    try:
        payload = await _profile_body(request)
    except (ValueError, RecursionError):
        return _profile_error(400)
    except Exception:
        return _profile_error(503)
    from app.v2_profile import ProfileStorageError, _MAX_REVISION

    if payload is None or payload.keys() != {"revision"}:
        return _profile_error(400)
    revision = payload["revision"]
    if type(revision) is not int or not 1 <= revision <= _MAX_REVISION:
        return _profile_error(400)
    if not state.settings.v2_external_enabled or not state.v2_has_bindings or state.v2_profiles is None:
        return _profile_error(503)

    try:
        from app.v2_activation import ActivationUnavailable, activate_provider
    except ImportError:
        return _profile_error(503)
    try:
        result = await activate_provider(state, revision)
        return JSONResponse(result, headers=_PROFILE_HEADERS)
    except (ActivationUnavailable, ProfileStorageError):
        return _profile_error(503)
    except RuntimeError:
        return _profile_error(409)
    except Exception:
        return _profile_error(503)


@app.post("/v1/guard/v2/check")
async def v2_check(request: Request) -> JSONResponse:
    state = _authenticated_v2(request)

    body = bytearray()
    try:
        length = request.headers.get("content-length")
        if length is not None and int(length) > _V2_MAX_BODY:
            raise HTTPException(status_code=413, detail="v2 request too large")
        async for chunk in request.stream():
            if len(body) + len(chunk) > _V2_MAX_BODY:
                raise HTTPException(status_code=413, detail="v2 request too large")
            body.extend(chunk)
        payload = json.loads(body.decode("utf-8"), object_pairs_hook=_unique_object)
        if not isinstance(payload, dict):
            raise ValueError
    except (ValueError, RecursionError):
        raise HTTPException(status_code=422, detail="invalid v2 request") from None

    try:
        from app.v2_pipeline import evaluate_v2

        return JSONResponse(await evaluate_v2(payload, state.v2_provider, status=state.v2_status))
    except ValueError:
        raise HTTPException(status_code=422, detail="invalid v2 request") from None
    except Exception:
        raise HTTPException(status_code=503, detail="v2 check unavailable") from None
