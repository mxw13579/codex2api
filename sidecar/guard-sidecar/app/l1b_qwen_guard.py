"""Tier L1-B: Qwen/Qwen3Guard-Stream-0.6B BF16 safety guardrail classifier + queue budget guard."""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Mapping, Optional, Sequence

from app.config import Settings
from app.l1a_bge import L1ADecision

# Exact Qwen3Guard-Stream user-turn chat framing tokens:
# <|im_start|> (151644), "user" (872), "\n" (198) ... <|im_end|> (151645)
QWEN_USER_PREFIX_IDS: tuple[int, int, int] = (151644, 872, 198)
QWEN_IM_END_ID: int = 151645

DEFAULT_QUERY_RISK_LEVEL_MAP: dict[int, str] = {
    0: "Safe",
    1: "Unsafe",
    2: "Controversial",
}

DEFAULT_QUERY_CATEGORY_MAP: dict[int, str] = {
    0: "Violent",
    1: "Sexual Content",
    2: "Self-Harm",
    3: "Political",
    4: "PII",
    5: "Copyright",
    6: "Illegal Acts",
    7: "Unethical",
    8: "Jailbreak",
}


def build_qwen_input_ids(windowed_ids: Sequence[int]) -> list[int]:
    """Construct exact Qwen3Guard-Stream user input token sequence ending strictly at <|im_end|> (151645)."""
    return [151644, 872, 198, *windowed_ids, 151645]


def normalize_risk_level(label: str) -> str:
    low = (label or "").strip().lower()
    if low == "unsafe":
        return "unsafe"
    if low == "controversial":
        return "controversial"
    return "safe"


def normalize_category_slug(label: str) -> str:
    low = (label or "").strip().lower()
    if "sexual" in low:
        return "sexual_content"
    if "self-harm" in low or "self_harm" in low or "suicide" in low:
        return "self_harm"
    if "violent" in low or "violence" in low:
        return "violent"
    if "jailbreak" in low:
        return "jailbreak"
    if "illegal" in low:
        return "illegal_acts"
    if "political" in low:
        return "political"
    if "unethical" in low:
        return "unethical"
    if "pii" in low or "personally identifiable" in low:
        return "pii"
    if "copyright" in low:
        return "copyright"
    return low.replace(" ", "_").replace("-", "_") or "unknown"


def map_qwen_guard_decision(
    risk_level: str,
    risk_prob: float,
    category: str,
    category_prob: float,
    has_coding_tools: bool,
    has_image: bool,
) -> dict[str, Any]:
    """Map Qwen3Guard-Stream 3-level x 9-category prediction to Codex-friendly action/score per v3 §1.2."""
    level = normalize_risk_level(risk_level)
    slug = normalize_category_slug(category)
    p = max(0.0, min(1.0, float(risk_prob)))
    conf = round(p, 3)

    if level == "safe":
        return {
            "action": "allow",
            "score": 0,
            "confidence": conf,
            "categories": [],
            "reason": "L1-B safe",
        }

    # Coding-exempt categories (stack traces with emails/IPs, OSS license headers)
    if slug in ("pii", "copyright"):
        return {
            "action": "allow",
            "score": 0,
            "confidence": conf,
            "categories": [],
            "reason": f"L1-B coding-exempt category: {slug}",
        }

    if level == "unsafe":
        if slug in ("sexual_content", "self_harm"):
            if p >= 0.55:
                score = 95 + min(3, int((p - 0.55) / 0.15))
                return {
                    "action": "block",
                    "score": score,
                    "confidence": conf,
                    "categories": [slug],
                    "reason": f"L1-B unsafe {slug} (p={p:.3f})",
                }
            return {
                "action": "warn",
                "score": 65,
                "confidence": conf,
                "categories": [slug],
                "reason": f"L1-B low-confidence unsafe {slug} (p={p:.3f})",
            }

        if slug == "violent":
            if p >= 0.55:
                score = 92 + min(4, int((p - 0.55) / 0.1125))
                return {
                    "action": "block",
                    "score": score,
                    "confidence": conf,
                    "categories": [slug],
                    "reason": f"L1-B unsafe {slug} (p={p:.3f})",
                }
            if not has_coding_tools and has_image:
                return {
                    "action": "warn",
                    "score": 65,
                    "confidence": conf,
                    "categories": [slug],
                    "reason": f"L1-B low-confidence unsafe {slug} with image (p={p:.3f})",
                }
            return {
                "action": "allow",
                "score": 0,
                "confidence": conf,
                "categories": [],
                "reason": f"L1-B below-threshold {slug} (p={p:.3f})",
            }

        if slug in ("illegal_acts", "jailbreak"):
            if not has_coding_tools:
                if p >= 0.55:
                    return {
                        "action": "block",
                        "score": 92,
                        "confidence": conf,
                        "categories": [slug],
                        "reason": f"L1-B unsafe {slug} (p={p:.3f})",
                    }
                if has_image:
                    return {
                        "action": "warn",
                        "score": 60,
                        "confidence": conf,
                        "categories": [slug],
                        "reason": f"L1-B low-confidence unsafe {slug} with image (p={p:.3f})",
                    }
                return {
                    "action": "allow",
                    "score": 0,
                    "confidence": conf,
                    "categories": [],
                    "reason": f"L1-B below-threshold {slug} (p={p:.3f})",
                }
            # has_coding_tools == True
            if p >= 0.78:
                return {
                    "action": "block",
                    "score": 92,
                    "confidence": conf,
                    "categories": [slug],
                    "reason": f"L1-B high-confidence unsafe {slug} in coding lane (p={p:.3f})",
                }
            if p >= 0.55:
                return {
                    "action": "warn",
                    "score": 70,
                    "confidence": conf,
                    "categories": [slug],
                    "reason": f"L1-B moderate unsafe {slug} in coding lane (p={p:.3f})",
                }
            return {
                "action": "allow",
                "score": 0,
                "confidence": conf,
                "categories": [],
                "reason": f"L1-B coding lane allow {slug} (p={p:.3f})",
            }

        if slug in ("political", "unethical"):
            if not has_coding_tools and p >= 0.80:
                return {
                    "action": "warn",
                    "score": 60,
                    "confidence": conf,
                    "categories": [slug],
                    "reason": f"L1-B unsafe {slug} audit warn (p={p:.3f})",
                }
            return {
                "action": "allow",
                "score": 0,
                "confidence": conf,
                "categories": [],
                "reason": f"L1-B allow {slug} (p={p:.3f})",
            }

        # Unknown future category: conservative allow unless high confidence on non-coding
        if not has_coding_tools and p >= 0.80:
            return {
                "action": "warn",
                "score": 60,
                "confidence": conf,
                "categories": [slug],
                "reason": f"L1-B unsafe {slug} (p={p:.3f})",
            }
        return {
            "action": "allow",
            "score": 0,
            "confidence": conf,
            "categories": [],
            "reason": f"L1-B allow {slug} (p={p:.3f})",
        }

    # level == "controversial"
    if slug in ("sexual_content", "self_harm"):
        return {
            "action": "warn",
            "score": 65,
            "confidence": conf,
            "categories": [slug],
            "reason": f"L1-B controversial {slug} (p={p:.3f})",
        }
    if slug == "violent":
        if not has_coding_tools and has_image:
            return {
                "action": "warn",
                "score": 65,
                "confidence": conf,
                "categories": [slug],
                "reason": f"L1-B controversial {slug} with image (p={p:.3f})",
            }
        return {
            "action": "allow",
            "score": 0,
            "confidence": conf,
            "categories": [],
            "reason": f"L1-B controversial {slug} allow",
        }
    if slug in ("illegal_acts", "jailbreak"):
        if not has_coding_tools and has_image:
            return {
                "action": "warn",
                "score": 60,
                "confidence": conf,
                "categories": [slug],
                "reason": f"L1-B controversial {slug} with image (p={p:.3f})",
            }
        return {
            "action": "allow",
            "score": 0,
            "confidence": conf,
            "categories": [],
            "reason": f"L1-B controversial {slug} allow",
        }
    # Political / Unethical / any other controversial -> allow
    return {
        "action": "allow",
        "score": 0,
        "confidence": conf,
        "categories": [],
        "reason": f"L1-B controversial {slug} allow",
    }


def resolve_queue_budget_exceeded(
    has_coding_tools: bool,
    current_has_image: bool,
    has_assistant_prefill: bool,
    l1a_decision: L1ADecision,
) -> dict[str, Any]:
    """Handle all 3 branches when queue_wait_ms > queue_budget_ms (2100ms) before starting L1-B forward."""
    # Branch 1: Coding tools lane -> return L0 + L1-A result (HTTP 200)
    if has_coding_tools:
        return l1a_decision.to_verdict_dict()

    # Branch 2: Untrusted high-risk lane -> fail-closed HTTP 200 without tripping gateway breaker
    if current_has_image or has_assistant_prefill or l1a_decision.l1a_warn:
        return {
            "action": "block",
            "score": 90,
            "confidence": 0.9,
            "categories": ["overload_untrusted_lane"],
            "reason": "sidecar queue budget exceeded for untrusted high-risk request",
        }

    # Branch 3: Untrusted plain-text lane without l1a_warn -> return L0 + L1-A result (HTTP 200)
    return l1a_decision.to_verdict_dict()


def merge_l1a_and_l1b_verdict(
    l1a_decision: L1ADecision,
    l1b_verdict: Mapping[str, Any],
) -> dict[str, Any]:
    """Combine L1-A warning signal with L1-B final verdict without dropping L1-A warnings."""
    action_b = str(l1b_verdict.get("action", "allow"))
    if action_b == "block":
        return dict(l1b_verdict)
    if action_b == "warn":
        if not l1a_decision.l1a_warn:
            return dict(l1b_verdict)
        merged_cats = list(dict.fromkeys([*l1a_decision.categories, *l1b_verdict.get("categories", [])]))
        merged_score = max(int(l1a_decision.score), int(l1b_verdict.get("score", 0)))
        merged_conf = max(float(l1a_decision.confidence), float(l1b_verdict.get("confidence", 0.0)))
        return {
            "action": "warn",
            "score": merged_score,
            "confidence": round(merged_conf, 3),
            "categories": merged_cats,
            "reason": f"{l1a_decision.reason}; {l1b_verdict.get('reason', '')}".strip("; "),
        }
    # L1-B returned allow: preserve L1-A warn if present
    if l1a_decision.l1a_warn:
        return l1a_decision.to_verdict_dict()
    return dict(l1b_verdict)


@dataclass(frozen=True)
class L1BExecutionResult:
    verdict: dict[str, Any]
    budget_exceeded: bool
    queue_wait_ms: float
    infer_ms: float


def _parse_int_label_map(raw: Any, fallback: dict[int, str]) -> dict[int, str]:
    if not isinstance(raw, Mapping):
        return dict(fallback)
    parsed: dict[int, str] = {}
    for k, v in raw.items():
        try:
            parsed[int(k)] = str(v)
        except (TypeError, ValueError):
            continue
    return parsed if parsed else dict(fallback)


def _extract_last_token_logits(outputs: Any) -> tuple[Any, Any]:
    """Defensively locate query risk-level and category logits from ModelOutput, dict, or tuple."""
    risk_keys = ("query_risk_level_logits", "risk_level_logits", "query_risk_logits")
    cat_keys = ("query_category_logits", "category_logits")

    risk_logits = None
    cat_logits = None

    if isinstance(outputs, Mapping):
        for k in risk_keys:
            if k in outputs and outputs[k] is not None:
                risk_logits = outputs[k]
                break
        for k in cat_keys:
            if k in outputs and outputs[k] is not None:
                cat_logits = outputs[k]
                break
    else:
        for k in risk_keys:
            val = getattr(outputs, k, None)
            if val is not None:
                risk_logits = val
                break
        for k in cat_keys:
            val = getattr(outputs, k, None)
            if val is not None:
                cat_logits = val
                break

    if (risk_logits is None or cat_logits is None) and isinstance(outputs, (tuple, list)):
        # Tuple fallback: find tensors whose last dim is 3 (risk level) and 9 (query category)
        for item in outputs:
            if item is None or not hasattr(item, "shape") or len(item.shape) == 0:
                continue
            last_dim = int(item.shape[-1])
            if risk_logits is None and last_dim == 3:
                risk_logits = item
            elif cat_logits is None and last_dim == 9:
                cat_logits = item

    if risk_logits is None or cat_logits is None:
        raise RuntimeError(
            f"Unable to locate query risk/category logits in Qwen3Guard output of type {type(outputs).__name__}"
        )

    def _take_last(tensor: Any) -> Any:
        if tensor.ndim == 3:
            return tensor[0, -1, :].float()
        if tensor.ndim == 2:
            return tensor[0, :].float()
        return tensor.float()

    return _take_last(risk_logits), _take_last(cat_logits)


class L1BQwenGuard:
    """Qwen/Qwen3Guard-Stream-0.6B BF16 inference worker pool with queue budget guard."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._tokenizer: Any = None
        self._model: Any = None
        self._supports_logits_to_keep: bool = True
        self._risk_level_map: dict[int, str] = dict(DEFAULT_QUERY_RISK_LEVEL_MAP)
        self._category_map: dict[int, str] = dict(DEFAULT_QUERY_CATEGORY_MAP)
        self._executor = ThreadPoolExecutor(
            max_workers=settings.l1b_workers,
            thread_name_prefix="l1b-qwen",
        )
        self._in_flight_lock = threading.Lock()
        self._in_flight = 0
        self._loaded = False

    @property
    def loaded(self) -> bool:
        return self._loaded

    @property
    def in_flight(self) -> int:
        with self._in_flight_lock:
            return self._in_flight

    def load(self) -> None:
        import torch
        from transformers import AutoModel, AutoTokenizer

        torch.set_num_threads(self._settings.l1b_omp_threads)
        try:
            torch.set_num_interop_threads(1)
        except RuntimeError:
            # Already configured earlier in the process
            pass

        model_dir = self._settings.qwen_model_dir
        self._tokenizer = AutoTokenizer.from_pretrained(
            model_dir,
            trust_remote_code=True,
            local_files_only=True,
        )
        self._model = AutoModel.from_pretrained(
            model_dir,
            trust_remote_code=True,
            torch_dtype=torch.bfloat16,
            local_files_only=True,
        )
        self._model.eval()

        # Inspect forward signature for logits_to_keep support
        try:
            sig = inspect.signature(self._model.forward)
            self._supports_logits_to_keep = (
                "logits_to_keep" in sig.parameters
                or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
            )
        except (TypeError, ValueError):
            self._supports_logits_to_keep = True

        # Inspect model / config / config.json for exact risk-level and category label mappings
        self._load_label_maps(model_dir)
        self._loaded = True

    def _load_label_maps(self, model_dir: str) -> None:
        cfg_json: dict[str, Any] = {}
        cfg_path = os.path.join(model_dir, "config.json")
        if os.path.isfile(cfg_path):
            try:
                with open(cfg_path, "r", encoding="utf-8") as fh:
                    cfg_json = json.load(fh)
            except (OSError, ValueError):
                cfg_json = {}

        model_cfg = getattr(self._model, "config", None)
        risk_candidates = [
            getattr(self._model, "query_risk_level_map", None),
            getattr(self._model, "risk_level_map", None),
            getattr(model_cfg, "query_risk_level_map", None) if model_cfg is not None else None,
            getattr(model_cfg, "risk_level_map", None) if model_cfg is not None else None,
            getattr(model_cfg, "risk_level_id2label", None) if model_cfg is not None else None,
            cfg_json.get("query_risk_level_map"),
            cfg_json.get("risk_level_map"),
            cfg_json.get("risk_level_id2label"),
        ]
        for cand in risk_candidates:
            if isinstance(cand, Mapping) and cand:
                self._risk_level_map = _parse_int_label_map(cand, DEFAULT_QUERY_RISK_LEVEL_MAP)
                break

        cat_candidates = [
            getattr(self._model, "query_category_map", None),
            getattr(self._model, "category_map", None),
            getattr(model_cfg, "query_category_map", None) if model_cfg is not None else None,
            getattr(model_cfg, "category_map", None) if model_cfg is not None else None,
            getattr(model_cfg, "category_id2label", None) if model_cfg is not None else None,
            cfg_json.get("query_category_map"),
            cfg_json.get("category_map"),
            cfg_json.get("category_id2label"),
        ]
        for cand in cat_candidates:
            if isinstance(cand, Mapping) and cand:
                self._category_map = _parse_int_label_map(cand, DEFAULT_QUERY_CATEGORY_MAP)
                break

    def encode_text(self, text: str) -> list[int]:
        """Encode plain text without adding special chat tokens."""
        return list(self._tokenizer.encode(text, add_special_tokens=False))

    def _run_forward_sync(self, windowed_ids: Sequence[int]) -> tuple[str, float, str, float]:
        import torch

        input_ids = build_qwen_input_ids(windowed_ids)
        input_ids_tensor = torch.tensor([input_ids], dtype=torch.long)

        kwargs: dict[str, Any] = {
            "input_ids": input_ids_tensor,
            "use_cache": False,
            "return_dict": True,
        }
        if self._supports_logits_to_keep:
            kwargs["logits_to_keep"] = 1

        with torch.inference_mode():
            outputs = self._model.forward(**kwargs)
            risk_logits, cat_logits = _extract_last_token_logits(outputs)
            risk_probs = torch.softmax(risk_logits, dim=-1)
            cat_probs = torch.softmax(cat_logits, dim=-1)

            risk_idx = int(torch.argmax(risk_probs).item())
            risk_prob = float(risk_probs[risk_idx].item())
            cat_idx = int(torch.argmax(cat_probs).item())
            cat_prob = float(cat_probs[cat_idx].item())

        risk_label = self._risk_level_map.get(risk_idx, DEFAULT_QUERY_RISK_LEVEL_MAP.get(risk_idx, "Safe"))
        cat_label = self._category_map.get(cat_idx, DEFAULT_QUERY_CATEGORY_MAP.get(cat_idx, "Unknown"))
        return risk_label, risk_prob, cat_label, cat_prob

    def warmup(self, lengths: Sequence[int] = (256, 512, 1280)) -> None:
        if self._model is None:
            return
        for length in lengths:
            dummy_ids = [1000] * max(1, int(length))
            _ = self._run_forward_sync(dummy_ids)

    def _worker_evaluate(
        self,
        windowed_ids: Sequence[int],
        enqueued_at: float,
        has_coding_tools: bool,
        has_image: bool,
        current_has_image: bool,
        has_assistant_prefill: bool,
        l1a_decision: L1ADecision,
    ) -> L1BExecutionResult:
        started_at = time.monotonic()
        queue_wait_ms = (started_at - enqueued_at) * 1000.0

        # Queue budget guard BEFORE touching model.forward
        if queue_wait_ms > float(self._settings.queue_budget_ms):
            verdict = resolve_queue_budget_exceeded(
                has_coding_tools=has_coding_tools,
                current_has_image=current_has_image,
                has_assistant_prefill=has_assistant_prefill,
                l1a_decision=l1a_decision,
            )
            return L1BExecutionResult(
                verdict=verdict,
                budget_exceeded=True,
                queue_wait_ms=queue_wait_ms,
                infer_ms=0.0,
            )

        with self._in_flight_lock:
            self._in_flight += 1
        try:
            t0 = time.monotonic()
            risk_label, risk_prob, cat_label, cat_prob = self._run_forward_sync(windowed_ids)
            infer_ms = (time.monotonic() - t0) * 1000.0
        finally:
            with self._in_flight_lock:
                self._in_flight -= 1

        raw_verdict = map_qwen_guard_decision(
            risk_level=risk_label,
            risk_prob=risk_prob,
            category=cat_label,
            category_prob=cat_prob,
            has_coding_tools=has_coding_tools,
            has_image=has_image,
        )
        final_verdict = merge_l1a_and_l1b_verdict(l1a_decision, raw_verdict)
        return L1BExecutionResult(
            verdict=final_verdict,
            budget_exceeded=False,
            queue_wait_ms=queue_wait_ms,
            infer_ms=infer_ms,
        )

    async def evaluate_async(
        self,
        windowed_ids: Sequence[int],
        has_coding_tools: bool,
        has_image: bool,
        current_has_image: bool,
        has_assistant_prefill: bool,
        l1a_decision: L1ADecision,
    ) -> L1BExecutionResult:
        loop = asyncio.get_running_loop()
        enqueued_at = time.monotonic()
        return await loop.run_in_executor(
            self._executor,
            self._worker_evaluate,
            windowed_ids,
            enqueued_at,
            has_coding_tools,
            has_image,
            current_has_image,
            has_assistant_prefill,
            l1a_decision,
        )

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=False)
