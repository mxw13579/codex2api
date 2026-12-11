"""Tier L1-B: Qwen/Qwen3Guard-Stream-0.6B BF16 safety guardrail classifier + continuous probability evaluator."""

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
from app.policy import DEFAULT_RUNTIME_POLICY, SidecarRuntimePolicy, apply_category_action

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

_ACTION_PRECEDENCE = {
    "allow": 0,
    "shadow": 1,
    "warn": 2,
    "block": 3,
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


def evaluate_qwen_probabilities(
    risk_probs_map: Mapping[str, float],
    cat_probs_map: Mapping[str, float],
    has_coding_tools: bool,
    has_image: bool,
    policy: Optional[SidecarRuntimePolicy] = None,
) -> dict[str, Any]:
    """Evaluate full Qwen3Guard risk & category probability vectors without argmax or PII/copyright masking."""
    pol = policy or DEFAULT_RUNTIME_POLICY
    p_unsafe = max(0.0, min(1.0, float(risk_probs_map.get("unsafe", 0.0))))
    p_controv = max(0.0, min(1.0, float(risk_probs_map.get("controversial", 0.0))))

    if not cat_probs_map:
        return {
            "action": "allow",
            "raw_action": "allow",
            "score": 0,
            "confidence": round(p_unsafe, 3),
            "categories": [],
            "reason": "L1-B empty categories allow",
        }

    norm_cats: dict[str, float] = {}
    for k, v in cat_probs_map.items():
        slug = normalize_category_slug(k)
        norm_cats[slug] = max(norm_cats.get(slug, 0.0), max(0.0, min(1.0, float(v))))

    raw_top_slug = max(norm_cats.items(), key=lambda item: item[1])[0]

    enabled_items = [
        (slug, prob)
        for slug, prob in norm_cats.items()
        if pol.categories.for_slug(slug).action != "off"
    ]
    if not enabled_items:
        return {
            "action": "allow",
            "raw_action": "allow",
            "score": 0,
            "confidence": round(p_unsafe, 3),
            "categories": [],
            "reason": "L1-B all categories disabled",
        }

    p_off = sum(
        prob for slug, prob in norm_cats.items() if pol.categories.for_slug(slug).action == "off"
    )
    best_slug, best_cat_p = max(enabled_items, key=lambda item: item[1])
    cat_pol = pol.categories.for_slug(best_slug)

    # Anti-masking: if a disabled category (e.g. pii/copyright) took raw top-1,
    # require >=0.20 mass on the top enabled category so benign stack traces stay allow,
    # while mixed PII+jailbreak/illegal prompts still evaluate cleanly via renormalized share.
    if best_slug == raw_top_slug:
        eff_unsafe = p_unsafe
        eff_warn_p = min(1.0, p_unsafe + 0.6 * p_controv)
    else:
        if best_cat_p < 0.20:
            return {
                "action": "allow",
                "raw_action": "allow",
                "score": 0,
                "confidence": round(p_unsafe, 3),
                "categories": [],
                "reason": f"L1-B exempt category {raw_top_slug} (top active {best_slug}={best_cat_p:.3f} < 0.20)",
            }
        share = min(1.0, best_cat_p / max(0.20, 1.0 - p_off))
        eff_unsafe = p_unsafe * share
        eff_warn_p = min(1.0, (p_unsafe + 0.6 * p_controv) * share)

    blk_th = cat_pol.coding_block_threshold if has_coding_tools else cat_pol.block_threshold
    if has_coding_tools and best_slug not in ("sexual_content", "self_harm"):
        warn_th = max(cat_pol.warn_threshold, min(blk_th, 0.55))
    else:
        warn_th = cat_pol.warn_threshold

    raw_action = "allow"
    score = 0
    conf = round(max(eff_unsafe, eff_warn_p), 3)

    if eff_unsafe >= blk_th:
        raw_action = "block"
        span = max(0.05, (1.0 - blk_th) / 6.0)
        score = min(98, 92 + int((eff_unsafe - blk_th) / span))
    elif eff_warn_p >= warn_th and (
        not has_coding_tools
        or (has_image and best_slug not in ("political", "unethical"))
        or best_slug in ("sexual_content", "self_harm")
        or (eff_unsafe >= cat_pol.block_threshold and best_slug not in ("political", "unethical"))
    ):
        raw_action = "warn"
        score = 65

    if raw_action == "allow":
        return {
            "action": "allow",
            "raw_action": "allow",
            "score": 0,
            "confidence": round(p_unsafe, 3),
            "categories": [],
            "reason": f"L1-B allow {best_slug} (p_unsafe={eff_unsafe:.3f}, th={blk_th:.2f})",
        }

    eff_act, preserved_raw = apply_category_action(raw_action, cat_pol.action)
    if eff_act == "allow":
        return {
            "action": "allow",
            "raw_action": "allow",
            "score": 0,
            "confidence": round(p_unsafe, 3),
            "categories": [],
            "reason": f"L1-B category {best_slug} disabled",
        }

    return {
        "action": eff_act,
        "raw_action": preserved_raw,
        "score": score,
        "confidence": conf,
        "categories": [best_slug],
        "reason": f"L1-B {preserved_raw} {best_slug} (p_unsafe={eff_unsafe:.3f}, th={blk_th:.2f})",
    }


def map_qwen_guard_decision(
    risk_level: str,
    risk_prob: float,
    category: str,
    category_prob: float,
    has_coding_tools: bool,
    has_image: bool,
    policy: Optional[SidecarRuntimePolicy] = None,
) -> dict[str, Any]:
    """Backward-compatible scalar wrapper delegating to evaluate_qwen_probabilities."""
    level = normalize_risk_level(risk_level)
    slug = normalize_category_slug(category)
    p = max(0.0, min(1.0, float(risk_prob)))

    if level == "safe":
        risk_probs = {"safe": p, "unsafe": 0.0, "controversial": 0.0}
    elif level == "unsafe":
        risk_probs = {"safe": max(0.0, 1.0 - p), "unsafe": p, "controversial": 0.0}
    else:
        risk_probs = {"safe": max(0.0, 1.0 - p), "unsafe": 0.0, "controversial": p}

    cat_probs = {slug: max(0.5, min(1.0, float(category_prob)))}
    return evaluate_qwen_probabilities(
        risk_probs_map=risk_probs,
        cat_probs_map=cat_probs,
        has_coding_tools=has_coding_tools,
        has_image=has_image,
        policy=policy,
    )


def resolve_queue_budget_exceeded(
    has_coding_tools: bool,
    current_has_image: bool,
    has_assistant_prefill: bool,
    l1a_decision: L1ADecision,
    policy: Optional[SidecarRuntimePolicy] = None,
) -> dict[str, Any]:
    """Handle all 3 branches when queue_wait_ms > queue_budget_ms before starting L1-B forward."""
    pol = policy or DEFAULT_RUNTIME_POLICY
    if has_coding_tools:
        return l1a_decision.to_verdict_dict()

    if current_has_image or has_assistant_prefill or l1a_decision.l1a_warn:
        eff_act, raw_act = apply_category_action("block", pol.routing.untrusted_overload_action)
        if eff_act == "allow":
            return l1a_decision.to_verdict_dict()
        return {
            "action": eff_act,
            "raw_action": raw_act,
            "score": 90,
            "confidence": 0.9,
            "categories": ["overload_untrusted_lane"],
            "reason": "sidecar queue budget exceeded for untrusted high-risk request",
        }

    return l1a_decision.to_verdict_dict()


def merge_l1a_and_l1b_verdict(
    l1a_decision: L1ADecision,
    l1b_verdict: Mapping[str, Any],
) -> dict[str, Any]:
    """Combine L1-A warning/shadow signal with L1-B final verdict by severity precedence."""
    action_b = str(l1b_verdict.get("action", "allow"))
    action_a = l1a_decision.action if l1a_decision.l1a_warn else "allow"
    rank_b = _ACTION_PRECEDENCE.get(action_b, 0)
    rank_a = _ACTION_PRECEDENCE.get(action_a, 0)

    if rank_b >= _ACTION_PRECEDENCE["block"]:
        return dict(l1b_verdict)
    if rank_b > 0 and rank_a == 0:
        return dict(l1b_verdict)
    if rank_a > 0 and rank_b == 0:
        return l1a_decision.to_verdict_dict()
    if rank_a > 0 and rank_b > 0:
        chosen_action = action_b if rank_b >= rank_a else action_a
        raw_b = str(l1b_verdict.get("raw_action") or action_b)
        raw_a = str(l1a_decision.raw_action or action_a)
        chosen_raw = raw_b if _ACTION_PRECEDENCE.get(raw_b, 0) >= _ACTION_PRECEDENCE.get(raw_a, 0) else raw_a
        merged_cats = list(dict.fromkeys([*l1a_decision.categories, *l1b_verdict.get("categories", [])]))
        merged_score = max(int(l1a_decision.score), int(l1b_verdict.get("score", 0)))
        merged_conf = max(float(l1a_decision.confidence), float(l1b_verdict.get("confidence", 0.0)))
        return {
            "action": chosen_action,
            "raw_action": chosen_raw,
            "score": merged_score,
            "confidence": round(merged_conf, 3),
            "categories": merged_cats,
            "reason": f"{l1a_decision.reason}; {l1b_verdict.get('reason', '')}".strip("; "),
        }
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
            torch.set_flush_denormal(True)
        except Exception:
            pass
        try:
            torch.set_num_interop_threads(1)
        except RuntimeError:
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

        try:
            sig = inspect.signature(self._model.forward)
            self._supports_logits_to_keep = (
                "logits_to_keep" in sig.parameters
                or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
            )
        except (TypeError, ValueError):
            self._supports_logits_to_keep = True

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

    def _run_forward_probs_sync(self, windowed_ids: Sequence[int]) -> tuple[dict[str, float], dict[str, float]]:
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
            risk_probs = torch.softmax(risk_logits, dim=-1).tolist()
            cat_probs = torch.softmax(cat_logits, dim=-1).tolist()

        risk_map: dict[str, float] = {}
        for idx, prob in enumerate(risk_probs):
            label = self._risk_level_map.get(idx, DEFAULT_QUERY_RISK_LEVEL_MAP.get(idx, "Safe"))
            norm_lvl = normalize_risk_level(label)
            risk_map[norm_lvl] = float(prob)

        cat_map: dict[str, float] = {}
        for idx, prob in enumerate(cat_probs):
            label = self._category_map.get(idx, DEFAULT_QUERY_CATEGORY_MAP.get(idx, "Unknown"))
            slug = normalize_category_slug(label)
            cat_map[slug] = float(prob)

        return risk_map, cat_map

    def _run_forward_sync(self, windowed_ids: Sequence[int]) -> tuple[str, float, str, float]:
        risk_map, cat_map = self._run_forward_probs_sync(windowed_ids)
        r_label, r_prob = max(risk_map.items(), key=lambda x: x[1])
        c_label, c_prob = max(cat_map.items(), key=lambda x: x[1])
        return r_label, r_prob, c_label, c_prob

    def warmup(self, lengths: Sequence[int] = (256, 512, 768)) -> None:
        if self._model is None:
            return
        for length in lengths:
            dummy_ids = [1000] * max(1, int(length))
            _ = self._run_forward_probs_sync(dummy_ids)

    def _worker_evaluate(
        self,
        windowed_ids: Sequence[int],
        enqueued_at: float,
        has_coding_tools: bool,
        has_image: bool,
        current_has_image: bool,
        has_assistant_prefill: bool,
        l1a_decision: L1ADecision,
        policy: Optional[SidecarRuntimePolicy] = None,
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
                policy=policy,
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
            risk_map, cat_map = self._run_forward_probs_sync(windowed_ids)
            infer_ms = (time.monotonic() - t0) * 1000.0
        finally:
            with self._in_flight_lock:
                self._in_flight -= 1

        raw_verdict = evaluate_qwen_probabilities(
            risk_probs_map=risk_map,
            cat_probs_map=cat_map,
            has_coding_tools=has_coding_tools,
            has_image=has_image,
            policy=policy,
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
        policy: Optional[SidecarRuntimePolicy] = None,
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
            policy,
        )

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=False)
