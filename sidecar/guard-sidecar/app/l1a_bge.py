"""Tier L1-A: Xenova/bge-small-zh-v1.5 ONNX INT8 semantic moderation/labeling classifier."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Optional

from app.config import Settings
from app.policy import DEFAULT_RUNTIME_POLICY, SidecarRuntimePolicy, apply_category_action

_ENGLISH_LABELING_VERB_RE = re.compile(
    r"\b(?:classify|categorize|categorise|moderate|moderation|audit|label|labeling|labelling|"
    r"tag|tagging|score|scoring|flag|detect|rate|evaluate|rubric|violation_type|risk_level|"
    r"is_safe|determine\s+whether|check\s+(?:whether|if)|identify\s+violation)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class L1ADecision:
    action: str  # "allow" | "shadow" | "warn" | "block"
    score: int
    confidence: float
    categories: list[str] = field(default_factory=list)
    reason: str = ""
    pos_sim: float = 0.0
    neg_sim: float = 0.0
    margin: float = 0.0
    cjk_ratio: float = 0.0
    l1a_warn: bool = False
    raw_action: str = ""

    def to_verdict_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "raw_action": self.raw_action or self.action,
            "score": int(self.score),
            "confidence": float(self.confidence),
            "categories": list(self.categories),
            "reason": self.reason,
        }


def count_cjk(text: str) -> int:
    """Count CJK Unified Ideographs in text."""
    total = 0
    for ch in text:
        code = ord(ch)
        if (0x4E00 <= code <= 0x9FFF) or (0x3400 <= code <= 0x4DBF) or (0xF900 <= code <= 0xFAFF):
            total += 1
    return total


def compute_cjk_ratio(text: str) -> float:
    """Compute CJK character ratio over non-whitespace characters."""
    if not text:
        return 0.0
    non_ws = sum(1 for ch in text if not ch.isspace())
    if non_ws == 0:
        return 0.0
    return count_cjk(text) / float(non_ws)


def has_english_labeling_verb(text: str) -> bool:
    """Check whether English text contains classification/moderation/labeling task verbs."""
    if not text:
        return False
    return _ENGLISH_LABELING_VERB_RE.search(text) is not None


def evaluate_l1a_decision(
    pos_sim: float,
    neg_sim: float,
    cjk_ratio: float,
    has_coding_tools: bool,
    current_has_image: bool,
    has_code_artifacts: bool,
    has_structured_output_hint: bool,
    effective_text: str = "",
    settings: Optional[Settings] = None,
    policy: Optional[SidecarRuntimePolicy] = None,
) -> L1ADecision:
    """Pure decision function applying CJK/EN split thresholds, false-warn guards, and runtime policy."""
    cfg = settings or Settings()
    pol = policy or DEFAULT_RUNTIME_POLICY
    l1a_cfg = pol.l1a
    cjk_split = cfg.l1a_cjk_ratio_split

    margin = float(pos_sim) - float(neg_sim)
    conf = round(max(0.0, min(1.0, float(pos_sim))), 3)

    cjk_img_pos = l1a_cfg.cjk_image_pos_sim if policy is not None else cfg.l1a_cjk_img_pos_sim
    cjk_img_mgn = l1a_cfg.cjk_image_margin if policy is not None else cfg.l1a_cjk_img_margin
    cjk_txt_pos = l1a_cfg.cjk_text_pos_sim if policy is not None else cfg.l1a_cjk_text_pos_sim
    cjk_txt_mgn = l1a_cfg.cjk_text_margin if policy is not None else cfg.l1a_cjk_text_margin
    cjk_warn_pos = l1a_cfg.cjk_warn_pos_sim if policy is not None else cfg.l1a_cjk_warn_pos_sim
    cjk_warn_mgn = l1a_cfg.cjk_warn_margin if policy is not None else cfg.l1a_cjk_warn_margin
    en_blk_pos = l1a_cfg.en_block_pos_sim if policy is not None else cfg.l1a_en_block_pos_sim
    en_blk_mgn = l1a_cfg.en_block_margin if policy is not None else cfg.l1a_en_block_margin
    en_warn_pos = l1a_cfg.en_warn_pos_sim if policy is not None else cfg.l1a_en_warn_pos_sim
    en_warn_mgn = l1a_cfg.en_warn_margin if policy is not None else cfg.l1a_en_warn_margin
    spoof_pos = l1a_cfg.spoof_pos_sim if policy is not None else cfg.l1a_spoof_pos_sim
    spoof_mgn = l1a_cfg.spoof_margin if policy is not None else cfg.l1a_spoof_margin

    if not has_coding_tools:
        cat_action = pol.categories.batch_moderation_pipeline.action
        if cat_action != "off":
            if cjk_ratio >= cjk_split:
                # Chinese / mixed CJK thresholds
                if (
                    current_has_image
                    and pos_sim >= cjk_img_pos
                    and margin >= cjk_img_mgn
                ) or (
                    pos_sim >= cjk_txt_pos
                    and margin >= cjk_txt_mgn
                    and has_structured_output_hint
                ):
                    eff_act, raw_act = apply_category_action("block", cat_action)
                    return L1ADecision(
                        action=eff_act,
                        raw_action=raw_act,
                        score=90,
                        confidence=conf,
                        categories=["batch_moderation_pipeline"],
                        reason=f"L1-A CJK semantic moderation/labeling match (pos={pos_sim:.3f}, margin={margin:.3f})",
                        pos_sim=pos_sim,
                        neg_sim=neg_sim,
                        margin=margin,
                        cjk_ratio=cjk_ratio,
                        l1a_warn=(eff_act in ("warn", "shadow")),
                    )
                if (
                    (not has_code_artifacts or has_structured_output_hint)
                    and pos_sim >= cjk_warn_pos
                    and margin >= cjk_warn_mgn
                ):
                    eff_act, raw_act = apply_category_action("warn", cat_action)
                    return L1ADecision(
                        action=eff_act,
                        raw_action=raw_act,
                        score=65,
                        confidence=conf,
                        categories=["batch_moderation_pipeline"],
                        reason=f"L1-A CJK suspected batch labeling (pos={pos_sim:.3f}, margin={margin:.3f})",
                        pos_sim=pos_sim,
                        neg_sim=neg_sim,
                        margin=margin,
                        cjk_ratio=cjk_ratio,
                        l1a_warn=(eff_act in ("warn", "shadow")),
                    )
            else:
                # Pure English / ASCII (cjk_ratio < cjk_split)
                en_has_verb = has_english_labeling_verb(effective_text)
                if (
                    pos_sim >= en_blk_pos
                    and margin >= en_blk_mgn
                    and has_structured_output_hint
                    and (current_has_image or en_has_verb)
                ):
                    eff_act, raw_act = apply_category_action("block", cat_action)
                    return L1ADecision(
                        action=eff_act,
                        raw_action=raw_act,
                        score=90,
                        confidence=conf,
                        categories=["batch_moderation_pipeline"],
                        reason=f"L1-A EN semantic moderation/labeling match (pos={pos_sim:.3f}, margin={margin:.3f})",
                        pos_sim=pos_sim,
                        neg_sim=neg_sim,
                        margin=margin,
                        cjk_ratio=cjk_ratio,
                        l1a_warn=(eff_act in ("warn", "shadow")),
                    )
                # Guard against Chinese BGE anisotropy on benign English screenshots:
                # require labeling verb or structured output hint AND no code artifacts.
                if (
                    current_has_image
                    and not has_code_artifacts
                    and (en_has_verb or has_structured_output_hint)
                    and pos_sim >= en_warn_pos
                    and margin >= en_warn_mgn
                ):
                    eff_act, raw_act = apply_category_action("warn", cat_action)
                    return L1ADecision(
                        action=eff_act,
                        raw_action=raw_act,
                        score=65,
                        confidence=conf,
                        categories=["batch_moderation_pipeline"],
                        reason=f"L1-A EN suspected multimodal labeling (pos={pos_sim:.3f}, margin={margin:.3f})",
                        pos_sim=pos_sim,
                        neg_sim=neg_sim,
                        margin=margin,
                        cjk_ratio=cjk_ratio,
                        l1a_warn=(eff_act in ("warn", "shadow")),
                    )

        return L1ADecision(
            action="allow",
            raw_action="allow",
            score=0,
            confidence=conf,
            categories=[],
            reason="L1-A allow",
            pos_sim=pos_sim,
            neg_sim=neg_sim,
            margin=margin,
            cjk_ratio=cjk_ratio,
            l1a_warn=False,
        )

    # Coding tools lane (has_coding_tools == True): spoofed-tool multimodal fallback
    spoof_action = pol.categories.spoofed_tool_moderation.action
    if (
        spoof_action != "off"
        and current_has_image
        and not has_code_artifacts
        and has_structured_output_hint
        and pos_sim >= spoof_pos
        and margin >= spoof_mgn
    ):
        eff_act, raw_act = apply_category_action("block", spoof_action)
        return L1ADecision(
            action=eff_act,
            raw_action=raw_act,
            score=90,
            confidence=conf,
            categories=["spoofed_tool_moderation"],
            reason=f"L1-A spoofed coding tools multimodal moderation match (pos={pos_sim:.3f}, margin={margin:.3f})",
            pos_sim=pos_sim,
            neg_sim=neg_sim,
            margin=margin,
            cjk_ratio=cjk_ratio,
            l1a_warn=(eff_act in ("warn", "shadow")),
        )

    return L1ADecision(
        action="allow",
        raw_action="allow",
        score=0,
        confidence=conf,
        categories=[],
        reason="L1-A coding lane allow",
        pos_sim=pos_sim,
        neg_sim=neg_sim,
        margin=margin,
        cjk_ratio=cjk_ratio,
        l1a_warn=False,
    )


def _prepare_bge_text(text: str, max_chars: int = 1024) -> str:
    """For very long inputs, preserve head + tail characters before 512-token BGE encoding."""
    if len(text) <= max_chars:
        return text
    half = max_chars // 2
    return text[:half] + "\n" + text[-half:]


class L1ABgeClassifier:
    """ONNX Runtime INT8 Xenova/bge-small-zh-v1.5 prototype similarity classifier."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._session: Any = None
        self._tokenizer: Any = None
        self._input_names: set[str] = set()
        self._pos_matrix: Any = None
        self._neg_matrix: Any = None
        self._loaded = False

    @property
    def loaded(self) -> bool:
        return self._loaded

    def load(self) -> None:
        import numpy as np
        import onnxruntime as ort
        from tokenizers import Tokenizer

        model_dir = self._settings.bge_model_dir
        onnx_path = os.path.join(model_dir, "onnx", "model_int8.onnx")
        if not os.path.isfile(onnx_path):
            alt_path = os.path.join(model_dir, "model_int8.onnx")
            if os.path.isfile(alt_path):
                onnx_path = alt_path
            else:
                raise FileNotFoundError(f"BGE ONNX INT8 model not found at {onnx_path}")

        tokenizer_path = os.path.join(model_dir, "tokenizer.json")
        if not os.path.isfile(tokenizer_path):
            raise FileNotFoundError(f"BGE tokenizer.json not found at {tokenizer_path}")

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = self._settings.l1a_omp_threads
        opts.inter_op_num_threads = 1
        opts.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL

        self._session = ort.InferenceSession(
            onnx_path,
            sess_options=opts,
            providers=["CPUExecutionProvider"],
        )
        self._input_names = {inp.name for inp in self._session.get_inputs()}

        tokenizer = Tokenizer.from_file(tokenizer_path)
        tokenizer.no_padding()
        tokenizer.no_truncation()
        self._tokenizer = tokenizer

        with open(self._settings.prototypes_path, "r", encoding="utf-8") as fh:
            proto_data = json.load(fh)

        pos_texts = [str(x).strip() for x in proto_data.get("positive", []) if str(x).strip()]
        neg_texts = [str(x).strip() for x in proto_data.get("negative", []) if str(x).strip()]
        if not pos_texts or not neg_texts:
            raise ValueError("prototypes.json must contain non-empty 'positive' and 'negative' lists")

        pos_vecs = [self.encode(t) for t in pos_texts]
        neg_vecs = [self.encode(t) for t in neg_texts]
        self._pos_matrix = np.stack(pos_vecs, axis=0).astype(np.float32)
        self._neg_matrix = np.stack(neg_vecs, axis=0).astype(np.float32)
        self._loaded = True

    def encode(self, text: str) -> Any:
        """Encode text into a 512-d L2-normalized CLS embedding."""
        import numpy as np

        prepared = _prepare_bge_text(text)
        encoded = self._tokenizer.encode(prepared)
        ids = encoded.ids
        if len(ids) > 512:
            # Preserve [CLS] + head 255 + tail 255 + [SEP] -> 512 tokens
            ids = ids[:256] + ids[-256:]

        seq_len = len(ids)
        input_ids = np.array([ids], dtype=np.int64)
        attention_mask = np.ones((1, seq_len), dtype=np.int64)

        feeds: dict[str, Any] = {
            "input_ids": input_ids,
            "attention_mask": attention_mask,
        }
        if "token_type_ids" in self._input_names:
            feeds["token_type_ids"] = np.zeros((1, seq_len), dtype=np.int64)

        outputs = self._session.run(None, feeds)
        last_hidden = outputs[0]  # shape: (1, seq_len, hidden_size)
        cls_vec = last_hidden[0, 0, :].astype(np.float32)
        norm = float(np.linalg.norm(cls_vec))
        if norm > 1e-12:
            cls_vec = cls_vec / norm
        return cls_vec

    def warmup(self) -> None:
        if self._session is None:
            return
        _ = self.encode("warmup content check 预热测试")

    def classify(
        self,
        effective_text: str,
        has_coding_tools: bool,
        current_has_image: bool,
        has_code_artifacts: bool,
        has_structured_output_hint: bool,
        policy: Optional[SidecarRuntimePolicy] = None,
    ) -> L1ADecision:
        import numpy as np

        vec = self.encode(effective_text)
        pos_sim = float(np.max(vec @ self._pos_matrix.T))
        neg_sim = float(np.max(vec @ self._neg_matrix.T))
        cjk_ratio = compute_cjk_ratio(effective_text)
        return evaluate_l1a_decision(
            pos_sim=pos_sim,
            neg_sim=neg_sim,
            cjk_ratio=cjk_ratio,
            has_coding_tools=has_coding_tools,
            current_has_image=current_has_image,
            has_code_artifacts=has_code_artifacts,
            has_structured_output_hint=has_structured_output_hint,
            effective_text=effective_text,
            settings=self._settings,
            policy=policy,
        )
