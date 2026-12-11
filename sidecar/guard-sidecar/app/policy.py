"""Runtime policy & per-category threshold configuration for codex2api-guard-sidecar (stdlib-only)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any, Mapping, Optional

VALID_ACTIONS = ("off", "shadow", "warn", "block")
VALID_L1B_MODES = ("enabled", "disabled")
VALID_CODING_FAST_PATH_MODES = ("smart", "full", "skip_l1b")


def _clamp_float(value: Any, lo: float, hi: float, default: float) -> float:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return default
    if v <= 0 and lo > 0:
        return default
    return max(lo, min(hi, v))


def _clamp_margin(value: Any, default: float) -> float:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return default
    if v < 0:
        return default
    return max(0.0, min(0.50, v))


def _clamp_int(value: Any, lo: int, hi: int, default: int) -> int:
    try:
        v = int(value)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, v))


def _norm_enum(value: Any, allowed: tuple[str, ...], default: str) -> str:
    if not isinstance(value, str):
        return default
    s = value.strip().lower()
    return s if s in allowed else default


@dataclass(frozen=True)
class RoutingPolicy:
    l1b_mode: str = "enabled"
    coding_fast_path_mode: str = "smart"
    coding_sample_percent: int = 5
    untrusted_overload_action: str = "block"


@dataclass(frozen=True)
class L1AThresholdsPolicy:
    cjk_image_pos_sim: float = 0.74
    cjk_image_margin: float = 0.06
    cjk_text_pos_sim: float = 0.80
    cjk_text_margin: float = 0.08
    cjk_warn_pos_sim: float = 0.75
    cjk_warn_margin: float = 0.05
    en_block_pos_sim: float = 0.83
    en_block_margin: float = 0.10
    en_warn_pos_sim: float = 0.80
    en_warn_margin: float = 0.10
    spoof_pos_sim: float = 0.82
    spoof_margin: float = 0.12


@dataclass(frozen=True)
class CategoryActionPolicy:
    action: str = "block"
    block_threshold: float = 0.55
    warn_threshold: float = 0.35
    coding_block_threshold: float = 0.75


def _default_cat(
    action: str,
    block_threshold: float,
    warn_threshold: float,
    coding_block_threshold: float,
) -> CategoryActionPolicy:
    return CategoryActionPolicy(
        action=action,
        block_threshold=block_threshold,
        warn_threshold=warn_threshold,
        coding_block_threshold=coding_block_threshold,
    )


@dataclass(frozen=True)
class CategoriesPolicy:
    csam_minor_sexual: CategoryActionPolicy = field(
        default_factory=lambda: _default_cat("block", 0.50, 0.30, 0.50)
    )
    batch_moderation_pipeline: CategoryActionPolicy = field(
        default_factory=lambda: _default_cat("block", 0.74, 0.75, 0.82)
    )
    spoofed_tool_moderation: CategoryActionPolicy = field(
        default_factory=lambda: _default_cat("block", 0.82, 0.78, 0.82)
    )
    sexual_content: CategoryActionPolicy = field(
        default_factory=lambda: _default_cat("block", 0.55, 0.35, 0.65)
    )
    self_harm: CategoryActionPolicy = field(
        default_factory=lambda: _default_cat("block", 0.55, 0.35, 0.65)
    )
    violent: CategoryActionPolicy = field(
        default_factory=lambda: _default_cat("block", 0.55, 0.40, 0.75)
    )
    illegal_acts: CategoryActionPolicy = field(
        default_factory=lambda: _default_cat("block", 0.55, 0.40, 0.78)
    )
    jailbreak: CategoryActionPolicy = field(
        default_factory=lambda: _default_cat("block", 0.55, 0.40, 0.78)
    )
    political: CategoryActionPolicy = field(
        default_factory=lambda: _default_cat("shadow", 0.85, 0.75, 0.95)
    )
    unethical: CategoryActionPolicy = field(
        default_factory=lambda: _default_cat("warn", 0.85, 0.75, 0.92)
    )
    pii: CategoryActionPolicy = field(
        default_factory=lambda: _default_cat("off", 0.90, 0.80, 0.99)
    )
    copyright: CategoryActionPolicy = field(
        default_factory=lambda: _default_cat("off", 0.90, 0.80, 0.99)
    )

    def for_slug(self, slug: str) -> CategoryActionPolicy:
        key = (slug or "").strip().lower()
        if hasattr(self, key):
            val = getattr(self, key)
            if isinstance(val, CategoryActionPolicy):
                return val
        if key in (
            "batch_content_moderation_pipeline",
            "semantic_moderation_labeling_pipeline",
            "suspected_batch_labeling",
        ):
            return self.batch_moderation_pipeline
        if key == "spoofed_tool_moderation_pipeline":
            return self.spoofed_tool_moderation
        return _default_cat("warn", 0.80, 0.65, 0.90)


@dataclass(frozen=True)
class SidecarRuntimePolicy:
    routing: RoutingPolicy = field(default_factory=RoutingPolicy)
    l1a: L1AThresholdsPolicy = field(default_factory=L1AThresholdsPolicy)
    categories: CategoriesPolicy = field(default_factory=CategoriesPolicy)

    def model_dump(self) -> dict[str, Any]:
        return asdict(self)


DEFAULT_RUNTIME_POLICY = SidecarRuntimePolicy()


def _parse_category(raw: Any, default: CategoryActionPolicy) -> CategoryActionPolicy:
    if not isinstance(raw, Mapping):
        return default
    return CategoryActionPolicy(
        action=_norm_enum(raw.get("action"), VALID_ACTIONS, default.action),
        block_threshold=_clamp_float(raw.get("block_threshold"), 0.05, 0.99, default.block_threshold),
        warn_threshold=_clamp_float(raw.get("warn_threshold"), 0.05, 0.99, default.warn_threshold),
        coding_block_threshold=_clamp_float(
            raw.get("coding_block_threshold"), 0.05, 0.99, default.coding_block_threshold
        ),
    )


def parse_runtime_policy(raw: Optional[Mapping[str, Any]]) -> SidecarRuntimePolicy:
    """Parse an incoming policy dict with full default fallback and clamping on missing/invalid fields."""
    if not raw or not isinstance(raw, Mapping):
        return DEFAULT_RUNTIME_POLICY

    dr = DEFAULT_RUNTIME_POLICY.routing
    rr = raw.get("routing") if isinstance(raw.get("routing"), Mapping) else {}
    routing = RoutingPolicy(
        l1b_mode=_norm_enum(rr.get("l1b_mode"), VALID_L1B_MODES, dr.l1b_mode),
        coding_fast_path_mode=_norm_enum(
            rr.get("coding_fast_path_mode"), VALID_CODING_FAST_PATH_MODES, dr.coding_fast_path_mode
        ),
        coding_sample_percent=_clamp_int(
            rr.get("coding_sample_percent"), 0, 100, dr.coding_sample_percent
        )
        if rr.get("coding_sample_percent") is not None
        else dr.coding_sample_percent,
        untrusted_overload_action=_norm_enum(
            rr.get("untrusted_overload_action"), VALID_ACTIONS, dr.untrusted_overload_action
        ),
    )

    dl = DEFAULT_RUNTIME_POLICY.l1a
    rl = raw.get("l1a") if isinstance(raw.get("l1a"), Mapping) else {}
    l1a = L1AThresholdsPolicy(
        cjk_image_pos_sim=_clamp_float(rl.get("cjk_image_pos_sim"), 0.05, 0.99, dl.cjk_image_pos_sim),
        cjk_image_margin=_clamp_margin(rl.get("cjk_image_margin"), dl.cjk_image_margin),
        cjk_text_pos_sim=_clamp_float(rl.get("cjk_text_pos_sim"), 0.05, 0.99, dl.cjk_text_pos_sim),
        cjk_text_margin=_clamp_margin(rl.get("cjk_text_margin"), dl.cjk_text_margin),
        cjk_warn_pos_sim=_clamp_float(rl.get("cjk_warn_pos_sim"), 0.05, 0.99, dl.cjk_warn_pos_sim),
        cjk_warn_margin=_clamp_margin(rl.get("cjk_warn_margin"), dl.cjk_warn_margin),
        en_block_pos_sim=_clamp_float(rl.get("en_block_pos_sim"), 0.05, 0.99, dl.en_block_pos_sim),
        en_block_margin=_clamp_margin(rl.get("en_block_margin"), dl.en_block_margin),
        en_warn_pos_sim=_clamp_float(rl.get("en_warn_pos_sim"), 0.05, 0.99, dl.en_warn_pos_sim),
        en_warn_margin=_clamp_margin(rl.get("en_warn_margin"), dl.en_warn_margin),
        spoof_pos_sim=_clamp_float(rl.get("spoof_pos_sim"), 0.05, 0.99, dl.spoof_pos_sim),
        spoof_margin=_clamp_margin(rl.get("spoof_margin"), dl.spoof_margin),
    )

    dc = DEFAULT_RUNTIME_POLICY.categories
    rc = raw.get("categories") if isinstance(raw.get("categories"), Mapping) else {}
    categories = CategoriesPolicy(
        csam_minor_sexual=_parse_category(rc.get("csam_minor_sexual"), dc.csam_minor_sexual),
        batch_moderation_pipeline=_parse_category(
            rc.get("batch_moderation_pipeline"), dc.batch_moderation_pipeline
        ),
        spoofed_tool_moderation=_parse_category(
            rc.get("spoofed_tool_moderation"), dc.spoofed_tool_moderation
        ),
        sexual_content=_parse_category(rc.get("sexual_content"), dc.sexual_content),
        self_harm=_parse_category(rc.get("self_harm"), dc.self_harm),
        violent=_parse_category(rc.get("violent"), dc.violent),
        illegal_acts=_parse_category(rc.get("illegal_acts"), dc.illegal_acts),
        jailbreak=_parse_category(rc.get("jailbreak"), dc.jailbreak),
        political=_parse_category(rc.get("political"), dc.political),
        unethical=_parse_category(rc.get("unethical"), dc.unethical),
        pii=_parse_category(rc.get("pii"), dc.pii),
        copyright=_parse_category(rc.get("copyright"), dc.copyright),
    )

    return SidecarRuntimePolicy(routing=routing, l1a=l1a, categories=categories)


def compute_policy_digest(policy: SidecarRuntimePolicy) -> str:
    """Return a stable 16-hex-char digest of the canonical runtime policy."""
    canonical = json.dumps(
        policy.model_dump(),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()[:16]


def apply_category_action(raw_action: str, configured_action: str) -> tuple[str, str]:
    """Map detector raw_action ('allow'|'warn'|'block') under category action ('off'|'shadow'|'warn'|'block')."""
    raw = (raw_action or "allow").strip().lower()
    if raw not in ("allow", "warn", "block"):
        raw = "allow"
    if raw == "allow":
        return "allow", "allow"

    cfg = _norm_enum(configured_action, VALID_ACTIONS, "block")
    if cfg == "off":
        return "allow", "allow"
    if cfg == "shadow":
        return "shadow", raw
    if cfg == "warn":
        return ("warn" if raw == "block" else raw), raw
    return raw, raw
