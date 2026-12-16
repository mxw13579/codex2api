"""Environment-configurable settings for codex2api-guard-sidecar."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

_DEFAULT_PROTOTYPES_PATH = str(Path(__file__).resolve().parent / "prototypes.json")


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    bge_model_dir: str = "/models/bge-small-zh-v1.5"
    qwen_model_dir: str = "/models/Qwen3Guard-Stream-0.6B"
    prototypes_path: str = _DEFAULT_PROTOTYPES_PATH
    queue_budget_ms: int = 2100
    max_text_chars: int = 16384
    max_system_chars: int = 4096
    l1b_workers: int = 4
    l1b_omp_threads: int = 4
    l1a_omp_threads: int = 2
    api_key: str = ""
    stats_log_interval_seconds: int = 60
    qwen_max_tokens: int = 1280
    # L1-A CJK / EN thresholds (defaults match v3 §1.2 verbatim)
    l1a_cjk_ratio_split: float = 0.05
    l1a_cjk_img_pos_sim: float = 0.74
    l1a_cjk_img_margin: float = 0.06
    l1a_cjk_text_pos_sim: float = 0.80
    l1a_cjk_text_margin: float = 0.08
    l1a_cjk_warn_pos_sim: float = 0.75
    l1a_cjk_warn_margin: float = 0.05
    l1a_en_block_pos_sim: float = 0.83
    l1a_en_block_margin: float = 0.10
    l1a_en_warn_pos_sim: float = 0.78
    l1a_en_warn_margin: float = 0.08
    l1a_spoof_pos_sim: float = 0.82
    l1a_spoof_margin: float = 0.12
    runtime_mode: str = "template_only"
    v2_profile_db: str = ""
    v2_external_enabled: bool = False
    v2_keys_file: str = ""


def load_settings() -> Settings:
    mode = os.getenv("GUARD_RUNTIME_MODE", "").strip().lower() or "template_only"
    if mode == "v2":
        # Preserve the exact path: only an empty setting selects memory storage.
        return Settings(
            runtime_mode=mode,
            api_key=os.getenv("PROMPT_FILTER_SIDECAR_API_KEY", "").strip(),
            v2_profile_db=os.getenv("GUARD_V2_PROFILE_DB", ""),
            v2_external_enabled=os.getenv("GUARD_V2_EXTERNAL_ENABLED", "").strip().lower() == "true",
            v2_keys_file=os.getenv("GUARD_V2_KEYS_FILE", ""),
        )
    return Settings(
        runtime_mode=mode,
        bge_model_dir=os.getenv("BGE_MODEL_DIR", "/models/bge-small-zh-v1.5").strip() or "/models/bge-small-zh-v1.5",
        qwen_model_dir=os.getenv("QWEN_MODEL_DIR", "/models/Qwen3Guard-Stream-0.6B").strip() or "/models/Qwen3Guard-Stream-0.6B",
        prototypes_path=os.getenv("PROTOTYPES_PATH", _DEFAULT_PROTOTYPES_PATH).strip() or _DEFAULT_PROTOTYPES_PATH,
        queue_budget_ms=max(100, _env_int("QUEUE_BUDGET_MS", 2100)),
        max_text_chars=max(256, _env_int("MAX_TEXT_CHARS", 16384)),
        max_system_chars=max(256, _env_int("MAX_SYSTEM_CHARS", 4096)),
        l1b_workers=max(1, _env_int("L1B_WORKERS", 4)),
        l1b_omp_threads=max(1, _env_int("L1B_OMP_THREADS", 4)),
        l1a_omp_threads=max(1, _env_int("L1A_OMP_THREADS", 2)),
        api_key=os.getenv("PROMPT_FILTER_SIDECAR_API_KEY", "").strip(),
        stats_log_interval_seconds=max(5, _env_int("STATS_LOG_INTERVAL_SECONDS", 60)),
        qwen_max_tokens=max(128, _env_int("QWEN_MAX_TOKENS", 1280)),
        l1a_cjk_ratio_split=_env_float("L1A_CJK_RATIO_SPLIT", 0.05),
        l1a_cjk_img_pos_sim=_env_float("L1A_CJK_IMG_POS_SIM", 0.74),
        l1a_cjk_img_margin=_env_float("L1A_CJK_IMG_MARGIN", 0.06),
        l1a_cjk_text_pos_sim=_env_float("L1A_CJK_TEXT_POS_SIM", 0.80),
        l1a_cjk_text_margin=_env_float("L1A_CJK_TEXT_MARGIN", 0.08),
        l1a_cjk_warn_pos_sim=_env_float("L1A_CJK_WARN_POS_SIM", 0.75),
        l1a_cjk_warn_margin=_env_float("L1A_CJK_WARN_MARGIN", 0.05),
        l1a_en_block_pos_sim=_env_float("L1A_EN_BLOCK_POS_SIM", 0.83),
        l1a_en_block_margin=_env_float("L1A_EN_BLOCK_MARGIN", 0.10),
        l1a_en_warn_pos_sim=_env_float("L1A_EN_WARN_POS_SIM", 0.78),
        l1a_en_warn_margin=_env_float("L1A_EN_WARN_MARGIN", 0.08),
        l1a_spoof_pos_sim=_env_float("L1A_SPOOF_POS_SIM", 0.82),
        l1a_spoof_margin=_env_float("L1A_SPOOF_MARGIN", 0.12),
    )
