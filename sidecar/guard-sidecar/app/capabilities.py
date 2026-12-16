"""Runtime readiness is distinct from coverage of a particular request."""

from typing import Literal

from pydantic import BaseModel


class Capabilities(BaseModel):
    mode: Literal["template_only", "rules_only", "v2"]
    templates_ready: bool = True
    rules_ready: bool
    legacy_check_ready: bool
    bge_ready: bool
    qwen_ready: bool
    provider_ready: bool = False
    image_input_ready: bool = False

    @classmethod
    def for_runtime(cls, mode: str, *, provider_ready: bool = False) -> "Capabilities":
        moderation_ready = mode == "v2" and provider_ready
        return cls(
            mode=mode,
            rules_ready=mode in ("rules_only", "v2"),
            provider_ready=moderation_ready,
            image_input_ready=moderation_ready,
            legacy_check_ready=False,
            bge_ready=False,
            qwen_ready=False,
        )


class RulesResult(BaseModel):
    # L0 evidence only. Never serialize a legacy gateway action or a pass.
    complete: Literal[False] = False
    rules: Literal["executed"] = "executed"
    rule_signal: Literal["block", "warn", "shadow", "none"]
    categories: list[str]
    business_model: Literal["not_executed"] = "not_executed"
    safety_model: Literal["not_executed"] = "not_executed"
    provider: Literal["not_executed"] = "not_executed"
    text_safety: Literal["not_covered"] = "not_covered"
    image_safety: Literal["not_covered"] = "not_covered"
