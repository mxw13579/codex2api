"""Process-local V2 counters. Like ProjectPool, accessed only on the app event loop."""

from dataclasses import dataclass

from app.moderation import ModerationProvider


@dataclass(slots=True)
class V2Status:
    requests: int = 0
    provider_calls: int = 0
    incomplete: int = 0
    violations: int = 0

    def sent(self) -> None:
        self.provider_calls += 1

    def finish(self, required: list[str], *, partial_images: bool) -> None:
        # Coverage and flags are independent: a partial review can already flag an image.
        if partial_images or "missing" in required:
            self.incomplete += 1
        if "violation" in required:
            self.violations += 1

    def snapshot(self, provider: ModerationProvider | None) -> dict:
        current = provider.quota() if provider is not None else {}
        if provider is not None and current["configured"] is not True:
            raise ValueError("unavailable quota")
        quota: dict[str, int | bool] = {"configured": provider is not None}
        for key in ("in_flight", "max_concurrent", "rpm_limit", "rpm_used", "cooldown_seconds"):
            value = current[key] if provider is not None else 0
            if type(value) is not int or value < 0:
                raise ValueError("invalid quota")
            quota[key] = value
        return {
            "protocol": "guard-v2", "policy_version": "local-v2-1", "mode": "v2",
            "provider_ready": provider is not None,
            "requests": self.requests, "provider_calls": self.provider_calls,
            "incomplete": self.incomplete, "violations": self.violations,
            "quota": quota,
        }
