"""Single-attempt, async moderation with explicit per-input coverage."""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from math import isfinite
from typing import Literal

from .pool import ProjectPool


@dataclass(frozen=True, slots=True, repr=False)
class ModerationInput:
    text: str | None = None
    images: tuple[bytes, ...] = ()

    def __post_init__(self) -> None:
        if self.text is not None and (type(self.text) is not str or not self.text.strip()):
            raise ValueError("invalid text")
        if type(self.images) is not tuple or any(type(i) is not bytes or not i for i in self.images):
            raise ValueError("invalid images")
        if self.text is None and not self.images:
            raise ValueError("empty moderation input")


@dataclass(frozen=True, slots=True, repr=False)
class ProviderReply:
    """Mock wire contract: True means flagged; None means not reviewed.

    Image flags correspond to submitted images in order, including missing slots.
    Never infer separate modality coverage from a single aggregate flag.
    """

    status: int
    text_flagged: bool | None = None
    image_flags: tuple[bool | None, ...] = ()
    retry_after_s: float | None = None


Transport = Callable[[ModerationInput], Awaitable[ProviderReply]]
_ModalityVerdict = Literal["missing", "pass", "violation"]


@dataclass(frozen=True, slots=True)
class ModerationResult:
    verdict: Literal["pass", "violation", "incomplete"]
    reason: str
    text_covered: bool = False
    images_covered: int = 0
    text_verdict: _ModalityVerdict = field(default="missing", kw_only=True)
    images_verdict: _ModalityVerdict = field(default="missing", kw_only=True)

    @property
    def unavailable(self) -> bool:
        return self.verdict == "incomplete" and self.reason in {
            "quota", "overloaded", "cooldown", "timeout", "rate_limited", "provider_error", "transport_error",
        }


def _decode(item: ModerationInput, reply: ProviderReply) -> ModerationResult:
    text = reply.text_flagged
    images = reply.image_flags
    if (item.text is None and text is not None) or type(images) is not tuple or len(images) > len(item.images):
        return ModerationResult("incomplete", "invalid_response")
    has_text = type(text) is bool
    count = sum(type(flag) is bool for flag in images)
    text_verdict: _ModalityVerdict = "violation" if text is True else "pass" if has_text else "missing"
    images_verdict: _ModalityVerdict = "missing"
    if any(flag is True for flag in images):
        images_verdict = "violation"
    elif count and count == len(item.images):
        images_verdict = "pass"

    if "violation" in (text_verdict, images_verdict):
        verdict, reason = "violation", "flagged"
    elif (item.text is not None and not has_text) or count != len(item.images):
        verdict, reason = "incomplete", "missing_coverage"
    else:
        verdict, reason = "pass", "reviewed"
    return ModerationResult(verdict, reason, has_text, count,
                            text_verdict=text_verdict, images_verdict=images_verdict)


class ModerationProvider:
    """Bind project and cancellation-aware mock transport at construction only."""

    def __init__(self, pool: ProjectPool, project: str, transport: Transport, *, timeout_s: float):
        if not isfinite(timeout_s) or timeout_s <= 0:
            raise ValueError("invalid moderation timeout")
        self._project = pool._resolve(project)
        self._send = transport
        self._timeout = timeout_s

    def quota(self) -> dict[str, int | bool]:
        return self._project.quota()

    async def check(self, item: ModerationInput, *, on_send: Callable[[], None] | None = None) -> ModerationResult:
        if type(item) is not ModerationInput:
            raise TypeError("expected ModerationInput")
        reason = self._project.admit()
        if reason:
            return ModerationResult("incomplete", reason)
        try:
            loop = asyncio.get_running_loop()
            cutoff = loop.time() + self._timeout
            async with asyncio.timeout_at(cutoff) as deadline:
                if on_send is not None:
                    on_send()
                reply = await self._send(item)
            # The transport may return before the loop runs its timeout callback.
            if deadline.expired() or loop.time() >= cutoff:
                raise TimeoutError
            if type(reply) is not ProviderReply or type(reply.status) is not int:
                return ModerationResult("incomplete", "invalid_response")
            if reply.status == 200:
                return _decode(item, reply)
            if reply.status == 429:
                self._project.cool(reply.retry_after_s)
                return ModerationResult("incomplete", "rate_limited")
            if reply.status in (401, 403, 408) or 500 <= reply.status <= 599:
                self._project.cool(reply.retry_after_s)
                return ModerationResult("incomplete", "provider_error")
            return ModerationResult("incomplete", "invalid_response")
        except TimeoutError:
            self._project.cool()
            return ModerationResult("incomplete", "timeout")
        except RecursionError:
            return ModerationResult("incomplete", "invalid_response")
        except (OSError, RuntimeError):
            self._project.cool()
            return ModerationResult("incomplete", "transport_error")
        except Exception:
            # No upstream exception text in telemetry. Caller cancellation propagates.
            return ModerationResult("incomplete", "invalid_response")
        finally:
            # Retain the RPM charge even if the caller disconnected.
            self._project.in_flight -= 1
