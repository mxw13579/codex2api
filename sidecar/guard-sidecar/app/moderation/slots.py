"""Round-robin dispatch behind a single ModerationProvider project admission."""

import asyncio
from collections.abc import Sequence

from .provider import ModerationInput, ProviderReply, Transport


class SlotTransport:
    """One event loop, one pre-bound handle per admitted call, no retries.

    Use as the transport of ModerationProvider, which owns the shared project
    quota, deadline and cooldown. Slots have no independent quota or queue.
    """

    def __init__(self, slots: Sequence[Transport]):
        self._slots = tuple(slots)
        if not self._slots or not all(callable(slot) for slot in self._slots):
            raise ValueError("expected non-empty moderation transports")
        self._calls = 0
        self._in_flight = 0
        self._http_ok = 0
        self._failed = 0
        self._cancelled = 0

    def health(self) -> dict[str, int]:
        """Aggregate transport outcomes only; HTTP 200 does not imply coverage."""
        return {
            "slots": len(self._slots),
            "calls": self._calls,
            "in_flight": self._in_flight,
            "http_ok": self._http_ok,
            "failed": self._failed,
            "cancelled": self._cancelled,
        }

    async def __call__(self, item: ModerationInput) -> ProviderReply:
        # Reserve the turn before yielding, independent of completion order.
        slot = self._slots[self._calls % len(self._slots)]
        self._calls += 1
        self._in_flight += 1
        try:
            reply = await slot(item)
            if type(reply) is ProviderReply and type(reply.status) is int and reply.status == 200:
                self._http_ok += 1
            else:
                self._failed += 1
            return reply
        except asyncio.CancelledError:
            self._cancelled += 1
            raise
        except Exception:
            self._failed += 1
            raise
        finally:
            self._in_flight -= 1
