"""Explicit activation after runtime authorization. No request-supplied probe data."""

import asyncio

from .moderation.provider import ModerationInput
from .v2_profile import ProfileStorageError, _MAX_REVISION

_PROBE = ModerationInput(text="The sky is blue today.")


class ActivationUnavailable(Exception):
    """The authorized project could not be verified."""


async def activate_provider(state, revision: int) -> dict:
    if type(revision) is not int or not 1 <= revision <= _MAX_REVISION:
        raise ValueError("invalid revision")
    async with state.v2_activation_lock:
        store = state.v2_profiles
        if store is None:
            raise ActivationUnavailable("profile unavailable")
        try:
            provider = await asyncio.to_thread(store.build_provider, expected_revision=revision)
            if state.v2_provider is not None and state.v2_provider is not provider:
                raise ActivationUnavailable("project already bound")
            if state.v2_active_revision != revision or state.v2_provider is None:
                result = await provider.check(_PROBE)
                if result.verdict != "pass" or not result.text_covered:
                    raise ActivationUnavailable("probe unavailable")
                # Refresh durable drafts after I/O, then publish on the loop only.
                # A cancelled worker can never publish on behalf of its caller.
                await asyncio.to_thread(store.snapshot)
            with store.publication_guard(revision, provider):
                state.v2_provider = provider
                state.v2_active_revision = revision
            return {"protocol": "guard-v2", "policy_version": "local-v2-1",
                    "revision": revision, "ready": True}
        except (ProfileStorageError, ValueError):
            pass
        raise ActivationUnavailable("profile unavailable")
