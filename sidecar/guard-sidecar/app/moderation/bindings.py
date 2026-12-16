"""Stable Send slots for one trusted, in-process V2 project."""

from collections.abc import Sequence
from inspect import getattr_static, iscoroutinefunction
from threading import Lock

from .openai_compat import INVALID_REPLY, Send


_INVALID = "invalid send bindings"


def _validated(handles: Sequence[Send]) -> tuple[tuple[Send, ...], str | None]:
    if not isinstance(handles, Sequence) or isinstance(handles, (str, bytes, bytearray, memoryview)):
        raise ValueError(_INVALID)
    snapshot = tuple(handles)
    if len(snapshot) > 64:
        raise ValueError(_INVALID)
    project = None
    for index, handle in enumerate(snapshot):
        if not callable(handle) or not (
            iscoroutinefunction(handle) or iscoroutinefunction(type(handle).__call__)
        ):
            raise ValueError(_INVALID)
        # Plain Send has no identity field. Pin an explicit static project label
        # when supplied, without invoking properties or inspecting closures.
        label = getattr_static(handle, "project", None)
        if label is not None and (type(label) is not str or not label.strip()):
            raise ValueError(_INVALID)
        if index and label != project:
            raise ValueError(_INVALID)
        project = label
    return snapshot, project


class V2SendBindings:
    """The injector must authorize all handles for the same project/store.

    Untagged Send capabilities cannot prove their origin. Rotation never selects
    a project or changes admission limits; the existing provider owns those.
    """

    def __init__(self, handles: Sequence[Send] = ()):
        self._handles, self._project = _validated(handles)
        self._lock = Lock()
        self._closed = False
        self._senders = tuple(self._slot(i) for i in range(len(self._handles)))

    def _slot(self, index: int) -> Send:
        async def send(payload: dict) -> tuple[int, dict]:
            # Snapshot only this call's capability. Never hold the lock over I/O.
            with self._lock:
                if not self._handles:
                    return 503, {}
                handle = self._handles[index]
            try:
                return await handle(payload)
            except RecursionError:
                return INVALID_REPLY, {}
            except (OSError, RuntimeError):
                return 503, {}
            except Exception:
                # Do not forward diagnostics. asyncio cancellation propagates.
                return INVALID_REPLY, {}

        return send

    def senders(self) -> tuple[Send, ...]:
        return self._senders

    def rotate(self, handles: Sequence[Send]) -> None:
        snapshot, project = _validated(handles)
        if not snapshot or len(snapshot) != len(self._senders) or project != self._project:
            raise ValueError(_INVALID)
        with self._lock:
            if self._closed:
                raise RuntimeError("send bindings closed")
            self._handles = snapshot

    def revoke(self) -> None:
        """Disable all slots until an explicit, equal-width rotation."""
        with self._lock:
            self._handles = ()

    def close(self) -> None:
        """Permanently disable dispatch; injected resources remain caller-owned."""
        with self._lock:
            self._closed = True
            self._handles = ()
