"""Local moderations codec. The caller supplies the only send operation."""

from base64 import b64encode
from collections.abc import Awaitable, Callable

from .provider import ModerationInput, ProviderReply


# Internal only: malformed replies must never masquerade as upstream HTTP 5xx.
INVALID_REPLY = 0
Send = Callable[[dict], Awaitable[tuple[int, dict]]]


def _mime(data: bytes) -> str | None:
    # Identify the container only; never guess a type or decode image pixels.
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def _decode(response: tuple[int, dict], item: ModerationInput) -> ProviderReply:
    if type(response) is not tuple or len(response) != 2:
        return ProviderReply(INVALID_REPLY)
    status, body = response
    if type(status) is not int or not 100 <= status <= 599:
        return ProviderReply(INVALID_REPLY)
    if status != 200:
        return ProviderReply(status)
    if type(body) is not dict or "error" in body:
        return ProviderReply(INVALID_REPLY)
    results = body.get("results")
    has_text = item.text is not None
    # A single aggregate result cannot be assigned to any one of several inputs.
    if type(results) is not list or len(results) != len(item.images) + int(has_text):
        return ProviderReply(INVALID_REPLY)
    if any(type(row) is not dict or "error" in row or type(row.get("flagged")) is not bool
           for row in results):
        return ProviderReply(INVALID_REPLY)
    flags = tuple(row["flagged"] for row in results)
    if has_text:
        return ProviderReply(200, flags[0], flags[1:])
    return ProviderReply(200, image_flags=flags)


class OpenAIModerationTransport:
    def __init__(self, send: Send, *, model: str):
        if not callable(send) or type(model) is not str or not model.strip():
            raise ValueError("invalid moderation configuration")
        self._send = send
        self._model = model

    async def __call__(self, item: ModerationInput) -> ProviderReply:
        inputs = []
        if item.text is not None:
            inputs.append({"type": "text", "text": item.text})
        for image in item.images:
            mime = _mime(image)
            if mime is None:
                return ProviderReply(415)
            url = f"data:{mime};base64,{b64encode(image).decode('ascii')}"
            inputs.append({"type": "image_url", "image_url": {"url": url}})
        try:
            response = await self._send({"model": self._model, "input": inputs})
        except RecursionError:
            return ProviderReply(INVALID_REPLY)
        except (OSError, RuntimeError):
            return ProviderReply(503)
        except Exception:
            # Never expose sender diagnostics. Task cancellation must still propagate.
            return ProviderReply(INVALID_REPLY)
        return _decode(response, item)
