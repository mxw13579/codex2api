"""Local V2 coverage only; policy enforcement belongs to the gateway."""

import asyncio
import base64
import json
import re

from app.l0_scanner import scan_l0
from app.moderation import ModerationInput, ModerationProvider, ModerationResult
from app.v2_status import V2Status

_FIELDS = {"protocol", "policy_version", "request_id", "rules", "business", "segments", "images"}
_SOURCES = ("current_user", "system", "instructions", "developer", "prompt", "style")
_MODES = ("off", "observe", "required")
_MIB = 1 << 20


def _require(valid: bool) -> None:
    if not valid:
        raise ValueError("invalid V2 request")


def _validate(payload: dict) -> ModerationInput:
    _require(type(payload) is dict and payload.keys() == _FIELDS)
    _require(payload["protocol"] == "guard-v2" and payload["policy_version"] == "local-v2-1")
    request_id = payload["request_id"]
    _require(type(request_id) is str and re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", request_id) is not None)
    _require(payload["rules"] in _MODES and payload["business"] in _MODES)
    segments, images = payload["segments"], payload["images"]
    _require(type(segments) is list and len(segments) <= 256)
    _require(type(images) is list and len(images) <= 8)
    _require(bool(segments or images))

    parts = []
    remaining = _MIB
    for segment in segments:
        _require(type(segment) is dict and segment.keys() == {"source", "text"})
        _require(segment["source"] in _SOURCES)
        text = segment["text"]
        _require(type(text) is str and len(text) <= remaining and bool(text.strip()))
        remaining -= len(text.encode("utf-8"))
        _require(remaining >= 0)
        parts.append(text)

    decoded = []
    remaining = 4 * _MIB
    for encoded in images:
        _require(type(encoded) is str and 0 < len(encoded) <= 4 * ((remaining + 2) // 3))
        raw = base64.b64decode(encoded, validate=True)
        remaining -= len(raw)
        _require(remaining >= 0 and bool(raw) and base64.b64encode(raw).decode("ascii") == encoded)
        decoded.append(raw)

    # The HTTP boundary must also cap the original wire bytes before parsing.
    compact = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    _require(len(compact.encode("utf-8")) <= 8 * _MIB)
    return ModerationInput("\n".join(parts) or None, tuple(decoded))


def _prepare(payload: dict) -> tuple[ModerationInput, str, bool]:
    try:
        item = _validate(payload)
    except ValueError:
        raise ValueError("invalid V2 request") from None

    rules = "missing"
    if payload["rules"] != "off" and item.text is not None:
        structure = {"current_has_image": bool(item.images), "input_item_count": len(payload["segments"])}
        try:
            scan = scan_l0(item.text, structure=structure)
        except Exception:
            # Scanner execution failed. An inconclusive result is NOT a failure.
            return item, rules, True
        action = getattr(getattr(scan, "verdict", None), "action", None)
        if type(action) is str:
            rules = {"allow": "pass", "block": "violation"}.get(action, "missing")
    return item, rules, False


async def evaluate_v2(payload: dict, provider: ModerationProvider | None, *, status: V2Status | None = None) -> dict:
    item, rules, rules_down = await asyncio.to_thread(_prepare, payload)
    if status is not None:
        status.requests += 1
    try:
        coverage, provider_down = await _review(item, rules, provider, status)
    except asyncio.CancelledError:
        if status is not None:
            status.incomplete += 1
        raise
    if status is not None:
        required = [coverage[layer] for layer in ("rules", "business") if payload[layer] == "required"]
        if rules_down and payload["rules"] == "observe":
            required.append("missing")
        if item.text is not None:
            required.append(coverage["text"])
        if item.images:
            required.append(coverage["images"])
        status.finish(required, partial_images=coverage["images_covered"] != len(item.images))
    response = {"protocol": "guard-v2", "policy_version": "local-v2-1",
                "request_id": payload["request_id"], "coverage": coverage}
    if rules_down or provider_down:
        response["unavailable"] = "both" if rules_down and provider_down else "rules" if rules_down else "provider"
    return response


async def _review(item: ModerationInput, rules: str, provider: ModerationProvider | None,
                  status: V2Status | None) -> tuple[dict, bool]:
    coverage = {"rules": rules, "business": "missing", "text": "missing",
                "images": "missing", "images_covered": 0}
    if provider is not None:
        try:
            if status is not None and isinstance(provider, ModerationProvider):
                result = await provider.check(item, on_send=status.sent)
            else:
                result = await provider.check(item)
            if isinstance(result, ModerationResult) and result.unavailable:
                return coverage, True
            text, images, count = result.text_verdict, result.images_verdict, result.images_covered
            if item.text is not None and text in ("pass", "violation"):
                coverage["text"] = text
            if type(count) is int and 0 < count <= len(item.images):
                coverage["images_covered"] = count
                if images == "violation" or (images == "pass" and count == len(item.images)):
                    coverage["images"] = images
        except OSError:
            # Includes connection and timeout failures from injected providers.
            return coverage, True
        except Exception:
            # Unknown errors do not establish a service outage or coverage.
            pass
    return coverage, provider is None
