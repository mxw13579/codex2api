"""Layer -1: In-process dual-mode LRU cache with Unicode de-obfuscation and dynamic-ID normalization."""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import unicodedata
from collections import OrderedDict
from typing import Any, Callable, Mapping, Optional

# Zero-width, bidi override, soft-hyphen, BOM, and non-whitespace ASCII control chars.
_INVISIBLE_CHARS_RE = re.compile(
    r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+"
)

# Linear-time, non-backtracking patterns for dynamic ID normalization.
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_CURRENT_DATE_TAG_RE = re.compile(
    r"<current_date>[^<]{0,64}</current_date>",
    re.IGNORECASE,
)
_SYS_REMINDER_DATE_RE = re.compile(
    r"(?:Today's date is|Current date:?)\s+\d{4}-\d{2}-\d{2}",
    re.IGNORECASE,
)
# Match 16-64 char hex tokens (either 0x-prefixed or containing at least one hex letter a-f/A-F)
# so pure decimal 5+ digit numbers fall through to _NUM_RE -> <NUM>.
_HEX_RE = re.compile(
    r"\b(?:0[xX][0-9a-fA-F]{16,64}|(?=[0-9a-fA-F]{16,64}\b)(?=[0-9]*[a-fA-F])[0-9a-fA-F]{16,64})\b"
)
# 5+ digit integers only; 1-4 digit numbers (ages, years, CVE years) remain untouched.
_NUM_RE = re.compile(r"\b\d{5,}\b")


def deobfuscate_text(text: str) -> str:
    """Strip invisible/zero-width/control characters and fold fullwidth/compat Unicode via NFKC."""
    if not text:
        return ""
    cleaned = _INVISIBLE_CHARS_RE.sub("", text)
    return unicodedata.normalize("NFKC", cleaned)


def build_effective_text(
    text: str,
    system_text: str = "",
    max_system_chars: int = 4096,
    max_total_chars: int = 16384,
) -> str:
    """Combine bounded, de-obfuscated system_text and text with newline, strip, and cap length."""
    sys_clean = deobfuscate_text(system_text or "").strip()
    if max_system_chars > 0 and len(sys_clean) > max_system_chars:
        sys_clean = sys_clean[:max_system_chars].strip()

    user_clean = deobfuscate_text(text or "").strip()

    if sys_clean and user_clean:
        combined = f"{sys_clean}\n{user_clean}"
    elif sys_clean:
        combined = sys_clean
    else:
        combined = user_clean

    combined = combined.strip()
    if max_total_chars > 0 and len(combined) > max_total_chars:
        combined = combined[:max_total_chars].strip()
    return combined


def normalize_dynamic_ids(text: str) -> str:
    """Replace UUIDs, ISO-8601 timestamps, dynamic date tags, 16-64 hex hashes, and 5+ digit numbers."""
    if not text:
        return ""
    out = _CURRENT_DATE_TAG_RE.sub("<CURRENT_DATE>", text)
    out = _SYS_REMINDER_DATE_RE.sub("<DATE_LINE>", out)
    out = _UUID_RE.sub("<UUID>", out)
    out = _ISO_TS_RE.sub("<TS>", out)
    out = _HEX_RE.sub("<HEX>", out)
    out = _NUM_RE.sub("<NUM>", out)
    return out


def build_cache_key(
    effective_text: str,
    structure: Optional[Mapping[str, Any]] = None,
    policy_digest: str = "default",
) -> str:
    """Build dual-mode SHA-256 cache key with policy digest and multi-turn coding deduplication."""
    s = structure or {}
    has_coding_tools = bool(s.get("has_coding_tools", False))
    current_has_image = bool(s.get("current_has_image", False))
    has_assistant_prefill = bool(s.get("has_assistant_prefill", False))
    normalized_text = normalize_dynamic_ids(effective_text)

    if not has_coding_tools:
        has_image = bool(s.get("has_image", False))
        is_stream = bool(s.get("is_stream", False))
        input_item_count = int(s.get("input_item_count", 0) or 0)
        multi_turn = input_item_count > 1
        key_tuple: tuple[Any, ...] = (
            "nc",
            policy_digest,
            normalized_text,
            current_has_image,
            has_image,
            has_assistant_prefill,
            is_stream,
            multi_turn,
        )
    else:
        # Omit has_tool_history and multi_turn on coding lane so Round 1 and Round 2
        # of the same user turn hit cache instead of running L1-B twice.
        key_tuple = (
            "cd",
            policy_digest,
            normalized_text,
            current_has_image,
            has_assistant_prefill,
            has_coding_tools,
        )

    raw = json.dumps(key_tuple, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class TemplateLRUCache:
    """Thread-safe bounded LRU cache with per-entry TTL."""

    def __init__(
        self,
        max_entries: int = 32768,
        ttl_seconds: float = 1800.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_entries = max(1, int(max_entries))
        self._ttl_seconds = max(0.0, float(ttl_seconds))
        self._clock = clock
        self._lock = threading.Lock()
        self._store: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()

    def get(self, key: str) -> Optional[dict[str, Any]]:
        now = self._clock()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            expires_at, value = entry
            if now >= expires_at:
                del self._store[key]
                return None
            self._store.move_to_end(key)
            return dict(value)

    def set(self, key: str, value: Mapping[str, Any]) -> None:
        expires_at = self._clock() + self._ttl_seconds
        payload = dict(value)
        with self._lock:
            if key in self._store:
                self._store.move_to_end(key)
            self._store[key] = (expires_at, payload)
            while len(self._store) > self._max_entries:
                self._store.popitem(last=False)

    def size(self) -> int:
        with self._lock:
            return len(self._store)

    def clear(self) -> int:
        with self._lock:
            count = len(self._store)
            self._store.clear()
            return count
