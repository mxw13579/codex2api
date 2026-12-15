"""Server-only bindings for one operator-authorized OpenAI project."""

import asyncio
import json
import os
import re
import stat

import httpx

from .bindings import V2SendBindings
from .openai_compat import INVALID_REPLY, Send
from .slot_state import SlotState

_ENDPOINT = "https://api.openai.com/v1/moderations"
_FILE_LIMIT = 64 * 1024
_RESPONSE_LIMIT = 1024 * 1024
_TIMEOUT = 30.0  # Hard ceiling; the provider also enforces the draft deadline.


def _load(path: str) -> list[str]:
    if type(path) is not str or not os.path.isabs(path) or '..' in path.split(os.sep):
        raise ValueError
    # Inspect the opened object, not a pathname checked before open. Don't block
    # startup on a FIFO. The mount and its parent directories are operator-owned.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid())
                or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)):
            raise ValueError
        data = source.read(_FILE_LIMIT + 1)
    if len(data) > _FILE_LIMIT:
        raise ValueError
    keys = []
    for line in data.decode('utf-8').split('\n'):
        key = line.strip(' \t\r')
        if not key:
            continue
        if (len(keys) >= 64 or len(key) > 512 or key in keys
                or not re.fullmatch(r'[A-Za-z0-9._~+/-]+={0,2}', key)):
            raise ValueError
        keys.append(key)
    if not keys:
        raise ValueError
    return keys


def _unique_object(pairs: list[tuple]) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def _reject_constant(_: str) -> None:
    raise ValueError


async def _reply(response: httpx.Response) -> tuple[int, dict]:
    if response.status_code != 200:
        return response.status_code, {}  # Never forward vendor error bodies.
    if response.headers.get('content-encoding', 'identity').lower() != 'identity':
        return INVALID_REPLY, {}
    length = response.headers.get('content-length')
    if length is not None and (not length.isdecimal() or int(length) > _RESPONSE_LIMIT):
        return INVALID_REPLY, {}
    data = bytearray()
    async for chunk in response.aiter_bytes():
        if len(data) + len(chunk) > _RESPONSE_LIMIT:
            return INVALID_REPLY, {}
        data.extend(chunk)
    if length is not None and len(data) != int(length):
        return INVALID_REPLY, {}
    body = json.loads(data.decode('utf-8'), object_pairs_hook=_unique_object,
                      parse_constant=_reject_constant)
    if not isinstance(body, dict) or 'error' in body or not isinstance(body.get('results'), list):
        return INVALID_REPLY, {}
    # No vendor strings leave this boundary, even on a partial error. The
    # existing codec assigns flags and verifies coverage against the input.
    results = []
    for row in body['results']:
        if not isinstance(row, dict) or 'error' in row or type(row.get('flagged')) is not bool:
            return INVALID_REPLY, {}
        results.append({'flagged': row['flagged']})
    return 200, {'results': results}


def _sender(transport: httpx.AsyncBaseTransport, keys: tuple[str, ...], slots: SlotState) -> Send:
    async def send(payload: dict) -> tuple[int, dict]:
        slot = None
        outcome = 'failed'
        headers = {'Accept-Encoding': 'identity'}
        try:
            async with asyncio.timeout(_TIMEOUT):
                # AsyncClient logs the vendor-controlled reason phrase at INFO.
                # Use the pooled transport directly: no cookies or redirect handling.
                timeout = httpx.Timeout(_TIMEOUT, connect=min(5.0, _TIMEOUT))
                request = httpx.Request('POST', _ENDPOINT, headers=headers, json=payload,
                                        extensions={'timeout': timeout.as_dict()})
                # Select only after local serialization, without yielding before dispatch.
                index, slot = slots.begin()
                request.headers['Authorization'] = 'Bearer ' + keys[index]
                response = await transport.handle_async_request(request)
                try:
                    reply = await _reply(response)
                finally:
                    # Cleanup errors do not override a known flag or malformed response.
                    try:
                        await response.aclose()
                    except Exception:
                        pass
                if reply[0] == 200:
                    outcome = 'http_ok'
                return reply
        except asyncio.CancelledError:
            outcome = 'cancelled'
            raise
        except (TimeoutError, httpx.TimeoutException):
            return 504, {}
        except (RecursionError, httpx.StreamError):
            return INVALID_REPLY, {}
        except (httpx.NetworkError, httpx.ProxyError, OSError, RuntimeError, OverflowError):
            return 503, {}
        except Exception:
            # Protocol, JSON, schema and unknown local errors are not outages.
            return INVALID_REPLY, {}
        finally:
            if slot is not None:
                slot.in_flight -= 1
                if outcome == 'http_ok':
                    slot.http_ok += 1
                elif outcome == 'cancelled':
                    slot.cancelled += 1
                else:
                    slot.failed += 1

    return send


class OpenAIHTTPPool:
    """Own physical rotation; project admission and cooldown stay upstream."""

    def __init__(self, transport: httpx.AsyncBaseTransport, bindings: V2SendBindings,
                 slots: SlotState | None = None):
        self._transport = transport
        self.bindings = bindings
        self._slots = slots

    def slot_snapshot(self) -> dict:
        if self._slots is None:
            raise OSError
        return self._slots.snapshot()

    def set_slot(self, payload: dict) -> dict:
        if self._slots is None:
            raise OSError
        return self._slots.set_slot(payload)

    @classmethod
    def from_file(cls, path: str, *, transport: httpx.AsyncBaseTransport | None = None) -> 'OpenAIHTTPPool':
        try:
            keys = _load(path)
            if transport is None:
                transport = httpx.AsyncHTTPTransport(verify=True, trust_env=False, retries=0)
            elif not isinstance(transport, httpx.AsyncBaseTransport):
                raise ValueError
            slots = SlotState(len(keys))
            # Preserve logical width. Only revocable handles retain the keys;
            # every admitted call advances the same physical cursor once.
            dispatch = _sender(transport, tuple(keys), slots)
            return cls(transport, V2SendBindings((dispatch,) * len(keys)), slots)
        except (OSError, ValueError, TypeError, OverflowError):
            pass
        # Raise outside the handler: even the exception context must not carry
        # pathnames, key data or decoder diagnostics.
        raise ValueError('invalid moderation configuration')

    async def aclose(self) -> None:
        self.bindings.close()
        self._slots = None
        await self._transport.aclose()
