"""Event-loop-local physical slots. No credentials or transport references."""

from dataclasses import dataclass
import re
import secrets

_MAX_REVISION = 2**31 - 1
_MAX_CALLS = 2**53 - 1


@dataclass(slots=True)
class Slot:
    enabled: bool = True
    in_flight: int = 0
    http_ok: int = 0
    failed: int = 0
    cancelled: int = 0

    @property
    def calls(self) -> int:
        return self.in_flight + self.http_ok + self.failed + self.cancelled

    def snapshot(self, number: int) -> dict:
        return {'slot': number, 'enabled': self.enabled, 'calls': self.calls,
                'in_flight': self.in_flight, 'http_ok': self.http_ok,
                'failed': self.failed, 'cancelled': self.cancelled}


class SlotState:
    def __init__(self, count: int):
        if not 1 <= count <= 64:
            raise ValueError
        self._slots = [Slot() for _ in range(count)]
        self._generation = secrets.token_hex(16)
        self._revision = 0
        self._next = 0

    def snapshot(self) -> dict:
        return {'generation': self._generation, 'revision': self._revision,
                'slots': [slot.snapshot(i) for i, slot in enumerate(self._slots, 1)]}

    def set_slot(self, payload: dict) -> dict:
        if type(payload) is not dict or payload.keys() != {'generation', 'revision', 'slot', 'enabled'}:
            raise ValueError
        generation, revision = payload['generation'], payload['revision']
        number, enabled = payload['slot'], payload['enabled']
        if (type(generation) is not str or not re.fullmatch('[0-9a-f]{32}', generation)
                or type(revision) is not int or not 0 <= revision <= _MAX_REVISION
                or type(number) is not int or not 1 <= number <= 64
                or type(enabled) is not bool):
            raise ValueError
        if generation != self._generation or revision != self._revision:
            raise RuntimeError
        if number > len(self._slots):
            raise ValueError
        slot = self._slots[number - 1]
        if slot.enabled != enabled:
            if self._revision == _MAX_REVISION or (not enabled and sum(s.enabled for s in self._slots) == 1):
                raise RuntimeError
            slot.enabled = enabled
            self._revision += 1
        return self.snapshot()

    def begin(self) -> tuple[int, Slot]:
        for _ in self._slots:
            index = self._next
            self._next = (index + 1) % len(self._slots)
            slot = self._slots[index]
            if slot.enabled:
                if slot.calls >= _MAX_CALLS:
                    raise OverflowError
                slot.in_flight += 1
                return index, slot
        raise OSError
