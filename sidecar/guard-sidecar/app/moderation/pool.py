"""One registry per event loop, keyed by approved provider project, never by key."""

from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from math import ceil, isfinite
from time import monotonic


@dataclass(frozen=True, slots=True)
class ProjectLimits:
    max_in_flight: int
    requests_per_minute: int
    cooldown_s: float = 30.0

    def __post_init__(self) -> None:
        for value in (self.max_in_flight, self.requests_per_minute):
            if type(value) is not int or value <= 0:
                raise ValueError("invalid project capacity")
        if not isfinite(self.cooldown_s) or self.cooldown_s <= 0:
            raise ValueError("invalid project cooldown")


@dataclass(frozen=True, slots=True)
class ProjectStatus:
    in_flight: int
    remaining_rpm: int
    cooldown_remaining_s: float


class _Project:
    def __init__(self, limits: ProjectLimits, clock: Callable[[], float]):
        self.limits = limits
        self.clock = clock
        self.in_flight = 0
        self.starts: deque[float] = deque()
        self.cool_until = 0.0

    def status(self) -> ProjectStatus:
        now = self.clock()
        while self.starts and self.starts[0] <= now - 60:
            self.starts.popleft()
        return ProjectStatus(self.in_flight, self.limits.requests_per_minute - len(self.starts),
                             max(0.0, self.cool_until - now))

    def quota(self) -> dict[str, int | bool]:
        state = self.status()
        return {
            "configured": True,
            "in_flight": state.in_flight,
            "max_concurrent": self.limits.max_in_flight,
            "rpm_limit": self.limits.requests_per_minute,
            "rpm_used": self.limits.requests_per_minute - state.remaining_rpm,
            "cooldown_seconds": ceil(state.cooldown_remaining_s),
        }

    def admit(self) -> str | None:
        # Synchronous check + reservation; never queue behind a slow upstream.
        state = self.status()
        if state.cooldown_remaining_s:
            return "cooldown"
        if not state.remaining_rpm:
            return "quota"
        if self.in_flight >= self.limits.max_in_flight:
            return "overloaded"
        self.starts.append(self.clock())
        self.in_flight += 1
        return None

    def cool(self, retry_after_s: float | None = None) -> None:
        delay = self.limits.cooldown_s
        if type(retry_after_s) in (int, float) and isfinite(retry_after_s):
            delay = max(delay, retry_after_s)
        self.cool_until = max(self.cool_until, self.clock() + delay)


class ProjectPool:
    """Construct once; all adapters for a project must use the same registry."""

    def __init__(self, projects: Mapping[str, ProjectLimits], *, clock: Callable[[], float] = monotonic):
        self._projects = {name: _Project(limits, clock) for name, limits in projects.items()}

    def _resolve(self, project: str) -> _Project:
        if not project or project not in self._projects:
            raise ValueError("unknown moderation project")
        return self._projects[project]

    def status(self, project: str) -> ProjectStatus:
        return self._resolve(project).status()
