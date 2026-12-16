"""Optional durable drafts. Saving never activates or reconfigures moderation."""

import json
import os
import sqlite3
from collections.abc import Sequence
from contextlib import closing, contextmanager
from inspect import iscoroutinefunction
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import Lock

from .moderation.openai_compat import OpenAIModerationTransport, Send
from .moderation.pool import ProjectLimits, ProjectPool
from .moderation.provider import ModerationProvider
from .moderation.slots import SlotTransport

_DEFAULT = {
    "provider": "openai_compatible",
    "model": "omni-moderation-latest",
    "slot_count": 1,
    "max_concurrent": 4,
    "rpm_limit": 60,
    "timeout_ms": 5000,
}
_LIMITS = {
    "slot_count": (1, 64),
    "max_concurrent": (1, 256),
    "rpm_limit": (1, 100000),
    "timeout_ms": (100, 30000),
}
_MAX_REVISION = 2147483647
_INVALID = "invalid profile"


def _fields(value: object, expected: set[str]) -> dict:
    if type(value) is not dict:
        raise ValueError(_INVALID)
    fields = value.copy()
    if any(type(key) is not str for key in fields) or fields.keys() != expected:
        raise ValueError(_INVALID)
    return fields


def _validate(payload: dict) -> tuple[int, dict]:
    # Duplicate JSON names must be rejected by the decoder before dict creation.
    fields = _fields(payload, {"revision", "draft"})
    revision = fields["revision"]
    if type(revision) is not int or not 0 <= revision <= _MAX_REVISION:
        raise ValueError(_INVALID)
    draft = _fields(fields["draft"], set(_DEFAULT))
    for name in ("provider", "model"):
        if type(draft[name]) is not str or draft[name] != _DEFAULT[name]:
            raise ValueError(_INVALID)
    for name, (low, high) in _LIMITS.items():
        if type(draft[name]) is not int or not low <= draft[name] <= high:
            raise ValueError(_INVALID)
    return revision, draft


class ProfileStorageError(Exception):
    """The configured draft store is unavailable or invalid."""


_SCHEMA = ("CREATE TABLE v2_profile (id INTEGER PRIMARY KEY CHECK(id=1), "
           "revision INTEGER NOT NULL, draft TEXT NOT NULL)")


def _encode(draft: dict) -> str:
    return json.dumps(draft, sort_keys=True, separators=(",", ":"))


def _initialize(path: Path) -> None:
    # Publish a complete private database without replacing a concurrent creator.
    # An existing empty/truncated file is not a new profile.
    if os.path.lexists(path):
        return
    with NamedTemporaryFile(dir=path.parent) as tmp:
        with closing(sqlite3.connect(tmp.name)) as db, db:
            db.execute(_SCHEMA)
            db.execute("INSERT INTO v2_profile VALUES (1, 0, ?)", (_encode(_DEFAULT),))
        try:
            os.link(tmp.name, path)
        except FileExistsError:
            pass


def _read_profile(db: sqlite3.Connection) -> tuple[int, dict]:
    if db.execute("SELECT sql FROM sqlite_schema").fetchmany(2) != [(_SCHEMA,)]:
        raise ValueError(_INVALID)
    if db.execute("PRAGMA quick_check(1)").fetchone() != ("ok",):
        raise ValueError(_INVALID)
    (row,) = db.execute("SELECT id, revision, draft FROM v2_profile").fetchmany(2)
    key, revision, text = row
    _, draft = _validate({"revision": revision, "draft": json.loads(text)})
    # Require our canonical representation, including absence of duplicate names.
    if key != 1 or text != _encode(draft) or (revision == 0 and draft != _DEFAULT):
        raise ValueError(_INVALID)
    return revision, draft


def _database(database_path: str, *, initialize: bool = False,
              update: tuple[int, dict] | None = None) -> tuple[int, dict]:
    try:
        path = Path(database_path)
        if not path.is_absolute():
            raise ValueError(_INVALID)
        if initialize:
            _initialize(path)
        if not path.is_file() or path.is_symlink():
            raise ValueError(_INVALID)
        # Never recreate a missing database during an ordinary read or save.
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as db, db:
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 4096)
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("BEGIN IMMEDIATE" if update is not None or initialize else "BEGIN")
            revision, draft = _read_profile(db)
            if update is None:
                return revision, draft
            expected, new_draft = update
            if revision != expected or revision == _MAX_REVISION:
                raise RuntimeError("profile revision conflict")
            db.execute("UPDATE v2_profile SET revision=?, draft=? WHERE id=1",
                       (revision + 1, _encode(new_draft)))
            return revision + 1, new_draft
    except (sqlite3.Error, OSError, ValueError, TypeError, RecursionError):
        pass
    # Raise outside the handler so even exception context contains no local details.
    raise ProfileStorageError("profile storage unavailable")


class V2ProfileStore:
    """One store per offline project; all injected senders belong to that project."""

    def __init__(self, senders: Sequence[Send] = (), *, database_path: str | None = None):
        if not isinstance(senders, Sequence) or isinstance(senders, (str, bytes, bytearray)):
            raise ValueError("invalid senders")
        handles = tuple(senders)
        if len(handles) > 64 or not all(
            callable(send) and (iscoroutinefunction(send) or iscoroutinefunction(send.__call__))
            for send in handles
        ):
            raise ValueError("invalid senders")
        self._senders = handles
        self._lock = Lock()
        self._database_path = database_path
        if database_path is None or (type(database_path) is str and not database_path):
            self._revision = 0
            self._draft = _DEFAULT.copy()
        else:
            self._revision, self._draft = _database(database_path, initialize=True)
        self._binding: tuple[dict, ModerationProvider] | None = None

    def _refresh_locked(self) -> None:
        if self._database_path:
            self._revision, self._draft = _database(self._database_path)

    def _snapshot_locked(self) -> dict:
        return {
            **({"storage": "sqlite"} if self._database_path else {}),
            "revision": self._revision,
            "configured": self._revision != 0,
            "available_slots": len(self._senders),
            "draft": self._draft.copy(),
        }

    def snapshot(self) -> dict:
        with self._lock:
            self._refresh_locked()
            return self._snapshot_locked()

    def save(self, payload: dict) -> dict:
        revision, draft = _validate(payload)
        with self._lock:
            if self._database_path:
                self._revision, self._draft = _database(self._database_path, update=(revision, draft))
                return self._snapshot_locked()
            if revision != self._revision or revision == _MAX_REVISION:
                raise RuntimeError("profile revision conflict")
            self._draft = draft
            self._revision += 1
            return self._snapshot_locked()

    @contextmanager
    def publication_guard(self, revision: int, provider: ModerationProvider):
        """Close the gap after worker refresh. Never wait for SQLite on the loop."""
        if not self._lock.acquire(blocking=False):
            raise ProfileStorageError("profile busy")
        try:
            if self._revision != revision or self._binding != (self._draft, provider):
                raise RuntimeError("profile revision conflict")
            yield  # Synchronous publication only; no awaits under the store lock.
        finally:
            self._lock.release()

    def build_provider(self, *, expected_revision: int | None = None) -> ModerationProvider:
        """Bind under the draft lock; even failed probes must retain their charges."""
        with self._lock:
            self._refresh_locked()
            if expected_revision is not None and self._revision != expected_revision:
                raise RuntimeError("profile revision conflict")
            draft = self._draft
            count = draft["slot_count"]
            # Explicit activation requires the entire authorized set. Preserve
            # the original offline builder's ability to bind a prefix.
            if expected_revision is not None and count != len(self._senders):
                raise ValueError("profile unavailable")
            if not self._revision or count > len(self._senders):
                raise ValueError("profile unavailable")
            if self._binding is not None:
                bound, provider = self._binding
                if draft != bound:
                    raise ValueError("profile already bound")
                return provider

            limits = ProjectLimits(max_in_flight=draft["max_concurrent"],
                                   requests_per_minute=draft["rpm_limit"])
            slots = SlotTransport([
                OpenAIModerationTransport(send, model=draft["model"])
                for send in self._senders[:count]
            ])
            provider = ModerationProvider(
                ProjectPool({"offline": limits}), "offline", slots,
                timeout_s=draft["timeout_ms"] / 1000,
            )
            self._binding = (draft, provider)
            return provider
