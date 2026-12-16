import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest.mock import patch

from app.moderation.provider import ModerationInput
from app.v2_profile import ProfileStorageError, V2ProfileStore


async def limited(payload):
    return 429, {}


class PersistenceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / 'fixture #?.sqlite'
        self.draft = V2ProfileStore().snapshot()['draft']

    def open_store(self, *senders):
        return V2ProfileStore(senders, database_path=str(self.path))

    def update(self, revision=0, **changes):
        return dict(revision=revision, draft=self.draft | changes)

    def unavailable(self, fn, *args):
        with self.assertRaises(ProfileStorageError) as exc:
            fn(*args)
        self.assertEqual(str(exc.exception), 'profile storage unavailable')
        self.assertIsNone(exc.exception.__context__)

    def test_optional_and_restart(self):
        memory = V2ProfileStore(database_path='')
        self.assertEqual(memory.snapshot(), V2ProfileStore().snapshot())
        store = self.open_store(limited)
        self.assertEqual(store.snapshot(), memory.snapshot() | dict(storage='sqlite', available_slots=1))
        payload = self.update(slot_count=2, rpm_limit=7)
        saved = store.save(payload)
        payload['draft'].clear()
        saved['draft'].clear()
        restarted = self.open_store()
        expected = self.update(1, slot_count=2, rpm_limit=7) | dict(
            available_slots=0, configured=True, storage='sqlite')
        self.assertEqual(restarted.snapshot(), expected)
        with self.assertRaises(ValueError):
            restarted.build_provider()
        self.assertIsNone(store._binding)
        self.assertIsNone(self.open_store(limited, limited)._binding)
        for invalid in (expected, self.update(1, extra='fixture'), self.update(1) | {'storage': 'sqlite'}):
            with self.assertRaises(ValueError):
                restarted.save(invalid)
        self.assertEqual(restarted.snapshot(), expected)

    def test_concurrent_create_and_cas(self):
        barrier = Barrier(8)

        def attempt(index):
            barrier.wait(timeout=5)
            store = self.open_store()
            try:
                return store.save(self.update(rpm_limit=index + 1))
            except RuntimeError:
                return None

        with ThreadPoolExecutor(8) as pool:
            winners = list(filter(None, pool.map(attempt, range(8))))
        reader = self.open_store()
        self.assertEqual(winners, [reader.snapshot()])
        saved = self.open_store().save(self.update(1))
        with self.assertRaises(RuntimeError):
            reader.save(self.update(1))
        self.assertEqual(reader.snapshot(), saved)

    async def test_external_edits_do_not_replace_bound_pool(self):
        store = self.open_store(limited)
        writer = self.open_store()
        writer.save(self.update())
        provider = store.build_provider()
        item = ModerationInput(text='fixture')
        self.assertEqual((await provider.check(item)).reason, 'rate_limited')
        writer.save(self.update(1, rpm_limit=3))
        with self.assertRaises(ValueError):
            store.build_provider()
        writer.save(self.update(2))
        self.assertIs(provider, store.build_provider())
        self.assertEqual((await provider.check(item)).reason, 'cooldown')

    def test_bad_config_or_lost_database_never_reinitialized(self):
        for path in ('relative', str(self.path.parent), str(self.path / 'missing')):
            self.unavailable(lambda: V2ProfileStore(database_path=path))
        store = self.open_store(limited)
        store.save(self.update())
        self.path.unlink()
        self.unavailable(store.snapshot)
        self.unavailable(store.save, self.update(1))
        self.assertFalse(self.path.exists())
        for content in (b'', b'fixture-corruption'):
            self.path.write_bytes(content)
            self.unavailable(self.open_store)
            self.unavailable(store.build_provider)
            self.unavailable(store.save, self.update(1))
            self.assertEqual(self.path.read_bytes(), content)

    def test_corrupt_rows_not_overwritten(self):
        for sql in ("DELETE FROM v2_profile", "UPDATE v2_profile SET revision=-1",
                    "UPDATE v2_profile SET draft='{}'", "UPDATE v2_profile SET draft='fixture'",
                    "UPDATE v2_profile SET draft=replace(draft, '5000', '0')",
                    "UPDATE v2_profile SET draft=replace(draft, '{', '{\"slot_count\":1,')"):
            with self.subTest(sql=sql):
                store = self.open_store()
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute(sql)
                self.unavailable(store.snapshot)
                self.unavailable(store.save, self.update())
                self.unavailable(self.open_store)
                self.path.unlink()

    def test_failed_commit_rolls_back(self):
        store = self.open_store(limited)
        saved = store.save(self.update())
        connect = sqlite3.connect

        def failing_connect(*args, **kwargs):
            db = connect(*args, **kwargs)
            db.set_authorizer(lambda action, arg, *_: sqlite3.SQLITE_DENY
                              if action == sqlite3.SQLITE_TRANSACTION and arg == 'COMMIT'
                              else sqlite3.SQLITE_OK)
            return db

        with patch('app.v2_profile.sqlite3.connect', failing_connect):
            self.unavailable(store.save, self.update(1, rpm_limit=3))
        self.assertIsNone(store._binding)
        self.assertEqual(store.snapshot(), saved)
        self.assertEqual(self.open_store(limited).snapshot(), saved)
        self.assertEqual(store.save(self.update(1))['revision'], 2)
