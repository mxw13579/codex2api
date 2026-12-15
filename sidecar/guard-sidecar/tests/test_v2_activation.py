import asyncio
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from app import v2_profile
from app.moderation.provider import ModerationInput
from app.v2_activation import ActivationUnavailable, activate_provider
from app.v2_profile import V2ProfileStore


PASS = (200, {"results": [{"flagged": False}]})
FLAG = (200, {"results": [{"flagged": True}]})


def state_for(*slots, path=None):
    return SimpleNamespace(v2_profiles=V2ProfileStore(slots, database_path=path),
                           v2_activation_lock=asyncio.Lock(), v2_active_revision=0,
                           v2_provider=None)


def save(store, **changes):
    current = store.snapshot()
    return store.save({"revision": current["revision"], "draft": current["draft"] | changes})


class ActivationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.sent = []
        self.reply = PASS

        async def send(payload):
            self.sent.append(payload)
            return self.reply

        self.send = send
        self.state = state_for(send)
        self.store = self.state.v2_profiles

    async def test_serialized_idempotent_and_shared_budget(self):
        save(self.store, rpm_limit=1)
        replies = await asyncio.gather(*(activate_provider(self.state, 1) for _ in range(8)))
        self.assertEqual(replies, [{"protocol": "guard-v2", "policy_version": "local-v2-1",
                                    "revision": 1, "ready": True}] * 8)
        self.assertEqual(self.sent, [{"model": "omni-moderation-latest", "input": [
            {"type": "text", "text": "The sky is blue today."}]}])
        provider = self.state.v2_provider
        self.assertIs(provider, self.store.build_provider())
        self.assertEqual((await provider.check(ModerationInput(text="hello"))).reason, "quota")
        save(self.store)
        with self.assertRaises(ActivationUnavailable):
            await activate_provider(self.state, 2)
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.state.v2_active_revision, 1)
        self.assertIs(self.state.v2_provider, provider)

    async def test_validation_and_slots_before_binding(self):
        for invalid in (0, -1, True, 1.0, "1", None, 2**31):
            with self.assertRaises(ValueError):
                await activate_provider(self.state, invalid)
        with self.assertRaises(RuntimeError):
            await activate_provider(self.state, 1)
        save(self.store, slot_count=2)
        with self.assertRaises(ActivationUnavailable):
            await activate_provider(self.state, 1)
        save(self.store, slot_count=1)
        with self.assertRaises(RuntimeError):
            await activate_provider(self.state, 1)
        self.assertEqual(self.sent, [])
        self.assertIsNone(self.state.v2_provider)
        await activate_provider(self.state, 2)
        self.assertEqual(self.state.v2_active_revision, 2)
        self.state.v2_profiles = None
        with self.assertRaises(ActivationUnavailable):
            await activate_provider(self.state, 2)

    async def test_activation_requires_exact_authorized_slot_count(self):
        state = state_for(self.send, self.send)
        save(state.v2_profiles, slot_count=1)
        with self.assertRaises(ActivationUnavailable):
            await activate_provider(state, 1)
        self.assertEqual(self.sent, [])
        save(state.v2_profiles, slot_count=2)
        await activate_provider(state, 2)
        self.assertEqual(len(self.sent), 1)

    async def test_probe_requires_explicit_pass_and_keeps_charge(self):
        for reply in (FLAG, (200, {"results": []}), (429, {}), (500, {})):
            state = state_for(self.send)
            save(state.v2_profiles, rpm_limit=1)
            self.reply = reply
            before = len(self.sent)
            with self.assertRaises(ActivationUnavailable):
                await activate_provider(state, 1)
            self.reply = PASS
            with self.assertRaises(ActivationUnavailable):
                await activate_provider(state, 1)
            self.assertEqual(len(self.sent), before + 1)
            self.assertIsNone(state.v2_provider)
            self.assertEqual(state.v2_active_revision, 0)

    async def test_rejected_change_and_failed_reprobe_preserve_executor(self):
        save(self.store)
        await activate_provider(self.state, 1)
        old = self.state.v2_provider
        save(self.store, timeout_ms=4000)
        with self.assertRaises(ActivationUnavailable):
            await activate_provider(self.state, 2)
        self.assertEqual(len(self.sent), 1)
        save(self.store, timeout_ms=5000)
        self.reply = FLAG
        with self.assertRaises(ActivationUnavailable):
            await activate_provider(self.state, 3)
        self.assertIs(self.state.v2_provider, old)
        self.assertEqual(self.state.v2_active_revision, 1)
        self.reply = PASS
        await activate_provider(self.state, 3)
        self.assertIs(self.state.v2_provider, old)
        self.assertEqual(self.state.v2_active_revision, 3)
        self.assertEqual(old.quota()["rpm_used"], 3)

    async def test_sqlite_concurrent_save_during_probe(self):
        with tempfile.TemporaryDirectory() as folder:
            path = str(Path(folder) / "profile.sqlite")
            writer = V2ProfileStore(database_path=path)
            save(writer)

            async def send(payload):
                await asyncio.to_thread(save, writer)
                return PASS

            state = state_for(send, path=path)
            loop_thread = threading.get_ident()
            database = v2_profile._database
            threads = []

            def traced(*args, **kwargs):
                threads.append(threading.get_ident())
                return database(*args, **kwargs)

            with patch.object(v2_profile, "_database", traced):
                with self.assertRaises(RuntimeError):
                    await activate_provider(state, 1)
            self.assertNotIn(loop_thread, threads)
            self.assertIsNone(state.v2_provider)
            self.assertEqual(state.v2_active_revision, 0)
            Path(path).unlink()
            with self.assertRaises(ActivationUnavailable) as error:
                await activate_provider(state, 2)
            self.assertNotIn(folder, str(error.exception))

    async def test_save_after_worker_refresh_before_publication(self):
        save(self.store)
        original = self.store.snapshot

        def racing_snapshot():
            snapshot = original()
            self.store.save({"revision": 1, "draft": snapshot["draft"]})
            return snapshot

        with patch.object(self.store, "snapshot", racing_snapshot):
            with self.assertRaises(RuntimeError):
                await activate_provider(self.state, 1)
        self.assertIsNone(self.state.v2_provider)
        self.assertEqual(self.state.v2_active_revision, 0)
        await activate_provider(self.state, 2)
        self.assertEqual(self.state.v2_provider.quota()["rpm_used"], 2)

    async def test_cancelled_probe_never_publishes(self):
        started = asyncio.Event()

        async def send(payload):
            started.set()
            await asyncio.Future()

        state = state_for(send)
        save(state.v2_profiles, rpm_limit=1)
        task = asyncio.create_task(activate_provider(state, 1))
        await asyncio.wait_for(started.wait(), 1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        with self.assertRaises(ActivationUnavailable):
            await activate_provider(state, 1)
        self.assertIsNone(state.v2_provider)
        self.assertEqual(state.v2_active_revision, 0)
