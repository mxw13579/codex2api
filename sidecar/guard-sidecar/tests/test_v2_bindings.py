import asyncio
import unittest

from app.moderation.bindings import V2SendBindings
from app.moderation.provider import ModerationInput
from app.v2_profile import V2ProfileStore


ITEM = ModerationInput(text="synthetic text")


async def ok(payload):
    return 200, {"results": [{"flagged": False}]}


def configured(bindings, **limits):
    store = V2ProfileStore(bindings.senders())
    draft = store.snapshot()["draft"]
    draft.update(slot_count=len(bindings.senders()), **limits)
    store.save({"revision": 0, "draft": draft})
    return store, store.build_provider()


class MockSend:
    def __init__(self, project):
        self.project = project
        self.calls = 0

    async def __call__(self, payload):
        self.calls += 1
        return await ok(payload)


class BindingsTests(unittest.IsolatedAsyncioTestCase):
    def test_empty_and_validation(self):
        empty = V2SendBindings()
        self.assertEqual(empty.senders(), ())
        store = V2ProfileStore(empty.senders())
        self.assertEqual(store.snapshot(), V2ProfileStore().snapshot())
        with self.assertRaises(ValueError):
            empty.rotate([ok])
        with self.assertRaises(ValueError):
            store.build_provider()
        for bad in (None, "", b"", {}, ["synthetic-private"], [lambda p: None], [ok] * 65):
            with self.assertRaisesRegex(ValueError, "^invalid send bindings$"):
                V2SendBindings(bad)
        self.assertEqual(len(V2SendBindings([ok] * 64).senders()), 64)

    async def test_project_and_width_pinned_and_failed_updates_atomic(self):
        first, second = MockSend("fixture-a"), MockSend("fixture-a")
        other = MockSend("fixture-b")
        with self.assertRaises(ValueError):
            V2SendBindings([first, other])
        handles = [first, second]
        bindings = V2SendBindings(handles=handles)
        handles.clear()
        slots = bindings.senders()
        self.assertIsInstance(slots, tuple)
        for bad in ([], [first], [first] * 3, [second, "synthetic-private"],
                    [other, other], [first, other], [ok, ok]):
            with self.assertRaisesRegex(ValueError, "^invalid send bindings$"):
                bindings.rotate(bad)
        for slot in slots:
            self.assertEqual(await slot({}), await ok({}))
        self.assertEqual((first.calls, second.calls, other.calls), (1, 1, 0))
        replacement = [second, first]
        bindings.rotate(replacement)
        replacement.clear()
        self.assertIs(bindings.senders(), slots)
        await slots[0]({})
        self.assertEqual(second.calls, 2)

    async def test_inflight_rotation_preserves_round_robin_concurrency_and_rpm(self):
        started, finish = asyncio.Event(), asyncio.Event()
        calls = []

        async def old(payload):
            calls.append("old")
            started.set()
            await finish.wait()
            return await ok(payload)

        async def new(payload):
            calls.append("new")
            return 200, {"results": [{"flagged": True}]}

        bindings = V2SendBindings([old, old])
        store, provider = configured(bindings, max_concurrent=1, rpm_limit=2)
        pending = asyncio.create_task(provider.check(ITEM))
        await asyncio.wait_for(started.wait(), 1)
        bindings.rotate([ok, new])
        self.assertIs(store.build_provider(), provider)
        self.assertEqual((await provider.check(ITEM)).reason, "overloaded")
        finish.set()
        self.assertEqual((await pending).verdict, "pass")
        self.assertEqual((await provider.check(ITEM)).verdict, "violation")
        bindings.revoke()
        bindings.rotate([old, old])
        self.assertEqual((await provider.check(ITEM)).reason, "quota")
        self.assertEqual(calls, ["old", "new"])
        self.assertEqual(provider.quota(), dict(configured=True, in_flight=0, max_concurrent=1,
                                                 rpm_limit=2, rpm_used=2, cooldown_seconds=0))

    async def test_revoked_slots_disable_new_calls_not_inflight(self):
        started, finish = asyncio.Event(), asyncio.Event()
        calls = []

        async def slow(payload):
            calls.append(payload)
            started.set()
            await finish.wait()
            return await ok(payload)

        bindings = V2SendBindings([slow, slow])
        store, provider = configured(bindings)
        before = store.snapshot()
        pending = asyncio.create_task(provider.check(ITEM))
        await asyncio.wait_for(started.wait(), 1)
        bindings.revoke()
        finish.set()
        self.assertEqual((await pending).verdict, "pass")
        self.assertEqual((await provider.check(ITEM)).verdict, "incomplete")
        self.assertEqual(store.snapshot(), before)
        self.assertEqual(calls, [{"model": before["draft"]["model"],
                                  "input": [{"type": "text", "text": ITEM.text}]}])
        bindings.close()
        bindings.close()
        with self.assertRaises(RuntimeError):
            bindings.rotate([ok, ok])
        for send in bindings.senders():
            self.assertEqual(await send({}), (503, {}))
        self.assertEqual(len(calls), 1)

    async def test_rotation_does_not_clear_cooldown_or_expose_diagnostics(self):
        async def synthetic_throttle(payload):
            return 429, {"error": "synthetic-private"}

        async def broken(payload):
            raise RuntimeError("synthetic-private")

        for handle, reason in ((synthetic_throttle, "rate_limited"), (broken, "provider_error")):
            bindings = V2SendBindings([handle, ok])
            store, provider = configured(bindings)
            with self.assertNoLogs():
                result = await provider.check(ITEM)
            self.assertEqual((result.verdict, result.reason), ("incomplete", reason))
            bindings.rotate([ok, ok])
            self.assertEqual((await store.build_provider().check(ITEM)).reason, "cooldown")
            self.assertEqual(provider.quota()["rpm_used"], 1)
            public = repr((bindings, bindings.senders(), result, store.snapshot(), provider.quota()))
            for marker in ("synthetic-private", ITEM.text, handle.__name__):
                self.assertNotIn(marker, public)

    async def test_cancel_propagates_without_retry(self):
        started = asyncio.Event()

        async def slow(payload):
            started.set()
            await asyncio.Event().wait()

        bindings = V2SendBindings([slow])
        _, provider = configured(bindings)
        task = asyncio.create_task(provider.check(ITEM))
        await asyncio.wait_for(started.wait(), 1)
        bindings.rotate([ok])
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(provider.quota()["in_flight"], 0)
        self.assertEqual(provider.quota()["rpm_used"], 1)
