import asyncio
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from app.moderation.provider import ModerationInput
from app.v2_profile import V2ProfileStore


DRAFT = dict(provider="openai_compatible", model="omni-moderation-latest",
             slot_count=1, max_concurrent=4, rpm_limit=60, timeout_ms=5000)
ITEM = ModerationInput(text="fixture")


def update(revision=0, **changes):
    return {"revision": revision, "draft": DRAFT | changes}


async def ok(payload):
    return 200, {"results": [{"flagged": False}]}


class ProfileTests(unittest.TestCase):
    def test_detached_draft_is_not_activation(self):
        store = V2ProfileStore()
        self.assertEqual(store.snapshot(), dict(revision=0, configured=False,
                                                available_slots=0, draft=DRAFT))
        payload = update(slot_count=64, max_concurrent=256, rpm_limit=100000, timeout_ms=30000)
        saved = store.save(payload)
        self.assertEqual(saved, dict(revision=1, configured=True, available_slots=0,
                                     draft=payload["draft"]))
        payload["draft"].clear()
        saved["draft"].clear()
        store.snapshot()["draft"].clear()
        self.assertEqual(store.snapshot()["draft"]["slot_count"], 64)
        with self.assertRaises(ValueError):
            store.build_provider()
        with self.assertRaises(RuntimeError):
            store.save(update())
        self.assertEqual(store.save(update(1))["revision"], 2)

    def test_strict_validation(self):
        store = V2ProfileStore()
        invalid = [None, [], {}, {"revision": 0}, {"draft": DRAFT}, update() | {"draft": []},
                   update() | {"available_slots": 1}, update(api_key="fixture"),
                   update(url="fixture"), update(provider="other"), update(model="other")]
        invalid.extend(update(r) for r in (False, 0.0, -1, 2147483648, "0", None))
        for field in DRAFT:
            missing = update()
            del missing["draft"][field]
            invalid.append(missing)
            for value in (True, None, "1", float(DRAFT.get(field)) if field not in ("model", "provider") else []):
                invalid.append(update(**{field: value}))
        for field, low, high in (("slot_count", 0, 65), ("max_concurrent", 0, 257),
                                 ("rpm_limit", 0, 100001), ("timeout_ms", 99, 30001)):
            invalid.extend([update(**{field: low}), update(**{field: high})])
        for payload in invalid:
            with self.subTest(payload=payload), self.assertRaisesRegex(ValueError, '^invalid profile$'):
                store.save(payload)
        self.assertEqual(store.snapshot()["revision"], 0)
        with self.assertRaises(RuntimeError):
            store.save(update(2147483647))

    def test_only_async_handles(self):
        for handles in (None, "", ["fixture"], [lambda payload: None], [ok] * 65):
            with self.assertRaises(ValueError):
                V2ProfileStore(handles)
        store = V2ProfileStore([ok] * 64)
        self.assertEqual(store.snapshot()["available_slots"], 64)
        with self.assertRaises(ValueError):
            store.build_provider()

    def test_atomic_save_and_single_binding(self):
        store = V2ProfileStore([ok])

        def attempt(i):
            try:
                return store.save(update(rpm_limit=i))
            except RuntimeError:
                return None

        with ThreadPoolExecutor(8) as pool:
            winners = list(filter(None, pool.map(attempt, range(1, 33))))
            providers = list(pool.map(lambda _: store.build_provider(), range(32)))
        self.assertEqual(winners, [store.snapshot()])
        self.assertEqual(len(set(providers)), 1)

    def test_no_model_dependencies(self):
        subprocess.run([sys.executable, '-B', '-S', '-c', '''
import sys
from app.v2_profile import V2ProfileStore
async def send(payload):
    raise AssertionError
store = V2ProfileStore([send])
store.save(dict(revision=0, draft=store.snapshot()['draft']))
store.build_provider()
assert not any(name.startswith(('torch', 'transformers', 'app.qwen', 'qwen', 'onnxruntime'))
               for name in sys.modules)
'''], cwd=Path(__file__).resolve().parents[1], check=True, timeout=5)


class BindingTests(unittest.IsolatedAsyncioTestCase):
    async def test_project_rpm_survives_edits_and_restore(self):
        calls = []

        def slot(index):
            async def send(payload):
                calls.append((index, payload))
                return await ok(payload)
            return send

        store = V2ProfileStore([slot(i) for i in range(3)])
        store.save(update(slot_count=2, rpm_limit=2))
        provider = store.build_provider()
        self.assertEqual(calls, [])
        self.assertEqual((await provider.check(ITEM)).verdict, "pass")
        store.save(update(1, slot_count=2, rpm_limit=2))
        self.assertIs(store.build_provider(), provider)
        self.assertEqual((await provider.check(ITEM)).verdict, "pass")
        store.save(update(2, slot_count=3))
        with self.assertRaises(ValueError):
            store.build_provider()
        store.save(update(3, slot_count=2, rpm_limit=2))
        self.assertEqual((await store.build_provider().check(ITEM)).reason, "quota")
        expected = {"model": DRAFT["model"], "input": [{"type": "text", "text": "fixture"}]}
        self.assertEqual(calls, [(0, expected), (1, expected)])

    async def test_error_and_rate_limit_cool_all_slots(self):
        async def broken(payload):
            raise RuntimeError("fixture detail")

        async def limited(payload):
            return 429, {}

        for sender, reason in ((broken, "provider_error"), (limited, "rate_limited")):
            store = V2ProfileStore([sender, ok])
            store.save(update(slot_count=2))
            provider = store.build_provider()
            result = await provider.check(ITEM)
            self.assertEqual((result.verdict, result.reason), ("incomplete", reason))
            self.assertNotIn("fixture", repr(result))
            store.save(update(1, slot_count=2))
            self.assertEqual((await store.build_provider().check(ITEM)).reason, "cooldown")
            self.assertEqual(provider.quota()["rpm_used"], 1)

    async def test_shared_concurrency_and_timeout(self):
        started = asyncio.Event()

        async def slow(payload):
            started.set()
            await asyncio.Event().wait()

        store = V2ProfileStore([slow, ok])
        store.save(update(slot_count=2, max_concurrent=1, timeout_ms=100))
        provider = store.build_provider()
        task = asyncio.create_task(provider.check(ITEM))
        await asyncio.wait_for(started.wait(), 1)
        self.assertEqual((await store.build_provider().check(ITEM)).reason, "overloaded")
        self.assertEqual((await asyncio.wait_for(task, 1)).reason, "timeout")
        self.assertEqual(provider.quota()["in_flight"], 0)
