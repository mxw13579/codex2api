import asyncio
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import httpx

from app.moderation.openai_http import OpenAIHTTPPool


def change(snapshot, number, enabled):
    return {'generation': snapshot['generation'], 'revision': snapshot['revision'],
            'slot': number, 'enabled': enabled}


class SlotTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory) / 'synthetic'
        self.path.write_bytes(b'fixture1\nfixture2\nfixture3')
        self.path.chmod(0o600)
        self.sent = []

    def pool(self, handler=None):
        async def record(request):
            self.sent.append(int(request.headers['authorization'].removeprefix('Bearer fixture')))
            if handler:
                return await handler()
            return httpx.Response(200, json={'results': [{'flagged': True}]})

        pool = OpenAIHTTPPool.from_file(str(self.path), transport=httpx.MockTransport(record))
        self.addAsyncCleanup(pool.aclose)
        return pool

    async def test_contract_and_restart(self):
        pool = self.pool()
        initial = pool.slot_snapshot()
        self.assertRegex(initial['generation'], r'^[0-9a-f]{32}$')
        self.assertEqual(initial, {'generation': initial['generation'], 'revision': 0,
            'slots': [dict(slot=i, enabled=True, calls=0, in_flight=0, http_ok=0,
                           failed=0, cancelled=0) for i in range(1, 4)]})
        command = change(initial, 1, False)
        for bad in [None, {}, dict(command, extra=0), dict(command, slot=4),
                    dict(command, slot=True), dict(command, enabled=0),
                    dict(command, generation='A' * 32), dict(command, revision=False),
                    dict(command, revision=2**31)]:
            with self.assertRaises(ValueError):
                pool.set_slot(bad)
        self.assertEqual(pool.slot_snapshot(), initial)
        first = pool.set_slot(command)
        self.assertEqual(first['revision'], 1)
        self.assertEqual(pool.set_slot(change(first, 1, False)), first)
        with self.assertRaises(RuntimeError):
            pool.set_slot(command)
        second = pool.set_slot(change(first, 2, False))
        with self.assertRaises(RuntimeError):
            pool.set_slot(change(second, 3, False))
        with patch('app.moderation.slot_state._MAX_REVISION', 2), self.assertRaises(RuntimeError):
            pool.set_slot(change(second, 1, True))
        self.assertEqual(pool.slot_snapshot(), second)
        second['slots'][0]['enabled'] = True
        self.assertFalse(pool.slot_snapshot()['slots'][0]['enabled'])
        await pool.aclose()
        restarted = self.pool()
        with self.assertRaises(RuntimeError):
            restarted.set_slot(command)
        self.assertEqual(restarted.slot_snapshot()['slots'], initial['slots'])
        self.assertEqual(self.sent, [])

    async def test_rotation_revoke_and_local_rejection(self):
        pool = self.pool()
        senders = pool.bindings.senders()
        disabled = pool.set_slot(change(pool.slot_snapshot(), 2, False))
        await senders[0]({'bad': object()})
        self.assertEqual(pool.slot_snapshot(), disabled)
        for send in senders * 2:
            await send({})
        self.assertEqual(self.sent, [1, 3] * 3)
        pool.set_slot(change(disabled, 2, True))
        for _ in range(3):
            await senders[0]({})
        self.assertEqual(self.sent[-3:], [1, 2, 3])
        snapshot = pool.slot_snapshot()
        self.assertEqual([s['http_ok'] for s in snapshot['slots']], [4, 1, 4])
        pool.bindings.revoke()
        self.assertEqual(await senders[0]({}), (503, {}))
        self.assertEqual(pool.slot_snapshot(), snapshot)
        self.assertEqual(len(self.sent), 9)

    async def test_in_flight_disable_429_cancel_and_timeout(self):
        entered = asyncio.Event()
        release = asyncio.Event()

        async def respond():
            if len(self.sent) == 1:
                entered.set()
                await release.wait()
                return httpx.Response(200, json={'results': []})
            if len(self.sent) == 2:
                return httpx.Response(429)
            entered.set()
            await asyncio.Event().wait()

        pool = self.pool(respond)
        send = pool.bindings.senders()[0]
        task = asyncio.create_task(send({}))
        await asyncio.wait_for(entered.wait(), 1)
        active = pool.set_slot(change(pool.slot_snapshot(), 1, False))
        self.assertEqual(active['slots'][0]['in_flight'], 1)
        self.assertEqual(active['slots'][0]['calls'], 1)
        self.assertEqual(await send({}), (429, {}))
        self.assertEqual(self.sent, [1, 2])
        release.set()
        self.assertEqual((await task)[0], 200)
        entered.clear()
        task = asyncio.create_task(send({}))
        await asyncio.wait_for(entered.wait(), 1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        with patch('app.moderation.openai_http._TIMEOUT', 0.01):
            self.assertEqual(await asyncio.wait_for(send({}), 1), (504, {}))
        self.assertEqual(self.sent, [1, 2, 3, 2])
        result = pool.slot_snapshot()
        self.assertEqual(result['revision'], 1)
        self.assertEqual([(s['calls'], s['in_flight'], s['http_ok'], s['failed'], s['cancelled'])
                          for s in result['slots']], [(1, 0, 1, 0, 0), (2, 0, 0, 2, 0), (1, 0, 0, 0, 1)])
