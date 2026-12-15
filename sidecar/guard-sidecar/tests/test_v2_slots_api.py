import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import httpx
from fastapi.testclient import TestClient

from app import main
from app.moderation.openai_http import OpenAIHTTPPool


URL = '/v1/guard/v2/slots'
AUTH = {'Authorization': 'Bearer fixture-internal'}
UPDATE = {'generation': 'a' * 32, 'revision': 0, 'slot': 1, 'enabled': False}


class SlotsAPI(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = folder / 'fixture-slots'
        path.write_text('fixture-first\nfixture-second\n', encoding='utf-8')
        path.chmod(0o600)
        self.env = {
            'GUARD_RUNTIME_MODE': 'v2', 'PROMPT_FILTER_SIDECAR_API_KEY': 'fixture-internal',
            'GUARD_V2_EXTERNAL_ENABLED': 'true', 'GUARD_V2_KEYS_FILE': str(path),
        }
        self.enterContext(patch('os.getenv', side_effect=self.env.get))
        self.send = Mock(side_effect=AssertionError('unexpected probe'))
        factory = OpenAIHTTPPool.from_file

        def create(filename):
            self.pool = factory(filename, transport=httpx.MockTransport(self.send))
            self.close = self.enterContext(patch.object(self.pool, 'aclose', wraps=self.pool.aclose))
            return self.pool

        self.factory = self.enterContext(patch.object(OpenAIHTTPPool, 'from_file', side_effect=create))

    def tearDown(self):
        self.send.assert_not_called()

    def client(self, host='127.0.0.1', headers=AUTH):
        return TestClient(main.app, client=(host, 1234), headers=headers)

    def check(self, response, code):
        self.assertEqual(response.status_code, code)
        self.assertEqual(response.headers['cache-control'], 'no-store')
        self.assertNotIn('fixture', response.text)
        if code != 200:
            self.assertEqual(set(response.json()), {'detail'})
        return response.json()

    def test_lifespan_lock_conflicts_and_restart(self):
        with self.client() as client:
            state = main._require_state()
            self.assertIs(state.v2_http_pool, self.pool)
            initial = self.check(client.get(URL), 200)
            generation = initial['generation']
            self.assertRegex(generation, r'^[a-f0-9]{32}$')
            rows = [dict(slot=i, enabled=True, calls=0, in_flight=0, http_ok=0, failed=0, cancelled=0)
                    for i in (1, 2)]
            self.assertEqual(initial, dict(generation=generation, revision=0, slots=rows))
            update = dict(UPDATE, generation=generation)
            apply = self.pool.set_slot

            def locked(payload):
                self.assertTrue(state.v2_activation_lock.locked())
                return apply(payload)

            with patch.object(self.pool, 'set_slot', side_effect=locked):
                changed = self.check(client.post(URL, json=update), 200)
            rows[0]['enabled'] = False
            self.assertEqual(changed, dict(generation=generation, revision=1, slots=rows))
            self.check(client.post(URL, json=update), 409)
            self.check(client.post(URL, json=dict(update, revision=1, slot=2)), 409)
            self.assertEqual(self.check(client.get(URL), 200), changed)
            self.assertEqual(client.get('/v1/guard/v2/profile').json()['available_slots'], 2)
            self.assertIsNone(state.v2_provider)
        self.close.assert_awaited_once_with()
        self.assertIsNone(state.v2_http_pool)
        self.assertIsNone(main._state)
        with self.client() as client:
            reset = self.check(client.get(URL), 200)
            self.assertNotEqual(reset['generation'], generation)
            self.assertEqual(reset['slots'], initial['slots'])
            self.check(client.post(URL, json=update), 409)

    def test_auth_and_peer(self):
        with self.client(headers={}) as client:
            for headers in ({}, {'Authorization': 'Bearer fixture-wrong'},
                            {'Authorization': 'Bearer fixture-internal '}, list(AUTH.items()) * 2):
                self.check(client.get(URL, headers=headers), 401)
                self.check(client.post(URL, headers=headers, json=UPDATE), 401)
        with self.client(host='192.0.2.1') as client:
            self.check(client.get(URL), 401)
            self.check(client.post(URL, json=UPDATE), 401)

    def test_unavailable(self):
        for mode, enabled in [('rules_only', 'true'), ('v2', 'false'), ('v2', 'true')]:
            self.env.update(GUARD_RUNTIME_MODE=mode, GUARD_V2_EXTERNAL_ENABLED=enabled)
            self.factory.side_effect = OSError('fixture-error')
            with self.client() as client:
                self.assertIsNone(main._require_state().v2_http_pool)
                self.check(client.get(URL), 503)
                self.check(client.post(URL, json=UPDATE), 503)
        self.factory.assert_called_once()

    def test_reject_ambiguous_or_unexpected_input(self):
        with self.client() as client, patch.object(self.pool, 'set_slot') as setter:
            self.check(client.get(URL + '?fixture=1'), 400)
            self.check(client.request('GET', URL, content=b'fixture'), 400)
            self.check(client.post(URL + '?fixture=1', json=UPDATE), 400)
            self.check(client.post(URL, json=UPDATE, headers={'Content-Encoding': 'gzip'}), 400)
            self.check(client.post(URL, content=b'{}'), 400)
            headers = {'Content-Type': 'application/json'}
            raw = httpx.Request('POST', 'http://127.0.0.1', json=UPDATE).content
            for body in (b'{"slot":1,' + raw[1:], b'\xff', b'[]', iter([raw, b' ' * 8192])):
                self.check(client.post(URL, content=body, headers=headers), 400)
            for invalid in ({'key': 'fixture'}, {'generation': 'A' * 32}, {'enabled': 1},
                            {'revision': True}, {'revision': 2**31}, {'slot': 0}, {'slot': 65}):
                self.check(client.post(URL, json=UPDATE | invalid), 400)
            setter.assert_not_called()

    def test_pool_errors_and_response_whitelist(self):
        with self.client() as client:
            for error, code in [(ValueError, 400), (RuntimeError, 409), (OSError, 503)]:
                with patch.object(self.pool, 'set_slot', side_effect=error('fixture-error')):
                    self.check(client.post(URL, json=UPDATE), code)
            with patch.object(self.pool, 'slot_snapshot', side_effect=RuntimeError('fixture-error')):
                self.check(client.get(URL), 503)
            for extra in ({'private': 'fixture'}, {'calls': 1}, {'slot': 2}, {'failed': False}):
                result = self.pool.slot_snapshot()
                result['slots'][0].update(extra)
                with patch.object(self.pool, 'slot_snapshot', return_value=result):
                    self.check(client.get(URL), 503)
