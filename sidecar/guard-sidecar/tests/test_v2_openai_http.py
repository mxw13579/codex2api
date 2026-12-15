import asyncio
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import httpx

from app.moderation import ModerationProvider, ProjectLimits, ProjectPool
from app.moderation.bindings import V2SendBindings
from app.v2_pipeline import evaluate_v2
from app.v2_status import V2Status
from app.moderation.openai_compat import OpenAIModerationTransport
from app.moderation.openai_http import OpenAIHTTPPool
from app.moderation.provider import ModerationInput, ProviderReply


class HTTPTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / 'synthetic.keys'
        self.path.write_bytes(b'\nsk-test-A\r\n \t\nsk-test-B\n')
        self.path.chmod(0o600)
        self.requests = []

    def pool(self, handler):
        async def record(request):
            self.requests.append(request)
            return await handler(request)

        pool = OpenAIHTTPPool.from_file(str(self.path), transport=httpx.MockTransport(record))
        self.addAsyncCleanup(pool.aclose)
        return pool

    async def test_slots_codec_and_close(self):
        async def success(request):
            return httpx.Response(200, json={'results': [{'flagged': False}, {'flagged': True}]})

        self.path.chmod(0o400)
        pool = self.pool(success)
        self.assertIsInstance(pool.bindings, V2SendBindings)
        self.assertNotIn('sk-test', repr(pool))
        first, second = pool.bindings.senders()
        for index, sender in enumerate((first, second)):
            codec = OpenAIModerationTransport(sender, model='omni-moderation-latest')
            result = await codec(ModerationInput('hello', (b'\xff\xd8\xff',)))
            self.assertEqual(result, ProviderReply(200, False, (True,)))
            self.assertEqual(len(self.requests), index + 1)
            req = self.requests[-1]
            self.assertEqual(req.method, 'POST')
            self.assertEqual(str(req.url), 'https://api.openai.com/v1/moderations')
            self.assertEqual(req.headers['authorization'], 'Bearer sk-test-' + 'AB'[index])
            self.assertEqual(req.headers['content-type'], 'application/json')
            self.assertEqual(req.headers['accept-encoding'], 'identity')
            self.assertTrue(all(0 < value <= 30 for value in req.extensions['timeout'].values()))
            self.assertEqual(json.loads(req.content), {
                'model': 'omni-moderation-latest', 'input': [
                    {'type': 'text', 'text': 'hello'},
                    {'type': 'image_url', 'image_url': {'url': 'data:image/jpeg;base64,/9j/'}},
                ],
            })
        await pool.aclose()
        self.assertEqual(await first({}), (503, {}))
        self.assertEqual(len(self.requests), 2)

    async def test_single_attempt_and_redaction(self):
        async def respond(request):
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        send = self.pool(respond).bindings.senders()[0]
        for outcome, status in [
            (httpx.Response(429, json={'error': 'sk-test-A'}), 429),
            (httpx.Response(307, headers={'Location': '/other'}), 307),
            (httpx.ReadTimeout('sk-test-A'), 504),
            (httpx.ConnectError('sk-test-A'), 503),
            (RuntimeError('sk-test-A'), 503),
            (httpx.Response(502, content=b'private'), 502),
            (httpx.Response(200, content=b'\xff'), 0),
            (httpx.Response(200, content=b'{'), 0),
            (httpx.Response(200, content=b'{"results":[],"results":[]}'), 0),
            (httpx.Response(200, json=[]), 0),
            (httpx.Response(200, json={'error': 'sk-test-A'}), 0),
            (httpx.Response(200, json={'results': [{'error': 'sk-test-A', 'flagged': False}]}), 0),
            (httpx.Response(200, content=b'{"results": [], "score": NaN}'), 0),
        ]:
            with self.subTest(status=status):
                self.requests.clear()
                self.assertEqual(await send({}), (status, {}))
                self.assertEqual(len(self.requests), 1)

    async def test_service_outage_vs_protocol_failure(self):
        async def respond(request):
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        pool = self.pool(respond)
        send = pool.bindings.senders()[0]
        transport = OpenAIModerationTransport(send, model='test')
        payload = {'protocol': 'guard-v2', 'policy_version': 'local-v2-1', 'request_id': 'fixture',
                   'segments': [{'source': 'prompt', 'text': 'fixture'}], 'images': [],
                   'rules': 'off', 'business': 'off'}
        for outcome, down in [
            *((httpx.Response(code, content=b'private'), True) for code in (401, 403, 408, 429, 500, 502, 503, 599)),
            (httpx.ReadTimeout('private'), True), (httpx.ConnectError('private'), True),
            *((httpx.Response(code, content=b'private'), False) for code in (201, 307, 400, 413, 415, 422)),
            (httpx.Response(200, content=b'{'), False),
            (httpx.Response(200, content=b'[' * 4000), False),
            (KeyError('private'), False),
            (httpx.Response(200, json={'error': 'private'}), False),
            (httpx.Response(200, json={'results': []}), False),
            (httpx.Response(200, json={'results': [{'flagged': True}] * 2}), False),
            (httpx.Response(200, json={'results': [{'flagged': 1}]}), False),
            (httpx.Response(200, json={'results': [{'flagged': False}]}, headers={'Content-Length': '2'}), False),
            (httpx.RemoteProtocolError('private'), False),
        ]:
            with self.subTest(outcome=outcome):
                self.requests.clear()
                project = ProjectPool({'fixture': ProjectLimits(1, 10)})
                provider = ModerationProvider(project, 'fixture', transport, timeout_s=1)
                stats = V2Status()
                response = await evaluate_v2(payload, provider, status=stats)
                self.assertEqual(len(self.requests), 1)
                self.assertEqual(stats, V2Status(requests=1, provider_calls=1, incomplete=1))
                self.assertNotIn('private', str(response))
                self.assertEqual(response['coverage']['text'], 'missing')
                self.assertEqual(provider.quota()['cooldown_seconds'] > 0, down)
                if down:
                    self.assertEqual(response['unavailable'], 'provider')
                else:
                    self.assertNotIn('unavailable', response)

        pool.bindings.revoke()
        self.requests.clear()
        self.assertEqual((await evaluate_v2(payload, provider))['unavailable'], 'provider')
        self.assertFalse(self.requests)

    async def test_vendor_reason_not_logged_and_error_stream_closed(self):
        async def respond(request):
            return response

        async def chunks():
            yield b'private'

        response = httpx.Response(503, content=chunks(), extensions={'reason_phrase': b'sk-test-A'})
        send = self.pool(respond).bindings.senders()[0]
        with self.assertNoLogs('httpx', level='INFO'):
            self.assertEqual(await send({}), (503, {}))
        self.assertTrue(response.is_closed)
        self.assertFalse(response.is_stream_consumed)

    async def test_max_slots_and_response_projection(self):
        self.path.write_bytes(b'\n'.join(str(i).encode() for i in range(64)))

        async def respond(request):
            return httpx.Response(200, json={'results': [{'flagged': False, 'note': 'private'}]})

        senders = self.pool(respond).bindings.senders()
        self.assertEqual(len(senders), 64)
        self.assertEqual(await senders[-1]({}), (200, {'results': [{'flagged': False}]}))

    async def test_stream_limit_and_malformed_coverage(self):
        consumed = []

        async def chunks():
            for i in range(10):
                consumed.append(i)
                yield b' ' * (512 * 1024)

        async def respond(request):
            if len(self.requests) == 1:
                return httpx.Response(200, content=chunks())
            return httpx.Response(200, json={'results': [{'flagged': 'false'}]})

        send = self.pool(respond).bindings.senders()[0]
        self.assertEqual(await send({}), (0, {}))
        self.assertEqual(consumed, [0, 1, 2])
        codec = OpenAIModerationTransport(send, model='test')
        self.assertEqual(await codec(ModerationInput('hello')), ProviderReply(0))

    async def test_deadline_and_cancellation(self):
        started = asyncio.Event()

        async def stall(request):
            started.set()
            await asyncio.Event().wait()

        send = self.pool(stall).bindings.senders()[0]
        with patch('app.moderation.openai_http._TIMEOUT', 0.01):
            self.assertEqual(await asyncio.wait_for(send({}), 1), (504, {}))
        started.clear()
        task = asyncio.create_task(send({}))
        await asyncio.wait_for(started.wait(), 1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(len(self.requests), 2)

    def invalid(self, path):
        with self.assertRaisesRegex(ValueError, '^invalid moderation configuration$') as caught:
            OpenAIHTTPPool.from_file(str(path), transport=httpx.MockTransport(self.fail))
        self.assertIsNone(caught.exception.__context__)

    def test_file_validation(self):
        self.invalid('relative')
        self.invalid(self.path.parent / 'missing')
        self.invalid(self.path.parent)
        link = self.path.parent / 'link'
        link.symlink_to(self.path)
        self.invalid(link)
        fifo = self.path.parent / 'fifo'
        os.mkfifo(fifo, 0o600)
        self.invalid(fifo)
        for mode in (0o644, 0o640, 0o666, 0o700):
            self.path.chmod(mode)
            self.invalid(self.path)
        self.path.chmod(0o600)
        for content in (b'', b'\n \t', b'\xff', b'a\x00b', b'a b', b'a\rb', b'a\na',
                        b'a' * 513, b'\n' * 65536 + b'a',
                        b'\n'.join(str(i).encode() for i in range(65))):
            self.path.write_bytes(content)
            self.invalid(self.path)
