"""Offline tests: a fake GPT-Live socket driven through the real CallProtocol."""

# ruff: noqa: E402, I001 - environment isolation must precede application imports

import ast
import asyncio
import base64
import json
import os
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

_ISOLATED = tempfile.TemporaryDirectory(prefix='azure-live-test-')
os.environ.update(
    {
        'PYTHON_DOTENV_DISABLED': '1',
        'ENABLE_CONFIG_ENV_HYDRATION': 'false',
        'VAULT_HOST': '',
        'STATIC_DIR': _ISOLATED.name + '/static',
        'DATA_DIR': _ISOLATED.name + '/data',
        'DATABASE_URL': 'sqlite:///' + _ISOLATED.name + '/test.db',
        'WEBUI_SECRET_KEY': 'synthetic-offline-test-secret',
    }
)

import aiohttp
import pytest
from open_webui.ext import realtime_azure_live as live
from open_webui.ext.realtime_azure_live import AzureLiveRealtimeAdapter, _chunks, _tokens

AVATAR = '\nUse play_animation for gestures.\n'


def protocol():
    path = Path(__file__).resolve().parents[1] / 'routers/audio/realtime.py'
    tree = ast.parse(path.read_text(encoding='utf-8'))
    nodes = [
        node
        for node in tree.body
        if isinstance(node, ast.ClassDef)
        and node.name == 'CallProtocol'
        or isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id in {'CALL_STATUSES', 'CHAT_TOOL'} for t in node.targets)
    ]
    scope = {
        'base64': base64,
        'JSONCodec': SimpleNamespace(loads=json.loads, dumps=json.dumps),
        'avatar_animation_tools': lambda gestures: [],
    }
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), 'exec'), scope)
    return scope['CallProtocol']()


@pytest.fixture(autouse=True)
def router_stub(monkeypatch):
    # The adapter reads one constant from the router; avoid importing the app config graph.
    monkeypatch.setitem(
        sys.modules, 'open_webui.routers.audio.realtime', SimpleNamespace(AVATAR_CALL_INSTRUCTIONS=AVATAR)
    )


class FakeLive:
    def __init__(self):
        self.sent, self.inbox, self.closed = [], asyncio.Queue(), False

    async def send_json(self, event):
        self.sent.append(event)

    def push(self, *events):
        for event in events:
            self.inbox.put_nowait(event)

    def __aiter__(self):
        return self

    async def __anext__(self):
        event = await self.inbox.get()
        if event is None:
            raise StopAsyncIteration
        return aiohttp.WSMessage(aiohttp.WSMsgType.TEXT, json.dumps(event), '')

    async def close(self):
        self.closed = True

    def appends(self, kind=None):
        return [
            e
            for e in self.sent
            if e['type'].endswith('.append')
            and (kind is None or kind in e['type'])
            and e['type'] != 'session.input_audio.append'
        ]


class FakeSession:
    def __init__(self, ws, error=None):
        self.ws, self.error, self.calls = ws, error, []

    async def ws_connect(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if self.error:
            raise self.error
        return self.ws


def audio(loud=True, ms=100):
    sample = (2000).to_bytes(2, 'little', signed=True) if loud else b'\0\0'
    return {'type': 'session.output_audio.delta', 'delta': base64.b64encode(sample * (24 * ms)).decode()}


def heard(text):
    return {'type': 'session.input_transcript.delta', 'delta': text, 'start_ms': 0, 'end_ms': 100}


def said(text):
    return {'type': 'session.output_transcript.delta', 'delta': text, 'start_ms': 0, 'end_ms': 100}


def delegation(did):
    return {'type': 'session.delegation.created', 'delegation': {'id': did, 'type': 'delegation', 'target': 'client'}}


QUIET = [audio(False)] * 16  # Ends a reply.
SETTLE = [audio(False)] * 13  # Lets a user turn settle.


async def ready(history=(), ws=None, instructions='Be helpful.' + AVATAR):
    ws = ws or FakeLive()
    client = AzureLiveRealtimeAdapter(
        FakeSession(ws), 'wss://r.example/openai/v1/live/sessions', 'SECRET', 'gpt-live-x', False
    )
    p = protocol()
    assert (await client.receive_json())['type'] == 'session.created'
    await client.send_json(
        {'type': 'session.update', 'session': {'instructions': instructions, 'audio': {'output': {'voice': 'marin'}}}}
    )
    assert (await client.receive_json())['type'] == 'session.updated'
    await command(client, p, {'type': 'bridge.context', 'messages': list(history)})
    await until(lambda: ws.sent and ws.sent[0]['type'] == 'session.start')
    ws.push({'type': 'session.started', 'session': {}})
    await until(lambda: client.started)
    return client, ws, p


async def until(predicate, timeout=2):
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.01)


async def take(client, p):
    message = await asyncio.wait_for(anext(client), 2)
    event = message.json()
    p.observe(event)
    return event


async def drain(client, p, stop):
    events = []
    while not events or events[-1]['type'] != stop:
        events.append(await take(client, p))
    return events


async def command(client, p, event):
    commands = p.command(event)
    if event['type'] == 'bridge.result':
        p.requested.add('result:' + event['call_id'])
    for item in commands if isinstance(commands, list) else [commands]:
        await asyncio.wait_for(client.send_json(item), 1)


@pytest.mark.asyncio
async def test_session_start_uses_history_note_and_strips_gestures():
    client, ws, _ = await ready([{'role': 'user', 'content': 'Suggest HVAC vendors.'}])
    try:
        start = ws.sent[0]
        session = start['session']
        assert session['model'] == 'gpt-live-x'
        assert session['audio']['output']['voice'] == 'marin'
        assert session['delegation'] == {'type': 'client'}
        assert session['instructions'].startswith(live.LIVE_NOTE)
        assert 'Be helpful.' in session['instructions'] and 'play_animation' not in session['instructions']
        assert 'Suggest HVAC vendors.' in session['instructions']
        url, kwargs = client.session.calls[0]
        assert url.endswith('/live/sessions') and kwargs['headers'] == {'api-key': 'SECRET'}
    finally:
        await client.close()
    assert ws.closed and client.headers == {}


@pytest.mark.asyncio
async def test_spoken_reply_and_settled_turn():
    client, ws, p = await ready()
    try:
        ws.push(heard(' What is the capital?'), said('Canberra.'), *[audio()] * 5, *QUIET)
        events = await drain(client, p, 'response.done')
        created = events[0]
        (done,) = [e for e in events if e['type'].endswith('transcription.completed')]
        # The turn ends 1.2 s after its last words, without stopping the reply.
        assert done == {
            'type': 'conversation.item.input_audio_transcription.completed',
            'item_id': done['item_id'],
            'transcript': 'What is the capital?',
            'interrupt': False,
        }
        assert created['response']['metadata'] == {'input_item_id': done['item_id']}
        kinds = [e['type'] for e in events]
        assert kinds[1] == 'response.output_audio_transcript.delta'
        assert kinds.count('response.output_audio.delta') == 5 + 15  # Trailing silence up to the cut.
        assert events[-2]['transcript'] == 'Canberra.' and events[-1]['response']['status'] == 'completed'
        # The client's later request gets an immediate empty response.
        await command(client, p, {'type': 'bridge.respond', 'item_id': done['item_id']})
        assert [e['type'] for e in [await take(client, p), await take(client, p)]] == [
            'response.created',
            'response.done',
        ]
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_user_speaking_during_reply_ends_it_sooner():
    client, ws, p = await ready()
    try:
        ws.push(said('Once upon a time'), *[audio()] * 11, heard('Stop.'), *[audio(False)] * 7)
        events = await drain(client, p, 'response.done')
        assert [e['type'] for e in events].count('response.output_audio.delta') == 11 + 7
        # The interruption is a new turn, completed when nobody speaks.
        assert not any(e['type'].endswith('transcription.completed') for e in events)
        ws.push(*[audio(False)] * 30)
        assert (await take(client, p))['transcript'] == 'Stop.'
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_late_words_join_the_turn_a_reply_answers():
    client, ws, p = await ready()
    try:
        ws.push(heard('What is the capital of'), said('Canberra.'), *[audio()] * 3, heard(' Australia'), *QUIET)
        events = await drain(client, p, 'response.done')
        (done,) = [e for e in events if e['type'].endswith('transcription.completed')]
        assert done['transcript'] == 'What is the capital of Australia'
        assert events[0]['response']['metadata'] == {'input_item_id': done['item_id']}
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_reply_audio_is_held_for_jitter_lead():
    client, ws, p = await ready()
    try:
        ws.push(audio(), audio())
        assert (await take(client, p))['type'] == 'response.created'
        await asyncio.sleep(0.1)
        assert client.events.empty()  # 200 ms is under the 300 ms lead.
        ws.push(audio())
        assert [(await take(client, p))['type'] for _ in range(3)] == ['response.output_audio.delta'] * 3
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_delegation_result_flow_and_attribution():
    client, ws, p = await ready()
    try:
        ws.push(heard('Check order 427.'), delegation('item_d1'), *SETTLE)
        events = [await take(client, p) for _ in range(4)]
        assert [e['type'] for e in events] == [
            'conversation.item.input_audio_transcription.completed',
            'response.created',
            'response.output_item.done',
            'response.done',
        ]
        assert events[1]['response']['metadata'] == {'input_item_id': events[0]['item_id']}
        call = events[2]['item']
        assert call['call_id'] == 'item_d1' and json.loads(call['arguments']) == {'request': 'Check order 427.'}
        # Speech while the request runs is a status reply.
        ws.push(*[audio()] * 3, *QUIET)
        assert (await take(client, p))['response']['metadata'] == {'status': 'working'}
        await drain(client, p, 'response.done')
        await command(
            client, p, {'type': 'bridge.result', 'call_id': 'item_d1', 'status': 'completed', 'answer': 'Shipped.'}
        )
        assert ws.appends() == [
            {
                'type': 'session.commentary.append',
                'event_id': ws.appends()[0]['event_id'],
                'delegation_id': 'item_d1',
                'content': 'Shipped.',
            }
        ]
        await command(client, p, {'type': 'bridge.respond', 'call_id': 'item_d1'})
        await drain(client, p, 'response.done')
        ws.push(*[audio()] * 3)
        assert (await take(client, p))['response']['metadata'] == {'call_id': 'item_d1'}
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_result_shapes():
    client, ws, p = await ready()
    try:
        answers = {
            'd1': ('completed', 'word ' * 900),  # Long: background context plus summary.
            'd2': ('completed', 'x' * 8001),  # Too long: notice.
            'd3': ('failed', 'boom'),
            'd4': ('cancelled', 'Superseded by a new request.'),
        }
        for did in answers:
            ws.push(heard(f'request {did}'), delegation(did), *SETTLE)
            await drain(client, p, 'response.done')
        for did, (status, answer) in answers.items():
            ws.sent.clear()
            await command(client, p, {'type': 'bridge.result', 'call_id': did, 'status': status, 'answer': answer})
            sent = ws.appends()
            assert all(e['delegation_id'] == did for e in sent)
            assert all(_tokens(e['content']) <= live.APPEND_TOKENS for e in sent)
            if did == 'd1':
                assert {e['type'] for e in sent[:-1]} == {'session.thinking.append'} and len(sent) > 2
                assert sent[-1]['content'] == live.SUMMARY_NOTE
                assert ''.join(e['content'] for e in sent[:-1]) == answer.strip()
            elif did == 'd2':
                assert [e['content'] for e in sent] == ['Tell the user: ' + live.LONG_TEXT]
            elif did == 'd3':
                assert [(e['type'], e['content']) for e in sent] == [('session.commentary.append', live.FAILED_NOTE)]
            else:
                # Never spoken unless the client asks for it.
                assert [e['type'] for e in sent] == ['session.thinking.append']
                ws.sent.clear()
                await command(client, p, {'type': 'bridge.respond', 'call_id': did})
                assert ws.appends('commentary')[0]['content'].endswith('Superseded by a new request.')
        with pytest.raises(ValueError):
            await client.send_json(
                {
                    'type': 'conversation.item.create',
                    'item': {
                        'type': 'function_call_output',
                        'call_id': 'd1',
                        'output': '{"status":"completed","answer":"again"}',
                    },
                }
            )
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_delegation_waits_for_the_users_words_to_settle():
    client, ws, p = await ready()
    try:
        ws.push(heard('Check'), delegation('d1'), *[audio(False)] * 5, heard(' order 428.'), *SETTLE)
        events = await drain(client, p, 'response.output_item.done')
        assert json.loads(events[-1]['item']['arguments']) == {'request': 'Check order 428.'}
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_delegation_without_new_speech_is_answered():
    client, ws, p = await ready()
    try:
        ws.push(delegation('d1'), audio(False))
        await until(lambda: ws.appends())
        assert ws.appends()[0]['content'] == live.NO_REQUEST_NOTE
        assert client.events.empty()
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_turn_without_reply_completes_when_nobody_speaks():
    client, ws, p = await ready()
    try:
        ws.push(heard('Hold on.'), *[audio(False)] * 29)
        await asyncio.sleep(0.2)
        assert client.events.empty()
        ws.push(audio(False))
        assert (await take(client, p))['transcript'] == 'Hold on.'
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_cancel_drops_rest_of_reply():
    client, ws, p = await ready()
    try:
        ws.push(*[audio()] * 3)
        created = await take(client, p)
        await drain(client, p, 'response.output_audio.delta')
        await command(client, p, {'type': 'response.cancel', 'response_id': created['response']['id']})
        events = await drain(client, p, 'response.done')
        assert events[-1]['response']['status'] == 'cancelled'
        assert ws.sent[-1]['type'] == 'session.instructions.append'
        ws.push(*[audio()] * 3, *QUIET, audio())  # Dropped until quiet, then a new reply.
        assert (await take(client, p))['type'] == 'response.created'
        assert client.muting_ms is None
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_status_commands_are_context_not_scripted_speech():
    client, ws, p = await ready()
    try:
        await command(client, p, {'type': 'bridge.status', 'status': 'working'})
        await command(client, p, {'type': 'bridge.status', 'status': 'approval'})
        assert [e['type'] for e in ws.appends()] == ['session.thinking.append', 'session.commentary.append']
        assert ws.appends()[1]['content'].endswith(live.STATUSES['approval'])
        assert [(await take(client, p))['type'] for _ in range(4)] == ['response.created', 'response.done'] * 2
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_chat_updates_send_only_new_unseen_messages():
    old = {'role': 'user', 'content': 'Old typed message.'}
    client, ws, p = await ready([old])
    try:
        ws.push(heard('Spoken question here.'), *[audio(False)] * 31)
        await take(client, p)
        snapshot = [
            old,
            {'role': 'user', 'content': 'Spoken question here.'},
            {'role': 'user', 'content': 'Typed later.'},
        ]
        await command(client, p, {'type': 'bridge.context', 'messages': snapshot})
        await command(client, p, {'type': 'bridge.context', 'messages': snapshot})
        await until(lambda: ws.appends(), 3)
        (update,) = ws.appends()
        assert update['type'] == 'session.thinking.append' and update['delegation_id'] is None
        assert 'Typed later.' in update['content']
        assert 'Old typed' not in update['content'] and 'Spoken question' not in update['content']
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_long_history_keeps_newest_within_instruction_limit():
    # Within the router's 64k-character limit but over the instruction token limit.
    history = [{'role': 'user', 'content': f'message {i} ' + '9 ' * 3000} for i in range(10)]
    client, ws, _ = await ready(history)
    try:
        instructions = ws.sent[0]['session']['instructions']
        assert _tokens(instructions) <= live.INSTRUCTION_TOKENS
        assert 'message 9 ' in instructions and 'message 0 ' not in instructions
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_silence_keeps_input_timeline_running_while_muted():
    client, ws, _ = await ready()
    try:
        await asyncio.sleep(0.6)
        assert any(e['type'] == 'session.input_audio.append' for e in ws.sent)
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_failed_silence_feed_ends_the_call():
    client, ws, _ = await ready()
    try:

        async def boom(event):
            raise TimeoutError

        client._send = boom
        with pytest.raises(ValueError, match='connection closed'):
            while True:
                await asyncio.wait_for(client.receive_json(), 2)
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_reply_closes_without_output_silence():
    client, ws, p = await ready()
    try:
        ws.push(said('Hi.'), *[audio()] * 3)  # Then nothing: the clock must run on wall time.
        async with asyncio.timeout(2.5):
            events = await drain(client, p, 'response.done')
        assert events[0]['type'] == 'response.created'
        assert not any(e['type'] == 'response.output_audio.delta' and not e['delta'] for e in events)
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_burst_audio_is_not_counted_as_silence_while_playing():
    client, ws, p = await ready()
    try:
        ws.push(said('Hi.'), *[audio()] * 10)  # One second of speech in one burst.
        await asyncio.sleep(2.4)  # Unfixed, the reply closes ~2.0 s in; fixed, ~3.0 s.
        events = []
        while not client.events.empty():
            events.append(await take(client, p))
        assert not any(e['type'] == 'response.done' for e in events)
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_delegation_runs_without_output_audio():
    client, ws, p = await ready()
    try:
        ws.push(heard(' Find vendors.'), delegation('d1'))
        async with asyncio.timeout(2.5):
            events = await drain(client, p, 'response.done')
        call = next(e for e in events if e['type'] == 'response.output_item.done')
        assert call['item']['call_id'] == 'd1'
    finally:
        await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'event,message',
    [
        (
            {'type': 'error', 'error': {'code': 'invalid_voice_session_request', 'message': 'SECRET'}},
            'rejected the voice',
        ),
        ({'type': 'error', 'error': {'code': 'other', 'message': 'SECRET'}}, 'rejected the voice configuration'),
    ],
)
async def test_startup_errors_are_mapped(event, message):
    ws = FakeLive()
    client = AzureLiveRealtimeAdapter(FakeSession(ws), 'wss://x/live/sessions', 'K', 'm', False)
    await client.receive_json()
    await client.send_json(
        {'type': 'session.update', 'session': {'instructions': '', 'audio': {'output': {'voice': 'v'}}}}
    )
    await client.receive_json()
    await client.send_json(
        {
            'type': 'conversation.item.create',
            'item': {'type': 'message', 'role': 'system', 'content': [{'type': 'input_text', 'text': 'x\n[]'}]},
        }
    )
    ws.push(event)
    with pytest.raises(ValueError, match=message) as error:
        await asyncio.wait_for(client.receive_json(), 2)
    assert 'SECRET' not in str(error.value)
    await client.close()


@pytest.mark.asyncio
async def test_running_errors_continue_and_close_reasons_end_call():
    client, ws, p = await ready()
    try:
        ws.push({'type': 'error', 'error': {'code': 'invalid_value', 'client_event_id': 'x'}}, audio())
        assert (await take(client, p))['type'] == 'response.created'
        ws.push({'type': 'session.closed', 'reason': 'expired'})
        with pytest.raises(ValueError, match='expired'):
            while True:
                await asyncio.wait_for(client.receive_json(), 2)
    finally:
        await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'status,message', [(401, 'authentication rejected'), (404, 'endpoint not found'), (500, 'Could not connect')]
)
async def test_handshake_errors_are_sanitized(status, message):
    error = aiohttp.WSServerHandshakeError(SimpleNamespace(real_url='u'), (), status=status, message='SECRET')
    client = AzureLiveRealtimeAdapter(FakeSession(None, error), 'wss://x', 'K', 'm', False)
    await client.receive_json()
    with pytest.raises(ValueError, match=message):
        await client.send_json(
            {'type': 'session.update', 'session': {'instructions': '', 'audio': {'output': {'voice': 'v'}}}}
        )
    await client.close()


def test_chunks_fit_and_round_trip():
    text = ('Ünïcödé ' * 300) + 'x' * 1000 + ' end.'
    parts = _chunks(text)
    assert ''.join(parts) == text
    assert all(_tokens(part) <= live.APPEND_TOKENS for part in parts)
