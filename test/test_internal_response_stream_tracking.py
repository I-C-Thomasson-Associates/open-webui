"""Exercise production task tracking and fan-out without application startup."""

import ast
import asyncio
import copy
import json
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from redis.exceptions import RedisError

from open_webui.utils.chat_id import is_saved_chat_id

BACKEND = Path(__file__).parents[1] / 'backend' / 'open_webui'


def load_helpers(relative_path, names):
    # Pure upstream helpers, compiled without their module imports.
    path = BACKEND / relative_path
    tree = ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
    nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    assert {node.name for node in nodes} == set(names)
    scope = {'uuid4': uuid4, 'JSONCodec': json}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), 'exec'), scope)
    return {name: scope[name] for name in names}


def message_output(text):
    return [{'type': 'message', 'id': 'item', 'status': 'in_progress', 'role': 'assistant', 'content': [{'type': 'output_text', 'text': text}]}]


@pytest.fixture
def tracking():
    # Avoid config/.env and Redis telemetry imports; these tests use only fake Redis.
    path = BACKEND / 'runs.py'
    tree = ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
    tree.body = [
        node
        for node in tree.body
        if not isinstance(node, ast.ImportFrom)
        or not (node.module.startswith('open_webui.') or node.module == 'redis.asyncio')
    ]
    module = ModuleType('stream_tracking_test')
    module.__dict__.update(load_helpers('utils/misc.py', ['get_output_text']))
    module.__dict__.update(
        load_helpers('utils/response.py', ['get_response_delta_key', 'deep_merge', 'handle_responses_streaming_event'])
    )
    module.__dict__.update(
        REDIS_KEY_PREFIX='test',
        REDIS_TASK_TTL=60,
        REDIS_RESPONSE_STREAM_TTL=0,
        Redis=object,
        RedisError=RedisError,
        JSONCodec=json,
        dumps_bytes=lambda value: json.dumps(value).encode(),
    )
    exec(compile(tree, str(path), 'exec'), module.__dict__)
    return module


def load_fanout(tracking, process_chat):
    path = BACKEND / 'main.py'
    tree = ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
    chat = next(node for node in tree.body if isinstance(node, ast.AsyncFunctionDef) and node.name == 'chat_completion')
    fanout = chat.body[-1]
    assert isinstance(fanout, ast.If) and "metadata.get('session_id')" in ast.unparse(fanout.test)
    wrapper = ast.parse('async def fanout(request, form_data, user, metadata, model, tasks, message_ids, model_id=None, fallback_model=None, agent_model=None): pass')
    wrapper.body[0].body = [fanout]
    chats = SimpleNamespace(upsert_message_to_chat_by_id_and_message_id=AsyncMock())
    namespace = {
        'asyncio': asyncio,
        'copy': copy,
        'Chats': chats,
        'is_saved_chat_id': is_saved_chat_id,
        'create_run': tracking.create_run,
        'process_chat': process_chat,
        'uuid4': uuid4,
        'TASKS': SimpleNamespace(TITLE_GENERATION='title', TAGS_GENERATION='tags'),
        'get_event_emitter': AsyncMock(),
    }
    exec(compile(ast.fix_missing_locations(wrapper), str(path), 'exec'), namespace)
    return namespace['fanout'], namespace['get_event_emitter'], chats


class MemoryRedis:
    """Only the task registry/stream commands, with no external connections."""

    def __init__(self):
        self.values = {}
        self.hashes = {}
        self.sets = {}

    def pipeline(self, transaction=False):  # noqa: C901 - explicit fake command dispatch
        redis = self

        class Pipeline:
            def __init__(self):
                self.commands = []

            def __getattr__(self, name):
                def queue(*args, **kwargs):
                    self.commands.append((name, args))
                    return self

                return queue

            async def execute(self):
                results = []
                for name, args in self.commands:
                    key, *rest = args
                    if name == 'set':
                        redis.values[key] = rest[0]
                    elif name == 'delete':
                        redis.values.pop(key, None)
                    elif name == 'hset':
                        redis.hashes.setdefault(key, {})[rest[0]] = rest[1]
                    elif name == 'hdel':
                        redis.hashes.get(key, {}).pop(rest[0], None)
                    elif name == 'sadd':
                        redis.sets.setdefault(key, set()).add(rest[0])
                    elif name == 'srem':
                        redis.sets.get(key, set()).discard(rest[0])
                    elif name == 'get':
                        results.append(redis.values.get(key))
                        continue
                    elif name == 'exists':
                        results.append(key in redis.values)
                        continue
                    else:
                        raise AssertionError(name)
                    results.append(True)
                return results

        return Pipeline()

    async def smembers(self, key):
        return self.sets.get(key, set())

    async def hkeys(self, key):
        return list(self.hashes.get(key, {}))

    async def hmget(self, key, fields):
        return [self.hashes.get(key, {}).get(field) for field in fields]

    async def set(self, key, value, ex=None):
        self.values[key] = value

    async def hset(self, key, field, value):
        self.hashes.setdefault(key, {})[field] = value


async def drain_callbacks():
    # A completed task schedules its done callback, which then schedules cleanup.
    await asyncio.sleep(0)
    await asyncio.sleep(0)


@pytest.mark.asyncio
@pytest.mark.parametrize('use_redis', [False, True])
async def test_internal_stream_is_child_scoped_and_completion_preserves_outer_task(tracking, use_redis):
    redis = MemoryRedis() if use_redis else None
    started, finish, publish = asyncio.Event(), asyncio.Event(), asyncio.Event()
    observed = {}
    result = {'content': 'finished'}

    async def process(request, form_data, user, metadata, model, tasks):
        observed.update(metadata)
        try:
            await tracking.save_response_stream(
                redis, metadata['run_id'], metadata['chat_id'], metadata['message_id'], message_output('partial')
            )
            started.set()
            await finish.wait()
            return result
        finally:
            await tracking.cleanup_run(redis, metadata['run_id'], metadata['chat_id'])

    fanout, emitter, _ = load_fanout(tracking, process)
    request = SimpleNamespace(
        state=SimpleNamespace(internal=True), app=SimpleNamespace(state=SimpleNamespace(redis=redis, MODELS={}))
    )

    async def outer():
        response = await fanout(
            request,
            {},
            None,
            {'session_id': 'session', 'chat_context': {}, 'chat_id': 'child'},
            {},
            None,
            [{'model_id': 'model', 'message_id': 'message'}],
        )
        await publish.wait()
        return response

    outer_id, task = await tracking.create_run(redis, outer(), id='child')
    try:
        await asyncio.wait_for(started.wait(), 1)
        inner_id = observed['run_id']
        assert inner_id != outer_id
        assert set(await tracking.list_run_ids_by_item_id(redis, 'child')) == {outer_id, inner_id}
        assert await tracking.get_response_streams_by_chat_id(redis, 'child') == [
            {'chat_id': 'child', 'message_id': 'message', 'content': 'partial', 'output': message_output('partial')}
        ]
        assert await tracking.get_response_streams_by_chat_id(redis, 'unrelated-child') == []
        assert not task.done()
        finish.set()
        await drain_callbacks()
        assert await tracking.list_run_ids_by_item_id(redis, 'child') == [outer_id]
        assert await tracking.get_response_streams_by_chat_id(redis, 'child') == []
        publish.set()
        assert await task == {'status': True, 'run_ids': [], 'chat_id': 'child', 'results': [result]}
        emitter.assert_not_awaited()
        await drain_callbacks()
        assert await tracking.list_run_ids_by_item_id(redis, 'child') == []
        assert tracking.runs == tracking.item_runs == tracking.response_streams == {}
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        await drain_callbacks()


@pytest.mark.asyncio
@pytest.mark.parametrize('fallback', [None, {'id': 'fallback'}])
async def test_fanout_replaces_only_requested_model_with_fallback(tracking, fallback):
    seen = {}

    async def process(request, form_data, user, metadata, model, tasks):
        seen.update(model=form_data['model'], run_id=metadata['run_id'], context=metadata['chat_context'])
        return 'ok'

    fanout, _, chats = load_fanout(tracking, process)
    request = SimpleNamespace(
        state=SimpleNamespace(internal=True), app=SimpleNamespace(state=SimpleNamespace(redis=None, MODELS={}))
    )
    context = {'k': 'v'}
    await fanout(
        request, {}, None,
        {'session_id': 'session', 'chat_context': context, 'chat_id': str(uuid4())},
        {}, None, [{'model_id': 'requested', 'message_id': 'message'}],
        model_id='requested', fallback_model=fallback,
    )
    assert seen['model'] == (fallback['id'] if fallback else 'requested')
    assert seen['context'] == context and seen['context'] is not context
    chats.upsert_message_to_chat_by_id_and_message_id.assert_awaited_once()
    assert chats.upsert_message_to_chat_by_id_and_message_id.await_args.args[2] == {'meta': {'run_id': seen['run_id']}}


@pytest.mark.asyncio
async def test_external_fanout_returns_registered_task_without_awaiting_body(tracking):
    started = asyncio.Event()

    async def process(*args):
        started.set()
        await asyncio.Event().wait()

    fanout, emitter, _ = load_fanout(tracking, process)
    request = SimpleNamespace(
        state=SimpleNamespace(internal=False), app=SimpleNamespace(state=SimpleNamespace(redis=None, MODELS={}))
    )
    try:
        response = await asyncio.wait_for(
            fanout(
                request,
                {},
                None,
                {'session_id': 'session', 'chat_context': {}, 'chat_id': 'external', 'folder_id': 'folder'},
                {},
                None,
                [{'model_id': 'model', 'message_id': 'message'}],
            ),
            1,
        )
        task_id, = response['run_ids']
        assert response == {'status': True, 'run_ids': [task_id], 'chat_id': 'external'}
        await asyncio.wait_for(started.wait(), 1)
        assert tracking.item_runs == {'external': [task_id]}
        assert not tracking.runs[task_id].done()
        emitter.assert_awaited_once()
        emitter.return_value.assert_awaited_once_with(
            {'type': 'chat:active', 'data': {'active': True, 'folder_id': 'folder'}}
        )
    finally:
        active = list(tracking.runs.values())
        for task in active:
            task.cancel()
        await asyncio.gather(*active, return_exceptions=True)
        await drain_callbacks()
    assert tracking.runs == tracking.item_runs == tracking.response_streams == {}


@pytest.mark.asyncio
@pytest.mark.parametrize('saved_chat', [False, True])
@pytest.mark.parametrize('body_fails', [False, True])
async def test_automation_waits_only_for_saved_chat_tasks(tracking, saved_chat, body_fails):
    started, finish = asyncio.Event(), asyncio.Event()
    failure = RuntimeError('automation failed')

    async def process(*args):
        started.set()
        await finish.wait()
        if body_fails:
            raise failure
        return 'finished'

    fanout, _, _ = load_fanout(tracking, process)
    chat_id = str(uuid4()) if saved_chat else f'temporary:{uuid4()}'
    request = SimpleNamespace(
        state=SimpleNamespace(internal=False), app=SimpleNamespace(state=SimpleNamespace(redis=None, MODELS={}))
    )
    caller = asyncio.create_task(fanout(
        request, {}, None,
        {'session_id': 'automation', 'chat_context': {}, 'chat_id': chat_id,
         'folder_id': 'folder', 'automation_id': 'automation'},
        {}, None, [{'model_id': 'model', 'message_id': 'message'}],
    ))
    try:
        await asyncio.wait_for(started.wait(), 1)
        await asyncio.sleep(0)
        assert caller.done() is not saved_chat
        task_id, = await tracking.list_run_ids_by_item_id(None, chat_id)
        body = tracking.runs[task_id]
        finish.set()
        if saved_chat and body_fails:
            with pytest.raises(RuntimeError) as error:
                await caller
            assert error.value is failure
        else:
            response = await caller
            assert response == {'status': True, 'run_ids': [task_id], 'chat_id': chat_id}
        if body_fails:
            with pytest.raises(RuntimeError):
                await body
        else:
            assert await body == 'finished'
        await drain_callbacks()
        assert tracking.runs == tracking.item_runs == tracking.response_streams == {}
    finally:
        caller.cancel()
        active = list(tracking.runs.values())
        for task in active:
            task.cancel()
        await asyncio.gather(caller, *active, return_exceptions=True)
        await drain_callbacks()


@pytest.mark.asyncio
@pytest.mark.parametrize('cancel_by_chat', [False, True])
async def test_outer_or_child_stop_cancels_internal_process(tracking, cancel_by_chat):
    started, cancelled = asyncio.Event(), asyncio.Event()

    async def process(request, form_data, user, metadata, model, tasks):
        try:
            await tracking.save_response_stream(None, metadata['run_id'], 'child', 'message', message_output('partial'))
            started.set()
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.set()
            raise
        finally:
            await tracking.cleanup_run(None, metadata['run_id'], 'child')

    fanout, _, _ = load_fanout(tracking, process)
    request = SimpleNamespace(
        state=SimpleNamespace(internal=True), app=SimpleNamespace(state=SimpleNamespace(redis=None, MODELS={}))
    )
    _, task = await tracking.create_run(
        None,
        fanout(
            request,
            {},
            None,
            {'session_id': 'session', 'chat_context': {}, 'chat_id': 'child'},
            {},
            None,
            [{'model_id': 'model', 'message_id': 'message'}],
        ),
        id='child',
    )
    try:
        await asyncio.wait_for(started.wait(), 1)
        if cancel_by_chat:
            assert (await tracking.stop_item_runs(None, 'child'))['status'] is True
        else:
            task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert cancelled.is_set()
        await drain_callbacks()
        assert tracking.runs == tracking.item_runs == tracking.response_streams == {}
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        await drain_callbacks()


@pytest.mark.asyncio
@pytest.mark.parametrize('cancel_registration', [False, True])
@pytest.mark.parametrize('cleanup_fails', [False, True])
async def test_failed_redis_registration_cancels_task_and_cleans_local_state(
    tracking, monkeypatch, cancel_registration, cleanup_fails, caplog
):
    started, saving = asyncio.Event(), asyncio.Event()
    created = []
    failure = RuntimeError('registration failed')

    async def process():
        started.set()
        await asyncio.Event().wait()

    async def save(*args):
        created.append(tracking.runs['inner'])
        assert tracking.item_runs == {'child': ['inner']}
        tracking.response_streams['inner'] = {'content': 'partial'}
        await asyncio.sleep(0)
        saving.set()
        if cancel_registration:
            await asyncio.Event().wait()
        raise failure

    monkeypatch.setattr(tracking, 'redis_save_run', save)
    monkeypatch.setattr(
        tracking, 'redis_cleanup_run', AsyncMock(side_effect=RuntimeError('cleanup failed') if cleanup_fails else None)
    )
    coroutine = process()
    registration = asyncio.create_task(tracking.create_run(object(), coroutine, id='child', run_id='inner'))
    try:
        await asyncio.wait_for(saving.wait(), 1)
        if cancel_registration:
            registration.cancel()
        with pytest.raises(asyncio.CancelledError if cancel_registration else RuntimeError) as error:
            await asyncio.wait_for(registration, 1)
        if not cancel_registration:
            assert error.value is failure
        await drain_callbacks()
        assert not started.is_set()
        assert coroutine.cr_frame is None
        assert created[0].cancelled()
        assert tracking.runs == tracking.item_runs == tracking.response_streams == {}
        assert not any(record.name == 'asyncio' for record in caplog.records)
    finally:
        registration.cancel()
        for task in created:
            task.cancel()
        await asyncio.gather(registration, *created, return_exceptions=True)
        await drain_callbacks()


@pytest.mark.asyncio
async def test_run_stopped_during_registration_raises_and_never_starts(tracking, monkeypatch):
    # Item 26: a stop that lands while Redis registration is pending must not return a dead run.
    started = asyncio.Event()

    async def process():
        started.set()

    async def save(*args):
        tracking.runs['inner'].cancel()
        await asyncio.sleep(0)

    monkeypatch.setattr(tracking, 'redis_save_run', save)
    monkeypatch.setattr(tracking, 'redis_cleanup_run', AsyncMock())
    coroutine = process()
    with pytest.raises(RuntimeError, match='stopped before it started'):
        await tracking.create_run(object(), coroutine, id='child', run_id='inner')
    await drain_callbacks()
    assert not started.is_set()
    assert coroutine.cr_frame is None
    assert tracking.runs == tracking.item_runs == tracking.response_streams == {}


@pytest.mark.asyncio
async def test_registration_failure_before_coroutine_starts(tracking, monkeypatch):
    failure = RuntimeError('registration failed')
    monkeypatch.setattr(tracking, 'redis_save_run', AsyncMock(side_effect=failure))
    monkeypatch.setattr(tracking, 'redis_cleanup_run', AsyncMock())
    process = AsyncMock()
    coroutine = process()
    with pytest.raises(RuntimeError) as error:
        await tracking.create_run(object(), coroutine, id='child', run_id='inner')
    assert error.value is failure
    process.assert_not_awaited()
    await drain_callbacks()
    assert coroutine.cr_frame is None
    assert tracking.runs == tracking.item_runs == tracking.response_streams == {}


@pytest.mark.asyncio
async def test_failed_registration_does_not_start_bridge_waiting_for_caller_decision(tracking, monkeypatch):
    gate = asyncio.get_running_loop().create_future()
    coordinator_started, bridge_started = asyncio.Event(), asyncio.Event()
    failure = RuntimeError('registration failed')

    async def coordinator():
        coordinator_started.set()
        while not gate.done():
            try:
                await asyncio.shield(gate)
            except asyncio.CancelledError:
                pass
        return gate.result()

    coordinator_task = asyncio.create_task(coordinator())

    async def bridge():
        bridge_started.set()
        return await coordinator_task

    async def save(*args):
        await asyncio.sleep(0)
        raise failure

    monkeypatch.setattr(tracking, 'redis_save_run', save)
    monkeypatch.setattr(tracking, 'redis_cleanup_run', AsyncMock())
    coroutine = bridge()
    registration = asyncio.create_task(tracking.create_run(object(), coroutine, id='child', run_id='inner'))
    try:
        await asyncio.wait_for(coordinator_started.wait(), 1)
        # wait_for would itself hang if registration swallowed the timeout cancellation.
        done, _ = await asyncio.wait({registration}, timeout=1)
        assert registration in done, 'registration deadlocked waiting for the caller decision'
        with pytest.raises(RuntimeError) as error:
            registration.result()
        assert error.value is failure
        assert not bridge_started.is_set()
        assert coroutine.cr_frame is None
        assert not coordinator_task.done()
        gate.set_result(False)
        assert await coordinator_task is False
        await drain_callbacks()
        assert tracking.runs == tracking.item_runs == tracking.response_streams == {}
    finally:
        if not gate.done():
            gate.set_result(False)
        registration.cancel()
        await asyncio.gather(registration, coordinator_task, return_exceptions=True)
        await drain_callbacks()


def load_builtin_delegate(tracking, background):
    path = BACKEND / 'utils' / 'subagents.py'
    tree = ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
    delegate = next(node for node in tree.body if isinstance(node, ast.AsyncFunctionDef) and node.name == 'delegate')
    reservation_index = next(
        index
        for index, node in enumerate(delegate.body)
        if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) == 'delegation_id'
    )
    body_index = next(
        index
        for index, node in enumerate(delegate.body)
        if isinstance(node, ast.AsyncFunctionDef) and node.name == 'run_reserved'
    )
    wrapper = ast.parse('async def reserve_and_register(): pass')
    # Keep actual reservation, coroutine bodies, registration handler, and return contract;
    # omit only config/file validation and persisted child-chat creation.
    wrapper.body[0].body = [
        delegate.body[0],
        *delegate.body[reservation_index:reservation_index + 3],
        *delegate.body[body_index:],
    ]

    class Semaphore(asyncio.BoundedSemaphore):
        releases = 0

        def release(self):
            self.releases += 1
            super().release()

    class Reservations(set):
        discards = 0

        def discard(self, value):
            self.discards += 1
            super().discard(value)

    semaphore = Semaphore(1)
    reservations = Reservations({'unrelated'})
    handler = AsyncMock()
    namespace = {
        'asyncio': asyncio,
        'copy': copy,
        'add_or_update_system_message': lambda content, messages, append=False: messages,
        'uuid4': uuid4,
        'create_run': tracking.create_run,
        'request': SimpleNamespace(
            app=SimpleNamespace(state=SimpleNamespace(redis=object(), CHAT_COMPLETION_HANDLER=handler))
        ),
        'chat_id': 'child',
        'background': background,
        '_foreground_semaphore': semaphore,
        '_background_active': reservations,
        '_background_lock': asyncio.Lock(),
        'max_concurrent': 1,
        'max_async': 2,
        '_build_request': AsyncMock(return_value=SimpleNamespace(state=SimpleNamespace())),
        'user': SimpleNamespace(id='user'),
        'max_iterations': 1,
        'max_output': 100,
        'config': {},
        'DEFAULT_SUBAGENT_SYSTEM_PROMPT': 'system',
        'run': {'model_id': 'model'},
        'model_id': 'model',
        'prompt': 'task',
        'assistant_message_id': 'message',
        'user_message': {},
        'Chats': SimpleNamespace(
            get_message_by_id_and_message_id=AsyncMock(return_value={'content': 'finished'}),
            upsert_message_to_chat_by_id_and_message_id=AsyncMock(),
        ),
    }
    exec(compile(ast.fix_missing_locations(wrapper), str(path), 'exec'), namespace)
    return namespace['reserve_and_register'], semaphore, reservations, handler


@pytest.mark.asyncio
@pytest.mark.parametrize('background', [False, True])
@pytest.mark.parametrize('cancel_registration', [False, True])
async def test_failed_registration_releases_builtin_reservation_once(
    tracking, monkeypatch, background, cancel_registration
):
    delegate, semaphore, reservations, handler = load_builtin_delegate(tracking, background)
    saving = asyncio.Event()
    created = []

    async def save(*args):
        created.extend(tracking.runs.values())
        await asyncio.sleep(0)
        saving.set()
        if cancel_registration:
            await asyncio.Event().wait()
        raise RuntimeError('registration failed')

    monkeypatch.setattr(tracking, 'redis_save_run', save)
    monkeypatch.setattr(tracking, 'redis_cleanup_run', AsyncMock())
    registration = asyncio.create_task(delegate())
    try:
        await asyncio.wait_for(saving.wait(), 1)
        if cancel_registration:
            registration.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(registration, 1)
        else:
            assert await asyncio.wait_for(registration, 1) == 'Error: registration failed'
        await drain_callbacks()
        assert semaphore.releases == (0 if background else 1)
        assert not semaphore.locked()
        assert reservations == {'unrelated'}
        assert reservations.discards == (1 if background else 0)
        handler.assert_not_awaited()
        assert len(created) == 1 and created[0].cancelled()
        assert tracking.runs == tracking.item_runs == tracking.response_streams == {}
    finally:
        registration.cancel()
        for task in created:
            task.cancel()
        await asyncio.gather(registration, *created, return_exceptions=True)
        await drain_callbacks()


@pytest.mark.asyncio
async def test_successful_builtin_body_releases_foreground_reservation_once(tracking, monkeypatch):
    delegate, semaphore, reservations, handler = load_builtin_delegate(tracking, False)
    monkeypatch.setattr(tracking, 'redis_save_run', AsyncMock())
    monkeypatch.setattr(tracking, 'redis_cleanup_run', AsyncMock())
    assert await asyncio.wait_for(delegate(), 1) == 'finished'
    handler.assert_awaited_once()
    assert semaphore.releases == 1
    assert not semaphore.locked()
    assert reservations == {'unrelated'}
    assert reservations.discards == 0
    await drain_callbacks()
    assert tracking.runs == tracking.item_runs == tracking.response_streams == {}


@pytest.mark.asyncio
@pytest.mark.parametrize('body_fails', [False, True])
async def test_coroutine_starts_only_after_redis_registration_and_preserves_outcome(tracking, monkeypatch, body_fails):
    saving, registered, started = asyncio.Event(), asyncio.Event(), asyncio.Event()
    failure = RuntimeError('body failed')
    result = {'content': 'finished'}

    async def process():
        started.set()
        if body_fails:
            raise failure
        return result

    async def save(*args):
        saving.set()
        await registered.wait()

    monkeypatch.setattr(tracking, 'redis_save_run', save)
    monkeypatch.setattr(tracking, 'redis_cleanup_run', AsyncMock())
    coroutine = process()
    registration = asyncio.create_task(tracking.create_run(object(), coroutine, id='child', run_id='inner'))
    try:
        await asyncio.wait_for(saving.wait(), 1)
        await asyncio.sleep(0)
        assert not started.is_set()
        assert not tracking.runs['inner'].done()
        assert tracking.item_runs == {'child': ['inner']}
        registered.set()
        task_id, task = await asyncio.wait_for(registration, 1)
        assert task_id == 'inner'
        assert isinstance(task, asyncio.Task)
        if body_fails:
            with pytest.raises(RuntimeError) as error:
                await task
            assert error.value is failure
        else:
            assert await task is result
        assert started.is_set()
        await drain_callbacks()
        assert coroutine.cr_frame is None
        assert tracking.runs == tracking.item_runs == tracking.response_streams == {}
    finally:
        registration.cancel()
        await asyncio.gather(registration, return_exceptions=True)
        await drain_callbacks()


@pytest.mark.asyncio
@pytest.mark.parametrize('use_redis', [False, True])
async def test_cancellation_before_wrapper_starts_closes_original_coroutine(tracking, use_redis):
    process = AsyncMock()
    coroutine = process()
    task_id, task = await tracking.create_run(
        MemoryRedis() if use_redis else None, coroutine, id='child', run_id='inner'
    )
    assert task_id == 'inner'
    assert isinstance(task, asyncio.Task)
    assert tracking.runs == {'inner': task}
    assert tracking.item_runs == {'child': ['inner']}
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await drain_callbacks()
    process.assert_not_awaited()
    assert coroutine.cr_frame is None
    assert tracking.runs == tracking.item_runs == tracking.response_streams == {}


@pytest.mark.asyncio
async def test_cancelled_redis_cleanup_still_cleans_local_state(tracking, monkeypatch):
    cleaning = asyncio.Event()

    async def cleanup(*args):
        cleaning.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(tracking, 'redis_cleanup_run', cleanup)
    tracking.runs['inner'] = object()
    tracking.item_runs['child'] = ['inner', 'outer']
    tracking.response_streams['inner'] = {'content': 'partial'}
    task = asyncio.create_task(tracking.cleanup_run(object(), 'inner', 'child'))
    try:
        await asyncio.wait_for(cleaning.wait(), 1)
        assert tracking.runs == tracking.response_streams == {}
        assert tracking.item_runs == {'child': ['outer']}
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert tracking.runs == tracking.response_streams == {}
    assert tracking.item_runs == {'child': ['outer']}
