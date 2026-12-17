import asyncio
import json as jsonlib
from types import SimpleNamespace

from open_webui.routers import pipelines


class _Resp:
    def __init__(self, body):
        self._body = body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    def raise_for_status(self):
        pass

    async def json(self):
        return self._body


class _Session:
    sent = []

    def __init__(self, **kw):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    def post(self, url, json=None, **kw):
        _Session.sent.append(jsonlib.dumps(json))  # fails like aiohttp on unserializable data
        return _Resp(json['body'])


def test_inlet_filter_omits_live_mcp_clients(monkeypatch):
    _Session.sent = []

    async def conn(_):
        return 'http://pipelines', 'key'

    monkeypatch.setattr(pipelines.aiohttp, 'ClientSession', _Session)
    monkeypatch.setattr(pipelines, 'get_openai_connection', conn)
    monkeypatch.setattr(pipelines, 'get_sorted_filters', lambda *_: [{'id': 'f', 'urlIdx': 0}])

    user = SimpleNamespace(id='u', email='e', name='n', role='user')
    payload = {
        'model': 'm',
        'metadata': {
            'chat_id': 'c',
            'mcp_clients': {'x': object()},
            'tools': {'t': {'callable': lambda: None, 'client': object()}},
        },
    }
    result = asyncio.run(pipelines.process_pipeline_inlet_filter(None, payload, user, {'m': {}}))

    assert len(_Session.sent) == 1
    assert jsonlib.loads(_Session.sent[0])['body']['metadata'] == {'chat_id': 'c'}
    assert result['metadata'] == {'chat_id': 'c'}
    assert {'mcp_clients', 'tools'} <= payload['metadata'].keys()  # caller's metadata left intact
