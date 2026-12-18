from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from open_webui.ext import terminal_tool_gateway as gateway


@pytest.mark.asyncio
async def test_describe_allowed_operation_resolves_body_schema(monkeypatch):
    spec = {
        'paths': {'/email/query': {'post': {
            'operationId': 'm365_email_query',
            'requestBody': {'required': True, 'content': {'application/json': {
                'schema': {'$ref': '#/components/schemas/Query'}
            }}},
        }}},
        'components': {'schemas': {'Query': {'type': 'object', 'properties': {
            'top': {'type': 'integer', 'maximum': 50},
        }}}},
    }
    monkeypatch.setattr(gateway, '_validated_user_from_gateway_token', AsyncMock(return_value=(SimpleNamespace(id='u'), {})))
    monkeypatch.setattr(gateway, '_resolve_tool_server', AsyncMock(return_value=(
        {'openapi': spec}, {'config': {'terminal_gateway': {
            'enabled': True, 'allowed_methods': ['POST'], 'allowed_path_prefixes': ['/email'],
        }}},
    )))
    result = await gateway.describe_terminal_tool_gateway_endpoint(SimpleNamespace(), 'm365', '/email/query', 'POST')
    assert result['request_body_schema']['properties']['top']['maximum'] == 50
    assert result['request_body_required'] is True


@pytest.mark.asyncio
async def test_describe_denies_non_allowlisted_method(monkeypatch):
    monkeypatch.setattr(gateway, '_validated_user_from_gateway_token', AsyncMock(return_value=(SimpleNamespace(id='u'), {})))
    monkeypatch.setattr(gateway, '_resolve_tool_server', AsyncMock(return_value=(
        {'openapi': {'paths': {'/email/query': {'get': {}}}}},
        {'config': {'terminal_gateway': {
            'enabled': True, 'allowed_methods': ['POST'], 'allowed_path_prefixes': ['/email'],
        }}},
    )))
    with pytest.raises(HTTPException) as error:
        await gateway.describe_terminal_tool_gateway_endpoint(SimpleNamespace(), 'm365', '/email/query', 'GET')
    assert error.value.status_code == 403


@pytest.mark.asyncio
@pytest.mark.parametrize('connection', [{'config': {}}, {}, None])
async def test_seed_headers_fail_closed_without_open_webui_access(monkeypatch, connection):
    monkeypatch.setattr(gateway, '_memory_tokens', {})
    monkeypatch.setattr(gateway.Config, 'get', AsyncMock(return_value='https://owui.example'))
    assert await gateway.build_terminal_tool_gateway_seed_headers(SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(redis=None))), SimpleNamespace(id='u'), 't', {}, connection) == {}
    assert gateway._memory_tokens == {}


@pytest.mark.asyncio
async def test_seed_headers_issued_with_open_webui_access(monkeypatch):
    monkeypatch.setattr(gateway, '_memory_tokens', {})
    monkeypatch.setattr(gateway.Config, 'get', AsyncMock(return_value='https://owui.example/'))
    request = SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(redis=None)),
        state=SimpleNamespace(auth_type='jwt', claims={'session_stamp': 's', 'sid': None}),
    )
    headers = await gateway.build_terminal_tool_gateway_seed_headers(request, SimpleNamespace(id='u'), 't', {}, {'config': {'open_webui_access': True}})
    assert headers[gateway.GATEWAY_URL_HEADER] == 'https://owui.example/api/v1/ext/terminal-tool-gateway'
    payload = gateway._memory_tokens[headers[gateway.GATEWAY_TOKEN_HEADER]]
    assert payload['user_id'] == 'u' and payload['session_stamp'] == 's'
